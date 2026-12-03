"""Phase 9 archive exports, run as `export-archive` jobs (spec section 44).

Kinds:

- `tree`: one artifact and everything under it, as files and directories: a
  directory, a complete filesystem, an archive's contents, or a single file
  with its metadata.
- `binaries`: every extracted executable and library (ELF, PE, Mach-O), at its
  path in the firmware.
- `project`: a project archive. The original firmware, everything extracted,
  every database record of the project (artifacts, relationships, extractions,
  signature hits, analysis results with their stored bodies, findings,
  annotations, components and vulnerability matches, jobs), the report (JSON
  and HTML) and both SBOMs.

Archives are written to `<project>/exports/<job id>.tar.gz` and downloaded
from the job. Only the newest `FP_EXPORT_KEEP` per project are kept.
"""

from __future__ import annotations

import asyncio
import gzip
import json
import os
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app import __version__
from app.config import Settings
from app.db.models import (
    AnalysisResultRow,
    AnnotationRow,
    ArtifactRelationshipRow,
    ArtifactRow,
    ComponentRow,
    ComponentVulnerabilityRow,
    ExtractionRow,
    FindingRow,
    JobRow,
    ProjectRow,
    SignatureHitRow,
)
from app.exports.archive import MANIFEST_NAME, Entry, ExportTooLarge, TarWriter, jsonl, manifest, safe_component, write_tree
from app.jobs.analysis import AnalysisService
from app.jobs.runner import JobContext, JobFailed, JobRunner
from app.reports.build import build_report
from app.reports.render import render_html, render_json
from app.sbom.documents import NoInventory, sbom_document

EXPORT_TOOL = "export-archive"
EXPORT_KINDS = ("tree", "binaries", "project")
EXPORTS_DIR = "exports"
BINARY_TYPES = ("ELF", "PE", "MACH-O")
META_FIELDS = ("offset", "source_size", "depth", "mime", "entropy", "md5", "sha1", "architecture", "detection", "extraction_id", "created_at")

README = """Firmware Playground project archive
====================================

firmware/            the original firmware image, unchanged
extracted/           everything discovery extracted, as files and directories
                     (an image with contents is a file, its contents are in <name>.extracted/)
metadata/            database records of the project, one JSON object per line
results/             stored analysis results, one JSON file per cache key
report/              the project report (JSON and HTML)
sbom/                CycloneDX 1.6 and SPDX 2.3 software bills of materials (when the inventory was built)
firmware-playground-manifest.json   every artifact with its archive path and metadata
SHA256SUMS           checksums of every file in this archive
"""


def row_dict(row: Any) -> dict[str, Any]:
    return {c.key: getattr(row, c.key) for c in row.__table__.columns}


def entry_for(a: ArtifactRow) -> Entry:
    return Entry(
        id=a.id, parent_id=a.parent_id, kind=a.kind, name=a.name, path=a.path, file_type=a.file_type, storage_path=a.storage_path,
        size=a.size, sha256=a.sha256, details=dict(a.details or {}), meta={k: getattr(a, k) for k in META_FIELDS},
    )  # fmt: skip


def safe_filename(name: str, fallback: str = "export") -> str:
    cleaned = "".join(ch if ch.isascii() and (ch.isalnum() or ch in "-_.") else "-" for ch in name).strip("-.")
    return (cleaned or fallback)[:80]


class ExportService:
    def __init__(self, settings: Settings, runner: JobRunner, analysis: AnalysisService, tools: Any) -> None:
        self.settings = settings
        self.runner = runner
        self.analysis = analysis
        # Returns the installed tool list for reports (a callable, so it reflects tool discovery at the time).
        self.tools = tools
        runner.handlers[EXPORT_TOOL] = self.run_export
        runner.keep_artifact_status.add(EXPORT_TOOL)

    def exports_dir(self, project_id: str) -> Path:
        return self.runner.files.project_dir(project_id) / EXPORTS_DIR

    def archive_path(self, project_id: str, job_id: str) -> Path:
        return self.exports_dir(project_id) / f"{job_id}.tar.gz"

    async def run_export(self, context: JobContext, artifact: ArtifactRow) -> str:
        kind = context.params.get("kind")
        if kind not in EXPORT_KINDS:
            raise JobFailed(f"unknown export kind {kind!r}")
        async with self.runner.sessions() as session:
            project = await session.get(ProjectRow, context.project_id)
            if project is None:
                raise JobFailed("project not found")
            rows = (await session.scalars(select(ArtifactRow).where(ArtifactRow.project_id == context.project_id))).all()
            entries = [entry_for(a) for a in rows]
            extra = await self._project_records(session, project, rows) if kind == "project" else None
        target = self.archive_path(context.project_id, context.job_id)
        target.parent.mkdir(parents=True, exist_ok=True)
        part = target.with_suffix(".part")
        resolve = lambda p: self.runner.files.resolve(context.project_id, p)  # noqa: E731
        project_info = {"id": project.id, "name": project.name, "description": project.description}
        root = next((a for a in rows if a.id == artifact.id), None)
        if root is None:
            raise JobFailed("the artifact no longer exists")
        root_info = {"id": root.id, "name": root.name, "path": root.path, "kind": root.kind, "file_type": root.file_type, "sha256": root.sha256}
        context.log(f"Writing {kind} export of {root.path}")

        def write() -> tuple[int, int]:
            with TarWriter(part, self.settings.export_max_bytes) as writer:
                if kind == "tree":
                    records = write_tree(writer, entries, root.id, resolve)
                elif kind == "binaries":
                    records = write_tree(writer, entries, root.id, resolve, include=lambda e: e.file_type in BINARY_TYPES and bool(e.storage_path))
                else:
                    records = self._write_project(writer, entries, root, resolve, extra or {})
                writer.add_bytes(MANIFEST_NAME, manifest(kind, project=project_info, root=root_info, records=records, extra={"generator": f"Firmware Playground {__version__}"}))
                return sum(1 for r in records if r["written_as"] == "file"), writer.written

        try:
            files, written = await asyncio.to_thread(write)
            os.replace(part, target)
        except ExportTooLarge as exc:
            part.unlink(missing_ok=True)
            raise JobFailed(str(exc)) from exc
        except BaseException:
            part.unlink(missing_ok=True)
            raise
        await asyncio.to_thread(self._prune, context.project_id, context.job_id)
        size = target.stat().st_size
        return f"{kind} export: {files:,} files, {written / 1048576:.1f} MiB uncompressed, {size / 1048576:.1f} MiB archive"

    def _prune(self, project_id: str, keep_job: str) -> None:
        folder = self.exports_dir(project_id)
        archives = sorted((p for p in folder.glob("*.tar.gz")), key=lambda p: p.stat().st_mtime, reverse=True)
        for old in archives[max(self.settings.export_keep, 1) :]:
            if old.name != f"{keep_job}.tar.gz":
                old.unlink(missing_ok=True)

    async def _project_records(self, session: AsyncSession, project: ProjectRow, artifacts: list[ArtifactRow]) -> dict[str, Any]:
        pid = project.id

        async def all_rows(model: Any) -> list[dict[str, Any]]:
            return [row_dict(r) for r in (await session.scalars(select(model).where(model.project_id == pid))).all()]

        results = await all_rows(AnalysisResultRow)
        report = await build_report(session, self.analysis.cache, pid, tools=self.tools())
        sboms = {}
        for fmt in ("cyclonedx", "spdx"):
            try:
                sboms[fmt] = await sbom_document(session, pid, fmt)
            except NoInventory:
                pass
        return {
            "project": row_dict(project),
            "artifacts": [row_dict(a) for a in artifacts],
            "relationships": await all_rows(ArtifactRelationshipRow),
            "extractions": await all_rows(ExtractionRow),
            "signature_hits": await all_rows(SignatureHitRow),
            "analysis_results": results,
            "findings": await all_rows(FindingRow),
            "annotations": await all_rows(AnnotationRow),
            "components": await all_rows(ComponentRow),
            "component_vulnerabilities": await all_rows(ComponentVulnerabilityRow),
            "jobs": await all_rows(JobRow),
            "report": report,
            "sbom": sboms,
        }

    def _write_project(self, writer: TarWriter, entries: list[Entry], root: ArtifactRow, resolve: Any, extra: dict[str, Any]) -> list[dict[str, Any]]:
        writer.add_bytes("README.txt", README.encode())
        records: list[dict[str, Any]] = []
        if root.storage_path:
            writer.add_file(f"firmware/{safe_component(root.name)}", resolve(root.storage_path), mode=0o444)
        # Everything under the firmware, without the firmware itself (it is in firmware/ already).
        records = write_tree(writer, entries, root.id, resolve, prefix="extracted", include=lambda e: e.id != root.id)
        writer.add_bytes("metadata/project.json", json.dumps(extra["project"], indent=1, default=str).encode())
        for name in ("artifacts", "relationships", "extractions", "signature_hits", "analysis_results", "findings", "annotations", "components", "component_vulnerabilities", "jobs"):
            writer.add_bytes(f"metadata/{name}.jsonl", jsonl(extra[name]))
        seen: set[str] = set()
        for r in extra["analysis_results"]:
            key = r.get("cache_key")
            if not key or key in seen or r.get("status") != "complete":
                continue
            seen.add(key)
            try:
                path = self.analysis.cache.path(key)
            except ValueError:
                continue
            if path.is_file():
                with gzip.open(path, "rb") as handle:
                    writer.add_bytes(f"results/{key}.json", handle.read())
        writer.add_bytes("report/report.json", render_json(extra["report"]))
        writer.add_bytes("report/report.html", render_html(extra["report"]))
        for fmt, doc in extra["sbom"].items():
            writer.add_bytes(f"sbom/{fmt}.json", json.dumps(doc, indent=1, ensure_ascii=False).encode())
        return records
