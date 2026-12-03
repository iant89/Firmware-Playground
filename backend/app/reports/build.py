"""Collects a project's report (spec section 43) from the database and the analysis cache.

The report is one JSON-ready dictionary with a section per item the spec
lists: firmware metadata, hashes, detected structures, filesystems, files,
executables, architectures, dependencies, strings, findings, YARA matches,
entropy regions, analysis jobs and tool versions, plus the Phase 9 components
and vulnerabilities. Every renderer (app/reports/render.py) works from this
dictionary, so all formats say the same thing.

Long lists are capped (see `Limits`); each capped list says how many items
there were in total, so a reader knows when to look in the app or a JSON
export for the rest.
"""

from __future__ import annotations

import asyncio
from collections import Counter
from dataclasses import dataclass
from typing import Any

from sqlalchemy import case, func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app import __version__
from app.analysis.cache import AnalysisCache
from app.db.models import (
    AnalysisResultRow,
    ArtifactRelationshipRow,
    ArtifactRow,
    ComponentRow,
    ComponentVulnerabilityRow,
    FindingRow,
    InventoryRow,
    JobRow,
    ProjectRow,
    VulnerabilityRow,
)
from app.ids import now_ms

SEVERITY_ORDER = {"CRITICAL": 0, "WARNING": 1, "NOTICE": 2, "INFORMATION": 3}
CVSS_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}
SECTIONS = (
    "firmware", "structures", "filesystems", "files", "executables", "architectures", "dependencies", "strings",
    "findings", "yara", "entropy", "components", "vulnerabilities", "jobs", "tools",
)  # fmt: skip


@dataclass(frozen=True)
class Limits:
    files: int = 500
    executables: int = 500
    findings: int = 1000
    strings: int = 200
    entropy_regions: int = 200
    dependencies: int = 1000
    jobs: int = 200
    components: int = 2000
    vulnerabilities: int = 2000


def _capped(items: list[Any], limit: int, total: int | None = None) -> dict[str, Any]:
    return {"total": total if total is not None else len(items), "items": items[:limit], "truncated": (total if total is not None else len(items)) > limit}


async def _result(session: AsyncSession, cache: AnalysisCache, artifact_id: str, analyzer: str) -> tuple[AnalysisResultRow | None, dict[str, Any] | None]:
    row = (
        await session.scalars(
            select(AnalysisResultRow).where(AnalysisResultRow.artifact_id == artifact_id, AnalysisResultRow.analyzer == analyzer, AnalysisResultRow.status == "complete")
        )
    ).first()
    if row is None:
        return None, None
    return row, await asyncio.to_thread(cache.get, row.cache_key)


async def build_report(
    session: AsyncSession,
    cache: AnalysisCache,
    project_id: str,
    *,
    tools: list[dict[str, Any]],
    sections: set[str] | None = None,
    limits: Limits | None = None,
) -> dict[str, Any]:
    limits = limits or Limits()
    want = set(SECTIONS) if not sections else sections & set(SECTIONS)
    project = await session.get(ProjectRow, project_id)
    if project is None:
        raise LookupError(project_id)
    root = await session.get(ArtifactRow, project.firmware_artifact_id) if project.firmware_artifact_id else None
    report: dict[str, Any] = {
        "report": {"generator": "Firmware Playground", "generator_version": __version__, "format_version": 1, "generated_at": now_ms(), "sections": [s for s in SECTIONS if s in want]},
        "project": {"id": project.id, "name": project.name, "description": project.description, "created_at": project.created_at},
    }
    artifacts = (await session.scalars(select(ArtifactRow).where(ArtifactRow.project_id == project_id).order_by(ArtifactRow.path, ArtifactRow.id))).all()
    by_id = {a.id: a for a in artifacts}

    if "firmware" in want:
        report["firmware"] = None if root is None else {
            "name": root.name, "size": root.size, "mime": root.mime, "entropy": root.entropy, "architecture": root.architecture,
            "detection": root.detection, "md5": root.md5, "sha1": root.sha1, "sha256": root.sha256,
            "detected": (root.details or {}).get("detected") or [], "summary": (root.details or {}).get("summary") or {},
            "analysis_status": root.analysis_status, "uploaded_at": root.created_at,
        }  # fmt: skip

    if "structures" in want:
        layout = ((root.details or {}).get("layout") if root else None) or {}
        regions = [
            {"offset": r.get("offset"), "size": r.get("size"), "kind": r.get("kind"), "label": r.get("label"), "description": r.get("description")}
            for r in layout.get("regions") or []
        ]
        report["structures"] = {"architecture": layout.get("architecture"), "detected": layout.get("detected") or [], "regions": regions}

    if "filesystems" in want:
        children: Counter[str] = Counter(a.parent_id for a in artifacts if a.parent_id)
        containers = [a for a in artifacts if a.file_type in ("FILESYSTEM", "ARCHIVE")]
        # Files per container: walk down through directories only.
        kids: dict[str, list[ArtifactRow]] = {}
        for a in artifacts:
            if a.parent_id:
                kids.setdefault(a.parent_id, []).append(a)

        def count_files(container_id: str) -> int:
            total, stack = 0, list(kids.get(container_id, []))
            while stack:
                n = stack.pop()
                if n.kind == "directory":
                    stack.extend(kids.get(n.id, []))
                else:
                    total += 1
            return total

        report["filesystems"] = [
            {"id": c.id, "name": c.name, "path": c.path, "type": c.file_type, "detection": c.detection, "offset": c.offset, "size": c.size,
             "sha256": c.sha256, "entries": children.get(c.id, 0), "files": count_files(c.id)}
            for c in containers
        ]  # fmt: skip

    if "files" in want:
        files = [a for a in artifacts if a.kind not in ("directory", "firmware")]
        report["files"] = {
            "by_type": dict(Counter(a.file_type or "UNKNOWN" for a in files).most_common()),
            "by_kind": dict(Counter(a.kind for a in artifacts).most_common()),
            "total_bytes": sum(a.size or 0 for a in files if a.storage_path),
            "list": _capped(
                [{"id": a.id, "path": a.path, "kind": a.kind, "type": a.file_type, "size": a.size, "sha256": a.sha256} for a in files if a.storage_path],
                limits.files,
            ),
        }

    if "executables" in want or "dependencies" in want:
        elves = [a for a in artifacts if a.file_type == "ELF"]
        rows = (
            await session.scalars(
                select(AnalysisResultRow).where(AnalysisResultRow.project_id == project_id, AnalysisResultRow.analyzer == "elf-analyzer", AnalysisResultRow.status == "complete")
            )
        ).all()
        elf_rows = {r.artifact_id: r for r in rows}
        execs = []
        for a in elves[: limits.executables]:
            r = elf_rows.get(a.id)
            body = await asyncio.to_thread(cache.get, r.cache_key) if r else None
            body = body or {}
            sec = body.get("security") or {}
            execs.append({
                "id": a.id, "path": a.path, "size": a.size, "architecture": a.architecture, "sha256": a.sha256,
                "type": body.get("type"), "interpreter": body.get("interpreter"), "stripped": body.get("stripped"),
                "nx": sec.get("nx"), "pie": sec.get("pie"), "relro": sec.get("relro"), "canary": sec.get("canary"), "fortify": sec.get("fortify"),
                "needed": (body.get("dependencies") or [])[:64], "analyzed": r is not None,
            })  # fmt: skip
        if "executables" in want:
            report["executables"] = _capped(execs, limits.executables, len(elves))

    if "architectures" in want:
        report["architectures"] = dict(Counter(a.architecture for a in artifacts if a.architecture).most_common())

    if "dependencies" in want:
        src, dst = aliased(ArtifactRow), aliased(ArtifactRow)
        edges = (
            await session.execute(
                select(src.path, dst.path, ArtifactRelationshipRow.details)
                .join(src, ArtifactRelationshipRow.source_id == src.id)
                .join(dst, ArtifactRelationshipRow.target_id == dst.id)
                .where(ArtifactRelationshipRow.project_id == project_id, ArtifactRelationshipRow.kind == "DEPENDS_ON")
                .order_by(src.path, dst.path)
            )
        ).all()
        resolved = [{"from": s, "to": d, "library": (det or {}).get("library") or d.rsplit("/", 1)[-1]} for s, d, det in edges]
        found_libs = {r["library"] for r in resolved}
        needed = Counter(lib for e in execs for lib in e["needed"])
        report["dependencies"] = {
            "edges": _capped(resolved, limits.dependencies),
            "libraries": [{"name": lib, "used_by": n, "found": lib in found_libs} for lib, n in needed.most_common(limits.dependencies)],
        }

    if "strings" in want:
        section: dict[str, Any] = {"counts": {}, "notable": []}
        if root is not None:
            row, body = await _result(session, cache, root.id, "strings")
            if row is not None and body:
                section["counts"] = body.get("counts") or {}
                section["total"] = body.get("total")
        notable = (
            await session.execute(
                select(FindingRow.severity, FindingRow.title, FindingRow.value, FindingRow.artifact_id)
                .where(FindingRow.project_id == project_id, FindingRow.source == "strings")
                .order_by(FindingRow.id)
            )
        ).all()
        notable_sorted = sorted(notable, key=lambda f: SEVERITY_ORDER.get(f[0], 9))
        section["notable"] = _capped(
            [{"severity": s, "title": t, "value": v, "path": by_id[a].path if a in by_id else None} for s, t, v, a in notable_sorted], limits.strings
        )
        report["strings"] = section

    if "findings" in want or "yara" in want:
        total = await session.scalar(select(func.count()).select_from(FindingRow).where(FindingRow.project_id == project_id)) or 0
        counts = dict((await session.execute(select(FindingRow.severity, func.count()).where(FindingRow.project_id == project_id).group_by(FindingRow.severity))).all())
        sources = dict((await session.execute(select(FindingRow.source, func.count()).where(FindingRow.project_id == project_id).group_by(FindingRow.source))).all())
        order = case(SEVERITY_ORDER, value=FindingRow.severity, else_=9)
        rows = (
            await session.scalars(select(FindingRow).where(FindingRow.project_id == project_id).order_by(order, FindingRow.source, FindingRow.id).limit(limits.findings))
        ).all()

        def finding(f: FindingRow) -> dict[str, Any]:
            a = by_id.get(f.artifact_id)
            return {"severity": f.severity, "source": f.source, "category": f.category, "title": f.title, "description": f.description,
                    "value": f.value, "path": a.path if a else None, "artifact_id": f.artifact_id, "offset": f.offset}  # fmt: skip

        if "findings" in want:
            report["findings"] = {"by_severity": counts, "by_source": sources, **_capped([finding(f) for f in rows], limits.findings, total)}
        if "yara" in want:
            yrows = (await session.scalars(select(FindingRow).where(FindingRow.project_id == project_id, FindingRow.source == "yara").order_by(FindingRow.id).limit(limits.findings))).all()
            rules = Counter((f.details or {}).get("rule") or f.category.removeprefix("yara:") for f in yrows)
            report["yara"] = {"rules": dict(rules.most_common()), **_capped([finding(f) for f in yrows], limits.findings, sources.get("yara", 0))}

    if "entropy" in want:
        section = {"overall": None, "window": None, "regions": _capped([], limits.entropy_regions)}
        if root is not None:
            row, body = await _result(session, cache, root.id, "entropy")
            if body:
                regions = [{"offset": r.get("offset"), "size": r.get("size"), "class": r.get("class"), "mean": r.get("mean"), "max": r.get("max")} for r in body.get("regions") or []]
                section = {"overall": body.get("overall"), "window": body.get("window"), "regions": _capped(regions, limits.entropy_regions)}
        report["entropy"] = section

    if "components" in want or "vulnerabilities" in want:
        inv = await session.get(InventoryRow, project_id)
        comps = (await session.scalars(select(ComponentRow).where(ComponentRow.project_id == project_id).order_by(ComponentRow.name, ComponentRow.version))).all()
        links = (
            await session.execute(
                select(ComponentVulnerabilityRow, VulnerabilityRow)
                .join(VulnerabilityRow, ComponentVulnerabilityRow.vulnerability_id == VulnerabilityRow.id)
                .where(ComponentVulnerabilityRow.project_id == project_id)
            )
        ).all()
        per_component = Counter(link.component_id for link, _ in links)
        comp_by_id = {c.id: c for c in comps}
        if "components" in want:
            report["components"] = {
                "built_at": inv.built_at if inv else None,
                "matched_at": inv.matched_at if inv else None,
                **_capped(
                    [{"id": c.id, "name": c.name, "version": c.version, "kind": c.kind, "confidence": c.confidence, "cpe": c.cpe, "purl": c.purl,
                      "licenses": c.licenses, "paths": sorted({e.get("path") for e in c.evidence or [] if e.get("path")})[:10],
                      "methods": (c.details or {}).get("methods") or [], "vulnerabilities": per_component.get(c.id, 0)} for c in comps],  # fmt: skip
                    limits.components,
                ),
            }
        if "vulnerabilities" in want:
            items = []
            for link, v in links:
                c = comp_by_id.get(link.component_id)
                items.append({"cve": v.cve_id, "severity": v.severity, "score": v.score, "vector": v.vector, "summary": v.summary, "published": v.published,
                              "cwes": v.cwes, "component": c.name if c else None, "version": c.version if c else None, "range": link.matched_range,
                              "references": (v.references or [])[:3]})  # fmt: skip
            items.sort(key=lambda x: (CVSS_ORDER.get((x["severity"] or "").upper(), 9), -(x["score"] or 0), x["cve"]))
            report["vulnerabilities"] = {
                "by_severity": dict(Counter((x["severity"] or "UNKNOWN") for x in items).most_common()),
                "feeds": (inv.summary or {}).get("feeds", 0) if inv else 0,
                **_capped(items, limits.vulnerabilities),
            }

    if "jobs" in want:
        jobs = (await session.scalars(select(JobRow).where(JobRow.project_id == project_id).order_by(JobRow.created_at.desc()).limit(limits.jobs))).all()
        total = await session.scalar(select(func.count()).select_from(JobRow).where(JobRow.project_id == project_id)) or 0
        report["jobs"] = _capped(
            [{"id": j.id, "tool": j.tool, "status": j.status, "created_at": j.created_at, "started_at": j.started_at, "ended_at": j.ended_at,
              "seconds": round((j.ended_at - j.started_at) / 1000, 1) if j.ended_at and j.started_at else None,
              "output": j.output, "error": j.error, "artifact": by_id[j.artifact_id].path if j.artifact_id in by_id else None} for j in jobs],  # fmt: skip
            limits.jobs,
            total,
        )

    if "tools" in want:
        used = (
            await session.execute(
                select(AnalysisResultRow.analyzer, AnalysisResultRow.analyzer_version, AnalysisResultRow.tool_version, func.count())
                .where(AnalysisResultRow.project_id == project_id)
                .group_by(AnalysisResultRow.analyzer, AnalysisResultRow.analyzer_version, AnalysisResultRow.tool_version)
                .order_by(AnalysisResultRow.analyzer)
            )
        ).all()
        report["tools"] = {
            "installed": tools,
            "analyzers_used": [{"analyzer": a, "version": v, "tools": t, "results": n} for a, v, t, n in used],
        }
    return report
