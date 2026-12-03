"""Phase 6 comparison jobs (spec section 23).

`compare-firmware` compares the firmware of two projects: the base (older)
and the target (newer). It runs on the target project's job feed and:

1. pairs the two artifact trees into a filesystem diff (app/compare/filesystem.py);
2. diffs the two images byte by byte in the sandbox (binary-diff);
3. diffs the functions of modified executables (function-fingerprints, then
   function-diff, both in the sandbox), running Capstone first where a binary
   has no code-analysis result yet;
4. compares strings, configuration, ELF properties, web endpoints, findings,
   layout and hashes from the stored analysis results (app/compare/analysis.py).

`compare-files` diffs one pair of files on demand (any file of the base project
against any file of the target): binary regions, a text diff, and functions
when both are executables.

Caching follows the analyzers (spec section 51). Every sandboxed step is
cached by its content hashes, analyzer version, tool versions and
configuration, so re-running a comparison or comparing the same binary in
another comparison reuses the work. The comparison result itself is stored
under a digest of every input (artifact ids and hashes of both trees, the
result keys it read, the engine version and the configuration).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis import registry
from app.analysis.sandbox import Task, TaskOutcome, run_tasks
from app.compare import ENGINE_VERSION
from app.compare import analysis as cmp
from app.compare.filesystem import Tree, diff_trees, load_tree
from app.config import Settings
from app.db.models import AnalysisResultRow, ArtifactRow, ComparisonRow, FindingRow, JobRow, ProjectRow
from app.ids import now_ms
from app.jobs.analysis import AnalysisService, WorkItem
from app.jobs.discovery import clean
from app.jobs.runner import DISCOVERY_TOOL, HASH_TOOL, JobContext, JobFailed, JobRunner

COMPARE_TOOL = "compare-firmware"
COMPARE_PAIR_TOOL = "compare-files"
CODE_ANALYZERS = ("ghidra", "disassembly")
COMPARED_ANALYZERS = ("strings", "config-analyzer", "elf-analyzer", "web-analyzer", "yara", *CODE_ANALYZERS)
MAX_ELF_ROWS = 500
ROOT_KEY = "<firmware>"


class ComparisonBusy(Exception):
    """A run was asked for while one is already queued or running."""


@dataclass
class HiddenItem:
    """One sandboxed comparison step: a hidden analyzer run on an input file, cached under `key`."""

    key: str
    analyzer: registry.Analyzer
    input: Path
    config: dict[str, Any]
    resources: dict[str, Any] = field(default_factory=dict)
    label: str = ""


@dataclass
class Side:
    project: ProjectRow
    firmware: ArtifactRow
    tree: Tree | None = None
    # (artifact_id, analyzer) -> complete result row
    results: dict[tuple[str, str], AnalysisResultRow] = field(default_factory=dict)


def pair_id(a: str, b: str) -> str:
    return f"{a}:{b}"


def entry_key(entry: dict[str, Any]) -> str:
    return f"{entry['container']}::{entry['path']}"


class ComparisonService:
    def __init__(self, settings: Settings, runner: JobRunner, analysis: AnalysisService) -> None:
        self.settings = settings
        self.runner = runner
        self.analysis = analysis
        self.cache = analysis.cache
        runner.handlers[COMPARE_TOOL] = self.run_comparison
        runner.handlers[COMPARE_PAIR_TOOL] = self.run_pair
        runner.keep_artifact_status |= {COMPARE_TOOL, COMPARE_PAIR_TOOL}

    # --- Keys -------------------------------------------------------------------------------------

    @staticmethod
    def binary_key(sha_a: str, sha_b: str) -> tuple[str, dict[str, Any]]:
        analyzer = registry.ANALYZERS["binary-diff"]
        config = {"other_sha256": sha_b, "text": True}
        return registry.cache_key(sha_a, analyzer, config), config

    @staticmethod
    def fingerprint_key(sha: str, code: AnalysisResultRow) -> tuple[str, dict[str, Any]]:
        analyzer = registry.ANALYZERS["function-fingerprints"]
        cfg = code.config or {}
        config = {"code_key": code.cache_key, "arch": cfg.get("arch", "auto"), "base_address": int(cfg.get("base_address") or 0)}
        return registry.cache_key(sha, analyzer, config), config

    @staticmethod
    def function_diff_key(fp_a: str, fp_b: str) -> tuple[str, dict[str, Any]]:
        analyzer = registry.ANALYZERS["function-diff"]
        config = {"a": fp_a, "b": fp_b}
        return registry.cache_key(hashlib.sha256(f"{fp_a}|{fp_b}".encode()).hexdigest(), analyzer, config), config

    # --- Starting ------------------------------------------------------------------------------------

    async def start(self, comparison_id: str, *, force: bool = False, claim: bool = False) -> JobRow:
        """Queue a comparison run. With ``claim``, refuse (``ComparisonBusy``) when one is already queued or running."""
        async with self.runner.sessions() as session:
            row = await session.get(ComparisonRow, comparison_id)
            if row is None:
                raise ValueError("comparison not found")
            target = await session.get(ProjectRow, row.target_project_id)
            if target is None or not target.firmware_artifact_id:
                raise ValueError("the target project has no firmware")
            firmware_id = target.firmware_artifact_id
            if claim:
                # Atomic check-and-set, so two concurrent re-runs cannot both start a job.
                claimed = await session.execute(
                    update(ComparisonRow)
                    .where(ComparisonRow.id == comparison_id, ComparisonRow.status.notin_(("queued", "running")))
                    .values(status="queued", error=None)
                )
                await session.commit()
                if claimed.rowcount == 0:
                    raise ComparisonBusy("the comparison is already running")
        job = await self.runner.enqueue(row.target_project_id, firmware_id, COMPARE_TOOL, {"comparison_id": comparison_id, "force": force})
        async with self.runner.sessions() as session:
            row = (await session.scalars(select(ComparisonRow).where(ComparisonRow.id == comparison_id).with_for_update())).first()
            # The handler records its own job id when it starts; if it already has, it owns the status now.
            if row is not None and row.job_id != job.id:
                row.status, row.job_id, row.error = "queued", job.id, None
            await session.commit()
        return job

    async def start_pair(self, comparison_id: str, a_id: str, b_id: str, *, force: bool = False) -> JobRow:
        async with self.runner.sessions() as session:
            row = await session.get(ComparisonRow, comparison_id)
            if row is None:
                raise ValueError("comparison not found")
        job = await self.runner.enqueue(row.target_project_id, b_id, COMPARE_PAIR_TOOL, {"comparison_id": comparison_id, "a": a_id, "b": b_id, "force": force})
        await self._set_pair(comparison_id, pair_id(a_id, b_id), {"status": "queued", "job_id": job.id, "error": None}, unless_job=job.id)
        return job

    # --- Handlers ------------------------------------------------------------------------------------

    async def run_comparison(self, context: JobContext, _artifact: ArtifactRow) -> str:
        comparison_id = str(context.params.get("comparison_id") or "")
        force = bool(context.params.get("force"))
        async with self.runner.sessions() as session:
            row = await session.get(ComparisonRow, comparison_id)
            if row is None:
                raise JobFailed("the comparison no longer exists")
            row.status, row.started_at, row.ended_at, row.error, row.job_id = "running", now_ms(), None, None, context.job_id
            await session.commit()
            base_id, target_id = row.base_project_id, row.target_project_id
        try:
            summary = await self._compare(context, comparison_id, base_id, target_id, force=force)
        except JobFailed as exc:
            await self._finish(comparison_id, error=str(exc))
            raise
        except Exception as exc:
            await self._finish(comparison_id, error=f"internal error: {type(exc).__name__}")
            raise
        s = summary
        similarity = f" Image similarity {s['similarity'] * 100:.1f}%." if s.get("similarity") is not None else ""
        cached = " (unchanged inputs: stored result reused)" if s.get("cached") else ""
        return (
            f"Files: +{s['files_added']} -{s['files_removed']} ~{s['files_modified']}. "
            f"Functions: +{s['functions_added']} -{s['functions_removed']} ~{s['functions_modified']} in {s['binaries_compared']} binaries."
            f"{similarity}{cached}"
        )

    async def _finish(self, comparison_id: str, *, error: str | None = None, **values: Any) -> None:
        async with self.runner.sessions() as session:
            # Locked, because pair jobs merge into ``pairs`` at the same time.
            row = (await session.scalars(select(ComparisonRow).where(ComparisonRow.id == comparison_id).with_for_update())).first()
            if row is None:
                return
            row.status = "failed" if error else "complete"
            row.error = error
            row.ended_at = now_ms()
            for k, v in values.items():
                if k == "pairs":
                    # Pairs compared on demand earlier stay; the automatic ones are replaced.
                    v = {**(row.pairs or {}), **v}
                setattr(row, k, v)
            await session.commit()

    async def _load_side(self, session: AsyncSession, project_id: str) -> Side:
        project = await session.get(ProjectRow, project_id)
        if project is None:
            raise JobFailed("a project of this comparison no longer exists")
        firmware = await session.get(ArtifactRow, project.firmware_artifact_id) if project.firmware_artifact_id else None
        if firmware is None or not firmware.sha256 or not firmware.storage_path:
            raise JobFailed(f"{project.name} has no hashed firmware image yet")
        active = (
            await session.scalars(
                select(JobRow.tool).where(JobRow.project_id == project_id, JobRow.tool.in_((HASH_TOOL, DISCOVERY_TOOL)), JobRow.status.in_(("queued", "running")))
            )
        ).first()
        if active:
            raise JobFailed(f"discovery is still running on {project.name}; compare again when it finishes")
        side = Side(project, firmware)
        side.tree = await load_tree(session, project_id, firmware.id)
        rows = (
            await session.scalars(
                select(AnalysisResultRow).where(
                    AnalysisResultRow.project_id == project_id, AnalysisResultRow.status == "complete", AnalysisResultRow.analyzer.in_(COMPARED_ANALYZERS)
                )
            )
        ).all()
        side.results = {(r.artifact_id, r.analyzer): r for r in rows}
        return side

    async def _compare(self, context: JobContext, comparison_id: str, base_id: str, target_id: str, *, force: bool) -> dict[str, Any]:
        async with self.runner.sessions() as session:
            a = await self._load_side(session, base_id)
            b = await self._load_side(session, target_id)
            findings_a = await self._findings(session, base_id)
            findings_b = await self._findings(session, target_id)
        assert a.tree is not None and b.tree is not None
        context.log(f"Comparing {a.project.name} ({a.firmware.name}) with {b.project.name} ({b.firmware.name})")
        config = {"max_binaries": self.settings.compare_max_binaries, "max_file_bytes": self.settings.compare_max_file_bytes}
        inputs = self._inputs(a, b, config)
        result_key = hashlib.sha256(f"comparison|{ENGINE_VERSION}|{inputs}".encode()).hexdigest()
        if not force:
            stored = await asyncio.to_thread(self.cache.get, result_key)
            if stored and isinstance(stored.get("summary"), dict):
                context.log("Nothing changed in either project since this comparison last ran; reusing its result")
                pairs = {pair_id(r["a_id"], r["b_id"]): {k: r.get(k) for k in ("status", "functions_key", "error", "provider", "counts")}
                         for r in (stored.get("functions") or {}).get("binaries") or []}  # fmt: skip
                await self._finish(comparison_id, summary=stored["summary"], result_key=result_key, inputs_digest=inputs, cached=True,
                                   engine_version=ENGINE_VERSION, config=config, pairs=pairs)  # fmt: skip
                return {**stored["summary"], "cached": True}
        fs = await asyncio.to_thread(diff_trees, a.tree, b.tree)
        context.log(f"Filesystem: +{fs['files']['added']} -{fs['files']['removed']} ~{fs['files']['modified']} files")
        context.report(0.1)
        notes: list[str] = []

        # Firmware image: hashes, layout, binary diff.
        image = await self._binary_pairs(context, [(a.project.id, a.firmware, b.project.id, b.firmware)], force=force)
        image_diff = image.get(pair_id(a.firmware.id, b.firmware.id)) or {}
        if image_diff.get("error"):
            notes.append(f"Binary diff of the images failed: {image_diff['error']}")
        context.report(0.3)

        # Executables: function diff of modified ELF pairs, then ELF properties.
        elf_pairs = [e for e in fs["entries"] if e["status"] == "modified" and e["type_a"] == "ELF" and e["type_b"] == "ELF" and e["sha256_a"] != e["sha256_b"]]
        skipped = max(0, len(elf_pairs) - self.settings.compare_max_binaries)
        if skipped:
            notes.append(f"Functions were compared in the first {self.settings.compare_max_binaries} modified executables; "
                         f"{skipped} more can be compared one at a time from the Files view (FP_COMPARE_MAX_BINARIES).")  # fmt: skip
        selected = elf_pairs[: self.settings.compare_max_binaries]
        binaries = await self._function_pairs(context, a, b, [(e["a_id"], e["b_id"]) for e in selected], force=force, progress=(0.3, 0.85))
        function_rows = []
        for e in selected:
            info = binaries.get(pair_id(e["a_id"], e["b_id"])) or {}
            function_rows.append({"path": e["path"], "container": e["container"], "a_id": e["a_id"], "b_id": e["b_id"], **info})

        # Analysis comparison.
        context.log("Comparing strings, configuration, executables, web endpoints and findings")
        analysis = await self._analysis(a, b, fs, findings_a, findings_b)
        context.report(0.95)

        totals = {"modified": 0, "added": 0, "removed": 0, "unchanged": 0}
        for row in function_rows:
            for k in totals:
                totals[k] += (row.get("counts") or {}).get(k, 0)
        stats = image_diff.get("summary") or {}
        summary = {
            "identical": a.firmware.sha256 == b.firmware.sha256,
            "similarity": stats.get("similarity"),
            "changed_regions": stats.get("changed_regions"),
            "files_added": fs["files"]["added"],
            "files_removed": fs["files"]["removed"],
            "files_modified": fs["files"]["modified"],
            "files_moved": sum(1 for e in fs["entries"] if e["status"] == "moved"),
            "binaries_compared": sum(1 for r in function_rows if r.get("status") == "complete"),
            "binaries_modified": len(elf_pairs),
            "functions_added": totals["added"],
            "functions_removed": totals["removed"],
            "functions_modified": totals["modified"],
            "strings_added": analysis["strings"].get("added_count"),
            "strings_removed": analysis["strings"].get("removed_count"),
            "config_files_changed": len(analysis["config"]),
            "findings_new": analysis["findings"]["new_count"],
            "findings_resolved": analysis["findings"]["resolved_count"],
            "new_critical": analysis["findings"]["new_by_severity"].get("CRITICAL", 0),
            "hardening_weakened": sum(1 for e in analysis["elf"] if e.get("weakened")),
        }
        result = {
            "engine_version": ENGINE_VERSION,
            "config": config,
            "inputs": {"base_firmware_sha256": a.firmware.sha256, "target_firmware_sha256": b.firmware.sha256, "digest": inputs},
            "base": {"project_id": a.project.id, "project": a.project.name, "firmware_id": a.firmware.id, "firmware": a.firmware.name},
            "target": {"project_id": b.project.id, "project": b.project.name, "firmware_id": b.firmware.id, "firmware": b.firmware.name},
            "summary": summary,
            "firmware": {
                "hashes": cmp.compare_hashes(self._fw(a.firmware), self._fw(b.firmware)),
                "layout": cmp.compare_layout((a.firmware.details or {}).get("layout"), (b.firmware.details or {}).get("layout")),
                "binary": image_diff,
            },
            "filesystem": fs,
            "functions": {"binaries": function_rows, "skipped": skipped, "candidates": len(elf_pairs)},
            **analysis,
            "notes": notes,
        }
        data = json.dumps(clean(result), separators=(",", ":"), allow_nan=False).encode()
        if self.cache.has(result_key):
            await asyncio.to_thread(self._replace, result_key, data)
        else:
            await asyncio.to_thread(self.cache.put_raw, result_key, data)
        pairs = {pair_id(r["a_id"], r["b_id"]): {k: r.get(k) for k in ("status", "functions_key", "error", "provider", "counts")} for r in function_rows}
        await self._finish(comparison_id, summary=clean(summary), result_key=result_key, inputs_digest=inputs, cached=False, engine_version=ENGINE_VERSION,
                           config=config, pairs=pairs)  # fmt: skip
        return summary

    def _replace(self, key: str, data: bytes) -> None:
        """A forced re-run stores its fresh result in place of the old one."""
        self.cache.drop(key)
        self.cache.put_raw(key, data)

    @staticmethod
    def _fw(row: ArtifactRow) -> dict[str, Any]:
        return {k: getattr(row, k) for k in ("name", "size", "md5", "sha1", "sha256", "entropy", "mime", "architecture", "detection")}

    @staticmethod
    def _inputs(a: Side, b: Side, config: dict[str, Any]) -> str:
        assert a.tree is not None and b.tree is not None
        material = {
            "engine": ENGINE_VERSION,
            "config": config,
            "a": sorted((n.id, n.sha256 or "", n.path, n.kind, json.dumps(n.details.get("mode"))) for n in a.tree.nodes.values()),
            "b": sorted((n.id, n.sha256 or "", n.path, n.kind, json.dumps(n.details.get("mode"))) for n in b.tree.nodes.values()),
            "ra": sorted(f"{k[0]}:{k[1]}:{r.cache_key}" for k, r in a.results.items()),
            "rb": sorted(f"{k[0]}:{k[1]}:{r.cache_key}" for k, r in b.results.items()),
        }
        return hashlib.sha256(json.dumps(material, separators=(",", ":")).encode()).hexdigest()

    @staticmethod
    async def _findings(session: AsyncSession, project_id: str) -> list[dict[str, Any]]:
        rows = (
            await session.execute(
                select(FindingRow.artifact_id, FindingRow.source, FindingRow.severity, FindingRow.category, FindingRow.title, FindingRow.value,
                       FindingRow.location).where(FindingRow.project_id == project_id)  # fmt: skip
            )
        ).all()
        return [{"artifact_id": r[0], "source": r[1], "severity": r[2], "category": r[3], "title": r[4], "value": r[5], "location": r[6] or {}} for r in rows]

    # --- Analysis comparison ---------------------------------------------------------------------------

    async def _result(self, side: Side, artifact_id: str | None, analyzer: str) -> dict[str, Any] | None:
        if not artifact_id:
            return None
        row = side.results.get((artifact_id, analyzer))
        if row is None:
            return None
        return await asyncio.to_thread(self.cache.get, row.cache_key)

    async def _analysis(self, a: Side, b: Side, fs: dict[str, Any], findings_a: list[dict[str, Any]], findings_b: list[dict[str, Any]]) -> dict[str, Any]:
        strings = cmp.compare_strings(await self._result(a, a.firmware.id, "strings"), await self._result(b, b.firmware.id, "strings"))
        config: list[dict[str, Any]] = []
        root = cmp.compare_config(ROOT_KEY, "", await self._result(a, a.firmware.id, "config-analyzer"), await self._result(b, b.firmware.id, "config-analyzer"))
        if root:
            config.append(root)
        elf: list[dict[str, Any]] = []
        web: list[dict[str, Any]] = []
        keys: dict[str, str] = {a.firmware.id: ROOT_KEY, b.firmware.id: ROOT_KEY}
        for e in fs["entries"]:
            k = entry_key(e)
            if e["a_id"]:
                keys[e["a_id"]] = k
            if e["b_id"]:
                keys[e["b_id"]] = k
            if e["status"] == "unchanged" and e["sha256_a"] == e["sha256_b"]:
                continue
            has_a = bool(e["a_id"] and (e["a_id"], "config-analyzer") in a.results)
            has_b = bool(e["b_id"] and (e["b_id"], "config-analyzer") in b.results)
            if (has_a or has_b) and e["status"] != "metadata":
                change = cmp.compare_config(e["path"], e["container"], await self._result(a, e["a_id"], "config-analyzer"), await self._result(b, e["b_id"], "config-analyzer"))
                if change:
                    config.append(change)
            if "ELF" in (e["type_a"], e["type_b"]) and e["status"] in ("added", "removed", "modified", "moved") and len(elf) < MAX_ELF_ROWS:
                change = cmp.compare_elf(e["path"], e["container"], e["status"], await self._result(a, e["a_id"], "elf-analyzer"), await self._result(b, e["b_id"], "elf-analyzer"))
                if change:
                    elf.append(change)
        for e in fs["entries"]:
            if (e["a_id"] and (e["a_id"], "web-analyzer") in a.results) or (e["b_id"] and (e["b_id"], "web-analyzer") in b.results):
                change = cmp.compare_web(e["path"], e["container"], await self._result(a, e["a_id"], "web-analyzer"), await self._result(b, e["b_id"], "web-analyzer"))
                if change:
                    web.append(change)
        if (a.firmware.id, "web-analyzer") in a.results or (b.firmware.id, "web-analyzer") in b.results:
            change = cmp.compare_web(ROOT_KEY, "", await self._result(a, a.firmware.id, "web-analyzer"), await self._result(b, b.firmware.id, "web-analyzer"))
            if change:
                web.append(change)
        paths = {e_id: e for e in fs["entries"] for e_id in (e["a_id"], e["b_id"]) if e_id}

        def keyed(items: list[dict[str, Any]], side: str) -> list[dict[str, Any]]:
            out = []
            for f in items:
                key = keys.get(f["artifact_id"], f"?{f['artifact_id']}")
                entry = paths.get(f["artifact_id"])
                path = ROOT_KEY if key == ROOT_KEY else (entry["path"] if entry else "?")
                out.append({**f, "key": key, "path": path, "container": entry["container"] if entry else "", "side": side})
            return out

        findings = cmp.compare_findings(keyed(findings_a, "a"), keyed(findings_b, "b"))
        config.sort(key=lambda c: (c["container"], c["path"]))
        return {"strings": strings, "config": config, "elf": elf, "web": web, "findings": findings}

    # --- Sandboxed steps ------------------------------------------------------------------------------

    async def _run_hidden(self, context: JobContext, items: list[HiddenItem], *, force: bool = False) -> dict[str, str | None]:
        """Runs hidden analyzers in the sandbox, caching each result. Returns key -> error (None when it worked)."""
        out: dict[str, str | None] = {}
        todo: dict[str, HiddenItem] = {}
        for item in items:
            if not force and self.cache.has(item.key):
                out[item.key] = None
            else:
                todo[item.key] = item
        if not todo:
            return out
        work = Path(tempfile.mkdtemp(prefix="compare-", dir=self.runner.files.project_dir(context.project_id)))
        try:
            tasks = [Task(k, i.analyzer.name, i.input, i.config, i.resources) for k, i in todo.items()]

            def on_done(outcome: TaskOutcome) -> None:
                if not outcome.ok:
                    context.log(f"{todo[outcome.id].analyzer.title} failed on {todo[outcome.id].label}: {outcome.error}")

            outcomes = await asyncio.to_thread(run_tasks, tasks, work, self.analysis.limits, on_task_done=on_done)
            for key, outcome in outcomes.items():
                if outcome.ok and outcome.output is not None:
                    try:
                        data = await asyncio.to_thread(outcome.output.read_bytes)
                        json.loads(data)
                        if force and self.cache.has(key):
                            await asyncio.to_thread(self._replace, key, data)
                        else:
                            await asyncio.to_thread(self.cache.put_raw, key, data)
                        out[key] = None
                    except Exception as exc:
                        out[key] = f"unreadable result: {type(exc).__name__}"
                else:
                    out[key] = outcome.error or "failed"
        finally:
            await asyncio.to_thread(shutil.rmtree, work, True)
        return out

    async def _binary_pairs(self, context: JobContext, pairs: list[tuple[str, ArtifactRow, str, ArtifactRow]], *, force: bool = False) -> dict[str, dict[str, Any]]:
        """Binary diffs of (project A, artifact A, project B, artifact B) pairs. Returns pair id -> {binary_key, summary, error}."""
        files = self.runner.files
        out: dict[str, dict[str, Any]] = {}
        items = []
        analyzer = registry.ANALYZERS["binary-diff"]
        for pa, xa, pb, xb in pairs:
            pid = pair_id(xa.id, xb.id)
            if not (xa.storage_path and xb.storage_path and xa.sha256 and xb.sha256):
                out[pid] = {"error": "one of the two has no content"}
                continue
            limit = self.settings.compare_max_file_bytes
            if (xa.size or 0) > limit or (xb.size or 0) > limit:
                out[pid] = {"error": f"larger than {limit:,} bytes (FP_COMPARE_MAX_FILE_BYTES)"}
                continue
            key, config = self.binary_key(xa.sha256, xb.sha256)
            try:
                path_a, path_b = files.resolve(pa, xa.storage_path), files.resolve(pb, xb.storage_path)
            except ValueError:
                out[pid] = {"error": "stored file is outside its project"}
                continue
            out[pid] = {"binary_key": key}
            items.append(HiddenItem(key, analyzer, path_a, config, {"other": str(path_b)}, label=xb.path))
        if items:
            context.log(f"Binary diff of {len(items)} file pair(s)")
            errors = await self._run_hidden(context, items, force=force)
            for info in out.values():
                key = info.get("binary_key")
                if key and errors.get(key):
                    info["error"] = errors[key]
                elif key:
                    result = await asyncio.to_thread(self.cache.get, key)
                    info["summary"] = {k: (result or {}).get(k) for k in ("size_a", "size_b", "identical", "chunking", "truncated")}
                    info["summary"].update((result or {}).get("stats") or {})
                    info["summary"]["text"] = bool((result or {}).get("text"))
        return out

    async def _code_results(self, context: JobContext, side: Side, artifact_ids: list[str]) -> None:
        """Runs Capstone on executables that have no code-analysis result yet, so their functions can be compared."""
        missing = [i for i in artifact_ids if not any((i, n) in side.results for n in CODE_ANALYZERS)]
        if not missing:
            return
        analyzer = registry.ANALYZERS["disassembly"]
        if not analyzer.available():
            return
        async with self.runner.sessions() as session:
            rows = (await session.scalars(select(ArtifactRow).where(ArtifactRow.id.in_(missing)))).all()
        items = [
            WorkItem(r.id, r.sha256 or "", r.storage_path or "", analyzer, analyzer.clean_config(None), r.file_type, r.architecture)
            for r in rows
            if r.sha256 and r.storage_path
        ]
        if not items:
            return
        context.log(f"Disassembling {len(items)} executable(s) of {side.project.name} first")
        sub = JobContext(context.job_id, side.project.id, items[0].artifact_id, context.tool, {}, self.runner, logs=context.logs)
        await self.analysis.execute(sub, items)
        async with self.runner.sessions() as session:
            fresh = (
                await session.scalars(
                    select(AnalysisResultRow).where(
                        AnalysisResultRow.artifact_id.in_([i.artifact_id for i in items]), AnalysisResultRow.analyzer == "disassembly", AnalysisResultRow.status == "complete"
                    )
                )
            ).all()
        for r in fresh:
            side.results[(r.artifact_id, r.analyzer)] = r

    async def _function_pairs(
        self, context: JobContext, a: Side, b: Side, pairs: list[tuple[str, str]], *, force: bool = False, progress: tuple[float, float] = (0.0, 1.0)
    ) -> dict[str, dict[str, Any]]:
        """Function diffs of ELF pairs. Returns pair id -> {status, provider, functions_key, counts, error}."""
        out: dict[str, dict[str, Any]] = {}
        if not pairs:
            return out
        await self._code_results(context, a, [p[0] for p in pairs])
        await self._code_results(context, b, [p[1] for p in pairs])
        context.report(progress[0] + (progress[1] - progress[0]) * 0.4)
        async with self.runner.sessions() as session:
            ids = [p[0] for p in pairs] + [p[1] for p in pairs]
            rows = {r.id: r for r in (await session.scalars(select(ArtifactRow).where(ArtifactRow.id.in_(ids)))).all()}
        files = self.runner.files
        fp_analyzer = registry.ANALYZERS["function-fingerprints"]
        fingerprints: dict[str, HiddenItem] = {}
        plan: dict[str, tuple[str, str, str]] = {}
        for a_id, b_id in pairs:
            pid = pair_id(a_id, b_id)
            ra, rb = rows.get(a_id), rows.get(b_id)
            if ra is None or rb is None or not ra.sha256 or not rb.sha256 or not ra.storage_path or not rb.storage_path:
                out[pid] = {"status": "failed", "error": "one of the two files is gone or has no content"}
                continue
            both_ghidra = (a_id, "ghidra") in a.results and (b_id, "ghidra") in b.results
            provider = "ghidra" if both_ghidra else "disassembly"
            ca, cb = a.results.get((a_id, provider)), b.results.get((b_id, provider))
            if ca is None or cb is None:
                out[pid] = {"status": "failed", "error": "no code analysis result (Capstone could not disassemble one of them)"}
                continue
            keys = []
            for side_project, row, code in ((a.project.id, ra, ca), (b.project.id, rb, cb)):
                key, config = self.fingerprint_key(row.sha256 or "", code)
                keys.append(key)
                if key not in fingerprints:
                    try:
                        path = files.resolve(side_project, row.storage_path or "")
                    except ValueError:
                        break
                    fingerprints[key] = HiddenItem(key, fp_analyzer, path, config, {"code_result": str(self.cache.path(code.cache_key))}, label=row.path)
            if len(keys) != 2:
                out[pid] = {"status": "failed", "error": "stored file is outside its project"}
                continue
            plan[pid] = (keys[0], keys[1], provider)
        errors = await self._run_hidden(context, list(fingerprints.values()), force=force)
        context.report(progress[0] + (progress[1] - progress[0]) * 0.7)
        diff_analyzer = registry.ANALYZERS["function-diff"]
        diffs: dict[str, HiddenItem] = {}
        for pid, (fa, fb, provider) in plan.items():
            failed = errors.get(fa) or errors.get(fb)
            if failed:
                out[pid] = {"status": "failed", "provider": provider, "error": failed}
                continue
            key, config = self.function_diff_key(fa, fb)
            out[pid] = {"status": "complete", "provider": provider, "functions_key": key}
            diffs[key] = HiddenItem(key, diff_analyzer, self.cache.path(fa), config, {"other": str(self.cache.path(fb))}, label=pid)
        diff_errors = await self._run_hidden(context, list(diffs.values()), force=force)
        for info in out.values():
            key = info.get("functions_key")
            if not key:
                continue
            if diff_errors.get(key):
                info.update(status="failed", error=diff_errors[key])
                continue
            result = await asyncio.to_thread(self.cache.get, key) or {}
            info["counts"] = result.get("counts") or {}
            info["arch"] = result.get("arch")
        context.report(progress[1])
        return out

    # --- One pair on demand ---------------------------------------------------------------------------------

    async def run_pair(self, context: JobContext, _artifact: ArtifactRow) -> str:
        comparison_id = str(context.params.get("comparison_id") or "")
        a_id, b_id = str(context.params.get("a") or ""), str(context.params.get("b") or "")
        force = bool(context.params.get("force"))
        pid = pair_id(a_id, b_id)
        await self._set_pair(comparison_id, pid, {"status": "running", "job_id": context.job_id, "error": None})
        try:
            info = await self._pair(context, comparison_id, a_id, b_id, force=force)
        except JobFailed as exc:
            await self._set_pair(comparison_id, pid, {"status": "failed", "error": str(exc)})
            raise
        except Exception as exc:
            await self._set_pair(comparison_id, pid, {"status": "failed", "error": f"internal error: {type(exc).__name__}"})
            raise
        await self._set_pair(comparison_id, pid, info)
        parts = []
        if info.get("binary_summary"):
            parts.append(f"{info['binary_summary'].get('changed_regions', 0)} changed regions, similarity {(info['binary_summary'].get('similarity') or 0) * 100:.1f}%")
        if info.get("counts"):
            c = info["counts"]
            parts.append(f"functions +{c.get('added', 0)} -{c.get('removed', 0)} ~{c.get('modified', 0)}")
        if info.get("error"):
            parts.append(info["error"])
        return "; ".join(parts) or "Compared"

    async def _pair(self, context: JobContext, comparison_id: str, a_id: str, b_id: str, *, force: bool) -> dict[str, Any]:
        async with self.runner.sessions() as session:
            row = await session.get(ComparisonRow, comparison_id)
            if row is None:
                raise JobFailed("the comparison no longer exists")
            xa, xb = await session.get(ArtifactRow, a_id), await session.get(ArtifactRow, b_id)
            if xa is None or xb is None or xa.project_id != row.base_project_id or xb.project_id != row.target_project_id:
                raise JobFailed("these files do not belong to the two projects of this comparison")
            a = Side(await session.get(ProjectRow, row.base_project_id), xa)  # type: ignore[arg-type]
            b = Side(await session.get(ProjectRow, row.target_project_id), xb)  # type: ignore[arg-type]
            for side, artifact in ((a, xa), (b, xb)):
                results = (
                    await session.scalars(
                        select(AnalysisResultRow).where(AnalysisResultRow.artifact_id == artifact.id, AnalysisResultRow.status == "complete",
                                                        AnalysisResultRow.analyzer.in_(CODE_ANALYZERS))  # fmt: skip
                    )
                ).all()
                side.results = {(r.artifact_id, r.analyzer): r for r in results}
        pid = pair_id(a_id, b_id)
        info: dict[str, Any] = {"status": "complete", "error": None}
        binary = (await self._binary_pairs(context, [(a.project.id, xa, b.project.id, xb)], force=force)).get(pid) or {}
        info["binary_key"] = binary.get("binary_key")
        info["binary_summary"] = binary.get("summary")
        if binary.get("error"):
            info["error"] = f"binary diff: {binary['error']}"
        context.report(0.4)
        if xa.file_type == "ELF" and xb.file_type == "ELF" and xa.sha256 != xb.sha256:
            functions = (await self._function_pairs(context, a, b, [(a_id, b_id)], force=force, progress=(0.4, 1.0))).get(pid) or {}
            info.update(functions_key=functions.get("functions_key"), provider=functions.get("provider"), counts=functions.get("counts"))
            if functions.get("error"):
                info["error"] = "; ".join(filter(None, [info.get("error"), f"function diff: {functions['error']}"]))
        if info.get("error") and not info.get("binary_key") and not info.get("functions_key"):
            info["status"] = "failed"
        return info

    async def _set_pair(self, comparison_id: str, pid: str, values: dict[str, Any], *, unless_job: str | None = None) -> None:
        """Merge ``values`` into one pair's state. ``unless_job`` skips the write once that job has recorded itself."""
        async with self.runner.sessions() as session:
            row = (await session.scalars(select(ComparisonRow).where(ComparisonRow.id == comparison_id).with_for_update())).first()
            if row is None:
                return
            pairs = dict(row.pairs or {})
            if unless_job and (pairs.get(pid) or {}).get("job_id") == unless_job:
                return
            pairs[pid] = clean({**(pairs.get(pid) or {}), **values, "updated_at": now_ms()})
            row.pairs = pairs
            await session.commit()
