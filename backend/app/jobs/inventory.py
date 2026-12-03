"""Phase 9 jobs: the component inventory and vulnerability matching.

`build-inventory` runs after the automatic analysis plan (and on demand). It
runs the `component-scan` analyzer in the sandbox on executables, kernels and
carved images, and on package databases and release files found by path, then
merges the results into the project's components (app/sbom/inventory.py).
Scan results are cached like any other analysis, so a rebuild only scans new
content.

Vulnerability matching is a database step: components with a known product and
a version are compared with the CPE ranges of the imported feeds
(app/sbom/match.py). It runs at the end of each inventory and again for every
project when a feed is imported or deleted, so matches always reflect the
current feeds. Each match is stored and also becomes a finding (source
`vulnerability-matcher`), so it shows in the Findings tab, search and reports.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any

from sqlalchemy import delete, func, insert, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis import registry
from app.analysis.sandbox import AnalysisLimits, Task, run_tasks
from app.config import Settings
from app.db.models import (
    ArtifactRow,
    ComponentRow,
    ComponentVulnerabilityRow,
    FindingRow,
    InventoryRow,
    VulnerabilityRow,
    VulnFeedRow,
    VulnRangeRow,
)
from app.ids import new_id, now_ms
from app.jobs.analysis import AnalysisService, WorkItem, active_analysis
from app.jobs.discovery import clean
from app.jobs.intelligence import Tree
from app.jobs.runner import ANALYZE_FIRMWARE_TOOL, JobContext, JobFailed, JobRunner
from app.sbom.identify import scan_mode_for_path
from app.sbom.inventory import Scan, build_inventory
from app.sbom.match import Range, cpe_keys, finding_severity, match_component

INVENTORY_TOOL = "build-inventory"
MATCH_SOURCE = "vulnerability-matcher"
BINARY_KINDS = ("carved", "stream", "payload", "firmware")
INSERT_BATCH = 1000


class FeedImportError(ValueError):
    pass


class InventoryService:
    def __init__(self, settings: Settings, runner: JobRunner, analysis: AnalysisService) -> None:
        self.settings = settings
        self.runner = runner
        self.analysis = analysis
        self.cache = analysis.cache
        self._match_lock = asyncio.Lock()
        runner.handlers[INVENTORY_TOOL] = self.run_inventory
        runner.keep_artifact_status.add(INVENTORY_TOOL)
        if settings.auto_inventory:
            runner.after_complete.setdefault(ANALYZE_FIRMWARE_TOOL, []).append(self.queue_after_analysis)

    async def queue_after_analysis(self, project_id: str, artifact_id: str) -> None:
        async with self.runner.sessions() as session:
            if await active_analysis(session, project_id, INVENTORY_TOOL):
                return
        await self.runner.enqueue(project_id, artifact_id, INVENTORY_TOOL, {"trigger": "analysis"})

    # --- Inventory --------------------------------------------------------------------------------

    def targets(self, tree: Tree, root_id: str) -> list[tuple[str, str, str, str, str, str | None, str]]:
        """(artifact id, sha256, storage path, mode, virtual path, file type, name) for every file worth scanning."""
        out = []
        limit = self.settings.analysis_auto_max_artifacts
        for n in sorted(tree.nodes.values(), key=lambda n: (n.path, n.id)):
            if not n.storage_path or not n.sha256:
                continue
            mode = scan_mode_for_path(n.path, n.name) if n.kind in ("file", "hardlink") else None
            if mode is None:
                if n.file_type == "ELF" or n.id == root_id:
                    mode = "binary"
                elif n.file_type in ("BINARY", "FIRMWARE", "COMPRESSED") and n.kind in BINARY_KINDS:
                    # Carved and decompressed regions: kernels and bootloaders carry their version strings.
                    mode = "binary"
            if mode is None:
                continue
            out.append((n.id, n.sha256, n.storage_path, mode, n.path, n.file_type, n.name))
            if len(out) >= limit:
                break
        return out

    async def run_inventory(self, context: JobContext, root: ArtifactRow) -> str:
        analyzer = registry.ANALYZERS["component-scan"]
        async with self.runner.sessions() as session:
            tree = await Tree.load(session, context.project_id)
        targets = self.targets(tree, root.id)
        if not targets:
            raise JobFailed("nothing to scan yet: run discovery first")
        items = [WorkItem(t[0], t[1], t[2], analyzer, {"mode": t[3]}, t[5]) for t in targets]
        context.log(f"Component scan: {len(items)} files ({sum(1 for t in targets if t[3] != 'binary')} package databases and release files)")
        stats = await self.analysis.execute(context, items, force=bool(context.params.get("force")))
        scans: list[Scan] = []
        material = []
        for target, item in zip(targets, items, strict=True):
            result = await asyncio.to_thread(self.cache.get, item.key)
            if not result:
                continue
            scans.append(Scan(target[0], target[4], target[6], target[1], result))
            material.append(f"{target[4]}|{target[1]}|{item.key}")
        digest = hashlib.sha256("\n".join(sorted(material)).encode()).hexdigest()
        components = build_inventory(scans)
        now = now_ms()
        async with self.runner.sessions() as session:
            existing = set((await session.scalars(select(ArtifactRow.id).where(ArtifactRow.project_id == context.project_id))).all())
            await session.execute(delete(FindingRow).where(FindingRow.project_id == context.project_id, FindingRow.source == MATCH_SOURCE))
            await session.execute(delete(ComponentRow).where(ComponentRow.project_id == context.project_id))
            rows = []
            for c in components:
                d = c.as_dict()
                primary = d.pop("primary_artifact_id")
                rows.append(clean({"id": new_id("cmp_"), "project_id": context.project_id, "created_at": now, "primary_artifact_id": primary if primary in existing else None, **d}))
            for start in range(0, len(rows), INSERT_BATCH):
                await session.execute(insert(ComponentRow), rows[start : start + INSERT_BATCH])
            summary = {
                "components": len(rows),
                "with_cpe": sum(1 for r in rows if r["cpe"]),
                "scanned": len(items),
                "scan_failed": stats["failed"],
                "by_kind": _count(r["kind"] for r in rows),
            }
            inv = await session.get(InventoryRow, context.project_id)
            if inv is None:
                session.add(InventoryRow(project_id=context.project_id, job_id=context.job_id, digest=digest, built_at=now, summary=summary))
            else:
                inv.job_id, inv.digest, inv.built_at, inv.summary = context.job_id, digest, now, summary
            await session.commit()
        matched = await self.match_project(context.project_id)
        return f"{len(components)} components from {len(items)} files ({stats['cached']} scans from cache, {stats['failed']} failed); {matched} vulnerability matches"

    # --- Matching ---------------------------------------------------------------------------------

    async def match_project(self, project_id: str) -> int:
        """Recomputes the project's vulnerability matches and their findings. Returns the number of matches."""
        async with self._match_lock, self.runner.sessions() as session:
            count = await _match(session, project_id)
            await session.commit()
            return count

    async def rematch_all(self) -> int:
        async with self.runner.sessions() as session:
            projects = (await session.scalars(select(InventoryRow.project_id))).all()
        total = 0
        for project_id in projects:
            total += await self.match_project(project_id)
        return total

    # --- Feeds ------------------------------------------------------------------------------------

    @property
    def feed_limits(self) -> AnalysisLimits:
        s = self.settings
        return AnalysisLimits(
            memory_bytes=max(s.analysis_memory_bytes, 2 << 30),
            cpu_seconds_per_task=s.vuln_feed_timeout_s,
            task_wall_seconds=s.vuln_feed_timeout_s,
            max_result_bytes=s.vuln_feed_max_result_bytes,
            max_output_file_bytes=s.vuln_feed_max_result_bytes + (8 << 20),
        )

    def feeds_dir(self) -> Path:
        path = self.settings.data_dir / "vulnfeeds"
        path.mkdir(parents=True, exist_ok=True)
        return path

    async def import_feed(self, upload: Path, name: str, sha256: str) -> VulnFeedRow:
        """Reads an uploaded NVD feed in the sandbox and stores its entries. Entries for a CVE that is already stored
        replace the older ones. Then every project is matched again."""
        work = Path(tempfile.mkdtemp(prefix="feed-", dir=self.feeds_dir()))
        try:
            outcomes = await asyncio.to_thread(run_tasks, [Task("feed", "vuln-feed", upload, {})], work, self.feed_limits)
            outcome = outcomes.get("feed")
            if outcome is None or not outcome.ok or outcome.output is None:
                raise FeedImportError(outcome.error if outcome else "the feed reader did not run")
            data = json.loads(await asyncio.to_thread(outcome.output.read_bytes))
        finally:
            await asyncio.to_thread(shutil.rmtree, work, True)
        entries: list[dict[str, Any]] = data.get("entries") or []
        feed = VulnFeedRow(
            id=new_id("feed_"),
            name=name[:255],
            format=str(data.get("format") or "nvd")[:16],
            sha256=sha256,
            total=int(data.get("total") or 0),
            kept=len(entries),
            imported_at=now_ms(),
            details={"without_cpe": data.get("without_cpe"), "rejected": data.get("rejected")},
        )
        async with self._match_lock, self.runner.sessions() as session:
            session.add(feed)
            await session.flush()
            for start in range(0, len(entries), INSERT_BATCH):
                chunk = entries[start : start + INSERT_BATCH]
                ids = list({e["id"] for e in chunk})
                await session.execute(delete(VulnerabilityRow).where(VulnerabilityRow.cve_id.in_(ids)))
                by_id = {e["id"]: e for e in chunk}
                result = await session.execute(
                    insert(VulnerabilityRow).returning(VulnerabilityRow.id, VulnerabilityRow.cve_id),
                    [clean({
                        "cve_id": e["id"], "feed_id": feed.id, "summary": e.get("summary") or "", "published": e.get("published"),
                        "modified": e.get("modified"), "status": e.get("status"), "score": e.get("score"), "severity": e.get("severity"),
                        "vector": e.get("vector"), "cwes": e.get("cwes") or [], "references": e.get("references") or [],
                    }) for e in by_id.values()],
                )  # fmt: skip
                ranges = []
                for vid, cve_id in result.all():
                    for r in by_id[cve_id].get("ranges") or []:
                        ranges.append(clean({"vulnerability_id": vid, **{k: r.get(k) for k in ("part", "vendor", "product", "version", "update", "start_incl", "start_excl", "end_incl", "end_excl")}, "criteria": r.get("criteria") or ""}))
                for rs in range(0, len(ranges), INSERT_BATCH * 4):
                    await session.execute(insert(VulnRangeRow), ranges[rs : rs + INSERT_BATCH * 4])
            # Feeds whose every entry was replaced by this one are empty now; drop them.
            await session.flush()
            empty = (
                await session.scalars(
                    select(VulnFeedRow.id).where(VulnFeedRow.id != feed.id, ~select(VulnerabilityRow.id).where(VulnerabilityRow.feed_id == VulnFeedRow.id).exists())
                )
            ).all()
            if empty:
                await session.execute(delete(VulnFeedRow).where(VulnFeedRow.id.in_(empty)))
            await session.commit()
        await self.rematch_all()
        return feed

    async def delete_feed(self, feed_id: str) -> bool:
        async with self._match_lock, self.runner.sessions() as session:
            row = await session.get(VulnFeedRow, feed_id)
            if row is None:
                return False
            await session.delete(row)
            await session.commit()
        await self.rematch_all()
        return True


def _count(values: Any) -> dict[str, int]:
    out: dict[str, int] = {}
    for v in values:
        out[v] = out.get(v, 0) + 1
    return out


async def _match(session: AsyncSession, project_id: str) -> int:
    components = (await session.scalars(select(ComponentRow).where(ComponentRow.project_id == project_id))).all()
    await session.execute(delete(ComponentVulnerabilityRow).where(ComponentVulnerabilityRow.project_id == project_id))
    await session.execute(delete(FindingRow).where(FindingRow.project_id == project_id, FindingRow.source == MATCH_SOURCE))
    keys = {k for c in components if c.product and c.version for k in cpe_keys(c.product)}
    now = now_ms()
    if keys:
        rows = (
            await session.execute(
                select(VulnRangeRow, VulnerabilityRow.cve_id)
                .join(VulnerabilityRow, VulnRangeRow.vulnerability_id == VulnerabilityRow.id)
                .where(tuple_(VulnRangeRow.vendor, VulnRangeRow.product).in_(list(keys)))
            )
        ).all()
    else:
        rows = []
    ranges = [
        Range(r.vulnerability_id, cve_id, r.part, r.vendor, r.product, r.version, r.update, r.start_incl, r.start_excl, r.end_incl, r.end_excl, r.criteria)
        for r, cve_id in rows
    ]
    links: list[dict[str, Any]] = []
    for c in components:
        for r, described in match_component({"product": c.product, "version": c.version}, ranges):
            links.append({"project_id": project_id, "component_id": c.id, "vulnerability_id": r.vulnerability_id, "cve_id": r.cve_id,
                          "criteria": r.criteria, "matched_range": described[:300], "created_at": now})  # fmt: skip
    for start in range(0, len(links), INSERT_BATCH):
        await session.execute(insert(ComponentVulnerabilityRow), links[start : start + INSERT_BATCH])
    if links:
        vulns = {
            v.id: v
            for v in (await session.scalars(select(VulnerabilityRow).where(VulnerabilityRow.id.in_({link["vulnerability_id"] for link in links})))).all()
        }
        by_id = {c.id: c for c in components}
        findings = []
        for link in links:
            c = by_id[link["component_id"]]
            v = vulns.get(link["vulnerability_id"])
            if v is None or c.primary_artifact_id is None:
                continue
            score = f"CVSS {v.score:.1f} {v.severity or ''}".strip() if v.score is not None else (v.severity or "no CVSS score")
            findings.append(clean({
                "project_id": project_id, "artifact_id": c.primary_artifact_id, "source": MATCH_SOURCE,
                "severity": finding_severity(v.severity), "category": f"cve:{v.cve_id}",
                "title": f"{v.cve_id} in {c.name} {c.version}"[:255],
                "description": f"{score}. Affects {c.name} {link['matched_range']} (matched by CPE). {v.summary}"[:4000],
                "value": c.cpe or f"{c.name} {c.version}", "offset": None, "length": None,
                "location": {"view": "components", "component_id": c.id, "cve": v.cve_id},
                "details": {"cve": v.cve_id, "score": v.score, "cvss_severity": v.severity, "component": c.name, "version": c.version, "range": link["matched_range"]},
                "result_id": None, "created_at": now,
            }))  # fmt: skip
        for start in range(0, len(findings), INSERT_BATCH):
            await session.execute(insert(FindingRow), findings[start : start + INSERT_BATCH])
    inv = await session.get(InventoryRow, project_id)
    if inv is not None:
        inv.matched_at = now
        feeds = await session.scalar(select(func.count()).select_from(VulnFeedRow))
        inv.summary = {**(inv.summary or {}), "vulnerabilities": len({link["cve_id"] for link in links}), "matches": len(links), "feeds": feeds or 0}
    return len(links)
