"""Phase 9 endpoints: software components, SBOM downloads, vulnerability feeds and matches."""

from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import func, or_, select

from app.api.routes import Session, require_project
from app.db.models import ComponentRow, ComponentVulnerabilityRow, InventoryRow, VulnerabilityRow, VulnFeedRow, VulnRangeRow
from app.ids import new_id
from app.jobs.analysis import active_analysis
from app.jobs.exports import safe_filename
from app.jobs.inventory import INVENTORY_TOOL, FeedImportError
from app.jobs.serialize import job_out
from app.schemas import JobOut
from app.sbom.documents import SBOM_FORMATS, NoInventory, sbom_document

router = APIRouter(prefix="/api")


class InventoryOut(BaseModel):
    built_at: int | None = None
    matched_at: int | None = None
    digest: str | None = None
    summary: dict[str, Any] = Field(default_factory=dict)
    job: JobOut | None = None
    feeds: int = 0


class EvidenceOut(BaseModel):
    method: str
    artifact_id: str | None = None
    path: str | None = None
    detail: str | None = None
    offset: int | None = None


class ComponentOut(BaseModel):
    id: str
    name: str
    version: str
    product: str | None
    kind: str
    confidence: str
    cpe: str | None
    purl: str
    licenses: list[str]
    primary_artifact_id: str | None
    methods: list[str]
    paths: list[str]
    vulnerabilities: int
    max_severity: str | None = None


class ComponentPageOut(BaseModel):
    total: int
    items: list[ComponentOut]


class VulnerabilityOut(BaseModel):
    cve: str
    summary: str
    severity: str | None
    score: float | None
    vector: str | None
    published: str | None
    modified: str | None
    cwes: list[str]
    references: list[str]
    feed_id: str


class MatchOut(BaseModel):
    component_id: str
    component: str
    version: str
    primary_artifact_id: str | None
    range: str
    criteria: str
    vulnerability: VulnerabilityOut


class MatchPageOut(BaseModel):
    total: int
    by_severity: dict[str, int]
    items: list[MatchOut]


class ComponentDetailOut(BaseModel):
    component: ComponentOut
    evidence: list[EvidenceOut]
    evidence_total: int
    hashes: list[str]
    packages: list[str]
    matches: list[MatchOut]


class FeedOut(BaseModel):
    id: str
    name: str
    format: str
    sha256: str
    total: int
    kept: int
    stored: int
    imported_at: int
    details: dict[str, Any]


class RangeOut(BaseModel):
    part: str
    vendor: str
    product: str
    version: str | None
    start_incl: str | None
    start_excl: str | None
    end_incl: str | None
    end_excl: str | None
    criteria: str


class VulnerabilityDetailOut(BaseModel):
    vulnerability: VulnerabilityOut
    ranges: list[RangeOut]


class InventoryRequest(BaseModel):
    force: bool = False


SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "NONE": 4}


def vuln_out(v: VulnerabilityRow) -> VulnerabilityOut:
    return VulnerabilityOut(
        cve=v.cve_id, summary=v.summary, severity=v.severity, score=v.score, vector=v.vector, published=v.published,
        modified=v.modified, cwes=list(v.cwes or []), references=list(v.references or []), feed_id=v.feed_id,
    )  # fmt: skip


def component_out(c: ComponentRow, count: int = 0, max_severity: str | None = None) -> ComponentOut:
    return ComponentOut(
        id=c.id, name=c.name, version=c.version, product=c.product, kind=c.kind, confidence=c.confidence, cpe=c.cpe, purl=c.purl,
        licenses=list(c.licenses or []), primary_artifact_id=c.primary_artifact_id, methods=list((c.details or {}).get("methods") or []),
        paths=sorted({e.get("path") for e in c.evidence or [] if e.get("path")})[:8], vulnerabilities=count, max_severity=max_severity,
    )  # fmt: skip


async def _feed_count(session: Session) -> int:
    return await session.scalar(select(func.count()).select_from(VulnFeedRow)) or 0


@router.get("/projects/{project_id}/inventory", response_model=InventoryOut)
async def get_inventory(project_id: str, session: Session) -> InventoryOut:
    await require_project(session, project_id)
    inv = await session.get(InventoryRow, project_id)
    job = await active_analysis(session, project_id, INVENTORY_TOOL)
    out = InventoryOut(job=job_out(job) if job else None, feeds=await _feed_count(session))
    if inv is not None:
        out.built_at, out.matched_at, out.digest, out.summary = inv.built_at, inv.matched_at, inv.digest, inv.summary or {}
    return out


@router.post("/projects/{project_id}/inventory", status_code=status.HTTP_202_ACCEPTED, response_model=JobOut)
async def start_inventory(project_id: str, request: Request, session: Session, body: InventoryRequest | None = None) -> JobOut:
    """Builds (or rebuilds) the component inventory, then matches it against the imported feeds."""
    project = await require_project(session, project_id)
    if project.firmware_artifact_id is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "upload firmware first")
    if await active_analysis(session, project_id, INVENTORY_TOOL):
        raise HTTPException(status.HTTP_409_CONFLICT, "the inventory is already being built")
    job = await request.app.state.runner.enqueue(project_id, project.firmware_artifact_id, INVENTORY_TOOL, {"force": bool(body and body.force), "trigger": "manual"})
    return job_out(job)


async def _severities(session: Session, project_id: str) -> dict[str, tuple[int, str | None]]:
    rows = (
        await session.execute(
            select(ComponentVulnerabilityRow.component_id, VulnerabilityRow.severity)
            .join(VulnerabilityRow, ComponentVulnerabilityRow.vulnerability_id == VulnerabilityRow.id)
            .where(ComponentVulnerabilityRow.project_id == project_id)
        )
    ).all()
    out: dict[str, tuple[int, str | None]] = {}
    for cid, sev in rows:
        count, best = out.get(cid, (0, None))
        if best is None or SEVERITY_RANK.get((sev or "").upper(), 9) < SEVERITY_RANK.get(best, 9):
            best = (sev or "").upper() or best
        out[cid] = (count + 1, best)
    return out


@router.get("/projects/{project_id}/components", response_model=ComponentPageOut)
async def list_components(
    project_id: str,
    session: Session,
    q: Annotated[str | None, Query(max_length=200)] = None,
    kind: Annotated[str | None, Query(max_length=32)] = None,
    vulnerable: bool = False,
    limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ComponentPageOut:
    await require_project(session, project_id)
    query = select(ComponentRow).where(ComponentRow.project_id == project_id)
    if q:
        like = f"%{q}%"
        query = query.where(or_(ComponentRow.name.ilike(like), ComponentRow.version.ilike(like), ComponentRow.cpe.ilike(like), ComponentRow.purl.ilike(like)))
    if kind:
        query = query.where(ComponentRow.kind == kind)
    sev = await _severities(session, project_id)
    if vulnerable:
        query = query.where(ComponentRow.id.in_(list(sev) or [""]))
    total = await session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = (await session.scalars(query.order_by(ComponentRow.name, ComponentRow.version, ComponentRow.id).limit(limit).offset(offset))).all()
    return ComponentPageOut(total=total, items=[component_out(c, *sev.get(c.id, (0, None))) for c in rows])


def _match_out(link: ComponentVulnerabilityRow, c: ComponentRow, v: VulnerabilityRow) -> MatchOut:
    return MatchOut(component_id=c.id, component=c.name, version=c.version, primary_artifact_id=c.primary_artifact_id, range=link.matched_range, criteria=link.criteria, vulnerability=vuln_out(v))


@router.get("/projects/{project_id}/components/{component_id}", response_model=ComponentDetailOut)
async def get_component(project_id: str, component_id: str, session: Session) -> ComponentDetailOut:
    await require_project(session, project_id)
    c = await session.get(ComponentRow, component_id)
    if c is None or c.project_id != project_id:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"component {component_id} not found")
    links = (
        await session.execute(
            select(ComponentVulnerabilityRow, VulnerabilityRow)
            .join(VulnerabilityRow, ComponentVulnerabilityRow.vulnerability_id == VulnerabilityRow.id)
            .where(ComponentVulnerabilityRow.component_id == c.id)
        )
    ).all()
    matches = sorted((_match_out(link, c, v) for link, v in links), key=lambda m: (SEVERITY_RANK.get((m.vulnerability.severity or "").upper(), 9), -(m.vulnerability.score or 0), m.vulnerability.cve))
    sev = min((m.vulnerability.severity or "" for m in matches), key=lambda s: SEVERITY_RANK.get(s.upper(), 9), default=None)
    details = c.details or {}
    return ComponentDetailOut(
        component=component_out(c, len(matches), sev or None),
        evidence=[EvidenceOut(**{k: e.get(k) for k in ("method", "artifact_id", "path", "detail", "offset")}) for e in c.evidence or []],
        evidence_total=int(details.get("evidence_total") or len(c.evidence or [])),
        hashes=list(details.get("hashes") or []),
        packages=list(details.get("packages") or []),
        matches=matches,
    )


@router.get("/projects/{project_id}/vulnerabilities", response_model=MatchPageOut)
async def list_matches(
    project_id: str,
    session: Session,
    severity: Annotated[str | None, Query(max_length=16)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=5000)] = 500,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> MatchPageOut:
    await require_project(session, project_id)
    base = (
        select(ComponentVulnerabilityRow, ComponentRow, VulnerabilityRow)
        .join(ComponentRow, ComponentVulnerabilityRow.component_id == ComponentRow.id)
        .join(VulnerabilityRow, ComponentVulnerabilityRow.vulnerability_id == VulnerabilityRow.id)
        .where(ComponentVulnerabilityRow.project_id == project_id)
    )
    counts: dict[str, int] = {}
    for sev, n in (
        await session.execute(
            select(VulnerabilityRow.severity, func.count())
            .select_from(ComponentVulnerabilityRow)
            .join(VulnerabilityRow, ComponentVulnerabilityRow.vulnerability_id == VulnerabilityRow.id)
            .where(ComponentVulnerabilityRow.project_id == project_id)
            .group_by(VulnerabilityRow.severity)
        )
    ).all():
        counts[sev or "UNKNOWN"] = counts.get(sev or "UNKNOWN", 0) + n
    if severity:
        wanted = severity.upper()
        base = base.where(VulnerabilityRow.severity.is_(None) if wanted == "UNKNOWN" else VulnerabilityRow.severity == wanted)
    if q:
        like = f"%{q}%"
        base = base.where(or_(VulnerabilityRow.cve_id.ilike(like), VulnerabilityRow.summary.ilike(like), ComponentRow.name.ilike(like)))
    total = await session.scalar(select(func.count()).select_from(base.subquery())) or 0
    rows = (
        await session.execute(base.order_by(VulnerabilityRow.score.desc().nulls_last(), VulnerabilityRow.cve_id, ComponentRow.name).limit(limit).offset(offset))
    ).all()
    return MatchPageOut(total=total, by_severity=counts, items=[_match_out(link, c, v) for link, c, v in rows])


@router.get("/projects/{project_id}/sbom")
async def download_sbom(project_id: str, session: Session, format: Annotated[str, Query(pattern="^(cyclonedx|spdx)$")] = "cyclonedx") -> Response:  # noqa: A002
    """The project's SBOM as CycloneDX 1.6 JSON (with matched vulnerabilities) or SPDX 2.3 JSON."""
    project = await require_project(session, project_id)
    if format not in SBOM_FORMATS:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "format is cyclonedx or spdx")
    try:
        doc = await sbom_document(session, project_id, format)
    except NoInventory as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from exc
    suffix = "cdx.json" if format == "cyclonedx" else "spdx.json"
    media = "application/vnd.cyclonedx+json" if format == "cyclonedx" else "application/spdx+json"
    return Response(
        content=json.dumps(doc, indent=2, ensure_ascii=False).encode(),
        media_type=media,
        headers={"Content-Disposition": f'attachment; filename="{safe_filename(project.name, "firmware")}.{suffix}"', "X-Content-Type-Options": "nosniff"},
    )


# --- Feeds ------------------------------------------------------------------------------------------


async def _feed_out(session: Session, row: VulnFeedRow) -> FeedOut:
    stored = await session.scalar(select(func.count()).select_from(VulnerabilityRow).where(VulnerabilityRow.feed_id == row.id)) or 0
    return FeedOut(id=row.id, name=row.name, format=row.format, sha256=row.sha256, total=row.total, kept=row.kept, stored=stored, imported_at=row.imported_at, details=row.details or {})


@router.get("/vulnerabilities/feeds", response_model=list[FeedOut])
async def list_feeds(session: Session) -> list[FeedOut]:
    rows = (await session.scalars(select(VulnFeedRow).order_by(VulnFeedRow.imported_at.desc()))).all()
    return [await _feed_out(session, r) for r in rows]


@router.post("/vulnerabilities/feeds", status_code=status.HTTP_201_CREATED, response_model=FeedOut)
async def import_feed(request: Request, session: Session, name: Annotated[str | None, Query(max_length=255)] = None) -> FeedOut:
    """Imports an NVD JSON feed sent as the raw request body (JSON or gzip-compressed JSON, CVE API 2.0 or the legacy 1.1
    feeds). It is read in the sandbox. Every project with an inventory is matched again afterwards."""
    settings = request.app.state.settings
    service = request.app.state.inventory
    folder = service.feeds_dir()
    upload = folder / f"upload-{new_id('u_')}.part"
    digest = hashlib.sha256()
    received = 0
    try:
        with upload.open("wb") as handle:
            async for chunk in request.stream():
                received += len(chunk)
                if received > settings.vuln_feed_max_bytes:
                    raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, f"feed exceeds the {settings.vuln_feed_max_bytes} byte limit")
                digest.update(chunk)
                await asyncio.to_thread(handle.write, chunk)
        if received == 0:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "feed is empty")
        try:
            row = await service.import_feed(upload, (name or "NVD feed").strip() or "NVD feed", digest.hexdigest())
        except FeedImportError as exc:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"could not read the feed: {exc}") from exc
    finally:
        upload.unlink(missing_ok=True)
    return await _feed_out(session, row)


@router.delete("/vulnerabilities/feeds/{feed_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_feed(feed_id: str, request: Request) -> Response:
    if not await request.app.state.inventory.delete_feed(feed_id):
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"feed {feed_id} not found")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/vulnerabilities/{cve_id}", response_model=VulnerabilityDetailOut)
async def get_vulnerability(cve_id: str, session: Session) -> VulnerabilityDetailOut:
    v = (await session.scalars(select(VulnerabilityRow).where(VulnerabilityRow.cve_id == cve_id.upper()))).first()
    if v is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{cve_id} is not in the imported feeds")
    ranges = (await session.scalars(select(VulnRangeRow).where(VulnRangeRow.vulnerability_id == v.id).order_by(VulnRangeRow.id))).all()
    return VulnerabilityDetailOut(
        vulnerability=vuln_out(v),
        ranges=[RangeOut(part=r.part, vendor=r.vendor, product=r.product, version=r.version, start_incl=r.start_incl, start_excl=r.start_excl, end_incl=r.end_incl, end_excl=r.end_excl, criteria=r.criteria) for r in ranges],
    )
