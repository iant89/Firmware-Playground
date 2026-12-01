"""Phase 5 endpoints: findings (spec section 42), YARA rules and scans (22) and global search (45).

Configuration and web application results are listed through the generic
`/projects/{id}/analysis?analyzer=config-analyzer|web-analyzer` endpoint and
read through `/artifacts/{id}/analysis/{analyzer}` like every other analyzer.
"""

from __future__ import annotations

import asyncio
import json
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from sqlalchemy import Select, and_, case, func, not_, or_, select
from sqlalchemy.exc import IntegrityError

from app.analysis import registry, yara_store
from app.api.discovery import require_artifact
from app.api.routes import Session, require_project
from app.db.models import AnalysisResultRow, ArtifactRow, FindingRow, SearchEntryRow, YaraRuleRow
from app.ids import new_id, now_ms
from app.jobs.runner import YARA_TOOL
from app.jobs.serialize import job_out
from app.schemas import (
    ArtifactRef,
    FindingsPageOut,
    GlobalSearchOut,
    JobOut,
    ProjectFindingOut,
    SearchGroupOut,
    SearchHitOut,
    YaraRuleIn,
    YaraRuleOut,
    YaraRulePatch,
    YaraScanRequest,
    YaraStatusOut,
)

router = APIRouter(prefix="/api")

SEVERITY_ORDER = ("CRITICAL", "WARNING", "NOTICE", "INFORMATION")
_SEVERITY_RANK = case({s: i for i, s in enumerate(SEVERITY_ORDER)}, value=FindingRow.severity, else_=9)
MAX_EXPORT_MATCHES = 100_000


def _ref(a: ArtifactRow) -> ArtifactRef:
    return ArtifactRef(id=a.id, name=a.name, kind=a.kind, path=a.path)


def _like(q: str) -> str:
    return "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def finding_out(f: FindingRow, a: ArtifactRow) -> ProjectFindingOut:
    return ProjectFindingOut(
        id=f.id, artifact=_ref(a), source=f.source, severity=f.severity, category=f.category, title=f.title, description=f.description,
        value=f.value, offset=f.offset, length=f.length, location=f.location or {}, details=f.details or {}, created_at=f.created_at,
    )  # fmt: skip


# --- Findings -------------------------------------------------------------------------------


@router.get("/projects/{project_id}/findings", response_model=FindingsPageOut)
async def list_findings(
    project_id: str,
    session: Session,
    severity: Annotated[list[str] | None, Query()] = None,
    source: Annotated[list[str] | None, Query()] = None,
    artifact_id: Annotated[str | None, Query(max_length=32)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    category_prefix: Annotated[list[str] | None, Query(max_length=10)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
) -> FindingsPageOut:
    """Findings across the project, most severe first. Counts by severity and source ignore the severity and source filters,
    so the filter chips can show what each choice would give."""
    await require_project(session, project_id)
    base = [FindingRow.project_id == project_id]
    if artifact_id:
        base.append(FindingRow.artifact_id == artifact_id)
    if category_prefix:
        # Phase 7: vulnerability patterns ("vuln:") and dynamic behaviour ("dynamic:") are listed on their own.
        base.append(or_(*[FindingRow.category.startswith(p[:64], autoescape=True) for p in category_prefix]))
    if q and q.strip():
        pattern = _like(q.strip())
        base.append(or_(FindingRow.title.ilike(pattern, escape="\\"), FindingRow.value.ilike(pattern, escape="\\"), FindingRow.category.ilike(pattern, escape="\\")))
    filters = list(base)
    if severity:
        filters.append(FindingRow.severity.in_([s.upper() for s in severity]))
    if source:
        filters.append(FindingRow.source.in_(source))
    by_severity = dict((await session.execute(select(FindingRow.severity, func.count()).where(*base, *([FindingRow.source.in_(source)] if source else [])).group_by(FindingRow.severity))).all())
    by_source = dict((await session.execute(select(FindingRow.source, func.count()).where(*base, *([FindingRow.severity.in_([s.upper() for s in severity])] if severity else [])).group_by(FindingRow.source))).all())
    total = await session.scalar(select(func.count()).select_from(FindingRow).where(*filters)) or 0
    rows = (
        await session.execute(
            select(FindingRow, ArtifactRow)
            .join(ArtifactRow, ArtifactRow.id == FindingRow.artifact_id)
            .where(*filters)
            .order_by(_SEVERITY_RANK, FindingRow.category, ArtifactRow.path, FindingRow.id)
            .offset(offset)
            .limit(limit)
        )
    ).all()
    return FindingsPageOut(total=total, offset=offset, items=[finding_out(f, a) for f, a in rows], by_severity=by_severity, by_source=by_source)


@router.get("/projects/{project_id}/findings/{finding_id}", response_model=ProjectFindingOut)
async def get_finding(project_id: str, finding_id: int, session: Session) -> ProjectFindingOut:
    await require_project(session, project_id)
    row = (
        await session.execute(
            select(FindingRow, ArtifactRow).join(ArtifactRow, ArtifactRow.id == FindingRow.artifact_id).where(FindingRow.project_id == project_id, FindingRow.id == finding_id)
        )
    ).first()
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "finding not found")
    return finding_out(*row)


# --- YARA -------------------------------------------------------------------------------------


def _builtin_rules() -> list[YaraRuleOut]:
    import hashlib

    out = []
    for ns, source in yara_store.builtin_sources().items():
        names = [line.split()[1].split(":")[0].strip("{") for line in source.splitlines() if line.startswith("rule ") and len(line.split()) > 1]
        out.append(YaraRuleOut(id=ns, name=ns.removeprefix("builtin_"), builtin=True, enabled=True, rule_names=names,
                               sha256=hashlib.sha256(source.encode()).hexdigest(), source=source))  # fmt: skip
    return out


def _rule_out(row: YaraRuleRow, *, with_source: bool = True) -> YaraRuleOut:
    return YaraRuleOut(
        id=row.id, name=row.name, builtin=False, enabled=row.enabled, rule_names=list(row.rule_names or []), sha256=row.sha256,
        source=row.source if with_source else None, created_at=row.created_at, updated_at=row.updated_at,
    )  # fmt: skip


@router.get("/yara", response_model=YaraStatusOut)
async def yara_status(request: Request, session: Session) -> YaraStatusOut:
    """Whether YARA is installed, the active rule set's hash, and every rule file (built-in first)."""
    custom = (await session.scalars(select(YaraRuleRow).order_by(YaraRuleRow.name))).all()
    ruleset = None
    if yara_store.available():
        ruleset, _ = await request.app.state.analysis.active_ruleset()
    return YaraStatusOut(
        available=yara_store.available(), version=registry.package_version("yara-python"), ruleset=ruleset, rules=[*_builtin_rules(), *(_rule_out(r) for r in custom)]
    )


def _validate(source: str) -> list[str]:
    try:
        return yara_store.validate(source)
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, str(exc)) from exc


@router.post("/yara/rules", response_model=YaraRuleOut, status_code=status.HTTP_201_CREATED)
async def import_rule(body: YaraRuleIn, session: Session) -> YaraRuleOut:
    """Imports a custom rule file. It must compile on its own; `include` is not allowed."""
    import hashlib

    names = await asyncio.to_thread(_validate, body.source)
    now = now_ms()
    row = YaraRuleRow(
        id=new_id("yar_"), name=body.name, source=body.source, sha256=hashlib.sha256(body.source.encode()).hexdigest(), rule_names=names,
        enabled=body.enabled, created_at=now, updated_at=now,
    )  # fmt: skip
    session.add(row)
    try:
        await session.commit()
    except IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, f"a rule file named {body.name!r} already exists") from None
    return _rule_out(row)


async def _require_rule(session: Session, rule_id: str) -> YaraRuleRow:
    row = await session.get(YaraRuleRow, rule_id)
    if row is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "rule file not found (built-in rules cannot be changed)")
    return row


@router.patch("/yara/rules/{rule_id}", response_model=YaraRuleOut)
async def update_rule(rule_id: str, body: YaraRulePatch, session: Session) -> YaraRuleOut:
    import hashlib

    row = await _require_rule(session, rule_id)
    if body.source is not None:
        row.rule_names = await asyncio.to_thread(_validate, body.source)
        row.source = body.source
        row.sha256 = hashlib.sha256(body.source.encode()).hexdigest()
    if body.enabled is not None:
        row.enabled = body.enabled
    row.updated_at = now_ms()
    await session.commit()
    return _rule_out(row)


@router.delete("/yara/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_rule(rule_id: str, session: Session) -> Response:
    row = await _require_rule(session, rule_id)
    await session.delete(row)
    await session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/projects/{project_id}/artifacts/{artifact_id}/yara", response_model=JobOut, status_code=status.HTTP_202_ACCEPTED)
async def scan_yara(project_id: str, artifact_id: str, body: YaraScanRequest, request: Request, session: Session) -> JobOut:
    """Runs the active rules on one artifact, or with `recursive` on it and everything extracted from it
    (the firmware image, a filesystem, a directory)."""
    await require_project(session, project_id)
    row = await require_artifact(session, project_id, artifact_id)
    if not yara_store.available():
        raise HTTPException(status.HTTP_409_CONFLICT, "YARA is not installed (pip install yara-python)")
    if not body.recursive and (row.storage_path is None or row.sha256 is None):
        raise HTTPException(status.HTTP_409_CONFLICT, f"{row.kind} artifacts have no content; scan recursively instead")
    job = await request.app.state.runner.enqueue(
        project_id, row.id, YARA_TOOL, {"recursive": body.recursive, "force": body.force, "config": {"yara": {"timeout": body.timeout}}}
    )
    return job_out(job)


@router.get("/projects/{project_id}/yara/matches")
async def export_yara(project_id: str, request: Request, session: Session, download: bool = False) -> Response:
    """Every YARA match in the project with its offsets and matched strings (spec section 22: export results), as JSON."""
    await require_project(session, project_id)
    rows = (
        await session.execute(
            select(AnalysisResultRow, ArtifactRow)
            .join(ArtifactRow, ArtifactRow.id == AnalysisResultRow.artifact_id)
            .where(AnalysisResultRow.project_id == project_id, AnalysisResultRow.analyzer == "yara", AnalysisResultRow.status == "complete")
            .order_by(ArtifactRow.path)
        )
    ).all()
    cache = request.app.state.analysis.cache
    matches: list[dict[str, Any]] = []
    for result, artifact in rows:
        data = await asyncio.to_thread(cache.get, result.cache_key)
        for m in (data or {}).get("matches") or []:
            if len(matches) >= MAX_EXPORT_MATCHES:
                break
            matches.append({"artifact": {"id": artifact.id, "path": artifact.path, "sha256": artifact.sha256}, "ruleset": result.config.get("ruleset"), **m})
    body = json.dumps({"project_id": project_id, "generated_at": now_ms(), "matches": matches}, indent=2)
    headers = {"Content-Disposition": f'attachment; filename="yara-matches-{project_id}.json"'} if download else {}
    return Response(body, media_type="application/json", headers=headers)


# --- Global search ---------------------------------------------------------------------------

SEARCH_KINDS = {
    "artifact": "Artifact names",
    "path": "File paths",
    "string": "Strings",
    "url": "URLs",
    "ip": "IP addresses",
    "symbol": "Symbols",
    "function": "Functions",
    "decompiled": "Decompiled code",
    "config": "Configuration",
    "endpoint": "Web endpoints",
    "finding": "Findings",
    "yara": "YARA matches",
}
INDEX_KINDS = ("string", "url", "ip", "symbol", "function", "decompiled", "config", "endpoint")
COUNT_CAP = 1000


async def _count(session: Session, stmt: Select[Any]) -> int:
    return await session.scalar(select(func.count()).select_from(stmt.limit(COUNT_CAP + 1).subquery())) or 0


def _snippet(text: str, q: str, width: int = 160) -> str:
    """A window of the text around the first match, for long hits such as decompiled functions."""
    if len(text) <= width:
        return text
    at = text.lower().find(q.lower())
    start = max(0, at - width // 3) if at >= 0 else 0
    piece = text[start : start + width]
    return ("…" if start else "") + piece + ("…" if start + width < len(text) else "")


@router.get("/projects/{project_id}/search", response_model=GlobalSearchOut)
async def global_search(
    project_id: str,
    session: Session,
    q: Annotated[str, Query(min_length=2, max_length=200)],
    kind: Annotated[list[str] | None, Query()] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 10,
) -> GlobalSearchOut:
    """Case-insensitive substring search over artifact names, paths, strings, symbols, functions, decompiled code,
    configuration, URLs, IP addresses, web endpoints, findings and YARA matches. Each hit names the artifact and
    the view that shows it. Totals stop counting at 1000."""
    await require_project(session, project_id)
    query = q.strip()
    if len(query) < 2:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "search for at least two characters")
    wanted = [k for k in (kind or list(SEARCH_KINDS)) if k in SEARCH_KINDS]
    pattern = _like(query)
    groups: list[SearchGroupOut] = []

    for k in wanted:
        hits: list[SearchHitOut] = []
        if k in ("artifact", "path"):
            name_match = ArtifactRow.name.ilike(pattern, escape="\\")
            cond = name_match if k == "artifact" else and_(ArtifactRow.path.ilike(pattern, escape="\\"), not_(name_match))
            stmt = select(ArtifactRow).where(ArtifactRow.project_id == project_id, cond)
            total = await _count(session, stmt)
            for a in (await session.scalars(stmt.order_by(ArtifactRow.depth, ArtifactRow.path).limit(limit))).all():
                hits.append(SearchHitOut(kind=k, text=a.path if k == "path" else a.name, context=a.file_type or a.kind, artifact=_ref(a), location={"view": "details"}))
        elif k in INDEX_KINDS:
            stmt = (
                select(SearchEntryRow, ArtifactRow)
                .join(ArtifactRow, ArtifactRow.id == SearchEntryRow.artifact_id)
                .where(SearchEntryRow.project_id == project_id, SearchEntryRow.kind == k, SearchEntryRow.text.ilike(pattern, escape="\\"))
            )
            total = await _count(session, stmt)
            for e, a in (await session.execute(stmt.order_by(func.length(SearchEntryRow.text), SearchEntryRow.id).limit(limit))).all():
                hits.append(SearchHitOut(kind=k, text=_snippet(e.text, query), context=e.context, artifact=_ref(a), location=e.location or {}))
        else:
            is_yara = FindingRow.source == "yara"
            stmt = (
                select(FindingRow, ArtifactRow)
                .join(ArtifactRow, ArtifactRow.id == FindingRow.artifact_id)
                .where(
                    FindingRow.project_id == project_id,
                    is_yara if k == "yara" else not_(is_yara),
                    or_(FindingRow.title.ilike(pattern, escape="\\"), FindingRow.value.ilike(pattern, escape="\\"), FindingRow.category.ilike(pattern, escape="\\")),
                )
            )
            total = await _count(session, stmt)
            for f, a in (await session.execute(stmt.order_by(_SEVERITY_RANK, FindingRow.id).limit(limit))).all():
                text = f"{f.title}: {f.value}" if f.value else f.title
                location = {**(f.location or {}), "finding": f.id}
                hits.append(SearchHitOut(kind=k, text=_snippet(text, query), context=f.source, artifact=_ref(a), location=location, severity=f.severity))
        if total:
            groups.append(SearchGroupOut(kind=k, label=SEARCH_KINDS[k], total=total, hits=hits))
    return GlobalSearchOut(query=query, groups=groups)
