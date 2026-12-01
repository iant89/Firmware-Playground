"""Artifact graph (spec section 24).

Two views, both bounded so the browser never gets thousands of nodes:

- Overview (no `focus`): the firmware, every carved region, stream and
  filesystem, the executables and libraries, web roots and files with
  findings. Directories are collapsed: a file hangs off its filesystem with the
  folder as the edge label. Each node says how many artifacts it hides.
- Focus on one artifact: its chain of containers, what it contains, what it
  depends on and what depends on it (DEPENDS_ON), symlinks (REFERENCES), derived
  streams (DERIVED_FROM), the YARA rules it matches (MATCHES) and, for code,
  its most connected functions (CONTAINS_FUNCTION) with the calls between them
  (CALLS).

Relationships come from the `artifact_relationships` table (CONTAINS,
EXTRACTED_FROM, DERIVED_FROM, REFERENCES, DEPENDS_ON), from findings (MATCHES)
and from the code analysis results (CONTAINS_FUNCTION, CALLS).
"""

from __future__ import annotations

import asyncio
import bisect
from posixpath import dirname
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import func, or_, select

from app.api.code import _load
from app.api.discovery import require_artifact
from app.api.routes import Session, require_project
from app.db.models import ArtifactRelationshipRow, FindingRow
from app.jobs.intelligence import Node, Tree
from app.schemas import GraphEdgeOut, GraphNodeOut, GraphOut

router = APIRouter(prefix="/api")

EDGE_KINDS = ["CONTAINS", "DERIVED_FROM", "REFERENCES", "DEPENDS_ON", "MATCHES", "CONTAINS_FUNCTION", "CALLS"]
CONTAINER_KINDS = {"firmware", "carved", "stream", "payload"}
SEVERITY_RANK = {"CRITICAL": 0, "WARNING": 1, "NOTICE": 2, "INFORMATION": 3}
MAX_CHILDREN = 80
MAX_FUNCTIONS = 40
MAX_CALL_EDGES = 300


def _is_structural(n: Node) -> bool:
    return n.kind in CONTAINER_KINDS or n.file_type in ("FILESYSTEM", "ARCHIVE", "COMPRESSED", "FIRMWARE")


def _node(n: Node, tree: Tree, included: set[str] | None = None) -> GraphNodeOut:
    return GraphNodeOut(
        id=n.id, kind="artifact", label=n.name or n.path, artifact_id=n.id, artifact_kind=n.kind, file_type=n.file_type, path=n.path,
        expandable=bool(tree.children.get(n.id)) or n.file_type == "ELF",
    )  # fmt: skip


def _visible_parent(tree: Tree, n: Node, included: set[str]) -> tuple[Node | None, list[str]]:
    """Nearest included ancestor, and the directory names skipped on the way (for the edge label)."""
    skipped: list[str] = []
    current = tree.nodes.get(n.parent_id or "")
    hops = 0
    while current is not None and hops < 4096:
        if current.id in included:
            return current, skipped
        if current.kind == "directory":
            skipped.append(current.name)
        current = tree.nodes.get(current.parent_id or "")
        hops += 1
    return None, skipped


async def _severity(session: Session, project_id: str, ids: list[str]) -> dict[str, tuple[int, str]]:
    if not ids:
        return {}
    rows = (
        await session.execute(
            select(FindingRow.artifact_id, FindingRow.severity, func.count())
            .where(FindingRow.project_id == project_id, FindingRow.artifact_id.in_(ids))
            .group_by(FindingRow.artifact_id, FindingRow.severity)
        )
    ).all()
    out: dict[str, tuple[int, str]] = {}
    for aid, sev, count in rows:
        total, worst = out.get(aid, (0, "INFORMATION"))
        if SEVERITY_RANK.get(sev, 9) < SEVERITY_RANK.get(worst, 9):
            worst = sev
        out[aid] = (total + count, worst)
    return out


async def _relationships(session: Session, project_id: str, ids: set[str], *, either: bool) -> list[ArtifactRelationshipRow]:
    if not ids:
        return []
    id_list = list(ids)
    rows: list[ArtifactRelationshipRow] = []
    for start in range(0, len(id_list), 1000):
        chunk = id_list[start : start + 1000]
        cond = or_(ArtifactRelationshipRow.source_id.in_(chunk), ArtifactRelationshipRow.target_id.in_(chunk)) if either else ArtifactRelationshipRow.source_id.in_(chunk)
        rows.extend(
            (
                await session.scalars(
                    select(ArtifactRelationshipRow).where(
                        ArtifactRelationshipRow.project_id == project_id,
                        ArtifactRelationshipRow.kind.in_(("DERIVED_FROM", "REFERENCES", "DEPENDS_ON")),
                        cond,
                    )
                )
            ).all()
        )
    return rows


@router.get("/projects/{project_id}/graph", response_model=GraphOut)
async def artifact_graph(
    project_id: str,
    request: Request,
    session: Session,
    focus: Annotated[str | None, Query(max_length=32)] = None,
    limit: Annotated[int, Query(ge=10, le=1000)] = 250,
) -> GraphOut:
    await require_project(session, project_id)
    tree = await Tree.load(session, project_id)
    if focus:
        await require_artifact(session, project_id, focus)
        return await _focus_graph(request, session, project_id, tree, focus, limit)
    return await _overview(session, project_id, tree, limit)


async def _overview(session: Session, project_id: str, tree: Tree, limit: int) -> GraphOut:
    severities = await _severity(session, project_id, list(tree.nodes))
    web_roots = {
        aid
        for (aid,) in (
            await session.execute(
                select(FindingRow.artifact_id).where(FindingRow.project_id == project_id, FindingRow.category == "web:application").distinct()
            )
        ).all()
    }

    libraries = {
        tid
        for (tid,) in (
            await session.execute(
                select(ArtifactRelationshipRow.target_id).where(ArtifactRelationshipRow.project_id == project_id, ArtifactRelationshipRow.kind == "DEPENDS_ON").distinct()
            )
        ).all()
    }

    def priority(n: Node) -> tuple[int, int, str]:
        if n.parent_id is None:
            return (0, 0, n.path)
        if _is_structural(n):
            return (1, len(n.path), n.path)
        if n.id in web_roots:
            return (2, 0, n.path)
        sev = severities.get(n.id)
        if sev and SEVERITY_RANK[sev[1]] <= 1:
            return (3, SEVERITY_RANK[sev[1]], n.path)
        if n.file_type == "ELF" or n.id in libraries:
            lib = ".so" in n.name or "/lib" in n.path or n.id in libraries
            return (5 if lib else 4, 0, n.path)
        if sev:
            return (6, SEVERITY_RANK[sev[1]], n.path)
        return (9, 0, n.path)

    candidates = sorted((n for n in tree.nodes.values() if priority(n)[0] < 9), key=priority)
    truncated = len(candidates) > limit
    chosen = candidates[:limit]
    included = {n.id for n in chosen}
    nodes: list[GraphNodeOut] = []
    edges: list[GraphEdgeOut] = []
    hidden: dict[str, int] = {}
    for n in tree.nodes.values():
        if n.id in included or n.kind == "directory":
            continue
        parent, _ = _visible_parent(tree, n, included)
        if parent is not None:
            hidden[parent.id] = hidden.get(parent.id, 0) + 1
    for n in chosen:
        out = _node(n, tree)
        out.collapsed = hidden.get(n.id, 0)
        if n.id in severities:
            out.findings, out.severity = severities[n.id]
        nodes.append(out)
        parent, skipped = _visible_parent(tree, n, included)
        if parent is not None:
            label = dirname(n.path) if skipped else None
            edges.append(GraphEdgeOut(source=parent.id, target=n.id, kind="CONTAINS", label=label))
    for r in await _relationships(session, project_id, included, either=False):
        if r.target_id in included:
            edges.append(GraphEdgeOut(source=r.source_id, target=r.target_id, kind=r.kind, label=(r.details or {}).get("library")))
    return GraphOut(nodes=nodes, edges=edges, focus=None, truncated=truncated, kinds=EDGE_KINDS)


async def _focus_graph(request: Request, session: Session, project_id: str, tree: Tree, focus: str, limit: int) -> GraphOut:
    target = tree.nodes[focus]
    chosen: dict[str, Node] = {target.id: target}
    edges: list[GraphEdgeOut] = []
    truncated = False

    # Containers above, directories collapsed into the edge label.
    chain: list[Node] = []
    current = tree.nodes.get(target.parent_id or "")
    while current is not None and len(chain) < 64:
        if current.kind != "directory" or current is tree.nodes.get(target.parent_id or ""):
            chain.append(current)
        current = tree.nodes.get(current.parent_id or "")
    previous = target
    for up in chain:
        chosen[up.id] = up
        edges.append(GraphEdgeOut(source=up.id, target=previous.id, kind="CONTAINS", label=None))
        previous = up

    # What it contains. A filesystem's top level is mostly directories, so show the first level that has files.
    children = sorted(tree.children.get(target.id, []), key=lambda c: (c.kind == "directory", c.name))
    if len(children) > MAX_CHILDREN:
        truncated = True
    for c in children[:MAX_CHILDREN]:
        chosen[c.id] = c
        edges.append(GraphEdgeOut(source=target.id, target=c.id, kind="CONTAINS"))

    # Relationships in both directions.
    for r in await _relationships(session, project_id, {target.id}, either=True):
        other = r.target_id if r.source_id == target.id else r.source_id
        node = tree.nodes.get(other)
        if node is None or len(chosen) >= limit:
            truncated = truncated or node is not None
            continue
        chosen[other] = node
        edges.append(GraphEdgeOut(source=r.source_id, target=r.target_id, kind=r.kind, label=(r.details or {}).get("library")))

    severities = await _severity(session, project_id, list(chosen))
    nodes = []
    for n in chosen.values():
        out = _node(n, tree)
        # Children this view does not show.
        out.collapsed = sum(1 for c in tree.children.get(n.id, []) if c.id not in chosen)
        if n.id in severities:
            out.findings, out.severity = severities[n.id]
        nodes.append(out)

    # YARA rules it matches.
    rules = (
        await session.execute(
            select(FindingRow.category, FindingRow.severity, FindingRow.title)
            .where(FindingRow.artifact_id == target.id, FindingRow.source == "yara")
            .distinct()
        )
    ).all()
    for category, sev, title in rules:
        rule = category.removeprefix("yara:")
        rid = f"rule:{rule}"
        nodes.append(GraphNodeOut(id=rid, kind="rule", label=rule, severity=sev, path=title))
        edges.append(GraphEdgeOut(source=target.id, target=rid, kind="MATCHES"))

    # Functions and the calls between them.
    if target.file_type in ("ELF", "BINARY", "FIRMWARE"):
        try:
            loaded = await _load(request, session, target.id, "auto")
        except HTTPException:
            loaded = None
        if loaded is not None:
            fn_nodes, fn_edges, cut = await asyncio.to_thread(_function_graph, loaded.index, target.id)
            nodes.extend(fn_nodes)
            edges.extend(fn_edges)
            truncated = truncated or cut
    return GraphOut(nodes=nodes, edges=edges, focus=target.id, truncated=truncated, kinds=EDGE_KINDS)


def _function_graph(index: Any, artifact_id: str) -> tuple[list[GraphNodeOut], list[GraphEdgeOut], bool]:
    """The most connected functions (calls made plus callers), always with main and the entry point, and the
    CALLS edges among them."""
    functions = [f for f in index.functions if f.get("kind") != "import"]
    callers = {f["address"]: sum(1 for _, k in index.xrefs_to.get(f["address"], ()) if k == "c") for f in functions}

    def score(f: dict[str, Any]) -> tuple[int, int]:
        special = f["name"] in ("main", "_start", "entry") or f["address"] == index.data.get("entry")
        return (0 if special else 1, -(int(f.get("calls") or 0) + callers.get(f["address"], 0)))

    picked = sorted(functions, key=score)[:MAX_FUNCTIONS]
    chosen = {f["address"]: f for f in picked}
    nodes = []
    edges = []
    for f in picked:
        fid = f"fn:{artifact_id}:{f['address']:x}"
        nodes.append(GraphNodeOut(id=fid, kind="function", label=f["name"], artifact_id=artifact_id, address=f["address"]))
        edges.append(GraphEdgeOut(source=artifact_id, target=fid, kind="CONTAINS_FUNCTION"))
    seen: set[tuple[int, int]] = set()
    for f in picked:
        for block in f.get("blocks") or []:
            i = bisect.bisect_left(index.sources, block[0])
            while i < len(index.sources) and index.sources[i] < block[1]:
                for dest, kind in index.xrefs_from.get(index.sources[i], ()):
                    if kind == "c" and dest in chosen and dest != f["address"] and (f["address"], dest) not in seen and len(seen) < MAX_CALL_EDGES:
                        seen.add((f["address"], dest))
                        edges.append(GraphEdgeOut(source=f"fn:{artifact_id}:{f['address']:x}", target=f"fn:{artifact_id}:{dest:x}", kind="CALLS"))
                i += 1
    return nodes, edges, len(functions) > MAX_FUNCTIONS
