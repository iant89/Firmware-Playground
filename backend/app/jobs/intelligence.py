"""Phase 5 helpers for the analysis service: the artifact tree in memory, web roots and their manifests,
configuration files by path, and library dependencies (DEPENDS_ON edges).

Kept apart from app/jobs/analysis.py so that module stays about running analyzers.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from sqlalchemy import delete, insert, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.analysis.configfiles import format_for_path
from app.analysis.webapp import SERVER_CONFIG_NAMES, SERVER_NAMES
from app.db.models import ArtifactRelationshipRow, ArtifactRow
from app.ids import now_ms

WEB_DIR_NAMES = {"www", "htdocs", "web", "webroot", "web_root", "webs", "wwwroot", "webpages", "webui", "web-root"}
MAX_MANIFEST_FILES = 20000


@dataclass
class Node:
    id: str
    parent_id: str | None
    kind: str
    name: str
    path: str
    file_type: str | None
    storage_path: str | None
    sha256: str | None
    size: int | None


class Tree:
    """Every artifact of a project, with parent and child links. A few thousand rows; cheap to hold."""

    def __init__(self, nodes: list[Node]) -> None:
        self.nodes = {n.id: n for n in nodes}
        self.children: dict[str, list[Node]] = {}
        for n in nodes:
            if n.parent_id:
                self.children.setdefault(n.parent_id, []).append(n)

    @classmethod
    async def load(cls, session: AsyncSession, project_id: str) -> Tree:
        rows = (
            await session.execute(
                select(
                    ArtifactRow.id, ArtifactRow.parent_id, ArtifactRow.kind, ArtifactRow.name, ArtifactRow.path, ArtifactRow.file_type,
                    ArtifactRow.storage_path, ArtifactRow.sha256, ArtifactRow.size,
                ).where(ArtifactRow.project_id == project_id)
            )
        ).all()  # fmt: skip
        return cls([Node(*r) for r in rows])

    def container(self, node: Node) -> Node:
        """The nearest ancestor that is not a directory: the filesystem or archive a file lives in."""
        current = node
        seen = 0
        while current.parent_id and seen < 4096:
            parent = self.nodes.get(current.parent_id)
            if parent is None:
                break
            if parent.kind != "directory":
                return parent
            current = parent
            seen += 1
        return current

    def descendants(self, node: Node, *, limit: int = 1_000_000) -> list[Node]:
        out: list[Node] = []
        stack = list(self.children.get(node.id, []))
        while stack and len(out) < limit:
            n = stack.pop()
            out.append(n)
            stack.extend(self.children.get(n.id, []))
        return out

    def inside_container(self, container: Node) -> list[Node]:
        """Everything in a container without descending into nested containers."""
        out: list[Node] = []
        stack = list(self.children.get(container.id, []))
        while stack:
            n = stack.pop()
            out.append(n)
            if n.kind == "directory":
                stack.extend(self.children.get(n.id, []))
        return out


# --- Configuration files ---------------------------------------------------------------


def config_targets(tree: Tree) -> list[tuple[Node, str]]:
    """Files the automatic plan runs the configuration analyzer on, with the format their path implies."""
    out = []
    for n in tree.nodes.values():
        if n.storage_path and n.sha256 and n.kind in ("file", "payload", "hardlink"):
            fmt = format_for_path(n.path, n.name)
            if fmt:
                out.append((n, fmt))
    return out


# --- Web applications ----------------------------------------------------------------------


@dataclass
class WebApp:
    anchor: Node
    roots: list[str]
    files: list[dict[str, Any]]
    truncated: bool = False

    def digest(self) -> str:
        """Hash of what the analyzer sees (virtual paths, roles, types and content hashes), for the cache key."""
        material = json.dumps(
            {"roots": self.roots, "files": [[f["path"], f["role"], f["type"], f["sha256"]] for f in self.files]}, sort_keys=True, separators=(",", ":")
        )
        return hashlib.sha256(material.encode()).hexdigest()

    def write_manifest(self, target: Path, resolve: Any) -> Path:
        files = []
        for f in self.files:
            try:
                stored = str(resolve(f["storage_path"])) if f["storage_path"] else None
            except ValueError:
                stored = None
            files.append({"path": f["path"], "role": f["role"], "type": f["type"], "file": stored})
        target.write_text(json.dumps({"roots": self.roots, "files": files}), encoding="utf-8")
        return target


def _is_web_dir(n: Node) -> bool:
    return n.kind == "directory" and n.name.lower() in WEB_DIR_NAMES


def _servers(tree: Tree, container: Node) -> list[Node]:
    out = []
    for n in tree.inside_container(container):
        if not n.storage_path:
            continue
        if n.file_type == "ELF" and n.name in SERVER_NAMES:
            out.append(n)
        elif n.name in SERVER_CONFIG_NAMES and (n.name != "uhttpd" or "/etc/config/" in n.path):
            out.append(n)
    return out


def _webapp(tree: Tree, anchor: Node, roots: list[Node], container: Node) -> WebApp | None:
    files: list[dict[str, Any]] = []
    truncated = False
    for root in roots:
        for n in tree.descendants(root, limit=MAX_MANIFEST_FILES + 1):
            if n.kind == "directory":
                continue
            if len(files) >= MAX_MANIFEST_FILES:
                truncated = True
                break
            files.append({"path": n.path, "role": "content", "type": n.file_type, "sha256": n.sha256, "storage_path": n.storage_path})
    for n in _servers(tree, container):
        role = "server" if n.file_type == "ELF" else "config"
        files.append({"path": n.path, "role": role, "type": n.file_type, "sha256": n.sha256, "storage_path": n.storage_path})
    if not files:
        return None
    files.sort(key=lambda f: (f["path"], f["role"]))
    return WebApp(anchor, sorted({r.path for r in roots}), files, truncated)


def find_webapps(tree: Tree) -> list[WebApp]:
    """One web application per filesystem: its web root directories, or its web server when there is no web root."""
    roots_by_container: dict[str, list[Node]] = {}
    for n in tree.nodes.values():
        if not _is_web_dir(n) or not tree.children.get(n.id):
            continue
        # Skip roots nested in another root (/www/web): the outer one covers them.
        parent = tree.nodes.get(n.parent_id or "")
        nested = False
        while parent is not None and parent.kind == "directory":
            if _is_web_dir(parent):
                nested = True
                break
            parent = tree.nodes.get(parent.parent_id or "")
        if not nested:
            roots_by_container.setdefault(tree.container(n).id, []).append(n)
    apps: list[WebApp] = []
    for container_id, roots in roots_by_container.items():
        roots.sort(key=lambda r: (len(r.path), r.path))
        app = _webapp(tree, roots[0], roots, tree.nodes[container_id])
        if app:
            apps.append(app)
    # Filesystems with a web server binary but no recognizable web root.
    for n in tree.nodes.values():
        if n.file_type == "ELF" and n.name in SERVER_NAMES and n.storage_path:
            container = tree.container(n)
            if container.id in roots_by_container or any(a.anchor.id == container.id for a in apps):
                continue
            app = _webapp(tree, container, [], container)
            if app:
                apps.append(app)
    return apps


def webapp_for(tree: Tree, anchor: Node) -> WebApp | None:
    """The web application for a manual run on a directory (used as the web root) or a filesystem."""
    if anchor.kind == "directory":
        return _webapp(tree, anchor, [anchor], tree.container(anchor))
    for app in find_webapps(tree):
        if app.anchor.id == anchor.id or tree.container(app.anchor).id == anchor.id:
            app.anchor = anchor
            return app
    return _webapp(tree, anchor, [], anchor)


# --- Dependencies ---------------------------------------------------------------------------


async def link_dependencies(session: AsyncSession, project_id: str, tree: Tree, deps: dict[str, list[str]]) -> int:
    """DEPENDS_ON edges from each ELF to the libraries it needs, found by name in the same filesystem.
    Symlinks (libc.so.0 -> libuClibc-0.9.33.so) are followed through their REFERENCES edge."""
    if not deps:
        return 0
    await session.execute(
        delete(ArtifactRelationshipRow).where(ArtifactRelationshipRow.source_id.in_(list(deps)), ArtifactRelationshipRow.kind == "DEPENDS_ON")
    )
    links = dict(
        (
            await session.execute(
                select(ArtifactRelationshipRow.source_id, ArtifactRelationshipRow.target_id).where(
                    ArtifactRelationshipRow.project_id == project_id, ArtifactRelationshipRow.kind == "REFERENCES"
                )
            )
        ).all()
    )
    by_container: dict[str, dict[str, Node]] = {}
    rows = []
    now = now_ms()
    for source_id, libraries in deps.items():
        node = tree.nodes.get(source_id)
        if node is None:
            continue
        container = tree.container(node)
        index = by_container.get(container.id)
        if index is None:
            index = {}
            for n in tree.inside_container(container):
                if n.kind in ("file", "symlink", "hardlink", "payload"):
                    index.setdefault(n.name, n)
            by_container[container.id] = index
        seen: set[str] = set()
        for lib in libraries:
            target = index.get(PurePosixPath(str(lib)).name)
            hops = 0
            while target is not None and target.kind == "symlink" and target.id in links and hops < 8:
                target = tree.nodes.get(links[target.id])
                hops += 1
            if target is None or target.id == source_id or target.id in seen:
                continue
            seen.add(target.id)
            rows.append({"project_id": project_id, "source_id": source_id, "target_id": target.id, "kind": "DEPENDS_ON",
                         "details": {"library": str(lib)[:255]}, "created_at": now})  # fmt: skip
    for start in range(0, len(rows), 1000):
        await session.execute(insert(ArtifactRelationshipRow), rows[start : start + 1000])
    return len(rows)
