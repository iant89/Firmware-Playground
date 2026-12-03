"""Filesystem diff of two firmware projects (spec section 23: files, filesystems, executables, libraries, hashes).

Works on artifact rows only (paths, types, hashes, modes), so it runs in the
API process: no firmware bytes are read here.

The two artifact trees are matched top-down. Containers (carved regions,
decompressed streams, payloads) match by a label made from their name with
the firmware's own name and the offset removed (`router.bin@0x6000.gzip`
becomes `gzip`), then by type and order, so a kernel that moved or was renamed
still pairs up. Inside a matched container, files and directories match by
their virtual path. Files that exist on one side only but have the same
content as a file on the other side are reported as moved.

Each entry is `+` added, `-` removed, `~` modified (content, type or link
target), `metadata` (mode or owner only), `moved`, or unchanged.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import ArtifactRow

CONTAINER_KINDS = {"carved", "stream", "payload", "firmware"}
STATUSES = ("added", "removed", "modified", "moved", "metadata", "unchanged")
META_KEYS = ("mode", "uid", "gid")
_OFFSET = re.compile(r"@0x[0-9a-fA-F]+")


@dataclass
class Node:
    id: str
    parent_id: str | None
    kind: str
    name: str
    path: str
    file_type: str | None
    sha256: str | None
    size: int | None
    offset: int | None
    details: dict[str, Any]
    children: list[Node] = field(default_factory=list)

    @property
    def container(self) -> bool:
        return self.kind in CONTAINER_KINDS

    @property
    def link_target(self) -> str | None:
        value = self.details.get("link_target")
        return str(value) if value is not None else None


@dataclass
class Tree:
    root: Node
    nodes: dict[str, Node]

    @classmethod
    def build(cls, nodes: list[Node], root_id: str) -> Tree:
        by_id = {n.id: n for n in nodes}
        for n in nodes:
            n.children = []
        for n in nodes:
            if n.parent_id and n.parent_id in by_id:
                by_id[n.parent_id].children.append(n)
        for n in nodes:
            n.children.sort(key=lambda c: (c.offset if c.offset is not None else -1, c.path, c.name, c.id))
        return cls(by_id[root_id], by_id)


async def load_tree(session: AsyncSession, project_id: str, root_id: str) -> Tree:
    rows = (
        await session.execute(
            select(
                ArtifactRow.id, ArtifactRow.parent_id, ArtifactRow.kind, ArtifactRow.name, ArtifactRow.path, ArtifactRow.file_type,
                ArtifactRow.sha256, ArtifactRow.size, ArtifactRow.offset, ArtifactRow.details,
            ).where(ArtifactRow.project_id == project_id)
        )
    ).all()  # fmt: skip
    nodes = [Node(r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7], r[8], dict(r[9] or {})) for r in rows]
    return Tree.build(nodes, root_id)


def container_label(node: Node, root_name: str) -> str:
    name = node.name
    if root_name and name.startswith(root_name):
        name = name[len(root_name) :]
    name = _OFFSET.sub("", name).lstrip(".-_ ") or (node.file_type or node.kind).lower()
    return name[:120]


def _entries_in(container: Node) -> list[Node]:
    """Files and directories inside a container, without entering nested containers."""
    out: list[Node] = []
    stack = [c for c in container.children if not c.container]
    while stack:
        n = stack.pop()
        out.append(n)
        stack.extend(c for c in n.children if not c.container)
    return out


def _nested_containers(container: Node) -> list[Node]:
    """Containers directly below this one: its own children, and those under its files (an archive inside a filesystem)."""
    out = [c for c in container.children if c.container]
    for entry in _entries_in(container):
        out.extend(c for c in entry.children if c.container)
    return out


def _pair_containers(a: list[Node], b: list[Node], root_a: str, root_b: str) -> tuple[list[tuple[Node, Node]], list[Node], list[Node]]:
    pairs: list[tuple[Node, Node]] = []
    rest_b = list(b)
    rest_a: list[Node] = []
    for x in a:
        label = container_label(x, root_a)
        match = next((y for y in rest_b if container_label(y, root_b) == label), None)
        if match is None:
            rest_a.append(x)
        else:
            pairs.append((x, match))
            rest_b.remove(match)
    # Renamed or moved: same kind and type, in order.
    still_a: list[Node] = []
    for x in rest_a:
        match = next((y for y in rest_b if y.kind == x.kind and y.file_type == x.file_type), None)
        if match is None:
            still_a.append(x)
        else:
            pairs.append((x, match))
            rest_b.remove(match)
    return pairs, still_a, rest_b


def _metadata_changes(x: Node, y: Node) -> list[str]:
    return [k for k in META_KEYS if x.details.get(k) is not None and y.details.get(k) is not None and x.details.get(k) != y.details.get(k)]


def _entry(status: str, x: Node | None, y: Node | None, container: str, changes: list[str] | None = None, **extra: Any) -> dict[str, Any]:
    ref = y or x
    assert ref is not None
    changes = changes or []
    out = {
        "status": status,
        "path": ref.path,
        "container": container,
        "kind": ref.kind,
        "type_a": x.file_type if x else None,
        "type_b": y.file_type if y else None,
        "size_a": x.size if x else None,
        "size_b": y.size if y else None,
        "sha256_a": x.sha256 if x else None,
        "sha256_b": y.sha256 if y else None,
        "a_id": x.id if x else None,
        "b_id": y.id if y else None,
        "changes": changes,
    }
    if x and y:
        for k in META_KEYS:
            if k in changes:
                out[f"{k}_a"], out[f"{k}_b"] = x.details.get(k), y.details.get(k)
        if x.link_target != y.link_target:
            out["link_a"], out["link_b"] = x.link_target, y.link_target
    elif ref.link_target is not None:
        out["link_a" if x else "link_b"] = ref.link_target
    out.update(extra)
    return out


def _compare(x: Node, y: Node, container: str) -> dict[str, Any]:
    changes: list[str] = []
    if x.kind != y.kind or x.file_type != y.file_type:
        changes.append("type")
    if x.sha256 != y.sha256 and (x.sha256 or y.sha256):
        changes.append("content")
    if x.link_target != y.link_target:
        changes.append("link")
    meta = _metadata_changes(x, y)
    changes += meta
    if "type" in changes or "content" in changes or "link" in changes:
        status = "modified"
    elif meta:
        status = "metadata"
    else:
        status = "unchanged"
    return _entry(status, x, y, container, changes)


def _one_side(status: str, node: Node, container: str, out: list[dict[str, Any]], root_name: str, side: str) -> None:
    """Every entry and nested container under an unmatched container is added (or removed) too."""
    x, y = (node, None) if side == "a" else (None, node)
    out.append(_entry(status, x, y, container, container_entry=True))
    inner = f"{container} › {container_label(node, root_name)}" if container else container_label(node, root_name)
    for e in _entries_in(node):
        out.append(_entry(status, e if side == "a" else None, e if side == "b" else None, inner))
    for c in _nested_containers(node):
        _one_side(status, c, inner, out, root_name, side)


def diff_trees(a: Tree, b: Tree) -> dict[str, Any]:
    """The filesystem diff: every artifact of both trees, paired, with a status."""
    root_a, root_b = a.root.name, b.root.name
    out: list[dict[str, Any]] = []

    def walk(x: Node, y: Node, container: str) -> None:
        entries_a = {e.path: e for e in _entries_in(x)}
        entries_b = {e.path: e for e in _entries_in(y)}
        for path in sorted(entries_a.keys() | entries_b.keys()):
            ea, eb = entries_a.get(path), entries_b.get(path)
            if ea and eb:
                out.append(_compare(ea, eb, container))
            elif ea:
                out.append(_entry("removed", ea, None, container))
            elif eb:
                out.append(_entry("added", None, eb, container))
        pairs, only_a, only_b = _pair_containers(_nested_containers(x), _nested_containers(y), root_a, root_b)
        for ca, cb in pairs:
            label = container_label(cb, root_b)
            out.append({**_compare(ca, cb, container), "container_entry": True, "label": label})
            walk(ca, cb, f"{container} › {label}" if container else label)
        for c in only_a:
            _one_side("removed", c, container, out, root_a, "a")
        for c in only_b:
            _one_side("added", c, container, out, root_b, "b")

    walk(a.root, b.root, "")
    _detect_moves(out)
    for e in out:
        e.setdefault("container_entry", False)
    counts = {s: 0 for s in STATUSES}
    by_type: dict[str, dict[str, int]] = {}
    for e in out:
        counts[e["status"]] += 1
        if e["kind"] == "directory" or e["container_entry"]:
            continue
        t = e["type_b"] or e["type_a"] or "UNKNOWN"
        bucket = by_type.setdefault(t, {s: 0 for s in STATUSES})
        bucket[e["status"]] += 1
    order = {s: i for i, s in enumerate(STATUSES)}
    out.sort(key=lambda e: (e["container"], e["path"], order[e["status"]]))
    return {
        "counts": counts,
        "by_type": by_type,
        "files": {
            "added": sum(1 for e in out if e["status"] == "added" and e["kind"] != "directory" and not e["container_entry"]),
            "removed": sum(1 for e in out if e["status"] == "removed" and e["kind"] != "directory" and not e["container_entry"]),
            "modified": sum(1 for e in out if e["status"] == "modified" and e["kind"] != "directory" and not e["container_entry"]),
        },
        "entries": out,
    }


def _detect_moves(out: list[dict[str, Any]]) -> None:
    """A removed file and an added file with the same content (unique on both sides) is one moved file."""
    removed: dict[str, list[int]] = {}
    added: dict[str, list[int]] = {}
    for i, e in enumerate(out):
        if e["kind"] == "directory" or e.get("container_entry"):
            continue
        if e["status"] == "removed" and e["sha256_a"] and (e["size_a"] or 0) > 0:
            removed.setdefault(e["sha256_a"], []).append(i)
        elif e["status"] == "added" and e["sha256_b"] and (e["size_b"] or 0) > 0:
            added.setdefault(e["sha256_b"], []).append(i)
    drop: set[int] = set()
    for digest, ia in removed.items():
        ib = added.get(digest)
        if len(ia) != 1 or not ib or len(ib) != 1:
            continue
        ea, eb = out[ia[0]], out[ib[0]]
        eb.update(
            status="moved", type_a=ea["type_a"], size_a=ea["size_a"], sha256_a=ea["sha256_a"], a_id=ea["a_id"],
            from_path=ea["path"], from_container=ea["container"], changes=["path"],
        )  # fmt: skip
        drop.add(ia[0])
    if drop:
        out[:] = [e for i, e in enumerate(out) if i not in drop]
