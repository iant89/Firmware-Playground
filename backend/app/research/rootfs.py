"""Builds a disposable copy of an extracted root filesystem for one emulation run.

The API sends a manifest (virtual path, kind, blob hash, mode, link target) built from the artifact
tree, and stages the blobs in the task's spool directory; the worker copies them into its scratch
workspace. The worker never sees the project data directory itself. Paths
come from hostile archives, so:

- every path is normalized inside the new root; `..` can never climb out of it;
- directories and files are created first and symbolic links last, so no link can redirect a write;
- link targets are rewritten as relative links that stay inside the root (an absolute target such as
  `/bin/busybox` would otherwise resolve against the worker's own filesystem);
- set-user-ID, set-group-ID and sticky bits are dropped; files keep their execute bits;
- the number of entries and the bytes copied are capped.
"""

from __future__ import annotations

import os
import posixpath
import shutil
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class RootfsError(Exception):
    pass


@dataclass
class Built:
    root: Path
    files: int = 0
    directories: int = 0
    links: int = 0
    bytes: int = 0
    skipped: list[str] = field(default_factory=list)


def guest_path(path: str) -> str:
    """Normalized absolute guest path; `..` cannot climb above `/`."""
    parts: list[str] = []
    for part in str(path).replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            continue
        if "\0" in part:
            raise RootfsError("path contains a NUL byte")
        parts.append(part)
    return "/" + "/".join(parts)


def host_path(root: Path, path: str) -> Path:
    clean = guest_path(path)
    return root / clean.lstrip("/") if clean != "/" else root


def relative_link(link_path: str, target: str) -> str:
    """A relative link target for `link_path` that resolves to the same guest path and never leaves the root."""
    link = guest_path(link_path)
    base = posixpath.dirname(link)
    resolved = guest_path(target if target.startswith("/") else posixpath.join(base, target))
    rel = posixpath.relpath(resolved, base)
    return rel


BLOB = __import__("re").compile(r"^[0-9a-f]{64}$")


def _source(blobs: Path, blob: str) -> Path:
    if not isinstance(blob, str) or not BLOB.match(blob):
        raise RootfsError(f"bad blob name {blob!r}")
    src = blobs / blob
    if src.is_symlink() or not src.is_file():
        raise RootfsError(f"blob {blob[:12]} is missing")
    return src


def build(manifest: list[dict[str, Any]], blobs: Path, root: Path, *, max_entries: int, max_bytes: int) -> Built:
    root.mkdir(parents=True, exist_ok=True)
    out = Built(root)
    if len(manifest) > max_entries:
        raise RootfsError(f"root filesystem has {len(manifest):,} entries, over the {max_entries:,} limit")
    entries = sorted(manifest, key=lambda e: (guest_path(e.get("path", "/")).count("/"), guest_path(e.get("path", "/"))))
    links = []
    for entry in entries:
        kind = entry.get("kind")
        path = guest_path(entry.get("path") or "/")
        dest = host_path(root, path)
        if kind == "directory":
            dest.mkdir(parents=True, exist_ok=True)
            out.directories += 1
        elif kind == "file":
            blob = entry.get("blob")
            if not blob:
                out.skipped.append(path)
                continue
            src = _source(blobs, blob)
            size = src.stat().st_size
            if out.bytes + size > max_bytes:
                raise RootfsError(f"root filesystem is over the {max_bytes:,} byte limit")
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists() or dest.is_symlink():
                continue
            shutil.copyfile(src, dest)
            mode = int(entry.get("mode") or 0o644) & 0o777
            os.chmod(dest, mode | 0o400)
            out.files += 1
            out.bytes += size
        elif kind in ("symlink", "hardlink"):
            links.append((path, entry))
        else:
            out.skipped.append(path)
    for path, entry in links:
        dest = host_path(root, path)
        target = str(entry.get("target") or "")
        if not target:
            out.skipped.append(path)
            continue
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists() or dest.is_symlink():
            continue
        # Hard links become symbolic links to the same guest path; the content is the same.
        os.symlink(relative_link(path, target), dest)
        out.links += 1
    return out


def place_binary(blobs: Path, blob: str, dest: Path) -> Path:
    """Copies a standalone binary (not inside an extracted filesystem) into the workspace."""
    src = _source(blobs, blob)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src, dest)
    os.chmod(dest, 0o755)
    return dest
