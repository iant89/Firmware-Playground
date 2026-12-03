"""Writes export archives (gzip-compressed tar).

Layout of a tree export, from the chosen artifact down:

- directories become directory entries, files become regular files, symbolic
  links become symbolic links (never followed: the target is only text);
- an artifact that has bytes and also has children (a filesystem image, a
  compressed stream) is written as a file, and its children go in a sibling
  directory named `<name>.extracted/`;
- devices, FIFOs, sockets and links without content are not written as entries
  (extracting them would need root); they are listed in the manifest.

Every archive ends with `firmware-playground-manifest.json`, which keeps the
metadata a tar header cannot (artifact ids, types, hashes, offsets, provenance,
original modes and owners), and `SHA256SUMS` for every regular file. The
manifest is written last because it records how each artifact was written.
Modes are kept up to 0o777; set-id bits and owners are only in the manifest.

Names come from firmware and are never trusted: each path component is checked
again here, and file bytes are read from the project's content store only.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MANIFEST_NAME = "firmware-playground-manifest.json"
CHECKSUMS_NAME = "SHA256SUMS"
FORMAT = "firmware-playground-export"
FORMAT_VERSION = 1
COPY_CHUNK = 1 << 20


class ExportTooLarge(ValueError):
    pass


@dataclass
class Entry:
    """One artifact as it goes into an archive."""

    id: str
    parent_id: str | None
    kind: str
    name: str
    path: str
    file_type: str | None
    storage_path: str | None
    size: int | None
    sha256: str | None
    details: dict[str, Any]
    meta: dict[str, Any]


def safe_component(name: str) -> str:
    cleaned = "".join(ch for ch in name.replace("/", "_").replace("\\", "_") if ch.isprintable()).strip()
    if cleaned in ("", ".", ".."):
        cleaned = "_" + cleaned.replace(".", "_") if cleaned else "_unnamed"
    return cleaned[:255]


def layout(entries: list[Entry], root_id: str, prefix: str) -> dict[str, str]:
    """Archive path for the root and every descendant: id -> path inside the archive."""
    by_id = {e.id: e for e in entries}
    children: dict[str, list[Entry]] = {}
    for e in entries:
        if e.parent_id:
            children.setdefault(e.parent_id, []).append(e)
    out: dict[str, str] = {}
    root = by_id[root_id]
    out[root.id] = f"{prefix}/{safe_component(root.name)}" if prefix else safe_component(root.name)
    stack = [root]
    while stack:
        node = stack.pop()
        base = out[node.id]
        kids = sorted(children.get(node.id, []), key=lambda e: (e.name, e.id))
        if not kids:
            continue
        holder = base if node.kind == "directory" or not node.storage_path else f"{base}.extracted"
        used: set[str] = set()
        for kid in kids:
            name = safe_component(kid.name)
            unique, n = name, 1
            while unique in used or (kid.storage_path and f"{unique}.extracted" in used):
                n += 1
                unique = f"{name}~{n}"
            used.add(unique)
            out[kid.id] = f"{holder}/{unique}"
            stack.append(kid)
    return out


@dataclass
class TarWriter:
    """A gzip tar with a running SHA-256 of every regular file, and a byte budget."""

    target: Path
    max_bytes: int
    mtime: int = field(default_factory=lambda: int(time.time()))
    written: int = 0
    sums: list[tuple[str, str]] = field(default_factory=list)
    _tar: tarfile.TarFile | None = None

    def __enter__(self) -> TarWriter:
        self._tar = tarfile.open(self.target, mode="w:gz", compresslevel=3, format=tarfile.PAX_FORMAT)  # noqa: SIM115
        return self

    def __exit__(self, *exc: object) -> None:
        assert self._tar is not None
        if exc[0] is None:
            self.add_bytes(CHECKSUMS_NAME, "".join(f"{digest}  {name}\n" for name, digest in self.sums).encode(), checksum=False)
        self._tar.close()

    def _info(self, name: str, kind: bytes, mode: int, mtime: int | None) -> tarfile.TarInfo:
        info = tarfile.TarInfo(name)
        info.type = kind
        info.mode = mode & 0o777
        info.mtime = mtime if isinstance(mtime, int) and mtime >= 0 else self.mtime
        info.uname = info.gname = ""
        return info

    def _budget(self, size: int) -> None:
        self.written += size
        if self.written > self.max_bytes:
            raise ExportTooLarge(f"the export is larger than the {self.max_bytes:,} byte limit (FP_EXPORT_MAX_BYTES)")

    def add_bytes(self, name: str, data: bytes, *, mode: int = 0o644, mtime: int | None = None, checksum: bool = True) -> None:
        assert self._tar is not None
        self._budget(len(data))
        info = self._info(name, tarfile.REGTYPE, mode, mtime)
        info.size = len(data)
        self._tar.addfile(info, io.BytesIO(data))
        if checksum:
            self.sums.append((name, hashlib.sha256(data).hexdigest()))

    def add_file(self, name: str, source: Path, *, mode: int = 0o644, mtime: int | None = None) -> None:
        """Copies a stored file. Opened without following links, read in chunks, hashed on the way."""
        assert self._tar is not None
        fd = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, "rb") as handle:
            size = os.fstat(handle.fileno()).st_size
            self._budget(size)
            info = self._info(name, tarfile.REGTYPE, mode, mtime)
            info.size = size
            digest = hashlib.sha256()

            class _Hashing(io.RawIOBase):
                def readinto(self, buffer: Any) -> int:
                    chunk = handle.read(min(len(buffer), COPY_CHUNK))
                    digest.update(chunk)
                    buffer[: len(chunk)] = chunk
                    return len(chunk)

                def readable(self) -> bool:
                    return True

            self._tar.addfile(info, io.BufferedReader(_Hashing(), COPY_CHUNK))
        self.sums.append((name, digest.hexdigest()))

    def add_dir(self, name: str, *, mode: int = 0o755, mtime: int | None = None) -> None:
        assert self._tar is not None
        self._tar.addfile(self._info(name, tarfile.DIRTYPE, mode | 0o700, mtime))

    def add_symlink(self, name: str, target: str, *, mtime: int | None = None) -> None:
        assert self._tar is not None
        info = self._info(name, tarfile.SYMTYPE, 0o777, mtime)
        info.linkname = target[:4096]
        self._tar.addfile(info)


def entry_record(e: Entry, archive_path: str | None, *, written_as: str) -> dict[str, Any]:
    return {
        "id": e.id,
        "parent_id": e.parent_id,
        "archive_path": archive_path,
        "written_as": written_as,
        "kind": e.kind,
        "name": e.name,
        "virtual_path": e.path,
        "file_type": e.file_type,
        "size": e.size,
        "sha256": e.sha256,
        **e.meta,
        "details": e.details,
    }


def _mode(e: Entry, default: int) -> int:
    mode = e.details.get("mode")
    return mode & 0o777 if isinstance(mode, int) and mode & 0o777 else default


def write_tree(
    writer: TarWriter,
    entries: list[Entry],
    root_id: str,
    resolve: Callable[[str], Path],
    *,
    prefix: str = "",
    include: Callable[[Entry], bool] | None = None,
) -> list[dict[str, Any]]:
    """Writes the root and its descendants. With `include`, only the matching files are written (their directories
    are created implicitly by the paths). Returns one manifest record per artifact."""
    paths = layout(entries, root_id, prefix)
    records = []
    by_id = {e.id: e for e in entries}
    for artifact_id, apath in sorted(paths.items(), key=lambda kv: kv[1]):
        e = by_id[artifact_id]
        mtime = e.details.get("mtime") if isinstance(e.details.get("mtime"), int) else None
        if include is not None and not include(e):
            continue
        written = "skipped"
        if e.storage_path:
            try:
                writer.add_file(apath, resolve(e.storage_path), mode=_mode(e, 0o644), mtime=mtime)
                written = "file"
            except (FileNotFoundError, ValueError):
                written = "missing"
        elif e.kind == "directory":
            if include is None:
                writer.add_dir(apath, mode=_mode(e, 0o755), mtime=mtime)
            written = "directory"
        elif e.kind == "symlink" and isinstance(e.details.get("link_target"), str):
            writer.add_symlink(apath, e.details["link_target"], mtime=mtime)
            written = "symlink"
        records.append(entry_record(e, apath if written in ("file", "directory", "symlink") else None, written_as=written))
    return records


def manifest(kind: str, *, project: dict[str, Any], root: dict[str, Any] | None, records: list[dict[str, Any]], extra: dict[str, Any] | None = None) -> bytes:
    doc = {
        "format": FORMAT,
        "format_version": FORMAT_VERSION,
        "kind": kind,
        "exported_at": int(time.time() * 1000),
        "project": project,
        "root": root,
        "artifacts": records,
        **(extra or {}),
    }
    return json.dumps(doc, indent=1, ensure_ascii=False, default=str).encode()


def jsonl(rows: Iterable[dict[str, Any]]) -> bytes:
    return "".join(json.dumps(r, ensure_ascii=False, separators=(",", ":"), default=str) + "\n" for r in rows).encode()
