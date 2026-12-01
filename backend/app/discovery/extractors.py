"""Native extractors. These run only inside the sandboxed worker process (see `worker.py`).

Each extractor reads one input file and reports what it finds through a `Sink`.
The sink writes file contents to numbered blobs in the output directory and
records every entry (file, directory, symlink, device...) in a JSON-lines
manifest. Nothing here creates a path taken from the input: blob names are
counters, and entry paths are only written into the manifest as text.

The sink enforces the byte and entry limits. The worker process also runs under
kernel resource limits, so a bug here still cannot exhaust the host.
"""

from __future__ import annotations

import bz2
import json
import lzma
import stat
import struct
import tarfile
import zipfile
import zlib
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import IO, Any

from app.discovery.parsers import cpio_header, cpio_layout

READ_CHUNK = 1 << 20
MAX_LINK_TARGET = 4096


class LimitReached(Exception):
    """The extraction hit a configured limit. What was written so far is kept."""


class Unsupported(Exception):
    """The input uses a variant this extractor cannot handle (another tool might)."""


class Sink:
    def __init__(self, out_dir: Path, *, max_file_bytes: int, max_total_bytes: int, max_entries: int) -> None:
        self.out_dir = out_dir
        self.blob_dir = out_dir / "blobs"
        self.blob_dir.mkdir(parents=True, exist_ok=True)
        self.manifest = (out_dir / "manifest.jsonl").open("w", encoding="utf-8")
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes
        self.max_entries = max_entries
        self.total_bytes = 0
        self.entries = 0
        self._blob_counter = 0

    def _emit(self, record: dict[str, Any]) -> None:
        self.manifest.write(json.dumps(record, separators=(",", ":")) + "\n")
        self.manifest.flush()

    def meta(self, **fields: Any) -> None:
        self._emit({"t": "meta", **fields})

    def _count_entry(self) -> None:
        if self.entries >= self.max_entries:
            raise LimitReached(f"entry limit of {self.max_entries} reached")
        self.entries += 1

    def entry(self, path: str | None, kind: str, **fields: Any) -> None:
        """A non-file entry: dir, symlink, hardlink, device, fifo or socket."""
        self._count_entry()
        self._emit({"t": "entry", "path": path, "type": kind, **fields})

    def file(self, path: str | None, chunks: Iterable[bytes], **fields: Any) -> None:
        """A regular file. Content is truncated at the per-file limit and stops at the total limit."""
        self._count_entry()
        self._blob_counter += 1
        blob = f"blobs/{self._blob_counter:07d}"
        written, truncated, total_hit = 0, False, False
        with (self.out_dir / blob).open("wb") as handle:
            for chunk in chunks:
                room = min(self.max_file_bytes - written, self.max_total_bytes - self.total_bytes)
                if len(chunk) > room:
                    chunk = chunk[: max(room, 0)]
                    if self.max_total_bytes - self.total_bytes <= len(chunk):
                        total_hit = True
                    truncated = True
                handle.write(chunk)
                written += len(chunk)
                self.total_bytes += len(chunk)
                if truncated:
                    break
        self._emit({"t": "entry", "path": path, "type": "file", "blob": blob, "size": written, "truncated": truncated, **fields})
        if total_hit:
            raise LimitReached(f"extracted byte limit of {self.max_total_bytes} reached")

    def close(self) -> None:
        self.manifest.close()


def _stream(handle: IO[bytes], length: int | None = None) -> Iterator[bytes]:
    remaining = length
    while remaining is None or remaining > 0:
        chunk = handle.read(READ_CHUNK if remaining is None else min(READ_CHUNK, remaining))
        if not chunk:
            return
        if remaining is not None:
            remaining -= len(chunk)
        yield chunk


# --- Compressed streams ---------------------------------------------------------------


def _decompress(path: Path, sink: Sink, make: Callable[[], Any], name: str | None = None) -> None:
    """Decompresses one stream. Reports how many input bytes it used, so the caller knows its true size."""
    decomp = make()
    consumed = 0
    state = {"error": None}

    def chunks() -> Iterator[bytes]:
        nonlocal consumed
        with path.open("rb") as handle:
            pending = b""
            while not decomp.eof:
                if not pending:
                    pending = handle.read(READ_CHUNK)
                    if not pending:
                        state["error"] = "compressed stream ended early"
                        return
                    consumed += len(pending)
                try:
                    out = decomp.decompress(pending, READ_CHUNK)
                except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError) as exc:
                    state["error"] = f"corrupt compressed data: {exc}"
                    return
                pending = b""
                if out:
                    yield out
                # Drain output the decompressor is still holding before feeding more input.
                while not decomp.eof and getattr(decomp, "needs_input", True) is False:
                    try:
                        out = decomp.decompress(b"", READ_CHUNK)
                    except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError) as exc:
                        state["error"] = f"corrupt compressed data: {exc}"
                        return
                    if not out:
                        break
                    yield out

    sink.file(name, chunks(), role="stream")
    unused = len(getattr(decomp, "unused_data", b""))
    sink.meta(consumed=consumed - unused if decomp.eof else None, complete=bool(decomp.eof), error=state["error"])
    if state["error"] and not decomp.eof:
        raise ValueError(state["error"])


class _Zlib:
    """zlib's decompressobj with the same `eof`/`needs_input` shape as lzma and bz2."""

    def __init__(self, wbits: int) -> None:
        self._obj = zlib.decompressobj(wbits)
        self._tail = b""

    @property
    def eof(self) -> bool:
        return self._obj.eof

    @property
    def unused_data(self) -> bytes:
        return self._obj.unused_data

    @property
    def needs_input(self) -> bool:
        return not self._obj.unconsumed_tail

    def decompress(self, data: bytes, max_length: int) -> bytes:
        data = self._obj.unconsumed_tail + data
        return self._obj.decompress(data, max_length)


def gzip_name(path: Path) -> str | None:
    with path.open("rb") as handle:
        head = handle.read(10)
        if len(head) < 10 or not head[3] & 0x08:
            return None
        if head[3] & 0x04:
            (xlen,) = struct.unpack("<H", handle.read(2))
            handle.read(xlen)
        raw = handle.read(256).split(b"\0", 1)[0]
    return raw.decode("latin-1") or None


def extract_gzip(path: Path, sink: Sink) -> None:
    _decompress(path, sink, lambda: _Zlib(31), name=gzip_name(path))


def extract_xz(path: Path, sink: Sink) -> None:
    _decompress(path, sink, lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ))


def extract_lzma(path: Path, sink: Sink) -> None:
    _decompress(path, sink, lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE))


def extract_bzip2(path: Path, sink: Sink) -> None:
    _decompress(path, sink, bz2.BZ2Decompressor)


# --- Archives -------------------------------------------------------------------------


def extract_tar(path: Path, sink: Sink) -> None:
    with tarfile.open(path, mode="r:") as archive:
        for member in archive:
            name = member.name
            common = {"mode": member.mode & 0o7777, "uid": member.uid, "gid": member.gid, "mtime": int(member.mtime)}
            if member.isreg():
                handle = archive.extractfile(member)
                sink.file(name, _stream(handle, member.size) if handle else iter(()), **common)
            elif member.isdir():
                sink.entry(name, "dir", **common)
            elif member.issym():
                sink.entry(name, "symlink", target=member.linkname[:MAX_LINK_TARGET], **common)
            elif member.islnk():
                sink.entry(name, "hardlink", target=member.linkname[:MAX_LINK_TARGET], **common)
            elif member.ischr() or member.isblk():
                sink.entry(name, "device", device=f"{'c' if member.ischr() else 'b'} {member.devmajor}:{member.devminor}", **common)
            elif member.isfifo():
                sink.entry(name, "fifo", **common)


def extract_zip(path: Path, sink: Sink) -> None:
    with zipfile.ZipFile(path) as archive:
        for info in archive.infolist():
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            common = {"mode": unix_mode & 0o7777 if unix_mode else None, "compressed_size": info.compress_size}
            if info.flag_bits & 0x1:
                sink.entry(info.filename, "encrypted", size=info.file_size, **common)
                continue
            if info.is_dir():
                sink.entry(info.filename, "dir", **common)
                continue
            try:
                handle = archive.open(info)
            except NotImplementedError:
                sink.entry(info.filename, "unsupported", size=info.file_size, reason="compression method", **common)
                continue
            with handle:
                if stat.S_ISLNK(unix_mode):
                    target = handle.read(MAX_LINK_TARGET).decode("utf-8", "replace")
                    sink.entry(info.filename, "symlink", target=target, **common)
                else:
                    sink.file(info.filename, _safe_zip_stream(handle), **common)


def _safe_zip_stream(handle: IO[bytes]) -> Iterator[bytes]:
    try:
        yield from _stream(handle)
    except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, OSError, EOFError) as exc:
        raise ValueError(f"corrupt ZIP member: {exc}") from exc


def extract_cpio(path: Path, sink: Sink) -> None:
    with path.open("rb") as handle:
        at = 0
        magic = handle.read(6)
        while True:
            handle.seek(at)
            raw = handle.read(110)
            parsed = cpio_header(raw)
            if parsed is None or raw[:6] != magic:
                raise ValueError(f"corrupt CPIO header at offset {at}")
            header_len, name_size, file_size, mode = parsed
            if not 0 < name_size <= 4096:
                raise ValueError(f"bad CPIO name length at offset {at}")
            handle.seek(at + header_len)
            name = handle.read(name_size).rstrip(b"\0").decode("utf-8", "replace")
            data_off, next_off = cpio_layout(magic, header_len, name_size, file_size)
            if name == "TRAILER!!!":
                return
            handle.seek(at + data_off)
            kind = stat.S_IFMT(mode)
            common = {"mode": mode & 0o7777}
            if kind == stat.S_IFREG:
                sink.file(name, _stream(handle, file_size), **common)
            elif kind == stat.S_IFDIR:
                sink.entry(name, "dir", **common)
            elif kind == stat.S_IFLNK:
                target = handle.read(min(file_size, MAX_LINK_TARGET)).decode("utf-8", "replace")
                sink.entry(name, "symlink", target=target, **common)
            elif kind in (stat.S_IFCHR, stat.S_IFBLK):
                sink.entry(name, "device", **common)
            elif kind == stat.S_IFIFO:
                sink.entry(name, "fifo", **common)
            elif kind == stat.S_IFSOCK:
                sink.entry(name, "socket", **common)
            at += next_off


def extract_squashfs(path: Path, sink: Sink) -> None:
    from PySquashfsImage import SquashFsImage

    with path.open("rb") as handle:
        magic = handle.read(4)
    if magic != b"hsqs":
        raise Unsupported("only little-endian SquashFS 4.x is supported natively")
    try:
        image = SquashFsImage.from_file(str(path))
    except (ImportError, ModuleNotFoundError, KeyError) as exc:
        raise Unsupported(f"SquashFS compression not supported natively: {exc}") from exc
    with image:
        for item in image:
            name = item.path
            if name in ("", "/"):
                continue
            common = {"mode": item.mode & 0o7777, "uid": item.uid, "gid": item.gid, "mtime": item.time}
            if item.is_dir:
                sink.entry(name, "dir", **common)
            elif item.is_file:
                sink.file(name, item.iter_bytes(), **common)
            elif item.is_symlink:
                sink.entry(name, "symlink", target=item.readlink()[:MAX_LINK_TARGET], **common)
            elif item.is_char_device or item.is_block_device:
                sink.entry(name, "device", device=f"{'c' if item.is_char_device else 'b'} {item.major}:{item.minor}", **common)
            elif item.is_fifo:
                sink.entry(name, "fifo", **common)
            elif item.is_socket:
                sink.entry(name, "socket", **common)


# --- Firmware containers --------------------------------------------------------------

UIMAGE_EXT = {1: ".gz", 2: ".bz2", 3: ".lzma", 4: ".lzo", 5: ".lz4", 6: ".zst"}


def extract_uimage(path: Path, sink: Sink) -> None:
    with path.open("rb") as handle:
        head = handle.read(64)
        if len(head) < 64:
            raise ValueError("truncated uImage header")
        data_size, img_type, comp = struct.unpack_from(">I", head, 12)[0], head[30], head[31]
        name = head[32:64].split(b"\0", 1)[0].decode("latin-1").strip()
        safe = "".join(ch if ch.isalnum() or ch in "-_." else "_" for ch in name)[:64] or "payload"
        ext = UIMAGE_EXT.get(comp, "")
        if img_type == 4:  # multi-file image: a zero-terminated list of sizes, then the images
            sizes = []
            while len(sizes) < 64:
                (size,) = struct.unpack(">I", handle.read(4) or b"\0\0\0\0")
                if size == 0:
                    break
                sizes.append(size)
            for index, size in enumerate(sizes):
                start = handle.tell()
                sink.file(f"{safe}.part{index}{ext}", _stream(handle, size), role="payload")
                handle.seek(start + ((size + 3) & ~3))
            return
        sink.file(f"{safe}{ext}", _stream(handle, data_size), role="payload")


def extract_trx(path: Path, sink: Sink) -> None:
    with path.open("rb") as handle:
        head = handle.read(32)
        _, length, _, _, version = struct.unpack_from("<IIIHH", head)
        count = 3 if version == 1 else 4
        offsets = [o for o in struct.unpack_from(f"<{count}I", head + b"\0" * 4, 16) if o]
        for index, start in enumerate(offsets):
            end = offsets[index + 1] if index + 1 < len(offsets) else length
            handle.seek(start)
            sink.file(f"partition{index}", _stream(handle, max(end - start, 0)), role="payload", offset=start)


EXTRACTORS: dict[str, Callable[[Path, Sink], None]] = {
    "gzip": extract_gzip,
    "xz": extract_xz,
    "lzma": extract_lzma,
    "bzip2": extract_bzip2,
    "tar": extract_tar,
    "zip": extract_zip,
    "cpio": extract_cpio,
    "squashfs": extract_squashfs,
    "uimage": extract_uimage,
    "trx": extract_trx,
}

TOOL_NAMES = {
    "gzip": "python-zlib",
    "xz": "python-lzma",
    "lzma": "python-lzma",
    "bzip2": "python-bz2",
    "tar": "python-tarfile",
    "zip": "python-zipfile",
    "cpio": "fp-cpio",
    "squashfs": "PySquashfsImage",
    "uimage": "fp-uimage",
    "trx": "fp-trx",
}


def describe_versions() -> dict[str, str]:
    """Tool versions for provenance records."""
    import platform

    python = f"Python {platform.python_version()}"
    versions = {fmt: python for fmt in EXTRACTORS}
    versions["gzip"] = f"zlib {zlib.ZLIB_RUNTIME_VERSION}"
    try:
        from importlib.metadata import version

        versions["squashfs"] = f"PySquashfsImage {version('PySquashfsImage')}"
    except Exception:  # metadata missing: still record something useful
        versions["squashfs"] = "PySquashfsImage (unknown version)"
    from app import __version__

    for fmt in ("cpio", "uimage", "trx"):
        versions[fmt] = f"Firmware Playground {__version__}"
    return versions
