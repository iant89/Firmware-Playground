"""Binary diff of two files (spec section 23: binary regions, hashes).

Runs inside the analysis sandbox: both inputs are untrusted firmware bytes.

Both files are cut into content-defined chunks with a rolling hash, so an
insertion only changes the chunks around it instead of shifting every block
after it. Chunk digests are aligned with `difflib.SequenceMatcher`, and the
alignment becomes byte regions: equal, insert (only in B), delete (only in A)
and replace. Each changed region is then narrowed by trimming the bytes it
shares at its start and end.

Memory stays bounded: files are read in blocks, only the chunk digests are
kept, and the trimming step reads at most `TRIM_LIMIT` bytes per region.

When both files look like text and are small, a unified diff of their lines is
added too (configuration files, scripts, web pages).
"""

from __future__ import annotations

import difflib
import hashlib
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import numpy as np

from app import native

WINDOW = 48
BLOCK = 4 << 20
MIN_AVG_BITS = 11  # 2 KiB average chunk on small files
TARGET_CHUNKS = 1 << 16  # the average chunk grows so a file has about this many chunks
MAX_REGIONS = 20000
TRIM_LIMIT = 1 << 20
TEXT_MAX_BYTES = 1 << 20
TEXT_MAX_LINES = 20000
TEXT_MAX_OUTPUT = 5000
TEXT_LINE_CLIP = 400

# Byte table for the rolling hash, derived from SHA-256 so it never changes between NumPy versions.
_TABLE = np.array([int.from_bytes(hashlib.sha256(b"fp-cdc" + bytes([i])).digest()[:8], "little") for i in range(256)], dtype=np.uint64)
_TABLE_LIST = [int(v) for v in _TABLE]  # the same table, for the Rust kernel
_MULT = 0x9E3779B97F4A7C15  # odd, so it has an inverse modulo 2**64
_MULT_INV = pow(_MULT, -1, 1 << 64)


@dataclass(frozen=True)
class Chunking:
    avg_bits: int
    min_size: int
    max_size: int

    @classmethod
    def for_size(cls, size: int) -> Chunking:
        bits = max(MIN_AVG_BITS, math.ceil(math.log2(max(size, 1) / TARGET_CHUNKS)) if size > TARGET_CHUNKS else MIN_AVG_BITS)
        bits = min(bits, 20)
        avg = 1 << bits
        return cls(bits, max(64, avg // 4), avg * 8)


def _powers(n: int, base: int) -> np.ndarray:
    out = np.empty(n, dtype=np.uint64)
    out[0] = 1
    if n > 1:
        out[1:] = base
        np.cumprod(out, out=out)  # wraps modulo 2**64, which is what the hash wants
    return out


class _Chunker:
    """Content-defined chunking over a stream: feed blocks, get (offset, size, digest) chunks."""

    def __init__(self, chunking: Chunking) -> None:
        self.c = chunking
        self.chunks: list[tuple[int, int, bytes]] = []
        self.buf = b""  # bytes from the last cut to the end of what was fed
        self.last = 0  # file offset of the last cut
        self.buf_start = 0  # file offset of buf[0]
        self.tail = b""  # last WINDOW-1 bytes seen, so windows can span blocks
        self.seen = 0  # bytes fed so far
        self._pow = _powers(BLOCK + WINDOW, _MULT)
        self._inv = _powers(BLOCK + WINDOW, _MULT_INV)
        self._shift = np.uint64(64 - chunking.avg_bits)

    def _candidates(self, block: bytes) -> np.ndarray:
        """File offsets where a chunk may end: just after a window whose hash has its top bits clear."""
        data = self.tail + block
        start = self.seen - len(self.tail)  # file offset of data[0]
        n = len(data)
        if n < WINDOW:
            return np.empty(0, dtype=np.int64)
        if native.ext is not None:
            ends = native.ext.cdc_candidates(data, max(WINDOW - 1, len(self.tail)), _TABLE_LIST, _MULT, WINDOW, int(self._shift))
            return np.asarray(ends, dtype=np.int64) + start + 1
        values = _TABLE[np.frombuffer(data, dtype=np.uint8)]
        weighted = values * self._inv[:n]
        prefix = np.zeros(n + 1, dtype=np.uint64)
        np.cumsum(weighted, out=prefix[1:])
        # Windows [i-WINDOW+1, i] that end in this block; those ending in the carried tail were seen last time.
        ends = np.arange(max(WINDOW - 1, len(self.tail)), n)
        sums = prefix[ends + 1] - prefix[ends + 1 - WINDOW]
        hashes = sums * self._pow[ends]
        hits = ends[(hashes >> self._shift) == 0]
        return hits.astype(np.int64) + start + 1

    def _cut(self, at: int) -> None:
        size = at - self.last
        start = self.last - self.buf_start
        piece = memoryview(self.buf)[start : start + size]
        self.chunks.append((self.last, size, hashlib.blake2b(piece, digest_size=16).digest()))
        self.last = at

    def feed(self, block: bytes) -> None:
        candidates = self._candidates(block)
        self.buf = self.buf[self.last - self.buf_start :] + block
        self.buf_start = self.last
        self.seen += len(block)
        end = self.seen
        c = self.c
        while True:
            index = int(np.searchsorted(candidates, self.last + c.min_size, side="left"))
            if index < len(candidates) and candidates[index] - self.last <= c.max_size:
                self._cut(int(candidates[index]))
            elif self.last + c.max_size <= end:
                self._cut(self.last + c.max_size)
            else:
                break
        self.tail = (self.tail + block)[-(WINDOW - 1) :]

    def finish(self) -> list[tuple[int, int, bytes]]:
        if self.seen > self.last:
            self._cut(self.seen)
        return self.chunks


def chunk_file(path: Path, chunking: Chunking) -> list[tuple[int, int, bytes]]:
    chunker = _Chunker(chunking)
    with open(path, "rb") as handle:
        while block := handle.read(BLOCK):
            chunker.feed(block)
    return chunker.finish()


def _runs(chunks: list[tuple[int, int, bytes]]) -> list[tuple[bytes, int, int]]:
    """Collapses repeated chunks (padding) into one token: (digest, offset, total size)."""
    out: list[tuple[bytes, int, int]] = []
    for offset, size, digest in chunks:
        if out and out[-1][0] == digest:
            d, o, s = out[-1]
            out[-1] = (d, o, s + size)
        else:
            out.append((digest, offset, size))
    return out


def _regions(a: list[tuple[bytes, int, int]], b: list[tuple[bytes, int, int]], size_a: int, size_b: int) -> list[list[Any]]:
    """Aligned regions as [op, a_offset, a_size, b_offset, b_size]."""
    matcher = difflib.SequenceMatcher(None, [t[0] for t in a], [t[0] for t in b], autojunk=False)
    raw: list[list[Any]] = []

    def span(tokens: list[tuple[bytes, int, int]], i: int, j: int, total: int) -> tuple[int, int]:
        if i >= j:
            return (tokens[i][1] if i < len(tokens) else total), 0
        return tokens[i][1], tokens[j - 1][1] + tokens[j - 1][2] - tokens[i][1]

    for op, i1, i2, j1, j2 in matcher.get_opcodes():
        if op == "equal":
            for k in range(i2 - i1):
                ta, tb = a[i1 + k], b[j1 + k]
                common = min(ta[2], tb[2])
                raw.append(["equal", ta[1], common, tb[1], common])
                if ta[2] > common:
                    raw.append(["delete", ta[1] + common, ta[2] - common, tb[1] + common, 0])
                elif tb[2] > common:
                    raw.append(["insert", ta[1] + common, 0, tb[1] + common, tb[2] - common])
        else:
            ao, asz = span(a, i1, i2, size_a)
            bo, bsz = span(b, j1, j2, size_b)
            raw.append([op, ao, asz, bo, bsz])
    # Merge neighbours: equal with equal, and any run of changes into one region.
    merged: list[list[Any]] = []
    for r in raw:
        if merged and ((merged[-1][0] == "equal") == (r[0] == "equal")):
            m = merged[-1]
            m[2] += r[2]
            m[4] += r[4]
            if m[0] != "equal" and m[0] != r[0]:
                m[0] = "replace"
        else:
            merged.append(list(r))
    for m in merged:
        if m[0] != "equal":
            m[0] = "replace" if m[2] and m[4] else "delete" if m[2] else "insert"
    return merged


def _read(handle: Any, offset: int, size: int) -> bytes:
    handle.seek(offset)
    return handle.read(size)


def _trim(regions: list[list[Any]], path_a: Path, path_b: Path) -> list[list[Any]]:
    """Moves the bytes a changed region shares at its start or end into the neighbouring equal regions."""
    out: list[list[Any]] = []
    with open(path_a, "rb") as fa, open(path_b, "rb") as fb:
        for r in regions:
            if r[0] != "replace" or r[2] > TRIM_LIMIT or r[4] > TRIM_LIMIT:
                out.append(r)
                continue
            da, db = _read(fa, r[1], r[2]), _read(fb, r[3], r[4])
            n = min(len(da), len(db))
            head = 0
            while head < n and da[head] == db[head]:
                head += 1
            tail = 0
            while tail < n - head and da[len(da) - 1 - tail] == db[len(db) - 1 - tail]:
                tail += 1
            if head:
                out.append(["equal", r[1], head, r[3], head])
            a_size, b_size = r[2] - head - tail, r[4] - head - tail
            if a_size or b_size:
                op = "replace" if a_size and b_size else "delete" if a_size else "insert"
                out.append([op, r[1] + head, a_size, r[3] + head, b_size])
            if tail:
                out.append(["equal", r[1] + r[2] - tail, tail, r[3] + r[4] - tail, tail])
    merged: list[list[Any]] = []
    for r in out:
        if merged and merged[-1][0] == "equal" and r[0] == "equal":
            merged[-1][2] += r[2]
            merged[-1][4] += r[4]
        else:
            merged.append(r)
    return merged


def _looks_text(data: bytes) -> bool:
    if b"\0" in data[:8192]:
        return False
    sample = data[:8192]
    if not sample:
        return True
    printable = sum(1 for c in sample if c in (9, 10, 13) or 32 <= c < 127 or c >= 128)
    return printable / len(sample) > 0.95


def _text_diff(path_a: Path, path_b: Path, size_a: int, size_b: int) -> dict[str, Any] | None:
    if size_a > TEXT_MAX_BYTES or size_b > TEXT_MAX_BYTES:
        return None
    da, db = path_a.read_bytes(), path_b.read_bytes()
    if not (_looks_text(da) and _looks_text(db)):
        return None
    la = da.decode("utf-8", "replace").splitlines()
    lb = db.decode("utf-8", "replace").splitlines()
    if len(la) > TEXT_MAX_LINES or len(lb) > TEXT_MAX_LINES:
        return {"lines": [], "truncated": True, "added": None, "removed": None, "note": "Too many lines for a text diff."}
    lines: list[str] = []
    added = removed = 0
    truncated = False
    for line in difflib.unified_diff(la, lb, "a", "b", n=3, lineterm=""):
        if line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
        if len(lines) < TEXT_MAX_OUTPUT:
            lines.append(line[:TEXT_LINE_CLIP])
        else:
            truncated = True
    return {"lines": lines[2:] if lines[:1] == ["--- a"] else lines, "truncated": truncated, "added": added, "removed": removed, "note": None}


def diff_files(path: Path, *, other_sha256: str, other: str, text: bool = True) -> dict[str, Any]:
    """Entry point for the worker: `path` is file A, `other` is file B. `other_sha256` only feeds the cache key."""
    path_b = Path(other)
    size_a, size_b = path.stat().st_size, path_b.stat().st_size
    chunking = Chunking.for_size(max(size_a, size_b))
    a = _runs(chunk_file(path, chunking))
    b = _runs(chunk_file(path_b, chunking))
    regions = _trim(_regions(a, b, size_a, size_b), path, path_b)
    equal = sum(r[2] for r in regions if r[0] == "equal")
    stats = {
        "equal_bytes": equal,
        "deleted_bytes": sum(r[2] for r in regions if r[0] == "delete"),
        "inserted_bytes": sum(r[4] for r in regions if r[0] == "insert"),
        "replaced_a_bytes": sum(r[2] for r in regions if r[0] == "replace"),
        "replaced_b_bytes": sum(r[4] for r in regions if r[0] == "replace"),
        "changed_regions": sum(1 for r in regions if r[0] != "equal"),
        "similarity": round(2 * equal / (size_a + size_b), 6) if size_a + size_b else 1.0,
    }
    truncated = len(regions) > MAX_REGIONS
    out = {
        "size_a": size_a,
        "size_b": size_b,
        "identical": size_a == size_b and stats["changed_regions"] == 0,
        "chunking": {"average": 1 << chunking.avg_bits, "min": chunking.min_size, "max": chunking.max_size, "window": WINDOW,
                     "chunks_a": len(a), "chunks_b": len(b)},  # fmt: skip
        "stats": stats,
        # Columnar: op, a_offset, a_size, b_offset, b_size.
        "regions": regions[:MAX_REGIONS],
        "truncated": truncated,
        "text": _text_diff(path, path_b, size_a, size_b) if text else None,
    }
    return out


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    return {"similarity": (result.get("stats") or {}).get("similarity"), "changed_regions": (result.get("stats") or {}).get("changed_regions")}
