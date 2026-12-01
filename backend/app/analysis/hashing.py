"""Streaming digests, entropy and MIME sniffing for firmware images.

One pass over the file produces MD5, SHA-1, SHA-256, the byte count, whole-file
Shannon entropy and a coarse MIME type. Memory use is bounded by the chunk size.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

import numpy as np

CHUNK_SIZE = 1 << 20


@dataclass(frozen=True)
class FileDigest:
    size: int
    md5: str
    sha1: str
    sha256: str
    entropy: float
    mime: str


def shannon_entropy(histogram: np.ndarray, total: int) -> float:
    """Entropy in bits per byte from a 256-bin histogram."""
    if total == 0:
        return 0.0
    probabilities = histogram[histogram > 0] / total
    return float(-(probabilities * np.log2(probabilities)).sum())


def sniff_mime(head: bytes) -> str:
    """Coarse MIME type from leading bytes. Not a full MIME database."""
    signatures = [
        (b"\x7fELF", "application/x-elf"),
        (b"\x1f\x8b", "application/gzip"),
        (b"\xfd7zXZ\x00", "application/x-xz"),
        (b"PK\x03\x04", "application/zip"),
        (b"7z\xbc\xaf\x27\x1c", "application/x-7z-compressed"),
        (b"\x27\x05\x19\x56", "application/x-u-boot-image"),
        (b"\xd0\x0d\xfe\xed", "application/x-device-tree"),
        (b"hsqs", "application/vnd.squashfs"),
    ]
    for magic, mime in signatures:
        if head.startswith(magic):
            return mime
    if head[:2] == b"#!":
        return "text/x-script"
    if head and all(b in (9, 10, 13) or 0x20 <= b < 0x7F for b in head):
        return "text/plain"
    return "application/octet-stream"


def hash_file(
    path: Path,
    on_progress: Callable[[float], None] | None = None,
    chunk_size: int = CHUNK_SIZE,
) -> FileDigest:
    """Hashes `path` in one streaming pass. `on_progress` receives 0.0 to 1.0."""
    total = path.stat().st_size
    md5 = hashlib.md5(usedforsecurity=False)
    sha1 = hashlib.sha1(usedforsecurity=False)
    sha256 = hashlib.sha256()
    histogram = np.zeros(256, dtype=np.int64)
    head = b""
    read = 0
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            if len(head) < 64:
                head += chunk[: 64 - len(head)]
            md5.update(chunk)
            sha1.update(chunk)
            sha256.update(chunk)
            histogram += np.bincount(np.frombuffer(chunk, dtype=np.uint8), minlength=256)
            read += len(chunk)
            if on_progress and total:
                on_progress(min(read / total, 1.0))
    if on_progress:
        on_progress(1.0)
    return FileDigest(
        size=read,
        md5=md5.hexdigest(),
        sha1=sha1.hexdigest(),
        sha256=sha256.hexdigest(),
        entropy=shannon_entropy(histogram, read),
        mime=sniff_mime(head),
    )
