import hashlib
from pathlib import Path

import numpy as np

from app.analysis.hashing import hash_file, shannon_entropy, sniff_mime


def test_digests_match_hashlib(tmp_path: Path) -> None:
    payload = bytes(range(256)) * 5000  # larger than one chunk at a small chunk size
    path = tmp_path / "blob.bin"
    path.write_bytes(payload)
    progress: list[float] = []
    digest = hash_file(path, progress.append, chunk_size=4096)
    assert digest.size == len(payload)
    assert digest.sha256 == hashlib.sha256(payload).hexdigest()
    assert digest.sha1 == hashlib.sha1(payload).hexdigest()
    assert digest.md5 == hashlib.md5(payload).hexdigest()
    assert progress[-1] == 1.0
    assert progress == sorted(progress)


def test_entropy_bounds() -> None:
    uniform = np.full(256, 4, dtype=np.int64)
    assert abs(shannon_entropy(uniform, 1024) - 8.0) < 1e-9
    constant = np.zeros(256, dtype=np.int64)
    constant[0] = 1024
    assert shannon_entropy(constant, 1024) == 0.0
    assert shannon_entropy(np.zeros(256, dtype=np.int64), 0) == 0.0


def test_empty_file(tmp_path: Path) -> None:
    path = tmp_path / "empty"
    path.write_bytes(b"")
    digest = hash_file(path)
    assert digest.size == 0
    assert digest.entropy == 0.0
    assert digest.mime == "application/octet-stream"


def test_sniffs_common_types() -> None:
    assert sniff_mime(b"\x7fELF\x02") == "application/x-elf"
    assert sniff_mime(b"hsqs....") == "application/vnd.squashfs"
    assert sniff_mime(b"#!/bin/sh\n") == "text/x-script"
    assert sniff_mime(b"hello world\n") == "text/plain"
    assert sniff_mime(b"\xff\x00\x13") == "application/octet-stream"
