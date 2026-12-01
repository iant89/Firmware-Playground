"""Analysis result cache (spec section 51).

Results are stored once per cache key (content SHA-256, analyzer, analyzer
version, tool versions, configuration) as gzip-compressed JSON under
`<data_dir>/cache/analysis/`. The cache is shared by all projects: the same
busybox in two firmware images is analyzed once.

Files are written atomically and made read-only. Reads keep a small in-memory
LRU because the strings view pages through one large result many times.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import stat
import threading
from collections import OrderedDict
from pathlib import Path
from typing import Any

MEMORY_ENTRIES = 6
MAX_DECOMPRESSED = 128 << 20


class AnalysisCache:
    def __init__(self, root: Path) -> None:
        self.root = root / "cache" / "analysis"
        self.root.mkdir(parents=True, exist_ok=True)
        self._memory: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._lock = threading.Lock()

    def path(self, key: str) -> Path:
        if len(key) != 64 or not all(c in "0123456789abcdef" for c in key):
            raise ValueError("bad cache key")
        return self.root / key[:2] / f"{key}.json.gz"

    def has(self, key: str) -> bool:
        return self.path(key).is_file()

    def put_raw(self, key: str, data: bytes) -> str:
        """Stores already-serialized JSON. Returns the SHA-256 of the JSON (the output hash)."""
        target = self.path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256(data).hexdigest()
        if target.exists():
            return digest
        tmp = target.with_suffix(f".{os.getpid()}.{threading.get_ident()}.tmp")
        with gzip.open(tmp, "wb", compresslevel=6) as handle:
            handle.write(data)
        os.chmod(tmp, stat.S_IRUSR | stat.S_IRGRP)
        os.replace(tmp, target)
        return digest

    def drop(self, key: str) -> None:
        """Removes one entry (a forced re-run replaces its result). Reads that already hold it keep their copy."""
        with self._lock:
            self._memory.pop(key, None)
        target = self.path(key)
        if target.exists():
            target.chmod(stat.S_IRUSR | stat.S_IWUSR)
            target.unlink(missing_ok=True)

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            if key in self._memory:
                self._memory.move_to_end(key)
                return self._memory[key]
        target = self.path(key)
        if not target.is_file():
            return None
        with gzip.open(target, "rb") as handle:
            data = handle.read(MAX_DECOMPRESSED + 1)
        if len(data) > MAX_DECOMPRESSED:
            raise ValueError("cached result is too large")
        value = json.loads(data)
        with self._lock:
            self._memory[key] = value
            while len(self._memory) > MEMORY_ENTRIES:
                self._memory.popitem(last=False)
        return value

    def output_hash(self, key: str) -> str | None:
        target = self.path(key)
        if not target.is_file():
            return None
        with gzip.open(target, "rb") as handle:
            return hashlib.sha256(handle.read(MAX_DECOMPRESSED + 1)).hexdigest()
