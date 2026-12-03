"""Profile the CPU-heavy Python paths on large images (spec section 30, Phase 8).

Usage, from backend/:

    python -m perf.profile_hot_paths --size 256 --out perf/results
    python -m perf.profile_hot_paths --size 64 --cprofile   # adds a per-function breakdown

Each operation is timed on each corpus file (best of --repeat runs) and reported
in MiB/s, once with the Python implementation and, when fp_native is installed,
once with the Rust kernels. With --cprofile, the top functions by cumulative time are printed
for the mixed image, which shows whether time goes to Python bytecode or to C
(hashlib, zlib, NumPy, `re`).
"""

from __future__ import annotations

import argparse
import cProfile
import io
import json
import platform
import pstats
import shutil
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from perf.corpus import MIB, write_corpus


def operations() -> dict[str, Callable[[Path], Any]]:
    from app.analysis import entropy, hashing, strings
    from app.discovery.signatures import SignatureEngine, load_signatures
    from app.discovery.source import Source

    def scan(path: Path) -> Any:
        engine = SignatureEngine(load_signatures())  # built per run, so it picks up the current backend
        with Source(path) as src:
            return engine.scan(src, max_hits=2000)

    ops: dict[str, Callable[[Path], Any]] = {
        "hash (md5+sha1+sha256+histogram)": hashing.hash_file,
        "entropy (4 KiB windows)": lambda p: entropy.analyze_entropy(p),
        "signature scan": scan,
        "strings (extract + classify)": lambda p: strings.analyze_strings(p),
    }
    return ops


def best_of(fn: Callable[[Path], Any], path: Path, repeat: int) -> float:
    best = float("inf")
    for _ in range(repeat):
        started = time.perf_counter()
        fn(path)
        best = min(best, time.perf_counter() - started)
    return best


def binary_diff(a: Path, b: Path, repeat: int) -> float:
    from app.compare.binary import diff_files

    best = float("inf")
    for _ in range(repeat):
        started = time.perf_counter()
        diff_files(a, other_sha256="x", other=str(b), text=False)
        best = min(best, time.perf_counter() - started)
    return best


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--size", type=int, default=256, help="image size in MiB (default 256)")
    ap.add_argument("--repeat", type=int, default=2)
    ap.add_argument("--corpus", type=Path, default=None, help="where to keep the generated images (default: a temp dir)")
    ap.add_argument("--out", type=Path, default=None, help="write results.json and results.md here")
    ap.add_argument("--cprofile", action="store_true")
    ap.add_argument("--only", default="", help="comma-separated substrings of operation names to run")
    args = ap.parse_args(argv)

    tmp = None
    corpus_dir = args.corpus
    if corpus_dir is None:
        tmp = tempfile.mkdtemp(prefix="fp-perf-")
        corpus_dir = Path(tmp)
    try:
        files = write_corpus(corpus_dir, args.size)
        ops = operations()
        if args.only:
            wanted = [w.strip() for w in args.only.split(",") if w.strip()]
            ops = {k: v for k, v in ops.items() if any(w in k for w in wanted)}
        from app import native

        loaded = native.ext
        backends = ["python", "native"] if loaded is not None else ["python"]
        rows: list[dict[str, Any]] = []

        def record(op: str, kind: str, backend: str, mib: int, seconds: float) -> None:
            rows.append({"operation": op, "image": kind, "backend": backend, "mib": mib, "seconds": round(seconds, 3), "mib_per_s": round(mib / seconds, 1)})
            print(f"{op:<36} {kind:<7} {backend:<7} {seconds:8.3f} s {mib / seconds:9.1f} MiB/s", flush=True)

        try:
            for op, fn in ops.items():
                for kind, path in files.items():
                    for backend in backends:
                        native.ext = loaded if backend == "native" else None
                        record(op, kind, backend, args.size, best_of(fn, path, args.repeat))
            if not args.only or "diff" in args.only:
                # Binary diff: the mixed image against a copy with a 1 MiB insertion in the middle.
                changed = corpus_dir / f"mixed-{args.size}MiB-changed.bin"
                data = files["mixed"].read_bytes()
                mid = len(data) // 2
                changed.write_bytes(data[:mid] + b"\x5a" * MIB + data[mid:])
                for backend in backends:
                    native.ext = loaded if backend == "native" else None
                    record("binary diff (CDC)", "mixed", backend, args.size * 2, binary_diff(files["mixed"], changed, args.repeat))
        finally:
            native.ext = loaded

        profile_text = ""
        if args.cprofile:
            prof = cProfile.Profile()
            native.ext = None  # profile the Python implementations
            for op, fn in ops.items():
                prof.enable()
                fn(files["mixed"])
                prof.disable()
            stream = io.StringIO()
            pstats.Stats(prof, stream=stream).sort_stats("tottime").print_stats(25)
            profile_text = stream.getvalue()
            print(profile_text)
            native.ext = loaded

        if args.out:
            args.out.mkdir(parents=True, exist_ok=True)
            meta = {"python": sys.version.split()[0], "machine": platform.machine(), "processor": platform.processor() or platform.machine()}
            (args.out / "results.json").write_text(json.dumps({"meta": meta, "rows": rows}, indent=2) + "\n")
            lines = ["| Operation | Image | Backend | Seconds | MiB/s |", "| --- | --- | --- | ---: | ---: |"]
            lines += [f"| {r['operation']} | {r['image']} | {r['backend']} | {r['seconds']} | {r['mib_per_s']} |" for r in rows]
            (args.out / "results.md").write_text("\n".join(lines) + "\n")
            if profile_text:
                (args.out / "cprofile.txt").write_text(profile_text)
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
