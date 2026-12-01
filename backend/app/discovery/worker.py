"""Sandboxed extraction worker. Run as a separate process; never imported by the API.

    python -I worker.py <request.json>

The request names an extractor, an input file, an output directory and limits.
The worker applies kernel resource limits to itself before it opens the input,
then runs the extractor. Results go to `manifest.jsonl` in the output directory.
The exit code is 0 on success, 3 when a limit stopped it early, 4 when the
format variant is unsupported, and 2 for corrupt input.
"""

from __future__ import annotations

import json
import resource
import sys
from pathlib import Path

EXIT_OK, EXIT_CORRUPT, EXIT_LIMIT, EXIT_UNSUPPORTED = 0, 2, 3, 4


def apply_limits(limits: dict[str, int]) -> None:
    """Kernel-enforced limits. They hold even if an extractor misbehaves on hostile input."""
    pairs = {
        resource.RLIMIT_AS: limits.get("memory_bytes"),
        resource.RLIMIT_CPU: limits.get("cpu_seconds"),
        resource.RLIMIT_FSIZE: limits.get("file_bytes"),
        resource.RLIMIT_NOFILE: limits.get("open_files", 64),
        resource.RLIMIT_CORE: 0,
    }
    for which, value in pairs.items():
        if value is None:
            continue
        _, hard = resource.getrlimit(which)
        if hard != resource.RLIM_INFINITY:
            value = min(value, hard)
        resource.setrlimit(which, (value, value if which != resource.RLIMIT_CPU else value + 5))


def main(argv: list[str]) -> int:
    request = json.loads(Path(argv[1]).read_text())
    apply_limits(request["limits"])
    # Isolated mode (-I) leaves the backend package off sys.path; add it explicitly.
    sys.path.insert(0, request["code_root"])
    sys.setrecursionlimit(2000)

    from app.discovery.extractors import EXTRACTORS, LimitReached, Sink, Unsupported

    out_dir = Path(request["output_dir"])
    sink = Sink(
        out_dir,
        max_file_bytes=request["limits"]["max_file_bytes"],
        max_total_bytes=request["limits"]["max_total_bytes"],
        max_entries=request["limits"]["max_entries"],
    )
    code = EXIT_OK
    try:
        EXTRACTORS[request["format"]](Path(request["input"]), sink)
        sink._emit({"t": "done"})
    except LimitReached as exc:
        sink._emit({"t": "limit", "reason": str(exc)})
        code = EXIT_LIMIT
    except Unsupported as exc:
        sink._emit({"t": "unsupported", "reason": str(exc)})
        code = EXIT_UNSUPPORTED
    except MemoryError:
        sink._emit({"t": "limit", "reason": "memory limit reached"})
        code = EXIT_LIMIT
    except RecursionError:
        sink._emit({"t": "error", "message": "structure is nested too deeply (possible loop)"})
        code = EXIT_CORRUPT
    except Exception as exc:  # hostile input can raise anything; report it, never crash silently
        sink._emit({"t": "error", "message": f"{type(exc).__name__}: {exc}"[:500]})
        code = EXIT_CORRUPT
    finally:
        sink.close()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv))
