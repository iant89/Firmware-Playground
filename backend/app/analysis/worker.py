"""Sandboxed analysis worker. Run as a separate process; never imported by the API.

    python -I worker.py <request.json>

The request lists tasks: an analyzer, an input file, its configuration and an
output file. The worker applies kernel resource limits to itself, then runs the
tasks in order. Each task writes its result as JSON to its output file and
reports `start`, then `done` or `error`, as lines in `manifest.jsonl`.

If the process dies on a task (memory or CPU limit, a crash in a native parser),
the parent sees a `start` with no matching end, records that task as failed and
starts a new worker for the remaining tasks.
"""

from __future__ import annotations

import json
import os
import sys
import time
from pathlib import Path


def main(argv: list[str]) -> int:
    request = json.loads(Path(argv[1]).read_text())
    # Shared with the extraction worker: same kernel limits, same rules.
    sys.path.insert(0, request["code_root"])
    from app.discovery.worker import apply_limits

    apply_limits(request["limits"])
    sys.setrecursionlimit(4000)

    from app.analysis.registry import get

    manifest = open(request["manifest"], "a", encoding="utf-8")  # noqa: SIM115

    def emit(record: dict) -> None:
        manifest.write(json.dumps(record) + "\n")
        manifest.flush()
        os.fsync(manifest.fileno())

    for task in request["tasks"]:
        tid = task["id"]
        emit({"t": "start", "id": tid, "at": time.time()})
        try:
            analyzer = get(task["analyzer"])
            result = analyzer.function()(Path(task["input"]), **task["config"], **(task.get("resources") or {}))
            data = json.dumps(result, separators=(",", ":"), allow_nan=False)
            if len(data) > request["max_result_bytes"]:
                raise ValueError(f"result is {len(data):,} bytes, over the {request['max_result_bytes']:,} byte limit")
            Path(task["output"]).write_text(data, encoding="utf-8")
            emit({"t": "done", "id": tid, "bytes": len(data)})
        except MemoryError:
            emit({"t": "error", "id": tid, "message": "memory limit reached"})
        except RecursionError:
            emit({"t": "error", "id": tid, "message": "structure is nested too deeply"})
        except Exception as exc:  # hostile input can raise anything; report it and go on to the next task
            emit({"t": "error", "id": tid, "message": f"{type(exc).__name__}: {exc}"[:500]})
    emit({"t": "finished"})
    manifest.close()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
