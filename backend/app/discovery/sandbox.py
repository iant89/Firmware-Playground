"""Runs extractors and external tools in resource-limited child processes.

Spec section 36 asks for workers with CPU, memory, disk and time limits, no
network and no root. This module provides the parts that work inside the API
container without extra privileges:

- a separate process per extraction, so a crash or hang cannot take the API down;
- kernel rlimits on memory, CPU time, file size and open files;
- a wall-clock timeout that kills the whole process group;
- a scrubbed environment and a throwaway working directory.

Network isolation and a non-root user come from the container (see the
Dockerfile and Roadmap.md). Running tools in their own containers is left for
later; see the Roadmap.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

WORKER = Path(__file__).with_name("worker.py")
CODE_ROOT = Path(__file__).resolve().parents[2]
LIMITED_EXEC = Path(__file__).with_name("limited_exec.py")
SAFE_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8", "HOME": "/nonexistent"}


@dataclass(frozen=True)
class Limits:
    memory_bytes: int = 1 << 30
    cpu_seconds: int = 120
    wall_seconds: int = 300
    max_file_bytes: int = 512 << 20
    max_total_bytes: int = 2 << 30
    max_entries: int = 20000

    def for_worker(self, *, total_bytes: int, entries: int) -> dict[str, int]:
        return {
            "memory_bytes": self.memory_bytes,
            "cpu_seconds": self.cpu_seconds,
            "file_bytes": self.max_file_bytes + (1 << 20),
            "max_file_bytes": self.max_file_bytes,
            "max_total_bytes": max(total_bytes, 0),
            "max_entries": max(entries, 0),
        }


@dataclass
class WorkerResult:
    returncode: int | None
    timed_out: bool
    entries: list[dict[str, Any]] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)
    status: str = "complete"  # complete | partial | failed | unsupported
    message: str | None = None
    stderr: str = ""


def _run(cmd: list[str], *, cwd: Path, timeout: float) -> tuple[int | None, bool, str]:
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        env=SAFE_ENV,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        os.killpg(proc.pid, signal.SIGKILL)
        out, err = proc.communicate()
        timed_out = True
    text = (out[-4000:] + err[-4000:]).decode("utf-8", "replace")
    return proc.returncode, timed_out, text


def read_manifest(path: Path) -> tuple[list[dict[str, Any]], dict[str, Any], list[dict[str, Any]]]:
    entries, meta, events = [], {}, []
    if not path.exists():
        return entries, meta, events
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                break  # a process killed mid-write leaves a partial last line
            kind = record.pop("t", None)
            if kind == "entry":
                entries.append(record)
            elif kind == "meta":
                meta.update(record)
            else:
                events.append({"t": kind, **record})
    return entries, meta, events


def run_extractor(fmt: str, input_path: Path, out_dir: Path, limits: Limits, *, total_bytes: int, entries: int) -> WorkerResult:
    """Runs one native extractor in a child process and reads back what it produced."""
    out_dir.mkdir(parents=True, exist_ok=True)
    request = {
        "format": fmt,
        "input": str(input_path),
        "output_dir": str(out_dir),
        "code_root": str(CODE_ROOT),
        "limits": limits.for_worker(total_bytes=total_bytes, entries=entries),
    }
    request_path = out_dir / "request.json"
    request_path.write_text(json.dumps(request))
    code, timed_out, stderr = _run([sys.executable, "-I", str(WORKER), str(request_path)], cwd=out_dir, timeout=limits.wall_seconds)
    found, meta, events = read_manifest(out_dir / "manifest.jsonl")
    result = WorkerResult(code, timed_out, found, meta, stderr=stderr)
    kinds = {e["t"]: e for e in events}
    if timed_out:
        result.status, result.message = ("partial" if found else "failed"), f"timed out after {limits.wall_seconds} s"
    elif "unsupported" in kinds:
        result.status, result.message = "unsupported", kinds["unsupported"].get("reason")
    elif "limit" in kinds:
        result.status, result.message = "partial", kinds["limit"].get("reason")
    elif "error" in kinds:
        result.status, result.message = ("partial" if found else "failed"), kinds["error"].get("message")
    elif "done" not in kinds:
        # Killed by a kernel limit (memory, CPU, file size) before it could report.
        reason = _signal_reason(code)
        result.status, result.message = ("partial" if found else "failed"), reason
    if meta.get("complete") is False and result.status == "complete":
        result.status, result.message = "partial", meta.get("error") or "output truncated at the size limit"
    return result


def _signal_reason(code: int | None) -> str:
    if code is not None and code < 0:
        name = {signal.SIGKILL: "killed (memory or CPU limit)", signal.SIGXCPU: "CPU time limit", signal.SIGXFSZ: "file size limit"}
        return f"extractor stopped: {name.get(-code, signal.Signals(-code).name)}"
    return f"extractor exited with code {code}"


def run_tool(argv: list[str], *, cwd: Path, limits: Limits) -> tuple[int | None, bool, str]:
    """Runs an external tool (such as Binwalk) under the same rlimits and timeout."""
    spec = json.dumps({
        "memory_bytes": limits.memory_bytes * 2,
        "cpu_seconds": limits.cpu_seconds,
        "file_bytes": limits.max_file_bytes + (1 << 20),
        "open_files": 256,
    })  # fmt: skip
    cmd = [sys.executable, "-I", str(LIMITED_EXEC), spec, "--", *argv]
    return _run(cmd, cwd=cwd, timeout=limits.wall_seconds)
