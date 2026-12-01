"""Runs analyzers in resource-limited child processes (spec section 36).

Same model as extraction (app/discovery/sandbox.py): a separate process with
kernel rlimits, a scrubbed environment, a throwaway working directory and a
wall-clock timeout. Analysis adds a per-task timeout: the parent follows the
worker's manifest and kills the worker when one task runs too long. Remaining
tasks then go to a fresh worker, so one hostile file cannot stop the rest.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.discovery.sandbox import CODE_ROOT, SAFE_ENV, _signal_reason

WORKER = Path(__file__).with_name("worker.py")
POLL_S = 0.1


@dataclass(frozen=True)
class AnalysisLimits:
    memory_bytes: int = 2 << 30
    cpu_seconds_per_task: int = 120
    task_wall_seconds: int = 180
    max_result_bytes: int = 64 << 20
    max_output_file_bytes: int = 96 << 20


@dataclass
class Task:
    id: str
    analyzer: str
    input: Path
    config: dict[str, Any]
    # Extra keyword arguments that are not part of the configuration (paths on this host, such as the YARA rule file).
    resources: dict[str, Any] = field(default_factory=dict)


@dataclass
class TaskOutcome:
    id: str
    ok: bool
    output: Path | None = None
    error: str | None = None
    seconds: float = 0.0
    exit_code: int | None = None


@dataclass
class _State:
    started: dict[str, float] = field(default_factory=dict)
    finished: dict[str, TaskOutcome] = field(default_factory=dict)
    offset: int = 0


def _read_new(manifest: Path, state: _State, outputs: dict[str, Path]) -> None:
    if not manifest.exists():
        return
    with manifest.open("rb") as handle:
        handle.seek(state.offset)
        data = handle.read()
    # Only consume complete lines; a partial last line is read on the next poll.
    end = data.rfind(b"\n")
    if end < 0:
        return
    state.offset += end + 1
    for line in data[: end + 1].splitlines():
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        kind, tid = record.get("t"), record.get("id")
        if kind == "start" and isinstance(tid, str):
            state.started[tid] = time.monotonic()
        elif kind == "done" and tid in state.started:
            state.finished[tid] = TaskOutcome(tid, True, outputs[tid], seconds=time.monotonic() - state.started[tid], exit_code=0)
        elif kind == "error" and tid in state.started:
            state.finished[tid] = TaskOutcome(tid, False, error=str(record.get("message"))[:500], seconds=time.monotonic() - state.started[tid], exit_code=1)


def run_tasks(
    tasks: list[Task],
    work_dir: Path,
    limits: AnalysisLimits,
    *,
    on_task_done: Callable[[TaskOutcome], None] | None = None,
) -> dict[str, TaskOutcome]:
    """Runs every task; returns an outcome per task id. Never raises for a task failure."""
    work_dir.mkdir(parents=True, exist_ok=True)
    outcomes: dict[str, TaskOutcome] = {}
    pending = list(tasks)
    round_no = 0
    while pending:
        round_no += 1
        manifest = work_dir / f"manifest-{round_no}.jsonl"
        outputs = {t.id: work_dir / f"result-{round_no}-{i}.json" for i, t in enumerate(pending)}
        request = {
            "code_root": str(CODE_ROOT),
            "manifest": str(manifest),
            "max_result_bytes": limits.max_result_bytes,
            "limits": {
                "memory_bytes": limits.memory_bytes,
                "cpu_seconds": limits.cpu_seconds_per_task * len(pending),
                "file_bytes": limits.max_output_file_bytes,
                "open_files": 64,
            },
            "tasks": [{"id": t.id, "analyzer": t.analyzer, "input": str(t.input), "config": t.config, "resources": t.resources, "output": str(outputs[t.id])} for t in pending],
        }
        request_path = work_dir / f"request-{round_no}.json"
        request_path.write_text(json.dumps(request))
        stderr_path = work_dir / f"stderr-{round_no}.log"
        with stderr_path.open("wb") as stderr_file:
            proc = subprocess.Popen(
                [sys.executable, "-I", str(WORKER), str(request_path)],
                cwd=work_dir,
                env=SAFE_ENV,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=stderr_file,
                start_new_session=True,
            )
        state = _State()
        killed_for: str | None = None
        reported: set[str] = set()
        while True:
            code = proc.poll()
            _read_new(manifest, state, outputs)
            for tid, outcome in state.finished.items():
                if tid not in reported:
                    reported.add(tid)
                    outcomes[tid] = outcome
                    if on_task_done:
                        on_task_done(outcome)
            if code is not None:
                break
            running = [tid for tid in state.started if tid not in state.finished]
            if running and time.monotonic() - state.started[running[-1]] > limits.task_wall_seconds:
                killed_for = running[-1]
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
                break
            time.sleep(POLL_S)
        stderr = stderr_path.read_bytes()[-2000:].decode("utf-8", "replace")
        _read_new(manifest, state, outputs)
        for tid, outcome in state.finished.items():
            if tid not in reported:
                reported.add(tid)
                outcomes[tid] = outcome
                if on_task_done:
                    on_task_done(outcome)
        crashed = [tid for tid in state.started if tid not in state.finished]
        for tid in crashed:
            if tid == killed_for:
                message = f"timed out after {limits.task_wall_seconds} s"
            else:
                message = _signal_reason(proc.returncode).replace("extractor", "analyzer")
            outcome = TaskOutcome(tid, False, error=message, seconds=time.monotonic() - state.started[tid], exit_code=proc.returncode)
            outcomes[tid] = outcome
            if on_task_done:
                on_task_done(outcome)
        if not state.started:
            # The worker died before its first task: fail everything rather than loop forever.
            for t in pending:
                outcomes[t.id] = TaskOutcome(t.id, False, error=f"analysis worker failed to start: {stderr.strip()[-300:] or proc.returncode}", exit_code=proc.returncode)
            break
        pending = [t for t in pending if t.id not in outcomes]
    return outcomes
