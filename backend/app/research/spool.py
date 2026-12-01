"""The file protocol between the API and the research worker.

The worker runs with no network at all, so the two sides share only a directory (a volume in
Compose). The API writes a request, the worker claims it by renaming it, appends progress events,
and writes one result file. Every write is atomic (write to a temporary name, then rename).

    <spool>/requests/<task>.json    the API writes; the worker renames it into claimed/
    <spool>/claimed/<task>.json     in progress
    <spool>/events/<task>.jsonl     progress and log lines from the worker
    <spool>/results/<task>.json     the final result
    <spool>/cancel/<task>           the API asks the worker to stop a task
    <spool>/worker.json             heartbeat: isolation report and installed tools

The worker handles hostile input, so the API treats everything it reads from here as untrusted:
files are opened without following symlinks and read up to a size limit.
"""

from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path
from typing import Any

TASK_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
DIRS = ("requests", "claimed", "events", "results", "cancel")
HEARTBEAT = "worker.json"
MAX_HEARTBEAT_BYTES = 1 << 20


class SpoolError(Exception):
    pass


def read_limited(path: Path, limit: int) -> bytes:
    """Reads a regular file without following a symlink, refusing files over `limit` bytes."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    try:
        info = os.fstat(fd)
        if not os.path.stat.S_ISREG(info.st_mode):
            raise SpoolError(f"{path.name} is not a regular file")
        if info.st_size > limit:
            raise SpoolError(f"{path.name} is {info.st_size:,} bytes, over the {limit:,} byte limit")
        chunks = []
        remaining = limit + 1
        while remaining > 0:
            chunk = os.read(fd, min(remaining, 1 << 20))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > limit:
            raise SpoolError(f"{path.name} grew past the {limit:,} byte limit")
        return data
    finally:
        os.close(fd)


def write_atomic(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with open(tmp, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def _check_id(task_id: str) -> str:
    if not TASK_ID.match(task_id):
        raise SpoolError(f"bad task id {task_id!r}")
    return task_id


class Spool:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def ensure(self) -> Spool:
        for name in DIRS:
            (self.root / name).mkdir(parents=True, exist_ok=True)
        return self

    # --- API side -------------------------------------------------------------------

    def submit(self, task_id: str, request: dict[str, Any]) -> None:
        self.ensure()
        _check_id(task_id)
        write_atomic(self.root / "requests" / f"{task_id}.json", json.dumps(request).encode())

    def result(self, task_id: str, limit: int) -> dict[str, Any] | None:
        path = self.root / "results" / f"{_check_id(task_id)}.json"
        if not os.path.lexists(path):
            return None
        data = read_limited(path, limit)
        try:
            value = json.loads(data)
        except ValueError as exc:
            raise SpoolError(f"result is not valid JSON: {exc}") from exc
        if not isinstance(value, dict):
            raise SpoolError("result is not a JSON object")
        return value

    def events(self, task_id: str, offset: int, limit: int = 1 << 20) -> tuple[list[dict[str, Any]], int]:
        """New complete event lines from byte `offset`, and the offset to continue from."""
        path = self.root / "events" / f"{_check_id(task_id)}.jsonl"
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
        except OSError:
            return [], offset
        try:
            os.lseek(fd, offset, os.SEEK_SET)
            data = os.read(fd, limit)
        finally:
            os.close(fd)
        end = data.rfind(b"\n")
        if end < 0:
            return [], offset
        out = []
        for line in data[: end + 1].splitlines():
            try:
                value = json.loads(line)
            except ValueError:
                continue
            if isinstance(value, dict):
                out.append(value)
        return out, offset + end + 1

    def cancel(self, task_id: str) -> None:
        self.ensure()
        (self.root / "cancel" / _check_id(task_id)).touch()

    def withdraw(self, task_id: str) -> bool:
        """Removes a request the worker has not claimed yet. True when it was still waiting."""
        try:
            os.unlink(self.root / "requests" / f"{_check_id(task_id)}.json")
            return True
        except FileNotFoundError:
            return False

    def cleanup(self, task_id: str) -> None:
        _check_id(task_id)
        for path in (
            self.root / "requests" / f"{task_id}.json",
            self.root / "claimed" / f"{task_id}.json",
            self.root / "events" / f"{task_id}.jsonl",
            self.root / "results" / f"{task_id}.json",
            self.root / "cancel" / task_id,
        ):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass

    def heartbeat(self) -> dict[str, Any] | None:
        path = self.root / HEARTBEAT
        try:
            data = read_limited(path, MAX_HEARTBEAT_BYTES)
            value = json.loads(data)
        except (OSError, SpoolError, ValueError):
            return None
        return value if isinstance(value, dict) else None

    # --- Worker side ----------------------------------------------------------------

    def claim(self) -> tuple[str, dict[str, Any]] | None:
        """The oldest waiting request, moved to claimed/. None when there is nothing to do."""
        requests = self.root / "requests"
        try:
            names = [n for n in os.listdir(requests) if n.endswith(".json") and not n.startswith(".")]
        except FileNotFoundError:
            return None
        entries = []
        for name in names:
            try:
                entries.append((os.stat(requests / name).st_mtime, name))
            except FileNotFoundError:
                continue
        for _, name in sorted(entries):
            task_id = name[:-5]
            if not TASK_ID.match(task_id):
                continue
            claimed = self.root / "claimed" / name
            try:
                os.replace(requests / name, claimed)
            except FileNotFoundError:
                continue  # withdrawn by the API in the meantime
            try:
                request = json.loads(read_limited(claimed, 4 << 20))
            except (OSError, SpoolError, ValueError) as exc:
                self.finish(task_id, {"status": "failed", "error": f"unreadable request: {exc}"})
                continue
            return task_id, request
        return None

    def post(self, task_id: str, event: dict[str, Any]) -> None:
        line = json.dumps({"time": time.time(), **event}, default=str) + "\n"
        with open(self.root / "events" / f"{_check_id(task_id)}.jsonl", "a", encoding="utf-8") as handle:
            handle.write(line)

    def finish(self, task_id: str, result: dict[str, Any]) -> None:
        write_atomic(self.root / "results" / f"{_check_id(task_id)}.json", json.dumps(result, default=str).encode())
        try:
            os.unlink(self.root / "claimed" / f"{task_id}.json")
        except FileNotFoundError:
            pass

    def cancelled(self, task_id: str) -> bool:
        return os.path.lexists(self.root / "cancel" / _check_id(task_id))

    def beat(self, info: dict[str, Any]) -> None:
        write_atomic(self.root / HEARTBEAT, json.dumps({**info, "updated": time.time()}).encode())
