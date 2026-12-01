"""The research worker: runs emulation, GDB and symbolic execution tasks behind the isolation boundary.

    python -m app.research.worker --spool /spool [--work /work] [--data /data]

Meant to run in its own container (see `research-worker` in docker-compose.yml): no network, not
root, no capabilities, no_new_privs, a read-only root filesystem, cgroup memory, CPU and process
limits, and no access to the project data (the API stages each task's inputs in the spool). At
startup and every few seconds it checks that boundary from the inside and publishes the result with
its tool versions in a heartbeat file. It refuses every task while a required check fails.

Each task runs in a fresh workspace that is deleted afterwards. QEMU starts through `launcher.py`
(rlimits, seccomp filter that blocks the guest from starting programs, Landlock where available)
and is killed with all its descendants when the time limit passes or the API cancels the task.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import ctypes
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

from app.research import isolation, qemu, rootfs, syscalls
from app.research.spool import Spool

HERE = Path(__file__).resolve().parent
LAUNCHER = HERE / "launcher.py"
GDB_DRIVER = HERE / "gdb_driver.py"
SYMBOLIC = HERE / "symbolic.py"
VERSION = "1.0.0"
HEARTBEAT_S = 2.0
MAX_CAPTURE = 256 << 10
SYSTEM_READ = ["/usr", "/lib", "/lib32", "/lib64", "/libx32", "/bin", "/sbin", "/etc", "/proc", "/dev"]
PR_SET_CHILD_SUBREAPER = 36


def discover_tools(angr_python: str) -> dict[str, Any]:
    tools: dict[str, Any] = {}
    q = qemu.discover()
    tools["qemu-user"] = {"installed": q.available, "version": q.version, "targets": sorted(q.targets)}
    gdb = shutil.which("gdb-multiarch") or shutil.which("gdb")
    gdb_version = None
    gdb_python = False
    if gdb:
        with contextlib.suppress(OSError, subprocess.TimeoutExpired):
            proc = subprocess.run([gdb, "-nx", "-batch", "-ex", "python print('fp-ok')", "-ex", "show version"], capture_output=True, timeout=20, check=False)
            text = proc.stdout.decode("utf-8", "replace")
            gdb_python = "fp-ok" in text
            first = next((line for line in text.splitlines() if line.startswith("GNU gdb")), "")
            gdb_version = first.split()[-1] if first else None
    tools["gdb"] = {"installed": bool(gdb and gdb_python), "version": gdb_version, "path": gdb, "multiarch": bool(gdb and "multiarch" in gdb),
                    "note": None if gdb_python or not gdb else "GDB was found without Python support"}  # fmt: skip
    angr_version = None
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):
        proc = subprocess.run([angr_python, "-I", "-c", "from importlib.metadata import version; print(version('angr'))"], capture_output=True, timeout=60, check=False)
        if proc.returncode == 0:
            angr_version = proc.stdout.decode().strip() or None
    tools["angr"] = {"installed": angr_version is not None, "version": angr_version}
    return tools


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def descendants(pid: int) -> list[int]:
    children: dict[int, list[int]] = {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            stat = Path(f"/proc/{name}/stat").read_text()
        except OSError:
            continue
        ppid = int(stat.rsplit(")", 1)[1].split()[1])
        children.setdefault(ppid, []).append(int(name))
    out, stack = [], list(children.get(pid, []))
    while stack:
        p = stack.pop()
        out.append(p)
        stack.extend(children.get(p, []))
    return out


def kill_tree() -> None:
    """Kills every descendant of the worker. As a subreaper, orphans that called setsid() are ours too."""
    for _ in range(3):
        pids = descendants(os.getpid())
        if not pids:
            return
        for pid in pids:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.kill(pid, signal.SIGKILL)
        time.sleep(0.05)
        with contextlib.suppress(ChildProcessError):
            while os.waitpid(-1, os.WNOHANG)[0]:
                pass


def _head(path: Path, limit: int = MAX_CAPTURE) -> tuple[str, int]:
    try:
        size = path.stat().st_size
        with path.open("rb") as handle:
            return handle.read(limit).decode("utf-8", "replace"), size
    except OSError:
        return "", 0


class Cancelled(Exception):
    pass


class Worker:
    def __init__(self, spool: Spool, work: Path, data: Path, *, angr_python: str | None = None, check=isolation.check) -> None:
        self.spool = spool.ensure()
        self.work = work
        self.data = data
        self.angr_python = angr_python or sys.executable
        self.check = check
        self.id = uuid.uuid4().hex[:12]
        self.started = time.time()
        self.tools = discover_tools(self.angr_python)
        self.qemu = qemu.discover()
        self.report = self.check(self.data)
        self.current: str | None = None
        self._last_beat = 0.0
        with contextlib.suppress(Exception):
            ctypes.CDLL(None, use_errno=True).prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)

    def beat(self, force: bool = False) -> None:
        now = time.monotonic()
        if not force and now - self._last_beat < HEARTBEAT_S:
            return
        self._last_beat = now
        self.report = self.check(self.data)
        self.spool.beat({"worker_id": self.id, "version": VERSION, "pid": os.getpid(), "started": self.started, "busy": self.current,
                         "isolation": self.report, "tools": self.tools, "boundary": "container"})  # fmt: skip

    def serve(self, *, once: bool = False, poll_s: float = 0.25) -> None:
        self.beat(force=True)
        while True:
            self.beat()
            claimed = self.spool.claim()
            if claimed is None:
                if once:
                    return
                time.sleep(poll_s)
                continue
            task_id, request = claimed
            self.current = task_id
            self.beat(force=True)
            try:
                result = self.handle(task_id, request)
            except Cancelled:
                result = {"status": "cancelled", "error": "cancelled"}
            except Exception as exc:  # a failing task must never take the worker down
                result = {"status": "failed", "error": f"{type(exc).__name__}: {str(exc)[:500]}"}
            finally:
                kill_tree()
                self.current = None
                with contextlib.suppress(OSError):
                    shutil.rmtree(self.spool.root / "inputs" / task_id)
            result.setdefault("worker", {"id": self.id, "version": VERSION, "isolation": self.report, "tools": self.tools})
            self.spool.finish(task_id, result)
            self.beat(force=True)
            if once and not (self.spool.root / "requests").exists():
                return

    def handle(self, task_id: str, request: dict[str, Any]) -> dict[str, Any]:
        self.report = self.check(self.data)
        if not self.report.get("isolated"):
            failing = ", ".join(self.report.get("failing") or [])
            return {"status": "refused", "error": f"isolation check failed: {failing}"}
        kind = request.get("kind")
        workspace = Path(tempfile.mkdtemp(prefix=f"task-{task_id}-", dir=self.work))
        try:
            if kind == "emulate":
                return self.emulate(task_id, request, workspace)
            if kind == "symbolic":
                return self.symbolic(task_id, request, workspace)
            return {"status": "failed", "error": f"unknown task kind {kind!r}"}
        finally:
            shutil.rmtree(workspace, ignore_errors=True)

    def log(self, task_id: str, message: str, progress: float | None = None) -> None:
        self.spool.post(task_id, {"type": "log", "message": message[:500], **({"progress": progress} if progress is not None else {})})

    # --- Emulation --------------------------------------------------------------------

    def _prepare(self, task_id: str, request: dict[str, Any], workspace: Path) -> tuple[Path, Path, str, qemu.ElfInfo, dict[str, Any]]:
        blobs = self.spool.root / "inputs" / task_id / "blobs"
        root = workspace / "rootfs"
        built: dict[str, Any] = {"files": 0, "links": 0, "bytes": 0}
        binary = request["binary"]
        guest = rootfs.guest_path(binary.get("guest_path") or f"/{binary.get('name') or 'program'}")
        limits = request.get("limits") or {}
        if request.get("rootfs"):
            self.log(task_id, f"Building the root filesystem ({len(request['rootfs']):,} entries)", 0.05)
            b = rootfs.build(request["rootfs"], blobs, root, max_entries=int(limits.get("rootfs_entries", 50000)), max_bytes=int(limits.get("rootfs_bytes", 1 << 30)))
            built = {"files": b.files, "directories": b.directories, "links": b.links, "bytes": b.bytes, "skipped": len(b.skipped)}
        else:
            root.mkdir(parents=True)
        host_binary = rootfs.host_path(root, guest)
        if not host_binary.is_file() or host_binary.is_symlink():
            host_binary = rootfs.place_binary(blobs, binary["blob"], host_binary if not host_binary.is_symlink() else root / "fp-program")
        info = qemu.read_elf(host_binary)
        target = qemu.target_for(info)
        return root, host_binary, guest, info, {"target": target, "rootfs": built}

    def emulate(self, task_id: str, request: dict[str, Any], workspace: Path) -> dict[str, Any]:
        started = time.monotonic()
        try:
            root, binary, guest, info, meta = self._prepare(task_id, request, workspace)
        except (qemu.NotEmulatable, rootfs.RootfsError) as exc:
            return {"status": "failed", "error": str(exc)}
        target = meta["target"]
        qemu_bin = self.qemu.targets.get(target)
        if not qemu_bin:
            return {"status": "failed", "error": f"qemu-{target} is not installed in the research worker", **meta}
        gdb_cfg = request.get("gdb")
        gdb_bin = self.tools["gdb"].get("path") if self.tools["gdb"]["installed"] else None
        if gdb_cfg and not gdb_bin:
            return {"status": "failed", "error": "GDB with Python support is not installed in the research worker", **meta}
        limits = request.get("limits") or {}
        timeout = float(request.get("timeout_s") or 30)
        strace_log = workspace / "strace.log" if request.get("strace", True) else None
        port = free_port() if gdb_cfg else None
        stdout_path, stderr_path, stdin_path = workspace / "stdout", workspace / "stderr", workspace / "stdin"
        stdin_path.write_bytes(base64.b64decode(request.get("stdin_b64") or ""))
        argv = qemu.command(qemu_bin, rootfs=root, binary=binary, guest_path=guest, args=[str(a) for a in request.get("args") or []], strace_log=strace_log, gdb_port=port)
        confinement_report = workspace / "confinement"
        launch_limits = {
            "cpu_seconds": int(limits.get("cpu_seconds", max(int(timeout) * 2, 10))),
            "file_bytes": int(limits.get("file_bytes", 64 << 20)),
            "open_files": int(limits.get("open_files", 256)),
            "data_bytes": int(limits.get("memory_bytes", 1 << 30)),
            "processes": int(limits.get("processes", 64)) if os.geteuid() != 0 else None,
            "landlock": {"read": [p for p in SYSTEM_READ if os.path.exists(p)] + [str(Path(qemu_bin).resolve().parent)], "write": [str(workspace)],
                         "report": str(confinement_report), "required": bool(limits.get("require_landlock"))},  # fmt: skip
        }
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": "/root", "TERM": "dumb", "LANG": "C"}
        for key, value in (request.get("env") or {}).items():
            env[str(key)] = str(value)
        command = [sys.executable, "-I", str(LAUNCHER), json.dumps(launch_limits), "--", *argv]
        self.log(task_id, f"Starting qemu-{target} {guest}" + (f" with GDB on port {port}" if port else ""), 0.1)
        gdb_out = None
        timed_out = cancelled = False
        with stdin_path.open("rb") as fin, stdout_path.open("wb") as fout, stderr_path.open("wb") as ferr:
            proc = subprocess.Popen(command, cwd=root, env=env, stdin=fin, stdout=fout, stderr=ferr, start_new_session=True)
            gdb_proc = None
            if gdb_cfg and gdb_bin and port:
                gdb_out = workspace / "gdb.json"
                gdb_conf = workspace / "gdb-config.json"
                gdb_conf.write_text(json.dumps({**gdb_cfg, "sysroot": str(root), "binary": str(binary), "port": port, "output": str(gdb_out),
                                                "pointer_size": info.bits // 8, "pie": info.pie, "entry": info.entry}))  # fmt: skip
                gdb_proc = subprocess.Popen(
                    [sys.executable, "-I", str(HERE.parent / "discovery" / "limited_exec.py"), json.dumps({"cpu_seconds": int(timeout) + 10, "file_bytes": 64 << 20, "open_files": 256}), "--",
                     gdb_bin, "-nx", "-batch", "-iex", "set auto-load off", "-x", str(GDB_DRIVER)],
                    cwd=workspace, env={"PATH": "/usr/bin:/bin", "FP_GDB_CONFIG": str(gdb_conf), "HOME": str(workspace), "LANG": "C.UTF-8"},
                    stdin=subprocess.DEVNULL, stdout=(workspace / "gdb.log").open("wb"), stderr=subprocess.STDOUT, start_new_session=True,
                )  # fmt: skip
            deadline = time.monotonic() + timeout
            while proc.poll() is None:
                if time.monotonic() > deadline:
                    timed_out = True
                    break
                if self.spool.cancelled(task_id):
                    cancelled = True
                    break
                self.beat()
                time.sleep(0.05)
            if gdb_proc is not None:
                with contextlib.suppress(subprocess.TimeoutExpired):
                    gdb_proc.wait(timeout=2 if (timed_out or cancelled) else max(1.0, deadline - time.monotonic()))
            kill_tree()
            proc.wait()
        if cancelled:
            raise Cancelled()
        seconds = time.monotonic() - started
        stdout, stdout_size = _head(stdout_path)
        stderr, stderr_size = _head(stderr_path)
        exit_code = proc.returncode
        launcher_error = None
        if exit_code in (97, 98) and "launcher:" in stderr:
            launcher_error = stderr.strip().splitlines()[-1]
        trace = None
        if strace_log is not None:
            text, _ = _head(strace_log, int(limits.get("trace_bytes", 32 << 20)))
            trace = syscalls.parse(text, max_events=int(limits.get("trace_events", syscalls.MAX_EVENTS)))
        gdb_result = None
        if gdb_out is not None:
            try:
                gdb_result = json.loads(gdb_out.read_text())
            except (OSError, ValueError):
                log_text, _ = _head(workspace / "gdb.log", 4000)
                gdb_result = {"stops": [], "errors": ["GDB produced no result", log_text[-2000:]]}
        confinement = confinement_report.read_text().strip() if confinement_report.exists() else "unknown"
        status = "failed" if launcher_error else "complete"
        signal_name = signal.Signals(-exit_code).name if exit_code is not None and exit_code < 0 and -exit_code in signal.Signals._value2member_map_ else None
        self.log(task_id, f"qemu-{target} finished in {seconds:.1f} s" + (" (time limit)" if timed_out else f", exit code {exit_code}"), 0.95)
        return {
            "status": status,
            "error": launcher_error,
            "kind": "emulate",
            **meta,
            "guest_path": guest,
            "qemu": self.tools["qemu-user"]["version"],
            "command": [Path(argv[0]).name, *argv[1:]],
            "exit_code": None if timed_out else exit_code,
            "signal": signal_name if not timed_out else "SIGKILL",
            "timed_out": timed_out,
            "seconds": round(seconds, 3),
            "stdout": stdout,
            "stdout_bytes": stdout_size,
            "stderr": stderr,
            "stderr_bytes": stderr_size,
            "trace": trace,
            "gdb": gdb_result,
            "elf": {"bits": info.bits, "endianness": "little" if info.little else "big", "pie": info.pie, "entry": info.entry, "interpreter": info.interpreter},
            "confinement": {"seccomp": "execve blocked", "filesystem": confinement, "network": "none" if self.report.get("isolated") else "unknown"},
        }

    # --- Symbolic execution -----------------------------------------------------------

    def symbolic(self, task_id: str, request: dict[str, Any], workspace: Path) -> dict[str, Any]:
        if not self.tools["angr"]["installed"]:
            return {"status": "failed", "error": "angr is not installed in the research worker"}
        blobs = self.spool.root / "inputs" / task_id / "blobs"
        binary = rootfs.place_binary(blobs, request["binary"]["blob"], workspace / "program")
        cfg = {k: request[k] for k in ("find", "avoid", "start", "stdin_bytes", "argv1_bytes", "printable", "max_active", "max_steps", "timeout_s") if request.get(k) is not None}
        cfg["binary"] = str(binary)
        cfg["argv0"] = request["binary"].get("guest_path") or "program"
        cfg_path, out_path = workspace / "symbolic.json", workspace / "symbolic-out.json"
        cfg_path.write_text(json.dumps(cfg))
        limits = request.get("limits") or {}
        timeout = float(request.get("timeout_s") or 120)
        rl = {"memory_bytes": int(limits.get("memory_bytes", 4 << 30)), "cpu_seconds": int(timeout) + 30, "file_bytes": 256 << 20, "open_files": 512}
        self.log(task_id, f"angr {self.tools['angr']['version']}: exploring toward 0x{int(request['find']):x}", 0.1)
        started = time.monotonic()
        proc = subprocess.Popen(
            [sys.executable, "-I", str(HERE.parent / "discovery" / "limited_exec.py"), json.dumps(rl), "--", self.angr_python, "-I", str(SYMBOLIC), str(cfg_path), str(out_path)],
            cwd=workspace, env={"PATH": "/usr/bin:/bin", "HOME": str(workspace), "LANG": "C.UTF-8", "PYTHONDONTWRITEBYTECODE": "1"},
            stdin=subprocess.DEVNULL, stdout=(workspace / "angr.log").open("wb"), stderr=subprocess.STDOUT, start_new_session=True,
        )  # fmt: skip
        deadline = started + timeout + 30
        cancelled = timed_out = False
        while proc.poll() is None:
            if time.monotonic() > deadline:
                timed_out = True
                break
            if self.spool.cancelled(task_id):
                cancelled = True
                break
            self.beat()
            time.sleep(0.1)
        kill_tree()
        proc.wait()
        if cancelled:
            raise Cancelled()
        try:
            out = json.loads(out_path.read_text())
        except (OSError, ValueError):
            log_text, _ = _head(workspace / "angr.log", 8000)
            reason = "time limit" if timed_out else f"exit code {proc.returncode}"
            return {"status": "failed", "kind": "symbolic", "error": f"angr stopped without a result ({reason})", "log": log_text[-3000:]}
        if out.get("error"):
            return {"status": "failed", "kind": "symbolic", "error": out["error"]}
        return {"status": "complete", "kind": "symbolic", **out, "seconds": round(time.monotonic() - started, 3)}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--spool", type=Path, default=Path(os.environ.get("FP_RESEARCH_SPOOL", "/spool")))
    parser.add_argument("--work", type=Path, default=Path(os.environ.get("FP_RESEARCH_WORK", tempfile.gettempdir())))
    parser.add_argument("--data", type=Path, default=Path(os.environ.get("FP_DATA_DIR", "/data")), help="Must be absent or read-only here.")
    parser.add_argument("--angr-python", default=os.environ.get("FP_RESEARCH_ANGR_PYTHON"))
    parser.add_argument("--once", action="store_true", help="Process waiting tasks, then exit.")
    args = parser.parse_args(argv)
    args.work.mkdir(parents=True, exist_ok=True)
    worker = Worker(Spool(args.spool), args.work, args.data, angr_python=args.angr_python)
    report = worker.report
    print(f"research worker {worker.id}: isolated={report['isolated']} failing={report['failing']}", flush=True)
    for name, tool in worker.tools.items():
        print(f"  {name}: {'installed ' + str(tool.get('version')) if tool.get('installed') else 'not found'}", flush=True)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    worker.serve(once=args.once)
    return 0


if __name__ == "__main__":
    sys.exit(main())
