"""Syscall tracing (spec sections 46 and 47): parses QEMU's `-strace` log and summarizes behaviour.

QEMU user mode writes one line per system call:

    2004 openat(AT_FDCWD,"/etc/passwd",O_RDONLY) = 4
    2004 bind(4,{sin_family=AF_INET,sin_port=htons(8080),sin_addr=inet_addr("0.0.0.0")}, 16) = 0
    2026 execve("/bin/sh",{"/bin/sh","-c","telnetd -l /bin/sh",NULL}) = -1 errno=13 (Permission denied)
    --- SIGSEGV {si_signo=SIGSEGV, si_code=1, si_addr=0x00000000} ---

The parser keeps a bounded list of events and complete counts, and pulls out what a researcher
looks for first: files opened (and which were missing), sockets and ports, programs started,
signals, and device nodes touched. Pure functions; they run in the worker and again in tests.
"""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

LINE = re.compile(r"^(\d+) (\w+)\((.*?)\)(?: = (0x[0-9a-fA-F]+|-?\d+(?: errno=\d+ \([^)]*\))?|[^\"()]*))?\s*$")
SIGNAL = re.compile(r"^(?:(\d+) )?--- (SIG\w+) (.*) ---$")
RESULT = re.compile(r"^(0x[0-9a-fA-F]+|-?\d+)(?: errno=(\d+) \(([^)]*)\))?")
STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
PORT = re.compile(r"sin6?_port=htons\((\d+)\)")
ADDR4 = re.compile(r'sin_addr=inet_addr\("([^"]*)"\)')
FAMILY = re.compile(r"sin6?_family=(AF_\w+)")
SUN_PATH = re.compile(r'sun_path=(?:")?([^",}]*)')

MAX_EVENTS = 20000
MAX_LIST = 500
MAX_ARG = 400

FILE_CALLS = {"open", "openat", "open_by_handle_at", "creat", "stat", "stat64", "lstat", "lstat64", "newfstatat", "fstatat64",
              "statx", "access", "faccessat", "faccessat2", "readlink", "readlinkat", "mkdir", "mkdirat", "unlink", "unlinkat",
              "rename", "renameat", "renameat2", "chmod", "fchmodat", "chown", "lchown", "fchownat", "truncate", "truncate64"}  # fmt: skip
WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
EXEC_CALLS = {"execve", "execveat"}
NET_CALLS = {"socket", "bind", "listen", "connect", "accept", "accept4", "sendto", "recvfrom", "sendmsg", "recvmsg", "socketpair"}
PROC_CALLS = {"fork", "vfork", "clone", "clone3", "kill", "tgkill", "ptrace", "setuid", "setgid", "setresuid", "reboot", "mount", "umount2", "chroot"}


def _unescape(text: str) -> str:
    return text.replace('\\"', '"').replace("\\\\", "\\")


def parse_line(line: str) -> dict[str, Any] | None:
    line = line.rstrip("\n")
    m = SIGNAL.match(line)
    if m:
        return {"pid": int(m.group(1)) if m.group(1) else None, "kind": "signal", "name": m.group(2), "args": m.group(3)[:MAX_ARG]}
    m = LINE.match(line)
    if not m:
        return None
    pid, name, args, ret = int(m.group(1)), m.group(2), m.group(3), m.group(4)
    event: dict[str, Any] = {"pid": pid, "kind": "syscall", "name": name, "args": args[:MAX_ARG], "ret": None, "errno": None, "error": None}
    if ret is not None:
        r = RESULT.match(ret.strip())
        if r:
            value = r.group(1)
            event["ret"] = int(value, 16) if value.startswith("0x") else int(value)
            if r.group(2):
                event["errno"] = int(r.group(2))
                event["error"] = r.group(3)
        else:
            event["ret_text"] = ret.strip()[:80]
    strings = [_unescape(s) for s in STRING.findall(args)]
    if strings:
        event["path"] = strings[0][:MAX_ARG]
    if name in EXEC_CALLS and len(strings) > 1:
        event["argv"] = [s[:MAX_ARG] for s in strings[1:32]]
    return event


def _failed(event: dict[str, Any]) -> bool:
    return event.get("errno") is not None or (isinstance(event.get("ret"), int) and event["ret"] < 0)


def parse(text: str, *, max_events: int = MAX_EVENTS) -> dict[str, Any]:
    """Events (bounded), counts and a behaviour summary from a whole log."""
    events: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    errors: Counter[str] = Counter()
    pids: set[int] = set()
    files: dict[str, dict[str, Any]] = {}
    missing: dict[str, int] = {}
    execs: list[dict[str, Any]] = []
    network: list[dict[str, Any]] = []
    listening: list[dict[str, Any]] = []
    signals: list[dict[str, Any]] = []
    processes: list[dict[str, Any]] = []
    total = 0
    unparsed = 0
    socket_family: dict[tuple[int, int], str] = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        event = parse_line(line)
        if event is None:
            unparsed += 1
            continue
        total += 1
        if event.get("pid") is not None:
            pids.add(event["pid"])
        if len(events) < max_events:
            events.append({**event, "seq": total})
        if event["kind"] == "signal":
            if len(signals) < MAX_LIST:
                signals.append({"seq": total, "pid": event["pid"], "signal": event["name"], "info": event["args"]})
            continue
        name = event["name"]
        counts[name] += 1
        failed = _failed(event)
        if failed:
            errors[name] += 1
        path = event.get("path")
        if name in FILE_CALLS and path:
            entry = files.get(path)
            if entry is None:
                if len(files) >= MAX_LIST * 4:
                    continue
                entry = files[path] = {"path": path, "calls": Counter(), "ok": 0, "failed": 0, "write": False, "first_seq": total}
            entry["calls"][name] += 1
            entry["failed" if failed else "ok"] += 1
            if name in ("open", "openat", "creat") and any(f in event["args"] for f in WRITE_FLAGS):
                entry["write"] = True
            if name in ("creat", "unlink", "unlinkat", "rename", "renameat", "renameat2", "mkdir", "mkdirat", "chmod", "fchmodat"):
                entry["write"] = True
            if failed and event.get("errno") == 2:
                missing[path] = missing.get(path, 0) + 1
        elif name in EXEC_CALLS:
            if len(execs) < MAX_LIST:
                execs.append({"seq": total, "pid": event["pid"], "path": path, "argv": event.get("argv") or [], "ok": not failed,
                              "error": event.get("error")})  # fmt: skip
        elif name in NET_CALLS:
            args = event["args"]
            item: dict[str, Any] = {"seq": total, "pid": event["pid"], "call": name, "ok": not failed, "error": event.get("error")}
            fam = FAMILY.search(args)
            port = PORT.search(args)
            addr = ADDR4.search(args)
            sun = SUN_PATH.search(args)
            if name == "socket":
                item["family"] = args.split(",", 1)[0]
                if not failed and isinstance(event.get("ret"), int):
                    socket_family[(event["pid"], event["ret"])] = item["family"]
            if fam:
                item["family"] = fam.group(1)
            if port:
                item["port"] = int(port.group(1))
            if addr:
                item["address"] = addr.group(1)
            if sun and "AF_UNIX" in args or (sun and "AF_LOCAL" in args):
                item["path"] = sun.group(1)[:MAX_ARG]
            if len(network) < MAX_LIST:
                network.append(item)
            if name == "bind" and port and not failed and len(listening) < MAX_LIST:
                listening.append({"port": int(port.group(1)), "address": addr.group(1) if addr else None, "family": item.get("family"), "seq": total})
        elif name in PROC_CALLS:
            if len(processes) < MAX_LIST:
                processes.append({"seq": total, "pid": event["pid"], "call": name, "args": event["args"][:120], "ok": not failed, "ret": event.get("ret")})
    file_list = []
    for entry in files.values():
        file_list.append({**entry, "calls": dict(entry["calls"])})
    file_list.sort(key=lambda f: f["first_seq"])
    devices = [f["path"] for f in file_list if f["path"].startswith("/dev/")]
    return {
        "events": events,
        "total": total,
        "truncated": total > len(events),
        "unparsed_lines": unparsed,
        "processes_seen": sorted(pids),
        "counts": dict(counts.most_common()),
        "errors": dict(errors.most_common()),
        "files": file_list[: MAX_LIST * 4],
        "missing_files": [{"path": p, "count": c} for p, c in sorted(missing.items(), key=lambda kv: (-kv[1], kv[0]))][:MAX_LIST],
        "devices": devices[:MAX_LIST],
        "execs": execs,
        "network": network,
        "listening": listening,
        "signals": signals,
        "process_calls": processes,
    }


SENSITIVE_FILES = ("/etc/shadow", "/etc/passwd", "/etc/config/", "/var/etc/", "/tmp/nvram", "/etc/nvram")
SHELLS = ("/bin/sh", "/bin/ash", "/bin/bash", "/bin/busybox", "sh", "ash")
DEVICE_PREFIXES = ("/dev/mtd", "/dev/nvram", "/dev/mem", "/dev/kmem", "/dev/gpio", "/dev/watchdog")


def behaviour_findings(trace: dict[str, Any], *, binary: str, run_id: str) -> list[dict[str, Any]]:
    """Findings (spec section 42) from what the program did while it ran."""
    out: list[dict[str, Any]] = []

    def add(severity: str, category: str, title: str, description: str, value: str, seq: int | None) -> None:
        out.append({"severity": severity, "category": f"dynamic:{category}", "title": title[:255], "description": description, "value": value[:2000],
                    "offset": None, "length": None, "location": {"view": "research", "run": run_id, "seq": seq}, "details": {"run_id": run_id}})  # fmt: skip

    seen_ports: set[tuple[Any, Any]] = set()
    for item in trace.get("listening") or []:
        if (item.get("address"), item["port"]) in seen_ports:
            continue
        seen_ports.add((item.get("address"), item["port"]))
        where = item.get("address") or "*"
        add("WARNING", "listens", f"Listens on port {item['port']}", f"{binary} bound a socket to {where}:{item['port']} while emulated.", f"{where}:{item['port']}", item.get("seq"))
    for item in trace.get("execs") or []:
        argv = " ".join(item.get("argv") or []) or (item.get("path") or "")
        path = item.get("path") or ""
        shell = path in SHELLS or path.rsplit("/", 1)[-1] in ("sh", "ash", "bash")
        command = " ".join((item.get("argv") or [])[2:]) if shell and (item.get("argv") or [])[1:2] == ["-c"] else ""
        if shell and command:
            add("CRITICAL" if any(c in command for c in ("telnetd", "nc ", "netcat", "/bin/sh -i")) else "WARNING", "shell-command",
                "Runs a shell command", f"{binary} asked the kernel to run a shell command. The worker blocks every program start, so it did not run.",
                command, item.get("seq"))  # fmt: skip
        else:
            add("NOTICE", "exec", f"Starts {path or 'a program'}", f"{binary} tried to start another program (blocked in the worker).", argv, item.get("seq"))
    for f in trace.get("files") or []:
        path = f["path"]
        if any(path == s or (s.endswith("/") and path.startswith(s)) for s in SENSITIVE_FILES) and f.get("ok"):
            add("NOTICE", "sensitive-file", f"Reads {path}" if not f.get("write") else f"Writes {path}", f"{binary} opened {path}.", path, f.get("first_seq"))
        elif path.startswith(DEVICE_PREFIXES):
            add("NOTICE", "device", f"Touches {path}", f"{binary} used the device node {path} (flash, NVRAM, memory or GPIO).", path, f.get("first_seq"))
    for s in trace.get("signals") or []:
        if s["signal"] in ("SIGSEGV", "SIGBUS", "SIGILL", "SIGABRT"):
            add("WARNING", "crash", f"Crashed with {s['signal']}", f"{binary} received {s['signal']} while emulated: {s.get('info') or ''}".strip(), s["signal"], s.get("seq"))
            break
    return out[:200]
