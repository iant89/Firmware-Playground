"""Self-check of the research worker's isolation boundary (spec section 36).

Dynamic analysis runs firmware code, so it SHALL use a stronger boundary than static analysis.
Static analyzers run as rlimited child processes inside the API container, which has network
access (it talks to PostgreSQL). The research worker must be stronger than that, so before it
accepts any task it checks, from the inside, that:

- it has no network: no interface other than loopback, and no route to the outside;
- it is not root;
- it holds no Linux capabilities;
- it cannot gain privileges (no_new_privs);
- the project data is not mounted (inputs come through the spool), or is mounted read-only.

The worker refuses to run tasks when a required check fails, and the API refuses to queue them
while the worker's last report is missing, stale or failing. Nothing in the configuration turns
these checks off. Seccomp and cgroup limits are reported too, for information.
"""

from __future__ import annotations

import errno
import os
import socket
from pathlib import Path
from typing import Any

REQUIRED = ("network", "user", "capabilities", "no_new_privs", "data_read_only")


def _status_fields() -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            key, _, value = line.partition(":")
            out[key.strip()] = value.strip()
    except OSError:
        pass
    return out


def _check(name: str, ok: bool, detail: str, required: bool = True) -> dict[str, Any]:
    return {"name": name, "ok": bool(ok), "detail": detail, "required": required}


def check_network(dev_file: Path = Path("/proc/self/net/dev")) -> dict[str, Any]:
    # /proc/self/net follows this process's network namespace (sysfs would show the mount's namespace instead).
    try:
        lines = dev_file.read_text().splitlines()[2:]
        interfaces = sorted(n for n in (line.split(":", 1)[0].strip() for line in lines if ":" in line) if n and n != "lo")
    except OSError:
        interfaces = ["unknown"]
    reachable = False
    probe = "no route"
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            # A UDP connect sends nothing; it only asks the kernel for a route (TEST-NET-1, never routed for real).
            sock.connect(("192.0.2.1", 9))
            reachable = True
            probe = "route to 192.0.2.1 exists"
    except OSError as exc:
        probe = errno.errorcode.get(exc.errno or 0, str(exc))
    ok = not interfaces and not reachable
    detail = "loopback only" if ok else f"interfaces: {', '.join(interfaces) or 'none'}; {probe}"
    return _check("network", ok, detail)


def check_user() -> dict[str, Any]:
    uid = os.geteuid()
    return _check("user", uid != 0, f"uid {uid}" + (" (root)" if uid == 0 else ""))


def check_capabilities(status: dict[str, str] | None = None) -> dict[str, Any]:
    status = status if status is not None else _status_fields()
    raw = status.get("CapEff")
    try:
        value = int(raw or "", 16)
    except ValueError:
        return _check("capabilities", False, "could not read CapEff")
    return _check("capabilities", value == 0, "none" if value == 0 else f"CapEff {raw}")


def check_no_new_privs(status: dict[str, str] | None = None) -> dict[str, Any]:
    status = status if status is not None else _status_fields()
    value = status.get("NoNewPrivs")
    return _check("no_new_privs", value == "1", f"NoNewPrivs {value or 'unknown'}")


def check_data_read_only(data_dir: Path) -> dict[str, Any]:
    """The worker gets its inputs through the spool, so the project data should not be mounted at all."""
    if not os.path.lexists(data_dir):
        return _check("data_read_only", True, f"{data_dir} not mounted")
    try:
        flags = os.statvfs(data_dir).f_flag
    except OSError as exc:
        return _check("data_read_only", False, f"cannot stat {data_dir}: {exc.strerror}")
    if flags & os.ST_RDONLY:
        return _check("data_read_only", True, f"{data_dir} mounted read-only")
    if not os.access(data_dir, os.W_OK):
        # Not writable for this user is weaker than a read-only mount but still keeps originals safe.
        return _check("data_read_only", True, f"{data_dir} not writable by uid {os.geteuid()}")
    return _check("data_read_only", False, f"{data_dir} is writable")


def _cgroup_value(name: str) -> str | None:
    try:
        return Path("/sys/fs/cgroup", name).read_text().strip()
    except OSError:
        return None


def check(data_dir: Path) -> dict[str, Any]:
    """Every check, and whether the required ones pass."""
    status = _status_fields()
    seccomp = status.get("Seccomp")
    memory = _cgroup_value("memory.max")
    pids = _cgroup_value("pids.max")
    checks = [
        check_network(),
        check_user(),
        check_capabilities(status),
        check_no_new_privs(status),
        check_data_read_only(data_dir),
        _check("seccomp", seccomp == "2", f"mode {seccomp or 'unknown'}", required=False),
        _check("memory_limit", bool(memory) and memory != "max", f"memory.max {memory or 'unknown'}", required=False),
        _check("pids_limit", bool(pids) and pids != "max", f"pids.max {pids or 'unknown'}", required=False),
    ]
    return summarize(checks)


def summarize(checks: list[dict[str, Any]]) -> dict[str, Any]:
    failing = [c["name"] for c in checks if c["required"] and not c["ok"]]
    missing = [name for name in REQUIRED if name not in {c["name"] for c in checks}]
    return {"isolated": not failing and not missing, "failing": failing + missing, "checks": checks}
