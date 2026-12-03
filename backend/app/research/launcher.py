"""Starts QEMU so the emulated program cannot start host programs.

    python -I launcher.py '<limits json>' -- qemu-<target> args...

QEMU user mode passes the guest's execve() straight to the host kernel. When the path is not in the
firmware's root filesystem, QEMU falls back to the host path, so `system("/bin/sh ...")` in the guest
would run the worker container's own shell. This launcher:

1. applies the rlimits (memory, CPU, file size, open files, processes, no core dumps);
2. sets no_new_privs;
3. installs a seccomp filter that fails every execve() and execveat() with EACCES, except the one
   execve() it makes itself to start QEMU (allowed by the exact address of its path buffer);
4. when the kernel supports Landlock, confines the filesystem: the run's workspace (which holds the
   copy of the root filesystem) is read-write, the system directories QEMU needs are read-only, and
   nothing else is reachable. QEMU falls back to host paths for files missing from the firmware's
   root filesystem; Landlock keeps that fallback away from the spool and anything else in the worker;
5. starts QEMU with that execve().

The guest's attempts still show in the syscall trace (`execve(...) = -1 errno=13`), which is what a
researcher wants to see. If the filter cannot be installed, the launcher exits with code 97 and the
run fails: there is no fallback that runs without it.
"""

import ctypes
import ctypes.util
import resource
import json
import os
import platform
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "discovery"))

from worker import apply_limits  # noqa: E402

PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_KILL_PROCESS = 0x80000000
EACCES = 13
EXIT_NO_FILTER = 97
EXIT_NO_LANDLOCK = 98

# Landlock (same syscall numbers on every architecture).
SYS_LANDLOCK_CREATE_RULESET, SYS_LANDLOCK_ADD_RULE, SYS_LANDLOCK_RESTRICT_SELF = 444, 445, 446
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1
FS_EXECUTE, FS_WRITE_FILE, FS_READ_FILE, FS_READ_DIR = 1 << 0, 1 << 1, 1 << 2, 1 << 3
FS_ALL_V1 = (1 << 13) - 1
FS_REFER, FS_TRUNCATE = 1 << 13, 1 << 14
READ_ONLY = FS_EXECUTE | FS_READ_FILE | FS_READ_DIR

# (audit arch, execve, execveat) for the host.
HOSTS = {
    "x86_64": (0xC000003E, 59, 322),
    "aarch64": (0xC00000B7, 221, 281),
}

BPF_LD_W_ABS = 0x20
BPF_JEQ_K = 0x15
BPF_RET_K = 0x06
OFF_NR, OFF_ARCH, OFF_ARG0 = 0, 4, 16


def _insn(code: int, jt: int, jf: int, k: int) -> bytes:
    return struct.pack("=HBBI", code, jt, jf, k & 0xFFFFFFFF)


def build_filter(arch: int, execve: int, execveat: int, allowed_ptr: int) -> bytes:
    lo, hi = allowed_ptr & 0xFFFFFFFF, allowed_ptr >> 32
    little = sys.byteorder == "little"
    off_lo, off_hi = (OFF_ARG0, OFF_ARG0 + 4) if little else (OFF_ARG0 + 4, OFF_ARG0)
    prog = [
        _insn(BPF_LD_W_ABS, 0, 0, OFF_ARCH),
        _insn(BPF_JEQ_K, 1, 0, arch),  # other ABIs (x32, compat) are killed outright
        _insn(BPF_RET_K, 0, 0, SECCOMP_RET_KILL_PROCESS),
        _insn(BPF_LD_W_ABS, 0, 0, OFF_NR),
        _insn(BPF_JEQ_K, 2, 0, execve),
        _insn(BPF_JEQ_K, 6, 0, execveat),
        _insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
        # execve: allowed only with our own path buffer.
        _insn(BPF_LD_W_ABS, 0, 0, off_lo),
        _insn(BPF_JEQ_K, 0, 3, lo),
        _insn(BPF_LD_W_ABS, 0, 0, off_hi),
        _insn(BPF_JEQ_K, 0, 1, hi),
        _insn(BPF_RET_K, 0, 0, SECCOMP_RET_ALLOW),
        _insn(BPF_RET_K, 0, 0, SECCOMP_RET_ERRNO | EACCES),
    ]
    return b"".join(prog)


class SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


class RulesetAttr(ctypes.Structure):
    _fields_ = [("handled_access_fs", ctypes.c_uint64)]


class PathBeneathAttr(ctypes.Structure):
    _pack_ = 1
    _fields_ = [("allowed_access", ctypes.c_uint64), ("parent_fd", ctypes.c_int32)]


def landlock(libc: ctypes.CDLL, read: list[str], write: list[str]) -> str:
    """Confines this process (and QEMU after exec) to the given paths. Returns 'landlock v<abi>' or why not."""
    syscall = libc.syscall
    syscall.restype = ctypes.c_long
    abi = syscall(SYS_LANDLOCK_CREATE_RULESET, None, ctypes.c_size_t(0), ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION))
    if abi < 1:
        return f"unavailable (errno {ctypes.get_errno()})"
    handled = FS_ALL_V1 | (FS_REFER if abi >= 2 else 0) | (FS_TRUNCATE if abi >= 3 else 0)
    attr = RulesetAttr(handled)
    fd = syscall(SYS_LANDLOCK_CREATE_RULESET, ctypes.byref(attr), ctypes.c_size_t(ctypes.sizeof(attr)), ctypes.c_uint32(0))
    if fd < 0:
        return f"unavailable (errno {ctypes.get_errno()})"
    try:
        for paths, access in ((read, READ_ONLY), (write, handled)):
            for path in paths:
                try:
                    pfd = os.open(path, os.O_PATH | os.O_CLOEXEC)
                except OSError:
                    continue
                try:
                    is_dir = os.path.isdir(path)
                    rule = PathBeneathAttr(access if is_dir else access & (FS_EXECUTE | FS_READ_FILE | FS_WRITE_FILE | (FS_TRUNCATE if abi >= 3 else 0)), pfd)
                    if syscall(SYS_LANDLOCK_ADD_RULE, ctypes.c_int(fd), ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH), ctypes.byref(rule), ctypes.c_uint32(0)) != 0:
                        return f"rule for {path} refused (errno {ctypes.get_errno()})"
                finally:
                    os.close(pfd)
        if syscall(SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(fd), ctypes.c_uint32(0)) != 0:
            return f"restrict refused (errno {ctypes.get_errno()})"
    finally:
        os.close(fd)
    return f"landlock v{abi}"


def main(argv: list[str]) -> int:
    split = argv.index("--")
    limits = json.loads(argv[1])
    command = argv[split + 1 :]
    host = HOSTS.get(platform.machine())
    if host is None:
        print(f"launcher: no seccomp filter for host {platform.machine()}", file=sys.stderr)
        return EXIT_NO_FILTER
    libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6", use_errno=True)
    path = ctypes.create_string_buffer(os.fsencode(command[0]))
    args = [ctypes.create_string_buffer(os.fsencode(a)) for a in command]
    argv_c = (ctypes.c_char_p * (len(args) + 1))(*[ctypes.addressof(a) for a in args], None)
    env = [ctypes.create_string_buffer(os.fsencode(f"{k}={v}")) for k, v in os.environ.items()]
    envp_c = (ctypes.c_char_p * (len(env) + 1))(*[ctypes.addressof(e) for e in env], None)

    apply_limits(limits)
    # QEMU reserves a large guest address space up front, so memory is limited by RLIMIT_DATA (and the
    # container's memory limit) rather than RLIMIT_AS.
    for which, key in ((resource.RLIMIT_DATA, "data_bytes"), (resource.RLIMIT_NPROC, "processes")):
        if limits.get(key):
            resource.setrlimit(which, (int(limits[key]), int(limits[key])))
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        print("launcher: could not set no_new_privs", file=sys.stderr)
        return EXIT_NO_FILTER
    confinement = limits.get("landlock")
    if confinement:
        state = landlock(libc, confinement.get("read") or [], confinement.get("write") or [])
        report = confinement.get("report")
        if report:
            with open(report, "w") as handle:
                handle.write(state)
        if not state.startswith("landlock") and confinement.get("required"):
            print(f"launcher: filesystem confinement {state}", file=sys.stderr)
            return EXIT_NO_LANDLOCK
    program = build_filter(*host, ctypes.addressof(path))
    buffer = ctypes.create_string_buffer(program, len(program))
    fprog = SockFprog(len(program) // 8, ctypes.addressof(buffer))
    if libc.prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, ctypes.byref(fprog), 0, 0) != 0:
        print(f"launcher: seccomp filter refused (errno {ctypes.get_errno()})", file=sys.stderr)
        return EXIT_NO_FILTER
    libc.execve(path, argv_c, envp_c)
    print(f"launcher: could not start {command[0]} (errno {ctypes.get_errno()})", file=sys.stderr)
    return 127


if __name__ == "__main__":
    sys.exit(main(sys.argv))
