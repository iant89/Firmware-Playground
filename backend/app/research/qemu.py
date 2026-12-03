"""QEMU user-mode emulation (spec sections 27, 33, 34 and 47).

Maps an ELF header to the QEMU user-mode target that runs it, finds which `qemu-<target>` binaries
are installed, and builds the command line. QEMU runs only inside the research worker.
"""

from __future__ import annotations

import re
import shutil
import struct
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

EM_SPARC, EM_386, EM_68K, EM_MIPS, EM_SPARC32PLUS, EM_PPC, EM_PPC64, EM_ARM, EM_SH = 2, 3, 4, 8, 18, 20, 21, 40, 42
EM_SPARCV9, EM_X86_64, EM_OPENRISC, EM_XTENSA, EM_AARCH64, EM_MICROBLAZE, EM_RISCV = 43, 62, 92, 94, 183, 189, 243
EF_MIPS_ABI2 = 0x20

TARGETS = ("aarch64", "aarch64_be", "arm", "armeb", "i386", "x86_64", "mips", "mipsel", "mips64", "mips64el", "mipsn32",
           "mipsn32el", "ppc", "ppc64", "ppc64le", "riscv32", "riscv64", "sh4", "sh4eb", "sparc", "sparc32plus", "sparc64",
           "m68k", "microblaze", "microblazeel", "xtensa", "xtensaeb", "or1k")  # fmt: skip


class NotEmulatable(Exception):
    pass


@dataclass(frozen=True)
class ElfInfo:
    bits: int
    little: bool
    machine: int
    flags: int
    type: int  # 2 executable, 3 shared object / PIE
    entry: int
    interpreter: str | None

    @property
    def pie(self) -> bool:
        return self.type == 3


def read_elf(path: Path) -> ElfInfo:
    with open(path, "rb") as handle:
        head = handle.read(64)
        if len(head) < 52 or head[:4] != b"\x7fELF":
            raise NotEmulatable("not an ELF file")
        bits = {1: 32, 2: 64}.get(head[4])
        little = {1: True, 2: False}.get(head[5])
        if bits is None or little is None:
            raise NotEmulatable("unknown ELF class or byte order")
        e = "<" if little else ">"
        etype, machine = struct.unpack_from(e + "HH", head, 16)
        if bits == 32:
            entry, phoff = struct.unpack_from(e + "II", head, 24)
            flags, _, phentsize, phnum = struct.unpack_from(e + "IHHH", head, 36)
        else:
            if len(head) < 64:
                raise NotEmulatable("truncated ELF header")
            entry, phoff = struct.unpack_from(e + "QQ", head, 24)
            flags, _, phentsize, phnum = struct.unpack_from(e + "IHHH", head, 48)
        interpreter = None
        if 0 < phnum <= 256 and phentsize >= (32 if bits == 32 else 56):
            handle.seek(phoff)
            table = handle.read(phnum * phentsize)
            for i in range(phnum):
                at = i * phentsize
                if at + phentsize > len(table):
                    break
                if bits == 32:
                    ptype, offset, _, _, filesz = struct.unpack_from(e + "IIIII", table, at)
                else:
                    ptype, _, offset, _, _, filesz = struct.unpack_from(e + "IIQQQQ", table, at)
                if ptype == 3 and 0 < filesz < 4096:  # PT_INTERP
                    handle.seek(offset)
                    interpreter = handle.read(filesz).split(b"\0", 1)[0].decode("utf-8", "replace") or None
                    break
    return ElfInfo(bits, little, machine, flags, etype, entry, interpreter)


def target_for(info: ElfInfo) -> str:
    """The QEMU user-mode target name for this ELF file."""
    m, little, bits = info.machine, info.little, info.bits
    if m == EM_MIPS:
        if bits == 32 and info.flags & EF_MIPS_ABI2:
            return "mipsn32el" if little else "mipsn32"
        if bits == 64:
            return "mips64el" if little else "mips64"
        return "mipsel" if little else "mips"
    simple = {
        EM_ARM: "arm" if little else "armeb",
        EM_AARCH64: "aarch64" if little else "aarch64_be",
        EM_386: "i386",
        EM_X86_64: "x86_64",
        EM_PPC: "ppc",
        EM_PPC64: "ppc64le" if little else "ppc64",
        EM_RISCV: "riscv64" if bits == 64 else "riscv32",
        EM_SH: "sh4" if little else "sh4eb",
        EM_SPARC: "sparc",
        EM_SPARC32PLUS: "sparc32plus",
        EM_SPARCV9: "sparc64",
        EM_68K: "m68k",
        EM_MICROBLAZE: "microblazeel" if little else "microblaze",
        EM_XTENSA: "xtensa" if little else "xtensaeb",
        EM_OPENRISC: "or1k",
    }
    if m not in simple:
        raise NotEmulatable(f"no QEMU user-mode target for ELF machine {m}")
    return simple[m]


@dataclass
class QemuTools:
    version: str | None = None
    targets: dict[str, str] = field(default_factory=dict)

    @property
    def available(self) -> bool:
        return bool(self.targets)


def discover(search_path: str | None = None) -> QemuTools:
    tools = QemuTools()
    for target in TARGETS:
        for name in (f"qemu-{target}", f"qemu-{target}-static"):
            found = shutil.which(name, path=search_path)
            if found:
                tools.targets[target] = found
                break
    if tools.targets:
        tools.version = version_of(next(iter(tools.targets.values())))
    return tools


def version_of(binary: str) -> str | None:
    try:
        proc = subprocess.run([binary, "--version"], capture_output=True, timeout=10, check=False, env={"PATH": "/usr/bin:/bin"})
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(rb"version (\S+)", proc.stdout + proc.stderr)
    return match.group(1).decode("ascii", "replace").rstrip(",") if match else None


def command(qemu: str, *, rootfs: Path, binary: Path, guest_path: str, args: list[str], strace_log: Path | None, gdb_port: int | None) -> list[str]:
    """`qemu-<target> -L <rootfs> -0 <guest path> [-strace -D log] [-g port] <binary> args...`"""
    argv = [qemu, "-L", str(rootfs), "-0", guest_path]
    if strace_log is not None:
        argv += ["-strace", "-D", str(strace_log)]
    if gdb_port is not None:
        argv += ["-g", str(gdb_port)]
    return [*argv, str(binary), *args]
