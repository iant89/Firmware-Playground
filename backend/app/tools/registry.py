"""Tool discovery (spec sections 27 and 34): what is installed, which version, what it is used for."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any
from importlib.metadata import PackageNotFoundError, version

from app import __version__
from app.tools.binwalk import Binwalk
from app.tools.ghidra import Ghidra


@dataclass
class ToolInfo:
    id: str
    name: str
    kind: str  # builtin | python | external
    installed: bool
    version: str | None
    required: bool
    capabilities: list[str] = field(default_factory=list)
    note: str | None = None


def _package_version(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


def discover_tools(binwalk: Binwalk, ghidra: Ghidra | None = None, research: dict[str, Any] | None = None) -> list[ToolInfo]:
    squashfs = _package_version("PySquashfsImage")
    capstone = _package_version("capstone")
    lief = _package_version("lief")
    pyelftools = _package_version("pyelftools")
    return [*_builtin(binwalk, ghidra, squashfs, capstone, lief, pyelftools), *research_tools(research)]


def research_tools(status: dict[str, Any] | None) -> list[ToolInfo]:
    """Phase 7 tools live in the isolated research worker; the API knows them from its heartbeat."""
    if status is None:
        return []
    tools = status.get("tools") or {}
    online = bool(status.get("online"))
    isolated = bool(status.get("isolated"))
    reason = " ".join(status.get("reasons") or [])
    worker = ToolInfo(
        id="research-worker",
        name="Research worker",
        kind="worker",
        installed=online and isolated,
        version=((status.get("worker") or {}).get("version")) if online else None,
        required=False,
        capabilities=["isolation", "emulation", "dynamic-analysis"],
        note="Isolated: no network, not root, no capabilities, no project data." if online and isolated else reason or None,
    )

    def tool(key: str, tool_id: str, name: str, capabilities: list[str], missing: str) -> ToolInfo:
        info = tools.get(key) if isinstance(tools.get(key), dict) else {}
        installed = online and info.get("installed") is True
        note = None
        if installed and key == "qemu-user":
            note = f"{len(info.get('targets') or [])} user-mode targets in the research worker."
        elif not installed:
            note = missing if online else "Runs in the research worker, which is not running."
        return ToolInfo(id=tool_id, name=name, kind="worker", installed=installed, version=info.get("version") if installed else None,
                        required=False, capabilities=capabilities, note=note)  # fmt: skip

    return [
        worker,
        tool("qemu-user", "qemu", "QEMU (user mode)", ["emulation", "syscall-tracing"], "Not installed in the research worker image."),
        tool("gdb", "gdb", "GDB", ["debugging", "breakpoints"], "Not installed in the research worker image (gdb-multiarch with Python)."),
        tool("angr", "angr", "angr", ["symbolic-execution"], "Optional. Build the research worker with FP_WITH_ANGR=true."),
    ]


def _builtin(binwalk: Binwalk, ghidra: Ghidra | None, squashfs: str | None, capstone: str | None, lief: str | None, pyelftools: str | None) -> list[ToolInfo]:
    return [
        ToolInfo(
            id="signature-engine",
            name="Signature engine",
            kind="builtin",
            installed=True,
            version=__version__,
            required=True,
            capabilities=["signature-scan", "structure-detection", "carving"],
        ),
        ToolInfo(
            id="native-extractors",
            name="Native extractors",
            kind="builtin",
            installed=True,
            version=__version__,
            required=True,
            capabilities=["gzip", "xz", "lzma", "bzip2", "tar", "zip", "cpio", "uimage", "trx"],
        ),
        ToolInfo(
            id="pysquashfsimage",
            name="PySquashfsImage",
            kind="python",
            installed=squashfs is not None,
            version=squashfs,
            required=False,
            capabilities=["squashfs"],
            note="SquashFS 4.x, little-endian, gzip or xz compression.",
        ),
        ToolInfo(
            id="lief",
            name="LIEF",
            kind="python",
            installed=lief is not None,
            version=lief,
            required=False,
            capabilities=["elf", "pe", "mach-o"],
            note="ELF analyzer and PE headers. Runs in the sandboxed analysis worker.",
        ),
        ToolInfo(
            id="pyelftools",
            name="pyelftools",
            kind="python",
            installed=pyelftools is not None,
            version=pyelftools,
            required=False,
            capabilities=["elf", "dwarf"],
            note="Second ELF parser: header cross-check, ABI flags, symbol tables, debug info, string sections.",
        ),
        ToolInfo(
            id="capstone",
            name="Capstone",
            kind="python",
            installed=capstone is not None,
            version=capstone,
            required=False,
            capabilities=["disassembly", "functions", "cross-references"],
            note="Disassembler for the Code view: ARM, AArch64, MIPS, x86, PowerPC, RISC-V, SuperH, SPARC. Runs in the sandboxed analysis worker.",
        ),
        ToolInfo(
            id="ghidra",
            name="Ghidra",
            kind="external",
            installed=bool(ghidra and ghidra.available),
            version=ghidra.label if ghidra else None,
            required=False,
            capabilities=["decompilation", "functions", "symbols", "strings", "cross-references", "control-flow"],
            note=(f"Headless, in a dedicated worker. {ghidra.install_dir}" if ghidra and ghidra.available else (ghidra.problem if ghidra else None))
            or "Optional. Without it, the Code view uses Capstone and decompiled code is not available.",
        ),
        ToolInfo(
            id="binwalk",
            name="Binwalk",
            kind="external",
            installed=binwalk.available,
            version=binwalk.version,
            required=False,
            capabilities=["signature-scan", "extraction"],
            note=None
            if binwalk.available
            else "Optional. Without it, JFFS2, CramFS, ext, UBI and 7-Zip contents are detected but not extracted.",
        ),
    ]
