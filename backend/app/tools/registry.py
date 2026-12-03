"""Tool discovery (spec sections 27 and 34): what is installed, which version, what it is used for."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError, version

from app import __version__, native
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


def discover_tools(binwalk: Binwalk, ghidra: Ghidra | None = None) -> list[ToolInfo]:
    squashfs = _package_version("PySquashfsImage")
    capstone = _package_version("capstone")
    lief = _package_version("lief")
    pyelftools = _package_version("pyelftools")
    rust = native.describe()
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
            id="fp-native",
            name="Rust performance layer",
            kind="native",
            installed=rust["available"],
            version=rust["version"],
            required=False,
            capabilities=rust["kernels"],
            note="Rust kernels (PyO3) for string scanning, binary diff chunking and signature search. Same results as the Python code, faster."
            if rust["available"]
            else f"Optional, {rust['reason']}. The Python implementations are used instead.",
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
