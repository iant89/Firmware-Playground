"""Tool discovery (spec sections 27 and 34): what is installed, which version, what it is used for."""

from __future__ import annotations

from dataclasses import dataclass, field
from importlib.metadata import PackageNotFoundError, version

from app import __version__
from app.tools.binwalk import Binwalk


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


def discover_tools(binwalk: Binwalk) -> list[ToolInfo]:
    squashfs = _package_version("PySquashfsImage")
    lief = _package_version("lief")
    pyelftools = _package_version("pyelftools")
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
