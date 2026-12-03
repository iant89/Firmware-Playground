"""Analyzer capability system (spec sections 52 and 53).

Each analyzer declares what it supports (artifact types), what it produces, its
version, the tools it relies on and its configuration. The scheduler uses
`applicable()` to decide which analyzers can process an artifact, and
`automatic()` to build the analysis plan that runs after discovery (section 54).

This module is imported by the sandboxed worker too, so it stays free of
database and web imports. The analyzer functions themselves are imported
lazily, inside the worker.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from functools import cache
from importlib import import_module
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from app.analysis.configfiles import FORMATS as CONFIG_FORMAT_NAMES

ANY = None  # supports every artifact that has stored content


@dataclass(frozen=True)
class ConfigField:
    name: str
    kind: str  # int | choice | choice-list
    default: Any
    minimum: int | None = None
    maximum: int | None = None
    choices: tuple[str, ...] = ()
    description: str = ""


@dataclass(frozen=True)
class Analyzer:
    name: str
    title: str
    version: str
    description: str
    entry: str  # "module:function" run inside the worker as fn(path, **config)
    summary: str | None  # "module:function" that digests a result for the result row
    produces: tuple[str, ...]
    supports: frozenset[str] | None = ANY
    packages: tuple[str, ...] = ()
    config: tuple[ConfigField, ...] = ()
    # Which artifacts the automatic plan runs this on: "root" (the firmware image), "types" (supported types), or "never".
    auto: str = "never"
    auto_types: frozenset[str] = field(default_factory=frozenset)
    # Where it runs: "sandbox" (the Python analysis worker) or "ghidra" (the dedicated Ghidra worker lane).
    runner: str = "sandbox"
    # External programs it needs, found by tool discovery at startup (see `set_external`).
    externals: tuple[str, ...] = ()
    # Internal helpers (the listing view's disassembler) are not listed by the API and never scheduled.
    hidden: bool = False
    # What the worker reads: "file" (the artifact's bytes) or "manifest" (a JSON listing of many files that the
    # service builds, for analyzers that look at a whole directory tree such as a web root).
    input: str = "file"
    # Extra inputs the service resolves before running, which become part of the configuration and so of the
    # cache key: "yara-rules" adds the active YARA rule set's hash.
    resources: tuple[str, ...] = ()

    def can_process(self, file_type: str | None, has_content: bool) -> bool:
        if self.input == "manifest":
            return (file_type or "") in (self.supports or ())
        if not has_content:
            return False
        return self.supports is ANY or (file_type or "") in self.supports

    def defaults(self) -> dict[str, Any]:
        return {f.name: f.default for f in self.config}

    def clean_config(self, raw: dict[str, Any] | None) -> dict[str, Any]:
        """Validated configuration, defaults filled in. Raises ValueError on a bad value."""
        raw = dict(raw or {})
        unknown = set(raw) - {f.name for f in self.config}
        if unknown:
            raise ValueError(f"{self.name}: unknown option(s) {', '.join(sorted(unknown))}")
        out = {}
        for f in self.config:
            value = raw.get(f.name, f.default)
            if f.kind == "int":
                if isinstance(value, bool) or not isinstance(value, int):
                    raise ValueError(f"{self.name}: {f.name} must be an integer")
                if (f.minimum is not None and value < f.minimum) or (f.maximum is not None and value > f.maximum):
                    raise ValueError(f"{self.name}: {f.name} must be between {f.minimum} and {f.maximum}")
            elif f.kind == "choice":
                if value not in f.choices:
                    raise ValueError(f"{self.name}: {f.name} must be one of {', '.join(f.choices)}")
            elif f.kind == "choice-list":
                if not isinstance(value, list) or not value or any(v not in f.choices for v in value):
                    raise ValueError(f"{self.name}: {f.name} must be a non-empty list of {', '.join(f.choices)}")
                value = sorted(set(value))
            out[f.name] = value
        return out

    def tool_version(self) -> str:
        parts = []
        for package in self.packages:
            parts.append(f"{package} {package_version(package) or 'missing'}")
        for tool in self.externals:
            parts.append(f"{tool} {EXTERNAL_VERSIONS.get(tool) or 'missing'}")
        return "; ".join(parts) or "builtin"

    def available(self) -> bool:
        return all(package_version(p) for p in self.packages) and all(EXTERNAL_VERSIONS.get(t) for t in self.externals)

    def missing(self) -> list[str]:
        return [p for p in self.packages if not package_version(p)] + [t for t in self.externals if not EXTERNAL_VERSIONS.get(t)]

    def function(self) -> Callable[..., dict[str, Any]]:
        module, func = self.entry.split(":")
        return getattr(import_module(module), func)

    def summarize(self, result: dict[str, Any]) -> dict[str, Any]:
        if not self.summary:
            return {}
        module, func = self.summary.split(":")
        return getattr(import_module(module), func)(result)


# Versions of external programs (Ghidra), filled in by tool discovery when the API starts. Missing means not installed.
EXTERNAL_VERSIONS: dict[str, str | None] = {}


def set_external(name: str, version: str | None) -> None:
    EXTERNAL_VERSIONS[name] = version


@cache
def package_version(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


EXECUTABLE_TYPES = frozenset({"ELF", "PE", "MACH-O", "BINARY", "FIRMWARE", "COMPRESSED"})
CODE_TYPES = frozenset({"ELF", "BINARY", "FIRMWARE"})
ARCH_CHOICES = ("auto", "arm-le", "arm-be", "thumb-le", "arm64", "mips32-be", "mips32-le", "mips64-be", "mips64-le", "x86", "x86-64",
                "ppc32-be", "ppc64-be", "ppc64-le", "riscv32", "riscv64", "sh-le", "sh-be", "sparc", "sparc64")  # fmt: skip
RAW_CODE_CONFIG = (
    ConfigField("arch", "choice", "auto", choices=ARCH_CHOICES, description="Architecture of a raw image. ELF files use their header."),
    ConfigField("base_address", "int", 0, 0, (1 << 64) - 1, description="Load address of a raw image. ELF files use their segments."),
)

# Types YARA scans automatically (the firmware image is always scanned). Media and containers are left out: their
# contents are scanned as the files extracted from them.
YARA_AUTO_TYPES = frozenset({"ELF", "BINARY", "TEXT", "SCRIPT", "CONFIGURATION", "KEY", "CERTIFICATE", "PE", "DATABASE"})
CONFIG_FORMATS = CONFIG_FORMAT_NAMES

ANALYZERS: dict[str, Analyzer] = {
    a.name: a
    for a in [
        Analyzer(
            name="binary-metadata",
            title="Binary metadata",
            version="1.0.0",
            description="Format at offset 0, CPU architecture (headers, then code idioms), image and database headers, byte statistics.",
            entry="app.analysis.metadata:analyze_metadata",
            summary="app.analysis.metadata:summarize",
            produces=("Format", "Architecture", "Endianness", "Bitness", "Byte statistics", "Image dimensions", "PE header"),
            packages=("numpy", "lief"),
            auto="root+types",
            auto_types=frozenset({"BINARY", "FIRMWARE", "PE", "MACH-O"}),
        ),
        Analyzer(
            name="elf-analyzer",
            title="ELF analyzer",
            version="1.0.0",
            description="Header, ABI, sections, segments, symbols, imports, exports, dependencies, relocations and hardening flags.",
            entry="app.analysis.elf:analyze_elf",
            summary="app.analysis.elf:summarize",
            produces=("Architecture", "ABI", "Endianness", "Bitness", "ELF type", "Entry point", "Sections", "Segments", "Symbols",
                      "Dynamic symbols", "Imported functions", "Exported functions", "Dependencies", "Relocations"),  # fmt: skip
            supports=frozenset({"ELF"}),
            packages=("lief", "pyelftools"),
            auto="types",
            auto_types=frozenset({"ELF"}),
        ),
        Analyzer(
            name="strings",
            title="Strings",
            version="1.0.0",
            description="ASCII, UTF-8 and UTF-16 strings, classified into URLs, addresses, paths, commands, credentials, keys and versions.",
            entry="app.analysis.strings:analyze_strings",
            summary="app.analysis.strings_summary:summarize",
            produces=("Strings", "URLs", "Domains", "IPv4 addresses", "IPv6 addresses", "Email addresses", "File paths",
                      "Shell commands", "Usernames", "Possible passwords", "API keys", "Certificates", "Firmware versions", "Findings"),  # fmt: skip
            packages=("pyelftools",),
            config=(
                ConfigField("min_length", "int", 4, 3, 64, description="Shortest string to report, in characters."),
                ConfigField("encodings", "choice-list", ["ascii", "utf-16be", "utf-16le", "utf-8"], choices=("ascii", "utf-8", "utf-16le", "utf-16be")),
            ),
            auto="root",
        ),
        Analyzer(
            name="entropy",
            title="Entropy",
            version="1.0.0",
            description="Shannon entropy over fixed windows, with low, code, compressed and random regions.",
            entry="app.analysis.entropy:analyze_entropy",
            summary="app.analysis.entropy_summary:summarize",
            produces=("Entropy series", "Entropy regions"),
            packages=("numpy",),
            config=(ConfigField("window", "int", 4096, 64, 16 << 20, description="Window size in bytes. Grows automatically past 4096 points."),),
            auto="root",
        ),
        Analyzer(
            name="disassembly",
            title="Disassembly",
            version="1.0.1",
            description="Capstone recursive-descent disassembly: functions, basic blocks, calls, imports through the PLT and GOT, "
            "cross-references and the strings code refers to.",
            entry="app.analysis.code:analyze_code",
            summary="app.analysis.code_summary:summarize",
            produces=("Functions", "Basic blocks", "Symbols", "Imports", "Cross references", "Referenced strings", "Disassembly"),
            supports=CODE_TYPES,
            packages=("capstone", "pyelftools"),
            config=(*RAW_CODE_CONFIG, ConfigField("max_instructions", "int", 1_000_000, 1000, 2_000_000, description="Stop after this many instructions.")),
            auto="types",
            auto_types=frozenset({"ELF"}),
        ),
        Analyzer(
            name="ghidra",
            title="Ghidra",
            version="1.0.0",
            description="Ghidra headless analysis in a dedicated worker: functions, symbols, strings, cross-references, "
            "control flow and decompiled C.",
            entry="app.tools.ghidra:run_ghidra",
            summary="app.analysis.code_summary:summarize",
            produces=("Functions", "Symbols", "Strings", "Cross references", "Control flow", "Decompiled code"),
            supports=frozenset({"ELF", "PE", "BINARY", "FIRMWARE"}),
            externals=("ghidra",),
            runner="ghidra",
            config=(
                *RAW_CODE_CONFIG,
                ConfigField("decompile_limit", "int", 2000, 0, 20000, description="Decompile at most this many functions (largest call count first)."),
                ConfigField("decompile_timeout", "int", 30, 5, 600, description="Seconds allowed for each function."),
            ),
        ),
        Analyzer(
            name="disassembly-window",
            title="Disassembly window",
            version="1.0.0",
            description="Decodes a bounded byte range for the listing view.",
            entry="app.analysis.code:disassemble_window",
            summary=None,
            produces=("Instructions",),
            packages=("capstone",),
            hidden=True,
        ),
        Analyzer(
            name="yara",
            title="YARA",
            version="1.0.0",
            description="Built-in and imported YARA rules. Matches, with their offsets and matched strings, become findings.",
            entry="app.analysis.yara_scan:analyze_yara",
            summary="app.analysis.yara_scan:summarize",
            produces=("YARA matches", "Matched offsets", "Matched strings", "Findings"),
            packages=("yara-python",),
            config=(ConfigField("timeout", "int", 60, 5, 600, description="Seconds YARA may spend on one file."),),
            resources=("yara-rules",),
            auto="root+types",
            auto_types=YARA_AUTO_TYPES,
        ),
        Analyzer(
            name="config-analyzer",
            title="Configuration",
            version="1.0.0",
            description="Accounts, hosts, DNS, inittab, init scripts, UCI, NVRAM, U-Boot environment, BusyBox and sshd configuration. "
            "On the firmware image it looks for U-Boot environments and NVRAM blocks.",
            entry="app.analysis.configfiles:analyze_config",
            summary="app.analysis.configfiles:summarize",
            produces=("Users", "Password hashes", "Services", "Hosts", "DNS servers", "UCI options", "NVRAM variables",
                      "U-Boot variables", "Findings"),  # fmt: skip
            config=(ConfigField("format", "choice", "auto", choices=CONFIG_FORMATS, description="Configuration format. Auto detects it from the content."),),
            # The automatic plan picks files by path (/etc/passwd, /etc/config/*...) and scans the firmware image.
            auto="paths",
        ),
        Analyzer(
            name="web-analyzer",
            title="Web application",
            version="1.0.0",
            description="Pages, scripts, styles, images, templates, CGI programs, server configuration and HTTP endpoints "
            "of an embedded web application. Runs on a web root directory or a filesystem.",
            entry="app.analysis.webapp:analyze_webapp",
            summary="app.analysis.webapp:summarize",
            produces=("Pages", "JavaScript", "CSS", "Images", "Templates", "CGI binaries", "Web server configuration", "HTTP endpoints", "Findings"),
            supports=frozenset({"DIRECTORY", "FILESYSTEM"}),
            input="manifest",
            auto="webroots",
        ),
        # Phase 6 comparison helpers (app/compare/). Hidden: the comparison service runs them, never the analysis plan.
        Analyzer(
            name="binary-diff",
            title="Binary diff",
            version="1.0.0",
            description="Byte regions that are equal, inserted, deleted or replaced between two files (content-defined chunks), "
            "and a unified diff when both are text.",
            entry="app.compare.binary:diff_files",
            summary="app.compare.binary:summarize",
            produces=("Changed regions", "Similarity", "Text diff"),
            packages=("numpy",),
            hidden=True,
        ),
        Analyzer(
            name="function-fingerprints",
            title="Function fingerprints",
            version="1.0.0",
            description="Per-function byte and instruction hashes, MinHash of mnemonics, callees and strings, from a code-analysis result.",
            entry="app.compare.functions:fingerprint_functions",
            summary=None,
            produces=("Function fingerprints",),
            packages=("capstone", "pyelftools"),
            hidden=True,
        ),
        Analyzer(
            name="function-diff",
            title="Function diff",
            version="1.0.0",
            description="Functions added, removed, modified and unchanged between two binaries.",
            entry="app.compare.functions:diff_functions",
            summary=None,
            produces=("Functions added", "Functions removed", "Functions modified"),
            hidden=True,
        ),
        # Phase 9 (app/sbom/): the inventory service runs the component scan on executables, kernels and package
        # databases after the automatic plan; the feed reader and the disassembly export are helpers.
        Analyzer(
            name="component-scan",
            title="Software components",
            version="1.0.0",
            description="Known programs and libraries with their versions, from version strings in binaries, opkg and dpkg "
            "package databases and release files. The project inventory and SBOM are built from these results.",
            entry="app.sbom.identify:scan_components",
            summary="app.sbom.identify:summarize",
            produces=("Components", "Versions", "Packages", "Licences"),
            supports=frozenset({"ELF", "BINARY", "FIRMWARE", "PE", "TEXT", "CONFIGURATION", "COMPRESSED"}),
            config=(ConfigField("mode", "choice", "binary", choices=("binary", "package-db", "release"), description="What to read: version strings, a package database or a release file."),),
        ),
        Analyzer(
            name="vuln-feed",
            title="Vulnerability feed reader",
            version="1.0.0",
            description="Reads an NVD JSON feed (1.1 or 2.0, optionally gzip-compressed) into compact entries with CPE ranges.",
            entry="app.sbom.feed:read_feed",
            summary=None,
            produces=("Vulnerabilities", "CPE ranges"),
            hidden=True,
        ),
        Analyzer(
            name="disassembly-export",
            title="Disassembly export",
            version="1.0.0",
            description="A text listing of every function in a code-analysis result.",
            entry="app.exports.code:export_disassembly",
            summary=None,
            produces=("Disassembly listing",),
            packages=("capstone",),
            hidden=True,
            input="manifest",
        ),
        Analyzer(
            name="sqlite-viewer",
            title="SQLite viewer",
            version="1.0.0",
            description="Tables, schema and the first rows of each table, read from a private read-only copy.",
            entry="app.analysis.sqlite_view:analyze_sqlite",
            summary=None,
            produces=("Tables", "Schema", "Rows"),
            supports=frozenset({"DATABASE"}),
        ),
    ]
}


def get(name: str) -> Analyzer:
    try:
        return ANALYZERS[name]
    except KeyError:
        raise ValueError(f"unknown analyzer {name!r}") from None


def visible() -> list[Analyzer]:
    return [a for a in ANALYZERS.values() if not a.hidden]


def applicable(file_type: str | None, has_content: bool) -> list[Analyzer]:
    """Analyzers that can process an artifact of this type."""
    return [a for a in visible() if a.can_process(file_type, has_content)]


def automatic(file_type: str | None, has_content: bool, *, is_root: bool) -> list[Analyzer]:
    """Analyzers the automatic plan runs on this artifact."""
    out = []
    for a in visible():
        if a.input != "file" or not a.can_process(file_type, has_content):
            continue
        if (is_root and "root" in a.auto) or ("types" in a.auto and (file_type or "") in a.auto_types):
            out.append(a)
    return out


def config_hash(config: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def cache_key(sha256: str, analyzer: Analyzer, config: dict[str, Any]) -> str:
    """Spec section 51: content hash + analyzer + analyzer version + configuration. Tool versions are included too,
    so upgrading LIEF or pyelftools produces fresh results instead of reusing old ones."""
    material = "|".join([sha256, analyzer.name, analyzer.version, analyzer.tool_version(), config_hash(config)])
    return hashlib.sha256(material.encode()).hexdigest()
