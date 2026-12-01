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

ANY = None  # supports every artifact that has stored content


@dataclass(frozen=True)
class ConfigField:
    name: str
    kind: str  # int | choice-list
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

    def can_process(self, file_type: str | None, has_content: bool) -> bool:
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
        return "; ".join(parts) or "builtin"

    def available(self) -> bool:
        return all(package_version(p) for p in self.packages)

    def function(self) -> Callable[..., dict[str, Any]]:
        module, func = self.entry.split(":")
        return getattr(import_module(module), func)

    def summarize(self, result: dict[str, Any]) -> dict[str, Any]:
        if not self.summary:
            return {}
        module, func = self.summary.split(":")
        return getattr(import_module(module), func)(result)


@cache
def package_version(name: str) -> str | None:
    try:
        return version(name)
    except PackageNotFoundError:
        return None


EXECUTABLE_TYPES = frozenset({"ELF", "PE", "MACH-O", "BINARY", "FIRMWARE", "COMPRESSED"})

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


def applicable(file_type: str | None, has_content: bool) -> list[Analyzer]:
    """Analyzers that can process an artifact of this type."""
    return [a for a in ANALYZERS.values() if a.can_process(file_type, has_content)]


def automatic(file_type: str | None, has_content: bool, *, is_root: bool) -> list[Analyzer]:
    """Analyzers the automatic plan runs on this artifact."""
    out = []
    for a in ANALYZERS.values():
        if not a.can_process(file_type, has_content):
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
