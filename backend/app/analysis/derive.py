"""Findings (spec section 42) and search entries (section 45) derived from analysis results.

Each function takes one analyzer's stored result and returns plain dicts. They
are pure and deterministic, so the findings and the search index always match
the cached result they came from, and re-running an analyzer replaces them.
Called in the API process on results the sandbox already produced and
validated as JSON; they only pick fields out of that JSON.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

SEVERITIES = ("INFORMATION", "NOTICE", "WARNING", "CRITICAL")
_SEVERITY_ALIASES = {
    "info": "INFORMATION",
    "information": "INFORMATION",
    "informational": "INFORMATION",
    "low": "NOTICE",
    "notice": "NOTICE",
    "medium": "WARNING",
    "warning": "WARNING",
    "warn": "WARNING",
    "high": "CRITICAL",
    "critical": "CRITICAL",
}
MAX_FINDINGS_PER_RESULT = 2000
MAX_STRING_ENTRIES = 100_000
MAX_SYMBOL_ENTRIES = 50_000
MAX_FUNCTION_ENTRIES = 50_000
MAX_DECOMPILED_CHARS = 20_000
MAX_TEXT = 2000

Finding = dict[str, Any]
Entry = dict[str, Any]


def severity(value: Any, default: str = "NOTICE") -> str:
    if isinstance(value, str):
        upper = value.strip().upper()
        if upper in SEVERITIES:
            return upper
        return _SEVERITY_ALIASES.get(value.strip().lower(), default)
    return default


def _clip(text: Any, limit: int = MAX_TEXT) -> str:
    s = str(text if text is not None else "")
    return s if len(s) <= limit else s[:limit] + "…"


def _addr(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 16) if value.lower().startswith("0x") else int(value)
        except ValueError:
            return None
    return None


# --- Findings --------------------------------------------------------------------------


def _strings_findings(result: dict[str, Any]) -> list[Finding]:
    out = []
    for f in result.get("findings") or []:
        cat = str(f.get("category") or "string")
        count = int(f.get("count") or 1)
        out.append({
            "severity": severity(f.get("severity"), "INFORMATION"),
            "category": f"string:{cat}",
            "title": _clip(f.get("title") or cat, 255),
            "description": f"Found in the strings of this artifact{f' ({count} times)' if count > 1 else ''}.",
            "value": _clip(f.get("value")),
            "offset": _addr(f.get("offset")),
            "length": None,
            "location": {"view": "strings", "offset": _addr(f.get("offset")), "category": cat},
            "details": {"count": count},
        })  # fmt: skip
    return out


def _yara_findings(result: dict[str, Any]) -> list[Finding]:
    out = []
    for m in result.get("matches") or []:
        meta = m.get("meta") or {}
        rule = str(m.get("rule") or "rule")
        first = None
        strings = []
        for s in m.get("strings") or []:
            for inst in s.get("instances") or []:
                if first is None or inst["offset"] < first["offset"]:
                    first = inst
            if s.get("instances"):
                strings.append(f"{s.get('identifier')}: {s['instances'][0].get('text', '')}")
        out.append({
            "severity": severity(meta.get("severity"), "NOTICE"),
            "category": f"yara:{rule}",
            "title": _clip(meta.get("title") or f"YARA rule {rule}", 255),
            "description": _clip(meta.get("description") or f"Matched YARA rule {rule} ({m.get('namespace')})."),
            "value": _clip(f"{rule}" + (f" · {strings[0]}" if strings else "")),
            "offset": first["offset"] if first else None,
            "length": first["length"] if first else None,
            "location": {"view": "yara", "rule": rule, "offset": first["offset"] if first else None},
            "details": {"rule": rule, "namespace": m.get("namespace"), "tags": m.get("tags") or [], "strings": strings[:8], "meta": meta},
        })  # fmt: skip
    return out


def _config_findings(result: dict[str, Any]) -> list[Finding]:
    out = []
    for f in result.get("findings") or []:
        line, offset = f.get("line"), f.get("offset")
        location: dict[str, Any] = {"view": "config"}
        if line is not None:
            location["line"] = line
        if offset is not None:
            location["offset"] = offset
        out.append({
            "severity": severity(f.get("severity")),
            "category": _clip(f.get("category") or "config", 128),
            "title": _clip(f.get("title"), 255),
            "description": _clip(f.get("description")),
            "value": _clip(f.get("value")),
            "offset": offset,
            "length": None,
            "location": location,
            "details": {"format": result.get("format"), **({"line": line} if line is not None else {})},
        })  # fmt: skip
    return out


def _web_findings(result: dict[str, Any]) -> list[Finding]:
    out = []
    for f in result.get("findings") or []:
        out.append({
            "severity": severity(f.get("severity"), "INFORMATION"),
            "category": _clip(f.get("category") or "web", 128),
            "title": _clip(f.get("title"), 255),
            "description": _clip(f.get("description")),
            "value": _clip(f.get("value")),
            "offset": None,
            "length": None,
            "location": {"view": "web", "endpoint": f.get("value")},
            "details": {"sources": f.get("sources") or []},
        })  # fmt: skip
    return out


def _elf_findings(result: dict[str, Any]) -> list[Finding]:
    security = result.get("security") or {}
    out = []
    if security.get("nx") is False:
        out.append({
            "severity": "NOTICE", "category": "elf:executable-stack", "title": "Executable stack",
            "description": "The GNU_STACK segment is executable, so a stack overflow can run injected code directly.",
            "value": str(result.get("kind") or result.get("type") or "ELF"), "offset": None, "length": None,
            "location": {"view": "elf"}, "details": {"security": security},
        })  # fmt: skip
    return out


FINDINGS: dict[str, Callable[[dict[str, Any]], list[Finding]]] = {
    "strings": _strings_findings,
    "yara": _yara_findings,
    "config-analyzer": _config_findings,
    "web-analyzer": _web_findings,
    "elf-analyzer": _elf_findings,
}


def findings_for(analyzer: str, result: dict[str, Any]) -> list[Finding]:
    fn = FINDINGS.get(analyzer)
    if fn is None or not isinstance(result, dict):
        return []
    return fn(result)[:MAX_FINDINGS_PER_RESULT]


# --- Search entries -----------------------------------------------------------------------


def _strings_entries(result: dict[str, Any]) -> list[Entry]:
    out = []
    for s in (result.get("strings") or [])[:MAX_STRING_ENTRIES]:
        cats = s.get("categories") or []
        kind = "url" if "url" in cats else "ip" if ("ipv4" in cats or "ipv6" in cats) else "string"
        out.append({"kind": kind, "text": _clip(s.get("value")), "context": _clip(s.get("section") or s.get("encoding") or "", 255),
                    "location": {"view": "strings", "offset": s.get("offset")}})  # fmt: skip
    return out


def _elf_entries(result: dict[str, Any]) -> list[Entry]:
    seen: set[str] = set()
    out = []
    groups = (("imports", "import"), ("exports", "export"), ("symbols", "symbol"), ("dynamic_symbols", "dynamic symbol"))
    for key, label in groups:
        for s in result.get(key) or []:
            name = s.get("name") if isinstance(s, dict) else None
            if not name or name in seen:
                continue
            seen.add(name)
            address = _addr(s.get("address") or s.get("value"))
            location: dict[str, Any] = {"view": "code", "address": address} if address else {"view": "elf"}
            out.append({"kind": "symbol", "text": _clip(name, 500), "context": label, "location": location})
            if len(out) >= MAX_SYMBOL_ENTRIES:
                return out
    for dep in result.get("dependencies") or []:
        out.append({"kind": "symbol", "text": _clip(dep, 500), "context": "needed library", "location": {"view": "elf"}})
    return out


def _code_entries(result: dict[str, Any], *, decompiled: bool) -> list[Entry]:
    out = []
    names: dict[str, str] = {}
    for f in (result.get("functions") or [])[:MAX_FUNCTION_ENTRIES]:
        address = _addr(f.get("address"))
        name = f.get("name") or (f"sub_{address:x}" if address is not None else None)
        if not name:
            continue
        if address is not None:
            names[f"{address:x}"] = name
        out.append({"kind": "function", "text": _clip(name, 500), "context": f.get("kind") or "function",
                    "location": {"view": "code", "address": address}})  # fmt: skip
    if decompiled:
        for key, item in (result.get("decompiled") or {}).items():
            code = (item or {}).get("code")
            if not code:
                continue
            address = _addr("0x" + key) if isinstance(key, str) else None
            out.append({"kind": "decompiled", "text": _clip(code, MAX_DECOMPILED_CHARS), "context": _clip(names.get(key, f"sub_{key}"), 255),
                        "location": {"view": "code", "address": address, "mode": "decompiled"}})  # fmt: skip
    return out


def _config_entries(result: dict[str, Any]) -> list[Entry]:
    out = []
    fmt = result.get("format") or "config"
    for key, value, line in result.get("values") or []:
        location: dict[str, Any] = {"view": "config"}
        if line is not None:
            location["line"] = line
        out.append({"kind": "config", "text": _clip(f"{key}={value}" if key not in ("command",) else value), "context": fmt, "location": location})
    return out


def _web_entries(result: dict[str, Any]) -> list[Entry]:
    return [
        {"kind": "endpoint", "text": _clip(e.get("path"), 500), "context": ", ".join(e.get("kinds") or []), "location": {"view": "web", "endpoint": e.get("path")}}
        for e in result.get("endpoints") or []
    ]


ENTRIES: dict[str, Callable[[dict[str, Any]], list[Entry]]] = {
    "strings": _strings_entries,
    "elf-analyzer": _elf_entries,
    "disassembly": lambda r: _code_entries(r, decompiled=False),
    "ghidra": lambda r: _code_entries(r, decompiled=True),
    "config-analyzer": _config_entries,
    "web-analyzer": _web_entries,
}


def entries_for(analyzer: str, result: dict[str, Any]) -> list[Entry]:
    fn = ENTRIES.get(analyzer)
    if fn is None or not isinstance(result, dict):
        return []
    return [e for e in fn(result) if e["text"]]


DERIVED = frozenset(FINDINGS) | frozenset(ENTRIES)
