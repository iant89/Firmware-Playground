"""Small digest of a code-analysis result (Capstone or Ghidra) for the result row and overview tables."""

from __future__ import annotations

from typing import Any


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    counts = result.get("counts") or {}
    return {
        "arch_label": result.get("arch_label"),
        "functions": counts.get("functions", 0),
        "instructions": counts.get("instructions"),
        "imports": counts.get("imports", 0),
        "xrefs": counts.get("xrefs", 0),
        "strings": counts.get("strings", 0),
        "decompiled": counts.get("decompiled"),
        "truncated": list(result.get("truncated") or [])[:8],
    }
