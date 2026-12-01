"""Small digest of a strings result, kept on the result row."""

from __future__ import annotations

from typing import Any


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    findings = result.get("findings") or []
    return {
        "total": result.get("total"),
        "stored": result.get("stored"),
        "truncated": result.get("truncated"),
        "counts": result.get("counts") or {},
        "warnings": sum(1 for f in findings if f.get("severity") == "warning"),
        "findings": len(findings),
    }
