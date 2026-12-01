"""Small digest of an entropy result, kept on the result row."""

from __future__ import annotations

from typing import Any


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    return {"overall": result.get("overall"), "window": result.get("window"), **(result.get("stats") or {})}
