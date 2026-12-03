"""Analysis comparison (spec section 23: strings, configuration, executables, libraries, hashes).

Pure functions over results that analyzers already stored, so this runs in the
API process. Every list is capped; the caps are reported so the UI can say so.
"""

from __future__ import annotations

import difflib
from collections import Counter
from typing import Any

MAX_STRINGS = 5000
MAX_ITEMS = 500
MAX_FINDINGS = 2000
SEVERITIES = ("CRITICAL", "WARNING", "NOTICE", "INFORMATION")


def _clip(value: Any, n: int = 300) -> str:
    return str(value if value is not None else "")[:n]


# --- Firmware image ------------------------------------------------------------------------------


def compare_hashes(a: dict[str, Any], b: dict[str, Any]) -> dict[str, Any]:
    """`a` and `b` are firmware rows as dicts: name, size, md5, sha1, sha256, entropy, mime, architecture."""
    out: dict[str, Any] = {"identical": bool(a.get("sha256")) and a.get("sha256") == b.get("sha256")}
    for key in ("name", "size", "md5", "sha1", "sha256", "entropy", "mime", "architecture", "detection"):
        out[key] = {"a": a.get(key), "b": b.get(key), "changed": a.get(key) != b.get(key)}
    return out


def compare_layout(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    """Structures of the two images (signature engine layout), aligned by their label."""
    ra = [r for r in (a or {}).get("regions") or [] if r.get("kind") == "structure"]
    rb = [r for r in (b or {}).get("regions") or [] if r.get("kind") == "structure"]
    la = [str(r.get("label") or r.get("signature") or "") for r in ra]
    lb = [str(r.get("label") or r.get("signature") or "") for r in rb]
    rows: list[dict[str, Any]] = []

    def side(r: dict[str, Any]) -> dict[str, Any]:
        return {"offset": r.get("offset"), "size": r.get("size"), "description": _clip(r.get("description"), 200)}

    for op, i1, i2, j1, j2 in difflib.SequenceMatcher(None, la, lb, autojunk=False).get_opcodes():
        if op == "equal":
            for k in range(i2 - i1):
                x, y = ra[i1 + k], rb[j1 + k]
                moved = x.get("offset") != y.get("offset")
                resized = x.get("size") != y.get("size")
                status = "resized" if resized else "moved" if moved else "unchanged"
                rows.append({"status": status, "label": la[i1 + k], "a": side(x), "b": side(y)})
            continue
        for k in range(i1, i2):
            rows.append({"status": "removed", "label": la[k], "a": side(ra[k]), "b": None})
        for k in range(j1, j2):
            rows.append({"status": "added", "label": lb[k], "a": None, "b": side(rb[k])})
    rows.sort(key=lambda r: ((r["b"] or r["a"])["offset"] or 0, r["status"]))
    return {
        "structures": rows,
        "detected_a": list((a or {}).get("detected") or []),
        "detected_b": list((b or {}).get("detected") or []),
        "architecture_a": (a or {}).get("architecture"),
        "architecture_b": (b or {}).get("architecture"),
    }


# --- Strings ----------------------------------------------------------------------------------------


def compare_strings(a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any]:
    """Strings of the two firmware images (the strings analyzer runs on the image automatically)."""
    if not a or not b:
        return {"available": False, "reason": "The strings analyzer has not run on both firmware images."}

    def index(result: dict[str, Any]) -> dict[str, dict[str, Any]]:
        out: dict[str, dict[str, Any]] = {}
        for s in result.get("strings") or []:
            value = s.get("value")
            if isinstance(value, str) and value not in out:
                out[value] = {"value": _clip(value, 400), "categories": list(s.get("categories") or []), "offset": s.get("offset"), "encoding": s.get("encoding")}
        return out

    ia, ib = index(a), index(b)
    added = [ib[v] for v in sorted(ib.keys() - ia.keys())]
    removed = [ia[v] for v in sorted(ia.keys() - ib.keys())]
    categories: dict[str, dict[str, int]] = {}
    for label, items in (("added", added), ("removed", removed)):
        for s in items:
            for c in s["categories"]:
                categories.setdefault(c, {"added": 0, "removed": 0})[label] += 1
    # Interesting first: classified strings (URLs, credentials, versions) ahead of plain text.
    added.sort(key=lambda s: (not s["categories"], s["value"]))
    removed.sort(key=lambda s: (not s["categories"], s["value"]))
    return {
        "available": True,
        "total_a": len(ia),
        "total_b": len(ib),
        "added_count": len(added),
        "removed_count": len(removed),
        "common": len(ia.keys() & ib.keys()),
        "categories": categories,
        "category_labels": {**(a.get("category_labels") or {}), **(b.get("category_labels") or {})},
        "added": added[:MAX_STRINGS],
        "removed": removed[:MAX_STRINGS],
        "truncated": len(added) > MAX_STRINGS or len(removed) > MAX_STRINGS,
        "incomplete": bool(a.get("truncated") or b.get("truncated")),
    }


# --- Configuration ------------------------------------------------------------------------------------


def compare_config(path: str, container: str, a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any] | None:
    """Key and value changes in one configuration file (or the image's U-Boot and NVRAM blocks). None when nothing changed."""

    def pairs(result: dict[str, Any] | None) -> Counter[tuple[str, str]]:
        out: Counter[tuple[str, str]] = Counter()
        for v in (result or {}).get("values") or []:
            if isinstance(v, list) and len(v) >= 2:
                out[(_clip(v[0], 200), _clip(v[1]))] += 1
        return out

    pa, pb = pairs(a), pairs(b)
    gone = pa - pb
    new = pb - pa
    removed_keys: dict[str, list[str]] = {}
    added_keys: dict[str, list[str]] = {}
    for (k, v), n in gone.items():
        removed_keys.setdefault(k, []).extend([v] * n)
    for (k, v), n in new.items():
        added_keys.setdefault(k, []).extend([v] * n)
    changed = []
    for k in sorted(removed_keys.keys() & added_keys.keys()):
        if len(removed_keys[k]) == 1 and len(added_keys[k]) == 1:
            changed.append({"key": k, "a": removed_keys.pop(k)[0], "b": added_keys.pop(k)[0]})
    added = [{"key": k, "value": v} for k in sorted(added_keys) for v in added_keys[k]]
    removed = [{"key": k, "value": v} for k in sorted(removed_keys) for v in removed_keys[k]]
    if not (added or removed or changed) and (a is None) == (b is None):
        return None
    return {
        "path": path,
        "container": container,
        "format": (b or a or {}).get("format"),
        "title": (b or a or {}).get("title"),
        "status": "added" if a is None else "removed" if b is None else "modified",
        "added": added[:MAX_ITEMS],
        "removed": removed[:MAX_ITEMS],
        "changed": changed[:MAX_ITEMS],
        "counts": {"added": len(added), "removed": len(removed), "changed": len(changed)},
    }


# --- Executables and libraries -------------------------------------------------------------------------


SECURITY_FLAGS = ("nx", "pie", "relro", "canary", "fortify")


def _names(items: Any) -> set[str]:
    out = set()
    for item in items or []:
        name = item.get("name") if isinstance(item, dict) else item
        if isinstance(name, str) and name:
            out.add(name[:200])
    return out


def elf_profile(result: dict[str, Any]) -> dict[str, Any]:
    security = result.get("security") or {}
    return {
        "architecture": result.get("architecture"),
        "type": result.get("type"),
        "interpreter": result.get("interpreter"),
        "soname": result.get("soname"),
        "stripped": result.get("stripped"),
        "security": {k: security.get(k) for k in SECURITY_FLAGS},
        "dependencies": sorted(_names(result.get("dependencies")))[:MAX_ITEMS],
    }


def compare_elf(path: str, container: str, status: str, a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any] | None:
    """Header, hardening, dependency, import and export changes of one executable or library."""
    if a is None and b is None:
        return None
    out: dict[str, Any] = {"path": path, "container": container, "status": status, "a": elf_profile(a) if a else None, "b": elf_profile(b) if b else None}
    if a is None or b is None:
        return out
    pa, pb = out["a"], out["b"]
    out["properties"] = [
        {"name": k, "a": pa[k], "b": pb[k]} for k in ("architecture", "type", "interpreter", "soname", "stripped") if pa[k] != pb[k]
    ]
    out["security"] = [{"name": k, "a": pa["security"][k], "b": pb["security"][k]} for k in SECURITY_FLAGS if pa["security"][k] != pb["security"][k]]
    # A weaker flag in the new version is worth calling out.
    out["weakened"] = [s["name"] for s in out["security"] if _strength(s["b"]) < _strength(s["a"])]
    for key in ("dependencies", "imports", "exports"):
        na, nb = _names(a.get(key)), _names(b.get(key))
        out[f"{key}_added"] = sorted(nb - na)[:MAX_ITEMS]
        out[f"{key}_removed"] = sorted(na - nb)[:MAX_ITEMS]
    if not (out["properties"] or out["security"] or any(out[f"{k}_{s}"] for k in ("dependencies", "imports", "exports") for s in ("added", "removed"))):
        out["unchanged_interface"] = True
    return out


def _strength(value: Any) -> int:
    if value in (True, "full"):
        return 2
    if value == "partial":
        return 1
    return 0


# --- Web applications -------------------------------------------------------------------------------------


def compare_web(path: str, container: str, a: dict[str, Any] | None, b: dict[str, Any] | None) -> dict[str, Any] | None:
    ea = {str(e.get("path")): e for e in (a or {}).get("endpoints") or [] if isinstance(e, dict)}
    eb = {str(e.get("path")): e for e in (b or {}).get("endpoints") or [] if isinstance(e, dict)}
    added = [{"path": p[:300], "flag": eb[p].get("flag"), "methods": eb[p].get("methods")} for p in sorted(eb.keys() - ea.keys())]
    removed = [{"path": p[:300], "flag": ea[p].get("flag"), "methods": ea[p].get("methods")} for p in sorted(ea.keys() - eb.keys())]
    if not added and not removed and (a is None) == (b is None):
        return None
    return {
        "path": path,
        "container": container,
        "counts_a": (a or {}).get("counts"),
        "counts_b": (b or {}).get("counts"),
        "added": added[:MAX_ITEMS],
        "removed": removed[:MAX_ITEMS],
    }


# --- Findings ----------------------------------------------------------------------------------------------


def compare_findings(a: list[dict[str, Any]], b: list[dict[str, Any]]) -> dict[str, Any]:
    """Findings keyed by analyzer, category, evidence and the matched file. New ones are in B only; resolved ones in A only.
    Each dict carries `key` (the file's place in the comparison), plus the finding row's fields."""

    def key(f: dict[str, Any]) -> tuple[str, str, str, str]:
        return (f["source"], f["category"], f["value"], f["key"])

    ka: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    kb: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for f in a:
        ka.setdefault(key(f), f)
    for f in b:
        kb.setdefault(key(f), f)
    new = [kb[k] for k in kb.keys() - ka.keys()]
    resolved = [ka[k] for k in ka.keys() - kb.keys()]
    order = {s: i for i, s in enumerate(SEVERITIES)}
    for items in (new, resolved):
        items.sort(key=lambda f: (order.get(f["severity"], 9), f["title"], f["path"]))

    def by_severity(items: list[dict[str, Any]]) -> dict[str, int]:
        c = Counter(f["severity"] for f in items)
        return {s: c.get(s, 0) for s in SEVERITIES}

    return {
        "total_a": len(ka),
        "total_b": len(kb),
        "by_severity_a": by_severity(list(ka.values())),
        "by_severity_b": by_severity(list(kb.values())),
        "new_count": len(new),
        "resolved_count": len(resolved),
        "persisting": len(ka.keys() & kb.keys()),
        "new_by_severity": by_severity(new),
        "resolved_by_severity": by_severity(resolved),
        "new": new[:MAX_FINDINGS],
        "resolved": resolved[:MAX_FINDINGS],
        "truncated": len(new) > MAX_FINDINGS or len(resolved) > MAX_FINDINGS,
    }
