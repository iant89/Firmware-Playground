"""Reads an NVD vulnerability feed into compact entries (the hidden `vuln-feed` analyzer).

Runs in the analysis sandbox, because a feed is a file from the outside: it may
be gzip-compressed, very large, or hostile. Both NVD layouts are accepted:

- CVE API 2.0 responses and the 2.0 yearly feeds: {"vulnerabilities": [{"cve": {...}}]}
- legacy 1.1 JSON feeds: {"CVE_Items": [{"cve": {...}, "configurations": {...}, "impact": {...}}]}

The file is decoded as a stream and the item array is read one object at a
time with `json.JSONDecoder.raw_decode`, so memory stays bounded by the largest
single entry, not the file. Each entry keeps the CVE id, a summary, dates,
CVSS score and severity, CWE ids, a few references and every vulnerable CPE
match with its version range. Entries without a vulnerable CPE match cannot be
matched to a component and are counted but not kept.
"""

from __future__ import annotations

import codecs
import gzip
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from app.sbom.versions import parse_cpe23

READ_BYTES = 1 << 20
MAX_ITEM_CHARS = 16 << 20
MAX_TOTAL_BYTES = 4 << 30
MAX_ENTRIES = 1_000_000
MAX_REFERENCES = 8
MAX_RANGES = 400
ARRAY_KEYS = ('"vulnerabilities"', '"CVE_Items"')


class FeedError(ValueError):
    pass


def _open(path: Path):  # noqa: ANN202 - a binary file object
    with open(path, "rb") as probe:
        magic = probe.read(2)
    return gzip.open(path, "rb") if magic == b"\x1f\x8b" else open(path, "rb")  # noqa: SIM115


def _items(path: Path) -> Iterator[dict[str, Any]]:
    decoder = json.JSONDecoder()
    utf8 = codecs.getincrementaldecoder("utf-8")("replace")
    total = 0
    with _open(path) as handle:

        def more() -> str:
            nonlocal total
            raw = handle.read(READ_BYTES)
            total += len(raw)
            if total > MAX_TOTAL_BYTES:
                raise FeedError(f"feed is larger than {MAX_TOTAL_BYTES >> 30} GiB uncompressed")
            return utf8.decode(raw, final=not raw)

        buf = ""
        start = -1
        # Find the item array. The keys appear before any item, so the first occurrence is the top-level one.
        while True:
            chunk = more()
            if not chunk and not buf:
                raise FeedError("not an NVD feed: no vulnerabilities or CVE_Items array")
            buf += chunk
            for key in ARRAY_KEYS:
                i = buf.find(key)
                if i >= 0:
                    j = buf.find("[", i + len(key))
                    if j >= 0:
                        start = j + 1
                        break
            if start >= 0:
                break
            if not chunk:
                raise FeedError("not an NVD feed: no vulnerabilities or CVE_Items array")
            if len(buf) > MAX_ITEM_CHARS:
                raise FeedError("not an NVD feed: no item array near the start of the file")
        pos = start
        eof = False
        while True:
            # Skip separators.
            while True:
                while pos < len(buf) and buf[pos] in " \t\r\n,":
                    pos += 1
                if pos < len(buf) or eof:
                    break
                chunk = more()
                eof = not chunk
                buf = buf[pos:] + chunk
                pos = 0
            if pos >= len(buf) or buf[pos] == "]":
                return
            try:
                item, end = decoder.raw_decode(buf, pos)
            except json.JSONDecodeError:
                if eof:
                    raise FeedError("feed ends inside an entry") from None
                if len(buf) - pos > MAX_ITEM_CHARS:
                    raise FeedError(f"an entry is larger than {MAX_ITEM_CHARS >> 20} MiB") from None
                chunk = more()
                eof = not chunk
                buf = buf[pos:] + chunk
                pos = 0
                continue
            pos = end
            if isinstance(item, dict):
                yield item
            if pos > READ_BYTES * 4:
                buf = buf[pos:]
                pos = 0


def _text(value: Any, limit: int) -> str:
    return str(value if value is not None else "")[:limit]


def _range(match: dict[str, Any], criteria: str) -> dict[str, Any] | None:
    cpe = parse_cpe23(criteria)
    if cpe is None or cpe["part"] not in ("a", "o", "h"):
        return None
    version = cpe["version"]
    out: dict[str, Any] = {
        "part": cpe["part"][:1],
        "vendor": cpe["vendor"][:128],
        "product": cpe["product"][:128],
        "version": None if version in ("*", "-", "") else version[:64],
        "update": None if cpe["update"] in ("*", "-", "") else cpe["update"][:64],
        "start_incl": _opt(match.get("versionStartIncluding")),
        "start_excl": _opt(match.get("versionStartExcluding")),
        "end_incl": _opt(match.get("versionEndIncluding")),
        "end_excl": _opt(match.get("versionEndExcluding")),
        "criteria": criteria[:300],
    }
    # A version "-" means "not applicable" in NVD: it only matches components that have no version at all.
    if version == "-" and not any(out[k] for k in ("start_incl", "start_excl", "end_incl", "end_excl")):
        return None
    return out


def _opt(value: Any) -> str | None:
    return str(value)[:64] if value not in (None, "") else None


def _walk_nodes(nodes: Any, key: str, criteria_key: str, out: list[dict[str, Any]]) -> None:
    for node in nodes or []:
        if not isinstance(node, dict):
            continue
        for match in node.get(key) or []:
            if not isinstance(match, dict) or not match.get("vulnerable"):
                continue
            r = _range(match, str(match.get(criteria_key) or ""))
            if r and len(out) < MAX_RANGES:
                out.append(r)
        _walk_nodes(node.get("children"), key, criteria_key, out)


def _cvss(metrics: dict[str, Any]) -> tuple[float | None, str | None, str | None]:
    for name in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        entries = metrics.get(name) or []
        primary = next((m for m in entries if m.get("type") == "Primary"), entries[0] if entries else None)
        if not primary:
            continue
        data = primary.get("cvssData") or {}
        severity = data.get("baseSeverity") or primary.get("baseSeverity")
        score = data.get("baseScore")
        return (float(score) if isinstance(score, (int, float)) else None, _text(severity, 16).upper() or None, _text(data.get("vectorString"), 200) or None)
    return None, None, None


def _entry_v2(item: dict[str, Any]) -> dict[str, Any] | None:
    cve = item.get("cve") if isinstance(item.get("cve"), dict) else item
    cid = cve.get("id")
    if not isinstance(cid, str):
        return None
    summary = next((d.get("value") for d in cve.get("descriptions") or [] if isinstance(d, dict) and d.get("lang") == "en"), "")
    ranges: list[dict[str, Any]] = []
    for config in cve.get("configurations") or []:
        if isinstance(config, dict):
            _walk_nodes(config.get("nodes"), "cpeMatch", "criteria", ranges)
    score, severity, vector = _cvss(cve.get("metrics") or {})
    cwes = sorted({str(d.get("value"))[:32] for w in cve.get("weaknesses") or [] for d in (w.get("description") or []) if isinstance(d, dict) and str(d.get("value", "")).startswith("CWE-")})
    refs = [_text(r.get("url"), 500) for r in (cve.get("references") or [])[:MAX_REFERENCES] if isinstance(r, dict) and r.get("url")]
    return {
        "id": cid[:32],
        "summary": _text(summary, 4000),
        "published": _text(cve.get("published"), 32) or None,
        "modified": _text(cve.get("lastModified"), 32) or None,
        "status": _text(cve.get("vulnStatus"), 32) or None,
        "score": score,
        "severity": severity,
        "vector": vector,
        "cwes": cwes[:8],
        "references": refs,
        "ranges": ranges,
    }


def _entry_v11(item: dict[str, Any]) -> dict[str, Any] | None:
    cve = item.get("cve") or {}
    cid = ((cve.get("CVE_data_meta") or {}).get("ID"))
    if not isinstance(cid, str):
        return None
    summary = next((d.get("value") for d in (cve.get("description") or {}).get("description_data") or [] if d.get("lang") == "en"), "")
    ranges: list[dict[str, Any]] = []
    _walk_nodes((item.get("configurations") or {}).get("nodes"), "cpe_match", "cpe23Uri", ranges)
    impact = item.get("impact") or {}
    v3 = (impact.get("baseMetricV3") or {}).get("cvssV3") or {}
    v2 = impact.get("baseMetricV2") or {}
    if v3:
        score, severity, vector = v3.get("baseScore"), v3.get("baseSeverity"), v3.get("vectorString")
    else:
        score, severity, vector = (v2.get("cvssV2") or {}).get("baseScore"), v2.get("severity"), (v2.get("cvssV2") or {}).get("vectorString")
    cwes = sorted({str(d.get("value"))[:32] for p in (cve.get("problemtype") or {}).get("problemtype_data") or [] for d in p.get("description") or [] if str(d.get("value", "")).startswith("CWE-")})
    refs = [_text(r.get("url"), 500) for r in ((cve.get("references") or {}).get("reference_data") or [])[:MAX_REFERENCES] if r.get("url")]
    return {
        "id": cid[:32],
        "summary": _text(summary, 4000),
        "published": _text(item.get("publishedDate"), 32) or None,
        "modified": _text(item.get("lastModifiedDate"), 32) or None,
        "status": None,
        "score": float(score) if isinstance(score, (int, float)) else None,
        "severity": _text(severity, 16).upper() or None,
        "vector": _text(vector, 200) or None,
        "cwes": cwes[:8],
        "references": refs,
        "ranges": ranges,
    }


def read_feed(path: Path) -> dict[str, Any]:
    """Entry point for the sandbox."""
    entries: list[dict[str, Any]] = []
    total = 0
    unmatched = 0
    rejected = 0
    layout = None
    for item in _items(path):
        total += 1
        if total > MAX_ENTRIES:
            raise FeedError(f"more than {MAX_ENTRIES:,} entries")
        try:
            if "CVE_data_meta" in (item.get("cve") or {}):
                layout = layout or "nvd-1.1"
                entry = _entry_v11(item)
            else:
                layout = layout or "nvd-2.0"
                entry = _entry_v2(item)
        except (AttributeError, TypeError, ValueError):
            entry = None
        if entry is None:
            rejected += 1
            continue
        if not entry["ranges"]:
            unmatched += 1
            continue
        entries.append(entry)
    if total == 0:
        raise FeedError("the feed has no entries")
    return {"format": layout or "nvd-2.0", "total": total, "kept": len(entries), "without_cpe": unmatched, "rejected": rejected, "entries": entries}
