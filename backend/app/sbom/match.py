"""Matches components to vulnerabilities by CPE vendor, product and version range.

Only components that map to a known product (app/sbom/identify.py PRODUCTS)
and have a version are matched; a component with no version would match every
CVE of its product. Each vulnerable CPE match in a feed entry is treated on its
own: NVD's AND nodes (for example "this firmware on that hardware") are not
evaluated, so matches can include entries that also need a specific device.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.sbom.identify import PRODUCTS
from app.sbom.versions import in_range


@dataclass(frozen=True)
class Range:
    vulnerability_id: int
    cve_id: str
    part: str
    vendor: str
    product: str
    version: str | None
    update: str | None
    start_incl: str | None
    start_excl: str | None
    end_incl: str | None
    end_excl: str | None
    criteria: str


def cpe_keys(product: str | None) -> list[tuple[str, str]]:
    known = PRODUCTS.get(product or "")
    if not known:
        return []
    return [(known.vendor, known.product), *known.aliases]


def describe(r: Range) -> str:
    if r.version:
        return f"= {r.version}{r.update or ''}"
    low = f">= {r.start_incl}" if r.start_incl else f"> {r.start_excl}" if r.start_excl else ""
    high = f"<= {r.end_incl}" if r.end_incl else f"< {r.end_excl}" if r.end_excl else ""
    return ", ".join(x for x in (low, high) if x) or "all versions"


def matches(version: str, r: Range) -> bool:
    if not version:
        return False
    exact = f"{r.version}{r.update}" if r.version and r.update else r.version
    return in_range(version, exact=exact, start_incl=r.start_incl, start_excl=r.start_excl, end_incl=r.end_incl, end_excl=r.end_excl)


def match_component(component: dict[str, Any], ranges: list[Range]) -> list[tuple[Range, str]]:
    """The ranges that cover this component, one per vulnerability (the first that matches)."""
    known = PRODUCTS.get(component.get("product") or "")
    version = component.get("version") or ""
    if not known or not version:
        return []
    keys = set(cpe_keys(known.name))
    out: dict[int, tuple[Range, str]] = {}
    for r in ranges:
        if r.vulnerability_id in out or (r.vendor, r.product) not in keys or r.part != known.part:
            continue
        if matches(version, r):
            out[r.vulnerability_id] = (r, describe(r))
    return list(out.values())


SEVERITY_TO_FINDING = {"CRITICAL": "CRITICAL", "HIGH": "CRITICAL", "MEDIUM": "WARNING", "LOW": "NOTICE", "NONE": "INFORMATION"}


def finding_severity(cvss_severity: str | None) -> str:
    return SEVERITY_TO_FINDING.get((cvss_severity or "").upper(), "NOTICE")
