"""Merges per-file component scans into a project's component inventory.

Pure and deterministic: the same scan results always give the same components
in the same order. Called by the inventory service on results the sandbox
already produced.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app.sbom.identify import PRODUCTS, scan_name
from app.sbom.versions import cpe23, purl

MAX_EVIDENCE = 40
CONFIDENCE_RANK = {"low": 0, "medium": 1, "high": 2}


@dataclass
class Scan:
    """One file's scan result, with where the file is."""

    artifact_id: str
    path: str
    name: str
    sha256: str | None
    result: dict[str, Any]


@dataclass
class Component:
    name: str
    version: str
    product: str | None
    kind: str
    confidence: str
    cpe: str | None
    purl: str
    licenses: list[str] = field(default_factory=list)
    evidence: list[dict[str, Any]] = field(default_factory=list)
    artifact_ids: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    packages: list[str] = field(default_factory=list)
    evidence_total: int = 0

    @property
    def primary_artifact_id(self) -> str | None:
        return self.artifact_ids[0] if self.artifact_ids else None

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "product": self.product,
            "kind": self.kind,
            "confidence": self.confidence,
            "cpe": self.cpe,
            "purl": self.purl,
            "licenses": self.licenses,
            "evidence": self.evidence,
            "primary_artifact_id": self.primary_artifact_id,
            "details": {
                "artifact_ids": self.artifact_ids[:200],
                "hashes": self.hashes[:50],
                "packages": self.packages[:20],
                "evidence_total": self.evidence_total,
                "methods": sorted({e["method"] for e in self.evidence}),
            },
        }


def _kind_for_package(name: str) -> str:
    return "library" if name.startswith("lib") else "application"


def _clean_version(value: str) -> str:
    return re.sub(r"\s+", "", value)[:100]


class _Builder:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], Component] = {}

    def add(
        self,
        *,
        name: str,
        version: str,
        product: str | None,
        method: str,
        confidence: str,
        scan: Scan,
        detail: str,
        offset: int | None = None,
        license: str | None = None,
        package: str | None = None,
        distro: str | None = None,
    ) -> None:
        version = _clean_version(version)
        key = (product or f"pkg:{name}", version)
        comp = self.items.get(key)
        if comp is None:
            known = PRODUCTS.get(product or "")
            if known:
                kind = known.kind
                cpe = cpe23(known.part, known.vendor, known.product, version) if version else None
                comp_name = known.name
            else:
                kind = "operating-system" if method == "release-file" else _kind_for_package(name)
                cpe = None
                comp_name = name
            qualifiers = {"distro": distro} if distro and not known else None
            comp = Component(comp_name, version, known.name if known else None, kind, confidence, cpe, purl(comp_name, version or None, qualifiers=qualifiers))
            self.items[key] = comp
        if CONFIDENCE_RANK.get(confidence, 0) > CONFIDENCE_RANK.get(comp.confidence, 0):
            comp.confidence = confidence
        comp.evidence_total += 1
        if len(comp.evidence) < MAX_EVIDENCE:
            comp.evidence.append({"method": method, "artifact_id": scan.artifact_id, "path": scan.path, "detail": detail[:200], "offset": offset})
        if scan.artifact_id not in comp.artifact_ids:
            comp.artifact_ids.append(scan.artifact_id)
        if method in ("version-string", "file-name") and scan.sha256 and scan.sha256 not in comp.hashes:
            comp.hashes.append(scan.sha256)
        if license:
            for part in re.split(r"\s*,\s*|\s+/\s+", license):
                if part and part not in comp.licenses and len(comp.licenses) < 10:
                    comp.licenses.append(part[:100])
        if package and package not in comp.packages:
            comp.packages.append(package)


def build_inventory(scans: list[Scan]) -> list[Component]:
    builder = _Builder()
    # Package databases first: they are the most precise, and their licences attach to the merged component.
    ordered = sorted(scans, key=lambda s: (0 if s.result.get("mode") == "package-db" else 1, s.path, s.artifact_id))
    distro = None
    for scan in ordered:
        for f in scan.result.get("found") or []:
            if f.get("operating_system") and f.get("product"):
                distro = str(f["product"])
    for scan in ordered:
        result = scan.result
        for p in result.get("packages") or []:
            product = p.get("product")
            version = p.get("upstream_version") if product else p.get("version")
            builder.add(
                name=str(p.get("package") or ""),
                version=str(version or ""),
                product=product,
                method="package-database",
                confidence="high" if product not in ("musl",) else "medium",
                scan=scan,
                detail=f"{p.get('package')} {p.get('version')}".strip(),
                license=p.get("license") or None,
                package=str(p.get("package") or ""),
                distro=distro,
            )
        found = list(result.get("found") or [])
        if result.get("mode") == "binary":
            found = scan_name(scan.name) + found
        for f in found:
            product = str(f.get("product") or "")
            if not product:
                continue
            builder.add(
                name=product,
                version=str(f.get("version") or ""),
                product=product if product in PRODUCTS else None,
                method=str(f.get("method") or "version-string"),
                confidence=str(f.get("confidence") or "medium"),
                scan=scan,
                detail=str(f.get("detail") or ""),
                offset=f.get("offset") if isinstance(f.get("offset"), int) else None,
            )
    components = list(builder.items.values())
    # A file-name hit without a version (musl) is dropped when the same product was found with one.
    versioned = {c.product for c in components if c.product and c.version}
    components = [c for c in components if c.version or not c.product or c.product not in versioned]
    components.sort(key=lambda c: (c.name.lower(), c.version))
    return components
