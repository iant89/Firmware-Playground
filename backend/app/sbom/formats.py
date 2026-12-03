"""SBOM documents: CycloneDX 1.6 JSON and SPDX 2.3 JSON.

Both are built from the stored inventory, so they are reproducible: the
serial number, namespace and timestamp come from the inventory (its digest and
build time), not from the moment of export. Matched vulnerabilities are added
to the CycloneDX document (CycloneDX has a vulnerabilities section; SPDX 2.3
does not, so it only carries the CPE references).
"""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime
from typing import Any

CYCLONEDX_TYPES = {"application": "application", "library": "library", "operating-system": "operating-system", "firmware": "firmware"}
SPDX_PURPOSE = {"application": "APPLICATION", "library": "LIBRARY", "operating-system": "OPERATING-SYSTEM", "firmware": "FIRMWARE"}
CONFIDENCE = {"high": 0.9, "medium": 0.6, "low": 0.3}
TECHNIQUE = {
    "version-string": "binary-analysis",
    "file-name": "filename",
    "package-database": "manifest-analysis",
    "release-file": "manifest-analysis",
}
CDX_SEVERITY = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "NONE": "none"}

# SPDX licence list identifiers that embedded package databases commonly use. Anything else goes in a comment,
# so the document never carries an invalid licence expression.
SPDX_LICENSES = frozenset({
    "0BSD", "AFL-2.1", "Apache-1.1", "Apache-2.0", "Artistic-1.0", "Artistic-2.0", "Beerware", "BSD-1-Clause", "BSD-2-Clause",
    "BSD-3-Clause", "BSD-4-Clause", "BSL-1.0", "CC0-1.0", "curl", "EPL-1.0", "EPL-2.0", "GPL-1.0-only", "GPL-1.0-or-later",
    "GPL-2.0", "GPL-2.0+", "GPL-2.0-only", "GPL-2.0-or-later", "GPL-3.0", "GPL-3.0+", "GPL-3.0-only", "GPL-3.0-or-later", "ISC",
    "LGPL-2.0", "LGPL-2.0+", "LGPL-2.0-only", "LGPL-2.0-or-later", "LGPL-2.1", "LGPL-2.1+", "LGPL-2.1-only", "LGPL-2.1-or-later",
    "LGPL-3.0", "LGPL-3.0+", "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MPL-1.1", "MPL-2.0", "NCSA", "OpenSSL", "PHP-3.01",
    "PSF-2.0", "Python-2.0", "Ruby", "Unlicense", "W3C", "WTFPL", "X11", "Zlib", "zlib-acknowledgement",
})  # fmt: skip
_EXPR_TOKEN = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.+-]+")


def _timestamp(ms: int) -> str:
    return datetime.fromtimestamp(ms / 1000, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def document_uuid(project_id: str, digest: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"firmware-playground:{project_id}:{digest}"))


def spdx_license(raw: list[str]) -> str | None:
    """A valid SPDX expression from the declared licences, or None when any part is not a known identifier."""
    if not raw:
        return None
    parts = []
    for text in raw:
        tokens = _EXPR_TOKEN.findall(text)
        if not tokens or "".join(tokens).replace(" ", "") != re.sub(r"\s+", "", text):
            return None
        for t in tokens:
            if t not in ("(", ")", "AND", "OR", "WITH") and t not in SPDX_LICENSES:
                return None
        parts.append(f"({text})" if len(tokens) > 1 else text)
    return " AND ".join(parts)


def _iso(value: str) -> str:
    """NVD dates have no zone ("2023-01-01T15:15:00.000"); they are UTC."""
    if "T" in value and not value.endswith("Z") and "+" not in value[10:]:
        return value + "Z"
    return value


def _cvss_method(vector: str | None) -> str:
    v = vector or ""
    if v.startswith("CVSS:4.0"):
        return "CVSSv4"
    if v.startswith("CVSS:3.1"):
        return "CVSSv31"
    if v.startswith("CVSS:3.0"):
        return "CVSSv3"
    return "CVSSv2" if v else "other"


def cyclonedx(
    *,
    project: dict[str, Any],
    firmware: dict[str, Any] | None,
    inventory: dict[str, Any],
    components: list[dict[str, Any]],
    vulnerabilities: list[dict[str, Any]],
    tool_version: str,
) -> dict[str, Any]:
    fw_ref = "firmware"
    metadata_component: dict[str, Any] = {"type": "firmware", "bom-ref": fw_ref, "name": (firmware or {}).get("name") or project["name"]}
    if firmware:
        hashes = [{"alg": alg, "content": firmware[key]} for alg, key in (("SHA-256", "sha256"), ("SHA-1", "sha1"), ("MD5", "md5")) if firmware.get(key)]
        if hashes:
            metadata_component["hashes"] = hashes
        props = [{"name": "firmware-playground:size", "value": str(firmware.get("size"))}] if firmware.get("size") is not None else []
        if firmware.get("architecture"):
            props.append({"name": "firmware-playground:architecture", "value": firmware["architecture"]})
        if props:
            metadata_component["properties"] = props
    out_components = []
    refs: dict[str, str] = {}
    for i, c in enumerate(components):
        ref = f"component-{i + 1}"
        refs[c["id"]] = ref
        item: dict[str, Any] = {"type": CYCLONEDX_TYPES.get(c["kind"], "application"), "bom-ref": ref, "name": c["name"]}
        if c.get("version"):
            item["version"] = c["version"]
        if c.get("cpe"):
            item["cpe"] = c["cpe"]
        item["purl"] = c["purl"]
        if c.get("licenses"):
            item["licenses"] = [{"license": {"name": name}} for name in c["licenses"]]
        hashes = (c.get("details") or {}).get("hashes") or []
        if len(hashes) == 1:
            item["hashes"] = [{"alg": "SHA-256", "content": hashes[0]}]
        methods = sorted({e.get("method") for e in c.get("evidence") or [] if e.get("method")})
        conf = CONFIDENCE.get(c.get("confidence") or "", 0.3)
        item["evidence"] = {
            "identity": [{"field": "purl", "confidence": conf, "methods": [{"technique": TECHNIQUE.get(m, "other"), "confidence": conf} for m in methods]}],
            "occurrences": [{"location": e["path"]} for e in (c.get("evidence") or [])[:20] if e.get("path")],
        }
        props = [{"name": "firmware-playground:confidence", "value": c.get("confidence") or "low"}]
        for p in (c.get("details") or {}).get("packages") or []:
            props.append({"name": "firmware-playground:package", "value": p})
        item["properties"] = props
        out_components.append(item)
    by_cve: dict[str, dict[str, Any]] = {}
    for v in vulnerabilities:
        ref = refs.get(v["component_id"])
        if ref is None:
            continue
        entry = by_cve.get(v["cve_id"])
        if entry is None:
            entry = {
                "bom-ref": f"vulnerability-{v['cve_id']}",
                "id": v["cve_id"],
                "source": {"name": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{v['cve_id']}"},
                "description": v.get("summary") or "",
                "affects": [],
            }
            if v.get("score") is not None or v.get("severity"):
                rating: dict[str, Any] = {"method": _cvss_method(v.get("vector")), "severity": CDX_SEVERITY.get((v.get("severity") or "").upper(), "unknown")}
                if v.get("score") is not None:
                    rating["score"] = v["score"]
                if v.get("vector"):
                    rating["vector"] = v["vector"]
                entry["ratings"] = [rating]
            cwes = [int(c[4:]) for c in v.get("cwes") or [] if c[4:].isdigit()]
            if cwes:
                entry["cwes"] = cwes
            if v.get("published"):
                entry["published"] = _iso(v["published"])
            if v.get("references"):
                entry["advisories"] = [{"url": u} for u in v["references"][:8]]
            by_cve[v["cve_id"]] = entry
        entry["affects"].append({"ref": ref})
    doc: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{document_uuid(project['id'], inventory['digest'])}",
        "version": 1,
        "metadata": {
            "timestamp": _timestamp(inventory["built_at"]),
            "tools": {"components": [{"type": "application", "name": "Firmware Playground", "version": tool_version}]},
            "component": metadata_component,
            "properties": [{"name": "firmware-playground:project", "value": project["name"]}],
        },
        "components": out_components,
        "dependencies": [{"ref": fw_ref, "dependsOn": [c["bom-ref"] for c in out_components]}, *({"ref": c["bom-ref"]} for c in out_components)],
    }
    if by_cve:
        doc["vulnerabilities"] = [by_cve[k] for k in sorted(by_cve)]
    return doc


def spdx(
    *,
    project: dict[str, Any],
    firmware: dict[str, Any] | None,
    inventory: dict[str, Any],
    components: list[dict[str, Any]],
    tool_version: str,
) -> dict[str, Any]:
    doc_uuid = document_uuid(project["id"], inventory["digest"])
    fw: dict[str, Any] = {
        "SPDXID": "SPDXRef-Firmware",
        "name": (firmware or {}).get("name") or project["name"],
        "downloadLocation": "NOASSERTION",
        "filesAnalyzed": False,
        "licenseConcluded": "NOASSERTION",
        "licenseDeclared": "NOASSERTION",
        "copyrightText": "NOASSERTION",
        "primaryPackagePurpose": "FIRMWARE",
    }
    if firmware:
        checksums = [{"algorithm": alg, "checksumValue": firmware[key]} for alg, key in (("SHA256", "sha256"), ("SHA1", "sha1"), ("MD5", "md5")) if firmware.get(key)]
        if checksums:
            fw["checksums"] = checksums
    packages = [fw]
    relationships = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-Firmware"}]
    for i, c in enumerate(components):
        sid = f"SPDXRef-Package-{i + 1}"
        declared = spdx_license(c.get("licenses") or [])
        pkg: dict[str, Any] = {
            "SPDXID": sid,
            "name": c["name"],
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": "NOASSERTION",
            "licenseDeclared": declared or "NOASSERTION",
            "copyrightText": "NOASSERTION",
            "supplier": "NOASSERTION",
            "primaryPackagePurpose": SPDX_PURPOSE.get(c["kind"], "APPLICATION"),
            "externalRefs": [{"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c["purl"]}],
        }
        if c.get("version"):
            pkg["versionInfo"] = c["version"]
        if c.get("licenses") and not declared:
            pkg["licenseComments"] = "Declared by the package database: " + "; ".join(c["licenses"])
        if c.get("cpe"):
            pkg["externalRefs"].insert(0, {"referenceCategory": "SECURITY", "referenceType": "cpe23Type", "referenceLocator": c["cpe"]})
        hashes = (c.get("details") or {}).get("hashes") or []
        if len(hashes) == 1:
            pkg["checksums"] = [{"algorithm": "SHA256", "checksumValue": hashes[0]}]
        paths = [e["path"] for e in (c.get("evidence") or [])[:5] if e.get("path")]
        if paths:
            pkg["sourceInfo"] = "Found at " + ", ".join(paths)
        packages.append(pkg)
        relationships.append({"spdxElementId": "SPDXRef-Firmware", "relationshipType": "CONTAINS", "relatedSpdxElement": sid})
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"{project['name']} firmware SBOM",
        "documentNamespace": f"https://spdx.org/spdxdocs/firmware-playground-{project['id']}-{doc_uuid}",
        "creationInfo": {"created": _timestamp(inventory["built_at"]), "creators": [f"Tool: firmware-playground-{tool_version}"]},
        "packages": packages,
        "relationships": relationships,
    }
