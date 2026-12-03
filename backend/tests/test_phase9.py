"""Phase 9: component inventory, SBOMs, vulnerability feeds and matching, reports and exports."""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import tarfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from firmware_builder import OPKG_STATUS, elf_fixture, inventory_firmware
from test_analysis_api import PLAN_TOOL, find, wait_for_tool
from test_api import create_project, wait_for_job

from app.exports.archive import Entry, layout, safe_component
from app.reports.render import outline, render_html, render_markdown, render_pdf
from app.sbom.feed import FeedError, read_feed
from app.sbom.formats import cyclonedx, spdx, spdx_license
from app.sbom.identify import parse_package_db, product_for_package, scan_components, scan_mode_for_path
from app.sbom.inventory import Scan, build_inventory
from app.sbom.match import Range, match_component
from app.sbom.versions import compare, cpe23, in_range, parse_cpe23, purl, upstream

INVENTORY_TOOL = "build-inventory"


# --- Versions, CPE and purl -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("a", "b", "expected"),
    [
        ("1.0.2k", "1.0.2", 1), ("1.0.2k", "1.0.2l", -1), ("1.10", "1.9", 1), ("1.2", "1.2.0", 0), ("2.0rc1", "2.0", -1),
        ("2.0-beta", "2.0-alpha", 1), ("7.4p1", "7.4", 1), ("2017.75", "2020.81", -1), ("5.4.238", "5.4.38", 1), ("1:2.3", "2.3", 0),
    ],
)  # fmt: skip
def test_compare(a: str, b: str, expected: int) -> None:
    assert compare(a, b) == expected
    assert compare(b, a) == -expected


def test_ranges_and_names() -> None:
    assert in_range("1.24.1", end_excl="1.30.0")
    assert not in_range("1.30.0", end_excl="1.30.0")
    assert in_range("1.30.0", end_incl="1.30.0", start_excl="1.29")
    assert not in_range("1.0.1", start_incl="1.0.2", end_excl="1.0.2l")
    assert in_range("1.0.2k", start_incl="1.0.2", end_excl="1.0.2l")
    assert in_range("2017.75", exact="2017.75") and not in_range("", end_excl="9")
    assert upstream("1.36.1-6") == "1.36.1" and upstream("1:2.80-1") == "2.80" and upstream("5.4.238-1-6a2d2f1c9e8f7a6b") == "5.4.238"
    assert upstream("2017.75") == "2017.75"
    assert cpe23("a", "w1.fi", "hostapd", "2.9") == "cpe:2.3:a:w1.fi:hostapd:2.9:*:*:*:*:*:*:*"
    assert cpe23("a", "x", "y", "1:2") == "cpe:2.3:a:x:y:1\\:2:*:*:*:*:*:*:*"
    assert parse_cpe23("cpe:2.3:a:x:y:1\\:2:*:*:*:*:*:*:*")["version"] == "1:2"
    assert parse_cpe23("not a cpe") is None
    assert purl("busybox", "1.24.1") == "pkg:generic/busybox@1.24.1"
    assert purl("a b", "1+2", qualifiers={"distro": "openwrt"}) == "pkg:generic/a%20b@1%2B2?distro=openwrt"


# --- Identification -----------------------------------------------------------------------------------


def test_scan_finds_version_strings_across_chunks(tmp_path: Path) -> None:
    from app.sbom import identify

    data = bytearray(b"\0" * (identify.CHUNK - 8))
    data += b"BusyBox v1.36.1 (2024) \0"  # straddles the first chunk boundary
    data += b"\0" * 100 + b"Linux version 4.14.180 (dev@host) (gcc) #1\0" + b"U-Boot 2016.05 (Jan 01 2017)\0"
    data += b"dropbear_2022.83\0OpenSSH_8.4p1\0lighttpd/1.4.59\0libcurl/7.68.0\0zlib inflate 1.2.11 Copyright\0"
    path = tmp_path / "blob"
    path.write_bytes(bytes(data))
    found = {(f["product"], f["version"]) for f in scan_components(path)["found"]}
    assert {("busybox", "1.36.1"), ("linux-kernel", "4.14.180"), ("u-boot", "2016.05"), ("dropbear", "2022.83"), ("openssh", "8.4p1"), ("lighttpd", "1.4.59"), ("libcurl", "7.68.0")} <= found
    busybox = next(f for f in scan_components(path)["found"] if f["product"] == "busybox")
    assert busybox["offset"] == identify.CHUNK - 8


def test_scan_hostile_input(tmp_path: Path) -> None:
    path = tmp_path / "junk"
    path.write_bytes(b"BusyBox v" * 50000 + b"OpenSSL " * 50000 + bytes(range(256)) * 400)
    assert scan_components(path)["found"] == []
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    assert scan_components(empty)["found"] == []
    db = tmp_path / "status"
    db.write_bytes(b"\xff\xfe garbage\nPackage\nVersion: 1\n\n: : :\n" * 100)
    assert scan_components(db, mode="package-db")["packages"] == []


def test_package_database(tmp_path: Path) -> None:
    packages = parse_package_db(OPKG_STATUS.decode())
    assert [p["package"] for p in packages] == ["busybox", "dnsmasq", "libopenssl1.0.0", "vendor-tools"]  # not-installed is skipped
    path = tmp_path / "status"
    path.write_bytes(OPKG_STATUS)
    result = scan_components(path, mode="package-db")
    by_name = {p["package"]: p for p in result["packages"]}
    assert by_name["libopenssl1.0.0"]["product"] == "openssl" and by_name["libopenssl1.0.0"]["upstream_version"] == "1.0.2k"
    assert by_name["vendor-tools"]["product"] is None
    assert [product_for_package(n) for n in ("libopenssl1.1", "ppp-mod-pppoe", "wpad-basic-wolfssl", "kernel", "libcurl4", "foo")] == ["openssl", "pppd", "hostapd", "linux-kernel", "libcurl", None]
    assert scan_mode_for_path("/usr/lib/opkg/status", "status") == "package-db"
    assert scan_mode_for_path("/usr/lib/opkg/info/busybox.control", "busybox.control") == "package-db"
    assert scan_mode_for_path("/etc/os-release", "os-release") == "release"
    assert scan_mode_for_path("/etc/passwd", "passwd") is None


def test_inventory_merges_evidence() -> None:
    scans = [
        Scan("a1", "/bin/busybox", "busybox", "s1", {"mode": "binary", "found": [{"product": "busybox", "version": "1.24.1", "method": "version-string", "confidence": "high", "offset": 10, "detail": "BusyBox v1.24.1"}], "packages": []}),
        Scan("a2", "/usr/lib/opkg/status", "status", "s2", {"mode": "package-db", "found": [], "packages": [
            {"package": "busybox", "version": "1.24.1-3", "upstream_version": "1.24.1", "product": "busybox", "license": "GPL-2.0"},
            {"package": "vendor-tools", "version": "3.1-2", "upstream_version": "3.1", "product": None, "license": "MIT"},
        ]}),
        Scan("a3", "/lib/libuClibc-0.9.33.2.so", "libuClibc-0.9.33.2.so", "s3", {"mode": "binary", "found": [], "packages": []}),
        Scan("a4", "/etc/openwrt_release", "openwrt_release", "s4", {"mode": "release", "found": [{"product": "openwrt", "version": "19.07.7", "method": "release-file", "confidence": "high", "operating_system": True, "detail": "OpenWrt"}], "packages": []}),
    ]  # fmt: skip
    comps = {c.name: c for c in build_inventory(scans)}
    busybox = comps["busybox"]
    assert busybox.version == "1.24.1" and busybox.cpe == "cpe:2.3:a:busybox:busybox:1.24.1:*:*:*:*:*:*:*"
    assert {e["method"] for e in busybox.evidence} == {"version-string", "package-database"}
    assert busybox.licenses == ["GPL-2.0"] and busybox.hashes == ["s1"] and busybox.primary_artifact_id == "a2"
    assert comps["vendor-tools"].cpe is None and comps["vendor-tools"].version == "3.1-2"
    assert comps["vendor-tools"].purl == "pkg:generic/vendor-tools@3.1-2?distro=openwrt"
    assert comps["uclibc"].version == "0.9.33.2" and comps["uclibc"].kind == "library"
    assert comps["openwrt"].kind == "operating-system" and comps["openwrt"].cpe.startswith("cpe:2.3:o:openwrt:openwrt:19.07.7")


def test_match_component() -> None:
    def rng(i: int, **kw: str | None) -> Range:
        base = {"part": "a", "vendor": "busybox", "product": "busybox", "version": None, "update": None, "start_incl": None, "start_excl": None, "end_incl": None, "end_excl": None}
        base.update(kw)
        return Range(i, f"CVE-{i}", criteria="c", **base)  # type: ignore[arg-type]

    ranges = [rng(1, end_excl="1.30.0"), rng(2, start_incl="1.31"), rng(3, version="1.24.1"), rng(4, vendor="other"), rng(5, part="o", end_excl="9"), rng(6, version="7.4", update="p1", vendor="openbsd", product="openssh")]
    assert sorted(r.cve_id for r, _ in match_component({"product": "busybox", "version": "1.24.1"}, ranges)) == ["CVE-1", "CVE-3"]
    assert match_component({"product": "busybox", "version": ""}, ranges) == []
    assert match_component({"product": None, "version": "1"}, ranges) == []
    assert [r.cve_id for r, _ in match_component({"product": "openssh", "version": "7.4p1"}, ranges)] == ["CVE-6"]


# --- Feeds -------------------------------------------------------------------------------------------


def nvd_item(cve: str, criteria: str, score: float, severity: str, **bounds: str) -> dict:
    return {"cve": {
        "id": cve, "published": "2024-01-02T03:04:05.000", "lastModified": "2024-02-01T00:00:00.000", "vulnStatus": "Analyzed",
        "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": f"Test issue {cve}."}],
        "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": severity, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
        "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}]}],
        "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "criteria": criteria, **bounds}, {"vulnerable": False, "criteria": "cpe:2.3:h:vendor:router:-:*:*:*:*:*:*:*"}]}]}],
        "references": [{"url": f"https://example.invalid/{cve}"}],
    }}  # fmt: skip


def test_feed() -> dict:
    return {
        "resultsPerPage": 7, "startIndex": 0, "totalResults": 7, "format": "NVD_CVE", "version": "2.0",
        "vulnerabilities": [
            nvd_item("CVE-2099-0001", "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*", 7.5, "HIGH", versionEndExcluding="1.30.0"),
            nvd_item("CVE-2099-0002", "cpe:2.3:a:dropbear_ssh_project:dropbear_ssh:2017.75:*:*:*:*:*:*:*", 9.8, "CRITICAL"),
            nvd_item("CVE-2099-0003", "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*", 5.9, "MEDIUM", versionStartIncluding="1.0.2", versionEndExcluding="1.0.2l"),
            nvd_item("CVE-2099-0004", "cpe:2.3:a:busybox:busybox:*:*:*:*:*:*:*:*", 8.8, "HIGH", versionStartIncluding="1.31.0"),
            nvd_item("CVE-2099-0005", "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", 5.5, "MEDIUM", versionStartIncluding="5.10", versionEndIncluding="5.10.5"),
            nvd_item("CVE-2099-0006", "cpe:2.3:a:thekelleys:dnsmasq:*:*:*:*:*:*:*:*", 8.1, "HIGH", versionEndExcluding="2.86"),
            {"cve": {"id": "CVE-2099-0007", "descriptions": [{"lang": "en", "value": "No configuration yet."}], "configurations": []}},
        ],
    }  # fmt: skip


test_feed.__test__ = False  # a helper, not a test


def test_read_feed_formats(tmp_path: Path) -> None:
    plain = tmp_path / "feed.json"
    plain.write_text(json.dumps(test_feed(), indent=2))
    result = read_feed(plain)
    assert (result["format"], result["total"], result["kept"], result["without_cpe"]) == ("nvd-2.0", 7, 6, 1)
    first = result["entries"][0]
    assert first["id"] == "CVE-2099-0001" and first["summary"] == "Test issue CVE-2099-0001." and first["score"] == 7.5 and first["cwes"] == ["CWE-787"]
    assert len(first["ranges"]) == 1 and first["ranges"][0]["end_excl"] == "1.30.0"  # the non-vulnerable hardware CPE is dropped
    gz = tmp_path / "feed.json.gz"
    gz.write_bytes(gzip.compress(plain.read_bytes()))
    assert read_feed(gz)["kept"] == 6
    legacy = {"CVE_data_type": "CVE", "CVE_Items": [{
        "cve": {"CVE_data_meta": {"ID": "CVE-2098-1111"}, "description": {"description_data": [{"lang": "en", "value": "Old format."}]},
                "problemtype": {"problemtype_data": [{"description": [{"value": "CWE-20"}]}]}, "references": {"reference_data": [{"url": "https://example.invalid/x"}]}},
        "configurations": {"nodes": [{"operator": "AND", "children": [{"operator": "OR", "cpe_match": [{"vulnerable": True, "cpe23Uri": "cpe:2.3:a:busybox:busybox:1.24.1:*:*:*:*:*:*:*"}]}]}]},
        "impact": {"baseMetricV2": {"cvssV2": {"baseScore": 5.0, "vectorString": "AV:N/AC:L/Au:N/C:N/I:N/A:P"}, "severity": "MEDIUM"}},
        "publishedDate": "2017-01-01T00:00Z",
    }]}  # fmt: skip
    old = tmp_path / "legacy.json"
    old.write_text(json.dumps(legacy))
    r = read_feed(old)
    assert r["format"] == "nvd-1.1" and r["entries"][0]["ranges"][0]["version"] == "1.24.1" and r["entries"][0]["severity"] == "MEDIUM"


def test_read_feed_rejects_junk(tmp_path: Path) -> None:
    cases = {
        "empty.json": b"",
        "other.json": b'{"hello": "world"}',
        "truncated.json": json.dumps(test_feed()).encode()[:500],
        "binary.bin": bytes(range(256)) * 100,
        "noitems.json": b'{"vulnerabilities": []}',
    }
    for name, data in cases.items():
        path = tmp_path / name
        path.write_bytes(data)
        with pytest.raises(FeedError):
            read_feed(path)


# --- SBOM documents ---------------------------------------------------------------------------------


def test_sbom_documents_are_valid_and_reproducible() -> None:
    comps = [
        {"id": "c1", "name": "busybox", "version": "1.24.1", "kind": "application", "cpe": "cpe:2.3:a:busybox:busybox:1.24.1:*:*:*:*:*:*:*", "purl": "pkg:generic/busybox@1.24.1",
         "licenses": ["GPL-2.0"], "confidence": "high", "evidence": [{"method": "version-string", "path": "/bin/busybox"}], "details": {"hashes": ["ab" * 32], "packages": ["busybox"]}},
        {"id": "c2", "name": "vendor-tools", "version": "3.1-2", "kind": "application", "cpe": None, "purl": "pkg:generic/vendor-tools@3.1-2",
         "licenses": ["Proprietary"], "confidence": "high", "evidence": [], "details": {}},
    ]  # fmt: skip
    args = {"project": {"id": "proj_1", "name": "Router"}, "firmware": {"name": "fw.bin", "sha256": "cd" * 32, "sha1": None, "md5": None, "size": 10, "architecture": "MIPS"},
            "inventory": {"digest": "ef" * 32, "built_at": 1_700_000_000_000}, "components": comps}  # fmt: skip
    vulns = [{"component_id": "c1", "cve_id": "CVE-2099-0001", "summary": "x", "score": 7.5, "severity": "HIGH", "vector": "CVSS:3.1/AV:N", "cwes": ["CWE-787"], "references": [], "published": "2024-01-02T03:04:05.000", "matched_range": "< 1.30.0"}]
    cdx = cyclonedx(**args, vulnerabilities=vulns, tool_version="9")
    assert cdx["bomFormat"] == "CycloneDX" and cdx["specVersion"] == "1.6" and cdx["serialNumber"].startswith("urn:uuid:")
    assert cdx == cyclonedx(**args, vulnerabilities=vulns, tool_version="9")
    assert cdx["metadata"]["timestamp"] == "2023-11-14T22:13:20Z"
    assert [c["bom-ref"] for c in cdx["components"]] == ["component-1", "component-2"]
    assert cdx["components"][0]["hashes"] == [{"alg": "SHA-256", "content": "ab" * 32}]
    assert cdx["vulnerabilities"][0]["affects"] == [{"ref": "component-1"}] and cdx["vulnerabilities"][0]["ratings"][0]["method"] == "CVSSv31"
    assert cdx["vulnerabilities"][0]["cwes"] == [787] and cdx["vulnerabilities"][0]["published"] == "2024-01-02T03:04:05.000Z"
    doc = spdx(**args, tool_version="9")
    assert doc["spdxVersion"] == "SPDX-2.3" and doc["SPDXID"] == "SPDXRef-DOCUMENT"
    ids = {p["SPDXID"] for p in doc["packages"]}
    assert all(r["relatedSpdxElement"] in ids for r in doc["relationships"])
    pkgs = {p["name"]: p for p in doc["packages"]}
    assert pkgs["busybox"]["licenseDeclared"] == "GPL-2.0"
    assert pkgs["vendor-tools"]["licenseDeclared"] == "NOASSERTION" and "Proprietary" in pkgs["vendor-tools"]["licenseComments"]
    assert {r["referenceType"] for r in pkgs["busybox"]["externalRefs"]} == {"cpe23Type", "purl"}
    assert spdx_license(["MIT OR Apache-2.0"]) == "(MIT OR Apache-2.0)"
    assert spdx_license(["GPL-2.0", "MIT"]) == "GPL-2.0 AND MIT"
    assert spdx_license(["GPL-2.0; rm -rf"]) is None and spdx_license(["Custom"]) is None


# --- Archive layout --------------------------------------------------------------------------------


def test_archive_layout_names() -> None:
    def e(i: str, parent: str | None, name: str, kind: str = "file", stored: bool = True) -> Entry:
        return Entry(i, parent, kind, name, "/" + name, None, "x" if stored else None, 1, None, {}, {})

    entries = [e("r", None, "fw.bin", "firmware"), e("c", "r", "squashfs@0x1000", "carved"), e("d", "c", "etc", "directory", False), e("f1", "d", ".."),
               e("f2", "d", "a/b"), e("f3", "d", "dup"), e("f4", "d", "dup")]  # fmt: skip
    paths = layout(entries, "r", "x")
    assert paths["r"] == "x/fw.bin" and paths["c"] == "x/fw.bin.extracted/squashfs@0x1000"
    assert paths["d"] == "x/fw.bin.extracted/squashfs@0x1000.extracted/etc"
    assert paths["f1"].endswith("/etc/_..".replace("..", "__")) or paths["f1"].endswith("/etc/__")
    assert paths["f2"].endswith("/etc/a_b")
    assert sorted([paths["f3"].rsplit("/", 1)[1], paths["f4"].rsplit("/", 1)[1]]) == ["dup", "dup~2"]
    assert safe_component("") == "_unnamed" and safe_component(".") == "__" and safe_component("a\x00b") == "ab"
    assert all(".." not in p.split("/") for p in paths.values())


# --- API end to end ---------------------------------------------------------------------------------


@pytest.fixture
def inventoried(client: TestClient) -> str:
    project_id = create_project(client, "Router 19.07")
    upload = client.post(f"/api/projects/{project_id}/firmware?name=router.bin", content=inventory_firmware())
    assert upload.status_code == 201, upload.text
    wait_for_job(client, upload.json()["job"]["id"])
    assert wait_for_tool(client, project_id, "discover-firmware")["status"] == "complete"
    assert wait_for_tool(client, project_id, PLAN_TOOL, timeout=120)["status"] == "complete"
    job = wait_for_tool(client, project_id, INVENTORY_TOOL, timeout=120)
    assert job["status"] == "complete", job
    return project_id


def import_feed(client: TestClient, feed: dict, name: str = "test feed") -> dict:
    response = client.post("/api/vulnerabilities/feeds", params={"name": name}, content=gzip.compress(json.dumps(feed).encode()))
    assert response.status_code == 201, response.text
    return response.json()


def test_inventory_feed_and_matches(client: TestClient, inventoried: str) -> None:
    pid = inventoried
    inv = client.get(f"/api/projects/{pid}/inventory").json()
    assert inv["built_at"] and inv["summary"]["components"] >= 6 and inv["feeds"] == 0
    comps = {(c["name"], c["version"]): c for c in client.get(f"/api/projects/{pid}/components").json()["items"]}
    for key in [("busybox", "1.24.1"), ("dropbear", "2017.75"), ("openssl", "1.0.2k"), ("dnsmasq", "2.78"), ("uclibc", "0.9.33.2"),
                ("linux-kernel", "5.10.0"), ("openwrt", "19.07.7"), ("vendor-tools", "3.1-2")]:  # fmt: skip
        assert key in comps, (key, sorted(comps))
    busybox = comps[("busybox", "1.24.1")]
    assert set(busybox["methods"]) == {"version-string", "package-database"} and "/bin/busybox" in busybox["paths"]
    assert busybox["vulnerabilities"] == 0

    feed = import_feed(client, test_feed())
    assert (feed["total"], feed["kept"], feed["stored"]) == (7, 6, 6)
    matches = client.get(f"/api/projects/{pid}/vulnerabilities").json()
    got = {(m["vulnerability"]["cve"], m["component"]) for m in matches["items"]}
    assert got == {("CVE-2099-0001", "busybox"), ("CVE-2099-0002", "dropbear"), ("CVE-2099-0003", "openssl"), ("CVE-2099-0005", "linux-kernel"), ("CVE-2099-0006", "dnsmasq")}
    assert matches["by_severity"] == {"CRITICAL": 1, "HIGH": 2, "MEDIUM": 2}
    assert matches["items"][0]["vulnerability"]["cve"] == "CVE-2099-0002"  # highest score first
    high = client.get(f"/api/projects/{pid}/vulnerabilities", params={"severity": "high"}).json()
    assert high["total"] == 2
    detail = client.get(f"/api/projects/{pid}/components/{busybox['id']}").json()
    assert [m["vulnerability"]["cve"] for m in detail["matches"]] == ["CVE-2099-0001"] and detail["matches"][0]["range"] == "< 1.30.0"
    assert {e["method"] for e in detail["evidence"]} == {"version-string", "package-database"}
    vulnerable = client.get(f"/api/projects/{pid}/components", params={"vulnerable": True}).json()
    assert vulnerable["total"] == 5
    assert client.get("/api/vulnerabilities/cve-2099-0003").json()["ranges"][0]["start_incl"] == "1.0.2"

    findings = client.get(f"/api/projects/{pid}/findings", params={"source": "vulnerability-matcher", "limit": 100}).json()
    items = findings["items"] if isinstance(findings, dict) else findings
    assert {f["category"] for f in items} == {f"cve:CVE-2099-000{i}" for i in (1, 2, 3, 5, 6)}
    assert next(f for f in items if f["category"] == "cve:CVE-2099-0002")["severity"] == "CRITICAL"

    # Re-importing the same CVEs replaces the old entries (and the empty older feed goes away).
    second = import_feed(client, test_feed(), "again")
    feeds = client.get("/api/vulnerabilities/feeds").json()
    assert [f["id"] for f in feeds] == [second["id"]]
    assert client.get(f"/api/projects/{pid}/vulnerabilities").json()["total"] == 5

    # A rebuild keeps the matches and reuses cached scans.
    job = client.post(f"/api/projects/{pid}/inventory", json={}).json()
    done = wait_for_job(client, job["id"], timeout=60)
    assert done["status"] == "complete" and "5 vulnerability matches" in done["output"]

    assert client.delete(f"/api/vulnerabilities/feeds/{second['id']}").status_code == 204
    assert client.get(f"/api/projects/{pid}/vulnerabilities").json()["total"] == 0
    assert client.get(f"/api/projects/{pid}/findings", params={"source": "vulnerability-matcher"}).json()


def test_feed_upload_errors(client: TestClient) -> None:
    assert client.post("/api/vulnerabilities/feeds", content=b"").status_code == 400
    bad = client.post("/api/vulnerabilities/feeds", content=b'{"nope": 1}')
    assert bad.status_code == 422 and "could not read the feed" in bad.json()["detail"]
    bomb = client.post("/api/vulnerabilities/feeds", content=gzip.compress(b"[" * 2_000_000))
    assert bomb.status_code == 422
    assert client.delete("/api/vulnerabilities/feeds/feed_missing").status_code == 404
    assert client.get("/api/vulnerabilities/feeds").json() == []


def test_sbom_downloads(client: TestClient, inventoried: str) -> None:
    pid = inventoried
    import_feed(client, test_feed())
    response = client.get(f"/api/projects/{pid}/sbom", params={"format": "cyclonedx"})
    assert response.status_code == 200 and "attachment" in response.headers["content-disposition"]
    assert response.headers["content-type"].startswith("application/vnd.cyclonedx+json")
    cdx = response.json()
    names = {c["name"] for c in cdx["components"]}
    assert {"busybox", "dropbear", "openssl", "linux-kernel"} <= names
    assert {v["id"] for v in cdx["vulnerabilities"]} == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003", "CVE-2099-0005", "CVE-2099-0006"}
    assert cdx["metadata"]["component"]["hashes"][0]["alg"] == "SHA-256"
    assert client.get(f"/api/projects/{pid}/sbom", params={"format": "cyclonedx"}).json()["serialNumber"] == cdx["serialNumber"]
    doc = client.get(f"/api/projects/{pid}/sbom", params={"format": "spdx"}).json()
    assert doc["spdxVersion"] == "SPDX-2.3" and len(doc["packages"]) == len(cdx["components"]) + 1
    assert client.get(f"/api/projects/{pid}/sbom", params={"format": "xml"}).status_code == 422
    other = create_project(client, "empty")
    assert client.get(f"/api/projects/{other}/sbom").status_code == 409


def test_reports(client: TestClient, inventoried: str) -> None:
    pid = inventoried
    import_feed(client, test_feed())
    data = client.get(f"/api/projects/{pid}/report", params={"format": "json"})
    assert data.status_code == 200 and "attachment" in data.headers["content-disposition"]
    report = data.json()
    for section in ("firmware", "structures", "filesystems", "files", "executables", "architectures", "dependencies", "strings", "findings", "yara",
                    "entropy", "components", "vulnerabilities", "jobs", "tools"):  # fmt: skip
        assert section in report, section
    assert report["firmware"]["sha256"] == hashlib.sha256(inventory_firmware()).hexdigest()
    assert report["structures"]["regions"] and report["filesystems"]
    assert report["executables"]["total"] >= 5 and any(e["path"] == "/usr/sbin/httpd" and e["nx"] is not None for e in report["executables"]["items"])
    assert report["vulnerabilities"]["total"] == 5 and report["vulnerabilities"]["items"][0]["cve"] == "CVE-2099-0002"
    assert any(j["tool"] == INVENTORY_TOOL for j in report["jobs"]["items"])
    assert any(t["id"] == "signature-engine" for t in report["tools"]["installed"]) and report["tools"]["analyzers_used"]
    assert report["entropy"]["regions"]["items"]

    html = client.get(f"/api/projects/{pid}/report", params={"format": "html"})
    assert html.headers["content-type"].startswith("text/html") and "default-src 'none'" in html.headers["content-security-policy"]
    body = html.text
    assert "<script" not in body.lower() and "CVE-2099-0002" in body and "Software components" in body
    md = client.get(f"/api/projects/{pid}/report", params={"format": "markdown"}).text
    assert md.startswith("# Firmware report: Router 19.07") and "| CVE-2099-0002 |" in md
    pdf = client.get(f"/api/projects/{pid}/report", params={"format": "pdf"})
    assert pdf.content.startswith(b"%PDF") and len(pdf.content) > 2000
    only = client.get(f"/api/projects/{pid}/report", params={"format": "json", "sections": "firmware,components"}).json()
    assert set(only) == {"report", "project", "firmware", "components"}
    assert client.get(f"/api/projects/{pid}/report", params={"format": "json", "sections": "bogus"}).status_code == 422
    assert client.get(f"/api/projects/{pid}/report", params={"format": "docx"}).status_code == 422


def test_report_escapes_hostile_names() -> None:
    report = {
        "report": {"generator_version": "1", "generated_at": 0, "sections": []},
        "project": {"id": "p", "name": "<script>alert(1)</script>", "description": "a | b `c` *d*"},
        "findings": {"by_severity": {}, "by_source": {"x": 1}, "total": 1, "truncated": False,
                     "items": [{"severity": "CRITICAL", "source": "x", "title": "<img src=x onerror=alert(1)>", "value": "‮\u0000evil", "path": "/a|b", "offset": None}]},
    }  # fmt: skip
    html = render_html(report).decode()
    assert "<script>alert" not in html and "<img src=x" not in html and "&lt;img src=x" in html
    md = render_markdown(report).decode()
    assert "<script>" not in md and "\\|" in md
    assert render_pdf(report).startswith(b"%PDF")
    assert [s.id for s in outline(report)] == ["summary", "findings"]


def export(client: TestClient, pid: str, kind: str, artifact_id: str | None = None) -> tarfile.TarFile:
    job = client.post(f"/api/projects/{pid}/exports", json={"kind": kind, "artifact_id": artifact_id})
    assert job.status_code == 202, job.text
    done = wait_for_job(client, job.json()["id"], timeout=60)
    assert done["status"] == "complete", done
    response = client.get(f"/api/projects/{pid}/exports/{done['id']}/download")
    assert response.status_code == 200 and response.headers["content-type"] == "application/gzip"
    archive = tarfile.open(fileobj=io.BytesIO(response.content), mode="r:gz")
    # Every checksum in SHA256SUMS matches its member.
    sums = archive.extractfile("SHA256SUMS").read().decode().splitlines()
    assert sums
    for line in sums:
        digest, name = line.split("  ", 1)
        assert hashlib.sha256(archive.extractfile(name).read()).hexdigest() == digest, name
    for member in archive.getmembers():
        assert not member.name.startswith("/") and ".." not in member.name.split("/"), member.name
    return archive


def test_exports(client: TestClient, inventoried: str) -> None:
    pid = inventoried
    fs = next(a for a in client.get(f"/api/projects/{pid}/artifacts", params={"limit": 1000}).json() if a["file_type"] == "ARCHIVE" or a["file_type"] == "FILESYSTEM")
    tree = export(client, pid, "tree", fs["id"])
    names = tree.getnames()
    busybox = next(n for n in names if n.endswith("/bin/busybox"))
    assert tree.extractfile(busybox).read().startswith(b"\x7fELF")
    link = tree.getmember(next(n for n in names if n.endswith("/bin/sh")))
    assert link.issym() and link.linkname == "busybox"
    manifest = json.loads(tree.extractfile("firmware-playground-manifest.json").read())
    assert manifest["kind"] == "tree" and manifest["root"]["id"] == fs["id"]
    record = next(r for r in manifest["artifacts"] if r["archive_path"] == busybox)
    assert record["virtual_path"] == "/bin/busybox" and record["sha256"] == hashlib.sha256(tree.extractfile(busybox).read()).hexdigest()

    binaries = export(client, pid, "binaries")
    elf_names = [n for n in binaries.getnames() if n not in ("SHA256SUMS", "firmware-playground-manifest.json")]
    assert any(n.endswith("/usr/sbin/httpd") for n in elf_names) and not any(n.endswith("opkg/status") for n in elf_names)

    project = export(client, pid, "project")
    names = set(project.getnames())
    assert "firmware/router.bin" in names and "README.txt" in names and "report/report.html" in names
    assert "sbom/cyclonedx.json" in names and "sbom/spdx.json" in names
    assert project.extractfile("firmware/router.bin").read() == inventory_firmware()
    artifacts = [json.loads(line) for line in project.extractfile("metadata/artifacts.jsonl").read().splitlines()]
    assert {a["path"] for a in artifacts} >= {"/bin/busybox", "/usr/lib/opkg/status"}
    results = [json.loads(line) for line in project.extractfile("metadata/analysis_results.jsonl").read().splitlines()]
    assert results and all(f"results/{r['cache_key']}.json" in names for r in results if r["status"] == "complete")
    assert any(n.startswith("extracted/router.bin.extracted/") for n in names)

    listed = client.get(f"/api/projects/{pid}/exports").json()
    assert [e["kind"] for e in listed] == ["project", "binaries", "tree"] and all(e["available"] for e in listed)
    assert client.post(f"/api/projects/{pid}/exports", json={"kind": "tree"}).status_code == 422
    assert client.post(f"/api/projects/{pid}/exports", json={"kind": "everything"}).status_code == 422
    assert client.get(f"/api/projects/{pid}/exports/job_missing/download").status_code == 404


def test_export_limits(client: TestClient, settings, inventoried: str) -> None:  # noqa: ANN001
    pid = inventoried
    client.app.state.settings.export_max_bytes = 1000
    job = client.post(f"/api/projects/{pid}/exports", json={"kind": "project"}).json()
    done = wait_for_job(client, job["id"], timeout=60)
    assert done["status"] == "failed" and "FP_EXPORT_MAX_BYTES" in done["error"]
    assert client.get(f"/api/projects/{pid}/exports/{job['id']}/download").status_code == 409
    client.app.state.settings.export_max_bytes = 1 << 30
    client.app.state.settings.export_keep = 1
    first = wait_for_job(client, client.post(f"/api/projects/{pid}/exports", json={"kind": "binaries"}).json()["id"], timeout=60)
    second = wait_for_job(client, client.post(f"/api/projects/{pid}/exports", json={"kind": "binaries"}).json()["id"], timeout=60)
    assert client.get(f"/api/projects/{pid}/exports/{first['id']}/download").status_code == 410
    assert client.get(f"/api/projects/{pid}/exports/{second['id']}/download").status_code == 200


def test_single_artifact_exports(client: TestClient, inventoried: str) -> None:
    pid = inventoried
    httpd = find(client, pid, "/usr/sbin/httpd")
    raw = client.get(f"/api/projects/{pid}/artifacts/{httpd['id']}/download")
    assert raw.status_code == 200 and raw.content == elf_fixture("httpd-x86_64") and raw.headers["x-artifact-sha256"] == httpd["hashes"]["sha256"]
    assert raw.headers["x-content-type-options"] == "nosniff" and "attachment" in raw.headers["content-disposition"]
    analysis = client.get(f"/api/projects/{pid}/artifacts/{httpd['id']}/export/analysis").json()
    analyzers = {r["analyzer"] for r in analysis["results"]}
    assert {"elf-analyzer", "disassembly", "component-scan"} <= analyzers
    assert next(r for r in analysis["results"] if r["analyzer"] == "elf-analyzer")["result"]["type"]
    listing = client.get(f"/api/projects/{pid}/artifacts/{httpd['id']}/export/disassembly")
    assert listing.status_code == 200, listing.text
    text = listing.text
    assert "main:" in text and "SHA-256" in text and text.count("\n") > 50
    assert client.get(f"/api/projects/{pid}/artifacts/{httpd['id']}/export/decompiled").status_code == 404  # no Ghidra here
    directory = find(client, pid, "/etc")
    assert client.get(f"/api/projects/{pid}/artifacts/{directory['id']}/download").status_code == 409
