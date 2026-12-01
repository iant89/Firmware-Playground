"""Phase 5: configuration, web application and YARA analyzers, findings, search index, global search and the artifact graph."""

from __future__ import annotations

import json
import struct
import zlib
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from firmware_builder import PRIVATE_KEY, elf_fixture, intelligence_firmware, png_bytes, uboot_env
from test_analysis_api import PLAN_TOOL, find, wait_for_tool
from test_api import create_project, wait_for_job

from app.analysis import derive, yara_store
from app.analysis.configfiles import analyze_config, format_for_path, sniff
from app.analysis.webapp import analyze_webapp

yara_required = pytest.mark.skipif(not yara_store.available(), reason="yara-python is not installed")


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def titles(result: dict) -> set[tuple[str, str]]:
    return {(f["severity"], f["title"]) for f in result["findings"]}


# --- Configuration analyzer --------------------------------------------------------------


def test_format_for_path() -> None:
    assert format_for_path("/etc/passwd") == "passwd"
    assert format_for_path("/etc/shadow") == "shadow"
    assert format_for_path("/etc/init.d/rcS") == "init-script"
    assert format_for_path("/etc/rc.d/S50httpd") == "init-script"
    assert format_for_path("/etc/config/network") == "uci"
    assert format_for_path("/etc/inittab") == "inittab"
    assert format_for_path("/etc/ssh/sshd_config") == "sshd-config"
    assert format_for_path("/etc/resolv.conf") == "resolv"
    assert format_for_path("/usr/bin/passwd") is None
    assert format_for_path("/www/index.html") is None


def test_accounts(tmp_path: Path) -> None:
    passwd = analyze_config(write(tmp_path, "passwd", b"root:x:0:0:root:/root:/bin/sh\nadmin:$1$s$abcdefghijklmnopqrstuv:0:0::/:/bin/sh\nguest::1000:1000::/home/guest:/bin/sh\n"), "passwd")
    assert [r["user"] for r in passwd["records"]] == ["root", "admin", "guest"]
    found = titles(passwd)
    assert ("CRITICAL", "Account without a password") in found
    assert ("WARNING", "Additional root account") in found
    assert ("WARNING", "Weak password hash") in found
    shadow = analyze_config(write(tmp_path, "shadow", b"root:$6$salt$" + b"a" * 86 + b":18000:0:99999:7:::\nnobody:*:1::::::\nftp:!:1::::::\n"), "shadow")
    assert [r["hash"] for r in shadow["records"]] == ["SHA-512-crypt", "locked", "locked"]
    assert titles(shadow) == {("NOTICE", "Possible hardcoded credential")}


def test_init_scripts_and_inittab(tmp_path: Path) -> None:
    rc = analyze_config(write(tmp_path, "rcS", b"#!/bin/sh\n/usr/sbin/telnetd -l /bin/sh &\ndropbear -p 22\nnc -l -p 4444 -e /bin/sh &\n"), "init-script")
    found = titles(rc)
    assert ("CRITICAL", "Telnet service") in found and ("INFORMATION", "SSH service") in found and ("CRITICAL", "Suspicious shell command") in found
    inittab = analyze_config(write(tmp_path, "inittab", b"::sysinit:/etc/init.d/rcS\nttyS0::respawn:/bin/sh\nttyS1::askfirst:/bin/login\n"), "inittab")
    assert ("WARNING", "Debug interface") in titles(inittab) and ("NOTICE", "Serial console login") in titles(inittab)
    assert inittab["records"][1]["process"] == "/bin/sh"


def test_uci_nvram_busybox_sshd(tmp_path: Path) -> None:
    uci = analyze_config(write(tmp_path, "wireless", b"config wifi-iface 'w0'\n\toption ssid 'Lab'\n\toption key \"p4ss w0rd\"\n\toption encryption psk2\nconfig dropbear\n\toption RootPasswordAuth 'on'\n"), "uci")
    assert {r["option"]: r["value"] for r in uci["records"] if r["option"]}["key"] == "p4ss w0rd"
    assert ("WARNING", "Possible hardcoded credential") in titles(uci) and ("NOTICE", "SSH root login with password") in titles(uci)
    flsh = b"lan_ipaddr=192.168.0.1\0http_passwd=admin\0wl0_wpa_psk=secret99\0\0"
    nvram = analyze_config(write(tmp_path, "nvram.bin", b"FLSH" + struct.pack("<I", 20 + len(flsh)) + b"\0" * 12 + flsh), "nvram")
    assert {r["key"] for r in nvram["records"]} == {"lan_ipaddr", "http_passwd", "wl0_wpa_psk"}
    assert sum(1 for f in nvram["findings"] if f["title"] == "Possible hardcoded credential") == 2
    busybox = analyze_config(write(tmp_path, "busybox.config", b"CONFIG_TELNETD=y\nCONFIG_LS=y\n# CONFIG_FTPD is not set\n"), "busybox-config")
    assert titles(busybox) == {("NOTICE", "Telnet service")}
    sshd = analyze_config(write(tmp_path, "sshd_config", b"PermitRootLogin yes\nPermitEmptyPasswords yes\nCiphers aes128-ctr,3des-cbc\n"), "sshd-config")
    assert {f["severity"] for f in sshd["findings"]} == {"CRITICAL", "NOTICE"}


def test_uboot_environment_file_and_scan(tmp_path: Path) -> None:
    env = uboot_env({"bootargs": "console=ttyS0,115200 init=/bin/sh", "bootdelay": "5", "ethaddr": "00:11:22:33:44:55"})
    result = analyze_config(write(tmp_path, "uboot.env", env), "auto")
    assert result["format"] == "uboot-env" and len(result["records"]) == 3
    assert ("CRITICAL", "Debug interface") in titles(result) and ("NOTICE", "Interruptible boot loader") in titles(result)
    image = write(tmp_path, "image.bin", b"\xff" * 0x2345 + env + bytes(range(256)) * 64)
    scan = analyze_config(image, "scan")
    assert scan["blocks"][0]["kind"] == "uboot-env" and scan["blocks"][0]["offset"] == 0x2345
    assert scan["records"][0]["offset"] == 0x2345 + 4 and scan["records"][0]["key"] == "bootargs"
    # A broken CRC is not reported by the scan.
    broken = bytearray(env)
    broken[10] ^= 1
    assert analyze_config(write(tmp_path, "broken.bin", b"\0" * 64 + bytes(broken)), "scan")["blocks"] == []


def test_hostile_config_input(tmp_path: Path) -> None:
    for data in (b"", b"\0" * 10000, bytes(range(256)) * 300, b"config " * 100000, b":" * 100000, b"FLSH\xff\xff\xff\xff"):
        for fmt in ("auto", "passwd", "uci", "nvram", "uboot-env", "init-script", "scan"):
            result = analyze_config(write(tmp_path, "x", data), fmt)
            json.dumps(result)
    assert sniff(b"\x89PNG\r\n") == "unknown"


# --- Web application analyzer --------------------------------------------------------------


def test_web_application(tmp_path: Path) -> None:
    files = {
        "/www/index.html": b'<form action="/cgi-bin/login.cgi" method="POST"></form><a href="status.asp?x=1">s</a><a href="javascript:void(0)">j</a>',
        "/www/js/app.js": b'$.post("/cgi-bin/reboot.cgi"); fetch(\'/api/v1/info\'); xhr.open("GET", "/goform/telnetEnable");',
        "/www/style.css": b"body{}",
        "/www/logo.png": png_bytes(),
        "/www/cgi-bin/upgrade.cgi": b"\x7fELF",
        "/usr/sbin/httpd": b"\x7fELF\0/goform/SystemCommand\0/goform/setWifi\0login.asp\0",
        "/etc/lighttpd.conf": b'server.port = 8080\nserver.document-root = "/www"\n',
    }
    manifest = {"roots": ["/www"], "files": []}
    for i, (vpath, data) in enumerate(files.items()):
        stored = write(tmp_path, f"f{i}", data)
        role = "server" if vpath == "/usr/sbin/httpd" else "config" if vpath.endswith(".conf") else "content"
        manifest["files"].append({"path": vpath, "role": role, "type": "ELF" if data.startswith(b"\x7fELF") else None, "file": str(stored)})
    result = analyze_webapp(write(tmp_path, "manifest.json", json.dumps(manifest).encode()))
    counts = result["counts"]
    assert (counts["pages"], counts["javascript"], counts["css"], counts["images"], counts["cgi"], counts["server_binaries"]) == (1, 1, 1, 1, 1, 1)
    endpoints = {e["path"]: e for e in result["endpoints"]}
    for path in ("/cgi-bin/login.cgi", "/status.asp", "/cgi-bin/reboot.cgi", "/api/v1/info", "/goform/telnetEnable", "/cgi-bin/upgrade.cgi", "/goform/SystemCommand", "/login.asp"):
        assert path in endpoints, (path, sorted(endpoints))
    assert endpoints["/cgi-bin/login.cgi"]["methods"] == ["POST"] and endpoints["/cgi-bin/login.cgi"]["sources"] == ["/www/index.html"]
    assert endpoints["/goform/SystemCommand"]["kinds"] == ["handler"]
    flagged = {f["value"]: f["severity"] for f in result["findings"]}
    assert flagged["/goform/telnetEnable"] == "WARNING" and flagged["/cgi-bin/upgrade.cgi"] == "NOTICE" and flagged["/cgi-bin/reboot.cgi"] == "NOTICE"
    servers = {s["server"]: s for s in result["servers"]}
    assert servers["lighttpd"]["settings"]["port"] == ["8080"] and servers["httpd"]["endpoints_in_binary"] >= 3
    assert not any(e.startswith("javascript") for e in endpoints)


# --- YARA -----------------------------------------------------------------------------------


@yara_required
def test_yara_builtin_rules(tmp_path: Path) -> None:
    from app.analysis.yara_scan import analyze_yara

    digest, rules_file = yara_store.write_ruleset(tmp_path, yara_store.builtin_sources())
    sample = write(tmp_path, "rcS", b"#!/bin/sh\ntelnetd -l /bin/sh &\n" + PRIVATE_KEY)
    result = analyze_yara(sample, ruleset=digest, rules_file=str(rules_file))
    rules = {m["rule"]: m for m in result["matches"]}
    assert {"FP_Private_Key", "FP_Telnet_Service", "FP_Telnet_Shell_Without_Login"} <= set(rules)
    key = rules["FP_Private_Key"]
    assert key["offset"] == sample.read_bytes().index(b"-----BEGIN RSA") and key["strings"][0]["instances"][0]["text"].startswith("-----BEGIN RSA")
    findings = derive.findings_for("yara", result)
    assert {f["severity"] for f in findings if f["category"] == "yara:FP_Private_Key"} == {"CRITICAL"}
    # The BusyBox binary names every applet; telnetd in an ELF is not a finding.
    elf = write(tmp_path, "busybox", b"\x7fELF" + b"\0" * 60 + b"telnetd\0")
    assert not analyze_yara(elf, ruleset=digest, rules_file=str(rules_file))["matches"]


@yara_required
def test_yara_rules_cannot_include_files(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        yara_store.validate('include "/etc/passwd"\nrule x { condition: true }')
    with pytest.raises(ValueError):
        yara_store.validate("rule broken { condition: }")
    assert yara_store.validate("rule ok { strings: $a = \"x\" condition: $a }") == ["ok"]


def test_derive_maps_severities() -> None:
    assert derive.severity("warning") == "WARNING" and derive.severity("high") == "CRITICAL" and derive.severity(None) == "NOTICE"
    strings = {"findings": [{"category": "password", "value": "pw=1", "offset": 5, "count": 2, "severity": "warning", "title": "Possible credential"}],
               "strings": [{"offset": 1, "value": "http://x.example", "categories": ["url"]}, {"offset": 9, "value": "10.1.1.1", "categories": ["ipv4"]}]}  # fmt: skip
    f = derive.findings_for("strings", strings)[0]
    assert f["severity"] == "WARNING" and f["location"] == {"view": "strings", "offset": 5, "category": "password"}
    assert [e["kind"] for e in derive.entries_for("strings", strings)] == ["url", "ip"]
    assert derive.findings_for("entropy", {"x": 1}) == []


# --- Through the API ---------------------------------------------------------------------


@pytest.fixture
def project(client: TestClient) -> tuple[str, dict]:
    project_id = create_project(client)
    upload = client.post(f"/api/projects/{project_id}/firmware?name=router.bin", content=intelligence_firmware())
    assert upload.status_code == 201, upload.text
    wait_for_job(client, upload.json()["job"]["id"])
    assert wait_for_tool(client, project_id, "discover-firmware")["status"] == "complete"
    plan = wait_for_tool(client, project_id, PLAN_TOOL, timeout=120)
    assert plan["status"] == "complete" and " 0 failed" in plan["output"], plan
    return project_id, upload.json()["artifact"]


def test_plan_runs_config_web_and_yara(client: TestClient, project) -> None:
    project_id, firmware = project
    shadow = find(client, project_id, "/etc/shadow")
    detail = client.get(f"/api/projects/{project_id}/artifacts/{shadow['id']}/analysis/config-analyzer").json()
    assert detail["result"]["config"] == {"format": "shadow"} and detail["data"]["records"][0]["user"] == "root"
    assert "values" not in detail["data"]
    scan = client.get(f"/api/projects/{project_id}/artifacts/{firmware['id']}/analysis/config-analyzer").json()
    assert scan["data"]["blocks"][0]["kind"] == "uboot-env" and scan["data"]["blocks"][0]["offset"] == 0x4000

    www = find(client, project_id, "/www")
    web = client.get(f"/api/projects/{project_id}/artifacts/{www['id']}/analysis/web-analyzer").json()
    assert web["result"]["status"] == "complete"
    endpoints = {e["path"] for e in web["data"]["endpoints"]}
    assert {"/cgi-bin/login.cgi", "/cgi-bin/reboot.cgi", "/goform/telnetEnable", "/api/v1/status", "/status.asp"} <= endpoints
    assert web["data"]["counts"]["cgi"] == 1 and web["data"]["counts"]["server_binaries"] == 1
    rows = client.get(f"/api/projects/{project_id}/analysis", params={"analyzer": "web-analyzer"}).json()
    assert [r["artifact"]["path"] for r in rows] == ["/www"]
    applicable = {a["name"] for a in client.get(f"/api/projects/{project_id}/artifacts/{www['id']}/analysis").json()["applicable"]}
    assert applicable == {"web-analyzer"}

    if yara_store.available():
        key = find(client, project_id, "/etc/ssl/server.key")
        yara = client.get(f"/api/projects/{project_id}/artifacts/{key['id']}/analysis/yara").json()
        assert [m["rule"] for m in yara["data"]["matches"]] == ["FP_Private_Key"]
        assert yara["result"]["config"]["ruleset"] and yara["result"]["config"]["timeout"] == 60


def test_findings_api(client: TestClient, project) -> None:
    project_id, _ = project
    page = client.get(f"/api/projects/{project_id}/findings", params={"limit": 1000}).json()
    assert page["total"] == len(page["items"]) > 10
    severities = [f["severity"] for f in page["items"]]
    order = ["CRITICAL", "WARNING", "NOTICE", "INFORMATION"]
    assert severities == sorted(severities, key=order.index), "most severe first"
    by_title = {(f["title"], f["artifact"]["path"]) for f in page["items"]}
    assert ("Telnet service", "/etc/init.d/rcS") in by_title
    assert ("Account without a password", "/etc/passwd") in by_title
    assert ("Debug interface", "/etc/inittab") in by_title
    assert ("Possible hardcoded credential", "/etc/config/wireless") in by_title
    assert ("Executable stack", "/lib/libcfg.so.1") in by_title
    assert any(t.startswith("Interesting firmware endpoint") and p == "/www" for t, p in by_title)
    # Every finding references the artifact that produced it.
    assert all(f["artifact"]["id"] for f in page["items"])
    critical = client.get(f"/api/projects/{project_id}/findings", params={"severity": "critical"}).json()
    assert critical["total"] == page["by_severity"]["CRITICAL"] and {f["severity"] for f in critical["items"]} == {"CRITICAL"}
    assert critical["by_severity"] == page["by_severity"], "severity counts ignore the severity filter"
    config = client.get(f"/api/projects/{project_id}/findings", params={"source": "config-analyzer", "q": "telnet"}).json()
    assert config["total"] >= 1 and all(f["source"] == "config-analyzer" for f in config["items"])
    one = client.get(f"/api/projects/{project_id}/findings/{config['items'][0]['id']}").json()
    assert one["location"]["view"] == "config" and one["location"]["line"] == 3
    assert client.get(f"/api/projects/{project_id}/findings/999999").status_code == 404


def test_findings_follow_reruns(client: TestClient, project) -> None:
    """Re-running an analyzer replaces its findings instead of adding duplicates."""
    project_id, _ = project
    rcs = find(client, project_id, "/etc/init.d/rcS")
    before = client.get(f"/api/projects/{project_id}/findings", params={"artifact_id": rcs["id"], "source": "config-analyzer"}).json()["total"]
    response = client.post(f"/api/projects/{project_id}/artifacts/{rcs['id']}/analysis", json={"analyzers": ["config-analyzer"], "force": True})
    assert wait_for_job(client, response.json()["id"])["status"] == "complete"
    after = client.get(f"/api/projects/{project_id}/findings", params={"artifact_id": rcs["id"], "source": "config-analyzer"}).json()["total"]
    assert before == after > 0
    # Forcing another format replaces the result and its findings.
    response = client.post(f"/api/projects/{project_id}/artifacts/{rcs['id']}/analysis", json={"analyzers": ["config-analyzer"], "config": {"config-analyzer": {"format": "hosts"}}})
    assert wait_for_job(client, response.json()["id"])["status"] == "complete"
    assert client.get(f"/api/projects/{project_id}/findings", params={"artifact_id": rcs["id"], "source": "config-analyzer"}).json()["total"] == 0


def test_manual_web_analysis_on_directory(client: TestClient, project) -> None:
    project_id, _ = project
    cgi = find(client, project_id, "/www/cgi-bin")
    response = client.post(f"/api/projects/{project_id}/artifacts/{cgi['id']}/analysis", json={"analyzers": ["web-analyzer"]})
    assert response.status_code == 202, response.text
    job = wait_for_job(client, response.json()["id"])
    assert job["status"] == "complete", job
    data = client.get(f"/api/projects/{project_id}/artifacts/{cgi['id']}/analysis/web-analyzer").json()["data"]
    assert data["roots"] == ["/www/cgi-bin"] and "/login.cgi" in {e["path"] for e in data["endpoints"]}
    etc = find(client, project_id, "/etc/passwd")
    bad = client.post(f"/api/projects/{project_id}/artifacts/{etc['id']}/analysis", json={"analyzers": ["web-analyzer"]})
    assert bad.status_code == 422


@yara_required
def test_yara_rules_and_scans(client: TestClient, project) -> None:
    project_id, firmware = project
    status = client.get("/api/yara").json()
    assert status["available"] and status["rules"][0]["builtin"] and "FP_Private_Key" in status["rules"][0]["rule_names"]
    old_ruleset = status["ruleset"]

    bad = client.post("/api/yara/rules", json={"name": "bad", "source": "rule x { condition: nope }"})
    assert bad.status_code == 422 and "syntax" in bad.json()["detail"].lower()
    rule = 'rule Vendor_Update_Host { meta: severity = "warning" title = "Vendor update host" strings: $a = "update.vendor.example" condition: $a }'
    created = client.post("/api/yara/rules", json={"name": "vendor", "source": rule})
    assert created.status_code == 201, created.text
    assert created.json()["rule_names"] == ["Vendor_Update_Host"]
    assert client.post("/api/yara/rules", json={"name": "vendor", "source": rule}).status_code == 409
    new_ruleset = client.get("/api/yara").json()["ruleset"]
    assert new_ruleset != old_ruleset

    # Scan the whole firmware: the firmware image and everything extracted from it.
    response = client.post(f"/api/projects/{project_id}/artifacts/{firmware['id']}/yara", json={"recursive": True})
    assert response.status_code == 202, response.text
    job = wait_for_job(client, response.json()["id"], timeout=120)
    assert job["status"] == "complete", job
    hosts = find(client, project_id, "/etc/hosts")
    found = client.get(f"/api/projects/{project_id}/findings", params={"artifact_id": hosts["id"], "source": "yara"}).json()["items"]
    assert [(f["title"], f["severity"]) for f in found] == [("Vendor update host", "WARNING")]
    assert found[0]["offset"] == b"127.0.0.1 localhost\n10.0.0.5 ".__len__()

    exported = client.get(f"/api/projects/{project_id}/yara/matches", params={"download": True})
    assert exported.headers["content-disposition"].startswith("attachment")
    matches = exported.json()["matches"]
    assert {"FP_Private_Key", "Vendor_Update_Host"} <= {m["rule"] for m in matches}
    assert all(m["artifact"]["path"] and m["strings"] for m in matches)

    # Disabling the rule changes the rule set; scanning one file again drops its match.
    rule_id = created.json()["id"]
    assert client.patch(f"/api/yara/rules/{rule_id}", json={"enabled": False}).json()["enabled"] is False
    response = client.post(f"/api/projects/{project_id}/artifacts/{hosts['id']}/yara", json={})
    assert wait_for_job(client, response.json()["id"])["status"] == "complete"
    assert client.get(f"/api/projects/{project_id}/findings", params={"artifact_id": hosts["id"], "source": "yara"}).json()["total"] == 0
    assert client.delete(f"/api/yara/rules/{rule_id}").status_code == 204
    assert client.delete("/api/yara/rules/builtin_firmware").status_code == 404


def test_global_search(client: TestClient, project) -> None:
    project_id, _ = project

    def search(q: str, **params) -> dict:
        response = client.get(f"/api/projects/{project_id}/search", params={"q": q, **params})
        assert response.status_code == 200, response.text
        return {g["kind"]: g for g in response.json()["groups"]}

    groups = search("telnet")
    assert "finding" in groups and "config" in groups and "endpoint" in groups
    hit = groups["endpoint"]["hits"][0]
    assert hit["text"] == "/goform/telnetEnable" and hit["artifact"]["path"] == "/www" and hit["location"] == {"view": "web", "endpoint": "/goform/telnetEnable"}
    config_hit = next(h for h in groups["config"]["hits"] if h["artifact"]["path"] == "/etc/init.d/rcS")
    assert config_hit["location"] == {"view": "config", "line": 3}
    assert search("httpd")["artifact"]["hits"][0]["artifact"]["path"] == "/bin/httpd"
    assert search("cgi-bin")["path"]["total"] >= 1
    symbols = search("printf", kind=["symbol", "function"])
    assert set(symbols) <= {"symbol", "function"} and symbols
    assert any(h["location"].get("view") in ("code", "elf") for h in symbols["symbol"]["hits"])
    assert search("192.168.1.10")["config"]["hits"][0]["artifact"]["kind"] == "firmware"
    # LIKE wildcards are matched literally.
    assert search("%%") == {}
    assert all("__" in h["text"] for g in search("__").values() for h in g["hits"])
    assert client.get(f"/api/projects/{project_id}/search", params={"q": "a"}).status_code == 422
    if yara_store.available():
        assert search("FP_Private_Key")["yara"]["hits"][0]["artifact"]["path"] == "/etc/ssl/server.key"


def test_artifact_graph(client: TestClient, project) -> None:
    project_id, firmware = project
    overview = client.get(f"/api/projects/{project_id}/graph").json()
    nodes = {n["id"]: n for n in overview["nodes"]}
    assert firmware["id"] in nodes and overview["focus"] is None
    httpd = find(client, project_id, "/bin/httpd")
    libc = find(client, project_id, "/lib/libc-2.31.so")
    assert httpd["id"] in nodes
    edges = {(e["source"], e["target"], e["kind"]) for e in overview["edges"]}
    # The library symlink is followed: httpd depends on the real libc file.
    assert (httpd["id"], libc["id"], "DEPENDS_ON") in edges
    # Every non-root node hangs off something; directories are collapsed into edge labels.
    targets = {t for _, t, k in edges if k == "CONTAINS"}
    assert all(n["id"] in targets for n in overview["nodes"] if n["id"] != firmware["id"])
    # The only directory shown is the web root; the rest are collapsed.
    assert [n["path"] for n in overview["nodes"] if n["artifact_kind"] == "directory"] == ["/www"]
    assert nodes[find(client, project_id, "/www")["id"]]["kind"] == "artifact"

    focus = client.get(f"/api/projects/{project_id}/graph", params={"focus": httpd["id"]}).json()
    kinds = {e["kind"] for e in focus["edges"]}
    assert {"CONTAINS", "DEPENDS_ON", "CONTAINS_FUNCTION", "CALLS"} <= kinds
    functions = [n for n in focus["nodes"] if n["kind"] == "function"]
    assert any(n["label"] == "main" for n in functions) and all(n["address"] is not None for n in functions)
    if yara_store.available():
        key = find(client, project_id, "/etc/ssl/server.key")
        keyed = client.get(f"/api/projects/{project_id}/graph", params={"focus": key["id"]}).json()
        assert ("rule:FP_Private_Key", "MATCHES") in {(e["target"], e["kind"]) for e in keyed["edges"]}
    lib = client.get(f"/api/projects/{project_id}/graph", params={"focus": libc["id"]}).json()
    assert (httpd["id"], libc["id"], "DEPENDS_ON") in {(e["source"], e["target"], e["kind"]) for e in lib["edges"]}, "dependents are shown too"
    assert client.get(f"/api/projects/{project_id}/graph", params={"focus": "art_missing"}).status_code == 404


def test_app_works_without_yara(client: TestClient, monkeypatch) -> None:
    """Spec 22 via the coordinator: the app must work without YARA installed."""
    from app.analysis import registry

    monkeypatch.setattr(registry, "package_version", lambda name: None if name == "yara-python" else "1")
    monkeypatch.setattr(yara_store, "available", lambda: False)
    assert not registry.ANALYZERS["yara"].available()
    project_id = create_project(client)
    upload = client.post(f"/api/projects/{project_id}/firmware?name=router.bin", content=intelligence_firmware())
    wait_for_job(client, upload.json()["job"]["id"])
    wait_for_tool(client, project_id, "discover-firmware")
    plan = wait_for_tool(client, project_id, PLAN_TOOL, timeout=120)
    assert plan["status"] == "complete" and " 0 failed" in plan["output"]
    assert any("YARA is not installed" in line for line in plan["logs"])
    assert client.get("/api/yara").json()["available"] is False
    assert client.post(f"/api/projects/{project_id}/artifacts/{upload.json()['artifact']['id']}/yara", json={}).status_code == 409
    assert client.post("/api/yara/rules", json={"name": "x", "source": "rule x { condition: true }"}).status_code == 503
    page = client.get(f"/api/projects/{project_id}/findings").json()
    assert page["total"] > 0 and "yara" not in page["by_source"]
