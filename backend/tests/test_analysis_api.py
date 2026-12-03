"""Phase 3 through the API: the automatic analysis plan, manual analysis, cache, strings, search, boundaries, annotations."""

import time

import pytest
from fastapi.testclient import TestClient
from firmware_builder import analysis_firmware
from test_api import create_project, wait_for_job

PLAN_TOOL = "analyze-firmware"


def wait_for_tool(client: TestClient, project_id: str, tool: str, timeout: float = 60.0) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        jobs = [j for j in client.get(f"/api/projects/{project_id}/jobs").json() if j["tool"] == tool]
        done = [j for j in jobs if j["status"] in ("complete", "failed")]
        if done and not [j for j in jobs if j["status"] in ("queued", "running")]:
            return max(done, key=lambda j: j["created_at"])
        assert time.monotonic() < deadline, f"{tool} did not finish: {jobs}"
        time.sleep(0.05)


def find(client: TestClient, project_id: str, path: str) -> dict:
    artifacts = client.get(f"/api/projects/{project_id}/artifacts", params={"limit": 1000}).json()
    return next(a for a in artifacts if a["path"] == path)


@pytest.fixture
def analyzed(client: TestClient) -> tuple[str, dict]:
    project_id = create_project(client)
    upload = client.post(f"/api/projects/{project_id}/firmware?name=router.bin", content=analysis_firmware())
    assert upload.status_code == 201, upload.text
    wait_for_job(client, upload.json()["job"]["id"])
    assert wait_for_tool(client, project_id, "discover-firmware")["status"] == "complete"
    plan = wait_for_tool(client, project_id, PLAN_TOOL)
    assert plan["status"] == "complete", plan
    return project_id, upload.json()["artifact"]


def run_analysis(client: TestClient, project_id: str, artifact_id: str, body: dict) -> dict:
    response = client.post(f"/api/projects/{project_id}/artifacts/{artifact_id}/analysis", json=body)
    assert response.status_code == 202, response.text
    return wait_for_job(client, response.json()["id"], timeout=60)


def test_analyzers_declare_capabilities(client: TestClient) -> None:
    analyzers = {a["name"]: a for a in client.get("/api/analyzers").json()}
    assert set(analyzers) == {"binary-metadata", "elf-analyzer", "strings", "entropy", "sqlite-viewer", "disassembly", "ghidra", "yara", "config-analyzer", "web-analyzer", "component-scan"}
    elf = analyzers["elf-analyzer"]
    assert elf["supports"] == ["ELF"] and "Dependencies" in elf["produces"] and elf["available"]
    assert "lief" in elf["tool_version"] and "pyelftools" in elf["tool_version"]
    assert analyzers["entropy"]["config"][0] == {
        "name": "window", "kind": "int", "default": 4096, "minimum": 64, "maximum": 16 << 20, "choices": [],
        "description": "Window size in bytes. Grows automatically past 4096 points.",
    }  # fmt: skip
    tools = {t["id"]: t for t in client.get("/api/tools").json()}
    assert tools["lief"]["installed"] and tools["pyelftools"]["installed"]


def test_automatic_plan_after_discovery(client: TestClient, analyzed) -> None:
    project_id, firmware = analyzed
    plan = wait_for_tool(client, project_id, PLAN_TOOL)
    # Two identical httpd copies share one cache entry: the ELF analyzer runs once for both.
    assert "failed" in plan["output"] and " 0 failed" in plan["output"], plan["output"]

    root = client.get(f"/api/projects/{project_id}/artifacts/{firmware['id']}/analysis").json()
    names = {r["analyzer"]: r for r in root["results"]}
    # Phase 5 adds YARA (when installed) and the configuration scan of the image.
    assert set(names) - {"yara"} == {"binary-metadata", "entropy", "strings", "config-analyzer"}
    meta = names["binary-metadata"]
    assert meta["status"] == "complete" and meta["input_sha256"] == client.get(f"/api/projects/{project_id}/artifacts/{firmware['id']}").json()["artifact"]["hashes"]["sha256"]
    assert meta["output_hash"] and meta["tool_version"].startswith("numpy") and meta["stale"] is False
    assert {a["name"] for a in root["applicable"]} == {"binary-metadata", "entropy", "strings", "disassembly", "ghidra", "yara", "config-analyzer", "component-scan"}

    httpd = find(client, project_id, "/bin/httpd")
    copy = find(client, project_id, "/bin/httpd-copy")
    assert httpd["architecture"] == "ARM LE"
    a = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/analysis/elf-analyzer").json()
    b = client.get(f"/api/projects/{project_id}/artifacts/{copy['id']}/analysis/elf-analyzer").json()
    assert a["result"]["cache_key"] == b["result"]["cache_key"]
    # One sandbox run produced both rows: same output, same timing.
    assert a["result"]["output_hash"] == b["result"]["output_hash"]
    assert (a["result"]["started_at"], a["result"]["ended_at"]) == (b["result"]["started_at"], b["result"]["ended_at"])

    elf = a["data"]
    assert elf["architecture"] == "ARM LE" and elf["bits"] == 32 and elf["endianness"] == "little"
    assert elf["abi"]["name"] == "EABI5" and elf["abi"]["float"].startswith("hard")
    assert elf["type"] == "DYN" and elf["kind"] == "position-independent executable"
    assert elf["stripped"] is True
    assert "libc.so.6" in elf["dependencies"]
    assert elf["interpreter"] == "/lib/ld-linux-armhf.so.3"
    assert {"system", "puts", "snprintf"} & {i["name"] for i in elf["imports"]} or any("chk" in i["name"] for i in elf["imports"])
    assert elf["security"]["nx"] is True and elf["security"]["pie"] is True and elf["security"]["relro"] == "full"
    assert elf["security"]["canary"] is True
    assert elf["entry_point"].startswith("0x") and elf["sections"] and elf["segments"] and elf["relocations"]

    lib = find(client, project_id, "/lib/libcfg.so.1")
    assert lib["architecture"] == "MIPS BE"
    data = client.get(f"/api/projects/{project_id}/artifacts/{lib['id']}/analysis/elf-analyzer").json()["data"]
    assert data["abi"]["name"] == "o32" and data["soname"] == "libcfg.so.1" and data["stripped"] is False
    assert {"cfg_get", "cfg_set"} <= {e["name"] for e in data["exports"]}
    assert any(s["name"] == "counter" for s in data["symbols"])

    rows = client.get(f"/api/projects/{project_id}/analysis", params={"analyzer": "elf-analyzer"}).json()
    assert {r["artifact"]["path"] for r in rows} == {"/bin/httpd", "/bin/httpd-copy", "/lib/libcfg.so.1"}
    assert {r["result"]["summary"]["architecture"] for r in rows} == {"ARM LE", "MIPS BE"}


def test_strings_findings_and_paging(client: TestClient, analyzed) -> None:
    project_id, _ = analyzed
    httpd = find(client, project_id, "/bin/httpd")
    job = run_analysis(client, project_id, httpd["id"], {"analyzers": ["strings"]})
    assert job["status"] == "complete", job
    detail = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/analysis/strings").json()
    data = detail["data"]
    assert "strings" not in data  # paged separately
    findings = {(f["category"], f["value"]) for f in data["findings"]}
    assert ("url", "http://192.168.1.1/cgi-bin/login") in findings
    assert ("password", "password=admin123") in findings
    assert ("version", "Version: 3.7.12") in findings
    assert ("command", "telnetd -l /bin/sh -p 2323") in findings
    assert data["findings"][0]["severity"] == "warning"

    page = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/strings", params={"category": "url"}).json()
    assert page["matched"] == 1 and page["items"][0]["value"] == "http://192.168.1.1/cgi-bin/login"
    assert page["items"][0]["section"] == ".rodata"
    search = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/strings", params={"q": "TELNETD", "limit": 1}).json()
    assert search["matched"] == 1
    paged = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/strings", params={"offset": 2, "limit": 3}).json()
    assert paged["offset"] == 2 and len(paged["items"]) == 3 and paged["matched"] == paged["stored"]

    passwd = find(client, project_id, "/etc/passwd")
    run_analysis(client, project_id, passwd["id"], {"analyzers": ["strings"]})
    found = client.get(f"/api/projects/{project_id}/artifacts/{passwd['id']}/analysis/strings").json()["data"]["findings"]
    assert {"username", "password"} <= {f["category"] for f in found}


def test_entropy_window_and_cache(client: TestClient, analyzed) -> None:
    project_id, firmware = analyzed
    base = f"/api/projects/{project_id}/artifacts/{firmware['id']}"
    first = client.get(f"{base}/analysis/entropy").json()
    data = first["data"]
    assert data["window"] == 4096 and data["requested_window"] == 4096
    assert len(data["points"]) == -(-data["size"] // 4096)
    assert all(0 <= p <= 1 for p in data["points"])
    classes = {r["class"] for r in data["regions"]}
    assert "empty" in classes  # erased-flash padding
    assert data["regions"][0]["offset"] == 0
    assert sum(r["size"] for r in data["regions"]) == data["size"]

    job = run_analysis(client, project_id, firmware["id"], {"analyzers": ["entropy"], "config": {"entropy": {"window": 256}}})
    assert job["status"] == "complete"
    small = client.get(f"{base}/analysis/entropy").json()
    assert small["data"]["window"] == 256 and small["result"]["config"] == {"window": 256} and small["result"]["cached"] is False
    # Back to the default: served from the cache, not recomputed.
    run_analysis(client, project_id, firmware["id"], {"analyzers": ["entropy"], "config": {"entropy": {"window": 4096}}})
    again = client.get(f"{base}/analysis/entropy").json()
    assert again["result"]["cached"] is True and again["result"]["cache_key"] == first["result"]["cache_key"]
    # force re-runs even when cached.
    run_analysis(client, project_id, firmware["id"], {"analyzers": ["entropy"], "force": True})
    assert client.get(f"{base}/analysis/entropy").json()["result"]["cached"] is False


def test_manual_analysis_validation(client: TestClient, analyzed) -> None:
    project_id, firmware = analyzed
    url = f"/api/projects/{project_id}/artifacts/{firmware['id']}/analysis"
    assert client.post(url, json={"analyzers": ["nope"]}).status_code == 422
    assert client.post(url, json={"analyzers": ["elf-analyzer"]}).status_code == 422  # firmware is not ELF
    assert client.post(url, json={"analyzers": ["entropy"], "config": {"entropy": {"window": 1}}}).status_code == 422
    assert client.post(url, json={"analyzers": ["entropy"], "config": {"entropy": {"bogus": 1}}}).status_code == 422
    assert client.post(url, json={"analyzers": ["entropy"], "config": {"strings": {}}}).status_code == 422
    assert client.post(url, json={"analyzers": []}).status_code == 422
    directory = find(client, project_id, "/bin")
    assert client.post(f"/api/projects/{project_id}/artifacts/{directory['id']}/analysis", json={"analyzers": ["entropy"]}).status_code == 409
    assert client.get(f"/api/projects/{project_id}/artifacts/{directory['id']}/analysis/entropy").status_code == 404


def test_metadata_sqlite_and_image(client: TestClient, analyzed) -> None:
    project_id, _ = analyzed
    db = find(client, project_id, "/etc/config.db")
    assert db["file_type"] == "DATABASE"
    applicable = {a["name"] for a in client.get(f"/api/projects/{project_id}/artifacts/{db['id']}/analysis").json()["applicable"]}
    assert "sqlite-viewer" in applicable and "elf-analyzer" not in applicable
    job = run_analysis(client, project_id, db["id"], {"analyzers": ["sqlite-viewer", "binary-metadata"]})
    assert job["status"] == "complete", job
    sqlite = client.get(f"/api/projects/{project_id}/artifacts/{db['id']}/analysis/sqlite-viewer").json()["data"]
    users = next(t for t in sqlite["tables"] if t["name"] == "users")
    assert users["row_count"] == 2 and [c["name"] for c in users["columns"]] == ["id", "name", "password", "avatar"]
    assert users["rows"][0][:3] == [1, "admin", "admin123"] and users["rows"][0][3]["hex"] == "89504e47"
    assert {o["type"] for o in sqlite["objects"]} == {"table", "view"}
    assert all(t["name"] != "admins" for t in sqlite["tables"])  # views are listed, never run
    meta = client.get(f"/api/projects/{project_id}/artifacts/{db['id']}/analysis/binary-metadata").json()["data"]
    assert meta["sqlite"]["page_size"] > 0

    png = find(client, project_id, "/www/logo.png")
    run_analysis(client, project_id, png["id"], {"analyzers": ["binary-metadata"]})
    meta = client.get(f"/api/projects/{project_id}/artifacts/{png['id']}/analysis/binary-metadata").json()["data"]
    assert meta["image"] == {"format": "PNG", "width": 3, "height": 2, "bit_depth": 8, "color_type": 2}
    assert meta["magic"].startswith("89 50 4e 47")


def test_hex_search_and_boundaries(client: TestClient, analyzed) -> None:
    project_id, firmware = analyzed
    base = f"/api/projects/{project_id}/artifacts/{firmware['id']}"
    hit = client.get(f"{base}/search", params={"pattern": "27 05 19 56", "mode": "hex"}).json()
    assert hit["matches"][0] == 0 and hit["pattern_hex"] == "27 05 19 56"
    ff = client.get(f"{base}/search", params={"pattern": "ffffffff", "limit": 5}).json()
    assert len(ff["matches"]) == 5 and ff["truncated"] and ff["next_start"] == ff["matches"][-1] + 1
    more = client.get(f"{base}/search", params={"pattern": "ffffffff", "limit": 5, "start": ff["next_start"]}).json()
    assert more["matches"][0] == ff["next_start"]
    assert client.get(f"{base}/search", params={"pattern": "zz", "mode": "hex"}).status_code == 422
    assert client.get(f"{base}/search", params={"pattern": "abc", "mode": "regex"}).status_code == 422

    httpd = find(client, project_id, "/bin/httpd")
    text = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/search", params={"pattern": "TELNETD", "mode": "text-i"}).json()
    assert len(text["matches"]) == 1
    exact = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/search", params={"pattern": "TELNETD", "mode": "text"}).json()
    assert exact["matches"] == []

    bounds = client.get(f"{base}/boundaries").json()
    assert any(b["source"] == "layout" and b["offset"] == 0 for b in bounds)
    assert any(b["source"] == "artifact" and b["artifact_id"] for b in bounds)
    elf_bounds = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/boundaries").json()
    assert any(b["source"] == "elf" and b["label"] == ".text" for b in elf_bounds)


def test_annotations_crud(client: TestClient, analyzed) -> None:
    project_id, firmware = analyzed
    base = f"/api/projects/{project_id}/artifacts/{firmware['id']}/annotations"
    created = client.post(base, json={"offset": 0, "length": 64, "label": "uImage header", "kind": "annotation", "note": "CRC checked", "color": "information"})
    assert created.status_code == 201, created.text
    note = created.json()
    client.post(base, json={"offset": 0x4000, "label": "rootfs"})
    listed = client.get(base).json()
    assert [n["label"] for n in listed] == ["uImage header", "rootfs"] and listed[1]["kind"] == "bookmark"
    patched = client.patch(f"/api/projects/{project_id}/annotations/{note['id']}", json={"label": "Header", "note": "edited"}).json()
    assert patched["label"] == "Header" and patched["note"] == "edited" and patched["updated_at"] >= note["updated_at"]
    assert client.post(base, json={"offset": 1 << 40, "label": "past the end"}).status_code == 422
    assert client.post(base, json={"offset": 0, "label": ""}).status_code == 422
    assert client.post(base, json={"offset": 0, "label": "x", "color": "javascript:alert(1)"}).status_code == 422
    assert client.delete(f"/api/projects/{project_id}/annotations/{note['id']}").status_code == 204
    assert [n["label"] for n in client.get(base).json()] == ["rootfs"]
    other = create_project(client, "other")
    assert client.delete(f"/api/projects/{other}/annotations/{listed[1]['id']}").status_code == 404
