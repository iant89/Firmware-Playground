"""Phase 6: binary, function, filesystem and analysis comparison, and the comparison API."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from firmware_builder import comparison_firmware
from test_analysis_api import PLAN_TOOL, wait_for_tool
from test_api import create_project, wait_for_job

from app.analysis.code import analyze_code
from app.compare.binary import Chunking, diff_files
from app.compare.filesystem import Node, Tree, diff_trees
from app.compare.functions import diff_functions, fingerprint_functions, generic_name

ELF = Path(__file__).parent / "fixtures" / "elf"


# --- Binary diff ---------------------------------------------------------------------------------


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def changed(result: dict) -> list[list]:
    return [r for r in result["regions"] if r[0] != "equal"]


def test_binary_diff_finds_insertions_deletions_and_replacements(tmp_path: Path) -> None:
    rnd = os.urandom(600_000)
    a = rnd[:200_000] + b"\xff" * 50_000 + rnd[200_000:]
    b = bytearray(rnd[:100_000] + b"NEW" * 500 + rnd[100_000:200_000] + b"\xff" * 60_000 + rnd[200_000:500_000] + rnd[520_000:])
    b[450_000:450_004] = b"ABCD"
    result = diff_files(write(tmp_path, "a", a), other_sha256="x", other=str(write(tmp_path, "b", bytes(b))))
    regions = changed(result)
    # An insertion shifts everything after it, but only the inserted bytes are reported.
    assert ["insert", 100_000, 0, 100_000, 1500] in regions
    # Padding that grew is an insertion of the extra bytes, not a rewrite.
    assert any(r[0] == "insert" and r[4] == 10_000 for r in regions)
    assert any(r[0] == "delete" and r[2] == 20_000 for r in regions)
    # A small overwrite is narrowed to the exact bytes.
    assert any(r[0] == "replace" and r[2] == 4 and r[4] == 4 for r in regions)
    assert result["stats"]["equal_bytes"] + sum(r[2] for r in regions) == len(a)
    assert 0.9 < result["stats"]["similarity"] < 1.0


def test_binary_diff_identical_text_and_empty(tmp_path: Path) -> None:
    same = diff_files(write(tmp_path, "s", b"abc" * 1000), other_sha256="x", other=str(tmp_path / "s"))
    assert same["identical"] and not changed(same) and same["stats"]["similarity"] == 1.0
    text = diff_files(write(tmp_path, "t1", b"a\nb\nc\n"), other_sha256="x", other=str(write(tmp_path, "t2", b"a\nB\nc\nd\n")))
    assert text["text"]["lines"] == ["@@ -1,3 +1,4 @@", " a", "-b", "+B", " c", "+d"]
    assert text["text"]["added"] == 2 and text["text"]["removed"] == 1
    empty = diff_files(write(tmp_path, "e", b""), other_sha256="x", other=str(write(tmp_path, "f", b"data")))
    assert changed(empty) == [["insert", 0, 0, 0, 4]]
    binary = diff_files(write(tmp_path, "b1", b"\0\1\2" * 10), other_sha256="x", other=str(write(tmp_path, "b2", b"\0\1\3" * 10)))
    assert binary["text"] is None


def test_chunking_scales_with_size() -> None:
    small, large = Chunking.for_size(1 << 20), Chunking.for_size(1 << 30)
    assert small.avg_bits == 11 and large.avg_bits > small.avg_bits and large.max_size > large.min_size


# --- Function diff -------------------------------------------------------------------------------


def fingerprints(tmp_path: Path, name: str) -> Path:
    code = tmp_path / f"{name}.code.json"
    code.write_text(json.dumps(analyze_code(ELF / name)))
    out = tmp_path / f"{name}.fp.json"
    out.write_text(json.dumps(fingerprint_functions(ELF / name, code_key="k", code_result=str(code))))
    return out


def by_status(result: dict) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for f in result["functions"]:
        name = (f["b"] or f["a"])["name"]
        out.setdefault(f["status"], set()).add(name)
    return out


def test_function_diff_with_symbols(tmp_path: Path) -> None:
    result = diff_functions(fingerprints(tmp_path, "httpd-x86_64"), other=str(fingerprints(tmp_path, "httpd2-x86_64")), a="a", b="b")
    groups = by_status(result)
    assert groups["modified"] == {"check_login", "main"}
    assert groups["added"] == {"reset_password", "strncmp@plt"}
    assert "removed" not in groups
    # Everything else only moved: unchanged once addresses are masked.
    assert {"_start", "frame_dummy", "system@plt"} <= groups["unchanged"]
    check = next(f for f in result["functions"] if (f["a"] or {}).get("name") == "check_login")
    assert check["changes"]["calls_added"] == ["strncmp@plt"] and check["relocated"]
    assert "S3cure!admin" in check["changes"]["strings_added"] and "admin123" in check["changes"]["strings_removed"]
    reverse = diff_functions(fingerprints(tmp_path, "httpd2-x86_64"), other=str(fingerprints(tmp_path, "httpd-x86_64")), a="b", b="a")
    assert by_status(reverse)["removed"] == {"reset_password", "strncmp@plt"}


def test_function_diff_stripped_uses_hashes_and_call_graph(tmp_path: Path) -> None:
    result = diff_functions(fingerprints(tmp_path, "httpd-x86_64-stripped"), other=str(fingerprints(tmp_path, "httpd2-x86_64-stripped")), a="a", b="b")
    modified = [f for f in result["functions"] if f["status"] == "modified"]
    # check_login has no name in either binary; main's call to it pairs them up.
    assert {(f["a"]["name"], f["b"]["name"], f["match"]) for f in modified} >= {("sub_1280", "sub_12b0", "callgraph")}
    assert any(f["b"]["name"] == "main" for f in modified)
    added = {f["b"]["name"] for f in result["functions"] if f["status"] == "added"}
    assert "sub_1370" in added  # reset_password
    assert result["counts"]["removed"] == 0


def test_function_diff_identical_and_cross_architecture(tmp_path: Path) -> None:
    same = diff_functions(fingerprints(tmp_path, "httpd-x86_64"), other=str(fingerprints(tmp_path, "httpd-x86_64")), a="a", b="a")
    assert same["counts"]["unchanged"] == same["counts"]["a"] and not any(f["relocated"] for f in same["functions"])
    cross = diff_functions(fingerprints(tmp_path, "httpd-arm"), other=str(fingerprints(tmp_path, "httpd-x86_64")), a="a", b="b")
    assert any("different architectures" in n for n in cross["notes"])


def test_generic_names() -> None:
    assert generic_name("sub_401000") and generic_name("FUN_00401000") and generic_name("entry") and generic_name(None)
    assert not generic_name("main") and not generic_name("system@plt")


def test_capstone_finds_tail_called_and_stripped_functions() -> None:
    names = {f["name"] for f in analyze_code(ELF / "httpd2-x86_64")["functions"]}
    # reset_password follows a call to __stack_chk_fail; system@plt is only reached by a tail call.
    assert {"reset_password", "system@plt"} <= names
    stripped = {f["name"]: f["source"] for f in analyze_code(ELF / "httpd2-x86_64-stripped")["functions"]}
    assert stripped.get("main") == "main"


# --- Filesystem diff ---------------------------------------------------------------------------------


def node(id: str, parent: str | None, kind: str, name: str, path: str, sha: str | None = None, ftype: str | None = None, **details) -> Node:
    return Node(id, parent, kind, name, path, ftype, sha, 10 if sha else None, None, details)


def test_filesystem_diff_statuses() -> None:
    a = Tree.build([
        node("a0", None, "firmware", "v1.bin", "/v1.bin", "f1", "FIRMWARE"),
        node("a1", "a0", "carved", "v1.bin@0x4000.gzip", "/v1.bin@0x4000.gzip", "g1", "COMPRESSED"),
        node("a2", "a1", "stream", "v1.bin@0x4000.gzip.decompressed", "/x", "t1", "ARCHIVE"),
        node("a3", "a2", "directory", "etc", "/etc"),
        node("a4", "a3", "file", "passwd", "/etc/passwd", "p1", "CONFIGURATION", mode=0o644),
        node("a5", "a3", "file", "old", "/etc/old", "o1", "TEXT"),
        node("a6", "a3", "file", "logo", "/etc/logo", "l1", "IMAGE"),
        node("a7", "a3", "file", "same", "/etc/same", "s1", "TEXT", mode=0o644),
        node("a8", "a3", "symlink", "lnk", "/etc/lnk", None, "SYMLINK", link_target="a"),
    ], "a0")  # fmt: skip
    b = Tree.build([
        node("b0", None, "firmware", "v2.bin", "/v2.bin", "f2", "FIRMWARE"),
        node("b1", "b0", "carved", "v2.bin@0x5000.gzip", "/v2.bin@0x5000.gzip", "g2", "COMPRESSED"),
        node("b2", "b1", "stream", "v2.bin@0x5000.gzip.decompressed", "/x", "t2", "ARCHIVE"),
        node("b3", "b2", "directory", "etc", "/etc"),
        node("b4", "b3", "file", "passwd", "/etc/passwd", "p2", "CONFIGURATION", mode=0o644),
        node("b5", "b3", "file", "new", "/etc/new", "n1", "TEXT"),
        node("b6", "b3", "directory", "img", "/etc/img"),
        node("b7", "b6", "file", "logo", "/etc/img/logo", "l1", "IMAGE"),
        node("b8", "b3", "file", "same", "/etc/same", "s1", "TEXT", mode=0o755),
        node("b9", "b3", "symlink", "lnk", "/etc/lnk", None, "SYMLINK", link_target="b"),
    ], "b0")  # fmt: skip
    result = diff_trees(a, b)
    status = {(e["container"], e["path"]): e for e in result["entries"]}
    inner = "gzip › gzip.decompressed"
    # The gzip region moved from 0x4000 to 0x5000 and the image was renamed; it still pairs up.
    assert status[("", "/v2.bin@0x5000.gzip")]["status"] == "modified" and status[("", "/v2.bin@0x5000.gzip")]["a_id"] == "a1"
    assert status[(inner, "/etc/passwd")]["status"] == "modified" and status[(inner, "/etc/passwd")]["changes"] == ["content"]
    assert status[(inner, "/etc/new")]["status"] == "added"
    assert status[(inner, "/etc/old")]["status"] == "removed"
    moved = status[(inner, "/etc/img/logo")]
    assert moved["status"] == "moved" and moved["from_path"] == "/etc/logo" and (inner, "/etc/logo") not in status
    assert status[(inner, "/etc/same")]["status"] == "metadata" and status[(inner, "/etc/same")]["mode_b"] == 0o755
    assert status[(inner, "/etc/lnk")]["status"] == "modified" and status[(inner, "/etc/lnk")]["link_b"] == "b"
    assert status[(inner, "/etc/img")]["status"] == "added"
    assert result["files"] == {"added": 1, "removed": 1, "modified": 2}


def test_filesystem_diff_unmatched_container_lists_its_files() -> None:
    a = Tree.build([node("a0", None, "firmware", "v1.bin", "/v1.bin", "f1")], "a0")
    b = Tree.build([
        node("b0", None, "firmware", "v2.bin", "/v2.bin", "f2"),
        node("b1", "b0", "carved", "v2.bin@0x0.squashfs", "/s", "q", "FILESYSTEM"),
        node("b2", "b1", "file", "busybox", "/bin/busybox", "bb", "ELF"),
    ], "b0")  # fmt: skip
    result = diff_trees(a, b)
    assert [(e["status"], e["path"], e["container"]) for e in result["entries"]] == [("added", "/s", ""), ("added", "/bin/busybox", "squashfs")]


# --- Through the API -----------------------------------------------------------------------------------


def upload(client: TestClient, name: str, data: bytes) -> str:
    project_id = create_project(client, name)
    response = client.post(f"/api/projects/{project_id}/firmware?name={name}.bin", content=data)
    assert response.status_code == 201, response.text
    wait_for_job(client, response.json()["job"]["id"])
    assert wait_for_tool(client, project_id, "discover-firmware")["status"] == "complete"
    assert wait_for_tool(client, project_id, PLAN_TOOL, timeout=120)["status"] == "complete"
    return project_id


@pytest.fixture
def compared(client: TestClient) -> tuple[str, str, dict]:
    base = upload(client, "router-v1", comparison_firmware(1))
    target = upload(client, "router-v2", comparison_firmware(2))
    response = client.post("/api/comparisons", json={"base_project_id": base, "target_project_id": target})
    assert response.status_code == 202, response.text
    job = wait_for_job(client, response.json()["job"]["id"], timeout=120)
    assert job["status"] == "complete", job
    return base, target, response.json()["comparison"]


def test_comparison_end_to_end(client: TestClient, compared) -> None:
    base, target, created = compared
    cid = created["id"]
    assert created["name"] == "router-v1 → router-v2"
    row = client.get(f"/api/comparisons/{cid}").json()
    assert row["status"] == "complete" and not row["stale"] and not row["cached"] and row["inputs_digest"]
    s = row["summary"]
    assert s["files_added"] == 1 and s["files_removed"] == 1 and s["files_moved"] == 1
    assert s["binaries_compared"] == 2 and s["functions_modified"] >= 3 and s["functions_added"] >= 3
    assert 0 < s["similarity"] < 1

    overview = client.get(f"/api/comparisons/{cid}/overview").json()
    assert overview["firmware"]["hashes"]["sha256"]["changed"] and overview["firmware"]["binary"]["summary"]["changed_regions"] > 0
    assert {r["status"] for r in overview["firmware"]["layout"]["structures"]} <= {"unchanged", "moved", "resized", "added", "removed"}

    files = client.get(f"/api/comparisons/{cid}/files", params={"include_directories": False}).json()
    by_path = {f["path"]: f for f in files["items"]}
    assert by_path["/usr/bin/new_service"]["status"] == "added"
    assert by_path["/usr/bin/old_service"]["status"] == "removed"
    assert by_path["/www/img/logo.png"]["status"] == "moved" and by_path["/www/img/logo.png"]["from_path"] == "/www/logo.png"
    httpd = by_path["/usr/sbin/httpd"]
    assert httpd["status"] == "modified" and httpd["pair"]["status"] == "complete"
    assert "/lib/libcfg.so.1" not in by_path  # unchanged entries are left out by default
    unchanged = client.get(f"/api/comparisons/{cid}/files", params={"status": "unchanged", "q": "libcfg"}).json()
    assert [f["path"] for f in unchanged["items"]] == ["/lib/libcfg.so.1"]
    assert client.get(f"/api/comparisons/{cid}/files", params={"status": "bogus"}).status_code == 422

    functions = client.get(f"/api/comparisons/{cid}/functions").json()
    assert {b["path"] for b in functions["binaries"]} == {"/usr/sbin/httpd", "/usr/sbin/stripped"}
    diff = client.get(f"/api/comparisons/{cid}/functions/diff", params={"a": httpd["a_id"], "b": httpd["b_id"], "status": "modified,added"}).json()
    assert {(f["b"] or {}).get("name") for f in diff["items"]} == {"check_login", "main", "reset_password", "strncmp@plt"}
    assert diff["counts"]["provider"] == "disassembly"

    regions = client.get(f"/api/comparisons/{cid}/regions").json()
    assert regions["total"] > 0 and all(r["op"] != "equal" for r in regions["items"])

    strings = client.get(f"/api/comparisons/{cid}/strings", params={"change": "added", "q": "3.8"}).json()
    assert strings["counts"]["available"] is not False

    analysis = client.get(f"/api/comparisons/{cid}/analysis").json()
    config = {c["path"]: c for c in analysis["config"]}
    assert any(ch["key"] == "bootdelay" and ch["a"] == "3" and ch["b"] == "0" for ch in config["<firmware>"]["changed"])
    wireless = config["/etc/config/wireless"]
    assert any(ch["b"] == "An0ther-Secret!" for ch in wireless["changed"])
    elf = {e["path"]: e for e in analysis["elf"]}
    assert "strncmp" in elf["/usr/sbin/httpd"]["imports_added"]

    new = client.get(f"/api/comparisons/{cid}/findings", params={"change": "new"}).json()
    resolved = client.get(f"/api/comparisons/{cid}/findings", params={"change": "resolved"}).json()
    assert any(f["path"] == "/etc/init.d/rcS" and "telnet" in f["title"].lower() for f in resolved["items"])
    assert new["counts"]["new_count"] == new["total"]

    # Running again with nothing changed reuses the stored result.
    again = client.post(f"/api/comparisons/{cid}/run", json={})
    assert again.status_code == 202
    assert wait_for_job(client, again.json()["job"]["id"], timeout=60)["status"] == "complete"
    rerun = client.get(f"/api/comparisons/{cid}").json()
    # A fast (reused) run must not be left "queued" by the enqueue path writing after the handler finished.
    assert rerun["cached"] is True and rerun["status"] == "complete" and rerun["job_id"] == again.json()["job"]["id"]
    assert client.get("/api/comparisons", params={"project_id": base}).json()[0]["id"] == cid
    # Comparisons do not change the analysis status of the target firmware.
    firmware = client.get(f"/api/projects/{target}").json()["firmware_artifact_id"]
    assert client.get(f"/api/projects/{target}/artifacts/{firmware}").json()["artifact"]["analysis_status"] != "failed"


def test_file_pair_on_demand(client: TestClient, compared) -> None:
    _, _, created = compared
    cid = created["id"]
    files = client.get(f"/api/comparisons/{cid}/files", params={"include_directories": False}).json()["items"]
    by_path = {f["path"]: f for f in files}
    rcs = by_path["/etc/init.d/rcS"]
    started = client.post(f"/api/comparisons/{cid}/pairs", json={"a_id": rcs["a_id"], "b_id": rcs["b_id"]})
    assert started.status_code == 202 and started.json()["status"] == "queued"
    assert wait_for_job(client, started.json()["job_id"], timeout=60)["status"] == "complete"
    pair = client.get(f"/api/comparisons/{cid}/pairs/{rcs['a_id']}/{rcs['b_id']}").json()
    assert pair["status"] == "complete" and pair["binary"]["text"]["removed"] == 1
    assert "+/usr/bin/new_service --daemon &" in pair["binary"]["text"]["lines"]
    # Asking again returns the stored result without a job.
    again = client.post(f"/api/comparisons/{cid}/pairs", json={"a_id": rcs["a_id"], "b_id": rcs["b_id"]}).json()
    assert again["status"] == "complete" and again["job_id"] == pair["job_id"]

    # Any file of the base project against any file of the target: the stripped and unstripped web servers.
    a_id, b_id = by_path["/usr/sbin/stripped"]["a_id"], by_path["/usr/sbin/httpd"]["b_id"]
    job = client.post(f"/api/comparisons/{cid}/pairs", json={"a_id": a_id, "b_id": b_id}).json()
    assert wait_for_job(client, job["job_id"], timeout=60)["status"] == "complete"
    pair = client.get(f"/api/comparisons/{cid}/pairs/{a_id}/{b_id}").json()
    assert pair["functions"]["counts"]["b"] > 0 and pair["binary"]["regions_total"] > 0
    assert any(b.get("on_demand") for b in client.get(f"/api/comparisons/{cid}/functions").json()["binaries"])
    # Files must come from the right projects.
    wrong = client.post(f"/api/comparisons/{cid}/pairs", json={"a_id": b_id, "b_id": a_id})
    assert wrong.status_code == 404


def test_comparison_validation(client: TestClient) -> None:
    empty = create_project(client, "empty")
    other = create_project(client, "other")
    assert client.post("/api/comparisons", json={"base_project_id": empty, "target_project_id": empty}).status_code == 422
    assert client.post("/api/comparisons", json={"base_project_id": empty, "target_project_id": other}).status_code == 409
    assert client.post("/api/comparisons", json={"base_project_id": "nope", "target_project_id": other}).status_code == 404
    assert client.get("/api/comparisons/cmp_missing").status_code == 404


def test_comparison_delete_and_stale(client: TestClient, compared) -> None:
    base, _, created = compared
    cid = created["id"]
    # New analysis in either project marks the comparison stale.
    firmware = client.get(f"/api/projects/{base}").json()["firmware_artifact_id"]
    run = client.post(f"/api/projects/{base}/artifacts/{firmware}/analysis", json={"analyzers": ["entropy"], "config": {"entropy": {"window": 1024}}})
    assert run.status_code == 202, run.text
    wait_for_job(client, run.json()["id"], timeout=60)
    assert client.get(f"/api/comparisons/{cid}").json()["stale"] is True
    assert client.delete(f"/api/comparisons/{cid}").status_code == 204
    assert client.get(f"/api/comparisons/{cid}").status_code == 404
