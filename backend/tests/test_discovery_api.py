"""Discovery through the API: upload, automatic discovery, the artifact tree and provenance."""

import hashlib
import time

import pytest
from fastapi.testclient import TestClient
from firmware_builder import router_firmware
from test_api import create_project, wait_for_job

from app.config import Settings
from app.main import create_app


def wait_for_discovery(client: TestClient, project_id: str, timeout: float = 30.0) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        jobs = [j for j in client.get(f"/api/projects/{project_id}/jobs").json() if j["tool"] == "discover-firmware"]
        done = [j for j in jobs if j["status"] in ("complete", "failed")]
        if done and not [j for j in jobs if j["status"] in ("queued", "running")]:
            return max(done, key=lambda j: j["created_at"])
        assert time.monotonic() < deadline, f"discovery did not finish: {jobs}"
        time.sleep(0.05)


@pytest.fixture
def discovered(client: TestClient) -> tuple[str, dict]:
    project_id = create_project(client)
    upload = client.post(f"/api/projects/{project_id}/firmware?name=router.bin", content=router_firmware())
    assert upload.status_code == 201, upload.text
    wait_for_job(client, upload.json()["job"]["id"])
    job = wait_for_discovery(client, project_id)
    assert job["status"] == "complete", job
    return project_id, upload.json()["artifact"]


def test_upload_runs_discovery_automatically(client: TestClient, discovered) -> None:
    project_id, firmware = discovered
    job = wait_for_discovery(client, project_id)
    assert job["params"]["max_depth"] == 8
    assert "detected U-Boot uImage, SquashFS, Linux kernel" in job["output"]
    assert any("Binwalk not installed" in line for line in job["logs"])

    detail = client.get(f"/api/projects/{project_id}/artifacts/{firmware['id']}").json()
    root = detail["artifact"]
    assert root["path"] == "/router.bin" and root["file_type"] == "FIRMWARE"
    assert root["architecture"] == "MIPS BE"
    assert root["detection"] == "U-Boot uImage, SquashFS, Linux kernel"
    assert root["details"]["summary"]["artifacts"] == 21
    assert root["child_count"] == 2
    assert detail["ancestors"] == []


def test_filesystem_explorer_endpoints(client: TestClient, discovered) -> None:
    project_id, _ = discovered
    roots = client.get(f"/api/projects/{project_id}/filesystem").json()
    squash = next(r for r in roots if r["file_type"] == "FILESYSTEM")
    assert squash["detection"].startswith("SquashFS filesystem")
    assert squash["child_count"] == 5

    top = client.get(f"/api/projects/{project_id}/artifacts/{squash['id']}/children").json()
    assert [c["name"] for c in top] == ["bin", "etc", "opt", "usr", "www"]
    assert all(c["kind"] == "directory" and c["child_count"] > 0 for c in top)
    bin_dir = top[0]
    children = client.get(f"/api/projects/{project_id}/artifacts/{bin_dir['id']}/children").json()
    names = {c["name"]: c for c in children}
    assert names["busybox"]["file_type"] == "ELF" and names["busybox"]["has_content"] is True
    assert names["sh"]["kind"] == "symlink" and names["sh"]["details"]["link_target"] == "busybox"

    detail = client.get(f"/api/projects/{project_id}/artifacts/{names['busybox']['id']}").json()
    assert [a["name"] for a in detail["ancestors"]] == ["router.bin", "router.bin@0x10000.squashfs", "bin"]
    assert detail["extraction"]["tool"] == "PySquashfsImage"
    assert detail["extraction"]["source_offset"] == 0
    kinds = {(r["kind"], r["source"]["name"], r["target"]["name"]) for r in detail["relationships"]}
    assert ("CONTAINS", "bin", "busybox") in kinds
    assert ("EXTRACTED_FROM", "busybox", "router.bin@0x10000.squashfs") in kinds
    assert ("REFERENCES", "sh", "busybox") in kinds


def test_content_endpoint(client: TestClient, discovered) -> None:
    project_id, firmware = discovered
    response = client.get(f"/api/projects/{project_id}/artifacts/{firmware['id']}/content?offset={0x10000}&length=4")
    assert response.status_code == 200
    assert response.content == b"hsqs"
    assert response.headers["content-type"] == "application/octet-stream"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["content-disposition"] == "attachment"
    assert int(response.headers["x-total-size"]) == len(router_firmware())

    assert client.get(f"/api/projects/{project_id}/artifacts/{firmware['id']}/content?length={(1 << 20) + 1}").status_code == 422
    directory = client.get(f"/api/projects/{project_id}/artifacts?kind=directory").json()[0]
    assert client.get(f"/api/projects/{project_id}/artifacts/{directory['id']}/content").status_code == 409
    other = create_project(client, "other")
    assert client.get(f"/api/projects/{other}/artifacts/{firmware['id']}/content").status_code == 404


def test_structure_provenance_and_relationship_listings(client: TestClient, discovered) -> None:
    project_id, firmware = discovered
    hits = client.get(f"/api/projects/{project_id}/signatures").json()
    assert [(h["offset"], h["label"]) for h in hits] == [(0, "U-Boot uImage"), (0x10000, "SquashFS")]

    extractions = client.get(f"/api/projects/{project_id}/extractions").json()
    assert {e["format"] for e in extractions} == {"carve", "uimage", "squashfs", "gzip", "tar"}
    assert all(e["job_id"] and e["status"] == "complete" for e in extractions)
    carves = client.get(f"/api/projects/{project_id}/extractions?parent_artifact_id={firmware['id']}").json()
    assert [(c["source_offset"], c["source_size"], c["generated_count"]) for c in carves] == [(0, 446, 1), (0x10000, 782, 1)]

    refs = client.get(f"/api/projects/{project_id}/relationships?kind=references").json()
    assert [(r["source"]["path"], r["target"]["path"]) for r in refs] == [("/bin/sh", "/bin/busybox")]

    elves = client.get(f"/api/projects/{project_id}/artifacts?file_type=elf").json()
    assert sorted(a["path"] for a in elves) == ["/bin/busybox", "/usr/lib/libcrypto.so"]


def test_rerun_with_a_smaller_depth_replaces_results(client: TestClient, discovered, settings: Settings) -> None:
    project_id, firmware = discovered
    response = client.post(f"/api/projects/{project_id}/discovery", json={"max_depth": 1})
    assert response.status_code == 202, response.text
    assert response.json()["params"]["max_depth"] == 1
    job = wait_for_discovery(client, project_id)
    assert job["status"] == "complete"
    artifacts = client.get(f"/api/projects/{project_id}/artifacts").json()
    assert {a["depth"] for a in artifacts} == {0, 1}
    assert len(client.get(f"/api/projects/{project_id}/extractions").json()) == 2

    # Files from the first run are gone; the original is untouched and still read-only.
    project_dir = settings.data_dir / "projects" / project_id
    stored = [p for p in (project_dir / "artifacts").rglob("*") if p.is_file()]
    assert len(stored) == 2
    original = project_dir / "firmware" / "original.bin"
    assert hashlib.sha256(original.read_bytes()).hexdigest() == hashlib.sha256(router_firmware()).hexdigest()
    assert original.stat().st_mode & 0o222 == 0


def test_discovery_request_validation(client: TestClient) -> None:
    project_id = create_project(client)
    assert client.post(f"/api/projects/{project_id}/discovery").status_code == 409  # no firmware yet
    assert client.post("/api/projects/proj_missing/discovery").status_code == 404
    client.post(f"/api/projects/{project_id}/firmware", content=router_firmware())
    assert client.post(f"/api/projects/{project_id}/discovery", json={"max_depth": 99}).status_code == 422


def test_only_one_discovery_at_a_time(client: TestClient, discovered) -> None:
    project_id, _ = discovered
    first = client.post(f"/api/projects/{project_id}/discovery")
    second = client.post(f"/api/projects/{project_id}/discovery")
    assert first.status_code == 202
    assert second.status_code in (202, 409)
    if second.status_code == 202:  # the first one already finished
        wait_for_discovery(client, project_id)
    wait_for_discovery(client, project_id)


def test_tools_endpoint_reports_missing_binwalk(client: TestClient) -> None:
    tools = {t["id"]: t for t in client.get("/api/tools").json()}
    assert tools["signature-engine"]["installed"] is True
    assert tools["binwalk"]["installed"] is False and tools["binwalk"]["required"] is False
    assert "Optional" in tools["binwalk"]["note"]
    assert tools["pysquashfsimage"]["installed"] is True


def test_auto_discovery_can_be_turned_off(settings: Settings) -> None:
    settings.auto_discovery = False
    with TestClient(create_app(settings)) as client:
        project_id = create_project(client)
        job_id = client.post(f"/api/projects/{project_id}/firmware", content=router_firmware()).json()["job"]["id"]
        wait_for_job(client, job_id)
        time.sleep(0.3)
        assert [j["tool"] for j in client.get(f"/api/projects/{project_id}/jobs").json()] == ["hash-firmware"]
