import hashlib
import time

from fastapi.testclient import TestClient


def create_project(client: TestClient, name: str = "router-fw") -> str:
    response = client.post("/api/projects", json={"name": name})
    assert response.status_code == 201, response.text
    return response.json()["id"]


def wait_for_job(client: TestClient, job_id: str, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    while True:
        job = client.get(f"/api/jobs/{job_id}").json()
        if job["status"] in ("complete", "failed"):
            return job
        assert time.monotonic() < deadline, f"job did not finish: {job}"
        time.sleep(0.02)


def test_create_and_list_projects(client: TestClient) -> None:
    project_id = create_project(client, "  router-fw-2026  ")
    project = client.get(f"/api/projects/{project_id}").json()
    assert project["name"] == "router-fw-2026"
    assert project["firmware_artifact_id"] is None
    assert [p["id"] for p in client.get("/api/projects").json()] == [project_id]


def test_project_validation(client: TestClient) -> None:
    assert client.post("/api/projects", json={"name": "   "}).status_code == 422
    assert client.post("/api/projects", json={"name": "x" * 121}).status_code == 422


def test_unknown_project_is_404(client: TestClient) -> None:
    assert client.get("/api/projects/proj_missing").status_code == 404
    assert client.get("/api/projects/proj_missing/artifacts").status_code == 404
    assert client.post("/api/projects/proj_missing/firmware", content=b"x").status_code == 404
    assert client.get("/api/jobs/job_missing").status_code == 404


def test_upload_hashes_and_job_completes(client: TestClient, sample_image: bytes) -> None:
    project_id = create_project(client)
    response = client.post(
        f"/api/projects/{project_id}/firmware?name=..%2Frouter.bin",
        content=sample_image,
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["artifact"]["kind"] == "firmware"
    assert body["artifact"]["name"] == "router.bin"
    assert body["artifact"]["analysis_status"] == "pending"
    assert body["job"]["tool"] == "hash-firmware"

    job = wait_for_job(client, body["job"]["id"])
    assert job["status"] == "complete", job
    assert job["progress"] == 1.0
    assert job["output"].startswith("SHA-256 computed over")

    artifacts = client.get(f"/api/projects/{project_id}/artifacts").json()
    firmware = next(a for a in artifacts if a["kind"] == "firmware")
    assert firmware["size"] == len(sample_image)
    assert firmware["hashes"]["sha256"] == hashlib.sha256(sample_image).hexdigest()
    assert firmware["hashes"]["sha1"] == hashlib.sha1(sample_image).hexdigest()
    assert firmware["hashes"]["md5"] == hashlib.md5(sample_image).hexdigest()
    assert firmware["analysis_status"] == "complete"
    assert 0 < firmware["entropy"] < 8
    assert client.get(f"/api/projects/{project_id}").json()["firmware_artifact_id"] == firmware["id"]

    jobs = client.get(f"/api/projects/{project_id}/jobs").json()
    # Hashing queues firmware discovery automatically. Discovery may already have finished
    # and queued the analysis plan by now, so that job is allowed but not required.
    tools = {j["tool"] for j in jobs}
    assert {"hash-firmware", "discover-firmware"} <= tools <= {"hash-firmware", "discover-firmware", "analyze-firmware"}
    assert job["id"] in [j["id"] for j in jobs]


def test_stored_original_is_read_only_and_unchanged(client: TestClient, sample_image: bytes, settings) -> None:
    project_id = create_project(client)
    client.post(f"/api/projects/{project_id}/firmware", content=sample_image)
    original = settings.data_dir / "projects" / project_id / "firmware" / "original.bin"
    assert original.read_bytes() == sample_image
    assert original.stat().st_mode & 0o222 == 0, "original must not be writable"
    assert not (original.parent / "upload.part").exists()


def test_second_firmware_is_rejected(client: TestClient) -> None:
    project_id = create_project(client)
    assert client.post(f"/api/projects/{project_id}/firmware", content=b"one").status_code == 201
    response = client.post(f"/api/projects/{project_id}/firmware", content=b"two")
    assert response.status_code == 409


def test_oversized_and_empty_uploads_leave_no_files(client: TestClient, settings) -> None:
    project_id = create_project(client)
    too_big = b"\0" * (settings.max_upload_bytes + 1)
    assert client.post(f"/api/projects/{project_id}/firmware", content=too_big).status_code == 413
    assert client.post(f"/api/projects/{project_id}/firmware", content=b"").status_code == 400

    firmware_dir = settings.data_dir / "projects" / project_id / "firmware"
    assert not (firmware_dir / "upload.part").exists()
    assert not (firmware_dir / "original.bin").exists()
    assert client.get(f"/api/projects/{project_id}").json()["firmware_artifact_id"] is None
    # Nothing was attached, so a valid upload still succeeds.
    assert client.post(f"/api/projects/{project_id}/firmware", content=b"ok").status_code == 201


def test_websocket_streams_job_updates(client: TestClient, sample_image: bytes) -> None:
    project_id = create_project(client)
    with client.websocket_connect(f"/ws/projects/{project_id}") as socket:
        client.post(f"/api/projects/{project_id}/firmware", content=sample_image)
        statuses = []
        while True:
            message = socket.receive_json()
            assert message["type"] == "job"
            assert message["job"]["project_id"] == project_id
            statuses.append(message["job"]["status"])
            if message["job"]["status"] in ("complete", "failed"):
                break
    assert statuses[-1] == "complete"
    assert "running" in statuses


def test_websocket_rejects_unknown_project(client: TestClient) -> None:
    import pytest
    from starlette.websockets import WebSocketDisconnect

    with pytest.raises(WebSocketDisconnect) as excinfo:
        with client.websocket_connect("/ws/projects/proj_missing") as socket:
            socket.receive_json()
    assert excinfo.value.code == 4404


def test_job_feed_sends_current_state(client: TestClient, sample_image: bytes) -> None:
    project_id = create_project(client)
    job_id = client.post(f"/api/projects/{project_id}/firmware", content=sample_image).json()["job"]["id"]
    wait_for_job(client, job_id)
    with client.websocket_connect(f"/ws/jobs/{job_id}") as socket:
        message = socket.receive_json()
    assert message["job"]["id"] == job_id
    assert message["job"]["status"] == "complete"


def test_state_survives_restart(settings, sample_image: bytes) -> None:
    from app.main import create_app

    with TestClient(create_app(settings)) as first:
        project_id = create_project(first)
        upload = first.post(f"/api/projects/{project_id}/firmware?name=fw.bin", content=sample_image).json()
        wait_for_job(first, upload["job"]["id"])

    with TestClient(create_app(settings)) as second:
        project = second.get(f"/api/projects/{project_id}").json()
        assert project["firmware_artifact_id"] == upload["artifact"]["id"]
        artifacts = second.get(f"/api/projects/{project_id}/artifacts").json()
        assert artifacts[0]["hashes"]["sha256"] == hashlib.sha256(sample_image).hexdigest()
        job = second.get(f"/api/jobs/{upload['job']['id']}").json()
        assert job["status"] == "complete"
