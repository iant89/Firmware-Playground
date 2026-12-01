"""Phase 7: research worker isolation, QEMU emulation, syscall tracing, GDB and the research API.

Tests that run QEMU or GDB are skipped when `qemu-aarch64` or `gdb-multiarch` is not installed.
The worker's isolation self-check is replaced by a passing stand-in where a test runs the worker
in-process; the real checks are tested on their own below.
"""

from __future__ import annotations

import base64
import hashlib
import shutil
import threading
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.research import isolation, qemu, rootfs, syscalls
from app.research.spool import Spool, SpoolError, read_limited
from firmware_builder import elf_fixture, research_firmware
from test_analysis_api import find, wait_for_tool
from test_api import create_project, wait_for_job

HAS_QEMU = shutil.which("qemu-aarch64") is not None or shutil.which("qemu-aarch64-static") is not None
HAS_GDB = shutil.which("gdb-multiarch") is not None
needs_qemu = pytest.mark.skipif(not HAS_QEMU, reason="qemu-aarch64 is not installed")
needs_gdb = pytest.mark.skipif(not (HAS_QEMU and HAS_GDB), reason="qemu-aarch64 and gdb-multiarch are needed")

# Addresses in the research-a64 fixture (see fixtures/elf/research-a64.c).
CHECK, UNLOCK = 0x210298, 0x210248


def isolated_check(_data: Path) -> dict:
    return isolation.summarize([isolation._check(name, True, "test stand-in") for name in isolation.REQUIRED])


def failing_check(_data: Path) -> dict:
    checks = [isolation._check(name, name != "network", "test stand-in") for name in isolation.REQUIRED]
    return isolation.summarize(checks)


# --- Isolation checks ---------------------------------------------------------------------


def test_isolation_summary_requires_every_check() -> None:
    assert isolated_check(Path("/"))["isolated"] is True
    report = failing_check(Path("/"))
    assert report["isolated"] is False and report["failing"] == ["network"]
    partial = isolation.summarize([isolation._check("user", True, "")])
    assert partial["isolated"] is False and "network" in partial["failing"]


def test_isolation_checks_read_the_process(tmp_path: Path) -> None:
    assert isolation.check_capabilities({"CapEff": "0000000000000000"})["ok"] is True
    assert isolation.check_capabilities({"CapEff": "000001fffeffffff"})["ok"] is False
    assert isolation.check_capabilities({})["ok"] is False
    assert isolation.check_no_new_privs({"NoNewPrivs": "1"})["ok"] is True
    assert isolation.check_no_new_privs({"NoNewPrivs": "0"})["ok"] is False
    assert isolation.check_data_read_only(tmp_path / "absent")["ok"] is True
    writable = isolation.check_data_read_only(tmp_path)
    assert writable["ok"] is False or not __import__("os").access(tmp_path, __import__("os").W_OK)
    dev = tmp_path / "dev"
    header = "Inter-|   Receive\n face |bytes\n"
    dev.write_text(header + "    lo: 0 0\n  eth0: 0 0\n")
    assert isolation.check_network(dev)["ok"] is False
    dev.write_text(header + "    lo: 0 0\n")
    assert "eth0" not in isolation.check_network(dev)["detail"]
    # This development container runs as root with a network, so the full check must not pass here.
    report = isolation.check(tmp_path)
    assert {c["name"] for c in report["checks"]} >= set(isolation.REQUIRED)


# --- Spool ----------------------------------------------------------------------------------


def test_spool_round_trip_and_hostile_files(tmp_path: Path) -> None:
    spool = Spool(tmp_path / "spool").ensure()
    spool.submit("run_1", {"kind": "emulate"})
    task_id, request = spool.claim()
    assert task_id == "run_1" and request == {"kind": "emulate"} and spool.claim() is None
    spool.post("run_1", {"type": "log", "message": "hello"})
    events, offset = spool.events("run_1", 0)
    assert events[0]["message"] == "hello" and offset > 0
    assert spool.events("run_1", offset) == ([], offset)
    spool.finish("run_1", {"status": "complete"})
    assert spool.result("run_1", 1024) == {"status": "complete"}
    with pytest.raises(SpoolError):
        spool.result("run_1", 4)
    with pytest.raises(SpoolError):
        spool.submit("../escape", {})
    # A worker that plants a symlink cannot make the API read another file.
    secret = tmp_path / "secret.json"
    secret.write_text('{"status": "complete"}')
    (spool.root / "results" / "run_2.json").symlink_to(secret)
    with pytest.raises(OSError):
        spool.result("run_2", 1024)
    with pytest.raises(OSError):
        read_limited(spool.root / "results" / "run_2.json", 1024)
    assert spool.withdraw("run_3") is False
    spool.submit("run_3", {})
    assert spool.withdraw("run_3") is True and spool.claim() is None


# --- QEMU targets and root filesystems ------------------------------------------------------------------


def test_qemu_target_for_elf_headers(tmp_path: Path) -> None:
    fixtures = Path(__file__).parent / "fixtures" / "elf"
    assert qemu.target_for(qemu.read_elf(fixtures / "research-a64")) == "aarch64"
    assert qemu.target_for(qemu.read_elf(fixtures / "httpd-arm")) == "arm"
    assert qemu.target_for(qemu.read_elf(fixtures / "libcfg-mips.so")) == "mips"
    assert qemu.target_for(qemu.read_elf(fixtures / "httpd-x86_64")) == "x86_64"
    info = qemu.read_elf(fixtures / "httpd-arm")
    assert info.pie and info.interpreter == "/lib/ld-linux-armhf.so.3"
    mips_n32 = qemu.ElfInfo(32, False, qemu.EM_MIPS, qemu.EF_MIPS_ABI2, 2, 0, None)
    assert qemu.target_for(mips_n32) == "mipsn32"
    with pytest.raises(qemu.NotEmulatable):
        qemu.target_for(qemu.ElfInfo(32, True, 9999, 0, 2, 0, None))
    junk = tmp_path / "junk"
    junk.write_bytes(b"\x7fELF" + b"\xff" * 60)
    with pytest.raises(qemu.NotEmulatable):
        qemu.read_elf(junk)


def test_rootfs_stays_inside_its_root(tmp_path: Path) -> None:
    blobs = tmp_path / "blobs"
    blobs.mkdir()
    data = b"#!/bin/sh\n"
    digest = hashlib.sha256(data).hexdigest()
    (blobs / digest).write_bytes(data)
    manifest = [
        {"path": "/bin", "kind": "directory"},
        {"path": "/bin/busybox", "kind": "file", "blob": digest, "mode": 0o104755},
        {"path": "/../../escape.txt", "kind": "file", "blob": digest, "mode": 0o644},
        {"path": "/bin/sh", "kind": "symlink", "target": "/bin/busybox"},
        {"path": "/lib/up", "kind": "symlink", "target": "../../../../../etc/passwd"},
        {"path": "/etc/hard", "kind": "hardlink", "target": "/bin/busybox"},
        {"path": "/dev/null", "kind": "device"},
    ]
    root = tmp_path / "work" / "rootfs"
    built = rootfs.build(manifest, blobs, root, max_entries=100, max_bytes=1 << 20)
    assert built.files == 2 and built.links == 3 and built.skipped == ["/dev/null"]
    assert (root / "escape.txt").read_bytes() == data and not (tmp_path / "escape.txt").exists()
    assert (root / "bin/busybox").stat().st_mode & 0o7777 == 0o755  # set-user-ID dropped
    assert (root / "bin/sh").readlink() == Path("busybox") and (root / "bin/sh").resolve() == (root / "bin/busybox").resolve()
    assert (root / "lib/up").readlink() == Path("../etc/passwd")
    assert (root / "lib/up").resolve().is_relative_to(root.resolve())
    with pytest.raises(rootfs.RootfsError):
        rootfs.build([{"path": "/x", "kind": "file", "blob": "../../etc/passwd"}], blobs, tmp_path / "r2", max_entries=10, max_bytes=1 << 20)
    with pytest.raises(rootfs.RootfsError):
        rootfs.build(manifest, blobs, tmp_path / "r3", max_entries=3, max_bytes=1 << 20)
    with pytest.raises(rootfs.RootfsError):
        rootfs.build(manifest, blobs, tmp_path / "r4", max_entries=100, max_bytes=4)


# --- Syscall traces ---------------------------------------------------------------------------


TRACE = """\
2004 write(1,0x200211,20) = 20
2004 openat(AT_FDCWD,"/etc/passwd",O_RDONLY) = 4
2004 openat(AT_FDCWD,"/etc/missing.conf",O_RDONLY) = -1 errno=2 (No such file or directory)
2004 openat(AT_FDCWD,"/tmp/state",O_WRONLY|O_CREAT|O_TRUNC,0644) = 5
2004 open("/dev/mtdblock3",O_RDWR) = 6
2004 socket(PF_INET,SOCK_STREAM,IPPROTO_IP) = 7
2004 bind(7,{sin_family=AF_INET,sin_port=htons(8080),sin_addr=inet_addr("0.0.0.0")}, 16) = 0
2004 listen(7,4) = 0
2004 brk(NULL) = 0x00412000
2004 open("a) = 3",O_RDONLY) = 3
2004 execve("/bin/sh",{"/bin/sh","-c","telnetd -l /bin/sh",NULL}) = -1 errno=13 (Permission denied)
garbage line
--- SIGSEGV {si_signo=SIGSEGV, si_code=1, si_addr=0x00000000} ---
"""


def test_syscall_trace_parsing() -> None:
    trace = syscalls.parse(TRACE)
    assert trace["total"] == 12 and trace["unparsed_lines"] == 1 and trace["counts"]["openat"] == 3
    events = {e["seq"]: e for e in trace["events"]}
    assert events[9]["ret"] == 0x412000
    assert events[10]["path"] == "a) = 3" and events[10]["ret"] == 3
    assert events[11]["errno"] == 13 and events[11]["argv"] == ["/bin/sh", "-c", "telnetd -l /bin/sh"]
    files = {f["path"]: f for f in trace["files"]}
    assert files["/tmp/state"]["write"] is True and files["/etc/passwd"]["write"] is False
    assert trace["missing_files"] == [{"path": "/etc/missing.conf", "count": 1}]
    assert trace["devices"] == ["/dev/mtdblock3"]
    assert trace["listening"][0]["port"] == 8080 and trace["listening"][0]["address"] == "0.0.0.0"
    assert trace["execs"][0]["ok"] is False and trace["execs"][0]["error"] == "Permission denied"
    assert trace["signals"][0]["signal"] == "SIGSEGV"
    assert trace["errors"] == {"openat": 1, "execve": 1}
    capped = syscalls.parse(TRACE, max_events=2)
    assert len(capped["events"]) == 2 and capped["truncated"] is True and capped["total"] == 12

    findings = {f["category"]: f for f in syscalls.behaviour_findings(trace, binary="/bin/research", run_id="run_x")}
    assert set(findings) == {"dynamic:listens", "dynamic:shell-command", "dynamic:sensitive-file", "dynamic:device", "dynamic:crash"}
    assert findings["dynamic:shell-command"]["severity"] == "CRITICAL" and findings["dynamic:shell-command"]["value"] == "telnetd -l /bin/sh"
    assert findings["dynamic:listens"]["location"] == {"view": "research", "run": "run_x", "seq": 7}


# --- Worker with real QEMU ------------------------------------------------------------------


def _stage(spool: Spool, task: str, files: dict[str, bytes]) -> dict[str, str]:
    blobs = spool.root / "inputs" / task / "blobs"
    blobs.mkdir(parents=True)
    names = {}
    for name, data in files.items():
        digest = hashlib.sha256(data).hexdigest()
        (blobs / digest).write_bytes(data)
        names[name] = digest
    return names


def _worker(tmp_path: Path, check=isolated_check):
    from app.research.worker import Worker

    spool = Spool(tmp_path / "spool").ensure()
    work = tmp_path / "work"
    work.mkdir()
    return Worker(spool, work, tmp_path / "no-data", check=check), spool


def _emulate_request(blobs: dict[str, str], **extra) -> dict:
    manifest = [
        {"path": "/etc", "kind": "directory"},
        {"path": "/etc/passwd", "kind": "file", "blob": blobs["passwd"], "mode": 0o644},
        {"path": "/bin", "kind": "directory"},
        {"path": "/bin/research", "kind": "file", "blob": blobs["program"], "mode": 0o755},
        {"path": "/bin/sh", "kind": "symlink", "target": "/bin/busybox"},
    ]
    return {"kind": "emulate", "binary": {"blob": blobs["program"], "guest_path": "/bin/research"}, "rootfs": manifest, "strace": True, "timeout_s": 10, **extra}


@needs_qemu
def test_worker_emulates_with_trace_and_blocks_program_starts(tmp_path: Path) -> None:
    worker, spool = _worker(tmp_path)
    blobs = _stage(spool, "t1", {"program": elf_fixture("research-a64"), "passwd": b"root::0:0::/root:/bin/sh\n"})
    spool.submit("t1", _emulate_request(blobs, stdin_b64=base64.b64encode(b"OPEN-SESAME").decode()))
    worker.serve(once=True)
    result = spool.result("t1", 1 << 26)
    assert result["status"] == "complete", result
    assert result["target"] == "aarch64" and result["exit_code"] == 0 and result["timed_out"] is False
    assert result["stdout"] == "research fixture v1\nunlocked\n"
    trace = result["trace"]
    # The bind is seen even when the host's port 8080 is taken (this test worker shares the host network).
    assert [n["port"] for n in trace["network"] if n["call"] == "bind"] == [8080]
    # The guest asked for /bin/sh; the seccomp filter refused it, so the worker's own shell never ran.
    assert trace["execs"] == [{**trace["execs"][0], "path": "/bin/sh", "ok": False, "error": "Permission denied"}]
    assert {f["path"] for f in trace["files"]} == {"/etc/passwd"}
    assert result["confinement"]["seccomp"] == "execve blocked"
    assert result["worker"]["isolation"]["isolated"] is True
    # Inputs and the workspace are gone afterwards.
    assert not (spool.root / "inputs" / "t1").exists() and list((tmp_path / "work").iterdir()) == []


@needs_qemu
def test_worker_filesystem_confinement(tmp_path: Path) -> None:
    """The run reports its filesystem confinement, and still works with files missing from the firmware root."""
    worker, spool = _worker(tmp_path)
    blobs = _stage(spool, "t1", {"program": elf_fixture("research-a64"), "passwd": b"x"})
    request = _emulate_request(blobs)
    request["rootfs"] = [e for e in request["rootfs"] if e["path"] not in ("/etc", "/etc/passwd")]
    spool.submit("t1", request)
    worker.serve(once=True)
    result = spool.result("t1", 1 << 26)
    assert result["status"] == "complete", result
    if not result["confinement"]["filesystem"].startswith("landlock"):
        pytest.skip(f"Landlock not available here: {result['confinement']['filesystem']}")
    # QEMU falls back to the worker's read-only system directories (/etc here); Landlock allows only those.
    assert result["trace"]["files"][0]["path"] == "/etc/passwd"


@needs_qemu
def test_worker_time_limit_kills_the_program(tmp_path: Path) -> None:
    worker, spool = _worker(tmp_path)
    blobs = _stage(spool, "t1", {"program": elf_fixture("router-a64"), "passwd": b"x"})
    request = {"kind": "emulate", "binary": {"blob": blobs["program"], "guest_path": "/router"}, "rootfs": None, "strace": True, "timeout_s": 1}
    spool.submit("t1", request)
    started = time.monotonic()
    worker.serve(once=True)
    result = spool.result("t1", 1 << 26)
    assert time.monotonic() - started < 10
    assert result["status"] == "complete" and result["timed_out"] is True and result["exit_code"] is None


def test_worker_refuses_when_not_isolated(tmp_path: Path) -> None:
    worker, spool = _worker(tmp_path, check=failing_check)
    blobs = _stage(spool, "t1", {"program": elf_fixture("research-a64"), "passwd": b"x"})
    spool.submit("t1", _emulate_request(blobs))
    worker.serve(once=True)
    result = spool.result("t1", 1 << 26)
    assert result["status"] == "refused" and "network" in result["error"]
    beat = spool.heartbeat()
    assert beat["isolation"]["isolated"] is False and beat["tools"]["qemu-user"]["installed"] is HAS_QEMU


@needs_gdb
def test_worker_gdb_breakpoints(tmp_path: Path) -> None:
    worker, spool = _worker(tmp_path)
    blobs = _stage(spool, "t1", {"program": elf_fixture("research-a64"), "passwd": b"x"})
    gdb = {"breakpoints": [hex(CHECK), "unlock", "no_such_symbol"], "max_stops": 5, "stack_words": 4}
    spool.submit("t1", _emulate_request(blobs, stdin_b64=base64.b64encode(b"OPEN-SESAME").decode(), gdb=gdb))
    worker.serve(once=True)
    result = spool.result("t1", 1 << 26)
    assert result["status"] == "complete", result
    stops = result["gdb"]["stops"]
    assert [s["address"] for s in stops] == [CHECK, UNLOCK]
    assert "pc" in stops[0]["registers"] and len(stops[0]["stack"]["words"]) == 4
    assert result["gdb"]["exited"] is True
    assert [b["ok"] for b in result["gdb"]["breakpoints"]] == [True, True, False]


# --- API ---------------------------------------------------------------------------------------


@pytest.fixture
def research_settings(settings: Settings, tmp_path: Path) -> Settings:
    return settings.model_copy(update={"research_spool": tmp_path / "spool", "auto_analysis": False})


@pytest.fixture
def research_client(research_settings: Settings):
    with TestClient(create_app(research_settings)) as client:
        yield client


def _project(client: TestClient) -> tuple[str, dict]:
    project_id = create_project(client)
    upload = client.post(f"/api/projects/{project_id}/firmware?name=router.bin", content=research_firmware())
    assert upload.status_code == 201, upload.text
    wait_for_job(client, upload.json()["job"]["id"])
    assert wait_for_tool(client, project_id, "discover-firmware", timeout=120)["status"] == "complete"
    return project_id, find(client, project_id, "/bin/research")


def test_api_refuses_without_an_isolated_worker(research_client: TestClient, research_settings: Settings, tmp_path: Path) -> None:
    status = research_client.get("/api/research/status").json()
    assert status["online"] is False and status["ready"]["emulate"] is False and "not running" in status["reasons"][0]
    tools = {t["id"]: t for t in research_client.get("/api/tools").json()}
    assert tools["research-worker"]["installed"] is False and tools["qemu"]["installed"] is False

    project_id, program = _project(research_client)
    base = f"/api/projects/{project_id}/artifacts/{program['id']}/research"
    context = research_client.get(f"{base}/context").json()
    assert context["runnable"] is True and context["guest_path"] == "/bin/research" and context["rootfs"]["id"]
    response = research_client.post(f"{base}/emulate", json={})
    assert response.status_code == 409 and "not running" in response.json()["detail"]

    # A worker that reports a failing check is not good enough either.
    worker, _ = _worker(tmp_path / "w", check=failing_check)
    worker.spool = Spool(research_settings.research_spool).ensure()
    worker.beat(force=True)
    status = research_client.get("/api/research/status").json()
    assert status["online"] is True and status["isolated"] is False and "network" in " ".join(status["reasons"])
    assert research_client.post(f"{base}/emulate", json={}).status_code == 409


def test_api_validates_emulation_input(research_client: TestClient) -> None:
    project_id, program = _project(research_client)
    base = f"/api/projects/{project_id}/artifacts/{program['id']}/research"
    bad = [
        {"env": {"QEMU_LD_PREFIX": "/"}},
        {"env": {"BAD NAME": "x"}},
        {"gdb": {"breakpoints": ["main\nshell id"]}},
        {"stdin_hex": "zz"},
        {"timeout_s": 100000},
        {"args": ["a\x00b"]},
    ]
    for body in bad:
        assert research_client.post(f"{base}/emulate", json=body).status_code == 422, body
    passwd = find(research_client, project_id, "/etc/passwd")
    assert research_client.post(f"/api/projects/{project_id}/artifacts/{passwd['id']}/research/emulate", json={}).status_code == 422


@needs_qemu
def test_api_emulation_end_to_end(research_client: TestClient, research_settings: Settings, tmp_path: Path) -> None:
    from app.research.worker import Worker

    spool = Spool(research_settings.research_spool).ensure()
    work = tmp_path / "work"
    work.mkdir()
    worker = Worker(spool, work, tmp_path / "no-data", check=isolated_check)
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            worker.serve(once=True, poll_s=0.05)
            worker.beat(force=True)
            time.sleep(0.05)

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10
        while not research_client.get("/api/research/status").json()["ready"]["emulate"]:
            assert time.monotonic() < deadline
            time.sleep(0.05)
        tools = {t["id"]: t for t in research_client.get("/api/tools").json()}
        assert tools["research-worker"]["installed"] is True and tools["qemu"]["installed"] is True

        project_id, program = _project(research_client)
        base = f"/api/projects/{project_id}/artifacts/{program['id']}/research"
        body = {"stdin": "OPEN-SESAME", "env": {"MODE": "test"}, "timeout_s": 10}
        if HAS_GDB:
            body["gdb"] = {"breakpoints": ["unlock"], "max_stops": 3}
        run = research_client.post(f"{base}/emulate", json=body)
        assert run.status_code == 202, run.text
        run = run.json()
        assert run["status"] == "queued" and run["rootfs_artifact_id"] and run["title"] == "/bin/research"
        job = wait_for_job(research_client, run["job_id"], timeout=60)
        assert job["status"] == "complete", job
        assert job["output"].startswith("qemu-aarch64 exited with code 0")

        detail = research_client.get(f"/api/projects/{project_id}/research/runs/{run['id']}").json()
        assert detail["run"]["status"] == "complete"
        # This test's worker shares the host's network, so port 8080 may be taken; the real worker has its own.
        bind = research_client.get(f"/api/projects/{project_id}/research/runs/{run['id']}/syscalls", params={"name": "bind"}).json()["items"][0]
        port_free = bind.get("errno") is None
        assert detail["run"]["summary"]["listening"] == ([8080] if port_free else [])
        assert detail["run"]["worker"]["isolation"]["isolated"] is True
        result = detail["result"]
        assert result["stdout"] == "research fixture v1\nunlocked\n" and "events" not in result["trace"]
        assert result["rootfs"]["files"] >= 3 and result["guest_path"] == "/bin/research"
        if HAS_GDB:
            assert [s["function"] for s in result["gdb"]["stops"]] == ["unlock"]

        calls = research_client.get(f"/api/projects/{project_id}/research/runs/{run['id']}/syscalls", params={"name": "bind"}).json()
        assert calls["total"] == 1 and "htons(8080)" in calls["items"][0]["args"]
        failed = research_client.get(f"/api/projects/{project_id}/research/runs/{run['id']}/syscalls", params={"failed": True}).json()
        assert [e["name"] for e in failed["items"]] == (["execve"] if port_free else ["bind", "execve"])

        findings = research_client.get(f"/api/projects/{project_id}/findings", params={"category_prefix": "dynamic:"}).json()
        categories = {f["category"] for f in findings["items"]}
        assert {"dynamic:shell-command", "dynamic:sensitive-file"} <= categories and (("dynamic:listens" in categories) == port_free)
        assert all(f["source"] == "emulation" for f in findings["items"])

        runs = research_client.get(f"/api/projects/{project_id}/research/runs", params={"artifact_id": program["id"]}).json()
        assert runs["total"] == 1 and runs["items"][0]["artifact_path"] == "/bin/research"

        # A second run replaces the dynamic findings instead of adding to them.
        again = research_client.post(f"{base}/emulate", json={"stdin": "nope", "timeout_s": 10}).json()
        assert wait_for_job(research_client, again["job_id"], timeout=60)["status"] == "complete"
        findings = research_client.get(f"/api/projects/{project_id}/findings", params={"category_prefix": "dynamic:"}).json()
        assert "dynamic:shell-command" not in {f["category"] for f in findings["items"]}
        assert research_client.post(f"/api/projects/{project_id}/research/runs/{again['id']}/cancel").status_code == 409
    finally:
        stop.set()
        thread.join(timeout=10)


def test_api_cancel_queued_run(research_client: TestClient, research_settings: Settings, tmp_path: Path) -> None:
    worker, _ = _worker(tmp_path / "w")
    worker.spool = Spool(research_settings.research_spool).ensure()
    worker.tools = {"qemu-user": {"installed": True}, "gdb": {"installed": False}}
    worker.beat(force=True)
    project_id, program = _project(research_client)
    run = research_client.post(f"/api/projects/{project_id}/artifacts/{program['id']}/research/emulate", json={"timeout_s": 5}).json()
    cancel = research_client.post(f"/api/projects/{project_id}/research/runs/{run['id']}/cancel")
    assert cancel.status_code == 202
    job = wait_for_job(research_client, run["job_id"], timeout=60)
    detail = research_client.get(f"/api/projects/{project_id}/research/runs/{run['id']}").json()["run"]
    assert detail["status"] in ("cancelled", "failed") and job["status"] in ("complete", "failed")
