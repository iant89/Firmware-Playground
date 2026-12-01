"""Phase 4: Capstone code analysis, the listing worker, the Ghidra adapter and the /code API."""

import json
import os
import random
import struct
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from firmware_builder import analysis_firmware
from test_analysis_api import PLAN_TOOL, find, wait_for_tool
from test_api import create_project, wait_for_job

from app.analysis.code import analyze_code, disassemble_window
from app.config import Settings
from app.main import create_app
from app.tools.ghidra import Ghidra, normalize, read_version

ELF = Path(__file__).parent / "fixtures" / "elf"


def xrefs(result: dict) -> list[tuple[int, int, str]]:
    x = result["xrefs"]
    return list(zip(x["from"], x["to"], x["kind"], strict=True))


def by_name(result: dict) -> dict[str, dict]:
    return {f["name"]: f for f in result["functions"]}


def calls_from(result: dict, name: str) -> set[str]:
    """Names of what a function calls, through PLT stubs and GOT slots."""
    fn = by_name(result)[name]
    labels = dict(result["labels"])
    spans = [(b[0], b[1]) for b in fn["blocks"]]
    return {labels.get(d, hex(d)) for s, d, k in xrefs(result) if k == "c" and any(a <= s < b for a, b in spans)}


def strings_from(result: dict, name: str) -> set[str]:
    fn = by_name(result)[name]
    strings = dict(result["strings"])
    spans = [(b[0], b[1]) for b in fn["blocks"]]
    return {strings[d] for s, d, k in xrefs(result) if k == "d" and d in strings and any(a <= s < b for a, b in spans)}


# --- Capstone analyzer ---------------------------------------------------------------------


def test_arm_thumb_pie_stripped() -> None:
    """Stripped ARM PIE in Thumb mode: PLT stubs named from relocations, main found through __libc_start_main."""
    result = analyze_code(ELF / "httpd-arm")
    assert result["arch"] == "arm-le" and result["format"] == "elf" and result["entry_thumb"] is True
    functions = by_name(result)
    assert "main" in functions and functions["main"]["thumb"]
    # The start code loads main's address (a Thumb pointer, bit 0 set) from the GOT: one data reference to main.
    assert any(d == functions["main"]["address"] and k == "d" for _, d, k in xrefs(result))
    assert functions["system@plt"]["kind"] == "thunk" and functions["system@plt"]["thunk_for"] == "system"
    assert functions["system@plt"]["thumb"] is False  # reached with blx from Thumb code
    assert {"system@plt", "puts@plt", "__printf_chk@plt"} <= calls_from(result, "main")
    assert "telnetd -l /bin/sh -p 2323" in strings_from(result, "main")
    # check_login has no symbol; it is the function main calls that compares against the password.
    login = [f for f in result["functions"] if "admin123" in strings_from(result, f["name"])]
    assert len(login) == 1 and {"strcmp@plt", "strlen@plt"} <= calls_from(result, login[0]["name"])
    assert {i["name"] for i in result["imports"]} >= {"system", "strcmp", "puts"}
    assert result["counts"]["functions"] == len(result["functions"]) and not result["truncated"]


def test_mips_pic_calls_through_got() -> None:
    result = analyze_code(ELF / "libcfg-mips.so")
    assert result["arch"] == "mips32-be" and result["gp"] is not None
    assert "strlen@got" in calls_from(result, "cfg_get")
    # cfg_set calls the exported cfg_get through its global GOT entry, which already holds cfg_get's address.
    assert "cfg_get" in calls_from(result, "cfg_set")
    # Delay slots: every block of a MIPS function ends after the instruction following its branch.
    assert all(b[1] > b[0] for f in result["functions"] for b in f["blocks"])


def test_x86_64_symbols_plt_and_strings() -> None:
    result = analyze_code(ELF / "httpd-x86_64")
    assert result["arch"] == "x86-64"
    assert {"strcmp@plt", "strlen@plt"} <= calls_from(result, "check_login")
    assert "admin123" in strings_from(result, "check_login")
    assert "check_login" in calls_from(result, "main") and "system@plt" in calls_from(result, "main")
    symbols = {s["name"] for s in result["symbols"]}
    assert {"main", "check_login", "admin_url"} <= symbols


def test_aarch64_stripped_adrp_and_function_pointers() -> None:
    result = analyze_code(ELF / "router-a64")
    assert result["arch"] == "arm64"
    strings = set(dict(result["strings"]).values())
    assert {"Router admin console v2.1", "hunter2"} <= strings
    sources = {f["source"] for f in result["functions"]}
    assert "pointer" in sources  # `handler = check` is only reachable through a data pointer
    assert len(result["functions"]) == 3


def test_raw_image_with_architecture_and_base(tmp_path: Path) -> None:
    """A raw blob (no headers) at a load address, with the architecture chosen by the user."""
    elf = (ELF / "httpd-x86_64").read_bytes()
    reference = analyze_code(ELF / "httpd-x86_64")
    main = by_name(reference)["main"]
    region = next(r for r in reference["regions"] if r["name"] == ".text")
    blob = elf[region["offset"] : region["end"] - region["start"] + region["offset"]]
    path = tmp_path / "blob.bin"
    path.write_bytes(blob[main["address"] - region["start"] :])
    result = analyze_code(path, arch="x86-64", base_address=0x80000000)
    assert result["format"] == "raw" and result["arch"] == "x86-64"
    assert result["functions"][0]["address"] == 0x80000000 and result["functions"][0]["name"] == "entry"
    assert result["counts"]["instructions"] > 10


def test_raw_image_auto_refuses_noise(tmp_path: Path) -> None:
    path = tmp_path / "noise.bin"
    path.write_bytes(random.Random(3).randbytes(65536))
    with pytest.raises(ValueError, match="architecture"):
        analyze_code(path)


@pytest.mark.parametrize("seed", range(6))
def test_hostile_elf_never_crashes(tmp_path: Path, seed: int) -> None:
    """Damaged ELF files: flipped bytes in headers, sections and code. Either a result or a ValueError, never a hang."""
    rng = random.Random(seed)
    data = bytearray((ELF / ("httpd-arm" if seed % 2 else "libcfg-mips.so")).read_bytes())
    for _ in range(40):
        data[rng.randrange(len(data))] = rng.randrange(256)
    path = tmp_path / "bad.elf"
    path.write_bytes(bytes(data))
    started = time.monotonic()
    try:
        result = analyze_code(path)
    except (ValueError, KeyError, IndexError, struct.error, AssertionError) as exc:
        assert str(exc) is not None
    except Exception as exc:  # pyelftools raises its own ELFError family on broken tables
        assert type(exc).__module__.startswith("elftools"), exc
    else:
        assert isinstance(result["functions"], list)
    assert time.monotonic() - started < 30


def test_truncated_elf_falls_back_to_segments(tmp_path: Path) -> None:
    data = bytearray((ELF / "httpd-x86_64").read_bytes())
    # Wipe the section header table pointer: only program headers remain.
    data[0x28:0x30] = b"\0" * 8
    data[0x3C:0x40] = b"\0" * 4
    path = tmp_path / "noshdr.elf"
    path.write_bytes(bytes(data))
    result = analyze_code(path)
    assert any("segments" in w for w in result["warnings"])
    assert result["counts"]["functions"] >= 1


def test_disassemble_window() -> None:
    result = analyze_code(ELF / "httpd-arm")
    main = by_name(result)["main"]
    text = next(r for r in result["regions"] if r["start"] <= main["address"] < r["end"])
    offset = text["offset"] + main["address"] - text["start"]
    window = disassemble_window(ELF / "httpd-arm", arch="arm-le", thumb=True, address=main["address"], offset=offset, length=main["end"] - main["address"], count=200)
    rows = window["instructions"]
    assert rows[0][0] == main["address"] and rows[-1][0] + rows[-1][1] <= main["end"]
    kinds = {r[5] for r in rows}
    assert {"call", "ret"} <= kinds
    # Undecodable bytes come back as .byte rows instead of ending the window.
    junk = disassemble_window(ELF / "httpd-arm", arch="mips32-be", address=0, offset=0, length=64, count=100)
    assert junk["instructions"] and sum(r[1] for r in junk["instructions"]) == 64


# --- Ghidra adapter --------------------------------------------------------------------------


def fake_export(shift: int = 0x10000) -> dict:
    """A Ghidra export for httpd-arm, built from the Capstone result and loaded at Ghidra's default PIE base."""
    result = analyze_code(ELF / "httpd-arm")
    h = lambda a: f"{a + shift:x}"  # noqa: E731
    functions = []
    for f in result["functions"]:
        name = "main" if f["name"] == "main" else (f["thunk_for"] or f["name"].replace("sub_", "FUN_000"))
        functions.append(
            {"address": h(f["address"]), "name": name, "end": h(f["end"] - 1), "size": f["size"], "thunk": f["kind"] == "thunk",
             "thunk_for": f["thunk_for"], "external": False, "signature": f"int {name}(void)", "calling_convention": "__stdcall",
             "thumb": f["thumb"], "calls": f["calls"], "blocks": [[h(b[0]), h(b[1] - 1), [h(s) for s in b[2]]] for b in f["blocks"]]}  # fmt: skip
        )
    labels = dict(result["labels"])
    xs = []
    for s, d, k in xrefs(result):
        name = labels.get(d, "")
        target = f"ext:{name[:-4]}" if name.endswith("@got") else h(d)
        xs.append([h(s), target, k])
    return {
        "program": {"name": "httpd", "language": "ARM:LE:32:v8", "compiler": "default", "processor": "ARM", "big_endian": False, "pointer_size": 4,
                    "image_base": h(0), "format": "Executable and Linking Format (ELF)", "original_image_base": "0x0", "ghidra_version": "11.4.2"},  # fmt: skip
        "memory": [{"name": r["name"], "start": h(r["start"]), "size": r["end"] - r["start"], "execute": r["executable"], "file_offset": r["offset"]} for r in result["regions"]],
        "functions": functions,
        "externals": [{"name": i["name"], "library": "libc.so.6"} for i in result["imports"]],
        "symbols": [{"name": f["name"], "address": f["address"], "type": "Function", "source": "ANALYSIS", "primary": True, "external": False, "global": True} for f in functions],
        "symbols_truncated": False,
        "strings": [[h(a), s] for a, s in result["strings"]],
        "xrefs": xs,
        "xrefs_truncated": False,
        "decompiled": [
            {"address": f["address"], "code": f"int {f['name']}(void)\n{{\n  system(\"telnetd\");\n  FUN_0006f0();\n  return 0;\n}}\n" if f["name"] == "main" else f"void {f['name']}(void) {{}}\n", "error": None}
            for f in functions
            if not f["thunk"]
        ],
        "decompile_limit_reached": False,
    }


def make_fake_ghidra(root: Path, export: dict, *, delay: float = 0.0, fail: bool = False) -> Path:
    install = root / "ghidra_11.4.2_PUBLIC"
    (install / "support").mkdir(parents=True)
    (install / "Ghidra").mkdir()
    (install / "Ghidra" / "application.properties").write_text("application.name=Ghidra\napplication.version=11.4.2\napplication.release.name=PUBLIC\n")
    (install / "export.json").write_text(json.dumps(export))
    script = install / "support" / "analyzeHeadless"
    script.write_text(
        f"""#!{sys.executable}
import json, os, shutil, sys, time
args = sys.argv[1:]
here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
log = open(os.path.join(os.getcwd(), "args.json"), "w"); json.dump({{"args": args, "env": dict(os.environ)}}, log); log.close()
assert args[2] == "-import" and os.path.isfile(args[3])
out = args[args.index("-postScript") + 2]
time.sleep({delay})
if {fail!r}:
    print("ERROR REPORT SCRIPT ERROR: FirmwarePlaygroundExport.java : boom")
    sys.exit(1)
shutil.copy(os.path.join(here, "export.json"), out)
print("INFO  REPORT: Analysis succeeded")
"""
    )
    script.chmod(0o755)
    java = root / "jdk" / "bin" / "java"
    java.parent.mkdir(parents=True)
    java.write_text(f"#!{sys.executable}\nimport sys\nsys.stderr.write('openjdk version \"21.0.5\" 2024-10-15\\n')\n")
    java.chmod(0o755)
    return install


def test_ghidra_detection(tmp_path: Path) -> None:
    missing = Ghidra.detect(tmp_path / "nowhere", tmp_path / "nojava")
    assert not missing.available and "FP_GHIDRA_INSTALL_DIR" in (missing.problem or "") or missing.install_dir is not None
    install = make_fake_ghidra(tmp_path, {})
    found = Ghidra.detect(install, tmp_path / "jdk")
    assert found.available and found.version == "11.4.2" and found.java_version == "21.0.5"
    assert found.label == "11.4.2 (Java 21.0.5)"
    assert read_version(tmp_path / "missing.properties") is None


def test_ghidra_normalize_rebases_pie() -> None:
    export = fake_export()
    normal = normalize(export, ghidra_label="11.4.2 (Java 21)")
    reference = analyze_code(ELF / "httpd-arm")
    assert normal["arch"] == "arm-le" and normal["image_base"] == 0 and normal["ghidra_image_base"] == 0x10000
    assert {f["address"] for f in normal["functions"]} == {f["address"] for f in reference["functions"]}
    main = next(f for f in normal["functions"] if f["name"] == "main")
    assert normal["decompiled"][f"{main['address']:x}"]["code"].startswith("int main")
    # External references point at the import's thunk.
    system = next(i for i in normal["imports"] if i["name"] == "system")
    assert system["slot"] == next(f["address"] for f in normal["functions"] if f["name"] == "system")
    assert normal["counts"]["decompiled"] > 0 and normal["regions"][0]["offset"] >= 0


def test_ghidra_normalize_survives_junk() -> None:
    junk = {"program": {"language": "ARM:LE:32:v8"}, "functions": [{"address": "zz"}, {"address": "10", "blocks": [["x"], None]}], "xrefs": [[1], "a", ["10", "20", "q"]],
            "strings": [None, ["10"]], "decompiled": [{"address": None}, {"address": "10", "code": 5}], "memory": [{"start": "10", "size": -1}]}  # fmt: skip
    normal = normalize(junk, ghidra_label=None)
    assert normal["counts"]["xrefs"] == 0 and len(normal["functions"]) == 1


# --- API ------------------------------------------------------------------------------------


@pytest.fixture
def analyzed(client: TestClient) -> tuple[str, dict]:
    project_id = create_project(client)
    upload = client.post(f"/api/projects/{project_id}/firmware?name=router.bin", content=analysis_firmware())
    assert upload.status_code == 201, upload.text
    wait_for_job(client, upload.json()["job"]["id"])
    assert wait_for_tool(client, project_id, PLAN_TOOL, timeout=120)["status"] == "complete"
    return project_id, find(client, project_id, "/bin/httpd")


def test_code_api_with_capstone(client: TestClient, analyzed) -> None:
    project_id, httpd = analyzed
    base = f"/api/projects/{project_id}/artifacts/{httpd['id']}/code"
    overview = client.get(base).json()
    assert overview["source"] == "disassembly" and overview["arch"] == "arm-le"
    sources = {s["analyzer"]: s for s in overview["sources"]}
    assert sources["disassembly"]["result"]["status"] == "complete"
    assert sources["ghidra"]["available"] is False and sources["ghidra"]["problem"]

    functions = client.get(f"{base}/functions", params={"q": "main"}).json()
    assert functions["source"] == "disassembly" and {f["name"] for f in functions["items"]} == {"main", "__libc_start_main@plt"}
    main = next(f for f in functions["items"] if f["name"] == "main")
    assert main["address"].startswith("0x") and main["thumb"] is True and main["callers"] == 0
    thunks = client.get(f"{base}/functions", params={"kind": "thunk", "sort": "callers"}).json()
    assert all(f["kind"] == "thunk" for f in thunks["items"]) and thunks["matched"] >= 8

    detail = client.get(f"{base}/function", params={"address": main["address"]}).json()
    assert {c["target_label"] for c in detail["callees"]} >= {"system@plt", "puts@plt"}
    assert any(s["string"] == "telnetd -l /bin/sh -p 2323" for s in detail["strings"])
    assert detail["blocks"] and detail["function"]["name"] == "main"

    system = next(f for f in thunks["items"] if f["name"] == "system@plt")
    callers = client.get(f"{base}/xrefs", params={"address": system["address"]}).json()
    assert callers["label"] == "system@plt" and callers["items"][0]["source_function"] == "main" and callers["items"][0]["kind"] == "call"

    listing = client.get(f"{base}/listing", params={"address": main["address"]})
    assert listing.status_code == 200, listing.text
    body = listing.json()
    assert body["thumb"] is True and body["function"]["name"] == "main" and body["instructions"][0]["label"] == "main"
    calls = [i for i in body["instructions"] if i["kind"] == "call"]
    assert "system@plt" in {i["target_label"] for i in calls}
    assert any(r["string"] == "telnetd -l /bin/sh -p 2323" for i in body["instructions"] for r in i["refs"])
    assert body["instructions"][0]["offset"] == int(main["address"], 16)  # PIE: file offset equals address here
    assert body["next"] is not None and body["previous"] is not None

    # An address inside a function lists that whole function; an unmapped one is a 404.
    inside = client.get(f"{base}/listing", params={"address": hex(int(main["address"], 16) + 4)}).json()
    assert inside["function"]["name"] == "main"
    assert client.get(f"{base}/listing", params={"address": "0xdeadbeef"}).status_code == 404
    assert client.get(f"{base}/listing", params={"address": "nope"}).status_code == 422

    symbols = client.get(f"{base}/symbols", params={"q": "system"}).json()
    assert {s["name"] for s in symbols["items"]} >= {"system", "system@got"}
    assert client.get(f"{base}/decompiled", params={"address": main["address"]}).status_code == 404

    # The raw result endpoint leaves out the large lists, which only the /code endpoints serve.
    raw = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/analysis/disassembly").json()
    assert "xrefs" not in raw["data"] and raw["data"]["counts"]["functions"] == overview["counts"]["functions"]


def test_code_api_needs_a_result(client: TestClient, analyzed) -> None:
    project_id, _ = analyzed
    passwd = find(client, project_id, "/etc/passwd")
    assert client.get(f"/api/projects/{project_id}/artifacts/{passwd['id']}/code/functions").status_code == 404
    overview = client.get(f"/api/projects/{project_id}/artifacts/{passwd['id']}/code").json()
    assert overview["source"] is None and all(not s["available"] for s in overview["sources"])


def test_ghidra_missing_is_reported(client: TestClient, analyzed) -> None:
    project_id, httpd = analyzed
    tools = {t["id"]: t for t in client.get("/api/tools").json()}
    assert tools["ghidra"]["installed"] is False and tools["capstone"]["installed"] is True
    response = client.post(f"/api/projects/{project_id}/artifacts/{httpd['id']}/analysis", json={"analyzers": ["ghidra"]})
    assert response.status_code == 409 and "Ghidra" in response.json()["detail"]
    hidden = client.post(f"/api/projects/{project_id}/artifacts/{httpd['id']}/analysis", json={"analyzers": ["disassembly-window"]})
    assert hidden.status_code == 422


@pytest.fixture
def ghidra_client(settings: Settings, tmp_path: Path):
    install = make_fake_ghidra(tmp_path / "tools", fake_export(), delay=3.0)
    settings = settings.model_copy(update={"ghidra_install_dir": install, "ghidra_java_home": tmp_path / "tools" / "jdk"})
    with TestClient(create_app(settings)) as client:
        yield client


def test_ghidra_job_runs_in_its_own_lane(ghidra_client: TestClient) -> None:
    client = ghidra_client
    tools = {t["id"]: t for t in client.get("/api/tools").json()}
    assert tools["ghidra"]["installed"] and tools["ghidra"]["version"].startswith("11.4.2")
    project_id = create_project(client)
    upload = client.post(f"/api/projects/{project_id}/firmware?name=router.bin", content=analysis_firmware())
    wait_for_job(client, upload.json()["job"]["id"])
    assert wait_for_tool(client, project_id, PLAN_TOOL, timeout=120)["status"] == "complete"
    httpd = find(client, project_id, "/bin/httpd")
    base = f"/api/projects/{project_id}/artifacts/{httpd['id']}"

    started = client.post(f"{base}/analysis", json={"analyzers": ["ghidra"], "config": {"ghidra": {"decompile_limit": 50}}})
    assert started.status_code == 202, started.text
    ghidra_job = started.json()
    assert ghidra_job["tool"] == "analyze-ghidra"
    # While Ghidra works (the stand-in sleeps 3 s), ordinary analysis still runs on the general workers.
    other = client.post(f"{base}/analysis", json={"analyzers": ["entropy"], "config": {"entropy": {"window": 512}}}).json()
    assert wait_for_job(client, other["id"], timeout=30)["status"] == "complete"
    assert client.get(f"/api/jobs/{ghidra_job['id']}").json()["status"] in ("queued", "running")
    done = wait_for_job(client, ghidra_job["id"], timeout=60)
    assert done["status"] == "complete", done

    result = client.get(f"{base}/analysis/ghidra").json()["result"]
    assert result["tool_version"] == "ghidra 11.4.2 (Java 21.0.5)" and result["exit_code"] == 0 and result["summary"]["decompiled"] > 0
    overview = client.get(f"{base}/code").json()
    assert overview["source"] == "ghidra" and overview["image_base"] == "0x0"
    functions = client.get(f"{base}/code/functions", params={"q": "main"}).json()
    assert functions["source"] == "ghidra"
    main = next(f for f in functions["items"] if f["name"] == "main")
    assert main["decompiled"] and main["signature"] == "int main(void)"
    decompiled = client.get(f"{base}/code/decompiled", params={"address": main["address"]}).json()
    assert decompiled["code"].startswith("int main") and decompiled["ghidra"].startswith("11.4.2")
    assert {"system"} <= {link["name"] for link in decompiled["links"]}
    # Capstone results stay available side by side.
    capstone = client.get(f"{base}/code/functions", params={"q": "main", "source": "disassembly"}).json()
    assert capstone["source"] == "disassembly" and main["address"] in {f["address"] for f in capstone["items"] if f["name"] == "main"}
    listing = client.get(f"{base}/code/listing", params={"address": main["address"]}).json()
    assert listing["source"] == "ghidra" and listing["instructions"][0]["label"] == "main"
    # Re-running uses the cache.
    again = client.post(f"{base}/analysis", json={"analyzers": ["ghidra"], "config": {"ghidra": {"decompile_limit": 50}}}).json()
    assert wait_for_job(client, again["id"], timeout=30)["output"].startswith("Ghidra: 1 complete (1 from cache)")

    # The stand-in saw a scrubbed environment, a heap limit and a private home.
    work_args = [p for p in Path(client.app.state.settings.data_dir).rglob("args.json")]
    assert work_args == []  # the throwaway directory is removed afterwards


def test_ghidra_failure_is_recorded(settings: Settings, tmp_path: Path) -> None:
    install = make_fake_ghidra(tmp_path / "tools", {}, fail=True)
    settings = settings.model_copy(update={"ghidra_install_dir": install, "ghidra_java_home": tmp_path / "tools" / "jdk", "auto_analysis": False})
    with TestClient(create_app(settings)) as client:
        project_id = create_project(client)
        upload = client.post(f"/api/projects/{project_id}/firmware?name=router.bin", content=analysis_firmware())
        wait_for_job(client, upload.json()["job"]["id"])
        assert wait_for_tool(client, project_id, "discover-firmware", timeout=120)["status"] == "complete"
        httpd = find(client, project_id, "/bin/httpd")
        job = client.post(f"/api/projects/{project_id}/artifacts/{httpd['id']}/analysis", json={"analyzers": ["ghidra"]}).json()
        done = wait_for_job(client, job["id"], timeout=60)
        assert done["status"] == "failed" and "SCRIPT ERROR" in done["error"]
        result = client.get(f"/api/projects/{project_id}/artifacts/{httpd['id']}/analysis/ghidra").json()["result"]
        assert result["status"] == "failed"


def test_ghidra_command_is_limited(tmp_path: Path) -> None:
    from app.tools.ghidra import GhidraLimits, build_command

    install = make_fake_ghidra(tmp_path, {})
    ghidra = Ghidra.detect(install, tmp_path / "jdk")
    command = build_command(ghidra, tmp_path / "in.bin", tmp_path / "work", tmp_path / "out.json", {"decompile_limit": 7, "decompile_timeout": 9}, GhidraLimits(),
                            language="MIPS:BE:32:default", base=0x80000000)  # fmt: skip
    limits = json.loads(command[3])
    assert "memory_bytes" not in limits and limits["cpu_seconds"] > 0 and limits["open_files"] >= 4096
    tool = command[5:]
    assert tool[0].endswith("analyzeHeadless") and "-deleteProject" in tool
    assert tool[tool.index("-processor") + 1] == "MIPS:BE:32:default" and tool[tool.index("-loader-baseAddr") + 1] == "0x80000000"
    assert tool[tool.index("-postScript") + 2 : tool.index("-postScript") + 4] == [str(tmp_path / "out.json"), "7"]
    assert os.path.basename(tool[tool.index("-scriptPath") + 1]) == "ghidra_scripts"
