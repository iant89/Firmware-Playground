"""Ghidra as an optional decompilation provider (spec sections 16, 27, 33 and 34).

Ghidra runs headless (`analyzeHeadless`) in its own process, started by the
dedicated Ghidra worker lane of the job runner, never in the API process. The
adapter:

- finds Ghidra (`FP_GHIDRA_INSTALL_DIR`, `GHIDRA_INSTALL_DIR`, `/opt/ghidra`
  or `analyzeHeadless` on PATH) and Java, and reads Ghidra's version;
- builds the command: import the file into a throwaway project, run the
  normal auto-analysis, then the `FirmwarePlaygroundExport.java` post-script,
  which writes one JSON file; raw images get a processor and base address;
- runs it with CPU, file-size and open-file limits, a JVM heap limit, a
  wall-clock timeout that kills the whole process group, a scrubbed
  environment and a private home directory;
- captures stdout and stderr, checks the output size, and converts Ghidra's
  JSON into the same shape as the Capstone analyzer's result (see
  app/analysis/code.py), plus decompiled C per function.

The JVM reserves far more virtual memory than it uses, so the address-space
limit used for Python workers cannot be applied here; the heap limit (MAXMEM)
and the container's memory limit do that job.

When Ghidra or Java is missing the application keeps working: the analyzer is
listed as unavailable and `/api/tools` says what is missing.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.discovery.sandbox import LIMITED_EXEC

SCRIPT_DIR = Path(__file__).with_name("ghidra_scripts")
SCRIPT_NAME = "FirmwarePlaygroundExport.java"
DEFAULT_LOCATIONS = (Path("/opt/ghidra"), Path("/usr/share/ghidra"), Path("/usr/local/ghidra"))
MAX_DECOMPILED_TOTAL = 48 << 20

# Ghidra language processor names -> code.py architecture families
PROCESSORS = {"ARM": "arm", "AARCH64": "arm64", "MIPS": "mips", "x86": "x86", "PowerPC": "ppc", "RISCV": "riscv",
              "SuperH": "sh", "SuperH4": "sh", "sparc": "sparc", "Sparc": "sparc"}  # fmt: skip


class GhidraError(Exception):
    pass


@dataclass
class Ghidra:
    install_dir: Path | None
    version: str | None
    java: str | None
    java_version: str | None
    problem: str | None = None

    @property
    def available(self) -> bool:
        return self.install_dir is not None and self.version is not None and self.java is not None

    @property
    def headless(self) -> Path | None:
        return self.install_dir / "support" / "analyzeHeadless" if self.install_dir else None

    @property
    def label(self) -> str | None:
        """Version string recorded with every result (spec section 50)."""
        if not self.available:
            return None
        return f"{self.version} (Java {self.java_version or '?'})"

    @classmethod
    def detect(cls, install_dir: Path | None = None, java_home: Path | None = None) -> Ghidra:
        candidates: list[Path] = []
        if install_dir:
            candidates.append(Path(install_dir))
        if os.environ.get("GHIDRA_INSTALL_DIR"):
            candidates.append(Path(os.environ["GHIDRA_INSTALL_DIR"]))
        on_path = shutil.which("analyzeHeadless")
        if on_path:
            candidates.append(Path(on_path).resolve().parent.parent)
        candidates.extend(DEFAULT_LOCATIONS)
        found = None
        for path in candidates:
            if (path / "support" / "analyzeHeadless").is_file() and (path / "Ghidra" / "application.properties").is_file():
                found = path
                break
        if found is None:
            return cls(None, None, None, None, problem="Ghidra not found. Set FP_GHIDRA_INSTALL_DIR to the Ghidra installation directory.")
        version = read_version(found / "Ghidra" / "application.properties")
        java = _find_java(java_home)
        if java is None:
            return cls(found, version, None, None, problem="Java not found. Ghidra needs a JDK (17 or 21); set FP_GHIDRA_JAVA_HOME.")
        return cls(found, version, java, java_version(java))


def read_version(path: Path) -> str | None:
    props: dict[str, str] = {}
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()[:200]:
            if "=" in line and not line.lstrip().startswith("#"):
                key, _, value = line.partition("=")
                props[key.strip()] = value.strip()
    except OSError:
        return None
    version = props.get("application.version")
    if not version:
        return None
    release = props.get("application.release.name")
    return f"{version} {release}" if release and release not in ("PUBLIC", "") else version


def _find_java(java_home: Path | None) -> str | None:
    homes = [java_home] if java_home else []
    if os.environ.get("JAVA_HOME"):
        homes.append(Path(os.environ["JAVA_HOME"]))
    for home in homes:
        candidate = Path(home) / "bin" / "java"
        if candidate.is_file():
            return str(candidate)
    return shutil.which("java")


def java_version(java: str) -> str | None:
    try:
        proc = subprocess.run([java, "-version"], capture_output=True, timeout=20, env=_java_probe_env(), check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    match = re.search(rb'version "([^"]+)"', proc.stderr + proc.stdout)
    return match.group(1).decode() if match else None


def _java_probe_env() -> dict[str, str]:
    return {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}


@dataclass(frozen=True)
class GhidraLimits:
    timeout_s: int = 1800
    analysis_timeout_s: int = 1200
    max_memory: str = "2G"
    cpus: int = 2
    max_output_bytes: int = 256 << 20
    cpu_seconds: int = 3600
    max_xrefs: int = 1_000_000
    max_symbols: int = 100_000


@dataclass
class RunRecord:
    """Execution metadata for the result row (spec sections 33 and 50)."""

    command: list[str]
    exit_code: int | None
    seconds: float
    stdout_tail: str
    stderr_tail: str
    timed_out: bool


def build_command(ghidra: Ghidra, input_path: Path, work: Path, output: Path, config: dict[str, Any], limits: GhidraLimits, *, language: str | None, base: int | None) -> list[str]:
    assert ghidra.headless is not None
    project = work / "project"
    project.mkdir(parents=True, exist_ok=True)
    tool = [
        str(ghidra.headless),
        str(project),
        "fp",
        "-import",
        str(input_path),
        "-scriptPath",
        str(SCRIPT_DIR),
        "-postScript",
        SCRIPT_NAME,
        str(output),
        str(int(config.get("decompile_limit", 2000))),
        str(int(config.get("decompile_timeout", 30))),
        str(limits.max_xrefs),
        str(limits.max_symbols),
        "-deleteProject",
        "-analysisTimeoutPerFile",
        str(limits.analysis_timeout_s),
        "-max-cpu",
        str(max(1, limits.cpus)),
    ]
    if language:
        tool += ["-loader", "BinaryLoader", "-processor", language]
        if base:
            tool += ["-loader-baseAddr", f"0x{base:x}"]
    rlimits = {"cpu_seconds": limits.cpu_seconds, "file_bytes": max(limits.max_output_bytes, 4 << 30), "open_files": 8192}
    return [sys.executable, "-I", str(LIMITED_EXEC), json.dumps(rlimits), "--", *tool]


def run(ghidra: Ghidra, input_path: Path, work: Path, config: dict[str, Any], limits: GhidraLimits, *, language: str | None = None, base: int | None = None) -> tuple[dict[str, Any], RunRecord]:
    """Runs Ghidra on one file and returns its raw export plus execution metadata. Raises GhidraError on failure."""
    if not ghidra.available:
        raise GhidraError(ghidra.problem or "Ghidra is not installed")
    work.mkdir(parents=True, exist_ok=True)
    home = work / "home"
    home.mkdir(exist_ok=True)
    output = work / "export.json"
    command = build_command(ghidra, input_path, work, output, config, limits, language=language, base=base)
    java_home = str(Path(ghidra.java).resolve().parent.parent) if ghidra.java else ""
    env = {
        "PATH": f"{Path(ghidra.java).parent}:/usr/local/bin:/usr/bin:/bin" if ghidra.java else "/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "HOME": str(home),
        "JAVA_HOME": java_home,
        "MAXMEM": limits.max_memory,
        # Keep Ghidra's settings and caches inside the throwaway directory, and the JVM off the network.
        "_JAVA_OPTIONS": f"-Duser.home={home} -Djava.io.tmpdir={work} -Djava.awt.headless=true",
        "TMPDIR": str(work),
    }
    started = time.monotonic()
    stdout_path, stderr_path = work / "stdout.log", work / "stderr.log"
    with stdout_path.open("wb") as out, stderr_path.open("wb") as err:
        proc = subprocess.Popen(command, cwd=work, env=env, stdin=subprocess.DEVNULL, stdout=out, stderr=err, start_new_session=True)
        timed_out = False
        try:
            proc.wait(timeout=limits.timeout_s)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
    record = RunRecord(
        command=command[4:],
        exit_code=proc.returncode,
        seconds=time.monotonic() - started,
        stdout_tail=_tail(stdout_path),
        stderr_tail=_tail(stderr_path),
        timed_out=timed_out,
    )
    if timed_out:
        raise GhidraError(f"Ghidra timed out after {limits.timeout_s} s")
    if not output.is_file():
        reason = _failure_reason(record)
        raise GhidraError(f"Ghidra produced no export (exit code {proc.returncode}){': ' + reason if reason else ''}")
    size = output.stat().st_size
    if size > limits.max_output_bytes:
        raise GhidraError(f"Ghidra export is {size:,} bytes, over the {limits.max_output_bytes:,} byte limit")
    try:
        raw = json.loads(output.read_bytes())
    except (ValueError, UnicodeDecodeError) as exc:
        raise GhidraError(f"Ghidra export is not valid JSON ({exc}); the post-script may have been interrupted") from exc
    if not isinstance(raw, dict):
        raise GhidraError("Ghidra export is not a JSON object")
    return raw, record


def _tail(path: Path, size: int = 4000) -> str:
    try:
        with path.open("rb") as handle:
            handle.seek(max(0, path.stat().st_size - size))
            return handle.read().decode("utf-8", "replace")
    except OSError:
        return ""


def _failure_reason(record: RunRecord) -> str:
    text = record.stdout_tail + "\n" + record.stderr_tail
    for pattern in (r"ERROR .*", r"Exception.*", r"Error: .*"):
        match = re.search(pattern, text)
        if match:
            return match.group(0)[:300]
    return text.strip().splitlines()[-1][:300] if text.strip() else ""


# --- Normalization -----------------------------------------------------------------------


def _addr(value: Any) -> int | None:
    if isinstance(value, int):
        return value
    if not isinstance(value, str) or not value:
        return None
    try:
        return int(value, 16)
    except ValueError:
        return None


def _parse_base(value: Any) -> int | None:
    if value is None:
        return None
    text = str(value).strip().lower()
    try:
        return int(text, 16) if text.startswith("0x") or re.search("[a-f]", text) else int(text)
    except ValueError:
        return None


def arch_for(program: dict[str, Any]) -> tuple[str | None, str | None]:
    """(code.py arch key, label) for a Ghidra language id such as `ARM:LE:32:v8`."""
    from app.analysis.code import ARCHES

    language = str(program.get("language") or "")
    parts = language.split(":")
    if len(parts) < 3:
        return None, language or None
    family = PROCESSORS.get(parts[0])
    little = parts[1] == "LE"
    try:
        bits = int(parts[2])
    except ValueError:
        bits = 32
    for spec in ARCHES.values():
        if spec.family != family or spec.key == "thumb-le":
            continue
        if family in ("x86", "mips", "ppc", "riscv", "sparc") and spec.bits != bits:
            continue
        if family in ("arm", "mips", "ppc", "sh") and spec.little != little:
            continue
        return spec.key, spec.label
    return None, language


def normalize(raw: dict[str, Any], *, ghidra_label: str | None, record: RunRecord | None = None) -> dict[str, Any]:
    """Ghidra's export -> the code-analysis result shape (functions, symbols, xrefs, strings, labels, regions) + decompiled code."""
    program = raw.get("program") or {}
    arch, arch_label = arch_for(program)
    bits = int(program.get("pointer_size") or 4) * 8
    mask = (1 << max(bits, 32)) - 1
    image_base = _addr(program.get("image_base")) or 0
    original = _parse_base(program.get("original_image_base"))
    # Ghidra may load position-independent ELF files at its own base (0x10000 or 0x100000). Shift back to the file's addresses.
    delta = (image_base - original) if original is not None else 0

    def fix(value: Any) -> int | None:
        a = _addr(value)
        return None if a is None else (a - delta) & mask

    regions = []
    for block in raw.get("memory") or []:
        start = fix(block.get("start"))
        size = int(block.get("size") or 0)
        offset = int(block.get("file_offset", -1))
        if start is None or size <= 0 or offset < 0:
            continue
        regions.append({"name": str(block.get("name"))[:64], "start": start, "end": start + size, "offset": offset, "executable": bool(block.get("execute"))})

    labels: dict[int, str] = {}
    functions = []
    thunk_names: dict[str, list[int]] = {}
    for f in raw.get("functions") or []:
        address = fix(f.get("address"))
        if address is None or f.get("external"):
            continue
        name = str(f.get("name") or f"FUN_{address:x}")[:256]
        blocks = []
        for b in f.get("blocks") or []:
            try:
                start, last, succs = fix(b[0]), fix(b[1]), [fix(s) for s in b[2]]
            except (IndexError, TypeError):
                continue
            if start is None or last is None:
                continue
            blocks.append([start, last + 1, sorted(s for s in succs if s is not None)])
        blocks.sort()
        end = (fix(f.get("end")) or address) + 1
        thunk_for = f.get("thunk_for") if f.get("thunk") else None
        if thunk_for:
            thunk_names.setdefault(str(thunk_for), []).append(address)
        functions.append(
            {"address": address, "name": name, "end": end, "size": int(f.get("size") or 0), "thumb": bool(f.get("thumb")), "source": "ghidra",
             "kind": "thunk" if f.get("thunk") else "function", "thunk_for": thunk_for, "instructions": None, "blocks": blocks,
             "calls": int(f.get("calls") or 0), "error": None, "signature": f.get("signature"), "calling_convention": f.get("calling_convention")}  # fmt: skip
        )
        labels[address] = name
    functions.sort(key=lambda fn: fn["address"])

    symbols = []
    for s in raw.get("symbols") or []:
        address = fix(s.get("address"))
        if address is None:
            continue
        name = str(s.get("name") or "")[:256]
        if not name:
            continue
        symbols.append({"name": name, "address": address, "size": None, "type": str(s.get("type") or "").upper()[:32], "binding": "GLOBAL" if s.get("global") else "LOCAL",
                        "section": None, "source": str(s.get("source") or "ghidra").lower()[:32], "undefined": False, "thumb": False})  # fmt: skip
        if s.get("primary"):
            labels.setdefault(address, name)

    imports = []
    for ext in raw.get("externals") or []:
        name = str(ext.get("name") or "")[:256]
        if not name:
            continue
        thunks = thunk_names.get(name, [])
        imports.append({"name": name, "library": ext.get("library"), "slot": thunks[0] if thunks else None, "thunks": thunks})

    xfrom, xto, xkind = [], [], []
    ext_index = {imp["name"]: imp for imp in imports}
    for item in raw.get("xrefs") or []:
        try:
            src, dst, kind = item[0], item[1], item[2]
        except (IndexError, TypeError, KeyError):
            continue
        source = fix(src)
        if source is None or kind not in ("c", "j", "d"):
            continue
        if isinstance(dst, str) and dst.startswith("ext:"):
            imp = ext_index.get(dst[4:])
            target = imp["slot"] if imp else None
        else:
            target = fix(dst)
        if target is None:
            continue
        xfrom.append(source)
        xto.append(target)
        xkind.append(kind)

    strings = []
    for item in raw.get("strings") or []:
        try:
            address, value = fix(item[0]), str(item[1])
        except (IndexError, TypeError):
            continue
        if address is not None:
            strings.append([address, value[:512]])

    decompiled: dict[str, dict[str, Any]] = {}
    total = 0
    failed = 0
    for item in raw.get("decompiled") or []:
        address = fix(item.get("address"))
        if address is None:
            continue
        code = item.get("code")
        if isinstance(code, str):
            if total + len(code) > MAX_DECOMPILED_TOTAL:
                break
            total += len(code)
        else:
            code = None
            failed += 1
        decompiled[f"{address:x}"] = {"code": code, "error": (str(item.get("error"))[:300] if item.get("error") else None)}

    truncated = [k for k, flag in (("symbols", raw.get("symbols_truncated")), ("xrefs", raw.get("xrefs_truncated")), ("decompiled", raw.get("decompile_limit_reached"))) if flag]
    if raw.get("decompiler_error"):
        truncated.append("decompiler")
    kinds = {"c": xkind.count("c"), "j": xkind.count("j"), "d": xkind.count("d")}
    return {
        "format": str(program.get("format") or "")[:64],
        "provider": "ghidra",
        "ghidra": ghidra_label,
        "language": program.get("language"),
        "compiler": program.get("compiler"),
        "arch": arch,
        "arch_label": arch_label,
        "family": PROCESSORS.get(str(program.get("language") or "").split(":")[0]),
        "bits": bits,
        "endianness": "big" if program.get("big_endian") else "little",
        "image_base": (image_base - delta) & mask,
        "ghidra_image_base": image_base,
        "regions": regions,
        "functions": functions,
        "symbols": symbols,
        "imports": imports,
        "labels": [[a, n] for a, n in sorted(labels.items())],
        "xrefs": {"from": xfrom, "to": xto, "kind": xkind},
        "strings": strings,
        "decompiled": decompiled,
        "counts": {
            "functions": len(functions),
            "symbols": len(symbols),
            "imports": len(imports),
            "xrefs": len(xfrom),
            "calls": kinds["c"],
            "jumps": kinds["j"],
            "data_refs": kinds["d"],
            "strings": len(strings),
            "decompiled": sum(1 for d in decompiled.values() if d["code"]),
            "decompile_failed": failed,
        },
        "truncated": truncated,
        "warnings": [str(raw["decompiler_error"])[:300]] if raw.get("decompiler_error") else [],
        "seconds": round(record.seconds, 3) if record else None,
        "execution": {
            "command": record.command,
            "exit_code": record.exit_code,
            "stdout": record.stdout_tail[-2000:],
            "stderr": record.stderr_tail[-2000:],
        }
        if record
        else None,
    }


def run_ghidra(path: Path, **config: Any) -> dict[str, Any]:  # pragma: no cover - registry entry point only
    """Ghidra never runs in the Python analysis worker; the Ghidra job lane calls `run` directly."""
    raise RuntimeError("Ghidra runs in its own worker lane, not in the analysis sandbox")
