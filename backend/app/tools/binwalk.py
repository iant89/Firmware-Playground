"""Binwalk as an optional external provider (spec section 10).

Binwalk output is normalized into `BinwalkHit` records, which the discovery
engine turns into the same signature hits and artifacts as the built-in engine.
Nothing outside this module sees Binwalk's own output format. When Binwalk is not
installed, `Binwalk.detect()` returns an unavailable provider and discovery runs
on the built-in engine alone.

Binwalk 2.x prints a text table; Binwalk 3.x writes JSON with `--log`. Both are
handled.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.discovery.sandbox import SAFE_ENV, Limits, run_tool

ROW = re.compile(r"^(\d+)\s+0x([0-9A-Fa-f]+)\s+(.+)$")
SIZE_IN_TEXT = re.compile(r"([\w ]*?)\bsize:\s*(\d+)\s*bytes", re.IGNORECASE)
VERSION = re.compile(r"(\d+\.\d+(?:\.\d+)?)")

# Keyword -> (category, format, label). First match wins, so order matters.
KEYWORDS: list[tuple[str, str, str | None, str]] = [
    ("squashfs", "filesystem", "squashfs", "SquashFS"),
    ("jffs2", "filesystem", "jffs2", "JFFS2"),
    ("cramfs", "filesystem", "cramfs", "CramFS"),
    ("ubifs", "filesystem", "ubi", "UBIFS"),
    ("ubi image", "filesystem", "ubi", "UBI"),
    ("ubi erase count", "filesystem", "ubi", "UBI"),
    ("yaffs", "filesystem", "yaffs", "YAFFS"),
    ("romfs", "filesystem", "romfs", "romfs"),
    ("linux ext", "filesystem", "ext", "ext2/3/4"),
    ("ext2 filesystem", "filesystem", "ext", "ext2/3/4"),
    ("ext3 filesystem", "filesystem", "ext", "ext2/3/4"),
    ("ext4 filesystem", "filesystem", "ext", "ext2/3/4"),
    ("uimage", "bootloader", "uimage", "U-Boot uImage"),
    ("u-boot", "marker", None, "U-Boot"),
    ("trx firmware", "firmware-header", "trx", "TRX firmware"),
    ("device tree", "device-tree", None, "Device tree / FIT"),
    ("linux kernel", "marker", None, "Linux kernel"),
    ("elf,", "executable", None, "ELF"),
    ("posix tar", "archive", "tar", "TAR"),
    ("tar archive", "archive", "tar", "TAR"),
    ("cpio", "archive", "cpio", "CPIO"),
    ("zip archive", "archive", "zip", "ZIP"),
    ("7-zip", "archive", "7z", "7-Zip"),
    ("gzip", "compressed", "gzip", "GZIP"),
    ("xz compressed", "compressed", "xz", "XZ"),
    ("lzma compressed", "compressed", "lzma", "LZMA"),
    ("bzip2", "compressed", "bzip2", "BZIP2"),
    ("certificate", "marker", None, "Certificate"),
    ("private key", "marker", None, "Private key"),
]


@dataclass
class BinwalkHit:
    offset: int
    size: int | None
    description: str
    category: str
    format: str | None
    label: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "size": self.size,
            "description": self.description,
            "category": self.category,
            "format": self.format,
            "label": self.label,
        }


def classify(description: str, name: str | None = None) -> tuple[str, str | None, str]:
    text = f"{name or ''} {description}".lower()
    for keyword, category, fmt, label in KEYWORDS:
        if keyword in text:
            return category, fmt, label
    return "marker", None, description.split(",", 1)[0][:64] or "Binwalk result"


def parse_v2_table(text: str) -> list[BinwalkHit]:
    hits = []
    for line in text.splitlines():
        row = ROW.match(line.strip())
        if not row:
            continue
        description = row.group(3).strip()
        category, fmt, label = classify(description)
        hits.append(BinwalkHit(int(row.group(1)), _size_from_text(description), description[:500], category, fmt, label))
    return hits


def _size_from_text(description: str) -> int | None:
    """Binwalk 2 puts sizes in the description. "header size" is not the structure's size."""
    for prefix, value in SIZE_IN_TEXT.findall(description):
        if not prefix.strip().lower().endswith("header"):
            return int(value)
    return None


def parse_v3_json(data: Any) -> list[BinwalkHit]:
    """Binwalk 3 writes a list of {"Analysis": {"file_map": [...]}} objects."""
    hits = []
    items = data if isinstance(data, list) else [data]
    for item in items:
        if not isinstance(item, dict):
            continue
        analysis = item.get("Analysis", item)
        for result in analysis.get("file_map", []) if isinstance(analysis, dict) else []:
            if not isinstance(result, dict) or not isinstance(result.get("offset"), int):
                continue
            description = str(result.get("description", ""))[:500]
            category, fmt, label = classify(description, result.get("name"))
            size = result.get("size")
            hits.append(BinwalkHit(result["offset"], size if isinstance(size, int) and size > 0 else None, description, category, fmt, label))
    return hits


@dataclass
class Binwalk:
    path: str | None
    version: str | None

    @property
    def available(self) -> bool:
        return self.path is not None

    @property
    def major(self) -> int:
        try:
            return int((self.version or "0").split(".", 1)[0])
        except ValueError:
            return 0

    @classmethod
    def detect(cls, executable: str | None = None) -> Binwalk:
        path = shutil.which(executable or "binwalk", path=SAFE_ENV["PATH"] + os.pathsep + os.environ.get("PATH", ""))
        if not path:
            return cls(None, None)
        version = None
        for args in (["--version"], ["--help"]):
            try:
                proc = subprocess.run([path, *args], capture_output=True, timeout=20, env=SAFE_ENV, stdin=subprocess.DEVNULL)
            except (OSError, subprocess.TimeoutExpired):
                continue
            text = (proc.stdout + proc.stderr).decode("utf-8", "replace")
            found = re.search(r"[Bb]inwalk\s+v?(\d+\.\d+(?:\.\d+)?)", text) or VERSION.search(text)
            if found:
                version = found.group(1)
                break
        return cls(path, version)

    def scan(self, target: Path, workdir: Path, limits: Limits) -> tuple[list[BinwalkHit], str | None]:
        """Signature scan. Returns (hits, error)."""
        if not self.path:
            return [], "Binwalk is not installed"
        workdir.mkdir(parents=True, exist_ok=True)
        if self.major >= 3:
            log = workdir / "binwalk.json"
            code, timed_out, output = run_tool([self.path, "--quiet", "--log", str(log), str(target)], cwd=workdir, limits=limits)
            if timed_out:
                return [], "Binwalk scan timed out"
            try:
                return parse_v3_json(json.loads(log.read_text())), None
            except (OSError, json.JSONDecodeError) as exc:
                return [], f"could not read Binwalk output: {exc}"
        code, timed_out, output = run_tool([self.path, str(target)], cwd=workdir, limits=limits)
        if timed_out:
            return [], "Binwalk scan timed out"
        if code not in (0, None) and not ROW.search(output):
            return [], f"Binwalk exited with code {code}"
        return parse_v2_table(output), None

    def extract(self, target: Path, out_dir: Path, limits: Limits) -> tuple[bool, str | None]:
        """Extracts into `out_dir`. Returns (ran, error). Ingesting the output is the caller's job."""
        if not self.path:
            return False, "Binwalk is not installed"
        out_dir.mkdir(parents=True, exist_ok=True)
        argv = [self.path, "-e", "-C", str(out_dir)]
        if self.major < 3 and os.geteuid() == 0:
            argv.append("--run-as=root")  # Binwalk 2 refuses to extract as root without this
        if self.major >= 3:
            argv.append("--quiet")
        argv.append(str(target))
        code, timed_out, output = run_tool(argv, cwd=out_dir, limits=limits)
        if timed_out:
            return True, f"Binwalk extraction timed out after {limits.wall_seconds} s"
        if code not in (0, None):
            return True, f"Binwalk exited with code {code}: {output.strip()[-300:]}"
        return True, None


def collect_tree(root: Path, input_size: int | None = None) -> list[dict[str, Any]]:
    """Walks Binwalk's output without following links and returns manifest-style entries.

    When Binwalk produced filesystem roots (`squashfs-root`, `jffs2-root`, ...),
    only their contents are kept; the carved copies next to them are dropped.
    """
    fs_roots = sorted(p for p in root.rglob("*-root*") if p.is_dir() and not p.is_symlink() and len(p.relative_to(root).parts) <= 4)
    fs_roots = [p for p in fs_roots if not any(other in p.parents for other in fs_roots)]
    bases = fs_roots
    if not bases:
        wrappers = [p for p in root.iterdir() if p.is_dir() and not p.is_symlink() and p.name.endswith(".extracted")]
        bases = wrappers if len(wrappers) == 1 else [root]
    entries: list[dict[str, Any]] = []
    for base in bases:
        prefix = "" if len(bases) == 1 else "/" + base.name
        for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
            current = Path(dirpath)
            for name in sorted(dirnames + filenames):
                full = current / name
                rel = prefix + "/" + full.relative_to(base).as_posix()
                try:
                    info = full.lstat()
                except OSError:
                    continue
                mode = info.st_mode
                if not fs_roots and current == base and _is_carved_copy(name, info.st_size, input_size):
                    continue
                if os.path.islink(full):
                    entries.append({"path": rel, "type": "symlink", "target": os.readlink(full)[:4096], "mode": mode & 0o7777})
                elif os.path.isdir(full):
                    entries.append({"path": rel, "type": "dir", "mode": mode & 0o7777})
                elif os.path.isfile(full):
                    entries.append({"path": rel, "type": "file", "local": str(full), "size": info.st_size, "mode": mode & 0o7777})
                else:
                    entries.append({"path": rel, "type": "device", "mode": mode & 0o7777})
    return entries


def _is_carved_copy(name: str, size: int, input_size: int | None) -> bool:
    return bool(re.fullmatch(r"[0-9A-Fa-f]+(\.\w+)?", name)) and input_size is not None and size >= input_size * 0.9
