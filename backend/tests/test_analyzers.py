"""Phase 3 analyzers on their own: entropy, strings, architecture detection, ELF, metadata, SQLite, sandbox, cache."""

import os
import struct
from dataclasses import replace
from pathlib import Path

import pytest
from elftools.elf.elffile import ELFFile
from firmware_builder import FIXTURES, elf_fixture, sqlite_bytes

from app.analysis import architecture, registry
from app.analysis.cache import AnalysisCache
from app.analysis.elf import analyze_elf
from app.analysis.entropy import analyze_entropy, classify, effective_window
from app.analysis.metadata import analyze_metadata
from app.analysis.sandbox import AnalysisLimits, Task, run_tasks
from app.analysis.sqlite_view import analyze_sqlite
from app.analysis.strings import analyze_strings
from app.analysis.strings import classify as classify_string
from app.api.analysis import parse_pattern, search_file


def write(tmp_path: Path, name: str, data: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(data)
    return path


def text_section(name: str) -> bytes:
    with open(FIXTURES / "elf" / name, "rb") as handle:
        return ELFFile(handle).get_section_by_name(".text").data()


# --- Entropy -------------------------------------------------------------------------


def test_entropy_regions_follow_the_content(tmp_path: Path) -> None:
    data = b"\xff" * 64 * 1024 + os.urandom(64 * 1024) + b"hello world " * 5000
    result = analyze_entropy(write(tmp_path, "fw.bin", data), window=4096)
    assert result["window"] == 4096 and len(result["points"]) == -(-len(data) // 4096)
    kinds = [r["class"] for r in result["regions"]]
    assert kinds[0] == "empty" and "random" in kinds and kinds[-1] == "low"
    random_region = next(r for r in result["regions"] if r["class"] == "random")
    assert random_region["offset"] == 64 * 1024 and random_region["size"] == 64 * 1024
    assert sum(r["size"] for r in result["regions"]) == len(data)
    assert 0 < result["overall"] < 8


def test_entropy_window_grows_for_large_files() -> None:
    assert effective_window(1 << 20, 64) == 256  # 1 MiB / 4096 points
    assert effective_window(100, 4096) == 4096
    assert effective_window(1 << 20, 1) == 256
    assert classify(0.0) == "empty" and classify(0.99) == "random" and classify(0.7) == "code"


def test_entropy_of_an_empty_file(tmp_path: Path) -> None:
    result = analyze_entropy(write(tmp_path, "empty", b""))
    assert result["points"] == [] and result["regions"] == [] and result["overall"] == 0.0


# --- Strings -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "category"),
    [
        ("http://192.168.1.1/cgi-bin/login", "url"),
        ("rtsp://cam.local:554/stream", "url"),
        ("admin@example.org", "email"),
        ("server=10.0.0.254", "ipv4"),
        ("fe80::1ff:fe23:4567:890a", "ipv6"),
        ("update.vendor.com", "domain"),
        ("/etc/config/admin.conf", "path"),
        ("telnetd -l /bin/sh -p 23", "command"),
        ("iptables -A INPUT -j ACCEPT", "command"),
        ("root:x:0:0:root:/root:/bin/sh", "username"),
        ("username=admin", "username"),
        ("wpa_passphrase=SuperSecret1", "password"),
        ("root:$6$salt$abcdefghijklmnopqrstuvwxyz:0:0::/:/bin/sh", "password"),
        ("AKIAABCDEFGHIJKLMNOP", "api_key"),
        ("api_key=0123456789abcdef0123", "api_key"),
        ("-----BEGIN CERTIFICATE-----", "certificate"),
        ("-----BEGIN RSA PRIVATE KEY-----", "private_key"),
        ("Firmware Version: 3.7.12", "version"),
        ("BusyBox v1.36.1 (2024-01-01)", "version"),
    ],
)
def test_string_categories(text: str, category: str) -> None:
    assert category in classify_string(text)[0]


@pytest.mark.parametrize(
    ("text", "not_category"),
    [
        ("libc.so.6", "domain"),
        ("12:30:45", "ipv6"),
        ("std::string", "ipv6"),
        ("v1.2.3.4", "ipv4"),
        ("password=%s", "password"),
        ("root:x:0:0:root:/root:/bin/sh", "password"),
        ("hello world", "command"),
    ],
)
def test_string_false_positives(text: str, not_category: str) -> None:
    assert not_category not in classify_string(text)[0]


def test_strings_encodings_sections_and_caps(tmp_path: Path) -> None:
    data = b"\0ascii string\0" + "grüße aus köln".encode() + b"\0" + "wide text".encode("utf-16le") + b"\0\0" + "big end".encode("utf-16be")
    result = analyze_strings(write(tmp_path, "s.bin", data))
    found = {(s["encoding"], s["value"]) for s in result["strings"]}
    assert ("ascii", "ascii string") in found
    assert ("utf-8", "grüße aus köln") in found
    assert ("utf-16le", "wide text") in found
    assert ("utf-16be", "big end") in found
    only_ascii = analyze_strings(write(tmp_path, "s2.bin", data), encodings=["ascii"])
    assert {s["encoding"] for s in only_ascii["strings"]} == {"ascii"}

    capped = analyze_strings(write(tmp_path, "many.bin", b"abcdef\0" * 50), max_strings=10)
    assert capped["stored"] == 10 and capped["total"] == 50 and capped["truncated"] is True

    elf = analyze_strings(FIXTURES / "elf" / "httpd-arm")
    url = next(s for s in elf["strings"] if s["value"] == "http://192.168.1.1/cgi-bin/login")
    assert url["section"] == ".rodata" and "url" in url["categories"]


def test_strings_values_are_truncated(tmp_path: Path) -> None:
    result = analyze_strings(write(tmp_path, "long.bin", b"A" * 5000))
    (entry,) = result["strings"]
    assert entry["length"] == 5000 and len(entry["value"]) == 1024


# --- Architecture ------------------------------------------------------------------------


def test_architecture_from_headers() -> None:
    assert architecture.detect(elf_fixture("httpd-arm")[:4096])["architecture"] == "ARM LE"
    mips = architecture.detect(elf_fixture("libcfg-mips.so")[:4096])
    assert (mips["architecture"], mips["endianness"], mips["bits"], mips["method"]) == ("MIPS BE", "big", 32, "ELF header")


def test_architecture_from_raw_code() -> None:
    arm = text_section("httpd-arm")
    mips = text_section("libcfg-mips.so")
    # Raw code without headers: repeat the small fixture sections so the heuristic has enough to count.
    assert architecture.detect(b"\0" * 64, mips * 20)["architecture"] == "MIPS BE"
    guess = architecture.detect(b"\0" * 64, arm * 20)
    assert guess["architecture"] in ("ARM Thumb", "ARM LE") and guess["method"] == "code idioms"
    assert guess["candidates"][0]["score"] > 0


def test_architecture_refuses_to_guess_on_random_or_compressed_data() -> None:
    noise = os.urandom(1 << 20)
    assert architecture.detect(noise[:64], noise, entropy=7.99)["confidence"] == "none"
    assert architecture.detect(noise[:64], noise)["architecture"] is None


# --- ELF ---------------------------------------------------------------------------------


def test_elf_on_truncated_and_corrupt_files(tmp_path: Path) -> None:
    data = elf_fixture("httpd-arm")
    truncated = analyze_elf(write(tmp_path, "trunc", data[:256]))
    assert truncated["architecture"] == "ARM LE"  # the header survives; tables do not
    corrupt = bytearray(data)
    struct.pack_into("<I", corrupt, 0x20, 0xFFFFFF00)  # e_shoff far past the end
    result = analyze_elf(write(tmp_path, "corrupt", bytes(corrupt)))
    assert result["architecture"] == "ARM LE"
    # Random bytes after the magic: either a clean error or a best-effort result, never a crash.
    for _ in range(20):
        try:
            junk = analyze_elf(write(tmp_path, "junk", b"\x7fELF" + os.urandom(256)))
        except ValueError:
            continue
        assert junk["format"] == "ELF"


# --- Metadata and SQLite -------------------------------------------------------------------


def test_metadata_identifies_and_measures(tmp_path: Path) -> None:
    result = analyze_metadata(FIXTURES / "elf" / "libcfg-mips.so")
    assert result["identified"]["signature"] == "elf"
    assert result["architecture"]["architecture"] == "MIPS BE"
    assert 0 < result["bytes"]["entropy"] < 8 and result["bytes"]["distinct_bytes"] > 10
    assert result["magic"].startswith("7f 45 4c 46")
    empty = analyze_metadata(write(tmp_path, "empty", b""))
    assert empty["size"] == 0 and empty["bytes"]["entropy"] == 0.0


def test_sqlite_viewer_reads_a_copy_and_skips_views(tmp_path: Path) -> None:
    path = write(tmp_path, "config.db", sqlite_bytes())
    before = path.read_bytes()
    result = analyze_sqlite(path)
    assert path.read_bytes() == before
    assert [t["name"] for t in result["tables"]] == ["users"]
    assert result["integrity"] == ["ok"]
    with pytest.raises(Exception):
        analyze_sqlite(write(tmp_path, "bad.db", b"SQLite format 3\0" + os.urandom(4000)))


# --- Sandbox -------------------------------------------------------------------------------


def test_sandbox_runs_tasks_and_survives_failures(tmp_path: Path) -> None:
    good = FIXTURES / "elf" / "libcfg-mips.so"
    junk = write(tmp_path, "junk", b"not an elf")
    tasks = [
        Task("a", "elf-analyzer", good, {}),
        Task("b", "elf-analyzer", junk, {}),
        Task("c", "entropy", good, {"window": 256}),
    ]
    outcomes = run_tasks(tasks, tmp_path / "work", AnalysisLimits(memory_bytes=1 << 30))
    assert outcomes["a"].ok and outcomes["c"].ok
    assert not outcomes["b"].ok and "not a parseable ELF" in outcomes["b"].error
    assert outcomes["a"].output.read_text().startswith("{")


def test_sandbox_kills_a_task_that_runs_too_long(tmp_path: Path) -> None:
    big = write(tmp_path, "big", os.urandom(8 << 20))
    tasks = [Task("slow", "strings", big, {"min_length": 3, "encodings": ["ascii", "utf-16be", "utf-16le", "utf-8"]}), Task("next", "entropy", big, {"window": 4096})]
    outcomes = run_tasks(tasks, tmp_path / "work", replace(AnalysisLimits(memory_bytes=1 << 30), task_wall_seconds=0))
    assert not outcomes["slow"].ok and "timed out" in outcomes["slow"].error
    # The next task got a fresh worker (and, with a zero budget, timed out too) instead of being lost.
    assert set(outcomes) == {"slow", "next"}


def test_sandbox_memory_limit_fails_cleanly(tmp_path: Path) -> None:
    outcomes = run_tasks([Task("x", "entropy", FIXTURES / "elf" / "httpd-arm", {"window": 4096})], tmp_path / "w", AnalysisLimits(memory_bytes=32 << 20))
    assert not outcomes["x"].ok and outcomes["x"].error


# --- Capabilities and cache ------------------------------------------------------------------


def test_capabilities_pick_analyzers_by_type() -> None:
    every_file = {"binary-metadata", "strings", "entropy", "yara", "config-analyzer"}
    assert {a.name for a in registry.applicable("ELF", True)} == every_file | {"elf-analyzer", "disassembly", "ghidra", "component-scan"}
    assert {a.name for a in registry.applicable("DATABASE", True)} == every_file | {"sqlite-viewer"}
    # Directories have no content; only the web application analyzer (which reads a manifest) works on them.
    assert [a.name for a in registry.applicable("DIRECTORY", False)] == ["web-analyzer"]
    assert {a.name for a in registry.automatic("ELF", True, is_root=False)} == {"elf-analyzer", "disassembly", "yara"}
    assert {a.name for a in registry.automatic("FIRMWARE", True, is_root=True)} == {"binary-metadata", "strings", "entropy", "yara"}
    assert {a.name for a in registry.automatic("TEXT", True, is_root=False)} == {"yara"}
    assert {a.name for a in registry.automatic("IMAGE", True, is_root=False)} == set()
    # Manifest analyzers are never in the per-file plan; the service finds web roots itself.
    assert "web-analyzer" not in {a.name for a in registry.automatic("FILESYSTEM", True, is_root=True)}


def test_cache_key_covers_content_version_and_config() -> None:
    entropy = registry.get("entropy")
    base = registry.cache_key("a" * 64, entropy, {"window": 4096})
    assert base == registry.cache_key("a" * 64, entropy, {"window": 4096})
    assert base != registry.cache_key("b" * 64, entropy, {"window": 4096})
    assert base != registry.cache_key("a" * 64, entropy, {"window": 256})
    assert base != registry.cache_key("a" * 64, replace(entropy, version="9.9.9"), {"window": 4096})
    strings = registry.get("strings")
    assert strings.clean_config({"encodings": ["utf-8", "ascii", "ascii"]})["encodings"] == ["ascii", "utf-8"]
    with pytest.raises(ValueError):
        strings.clean_config({"min_length": True})


def test_cache_store_round_trip(tmp_path: Path) -> None:
    cache = AnalysisCache(tmp_path)
    key = "ab" * 32
    digest = cache.put_raw(key, b'{"x": 1}')
    assert cache.has(key) and cache.get(key) == {"x": 1} and cache.output_hash(key) == digest
    assert oct(cache.path(key).stat().st_mode)[-3:] == "440"
    with pytest.raises(ValueError):
        cache.path("../../etc/passwd")


# --- Hex search ------------------------------------------------------------------------------


def test_search_patterns_and_chunk_edges(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert parse_pattern("27 05 19 56", "hex") == b"\x27\x05\x19\x56"
    assert parse_pattern("0x2705,1956", "hex") == b"\x27\x05\x19\x56"
    assert parse_pattern("ab", "utf16") == b"a\0b\0"
    for bad, mode in (("abc", "hex"), ("zz", "hex"), ("", "text"), ("x" * 300, "text")):
        with pytest.raises(ValueError):
            parse_pattern(bad, mode)
    import app.api.analysis as module

    monkeypatch.setattr(module, "SEARCH_CHUNK", 16)
    data = b"." * 14 + b"NEEDLE" + b"." * 20 + b"needle" + b"." * 9 + b"NEEDLE"
    path = write(tmp_path, "s", data)
    assert search_file(path, b"NEEDLE", ignore_case=False, start=0, limit=10) == ([14, 55], False, None)
    assert search_file(path, b"NEEDLE", ignore_case=True, start=0, limit=10)[0] == [14, 40, 55]
    assert search_file(path, b"NEEDLE", ignore_case=True, start=15, limit=1) == ([40], True, 41)
