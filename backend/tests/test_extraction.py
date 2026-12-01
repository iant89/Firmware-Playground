"""Recursive extraction against synthetic and hostile inputs, without the database."""

import gzip
import hashlib
import os
import stat
import sys
import textwrap
from pathlib import Path

import pytest
from firmware_builder import FIXTURES, nested_gzip, router_firmware, tar_bytes, zip_bytes

from app.discovery.engine import Discovery, DiscoveryConfig, DiscoveryResult, _Node
from app.discovery.sandbox import Limits, run_extractor
from app.discovery.signatures import SignatureEngine, load_signatures
from app.tools.binwalk import Binwalk, collect_tree, parse_v2_table

ENGINE = SignatureEngine(load_signatures())
NO_BINWALK = Binwalk(None, None)


def discover(tmp_path: Path, data: bytes, *, binwalk: Binwalk = NO_BINWALK, name: str = "fw.bin", **config) -> DiscoveryResult:
    project = tmp_path / "project"
    (project / "firmware").mkdir(parents=True)
    firmware = project / "firmware" / "original.bin"
    firmware.write_bytes(data)
    firmware.chmod(0o444)
    engine = Discovery(project, ENGINE, binwalk, DiscoveryConfig(**config))
    return engine.run("art_root", firmware, name, hashlib.sha256(data).hexdigest())


def by_path(result: DiscoveryResult) -> dict[str, object]:
    return {a.path: a for a in result.artifacts}


def test_router_firmware_tree(tmp_path: Path) -> None:
    result = discover(tmp_path, router_firmware(), name="router.bin")
    assert result.status == "complete"
    paths = by_path(result)
    assert {"/bin/busybox", "/bin/sh", "/etc/passwd", "/etc/config/app.json", "/www/index.html", "/pkg/README"} <= set(paths)

    busybox = paths["/bin/busybox"]
    assert busybox.file_type == "ELF" and busybox.architecture == "MIPS BE"
    sh = paths["/bin/sh"]
    assert sh.kind == "symlink" and sh.details["link_target"] == "busybox"
    assert sh.details["link_resolved_id"] == busybox.id
    assert paths["/etc/passwd"].file_type == "CONFIGURATION"
    assert paths["/www/index.html"].file_type == "TEXT"
    readme = paths["/pkg/README"]
    assert readme.depth == 4  # squashfs -> pkg.tar.gz -> pkg.tar -> README

    root = result.root
    assert root.architecture == "MIPS BE"
    assert root.details["detected"] == ["U-Boot uImage", "SquashFS", "Linux kernel"]
    assert [r["kind"] for r in root.details["layout"]["regions"]] == ["structure", "padding", "structure", "padding"]

    kernel = paths["/Linux-5.10"]
    assert kernel.kind == "stream" and "Linux kernel version string" in kernel.detection


def test_provenance_is_recorded(tmp_path: Path) -> None:
    result = discover(tmp_path, router_firmware())
    carves = [e for e in result.extractions if e.format == "carve"]
    assert [(e.source_offset, e.source_size) for e in carves] == [(0, 446), (0x10000, 782)]
    squash = next(e for e in result.extractions if e.format == "squashfs")
    assert squash.tool == "PySquashfsImage" and squash.tool_version.startswith("PySquashfsImage ")
    assert squash.status == "complete" and len(squash.generated) == 14
    gz = next(e for e in result.extractions if e.format == "gzip" and e.depth == 2)
    assert gz.source_size == 382  # true compressed length, learned while decompressing
    for extraction in result.extractions:
        assert extraction.parent_artifact_id and extraction.tool and extraction.ended_at
        for artifact_id in extraction.generated:
            assert next(a for a in result.artifacts if a.id == artifact_id).extraction_id == extraction.id

    kinds = {r.kind for r in result.relationships}
    assert {"CONTAINS", "EXTRACTED_FROM", "DERIVED_FROM", "REFERENCES"} <= kinds


def test_stored_blobs_are_content_addressed_and_read_only(tmp_path: Path) -> None:
    result = discover(tmp_path, tar_bytes({"a": b"same", "b": b"same", "c": b"other"}))
    stored = {a.path: a.storage_path for a in result.artifacts if a.storage_path}
    assert stored["/a"] == stored["/b"] != stored["/c"]
    for storage in set(stored.values()):
        path = tmp_path / "project" / storage
        assert path.stat().st_mode & 0o222 == 0
        assert storage == f"artifacts/{path.name[:2]}/{hashlib.sha256(path.read_bytes()).hexdigest()}"
    assert not (tmp_path / "project" / "work").exists()


def test_path_traversal_never_leaves_the_project(tmp_path: Path) -> None:
    hostile = tar_bytes(
        {"../../../../tmp/evil": b"pwned", "/etc/passwd": b"root", "ok/../../up": b"x"},
        symlinks={"link": "/etc/shadow", "ok/escape": "../../../../../root"},
    )
    result = discover(tmp_path, hostile)
    paths = by_path(result)
    assert paths["/tmp/evil"].details["path_sanitized"] is True
    assert paths["/tmp/evil"].details["original_path"] == "../../../../tmp/evil"
    assert "/etc/passwd" in paths and "/up" in paths
    assert paths["/link"].kind == "symlink" and paths["/link"].storage_path is None
    # Only content-addressed blobs exist on disk: no names, links or directories from the archive.
    for dirpath, dirnames, filenames in os.walk(tmp_path):
        for name in filenames + dirnames:
            full = Path(dirpath) / name
            assert not full.is_symlink()
            assert name not in ("evil", "passwd", "link", "escape", "up")
    assert not Path("/tmp/evil").exists()


def test_depth_limit_stops_recursion(tmp_path: Path) -> None:
    result = discover(tmp_path, nested_gzip(6), max_depth=3)
    assert result.status == "partial"
    assert max(a.depth for a in result.artifacts) == 3
    deepest = max(result.artifacts, key=lambda a: a.depth)
    assert deepest.details.get("depth_limited") is True
    assert any("depth limit" in w for w in result.warnings)

    full = discover(tmp_path / "again", nested_gzip(6), max_depth=10)
    assert full.status == "complete" and max(a.depth for a in full.artifacts) == 6


def test_identical_content_is_expanded_once(tmp_path: Path) -> None:
    inner = gzip.compress(tar_bytes({"deep": b"content"}), mtime=0)
    result = discover(tmp_path, tar_bytes({"one.tar.gz": inner, "two.tar.gz": inner}))
    paths = by_path(result)
    assert paths["/two.tar.gz"].details["duplicate_of"] == paths["/one.tar.gz"].id
    assert sum(1 for a in result.artifacts if a.name == "deep") == 1


def test_content_matching_an_ancestor_is_not_expanded(tmp_path: Path) -> None:
    engine = Discovery(tmp_path, ENGINE, NO_BINWALK, DiscoveryConfig())
    record = type("R", (), {"sha256": "abc", "details": {}})()
    node = _Node("art_x", "x", tmp_path / "x", 1, "entry", frozenset({"abc"}), record)
    assert engine._may_expand(node) is False
    assert record.details["recursion_stopped"]


def test_decompression_bomb_is_truncated(tmp_path: Path) -> None:
    bomb = gzip.compress(bytes(64 << 20), mtime=0)
    result = discover(tmp_path, bomb, limits=Limits(max_file_bytes=1 << 20))
    stream = next(a for a in result.artifacts if a.kind == "stream")
    assert stream.size == 1 << 20 and stream.details["truncated"] is True
    gz = next(e for e in result.extractions if e.format == "gzip")
    assert gz.status == "partial"


def test_total_byte_budget(tmp_path: Path) -> None:
    files = {f"f{i}": os.urandom(100_000) for i in range(10)}
    result = discover(tmp_path, tar_bytes(files), max_total_bytes=350_000)
    assert result.status == "partial"
    assert sum(1 for a in result.artifacts if a.kind == "file") <= 4


def test_artifact_limit(tmp_path: Path) -> None:
    result = discover(tmp_path, zip_bytes({f"f{i}.txt": b"x%d" % i for i in range(50)}), max_artifacts=10)
    assert result.status == "partial"
    assert len(result.artifacts) <= 10
    assert any("limit" in w for w in result.warnings)


def test_corrupt_filesystem_fails_cleanly(tmp_path: Path) -> None:
    image = bytearray((FIXTURES / "rootfs.squashfs").read_bytes())
    for i in range(200, 700):
        image[i] ^= 0x5A
    result = discover(tmp_path, bytes(image))
    squash = next(e for e in result.extractions if e.format == "squashfs")
    assert squash.status in ("failed", "partial")
    assert squash.error


def test_unsupported_format_without_binwalk(tmp_path: Path) -> None:
    result = discover(tmp_path, (FIXTURES / "small.jffs2").read_bytes())
    jffs2 = next(e for e in result.extractions if e.format == "jffs2")
    assert jffs2.status == "unsupported" and "Binwalk" in jffs2.error
    assert result.root.detection.startswith("JFFS2 filesystem")


def test_worker_memory_limit_is_enforced(tmp_path: Path) -> None:
    source = tmp_path / "in.gz"
    source.write_bytes(gzip.compress(b"x" * 1000))
    result = run_extractor("gzip", source, tmp_path / "out", Limits(memory_bytes=4 << 20), total_bytes=1 << 20, entries=10)
    assert result.status == "failed"


def test_worker_timeout(tmp_path: Path) -> None:
    import bz2

    source = tmp_path / "in.bz2"
    source.write_bytes(bz2.compress(os.urandom(4 << 20)))
    result = run_extractor("bzip2", source, tmp_path / "out", Limits(wall_seconds=0.05), total_bytes=1 << 30, entries=10)
    assert result.timed_out and result.status in ("failed", "partial")


# --- Binwalk ---------------------------------------------------------------------------------

FAKE_BINWALK = textwrap.dedent(
    """\
    #!{python}
    import json, os, sys
    args = sys.argv[1:]
    if args == ["--version"]:
        print("binwalk 3.1.0"); sys.exit(0)
    target = args[-1]
    if "--log" in args:
        log = args[args.index("--log") + 1]
        size = os.path.getsize(target)
        json.dump([{{"Analysis": {{"file_path": target, "file_map": [
            {{"offset": 0, "size": size, "name": "jffs2", "description": "JFFS2 filesystem, little endian", "confidence": 250}}
        ]}}}}], open(log, "w"))
        sys.exit(0)
    if "-e" in args:
        out = args[args.index("-C") + 1]
        root = os.path.join(out, os.path.basename(target) + ".extracted", "0", "jffs2-root")
        os.makedirs(os.path.join(root, "etc"))
        open(os.path.join(root, "etc", "motd"), "w").write("hello jffs2\\n")
        os.symlink("/etc/shadow", os.path.join(root, "etc", "shadow-link"))
        sys.exit(0)
    sys.exit(2)
    """
)


@pytest.fixture
def fake_binwalk(tmp_path: Path) -> Binwalk:
    script = tmp_path / "bin" / "binwalk"
    script.parent.mkdir()
    script.write_text(FAKE_BINWALK.format(python=sys.executable))
    script.chmod(stat.S_IRWXU)
    found = Binwalk.detect(str(script))
    assert found.available and found.version == "3.1.0"
    return found


def test_binwalk_extracts_what_native_code_cannot(tmp_path: Path, fake_binwalk: Binwalk) -> None:
    result = discover(tmp_path, (FIXTURES / "small.jffs2").read_bytes(), binwalk=fake_binwalk)
    paths = by_path(result)
    assert paths["/etc/motd"].file_type == "CONFIGURATION"
    assert paths["/etc/shadow-link"].kind == "symlink"
    extraction = next(e for e in result.extractions if e.tool == "binwalk")
    assert extraction.tool_version == "3.1.0" and extraction.status == "complete"
    providers = {h.provider for h in result.hits}
    assert providers == {"builtin", "binwalk"}


def test_app_works_without_binwalk() -> None:
    missing = Binwalk.detect("definitely-not-binwalk")
    assert not missing.available
    hits, error = missing.scan(Path("/nonexistent"), Path("/nonexistent"), Limits())
    assert hits == [] and "not installed" in error


def test_binwalk_v2_table_parsing() -> None:
    text = textwrap.dedent(
        """\
        DECIMAL       HEXADECIMAL     DESCRIPTION
        --------------------------------------------------------------------------------
        0             0x0             uImage header, header size: 64 bytes, header CRC: 0x1, image size: 382 bytes, Data Address: 0x80000000
        65536         0x10000         Squashfs filesystem, little endian, version 4.0, compression:gzip, size: 782 bytes, 15 inodes
        70000         0x11170         Certificate in DER format (x509 v3), header length: 4, sequence length: 1
        """
    )
    hits = parse_v2_table(text)
    assert [(h.offset, h.size, h.category, h.format) for h in hits] == [
        (0, 382, "bootloader", "uimage"),
        (65536, 782, "filesystem", "squashfs"),
        (70000, None, "marker", None),
    ]


def test_collect_tree_does_not_follow_links(tmp_path: Path) -> None:
    root = tmp_path / "out" / "x.extracted" / "squashfs-root"
    (root / "dir").mkdir(parents=True)
    (root / "dir" / "file").write_text("data")
    os.symlink("/", root / "rootlink")
    entries = collect_tree(tmp_path / "out")
    paths = {e["path"]: e["type"] for e in entries}
    assert paths == {"/dir": "dir", "/dir/file": "file", "/rootlink": "symlink"}


@pytest.mark.skipif(not Binwalk.detect().available, reason="Binwalk is not installed")
def test_real_binwalk_scan(tmp_path: Path) -> None:
    result = discover(tmp_path, router_firmware(), binwalk=Binwalk.detect())
    binwalk_hits = [h for h in result.hits if h.provider == "binwalk"]
    assert any(h.label == "SquashFS" and h.offset == 0x10000 for h in binwalk_hits)
    assert result.status == "complete"
