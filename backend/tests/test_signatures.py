import gzip
import os
import struct
from pathlib import Path

import pytest
from firmware_builder import kernel_blob, router_firmware, tar_bytes, uimage, zip_bytes

from app.discovery import parsers
from app.discovery.signatures import SignatureEngine, SignatureError, load_signatures, parse_definitions
from app.discovery.source import BytesSource
from app.discovery.structure import detect_structure


@pytest.fixture(scope="module")
def engine() -> SignatureEngine:
    return SignatureEngine(load_signatures())


def scan(engine: SignatureEngine, data: bytes):
    return engine.scan(BytesSource(data))


def test_builtin_signatures_cover_the_spec_list() -> None:
    labels = {s.label for s in load_signatures()}
    for expected in ["ELF", "PE executable", "Mach-O", "U-Boot uImage", "Device tree / FIT", "SquashFS", "CramFS",
                     "JFFS2", "CPIO", "TAR", "GZIP", "XZ", "LZMA", "ZIP", "7-Zip", "ext2/3/4", "TRX firmware"]:  # fmt: skip
        assert expected in labels


def test_router_firmware_layout(engine: SignatureEngine) -> None:
    data = router_firmware()
    hits = scan(engine, data)
    by_offset = {h.offset: h for h in hits}
    assert by_offset[0].signature.name == "uimage"
    assert by_offset[0].match.details["image_name"] == "Linux-5.10"
    assert by_offset[0].match.architecture == "MIPS"
    assert by_offset[0x10000].signature.name == "squashfs-le"
    assert by_offset[0x10000].size == 782

    layout = detect_structure(BytesSource(data), hits)
    kinds = [(r.kind, r.offset) for r in layout.regions]
    assert kinds[0] == ("structure", 0)
    assert ("padding", by_offset[0].size) in kinds
    assert ("structure", 0x10000) in kinds
    assert layout.regions[-1].kind == "padding"
    assert layout.detected == ["U-Boot uImage", "SquashFS"]
    assert layout.whole_file() is None


def test_corrupt_uimage_header_crc_is_rejected(engine: SignatureEngine) -> None:
    image = bytearray(uimage(gzip.compress(kernel_blob())))
    image[40] ^= 0xFF  # inside the name: header CRC no longer matches
    assert not [h for h in scan(engine, bytes(image)) if h.signature.name == "uimage"]


def test_members_inside_a_known_container_are_not_reported_again(engine: SignatureEngine) -> None:
    inner = tar_bytes({"a.txt": b"a"})
    archive = zip_bytes({f"f{i}.tar": inner for i in range(20)})
    hits = scan(engine, b"\0" * 100 + archive)
    assert [h.signature.name for h in hits] == ["zip"]
    assert hits[0].size == len(archive)


def test_whole_file_structure(engine: SignatureEngine) -> None:
    data = gzip.compress(b"x" * 1000)
    hits = scan(engine, data)
    layout = detect_structure(BytesSource(data), hits)
    assert layout.whole_file() is not None
    assert layout.whole_file().hit.signature.name == "gzip"


def test_markers_and_elf_architecture(engine: SignatureEngine) -> None:
    elf = (
        b"\x7fELF\x01\x02\x01" + bytes(9)
        + struct.pack(">HHIIIIIHHHHHH", 2, 8, 1, 0, 0, 0, 0, 52, 0, 0, 0, 0, 0)
    )  # fmt: skip
    data = b"\x55" * 64 + elf + b"\0" * 100 + b"U-Boot 2020.04 (Jan 01 2021)\0" + kernel_blob()
    hits = scan(engine, data)
    names = [h.signature.name for h in hits]
    assert "elf" in names and "uboot-banner" in names and "linux-banner" in names
    elf_hit = next(h for h in hits if h.signature.name == "elf")
    assert elf_hit.match.architecture == "MIPS BE"
    linux = next(h for h in hits if h.signature.name == "linux-banner")
    assert linux.match.details["version"] == "5.10.0"


def test_random_data_has_no_false_positives(engine: SignatureEngine) -> None:
    rng = __import__("random").Random(1234)
    data = bytes(rng.getrandbits(8) for _ in range(2 << 20))
    hits = scan(engine, data)
    assert all(h.match.confidence != "high" or h.signature.category == "executable" for h in hits)
    assert len(hits) < 5


def test_hostile_headers_do_not_crash(engine: SignatureEngine) -> None:
    """Every magic followed by junk, truncated, or with absurd length fields."""
    junk = []
    for sig in engine.signatures:
        prefix = b"\xff" * sig.magic_offset
        junk += [prefix + sig.magic, prefix + sig.magic + b"\xff" * 64, prefix + sig.magic + os.urandom(600)]
    for blob in junk:
        scan(engine, blob)
        engine.identify(BytesSource(blob))


def test_identify_only_looks_at_offset_zero(engine: SignatureEngine) -> None:
    data = gzip.compress(b"hello" * 100)
    assert engine.identify(BytesSource(data)).signature.name == "gzip"
    assert engine.identify(BytesSource(b"x" + data)) is None


def test_scan_limits_hits(engine: SignatureEngine) -> None:
    data = gzip.compress(b"a") * 50
    assert len(engine.scan(BytesSource(data), max_hits=10)) == 10


def test_custom_signatures(tmp_path: Path) -> None:
    (tmp_path / "vendor.yaml").write_text(
        "signatures:\n"
        "  - {name: acme-header, label: ACME firmware, category: firmware-header, magic: '41 43 4d 45 46 57'}\n"
        "  - {name: elf, label: duplicate name, magic: '7f 45 4c 46'}\n"
    )
    (tmp_path / "broken.yaml").write_text("signatures:\n  - {name: bad, magic: 'zz'}\n")
    signatures = load_signatures(tmp_path)
    custom = [s for s in signatures if not s.builtin]
    assert [s.name for s in custom] == ["acme-header"]
    engine = SignatureEngine(signatures)
    hits = engine.scan(BytesSource(b"\0" * 10 + b"ACMEFW" + b"\0" * 10))
    assert hits[0].offset == 10 and hits[0].match.confidence == "low"
    assert hits[0].match.description == "ACME firmware"


@pytest.mark.parametrize(
    "entry, message",
    [
        ({"name": "x", "magic": "zz"}, "valid hex"),
        ({"name": "x", "magic": "41"}, "2 to 64"),
        ({"name": "x y", "magic": "4141"}, "name"),
        ({"name": "x", "magic": "4141", "parser": "nope"}, "unknown parser"),
        ({"name": "x", "magic": "4141", "category": "nope"}, "unknown category"),
        ({"name": "x", "magic": "4141", "magic_offset": -1}, "magic_offset"),
    ],
)
def test_signature_validation(entry: dict, message: str) -> None:
    with pytest.raises(SignatureError, match=message):
        parse_definitions({"signatures": [entry]}, builtin=False, source="t")


def test_lzma_probe_rejects_lookalikes() -> None:
    import lzma

    good = lzma.compress(b"payload" * 100, format=lzma.FORMAT_ALONE)
    assert parsers.parse_lzma(BytesSource(good), 0) is not None
    fake = good[:13] + os.urandom(200)
    assert parsers.parse_lzma(BytesSource(fake), 0) is None
