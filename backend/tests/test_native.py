"""The Rust layer (app/native.py, backend/native/) must give exactly the Python results.

Every test runs both paths on the same input and compares. They are skipped when
fp_native is not installed; the rest of the suite covers the Python path then.
Run the whole suite with FP_NATIVE=off to test the Python path when it is installed.
"""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from app import native
from app.analysis import strings
from app.compare import binary
from app.discovery.signatures import SignatureEngine, load_signatures
from app.discovery.source import BytesSource

from tests.firmware_builder import intelligence_firmware, router_firmware

pytestmark = pytest.mark.skipif(not native.available(), reason="fp_native is not built (optional)")


@pytest.fixture
def python_only(monkeypatch: pytest.MonkeyPatch):
    def activate() -> None:
        monkeypatch.setattr(native, "ext", None)

    return activate


def _samples() -> list[bytes]:
    rng = random.Random(42)
    text = "café 中文 \U0001f600 admin:password=hunter2 http://10.0.0.1/x\n".encode()
    wide = "Wide string été".encode("utf-16le")
    tricky = b"abc\x00w\x00i\x00d\x00e\x00" + b"\x00W\x00I\x00D\x00E" + b"x\xc2\xc2\xa9yz\xed\xa0\x80abcd\xf4\x90\x80\x80efgh\xe0\x80"
    samples = [
        b"",
        b"abc",
        tricky,
        text * 50 + wide * 20,
        rng.randbytes(1 << 20),
        bytes(rng.choice(b"\x00\x09\x20AZaz~\x7f\xa0\xc3\xa9\xe4\xb8\xad\xf0\x9f\x98\x80\xff") for _ in range(200_000)),
        router_firmware(),
        intelligence_firmware(),
    ]
    return samples


def _strings(tmp_path: Path, data: bytes, **kw):
    path = tmp_path / "s.bin"
    path.write_bytes(data)
    return strings.analyze_strings(path, **kw)


@pytest.mark.parametrize("min_length", [3, 4, 7])
def test_strings_match_python(tmp_path: Path, python_only, min_length: int) -> None:
    fast = [_strings(tmp_path, d, min_length=min_length) for d in _samples()]
    python_only()
    slow = [_strings(tmp_path, d, min_length=min_length) for d in _samples()]
    assert fast == slow


def test_strings_across_slices(tmp_path: Path, python_only, monkeypatch: pytest.MonkeyPatch) -> None:
    # Small slices force runs to straddle slice boundaries.
    monkeypatch.setattr(strings, "NATIVE_SLICE", 997)
    data = b"".join(_samples())
    fast = _strings(tmp_path, data)
    python_only()
    assert fast == _strings(tmp_path, data)


def test_strings_cap_matches_python(tmp_path: Path, python_only) -> None:
    data = random.Random(7).randbytes(1 << 20)
    fast = _strings(tmp_path, data, max_strings=500)
    python_only()
    assert fast == _strings(tmp_path, data, max_strings=500)
    assert fast["truncated"]


def _scan(data: bytes) -> list[dict]:
    engine = SignatureEngine(load_signatures())
    return [h.as_dict() for h in engine.scan(BytesSource(data))]


def test_signature_scan_matches_python(python_only, monkeypatch: pytest.MonkeyPatch) -> None:
    from app.discovery import signatures

    rng = random.Random(3)
    data = router_firmware() + rng.randbytes(3 << 20) + intelligence_firmware() + b"\xff" * 4096
    monkeypatch.setattr(signatures, "CHUNK", 64 << 10)  # many chunk boundaries
    fast = _scan(data)
    python_only()
    slow = _scan(data)
    assert fast == slow
    assert any(h["signature"] == "squashfs-le" for h in fast)


def test_magic_finder_is_leftmost_longest() -> None:
    import re

    rng = random.Random(5)
    magics = sorted({b"ab", b"abc", b"bcd", b"\x00\x01", b"\x00\x01\x02\x03", b"zz"}, key=len, reverse=True)
    data = bytes(rng.choice(b"abcdz\x00\x01\x02\x03") for _ in range(50_000))
    pattern = re.compile(b"|".join(re.escape(m) for m in magics))
    want = [(m.start(), magics.index(m.group())) for m in pattern.finditer(data)]
    assert native.ext.MagicFinder(magics).find(data) == want


def test_binary_diff_matches_python(tmp_path: Path, python_only, monkeypatch: pytest.MonkeyPatch) -> None:
    rng = random.Random(11)
    a = rng.randbytes(3 << 20) + router_firmware() + b"\xff" * 100_000 + rng.randbytes(1 << 20)
    b = a[: 1 << 20] + b"inserted" * 1000 + a[(1 << 20) + 5000 :]
    pa, pb = tmp_path / "a.bin", tmp_path / "b.bin"
    pa.write_bytes(a)
    pb.write_bytes(b)
    monkeypatch.setattr(binary, "BLOCK", 256 << 10)  # windows straddle blocks
    fast = binary.diff_files(pa, other_sha256="x", other=str(pb))
    python_only()
    slow = binary.diff_files(pa, other_sha256="x", other=str(pb))
    assert fast == slow
    assert fast["stats"]["changed_regions"] >= 1


def test_tools_lists_native(client) -> None:
    tools = {t["id"]: t for t in client.get("/api/tools").json()}
    assert tools["fp-native"]["installed"] is True
    assert "strings" in tools["fp-native"]["capabilities"]
