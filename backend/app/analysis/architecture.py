"""CPU architecture detection.

Headers win when there are any: ELF, PE, Mach-O and U-Boot uImage all name the
CPU. For raw binaries (bootloaders, bare-metal images, decompressed kernels)
the detector counts instruction idioms that are common in compiled code for
each architecture: function returns, prologues and stack adjustments. The
architecture whose idioms are most dense wins if it is clearly ahead.

This is a heuristic. It reports its method, a confidence and the scores, so the
UI can say how sure it is.
"""

from __future__ import annotations

import re
from typing import Any

from app.discovery.parsers import LITTLE_ENDIAN_ONLY, arch_label, parse_elf, parse_macho, parse_pe, parse_uimage
from app.discovery.source import BytesSource

SCAN_BYTES = 8 << 20

# (architecture, little endian, bits, [(regex, weight)]). Patterns are deliberately specific
# instruction encodings; aligned matches are checked below where the ISA has fixed-width code.
_IDIOMS: list[tuple[str, bool | None, int, int, list[tuple[bytes, float]]]] = [
    ("MIPS", False, 32, 4, [(rb"\x03\xe0\x00\x08", 3.0), (rb"\x27\xbd[\xff\x00]", 1.0), (rb"\xaf\xbf\x00", 1.0), (rb"\x8f\xbf\x00", 1.0)]),
    ("MIPS", True, 32, 4, [(rb"\x08\x00\xe0\x03", 3.0), (rb"[\xff\x00]\xbd\x27", 1.0), (rb"\x00\xbf\xaf", 1.0), (rb"\x00\xbf\x8f", 1.0)]),
    ("ARM", True, 32, 4, [(rb"\x1e\xff\x2f\xe1", 3.0), (rb"[\x00-\xff][\x40-\x4f]\x2d\xe9", 1.5), (rb"[\x00-\xff][\x80-\x8f]\xbd\xe8", 1.5), (rb"\x04\xe0\x2d\xe5", 1.0)]),
    ("ARM", False, 32, 4, [(rb"\xe1\x2f\xff\x1e", 3.0), (rb"\xe9\x2d[\x40-\x4f][\x00-\xff]", 1.5), (rb"\xe8\xbd[\x80-\x8f][\x00-\xff]", 1.5), (rb"\xe5\x2d\xe0\x04", 1.0)]),
    ("ARM Thumb", True, 32, 2, [(rb"\x70\x47", 1.5), (rb"[\x10\x30\x70\xf0\x38\xf8]\xb5", 1.0), (rb"[\x10\x30\x70\xf0\x38\xf8]\xbd", 1.0), (rb"\x2d\xe9[\xf0\xf8][\x41\x43\x47\x4f]", 1.5)]),
    ("AArch64", True, 64, 4, [(rb"\xc0\x03\x5f\xd6", 3.0), (rb"\xfd\x7b[\x00-\xff]\xa9", 2.0), (rb"\xfd\x03\x00\x91", 2.0)]),
    ("PowerPC", False, 32, 4, [(rb"\x4e\x80\x00\x20", 3.0), (rb"\x7c\x08\x02\xa6", 2.0), (rb"\x94\x21[\xff\x00]", 1.0), (rb"\x7c\x08\x03\xa6", 2.0)]),
    ("x86", True, 32, 1, [(rb"\x55\x89\xe5", 3.0), (rb"\x5d\xc3", 1.0), (rb"\x83\xec[\x04-\x7f]", 0.5), (rb"\xc9\xc3", 1.0)]),
    ("x86-64", True, 64, 1, [(rb"\x55\x48\x89\xe5", 3.0), (rb"\xf3\x0f\x1e\xfa", 3.0), (rb"\x48\x83\xec[\x08-\x7f]", 1.5), (rb"\x48\x89[\x5c\x6c\x74\x7c]\x24", 1.0)]),
    ("RISC-V", True, 32, 2, [(rb"\x82\x80", 1.0), (rb"\x67\x80\x00\x00", 3.0), (rb"\x13\x01\x01[\x80-\xff]", 1.0)]),
    ("SuperH", True, 32, 2, [(rb"\x0b\x00\x09\x00", 3.0), (rb"\x22\x4f", 1.0), (rb"\x26\x4f", 1.0)]),
]
_COMPILED = [(name, le, bits, align, [(re.compile(p, re.S), w) for p, w in pats]) for name, le, bits, align, pats in _IDIOMS]


def _from_headers(head: bytes) -> dict[str, Any] | None:
    src = BytesSource(head)
    if head.startswith(b"\x7fELF"):
        m = parse_elf(src, 0)
        if m:
            d = m.details
            return {"architecture": m.architecture, "endianness": "little" if d["little_endian"] else "big", "bits": d["bits"], "method": "ELF header", "confidence": "high"}
    if head.startswith(b"MZ"):
        m = parse_pe(src, 0)
        if m:
            bits = 64 if m.architecture in ("x86-64", "AArch64") else 32
            return {"architecture": m.architecture, "endianness": "little", "bits": bits, "method": "PE header", "confidence": "high"}
    if head[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        m = parse_macho(src, 0)
        if m:
            little = head[:4] in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
            bits = 64 if head[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe") else 32
            return {"architecture": m.architecture, "endianness": "little" if little else "big", "bits": bits, "method": "Mach-O header", "confidence": "high"}
    if head.startswith(b"\x27\x05\x19\x56"):
        m = parse_uimage(src, 0)
        if m and m.architecture:
            arch = m.architecture
            return {"architecture": arch, "endianness": None, "bits": 64 if "64" in arch else 32, "method": "U-Boot uImage header", "confidence": "medium"}
    return None


def score_code(data: bytes) -> list[dict[str, Any]]:
    """Idiom density per architecture, highest first. Scores are weighted matches per 64 KiB."""
    if not data:
        return []
    scale = 65536 / len(data)
    scores = []
    for name, little, bits, align, patterns in _COMPILED:
        total = 0.0
        hits = 0
        for regex, weight in patterns:
            n = 0
            for m in regex.finditer(data):
                if align > 1 and m.start() % align:
                    continue
                n += 1
            hits += n
            total += n * weight
        label = name if name in LITTLE_ENDIAN_ONLY or name == "ARM Thumb" else arch_label(name, little)
        scores.append({"architecture": label, "base": name, "little_endian": little, "bits": bits, "score": round(total * scale, 3), "matches": hits})
    scores.sort(key=lambda s: s["score"], reverse=True)
    return scores


def detect(head: bytes, body: bytes | None = None, entropy: float | None = None) -> dict[str, Any]:
    """Best architecture guess for one file. `head` is the first bytes, `body` up to SCAN_BYTES for raw code."""
    found = _from_headers(head)
    if found:
        return {**found, "candidates": []}
    data = body if body is not None else head
    if entropy is not None and entropy > 7.5:
        return {
            "architecture": None,
            "endianness": None,
            "bits": None,
            "method": "none",
            "confidence": "none",
            "note": "Content is compressed or encrypted, so instructions cannot be recognised. Extract or decompress it first.",
            "candidates": [],
        }
    scores = score_code(data[:SCAN_BYTES])
    top = scores[0] if scores else None
    runner_up = scores[1]["score"] if len(scores) > 1 else 0.0
    if top is None or top["matches"] < 8 or top["score"] < 20:
        return {"architecture": None, "endianness": None, "bits": None, "method": "code idioms", "confidence": "none", "note": "No recognisable machine code.", "candidates": scores[:5]}
    ratio = top["score"] / runner_up if runner_up else float("inf")
    confidence = "high" if ratio >= 4 and top["matches"] >= 50 else "medium" if ratio >= 2 else "low"
    return {
        "architecture": top["architecture"],
        "endianness": "little" if top["little_endian"] else "big",
        "bits": top["bits"],
        "method": "code idioms",
        "confidence": confidence,
        "candidates": scores[:5],
    }
