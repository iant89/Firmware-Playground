"""Binary metadata: what a file is, which CPU it targets, and byte statistics.

Works on any artifact with content. It identifies the format at offset 0 with
the discovery signature engine, detects the architecture (headers first, code
idioms second), reads format headers that carry useful facts (images, SQLite,
PE, uImage) and computes byte statistics.
"""

from __future__ import annotations

import os
import struct
from pathlib import Path
from typing import Any

import numpy as np

from app.analysis import architecture
from app.discovery.source import Source

HEAD_BYTES = 4096


def _byte_stats(path: Path, limit: int) -> tuple[dict[str, Any], bytes]:
    histogram = np.zeros(256, dtype=np.int64)
    body = bytearray()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            arr = np.frombuffer(chunk, dtype=np.uint8)
            histogram += np.bincount(arr, minlength=256)
            if len(body) < limit:
                body += chunk[: limit - len(body)]
    total = int(histogram.sum())
    if total == 0:
        return {"entropy": 0.0, "zero_fraction": 0.0, "ff_fraction": 0.0, "printable_fraction": 0.0, "distinct_bytes": 0}, bytes(body)
    p = histogram[histogram > 0] / total
    printable = int(histogram[0x20:0x7F].sum() + histogram[[9, 10, 13]].sum())
    return {
        "entropy": round(float(-(p * np.log2(p)).sum()), 4),
        "zero_fraction": round(int(histogram[0]) / total, 4),
        "ff_fraction": round(int(histogram[0xFF]) / total, 4),
        "printable_fraction": round(printable / total, 4),
        "distinct_bytes": int((histogram > 0).sum()),
    }, bytes(body)


def _image_info(head: bytes) -> dict[str, Any] | None:
    if head.startswith(b"\x89PNG\r\n\x1a\n") and len(head) >= 33 and head[12:16] == b"IHDR":
        w, h, depth, color = struct.unpack(">IIBB", head[16:26])
        return {"format": "PNG", "width": w, "height": h, "bit_depth": depth, "color_type": color}
    if head[:6] in (b"GIF87a", b"GIF89a") and len(head) >= 10:
        w, h = struct.unpack("<HH", head[6:10])
        return {"format": "GIF", "width": w, "height": h}
    if head.startswith(b"BM") and len(head) >= 26:
        w, h = struct.unpack("<ii", head[18:26])
        return {"format": "BMP", "width": w, "height": abs(h)}
    if head.startswith(b"RIFF") and head[8:12] == b"WEBP":
        return {"format": "WebP"}
    if head.startswith(b"\xff\xd8\xff"):
        i = 2
        while i + 9 < len(head):
            if head[i] != 0xFF:
                break
            marker = head[i + 1]
            (length,) = struct.unpack(">H", head[i + 2 : i + 4])
            if marker in (0xC0, 0xC1, 0xC2, 0xC3) and i + 9 <= len(head):
                h, w = struct.unpack(">HH", head[i + 5 : i + 9])
                return {"format": "JPEG", "width": w, "height": h}
            if length < 2:
                break
            i += 2 + length
        return {"format": "JPEG"}
    if head.startswith(b"\x00\x00\x01\x00") and len(head) >= 6:
        return {"format": "ICO", "images": struct.unpack("<H", head[4:6])[0]}
    return None


def _sqlite_header(head: bytes) -> dict[str, Any] | None:
    if not head.startswith(b"SQLite format 3\x00") or len(head) < 100:
        return None
    page_size = struct.unpack(">H", head[16:18])[0]
    page_size = 65536 if page_size == 1 else page_size
    pages, = struct.unpack(">I", head[28:32])
    encoding = {1: "UTF-8", 2: "UTF-16le", 3: "UTF-16be"}.get(struct.unpack(">I", head[56:60])[0], "unknown")
    version, = struct.unpack(">I", head[96:100])
    return {"page_size": page_size, "pages": pages, "text_encoding": encoding, "sqlite_version": f"{version // 1000000}.{version // 1000 % 1000}.{version % 1000}"}


def _pe_info(path: Path) -> dict[str, Any] | None:
    try:
        import lief

        lief.logging.disable()
        pe = lief.PE.parse(str(path))
    except Exception:
        return None
    if pe is None:
        return None
    header = pe.header
    optional = pe.optional_header
    return {
        "machine": getattr(header.machine, "name", str(header.machine)),
        "timestamp": int(header.time_date_stamps),
        "subsystem": getattr(optional.subsystem, "name", str(optional.subsystem)),
        "sections": [s.name[:32] for s in list(pe.sections)[:96]],
        "imports": [lib.name[:128] for lib in list(pe.imports)[:256]],
        "entry_point": f"0x{int(optional.addressof_entrypoint):x}",
    }


def analyze_metadata(path: Path) -> dict[str, Any]:
    size = os.path.getsize(path)
    stats, body = _byte_stats(path, architecture.SCAN_BYTES)
    head = body[:HEAD_BYTES]

    identified = None
    try:
        from app.discovery.signatures import SignatureEngine, load_signatures

        with Source(path) as src:
            hit = SignatureEngine(load_signatures(None)).identify(src)
        if hit is not None:
            identified = {
                "signature": hit.signature.name,
                "label": hit.signature.label,
                "category": hit.signature.category,
                "description": hit.match.description[:300],
                "size": hit.match.size,
            }
    except Exception as exc:
        identified = {"error": f"{type(exc).__name__}: {str(exc)[:200]}"}

    arch = architecture.detect(head[:4096], body, stats["entropy"])
    result: dict[str, Any] = {
        "size": size,
        "magic": head[:16].hex(" "),
        "identified": identified,
        "architecture": arch,
        "bytes": stats,
    }
    image = _image_info(head)
    if image:
        result["image"] = image
    sqlite = _sqlite_header(head)
    if sqlite:
        result["sqlite"] = sqlite
    if head.startswith(b"MZ"):
        pe = _pe_info(path)
        if pe:
            result["pe"] = pe
    return result


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    arch = result.get("architecture") or {}
    ident = result.get("identified") or {}
    return {
        "architecture": arch.get("architecture"),
        "architecture_confidence": arch.get("confidence"),
        "architecture_method": arch.get("method"),
        "identified": ident.get("description"),
        "entropy": (result.get("bytes") or {}).get("entropy"),
    }
