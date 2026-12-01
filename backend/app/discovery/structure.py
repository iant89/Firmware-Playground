"""Firmware structure detection: turns signature hits into a layout of regions.

A region is a validated structure, padding (erased flash or zero fill), or unknown
data. Structures with an unknown size run until the next structure or the end.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Any

from app.discovery.parsers import Readable
from app.discovery.signatures import Hit

PADDING_BYTES = b"\x00\xff"
PAD_SCAN_CHUNK = 1 << 20


@dataclass
class Region:
    offset: int
    size: int
    kind: str  # structure | padding | unknown
    hit: Hit | None = None
    size_known: bool = True

    @property
    def end(self) -> int:
        return self.offset + self.size

    def as_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {"offset": self.offset, "size": self.size, "kind": self.kind}
        if self.hit is not None:
            out.update(
                signature=self.hit.signature.name,
                label=self.hit.signature.label,
                category=self.hit.signature.category,
                description=self.hit.match.description,
                size_known=self.size_known,
            )
        return out


@dataclass
class Layout:
    size: int
    regions: list[Region]
    markers: list[Hit]
    detected: list[str]
    architecture: str | None

    @property
    def structures(self) -> list[Region]:
        return [r for r in self.regions if r.kind == "structure"]

    def whole_file(self) -> Region | None:
        """The single structure spanning the file, when there is exactly one starting at 0."""
        structures = self.structures
        if len(structures) == 1 and structures[0].offset == 0:
            rest = [r for r in self.regions if r.kind == "unknown"]
            if not rest:
                return structures[0]
        return None

    def as_dict(self) -> dict[str, Any]:
        return {
            "size": self.size,
            "regions": [r.as_dict() for r in self.regions],
            "markers": [m.as_dict() for m in self.markers],
            "detected": self.detected,
            "architecture": self.architecture,
        }


def _is_padding(src: Readable, offset: int, size: int) -> bool:
    """True when a range holds only erased-flash (0xFF) and zero bytes."""
    at, end = offset, offset + size
    while at < end:
        length = min(PAD_SCAN_CHUNK, end - at)
        chunk = src.read(at, length)
        if not chunk or chunk.translate(None, PADDING_BYTES):
            return False
        at += length
    return True


def _gap(src: Readable, offset: int, size: int) -> Region:
    return Region(offset, size, "padding" if _is_padding(src, offset, size) else "unknown")


def detect_structure(src: Readable, hits: list[Hit]) -> Layout:
    carvable = sorted((h for h in hits if h.signature.carve), key=lambda h: h.offset)
    markers = [h for h in hits if not h.signature.carve]
    regions: list[Region] = []
    cursor = 0
    for index, hit in enumerate(carvable):
        if hit.offset < cursor:
            continue  # inside the previous structure
        if hit.offset > cursor:
            regions.append(_gap(src, cursor, hit.offset - cursor))
        next_start = src.size
        for later in carvable[index + 1 :]:
            if later.offset > hit.offset:
                next_start = later.offset
                break
        if hit.size is not None:
            end = min(hit.offset + hit.size, src.size)
            known = True
        else:
            end, known = next_start, False
        regions.append(Region(hit.offset, end - hit.offset, "structure", hit, known))
        cursor = end
    if cursor < src.size:
        regions.append(_gap(src, cursor, src.size - cursor))

    detected: list[str] = []
    for hit in sorted([*carvable, *markers], key=lambda h: h.offset):
        if hit.signature.label not in detected:
            detected.append(hit.signature.label)

    arches = Counter(h.match.architecture for h in hits if h.match.architecture)
    architecture = arches.most_common(1)[0][0] if arches else None
    return Layout(src.size, regions, markers, detected, architecture)
