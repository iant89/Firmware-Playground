"""The signature engine (spec section 9).

Signature definitions are data (YAML). The built-in set lives next to this file;
more can be added from a directory named by `FP_SIGNATURES_DIR`. A scan streams
the file in chunks, finds every magic with one compiled regular expression, and
asks each signature's parser to validate the candidate.

Once a structure with a known size is accepted, later matches inside it are
skipped. A ZIP's local file headers, or the nodes of a JFFS2 image, therefore
show up once, as the container, and the container's extractor deals with them.
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from app import native
from app.discovery.parsers import PARSERS, Match, Readable, generic

log = logging.getLogger(__name__)

BUILTIN_FILE = Path(__file__).with_name("signatures.yaml")
CATEGORIES = {
    "executable",
    "bootloader",
    "kernel",
    "firmware-header",
    "device-tree",
    "filesystem",
    "archive",
    "compressed",
    "marker",
}
ACTIONS = {"extract", "scan", "leaf"}
CHUNK = 4 << 20


class SignatureError(ValueError):
    pass


@dataclass(frozen=True)
class Signature:
    name: str
    label: str
    category: str
    magic: bytes
    magic_offset: int = 0
    parser: str | None = None
    format: str | None = None
    action: str = "leaf"
    carve: bool = True
    builtin: bool = True

    def validate(self, src: Readable, start: int) -> Match | None:
        fn = PARSERS.get(self.parser) if self.parser else generic
        if fn is None:
            return None
        try:
            found = fn(src, start)
        except (ValueError, IndexError, OverflowError, MemoryError):
            # struct.error is a ValueError subclass. A parser that trips over hostile
            # bytes means "not this structure", never "stop the scan".
            return None
        if found is not None and not found.description:
            found.description = self.label
        return found


@dataclass
class Hit:
    """A validated signature at an offset of the scanned file."""

    offset: int
    signature: Signature
    match: Match

    @property
    def size(self) -> int | None:
        return self.match.size

    @property
    def end(self) -> int | None:
        return None if self.match.size is None else self.offset + self.match.size

    def as_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "size": self.size,
            "signature": self.signature.name,
            "label": self.signature.label,
            "category": self.signature.category,
            "format": self.signature.format,
            "description": self.match.description,
            "confidence": self.match.confidence,
            "architecture": self.match.architecture,
            "details": self.match.details,
        }


def _parse_magic(raw: Any, where: str) -> bytes:
    if not isinstance(raw, str):
        raise SignatureError(f"{where}: magic must be a hex string")
    try:
        magic = bytes.fromhex(raw.replace(" ", ""))
    except ValueError as exc:
        raise SignatureError(f"{where}: magic is not valid hex") from exc
    if not 2 <= len(magic) <= 64:
        raise SignatureError(f"{where}: magic must be 2 to 64 bytes")
    return magic


def parse_definitions(data: Any, *, builtin: bool, source: str) -> list[Signature]:
    """Validates a loaded YAML document and returns its signatures."""
    if not isinstance(data, dict) or not isinstance(data.get("signatures"), list):
        raise SignatureError(f"{source}: expected a top-level 'signatures' list")
    result = []
    for index, entry in enumerate(data["signatures"]):
        where = f"{source}[{index}]"
        if not isinstance(entry, dict):
            raise SignatureError(f"{where}: each signature must be a mapping")
        name = entry.get("name")
        if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}", name):
            raise SignatureError(f"{where}: name must be 1-64 letters, digits, '.', '_' or '-'")
        category = entry.get("category", "marker")
        if category not in CATEGORIES:
            raise SignatureError(f"{where}: unknown category {category!r}")
        parser_name = entry.get("parser")
        if parser_name is not None and parser_name not in PARSERS:
            raise SignatureError(f"{where}: unknown parser {parser_name!r}")
        fmt = entry.get("format")
        action = entry.get("action", "extract" if fmt else "leaf")
        if action not in ACTIONS:
            raise SignatureError(f"{where}: unknown action {action!r}")
        magic_offset = entry.get("magic_offset", 0)
        if not isinstance(magic_offset, int) or not 0 <= magic_offset <= 1 << 16:
            raise SignatureError(f"{where}: magic_offset must be an integer from 0 to 65536")
        result.append(
            Signature(
                name=name,
                label=str(entry.get("label", name))[:64],
                category=category,
                magic=_parse_magic(entry.get("magic"), where),
                magic_offset=magic_offset,
                parser=parser_name,
                format=fmt if isinstance(fmt, str) else None,
                action=action,
                carve=bool(entry.get("carve", True)),
                builtin=builtin,
            )
        )
    return result


def load_signatures(custom_dir: Path | None = None) -> list[Signature]:
    """Built-in signatures plus any valid custom ones. A bad custom file is logged and skipped."""
    with BUILTIN_FILE.open() as handle:
        signatures = parse_definitions(yaml.safe_load(handle), builtin=True, source=BUILTIN_FILE.name)
    names = {s.name for s in signatures}
    if custom_dir and custom_dir.is_dir():
        for path in sorted(custom_dir.glob("*.yaml")):
            try:
                with path.open() as handle:
                    custom = parse_definitions(yaml.safe_load(handle), builtin=False, source=path.name)
            except (OSError, yaml.YAMLError, SignatureError) as exc:
                log.warning("ignoring signature file %s: %s", path, exc)
                continue
            for sig in custom:
                if sig.name in names:
                    log.warning("ignoring custom signature %s from %s: name already defined", sig.name, path)
                    continue
                names.add(sig.name)
                signatures.append(sig)
    return signatures


class SignatureEngine:
    def __init__(self, signatures: Iterable[Signature]) -> None:
        self.signatures = list(signatures)
        self._by_magic: dict[bytes, list[Signature]] = {}
        for sig in self.signatures:
            self._by_magic.setdefault(sig.magic, []).append(sig)
        # Longest magic first, so a longer magic is not hidden by a shorter prefix.
        magics = sorted(self._by_magic, key=len, reverse=True)
        self._magics = magics
        self._pattern = re.compile(b"|".join(re.escape(m) for m in magics))
        # The Rust finder returns the same leftmost-longest, non-overlapping matches as the pattern.
        self._finder = native.ext.MagicFinder(magics) if native.ext is not None else None
        self._overlap = max(len(m) for m in magics) - 1
        self._head_len = max(s.magic_offset + len(s.magic) for s in self.signatures)

    def scan(
        self,
        src: Readable,
        *,
        max_hits: int = 5000,
        start: int = 0,
        on_progress: Callable[[float], None] | None = None,
    ) -> list[Hit]:
        """All validated hits in `src`, in offset order."""
        hits: list[Hit] = []
        covered_until = -1
        seen_offsets: set[tuple[int, str]] = set()
        pos = start
        while pos < src.size and len(hits) < max_hits:
            chunk = src.read(pos, CHUNK + self._overlap)
            if not chunk:
                break
            for found_at, magic in self._candidates(chunk):
                magic_at = pos + found_at
                for sig in self._by_magic[magic]:
                    struct_at = magic_at - sig.magic_offset
                    if struct_at < start or struct_at < covered_until:
                        continue
                    key = (struct_at, sig.name)
                    if key in seen_offsets:
                        continue
                    seen_offsets.add(key)
                    match = sig.validate(src, struct_at)
                    if match is None:
                        continue
                    hits.append(Hit(struct_at, sig, match))
                    if match.size and sig.carve:
                        covered_until = max(covered_until, struct_at + match.size)
                    if len(hits) >= max_hits:
                        break
                if len(hits) >= max_hits:
                    break
            pos += CHUNK
            if on_progress:
                on_progress(min(pos / src.size, 1.0) if src.size else 1.0)
        hits.sort(key=lambda h: h.offset)
        return hits

    def _candidates(self, chunk: bytes) -> Iterator[tuple[int, bytes]]:
        """(offset in chunk, magic) for each magic that starts in the first CHUNK bytes; the overlap belongs to the next chunk."""
        if self._finder is not None and native.ext is not None:
            for found_at, index in self._finder.find(chunk, CHUNK):
                yield found_at, self._magics[index]
            return
        for found in self._pattern.finditer(chunk):
            if found.start() >= CHUNK:
                return
            yield found.start(), found.group(0)

    def identify(self, src: Readable) -> Hit | None:
        """The structure that starts at offset 0, if any. Used for files inside filesystems."""
        head = src.read(0, self._head_len)
        best: Hit | None = None
        for sig in self.signatures:
            if sig.category == "marker" or not sig.carve:
                continue
            if head[sig.magic_offset : sig.magic_offset + len(sig.magic)] != sig.magic:
                continue
            match = sig.validate(src, 0)
            if match is None:
                continue
            candidate = Hit(0, sig, match)
            if best is None or _rank(candidate) > _rank(best):
                best = candidate
        return best


def _rank(hit: Hit) -> tuple[int, int]:
    confidence = {"high": 2, "medium": 1, "low": 0}.get(hit.match.confidence, 0)
    return confidence, len(hit.signature.magic)
