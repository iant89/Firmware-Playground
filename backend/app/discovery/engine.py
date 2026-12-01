"""Recursive firmware discovery (spec sections 9 to 13 and 25).

The engine walks a work queue of stored files. For each one it either scans for
embedded structures (firmware images, decompressed streams, carved regions) or
identifies the structure at offset 0 (files extracted from a filesystem), then:

- carves each embedded structure into its own artifact,
- runs the matching extractor in the sandbox (or Binwalk, when the format has no
  native extractor and Binwalk is installed),
- ingests what came out as new artifacts, which go back on the queue.

Recursion stops at the configured depth. A file whose content hash matches one
of its ancestors is never expanded again (that is how a self-containing archive
would loop), and identical content found twice is expanded once.

Every extraction and carve is recorded with its parent, source offset and size,
tool and version, status, and the artifacts it produced (section 11).

The engine is synchronous and does no database work. It returns plain records,
which the job persists in one transaction.
"""

from __future__ import annotations

import os
import shutil
import stat
import time
import uuid
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from app.analysis.hashing import hash_file
from app.discovery import filetypes, paths
from app.discovery.extractors import EXTRACTORS, TOOL_NAMES, describe_versions
from app.discovery.parsers import Match, arch_label, elf_header
from app.discovery.sandbox import Limits, run_extractor
from app.discovery.signatures import Hit, Signature, SignatureEngine
from app.discovery.source import Source
from app.discovery.structure import Layout, Region, detect_structure
from app.ids import new_id, now_ms
from app.storage.files import ARTIFACTS_DIR, WORK_DIR
from app.tools.binwalk import Binwalk, BinwalkHit, collect_tree

COPY_CHUNK = 1 << 20
CONTAINER_TYPES = {filetypes.ARCHIVE, filetypes.FILESYSTEM, filetypes.COMPRESSED, filetypes.FIRMWARE}
STREAM_SUFFIXES = {".gz": "", ".tgz": ".tar", ".xz": "", ".txz": ".tar", ".lzma": "", ".bz2": "", ".tbz2": ".tar", ".z": ""}
SUMMARY_CATEGORIES = {"bootloader", "kernel", "firmware-header", "device-tree", "filesystem", "marker"}
BINWALK_FORMATS = {"squashfs", "jffs2", "cramfs", "ext", "ubi", "yaffs", "romfs", "7z", "cpio", "zip", "tar"}


@dataclass
class DiscoveryConfig:
    max_depth: int = 8
    max_artifacts: int = 20000
    max_total_bytes: int = 2 << 30
    max_hits_per_scan: int = 2000
    deadline_seconds: float = 1800
    scan_binaries_from: int = 256 << 10
    use_binwalk: bool = True
    binwalk_extract: bool = True
    limits: Limits = field(default_factory=Limits)


@dataclass
class NewArtifact:
    id: str
    parent_id: str | None
    kind: str
    name: str
    path: str
    depth: int
    storage_path: str | None = None
    offset: int | None = None
    source_size: int | None = None
    size: int | None = None
    extraction_id: str | None = None
    file_type: str | None = None
    detection: str | None = None
    architecture: str | None = None
    mime: str | None = None
    entropy: float | None = None
    md5: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    analysis_status: str = "complete"
    details: dict[str, Any] = field(default_factory=dict)
    created_at: int = field(default_factory=now_ms)


@dataclass
class NewExtraction:
    id: str
    parent_artifact_id: str
    format: str
    tool: str
    tool_version: str | None
    depth: int
    source_offset: int | None = None
    source_size: int | None = None
    status: str = "complete"
    error: str | None = None
    generated: list[str] = field(default_factory=list)
    started_at: int = field(default_factory=now_ms)
    ended_at: int | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class NewRelationship:
    source_id: str
    target_id: str
    kind: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class NewHit:
    artifact_id: str
    offset: int
    size: int | None
    signature: str
    label: str
    category: str
    description: str
    confidence: str
    provider: str
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class RootUpdate:
    file_type: str | None = None
    detection: str | None = None
    architecture: str | None = None
    details: dict[str, Any] = field(default_factory=dict)


@dataclass
class DiscoveryResult:
    artifacts: list[NewArtifact] = field(default_factory=list)
    extractions: list[NewExtraction] = field(default_factory=list)
    relationships: list[NewRelationship] = field(default_factory=list)
    hits: list[NewHit] = field(default_factory=list)
    root: RootUpdate = field(default_factory=RootUpdate)
    warnings: list[str] = field(default_factory=list)
    status: str = "complete"


@dataclass
class _Node:
    artifact_id: str
    name: str
    file: Path
    depth: int
    origin: str  # root | carved | stream | payload | entry
    ancestors: frozenset[str]
    record: NewArtifact | None  # None for the root, which already exists
    hit: Hit | None = None


class Discovery:
    def __init__(
        self,
        project_dir: Path,
        signatures: SignatureEngine,
        binwalk: Binwalk,
        config: DiscoveryConfig,
        *,
        log: Callable[[str], None] = lambda _: None,
        progress: Callable[[float], None] = lambda _: None,
    ) -> None:
        self.project_dir = project_dir
        self.signatures = signatures
        self.binwalk = binwalk if (config.use_binwalk and binwalk.available) else Binwalk(None, None)
        self.config = config
        self.log = log
        self.progress = progress
        self.result = DiscoveryResult()
        self._queue: deque[_Node] = deque()
        self._expanded: dict[str, str] = {}  # sha256 -> artifact id that was expanded
        self._bytes_stored = 0
        self._processed = 0
        self._deadline = time.monotonic() + config.deadline_seconds
        self._versions = describe_versions()
        self._work = project_dir / WORK_DIR
        self._limit_reported: set[str] = set()
        self._root_layout: Layout | None = None

    # --- Public -----------------------------------------------------------------------

    def run(self, root_id: str, root_file: Path, root_name: str, root_sha256: str | None) -> DiscoveryResult:
        self._work.mkdir(parents=True, exist_ok=True)
        root = _Node(root_id, root_name, root_file, 0, "root", frozenset({root_sha256} if root_sha256 else ()), None)
        if root_sha256:
            self._expanded[root_sha256] = root_id
        self._queue.append(root)
        try:
            while self._queue:
                if time.monotonic() > self._deadline:
                    self._limit("deadline", f"stopped after {self.config.deadline_seconds:.0f} s; {len(self._queue)} items left unexplored")
                    break
                node = self._queue.popleft()
                self._process(node)
                self._processed += 1
                self.progress(min(0.99, self._processed / (self._processed + len(self._queue))))
        finally:
            shutil.rmtree(self._work, ignore_errors=True)
        self._finish_root()
        self.progress(1.0)
        return self.result

    # --- Per-node work ------------------------------------------------------------------

    def _process(self, node: _Node) -> None:
        with Source(node.file) as src:
            if node.hit is not None:
                self._handle_structure(node, node.hit, src)
                return
            if node.origin == "entry":
                hit = self.signatures.identify(src)
                if hit is not None:
                    self._note_detection(node, hit)
                    self._handle_structure(node, hit, src)
                    return
                record = node.record
                if record and record.file_type == filetypes.BINARY and (record.size or 0) >= self.config.scan_binaries_from:
                    self._scan_and_carve(node, src, start=0)
                return
            self._scan_and_carve(node, src, start=0)

    def _scan_and_carve(self, node: _Node, src: Source, *, start: int) -> None:
        if not self._may_expand(node):
            return
        hits = self.signatures.scan(src, max_hits=self.config.max_hits_per_scan, start=start)
        if len(hits) >= self.config.max_hits_per_scan:
            self._warn(f"{node.name}: stopped after {len(hits)} signature hits")
        hits = self._merge_binwalk(node, src, hits, start)
        for hit in hits:
            self._record_hit(node.artifact_id, hit)
        layout = detect_structure(src, hits)
        self._set_details(node, layout=layout.as_dict())
        if node.origin == "root":
            self._root_layout = layout
        if layout.markers and node.record is not None and not node.record.detection:
            node.record.detection = layout.markers[0].match.description[:255]
        if not layout.structures:
            return
        whole = layout.whole_file() if start == 0 else None
        if whole is not None and whole.hit is not None:
            self._note_detection(node, whole.hit)
            self._handle_structure(node, whole.hit, src)
            return
        for region in layout.structures:
            if self._at_artifact_limit():
                break
            self._carve(node, src, region)

    def _handle_structure(self, node: _Node, hit: Hit, src: Source) -> None:
        action = hit.signature.action
        if action == "leaf":
            return
        if not self._may_expand(node):
            return
        if action == "scan":
            self._scan_and_carve(node, src, start=1)
            return
        fmt = hit.signature.format
        if fmt:
            self._extract(node, fmt, hit)

    def _may_expand(self, node: _Node) -> bool:
        record = node.record
        if node.depth >= self.config.max_depth:
            self._set_details(node, depth_limited=True)
            self._limit("depth", f"depth limit {self.config.max_depth} reached; some content was not expanded")
            return False
        sha = record.sha256 if record else None
        if sha and sha in node.ancestors:
            self._set_details(node, recursion_stopped="content repeats an ancestor")
            self._warn(f"{node.name}: same content as an ancestor; not expanded again")
            return False
        if sha and sha in self._expanded and self._expanded[sha] != node.artifact_id:
            self._set_details(node, duplicate_of=self._expanded[sha])
            return False
        if sha:
            self._expanded[sha] = node.artifact_id
        return True

    # --- Carving ------------------------------------------------------------------------

    def _carve(self, node: _Node, src: Source, region: Region) -> None:
        hit = region.hit
        assert hit is not None
        extraction = self._begin(node, "carve", "fp-carver", self._app_version(), offset=region.offset, size=region.size)
        name = f"{node.name}@0x{region.offset:x}.{hit.signature.format or hit.signature.name}"
        tmp = self._tmpfile()
        with tmp.open("wb") as out:
            at, end = region.offset, region.end
            while at < end:
                chunk = src.read(at, min(COPY_CHUNK, end - at))
                if not chunk:
                    break
                out.write(chunk)
                at += len(chunk)
        child = self._add_file(
            node,
            extraction,
            tmp,
            kind="carved",
            name=name,
            path="/" + name,
            offset=region.offset,
            source_size=region.size,
            relationship="EXTRACTED_FROM",
            classify_hit=hit,
        )
        if child is None:
            extraction.status, extraction.error = "partial", "byte limit reached"
        else:
            child.detection = hit.match.description[:255]
            child.details["signature"] = hit.signature.name
            if not region.size_known:
                child.details["size_estimated"] = True
            self._enqueue(node, child, "carved", hit=self._rebase(hit))
        self._end(extraction)

    @staticmethod
    def _rebase(hit: Hit) -> Hit:
        return Hit(0, hit.signature, hit.match)

    # --- Extraction ---------------------------------------------------------------------

    def _extract(self, node: _Node, fmt: str, hit: Hit) -> None:
        if self._at_artifact_limit():
            return
        if fmt in EXTRACTORS:
            extraction = self._begin(node, fmt, TOOL_NAMES[fmt], self._versions.get(fmt), offset=0, size=node.file.stat().st_size)
            out = self._work / uuid.uuid4().hex
            result = run_extractor(
                fmt,
                node.file,
                out,
                self.config.limits,
                total_bytes=self.config.max_total_bytes - self._bytes_stored,
                entries=self.config.max_artifacts - len(self.result.artifacts),
            )
            if result.status == "unsupported":
                self._end(extraction, status="unsupported", error=result.message)
                shutil.rmtree(out, ignore_errors=True)
                if self._binwalk_can(fmt):
                    self._extract_with_binwalk(node, fmt)
                else:
                    self._set_details(node, extraction="unsupported")
                    self._warn(f"{node.name}: {result.message}")
                return
            consumed = result.meta.get("consumed")
            if isinstance(consumed, int):
                extraction.source_size = consumed
            self._ingest(node, extraction, result.entries, out, stream=fmt in ("gzip", "xz", "lzma", "bzip2"))
            if result.status == "partial":
                self._limit(f"extract:{extraction.id}", f"{node.name}: {result.message}")
            self._end(extraction, status=result.status, error=result.message)
            shutil.rmtree(out, ignore_errors=True)
            return
        if self._binwalk_can(fmt):
            self._extract_with_binwalk(node, fmt)
            return
        extraction = self._begin(node, fmt, "none", None, offset=0, size=node.file.stat().st_size)
        self._end(extraction, status="unsupported", error=f"no extractor for {fmt}; install Binwalk to extract it")
        self._set_details(node, extraction="unsupported")

    def _binwalk_can(self, fmt: str) -> bool:
        return self.binwalk.available and self.config.binwalk_extract and fmt in BINWALK_FORMATS

    def _extract_with_binwalk(self, node: _Node, fmt: str) -> None:
        size = node.file.stat().st_size
        extraction = self._begin(node, fmt, "binwalk", self.binwalk.version, offset=0, size=size)
        out = self._work / uuid.uuid4().hex
        ran, error = self.binwalk.extract(node.file, out, self.config.limits)
        entries = collect_tree(out, size) if ran else []
        if not any(e["type"] != "dir" for e in entries):
            entries = []
            error = error or f"Binwalk extracted nothing; its {fmt} extractor may not be installed"
        self._ingest(node, extraction, entries, out, stream=False)
        status = "complete" if not error else ("partial" if extraction.generated else "failed")
        if status == "failed":
            self._set_details(node, extraction="failed")
        self._end(extraction, status=status, error=error)
        shutil.rmtree(out, ignore_errors=True)

    def _merge_binwalk(self, node: _Node, src: Source, hits: list[Hit], start: int) -> list[Hit]:
        """Adds Binwalk's view of the file. Its hits are recorded; filesystems it finds where the
        built-in engine found nothing become structures too."""
        if not self.binwalk.available or node.origin not in ("root", "carved", "stream", "payload") or start != 0:
            return hits
        found, error = self.binwalk.scan(node.file, self._work / uuid.uuid4().hex, self.config.limits)
        if error:
            self._warn(f"Binwalk scan of {node.name}: {error}")
            return hits
        covered = detect_structure(src, hits).structures
        merged = list(hits)
        for bw in found:
            self._record_binwalk_hit(node.artifact_id, bw)
            if bw.category != "filesystem" or bw.format is None:
                continue
            if any(r.offset <= bw.offset < r.end for r in covered):
                continue
            sig = Signature(
                name=f"binwalk-{bw.format}",
                label=bw.label,
                category="filesystem",
                magic=b"bw",
                format=bw.format,
                action="extract",
                builtin=False,
            )
            size = bw.size if bw.size and bw.offset + bw.size <= src.size else None
            merged.append(Hit(bw.offset, sig, Match(size, bw.description, {"provider": "binwalk"}, confidence="medium")))
        merged.sort(key=lambda h: h.offset)
        return merged

    def _ingest(self, node: _Node, extraction: NewExtraction, entries: list[dict[str, Any]], out: Path, *, stream: bool) -> None:
        """Turns extractor output into artifacts under `node`."""
        if stream:
            for entry in entries:
                if entry.get("type") != "file":
                    continue
                name = self._stream_name(node.name, entry.get("path"))
                child = self._add_file(
                    node, extraction, out / entry["blob"], kind="stream", name=name, path="/" + name,
                    offset=0, source_size=extraction.source_size, relationship="DERIVED_FROM",
                )  # fmt: skip
                if child is not None:
                    if entry.get("truncated"):
                        child.details["truncated"] = True
                    self._enqueue(node, child, "stream")
            return

        dirs: dict[str, str] = {"/": node.artifact_id}
        by_path: dict[str, NewArtifact] = {}
        links: list[tuple[NewArtifact, str, str]] = []
        for entry in entries:
            if self._at_artifact_limit():
                extraction.status = "partial"
                break
            raw = entry.get("path") or entry.get("blob") or "unnamed"
            vpath, changed = paths.normalize(raw)
            if vpath == "/":
                continue
            kind = entry.get("type", "file")
            if vpath in by_path:
                if kind == "dir" and by_path[vpath].kind == "directory":
                    continue
                vpath = self._unique(vpath, by_path)
            parent_id = self._ensure_dirs(node, extraction, paths.parent_of(vpath), dirs, by_path)
            name = paths.basename(vpath)
            details: dict[str, Any] = {k: entry[k] for k in ("mode", "uid", "gid", "mtime", "device", "compressed_size") if entry.get(k) is not None}
            if changed:
                details["original_path"] = str(raw)[:1024]
                details["path_sanitized"] = True
            role = entry.get("role")
            if kind == "file":
                local = Path(entry["local"]) if "local" in entry else out / entry["blob"]
                child = self._add_file(
                    node, extraction, local, kind="payload" if role == "payload" else "file", name=name, path=vpath,
                    offset=entry.get("offset"), source_size=entry.get("compressed_size"), relationship="EXTRACTED_FROM",
                    parent_id=parent_id, details=details,
                )  # fmt: skip
                if child is None:
                    extraction.status = "partial"
                    break
                if entry.get("truncated"):
                    child.details["truncated"] = True
                by_path[vpath] = child
                self._enqueue(node, child, "payload" if role == "payload" else "entry")
                continue
            if kind == "dir":
                artifact = self._add_record(
                    node, extraction, kind="directory", name=name, path=vpath, parent_id=parent_id,
                    file_type=filetypes.DIRECTORY, details=details,
                )  # fmt: skip
                dirs[vpath] = artifact.id
                by_path[vpath] = artifact
                continue
            target = str(entry.get("target", ""))[:4096]
            mapped = {
                "symlink": ("symlink", filetypes.SYMLINK),
                "hardlink": ("hardlink", None),
                "device": ("device", filetypes.DEVICE),
                "fifo": ("fifo", filetypes.DEVICE),
                "socket": ("socket", filetypes.DEVICE),
            }.get(kind, ("other", filetypes.BINARY))
            if kind in ("symlink", "hardlink"):
                details["link_target"] = target
            if kind in ("encrypted", "unsupported"):
                details["not_extracted"] = entry.get("reason") or kind
            artifact = self._add_record(
                node, extraction, kind=mapped[0], name=name, path=vpath, parent_id=parent_id,
                file_type=mapped[1], details=details, size=entry.get("size"),
            )  # fmt: skip
            by_path[vpath] = artifact
            if kind in ("symlink", "hardlink"):
                links.append((artifact, kind, target))
        for artifact, kind, target in links:
            self._link(artifact, kind, target, by_path)

    def _link(self, artifact: NewArtifact, kind: str, target: str, by_path: dict[str, NewArtifact]) -> None:
        if not target:
            return
        if kind == "symlink" and not target.startswith("/"):
            target = paths.parent_of(artifact.path).rstrip("/") + "/" + target
        resolved, _ = paths.normalize(target)
        hit = by_path.get(resolved)
        if hit is None:
            return
        artifact.details["link_resolved_id"] = hit.id
        self.result.relationships.append(NewRelationship(artifact.id, hit.id, "REFERENCES", {"link": kind}))
        if kind == "hardlink" and hit.storage_path:
            # Same bytes as the target: share its stored blob and digests.
            for attr in ("storage_path", "size", "md5", "sha1", "sha256", "entropy", "mime", "file_type", "architecture"):
                setattr(artifact, attr, getattr(hit, attr))

    @staticmethod
    def _unique(vpath: str, taken: dict[str, NewArtifact]) -> str:
        index = 1
        while f"{vpath}~{index}" in taken:
            index += 1
        return f"{vpath}~{index}"

    def _ensure_dirs(
        self, node: _Node, extraction: NewExtraction, dir_path: str, dirs: dict[str, str], by_path: dict[str, NewArtifact]
    ) -> str:
        """Creates directory artifacts for parents the archive never listed."""
        if dir_path in dirs:
            return dirs[dir_path]
        parent = self._ensure_dirs(node, extraction, paths.parent_of(dir_path), dirs, by_path)
        artifact = self._add_record(
            node, extraction, kind="directory", name=paths.basename(dir_path), path=dir_path, parent_id=parent,
            file_type=filetypes.DIRECTORY, details={"implicit": True},
        )  # fmt: skip
        dirs[dir_path] = artifact.id
        by_path[dir_path] = artifact
        return artifact.id

    @staticmethod
    def _stream_name(parent: str, inner: str | None) -> str:
        if inner:
            return paths.basename(paths.normalize(inner)[0])
        lower = parent.lower()
        for suffix, replacement in STREAM_SUFFIXES.items():
            if lower.endswith(suffix) and len(parent) > len(suffix):
                return parent[: -len(suffix)] + replacement
        return f"{parent}.decompressed"

    # --- Records ------------------------------------------------------------------------

    def _add_record(
        self,
        node: _Node,
        extraction: NewExtraction,
        *,
        kind: str,
        name: str,
        path: str,
        parent_id: str | None = None,
        file_type: str | None = None,
        details: dict[str, Any] | None = None,
        size: int | None = None,
    ) -> NewArtifact:
        artifact = NewArtifact(
            id=new_id("art_"),
            parent_id=parent_id or node.artifact_id,
            kind=kind,
            name=name[:255],
            path=path,
            depth=node.depth + 1,
            extraction_id=extraction.id,
            file_type=file_type,
            size=size,
            details=details or {},
        )
        self.result.artifacts.append(artifact)
        extraction.generated.append(artifact.id)
        self.result.relationships.append(NewRelationship(artifact.parent_id or node.artifact_id, artifact.id, "CONTAINS"))
        self.result.relationships.append(NewRelationship(artifact.id, node.artifact_id, "EXTRACTED_FROM"))
        return artifact

    def _add_file(
        self,
        node: _Node,
        extraction: NewExtraction,
        blob: Path,
        *,
        kind: str,
        name: str,
        path: str,
        offset: int | None,
        source_size: int | None,
        relationship: str,
        parent_id: str | None = None,
        details: dict[str, Any] | None = None,
        classify_hit: Hit | None = None,
    ) -> NewArtifact | None:
        """Stores a blob by content hash and creates its artifact. None when the byte budget is spent."""
        try:
            info = os.lstat(blob)
        except OSError:
            return None
        if not stat.S_ISREG(info.st_mode):
            return None
        digest = hash_file(blob)
        storage, new_bytes = self._store(blob, digest.sha256)
        if storage is None:
            self._limit("bytes", f"extracted byte limit of {self.config.max_total_bytes} reached")
            return None
        with Source(self.project_dir / storage) as src:
            head = src.read(0, 4096)
        file_type = filetypes.classify(head, name, path if kind == "file" else None, classify_hit)
        architecture = None
        if file_type == filetypes.ELF:
            info_elf = elf_header(head)
            if info_elf:
                architecture = arch_label(info_elf["machine"], info_elf["little_endian"])
        artifact = NewArtifact(
            id=new_id("art_"),
            parent_id=parent_id or node.artifact_id,
            kind=kind,
            name=name[:255],
            path=path,
            depth=node.depth + 1,
            storage_path=storage,
            offset=offset,
            source_size=source_size,
            size=digest.size,
            extraction_id=extraction.id,
            file_type=file_type,
            architecture=architecture,
            mime=digest.mime,
            entropy=digest.entropy,
            md5=digest.md5,
            sha1=digest.sha1,
            sha256=digest.sha256,
            details=details or {},
        )
        self.result.artifacts.append(artifact)
        extraction.generated.append(artifact.id)
        holder = artifact.parent_id or node.artifact_id
        self.result.relationships.append(NewRelationship(holder, artifact.id, "CONTAINS"))
        self.result.relationships.append(NewRelationship(artifact.id, node.artifact_id, relationship))
        return artifact

    def _store(self, blob: Path, sha256: str) -> tuple[str | None, int]:
        """Moves a blob into content-addressed storage. Identical content is stored once."""
        rel = f"{ARTIFACTS_DIR}/{sha256[:2]}/{sha256}"
        target = self.project_dir / rel
        if target.exists():
            blob.unlink(missing_ok=True)
            return rel, 0
        size = blob.stat().st_size
        if self._bytes_stored + size > self.config.max_total_bytes:
            blob.unlink(missing_ok=True)
            return None, 0
        target.parent.mkdir(parents=True, exist_ok=True)
        os.replace(blob, target)
        os.chmod(target, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        self._bytes_stored += size
        return rel, size

    def _enqueue(self, parent: _Node, child: NewArtifact, origin: str, hit: Hit | None = None) -> None:
        if child.storage_path is None:
            return
        ancestors = parent.ancestors | ({parent.record.sha256} if parent.record and parent.record.sha256 else frozenset())
        self._queue.append(
            _Node(child.id, child.name, self.project_dir / child.storage_path, child.depth, origin, frozenset(ancestors), child, hit)
        )

    def _begin(self, node: _Node, fmt: str, tool: str, version: str | None, *, offset: int, size: int) -> NewExtraction:
        extraction = NewExtraction(
            id=new_id("ext_"),
            parent_artifact_id=node.artifact_id,
            format=fmt,
            tool=tool,
            tool_version=version,
            depth=node.depth,
            source_offset=offset,
            source_size=size,
        )
        self.result.extractions.append(extraction)
        label = f"{fmt} at 0x{offset:x}" if fmt == "carve" else fmt
        self.log(f"{node.name}: {label} ({tool})")
        return extraction

    def _end(self, extraction: NewExtraction, *, status: str | None = None, error: str | None = None) -> None:
        if status:
            extraction.status = status
        if error and not extraction.error:
            extraction.error = error[:1000]
        extraction.ended_at = now_ms()
        if extraction.status in ("failed", "unsupported") and extraction.error:
            self.log(f"  {extraction.status}: {extraction.error}")

    def _record_hit(self, artifact_id: str, hit: Hit) -> None:
        self.result.hits.append(
            NewHit(
                artifact_id=artifact_id,
                offset=hit.offset,
                size=hit.size,
                signature=hit.signature.name,
                label=hit.signature.label,
                category=hit.signature.category,
                description=hit.match.description[:1000],
                confidence=hit.match.confidence,
                provider="builtin" if hit.signature.builtin and not hit.signature.name.startswith("binwalk-") else "custom",
                details={**hit.match.details, **({"architecture": hit.match.architecture} if hit.match.architecture else {})},
            )
        )

    def _record_binwalk_hit(self, artifact_id: str, hit: BinwalkHit) -> None:
        self.result.hits.append(
            NewHit(
                artifact_id=artifact_id,
                offset=hit.offset,
                size=hit.size,
                signature=f"binwalk:{hit.format or hit.category}",
                label=hit.label,
                category=hit.category,
                description=hit.description,
                confidence="medium",
                provider="binwalk",
            )
        )

    def _note_detection(self, node: _Node, hit: Hit) -> None:
        if node.record is None:
            self.result.root.detection = hit.match.description[:255]
            return
        node.record.detection = node.record.detection or hit.match.description[:255]
        file_type = filetypes.classify(b"", node.record.name, None, hit)
        if file_type != filetypes.BINARY:
            node.record.file_type = file_type
        if hit.match.architecture and not node.record.architecture:
            node.record.architecture = hit.match.architecture

    def _set_details(self, node: _Node, **fields: Any) -> None:
        target = node.record.details if node.record else self.result.root.details
        target.update(fields)

    # --- Limits and wrap-up -------------------------------------------------------------

    def _at_artifact_limit(self) -> bool:
        if len(self.result.artifacts) >= self.config.max_artifacts:
            self._limit("artifacts", f"artifact limit of {self.config.max_artifacts} reached")
            return True
        return False

    def _limit(self, key: str, message: str) -> None:
        self.result.status = "partial"
        if key not in self._limit_reported:
            self._limit_reported.add(key)
            self._warn(message)

    def _warn(self, message: str) -> None:
        if len(self.result.warnings) < 200:
            self.result.warnings.append(message)
        self.log(message)

    def _tmpfile(self) -> Path:
        return self._work / f"carve-{uuid.uuid4().hex}"

    @staticmethod
    def _app_version() -> str:
        from app import __version__

        return f"Firmware Playground {__version__}"

    def _finish_root(self) -> None:
        root = self.result.root
        layout = self._root_layout
        arches = Counter(a.architecture for a in self.result.artifacts if a.architecture and a.file_type == filetypes.ELF)
        if arches:
            root.architecture = arches.most_common(1)[0][0]
        elif layout and layout.architecture:
            root.architecture = layout.architecture
        else:
            hinted = Counter(a.architecture for a in self.result.artifacts if a.architecture)
            root.architecture = hinted.most_common(1)[0][0] if hinted else None
        detected: list[str] = []
        for hit in self.result.hits:
            if hit.category in SUMMARY_CATEGORIES and hit.label not in detected:
                detected.append(hit.label)
        root.file_type = filetypes.FIRMWARE
        if layout and not root.detection and detected:
            root.detection = ", ".join(detected[:6])[:255]
        types = Counter(a.file_type or a.kind for a in self.result.artifacts)
        root.details.update(
            detected=detected,
            summary={
                "artifacts": len(self.result.artifacts),
                "extractions": len(self.result.extractions),
                "bytes_stored": self._bytes_stored,
                "by_type": dict(types.most_common()),
                "status": self.result.status,
                "max_depth": self.config.max_depth,
                "binwalk": self.binwalk.version if self.binwalk.available else None,
            },
            warnings=self.result.warnings[:50],
        )
