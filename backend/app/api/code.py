"""Phase 4 endpoints: functions, symbols, cross-references, disassembly listing and decompiled code (spec sections 15 and 16).

Two providers feed these views. The Capstone analyzer (`disassembly`) runs for
every ELF automatically; Ghidra (`ghidra`) runs on request when it is
installed. Both store results in the same shape, so every endpoint takes
`source=auto|disassembly|ghidra`; `auto` prefers Ghidra when it has a result.

The listing is decoded on demand, a function at a time, by the sandboxed
analysis worker (`disassembly-window`), so Capstone never runs on firmware
bytes inside the API process. Decoded windows are kept in a small LRU.
Lookups (labels, cross-references, containing function) use an index built
once per cached result and also kept in a small LRU.
"""

from __future__ import annotations

import asyncio
import bisect
import json
import re
import shutil
import tempfile
import threading
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated, Any

from fastapi import APIRouter, HTTPException, Query, Request, status
from sqlalchemy import select

from app.analysis import registry
from app.analysis.code import ARCHES, WINDOW_MAX_BYTES
from app.analysis.sandbox import AnalysisLimits, Task, run_tasks
from app.api.analysis import result_out
from app.api.discovery import require_artifact
from app.api.routes import Session, require_project
from app.db.models import AnalysisResultRow, ArtifactRow
from app.jobs.discovery import clean
from app.schemas import (
    BlockOut,
    CodeOverviewOut,
    CodeRegionOut,
    CodeSourceOut,
    DecompiledLinkOut,
    DecompiledOut,
    FunctionDetailOut,
    FunctionOut,
    FunctionPageOut,
    InstructionOut,
    InstructionRefOut,
    ListingOut,
    SymbolOut,
    SymbolPageOut,
    XrefOut,
    XrefPageOut,
)

router = APIRouter(prefix="/api")

SOURCES = ("disassembly", "ghidra")
KIND_NAMES = {"c": "call", "j": "jump", "d": "data"}
INDEX_ENTRIES = 4
WINDOW_ENTRIES = 64
MAX_XREFS_OUT = 2000
MAX_LISTING = 4000
LINEAR_BYTES = 4096
LINEAR_COUNT = 300
WINDOW_LIMITS = AnalysisLimits(memory_bytes=1 << 30, cpu_seconds_per_task=20, task_wall_seconds=30, max_result_bytes=16 << 20, max_output_file_bytes=24 << 20)


def hx(value: int | None) -> str | None:
    return None if value is None else f"0x{value:x}"


def parse_address(text: str) -> int:
    t = text.strip().lower().replace("_", "")
    try:
        value = int(t, 16) if t.startswith("0x") or re.search("[a-f]", t) else int(t)
    except ValueError:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"not an address: {text!r}") from None
    if value < 0 or value >= 1 << 64:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "address out of range")
    return value


# --- Index ---------------------------------------------------------------------------------


@dataclass
class CodeIndex:
    data: dict[str, Any]
    functions: list[dict[str, Any]]
    starts: list[int]
    by_address: dict[int, dict[str, Any]]
    block_starts: list[int]
    block_spans: list[tuple[int, int, int]]  # (start, end, function address)
    labels: dict[int, str]
    names: dict[str, int]
    xrefs_to: dict[int, list[tuple[int, str]]]
    xrefs_from: dict[int, list[tuple[int, str]]]
    strings: dict[int, str]
    decompiled: dict[str, dict[str, Any]] = field(default_factory=dict)
    sources: list[int] = field(default_factory=list)  # sorted addresses that have outgoing references

    @classmethod
    def build(cls, data: dict[str, Any]) -> CodeIndex:
        functions = sorted(data.get("functions") or [], key=lambda f: f["address"])
        spans = []
        for f in functions:
            for b in f.get("blocks") or []:
                spans.append((b[0], b[1], f["address"]))
        spans.sort()
        labels = {int(a): str(n) for a, n in data.get("labels") or []}
        xs = data.get("xrefs") or {}
        to: dict[int, list[tuple[int, str]]] = {}
        frm: dict[int, list[tuple[int, str]]] = {}
        for s, d, k in zip(xs.get("from") or [], xs.get("to") or [], xs.get("kind") or [], strict=False):
            to.setdefault(d, []).append((s, k))
            frm.setdefault(s, []).append((d, k))
        names: dict[str, int] = {}
        for f in functions:
            names.setdefault(f["name"], f["address"])
        for a, n in labels.items():
            names.setdefault(n, a)
        return cls(
            data=data,
            functions=functions,
            starts=[f["address"] for f in functions],
            by_address={f["address"]: f for f in functions},
            block_starts=[s[0] for s in spans],
            block_spans=spans,
            labels=labels,
            names=names,
            xrefs_to=to,
            xrefs_from=frm,
            strings={int(a): str(s) for a, s in data.get("strings") or []},
            decompiled=data.get("decompiled") or {},
            sources=sorted(frm),
        )

    def containing(self, address: int) -> dict[str, Any] | None:
        if address in self.by_address:
            return self.by_address[address]
        i = bisect.bisect_right(self.block_starts, address) - 1
        # Blocks can nest when a function jumps into another one; look back a little.
        for j in range(i, max(i - 8, -1), -1):
            start, end, owner = self.block_spans[j]
            if start <= address < end:
                return self.by_address.get(owner)
        i = bisect.bisect_right(self.starts, address) - 1
        if i >= 0:
            f = self.functions[i]
            if f["address"] <= address < f["end"]:
                return f
        return None

    def block_of(self, address: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(self.block_starts, address) - 1
        for j in range(i, max(i - 8, -1), -1):
            start, end, _ = self.block_spans[j]
            if start <= address < end:
                return start, end
        return None

    def neighbour(self, function: dict[str, Any] | None, address: int, step: int) -> dict[str, Any] | None:
        if not self.functions:
            return None
        if function is not None:
            i = self.starts.index(function["address"]) + step
        else:
            i = bisect.bisect_right(self.starts, address) - (1 if step < 0 else 0)
        return self.functions[i] if 0 <= i < len(self.functions) else None

    def label(self, address: int | None) -> str | None:
        if address is None:
            return None
        f = self.by_address.get(address)
        return f["name"] if f else self.labels.get(address)

    def describe_target(self, address: int) -> str | None:
        """`name`, or `name+0x10` for an address inside a function."""
        label = self.label(address)
        if label:
            return label
        f = self.containing(address)
        if f is not None:
            return f"{f['name']}+0x{address - f['address']:x}"
        return None


class IndexCache:
    def __init__(self) -> None:
        self._items: OrderedDict[str, CodeIndex] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: str, data: dict[str, Any]) -> CodeIndex:
        with self._lock:
            if key in self._items:
                self._items.move_to_end(key)
                return self._items[key]
        index = CodeIndex.build(data)
        with self._lock:
            self._items[key] = index
            while len(self._items) > INDEX_ENTRIES:
                self._items.popitem(last=False)
        return index


_INDEXES = IndexCache()
_WINDOWS: OrderedDict[tuple[Any, ...], list[list[Any]]] = OrderedDict()
_WINDOW_LOCK = threading.Lock()


# --- Loading -------------------------------------------------------------------------------


@dataclass
class Loaded:
    source: str
    row: AnalysisResultRow
    index: CodeIndex


async def _results(session: Session, artifact_id: str) -> dict[str, AnalysisResultRow]:
    rows = (
        await session.scalars(select(AnalysisResultRow).where(AnalysisResultRow.artifact_id == artifact_id, AnalysisResultRow.analyzer.in_(SOURCES)))
    ).all()
    return {r.analyzer: r for r in rows}


async def _load(request: Request, session: Session, artifact_id: str, source: str) -> Loaded:
    if source not in ("auto", *SOURCES):
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "source is one of auto, disassembly, ghidra")
    results = await _results(session, artifact_id)
    order = ["ghidra", "disassembly"] if source == "auto" else [source]
    for name in order:
        row = results.get(name)
        if row is None or row.status != "complete":
            continue
        data = await asyncio.to_thread(request.app.state.analysis.cache.get, row.cache_key)
        if data is None:
            continue
        index = await asyncio.to_thread(_INDEXES.get, row.cache_key, data)
        return Loaded(name, row, index)
    what = "Ghidra" if source == "ghidra" else "the disassembly analyzer" if source == "disassembly" else "the disassembly analyzer or Ghidra"
    raise HTTPException(status.HTTP_404_NOT_FOUND, f"run {what} on this artifact first")


async def _artifact(session: Session, project_id: str, artifact_id: str) -> ArtifactRow:
    await require_project(session, project_id)
    return await require_artifact(session, project_id, artifact_id)


def function_out(index: CodeIndex, f: dict[str, Any]) -> FunctionOut:
    address = f["address"]
    callers = sum(1 for _, k in index.xrefs_to.get(address, ()) if k == "c")
    return FunctionOut(
        address=hx(address) or "0x0",
        name=clean(f["name"]),
        end=hx(f.get("end") or address) or "0x0",
        size=int(f.get("size") or 0),
        kind=f.get("kind") or "function",
        thunk_for=clean(f.get("thunk_for")) if f.get("thunk_for") else None,
        thumb=bool(f.get("thumb")),
        blocks=len(f.get("blocks") or []),
        instructions=f.get("instructions"),
        calls=int(f.get("calls") or 0),
        callers=callers,
        decompiled=bool((index.decompiled.get(f"{address:x}") or {}).get("code")),
        signature=clean(f.get("signature")) if f.get("signature") else None,
        source=f.get("source"),
        error=f.get("error"),
    )


def xref_out(index: CodeIndex, source: int, target: int, kind: str) -> XrefOut:
    owner = index.containing(source)
    return XrefOut(
        source=hx(source) or "0x0",
        target=hx(target) or "0x0",
        kind=KIND_NAMES.get(kind, kind),
        source_function=clean(owner["name"]) if owner else None,
        source_function_address=hx(owner["address"]) if owner else None,
        target_label=clean(index.describe_target(target)) if index.describe_target(target) else None,
        string=clean(index.strings.get(target)) if target in index.strings else None,
    )


# --- Endpoints -----------------------------------------------------------------------------


@router.get("/projects/{project_id}/artifacts/{artifact_id}/code", response_model=CodeOverviewOut)
async def code_overview(project_id: str, artifact_id: str, request: Request, session: Session) -> CodeOverviewOut:
    """Which code providers can run here, which have results, and a summary of the preferred one."""
    row = await _artifact(session, project_id, artifact_id)
    results = await _results(session, artifact_id)
    ghidra = request.app.state.analysis.ghidra
    sources = []
    for name in SOURCES:
        analyzer = registry.ANALYZERS[name]
        problem = None
        if not analyzer.can_process(row.file_type, row.storage_path is not None):
            problem = f"{analyzer.title} does not support {row.file_type or 'this'} artifacts"
        elif not analyzer.available():
            problem = ghidra.problem if name == "ghidra" else f"missing {', '.join(analyzer.missing())}"
        sources.append(
            CodeSourceOut(analyzer=name, title=analyzer.title, available=problem is None, problem=problem, result=result_out(results[name]) if name in results else None)
        )
    try:
        loaded = await _load(request, session, artifact_id, "auto")
    except HTTPException:
        return CodeOverviewOut(source=None, sources=sources)
    d = loaded.index.data
    return CodeOverviewOut(
        source=loaded.source,
        sources=sources,
        arch=d.get("arch"),
        arch_label=d.get("arch_label"),
        bits=d.get("bits"),
        endianness=d.get("endianness"),
        entry=hx(d.get("entry")),
        image_base=hx(d.get("image_base")),
        language=d.get("language"),
        regions=[CodeRegionOut(name=clean(r["name"]), start=hx(r["start"]) or "0x0", end=hx(r["end"]) or "0x0", offset=r["offset"], executable=r["executable"]) for r in d.get("regions") or []][:256],
        counts=d.get("counts") or {},
        truncated=list(d.get("truncated") or []),
        warnings=[clean(w) for w in d.get("warnings") or []],
    )


@router.get("/projects/{project_id}/artifacts/{artifact_id}/code/functions", response_model=FunctionPageOut)
async def list_functions(
    project_id: str,
    artifact_id: str,
    request: Request,
    session: Session,
    source: Annotated[str, Query(max_length=16)] = "auto",
    q: Annotated[str | None, Query(max_length=200)] = None,
    kind: Annotated[str | None, Query(pattern="^(function|thunk)$")] = None,
    sort: Annotated[str, Query(pattern="^(address|name|size|callers)$")] = "address",
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=5000)] = 500,
) -> FunctionPageOut:
    """Function browser: every function, filtered by name and kind, sorted and paged."""
    await _artifact(session, project_id, artifact_id)
    loaded = await _load(request, session, artifact_id, source)
    index = loaded.index

    def page() -> tuple[int, list[FunctionOut]]:
        needle = q.lower() if q else None
        rows = [f for f in index.functions if (not kind or f.get("kind") == kind) and (not needle or needle in f["name"].lower() or needle in f"{f['address']:x}")]
        if sort == "name":
            rows.sort(key=lambda f: f["name"].lower())
        elif sort == "size":
            rows.sort(key=lambda f: -int(f.get("size") or 0))
        elif sort == "callers":
            rows.sort(key=lambda f: -sum(1 for _, k in index.xrefs_to.get(f["address"], ()) if k == "c"))
        return len(rows), [function_out(index, f) for f in rows[offset : offset + limit]]

    matched, items = await asyncio.to_thread(page)
    return FunctionPageOut(source=loaded.source, total=len(index.functions), matched=matched, offset=offset, items=items)


@router.get("/projects/{project_id}/artifacts/{artifact_id}/code/function", response_model=FunctionDetailOut)
async def function_detail(
    project_id: str,
    artifact_id: str,
    request: Request,
    session: Session,
    address: Annotated[str, Query(max_length=32)],
    source: Annotated[str, Query(max_length=16)] = "auto",
) -> FunctionDetailOut:
    """One function: its blocks and control flow, who calls it, what it calls, and the strings and data it uses."""
    await _artifact(session, project_id, artifact_id)
    loaded = await _load(request, session, artifact_id, source)
    index = loaded.index
    f = index.containing(parse_address(address))
    if f is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no function contains {address}")
    callers = [xref_out(index, s, f["address"], k) for s, k in index.xrefs_to.get(f["address"], ())][:MAX_XREFS_OUT]
    callees: list[XrefOut] = []
    strings: list[XrefOut] = []
    data: list[XrefOut] = []
    seen: set[tuple[int, str]] = set()
    for block in f.get("blocks") or []:
        start, end = block[0], block[1]
        i = bisect.bisect_left(index.sources, start)
        while i < len(index.sources) and index.sources[i] < end:
            src = index.sources[i]
            i += 1
            for target, kind in index.xrefs_from.get(src, ()):
                if kind == "j" or (target, kind) in seen:
                    continue
                seen.add((target, kind))
                item = xref_out(index, src, target, kind)
                if kind == "c":
                    callees.append(item)
                elif target in index.strings:
                    strings.append(item)
                else:
                    data.append(item)
    blocks = [BlockOut(start=hx(b[0]) or "0x0", end=hx(b[1]) or "0x0", successors=[hx(x) or "0x0" for x in b[2]]) for b in f.get("blocks") or []]
    return FunctionDetailOut(function=function_out(index, f), blocks=blocks[:20000], callers=callers, callees=callees[:MAX_XREFS_OUT], strings=strings[:MAX_XREFS_OUT], data=data[:MAX_XREFS_OUT])


@router.get("/projects/{project_id}/artifacts/{artifact_id}/code/symbols", response_model=SymbolPageOut)
async def list_symbols(
    project_id: str,
    artifact_id: str,
    request: Request,
    session: Session,
    source: Annotated[str, Query(max_length=16)] = "auto",
    q: Annotated[str | None, Query(max_length=200)] = None,
    type: Annotated[str | None, Query(max_length=32)] = None,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=5000)] = 500,
) -> SymbolPageOut:
    """Symbol browser: symbol tables, imports through the GOT/PLT, and names the analysis gave."""
    await _artifact(session, project_id, artifact_id)
    loaded = await _load(request, session, artifact_id, source)
    index = loaded.index
    symbols = index.data.get("symbols") or []

    def page() -> tuple[int, dict[str, int], list[SymbolOut]]:
        needle = q.lower() if q else None
        types: dict[str, int] = {}
        matched = 0
        items: list[SymbolOut] = []
        for s in symbols:
            stype = s.get("type") or "NOTYPE"
            types[stype] = types.get(stype, 0) + 1
            if type and stype != type:
                continue
            if needle and needle not in s["name"].lower():
                continue
            if matched >= offset and len(items) < limit:
                address = s.get("address")
                items.append(
                    SymbolOut(name=clean(s["name"]), address=hx(address), size=s.get("size"), type=stype, binding=s.get("binding"), section=clean(s.get("section")) if s.get("section") else None,
                              source=s.get("source") or loaded.source, is_function=address is not None and address in index.by_address)  # fmt: skip
                )
            matched += 1
        return matched, types, items

    matched, types, items = await asyncio.to_thread(page)
    return SymbolPageOut(source=loaded.source, total=len(symbols), matched=matched, offset=offset, types=types, items=items)


@router.get("/projects/{project_id}/artifacts/{artifact_id}/code/xrefs", response_model=XrefPageOut)
async def list_xrefs(
    project_id: str,
    artifact_id: str,
    request: Request,
    session: Session,
    address: Annotated[str, Query(max_length=32)],
    direction: Annotated[str, Query(pattern="^(to|from)$")] = "to",
    source: Annotated[str, Query(max_length=16)] = "auto",
) -> XrefPageOut:
    """Cross-references to an address (who calls, jumps to or reads it) or from an instruction."""
    await _artifact(session, project_id, artifact_id)
    loaded = await _load(request, session, artifact_id, source)
    index = loaded.index
    target = parse_address(address)
    if direction == "to":
        found = [(s, target, k) for s, k in index.xrefs_to.get(target, ())]
    else:
        found = [(target, d, k) for d, k in index.xrefs_from.get(target, ())]
    found.sort()
    return XrefPageOut(
        address=hx(target) or "0x0",
        label=index.describe_target(target),
        direction=direction,
        total=len(found),
        items=[xref_out(index, s, d, k) for s, d, k in found[:MAX_XREFS_OUT]],
    )


@router.get("/projects/{project_id}/artifacts/{artifact_id}/code/listing", response_model=ListingOut)
async def listing(
    project_id: str,
    artifact_id: str,
    request: Request,
    session: Session,
    address: Annotated[str, Query(max_length=32)],
    source: Annotated[str, Query(max_length=16)] = "auto",
    mode: Annotated[str, Query(pattern="^(auto|arm|thumb)$")] = "auto",
) -> ListingOut:
    """Disassembly around an address: the whole containing function, or a linear window when no function contains it."""
    row = await _artifact(session, project_id, artifact_id)
    if row.storage_path is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "this artifact has no content")
    loaded = await _load(request, session, artifact_id, source)
    index = loaded.index
    data = index.data
    arch = data.get("arch")
    if arch not in ARCHES:
        # A Ghidra result for a processor Capstone cannot decode: fall back to the Capstone result if there is one.
        raise HTTPException(status.HTTP_409_CONFLICT, f"no disassembler for {data.get('arch_label') or 'this architecture'}")
    regions = data.get("regions") or []
    if not regions and loaded.source == "ghidra":
        try:
            other = await _load(request, session, artifact_id, "disassembly")
            regions = other.index.data.get("regions") or []
        except HTTPException:
            pass
    target = parse_address(address)
    function = index.containing(target)
    thumb = bool(function and function.get("thumb")) if mode == "auto" else mode == "thumb"
    if mode == "auto" and function is None and data.get("family") == "arm":
        thumb = bool(data.get("entry_thumb")) and data.get("format") == "raw"

    if function is not None:
        start = function["address"]
        end = max(function.get("end") or start + 4, start + 4)
        if target - start > WINDOW_MAX_BYTES - LINEAR_BYTES:
            block = index.block_of(target)
            start = block[0] if block else target
        length = min(end - start, WINDOW_MAX_BYTES)
        count = MAX_LISTING
    else:
        start, length, count = target, LINEAR_BYTES, LINEAR_COUNT

    region = next((r for r in regions if r["start"] <= start < r["end"]), None)
    if region is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"{hx(target)} is not in a mapped part of the file")
    length = max(0, min(length, region["end"] - start))
    file_offset = region["offset"] + (start - region["start"])
    path = request.app.state.files.resolve(project_id, row.storage_path)
    instructions = await _window(request, row, path, arch, thumb, start, file_offset, length, count)

    block_starts = set()
    if function is not None:
        block_starts = {b[0] for b in function.get("blocks") or []}
    out: list[InstructionOut] = []
    for addr, size, raw, mnemonic, operands, kind, branch in instructions:
        refs = []
        for dst, k in index.xrefs_from.get(addr, ())[:8]:
            if k == "j" and dst == branch:
                continue
            if k == "c" and dst == branch:
                continue
            label = index.describe_target(dst)
            refs.append(InstructionRefOut(target=hx(dst) or "0x0", kind=KIND_NAMES.get(k, k), label=clean(label) if label else None, string=clean(index.strings.get(dst)) if dst in index.strings else None))
        tlabel = index.describe_target(branch) if branch is not None else None
        label = index.label(addr)
        out.append(
            InstructionOut(
                address=hx(addr) or "0x0",
                offset=region["offset"] + (addr - region["start"]) if region["start"] <= addr < region["end"] else None,
                size=size,
                bytes=raw,
                mnemonic=clean(mnemonic),
                operands=clean(operands),
                kind=kind,
                target=hx(branch),
                target_label=clean(tlabel) if tlabel else None,
                label=clean(label) if label else None,
                block_start=addr in block_starts,
                xrefs=len(index.xrefs_to.get(addr, ())),
                refs=refs,
            )
        )
    return ListingOut(
        source=loaded.source,
        arch=arch,
        thumb=thumb,
        address=hx(target) or "0x0",
        function=function_out(index, function) if function else None,
        previous=function_out(index, p) if (p := index.neighbour(function, target, -1)) else None,
        next=function_out(index, n) if (n := index.neighbour(function, target, 1)) else None,
        instructions=out,
        truncated=function is not None and (function.get("end") or 0) > start + length,
    )


async def _window(request: Request, row: ArtifactRow, path: Path, arch: str, thumb: bool, start: int, offset: int, length: int, count: int) -> list[list[Any]]:
    key = (row.sha256, arch, thumb, start, offset, length, count)
    with _WINDOW_LOCK:
        if key in _WINDOWS:
            _WINDOWS.move_to_end(key)
            return _WINDOWS[key]
    if length <= 0:
        return []
    files = request.app.state.files
    work = Path(tempfile.mkdtemp(prefix="listing-", dir=files.project_dir(row.project_id)))
    try:
        config = {"arch": arch, "thumb": thumb, "address": start, "offset": offset, "length": length, "count": count}
        outcomes = await asyncio.to_thread(run_tasks, [Task("w", "disassembly-window", path, config)], work, WINDOW_LIMITS)
        outcome = outcomes.get("w")
        if outcome is None or not outcome.ok or outcome.output is None:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"could not disassemble: {outcome.error if outcome else 'no result'}")
        result = json.loads(await asyncio.to_thread(outcome.output.read_text, "utf-8"))
    finally:
        await asyncio.to_thread(shutil.rmtree, work, True)
    instructions = result.get("instructions") or []
    with _WINDOW_LOCK:
        _WINDOWS[key] = instructions
        while len(_WINDOWS) > WINDOW_ENTRIES:
            _WINDOWS.popitem(last=False)
    return instructions


IDENT = re.compile(r"[A-Za-z_$.@][\w$.@:]*")


@router.get("/projects/{project_id}/artifacts/{artifact_id}/code/decompiled", response_model=DecompiledOut)
async def decompiled(project_id: str, artifact_id: str, request: Request, session: Session, address: Annotated[str, Query(max_length=32)]) -> DecompiledOut:
    """Ghidra's decompiled C for the function containing an address, with the names in it that link to other functions."""
    await _artifact(session, project_id, artifact_id)
    loaded = await _load(request, session, artifact_id, "ghidra")
    index = loaded.index
    f = index.containing(parse_address(address))
    if f is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"no function contains {address}")
    entry = index.decompiled.get(f"{f['address']:x}")
    code = entry.get("code") if entry else None
    error = entry.get("error") if entry else None
    if entry is None:
        reason = "it is a thunk to an imported function" if f.get("kind") == "thunk" else "it was past the decompile limit; raise decompile_limit and run Ghidra again"
        error = f"Ghidra did not decompile this function: {reason}"
    links: list[DecompiledLinkOut] = []
    if code:
        seen: set[str] = set()
        for match in IDENT.finditer(code):
            name = match.group(0)
            if name in seen or name == f["name"]:
                continue
            seen.add(name)
            target = index.names.get(name)
            if target is None and name.startswith(("FUN_", "LAB_", "DAT_", "PTR_", "s_")):
                tail = name.rsplit("_", 1)[-1]
                try:
                    candidate = int(tail, 16)
                except ValueError:
                    candidate = None
                if candidate is not None and (candidate in index.by_address or candidate in index.labels):
                    target = candidate
            if target is not None:
                links.append(DecompiledLinkOut(name=name, address=hx(target) or "0x0"))
            if len(links) >= 2000:
                break
    return DecompiledOut(function=function_out(index, f), code=code, error=error, links=links, ghidra=index.data.get("ghidra"))
