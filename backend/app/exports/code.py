"""Code exports: a disassembly listing of every function, and Ghidra's decompiled C as one source file.

`export_disassembly` runs in the analysis sandbox (hidden `disassembly-export`
analyzer): it decodes the firmware bytes again with Capstone, block by block,
using the functions and regions of a stored code-analysis result that the
service writes into a manifest. `decompiled_source` only joins text that is
already in a stored Ghidra result, so it runs in the API process.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_INSTRUCTIONS = 2_000_000
MAX_TEXT_CHARS = 48 << 20
MAX_BLOCK_BYTES = 1 << 20


def _offset(regions: list[dict[str, Any]], address: int) -> tuple[int, int] | None:
    """(file offset, bytes left in the region) for an address, or None when it is not mapped from the file."""
    for r in regions:
        if r["start"] <= address < r["end"] and r.get("offset") is not None:
            return r["offset"] + (address - r["start"]), r["end"] - address
    return None


def export_disassembly(path: Path) -> dict[str, Any]:
    from app.analysis.code import ARCHES, disassembler

    manifest = json.loads(Path(path).read_text(encoding="utf-8"))
    arch = manifest.get("arch")
    spec = ARCHES.get(arch)
    if spec is None:
        raise ValueError(f"no disassembler for {arch!r}")
    regions = manifest.get("regions") or []
    functions = sorted(manifest.get("functions") or [], key=lambda f: f["address"])
    header = manifest.get("header") or []
    lines: list[str] = [f"; {h}" for h in header]
    lines.append(f"; architecture: {spec.label}")
    lines.append("")
    count = 0
    chars = sum(len(x) + 1 for x in lines)
    truncated = False
    with open(manifest["file"], "rb") as handle:
        for f in functions:
            if truncated:
                break
            lines.append(f"; ---- {f['name']} ({f.get('kind') or 'function'}), {f.get('size', 0)} bytes")
            lines.append(f"{f['name']}:")
            md = disassembler(spec, bool(f.get("thumb")))
            for start, end, *_ in f.get("blocks") or [[f["address"], f.get("end") or f["address"]]]:
                where = _offset(regions, start)
                if where is None or end <= start:
                    continue
                offset, room = where
                length = min(end - start, room, MAX_BLOCK_BYTES)
                handle.seek(offset)
                code = handle.read(length)
                if start != f["address"]:
                    lines.append(f"  loc_{start:x}:")
                pos = start
                while pos < start + len(code):
                    progressed = False
                    for insn in md.disasm(code[pos - start :], pos):
                        line = f"    {insn.address:#010x}  {insn.bytes.hex():<16}  {insn.mnemonic} {insn.op_str}".rstrip()
                        lines.append(line)
                        chars += len(line) + 1
                        count += 1
                        pos = insn.address + insn.size
                        progressed = True
                        if count >= MAX_INSTRUCTIONS or chars >= MAX_TEXT_CHARS:
                            truncated = True
                            break
                    if truncated or pos >= start + len(code):
                        break
                    if not progressed or pos < start + len(code):
                        step = 2 if f.get("thumb") else max(spec.align, 1)
                        raw = code[pos - start : pos - start + step]
                        lines.append(f"    {pos:#010x}  {raw.hex():<16}  .byte {', '.join(f'0x{b:02x}' for b in raw)}")
                        pos += max(len(raw), 1)
                if truncated:
                    break
            lines.append("")
    if truncated:
        lines.append(f"; listing stopped after {count:,} instructions")
    return {"text": "\n".join(lines) + "\n", "functions": len(functions), "instructions": count, "truncated": truncated}


def decompiled_source(result: dict[str, Any], *, header: list[str]) -> str:
    """Every decompiled function of a Ghidra result, in address order, as one C file."""
    names = {f"{f['address']:x}": f for f in result.get("functions") or []}
    out = [f"/* {h} */" for h in header]
    out.append("")
    decompiled = result.get("decompiled") or {}
    for key in sorted(decompiled, key=lambda k: int(k, 16)):
        entry = decompiled[key] or {}
        f = names.get(key)
        label = f"{f['name']} at 0x{key}" if f else f"0x{key}"
        if entry.get("code"):
            out.append(f"/* ---- {label} */")
            out.append(str(entry["code"]).rstrip())
        else:
            out.append(f"/* ---- {label}: not decompiled ({entry.get('error') or 'no output'}) */")
        out.append("")
    return "\n".join(out) + "\n"
