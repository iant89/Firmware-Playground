"""Function diff (spec section 23: functions added, removed and modified).

Two steps, both run inside the analysis sandbox:

1. `fingerprint_functions` reads one binary and its code-analysis result
   (Capstone's `disassembly` or Ghidra's, which share a shape). For every
   function it decodes the bytes of its basic blocks again and records:
   a hash of the raw bytes, a hash of the instructions with addresses masked
   (so code that only moved still matches), a bottom-k MinHash of mnemonic
   3-grams (for fuzzy matching), the functions it calls, the strings it
   references, and its size, instruction, block and edge counts.
   Ghidra is not needed: Capstone's result is enough.

2. `diff_functions` matches the functions of two fingerprint sets:
   by name (symbols, imports, `main`), then by a unique masked hash (renamed
   or stripped functions that did not change), then fuzzily by MinHash
   similarity, callees, strings and size. Matched pairs are unchanged (same
   instructions once addresses are masked, `relocated` when the function
   moved) or modified; the rest are added or removed.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import time
from bisect import bisect_right
from collections.abc import Callable
from pathlib import Path
from typing import Any

MAX_INPUT_JSON = 256 << 20
MAX_TOTAL_INSTRUCTIONS = 3_000_000
MAX_FUNCTION_BYTES = 1 << 20
MINHASH_K = 48
MAX_CALLS = 64
MAX_STRINGS = 32
STRING_CLIP = 120
FUZZY_MAX_PAIRS = 4_000_000
FUZZY_THRESHOLD = 0.5
CALLGRAPH_THRESHOLD = 0.3
DEADLINE_S = 150

_NUMBER = re.compile(r"(?<![\w$])(-?)(0x[0-9a-fA-F]+|\d+)\b")
# Displacements from the program counter or MIPS $gp change whenever code or data moves.
_PC_RELATIVE = re.compile(r"(\[\s*(?:rip|eip|pc)\b[^\]]*?)[-+,]?\s*#?-?(?:0x[0-9a-fA-F]+|\d+)\s*\]")
_GP_RELATIVE = re.compile(r"-?(?:0x[0-9a-fA-F]+|\d+)\(\$gp\)")
_GENERIC = re.compile(r"^(sub|fun|loc|thunk|func|lab)_[0-9a-f]+$", re.IGNORECASE)


def read_json(path: Path) -> dict[str, Any]:
    """Reads a JSON result, gzip-compressed (the analysis cache) or not, with a size cap."""
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rb") as handle:
        data = handle.read(MAX_INPUT_JSON + 1)
    if len(data) > MAX_INPUT_JSON:
        raise ValueError("input result is too large")
    value = json.loads(data)
    if not isinstance(value, dict):
        raise ValueError("input result is not an object")
    return value


def generic_name(name: str | None) -> bool:
    """Names an analyzer made up from an address (sub_401000, FUN_00401000): they say nothing across versions."""
    return not name or bool(_GENERIC.match(name)) or name == "entry"


def _normalize_operands(text: str, is_address: Callable[[int], bool]) -> str:
    """Masks numbers that are addresses in the image, and displacements from the program counter or $gp, so code that only
    moved still matches. Other constants stay: changing one is a real change."""

    def repl(m: re.Match[str]) -> str:
        raw = m.group(2)
        value = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
        return f"{m.group(1)}N" if value >= 0x100 and is_address(value) else m.group(0)

    text = _PC_RELATIVE.sub(lambda m: m.group(1) + "N]", text)
    text = _GP_RELATIVE.sub("N($gp)", text)
    return _NUMBER.sub(repl, text)


def _minhash(tokens: list[str]) -> list[int]:
    grams = {tuple(tokens[i : i + 3]) for i in range(max(len(tokens) - 2, 1))} if tokens else set()
    values = sorted({int.from_bytes(hashlib.blake2b("\x1f".join(g).encode(), digest_size=4).digest(), "little") for g in grams})
    return values[:MINHASH_K]


def _short(h: Any) -> str:
    return h.hexdigest()[:16]


def fingerprint_functions(path: Path, *, code_key: str, code_result: str, arch: str = "auto", base_address: int = 0) -> dict[str, Any]:
    """Worker entry point. `path` is the binary; `code_result` the cached code-analysis result (`code_key` is its cache key)."""
    from app.analysis.code import disassembler, load_image

    started = time.monotonic()
    result = read_json(Path(code_result))
    img = load_image(path, arch, base_address)
    labels: dict[int, str] = {}
    for item in result.get("labels") or []:
        if isinstance(item, list) and len(item) == 2 and isinstance(item[0], int):
            labels[item[0]] = str(item[1])[:200]
    functions = [f for f in (result.get("functions") or []) if isinstance(f, dict) and isinstance(f.get("address"), int)]
    functions.sort(key=lambda f: f["address"])
    for f in functions:
        labels.setdefault(f["address"], str(f.get("name") or f"sub_{f['address']:x}")[:200])

    # Block ranges -> function, to place the source of every reference.
    spans: list[tuple[int, int, int]] = []
    for index, f in enumerate(functions):
        for b in f.get("blocks") or []:
            if isinstance(b, list) and len(b) >= 2 and isinstance(b[0], int) and isinstance(b[1], int) and b[1] > b[0]:
                spans.append((b[0], b[1], index))
    spans.sort()
    starts = [s[0] for s in spans]

    def owner(address: int) -> int | None:
        i = bisect_right(starts, address) - 1
        if i >= 0 and spans[i][0] <= address < spans[i][1]:
            return spans[i][2]
        return None

    strings = {a: s for a, s in (result.get("strings") or []) if isinstance(a, int) and isinstance(s, str)}
    xrefs = result.get("xrefs") or {}
    calls: dict[int, set[str]] = {}
    targets: dict[int, set[int]] = {}
    refs: dict[int, set[str]] = {}
    for src, dst, kind in zip(xrefs.get("from") or [], xrefs.get("to") or [], xrefs.get("kind") or [], strict=False):
        if not isinstance(src, int) or not isinstance(dst, int):
            continue
        fn = owner(src)
        if fn is None:
            continue
        if kind == "c":
            name = labels.get(dst) or f"sub_{dst:x}"
            calls.setdefault(fn, set()).add("sub" if generic_name(name) else name)
            targets.setdefault(fn, set()).add(dst)
        elif kind == "d" and dst in strings:
            refs.setdefault(fn, set()).add(strings[dst][:STRING_CLIP])

    def is_address(value: int) -> bool:
        return img.region(value) is not None

    out = []
    total = 0
    truncated = False
    for index, f in enumerate(functions):
        if total >= MAX_TOTAL_INSTRUCTIONS or time.monotonic() - started > DEADLINE_S:
            truncated = True
            break
        thumb = bool(f.get("thumb"))
        md = disassembler(img.spec, thumb)
        exact = hashlib.sha256()
        masked = hashlib.sha256()
        mnemonics: list[str] = []
        blocks = [b for b in (f.get("blocks") or []) if isinstance(b, list) and len(b) >= 2 and isinstance(b[0], int) and isinstance(b[1], int)]
        blocks.sort(key=lambda b: b[0])
        edges = 0
        size = 0
        for b in blocks:
            edges += len(b[2]) if len(b) > 2 and isinstance(b[2], list) else 0
            length = min(b[1] - b[0], MAX_FUNCTION_BYTES - size)
            if length <= 0:
                continue
            data = img.read(b[0], length)
            size += len(data)
            exact.update(data)
            for insn in md.disasm(data, b[0]):
                text = f"{insn.mnemonic} {_normalize_operands(insn.op_str, is_address)}"
                masked.update(text.encode() + b"\n")
                mnemonics.append(insn.mnemonic)
        total += len(mnemonics)
        name = labels.get(f["address"]) or str(f.get("name") or "")
        out.append(
            {
                "address": f["address"],
                "name": name,
                "kind": f.get("kind") or "function",
                "thumb": thumb,
                "size": size or int(f.get("size") or 0),
                "instructions": len(mnemonics),
                "blocks": len(blocks),
                "edges": edges,
                "exact": _short(exact),
                "masked": _short(masked),
                "minhash": _minhash(mnemonics),
                "calls": sorted(calls.get(index, set()))[:MAX_CALLS],
                "callees": sorted(targets.get(index, set()))[:MAX_CALLS],
                "strings": sorted(refs.get(index, set()))[:MAX_STRINGS],
            }
        )
    return {
        "provider": result.get("provider") or "capstone",
        "code_key": code_key,
        "arch": result.get("arch"),
        "arch_label": result.get("arch_label"),
        "functions": out,
        "truncated": truncated,
        "seconds": round(time.monotonic() - started, 3),
    }


# --- Matching ---------------------------------------------------------------------------------


def _jaccard(a: list[Any] | set[Any], b: list[Any] | set[Any]) -> float:
    sa, sb = set(a), set(b)
    if not sa and not sb:
        return 1.0
    return len(sa & sb) / len(sa | sb)


def _minhash_similarity(a: list[int], b: list[int]) -> float:
    """Bottom-k estimate of the Jaccard similarity of the two 3-gram sets."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    union = sorted(set(a) | set(b))[:MINHASH_K]
    sa, sb = set(a), set(b)
    return sum(1 for v in union if v in sa and v in sb) / len(union)


def similarity(fa: dict[str, Any], fb: dict[str, Any]) -> float:
    if fa["exact"] == fb["exact"] or fa["masked"] == fb["masked"]:
        return 1.0
    size = min(fa["instructions"], fb["instructions"]) / max(fa["instructions"], fb["instructions"], 1)
    score = 0.55 * _minhash_similarity(fa["minhash"], fb["minhash"]) + 0.15 * size
    score += 0.15 * _jaccard(fa["calls"], fb["calls"]) + 0.15 * _jaccard(fa["strings"], fb["strings"])
    return round(score, 4)


def _side(f: dict[str, Any]) -> dict[str, Any]:
    return {k: f[k] for k in ("address", "name", "size", "instructions", "blocks", "thumb")}


def _changes(fa: dict[str, Any], fb: dict[str, Any]) -> dict[str, Any]:
    return {
        "size": fb["size"] - fa["size"],
        "instructions": fb["instructions"] - fa["instructions"],
        "blocks": fb["blocks"] - fa["blocks"],
        "calls_added": sorted(set(fb["calls"]) - set(fa["calls"]))[:20],
        "calls_removed": sorted(set(fa["calls"]) - set(fb["calls"]))[:20],
        "strings_added": sorted(set(fb["strings"]) - set(fa["strings"]))[:20],
        "strings_removed": sorted(set(fa["strings"]) - set(fb["strings"]))[:20],
    }


def match(a: list[dict[str, Any]], b: list[dict[str, Any]]) -> tuple[list[tuple[int, int, str]], list[str]]:
    """Pairs of (index in a, index in b, how they were matched)."""
    pairs: list[tuple[int, int, str]] = []
    notes: list[str] = []
    used_a: set[int] = set()
    used_b: set[int] = set()

    # 1. Names. Duplicate names (static functions in several files) pair up in address order.
    by_name_b: dict[str, list[int]] = {}
    for j, f in enumerate(b):
        if not generic_name(f["name"]):
            by_name_b.setdefault(f["name"], []).append(j)
    for i, f in enumerate(a):
        if generic_name(f["name"]):
            continue
        options = by_name_b.get(f["name"])
        if options:
            j = options.pop(0)
            pairs.append((i, j, "name"))
            used_a.add(i)
            used_b.add(j)

    # 2. Unique instruction hashes (renamed, or stripped and unchanged). Tiny functions are too common to trust.
    def unique(items: list[dict[str, Any]], used: set[int], key: str) -> dict[str, int]:
        seen: dict[str, int] = {}
        dupes: set[str] = set()
        for k, f in enumerate(items):
            if k in used or f["instructions"] < 4:
                continue
            if f[key] in seen:
                dupes.add(f[key])
            seen[f[key]] = k
        return {h: k for h, k in seen.items() if h not in dupes}

    for key in ("exact", "masked"):
        ua, ub = unique(a, used_a, key), unique(b, used_b, key)
        for h, i in ua.items():
            j = ub.get(h)
            if j is not None and i not in used_a and j not in used_b:
                pairs.append((i, j, "hash"))
                used_a.add(i)
                used_b.add(j)

    # 3. Fuzzy: best mutual candidates above a threshold, greedily.
    rest_a = [i for i in range(len(a)) if i not in used_a and a[i]["instructions"] > 0]
    rest_b = [j for j in range(len(b)) if j not in used_b and b[j]["instructions"] > 0]
    if rest_a and rest_b:
        if len(rest_a) * len(rest_b) > FUZZY_MAX_PAIRS:
            notes.append(f"Fuzzy matching skipped: {len(rest_a):,} x {len(rest_b):,} unmatched functions is too many.")
        else:
            scored = []
            for i in rest_a:
                for j in rest_b:
                    fa, fb = a[i], b[j]
                    # Cheap filter: very different sizes are never the same function.
                    if min(fa["instructions"], fb["instructions"]) * 3 < max(fa["instructions"], fb["instructions"]):
                        continue
                    s = similarity(fa, fb)
                    if s >= FUZZY_THRESHOLD:
                        scored.append((s, i, j))
            scored.sort(key=lambda t: (-t[0], t[1], t[2]))
            for s, i, j in scored:
                if i in used_a or j in used_b:
                    continue
                pairs.append((i, j, "fuzzy"))
                used_a.add(i)
                used_b.add(j)
    # 4. Call graph: the unmatched callees of a matched pair are likely the same functions (stripped binaries).
    index_a = {f["address"]: i for i, f in enumerate(a)}
    index_b = {f["address"]: j for j, f in enumerate(b)}
    for _ in range(16):
        added = 0
        for i, j, _how in list(pairs):
            ca = [index_a[x] for x in a[i].get("callees") or [] if x in index_a and index_a[x] not in used_a]
            cb = [index_b[y] for y in b[j].get("callees") or [] if y in index_b and index_b[y] not in used_b]
            if not ca or not cb:
                continue
            if len(ca) == 1 and len(cb) == 1:
                candidates = [(1.0, ca[0], cb[0])]
            else:
                candidates = sorted(((similarity(a[x], b[y]), x, y) for x in ca for y in cb), key=lambda t: (-t[0], t[1], t[2]))
                candidates = [c for c in candidates if c[0] >= CALLGRAPH_THRESHOLD]
            for _s, x, y in candidates:
                if x in used_a or y in used_b:
                    continue
                pairs.append((x, y, "callgraph"))
                used_a.add(x)
                used_b.add(y)
                added += 1
        if not added:
            break
    return pairs, notes


STATUS_ORDER = {"modified": 0, "added": 1, "removed": 2, "unchanged": 3}


def diff_functions(path: Path, *, other: str, a: str, b: str) -> dict[str, Any]:
    """Worker entry point. `path` and `other` are the fingerprint results of binary A and B; `a` and `b` their cache keys."""
    fa_result = read_json(path)
    fb_result = read_json(Path(other))
    fa, fb = fa_result.get("functions") or [], fb_result.get("functions") or []
    pairs, notes = match(fa, fb)
    rows: list[dict[str, Any]] = []
    matched_a = {i for i, _, _ in pairs}
    matched_b = {j for _, j, _ in pairs}
    for i, j, how in pairs:
        x, y = fa[i], fb[j]
        # Same instructions once addresses are masked: unchanged, even if the function moved.
        status = "unchanged" if x["exact"] == y["exact"] or x["masked"] == y["masked"] else "modified"
        score = similarity(x, y) if status == "modified" else 1.0
        row: dict[str, Any] = {"status": status, "match": how, "similarity": min(score, 0.9999) if status == "modified" else score,
                               "relocated": x["address"] != y["address"], "a": _side(x), "b": _side(y)}  # fmt: skip
        if status == "modified":
            row["changes"] = _changes(x, y)
        rows.append(row)
    for i, x in enumerate(fa):
        if i not in matched_a:
            rows.append({"status": "removed", "match": None, "similarity": None, "relocated": False, "a": _side(x), "b": None})
    for j, y in enumerate(fb):
        if j not in matched_b:
            rows.append({"status": "added", "match": None, "similarity": None, "relocated": False, "a": None, "b": _side(y)})
    rows.sort(key=lambda r: (STATUS_ORDER[r["status"]], r["similarity"] if r["similarity"] is not None else 2, (r["b"] or r["a"])["name"]))
    counts = {s: 0 for s in STATUS_ORDER}
    for r in rows:
        counts[r["status"]] += 1
    if fa_result.get("arch") and fb_result.get("arch") and fa_result.get("arch") != fb_result.get("arch"):
        notes.append(f"The binaries are for different architectures ({fa_result.get('arch_label')} and {fb_result.get('arch_label')}); "
                     "functions only match by name and their code always differs.")  # fmt: skip
    if fa_result.get("truncated") or fb_result.get("truncated"):
        notes.append("One of the binaries has more instructions than the fingerprint limit; some functions are missing.")
    return {
        "provider_a": fa_result.get("provider"),
        "provider_b": fb_result.get("provider"),
        "arch": fb_result.get("arch_label") or fa_result.get("arch_label"),
        "counts": {**counts, "a": len(fa), "b": len(fb)},
        "functions": rows,
        "notes": notes,
    }
