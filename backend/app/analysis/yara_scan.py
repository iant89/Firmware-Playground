"""YARA analyzer (spec section 22). Runs inside the analysis sandbox.

The rule set is a JSON file of `{namespace: source}` written by the rule store
(app/analysis/yara_store.py) and named by its SHA-256. That hash is part of the
analyzer configuration, so it is part of the cache key: changing, adding or
disabling a rule gives new results, and the same rules on the same bytes are
never scanned twice. `include` directives are refused, so a rule cannot read
files from the host.

yara-python is optional. Without it the analyzer reports itself unavailable and
everything else keeps working.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

MAX_MATCHES = 500
MAX_STRINGS_PER_MATCH = 32
MAX_INSTANCES_PER_STRING = 16
PREVIEW_BYTES = 64

_COMPILED: dict[str, Any] = {}


def _rules(ruleset: str, rules_file: str) -> Any:
    import yara

    if ruleset not in _COMPILED:
        sources = json.loads(Path(rules_file).read_text(encoding="utf-8"))
        _COMPILED.clear()
        _COMPILED[ruleset] = yara.compile(sources=sources, includes=False)
    return _COMPILED[ruleset]


def _preview(data: bytes) -> dict[str, str]:
    head = data[:PREVIEW_BYTES]
    return {"hex": head.hex(), "text": "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in head)}


def analyze_yara(path: Path, ruleset: str, rules_file: str, timeout: int = 60) -> dict[str, Any]:
    rules = _rules(ruleset, rules_file)
    matches = rules.match(str(path), timeout=timeout)
    out = []
    for m in matches[:MAX_MATCHES]:
        strings = []
        first: int | None = None
        for s in m.strings[:MAX_STRINGS_PER_MATCH]:
            instances = []
            for inst in s.instances[:MAX_INSTANCES_PER_STRING]:
                offset = int(inst.offset)
                first = offset if first is None else min(first, offset)
                instances.append({"offset": offset, "length": int(inst.matched_length), **_preview(bytes(inst.matched_data))})
            strings.append({"identifier": s.identifier, "count": len(s.instances), "instances": instances})
        meta = {str(k): (v if isinstance(v, (int, bool)) else str(v)[:500]) for k, v in (m.meta or {}).items()}
        out.append({"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags)[:32], "meta": meta, "offset": first, "strings": strings})
    return {"ruleset": ruleset, "rules": sum(1 for _ in rules), "matches": out, "truncated": len(matches) > MAX_MATCHES}


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    matches = result.get("matches") or []
    return {"matches": len(matches), "rules": [m["rule"] for m in matches][:16], "ruleset": result.get("ruleset")}
