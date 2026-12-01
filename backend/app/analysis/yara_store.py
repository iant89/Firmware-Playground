"""YARA rule management (spec section 22): built-in rules shipped with the code, custom rules imported by users.

The active rule set is built-in rules plus every enabled custom rule file, each
in its own namespace. It is written once as JSON under
`<data_dir>/yara/rulesets/<sha256>.json`, and the sandboxed analyzer compiles
it from there (app/analysis/yara_scan.py).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from app.analysis.registry import package_version

BUILTIN_DIR = Path(__file__).with_name("yara_rules")
MAX_RULE_BYTES = 1 << 20


def available() -> bool:
    return package_version("yara-python") is not None


def builtin_sources() -> dict[str, str]:
    return {f"builtin_{p.stem}": p.read_text(encoding="utf-8") for p in sorted(BUILTIN_DIR.glob("*.yar"))}


def namespace(name: str) -> str:
    return "custom_" + (re.sub(r"[^A-Za-z0-9_]", "_", name)[:60] or "rules")


def validate(source: str) -> list[str]:
    """Compiles one rule file. Returns its rule names; raises ValueError with YARA's message when it does not compile."""
    if not available():
        raise RuntimeError("YARA is not installed (pip install yara-python)")
    import yara

    if len(source.encode("utf-8")) > MAX_RULE_BYTES:
        raise ValueError(f"rule file is larger than {MAX_RULE_BYTES >> 10} KiB")
    try:
        compiled = yara.compile(source=source, includes=False)
    except yara.SyntaxError as exc:
        raise ValueError(f"YARA syntax error: {exc}") from None
    except yara.Error as exc:
        raise ValueError(f"YARA error: {exc}") from None
    names = [r.identifier for r in compiled]
    if not names:
        raise ValueError("the file has no rules")
    return names


def write_ruleset(data_dir: Path, sources: dict[str, str]) -> tuple[str, Path]:
    """Writes the combined rule set (if new) and returns (hash, path)."""
    data = json.dumps(sources, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(data).hexdigest()
    target = data_dir / "yara" / "rulesets" / f"{digest}.json"
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_suffix(f".{os.getpid()}.tmp")
        tmp.write_bytes(data)
        os.replace(tmp, target)
    return digest, target.resolve()
