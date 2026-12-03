"""The optional Rust performance layer (spec section 30, Phase 8).

`fp_native` is built from `backend/native/` with maturin. It holds only the
kernels that profiling showed to be slow in Python (see `perf/README.md`):

- printable-run scanning for the strings analyzer,
- rolling-hash chunk candidates for the binary diff,
- multi-pattern magic search for the signature engine.

Each caller keeps its Python implementation. That code is the reference the
native one is tested against, and it is what runs when the module is not
installed or when `FP_NATIVE=off` is set. Results are identical either way, so
cached analysis results stay valid when the module comes or goes.
"""

from __future__ import annotations

import os
from types import ModuleType
from typing import Any

_OFF = {"0", "off", "false", "no", "python"}
# The kernels' call signatures. A module built from an older or newer checkout (an install
# upgraded without --with-rust, say) is ignored rather than called with the wrong arguments.
API_VERSION = "0.1"


def _load() -> tuple[ModuleType | None, str | None]:
    if os.environ.get("FP_NATIVE", "auto").strip().lower() in _OFF:
        return None, "disabled by FP_NATIVE"
    try:
        import fp_native
    except ImportError as exc:
        return None, f"not installed ({exc.__class__.__name__})"
    found = str(getattr(fp_native, "__version__", ""))
    if found.rsplit(".", 1)[0] != API_VERSION:
        return None, f"fp_native {found or '?'} does not match this checkout (needs {API_VERSION}.x); rebuild it"
    return fp_native, None


ext, reason = _load()


def available() -> bool:
    return ext is not None


def describe() -> dict[str, Any]:
    """Status for /api/tools and logs."""
    return {
        "name": "fp_native",
        "available": ext is not None,
        "version": getattr(ext, "__version__", None),
        "reason": reason,
        "kernels": ["strings", "binary-diff", "signature-scan"] if ext else [],
    }
