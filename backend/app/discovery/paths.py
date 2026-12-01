"""Normalizes paths taken from hostile archives into safe virtual paths.

Virtual paths are only ever stored in the database. Extracted bytes are stored by
content hash, so a path here never decides where anything is written on disk.
"""

from __future__ import annotations

MAX_COMPONENT = 255
MAX_PATH = 4096


def _clean_component(part: str) -> str:
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in part)
    return cleaned[:MAX_COMPONENT]


def normalize(raw: str | bytes) -> tuple[str, bool]:
    """Returns ("/a/b", changed). `changed` is True when the input tried to escape or was unclean.

    `..` never climbs above the root, absolute paths are re-rooted, backslashes are
    separators, and control characters are replaced.
    """
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", "replace")
    parts: list[str] = []
    escaped = False
    for part in raw.replace("\\", "/").split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if parts:
                parts.pop()
            else:
                escaped = True
            continue
        parts.append(_clean_component(part))
    path = "/" + "/".join(parts)
    if len(path) > MAX_PATH:
        path = path[:MAX_PATH]
        escaped = True
    naive = "/" + "/".join(p for p in raw.replace("\\", "/").split("/") if p not in ("", "."))
    changed = escaped or path != naive
    return path, changed


def parent_of(path: str) -> str:
    head = path.rsplit("/", 1)[0]
    return head or "/"


def basename(path: str) -> str:
    return path.rsplit("/", 1)[-1] or "/"
