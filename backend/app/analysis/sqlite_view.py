"""SQLite viewer data: schema and the first rows of each table.

Hostile databases can exercise SQLite's parser, so this only ever runs in the
sandboxed analysis worker, on a private copy, opened read-only and immutable,
with untrusted schema features off. Only real tables are read: views and
triggers are listed but never run.
"""

from __future__ import annotations

import base64
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Any

MAX_TABLES = 100
MAX_ROWS = 200
MAX_CELL_CHARS = 512
MAX_BLOB_BYTES = 64


def _cell(value: Any) -> Any:
    if value is None or isinstance(value, (int, float)):
        if isinstance(value, int) and abs(value) > 2**53:
            return str(value)
        return value
    if isinstance(value, bytes):
        return {"blob": len(value), "hex": value[:MAX_BLOB_BYTES].hex(), "base64": base64.b64encode(value[:MAX_BLOB_BYTES]).decode()}
    text = str(value)
    return text if len(text) <= MAX_CELL_CHARS else text[:MAX_CELL_CHARS] + "…"


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def analyze_sqlite(path: Path, max_rows: int = MAX_ROWS) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "db.sqlite"
        shutil.copyfile(path, copy)
        uri = f"file:{copy}?mode=ro&immutable=1"
        conn = sqlite3.connect(uri, uri=True)
        try:
            conn.execute("PRAGMA trusted_schema=OFF")
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA cell_size_check=ON")
            conn.text_factory = lambda b: b.decode("utf-8", "replace")
            rows = conn.execute("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name").fetchall()
            objects = [{"type": t, "name": str(n)[:256], "table": str(tb)[:256], "sql": (s or "")[:4000]} for t, n, tb, s in rows[:2000]]
            tables = []
            for obj in objects:
                if obj["type"] != "table" or len(tables) >= MAX_TABLES:
                    continue
                name = obj["name"]
                entry: dict[str, Any] = {"name": name, "sql": obj["sql"]}
                try:
                    columns = conn.execute(f"PRAGMA table_info({_quote(name)})").fetchall()
                    entry["columns"] = [{"name": c[1], "type": c[2], "not_null": bool(c[3]), "primary_key": bool(c[5])} for c in columns]
                    entry["row_count"] = conn.execute(f"SELECT count(*) FROM {_quote(name)}").fetchone()[0]
                    cursor = conn.execute(f"SELECT * FROM {_quote(name)} LIMIT ?", (max_rows,))
                    entry["rows"] = [[_cell(v) for v in row] for row in cursor.fetchall()]
                    entry["rows_truncated"] = entry["row_count"] > len(entry["rows"])
                except sqlite3.DatabaseError as exc:
                    entry["error"] = str(exc)[:300]
                tables.append(entry)
            integrity = None
            try:
                integrity = conn.execute("PRAGMA quick_check(5)").fetchall()
                integrity = [r[0] for r in integrity]
            except sqlite3.DatabaseError as exc:
                integrity = [str(exc)[:300]]
        finally:
            conn.close()
    return {
        "objects": objects,
        "tables": tables,
        "tables_truncated": sum(1 for o in objects if o["type"] == "table") > len(tables),
        "max_rows": max_rows,
        "integrity": integrity,
        "sqlite_library": sqlite3.sqlite_version,
    }
