"""Web application analyzer (spec section 21).

Works on a whole web root, not one file. The API side (app/jobs/intelligence.py)
finds web roots (`/www`, `/htdocs`, `/web`, `/var/www`, ...) and writes a
manifest: every file under the root with its virtual path, its stored copy and
its type, plus the web server binaries and server configuration files of the
same filesystem. This analyzer reads the manifest and:

- sorts the files into pages, JavaScript, CSS, images, templates, CGI binaries,
  server configuration and other files;
- collects HTTP endpoints from forms, links, scripts (XHR, fetch, jQuery),
  CGI file names and the strings of web server binaries (GoAhead `/goform/`
  handlers, Boa `/boaform/`, HNAP, `/cgi-bin/` and `/api/` paths);
- reads the main settings of lighttpd, uhttpd, Boa, Apache-style and nginx
  configuration (port, document root, CGI);
- reports endpoints whose names suggest debug, command execution, firmware
  upgrade or factory functions as findings.

Runs in the analysis sandbox. File contents are hostile: reads are bounded per
file and in total, and nothing is rendered or executed.
"""

from __future__ import annotations

import json
import mmap
import posixpath
import re
from collections import Counter
from pathlib import Path, PurePosixPath
from typing import Any

MAX_FILE_BYTES = 2 << 20
MAX_BINARY_BYTES = 32 << 20
MAX_TOTAL_BYTES = 256 << 20
MAX_ENDPOINTS = 5000
MAX_SOURCES = 5
MAX_LISTED = 2000

PAGE_EXT = {"html", "htm", "shtml", "xhtml", "xml"}
SCRIPT_EXT = {"js", "mjs"}
CSS_EXT = {"css"}
IMAGE_EXT = {"png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp"}
TEMPLATE_EXT = {"asp", "php", "jsp", "tpl", "tmpl", "stm", "lp", "htx", "cfm", "lua", "ejs", "sht"}
CGI_EXT = {"cgi", "fcgi", "pl", "sh"}
SERVER_EXT = {"cgi", "asp", "aspx", "php", "jsp", "stm", "lua", "fcgi", "pl", "sh", "xml", "json", "htm", "html", "shtml"}
TEXT_EXT = PAGE_EXT | SCRIPT_EXT | CSS_EXT | TEMPLATE_EXT | {"txt", "json", "cfg", "conf", "sh", "pl", "lp", "lua"}

SERVER_NAMES = {"httpd", "uhttpd", "lighttpd", "boa", "goahead", "webs", "mini_httpd", "thttpd", "nginx", "apache2", "mongoose", "shttpd", "civetweb", "jjhttpd", "lighttpd-angel"}
SERVER_CONFIG_NAMES = {"lighttpd.conf", "boa.conf", "httpd.conf", "nginx.conf", "mini_httpd.conf", "thttpd.conf", "goahead.conf", "route.txt", "uhttpd"}

INTERESTING = [
    (re.compile(r"(backdoor|telnet|shell|cmd|command|exec|system\.c|syscmd|debug|diag|console|ping|traceroute|tracert|nslookup)", re.I),
     "WARNING", "Command or debug endpoint", "The name suggests it runs commands or exposes debugging; these are common command-injection targets."),
    (re.compile(r"(upgrade|firmware|fwupdate|update|flash|mtd|upload)", re.I),
     "NOTICE", "Firmware upgrade endpoint", "The name suggests it accepts a firmware image or file upload."),
    (re.compile(r"(factory|reset|restore|backup|reboot|default|nvram|config\.bin|export|mfg|test)", re.I),
     "NOTICE", "Device management endpoint", "The name suggests it resets, reboots, backs up or restores the device."),
    (re.compile(r"(passw|login|auth|user|account|admin|session)", re.I),
     "INFORMATION", "Authentication endpoint", "The name suggests it handles logins or account settings."),
]  # fmt: skip

_ATTR = re.compile(rb"""(?:action|href|src)\s*=\s*["']([^"'<>\s]{1,300})["']""", re.I)
_FORM = re.compile(rb"""<form\b([^>]{0,600})>""", re.I)
_FORM_ACTION = re.compile(rb"""action\s*=\s*["']([^"'<>\s]{1,300})["']""", re.I)
_FORM_METHOD = re.compile(rb"""method\s*=\s*["']?(get|post)""", re.I)
_JS_CALL = re.compile(
    rb"""(?:\burl\s*:\s*|\$\.(?:get|post|getJSON|ajax)\(\s*|\bfetch\(\s*|\.open\(\s*["'](GET|POST|PUT|DELETE)["']\s*,\s*|location(?:\.href)?\s*=\s*|\.load\(\s*)["']([^"'\s<>]{1,300})["']""",
    re.I,
)
_LITERAL = re.compile(rb"""["'`](/?(?:cgi-bin|goform|boaform|apply\.cgi|api|HNAP1|cgi|webs|rpc|ubus|jsonrpc)\b[^"'`\s<>]{0,200})["'`]""", re.I)
_BINARY_PATH = re.compile(rb"/(?:cgi-bin|goform|boaform|HNAP1|api|cgi|apply|setup|webs|form)/[A-Za-z0-9_.\-/]{1,120}")
_BINARY_FILE = re.compile(rb"(?<![A-Za-z0-9_/.])/?[A-Za-z0-9_\-/]{1,80}\.(?:cgi|asp|htm|html|php|json|xml|stm)(?![A-Za-z0-9])")


def analyze_webapp(path: Path) -> dict[str, Any]:
    manifest = json.loads(Path(path).read_text(encoding="utf-8"))
    roots: list[str] = manifest.get("roots") or ["/"]
    files: list[dict[str, Any]] = manifest.get("files") or []
    budget = [MAX_TOTAL_BYTES]
    counts: Counter[str] = Counter()
    listing: dict[str, list[str]] = {}
    endpoints: dict[str, dict[str, Any]] = {}
    servers: list[dict[str, Any]] = []
    notes: list[str] = []
    truncated = False

    def add_endpoint(raw: str, source: str, kind: str, method: str | None = None, base: str | None = None) -> None:
        nonlocal truncated
        url = _normalize(raw, base, roots)
        if url is None:
            return
        entry = endpoints.get(url)
        if entry is None:
            if len(endpoints) >= MAX_ENDPOINTS:
                truncated = True
                return
            entry = endpoints[url] = {"path": url, "kinds": [], "methods": [], "sources": []}
        if kind not in entry["kinds"]:
            entry["kinds"].append(kind)
        if method and method.upper() not in entry["methods"]:
            entry["methods"].append(method.upper())
        if source not in entry["sources"] and len(entry["sources"]) < MAX_SOURCES:
            entry["sources"].append(source)

    for f in files:
        vpath = str(f.get("path") or "")
        role = f.get("role") or "content"
        category = _category(vpath, f.get("type"), role, roots)
        counts[category] += 1
        bucket = listing.setdefault(category, [])
        if len(bucket) < MAX_LISTED:
            bucket.append(vpath)
        stored = f.get("file")
        if not stored:
            continue
        if category == "cgi":
            add_endpoint(_web_path(vpath, roots) or vpath, vpath, "cgi")
        if category in ("pages", "scripts", "templates", "config", "other-text") and budget[0] > 0:
            data = _read(stored, MAX_FILE_BYTES, budget)
            if data is None:
                continue
            base = posixpath.dirname(_web_path(vpath, roots) or "/")
            if category == "config":
                server = _server_config(vpath, data)
                if server:
                    servers.append(server)
                continue
            for m in _FORM.finditer(data):
                attrs = m.group(1)
                action = _FORM_ACTION.search(attrs)
                method = _FORM_METHOD.search(attrs)
                if action:
                    add_endpoint(action.group(1).decode("latin-1"), vpath, "form", method.group(1).decode() if method else "GET", base)
            for m in _ATTR.finditer(data):
                value = m.group(1).decode("latin-1")
                if _looks_dynamic(value):
                    add_endpoint(value, vpath, "link", None, base)
            for m in _JS_CALL.finditer(data):
                method = m.group(1).decode() if m.group(1) else None
                value = m.group(2).decode("latin-1")
                if _looks_dynamic(value) or value.startswith("/"):
                    add_endpoint(value, vpath, "script", method, base)
            for m in _LITERAL.finditer(data):
                add_endpoint(m.group(1).decode("latin-1"), vpath, "script", None, base)
        elif category == "server" and budget[0] > 0:
            found = _binary_endpoints(stored, budget)
            for value in found:
                add_endpoint(value, vpath, "handler")
            servers.append({"file": vpath, "server": PurePosixPath(vpath).name, "settings": {}, "endpoints_in_binary": len(found)})

    findings = []
    for entry in sorted(endpoints.values(), key=lambda e: e["path"]):
        name = entry["path"].rsplit("/", 1)[-1] or entry["path"]
        for pattern, severity, title, description in INTERESTING:
            if pattern.search(name) or (severity == "WARNING" and pattern.search(entry["path"])):
                entry["flag"] = title
                findings.append({"severity": severity, "category": f"web:{title.lower().replace(' ', '-')}", "title": f"Interesting firmware endpoint: {title.lower()}",
                                 "description": description, "value": entry["path"], "sources": entry["sources"][:3]})  # fmt: skip
                break
    pages = counts["pages"] + counts["templates"]
    if pages or counts["cgi"] or counts["server"]:
        findings.append({
            "severity": "INFORMATION", "category": "web:application", "title": "Embedded web application",
            "description": f"{pages} pages, {counts['scripts']} scripts, {counts['cgi']} CGI programs and {len(endpoints)} endpoints under {', '.join(roots)}.",
            "value": ", ".join(roots),
        })  # fmt: skip
    if budget[0] <= 0:
        notes.append(f"Stopped reading after {MAX_TOTAL_BYTES >> 20} MiB; later files were counted but not searched for endpoints.")
    order = {"CRITICAL": 0, "WARNING": 1, "NOTICE": 2, "INFORMATION": 3}
    findings.sort(key=lambda f: (order[f["severity"]], f["value"]))
    return {
        "roots": roots,
        "counts": {
            "pages": counts["pages"],
            "javascript": counts["scripts"],
            "css": counts["css"],
            "images": counts["images"],
            "templates": counts["templates"],
            "cgi": counts["cgi"],
            "server_binaries": counts["server"],
            "server_config": counts["config"],
            "other": counts["other"] + counts["other-text"],
            "files": sum(counts.values()),
            "endpoints": len(endpoints),
        },
        "files": listing,
        "endpoints": sorted(endpoints.values(), key=lambda e: e["path"]),
        "servers": servers,
        "findings": findings,
        "notes": notes,
        "truncated": truncated,
    }


def _ext(path: str) -> str:
    name = PurePosixPath(path).name.lower()
    return name.rsplit(".", 1)[-1] if "." in name else ""


def _web_path(vpath: str, roots: list[str]) -> str | None:
    """URL path of a file under one of the web roots (the root itself maps to "/")."""
    for root in sorted(roots, key=len, reverse=True):
        r = root.rstrip("/")
        if vpath == r or vpath.startswith(r + "/"):
            return "/" + vpath[len(r) :].lstrip("/")
    return None


def _category(vpath: str, file_type: str | None, role: str, roots: list[str]) -> str:
    if role == "server":
        return "server"
    if role == "config":
        return "config"
    ext = _ext(vpath)
    parts = PurePosixPath(vpath).parts
    if "cgi-bin" in parts or ext in ("cgi", "fcgi") or (file_type == "ELF" and _web_path(vpath, roots) is not None):
        return "cgi"
    if ext in PAGE_EXT:
        return "pages"
    if ext in SCRIPT_EXT:
        return "scripts"
    if ext in CSS_EXT:
        return "css"
    if ext in IMAGE_EXT or file_type == "IMAGE":
        return "images"
    if ext in TEMPLATE_EXT:
        return "templates"
    if ext in TEXT_EXT or file_type in ("TEXT", "SCRIPT", "CONFIGURATION"):
        return "other-text"
    return "other"


def _read(stored: str, limit: int, budget: list[int]) -> bytes | None:
    try:
        with open(stored, "rb") as handle:
            data = handle.read(min(limit, budget[0]))
    except OSError:
        return None
    budget[0] -= len(data)
    return data


def _looks_dynamic(value: str) -> bool:
    low = value.lower().split("?", 1)[0].split("#", 1)[0]
    if low.startswith(("javascript:", "mailto:", "data:", "#", "tel:")):
        return False
    if any(seg in low for seg in ("cgi-bin", "/goform/", "/boaform/", "/api/", "hnap1", "/ubus", "/rpc")):
        return True
    return _ext(low) in ("cgi", "asp", "aspx", "php", "jsp", "stm", "fcgi", "pl", "lp") or ("?" in value and _ext(low) in SERVER_EXT)


def _normalize(raw: str, base: str | None, roots: list[str]) -> str | None:
    value = raw.strip()
    if not value or len(value) > 300 or any(c in value for c in "<>{}\\$") or value.startswith(("//", "javascript:", "data:", "mailto:")):
        return None
    if "://" in value:
        # Absolute URL: keep the path, the host is device-specific.
        rest = value.split("://", 1)[1]
        value = "/" + rest.split("/", 1)[1] if "/" in rest else "/"
    value = value.split("#", 1)[0].split("?", 1)[0]
    if not value:
        return None
    if not value.startswith("/"):
        value = posixpath.join(base or "/", value)
    value = posixpath.normpath(value)
    if value in ("/", "."):
        return None
    if not re.fullmatch(r"[A-Za-z0-9_.~\-/%+:@!,;=]+", value):
        return None
    return value


def _binary_endpoints(stored: str, budget: list[int]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    try:
        with open(stored, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as buf:
            limit = min(len(buf), MAX_BINARY_BYTES, budget[0])
            budget[0] -= limit
            view = buf[:limit]
    except (OSError, ValueError):
        return found
    for pattern in (_BINARY_PATH, _BINARY_FILE):
        for m in pattern.finditer(view):
            value = m.group(0).decode("latin-1")
            if not value.startswith("/"):
                if "/" in value or len(value) < 5:
                    continue
                value = "/" + value
            if value not in seen and len(found) < 2000:
                seen.add(value)
                found.append(value)
    return found


def _server_config(vpath: str, data: bytes) -> dict[str, Any] | None:
    text = data.decode("utf-8", "replace")
    name = PurePosixPath(vpath).name
    settings: dict[str, Any] = {}

    def put(key: str, value: str) -> None:
        settings.setdefault(key, [])
        if value not in settings[key] and len(settings[key]) < 20:
            settings[key].append(value[:200])

    if name == "lighttpd.conf":
        server = "lighttpd"
        for key, label in (("server.port", "port"), ("server.document-root", "document_root"), ("server.bind", "bind"), ("cgi.assign", "cgi")):
            for m in re.finditer(rf"^\s*{re.escape(key)}\s*[+:]?=\s*(.+)$", text, re.M):
                put(label, m.group(1).strip())
    elif name == "uhttpd":
        server = "uhttpd"
        for m in re.finditer(r"^\s*(?:option|list)\s+(listen_https?|home|cgi_prefix|lua_prefix|ubus_prefix|cert|key)\s+'?([^'\n]*)'?", text, re.M):
            put(m.group(1), m.group(2).strip())
    elif name == "boa.conf":
        server = "boa"
        for m in re.finditer(r"^\s*(Port|DocumentRoot|ScriptAlias|User|Group|Listen)\s+(.+)$", text, re.M):
            put(m.group(1).lower(), m.group(2).strip())
    elif name == "nginx.conf":
        server = "nginx"
        for m in re.finditer(r"^\s*(listen|root|fastcgi_pass|server_name)\s+([^;]+);", text, re.M):
            put(m.group(1), m.group(2).strip())
    elif name == "route.txt":
        server = "goahead"
        for m in re.finditer(r"^\s*route\s+(.+)$", text, re.M):
            put("route", m.group(1).strip())
    else:
        server = PurePosixPath(vpath).stem
        for m in re.finditer(r"^\s*(Listen|Port|DocumentRoot|ScriptAlias|User|ServerRoot)\s+(.+)$", text, re.M | re.I):
            put(m.group(1).lower(), m.group(2).strip())
    return {"file": vpath, "server": server, "settings": settings}


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    flagged = sum(1 for e in result.get("endpoints") or [] if e.get("flag"))
    return {"roots": result.get("roots"), "counts": result.get("counts") or {}, "flagged_endpoints": flagged}
