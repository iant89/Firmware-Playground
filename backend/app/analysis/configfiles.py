"""Configuration analyzer (spec section 20).

Parses the configuration formats firmware images carry: account files
(passwd, shadow, group), hosts and resolver files, inittab, init scripts,
OpenWrt UCI files, NVRAM (text dumps and Broadcom `FLSH` blocks), U-Boot
environments (binary with CRC, or `key=value` text), BusyBox `.config` and
sshd configuration. A `scan` mode looks for U-Boot environments and NVRAM
blocks inside a whole firmware image, where they usually live as raw
partitions rather than files.

The format comes from the configuration (the automatic plan picks it from the
file's virtual path, see `format_for_path`), or is sniffed from the content
when it is `auto`. Every result has the same outer shape so the viewer, the
findings system and global search can treat all formats alike:

    {"format", "title", "columns", "records", "values", "findings", "notes"}

`records` are rows for the table view, `values` are (key, value, line)
triples for search, and `findings` follow spec section 42.

Runs inside the analysis sandbox. Input is hostile: every read is bounded and
nothing is ever executed or resolved on the host.
"""

from __future__ import annotations

import mmap
import os
import re
import zlib
from pathlib import Path, PurePosixPath
from typing import Any

MAX_TEXT_BYTES = 4 << 20
MAX_RECORDS = 5000
MAX_FINDINGS = 500
MAX_VALUE = 512
MAX_SCAN_BLOCKS = 32
UBOOT_SIZES = (0x400, 0x800, 0x1000, 0x2000, 0x4000, 0x8000, 0x10000, 0x20000, 0x40000)

FORMATS = (
    "auto", "passwd", "shadow", "group", "hosts", "resolv", "inittab", "init-script", "uci", "nvram",
    "uboot-env", "busybox-config", "sshd-config", "scan",
)  # fmt: skip

TITLES = {
    "passwd": "User accounts (passwd)",
    "shadow": "Password hashes (shadow)",
    "group": "Groups",
    "hosts": "Static host names",
    "resolv": "DNS resolver",
    "inittab": "inittab",
    "init-script": "Init script",
    "uci": "OpenWrt UCI configuration",
    "nvram": "NVRAM variables",
    "uboot-env": "U-Boot environment",
    "busybox-config": "BusyBox build configuration",
    "sshd-config": "SSH server configuration",
    "scan": "Embedded configuration blocks",
    "unknown": "Unrecognized configuration",
}

# Names in key=value configuration that hold secrets.
SECRET_KEY = re.compile(r"(pass(word|wd|phrase)?|pwd|psk|secret|wpa_?key|wep_?key|_key$|^key$|token|community)", re.I)
TELNET = re.compile(r"\b(u?telnetd)\b")
SERVICES = {
    "telnetd": ("WARNING", "Telnet service", "A Telnet server is started at boot. Telnet sends credentials in clear text."),
    "utelnetd": ("WARNING", "Telnet service", "A Telnet server is started at boot. Telnet sends credentials in clear text."),
    "dropbear": ("INFORMATION", "SSH service", "Dropbear SSH server is started at boot."),
    "sshd": ("INFORMATION", "SSH service", "OpenSSH server is started at boot."),
    "httpd": ("INFORMATION", "Web server", "A web server is started at boot."),
    "uhttpd": ("INFORMATION", "Web server", "uhttpd is started at boot."),
    "lighttpd": ("INFORMATION", "Web server", "lighttpd is started at boot."),
    "boa": ("INFORMATION", "Web server", "Boa is started at boot."),
    "goahead": ("INFORMATION", "Web server", "GoAhead is started at boot."),
    "mini_httpd": ("INFORMATION", "Web server", "mini_httpd is started at boot."),
    "tftpd": ("NOTICE", "TFTP service", "A TFTP server is started at boot. TFTP has no authentication."),
    "ftpd": ("NOTICE", "FTP service", "An FTP server is started at boot."),
    "vsftpd": ("NOTICE", "FTP service", "vsftpd is started at boot."),
    "gdbserver": ("WARNING", "Debug interface", "gdbserver is started at boot and allows remote debugging."),
    "miniupnpd": ("NOTICE", "UPnP service", "A UPnP IGD daemon is started at boot."),
    "upnpd": ("NOTICE", "UPnP service", "A UPnP daemon is started at boot."),
    "snmpd": ("NOTICE", "SNMP service", "An SNMP agent is started at boot."),
    "cwmpd": ("NOTICE", "Remote management (TR-069)", "A TR-069 client is started at boot."),
    "tr069": ("NOTICE", "Remote management (TR-069)", "A TR-069 client is started at boot."),
}


# --- Format detection ------------------------------------------------------------------


def format_for_path(path: str, name: str | None = None) -> str | None:
    """The configuration format a file's virtual path implies, or None when it is not a known configuration file."""
    p = PurePosixPath(path or "/")
    name = (name or p.name).lower()
    parts = [x.lower() for x in p.parts]
    parent = "/".join(parts[-2:-1])
    in_etc = "etc" in parts
    if in_etc and name in ("passwd", "passwd-"):
        return "passwd"
    if in_etc and name in ("shadow", "shadow-"):
        return "shadow"
    if in_etc and name in ("group", "group-"):
        return "group"
    if in_etc and name == "hosts":
        return "hosts"
    if name == "resolv.conf":
        return "resolv"
    if name == "inittab":
        return "inittab"
    if name == "sshd_config":
        return "sshd-config"
    if parent == "config" and in_etc:
        return "uci"
    if parent in ("init.d", "rc.d") or re.fullmatch(r"rc(s|\.local|\.sysinit|\.common|\d?)?", name) or re.fullmatch(r"rc\d\.d", parent or ""):
        return "init-script"
    if re.fullmatch(r"(u-?boot[-_]?env.*|.*\.env|fw_env\.txt)", name):
        return "uboot-env"
    if re.fullmatch(r"(nvram.*|.*\.nvm|default\.nvram|nvram_default.*)", name):
        return "nvram"
    if name in ("busybox.config", ".config") and ("busybox" in path.lower() or name == "busybox.config"):
        return "busybox-config"
    return None


def sniff(data: bytes) -> str:
    """Format from content alone, for `auto` on a file with an unhelpful name."""
    head = data[:8192]
    if head[:4] == b"FLSH":
        return "nvram"
    if _uboot_block(data, 0) is not None:
        return "uboot-env"
    text = head.decode("latin-1")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        return "unknown"
    if all(re.fullmatch(r"[^:\s]+:[^:]*:\d+:\d+:[^:]*:[^:]*:[^:]*", ln) for ln in lines[:20]):
        return "passwd"
    if all(re.fullmatch(r"[^:\s]+:[^:]*:\d*:\d*:\d*:\d*:\d*:\d*:\d*", ln) for ln in lines[:20]):
        return "shadow"
    if sum(1 for ln in lines[:40] if re.match(r"\s*(config|package)\s+\S+", ln)) and any(re.match(r"\s*(option|list)\s+\S+", ln) for ln in lines[:80]):
        return "uci"
    if sum(1 for ln in lines[:40] if re.match(r"(# )?CONFIG_[A-Z0-9_]+(=| is not set)", ln)) >= max(3, len(lines[:40]) // 2):
        return "busybox-config"
    if text.startswith("#!") or any(re.match(r"\s*(start|stop|boot)\(\)\s*\{", ln) for ln in lines[:200]):
        return "init-script"
    if any(re.match(r"[^:#]*:[^:]*:(sysinit|respawn|askfirst|once|wait|restart|ctrlaltdel|shutdown):", ln) for ln in lines[:40]):
        return "inittab"
    if sum(1 for ln in lines[:40] if re.fullmatch(r"[A-Za-z0-9_.\-]+=.*", ln)) >= max(3, len(lines[:40]) * 3 // 4):
        return "nvram"
    return "unknown"


# --- Entry point ---------------------------------------------------------------------


def analyze_config(path: Path, format: str = "auto") -> dict[str, Any]:  # noqa: A002 - "format" is the config option name
    size = os.path.getsize(path)
    if format == "scan":
        return _scan(path, size)
    with open(path, "rb") as handle:
        data = handle.read(MAX_TEXT_BYTES)
    fmt = format if format != "auto" else sniff(data)
    out = _Result(fmt)
    if size > MAX_TEXT_BYTES:
        out.notes.append(f"Only the first {MAX_TEXT_BYTES // (1 << 20)} MiB were read.")
    parser = PARSERS.get(fmt)
    if parser is None:
        out.notes.append("The format was not recognized; no configuration was parsed.")
    else:
        parser(data, out)
    return out.finish()


class _Result:
    def __init__(self, fmt: str) -> None:
        self.format = fmt
        self.columns: list[str] = []
        self.records: list[dict[str, Any]] = []
        self.values: list[list[Any]] = []
        self.findings: list[dict[str, Any]] = []
        self.notes: list[str] = []
        self.blocks: list[dict[str, Any]] = []
        self.truncated = False

    def record(self, **row: Any) -> None:
        if len(self.records) < MAX_RECORDS:
            self.records.append({k: _clip(v) if isinstance(v, str) else v for k, v in row.items()})
        else:
            self.truncated = True

    def value(self, key: str, value: str, line: int | None = None) -> None:
        if len(self.values) < MAX_RECORDS:
            self.values.append([_clip(key, 200), _clip(value), line])

    def finding(self, severity: str, category: str, title: str, description: str, value: str, *, line: int | None = None, offset: int | None = None) -> None:
        if len(self.findings) >= MAX_FINDINGS:
            return
        key = (category, value)
        if any((f["category"], f["value"]) == key for f in self.findings[-200:]):
            return
        f: dict[str, Any] = {"severity": severity, "category": category, "title": title, "description": description, "value": _clip(value)}
        if line is not None:
            f["line"] = line
        if offset is not None:
            f["offset"] = offset
        self.findings.append(f)

    def finish(self) -> dict[str, Any]:
        order = {"CRITICAL": 0, "WARNING": 1, "NOTICE": 2, "INFORMATION": 3}
        self.findings.sort(key=lambda f: (order.get(f["severity"], 9), f["category"], f.get("line") or 0))
        out = {
            "format": self.format,
            "title": TITLES.get(self.format, self.format),
            "columns": self.columns,
            "records": self.records,
            "values": self.values,
            "findings": self.findings,
            "notes": self.notes,
            "truncated": self.truncated,
            "counts": {"records": len(self.records), "findings": len(self.findings)},
        }
        if self.format == "scan":
            out["blocks"] = self.blocks
        return out


def _clip(value: str, limit: int = MAX_VALUE) -> str:
    return value if len(value) <= limit else value[:limit] + "…"


def _lines(data: bytes) -> list[tuple[int, str]]:
    text = data.decode("utf-8", "replace")
    return [(i + 1, ln.rstrip("\r")) for i, ln in enumerate(text.split("\n"))]


# --- Account files -------------------------------------------------------------------


def _hash_type(field: str) -> tuple[str, bool]:
    """(label, weak) for a crypt(3) field."""
    if field.startswith("$1$"):
        return "MD5-crypt", True
    if field.startswith("$5$"):
        return "SHA-256-crypt", False
    if field.startswith("$6$"):
        return "SHA-512-crypt", False
    if field.startswith(("$2a$", "$2b$", "$2y$")):
        return "bcrypt", False
    if field.startswith("$y$"):
        return "yescrypt", False
    if re.fullmatch(r"[./A-Za-z0-9]{13}", field):
        return "DES-crypt", True
    return "unknown", False


def _account_password(out: _Result, user: str, field: str, line: int, source: str) -> str:
    """Classifies a password field and records findings. Returns a short status for the table."""
    if field == "":
        out.finding("CRITICAL", "config:empty-password", "Account without a password",
                    f"`{user}` has an empty password field in {source}: anyone can log in as this user.", user, line=line)  # fmt: skip
        return "empty"
    if field in ("x", "*", "!", "!!", "*LK*", "NP") or field.startswith(("!", "*")):
        return "locked" if field != "x" else "in shadow"
    label, weak = _hash_type(field)
    if weak:
        out.finding("WARNING", "config:weak-hash", "Weak password hash",
                    f"`{user}` has a {label} hash in {source}; it can be cracked quickly.", f"{user}:{field}", line=line)  # fmt: skip
    out.finding("WARNING" if source == "passwd" else "NOTICE", "config:password-hash", "Possible hardcoded credential",
                f"`{user}` has a fixed {label} password hash in {source}. Every device with this firmware shares it.", f"{user}:{field}", line=line)  # fmt: skip
    return label


def _passwd(data: bytes, out: _Result) -> None:
    out.columns = ["line", "user", "uid", "gid", "home", "shell", "password"]
    roots = []
    for no, ln in _lines(data):
        if not ln.strip() or ln.startswith("#"):
            continue
        parts = ln.split(":")
        if len(parts) < 7:
            continue
        user, pw, uid, gid, gecos, home, shell = parts[:7]
        status = _account_password(out, user, pw, no, "passwd")
        out.record(line=no, user=user, uid=uid, gid=gid, home=home, shell=shell, password=status, gecos=gecos)
        out.value(user, ln, no)
        if uid == "0":
            roots.append(user)
        if uid == "0" and user != "root":
            out.finding("WARNING", "config:extra-root", "Additional root account", f"`{user}` has UID 0, the same rights as root.", user, line=no)
    if roots:
        out.notes.append(f"Accounts with UID 0: {', '.join(roots[:10])}.")


def _shadow(data: bytes, out: _Result) -> None:
    out.columns = ["line", "user", "hash", "last_change"]
    for no, ln in _lines(data):
        if not ln.strip() or ln.startswith("#"):
            continue
        parts = ln.split(":")
        if len(parts) < 2:
            continue
        user, pw = parts[0], parts[1]
        status = _account_password(out, user, pw, no, "shadow")
        out.record(line=no, user=user, hash=status, last_change=parts[2] if len(parts) > 2 else "")
        out.value(user, f"{user}:{status}", no)


def _group(data: bytes, out: _Result) -> None:
    out.columns = ["line", "group", "gid", "members"]
    for no, ln in _lines(data):
        parts = ln.split(":")
        if len(parts) >= 3 and not ln.startswith("#"):
            out.record(line=no, group=parts[0], gid=parts[2], members=parts[3] if len(parts) > 3 else "")
            out.value(parts[0], ln, no)


def _hosts(data: bytes, out: _Result) -> None:
    out.columns = ["line", "address", "names"]
    for no, ln in _lines(data):
        body = ln.split("#", 1)[0].split()
        if len(body) >= 2 and re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*", body[0]):
            out.record(line=no, address=body[0], names=" ".join(body[1:]))
            out.value(body[0], " ".join(body[1:]), no)
            if body[0] not in ("127.0.0.1", "::1", "0.0.0.0", "127.0.1.1", "fe00::0", "ff00::0", "ff02::1", "ff02::2"):
                out.finding("INFORMATION", "config:static-host", "Hardcoded IP address", f"{' '.join(body[1:])} resolves to a fixed address.", body[0], line=no)


def _resolv(data: bytes, out: _Result) -> None:
    out.columns = ["line", "directive", "value"]
    for no, ln in _lines(data):
        body = ln.split("#", 1)[0].split()
        if len(body) >= 2:
            out.record(line=no, directive=body[0], value=" ".join(body[1:]))
            out.value(body[0], " ".join(body[1:]), no)
            if body[0] == "nameserver" and not body[1].startswith("127."):
                out.finding("INFORMATION", "config:dns", "Hardcoded DNS server", "The resolver uses a fixed name server.", body[1], line=no)


def _inittab(data: bytes, out: _Result) -> None:
    out.columns = ["line", "id", "runlevels", "action", "process"]
    for no, ln in _lines(data):
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        parts = ln.split(":", 3)
        if len(parts) != 4:
            continue
        ident, levels, action, process = parts
        out.record(line=no, id=ident, runlevels=levels, action=action, process=process)
        out.value(action, process, no)
        shell = re.search(r"(^|[\s/-])(sh|ash|bash|login)\b", process)
        if shell and action in ("respawn", "askfirst", "once") and ("tty" in ident or ident == "" or "console" in ident or "tty" in process):
            sev = "WARNING" if "login" not in process else "NOTICE"
            title = "Debug interface" if sev == "WARNING" else "Serial console login"
            out.finding(sev, "config:serial-shell", title,
                        f"inittab starts `{process.strip()}` on {ident or 'the console'} ({action}). On hardware this is usually the UART header.",
                        ln.strip(), line=no)  # fmt: skip
        _services(out, process, no)


def _services(out: _Result, command: str, line: int) -> list[str]:
    found = []
    for word in re.findall(r"[A-Za-z0-9_.-]+", command):
        base = word.rsplit("/", 1)[-1]
        if base in SERVICES:
            sev, title, description = SERVICES[base]
            if base in ("telnetd", "utelnetd") and re.search(r"-l\s*/bin/(sh|ash|bash)", command):
                sev, description = "CRITICAL", "A Telnet server is started with a shell as its login program: no password is asked."
            out.finding(sev, f"config:service:{base}", title, description, command.strip()[:200], line=line)
            found.append(base)
    return found


def _init_script(data: bytes, out: _Result) -> None:
    out.columns = ["line", "command", "services"]
    if data[:2] != b"#!" and b"\x00" in data[:4096]:
        out.notes.append("This file looks binary, not like a shell script.")
        return
    for no, ln in _lines(data):
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        services = _services(out, stripped, no)
        if re.search(r"\b(nc|netcat)\b.*\s-l", stripped) and re.search(r"-e\s*/bin/(sh|ash|bash)", stripped):
            out.finding("CRITICAL", "config:bind-shell", "Suspicious shell command", "A network listener hands out a shell.", stripped[:200], line=no)
        if re.search(r"\binsmod\b|\bmodprobe\b|\bmount\b|\bifconfig\b|\bip\s+(addr|link|route)\b|\biptables\b|\bstart-stop-daemon\b|&\s*$", stripped) or services:
            out.record(line=no, command=stripped, services=", ".join(services))
        out.value("command", stripped, no)


def _uci(data: bytes, out: _Result) -> None:
    out.columns = ["line", "section", "type", "option", "value"]
    section = stype = ""
    tokens = re.compile(r"""'([^']*)'|"((?:[^"\\]|\\.)*)"|(\S+)""")
    for no, ln in _lines(data):
        stripped = ln.strip()
        if not stripped or stripped.startswith("#"):
            continue
        words = [a or b or c for a, b, c in tokens.findall(stripped)]
        if not words:
            continue
        if words[0] == "config":
            stype = words[1] if len(words) > 1 else ""
            section = words[2] if len(words) > 2 else f"@{stype}"
            out.record(line=no, section=section, type=stype, option="", value="")
            continue
        if words[0] in ("option", "list") and len(words) >= 2:
            key, value = words[1], " ".join(words[2:])
            out.record(line=no, section=section, type=stype, option=key, value=value)
            out.value(f"{section}.{key}", value, no)
            _secret(out, f"{stype}.{key}", value, no)
            if stype == "dropbear" and key == "RootPasswordAuth" and value in ("on", "1"):
                out.finding("NOTICE", "config:ssh-root-password", "SSH root login with password", "Dropbear allows root to log in with a password.", f"{section}.{key}={value}", line=no)
            if stype == "uhttpd" and key == "listen_http" and value:
                out.finding("INFORMATION", "config:http-listen", "Web server listener", "uhttpd listens for plain HTTP.", value, line=no)


def _secret(out: _Result, key: str, value: str, line: int | None, offset: int | None = None) -> None:
    short = key.rsplit(".", 1)[-1]
    if not value or value in ("0", "1", "none", "off", "on", "disabled", "enable", "*", "''"):
        return
    if SECRET_KEY.search(short) and not re.search(r"(_len|length|_type|mode|policy|_set|retries|timeout|expire|rotate)$", short, re.I):
        out.finding("WARNING", "config:secret", "Possible hardcoded credential", f"`{key}` holds a fixed secret.", f"{key}={value}", line=line, offset=offset)


def _nvram(data: bytes, out: _Result) -> None:
    out.columns = ["offset", "key", "value"]
    if data[:4] == b"FLSH":
        length = int.from_bytes(data[4:8], "little")
        body = data[20 : min(len(data), max(20, length))]
        _kv_block(out, body, 20)
        out.notes.append("Broadcom NVRAM block (FLSH header).")
        return
    if b"\x00" in data[:4096]:
        _kv_block(out, data, 0)
        return
    for no, ln in _lines(data):
        if "=" in ln and not ln.lstrip().startswith("#"):
            key, value = ln.split("=", 1)
            out.record(offset=None, key=key.strip(), value=value, line=no)
            out.value(key.strip(), value, no)
            _secret(out, key.strip(), value, no)


def _kv_block(out: _Result, body: bytes, base: int, *, uboot: bool = False) -> int:
    """Null-separated key=value pairs, ending at a double NUL. Returns the number of pairs."""
    count = 0
    pos = 0
    while pos < len(body) and count < MAX_RECORDS:
        end = body.find(b"\x00", pos)
        if end < 0:
            end = len(body)
        if end == pos:
            break
        entry = body[pos:end].decode("latin-1")
        if "=" in entry:
            key, value = entry.split("=", 1)
            out.record(offset=base + pos, key=key, value=value)
            out.value(key, value, None)
            if uboot:
                _uboot_findings(out, key, value, base + pos)
            else:
                _secret(out, key, value, None, base + pos)
            count += 1
        pos = end + 1
    return count


def _uboot_findings(out: _Result, key: str, value: str, offset: int | None, line: int | None = None) -> None:
    if key == "bootargs" and re.search(r"\binit=/bin/(sh|ash|bash)\b", value):
        out.finding("CRITICAL", "config:uboot-init-shell", "Debug interface", "The kernel boots straight into a root shell (init=/bin/sh).", value, offset=offset, line=line)
    elif key == "bootargs" and re.search(r"console=tty(S|AMA|MSM|HS|O|mxc)\w*", value):
        out.finding("NOTICE", "config:uboot-console", "Debug interface", "The kernel console is on a serial port.", value, offset=offset, line=line)
    if key == "bootdelay" and value.strip() not in ("0", "-2", "-1"):
        out.finding("NOTICE", "config:uboot-bootdelay", "Interruptible boot loader",
                    f"U-Boot waits {value.strip()} s for a key press; on the serial console that gives a boot loader prompt.", f"bootdelay={value}", offset=offset, line=line)  # fmt: skip
    if re.search(r"(serverip|ipaddr)$", key):
        out.finding("INFORMATION", "config:uboot-ip", "Hardcoded IP address", f"U-Boot `{key}` is fixed.", f"{key}={value}", offset=offset, line=line)
    _secret(out, key, value, line, offset)


def _uboot_block(data: bytes, start: int) -> tuple[int, int, bool] | None:
    """A valid U-Boot environment at `start` (CRC first): (data offset, size, redundant) or None."""
    for redundant in (False, True):
        header = 5 if redundant else 4
        if len(data) < start + header + 8:
            continue
        crc = int.from_bytes(data[start : start + 4], "little")
        body_start = start + header
        first = data[body_start : body_start + 64]
        if b"=" not in first or not re.match(rb"[A-Za-z_][\x20-\x7e]*=", first):
            continue
        for size in UBOOT_SIZES:
            body = data[body_start : start + size]
            if len(body) != size - header:
                continue
            if zlib.crc32(body) & 0xFFFFFFFF == crc:
                return body_start, size, redundant
    return None


def _uboot_env(data: bytes, out: _Result) -> None:
    out.columns = ["offset", "key", "value"]
    block = _uboot_block(data, 0)
    if block is not None:
        body_start, size, redundant = block
        out.notes.append(f"Binary environment, {size:#x} bytes, CRC valid{' (redundant layout)' if redundant else ''}.")
        _kv_block(out, data[body_start : size], body_start, uboot=True)
        return
    if b"\x00" in data[:4096]:
        out.notes.append("No valid CRC found; reading null-separated variables from offset 4.")
        _kv_block(out, data[4:], 4, uboot=True)
        return
    for no, ln in _lines(data):
        sep = "=" if "=" in ln else " " if " " in ln.strip() else None
        if sep and not ln.lstrip().startswith("#"):
            key, value = ln.strip().split(sep, 1)
            out.record(offset=None, key=key, value=value, line=no)
            out.value(key, value, no)
            _uboot_findings(out, key, value, None, no)


def _busybox_config(data: bytes, out: _Result) -> None:
    out.columns = ["line", "option", "value"]
    risky = {
        "CONFIG_TELNETD": ("NOTICE", "Telnet service", "BusyBox is built with telnetd."),
        "CONFIG_FEATURE_TELNETD_STANDALONE": ("NOTICE", "Telnet service", "BusyBox telnetd can run standalone."),
        "CONFIG_NC_SERVER": ("NOTICE", "Suspicious shell command", "BusyBox nc can listen for connections."),
        "CONFIG_NC_EXTRA": ("NOTICE", "Suspicious shell command", "BusyBox nc supports -e (run a program per connection)."),
        "CONFIG_TFTPD": ("NOTICE", "TFTP service", "BusyBox is built with tftpd."),
        "CONFIG_FTPD": ("NOTICE", "FTP service", "BusyBox is built with ftpd."),
    }
    enabled = 0
    for no, ln in _lines(data):
        m = re.match(r"(CONFIG_[A-Z0-9_]+)=(.*)", ln)
        if not m:
            continue
        key, value = m.groups()
        out.record(line=no, option=key, value=value)
        out.value(key, value, no)
        if value == "y":
            enabled += 1
            if key in risky:
                sev, title, description = risky[key]
                out.finding(sev, f"config:busybox:{key}", title, description, key, line=no)
    out.notes.append(f"{enabled} options enabled.")


def _sshd_config(data: bytes, out: _Result) -> None:
    out.columns = ["line", "directive", "value"]
    for no, ln in _lines(data):
        body = ln.split("#", 1)[0].split(None, 1)
        if len(body) != 2:
            continue
        key, value = body[0], body[1].strip()
        out.record(line=no, directive=key, value=value)
        out.value(key, value, no)
        if key.lower() == "permitrootlogin" and value.lower() == "yes":
            out.finding("NOTICE", "config:ssh-root-login", "SSH root login allowed", "sshd lets root log in with a password.", ln.strip(), line=no)
        if key.lower() == "permitemptypasswords" and value.lower() == "yes":
            out.finding("CRITICAL", "config:ssh-empty-passwords", "SSH accepts empty passwords", "sshd lets accounts without a password log in.", ln.strip(), line=no)
        if key.lower() in ("ciphers", "macs", "kexalgorithms") and re.search(r"(3des|arcfour|blowfish|cbc|md5|sha1\b|diffie-hellman-group1)", value, re.I):
            out.finding("NOTICE", "config:weak-crypto", "Weak cryptographic configuration", f"sshd {key} includes weak algorithms.", ln.strip(), line=no)


# --- Whole-image scan ----------------------------------------------------------------

_UBOOT_KEYS = re.compile(rb"(bootcmd|bootargs|baudrate|bootdelay|ethaddr)=")


def _scan(path: Path, size: int) -> dict[str, Any]:
    """U-Boot environments and NVRAM blocks inside a firmware image (spec section 20: NVRAM, U-Boot environment)."""
    out = _Result("scan")
    out.columns = ["offset", "block", "key", "value"]
    if size == 0:
        out.notes.append("The file is empty.")
        return out.finish()
    seen: set[int] = set()
    with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        # Broadcom NVRAM: "FLSH", length, CRC/version, then key=value pairs.
        pos = buf.find(b"FLSH")
        while pos >= 0 and len(out.blocks) < MAX_SCAN_BLOCKS:
            length = int.from_bytes(buf[pos + 4 : pos + 8], "little")
            if 24 <= length <= 0x100000 and pos + length <= size and re.match(rb"[A-Za-z_][\x20-\x7e]*=", buf[pos + 20 : pos + 84]):
                before = len(out.records)
                inner = _Result("nvram")
                count = _kv_block(inner, bytes(buf[pos + 20 : pos + length]), pos + 20)
                _merge(out, inner, "nvram")
                out.blocks.append({"kind": "nvram", "offset": pos, "size": length, "variables": count, "first_record": before})
            pos = buf.find(b"FLSH", pos + 4)
        # U-Boot: a variable name near the start of a CRC-checked block. Walk back to the block start.
        for m in _UBOOT_KEYS.finditer(buf):
            if len(out.blocks) >= MAX_SCAN_BLOCKS:
                break
            hit = m.start()
            if any(b <= hit < b + 0x40000 for b in seen):
                continue
            # Variable starts before the hit, back to the first one. CRC bytes can look printable, so each start is
            # tried a few bytes further on too, and the CRC decides.
            starts = [hit]
            p = hit
            floor = max(0, hit - 0x40000)
            while p - 2 > floor and buf[p - 1] == 0 and 0x20 <= buf[p - 2] <= 0x7E and len(starts) < 512:
                q = p - 1
                while q > floor and 0x20 <= buf[q - 1] <= 0x7E:
                    q -= 1
                starts.append(q)
                p = q
            found = None
            for body in (b + d for b in reversed(starts) for d in range(6)):
                for header in (4, 5):
                    candidate = body - header
                    if candidate < 0 or candidate in seen:
                        continue
                    window = bytes(buf[candidate : candidate + max(UBOOT_SIZES)])
                    block = _uboot_block(window, 0)
                    if block is not None:
                        found = (candidate, block, window)
                        break
                if found:
                    break
            if found is None:
                continue
            candidate, (body_start, env_size, redundant), window = found
            seen.add(candidate)
            inner = _Result("uboot-env")
            before = len(out.records)
            count = _kv_block(inner, window[body_start:env_size], candidate + body_start, uboot=True)
            _merge(out, inner, "uboot-env")
            out.blocks.append({"kind": "uboot-env", "offset": candidate, "size": env_size, "variables": count, "redundant": redundant, "first_record": before})
    if not out.blocks:
        out.notes.append("No U-Boot environment or NVRAM block with a valid header was found in the image.")
    return out.finish()


def _merge(out: _Result, inner: _Result, block: str) -> None:
    for r in inner.records:
        out.record(block=block, **r)
    out.values.extend(inner.values[: max(0, MAX_RECORDS - len(out.values))])
    for f in inner.findings:
        out.finding(f["severity"], f["category"], f["title"], f["description"], f["value"], line=f.get("line"), offset=f.get("offset"))


PARSERS = {
    "passwd": _passwd,
    "shadow": _shadow,
    "group": _group,
    "hosts": _hosts,
    "resolv": _resolv,
    "inittab": _inittab,
    "init-script": _init_script,
    "uci": _uci,
    "nvram": _nvram,
    "uboot-env": _uboot_env,
    "busybox-config": _busybox_config,
    "sshd-config": _sshd_config,
}


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    severities: dict[str, int] = {}
    for f in result.get("findings") or []:
        severities[f["severity"]] = severities.get(f["severity"], 0) + 1
    return {
        "format": result.get("format"),
        "title": result.get("title"),
        "records": len(result.get("records") or []),
        "findings": severities,
        "blocks": len(result.get("blocks") or []),
    }
