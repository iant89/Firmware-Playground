"""String extraction and classification (spec section 19).

Strings are found as runs of printable ASCII, UTF-8 (runs with multi-byte
characters), and UTF-16 in both byte orders. Each string is then checked
against a set of classifiers: URLs, domains, IPv4 and IPv6 addresses, email
addresses, file paths, shell commands, usernames, possible passwords, API keys,
certificates and keys, and firmware versions. Interesting categories also
become findings with a severity, deduplicated by value.

Everything here runs inside the sandboxed analysis worker. The input is hostile,
so every list is capped and every value is truncated before it leaves.
"""

from __future__ import annotations

import ipaddress
import mmap
import os
import re
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from app import native

DEFAULT_MIN_LENGTH = 4
MAX_STRINGS = 200_000
MAX_VALUE_CHARS = 1024
MAX_FINDINGS = 1000

CATEGORY_LABELS = {
    "url": "URL",
    "domain": "Domain",
    "ipv4": "IPv4 address",
    "ipv6": "IPv6 address",
    "email": "Email address",
    "path": "File path",
    "command": "Shell command",
    "username": "Username",
    "password": "Possible password",
    "api_key": "Possible API key or token",
    "certificate": "Certificate",
    "private_key": "Private key",
    "version": "Firmware version",
    "format": "Format string",
}

# Severity of the finding a category produces. Categories not listed make no finding.
FINDING_SEVERITY = {
    "private_key": "warning",
    "password": "warning",
    "api_key": "warning",
    "username": "information",
    "certificate": "information",
    "url": "information",
    "ipv4": "information",
    "ipv6": "information",
    "email": "information",
    "domain": "information",
    "command": "information",
    "version": "information",
}

FINDING_TITLES = {
    "private_key": "Private key material",
    "password": "Possible credential",
    "api_key": "Possible API key or token",
    "username": "Username",
    "certificate": "Certificate",
    "url": "Network endpoint",
    "ipv4": "IPv4 address",
    "ipv6": "IPv6 address",
    "email": "Email address",
    "domain": "Domain name",
    "command": "Shell command",
    "version": "Firmware version",
}

_PRINTABLE = rb"[\x20-\x7e\t]"
_UTF8_MULTI = rb"[\xc2-\xdf][\x80-\xbf]|[\xe0-\xef][\x80-\xbf]{2}|[\xf0-\xf4][\x80-\xbf]{3}"
_UTF16LE = rb"(?:[\x20-\x7e\t\xa0-\xff]\x00){%d,}"
_UTF16BE = rb"(?:\x00[\x20-\x7e\t\xa0-\xff]){%d,}"
# The native scanner walks the file in slices of this many bytes (runs may end past a slice).
NATIVE_SLICE = 16 << 20

_TLDS = (
    "com|net|org|io|info|biz|gov|edu|mil|int|co|us|uk|de|fr|cn|ru|jp|kr|tw|in|br|it|nl|eu|ca|au|es|se|ch|pl|cz|"
    "local|lan|home|arpa|cloud|dev|app|tech|online|site|xyz|me|tv|cc|hk|sg|vn|tr|ir|ua|il|mx|ar|za"
)

URL_RE = re.compile(r"\b(?:https?|ftp|tftp|ftps|rtsp|rtmp|mqtts?|wss?|telnet|ssh|sftp|smb|nfs|ldaps?|coap)://[^\s\"'<>`\\{}|^]{2,}", re.I)
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b")
IPV4_RE = re.compile(r"(?<![\w.])(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:/\d{1,2})?(?![\w.])")
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:/\d{1,3})?(?![\w:])")
DOMAIN_RE = re.compile(rf"(?<![\w.@/-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?\.)+(?:{_TLDS})(?![\w.-])", re.I)
PATH_RE = re.compile(
    r"(?<![\w.])(/(?:bin|sbin|usr|etc|var|tmp|lib|lib64|dev|proc|sys|mnt|opt|home|root|www|data|jffs2?|overlay|rom|"
    r"media|run|srv|boot|config|nvram|userfs|webs|cgi-bin|htdocs|firmware|storage)(?:/[\w.+@%-]*)*)"
)
COMMAND_RE = re.compile(
    r"(?:^|[;&|`]\s*|\$\(\s*|\bsystem\(\s*\"?|\bpopen\(\s*\"?)(?:/[\w/.-]*/)?"
    r"(telnetd|utelnetd|dropbear|sshd|busybox|wget|curl|tftp|nc|netcat|iptables|ip6tables|ifconfig|route|chmod|chown|"
    r"insmod|rmmod|modprobe|mount|umount|killall|kill|reboot|nvram|sh|ash|bash|rm|cp|mv|mkdir|echo|cat|sed|awk|"
    r"udhcpc|dnsmasq|httpd|lighttpd|uhttpd|mini_httpd|boa|crond|ping|traceroute|tcpdump|openssl|passwd|sysctl|"
    r"brctl|iwconfig|wpa_supplicant|hostapd|fw_setenv|fw_printenv|flash_erase|mtd|dd|tar|gunzip|uci)"
    r"(?=\s|$|;|\")"
)
PASSWD_LINE_RE = re.compile(r"^([a-z_][a-z0-9_.-]{0,31}):([^:\s]*):(\d{1,10}):(\d{1,10}):")
USERNAME_RE = re.compile(r"\b(?:user(?:name)?|login|admin_?user|uname|account)\s*[=:]\s*[\"']?([A-Za-z0-9_.@-]{2,64})", re.I)
PASSWORD_RE = re.compile(
    r"\b(?:pass(?:word|wd|phrase)?|pwd|secret|psk|wpa_passphrase|wpa_psk|admin_?pass|root_?pass|credentials?)\s*[=:]\s*[\"']?([^\s\"';&,)]{3,128})",
    re.I,
)
CRYPT_RE = re.compile(r"(?<![\w$])\$(?:1|2[abxy]?|5|6|y|md5|sha1)\$[./A-Za-z0-9]{1,64}\$[./A-Za-z0-9]{8,}")
API_KEY_RES = [
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(
        r"\b(?:api[_-]?key|apikey|api[_-]?secret|access[_-]?key|secret[_-]?key|auth[_-]?token|access[_-]?token|token|client[_-]?secret)"
        r"\s*[=:]\s*[\"']?([A-Za-z0-9_\-+/=]{16,256})",
        re.I,
    ),
]
PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]{3,40})-----")
VERSION_RES = [
    re.compile(r"\b(?:version|ver|fw|firmware|release|build|sw|software)[\s:=_-]*v?(\d+\.\d+(?:\.\d+){0,3}(?:[-_.][\w.]{1,24})?)", re.I),
    re.compile(r"(?<![\w.])[vV](\d+\.\d+\.\d+(?:\.\d+)?(?:[-_][\w.]{1,24})?)(?![\w.])"),
    re.compile(r"\b(?:Linux version|U-Boot|BusyBox v|OpenWrt|DD-WRT|dropbear_?|OpenSSL|lighttpd/|nginx/|Boa/|GoAhead-Webs|uClibc)[\s/-]*v?(\d+[\w.-]{1,40})"),
]
VERSION_PREFIX_RE = re.compile(r"(?:\bv|\bver(?:sion)?\W{0,3})$", re.I)
FORMAT_RE = re.compile(r"%[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|j|t)?[sdiuxXpcfgeEo]")


def _iter_runs(buf: Any, min_length: int) -> Iterator[tuple[int, str, str, int]]:
    """Yields (offset, encoding, text, byte length): narrow strings first, then UTF-16."""
    yield from (_native_narrow_runs if native.available() else _narrow_runs)(buf, min_length)
    yield from _utf16_runs(buf, min_length)


def _narrow_runs(buf: Any, min_length: int) -> Iterator[tuple[int, str, str, int]]:
    """Reference implementation: printable ASCII and UTF-8 runs with `re`."""
    narrow = re.compile(rb"(?:" + _PRINTABLE + rb"|" + _UTF8_MULTI + rb"){%d,}" % min_length)
    for m in narrow.finditer(buf):
        raw = m.group()
        text = raw.decode("utf-8", "replace")
        if len(text) < min_length:
            continue
        yield m.start(), ("ascii" if raw.isascii() else "utf-8"), text, len(raw)


def _native_narrow_runs(buf: Any, min_length: int) -> Iterator[tuple[int, str, str, int]]:
    """Same runs as `_narrow_runs`, found by the Rust scanner a slice at a time to bound memory."""
    assert native.ext is not None
    size = len(buf)
    pos = 0
    while pos < size:
        runs, pos = native.ext.narrow_runs(buf, min_length, pos, pos + NATIVE_SLICE)
        for start, end, ascii in runs:
            text = buf[start:end].decode("utf-8", "replace")
            if len(text) < min_length:
                continue
            yield start, ("ascii" if ascii else "utf-8"), text, end - start


def _printable_byte(value: int) -> bool:
    return 0x20 <= value < 0x7F


def _utf16_runs(buf: Any, min_length: int) -> Iterator[tuple[int, str, str, int]]:
    """UTF-16 runs in both byte orders, with the usual one-byte ambiguity resolved.

    "...abc\0" followed by little-endian "w\0i\0d\0e\0" also reads as big-endian
    "\0w\0i\0d\0e" one byte earlier, and the little-endian match swallows the "c".
    A run that borrows a printable neighbour byte loses that character, and when a
    little-endian and a big-endian run overlap, the longer one wins (little-endian on a tie).
    """
    runs: list[tuple[int, int, str]] = []  # (start, end, encoding)
    size = len(buf)
    for encoding in ("utf-16le", "utf-16be"):
        for start, end in _utf16_matches(buf, min_length, little=encoding == "utf-16le"):
            if encoding == "utf-16le" and start > 0 and _printable_byte(buf[start - 1]):
                start += 2
            if encoding == "utf-16be" and end < size and _printable_byte(buf[end]):
                end -= 2
            if (end - start) // 2 >= min_length:
                runs.append((start, end, encoding))
    runs.sort()
    kept: list[tuple[int, int, str]] = []
    for run in runs:
        if kept and run[0] < kept[-1][1] and run[2] != kept[-1][2]:
            prev = kept[-1]
            longer = (run[1] - run[0]) > (prev[1] - prev[0])
            tie_le = (run[1] - run[0]) == (prev[1] - prev[0]) and run[2] == "utf-16le"
            if longer or tie_le:
                kept[-1] = run
            continue
        kept.append(run)
    for start, end, encoding in kept:
        raw = bytes(buf[start:end])
        yield start, encoding, raw.decode(encoding, "replace"), len(raw)


def _utf16_matches(buf: Any, min_length: int, *, little: bool) -> list[tuple[int, int]]:
    """Raw UTF-16 matches as (start, end), before the ambiguity fix-up in `_utf16_runs`."""
    if native.ext is not None:
        return native.ext.utf16_runs(buf, min_length, little)
    pattern = _UTF16LE if little else _UTF16BE
    return [m.span() for m in re.finditer(pattern % min_length, buf)]


def _valid_ipv6(candidate: str) -> bool:
    address = candidate.split("/", 1)[0]
    if address.count(":") < 2 or address in ("::", ":::"):
        return False
    if "::" not in address and address.count(":") != 7:
        return False
    if not any(c in "abcdefABCDEF" for c in address) and "::" not in address:
        return False
    try:
        ipaddress.IPv6Address(address)
    except ValueError:
        return False
    # Plain "a::b" with only decimal digits is far more often a C++ scope or a time than an address.
    return not re.fullmatch(r"[0-9]{1,2}::[0-9]{1,2}", address)


def classify(text: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Categories of one string, and (category, value) pairs worth reporting as findings."""
    cats: set[str] = set()
    hits: list[tuple[str, str]] = []

    def add(cat: str, value: str) -> None:
        cats.add(cat)
        hits.append((cat, value[:256]))

    for m in PEM_RE.finditer(text):
        label = m.group(1)
        add("private_key" if "PRIVATE KEY" in label else "certificate", f"-----BEGIN {label}-----")
    for m in URL_RE.finditer(text):
        add("url", m.group().rstrip(".,;:)]"))
    for m in EMAIL_RE.finditer(text):
        add("email", m.group())
    for m in IPV4_RE.finditer(text):
        value = m.group()
        before = text[max(0, m.start() - 12) : m.start()]
        if VERSION_PREFIX_RE.search(before):
            continue  # "v1.2.3.4" is a version, not an address
        if value.split("/")[0] in ("0.0.0.0",):
            cats.add("ipv4")
            continue
        add("ipv4", value)
    if text.count(":") >= 2:
        for m in IPV6_RE.finditer(text):
            if _valid_ipv6(m.group()):
                add("ipv6", m.group())
    for m in DOMAIN_RE.finditer(text):
        value = m.group()
        if any(value in h[1] for h in hits if h[0] in ("url", "email")):
            cats.add("domain")
            continue
        add("domain", value)
    for m in PATH_RE.finditer(text):
        cats.add("path")
    m = COMMAND_RE.search(text)
    if m and (len(text.split()) > 1 or text.startswith("/")):
        add("command", text)
    m = PASSWD_LINE_RE.match(text)
    if m:
        add("username", m.group(1))
        field = m.group(2)
        if field and field not in ("x", "*", "!", "!!", "*LK*") and not field.startswith("!"):
            add("password", f"{m.group(1)}:{field}")
    for m in USERNAME_RE.finditer(text):
        if not FORMAT_RE.fullmatch(m.group(1)):
            add("username", m.group(1))
    for m in PASSWORD_RE.finditer(text):
        value = m.group(1)
        if FORMAT_RE.search(value) or value.startswith(("$(", "${", "%")):
            continue
        add("password", m.group())
    for m in CRYPT_RE.finditer(text):
        add("password", m.group())
    for pattern in API_KEY_RES:
        for m in pattern.finditer(text):
            value = m.group()
            if FORMAT_RE.search(value):
                continue
            add("api_key", value)
    for pattern in VERSION_RES:
        for m in pattern.finditer(text):
            add("version", m.group().strip())
            break
    if FORMAT_RE.search(text):
        cats.add("format")
    return sorted(cats), hits


def _elf_sections(path: Path) -> list[tuple[int, int, str]]:
    """File ranges of ELF sections, so each string can name its section. Best effort."""
    try:
        from elftools.elf.elffile import ELFFile

        with open(path, "rb") as handle:
            elf = ELFFile(handle)
            ranges = []
            for i in range(min(elf.num_sections(), 4096)):
                section = elf.get_section(i)
                if section["sh_type"] == "SHT_NOBITS" or not section["sh_size"]:
                    continue
                ranges.append((section["sh_offset"], section["sh_offset"] + section["sh_size"], section.name[:64]))
            return sorted(ranges)
    except Exception:
        return []


def analyze_strings(
    path: Path,
    min_length: int = DEFAULT_MIN_LENGTH,
    max_strings: int = MAX_STRINGS,
    encodings: list[str] | None = None,
) -> dict[str, Any]:
    size = os.path.getsize(path)
    wanted = set(encodings or ["ascii", "utf-8", "utf-16le", "utf-16be"])
    sections = _elf_sections(path)
    strings: list[dict[str, Any]] = []
    counts: Counter[str] = Counter()
    by_encoding: Counter[str] = Counter()
    findings: dict[tuple[str, str], dict[str, Any]] = {}
    total = 0
    truncated = False

    if size == 0:
        return _result(size, min_length, strings, 0, counts, by_encoding, findings, truncated=False)

    with open(path, "rb") as handle, mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ) as buf:
        for offset, encoding, text, nbytes in _iter_runs(buf, min_length):
            if encoding not in wanted:
                continue
            total += 1
            if len(strings) >= max_strings:
                truncated = True
                continue
            cats, hits = classify(text)
            by_encoding[encoding] += 1
            counts.update(cats)
            entry: dict[str, Any] = {"offset": offset, "encoding": encoding, "length": len(text), "size": nbytes, "value": text[:MAX_VALUE_CHARS]}
            if cats:
                entry["categories"] = cats
            if sections:
                section = _section_at(sections, offset)
                if section:
                    entry["section"] = section
            strings.append(entry)
            for cat, value in hits:
                if cat not in FINDING_SEVERITY:
                    continue
                key = (cat, value)
                if key in findings:
                    findings[key]["count"] += 1
                elif len(findings) < MAX_FINDINGS:
                    findings[key] = {"category": cat, "value": value, "offset": offset, "count": 1}
    strings.sort(key=lambda s: (s["offset"], s["encoding"]))
    return _result(size, min_length, strings, total, counts, by_encoding, findings, truncated=truncated)


def _section_at(sections: list[tuple[int, int, str]], offset: int) -> str | None:
    lo, hi = 0, len(sections)
    while lo < hi:
        mid = (lo + hi) // 2
        if sections[mid][0] <= offset:
            lo = mid + 1
        else:
            hi = mid
    if lo and sections[lo - 1][0] <= offset < sections[lo - 1][1]:
        return sections[lo - 1][2]
    return None


def _result(
    size: int,
    min_length: int,
    strings: list[dict[str, Any]],
    total: int,
    counts: Counter[str],
    by_encoding: Counter[str],
    findings: dict[tuple[str, str], dict[str, Any]],
    *,
    truncated: bool,
) -> dict[str, Any]:
    order = {"warning": 0, "information": 1}
    found = []
    for f in findings.values():
        cat = f["category"]
        found.append({**f, "severity": FINDING_SEVERITY[cat], "title": FINDING_TITLES[cat]})
    found.sort(key=lambda f: (order[f["severity"]], f["category"], f["offset"]))
    return {
        "size": size,
        "min_length": min_length,
        "total": total,
        "stored": len(strings),
        "truncated": truncated,
        "counts": dict(counts),
        "encodings": dict(by_encoding),
        "category_labels": CATEGORY_LABELS,
        "findings": found,
        "strings": strings,
    }
