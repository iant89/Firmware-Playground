"""Finds software components and their versions in one file (the `component-scan` analyzer).

Runs inside the analysis sandbox. Three kinds of evidence:

- **Version strings** in binaries ("BusyBox v1.36.1", "OpenSSL 1.1.1w  11 Sep 2023",
  "dropbear_2022.83"), matched with bounded byte patterns. The file is read in
  overlapping chunks, so size does not matter and a pattern can never run away.
- **File names** that carry a version (libuClibc-1.0.14.so, libc-2.31.so).
- **Package databases and release files**: opkg and dpkg status files, opkg
  `*.control` files, /etc/os-release and /etc/openwrt_release. These name every
  installed package with its version and often its licence.

The result lists what was found with the evidence for each. The inventory
(app/sbom/inventory.py) merges results across a firmware image into components.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.sbom.versions import upstream

ANALYZER_VERSION = "1.0.0"
CHUNK = 4 << 20
OVERLAP = 512
MAX_SCAN_BYTES = 256 << 20
MAX_MATCHES_PER_RULE = 8
MAX_PACKAGES = 20000
MAX_TEXT_BYTES = 16 << 20


@dataclass(frozen=True)
class Product:
    """A known component: its canonical name, CPE vendor and product, CPE part and CycloneDX type."""

    name: str
    vendor: str
    product: str
    part: str = "a"
    kind: str = "application"  # application | library | operating-system | firmware
    aliases: tuple[tuple[str, str], ...] = ()  # more (vendor, product) pairs NVD has used for it


PRODUCTS: dict[str, Product] = {
    p.name: p
    for p in [
        Product("busybox", "busybox", "busybox"),
        Product("openssl", "openssl", "openssl", kind="library"),
        Product("dropbear", "dropbear_ssh_project", "dropbear_ssh"),
        Product("openssh", "openbsd", "openssh"),
        Product("lighttpd", "lighttpd", "lighttpd"),
        Product("dnsmasq", "thekelleys", "dnsmasq"),
        Product("linux-kernel", "linux", "linux_kernel", part="o", kind="operating-system"),
        Product("u-boot", "denx", "u-boot", kind="firmware"),
        Product("zlib", "zlib", "zlib", kind="library", aliases=(("gnu", "zlib"),)),
        Product("curl", "haxx", "curl"),
        Product("libcurl", "haxx", "libcurl", kind="library"),
        Product("hostapd", "w1.fi", "hostapd"),
        Product("wpa_supplicant", "w1.fi", "wpa_supplicant"),
        Product("miniupnpd", "miniupnp_project", "miniupnpd"),
        Product("pppd", "point-to-point_protocol_project", "point-to-point_protocol"),
        Product("iptables", "netfilter", "iptables"),
        Product("mbedtls", "arm", "mbed_tls", kind="library", aliases=(("mbed", "mbedtls"),)),
        Product("polarssl", "polarssl", "polarssl", kind="library"),
        Product("wolfssl", "wolfssl", "wolfssl", kind="library"),
        Product("expat", "libexpat_project", "libexpat", kind="library"),
        Product("nginx", "f5", "nginx", aliases=(("nginx", "nginx"),)),
        Product("boa", "boa", "boa_web_server"),
        Product("goahead", "embedthis", "goahead"),
        Product("ntp", "ntp", "ntp"),
        Product("libpcap", "tcpdump", "libpcap", kind="library"),
        Product("bash", "gnu", "bash"),
        Product("uclibc", "uclibc", "uclibc", kind="library"),
        Product("uclibc-ng", "uclibc-ng_project", "uclibc-ng", kind="library"),
        Product("glibc", "gnu", "glibc", kind="library"),
        Product("musl", "musl-libc", "musl", kind="library"),
        Product("samba", "samba", "samba"),
        Product("openvpn", "openvpn", "openvpn"),
        Product("avahi", "avahi", "avahi"),
        Product("openwrt", "openwrt", "openwrt", part="o", kind="operating-system"),
        Product("uhttpd", "openwrt", "uhttpd"),
    ]
}


@dataclass(frozen=True)
class Rule:
    product: str
    pattern: re.Pattern[bytes]
    confidence: str = "high"


def _r(product: str, pattern: bytes, confidence: str = "high", flags: int = 0) -> Rule:
    return Rule(product, re.compile(pattern, flags), confidence)


V3 = rb"(\d{1,3}\.\d{1,3}\.\d{1,4})"
V23 = rb"(\d{1,3}\.\d{1,3}(?:\.\d{1,4})?)"

# Each pattern has one group: the version. Quantifiers are bounded, so a match costs O(pattern length).
RULES: tuple[Rule, ...] = (
    _r("busybox", rb"BusyBox v" + V23 + rb"(?:\.git)?[ \x00(]"),
    _r("openssl", rb"OpenSSL (\d\.\d{1,2}\.\d{1,2}[a-z]{0,2})(?:-fips|-dev)?\s{1,2}\d{1,2} [A-Z][a-z]{2} \d{4}"),
    _r("dropbear", rb"dropbear_(\d{4}\.\d{2,3})"),
    _r("openssh", rb"OpenSSH_(\d{1,2}\.\d{1,2}(?:p\d{1,2})?)"),
    _r("lighttpd", rb"lighttpd/" + V3),
    _r("dnsmasq", rb"dnsmasq-" + V23),
    _r("linux-kernel", rb"Linux version (\d\.\d{1,2}(?:\.\d{1,3})?)[-+ a-zA-Z0-9_.]{0,64} \("),
    _r("u-boot", rb"U-Boot (\d{4}\.\d{2}(?:\.\d{1,2})?)(?:-[\w.+-]{0,40})? \("),
    _r("zlib", rb"(?:deflate|inflate) (\d\.\d\.\d{1,2}(?:\.\d{1,2})?) Copyright"),
    _r("libcurl", rb"libcurl/" + V3),
    _r("curl", rb"curl " + V3 + rb" \("),
    _r("hostapd", rb"hostapd v(\d\.\d{1,2}(?:\.\d{1,2})?)"),
    _r("wpa_supplicant", rb"wpa_supplicant v(\d\.\d{1,2}(?:\.\d{1,2})?)"),
    _r("miniupnpd", rb"[Mm]ini[Uu][Pp]n[Pp]d?/(\d\.\d{1,2}(?:\.\d{1,8})?)", "medium"),
    _r("pppd", rb"pppd version " + V3),
    _r("iptables", rb"iptables v" + V3 + rb"\b"),
    _r("mbedtls", rb"[Mm]bed ?TLS " + V3),
    _r("polarssl", rb"PolarSSL " + V3),
    _r("expat", rb"expat_" + V3),
    _r("nginx", rb"nginx/" + V3),
    _r("boa", rb"Boa/(\d\.\d{1,2}\.\d{1,2}(?:rc\d{1,2})?)"),
    _r("goahead", rb"GoAhead/" + V3, "medium"),
    _r("ntp", rb"ntpd (\d\.\d\.\d{1,2}(?:p\d{1,3})?)"),
    _r("libpcap", rb"libpcap version " + V3),
    _r("bash", rb"GNU bash, version " + V3),
    _r("glibc", rb"GNU C Library [^\n\x00]{0,80}?(?:release )?version (\d\.\d{1,2}(?:\.\d{1,2})?)"),
    _r("samba", rb"Samba (?:version )?(\d\.\d{1,2}\.\d{1,2})\x00", "medium"),
    _r("openvpn", rb"OpenVPN " + V3 + rb" "),
    _r("avahi", rb"avahi " + V3),
    _r("wolfssl", rb"wolfSSL[ _]v?" + V3, "medium"),
)

# File names that carry the version of the library they are. Only names that hold the real release: libssl.so.1.0.0
# and libexpat.so.1.6.x carry an ABI or libtool version instead, so they are not here.
NAME_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("uclibc-ng", re.compile(r"^(?:ld-uClibc|libuClibc)-(1\.\d+\.\d+)\.so$")),
    ("uclibc", re.compile(r"^(?:ld-uClibc|libuClibc)-(0\.9\.\d+(?:\.\d+)?)\.so$")),
    ("glibc", re.compile(r"^(?:libc|ld)-(2\.\d+)\.so$")),
    ("musl", re.compile(r"^(?:ld-musl-[\w-]+|libc\.musl-[\w-]+)\.so(?:\.1)?$")),
    ("zlib", re.compile(r"^libz\.so\.(\d\.\d\.\d+(?:\.\d+)?)$")),
)

# opkg and dpkg package names -> the product they ship. Prefix match on the package name.
PACKAGE_PRODUCTS: tuple[tuple[str, str], ...] = (
    ("busybox", "busybox"),
    ("dropbear", "dropbear"),
    ("dnsmasq", "dnsmasq"),
    ("libopenssl", "openssl"),
    ("openssl-util", "openssl"),
    ("libssl", "openssl"),
    ("libcrypto", "openssl"),
    ("openssh-", "openssh"),
    ("lighttpd", "lighttpd"),
    ("hostapd", "hostapd"),
    ("wpad", "hostapd"),
    ("wpa-supplicant", "wpa_supplicant"),
    ("libcurl", "libcurl"),
    ("curl", "curl"),
    ("zlib", "zlib"),
    ("libmbedtls", "mbedtls"),
    ("libpolarssl", "polarssl"),
    ("libwolfssl", "wolfssl"),
    ("iptables", "iptables"),
    ("ppp", "pppd"),
    ("miniupnpd", "miniupnpd"),
    ("libpcap", "libpcap"),
    ("ntpd", "ntp"),
    ("libexpat", "expat"),
    ("nginx", "nginx"),
    ("uhttpd", "uhttpd"),
    ("bash", "bash"),
    ("openvpn", "openvpn"),
    ("samba", "samba"),
    ("avahi", "avahi"),
    ("kernel", "linux-kernel"),
    ("libc", "musl"),  # OpenWrt's libc package is musl since 18.06; uClibc builds name it the same, so medium confidence
)

PACKAGE_DB_PATHS = ("/usr/lib/opkg/status", "/var/lib/opkg/status", "/var/lib/dpkg/status", "/usr/lib/opkg/lists/status")
RELEASE_PATHS = ("/etc/os-release", "/usr/lib/os-release", "/etc/openwrt_release", "/etc/openwrt_version")


def scan_mode_for_path(path: str, name: str) -> str | None:
    """What the scan should read in a file at this virtual path: a package database, a release file, or nothing."""
    if path in PACKAGE_DB_PATHS:
        return "package-db"
    if name.endswith(".control") and "/opkg/info/" in path:
        return "package-db"
    if path in RELEASE_PATHS:
        return "release"
    return None


def _decode(raw: bytes) -> str:
    return raw.decode("utf-8", "replace").replace("\x00", "")


def _context(data: bytes, start: int, end: int) -> str:
    return _decode(data[start:end])[:160]


def scan_binary(path: Path) -> list[dict[str, Any]]:
    found: dict[tuple[str, str], dict[str, Any]] = {}
    per_rule: dict[str, int] = {}
    total = 0
    with open(path, "rb") as handle:
        tail = b""
        base = 0
        while total < MAX_SCAN_BYTES:
            chunk = handle.read(CHUNK)
            if not chunk:
                break
            data = tail + chunk
            data_base = base - len(tail)
            for rule in RULES:
                if per_rule.get(rule.product, 0) >= MAX_MATCHES_PER_RULE:
                    continue
                for m in rule.pattern.finditer(data):
                    # A match inside the overlap is seen twice; the (product, version) key keeps the first.
                    version = _decode(m.group(1))
                    key = (rule.product, version)
                    if key in found:
                        continue
                    found[key] = {
                        "product": rule.product,
                        "version": version,
                        "method": "version-string",
                        "confidence": rule.confidence,
                        "offset": data_base + m.start(),
                        "detail": _context(data, m.start(), m.end()),
                    }
                    per_rule[rule.product] = per_rule.get(rule.product, 0) + 1
                    if per_rule[rule.product] >= MAX_MATCHES_PER_RULE:
                        break
            total += len(chunk)
            base += len(chunk)
            tail = data[-OVERLAP:]
    return list(found.values())


def scan_name(name: str) -> list[dict[str, Any]]:
    out = []
    for product, pattern in NAME_RULES:
        m = pattern.match(name)
        if m:
            version = m.group(1) if pattern.groups else ""
            out.append({"product": product, "version": version, "method": "file-name", "confidence": "medium", "offset": None, "detail": name})
            break
    return out


# Library packages carry their ABI version in the name (libopenssl1.1, libmbedtls12, libcurl4).
_LIB_PREFIXES = frozenset({"libopenssl", "libmbedtls", "libwolfssl", "libpolarssl", "libcurl", "libssl", "libcrypto", "libexpat", "libpcap"})


def product_for_package(package: str) -> str | None:
    name = package.lower()
    for prefix, product in PACKAGE_PRODUCTS:
        if name == prefix.rstrip("-") or name.startswith(prefix if prefix.endswith("-") else prefix + "-"):
            return product
        if prefix in _LIB_PREFIXES and name.startswith(prefix) and name[len(prefix):][:1].isdigit():
            return product
    return None


def parse_package_db(text: str) -> list[dict[str, Any]]:
    """RFC 822 style stanzas (opkg and dpkg status files, opkg control files)."""
    packages: list[dict[str, Any]] = []
    for stanza in re.split(r"\n\s*\n", text):
        fields: dict[str, str] = {}
        last = None
        for line in stanza.splitlines():
            if line[:1] in (" ", "\t") and last:
                fields[last] += "\n" + line.strip()
                continue
            key, sep, value = line.partition(":")
            if not sep or not key or " " in key:
                continue
            last = key.strip().lower()
            fields[last] = value.strip()
        name = fields.get("package")
        if not name:
            continue
        status = fields.get("status", "")
        # dpkg and opkg: "want flag status"; only the last word says whether it is installed.
        if status and status.split()[-1] != "installed":
            continue
        packages.append({
            "package": name[:200],
            "version": fields.get("version", "")[:100],
            "architecture": fields.get("architecture", "")[:64],
            "license": fields.get("license", "")[:200],
            "source": fields.get("source", "")[:200],
            "description": fields.get("description", "").split("\n")[0][:200],
        })
        if len(packages) >= MAX_PACKAGES:
            break
    return packages


def parse_release(text: str) -> list[dict[str, Any]]:
    """os-release and openwrt_release: KEY="value" lines. Returns the operating system, when one is named."""
    values: dict[str, str] = {}
    for line in text.splitlines()[:200]:
        key, sep, value = line.partition("=")
        if sep:
            values[key.strip().upper()] = value.strip().strip("'\"")[:200]
    name = values.get("ID") or values.get("DISTRIB_ID") or ""
    version = values.get("VERSION_ID") or values.get("DISTRIB_RELEASE") or ""
    if not name and len(values) == 0 and text.strip():
        # openwrt_version holds just the version string.
        return [{"product": "openwrt", "version": text.strip().splitlines()[0][:64], "method": "release-file", "confidence": "medium", "offset": None, "detail": text.strip()[:160]}]
    if not name:
        return []
    product = "openwrt" if name.lower() == "openwrt" else name.lower()[:64]
    detail = values.get("PRETTY_NAME") or values.get("DISTRIB_DESCRIPTION") or f"{name} {version}"
    return [{"product": product, "version": version, "method": "release-file", "confidence": "high", "offset": None, "detail": detail[:160], "operating_system": True}]


def scan_components(path: Path, *, mode: str = "binary") -> dict[str, Any]:
    """Entry point for the sandbox. `mode` is binary (version strings), package-db or release. File names are matched
    by the inventory with `scan_name`, outside the sandbox, so identical files share one cached result."""
    found: list[dict[str, Any]] = []
    packages: list[dict[str, Any]] = []
    if mode in ("package-db", "release"):
        with open(path, "rb") as handle:
            text = _decode(handle.read(MAX_TEXT_BYTES))
        if mode == "package-db":
            packages = parse_package_db(text)
            for p in packages:
                product = product_for_package(p["package"])
                p["product"] = product
                p["upstream_version"] = upstream(p["version"]) if p["version"] else ""
        else:
            found = parse_release(text)
    else:
        found = scan_binary(path)
    return {"version": ANALYZER_VERSION, "mode": mode, "found": found, "packages": packages}


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    found = result.get("found") or []
    return {
        "mode": result.get("mode"),
        "components": sorted({f"{f.get('product')} {f.get('version')}".strip() for f in found})[:16],
        "packages": len(result.get("packages") or []),
    }
