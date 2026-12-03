"""Builds synthetic firmware images for tests, in pure Python."""

from __future__ import annotations

import gzip
import io
import struct
import tarfile
import zlib
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"


def rootfs_squashfs() -> bytes:
    return (FIXTURES / "rootfs.squashfs").read_bytes()


def uimage(payload: bytes, *, name: str = "Linux-5.10", arch: int = 5, comp: int = 1, img_type: int = 2) -> bytes:
    header = bytearray(
        struct.pack(">IIIIIIIBBBB", 0x27051956, 0, 0, len(payload), 0x80000000, 0x80000000, zlib.crc32(payload), 5, arch, img_type, comp)
    )
    header += name.encode().ljust(32, b"\0")
    struct.pack_into(">I", header, 4, zlib.crc32(bytes(header)))
    return bytes(header) + payload


def tar_bytes(files: dict[str, bytes], *, symlinks: dict[str, str] | None = None) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        for name, target in (symlinks or {}).items():
            info = tarfile.TarInfo(name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)
    return buf.getvalue()


def kernel_blob() -> bytes:
    return b"\0" * 64 + b"Linux version 5.10.0 (builder@host) (gcc 12) #1 SMP\0" + bytes(range(256)) * 16


def router_firmware() -> bytes:
    """uImage(gzip kernel) + erased flash + SquashFS root filesystem + erased flash."""
    kernel = uimage(gzip.compress(kernel_blob(), mtime=0))
    pad1 = b"\xff" * (0x10000 - len(kernel))
    fs = rootfs_squashfs()
    return kernel + pad1 + fs + b"\xff" * 4096


def zip_bytes(files: dict[str, bytes]) -> bytes:
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return buf.getvalue()


def nested_gzip(levels: int, inner: bytes = b"core") -> bytes:
    data = inner
    for _ in range(levels):
        data = gzip.compress(data, mtime=0)
    return data


def elf_fixture(name: str) -> bytes:
    return (FIXTURES / "elf" / name).read_bytes()


def sqlite_bytes() -> bytes:
    """A small SQLite database with a users table, as vendor firmware often ships."""
    import sqlite3
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.db"
        conn = sqlite3.connect(path)
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, password TEXT, avatar BLOB)")
        conn.executemany("INSERT INTO users (name, password, avatar) VALUES (?, ?, ?)", [("admin", "admin123", b"\x89PNG"), ("guest", "", None)])
        conn.execute("CREATE VIEW admins AS SELECT name FROM users WHERE name = 'admin'")
        conn.commit()
        conn.close()
        return path.read_bytes()


def png_bytes(width: int = 3, height: int = 2) -> bytes:
    raw = b"".join(b"\x00" + b"\xff\x00\x00" * width for _ in range(height))

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b"")


def analysis_firmware() -> bytes:
    """A gzip'd root filesystem tarball with ELF binaries, a database, an image and credentials, after a uImage kernel."""
    rootfs = tar_bytes(
        {
            "bin/httpd": elf_fixture("httpd-arm"),
            "bin/httpd-copy": elf_fixture("httpd-arm"),
            "lib/libcfg.so.1": elf_fixture("libcfg-mips.so"),
            "etc/config.db": sqlite_bytes(),
            "etc/passwd": b"root:$1$abc$abcdefghijklmnop:0:0:root:/root:/bin/sh\n",
            "etc/config/app.json": b'{"admin": true, "url": "http://example.com/api"}\n',
            "www/logo.png": png_bytes(),
        }
    )
    kernel = uimage(gzip.compress(kernel_blob(), mtime=0), arch=2)
    return kernel + b"\xff" * (0x4000 - len(kernel)) + gzip.compress(rootfs, mtime=0) + b"\xff" * 4096


def uboot_env(variables: dict[str, str], size: int = 0x1000) -> bytes:
    """A binary U-Boot environment: CRC32, then NUL-separated key=value pairs, padded to `size`."""
    body = b"".join(f"{k}={v}".encode() + b"\0" for k, v in variables.items()) + b"\0"
    body = body.ljust(size - 4, b"\0")
    return struct.pack("<I", zlib.crc32(body)) + body


PRIVATE_KEY = b"-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----\n"


def intelligence_firmware() -> bytes:
    """Phase 5: a root filesystem with accounts, init scripts, UCI, a web application and a private key,
    plus a U-Boot environment partition in the raw image."""
    index = b"""<html><body>
<form action="/cgi-bin/login.cgi" method="post"><input name="user"></form>
<a href="status.asp">Status</a> <a href="/help.html">Help</a>
<script src="js/app.js"></script>
</body></html>"""
    app_js = b"""function reboot() { $.post('/cgi-bin/reboot.cgi', {}); }
fetch("/api/v1/status").then(r => r.json());
var x = new XMLHttpRequest(); x.open("GET", "/goform/telnetEnable?on=1");
"""
    rootfs = tar_bytes(
        {
            "bin/httpd": elf_fixture("httpd-arm"),
            "lib/libc-2.31.so": b"\x7fELF-not-really" + b"\0" * 64,
            "lib/libcfg.so.1": elf_fixture("libcfg-mips.so"),
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\nadmin:$1$salt$qwertyuiopasdfghjklzxc:0:0::/:/bin/sh\nguest::1000:1000::/home/guest:/bin/sh\n",
            "etc/shadow": b"root:$1$abcd$0123456789abcdefghijkl:18000:0:99999:7:::\nnobody:*:18000:0:99999:7:::\n",
            "etc/inittab": b"::sysinit:/etc/init.d/rcS\nttyS0::respawn:/bin/sh\n",
            "etc/init.d/rcS": b"#!/bin/sh\nmount -t proc proc /proc\n/usr/sbin/telnetd -l /bin/sh -p 2323 &\n/usr/sbin/httpd -h /www &\n",
            "etc/config/wireless": b"config wifi-iface 'default_radio0'\n\toption ssid 'Router'\n\toption key 'SuperSecret123'\n\toption encryption 'psk2'\n",
            "etc/hosts": b"127.0.0.1 localhost\n10.0.0.5 update.vendor.example\n",
            "etc/ssl/server.key": PRIVATE_KEY,
            "www/index.html": index,
            "www/js/app.js": app_js,
            "www/css/site.css": b"body { color: red; }\n",
            "www/logo.png": png_bytes(),
            "www/status.asp": b"<% getStatus(); %>\n",
            "www/cgi-bin/login.cgi": elf_fixture("httpd-arm"),
        },
        symlinks={"lib/libc.so.6": "libc-2.31.so"},
    )
    env = uboot_env({"bootcmd": "bootm 0x9f020000", "bootargs": "console=ttyS0,115200 root=/dev/mtdblock2", "bootdelay": "3", "serverip": "192.168.1.10"})
    kernel = uimage(gzip.compress(kernel_blob(), mtime=0), arch=2)
    return kernel + b"\xff" * (0x4000 - len(kernel)) + env + b"\xff" * 0x1000 + gzip.compress(rootfs, mtime=0) + b"\xff" * 4096


def comparison_firmware(version: int) -> bytes:
    """Phase 6: two releases of one router image. Version 2 changes the web server binary (new and changed functions),
    accounts, Wi-Fi key, init script and U-Boot environment, adds and removes services, and moves the logo."""
    v1 = version == 1
    files = {
        "usr/sbin/httpd": elf_fixture("httpd-x86_64" if v1 else "httpd2-x86_64"),
        "usr/sbin/stripped": elf_fixture("httpd-x86_64-stripped" if v1 else "httpd2-x86_64-stripped"),
        "lib/libcfg.so.1": elf_fixture("libcfg-mips.so"),
        "etc/version": b"3.7.12\n" if v1 else b"3.8.0\n",
        "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\nguest::1000:1000::/home/guest:/bin/sh\n"
        if v1
        else b"root:x:0:0:root:/root:/bin/sh\nsupport:x:1001:1001::/home/support:/bin/sh\n",
        "etc/init.d/rcS": b"#!/bin/sh\n/usr/sbin/telnetd -l /bin/sh -p 2323 &\n/usr/sbin/httpd -h /www &\n"
        if v1
        else b"#!/bin/sh\n/usr/sbin/httpd -h /www &\n/usr/bin/new_service --daemon &\n",
        "etc/config/wireless": b"config wifi-iface 'radio0'\n\toption ssid 'Router'\n\toption key '" + (b"SuperSecret123" if v1 else b"An0ther-Secret!") + b"'\n",
        ("www/logo.png" if v1 else "www/img/logo.png"): png_bytes(5, 4),
        "www/index.html": b"<html><a href='/status.asp'>Status</a></html>\n" if v1 else b"<html><a href='/status.asp'>Status</a><a href='/goform/reset'>Reset</a></html>\n",
    }
    if v1:
        files["usr/bin/old_service"] = b"#!/bin/sh\necho old\n"
    else:
        files["usr/bin/new_service"] = b"#!/bin/sh\necho new\n"
    rootfs = tar_bytes(files)
    env = uboot_env({"bootcmd": "bootm 0x9f020000", "bootdelay": "3" if v1 else "0", "serverip": "192.168.1.10"})
    kernel = uimage(gzip.compress(kernel_blob(), mtime=0), arch=2)
    return kernel + b"\xff" * (0x4000 - len(kernel)) + env + b"\xff" * 0x1000 + gzip.compress(rootfs, mtime=0) + b"\xff" * 4096


OPKG_STATUS = b"""Package: busybox
Version: 1.24.1-3
Status: install user installed
Architecture: mips_24kc
License: GPL-2.0

Package: dnsmasq
Version: 2.78-1
Status: install user installed
License: GPL-2.0
Description: A lightweight DNS and DHCP server

Package: libopenssl1.0.0
Version: 1.0.2k-1
Status: install user installed
License: OpenSSL

Package: vendor-tools
Version: 3.1-2
Status: install user installed
License: Proprietary, see /usr/share/legal

Package: removed-thing
Version: 1.0-1
Status: deinstall ok not-installed
"""


def inventory_firmware() -> bytes:
    """Phase 9: binaries with version strings, an opkg database and an OpenWrt release file, plus the usual kernel."""
    elf = elf_fixture("httpd-x86_64")
    rootfs = tar_bytes(
        {
            "bin/busybox": elf + b"\0BusyBox v1.24.1 (2017-03-01 10:00:00 UTC) multi-call binary.\0",
            "usr/sbin/dropbear": elf + b"\0SSH-2.0-dropbear_2017.75\0",
            "usr/lib/libssl.so.1.0.0": elf + b"\0OpenSSL 1.0.2k  26 Jan 2017\0",
            "lib/libuClibc-0.9.33.2.so": elf,
            "usr/sbin/httpd": elf_fixture("httpd-x86_64"),
            "usr/lib/opkg/status": OPKG_STATUS,
            "etc/openwrt_release": b"DISTRIB_ID='OpenWrt'\nDISTRIB_RELEASE='19.07.7'\nDISTRIB_DESCRIPTION='OpenWrt 19.07.7 r11306'\n",
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
        },
        symlinks={"bin/sh": "busybox"},
    )
    kernel = uimage(gzip.compress(kernel_blob(), mtime=0), arch=2)
    return kernel + b"\xff" * (0x4000 - len(kernel)) + gzip.compress(rootfs, mtime=0) + b"\xff" * 4096
