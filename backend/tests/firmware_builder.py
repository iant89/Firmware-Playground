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
