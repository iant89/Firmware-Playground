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
