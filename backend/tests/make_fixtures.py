"""Builds the committed fixtures. The tests themselves need none of these tools.

    python tests/make_fixtures.py            # SquashFS root filesystem (needs mksquashfs)
    python tests/make_fixtures.py elf        # ELF binaries (needs arm-linux-gnueabihf-gcc and mips-linux-gnu-gcc)
"""

import gzip
import io
import os
import struct
import subprocess
import tarfile
import tempfile
from pathlib import Path

HERE = Path(__file__).parent / "fixtures"


def fake_elf(machine: int, big_endian: bool) -> bytes:
    end = ">" if big_endian else "<"
    ident = b"\x7fELF" + bytes([1, 2 if big_endian else 1, 1]) + bytes(9)
    header = ident + struct.pack(f"{end}HHIIIIIHHHHHH", 2, machine, 1, 0x400000, 0, 0, 0, 52, 0, 0, 0, 0, 0)
    return header + b"\0" * 64 + b"fake program text"


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "rootfs"
        for d in ("bin", "etc/config", "www", "usr/lib", "opt"):
            (root / d).mkdir(parents=True)
        (root / "bin/busybox").write_bytes(fake_elf(8, True))
        os.symlink("busybox", root / "bin/sh")
        (root / "etc/passwd").write_text("root:x:0:0:root:/root:/bin/sh\n")
        (root / "etc/config/app.json").write_text('{"admin": true}\n')
        (root / "www/index.html").write_text("<html><body>router</body></html>\n")
        (root / "usr/lib/libcrypto.so").write_bytes(fake_elf(8, True) + b"crypto")
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            data = b"nested package file\n"
            info = tarfile.TarInfo("pkg/README")
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
        (root / "opt/pkg.tar.gz").write_bytes(gzip.compress(buf.getvalue(), mtime=0))
        out = HERE / "rootfs.squashfs"
        subprocess.run(
            ["mksquashfs", str(root), str(out), "-comp", "gzip", "-noappend", "-all-root", "-mkfs-time", "0", "-all-time", "0", "-quiet"],
            check=True,
        )
        print(out, out.stat().st_size)


def build_elf() -> None:
    """Cross-compiled ELF fixtures for the Phase 3 analyzers, from the sources next to them."""
    elf = HERE / "elf"
    subprocess.run(
        ["arm-linux-gnueabihf-gcc", "-O2", "-fstack-protector-strong", "-D_FORTIFY_SOURCE=2", "-fPIE", "-pie",
         "-Wl,-z,relro,-z,now", "-s", "-o", str(elf / "httpd-arm"), str(elf / "httpd.c")],
        check=True,
    )  # fmt: skip
    subprocess.run(
        ["mips-linux-gnu-gcc", "-O2", "-fPIC", "-shared", "-Wl,-soname,libcfg.so.1", "-Wl,-z,max-page-size=4096",
         "-Wl,-z,common-page-size=4096", "-o", str(elf / "libcfg-mips.so"), str(elf / "libcfg.c")],
        check=True,
    )  # fmt: skip
    for name in ("httpd-arm", "libcfg-mips.so"):
        print(elf / name, (elf / name).stat().st_size)


if __name__ == "__main__":
    import sys

    build_elf() if sys.argv[1:] == ["elf"] else main()
