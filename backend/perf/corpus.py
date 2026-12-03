"""Synthetic large firmware images for profiling (Phase 8).

The images are deterministic (seeded) so runs are comparable. They mix the
content real flash dumps have: erased flash (0xFF), zero padding, machine code,
text, and compressed or encrypted data (random bytes). Real binaries from the
host are used for the code part when available, since they have realistic
byte distributions, strings and stray magic bytes.
"""

from __future__ import annotations

import os
import random
from pathlib import Path

MIB = 1 << 20

TEXT = (
    b"#!/bin/sh\n/usr/sbin/telnetd -l /bin/sh\nhttp://update.example.com/fw/v1.2.3/image.bin\n"
    b"admin:$1$abcdefgh$0123456789abcdefghijkl:0:0:root:/root:/bin/sh\npassword=hunter2\n"
    b"Linux version 5.10.110 (builder@host) (gcc 11.2.0) #1 SMP\nU-Boot 2021.04 (Jan 01 2023)\n"
    b"server=192.168.1.1\nntp=pool.ntp.org\nAPI_KEY=AKIAABCDEFGHIJKLMNOP\n%s: error %d\n"
)


def _host_code(limit: int) -> bytes:
    out = bytearray()
    for root in ("/usr/bin", "/usr/lib/x86_64-linux-gnu", "/usr/lib"):
        if not os.path.isdir(root):
            continue
        for name in sorted(os.listdir(root)):
            p = os.path.join(root, name)
            try:
                if os.path.isfile(p) and not os.path.islink(p) and os.path.getsize(p) < 8 * MIB:
                    with open(p, "rb") as h:
                        out += h.read()
            except OSError:
                continue
            if len(out) >= limit:
                return bytes(out[:limit])
    rng = random.Random(7)
    while len(out) < limit:  # fallback: low-entropy pseudo-code
        out += bytes(rng.choice(b"\x00\x01\x08\x10\x24\x27\x48\x89\x8b\xc3\xe8\xff") for _ in range(4096))
    return bytes(out[:limit])


def mixed_image(size_mib: int) -> bytes:
    """Firmware-like mix: 30% code, 10% text, 35% compressed/random, 25% padding."""
    rng = random.Random(1234)
    code = _host_code(64 * MIB)
    parts: list[bytes] = []
    total = 0
    target = size_mib * MIB
    while total < target:
        kind = rng.random()
        n = rng.randint(64 << 10, 4 * MIB)
        if kind < 0.30:
            start = rng.randrange(0, max(1, len(code) - n))
            block = code[start : start + n]
        elif kind < 0.40:
            block = (TEXT * (n // len(TEXT) + 1))[:n]
        elif kind < 0.75:
            block = rng.randbytes(n)
        elif kind < 0.90:
            block = b"\xff" * n
        else:
            block = b"\x00" * n
        parts.append(block)
        total += len(block)
    return b"".join(parts)[:target]


def write_corpus(directory: Path, size_mib: int) -> dict[str, Path]:
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "mixed": (lambda: mixed_image(size_mib)),
        "random": (lambda: random.Random(99).randbytes(size_mib * MIB)),
        "erased": (lambda: b"\xff" * (size_mib * MIB)),
    }
    out = {}
    for name, make in files.items():
        path = directory / f"{name}-{size_mib}MiB.bin"
        if not path.exists() or path.stat().st_size != size_mib * MIB:
            path.write_bytes(make())
        out[name] = path
    return out
