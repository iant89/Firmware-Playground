"""Header parsers that validate a signature match and measure the structure.

Each parser takes a `Source` and the start offset of the candidate structure and
returns a `Match`, or None when the bytes are not really that structure. Parsers
only read small, bounded ranges, never trust a length field beyond the end of
the source, and never decompress more than a small probe. Anything heavier is the
extractor's job, in the sandbox.
"""

from __future__ import annotations

import bz2
import lzma
import re
import struct
import zlib
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

PROBE_OUTPUT = 32 * 1024
PROBE_INPUT = 64 * 1024


class Readable(Protocol):
    size: int

    def read(self, offset: int, length: int) -> bytes: ...


@dataclass
class Match:
    """A validated structure. `size` is None when it cannot be known from headers alone."""

    size: int | None
    description: str
    details: dict[str, Any] = field(default_factory=dict)
    architecture: str | None = None
    confidence: str = "high"


Parser = Callable[[Readable, int], Match | None]
PARSERS: dict[str, Parser] = {}


def parser(name: str) -> Callable[[Parser], Parser]:
    def register(fn: Parser) -> Parser:
        PARSERS[name] = fn
        return fn

    return register


def _remaining(src: Readable, start: int) -> int:
    return max(src.size - start, 0)


def _fits(src: Readable, start: int, size: int) -> bool:
    return 0 < size <= _remaining(src, start)


def _cstr(raw: bytes) -> str:
    text = raw.split(b"\0", 1)[0].decode("latin-1")
    return "".join(ch if ch.isprintable() else "?" for ch in text).strip()


# --- Architecture names --------------------------------------------------------------

ELF_MACHINES: dict[int, str] = {
    2: "SPARC",
    3: "x86",
    4: "m68k",
    8: "MIPS",
    10: "MIPS",
    18: "SPARC",
    20: "PowerPC",
    21: "PowerPC64",
    22: "S390",
    40: "ARM",
    42: "SuperH",
    43: "SPARC64",
    50: "IA-64",
    62: "x86-64",
    83: "AVR",
    92: "OpenRISC",
    93: "ARC",
    94: "Xtensa",
    106: "Blackfin",
    113: "Nios II",
    164: "Hexagon",
    183: "AArch64",
    189: "MicroBlaze",
    195: "ARCv2",
    243: "RISC-V",
    258: "LoongArch",
}

UIMAGE_ARCHES: dict[int, str] = {
    1: "Alpha",
    2: "ARM",
    3: "x86",
    4: "IA-64",
    5: "MIPS",
    6: "MIPS64",
    7: "PowerPC",
    8: "S390",
    9: "SuperH",
    10: "SPARC",
    11: "SPARC64",
    12: "m68k",
    14: "MicroBlaze",
    15: "Nios II",
    16: "Blackfin",
    17: "AVR32",
    20: "NDS32",
    21: "OpenRISC",
    22: "AArch64",
    23: "ARC",
    24: "x86-64",
    25: "Xtensa",
    26: "RISC-V",
}

PE_MACHINES: dict[int, str] = {
    0x14C: "x86",
    0x8664: "x86-64",
    0x1C0: "ARM",
    0x1C4: "ARM",
    0xAA64: "AArch64",
    0x166: "MIPS",
    0x169: "MIPS",
    0x1F0: "PowerPC",
    0x5064: "RISC-V",
}

MACHO_CPUS: dict[int, str] = {
    7: "x86",
    0x01000007: "x86-64",
    12: "ARM",
    0x0100000C: "AArch64",
    18: "PowerPC",
    0x01000012: "PowerPC64",
}

LITTLE_ENDIAN_ONLY = {"x86", "x86-64", "IA-64", "AArch64", "RISC-V", "LoongArch", "Alpha", "AVR", "Hexagon"}


def arch_label(name: str, little_endian: bool | None) -> str:
    """`ARM LE`, `MIPS BE`, `x86-64`. Endianness is left off where only one exists in practice."""
    if little_endian is None or name in LITTLE_ENDIAN_ONLY:
        return name
    return f"{name} {'LE' if little_endian else 'BE'}"


# --- Executables ---------------------------------------------------------------------


def elf_header(head: bytes) -> dict[str, Any] | None:
    """Parses an ELF identification and header. Shared with file-type classification."""
    if len(head) < 52 or head[:4] != b"\x7fELF":
        return None
    ei_class, ei_data, ei_version = head[4], head[5], head[6]
    if ei_class not in (1, 2) or ei_data not in (1, 2) or ei_version != 1:
        return None
    end = "<" if ei_data == 1 else ">"
    e_type, e_machine, e_version = struct.unpack_from(f"{end}HHI", head, 16)
    if e_version != 1:
        return None
    if ei_class == 1:
        _, phoff, shoff, _flags, ehsize, phentsize, phnum, shentsize, shnum, _ = struct.unpack_from(
            f"{end}IIIIHHHHHH", head, 24
        )
    else:
        if len(head) < 64:
            return None
        _, phoff, shoff, _flags, ehsize, phentsize, phnum, shentsize, shnum, _ = struct.unpack_from(
            f"{end}QQQIHHHHHH", head, 24
        )
    if ehsize not in (52, 64) or (phnum and phentsize not in (32, 56)) or (shnum and shentsize not in (40, 64)):
        return None
    machine = ELF_MACHINES.get(e_machine, f"machine {e_machine}")
    if machine == "MIPS" and ei_class == 2:
        machine = "MIPS64"
    types = {1: "relocatable", 2: "executable", 3: "shared object", 4: "core dump"}
    return {
        "bits": 32 if ei_class == 1 else 64,
        "little_endian": ei_data == 1,
        "type": types.get(e_type, f"type {e_type}"),
        "machine": machine,
        "phoff": phoff,
        "phnum": phnum,
        "phentsize": phentsize,
        "shoff": shoff,
        "shnum": shnum,
        "shentsize": shentsize,
    }


@parser("elf")
def parse_elf(src: Readable, start: int) -> Match | None:
    head = src.read(start, 64)
    info = elf_header(head)
    if info is None:
        return None
    end = "<" if info["little_endian"] else ">"
    size = 0
    if info["shnum"] and info["shoff"]:
        size = info["shoff"] + info["shnum"] * info["shentsize"]
    # Program headers say where segment data ends, which matters for stripped files.
    if info["phnum"] and info["phoff"] and info["phnum"] <= 128:
        table = src.read(start + info["phoff"], info["phnum"] * info["phentsize"])
        for i in range(len(table) // info["phentsize"]):
            entry = table[i * info["phentsize"] : (i + 1) * info["phentsize"]]
            if info["bits"] == 32:
                _, p_offset, _, _, p_filesz = struct.unpack_from(f"{end}IIIII", entry)
            else:
                _, _, p_offset, _, _, p_filesz = struct.unpack_from(f"{end}IIQQQQ", entry)
            size = max(size, p_offset + p_filesz)
    if not _fits(src, start, size):
        size = None  # truncated, or the header lies: let the next structure bound it
    arch = arch_label(info["machine"], info["little_endian"])
    return Match(
        size=size,
        description=f"ELF {info['bits']}-bit {info['type']}, {arch}",
        details={k: info[k] for k in ("bits", "type", "machine", "little_endian")},
        architecture=arch,
    )


@parser("pe")
def parse_pe(src: Readable, start: int) -> Match | None:
    head = src.read(start, 64)
    if len(head) < 64:
        return None
    (lfanew,) = struct.unpack_from("<I", head, 0x3C)
    if not 0x40 <= lfanew <= 0x400:
        return None
    pe = src.read(start + lfanew, 24)
    if len(pe) < 24 or pe[:4] != b"PE\0\0":
        return None
    machine, sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", pe, 4)
    if not 0 < sections <= 96:
        return None
    table = src.read(start + lfanew + 24 + opt_size, sections * 40)
    size = 0
    for i in range(len(table) // 40):
        raw_size, raw_ptr = struct.unpack_from("<II", table, i * 40 + 16)
        size = max(size, raw_ptr + raw_size)
    arch = PE_MACHINES.get(machine, f"machine 0x{machine:x}")
    return Match(
        size=size if _fits(src, start, size) else None,
        description=f"PE executable, {arch}",
        details={"machine": arch, "sections": sections},
        architecture=arch,
    )


@parser("macho")
def parse_macho(src: Readable, start: int) -> Match | None:
    head = src.read(start, 32)
    if len(head) < 28:
        return None
    magic = head[:4]
    little = magic in (b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
    end = "<" if little else ">"
    cpu, _, filetype, ncmds, sizeofcmds = struct.unpack_from(f"{end}IIIII", head, 4)
    if not (0 < ncmds < 512 and 0 < sizeofcmds < 1 << 20 and 0 < filetype < 16):
        return None
    arch = MACHO_CPUS.get(cpu, f"cpu 0x{cpu:x}")
    return Match(size=None, description=f"Mach-O binary, {arch}", details={"cpu": arch}, architecture=arch)


# --- Boot images and firmware headers -------------------------------------------------

UIMAGE_OS = {5: "Linux", 14: "VxWorks", 17: "U-Boot"}
UIMAGE_TYPES = {1: "standalone", 2: "kernel", 3: "ramdisk", 4: "multi", 5: "firmware", 6: "script", 7: "filesystem", 8: "flat device tree"}
UIMAGE_COMPRESSION = {0: "none", 1: "gzip", 2: "bzip2", 3: "lzma", 4: "lzo", 5: "lz4", 6: "zstd"}


@parser("uimage")
def parse_uimage(src: Readable, start: int) -> Match | None:
    head = src.read(start, 64)
    if len(head) < 64:
        return None
    magic, hcrc, timestamp, data_size, load, entry, dcrc, os_id, arch, img_type, comp = struct.unpack_from(
        ">IIIIIIIBBBB", head
    )
    if magic != 0x27051956:
        return None
    if zlib.crc32(head[:4] + b"\0\0\0\0" + head[8:]) != hcrc:
        return None
    arch_name = UIMAGE_ARCHES.get(arch)
    details = {
        "image_name": _cstr(head[32:64]),
        "os": UIMAGE_OS.get(os_id, f"os {os_id}"),
        "image_type": UIMAGE_TYPES.get(img_type, f"type {img_type}"),
        "compression": UIMAGE_COMPRESSION.get(comp, f"compression {comp}"),
        "data_size": data_size,
        "data_crc": dcrc,
        "load_address": f"0x{load:08x}",
        "entry_point": f"0x{entry:08x}",
        "timestamp": timestamp,
    }
    size = 64 + data_size
    name = f' "{details["image_name"]}"' if details["image_name"] else ""
    return Match(
        size=size if _fits(src, start, size) else None,
        description=f"U-Boot uImage{name}, {details['os']} {details['image_type']}, {details['compression']}"
        + (f", {arch_name}" if arch_name else ""),
        details=details,
        architecture=arch_name,
    )


@parser("fdt")
def parse_fdt(src: Readable, start: int) -> Match | None:
    head = src.read(start, 40)
    if len(head) < 40:
        return None
    _, total, off_struct, off_strings, _, version, last_comp = struct.unpack_from(">IIIIIII", head)
    if not (40 <= total <= _remaining(src, start) and off_struct < total and off_strings < total):
        return None
    if version > 17 or last_comp > version or version < 1:
        return None
    # A FIT image is a device tree with /images and /configurations nodes.
    body = src.read(start + off_struct, min(total - off_struct, 1 << 20))
    is_fit = b"images\0" in body and b"configurations\0" in body
    label = "FIT image (flattened image tree)" if is_fit else "Flattened device tree"
    return Match(size=total, description=f"{label}, version {version}", details={"fit": is_fit, "version": version})


@parser("trx")
def parse_trx(src: Readable, start: int) -> Match | None:
    head = src.read(start, 32)
    if len(head) < 28:
        return None
    _, length, crc, flags, version = struct.unpack_from("<IIIHH", head)
    if version not in (1, 2) or not (28 <= length <= _remaining(src, start)):
        return None
    count = 3 if version == 1 else 4
    offsets = [o for o in struct.unpack_from(f"<{count}I", head + b"\0" * 4, 16)]
    parts = [o for o in offsets if o]
    if not parts or any(o >= length or o < 28 for o in parts) or parts != sorted(parts):
        return None
    return Match(
        size=length,
        description=f"TRX firmware header, version {version}, {len(parts)} partitions",
        details={"version": version, "partitions": parts, "crc": f"0x{crc:08x}", "flags": flags},
    )


# --- Filesystems ----------------------------------------------------------------------

SQUASHFS_COMPRESSION = {1: "gzip", 2: "lzma", 3: "lzo", 4: "xz", 5: "lz4", 6: "zstd"}


@parser("squashfs")
def parse_squashfs(src: Readable, start: int) -> Match | None:
    head = src.read(start, 96)
    if len(head) < 96:
        return None
    little = head[:4] == b"hsqs"
    end = "<" if little else ">"
    major, minor = struct.unpack_from(f"{end}HH", head, 28)
    if major == 4:
        inodes, _, block_size, _, compression, block_log, _, _, major, minor, _, bytes_used = struct.unpack_from(
            f"{end}IIIIHHHHHHQQ", head, 4
        )
        if block_size != 1 << block_log or not (4096 <= block_size <= 1 << 20):
            return None
        if compression not in SQUASHFS_COMPRESSION or inodes == 0:
            return None
        comp = SQUASHFS_COMPRESSION[compression]
        return Match(
            size=bytes_used if _fits(src, start, bytes_used) else None,
            description=f"SquashFS filesystem, v4.{minor}, {comp}, {'little' if little else 'big'}-endian, {inodes} inodes",
            details={"version": f"4.{minor}", "compression": comp, "inodes": inodes, "block_size": block_size, "little_endian": little},
        )
    if major in (1, 2, 3):
        # Older and vendor variants: size is not in a fixed place. Let the next structure bound it.
        return Match(
            size=None,
            description=f"SquashFS filesystem, v{major}.{minor}, {'little' if little else 'big'}-endian",
            details={"version": f"{major}.{minor}", "little_endian": little},
            confidence="medium",
        )
    return None


@parser("cramfs")
def parse_cramfs(src: Readable, start: int) -> Match | None:
    head = src.read(start, 64)
    if len(head) < 64 or head[16:32] != b"Compressed ROMFS":
        return None
    little = head[:4] == b"\x45\x3d\xcd\x28"
    (size,) = struct.unpack_from("<I" if little else ">I", head, 4)
    return Match(
        size=size if _fits(src, start, size) else None,
        description=f"CramFS filesystem, {'little' if little else 'big'}-endian, {size} bytes",
        details={"little_endian": little, "name": _cstr(head[48:64])},
    )


def _jffs2_crc(data: bytes) -> int:
    # Linux crc32 with seed 0 and no final inversion, as JFFS2 uses it.
    return (~zlib.crc32(data, 0xFFFFFFFF)) & 0xFFFFFFFF


JFFS2_NODE_TYPES = {0xE001, 0xE002, 0x2003, 0x2004, 0x2006, 0xE008, 0xE009}
JFFS2_MAX_WALK = 1 << 30


@parser("jffs2")
def parse_jffs2(src: Readable, start: int) -> Match | None:
    head = src.read(start, 12)
    if len(head) < 12:
        return None
    little = head[:2] == b"\x85\x19"
    end = "<" if little else ">"

    def valid_node(at: int) -> int | None:
        node = src.read(at, 12)
        if len(node) < 12:
            return None
        magic, nodetype, totlen, hdr_crc = struct.unpack(f"{end}HHII", node)
        if magic != 0x1985 or nodetype not in JFFS2_NODE_TYPES or totlen < 12:
            return None
        if _jffs2_crc(node[:8]) != hdr_crc:
            return None
        return totlen

    if valid_node(start) is None:
        return None
    # Walk nodes to find the end. Erased flash (0xFF) and zero padding between nodes is skipped.
    at, nodes, limit = start, 0, min(src.size, start + JFFS2_MAX_WALK)
    while at < limit and nodes < 1_000_000:
        totlen = valid_node(at)
        if totlen is not None:
            nodes += 1
            at += (totlen + 3) & ~3
            continue
        chunk = src.read(at, 4096)
        skipped = len(chunk) - len(chunk.lstrip(b"\xff")) if chunk[:1] == b"\xff" else len(chunk) - len(chunk.lstrip(b"\0"))
        skipped -= skipped % 4
        if skipped == 0:
            break
        at += skipped
    return Match(
        size=at - start,
        description=f"JFFS2 filesystem, {'little' if little else 'big'}-endian, {nodes} nodes",
        details={"little_endian": little, "nodes": nodes},
    )


@parser("ext")
def parse_ext(src: Readable, start: int) -> Match | None:
    sb = src.read(start + 1024, 256)
    if len(sb) < 256:
        return None
    inodes, blocks_lo = struct.unpack_from("<II", sb, 0)
    (log_block,) = struct.unpack_from("<I", sb, 24)
    (magic, state) = struct.unpack_from("<HH", sb, 56)
    (rev,) = struct.unpack_from("<I", sb, 76)
    if magic != 0xEF53 or log_block > 6 or not inodes or not blocks_lo or state not in (1, 2, 3) or rev > 1:
        return None
    compat, incompat, ro_compat = struct.unpack_from("<III", sb, 92)
    flavor = "ext4" if incompat & 0x2C0 else "ext3" if compat & 0x4 else "ext2"
    size = blocks_lo * (1024 << log_block)
    return Match(
        size=size if _fits(src, start, size) else None,
        description=f"{flavor} filesystem, {blocks_lo} blocks of {1024 << log_block} bytes",
        details={"flavor": flavor, "volume_name": _cstr(sb[120:136])},
    )


def _ubi_crc(data: bytes) -> int:
    return (~zlib.crc32(data)) & 0xFFFFFFFF


@parser("ubi")
def parse_ubi(src: Readable, start: int) -> Match | None:
    def valid(at: int) -> bool:
        hdr = src.read(at, 64)
        return len(hdr) == 64 and hdr[:4] == b"UBI#" and hdr[4] == 1 and _ubi_crc(hdr[:60]) == struct.unpack(">I", hdr[60:])[0]

    if not valid(start):
        return None
    # Erase block size is not in the header, so find the next block and walk at that stride.
    window = src.read(start + 64, 4 << 20)
    stride = None
    pos = window.find(b"UBI#")
    while pos >= 0:
        candidate = pos + 64
        if candidate % 1024 == 0 and valid(start + candidate):
            stride = candidate
            break
        pos = window.find(b"UBI#", pos + 1)
    blocks = 1
    if stride:
        while valid(start + blocks * stride) and blocks < 1 << 20:
            blocks += 1
    size = blocks * stride if stride else None
    return Match(
        size=size,
        description=f"UBI image, {blocks} erase blocks" + (f" of {stride} bytes" if stride else ""),
        details={"erase_block_size": stride, "blocks": blocks},
    )


# --- Archives -------------------------------------------------------------------------

TAR_BLOCK = 512
TAR_MAX_MEMBERS = 1_000_000


def _tar_octal(field_bytes: bytes) -> int | None:
    if field_bytes[:1] == b"\x80":  # GNU base-256
        return int.from_bytes(field_bytes[1:], "big")
    text = field_bytes.split(b"\0", 1)[0].strip(b" \0")
    if not text:
        return 0
    try:
        return int(text, 8)
    except ValueError:
        return None


def _tar_header_ok(block: bytes) -> bool:
    if len(block) < TAR_BLOCK:
        return False
    stored = _tar_octal(block[148:156])
    if stored is None:
        return False
    computed = sum(block[:148]) + 8 * 32 + sum(block[156:512])
    return stored == computed


@parser("tar")
def parse_tar(src: Readable, start: int) -> Match | None:
    if not _tar_header_ok(src.read(start, TAR_BLOCK)):
        return None
    at, members = start, 0
    while members < TAR_MAX_MEMBERS:
        block = src.read(at, TAR_BLOCK)
        if len(block) < TAR_BLOCK:
            return Match(size=None, description=f"POSIX tar archive, truncated after {members} members", confidence="medium")
        if block == b"\0" * TAR_BLOCK:
            at += 2 * TAR_BLOCK
            break
        if not _tar_header_ok(block):
            break
        size = _tar_octal(block[124:136]) or 0
        members += 1
        at += TAR_BLOCK + ((size + TAR_BLOCK - 1) // TAR_BLOCK) * TAR_BLOCK
    size = min(at - start, _remaining(src, start))
    return Match(size=size, description=f"POSIX tar archive, {members} entries", details={"entries": members})


CPIO_FORMATS = {b"070701": "newc", b"070702": "newc+crc", b"070707": "odc"}


def cpio_header(raw: bytes) -> tuple[int, int, int, int] | None:
    """Returns (header_len, name_size, file_size, mode) for a newc or odc header, or None."""
    magic = raw[:6]
    try:
        if magic in (b"070701", b"070702"):
            if len(raw) < 110:
                return None
            fields = [int(raw[6 + i * 8 : 14 + i * 8], 16) for i in range(13)]
            mode, file_size, name_size = fields[1], fields[6], fields[11]
            return 110, name_size, file_size, mode
        if magic == b"070707":
            if len(raw) < 76:
                return None
            mode = int(raw[18:24], 8)
            name_size = int(raw[59:65], 8)
            file_size = int(raw[65:76], 8)
            return 76, name_size, file_size, mode
    except ValueError:
        return None
    return None


def cpio_layout(magic: bytes, header_len: int, name_size: int, file_size: int) -> tuple[int, int]:
    """Returns (data_offset, next_header_offset) relative to the entry start."""
    if magic in (b"070701", b"070702"):
        data = (header_len + name_size + 3) & ~3
        return data, (data + file_size + 3) & ~3
    data = header_len + name_size
    return data, data + file_size


@parser("cpio")
def parse_cpio(src: Readable, start: int) -> Match | None:
    at, entries = start, 0
    magic = src.read(start, 6)
    while entries < TAR_MAX_MEMBERS:
        raw = src.read(at, 110)
        parsed = cpio_header(raw)
        if parsed is None or raw[:6] != magic:
            if entries == 0:
                return None
            return Match(size=None, description=f"CPIO archive ({CPIO_FORMATS[magic]}), truncated after {entries} entries", confidence="medium")
        header_len, name_size, file_size, _ = parsed
        if not 0 < name_size <= 4096:
            return None if entries == 0 else Match(size=None, description="CPIO archive, corrupt entry", confidence="low")
        name = src.read(at + header_len, name_size)
        data_off, next_off = cpio_layout(magic, header_len, name_size, file_size)
        at += next_off
        if name.rstrip(b"\0") == b"TRAILER!!!":
            break
        entries += 1
        if at > src.size:
            return Match(size=None, description=f"CPIO archive ({CPIO_FORMATS[magic]}), truncated", confidence="medium")
    size = min(at - start, _remaining(src, start))
    return Match(size=size, description=f"CPIO archive ({CPIO_FORMATS[magic]}), {entries} entries", details={"entries": entries})


ZIP_EOCD_SEARCH = 256 << 20


@parser("zip")
def parse_zip(src: Readable, start: int) -> Match | None:
    head = src.read(start, 30)
    if len(head) < 30:
        return None
    version, flags, method = struct.unpack_from("<HHH", head, 4)
    if version > 100 or method not in (0, 1, 6, 8, 9, 12, 14, 93, 95, 98, 99):
        return None
    # Find the end of central directory record to learn where the archive ends.
    at, end = start, min(src.size, start + ZIP_EOCD_SEARCH)
    while at < end:
        chunk = src.read(at, (1 << 20) + 21)
        pos = chunk.find(b"PK\x05\x06")
        while pos >= 0:
            eocd = chunk[pos : pos + 22]
            if len(eocd) == 22:
                (total, cd_size, cd_offset, comment_len) = struct.unpack_from("<HIIH", eocd, 10)
                size = at + pos + 22 + comment_len - start
                if cd_offset + cd_size <= size and _fits(src, start, size):
                    return Match(size=size, description=f"ZIP archive, {total} entries", details={"entries": total})
            pos = chunk.find(b"PK\x05\x06", pos + 1)
        at += 1 << 20
    return Match(size=None, description="ZIP archive, no end of central directory found", confidence="medium")


@parser("7z")
def parse_7z(src: Readable, start: int) -> Match | None:
    head = src.read(start, 32)
    if len(head) < 32:
        return None
    major = head[6]
    (start_crc,) = struct.unpack_from("<I", head, 8)
    if major != 0 or zlib.crc32(head[12:32]) != start_crc:
        return None
    next_offset, next_size = struct.unpack_from("<QQ", head, 12)
    size = 32 + next_offset + next_size
    return Match(size=size if _fits(src, start, size) else None, description=f"7-Zip archive, version 0.{head[7]}")


# --- Compressed streams ---------------------------------------------------------------


STREAM_MAX_OUTPUT = 256 << 20
STREAM_CHUNK = 256 << 10


def _stream_length(make: Callable[[], Any], src: Readable, start: int) -> int | None:
    """Compressed length of the stream at `start`, found by decompressing and discarding the output.

    Output is pulled in bounded pieces and capped, so a decompression bomb costs a bounded
    amount of CPU and no memory. Returns None when the end is not reached within the cap.
    """
    decomp = make()
    at, produced = start, 0
    pending = b""
    while produced < STREAM_MAX_OUTPUT:
        if not pending and getattr(decomp, "needs_input", True):
            pending = src.read(at, STREAM_CHUNK)
            if not pending:
                return None
            at += len(pending)
        try:
            out = decomp.decompress(pending, STREAM_CHUNK)
        except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError):
            return None
        pending = b""
        produced += len(out)
        if decomp.eof:
            return at - start - len(decomp.unused_data)
        if hasattr(decomp, "unconsumed_tail") and decomp.unconsumed_tail:
            pending = decomp.unconsumed_tail
    return None


class _ZlibStream:
    def __init__(self) -> None:
        self._obj = zlib.decompressobj(31)
        self.unconsumed_tail = b""

    @property
    def eof(self) -> bool:
        return self._obj.eof

    @property
    def unused_data(self) -> bytes:
        return self._obj.unused_data

    @property
    def needs_input(self) -> bool:
        return not self._obj.unconsumed_tail

    def decompress(self, data: bytes, max_length: int) -> bytes:
        out = self._obj.decompress(data, max_length)
        self.unconsumed_tail = self._obj.unconsumed_tail
        return out


def _probe(decompressor: Any, data: bytes) -> bool:
    """True when the first bytes decompress cleanly. Output is capped, so this is cheap."""
    try:
        out = decompressor.decompress(data, PROBE_OUTPUT)
    except (zlib.error, lzma.LZMAError, OSError, EOFError, ValueError):
        return False
    return bool(out) or getattr(decompressor, "eof", False)


@parser("gzip")
def parse_gzip(src: Readable, start: int) -> Match | None:
    head = src.read(start, 10)
    if len(head) < 10 or head[2] != 8 or head[3] & 0xE0:
        return None
    if head[8] not in (0, 2, 4) or (head[9] > 13 and head[9] != 255):
        return None
    flags = head[3]
    name = ""
    if flags & 0x08:
        pos = start + 10
        if flags & 0x04:  # FEXTRA comes before the name
            extra = src.read(pos, 2)
            pos += 2 + (struct.unpack("<H", extra)[0] if len(extra) == 2 else 0)
        name = _cstr(src.read(pos, 256))
    if not _probe(zlib.decompressobj(31), src.read(start, PROBE_INPUT)):
        return None
    return Match(
        size=_stream_length(_ZlibStream, src, start),
        description="gzip compressed data" + (f', original name "{name}"' if name else ""),
        details={"original_name": name} if name else {},
    )


@parser("xz")
def parse_xz(src: Readable, start: int) -> Match | None:
    head = src.read(start, 12)
    if len(head) < 12 or zlib.crc32(head[6:8]) != struct.unpack_from("<I", head, 8)[0]:
        return None
    if not _probe(lzma.LZMADecompressor(lzma.FORMAT_XZ), src.read(start, PROBE_INPUT)):
        return None
    return Match(size=_stream_length(lambda: lzma.LZMADecompressor(lzma.FORMAT_XZ), src, start), description="XZ compressed data")


@parser("lzma")
def parse_lzma(src: Readable, start: int) -> Match | None:
    head = src.read(start, 13)
    if len(head) < 13:
        return None
    props, dict_size, out_size = struct.unpack("<BIQ", head)
    if props >= 225 or dict_size & (dict_size - 1) or not (1 << 12 <= dict_size <= 1 << 28):
        return None
    if out_size != 0xFFFFFFFFFFFFFFFF and not (0 < out_size < 1 << 32):
        return None
    if not _probe(lzma.LZMADecompressor(lzma.FORMAT_ALONE), src.read(start, PROBE_INPUT)):
        return None
    size_text = "unknown" if out_size == 0xFFFFFFFFFFFFFFFF else f"{out_size} bytes"
    return Match(
        size=_stream_length(lambda: lzma.LZMADecompressor(lzma.FORMAT_ALONE), src, start),
        description=f"LZMA compressed data, dictionary {dict_size >> 10} KiB, uncompressed size {size_text}",
        details={"dictionary_size": dict_size},
        confidence="medium",
    )


@parser("bzip2")
def parse_bzip2(src: Readable, start: int) -> Match | None:
    head = src.read(start, 10)
    if len(head) < 10 or not (0x31 <= head[3] <= 0x39) or head[4:10] != b"\x31\x41\x59\x26\x53\x59":
        return None
    if not _probe(bz2.BZ2Decompressor(), src.read(start, PROBE_INPUT)):
        return None
    return Match(size=_stream_length(bz2.BZ2Decompressor, src, start), description=f"bzip2 compressed data, block size {head[3] - 0x30}00k")


# --- Kernel and bootloader markers ----------------------------------------------------

LINUX_BANNER = re.compile(rb"Linux version (\d+\.\d+[\w.\-+]*)[^\0\n]{0,200}")
UBOOT_BANNER = re.compile(rb"U-Boot (\d{4}\.\d{2}[\w.\-+]*|1\.\d+\.\d+[\w.\-+]*)[^\0\n]{0,80}")


@parser("linux-banner")
def parse_linux_banner(src: Readable, start: int) -> Match | None:
    found = LINUX_BANNER.match(src.read(start, 256))
    if not found:
        return None
    text = found.group(0).decode("latin-1", "replace")
    return Match(
        size=None,
        description=f"Linux kernel version string: {text[:160]}",
        details={"version": found.group(1).decode("latin-1")},
        confidence="medium",
    )


@parser("uboot-banner")
def parse_uboot_banner(src: Readable, start: int) -> Match | None:
    found = UBOOT_BANNER.match(src.read(start, 128))
    if not found:
        return None
    return Match(
        size=None,
        description=f"U-Boot version string: {found.group(0).decode('latin-1', 'replace')[:120]}",
        details={"version": found.group(1).decode("latin-1")},
        confidence="medium",
    )


@parser("zimage")
def parse_zimage(src: Readable, start: int) -> Match | None:
    head = src.read(start, 0x30)
    if len(head) < 0x30:
        return None
    for end in ("<", ">"):
        magic, zstart, zend = struct.unpack_from(f"{end}III", head, 0x24)
        if magic == 0x016F2818:
            size = zend - zstart
            return Match(
                size=size if _fits(src, start, size) else None,
                description=f"Linux ARM zImage, {'little' if end == '<' else 'big'}-endian",
                details={"little_endian": end == "<"},
                architecture=arch_label("ARM", end == "<"),
            )
    return None


def generic(src: Readable, start: int) -> Match | None:
    """Fallback for custom signatures that name no parser: the magic match is all the evidence."""
    return Match(size=None, description="", confidence="low")
