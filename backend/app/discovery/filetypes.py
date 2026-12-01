"""File artifact types (spec section 13), from leading bytes, the name and any signature at offset 0."""

from __future__ import annotations

from pathlib import PurePosixPath

from app.discovery.signatures import Hit

TEXT = "TEXT"
BINARY = "BINARY"
ELF = "ELF"
PE = "PE"
MACHO = "MACH-O"
ARCHIVE = "ARCHIVE"
FILESYSTEM = "FILESYSTEM"
IMAGE = "IMAGE"
AUDIO = "AUDIO"
VIDEO = "VIDEO"
DATABASE = "DATABASE"
CONFIGURATION = "CONFIGURATION"
SCRIPT = "SCRIPT"
CERTIFICATE = "CERTIFICATE"
KEY = "KEY"
SYMLINK = "SYMLINK"
DIRECTORY = "DIRECTORY"
FIRMWARE = "FIRMWARE"
COMPRESSED = "COMPRESSED"
DEVICE = "DEVICE"

ALL_TYPES = [
    TEXT, BINARY, ELF, PE, MACHO, ARCHIVE, FILESYSTEM, IMAGE, AUDIO, VIDEO, DATABASE,
    CONFIGURATION, SCRIPT, CERTIFICATE, KEY, SYMLINK, DIRECTORY, FIRMWARE, COMPRESSED, DEVICE,
]  # fmt: skip

_CATEGORY_TYPES = {
    "filesystem": FILESYSTEM,
    "archive": ARCHIVE,
    "compressed": COMPRESSED,
    "bootloader": FIRMWARE,
    "kernel": FIRMWARE,
    "firmware-header": FIRMWARE,
    "device-tree": FIRMWARE,
}

_MAGIC_TYPES: list[tuple[bytes, str]] = [
    (b"\x89PNG\r\n\x1a\n", IMAGE),
    (b"\xff\xd8\xff", IMAGE),
    (b"GIF87a", IMAGE),
    (b"GIF89a", IMAGE),
    (b"BM", IMAGE),
    (b"\x00\x00\x01\x00", IMAGE),  # .ico
    (b"ID3", AUDIO),
    (b"OggS", AUDIO),
    (b"fLaC", AUDIO),
    (b"\x1aE\xdf\xa3", VIDEO),
    (b"SQLite format 3\x00", DATABASE),
    (b"-----BEGIN CERTIFICATE", CERTIFICATE),
    (b"-----BEGIN TRUSTED CERTIFICATE", CERTIFICATE),
    (b"-----BEGIN PRIVATE KEY", KEY),
    (b"-----BEGIN RSA PRIVATE KEY", KEY),
    (b"-----BEGIN EC PRIVATE KEY", KEY),
    (b"-----BEGIN DSA PRIVATE KEY", KEY),
    (b"-----BEGIN OPENSSH PRIVATE KEY", KEY),
    (b"-----BEGIN ENCRYPTED PRIVATE KEY", KEY),
    (b"-----BEGIN PUBLIC KEY", KEY),
    (b"-----BEGIN RSA PUBLIC KEY", KEY),
    (b"ssh-rsa ", KEY),
    (b"ssh-ed25519 ", KEY),
    (b"#!", SCRIPT),
]

_EXT_TYPES = {
    **dict.fromkeys(["png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp"], IMAGE),
    **dict.fromkeys(["mp3", "wav", "ogg", "flac", "aac"], AUDIO),
    **dict.fromkeys(["mp4", "mkv", "avi", "mov", "webm"], VIDEO),
    **dict.fromkeys(["db", "sqlite", "sqlite3"], DATABASE),
    **dict.fromkeys(["conf", "cfg", "ini", "config", "json", "xml", "yaml", "yml", "properties", "toml"], CONFIGURATION),
    **dict.fromkeys(["sh", "ash", "bash", "py", "pl", "lua", "php", "js", "cgi", "asp", "rb", "tcl"], SCRIPT),
    **dict.fromkeys(["pem", "crt", "cer", "der"], CERTIFICATE),
    **dict.fromkeys(["key", "pub"], KEY),
    **dict.fromkeys(["tar", "zip", "cpio", "7z", "rar", "ipk", "deb"], ARCHIVE),
    **dict.fromkeys(["gz", "xz", "bz2", "lzma", "lz4", "zst", "z"], COMPRESSED),
}

_CONFIG_DIRS = ("etc",)


def looks_like_text(head: bytes) -> bool:
    if not head:
        return False
    sample = head[:4096]
    if b"\0" in sample:
        return False
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError as exc:
        # A multi-byte character cut off at the end of the sample is still text.
        if exc.start < len(sample) - 4:
            return False
    controls = sum(1 for b in sample if b < 0x20 and b not in (9, 10, 12, 13, 27))
    return controls <= len(sample) // 100


def classify(head: bytes, name: str, virtual_path: str | None, hit: Hit | None) -> str:
    """Best guess at the section 13 type. Content wins over the file name."""
    if hit is not None:
        if hit.signature.category == "executable":
            return {"elf": ELF, "pe": PE}.get(hit.signature.name, MACHO if hit.signature.name.startswith("macho") else BINARY)
        if hit.signature.category in _CATEGORY_TYPES:
            return _CATEGORY_TYPES[hit.signature.category]
    for magic, kind in _MAGIC_TYPES:
        if head.startswith(magic):
            if kind == IMAGE and magic == b"BM" and len(head) > 14 and head[6:10] != b"\0\0\0\0":
                continue  # "BM" alone is too weak
            if kind == IMAGE and magic == b"\x00\x00\x01\x00" and not name.lower().endswith(".ico"):
                continue
            return kind
    if head.startswith(b"RIFF") and head[8:12] == b"WAVE":
        return AUDIO
    if head.startswith(b"RIFF") and head[8:12] == b"AVI ":
        return VIDEO
    if head[4:8] == b"ftyp":
        return VIDEO
    ext = PurePosixPath(name).suffix.lower().lstrip(".")
    text = looks_like_text(head)
    by_ext = _EXT_TYPES.get(ext)
    if text:
        if by_ext in (CONFIGURATION, SCRIPT, CERTIFICATE, KEY):
            return by_ext
        parts = PurePosixPath(virtual_path or "").parts
        if len(parts) > 1 and parts[1] in _CONFIG_DIRS:
            return CONFIGURATION
        return TEXT
    if by_ext in (IMAGE, AUDIO, VIDEO, DATABASE, CERTIFICATE):
        return by_ext
    return BINARY
