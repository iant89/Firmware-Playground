"""Code analysis with Capstone (spec section 15): functions, basic blocks, symbols and cross-references.

Runs inside the sandboxed analysis worker, like every other analyzer. The input
is treated as hostile: every read is bounds-checked against the file, every
loop has a budget, and nothing from the file decides where anything is written.

How it works
------------
1. Load a memory map. For ELF files: the executable sections (or executable
   segments when the section table is missing), the symbol tables, relocations
   and dynamic entries, read with pyelftools. For raw images: the whole file at
   a base address, with the architecture given or detected.
2. Seed functions from the entry point, function symbols, init/fini arrays and
   (for raw images) the base address.
3. Recursive descent per function. Each basic block is decoded until a branch,
   return or undecodable byte. Direct call targets become new functions. A small
   per-block constant tracker resolves addresses built in registers
   (MIPS lui/addiu and $gp-relative GOT loads, ARM literal pools and
   `add rN, pc`, AArch64 adrp/add, x86 RIP-relative operands, PowerPC lis/addi,
   RISC-V auipc/addi), which yields calls through the GOT, PLT stubs and
   references to strings and data.
4. Name things: symbols first, then PLT/GOT slots from relocations
   (`printf@plt`, `printf@got`), then `sub_<address>`.

Addresses are integers in the result; the API turns them into hex strings
because JavaScript numbers cannot hold every 64-bit value.

`disassemble_window` is the second entry point: it decodes a bounded byte
range for the listing view, so the API never runs Capstone on firmware bytes
in its own process.
"""

from __future__ import annotations

import bisect
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

MAX_FILE_BYTES = 256 << 20
MAX_FUNCTIONS = 50_000
MAX_INSTRUCTIONS = 2_000_000
MAX_FUNCTION_INSTRUCTIONS = 100_000
MAX_BLOCK_BYTES = 16 << 10
MAX_XREFS = 1_000_000
MAX_SYMBOLS = 100_000
MAX_STRINGS = 50_000
MAX_STRING = 200
MAX_NAME = 256
TIME_BUDGET_S = 100.0
WINDOW_MAX_INSTRUCTIONS = 4000
WINDOW_MAX_BYTES = 64 << 10

START_MAIN = frozenset({"__libc_start_main", "__uClibc_main", "__uClibc_start_main"})
NORETURN = frozenset(
    {"exit", "_exit", "_Exit", "abort", "__stack_chk_fail", "__assert_fail", "__chk_fail", "__fortify_fail", "longjmp",
     "siglongjmp", "pthread_exit", "__libc_start_main", "err", "errx", "verr", "verrx", "panic", "__cxa_throw", "__cxa_rethrow",
     "_Unwind_Resume", "__builtin_unreachable", "__tls_get_addr_fail"}
)  # fmt: skip


# --- Architectures ---------------------------------------------------------------------


@dataclass(frozen=True)
class ArchSpec:
    key: str
    label: str
    family: str  # arm | arm64 | mips | x86 | ppc | riscv | sh | sparc
    bits: int
    little: bool
    align: int
    ghidra: str  # Ghidra language id, for raw images

    def cs(self, thumb: bool = False) -> tuple[int, int]:
        import capstone as cs

        endian = cs.CS_MODE_LITTLE_ENDIAN if self.little else cs.CS_MODE_BIG_ENDIAN
        f = self.family
        if f == "arm":
            return cs.CS_ARCH_ARM, (cs.CS_MODE_THUMB if thumb else cs.CS_MODE_ARM) | endian
        if f == "arm64":
            return cs.CS_ARCH_ARM64, endian
        if f == "mips":
            return cs.CS_ARCH_MIPS, (cs.CS_MODE_MIPS64 if self.bits == 64 else cs.CS_MODE_MIPS32) | endian
        if f == "x86":
            return cs.CS_ARCH_X86, cs.CS_MODE_64 if self.bits == 64 else cs.CS_MODE_32
        if f == "ppc":
            return cs.CS_ARCH_PPC, (cs.CS_MODE_64 if self.bits == 64 else cs.CS_MODE_32) | endian
        if f == "riscv":
            return cs.CS_ARCH_RISCV, (cs.CS_MODE_RISCV64 if self.bits == 64 else cs.CS_MODE_RISCV32) | cs.CS_MODE_RISCVC
        if f == "sh":
            return cs.CS_ARCH_SH, cs.CS_MODE_SH4 | endian
        if f == "sparc":
            return cs.CS_ARCH_SPARC, (cs.CS_MODE_V9 if self.bits == 64 else 0) | cs.CS_MODE_BIG_ENDIAN
        raise ValueError(f"no disassembler for {self.key}")


ARCHES: dict[str, ArchSpec] = {
    a.key: a
    for a in [
        ArchSpec("arm-le", "ARM (little-endian)", "arm", 32, True, 2, "ARM:LE:32:v8"),
        ArchSpec("arm-be", "ARM (big-endian)", "arm", 32, False, 2, "ARM:BE:32:v8"),
        ArchSpec("thumb-le", "ARM Thumb (little-endian)", "arm", 32, True, 2, "ARM:LE:32:v8T"),
        ArchSpec("arm64", "AArch64", "arm64", 64, True, 4, "AARCH64:LE:64:v8A"),
        ArchSpec("mips32-be", "MIPS (big-endian)", "mips", 32, False, 4, "MIPS:BE:32:default"),
        ArchSpec("mips32-le", "MIPS (little-endian)", "mips", 32, True, 4, "MIPS:LE:32:default"),
        ArchSpec("mips64-be", "MIPS64 (big-endian)", "mips", 64, False, 4, "MIPS:BE:64:default"),
        ArchSpec("mips64-le", "MIPS64 (little-endian)", "mips", 64, True, 4, "MIPS:LE:64:default"),
        ArchSpec("x86", "x86", "x86", 32, True, 1, "x86:LE:32:default"),
        ArchSpec("x86-64", "x86-64", "x86", 64, True, 1, "x86:LE:64:default"),
        ArchSpec("ppc32-be", "PowerPC (big-endian)", "ppc", 32, False, 4, "PowerPC:BE:32:default"),
        ArchSpec("ppc64-be", "PowerPC64 (big-endian)", "ppc", 64, False, 4, "PowerPC:BE:64:default"),
        ArchSpec("ppc64-le", "PowerPC64 (little-endian)", "ppc", 64, True, 4, "PowerPC:LE:64:default"),
        ArchSpec("riscv32", "RISC-V 32", "riscv", 32, True, 2, "RISCV:LE:32:RV32GC"),
        ArchSpec("riscv64", "RISC-V 64", "riscv", 64, True, 2, "RISCV:LE:64:RV64GC"),
        ArchSpec("sh-le", "SuperH (little-endian)", "sh", 32, True, 2, "SuperH4:LE:32:default"),
        ArchSpec("sh-be", "SuperH (big-endian)", "sh", 32, False, 2, "SuperH4:BE:32:default"),
        ArchSpec("sparc", "SPARC", "sparc", 32, False, 4, "sparc:BE:32:default"),
        ArchSpec("sparc64", "SPARC64", "sparc", 64, False, 4, "sparc:BE:64:default"),
    ]
}
ARCH_CHOICES = ("auto", *ARCHES)

# ELF e_machine -> family
ELF_MACHINES = {40: "arm", 183: "arm64", 8: "mips", 10: "mips", 3: "x86", 62: "x86", 20: "ppc", 21: "ppc", 243: "riscv", 42: "sh", 2: "sparc", 18: "sparc", 43: "sparc"}  # fmt: skip

# Labels from app.analysis.architecture -> arch keys, for raw images with arch=auto.
DETECTED = {
    "ARM LE": "arm-le", "ARM BE": "arm-be", "ARM Thumb": "thumb-le", "AArch64": "arm64", "MIPS BE": "mips32-be", "MIPS LE": "mips32-le",
    "MIPS64 BE": "mips64-be", "MIPS64 LE": "mips64-le", "x86": "x86", "x86-64": "x86-64", "PowerPC BE": "ppc32-be", "PowerPC": "ppc32-be",
    "PowerPC64 BE": "ppc64-be", "PowerPC64 LE": "ppc64-le", "RISC-V": "riscv32", "RISC-V 64": "riscv64", "SuperH LE": "sh-le", "SuperH BE": "sh-be",
    "SuperH": "sh-le", "SPARC": "sparc",
}  # fmt: skip


def elf_arch(machine: int, bits: int, little: bool) -> ArchSpec | None:
    family = ELF_MACHINES.get(machine)
    if family is None:
        return None
    for spec in ARCHES.values():
        if spec.family != family or spec.key == "thumb-le":
            continue
        if family in ("x86", "mips", "ppc", "riscv", "sparc") and spec.bits != bits:
            continue
        if family in ("arm", "mips", "ppc", "sh") and spec.little != little:
            continue
        return spec
    return None


_CS_CACHE: dict[tuple[int, int], Any] = {}


def disassembler(spec: ArchSpec, thumb: bool = False) -> Any:
    import capstone as cs

    key = spec.cs(thumb)
    md = _CS_CACHE.get(key)
    if md is None:
        md = cs.Cs(*key)
        md.detail = True
        md.skipdata = False
        _CS_CACHE[key] = md
    return md


# --- Memory image ----------------------------------------------------------------------


@dataclass
class Region:
    name: str
    start: int
    end: int
    offset: int
    executable: bool


@dataclass
class Image:
    spec: ArchSpec
    data: bytes
    regions: list[Region]
    format: str
    entry: int | None = None
    entry_thumb: bool = False
    image_base: int = 0
    symbols: list[dict[str, Any]] = field(default_factory=list)
    slots: dict[int, str] = field(default_factory=dict)  # GOT/PLT slot address -> imported symbol name
    slot_kind: dict[int, str] = field(default_factory=dict)  # slot -> "import" | "local"
    relocated: set[int] = field(default_factory=set)  # addresses the loader writes a pointer to
    gp: int | None = None
    seeds: list[tuple[int, bool, str]] = field(default_factory=list)  # (address, thumb, source)
    names: dict[int, str] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    _starts: list[int] = field(default_factory=list)

    def finish(self) -> None:
        self.regions.sort(key=lambda r: r.start)
        self._starts = [r.start for r in self.regions]

    def region(self, address: int) -> Region | None:
        i = bisect.bisect_right(self._starts, address) - 1
        if i >= 0:
            r = self.regions[i]
            if r.start <= address < r.end:
                return r
        # Regions can overlap (sections inside segments); fall back to a scan.
        for r in self.regions:
            if r.start <= address < r.end:
                return r
        return None

    def is_code(self, address: int) -> bool:
        r = self.region(address)
        return r is not None and r.executable

    def read(self, address: int, size: int) -> bytes:
        r = self.region(address)
        if r is None or size <= 0:
            return b""
        size = min(size, r.end - address)
        off = r.offset + (address - r.start)
        if off < 0 or off >= len(self.data):
            return b""
        return self.data[off : off + size]

    def word(self, address: int, size: int) -> int | None:
        raw = self.read(address, size)
        if len(raw) != size:
            return None
        return int.from_bytes(raw, "little" if self.spec.little else "big")

    def holds_pointer(self, slot: int) -> bool:
        """Is the word at `slot` an address (relocated, or the image is linked at a fixed non-zero base)?"""
        if self.slot_kind.get(slot) == "import":
            return False  # holds the lazy-binding stub address until the loader fills it in
        return slot in self.relocated or self.image_base >= 0x10000

    def cstring(self, address: int) -> str | None:
        raw = self.read(address, MAX_STRING + 1)
        end = raw.find(b"\0")
        if end < 0:
            end = len(raw)
        raw = raw[:end]
        if len(raw) < 3:
            return None
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            return None
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\t\r\n")
        if printable < len(text) or not any(ch.isalnum() for ch in text):
            return None
        return text[:MAX_STRING]


def _clip(text: str | None) -> str:
    return (text or "")[:MAX_NAME]


def load_elf(path: Path, data: bytes) -> Image:
    import io

    from elftools.elf.dynamic import DynamicSection
    from elftools.elf.elffile import ELFFile
    from elftools.elf.relocation import RelocationSection
    from elftools.elf.sections import SymbolTableSection

    elf = ELFFile(io.BytesIO(data))
    header = elf.header
    machine = header["e_machine"]
    machine_id = machine if isinstance(machine, int) else _EM.get(str(machine), -1)
    spec = elf_arch(machine_id, elf.elfclass, elf.little_endian)
    if spec is None:
        raise ValueError(f"no disassembler for ELF machine {machine}")
    flags = header["e_flags"]
    if spec.family == "arm" and not elf.little_endian and flags & 0x800000:
        # BE8: data is big-endian but instructions are little-endian.
        spec = ARCHES["arm-le"]
    image = Image(spec=spec, data=data, regions=[], format="elf")

    sections = []
    for i in range(min(elf.num_sections(), 4096)):
        try:
            sections.append(elf.get_section(i))
        except Exception:
            continue
    for s in sections:
        try:
            if s["sh_type"] == "SHT_NOBITS" or not s["sh_addr"] or not s["sh_size"] or not (s["sh_flags"] & 0x2):
                continue
            if s["sh_offset"] + s["sh_size"] > len(data):
                image.warnings.append(f"section {s.name} runs past the end of the file")
                continue
            image.regions.append(Region(_clip(s.name) or f"section{len(image.regions)}", s["sh_addr"], s["sh_addr"] + s["sh_size"], s["sh_offset"], bool(s["sh_flags"] & 0x4)))
        except Exception:
            continue
    if not any(r.executable for r in image.regions):
        # No usable section table (stripped or damaged): fall back to PT_LOAD segments.
        image.regions = []
        for n, seg in enumerate(elf.iter_segments()):
            if seg["p_type"] != "PT_LOAD" or not seg["p_filesz"]:
                continue
            size = min(seg["p_filesz"], max(len(data) - seg["p_offset"], 0))
            if size <= 0:
                continue
            image.regions.append(Region(f"LOAD{n}", seg["p_vaddr"], seg["p_vaddr"] + size, seg["p_offset"], bool(seg["p_flags"] & 1)))
        if image.regions:
            image.warnings.append("No section table; using program segments.")
    loads = [seg["p_vaddr"] for seg in elf.iter_segments() if seg["p_type"] == "PT_LOAD"]
    image.image_base = min(loads) if loads else 0
    image.finish()

    entry = header["e_entry"]
    if entry:
        thumb = spec.family == "arm" and bool(entry & 1)
        image.entry, image.entry_thumb = entry & ~1 if spec.family == "arm" else entry, thumb
        image.seeds.append((image.entry, thumb, "entry"))

    # Symbols.
    seen: set[tuple[str, int]] = set()
    dynsyms: list[Any] = []
    for s in sections:
        if not isinstance(s, SymbolTableSection):
            continue
        source = "dynsym" if s.name == ".dynsym" else "symtab"
        for n, sym in enumerate(s.iter_symbols()):
            if n >= MAX_SYMBOLS:
                image.warnings.append(f"{s.name}: only the first {MAX_SYMBOLS} symbols were read")
                break
            if source == "dynsym":
                dynsyms.append(sym)
            name = _clip(sym.name)
            info = sym["st_info"]
            stype = str(info["type"]).removeprefix("STT_")
            if not name or name.startswith("$") or stype in ("SECTION", "FILE"):
                continue
            value = sym["st_value"]
            shndx = sym["st_shndx"]
            undefined = shndx == "SHN_UNDEF"
            thumb = False
            if spec.family == "arm" and stype == "FUNC" and value & 1:
                value, thumb = value & ~1, True
            if (name, value) in seen:
                continue
            seen.add((name, value))
            section = None
            if isinstance(shndx, int) and shndx < len(sections):
                section = _clip(sections[shndx].name)
            image.symbols.append(
                {"name": name, "address": value if not undefined else None, "size": sym["st_size"], "type": stype,
                 "binding": str(info["bind"]).removeprefix("STB_"), "section": section or (str(shndx).removeprefix("SHN_") if not isinstance(shndx, int) else None),
                 "source": source, "undefined": undefined, "thumb": thumb}  # fmt: skip
            )
            if not undefined and value:
                if stype == "FUNC" and image.is_code(value):
                    image.seeds.append((value, thumb, source))
                    image.names.setdefault(value, name)
                elif stype in ("OBJECT", "NOTYPE", "TLS", "FUNC") and (value not in image.names or source == "symtab"):
                    image.names.setdefault(value, name)

    # Relocated slots (PLT/GOT): slot address -> symbol name.
    for s in sections:
        if not isinstance(s, RelocationSection):
            continue
        try:
            symtab = elf.get_section(s["sh_link"]) if s["sh_link"] else None
        except Exception:
            symtab = None
        if not isinstance(symtab, SymbolTableSection):
            for n, rel in enumerate(s.iter_relocations()):
                if n >= MAX_SYMBOLS:
                    break
                image.relocated.add(rel["r_offset"])
            continue
        for n, rel in enumerate(s.iter_relocations()):
            if n >= MAX_SYMBOLS:
                break
            image.relocated.add(rel["r_offset"])
            idx = rel["r_info_sym"]
            if not idx:
                continue
            try:
                sym = symtab.get_symbol(idx)
            except Exception:
                continue
            name = _clip(sym.name)
            if name:
                image.slots.setdefault(rel["r_offset"], name)
                image.slot_kind.setdefault(rel["r_offset"], "import" if sym["st_shndx"] == "SHN_UNDEF" else "local")

    # Dynamic entries: MIPS GOT layout, init/fini arrays.
    dyn: dict[str, int] = {}
    for s in sections:
        if isinstance(s, DynamicSection):
            for n, tag in enumerate(s.iter_tags()):
                if n > 4096:
                    break
                dyn.setdefault(str(tag.entry.d_tag), tag.entry.d_val)
    if spec.family == "mips":
        got = dyn.get("DT_PLTGOT")
        if got is None:
            got_sec = next((s for s in sections if s.name == ".got"), None)
            got = got_sec["sh_addr"] if got_sec is not None else None
        gp_sym = next((sym["address"] for sym in image.symbols if sym["name"] == "_gp" and sym["address"]), None)
        image.gp = gp_sym if gp_sym else (got + 0x7FF0 if got is not None else None)
        local = dyn.get("DT_MIPS_LOCAL_GOTNO")
        gotsym = dyn.get("DT_MIPS_GOTSYM")
        if got is not None and local is not None and gotsym is not None and dynsyms:
            word = spec.bits // 8
            for i, sym in enumerate(dynsyms[gotsym:]):
                if i > MAX_SYMBOLS:
                    break
                slot = got + (local + i) * word
                if sym.name:
                    image.slots.setdefault(slot, _clip(sym.name))
                    image.slot_kind.setdefault(slot, "import" if sym["st_shndx"] == "SHN_UNDEF" else "local")
    for array in (".init_array", ".fini_array", ".ctors", ".dtors"):
        sec = next((s for s in sections if s.name == array), None)
        if sec is None or sec["sh_type"] == "SHT_NOBITS":
            continue
        word = spec.bits // 8
        raw = data[sec["sh_offset"] : sec["sh_offset"] + min(sec["sh_size"], 4096)]
        for i in range(0, len(raw) - word + 1, word):
            value = int.from_bytes(raw[i : i + word], "little" if spec.little else "big")
            if spec.family == "arm":
                thumb, value = bool(value & 1), value & ~1
            else:
                thumb = False
            if value and image.is_code(value):
                image.seeds.append((value, thumb, array.lstrip(".").replace("_", "-")))
    return image


_EM = {"EM_ARM": 40, "EM_AARCH64": 183, "EM_MIPS": 8, "EM_MIPS_RS3_LE": 10, "EM_386": 3, "EM_X86_64": 62, "EM_PPC": 20, "EM_PPC64": 21,
       "EM_RISCV": 243, "EM_SH": 42, "EM_SPARC": 2, "EM_SPARC32PLUS": 18, "EM_SPARCV9": 43}  # fmt: skip


def load_raw(data: bytes, arch: str, base: int) -> Image:
    if arch == "auto":
        from app.analysis.architecture import detect

        found = detect(data[:64], data[: 1 << 20])
        label = found.get("architecture")
        key = DETECTED.get(label or "")
        if key is None:
            raise ValueError(f"could not tell the architecture ({label or 'no recognisable code'}); choose one and run again")
        arch = key
    spec = ARCHES.get(arch)
    if spec is None:
        raise ValueError(f"unknown architecture {arch!r}")
    thumb = arch == "thumb-le"
    if thumb:
        spec = ARCHES["arm-le"]
    image = Image(spec=spec, data=data, regions=[Region("image", base, base + len(data), 0, True)], format="raw", image_base=base)
    image.finish()
    image.entry, image.entry_thumb = base, thumb
    image.seeds.append((base, thumb, "entry"))
    if spec.family == "arm" and not thumb and len(data) >= 32:
        # ARM exception vector table: eight branch/ldr instructions at the base. Follow its branches too.
        image.warnings.append("Raw ARM image: seeded from the base address; set base_address to the load address for correct references.")
    return image


# --- Instruction semantics ---------------------------------------------------------------

CALL, JUMP, CJUMP, RET, IJUMP, ICALL = "call", "jump", "cjump", "ret", "ijump", "icall"


def _ops(insn: Any) -> list[Any]:
    try:
        return list(insn.operands)
    except Exception:
        return []


def _imm_type(family: str) -> int:
    import capstone as cs

    return {
        "arm": cs.arm.ARM_OP_IMM,
        "arm64": cs.arm64.ARM64_OP_IMM,
        "mips": cs.mips.MIPS_OP_IMM,
        "x86": cs.x86.X86_OP_IMM,
        "ppc": cs.ppc.PPC_OP_IMM,
        "riscv": cs.riscv.RISCV_OP_IMM,
        "sh": cs.sh.SH_OP_IMM,
        "sparc": cs.sparc.SPARC_OP_IMM,
    }[family]


def _reg_type(family: str) -> int:
    import capstone as cs

    return {
        "arm": cs.arm.ARM_OP_REG,
        "arm64": cs.arm64.ARM64_OP_REG,
        "mips": cs.mips.MIPS_OP_REG,
        "x86": cs.x86.X86_OP_REG,
        "ppc": cs.ppc.PPC_OP_REG,
        "riscv": cs.riscv.RISCV_OP_REG,
        "sh": cs.sh.SH_OP_REG,
        "sparc": cs.sparc.SPARC_OP_REG,
    }[family]


def _mem_type(family: str) -> int:
    import capstone as cs

    return {
        "arm": cs.arm.ARM_OP_MEM,
        "arm64": cs.arm64.ARM64_OP_MEM,
        "mips": cs.mips.MIPS_OP_MEM,
        "x86": cs.x86.X86_OP_MEM,
        "ppc": cs.ppc.PPC_OP_MEM,
        "riscv": cs.riscv.RISCV_OP_MEM,
        "sh": cs.sh.SH_OP_MEM,
        "sparc": cs.sparc.SPARC_OP_MEM,
    }[family]


STORES = {
    "mips": frozenset({"sb", "sh", "sw", "sd", "swl", "swr", "sdl", "sdr", "sc", "scd", "swc1", "sdc1", "swc2", "sdc2", "swxc1", "sdxc1", "teq", "tne", "tge", "tlt"}),
    "riscv": frozenset({"sb", "sh", "sw", "sd", "c.sw", "c.sd", "c.swsp", "c.sdsp", "fsw", "fsd", "c.fsw", "c.fsd", "c.fswsp", "c.fsdsp"}),
}
STORE_PREFIXES = {"ppc": ("st", "cmp", "tw", "td", "dcb", "icb"), "sparc": ("st", "cmp"), "sh": ("mov.", "cmp", "tst")}


class Semantics:
    """Classifies instructions and tracks constant register values inside one basic block."""

    def __init__(self, spec: ArchSpec) -> None:
        import capstone as cs

        self.spec = spec
        self.family = spec.family
        self.IMM, self.REG, self.MEM = _imm_type(spec.family), _reg_type(spec.family), _mem_type(spec.family)
        self.G_JUMP, self.G_CALL, self.G_RET, self.G_IRET = cs.CS_GRP_JUMP, cs.CS_GRP_CALL, cs.CS_GRP_RET, cs.CS_GRP_IRET
        self.mask = (1 << spec.bits) - 1
        self.word = spec.bits // 8

    # -- classification -------------------------------------------------------------

    def classify(self, insn: Any) -> tuple[str | None, int | None]:
        """(kind, direct target). Kind is one of call, jump, cjump, ret, ijump, icall or None."""
        f = self.family
        mn = insn.mnemonic
        groups = set(insn.groups)
        ops = _ops(insn)
        target = None
        for op in reversed(ops):
            if op.type == self.IMM:
                target = op.imm & self.mask
                break

        if f == "arm":
            if mn.startswith(("bx", "blx")) and ops and ops[0].type == self.REG:
                reg = insn.reg_name(ops[0].reg)
                if mn.startswith("bx") and reg == "lr":
                    return RET, None
                return (ICALL if mn.startswith("blx") else IJUMP), None
            writes_pc = False
            for op in ops:
                if op.type == self.REG and insn.reg_name(op.reg) == "pc" and op.access & 2:
                    writes_pc = True
            if mn.startswith(("pop", "ldm")) and any(op.type == self.REG and insn.reg_name(op.reg) == "pc" for op in ops):
                return RET, None
            if mn.startswith(("ldr", "mov", "add", "sub")) and ops and ops[0].type == self.REG and insn.reg_name(ops[0].reg) == "pc":
                if mn.startswith("mov") and len(ops) > 1 and ops[1].type == self.REG and insn.reg_name(ops[1].reg) == "lr":
                    return RET, None
                return IJUMP, None
            if writes_pc and self.G_JUMP not in groups and self.G_CALL not in groups:
                return IJUMP, None
            if self.G_CALL in groups:
                return CALL, target
            if self.G_JUMP in groups:
                if target is None:
                    return IJUMP, None
                cond = insn.cc not in (0, 15) or mn.startswith(("cbz", "cbnz"))  # ARM_CC_INVALID=0, ARM_CC_AL=15
                return (CJUMP if cond else JUMP), target
            return None, None

        if f == "mips":
            if mn in ("jr", "jr.hb", "jrc") and ops and insn.reg_name(ops[0].reg) == "ra":
                return RET, None
            if mn in ("jalr", "jalr.hb", "jalrc", "jialc"):
                return ICALL, None
            if mn in ("jr", "jr.hb", "jrc", "jic"):
                return IJUMP, None
            if mn in ("jal", "bal", "jalx", "balc", "bgezal", "bltzal", "bgezall", "bltzall"):
                return CALL, target
            if mn in ("j", "b", "bc"):
                return JUMP, target
            if self.G_JUMP in groups and target is not None:
                return CJUMP, target
            if mn in ("eret", "deret"):
                return RET, None
            return None, None

        if f == "x86":
            if self.G_RET in groups or self.G_IRET in groups:
                return RET, None
            if self.G_CALL in groups:
                return (CALL, target) if target is not None and ops and ops[0].type == self.IMM else (ICALL, None)
            if self.G_JUMP in groups:
                if not (ops and ops[0].type == self.IMM):
                    return IJUMP, None
                return (JUMP if mn == "jmp" else CJUMP), target
            if mn in ("hlt", "ud2"):
                return RET, None
            return None, None

        if f == "arm64":
            if mn in ("ret", "retaa", "retab", "eret"):
                return RET, None
            if mn in ("br", "braa", "brab", "braaz", "brabz"):
                return IJUMP, None
            if mn in ("blr", "blraa", "blrab", "blraaz", "blrabz"):
                return ICALL, None
            if mn == "bl":
                return CALL, target
            if mn == "b":
                return JUMP, target
            if mn.startswith(("b.", "cbz", "cbnz", "tbz", "tbnz")):
                return CJUMP, target
            return None, None

        if f == "ppc":
            if mn in ("blr", "blrl", "rfi", "rfid"):
                return (RET, None) if mn != "blrl" else (ICALL, None)
            if mn in ("bctr",):
                return IJUMP, None
            if mn in ("bctrl",):
                return ICALL, None
            if mn in ("bl", "bla"):
                return CALL, target
            if mn in ("b", "ba"):
                return JUMP, target
            if mn.startswith("b") and target is not None and self.G_JUMP in groups:
                return CJUMP, target
            if mn.startswith("b") and mn.endswith("lr"):
                return CJUMP, None  # conditional return
            return None, None

        if f == "riscv":
            if mn in ("ret", "c.jr") and (mn == "ret" or (ops and insn.reg_name(ops[0].reg) == "ra")):
                return RET, None
            if mn in ("jal", "c.jal"):
                rd = insn.reg_name(ops[0].reg) if ops and ops[0].type == self.REG and len(ops) > 1 else "ra"
                if mn == "jal" and rd in ("zero", "x0"):
                    return JUMP, target
                return CALL, target
            if mn in ("j", "c.j"):
                return JUMP, target
            if mn in ("jalr", "c.jalr"):
                if mn == "jalr" and ops and ops[0].type == self.REG and insn.reg_name(ops[0].reg) in ("zero", "x0"):
                    return IJUMP, None
                return ICALL, None
            if mn in ("jr", "c.jr"):
                return IJUMP, None
            if mn.startswith(("b", "c.b")) and target is not None:
                return CJUMP, target
            return None, None

        if f == "sh":
            if mn in ("rts", "rte"):
                return RET, None
            if mn in ("jsr",):
                return ICALL, None
            if mn in ("jmp", "braf"):
                return IJUMP, None
            if mn in ("bsr", "bsrf"):
                return (CALL, target) if mn == "bsr" else (ICALL, None)
            if mn == "bra":
                return JUMP, target
            if mn in ("bt", "bf", "bt/s", "bf/s"):
                return CJUMP, target
            return None, None

        if f == "sparc":
            if mn in ("ret", "retl", "retry", "done", "rett"):
                return RET, None
            if mn == "call":
                return (CALL, target) if target is not None else (ICALL, None)
            if mn in ("jmp", "jmpl"):
                return IJUMP, None
            if mn in ("b", "ba", "ba,a"):
                return JUMP, target
            if mn.startswith(("b", "fb", "cb")) and target is not None:
                return CJUMP, target
            return None, None
        return None, None

    @property
    def delay_slot(self) -> bool:
        return self.family in ("mips", "sparc") or (self.family == "sh")

    def has_delay(self, insn: Any, kind: str | None) -> bool:
        if kind is None:
            return False
        if self.family == "mips":
            return not insn.mnemonic.endswith("c") and insn.mnemonic not in ("jic", "jialc", "bc", "balc")
        if self.family == "sparc":
            return True
        if self.family == "sh":
            return insn.mnemonic in ("rts", "rte", "jsr", "jmp", "braf", "bsr", "bsrf", "bra", "bt/s", "bf/s")
        return False

    # -- constant tracking -----------------------------------------------------------

    def step(self, insn: Any, state: dict[str, int], img: Image, thumb: bool, branch: bool = False) -> tuple[list[int], int | None]:
        """Updates `state` for one instruction. Returns (data addresses referenced, memory slot read for a register value).

        Branches leave the state alone (their link-register write does not matter inside a block), except ARM loads into pc,
        which are how PLT stubs jump through the GOT."""
        f = self.family
        if branch and not (f == "arm" and insn.mnemonic.startswith("ldr")):
            return [], None
        refs: list[int] = []
        ops = _ops(insn)
        mn = insn.mnemonic
        name = insn.reg_name
        mask = self.mask
        slot: int | None = None

        def reg(i: int) -> str | None:
            return name(ops[i].reg) if len(ops) > i and ops[i].type == self.REG else None

        def imm(i: int) -> int | None:
            return ops[i].imm if len(ops) > i and ops[i].type == self.IMM else None

        def kill_writes() -> None:
            try:
                _, written = insn.regs_access()
            except Exception:
                written = []
            for r in written:
                state.pop(name(r), None)
            dest = self.dest_register(insn)
            if dest is not None:
                state.pop(dest, None)

        dst = reg(0)
        if f == "mips":
            if mn == "lui" and dst and imm(1) is not None:
                state[dst] = (imm(1) << 16) & mask
                return refs, None
            if mn in ("addiu", "addi", "daddiu", "ori") and dst and reg(1) in state and imm(2) is not None:
                value = (state[reg(1)] | (imm(2) & 0xFFFF)) if mn == "ori" else (state[reg(1)] + imm(2)) & mask
                state[dst] = value
                refs.append(value)
                return refs, None
            if mn in ("addu", "daddu") and dst and reg(1) in state and reg(2) in state:
                state[dst] = (state[reg(1)] + state[reg(2)]) & mask
                return refs, None
            if mn == "move" and dst and reg(1) in state:
                state[dst] = state[reg(1)]
                return refs, None
            if mn in ("lw", "ld", "lwu") and dst and len(ops) > 1 and ops[1].type == self.MEM:
                base = name(ops[1].mem.base)
                if base in state:
                    address = (state[base] + ops[1].mem.disp) & mask
                    refs.append(address)
                    value = img.word(address, 8 if mn == "ld" else 4)
                    kill_writes()
                    if value is not None:
                        state[dst] = value
                        slot = address
                        if img.holds_pointer(address):
                            refs.append(value)
                    return refs, slot
            if len(ops) > 1 and ops[-1].type == self.MEM and name(ops[-1].mem.base) in state:
                refs.append((state[name(ops[-1].mem.base)] + ops[-1].mem.disp) & mask)
            kill_writes()
            return refs, None

        if f == "arm":
            pc = (insn.address + 4) & ~3 if thumb else insn.address + 8
            if mn.startswith("ldr") and dst and len(ops) > 1 and ops[1].type == self.MEM:
                mem = ops[1].mem
                base = name(mem.base) if mem.base else None
                index = name(mem.index) if mem.index else None
                if (base == "pc" or base in state) and (index is None or (index in state and not getattr(mem, "lshift", 0))):
                    address = ((pc if base == "pc" else state[base]) + (state[index] if index else 0) + mem.disp) & mask
                    refs.append(address)
                    size = 1 if mn.startswith("ldrb") else 2 if mn.startswith("ldrh") else 4
                    value = img.word(address, size) if mn in ("ldr", "ldr.w") else None
                    kill_writes()
                    if value is not None:
                        state[dst] = value
                        slot = address
                        if img.holds_pointer(address):
                            refs.append(value)
                    return refs, slot
            if mn in ("adr", "adr.w") and dst and imm(1) is not None:
                value = (((insn.address + 4) & ~3 if thumb else insn.address + 8) + imm(1)) & mask
                state[dst] = value
                refs.append(value)
                return refs, None
            if mn in ("add", "adds", "add.w", "addw") and dst:
                srcs = [o for o in ops[1:]]
                if len(srcs) == 1 and srcs[0].type == self.REG:  # Thumb two-operand form: add rd, rm
                    a, b = dst, name(srcs[0].reg)
                    va = state.get(a)
                    vb = (insn.address + 4) if b == "pc" else state.get(b)
                    if va is not None and vb is not None:
                        state[dst] = (va + vb) & mask
                        refs.append(state[dst])
                        return refs, None
                elif len(srcs) >= 2:
                    a = srcs[0]
                    va = None
                    if a.type == self.REG:
                        ra = name(a.reg)
                        va = pc if ra == "pc" else state.get(ra)
                    vb = None
                    if srcs[1].type == self.REG:
                        rb = name(srcs[1].reg)
                        vb = pc if rb == "pc" else state.get(rb)
                    elif srcs[1].type == self.IMM:
                        vb = srcs[1].imm
                        if len(srcs) > 2 and srcs[2].type == self.IMM:  # add ip, pc, #0, #12 : rotated immediate
                            rot = srcs[2].imm & 31
                            vb = ((vb >> rot) | (vb << (32 - rot))) & 0xFFFFFFFF
                    if va is not None and vb is not None:
                        state[dst] = (va + vb) & mask
                        refs.append(state[dst])
                        return refs, None
            if mn in ("mov", "movs", "mov.w") and dst and reg(1) in state:
                state[dst] = state[reg(1)]
                return refs, None
            if mn in ("movw", "mov.w", "mov", "movs") and dst and imm(1) is not None:
                state[dst] = imm(1) & mask
                return refs, None
            if mn == "movt" and dst in state and imm(1) is not None:
                state[dst] = ((imm(1) & 0xFFFF) << 16) | (state[dst] & 0xFFFF)
                refs.append(state[dst])
                return refs, None
            for op in ops:
                if op.type == self.MEM and op.mem.index == 0:
                    base = name(op.mem.base) if op.mem.base else None
                    if base in state:
                        refs.append((state[base] + op.mem.disp) & mask)
            kill_writes()
            return refs, None

        if f == "arm64":
            if mn in ("adrp", "adr") and dst and imm(1) is not None:
                state[dst] = imm(1) & mask
                if mn == "adr":
                    refs.append(state[dst])
                return refs, None
            if mn == "add" and dst and reg(1) in state and imm(2) is not None:
                state[dst] = (state[reg(1)] + imm(2)) & mask
                refs.append(state[dst])
                return refs, None
            if mn in ("ldr", "ldrsw") and dst and len(ops) > 1:
                if ops[1].type == self.MEM:
                    base = name(ops[1].mem.base)
                    if base in state and not ops[1].mem.index:
                        address = (state[base] + ops[1].mem.disp) & mask
                        refs.append(address)
                        value = img.word(address, 8 if dst.startswith("x") else 4) if mn == "ldr" else None
                        kill_writes()
                        if value is not None:
                            state[dst] = value
                            slot = address
                            if img.holds_pointer(address):
                                refs.append(value)
                        return refs, slot
                elif ops[1].type == self.IMM:  # literal load
                    address = ops[1].imm & mask
                    refs.append(address)
                    kill_writes()
                    return refs, None
            if mn == "mov" and dst and reg(1) in state:
                state[dst] = state[reg(1)]
                return refs, None
            for op in ops:
                if op.type == self.MEM and name(op.mem.base) in state:
                    refs.append((state[name(op.mem.base)] + op.mem.disp) & mask)
            kill_writes()
            return refs, None

        if f == "x86":
            import capstone as cs

            if mn == "lea" and dst and len(ops) > 1 and ops[1].type == self.MEM and ops[1].mem.base == cs.x86.X86_REG_RIP and ops[1].mem.index == 0:
                value = (insn.address + insn.size + ops[1].mem.disp) & mask
                state[dst] = value
                refs.append(value)
                return refs, None
            for i, op in enumerate(ops):
                if op.type == self.MEM:
                    if op.mem.base == cs.x86.X86_REG_RIP and op.mem.index == 0:
                        address = (insn.address + insn.size + op.mem.disp) & mask
                        refs.append(address)
                        if mn == "mov" and i == 1:
                            slot = address
                    elif op.mem.base == 0 and op.mem.index == 0 and op.mem.disp:
                        refs.append(op.mem.disp & mask)
                        if mn == "mov" and i == 1:
                            slot = op.mem.disp & mask
                elif op.type == self.IMM and mn in ("mov", "push", "lea", "movabs", "cmp") and op.imm > 0x1000:
                    refs.append(op.imm & mask)
            kill_writes()
            return refs, slot

        if f == "ppc":
            if mn == "lis" and dst and imm(1) is not None:
                state[dst] = (imm(1) << 16) & mask
                return refs, None
            if mn in ("addi", "ori", "la") and dst and reg(1) in state and imm(2) is not None:
                state[dst] = (state[reg(1)] | (imm(2) & 0xFFFF)) if mn == "ori" else (state[reg(1)] + imm(2)) & mask
                refs.append(state[dst])
                return refs, None
            for op in ops:
                if op.type == self.MEM and name(op.mem.base) in state:
                    refs.append((state[name(op.mem.base)] + op.mem.disp) & mask)
            kill_writes()
            return refs, None

        if f == "riscv":
            if mn in ("auipc",) and dst and imm(1) is not None:
                state[dst] = (insn.address + (imm(1) << 12)) & mask
                return refs, None
            if mn in ("lui", "c.lui") and dst and imm(1) is not None:
                state[dst] = (imm(1) << 12) & mask
                return refs, None
            if mn in ("addi", "addiw", "c.addi") and dst and imm(-1 if len(ops) == 0 else len(ops) - 1) is not None:
                src = reg(1) if len(ops) > 2 else dst
                if src in state:
                    state[dst] = (state[src] + ops[-1].imm) & mask
                    refs.append(state[dst])
                    return refs, None
            for op in ops:
                if op.type == self.MEM and name(op.mem.base) in state:
                    refs.append((state[name(op.mem.base)] + op.mem.disp) & mask)
            kill_writes()
            return refs, None

        kill_writes()
        return refs, None

    def dest_register(self, insn: Any) -> str | None:
        """The register an instruction writes as its first operand, if any."""
        ops = _ops(insn)
        if not ops or ops[0].type != self.REG:
            return None
        access = getattr(ops[0], "access", None)
        if access is not None:
            return insn.reg_name(ops[0].reg) if access & 2 else None
        # Architectures whose Capstone operands carry no access flags: everything but stores and compares writes operand 0.
        mn = insn.mnemonic
        if mn in STORES.get(self.family, ()) or mn.startswith(STORE_PREFIXES.get(self.family, ("\0",))):
            return None
        return insn.reg_name(ops[0].reg)

    def call_register(self, insn: Any) -> str | None:
        ops = _ops(insn)
        for op in ops:
            if op.type == self.REG:
                return insn.reg_name(op.reg)
        return None


# --- Exploration -------------------------------------------------------------------------


@dataclass
class Block:
    start: int
    end: int
    insns: list[int]
    succs: list[int]
    function: int


@dataclass
class Function:
    address: int
    thumb: bool
    source: str
    name: str | None = None
    blocks: list[int] = field(default_factory=list)
    instructions: int = 0
    kind: str = "function"
    thunk_for: str | None = None
    calls: set[int] = field(default_factory=set)
    error: str | None = None


class Explorer:
    def __init__(self, img: Image, *, max_instructions: int, deadline: float) -> None:
        self.img = img
        self.sem = Semantics(img.spec)
        self.max_instructions = max_instructions
        self.deadline = deadline
        self.functions: dict[int, Function] = {}
        self.blocks: dict[int, Block] = {}
        self.owner: dict[int, int] = {}  # instruction address -> block start
        self.xrefs: dict[tuple[int, int, str], None] = {}
        self.total = 0
        self.truncated: list[str] = []
        self.queue: deque[int] = deque()
        self.pointer_seeds: set[tuple[int, bool]] = set()  # (address, Thumb)
        self.first_args: list[tuple[int, int]] = []  # (call target, code address in the first argument register)

    def add_function(self, address: int, thumb: bool, source: str) -> None:
        if address in self.functions:
            return
        if not self.img.is_code(address):
            return
        if len(self.functions) >= MAX_FUNCTIONS:
            if "functions" not in self.truncated:
                self.truncated.append("functions")
            return
        if self.img.spec.align > 1 and address % (2 if thumb else self.img.spec.align):
            return
        self.functions[address] = Function(address, thumb, source)
        self.queue.append(address)

    def xref(self, src: int, dst: int, kind: str) -> None:
        if len(self.xrefs) < MAX_XREFS:
            self.xrefs[(src, dst, kind)] = None
        elif "xrefs" not in self.truncated:
            self.truncated.append("xrefs")

    def run(self) -> None:
        for address, thumb, source in self.img.seeds:
            self.add_function(address, thumb, source)
        while self.queue:
            if time.monotonic() > self.deadline:
                self.truncated.append("time")
                break
            if self.total >= self.max_instructions:
                self.truncated.append("instructions")
                break
            fn = self.functions[self.queue.popleft()]
            try:
                self.explore(fn)
            except Exception as exc:  # one bad function must not lose the rest
                fn.error = f"{type(exc).__name__}: {exc}"[:200]

    def initial_state(self, fn: Function) -> dict[str, int]:
        state: dict[str, int] = {}
        if self.img.spec.family == "mips":
            state["t9"] = fn.address
            if self.img.gp is not None:
                state["gp"] = self.img.gp
        return state

    def explore(self, fn: Function) -> None:
        img, sem = self.img, self.sem
        md = disassembler(img.spec, fn.thumb)
        work: deque[int] = deque([fn.address])
        seen: set[int] = set()
        invariant: dict[str, int] = {}
        count = 0
        while work:
            start = work.popleft()
            if start in seen:
                continue
            seen.add(start)
            if start in self.owner:
                owner = self.blocks.get(self.owner[start])
                if owner is not None and owner.start != start:
                    self.split(owner, start)
                if start in self.blocks and start not in fn.blocks and self.blocks[start].function == fn.address:
                    fn.blocks.append(start)
                continue
            if not img.is_code(start):
                continue
            if start != fn.address and start in self.functions:
                continue  # another function's entry (a fall-through after an unrecognized noreturn call)
            state = dict(self.initial_state(fn))
            state.update(invariant)
            origins: dict[str, int] = {}  # register -> GOT/PLT slot it was loaded from
            block = Block(start, start, [], [], fn.address)
            self.blocks[start] = block
            fn.blocks.append(start)
            code = img.read(start, MAX_BLOCK_BYTES)
            pending_end: tuple[list[int], bool] | None = None  # successors once the delay slot is decoded
            ended = False
            for insn in md.disasm(code, start):
                if insn.address != start and insn.address != fn.address and insn.address in self.functions:
                    # Ran into the entry of another function: stop without claiming it.
                    ended = True
                    break
                if insn.address != start and insn.address in self.owner:
                    # Ran into another block: fall through to it.
                    if pending_end is None:
                        block.succs.append(insn.address)
                        work.append(insn.address)
                    ended = True
                    break
                block.insns.append(insn.address)
                self.owner[insn.address] = start
                block.end = insn.address + insn.size
                count += 1
                self.total += 1

                kind, target = sem.classify(insn)
                refs, slot = sem.step(insn, state, img, fn.thumb, branch=kind is not None)
                for ref in refs:
                    self.data_ref(insn.address, ref)
                if kind is None:
                    written = sem.dest_register(insn)
                    if written is not None:
                        if slot is not None and slot in img.slots:
                            origins[written] = slot
                        else:
                            origins.pop(written, None)

                if pending_end is not None:
                    succs, _ = pending_end
                    for s in succs:
                        block.succs.append(s)
                        work.append(s)
                    ended = True
                    break

                if kind is None:
                    continue
                succs: list[int] = []
                fallthrough = insn.address + insn.size + (insn.size if sem.has_delay(insn, kind) else 0)
                if kind == CALL and target is not None:
                    target_thumb = fn.thumb
                    if img.spec.family == "arm" and insn.mnemonic.startswith("blx"):
                        target_thumb = not fn.thumb
                    self.xref(insn.address, target, "call")
                    self.add_function(target, target_thumb, "call")
                    fn.calls.add(target)
                    self.note_first_arg(target, state)
                    if self.noreturn(target):
                        succs = []
                    else:
                        succs = [fallthrough]
                elif kind == ICALL:
                    dest = self.resolve_indirect(insn, state, None, origins)
                    if dest is not None:
                        self.xref(insn.address, dest, "call")
                        fn.calls.add(dest)
                        self.note_first_arg(dest, state)
                    succs = [] if dest is not None and self.noreturn(dest) else [fallthrough]
                    if img.spec.family == "mips":
                        state.clear()
                        state.update(self.initial_state(fn))
                        state.update(invariant)
                        state.pop("t9", None)
                elif kind == JUMP and target is not None:
                    if target != fn.address and (target in self.functions or self.foreign(fn, target)):
                        self.xref(insn.address, target, "jump")
                        self.add_function(target, fn.thumb, "tail-call")
                    else:
                        self.xref(insn.address, target, "jump")
                        succs = [target]
                elif kind == CJUMP:
                    if target is not None:
                        self.xref(insn.address, target, "jump")
                        succs = [target, fallthrough]
                    else:
                        succs = [fallthrough]
                elif kind == IJUMP:
                    dest = self.resolve_indirect(insn, state, slot, origins)
                    if dest is not None:
                        self.xref(insn.address, dest, "jump")
                        if len(fn.blocks) == 1 and count <= 6:
                            name = img.slots.get(dest) if dest in img.slots else None
                            if name:
                                fn.kind, fn.thunk_for = "thunk", name
                elif kind == RET:
                    succs = []
                if sem.has_delay(insn, kind):
                    pending_end = (succs, True)
                    continue
                for s in succs:
                    block.succs.append(s)
                    work.append(s)
                ended = True
                break
            if not ended and pending_end is None and block.insns:
                # Decoding stopped: undecodable bytes or the block budget. Continue at the next byte if mapped.
                nxt = block.end
                if block.end - start >= MAX_BLOCK_BYTES and img.is_code(nxt):
                    block.succs.append(nxt)
                    work.append(nxt)
            if not block.insns:
                del self.blocks[start]
                fn.blocks.remove(start)
                if start == fn.address:
                    fn.error = "no decodable instruction at the entry point"
            if start == fn.address and img.spec.family == "mips" and "gp" in state:
                invariant["gp"] = state["gp"]
            if count >= MAX_FUNCTION_INSTRUCTIONS:
                fn.error = f"stopped after {MAX_FUNCTION_INSTRUCTIONS:,} instructions"
                break
            if self.total >= self.max_instructions:
                break
        fn.instructions = count

    def foreign(self, fn: Function, target: int) -> bool:
        """A jump that leaves the function's section (into .plt) or lands on a symbol is a tail call."""
        if target in self.img.names:
            return True
        here, there = self.img.region(fn.address), self.img.region(target)
        return here is not None and there is not None and here is not there

    def split(self, block: Block, at: int) -> None:
        i = block.insns.index(at) if at in block.insns else None
        if i is None or i == 0:
            return
        tail = Block(at, block.end, block.insns[i:], block.succs, block.function)
        block.insns = block.insns[:i]
        block.end = at
        block.succs = [at]
        self.blocks[at] = tail
        for address in tail.insns:
            self.owner[address] = at
        owner_fn = self.functions.get(block.function)
        if owner_fn is not None and at not in owner_fn.blocks:
            owner_fn.blocks.append(at)

    FIRST_ARG: ClassVar[dict[str, str]] = {"arm": "r0", "arm64": "x0", "mips": "a0", "riscv": "a0", "ppc": "r3"}

    def note_first_arg(self, target: int, state: dict[str, int]) -> None:
        reg = self.FIRST_ARG.get(self.img.spec.family) or ("rdi" if self.img.spec.bits == 64 else None)
        value = state.get(reg) if reg else None
        if value is not None and self.img.is_code(value & ~1):
            self.first_args.append((target, value))
            if self.callee_name(target) in START_MAIN:
                # Stripped binaries: main is only reachable as the first argument of the C library's start routine.
                arm = self.img.spec.family == "arm"
                self.add_function(value & ~1 if arm else value, bool(value & 1) if arm else False, "main")

    def callee_name(self, target: int) -> str | None:
        fn = self.functions.get(target)
        if fn is not None and fn.thunk_for:
            return fn.thunk_for
        name = self.img.names.get(target) or self.img.slots.get(target)
        return name.split("@")[0] if name else None

    def noreturn(self, target: int) -> bool:
        name = self.img.names.get(target) or self.img.slots.get(target)
        fn = self.functions.get(target)
        if fn is not None and fn.thunk_for:
            name = fn.thunk_for
        return bool(name) and name.split("@")[0] in NORETURN

    def resolve_indirect(self, insn: Any, state: dict[str, int], slot: int | None, origins: dict[str, int]) -> int | None:
        """Target of an indirect call or jump when the tracker knows it: a GOT slot (import) or a code address."""
        img = self.img
        if slot is not None and slot in img.slots:
            return self._through_slot(slot)
        reg = self.sem.call_register(insn)
        if self.sem.family == "x86":
            import capstone as cs

            for op in _ops(insn):
                if op.type == self.sem.MEM:
                    if op.mem.base == cs.x86.X86_REG_RIP and op.mem.index == 0:
                        address = (insn.address + insn.size + op.mem.disp) & self.sem.mask
                    elif op.mem.base == 0 and op.mem.index == 0:
                        address = op.mem.disp & self.sem.mask
                    else:
                        return None
                    if address in img.slots:
                        return address
                    value = img.word(address, img.spec.bits // 8)
                    return value if value is not None and img.is_code(value) else None
            return None
        if self.sem.family == "arm" and insn.mnemonic.startswith("ldr"):
            return slot if slot is not None else None
        if reg is None:
            return None
        origin = origins.get(reg)
        if origin is not None:
            return self._through_slot(origin)
        value = state.get(reg)
        if value is None:
            return None
        if value in img.slots:
            return value
        if img.spec.family == "arm":
            value &= ~1
        return value if img.is_code(value) else None

    def _through_slot(self, slot: int) -> int:
        """A call through a GOT slot: the import's slot, or the local function the slot already points to."""
        img = self.img
        if img.slot_kind.get(slot) != "import":
            value = img.word(slot, img.spec.bits // 8)
            if value is not None:
                if img.spec.family == "arm":
                    value &= ~1
                if img.is_code(value):
                    return value
        return slot

    def data_ref(self, src: int, address: int) -> None:
        img = self.img
        thumb = False
        if img.spec.family == "arm" and address & 1 and img.is_code(address & ~1):
            address, thumb = address & ~1, True  # a Thumb function pointer
        region = img.region(address)
        if region is None:
            return
        self.xref(src, address, "data")
        if region.executable and img.spec.family != "x86":
            # A code address loaded as data is likely a function pointer (callbacks, main passed to __libc_start_main).
            self.pointer_seeds.add((address, thumb))


# --- Entry points -----------------------------------------------------------------------


def _read_input(path: Path) -> bytes:
    with open(path, "rb") as handle:
        data = handle.read(MAX_FILE_BYTES + 1)
    if len(data) > MAX_FILE_BYTES:
        raise ValueError(f"file is larger than {MAX_FILE_BYTES >> 20} MiB")
    return data


def load_image(path: Path, arch: str = "auto", base_address: int = 0) -> Image:
    data = _read_input(path)
    if data[:4] == b"\x7fELF":
        return load_elf(path, data)
    return load_raw(data, arch, base_address)


def analyze_code(path: Path, *, arch: str = "auto", base_address: int = 0, max_instructions: int = 1_000_000) -> dict[str, Any]:
    started = time.monotonic()
    img = load_image(path, arch, base_address)
    explorer = Explorer(img, max_instructions=min(max_instructions, MAX_INSTRUCTIONS), deadline=started + TIME_BUDGET_S)
    explorer.run()
    # Code pointers found in data become functions too (second pass, bounded).
    extra = sorted((a, t) for a, t in explorer.pointer_seeds if a not in explorer.functions and a not in explorer.owner)
    for address, thumb in extra[:5000]:
        explorer.add_function(address, thumb, "pointer")
    if extra:
        explorer.run()
    return _result(img, explorer, time.monotonic() - started)


def _result(img: Image, ex: Explorer, seconds: float) -> dict[str, Any]:
    names: dict[int, str] = dict(img.names)
    imports = []
    for slot, sym in sorted(img.slots.items()):
        if img.slot_kind.get(slot) == "import":
            imports.append({"name": sym, "slot": slot})
        names.setdefault(slot, f"{sym}@got")
    # glibc and uClibc start code passes main to __libc_start_main / __uClibc_main as the first argument.
    for target, value in ex.first_args:
        if ex.callee_name(target) in START_MAIN:
            address = value & ~1 if img.spec.family == "arm" else value
            if address in ex.functions and address not in names:
                names[address] = "main"
    functions = []
    for address in sorted(ex.functions):
        fn = ex.functions[address]
        if not fn.blocks and fn.error is None:
            continue
        name = names.get(address)
        if name is None and fn.thunk_for:
            name = f"{fn.thunk_for}@plt"
        if name is None:
            name = "entry" if address == img.entry else f"sub_{address:x}"
        names[address] = name
        blocks = sorted((ex.blocks[b] for b in fn.blocks if b in ex.blocks), key=lambda b: b.start)
        end = max((b.end for b in blocks), default=address)
        functions.append(
            {"address": address, "name": name, "end": end, "size": sum(b.end - b.start for b in blocks), "thumb": fn.thumb, "source": fn.source,
             "kind": fn.kind, "thunk_for": fn.thunk_for, "instructions": sum(len(b.insns) for b in blocks),
             "blocks": [[b.start, b.end, sorted(set(b.succs))] for b in blocks], "calls": len(fn.calls), "error": fn.error}  # fmt: skip
        )
    # Cross-references, columnar to keep the result small.
    xs = sorted(ex.xrefs)
    strings: dict[int, str] = {}
    for _, dst, kind in xs:
        if kind == "data" and dst not in strings and len(strings) < MAX_STRINGS:
            text = img.cstring(dst)
            if text is not None:
                strings[dst] = text
    symbols = img.symbols[:MAX_SYMBOLS]
    known = {(s["name"], s["address"]) for s in symbols}
    for fn in functions:
        if (fn["name"], fn["address"]) not in known and not fn["name"].startswith("sub_"):
            symbols.append({"name": fn["name"], "address": fn["address"], "size": fn["size"], "type": "FUNC", "binding": "LOCAL",
                            "section": None, "source": "analysis", "undefined": False, "thumb": fn["thumb"]})  # fmt: skip
    for imp in imports:
        symbols.append({"name": f"{imp['name']}@got", "address": imp["slot"], "size": img.spec.bits // 8, "type": "OBJECT", "binding": "GLOBAL",
                        "section": None, "source": "relocation", "undefined": False, "thumb": False})  # fmt: skip
    kinds = {"call": 0, "jump": 0, "data": 0}
    for _, _, k in xs:
        kinds[k] += 1
    return {
        "format": img.format,
        "arch": img.spec.key,
        "arch_label": img.spec.label,
        "family": img.spec.family,
        "bits": img.spec.bits,
        "endianness": "little" if img.spec.little else "big",
        "entry": img.entry,
        "entry_thumb": img.entry_thumb,
        "image_base": img.image_base,
        "gp": img.gp,
        "regions": [{"name": r.name, "start": r.start, "end": r.end, "offset": r.offset, "executable": r.executable} for r in img.regions],
        "functions": functions,
        "symbols": symbols,
        "imports": imports,
        "labels": [[a, n] for a, n in sorted(names.items())],
        "xrefs": {"from": [x[0] for x in xs], "to": [x[1] for x in xs], "kind": [x[2][0] for x in xs]},
        "strings": [[a, s] for a, s in sorted(strings.items())],
        "counts": {
            "functions": len(functions),
            "instructions": ex.total,
            "blocks": len(ex.blocks),
            "symbols": len(symbols),
            "imports": len(imports),
            "xrefs": len(xs),
            "calls": kinds["call"],
            "jumps": kinds["jump"],
            "data_refs": kinds["data"],
            "strings": len(strings),
        },
        "truncated": sorted(set(ex.truncated)),
        "warnings": img.warnings[:50],
        "seconds": round(seconds, 3),
    }


def disassemble_window(path: Path, *, arch: str, thumb: bool = False, address: int, offset: int, length: int, count: int = 400) -> dict[str, Any]:
    """Decodes up to `count` instructions from `length` bytes at file `offset`, mapped at `address`. Used by the listing view."""
    spec = ARCHES.get(arch)
    if spec is None:
        raise ValueError(f"unknown architecture {arch!r}")
    length = max(0, min(length, WINDOW_MAX_BYTES))
    count = max(1, min(count, WINDOW_MAX_INSTRUCTIONS))
    with open(path, "rb") as handle:
        handle.seek(offset)
        code = handle.read(length)
    md = disassembler(spec, thumb)
    sem = Semantics(spec)
    out = []
    pos = address
    while len(out) < count and pos < address + len(code):
        for insn in md.disasm(code[pos - address :], pos):
            kind, target = sem.classify(insn)
            out.append([insn.address, insn.size, insn.bytes.hex(), insn.mnemonic, insn.op_str, kind, target])
            pos = insn.address + insn.size
            if len(out) >= count:
                break
        if len(out) >= count or pos >= address + len(code):
            break
        # Undecodable bytes: show them as data and resume at the next aligned position.
        step = max(spec.align if not thumb else 2, 1)
        raw = code[pos - address : pos - address + step]
        if not raw:
            break
        out.append([pos, len(raw), raw.hex(), ".byte", ", ".join(f"0x{b:02x}" for b in raw), None, None])
        pos += len(raw)
    return {"arch": arch, "thumb": thumb, "instructions": out}
