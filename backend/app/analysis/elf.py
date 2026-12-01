"""ELF analyzer (spec section 14), built on LIEF with pyelftools alongside.

LIEF parses the whole file: header, sections, segments, symbols, dynamic
entries, imports, exports, dependencies and relocations. pyelftools reads the
same file independently for the header, the ABI flags, debug information and
the symbol table check behind "stripped". When LIEF cannot parse a damaged
file, the pyelftools view is still returned, so a hostile or truncated binary
yields a partial result instead of nothing.

Large tables are capped. Addresses are returned as hex strings because
JavaScript numbers cannot hold every 64-bit value; offsets and sizes stay
integers.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from app.discovery.parsers import arch_label

MAX_SECTIONS = 1024
MAX_SEGMENTS = 256
MAX_SYMBOLS = 20_000
MAX_RELOCATIONS = 20_000
MAX_DYNAMIC = 512
MAX_NAME = 512

ELF_TYPES = {"NONE": "NONE", "REL": "REL", "EXEC": "EXEC", "DYN": "DYN", "CORE": "CORE"}
ARCH_NAMES = {
    "ARM": "ARM",
    "AARCH64": "AArch64",
    "MIPS": "MIPS",
    "MIPS_RS3_LE": "MIPS",
    "I386": "x86",
    "X86_64": "x86-64",
    "PPC": "PowerPC",
    "PPC64": "PowerPC64",
    "RISCV": "RISC-V",
    "SH": "SuperH",
    "SPARC": "SPARC",
    "SPARCV9": "SPARC64",
    "XTENSA": "Xtensa",
    "ARC": "ARC",
    "ARC_COMPACT2": "ARCv2",
    "MICROBLAZE": "MicroBlaze",
    "NIOS2": "Nios II",
    "M68K": "m68k",
    "LOONGARCH": "LoongArch",
    "S390": "S390",
}


def hexaddr(value: int | None) -> str | None:
    return None if value is None else f"0x{value:x}"


def _name(value: Any) -> str:
    """Enum name from LIEF (`ARCH.ARM` -> `ARM`)."""
    name = getattr(value, "name", None)
    if isinstance(name, str):
        return name
    return str(value).rsplit(".", 1)[-1]


def _clip(text: str | None) -> str:
    if not text:
        return ""
    return text[:MAX_NAME]


def _abi_from_flags(machine: str, flags: int, os_abi: str, abi_version: int, bits: int) -> dict[str, Any]:
    """Human ABI name from e_flags and the identification bytes (`EABI5`, `o32`, `n64`, ...)."""
    abi: dict[str, Any] = {"os_abi": os_abi, "abi_version": abi_version, "flags": f"0x{flags:08x}"}
    if machine == "ARM":
        eabi = (flags >> 24) & 0xFF
        abi["name"] = f"EABI{eabi}" if eabi else "OABI (legacy)"
        if flags & 0x400:
            abi["float"] = "hard (VFP registers)"
        elif flags & 0x200:
            abi["float"] = "soft"
        if flags & 0x800000:
            abi["byte_order"] = "BE8"
    elif machine in ("MIPS", "MIPS64"):
        abi_bits = flags & 0x0000F000
        names = {0x1000: "o32", 0x2000: "o64", 0x3000: "eabi32", 0x4000: "eabi64"}
        if flags & 0x20:
            abi["name"] = "n32"
        elif abi_bits in names:
            abi["name"] = names[abi_bits]
        else:
            abi["name"] = "n64" if bits == 64 else "o32"
        arch_level = (flags >> 28) & 0xF
        levels = {0: "MIPS I", 1: "MIPS II", 2: "MIPS III", 3: "MIPS IV", 4: "MIPS V", 5: "MIPS32", 6: "MIPS64", 7: "MIPS32r2", 8: "MIPS64r2", 9: "MIPS32r6", 10: "MIPS64r6"}
        abi["isa"] = levels.get(arch_level, f"level {arch_level}")
        abi["pic"] = bool(flags & 0x2)
    elif machine == "RISC-V":
        float_abi = {0: "soft", 2: "single", 4: "double", 6: "quad"}.get(flags & 0x6, "unknown")
        abi["name"] = ("ilp32" if bits == 32 else "lp64") + {"soft": "", "single": "f", "double": "d", "quad": "q"}.get(float_abi, "")
        abi["compressed"] = bool(flags & 0x1)
    elif machine == "PowerPC64":
        abi["name"] = {1: "ELFv1", 2: "ELFv2"}.get(flags & 0x3, "unspecified")
    else:
        abi["name"] = "SysV" if os_abi in ("SYSTEMV", "SYSV", "NONE") else os_abi
    return abi


def _pyelftools_view(path: Path) -> dict[str, Any]:
    """Independent header view from pyelftools, plus symbol-table and debug-info checks."""
    from elftools.elf.elffile import ELFFile

    with open(path, "rb") as handle:
        elf = ELFFile(handle)
        header = elf.header
        names = set()
        for i in range(min(elf.num_sections(), MAX_SECTIONS)):
            try:
                names.add(elf.get_section(i).name)
            except Exception:
                continue
        has_symtab = ".symtab" in names
        has_debug = any(n.startswith((".debug_", ".zdebug_")) for n in names)
        machine_raw = header["e_machine"]
        return {
            "bits": elf.elfclass,
            "little_endian": elf.little_endian,
            "type": str(header["e_type"]).removeprefix("ET_"),
            "machine": str(machine_raw).removeprefix("EM_"),
            "entry": header["e_entry"],
            "flags": header["e_flags"],
            "os_abi": str(header["e_ident"]["EI_OSABI"]).removeprefix("ELFOSABI_"),
            "abi_version": header["e_ident"]["EI_ABIVERSION"],
            "section_count": header["e_shnum"],
            "segment_count": header["e_phnum"],
            "has_symtab": has_symtab,
            "has_debug_info": has_debug,
            "section_names": sorted(names)[:MAX_SECTIONS],
        }


def _machine_label(raw: str, bits: int) -> str:
    base = ARCH_NAMES.get(raw.upper(), raw)
    if base == "MIPS" and bits == 64:
        return "MIPS64"
    return base


def analyze_elf(path: Path) -> dict[str, Any]:
    warnings: list[str] = []
    try:
        pv = _pyelftools_view(path)
    except Exception as exc:  # hostile input: report and keep going with LIEF
        pv = None
        warnings.append(f"pyelftools could not read the header: {type(exc).__name__}: {str(exc)[:200]}")

    try:
        import lief

        lief.logging.disable()
        binary = lief.ELF.parse(str(path))
    except Exception as exc:
        binary = None
        warnings.append(f"LIEF failed: {type(exc).__name__}: {str(exc)[:200]}")
    if binary is None and pv is None:
        raise ValueError("not a parseable ELF file")
    if binary is None:
        warnings.append("LIEF could not parse this file; only header facts from pyelftools are shown.")
        return _from_pyelftools_only(pv, warnings)
    return _from_lief(binary, pv, warnings)


def _from_pyelftools_only(pv: dict[str, Any], warnings: list[str]) -> dict[str, Any]:
    machine = _machine_label(pv["machine"], pv["bits"])
    return {
        "format": "ELF",
        "parser": "pyelftools",
        "architecture": arch_label(machine, pv["little_endian"]),
        "machine": machine,
        "bits": pv["bits"],
        "endianness": "little" if pv["little_endian"] else "big",
        "type": pv["type"],
        "entry_point": hexaddr(pv["entry"]),
        "abi": _abi_from_flags(machine, pv["flags"], pv["os_abi"], pv["abi_version"], pv["bits"]),
        "stripped": not pv["has_symtab"],
        "has_debug_info": pv["has_debug_info"],
        "sections": [{"index": i, "name": n} for i, n in enumerate(pv["section_names"])],
        "segments": [],
        "symbols": [],
        "dynamic_symbols": [],
        "imports": [],
        "exports": [],
        "dependencies": [],
        "relocations": [],
        "dynamic": [],
        "counts": {"sections": pv["section_count"], "segments": pv["segment_count"]},
        "security": {},
        "warnings": warnings,
        "cross_check": {"pyelftools": True, "lief": False},
    }


def _symbol(sym: Any, sections: list[str]) -> dict[str, Any]:
    shndx = int(sym.shndx)
    if shndx == 0:
        section = "UND"
    elif shndx == 0xFFF1:
        section = "ABS"
    elif shndx == 0xFFF2:
        section = "COMMON"
    elif 0 < shndx < len(sections):
        section = sections[shndx]
    else:
        section = str(shndx)
    entry = {
        "name": _clip(sym.demangled_name or sym.name) if hasattr(sym, "demangled_name") else _clip(sym.name),
        "type": _name(sym.type),
        "binding": _name(sym.binding),
        "visibility": _name(sym.visibility),
        "value": hexaddr(int(sym.value)),
        "size": int(sym.size),
        "section": section,
    }
    if entry["name"] != sym.name:
        entry["raw_name"] = _clip(sym.name)
    try:
        if sym.has_version and sym.symbol_version and sym.symbol_version.has_auxiliary_version:
            entry["version"] = _clip(sym.symbol_version.symbol_version_auxiliary.name)
    except Exception:
        pass
    return entry


def _flags_rwx(flags: Any) -> str:
    """Segment permissions as `R-X`. ELF p_flags: X=1, W=2, R=4."""
    try:
        value = int(flags)
    except (TypeError, ValueError):
        value = 0
    return ("R" if value & 4 else "-") + ("W" if value & 2 else "-") + ("X" if value & 1 else "-")


def _from_lief(binary: Any, pv: dict[str, Any] | None, warnings: list[str]) -> dict[str, Any]:
    header = binary.header
    bits = 64 if _name(header.identity_class) == "ELF64" else 32
    little = _name(header.identity_data) == "LSB"
    machine = _machine_label(_name(header.machine_type), bits)
    elf_type = ELF_TYPES.get(_name(header.file_type), _name(header.file_type))
    flags = int(header.processor_flag)
    os_abi = _name(header.identity_os_abi)
    abi = _abi_from_flags(machine, flags, os_abi, int(header.identity_abi_version), bits)

    section_names: list[str] = []
    sections = []
    for i, s in enumerate(binary.sections):
        section_names.append(_clip(s.name))
        if i < MAX_SECTIONS:
            sections.append(
                {
                    "index": i,
                    "name": _clip(s.name),
                    "type": _name(s.type),
                    "flags": [_name(f) for f in s.flags_list],
                    "address": hexaddr(int(s.virtual_address)),
                    "offset": int(s.offset),
                    "size": int(s.size),
                    "entropy": round(float(s.entropy), 3) if s.size and _name(s.type) != "NOBITS" else None,
                }
            )

    segments = []
    for i, g in enumerate(binary.segments):
        if i >= MAX_SEGMENTS:
            break
        segments.append(
            {
                "index": i,
                "type": _name(g.type),
                "flags": _flags_rwx(g.flags),
                "offset": int(g.file_offset),
                "address": hexaddr(int(g.virtual_address)),
                "file_size": int(g.physical_size),
                "memory_size": int(g.virtual_size),
                "alignment": int(g.alignment),
            }
        )

    symtab = list(binary.symtab_symbols)
    dynsym = list(binary.dynamic_symbols)
    # Index 0 of each table is the reserved null symbol.
    symbols = [_symbol(s, section_names) for s in symtab[:MAX_SYMBOLS] if s.name or int(s.value)]
    dynamic_symbols = [_symbol(s, section_names) for s in dynsym[:MAX_SYMBOLS] if s.name or int(s.value)]

    imports = []
    for s in dynsym:
        if int(s.shndx) == 0 and s.name and _name(s.type) in ("FUNC", "NOTYPE", "GNU_IFUNC"):
            entry = {"name": _clip(s.name)}
            try:
                if s.has_version and s.symbol_version.has_auxiliary_version:
                    entry["version"] = _clip(s.symbol_version.symbol_version_auxiliary.name)
            except Exception:
                pass
            imports.append(entry)
        if len(imports) >= MAX_SYMBOLS:
            break
    exports = []
    for s in dynsym:
        if int(s.shndx) != 0 and s.name and _name(s.binding) in ("GLOBAL", "WEAK", "GNU_UNIQUE") and _name(s.type) in ("FUNC", "OBJECT", "GNU_IFUNC", "TLS"):
            exports.append({"name": _clip(s.name), "type": _name(s.type), "address": hexaddr(int(s.value)), "size": int(s.size)})
        if len(exports) >= MAX_SYMBOLS:
            break

    relocations = []
    reloc_total = 0
    for r in binary.relocations:
        reloc_total += 1
        if len(relocations) < MAX_RELOCATIONS:
            sym_name = None
            try:
                if r.has_symbol and r.symbol is not None:
                    sym_name = _clip(r.symbol.name) or None
            except Exception:
                pass
            relocations.append(
                {
                    "offset": hexaddr(int(r.address)),
                    "type": _name(r.type),
                    "symbol": sym_name,
                    "addend": int(r.addend),
                    "purpose": _name(r.purpose) if hasattr(r, "purpose") else None,
                }
            )

    dynamic = []
    for e in list(binary.dynamic_entries)[:MAX_DYNAMIC]:
        tag = _name(e.tag)
        item: dict[str, Any] = {"tag": tag, "value": hexaddr(int(e.value))}
        for attr in ("name", "runpath", "rpath"):
            val = getattr(e, attr, None)
            if isinstance(val, str) and val:
                item["text"] = _clip(val)
                break
        dynamic.append(item)

    dependencies = [_clip(lib) for lib in binary.libraries][:512]
    soname = next((d.get("text") for d in dynamic if d["tag"] == "SONAME"), None)
    rpath = next((d.get("text") for d in dynamic if d["tag"] == "RPATH"), None)
    runpath = next((d.get("text") for d in dynamic if d["tag"] == "RUNPATH"), None)
    interpreter = _clip(binary.interpreter) if binary.has_interpreter else None

    build_id = None
    notes = []
    for n in list(binary.notes)[:64]:
        ntype = _name(n.type)
        notes.append({"name": _clip(n.name), "type": ntype, "size": len(n.description)})
        if ntype == "GNU_BUILD_ID":
            build_id = bytes(n.description).hex()

    has_symtab = pv["has_symtab"] if pv else bool(symtab)
    has_debug = pv["has_debug_info"] if pv else any(n.startswith(".debug_") for n in section_names)
    seg_types = {s["type"] for s in segments}
    dyn_tags = {d["tag"] for d in dynamic}
    flags_1 = next((d["value"] for d in dynamic if d["tag"] == "FLAGS_1"), None)
    bind_now = "BIND_NOW" in dyn_tags or (flags_1 is not None and int(flags_1, 16) & 0x1) or any(
        d["tag"] == "FLAGS" and int(d["value"], 16) & 0x8 for d in dynamic
    )
    stack = next((s for s in segments if s["type"] == "GNU_STACK"), None)
    import_names = {i["name"] for i in imports}
    security = {
        "nx": None if stack is None else "X" not in stack["flags"],
        "pie": elf_type == "DYN" and interpreter is not None,
        "relro": "full" if "GNU_RELRO" in seg_types and bind_now else "partial" if "GNU_RELRO" in seg_types else "none",
        "canary": "__stack_chk_fail" in import_names or "__stack_chk_guard" in import_names,
        "fortify": any(n.endswith("_chk") and n.startswith("__") and n != "__stack_chk_fail" for n in import_names),
        "rpath": rpath,
        "runpath": runpath,
    }
    if stack is None and elf_type in ("EXEC", "DYN"):
        warnings.append("No GNU_STACK segment: many loaders then make the stack executable.")

    cross = {"pyelftools": pv is not None, "lief": True}
    if pv is not None:
        disagreements = []
        if pv["bits"] != bits:
            disagreements.append("bitness")
        if pv["little_endian"] != little:
            disagreements.append("endianness")
        if pv["entry"] != int(header.entrypoint):
            disagreements.append("entry point")
        if disagreements:
            warnings.append(f"LIEF and pyelftools disagree on {', '.join(disagreements)}; the header may be malformed.")
        cross["agree"] = not disagreements

    if elf_type == "DYN" and interpreter is None and soname:
        kind = "shared library"
    elif elf_type == "DYN":
        kind = "position-independent executable" if interpreter else "shared object"
    else:
        kind = {"EXEC": "executable", "REL": "relocatable object", "CORE": "core dump"}.get(elf_type, elf_type)

    return {
        "format": "ELF",
        "parser": "LIEF",
        "architecture": arch_label(machine, little),
        "machine": machine,
        "bits": bits,
        "endianness": "little" if little else "big",
        "type": elf_type,
        "kind": kind,
        "entry_point": hexaddr(int(header.entrypoint)),
        "abi": abi,
        "interpreter": interpreter,
        "soname": soname,
        "rpath": rpath,
        "runpath": runpath,
        "build_id": build_id,
        "stripped": not has_symtab,
        "has_debug_info": has_debug,
        "dependencies": dependencies,
        "imports": imports,
        "exports": exports,
        "sections": sections,
        "segments": segments,
        "symbols": symbols,
        "dynamic_symbols": dynamic_symbols,
        "relocations": relocations,
        "dynamic": dynamic,
        "notes": notes,
        "security": security,
        "counts": {
            "sections": len(section_names),
            "segments": len(binary.segments),
            "symbols": len(symtab),
            "dynamic_symbols": len(dynsym),
            "imports": len(imports),
            "exports": len(exports),
            "relocations": reloc_total,
            "dependencies": len(dependencies),
        },
        "truncated": {
            "symbols": len(symtab) > MAX_SYMBOLS,
            "dynamic_symbols": len(dynsym) > MAX_SYMBOLS,
            "relocations": reloc_total > MAX_RELOCATIONS,
            "sections": len(section_names) > MAX_SECTIONS,
        },
        "warnings": warnings,
        "cross_check": cross,
    }


def summarize(result: dict[str, Any]) -> dict[str, Any]:
    """Small digest kept on the result row, for lists and the artifact panel."""
    return {
        "architecture": result.get("architecture"),
        "bits": result.get("bits"),
        "endianness": result.get("endianness"),
        "type": result.get("type"),
        "abi": (result.get("abi") or {}).get("name"),
        "stripped": result.get("stripped"),
        "dependencies": (result.get("dependencies") or [])[:16],
        "interpreter": result.get("interpreter"),
    }
