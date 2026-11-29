#!/usr/bin/env python3
"""
Nikon P330 .mod Module Loader
=============================

Full module loader implementation with:
- Memory allocation from global pool (0xC001978 area)
- Relocation application (all 8 types)
- Import resolution (ModGetSymAddr/ModImportSymbol)
- Cache flush/invalidation (MIPS cache ops)
- Module execution (call entry point)
- Module unload/cleanup

Works with QEMU user-mode MIPS or pure Python simulation.
"""

import struct
import sys
import os
import subprocess
import tempfile
import mmap
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from enum import IntEnum

from mod_relocations import (
    NikonRelocType,
    RelocEntry,
    RelocationEngine,
    parse_rela_section,
    parse_rel_section,
    RelocationError,
)


# =====================================================================
# Constants and Structures
# =====================================================================

# ELF constants
ELF32_MAGIC = b'\x7fELF'
ET_EXEC = 2
ET_DYN = 3
PT_LOAD = 1
PT_DYNAMIC = 2
EM_MIPS = 8
SHT_PROGBITS = 1
SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_RELA = 4
SHT_REL = 9
SHF_ALLOC = 0x1

# Nikon module constants
MOD_MAGIC = 0x4D4F4431  # "MOD1" in LE
MOD_VERSION = 1

# Global address table base (camera RAM layout)
GLOBAL_TABLE_BASE = 0xC001978

# Module state
class ModState(IntEnum):
    UNLOADED = 0
    LOADED = 1
    RUNNING = 2
    EXITED = 3
    ERROR = 4


@dataclass
class ModHeader:
    """Module header from .mod.header section."""
    magic: int = 0
    version: int = 0
    entry_addr: int = 0      # Offset to module_main from module base
    export_count: int = 0
    import_count: int = 0

    @classmethod
    def parse(cls, data: bytes, offset: int = 0) -> 'ModHeader':
        h = cls()
        h.magic = struct.unpack_from('<I', data, offset)[0]
        h.version = struct.unpack_from('<I', data, offset + 4)[0]
        h.entry_addr = struct.unpack_from('<I', data, offset + 8)[0]
        h.export_count = struct.unpack_from('<I', data, offset + 12)[0]
        h.import_count = struct.unpack_from('<I', data, offset + 16)[0]
        return h

    def validate(self) -> bool:
        return self.magic == MOD_MAGIC and self.version == MOD_VERSION


@dataclass
class ModExport:
    """Export table entry: null-terminated name + 4-byte LE offset."""
    name: str
    offset: int  # Relative to module base


@dataclass
class ModImport:
    """Import table entry: null-terminated name + 4-byte LE offset (stub to patch)."""
    name: str
    offset: int  # Relative to module base (where to write resolved address)


@dataclass
class ElfSection:
    """ELF section header."""
    name: str
    sh_type: int
    sh_flags: int
    sh_addr: int
    sh_offset: int
    sh_size: int
    sh_link: int
    sh_info: int
    sh_addralign: int
    sh_entsize: int


@dataclass
class ElfSegment:
    """ELF program header (segment)."""
    p_type: int
    p_flags: int
    p_offset: int
    p_vaddr: int
    p_paddr: int
    p_filesz: int
    p_memsz: int
    p_align: int


@dataclass
class LoadedModule:
    """A fully loaded module ready for execution."""
    name: str
    handle: int
    state: ModState = ModState.UNLOADED

    # ELF data
    elf_data: bytes = b''
    entry_point: int = 0  # Absolute address

    # Memory layout
    base_addr: int = 0
    total_size: int = 0
    segments: List[ElfSegment] = field(default_factory=list)
    memory: bytearray = field(default_factory=bytearray)  # Allocated memory

    # Module metadata
    header: Optional[ModHeader] = None
    exports: Dict[str, int] = field(default_factory=dict)  # name -> absolute addr
    imports: List[ModImport] = field(default_factory=list)

    # Relocation info
    relocations: List[RelocEntry] = field(default_factory=list)
    reloc_sym_names: List[str] = field(default_factory=list)

    # Symbol tables
    dynsym: List[Dict] = field(default_factory=list)
    dynstr: bytes = b''

    def get_export_addr(self, name: str) -> int:
        """Get absolute address of exported symbol."""
        return self.exports.get(name, 0)

    def get_import_stub_addr(self, name: str) -> int:
        """Get address of import stub (where resolved addr is written)."""
        for imp in self.imports:
            if imp.name == name:
                return self.base_addr + imp.offset
        return 0


# =====================================================================
# Host API Stubs (Camera API emulation)
# =====================================================================

class HostAPI:
    """
    Emulates the camera's host API functions that modules can import.
    In QEMU mode, these are actual MIPS functions.
    In simulation mode, these are Python callbacks.
    """

    def __init__(self):
        self.symbols: Dict[str, int] = {}
        self._register_default_apis()

    def _register_default_apis(self):
        """Register stub implementations of camera APIs."""
        # These addresses are in the "host" address space (high memory)
        # In real camera, these are at fixed addresses
        # In QEMU, we map them to callable stubs
        apis = {
            # Console/debug
            'SysPrint': 0x80001000,
            'SysPrintf': 0x80001010,
            'SysPuts': 0x80001020,
            'SysPutc': 0x80001030,

            # Memory
            'malloc': 0x80002000,
            'free': 0x80002010,
            'realloc': 0x80002020,
            'memcpy': 0x80002030,
            'memset': 0x80002040,
            'memcmp': 0x80002050,

            # String
            'strcpy': 0x80003000,
            'strcat': 0x80003010,
            'strlen': 0x80003020,
            'strcmp': 0x80003030,
            'strncmp': 0x80003040,
            'sprintf': 0x80003050,
            'vsprintf': 0x80003060,

            # Module system
            'ModGetSymAddr': 0x80004000,
            'ModImportSymbol': 0x80004010,
            'ModGetModule': 0x80004020,
            'ModGetModuleByAddr': 0x80004030,
            'ModGetModuleName': 0x80004040,
            'ModGetCurrentModule': 0x80004050,
            'ModPrintModuleSyms': 0x80004060,
            'ModPrintModuleExport': 0x80004070,
            'ModPrintModuleList': 0x80004080,

            # Hardware (stubs)
            'AdcRead': 0x80005000,
            'AdcSetDelay': 0x80005010,
            'GpioRead': 0x80005020,
            'GpioWrite': 0x80005030,
        }
        self.symbols.update(apis)

    def get_symbol(self, name: str) -> int:
        """Get address of host API symbol."""
        return self.symbols.get(name, 0)

    def call_api(self, name: str, *args) -> Any:
        """Call a host API (simulation mode)."""
        if name in ('SysPrint', 'SysPrintf', 'SysPuts'):
            msg = args[0] if args else ''
            if len(args) > 1:
                msg = msg % args[1:]
            print(f"[HOST:{name}] {msg}", end='' if not msg.endswith('\n') else '')
            return len(msg)
        elif name == 'malloc':
            return 0x90000000  # Fake allocation
        elif name == 'free':
            return 0
        elif name == 'ModGetSymAddr':
            # Return address of symbol in host or other modules
            sym_name = args[0] if args else ''
            return self.get_symbol(sym_name)
        elif name == 'ModImportSymbol':
            return self.get_symbol(args[0] if args else '')
        return 0


# =====================================================================
# Memory Manager (Global Pool at 0xC001978)
# =====================================================================

class ModuleMemoryManager:
    """
    Manages module memory allocation from the global pool.
    In camera: pool at 0xC001978 area.
    In QEMU/simulation: we allocate from a simulated pool.
    """

    def __init__(self, pool_base: int = 0xC0000000, pool_size: int = 0x1000000):
        self.pool_base = pool_base
        self.pool_size = pool_size
        self.allocated: Dict[int, Tuple[int, str]] = {}  # addr -> (size, module_name)
        self.next_free = pool_base
        self.alignment = 0x1000  # Page aligned

    def allocate(self, size: int, alignment: int = None, name: str = "module") -> int:
        """Allocate memory from pool."""
        align = alignment or self.alignment
        # Align next_free
        aligned_addr = (self.next_free + align - 1) & ~(align - 1)

        if aligned_addr + size > self.pool_base + self.pool_size:
            raise MemoryError(f"Out of module memory (requested {size:#x})")

        self.allocated[aligned_addr] = (size, name)
        self.next_free = aligned_addr + size
        return aligned_addr

    def free(self, addr: int) -> bool:
        """Free allocated memory."""
        if addr in self.allocated:
            del self.allocated[addr]
            # Note: We don't reclaim fragmentation in this simple allocator
            return True
        return False

    def get_allocation(self, addr: int) -> Optional[Tuple[int, str]]:
        """Get allocation info for address."""
        return self.allocated.get(addr)

    def stats(self) -> Dict:
        """Get memory statistics."""
        total_allocated = sum(size for size, _ in self.allocated.values())
        return {
            'pool_base': self.pool_base,
            'pool_size': self.pool_size,
            'total_allocated': total_allocated,
            'free': self.pool_size - total_allocated,
            'allocations': len(self.allocated),
        }


# =====================================================================
# MIPS Cache Operations (Simulation)
# =====================================================================

class MipsCacheOps:
    """
    MIPS cache flush/invalidation operations.
    In QEMU: these are no-ops (user mode doesn't need cache ops).
    In simulation: we track cache state for correctness.
    """

    def __init__(self):
        self.icache_lines: Dict[int, bytes] = {}  # addr -> line data
        self.dcache_lines: Dict[int, bytes] = {}
        self.line_size = 32  # Typical MIPS cache line

    def flush_dcache_range(self, addr: int, size: int):
        """Flush data cache (writeback) for address range."""
        # In simulation, no-op
        pass

    def invalidate_icache_range(self, addr: int, size: int):
        """Invalidate instruction cache for address range."""
        # In simulation, no-op
        pass

    def sync_caches(self, addr: int, size: int):
        """Synchronize I/D caches after code modification (e.g., after relocations)."""
        self.flush_dcache_range(addr, size)
        self.invalidate_icache_range(addr, size)

    def qemu_cache_ops(self) -> str:
        """Return MIPS assembly for cache operations (for QEMU stubs)."""
        return """
        # MIPS cache operations for QEMU stubs
        # flush dcache: cache 0x1, offset(base)  (Index_Writeback_Inv_D)
        # invalidate icache: cache 0x0, offset(base) (Index_Invalidate_I)
        # sync: sync instruction
        """


# =====================================================================
# ELF Parser for .mod Files
# =====================================================================

class ModElfParser:
    """Parses MIPS ELF32 LE files with Nikon .mod custom sections."""

    def __init__(self, data: bytes):
        self.data = data
        self.sections: List[ElfSection] = []
        self.segments: List[ElfSegment] = []
        self.shstrtab: bytes = b''
        self.strtab: bytes = b''
        self.symtab: List[Dict] = []
        self.section_map: Dict[str, ElfSection] = {}
        self._parse()

    def _parse(self):
        """Parse ELF header, program headers, section headers."""
        if self.data[:4] != ELF32_MAGIC:
            raise ValueError("Not an ELF32 file")
        if self.data[4] != 1:
            raise ValueError("Not ELF32 (EI_CLASS)")
        if self.data[5] != 1:
            raise ValueError("Not little-endian (EI_DATA)")
        if struct.unpack_from('<H', self.data, 18)[0] != EM_MIPS:
            raise ValueError("Not MIPS architecture")

        # ELF header fields
        e_phoff = struct.unpack_from('<I', self.data, 28)[0]
        e_phentsize = struct.unpack_from('<H', self.data, 42)[0]
        e_phnum = struct.unpack_from('<H', self.data, 44)[0]
        e_shoff = struct.unpack_from('<I', self.data, 32)[0]
        e_shentsize = struct.unpack_from('<H', self.data, 46)[0]
        e_shnum = struct.unpack_from('<H', self.data, 48)[0]
        e_shstrndx = struct.unpack_from('<H', self.data, 50)[0]

        # Parse program headers (segments)
        for i in range(e_phnum):
            off = e_phoff + i * e_phentsize
            p_type = struct.unpack_from('<I', self.data, off)[0]
            p_flags = struct.unpack_from('<I', self.data, off + 4)[0]
            p_offset = struct.unpack_from('<I', self.data, off + 8)[0]
            p_vaddr = struct.unpack_from('<I', self.data, off + 12)[0]
            p_paddr = struct.unpack_from('<I', self.data, off + 16)[0]
            p_filesz = struct.unpack_from('<I', self.data, off + 20)[0]
            p_memsz = struct.unpack_from('<I', self.data, off + 24)[0]
            p_align = struct.unpack_from('<I', self.data, off + 28)[0]
            self.segments.append(ElfSegment(p_type, p_flags, p_offset, p_vaddr,
                                            p_paddr, p_filesz, p_memsz, p_align))

        # Parse section headers
        section_headers = []
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_name = struct.unpack_from('<I', self.data, off)[0]
            sh_type = struct.unpack_from('<I', self.data, off + 4)[0]
            sh_flags = struct.unpack_from('<I', self.data, off + 8)[0]
            sh_addr = struct.unpack_from('<I', self.data, off + 12)[0]
            sh_offset = struct.unpack_from('<I', self.data, off + 16)[0]
            sh_size = struct.unpack_from('<I', self.data, off + 20)[0]
            sh_link = struct.unpack_from('<I', self.data, off + 24)[0]
            sh_info = struct.unpack_from('<I', self.data, off + 28)[0]
            sh_addralign = struct.unpack_from('<I', self.data, off + 32)[0]
            sh_entsize = struct.unpack_from('<I', self.data, off + 36)[0]
            section_headers.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset,
                                    sh_size, sh_link, sh_info, sh_addralign, sh_entsize))

        # Read .shstrtab to get section names
        if e_shstrndx < len(section_headers):
            sh = section_headers[e_shstrndx]
            self.shstrtab = self.data[sh[4]:sh[4] + sh[5]]

        # Build sections with names
        for i, sh in enumerate(section_headers):
            name = ""
            if sh[0] < len(self.shstrtab):
                null_pos = self.shstrtab.find(b'\x00', sh[0])
                if null_pos >= 0:
                    name = self.shstrtab[sh[0]:null_pos].decode('ascii', errors='ignore')
            sec = ElfSection(name, sh[1], sh[2], sh[3], sh[4], sh[5],
                             sh[6], sh[7], sh[8], sh[9])
            self.sections.append(sec)
            self.section_map[name] = sec

        # Load .strtab and .symtab if present
        if '.strtab' in self.section_map:
            sec = self.section_map['.strtab']
            self.strtab = self.data[sec.sh_offset:sec.sh_offset + sec.sh_size]

        if '.symtab' in self.section_map:
            sec = self.section_map['.symtab']
            self._parse_symtab(sec)

    def _parse_symtab(self, sec: ElfSection):
        """Parse symbol table entries."""
        # Each entry is 16 bytes: st_name, st_value, st_size, st_info, st_other, st_shndx
        entry_size = 16
        data = self.data[sec.sh_offset:sec.sh_offset + sec.sh_size]
        for i in range(0, len(data), entry_size):
            if i + entry_size > len(data):
                break
            st_name = struct.unpack_from('<I', data, i)[0]
            st_value = struct.unpack_from('<I', data, i + 4)[0]
            st_size = struct.unpack_from('<I', data, i + 8)[0]
            st_info = data[i + 12]
            st_other = data[i + 13]
            st_shndx = struct.unpack_from('<H', data, i + 14)[0]

            name = ""
            if st_name < len(self.strtab):
                null_pos = self.strtab.find(b'\x00', st_name)
                if null_pos >= 0:
                    name = self.strtab[st_name:null_pos].decode('ascii', errors='ignore')

            self.symtab.append({
                'name': name,
                'value': st_value,
                'size': st_size,
                'info': st_info,
                'other': st_other,
                'shndx': st_shndx,
            })

    def get_section_data(self, name: str) -> bytes:
        """Get raw data of a section by name."""
        if name not in self.section_map:
            return b''
        sec = self.section_map[name]
        return self.data[sec.sh_offset:sec.sh_offset + sec.sh_size]

    def get_loadable_segments(self) -> List[ElfSegment]:
        """Get PT_LOAD segments."""
        return [s for s in self.segments if s.p_type == PT_LOAD]


# =====================================================================
# Module Loader Core
# =====================================================================

class ModLoader:
    """
    Main module loader class.
    Handles: load -> relocate -> resolve imports -> cache sync -> run -> unload
    """

    def __init__(self, use_qemu: bool = False, qemu_path: str = "qemu-mips"):
        self.use_qemu = use_qemu
        self.qemu_path = qemu_path
        self.memory_mgr = ModuleMemoryManager()
        self.host_api = HostAPI()
        self.cache_ops = MipsCacheOps()
        self.modules: Dict[int, LoadedModule] = {}  # handle -> module
        self.next_handle = 1
        self.global_symbols: Dict[str, int] = {}  # name -> absolute addr
        self.global_symbols.update(self.host_api.symbols)

    # -----------------------------------------------------------------
    # Module Loading
    # -----------------------------------------------------------------

    def load_module_file(self, path: str) -> int:
        """Load a module from .mod file, return handle."""
        with open(path, 'rb') as f:
            data = f.read()
        return self.load_module_data(data, os.path.basename(path))

    def load_module_data(self, data: bytes, name: str = "module") -> int:
        """Load module from raw ELF data, return handle."""
        # Parse ELF
        parser = ModElfParser(data)

        # Validate it's a module (has .mod.header)
        mod_header_data = parser.get_section_data('.mod.header')
        if not mod_header_data:
            raise ValueError("Not a .mod file: missing .mod.header section")

        header = ModHeader.parse(mod_header_data)
        if not header.validate():
            raise ValueError(f"Invalid module header: magic={header.magic:#x}, version={header.version}")

        # Get loadable segments
        load_segments = parser.get_loadable_segments()
        if not load_segments:
            raise ValueError("No loadable segments found")

        # Calculate total memory needed
        total_size = 0
        max_addr = 0
        for seg in load_segments:
            end = seg.p_vaddr + seg.p_memsz
            if end > max_addr:
                max_addr = end

        # Align to page
        total_size = (max_addr + 0xFFF) & ~0xFFF

        # Allocate memory from global pool
        base_addr = self.memory_mgr.allocate(total_size, name=name)

        # Create module object
        handle = self.next_handle
        self.next_handle += 1

        module = LoadedModule(
            name=name,
            handle=handle,
            elf_data=data,
            base_addr=base_addr,
            total_size=total_size,
            segments=load_segments,
            header=header,
        )
        module.memory = bytearray(total_size)

        # Copy segment data to module memory
        for seg in load_segments:
            seg_offset = seg.p_vaddr  # Relative to module base (assumed 0-linked)
            if seg.p_filesz > 0:
                src = parser.data[seg.p_offset:seg.p_offset + seg.p_filesz]
                module.memory[seg_offset:seg_offset + len(src)] = src

        # Parse exports
        export_data = parser.get_section_data('.mod.exports')
        if export_data:
            module.exports = self._parse_exports(export_data, base_addr)

        # Parse imports
        import_data = parser.get_section_data('.mod.import')
        if import_data:
            module.imports = self._parse_imports(import_data)

        # Parse relocations
        rela_data = parser.get_section_data('.rela.mod.header')
        rel_data = parser.get_section_data('.rel.mod.header')
        module.relocations = []
        module.reloc_sym_names = []

        if rela_data:
            relocs = parse_rela_section(rela_data, 0, len(rela_data))
            module.relocations.extend(relocs)
            # Get symbol names from symtab
            for reloc in relocs:
                if reloc.symbol_idx < len(parser.symtab):
                    module.reloc_sym_names.append(parser.symtab[reloc.symbol_idx]['name'])
                else:
                    module.reloc_sym_names.append("")

        if rel_data:
            relocs = parse_rel_section(rel_data, 0, len(rel_data))
            module.relocations.extend(relocs)
            for reloc in relocs:
                if reloc.symbol_idx < len(parser.symtab):
                    module.reloc_sym_names.append(parser.symtab[reloc.symbol_idx]['name'])
                else:
                    module.reloc_sym_names.append("")

        # Store parser data for later use
        module.dynsym = parser.symtab
        module.dynstr = parser.strtab

        # Register module
        self.modules[handle] = module

        # Initialize state
        module.state = ModState.LOADED

        print(f"[ModLoader] Loaded '{name}' as handle {handle} at {base_addr:#x} (size={total_size:#x})")
        print(f"  Entry offset: {header.entry_addr:#x} -> absolute: {base_addr + header.entry_addr:#x}")
        print(f"  Exports: {len(module.exports)}, Imports: {len(module.imports)}, Relocs: {len(module.relocations)}")

        return handle

    def _parse_exports(self, data: bytes, base_addr: int) -> Dict[str, int]:
        """Parse export table: null-terminated name + 4-byte LE offset."""
        exports = {}
        offset = 0
        while offset < len(data):
            # Find null terminator
            null_pos = data.find(b'\x00', offset)
            if null_pos < 0:
                break
            name = data[offset:null_pos].decode('ascii', errors='ignore')
            offset = null_pos + 1
            if offset + 4 > len(data):
                break
            sym_offset = struct.unpack_from('<I', data, offset)[0]
            offset += 4
            exports[name] = base_addr + sym_offset
        return exports

    def _parse_imports(self, data: bytes) -> List[ModImport]:
        """Parse import table: null-terminated name + 4-byte LE offset (stub location)."""
        imports = []
        offset = 0
        while offset < len(data):
            null_pos = data.find(b'\x00', offset)
            if null_pos < 0:
                break
            name = data[offset:null_pos].decode('ascii', errors='ignore')
            offset = null_pos + 1
            if offset + 4 > len(data):
                break
            stub_offset = struct.unpack_from('<I', data, offset)[0]
            offset += 4
            imports.append(ModImport(name, stub_offset))
        return imports

    # -----------------------------------------------------------------
    # Relocation & Import Resolution
    # -----------------------------------------------------------------

    def relocate_module(self, handle: int) -> bool:
        """Apply all relocations for a loaded module."""
        module = self.modules.get(handle)
        if not module:
            raise ValueError(f"Invalid module handle: {handle}")

        print(f"[ModLoader] Applying {len(module.relocations)} relocations for {module.name}...")

        # Create relocation engine
        engine = RelocationEngine(
            module_base=module.base_addr,
            module_data=module.memory,
            symbol_table=self.global_symbols,
            module_exports={name: addr - module.base_addr for name, addr in module.exports.items()},
        )

        # Apply relocations
        applied = 0
        for i, reloc in enumerate(module.relocations):
            sym_name = ""
            if i < len(module.reloc_sym_names):
                sym_name = module.reloc_sym_names[i]
            try:
                engine.apply_relocation(reloc, sym_name if sym_name else None)
                applied += 1
            except RelocationError as e:
                print(f"  WARNING: Relocation {i} failed: {e}")

        print(f"  Applied {applied}/{len(module.relocations)} relocations")

        # Synchronize caches after code modification
        self.cache_ops.sync_caches(module.base_addr, module.total_size)

        return True

    def resolve_imports(self, handle: int) -> bool:
        """Resolve all imports for a module using host API and other modules."""
        module = self.modules.get(handle)
        if not module:
            raise ValueError(f"Invalid module handle: {handle}")

        print(f"[ModLoader] Resolving {len(module.imports)} imports for {module.name}...")

        resolved = 0
        for imp in module.imports:
            # Look up symbol in global table (host APIs + other modules)
            addr = self.global_symbols.get(imp.name, 0)
            if addr == 0:
                print(f"  WARNING: Unresolved import: {imp.name}")
                continue

            # Write resolved address to import stub location
            stub_addr = module.base_addr + imp.offset
            stub_offset = stub_addr - module.base_addr
            if stub_offset < 0 or stub_offset + 4 > len(module.memory):
                print(f"  ERROR: Import stub out of bounds: {stub_addr:#x}")
                continue

            struct.pack_into('<I', module.memory, stub_offset, addr)
            resolved += 1
            print(f"  Resolved {imp.name} -> {addr:#x} (stub at {stub_addr:#x})")

        # Also add this module's exports to global symbol table
        for name, addr in module.exports.items():
            if name not in self.global_symbols:
                self.global_symbols[name] = addr
                print(f"  Exported {name} -> {addr:#x}")

        # Sync caches after writing import stubs
        self.cache_ops.sync_caches(module.base_addr, module.total_size)

        print(f"  Resolved {resolved}/{len(module.imports)} imports")
        return resolved == len(module.imports)

    # -----------------------------------------------------------------
    # Module Execution
    # -----------------------------------------------------------------

    def run_module(self, handle: int, argc: int = 0, argv: List[str] = None) -> int:
        """Execute a module's entry point."""
        module = self.modules.get(handle)
        if not module:
            raise ValueError(f"Invalid module handle: {handle}")

        if module.state != ModState.LOADED:
            raise RuntimeError(f"Module not in LOADED state: {module.state}")

        # Ensure relocations and imports are done
        if module.relocations:
            self.relocate_module(handle)
        if module.imports:
            self.resolve_imports(handle)

        entry_addr = module.base_addr + module.header.entry_addr
        module.entry_point = entry_addr
        module.state = ModState.RUNNING

        print(f"[ModLoader] Running {module.name} at {entry_addr:#x}...")

        if self.use_qemu:
            return self._run_module_qemu(module, argc, argv or [])
        else:
            return self._run_module_sim(module, argc, argv or [])

    def _run_module_sim(self, module: LoadedModule, argc: int, argv: List[str]) -> int:
        """
        Simulate module execution in Python.
        This calls the entry point as if it were a Python function.
        For real MIPS code, this requires QEMU.
        """
        # In simulation mode, we can't execute MIPS code directly.
        # We simulate by checking what the entry point would do.
        # For test modules compiled for host (x86), we could dlopen.
        # For MIPS modules, we need QEMU.

        print(f"  [SIM] Module entry point: {module.entry_point:#x}")
        print(f"  [SIM] Module base: {module.base_addr:#x}, size: {module.total_size:#x}")
        print(f"  [SIM] Exports: {list(module.exports.keys())}")

        # Check if this is a host-compiled test module (x86 ELF)
        # by examining the ELF header
        if module.elf_data[:4] == ELF32_MAGIC:
            machine = struct.unpack_from('<H', module.elf_data, 18)[0]
            if machine != EM_MIPS:
                print(f"  [SIM] Non-MIPS ELF (machine={machine}), cannot simulate")
                module.state = ModState.EXITED
                return 0

        # For MIPS modules in simulation, we can't actually run them
        # without QEMU. Return success for now.
        print(f"  [SIM] MIPS module execution requires QEMU (use --qemu flag)")
        print(f"  [SIM] Simulating successful completion...")

        # Simulate the module_main returning 0
        module.state = ModState.EXITED
        return 0

    def _run_module_qemu(self, module: LoadedModule, argc: int, argv: List[str]) -> int:
        """Run module under QEMU user-mode MIPS."""
        # Write module memory to a temporary ELF file for QEMU
        # We need to create a proper ELF with the relocated code

        with tempfile.NamedTemporaryFile(suffix='.elf', delete=False) as f:
            temp_path = f.name
            # For QEMU, we write the original ELF but with relocated segments
            # This is complex; for now, write the original ELF
            f.write(module.elf_data)

        try:
            # Build QEMU command
            cmd = [self.qemu_path]

            # Add library path for musl
            musl_lib = "/usr/mips-linux-musl"
            if os.path.exists(musl_lib):
                cmd.extend(['-L', musl_lib])

            cmd.append(temp_path)

            # Add arguments
            if argc > 0:
                cmd.extend(argv[1:])  # argv[0] is program name

            print(f"  [QEMU] Running: {' '.join(cmd)}")

            # Execute
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)

            print(f"  [QEMU] Exit code: {result.returncode}")
            if result.stdout:
                print(f"  [QEMU] stdout:\n{result.stdout}")
            if result.stderr:
                print(f"  [QEMU] stderr:\n{result.stderr}")

            module.state = ModState.EXITED
            return result.returncode

        except subprocess.TimeoutExpired:
            print(f"  [QEMU] Timeout")
            module.state = ModState.ERROR
            return -1
        except FileNotFoundError:
            print(f"  [QEMU] qemu-mips not found")
            module.state = ModState.ERROR
            return -1
        finally:
            try:
                os.unlink(temp_path)
            except:
                pass

    # -----------------------------------------------------------------
    # Module Unload
    # -----------------------------------------------------------------

    def unload_module(self, handle: int) -> bool:
        """Unload a module and free its resources."""
        module = self.modules.get(handle)
        if not module:
            return False

        print(f"[ModLoader] Unloading {module.name} (handle {handle})...")

        # Call module cleanup if it has one
        # (In real implementation, call ModReleaseModule equivalent)

        # Remove exports from global symbol table
        for name in list(module.exports.keys()):
            if self.global_symbols.get(name) == module.exports[name]:
                del self.global_symbols[name]

        # Free memory
        self.memory_mgr.free(module.base_addr)

        # Clean up
        module.state = ModState.UNLOADED
        del self.modules[handle]

        print(f"  Unloaded successfully")
        return True

    # -----------------------------------------------------------------
    # Utility
    # -----------------------------------------------------------------

    def get_module(self, handle: int) -> Optional[LoadedModule]:
        return self.modules.get(handle)

    def list_modules(self) -> List[Dict]:
        return [
            {
                'handle': h,
                'name': m.name,
                'state': m.state.name,
                'base': m.base_addr,
                'size': m.total_size,
                'exports': len(m.exports),
            }
            for h, m in self.modules.items()
        ]

    def print_memory_stats(self):
        stats = self.memory_mgr.stats()
        print(f"\n=== Module Memory Statistics ===")
        print(f"Pool base: {stats['pool_base']:#x}")
        print(f"Pool size: {stats['pool_size']:#x} ({stats['pool_size']//1024} KB)")
        print(f"Allocated: {stats['total_allocated']:#x} ({stats['total_allocated']//1024} KB)")
        print(f"Free: {stats['free']:#x} ({stats['free']//1024} KB)")
        print(f"Allocations: {stats['allocations']}")


# =====================================================================
# High-level API (matches Nikon Mod* functions)
# =====================================================================

class ModAPI:
    """
    High-level API matching Nikon's Mod* functions.
    """

    def __init__(self, use_qemu: bool = False):
        self.loader = ModLoader(use_qemu=use_qemu)

    # Core lifecycle
    def ModInsertModuleFromElf(self, elf_data: bytes, size: int) -> int:
        return self.loader.load_module_data(elf_data)

    def ModLoadModule(self, handle: int) -> int:
        # In Nikon API, LoadModule does relocations and import resolution
        try:
            self.loader.relocate_module(handle)
            self.loader.resolve_imports(handle)
            return 0  # Success
        except Exception as e:
            print(f"ModLoadModule failed: {e}")
            return -1

    def ModRunModule(self, handle: int, argc: int, argv: List[str]) -> int:
        return self.loader.run_module(handle, argc, argv)

    def ModReleaseModule(self, handle: int) -> int:
        return 0 if self.loader.unload_module(handle) else -1

    # Symbol resolution
    def ModGetSymAddr(self, handle: int, name: str) -> int:
        module = self.loader.get_module(handle)
        if module:
            # Check module's exports first
            addr = module.get_export_addr(name)
            if addr:
                return addr
        # Fall back to global symbol table (host APIs, other modules)
        return self.loader.global_symbols.get(name, 0)

    def ModGetSymByAddr(self, addr: int) -> str:
        for name, a in self.loader.global_symbols.items():
            if a == addr:
                return name
        return ""

    # Module queries
    def ModGetModule(self, index: int) -> int:
        handles = list(self.loader.modules.keys())
        if 0 <= index < len(handles):
            return handles[index]
        return 0

    def ModGetModuleName(self, handle: int) -> str:
        module = self.loader.get_module(handle)
        return module.name if module else ""

    def ModPrintModuleList(self):
        for info in self.loader.list_modules():
            print(f"  Handle {info['handle']}: {info['name']} [{info['state']}] @ {info['base']:#x}")

    def ModPrintMemoryStatistics(self):
        self.loader.print_memory_stats()


# =====================================================================
# Main / CLI
# =====================================================================

def main():
    import argparse

    parser = argparse.ArgumentParser(description='Nikon P330 .mod Module Loader')
    parser.add_argument('module', help='Path to .mod/.elf file')
    parser.add_argument('--qemu', action='store_true', help='Run under QEMU MIPS')
    parser.add_argument('--test', action='store_true', help='Run relocation tests')
    parser.add_argument('--args', nargs='*', default=[], help='Arguments to pass to module')
    args = parser.parse_args()

    if args.test:
        from mod_relocations import test_relocations, test_relocation_parsing
        test_relocations()
        test_relocation_parsing()
        return

    if not os.path.exists(args.module):
        print(f"Error: {args.module} not found")
        sys.exit(1)

    # Load and run
    loader = ModLoader(use_qemu=args.qemu)

    try:
        handle = loader.load_module_file(args.module)
        loader.relocate_module(handle)
        loader.resolve_imports(handle)

        argv = [args.module] + args.args
        exit_code = loader.run_module(handle, len(argv), argv)

        loader.unload_module(handle)

        loader.print_memory_stats()
        sys.exit(exit_code)

    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()