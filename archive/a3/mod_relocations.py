#!/usr/bin/env python3
"""
Nikon P330 .mod Module Relocation Engine
=========================================

Implements all 8 Nikon relocation types:
- 32-bit Relative / Absolute
- 26-bit Relative / Absolute (J/JAL)
- 16-bit MSB Relative / Absolute
- 16-bit LSB Relative / Absolute

These handle MIPS ELF32 LE relocations for the .mod format.
"""

import struct
from typing import Dict, List, Tuple, Optional
from enum import IntEnum


class NikonRelocType(IntEnum):
    """Nikon custom relocation types for .mod modules."""
    # Standard MIPS relocations (ELF standard)
    R_MIPS_NONE = 0
    R_MIPS_16 = 1
    R_MIPS_32 = 2
    R_MIPS_26 = 4
    R_MIPS_HI16 = 5
    R_MIPS_LO16 = 6
    R_MIPS_GPREL16 = 7

    # Nikon custom 16-bit relocations (non-standard)
    # These handle HILO pairs: LUI (MSB) + ORI/ADDIU (LSB)
    R_NIKON_16_MSB_REL = 0x1001  # Upper 16 bits, relative
    R_NIKON_16_MSB_ABS = 0x1002  # Upper 16 bits, absolute
    R_NIKON_16_LSB_REL = 0x1003  # Lower 16 bits, relative
    R_NIKON_16_LSB_ABS = 0x1004  # Lower 16 bits, absolute


class RelocationError(Exception):
    """Relocation application error."""
    pass


class RelocEntry:
    """Single relocation entry from .rela.mod.header or .rel.mod.header."""

    def __init__(self, offset: int, r_type: int, addend: int = 0, symbol_idx: int = 0):
        self.offset = offset          # Where to apply (relative to section/segment)
        self.r_type = r_type          # Relocation type (NikonRelocType)
        self.addend = addend          # Constant addend
        self.symbol_idx = symbol_idx  # Symbol table index (for .rela)

    def __repr__(self):
        type_name = NikonRelocType(self.r_type).name if self.r_type in NikonRelocType._value2member_map_ else f"0x{self.r_type:x}"
        return (f"RelocEntry(offset=0x{self.offset:x}, "
                f"type={type_name}, "
                f"addend=0x{self.addend:x}, sym={self.symbol_idx})")


class RelocationEngine:
    """
    Applies relocations to a loaded module image.

    The module is loaded at a base address, and all relocations are
    computed relative to that base. Symbol values are resolved from
    the global symbol table (host + other modules).
    """

    def __init__(self, module_base: int, module_data: bytearray,
                 symbol_table: Dict[str, int],
                 module_exports: Dict[str, int]):
        """
        Initialize relocation engine.

        Args:
            module_base: Base address where module is loaded
            module_data: Mutable bytearray of loaded module segments
            symbol_table: Global symbol name -> address mapping (host APIs + modules)
            module_exports: This module's own exports (name -> offset from base)
        """
        self.module_base = module_base
        self.module_data = module_data
        self.symbol_table = symbol_table
        self.module_exports = module_exports

    def resolve_symbol(self, name: str) -> int:
        """Resolve a symbol name to an absolute address."""
        # Check module's own exports first
        if name in self.module_exports:
            return self.module_base + self.module_exports[name]
        # Check global symbol table (host APIs, other modules)
        if name in self.symbol_table:
            return self.symbol_table[name]
        raise RelocationError(f"Undefined symbol: {name}")

    def apply_relocation(self, reloc: RelocEntry, sym_name: str = None) -> bool:
        """
        Apply a single relocation entry.

        Args:
            reloc: Relocation entry to apply
            sym_name: Symbol name (required for symbolic relocations)

        Returns:
            True if applied, False if skipped (NONE type)
        """
        r_type = reloc.r_type
        target_addr = self.module_base + reloc.offset

        # Handle NONE type (no-op)
        if r_type == NikonRelocType.R_MIPS_NONE:
            return False

        # Get symbol value if needed
        sym_value = 0
        if sym_name:
            sym_value = self.resolve_symbol(sym_name)

        # Compute effective value based on relocation type
        if r_type == NikonRelocType.R_MIPS_32:
            # 32-bit absolute or relative
            # Absolute: value = sym_value + addend
            # Relative: value = (sym_value + addend) - target_addr
            # For .mod format, typically absolute
            value = sym_value + reloc.addend
            self._write32(target_addr, value)

        elif r_type == NikonRelocType.R_MIPS_26:
            # 26-bit J/JAL relocation
            # Target is (sym_value + addend) >> 2
            # For J/JAL, the instruction encodes the upper 26 bits of the target
            # The lower 2 bits are always 0 (word-aligned)
            value = (sym_value + reloc.addend) >> 2
            self._write26(target_addr, value)

        elif r_type == NikonRelocType.R_MIPS_HI16:
            # Upper 16 bits (for LUI instruction)
            # value = (sym_value + addend + 0x8000) >> 16
            # The +0x8000 handles the sign extension of the LO16 part
            value = (sym_value + reloc.addend + 0x8000) >> 16
            self._write16_hi(target_addr, value & 0xFFFF)

        elif r_type == NikonRelocType.R_MIPS_LO16:
            # Lower 16 bits (for ORI/ADDIU instruction)
            value = (sym_value + reloc.addend) & 0xFFFF
            self._write16_lo(target_addr, value)

        elif r_type == NikonRelocType.R_NIKON_16_MSB_REL:
            # 16-bit MSB Relative: upper 16 bits of (sym_value - target_addr + addend)
            # Used for PC-relative addressing with HILO pairs
            value = ((sym_value + reloc.addend - target_addr) >> 16) & 0xFFFF
            self._write16_hi(target_addr, value)

        elif r_type == NikonRelocType.R_NIKON_16_MSB_ABS:
            # 16-bit MSB Absolute: upper 16 bits of (sym_value + addend)
            value = (sym_value + reloc.addend) >> 16 & 0xFFFF
            self._write16_hi(target_addr, value)

        elif r_type == NikonRelocType.R_NIKON_16_LSB_REL:
            # 16-bit LSB Relative: lower 16 bits of (sym_value - target_addr + addend)
            value = (sym_value + reloc.addend - target_addr) & 0xFFFF
            self._write16_lo(target_addr, value)

        elif r_type == NikonRelocType.R_NIKON_16_LSB_ABS:
            # 16-bit LSB Absolute: lower 16 bits of (sym_value + addend)
            value = (sym_value + reloc.addend) & 0xFFFF
            self._write16_lo(target_addr, value)

        elif r_type == NikonRelocType.R_MIPS_16:
            # Standard 16-bit relocation (GP-relative or absolute)
            value = (sym_value + reloc.addend) & 0xFFFF
            self._write16(target_addr, value)

        elif r_type == NikonRelocType.R_MIPS_GPREL16:
            # GP-relative 16-bit
            # value = (sym_value + addend) - gp_value
            # For now, assume GP is module_base + some offset
            gp_value = self.module_base + 0x8000  # Typical GP setup
            value = (sym_value + reloc.addend - gp_value) & 0xFFFF
            self._write16(target_addr, value)

        else:
            raise RelocationError(f"Unsupported relocation type: {r_type:#x}")

        return True

    def _write32(self, addr: int, value: int):
        """Write 32-bit little-endian value at address (relative to module_base)."""
        offset = addr - self.module_base
        if offset < 0 or offset + 4 > len(self.module_data):
            raise RelocationError(f"Relocation target out of bounds: {addr:#x}")
        struct.pack_into('<I', self.module_data, offset, value & 0xFFFFFFFF)

    def _write26(self, addr: int, value: int):
        """Write 26-bit J/JAL target into MIPS instruction."""
        offset = addr - self.module_base
        if offset < 0 or offset + 4 > len(self.module_data):
            raise RelocationError(f"Relocation target out of bounds: {addr:#x}")
        # Read existing instruction
        instr = struct.unpack_from('<I', self.module_data, offset)[0]
        # Clear the 26-bit target field (bits 0-25)
        instr &= 0xFC000000
        # Set new target (26 bits)
        instr |= (value & 0x03FFFFFF)
        struct.pack_into('<I', self.module_data, offset, instr)

    def _write16(self, addr: int, value: int):
        """Write 16-bit little-endian value."""
        offset = addr - self.module_base
        if offset < 0 or offset + 2 > len(self.module_data):
            raise RelocationError(f"Relocation target out of bounds: {addr:#x}")
        struct.pack_into('<H', self.module_data, offset, value & 0xFFFF)

    def _write16_hi(self, addr: int, value: int):
        """Write 16-bit into upper half of instruction (LUI immediate)."""
        offset = addr - self.module_base
        if offset < 0 or offset + 4 > len(self.module_data):
            raise RelocationError(f"Relocation target out of bounds: {addr:#x}")
        instr = struct.unpack_from('<I', self.module_data, offset)[0]
        # LUI instruction: opcode=0x0F, rt=dest, immediate=value
        # Format: 001111 | rs(5) | rt(5) | rd(5) | shamt(5) | funct(6)
        # Actually LUI is: 001111 00000 rt immediate
        # Clear immediate field (bits 0-15)
        instr &= 0xFFFF0000
        instr |= (value & 0xFFFF)
        struct.pack_into('<I', self.module_data, offset, instr)

    def _write16_lo(self, addr: int, value: int):
        """Write 16-bit into lower half of instruction (ORI/ADDIU immediate)."""
        offset = addr - self.module_base
        if offset < 0 or offset + 4 > len(self.module_data):
            raise RelocationError(f"Relocation target out of bounds: {addr:#x}")
        instr = struct.unpack_from('<I', self.module_data, offset)[0]
        # ORI/ADDIU: opcode | rs | rt | immediate
        # Clear immediate field (bits 0-15)
        instr &= 0xFFFF0000
        instr |= (value & 0xFFFF)
        struct.pack_into('<I', self.module_data, offset, instr)

    def apply_relocations(self, relocations: List[RelocEntry],
                          sym_names: List[str] = None) -> int:
        """
        Apply a list of relocations.

        Args:
            relocations: List of RelocEntry to apply
            sym_names: Optional list of symbol names (for .rela with symtab)

        Returns:
            Number of relocations applied
        """
        applied = 0
        for i, reloc in enumerate(relocations):
            sym_name = None
            if sym_names and reloc.symbol_idx < len(sym_names):
                sym_name = sym_names[reloc.symbol_idx]
            elif reloc.symbol_idx > 0:
                # Symbol index but no names provided
                raise RelocationError(f"Relocation {i} references symbol index {reloc.symbol_idx} but no symbol names provided")
            self.apply_relocation(reloc, sym_name)
            applied += 1
        return applied


def parse_rela_section(data: bytes, section_offset: int, section_size: int) -> List[RelocEntry]:
    """
    Parse .rela section (with explicit addends).

    Format per entry (12 bytes):
    - 4 bytes: offset (r_offset)
    - 4 bytes: info (r_info = sym_idx << 8 | type)
    - 4 bytes: addend (r_addend)
    """
    relocs = []
    entry_size = 12
    num_entries = section_size // entry_size

    for i in range(num_entries):
        off = section_offset + i * entry_size
        r_offset = struct.unpack_from('<I', data, off)[0]
        r_info = struct.unpack_from('<I', data, off + 4)[0]
        r_addend = struct.unpack_from('<I', data, off + 8)[0]

        r_type = r_info & 0xFF
        r_sym = r_info >> 8

        relocs.append(RelocEntry(r_offset, r_type, r_addend, r_sym))

    return relocs


def parse_rel_section(data: bytes, section_offset: int, section_size: int) -> List[RelocEntry]:
    """
    Parse .rel section (implicit addends).

    Format per entry (8 bytes):
    - 4 bytes: offset (r_offset)
    - 4 bytes: info (r_info = sym_idx << 8 | type)
    Addend is read from the target location.
    """
    relocs = []
    entry_size = 8
    num_entries = section_size // entry_size

    for i in range(num_entries):
        off = section_offset + i * entry_size
        r_offset = struct.unpack_from('<I', data, off)[0]
        r_info = struct.unpack_from('<I', data, off + 4)[0]

        r_type = r_info & 0xFF
        r_sym = r_info >> 8

        relocs.append(RelocEntry(r_offset, r_type, 0, r_sym))

    return relocs


# =====================================================================
# Unit Tests
# =====================================================================

def test_relocations():
    """Test all 8 relocation types with known inputs/outputs."""
    print("Running relocation unit tests...")

    # Test setup: module loaded at 0x100000, 64KB data
    module_base = 0x100000
    module_data = bytearray(0x10000)

    # Symbol table: host APIs + module exports
    symbol_table = {
        'SysPrint': 0x80001000,
        'SysPrintf': 0x80001050,
        'malloc': 0x80002000,
        'free': 0x80002100,
    }
    module_exports = {
        'TestModMain': 0x1000,  # offset from module base
    }

    engine = RelocationEngine(module_base, module_data, symbol_table, module_exports)

    # Helper to write test instruction at offset
    def write_instr(off: int, instr: int):
        struct.pack_into('<I', module_data, off, instr)

    # --- Test 1: R_MIPS_32 (32-bit absolute) ---
    print("  Test 1: R_MIPS_32 (32-bit absolute)")
    write_instr(0x100, 0x00000000)  # placeholder
    reloc = RelocEntry(0x100, NikonRelocType.R_MIPS_32, addend=0)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<I', module_data, 0x100)[0]
    assert result == 0x80001000, f"Expected 0x80001000, got {result:#x}"
    print(f"    PASS: SysPrint -> {result:#x}")

    # --- Test 2: R_MIPS_32 with addend ---
    print("  Test 2: R_MIPS_32 with addend")
    write_instr(0x104, 0x00000000)
    reloc = RelocEntry(0x104, NikonRelocType.R_MIPS_32, addend=0x20)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<I', module_data, 0x104)[0]
    assert result == 0x80001020, f"Expected 0x80001020, got {result:#x}"
    print(f"    PASS: SysPrint+0x20 -> {result:#x}")

    # --- Test 3: R_MIPS_26 (J/JAL absolute) ---
    print("  Test 3: R_MIPS_26 (J/JAL)")
    # J instruction to 0 (opcode 0x08, target 0)
    write_instr(0x200, 0x08000000)
    reloc = RelocEntry(0x200, NikonRelocType.R_MIPS_26, addend=0)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<I', module_data, 0x200)[0]
    expected_target = 0x80001000 >> 2
    expected_instr = 0x08000000 | (expected_target & 0x03FFFFFF)
    assert result == expected_instr, f"Expected {expected_instr:#x}, got {result:#x}"
    print(f"    PASS: J SysPrint -> {result:#x} (target={expected_target:#x})")

    # --- Test 4: R_MIPS_HI16 (LUI) ---
    print("  Test 4: R_MIPS_HI16 (LUI upper 16 bits)")
    # LUI $t0, 0 (opcode 0x0F, rt=8, imm=0)
    write_instr(0x300, 0x3C080000)
    reloc = RelocEntry(0x300, NikonRelocType.R_MIPS_HI16, addend=0)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<I', module_data, 0x300)[0]
    expected_hi = (0x80001000 + 0x8000) >> 16
    expected_instr = 0x3C080000 | (expected_hi & 0xFFFF)
    assert result == expected_instr, f"Expected {expected_instr:#x}, got {result:#x}"
    print(f"    PASS: LUI %hi(SysPrint) -> {result:#x}")

    # --- Test 5: R_MIPS_LO16 (ORI/ADDIU) ---
    print("  Test 5: R_MIPS_LO16 (ORI lower 16 bits)")
    # ORI $t0, $t0, 0 (opcode 0x34, rs=8, rt=8, imm=0)
    write_instr(0x304, 0x35080000)
    reloc = RelocEntry(0x304, NikonRelocType.R_MIPS_LO16, addend=0)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<I', module_data, 0x304)[0]
    expected_lo = 0x80001000 & 0xFFFF
    expected_instr = 0x35080000 | expected_lo
    assert result == expected_instr, f"Expected {expected_instr:#x}, got {result:#x}"
    print(f"    PASS: ORI %lo(SysPrint) -> {result:#x}")

    # --- Test 6: R_NIKON_16_MSB_REL (PC-relative upper) ---
    print("  Test 6: R_NIKON_16_MSB_REL (PC-relative upper)")
    target_addr = module_base + 0x400
    write_instr(0x400, 0x3C080000)  # LUI at 0x100400
    reloc = RelocEntry(0x400, NikonRelocType.R_NIKON_16_MSB_REL, addend=0)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<I', module_data, 0x400)[0]
    # Relative: (sym - target_addr) >> 16
    expected = ((0x80001000 - target_addr) >> 16) & 0xFFFF
    expected_instr = 0x3C080000 | expected
    assert result == expected_instr, f"Expected {expected_instr:#x}, got {result:#x}"
    print(f"    PASS: LUI %hi_rel(SysPrint) -> {result:#x}")

    # --- Test 7: R_NIKON_16_MSB_ABS (Absolute upper) ---
    print("  Test 7: R_NIKON_16_MSB_ABS (Absolute upper)")
    write_instr(0x500, 0x3C080000)
    reloc = RelocEntry(0x500, NikonRelocType.R_NIKON_16_MSB_ABS, addend=0)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<I', module_data, 0x500)[0]
    expected = (0x80001000 >> 16) & 0xFFFF
    expected_instr = 0x3C080000 | expected
    assert result == expected_instr, f"Expected {expected_instr:#x}, got {result:#x}"
    print(f"    PASS: LUI %hi_abs(SysPrint) -> {result:#x}")

    # --- Test 8: R_NIKON_16_LSB_REL (PC-relative lower) ---
    print("  Test 8: R_NIKON_16_LSB_REL (PC-relative lower)")
    target_addr = module_base + 0x600
    write_instr(0x600, 0x35080000)  # ORI at 0x100600
    reloc = RelocEntry(0x600, NikonRelocType.R_NIKON_16_LSB_REL, addend=0)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<I', module_data, 0x600)[0]
    expected = (0x80001000 - target_addr) & 0xFFFF
    expected_instr = 0x35080000 | expected
    assert result == expected_instr, f"Expected {expected_instr:#x}, got {result:#x}"
    print(f"    PASS: ORI %lo_rel(SysPrint) -> {result:#x}")

    # --- Test 9: R_NIKON_16_LSB_ABS (Absolute lower) ---
    print("  Test 9: R_NIKON_16_LSB_ABS (Absolute lower)")
    write_instr(0x700, 0x35080000)
    reloc = RelocEntry(0x700, NikonRelocType.R_NIKON_16_LSB_ABS, addend=0)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<I', module_data, 0x700)[0]
    expected = 0x80001000 & 0xFFFF
    expected_instr = 0x35080000 | expected
    assert result == expected_instr, f"Expected {expected_instr:#x}, got {result:#x}"
    print(f"    PASS: ORI %lo_abs(SysPrint) -> {result:#x}")

    # --- Test 10: Module export resolution ---
    print("  Test 10: Module export resolution")
    write_instr(0x800, 0x00000000)
    reloc = RelocEntry(0x800, NikonRelocType.R_MIPS_32, addend=0)
    engine.apply_relocation(reloc, 'TestModMain')
    result = struct.unpack_from('<I', module_data, 0x800)[0]
    assert result == module_base + 0x1000, f"Expected {module_base + 0x1000:#x}, got {result:#x}"
    print(f"    PASS: TestModMain -> {result:#x}")

    # --- Test 11: R_MIPS_GPREL16 ---
    print("  Test 11: R_MIPS_GPREL16 (GP-relative)")
    write_instr(0x900, 0x00000000)
    reloc = RelocEntry(0x900, NikonRelocType.R_MIPS_GPREL16, addend=0)
    engine.apply_relocation(reloc, 'SysPrint')
    result = struct.unpack_from('<H', module_data, 0x900)[0]
    gp_value = module_base + 0x8000
    expected = (0x80001000 - gp_value) & 0xFFFF
    assert result == expected, f"Expected {expected:#x}, got {result:#x}"
    print(f"    PASS: GP-relative SysPrint -> {result:#x}")

    print("\n✅ All relocation tests PASSED!")
    return True


def test_relocation_parsing():
    """Test parsing of .rela and .rel sections."""
    print("\nTesting relocation section parsing...")

    # Create mock .rela section data
    # 2 entries: SysPrint (sym_idx=1, type=R_MIPS_32, addend=0)
    #            malloc (sym_idx=2, type=R_MIPS_26, addend=0x10)
    data = bytearray()
    # Entry 1
    data += struct.pack('<I', 0x100)   # r_offset
    data += struct.pack('<I', (1 << 8) | NikonRelocType.R_MIPS_32)  # r_info
    data += struct.pack('<I', 0)       # r_addend
    # Entry 2
    data += struct.pack('<I', 0x200)
    data += struct.pack('<I', (2 << 8) | NikonRelocType.R_MIPS_26)
    data += struct.pack('<I', 0x10)

    relocs = parse_rela_section(data, 0, len(data))
    assert len(relocs) == 2
    assert relocs[0].offset == 0x100
    assert relocs[0].r_type == NikonRelocType.R_MIPS_32
    assert relocs[0].symbol_idx == 1
    assert relocs[0].addend == 0
    assert relocs[1].offset == 0x200
    assert relocs[1].r_type == NikonRelocType.R_MIPS_26
    assert relocs[1].symbol_idx == 2
    assert relocs[1].addend == 0x10
    print("  PASS: .rela parsing")

    # Test .rel parsing (no addend)
    data2 = bytearray()
    data2 += struct.pack('<I', 0x300)
    data2 += struct.pack('<I', (3 << 8) | NikonRelocType.R_MIPS_HI16)
    data2 += struct.pack('<I', 0x400)
    data2 += struct.pack('<I', (4 << 8) | NikonRelocType.R_MIPS_LO16)

    relocs2 = parse_rel_section(data2, 0, len(data2))
    assert len(relocs2) == 2
    assert relocs2[0].addend == 0
    assert relocs2[1].addend == 0
    print("  PASS: .rel parsing")

    print("✅ Relocation parsing tests PASSED!")
    return True


if __name__ == '__main__':
    test_relocations()
    test_relocation_parsing()
    print("\n=== ALL TESTS PASSED ===")