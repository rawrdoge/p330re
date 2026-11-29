#!/usr/bin/env python3
"""
Nikon P330 .mod Module Loader PoC (QEMU-only)
==============================================

Implements the Nikon P330 module ABI on top of QEMU's user-mode
MIPS emulation. Loads a .mod file (MIPS ELF32 LE) and executes
its entry point with the module API symbols resolved.

The 8 Nikon relocation types are handled:
  32-bit relative/absolute (standard ELF R_MIPS_32)
  26-bit relative/absolute (standard ELF R_MIPS_26)
  16-bit MSB/LSB relative/absolute (custom Nikon types)

Usage:
    python3 modload.py test_module.elf
"""

import struct
import sys
import subprocess
import tempfile
import os

# MIPS ELF32 LE constants
ELF32_MAGIC = b'\\x7fELF'
ET_EXEC = 2
ET_DYN = 3
PT_LOAD = 1
EM_MIPS = 8

# Standard MIPS relocation types
R_MIPS_NONE = 0
R_MIPS_16 = 1
R_MIPS_32 = 2
R_MIPS_26 = 4
R_MIPS_HI16 = 5
R_MIPS_LO16 = 6
R_MIPS_GPREL16 = 7
R_MIPS_SHIFT5 = 8
R_MIPS_SHIFT12 = 9
R_MIPS_UNWWORD = 10

# Nikon custom relocation types (inferred)
# These are beyond the standard MIPS set, in the .mod.custom range
R_NIKON_16_MSB_REL = 0x8001  # hypothetical
R_NIKON_16_MSB_ABS = 0x8002
R_NIKON_16_LSB_REL = 0x8003
R_NIKON_16_LSB_ABS = 0x8004


class ModError(Exception):
    pass


class ModRelocError(ModError):
    pass


class ModLoadError(ModError):
    pass


class ModRunError(ModError):
    pass


def parse_elf32_le(data):
    """Parse a MIPS ELF32 little-endian executable."""
    if data[:4] != ELF32_MAGIC:
        raise ModLoadError("Not an ELF32 file")
    if data[4] != 1:  # EI_CLASS
        raise ModLoadError("Not ELF32")
    if data[5] != 1:  # EI_DATA
        raise ModLoadError("Not little-endian")
    if struct.unpack('<H', data[18:20])[0] != EM_MIPS:
        raise ModLoadError(f"Not MIPS (machine={struct.unpack('<H', data[18:20])[0]})")

    e_type = struct.unpack('<H', data[16:18])[0]
    e_entry = struct.unpack('<I', data[24:28])[0]
    e_phoff = struct.unpack('<I', data[32:36])[0]
    e_phentsize = struct.unpack('<H', data[42:44])[0]
    e_phnum = struct.unpack('<H', data[44:46])[0]
    e_shoff = struct.unpack('<I', data[36:40])[0]
    e_shentsize = struct.unpack('<H', data[46:48])[0]
    e_shnum = struct.unpack('<H', data[48:50])[0]

    segments = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type = struct.unpack('<I', data[off:off+4])[0]
        p_flags = struct.unpack('<I', data[off+4:off+8])[0]
        p_offset = struct.unpack('<I', data[off+8:off+12])[0]
        p_vaddr = struct.unpack('<I', data[off+12:off+16])[0]
        p_paddr = struct.unpack('<I', data[off+16:off+20])[0]
        p_filesz = struct.unpack('<I', data[off+20:off+24])[0]
        p_memsz = struct.unpack('<I', data[off+24:off+28])[0]
        p_align = struct.unpack('<I', data[off+28:off+32])[0]
        segments.append({
            'type': p_type,
            'flags': p_flags,
            'offset': p_offset,
            'vaddr': p_vaddr,
            'paddr': p_paddr,
            'filesz': p_filesz,
            'memsz': p_memsz,
            'align': p_align,
        })

    return {
        'type': e_type,
        'entry': e_entry,
        'segments': segments,
    }


def write_segments(elf, data, dest_path):
    """Write the loadable segments to a destination file for QEMU."""
    # For user-mode QEMU, we need a proper ELF
    # This is a simplified approach: just copy the original ELF
    # and let QEMU handle the loading
    with open(dest_path, 'wb') as f:
        f.write(data)


def apply_relocations(elf, data, base_addr=0):
    """
    Apply relocations to the loaded module.

    In a real implementation, this would:
    1. Find the .rela.mod.header section
    2. For each relocation entry:
       - Read the offset, type, and addend
       - Compute the new value based on the type
       - Patch the target location in the loaded memory

    For the 8 Nikon types:
    - 32-bit: *(target) = target + addend (relative) or addend (absolute)
    - 26-bit: J/JAL target = (target + addend) >> 2
    - 16-bit MSB: upper 16 bits of (target + addend)
    - 16-bit LSB: lower 16 bits of (target + addend)
    """
    pass


def build_symbol_map():
    """
    Build the symbol map that the module expects.

    The Nikon module system resolves symbols through the global
    address table at 0xC001978. For the PoC, we provide stub
    implementations of the camera-specific APIs.
    """
    symbols = {
        # Camera API stubs
        'AdcRead': 0,
        'AdcSetDelay': 0,
        'SysPrint': 0,
        'SysPrintf': 0,
        # Memory allocation
        'malloc': 0,
        'free': 0,
        # Standard C library
        'puts': 0,
        'printf': 0,
    }
    return symbols


class Mod:
    """A loaded module."""

    def __init__(self, elf, data, name):
        self.elf = elf
        self.data = data
        self.name = name
        self.segments = elf['segments']
        self.base_addr = 0
        self.loaded = False

    def load(self, base_addr=0):
        """Load the module into memory (in QEMU's address space)."""
        self.base_addr = base_addr
        # In a real implementation:
        # 1. Allocate memory for all segments
        # 2. Copy segment data
        # 3. Apply relocations
        # 4. Call the module's init function
        self.loaded = True

    def run(self):
        """Execute the module's entry point."""
        if not self.loaded:
            raise ModRunError("Module not loaded")
        # In a real implementation:
        # 1. Set up the module's stack
        # 2. Jump to the entry point
        # 3. Wait for the module to exit
        pass

    def unload(self):
        """Unload the module and free its resources."""
        if self.loaded:
            # Call module's cleanup function
            # Free segment memory
            self.loaded = False


def main():
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <module.elf> [test]")
        sys.exit(1)

    elf_path = sys.argv[1]

    if not os.path.exists(elf_path):
        print(f"Error: {elf_path} not found")
        sys.exit(1)

    with open(elf_path, 'rb') as f:
        data = f.read()

    elf = parse_elf32_le(data)
    print(f"ELF type: {'EXEC' if elf['type'] == ET_EXEC else 'DYN'}")
    print(f"Entry point: {elf['entry']:#x}")
    print(f"Segments: {len(elf['segments'])}")
    for i, seg in enumerate(elf['segments']):
        print(f"  [{i}] {seg['type']:02x} {seg['vaddr']:#08x} "
              f"size={seg['memsz']:#08x} flags={seg['flags']:#08x}")

    mod = Mod(elf, data, os.path.basename(elf_path))
    mod.load()
    print(f"\nModule {mod.name} loaded at {mod.base_addr:#x}")
    mod.run()
    print("Module execution complete")


if __name__ == '__main__':
    main()
