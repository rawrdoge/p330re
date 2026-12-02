#!/usr/bin/env python3
"""addr_map.py — Segment and ownership map for P330 firmware.

CRITICAL CONVENTION (R6-addr-003):
The four main.* segment offsets below are ELF3-RELATIVE (p_offset),
NOT absolute file offsets.
Absolute file offset = 0x450 (main ELF header offset) + p_offset.
Use elf3_to_file() and file_to_elf3() to convert between scales.
DO NOT mix scales. Mixing scales is a silent false positive.
"""

MAIN_ELF_BASE = 0x450

MAIN_SEGMENTS = {
    "bootvec": {"p_offset": 0xB4, "vaddr": 0x80010000, "abs_file": 0x504},
    "pt1": {"p_offset": 0x15BC, "vaddr": 0x800115BC, "abs_file": 0x1A0C},
    "code": {"p_offset": 0x1760, "vaddr": 0x80011760, "abs_file": 0x1BB0},
    "data": {"p_offset": 0xA7F40, "vaddr": 0x800B7F40, "abs_file": 0xA8390},
}

def elf3_to_file(elf3_offset: int) -> int:
    return MAIN_ELF_BASE + elf3_offset

def file_to_elf3(abs_file_offset: int) -> int:
    return abs_file_offset - MAIN_ELF_BASE

def get_abs_file(segment_name: str) -> int:
    return MAIN_SEGMENTS[segment_name]["abs_file"]

PH3_PAYLOAD = {"file_start": 0x205EB4, "file_end": 0x35410C, "kseg0_vaddr": 0x80000800, "fw_paddr": 0xC0000800}
HCE_ELF = {"abs_file": 0x80B424, "entry": 0x80000600, "code_container": 0x80B498, "data": 0xA7CA54}
CONTAINER_CHAIN_PHDR = {"abs_file": 0x360344, "payload": 0x360364, "vaddr": 0x8014EB00, "paddr": 0xC014EB00}
VLC_MMIO = {"kseg1": 0xB9800000, "phys": 0x19800000}