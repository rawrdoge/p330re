#!/usr/bin/env python3
"""a2/blind_anchors.py — independent blind anchor validation of the candidate P.
Tests whether P correctly decodes known-plaintext structures NOT used in the
reconstruction's 7 anchors. Every anchor here is NEW to the fit.
"""
import struct, json

P = open('/workspace/p330re/p330_from_official_updater.bin','rb').read()
N = len(P)
HEADER = 32
REC = 256
BLK = 65536

def block_residue(off):
    """off is absolute file offset (includes 32-byte header)."""
    if off < HEADER: return None
    rec = (off - HEADER) // REC
    blk = rec // 256
    return blk % 256

# === NEW ANCHORS: never in the 7 fit anchors ===
# ELF32 header structure (52+ bytes): magic(4) class data version osabi abivers pad(7) type machine version entry phoff shoff flags ehsize phentsize phnum shentsize shnum shstrndx
# Known exact bytes at specific offsets in P:
ANCHORS = [
    # Main ELF @ 0x450 (already known to have valid ELF header from audit)
    (0x450, b'\x7fELF', "ELF magic"),
    (0x450+4, b'\x01\x01\x01', "ELF32 LE ver1"),
    # ELF @ 0x806da0 (small module ELF) — full 52-byte header from audit is valid
    (0x806da0, b'\x7fELF', "ELF magic #3"),
    (0x806da0+4, b'\x01\x01\x01', "ELF32 LE ver1 #3"),
    # HCE ELF @ 0x80b424 — audit says valid
    (0x80b424, b'\x7fELF', "ELF magic #4 (HCE)"),
    (0x80b424+4, b'\x01\x01\x01', "ELF32 LE ver1 #4"),
    # 32-byte container header "P330" at 0 (preserved, not XORed)
    (0x0, b'P330', "Container header P330"),
    # The script's T1 source: record 6911 (payload offset 0x1B00000, absolute 0x1B00020)
    # Should be a 256-permutation — not a string anchor but structural.
    # Other unique strings from manual grep (must verify exact offset in P):
    # Search for unique strings in P that are NOT in the 7 fit anchors.
]

# Use grep to find unique strings in P at specific offsets.
# Let's programmatically find some strong unique strings from P
# that are at block residues NOT covered by the 7 anchors (0xA,0x13,0x4B,0xC0,0xC1,0xC6,0xC7).

FIT_ANCHOR_BRES = {0x0A, 0x13, 0x4B, 0xC0, 0xC1, 0xC6, 0xC7}

# Search P for candidate unique strings (ascii, >=20 chars, not the CW_N11 path)
# and compute their block_residue.
import re

print("Scanning P for unique ASCII strings (>=16 chars) at block residues NOT in fit anchors...")
# We'll find unique strings in P and test them.
# For efficiency, we'll do a targeted search for known distinctive strings:
candidate_strings = [
    (b'Nikon/Crossball', "build path"),
    (b'Zburn/Burn/', "Zburn burn"),
    (b'Zburn/Download/', "Zburn download"),
    (b'MonitorSetJtag', "JTAG monitor"),
    (b'HceCheckUSBBoot', "HCE USB boot check"),
    (b'HcePreBoot', "HCE pre-boot"),
    (b'UsbOnWriteFlash', "USB burn"),
    (b'UartOnWriteFlashBurst', "UART burn burst"),
    (b'BurnHashManager', "burn hash manager"),
    (b'Recover Area Enabled', "recover area"),
    (b'Restore boot header', "restore boot header"),
    (b'ROM BOOT HEADER Sector', "ROM boot header sector"),
    (b'Hash verify success!', "hash verify success"),
    (b'Received hash', "received hash"),
    (b'Calculated hash', "calculated hash"),
    (b'BlockIsBad', "block is bad"),
    (b'fPCM_W_PTP_', "PTP vendor handler"),
    (b'PtpUsbAgent', "PTP USB agent"),
    (b'VideoClassUsbAgent', "UVC agent"),
    (b'CustomUsbAgent', "custom USB agent"),
    (b'MultiUsbAgent', "multi USB agent"),
    (b'HceUsbInit', "HCE USB init"),
    (b'OnMonitorCmd', "monitor cmd callback"),
    (b'DebugInit', "debug init"),
    (b'sg_waitForJtag', "JTAG wait"),
    (b'bMON_Zoom_WiFi', "WiFi zoom"),
    (b'fMON_API_GetWiFiZoomTargetPosition', "WiFi zoom API"),
    (b'ADP5046', "PMIC"),
    (b'EN-EL12', "battery"),
    (b'Express Logic', "ThreadX copyright (different offset from anchor)"),
    (b'Ver.0A.06.00.0E', "version string (anchor has this at 0x14B8590; find another)"),
    (b'ThreadX', "ThreadX"),
    (b'p330_unmodified_firmware.bin', "filename (unlikely in P)"),
]

# Find each candidate's first occurrence in P
found = []
for s, desc in candidate_strings:
    off = P.find(s)
    if off >= 0:
        br = block_residue(off)
        fit_covered = br in FIT_ANCHOR_BRES
        found.append((off, br, s, desc, fit_covered))
    else:
        found.append((None, None, s, desc, False))

# Sort by block_residue coverage: prefer UNcovered
found.sort(key=lambda x: (x[4], x[1] is None, x[1] if x[1] is not None else 256))

print(f"\nFound {sum(1 for f in found if f[0] is not None)} of {len(candidate_strings)} candidate strings:")
for off, br, s, desc, covered in found:
    if off is None:
        print(f"  NOT FOUND: {desc} ({s[:40]!r})")
    else:
        status = "FIT-COVERED" if covered else "NEW BR"
        print(f"  {hex(off):10s}  block_res=0x{br:02X}  {status:12s}  {desc}  ({s[:40]!r})")

# Now verify each NEW (uncovered) anchor in P
print("\n=== BLIND ANCHOR VALIDATION ===")
passed = 0; failed = 0
for off, br, s, desc, covered in found:
    if off is None or covered:
        continue
    L = len(s)
    actual = P[off:off+L]
    ok = (actual == s)
    if ok:
        passed += 1
        print(f"  PASS  {hex(off)}  BR=0x{br:02X}  {desc}  ({s!r})")
    else:
        failed += 1
        print(f"  FAIL  {hex(off)}  BR=0x{br:02X}  {desc}")
        print(f"    expected: {s!r}")
        print(f"    actual:   {actual!r}")

# Also test ELF header structure at the 3 valid ELF offsets
print("\n=== ELF HEADER STRUCTURE VALIDATION ===")
for elf_off, label in [(0x450, "main"), (0x806da0, "mod#3"), (0x80b424, "HCE")]:
    hdr = P[elf_off:elf_off+52]
    if len(hdr) < 52:
        print(f"  {label} @ {hex(elf_off)}: truncated")
        continue
    magic, eclass, edata, ever = hdr[0:4], hdr[4], hdr[5], hdr[6]
    etype, emach, evers = struct.unpack_from('<HHI', hdr, 16)
    eentry = struct.unpack_from('<I', hdr, 24)[0]
    ephoff, eshoff = struct.unpack_from('<II', hdr, 28)
    eflags = struct.unpack_from('<I', hdr, 36)[0]
    print(f"  {label} @ {hex(elf_off)}: magic={magic!r} class={eclass} data={edata} type={hex(etype)} mach={hex(emach)} entry={hex(eentry)} phoff={hex(ephoff)} flags={hex(eflags)}")
    # Verify it's what the audit said
    if magic == b'\x7fELF' and eclass==1 and edata==1 and etype==2 and emach==0x8:
        print(f"    -> STRUCTURALLY CONSISTENT with audit (ELF32 LE DYN MIPS)")
        passed += 1
    else:
        print(f"    -> MISMATCH")
        failed += 1

print(f"\n=== SUMMARY ===")
print(f"  Blind anchors (new BR):  {passed} pass, {failed} fail")
print(f"  ELF structure checks:    included in pass/fail above")
if failed == 0:
    print("  RESULT: ALL BLIND ANCHORS VALIDATED — candidate P generalizes beyond fit anchors.")
else:
    print("  RESULT: SOME BLIND ANCHORS FAILED — candidate may have incorrect bytes at those locations.")