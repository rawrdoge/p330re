#!/usr/bin/env python3
"""Audit the numeric claims in the Round-6 ledger / evidence notes against the REAL images.

Usage (from the repo root):
    python3 audit_real_images.py [--fw p330_unmodified_firmware.bin] [--cand p330_from_official_updater.bin]
                                 [--scripts scripts]

It is independent of regression_suite.py: it re-reads headers, container words, string/symbol offsets, entropy
ranges and the MD5/SHA-1 constant lead straight from the bytes and compares them with what the ledger and the
evidence notes quote. Exit 0 iff every audited item passes. FINDING lines are observations, not failures.
"""
import argparse
import hashlib
import math
import os
import struct
import sys
from collections import Counter
from functools import reduce
from math import gcd

ap = argparse.ArgumentParser()
ap.add_argument("--fw", default="p330_unmodified_firmware.bin")
ap.add_argument("--cand", default="p330_from_official_updater.bin")
ap.add_argument("--scripts", default="scripts")
a = ap.parse_args()
for p in (a.fw, a.cand, os.path.join(a.scripts, "addr_map.py")):
    if not os.path.isfile(p):
        sys.exit("not found: " + p)
sys.path.insert(0, a.scripts)
import addr_map as A  # noqa: E402

with open(a.fw, "rb") as f:
    FW = f.read()
with open(a.cand, "rb") as f:
    P = f.read()
res = []


def chk(cid, cond, detail=""):
    res.append((cid, bool(cond)))
    print("  [%s] %s %s" % ("PASS" if cond else "FAIL", cid, detail))


def u32(o, n=8):
    return struct.unpack_from("<%dI" % n, P, o)


def entropy(b):
    c = Counter(b)
    n = len(b)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def sha(b):
    return hashlib.sha256(b).hexdigest()


def elf(o):
    h = P[o:o + 52]
    e, po = struct.unpack_from("<II", h, 24)
    n = struct.unpack_from("<H", h, 44)[0]
    return e, [struct.unpack_from("<8I", P, o + po + 32 * i) for i in range(n)]


print("== images ==")
chk("R6-src-001", len(FW) == 81264928 and sha(FW) == "97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3", "firmware size + sha256")
chk("R6-cipher-002 (hash only)", sha(P) == "39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518", "candidate sha256")
chk("EVID-R6-001 git blob sha1", hashlib.sha1(b"blob %d\0" % len(FW) + FW).hexdigest().startswith("28472b11"))
t1off = 32 + 6911 * 256
chk("R6-cipher-003", sorted(FW[t1off:t1off + 256]) == list(range(256)) and t1off == 0x1AFF20, "record 6911 @0x1AFF20 is a permutation")
chk("EVID-R6-003 first bytes", FW[t1off:t1off + 8].hex() == "c4757056839ba6f4")
chk("R6-adj-001", len(set(P[t1off:t1off + 256])) == 1, "candidate record 6911 constant")

print("\n== blind anchors (R6-cipher-004): per-string breakdown ==")
FIT = {0x0A, 0x13, 0x4B, 0xC0, 0xC1, 0xC6, 0xC7}
strs = [b'Nikon/Crossball', b'Zburn/Burn/', b'Zburn/Download/', b'MonitorSetJtag', b'HceCheckUSBBoot', b'HcePreBoot',
        b'UsbOnWriteFlash', b'UartOnWriteFlashBurst', b'BurnHashManager', b'Recover Area Enabled', b'Restore boot header',
        b'ROM BOOT HEADER Sector', b'Hash verify success!', b'Received hash', b'Calculated hash', b'BlockIsBad',
        b'fPCM_W_PTP_', b'PtpUsbAgent', b'VideoClassUsbAgent', b'CustomUsbAgent', b'MultiUsbAgent', b'HceUsbInit',
        b'OnMonitorCmd', b'DebugInit', b'sg_waitForJtag', b'bMON_Zoom_WiFi', b'fMON_API_GetWiFiZoomTargetPosition',
        b'ADP5046', b'EN-EL12', b'Express Logic', b'Ver.0A.06.00.0E', b'ThreadX']
passed, absent, skipped = [], [], []
for s in strs:
    o = P.find(s)
    if o < 0:
        absent.append(s.decode())
    elif A.block_residue(o) in FIT:
        skipped.append(s.decode())
    else:
        passed.append(s.decode())
elf_ok = sum(1 for eo in (0x450, 0x806da0, 0x80b424) if P[eo:eo + 4] == b"\x7fELF" and P[eo + 4] == 1 and P[eo + 5] == 1
             and struct.unpack_from("<HH", P, eo + 16) == (2, 8))
print("   strings: %d pass, %d skipped as fit residues, %d ABSENT from the image: %s" % (len(passed), len(skipped), len(absent), absent))
print("   ELF header anchors: %d/3" % elf_ok)
chk("R6-cipher-004", len(passed) + elf_ok == 27, "%d strings + %d ELF = %d (ledger: 27)" % (len(passed), elf_ok, len(passed) + elf_ok))
for s in absent:
    forms = [s.encode(), s.encode().lower(), s.encode("utf-16le"), s.encode("utf-16be")]
    print("   FINDING: anchor %s is in the anchor list but absent from BOTH images in ascii/lower/UTF-16 forms: %s"
          % (s, all(P.find(x) < 0 and FW.find(x) < 0 for x in forms)))

print("\n== ELF headers (R6-img-001/003/004, EVID-R6-005, R6-adj-005) ==")
h = P[0x450:0x450 + 52]
entry, phoff = struct.unpack_from("<II", h, 24)
phnum = struct.unpack_from("<H", h, 44)[0]
ph = [struct.unpack_from("<8I", P, 0x450 + phoff + 32 * i) for i in range(phnum)]
chk("R6-img-001", h[:4] == b"\x7fELF" and h[4] == 1 and h[5] == 1 and struct.unpack_from("<HH", h, 16) == (2, 8) and entry == 0x80010000
    and phnum == 4 and all(p[0] == 1 for p in ph) and ph[0][2] == 0xBFC20000 and any(p[2] <= entry < p[2] + p[5] for p in ph)
    and all(0x450 + p[1] + p[4] <= len(P) for p in ph), "ELF32 LE EXEC MIPS, entry 0x%08X, 4 PT_LOAD, PT[0] vaddr 0x%08X" % (entry, ph[0][2]))
e3, p3 = elf(0x806da0)
chk("R6-img-003", e3 == 0x80000600 and len(p3) == 1 and (p3[0][2], p3[0][4], p3[0][5]) == (0x80998c80, 0x4630, 0x13680))
eh, ph4 = elf(0x80b424)
chk("R6-img-004", eh == 0x80000600 and len(ph4) == 2 and (ph4[0][4], ph4[0][5], ph4[1][4], ph4[1][5]) == (0x2715bc, 0x889400, 0x69bf0, 0xa67ac)
    and (0x80b424 + ph4[0][1], 0x80b424 + ph4[1][1]) == (0x80B498, 0xA7CA54), "entry 0x%X, containers @0x80B498/0xA7CA54" % eh)
fe, fp = elf(0x7542bc)
chk("EVID-R6-005 false ELF @0x7542bc", len(fp) == 1 and fp[0][4] == 0xc9c2e359, "filesz 0x%X exceeds the image" % fp[0][4])
chk("EVID-R6-005 bytes @0x202910", P[0x202910:0x202918].hex() == "82b8b1bbfcfcfcfd")
chk("R6-adj-005 exactly 4 ELF magics", P.count(b"\x7fELF") == 4, "count=%d" % P.count(b"\x7fELF"))
print("   FINDING: addr_map main.* rows vs the real program headers (table value vs 0x450 + p_offset):")
for s, p in zip([s for s in A.SEGMENTS if s.name.startswith("main.")], ph):
    print("     %-13s table file_lo=0x%-6X real file offset=0x%-6X %s" % (
        s.name, s.file_lo, 0x450 + p[1], "(table is ELF-relative)" if s.file_lo == p[1] else "(differs in another way)" if s.file_lo != 0x450 + p[1] else "(absolute)"))

print("\n== container words (EVID-R6-007, R6-img-005, EVID-R6-008) ==")
chk("EVID-R6-007 code header", u32(0x80B498) == (2, 0xb014, 0x2100, 0x7805d0, 0x69001, 0x12840, 0x80f, 0x2bbd0))
chk("EVID-R6-007 data header", u32(0xA7CA54) == (2, 0xaf68, 0x2480, 0x8c05d4, 0x1b004, 0x80f, 0x80f, 0x80f))
chk("R6-img-005 phdr", u32(0x360344) == (1, 0x54, 0x8014eb00, 0xc014eb00, 0x224e48, 0x3b4e80, 7, 0x20))
chk("EVID-R6-008 first container", u32(0x360364) == (2, 0x8648, 0x2900, 0x940564, 0x6a001, 0x1a854, 0x10845, 0x80f))
marks = [o for o in range(0x360364, 0x360364 + 0x224e48, 4) if struct.unpack_from("<I", P, o)[0] == 2]
chk("EVID-R6-008 159 markers, gap gcd 4", len(marks) == 159 and reduce(gcd, [b - a for a, b in zip(marks, marks[1:])]) == 4, "count=%d" % len(marks))

print("\n== offsets and symbols quoted in the evidence notes ==")
for nm, s, off in [("ModInsertModuleFromElf", b"ModInsertModuleFromElf", 0x215249), (".mod.header", b".mod.header", 0xb3c147),
                   ("A:\\Apps\\Avf.mod", b"A:\\Apps\\Avf.mod", 0x4cde13d), ("Hash verify success!", b"Hash verify success!", 0x8f580),
                   ("Nikon/Crossball", b"Nikon/Crossball", 0xb62c77)]:
    chk("first %s @0x%X" % (nm, off), P.find(s) == off)
chk("R6-vlc-002 / EVID-R6-006 words", P[0x2CFBDC:0x2CFBDC + 16].hex() == "d0ffbd2701000624010005241800b0af")
for line in (b"c00ca528 t IP_Execute", b"c00a009c T CreateInflater", b"c00c9740 T InflatingStreamDecode",
             b"c00c9eb8 T InflateProcessorCreate", b"c00ca860 t IP_SubmitJob", b"c00cb188 t gsInflateProcessor"):
    chk("EVID-024 " + line.decode(), P.find(line) >= 0)
lo, hi = 0x205eb4, 0x35410c
code = [0x2CFBDC, 0x2158E0, 0x215A5C, 0x215A94, 0x215B5C, 0x215F68, 0x215FAC, 0x2162C8, 0x216378]
chk("R6-img-002 function code inside ph3 range", all(lo <= o < hi for o in code), "IP_Execute + 8 relocation handlers")
chk("R6-img-002 ph3 maps IP_Execute", A.file_to_fw_paddr(0x2CFBDC, "ph3.runtime") == 0xc00ca528)

print("\n== 0x2410000 region (R6-adj-004, EVID-R6-013) ==")
base, ln = 0x2410000, 42598400
es = [entropy(P[o:o + 65536]) for o in range(base, base + ln - 65536, 65536 * 16)]
chk("EVID-R6-013 entropy range", min(es) >= 7.93 and max(es) <= 7.997, "min=%.3f max=%.3f (quoted 7.93-7.996)" % (min(es), max(es)))
chk("EVID-R6-013 header", P[base:base + 6].hex() == "062b2b2b292b" and P.find(b"NTT DATA CCS", base, base + 0x40000) >= 0
    and P.find(b"WHOLE WORLD", base, base + ln) >= 0)

print("\n== open-question anchors ==")
loads = [(p[2], p[2] + p[5]) for p in ph]
chk("R6-open-001 JAL 0x804F093C outside main PT_LOADs", not any(lo_ <= 0x804F093C < hi_ for lo_, hi_ in loads))
w = u32(0x38f98, 4)
chk("R6-open-007 lead @0x38f98 loads MD5/SHA-1 init constants",
    [x >> 16 for x in w[:3]] == [0x3c08, 0x3c06, 0x3c02] and [x & 0xFFFF for x in w[:3]] == [0x6745, 0xefcd, 0x98ba],
    "lui halves 0x6745 0xefcd 0x98ba (0x67452301 0xEFCDAB89 0x98BADCFE)")

print("\n== summary ==")
bad = [c for c, ok in res if not ok]
print("%d/%d audited items pass%s" % (len(res) - len(bad), len(res), "" if not bad else " | FAILED: %s" % bad))
sys.exit(1 if bad else 0)
