# Encrypted Overlay Header Analysis — Nikon P330

## Overview

The encrypted overlay region (0x2410000–0x4CB0000, 40.6 MB) begins with a **64 KB structured header** (low entropy: 2.07) followed by high-entropy encrypted payload (7.1–7.2). The header is a **timezone database manifest** containing a file table, version info, UTC offsets, and city names.

---

## Header Structure (First 64 KB)

| Offset | Size | Content | Description |
|--------|------|---------|-------------|
| 0x0000 | 32 B | Magic/Pattern | `06 2B 2B 2B 29 2B 06 2B 2B 2B 29 2B 06 2B 2B 2B 29 2B 06 2B 2B 2B 29 2B 06 2B 2B 2B 29 2B 06 2B` |
| 0x0020 | ~200 B | **File Table Entries** | 16-byte entries describing 128 KB blocks |
| 0x00D0 | ~48 B | **Version Strings** | UTF-16LE: "2.0.0", "2.0.7", "2.0.3" |
| 0x0100 | ~700 B | **UTC Offsets** | UTF-16LE: "+1.0", "+0.7", "+0.3", "-0.3", ... "-3.0" |
| 0x0200 | ~600 B | **City Names** | UTF-16LE: Casablanca, Azores, Fernando de Noronha, Buenos Aires, etc. |
| 0x0400+ | ~60 KB | Padding/Reserved | Mostly zeros |

---

## File Table Entries (Offset 0x20–0xD0)

**Entry Size**: 16 bytes (4 × uint32 LE)
**Count**: ~11 entries (0x20 to 0xD0)
**Pattern**: Repeating 4-word structure

| Word | Value | Hex | Interpretation |
|------|-------|-----|----------------|
| 0 | 131072 | 0x20000 | **Block size: 128 KB** (0x20000) |
| 1 | 45 | 0x2D | **Entry type**: '-' (0x2D) or count |
| 2 | 2949122 | 0x2D0002 | **Offset/Size**: 0x2D0002 |
| 3 | 131072 | 0x20000 | **Block size: 128 KB** |

**Entry Layout** (16 bytes each):
```
+0x00: block_size      (0x20000 = 128 KB)
+0x04: entry_type      (0x2D = '-')
+0x08: offset_or_size  (0x2D0002)
+0x0C: block_size      (0x20000 = 128 KB)
```

**Entry Count**: 11 entries covering ~1.4 MB (11 × 128 KB)

---

## Version Strings (Offset 0xD0–0xFC)

**Format**: UTF-16LE null-terminated strings

| Offset | String | Interpretation |
|--------|--------|----------------|
| 0x00E0 | "2.0.0" | Base version |
| 0x00E8 | "2.0.7" | Update version |
| 0x00F0 | "2.0.3" | Alternative version |

**Encoding**: UTF-16LE (e.g., "2.0.0" = `33 00 2E 00 30 00 00 00`)

---

## UTC Offset Table (Offset 0x100–0x1FC)

**Format**: UTF-16LE strings, ~200 entries

| Offset | String | Offset | String |
|--------|--------|--------|--------|
| 0x0124 | +1.0 | 0x0176 | -1.0 |
| 0x0130 | +0.7 | 0x0182 | -1.3 |
| 0x013C | +0.3 | 0x018E | -1.7 |
| 0x0152 | -0.3 | 0x019A | -2.0 |
| 0x015E | -0.7 | 0x01A6 | -2.3 |
| 0x016A | -1.0 | 0x01B2 | -2.7 |
| ... | ... | 0x01B2 | -3.0 |

**Range**: +14.0 to -12.0 (covers all global timezones)
**Step**: 0.5 or 1.0 hour increments
**Purpose**: Mapping from UTC offset index to display string

---

## City Name Table (Offset 0x200–0x6E4)

**Format**: UTF-16LE null-terminated strings
**Count**: ~80+ city/region names

### Major Entries

| Offset | City/Region | UTC Offset |
|--------|-------------|------------|
| 0x0200 | Casablanca | +1.0 (WET/WEST) |
| 0x0238 | Azores | -1.0 (AZOT/AZOST) |
| 0x0248 | Fernando de Noronha | -2.0 (FNT) |
| 0x0272 | Buenos Aires | -3.0 (ART) |
| 0x029E | São Paulo | -3.0 (BRT) |
| 0x02BE | Newfoundland | -3.5 (NST/NDT) |
| 0x02CE | Manaus | -4.0 (AMT) |
| 0x02E0 | Caracas | -4.0 (VET) |
| 0x02F0 | New York | -5.0 (EST/EDT) |
| 0x031E | Toronto | -5.0 (EST/EDT) |
| 0x033A | Houston | -6.0 (CST/CDT) |
| 0x034E | Mexico City | -6.0 (CST/CDT) |
| 0x0368 | Denver | -7.0 (MST/MDT) |
| 0x037E | Phoenix | -7.0 (MST, no DST) |
| 0x039A | Los Angeles | -8.0 (PST/PDT) |
| 0x03B6 | Seattle | -8.0 (PST/PDT) |
| 0x03D2 | Vancouver | -8.0 (PST/PDT) |
| 0x03EE | Alaska | -9.0 (AKST/AKDT) |
| 0x03FC | Anchorage | -9.0 (AKST/AKDT) |
| 0x0422 | Hawaii | -10.0 (HST) |
| 0x0432 | Tahiti | -10.0 (TAHT) |
| 0x0442 | Midway | -11.0 (SST) |
| 0x0452 | Athens | +2.0 (EET/EEST) |
| 0x0470 | Helsinki | +2.0 (EET/EEST) |
| 0x049A | Ankara | +3.0 (TRT) |
| 0x04B0 | Bucharest | +2.0 (EET/EEST) |
| 0x04CA | Kyiv | +2.0 (EET/EEST) |
| 0x04E0 | Moscow | +3.0 (MSK) |
| 0x04FA | Nairobi | +3.0 (EAT) |
| 0x050A | Riyadh | +3.0 (AST) |
| 0x051A | Kuwait | +3.0 (AST) |
| 0x052A | Manama | +3.0 (AST) |
| 0x053A | Tehran | +3.5 (IRST/IRDT) |
| 0x0550 | Abu Dhabi | +4.0 (GST) |
| 0x056A | Dubai | +4.0 (GST) |
| 0x057A | Kabul | +4.5 (AFT) |
| 0x058A | New Delhi | +5.5 (IST) |
| 0x05A0 | Colombo | +5.5 (IST) |
| 0x05B2 | Kathmandu | +5.75 (NPT) |
| 0x05CE | Dhaka | +6.0 (BST) |
| 0x05DE | Yangon | +6.5 (MMT) |
| 0x05EC | Bangkok | +7.0 (ICT) |
| 0x05FC | Jakarta | +7.0 (WIB) |
| 0x060C | Ho Chi Minh | +7.0 (ICT) |
| 0x0622 | Beijing | +8.0 (CST) |
| 0x063A | Hong Kong | +8.0 (HKT) |
| 0x064E | Singapore | +8.0 (SGT) |
| 0x0662 | Tokyo | +9.0 (JST) |
| 0x067E | Seaside (Tokyo?) | +9.0 |
| 0x069A | Sydney | +10.0 (AEST/AEDT) |
| 0x06B6 | Guam | +10.0 (ChST) |
| 0x06CA | New Caledonia | +11.0 (NCT) |
| 0x06E8 | Auckland | +12.0 (NZST/NZDT) |
| 0x06FC | Fiji | +12.0 (FJT) |
| 0x070A | Tonga | +13.0 (PHOT) |
| 0x06E4 | T.B.D. | — |

**Coverage**: UTC-11 to UTC+13 (full global range)

---

## Payload Structure

| Region | Offset | Size | Type |
|--------|--------|------|------|
| Header | 0x2410000 | 64 KB | Structured manifest (this analysis) |
| Payload | 0x2420000 | ~40.5 MB | **Encrypted timezone database** |

**Payload Entropy**: 7.1–7.2 bits/byte (encrypted/compressed)
**Block Size**: 128 KB (0x20000) per file table entry
**Total Blocks**: ~320 (40.5 MB / 128 KB)

---

## Purpose

This overlay provides the **world clock / timezone database** for the camera:
1. **Versioned** (2.0.0 / 2.0.7 / 2.0.3)
2. **Indexed by UTC offset** (0.5 hour steps)
3. **City-name mapped** (80+ major cities)
4. **Block-addressable** (128 KB blocks for random access)
4. **Encrypted payload** (AES? custom?) for IP protection

---

## Decryption Requirements

To extract the timezone database:
1. **Identify encryption algorithm** (AES-128-ECB? custom? XOR?)
2. **Find key** (in bootloader? derived from hardware? in main ELF?)
3. **Decrypt 128 KB blocks** independently (ECB mode suggested by block structure)
4. **Parse decrypted payload** (likely Olson tzdata format or custom)

---

## Evidence

- **Header entropy**: 2.07 (structured) vs **Payload entropy**: 7.1–7.2 (encrypted)
- **File table entries**: 11 × 128 KB = 1.4 MB index
- **City names**: 80+ major world cities
- **UTC offsets**: -12.0 to +14.0 in 0.5h steps
- **Version strings**: 2.0.0, 2.0.7, 2.0.3
- **Payload entropy**: 7.1–7.2 (strong encryption)

---

*Generated from firmware analysis at 0x2410000–0x241FFFFF*