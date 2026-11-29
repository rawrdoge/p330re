# P330 Research — Outstanding Work Deliverables

This directory contains the deliverables for the outstanding work package defined in `/workspace/p330re/outstandingwork.md`.

## Directory Structure

```text
ow/
├── README.md                      # This file
├── reports/
│   ├── HCE_RECOVERY.md           # HCE decompression analysis (P0)
│   └── (future: HCE_CALLBACK_MAP.md, MONITOR_PROTOCOL.md, etc.)
├── tools/
│   ├── hce_extract.py            # HCE segment extraction utility
│   └── (future: modload.py, mod_relocations.py, monitor_client.py)
├── extracted/
│   ├── hce_code.bin              # Compressed HCE code segment (2.56 MB)
│   ├── hce_data.bin              # Compressed HCE data segment (433 KB)
│   └── hce_extraction_manifest.json  # Machine-readable metadata
├── disassembly/
│   └── hce/
│       └── inflate_stream_data.md # Annotated MIPS disassembly
├── tests/
│   └── test_hce_extract.py       # Unit tests for extraction
├── examples/
│   └── (future: sample modules, monitor queries)
└── ci/
    └── (future: CI configuration)
```

## Quick Start

### Extract HCE Segments

```bash
cd /workspace/p330re
python3 ow/tools/hce_extract.py p330_from_official_updater.bin ow/extracted
```

Output:
- `ow/extracted/hce_code.bin` — Compressed HCE code segment
- `ow/extracted/hce_data.bin` — Compressed HCE data segment
- `ow/extracted/hce_extraction_manifest.json` — Machine-readable manifest

### Run Tests

```bash
python3 ow/tests/test_hce_extract.py
```

## Completed Work (P0 — HCE Recovery)

### ✅ Deliverables Completed

| Deliverable | Path | Status |
|-------------|------|--------|
| `hce_extract.py` | `ow/tools/hce_extract.py` | ✅ Complete |
| `hce_code.bin` | `ow/extracted/hce_code.bin` | ✅ Complete |
| `hce_data.bin` | `ow/extracted/hce_data.bin` | ✅ Complete |
| `hce_extraction_manifest.json` | `ow/extracted/hce_extraction_manifest.json` | ✅ Complete |
| `hce_disassembly/` | `ow/disassembly/hce/inflate_stream_data.md` | ✅ Complete |
| `HCE_RECOVERY.md` | `ow/reports/HCE_RECOVERY.md` | ✅ Complete |
| Automated tests | `ow/tests/test_hce_extract.py` | ✅ Complete (12 tests passing) |

### 🔬 Key Findings

1. **HCE Format**: Two type-0x02 compressed segments with 32-byte (8×uint32 LE) headers
2. **Compression**: ~3.5:1 ratio (code), ~1.57:1 (data); entropy ~7.73 bits/byte
3. **Decompression**: Hardware-accelerated via **InflateProcessor** (COP2 coprocessor instructions)
4. **Overlay Architecture**: Inflater and HCE callbacks reside in scratchpad/overlay region (0xC0C00000+)
5. **Entry Point**: HCE entry at 0x80000600 not in any PT_LOAD — mapped to scratchpad at runtime

### ⚠️ Current Limitation

**Full decompression requires the camera's hardware InflateProcessor.** The inflater implementation uses custom COP2 instructions (`0x98xxxxxx`, `0x88xxxxxx`, `0xB8xxxxxx`) and writes to hardware register `0xC00CCDB0`. No software fallback path has been identified.

### 📋 Next Steps (from work package)

1. **P1 — HCE Callback/Monitor**: Requires decompressed HCE code segment
2. **P2 — Read-only Monitor Query**: Requires P1 completion
3. **P3 — .mod Module Loader**: Independent, can proceed in parallel
4. **P4 — Physical Interface**: Independent
5. **P5 — QEMU Foundation**: Can begin with extracted segments

## Reproduction

```bash
# Full reproduction from original artifacts
cd /workspace/p330re

# 1. Verify firmware integrity
sha256sum p330_from_official_updater.bin
# Expected: 39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518

# 2. Extract HCE segments
python3 ow/tools/hce_extract.py p330_from_official_updater.bin ow/extracted

# 3. Verify outputs
sha256sum ow/extracted/hce_code.bin
# Expected: ddc50b7db7a646e0df25cd944d427f4affc18f2cb155b8cbbc24703dd1572f74

sha256sum ow/extracted/hce_data.bin
# Expected: a6dc55fd7ae89c68473a6d77062c8ba7b77c80dbaa37178e50d5a721d3317e6b

# 4. Run tests
python3 ow/tests/test_hce_extract.py
```

## Evidence Register

| Claim | Classification | Evidence Reference |
|-------|----------------|-------------------|
| HCE segments use type-0x02 format | **VERIFIED** | `HCE_RECOVERY.md` §Segment Header Format |
| Header = 32 bytes (8×uint32 LE) | **VERIFIED** | `hce_extract.py` `HCESegmentHeader.parse()` |
| Code segment 3.5:1 compression | **VERIFIED** | `HCE_RECOVERY.md` §Compressed Segment Data |
| Hardware InflateProcessor required | **STRONGLY INFERRED** | `inflate_stream_data.md` COP2 instructions |
| Overlay region at 0xC0C00000+ | **STRONGLY INFERRED** | Function pointers, JAL targets |
| HCE entry in scratchpad | **HYPOTHESIS** | Entry not in PT_LOAD |

---

*Generated as part of P330 reverse-engineering outstanding work package*
*Primary track: A — HCE Recovery and Monitor Interface*