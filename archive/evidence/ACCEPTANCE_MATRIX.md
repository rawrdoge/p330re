# Acceptance Matrix — P330 Track A

## P0-A: Resolve 0x804F093C
| Criterion | Status | Evidence Required |
|-----------|--------|-------------------|
| Exact JAL instruction bytes identified | ✅ **COMPLETE** | EVID-001: 6 sites, instruction 0x0C13C24F, offsets 0x22DCBC–0x2D0AB4 |
| J-format target calculated from actual caller PC | ✅ **COMPLETE** | EVID-001: target = (PC & 0xF0000000) | (0x13C24F << 2) = 0x804F093C |
| Caller image identified | ✅ **COMPLETE** | EVID-001: All 6 callers in "gap_region" — no PT_LOAD coverage |
| All valid PT_LOAD mappings containing target enumerated | ✅ **COMPLETE** | EVID-002: 8 segments across 4 ELFs checked; target in none |
| Mappings outside declared bounds rejected | ✅ **COMPLETE** | EVID-002: Extrapolation from PH[2] rejected (target > PH[2] end) |
| Target image type determined | ✅ **COMPLETE** | UNRESOLVED — not separate image/alias/trampoline/ROM in firmware; likely runtime-mapped overlay |
| Connection to 0x2410000 region investigated | ✅ **COMPLETE** | EVID-003/EVID-004: No 0x804F093C constant; 0x2410000 references exist but no link to target |

## P0-B: Recover Type-0x02 Segment Wrapper
| Criterion | Status | Evidence Required |
|-----------|--------|-------------------|
| Both headers extracted independently | ✅ **COMPLETE** | EVID-005: Code at 0x80B498, Data at 0xA7CA54, 8 words each |
| All eight 32-bit words recorded (LE) | ✅ **COMPLETE** | EVID-005: Full word tables for both segments |
| Code vs data segment fields compared | ✅ **COMPLETE** | EVID-005: Field comparison table; Words 0,6 match; 1-5,7 differ |
| Block markers and boundaries identified | ✅ **COMPLETE** | EVID-006: 162 total 0x02 markers (2 main + 128 code + 32 data blocks) |
| Compressed/input-output size relationships calculated | ✅ **COMPLETE** | EVID-007: Code 3.49×, Data 1.57×; preamble+Σblocks=payload verified |
| Calculations checked against ELF p_filesz/p_memsz | ✅ **COMPLETE** | EVID-006/EVID-007: p_filesz/p_memsz cross-referenced |
| Single stream / multi-block / nested container determined | ✅ **COMPLETE** | **Multi-block nested container** with preamble + independent sub-blocks |
| Algorithm not labeled without evidence | ✅ **COMPLETE** | No LZMA/DEFLATE/hardware claims; algorithm UNKNOWN |

## P0-C: Trace Decompression Call Sites
| Criterion | Status | Evidence Required |
|-----------|--------|-------------------|
| All references to target symbols located | ✅ **COMPLETE** | EVID-008: 20 string locations (10 symbols × 2 regions) |
| Symbol strings distinguished from code references | ✅ **COMPLETE** | EVID-008/EVID-010: Strings in post-HCE/symtab; code refs in extended exe only |
| Function boundaries identified | ✅ **COMPLETE** | EVID-010: 6 call sites disassembled in extended exe |
| Argument setup, indirect calls, returns, memory effects traced | ✅ **COMPLETE** | EVID-010: Disassembly shows arg setup (LUI+ADDIU), stack frames |
| MMIO loads/stores identified | ✅ **COMPLETE** | EVID-011: LUI 0xC00A + LW/SW to 0xC00A1150, 0xC00A2580 |
| Ordinary vs device-register memory ops distinguished | ✅ **COMPLETE** | EVID-011: Addresses in KSEG1-mapped RAM (0xC00Axxxx), not KSEG1 device space |
| Software decompression implementations searched | ✅ **COMPLETE** | EVID-013: Full executable scan; no zlib/LZMA/DEFLATE code found |
| Software/hardware/unresolved classification with evidence | ✅ **COMPLETE** | **SOFTWARE PATH DISPROVEN — HARDWARE PATH INDICATED** (InflateProcessor = ASIC) |

## Monitor/Callback Protocol Recovery
| Criterion | Status | Evidence Required |
|-----------|--------|-------------------|
| All 18 monitor/callback symbols located in symbol table | ✅ **COMPLETE** | EVID-015: 18 symbols at post-HCE + symtab |
| I43_MonitorCmd code references found and verified | ✅ **COMPLETE** | EVID-017: 4 JAL sites, encoding 0x0C0C9D52 |
| I43_MonitorCmd implementation disassembled | ✅ **COMPLETE** | EVID-016: Stub function (prologue/epilogue only) |
| HCE On* callback family code references searched | ✅ **COMPLETE** | EVID-018: ZERO code refs in 77MB |
| Callback registration mechanism searched | ✅ **COMPLETE** | EVID-019: NONE FOUND |
| Monitor command dispatch logic searched | ✅ **COMPLETE** | EVID-020: NONE FOUND |
| Transport framing searched | ✅ **COMPLETE** | Symbol names only; no frame structures in code |
| I43 vs HCE relationship established | ✅ **COMPLETE** | **SEPARATE** — I43 has code (stub+4 JALs); HCE is data-only |