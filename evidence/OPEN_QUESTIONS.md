# Open Questions — P330 Track A

## P0-A: 0x804F093C — **RESOLVED (UNRESOLVED IN FIRMWARE)**
- ✅ Exact JAL instruction bytes: 0x0C13C24F at 6 sites
- ✅ Actual caller PCs: 0x8023C55C–0x802DEF04
- ✅ Owning image: All callers in gap region (no PT_LOAD)
- ✅ 0x804F093C inside PT_LOAD? **NO** — not in any valid PT_LOAD
- ✅ Target type: Not separate image/alias/trampoline/ROM in firmware; **likely runtime-mapped overlay/scratchpad**
- ✅ Connection to 0x2410000? **NO EVIDENCE** — 0x4E209C precedes overlay, no 0x804F093C constant found

## P0-B: Type-0x02 Segment Wrapper — **STRUCTURE RECOVERED**
- ✅ Both headers extracted: Code 0x80B498, Data 0xA7CA54
- ✅ All 8 words recorded for both segments
- ✅ Fields compared: Words 0,6 match (0x02, 0x80F); 1-5,7 differ
- ✅ Block markers: 162 total (2 main + 128 code + 32 data sub-blocks)
- ✅ Size relationships: Code 3.49×, Data 1.57×; preamble+Σblocks=payload ✓
- ✅ Format: **Multi-block nested container** (not single stream)
- ❓ **Algorithm UNKNOWN** — entropy 7.88, no LZMA/DEFLATE signatures
- ❓ Word semantics: Words 1-5,7 meanings unknown

## P0-C: Trace Decompression Call Sites — **SOFTWARE PATH DISPROVEN**
- ✅ All 10 symbols: strings only (post-HCE + symbol table)
- ✅ No implementation at symbol table addresses (garbage/zeros)
- ✅ Code refs ONLY in extended executable (0x2A0000-0x2E0000) — 11 call sites
- ✅ Worker A MMIO patterns at call sites: 0xC00Axxxx (KSEG1-mapped RAM)
- ✅ Worker B real device MMIO: 0xC001xxxx-0xC00Dxxxx (different addresses)
- ✅ Function pointer table entry 0 = 0xC0DFC6E4 (encrypted, entropy 7.17)
- ✅ No software decompression code (zlib/LZMA/DEFLATE) in executable sections
- ✅ inflate_stream_* are memory ops (LWR/LWL/SWR), not decompression
- ✅ CRC32 polynomial absent; magic bytes in data only
- ✅ Extended executable regions: Region 1 (546 funcs, module loader, HCE callbacks, I43 monitor); Region 2 (10MB, entropy 7.93, encrypted); Region 3 minimal
- ❓ Extended executable region runtime mapping: unknown
- ❓ Function pointer table entry 0: encrypted code or hardware register?
- ❓ Actual InflateProcessor location: hardware ASIC vs runtime overlay

## Monitor/Callback Protocol Recovery — **NO STATIC MECHANISM FOUND**
- ✅ 18 symbols in symbol table (HCE On* + I43_*)
- ✅ I43_MonitorCmd: 4 JAL sites → **stub** (prologue/epilogue only, no dispatch)
- ✅ HCE On* family: **ZERO code references** in 77MB
- ✅ I43_RegisterHceCallback: symbol-table only
- ✅ No callback registration mechanism found
- ✅ No monitor command dispatch logic found
- ✅ No transport framing structures in code
- ✅ I43 vs HCE: **SEPARATE** — I43 has stub+4 JALs; HCE is data-only
- ❓ How do HCE callbacks register at runtime? (IPC from separate module?)
- ❓ Where is actual monitor command handler? (separate image/secure element?)
- ❓ Extended executable runtime mapping: unknown

## General
- [ ] What is the runtime mapping for HCE entry point 0x80000600?
- [ ] What is the actual runtime image map?
- [ ] .mod module loader: not yet traced
- [ ] HCE decompression hardware interface: not yet traced