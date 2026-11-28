# Nikon P330 Firmware Reverse Engineering — Round 4 Monolith Report

**InflateProcessor Recovery and HCE Decompression Investigation**

*Project: P330 Track A — host-sub bounded evidence-gathering workflow*
*Firmware: F-P330-V11W, firmware.bin (81,264,928 bytes, SHA-256 `97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3`)*
*Plaintext candidate v2 (SHA-256 `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518`)*
*Date: 2026-11-28*
*This file is the round-4 monolith: it covers the entire process and consolidates all round-4 artifacts.*

**Table of Contents**

- [1. Executive Summary](#1-executive-summary)
- [2. Process Log (what was done, phase by phase)](#2-process-log)
- [3. Phase 0 — Address-Map Audit](#3-phase-0--address-map-audit)
- [4. The Identity-Mapping Discovery (Phase 0/1 cross-result)](#4-the-identity-mapping-discovery)
- [5. Phase 1 — Block 11 Anchor Investigation](#5-phase-1--block-11-anchor-investigation)
- [6. Phase 2 — InflateProcessor Recovery Status](#6-phase-2--inflateprocessor-recovery-status)
- [7. Phase 3 — HCE Type-0x02 Decompression Investigation](#7-phase-3--hce-type-0x02-decompression-investigation)
- [8. Phase 4 — Independent Adversarial Audit](#8-phase-4--independent-adversarial-audit)
- [9. Phase 5 — Handoff Criteria Assessment](#9-phase-5--handoff-criteria-assessment)
- [10. Corrections to Prior Rounds](#10-corrections-to-prior-rounds)
- [11. Artifact Register (all round-4 outputs)](#11-artifact-register)
- [12. Next Round: Concrete Attack Plan](#12-next-round)

---

# 1. Executive Summary

Round 4 was scoped around one premise: recover block 11's cipher mask, then read the `IP_*` implementation. The round's most important result is that **this premise is falsified — and the replacement model is stronger, fully byte-verified, and adversarially audited**:

1. **The file↔phys mapping is identity (phys = file) for the whole runtime image.** The round-2/3 `phys = file + 0xE8A0` mapping is an artifact of the boot ELF's own layout (its PT_LOAD[3] data sits 0xE8A0 below its load address in the file), not a runtime mapping. Evidence: a byte-exact anchor (the round-1-recorded `I43_MonitorCmd` stub reproduces word-for-word at file 0x327548 under identity), and a 138:1 JAL-target symbol-resolution margin under the independent verifier's full-zone scan (6366 identity hits vs 46 for +0xE8A0). The round-2 anchor for +0xE8A0 (`DrcFormatConvert`) was a different function's code mis-attributed; its internal JALs resolve to `strlen`/`strncmp` under identity.

2. **File blocks 11 and 12 contain no MIPS code under any of the 256 masks** — zero `jr ra` and zero `addiu sp,sp,-N` words across all 256 masks, while genuine code blocks score in the hundreds (block 42: 348/372). There is no code mask to recover there. Block 11 holds 56 job/transfer descriptor records (7-word/28-byte stride: `{size, seq<<16, 0, 0, srcA, srcB, ctrl}`).

3. **The `IP_*` bodies are not stored as plaintext anywhere in the file.** At their identity file offsets (0xC9C88–0xCA860) the bytes decrypt to data records under every mask. They are produced at runtime by decompression.

4. **The compressed corpus is 3× larger than previously believed**: 468 type-0x02 containers form one contiguous ~7.7 MB cluster at file 0x360364–0xAE31B8 (plus one at 0xB7EDB4) — not "23 containers" (round 1) or "2 HCE segments" (round 2). The two HCE ELF segment payloads sit inside this cluster.

5. **The HCE sub-block model is corrected and made concrete**: ~150 sub-blocks per HCE segment (not "128 32-byte headers" — the 0x02 markers are real sub-block starts separated by ~13 KB), each with header `{2, uncomp_size, comp_size, dst_phys, …}` + an ~0x630-byte per-block canonical-Huffman-style table + compressed payload. The w2=compressed-size and dst fields are verified by cross-block consistency (89/118 spacings in [0x500,0x700]).

6. **Round 3's single recovered mask (block 178, S 36→53) survived adversarial attack**: 120 `jr ra` + 192 prologues under S=53 vs 0/0 under S=36, with textbook epilogues disassembled.

Net effect on the critical path: the route to the `IP_*` bodies and the HCE application image is now known to be **the type-0x02 codec, not cipher masks** — and the codec attack is well-scoped (§12). No physical access is needed or requested; every remaining question has a static resolving observation.

# 2. Process Log

| Phase | Directive | What was executed | Result |
|---|---|---|---|
| 0 | Audit address map; resolve the 0x450/PT_LOAD[3] discrepancy | Parsed all 3 embedded ELF headers + phdrs from decrypted bytes; recomputed every segment boundary; symbol-anchored decode tests under both mappings; JAL-target resolution test | PT_LOAD[3] range corrected to 0xA8390–0x118B80 (prior range wrong in both endpoints); identity mapping established; one parser bug (e_entry read at 0x10 instead of 0x18) found by the verifier and fixed |
| 1 | Block 11 absolute anchors (no circular scoring) | 256-mask sweeps of blocks 11/12 with held-out + semantic tests; job-table structure walk; container-header checksum search; symbol-range discrimination; cross-version availability check | No defensible mask — no code exists there under any mask; zone is job tables + data; the round-3 premise (mask → IP bodies) falsified |
| 2 | Recover IP_* implementation | Direct decryption + disassembly at identity offsets; ops-table re-read; boot-segment JAL histogram; caller-site re-verification | Bodies unreachable as plaintext (bounded blocker: HCE decompression); call-graph relationships from round 3 carry over under the corrected mapping |
| 3 | HCE type-0x02 re-parse + codec investigation | Sub-block extraction (119+30 headers); cross-block consistency tests on w1/w2/w3; whole-image container scan; Huffman-table format observation | 468 containers; sub-block model corrected; codec identified only as a per-block Huffman-coding family (per the no-speculative-naming rule) |
| 4 | Independent adversarial verification | Subagent verifier wrote its own decrypter, validated it against the v2 candidate, re-ran every claim from raw bytes | All core claims ACCEPTED; two corrections applied (e_entry parse bug; job-record stride) |
| 5 | This monolith | — | — |

Cross-version differential (Phase 1 task 3): only one firmware revision (V11W "Ver.1.1") exists in the corpus; no second revision was downloaded this round. This remains a listed, unexercised option (§12).

# 3. Phase 0 — Address-Map Audit

**The PT_LOAD[3] discrepancy resolved.** The round-3 report listed PT_LOAD[3] as file `0xA7F40–0x118730` — wrong in both endpoints, because the ELF-relative `p_offset` (0xA7F40) was used as an absolute firmware file offset. Recomputed from bytes (ELF header embedded at absolute 0x450):

| ph# | p_offset | p_vaddr | p_paddr | p_filesz | p_memsz | abs file range |
|---|---|---|---|---|---|---|
| 0 | 0x000B4 | 0xBFC20000 | 0xBFC20000 | 0x1508 | 0x1508 | 0x504–0x1A0C |
| 1 | 0x0015BC | 0x80000180 | 0xC0000180 | 0x1A0 | 0x1A0 | 0x1A0C–0x1BAC |
| 2 | 0x001760 | 0x80010000 | 0xC0010000 | 0xA67D4 | 0xA67D4 | 0x1BB0–0xA8384 |
| 3 | 0xA7F40 | 0x800B67E0 | 0xC00B67E0 | 0x707F0 | 0x85158 | **0xA8390–0x118B80** |

Entry points (correctly read at ELF32 e_entry offset 0x18): main ELF **0x80010000**, HCE ELF **0x80000600**, small loader ELF **0x80000600**. All three ELFs carry `paddr = vaddr + 0x40000000` on every PT_LOAD except the boot record (PT_LOAD[0], where paddr=vaddr).

**Mapping domains.** There is no single global conversion:

- The boot ELF's segments are placed segment-wise (file = ELF base + p_offset, loaded at VMA).
- The `+0xE8A0` relation is real arithmetic on PT_LOAD[3] (0xA8390 + 0xE8A0 = 0xB67E0 = its phys) but is an artifact of how the update image was assembled, not a runtime mapping.
- The **runtime image** (the part the symbol table documents) maps **phys = file (identity)** — see §4.

Deliverables: `ADDRESS_MAP_ROUND4.md`, `address_map_round4.json`, script `scripts/round4_address_map.py`.

# 4. The Identity-Mapping Discovery

This is the round's load-bearing correction, established with two independent, non-decode-scoring tests (both re-verified independently in §8):

**Test 1 — byte-exact anchor.** Round 1 recorded the `I43_MonitorCmd` stub disassembly at symbol PADDR 0xC0327548. Decrypting file offset 0x327548 (= phys under identity) with the v2 mask yields the exact recorded words:

```
8fbf0014  lw ra, 0x14(sp)
8fb00010  lw s0, 0x10(sp)
03e00008  jr ra
27bd0018  addiu sp, sp, 0x18
```

Under −0xE8A0 the bytes are garbage. Additionally the string `St11logic_error` appears as plaintext near the zone (verifier's independent corroboration).

**Test 2 — JAL-target symbol resolution.** Decrypting the code-rich zone file 0x200000–0x300000 and extracting every JAL (opcode 2): each target `t` must name a symbol at PADDR `0xC0000000+t` under identity, or at `0xC0000000+t+0xE8A0` under the round-2/3 model. My 500-site sample: **72 vs 3**. The verifier's full-zone scan (9,215 sites): **6366 vs 46** — a 138:1 margin; the 46 sit at the coincidental-hit noise floor.

**The round-2 `DrcFormatConvert` +0xE8A0 anchor explained away.** The 16 bytes at file 0x22DA34 do decode as MIPS (the round-2 recorded sequence verbatim) — but they are a *different function's* code at phys 0x22DA34, not DrcFormatConvert's body (phys 0x23C2D4, which does not decode as code at identity either — it is in the compressed domain). The JALs inside the disputed body resolve to `strlen`/`strncmp` under identity. The round-2 anchor was circular (code-found-where-code-was-expected), exactly the failure mode the round-4 brief prohibits.

**Coherent global model (round 4):**

| File range | Content | Mapping |
|---|---|---|
| 0x0–0x80000 (blocks 0–8) + 0x200000–0x350000 (blocks 32–53) | Raw MIPS code (boot + application code) | phys = file |
| 0x80000–0x200000 | Data, strings, job tables (incl. block 11) | phys = file |
| 0x360364–0xAE31B8 | **468 compressed type-0x02 containers** | decompressed at runtime into phys destinations |
| 0x2000000–0x23FF900 | Symbol table (nm text) | — |
| 0x2410000–0x4CB0000 | GUI resources, tzdb, encrypted payloads | — |

# 5. Phase 1 — Block 11 Anchor Investigation

Full detail in `BLOCK11_ANCHOR_REPORT.md`; summary:

**The 256-mask sweep (both blocks 11 and 12).** Generation set (first 60 T/t symbols in each block's identity phys range), held-out set (symbols 60–140), plus semantic tests independent of decode scoring (`jr ra` word count; `addiu sp,sp,-N` prologue count):

| Block | best masks by decode | held-out | `jr ra` words (all 256 masks) | prologue words (all 256 masks) |
|---|---|---|---|---|
| 11 | S=140–173 range, ~44/60 | 69–72/80 | **0** | **0** |
| 12 | S=154/186, ~55/60 | 73/80 | **0** | **0** |
| 42 (reference code) | S=190 (v2) | 27/80 | **348** | **372** |

Reference: block 42 under its v2 mask S=190 shows 348 `jr ra` + 372 prologues — hundreds. Blocks 11/12 show zero under every mask. **Conclusion: these blocks contain no raw MIPS code; there is no code mask to recover.** (Decode-scoring "hits" of 70–80 % are capstone noise — random bytes also score 12/16.)

**What block 11 actually is.** 56 job/transfer descriptor records at file 0xB0978–0xB1120, 7-word (28-byte) stride:

```
{size, seq<<16, 0, 0, srcA=0xb0008xxx, srcB=0xb0008xxx, ctrl=0xc00a9cxx}
```

The control pointers (PADDR 0xC00A9Cxx) land in the `AppSetParam*`/`.LC*` symbol neighborhood. [Correction applied from the independent audit: my first pass read these at an 8-word stride, producing a spurious "dst walking 0x20000…" field; that word is the next record's seq field.]

**Anchor candidates examined and rejected:** no CRC/checksum fields in container headers; no second firmware revision in the corpus for a differential; symbol-based discrimination impossible (no code present to anchor); HCE sub-block headers pin container-zone masks, not block 11's. The one positive anchor of the round (I43 stub) constrains the *mapping*, not block 11's mask.

**Verdict:** no defensible block-11 mask exists, *because block 11 is not a masked-code block*. The round-3 expectation "recover block 11's mask → read the IP_* bodies" is falsified; the route to the IP_* bodies is HCE decompression.

Deliverables: `BLOCK11_ANCHOR_REPORT.md`, `block11_masksweep_round4.json`, `scripts/round4_block11_masksweep.py`, `scripts/round4_mapping_scan.py`.

# 6. Phase 2 — InflateProcessor Recovery Status

Full detail in `INFLATEPROCESSOR_ROUND4.md`; summary of what is and is not answerable:

**Instruction-level evidence newly recovered this round (identity domain, v2 masks):**

- `strtol` call site file 0x22DCBC decodes as `jal 0x4F093C; addiu a2, zero, 0xA` — the base-10 argument visible in the instruction stream upgrades P0-A's identification from symbol-table evidence to instruction-argument evidence.
- The four `I43_MonitorCmd` call sites (file 0x2BA4B4/0x2BA5D8/0x2BA6C0/0x2BA74C) decode as `jal 0x327548` followed by real epilogue sequences (`lw ra/s2/s1/s0` quartets).
- Boot-segment JAL histogram (PT_LOAD[2], 1,830 JAL sites): all targets KSEG0-inside-the-boot-image — the boot ELF never calls the InflateProcessor API zone; the decompression path is invoked from the extended executable/loader stage.

**The bounded blocker (stated precisely for the handoff):** the `IP_*` bodies (PADDR 0xC00C9C88–0xC00CA860 → identity file 0xC9C88–0xCA860) are behind the HCE-compressed domain; they decrypt under v2 masks to `{0, small, 4|0xc, 6}` data records and under no mask to code. They become readable when the type-0x02 codec is decoded and the containers covering that phys range are decompressed. The corpus for this is fully in hand (§7).

**Question-by-question status** (of the round-4 Phase-2 list): job descriptor layout — partially (56 7-word records, type/size/srcA/srcB/ctrl fields identified); producers/consumers — consumers verified at call-site level (queue consumer wrapper at file 0x2A5894), producers in compressed code; `IP_SubmitJob` behavior, hardware-vs-software of `IP_Execute`, `IP_LoadVlcTable` role — **not answerable this round, bounded by the decompression blocker** (and per the round-4 instruction, no inference is drawn from names or ThreadX visibility in either direction); completion signalling — call-site level (polled via InflatingStreamGetStatus; teardown: IP_Wait4flush + 5× IP_ReleaseJobs); direct vs indirect calls — re-verified in the identity domain: direct JALs exist for all IP_* except **IP_SubmitJob, whose only reference remains the ops table at file 0x2D0838** `[data ptr 0xC00C9C14, IP_SubmitJob, 0xC00C9C1C, IP_Reset, gsIPData]`.

**Ops table:** re-read under the corrected model; symbol-consistent. Its consumption sites are expected in the (still-compressed) producer code — not shown from the readable zone, honestly reported as not yet demonstrated.

Deliverable: `INFLATEPROCESSOR_ROUND4.md`.

# 7. Phase 3 — HCE Type-0x02 Decompression Investigation

Full detail in `HCE_CODEC_ROUND4.md`; summary:

**Corrections to the round-2/3 model:**

| Prior claim | Round-4 finding |
|---|---|
| "128 sub-block headers (32-byte structures)" in the HCE code segment | Misread: the 0x02 markers are genuine sub-block *starts* separated by ~12.5–13.2 KB (header + ~0x630-byte tables + payload); the "32-byte structure" was a sampling artifact |
| "Data segment: 32 sub-block headers" | 30 found under the plausibility filter (119 + 30 of the claimed 160) |
| "23 compressed containers" (round 1) | **468 containers** image-wide, one contiguous cluster file 0x360364–0xAE31B8 + 1 at 0xB7EDB4 |
| h1/h2/h3 semantics guessed | Verified by cross-block consistency (below) |

**Sub-block header field semantics (verified):**

- **w1 = uncompressed size** (0x1000–0x200000 per block)
- **w2 = compressed payload size** — 89/118 consecutive code-segment sub-blocks satisfy `marker_spacing − w2 ∈ [0x500, 0x700]` (~0x630 table area)
- **w3 = destination physical address**: code dsts 0x44053C–0xA00598, data dsts 0x6C04E0–0x9805E4; Σw1(code) = 0x4FEA58 vs ELF p_memsz 0x889400 (partial coverage: 119 of ~128 blocks)
- w4–w7 = table parameters (recurring constant quads, e.g. {0x6a001, 0x1a850, 0x8845, 0x80f})

**Codec identification status.** Positive evidence only: every sub-block carries its own ~0x630-byte table area containing ascending series (0x813, 0x817, 0x81b, 0x81f, 0x8007, 0x800b, 0x8043, 0x1000f, 0x10013 …) consistent with canonical-Huffman code assignments — so the family is *some per-block-dictionary Huffman-coded block compressor*. Standard decoders (LZMA, DEFLATE/zlib, LZSS sweep) fail as previously recorded. **No working decoder this round** — per the round-4 instruction, the format is not named beyond what the ascending-series evidence supports, and the negative results are recorded as rejections, not as characterizations. The attack is scoped in §12.

**Test corpus:** the smallest compressed containers (e.g. data-segment sub-blocks at file 0xA7CA54 w2≈0x2480) are identified as the first test corpus for the next round.

Deliverables: `HCE_CODEC_ROUND4.md`, `hce_subblock_headers_round4.json` (119+30 headers), `type2_container_offsets_round4.json` (468 offsets), `scripts/round4_hce_parse.py`.

# 8. Phase 4 — Independent Adversarial Audit

An independent verifier subagent was briefed to attack every round-4 conclusion using its own from-scratch decrypter (validated byte-for-byte against the v2 candidate at 6 diverse offsets before analysis). Full text: `ROUND4_INDEPENDENT_AUDIT.md`.

| # | Claim | Verifier verdict | Notes |
|---|---|---|---|
| A | ELF phdr re-parse / PT_LOAD[3] range | **ACCEPTED** | Found one host bug: e_entry printed 0x80002 (my parser read e_entry at offset 0x10, inside e_ident, instead of 0x18) — true value 0x80010000; fixed and regenerated |
| B1 | I43_MonitorCmd stub at identity 0x327548 | **ACCEPTED** | Byte-exact; `St11logic_error` string nearby as corroboration |
| B2 | identity vs +0xE8A0 | **ACCEPTED** | Full-zone scan: 6366 vs 46 (138:1); disputed round-2 anchor's JALs resolve to strlen/strncmp under identity |
| C | no code in blocks 11/12 under any mask | **ACCEPTED** | Verifier swept all 256 masks for both blocks (beyond the requested 16) |
| D | job tables at 0xB0978 | **ACCEPTED IN SUBSTANCE, REJECTED IN DETAIL** | 56 records confirmed; records are 7-word/28-byte at stride 7, not 32 bytes; the "dst walking" field is a stride misparse — correction applied to BLOCK11_ANCHOR_REPORT.md |
| E | HCE sub-blocks + 468 containers | **ACCEPTED (exact)** | All numbers reproduced exactly |
| F | IP_* zone is data, not code | **ACCEPTED** | 0 code markers across the zone |
| — | Round-3 block 178 recovery (challenge a positive) | **ACCEPTED** | 120 jr-ra + 192 prologues under S=53 vs 0 under S=36; textbook epilogues disassembled; only real signal in the 256-mask sweep |

The audit also lists coverage gaps honestly (what was NOT searched): the remaining ~1,240 blocks' v2 masks were not independently re-derived; T1/T2 were validated only through agreement with the v2 candidate (circular for T1/T2); the region 0x118B80–0x360364 was not systematically classified; no container payload was actually decompressed; block-11 consumer code not located; `p330_plaintext_candidate_v3.bin` (present in work/) was not examined.

# 9. Phase 5 — Handoff Criteria Assessment

Against the round-4 handoff criteria:

| Criterion | Status |
|---|---|
| Corrected and reproducible address map | **Met** — `ADDRESS_MAP_ROUND4.md` + JSON + script; independently audited |
| Defensible block 11 mask, or documented explanation of why not | **Met (the second form)** — no code mask exists; zone is job tables; documented with 256-mask sweep evidence |
| Recovered IP_* bodies, or precisely bounded decryption blocker | **Met (the second form)** — blocker bounded to the type-0x02 codec + named containers |
| Reconstructed InflateProcessor job and completion model | **Partially met** — job-descriptor structure and completion/release call-site behavior documented; body-level semantics gated by decompression |
| Established relationship between InflateProcessor and HCE type-0x02 decompression | **Met** — both the job tables and the IP_* bodies route through the same compressed domain; the 468-container corpus is the shared dependency |
| Reproducible HCE decompression result, or specific codec blocker | **Met (the second form)** — codec blocker stated: table-format semantics for the per-block Huffman tables |

Monitor-protocol work remains parked, as directed. The Track A original objective (§Phase 5 of the brief) stays gated behind decompression.

# 10. Corrections to Prior Rounds

Applied this round (prior artifacts preserved, superseded conclusions marked):

1. **Round-2/3 `phys = file + 0xE8A0` mapping — retired.** Artifact of the boot ELF layout; identity is correct (138:1 JAL evidence + byte-exact anchor). All file offsets previously derived through −0xE8A0 shift by 0xE8A0: IP_* family file 0xBB3E8–0xBC5xx → **0xC9C88–0xCA860**; strtol file 0x4E209C → **0x4F093C**; InflatingStream* bodies similarly. Round-3 *caller-site* offsets (file 0x2A0000–0x2E0000 zone) were already identity and remain valid.
2. **Round-3 "block 11 mask unlocks the IP_* bodies" — falsified.** The IP_* bodies are not plaintext in the file at all.
3. **Round-1 "23 compressed containers in phys 0x360000–0xAE4000" — corrected to 468** (the round-1 count under-counted by requiring the HCE-ELF context).
4. **Round-2 "128 32-byte sub-block headers" — misread**; markers are sub-block starts at ~13 KB spacing.
5. **Round-2 `DrcFormatConvert` +0xE8A0 anchor — reclassified as a false anchor** (a different function's code; circular verification).
6. **Round-3 "0.83 MB phys zone is readable" boundary — refined:** raw code exists in blocks 0–8 and 32–53; the interleaved zones hold data/compressed payloads.
7. **This round's own bug, caught by the verifier:** e_entry parsed at the wrong ELF32 offset; fixed in `scripts/round4_address_map.py` and regenerated outputs. (Retained in the process log as a lesson: byte-exact re-verification by an independent party catches exactly this class of error.)

# 11. Artifact Register

All under `/home/z/my-project/download/` unless noted; scripts under `/home/z/my-project/scripts/`.

| Artifact | Type | Description |
|---|---|---|
| `P330_TrackA_Round4_Monolith_Report.md` | report | This file — the round-4 monolith |
| `ADDRESS_MAP_ROUND4.md` + `address_map_round4.json` | report + data | Phase 0 deliverable: corrected address map (phdr table, mapping domains, +0xE8A0 resolution) |
| `BLOCK11_ANCHOR_REPORT.md` + `block11_masksweep_round4.json` | report + data | Phase 1 deliverable: anchor investigation + 256-mask sweeps (blocks 11, 12, ref 42) |
| `INFLATEPROCESSOR_ROUND4.md` | report | Phase 2 deliverable: IP_* status, call-graph carryover, bounded blocker |
| `HCE_CODEC_ROUND4.md` + `hce_subblock_headers_round4.json` + `type2_container_offsets_round4.json` | report + data | Phase 3 deliverables: sub-block table (149 headers), 468 container offsets |
| `ROUND4_INDEPENDENT_AUDIT.md` | report | Phase 4 deliverable: per-claim verdicts with reproduction evidence + coverage gaps |
| `scripts/round4_address_map.py` | script | ELF phdr re-parse + mapping verification (reproduction: `python3 scripts/round4_address_map.py`) |
| `scripts/round4_mapping_scan.py` | script | identity vs +0xE8A0 domain scan + I43 anchor check |
| `scripts/round4_block11_masksweep.py` | script | 256-mask sweeps with held-out + semantic validation |
| `scripts/round4_hce_parse.py` | script | HCE sub-block extraction + image-wide container scan |
| `scripts/verifier_round4_*.py` (8 files) | scripts | The independent verifier's own toolchain (from-scratch decrypter + per-claim scripts) |

Common-sense exclusions from this monolith (not embedded inline, by design): the 81 MB firmware binary, the plaintext candidates, the masks npz, the 4.8 MB symbol map, and the full 88 KB masksweep JSON — all are referenced by path and hash above.

# 12. Next Round: Concrete Attack Plan

The single critical-path item is the **type-0x02 codec**. Ordered, cheapest first:

1. **Fix the table format.** The ~0x630-byte per-sub-block tables carry ascending series with +4 increments (0x813→0x817→0x81b…; 0x8007→0x800b…; 0x1000f→0x10013…). Differential analysis across the 468 sub-blocks (constant quads vs varying quads) plus matching table-area size against expected symbol counts will pin the representation. The smallest containers (data-segment sub-blocks, w2 ≈ 0x2480) are the first corpus.
2. **Known-plaintext pairs.** Container headers carry both sizes (w1, w2) and destination phys; the symbol table names the functions inside each destination range — target partial recovery of one sub-block and validate against symbol-adjacent code shapes.
3. **Cross-version differential.** Download a second P330 firmware revision (e.g. V10x or a different regional build) and diff corresponding sub-blocks — identical plaintext regions with different compressed streams would confirm the model and leak table structure.
4. **Check whether sub-blocks are independently decodable** (the ~13 KB spacing and per-block tables suggest yes; if so, decode one sub-block end-to-end first).
5. **On success:** decompress the 468 containers → recover the runtime image including the IP_* bodies and the HCE application image → resume the Track A objective list (HCE callback registration, OnRegisterHceCallback / OnMonitorCmd tracing, USB/UART dispatch path, request/response structures, a read-only command, and QEMU-before-hardware evaluation).

**Round-4 bottom line:** the round materially advanced from symbol-level knowledge to a byte-verified model of *where the implementation actually lives* (the compressed domain), falsified two load-bearing wrong premises (the +0xE8A0 mapping and the block-11-mask route), and left a single, well-scoped engineering problem — the type-0x02 codec — between the project and the recovered implementation.
