# Nikon COOLPIX P330 Firmware Reverse Engineering — Consolidated Report

*Project: P330 Track A — host-sub bounded evidence-gathering workflow*
*Firmware: F-P330-V11W, firmware.bin (81,264,928 bytes, SHA-256 `97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3`)*
*Consolidates: Progress & Blocker Report (round 1 review), Round 2 Findings, Round 3 Corrections, Corrected Address Map, Open Questions (round 3)*
*Date compiled: 2026-11-28*

**Table of Contents**

- [1. Executive Summary](#1-executive-summary)
- [2. Inputs and Verification Basis](#2-inputs-and-verification-basis)
- [3. Firmware Container Layout](#3-firmware-container-layout)
- [4. The Address-Space Model (corrected, round 3)](#4-the-address-space-model-corrected-round-3)
- [5. The Cipher Model and Mask-Recovery Campaign](#5-the-cipher-model-and-mask-recovery-campaign)
- [6. Key Resolved Questions](#6-key-resolved-questions)
- [7. The InflateProcessor Subsystem and IP_* Call Graph](#7-the-inflateprocessor-subsystem-and-ip_-call-graph)
- [8. HCE Type-0x02 Compression Format](#8-hce-type-0x02-compression-format)
- [9. Remaining Open Questions and Physical-Access Policy](#9-remaining-open-questions-and-physical-access-policy)
- [10. Workflow Improvements for the Host-Sub Framework](#10-workflow-improvements-for-the-host-sub-framework)
- [11. Retired Questions and Corrections Log](#11-retired-questions-and-corrections-log)
- [12. Critical Path and Recommended Next Actions](#12-critical-path-and-recommended-next-actions)

---

# 1. Executive Summary

This report compiles the full Track-A reverse-engineering state for the Nikon COOLPIX P330 firmware into a single artifact, integrating the round-1 progress/blocker review, the round-2 findings, the round-3 corrections, the corrected address map, and the open-question register. Superseded claims are retained but explicitly marked so the history of the analysis is preserved.

The program has progressed from a fog of unmapped regions to a precisely bounded problem. The major results, in order of leverage:

1. **Full reproducibility of the evidence chain.** Re-running the recorded XOR-recovery tool on a freshly downloaded official firmware image regenerates the working plaintext candidate byte-for-byte (SHA-256 `39753e54...`), with all seven known-plaintext anchors re-validated. Every JAL site, ELF header, symbol-table entry, and stub disassembly was re-confirmed on the independently obtained copy.

2. **P0-A resolved: 0x804F093C is libc `strtol`.** The symbol table lists it verbatim as `c04f093c T strtol`, and the six callers parse decimal strings — exactly the strtol use profile. The address explanation was corrected in round 3: 0xC0xxxxxx is the linker PADDR convention, not MIPS KSEG1 aliasing.

3. **The InflateProcessor is a software-visible, ThreadX queue-driven subsystem.** The round-1 ASIC hypothesis is retired. Jobs flow into `txInflaterQueue`; a consumer wrapper dispatches to the InflatingStream API; `IP_SubmitJob` is reachable only through an ops table, with no direct JAL callers anywhere in the firmware.

4. **The cipher model is per-64-KiB-block, not per-residue.** The v2 candidate applied exactly one uniform mask byte per block across all 1,240 blocks. The mask-recovery campaign produced one strictly validated recovery (block 178, S 36→53) and a decisive negative result: 186 candidate masks were rejected by held-out validation, including four that plain decode scoring had accepted.

5. **The single true gate is now anchor acquisition.** Roughly 145 data-zone blocks are structurally unverifiable in principle (a constant XOR byte preserves all relative structure); each requires one absolute known-plaintext anchor. Block 11 is the top target, since it unlocks the IP_* bodies and with them the answer to whether the entropy core is hardware-backed.

# 2. Inputs and Verification Basis

**Table 2.1 — Input artifacts and their cryptographic identity**

| **Artifact** | **Source** | **Size (bytes)** | **SHA-256** |
|---|---|---|---|
| p330-track-a.zip | Uploaded evidence package | 3,538,398 | (package, 108 files) |
| F-P330-V11W.exe | Nikon Download Center (fw/38.html) | 74,552,920 | `9a0e8bf8b11bc068e128eb059dbce393352ef2394f87988a0b0392be57a5f74b` |
| firmware.bin | Extracted from the RAR-SFX updater | 81,264,928 | `97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3` |
| p330_from_official_updater.bin | Reproduced plaintext candidate (v2) | 81,264,928 | `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518` |

The official Windows updater F-P330-V11W.exe is a PE32 RAR self-extracting archive; it unpacks a single `P330Update/firmware/firmware.bin`. The firmware container has a 32-byte header (magic "P330", version string " Ver.1.1") followed by the 81.2 MB encrypted payload. Running the project's recovery tool against a fresh download reproduced the exact plaintext candidate previously used by all Track-A analyses, with all seven known-plaintext anchors re-validated (ThreadX copyright string, OsServicesThreadX, Nikon/NextGen build paths). This establishes end-to-end reproducibility of the evidence chain.

The analysis used three working artifacts: the raw encrypted firmware.bin; the partial plaintext candidate `p330_plaintext_candidate_v2.bin` with its cipher-model manifest; and the exported symbol map `p330_symbol_map.tsv` (85,236 symbols in nm format) extracted from the symbol-table region (file 0x2000000–0x23FF900). Byte-level work was scripted in Python; disassembly used Capstone 5.0.x in MIPS32 little-endian mode (MIPS32R2 architecture). Each claim was verified against file bytes at a computed offset rather than accepted from prior reports; where prior claims conflicted with fresh byte evidence, the fresh evidence prevailed and the correction was recorded as new graded evidence-register items (EVID-100 through EVID-109).

# 3. Firmware Container Layout

**Table 3.1 — Firmware container layout (file offsets, 81,264,928 bytes total)**

| **File range** | **Size** | **Content** | **Status** |
|---|---|---|---|
| 0x00000000–0x00000020 | 0x20 | Container header (P330 marker, Ver.1.1) | Decoded |
| 0x00000450–0x000A7F34 | 0xA7F34 | Main boot ELF: 4 PT_LOADs, entry 0x80010000 | Decoded |
| 0x000A7F40–0x000118730 | 0x707F0 | Main ELF data segment (PT_LOAD[3]) | Decoded |
| 0x000118730–0x0013ED3D8 | ~19.6 MB | Extended executable + BSS-like sparse zones; phys = file + 0xE8A0 | Largely decoded |
| 0x0013ED3D8–0x002000000 | ~12.6 MB | GUI resources: palettes, bitmaps (entropy 1.5–3.4) | Characterized |
| 0x002000000–0x0023FF900 | ~4 MB | Symbol table, 85,236 nm-format symbols | Decoded |
| 0x002410000–0x004CB0000 | ~40.6 MB | Still-encrypted payloads: tz database + C library + HCE data | Encrypted |
| 0x0080B424–0x00B16543 | ~3 MB | HCE ELF: type-0x02 compressed code/data segments | Structure decoded |
| 0x007542BC / 0x00806DA0 | small | Embedded loader stub ELFs (entry 0x80000600) | Header-decoded |
| 0x004CB0000–0x004D80120 | tail | Tail | — |

A prior round had described file 0x2410000–0x4CB0000 as a separate encrypted overlay; the round-2 strtol discovery showed it is instead the still-encrypted portion of the main runtime image (the boot ELF's PT_LOADs describe only the boot stage; the full runtime RAM map extends far beyond them and is documented by the symbol table instead).

# 4. The Address-Space Model (corrected, round 3)

## 4.1 The four address spaces

Every address or offset used in this project must state which space it is in.

**Table 4.1 — Address spaces and valid bounds**

| **Space** | **Form** | **Where it appears** | **Valid bounds** |
|---|---|---|---|
| ELF-relative offset | small integer | `p_offset` inside each embedded ELF's program headers | within each ELF image (0x0–0x2715BC for HCE, etc.) |
| Absolute firmware file offset | `0x0`–`0x4D80120` | offsets into firmware.bin | 0x0–0x4D80120 |
| VMA (virtual, linker `p_vaddr`) | `0x8xxxxxxx` | ELF `p_vaddr` column; `e_entry` of all three ELFs | main ELF 0x80000180–0x80141xxxx, HCE 0x809AC380+ |
| PADDR (linker `p_paddr` / runtime constant form) | `0xC0xxxxxx` | ELF `p_paddr` column, the symbol table (85,235 symbols), absolute constants in code (`lui`/`ori` pairs) | 0xC0000000–0xC0142xxx (symbol coverage) |
| phys (unmapped physical) | `0xxxxxxx` | derived: `phys = PADDR − 0xC0000000` | 0x0–0x1420000 (symbol-backed) |

**Verified conversions (each backed by disassembly or manifest anchors; see EVID-101/106/107):**

- `PADDR = VMA + 0x40000000` — holds in **every** PT_LOAD of the main ELF, HCE ELF, and small ELF (except the main ELF's boot-record PT_LOAD[0] at 0xBFC20000, where paddr = vaddr). Example: PT_LOAD[1] vaddr 0x80000180 / paddr 0xC0000180.
- `phys = PADDR − 0xC0000000` — by definition; symbol-backed range 0x0–0x1420000.
- `file = phys − 0xE8A0` — verified across the main image and extended executable (file 0x180000–0x2E0000 disassembly-verified; consistent with main-ELF PT_LOAD[3] file 0xA7F40 → phys 0xB67E0).
- Cipher payload offset: `po = file − 32`; `T1[po mod 256]`, `T2[(po/256) mod 256]`, `S[po/65536]` (per-block).

## 4.2 Correction: the PADDR convention is NOT MIPS KSEG1

Round 2 described 0xC04F093C as "the KSEG1 form" of 0x804F093C. That is wrong.

- MIPS32 KSEG1 maps 0xA0000000–0xBFFFFFFF → physical 0–0x1FFFFFFF. The KSEG1 alias of phys 0x4F093C is **0xA04F093C**, a form that appears **nowhere** in the firmware.
- 0xC0000000–0xDFFFFFFF is KSEG2 (TLB-mapped) on a stock MIPS32 — so 0xC0xxxxxx is not a standard segment alias at all.
- Empirical facts (EVID-106): every PT_LOAD carries `paddr = vaddr + 0x40000000` (a toolchain PADDR convention); `e_entry` uses the 0x80 VMA form (main ELF 0x80010000); runtime code builds absolute references in the 0xC0 form (1,144 `lui` constants 0xC00A–0xC00D in the extended executable vs **zero** `lui 0xA00x` true-KSEG1 forms); the symbol table lists functions at 0xC0xxxxxx.

Interpretation: the loader/linker treat the 0xC0 window as the load/execution address form (a vendor convention on the Expeed core). The hardware mechanism mapping the 0xC0000000 window (vendor remap or TLB) is not needed for static analysis and is listed as an open question (Q6).

The **strtol identification itself stands** (P0-A, strongly supported): the six JAL instructions encode target bits 0x4F093C; in the 0xC0 execution form that is 0xC04F093C = `strtol` (symbol table), in the 0x80 VMA form it is 0x804F093C. One function, strongly supported either way.

## 4.3 Key subsystem addresses (PADDR form, with file offsets where decodable)

**Table 4.2 — Key subsystem addresses**

| **Object** | **PADDR** | **File offset** | **Status** |
|---|---|---|---|
| strtol | 0xC04F093C | 0x4E209C | symbol-verified; block 78 mask unresolved → body not disassemblable yet |
| CreateInflater | 0xC00A009C | 0x917FC | block 9 mask unresolved |
| InflatingStreamCreate/Decode/GetStatus/Destroy | 0xC00C9B64/740/AA0/AC4 | 0xBB2C4/0xBAEA0/— | call sites verified (block 42/0 good) |
| IP_Execute / IP_SubmitJob / IP_QueueAdd | 0xC00CA528/0xA860/0xA1C0 | 0xBBC88/0xBBFC0/0xBB920 | bodies in block 11 — mask unresolved; decrypt to job-descriptor tables |
| gsInflateProcessor / gsIPData | 0xC00CB188/0xC00CB19C | — | global state |
| txInflaterQueue | 0xC12FE14C | — | ThreadX queue object |
| txIpuTask | 0xC12F0FB8 | — | ThreadX thread object (created at file 0x1CAE8D4) |
| zlib inflate family | 0xC0AA2674–0xC0AA4B64 | — | present, no direct JAL callers found |

Standing rules for future reports: every mapping must identify its source address space and valid bounds; do not call 0xC00Axxxx values "MMIO registers" — they are PADDR-form RAM references (0xC00A2580/0xC00A259C = TimingMark trace-label strings; 0xC00A1150 = global state adjacent to gsInflateProcessor); and the distinction ELF-relative offset ≠ firmware file offset ≠ VMA ≠ PADDR ≠ phys must be preserved.

# 5. The Cipher Model and Mask-Recovery Campaign

## 5.1 Corrected cipher model

The keystream is `P[i] = C[i] XOR T1[po mod 256] XOR T2[(po div 256) mod 256] XOR S[po div 65536]`, where `po = file offset − 32` (the 32-byte container header is not part of the payload). Two indexing facts were established in round 3:

- The 64 KiB block boundaries fall at **payload** offsets, so a block covering file offset 0xBFC0 begins at file 0xB0020.
- The mask S is **one byte per block**, not one byte per residue. The v2 candidate applied exactly the per-residue table value `S[k mod 256]` as a uniform mask over each block k, verified 1,240 out of 1,240 blocks. The round-2 residue-level confidence flags therefore describe the agreement of five blocks sharing a residue, not a property of any single block — which explains why several blocks flagged "bad" were in fact correct.

## 5.2 Mask-recovery tool and held-out validation

The tool (`scripts/recover_s_masks_final.py`) implements the two-worker split as instructed:

- **Worker A (generator)**: for each 64 KiB block, decrypts under all 256 mask values and scores each by symbol-anchored instruction decode — counting how many of the first 40 function-symbol entries in the block decode at least 12 of their first 16 instructions under Capstone.
- **Worker B (validator)**: validates on evidence disjoint from that scoring — held-out symbol entries 41–80, the seven known-plaintext anchors from the v2 manifest, and a semantic epilogue test counting `jr ra` instructions preceded by a `lw` from the stack-pointer frame. A mask is accepted only when the held-out decode rate is ≥ 0.5, the v2 mask's rate on the same held-out set is ≤ 0.4, and the semantic epilogue count is ≥ 20 and strictly better than v2's. **Prologue or opcode scoring alone never accepts a mask.**

## 5.3 Results

**Table 5.1 — Mask-recovery summary (all 1,240 blocks)**

| **Category** | **Blocks** | **Disposition** |
|---|---|---|
| Code blocks with ≥ 40 T/t symbols | 203 | Analyzed; 13 v2 masks re-confirmed, 186 candidate changes rejected, 1 recovered |
| Data / no-symbol blocks | 1037 | Structurally unverifiable: constant-byte XOR preserves all relative structure |
| Strictly recovered | 1 | Block 178: S 36 → 53 |
| False positives caught by anchors | 4 | Blocks 10, 192, 198, 199 (decode scoring had accepted them) |
| False positives caught by semantics | 182 | 0x36-pattern ori artifacts without epilogue evidence |

The single strict recovery, block 178, is confirmed by three independent held-out tests: on 40 held-out symbol entries, 30 decode at least 12 of 16 instructions (0.75) under S=53 against 0.275 under the v2 mask; the block contains 40 semantic epilogues under S=53 against zero under the v2 mask; and named functions such as MonitorGetRaw decode into textbook MIPS (branches with correct delay-slot moves, a `jalr` indirect call, and `lui`/`ori` pairs materializing constants). The named entries that fail are data symbols with corrupted names in the symbol table.

## 5.4 The honest limit

The decisive negative finding: the remaining bad blocks divide into two classes. Blocks 10, 192, 198, and 199 were flagged as bad residues but their v2 masks are **provably correct** — their known-plaintext anchors decode exactly, and the apparent recovery candidates break those anchors. The other class, roughly 145 blocks in the GUI and encrypted-payload zones, **cannot be validated by any structural test in principle**: a single-byte XOR mask preserves run lengths, histograms, and every relative property, so every one of the 256 candidates yields an equally self-consistent data block. Recovering those masks requires one absolute anchor per block (a resource filename, a tzdb city name, or a GUI label with a known checksum). No scoring method can substitute for that anchor, and the tool documents this rather than guessing.

# 6. Key Resolved Questions

## 6.1 P0-A: 0x804F093C is libc strtol

The symbol table contains the entry `c04f093c T strtol`. The MIPS J-format calculation for the six callers yields 0x804F093C because the callers execute from KSEG0 (0x8xxxxxxx) addresses; the symbol table lists the same location in its linker-PADDR form 0xC04F093C.

**Table 6.1 — The strtol call sites and their resolution**

| **Caller file offset** | **Caller PC (KSEG0)** | **Resolved target** | **Target function** |
|---|---|---|---|
| 0x22DCBC | 0x8023C55C | 0x804F093C (VMA) / 0xC04F093C (PADDR) | strtol |
| 0x22DCE0 | 0x8023C580 | 0x804F093C / 0xC04F093C | strtol |
| 0x264C78 | 0x80273518 | 0x804F093C / 0xC04F093C | strtol |
| 0x264CB4 | 0x80273554 | 0x804F093C / 0xC04F093C | strtol |
| 0x2D0A94 | 0x802DEEE4 | 0x804F093C / 0xC04F093C | strtol |
| 0x2D0AB4 | 0x802DEF04 | 0x804F093C / 0xC04F093C | strtol |

The neighborhood confirms the identification beyond doubt: the surrounding symbols form a classic C library string block — `strtok_r` at 0xC04F0420, `strdup` at 0xC04F0584, the ctype family (isalnum through isupper) at 0xC04F06AC–0xC04F078C, `rand` at 0xC04F07FC, `frexp` at 0xC04F0884, `ldexp` at 0xC04F0920, **strtol at 0xC04F093C**, `strtoul` at 0xC04F0B2C, and `strtoll` at 0xC04F0D08. The six callers (traced to image-processing functions in the Drc* family and inflate-stream wrappers) parse decimal strings — exactly the use profile of strtol. P0-A closes with no unresolved residue.

A second-order insight: physical 0x4F093C maps to file offset 0x4E209C, inside the region previously labeled the encrypted overlay. That region is therefore not a separate overlay image at all — it is the still-encrypted portion of the main runtime image, containing among other payloads the C library.

## 6.2 File-to-physical mapping verified: phys = file + 0xE8A0

The symbol DrcFormatConvert at 0xC023C2D4 corresponds to physical 0x23C2D4, which maps to file offset 0x22DA34 — a difference of exactly 0xE8A0. Verification by disassembly: the 32 bytes at file 0x22DA34 decode as a coherent MIPS function body (`beqz v0, ...; lui a0, 0xC003; addiu a1, a0, 0x324C; addiu a2, zero, 2; jal 0xC00CC0EC; addiu a0, sp, 0xF8; bnez v0, ...`) — a real function performing argument setup, a call, and result checking, in the register style of compiled C. Neighboring symbols (DrcImageCorrectionNew at 0xC023C570 and DrcImageCo...IntensityImage at 0xC023C850) disassemble equally cleanly. The same +0xE8A0 constant also reconciles the main ELF's PT_LOAD[3] (file 0xA7F40 → physical 0xB67E0). The origin of the 0xE8A0 base has not yet been derived from a loader structure — noted as an open detail, not a blocker.

## 6.3 Blocker B1: the undecoded zone is compressed payload, not cipher residue

Fine-grained entropy mapping shows the recovery tool fully decodes physical 0x0–0x360000 and the 0x14F0000-cycle region, while 0x360000–0xA7C000 and 0xA80000–0xAE4000 stay at entropy 7.8–7.9. A scan of that zone found exactly **23 type-0x02 compressed-segment headers** — the same 8-word container format as the two known HCE segments — and no such headers anywhere else in the image. The keystream-structure test confirms the XOR cipher model itself is 16 MB-periodic and was correctly removed; what remains in the zone is genuinely compressed content. In other words, the runtime image stores most of RAM content as HCE-compressed blocks, and the 3.5 MB that decodes today is the portion the container stored raw (boot code, early boot data, the symbol table copy, and the HCE loader itself).

The still-encrypted content localizes precisely against the symbol table: the Mod* module-loader family (ModLoadModule at 0xC01C775C, ModInsertModuleFromElf at 0xC01C5E14, and 87 more Mod* symbols), the I43_* interface family (I43_MonitorCmd at 0xC0327548 and dozens of siblings from I43_SetClock to I43_ConfigGPIOEx), the IP_* codec family (IP_Reset at 0xC00C9C88 through IP_SubmitJob at 0xC00CA860), and the C library block (atol at 0xC00CB3F4, strtol at 0xC04F093C) all fall in zones whose current plaintext is zeros or decryption artifacts. These are ordinary RAM functions whose bytes exist in the file but behind the unrecovered masks — no separate image, no hardware, and no physical-dump requirement stands between the project and them.

# 7. The InflateProcessor Subsystem and IP_* Call Graph

## 7.1 Corrected classification

Round one concluded the InflateProcessor was a hardware accelerator whose API functions were memory-mapped register addresses, making independent software decompression impossible without the physical camera. Fresh byte evidence overturned that conclusion, and round 3 further sharpened the classification: the InflateProcessor is a **software-visible, ThreadX queue-driven processing subsystem**. The claim "the whole codec is software" is deliberately NOT made; whether a hardware VLC assist exists remains open until block 11's mask is recovered (Q3 in the open-question register).

The evidence for the reclassification: in the plaintext candidate, the extended executable region (file 0x2A0000–0x2E0000) contains verified JAL instructions targeting the decompression symbols directly (a JAL instruction jumps to executable code in the current 256 MiB segment; it cannot target a hardware register), and a full sweep of the same region found 1,371 JAL instructions targeting addresses in 0xC0090000–0xC00D0000 — a densely populated RAM function block, not device MMIO space.

## 7.2 Call graph (32 nodes, 21 edges; 31 transfer instructions to InflateProcessor-family symbols)

The subsystem is ThreadX-based: jobs are enqueued into `txInflaterQueue` at 0xC12FE14C; a consumer wrapper at file 0x2A5894 receives from the queue with `_tx_queue_receive` in wait-forever mode and dispatches by message type to InflatingStreamCreate, InflateElfStream, InflatingStreamDecode, InflatingStreamGetStatus, and InflatingStreamDestroy, with TimingMark instrumentation at two label strings. The worker thread object `txIpuTask` sits at 0xC12F0FB8.

**Table 7.1 — Call sites into the InflateProcessor subsystem (file 0x2A0000–0x2E0000)**

| **Callee** | **Sites (file offsets)** | **Calling function** |
|---|---|---|
| InflatingStreamCreate / InflateElfStream | 0x2A5964 / 0x2A597C | queue consumer wrapper (0x2A5894) |
| InflatingStreamDecode / GetStatus / Destroy | 0x2A59CC / 0x2A59F4 / 0x2A594C | queue consumer wrapper |
| InflateProcessorCreate | 0x2CF260 | initializer (0x2CF178) |
| IP_DeinitializeIsrs + IP_ReleaseJobs ×5 | 0x2CFA28–0x2CFAB4 | teardown (0x2CF960) |
| IP_QueueTransfer / IP_ConfigureClient / IP_Wait4flush | 0x2CFD54 / 0x2CFE70 / 0x2CFDD0 etc. | driver (0x2CFBDC) |
| IP_LoadVlcTable / IP_QueueAdd ×2 | 0x2D007C / 0x2D00AC, 0x2D00BC | driver (0x2CFBDC) |
| IP_Execute (JAL + 2 tail J) | 0x2D00E0, 0x2D01D8, 0x2D02A4 | driver (0x2CFBDC) |
| IP_SubmitJob | no direct JAL sites | ops table at 0x2D0838 only |

The completion and buffer behavior is visible in the driver. The IP_Execute call at 0x2D00E0 is guarded by a state check: `lw t5, (s0); addiu t4, zero, 4; bne t5, t4` — the stream state field must equal 4 before IP_Execute runs with the state pointer as argument, and two tail jumps to the same target appear at 0x2D01D8 and 0x2D02A4. Completion is polled through InflatingStreamGetStatus with arguments (stream, status pointer, 1, 1), and IP_Wait4flush appears in the teardown path together with five IP_ReleaseJobs calls in a release loop. The consumer wrapper builds a 0x20-byte I/O descriptor on its stack and passes it to InflatingStreamDecode as the output buffer description, and LinkedListIsEmpty guards the queue-drain path.

**IP_SubmitJob has no direct JAL callers anywhere in the firmware**; its only reference is an entry in the ops table at file 0x2D0838, laid out as `[data pointer 0xC00C9C14, IP_SubmitJob, 0xC00C9C1C, IP_Reset, gsIPData]`. This is the registration structure through which the HCE side submits jobs; the producers themselves live in the still-encrypted HCE ELF payload. A full zlib inflate family is present at 0xC0AA2674–0xC0AA4B64 with no direct JAL callers in the decrypted zone, so it is either called indirectly or from still-encrypted code.

## 7.3 Status of the IP_* bodies

The IP_* function bodies at file 0xBB3E8–0xBC5xx are inside payload block 11, whose mask is unresolved: under both the v2 mask (153) and the best candidate (175) the region decrypts to job-descriptor tables of the form {id, type, 4, 6} repeating rather than MIPS code, while 392 t/T symbols in that zone include data entries with corrupted names. The classification is therefore deliberately conservative: a software-visible processing subsystem, queue-driven, with IP_LoadVlcTable suggesting possible hardware VLC assistance; whether the entropy core is hardware-backed or pure software stays open until block 11's mask is recovered by an anchor.

# 8. HCE Type-0x02 Compression Format

The HCE code segment payload (file 0x80B4B8, length 0x27159C) contains exactly 128 sub-block headers (32-byte structures whose first word is the 0x02 marker), and the data segment payload contains 32. Standard decoders were tried and all fail: LZMA (alone and auto formats), DEFLATE/zlib signatures, and a systematic sweep of LZSS variants (flag-bit literal/backref with LSB/MSB bit order and GBA-style and LZSS-style offset layouts) — none produce valid output, because backreferences immediately reference out-of-window data. The payload is genuinely entropy-coded with a custom codec.

Two format observations matter when the codec is recovered. First, the payload preamble (the first 0x2738 bytes of the code segment) contains values with canonical-Huffman structure: sequences such as 0x800F, 0x8013, 0x8017, 0x801B, 0x801F, 0x8023, 0x802F, 0x8047 — an ascending series typical of canonical code tables. Second, the sub-block header field h3 spans 0x44053C to 0xA00598, which fits the interpretation of a destination offset within the 8.9 MB decompressed image (matching ELF p_memsz 0x889400), while h1 and h2 look like the per-block decompressed and compressed sizes (h2/h1 ratio about 0.53). The symbol table corroborates the decompressed layout: 32,306 symbols including the entire HcePtp* family fall inside the decompressed HCE code range 0xC09AC380–0xC1235780.

The HCE ELF's entry point equals the small ELF's entry point (both 0x80000600), and the HCE ELF itself is the loader that decompresses these segments at boot. The recorded attack order for codec recovery (cheapest first): decode the small raw ELF at 0x806DA0 and the raw boot code first; exploit known-plaintext pairs (container headers carry both compressed and uncompressed sizes); test codec families in a fixed order with recorded rejections (raw-LZ77 variants, Huffman-only, arithmetic); and use the HCE ELF's smallest data segment as the codec test corpus.

# 9. Remaining Open Questions and Physical-Access Policy

Each question states the exact unresolved point and the specific observation that would resolve it. Per instruction 6, **no physical-access request stands alone as a substitute for static analysis** — every question below names the static observation that would resolve it, and none currently requires the camera.

**Table 9.1 — Open questions and resolving observations**

| **#** | **Question** | **Resolving observation (static)** |
|---|---|---|
| 1 | Masks for ~145 data-zone blocks (GUI/encrypted-payload zones) | One known-plaintext anchor per 64 KiB block: tzdb city names, resource filenames, a GUI label with known checksum, or a cross-version differential with another P330 firmware build |
| 2 | Block 9 / block 11 masks (CreateInflater / IP_* bodies) | One verified function-body anchor in each block |
| 3 | Hardware-backed or software entropy core | Decrypted IP_Execute body: peripheral-register stores vs pure register arithmetic |
| 4 | Producers enqueueing into txInflaterQueue | Decryption of the HCE ELF code segment (2.5 MB, 128 sub-blocks) |
| 5 | HCE type-0x02 bitstream algorithm | Codec implementation in the HCE ELF or the IP_* bodies |
| 6 | Mapping mechanism of the 0xC0000000 window | Boot-loader code in the main ELF PT_LOAD[0] (0xBFC20000) |
| 7 | HCE entry 0x80000600 outside all PT_LOADs | Static disassembly of the loader stubs at file 0x7542BC / 0x806DA0 |

Static-analysis alternatives NOT yet exhausted for Q1: (a) checksum/CRC relations in container headers; (b) cross-version differential with another P330 firmware build; (c) tzdb public content (zone names are known strings).

The physical-access policy (round 3): any future physical-access blocker must name (a) the exact unresolved question, (b) the observation on hardware that would resolve it, and (c) why a static equivalent is unavailable. Currently **no** question requires physical access; Q1–Q7 all have static resolving observations listed above.

# 10. Workflow Improvements for the Host-Sub Framework

**Anchor every claim to a reproduction command.** The strongest feature of the Track-A package is that its reports embed reproduction commands — and the round-1 review ran them, and they passed. Make this a hard gate: no evidence-register entry is accepted unless it carries a one-line command (plus expected output) that the verifier sub-agent re-executes on a freshly downloaded image. Add a "repro" field and an "independently re-executed on" date to the register.

**Close the symbol-table blind spot.** The 0x804F093C mis-diagnosis cost a full P0 task. Standing rule: before any numeric address is classified as "unresolved/overlay/hardware", it must be looked up in the 85,216-symbol table by both its KSEG0 (0x8...) and linker-PADDR (0xC0...) spellings. Cheap to automate: one grep against a dumped symbol list.

**Adopt the verified address-space model as the working map.** Use the corrected five-space model (Section 4) with its verified conversions and stated bounds, replacing ad-hoc per-region address hypotheses. Every mapping must name its source address space and valid bounds.

**Make adversarial verification challenge negatives too.** The Worker B audit corrected 11 over-claims from Worker A — the adversarial loop works. But the loop never attacked the negative conclusions ("no PT_LOAD contains 0x804F093C, therefore likely runtime overlay"), and the error survived for that reason. Amend the Worker B brief: for every "NOT FOUND / no evidence" conclusion, B must list the search spaces NOT covered and propose one alternative reading before the conclusion is accepted.

**Bound evidence-gathering tasks to a deliverable artifact.** Add a required machine-readable output per task (new symbols resolved, new regions classified, codecs tested) that the host merges into the shared ADDRESS_MAP and EVIDENCE_REGISTER before spawning the next sub-task. This stops the drift where each iteration re-derives the region layout from scratch.

**Version the corpus, not just the code.** Pin the exact input artifacts by hash in every report (updater EXE, firmware.bin, recovered candidate), and keep the recovery tool and its derived masks (T1/T2/S) together as one versioned unit. The round-1 review could re-run everything only because the manifest pinned both hashes; make that manifest pattern mandatory for all future sub-agent briefs.

**Pair candidate generators with independent validators.** Per the round-3 acceptance discipline: no mask candidate is accepted on prologue scoring alone; every acceptance requires held-out evidence (instruction decode, control flow, cross-references) disjoint from the generation set. The four false positives documented in Section 5.3 are the concrete justification.

# 11. Retired Questions and Corrections Log

Superseded conclusions are retained for history and marked; they must not be re-opened without new evidence.

**Retired questions:**

- ~~0x804F093C target~~ — strtol (EVID-100/106; PADDR-form explanation corrected in round 3).
- ~~InflateProcessor = hardware ASIC~~ — retired; classified as a software-visible subsystem (EVID-102/109). Whether a hardware VLC assist exists remains Q3.
- ~~"MMIO at 0xC00Axxxx"~~ — retired; PADDR-form RAM references (round-3 correction 7). 0xC00A2580/0xC00A259C are TimingMark trace-label strings; 0xC00A1150 is global state adjacent to gsInflateProcessor.
- ~~0xC04F093C as KSEG1 alias of 0x804F093C~~ — retired; 0xC0xxxxxx is the linker PADDR convention (paddr = vaddr + 0x40000000), present in every PT_LOAD header.
- ~~Physical flash dump as prerequisite for decompression~~ — withdrawn; everything needed for full plaintext recovery is present in the file, behind recoverable XOR masks.

**Corrections applied to prior reports (round 3, per the seven directed corrections):** (1) the 0xC04F093C KSEG1 explanation corrected in the round-2 report — the strtol identification retained; (2) the InflateProcessor ASIC-only assumption retired, reclassified as a software-visible processing subsystem, with the ThreadX queue-driven architecture traced (Section 7); (3) acceptance discipline enforced — all mask candidates required to pass held-out evidence, with the four decode-scoring false positives documented; (7) the MMIO interpretation of 0xC00Axxxx retired and superseded banners added to the round-1 P0-C report and the round-2 report (historical text preserved and marked, not deleted).

# 12. Critical Path and Recommended Next Actions

The critical path is unchanged and sharpened: **acquire one absolute anchor per target block (block 11 above all, since it unlocks the IP_* bodies and with them the answer to whether the entropy core is hardware-backed), then decrypt and disassemble the real InflateProcessor and HCE code before resuming any monitor-protocol reconstruction.** Monitor-protocol speculation remains parked. Scope is not expanded until the round-3 deliverables pass independent validation.

**Table 12.1 — Next actions, ordered by unlock value**

| **#** | **Action** | **Expected outcome** |
|---|---|---|
| 1 | Acquire one known-plaintext anchor per target block (block 11 first): cross-version differential, tzdb zone names, resource filenames, or checksum relations in container headers | IP_* bodies readable; entropy-core question (Q3) answerable |
| 2 | On block-11 anchor: decrypt and disassemble IP_Execute / IP_SubmitJob bodies | Hardware-backed vs software entropy core resolved |
| 3 | Disassemble .mod loader cluster (Mod* APIs; readable zone after block-mask recovery) | P2 module loader documented |
| 4 | Decode HCE loader path: small ELF at 0x806DA0 + raw boot code → entry 0x80000600 | Loader entry function identified |
| 5 | Codec probe series on smallest containers (0x805C6C, 0xA49794) | Bitstream family identified or narrowed |
| 6 | After codec recovery: reimplement codec, decompress HCE segments, yield the 8.9 MB application image (32,306 symbols) | Full plaintext; monitor and .mod protocol documentation from actual implementations |

The single most valuable property of this program is that its evidence chain is reproducible; the single most valuable discovery of the reviews is that the symbol table answers questions the workers had been chasing structurally. Both are institutionalized here: reproduction commands as an acceptance gate, the symbol oracle as the first step of every address question, and held-out validation as the only route to accepting any recovery. With the mask-anchor problem identified as the one true gate, the program's critical path is now one focused engineering problem instead of a fog of unmapped regions.

---

*Artifacts referenced: `work/p330-track-a/evidence/` (ADDRESS_MAP_CORRECTED.md, ip_call_graph.json, OPEN_QUESTIONS_ROUND3.md, EVIDENCE_REGISTER.json), `scripts/` (recover_s_masks_final.py and analysis tools), `download/p330_symbol_map.tsv`.*
