# Nikon P330 Firmware RE — Round 5 Monolith Report

**Type-0x02 Codec Recovery (destination audit, table format, IP_* instruction-level recovery)**

*Project: P330 Track A — host-sub bounded evidence-gathering workflow*
*Firmware: F-P330-V11W firmware.bin (81,264,928 B, SHA-256 `97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3`)*
*Plaintext v2 (SHA-256 `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518`)*
*Date: 2026-11-28. This file is the round-5 monolith: it covers the entire process and embeds/registers all round-5 artifacts.*

## 1. Executive Summary

Round 5 was mandated to begin with a destination-address audit because round 4's model
(IP_Execute phys 0xCA528 outside the container dst range 0x44053C–0xA00598) did not
close. The audit **falsified the round-4 premise that IP_* lives in the compressed
domain at all**, and produced the round's two structural discoveries:

1. **A fourth executable ELF exists at file 0x202910** (magic transformed to 0x50 padding).
   Its ph3 (payload file 0x205eb4–0x35410c, vaddr 0x80000800, paddr 0xc0000800) is the
   raw-code image that carries the entire symbol-table zone (phys 0x800–0x14EA58).
   **The IP_* bodies are plaintext MIPS at file 0x2CF33C–0x2CFF14** — IP_Execute's
   prologue (`addiu sp,sp,-0x30`) sits at 0x2CFBDC exactly. Round-4's "IP_* not stored
   as plaintext anywhere" was an identity-mapping artifact: it checked 0xC9C88–0xCA860
   (compressed domain) instead of 0x2CF33C–0x2CFF14.

2. **The 468-container cluster is itself an ELF segment payload**: a stripped ELF
   (phdr at file 0x360344: vaddr 0x8014eb00, paddr 0xc014eb00, filesz 0x224e48,
   memsz 0x3b4e80) whose payload begins at file 0x360364 — the first type-0x02 container.

3. **The type-0x02 backend is a hardware VLC engine at KSEG1 0xb9800000.** The only
   in-firmware consumer of the ~0x630-byte table regions, `IP_LoadVlcTable`, resets
   port 0xb9800020 and streams table words into 0xb9800024; `IP_Execute` polls
   0xb980003c (`(val&0xfff)==0xa0`, 10M-iteration watchdog); completions arrive on
   IRQs 0xc4/0x12d/0x12b. There is no software bit-loop decoder in the IP_* zone.

4. **Phase 2's "decode one sub-block" acceptance criterion was NOT met, honestly**: a
   software decoder would have to emulate the undocumented 0xb9800000 entropy engine.
   All portable Huffman interpretations of the table were falsified (Kraft 17–22 vs ≤1;
   frequency sums 3 orders off; 0/468 w4-w7-as-first-entries; 0 checksum matches).

5. The independent adversarial audit (from-scratch scripts) **ACCEPTED 7/8 core
   claims**, correcting two details (phdr address 0x360344; F2 rejected 0/468) — both
   corrections applied to the affected reports.

Round-5 success criteria scorecard: (1) destination semantics established (negatively
for w3-as-phys + two positive structural anchors) — **met**; (2) one sub-block decoded
— **not met, blocker identified (HW engine)**; (3) decoder reproducibility — **n/a**;
(4) decoded-output vs HCE/IP_* ranges relationship — **met via the ph3/container-chain
ELF model**; (5) next step unambiguous — **met**: recover the VLC engine semantics or
find the firmware's software-side encoder.

## 2. Process Log

| Phase | Directive | Executed | Result |
|---|---|---|---|
| 0 | destination-address audit from raw bytes | phdr-shaped structure scan image-wide; 4th-ELF discovery; IP_* prologue verification (9/10); JAL test (13,489 JALs: 9,392 ph3-mapping hits vs 109/37 identity); w3 coverage tests | discrepancy resolved; identity mapping falsified for the code zone; w3≠phys-dst established negatively |
| 1 | Huffman table reconstruction | 80 clean-table extraction; (v,n) statistics; Kraft/frequency/DEFLATE/checksum falsification tests; consumer disassembly | table = hardware VLC program; per-block dictionaries; all portable-Huffman readings falsified |
| 2 | decode one sub-block | assessment against acceptance criterion | not met — requires emulating HW engine; negative result documented with structural anchors |
| 3 | incremental HCE recovery | gated by Phase 2 | not started (correctly gated) |
| 4 | IP_* recovery | subagent disassembled 14 functions (3,000+ instrs), MMIO map, job structure, call graph | complete at instruction level; hardware-assisted verdict with evidence |
| audit | independent verification | subagent re-derived all claims from raw bytes with own scripts | 7/8 ACCEPTED; 2 corrections (applied); coverage gaps listed |
| 5 | this monolith | — | — |

## 3. Phase 0 — The Destination-Address Audit (full detail: ROUND5_DESTINATION_MAP.md)

**The resolution chain.** The brief prohibited inventing offsets to force the ranges
to agree. The raw-byte resolution: the ranges never needed to agree — they describe
different domains. Scanning the whole image for phdr-shaped structures
(`{p_offset, p_vaddr, p_paddr=vaddr+0x40000000, sizes, flags∈{5,6,7}, align∈{4,8,0x10,0x20}}`)
found 6 phdr-like structures, exposing:

- the 4th ELF at 0x202910 (4 phdrs at 0x202944; entry 0x80000600; ph3 as above);
- the stripped container-chain ELF (phdr 0x360344).

**IP_Execute's location.** phys 0xCA528 = ph3-relative 0xC9D28 → file 0x2CFBDC →
verified prologue. All 10 IP_* symbols mapped (see ROUND5_DESTINATION_MAP.md table);
IP_SubmitJob's body starts +8 into the symbol with two data words first.

**Why round-4's identity test misread.** The 6366-vs-46 "identity" result scored JAL
*targets* (phys-encoded, mapping-independent) while the JAL *instructions*' file
location was already correct — the file→phys mapping itself was never actually tested.
The correct test (this round): 9,392 vs 109.

**w3 negative results.** No container covers IP_* phys 0xC9C88 or HCE 0x9ac380;
442/468 intervals overlap (12.1 MB into a 2.25 MB window); w3 clusters at 26 values of
w3>>12 spaced 0x40000; no correlation with w1/w2; no checksum relation. w3 = banked
tag (or flash-domain address) — carried open.

**Q5 answer.** IP_* belongs to the 0x202910 runtime ELF's raw image — a separate
runtime image from the HCE application ELF (0x80b424). They are siblings, not
container-and-content.

## 4. Phase 1 — Table Format (full detail: ROUND5_TABLE_FORMAT.md)

Facts F1–F7 with falsification tests; the load-bearing finding is **F6**: the consumer
disassembly (IP_LoadVlcTable streams table words into MMIO 0xb9800024 after a reset
strobe to 0xb9800020) reclassifies the ~0x630-byte region from "Huffman table" to
"hardware VLC program". The audit corrected F2 (w4–w7 are not table entries: 0/468)
and sharpened the spacing statistic (209/467 strict vs 382/467 adjacent-pair reading).
Entry statistics over 80 clean tables (31,594 entries): n=0: 77.6%, n=1: 7.2%,
n=2: 2.1%, plus 8-entry "big" blocks at 512-byte strides with doubled-byte second
halves.

## 5. Phase 2 — Single-Sub-Block Decode (full detail: ROUND5_SINGLE_BLOCK.md)

Honest negative: acceptance criterion not met. The criterion's own rule (no
plausible-looking output) is precisely why no decoder was shipped: every portable
codec interpretation is falsified, and the actual decoder is silicon. Deliverable value:
the decode pipeline is now documented end-to-end at the driver level
(SubmitJob→LoadVlcTable→HW poll→IRQ completion), which is the specification any
emulator must meet.

## 6. Phase 4 — IP_* Recovery (full detail: ROUND5_INFLATEPROCESSOR_RECOVERY.md + round5_ip_disassembly.txt)

14 functions disassembled (1,194-line annotated listing). Highlights:

- **MMIO map** (instruction-level): 0xb9800004 enable/reset; 0xb980000c config;
  0xb9800010/0x18 command ports; 0xb980001c int-enable; 0xb9800020 VLC table reset;
  0xb9800024 VLC table word in; 0xb980003c polled status (`(val&0xfff)==0xa0` done,
  10,000,000-iteration watchdog → OsSysHaltEx).
- **Job structure** (0x381-byte nodes): +8..+0x2b descriptor copy (flags with masks
  0x1/0x3/0xf/0xc/0x40/0x80/0xa0/0x100/0x150), +0x2c accumulated status, +0x30
  refcount. Engine object: +0 state, +0x04/+0x38/+0x6c ISR slots, +0xa8 config,
  +0xb0..+0xbc four LinkedLists, +0xc0/+0xc4 list+capacity-500.
- **Completion**: three ISRs (IRQ 0xc4 IsrInfEOB, 0x12d, 0x12b IsrInfEOO) fold EOB/EOI
  flags into job+0x2c, transfer lists, free at refcount 0, re-trigger IP_Execute.
- **Verdict**: hardware-assisted backend — MMIO handshake + VLC table port + IRQ
  completions; the software layer is purely queue/job management (LinkedLists,
  refcounts, ThreadX). Round-4's balance warning is resolved with instruction-level
  evidence, in the hardware direction.
- **Honest limits**: 46/2720 words undecodable (cipher-record-head misalignment:
  bad words concentrate at off%256<32); callees below 0xc0035284 unlabeled in the
  symbol map (allocator/free/ISR-clear roles are inference).

## 7. Independent Adversarial Audit (full detail: ROUND5_INDEPENDENT_AUDIT.md)

Verifier wrote its own scripts (`verifier_round5_{main,fh,e_h}.py`), re-derived every
claim from raw bytes: A ACCEPTED (blind phdr-scan re-found the 4th ELF), B ACCEPTED
(10/10 symbols, 5 capstone-verified), C ACCEPTED (counts exact; identity recount 37
not 109 — conclusion unaffected), D ACCEPTED-with-correction (phdr at 0x360344),
E ACCEPTED, F PARTIALLY REJECTED (F2 w4-w7 claim 0/468 → corrected; spacing statistic
sharpened), G ACCEPTED (MMIO sequence re-verified), H ACCEPTED (poll/watchdog literal).
Both corrections were applied to the affected reports this round.

Adversarial qualifications kept open: the "no software decoder anywhere" claim is an
inference from absence (a same-SoC microengine or alternate path is not excluded);
258 containers' spacing residuals < 0x5F0 unexplained; w3 bank semantics open; IRQ
handler internals partially in corrupt windows; encoder side unexamined.

## 8. Corrections to Prior Rounds

1. **Round-4 "IP_* bodies not stored as plaintext" — falsified.** They are plaintext
   at file 0x2CF33C–0x2CFF14 under the 0x202910-ELF ph3 mapping.
2. **Round-4 identity mapping — falsified for the code zone** (phys = file − 0x2056b4
   there); round-4's 6366-hit JAL test conflated target encoding with file mapping.
3. **Round-4 "w3 = destination physical address" — rejected** (no coverage of either
   IP_* or HCE image start; massive overlap).
4. **Round-4 "per-block canonical-Huffman-style table" — reclassified** as hardware
   VLC program table (consumer disassembly); all canonical-Huffman readings falsified.
5. Round-4's container-spacing statistic refined (209/467 strict).
6. This round's own correction (found by the verifier): w4–w7 ≠ table entries (0/468);
   phdr address 0x360344 not 0x360348. Both applied.

## 9. Artifact Register (all round-5 outputs)

| Artifact | Content |
|---|---|
| `ROUND5_DESTINATION_MAP.md` | Phase 0 report (audit, 4th ELF, container-chain ELF, IP_* mapping, w3 negative results) |
| `round5_destination_map.json` | machine-readable Phase 0 outputs (ELFs, segments, IP_* map, JAL stats, coverage checks) |
| `ROUND5_TABLE_FORMAT.md` | Phase 1 report (F1–F7 facts + falsification tests, corrected per audit) |
| `round5_table_dumps.json` | 80 clean tables: sizes, n-histograms, big-block positions, hex heads |
| `ROUND5_SINGLE_BLOCK.md` | Phase 2 honest negative + next-round attack plan |
| `ROUND5_INFLATEPROCESSOR_RECOVERY.md` | Phase 4 report (14 functions, job structure, MMIO map, verdict) |
| `round5_ip_disassembly.txt` | 1,194-line annotated disassembly listing (all functions, JALs resolved, MMIO/call appendices) |
| `ROUND5_INDEPENDENT_AUDIT.md` | verifier report: per-claim verdicts + reproduction evidence + coverage gaps |
| `verifier_round5_output{,2,3}.txt` | verifier raw outputs |
| `scripts/round5_phase0_map.py` | Phase 0 reproduction (whole pipeline) |
| `scripts/round5_tables.py` | Phase 1 table extraction/statistics |
| `scripts/round5_ip_disasm.py` | Phase 4 disassembler (word-by-word capstone, LE MIPS) |
| `scripts/verifier_round5_{main,fh,e_h}.py` | verifier's from-scratch scripts |
| `scripts/round5_destmap.py` | early destination-map exploration (kept for process fidelity) |

Common-sense exclusions (referenced, not embedded): the 81 MB firmware binary, the
plaintext candidates, the 4.8 MB symbol map, the 73 KB table-dumps JSON's full bulk
(represented by statistics + heads in the reports).

## 10. Next Round — Unambiguous Attack Plan

The single critical-path item is now **the 0xb9800000 VLC engine's semantics**:

1. **Find the encoder.** The update file was produced by a compressor; if any
   software-side (v,n)-format writer exists in the firmware (or in the updater EXE),
   it pins the table semantics. Search targets: writes to table-shaped buffers,
   symbols like `ApsCompress*`, `PathSetHuffmanTables`, `gulVlcTableMemory` (all
   already located in the symbol map).
2. **Differential across a second firmware revision** (still unexercised): byte-diff
   corresponding tables/sub-blocks to fix w3 and the (v,n) semantics.
3. **Emulator path**: use the now-complete IP_* driver disassembly as the exact
   reference model for a 0xb9800000 emulator; decode one sub-block against it (Phase 2
   acceptance criterion then becomes testable).
4. **Complete the S-mask sweep** for the ~258 anomalous containers and the cipher
   record-head misalignment (off%256<32 bad-word concentration) to clean the remaining
   corrupt windows in the 4th-ELF payload.

**Round-5 bottom line:** the round converted round-4's compression-format blocker into
a precise, silicon-anchored model — IP_* recovered at instruction level (its "pure
software vs hardware" question answered with MMIO evidence), the container corpus
re-anchored as ELF segment payloads, and the codec question reduced to a single
well-defined unknown: the semantics of the hardware VLC engine's program tables.
