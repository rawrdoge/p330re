# Nikon P330 Firmware Reverse Engineering

**Round 3 Corrections Report: Mask Recovery, Address-Map Correction, and the InflateProcessor Call Graph**

*Project: P330 Track A — host-sub workflow*
*Firmware: F-P330-V11W (81,264,928 bytes, SHA-256 97a7...75a3)*
*Deliverables: mask-recovery tool, corrected address map, IP call graph, open-question register*
*Date: 2026-11-28*
**Table of Contents**

- [1. Executive Summary](#1-executive-summary)
- [2. Corrections Applied to Prior Reports](#2-corrections-applied-to-prior-reports)
- [3. Mask-Recovery Tool and Held-Out Validation Results](#3-mask-recovery-tool-and-held-out-validation-results)
  - [3.1 Corrected cipher model](#31-corrected-cipher-model)
  - [3.2 Tool design](#32-tool-design)
  - [3.3 Results](#33-results)
  - [3.4 The honest limit](#34-the-honest-limit)
- [4. Corrected Address-Map Document](#4-corrected-address-map-document)
- [5. IP_Execute / IP_SubmitJob Call Graph](#5-ipexecute--ipsubmitjob-call-graph)
  - [5.1 Status of the IP\_\* bodies](#51-status-of-the-ip-bodies)
- [6. Remaining Unresolved Technical Questions](#6-remaining-unresolved-technical-questions)
- [7. Conclusion](#7-conclusion)

# **1. Executive Summary**

This round applies the seven corrections directed after the round-2
findings and delivers the four required artifacts: a reproducible
mask-recovery tool with held-out validation results, a corrected
address-map document, an IP_Execute/IP_SubmitJob call graph, and a list
of remaining unresolved technical questions. The corrections were
applied before any new scope was opened, and no conclusion below rests
on prologue scoring alone.

Two foundational corrections came out of re-examining the firmware
bytes. First, the round-2 claim that 0xC04F093C is the KSEG1 alias of
0x804F093C is wrong: 0xC0xxxxxx is the linker PADDR convention (every
PT_LOAD carries paddr = vaddr + 0x40000000), and true KSEG1 of physical
0x4F093C would be 0xA04F093C, a form that appears nowhere in the
firmware. The strtol identification itself is retained as strongly
supported. Second, the cipher's S mask is per 64 KiB payload block, not
per residue: the v2 candidate applied exactly one uniform mask byte per
block across all 1,240 blocks, which explains why the round-2
residue-level confidence model flagged 30 residues as bad while several
of their blocks were in fact correct.

The mask-recovery campaign produced one strictly validated recovery
(payload block 178, mask 36 to 53) and a decisive negative result: 186
candidate masks were rejected by held-out validation, including four
(blocks 10, 192, 198, 199) that prologue-style decode scoring had ranked
as recoveries but that provably break known-plaintext anchors. Roughly
145 blocks in GUI and encrypted-payload zones are structurally
unverifiable because a constant XOR byte preserves all relative
structure; only absolute known plaintext can pin those masks. The
InflateProcessor trace reclassified the subsystem as a ThreadX
queue-driven, software-visible processing subsystem: jobs flow into
txInflaterQueue, a consumer wrapper dispatches to the InflatingStream
API, and IP_SubmitJob is reachable only through an ops table, with no
direct JAL callers anywhere in the firmware.

# **2. Corrections Applied to Prior Reports**

Correction 1 (P0-A). The strtol identification is retained. The
explanation of 0xC04F093C is corrected in the round-2 report: it is not
a KSEG1 address. The evidence is on disk: the main ELF, HCE ELF, and
small ELF program headers all carry paddr = vaddr + 0x40000000 (for
example PT_LOAD\[1\] vaddr 0x80000180 / paddr 0xC0000180), the ELF entry
points use the 0x80 VMA form (main ELF e_entry = 0x80010000), and
runtime code builds absolute references in the 0xC0 window with 1,144
lui constants in the 0xC00A-0xC00D range against zero true-KSEG1
0xA00xxxxx forms. The six JAL instructions encode target bits 0x4F093C;
in the 0xC0 execution form that is 0xC04F093C, which the symbol table
names strtol.

Correction 7 (MMIO claims). The prior P0-C worker report and the round-2
report described 0xC00Axxxx accesses as MMIO or KSEG1 device-space
patterns. Those interpretations are retired. The 0xC00Axxxx values are
PADDR-form RAM references: 0xC00A2580 and 0xC00A259C are TimingMark
trace-label strings, and 0xC00A1150 is global state adjacent to
gsInflateProcessor. Superseded banners were added to the round-1 P0-C
report and to the round-2 report; historical text is preserved and
marked, not deleted.

Correction 3 (acceptance discipline). All mask candidates in this round
were required to pass held-out evidence: a symbol-entry decode set
disjoint from the generation set, known-plaintext anchor tests, and
semantic epilogue tests (a jr ra instruction preceded by a lw from the
stack pointer). The four false positives that plain decode scoring
accepted are documented below as the concrete justification for this
policy.

# **3. Mask-Recovery Tool and Held-Out Validation Results**

## **3.1 Corrected cipher model**

The cipher model was re-verified against the manifest anchors and
corrected in its indexing. The keystream is P\[i\] = C\[i\] XOR T1\[po
mod 256\] XOR T2\[(po div 256) mod 256\] XOR S\[po div 65536\], where po
= file offset - 32 (the 32-byte container header is not part of the
payload). Two indexing facts were established: the 64 KiB block
boundaries fall at payload offsets, so a block covering file offset
0xBFC0 begins at file 0xB0020, and the mask S is one byte per block, not
one byte per residue. The v2 candidate applied exactly the per-residue
table value S\[k mod 256\] as a uniform mask over each block k, verified
1,240 out of 1,240 blocks; the residue-level confidence flags in the
original manifest therefore describe the agreement of five blocks
sharing a residue, not a property of any single block.

## **3.2 Tool design**

The tool (scripts/recover_s_masks_final.py) implements the two-worker
split as instructed. Worker A generates candidates: for each 64 KiB
block it decrypts under all 256 mask values and scores each by
symbol-anchored instruction decode, counting how many of the first 40
function-symbol entries in the block decode at least 12 of their first
16 instructions under capstone. Worker B validates on evidence disjoint
from that scoring: held-out symbol entries 41-80, the seven
known-plaintext anchors from the v2 manifest, and a semantic epilogue
test counting jr ra instructions preceded by a lw from the stack-pointer
frame. A mask is accepted only when the held-out decode rate is at least
0.5, the v2 mask's rate on the same held-out set is at most 0.4, and the
semantic epilogue count is at least 20 and strictly better than v2's.
Prologue or opcode scoring alone never accepts a mask.

## **3.3 Results**

**Table 1 Mask-recovery summary (all 1,240 blocks)**

| **Category**                        | **Blocks** | **Disposition**                                                                 |
|-------------------------------------|------------|---------------------------------------------------------------------------------|
| Code blocks with \>= 40 T/t symbols | 203        | Analyzed; 13 v2 masks re-confirmed, 186 candidate changes rejected, 1 recovered |
| Data / no-symbol blocks             | 1037       | Structurally unverifiable: constant-byte XOR preserves all relative structure   |
| Strictly recovered                  | 1          | Block 178: S 36 -\> 53                                                          |
| False positives caught by anchors   | 4          | Blocks 10, 192, 198, 199 (decode scoring had accepted them)                     |
| False positives caught by semantics | 182        | 0x36-pattern ori artifacts without epilogue evidence                            |

The single strict recovery, block 178, is confirmed by three independent
held-out tests. On 40 held-out symbol entries, 30 decode at least 12 of
16 instructions (0.75) under S=53 against 0.275 under the v2 mask; the
block contains 40 semantic epilogues under S=53 against zero under the
v2 mask; and named functions such as MonitorGetRaw at the symbol offset
decode into textbook MIPS: branches with correct delay-slot moves, a
jalr indirect call, and lui/ori pairs materializing constants. The named
entries that fail are data symbols with corrupted names in the symbol
table, which the trace also documents.

## **3.4 The honest limit**

The decisive negative finding of this round is that the remaining bad
blocks divide into two classes. Blocks 10, 192, 198, and 199 were
flagged as bad residues but their v2 masks are provably correct: their
known-plaintext anchors decode exactly, and the apparent recovery
candidates break those anchors. The other class, roughly 145 blocks in
the GUI and encrypted-payload zones, cannot be validated by any
structural test in principle: a single-byte XOR mask preserves run
lengths, histograms, and every relative property, so every one of the
256 candidates yields an equally self-consistent data block. Recovering
those masks requires one absolute anchor per block, for example a
resource filename, a tzdb city name, or a GUI label with a known
checksum. No scoring method can substitute for that anchor, and the tool
documents this rather than guessing.

# **4. Corrected Address-Map Document**

The corrected address map
(work/p330-track-a/evidence/ADDRESS_MAP_CORRECTED.md) now requires every
mapping to name its source address space and valid bounds. The four
spaces are: the ELF-relative offset (p_offset inside each embedded ELF),
the absolute firmware file offset (0x0-0x4D80120 in the 81,264,928-byte
container), the VMA (the 0x8xxxxxxx p_vaddr form; all three ELF entry
points use it), and the PADDR (the 0xC0xxxxxx p_paddr form, which the
symbol table and all runtime absolute constants use).

**Table 2 Address-space conversions (verified)**

| **Conversion**        | **Rule**                     | **Verification**                                           |
|-----------------------|------------------------------|------------------------------------------------------------|
| PADDR from VMA        | paddr = vaddr + 0x40000000   | Every PT_LOAD of main, HCE, small ELFs (EVID-106)          |
| phys from PADDR       | phys = PADDR - 0xC0000000    | Definition; symbol-backed range 0x0-0x1420000              |
| file from phys        | file = phys - 0xE8A0         | Disassembly-verified for file 0x180000-0x2E0000 (EVID-101) |
| cipher payload offset | po = file - 32               | Manifest indexing; anchors decode exactly                  |
| cipher block index    | k = po div 65536 (per block) | EVID-107; uniform per-block masks 1240/1240                |

The KSEG1 correction is stated explicitly in the map: MIPS32 KSEG1 maps
0xA0000000-0xBFFFFFFF, so the KSEG1 alias of physical 0x4F093C would be
0xA04F093C, and the firmware contains zero lui constants in the 0xA00x
range. The 0xC0000000 window is a vendor load-address convention; the
hardware mechanism that maps it (remap or TLB) is listed as an open
descriptive question that does not affect static analysis. The map also
records the subsystem addresses with their file offsets and decryption
status, including strtol at file 0x4E209C (block 78, mask unresolved)
and the IP\_\* family at file 0xBB3E8-0xBC5xx (block 11, mask
unresolved).

# **5. IP_Execute / IP_SubmitJob Call Graph**

Correction 2 reclassified InflateProcessor as a software-visible
processing subsystem, without claiming the whole codec is software. The
trace (work/p330-track-a/evidence/ip_call_graph.json, 32 nodes, 21
edges) found 31 transfer instructions to InflateProcessor-family symbols
in the extended executable. The subsystem is ThreadX-based: jobs are
enqueued into txInflaterQueue at 0xC12FE14C; a consumer wrapper at file
0x2A5894 receives from the queue with \_tx_queue_receive in wait-forever
mode and dispatches by message type to InflatingStreamCreate,
InflateElfStream, InflatingStreamDecode, InflatingStreamGetStatus, and
InflatingStreamDestroy, with TimingMark instrumentation at two label
strings. The worker thread object txIpuTask sits at 0xC12F0FB8.

**Table 3 Call sites into the InflateProcessor subsystem (file
0x2A0000-0x2E0000)**

| **Callee**                                            | **Sites (file offsets)**            | **Calling function**              |
|-------------------------------------------------------|-------------------------------------|-----------------------------------|
| InflatingStreamCreate / InflateElfStream              | 0x2A5964 / 0x2A597C                 | queue consumer wrapper (0x2A5894) |
| InflatingStreamDecode / GetStatus / Destroy           | 0x2A59CC / 0x2A59F4 / 0x2A594C      | queue consumer wrapper            |
| InflateProcessorCreate                                | 0x2CF260                            | initializer (0x2CF178)            |
| IP_DeinitializeIsrs + IP_ReleaseJobs x5               | 0x2CFA28-0x2CFAB4                   | teardown (0x2CF960)               |
| IP_QueueTransfer / IP_ConfigureClient / IP_Wait4flush | 0x2CFD54 / 0x2CFE70 / 0x2CFDD0 etc. | driver (0x2CFBDC)                 |
| IP_LoadVlcTable / IP_QueueAdd x2                      | 0x2D007C / 0x2D00AC, 0x2D00BC       | driver (0x2CFBDC)                 |
| IP_Execute (JAL + 2 tail J)                           | 0x2D00E0, 0x2D01D8, 0x2D02A4        | driver (0x2CFBDC)                 |
| IP_SubmitJob                                          | no direct JAL sites                 | ops table at 0x2D0838 only        |

The completion and buffer behavior is visible in the driver. The
IP_Execute call at 0x2D00E0 is guarded by a state check: lw t5, (s0);
addiu t4, zero, 4; bne t5, t4 - the stream state field must equal 4
before IP_Execute runs with the state pointer as argument, and two tail
jumps to the same target appear at 0x2D01D8 and 0x2D02A4. Completion is
polled through InflatingStreamGetStatus with arguments (stream, status
pointer, 1, 1), and IP_Wait4flush appears in the teardown path together
with five IP_ReleaseJobs calls in a release loop. The consumer wrapper
builds a 0x20-byte I/O descriptor on its stack and passes it to
InflatingStreamDecode as the output buffer description, and
LinkedListIsEmpty guards the queue-drain path.

IP_SubmitJob has no direct JAL callers anywhere in the firmware; its
only reference is an entry in the ops table at file 0x2D0838, laid out
as \[data pointer 0xC00C9C14, IP_SubmitJob, 0xC00C9C1C, IP_Reset,
gsIPData\]. This is the registration structure through which the HCE
side submits jobs; the producers themselves live in the still-encrypted
HCE ELF payload. A full zlib inflate family is present at 0xC0AA2674
through 0xC0AA4B64 with no direct JAL callers in the decrypted zone, so
it is either called indirectly or from still-encrypted code.

## **5.1 Status of the IP\_\* bodies**

The IP\_\* function bodies at file 0xBB3E8-0xBC5xx are inside payload
block 11, whose mask is unresolved: under both the v2 mask (153) and the
best candidate (175) the region decrypts to job-descriptor tables of the
form {id, type, 4, 6} repeating rather than MIPS code, while 392 t/T
symbols in that zone include data entries with corrupted names. The
round-3 classification is therefore deliberately conservative: a
software-visible processing subsystem, queue-driven, with
IP_LoadVlcTable suggesting possible hardware VLC assistance; whether the
entropy core is hardware-backed or pure software stays open until block
11's mask is recovered by an anchor.

# **6. Remaining Unresolved Technical Questions**

The full list with resolving observations is in
work/p330-track-a/evidence/OPEN_QUESTIONS_ROUND3.md. Per instruction 6,
no physical-access request stands alone: every question below names the
static observation that would resolve it, and none currently requires
the camera.

**Table 4 Open questions and resolving observations**

| **\#** | **Question**                                          | **Resolving observation (static)**                                                                         |
|--------|-------------------------------------------------------|------------------------------------------------------------------------------------------------------------|
| 1      | Masks for ~145 data-zone blocks                       | One known-plaintext anchor per block: tzdb city names, resource filenames, or a cross-version differential |
| 2      | Block 9 / block 11 masks (CreateInflater / IP bodies) | One verified function-body anchor in each block                                                            |
| 3      | Hardware-backed or software entropy core              | Decrypted IP_Execute body: peripheral-register stores vs pure register arithmetic                          |
| 4      | Producers enqueueing into txInflaterQueue             | Decryption of the HCE ELF code segment (2.5 MB, 128 sub-blocks)                                            |
| 5      | HCE type-0x02 bitstream algorithm                     | Codec implementation in the HCE ELF or the IP bodies                                                       |
| 6      | Mapping mechanism of the 0xC0000000 window            | Boot-loader code in the main ELF PT_LOAD\[0\] (0xBFC20000)                                                 |
| 7      | HCE entry 0x80000600 outside all PT_LOADs             | Static disassembly of the loader stubs at file 0x7542BC / 0x806DA0                                         |

Retired questions are listed with their superseding evidence so they are
not reopened without cause: the 0x804F093C target (strtol), the
InflateProcessor-as-ASIC hypothesis, the MMIO interpretation of
0xC00Axxxx, and physical flash dumps as a prerequisite for the cipher
work. The mask-recovery effort is now scoped to anchor acquisition
rather than scoring: per instruction 3, future batches pair a candidate
generator with an independent validator using held-out instruction,
control-flow, and cross-reference evidence, exactly as this round's tool
does.

# **7. Conclusion**

The round-3 corrections put the project's two load-bearing facts on
firmer ground: the address-space model is now empirically complete (VMA,
PADDR, phys, file, and payload-offset spaces with verified conversions
and stated bounds), and the cipher model is per-block with its recovery
limits understood precisely rather than guessed at. The mask-recovery
tool delivered here is reproducible, its acceptance policy is encoded in
code, and its one accepted recovery was validated on evidence disjoint
from its generation. The InflateProcessor trace replaced a
hardware-vs-software dichotomy with the concrete architecture a reverse
engineer can work with: a ThreadX queue, a consumer wrapper, a driver
state machine, and an ops-table registration point whose producers sit
in the encrypted HCE segment.

The critical path is unchanged and sharpened: acquire one absolute
anchor per target block (block 11 above all, since it unlocks the IP
bodies and with them the answer to whether the entropy core is
hardware-backed), then decrypt and disassemble the real InflateProcessor
and HCE code before resuming any monitor-protocol reconstruction.
Monitor-protocol speculation remains parked per instruction 5. All
artifacts referenced in this report live under
work/p330-track-a/evidence/ and the scripts under scripts/.
