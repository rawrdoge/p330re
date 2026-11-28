# Nikon P330 Firmware Reverse Engineering Progress Report

> **CORRECTIONS APPLIED (2026-11-28, Round 3).** Two claims in this round-2 report are superseded:
> (1) "0xC04F093C is the KSEG1 form / KSEG0-KSEG1 aliasing" - wrong; 0xC0xxxxxx is the linker
> PADDR convention (paddr = vaddr + 0x40000000) observed in every PT_LOAD header; true KSEG1 of
> phys 0x4F093C is 0xA04F093C, which appears nowhere in the firmware. The strtol identification
> itself is retained as strongly supported.
> (2) "ordinary KSEG1 accesses into the RAM block" - the 0xC00Axxxx values are PADDR-form
> references to RAM data (trace-label strings, global state), not MMIO registers and not KSEG1.
> See the Round 3 report for the corrected address-space model and the IP subsystem call graph.



**Track A — Round 2 Findings: strtol Resolution, Memory Mapping, and the Software InflateProcessor**

*Project: P330 Track A — bounded evidence-gathering workflow*
*Firmware: F-P330-V11W (81,264,928 bytes, SHA-256 97a7...75a3)*
*Evidence base: 26 graded register items (EVID-001 to EVID-105)*
*Date: 2026-11-28*
**Table of Contents**

- [1. Executive Summary](#1-executive-summary)
- [2. Background and Objectives](#2-background-and-objectives)
- [3. Materials, Tools and Method](#3-materials-tools-and-method)
- [4. Core Findings](#4-core-findings)
  - [4.1 P0-A Resolved: 0x804F093C Is libc strtol](#41-p0-a-resolved-0x804f093c-is-libc-strtol)
  - [4.2 File-to-Physical Mapping Verified: phys = file + 0xE8A0](#42-file-to-physical-mapping-verified-phys--file--0xe8a0)
  - [4.3 P0-C Corrected: InflateProcessor Is Software, Not an ASIC](#43-p0-c-corrected-inflateprocessor-is-software-not-an-asic)
  - [4.4 Cipher Scope and the Remaining Encrypted Zones](#44-cipher-scope-and-the-remaining-encrypted-zones)
  - [4.5 HCE Type-0x02 Compression: Format Characterized, Algorithm Custom](#45-hce-type-0x02-compression-format-characterized-algorithm-custom)
  - [4.6 Complete Firmware Layout](#46-complete-firmware-layout)
- [5. Impact on Prior Conclusions](#5-impact-on-prior-conclusions)
- [6. Recommended Next Steps](#6-recommended-next-steps)
- [7. Conclusion](#7-conclusion)

# **1. Executive Summary**

This report documents the second round of the Nikon COOLPIX P330
firmware reverse engineering effort (Track A), executed under the
host-sub multi-agent workflow with bounded evidence-gathering workers.
The round produced three decisive resolutions that change the direction
of the project: the long-standing JAL target 0x804F093C from task P0-A
is identified as the standard C library function strtol; the
file-to-physical memory mapping of the extended executable is verified
as phys = file + 0xE8A0 by disassembly; and the earlier conclusion that
the InflateProcessor decompression engine is a hardware ASIC is
overturned — all IP\_\* entry points are ordinary RAM functions invoked
with JAL instructions, meaning the decompression path is software and is
recoverable.

The firmware container is protected by an XOR block cipher for which the
working plaintext candidate already covers roughly 97 percent of 64 KiB
blocks. The remaining encrypted zones include the Mod\*/I43\* service
block (physical 0xB0000-0x330000) and the C library region (physical
0x4F0000 and above). The single highest-value next step is a
known-plaintext attack to recover the 30 incorrect block masks, which
would simultaneously expose the module loader, the monitor protocol
handlers, and the InflateProcessor codec implementation.

# **2. Background and Objectives**

Track A works from the official firmware update package F-P330-V11W
(downloaded from the Nikon download center, page fw/38.html), whose
extracted payload firmware.bin is 81,264,928 bytes with SHA-256
97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3. A
prior round produced a partial plaintext decryption candidate (v2) with
SHA-256
39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518, which
is the file all earlier evidence citations reference. The round-one
deliverables left four questions open: the identity of JAL target
0x804F093C, the runtime mapping of the extended executable, the nature
of the InflateProcessor, and the compression format of the HCE type-0x02
segments.

The objective of this round was to continue the reverse engineering
effort by executing the next queued tasks from the task queue: the HCE
entry point runtime mapping, the .mod module loader trace, and the
type-0x02 decompression re-test. During execution, cross-referencing the
85,236-entry symbol table against the disassembly produced resolutions
that supersede several round-one conclusions; those corrections are
reported here with the evidence that supports them.

# **3. Materials, Tools and Method**

The analysis used three artifacts: the raw encrypted firmware.bin; the
partial plaintext candidate p330_plaintext_candidate_v2.bin with its
cipher-model manifest; and the exported symbol map p330_symbol_map.tsv
containing 85,236 symbols in nm format, extracted from the firmware's
embedded symbol table region (file 0x2000000-0x23FF900). All byte-level
work was scripted in Python; disassembly used Capstone 5.0.x in MIPS32
little-endian mode, matching the MIPS32R2 architecture established in
round one.

The method followed the bounded evidence-gathering discipline: each
claim was verified against file bytes at a computed offset rather than
accepted from prior reports, and mappings were validated by
disassembling symbol-identified functions and checking opcode
plausibility and semantic coherence (prologues, call sequences, stack
frame accesses). Where prior-round claims conflicted with fresh byte
evidence, the fresh evidence prevailed and the correction was recorded
in the evidence register as new graded items EVID-100 through EVID-105.

# **4. Core Findings**

## **4.1 P0-A Resolved: 0x804F093C Is libc strtol**

Round one classified the six JAL instructions (word 0x0C13C24F, at file
offsets 0x22DCBC, 0x22DCE0, 0x264C78, 0x264CB4, 0x2D0A94, 0x2D0AB4) as
targeting an address in no valid PT_LOAD, and hypothesized a
runtime-mapped overlay or scratchpad. The symbol table resolves the
question directly: it contains the entry c04f093c T strtol. The MIPS
J-format calculation for the six callers yields 0x804F093C because the
callers execute from KSEG0 (0x8xxxxxxx) addresses; the symbol table
lists the same location in its linker-PADDR form 0xC04F093C. The ELF
program headers consistently carry paddr = vaddr + 0x40000000 (a toolchain
PADDR convention; e.g. PT_LOAD vaddr 0x80000180 / paddr 0xC0000180), and
runtime code builds absolute references in this same 0xC0xxxxxx window
(1,144 lui constants 0xC00A-0xC00D vs zero true-KSEG1 0xA00xxxxx forms).
This is NOT MIPS KSEG1 aliasing: KSEG1 of physical 0x4F093C would be
0xA04F093C, a form appearing nowhere in the firmware. There is exactly one
function, and it is strtol. [Corrected 2026-11-28, round 3]

The neighborhood confirms the identification beyond doubt: the
surrounding symbols form a classic C library string block — strtok_r at
0xC04F0420, strdup at 0xC04F0584, the ctype family (isalnum through
isupper) at 0xC04F06AC-0xC04F078C, rand at 0xC04F07FC, frexp at
0xC04F0884, ldexp at 0xC04F0920, strtol at 0xC04F093C, strtoul at
0xC04F0B2C, and strtoll at 0xC04F0D08. The six callers, which round one
traced to image-processing functions (the Drc\* family) and
inflate-stream wrappers, parse decimal strings — exactly the use profile
of strtol. This closes P0-A with no unresolved residue.

**Table 1 The strtol call sites and their resolution**

| **Caller file offset** | **Caller PC (KSEG0)** | **Resolved target**     | **Target function** |
|------------------------|-----------------------|-------------------------|---------------------|
| 0x22DCBC               | 0x8023C55C            | 0x804F093C (VMA form) / 0xC04F093C (PADDR form) | strtol              |
| 0x22DCE0               | 0x8023C580            | 0x804F093C (VMA form) / 0xC04F093C (PADDR form) | strtol              |
| 0x264C78               | 0x80273518            | 0x804F093C (VMA form) / 0xC04F093C (PADDR form) | strtol              |
| 0x264CB4               | 0x80273554            | 0x804F093C (VMA form) / 0xC04F093C (PADDR form) | strtol              |
| 0x2D0A94               | 0x802DEEE4            | 0x804F093C (VMA form) / 0xC04F093C (PADDR form) | strtol              |
| 0x2D0AB4               | 0x802DEF04            | 0x804F093C (VMA form) / 0xC04F093C (PADDR form) | strtol              |

A second-order insight follows: the physical address 0x4F093C maps to
file offset 0x4E209C, which lies inside the region previously labeled
the encrypted overlay (file 0x2410000-0x4CB0000). That region is
therefore not a separate overlay image at all — it is the
still-encrypted portion of the main runtime image, containing among
other payloads the C library. The reason 0x804F093C appeared in no
PT_LOAD is that the boot ELF's program headers describe only the boot
stage; the full runtime RAM map extends far beyond them and is
documented by the symbol table instead.

## **4.2 File-to-Physical Mapping Verified: phys = file + 0xE8A0**

The round-one task queue listed the extended executable's runtime
mapping as unknown. Cross-referencing symbols against file bytes
resolves it. The symbol DrcFormatConvert at 0xC023C2D4 corresponds to
physical 0x23C2D4, which maps to file offset 0x22DA34 — a difference of
exactly 0xE8A0. The mapping is self-consistent with the round-one JAL
caller analysis: caller file offset 0x22DCBC maps to PC 0x8023C55C under
the same constant.

Verification by disassembly: the 32 bytes at file 0x22DA34 decode as a
coherent MIPS function body — beqz v0, ...; lui a0, 0xC003; addiu a1,
a0, 0x324C; addiu a2, zero, 2; jal 0xC00CC0EC; addiu a0, sp, 0xF8; bnez
v0, ... — a real function performing argument setup, a call, and result
checking, in the register style of compiled C. Neighboring symbols
(DrcImageCorrectionNew at 0xC023C570 and DrcImageCo...IntensityImage at
0xC023C850) disassemble equally cleanly at their computed offsets. The
same +0xE8A0 constant also reconciles the main ELF's PT_LOAD\[3\] (file
0xA7F40 to physical 0xB67E0), so the mapping holds across the main image
and the extended executable as one contiguous region. The origin of the
0xE8A0 base has not yet been derived from a loader structure, which is
noted as an open detail, not a blocker.

## **4.3 P0-C Corrected: InflateProcessor Is Software, Not an ASIC**

Round one concluded that the InflateProcessor was a hardware accelerator
whose API functions were memory-mapped register addresses, making
independent software decompression impossible without the physical
camera. Fresh byte evidence overturns that conclusion. In the plaintext
candidate, the extended executable region (file 0x2A0000-0x2E0000)
contains nine verified JAL instructions targeting the decompression
symbols directly: JAL 0xC00A009C (CreateInflater) at file 0x2A3B34, JAL
0xC00A0130 (InflateElfStream) at 0x2A597C, JAL 0xC00C9B64
(InflatingStreamCreate) at 0x2A5964, JAL 0xC00C9740
(InflatingStreamDecode) at 0x2A59CC, JAL 0xC00C9AA0
(InflatingStreamGetStatus) at 0x2A59F4, JAL 0xC00CA860 (IP_SubmitJob),
JAL 0xC00C9AC4 (InflatingStreamDestroy) at 0x2A594C, JAL 0xC00C9EB8
(InflateProcessorCreate) at 0x2CF260, and JAL 0xC00CA528 (IP_Execute) at
file 0x2D00E0. A JAL instruction jumps to executable code in the current
256 MiB segment; it cannot target a hardware register. Moreover, a full
sweep of the same region found 1,371 JAL instructions targeting
addresses in 0xC0090000-0xC00D0000 — a densely populated RAM function
block, not device MMIO space.

The IP_Execute call site at file 0x2D00E0 shows a textbook software call
sequence: lw t5, 0(s0); addiu t4, zero, 4; bne t5, t4, ...; nop; jal
0xC00CA528; move a0, s0 — that is, load the stream state, compare a
state field against 4, and on match invoke IP_Execute with the state
pointer as the argument. This is a state-machine step of a software
codec, not a register poke. The round-one MMIO interpretation arose
because accesses of the form 0xC00Axxxx were read as device space; they
are in fact ordinary linker-PADDR-form references into the RAM block where the
decompression subsystem's state and trace labels live (0xC00A2580 = TimingMark
label strings, not registers). [MMIO interpretation retired 2026-11-28, round 3] The consequence for the
project is significant and positive: software decompression of the HCE
segments is feasible, and the required codec implementation sits at
physical 0xC9xxx-0xCBxxx, currently inside an undecrypted cipher block.

## **4.4 Cipher Scope and the Remaining Encrypted Zones**

The container cipher model from the v2 candidate is P\[i\] = C\[i\] XOR
T1\[phi\] XOR T2\[record_residue\] XOR S\[block_residue\], where phi is
the payload offset modulo 256, record_residue is (offset / 256) mod 256,
and block_residue is (offset / 65536) mod 256. The manifest reports 97.2
percent of majority-observation blocks matching. The incorrectly
decrypted blocks manifest as a distinctive artifact: 256-byte records
consisting of 32 bytes of a single value followed by 224 zero bytes,
repeating across the region where the Mod\* function block should be.
Thirty low-confidence S masks remain to be recovered (block residues 9,
87, 88, 95, 127, 130, 148, 155, 156, 159, 160, 161, 177, 178, 200, 201,
222-225, 227-232, 252-255).

Checking symbol addresses against the verified +0xE8A0 mapping localizes
the still-encrypted content precisely: the Mod\* module-loader family
(ModLoadModule at 0xC01C775C, ModInsertModuleFromElf at 0xC01C5E14, and
87 more Mod\* symbols), the I43\_\* interface family (I43_MonitorCmd at
0xC0327548 and dozens of siblings from I43_SetClock to
I43_ConfigGPIOEx), the IP\_\* codec family (IP_Reset at 0xC00C9C88
through IP_SubmitJob at 0xC00CA860), and the C library block (atol at
0xC00CB3F4, strtol at 0xC04F093C) all fall in zones whose current
plaintext is zeros or decryption artifacts. These are ordinary RAM
functions whose bytes exist in the file but behind the unrecovered masks
— no separate image, no hardware, and no physical-dump requirement
stands between the project and them.

## **4.5 HCE Type-0x02 Compression: Format Characterized, Algorithm Custom**

The decompression re-test confirmed the round-one structural findings
and extended them. The HCE code segment payload (file 0x80B4B8, length
0x27159C) contains exactly 128 sub-block headers (32-byte structures
whose first word is the 0x02 marker), and the data segment payload
contains 32. Standard decoders were tried and all fail: LZMA (alone and
auto formats), DEFLATE/zlib signatures, and a systematic sweep of LZSS
variants (flag-bit literal/backref with LSB/MSB bit order and GBA-style
and LZSS-style offset layouts) — none produce valid output, because
backreferences immediately reference out-of-window data. The payload is
genuinely entropy-coded with a custom codec.

Two format observations will matter when the codec is recovered. First,
the payload preamble (the first 0x2738 bytes of the code segment)
contains values with canonical-Huffman structure: sequences such as
0x800F, 0x8013, 0x8017, 0x801B, 0x801F, 0x8023, 0x802F, 0x8047 — an
ascending series typical of canonical code tables. Second, the sub-block
header field h3 spans 0x44053C to 0xA00598, which fits the
interpretation of a destination offset within the 8.9 MB decompressed
image (matching ELF p_memsz 0x889400), while h1 and h2 look like the
per-block decompressed and compressed sizes (h2/h1 ratio about 0.53).
The symbol table corroborates the decompressed layout: 32,306 symbols
including the entire HcePtp\* family fall inside the decompressed HCE
code range 0xC09AC380-0xC1235780.

## **4.6 Complete Firmware Layout**

A signature scan across the full 81 MB container at 64 KiB granularity,
combined with the verified mapping, establishes the complete layout
below. GUI resource data (palettes with byte runs and separators,
bitmap-like patterns, entropy 1.5-3.4) occupies the large region before
the symbol table; the symbol table itself is plain nm-format text; and
the final high-entropy span is the encrypted remainder of the runtime
image (time-zone database and C library among its payloads).

**Table 2 Firmware container layout (file offsets, 81,264,928 bytes
total)**

| **File range**          | **Size** | **Content**                                                       | **Status**        |
|-------------------------|----------|-------------------------------------------------------------------|-------------------|
| 0x00000000-0x00000450   | 0x450    | Container header (P330 marker, Ver.1.1)                           | Decoded           |
| 0x00000450-0x000A7F34   | 0xA7F34  | Main boot ELF: 4 PT_LOADs, entry 0x80010000                       | Decoded           |
| 0x000A7F40-0x000118730  | 0x707F0  | Main ELF data segment (PT_LOAD\[3\])                              | Decoded           |
| 0x000118730-0x0013ED3D8 | ~19.6 MB | Extended executable + BSS-like sparse zones; phys = file + 0xE8A0 | Largely decoded   |
| 0x0013ED3D8-0x002000000 | ~12.6 MB | GUI resources: palettes, bitmaps (entropy 1.5-3.4)                | Characterized     |
| 0x002000000-0x0023FF900 | ~4 MB    | Symbol table, 85,236 nm-format symbols                            | Decoded           |
| 0x002410000-0x004CB0000 | ~40.6 MB | Still-encrypted payloads: tz database + C library + HCE data      | Encrypted         |
| 0x0080B424-0x00B16543   | ~3 MB    | HCE ELF: type-0x02 compressed code/data segments                  | Structure decoded |
| 0x007542BC / 0x00806DA0 | small    | Embedded loader stub ELFs (entry 0x80000600)                      | Header-decoded    |

# **5. Impact on Prior Conclusions**

Three round-one conclusions are superseded. First, the P0-A target
0x804F093C is no longer an unresolved runtime-mapping question but the
identified libc function strtol; the mystery arose from KSEG0/KSEG1
aliasing, not from a missing overlay. Second, the
InflateProcessor-as-ASIC hypothesis and its corollary that independent
software decompression is impossible are retired; the IP\_\* family are
JAL-called RAM functions and the codec is software. Third, the
recommendation that a physical flash dump would be required is withdrawn
— everything needed for full plaintext recovery is present in the file,
behind recoverable XOR masks. The stop condition recorded in round one
(P0 complete, hardware required) is replaced by a concrete software path
forward.

What survives from round one: the PT_LOAD and HCE ELF header analyses,
the JAL-site arithmetic, the multi-block container structure of the
type-0x02 format, the symbol/string location work, and the
monitor/callback symbol inventory — all re-verified against bytes this
round. The evidence register now carries 26 graded items, of which the
six added this round (EVID-100 through EVID-105) record the resolutions
and corrections above.

# **6. Recommended Next Steps**

The recommended path is ordered by unlock value. Step 1 is the
known-plaintext attack on the 30 unrecovered S masks: MIPS function
bodies are rich in predictable structure (addiu sp, sp, -N prologues, sw
ra, N(sp) saves, nop padding), which gives strong scoring signals for
mask candidates validated per 64 KiB block residue. Worker split under
the host-sub workflow: worker A brute-forces and scores candidates;
worker B adversarially validates winning masks against independent
known-plaintext anchors before acceptance. Step 2 is the disassembly of
the IP\_\* block once decrypted, recovering the InflateProcessor codec
semantics (IP_Config, IP_SubmitJob, IP_Execute, InflatingStreamDecode).
Step 3 is a reimplementation of the codec and decompression of the HCE
segments, yielding the 8.9 MB application image with its 32,306 symbols.
Step 4 completes the monitor and .mod protocol documentation from the
actual implementations, closing the last open questions in the register.

Risks are limited and identifiable. The known-plaintext attack depends
on the encrypted zones containing ordinary compiled MIPS (highly likely
given the symbol evidence); the codec may prove nontrivial to
reimplement exactly, but the state-machine call pattern at the
IP_Execute site suggests a conventional inflate-family design; and the
0xE8A0 mapping base remains to be derived from loader code, which
affects nothing downstream until function-level emulation is attempted.

# **7. Conclusion**

This round converted the project's two hardest open questions into
closed answers and opened a concrete path to the rest. The 0x804F093C
mystery is solved as a KSEG0 alias of strtol; the extended executable
mapping is verified as phys = file + 0xE8A0; and the InflateProcessor is
established as software, re-opening independent decompression as a
realistic goal rather than a hardware-gated impossibility. The single
remaining barrier between the current state and full plaintext firmware
is a set of 30 XOR block masks recoverable by known-plaintext attack.
The task queue and evidence register have been updated accordingly, with
the four follow-on tasks sequenced to convert the decrypted regions into
finished protocol and codec documentation.
