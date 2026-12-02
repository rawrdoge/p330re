# Round 8B — Track A audit and next evidence gates

## Scope

This is a review of the Round 8 report and the `track_a_probe.py` v2 source reproduced in Pastebin `4gC1RTek`. It is not a fresh raw-image verification: the firmware images were not present in this execution workspace. The candidate hash and measurements below are therefore attributed to the Round 8 report until reproduced locally with the attached audit script.

Candidate expected SHA-256: `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518` (81,264,928 bytes).

## Finding 1 — shared ELF entry declaration

The Round 8 probe parses three ELF headers at absolute candidate offsets:

- main ELF: `0x450`, entry `0x80010000`
- small ELF: `0x806DA0`, entry `0x80000600`
- HCE ELF: `0x80B424`, entry `0x80000600`

The small and HCE ELF headers therefore declare the same `e_entry` value. Their first reported PT_LOAD VMAs differ:

- small: `0x80998C80`, filesz `0x4630`, memsz `0x13680`
- HCE code: `0x809AC380`, filesz `0x2715BC`, memsz `0x889400`

Neither reported PT_LOAD contains `0x80000600`. This is an important loader question, not proof of scratchpad, overlay, or shared code. The correct statement is: **both ELF headers declare the same entry address; backing and transfer semantics are unresolved.**

## Finding 2 — Round 8 probe's JAL counting is not a disassembly proof

The reproduced `jal(word)` helper uses `buf.find(struct.pack('<I', word))` across the entire image, advancing by one byte. It does not:

- require 4-byte instruction alignment;
- restrict matches to an established executable/file-backed region;
- decode the surrounding basic block;
- validate that the word is an instruction rather than data or compressed payload;
- independently compute the J-format target from the call-site PC.

Consequently, `TA-i43-count` currently establishes **four raw byte-pattern occurrences**, not yet four proven JAL instructions/call sites. The reported offsets are valuable candidate sites and should be independently disassembled with Capstone and GNU `objdump` (or Ghidra) after their containing executable mapping is established.

The same caveat applies to the inflate JAL scan. The `TA-inflate-jal` assertion only checks that two expected offsets appear in the global byte-pattern result; it does not assert exactly six valid call sites.

## Finding 3 — several probe checks are weaker than their descriptions

- `TA-ext-compressed` only checks that the first 16 bits at a calculated offset are not `0x27BD`. That does not establish compression or high entropy. Record the measured byte window, entropy, and comparison baselines, and describe it as a non-prologue observation unless stronger evidence is added.
- `TA-absent-*` means absent from the selected nm-text slice under exact-name parsing. It does not prove the implementation is absent, stripped, aliased, or unreachable.
- The symbol parser locates the first byte occurrence of a name and interprets the preceding line. It should validate line boundaries, exact token count, duplicate names, and address syntax.
- HCE callback “ownership” is currently interval membership: symbol addresses fall inside the HCE code PT_LOAD's declared memory interval. That supports a likely ownership relation, but the function bodies are not decoded, and the HCE loading lifecycle is not yet demonstrated.
- ELF `p_vaddr`, `p_paddr`, and `p_memsz` establish declarations in the ELF. They do not alone prove the retail loader actually decompresses/copies bytes to that location or transfers control there.

## Finding 4 — address ownership remains open

The report correctly keeps the ph3 program-header provenance unresolved and does not claim that `0x804F093C` is directly file-backed. Do not close ownership by range membership alone. The ph3 and `EXT` maps overlap in candidate file/address space and have different provenance. The next pass must identify the owning ELF/container/header or explicitly establish a headerless loader mapping.

Also preserve the distinction between:

- J-format target as computed from the caller PC region;
- `fw_paddr`/ELF `p_paddr` field;
- KSEG0 runtime virtual address;
- true physical address.

## Highest-leverage Track A next step

Before attempting full HCE decompression, resolve the common `0x80000600` entry convention and validate the candidate control-flow sites:

1. Run `audit_elf_entrypoints.py` on the hash-pinned candidate. It independently parses both ELF headers and reports whether `e_entry` lies in each PT_LOAD's memory range, file-backed range, or executable range.
2. Disassemble the eight candidate instruction sites: four I43 patterns and the inflate wrapper call sites. Require 4-byte alignment and established code-region ownership. Confirm the actual J-format target using the call-site PC upper nibble.
3. Trace the loader(s) that consume the small ELF and HCE ELF headers. Identify the exact code that reads `e_entry`, allocates/maps PT_LOADs, handles type-0x02 payloads, and transfers control. This is the direct path to explain the shared entry.
4. Determine whether the small ELF is a loader/bootstrap stub, a separate helper image, an alternate HCE build, or an unrelated payload. Keep these as competing hypotheses until the loader call sites discriminate them.
5. Only then proceed to HCE callback bodies and dispatcher framing. The decompressed HCE code is needed for the registry/transport work, but first establish the loader's address and entry semantics so disassembly is assigned to the correct image.

## Evidence status

| Claim | Current classification | Reason |
|---|---|---|
| small ELF `e_entry=0x80000600` | Reported byte-measured; pending independent rerun | Round 8 probe parses header; local image not available in this run |
| HCE ELF `e_entry=0x80000600` | Reported byte-measured; pending independent rerun | Same |
| shared entry is not in either reported PT_LOAD | Strongly supported by reported phdr values; pending independent rerun | Arithmetic follows from the published ranges |
| four I43 JAL call sites | Open pending disassembly | Probe performs unaligned global byte-pattern search |
| HCE callback symbols lie within HCE declared code mem range | Strongly inferred interval membership | Symbol metadata + PT_LOAD declaration; function bodies/load path not recovered |
| HCE is actually loaded/decompressed to declared VMA | Open | ELF declarations and type-02 marker are not a traced runtime load |
| retail host-to-handler path | Open | No complete ingress-to-handler-to-egress path shown |
| harmless read-only command | Not established | No side-effect audit or full call tree |

## Merge note

Do not merge the old `R8A-i43-callers` claim as “four JAL instructions” without a second-tool disassembly. Keep the four offsets as candidate byte-pattern hits. Keep `R8A-entry` open. Keep `R8A-reach` and `R8A-readonly` open. This audit should be added as a review artifact, not used to inflate Round 8 completion status.

## Finding 5 — correct J-format target domain under the proposed ph3 VMA

The Pastebin adversarial-review note that says the full JAL target is `0xC0327548` / `0xC04F093C` “given caller region C” conflates the ELF `p_paddr`/`fw_paddr` field with the runtime PC domain. The same report's `PH3` map declares a KSEG0 VMA base of `0x80000800`. If that VMA mapping is correct, MIPS J-format target formation uses the caller's **VMA PC**, whose upper nibble is `8`, not the `0xC...` paddr field.

Under the proposed file-to-VMA map, the exact call-site PCs are:

| File offset | Assumed caller VMA | Raw word | Decoded KSEG0 JAL target |
|---:|---:|---:|---:|
| `0x2BA4B4` | `0x800B4E00` | `0x0C0C9D52` | `0x80327548` |
| `0x2BA5D8` | `0x800B4F24` | `0x0C0C9D52` | `0x80327548` |
| `0x2BA6C0` | `0x800B500C` | `0x0C0C9D52` | `0x80327548` |
| `0x2BA74C` | `0x800B5098` | `0x0C0C9D52` | `0x80327548` |
| `0x2D0A94` | `0x800CB3E0` | `0x0C13C24F` | `0x804F093C` |
| `0x2D0AB4` | `0x800CB400` | `0x0C13C24F` | `0x804F093C` |

The symbol-table values `0xC0327548` and `0xC04F093C` can still be retained as `fw_paddr`/PADDR-side fields, with the corresponding KSEG0 runtime addresses obtained by subtracting `0x40000000`. They should not be called the JAL's runtime target when the caller PC is in KSEG0. This conclusion is conditional on the ph3 VMA mapping; ph3 provenance remains open.

The accompanying `audit_mips_jal_sites.py` reads the actual words at the candidate offsets, checks alignment and opcode, computes J-format targets from the proposed KSEG0 PC, and scans aligned words in the proposed ph3 file range for candidate calls. It deliberately labels the result conditional and does not claim that a matching word is necessarily executed code.
