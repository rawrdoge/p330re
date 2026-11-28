# Nikon COOLPIX P330 firmware: independent decryption notes

## Result

A repeatable plaintext **candidate** was reconstructed from the supplied firmware dump. The original 32-byte `P330` / `Ver.1.1` container header is preserved. The candidate is not claimed to be byte-exact in every region, is not proven to satisfy any camera-side integrity check, and has not been booted on hardware or in a system emulator.

### Files

- `p330_unmodified_firmware.bin` — original supplied encrypted dump; do not overwrite it.
- `p330_reproduced_candidate.bin` — decrypted candidate.
- `p330_recover.py` — standalone NumPy reproduction pipeline.
- `p330_reproduced_candidate.manifest.json` — source/output hashes, anchor checks, and derivation diagnostics.
- `p330_recovered_masks.npz` — derived `T1_eff`, `T2_relative`, and per-block-residue mask `S` arrays.
- `p330_mips_entry_disassembly.txt` — short disassembly excerpt from the embedded main ELF's entry region. It is an analysis artifact, not a replacement firmware image.

## Hashes and dimensions

| Artifact | SHA-256 |
|---|---|
| Original dump | `97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3` |
| Plaintext candidate | `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518` |
| Recovery script | `c5dc95f499391b2d9e77d6e8efd0dbbb4d1315517f207bfec12852741e9896ff` |

Both firmware files are 81,264,928 bytes. The payload is 81,264,896 bytes after the 32-byte header, and is an exact multiple of 256 bytes.

## Recovered transform

Using payload-relative offset `x`:

- `phi = x mod 256`
- `j = floor(x / 256) mod 256`
- `b = floor(x / 65536) mod 256`

The fitted transform is:

```text
P[x] = C[x] XOR T1_eff[phi] XOR T2_relative[j] XOR S[b]
```

`T1_eff` is the 256-byte record at payload record 6911. It is a permutation of all 256 byte values. The other embedded copy at record 93303 differs by `0xC3` at 252 positions and `0xF0` at four consecutive positions; the first copy is used in this candidate.

`T2_relative` is derived from adjacent 256-byte records within each 64 KiB block. For each adjacent record pair, a bytewise XOR mode is accepted when at least 180 of 256 byte positions agree. This yields 19,809 accepted observations across the 255 adjacent-residue relations. The recovered table agrees with 19,261 observations (97.23%). `T2_relative[0] = 0` is a gauge choice; its absolute XOR constant is absorbed into `S`.

`S` is a per-64-KiB-block-residue XOR mask. It is inferred by aligning the 256-bin byte histograms of blocks with the same `block_index mod 256`, using fast XOR correlation and six known-plaintext anchor locations. A seventh direct long-string anchor overrides residue 198, where the aggregate histogram alignment is an outlier. The full details and confidence margins are in the JSON manifest.

This differs from the supplied transparency report's exact route: the report described deriving its third layer from a separate Coolpix A profile and selected a global constant `c1`. That auxiliary profile was not supplied. This implementation instead derives a composite `S` mask directly from P330 block histograms and anchored plaintext. It does not need to choose the report's `c1` gauge separately.

## Plaintext validation

Seven long strings were checked against the reconstructed output and match exactly:

| Absolute file offset | Plaintext |
|---:|---|
| `0x000A897C` | `Copyright (c) 1996-2001 Express Logic Inc.` |
| `0x00137236` | `OsServicesThreadX` |
| `0x014B8590` | `Ver.0A.06.00.0E` |
| `0x00C0DF21` | `Nikon/NextGen/Release/CW_N11/Os/OsServices` |
| `0x00C10829` | `Nikon/NextGen/Release/CW_N11/Os/OsServices` |
| `0x00C69041` | `Nikon/NextGen/Release/CW_N11/Os/OsServices` |
| `0x00C7234D` | `Nikon/NextGen/Release/CW_N11/Os/OsServices` |

These addresses differ from the three string addresses printed in the supplied transparency report. The bytes at the addresses in that report do not validate as the same strings in this acquisition. The report's embedded-table relationship does, however, reproduce.

## Main executable / architecture

The candidate contains an embedded `hcemain.elf` beginning at absolute file offset `0x450`. Its ELF header identifies ELF32 little-endian, `EM_MIPS` (MIPS R3000 machine field), O32 ABI and MIPS32 Release 2 flags (`0x70001001`), with entry point `0x80010000`. A GCC identification string references `mipssde-6.05.00-20061023`. The main load segment disassembles as MIPS code, including CP0/TLB and GP/stack setup.

This conflicts with the transparency report's ARM/Thumb-2 identification. On the evidence in this dump, the main embedded executable is MIPS32R2. That does not rule out other secondary processor components, and it does not identify the complete SoC or board.

The embedded ELF's section metadata is partly inconsistent and some program-header fields are unusual. The architecture and coherent instruction sequences are strong evidence; a fully clean ELF reconstruction is not claimed. The entry excerpt was produced by placing the recovered executable bytes in a minimal analysis wrapper solely so LLVM's disassembler could decode the code segment.

## Reproduce

Install NumPy, then run:

```bash
python p330_recover.py p330_unmodified_firmware.bin p330_plaintext_candidate.bin \
  --manifest p330_plaintext_candidate.manifest.json \
  --keys p330_recovered_masks.npz
```

The script pins the input SHA-256 and refuses a different source unless `--allow-different-input` is explicitly provided. It validates all seven long-string anchors before writing the candidate.

## Open work / limits

1. Determine the exact ROM-mediated load and handoff path; the recovered payload does not start with a conventional vector table.
2. Resolve the camera's hardware integrity / acceptance checks. No claim is made that the camera will accept a modified or even reconstituted image.
3. Validate the remaining per-record and per-block bytes independently. The third-layer histogram alignment is statistical and some residue score margins are thin; one residue required a direct anchor override.
4. Identify the exact SoC, memory map, peripherals, and interrupt/timer devices before selecting or building a useful system-emulation machine.
5. Test under a suitable MIPS32R2 system emulator or on a sacrificial camera with a verified recovery route. Neither test has been performed here.

The candidate is suitable as a starting point for static analysis, strings, and MIPS disassembly. It should not be treated as a flash-ready image or as evidence that the camera's checks have been bypassed.
