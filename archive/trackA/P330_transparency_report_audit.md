# Nikon COOLPIX P330 Firmware — Transparency & Reproducibility Audit Report

**Report date:** 2026-11-26  
**Target:** Nikon COOLPIX P330, updater package `F-P330-V11W.exe`  
**Scope:** Extraction of the updater's firmware payload, reconstruction of a candidate plaintext image, reproducibility, structural observations, and limitations.

> **Status:** Reproducible experimental plaintext candidate. This report does **not** claim byte-exact recovery of every payload byte, successful camera boot, or satisfaction/bypass of camera-side integrity checks. Do not flash the candidate to a camera on the strength of this report.

## 1. Executive summary

The uploaded Windows updater was identified as a PE32 self-extracting RAR package. Its archive member `P330Update/firmware/firmware.bin` was extracted. The extracted 81,264,928-byte file has SHA-256 `97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3`, exactly matching the earlier raw P330 firmware upload.

The reconstruction script was then executed against that freshly extracted payload. It produced an 81,264,928-byte candidate with SHA-256 `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518`. A separate replay produced the same output hash. Seven configured long-string anchors validate in the candidate. The original 32-byte container header is preserved.

These results establish source identity, deterministic reproducibility, and meaningful plaintext/structural evidence. They do not independently prove every recovered byte. In particular, the long-string anchors are part of the reconstruction/calibration process, not a fully held-out validation set.

## 2. Evidence and artifact identity

### 2.1 Input updater

| Property | Value |
|---|---|
| Filename | `F-P330-V11W.exe` |
| Size | 74,552,920 bytes |
| SHA-256 | `9a0e8bf8b11bc068e128eb059dbce393352ef2394f87988a0b0392be57a5f74b` |
| Observed format | PE32 Windows GUI executable / RAR self-extracting archive |

The package was inspected and its RAR payload extracted. The archive member used was `P330Update/firmware/firmware.bin`.

### 2.2 Extracted original firmware

| Property | Value |
|---|---|
| Filename | `firmware.bin` (distributed as `F-P330-V11W_firmware.bin`) |
| Size | 81,264,928 bytes |
| SHA-256 | `97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3` |
| Container header | 32 bytes; begins `P330`; includes `Ver.1.1` |
| Payload length | 81,264,896 bytes |

The extracted firmware was byte-for-byte identical to the earlier uploaded raw firmware dump (`cmp` equality). This is a direct content comparison, not merely a same-size or same-format inference.

The updater's upstream download provenance and Authenticode signature were **not** independently authenticated in this audit. “Official updater” below therefore means the user-supplied file named `F-P330-V11W.exe`, not a separately verified Nikon CDN download.

## 3. Reconstruction method

The working model is an additive position-dependent XOR mask over the payload. Let `x` be the offset relative to the start of the payload (i.e. file offset minus 32):

```text
phi = x mod 256
j   = floor(x / 256) mod 256
b   = floor(x / 65536) mod 256

P[x] = C[x] XOR T1_eff[phi] XOR T2_relative[j] XOR S[b]
```

Where:

- `C` is the encrypted payload;
- `P` is the reconstructed payload;
- `T1_eff` is taken from the embedded 256-byte record at payload record 6911;
- `T2_relative` is inferred from majority XOR deltas between adjacent 256-byte records within 64 KiB blocks;
- `S` is a 256-entry per-64-KiB-block-residue mask inferred from repeated block histograms and known-plaintext anchors.

The original 32-byte container header is copied unchanged to the output. The transform is applied to the payload.

### 3.1 T1 embedded-table evidence

- Payload record 6911 contains 256 distinct byte values (a permutation of all byte values).
- A second related 256-byte region occurs at payload record 93303.
- Comparing the two gives XOR `0xC3` at 252 positions and XOR `0xF0` at four consecutive positions.
- The reconstruction uses record 6911 as `T1_eff`.

This corroborates a repeated/related embedded table structure. By itself it does not prove the table's cryptographic role; its utility is supported by the resulting plaintext-anchor fits.

### 3.2 T2 derivation and residuals

The script examines adjacent 256-byte record pairs and accepts a majority XOR delta when at least 180 of 256 positions agree.

| Metric | Result |
|---|---:|
| Accepted majority observations | 19,809 |
| Observations matching recovered T2 | 19,261 |
| Agreement | 97.2336% |
| Per-residue observation count | 52–100 |

The remaining 548 observations do not match. The earlier interpretation that these are necessarily plaintext-delta pollution is plausible but not independently proven for every mismatch. The T2 table uses the gauge convention `T2_relative[0] = 0`; the corresponding absolute XOR constant is absorbed into `S`.

### 3.3 S derivation and anchor dependence

The per-block-residue mask `S` is inferred by aligning 256-bin byte histograms for blocks sharing the same block-index residue modulo 256. Six known-plaintext locations establish anchor masks used to align the residues. A seventh known-plaintext location, residue 198, is a direct override because the histogram estimate was an outlier.

This distinction matters for auditing: the seven long-string matches are **not seven independent blind tests**. Six participate in mask alignment; the seventh directly sets one mask value. The fact that the resulting strings are exact and the output is coherent is useful evidence, but an independent hold-out validation set is still needed.

The implementation's `S` derivation is not identical to the method described in the supplied transparency report v3. That report described a separate Coolpix A profile and a global `c1`; the present reproduction instead derives a composite `S` from P330 block histograms plus anchors. The missing Coolpix A profile is not required by this implementation.

## 4. Plaintext anchors observed in the candidate

The following exact byte strings are validated by the script at the listed **absolute file offsets**, including the 32-byte header in the offset convention:

| Absolute file offset | Plaintext |
|---:|---|
| `0x000A897C` | `Copyright (c) 1996-2001 Express Logic Inc.` |
| `0x00137236` | `OsServicesThreadX` |
| `0x014B8590` | `Ver.0A.06.00.0E` |
| `0x00C0DF21` | `Nikon/NextGen/Release/CW_N11/Os/OsServices` |
| `0x00C10829` | `Nikon/NextGen/Release/CW_N11/Os/OsServices` |
| `0x00C69041` | `Nikon/NextGen/Release/CW_N11/Os/OsServices` |
| `0x00C7234D` | `Nikon/NextGen/Release/CW_N11/Os/OsServices` |

The spot-check report found zero occurrences of these tested strings in the raw encrypted payload and the expected occurrences in the candidate. The offsets differ from some locations in the supplied transparency report v3; the locations used here are those that validate against this acquisition and the current script.

## 5. Candidate structure and architecture observations

The candidate contains an embedded ELF beginning at absolute file offset `0x450`.

| ELF field | Observed value |
|---|---|
| Class / byte order | ELF32 / little-endian |
| `e_type` | 2 (`ET_EXEC`) |
| `e_machine` | 8 (`EM_MIPS`) |
| Entry point | `0x80010000` |
| Flags | `0x70001001` |
| ABI indication | O32 |
| ISA indication | MIPS32 Release 2 |

A compiler identification string references `mipssde-6.05.00-20061023`. A reconstructed analysis wrapper allowed the executable region to be disassembled as coherent MIPS startup code, including CP0/TLB-related operations and GP/stack setup.

**Interpretation:** the available ELF header and instruction evidence strongly support MIPS for this embedded executable. This contradicts the ARM/Thumb-2 identification in the supplied transparency report v3. This finding does not prove that every component in the camera uses MIPS, identify the exact SoC, or establish the camera ROM's execution handoff.

The ELF's section metadata is partly inconsistent/unusual. The disassembly excerpt is an analysis artifact, not a repaired, vendor-authentic ELF. The embedded executable's architecture is a strong finding; complete executable reconstruction is not claimed.

## 6. Reproduction and deterministic checks

The script used is `p330_recover.py` (Python 3.9+ and NumPy required). The input SHA-256 is pinned in the script. The recorded command is:

```bash
python p330_recover.py F-P330-V11W_firmware.bin p330_plaintext_candidate.bin \
  --manifest p330_plaintext_candidate.manifest.json \
  --keys p330_recovered_masks.npz
```

The script was run against the freshly extracted updater member. It reported:

```text
Source size: 81,264,928 bytes
Source SHA-256: 97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3
T2: 19,809 observations; 97.23% agree with recovered deltas
Validated 7/7 long-string anchors
Candidate size: 81,264,928 bytes
Candidate SHA-256: 39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518
```

A separate replay of the same script and extracted source generated the same candidate SHA-256. The candidate was also byte-for-byte identical to the previously generated candidate. This proves deterministic reproduction of this pipeline on this input; it is **not** an independent correctness proof, because the same derivation and assumptions are reused.

### 6.1 Output entropy spot check

| Region | Shannon entropy |
|---|---:|
| Encrypted payload (32-byte header excluded) | 7.999998 bits/byte |
| Candidate payload (32-byte header excluded) | 7.635365 bits/byte |

Entropy is descriptive, not a correctness test. A high-entropy ciphertext is compatible with the proposed XOR-mask model; a lower candidate entropy is consistent with recovered structure but does not by itself validate the decryption.

## 7. Hash manifest

| Artifact | Size (bytes) | SHA-256 |
|---|---:|---|
| `F-P330-V11W.exe` | 74,552,920 | `9a0e8bf8b11bc068e128eb059dbce393352ef2394f87988a0b0392be57a5f74b` |
| `F-P330-V11W_firmware.bin` | 81,264,928 | `97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3` |
| `p330_from_official_updater.bin` | 81,264,928 | `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518` |
| `p330_recover.py` | 16,789 | `c5dc95f499391b2d9e77d6e8efd0dbbb4d1315517f207bfec12852741e9896ff` |
| `p330_from_official_updater.manifest.json` | 236,608 | `926da50ee16c301640e369d86ab83ffca92db1c2809bd7d0b52bbd12bdaeac2f` |
| `p330_from_official_updater_masks.npz` | 1,390 | `d1ec8059a8f9125152322b62bc16e5b8d71bfabf398afda5d4d6112520cdec38` |

The candidate's hash is the identifier for the delivered decrypted **candidate**. Preserve the original extracted encrypted firmware separately and do not overwrite it.

## 8. Corrections and differences from the supplied transparency report v3

This audit is specific to the P330 Windows updater payload and the current reproduction script.

1. **Source identity:** the Windows updater's extracted member matches the previously uploaded raw firmware byte-for-byte.
2. **String offsets:** the script validates the offsets listed in §4; several string offsets in the supplied report v3 do not validate against this acquisition.
3. **Third mask layer:** this implementation derives `S` from P330 block-histogram alignment and anchor masks, rather than requiring the Coolpix A profile described in v3.
4. **Anchor independence:** six anchors calibrate the histogram alignment and one sets a direct override. They must not be described as seven fully independent hold-out validations.
5. **Architecture:** the embedded ELF evidence indicates MIPS32 Release 2, not ARM/Thumb-2. This is limited to the identified embedded executable.
6. **Confidence:** reproducibility and anchor fit are strong evidence that the transform recovers meaningful structure; they do not justify a claim that all 81 MB are byte-exact plaintext.

The original report's P340 and Coolpix A conclusions are outside the scope of this P330-specific audit and are not revalidated here.

## 9. Open questions and required independent validation

The following remain unresolved:

- Independently validate the recovered bytes using a hold-out plaintext region not used to fit T1/T2/S or select anchors.
- Confirm the candidate's executable and data regions using robust ELF reconstruction and MIPS disassembly across multiple code regions.
- Determine the camera ROM-mediated load and handoff path; the payload does not begin with a conventional vector table.
- Identify the exact SoC, memory map, interrupts, timers, storage controller, image sensor, display, and other required peripherals.
- Determine whether camera-side checksums, signatures, compatibility checks, or other integrity mechanisms exist and what regions they cover.
- Test with a suitable MIPS32R2 system emulator or sacrificial hardware with a verified recovery route. Neither boot test has been completed.
- Authenticate the updater's download provenance/signature independently if provenance assurance is required.

## 10. Safe use and conclusion

The candidate is suitable as an input for static analysis, string inspection, executable-format investigation, and initial MIPS reverse engineering. It is **not certified flash-ready**, is not demonstrated to boot, and should not be used to update a physical camera without independent validation and a recovery plan.

**Audit conclusion:** the uploaded updater yields the same encrypted firmware as the earlier raw upload; the reconstruction pipeline is reproducible on that extracted source; the output contains coherent, identifiable plaintext and a MIPS ELF; and important validation gaps remain. The most defensible classification is **reproducible, structurally supported experimental plaintext candidate — not byte-exact or boot-validated firmware**.
