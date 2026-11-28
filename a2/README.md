# Agent 2 — Independent Firmware Validation (deliverables)

Owner: **Agent 2** (parallel workstream). All Agent-2 project artifacts live in this dir.

## Deliverable
- **`agent2_candidate_validation_report.md`** — full Agent 2 report covering:
  1. Executive finding · 2. XOR reconstruction validation (T1/T2/S, blind anchors) ·
  3. ELF/image mapping audit (4 ELFs, 3 valid, 1 artifact) ·
  4. Disassembly quality (main code = valid MIPS32, HCE code = packed) ·
  5. C02B JAL sites re-derivation (genuine, conditional target, mapping unresolved) ·
  6. Artifact vs. genuine findings table ·
  7. Reproducibility status (numpy missing) ·
  8. Recommendations to primary investigator · 9. Sources & commands.

## Supporting artifacts (in a2/)
- `elf_audit.json` — machine-readable ELF/PT_LOAD audit
- `kprobe.py`, `elf_audit.py`, `blind_anchors.py`, `t1_and_c02b.py`, `disasm_quality.py` — independent validation scripts
- `write_report.py` — (failed helper, ignore)

## Shared inputs (parent `/workspace/p330re/`)
- `p330_unmodified_firmware.bin` — encrypted original (C)
- `p330_from_official_updater.bin` — candidate plaintext (P)
- `p330_recover.py` — reconstruction script (requires numpy)
- `candidate_strings.txt` — extracted strings from P
- `P330_Parallel_Investigation_Agent_Briefs_2026-11-27_v2.md` — the brief

## Status
Complete. Open item: reproduction of candidate via `p330_recover.py` blocked on NumPy (not available in environment). Blind-anchor validation (27 anchors, 14 uncovered block residues) is the primary independent validation.
