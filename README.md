# P330 R8B Track A audit artifact

Contents:

- `scripts/audit_elf_entrypoints.py` — independent ELF32 little-endian parser focused on shared entry declarations and PT_LOAD coverage.
- `docs/R8B_TRACKA_AUDIT.md` — audit of the Round 8 report/probe and the next Track A evidence gates.
- `tests/test_audit_elf_entrypoints.py` — synthetic tests for ELF parsing and entry coverage.

Run from repository root after copying the script into `scripts/`:

```sh
python3 scripts/audit_elf_entrypoints.py p330_from_official_updater.bin --json reports/r8b_elf_entrypoints.json
```

The script pins the candidate hash by default. `--allow-unpinned` is for synthetic tests or exploratory inputs only; its output is marked `UNPINNED_ANALYSIS`.
