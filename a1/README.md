# Agent 1 — P330 Physical / USB Reconnaissance (deliverables)

Owner: **Agent 1** (parallel workstream). All Agent-1 project artifacts live in this dir.

## Deliverable
- **`agent1_physical_usb_recon_report.md`** — full Agent 1 report:
  1. Executive finding · 2. Evidence matrix (E1–E16) · 3. USB protocol sheet ·
  4. Board/debug map · 5. Safe test checklist · 6. Recovery/update report ·
  7. Source list · 8. Recommendations to primary investigator.

## Shared inputs (parent `/workspace/p330re/`, do not move)
- `P330_Parallel_Investigation_Agent_Briefs_2026-11-27_v2.md` — the brief (§2 shared context, §4 Part II / Agent 1 scope).
- `p330_from_official_updater.bin` + `p330_unmodified_firmware.bin` (81,264,928 B) — P330 v1.1 candidate images.
- `candidate_strings.txt` (19 MB) — extracted strings; source of all firmware evidence (A).
- libgphoto2 `ptp.h`/`library.c` @ commit 304000703 — P330 PTP model + Nikon PTP vendor-opcode table (B).

## Status
Complete. Open items that remain Agent-1 but are *deferred to primary investigator*
(physical P330, not available to Agent 1): real `lsusb -v` descriptor dump + usbmon trace
(§5, §8 rec #1) and disassembly verdict on `MonitorSetJtag`/`HceCheckUSBBoot` (§8 rec #2).
