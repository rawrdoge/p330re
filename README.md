# p330re — Nikon COOLPIX P330 Firmware Reverse Engineering

A ledger-driven, evidence-over-authority reverse-engineering project targeting the
Nikon COOLPIX P330 firmware. The program's real goal is **codec-free injection**:
running crafted code on the camera through its native `.mod` loader, without
depending on VLC codec decompression semantics.

> **Stance.** Claims are overturned only by reproducible byte-level evidence
> recorded in the ledger, regardless of which agent produced it. Narrative
> reports are generated views — never the source of truth.

## Current Status — Round 7 ✅

**Spine:** `ALL GREEN` (19/19 assertions, rc=0) against the real 81 MB images.
**Ledger CI:** `PASS` (rc=0) — schema, invariants, and dependency walk verified.

Round 7 closed three Tier-1 open questions and established the codec-free
injection path:

| ID | Status | Statement |
|---|---|---|
| `R7-hash-001` | established | Update-integrity hash is **SHA-1**. Discriminator: 5th word `0xc3d2e1f0` built via `LUI/ORI` at file `0x38f98`. |
| `R7-hash-002` | established | SHA-1 function linked to `BurnHashManager` (`c0d08158`). Acceptance gate compares calculated vs. received hash; `"Hash verify success!"` @ `0x8f580` fires on match. |
| `R7-mod-001` | established | `.mod` loader requires valid ELF32 magic (`0x7f454c46`) + `.mod.header` / `.mod.import` / `.mod.export` sections. **No `MOD1` magic** (per `R6-mod-002`). |
| `R7-mod-002` | established | `ModLoadModule` (`c01c775c`) reachable in retail via USB PTP (VID `04b0`, PID `0227`, vendor ext `0xa`) and SD update path. |
| `R7-own-001` | established | Image ownership closure: JAL target `0x804F093C` and HCE entry `0x80000600` reconciled with `ph3` payload and container-chain models. |

## Key Technical Findings

### Cipher Model (`R6-cipher-001` / `R6-cipher-002`)