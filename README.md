# p330re — Nikon COOLPIX P330 firmware RE (interop only)
Goal: codec-free injection path via the camera's OWN module loader — not VLC decompression.
Workflow: ledger-driven, evidence-over-authority. Claims are established only with
hash-pinned evidence + executable falsifiers; conflicts settle by reproducible bytes.

## Spine (run in this order)
    python3 scripts/regression_suite.py   # measures: hashes, cipher reproduction, encrypted-anchor
                                          # negative scan, schema, addr_map, mutation controls
    python3 scripts/ledger_ci.py          # strict schema + freshness + dependency walk + falsifier probes
    python3 scripts/gen_views.py          # docs/RETIRED_CLAIMS.md, docs/rounds/R8.md (generated)
rc: 0=GREEN (measured), 2=YELLOW (images absent; self-consistency only), 1=RED (adjudicate).

## Status
R7 prose claims (SHA-1 confirmation, ownership closure, mod acceptance/reachability,
VLC-159, QEMU harness) were WITHDRAWN — see docs/RETIRED_CLAIMS.md.
Hash-init window evidence leans MD5; algorithm open (R8-open-hash).
Ownership of 0x804F093C / 0x80000600 open; ph3 provenance and end open.
Images are NOT redistributed: see ACQUISITION.md. RAM-first; no bootloader writes.