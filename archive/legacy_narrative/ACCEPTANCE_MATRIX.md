# Acceptance Matrix — Nikon COOLPIX P330 Reverse Engineering (CORRECTED POST-AUDIT)

## Gate P0 — HCE Recovery

| Criterion | Acceptance Condition | Evidence Required | Status | Agent |
|-----------|---------------------|-------------------|--------|-------|
| P0.1 | HCE segment extraction is reproducible | Extraction script + test output | ✅ ACCEPTED | A |
| P0.2 | ELF metadata is consistent across segments | Parsed header dumps with validation | ✅ ACCEPTED | A |
| P0.3 | Segment header fields (type-0x02, 8-word metadata) understood or explicitly unresolved | Field-by-field analysis with confidence | **PARTIAL / UNRESOLVED** | A |
| P0.4 | Decompression path traced to actual implementation | Call graph from CreateInflater → IP_Execute | **NOT ACCEPTED** | A |
| P0.5 | Hardware dependency independently demonstrated OR disproven | MMIO register map OR software decoder prototype | **NOT ACCEPTED** | A |
| P0.6 | Executable address mapping for HCE regions established | MIPS_ADDRESS_MAP.md with cross-refs | **NOT ACCEPTED** | A/B |
| P0.7 | All conclusions have supporting evidence (raw bytes, disassembly, tests) | Evidence register entries | **NOT ACCEPTED** | A,B |

### P0 Detail — Decompression Path & Hardware Dependency — **NOT ACCEPTED**

**Overlay Components in Firmware** (observed, not fully classified):
- 19.6 MB raw executable at candidate offset `0xA7F34` (PADDR `0xC0000000`), size `0x13454A4`
- 40.6 MB encrypted blob at candidate offset `0x2410000`, size `0x28A0000` — low-entropy header (timezone DB) + high-entropy payload
- **NOT CLASSIFIED**: Complete 40.6 MB region layout/payload semantics; first 64 KB entropy ~7.93 (not 2.07); timezone metadata only near beginning

**InflateProcessor = Hardware ASIC** — **NOT ACCEPTED**:
- Symbol table at 0x2000000 shows `T` (text) and `t` (local text) symbols for CreateInflater, InflatingStreamCreate/Decode/GetStatus/Destroy, IP_Execute, IP_SubmitJob, InflateProcessorCreate/Destroy, gsInflateProcessor (data)
- `T`/`t` = symbolized software functions; `gsInflateProcessor` = data symbol convention
- **No MIPS load/store instructions** shown accessing a mapped hardware register bank
- **No evidence** that named routines contain only zero bytes in correctly mapped owning image
- **Do not call this an ASIC** or claim software decompression is impossible yet

**InflateStreamData.c** (candidate offset 0x2D0A88, PADDR 0xC02DF328):
- `inflate_stream_memcpy` → JAL 0xC00CB7F8 (main ELF data table)
- `inflate_stream_memmove` → Software LWR/LWL/SWR unaligned memmove
- `inflate_stream_memmove_rev` → JAL 0xC00CB574 (main ELF data table)
- `inflate_stream_memset_div` → Software aligned memset

**Critical Corrections** (validated by test_lwr_lwl_swr_not_cop2):
- Opcode 0x26 = LWR (Load Word Right), NOT COP2
- Opcode 0x22 = LWL (Load Word Left), NOT COP2
- Opcode 0x2E = SWR (Store Word Right), NOT COP2
- 0xC00CCDB0 = LUI 0xC00D + ADDIU -12880, NOT hardware register
- ELF p_memsz ≠ header.word3; separate metadata domains — VERIFIED

**JAL target 0x804F093C** — **NO VALIDATED FILE MAPPING**:
- Address calculation correct for J-format JAL *conditional on caller PC*
- Archive extended main ELF PT_LOAD[2] linear mapping beyond segment bounds → file offset 0x4E209C (invalid)
- 0x804F093C is outside known main ELF PT_LOAD virtual ranges
- Target may belong to another mapped image/overlay — **ownership unresolved**

**Conclusion**: HCE payload extraction is useful. HCE decompression, runtime ownership, and hardware dependency are **still open**. P0 must not be marked complete.

---

## Gate P1 — Callback and Monitor Interface

| Criterion | Acceptance Condition | Evidence Required | Status | Agent |
|-----------|---------------------|-------------------|--------|-------|
| P1.1 | Callback registration mechanism reconstructed | HCE_CALLBACK_MAP.md with registration flow | **NOT ACCEPTED** | C |
| P1.2 | Request/response structures understood | monitor_command_structs.h, monitor_response_structs.h | **NOT ACCEPTED** | C |
| P1.3 | Transport paths identified (USB, UART) | MONITOR_PROTOCOL.md with framing | **NOT ACCEPTED** | C |
| P1.4 | At least one harmless read-only operation identified | Tested monitor_client.py command | **NOT ACCEPTED** | C |
| P1.5 | Operation side effects understood | Documented in MONITOR_PROTOCOL.md | **NOT ACCEPTED** | C |
| P1.6 | Host-side client tested in controlled environment | Unit test results | **NOT ACCEPTED** | C |
| P1.7 | I43_MonitorCmd vs HCE OnMonitorCmd relationship established | Explicit comparison in HCE_CALLBACK_MAP.md | **UNRESOLVED** | C |

**Status**: **BLOCKED / PREPARATORY** — No protocol, transport, or read-only operation proven.

**Key Issues**:
- Symbol names and hypothesized I43→HCE relationship present; executable registration flow not disassembled
- monitor_client.py/structs define plausible generic format but no firmware parser/serializer confirms it — **speculative scaffolding**
- USB/UART/host symbols exist but no proven call path shows retail transport delivering monitor request to OnMonitorCmd
- test_monitor_protocol.py absent from archive; tests against invented wire format validate client against itself, not camera
- Four JAL sites and symbol names do not establish ownership/data flow; I43 may be separate internal control/zoom interface

**Previous monitor_client.py IDs/headers/structures marked as HYPOTHESIS until traced. No packet transmission.**

---

## Gate P2 — Native Module Loader

| Criterion | Acceptance Condition | Evidence Required | Status | Agent |
|-----------|---------------------|-------------------|--------|-------|
| P2.1 | Module format documented (header, sections, magic) | MOD_FORMAT.md with byte-level spec | **PARTIAL** | D |
| P2.2 | Relocation handlers implemented and tested | mod_relocations.py + automated tests | **NOT ACCEPTED as firmware semantics** | D |
| P2.3 | Imports and exports resolution verified | mod_loader.py symbol resolution tests | **NOT ACCEPTED** | D |
| P2.4 | Lifecycle functions (load/unload/init/fini) understood | MOD_RELOCATIONS.md with execution trace | **NOT ACCEPTED** | D |
| P2.5 | Execution demonstrated in controlled environment | Sample module + execution log | **NOT ACCEPTED** | D |
| P2.6 | MOD1 magic integer/byte-order contradiction resolved | Explicit analysis in MOD_FORMAT.md | ✅ ACCEPTED | D |
| P2.7 | Acceptance levels distinguished: exists/reachable/loads/executes/unloads | Explicit matrix in MOD_RELOCATIONS.md | **PARTIAL** | D |

**Status**: **RESEARCH PROTOTYPE** — Format clues + synthetic tests; no firmware execution.

**Key Issues**:
- Section names, strings, MOD1 byte-order (4D 4F 44 31 = "MOD1", LE int 0x31444F4D) are useful; complete ABI/section semantics not validated against genuine loadable module
- Python relocation handlers pass synthetic test cases; numeric IDs/formulas not traced to Nikon relocation dispatch code or validated against known module relocation records
- Simulator uses fabricated host API addresses and inferred structures; no real module import resolution traced
- API strings and emulated lifecycle not a firmware execution trace
- _run_module_sim() explicitly cannot execute MIPS and returns simulated success
- QEMU path writes original ELF, not relocated in-memory image; no QEMU run log demonstrates successful execution
- a3/verify.sh is not a firmware verifier; test_mod_loader.py not in archive
- Synthetic tests useful for Python implementation but not evidence of Nikon firmware relocation IDs/semantics

**Conclusion**: Keep as exploratory Python loader prototype. Do not claim P330 .mod was loaded or executed.

---

## Gate P3 — Development Harness

| Criterion | Acceptance Condition | Evidence Required | Status | Agent |
|-----------|---------------------|-------------------|--------|-------|
| P3.1 | QEMU target configuration reproducible | QEMU_STATUS.md + launch scripts | NOT_STARTED | Host |
| P3.2 | RAM injection demonstrated | Injection test with verification | NOT_STARTED | Host |
| P3.3 | Hotpatch rollback tested | Rollback test with state verification | NOT_STARTED | Host |
| P3.4 | Flash writes blocked by default | QEMU config showing denied writes | NOT_STARTED | Host |
| P3.5 | Tests execute automatically | CI pipeline + test results | NOT_STARTED | Host |
| P3.6 | Build artifacts generated reproducibly | Build scripts + artifact hashes | NOT_STARTED | Host |

---

## Evidence Standards (STRICT)

- **VERIFIED**: Directly supported by executable code, data structures, or reproducible test with real firmware-derived inputs
- **STRONGLY INFERRED**: Multiple independent pieces of evidence; direct execution/call path missing
- **HYPOTHESIS**: Plausible but not adequately demonstrated
- **UNRESOLVED**: Insufficient evidence
- **DISPROVEN**: Contradicted by direct evidence

**No acceptance based on**: agent summary alone, symbol name alone, heuristic scan, tests against invented data, tests that validate only the test implementation.

**Tests must**: run from clean checkout without absolute path assumptions; use real firmware-derived inputs; have independently justified expected results.