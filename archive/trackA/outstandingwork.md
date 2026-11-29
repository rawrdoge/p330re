# P330 Reverse Engineering — Outstanding Work Package
## Priority: Track A / HCE Recovery and Monitor Interface

You are continuing an existing reverse-engineering project for the Nikon COOLPIX P330 firmware.

Your task is to resolve the outstanding technical uncertainties, produce reproducible artifacts, and update the project's documentation. Do not simply summarize existing findings.

The primary objective is to recover the packed HCE executable, understand how the firmware loads it, and reconstruct the monitor/host-command callback infrastructure sufficiently to identify a harmless read-only operation.

## 0. Existing work: preserve and verify

The following work has already been completed to a substantial degree. Do not restart it unnecessarily.

### Firmware extraction and cipher recovery

Original updater:
- `F-P330-V11W.exe`
- SHA-256: `9a0e8bf8b11bc068e128eb059dbce393352ef2394f87988a0b0392be57a5f74b`

Extracted original firmware:
- `firmware.bin`
- SHA-256: `97a7275688c2ae3db879591ac2c4937c1f9292518fd8d6da5d96ba6dbbb475a3`

Experimental plaintext reconstruction:
- `p330_from_official_updater.bin`
- SHA-256: `39753e54e95d8eeb32ee1d4fff00d285571fe9b4a8ed18b6a54bab08c5aaa518`

Cipher recovery findings:
- T1 recovered as a 256-entry permutation.
- T2 supported by 19,261/19,809 adjacent-record observations.
- S reconstructed using anchor strings and independently validated against 27 blind anchors across 14 new residues.
- The experimental plaintext candidate is structurally supported but is not proven byte-exact or boot-validated.

Preserve the original firmware. Never overwrite it. Never represent the experimental reconstruction as a verified flashable image.

Only revisit cipher recovery if a concrete inconsistency in the HCE investigation demonstrates that the current reconstruction is insufficient. If so, produce a narrowly scoped regression test rather than repeating the entire analysis.

## 1. P0 — Recover and decompress the HCE executable

This is the immediate priority.

Known evidence:
- HCE ELF header at candidate absolute offset `0x80B424`.
- ELF entry: `0x80000600`.
- Code segment stored at `0x80B498`.
- Code segment PADDR: `0xC09AC380`.
- Code segment filesz: `0x2715BC`.
- Code segment memsz: `0x889400`.
- Data segment stored at `0xA7CA54`.
- Data segment PADDR: `0xC1235780`.
- Data segment filesz: `0x69BF0`.
- Data segment memsz: `0xA67AC`.
- Both segment bodies begin with `02 00 00 00`.
- The segments are not currently safe to disassemble as ordinary MIPS code.

Likely loader/inflater symbols:
- `CreateInflater @ 0xC00A009C`
- `InflateElfStream @ 0xC00A0130`
- `LoadScratchpadSegments`
- `AppElfLoadScratchpad`
- `InflatingStreamCreate`
- `InflatingStreamDecode`
- `InflatingStreamGetStatus`
- `InflatingStreamDestroy`
- `InflateProcessorCreate`
- `IP_Config`
- `IP_Execute`
- `IP_SubmitJob`

Tasks:

1. Establish the actual file-to-memory mapping for the loader and inflater code.
2. Disassemble and trace the inflater implementation, including all relevant callers and function arguments.
3. Determine the segment packing/compression format from implementation evidence. Do not assume LZMA merely because LZMA symbols exist.
4. Identify any headers, lengths, checksums, dictionaries, block boundaries, or processor-specific configuration.
5. Implement a standalone decoder or extractor in Python.
6. Extract both HCE code and data segments.
7. Verify decompressed lengths against ELF metadata.
8. Validate the resulting code using MIPS disassembly, control-flow plausibility, strings, and cross-references.
9. Determine how the loader maps the entry point and segment addresses at runtime.
10. Determine whether the HCE entry at `0x80000600` belongs to an overlay or scratchpad mapping not represented in the declared ELF PT_LOAD entries.

Deliverables:
- `hce_extract.py` — reproducible extraction/decompression utility.
- `hce_code.bin` — decoded code segment.
- `hce_data.bin` — decoded data segment.
- `hce_extraction_manifest.json` — source offsets, sizes, hashes, format, decoder parameters, output hashes, and confidence.
- `hce_disassembly/` — annotated disassembly and function map.
- `HCE_RECOVERY.md` — complete explanation of the format and loader path.
- Automated tests that verify output sizes, hashes, and extraction reproducibility.

If the segment format cannot be fully recovered, deliver the strongest partial decoder possible, explain exactly where it fails, and provide evidence supporting each remaining hypothesis.

## 2. P1 — Reconstruct the HCE callback registration and monitor command path

Once the HCE code is recovered, trace these functions:

Callback functions:
- `OnRegisterHceCallback @ 0xC0A7FD40`
- `OnAppLoadSection @ 0xC0A7FDD4`
- `OnAppUnloadSection @ 0xC0A7FE10`
- `OnSetLong @ 0xC0A7FE4C`
- `OnGetLongRead @ 0xC0A7FE60`
- `OnGetLongWrite @ 0xC0A7FE78`
- `OnMonitorCmd @ 0xC0A7FE8C`
- `OnSetParamArray @ 0xC0A7FFCC`
- `OnGetParamArray @ 0xC0A80044`
- `OnUartLibConfig @ 0xC0A800EC`
- `OnUartLibConfigEx @ 0xC0A80140`

Shared host-command infrastructure:
- `HostClientRead @ 0xC0A7EC00`
- `HostClientWrite @ 0xC0A7EC90`
- `CommandDispatch @ 0xC0A7ED28`
- `UsbClientCommand @ 0xC0A7EF30`
- `UsbClientRead @ 0xC0A7F13C`

USB:
- `UsbVendorCommandThread @ 0xC0A6E2CC`
- `UsbCmdDispatcher @ 0xC0A6E378`
- `UsbCameraCommandDispatcherInit @ 0xC0A6E3A4`
- `UsbAgentInit @ 0xC0A6E70C`
- `UsbCamCmdGetMessage`
- `UsbCamCmdPostMessage`

UART:
- `UartAgent`
- `UartAgentInit @ 0xC0A72E64`
- `UartClientCommand @ 0xC0A7E7B0`
- `UartClientWrite @ 0xC0A7E900`
- `UartClientRead @ 0xC0A7EA88`

I43 symbols:
- `I43_MonitorCmd @ 0xC0327548`
- `I43_HostPostMessage @ 0xC0327568`
- `I43_RegisterHceCallback @ 0xC03275A8`

Tasks:

1. Recover the callback registration table and registration sequence.
2. Determine whether callback registration is static, dynamic, or both.
3. Trace the full path from transport input to command dispatch and callback invocation.
4. Reconstruct the actual monitor-command request structure.
5. Reconstruct response structures, return codes, and error handling.
6. Identify the command identifiers and callback selectors.
7. Establish whether USB and UART share the same command protocol.
8. Establish whether the I43 functions are connected to HCE monitor callbacks or are a separate internal control API.
9. Determine whether the four JAL sites at candidate offsets `0x2BA4B4`, `0x2BA5D8`, `0x2BA6C0`, and `0x2BA74C` actually belong to the I43 API call path.
10. Resolve the ownership and address mapping of the C02B/C032 code regions before assigning functions to them.

Critical caution:
The main ELF's `MonitorPrompt` and `MonitorPreParse` are stubs. Do not treat them as proof of a functional external monitor shell.

The main ELF's `MonitorRegisterFunctions` returns success but is not itself evidence of a usable command interface.

The I43 monitor function may be an internal zoom/control API. Do not conflate it with the HCE `OnMonitorCmd` callback until a direct call path proves the relationship.

Deliverables:
- `hce_callback_map.md`
- `monitor_protocol.md`
- `monitor_command_structs.h`
- `monitor_response_structs.h`
- A function/call graph in Mermaid or Graphviz format.
- Annotated disassembly for each relevant callback and dispatcher.
- A table of verified, inferred, and unresolved protocol fields.

## 3. P2 — Identify a harmless read-only monitor operation

The goal is to establish a safe command before considering any write or injection operations.

Tasks:

1. Enumerate registered monitor commands and their handlers.
2. Classify commands by side effect:
   - Read-only
   - State-changing but volatile
   - Persistent/NVRAM-changing
   - Flash-writing or destructive
   - Unknown
3. Trace candidate read-only handlers through their complete call chains.
4. Determine the required transport, authentication, state, and request parameters.
5. Determine the response format and expected result.
6. Select the lowest-risk state query.
7. Implement a host-side encoder/decoder for the selected query.
8. If possible, test it in a simulated transport or QEMU environment.

Do not transmit any unverified commands to a physical camera.

Do not use PTP opcode `0x1017` as a harmless query: it is `ResetDevicePropValue`, which changes device state.

Deliverables:
- `monitor_command_inventory.csv`
- `monitor_readonly_candidates.md`
- `monitor_client.py`
- Unit tests for request serialization and response parsing.
- A written safety justification for the selected query.

A command is not considered demonstrated merely because a handler name or command string exists.

## 4. P3 — Resolve the native .mod module loader

A separate investigation identified a possible native MIPS ELF32 module loader and module API.

Investigate:
- `.mod.header`
- `.mod.import`
- `.mod.import.modules`
- `.mod.export.list`
- `.mod.export.ptrs`
- `.mod.export.table`
- `.rela.mod.header`
- `.rel.mod.header`
- `.rel.data`
- `.rela.data`

Potential header fields:
- magic
- version
- entry address
- export count
- import count

The reported magic is contradictory:
- ASCII bytes `4D 4F 44 31` represent `MOD1`.
- The little-endian integer corresponding to those bytes is `0x31444F4D`, not `0x4D4F4431`.

Resolve this directly from raw module bytes.

Investigate the relocation handlers:
- `Relocate32Relative`
- `Relocate32Absolute`
- `Relocate26Relative`
- `Relocate26Absolute`
- `Relocate16MSBRelative`
- `Relocate16MSBAbsolute`
- `Relocate16LSBRelative`
- `Relocate16LSBAbsolute`

For every handler:
1. Recover the implementation.
2. Identify the numeric relocation type.
3. Determine the exact patch formula.
4. Identify overflow and alignment checks.
5. Verify HI16/LO16 pairing semantics if applicable.
6. Build test cases using known relocation inputs and expected outputs.

Do not assume standard ELF relocation names map directly to the firmware's custom handler names.

Investigate the reported module API, including:
- `ModInsertModuleFromElf`
- `ModLoadModule`
- `ModLoadModuleByName`
- `ModRunModule`
- `ModRunModuleAsync`
- `ModRunModuleAsyncEx`
- `ModRunModuleByName`
- `ModRunStdMain`
- `ModWaitModuleExit`
- `ModModuleIsRun`
- `ModGetModule`
- `ModGetModuleByAddr`
- `ModGetSymAddr`
- `ModGetSymByAddr`
- `ModRelocateSectionsToSegment`
- `ModCanUnload`
- `ModAddDep`
- `ModSysLoadAddressTable`
- `ModSysLoadSymbolsTable`
- `ModGainModule`
- `ModGainModuleEx`

Also investigate the reported embedded test modules:
- `TestModule1`
- `TestModule2`
- `DllExample`
- `Avf`
- `Av`

The string `A:\\Apps\\TestModule1.mod` is evidence of a module path string, not proof that arbitrary module loading is enabled in retail firmware.

Deliverables:
- `mod_format.md`
- `mod_header.h`
- `mod_relocations.py`
- `mod_loader.py`
- Relocation unit tests.
- A minimal sample module.
- An explicit statement of whether the loader is merely present, reachable, or demonstrated to load and execute a module.

The existing `modload.py` PoC is a skeleton. Do not represent it as a working native loader until relocation, imports, allocation, and execution are implemented and tested.

## 5. P4 — Resolve transport and physical-interface assumptions

Investigate the actual retail P330 interface capabilities without sending undocumented commands.

USB:
- Verify the P330's USB descriptors and interface classes.
- Establish its actual PTP vendor extension information through passive capture or documented discovery.
- Determine whether the USB host-command dispatcher is reachable from the retail PTP interface.
- Distinguish PTP commands from HCE host-command messages.
- Investigate whether any alternate USB mode is actually enabled.

UART:
- Distinguish the fault/debug console from a normal service console.
- Identify any UART pads or connector mapping only if supported by physical evidence.
- Establish baud rate, framing, and initialization conditions from firmware evidence.
- Do not assume a console is externally accessible just because `DebugConsoleMain` exists.

JTAG:
- Determine whether the JTAG symbols refer to the main MIPS CPU, an ARC core, or another subsystem.
- Do not infer an externally accessible JTAG interface from symbol names alone.

Firmware downloader:
- Investigate the Zburn SD/USB/UART paths.
- Determine whether the relevant downloader paths are reachable on retail hardware.
- Clearly distinguish bootloader capabilities from retail operating modes.

Deliverables:
- `physical_interface_matrix.md`
- Passive USB descriptor/capture instructions.
- UART/JTAG evidence and confidence assessment.
- A list of physical experiments that are safe to perform and the prerequisites for each.

No undocumented flash-writing, bootloader, or Zburn commands may be transmitted.

## 6. P5 — Establish the QEMU development and testing foundation

The project targets both QEMU and physical P330 hardware.

QEMU is the primary reproducible development environment. Physical RAM injection is a separate research gate.

Tasks:
1. Establish a documented MIPS32R2/O32 little-endian execution environment.
2. Map the firmware's relevant memory regions.
3. Implement a minimal executable harness for recovered firmware components.
4. Add controlled stubs for hardware peripherals and ThreadX services.
5. Intercept flash/NVRAM writes and reject them by default.
6. Implement RAM-only injection and rollback tests.
7. Implement hotpatch backup and restoration.
8. Implement module loading tests once the native format is understood.
9. Add CI jobs for extraction, structural validation, unit tests, and build artifacts.

Deliverables:
- Reproducible QEMU setup.
- Machine-readable memory map.
- Peripheral/MMIO stub inventory.
- Injection runtime prototype.
- Automated regression tests.
- CI configuration and release workflow.

Do not claim full-camera emulation if only selected firmware components run in a harness.

## 7. Evidence and quality requirements

Every finding must be assigned one of these classifications:

- VERIFIED: directly supported by executable code, data structures, or a reproducible test.
- STRONGLY INFERRED: multiple independent pieces of evidence support it, but a direct execution or call path is missing.
- HYPOTHESIS: plausible but not adequately demonstrated.
- UNRESOLVED: insufficient evidence.
- DISPROVEN: contradicted by direct evidence.

For each significant claim, include:
- Firmware file hash.
- Absolute file offset.
- ELF-relative offset, if applicable.
- Runtime VMA/PADDR, if established.
- Raw bytes or instruction sequence.
- Disassembly or data interpretation.
- Reasoning and confidence.
- Reproduction command or test.

Never silently promote a hypothesis to a verified result.

Never treat a symbol name as proof of functionality.

Never assume that a function address belongs to a particular ELF without establishing its image mapping.

Never execute an undocumented physical command merely to see what happens.

## 8. Final deliverable structure

Produce a single consolidated project directory:

```text
p330-research/
├── README.md
├── reports/
│   ├── HCE_RECOVERY.md
│   ├── HCE_CALLBACK_MAP.md
│   ├── MONITOR_PROTOCOL.md
│   ├── MONITOR_COMMAND_INVENTORY.md
│   ├── MOD_FORMAT.md
│   ├── PHYSICAL_INTERFACE_MATRIX.md
│   ├── QEMU_STATUS.md
│   └── EVIDENCE_REGISTER.md
├── tools/
│   ├── hce_extract.py
│   ├── modload.py
│   ├── mod_relocations.py
│   └── monitor_client.py
├── extracted/
│   ├── hce_code.bin
│   ├── hce_data.bin
│   └── hce_extraction_manifest.json
├── disassembly/
│   └── hce/
├── tests/
├── examples/
└── ci/
```

Adjust the structure if necessary, but keep the deliverables clearly separated.

The README must explain how to reproduce the results from the original updater and experimental plaintext candidate.

Include a machine-readable evidence register and SHA-256 hashes for all generated binary artifacts.

## 9. Execution order and reporting

Work in this order:

1. HCE decompression and extraction.
2. HCE address mapping and runtime loader reconstruction.
3. HCE callback registration and host-command call graph.
4. Monitor request/response protocol.
5. Read-only command identification and safe test harness.
6. Native module loader and relocation verification.
7. Physical interface capability assessment.
8. QEMU integration and CI.

Do not spend time re-proving completed cipher recovery unless required by a concrete regression.

At the end of each phase, provide:
- Completed work.
- Outstanding uncertainties.
- New artifacts and exact paths.
- Commands to reproduce results.
- Tests run and their outcomes.
- Any assumptions or blockers.

If a phase is blocked, explain the exact missing evidence and proceed with independent tasks rather than returning only a status report.

The final result must be a usable engineering handoff, not just a narrative investigation report.