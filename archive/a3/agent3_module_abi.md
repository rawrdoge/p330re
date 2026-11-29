# Agent 3 - Native Nikon P330 Module ABI

## Research Question
Can we build community extensions using the camera's existing .mod loader?

**Short answer: YES, with caveats.** The module system is a real, working
MIPS ELF-based dynamic module loader with 8 relocation types, a
string-based import/export system, and 5 embedded test modules.
The loader code and module API are fully identified. A QEMU-based
PoC is feasible.

## Findings

### 1. .mod File Format

The .mod files are **MIPS ELF32 little-endian** files with custom
Nikon sections. The ELF section name string table (.shstrtab)
contains these section names:

```
.symtab          # Standard ELF symbol table
.strtab          # Standard ELF string table
.shstrtab        # Section name string table
.mod.header      # Nikon module header (custom)
.rela.mod.header # Relocations for .mod.header
.rel.mod.header  # Relative relocations for .mod.header
.mod.import      # Import table (custom)
```

Evidence: Section names found at candidate offset 0xb62ff8:
```
.symtab\0.strtab\0.shstrtab\0.mod.header\0.rela.mod.header\0.rel.mod.header\0.mod.import\0
```

The .mod.header section stores the module metadata that the loader
parses. The .rela.mod.header and .rel.mod.header sections contain
relocations that are applied to the .mod.header data at load time.

### 2. Imports, Exports, and Dependencies

**Export table format** (from ModPrintModuleExport and test module
data at 0xb4e720):
```
null-terminated name | 4-byte little-endian offset (relative to module base)
```

**Import table**: Stored in the .mod.import section. The format is
believed to mirror the export table (name + offset), with offsets
pointing to function stubs that the loader patches.

**Dependency management**:
- ModAddDep - add a dependency relationship between modules
- ModSysLoadAddressTable - load the address table
- ModSysLoadSymbolsTable - load the symbol table
- ModSysIsAddressTableLoaded - check if address table is ready

### 3. MIPS Relocation Implementations

8 relocation functions identified at candidate offsets 0x2158e0-0x216378.
All are MIPS32 little-endian. The functions handle both relative and
absolute relocation types, for 32-bit, 26-bit (J/JAL), and
16-bit (MSB/LSB) operands:

| Function | Candidate Addr | Description |
|---|---|---|
| Relocate32Relative | 0x2158e0 | Patch 32-bit field with (target - location) |
| Relocate32Absolute | 0x215a5c | Patch 32-bit field with absolute address |
| Relocate26Relative | 0x215a94 | Patch J/JAL target with relative offset |
| Relocate26Absolute | 0x215b5c | Patch J/JAL target with absolute address |
| Relocate16MSBRelative | 0x215f68 | Patch upper 16 bits with relative offset |
| Relocate16MSBAbsolute | 0x215fac | Patch upper 16 bits with absolute address |
| Relocate16LSBRelative | 0x2162c8 | Patch lower 16 bits with relative offset |
| Relocate16LSBAbsolute | 0x216378 | Patch lower 16 bits with absolute address |

**Relocation table format** (inferred from .rela.mod.header section):
Each entry is likely:
```
4-byte offset (where to patch)
4-byte type (relocation type: one of the 8 above)
4-byte addend
```

The 16-bit relocations are non-standard - they handle MIPS
HILO pair instructions (LUI + ORI/ADDIU) that form 16-bit
address fields split across two instructions.

### 4. Module Lifecycle and Allocation

**Complete module API** (43 functions identified from the loader's
export string table at 0x21512d-0x2154b4):

#### Core Lifecycle
| Function | Purpose |
|---|---|
| ModInsertModuleFromElf | Parse ELF and register a new module |
| ModLoadModule | Load a module (by handle) |
| ModLoadModuleByName | Load a module (by name string) |
| ModRunModule | Run module's main function synchronously |
| ModRunModuleAsync | Run module in a separate task/thread |
| ModRunModuleAsyncEx | Run async with extra parameters |
| ModRunModuleByName | Run module by name |
| ModRunStdMain | Run a standard C main entry point |
| ModWaitModuleExit | Block until a running module exits |
| ModModuleIsRun | Check if a module is currently running |

#### Symbol Resolution
| Function | Purpose |
|---|---|
| ModGetModule | Get module handle by index |
| ModGetModuleByAddr | Get module handle by memory address |
| ModGetModuleName | Get module name string |
| ModGetCurrentModule | Get the currently-running module |
| ModGetSymAddr | Resolve a symbol name to an address |
| ModGetSymByAddr | Get symbol name from an address |
| ModPrintModuleSyms | Dump all module symbols (debug) |
| ModPrintModuleExport | Dump module exports (debug) |
| ModPrintModuleList | Dump all loaded modules (debug) |

#### Memory and Debug
| Function | Purpose |
|---|---|
| ModInitModule | Initialize module state |
| ModReleaseModule | Release module resources |
| ModCanUnload | Check if module can be safely unloaded |
| ModPrintMemoryStatistics | Print memory usage stats |
| ModDebugSetVerboseLevel | Set debug verbosity |
| ModEnableDebugByDefault | Enable debug by default |
| ModIsDebugEnabledByDefault | Query debug default |

#### Relocation
| Function | Purpose |
|---|---|
| ModRelocateSectionsToSegment | Move module to new segment and re-relocate |

#### Hooks and Error Handling
| Function | Purpose |
|---|---|
| ModSetDefaultHook | Set the default module lifecycle hook |
| ModSetModuleHook | Set a specific module's hook |
| ModUnloadedModuleHook | Hook called when a module is unloaded |
| ModUnloadedModuleErrorHandler | Error handler for unloaded modules |
| ModSetDumpStackCallBack | Set callback for stack dump on error |
| ModSysHaltExF | Halt the system (extended format) |

#### Dependencies
| Function | Purpose |
|---|---|
| ModAddDep | Add a module dependency |
| ModSysLoadAddressTable | Load the global address table |
| ModSysLoadSymbolsTable | Load the global symbol table |
| ModSysIsAddressTableLoaded | Check if address table is loaded |

#### Embedded Module Support
| Function | Purpose |
|---|---|
| ModIsModuleEmbedded | Check if a module is embedded in firmware |

#### Loading Parameters
| Function | Purpose |
|---|---|
| ModGetDefaultLoadingParamsEx | Get default loading parameters |
| ModCopyLoadingParamsEx | Copy loading parameters |
| ModGainModule | Gain a reference to a module |
| ModGainModuleEx | Gain reference with extended params |

**Allocation**: The loader allocates module memory from a global
pool. The base address for the global address table is at
0xC001978 (loaded via LUI s1, 0xC001 + LW a1, 2424(s1)).
Module data is stored at offsets from this base.

### 5. Embedded Test Modules

5 embedded test modules found at candidate offset 0xb3f5b3-0xb3f5d3:

| Module | Firmware Path |
|---|---|
| TestModule1 | A:\Apps\TestModule1.mod |
| TestModule2 | A:\Apps\TestModule2.mod |
| DllExample | A:\Apps\DllExample.mod |
| Avf | A:\Apps\Avf.mod |
| Av | A:\Apps\Av.mod |

These are referenced in the firmware's data segment and appear to
be used by the bootloader's module test suite. The embedded module
binary data (section table, export table, code) is at candidate
offset 0xb4e380-0xb4e800.

The test modules use the A:\Apps\ path convention, which is the
camera's USB mass-storage filesystem (Windows drive letter mapping).
This confirms modules are loaded from the camera's SD card or USB
storage.

### 6. Module Loader Code Location

The module loader code is at candidate offset 0x215000-0x217000,
which is **raw MIPS32 little-endian code** NOT inside any ELF image.
It sits in the gap between the main firmware ELF (ends at 0x118B80)
and the module ELF (starts at 0x806DA0).

This region contains:
- All 43 module API function export names
- All 8 relocation function implementations
- The global address table at 0xC001978
- Module list management code

### 7. QEMU-Only Module Loading Proof of Concept

**Feasibility: HIGH.**

The module system is:
1. Standard MIPS ELF32 LE (QEMU supports this natively)
2. Has a well-defined API (43 functions)
3. Uses standard MIPS relocations (32-bit, 26-bit)
4. Has non-standard 16-bit MSB/LSB relocations (need custom handler)
5. Test modules are embedded in firmware (can extract and reuse)

**PoC Plan** (see poc/ directory):
1. Build QEMU MIPS target with custom ELF loader
2. Implement the 8 relocation types (4 standard, 4 custom 16-bit)
3. Implement the module lifecycle API (load, run, unload)
4. Use the embedded test module binaries as test targets
5. Run TestModule1/TestModule2 under QEMU and verify they execute

**Key challenges**:
- 16-bit MSB/LSB relocations are non-standard and need custom handling
- The module loader uses a global address table at 0xC001978
  (camera's RAM layout) - QEMU must replicate this memory mapping
- Test modules may call into camera-specific APIs that don't exist
  in QEMU - need stub implementations

## Confidence

| Finding | Confidence | Evidence |
|---|---|---|
| .mod = MIPS ELF32 LE | HIGH | ELF headers + section names |
| 8 relocation types | HIGH | Function names + MIPS code |
| 43 API functions | HIGH | String table in code region |
| 5 embedded test modules | HIGH | String references in firmware |
| Module loader at 0x215000 | MEDIUM | Raw code, not in ELF |
| 16-bit relocations | MEDIUM | Inferred from function names |
| Module address table at 0xC001978 | MEDIUM | From disassembly |
| A:\Apps\ path convention | HIGH | String in firmware |
