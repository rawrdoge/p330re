# Nikon P330 .mod ABI Specification

## 1. File Format

### 1.1 ELF Container
- Architecture: MIPS32
- Byte order: Little-endian
- ELF class: ELF32
- Type: ET_EXEC or ET_DYN

### 1.2 Custom Sections
| Section | Purpose |
|---------|---------|
| .mod.header | Module metadata (magic, version, entry, counts) |
| .mod.import | Import table (symbols to resolve from host) |
| .mod.exports | Export table (symbols this module provides) |
| .rela.mod.header | Relocations for .mod.header |
| .rel.mod.header | Relative relocations for .mod.header |
| .symtab | Standard ELF symbol table |
| .strtab | Standard ELF string table |
| .shstrtab | Section name string table |

### 1.3 Module Header Structure
```c
typedef struct {
    uint32_t magic;         // 0x4D4F4431 ("MOD1")
    uint32_t version;       // ABI version (currently 1)
    uint32_t entry_addr;    // Offset to module_main (relative to base)
    uint32_t export_count;  // Number of exported symbols
    uint32_t import_count;  // Number of imported symbols
} mod_header_t;
```

### 1.4 Export Table
```c
typedef struct {
    const char *name;   // null-terminated symbol name
    uint32_t offset;    // relative to module base address
} mod_export_t;
```

### 1.5 Import Table
```c
typedef struct {
    const char *name;   // null-terminated symbol name
    uint32_t offset;    // relative to module base (stub to patch)
} mod_import_t;
```

## 2. Relocation Types

### 2.1 Standard MIPS Relocations
| Type | Value | Description |
|------|-------|-------------|
| R_MIPS_NONE | 0 | No relocation |
| R_MIPS_16 | 1 | 16-bit immediate |
| R_MIPS_32 | 2 | 32-bit absolute/relative |
| R_MIPS_26 | 4 | 26-bit J/JAL |
| R_MIPS_HI16 | 5 | Upper 16 bits |
| R_MIPS_LO16 | 6 | Lower 16 bits |
| R_MIPS_GPREL16 | 7 | GP-relative 16-bit |
| R_MIPS_SHIFT5 | 8 | 5-bit shift |
| R_MIPS_SHIFT12 | 9 | 12-bit shift |
| R_MIPS_UNWWORD | 10 | Unwound word |

### 2.2 Nikon Custom Relocations (16-bit MSB/LSB)
These are non-standard relocations for MIPS HILO pairs:
| Type | Description |
|------|-------------|
| 16 MSB Relative | Upper 16 bits, relative to patch site |
| 16 MSB Absolute | Upper 16 bits, absolute address |
| 16 LSB Relative | Lower 16 bits, relative to patch site |
| 16 LSB Absolute | Lower 16 bits, absolute address |

These handle split 32-bit addresses across LUI + ORI/ADDIU pairs.

## 3. Module Lifecycle

### 3.1 State Machine
```
UNLOADED --ModLoadModule()--> LOADED
LOADED --ModRunModule()--> RUNNING
RUNNING --module_main() returns--> EXITED
EXITED --ModReleaseModule()--> UNLOADED
```

### 3.2 API Functions

#### Core (10)
- ModInsertModuleFromElf(elf_data, size) -> handle
- ModLoadModule(handle) -> status
- ModLoadModuleByName(name) -> handle
- ModRunModule(handle, argc, argv) -> status
- ModRunModuleAsync(handle) -> status
- ModRunModuleAsyncEx(handle, params) -> status
- ModRunModuleByName(name, argc, argv) -> status
- ModRunStdMain(handle) -> status
- ModWaitModuleExit(handle, timeout) -> status
- ModModuleIsRun(handle) -> bool

#### Symbols (9)
- ModGetModule(index) -> handle
- ModGetModuleByAddr(addr) -> handle
- ModGetModuleName(handle) -> char*
- ModGetCurrentModule() -> handle
- ModGetSymAddr(handle, name) -> addr
- ModGetSymByAddr(addr) -> name
- ModPrintModuleSyms(handle) -> void
- ModPrintModuleExport(handle) -> void
- ModPrintModuleList() -> void

#### Memory (7)
- ModInitModule(handle) -> status
- ModReleaseModule(handle) -> status
- ModCanUnload(handle) -> bool
- ModPrintMemoryStatistics() -> void
- ModDebugSetVerboseLevel(level) -> status
- ModEnableDebugByDefault(enabled) -> status
- ModIsDebugEnabledByDefault() -> bool

#### Relocation (1)
- ModRelocateSectionsToSegment(handle, new_base) -> status

#### Hooks (6)
- ModSetDefaultHook(hook_fn) -> status
- ModSetModuleHook(handle, hook_fn) -> status
- ModUnloadedModuleHook(handle) -> void
- ModUnloadedModuleErrorHandler(handle, err) -> void
- ModSetDumpStackCallBack(cb) -> status
- ModSysHaltExF(code, msg) -> void

#### Dependencies (4)
- ModAddDep(handle, dep_handle) -> status
- ModSysLoadAddressTable(table, count) -> status
- ModSysLoadSymbolsTable(table, count) -> status
- ModSysIsAddressTableLoaded() -> bool

#### Embedded (1)
- ModIsModuleEmbedded(handle) -> bool

#### Loading Params (4)
- ModGetDefaultLoadingParamsEx() -> params*
- ModCopyLoadingParamsEx(dst, src) -> status
- ModGainModule(handle) -> status
- ModGainModuleEx(handle, params) -> status

## 4. Memory Layout

The module loader maintains a global address table at 0xC001978
(camera RAM layout). Module segments are allocated from a pool
managed by the loader.

## 5. Building Community Modules

### 5.1 Compiler
- mips-linux-musl-gcc (preferred)
- mipsel-linux-gnu-gcc (alternative)
- Flags: -shared -fPIC -mabi=32 -march=mips32r1

### 5.2 Linker Script
The module must have:
- .mod.header section with valid mod_header_t
- .mod.import section listing all external symbols
- .mod.exports section listing all provided symbols
- Entry point that returns an int

### 5.3 Testing
- Build with Makefile in a3/
- Run under qemu-mips for basic verification
- Load on camera for full functionality test
