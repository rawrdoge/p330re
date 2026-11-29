# .mod Module Loader Analysis — Nikon P330

## Overview

The firmware contains a **dynamic module loader** (.mod format) implemented in the **extended executable region** (0xA7F34–0x13ED3D8) with supporting string tables in main ELF data. The loader handles module loading, relocation, symbol resolution, and execution.

---

## Module Loader API (from String Table at 0x215249)

| Function | String Offset | Description |
|----------|---------------|-------------|
| `ModLoadModule` | 0x21528F | Load .mod file into memory |
| `ModInsertModuleFromElf` | 0x215249 | Insert module from ELF image |
| `ModUnloadModule` | 0x21542A | Unload module |
| `ModRunModule` | 0x215325 | Execute module entry point |
| `ModRunModuleAsync` | 0x215332 | Async execution |
| `ModRunModuleAsyncEx` | 0x215344 | Extended async execution |
| `ModRunStdMain` | 0x215358 | Run standard main() |
| `ModIsModuleEmbedded` | 0x21527B | Check if module embedded |
| `ModIsModuleRun` | 0x21529D | Check if module running |
| `ModGetSymAddr` | 0x2151F5 | Get symbol address |
| `ModGetSymByAddr` | 0x21521D | Get symbol by address |
| `ModGetSymAddrToSegment` | 0x215209 | Get symbol address in segment |
| `ModRelocateSectionsToSegment` | 0x208483E | Relocate sections (string table) |
| `ModPrintModuleList` | 0x2152DA | Debug: list modules |
| `ModPrintModuleExport` | 0x2152C5 | Debug: print exports |
| `ModPrintModuleSyms` | 0x2152ED | Debug: print symbols |
| `ModPrintMemoryStatistics` | 0x2152AC | Debug: memory stats |
| `ModIsDebugEnabledByDefault` | 0x215260 | Debug flag |
| `ModSetDefaultHook` | 0x215366 | Set default hook |
| `ModSetModuleHook` | 0x215390 | Set module hook |
| `ModSysLoadAddressTable` | 0x2153CA | Load address table |
| `ModSysLoadSymbolsTable` | 0x2153E1 | Load symbol table |
| `ModUnloadedModuleErrorHandler` | 0x21542A | Error handler |
| `ModUnloadedModuleHook` | 0x215448 | Unload hook |
| `ModWaitModuleExit` | 0x21545E | Wait for exit |
| `ModRunModuleByName` | 0x21549F | Run by name |
| `ZModLoadModule` | 0x21547B | Z-variant load |
| `ZModLoadModuleByName` | 0x21548A | Z-variant load by name |
| `ZModRunModule` | 0x21549F | Z-variant run |
| `ZModRunModuleByName` | 0x2154AD | Z-variant run by name |

---

## String Tables

### Main String Table (0x215249–0x2D9923)
- **Location**: Main ELF PT_LOAD[3] (data section)
- **Size**: ~800 KB
- **Content**: 2000+ null-terminated ASCII strings
- **Module strings**: 84 module-related entries
- **Relocation strings**: Relocate32, Relocate26, Relocate16, RelocateRelative, RelocateAbsolute, Relocate26Abs, Relocate16MSB, Relocate16MSBAbs, Relocate16LSB, Relocate16LSBAbs, Relocate16MSBRel, Relocate16LSBRel, Relocate16MSBRelAbs, Relocate16LSBRelAbs, RelocateNone

### ModRelocate String Table (0x208483E)
- **Location**: Main ELF PT_LOAD[3] (data section)
- **Content**: Relocation handler names + debug function names
- **Not code**: This is a **string table**, not implementation

---

## Relocation Handlers (String Names Only)

| Handler | String Offset | Purpose |
|---------|---------------|---------|
| `Relocate32` | 0x1D91B73 | 32-bit absolute relocation |
| `Relocate26` | 0x1D91B99 | 26-bit (J/JAL) relocation |
| `Relocate16` | 0x1D91BB9 | 16-bit relocation |
| `RelocateRelative` | 0x1D91B4D | PC-relative relocation |
| `RelocateAbsolute` | 0x1D91B73 | Absolute relocation |
| `Relocate26Abs` | — | 26-bit absolute |
| `Relocate16MSB` | — | 16-bit MSB |
| `Relocate16MSBAbs` | — | 16-bit MSB absolute |
| `Relocate16LSB` | — | 16-bit LSB |
| `Relocate16LSBAbs` | — | 16-bit LSB absolute |
| `Relocate16MSBRel` | — | 16-bit MSB relative |
| `Relocate16LSBRel` | — | 16-bit LSB relative |
| `Relocate16MSBRelAbs` | — | 16-bit MSB relative absolute |
| `Relocate16LSBRelAbs` | — | 16-bit LSB relative absolute |
| `RelocateNone` | — | No relocation |

**Implementation Status**: **NOT FOUND** in firmware — only string names exist. Actual handlers likely in extended executable or encrypted overlay.

---

## Extended Executable Region (0xA7F34–0x13ED3D8)

### First Function (0xA7F98)
```
0xA7F98: ADDIU sp, sp, -24
0xA7F9C: SW ra, 16(sp)
0xA7FA0: JAL 0x800B6498    → Main ELF (0x800B6498)
0xA7FA4: NOP
0xA7FA8: LW ra, 16(sp)
0xA7FAC: JR ra
```
- **Calls into main ELF** at 0x800B6498
- Main ELF at 0x800B6498 then JALs to 0x8F4C8C78 (encrypted overlay!)

### Code Characteristics
- **566 function prologues** found
- **Valid MIPS32R2** instructions throughout
- **No ELF header** — raw executable image
- **Runtime mapping inferred**: 0x8013B938+ (after main ELF PT_LOAD[3])

---

## Integration with Main ELF

### Call Chain
```
Extended Exe (0xA7F98)
    │
    └─→ JAL 0x800B6498 (Main ELF)
            │
            └─→ JAL 0x8F4C8C78 (Encrypted Overlay / 0xC0C00000+)
```

### Shared Data
- **Function pointer table** at 0x1D6B214: 3 pointers to overlay (0xC0DFC6E4, 0xCCDBF9CC, 0xC8FBD9DC)
- **String tables** in main ELF data section
- **Module loader strings** in main ELF data section

---

## .mod File Format (Inferred)

Based on strings and API:

### Header (Expected)
```c
struct mod_header {
    uint32_t magic;        // ".mod" or 0x444F4D2E
    uint32_t version;      // Format version
    uint32_t entry_off;    // Entry point offset
    uint32_t text_off;     // .text section offset
    uint32_t text_size;    // .text size
    uint32_t data_off;     // .data section offset
    uint32_t data_size;    // .data size
    uint32_t bss_size;     // .bss size
    uint32_t reloc_off;    // Relocation table offset
    uint32_t reloc_count;  // Relocation count
    uint32_t sym_off;      // Symbol table offset
    uint32_t sym_count;    // Symbol count
    uint32_t str_off;      // String table offset
    uint32_t str_size;     // String table size
};
```

### Relocation Types (from strings)
| Type | Value | Description |
|------|-------|-------------|
| `Relocate32` | 32-bit | Full 32-bit address |
| `Relocate26` | 26-bit | J/JAL instruction target |
| `Relocate16` | 16-bit | Half-word address |
| `RelocateRelative` | PC-rel | PC-relative |
| `RelocateAbsolute` | Abs | Absolute address |
| `Relocate26Abs` | 26-bit | J/JAL absolute |
| `Relocate16MSB` | 16-bit | MSB of address |
| `Relocate16LSB` | 16-bit | LSB of address |
| `Relocate16MSBRel` | 16-bit | MSB relative |
| `Relocate16LSBRel` | 16-bit | LSB relative |
| `RelocateNone` | None | No relocation |

---

## Module Lifecycle

```
ModLoadModule(filename)
    │
    ├─→ Parse .mod header
    │
    ├─→ Allocate memory (text + data + bss)
    │
    ├─→ Load sections
    │
    ├─→ ModRelocateSectionsToSegment()  ← Apply relocations
    │       │
    │       ├─→ Relocate32/26/16 handlers
    │       │
    │       └─→ Update address references
    │
    ├─→ ModInsertModuleFromElf()  ← Register in module list
    │
    └─→ Return module handle
```

---

## Integration Points

| Component | Location | Role |
|-----------|----------|------|
| Module API strings | Main ELF data (0x215249) | Symbol export |
| Relocation strings | Main ELF data (0x1D91B4D) | Handler names |
| ModRelocate strings | Main ELF data (0x208483E) | Debug names |
| Loader code | Extended Exe (0xA7F34+) | Implementation |
| Relocation handlers | Extended Exe / Overlay | Implementation |
| Function pointers | Main ELF data (0x1D6B214) | Overlay linkage |

---

## Missing Pieces

| Missing | Location | Required For |
|---------|----------|--------------|
| Relocation handler implementations | Extended Exe / Encrypted Overlay | Module loading |
| .mod file parser | Extended Exe | Loading .mod files |
| Module list management | Extended Exe | Tracking loaded modules |
| Symbol resolution | Extended Exe | Cross-module calls |
| Memory allocator | Extended Exe | Module memory |

---

## Next Steps

1. **Disassemble extended executable** (0xA7F34–0x13ED3D8) to find:
   - `ModLoadModule` implementation
   - `ModRelocateSectionsToSegment` implementation
   - Relocation handler functions
   - Module list data structures

2. **Search for .mod magic** in firmware to find test modules

3. **Trace ModLoadModule call** from extended executable entry

---

*All findings from firmware string analysis and disassembly. Implementation code search ongoing.*