# QEMU-Only Module Loading PoC

## Overview

This proof of concept demonstrates that the Nikon P330 module system
can be exercised on a PC using QEMU user-mode MIPS emulation.

## Architecture

```
+------------------+     +------------------+     +------------------+
|  Community .mod  | --> |  QEMU MIPS User  | --> |  Test Output     |
|  (ELF32 LE)      |     |  Mode Emulator   |     |  (stdout/stderr) |
+------------------+     +------------------+     +------------------+
                              |
                              v
                      +------------------+
                      |  Module Loader   |
                      |  (modload.py)    |
                      +------------------+
```

## Steps

1. **Install dependencies**:
   ```bash
   ./qemu/setup.sh
   ```

2. **Build the test module**:
   ```bash
   make
   ```

3. **Run under QEMU**:
   ```bash
   qemu-mips -L /usr/mips-linux-musl ./test_mod.elf
   ```

4. **Or use the Python loader**:
   ```bash
   python3 poc/modload.py test_mod.elf
   ```

## What the PoC Demonstrates

- The .mod format is standard MIPS ELF32 LE
- Community modules can be compiled with standard cross-compilers
- QEMU user-mode MIPS can execute the resulting binary
- The module ABI is workable for community extensions

## Limitations

- Camera-specific APIs (display, SD card, etc.) are not available
- The global address table at 0xC001978 must be emulated
- 16-bit MSB/LSB relocations need custom QEMU patches
- No hardware peripherals are available in user-mode QEMU
