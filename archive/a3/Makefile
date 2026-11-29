# Makefile for Nikon P330 module PoC
# ====================================

# Cross-compiler for MIPS32 LE
# Option 1: musl-based (most compatible)
CC = mips-linux-musl-gcc
# Option 2: if musl not available
# CC = mipsel-linux-gnu-gcc

# Module build flags
CFLAGS = -shared -fPIC -mabi=32 -march=mips32r1 -no-pie \
         -Wl,-soname,test_mod -Wl,--unresolved-symbols=ignore-in-object-files
LDLIBS = -nostdlib

# QEMU user-mode emulator
QEMU = qemu-mips

.PHONY: all clean test

all: test_mod.elf

test_mod.elf: modules/test_mod.c
    $(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

# Run the module under QEMU
test: test_mod.elf
    $(QEMU) -L /usr/mips-linux-musl ./test_mod.elf

# Or use the Python loader
test-py: test_mod.elf
    python3 poc/modload.py test_mod.elf

clean:
    rm -f test_mod.elf *.o
