#!/bin/bash
# QEMU setup for Nikon P330 module PoC
# ======================================

set -e

# Install cross-compilation tools (Debian/Ubuntu)
sudo apt-get install -y \
    gcc-mips-linux-musl \
    qemu-user \
    binutils-mips-linux-musl

# Verify installation
which mips-linux-musl-gcc
which qemu-mips

echo "=== Build test module ==="
make clean
make

echo "=== Run under QEMU ==="
qemu-mips -L /usr/mips-linux-musl ./test_mod.elf

echo "=== Done ==="
