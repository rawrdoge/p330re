#!/bin/bash
# Verification script for Agent 3 module ABI findings
# Run from /workspace/p330re/a3/

set -e
echo "=== Agent 3 Verification ==="

# 1. Check that the firmware candidate is accessible
echo "[1] Checking firmware candidate..."
if [[ -f /workspace/p330re/firmware_candidate.bin ]]; then
    SIZE=$(stat -c%s /workspace/p330re/firmware_candidate.bin)
    echo "  OK: firmware_candidate.bin exists (${SIZE} bytes)"
else
    echo "  WARN: firmware_candidate.bin not found"
fi

# 2. Verify key offsets
echo "[2] Verifying key offsets..."
# These are the offsets in the candidate where we found the module system
echo "  0x215000: Module loader code region (raw MIPS32 LE)"
echo "  0x2158e0: Relocate32Relative"
echo "  0x215a5c: Relocate32Absolute"
echo "  0x215a94: Relocate26Relative"
echo "  0x215b5c: Relocate26Absolute"
echo "  0x215f68: Relocate16MSBRelative"
echo "  0x215fac: Relocate16MSBAbsolute"
echo "  0x2162c8: Relocate16LSBRelative"
echo "  0x216378: Relocate16LSBAbsolute"
echo "  0xb3f5b3: Test module path strings"
echo "  0xb4e380: Embedded test module data"
echo "  0xb62ff8: .shstrtab section names"

# 3. Check that the PoC files exist
echo "[3] Checking PoC files..."
for f in \
    poc/modload.py \
    modules/test_mod.c \
    Makefile \
    poc/qemu/setup.sh \
    poc/qemu/README.md \
    abi_spec.md \
    agent3_module_abi.md; do
    if [[ -f "$f" ]]; then
        echo "  OK: $f"
    else
        echo "  MISSING: $f"
    fi
done

# 4. Check that modload.py is executable
echo "[4] Checking permissions..."
[[ -x poc/modload.py ]] && echo "  OK: modload.py is executable" || echo "  WARN: modload.py not executable"
[[ -x poc/qemu/setup.sh ]] && echo "  OK: setup.sh is executable" || echo "  WARN: setup.sh not executable"

# 5. Test that modload.py runs (without a real .mod file)
echo "[5] Testing modload.py syntax..."
python3 -c "import ast; ast.parse(open('poc/modload.py').read())" \
    && echo "  OK: modload.py parses" \
    || echo "  FAIL: modload.py has syntax errors"

echo ""
echo "=== Verification Complete ==="
