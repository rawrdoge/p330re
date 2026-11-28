#!/usr/bin/env bash
# Import a p330re binary into a Ghidra project with MIPS LE o32 defaults.
#
#   p330re-import <binary> [project]          # for ELF
#   p330re-import <blob>  [project] [base]    # for raw MIPS code
#
# ELF:     processor auto-detected, forced to MIPS:LE:32:default
# Raw blob: import as binary at <base> (default 0x80000000 — the standard
#           kseg0 mapping for MIPS Linux user code)
set -euo pipefail

BIN="${1:?usage: p330re-import <binary> [project] [base]}"
PROJ="${2:-p330re}"
BASE="${3:-0x80000000}"
PROJ_DIR="${GHIDRA_PROJECT_DIR:-/workspace/ghidra_projects}"
SCRIPT_DIR="${P330RE_SCRIPT_DIR:-/workspace/scripts}"
mkdir -p "$PROJ_DIR"

LANG="MIPS:LE:32:default"
POST=(-postScript "p330re_annotate_syscalls.py" -scriptPath "$SCRIPT_DIR")

if file "$BIN" | grep -q "ELF"; then
    exec ghidra-headless "$PROJ_DIR" "$PROJ" \
        -import "$BIN" \
        -processor "$LANG" \
        "${POST[@]}" \
        -overwrite
else
    # Raw blob: BinaryLoader with explicit base address
    exec ghidra-headless "$PROJ_DIR" "$PROJ" \
        -import "$BIN" \
        -processor "$LANG" \
        -loader BinaryLoader \
        -loader-baseAddr "$BASE" \
        "${POST[@]}" \
        -overwrite
fi