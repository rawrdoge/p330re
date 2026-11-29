#!/usr/bin/env bash
# .devcontainer/postCreate.sh
unset GIT_ASKPASS
set -euo pipefail

echo "=== p330re devcontainer post-create ==="

# 2. Create convenience wrappers
mkdir -p "$HOME/.local/bin"

# Ghidra headless shortcut
cat > "$HOME/.local/bin/ghidra-headless" <<'EOF'
#!/usr/bin/env bash
export GHIDRA_INSTALL_DIR=/opt/ghidra
exec /opt/ghidra/support/analyzeHeadless "$@"
EOF
chmod +x "$HOME/.local/bin/ghidra-headless"

cat > "$HOME/.local/bin/r2mips" <<'EOF'
#!/usr/bin/env bash
exec r2 -a mips -b 32 -e cfg.bigendian=false "$@"
EOF
chmod +x "$HOME/.local/bin/r2mips"

cat > "$HOME/.local/bin/qemumips" <<'EOF'
#!/usr/bin/env bash
# usage: qemumips <rootfs-dir> <binary> [args...]
ROOTFS="${1:?usage: qemumips <rootfs-dir> <binary> [args...]}"; shift
exec qemu-mipsel-static -L "$ROOTFS" "$@"
EOF
chmod +x "$HOME/.local/bin/qemumips"
# binwalk extraction into a predictable output dir
cat > "$HOME/.local/bin/bw-extract" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
INPUT="${1:?usage: bw-extract <firmware.bin>}"
OUT="$(pwd)/extracted/$(basename "$INPUT" .bin)"
mkdir -p "$OUT"
binwalk -e -C "$OUT" "$INPUT"
echo "Extracted to $OUT"
EOF
chmod +x "$HOME/.local/bin/bw-extract"

# 3. Seed the agent MCP config (Ghidra headless MCP)
#    The ghidra-headless-mcp server is expected to be vendored into the repo
#    under tools/ghidra-headless-mcp/ before first launch.
MCP_DIR="/workspace/tools/ghidra-headless-mcp"
if [[ -f "$MCP_DIR/ghidra_headless_mcp.py" ]]; then
  mkdir -p "$HOME/.config"
  cat > "$HOME/.config/p330re-mcp.json" <<EOF
{
  "mcpServers": {
    "ghidra_headless_mcp": {
      "command": "/opt/re-venv/bin/python3",
      "args": [
        "$MCP_DIR/ghidra_headless_mcp.py",
        "--ghidra-install-dir", "/opt/ghidra"
      ]
    }
  }
}
EOF
  echo "MCP config written to ~/.config/p330re-mcp.json"
else
  echo "WARN: $MCP_DIR not found — skipping MCP seed"
  echo "      Vendor ghidra-headless-mcp into tools/ to enable agent RE."
fi

# 4. Initialize common analysis directories
mkdir -p /workspace/{extracted,ghidra_projects,logs,scripts}

echo "=== post-create complete ==="
# 5. Install project helper scripts
if [[ -f /workspace/scripts/p330re-import.sh ]]; then
  cp /workspace/scripts/p330re-import.sh "$HOME/.local/bin/p330re-import"
  chmod +x "$HOME/.local/bin/p330re-import"
  echo "Installed p330re-import"
else
  echo "WARN: /workspace/scripts/p330re-import.sh not found"
fi