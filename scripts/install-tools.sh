#!/usr/bin/env bash
set -euo pipefail

# Install external forensic tools (YARA, The Sleuth Kit, Volatility 3, binutils, radare2 + r2ghidra) on Debian/Ubuntu/WSL.
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  yara \
  sleuthkit \
  binutils \
  python3 \
  python3-pip

if ! sudo apt-get install -y --no-install-recommends radare2; then
  git clone --depth 1 https://github.com/radareorg/radare2 /tmp/radare2 \
    && /tmp/radare2/sys/install.sh \
    && rm -rf /tmp/radare2
fi

pip3 install --user --break-system-packages volatility3 || pip3 install --user volatility3
if command -v r2pm >/dev/null 2>&1; then
  r2pm -U && r2pm -ci r2ghidra || echo "  [WARN] r2ghidra install failed (optional)"
fi

echo "Verifying installed tools in PATH:"
for bin in yara fls icat vol strings objdump r2; do
  if command -v "$bin" >/dev/null 2>&1; then
    echo "  [OK] $bin -> $(command -v "$bin")"
  else
    echo "  [MISSING] $bin (ensure ~/.local/bin is in PATH for vol)"
  fi
done
