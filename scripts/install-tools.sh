#!/usr/bin/env bash
set -euo pipefail

# Install external forensic tools (YARA, The Sleuth Kit, Volatility 3) on Debian/Ubuntu/WSL.
sudo apt-get update
sudo apt-get install -y --no-install-recommends \
  yara \
  sleuthkit \
  python3 \
  python3-pip

pip3 install --user --break-system-packages volatility3 || pip3 install --user volatility3

echo "Verifying installed tools in PATH:"
for bin in yara fls icat vol; do
  if command -v "$bin" >/dev/null 2>&1; then
    echo "  [OK] $bin -> $(command -v "$bin")"
  else
    echo "  [MISSING] $bin (ensure ~/.local/bin is in PATH for vol)"
  fi
done
