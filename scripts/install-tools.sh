#!/usr/bin/env bash
set -euo pipefail

# Flat per-tool status checker and selective installer for Vigil DFIR external tools (Debian/Ubuntu/WSL).
# Usage:
#   bash scripts/install-tools.sh                 # Check status only ([OK] / [MISSING])
#   bash scripts/install-tools.sh status          # Check status only
#   bash scripts/install-tools.sh <tool> [...]    # Install only the requested tool(s)
#
# Supported tools:
#   yara fls icat vol strings objdump r2 binwalk tesseract pdftotext tshark sqlite3

ALL_TOOLS=(yara fls icat vol strings objdump r2 binwalk tesseract pdftotext tshark sqlite3)
APT_UPDATED=0

print_status() {
  echo "External tool status (flat per-tool):"
  local bin
  for bin in "${ALL_TOOLS[@]}"; do
    if command -v "$bin" >/dev/null 2>&1; then
      echo "  [OK] $bin -> $(command -v "$bin")"
    else
      echo "  [MISSING] $bin"
    fi
  done
}

ensure_apt_updated() {
  if [ "$APT_UPDATED" -eq 0 ]; then
    sudo apt-get update
    APT_UPDATED=1
  fi
}

install_apt_pkg() {
  local pkg="$1"
  ensure_apt_updated
  sudo apt-get install -y --no-install-recommends "$pkg"
}

install_radare2() {
  ensure_apt_updated
  if ! sudo apt-get install -y --no-install-recommends radare2; then
    local tmp_dir
    tmp_dir="$(mktemp -d)"
    git clone --depth 1 https://github.com/radareorg/radare2 "$tmp_dir/radare2" \
      && "$tmp_dir/radare2/sys/install.sh"
    rm -rf "$tmp_dir"
  fi
  if command -v r2pm >/dev/null 2>&1; then
    r2pm -U && r2pm -ci r2ghidra || echo "  [WARN] r2ghidra install failed (optional)"
  fi
}

install_volatility3() {
  install_apt_pkg python3
  install_apt_pkg python3-pip
  pip3 install --user --break-system-packages volatility3 || pip3 install --user volatility3
}

install_one() {
  local target="$1"
  case "$target" in
    yara)
      install_apt_pkg yara
      ;;
    fls|icat|sleuthkit)
      install_apt_pkg sleuthkit
      ;;
    vol|volatility3)
      install_volatility3
      ;;
    strings|objdump|binutils)
      install_apt_pkg binutils
      ;;
    r2|radare2|r2ghidra)
      install_radare2
      ;;
    binwalk)
      install_apt_pkg binwalk
      ;;
    tesseract|tesseract-ocr)
      install_apt_pkg tesseract-ocr
      ;;
    pdftotext|poppler-utils)
      install_apt_pkg poppler-utils
      ;;
    tshark|wireshark)
      ensure_apt_updated
      sudo DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tshark
      ;;
    sqlite3|sqlite)
      install_apt_pkg sqlite3
      ;;
    *)
      echo "  [ERROR] Unknown tool '$target'." >&2
      echo "  Supported tools: ${ALL_TOOLS[*]}" >&2
      return 1
      ;;
  esac
}

if [ "$#" -eq 0 ] || [ "$1" = "status" ] || [ "$1" = "--status" ]; then
  print_status
  exit 0
fi

for tool in "$@"; do
  echo "Installing '$tool'..."
  install_one "$tool"
done

echo ""
print_status
