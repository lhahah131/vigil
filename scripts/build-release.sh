#!/usr/bin/env bash
set -euo pipefail

# Build release binary and automatically generate SHA-256 checksum next to it.
# Respects CARGO_TARGET_DIR (recommended in WSL: export CARGO_TARGET_DIR="$HOME/.cache/vigil-target").
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
BIN_PATH="${TARGET_DIR}/release/vigil"
SHA_PATH="${BIN_PATH}.sha256"

cargo build --release

if [[ ! -f "${BIN_PATH}" ]]; then
    echo "error: release binary not found at ${BIN_PATH}" >&2
    exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
    (cd "$(dirname "${BIN_PATH}")" && sha256sum "$(basename "${BIN_PATH}")" > "$(basename "${SHA_PATH}")")
elif command -v shasum >/dev/null 2>&1; then
    (cd "$(dirname "${BIN_PATH}")" && shasum -a 256 "$(basename "${BIN_PATH}")" > "$(basename "${SHA_PATH}")")
else
    echo "error: neither sha256sum nor shasum found in PATH" >&2
    exit 1
fi

echo "[OK] Built:    ${BIN_PATH}"
echo "[OK] Checksum: ${SHA_PATH}"
cat "${SHA_PATH}"
