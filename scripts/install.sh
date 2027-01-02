#!/usr/bin/env bash
set -euo pipefail

# One-command installer for Linux / WSL / macOS:
#   ./scripts/install.sh             -> build & install `vigil` into PATH + SHA-256 checksum
#   sudo ./scripts/install.sh --watch    -> also install & start 24/7 Device-1 systemd service (0% AI)
#   sudo ./scripts/install.sh --watch-ai -> also install & start 24/7 Device-2 systemd service (auto AI)

WATCH_MODE=""
for arg in "$@"; do
    case "$arg" in
        --watch) WATCH_MODE="sensor" ;;
        --watch-ai) WATCH_MODE="ai" ;;
        -h|--help)
            echo "Usage: $0 [--watch | --watch-ai]"
            exit 0
            ;;
        *)
            echo "error: unknown flag '$arg' (supported: --watch, --watch-ai)" >&2
            exit 1
            ;;
    esac
done

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REAL_HOME="$HOME"
if [[ -n "${SUDO_USER:-}" ]]; then
    REAL_HOME="$(eval echo "~${SUDO_USER}")"
fi

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$REAL_HOME/.cache/vigil-target}"

if [[ -f "$REAL_HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    source "$REAL_HOME/.cargo/env"
elif [[ -f "$HOME/.cargo/env" ]]; then
    # shellcheck disable=SC1091
    source "$HOME/.cargo/env"
fi

cargo install --path "${REPO_ROOT}" --force --root "$REAL_HOME/.cargo"

BIN_PATH="$REAL_HOME/.cargo/bin/vigil"
SHA_PATH="${BIN_PATH}.sha256"

if [[ ! -f "${BIN_PATH}" ]]; then
    echo "error: installed binary not found at ${BIN_PATH}" >&2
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

echo "[OK] Installed: ${BIN_PATH}"
echo "[OK] Checksum:  ${SHA_PATH}"
cat "${SHA_PATH}"

if [[ -n "${WATCH_MODE}" ]]; then
    if [[ "$(id -u)" -ne 0 ]]; then
        echo "error: --watch / --watch-ai requires sudo/root to install systemd service" >&2
        exit 1
    fi
    install -m 0755 "${BIN_PATH}" /usr/local/bin/vigil
    if [[ "${WATCH_MODE}" == "ai" ]]; then
        /usr/local/bin/vigil watch install-service --ai --bin-path /usr/local/bin/vigil
    else
        /usr/local/bin/vigil watch install-service --bin-path /usr/local/bin/vigil
    fi
fi
