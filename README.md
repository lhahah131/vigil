# `svir` — Server Vigilance & Incident Response

**SVIR** (*Server Vigilance & Incident Response*) is a single-binary Rust tool combining **24/7 Pre-Incident Monitoring (`svir watch`)** with **Post-Incident Linux VPS DFIR (`svir` TUI & `svir mcp-server`)**.

Terminal-first, zero Web UI, zero secret leakage (`<REDACTED>`), and strict read-only evidence integrity (SHA-256 Chain of Custody).

> [!WARNING]
> **Testing & Production Readiness Notice (Lab / Docker Only):**
> `svir` has **not yet been validated in real-world production environments (live VPS or bare-metal servers)**. Current testing is limited to unit/integration tests, local WSL/Linux simulations, and isolated Docker labs (`tests/vps_docker_lab/`).
> Before deploying to any real server, always start with `enabled = false` (**`observe_only`** mode in `policy_contract.toml`), verify `protected` services and `allowlist_infra`, and perform staging tests first.

---

## Core Capabilities

### 1. Pre-Incident 24/7 Watch & Dynamic AI Patrol (`svir watch`)
- **3-Device / Agentless Separation:** Run lightweight 0-token Rust sensors on production VPS hosts (`svir watch install-service`), pull deltas over SSH without opening new ports (`svir watch pull --host user@vps --ai`), or analyze logs agentlessly.
- **Zero-Duplicate Sensors:** Tracks `/proc/net` (`tcp`/`tcp6`) listener deltas, log tails via `(inode, offset)` with logrotate handling, and hidden/web directory hashes.
- **Bounded Dynamic AI Patrol (`--ai --verbose`):** AI can run up to 3 strictly allowlisted read-only follow-up probes (`read_file`, `list_dir`, `inspect_proc`, `check_pkg_owner`) with automatic `<REDACTED>` redaction—never free shell (`sh -c`) or `rm`.
- **Single-Config Policy Guardrails (`policy_contract.toml`):**
  - Fail-safe default: `enabled = false` runs in **`observe_only`** mode.
  - When `enabled = true` and AI confidence `>= 85%`: executes reversible containment (`quarantine_move` with `0600` + manifest for 1-command `restore`, `pause` via `SIGSTOP`, and temporary `block-egress` with TTL + `allowlist_infra` + DNS/loopback protection + circuit breaker). `delete_files` is permanently locked to `false`.
- **Live Chat Sync (`/watch-sync`):** Inside the interactive `svir` TUI, run `/watch-sync` to pull the latest patrol spool directly into your AI chat context without creating duplicate case folders.

### 2. Post-Incident DFIR (`svir` TUI & `svir mcp-server`)
- **Safe Evidence Handling:** SHA-256 Chain of Custody, read-only source archives (`.tar`, `.tar.gz`, `.tgz`, UAC collections, single files, or folders), anti Zip-Slip/symlink extraction, and workspace jail.
- **Native Rust Scanners:** Logs (`var/log/*`), suspicious code/webshells (`var/www`, `tmp`, `dev/shm`, `opt`), OS persistence (`cron`, `systemd`, `authorized_keys`, `ld.so.preload`, UID `0`), local auto-decoders (Base64/Base32/Hex), and atomic UTC timeline export (`json` / `csv`).
- **Optional External Tool Adapters:** Flat 12-tool catalog (`yara`, `fls`, `icat`, `vol`, `strings`, `objdump`, `r2`, `binwalk`, `tesseract`, `pdftotext`, `tshark`, `sqlite3`). Missing tools are reported explicitly as `[MISSING]` / `unavailable`.
- **State Machine & Guardrails:** Sequential phases (`init` → `triage` → `deep_dive` → `synthesis`), role separation (`manager`, `log_surgeon`, `code_surgeon`, `os_surgeon`), tool budgets, `<untrusted_evidence>` prompt-injection wrapping, and delta tracking.

---

## Supported Evidence & Integration Status
| Category | File Types / Artifacts | Status |
|---|---|---|
| **Archives & Folders** | `.tar`, `.tar.gz`, `.tgz`, UAC collections, directories | Integrated (SHA-256 + safe extract) |
| **Logs & OS Persistence** | `auth.log`, `syslog`, `access.log`, `cron`, `systemd`, `authorized_keys`, `ld.so.preload`, `passwd`, `.env` | Integrated (native Rust + `<REDACTED>`) |
| **Scripts & Webshells** | `.php`, `.sh`, `.py`, `.pl`, `.js`, HTML/text | Integrated (native + `yara` + Base64/Base32/Hex decoders) |
| **Binaries & Firmware** | ELF, PE (`.exe`/`.dll`), raw `.bin`/firmware | Integrated (`strings`, `objdump`, `r2`, `binwalk`, read-only Python fallback) |
| **Disk & RAM Dumps** | `.img`, `.dd`, `.raw`, `.mem`, `.vmem`, `.dmp` | Integrated (`fls`/`icat`, `vol` / Volatility 3) |
| **Documents & Images** | `.pdf`, `.png`, `.jpg`, `.jpeg`, `.gif` | Integrated (`pdftotext`, `tesseract` OCR + trailing payload detection) |
| **Network Captures** | `.pcap`, `.pcapng`, `.cap` | Integrated (`tshark` packet dissection + magic bytes + strings) |
| **Databases** | `.db`, `.sqlite`, `.sqlite3`, `.sql` | Integrated (`sqlite3 -readonly` schema inspection + Python `sqlite3` fallback) |

---

## Quick Start

> Full cross-OS setup and troubleshooting: [INSTALL.md](./INSTALL.md) | Watch architecture & security runbook: [docs/watch_architecture.md](./docs/watch_architecture.md), [docs/watch_security.md](./docs/watch_security.md).

### 1. Build & Install
```bash
cargo install --path .
```
Or build the release binary locally:
```bash
cargo build --release
# Binary: ./target/release/svir
```

### 2. Pre-Incident 24/7 Watch (`svir watch`)
```bash
# Create fail-safe policy_contract.toml (starts in observe_only)
svir watch init

# Start 24/7 patrol with dynamic AI & live verbose trace
svir watch start --ai --verbose

# Install as a Linux systemd service (0-token sensor on VPS)
sudo svir watch install-service

# Pull spool deltas from remote VPS hosts over SSH + run AI on Device 2
svir watch pull --host user@IP_VPS --ai
```

### 3. Interactive DFIR Shell (`svir`) & Live Patrol Sync
```bash
# Verify configured AI models
svir mesh-test

# Launch interactive TUI
svir
```
Inside the TUI:
- `/watch-sync` — load the latest `watch_spool.jsonl` directly into chat context.
- `/init-case <id> <path>` — open a forensic case from an archive, file, or folder.
- `/add-model`, `/model`, `/models` — configure Ollama, Colab/OpenAI-compatible API, Groq, Gemini, or OpenRouter.
- `/login <profile>` — store API tokens locally in `auth.json` (`0600`, never in `config.toml`).
- `/capabilities` & `/install-tool <tool>` — check or install optional DFIR binaries.

### 4. MCP Server Mode (`svir mcp-server`)
Copy the entry from [mcp.example.json](./mcp.example.json) into your MCP client (Antigravity, Claude Desktop/Code, Cursor, VS Code), or see [integrations/README.md](./integrations/README.md).

---

## Configuration (`config.toml`) & Security Rules
- Config path: `~/.config/vps-forensic-mcp/config.toml` (Linux/WSL) or `%APPDATA%\vps-forensic-mcp\config.toml` (Windows).
- **Zero credentials in config/logs/state:** store only environment-variable names (`api_key_env`) or `auth_profile` pointing to `auth.json` (`0600`).
- **ToS Warning:** Check each provider's Terms of Service before reusing consumer subscription tokens outside official apps. Prefer official API keys, OpenRouter OAuth PKCE (`/login openrouter`), local Ollama/Colab GPU endpoints, or MCP mode.

## Running Tests
```bash
cargo test
```
