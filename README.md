# `vigil` — Linux VPS Forensic MCP & Orchestrator

Post-incident **DFIR** tool written in Rust for read-only analysis of Linux server/VPS evidence archives (`.tar`, `.tar.gz`, `.tgz`, UAC collections).

## Features
- **Safe Evidence Handling:** SHA-256 Chain of Custody, read-only source archives, anti Zip-Slip/symlink extraction, and workspace jail.
- **Native Rust Scanners:** Logs (`var/log/*`), suspicious code/webshells (`var/www`, `tmp`, `dev/shm`, `opt`), OS persistence (`cron`, `systemd`, `authorized_keys`, `ld.so.preload`, UID `0`), and atomic UTC timeline export (`json` / `csv`).
- **External Tool Adapters (`deep_inspect`):** Optional wrappers for **YARA** (`rules/linux_webshell.yar`), **The Sleuth Kit** (`fls`, `icat`), and **Volatility 3** (`vol`). Missing tools are explicitly reported as `unavailable`.
- **State Machine & Guardrails:** Enforces sequential phases (`init` → `triage` → `deep_dive` → `synthesis`), role isolation (`manager`, `log_surgeon`, `code_surgeon`, `os_surgeon`), tool budgets, secret redaction (`<REDACTED>`), and delta tracking (`seen_by_manager`).
- **Dual Modes:**
  - **Passive MCP Server (`vigil mcp-server`):** Stdio JSON-RPC 2.0 server for Antigravity (`agy`), Claude Desktop, Cursor, or external agent frameworks (including `rea` hand-off for malware/ransomware reverse engineering).
  - **Interactive Terminal Shell (`vigil`):** Slash-command menu (`/`), arrow-key selectors (`/model`, `/mode`, confirmations), token/context window display, and multi-model orchestration via `config.toml`.

## Quick Start

### 1. Build & Install
```bash
cargo install --path .
```
Or use Docker (includes `yara`, `sleuthkit`, and `volatility3`):
```bash
docker build -t vigil-forensics .
```

### 2. Optional External Forensic Tools (Linux / WSL)
```bash
bash scripts/install-tools.sh
vigil capabilities
```

### 3. Connect via MCP (Multi-AI Plugin)
Copy the entry from [mcp.example.json](./mcp.example.json) into your MCP client configuration, or follow [integrations/README.md](./integrations/README.md) (Claude Desktop, Claude Code, Cursor, VS Code, Antigravity).

### 4. AI Skill & Prompts
- **Skill:** [skills/vigil-forensics/SKILL.md](./skills/vigil-forensics/SKILL.md) (on-demand references in `patterns.md` and `references/`).
- **Prompts:** [prompts/README.md](./prompts/README.md) (`single_model.md`, `manager.md`, `surgeons.md`).

### 5. Configuration (`config.toml`)
Copy [config.example.toml](./config.example.toml) to `~/.config/vps-forensic-mcp/config.toml` (Linux/WSL) or `%APPDATA%\vps-forensic-mcp\config.toml` (Windows). Store only environment-variable names (`api_key_env`), never raw API keys.

## Running Tests
```bash
cargo test
```
