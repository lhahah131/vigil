# `vigil` — Linux VPS DFIR CLI & MCP Server

Post-incident **DFIR** tool written in Rust for read-only triage and analysis of Linux VPS evidence archives (`.tar`, `.tar.gz`, `.tgz`, UAC collections, single files, or folders).

## Features
- **Safe Evidence Handling:** SHA-256 Chain of Custody, read-only source archives, anti Zip-Slip/symlink extraction (including `./`-prefixed tar entries), and workspace jail.
- **Native Rust Scanners:** Logs (`var/log/*`), suspicious code/webshells (`var/www`, `tmp`, `dev/shm`, `opt`), OS persistence (`cron`, `systemd`, `authorized_keys`, `ld.so.preload`, UID `0`), and atomic UTC timeline export (`json` / `csv`).
- **External Tool Adapters (`deep_inspect`):** Optional wrappers for **YARA** (`rules/linux_webshell.yar`), **The Sleuth Kit** (`fls`, `icat`), **Volatility 3** (`vol`), and binary analysis tools (`strings`, `objdump`, `r2`/`r2ghidra` with `--` before target paths and 80-line bounded previews). Missing tools are explicitly reported as `unavailable`.
- **State Machine & Guardrails:** Enforces sequential phases (`init` → `triage` → `deep_dive` → `synthesis`), role separation (`manager`, `log_surgeon`, `code_surgeon`, `os_surgeon`), tool budgets, secret redaction (`<REDACTED>`), and delta tracking (`seen_by_manager`).
- **Two Modes:**
  - **MCP Server (`vigil mcp-server`):** Stdio JSON-RPC 2.0 server for Antigravity, Claude Desktop, Claude Code, Cursor, or VS Code.
  - **Terminal Shell (`vigil`):** Interactive slash-command shell (`/`), single-model or parallel role routing via `config.toml`, local auto-decoders (Base64/Base32/Hex), on-demand binary inspection (`file`, `binwalk`, `objdump`/`r2`), and `/install-tool <pkg|git_url>`.

## Quick Start

> Full cross-OS setup and troubleshooting: [INSTALL.md](./INSTALL.md).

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
`scripts/install-tools.sh` installs `yara`, `sleuthkit`, `binutils` (`strings`, `objdump`), `radare2` (falls back to `sys/install.sh` when `apt` has no candidate, e.g., Debian 13) + optional `r2ghidra`, and `volatility3`.

### 3. Connect via MCP
Copy the entry from [mcp.example.json](./mcp.example.json) into your MCP client configuration, or follow [integrations/README.md](./integrations/README.md).

### 4. AI Skill & Prompts
- **Skill:** [skills/vigil-forensics/SKILL.md](./skills/vigil-forensics/SKILL.md) (on-demand references in `patterns.md` and `references/`).
- **Prompts:** [prompts/README.md](./prompts/README.md)
  - `prompts/tasks/` — shared DFIR task guides (`vps_ir.md`, `log_triage.md`, `malware_triage.md`, `persistence_audit.md`, `evidence_review.md`, `flag_verification.md`, `timeline_correlation.md`).
  - `prompts/tui/` — internal TUI shell role & runtime rules (`analyst.md`, `surgeon.md`, `manager.md`, `runtime_rules.md`).
  - `prompts/mcp/` — internal MCP workflow prompts (`single_model.md`, `manager.md`, `surgeons.md`).

### 5. Configuration (`config.toml`)
Copy [config.example.toml](./config.example.toml) to `~/.config/vps-forensic-mcp/config.toml` (Linux/WSL) or `%APPDATA%\vps-forensic-mcp\config.toml` (Windows). Store only environment-variable names (`api_key_env`), never raw API keys.

## Operational Notes & Limitations
- **Cross-OS Compatibility:** All external tools (`yara`, `fls`, `icat`, `vol`, `strings`, `objdump`, `r2`, `binwalk`, `tesseract-ocr`, `poppler-utils`) are **optional**. Missing tools are reported explicitly as `unavailable` / `TOOL UNAVAILABLE` via `vigil capabilities` and never treated as clean results.
  - **Linux / WSL (Recommended):** Full native & external tool support; Windows paths (`D:\...`) auto-convert to `/mnt/d/...` on WSL.
  - **Docker:** Ships with `yara`, `sleuthkit`, `volatility3`, `tesseract-ocr`, and `poppler-utils` pre-installed.
  - **macOS / Windows Native:** Core Rust triage, SHA-256, magic bytes, and UTC timeline work natively; optional CLI tools must be in `PATH`.
- **MCP Mode Recommendation:** Use **single-model sequential** ([prompts/mcp/single_model.md](./prompts/mcp/single_model.md)) as the default for MCP clients. Reserve **multi-subagent parallel** for clients that run separate isolated subagents.
- **Prompt Injection Defense & Scope Transparency:** Evidence previews are wrapped inside `<untrusted_evidence>...</untrusted_evidence>` and treated strictly as inert data. Preview outputs are bounded (marked `[TRUNCATED]` when exceeded) — use targeted `deep_inspect` for large archives and always report missing artifacts (e.g., no RAM dump or full disk image) as blind spots.

## Running Tests
```bash
cargo test
```
