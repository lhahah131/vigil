# `vigil` — Linux VPS DFIR CLI & MCP Server

Post-incident **DFIR** tool written in Rust for read-only triage and analysis of Linux VPS evidence archives (`.tar`, `.tar.gz`, `.tgz`, UAC collections, single files, or folders).

## Features
- **Safe Evidence Handling:** SHA-256 Chain of Custody, read-only source archives, anti Zip-Slip/symlink extraction (including `./`-prefixed tar entries), and workspace jail.
- **Native Rust Scanners:** Logs (`var/log/*`), suspicious code/webshells (`var/www`, `tmp`, `dev/shm`, `opt`), OS persistence (`cron`, `systemd`, `authorized_keys`, `ld.so.preload`, UID `0`), and atomic UTC timeline export (`json` / `csv`).
- **External Tool Adapters (`deep_inspect` & TUI):** Optional wrappers for the flat 12-tool catalog (`yara`, `fls`, `icat`, `vol`, `strings`, `objdump`, `r2`, `binwalk`, `tesseract`, `pdftotext`, `tshark`, `sqlite3`). Missing tools are explicitly reported as `[MISSING]` / `unavailable` and never treated as clean results.
- **State Machine & Guardrails:** Enforces sequential phases (`init` → `triage` → `deep_dive` → `synthesis`), role separation (`manager`, `log_surgeon`, `code_surgeon`, `os_surgeon`), tool budgets, secret redaction (`<REDACTED>`), and delta tracking (`seen_by_manager`).
- **Two Modes:**
  - **MCP Server (`vigil mcp-server`):** Stdio JSON-RPC 2.0 server for Antigravity, Claude Desktop, Claude Code, Cursor, or VS Code. Includes `install_tool` (status check when omitted/`"status"`, or single allowlisted tool install).
  - **Terminal Shell (`vigil`):** Interactive slash-command shell (`/` with `@` path autocomplete), single-model or parallel role routing via `config.toml`, local auto-decoders (Base64/Base32/Hex), evidence-first selective binary inspection (`file` by default; `binwalk`/`objdump`/`r2` on request), `/capabilities`, `/install-tool <tool|pkg|git_url>`, and in-memory `/web`.

## Supported Evidence & Integration Status
| Category | File Types / Artifacts | Status |
|---|---|---|
| **Archives & Folders** | `.tar`, `.tar.gz`, `.tgz`, UAC collections, directories | Integrated (SHA-256 + safe extract) |
| **Logs & OS Persistence** | `auth.log`, `syslog`, `access.log`, `cron`, `systemd`, `authorized_keys`, `ld.so.preload`, `passwd`, `.env` | Integrated (native Rust + redaction) |
| **Scripts & Webshells** | `.php`, `.sh`, `.py`, `.pl`, `.js`, HTML/text | Integrated (native + `yara` + Base64/Base32/Hex decoders) |
| **Binaries & Firmware** | ELF, PE (`.exe`/`.dll`), raw `.bin`/firmware | Integrated (`strings`, `objdump`, `r2`, `binwalk`, read-only Python fallback) |
| **Disk & RAM Dumps** | `.img`, `.dd`, `.raw`, `.mem`, `.vmem`, `.dmp` | Integrated (`fls`/`icat`, `vol` / Volatility 3) |
| **Documents & Images** | `.pdf`, `.png`, `.jpg`, `.jpeg`, `.gif` | Integrated (`pdftotext`, `tesseract` OCR + trailing payload detection) |
| **Network Captures** | `.pcap`, `.pcapng`, `.cap` | Integrated (`tshark` packet dissection + magic bytes + strings) |
| **Databases** | `.db`, `.sqlite`, `.sqlite3`, `.sql` | Integrated (`sqlite3 -readonly` schema inspection + Python `sqlite3` fallback; `.sql` plain-text + auto-decode) |

## Architecture

[![Architecture diagram of lhahah131/vigil](https://gitdiagram.com/lhahah131/vigil/diagram.png)](https://gitdiagram.com/lhahah131/vigil?utm_source=readme&utm_medium=picture)

## Quick Start

> Full cross-OS setup and troubleshooting: [INSTALL.md](./INSTALL.md).

### Choose Your Mode
| Mode | What to Install | Needs `config.toml` / LLM API Key? | Best For |
|---|---|---|---|
| **TUI Standalone (`vigil`)** | Binary `vigil` (`cargo install --path .`) | **Yes** (Gemini / Groq / OpenRouter / Ollama) | Direct terminal DFIR shell without an IDE |
| **MCP + Skill** *(Antigravity, Copilot, Claude, Cursor)* | Binary `vigil` (for `vigil mcp-server`) + MCP config + `skills/vigil-forensics/` | **No** (uses your AI client's model) | IDE / AI-client workflows (no need to open TUI) |
| **Docker (All-in-One)** | `docker build -t vigil-forensics .` (+ Skill if via AI client) | Only if running TUI inside container | Zero-setup external tools (`yara`, `sleuthkit`, `volatility3`, `tesseract`, `pdftotext`) |

### 1. Build & Install
```bash
cargo install --path .
```
Or use Docker (includes `yara`, `sleuthkit`, `volatility3`, `tesseract-ocr`, and `poppler-utils`):
```bash
docker build -t vigil-forensics .
```

### 2. Optional External Forensic Tools (Linux / WSL)
```bash
# Status-only flat check ([OK] / [MISSING]) — does NOT install anything:
bash scripts/install-tools.sh
vigil capabilities

# Install only the specific tool(s) needed by your evidence:
bash scripts/install-tools.sh yara
bash scripts/install-tools.sh strings r2
```
Supported flat tool names: `yara`, `fls`, `icat`, `vol`, `strings`, `objdump`, `r2` (falls back to `sys/install.sh` when `apt` has no candidate + optional `r2ghidra`), `binwalk`, `tesseract`, `pdftotext`, `tshark`, and `sqlite3`.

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
- **Cross-OS Compatibility:** All 12 external tools (`yara`, `fls`, `icat`, `vol`, `strings`, `objdump`, `r2`, `binwalk`, `tesseract`, `pdftotext`, `tshark`, `sqlite3`) are **optional**. Missing tools are reported explicitly as `[MISSING]` / `unavailable` via `vigil capabilities`, `/capabilities`, or `install_tool` and never treated as clean results.
  - **Linux / WSL (Recommended):** Full native & external tool support; Windows paths (`D:\...`) auto-convert to `/mnt/d/...` on WSL.
  - **Docker:** Ships with `yara`, `sleuthkit`, `volatility3`, `tesseract-ocr`, and `poppler-utils` pre-installed.
  - **macOS / Windows Native:** Core Rust triage, SHA-256, magic bytes, and UTC timeline work natively; optional CLI tools must be in `PATH`.
- **MCP Mode Recommendation:** Use **single-model sequential** ([prompts/mcp/single_model.md](./prompts/mcp/single_model.md)) as the default for MCP clients. Reserve **multi-subagent parallel** for clients that run separate isolated subagents.
- **Prompt Injection Defense & Scope Transparency:** Evidence previews are wrapped inside `<untrusted_evidence>...</untrusted_evidence>` and treated strictly as inert data. Preview outputs are bounded and ranked by weighted prompt relevance (marked `[TRUNCATED]` when exceeded). Use `@` in TUI for path picking (`/cd` and `/ls` were removed). Web fallback notes stay strictly in-memory in the current chat context window.

## Running Tests
```bash
cargo test
```
