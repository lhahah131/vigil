# `vigil` — Installation & Debugging Guide

Cross-OS setup and troubleshooting for `vigil` (`vps-forensic-mcp`).

## Choose Your Installation Path
| Mode | What You Need | Needs `config.toml` / LLM API Key? |
|---|---|---|
| **TUI Standalone (`vigil`)** | Binary `vigil` (`cargo install --path .`) | **Yes** |
| **MCP + Skill** *(Antigravity / Copilot / Claude / Cursor)* | Binary `vigil` (runs `vigil mcp-server`) + MCP config + `skills/vigil-forensics/` | **No** (uses your AI client's model) |
| **Docker (All-in-One)** | `docker build -t vigil-forensics .` | Only for TUI |

> **Note:** The Skill alone (`skills/vigil-forensics/`) is not standalone — it calls tools from `vigil mcp-server`.

---

## 1. Linux / WSL (Debian / Ubuntu) — Recommended

### Build & Install
```bash
sudo apt-get update
sudo apt-get install -y build-essential git pkg-config curl
curl https://sh.rustup.rs -sSf | sh
source "$HOME/.cargo/env"

cd '/mnt/d/alat forensik'   # adjust to your repo path
cargo install --path .
```

### Optional External Forensic Tools
```bash
# Check flat per-tool status only ([OK] / [MISSING]):
bash scripts/install-tools.sh
vigil capabilities

# Install only the specific tool(s) needed:
bash scripts/install-tools.sh yara
bash scripts/install-tools.sh strings r2
```
Supported flat tools: `yara`, `fls`, `icat` (`sleuthkit`), `vol` (`volatility3`), `strings`, `objdump` (`binutils`), `r2` (`radare2`, falls back to `sys/install.sh` when `apt` has no candidate + optional `r2pm -ci r2ghidra`), `binwalk`, `tesseract` (`tesseract-ocr`), and `pdftotext` (`poppler-utils`).

### Config
```bash
mkdir -p ~/.config/vps-forensic-mcp
cp config.example.toml ~/.config/vps-forensic-mcp/config.toml
```

---

## 2. macOS (Homebrew)

```bash
brew install rust git
cd /path/to/vigil
cargo install --path .

# Optional external tools
brew install yara sleuthkit binutils radare2 poppler tesseract binwalk
pip3 install --user volatility3
r2pm -U && r2pm -ci r2ghidra   # optional decompiler plugin
vigil capabilities
```

Config path: `~/Library/Application Support/vps-forensic-mcp/config.toml`

---

## 3. Windows Native

```powershell
cd "D:\alat forensik"
cargo install --path .

New-Item -ItemType Directory -Force "$env:APPDATA\vps-forensic-mcp" | Out-Null
Copy-Item config.example.toml "$env:APPDATA\vps-forensic-mcp\config.toml"
```

- Core Rust triage (`auth.log`, code scan, persistence, SHA-256, UTC timeline, auto-decoders) runs natively without external tools.
- For full external tool support (`yara`, `fls`, `icat`, `vol`, `radare2`, `binwalk`, `tesseract`, `pdftotext`), use **WSL** or **Docker**.

---

## 4. Docker

```bash
docker build -t vigil-forensics .
docker run --rm -it -v "$(pwd)/tests:/data:ro" vigil-forensics
```
Includes `yara`, `sleuthkit`, `volatility3`, `tesseract-ocr`, and `poppler-utils`.

---

## 5. MCP Connection Check
1. Copy the config entry from [mcp.example.json](./mcp.example.json) into your MCP client config (Antigravity, Claude Desktop, Claude Code, Cursor, VS Code).
2. On Windows pointing to WSL, use `command: "wsl.exe"` and `args: ["-e", "vigil", "mcp-server"]`.
3. Verify detected tools with `vigil capabilities`.

---

## 6. Debugging & Troubleshooting

| Symptom / Error | Cause | Fix |
|---|---|---|
| Code edits do not take effect in TUI | Running an older `vigil` binary | Check `which vigil` (Linux/WSL) or `where vigil` (Windows), run `cargo install --path .`, then restart `vigil`. |
| `E: Package 'radare2' has no installation candidate` | Debian 13 (trixie) removed `radare2` from default `apt` repos | Install from source: `git clone --depth 1 https://github.com/radareorg/radare2 /tmp/radare2 && /tmp/radare2/sys/install.sh && rm -rf /tmp/radare2`, then `r2pm -U && r2pm -ci r2ghidra`. |
| `/install-tool https://github.com/...` fails (`Cargo.toml` not found) | Repo is a C project, not Rust/Python | Use package name (`/install-tool binutils`) or `bash scripts/install-tools.sh`. For `radare2`, rebuild with the latest `sys/install.sh` fallback. |
| `error: externally-managed-environment` (PEP 668) | Python 3.12/3.13 blocks global `pip3 install` | Use `pipx install <pkg>` or `pip3 install --user --break-system-packages <pkg>`. |
| Tool installed but `unavailable` in `/capabilities` | Binary directory is not in `PATH` | Run `command -v yara fls icat vol strings objdump r2` and `echo "$PATH"`; add `export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"` to your shell profile. |
| `api_key_env` shows `<REDACTED>` or auth fails | Raw API key pasted instead of env var name | Set `api_key_env = "GEMINI_API_KEY"` (name only) in `config.toml`, then export the key in your shell. |
| External binary tool not called in TUI | Missing `CMD` log or binary not rebuilt | Check `CMD <tool>` output during binary inspection and run `cargo test --lib tools::capability`. |
| Compile error after moving/editing prompts | `include_str!` path mismatch | Confirm files live under `prompts/tasks/`, `prompts/tui/`, or `prompts/mcp/`, then run `cargo check && cargo test --lib interface::prompt_library`. |
