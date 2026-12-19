# Integrasi Multi-AI Plugin (`vigil`)

Repo ini sudah dikemas dengan **manifest plugin standar** di root sehingga bisa langsung dipasang dari Git tanpa konfigurasi manual yang rumit.

## 1. Install Binary `vigil` (sekali saja)

```bash
# Langsung dari GitHub (tanpa clone manual)
cargo install --git https://github.com/lhahah131/vigil

# Atau dari folder lokal (Linux / WSL)
cargo install --path .
```

## 2. Pasang Sebagai Plugin

### Claude Code (Plugin Marketplace)
```text
/plugin marketplace add lhahah131/vigil
/plugin install vigil
```
Menggunakan [.claude-plugin/marketplace.json](../.claude-plugin/marketplace.json), [.claude-plugin/plugin.json](../.claude-plugin/plugin.json), [.mcp.json](../.mcp.json), dan `skills/vigil-forensics/`.

### Antigravity (`agy`)
Repo ini sudah memiliki [plugin.json](../plugin.json), [mcp_config.json](../mcp_config.json), dan `skills/vigil-forensics/` di root — siap dipasang langsung sebagai plugin (salin atau clone repo ke `%USERPROFILE%\.gemini\config\plugins\vigil-forensics` di Windows atau `~/.gemini/config/plugins/vigil-forensics` di Linux/WSL).

### Claude Desktop / Cursor / VS Code (MCP)
| AI Client | File Config | Template |
|---|---|---|
| **Claude Desktop** | `%APPDATA%\Claude\claude_desktop_config.json` | [claude_desktop_config.json](./claude-desktop/claude_desktop_config.json) |
| **Cursor** | `%USERPROFILE%\.cursor\mcp.json` (atau `.cursor/mcp.json`) | [mcp.json](./cursor/mcp.json) |
| **VS Code (Copilot)** | `.vscode/mcp.json` | [mcp.json](./vscode/mcp.json) |

### Otomatis di Windows + WSL (opsional)
```powershell
# Preview dulu
.\scripts\install-plugin.ps1 -Client all -DryRun

# Merge aman ke semua client yang tersedia
.\scripts\install-plugin.ps1 -Client all
```

> Untuk pengguna Windows + WSL yang memanggil binary di dalam WSL, ganti `"command": "vigil", "args": ["mcp-server"]` menjadi `"command": "wsl.exe", "args": ["-e", "/home/<USERNAME>/.cargo/bin/vigil", "mcp-server"]`.

## Contoh Prompt Setelah Terpasang
> Investigasi `/mnt/d/evidence/vps-01.tar.gz` sebagai `case_id: INC-2026-01` menggunakan `vigil-forensics`, fokus pada initial access dan persistence, lalu ekspor timeline UTC ke JSON.
