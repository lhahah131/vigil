param(
    [ValidateSet("all", "claude-desktop", "claude-code", "cursor", "vscode", "antigravity")]
    [string]$Client = "all",
    [string]$WslUser = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($WslUser)) {
    $detected = wsl.exe -e whoami 2>$null
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($detected)) {
        $WslUser = $detected.Trim()
    } else {
        throw "Tidak bisa mendeteksi username WSL otomatis. Berikan parameter -WslUser <nama>."
    }
}

$VigilBin = "/home/$WslUser/.cargo/bin/vigil"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$SkillSrc = Join-Path $RepoRoot "skills\vigil-forensics"

$StdEntry = [ordered]@{
    command = "wsl.exe"
    args    = @("-e", $VigilBin, "mcp-server")
}

$VsCodeEntry = [ordered]@{
    type    = "stdio"
    command = "wsl.exe"
    args    = @("-e", $VigilBin, "mcp-server")
}

function Merge-McpJson {
    param(
        [string]$Path,
        [string]$RootKey,
        [string]$ServerName,
        [hashtable]$Entry
    )

    if ($DryRun) {
        Write-Host "[DRY-RUN] Akan merge '$ServerName' ($RootKey) -> $Path" -ForegroundColor Cyan
        return
    }

    $dir = Split-Path -Parent $Path
    if (-not (Test-Path $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }

    $obj = @{}
    if (Test-Path $Path) {
        $raw = Get-Content -Path $Path -Raw
        if (-not [string]::IsNullOrWhiteSpace($raw)) {
            $parsed = $raw | ConvertFrom-Json
            foreach ($prop in $parsed.PSObject.Properties) {
                $obj[$prop.Name] = $prop.Value
            }
        }
    }

    $section = @{}
    if ($obj.ContainsKey($RootKey) -and $null -ne $obj[$RootKey]) {
        foreach ($prop in $obj[$RootKey].PSObject.Properties) {
            $section[$prop.Name] = $prop.Value
        }
    }

    $section[$ServerName] = $Entry
    $obj[$RootKey] = $section

    $json = $obj | ConvertTo-Json -Depth 10
    Set-Content -Path $Path -Value $json -Encoding UTF8
    Write-Host "[OK] Merge '$ServerName' -> $Path" -ForegroundColor Green
}

function Copy-Skill {
    param([string]$Dest)

    if (-not (Test-Path $SkillSrc)) {
        Write-Host "[SKIP] Skill source tidak ditemukan: $SkillSrc" -ForegroundColor Yellow
        return
    }
    if ($DryRun) {
        Write-Host "[DRY-RUN] Akan copy skill -> $Dest" -ForegroundColor Cyan
        return
    }
    $parent = Split-Path -Parent $Dest
    if (-not (Test-Path $parent)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    Copy-Item -Path $SkillSrc -Destination $parent -Recurse -Force
    Write-Host "[OK] Copy skill -> $Dest" -ForegroundColor Green
}

$Targets = if ($Client -eq "all") {
    @("claude-desktop", "claude-code", "cursor", "vscode", "antigravity")
} else {
    @($Client)
}

Write-Host "Target WSL binary: $VigilBin" -ForegroundColor Gray

# Ensure vigil binary is installed in WSL (using Linux ext4 target dir to avoid Windows Defender overhead)
# and automatically generate/refresh its SHA-256 checksum.
if ($DryRun) {
    Write-Host "[DRY-RUN] Ensure WSL binary exists (else run cargo install) and write $VigilBin.sha256" -ForegroundColor Yellow
} else {
    wsl.exe --cd "$RepoRoot" -- bash -c '
        set -euo pipefail
        [ -f "$HOME/.cargo/env" ] && source "$HOME/.cargo/env"
        export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/.cache/vigil-target}"
        BIN="$HOME/.cargo/bin/vigil"
        if [ ! -f "$BIN" ]; then
            echo "[INFO] Installing vigil binary into WSL..."
            cargo install --path .
        fi
        if command -v sha256sum >/dev/null 2>&1; then
            (cd "$HOME/.cargo/bin" && sha256sum vigil > vigil.sha256)
        elif command -v shasum >/dev/null 2>&1; then
            (cd "$HOME/.cargo/bin" && shasum -a 256 vigil > vigil.sha256)
        fi
        echo "[OK] SHA-256 ready -> $BIN.sha256"
    '
    if ($LASTEXITCODE -ne 0) {
        throw "Gagal memastikan binary WSL / membuat SHA-256 checksum."
    }
}

foreach ($t in $Targets) {
    switch ($t) {
        "claude-desktop" {
            $cfg = Join-Path $env:APPDATA "Claude\claude_desktop_config.json"
            Merge-McpJson -Path $cfg -RootKey "mcpServers" -ServerName "vigil" -Entry $StdEntry
        }
        "claude-code" {
            $cfg = Join-Path $RepoRoot ".mcp.json"
            Merge-McpJson -Path $cfg -RootKey "mcpServers" -ServerName "vigil" -Entry $StdEntry
            Copy-Skill -Dest (Join-Path $env:USERPROFILE ".claude\skills\vigil-forensics")
        }
        "cursor" {
            $cfg = Join-Path $env:USERPROFILE ".cursor\mcp.json"
            Merge-McpJson -Path $cfg -RootKey "mcpServers" -ServerName "vigil" -Entry $StdEntry
        }
        "vscode" {
            $cfg = Join-Path $RepoRoot ".vscode\mcp.json"
            Merge-McpJson -Path $cfg -RootKey "servers" -ServerName "vigil" -Entry $VsCodeEntry
        }
        "antigravity" {
            $cfg = Join-Path $env:USERPROFILE ".gemini\config\mcp_config.json"
            Merge-McpJson -Path $cfg -RootKey "mcpServers" -ServerName "vigil" -Entry $StdEntry
            Copy-Skill -Dest (Join-Path $env:USERPROFILE ".gemini\config\skills\vigil-forensics")
        }
    }
}
