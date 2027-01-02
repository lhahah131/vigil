$ErrorActionPreference = "Stop"

# Build release binary and automatically generate SHA-256 checksum next to it.
# Respects $env:CARGO_TARGET_DIR if set.
$TargetDir = if ($env:CARGO_TARGET_DIR) { $env:CARGO_TARGET_DIR } else { "target" }
$BinPath = Join-Path $TargetDir "release\vigil.exe"
$ShaPath = "$BinPath.sha256"

cargo build --release
if ($LASTEXITCODE -ne 0) {
    exit $LASTEXITCODE
}

if (-not (Test-Path -LiteralPath $BinPath)) {
    Write-Error "Release binary not found at $BinPath"
    exit 1
}

$Hash = (Get-FileHash -LiteralPath $BinPath -Algorithm SHA256).Hash.ToLowerInvariant()
$FileName = Split-Path -Leaf $BinPath
Set-Content -LiteralPath $ShaPath -Value "$Hash  $FileName" -Encoding Ascii

Write-Host "[OK] Built:    $BinPath"
Write-Host "[OK] Checksum: $ShaPath"
Write-Host "$Hash  $FileName"
