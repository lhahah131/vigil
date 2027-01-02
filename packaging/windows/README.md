# Windows Installer Packaging (`.exe` & `.msi`)

Kedua konfigurasi installer sudah disiapkan (tanpa wajib CI):

1. **Build binary release + SHA-256 otomatis terlebih dahulu:**
   ```powershell
   .\scripts\build-release.ps1
   ```
   Output: `target\release\vigil.exe` dan `target\release\vigil.exe.sha256`.

2. **Installer `.exe` (Inno Setup):**
   - Install Inno Setup (`winget install JRSoftware.InnoSetup`)
   - Jalankan:
     ```powershell
     iscc packaging\windows\vigil.iss
     ```
   - Output: `dist\vigil-setup-0.1.0.exe` (user-level, otomatis tambah ke `PATH`, tanpa wajib admin).

3. **Installer `.msi` (WiX / `cargo-wix`):**
   - Install WiX Toolset v3 & `cargo install cargo-wix`
   - Jalankan:
     ```powershell
     cargo wix --nocapture
     ```
   - Menggunakan manifest [wix/main.wxs](../../wix/main.wxs).

> **Catatan Antivirus:** Untuk rilis publik native Windows, disarankan melakukan *code signing* pada `.exe` / `.msi` dan menghindari *packer* (seperti UPX) agar tidak memicu *false positive* SmartScreen/Windows Defender.
