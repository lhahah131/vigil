# Rulefile: Guardrails untuk AI Coding Agent

## Identitas dan ruang lingkup

- Bangun alat DFIR pasca-insiden untuk investigasi forensik server/VPS Linux, ditujukan kepada praktisi cybersecurity.
- Implementasi utama menggunakan Rust dan antarmuka terminal: MCP server pasif serta orchestrator CLI/TUI. Jangan menambahkan Web UI.
- Pertahankan bukti sebagai data forensik. Jangan menjalankan payload, mengubah bukti sumber, atau melakukan tindakan remediasi pada host yang diperiksa.
- Keluaran harus ringkas dan teknis: path artefak, inode bila tersedia, rentang baris, timestamp UTC, hash, serta IoC. Hindari narasi edukatif panjang.

## Mode operasi dan pembagian peran

- **Passive MCP Server:** menyediakan tools investigasi untuk klien AI yang dikonfigurasi pengguna. Jangan mengasumsikan penyedia, paket langganan, atau sistem persona tertentu.
- **Interactive Terminal Orchestrator:** menyediakan mode `auto` dan `manual`; mode terpilih dicatat sebagai `execution_mode`.
- Tim terdiri dari satu **Manager** dan tiga **Surgeons**:
  - `manager`: koordinasi, korelasi lintas-peran, keputusan transisi fase, dan sintesis akhir.
  - `log_surgeon`: analisis log dan timeline.
  - `code_surgeon`: analisis file/kode dan artefak web.
  - `os_surgeon`: artefak sistem operasi, persistence, dan artefak volatil yang tersedia.
- Awali sesi dengan `session_handshake`; gunakan `mesh_ping` untuk menguji komunikasi dan mencatat `mesh_ack`. Kegagalan koneksi harus terlihat sebagai status/error, bukan dianggap berhasil.

## Fase investigasi dan otorisasi

Fase hanya boleh maju berurutan:

1. `init`: handshake, pemeriksaan mesh, validasi input kasus, hashing, dan registrasi bukti.
2. `triage`: pemindaian awal dan pengumpulan ringkasan temuan.
3. `deep_dive`: pemeriksaan mendalam yang berjangkar pada temuan triage.
4. `synthesis`: korelasi temuan dan keluaran akhir; tool eksplorasi mentah dikunci.

Implementasikan satu pemeriksa otorisasi pusat:

```rust
validate_tool_access(state: &CaseState, tool: &ToolName, role: &Role)
    -> Result<(), GuardrailError>
```

Panggil validasi **sebelum** akses filesystem, eksekusi tool, mutasi state, atau pemakaian kuota. Tolak tool yang tidak diizinkan pada fase/role aktif dan penolakan karena kuota habis. Error terstruktur harus memuat fase, role, tool yang diminta, alasan, dan `allowed_tools` untuk fase tersebut. Jangan melewati validasi melalui handler alternatif.

Transisi fase harus memvalidasi prasyarat fase dan hanya dapat dilakukan oleh Manager atau mesin orkestrasi yang berwenang. Kegagalan prasyarat tidak boleh mengubah fase. Dalam `synthesis`, hanya pembacaan temuan/delta serta ekspor yang secara eksplisit diizinkan.

## Integritas bukti dan keselamatan filesystem

- Hitung SHA-256 atas setiap arsip/sumber bukti sebelum ekstraksi; catat hash, path sumber, waktu UTC, dan direktori hasil di manifest.
- Jangan menulis ke sumber bukti. Perlakukan input sebagai read-only; direktori hasil ekstraksi dan metadata kasus harus terpisah.
- Cegah Zip-Slip/path traversal: normalisasi path entry, tolak path absolut, prefix/drive yang tidak diharapkan, komponen `..`, dan tujuan yang keluar dari direktori ekstraksi. Pastikan pemeriksaan tetap aman terhadap symlink.
- Ekstraksi arsip harus gagal secara eksplisit jika entry tidak aman atau rusak; jangan mengekstrak sebagian lalu melaporkan sukses.
- Catat tindakan yang mengubah state/manifest sebagai Chain of Custody dengan timestamp UTC dan identitas artefak. Hash arsip sumber; bila file hasil ekstraksi dicatat sebagai bukti, hash file tersebut juga.
- Semua struct state yang dideserialisasi dari input eksternal wajib memakai `#[serde(deny_unknown_fields)]`. Terapkan validasi semantik tambahan untuk enum, path, batas kuota, ID, serta timestamp; Serde saja bukan validasi.
- Jangan menyimpan kredensial/API key di state kasus, log, atau contoh konfigurasi yang dikomit.

## Lintas platform dan dependensi eksternal

- Gunakan `std::path::PathBuf`/`Path` untuk path, bukan manipulasi separator manual.
- Gunakan crate `dirs` atau `directories` untuk lokasi konfigurasi dan data pengguna.
- Ekstraksi tar/gzip dilakukan dengan crate Rust `tar` dan `flate2`; jangan mewajibkan executable tar sistem.
- Deteksi executable eksternal melalui resolver lintas platform (mis. `which`), dukung nama native seperti `yara`/`fls`/`vol` dan akhiran `.exe` pada Windows.
- Path executable boleh dikonfigurasi. Jika binary opsional tidak tersedia, laporkan capability sebagai tidak tersedia dan lanjutkan hanya dengan fallback yang memang aman/tersedia; jangan menyamarkan kegagalan tool sebagai temuan kosong.
- Hindari asumsi bahwa artefak Linux tersedia pada host analisis Windows/macOS. Pemrosesan artefak tetap dilakukan terhadap salinan bukti yang diberikan.

## Kontrak implementasi dan mutu

- Pertahankan tipe eksplisit, error yang dapat ditindaklanjuti, dan pola penamaan yang konsisten dengan modul proyek.
- Semua tool memiliki input terbatas, validasi parameter, otorisasi fase/role, pencatatan kuota, dan output JSON standar sebagaimana dijelaskan di `secemajson.md`.
- `deep_inspect` wajib menerima `ref_finding_id` yang valid sebagai jangkar; tolak referensi yang tidak ada atau tidak relevan.
- Deduplikasi temuan menggunakan fingerprint stabil; jangan menghapus temuan berbeda hanya karena ringkasan teksnya mirip.
- `get_delta_findings` hanya boleh menandai temuan telah dilihat setelah pengiriman berhasil. Jangan mengubah status seen jika serialisasi/pengiriman gagal.
- Tambahkan tes terarah untuk transisi fase, kuota, penolakan parameter/path tidak aman, fingerprint/delta, serta fallback binary yang tidak tersedia.
- Dokumentasikan perubahan kontrak dan jalankan tes/build yang relevan. Jangan memperluas lingkup ke fitur yang tidak diminta.

6. **Two-Tier Execution Sandboxing:**
   - **Tier 1 — Built-in Rust Workspace Jail (Mandatory for MVP):**
     - Lock all archive extraction and file reads strictly inside `workspace/extracted/<artifact_id>/` (canonicalize paths, block `..` traversal, reject external symlinks/hardlinks).
     - Treat source evidence archives as read-only; allow writes only to `workspace/exports/` and `case_state.json`.
     - Run external binaries (`yara`, `fls`, `icat`, `vol`) directly via `std::process::Command` / `tokio::process::Command`—never invoke an interactive shell (`sh -c`, `cmd /c`)—with explicit timeouts and bounded stdout/stderr caps.
   - **Tier 2 — Container Sandbox (Optional / Post-MVP):**
     - Keep Docker/container isolation strictly optional (never required for MVP core workflows).
     - If enabled via configuration, run external forensic wrappers inside an ephemeral container with networking disabled (`--network none`) and evidence mounted read-only.
