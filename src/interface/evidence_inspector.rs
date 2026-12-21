use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::core::findings::redact_secrets;

use super::decoders::auto_decode_findings;
use super::orchestrator::log_step_done;
use super::tui::log_agent_event;

#[derive(Debug, Clone)]
pub(crate) struct PendingToolRequest {
    pub bin: &'static str,
    pub apt_pkg: &'static str,
    pub reason: String,
}

pub(crate) fn read_evidence_preview(
    dir: &Path,
    max_files: usize,
    max_total_bytes: usize,
) -> (Option<String>, Vec<PendingToolRequest>) {
    let mut files = Vec::new();
    let mut pending = Vec::new();
    collect_files_sorted(dir, &mut files);
    if files.is_empty() {
        return (None, pending);
    }

    let mut out = String::new();
    let mut remaining = max_total_bytes;
    let total_files = files.len();
    let mut shown = 0usize;
    let mut truncated = false;
    for path in files.into_iter().take(max_files) {
        if remaining == 0 {
            truncated = true;
            break;
        }
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        let rel = path
            .strip_prefix(dir)
            .map(|p| p.display().to_string())
            .unwrap_or_else(|_| path.display().to_string());
        let body = redact_secrets(&describe_evidence_file(
            &path,
            &bytes,
            remaining,
            &mut pending,
        ));
        let used = body.len().min(remaining);
        if used < body.len() {
            truncated = true;
        }
        out.push_str(&format!("--- {rel} ---\n{}\n", &body[..used]));
        remaining = remaining.saturating_sub(used);
        shown += 1;
    }
    if total_files > shown {
        truncated = true;
    }
    if truncated {
        out.push_str(&format!(
            "[TRUNCATED: showed {shown}/{total_files} file(s) within {max_total_bytes} byte preview budget — use targeted deep_inspect for low-and-slow or remaining artifacts]\n"
        ));
    }
    let text = if out.is_empty() { None } else { Some(out) };
    (text, pending)
}

pub(crate) fn resolve_pending_tools(pending: &[PendingToolRequest], allow_all: &mut bool) -> bool {
    let mut installed_any = false;
    let mut seen = Vec::new();
    for req in pending {
        if seen.contains(&req.apt_pkg) || tool_exists(req.bin) {
            continue;
        }
        seen.push(req.apt_pkg);
        if prompt_and_install_apt_tool(req.bin, req.apt_pkg, &req.reason, allow_all) {
            installed_any = true;
        }
    }
    installed_any
}

pub(crate) fn detect_magic_type(bytes: &[u8]) -> Option<(&'static str, &'static [&'static str])> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some(("PNG image", &["png"]))
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some(("JPEG image", &["jpg", "jpeg"]))
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some(("GIF image", &["gif"]))
    } else if bytes.starts_with(b"%PDF-") {
        Some(("PDF document", &["pdf"]))
    } else if bytes.starts_with(b"PK\x03\x04") {
        Some((
            "ZIP archive",
            &["zip", "docx", "xlsx", "pptx", "jar", "apk"],
        ))
    } else if bytes.starts_with(&[0x1F, 0x8B]) {
        Some(("GZIP archive", &["gz", "tgz"]))
    } else if bytes.starts_with(b"\x7FELF") {
        Some(("ELF binary", &["elf", "so", "bin", ""]))
    } else if bytes.starts_with(b"MZ") {
        Some(("PE executable", &["exe", "dll", "sys", "bin"]))
    } else if bytes.starts_with(b"SQLite format 3\0") {
        Some(("SQLite database", &["db", "sqlite", "sqlite3"]))
    } else if bytes.starts_with(&[0xD4, 0xC3, 0xB2, 0xA1])
        || bytes.starts_with(&[0xA1, 0xB2, 0xC3, 0xD4])
        || bytes.starts_with(&[0x0A, 0x0D, 0x0D, 0x0A])
    {
        Some(("PCAP/PCAPNG capture", &["pcap", "pcapng", "cap"]))
    } else {
        None
    }
}

pub(crate) fn detect_trailing_payload(kind: &str, bytes: &[u8]) -> Option<String> {
    let (marker_name, after) = match kind {
        "PNG image" => {
            const PNG_END: &[u8] = b"IEND\xAE\x42\x60\x82";
            let pos = bytes.windows(PNG_END.len()).rposition(|w| w == PNG_END)?;
            ("PNG IEND", &bytes[pos + PNG_END.len()..])
        }
        "JPEG image" => {
            const JPEG_END: &[u8] = &[0xFF, 0xD9];
            let pos = bytes.windows(JPEG_END.len()).rposition(|w| w == JPEG_END)?;
            ("JPEG EOI", &bytes[pos + JPEG_END.len()..])
        }
        _ => return None,
    };

    if after.is_empty() || after.iter().all(|&b| b == 0) {
        return None;
    }

    let nested = detect_magic_type(after)
        .map(|(k, _)| k)
        .unwrap_or("raw/text");
    let preview = String::from_utf8_lossy(&after[..after.len().min(512)]);
    let suspicious = [
        "<?php",
        "<script",
        "#!/",
        "eval(",
        "base64_decode",
        "PK\x03\x04",
    ]
    .iter()
    .any(|pat| {
        preview
            .to_ascii_lowercase()
            .contains(&pat.to_ascii_lowercase())
    });
    let tag = if suspicious { " (SUSPICIOUS)" } else { "" };
    Some(format!(
        "[TRAILING PAYLOAD{tag}: {} bytes after {marker_name}; type={nested}]\n{}\n",
        after.len(),
        preview.trim()
    ))
}

fn describe_evidence_file(
    path: &Path,
    bytes: &[u8],
    max_bytes: usize,
    pending: &mut Vec<PendingToolRequest>,
) -> String {
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let fname = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());

    if let Some((kind, valid_exts)) = detect_magic_type(bytes) {
        let mut report = String::new();
        let mismatch = !valid_exts.contains(&ext.as_str());
        let reason = if mismatch {
            format!("{fname} is {kind} (extension mismatch: '.{ext}')")
        } else {
            format!("{fname} is {kind}")
        };
        if mismatch {
            report.push_str(&format!(
                "[MAGIC BYTES: {kind} (EXTENSION MISMATCH: file extension is '.{ext}', size={} bytes)]\n",
                bytes.len()
            ));
        } else {
            report.push_str(&format!(
                "[MAGIC BYTES: {kind}, size={} bytes]\n",
                bytes.len()
            ));
        }

        if matches!(kind, "PNG image" | "JPEG image" | "GIF image") {
            let tool_out = run_readonly_tool(
                "tesseract",
                &[path.to_string_lossy().as_ref(), "stdout", "--psm", "6"],
            );
            match tool_out {
                Some(text) if !text.trim().is_empty() => {
                    report.push_str("[OCR via tesseract — verify glyphs (I/J, 5/S, 0/O, 1/l) if decoding fails]\n");
                    report.push_str(text.trim());
                    report.push('\n');
                }
                Some(_) => report.push_str("[OCR via tesseract: no readable text detected]\n"),
                None => {
                    if !tool_exists("tesseract") {
                        pending.push(PendingToolRequest {
                            bin: "tesseract",
                            apt_pkg: "tesseract-ocr",
                            reason,
                        });
                    }
                    report.push_str(
                        "[TOOL UNAVAILABLE: 'tesseract' is not installed — install tesseract-ocr to extract text from this image]\n",
                    );
                }
            }
        } else if kind == "PDF document" {
            let tool_out = run_readonly_tool("pdftotext", &[path.to_string_lossy().as_ref(), "-"]);
            match tool_out {
                Some(text) if !text.trim().is_empty() => {
                    report.push_str("[TEXT via pdftotext]\n");
                    report.push_str(text.trim());
                    report.push('\n');
                }
                Some(_) => report.push_str("[TEXT via pdftotext: empty output]\n"),
                None => {
                    if !tool_exists("pdftotext") {
                        pending.push(PendingToolRequest {
                            bin: "pdftotext",
                            apt_pkg: "poppler-utils",
                            reason,
                        });
                    }
                    report.push_str(
                        "[TOOL UNAVAILABLE: 'pdftotext' is not installed — install poppler-utils to extract PDF text]\n",
                    );
                }
            }
        } else if matches!(kind, "ELF binary" | "PE executable") {
            let sha =
                crate::core::evidence::sha256_file(path).unwrap_or_else(|_| "unavailable".into());
            report.push_str(&format!(
                "[HANDOFF -> rea: {kind} detected; path='{}' sha256='{sha}' — route to rea for reverse engineering]\n",
                path.display()
            ));
        }

        if let Some(trailing) = detect_trailing_payload(kind, bytes) {
            report.push_str(&trailing);
        }

        let decoded = auto_decode_findings(&report);
        if !decoded.is_empty() {
            report.push_str("[AUTO-DECODED]\n");
            report.push_str(&decoded);
        }

        let strings_preview = extract_printable_strings(bytes, 6, max_bytes / 2);
        if !strings_preview.is_empty() {
            report.push_str("[PRINTABLE STRINGS]\n");
            report.push_str(&strings_preview);
            report.push('\n');
        }
        return report;
    }

    let sample = &bytes[..bytes.len().min(max_bytes)];
    let nul_count = sample.iter().filter(|&&b| b == 0).count();
    if !sample.is_empty() && nul_count * 10 > sample.len() {
        let sha = crate::core::evidence::sha256_file(path).unwrap_or_else(|_| "unavailable".into());
        let mut report = format!(
            "[BINARY DATA: size={} bytes, unknown format]\n[HANDOFF -> rea: unknown/encrypted binary; path='{}' sha256='{sha}' — route to rea if needed]\n",
            bytes.len(),
            path.display()
        );
        let strings_preview = extract_printable_strings(bytes, 6, max_bytes.saturating_sub(128));
        if !strings_preview.is_empty() {
            report.push_str("[PRINTABLE STRINGS]\n");
            report.push_str(&strings_preview);
            report.push('\n');
        }
        return report;
    }

    let mut plain = String::from_utf8_lossy(sample).into_owned();
    let decoded = auto_decode_findings(&plain);
    if !decoded.is_empty() {
        plain.push_str("\n\n[AUTO-DECODED]\n");
        plain.push_str(&decoded);
    }
    plain
}

fn tool_exists(program: &str) -> bool {
    std::process::Command::new("which")
        .arg(program)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn prompt_and_install_apt_tool(
    bin: &str,
    apt_pkg: &str,
    reason: &str,
    allow_all: &mut bool,
) -> bool {
    if cfg!(test) || !cfg!(target_os = "linux") || !tool_exists("apt-get") {
        return false;
    }
    let mut stdout = io::stdout();
    let _ = log_agent_event(&mut stdout, "sys", &format!("detected: {reason}"));

    if *allow_all {
        let _ = log_agent_event(
            &mut stdout,
            "sys",
            &format!("installing '{apt_pkg}' (auto/allow_all)..."),
        );
    } else {
        let title = format!("'{bin}' is missing. Install '{apt_pkg}' now?");
        let choice = super::ui_widgets::select_menu(
            &title,
            &[
                &format!("Allow once — install '{apt_pkg}' and retry"),
                "Allow all (this session) — auto-install missing tools",
                "Skip — continue without this tool",
            ],
            &mut stdout,
        );
        match choice {
            Ok(Some(0)) => {}
            Ok(Some(1)) => {
                *allow_all = true;
                let _ = log_agent_event(
                    &mut stdout,
                    "sys",
                    &format!("allow_all enabled — installing '{apt_pkg}'..."),
                );
            }
            _ => return false,
        }
    }

    let _ = stdout.flush();
    let is_root = std::env::var("EUID")
        .or_else(|_| std::env::var("UID"))
        .map(|v| v == "0")
        .unwrap_or(false);
    let ok = if is_root || !tool_exists("sudo") {
        std::process::Command::new("apt-get")
            .args(["install", "-y", apt_pkg])
            .status()
    } else {
        std::process::Command::new("sudo")
            .args(["apt-get", "install", "-y", apt_pkg])
            .status()
    }
    .map(|s| s.success())
    .unwrap_or(false);

    if ok {
        let _ = log_step_done(
            &mut stdout,
            "sys",
            true,
            &format!("'{apt_pkg}' installed — retrying {bin}"),
        );
    } else {
        let _ = log_step_done(
            &mut stdout,
            "sys",
            false,
            &format!("failed to install '{apt_pkg}' — continuing without {bin}"),
        );
    }
    ok
}

fn run_readonly_tool(program: &str, args: &[&str]) -> Option<String> {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .ok()?;
    if output.status.success() {
        Some(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        None
    }
}

fn extract_printable_strings(bytes: &[u8], min_len: usize, max_out: usize) -> String {
    let mut out = String::new();
    let mut current = String::new();
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            current.push(b as char);
        } else {
            if current.len() >= min_len {
                if out.len() + current.len() + 1 > max_out {
                    break;
                }
                out.push_str(&current);
                out.push('\n');
            }
            current.clear();
        }
    }
    if current.len() >= min_len && out.len() + current.len() + 1 <= max_out {
        out.push_str(&current);
        out.push('\n');
    }
    out
}

fn collect_files_sorted(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut items: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    items.sort();
    for path in items {
        if path.is_dir() {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if matches!(
                name.as_str(),
                ".venv" | "venv" | "node_modules" | "__pycache__" | ".git"
            ) {
                continue;
            }
            collect_files_sorted(&path, out);
        } else if path.is_file() {
            out.push(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_png_magic_bytes_and_extracts_strings() {
        let mut fake_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0dIHDR".to_vec();
        fake_png.extend_from_slice(b"REDLIMIT_TEST_STR\x00\x01");
        let (kind, exts) = detect_magic_type(&fake_png).unwrap();
        assert_eq!(kind, "PNG image");
        assert_eq!(exts, &["png"]);
        assert!(extract_printable_strings(&fake_png, 6, 256).contains("REDLIMIT_TEST_STR"));
    }

    #[test]
    fn detects_trailing_payload_after_png_iend() {
        let mut png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x00IEND\xAE\x42\x60\x82".to_vec();
        png.extend_from_slice(b"<?php system($_GET['c']); ?>");
        let report = detect_trailing_payload("PNG image", &png).unwrap();
        assert!(report.contains("TRAILING PAYLOAD"));
        assert!(report.contains("SUSPICIOUS"));
        assert!(report.contains("PNG IEND"));
    }
}
