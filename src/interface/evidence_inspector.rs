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
    let (text, pending, _) = read_evidence_preview_for_prompt(dir, "", max_files, max_total_bytes);
    (text, pending)
}

pub(crate) fn read_evidence_preview_for_prompt(
    dir: &Path,
    prompt: &str,
    max_files: usize,
    max_total_bytes: usize,
) -> (Option<String>, Vec<PendingToolRequest>, Vec<String>) {
    let mut files = Vec::new();
    let mut pending = Vec::new();
    collect_files_sorted(dir, &mut files);
    let keywords: Vec<String> = prompt
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '_' | '-' | '/'))
        .map(|s| s.trim_start_matches('@').to_ascii_lowercase())
        .filter(|s| s.len() >= 3)
        .collect();
    files.sort_by_key(|p| {
        let rel = p
            .strip_prefix(dir)
            .unwrap_or(p)
            .to_string_lossy()
            .to_ascii_lowercase();
        let prompt_match = u8::from(!keywords.iter().any(|kw| rel.contains(kw)));
        (prompt_match, evidence_priority(p), p.clone())
    });
    if files.is_empty() {
        return (None, pending, Vec::new());
    }

    let mut out = String::new();
    let mut loaded_names = Vec::new();
    let mut remaining = max_total_bytes;
    let total_files = files.len();
    let target_count = total_files.min(max_files).max(1);
    let per_file_cap = (max_total_bytes / target_count).max(1200);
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
        let file_budget = remaining.min(per_file_cap);
        let body = redact_secrets(&describe_evidence_file(
            &path,
            &bytes,
            file_budget.max(4096),
            &mut pending,
        ));
        let snippet = if body.len() <= file_budget {
            body
        } else {
            truncated = true;
            clip_head_tail(&body, file_budget)
        };
        out.push_str(&format!("--- {rel} ---\n{snippet}\n"));
        remaining = remaining.saturating_sub(snippet.len());
        loaded_names.push(rel);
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
    (text, pending, loaded_names)
}

fn clip_head_tail(text: &str, max_bytes: usize) -> String {
    if text.len() <= max_bytes || max_bytes < 64 {
        return text.chars().take(max_bytes).collect();
    }
    let marker = "\n[... middle omitted ...]\n";
    let avail = max_bytes.saturating_sub(marker.len());
    let head_len = (avail * 60) / 100;
    let tail_len = avail.saturating_sub(head_len);
    let head_end = text
        .char_indices()
        .map(|(i, c)| i + c.len_utf8())
        .take_while(|&n| n <= head_len)
        .last()
        .unwrap_or(0);
    let tail_target = text.len().saturating_sub(tail_len);
    let tail_start = text
        .char_indices()
        .map(|(i, _)| i)
        .find(|&i| i >= tail_target)
        .unwrap_or(text.len());
    if head_end >= tail_start {
        return text.to_string();
    }
    format!("{}{marker}{}", &text[..head_end], &text[tail_start..])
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
            inspect_binary_on_demand(path, &mut report, pending, max_bytes / 2);
        }

        if let Some(trailing) = detect_trailing_payload(kind, bytes) {
            report.push_str(&trailing);
        }

        let strings_preview = extract_printable_strings(bytes, 6, max_bytes / 2);
        if !strings_preview.is_empty() {
            report.push_str("[PRINTABLE STRINGS]\n");
            report.push_str(&strings_preview);
            report.push('\n');
        }

        let decoded = auto_decode_findings(&report);
        if !decoded.is_empty() {
            report.push_str("[AUTO-DECODED]\n");
            report.push_str(&decoded);
        }
        return report;
    }

    let sample = &bytes[..bytes.len().min(max_bytes)];
    let nul_count = sample.iter().filter(|&&b| b == 0).count();
    let non_text = sample
        .iter()
        .filter(|&&b| !matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7e))
        .count();
    let is_binary_ext = matches!(ext.as_str(), "bin" | "raw" | "img" | "dmp" | "mem");
    if !sample.is_empty()
        && (is_binary_ext || nul_count * 10 > sample.len() || non_text * 4 > sample.len())
    {
        let sha = crate::core::evidence::sha256_file(path).unwrap_or_else(|_| "unavailable".into());
        let mut report = format!(
            "[BINARY DATA: size={} bytes, unknown format]\n[HANDOFF -> rea: unknown/encrypted binary; path='{}' sha256='{sha}' — route to rea if needed]\n",
            bytes.len(),
            path.display()
        );
        inspect_binary_on_demand(path, &mut report, pending, max_bytes / 2);
        let strings_preview = extract_printable_strings(bytes, 6, max_bytes.saturating_sub(128));
        if !strings_preview.is_empty() {
            report.push_str("[PRINTABLE STRINGS]\n");
            report.push_str(&strings_preview);
            report.push('\n');
        }
        let decoded = auto_decode_findings(&report);
        if !decoded.is_empty() {
            report.push_str("[AUTO-DECODED]\n");
            report.push_str(&decoded);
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
    let has_pkg_mgr = (cfg!(target_os = "linux") && tool_exists("apt-get"))
        || (cfg!(target_os = "macos") && tool_exists("brew"))
        || (cfg!(target_os = "windows") && tool_exists("winget"));
    if cfg!(test) || !has_pkg_mgr {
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
    let ok = run_pkg_install(apt_pkg);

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

fn inspect_binary_on_demand(
    path: &Path,
    report: &mut String,
    pending: &mut Vec<PendingToolRequest>,
    max_tool_bytes: usize,
) {
    let p = path.to_string_lossy();
    let cap = max_tool_bytes.max(512);
    if let Some(out) = run_readonly_tool_bounded("file", &["-b", p.as_ref()], cap) {
        let trimmed = out.trim();
        if !trimmed.is_empty() {
            report.push_str(&format!("[FILE]: {trimmed}\n"));
        }
    }
    if crate::tools::capability::CapabilitiesReport::detect_optional("binwalk").is_available() {
        if let Some(out) = run_readonly_tool_bounded("binwalk", &["-q", p.as_ref()], cap) {
            let trimmed = out.trim();
            if !trimmed.is_empty() {
                report.push_str("[BINWALK]\n");
                report.push_str(trimmed);
                report.push('\n');
            }
        }
    } else {
        pending.push(PendingToolRequest {
            bin: "binwalk",
            apt_pkg: "binwalk",
            reason: format!("binary carving scan for {}", path.display()),
        });
        report.push_str("[TOOL UNAVAILABLE: 'binwalk' not installed — install binwalk for embedded file carving]\n");
    }
    if crate::tools::capability::CapabilitiesReport::detect_optional("rea").is_available() {
        if let Some(out) = run_readonly_tool_bounded("rea", &[p.as_ref()], cap) {
            let trimmed = out.trim();
            if !trimmed.is_empty() {
                report.push_str("[REA]\n");
                report.push_str(trimmed);
                report.push('\n');
            }
        }
    } else {
        let mut ran_fallback = false;
        for (bin, apt_pkg, label, args) in [
            ("objdump", "binutils", "OBJDUMP", vec!["-d", "--", p.as_ref()]),
            ("r2", "radare2", "R2GHIDRA", vec!["-q", "-c", "aaa; pdg @ main", "--", p.as_ref()]),
        ] {
            if crate::tools::capability::CapabilitiesReport::detect_optional(bin).is_available() {
                if let Some(out) = run_readonly_tool_bounded(bin, &args, cap) {
                    let trimmed = out.trim();
                    if !trimmed.is_empty() {
                        report.push_str(&format!("[{label}]\n{trimmed}\n"));
                        ran_fallback = true;
                    }
                }
            } else {
                pending.push(PendingToolRequest {
                    bin,
                    apt_pkg,
                    reason: format!("binary RE analysis for {}", path.display()),
                });
            }
        }
        if !ran_fallback {
            report.push_str("[TOOL UNAVAILABLE: 'objdump'/'r2' not available in PATH — run /install-tool binutils or /install-tool radare2]\n");
        }
    }
}

fn run_pkg_install(pkg: &str) -> bool {
    if cfg!(target_os = "macos") && tool_exists("brew") {
        return std::process::Command::new("brew")
            .args(["install", pkg])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    if cfg!(target_os = "windows") && tool_exists("winget") {
        return std::process::Command::new("winget")
            .args(["install", "--exact", "--accept-package-agreements", pkg])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    let is_root = std::env::var("EUID")
        .or_else(|_| std::env::var("UID"))
        .map(|v| v == "0")
        .unwrap_or(false);
    let ok = if is_root || !tool_exists("sudo") {
        std::process::Command::new("apt-get")
            .args(["install", "-y", pkg])
            .status()
    } else {
        std::process::Command::new("sudo")
            .args(["apt-get", "install", "-y", pkg])
            .status()
    }
    .map(|s| s.success())
    .unwrap_or(false);
    if !ok && pkg == "radare2" {
        return install_radare2_from_source();
    }
    ok
}

fn install_radare2_from_source() -> bool {
    if !tool_exists("git") {
        return false;
    }
    let dir = std::env::temp_dir().join(format!("vigil-radare2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cloned = std::process::Command::new("git")
        .args(["clone", "--depth", "1", "https://github.com/radareorg/radare2"])
        .arg(&dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !cloned {
        let _ = std::fs::remove_dir_all(&dir);
        return false;
    }
    let installed = std::process::Command::new(dir.join("sys/install.sh"))
        .current_dir(&dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&dir);
    if installed && tool_exists("r2pm") {
        let _ = std::process::Command::new("r2pm").args(["-U"]).status();
        let _ = std::process::Command::new("r2pm").args(["-ci", "r2ghidra"]).status();
    }
    installed
}

pub(crate) fn install_operator_target(target: &str) -> Result<String, String> {
    if target.is_empty()
        || target.bytes().any(|b| b.is_ascii_control() || matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'>' | b'<'))
    {
        return Err("invalid target: unsafe characters".to_string());
    }
    if target.trim_end_matches('/').ends_with("radareorg/radare2") {
        return if install_radare2_from_source() {
            Ok("installed radare2 from source (+ attempted r2ghidra)".to_string())
        } else {
            Err("failed to install radare2 from source (ensure git and build tools are available)".to_string())
        };
    }
    if target.starts_with("https://") || target.starts_with("http://") {
        // ponytail: tries cargo then pipx/pip3 directly; add Makefile/cmake if non-Rust/Python tools need it
        if tool_exists("cargo")
            && std::process::Command::new("cargo")
                .args(["install", "--git", target])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        {
            return Ok(format!("installed via cargo from {target}"));
        }
        let pip_url = format!("git+{target}");
        for (bin, args) in [
            ("pipx", vec!["install", pip_url.as_str()]),
            ("pip3", vec!["install", "--user", pip_url.as_str()]),
        ] {
            if tool_exists(bin)
                && std::process::Command::new(bin)
                    .args(&args)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            {
                return Ok(format!("installed via {bin} from {target}"));
            }
        }
        return Err(format!("could not auto-install git repo {target} (tried cargo/pipx/pip3)"));
    }
    if run_pkg_install(target) {
        Ok(format!("installed package '{target}'"))
    } else {
        Err(format!("package install failed for '{target}'"))
    }
}

fn run_readonly_tool_bounded(program: &str, args: &[&str], max_bytes: usize) -> Option<String> {
    let text = run_readonly_tool(program, args)?;
    if text.len() <= max_bytes {
        return Some(text);
    }
    let end = text
        .char_indices()
        .map(|(i, c)| i + c.len_utf8())
        .take_while(|&n| n <= max_bytes)
        .last()
        .unwrap_or(0);
    Some(format!("{}\n[TRUNCATED]", &text[..end]))
}

fn run_readonly_tool(program: &str, args: &[&str]) -> Option<String> {
    use std::io::Read;
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    let mut child = std::process::Command::new(program)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout_pipe = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut timed_out = false;
    let status = loop {
        if crate::agents::llm_client::is_cancelled() || Instant::now() >= deadline {
            timed_out = true;
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        match child.try_wait() {
            Ok(Some(s)) => break Some(s),
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
            Err(_) => break None,
        }
    };
    let ok = status.is_some_and(|s| s.success());
    let stdout_text = String::from_utf8_lossy(&reader.join().unwrap_or_default()).into_owned();
    if !cfg!(test) && io::IsTerminal::is_terminal(&io::stdout()) {
        let preview_args: Vec<&str> = args
            .iter()
            .map(|a| Path::new(a).file_name().and_then(|n| n.to_str()).unwrap_or(a))
            .collect();
        let label = if ok {
            format!("✓ ({} bytes)", stdout_text.len())
        } else if timed_out {
            "✗ (timeout/stopped)".to_string()
        } else {
            "✗ (failed)".to_string()
        };
        let mut stdout = io::stdout();
        let _ = log_agent_event(&mut stdout, "cmd", &format!("{program} {}  {label}", preview_args.join(" ")));
    }
    if ok { Some(stdout_text) } else { None }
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

fn evidence_priority(path: &Path) -> u8 {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if name == "auth.log" || name == "secure" || name == "access.log" {
        0
    } else if matches!(
        name.as_str(),
        "ld.so.preload" | "authorized_keys" | "passwd" | ".env"
    ) || lower.contains("/cron")
        || lower.contains("/systemd/")
    {
        1
    } else if matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("php" | "sh" | "py" | "pl" | "bin")
    ) || name.starts_with('.')
    {
        2
    } else if name.ends_with(".html") || name.ends_with(".htm") {
        4
    } else {
        3
    }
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

    #[test]
    fn rejects_unsafe_install_targets() {
        assert!(install_operator_target("").is_err());
        assert!(install_operator_target("foo;rm -rf /").is_err());
        assert!(install_operator_target("https://example.com/a|b").is_err());
    }
}
