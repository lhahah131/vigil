use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use crate::core::case_state::CaseState;
use crate::core::findings::redact_secrets;
use crate::tools::capability::CapabilitiesReport;
use crate::tools::wrapper::{SubprocessLimits, ToolExecError, run_command_bounded_cancellable};

use super::decoders::auto_decode_findings;
use super::orchestrator::log_step_done;
use super::tui::log_agent_event;

const MAX_INSPECT_READ_BYTES: usize = 2 * 1024 * 1024;
const MAX_TAIL_TRAILER_BYTES: usize = 64 * 1024;
const MAX_BINARY_CACHE_ENTRIES: usize = 256;

#[derive(Debug, Clone)]
pub(crate) struct PendingToolRequest {
    pub bin: &'static str,
    pub apt_pkg: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct RequestedBinaryTools {
    binwalk: bool,
    objdump: bool,
    r2: bool,
}

impl RequestedBinaryTools {
    fn from_prompt(prompt: &str) -> Self {
        let lower = prompt.to_ascii_lowercase();
        Self {
            binwalk: ["binwalk", "carv", "embed", "firmware", "extract", "hidden"]
                .iter()
                .any(|kw| lower.contains(kw)),
            objdump: ["objdump", "disasm", "disassem", "assembly"]
                .iter()
                .any(|kw| lower.contains(kw)),
            r2: ["r2", "radare", "ghidra", "decompil", "reverse", "bedah"]
                .iter()
                .any(|kw| lower.contains(kw)),
        }
    }

    fn mask(self) -> u8 {
        u8::from(self.binwalk) | (u8::from(self.objdump) << 1) | (u8::from(self.r2) << 2)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct BinaryInspectCacheKey {
    path: PathBuf,
    file_len: u64,
    modified_nanos: Option<u128>,
    max_tool_bytes: usize,
    requested_mask: u8,
}

#[derive(Debug, Clone)]
struct BinaryInspectCacheValue {
    sha256: String,
    report_chunk: String,
    pending: Vec<PendingToolRequest>,
}

static BINARY_INSPECT_CACHE: OnceLock<
    Mutex<HashMap<BinaryInspectCacheKey, BinaryInspectCacheValue>>,
> = OnceLock::new();

fn binary_inspect_cache()
-> &'static Mutex<HashMap<BinaryInspectCacheKey, BinaryInspectCacheValue>> {
    BINARY_INSPECT_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn clear_binary_inspect_cache() {
    if let Ok(mut guard) = binary_inspect_cache().lock() {
        guard.clear();
    }
}

fn read_file_bounded(path: &Path, max_read_bytes: usize) -> io::Result<(Vec<u8>, u64)> {
    let file = File::open(path)?;
    let total_size = file.metadata()?.len();
    let cap = total_size.min(max_read_bytes as u64) as usize;
    let mut buf = Vec::with_capacity(cap.min(64 * 1024));
    file.take(max_read_bytes as u64).read_to_end(&mut buf)?;
    Ok((buf, total_size))
}

fn read_file_tail(path: &Path, total_size: u64, max_tail_bytes: usize) -> Option<Vec<u8>> {
    let mut file = File::open(path).ok()?;
    let tail_len = max_tail_bytes as u64;
    if total_size >= tail_len {
        file.seek(SeekFrom::End(-(tail_len as i64))).ok()?;
    } else {
        file.seek(SeekFrom::Start(0)).ok()?;
    }
    let mut buf = Vec::with_capacity(total_size.min(tail_len) as usize);
    file.take(tail_len).read_to_end(&mut buf).ok()?;
    Some(buf)
}

pub(crate) fn read_case_evidence_preview_for_prompt(
    vault_root: &Path,
    case: &CaseState,
    prompt: &str,
    max_files: usize,
    max_total_bytes: usize,
) -> (Option<String>, Vec<PendingToolRequest>, Vec<String>) {
    let mut seen = HashSet::new();
    let mut roots: Vec<(Option<&str>, PathBuf)> = Vec::new();
    for entry in &case.evidence_manifest {
        let extracted = vault_root.join(&case.case_id).join(&entry.extracted_dir);
        if seen.insert(extracted.clone()) {
            roots.push((Some(entry.artifact_id.as_str()), extracted));
        }
    }
    read_evidence_roots_preview_for_prompt(&roots, prompt, max_files, max_total_bytes)
}

fn read_evidence_roots_preview_for_prompt(
    roots: &[(Option<&str>, PathBuf)],
    prompt: &str,
    max_files: usize,
    max_total_bytes: usize,
) -> (Option<String>, Vec<PendingToolRequest>, Vec<String>) {
    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    let mut pending = Vec::new();
    let prefix_artifacts = roots.len() > 1;
    for (artifact_id, dir) in roots {
        let mut root_files = Vec::new();
        collect_files_sorted(dir, &mut root_files);
        for path in root_files {
            let rel = path
                .strip_prefix(dir)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|_| path.display().to_string());
            let display_rel = if prefix_artifacts && let Some(id) = artifact_id {
                format!("{id}/{rel}")
            } else {
                rel
            };
            entries.push((display_rel, path));
        }
    }
    if entries.is_empty() {
        return (None, pending, Vec::new());
    }

    let keywords = extract_prompt_keywords(prompt);
    entries.sort_by_key(|(display_rel, p)| {
        let score = prompt_relevance_score(display_rel, &keywords);
        (
            std::cmp::Reverse(score),
            evidence_priority(p),
            display_rel.clone(),
        )
    });

    let requested_tools = RequestedBinaryTools::from_prompt(prompt);
    let mut out = String::new();
    let mut loaded_names = Vec::new();
    let mut remaining = max_total_bytes;
    let total_files = entries.len();
    let target_count = total_files.min(max_files).max(1);
    let per_file_cap = (max_total_bytes / target_count).max(1200);
    let mut shown = 0usize;
    let mut truncated = false;
    for (rel, path) in entries.into_iter().take(max_files) {
        if remaining == 0 {
            truncated = true;
            break;
        }
        let Ok((bytes, total_size)) = read_file_bounded(&path, MAX_INSPECT_READ_BYTES) else {
            continue;
        };
        let file_budget = remaining.min(per_file_cap);
        let body = redact_secrets(&describe_evidence_file(
            &path,
            &bytes,
            total_size,
            file_budget.max(4096),
            requested_tools,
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

fn is_prompt_stopword(token: &str) -> bool {
    matches!(
        token,
        "var"
            | "log"
            | "logs"
            | "file"
            | "files"
            | "all"
            | "the"
            | "and"
            | "for"
            | "with"
            | "from"
            | "this"
            | "that"
            | "check"
            | "find"
            | "dan"
            | "yang"
            | "untuk"
            | "dari"
            | "ini"
            | "itu"
            | "pada"
            | "atau"
            | "ada"
            | "bisa"
            | "dalam"
            | "juga"
            | "hanya"
            | "mana"
            | "akan"
            | "cek"
            | "cari"
            | "semua"
            | "analisa"
            | "analisis"
            | "periksa"
            | "bedah"
            | "temukan"
            | "sebutkan"
            | "jawab"
            | "bahasa"
            | "indonesia"
            | "pakai"
            | "gunakan"
    )
}

fn extract_prompt_keywords(prompt: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in prompt
        .split(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '.' | '_' | '-' | '/'))
    {
        let token = raw
            .trim_start_matches('@')
            .trim_matches('/')
            .to_ascii_lowercase();
        if token.len() < 3 || is_prompt_stopword(&token) {
            continue;
        }
        if !out.contains(&token) {
            out.push(token);
        }
    }
    out
}

fn prompt_relevance_score(display_rel: &str, keywords: &[String]) -> u32 {
    if keywords.is_empty() {
        return 0;
    }
    let rel = display_rel.to_ascii_lowercase().replace('\\', "/");
    let rel_trimmed = rel.trim_start_matches('/');
    let basename = rel_trimmed.rsplit('/').next().unwrap_or(rel_trimmed);
    let mut score = 0u32;
    for kw in keywords {
        let kw_norm = kw.replace('\\', "/");
        if rel_trimmed == kw_norm {
            score += 100;
        } else if basename == kw_norm {
            score += 60;
        } else if kw_norm.contains('/') && rel_trimmed.contains(&kw_norm) {
            score += 50;
        } else if basename.contains(&kw_norm) {
            score += 25;
        } else if rel_trimmed.contains(&kw_norm) {
            score += 10;
        }
    }
    score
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
    if installed_any {
        clear_binary_inspect_cache();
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
    total_size: u64,
    max_bytes: usize,
    requested: RequestedBinaryTools,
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
                "[MAGIC BYTES: {kind} (EXTENSION MISMATCH: file extension is '.{ext}', size={total_size} bytes)]\n"
            ));
        } else {
            report.push_str(&format!(
                "[MAGIC BYTES: {kind}, size={total_size} bytes]\n"
            ));
        }

        if matches!(kind, "PNG image" | "JPEG image" | "GIF image") {
            let tool_out = run_readonly_tool_bounded(
                "tesseract",
                &[path.to_string_lossy().as_ref(), "stdout", "--psm", "6"],
                max_bytes,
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
            let tool_out = run_readonly_tool_bounded(
                "pdftotext",
                &[path.to_string_lossy().as_ref(), "-"],
                max_bytes,
            );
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
            let cached = cached_binary_inspection(path, max_bytes / 2, requested);
            report.push_str(&format!(
                "[HANDOFF -> rea: {kind} detected; path='{}' sha256='{}' — route to rea for reverse engineering]\n",
                path.display(),
                cached.sha256
            ));
            report.push_str(&cached.report_chunk);
            pending.extend(cached.pending);
        }

        let trailing = if bytes.len() as u64 == total_size {
            detect_trailing_payload(kind, bytes)
        } else if matches!(kind, "PNG image" | "JPEG image") {
            read_file_tail(path, total_size, MAX_TAIL_TRAILER_BYTES)
                .and_then(|tail| detect_trailing_payload(kind, &tail))
        } else {
            None
        };
        if let Some(trailing) = trailing {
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
        let cached = cached_binary_inspection(path, max_bytes / 2, requested);
        let mut report = format!(
            "[BINARY DATA: size={total_size} bytes, unknown format]\n[HANDOFF -> rea: unknown/encrypted binary; path='{}' sha256='{}' — route to rea if needed]\n",
            path.display(),
            cached.sha256
        );
        report.push_str(&cached.report_chunk);
        pending.extend(cached.pending);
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

fn cached_binary_inspection(
    path: &Path,
    max_tool_bytes: usize,
    requested: RequestedBinaryTools,
) -> BinaryInspectCacheValue {
    let cache_key = std::fs::metadata(path).ok().map(|meta| {
        let modified_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos());
        BinaryInspectCacheKey {
            path: path.to_path_buf(),
            file_len: meta.len(),
            modified_nanos,
            max_tool_bytes,
            requested_mask: requested.mask(),
        }
    });
    if let Some(ref key) = cache_key
        && let Ok(guard) = binary_inspect_cache().lock()
        && let Some(hit) = guard.get(key)
    {
        return hit.clone();
    }

    let sha256 = crate::core::evidence::sha256_file(path).unwrap_or_else(|_| "unavailable".into());
    let mut report_chunk = String::new();
    let mut pending = Vec::new();
    inspect_binary_on_demand(
        path,
        &mut report_chunk,
        &mut pending,
        max_tool_bytes,
        requested,
    );
    let value = BinaryInspectCacheValue {
        sha256,
        report_chunk,
        pending,
    };

    if let Some(key) = cache_key
        && let Ok(mut guard) = binary_inspect_cache().lock()
    {
        if guard.len() >= MAX_BINARY_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, value.clone());
    }
    value
}

fn find_tool_path(program: &str) -> Option<PathBuf> {
    CapabilitiesReport::detect_optional(program)
        .executable_path()
        .map(Path::to_path_buf)
}

fn tool_exists(program: &str) -> bool {
    find_tool_path(program).is_some()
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
    requested: RequestedBinaryTools,
) {
    let p = path.to_string_lossy();
    let cap = max_tool_bytes.max(512);
    if let Some(out) = run_readonly_tool_bounded("file", &["-b", p.as_ref()], cap) {
        let trimmed = out.trim();
        if !trimmed.is_empty() {
            report.push_str(&format!("[FILE]: {trimmed}\n"));
        }
    }

    if requested.binwalk {
        if CapabilitiesReport::detect_optional("binwalk").is_available() {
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
    }

    if !requested.objdump && !requested.r2 {
        return;
    }

    if CapabilitiesReport::detect_optional("rea").is_available() {
        if let Some(out) = run_readonly_tool_bounded("rea", &[p.as_ref()], cap) {
            let trimmed = out.trim();
            if !trimmed.is_empty() {
                report.push_str("[REA]\n");
                report.push_str(trimmed);
                report.push('\n');
                return;
            }
        }
    }

    if requested.objdump {
        if CapabilitiesReport::detect_optional("objdump").is_available() {
            if let Some(out) =
                run_readonly_tool_bounded("objdump", &["-d", "--", p.as_ref()], cap)
            {
                let trimmed = out.trim();
                if !trimmed.is_empty() {
                    report.push_str(&format!("[OBJDUMP]\n{trimmed}\n"));
                }
            }
        } else {
            pending.push(PendingToolRequest {
                bin: "objdump",
                apt_pkg: "binutils",
                reason: format!("disassembly for {}", path.display()),
            });
            report.push_str("[TOOL UNAVAILABLE: 'objdump' not installed — install binutils for disassembly]\n");
        }
    }

    if requested.r2 {
        if CapabilitiesReport::detect_optional("r2").is_available() {
            if let Some(out) = run_readonly_tool_bounded(
                "r2",
                &["-q", "-c", "aaa; pdg @ main", "--", p.as_ref()],
                cap,
            ) {
                let trimmed = out.trim();
                if !trimmed.is_empty() {
                    report.push_str(&format!("[R2GHIDRA]\n{trimmed}\n"));
                }
            }
        } else {
            pending.push(PendingToolRequest {
                bin: "r2",
                apt_pkg: "radare2",
                reason: format!("decompilation/RE analysis for {}", path.display()),
            });
            report.push_str("[TOOL UNAVAILABLE: 'r2' not installed — install radare2 for deep RE/decompilation]\n");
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

/// Installs a single tool strictly from `TOOL_CATALOG` (matching `scripts/install-tools.sh`).
pub(crate) fn install_catalog_tool(name: &str) -> Result<String, String> {
    let Some(entry) = crate::tools::capability::lookup_catalog_tool(name) else {
        return Err(format!(
            "tool '{name}' is not in the flat install-tools catalog (supported: yara, fls, icat, vol, strings, objdump, r2, binwalk, tesseract, pdftotext)"
        ));
    };
    if tool_exists(entry.bin) {
        return Ok(format!("tool '{}' is already available in PATH", entry.bin));
    }
    if entry.bin == "vol" {
        let pip_ok = ["pip3", "pip"]
            .iter()
            .find(|bin| tool_exists(bin))
            .is_some_and(|bin| {
                std::process::Command::new(bin)
                    .args(["install", "--user", "--break-system-packages", "volatility3"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                    || std::process::Command::new(bin)
                        .args(["install", "--user", "volatility3"])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
            });
        return if pip_ok {
            clear_binary_inspect_cache();
            Ok("installed volatility3 (vol)".to_string())
        } else {
            Err("failed to install volatility3 via pip3/pip".to_string())
        };
    }
    if run_pkg_install(entry.install_pkg) {
        clear_binary_inspect_cache();
        Ok(format!(
            "installed '{}' (package '{}')",
            entry.bin, entry.install_pkg
        ))
    } else {
        Err(format!(
            "failed to install '{}' (package '{}'; if sudo requires a password, run: bash scripts/install-tools.sh {})",
            entry.bin, entry.install_pkg, entry.bin
        ))
    }
}

pub(crate) fn install_operator_target(target: &str) -> Result<String, String> {
    if target.is_empty()
        || target.bytes().any(|b| b.is_ascii_control() || matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'>' | b'<'))
    {
        return Err("invalid target: unsafe characters".to_string());
    }
    if target.trim_end_matches('/').ends_with("radareorg/radare2") {
        return if install_radare2_from_source() {
            clear_binary_inspect_cache();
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
            clear_binary_inspect_cache();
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
                clear_binary_inspect_cache();
                return Ok(format!("installed via {bin} from {target}"));
            }
        }
        return Err(format!("could not auto-install git repo {target} (tried cargo/pipx/pip3)"));
    }
    if run_pkg_install(target) {
        clear_binary_inspect_cache();
        Ok(format!("installed package '{target}'"))
    } else {
        Err(format!("package install failed for '{target}'"))
    }
}

fn run_readonly_tool_bounded(program: &str, args: &[&str], max_bytes: usize) -> Option<String> {
    let binary = find_tool_path(program)?;
    let os_args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
    let limits = SubprocessLimits {
        timeout: Duration::from_secs(20),
        max_output_bytes: max_bytes,
    };
    let result = run_command_bounded_cancellable(
        &binary,
        &os_args,
        None,
        limits,
        crate::agents::llm_client::is_cancelled,
    );
    let (ok, label, output_text) = match result {
        Ok(output) => {
            let mut text = output.stdout;
            if output.stdout_truncated {
                while text.ends_with('\u{FFFD}') {
                    text.pop();
                }
                text.push_str("\n[TRUNCATED]");
            }
            let lbl = format!("✓ ({} bytes)", text.len());
            (true, lbl, Some(text))
        }
        Err(ToolExecError::Timeout { .. } | ToolExecError::Cancelled { .. }) => {
            (false, "✗ (timeout/stopped)".to_string(), None)
        }
        Err(_) => (false, "✗ (failed)".to_string(), None),
    };
    if !cfg!(test) && io::IsTerminal::is_terminal(&io::stdout()) {
        let preview_args: Vec<&str> = args
            .iter()
            .map(|a| Path::new(a).file_name().and_then(|n| n.to_str()).unwrap_or(a))
            .collect();
        let mut stdout = io::stdout();
        let _ = log_agent_event(
            &mut stdout,
            "cmd",
            &format!("{program} {}  {label}", preview_args.join(" ")),
        );
    }
    if ok { output_text } else { None }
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

    #[test]
    fn read_file_bounded_caps_read_and_reports_total_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("large.log");
        std::fs::write(&path, vec![b'A'; 4096]).unwrap();

        let (buf, total_size) = read_file_bounded(&path, 256).unwrap();
        assert_eq!(buf.len(), 256);
        assert_eq!(total_size, 4096);
    }

    #[test]
    fn binary_inspect_cache_hits_and_clears() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.elf");
        std::fs::write(&path, b"\x7fELF\x02\x01\x01\x00hello_bin").unwrap();
        let req = RequestedBinaryTools::default();

        let first = cached_binary_inspection(&path, 512, req);
        let meta = std::fs::metadata(&path).unwrap();
        let key = BinaryInspectCacheKey {
            path: path.clone(),
            file_len: meta.len(),
            modified_nanos: meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_nanos()),
            max_tool_bytes: 512,
            requested_mask: req.mask(),
        };
        {
            let mut guard = binary_inspect_cache().lock().unwrap();
            let entry = guard.get_mut(&key).expect("expected entry in binary cache");
            entry.report_chunk = "[CACHE_SENTINEL]\n".to_string();
        }

        let second = cached_binary_inspection(&path, 512, req);
        assert_eq!(second.sha256, first.sha256);
        assert_eq!(second.report_chunk, "[CACHE_SENTINEL]\n");

        clear_binary_inspect_cache();
        let third = cached_binary_inspection(&path, 512, req);
        assert_ne!(third.report_chunk, "[CACHE_SENTINEL]\n");
    }

    #[test]
    fn requested_binary_tools_stays_silent_for_plain_triage_and_activates_selectively() {
        let plain = RequestedBinaryTools::from_prompt("cek auth.log dan cari IP pelaku");
        assert!(!plain.binwalk && !plain.objdump && !plain.r2);

        let carve = RequestedBinaryTools::from_prompt("periksa embedded payload pakai binwalk");
        assert!(carve.binwalk && !carve.objdump && !carve.r2);

        let re = RequestedBinaryTools::from_prompt("decompile fungsi main dengan radare2");
        assert!(!re.binwalk && !re.objdump && re.r2);

        let dis = RequestedBinaryTools::from_prompt("lihat disassembly pakai objdump");
        assert!(!dis.binwalk && dis.objdump && !dis.r2);
    }

    #[test]
    fn install_catalog_tool_rejects_unknown_name() {
        let err = install_catalog_tool("not-a-real-vigil-tool").unwrap_err();
        assert!(err.contains("not in the flat install-tools catalog"), "{err}");
    }

    #[test]
    fn read_case_evidence_preview_reads_multiple_manifest_entries() {
        use crate::core::case_state::{EvidenceManifestEntry, ExecutionMode};
        use crate::core::evidence::sha256_bytes;

        let vault = tempfile::tempdir().unwrap();
        let case_id = "CASE-MULTI";
        let dir_a = vault.path().join(case_id).join("ev_a");
        let dir_b = vault.path().join(case_id).join("ev_b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        std::fs::write(dir_a.join("auth.log"), "alpha auth event").unwrap();
        std::fs::write(dir_b.join("notes.txt"), "beta note event").unwrap();

        let mut case = CaseState::new(case_id, ExecutionMode::Manual, 15).unwrap();
        case.evidence_manifest.push(EvidenceManifestEntry {
            artifact_id: "art-a".to_string(),
            source_path: PathBuf::from("a.tar.gz"),
            sha256: sha256_bytes(b"a"),
            extracted_dir: PathBuf::from("ev_a"),
        });
        case.evidence_manifest.push(EvidenceManifestEntry {
            artifact_id: "art-b".to_string(),
            source_path: PathBuf::from("b.tar.gz"),
            sha256: sha256_bytes(b"b"),
            extracted_dir: PathBuf::from("ev_b"),
        });

        let (preview, _, loaded) =
            read_case_evidence_preview_for_prompt(vault.path(), &case, "", 16, 16_384);
        let text = preview.unwrap();
        assert!(loaded.contains(&"art-a/auth.log".to_string()), "{loaded:?}");
        assert!(loaded.contains(&"art-b/notes.txt".to_string()), "{loaded:?}");
        assert!(text.contains("alpha auth event"), "{text}");
        assert!(text.contains("beta note event"), "{text}");

        // Single-entry case must not prepend artifact_id.
        case.evidence_manifest.truncate(1);
        let (_, _, single_loaded) =
            read_case_evidence_preview_for_prompt(vault.path(), &case, "", 16, 16_384);
        assert_eq!(single_loaded, vec!["auth.log".to_string()]);
    }

    #[test]
    fn relevance_scoring_prioritizes_explicit_path_over_common_words() {
        let keywords = extract_prompt_keywords(
            "analisa var/log/nginx/access.log dan cek semua log yang ada",
        );
        assert!(!keywords.contains(&"var".to_string()));
        assert!(!keywords.contains(&"log".to_string()));
        assert!(!keywords.contains(&"dan".to_string()));
        assert!(!keywords.contains(&"analisa".to_string()));

        let nginx_score = prompt_relevance_score("var/log/nginx/access.log", &keywords);
        let auth_score = prompt_relevance_score("var/log/auth.log", &keywords);
        assert!(
            nginx_score > auth_score,
            "nginx={nginx_score} auth={auth_score} kw={keywords:?}"
        );

        let bin_kw = extract_prompt_keywords("bedah file tmp/.kworker untuk mencari C2");
        assert!(
            prompt_relevance_score("tmp/.kworker", &bin_kw)
                > prompt_relevance_score("var/log/auth.log", &bin_kw)
        );
    }
}
