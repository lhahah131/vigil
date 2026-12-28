use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

use super::PendingToolRequest;
use super::tool_exists;
use crate::interface::binary_inspect::{
    RequestedBinaryTools, cached_binary_inspection, extract_printable_strings,
    run_readonly_tool_bounded,
};
use crate::interface::decoders::auto_decode_findings;

const MAX_TAIL_TRAILER_BYTES: usize = 64 * 1024;

pub(super) fn read_file_bounded(path: &Path, max_read_bytes: usize) -> io::Result<(Vec<u8>, u64)> {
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

pub(super) fn describe_evidence_file(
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
        } else if kind == "PCAP/PCAPNG capture" {
            let tool_out = run_readonly_tool_bounded(
                "tshark",
                &["-r", path.to_string_lossy().as_ref(), "-c", "200"],
                max_bytes,
            );
            match tool_out {
                Some(text) if !text.trim().is_empty() => {
                    report.push_str("[PACKETS via tshark]\n");
                    report.push_str(text.trim());
                    report.push('\n');
                }
                Some(_) => report.push_str("[PACKETS via tshark: no packets decoded]\n"),
                None => {
                    if !tool_exists("tshark") {
                        pending.push(PendingToolRequest {
                            bin: "tshark",
                            apt_pkg: "tshark",
                            reason,
                        });
                    }
                    report.push_str(
                        "[TOOL UNAVAILABLE: 'tshark' is not installed — install tshark to dissect PCAP/PCAPNG captures]\n",
                    );
                }
            }
        } else if kind == "SQLite database" {
            crate::interface::sql_inspect::inspect_sqlite_database(path, max_bytes, reason, &mut report, pending);
        } else if matches!(kind, "ELF binary" | "PE executable") {
            let cached = cached_binary_inspection(path, max_bytes / 2, requested);
            report.push_str(&format!(
                "[BINARY RE: {kind} detected; path='{}' sha256='{}' — use strings/objdump/r2 for reverse engineering]\n",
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
            "[BINARY DATA: size={total_size} bytes, unknown format]\n[BINARY RE: unknown/encrypted binary; path='{}' sha256='{}' — inspect via strings/binwalk/r2 or read-only script]\n",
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

    if ext == "sql"
        && total_size > max_bytes as u64
        && let Some(summary) = crate::interface::sql_inspect::summarize_sql_dump(path, total_size, max_bytes)
    {
        let mut out = summary;
        let decoded = auto_decode_findings(&out);
        if !decoded.is_empty() {
            out.push_str("\n\n[AUTO-DECODED]\n");
            out.push_str(&decoded);
        }
        return out;
    }

    let mut plain = String::from_utf8_lossy(sample).into_owned();
    let decoded = auto_decode_findings(&plain);
    if !decoded.is_empty() {
        plain.push_str("\n\n[AUTO-DECODED]\n");
        plain.push_str(&decoded);
    }
    plain
}

