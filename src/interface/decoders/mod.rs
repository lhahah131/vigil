mod basic;
mod extended;
mod patterns;
#[cfg(test)]
mod tests;

use basic::{decode_base32, decode_base64, decode_hex, decode_url, recover_ocr_base32_flag};
use extended::sweep_extended_encodings_and_obfuscation;
use patterns::{reassemble_indexed_fragments, sweep_embedded_byte_sequences};
use std::collections::HashSet;

const MAX_DECODED_FINDINGS: usize = 8;
const MAX_TOKENS_SCANNED: usize = 4096;
const MAX_OCR_ATTEMPTS: usize = 25_000;

fn decode_priority(dec: &str, from_kv: bool, base_rank: u8) -> u8 {
    if is_flag_like(dec) {
        0
    } else if from_kv || dec.contains('{') || dec.contains('}') {
        1
    } else {
        base_rank
    }
}

pub(crate) fn auto_decode_findings(text: &str) -> String {
    let mut seen = HashSet::new();
    let mut candidates: Vec<(u8, usize, String)> = Vec::new();
    let mut flag_hits = 0usize;
    let mut scanned = 0usize;

    for raw in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']')
    }) {
        if raw.len() < 6 {
            continue;
        }
        scanned += 1;
        if scanned > MAX_TOKENS_SCANNED {
            break;
        }
        let raw_trimmed = raw.trim();
        let (from_kv, tok) = match raw_trimmed.split_once('=') {
            Some((k, v)) if !k.is_empty() && v.len() >= 6 && !v.trim_end_matches('=').contains('=') => (true, v),
            _ => (false, raw_trimmed),
        };
        if tok.len() < 6 || !seen.insert(tok) {
            continue;
        }

        let order = candidates.len();
        let mut matched: Option<(u8, String)> = None;

        if tok.contains('%')
            && let Some(dec) = decode_url(tok)
            && dec != tok
            && is_mostly_printable(&dec)
        {
            let rank = decode_priority(&dec, from_kv, 2);
            matched = Some((rank, format!("- URL: {tok} -> {dec}\n")));
        }

        if matched.is_none() {
            let min_hex = if from_kv { 6 } else { 12 };
            if tok.len() >= min_hex
                && tok.len() % 2 == 0
                && tok.bytes().all(|b| b.is_ascii_hexdigit())
                && let Some(dec) = decode_hex(tok)
                && (if from_kv {
                    !dec.is_empty() && dec.bytes().all(|b| (0x20..=0x7e).contains(&b))
                } else {
                    is_mostly_printable(&dec)
                })
            {
                let rank = decode_priority(&dec, from_kv, 3);
                matched = Some((rank, format!("- Hex: {tok} -> {dec}\n")));
            }
        }

        if matched.is_none()
            && tok.len() >= 16
            && tok
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b) || b == b'=')
            && let Some(dec) = decode_base32(tok)
            && is_mostly_printable(&dec)
        {
            if !is_flag_like(&dec)
                && let Some((corrected, decoded)) = recover_ocr_base32_flag(tok)
            {
                matched = Some((
                    0,
                    format!("- Base32 OCR candidate (verify): {corrected} -> {decoded}\n"),
                ));
            } else {
                let rank = decode_priority(&dec, from_kv, 2);
                matched = Some((rank, format!("- Base32: {tok} -> {dec}\n")));
            }
        }

        if matched.is_none()
            && tok.len() >= 16
            && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'=')
            && let Some((corrected, decoded)) = recover_ocr_base32_flag(tok)
        {
            matched = Some((
                0,
                format!("- Base32 OCR candidate (verify): {corrected} -> {decoded}\n"),
            ));
        }

        if matched.is_none() {
            let padded_b64 = tok.ends_with('=') && tok.len() >= 8 && tok.len() % 4 == 0;
            if (tok.len() >= 12 || padded_b64)
                && tok.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_')
                })
                && let Some(dec) = decode_base64(tok)
                && (if padded_b64 && tok.len() < 12 {
                    !dec.is_empty() && dec.bytes().all(|b| (0x20..=0x7e).contains(&b))
                } else {
                    is_mostly_printable(&dec)
                })
            {
                let base_rank = if padded_b64 { 2 } else { 3 };
                let rank = decode_priority(&dec, from_kv, base_rank);
                matched = Some((rank, format!("- Base64: {tok} -> {dec}\n")));
            }
        }

        if let Some((rank, line)) = matched {
            if rank == 0 {
                flag_hits += 1;
            }
            candidates.push((rank, order, line));
            if flag_hits >= MAX_DECODED_FINDINGS {
                break;
            }
        }
    }

    if flag_hits < MAX_DECODED_FINDINGS {
        for (rank, hit) in reassemble_indexed_fragments(text) {
            let order = candidates.len();
            candidates.push((rank, order, hit));
            if rank == 0 {
                flag_hits += 1;
            }
            if flag_hits >= MAX_DECODED_FINDINGS {
                break;
            }
        }
    }

    if flag_hits < MAX_DECODED_FINDINGS {
        for (rank, hit) in sweep_extended_encodings_and_obfuscation(text) {
            let order = candidates.len();
            candidates.push((rank, order, hit));
            if rank == 0 {
                flag_hits += 1;
            }
            if flag_hits >= MAX_DECODED_FINDINGS {
                break;
            }
        }
    }

    if flag_hits < MAX_DECODED_FINDINGS {
        for hit in sweep_embedded_byte_sequences(text) {
            let order = candidates.len();
            candidates.push((0, order, hit));
            flag_hits += 1;
            if flag_hits >= MAX_DECODED_FINDINGS {
                break;
            }
        }
    }

    candidates.sort_by_key(|(priority, order, _)| (*priority, *order));
    let mut out = String::new();
    for (_, _, line) in candidates.into_iter().take(MAX_DECODED_FINDINGS) {
        out.push_str(&line);
    }
    out
}


pub(super) fn is_mostly_printable(s: &str) -> bool {
    if s.len() < 4 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|&c| c.is_ascii_graphic() || c == ' ' || c == '\t' || c == '\n')
        .count();
    printable * 10 >= s.chars().count() * 9
}

pub(super) fn is_flag_like(s: &str) -> bool {
    s.contains('{') && s.contains('}') && s.bytes().all(|byte| byte.is_ascii_graphic())
}

