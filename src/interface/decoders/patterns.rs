use std::collections::HashSet;

use super::basic::{decode_base32, decode_base64, decode_hex, decode_url};
use super::{is_flag_like, is_mostly_printable};

pub(super) fn sweep_embedded_byte_sequences(text: &str) -> Vec<String> {
    use std::collections::BTreeMap;

    let mut sql_tables: BTreeMap<String, Vec<(i64, u8)>> = BTreeMap::new();
    for line in text.lines().take(4096) {
        let trimmed = line.trim();
        let upper = trimmed.to_ascii_uppercase();
        let Some(after_into) = upper.strip_prefix("INSERT INTO ") else {
            continue;
        };
        let Some(val_pos) = after_into.find("VALUES") else {
            continue;
        };
        let table = trimmed[12..12 + val_pos]
            .trim()
            .trim_matches(|c| matches!(c, '`' | '"' | '\''))
            .to_string();
        if table.is_empty() {
            continue;
        }
        let rest = &trimmed[12 + val_pos + 6..];
        let Some(open) = rest.find('(') else {
            continue;
        };
        let Some(close) = rest[open + 1..].find(')') else {
            continue;
        };
        let inner = &rest[open + 1..open + 1 + close];
        let mut parts = inner.split(',').map(str::trim);
        if let (Some(a), Some(b), None) = (parts.next(), parts.next(), parts.next())
            && let (Ok(idx), Ok(byte_val)) = (a.parse::<i64>(), b.parse::<u8>())
        {
            sql_tables.entry(table).or_default().push((idx, byte_val));
        }
    }

    let mut sequences: Vec<(String, Vec<u8>)> = Vec::new();
    for (table, mut rows) in sql_tables {
        if (8..=512).contains(&rows.len()) {
            rows.sort_by_key(|(idx, _)| *idx);
            let bytes: Vec<u8> = rows.into_iter().map(|(_, b)| b).collect();
            sequences.push((format!("sql:{table}"), bytes));
        }
    }

    let mut seen_hex = HashSet::new();
    for raw in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']')
    }) {
        let val = raw
            .trim()
            .split_once('=')
            .map_or(raw.trim(), |(_, v)| v.trim());
        let tok = val
            .strip_prefix("0x")
            .or_else(|| val.strip_prefix("0X"))
            .unwrap_or(val);
        if (16..=512).contains(&tok.len())
            && tok.len() % 2 == 0
            && tok.bytes().all(|b| b.is_ascii_hexdigit())
            && seen_hex.insert(tok)
        {
            let mut bytes = Vec::with_capacity(tok.len() / 2);
            for pair in tok.as_bytes().chunks_exact(2) {
                if let (Some(hi), Some(lo)) = (
                    (pair[0] as char).to_digit(16),
                    (pair[1] as char).to_digit(16),
                ) {
                    bytes.push(((hi << 4) | lo) as u8);
                }
            }
            if bytes.len() >= 8 {
                let label = format!("hex:{}..", &tok[..tok.len().min(12)]);
                sequences.push((label, bytes));
            }
        }
        if sequences.len() >= 16 {
            break;
        }
    }

    let mut hits = Vec::new();
    for (label, bytes) in sequences {
        if let Some((method, decoded)) = sweep_byte_patterns(&bytes) {
            hits.push(format!("- BytePattern ({label}, {method}): -> {decoded}\n"));
            if hits.len() >= 4 {
                break;
            }
        }
    }
    hits
}

fn sweep_byte_patterns(bytes: &[u8]) -> Option<(String, String)> {
    if bytes.len() < 8 || bytes.len() > 512 {
        return None;
    }

    // 1. Direct printable ASCII
    if bytes.iter().all(|&b| (0x20..=0x7e).contains(&b))
        && let Ok(s) = std::str::from_utf8(bytes)
        && is_flag_like(s)
    {
        return Some(("raw".to_string(), s.to_string()));
    }

    let mut buf = vec![0u8; bytes.len()];

    // 2. Single-byte XOR (key 1..=255)
    for key in 1u8..=255 {
        let mut ok = true;
        for (i, &b) in bytes.iter().enumerate() {
            let c = b ^ key;
            if !(0x20..=0x7e).contains(&c) {
                ok = false;
                break;
            }
            buf[i] = c;
        }
        if ok
            && let Ok(s) = std::str::from_utf8(&buf)
            && is_flag_like(s)
        {
            return Some((format!("XOR(0x{key:02x})"), s.to_string()));
        }
    }

    // 3. Linear per-index XOR: val ^ ((i * mult + add) & 0xFF)
    for mult in 1usize..=255 {
        for add in 0usize..=255 {
            let mut ok = true;
            for (i, &b) in bytes.iter().enumerate() {
                let c = b ^ ((i.wrapping_mul(mult).wrapping_add(add)) & 0xFF) as u8;
                if !(0x20..=0x7e).contains(&c) {
                    ok = false;
                    break;
                }
                buf[i] = c;
            }
            if ok
                && let Ok(s) = std::str::from_utf8(&buf)
                && is_flag_like(s)
            {
                return Some((format!("XOR((i*{mult}+{add})&0xFF)"), s.to_string()));
            }
        }
    }

    // 4. Modular linear SUB: (val - (i * mult + add)) & 0xFF
    for mult in 0usize..=255 {
        for add in 0usize..=255 {
            if mult == 0 && add == 0 {
                continue;
            }
            let mut ok = true;
            for (i, &b) in bytes.iter().enumerate() {
                let shift = ((i.wrapping_mul(mult).wrapping_add(add)) & 0xFF) as u8;
                let c = b.wrapping_sub(shift);
                if !(0x20..=0x7e).contains(&c) {
                    ok = false;
                    break;
                }
                buf[i] = c;
            }
            if ok
                && let Ok(s) = std::str::from_utf8(&buf)
                && is_flag_like(s)
            {
                return Some((format!("SUB((i*{mult}+{add})&0xFF)"), s.to_string()));
            }
        }
    }

    None
}

pub(super) fn reassemble_indexed_fragments(text: &str) -> Vec<(u8, String)> {
    use std::collections::BTreeMap;

    // Group `<idx>/<total>:<chunk>` fragments by `total`.
    let mut groups: BTreeMap<usize, BTreeMap<usize, String>> = BTreeMap::new();
    for raw in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';')) {
        let trimmed = raw.trim();
        let Some((lhs, chunk)) = trimmed.split_once(':') else {
            continue;
        };
        let idx_total = lhs.rsplit_once('=').map_or(lhs, |(_, v)| v.trim());
        if chunk.is_empty() || chunk.len() > 256 {
            continue;
        }
        let Some((idx_s, total_s)) = idx_total.split_once('/') else {
            continue;
        };
        let (Ok(idx), Ok(total)) = (idx_s.parse::<usize>(), total_s.parse::<usize>()) else {
            continue;
        };
        if !(2..=256).contains(&total) || idx > total {
            continue;
        }
        groups
            .entry(total)
            .or_default()
            .entry(idx)
            .or_insert_with(|| chunk.to_string());
    }

    let mut results = Vec::new();
    for (total, parts) in groups {
        if parts.len() < 2 {
            continue;
        }
        let count = parts.len();
        let combined: String = parts.into_values().collect();
        if combined.len() < 6 {
            continue;
        }

        let mut decoded_pair: Option<(&'static str, String)> = None;
        if combined
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
            && let Some(dec) = decode_base64(&combined)
            && is_mostly_printable(&dec)
        {
            decoded_pair = Some(("Base64", dec));
        }
        if decoded_pair.is_none()
            && combined
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b) || b == b'=')
            && let Some(dec) = decode_base32(&combined)
            && is_mostly_printable(&dec)
        {
            decoded_pair = Some(("Base32", dec));
        }
        if decoded_pair.is_none()
            && combined.len() % 2 == 0
            && combined.bytes().all(|b| b.is_ascii_hexdigit())
            && let Some(dec) = decode_hex(&combined)
            && is_mostly_printable(&dec)
        {
            decoded_pair = Some(("Hex", dec));
        }
        if decoded_pair.is_none()
            && combined.contains('%')
            && let Some(dec) = decode_url(&combined)
            && dec != combined
            && is_mostly_printable(&dec)
        {
            decoded_pair = Some(("URL", dec));
        }

        if let Some((enc, dec)) = decoded_pair {
            let rank = if is_flag_like(&dec) { 0 } else { 1 };
            results.push((
                rank,
                format!(
                    "- Reassembled ({count}/{total} fragments, {enc}): {combined} -> {dec}\n"
                ),
            ));
        } else if is_flag_like(&combined) {
            results.push((
                0,
                format!("- Reassembled ({count}/{total} fragments, raw): {combined}\n"),
            ));
        }
    }
    results
}

