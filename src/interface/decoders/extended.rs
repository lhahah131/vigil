use std::collections::HashSet;

use super::{is_flag_like, is_mostly_printable};

const MAX_DECOMPRESS_BYTES: usize = 16_384;

pub(super) fn sweep_extended_encodings_and_obfuscation(text: &str) -> Vec<(u8, String)> {
    let mut hits = Vec::new();
    let mut seen = HashSet::new();

    // 1. Bounded Base64 -> Gzip/Zlib or UTF-16LE (PowerShell -enc)
    for raw in text.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '(')) {
        let tok = raw.trim().split_once('=').map_or(raw.trim(), |(k, v)| {
            if k.is_empty() || v.is_empty() || v.contains('=') {
                raw.trim()
            } else {
                v.trim()
            }
        });
        if (12..=4096).contains(&tok.len())
            && tok.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
            && seen.insert(tok)
            && let Some(raw_bytes) = decode_base64_bytes(tok)
        {
            if let Some((fmt, dec)) = try_bounded_decompress(&raw_bytes) {
                let rank = if is_flag_like(&dec) { 0 } else { 1 };
                hits.push((rank, format!("- Base64->{fmt}: {} -> {}\n", &tok[..tok.len().min(24)], dec.trim())));
            } else if raw_bytes.len() >= 8 && raw_bytes.len() % 2 == 0 {
                let zeros = raw_bytes.iter().skip(1).step_by(2).filter(|&&b| b == 0).count();
                if zeros * 10 >= (raw_bytes.len() / 2) * 8 {
                    let units: Vec<u16> = raw_bytes
                        .chunks_exact(2)
                        .map(|p| u16::from_le_bytes([p[0], p[1]]))
                        .collect();
                    if let Ok(dec) = String::from_utf16(&units)
                        && is_mostly_printable(&dec)
                    {
                        let rank = if is_flag_like(&dec) { 0 } else { 1 };
                        hits.push((rank, format!("- Base64-UTF16LE (PowerShell): {} -> {}\n", &tok[..tok.len().min(24)], dec.trim())));
                    }
                }
            }
        }
        // 2. Binary bitstring (min 32 bits, multiple of 8)
        if tok.len() >= 32
            && tok.len() % 8 == 0
            && tok.bytes().all(|b| matches!(b, b'0' | b'1'))
        {
            let bytes: Vec<u8> = tok
                .as_bytes()
                .chunks_exact(8)
                .filter_map(|chunk| std::str::from_utf8(chunk).ok().and_then(|s| u8::from_str_radix(s, 2).ok()))
                .collect();
            if let Ok(dec) = String::from_utf8(bytes)
                && is_mostly_printable(&dec)
            {
                let rank = if is_flag_like(&dec) { 0 } else { 1 };
                hits.push((rank, format!("- Binary: {}.. -> {dec}\n", &tok[..tok.len().min(16)])));
            }
        }
        // 3. Flag-gated lightweight ciphers: ROT-N (1..=25), Atbash, reverse
        if (8..=256).contains(&tok.len()) && tok.contains('{') && tok.contains('}') {
            let rev: String = tok.chars().rev().collect();
            if is_flag_like(&rev) && !is_flag_like(tok) {
                hits.push((0, format!("- Reverse: {tok} -> {rev}\n")));
            }
            for shift in 1u8..=25 {
                let dec: String = tok
                    .chars()
                    .map(|c| match c {
                        'a'..='z' => ((c as u8 - b'a' + shift) % 26 + b'a') as char,
                        'A'..='Z' => ((c as u8 - b'A' + shift) % 26 + b'A') as char,
                        _ => c,
                    })
                    .collect();
                if is_flag_like(&dec) && dec != tok && looks_like_common_flag_prefix(&dec) {
                    hits.push((0, format!("- ROT-{shift}: {tok} -> {dec}\n")));
                    break;
                }
            }
            let atbash: String = tok
                .chars()
                .map(|c| match c {
                    'a'..='z' => (b'z' - (c as u8 - b'a')) as char,
                    'A'..='Z' => (b'Z' - (c as u8 - b'A')) as char,
                    _ => c,
                })
                .collect();
            if is_flag_like(&atbash) && atbash != tok && looks_like_common_flag_prefix(&atbash) {
                hits.push((0, format!("- Atbash: {tok} -> {atbash}\n")));
            }
        }
        if hits.len() >= 6 {
            break;
        }
    }

    // 4. Unicode escapes (\uXXXX)
    if text.contains("\\u") && let Some(dec) = decode_unicode_escapes(text) && dec != text {
        let rank = if is_flag_like(&dec) { 0 } else { 2 };
        hits.push((rank, format!("- UnicodeEscape: -> {}\n", dec.chars().take(200).collect::<String>())));
    }

    // 5. HTML entities (&#x..; / &#..; / &lt; etc.)
    if (text.contains("&#") || text.contains("&lt;"))
        && let Some(dec) = decode_html_entities(text)
        && dec != text
    {
        let rank = if is_flag_like(&dec) { 0 } else { 2 };
        hits.push((rank, format!("- HTMLEntity: -> {}\n", dec.chars().take(200).collect::<String>())));
    }

    // 6. Lightweight cross-OS script obfuscation markers
    let mut obf_notes = Vec::new();
    if text.contains("${IFS}") {
        obf_notes.push("Bash ${IFS} space-evasion");
    }
    if text.contains("$'\\x") {
        obf_notes.push("Bash ANSI-C $'\\x..' quoting");
    }
    if text.contains("String.fromCharCode(") {
        obf_notes.push("JS/WSH String.fromCharCode()");
    }
    if text.contains("character id ") {
        obf_notes.push("macOS AppleScript character id");
    }
    if text.contains("`") && (text.contains("I`E`X") || text.contains("i`e`x")) {
        obf_notes.push("PowerShell backtick IEX obfuscation");
    }
    if text.contains("^") && (text.contains("c^u^r^l") || text.contains("p^o^w^e^r^s^h^e^l^l")) {
        obf_notes.push("CMD caret escaping");
    }
    if !obf_notes.is_empty() {
        hits.push((1, format!("- ScriptObfuscation: {}\n", obf_notes.join(", "))));
    }

    hits
}

fn looks_like_common_flag_prefix(s: &str) -> bool {
    let Some((prefix, _)) = s.split_once('{') else {
        return false;
    };
    let p = prefix.to_ascii_lowercase();
    matches!(p.as_str(), "flag" | "ctf" | "htb" | "picoctf" | "thm" | "redlimit" | "gemastik" | "compfest")
}

fn decode_base64_bytes(s: &str) -> Option<Vec<u8>> {
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    let mut out = Vec::new();
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn try_bounded_decompress(bytes: &[u8]) -> Option<(&'static str, String)> {
    use std::io::Read;
    if bytes.len() < 4 {
        return None;
    }
    let (label, mut buf) = if bytes.starts_with(&[0x1F, 0x8B]) {
        let mut dec = flate2::read::GzDecoder::new(bytes).take(MAX_DECOMPRESS_BYTES as u64);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).ok()?;
        ("Gzip", out)
    } else if bytes.starts_with(&[0x78, 0x9C]) || bytes.starts_with(&[0x78, 0xDA]) || bytes.starts_with(&[0x78, 0x01]) {
        let mut dec = flate2::read::ZlibDecoder::new(bytes).take(MAX_DECOMPRESS_BYTES as u64);
        let mut out = Vec::new();
        dec.read_to_end(&mut out).ok()?;
        ("Zlib", out)
    } else {
        return None;
    };
    if buf.is_empty() {
        return None;
    }
    if buf.len() == MAX_DECOMPRESS_BYTES {
        buf.truncate(MAX_DECOMPRESS_BYTES);
    }
    let text = String::from_utf8(buf).ok()?;
    is_mostly_printable(&text).then_some((label, text))
}

fn decode_unicode_escapes(input: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = input.chars().peekable();
    let mut changed = false;
    while let Some(c) = chars.next() {
        if c == '\\' && chars.peek() == Some(&'u') {
            chars.next();
            let mut hex = String::with_capacity(4);
            for _ in 0..4 {
                if let Some(h) = chars.next() {
                    hex.push(h);
                }
            }
            if hex.len() == 4
                && let Ok(code) = u32::from_str_radix(&hex, 16)
                && let Some(ch) = char::from_u32(code)
            {
                out.push(ch);
                changed = true;
                continue;
            }
            out.push_str("\\u");
            out.push_str(&hex);
        } else {
            out.push(c);
        }
    }
    changed.then_some(out)
}

fn decode_html_entities(input: &str) -> Option<String> {
    let mut out = String::new();
    let mut rest = input;
    let mut changed = false;
    while let Some(pos) = rest.find('&') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        if let Some(semi) = after.find(';') && semi <= 10 {
            let ent = &after[..semi];
            let decoded_ch = if let Some(h) = ent.strip_prefix("#x").or_else(|| ent.strip_prefix("#X")) {
                u32::from_str_radix(h, 16).ok().and_then(char::from_u32)
            } else if let Some(d) = ent.strip_prefix('#') {
                d.parse::<u32>().ok().and_then(char::from_u32)
            } else {
                match ent {
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "amp" => Some('&'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    _ => None,
                }
            };
            if let Some(ch) = decoded_ch {
                out.push(ch);
                rest = &after[semi + 1..];
                changed = true;
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    changed.then_some(out)
}

