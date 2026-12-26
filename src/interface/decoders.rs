pub(crate) fn auto_decode_findings(text: &str) -> String {
    let mut out = String::new();
    let mut seen = Vec::new();
    let mut count = 0usize;

    for raw in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']')
    }) {
        if count >= 8 || raw.len() < 6 {
            continue;
        }
        let raw_trimmed = raw.trim();
        let (from_kv, tok) = match raw_trimmed.split_once('=') {
            Some((k, v)) if !k.is_empty() && v.len() >= 6 && !v.contains('=') => (true, v),
            _ => (false, raw_trimmed),
        };
        if tok.len() < 6 || seen.contains(&tok) {
            continue;
        }

        if tok.contains('%')
            && let Some(dec) = decode_url(tok)
            && dec != tok
            && is_mostly_printable(&dec)
        {
            seen.push(tok);
            out.push_str(&format!("- URL: {tok} -> {dec}\n"));
            count += 1;
            continue;
        }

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
            seen.push(tok);
            out.push_str(&format!("- Hex: {tok} -> {dec}\n"));
            count += 1;
            continue;
        }

        if tok.len() >= 16
            && tok
                .bytes()
                .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b) || b == b'=')
            && let Some(dec) = decode_base32(tok)
            && is_mostly_printable(&dec)
        {
            if !is_flag_like(&dec)
                && let Some((corrected, decoded)) = recover_ocr_base32_flag(tok)
            {
                seen.push(tok);
                out.push_str(&format!(
                    "- Base32 OCR candidate (verify): {corrected} -> {decoded}\n"
                ));
                count += 1;
                continue;
            }
            seen.push(tok);
            out.push_str(&format!("- Base32: {tok} -> {dec}\n"));
            count += 1;
            continue;
        }

        if tok.len() >= 16
            && tok.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'=')
            && let Some((corrected, decoded)) = recover_ocr_base32_flag(tok)
        {
            seen.push(tok);
            out.push_str(&format!(
                "- Base32 OCR candidate (verify): {corrected} -> {decoded}\n"
            ));
            count += 1;
            continue;
        }

        let padded_b64 = tok.ends_with('=') && tok.len() >= 8 && tok.len() % 4 == 0;
        if (tok.len() >= 12 || padded_b64)
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
            && let Some(dec) = decode_base64(tok)
            && (if padded_b64 && tok.len() < 12 {
                !dec.is_empty() && dec.bytes().all(|b| (0x20..=0x7e).contains(&b))
            } else {
                is_mostly_printable(&dec)
            })
        {
            seen.push(tok);
            out.push_str(&format!("- Base64: {tok} -> {dec}\n"));
            count += 1;
        }
    }
    out
}

fn recover_ocr_base32_flag(token: &str) -> Option<(String, String)> {
    if token.len() > 512 {
        return None;
    }

    let ambiguous: Vec<(usize, u8)> = token
        .bytes()
        .enumerate()
        .filter_map(|(index, byte)| ocr_base32_alternate(byte).map(|alternate| (index, alternate)))
        .collect();
    if ambiguous.is_empty() || ambiguous.len() > 20 {
        return None;
    }

    let mut candidate = token.as_bytes().to_vec();
    for changes in (1..=4).rev() {
        if let Some(recovered) = find_ocr_base32_flag(&mut candidate, &ambiguous, 0, changes) {
            return Some(recovered);
        }
    }
    if token.len() % 8 == 1 && token.len() >= 17 {
        let bytes = token.as_bytes();
        for i in 0..bytes.len() {
            let is_dup_or_noise = (i + 1 < bytes.len()
                && (bytes[i] == bytes[i + 1] || ocr_base32_alternate(bytes[i]) == Some(bytes[i + 1])))
                || matches!(bytes[i], b'0' | b'1' | b'8' | b'9');
            if !is_dup_or_noise {
                continue;
            }
            let mut shortened = Vec::with_capacity(bytes.len() - 1);
            shortened.extend_from_slice(&bytes[..i]);
            shortened.extend_from_slice(&bytes[i + 1..]);
            if let Ok(s) = std::str::from_utf8(&shortened)
                && let Some(recovered) = recover_ocr_base32_flag(s)
            {
                return Some(recovered);
            }
        }
    }
    None
}

fn ocr_base32_alternate(byte: u8) -> Option<u8> {
    match byte {
        b'I' => Some(b'J'),
        b'J' => Some(b'I'),
        b'S' => Some(b'5'),
        b'5' => Some(b'S'),
        b'O' => Some(b'0'),
        b'0' => Some(b'O'),
        b'1' | b'L' => Some(b'I'),
        b'8' => Some(b'B'),
        b'B' => Some(b'8'),
        b'Z' => Some(b'2'),
        b'2' => Some(b'Z'),
        b'G' => Some(b'6'),
        b'6' => Some(b'G'),
        _ => None,
    }
}

fn find_ocr_base32_flag(
    candidate: &mut [u8],
    ambiguous: &[(usize, u8)],
    start: usize,
    changes_left: usize,
) -> Option<(String, String)> {
    if changes_left == 0 {
        let token = std::str::from_utf8(candidate).ok()?;
        let decoded = decode_base32(token)?;
        return (is_flag_like(&decoded) && is_mostly_printable(&decoded))
            .then(|| (token.to_string(), decoded));
    }

    if ambiguous.len().saturating_sub(start) < changes_left {
        return None;
    }

    let last_start = ambiguous.len() - changes_left;
    for index in start..=last_start {
        let (position, alternate) = ambiguous[index];
        let original = candidate[position];
        candidate[position] = alternate;
        if let Some(recovered) =
            find_ocr_base32_flag(candidate, ambiguous, index + 1, changes_left - 1)
        {
            return Some(recovered);
        }
        candidate[position] = original;
    }
    None
}

fn is_mostly_printable(s: &str) -> bool {
    if s.len() < 4 {
        return false;
    }
    let printable = s
        .chars()
        .filter(|&c| c.is_ascii_graphic() || c == ' ' || c == '\t' || c == '\n')
        .count();
    printable * 10 >= s.chars().count() * 9
}

fn is_flag_like(s: &str) -> bool {
    s.contains('{') && s.contains('}') && s.bytes().all(|byte| byte.is_ascii_graphic())
}

fn decode_url(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn decode_hex(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    String::from_utf8(out).ok()
}

fn decode_base32(s: &str) -> Option<String> {
    let mut acc: u32 = 0;
    let mut bits: u8 = 0;
    let mut out = Vec::new();
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let val = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'2'..=b'7' => (b - b'2' + 26) as u32,
            _ => return None,
        };
        acc = (acc << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    String::from_utf8(out).ok()
}

fn decode_base64(s: &str) -> Option<String> {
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
    String::from_utf8(out).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_decodes_base32_base64_and_hex() {
        let sample = "b32: KJCUITCJJVEVI63NGRTTCY27MJ4XIMZVL5SDA3TUL5WDCM35\n\
                      b64: UkVETElNSVR7dGVzdF9iNjR9\n\
                      hex: 5245444c494d49547b6865787d";
        let decoded = auto_decode_findings(sample);
        assert!(decoded.contains("REDLIMIT{m4g1c_byt35_d0nt_l13}"));
        assert!(decoded.contains("REDLIMIT{test_b64}"));
        assert!(decoded.contains("REDLIMIT{hex}"));
    }

    #[test]
    fn recovers_flag_from_common_ocr_errors_in_base32() {
        let sample = "KICUITCIIVEVI63NGRTTCY27MJ4XIMZVL5SDA3TULSWDCM35";
        let decoded = auto_decode_findings(sample);

        assert!(decoded.contains("Base32 OCR candidate (verify)"));
        assert!(
            decoded.contains("REDLIMIT{m4g1c_byt35_d0nt_l13}"),
            "{decoded}"
        );
    }

    #[test]
    fn decodes_short_hex_from_key_value_marker() {
        let decoded = auto_decode_findings("# SIMULATED_CRON_PERSISTENCE marker=306b7d");
        assert!(decoded.contains("Hex: 306b7d -> 0k}"), "{decoded}");
        let b64 = auto_decode_findings(r#"$b = base64_decode("ZDNiXw==");"#);
        assert!(b64.contains("Base64: ZDNiXw== -> d3b_"), "{b64}");
    }

    #[test]
    fn recovers_flag_when_ocr_inserts_duplicate_confusable_char() {
        let sample = "KICUITCIIVEVI63NGRTTCY27MJ4XIMZVLS5SDA3TULSWDCM35";
        let decoded = auto_decode_findings(sample);

        assert!(decoded.contains("Base32 OCR candidate (verify)"), "{decoded}");
        assert!(decoded.contains("REDLIMIT{m4g1c_byt35_d0nt_l13}"), "{decoded}");
    }
}
