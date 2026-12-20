pub(crate) fn auto_decode_findings(text: &str) -> String {
    let mut out = String::new();
    let mut seen = Vec::new();
    let mut count = 0usize;

    for raw in text.split(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | ',' | ';' | ')' | '(' | '[' | ']')
    }) {
        if count >= 8 || raw.len() < 8 {
            continue;
        }
        let tok = raw.trim();
        if seen.contains(&tok) {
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

        if tok.len() >= 12
            && tok.len() % 2 == 0
            && tok.bytes().all(|b| b.is_ascii_hexdigit())
            && let Some(dec) = decode_hex(tok)
            && is_mostly_printable(&dec)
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
            seen.push(tok);
            out.push_str(&format!("- Base32: {tok} -> {dec}\n"));
            count += 1;
            continue;
        }

        if tok.len() >= 12
            && tok
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'-' | b'_'))
            && let Some(dec) = decode_base64(tok)
            && is_mostly_printable(&dec)
        {
            seen.push(tok);
            out.push_str(&format!("- Base64: {tok} -> {dec}\n"));
            count += 1;
        }
    }
    out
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
}
