use super::{MAX_OCR_ATTEMPTS, is_flag_like, is_mostly_printable};

pub(super) fn recover_ocr_base32_flag(token: &str) -> Option<(String, String)> {
    let mut budget = MAX_OCR_ATTEMPTS;
    recover_ocr_base32_flag_with_budget(token, &mut budget)
}

fn recover_ocr_base32_flag_with_budget(
    token: &str,
    budget: &mut usize,
) -> Option<(String, String)> {
    if token.len() > 512 || *budget == 0 {
        return None;
    }

    if token.len() % 8 == 1 && token.len() >= 17 {
        let bytes = token.as_bytes();
        for i in 0..bytes.len() {
            if *budget == 0 {
                return None;
            }
            let is_dup_or_noise = (i + 1 < bytes.len()
                && (bytes[i] == bytes[i + 1]
                    || ocr_base32_alternate(bytes[i]) == Some(bytes[i + 1])))
                || matches!(bytes[i], b'0' | b'1' | b'8' | b'9');
            if !is_dup_or_noise {
                continue;
            }
            let mut shortened = Vec::with_capacity(bytes.len() - 1);
            shortened.extend_from_slice(&bytes[..i]);
            shortened.extend_from_slice(&bytes[i + 1..]);
            if let Ok(s) = std::str::from_utf8(&shortened)
                && let Some(recovered) = recover_ocr_base32_flag_with_budget(s, budget)
            {
                return Some(recovered);
            }
        }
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
        if *budget == 0 {
            return None;
        }
        if let Some(recovered) =
            find_ocr_base32_flag(&mut candidate, &ambiguous, 0, changes, budget)
        {
            return Some(recovered);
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
    budget: &mut usize,
) -> Option<(String, String)> {
    if *budget == 0 {
        return None;
    }
    if changes_left == 0 {
        *budget -= 1;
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
        if *budget == 0 {
            return None;
        }
        let (position, alternate) = ambiguous[index];
        let original = candidate[position];
        candidate[position] = alternate;
        if let Some(recovered) =
            find_ocr_base32_flag(candidate, ambiguous, index + 1, changes_left - 1, budget)
        {
            return Some(recovered);
        }
        candidate[position] = original;
    }
    None
}


pub(super) fn decode_url(s: &str) -> Option<String> {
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

pub(super) fn decode_hex(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    String::from_utf8(out).ok()
}

pub(super) fn decode_base32(s: &str) -> Option<String> {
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

pub(super) fn decode_base64(s: &str) -> Option<String> {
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

