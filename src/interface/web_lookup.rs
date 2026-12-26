use std::process::Command;

const MAX_FETCH_BYTES: usize = 4096;

pub(crate) fn extract_web_requests(reply: &str) -> Vec<String> {
    let mut out = Vec::new();
    for tag in ["[WEB_SEARCH:", "[WEB_FETCH:"] {
        let mut rest = reply;
        while let Some(pos) = rest.find(tag) {
            let after = &rest[pos + tag.len()..];
            let Some(end) = after.find(']') else {
                break;
            };
            let val = after[..end].trim();
            if !val.is_empty() && !out.iter().any(|x| x == val) {
                out.push(val.to_string());
                if out.len() >= 2 {
                    return out;
                }
            }
            rest = &after[end + 1..];
        }
    }
    out
}

pub(crate) fn collect_web_notes<W: std::io::Write>(reply: &str, out: &mut W) -> Option<String> {
    let reqs = extract_web_requests(reply);
    if reqs.is_empty() {
        return None;
    }
    let mut notes = String::new();
    for req in reqs {
        match run_web_query_or_url(&req) {
            Ok((action, summary)) => {
                let _ = super::tui::log_agent_event(out, "web", &action);
                notes.push_str(&summary);
                notes.push('\n');
            }
            Err(err) => {
                let _ = super::tui::log_agent_event(out, "web", &format!("skipped: {err}"));
            }
        }
    }
    (!notes.is_empty()).then_some(notes)
}

pub(crate) fn run_web_query_or_url(input: &str) -> Result<(String, String), String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty web query or URL".to_string());
    }
    if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
        let summary = fetch_open_url(trimmed)?;
        Ok((format!("fetching {trimmed}"), summary))
    } else {
        let summary = search_open_web(trimmed)?;
        Ok((format!("searching '{trimmed}'"), summary))
    }
}

pub(crate) fn search_open_web(query: &str) -> Result<String, String> {
    let encoded = url_encode(query);
    let url = format!("https://html.duckduckgo.com/html/?q={encoded}");
    let html = curl_get(&url, 64 * 1024)?;
    let results = parse_ddg_results(&html, 5);
    if results.is_empty() {
        return Ok(format!("No open-web results parsed for '{query}'."));
    }
    let mut out = format!("Open-web search results for '{query}' (in-memory summary only):\n");
    for (i, (title, link, snippet)) in results.iter().enumerate() {
        out.push_str(&format!("{}. {title}\n   URL: {link}\n   {snippet}\n", i + 1));
    }
    Ok(out)
}

pub(crate) fn fetch_open_url(url: &str) -> Result<String, String> {
    validate_public_url(url)?;
    let raw = curl_get(url, 128 * 1024)?;
    let text = strip_html_to_text(&raw);
    let clipped = clip_utf8(&text, MAX_FETCH_BYTES);
    Ok(format!("Open-web page summary ({url}):\n{clipped}"))
}

fn validate_public_url(url: &str) -> Result<(), String> {
    let lower = url.to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .ok_or_else(|| "only http/https URLs are supported".to_string())?;
    let host = rest.split(['/', ':', '?']).next().unwrap_or("");
    if host.is_empty()
        || host == "localhost"
        || host.starts_with("127.")
        || host.starts_with("10.")
        || host.starts_with("192.168.")
        || host.starts_with("169.254.")
        || host.starts_with("[::1]")
    {
        return Err("refusing local/private network URL".to_string());
    }
    Ok(())
}

fn curl_get(url: &str, max_bytes: usize) -> Result<String, String> {
    let output = Command::new("curl")
        .args([
            "-fsSL",
            "--max-time",
            "12",
            "-A",
            "Mozilla/5.0 (X11; Linux x86_64) vigil-dfir/0.1",
            url,
        ])
        .output()
        .map_err(|e| format!("curl failed to launch: {e}"))?;
    if !output.status.success() {
        let err = String::from_utf8_lossy(&output.stderr);
        return Err(format!("curl failed: {}", err.trim()));
    }
    let slice = &output.stdout[..output.stdout.len().min(max_bytes)];
    Ok(String::from_utf8_lossy(slice).into_owned())
}

fn parse_ddg_results(html: &str, limit: usize) -> Vec<(String, String, String)> {
    let mut results = Vec::new();
    let mut rest = html;
    while results.len() < limit {
        let Some(pos) = rest.find("class=\"result__a\"") else {
            break;
        };
        let chunk = &rest[pos..];
        let href = extract_attr(chunk, "href=\"")
            .map(|h| decode_ddg_redirect(&h))
            .unwrap_or_default();
        let title = chunk
            .find('>')
            .and_then(|s| chunk[s + 1..].find("</a>").map(|e| strip_html_to_text(&chunk[s + 1..s + 1 + e])))
            .unwrap_or_default();
        let snippet = chunk
            .find("result__snippet")
            .and_then(|p| chunk[p..].find('>').map(|s| &chunk[p + s + 1..]))
            .and_then(|s| s.find("</a>").or_else(|| s.find("</div>")).map(|e| strip_html_to_text(&s[..e])))
            .unwrap_or_default();
        if !title.is_empty() && !href.is_empty() {
            results.push((title, href, snippet));
        }
        rest = &chunk[16..];
    }
    results
}

fn extract_attr(s: &str, key: &str) -> Option<String> {
    let start = s.find(key)? + key.len();
    let end = s[start..].find('"')?;
    Some(s[start..start + end].replace("&amp;", "&"))
}

fn decode_ddg_redirect(href: &str) -> String {
    if let Some(pos) = href.find("uddg=") {
        let raw = href[pos + 5..].split('&').next().unwrap_or("");
        return url_decode(raw);
    }
    if href.starts_with("//") {
        return format!("https:{href}");
    }
    href.to_string()
}

fn strip_html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut in_tag = false;
    let mut skip_block = false;
    let lower = html.to_ascii_lowercase();
    let bytes = html.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !in_tag && lower[i..].starts_with("<script") {
            skip_block = true;
            in_tag = true;
        } else if !in_tag && lower[i..].starts_with("<style") {
            skip_block = true;
            in_tag = true;
        } else if skip_block && (lower[i..].starts_with("</script>") || lower[i..].starts_with("</style>")) {
            skip_block = false;
            in_tag = true;
        } else if bytes[i] == b'<' {
            in_tag = true;
        } else if bytes[i] == b'>' {
            in_tag = false;
            if !out.ends_with(' ') {
                out.push(' ');
            }
        } else if !in_tag && !skip_block {
            let ch = html[i..].chars().next().unwrap_or(' ');
            if ch.is_whitespace() {
                if !out.ends_with(' ') {
                    out.push(' ');
                }
            } else {
                out.push(ch);
            }
            i += ch.len_utf8();
            continue;
        }
        i += 1;
    }
    out.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .trim()
        .to_string()
}

fn url_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if b == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = ((bytes[i + 1] as char).to_digit(16), (bytes[i + 2] as char).to_digit(16)) {
                out.push(((hi << 4) | lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn clip_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let end = s
        .char_indices()
        .map(|(i, c)| i + c.len_utf8())
        .take_while(|&n| n <= max_bytes)
        .last()
        .unwrap_or(0);
    &s[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_private_urls_and_parses_ddg_html() {
        assert!(validate_public_url("http://127.0.0.1:8080/secret").is_err());
        assert!(validate_public_url("http://169.254.169.254/latest").is_err());
        assert!(validate_public_url("https://example.com/post").is_ok());

        let sample = r#"<a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fattack.mitre.org%2F">MITRE ATT&amp;CK</a><a class="result__snippet">Adversary tactics</a>"#;
        let parsed = parse_ddg_results(sample, 5);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].1, "https://attack.mitre.org/");
    }
}
