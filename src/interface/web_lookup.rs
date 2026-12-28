use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::time::Duration;

use crate::tools::capability::CapabilitiesReport;
use crate::tools::wrapper::{SubprocessLimits, run_command_bounded_cancellable};

const MAX_FETCH_BYTES: usize = 4096;
const MAX_REDIRECTS: usize = 5;
const MAX_HEADER_OVERHEAD_BYTES: usize = 16 * 1024;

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
    if starts_with_ignore_ascii_case(trimmed.as_bytes(), b"https://")
        || starts_with_ignore_ascii_case(trimmed.as_bytes(), b"http://")
    {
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

fn parse_url_parts(url: &str) -> Result<(bool, String, u16), String> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("URL contains control characters or whitespace".to_string());
    }
    let bytes = url.as_bytes();
    let (is_https, scheme_len) = if starts_with_ignore_ascii_case(bytes, b"https://") {
        (true, 8)
    } else if starts_with_ignore_ascii_case(bytes, b"http://") {
        (false, 7)
    } else {
        return Err("only http/https URLs are supported".to_string());
    };
    let rest = &url[scheme_len..];
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() {
        return Err("URL is missing host".to_string());
    }
    if authority.contains('@') {
        return Err("URL userinfo is not allowed".to_string());
    }
    let default_port = if is_https { 443 } else { 80 };
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let (ip_str, tail) = after_bracket
            .split_once(']')
            .ok_or_else(|| "invalid IPv6 host in URL".to_string())?;
        let port = if tail.is_empty() {
            default_port
        } else if let Some(port_str) = tail.strip_prefix(':') {
            parse_port(port_str)?
        } else {
            return Err("invalid authority in URL".to_string());
        };
        if ip_str.is_empty() {
            return Err("URL is missing IPv6 host".to_string());
        }
        return Ok((is_https, ip_str.to_ascii_lowercase(), port));
    }

    let (raw_host, port) = match authority.rsplit_once(':') {
        Some((h, port_str)) if !h.contains(':') => (h, parse_port(port_str)?),
        Some(_) => return Err("invalid host in URL".to_string()),
        None => (authority, default_port),
    };
    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err("URL is missing host".to_string());
    }
    Ok((is_https, host, port))
}

fn parse_port(port_str: &str) -> Result<u16, String> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port '{port_str}'"))?;
    if port == 0 {
        return Err("port 0 is not allowed".to_string());
    }
    Ok(port)
}

fn is_blocked_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_private()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || o[0] >= 240
}

fn is_blocked_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ipv4(v4);
    }
    let s = v6.segments();
    if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
        return true;
    }
    if s[0..6] == [0; 6] {
        let ipv4 = Ipv4Addr::from(((s[6] as u32) << 16) | (s[7] as u32));
        return is_blocked_ipv4(ipv4);
    }
    (s[0] & 0xfe00) == 0xfc00
        || (s[0] & 0xffc0) == 0xfe80
        || (s[0] & 0xffc0) == 0xfec0
}

fn is_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_blocked_ipv4(v4),
        IpAddr::V6(v6) => is_blocked_ipv6(v6),
    }
}

fn looks_like_obfuscated_ipv4(host: &str) -> bool {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return false;
    }
    parts.iter().all(|part| {
        !part.is_empty()
            && (part.bytes().all(|b| b.is_ascii_digit())
                || (part.len() > 2
                    && (part.starts_with("0x") || part.starts_with("0X"))
                    && part[2..].bytes().all(|b| b.is_ascii_hexdigit())))
    })
}

fn validate_public_url(url: &str) -> Result<(), String> {
    let (_is_https, host, _port) = parse_url_parts(url)?;
    if host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
    {
        return Err("refusing local/private network URL".to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err("refusing local/private network URL".to_string());
        }
        return Ok(());
    }
    if looks_like_obfuscated_ipv4(&host) {
        return Err("refusing obfuscated numeric IPv4 URL".to_string());
    }
    Ok(())
}

fn format_curl_resolve(host: &str, port: u16, ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => format!("{host}:{port}:{v4}"),
        IpAddr::V6(v6) => format!("{host}:{port}:[{v6}]"),
    }
}

fn validate_resolved_ips(url: &str) -> Result<Option<String>, String> {
    let (_is_https, host, port) = parse_url_parts(url)?;
    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_blocked_ip(ip) {
            return Err("refusing local/private network URL".to_string());
        }
        return Ok(None);
    }
    let addrs = (host.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for '{host}': {e}"))?;
    let mut pinned: Option<IpAddr> = None;
    for addr in addrs {
        if is_blocked_ip(addr.ip()) {
            return Err("refusing local/private network URL".to_string());
        }
        if pinned.is_none() {
            pinned = Some(addr.ip());
        }
    }
    let Some(ip) = pinned else {
        return Err(format!("DNS resolution returned no addresses for '{host}'"));
    };
    Ok(Some(format_curl_resolve(&host, port, ip)))
}

fn resolve_redirect_url(base_url: &str, location: &str) -> Result<String, String> {
    let loc = location.trim();
    if loc.is_empty() || loc.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("invalid redirect Location header".to_string());
    }
    if starts_with_ignore_ascii_case(loc.as_bytes(), b"http://")
        || starts_with_ignore_ascii_case(loc.as_bytes(), b"https://")
    {
        return Ok(loc.to_string());
    }
    let (scheme, after_scheme) = if starts_with_ignore_ascii_case(base_url.as_bytes(), b"https://")
    {
        ("https", &base_url[8..])
    } else if starts_with_ignore_ascii_case(base_url.as_bytes(), b"http://") {
        ("http", &base_url[7..])
    } else {
        return Err("only http/https URLs are supported".to_string());
    };
    let authority_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let origin = format!("{scheme}://{}", &after_scheme[..authority_end]);

    if loc.starts_with("//") {
        return Ok(format!("{scheme}:{loc}"));
    }
    if let Some(colon) = loc.find(':') {
        let before_delim = loc.find(['/', '?', '#']).unwrap_or(loc.len());
        if colon < before_delim {
            return Err("redirect uses unsupported URL scheme".to_string());
        }
    }
    if loc.starts_with('/') {
        return Ok(format!("{origin}{loc}"));
    }
    if loc.starts_with('?') || loc.starts_with('#') {
        let base_no_frag = base_url.split('#').next().unwrap_or(base_url);
        let base_path = if loc.starts_with('?') {
            base_no_frag.split('?').next().unwrap_or(base_no_frag)
        } else {
            base_no_frag
        };
        return Ok(format!("{base_path}{loc}"));
    }
    let base_path_part = after_scheme[authority_end..]
        .split(['?', '#'])
        .next()
        .unwrap_or("");
    let dir = match base_path_part.rfind('/') {
        Some(idx) => &base_path_part[..=idx],
        None => "/",
    };
    Ok(format!("{origin}{dir}{loc}"))
}

fn parse_http_response(raw: &str) -> Result<(u16, Vec<(String, String)>, &str), String> {
    let mut rest = raw;
    loop {
        let (header_block, body) = if let Some(pos) = rest.find("\r\n\r\n") {
            (&rest[..pos], &rest[pos + 4..])
        } else if let Some(pos) = rest.find("\n\n") {
            (&rest[..pos], &rest[pos + 2..])
        } else {
            return Err("malformed HTTP response (missing header separator)".to_string());
        };
        let mut lines = header_block.lines();
        let status_line = lines
            .next()
            .ok_or_else(|| "malformed HTTP response (missing status line)".to_string())?
            .trim();
        let mut parts = status_line.split_whitespace();
        let _proto = parts.next().unwrap_or("");
        let status: u16 = parts
            .next()
            .and_then(|code| code.parse().ok())
            .ok_or_else(|| format!("malformed HTTP status line: '{status_line}'"))?;
        let mut headers = Vec::new();
        for line in lines {
            if let Some((name, val)) = line.split_once(':') {
                headers.push((name.trim().to_ascii_lowercase(), val.trim().to_string()));
            }
        }
        let is_proxy_established = status == 200
            && status_line
                .to_ascii_lowercase()
                .contains("connection established")
            && body.starts_with("HTTP/");
        if (100..200).contains(&status) || is_proxy_established {
            rest = body;
            continue;
        }
        return Ok((status, headers, body));
    }
}

fn curl_get_once(
    curl_bin: &std::path::Path,
    url: &str,
    resolve_arg: Option<&str>,
    limits: SubprocessLimits,
) -> Result<String, String> {
    let mut args = vec![
        OsString::from("-sS"),
        OsString::from("--proto"),
        OsString::from("=http,https"),
        OsString::from("-i"),
        OsString::from("--max-time"),
        OsString::from("15"),
        OsString::from("-A"),
        OsString::from("Mozilla/5.0 (X11; Linux x86_64) vigil-dfir/0.1"),
    ];
    if let Some(pin) = resolve_arg {
        args.push(OsString::from("--resolve"));
        args.push(OsString::from(pin));
    }
    args.push(OsString::from("--"));
    args.push(OsString::from(url));
    let output = run_command_bounded_cancellable(
        curl_bin,
        &args,
        None,
        limits,
        crate::agents::llm_client::is_cancelled,
    )
    .map_err(|e| format!("curl failed: {e}"))?;
    Ok(output.stdout)
}

fn curl_get(url: &str, max_bytes: usize) -> Result<String, String> {
    let curl_cap = CapabilitiesReport::detect_optional("curl");
    let curl_bin = curl_cap
        .executable_path()
        .ok_or_else(|| "curl was not found in PATH".to_string())?;
    let limits = SubprocessLimits {
        timeout: Duration::from_secs(15),
        max_output_bytes: max_bytes.saturating_add(MAX_HEADER_OVERHEAD_BYTES),
    };
    let mut current_url = url.to_string();
    for _hop in 0..=MAX_REDIRECTS {
        validate_public_url(&current_url)?;
        let resolve_arg = validate_resolved_ips(&current_url)?;
        let raw = curl_get_once(curl_bin, &current_url, resolve_arg.as_deref(), limits)?;
        let (status, headers, body) = parse_http_response(&raw)?;
        match status {
            301 | 302 | 303 | 307 | 308 => {
                let location = headers
                    .iter()
                    .find(|(k, _)| k == "location")
                    .map(|(_, v)| v.as_str())
                    .ok_or_else(|| format!("HTTP {status} redirect missing Location header"))?;
                current_url = resolve_redirect_url(&current_url, location)?;
            }
            200..=299 => return Ok(clip_utf8(body, max_bytes).to_string()),
            _ => return Err(format!("HTTP error status {status}")),
        }
    }
    Err("too many redirects".to_string())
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

fn starts_with_ignore_ascii_case(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.len() >= needle.len() && haystack[..needle.len()].eq_ignore_ascii_case(needle)
}

fn strip_html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len() / 2);
    let mut in_tag = false;
    let mut skip_block = false;
    let bytes = html.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if !in_tag && starts_with_ignore_ascii_case(&bytes[i..], b"<script") {
            skip_block = true;
            in_tag = true;
        } else if !in_tag && starts_with_ignore_ascii_case(&bytes[i..], b"<style") {
            skip_block = true;
            in_tag = true;
        } else if skip_block
            && (starts_with_ignore_ascii_case(&bytes[i..], b"</script>")
                || starts_with_ignore_ascii_case(&bytes[i..], b"</style>"))
        {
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
            if html.is_char_boundary(i)
                && let Some(ch) = html[i..].chars().next()
            {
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

    #[test]
    fn rejects_ssrf_edge_cases() {
        for bad in [
            "http://0.0.0.0/",
            "http://172.16.0.1/",
            "http://172.31.255.254/",
            "http://100.64.0.1/",
            "http://198.18.0.1/",
            "http://[::1]/",
            "http://[::]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[::127.0.0.1]/",
            "http://[fc00::1]/",
            "http://[fd12:3456::1]/",
            "http://[fe80::1]/",
            "http://user:pass@example.com/",
            "http://2130706433/",
            "http://0177.0.0.1/",
            "http://0x7f000001/",
            "http://example.com/\r\nX-Test: 1",
            "http://localhost./secret",
            "http://service.internal/admin",
            "file:///etc/passwd",
        ] {
            assert!(validate_public_url(bad).is_err(), "expected error for {bad}");
        }
        assert!(validate_public_url("http://172.32.0.1/").is_ok());
        assert!(validate_public_url("https://[2606:2800:220:1:248:1893:25c8:1946]/").is_ok());
    }

    #[test]
    fn resolves_redirects_safely() {
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b?x=1", "/new").unwrap(),
            "https://example.com/new"
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b", "c.html").unwrap(),
            "https://example.com/a/c.html"
        );
        assert_eq!(
            resolve_redirect_url("https://example.com/a/b", "//cdn.example.org/x").unwrap(),
            "https://cdn.example.org/x"
        );
        assert!(resolve_redirect_url("https://example.com/a", "file:///etc/passwd").is_err());
    }

    #[test]
    fn parses_http_responses_with_interim_headers_and_redirects() {
        let cont = "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nhello";
        let (status, headers, body) = parse_http_response(cont).unwrap();
        assert_eq!(status, 200);
        assert_eq!(body, "hello");
        assert!(headers.iter().any(|(k, v)| k == "content-type" && v == "text/plain"));

        let redir = "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1/admin\r\n\r\n";
        let (r_status, r_headers, _) = parse_http_response(redir).unwrap();
        assert_eq!(r_status, 302);
        assert_eq!(
            r_headers.iter().find(|(k, _)| k == "location").unwrap().1,
            "http://127.0.0.1/admin"
        );
    }

    #[test]
    fn strips_uppercase_tags_and_preserves_utf8_text() {
        let html = r#"<DIV title="café">Hello<SCRIPT>alert(1)</SCRIPT><STYLE>.x{}</STYLE> dünyası &amp; friends</DIV>"#;
        let text = strip_html_to_text(html);
        assert!(text.contains("Hello"), "{text}");
        assert!(text.contains("dünyası & friends"), "{text}");
        assert!(!text.contains("alert"), "{text}");
        assert!(!text.contains(".x{}"), "{text}");
    }

    #[test]
    fn formats_curl_resolve_for_ipv4_and_ipv6() {
        let v4: IpAddr = "93.184.216.34".parse().unwrap();
        let v6: IpAddr = "2606:2800:220:1:248:1893:25c8:1946".parse().unwrap();
        assert_eq!(
            format_curl_resolve("example.com", 443, v4),
            "example.com:443:93.184.216.34"
        );
        assert_eq!(
            format_curl_resolve("example.com", 443, v6),
            "example.com:443:[2606:2800:220:1:248:1893:25c8:1946]"
        );
        assert!(validate_resolved_ips("http://127.0.0.1:80/").is_err());
        assert_eq!(
            validate_resolved_ips("https://93.184.216.34:443/").unwrap(),
            None
        );
    }

    #[test]
    fn curl_get_once_pins_dns_with_resolve_flag() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let curl_cap = CapabilitiesReport::detect_optional("curl");
        let Some(curl_bin) = curl_cap.executable_path() else {
            return;
        };
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            let body = "PINNED_OK";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            req
        });

        let fake_host = "vigil-pin-test.invalid";
        let url = format!("http://{fake_host}:{port}/hello");
        let pin = format_curl_resolve(fake_host, port, IpAddr::V4(Ipv4Addr::LOCALHOST));
        let limits = SubprocessLimits {
            timeout: Duration::from_secs(5),
            max_output_bytes: 8192,
        };
        let raw = curl_get_once(curl_bin, &url, Some(&pin), limits).unwrap();
        let req = server.join().unwrap();
        let (status, _, body) = parse_http_response(&raw).unwrap();

        assert_eq!(status, 200);
        assert_eq!(body, "PINNED_OK");
        assert!(req.to_ascii_lowercase().contains(&format!("host: {fake_host}:{port}")), "{req}");
    }
}
