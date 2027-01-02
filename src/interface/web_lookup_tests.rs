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
