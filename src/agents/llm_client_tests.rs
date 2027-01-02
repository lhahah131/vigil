use super::*;

#[test]
fn empty_models_returns_explicit_not_ok_report() {
    let config = AppConfig::default();
    let report = verify_model_mesh(&config, None);
    assert_eq!(report.configured_models, 0);
    assert!(!report.all_ok);
}

#[test]
fn missing_api_key_env_fails_before_network_call() {
    let model = ModelConfig {
        name: "cloud".to_string(),
        provider: ModelProvider::Api,
        model: "gpt-4o-mini".to_string(),
        enabled: true,
        endpoint: Some("https://api.example.com".to_string()),
        api_key_env: Some("VPS_FORENSIC_NONEXISTENT_KEY_XYZ".to_string()),
        auth_profile: None,
        context_window: None,
        effort: None,
    };
    let err = ping_model(&model, 5).unwrap_err();
    assert!(matches!(err, LlmClientError::MissingApiKeyEnv(_)));
}

#[test]
fn build_curl_config_rejects_control_chars_and_omits_data() {
    assert!(build_curl_config("https://example.com\r\noutput = /tmp/x", None).is_err());
    assert!(build_curl_config("https://example.com\n", None).is_err());
    assert!(build_curl_config("https://example.com\0", None).is_err());
    assert!(build_curl_config("https://example.com", Some("tok\r\nheader = X: 1")).is_err());

    let cfg = build_curl_config("https://example.com/v1/chat/completions", Some("sk-\"test\"\\1"))
        .unwrap();
    assert!(cfg.contains("url = \"https://example.com/v1/chat/completions\""));
    assert!(cfg.contains("request = \"POST\""));
    assert!(cfg.contains("Authorization: Bearer sk-\\\"test\\\"\\\\1"));
    assert!(!cfg.contains("data ="));
}

#[test]
fn post_json_via_curl_enforces_rust_wall_clock_timeout() {
    use std::net::TcpListener;
    use std::time::Instant;

    if CapabilitiesReport::detect_optional("curl").executable_path().is_none() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        if let Ok((_stream, _)) = listener.accept() {
            std::thread::sleep(Duration::from_secs(3));
        }
    });

    let url = format!("http://127.0.0.1:{port}/v1/chat/completions");
    let start = Instant::now();
    // curl's own --max-time is 30s so only the Rust wall-clock deadline (400ms) can trigger here.
    let err = post_json_via_curl_with_deadline(
        &url,
        r#"{"ping":true}"#,
        Some("test-token"),
        30,
        Duration::from_millis(400),
    )
    .unwrap_err();
    let elapsed = start.elapsed();

    let _ = server.join();
    assert!(
        matches!(err, LlmClientError::RequestFailed(ref m) if m.contains("timed out")),
        "expected timeout error, got: {err:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "expected fast Rust-side timeout, took {elapsed:?}"
    );
}

#[test]
fn post_json_via_curl_sends_headers_and_body_via_stdin_and_reads_json() {
    use std::io::Read;
    use std::net::TcpListener;

    if CapabilitiesReport::detect_optional("curl").executable_path().is_none() {
        return;
    }
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    let s = String::from_utf8_lossy(&buf);
                    if let Some((hdr, body)) = s.split_once("\r\n\r\n") {
                        let content_len = hdr
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())?
                            })
                            .unwrap_or(0);
                        if body.len() >= content_len {
                            break;
                        }
                    }
                }
                Err(_) => break,
            }
        }
        let req = String::from_utf8_lossy(&buf).into_owned();
        let resp_body = r#"{"choices":[{"message":{"content":"PONG"}}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
            resp_body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        req
    });

    let url = format!("http://127.0.0.1:{port}/v1/chat/completions");
    let payload = r#"{"model":"local","messages":[{"role":"user","content":"ping"}]}"#;
    let body = post_json_via_curl(&url, payload, Some("tok_secret_123"), 5).unwrap();
    let req = server.join().unwrap();

    assert!(req.starts_with("POST /v1/chat/completions "), "{req}");
    assert!(req.to_ascii_lowercase().contains("authorization: bearer tok_secret_123"), "{req}");
    assert!(req.to_ascii_lowercase().contains("content-type: application/json"), "{req}");
    assert!(req.contains(payload), "{req}");
    assert_eq!(body, r#"{"choices":[{"message":{"content":"PONG"}}]}"#);
}
