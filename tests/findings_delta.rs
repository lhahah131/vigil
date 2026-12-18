use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{TimeZone, Utc};
use serde_json::{Value, json};
use vps_forensic_mcp::core::case_state::{CasePhase, CaseState, ExecutionMode, Role};
use vps_forensic_mcp::core::case_vault::CaseVault;
use vps_forensic_mcp::core::config::AppConfig;
use vps_forensic_mcp::core::findings::{
    FindingCandidate, collect_unseen_findings, ingest_findings, mark_findings_seen,
};
use vps_forensic_mcp::interface::mcp_server::handle_jsonrpc_line;

fn temp_dir(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vps-forensic-mcp-delta-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn mcp_delta_findings_tracks_seen_and_redacts_secrets() {
    let root = temp_dir("mcp-delta");
    let vault = CaseVault::new(root.join("cases"));
    let config = AppConfig::default();

    let mut state = CaseState::new("CASE-DELTA-001", ExecutionMode::Auto, 15).unwrap();
    state.current_phase = CasePhase::Triage;

    let mut ioc = BTreeMap::new();
    ioc.insert("path".into(), Value::String("/var/www/.env".into()));
    ioc.insert("token".into(), Value::String("Bearer topsecret999".into()));

    let ingest = ingest_findings(
        &mut state,
        vec![
            FindingCandidate {
                reported_by: Role::CodeSurgeon,
                timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 16, 10, 0, 0).unwrap(),
                category: "secret_exposure".into(),
                summary: "Exposed token=abc123 in .env".into(),
                ioc: ioc.clone(),
            },
            // Duplicate IoC should be deduplicated.
            FindingCandidate {
                reported_by: Role::CodeSurgeon,
                timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 16, 10, 1, 0).unwrap(),
                category: "secret_exposure".into(),
                summary: "Duplicate report".into(),
                ioc,
            },
        ],
    )
    .unwrap();
    assert_eq!(ingest.added_ids, vec!["FND-001"]);
    assert_eq!(ingest.duplicates_skipped, 1);
    vault.save(&state).unwrap();

    // First MCP get_delta_findings call returns FND-001 and marks it seen.
    let req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "get_delta_findings",
            "arguments": { "case_id": "CASE-DELTA-001", "role": "manager" }
        }
    })
    .to_string();

    let resp_str = handle_jsonrpc_line(&config, &vault, &req).unwrap();
    let resp: Value = serde_json::from_str(&resp_str).unwrap();
    assert_eq!(resp["result"]["isError"], false);

    let payload_text = resp["result"]["content"][0]["text"].as_str().unwrap();
    assert!(payload_text.contains("FND-001"));
    assert!(payload_text.contains("<REDACTED>"));
    assert!(!payload_text.contains("topsecret999"));
    assert!(!payload_text.contains("abc123"));

    // Second call returns 0 unseen findings.
    let reloaded = vault.load("CASE-DELTA-001").unwrap();
    let unseen = collect_unseen_findings(&reloaded, None, 10).unwrap();
    assert!(unseen.items.is_empty());

    // Calling mark_findings_seen on empty slice changes nothing.
    let mut dummy = reloaded;
    assert_eq!(mark_findings_seen(&mut dummy, &[]), 0);

    fs::remove_dir_all(root).unwrap();
}
