use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::case_state::{CasePhase, CaseState, Finding, Role, StateValidationError};

const DEFAULT_SUMMARY_MAX_CHARS: usize = 240;
const DEFAULT_IOC_STRING_MAX_CHARS: usize = 256;

#[derive(Debug, Clone, PartialEq)]
pub struct FindingCandidate {
    pub reported_by: Role,
    pub timestamp_utc: DateTime<Utc>,
    pub category: String,
    pub summary: String,
    pub ioc: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngestFindingsReport {
    pub added_ids: Vec<String>,
    pub duplicates_skipped: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeltaFindingsPage {
    pub phase: CasePhase,
    pub items: Vec<Finding>,
    pub total_unseen: usize,
    pub remaining_unseen: usize,
}

#[derive(Debug)]
pub enum FindingsError {
    InvalidPhase(CasePhase),
    Validation(StateValidationError),
}

impl fmt::Display for FindingsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPhase(phase) => write!(
                formatter,
                "delta findings are only available in triage, deep_dive, or synthesis (current: {:?})",
                phase
            ),
            Self::Validation(error) => write!(formatter, "invalid finding data: {error}"),
        }
    }
}

impl Error for FindingsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Validation(error) => Some(error),
            Self::InvalidPhase(_) => None,
        }
    }
}

impl From<StateValidationError> for FindingsError {
    fn from(error: StateValidationError) -> Self {
        Self::Validation(error)
    }
}

/// Computes a deterministic `sha256:<hex>` fingerprint from role, category, and canonical IoCs.
pub fn compute_fingerprint(
    reported_by: Role,
    category: &str,
    ioc: &BTreeMap<String, Value>,
) -> String {
    let role_json = serde_json::to_string(&reported_by).unwrap_or_default();
    let ioc_json = serde_json::to_string(ioc).unwrap_or_else(|_| "{}".to_string());

    let mut hasher = Sha256::new();
    hasher.update(role_json.as_bytes());
    hasher.update(b"\n");
    hasher.update(category.trim().as_bytes());
    hasher.update(b"\n");
    hasher.update(ioc_json.as_bytes());

    format!("sha256:{:x}", hasher.finalize())
}

/// Redacts common secret patterns (Bearer tokens, key=value credentials, PEM private keys).
pub fn redact_secrets(input: &str) -> String {
    let mut text = redact_pem_blocks(input);
    text = redact_bearer_tokens(&text);
    redact_kv_secrets(&text)
}

fn redact_pem_blocks(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut remaining = input;

    while let Some(start) = remaining.find("-----BEGIN ") {
        let Some(header_end) = remaining[start..].find("PRIVATE KEY-----") else {
            out.push_str(&remaining[..start + 11]);
            remaining = &remaining[start + 11..];
            continue;
        };
        out.push_str(&remaining[..start]);
        let after_header = start + header_end + "PRIVATE KEY-----".len();
        if let Some(end_rel) = remaining[after_header..].find("-----END ") {
            let end_line = remaining[after_header + end_rel..]
                .find("-----")
                .and_then(|_| {
                    remaining[after_header + end_rel + 9..]
                        .find("-----")
                        .map(|tail| after_header + end_rel + 9 + tail + 5)
                });
            out.push_str("<REDACTED>");
            match end_line {
                Some(idx) => remaining = &remaining[idx..],
                None => {
                    remaining = "";
                    break;
                }
            }
        } else {
            out.push_str("<REDACTED>");
            remaining = "";
            break;
        }
    }
    out.push_str(remaining);
    out
}

fn redact_bearer_tokens(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0;
    let lower = input.to_ascii_lowercase();

    while let Some(pos) = lower[idx..].find("bearer ") {
        let abs = idx + pos;
        out.push_str(&input[idx..abs]);
        out.push_str("Bearer <REDACTED>");
        let mut end = abs + 7;
        while let Some(ch) = input[end..].chars().next() {
            if ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';' | ')') {
                break;
            }
            end += ch.len_utf8();
        }
        idx = end;
    }
    out.push_str(&input[idx..]);
    out
}

fn redact_kv_secrets(input: &str) -> String {
    let keys = [
        "access_token",
        "refresh_token",
        "private_key",
        "password",
        "passwd",
        "db_pass",
        "api_key",
        "apikey",
        "secret",
        "token",
        "pass",
    ];
    let mut current = input.to_string();

    for key in keys {
        let mut out = String::with_capacity(current.len());
        let mut idx = 0;
        let lower = current.to_ascii_lowercase();

        while let Some(pos) = lower[idx..].find(key) {
            let abs = idx + pos;
            let key_end = abs + key.len();

            let prev_is_alnum = current[..abs]
                .chars()
                .next_back()
                .is_some_and(|ch| ch.is_ascii_alphanumeric());
            if prev_is_alnum {
                out.push_str(&current[idx..key_end]);
                idx = key_end;
                continue;
            }

            let mut sep = key_end;
            if let Some(ch) = current[sep..].chars().next()
                && matches!(ch, '"' | '\'')
            {
                sep += ch.len_utf8();
            }
            while let Some(ch) = current[sep..].chars().next() {
                if ch == ' ' || ch == '\t' {
                    sep += ch.len_utf8();
                } else {
                    break;
                }
            }

            let Some(delim) = current[sep..].chars().next() else {
                out.push_str(&current[idx..key_end]);
                idx = key_end;
                continue;
            };
            if !matches!(delim, '=' | ':') {
                out.push_str(&current[idx..key_end]);
                idx = key_end;
                continue;
            }

            let mut val_start = sep + delim.len_utf8();
            while let Some(ch) = current[val_start..].chars().next() {
                if ch == ' ' || ch == '\t' {
                    val_start += ch.len_utf8();
                } else {
                    break;
                }
            }
            if let Some(ch) = current[val_start..].chars().next()
                && matches!(ch, '"' | '\'')
            {
                val_start += ch.len_utf8();
            }

            out.push_str(&current[idx..val_start]);
            out.push_str("<REDACTED>");

            let mut end = val_start;
            while let Some(ch) = current[end..].chars().next() {
                if ch.is_whitespace() || matches!(ch, '&' | ',' | ';' | '"' | '\'' | '}') {
                    break;
                }
                end += ch.len_utf8();
            }
            idx = end;
        }
        out.push_str(&current[idx..]);
        current = out;
    }
    current
}

pub fn compress_summary(summary: &str, max_chars: usize) -> String {
    let redacted = redact_secrets(summary);
    let collapsed: String = redacted.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_chars(&collapsed, max_chars)
}

fn compress_ioc_value(value: Value, max_chars: usize) -> Value {
    match value {
        Value::String(s) => Value::String(truncate_chars(&redact_secrets(&s), max_chars)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .take(32)
                .map(|item| compress_ioc_value(item, max_chars))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.into_iter()
                .map(|(k, v)| (k, compress_ioc_value(v, max_chars)))
                .collect(),
        ),
        other => other,
    }
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let prefix: String = text.chars().take(max_chars.saturating_sub(3)).collect();
    format!("{prefix}...")
}

pub fn ingest_findings(
    state: &mut CaseState,
    candidates: Vec<FindingCandidate>,
) -> Result<IngestFindingsReport, FindingsError> {
    let mut existing_fingerprints: BTreeSet<String> = state
        .findings
        .iter()
        .map(|f| f.fingerprint.clone())
        .collect();
    let mut next_seq = next_finding_sequence(&state.findings);

    let mut staged = Vec::new();
    let mut duplicates_skipped = 0;

    for candidate in candidates {
        let compressed_ioc: BTreeMap<String, Value> = candidate
            .ioc
            .into_iter()
            .map(|(k, v)| (k, compress_ioc_value(v, DEFAULT_IOC_STRING_MAX_CHARS)))
            .collect();

        let fingerprint =
            compute_fingerprint(candidate.reported_by, &candidate.category, &compressed_ioc);
        if !existing_fingerprints.insert(fingerprint.clone()) {
            duplicates_skipped += 1;
            continue;
        }

        let finding_id = format!("FND-{next_seq:03}");
        next_seq += 1;

        staged.push(Finding {
            finding_id,
            reported_by: candidate.reported_by,
            timestamp_utc: candidate.timestamp_utc,
            category: candidate.category.trim().to_string(),
            fingerprint,
            summary: compress_summary(&candidate.summary, DEFAULT_SUMMARY_MAX_CHARS),
            ioc: compressed_ioc,
            seen_by_manager: false,
        });
    }

    let original_len = state.findings.len();
    let added_ids: Vec<String> = staged.iter().map(|f| f.finding_id.clone()).collect();
    state.findings.extend(staged);

    if let Err(err) = state.validate() {
        state.findings.truncate(original_len);
        return Err(FindingsError::Validation(err));
    }

    Ok(IngestFindingsReport {
        added_ids,
        duplicates_skipped,
    })
}

fn next_finding_sequence(findings: &[Finding]) -> u32 {
    let max_existing = findings
        .iter()
        .filter_map(|f| f.finding_id.strip_prefix("FND-"))
        .filter_map(|num| num.parse::<u32>().ok())
        .max()
        .unwrap_or(0);
    max_existing + 1
}

/// Collects unseen findings without mutating `seen_by_manager`.
/// Call [`mark_findings_seen`] only after serialization/delivery succeeds.
pub fn collect_unseen_findings(
    state: &CaseState,
    role_filter: Option<Role>,
    max_items: usize,
) -> Result<DeltaFindingsPage, FindingsError> {
    if matches!(state.current_phase, CasePhase::Init) {
        return Err(FindingsError::InvalidPhase(state.current_phase));
    }

    let unseen: Vec<Finding> = state
        .findings
        .iter()
        .filter(|finding| !finding.seen_by_manager)
        .filter(|finding| role_filter.is_none_or(|role| finding.reported_by == role))
        .cloned()
        .collect();

    let total_unseen = unseen.len();
    let limit = max_items.max(1);
    let items: Vec<Finding> = unseen.into_iter().take(limit).collect();
    let remaining_unseen = total_unseen.saturating_sub(items.len());

    Ok(DeltaFindingsPage {
        phase: state.current_phase,
        items,
        total_unseen,
        remaining_unseen,
    })
}

/// Marks only the delivered finding IDs as `seen_by_manager = true`.
pub fn mark_findings_seen(state: &mut CaseState, delivered_ids: &[String]) -> usize {
    let ids: BTreeSet<&str> = delivered_ids.iter().map(String::as_str).collect();
    let mut marked = 0;

    for finding in &mut state.findings {
        if !finding.seen_by_manager && ids.contains(finding.finding_id.as_str()) {
            finding.seen_by_manager = true;
            marked += 1;
        }
    }

    marked
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use crate::core::case_state::ExecutionMode;

    use super::*;

    fn sample_ioc(ip: &str, path: &str) -> BTreeMap<String, Value> {
        let mut ioc = BTreeMap::new();
        ioc.insert("ip".to_string(), Value::String(ip.to_string()));
        ioc.insert("path".to_string(), Value::String(path.to_string()));
        ioc
    }

    #[test]
    fn fingerprint_deduplicates_identical_iocs_but_keeps_distinct_iocs() {
        let mut state = CaseState::new("CASE-2026-001", ExecutionMode::Auto, 15).unwrap();
        let ts = Utc.with_ymd_and_hms(2026, 12, 16, 8, 14, 22).unwrap();

        let candidates = vec![
            FindingCandidate {
                reported_by: Role::LogSurgeon,
                timestamp_utc: ts,
                category: "ssh_bruteforce".to_string(),
                summary: "Failed SSH logins from 192.0.2.10".to_string(),
                ioc: sample_ioc("192.0.2.10", "/var/log/auth.log"),
            },
            FindingCandidate {
                reported_by: Role::LogSurgeon,
                timestamp_utc: ts,
                category: "ssh_bruteforce".to_string(),
                summary: "Different summary text for same IoC".to_string(),
                ioc: sample_ioc("192.0.2.10", "/var/log/auth.log"),
            },
            FindingCandidate {
                reported_by: Role::LogSurgeon,
                timestamp_utc: ts,
                category: "ssh_bruteforce".to_string(),
                summary: "Failed SSH logins from 192.0.2.10".to_string(),
                ioc: sample_ioc("198.51.100.7", "/var/log/auth.log"),
            },
        ];

        let report = ingest_findings(&mut state, candidates).unwrap();
        assert_eq!(report.added_ids, vec!["FND-001", "FND-002"]);
        assert_eq!(report.duplicates_skipped, 1);
        assert_eq!(state.findings.len(), 2);
    }

    #[test]
    fn redacts_secrets_in_summary_and_ioc() {
        let mut state = CaseState::new("CASE-2026-002", ExecutionMode::Manual, 15).unwrap();
        let mut ioc = BTreeMap::new();
        ioc.insert(
            "header".to_string(),
            Value::String("Authorization: Bearer supersecret123".to_string()),
        );

        ingest_findings(
            &mut state,
            vec![FindingCandidate {
                reported_by: Role::CodeSurgeon,
                timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 16, 9, 0, 0).unwrap(),
                category: "leaked_secret".to_string(),
                summary: "Found password=hunter2 and -----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----".to_string(),
                ioc,
            }],
        )
        .unwrap();

        let finding = &state.findings[0];
        assert!(!finding.summary.contains("hunter2"));
        assert!(!finding.summary.contains("abc"));
        assert!(finding.summary.contains("<REDACTED>"));
        assert_eq!(
            finding.ioc.get("header"),
            Some(&Value::String(
                "Authorization: Bearer <REDACTED>".to_string()
            ))
        );
    }

    #[test]
    fn redacts_json_colon_and_db_pass_variants() {
        let sample = r#"{"password": "myJsonPassword"} db_pass=s3cr3t token: abc123xyz bypass=ok failed password for root"#;
        let redacted = redact_secrets(sample);
        assert!(!redacted.contains("myJsonPassword"));
        assert!(!redacted.contains("s3cr3t"));
        assert!(!redacted.contains("abc123xyz"));
        assert!(redacted.contains(r#"{"password": "<REDACTED>"}"#));
        assert!(redacted.contains("db_pass=<REDACTED>"));
        assert!(redacted.contains("token: <REDACTED>"));
        assert!(redacted.contains("bypass=ok"));
        assert!(redacted.contains("failed password for root"));
    }

    #[test]
    fn delta_tracker_only_marks_seen_after_delivery_and_rejects_init() {
        let mut state = CaseState::new("CASE-2026-003", ExecutionMode::Auto, 15).unwrap();
        assert!(matches!(
            collect_unseen_findings(&state, None, 10),
            Err(FindingsError::InvalidPhase(CasePhase::Init))
        ));

        state.current_phase = CasePhase::Triage;
        ingest_findings(
            &mut state,
            vec![
                FindingCandidate {
                    reported_by: Role::LogSurgeon,
                    timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 16, 8, 0, 0).unwrap(),
                    category: "ssh_bruteforce".to_string(),
                    summary: "First finding".to_string(),
                    ioc: sample_ioc("192.0.2.10", "/var/log/auth.log"),
                },
                FindingCandidate {
                    reported_by: Role::OsSurgeon,
                    timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 16, 8, 5, 0).unwrap(),
                    category: "cron_persistence".to_string(),
                    summary: "Second finding".to_string(),
                    ioc: sample_ioc("192.0.2.10", "/etc/cron.d/evil"),
                },
            ],
        )
        .unwrap();

        let page = collect_unseen_findings(&state, None, 1).unwrap();
        assert_eq!(page.total_unseen, 2);
        assert_eq!(page.remaining_unseen, 1);
        assert_eq!(page.items.len(), 1);
        assert!(!state.findings[0].seen_by_manager);

        let delivered = vec![page.items[0].finding_id.clone()];
        assert_eq!(mark_findings_seen(&mut state, &delivered), 1);
        assert!(state.findings[0].seen_by_manager);
        assert!(!state.findings[1].seen_by_manager);

        let next_page = collect_unseen_findings(&state, None, 10).unwrap();
        assert_eq!(next_page.total_unseen, 1);
        assert_eq!(next_page.items[0].finding_id, "FND-002");
    }
}
