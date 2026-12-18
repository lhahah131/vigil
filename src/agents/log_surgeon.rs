use std::collections::BTreeMap;
use std::path::Path;

use chrono::Utc;
use serde_json::json;

use crate::core::case_state::Role;
use crate::core::findings::FindingCandidate;
use crate::tools::JailError;
use crate::tools::logs::{LogScanLimits, scan_logs};

pub fn run_triage(
    evidence_root: &Path,
    subpath: Option<&Path>,
) -> Result<Vec<FindingCandidate>, JailError> {
    let report = scan_logs(evidence_root, subpath, LogScanLimits::default())?;
    let candidates = report
        .hits
        .into_iter()
        .map(|hit| {
            let mut ioc = BTreeMap::new();
            ioc.insert("path".into(), json!(hit.path));
            ioc.insert("line".into(), json!(hit.line_number));
            ioc.insert("ips".into(), json!(hit.ip_addresses));
            FindingCandidate {
                reported_by: Role::LogSurgeon,
                timestamp_utc: Utc::now(),
                category: format!("log_{:?}", hit.category).to_ascii_lowercase(),
                summary: format!("{}: {}", hit.summary, hit.excerpt),
                ioc,
            }
        })
        .collect();
    Ok(candidates)
}
