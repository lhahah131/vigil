use std::collections::BTreeMap;
use std::path::Path;

use chrono::Utc;
use serde_json::json;

use crate::core::case_state::Role;
use crate::core::findings::FindingCandidate;
use crate::tools::JailError;
use crate::tools::persistence::scan_persistence;

pub fn run_triage(evidence_root: &Path) -> Result<Vec<FindingCandidate>, JailError> {
    let report = scan_persistence(evidence_root)?;
    let candidates = report
        .hits
        .into_iter()
        .map(|hit| {
            let mut ioc = BTreeMap::new();
            ioc.insert("path".into(), json!(hit.path));
            ioc.insert("line".into(), json!(hit.line_number));
            FindingCandidate {
                reported_by: Role::OsSurgeon,
                timestamp_utc: Utc::now(),
                category: format!("persistence_{:?}", hit.kind).to_ascii_lowercase(),
                summary: format!("{}: {}", hit.summary, hit.excerpt),
                ioc,
            }
        })
        .collect();
    Ok(candidates)
}
