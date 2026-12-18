use std::collections::BTreeMap;
use std::path::Path;

use chrono::Utc;
use serde_json::json;

use crate::core::case_state::Role;
use crate::core::findings::FindingCandidate;
use crate::tools::JailError;
use crate::tools::code::{CodeScanLimits, scan_code_artifacts};

pub fn run_triage(
    evidence_root: &Path,
    subpath: Option<&Path>,
) -> Result<Vec<FindingCandidate>, JailError> {
    let report = scan_code_artifacts(evidence_root, subpath, CodeScanLimits::default())?;
    let candidates = report
        .hits
        .into_iter()
        .map(|hit| {
            let mut ioc = BTreeMap::new();
            ioc.insert("path".into(), json!(hit.path));
            ioc.insert("sha256".into(), json!(hit.sha256));
            ioc.insert("line".into(), json!(hit.line_number));
            FindingCandidate {
                reported_by: Role::CodeSurgeon,
                timestamp_utc: Utc::now(),
                category: "suspicious_code".into(),
                summary: format!("{}: {}", hit.indicator, hit.excerpt),
                ioc,
            }
        })
        .collect();
    Ok(candidates)
}
