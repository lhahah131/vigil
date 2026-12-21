use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::core::case_state::{CaseState, Finding, Role};

const EXPORTS_DIR_NAME: &str = "exports";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimelineFormat {
    Json,
    Csv,
}

impl TimelineFormat {
    pub fn extension(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Csv => "csv",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeRangeUtc {
    pub start: String,
    pub end: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEvent {
    pub timestamp_utc: String,
    pub finding_id: String,
    pub reported_by: Role,
    pub category: String,
    pub fingerprint: String,
    pub summary: String,
    pub ioc: serde_json::Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineExportResult {
    pub export_path: PathBuf,
    pub format: TimelineFormat,
    pub total_events: usize,
    pub time_range_utc: Option<TimeRangeUtc>,
}

#[derive(Debug)]
pub enum TimelineExportError {
    Io(io::Error),
    Json(serde_json::Error),
    SymlinkExportsDir(PathBuf),
}

impl fmt::Display for TimelineExportError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "timeline export I/O error: {error}"),
            Self::Json(error) => write!(formatter, "timeline JSON serialization error: {error}"),
            Self::SymlinkExportsDir(path) => {
                write!(
                    formatter,
                    "exports directory must not be a symlink: {}",
                    path.display()
                )
            }
        }
    }
}

impl Error for TimelineExportError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            Self::SymlinkExportsDir(_) => None,
        }
    }
}

impl From<io::Error> for TimelineExportError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for TimelineExportError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

pub fn build_sorted_timeline(findings: &[Finding]) -> Vec<TimelineEvent> {
    let mut ordered: Vec<&Finding> = findings.iter().collect();
    ordered.sort_by(|a, b| {
        a.timestamp_utc
            .cmp(&b.timestamp_utc)
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });

    ordered
        .into_iter()
        .map(|finding| TimelineEvent {
            timestamp_utc: format_utc(&finding.timestamp_utc),
            finding_id: finding.finding_id.clone(),
            reported_by: finding.reported_by,
            category: finding.category.clone(),
            fingerprint: finding.fingerprint.clone(),
            summary: finding.summary.clone(),
            ioc: serde_json::to_value(&finding.ioc).unwrap_or(serde_json::Value::Null),
        })
        .collect()
}

/// Exports sorted UTC findings to `<case_workspace>/exports/<case_id>-timeline.<ext>`.
pub fn export_utc_timeline(
    case_workspace: &Path,
    state: &CaseState,
    format: TimelineFormat,
) -> Result<TimelineExportResult, TimelineExportError> {
    let exports_dir = case_workspace.join(EXPORTS_DIR_NAME);
    if exports_dir.exists() {
        let meta = fs::symlink_metadata(&exports_dir)?;
        if meta.file_type().is_symlink() {
            return Err(TimelineExportError::SymlinkExportsDir(exports_dir));
        }
    } else {
        fs::create_dir_all(&exports_dir)?;
    }

    let events = build_sorted_timeline(&state.findings);
    let time_range_utc = match (events.first(), events.last()) {
        (Some(first), Some(last)) => Some(TimeRangeUtc {
            start: first.timestamp_utc.clone(),
            end: last.timestamp_utc.clone(),
        }),
        _ => None,
    };

    let filename = format!("{}-timeline.{}", state.case_id, format.extension());
    let output_path = exports_dir.join(&filename);
    let payload = match format {
        TimelineFormat::Json => serde_json::to_vec_pretty(&events)?,
        TimelineFormat::Csv => render_csv(&events).into_bytes(),
    };

    write_atomic(&exports_dir, &output_path, &payload)?;

    Ok(TimelineExportResult {
        export_path: PathBuf::from(EXPORTS_DIR_NAME).join(filename),
        format,
        total_events: events.len(),
        time_range_utc,
    })
}

fn write_atomic(dir: &Path, target: &Path, bytes: &[u8]) -> io::Result<()> {
    if target.exists() {
        let meta = fs::symlink_metadata(target)?;
        if meta.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "target timeline file must not be a symlink",
            ));
        }
    }

    let mut temp = NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    let _: File = temp.persist(target).map_err(|err| err.error)?;
    Ok(())
}

fn render_csv(events: &[TimelineEvent]) -> String {
    let mut out = String::from(
        "timestamp_utc,finding_id,reported_by,category,fingerprint,summary,ioc_json\n",
    );
    for event in events {
        let role = serde_json::to_string(&event.reported_by).unwrap_or_default();
        let role_clean = role.trim_matches('"');
        let ioc_json = serde_json::to_string(&event.ioc).unwrap_or_else(|_| "{}".to_string());
        let fields = [
            csv_escape(&event.timestamp_utc),
            csv_escape(&event.finding_id),
            csv_escape(role_clean),
            csv_escape(&event.category),
            csv_escape(&event.fingerprint),
            csv_escape(&event.summary),
            csv_escape(&ioc_json),
        ];
        out.push_str(&fields.join(","));
        out.push('\n');
    }
    out
}

fn csv_escape(value: &str) -> String {
    if value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r') {
        let escaped = value.replace('"', "\"\"");
        format!("\"{escaped}\"")
    } else {
        value.to_string()
    }
}

fn format_utc(ts: &DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(SecondsFormat::Secs, true)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    use chrono::TimeZone;

    use crate::core::case_state::ExecutionMode;

    use super::*;

    #[test]
    fn exports_sorted_json_and_csv_timelines() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let workspace = std::env::temp_dir().join(format!(
            "vps-forensic-mcp-timeline-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&workspace).unwrap();

        let mut state = CaseState::new("CASE-2026-001", ExecutionMode::Auto, 15).unwrap();
        state.findings.push(Finding {
            finding_id: "FND-002".to_string(),
            reported_by: Role::CodeSurgeon,
            timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 16, 9, 0, 0).unwrap(),
            category: "webshell".to_string(),
            fingerprint: "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
                .to_string(),
            summary: "Suspicious PHP eval".to_string(),
            ioc: BTreeMap::new(),
            seen_by_manager: false,
        });
        state.findings.push(Finding {
            finding_id: "FND-001".to_string(),
            reported_by: Role::LogSurgeon,
            timestamp_utc: Utc.with_ymd_and_hms(2026, 12, 16, 8, 0, 0).unwrap(),
            category: "ssh_bruteforce".to_string(),
            fingerprint: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                .to_string(),
            summary: "SSH failed login burst".to_string(),
            ioc: BTreeMap::new(),
            seen_by_manager: false,
        });

        let json_res = export_utc_timeline(&workspace, &state, TimelineFormat::Json).unwrap();
        assert_eq!(json_res.total_events, 2);
        assert_eq!(
            json_res.time_range_utc,
            Some(TimeRangeUtc {
                start: "2026-12-16T08:00:00Z".to_string(),
                end: "2026-12-16T09:00:00Z".to_string(),
            })
        );

        let csv_res = export_utc_timeline(&workspace, &state, TimelineFormat::Csv).unwrap();
        let csv_text = fs::read_to_string(workspace.join(&csv_res.export_path)).unwrap();
        let lines: Vec<&str> = csv_text.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[1].contains("FND-001"));
        assert!(lines[2].contains("FND-002"));

        fs::remove_dir_all(workspace).unwrap();
    }
}
