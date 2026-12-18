use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    Auto,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CasePhase {
    Init,
    Triage,
    DeepDive,
    Synthesis,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Manager,
    LogSurgeon,
    CodeSurgeon,
    OsSurgeon,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoleStatus {
    Pending,
    Active,
    Completed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolBudget {
    pub max_calls: u32,
    pub used_calls: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceManifestEntry {
    pub artifact_id: String,
    pub source_path: PathBuf,
    pub sha256: String,
    pub extracted_dir: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleState {
    pub status: RoleStatus,
    pub mesh_ack: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamStatus {
    pub manager: RoleState,
    pub log_surgeon: RoleState,
    pub code_surgeon: RoleState,
    pub os_surgeon: RoleState,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub finding_id: String,
    pub reported_by: Role,
    #[serde(with = "rfc3339_utc")]
    pub timestamp_utc: DateTime<Utc>,
    pub category: String,
    pub fingerprint: String,
    pub summary: String,
    pub ioc: BTreeMap<String, Value>,
    pub seen_by_manager: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseState {
    pub case_id: String,
    #[serde(with = "rfc3339_utc")]
    pub created_at_utc: DateTime<Utc>,
    pub execution_mode: ExecutionMode,
    pub current_phase: CasePhase,
    pub tool_budget: ToolBudget,
    pub evidence_manifest: Vec<EvidenceManifestEntry>,
    pub role_status: TeamStatus,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateValidationError {
    pub field: &'static str,
    pub reason: String,
}

impl fmt::Display for StateValidationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.field, self.reason)
    }
}

impl std::error::Error for StateValidationError {}

impl CaseState {
    pub fn new(
        case_id: impl Into<String>,
        execution_mode: ExecutionMode,
        max_calls: u32,
    ) -> Result<Self, StateValidationError> {
        let state = Self {
            case_id: case_id.into(),
            created_at_utc: Utc::now(),
            execution_mode,
            current_phase: CasePhase::Init,
            tool_budget: ToolBudget {
                max_calls,
                used_calls: 0,
            },
            evidence_manifest: Vec::new(),
            role_status: TeamStatus {
                manager: RoleState {
                    status: RoleStatus::Active,
                    mesh_ack: false,
                },
                log_surgeon: RoleState {
                    status: RoleStatus::Pending,
                    mesh_ack: false,
                },
                code_surgeon: RoleState {
                    status: RoleStatus::Pending,
                    mesh_ack: false,
                },
                os_surgeon: RoleState {
                    status: RoleStatus::Pending,
                    mesh_ack: false,
                },
            },
            findings: Vec::new(),
        };
        state.validate()?;
        Ok(state)
    }

    pub fn validate(&self) -> Result<(), StateValidationError> {
        validate_identifier(&self.case_id, "case_id")?;

        if self.tool_budget.max_calls == 0 {
            return Err(validation_error(
                "tool_budget.max_calls",
                "must be greater than zero",
            ));
        }
        if self.tool_budget.used_calls > self.tool_budget.max_calls {
            return Err(validation_error(
                "tool_budget.used_calls",
                "must not exceed max_calls",
            ));
        }

        let mut artifact_ids = BTreeSet::new();
        for entry in &self.evidence_manifest {
            validate_identifier(&entry.artifact_id, "evidence_manifest.artifact_id")?;
            if !artifact_ids.insert(&entry.artifact_id) {
                return Err(validation_error(
                    "evidence_manifest.artifact_id",
                    "must be unique within the case",
                ));
            }
            validate_source_path(&entry.source_path, "evidence_manifest.source_path")?;
            validate_relative_path(&entry.extracted_dir, "evidence_manifest.extracted_dir")?;
            validate_sha256(&entry.sha256, "evidence_manifest.sha256")?;
        }

        let mut finding_ids = BTreeSet::new();
        for finding in &self.findings {
            validate_identifier(&finding.finding_id, "findings.finding_id")?;
            if !finding_ids.insert(&finding.finding_id) {
                return Err(validation_error(
                    "findings.finding_id",
                    "must be unique within the case",
                ));
            }
            if finding.category.trim().is_empty() {
                return Err(validation_error("findings.category", "must not be empty"));
            }
            if finding.summary.trim().is_empty() {
                return Err(validation_error("findings.summary", "must not be empty"));
            }
            validate_fingerprint(&finding.fingerprint)?;
            if finding.ioc.keys().any(|key| key.trim().is_empty()) {
                return Err(validation_error(
                    "findings.ioc",
                    "IOC keys must not be empty",
                ));
            }
        }

        Ok(())
    }
}

pub(crate) fn validate_identifier(
    value: &str,
    field: &'static str,
) -> Result<(), StateValidationError> {
    let valid = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
    if valid {
        Ok(())
    } else {
        Err(validation_error(
            field,
            "must be 1-64 ASCII letters, digits, dots, underscores, or hyphens",
        ))
    }
}

fn validate_relative_path(path: &Path, field: &'static str) -> Result<(), StateValidationError> {
    let Some(value) = path.to_str() else {
        return Err(validation_error(field, "must be valid UTF-8"));
    };

    let is_windows_drive_path = value.as_bytes().get(1) == Some(&b':');
    let has_unsafe_segment = value
        .split(['/', '\\'])
        .any(|segment| segment.is_empty() || segment == "." || segment == "..");
    let has_unsafe_component = path
        .components()
        .any(|component| !matches!(component, Component::Normal(_)));

    if value.is_empty()
        || value.starts_with('/')
        || value.starts_with('\\')
        || is_windows_drive_path
        || has_unsafe_segment
        || has_unsafe_component
    {
        return Err(validation_error(
            field,
            "must be a normalized relative path without traversal components",
        ));
    }
    Ok(())
}

fn validate_source_path(path: &Path, field: &'static str) -> Result<(), StateValidationError> {
    let Some(value) = path.to_str() else {
        return Err(validation_error(field, "must be valid UTF-8"));
    };
    let has_traversal = value
        .split(['/', '\\'])
        .any(|segment| segment == "." || segment == "..");
    let has_traversal_component = path
        .components()
        .any(|component| matches!(component, Component::CurDir | Component::ParentDir));

    if value.is_empty() || value.contains('\0') || has_traversal || has_traversal_component {
        return Err(validation_error(
            field,
            "must be a validated source path without traversal components",
        ));
    }
    Ok(())
}

fn validate_sha256(value: &str, field: &'static str) -> Result<(), StateValidationError> {
    if value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(validation_error(
            field,
            "must contain exactly 64 hexadecimal characters",
        ))
    }
}

fn validate_fingerprint(value: &str) -> Result<(), StateValidationError> {
    let Some(hash) = value.strip_prefix("sha256:") else {
        return Err(validation_error(
            "findings.fingerprint",
            "must use the sha256:<64 hexadecimal characters> format",
        ));
    };
    validate_sha256(hash, "findings.fingerprint")
}

fn validation_error(field: &'static str, reason: &str) -> StateValidationError {
    StateValidationError {
        field,
        reason: reason.to_owned(),
    }
}

mod rfc3339_utc {
    use chrono::{DateTime, SecondsFormat, Utc};
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S>(value: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str(&value.to_rfc3339_opts(SecondsFormat::AutoSi, true))
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        if !value.ends_with('Z') {
            return Err(D::Error::custom("timestamp must be UTC and end with Z"));
        }
        let parsed = DateTime::parse_from_rfc3339(&value).map_err(D::Error::custom)?;
        Ok(parsed.with_timezone(&Utc))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_case_starts_in_init_with_valid_budget() {
        let state = CaseState::new("CASE-001", ExecutionMode::Manual, 12).unwrap();

        assert_eq!(state.current_phase, CasePhase::Init);
        assert_eq!(state.tool_budget.used_calls, 0);
        assert_eq!(state.tool_budget.max_calls, 12);
        assert!(state.validate().is_ok());
    }

    #[test]
    fn rejects_budget_overuse() {
        let mut state = CaseState::new("CASE-001", ExecutionMode::Auto, 2).unwrap();
        state.tool_budget.used_calls = 3;

        assert_eq!(
            state.validate().unwrap_err().field,
            "tool_budget.used_calls"
        );
    }

    #[test]
    fn rejects_path_traversal_in_manifest() {
        let mut state = CaseState::new("CASE-001", ExecutionMode::Auto, 2).unwrap();
        state.evidence_manifest.push(EvidenceManifestEntry {
            artifact_id: "ART-01".to_owned(),
            source_path: PathBuf::from("../evidence.tar.gz"),
            sha256: "a".repeat(64),
            extracted_dir: PathBuf::from("workspace/extracted/ART-01"),
        });

        assert_eq!(
            state.validate().unwrap_err().field,
            "evidence_manifest.source_path"
        );
    }

    #[test]
    fn rejects_unknown_fields_in_nested_state() {
        let mut value =
            serde_json::to_value(CaseState::new("CASE-001", ExecutionMode::Manual, 5).unwrap())
                .unwrap();
        value["tool_budget"]["extra"] = Value::Bool(true);

        assert!(serde_json::from_value::<CaseState>(value).is_err());
    }

    #[test]
    fn timestamps_must_end_in_utc_z() {
        let mut value =
            serde_json::to_value(CaseState::new("CASE-001", ExecutionMode::Manual, 5).unwrap())
                .unwrap();
        value["created_at_utc"] = Value::String("2026-12-17T13:00:00+01:00".to_owned());

        assert!(serde_json::from_value::<CaseState>(value).is_err());
    }
}
