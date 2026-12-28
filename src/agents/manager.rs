use std::error::Error;
use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;

use crate::core::case_state::{CaseState, Role, RoleStatus};
use crate::core::case_vault::{CaseVault, CaseVaultError};
use crate::core::config::AppConfig;
use crate::core::findings::{
    DeltaFindingsPage, FindingsError, IngestFindingsReport, collect_unseen_findings,
    ingest_findings, mark_findings_seen, redact_secrets,
};
use crate::core::state_machine::{GuardrailError, ToolName, authorize_tool_call};
use crate::tools::capability::CapabilitiesReport;
use crate::tools::timeline::{
    TimelineExportError, TimelineExportResult, TimelineFormat, export_utc_timeline,
};
use crate::tools::volatility::{VolatilityPlugin, run_volatility};
use crate::tools::wrapper::{
    SubprocessLimits, ToolExecError, run_binary_tool, run_fls, run_icat, run_yara,
};
use crate::tools::{JailError, read_jailed_file_bounded};

use super::mesh::set_role_status;
use super::{code_surgeon, log_surgeon, os_surgeon};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeepInspectReport {
    pub ref_finding_id: String,
    pub action: String,
    pub path: PathBuf,
    pub truncated: bool,
    pub preview: String,
}

#[derive(Debug)]
pub enum AgentError {
    Guardrail(GuardrailError),
    Vault(CaseVaultError),
    Findings(FindingsError),
    Jail(JailError),
    Timeline(TimelineExportError),
    ToolExec(ToolExecError),
    MissingEvidence(String),
    InvalidRefFinding(String),
    MissingTargetPath,
}

impl fmt::Display for AgentError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Guardrail(err) => write!(formatter, "{err}"),
            Self::Vault(err) => write!(formatter, "{err}"),
            Self::Findings(err) => write!(formatter, "{err}"),
            Self::Jail(err) => write!(formatter, "{err}"),
            Self::Timeline(err) => write!(formatter, "{err}"),
            Self::ToolExec(err) => write!(formatter, "{err}"),
            Self::MissingEvidence(msg) => write!(formatter, "{msg}"),
            Self::InvalidRefFinding(id) => {
                write!(formatter, "referenced finding '{id}' does not exist")
            }
            Self::MissingTargetPath => write!(
                formatter,
                "deep_inspect requires target_path or an anchored finding with ioc.path"
            ),
        }
    }
}

impl Error for AgentError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Guardrail(err) => Some(err),
            Self::Vault(err) => Some(err),
            Self::Findings(err) => Some(err),
            Self::Jail(err) => Some(err),
            Self::Timeline(err) => Some(err),
            Self::ToolExec(err) => Some(err),
            _ => None,
        }
    }
}

impl From<GuardrailError> for AgentError {
    fn from(err: GuardrailError) -> Self {
        Self::Guardrail(err)
    }
}

impl From<CaseVaultError> for AgentError {
    fn from(err: CaseVaultError) -> Self {
        Self::Vault(err)
    }
}

impl From<FindingsError> for AgentError {
    fn from(err: FindingsError) -> Self {
        Self::Findings(err)
    }
}

impl From<JailError> for AgentError {
    fn from(err: JailError) -> Self {
        Self::Jail(err)
    }
}

impl From<TimelineExportError> for AgentError {
    fn from(err: TimelineExportError) -> Self {
        Self::Timeline(err)
    }
}

impl From<ToolExecError> for AgentError {
    fn from(err: ToolExecError) -> Self {
        Self::ToolExec(err)
    }
}

pub fn run_triage_for_role(
    vault: &CaseVault,
    state: &mut CaseState,
    target_role: Role,
    subpath: Option<&Path>,
) -> Result<IngestFindingsReport, AgentError> {
    authorize_tool_call(state, &ToolName::RunTriageScan, &target_role)?;
    let roots = all_evidence_roots(vault, state)?;
    let scan_roots: Vec<&Path> = match subpath {
        Some(rel) => {
            let matching: Vec<&Path> = roots
                .iter()
                .map(PathBuf::as_path)
                .filter(|root| root.join(rel).exists())
                .collect();
            if matching.is_empty() {
                vec![roots[0].as_path()]
            } else {
                matching
            }
        }
        None => roots.iter().map(PathBuf::as_path).collect(),
    };

    let mut candidates = Vec::new();
    for evidence_root in scan_roots {
        let mut batch = match target_role {
            Role::LogSurgeon => log_surgeon::run_triage(evidence_root, subpath)?,
            Role::CodeSurgeon => code_surgeon::run_triage(evidence_root, subpath)?,
            Role::OsSurgeon => os_surgeon::run_triage(evidence_root)?,
            Role::Manager => Vec::new(),
        };
        candidates.append(&mut batch);
    }

    let ingest = ingest_findings(state, candidates)?;
    set_role_status(state, target_role, RoleStatus::Completed);
    vault.save(state)?;
    Ok(ingest)
}

pub fn run_deep_inspect(
    vault: &CaseVault,
    state: &mut CaseState,
    role: Role,
    ref_finding_id: &str,
    action: &str,
    target_path: Option<PathBuf>,
) -> Result<DeepInspectReport, AgentError> {
    run_deep_inspect_with_config(
        &AppConfig::default(),
        vault,
        state,
        role,
        ref_finding_id,
        action,
        target_path,
    )
}

pub fn run_deep_inspect_with_config(
    config: &AppConfig,
    vault: &CaseVault,
    state: &mut CaseState,
    role: Role,
    ref_finding_id: &str,
    action: &str,
    target_path: Option<PathBuf>,
) -> Result<DeepInspectReport, AgentError> {
    authorize_tool_call(state, &ToolName::DeepInspect, &role)?;

    let anchor = state
        .findings
        .iter()
        .find(|f| f.finding_id == ref_finding_id)
        .cloned()
        .ok_or_else(|| AgentError::InvalidRefFinding(ref_finding_id.to_string()))?;

    let evidence_root = primary_evidence_root(vault, state)?;
    let rel_path = target_path
        .or_else(|| {
            anchor
                .ioc
                .get("path")
                .and_then(Value::as_str)
                .map(PathBuf::from)
        })
        .ok_or(AgentError::MissingTargetPath)?;

    let limits = SubprocessLimits {
        timeout: Duration::from_secs(config.sandbox.subprocess_timeout_secs),
        ..SubprocessLimits::default()
    };
    let caps = CapabilitiesReport::detect(config);

    let (raw_text, truncated) = match action {
        "yara_scan" => {
            let rules_path = PathBuf::from("rules").join("linux_webshell.yar");
            let out = run_yara(&caps.yara, &rules_path, &rel_path, &evidence_root, limits)?;
            (out.stdout, out.stdout_truncated)
        }
        "fls_list" => {
            let out = run_fls(&caps.fls, &rel_path, &evidence_root, limits)?;
            (out.stdout, out.stdout_truncated)
        }
        "icat_extract" => {
            let inode = anchor
                .ioc
                .get("inode")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    ToolExecError::InvalidArgument(
                        "icat_extract requires anchor finding with ioc.inode".to_string(),
                    )
                })?;
            let out = run_icat(&caps.icat, &rel_path, inode, &evidence_root, limits)?;
            (out.stdout, out.stdout_truncated)
        }
        "vol_pslist" => {
            let out = run_volatility(
                &caps.vol,
                &rel_path,
                VolatilityPlugin::PsList,
                &evidence_root,
                limits,
            )?;
            (out.stdout, out.stdout_truncated)
        }
        "vol_netscan" => {
            let out = run_volatility(
                &caps.vol,
                &rel_path,
                VolatilityPlugin::NetScan,
                &evidence_root,
                limits,
            )?;
            (out.stdout, out.stdout_truncated)
        }
        "vol_bash" => {
            let out = run_volatility(
                &caps.vol,
                &rel_path,
                VolatilityPlugin::Bash,
                &evidence_root,
                limits,
            )?;
            (out.stdout, out.stdout_truncated)
        }
        "strings" => {
            let out = run_binary_tool(&caps.strings, &["-n", "6"], &rel_path, &evidence_root, limits)?;
            (out.stdout, out.stdout_truncated)
        }
        "objdump" => {
            let out = run_binary_tool(&caps.objdump, &["-d"], &rel_path, &evidence_root, limits)?;
            (out.stdout, out.stdout_truncated)
        }
        "r2ghidra" => {
            let out = run_binary_tool(
                &caps.r2,
                &["-q", "-c", "aaa; pdg @ main"],
                &rel_path,
                &evidence_root,
                limits,
            )?;
            (out.stdout, out.stdout_truncated)
        }
        _ => {
            let (bytes, truncated) =
                read_jailed_file_bounded(&evidence_root, &rel_path, 32 * 1024)?;
            (String::from_utf8_lossy(&bytes).into_owned(), truncated)
        }
    };

    vault.save(state)?;

    let preview: String = raw_text.lines().take(80).collect::<Vec<_>>().join("\n");

    Ok(DeepInspectReport {
        ref_finding_id: ref_finding_id.to_string(),
        action: action.to_string(),
        path: rel_path,
        truncated,
        preview: redact_secrets(&preview),
    })
}

pub fn fetch_delta_findings(
    vault: &CaseVault,
    state: &mut CaseState,
    role: Role,
    max_items: usize,
) -> Result<DeltaFindingsPage, AgentError> {
    authorize_tool_call(state, &ToolName::GetDeltaFindings, &role)?;
    let page = collect_unseen_findings(state, None, max_items)?;
    let delivered_ids: Vec<String> = page.items.iter().map(|f| f.finding_id.clone()).collect();
    mark_findings_seen(state, &delivered_ids);
    vault.save(state)?;
    Ok(page)
}

pub fn synthesize_and_export(
    vault: &CaseVault,
    state: &mut CaseState,
    format: TimelineFormat,
) -> Result<TimelineExportResult, AgentError> {
    authorize_tool_call(state, &ToolName::ExportUtcTimeline, &Role::Manager)?;
    let workspace = vault.root().join(&state.case_id).join("workspace");
    let result = export_utc_timeline(&workspace, state, format)?;
    set_role_status(state, Role::Manager, RoleStatus::Completed);
    vault.save(state)?;
    Ok(result)
}

fn primary_evidence_root(vault: &CaseVault, state: &CaseState) -> Result<PathBuf, AgentError> {
    let entry = state.evidence_manifest.first().ok_or_else(|| {
        AgentError::MissingEvidence("no evidence artifact registered in case manifest".to_string())
    })?;
    Ok(vault.root().join(&state.case_id).join(&entry.extracted_dir))
}

fn all_evidence_roots(vault: &CaseVault, state: &CaseState) -> Result<Vec<PathBuf>, AgentError> {
    if state.evidence_manifest.is_empty() {
        return Err(AgentError::MissingEvidence(
            "no evidence artifact registered in case manifest".to_string(),
        ));
    }
    let mut roots = Vec::new();
    for entry in &state.evidence_manifest {
        let root = vault.root().join(&state.case_id).join(&entry.extracted_dir);
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use crate::core::case_state::{CasePhase, ExecutionMode};

    use super::*;

    #[test]
    fn manager_cannot_execute_triage_scan_directly() {
        let vault = CaseVault::new(std::env::temp_dir().join("vps-forensic-mcp-mgr-test"));
        let mut state = CaseState::new("CASE-001", ExecutionMode::Auto, 15).unwrap();
        state.current_phase = CasePhase::Triage;

        let err = run_triage_for_role(&vault, &mut state, Role::Manager, None).unwrap_err();
        assert!(matches!(err, AgentError::Guardrail(_)));
    }

    #[test]
    fn deep_inspect_rejects_missing_ref_finding_id() {
        let vault = CaseVault::new(std::env::temp_dir().join("vps-forensic-mcp-deep-test"));
        let mut state = CaseState::new("CASE-002", ExecutionMode::Manual, 15).unwrap();
        state.current_phase = CasePhase::DeepDive;

        let err = run_deep_inspect(
            &vault,
            &mut state,
            Role::CodeSurgeon,
            "FND-999",
            "inspect",
            None,
        )
        .unwrap_err();
        assert!(matches!(err, AgentError::InvalidRefFinding(_)));
    }
}
