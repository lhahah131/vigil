use std::error::Error;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::case_state::{CasePhase, CaseState, Role, RoleStatus};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ToolName {
    SessionHandshake,
    MeshPing,
    InitCase,
    RunTriageScan,
    DeepInspect,
    GetDeltaFindings,
    ExportUtcTimeline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuardrailReason {
    InvalidState,
    ToolNotAllowed,
    BudgetExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardrailError {
    pub phase: CasePhase,
    pub role: Role,
    pub requested_tool: ToolName,
    pub reason: GuardrailReason,
    pub message: String,
    pub allowed_tools: Vec<ToolName>,
}

impl fmt::Display for GuardrailError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: {} (phase: {:?}, role: {:?}, tool: {:?})",
            match self.reason {
                GuardrailReason::InvalidState => "invalid case state",
                GuardrailReason::ToolNotAllowed => "tool is not allowed",
                GuardrailReason::BudgetExceeded => "tool budget exhausted",
            },
            self.message,
            self.phase,
            self.role,
            self.requested_tool
        )
    }
}

impl Error for GuardrailError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransitionReason {
    InvalidState,
    UnauthorizedRole,
    InvalidTransition,
    PrerequisiteNotMet,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionError {
    pub from_phase: CasePhase,
    pub requested_phase: CasePhase,
    pub role: Role,
    pub reason: TransitionReason,
    pub message: String,
}

impl fmt::Display for TransitionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "cannot transition from {:?} to {:?} as {:?}: {}",
            self.from_phase, self.requested_phase, self.role, self.message
        )
    }
}

impl Error for TransitionError {}

pub fn allowed_tools(phase: CasePhase, role: Role) -> Vec<ToolName> {
    use CasePhase::{DeepDive, Init, Synthesis, Triage};
    use Role::{CodeSurgeon, LogSurgeon, Manager, OsSurgeon};
    use ToolName::{
        DeepInspect, ExportUtcTimeline, GetDeltaFindings, InitCase, MeshPing, RunTriageScan,
        SessionHandshake,
    };

    match (phase, role) {
        (Init, Manager) => vec![SessionHandshake, MeshPing, InitCase],
        (Init, _) => vec![SessionHandshake, MeshPing],
        (Triage, Manager) => vec![GetDeltaFindings],
        (Triage, LogSurgeon | CodeSurgeon | OsSurgeon) => vec![RunTriageScan],
        (DeepDive, Manager) => vec![GetDeltaFindings],
        (DeepDive, LogSurgeon | CodeSurgeon | OsSurgeon) => vec![DeepInspect],
        (Synthesis, Manager) => vec![GetDeltaFindings, ExportUtcTimeline],
        (Synthesis, _) => Vec::new(),
    }
}

pub fn validate_tool_access(
    state: &CaseState,
    tool: &ToolName,
    role: &Role,
) -> Result<(), GuardrailError> {
    let allowed = allowed_tools(state.current_phase, *role);
    let reject = |reason, message: String| GuardrailError {
        phase: state.current_phase,
        role: *role,
        requested_tool: *tool,
        reason,
        message,
        allowed_tools: allowed.clone(),
    };

    if let Err(error) = state.validate() {
        return Err(reject(GuardrailReason::InvalidState, error.to_string()));
    }
    if !allowed.contains(tool) {
        return Err(reject(
            GuardrailReason::ToolNotAllowed,
            "the requested tool is not permitted for this phase and role".to_owned(),
        ));
    }
    if state.tool_budget.used_calls >= state.tool_budget.max_calls {
        return Err(reject(
            GuardrailReason::BudgetExceeded,
            "no tool calls remain in the case budget".to_owned(),
        ));
    }

    Ok(())
}

pub fn authorize_tool_call(
    state: &mut CaseState,
    tool: &ToolName,
    role: &Role,
) -> Result<(), GuardrailError> {
    validate_tool_access(state, tool, role)?;
    state.tool_budget.used_calls += 1;
    Ok(())
}

pub fn advance_phase(
    state: &mut CaseState,
    next_phase: CasePhase,
    role: Role,
) -> Result<(), TransitionError> {
    let from_phase = state.current_phase;
    let reject = |reason, message: String| TransitionError {
        from_phase,
        requested_phase: next_phase,
        role,
        reason,
        message,
    };

    if let Err(error) = state.validate() {
        return Err(reject(TransitionReason::InvalidState, error.to_string()));
    }
    if role != Role::Manager {
        return Err(reject(
            TransitionReason::UnauthorizedRole,
            "only the Manager may advance the investigation phase".to_owned(),
        ));
    }

    let prerequisites_met = match (from_phase, next_phase) {
        (CasePhase::Init, CasePhase::Triage) => !state.evidence_manifest.is_empty(),
        (CasePhase::Triage, CasePhase::DeepDive) => !state.findings.is_empty(),
        (CasePhase::DeepDive, CasePhase::Synthesis) => {
            let budget_threshold = state.tool_budget.max_calls - state.tool_budget.max_calls / 5;
            state.role_status.manager.status == RoleStatus::Completed
                || state.tool_budget.used_calls >= budget_threshold
        }
        _ => {
            return Err(reject(
                TransitionReason::InvalidTransition,
                "phases must advance exactly one step and synthesis is terminal".to_owned(),
            ));
        }
    };

    if !prerequisites_met {
        return Err(reject(
            TransitionReason::PrerequisiteNotMet,
            transition_prerequisite_message(from_phase),
        ));
    }

    state.current_phase = next_phase;
    Ok(())
}

fn transition_prerequisite_message(phase: CasePhase) -> String {
    match phase {
        CasePhase::Init => "at least one validated evidence artifact is required".to_owned(),
        CasePhase::Triage => "at least one finding is required".to_owned(),
        CasePhase::DeepDive => {
            "the Manager must complete the investigation or the tool budget must reach 80%"
                .to_owned()
        }
        CasePhase::Synthesis => "synthesis is the terminal phase".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chrono::Utc;

    use super::*;
    use crate::core::case_state::{EvidenceManifestEntry, ExecutionMode, Finding};

    fn new_state(max_calls: u32) -> CaseState {
        CaseState::new("CASE-001", ExecutionMode::Manual, max_calls).unwrap()
    }

    fn evidence_entry() -> EvidenceManifestEntry {
        EvidenceManifestEntry {
            artifact_id: "ART-01".to_owned(),
            source_path: PathBuf::from("evidence/source.tar.gz"),
            sha256: "a".repeat(64),
            extracted_dir: PathBuf::from("workspace/extracted/ART-01"),
        }
    }

    fn finding() -> Finding {
        Finding {
            finding_id: "FND-001".to_owned(),
            reported_by: Role::LogSurgeon,
            timestamp_utc: Utc::now(),
            category: "network_anomaly".to_owned(),
            fingerprint: format!("sha256:{}", "b".repeat(64)),
            summary: "Test finding".to_owned(),
            ioc: Default::default(),
            seen_by_manager: false,
        }
    }

    #[test]
    fn restricts_tools_by_phase_and_role() {
        let state = new_state(10);
        let error =
            validate_tool_access(&state, &ToolName::DeepInspect, &Role::Manager).unwrap_err();

        assert_eq!(error.reason, GuardrailReason::ToolNotAllowed);
        assert_eq!(
            error.allowed_tools,
            vec![
                ToolName::SessionHandshake,
                ToolName::MeshPing,
                ToolName::InitCase
            ]
        );
    }

    #[test]
    fn authorized_calls_consume_budget_but_rejections_do_not() {
        let mut state = new_state(1);
        authorize_tool_call(&mut state, &ToolName::SessionHandshake, &Role::Manager).unwrap();
        assert_eq!(state.tool_budget.used_calls, 1);

        let error =
            authorize_tool_call(&mut state, &ToolName::MeshPing, &Role::Manager).unwrap_err();
        assert_eq!(error.reason, GuardrailReason::BudgetExceeded);
        assert_eq!(state.tool_budget.used_calls, 1);
    }

    #[test]
    fn cannot_skip_init_prerequisites_or_change_phase_on_failure() {
        let mut state = new_state(10);

        let error = advance_phase(&mut state, CasePhase::Triage, Role::Manager).unwrap_err();

        assert_eq!(error.reason, TransitionReason::PrerequisiteNotMet);
        assert_eq!(state.current_phase, CasePhase::Init);
    }

    #[test]
    fn advances_only_when_phase_prerequisites_are_met() {
        let mut state = new_state(10);
        state.evidence_manifest.push(evidence_entry());
        advance_phase(&mut state, CasePhase::Triage, Role::Manager).unwrap();
        state.findings.push(finding());
        advance_phase(&mut state, CasePhase::DeepDive, Role::Manager).unwrap();
        state.role_status.manager.status = RoleStatus::Completed;
        advance_phase(&mut state, CasePhase::Synthesis, Role::Manager).unwrap();

        assert_eq!(state.current_phase, CasePhase::Synthesis);
    }

    #[test]
    fn only_manager_can_advance_phases() {
        let mut state = new_state(10);
        state.evidence_manifest.push(evidence_entry());

        let error = advance_phase(&mut state, CasePhase::Triage, Role::LogSurgeon).unwrap_err();

        assert_eq!(error.reason, TransitionReason::UnauthorizedRole);
        assert_eq!(state.current_phase, CasePhase::Init);
    }

    #[test]
    fn deep_dive_can_finish_at_eighty_percent_of_budget() {
        let mut state = new_state(10);
        state.current_phase = CasePhase::DeepDive;
        state.tool_budget.used_calls = 8;

        advance_phase(&mut state, CasePhase::Synthesis, Role::Manager).unwrap();

        assert_eq!(state.current_phase, CasePhase::Synthesis);
    }

    #[test]
    fn rejects_phase_skips_and_synthesis_reentry() {
        let mut state = new_state(10);
        let skipped = advance_phase(&mut state, CasePhase::DeepDive, Role::Manager).unwrap_err();
        assert_eq!(skipped.reason, TransitionReason::InvalidTransition);

        state.current_phase = CasePhase::Synthesis;
        let reentry = advance_phase(&mut state, CasePhase::Triage, Role::Manager).unwrap_err();
        assert_eq!(reentry.reason, TransitionReason::InvalidTransition);
    }
}
