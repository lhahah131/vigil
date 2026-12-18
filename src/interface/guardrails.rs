use serde::Serialize;

use crate::core::case_state::{CasePhase, CaseState, Role};
use crate::core::state_machine::{GuardrailError, GuardrailReason, ToolName};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseStatus {
    Ok,
    Error,
    Partial,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecommendedAction {
    pub role: Role,
    pub tool: ToolName,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ErrorDetail {
    pub code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_tools: Option<Vec<ToolName>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StandardResponse<T: Serialize> {
    pub status: ResponseStatus,
    pub phase: CasePhase,
    pub budget_remaining: u32,
    pub new_findings_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<T>,
    pub next_recommended_action: Option<RecommendedAction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorDetail>,
}

impl<T: Serialize> StandardResponse<T> {
    pub fn ok(
        state: &CaseState,
        new_findings_count: usize,
        data: T,
        next_recommended_action: Option<RecommendedAction>,
    ) -> Self {
        Self {
            status: ResponseStatus::Ok,
            phase: state.current_phase,
            budget_remaining: state
                .tool_budget
                .max_calls
                .saturating_sub(state.tool_budget.used_calls),
            new_findings_count,
            data: Some(data),
            next_recommended_action,
            error: None,
        }
    }

    pub fn ok_stateless(phase: CasePhase, budget_remaining: u32, data: T) -> Self {
        Self {
            status: ResponseStatus::Ok,
            phase,
            budget_remaining,
            new_findings_count: 0,
            data: Some(data),
            next_recommended_action: None,
            error: None,
        }
    }
}

impl StandardResponse<serde_json::Value> {
    pub fn error(
        phase: CasePhase,
        budget_remaining: u32,
        code: impl Into<String>,
        message: impl Into<String>,
        allowed_tools: Option<Vec<ToolName>>,
    ) -> Self {
        Self {
            status: ResponseStatus::Error,
            phase,
            budget_remaining,
            new_findings_count: 0,
            data: None,
            next_recommended_action: None,
            error: Some(ErrorDetail {
                code: code.into(),
                message: message.into(),
                allowed_tools,
            }),
        }
    }

    pub fn from_guardrail_error(state: Option<&CaseState>, err: &GuardrailError) -> Self {
        let code = match err.reason {
            GuardrailReason::InvalidState => "INVALID_STATE",
            GuardrailReason::ToolNotAllowed => "TOOL_NOT_ALLOWED",
            GuardrailReason::BudgetExceeded => "BUDGET_EXCEEDED",
        };
        let budget_remaining = state
            .map(|s| {
                s.tool_budget
                    .max_calls
                    .saturating_sub(s.tool_budget.used_calls)
            })
            .unwrap_or(0);

        Self::error(
            err.phase,
            budget_remaining,
            code,
            err.message.clone(),
            Some(err.allowed_tools.clone()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::case_state::ExecutionMode;

    #[test]
    fn formats_guardrail_rejection_with_allowed_tools() {
        let state = CaseState::new("CASE-001", ExecutionMode::Manual, 15).unwrap();
        let err = GuardrailError {
            phase: CasePhase::Init,
            role: Role::LogSurgeon,
            requested_tool: ToolName::RunTriageScan,
            reason: GuardrailReason::ToolNotAllowed,
            message: "not allowed in init".to_string(),
            allowed_tools: vec![ToolName::SessionHandshake, ToolName::MeshPing],
        };

        let resp = StandardResponse::from_guardrail_error(Some(&state), &err);
        assert_eq!(resp.status, ResponseStatus::Error);
        assert_eq!(resp.budget_remaining, 15);
        let detail = resp.error.unwrap();
        assert_eq!(detail.code, "TOOL_NOT_ALLOWED");
        assert_eq!(detail.allowed_tools.unwrap().len(), 2);
    }
}
