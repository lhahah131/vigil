use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::agents::manager::{
    AgentError, fetch_delta_findings, run_deep_inspect_with_config, run_triage_for_role,
    synthesize_and_export,
};
use crate::agents::mesh::{perform_handshake, perform_mesh_ping};
use crate::core::case_state::{CasePhase, CaseState, ExecutionMode, Role};
use crate::core::case_vault::CaseVault;
use crate::core::config::AppConfig;
use crate::core::init_case::{InitCaseOptions, init_case};
use crate::core::state_machine::{ToolName, advance_phase};
use crate::tools::timeline::TimelineFormat;

use super::guardrails::{RecommendedAction, ResponseStatus, StandardResponse};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandshakeArgs {
    role: Role,
    #[serde(default)]
    case_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeshPingArgs {
    from_role: Role,
    to_role: Role,
    #[serde(default)]
    case_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitCaseArgs {
    case_id: String,
    archive_path: PathBuf,
    #[serde(default)]
    mode: Option<ExecutionMode>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdvancePhaseArgs {
    case_id: String,
    role: Role,
    next_phase: CasePhase,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TriageScanArgs {
    case_id: String,
    target_role: Role,
    #[serde(default)]
    subpath: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeepInspectArgs {
    case_id: String,
    role: Role,
    ref_finding_id: String,
    action: String,
    #[serde(default)]
    target_path: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DeltaFindingsArgs {
    case_id: String,
    role: Role,
    #[serde(default)]
    max_items: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportTimelineArgs {
    case_id: String,
    format: TimelineFormat,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallToolArgs {
    #[serde(default)]
    tool: Option<String>,
}

pub(crate) fn dispatch_tool_call(config: &AppConfig, vault: &CaseVault, params: Value) -> Value {
    let name = params.get("name").and_then(Value::as_str).unwrap_or("");
    let args = params.get("arguments").cloned().unwrap_or(json!({}));

    let envelope = match name {
        "session_handshake" => handle_handshake(config, vault, args),
        "mesh_ping" => handle_mesh_ping(vault, args),
        "init_case" => handle_init_case(config, vault, args),
        "advance_phase" => handle_advance_phase(vault, args),
        "run_triage_scan" => handle_triage_scan(vault, args),
        "deep_inspect" => handle_deep_inspect(config, vault, args),
        "get_delta_findings" => handle_delta_findings(vault, args),
        "export_utc_timeline" => handle_export_timeline(vault, args),
        "install_tool" => handle_install_tool(config, args),
        other => err_val(
            CasePhase::Init,
            0,
            "UNKNOWN_TOOL",
            format!("unknown MCP tool '{other}'"),
        ),
    };

    let is_error = envelope.get("status").and_then(Value::as_str) == Some("error");
    let text = serde_json::to_string_pretty(&envelope).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": is_error
    })
}

fn handle_install_tool(config: &AppConfig, args: Value) -> Value {
    let parsed: InstallToolArgs = match serde_json::from_value(args) {
        Ok(v) => v,
        Err(err) => return err_val(CasePhase::Init, 0, "INVALID_PARAMS", err.to_string()),
    };
    let req = parsed
        .tool
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let Some(tool_name) = req.filter(|s| !s.eq_ignore_ascii_case("status")) else {
        let caps = crate::tools::capability::CapabilitiesReport::detect(config);
        return serde_json::to_value(StandardResponse::ok_stateless(
            CasePhase::Init,
            config.orchestrator.tool_budget.max_calls,
            json!({
                "mode": "status",
                "status_summary": caps.format_status_summary(),
                "status_lines": caps.status_lines(),
            }),
        ))
        .unwrap_or_default();
    };

    if crate::tools::capability::lookup_catalog_tool(tool_name).is_none() {
        return err_val(
            CasePhase::Init,
            0,
            "INVALID_PARAMS",
            format!(
                "tool '{tool_name}' is not in the flat scripts/install-tools.sh catalog; if stuck, search the web for techniques/alternatives and keep notes in-memory only (do not auto-execute web scripts)"
            ),
        );
    }

    match super::evidence_inspector::install_catalog_tool(tool_name) {
        Ok(message) => {
            let caps = crate::tools::capability::CapabilitiesReport::detect(config);
            serde_json::to_value(StandardResponse::ok_stateless(
                CasePhase::Init,
                config.orchestrator.tool_budget.max_calls,
                json!({
                    "mode": "install",
                    "tool": tool_name,
                    "message": message,
                    "status_summary": caps.format_status_summary(),
                }),
            ))
            .unwrap_or_default()
        }
        Err(err) => err_val(CasePhase::Init, 0, "TOOL_INSTALL_FAILED", err),
    }
}

fn handle_handshake(config: &AppConfig, vault: &CaseVault, args: Value) -> Value {
    let parsed: HandshakeArgs = match serde_json::from_value(args) {
        Ok(v) => v,
        Err(err) => return err_val(CasePhase::Init, 0, "INVALID_PARAMS", err.to_string()),
    };

    if let Some(case_id) = parsed.case_id {
        let mut state = match vault.load(&case_id) {
            Ok(s) => s,
            Err(err) => return err_val(CasePhase::Init, 0, "CASE_LOAD_ERROR", err.to_string()),
        };
        let caps = match perform_handshake(config, Some(&mut state), parsed.role) {
            Ok(c) => c,
            Err(err) => {
                return serde_json::to_value(StandardResponse::from_guardrail_error(
                    Some(&state),
                    &err,
                ))
                .unwrap_or_default();
            }
        };
        if let Err(err) = vault.save(&state) {
            return err_val(state.current_phase, 0, "CASE_SAVE_ERROR", err.to_string());
        }
        let status_summary = caps.format_status_summary();
        return ok_val(
            &state,
            0,
            json!({
                "role": parsed.role,
                "status_summary": status_summary,
                "capabilities": caps
            }),
            None,
        );
    }

    let caps = match perform_handshake(config, None, parsed.role) {
        Ok(c) => c,
        Err(err) => {
            return serde_json::to_value(StandardResponse::from_guardrail_error(None, &err))
                .unwrap_or_default();
        }
    };
    let status_summary = caps.format_status_summary();
    serde_json::to_value(StandardResponse::ok_stateless(
        CasePhase::Init,
        config.orchestrator.tool_budget.max_calls,
        json!({
            "role": parsed.role,
            "status_summary": status_summary,
            "capabilities": caps
        }),
    ))
    .unwrap_or_default()
}

fn handle_mesh_ping(vault: &CaseVault, args: Value) -> Value {
    let parsed: MeshPingArgs = match serde_json::from_value(args) {
        Ok(v) => v,
        Err(err) => return err_val(CasePhase::Init, 0, "INVALID_PARAMS", err.to_string()),
    };
    if let Some(case_id) = parsed.case_id {
        let mut state = match vault.load(&case_id) {
            Ok(s) => s,
            Err(err) => return err_val(CasePhase::Init, 0, "CASE_LOAD_ERROR", err.to_string()),
        };
        if let Err(err) = perform_mesh_ping(Some(&mut state), parsed.from_role, parsed.to_role) {
            return serde_json::to_value(StandardResponse::from_guardrail_error(
                Some(&state),
                &err,
            ))
            .unwrap_or_default();
        }
        if let Err(err) = vault.save(&state) {
            return err_val(state.current_phase, 0, "CASE_SAVE_ERROR", err.to_string());
        }
        return ok_val(
            &state,
            0,
            json!({ "from_role": parsed.from_role, "to_role": parsed.to_role, "ack": true }),
            None,
        );
    }

    serde_json::to_value(StandardResponse::ok_stateless(
        CasePhase::Init,
        0,
        json!({ "from_role": parsed.from_role, "to_role": parsed.to_role, "ack": true }),
    ))
    .unwrap_or_default()
}

fn handle_init_case(config: &AppConfig, vault: &CaseVault, args: Value) -> Value {
    let parsed: InitCaseArgs = match serde_json::from_value(args) {
        Ok(v) => v,
        Err(err) => return err_val(CasePhase::Init, 0, "INVALID_PARAMS", err.to_string()),
    };
    let limits = match config.extraction_limits() {
        Ok(l) => l,
        Err(err) => return err_val(CasePhase::Init, 0, "CONFIG_ERROR", err.to_string()),
    };
    let options = InitCaseOptions {
        max_calls: config.orchestrator.tool_budget.max_calls,
        extraction_limits: limits,
    };
    let mode = parsed.mode.unwrap_or(config.orchestrator.default_mode);

    match init_case(vault, parsed.case_id, parsed.archive_path, mode, options) {
        Ok(state) => ok_val(
            &state,
            0,
            json!({ "case": state }),
            Some(RecommendedAction {
                role: Role::Manager,
                tool: ToolName::RunTriageScan,
                reason: "Advance to triage and run initial scans.".to_string(),
            }),
        ),
        Err(err) => err_val(CasePhase::Init, 0, "INIT_CASE_FAILED", err.to_string()),
    }
}

fn handle_advance_phase(vault: &CaseVault, args: Value) -> Value {
    let parsed: AdvancePhaseArgs = match serde_json::from_value(args) {
        Ok(v) => v,
        Err(err) => return err_val(CasePhase::Init, 0, "INVALID_PARAMS", err.to_string()),
    };
    let mut state = match vault.load(&parsed.case_id) {
        Ok(s) => s,
        Err(err) => return err_val(CasePhase::Init, 0, "CASE_LOAD_ERROR", err.to_string()),
    };
    if let Err(err) = advance_phase(&mut state, parsed.next_phase, parsed.role) {
        return err_val(
            state.current_phase,
            remaining_budget(&state),
            "TRANSITION_REJECTED",
            err.to_string(),
        );
    }
    if let Err(err) = vault.save(&state) {
        return err_val(
            state.current_phase,
            remaining_budget(&state),
            "CASE_SAVE_ERROR",
            err.to_string(),
        );
    }
    ok_val(
        &state,
        0,
        json!({ "current_phase": state.current_phase }),
        None,
    )
}

fn handle_triage_scan(vault: &CaseVault, args: Value) -> Value {
    let parsed: TriageScanArgs = match serde_json::from_value(args) {
        Ok(v) => v,
        Err(err) => return err_val(CasePhase::Triage, 0, "INVALID_PARAMS", err.to_string()),
    };
    let mut state = match vault.load(&parsed.case_id) {
        Ok(s) => s,
        Err(err) => return err_val(CasePhase::Triage, 0, "CASE_LOAD_ERROR", err.to_string()),
    };
    match run_triage_for_role(
        vault,
        &mut state,
        parsed.target_role,
        parsed.subpath.as_deref(),
    ) {
        Ok(ingest) => ok_val(&state, ingest.added_ids.len(), ingest, None),
        Err(err) => agent_err_val(&state, err),
    }
}

fn handle_deep_inspect(config: &AppConfig, vault: &CaseVault, args: Value) -> Value {
    let parsed: DeepInspectArgs = match serde_json::from_value(args) {
        Ok(v) => v,
        Err(err) => return err_val(CasePhase::DeepDive, 0, "INVALID_PARAMS", err.to_string()),
    };
    let mut state = match vault.load(&parsed.case_id) {
        Ok(s) => s,
        Err(err) => return err_val(CasePhase::DeepDive, 0, "CASE_LOAD_ERROR", err.to_string()),
    };
    match run_deep_inspect_with_config(
        config,
        vault,
        &mut state,
        parsed.role,
        &parsed.ref_finding_id,
        &parsed.action,
        parsed.target_path,
    ) {
        Ok(report) => ok_val(&state, 0, report, None),
        Err(err) => agent_err_val(&state, err),
    }
}

fn handle_delta_findings(vault: &CaseVault, args: Value) -> Value {
    let parsed: DeltaFindingsArgs = match serde_json::from_value(args) {
        Ok(v) => v,
        Err(err) => return err_val(CasePhase::Triage, 0, "INVALID_PARAMS", err.to_string()),
    };
    let mut state = match vault.load(&parsed.case_id) {
        Ok(s) => s,
        Err(err) => return err_val(CasePhase::Triage, 0, "CASE_LOAD_ERROR", err.to_string()),
    };
    match fetch_delta_findings(
        vault,
        &mut state,
        parsed.role,
        parsed.max_items.unwrap_or(25),
    ) {
        Ok(page) => ok_val(&state, page.items.len(), page, None),
        Err(err) => agent_err_val(&state, err),
    }
}

fn handle_export_timeline(vault: &CaseVault, args: Value) -> Value {
    let parsed: ExportTimelineArgs = match serde_json::from_value(args) {
        Ok(v) => v,
        Err(err) => return err_val(CasePhase::Synthesis, 0, "INVALID_PARAMS", err.to_string()),
    };
    let mut state = match vault.load(&parsed.case_id) {
        Ok(s) => s,
        Err(err) => return err_val(CasePhase::Synthesis, 0, "CASE_LOAD_ERROR", err.to_string()),
    };
    match synthesize_and_export(vault, &mut state, parsed.format) {
        Ok(result) => ok_val(&state, 0, result, None),
        Err(err) => agent_err_val(&state, err),
    }
}

fn agent_err_val(state: &CaseState, err: AgentError) -> Value {
    match err {
        AgentError::Guardrail(guard) => {
            serde_json::to_value(StandardResponse::from_guardrail_error(Some(state), &guard))
                .unwrap_or_default()
        }
        other => err_val(
            state.current_phase,
            remaining_budget(state),
            "AGENT_EXEC_ERROR",
            other.to_string(),
        ),
    }
}

fn remaining_budget(state: &CaseState) -> u32 {
    state
        .tool_budget
        .max_calls
        .saturating_sub(state.tool_budget.used_calls)
}

fn ok_val<T: serde::Serialize>(
    state: &CaseState,
    new_findings_count: usize,
    data: T,
    next: Option<RecommendedAction>,
) -> Value {
    serde_json::to_value(StandardResponse::ok(state, new_findings_count, data, next))
        .unwrap_or_else(|_| json!({ "status": ResponseStatus::Error }))
}

fn err_val(phase: CasePhase, budget_remaining: u32, code: &str, message: String) -> Value {
    serde_json::to_value(StandardResponse::error(
        phase,
        budget_remaining,
        code,
        message,
        None,
    ))
    .unwrap_or_else(|_| json!({ "status": "error" }))
}
