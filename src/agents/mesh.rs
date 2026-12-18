use crate::core::case_state::{CaseState, Role, RoleStatus};
use crate::core::config::AppConfig;
use crate::core::state_machine::{GuardrailError, ToolName, authorize_tool_call};
use crate::tools::capability::CapabilitiesReport;

pub fn perform_handshake(
    config: &AppConfig,
    state: Option<&mut CaseState>,
    role: Role,
) -> Result<CapabilitiesReport, GuardrailError> {
    if let Some(case_state) = state {
        authorize_tool_call(case_state, &ToolName::SessionHandshake, &role)?;
        set_role_ack(case_state, role, true);
        set_role_status(case_state, role, RoleStatus::Active);
    }
    Ok(CapabilitiesReport::detect(config))
}

pub fn perform_mesh_ping(
    state: Option<&mut CaseState>,
    from_role: Role,
    to_role: Role,
) -> Result<(), GuardrailError> {
    if let Some(case_state) = state {
        authorize_tool_call(case_state, &ToolName::MeshPing, &from_role)?;
        set_role_ack(case_state, from_role, true);
        set_role_ack(case_state, to_role, true);
    }
    Ok(())
}

pub fn set_role_ack(state: &mut CaseState, role: Role, ack: bool) {
    match role {
        Role::Manager => state.role_status.manager.mesh_ack = ack,
        Role::LogSurgeon => state.role_status.log_surgeon.mesh_ack = ack,
        Role::CodeSurgeon => state.role_status.code_surgeon.mesh_ack = ack,
        Role::OsSurgeon => state.role_status.os_surgeon.mesh_ack = ack,
    }
}

pub fn set_role_status(state: &mut CaseState, role: Role, status: RoleStatus) {
    match role {
        Role::Manager => state.role_status.manager.status = status,
        Role::LogSurgeon => state.role_status.log_surgeon.status = status,
        Role::CodeSurgeon => state.role_status.code_surgeon.status = status,
        Role::OsSurgeon => state.role_status.os_surgeon.status = status,
    }
}
