use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::Compression;
use flate2::write::GzEncoder;
use tar::{Builder, Header};
use vps_forensic_mcp::agents::manager::{
    AgentError, fetch_delta_findings, run_deep_inspect, run_triage_for_role, synthesize_and_export,
};
use vps_forensic_mcp::core::case_state::{CasePhase, ExecutionMode, Role, RoleStatus};
use vps_forensic_mcp::core::case_vault::CaseVault;
use vps_forensic_mcp::core::init_case::{InitCaseOptions, init_case};
use vps_forensic_mcp::core::state_machine::{TransitionReason, advance_phase};
use vps_forensic_mcp::tools::timeline::TimelineFormat;

fn temp_dir(label: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vps-forensic-mcp-int-{label}-{}-{nonce}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_sample_archive(archive_path: &Path) {
    let file = fs::File::create(archive_path).unwrap();
    let encoder = GzEncoder::new(file, Compression::default());
    let mut builder = Builder::new(encoder);

    let auth_log =
        b"Dec 16 08:14:22 vps sshd[1]: Failed password for root from 192.0.2.10 port 22 ssh2\n";
    let mut header = Header::new_gnu();
    header.set_size(auth_log.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    builder
        .append_data(&mut header, "var/log/auth.log", &auth_log[..])
        .unwrap();

    let shell = b"<?php eval(base64_decode($_POST['cmd'])); ?>\n";
    let mut header2 = Header::new_gnu();
    header2.set_size(shell.len() as u64);
    header2.set_mode(0o644);
    header2.set_cksum();
    builder
        .append_data(&mut header2, "var/www/html/shell.php", &shell[..])
        .unwrap();

    builder.finish().unwrap();
}

#[test]
fn full_case_lifecycle_enforces_phases_and_roles() {
    let root = temp_dir("lifecycle");
    let archive_path = root.join("evidence.tar.gz");
    build_sample_archive(&archive_path);
    let vault = CaseVault::new(root.join("cases"));

    let mut state = init_case(
        &vault,
        "CASE-INT-001",
        &archive_path,
        ExecutionMode::Auto,
        InitCaseOptions::default(),
    )
    .unwrap();
    assert_eq!(state.current_phase, CasePhase::Init);

    // Non-manager cannot advance phase.
    let err = advance_phase(&mut state, CasePhase::Triage, Role::LogSurgeon).unwrap_err();
    assert_eq!(err.reason, TransitionReason::UnauthorizedRole);

    // Manager advances Init -> Triage.
    advance_phase(&mut state, CasePhase::Triage, Role::Manager).unwrap();

    // Manager cannot run triage directly.
    let mgr_err = run_triage_for_role(&vault, &mut state, Role::Manager, None).unwrap_err();
    assert!(matches!(mgr_err, AgentError::Guardrail(_)));

    // Surgeons run triage.
    let log_res = run_triage_for_role(&vault, &mut state, Role::LogSurgeon, None).unwrap();
    assert_eq!(log_res.added_ids.len(), 1);
    let code_res = run_triage_for_role(&vault, &mut state, Role::CodeSurgeon, None).unwrap();
    assert_eq!(code_res.added_ids.len(), 1);

    // Manager fetches delta findings.
    let delta = fetch_delta_findings(&vault, &mut state, Role::Manager, 10).unwrap();
    assert_eq!(delta.items.len(), 2);

    // Advance Triage -> DeepDive and inspect anchored finding.
    advance_phase(&mut state, CasePhase::DeepDive, Role::Manager).unwrap();
    let inspect = run_deep_inspect(
        &vault,
        &mut state,
        Role::CodeSurgeon,
        "FND-002",
        "inspect_webshell",
        None,
    )
    .unwrap();
    assert!(inspect.preview.contains("eval("));

    // Mark Manager completed and advance DeepDive -> Synthesis, then export timeline.
    state.role_status.manager.status = RoleStatus::Completed;
    advance_phase(&mut state, CasePhase::Synthesis, Role::Manager).unwrap();
    let export = synthesize_and_export(&vault, &mut state, TimelineFormat::Json).unwrap();
    assert_eq!(export.total_events, 2);

    // Synthesis is terminal.
    let reentry = advance_phase(&mut state, CasePhase::Triage, Role::Manager).unwrap_err();
    assert_eq!(reentry.reason, TransitionReason::InvalidTransition);

    fs::remove_dir_all(root).unwrap();
}
