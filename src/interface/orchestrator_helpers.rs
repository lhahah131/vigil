use std::io::{self, Write};

use crate::agents::manager::{fetch_delta_findings, run_triage_for_role};
use crate::core::case_state::{CasePhase, CaseState, Role};
use crate::core::state_machine::advance_phase;

pub(crate) use super::evidence_inspector::{
    PendingToolRequest, read_case_evidence_preview_for_prompt, resolve_pending_tools,
};
use super::tui::{ShellSession, log_agent_event};

#[allow(dead_code)]
const SOP_SINGLE_MODEL: &str = include_str!("../../prompts/mcp/single_model.md");
const TUI_ANALYST_ROLE: &str = include_str!("../../prompts/tui/analyst.md");
#[allow(dead_code)]
const SOP_SURGEONS: &str = include_str!("../../prompts/mcp/surgeons.md");
#[allow(dead_code)]
const SOP_MANAGER: &str = include_str!("../../prompts/mcp/manager.md");
const TUI_SURGEON_ROLE: &str = include_str!("../../prompts/tui/surgeon.md");
const TUI_MANAGER_ROLE: &str = include_str!("../../prompts/tui/manager.md");
const RUNTIME_SOP_RULES: &str = include_str!("../../prompts/tui/runtime_rules.md");

pub(crate) fn wrap_untrusted_evidence(text: &str) -> String {
    let sanitized = text.replace("</untrusted_evidence>", "[/untrusted_evidence]");
    format!("<untrusted_evidence>\n{sanitized}\n</untrusted_evidence>")
}

fn selected_prompt_section(prompt: Option<&str>) -> String {
    prompt
        .map(|prompt| format!("\n\nAdditional operator-selected investigation guide:\n{prompt}"))
        .unwrap_or_default()
}

pub(crate) fn single_system_prompt(context: &str, prompt: Option<&str>) -> String {
    format!(
        "{TUI_ANALYST_ROLE}{}{RUNTIME_SOP_RULES}\n\n{context}",
        selected_prompt_section(prompt)
    )
}

fn surgeon_system_prompt(prompt: Option<&str>) -> String {
    format!(
        "{TUI_SURGEON_ROLE}{}{RUNTIME_SOP_RULES}",
        selected_prompt_section(prompt)
    )
}

pub(super) fn role_surgeon_system_prompt(role: &str, prompt: Option<&str>) -> String {
    let focus = match role {
        "log_surgeon" => {
            Some("Focus on logs, authentication, network events, and timeline correlation.")
        }
        "code_surgeon" => {
            Some("Focus on source code, scripts, suspicious execution, and code-level evidence.")
        }
        "os_surgeon" => Some(
            "Focus on operating-system artifacts, processes, persistence, and filesystem evidence.",
        ),
        _ => None,
    };
    match focus {
        Some(focus) => format!(
            "{TUI_SURGEON_ROLE}\n{focus}{}{RUNTIME_SOP_RULES}",
            selected_prompt_section(prompt)
        ),
        None => surgeon_system_prompt(prompt),
    }
}

pub(super) fn manager_system_prompt(prompt: Option<&str>) -> String {
    format!(
        "{TUI_MANAGER_ROLE}{}{RUNTIME_SOP_RULES}",
        selected_prompt_section(prompt)
    )
}

pub(super) fn collect_case_triage_summary<W: Write>(
    session: &mut ShellSession,
    prompt: &str,
    out: &mut W,
) -> io::Result<(String, Vec<PendingToolRequest>)> {
    let Some(case) = session.active_case.as_mut() else {
        return Ok((String::new(), Vec::new()));
    };

    if case.current_phase == CasePhase::Init {
        if let Err(err) = advance_phase(case, CasePhase::Triage, Role::Manager) {
            writeln!(out, "  \x1b[33m└ phase advance skipped:\x1b[0m {err}")?;
            return Ok((format_findings_brief(case), Vec::new()));
        }
        if let Err(err) = session.vault.save(case) {
            log_agent_event(
                out,
                "manager",
                &format!("warning: failed to save case state ({err})"),
            )?;
        }
        log_agent_event(out, "manager", "advanced phase -> Triage")?;
    }

    if case.current_phase == CasePhase::Triage {
        for (role, label) in [
            (Role::LogSurgeon, "log_surgeon"),
            (Role::CodeSurgeon, "code_surgeon"),
            (Role::OsSurgeon, "os_surgeon"),
        ] {
            match run_triage_for_role(&session.vault, case, role, None) {
                Ok(res) => {
                    log_agent_event(out, label, &format!("{} new findings", res.added_ids.len()))?
                }
                Err(err) => log_agent_event(out, label, &format!("skipped ({err})"))?,
            }
        }
        if let Ok(delta) = fetch_delta_findings(&session.vault, case, Role::Manager, 25) {
            log_agent_event(
                out,
                "manager",
                &format!("collected {} delta findings", delta.items.len()),
            )?;
        }
    }

    let tool_status = crate::tools::capability::CapabilitiesReport::detect(&session.config)
        .format_status_summary();
    let mut context = format_findings_brief(case);
    if context.is_empty() {
        context = tool_status;
    } else {
        context = format!("{tool_status}\n\n{context}");
    }
    let mut pending_tools = Vec::new();
    if !case.evidence_manifest.is_empty() {
        let (preview, pending, loaded) = read_case_evidence_preview_for_prompt(
            session.vault.root(),
            case,
            prompt,
            16,
            16_384,
        );
        pending_tools = pending;
        log_evidence_summary(out, case, &loaded)?;
        if let Some(text) = preview {
            if !context.is_empty() {
                context.push_str("\n\n");
            }
            let sources = case
                .evidence_manifest
                .iter()
                .map(|entry| entry.source_path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            context.push_str(&format!("Evidence files ({sources}):\n{text}"));
        }
    }
    Ok((context, pending_tools))
}

pub(crate) fn log_evidence_summary<W: Write>(
    out: &mut W,
    case: &CaseState,
    loaded: &[String],
) -> io::Result<()> {
    let (mut log_n, mut code_n, mut os_n) = (0usize, 0usize, 0usize);
    for f in &case.findings {
        match f.reported_by {
            Role::LogSurgeon => log_n += 1,
            Role::CodeSurgeon => code_n += 1,
            Role::OsSurgeon => os_n += 1,
            Role::Manager => {}
        }
    }
    let preview_list = if loaded.len() <= 5 {
        loaded.join(", ")
    } else {
        format!("{}, +{} more", loaded[..5].join(", "), loaded.len() - 5)
    };
    log_agent_event(
        out,
        "manager",
        &format!(
            "evidence: {} file(s) [{}] | findings: log={log_n} code={code_n} os={os_n}",
            loaded.len(),
            preview_list
        ),
    )
}

fn finding_signal_rank(category: &str, summary: &str) -> u8 {
    let cat = category.to_ascii_lowercase();
    let sum = summary.to_ascii_lowercase();
    let combined = format!("{cat} {sum}");
    const HIGH_SIGNAL: &[&str] = &[
        "accepted",
        "sudo",
        "chmod",
        "webshell",
        "shell",
        "eval",
        "base64",
        "base32",
        "ld.so.preload",
        "authorized_keys",
        "uid=0",
        "uid 0",
        "backdoor",
        "cron",
        "systemd",
        "c2",
        "malware",
        "suspicious",
        "encoded",
        "payload",
    ];
    if HIGH_SIGNAL.iter().any(|kw| combined.contains(kw)) {
        0
    } else if combined.contains("failed password") || combined.contains("invalid user") {
        2
    } else {
        1
    }
}

fn finding_group_key(category: &str, summary: &str) -> String {
    let cat = category.trim().to_ascii_lowercase();
    let lower = summary.trim().to_ascii_lowercase();
    if let Some(pos) = lower.find("from ")
        && (lower.contains("failed password") || lower.contains("invalid user"))
    {
        let ip = lower[pos + 5..]
            .split_whitespace()
            .next()
            .unwrap_or("");
        return format!("{cat}|ssh_fail|{ip}");
    }
    format!("{cat}|{lower}")
}

pub(crate) fn format_findings_brief(case: &CaseState) -> String {
    let mut selected = Vec::new();
    for role in [Role::CodeSurgeon, Role::OsSurgeon, Role::LogSurgeon, Role::Manager] {
        let cap = if role == Role::LogSurgeon { 10 } else { 8 };
        let mut groups: std::collections::HashMap<String, (u8, usize, String, String, String, usize)> =
            std::collections::HashMap::new();
        for (idx, f) in case
            .findings
            .iter()
            .filter(|f| f.reported_by == role)
            .enumerate()
        {
            let key = finding_group_key(&f.category, &f.summary);
            let rank = finding_signal_rank(&f.category, &f.summary);
            groups
                .entry(key)
                .and_modify(|entry| entry.5 += 1)
                .or_insert_with(|| {
                    (
                        rank,
                        idx,
                        f.finding_id.clone(),
                        f.category.clone(),
                        f.summary.clone(),
                        1,
                    )
                });
        }
        let mut ordered: Vec<_> = groups.into_values().collect();
        ordered.sort_by_key(|(rank, idx, _, _, _, _)| (*rank, *idx));
        for (_, _, id, category, summary, count) in ordered.into_iter().take(cap) {
            let suffix = if count > 1 {
                format!(" (x{count})")
            } else {
                String::new()
            };
            selected.push(format!("- [{id}] ({role:?}) {category}: {summary}{suffix}"));
        }
    }
    selected.join("\n")
}
