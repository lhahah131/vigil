use std::io::{self, Write};

use crate::agents::llm_client::{chat_with_model, ping_model};
use crate::agents::manager::{fetch_delta_findings, run_triage_for_role};
use crate::agents::mesh::set_role_ack;
use crate::core::case_state::{CasePhase, CaseState, Role};
use crate::core::config::{AppConfig, ModelConfig};
use crate::core::state_machine::advance_phase;

use super::tui::{ShellSession, confirm_action, log_agent_event};

pub(crate) fn resolve_role_models(config: &AppConfig) -> Option<(&ModelConfig, &ModelConfig)> {
    let mgr_name = config.orchestrator.manager_model.as_deref()?;
    let mgr = config
        .orchestrator
        .models
        .iter()
        .find(|m| m.name == mgr_name)?;
    let sur = config
        .orchestrator
        .surgeon_model
        .as_deref()
        .and_then(|name| config.orchestrator.models.iter().find(|m| m.name == name))
        .unwrap_or(mgr);
    Some((mgr, sur))
}

pub(crate) fn run_orchestrated_prompt<W: Write>(
    session: &mut ShellSession,
    prompt: &str,
    out: &mut W,
) -> io::Result<()> {
    let Some((mgr_model, sur_model)) = resolve_role_models(&session.config).map(|(m, s)| (m.clone(), s.clone())) else {
        writeln!(
            out,
            "  \x1b[33m└ orchestrator model missing:\x1b[0m run /model to assign Manager & Surgeons"
        )?;
        return Ok(());
    };

    let timeout = session.config.sandbox.subprocess_timeout_secs;
    log_agent_event(
        out,
        "manager",
        &format!("verifying mesh ({} / {})...", mgr_model.name, sur_model.name),
    )?;

    if let Err(err) = ping_model(&mgr_model, timeout.min(30)) {
        writeln!(out, "  \x1b[31m└ mesh failed ({}):\x1b[0m {err}", mgr_model.name)?;
        return Ok(());
    }
    if sur_model.name != mgr_model.name
        && let Err(err) = ping_model(&sur_model, timeout.min(30))
    {
        writeln!(out, "  \x1b[31m└ mesh failed ({}):\x1b[0m {err}", sur_model.name)?;
        return Ok(());
    }
    if let Some(case) = session.active_case.as_mut() {
        for role in [Role::Manager, Role::LogSurgeon, Role::CodeSurgeon, Role::OsSurgeon] {
            set_role_ack(case, role, true);
        }
        let _ = session.vault.save(case);
    }

    let mut triage_context = String::new();
    if session.active_case.is_some()
        && confirm_action(session, "orchestrated_triage", "manager", out)?
    {
        triage_context = collect_case_triage_summary(session, out)?;
    }

    let surgeon_sys = "You are a Linux VPS DFIR Surgeon. Summarize key technical IoCs, paths, and risks concisely.";
    let surgeon_user = if triage_context.is_empty() {
        format!("User request: {prompt}")
    } else {
        format!("User request: {prompt}\n\nCase findings summary:\n{triage_context}")
    };

    log_agent_event(
        out,
        "surgeons",
        &format!("analyzing via '{}'...", sur_model.name),
    )?;
    let surgeon_note = match chat_with_model(&sur_model, surgeon_sys, &surgeon_user, timeout) {
        Ok(res) => {
            session.session_tokens = session.session_tokens.saturating_add(res.total_tokens);
            log_agent_event(
                out,
                "surgeons",
                &format!("done (+{} tokens)", res.total_tokens),
            )?;
            res.reply
        }
        Err(err) => {
            writeln!(out, "  \x1b[31m└ surgeon LLM error:\x1b[0m {err}")?;
            return Ok(());
        }
    };

    let mgr_sys = "You are the DFIR Manager. Correlate the Surgeon findings and answer the operator concisely.";
    let mgr_user = format!(
        "Operator prompt: {prompt}\n\nSurgeon analysis ({}):\n{}",
        sur_model.name,
        surgeon_note.trim()
    );
    log_agent_event(
        out,
        "manager",
        &format!("synthesizing via '{}'...", mgr_model.name),
    )?;
    match chat_with_model(&mgr_model, mgr_sys, &mgr_user, timeout) {
        Ok(res) => {
            session.session_tokens = session.session_tokens.saturating_add(res.total_tokens);
            writeln!(out, "\n{}\n", res.reply.trim())?;
            writeln!(
                out,
                "  \x1b[90m+{} manager tokens (in: {}, out: {})\x1b[0m",
                res.total_tokens, res.prompt_tokens, res.completion_tokens
            )?;
        }
        Err(err) => writeln!(out, "  \x1b[31m└ manager LLM error:\x1b[0m {err}")?,
    }

    Ok(())
}

fn collect_case_triage_summary<W: Write>(
    session: &mut ShellSession,
    out: &mut W,
) -> io::Result<String> {
    let Some(case) = session.active_case.as_mut() else {
        return Ok(String::new());
    };

    if case.current_phase == CasePhase::Init {
        if let Err(err) = advance_phase(case, CasePhase::Triage, Role::Manager) {
            writeln!(out, "  \x1b[33m└ phase advance skipped:\x1b[0m {err}")?;
            return Ok(format_findings_brief(case));
        }
        let _ = session.vault.save(case);
        log_agent_event(out, "manager", "advanced phase -> Triage")?;
    }

    if case.current_phase == CasePhase::Triage {
        for (role, label) in [
            (Role::LogSurgeon, "log_surgeon"),
            (Role::CodeSurgeon, "code_surgeon"),
            (Role::OsSurgeon, "os_surgeon"),
        ] {
            match run_triage_for_role(&session.vault, case, role, None) {
                Ok(res) => log_agent_event(
                    out,
                    label,
                    &format!("{} new findings", res.added_ids.len()),
                )?,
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

    Ok(format_findings_brief(case))
}

fn format_findings_brief(case: &CaseState) -> String {
    case.findings
        .iter()
        .take(25)
        .map(|f| format!("- [{}] ({:?}) {}: {}", f.finding_id, f.reported_by, f.category, f.summary))
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use crate::core::config::ModelProvider;

    use super::*;

    #[test]
    fn resolves_distinct_manager_and_surgeon_models() {
        let mut config = AppConfig::default();
        config.orchestrator.models.push(ModelConfig {
            name: "mgr".into(),
            provider: ModelProvider::Api,
            model: "gpt-4o".into(),
            endpoint: Some("https://api.openai.com".into()),
            api_key_env: Some("OPENAI_API_KEY".into()),
            context_window: None,
            effort: None,
        });
        config.orchestrator.models.push(ModelConfig {
            name: "sur".into(),
            provider: ModelProvider::Ollama,
            model: "llama3".into(),
            endpoint: None,
            api_key_env: None,
            context_window: None,
            effort: None,
        });
        config.orchestrator.manager_model = Some("mgr".into());
        config.orchestrator.surgeon_model = Some("sur".into());

        let (mgr, sur) = resolve_role_models(&config).unwrap();
        assert_eq!(mgr.name, "mgr");
        assert_eq!(sur.name, "sur");
    }
}
