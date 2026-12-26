use std::io::{self, Write};

use crate::agents::manager::run_triage_for_role;
use crate::core::case_state::{CasePhase, ExecutionMode, Role};
use crate::core::state_machine::advance_phase;

use super::orchestrator::{chat_with_fallback, run_orchestrated_prompt};
use super::tui::{ShellSession, auto_attach_case_from_prompt, log_agent_event};

pub(super) fn handle_prompt<W: Write>(
    session: &mut ShellSession,
    prompt: &str,
    out: &mut W,
) -> io::Result<()> {
    if session.active_case.is_none() {
        auto_attach_case_from_prompt(session, prompt, out)?;
    }
    if session.orchestrator_enabled && session.config.orchestrator.manager_model.is_some() {
        return run_orchestrated_prompt(session, prompt, out);
    }
    let Some(model) = session.active_model().cloned() else {
        writeln!(
            out,
            "  \x1b[33mno model configured:\x1b[0m add [[orchestrator.models]] in config.toml or type `/` for slash commands."
        )?;
        return Ok(());
    };

    let mut evidence_context = String::new();
    let mut pending_tools = Vec::new();
    let mut source_display = String::new();
    if let Some(case) = session.active_case.as_mut() {
        if case.current_phase == CasePhase::Init {
            match advance_phase(case, CasePhase::Triage, Role::Manager) {
                Ok(()) => {
                    if let Err(err) = session.vault.save(case) {
                        let _ = log_agent_event(
                            out,
                            "manager",
                            &format!("warning: failed to save case state ({err})"),
                        );
                    }
                    let _ = log_agent_event(out, "manager", "advanced phase -> Triage");
                    for (role, label) in [
                        (Role::LogSurgeon, "log_surgeon"),
                        (Role::CodeSurgeon, "code_surgeon"),
                        (Role::OsSurgeon, "os_surgeon"),
                    ] {
                        match run_triage_for_role(&session.vault, case, role, None) {
                            Ok(res) => {
                                let _ = log_agent_event(
                                    out,
                                    label,
                                    &format!("{} new findings", res.added_ids.len()),
                                );
                            }
                            Err(err) => {
                                let _ = log_agent_event(out, label, &format!("skipped ({err})"));
                            }
                        }
                    }
                }
                Err(err) => {
                    writeln!(out, "  \x1b[33m└ phase advance skipped:\x1b[0m {err}")?;
                }
            }
        }
        if !case.findings.is_empty() {
            let brief = super::orchestrator::format_findings_brief(case);
            evidence_context = format!("\n\nCase findings ({}):\n{brief}", case.case_id);
        }
        if !case.evidence_manifest.is_empty() {
            let (preview, pending, loaded) =
                super::orchestrator::read_case_evidence_preview_for_prompt(
                    session.vault.root(),
                    case,
                    prompt,
                    16,
                    16_384,
                );
            pending_tools = pending;
            source_display = case
                .evidence_manifest
                .iter()
                .map(|entry| entry.source_path.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let _ = super::orchestrator::log_evidence_summary(out, case, &loaded);
            if let Some(text) = preview {
                evidence_context
                    .push_str(&format!("\n\nEvidence preview ({source_display}):\n{text}"));
            }
        }
    }

    let tool_status = crate::tools::capability::CapabilitiesReport::detect(&session.config)
        .format_status_summary();
    let role_context = match &session.active_case {
        Some(case) => format!(
            "Active case: {}, phase: {:?}, findings: {}. {tool_status}",
            case.case_id,
            case.current_phase,
            case.findings.len()
        ),
        None => format!("No case is loaded yet. {tool_status}"),
    };
    let system_prompt = super::orchestrator::single_system_prompt(
        &role_context,
        session
            .active_prompt
            .as_ref()
            .map(|prompt| prompt.content.as_str()),
    );
    let full_prompt = if evidence_context.is_empty() {
        prompt.to_string()
    } else {
        format!(
            "{prompt}\n\n{}",
            super::orchestrator::wrap_untrusted_evidence(&evidence_context)
        )
    };

    let timeout = session.config.sandbox.subprocess_timeout_secs;
    let all_models = session.config.orchestrator.models.clone();
    match super::orchestrator::run_with_spinner(
        "think",
        &format!("analyzing via '{}'...", model.name),
        out,
        || {
            chat_with_fallback(
                &model,
                &all_models,
                &system_prompt,
                &full_prompt,
                timeout,
                &mut io::sink(),
            )
        },
    )? {
        Ok((used_model, res)) => {
            session.session_tokens = session.session_tokens.saturating_add(res.total_tokens);
            super::orchestrator::log_step_done(
                out,
                "think",
                true,
                &format!(
                    "done via '{}' (+{} tokens)",
                    used_model.name, res.total_tokens
                ),
            )?;
            writeln!(out, "\n{}\n", res.reply.trim())?;
            writeln!(
                out,
                "  \x1b[90m+{} tokens via '{}' (in: {}, out: {})\x1b[0m",
                res.total_tokens, used_model.name, res.prompt_tokens, res.completion_tokens
            )?;

            if let Some(web_notes) = super::web_lookup::collect_web_notes(&res.reply, out) {
                let web_prompt = format!(
                    "{prompt}\n\nPrevious answer:\n{}\n\nOpen-web reference points (summarize relevant points concisely for the operator):\n{}",
                    res.reply.trim(),
                    super::orchestrator::wrap_untrusted_evidence(&web_notes)
                );
                if let Ok(Ok((web_model, web_res))) = super::orchestrator::run_with_spinner(
                    "web",
                    &format!("summarizing open-web notes via '{}'...", model.name),
                    out,
                    || {
                        chat_with_fallback(
                            &model,
                            &all_models,
                            &system_prompt,
                            &web_prompt,
                            timeout,
                            &mut io::sink(),
                        )
                    },
                ) {
                    session.session_tokens =
                        session.session_tokens.saturating_add(web_res.total_tokens);
                    writeln!(out, "\n{}\n", web_res.reply.trim())?;
                    writeln!(
                        out,
                        "  \x1b[90m+{} tokens via '{}' (in: {}, out: {})\x1b[0m",
                        web_res.total_tokens,
                        web_model.name,
                        web_res.prompt_tokens,
                        web_res.completion_tokens
                    )?;
                }
            }

            if !pending_tools.is_empty() {
                let mut allow_all = session.allow_all;
                let installed =
                    super::orchestrator::resolve_pending_tools(&pending_tools, &mut allow_all);
                session.allow_all = allow_all;
                if allow_all {
                    session.mode = ExecutionMode::Auto;
                }
                if installed && let Some(case) = session.active_case.as_ref() {
                    let (new_preview, _, _) =
                        super::orchestrator::read_case_evidence_preview_for_prompt(
                            session.vault.root(),
                            case,
                            prompt,
                            16,
                            16_384,
                        );
                    if let Some(text) = new_preview {
                        let retry_prompt = format!(
                            "{prompt}\n\nUpdated evidence after installing missing tools ({source_display}):\n{}",
                            super::orchestrator::wrap_untrusted_evidence(&text)
                        );
                        match super::orchestrator::run_with_spinner(
                            "think",
                            &format!("re-analyzing with extracted text via '{}'...", model.name),
                            out,
                            || {
                                chat_with_fallback(
                                    &model,
                                    &all_models,
                                    &system_prompt,
                                    &retry_prompt,
                                    timeout,
                                    &mut io::sink(),
                                )
                            },
                        )? {
                            Ok((retry_model, retry_res)) => {
                                session.session_tokens = session
                                    .session_tokens
                                    .saturating_add(retry_res.total_tokens);
                                super::orchestrator::log_step_done(
                                    out,
                                    "think",
                                    true,
                                    &format!(
                                        "follow-up done via '{}' (+{} tokens)",
                                        retry_model.name, retry_res.total_tokens
                                    ),
                                )?;
                                writeln!(out, "\n{}\n", retry_res.reply.trim())?;
                                writeln!(
                                    out,
                                    "  \x1b[90m+{} tokens via '{}' (in: {}, out: {})\x1b[0m",
                                    retry_res.total_tokens,
                                    retry_model.name,
                                    retry_res.prompt_tokens,
                                    retry_res.completion_tokens
                                )?;
                            }
                            Err(err) => {
                                super::orchestrator::log_step_done(
                                    out,
                                    "think",
                                    false,
                                    &format!("follow-up LLM error: {err}"),
                                )?;
                            }
                        }
                    } else {
                        super::orchestrator::log_step_done(
                            out,
                            "sys",
                            false,
                            "no readable evidence preview found after installing tool",
                        )?;
                    }
                }
            }
        }
        Err(err) => {
            super::orchestrator::log_step_done(out, "think", false, &format!("LLM error: {err}"))?
        }
    }
    Ok(())
}
