use std::io::{self, Write};
use std::path::PathBuf;

use crate::agents::manager::run_triage_for_role;
use crate::core::case_state::{CasePhase, ExecutionMode, Role};
use crate::core::state_machine::advance_phase;

use super::orchestrator::{chat_with_fallback, run_orchestrated_prompt};
use super::tui::{ShellSession, auto_attach_case_from_prompt};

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
    let mut extracted_dir: Option<PathBuf> = None;
    let mut source_display = String::new();
    if let Some(case) = session.active_case.as_mut() {
        if case.current_phase == CasePhase::Init {
            let _ = advance_phase(case, CasePhase::Triage, Role::Manager);
            for role in [Role::LogSurgeon, Role::CodeSurgeon, Role::OsSurgeon] {
                let _ = run_triage_for_role(&session.vault, case, role, None);
            }
        }
        if !case.findings.is_empty() {
            let lines: Vec<String> = case
                .findings
                .iter()
                .take(25)
                .map(|f| {
                    format!(
                        "- [{}] ({:?}) {}: {}",
                        f.finding_id, f.reported_by, f.category, f.summary
                    )
                })
                .collect();
            evidence_context = format!(
                "\n\nCase findings ({}):\n{}",
                case.case_id,
                lines.join("\n")
            );
        }
        if let Some(entry) = case.evidence_manifest.first() {
            let extracted = session
                .vault
                .root()
                .join(&case.case_id)
                .join(&entry.extracted_dir);
            let budget = if evidence_context.is_empty() {
                8192
            } else {
                4096
            };
            let (preview, pending) =
                super::orchestrator::read_evidence_preview(&extracted, 6, budget);
            pending_tools = pending;
            extracted_dir = Some(extracted);
            source_display = entry.source_path.display().to_string();
            if let Some(text) = preview {
                evidence_context
                    .push_str(&format!("\n\nEvidence preview ({source_display}):\n{text}"));
            }
        }
    }

    let role_context = match &session.active_case {
        Some(case) => format!(
            "Active case: {}, phase: {:?}, findings: {}.",
            case.case_id,
            case.current_phase,
            case.findings.len()
        ),
        None => "No case is loaded yet.".to_string(),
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

            if !pending_tools.is_empty() {
                let mut allow_all = session.allow_all;
                let installed =
                    super::orchestrator::resolve_pending_tools(&pending_tools, &mut allow_all);
                session.allow_all = allow_all;
                if allow_all {
                    session.mode = ExecutionMode::Auto;
                }
                if installed && let Some(dir) = &extracted_dir {
                    let (new_preview, _) = super::orchestrator::read_evidence_preview(dir, 6, 8192);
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
