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
    auto_attach_case_from_prompt(session, prompt, out)?;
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
                    10_240,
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
    if let Some((watch_path, watch_summary)) = &session.watch_context {
        evidence_context.push_str(&format!(
            "\n\nLive vigil watch patrol spool ({}):\n{}",
            watch_path.display(),
            super::orchestrator::wrap_untrusted_evidence(watch_summary)
        ));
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
        None if session.watch_context.is_some() => {
            format!("Live vigil watch patrol spool is synced and attached. {tool_status}")
        }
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

            let mut last_reply = res.reply;
            for _round in 0..3 {
                super::evidence_inspector::collect_recommended_tools_from_reply(
                    &last_reply,
                    &mut pending_tools,
                );
                if pending_tools.is_empty() {
                    break;
                }
                let mut allow_all = session.allow_all;
                let installed =
                    super::orchestrator::resolve_pending_tools(&pending_tools, &mut allow_all);
                session.allow_all = allow_all;
                if allow_all {
                    session.mode = ExecutionMode::Auto;
                }
                pending_tools.clear();
                if !installed {
                    break;
                }
                let updated_status =
                    crate::tools::capability::CapabilitiesReport::detect(&session.config)
                        .format_status_summary();
                let retry_prompt = if let Some(case) = session.active_case.as_ref() {
                    let (new_preview, extra_pending, _) =
                        super::orchestrator::read_case_evidence_preview_for_prompt(
                            session.vault.root(),
                            case,
                            prompt,
                            16,
                            16_384,
                        );
                    pending_tools = extra_pending;
                    let Some(text) = new_preview else {
                        super::orchestrator::log_step_done(
                            out,
                            "sys",
                            false,
                            "no readable evidence preview found after installing tool",
                        )?;
                        break;
                    };
                    format!(
                        "{prompt}\n\n{updated_status}\nIf still stuck and another catalog tool is [MISSING], emit NEED_TOOL: <tool>.\n\nUpdated evidence after installing missing tools ({source_display}):\n{}",
                        super::orchestrator::wrap_untrusted_evidence(&text)
                    )
                } else {
                    format!(
                        "{prompt}\n\n{updated_status}\nTool installation succeeded. Continue the analysis now; if still stuck and another catalog tool is [MISSING], emit NEED_TOOL: <tool>."
                    )
                };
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
                        last_reply = retry_res.reply;
                    }
                    Err(err) => {
                        super::orchestrator::log_step_done(
                            out,
                            "think",
                            false,
                            &format!("follow-up LLM error: {err}"),
                        )?;
                        break;
                    }
                }
            }
            let mut script_ctx = last_reply.clone();
            let mut script_history: Vec<String> = Vec::new();
            for sround in 0..5 {
                let Some(script) =
                    super::evidence_inspector::extract_python_script_from_reply(&script_ctx)
                        .or_else(|| {
                            (sround > 0)
                                .then(|| {
                                    super::tool_installer::extract_fenced_python_fallback(
                                        &script_ctx,
                                    )
                                })
                                .flatten()
                        })
                else {
                    break;
                };
                let Some(script_out) =
                    super::evidence_inspector::run_operator_approved_script(&script, 16_384, out)
                else {
                    break;
                };
                let snippet: String = script_out.chars().take(800).collect();
                script_history.push(format!("--- Script round {} ---\n{}", sround + 1, snippet.trim()));
                let history_block = script_history.join("\n\n");
                let verify_prompt = format!(
                    "{prompt}\n\nPrevious analysis:\n{}\n\nAccumulated script rounds (do NOT repeat approaches that already failed):\n{}",
                    script_ctx.trim(),
                    super::orchestrator::wrap_untrusted_evidence(&history_block)
                );
                let Ok(Ok((v_model, v_res))) = super::orchestrator::run_with_spinner(
                    "think",
                    &format!("verifying script output via '{}'...", model.name),
                    out,
                    || {
                        chat_with_fallback(
                            &model,
                            &all_models,
                            &system_prompt,
                            &verify_prompt,
                            timeout,
                            &mut io::sink(),
                        )
                    },
                ) else {
                    break;
                };
                session.session_tokens =
                    session.session_tokens.saturating_add(v_res.total_tokens);
                super::orchestrator::log_step_done(
                    out,
                    "think",
                    true,
                    &format!(
                        "script verified via '{}' (+{} tokens)",
                        v_model.name, v_res.total_tokens
                    ),
                )?;
                writeln!(out, "\n{}\n", v_res.reply.trim())?;
                writeln!(
                    out,
                    "  \x1b[90m+{} tokens via '{}' (in: {}, out: {})\x1b[0m",
                    v_res.total_tokens,
                    v_model.name,
                    v_res.prompt_tokens,
                    v_res.completion_tokens
                )?;
                script_ctx = v_res.reply;
                let mut script_pending = Vec::new();
                super::evidence_inspector::collect_recommended_tools_from_reply(
                    &script_ctx,
                    &mut script_pending,
                );
                if !script_pending.is_empty() {
                    let mut allow_all = session.allow_all;
                    let installed = super::orchestrator::resolve_pending_tools(
                        &script_pending,
                        &mut allow_all,
                    );
                    session.allow_all = allow_all;
                    if allow_all {
                        session.mode = ExecutionMode::Auto;
                    }
                    if installed
                        && let Some(case) = session.active_case.as_ref()
                        && let (Some(new_preview), _, _) =
                            super::orchestrator::read_case_evidence_preview_for_prompt(
                                session.vault.root(),
                                case,
                                prompt,
                                16,
                                16_384,
                            )
                    {
                        let updated_status =
                            crate::tools::capability::CapabilitiesReport::detect(&session.config)
                                .format_status_summary();
                        let followup = format!(
                            "{prompt}\n\n{updated_status}\n\nUpdated evidence after installing missing tools:\n{}",
                            super::orchestrator::wrap_untrusted_evidence(&new_preview)
                        );
                        if let Ok(Ok((f_model, f_res))) = super::orchestrator::run_with_spinner(
                            "think",
                            &format!("re-analyzing after tool install via '{}'...", model.name),
                            out,
                            || {
                                chat_with_fallback(
                                    &model,
                                    &all_models,
                                    &system_prompt,
                                    &followup,
                                    timeout,
                                    &mut io::sink(),
                                )
                            },
                        ) {
                            session.session_tokens =
                                session.session_tokens.saturating_add(f_res.total_tokens);
                            super::orchestrator::log_step_done(
                                out,
                                "think",
                                true,
                                &format!(
                                    "follow-up done via '{}' (+{} tokens)",
                                    f_model.name, f_res.total_tokens
                                ),
                            )?;
                            writeln!(out, "\n{}\n", f_res.reply.trim())?;
                            writeln!(
                                out,
                                "  \x1b[90m+{} tokens via '{}' (in: {}, out: {})\x1b[0m",
                                f_res.total_tokens,
                                f_model.name,
                                f_res.prompt_tokens,
                                f_res.completion_tokens
                            )?;
                            script_ctx = f_res.reply;
                        }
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
