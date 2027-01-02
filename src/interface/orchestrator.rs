use std::io::{self, IsTerminal, Write};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use crate::agents::mesh::set_role_ack;
use crate::core::case_state::Role;
use crate::core::config::{AgentRoutingMode, ModelConfig};

pub(crate) use super::model_router::{chat_with_fallback, resolve_role_models};
use super::model_router::{pick_working_model, role_surgeon_models};
pub(crate) use super::orchestrator_helpers::{
    format_findings_brief, log_evidence_summary,
    read_case_evidence_preview_for_prompt, resolve_pending_tools, single_system_prompt,
    wrap_untrusted_evidence,
};
use super::orchestrator_helpers::{
    collect_case_triage_summary, manager_system_prompt, role_surgeon_system_prompt,
};
use super::tui::{ShellSession, confirm_action};

pub(crate) use super::orchestrator_ui::{log_step_done, role_tag, run_with_spinner};
use super::orchestrator_ui::{
    OrchestratorBoard, SPINNER_FRAMES, run_model_request_with_spinner, set_surgeon_board_state,
    short_label,
};



pub(crate) fn run_orchestrated_prompt<W: Write>(
    session: &mut ShellSession,
    prompt: &str,
    out: &mut W,
) -> io::Result<()> {
    let Some(mgr_primary) = resolve_role_models(&session.config).map(|(model, _)| model.clone())
    else {
        writeln!(
            out,
            "  \x1b[33m└ orchestrator model missing:\x1b[0m run /model to assign Manager & Surgeons"
        )?;
        return Ok(());
    };

    let all_models: Vec<ModelConfig> = session
        .config
        .orchestrator
        .models
        .iter()
        .filter(|model| model.enabled)
        .cloned()
        .collect();
    if all_models.is_empty() {
        writeln!(
            out,
            "  \x1b[33m└ no enabled models:\x1b[0m run /models to enable one"
        )?;
        return Ok(());
    }
    let surgeon_assignments = role_surgeon_models(&session.config, &mgr_primary);
    let displayed_surgeons = if session.config.orchestrator.routing_mode == AgentRoutingMode::Auto {
        format!("{} enabled", surgeon_assignments.len())
    } else {
        surgeon_assignments
            .first()
            .map(|(_, model)| model.name.clone())
            .unwrap_or_else(|| mgr_primary.name.clone())
    };
    let timeout = session.config.sandbox.subprocess_timeout_secs;
    let active_prompt = session
        .active_prompt
        .as_ref()
        .map(|prompt| prompt.content.clone());

    let mut board = OrchestratorBoard::new(&mgr_primary.name, &displayed_surgeons);
    board.mgr_state = "verifying mesh...".into();
    board.render(out)?;

    let mgr_model = match pick_working_model(&mgr_primary, &all_models, timeout, &mut io::sink())? {
        Ok(m) => {
            board.prompt_state = "✓ sent".into();
            board.mgr_model = short_label(&m.name, 12);
            board.mgr_state = "✓ mesh ready".into();
            board.render(out)?;
            m
        }
        Err(err) => {
            board.mgr_state = "✗ mesh failed".into();
            board.render(out)?;
            log_step_done(out, "manager", false, &format!("mesh failed: {err}"))?;
            return Ok(());
        }
    };
    if let Some(case) = session.active_case.as_mut() {
        for role in [
            Role::Manager,
            Role::LogSurgeon,
            Role::CodeSurgeon,
            Role::OsSurgeon,
        ] {
            set_role_ack(case, role, true);
        }
        let _ = session.vault.save(case);
    }

    let mut triage_context = String::new();
    let mut pending_tools = Vec::new();
    if session.active_case.is_some()
        && confirm_action(session, "orchestrated_triage", "manager", out)?
    {
        board.drawn = false;
        board.log_state = "⠋ scan".into();
        board.code_state = "⠋ scan".into();
        board.os_state = "⠋ scan".into();
        board.render(out)?;
        let (ctx, pending) = collect_case_triage_summary(session, prompt, out)?;
        triage_context = ctx;
        pending_tools = pending;
        board.drawn = false;
        board.log_state = "✓ done".into();
        board.code_state = "✓ done".into();
        board.os_state = "✓ done".into();
        board.render(out)?;
    }
    if let Some((watch_path, watch_summary)) = &session.watch_context {
        triage_context.push_str(&format!(
            "\n\nLive vigil watch patrol spool ({}):\n{}",
            watch_path.display(),
            wrap_untrusted_evidence(watch_summary)
        ));
    }

    let surgeon_user = if triage_context.is_empty() {
        format!("User request: {prompt}")
    } else {
        format!(
            "User request: {prompt}\n\nEvidence context:\n{}",
            wrap_untrusted_evidence(&triage_context)
        )
    };

    board.log_state = "⠋ analyze".into();
    board.code_state = "⠋ analyze".into();
    board.os_state = "⠋ analyze".into();
    board.render(out)?;

    let mut surgeon_analyses = Vec::new();
    let mut surgeon_failures = Vec::new();
    let mut seen_fingerprints: std::collections::HashMap<String, (String, usize)> =
        std::collections::HashMap::new();
    let all_done = Arc::new(AtomicBool::new(false));
    let count_role = |r: &str| surgeon_assignments.iter().filter(|(role, _)| *role == r).count();
    let log_rem = Arc::new(std::sync::atomic::AtomicUsize::new(count_role("log_surgeon")));
    let code_rem = Arc::new(std::sync::atomic::AtomicUsize::new(count_role("code_surgeon")));
    let os_rem = Arc::new(std::sync::atomic::AtomicUsize::new(count_role("os_surgeon")));
    let log_ok = Arc::new(AtomicBool::new(false));
    let code_ok = Arc::new(AtomicBool::new(false));
    let os_ok = Arc::new(AtomicBool::new(false));
    let parallel_results: Vec<_> = std::thread::scope(|scope| {
        let ticker = if io::stdout().is_terminal() {
            let mut anim_board = board.clone();
            let done_flag = Arc::clone(&all_done);
            let (lr, cr, or_) = (Arc::clone(&log_rem), Arc::clone(&code_rem), Arc::clone(&os_rem));
            let (lo, co, oo) = (Arc::clone(&log_ok), Arc::clone(&code_ok), Arc::clone(&os_ok));
            Some(scope.spawn(move || {
                let mut idx = 1usize;
                let mut stdout = io::stdout();
                while !done_flag.load(Ordering::Relaxed) {
                    let frame = SPINNER_FRAMES[idx % SPINNER_FRAMES.len()];
                    let label = |rem: usize, any_ok: bool| {
                        if rem > 0 {
                            format!("{frame} analyze")
                        } else if any_ok {
                            "✓ done".to_string()
                        } else {
                            "✗ err".to_string()
                        }
                    };
                    anim_board.log_state = label(lr.load(Ordering::Relaxed), lo.load(Ordering::Relaxed));
                    anim_board.code_state = label(cr.load(Ordering::Relaxed), co.load(Ordering::Relaxed));
                    anim_board.os_state = label(or_.load(Ordering::Relaxed), oo.load(Ordering::Relaxed));
                    let _ = anim_board.render(&mut stdout);
                    idx = idx.wrapping_add(1);
                    thread::sleep(Duration::from_millis(120));
                }
            }))
        } else {
            None
        };
        let handles: Vec<_> = surgeon_assignments
            .iter()
            .map(|(role, assigned_model)| {
                let role = *role;
                let assigned_model = assigned_model.clone();
                let surgeon_sys = role_surgeon_system_prompt(role, active_prompt.as_deref());
                let all_models_ref = &all_models;
                let surgeon_user_ref = &surgeon_user;
                let (rem_flag, ok_flag) = match role {
                    "log_surgeon" => (Arc::clone(&log_rem), Arc::clone(&log_ok)),
                    "code_surgeon" => (Arc::clone(&code_rem), Arc::clone(&code_ok)),
                    _ => (Arc::clone(&os_rem), Arc::clone(&os_ok)),
                };
                scope.spawn(move || {
                    let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
                        chat_with_fallback(
                            &assigned_model,
                            all_models_ref,
                            &surgeon_sys,
                            surgeon_user_ref,
                            timeout,
                            &mut io::sink(),
                        )
                    }))
                    .unwrap_or_else(|_| Err(io::Error::other("surgeon worker panicked")))
                    .and_then(|res| res.map_err(io::Error::other));
                    if outcome.is_ok() {
                        ok_flag.store(true, Ordering::Relaxed);
                    }
                    rem_flag.fetch_sub(1, Ordering::Relaxed);
                    (role, assigned_model, outcome)
                })
            })
            .collect();
        let results: Vec<_> = handles
            .into_iter()
            .map(|h| h.join().expect("surgeon thread join"))
            .collect();
        all_done.store(true, Ordering::Relaxed);
        if let Some(t) = ticker {
            let _ = t.join();
        }
        results
    });

    for (role, assigned_model, response) in parallel_results {
        match response {
            Ok((used_model, result)) => {
                session.session_tokens = session.session_tokens.saturating_add(result.total_tokens);
                let trimmed = result.reply.trim();
                let fp = crate::core::evidence::sha256_bytes(trimmed.as_bytes());
                if let Some((first_role, count)) = seen_fingerprints.get_mut(&fp) {
                    *count += 1;
                    surgeon_analyses.push(format!(
                        "### {} — {} ({})\n[duplicate output matching {} (x{}) skipped]",
                        role, used_model.name, assigned_model.name, first_role, count
                    ));
                } else {
                    seen_fingerprints.insert(fp, (role.to_string(), 1));
                    surgeon_analyses.push(format!(
                        "### {} — {} ({})\n{}",
                        role, used_model.name, assigned_model.name, trimmed
                    ));
                }
                set_surgeon_board_state(&mut board, role, "✓ ok");
            }
            Err(error) => {
                surgeon_failures.push(format!("{} ({}): {error}", role, assigned_model.name));
                set_surgeon_board_state(&mut board, role, "✗ err");
            }
        }
        board.render(out)?;
    }
    if surgeon_analyses.is_empty() {
        board.log_state = "✗ failed".into();
        board.code_state = "✗ failed".into();
        board.os_state = "✗ failed".into();
        board.render(out)?;
        for failure in surgeon_failures {
            log_step_done(out, "surgeons", false, &failure)?;
        }
        return Ok(());
    }

    board.mgr_state = "⠋ synthesizing".into();
    board.render(out)?;
    let mgr_sys = manager_system_prompt(active_prompt.as_deref());
    let mut mgr_user = format!(
        "Operator prompt: {prompt}\n\nSurgeon analyses:\n{}",
        surgeon_analyses.join("\n\n")
    );
    if !surgeon_failures.is_empty() {
        mgr_user.push_str("\n\nSurgeon analyses that failed:\n");
        mgr_user.push_str(&surgeon_failures.join("\n"));
    }

    let manager_response = run_model_request_with_spinner(
        "manager",
        &format!("synthesizing via '{}'...", mgr_model.name),
        out,
        || {
            chat_with_fallback(
                &mgr_model,
                &all_models,
                &mgr_sys,
                &mgr_user,
                timeout,
                &mut io::sink(),
            )
        },
    )?;
    match manager_response {
        Ok((used_mgr, res)) => {
            session.session_tokens = session.session_tokens.saturating_add(res.total_tokens);
            board.mgr_model = short_label(&used_mgr.name, 12);
            board.mgr_state = format!("✓ +{} tok", res.total_tokens);
            board.render(out)?;
            writeln!(out, "\n{}\n", res.reply.trim())?;
            writeln!(
                out,
                "  \x1b[90m+{} manager tokens (in: {}, out: {})\x1b[0m",
                res.total_tokens, res.prompt_tokens, res.completion_tokens
            )?;
            if let Some(web_notes) = super::web_lookup::collect_web_notes(&res.reply, out) {
                let web_prompt = format!(
                    "Operator prompt: {prompt}\n\nPrevious synthesis:\n{}\n\nOpen-web reference points (summarize relevant points concisely for the operator):\n{}",
                    res.reply.trim(),
                    wrap_untrusted_evidence(&web_notes)
                );
                if let Ok(Ok((web_mgr, web_res))) = run_model_request_with_spinner(
                    "web",
                    &format!("summarizing open-web notes via '{}'...", mgr_model.name),
                    out,
                    || {
                        chat_with_fallback(
                            &mgr_model,
                            &all_models,
                            &mgr_sys,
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
                        "  \x1b[90m+{} manager tokens via '{}' (in: {}, out: {})\x1b[0m",
                        web_res.total_tokens,
                        web_mgr.name,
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
                let installed = resolve_pending_tools(&pending_tools, &mut allow_all);
                session.allow_all = allow_all;
                if allow_all {
                    session.mode = crate::core::case_state::ExecutionMode::Auto;
                }
                pending_tools.clear();
                if !installed {
                    break;
                }
                let updated_status =
                    crate::tools::capability::CapabilitiesReport::detect(&session.config)
                        .format_status_summary();
                let (updated_ctx, extra_pending) =
                    collect_case_triage_summary(session, prompt, &mut io::sink())?;
                pending_tools = extra_pending;
                let retry_user = format!(
                    "Operator prompt: {prompt}\n\n{updated_status}\nIf still stuck and another catalog tool is [MISSING], emit NEED_TOOL: <tool>.\n\nUpdated evidence after installing missing tools:\n{}",
                    wrap_untrusted_evidence(&updated_ctx)
                );
                let retry_response = run_model_request_with_spinner(
                    "manager",
                    &format!("follow-up via '{}'...", mgr_model.name),
                    out,
                    || {
                        chat_with_fallback(
                            &mgr_model,
                            &all_models,
                            &mgr_sys,
                            &retry_user,
                            timeout,
                            &mut io::sink(),
                        )
                    },
                )?;
                match retry_response {
                    Ok((retry_mgr, retry_res)) => {
                        session.session_tokens = session
                            .session_tokens
                            .saturating_add(retry_res.total_tokens);
                        log_step_done(
                            out,
                            "manager",
                            true,
                            &format!(
                                "follow-up done via '{}' (+{} tokens)",
                                retry_mgr.name, retry_res.total_tokens
                            ),
                        )?;
                        writeln!(out, "\n{}\n", retry_res.reply.trim())?;
                        writeln!(
                            out,
                            "  \x1b[90m+{} manager tokens (in: {}, out: {})\x1b[0m",
                            retry_res.total_tokens,
                            retry_res.prompt_tokens,
                            retry_res.completion_tokens
                        )?;
                        last_reply = retry_res.reply;
                    }
                    Err(err) => {
                        log_step_done(
                            out,
                            "manager",
                            false,
                            &format!("follow-up LLM error: {err}"),
                        )?;
                        break;
                    }
                }
            }
            let mut script_ctx = last_reply.clone();
            for _sround in 0..3 {
                let Some(script) =
                    super::evidence_inspector::extract_python_script_from_reply(&script_ctx)
                else {
                    break;
                };
                let Some(script_out) =
                    super::evidence_inspector::run_operator_approved_script(&script, 16_384, out)
                else {
                    break;
                };
                let verify_user = format!(
                    "Operator prompt: {prompt}\n\nPrevious synthesis:\n{}\n\nOutput from operator-approved read-only Python script:\n{}",
                    script_ctx.trim(),
                    wrap_untrusted_evidence(&script_out)
                );
                let Ok(Ok((v_mgr, v_res))) = run_model_request_with_spinner(
                    "manager",
                    &format!("verifying script output via '{}'...", mgr_model.name),
                    out,
                    || {
                        chat_with_fallback(
                            &mgr_model,
                            &all_models,
                            &mgr_sys,
                            &verify_user,
                            timeout,
                            &mut io::sink(),
                        )
                    },
                ) else {
                    break;
                };
                session.session_tokens =
                    session.session_tokens.saturating_add(v_res.total_tokens);
                log_step_done(
                    out,
                    "manager",
                    true,
                    &format!(
                        "script verified via '{}' (+{} tokens)",
                        v_mgr.name, v_res.total_tokens
                    ),
                )?;
                writeln!(out, "\n{}\n", v_res.reply.trim())?;
                writeln!(
                    out,
                    "  \x1b[90m+{} manager tokens (in: {}, out: {})\x1b[0m",
                    v_res.total_tokens, v_res.prompt_tokens, v_res.completion_tokens
                )?;
                script_ctx = v_res.reply;
            }
        }
        Err(err) => {
            board.mgr_state = "✗ error".into();
            board.render(out)?;
            log_step_done(out, "manager", false, &format!("LLM error: {err}"))?;
        }
    }

    for failure in &surgeon_failures {
        log_step_done(out, "surgeons", false, failure)?;
    }

    Ok(())
}

#[cfg(test)]
#[path = "orchestrator_tests.rs"]
mod tests;
