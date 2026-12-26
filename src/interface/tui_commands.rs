use std::io::{self, Write};
use std::path::PathBuf;

use crate::agents::llm_client::verify_model_mesh;
use crate::agents::manager::{fetch_delta_findings, run_triage_for_role, synthesize_and_export};
use crate::core::case_state::{CasePhase, ExecutionMode, Role, RoleStatus};
use crate::core::init_case::{InitCaseOptions, init_case};
use crate::core::state_machine::advance_phase;
use crate::tools::capability::CapabilitiesReport;
use crate::tools::timeline::TimelineFormat;

use super::prompt_library;
use super::tui::{
    ShellSession, confirm_action, expand_home_path, log_agent_event, parse_init_case_arguments,
    print_header,
};
use super::tui_models;
use super::ui_widgets::select_menu;

pub(super) const SLASH_COMMANDS: &[(&str, &str)] = &[
    ("/help", "Show available slash commands"),
    ("/mcp", "Show MCP server JSON config for clients"),
    ("/config", "Show config path and API/Ollama models"),
    (
        "/add-model",
        "Register a new API, OpenRouter free, or Ollama model",
    ),
    (
        "/free-models",
        "Auto-detect live free OpenRouter models and switch",
    ),
    ("/capabilities", "Detect yara, fls, icat, and vol in PATH"),
    (
        "/install-tool <pkg|git_url>",
        "Install approved package or git repo CLI tool",
    ),
    (
        "/web <query|https_url>",
        "Search open web or summarize URL (in-memory)",
    ),
    (
        "/mesh-test",
        "Handshake all models in [[orchestrator.models]]",
    ),
    (
        "/cd <dir>",
        "Change working directory (supports Windows paths)",
    ),
    ("/ls [dir]", "List files and folders (read-only)"),
    (
        "/init-case [id] <path>",
        "Initialize case from archive, file, or folder",
    ),
    (
        "/advance <triage|deep_dive|synthesis>",
        "Advance active case phase (Manager)",
    ),
    (
        "/triage <log_surgeon|code_surgeon|os_surgeon>",
        "Run native triage scan for a surgeon",
    ),
    ("/delta", "Fetch unseen findings and mark delivered"),
    ("/export <json|csv>", "Export sorted UTC timeline"),
    ("/mode <auto|manual>", "Switch execution mode"),
    ("/model <name>", "Switch active model (single mode)"),
    ("/models", "Enable or disable configured models"),
    (
        "/prompt [list|off]",
        "List prompt tags (use /<name> <task>)",
    ),
    (
        "/orchestrator <on|off>",
        "Toggle multi-agent Orchestrator mode",
    ),
    ("/clear", "Clear terminal screen and redraw header"),
    ("/exit", "Exit interactive shell"),
];

fn apply_prompt<W: Write>(session: &mut ShellSession, name: &str, out: &mut W) -> io::Result<()> {
    match prompt_library::load_tui_prompt(name) {
        Ok(prompt) => {
            let name = prompt.name.clone();
            session.active_prompt = Some(prompt);
            log_agent_event(out, "manager", &format!("investigation prompt -> {name}"))?;
        }
        Err(error) => writeln!(out, "  \x1b[31mprompt load error:\x1b[0m {error}")?,
    }
    Ok(())
}

fn handle_prompt_command<W: Write>(
    session: &mut ShellSession,
    args: &[&str],
    out: &mut W,
) -> io::Result<()> {
    match args {
        [] | ["list"] => {
            let prompts = match prompt_library::list_tui_prompts() {
                Ok(prompts) => prompts,
                Err(error) => {
                    writeln!(out, "  \x1b[31mprompt list error:\x1b[0m {error}")?;
                    return Ok(());
                }
            };
            writeln!(out, "  Available prompt tags:")?;
            for p in prompts {
                let active = if session.active_prompt.as_ref().is_some_and(|s| s.name == p.name) { " \x1b[32m(active)\x1b[0m" } else { "" };
                writeln!(out, "    \x1b[36m/{}\x1b[0m — {}{active}", p.name, p.description)?;
            }
            if let Some(dir) = prompt_library::custom_prompt_directory() {
                writeln!(out, "  Custom .md prompts: {}", dir.display())?;
            }
            writeln!(out, "  Usage: /<name> <instruction> @<file>  (or /prompt off to clear)")?;
        }
        ["use"] => {
            let prompts = match prompt_library::list_tui_prompts() {
                Ok(prompts) => prompts,
                Err(error) => {
                    writeln!(out, "  \x1b[31mprompt list error:\x1b[0m {error}")?;
                    return Ok(());
                }
            };
            let mut options: Vec<String> = prompts
                .iter()
                .map(|p| {
                    let active = if session.active_prompt.as_ref().is_some_and(|s| s.name == p.name) { " (active)" } else { "" };
                    format!("/{} — {}{active}", p.name, p.description)
                })
                .collect();
            let off_idx = options.len();
            options.push("off (disable active prompt)".to_string());
            let labels: Vec<&str> = options.iter().map(String::as_str).collect();
            match select_menu("Select Prompt Tag", &labels, out)? {
                Some(idx) if idx == off_idx => {
                    session.active_prompt = None;
                    log_agent_event(out, "manager", "additional investigation prompt -> off")?;
                }
                Some(idx) => apply_prompt(session, &prompts[idx].name, out)?,
                None => writeln!(out, "  \x1b[33mprompt selection cancelled\x1b[0m")?,
            }
        }
        ["use", name] => apply_prompt(session, name, out)?,
        ["off"] => {
            session.active_prompt = None;
            log_agent_event(out, "manager", "additional investigation prompt -> off")?;
        }
        _ => writeln!(out, "  \x1b[33musage:\x1b[0m /prompt [list|off]  or  /<name> <instruction> @<file>")?,
    }
    Ok(())
}

pub(super) fn print_slash_menu<W: Write>(out: &mut W) -> io::Result<()> {
    writeln!(out)?;
    for (cmd, desc) in SLASH_COMMANDS {
        writeln!(out, "  \x1b[36m{cmd:<42}\x1b[0m \x1b[90m{desc}\x1b[0m")?;
    }
    writeln!(out)?;
    Ok(())
}

pub(super) fn handle_slash_command<W: Write>(
    session: &mut ShellSession,
    input: &str,
    out: &mut W,
) -> io::Result<bool> {
    let parts: Vec<&str> = input.split_whitespace().collect();
    match parts.first().copied().unwrap_or("") {
        "/exit" | "/quit" => return Ok(false),
        "/help" => print_slash_menu(out)?,
        "/prompt" => handle_prompt_command(session, &parts[1..], out)?,
        "/mcp" => {
            let mcp_json = serde_json::json!({
                "mcpServers": {
                    "vigil-wsl": {
                        "command": "wsl.exe",
                        "args": ["-e", "vigil", "mcp-server"]
                    },
                    "vigil-native": {
                        "command": "vigil",
                        "args": ["mcp-server"]
                    }
                }
            });
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&mcp_json).unwrap_or_default()
            )?;
        }
        "/config" => {
            let cfg_path = tui_models::default_config_path_display();
            writeln!(out, "  config_path: {cfg_path}")?;
            writeln!(
                out,
                "  models ({}):",
                session.config.orchestrator.models.len()
            )?;
            for m in &session.config.orchestrator.models {
                let key_display = m
                    .api_key_env
                    .as_deref()
                    .map(|k| {
                        let is_env_name = !k.is_empty()
                            && k.bytes()
                                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
                        if is_env_name { k } else { "<REDACTED>" }
                    })
                    .unwrap_or("none");
                writeln!(
                    out,
                    "    - {} ({:?} / {}) endpoint={} key_env={key_display}",
                    m.name,
                    m.provider,
                    m.model,
                    m.endpoint.as_deref().unwrap_or("default"),
                )?;
            }
        }
        "/add-model" => tui_models::handle_add_model(session, out)?,
        "/models" => tui_models::handle_model_activation(session, out)?,
        "/free-models" => tui_models::handle_free_models(session, out)?,
        "/clear" => {
            write!(out, "\x1b[2J\x1b[H")?;
            print_header(session, out)?;
        }
        "/capabilities" => {
            let caps = CapabilitiesReport::detect(&session.config);
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&caps).unwrap_or_default()
            )?;
        }
        "/install-tool" => {
            let Some(target) = parts.get(1).copied() else {
                writeln!(out, "  \x1b[33musage:\x1b[0m /install-tool <pkg|https://git-url>")?;
                return Ok(true);
            };
            if !confirm_action(session, &format!("install_tool {target}"), "operator", out)? {
                return Ok(true);
            }
            match super::evidence_inspector::install_operator_target(target) {
                Ok(msg) => log_agent_event(out, "sys", &msg)?,
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
            }
        }
        "/web" => {
            let query = input.strip_prefix("/web").unwrap_or("").trim();
            if query.is_empty() {
                writeln!(out, "  \x1b[33musage:\x1b[0m /web <query|https://url>")?;
                return Ok(true);
            }
            match super::web_lookup::run_web_query_or_url(query) {
                Ok((action, summary)) => {
                    log_agent_event(out, "web", &action)?;
                    writeln!(out, "{summary}")?;
                }
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
            }
        }
        "/mesh-test" => {
            let report = verify_model_mesh(&session.config, session.active_case.as_mut());
            if let Some(case) = &session.active_case {
                let _ = session.vault.save(case);
            }
            writeln!(
                out,
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_default()
            )?;
        }
        "/mode" => match parts.get(1).copied() {
            Some("auto") => {
                session.mode = ExecutionMode::Auto;
                session.allow_all = true;
                log_agent_event(out, "manager", "mode -> auto (allow_all=true)")?;
            }
            Some("manual") => {
                session.mode = ExecutionMode::Manual;
                session.allow_all = false;
                log_agent_event(out, "manager", "mode -> manual (confirmations enabled)")?;
            }
            _ => {
                if let Some(choice) = select_menu(
                    "Select Execution Mode",
                    &[
                        "auto (run without asking)",
                        "manual (confirm before actions)",
                    ],
                    out,
                )? {
                    session.mode = if choice == 0 {
                        ExecutionMode::Auto
                    } else {
                        ExecutionMode::Manual
                    };
                    session.allow_all = choice == 0;
                    log_agent_event(out, "manager", &format!("mode -> {:?}", session.mode))?;
                }
            }
        },
        "/model" => tui_models::handle_model_command(session, parts.get(1).copied(), out)?,
        "/orchestrator" => {
            let enable = match parts.get(1).copied() {
                Some("on") => Some(true),
                Some("off") => Some(false),
                None => match select_menu(
                    "Orchestrator Mode",
                    &["on  (manager + surgeons)", "off (single model)"],
                    out,
                )? {
                    Some(0) => Some(true),
                    Some(1) => Some(false),
                    _ => None,
                },
                _ => {
                    writeln!(out, "  \x1b[33musage:\x1b[0m /orchestrator <on|off>")?;
                    None
                }
            };
            if let Some(on) = enable {
                if on {
                    if session.config.orchestrator.manager_model.is_none()
                        && let Some(first) = session
                            .config
                            .orchestrator
                            .models
                            .iter()
                            .find(|model| model.enabled)
                    {
                        session.config.orchestrator.manager_model = Some(first.name.clone());
                        session.config.orchestrator.surgeon_model = session
                            .config
                            .orchestrator
                            .models
                            .iter()
                            .filter(|model| model.enabled)
                            .nth(1)
                            .or(Some(first))
                            .map(|m| m.name.clone());
                    }
                    if session.config.orchestrator.manager_model.is_none() {
                        writeln!(
                            out,
                            "  \x1b[31merror:\x1b[0m no models configured; run /add-model or /free-models first"
                        )?;
                    } else {
                        session.orchestrator_enabled = true;
                        log_agent_event(out, "manager", "orchestrator mode -> ON")?;
                    }
                } else {
                    session.orchestrator_enabled = false;
                    log_agent_event(out, "manager", "orchestrator mode -> OFF (single model)")?;
                }
            }
        }
        "/cd" => {
            let target = if parts.len() >= 2 {
                let raw = parts[1..].join(" ");
                expand_home_path(&raw)
            } else {
                dirs::home_dir().unwrap_or_else(|| PathBuf::from("."))
            };
            match std::env::set_current_dir(&target) {
                Ok(()) => {
                    let cwd = std::env::current_dir()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|_| target.display().to_string());
                    writeln!(out, "  \x1b[90m└\x1b[0m cwd -> {cwd}")?;
                }
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err} ({})", target.display())?,
            }
        }
        "/ls" => {
            let target = if parts.len() >= 2 {
                let raw = parts[1..].join(" ");
                expand_home_path(&raw)
            } else {
                std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
            };
            match std::fs::read_dir(&target) {
                Ok(entries) => {
                    let mut items: Vec<(bool, String)> = entries
                        .flatten()
                        .map(|e| {
                            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                            let name = e.file_name().to_string_lossy().into_owned();
                            (is_dir, name)
                        })
                        .collect();
                    items.sort_by(|a, b| {
                        (!a.0, a.1.to_lowercase()).cmp(&(!b.0, b.1.to_lowercase()))
                    });
                    writeln!(out, "  \x1b[90m{}\x1b[0m", target.display())?;
                    if items.is_empty() {
                        writeln!(out, "    \x1b[90m(empty)\x1b[0m")?;
                    } else {
                        for (is_dir, name) in items {
                            if is_dir {
                                writeln!(out, "    \x1b[36m[dir] \x1b[0m {name}")?;
                            } else {
                                writeln!(out, "    \x1b[90m[file]\x1b[0m {name}")?;
                            }
                        }
                    }
                }
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err} ({})", target.display())?,
            }
        }
        "/init-case" => {
            let args = input.strip_prefix("/init-case").unwrap_or("").trim();
            let Some((case_id, expanded)) = parse_init_case_arguments(args) else {
                writeln!(
                    out,
                    "  \x1b[33musage:\x1b[0m /init-case <path>  or  /init-case <case_id> <path>"
                )?;
                return Ok(true);
            };
            let opts = InitCaseOptions {
                max_calls: session.config.orchestrator.tool_budget.max_calls,
                extraction_limits: session.config.extraction_limits().unwrap_or_default(),
            };
            match init_case(&session.vault, &case_id, &expanded, session.mode, opts) {
                Ok(state) => {
                    log_agent_event(
                        out,
                        "manager",
                        &format!(
                            "loaded '{}' as case '{}' ({:?})",
                            expanded.display(),
                            state.case_id,
                            state.current_phase
                        ),
                    )?;
                    session.active_case = Some(state);
                }
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
            }
        }
        "/advance" => {
            let Some(case) = session.active_case.as_mut() else {
                writeln!(
                    out,
                    "  \x1b[31merror:\x1b[0m no active case; run /init-case or mention a file path in chat"
                )?;
                return Ok(true);
            };
            let next = match parts.get(1).copied() {
                Some("triage") => CasePhase::Triage,
                Some("deep_dive") => CasePhase::DeepDive,
                Some("synthesis") => {
                    case.role_status.manager.status = RoleStatus::Completed;
                    CasePhase::Synthesis
                }
                None => {
                    match select_menu("Advance Phase", &["triage", "deep_dive", "synthesis"], out)?
                    {
                        Some(0) => CasePhase::Triage,
                        Some(1) => CasePhase::DeepDive,
                        Some(2) => {
                            case.role_status.manager.status = RoleStatus::Completed;
                            CasePhase::Synthesis
                        }
                        _ => {
                            writeln!(out, "  \x1b[33m└ cancelled\x1b[0m")?;
                            return Ok(true);
                        }
                    }
                }
                _ => {
                    writeln!(
                        out,
                        "  \x1b[33musage:\x1b[0m /advance <triage|deep_dive|synthesis>"
                    )?;
                    return Ok(true);
                }
            };
            if !confirm_action(session, "advance_phase", "manager", out)? {
                return Ok(true);
            }
            let Some(case) = session.active_case.as_mut() else {
                return Ok(true);
            };
            match advance_phase(case, next, Role::Manager) {
                Ok(()) => {
                    let _ = session.vault.save(case);
                    log_agent_event(
                        out,
                        "manager",
                        &format!("advanced phase -> {:?}", case.current_phase),
                    )?;
                }
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
            }
        }
        "/triage" => {
            let roles: Vec<(&str, Role)> = match parts.get(1).copied() {
                Some("log_surgeon") => vec![("log_surgeon", Role::LogSurgeon)],
                Some("code_surgeon") => vec![("code_surgeon", Role::CodeSurgeon)],
                Some("os_surgeon") => vec![("os_surgeon", Role::OsSurgeon)],
                None => match select_menu(
                    "Run Triage Scan",
                    &["all surgeons", "log_surgeon", "code_surgeon", "os_surgeon"],
                    out,
                )? {
                    Some(0) => vec![
                        ("log_surgeon", Role::LogSurgeon),
                        ("code_surgeon", Role::CodeSurgeon),
                        ("os_surgeon", Role::OsSurgeon),
                    ],
                    Some(1) => vec![("log_surgeon", Role::LogSurgeon)],
                    Some(2) => vec![("code_surgeon", Role::CodeSurgeon)],
                    Some(3) => vec![("os_surgeon", Role::OsSurgeon)],
                    _ => {
                        writeln!(out, "  \x1b[33m└ cancelled\x1b[0m")?;
                        return Ok(true);
                    }
                },
                _ => {
                    writeln!(
                        out,
                        "  \x1b[33musage:\x1b[0m /triage <log_surgeon|code_surgeon|os_surgeon>"
                    )?;
                    return Ok(true);
                }
            };
            if session.active_case.is_none() {
                writeln!(
                    out,
                    "  \x1b[31merror:\x1b[0m no active case; run /init-case or mention a file path in chat"
                )?;
                return Ok(true);
            }
            for (role_name, role) in roles {
                if !confirm_action(session, "run_triage_scan", role_name, out)? {
                    continue;
                }
                let Some(case) = session.active_case.as_mut() else {
                    break;
                };
                if case.current_phase == CasePhase::Init {
                    let _ = advance_phase(case, CasePhase::Triage, Role::Manager);
                }
                log_agent_event(out, role_name, "scanning assigned evidence scope...")?;
                match run_triage_for_role(&session.vault, case, role, None) {
                    Ok(res) => log_agent_event(
                        out,
                        role_name,
                        &format!(
                            "triage complete: {} added, {} duplicates skipped",
                            res.added_ids.len(),
                            res.duplicates_skipped
                        ),
                    )?,
                    Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
                }
            }
        }
        "/delta" => {
            if !confirm_action(session, "get_delta_findings", "manager", out)? {
                return Ok(true);
            }
            let Some(case) = session.active_case.as_mut() else {
                writeln!(out, "  \x1b[31merror:\x1b[0m no active case")?;
                return Ok(true);
            };
            log_agent_event(out, "manager", "fetching unseen delta findings...")?;
            match fetch_delta_findings(&session.vault, case, Role::Manager, 25) {
                Ok(page) => writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&page).unwrap_or_default()
                )?,
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
            }
        }
        "/export" => {
            let fmt = match parts.get(1).copied() {
                Some("csv") => TimelineFormat::Csv,
                Some("json") => TimelineFormat::Json,
                None => match select_menu("Export UTC Timeline Format", &["json", "csv"], out)? {
                    Some(0) => TimelineFormat::Json,
                    Some(1) => TimelineFormat::Csv,
                    _ => {
                        writeln!(out, "  \x1b[33m└ cancelled\x1b[0m")?;
                        return Ok(true);
                    }
                },
                _ => TimelineFormat::Json,
            };
            if !confirm_action(session, "export_utc_timeline", "manager", out)? {
                return Ok(true);
            }
            let Some(case) = session.active_case.as_mut() else {
                writeln!(out, "  \x1b[31merror:\x1b[0m no active case")?;
                return Ok(true);
            };
            log_agent_event(out, "manager", "exporting sorted UTC timeline...")?;
            match synthesize_and_export(&session.vault, case, fmt) {
                Ok(res) => writeln!(
                    out,
                    "{}",
                    serde_json::to_string_pretty(&res).unwrap_or_default()
                )?,
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
            }
        }
        other => writeln!(
            out,
            "  \x1b[31munknown command:\x1b[0m {other} (type /help)"
        )?,
    }
    Ok(true)
}
