use std::io::{self, Write};
use std::path::PathBuf;

use crate::agents::llm_client::{fetch_openrouter_free_models, verify_model_mesh};
use crate::agents::manager::{fetch_delta_findings, run_triage_for_role, synthesize_and_export};
use crate::core::case_state::{CasePhase, CaseState, ExecutionMode, Role, RoleStatus};
use crate::core::case_vault::CaseVault;
use crate::core::config::{AppConfig, EffortLevel, ModelConfig};
use crate::core::init_case::{InitCaseOptions, init_case};
use crate::core::state_machine::advance_phase;
use crate::tools::capability::CapabilitiesReport;
use crate::tools::timeline::TimelineFormat;

use super::orchestrator::{chat_with_fallback, run_orchestrated_prompt};
use super::raw_input::read_interactive_line;
use super::ui_widgets::{ModelPanelState, render_effort_slider, select_menu, select_model_panel};

const SLASH_COMMANDS: &[(&str, &str)] = &[
    ("/help", "Show available slash commands"),
    ("/mcp", "Show MCP server JSON config for clients"),
    ("/config", "Show config path and API/Ollama models"),
    ("/add-model", "Register a new API, OpenRouter free, or Ollama model"),
    ("/free-models", "Auto-detect live free OpenRouter models and switch"),
    ("/capabilities", "Detect yara, fls, icat, and vol in PATH"),
    ("/mesh-test", "Handshake all models in [[orchestrator.models]]"),
    ("/cd <dir>", "Change working directory (supports Windows paths)"),
    ("/ls [dir]", "List files and folders (read-only)"),
    ("/init-case [id] <path>", "Initialize case from archive, file, or folder"),
    ("/advance <triage|deep_dive|synthesis>", "Advance active case phase (Manager)"),
    ("/triage <log_surgeon|code_surgeon|os_surgeon>", "Run native triage scan for a surgeon"),
    ("/delta", "Fetch unseen findings and mark delivered"),
    ("/export <json|csv>", "Export sorted UTC timeline"),
    ("/mode <auto|manual>", "Switch execution mode"),
    ("/model <name>", "Switch active model (single mode)"),
    ("/orchestrator <on|off>", "Toggle multi-agent Orchestrator mode"),
    ("/clear", "Clear terminal screen and redraw header"),
    ("/exit", "Exit interactive shell"),
];

pub struct ShellSession {
    pub config: AppConfig,
    pub vault: CaseVault,
    pub active_case: Option<CaseState>,
    pub mode: ExecutionMode,
    pub allow_all: bool,
    pub active_model_index: usize,
    pub orchestrator_enabled: bool,
    pub session_tokens: u64,
}

impl ShellSession {
    pub fn new(config: AppConfig, vault: CaseVault, initial_case_id: Option<&str>) -> Self {
        let active_case = initial_case_id.and_then(|id| vault.load(id).ok());
        let mode = active_case
            .as_ref()
            .map(|c| c.execution_mode)
            .unwrap_or(config.orchestrator.default_mode);
        let allow_all = matches!(mode, ExecutionMode::Auto);
        Self {
            config,
            vault,
            active_case,
            mode,
            allow_all,
            active_model_index: 0,
            orchestrator_enabled: false,
            session_tokens: 0,
        }
    }

    pub fn active_model(&self) -> Option<&ModelConfig> {
        self.config.orchestrator.models.get(self.active_model_index)
    }

    pub fn format_status_bar(&self) -> String {
        let mode_str = match self.mode {
            ExecutionMode::Auto => "auto",
            ExecutionMode::Manual => "manual",
        };
        let (case_str, phase_str, budget_str) = match &self.active_case {
            Some(c) => (
                c.case_id.as_str(),
                phase_label(c.current_phase),
                format!(
                    "{}/{}",
                    c.tool_budget.max_calls.saturating_sub(c.tool_budget.used_calls),
                    c.tool_budget.max_calls
                ),
            ),
            None => ("no-case", "init", "0/0".to_string()),
        };

        let (model_str, ctx_window) = match self.active_model() {
            Some(m) => (m.name.as_str(), m.context_window),
            None => ("no-model", None),
        };

        let ctx_display = match ctx_window {
            Some(max) => {
                let pct = (self.session_tokens as f64 / max.max(1) as f64) * 100.0;
                let color = if pct >= 95.0 {
                    "\x1b[31m"
                } else if pct >= 80.0 {
                    "\x1b[33m"
                } else {
                    "\x1b[0m"
                };
                format!(
                    "{color}ctx {}/{} ({pct:.1}%)\x1b[0m",
                    format_tokens(self.session_tokens),
                    format_tokens(max)
                )
            }
            None => format!("ctx {} (limit unset)", format_tokens(self.session_tokens)),
        };

        let route_str = if self.orchestrator_enabled {
            "\x1b[36morch\x1b[0m"
        } else {
            "\x1b[90msingle\x1b[0m"
        };
        format!(
            "\x1b[33m{mode_str}\x1b[0m · {route_str} · {case_str} ({phase_str}) · budget {budget_str} · \x1b[36m{model_str}\x1b[0m · {ctx_display}"
        )
    }
}

pub fn run_interactive_shell(
    config: AppConfig,
    vault: CaseVault,
    initial_case_id: Option<&str>,
) -> io::Result<()> {
    let mut session = ShellSession::new(config, vault, initial_case_id);
    let mut stdout = io::stdout();

    print_header(&session, &mut stdout)?;

    let mut history: Vec<String> = Vec::new();
    loop {
        writeln!(stdout, "\x1b[90m{}\x1b[0m", super::raw_input::divider_line())?;
        let Some(line) = read_interactive_line(SLASH_COMMANDS, &history, &mut stdout)? else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if history.last().map(String::as_str) != Some(trimmed) {
            history.push(trimmed.to_string());
        }

        if trimmed == "/" {
            print_slash_menu(&mut stdout)?;
            continue;
        }

        if trimmed.starts_with('/') {
            if !handle_slash_command(&mut session, trimmed, &mut stdout)? {
                break;
            }
        } else if let Some((prefix, slash_cmd)) = split_inline_slash_command(trimmed) {
            if !prefix.is_empty() && session.active_case.is_none() {
                auto_attach_case_from_prompt(&mut session, prefix, &mut stdout)?;
            }
            if slash_cmd.starts_with("/init-case") && session.active_case.is_some() {
                let prompt_only = slash_cmd
                    .strip_prefix("/init-case")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(trimmed);
                handle_prompt(&mut session, prompt_only, &mut stdout)?;
            } else if !handle_slash_command(&mut session, slash_cmd, &mut stdout)? {
                break;
            }
        } else {
            handle_prompt(&mut session, trimmed, &mut stdout)?;
        }

        writeln!(stdout, "  {}", session.format_status_bar())?;
    }

    Ok(())
}

fn print_header<W: Write>(session: &ShellSession, out: &mut W) -> io::Result<()> {
    let model_line = match session.active_model() {
        Some(m) => {
            let eff = render_effort_slider(m.effort.unwrap_or_default()).1;
            format!("{} ({}) · {eff}", m.name, m.model)
        }
        None => "MCP / No local model configured".to_string(),
    };
    let cwd = std::env::current_dir()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "~".to_string());

    writeln!(out)?;
    writeln!(
        out,
        "  \x1b[38;5;39m  ▄███▄  \x1b[0m  \x1b[1;38;5;45mvigil\x1b[0m \x1b[90mv{}\x1b[0m",
        env!("CARGO_PKG_VERSION")
    )?;
    writeln!(
        out,
        "  \x1b[38;5;38m █▀\x1b[38;5;51m•●•\x1b[38;5;43m▀█ \x1b[0m  \x1b[90m{model_line}\x1b[0m"
    )?;
    writeln!(
        out,
        "  \x1b[38;5;32m █ \x1b[38;5;45m▀▄▀\x1b[38;5;37m █ \x1b[0m  \x1b[90m{cwd}\x1b[0m"
    )?;
    writeln!(
        out,
        "  \x1b[38;5;26m  ▀███▀  \x1b[0m  \x1b[90m`/` menu · `↑/↓` history · `esc` clear · `ctrl+c` exit\x1b[0m"
    )?;
    writeln!(out)?;
    writeln!(out, "  {}", session.format_status_bar())?;
    Ok(())
}

fn print_slash_menu<W: Write>(out: &mut W) -> io::Result<()> {
    writeln!(out)?;
    for (cmd, desc) in SLASH_COMMANDS {
        writeln!(out, "  \x1b[36m{cmd:<42}\x1b[0m \x1b[90m{desc}\x1b[0m")?;
    }
    writeln!(out)?;
    Ok(())
}

fn handle_slash_command<W: Write>(
    session: &mut ShellSession,
    input: &str,
    out: &mut W,
) -> io::Result<bool> {
    let parts: Vec<&str> = input.split_whitespace().collect();
    match parts.first().copied().unwrap_or("") {
        "/exit" | "/quit" => return Ok(false),
        "/help" => print_slash_menu(out)?,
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
            writeln!(out, "{}", serde_json::to_string_pretty(&mcp_json).unwrap_or_default())?;
        }
        "/config" => {
            let cfg_path = default_config_path_display();
            writeln!(out, "  config_path: {cfg_path}")?;
            writeln!(out, "  models ({}):", session.config.orchestrator.models.len())?;
            for m in &session.config.orchestrator.models {
                writeln!(
                    out,
                    "    - {} ({:?} / {}) endpoint={} key_env={}",
                    m.name,
                    m.provider,
                    m.model,
                    m.endpoint.as_deref().unwrap_or("default"),
                    m.api_key_env.as_deref().unwrap_or("none")
                )?;
            }
        }
        "/add-model" => handle_add_model(session, out)?,
        "/free-models" => handle_free_models(session, out)?,
        "/clear" => {
            write!(out, "\x1b[2J\x1b[H")?;
            print_header(session, out)?;
        }
        "/capabilities" => {
            let caps = CapabilitiesReport::detect(&session.config);
            writeln!(out, "{}", serde_json::to_string_pretty(&caps).unwrap_or_default())?;
        }
        "/mesh-test" => {
            let report = verify_model_mesh(&session.config, session.active_case.as_mut());
            if let Some(case) = &session.active_case {
                let _ = session.vault.save(case);
            }
            writeln!(out, "{}", serde_json::to_string_pretty(&report).unwrap_or_default())?;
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
                    &["auto (run without asking)", "manual (confirm before actions)"],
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
        "/model" => match parts.get(1).copied() {
            Some(name) => {
                if let Some(idx) = session
                    .config
                    .orchestrator
                    .models
                    .iter()
                    .position(|m| m.name == name)
                {
                    session.active_model_index = idx;
                    session.orchestrator_enabled = false;
                    writeln!(out, "  \x1b[90m└\x1b[0m switched to '{name}' (single mode)")?;
                } else {
                    writeln!(out, "  \x1b[31m└ error:\x1b[0m model '{name}' not found in config.toml")?;
                }
            }
            None => handle_model_panel(session, out)?,
        },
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
                        && let Some(first) = session.config.orchestrator.models.first()
                    {
                        session.config.orchestrator.manager_model = Some(first.name.clone());
                        session.config.orchestrator.surgeon_model = session
                            .config
                            .orchestrator
                            .models
                            .get(1)
                            .or(Some(first))
                            .map(|m| m.name.clone());
                    }
                    if session.config.orchestrator.manager_model.is_none() {
                        writeln!(out, "  \x1b[31merror:\x1b[0m no models configured; run /add-model or /free-models first")?;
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
                    items.sort_by(|a, b| (!a.0, a.1.to_lowercase()).cmp(&(!b.0, b.1.to_lowercase())));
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
            let (case_id, expanded) = if parts.len() >= 3 {
                let raw = parts[2..].join(" ");
                let cleaned = raw.trim().trim_matches('"').trim_matches('\'');
                (parts[1].to_string(), expand_home_path(cleaned))
            } else if parts.len() == 2 {
                let cleaned = parts[1].trim().trim_matches('"').trim_matches('\'');
                let p = expand_home_path(cleaned);
                (auto_case_id_for_path(&p), p)
            } else {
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
                        &format!("loaded '{}' as case '{}' ({:?})", expanded.display(), state.case_id, state.current_phase),
                    )?;
                    session.active_case = Some(state);
                }
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
            }
        }
        "/advance" => {
            let Some(case) = session.active_case.as_mut() else {
                writeln!(out, "  \x1b[31merror:\x1b[0m no active case; run /init-case or mention a file path in chat")?;
                return Ok(true);
            };
            let next = match parts.get(1).copied() {
                Some("triage") => CasePhase::Triage,
                Some("deep_dive") => CasePhase::DeepDive,
                Some("synthesis") => {
                    case.role_status.manager.status = RoleStatus::Completed;
                    CasePhase::Synthesis
                }
                None => match select_menu("Advance Phase", &["triage", "deep_dive", "synthesis"], out)? {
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
                },
                _ => {
                    writeln!(out, "  \x1b[33musage:\x1b[0m /advance <triage|deep_dive|synthesis>")?;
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
                    log_agent_event(out, "manager", &format!("advanced phase -> {:?}", case.current_phase))?;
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
                    writeln!(out, "  \x1b[33musage:\x1b[0m /triage <log_surgeon|code_surgeon|os_surgeon>")?;
                    return Ok(true);
                }
            };
            if session.active_case.is_none() {
                writeln!(out, "  \x1b[31merror:\x1b[0m no active case; run /init-case or mention a file path in chat")?;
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
                Ok(page) => writeln!(out, "{}", serde_json::to_string_pretty(&page).unwrap_or_default())?,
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
                Ok(res) => writeln!(out, "{}", serde_json::to_string_pretty(&res).unwrap_or_default())?,
                Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
            }
        }
        other => writeln!(out, "  \x1b[31munknown command:\x1b[0m {other} (type /help)")?,
    }
    Ok(true)
}

fn handle_prompt<W: Write>(session: &mut ShellSession, prompt: &str, out: &mut W) -> io::Result<()> {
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
                .map(|f| format!("- [{}] ({:?}) {}: {}", f.finding_id, f.reported_by, f.category, f.summary))
                .collect();
            evidence_context = format!("\n\nCase findings ({}):\n{}", case.case_id, lines.join("\n"));
        }
        if let Some(entry) = case.evidence_manifest.first() {
            let extracted = session.vault.root().join(&case.case_id).join(&entry.extracted_dir);
            let budget = if evidence_context.is_empty() { 8192 } else { 4096 };
            let (preview, pending) = super::orchestrator::read_evidence_preview(&extracted, 6, budget);
            pending_tools = pending;
            extracted_dir = Some(extracted);
            source_display = entry.source_path.display().to_string();
            if let Some(text) = preview {
                evidence_context.push_str(&format!("\n\nEvidence preview ({source_display}):\n{text}"));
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
    let system_prompt = super::orchestrator::single_system_prompt(&role_context);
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
        || chat_with_fallback(&model, &all_models, &system_prompt, &full_prompt, timeout, &mut io::sink()),
    )? {
        Ok((used_model, res)) => {
            session.session_tokens = session.session_tokens.saturating_add(res.total_tokens);
            super::orchestrator::log_step_done(
                out,
                "think",
                true,
                &format!("done via '{}' (+{} tokens)", used_model.name, res.total_tokens),
            )?;
            writeln!(out, "\n{}\n", res.reply.trim())?;
            writeln!(
                out,
                "  \x1b[90m+{} tokens via '{}' (in: {}, out: {})\x1b[0m",
                res.total_tokens, used_model.name, res.prompt_tokens, res.completion_tokens
            )?;

            if !pending_tools.is_empty() {
                let mut allow_all = session.allow_all;
                let installed = super::orchestrator::resolve_pending_tools(&pending_tools, &mut allow_all);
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
                            || chat_with_fallback(&model, &all_models, &system_prompt, &retry_prompt, timeout, &mut io::sink()),
                        )? {
                            Ok((retry_model, retry_res)) => {
                                session.session_tokens = session.session_tokens.saturating_add(retry_res.total_tokens);
                                super::orchestrator::log_step_done(
                                    out,
                                    "think",
                                    true,
                                    &format!("follow-up done via '{}' (+{} tokens)", retry_model.name, retry_res.total_tokens),
                                )?;
                                writeln!(out, "\n{}\n", retry_res.reply.trim())?;
                                writeln!(
                                    out,
                                    "  \x1b[90m+{} tokens via '{}' (in: {}, out: {})\x1b[0m",
                                    retry_res.total_tokens, retry_model.name, retry_res.prompt_tokens, retry_res.completion_tokens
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
        Err(err) => super::orchestrator::log_step_done(out, "think", false, &format!("LLM error: {err}"))?,
    }
    Ok(())
}

pub(crate) fn log_agent_event<W: Write>(out: &mut W, role: &str, message: &str) -> io::Result<()> {
    let (tag, color) = super::orchestrator::role_tag(role);
    writeln!(out, "  {color}{tag:<5}\x1b[0m {message}")
}

fn split_inline_slash_command(input: &str) -> Option<(&str, &str)> {
    let mut offset = 0usize;
    for part in input.split_whitespace() {
        let start = input[offset..].find(part).map(|i| offset + i)?;
        offset = start + part.len();
        if part.starts_with('/')
            && SLASH_COMMANDS
                .iter()
                .any(|(cmd, _)| cmd.split_whitespace().next() == Some(part))
        {
            return Some((input[..start].trim(), input[start..].trim()));
        }
    }
    None
}

fn auto_attach_case_from_prompt<W: Write>(
    session: &mut ShellSession,
    prompt: &str,
    out: &mut W,
) -> io::Result<()> {
    let Some(path) = detect_existing_path(prompt) else {
        return Ok(());
    };
    let stem = path
        .file_stem()
        .or_else(|| path.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "case".to_string());
    let slug: String = stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '-' })
        .take(16)
        .collect();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() % 10000)
        .unwrap_or(0);
    let case_id = format!("AUTO-{}-{ts}", slug.trim_matches('-'));
    let opts = InitCaseOptions {
        max_calls: session.config.orchestrator.tool_budget.max_calls,
        extraction_limits: session.config.extraction_limits().unwrap_or_default(),
    };
    match init_case(&session.vault, &case_id, &path, session.mode, opts) {
        Ok(state) => {
            log_agent_event(
                out,
                "manager",
                &format!("auto-loaded '{}' as case '{}'", path.display(), state.case_id),
            )?;
            session.active_case = Some(state);
        }
        Err(err) => {
            writeln!(out, "  \x1b[33m└ auto-init skipped:\x1b[0m {err}")?;
        }
    }
    Ok(())
}

fn detect_existing_path(prompt: &str) -> Option<PathBuf> {
    let mut candidates = Vec::new();
    for quote in ['"', '\''] {
        let mut rest = prompt;
        while let Some(start) = rest.find(quote) {
            let after = &rest[start + 1..];
            if let Some(end) = after.find(quote) {
                candidates.push(after[..end].trim());
                rest = &after[end + 1..];
            } else {
                break;
            }
        }
    }
    for tok in prompt.split_whitespace() {
        let cleaned = tok
            .trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | ')' | '('))
            .trim_start_matches('@');
        if cleaned.contains('/') || cleaned.starts_with("~/") || cleaned.contains('\\') {
            candidates.push(cleaned);
        }
    }
    for cand in candidates {
        let p = crate::core::init_case::normalize_evidence_path(cand);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn auto_case_id_for_path(path: &std::path::Path) -> String {
    let stem = path
        .file_stem()
        .or_else(|| path.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "case".to_string());
    let slug: String = stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_uppercase() } else { '-' })
        .take(16)
        .collect();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() % 10000)
        .unwrap_or(0);
    format!("AUTO-{}-{ts}", slug.trim_matches('-'))
}

fn expand_home_path(raw: &str) -> PathBuf {
    crate::core::init_case::normalize_evidence_path(raw)
}

pub(crate) fn confirm_action<W: Write>(
    session: &mut ShellSession,
    action: &str,
    role: &str,
    out: &mut W,
) -> io::Result<bool> {
    if session.allow_all {
        return Ok(true);
    }
    let title = format!("Allow [{action}] as {role}?");
    match select_menu(&title, &["Allow once", "Allow all (this session)", "Deny"], out)? {
        Some(0) => Ok(true),
        Some(1) => {
            session.allow_all = true;
            session.mode = ExecutionMode::Auto;
            log_agent_event(out, "manager", "allow_all enabled for this session")?;
            Ok(true)
        }
        _ => {
            log_agent_event(out, role, "action denied by operator")?;
            Ok(false)
        }
    }
}

fn handle_model_panel<W: Write>(session: &mut ShellSession, out: &mut W) -> io::Result<()> {
    if session.config.orchestrator.models.is_empty() {
        writeln!(out, "  \x1b[33m└ no models configured:\x1b[0m run /add-model first")?;
        return Ok(());
    }
    let names: Vec<String> = session
        .config
        .orchestrator
        .models
        .iter()
        .map(|m| m.name.clone())
        .collect();
    let mgr_idx = session
        .config
        .orchestrator
        .manager_model
        .as_deref()
        .and_then(|n| names.iter().position(|x| x == n))
        .unwrap_or(session.active_model_index);
    let sur_idx = session
        .config
        .orchestrator
        .surgeon_model
        .as_deref()
        .and_then(|n| names.iter().position(|x| x == n))
        .unwrap_or(session.active_model_index);
    let initial = ModelPanelState {
        active_idx: session.active_model_index,
        manager_idx: mgr_idx,
        surgeon_idx: sur_idx,
        manager_effort: session.config.orchestrator.models[mgr_idx]
            .effort
            .unwrap_or(EffortLevel::High),
        surgeon_effort: session.config.orchestrator.models[sur_idx]
            .effort
            .unwrap_or(EffortLevel::Medium),
        orchestrator_mode: session.config.orchestrator.manager_model.is_some(),
    };

    if let Some(updated) = select_model_panel(&names, initial, out)? {
        session.active_model_index = updated.active_idx;
        session.config.orchestrator.models[updated.manager_idx].effort =
            Some(updated.manager_effort);
        session.config.orchestrator.models[updated.surgeon_idx].effort =
            Some(updated.surgeon_effort);
        if updated.orchestrator_mode {
            session.config.orchestrator.manager_model = Some(names[updated.manager_idx].clone());
            session.config.orchestrator.surgeon_model = Some(names[updated.surgeon_idx].clone());
            session.orchestrator_enabled = true;
        } else {
            session.config.orchestrator.manager_model = None;
            session.config.orchestrator.surgeon_model = None;
            session.orchestrator_enabled = false;
        }
        save_config_quietly(&session.config);
        writeln!(
            out,
            "  \x1b[90m└\x1b[0m model config saved (manager={}, surgeons={})",
            names[updated.manager_idx], names[updated.surgeon_idx]
        )?;
    }
    Ok(())
}

fn save_config_quietly(config: &AppConfig) {
    if let Some(cfg_dir) = dirs::config_dir().map(|p| p.join("vps-forensic-mcp")) {
        let _ = std::fs::create_dir_all(&cfg_dir);
        if let Ok(toml_str) = toml::to_string_pretty(config) {
            let _ = std::fs::write(cfg_dir.join("config.toml"), toml_str);
        }
    }
}

fn default_config_path_display() -> String {
    dirs::config_dir()
        .map(|p| p.join("vps-forensic-mcp").join("config.toml"))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "~/.config/vps-forensic-mcp/config.toml".to_string())
}

fn prompt_field_default<W: Write>(
    out: &mut W,
    label: &str,
    default: Option<&str>,
) -> io::Result<String> {
    match default {
        Some(def) => write!(out, "  \x1b[36m{label}\x1b[0m \x1b[90m[{def}]\x1b[0m: ")?,
        None => write!(out, "  \x1b[36m{label}\x1b[0m: ")?,
    }
    out.flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

fn handle_free_models<W: Write>(session: &mut ShellSession, out: &mut W) -> io::Result<()> {
    let timeout = session.config.sandbox.subprocess_timeout_secs;
    writeln!(out, "  \x1b[90mfetching live free models from OpenRouter...\x1b[0m")?;
    let models = match fetch_openrouter_free_models(timeout) {
        Ok(list) => list,
        Err(err) => {
            writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?;
            return Ok(());
        }
    };
    let refs: Vec<&str> = models.iter().map(String::as_str).collect();
    let Some(idx) = select_menu("Select Free OpenRouter Model", &refs, out)? else {
        writeln!(out, "  \x1b[33m└ cancelled\x1b[0m")?;
        return Ok(());
    };
    let chosen = models[idx].clone();

    let openrouter_idx = session.config.orchestrator.models.iter().position(|m| {
        m.endpoint
            .as_deref()
            .map(|ep| ep.to_ascii_lowercase().contains("openrouter.ai"))
            .unwrap_or(false)
    });

    if let Some(or_idx) = openrouter_idx {
        let entry = &mut session.config.orchestrator.models[or_idx];
        entry.model = chosen.clone();
        let entry_name = entry.name.clone();
        session.active_model_index = or_idx;
        save_config_quietly(&session.config);
        writeln!(out, "  \x1b[90m└\x1b[0m updated OpenRouter entry '{entry_name}' to \x1b[36m{chosen}\x1b[0m (other providers untouched)")?;
    } else {
        let key_raw = prompt_field_default(out, "OpenRouter API key (or env var)", Some("OPENROUTER_API_KEY"))?;
        let api_key_env = if key_raw.is_empty() { None } else { Some(key_raw) };
        session.config.orchestrator.models.push(ModelConfig {
            name: "openrouter-free".to_string(),
            provider: crate::core::config::ModelProvider::Api,
            model: chosen.clone(),
            endpoint: Some("https://openrouter.ai/api/v1".to_string()),
            api_key_env,
            context_window: None,
            effort: Some(EffortLevel::Medium),
        });
        session.active_model_index = session.config.orchestrator.models.len() - 1;
        save_config_quietly(&session.config);
        writeln!(out, "  \x1b[90m└\x1b[0m saved 'openrouter-free' using \x1b[36m{chosen}\x1b[0m")?;
    }
    Ok(())
}

fn handle_add_model<W: Write>(session: &mut ShellSession, out: &mut W) -> io::Result<()> {
    writeln!(out, "  \x1b[90mRegister model (leave Alias empty to cancel)\x1b[0m")?;
    let name = prompt_field_default(out, "Alias name (e.g. cloud-gpt)", None)?;
    if name.is_empty() {
        writeln!(out, "  \x1b[33mcancelled\x1b[0m")?;
        return Ok(());
    }

    let (provider, is_openrouter_free) = match select_menu(
        "Select Provider",
        &[
            "openrouter-free (auto-detect free models)",
            "api (OpenAI-compatible)",
            "ollama (local)",
        ],
        out,
    )? {
        Some(0) => (crate::core::config::ModelProvider::Api, true),
        Some(1) => (crate::core::config::ModelProvider::Api, false),
        Some(2) => (crate::core::config::ModelProvider::Ollama, false),
        _ => {
            writeln!(out, "  \x1b[33m└ cancelled\x1b[0m")?;
            return Ok(());
        }
    };

    let (model, endpoint, api_key_env) = if is_openrouter_free {
        let timeout = session.config.sandbox.subprocess_timeout_secs;
        let chosen = match fetch_openrouter_free_models(timeout) {
            Ok(list) => {
                let refs: Vec<&str> = list.iter().map(String::as_str).collect();
                select_menu("Select Free OpenRouter Model", &refs, out)?
                    .map(|i| list[i].clone())
                    .unwrap_or_else(|| "openrouter/free".to_string())
            }
            Err(_) => "openrouter/free".to_string(),
        };
        let key_raw = prompt_field_default(out, "API key (or env var name)", Some("OPENROUTER_API_KEY"))?;
        let key = if key_raw.is_empty() { None } else { Some(key_raw) };
        (chosen, Some("https://openrouter.ai/api/v1".to_string()), key)
    } else {
        let (default_model, default_ep, default_key) = match provider {
            crate::core::config::ModelProvider::Api => {
                ("gpt-4o-mini", "https://api.openai.com", Some("OPENAI_API_KEY"))
            }
            crate::core::config::ModelProvider::Ollama => ("llama3", "http://127.0.0.1:11434", None),
        };
        let model = prompt_field_default(out, "Model ID", Some(default_model))?;
        let ep_raw = prompt_field_default(out, "Endpoint URL", Some(default_ep))?;
        let endpoint = if ep_raw.is_empty() { None } else { Some(ep_raw) };
        let api_key_env = match default_key {
            Some(def) => {
                let key_raw = prompt_field_default(out, "API key (or env var name)", Some(def))?;
                if key_raw.is_empty() { None } else { Some(key_raw) }
            }
            None => None,
        };
        (model, endpoint, api_key_env)
    };

    let context_window = loop {
        let ctx_raw = prompt_field_default(out, "Context window (optional)", None)?;
        if ctx_raw.is_empty() {
            break None;
        }
        match ctx_raw.parse::<u64>() {
            Ok(v) if v > 0 => break Some(v),
            _ => writeln!(out, "  \x1b[33menter a positive number or leave empty\x1b[0m")?,
        }
    };

    session.config.orchestrator.models.push(ModelConfig {
        name: name.clone(),
        provider,
        model,
        endpoint,
        api_key_env,
        context_window,
        effort: Some(EffortLevel::Medium),
    });
    session.active_model_index = session.config.orchestrator.models.len() - 1;

    if let Some(cfg_dir) = dirs::config_dir().map(|p| p.join("vps-forensic-mcp")) {
        let _ = std::fs::create_dir_all(&cfg_dir);
        let cfg_path = cfg_dir.join("config.toml");
        if let Ok(toml_str) = toml::to_string_pretty(&session.config) {
            if std::fs::write(&cfg_path, toml_str).is_ok() {
                writeln!(out, "  saved model '{name}' to {}", cfg_path.display())?;
                return Ok(());
            }
        }
    }
    writeln!(out, "  registered model '{name}' for this session")?;
    Ok(())
}

fn phase_label(phase: CasePhase) -> &'static str {
    match phase {
        CasePhase::Init => "init",
        CasePhase::Triage => "triage",
        CasePhase::DeepDive => "deep_dive",
        CasePhase::Synthesis => "synthesis",
    }
}

fn format_tokens(count: u64) -> String {
    if count >= 1_000 {
        format!("{:.1}k", count as f64 / 1_000.0)
    } else {
        count.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_token_and_context_window_status_bar() {
        let mut config = AppConfig::default();
        config.orchestrator.models.push(ModelConfig {
            name: "local".to_string(),
            provider: crate::core::config::ModelProvider::Ollama,
            model: "llama3".to_string(),
            endpoint: Some("http://127.0.0.1:11434".to_string()),
            api_key_env: None,
            context_window: Some(100_000),
            effort: None,
        });
        let vault = CaseVault::new(std::env::temp_dir().join("vps-forensic-mcp-tui-test"));
        let mut session = ShellSession::new(config, vault, None);
        session.session_tokens = 2_500;

        let bar = session.format_status_bar();
        assert!(bar.contains("manual"));
        assert!(bar.contains("local"));
        assert!(bar.contains("2.5k/100.0k (2.5%)"));
    }

    #[test]
    fn slash_help_renders_command_menu() {
        let mut buf = Vec::new();
        print_slash_menu(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("/init-case"));
        assert!(text.contains("/mesh-test"));
        assert!(text.contains("/export"));
    }
}
