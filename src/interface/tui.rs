use std::io::{self, Write};
use std::path::PathBuf;

use crate::core::case_state::{CasePhase, CaseState, ExecutionMode};
use crate::core::case_vault::CaseVault;
use crate::core::config::{AppConfig, ModelConfig};
use crate::core::init_case::{InitCaseOptions, init_case};

use super::prompt_library::{self, PromptTemplate};
use super::raw_input::read_interactive_line;
use super::ui_widgets::{render_effort_slider, select_menu};
use super::{tui_chat, tui_commands};

pub struct ShellSession {
    pub config: AppConfig,
    pub vault: CaseVault,
    pub active_case: Option<CaseState>,
    pub mode: ExecutionMode,
    pub allow_all: bool,
    pub active_model_index: usize,
    pub orchestrator_enabled: bool,
    pub session_tokens: u64,
    pub(crate) active_prompt: Option<PromptTemplate>,
    pub watch_context: Option<(PathBuf, String)>,
}

impl ShellSession {
    pub fn new(config: AppConfig, vault: CaseVault, initial_case_id: Option<&str>) -> Self {
        let active_case = initial_case_id.and_then(|id| vault.load(id).ok());
        let mode = active_case
            .as_ref()
            .map(|c| c.execution_mode)
            .unwrap_or(config.orchestrator.default_mode);
        let allow_all = matches!(mode, ExecutionMode::Auto);
        let active_model_index = config
            .orchestrator
            .manager_model
            .as_deref()
            .and_then(|name| {
                config
                    .orchestrator
                    .models
                    .iter()
                    .position(|m| m.name == name && m.enabled)
            })
            .unwrap_or(0);
        Self {
            config,
            vault,
            active_case,
            mode,
            allow_all,
            active_model_index,
            orchestrator_enabled: false,
            session_tokens: 0,
            active_prompt: None,
            watch_context: None,
        }
    }

    pub fn active_model(&self) -> Option<&ModelConfig> {
        self.config
            .orchestrator
            .models
            .get(self.active_model_index)
            .filter(|model| model.enabled)
            .or_else(|| {
                self.config
                    .orchestrator
                    .models
                    .iter()
                    .find(|model| model.enabled)
            })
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
                    c.tool_budget
                        .max_calls
                        .saturating_sub(c.tool_budget.used_calls),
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
        let prompt_label = self
            .active_prompt
            .as_ref()
            .map(|prompt| format!(" · prompt \x1b[36m{}\x1b[0m", prompt.name))
            .unwrap_or_default();
        let watch_label = if self.watch_context.is_some() {
            " · \x1b[32mwatch-sync\x1b[0m"
        } else {
            ""
        };
        format!(
            "\x1b[33m{mode_str}\x1b[0m · {route_str} · {case_str} ({phase_str}) · budget {budget_str} · \x1b[36m{model_str}\x1b[0m · {ctx_display}{prompt_label}{watch_label}"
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
        writeln!(
            stdout,
            "\x1b[90m{}\x1b[0m",
            super::raw_input::divider_line()
        )?;
        let mut autocomplete_owned: Vec<(String, String)> = tui_commands::SLASH_COMMANDS
            .iter()
            .map(|(cmd, desc)| ((*cmd).to_string(), (*desc).to_string()))
            .collect();
        if let Ok(prompts) = prompt_library::list_tui_prompts() {
            for p in prompts {
                autocomplete_owned.push((format!("/{}", p.name), p.description));
            }
        }
        let autocomplete_refs: Vec<(&str, &str)> = autocomplete_owned
            .iter()
            .map(|(cmd, desc)| (cmd.as_str(), desc.as_str()))
            .collect();
        let Some(line) = read_interactive_line(&autocomplete_refs, &history, &mut stdout)? else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if history.last().map(String::as_str) != Some(trimmed) {
            const MAX_HISTORY_ENTRIES: usize = 500;
            if history.len() >= MAX_HISTORY_ENTRIES {
                history.remove(0);
            }
            history.push(trimmed.to_string());
        }

        if trimmed == "/" {
            tui_commands::print_slash_menu(&mut stdout)?;
            continue;
        }

        if let Some((prompt_cmd, remaining)) = extract_inline_prompt_command(trimmed) {
            if !tui_commands::handle_slash_command(&mut session, &prompt_cmd, &mut stdout)? {
                break;
            }
            if !remaining.is_empty() {
                let prompt_text = remaining
                    .strip_prefix("/init-case")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(&remaining);
                tui_chat::handle_prompt(&mut session, prompt_text, &mut stdout)?;
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("/init-case")
            .map(str::trim)
            .filter(|args| {
                detect_existing_path(args).is_some()
                    && parse_init_case_arguments(args).is_none_or(|(_, p)| !p.exists())
            })
        {
            tui_chat::handle_prompt(&mut session, rest, &mut stdout)?;
        } else if trimmed.starts_with('/') {
            if !tui_commands::handle_slash_command(&mut session, trimmed, &mut stdout)? {
                break;
            }
        } else if let Some((prefix, slash_cmd)) = split_inline_slash_command(trimmed) {
            if !prefix.is_empty() {
                auto_attach_case_from_prompt(&mut session, prefix, &mut stdout)?;
            }
            if slash_cmd.starts_with("/init-case") && session.active_case.is_some() {
                let prompt_only = slash_cmd
                    .strip_prefix("/init-case")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(trimmed);
                tui_chat::handle_prompt(&mut session, prompt_only, &mut stdout)?;
            } else if !tui_commands::handle_slash_command(&mut session, slash_cmd, &mut stdout)? {
                break;
            }
        } else {
            tui_chat::handle_prompt(&mut session, trimmed, &mut stdout)?;
        }

        writeln!(stdout, "  {}", session.format_status_bar())?;
    }

    Ok(())
}

pub(super) fn print_header<W: Write>(session: &ShellSession, out: &mut W) -> io::Result<()> {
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
        "  \x1b[38;5;39m  ▄███▄  \x1b[0m  \x1b[1;38;5;45msvir\x1b[0m \x1b[90mv{} · Server Vigilance & Incident Response\x1b[0m",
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

pub(crate) fn log_agent_event<W: Write>(out: &mut W, role: &str, message: &str) -> io::Result<()> {
    let (tag, color) = super::orchestrator::role_tag(role);
    writeln!(out, "  {color}{tag:<5}\x1b[0m {message}")
}

fn extract_inline_prompt_command(input: &str) -> Option<(String, String)> {
    let tokens: Vec<&str> = input.split_whitespace().collect();
    if let Some(idx) = tokens.iter().position(|&t| t == "/prompt") {
        let (cmd_tokens, consumed) = match tokens.get(idx + 1).copied() {
            Some("list") => (vec!["/prompt", "list"], 2),
            Some("off") => (vec!["/prompt", "off"], 2),
            Some("use") => match tokens.get(idx + 2).copied() {
                Some(name) if prompt_library::load_tui_prompt(name).is_ok() => {
                    (vec!["/prompt", "use", name], 3)
                }
                _ => (vec!["/prompt", "use"], 2),
            },
            _ => (vec!["/prompt"], 1),
        };
        let mut rest = Vec::with_capacity(tokens.len().saturating_sub(consumed));
        rest.extend_from_slice(&tokens[..idx]);
        rest.extend_from_slice(&tokens[idx + consumed..]);
        return Some((cmd_tokens.join(" "), rest.join(" ")));
    }
    let idx = tokens.iter().position(|&t| {
        t.strip_prefix('/')
            .is_some_and(|name| prompt_library::load_tui_prompt(name).is_ok())
    })?;
    let name = &tokens[idx][1..];
    let mut rest = Vec::with_capacity(tokens.len().saturating_sub(1));
    rest.extend_from_slice(&tokens[..idx]);
    rest.extend_from_slice(&tokens[idx + 1..]);
    Some((format!("/prompt use {name}"), rest.join(" ")))
}

fn split_inline_slash_command(input: &str) -> Option<(&str, &str)> {
    let mut offset = 0usize;
    for part in input.split_whitespace() {
        let start = input[offset..].find(part).map(|i| offset + i)?;
        offset = start + part.len();
        if part.starts_with('/')
            && tui_commands::SLASH_COMMANDS
                .iter()
                .any(|(cmd, _)| cmd.split_whitespace().next() == Some(part))
        {
            return Some((input[..start].trim(), input[start..].trim()));
        }
    }
    None
}

pub(super) fn auto_attach_case_from_prompt<W: Write>(
    session: &mut ShellSession,
    prompt: &str,
    out: &mut W,
) -> io::Result<()> {
    let Some(path) = detect_existing_path(prompt) else {
        return Ok(());
    };
    if session.active_case.as_ref().is_some_and(|c| {
        c.evidence_manifest
            .iter()
            .any(|e| e.source_path == path)
    }) {
        return Ok(());
    }
    let stem = path
        .file_stem()
        .or_else(|| path.file_name())
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "case".to_string());
    let slug: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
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
                &format!(
                    "auto-loaded '{}' as case '{}'",
                    path.display(),
                    state.case_id
                ),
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
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .take(16)
        .collect();
    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() % 10000)
        .unwrap_or(0);
    format!("AUTO-{}-{ts}", slug.trim_matches('-'))
}

pub(super) fn parse_init_case_arguments(args: &str) -> Option<(String, PathBuf)> {
    let args = args.trim();
    if args.is_empty() {
        return None;
    }

    let first = args.split_whitespace().next()?;
    let remaining = args[first.len()..].trim_start();
    let is_path = args.starts_with('"')
        || args.starts_with('\'')
        || first.starts_with('@')
        || first.starts_with('/')
        || first.starts_with("~/")
        || first.starts_with(".\\")
        || first.starts_with("./")
        || first.starts_with("..\\")
        || first.starts_with("../")
        || first.contains('/')
        || first.contains('\\')
        || first.as_bytes().get(1) == Some(&b':')
        || !args.contains(char::is_whitespace);

    if is_path {
        let path = expand_home_path(args);
        let case_id = auto_case_id_for_path(&path);
        return Some((case_id, path));
    }

    let explicit_case_id = first
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && first.bytes().any(|byte| !byte.is_ascii_lowercase());
    let remaining_starts_with_path = remaining.starts_with('@')
        || remaining.starts_with('"')
        || remaining.starts_with('\'')
        || remaining.starts_with('/')
        || remaining.starts_with("~/")
        || remaining.starts_with(".\\")
        || remaining.starts_with("./")
        || remaining.starts_with("..\\")
        || remaining.starts_with("../")
        || remaining.as_bytes().get(1) == Some(&b':');
    if explicit_case_id && remaining_starts_with_path {
        return Some((first.to_string(), expand_home_path(remaining)));
    }

    if let Some(path) = detect_existing_path(args) {
        let case_id = auto_case_id_for_path(&path);
        return Some((case_id, path));
    }

    let separator = args.find(char::is_whitespace)?;
    let (case_id, path) = args.split_at(separator);
    let path = expand_home_path(path.trim());
    Some((case_id.to_string(), path))
}

pub(super) fn expand_home_path(raw: &str) -> PathBuf {
    let raw = raw.trim().trim_matches('"').trim_matches('\'');
    let raw = raw.strip_prefix('@').unwrap_or(raw);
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
    match select_menu(
        &title,
        &["Allow once", "Allow all (this session)", "Deny"],
        out,
    )? {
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
    fn init_case_accepts_at_prefixed_paths_and_generates_valid_ids() {
        let (case_id, path) =
            parse_init_case_arguments("@/home/adisuryadi/ctf/report.txt").unwrap();

        assert!(case_id.starts_with("AUTO-REPORT-"));
        assert!(
            case_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        );
        assert_eq!(path, PathBuf::from("/home/adisuryadi/ctf/report.txt"));
    }

    #[test]
    fn init_case_preserves_explicit_case_id_and_path_with_spaces() {
        let (case_id, path) =
            parse_init_case_arguments("CASE-001 \"@/home/user/evidence folder/report.txt\"")
                .unwrap();

        assert_eq!(case_id, "CASE-001");
        assert_eq!(path, PathBuf::from("/home/user/evidence folder/report.txt"));
    }

    #[test]
    fn init_case_finds_at_path_inside_a_natural_language_request() {
        let evidence = tempfile::NamedTempFile::new().unwrap();
        let args = format!("tolong analisa file ini @{}", evidence.path().display());

        let (case_id, path) = parse_init_case_arguments(&args).unwrap();

        assert!(case_id.starts_with("AUTO-"));
        assert_eq!(path, evidence.path());
    }

    #[test]
    fn formats_token_and_context_window_status_bar() {
        let mut config = AppConfig::default();
        config.orchestrator.models.push(ModelConfig {
            name: "local".to_string(),
            provider: crate::core::config::ModelProvider::Ollama,
            model: "llama3".to_string(),
            enabled: true,
            endpoint: Some("http://127.0.0.1:11434".to_string()),
            api_key_env: None,
            auth_profile: None,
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
    fn extracts_inline_prompt_command_from_any_position() {
        assert_eq!(
            extract_inline_prompt_command("/prompt analisa @report.txt"),
            Some(("/prompt".to_string(), "analisa @report.txt".to_string()))
        );
        assert_eq!(
            extract_inline_prompt_command("analisa /prompt @report.txt"),
            Some(("/prompt".to_string(), "analisa @report.txt".to_string()))
        );
        assert_eq!(
            extract_inline_prompt_command("analisa @report.txt /prompt use flag-verification"),
            Some((
                "/prompt use flag-verification".to_string(),
                "analisa @report.txt".to_string()
            ))
        );
        assert_eq!(
            extract_inline_prompt_command("/prompt"),
            Some(("/prompt".to_string(), String::new()))
        );
        assert_eq!(
            extract_inline_prompt_command("/flag-verification analisa @report.txt"),
            Some((
                "/prompt use flag-verification".to_string(),
                "analisa @report.txt".to_string()
            ))
        );
    }

    #[test]
    fn slash_help_renders_command_menu() {
        let mut buf = Vec::new();
        tui_commands::print_slash_menu(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        assert!(text.contains("/init-case"));
        assert!(text.contains("/model"));
        assert!(text.contains("/export"));
        assert!(text.contains("/prompt"));
    }
}
