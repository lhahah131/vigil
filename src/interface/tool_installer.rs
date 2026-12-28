use std::io::{self, Write};
use std::time::Duration;

use crate::tools::wrapper::{SubprocessLimits, run_command_bounded_cancellable};

use super::evidence_inspector::{
    PendingToolRequest, clear_binary_inspect_cache, find_tool_path, tool_exists,
};
use super::orchestrator_ui::log_step_done;
use super::tui::log_agent_event;

pub(crate) fn extract_python_script_from_reply(reply: &str) -> Option<String> {
    let mut lines = reply.lines().peekable();
    while let Some(line) = lines.next() {
        let upper = line.to_ascii_uppercase();
        if !upper.contains("RUN_SCRIPT: PYTHON3") && !upper.contains("RUN_SCRIPT: PYTHON") {
            continue;
        }
        // Scan a few following lines for the opening ``` fence (tolerates small models putting prose in between).
        let mut found_fence = false;
        for _ in 0..6 {
            match lines.peek().map(|s| s.trim()) {
                Some(f) if f.starts_with("```") => {
                    lines.next();
                    found_fence = true;
                    break;
                }
                Some(_) => {
                    lines.next();
                }
                None => break,
            }
        }
        if !found_fence {
            continue;
        }
        let mut body = Vec::new();
        for code_line in lines.by_ref() {
            if code_line.trim().starts_with("```") {
                let script = body.join("\n");
                return (!script.trim().is_empty()).then_some(script);
            }
            body.push(code_line);
        }
    }
    None
}

/// Extracts a fenced ```` ```python ```` block without requiring the `RUN_SCRIPT:` marker.
/// Used only on follow-up script verification rounds when a model forgets the marker.
pub(crate) fn extract_fenced_python_fallback(reply: &str) -> Option<String> {
    let mut lines = reply.lines();
    while let Some(line) = lines.next() {
        let trimmed = line.trim().to_ascii_lowercase();
        if trimmed == "```python" || trimmed == "```py" {
            let mut body = Vec::new();
            for code_line in lines.by_ref() {
                if code_line.trim().starts_with("```") {
                    let script = body.join("\n");
                    return (!script.trim().is_empty()).then_some(script);
                }
                body.push(code_line);
            }
        }
    }
    None
}

pub(crate) fn run_operator_approved_script<W: Write>(
    script: &str,
    max_bytes: usize,
    out: &mut W,
) -> Option<String> {
    if cfg!(test) || !io::IsTerminal::is_terminal(&io::stdout()) {
        return None;
    }
    let py = find_tool_path("python3").or_else(|| find_tool_path("python"))?;
    let _ = writeln!(out, "\n  \x1b[36m┌─ Proposed script ({}):\x1b[0m", py.display());
    for line in script.lines() {
        let _ = writeln!(out, "  \x1b[36m│\x1b[0m {line}");
    }
    let _ = writeln!(out, "  \x1b[36m└─\x1b[0m");
    let _ = out.flush();

    let choice = super::ui_widgets::select_menu(
        "Execute this read-only Python script?",
        &[
            "Allow once — run script and show output",
            "Skip — do not execute",
        ],
        out,
    );
    if !matches!(choice, Ok(Some(0))) {
        let _ = log_agent_event(out, "cmd", "python3 script skipped by operator");
        return None;
    }

    let _ = log_agent_event(out, "cmd", "running approved python3 script...");
    let os_args = vec![
        std::ffi::OsString::from("-I"),
        std::ffi::OsString::from("-c"),
        std::ffi::OsString::from(script),
    ];
    let limits = SubprocessLimits {
        timeout: Duration::from_secs(20),
        max_output_bytes: max_bytes,
    };
    let result = run_command_bounded_cancellable(&py, &os_args, None, limits, || {
        crate::agents::llm_client::is_cancelled()
    });
    match result {
        Ok(output) => {
            let mut text = output.stdout;
            if !output.stderr.is_empty() {
                if !text.is_empty() {
                    text.push('\n');
                }
                text.push_str("[stderr]\n");
                text.push_str(&output.stderr);
            }
            if output.stdout_truncated || output.stderr_truncated {
                text.push_str("\n[TRUNCATED]");
            }
            let code_label = output
                .exit_code
                .map_or_else(|| "signal".to_string(), |c| c.to_string());
            let _ = log_step_done(
                out,
                "cmd",
                output.exit_code == Some(0),
                &format!("script exit={code_label} ({} bytes)", text.len()),
            );
            let _ = writeln!(out, "  \x1b[90m--- script output ---\x1b[0m");
            for line in text.lines().take(40) {
                let _ = writeln!(out, "  {line}");
            }
            let _ = writeln!(out, "  \x1b[90m---------------------\x1b[0m");
            let _ = out.flush();
            Some(text)
        }
        Err(crate::tools::wrapper::ToolExecError::Cancelled { .. }) => {
            let _ = log_step_done(out, "cmd", false, "script cancelled by operator");
            None
        }
        Err(err) => {
            let _ = log_step_done(out, "cmd", false, &format!("script failed: {err}"));
            Some(format!(
                "[SCRIPT FAILED]\n{err}\nFix the bug in the script and emit a corrected `RUN_SCRIPT: python3` block."
            ))
        }
    }
}

pub(crate) fn collect_recommended_tools_from_reply(
    reply: &str,
    pending: &mut Vec<PendingToolRequest>,
) {
    let tokens: Vec<&str> = reply.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        let cleaned = tok.trim_matches(|c: char| matches!(c, '`' | '"' | '\'' | ',' | ';'));
        let raw_cand = if let Some(inline) = cleaned
            .get(..10)
            .filter(|p| p.eq_ignore_ascii_case("NEED_TOOL:"))
            .and_then(|_| cleaned.get(10..))
            .filter(|rest| !rest.is_empty())
        {
            inline
        } else if cleaned.eq_ignore_ascii_case("NEED_TOOL:")
            || cleaned == "/install-tool"
            || cleaned.ends_with("install-tools.sh")
        {
            let Some(next) = tokens.get(i + 1) else {
                continue;
            };
            next
        } else {
            continue;
        };
        let cand = raw_cand.trim_matches(|c: char| {
            matches!(c, '`' | '"' | '\'' | ',' | ';' | ')' | '(' | '.' | '*')
        });
        if let Some(entry) = crate::tools::capability::lookup_catalog_tool(cand)
            && !tool_exists(entry.bin)
            && !pending.iter().any(|p| p.bin == entry.bin)
        {
            pending.push(PendingToolRequest {
                bin: entry.bin,
                apt_pkg: entry.install_pkg,
                reason: format!("recommended by AI ({})", entry.purpose),
            });
        }
    }
}

pub(crate) fn resolve_pending_tools(pending: &[PendingToolRequest], allow_all: &mut bool) -> bool {
    let mut installed_any = false;
    let mut seen = Vec::new();
    for req in pending {
        if seen.contains(&req.apt_pkg) || tool_exists(req.bin) {
            continue;
        }
        seen.push(req.apt_pkg);
        if prompt_and_install_apt_tool(req.bin, req.apt_pkg, &req.reason, allow_all) {
            installed_any = true;
        }
    }
    if installed_any {
        clear_binary_inspect_cache();
    }
    installed_any
}

fn prompt_and_install_apt_tool(
    bin: &str,
    apt_pkg: &str,
    reason: &str,
    allow_all: &mut bool,
) -> bool {
    let has_pkg_mgr = (cfg!(target_os = "linux") && tool_exists("apt-get"))
        || (cfg!(target_os = "macos") && tool_exists("brew"))
        || (cfg!(target_os = "windows") && tool_exists("winget"));
    if cfg!(test) || !has_pkg_mgr {
        return false;
    }
    let mut stdout = io::stdout();
    let _ = log_agent_event(&mut stdout, "sys", &format!("detected: {reason}"));

    if *allow_all {
        let _ = log_agent_event(
            &mut stdout,
            "sys",
            &format!("installing '{apt_pkg}' (auto/allow_all)..."),
        );
    } else {
        let title = format!("'{bin}' is missing. Install '{apt_pkg}' now?");
        let choice = super::ui_widgets::select_menu(
            &title,
            &[
                &format!("Allow once — install '{apt_pkg}' and retry"),
                "Allow all (this session) — auto-install missing tools",
                "Skip — continue without this tool",
            ],
            &mut stdout,
        );
        match choice {
            Ok(Some(0)) => {}
            Ok(Some(1)) => {
                *allow_all = true;
                let _ = log_agent_event(
                    &mut stdout,
                    "sys",
                    &format!("allow_all enabled — installing '{apt_pkg}'..."),
                );
            }
            _ => return false,
        }
    }

    let _ = stdout.flush();
    let ok = if crate::tools::capability::lookup_catalog_tool(bin).is_some() {
        install_catalog_tool(bin).is_ok()
    } else {
        run_pkg_install(apt_pkg)
    };

    if ok {
        let _ = log_step_done(
            &mut stdout,
            "sys",
            true,
            &format!("'{apt_pkg}' installed — retrying {bin}"),
        );
    } else {
        let _ = log_step_done(
            &mut stdout,
            "sys",
            false,
            &format!("failed to install '{apt_pkg}' — continuing without {bin}"),
        );
    }
    ok
}

fn run_pkg_install(pkg: &str) -> bool {
    if cfg!(target_os = "macos") && tool_exists("brew") {
        return std::process::Command::new("brew")
            .args(["install", pkg])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    if cfg!(target_os = "windows") && tool_exists("winget") {
        return std::process::Command::new("winget")
            .args(["install", "--exact", "--accept-package-agreements", pkg])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
    }
    let is_root = std::env::var("EUID")
        .or_else(|_| std::env::var("UID"))
        .map(|v| v == "0")
        .unwrap_or(false);
    let ok = if is_root || !tool_exists("sudo") {
        std::process::Command::new("apt-get")
            .args(["install", "-y", pkg])
            .status()
    } else if io::IsTerminal::is_terminal(&io::stdin()) {
        std::process::Command::new("sudo")
            .args(["apt-get", "install", "-y", pkg])
            .status()
    } else {
        // Non-TTY (MCP): fail fast instead of hanging for a sudo password.
        std::process::Command::new("sudo")
            .args(["-n", "apt-get", "install", "-y", pkg])
            .status()
    }
    .map(|s| s.success())
    .unwrap_or(false);
    if !ok && pkg == "radare2" {
        return install_radare2_from_source();
    }
    ok
}

fn install_radare2_from_source() -> bool {
    if !tool_exists("git") {
        return false;
    }
    let dir = std::env::temp_dir().join(format!("vigil-radare2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let cloned = std::process::Command::new("git")
        .args(["clone", "--depth", "1", "https://github.com/radareorg/radare2"])
        .arg(&dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !cloned {
        let _ = std::fs::remove_dir_all(&dir);
        return false;
    }
    let installed = std::process::Command::new(dir.join("sys/install.sh"))
        .current_dir(&dir)
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    let _ = std::fs::remove_dir_all(&dir);
    if installed && tool_exists("r2pm") {
        let _ = std::process::Command::new("r2pm").args(["-U"]).status();
        let _ = std::process::Command::new("r2pm")
            .args(["-ci", "r2ghidra"])
            .status();
    }
    installed
}

/// Installs a single tool strictly from `TOOL_CATALOG` (matching `scripts/install-tools.sh`).
pub(crate) fn install_catalog_tool(name: &str) -> Result<String, String> {
    let Some(entry) = crate::tools::capability::lookup_catalog_tool(name) else {
        return Err(format!(
            "tool '{name}' is not in the flat install-tools catalog (supported: yara, fls, icat, vol, strings, objdump, r2, binwalk, tesseract, pdftotext, tshark, sqlite3)"
        ));
    };
    if tool_exists(entry.bin) {
        return Ok(format!("tool '{}' is already available in PATH", entry.bin));
    }
    if entry.bin == "vol" {
        let pip_ok = ["pip3", "pip"]
            .iter()
            .find(|bin| tool_exists(bin))
            .is_some_and(|bin| {
                std::process::Command::new(bin)
                    .args(["install", "--user", "--break-system-packages", "volatility3"])
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
                    || std::process::Command::new(bin)
                        .args(["install", "--user", "volatility3"])
                        .status()
                        .map(|s| s.success())
                        .unwrap_or(false)
            });
        return if pip_ok {
            clear_binary_inspect_cache();
            Ok("installed volatility3 (vol)".to_string())
        } else {
            Err("failed to install volatility3 via pip3/pip".to_string())
        };
    }
    if run_pkg_install(entry.install_pkg) {
        clear_binary_inspect_cache();
        Ok(format!(
            "installed '{}' (package '{}')",
            entry.bin, entry.install_pkg
        ))
    } else {
        Err(format!(
            "failed to install '{}' (package '{}'; if sudo requires a password, run: bash scripts/install-tools.sh {})",
            entry.bin, entry.install_pkg, entry.bin
        ))
    }
}

pub(crate) fn install_operator_target(target: &str) -> Result<String, String> {
    if target.is_empty()
        || target.bytes().any(|b| {
            b.is_ascii_control() || matches!(b, b';' | b'|' | b'&' | b'$' | b'`' | b'>' | b'<')
        })
    {
        return Err("invalid target: unsafe characters".to_string());
    }
    if target.trim_end_matches('/').ends_with("radareorg/radare2") {
        return if install_radare2_from_source() {
            clear_binary_inspect_cache();
            Ok("installed radare2 from source (+ attempted r2ghidra)".to_string())
        } else {
            Err("failed to install radare2 from source (ensure git and build tools are available)".to_string())
        };
    }
    if target.starts_with("https://") || target.starts_with("http://") {
        // ponytail: tries cargo then pipx/pip3 directly; add Makefile/cmake if non-Rust/Python tools need it
        if tool_exists("cargo")
            && std::process::Command::new("cargo")
                .args(["install", "--git", target])
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        {
            clear_binary_inspect_cache();
            return Ok(format!("installed via cargo from {target}"));
        }
        let pip_url = format!("git+{target}");
        for (bin, args) in [
            ("pipx", vec!["install", pip_url.as_str()]),
            ("pip3", vec!["install", "--user", pip_url.as_str()]),
        ] {
            if tool_exists(bin)
                && std::process::Command::new(bin)
                    .args(&args)
                    .status()
                    .map(|s| s.success())
                    .unwrap_or(false)
            {
                clear_binary_inspect_cache();
                return Ok(format!("installed via {bin} from {target}"));
            }
        }
        return Err(format!(
            "could not auto-install git repo {target} (tried cargo/pipx/pip3)"
        ));
    }
    if run_pkg_install(target) {
        clear_binary_inspect_cache();
        Ok(format!("installed package '{target}'"))
    } else {
        Err(format!("package install failed for '{target}'"))
    }
}
