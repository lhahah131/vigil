use std::io::{self, Read, Write};

use crate::core::config::{AgentRoutingMode, EffortLevel};

#[cfg(unix)]
use super::raw_input::RawTermGuard;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModelPanelState {
    pub active_idx: usize,
    pub manager_idx: usize,
    pub log_surgeon_idx: usize,
    pub code_surgeon_idx: usize,
    pub os_surgeon_idx: usize,
    pub model_efforts: Vec<EffortLevel>,
    pub routing_mode: AgentRoutingMode,
    pub orchestrator_mode: bool,
}

pub(crate) fn render_effort_slider(level: EffortLevel) -> (&'static str, &'static str) {
    match level {
        EffortLevel::Low => ("●───○───○", "low"),
        EffortLevel::Medium => ("●━━━●───○", "medium"),
        EffortLevel::High => ("●━━━●━━━●", "high"),
    }
}

fn cycle_effort(level: EffortLevel, forward: bool) -> EffortLevel {
    match (level, forward) {
        (EffortLevel::Low, true) => EffortLevel::Medium,
        (EffortLevel::Medium, true) => EffortLevel::High,
        (EffortLevel::High, true) => EffortLevel::Low,
        (EffortLevel::Low, false) => EffortLevel::High,
        (EffortLevel::Medium, false) => EffortLevel::Low,
        (EffortLevel::High, false) => EffortLevel::Medium,
    }
}

/// Interactive `↑/↓` + `Enter` + `Esc` menu widget.
pub(crate) fn select_menu(
    title: &str,
    options: &[&str],
    out: &mut impl Write,
) -> io::Result<Option<usize>> {
    if options.is_empty() {
        return Ok(None);
    }

    #[cfg(unix)]
    if let Ok(guard) = RawTermGuard::enable() {
        let res = run_select_menu_raw(title, options, out);
        drop(guard);
        return res;
    }

    writeln!(out, "  \x1b[1;36m{title}\x1b[0m")?;
    for (idx, opt) in options.iter().enumerate() {
        writeln!(out, "  [{}] {opt}", idx + 1)?;
    }
    write!(out, "  Select [1-{}]: ", options.len())?;
    out.flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line
        .trim()
        .parse::<usize>()
        .ok()
        .and_then(|n| n.checked_sub(1))
        .filter(|&i| i < options.len()))
}

#[cfg(unix)]
fn run_select_menu_raw(
    title: &str,
    options: &[&str],
    out: &mut impl Write,
) -> io::Result<Option<usize>> {
    let mut stdin = io::stdin().lock();
    let mut selected = 0usize;
    let total_rows = options.len() + 2;

    draw_select_menu(title, options, selected, out)?;

    let mut byte = [0u8; 1];
    loop {
        if stdin.read(&mut byte)? == 0 {
            clear_rows(total_rows, out)?;
            return Ok(None);
        }
        match byte[0] {
            b'\r' | b'\n' => {
                clear_rows(total_rows, out)?;
                return Ok(Some(selected));
            }
            0x03 => {
                clear_rows(total_rows, out)?;
                return Ok(None);
            }
            0x1b => {
                let mut seq = [0u8; 2];
                if stdin.read(&mut seq[0..1]).unwrap_or(0) == 1 && seq[0] == b'[' {
                    if stdin.read(&mut seq[1..2]).unwrap_or(0) == 1 {
                        match seq[1] {
                            b'A' => selected = selected.checked_sub(1).unwrap_or(options.len() - 1),
                            b'B' => selected = (selected + 1) % options.len(),
                            _ => {}
                        }
                    }
                } else {
                    clear_rows(total_rows, out)?;
                    return Ok(None);
                }
            }
            _ => {}
        }
        write!(out, "\x1b[{total_rows}A\r")?;
        draw_select_menu(title, options, selected, out)?;
    }
}

#[cfg(unix)]
fn draw_select_menu(
    title: &str,
    options: &[&str],
    selected: usize,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(out, "\r\x1b[J  \x1b[1;33m{title}\x1b[0m")?;
    for (idx, opt) in options.iter().enumerate() {
        if idx == selected {
            writeln!(out, "  \x1b[1;36m> {opt}\x1b[0m")?;
        } else {
            writeln!(out, "    \x1b[90m{opt}\x1b[0m")?;
        }
    }
    writeln!(
        out,
        "  \x1b[90m↑/↓ Navigate · enter Select · esc Cancel\x1b[0m"
    )?;
    out.flush()
}

/// Interactive Switch Model & Orchestrator panel (`agy`-style).
pub(crate) fn select_model_panel(
    model_names: &[String],
    initial: ModelPanelState,
    out: &mut impl Write,
) -> io::Result<Option<ModelPanelState>> {
    if model_names.is_empty() {
        return Ok(None);
    }

    #[cfg(unix)]
    if let Ok(guard) = RawTermGuard::enable() {
        let res = run_model_panel_raw(model_names, initial, out);
        drop(guard);
        return res;
    }

    Ok(Some(initial))
}

pub(crate) fn select_model_activation(
    model_names: &[String],
    initial: &[bool],
    out: &mut impl Write,
) -> io::Result<Option<Vec<bool>>> {
    if model_names.is_empty() || model_names.len() != initial.len() {
        return Ok(None);
    }

    #[cfg(unix)]
    if let Ok(guard) = RawTermGuard::enable() {
        let res = run_model_activation_raw(model_names, initial.to_vec(), out);
        drop(guard);
        return res;
    }

    Ok(Some(initial.to_vec()))
}

#[cfg(unix)]
fn run_model_activation_raw(
    models: &[String],
    mut enabled: Vec<bool>,
    out: &mut impl Write,
) -> io::Result<Option<Vec<bool>>> {
    let mut stdin = io::stdin().lock();
    let mut selected = 0usize;
    let rows = models.len() + 2;
    draw_model_activation(models, &enabled, selected, out)?;

    let mut byte = [0u8; 1];
    loop {
        if stdin.read(&mut byte)? == 0 {
            clear_rows(rows, out)?;
            return Ok(None);
        }
        match byte[0] {
            b'\r' | b'\n' => {
                clear_rows(rows, out)?;
                return Ok(Some(enabled));
            }
            0x03 => {
                clear_rows(rows, out)?;
                return Ok(None);
            }
            b' ' => enabled[selected] = !enabled[selected],
            0x1b => {
                let mut seq = [0u8; 2];
                if stdin.read(&mut seq[0..1]).unwrap_or(0) == 1 && seq[0] == b'[' {
                    if stdin.read(&mut seq[1..2]).unwrap_or(0) == 1 {
                        match seq[1] {
                            b'A' => selected = selected.checked_sub(1).unwrap_or(models.len() - 1),
                            b'B' => selected = (selected + 1) % models.len(),
                            b'C' | b'D' => enabled[selected] = !enabled[selected],
                            _ => {}
                        }
                    }
                } else {
                    clear_rows(rows, out)?;
                    return Ok(None);
                }
            }
            _ => {}
        }
        write!(out, "\x1b[{rows}A\r")?;
        draw_model_activation(models, &enabled, selected, out)?;
    }
}

#[cfg(unix)]
fn draw_model_activation(
    models: &[String],
    enabled: &[bool],
    selected: usize,
    out: &mut impl Write,
) -> io::Result<()> {
    writeln!(out, "\r\x1b[J  \x1b[1;37mEnable Models\x1b[0m")?;
    for (index, name) in models.iter().enumerate() {
        let marker = if enabled[index] { "ON " } else { "OFF" };
        let pointer = if index == selected { "▸" } else { " " };
        writeln!(out, "  {pointer} [{marker}] {name}")?;
    }
    writeln!(
        out,
        "  \x1b[90m↑/↓ Select · space/←/→ Toggle · enter Save · esc Cancel\x1b[0m"
    )?;
    out.flush()
}

#[cfg(unix)]
fn run_model_panel_raw(
    models: &[String],
    mut st: ModelPanelState,
    out: &mut impl Write,
) -> io::Result<Option<ModelPanelState>> {
    let mut stdin = io::stdin().lock();
    // Rows: Manager, LOG, CODE, OS, routing mode, orchestrator mode.
    let mut focus_row = 0usize;
    let mut focus_effort = false;
    let panel_rows = 10usize;

    draw_model_panel(models, &st, focus_row, focus_effort, out)?;

    let mut byte = [0u8; 1];
    loop {
        if stdin.read(&mut byte)? == 0 {
            clear_rows(panel_rows, out)?;
            return Ok(None);
        }
        match byte[0] {
            b'\r' | b'\n' => {
                clear_rows(panel_rows, out)?;
                return Ok(Some(st));
            }
            0x03 => {
                clear_rows(panel_rows, out)?;
                return Ok(None);
            }
            b'\t' => {
                focus_effort = focus_row < 4 && !focus_effort;
            }
            0x1b => {
                let mut seq = [0u8; 2];
                if stdin.read(&mut seq[0..1]).unwrap_or(0) == 1 && seq[0] == b'[' {
                    if stdin.read(&mut seq[1..2]).unwrap_or(0) == 1 {
                        match seq[1] {
                            b'A' => focus_row = focus_row.checked_sub(1).unwrap_or(5),
                            b'B' => focus_row = (focus_row + 1) % 6,
                            b'C' | b'D' => {
                                let fwd = seq[1] == b'C';
                                apply_panel_delta(
                                    &mut st,
                                    models.len(),
                                    focus_row,
                                    focus_effort,
                                    fwd,
                                );
                            }
                            _ => {}
                        }
                    }
                } else {
                    clear_rows(panel_rows, out)?;
                    return Ok(None);
                }
            }
            _ => {}
        }
        write!(out, "\x1b[{panel_rows}A\r")?;
        draw_model_panel(models, &st, focus_row, focus_effort, out)?;
    }
}

#[cfg(unix)]
fn apply_panel_delta(
    st: &mut ModelPanelState,
    len: usize,
    row: usize,
    focus_effort: bool,
    fwd: bool,
) {
    match row {
        0..=3 => {
            let model_idx = match row {
                0 => &mut st.manager_idx,
                1 => &mut st.log_surgeon_idx,
                2 => &mut st.code_surgeon_idx,
                _ => &mut st.os_surgeon_idx,
            };
            if focus_effort {
                st.model_efforts[*model_idx] = cycle_effort(st.model_efforts[*model_idx], fwd);
            } else {
                *model_idx = if fwd {
                    (*model_idx + 1) % len
                } else {
                    model_idx.checked_sub(1).unwrap_or(len - 1)
                };
                if row == 0 {
                    st.active_idx = *model_idx;
                }
            }
        }
        4 => {
            st.routing_mode = match st.routing_mode {
                AgentRoutingMode::Auto => AgentRoutingMode::Manual,
                AgentRoutingMode::Manual => AgentRoutingMode::Auto,
            }
        }
        5 => st.orchestrator_mode = !st.orchestrator_mode,
        _ => {}
    }
}

#[cfg(unix)]
fn draw_model_panel(
    models: &[String],
    st: &ModelPanelState,
    focus_row: usize,
    focus_effort: bool,
    out: &mut impl Write,
) -> io::Result<()> {
    let manager = draw_role_row(
        models,
        st,
        focus_row,
        focus_effort,
        0,
        "Manager",
        st.manager_idx,
    );
    let log = draw_role_row(
        models,
        st,
        focus_row,
        focus_effort,
        1,
        "LOG Surgeon",
        st.log_surgeon_idx,
    );
    let code = draw_role_row(
        models,
        st,
        focus_row,
        focus_effort,
        2,
        "CODE Surgeon",
        st.code_surgeon_idx,
    );
    let os = draw_role_row(
        models,
        st,
        focus_row,
        focus_effort,
        3,
        "OS Surgeon",
        st.os_surgeon_idx,
    );
    let routing = match st.routing_mode {
        AgentRoutingMode::Auto => "Auto (every ON model analyzes)",
        AgentRoutingMode::Manual => "Manual (assign per role)",
    };
    let orchestrator = if st.orchestrator_mode { "ON" } else { "OFF" };

    writeln!(
        out,
        "\r\x1b[J  \x1b[1;37mSwitch Model & Orchestrator\x1b[0m"
    )?;
    writeln!(out, "  \x1b[90m{}\x1b[0m", "─".repeat(66))?;
    writeln!(out, "  {manager}")?;
    writeln!(out, "  {log}")?;
    writeln!(out, "  {code}")?;
    writeln!(out, "  {os}")?;
    let routing_pointer = if focus_row == 4 { "▸" } else { " " };
    writeln!(
        out,
        "  {routing_pointer} Routing   \x1b[36m◀ [{routing}] ▶\x1b[0m"
    )?;
    let orchestrator_pointer = if focus_row == 5 { "▸" } else { " " };
    writeln!(
        out,
        "  {orchestrator_pointer} Orchestrator  \x1b[36m◀ [{orchestrator}] ▶\x1b[0m"
    )?;
    writeln!(out, "  \x1b[90m{}\x1b[0m", "─".repeat(66))?;
    writeln!(
        out,
        "  \x1b[90m↑/↓ Row · ←/→ Change · tab Model/Effort · enter Save · esc Cancel\x1b[0m"
    )?;
    out.flush()
}

#[cfg(unix)]
fn draw_role_row(
    models: &[String],
    state: &ModelPanelState,
    focus_row: usize,
    focus_effort: bool,
    row: usize,
    label: &str,
    model_idx: usize,
) -> String {
    let name = models.get(model_idx).map(String::as_str).unwrap_or("-");
    let effort = state
        .model_efforts
        .get(model_idx)
        .copied()
        .unwrap_or_default();
    let (bar, label_effort) = render_effort_slider(effort);
    let pointer = if focus_row == row { "▸" } else { " " };
    if focus_row == row && !focus_effort {
        format!(" {pointer} {label:<12} \x1b[1;36m◀ [{name}] ▶\x1b[0m Effort {bar} {label_effort}")
    } else if focus_row == row {
        format!(" {pointer} {label:<12} {name:<20} \x1b[1;36mEffort {bar} {label_effort}\x1b[0m")
    } else {
        format!(" {pointer} {label:<12} {name:<20} \x1b[90mEffort {bar} {label_effort}\x1b[0m")
    }
}

#[cfg(unix)]
fn clear_rows(rows: usize, out: &mut impl Write) -> io::Result<()> {
    write!(out, "\x1b[{rows}A\r\x1b[J")?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_effort_slider_states() {
        assert_eq!(render_effort_slider(EffortLevel::Low).1, "low");
        assert_eq!(render_effort_slider(EffortLevel::Medium).1, "medium");
        assert_eq!(render_effort_slider(EffortLevel::High).1, "high");
    }
}
