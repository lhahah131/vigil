use std::io::{self, Read, Write};

use crate::core::config::EffortLevel;

#[cfg(unix)]
use super::raw_input::RawTermGuard;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ModelPanelState {
    pub active_idx: usize,
    pub manager_idx: usize,
    pub surgeon_idx: usize,
    pub manager_effort: EffortLevel,
    pub surgeon_effort: EffortLevel,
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
    writeln!(out, "  \x1b[90m↑/↓ Navigate · enter Select · esc Cancel\x1b[0m")?;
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

#[cfg(unix)]
fn run_model_panel_raw(
    models: &[String],
    mut st: ModelPanelState,
    out: &mut impl Write,
) -> io::Result<Option<ModelPanelState>> {
    let mut stdin = io::stdin().lock();
    // Rows: 0 = Manager, 1 = Surgeons, 2 = Single/Orchestrator mode
    let mut focus_row = 0usize;
    let mut focus_effort = false;
    let panel_rows = 7usize;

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
                focus_effort = !focus_effort;
            }
            0x1b => {
                let mut seq = [0u8; 2];
                if stdin.read(&mut seq[0..1]).unwrap_or(0) == 1 && seq[0] == b'[' {
                    if stdin.read(&mut seq[1..2]).unwrap_or(0) == 1 {
                        match seq[1] {
                            b'A' => focus_row = focus_row.checked_sub(1).unwrap_or(2),
                            b'B' => focus_row = (focus_row + 1) % 3,
                            b'C' | b'D' => {
                                let fwd = seq[1] == b'C';
                                apply_panel_delta(&mut st, models.len(), focus_row, focus_effort, fwd);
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
        0 => {
            if focus_effort {
                st.manager_effort = cycle_effort(st.manager_effort, fwd);
            } else {
                st.manager_idx = if fwd {
                    (st.manager_idx + 1) % len
                } else {
                    st.manager_idx.checked_sub(1).unwrap_or(len - 1)
                };
                st.active_idx = st.manager_idx;
            }
        }
        1 => {
            if focus_effort {
                st.surgeon_effort = cycle_effort(st.surgeon_effort, fwd);
            } else {
                st.surgeon_idx = if fwd {
                    (st.surgeon_idx + 1) % len
                } else {
                    st.surgeon_idx.checked_sub(1).unwrap_or(len - 1)
                };
            }
        }
        2 => st.orchestrator_mode = !st.orchestrator_mode,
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
    let mgr_name = models.get(st.manager_idx).map(String::as_str).unwrap_or("-");
    let sur_name = models.get(st.surgeon_idx).map(String::as_str).unwrap_or("-");
    let (mgr_bar, mgr_lbl) = render_effort_slider(st.manager_effort);
    let (sur_bar, sur_lbl) = render_effort_slider(st.surgeon_effort);
    let mode_lbl = if st.orchestrator_mode {
        "Orchestrator (Manager + Surgeons)"
    } else {
        "Single Model"
    };

    writeln!(out, "\r\x1b[J  \x1b[1;37mSwitch Model & Orchestrator\x1b[0m")?;
    writeln!(out, "  \x1b[90m{}\x1b[0m", "─".repeat(66))?;

    let p0 = if focus_row == 0 { "\x1b[1;36m▸\x1b[0m" } else { " " };
    let m0 = if focus_row == 0 && !focus_effort {
        format!("\x1b[1;36m◀ [{mgr_name}] ▶\x1b[0m")
    } else {
        format!("  {mgr_name}  ")
    };
    let e0 = if focus_row == 0 && focus_effort {
        format!("\x1b[1;36m{mgr_bar}  {mgr_lbl}\x1b[0m")
    } else {
        format!("\x1b[90m{mgr_bar}  {mgr_lbl}\x1b[0m")
    };
    writeln!(out, "  {p0} Manager   {m0:<24} Effort  {e0}")?;

    let p1 = if focus_row == 1 { "\x1b[1;36m▸\x1b[0m" } else { " " };
    let m1 = if focus_row == 1 && !focus_effort {
        format!("\x1b[1;36m◀ [{sur_name}] ▶\x1b[0m")
    } else {
        format!("  {sur_name}  ")
    };
    let e1 = if focus_row == 1 && focus_effort {
        format!("\x1b[1;36m{sur_bar}  {sur_lbl}\x1b[0m")
    } else {
        format!("\x1b[90m{sur_bar}  {sur_lbl}\x1b[0m")
    };
    writeln!(out, "  {p1} Surgeons  {m1:<24} Effort  {e1}")?;

    let p2 = if focus_row == 2 { "\x1b[1;36m▸\x1b[0m" } else { " " };
    writeln!(out, "  {p2} Routing   \x1b[36m◀ [{mode_lbl}] ▶\x1b[0m")?;
    writeln!(out, "  \x1b[90m{}\x1b[0m", "─".repeat(66))?;
    writeln!(
        out,
        "  \x1b[90m↑/↓ Row · ←/→ Change · tab Model/Effort · enter Save · esc Cancel\x1b[0m"
    )?;
    out.flush()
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
