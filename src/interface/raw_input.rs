use std::io::{self, Read, Write};
use std::process::{Command, Stdio};

const MAX_VISIBLE_ITEMS: usize = 5;

pub(crate) fn matching_commands<'a>(
    commands: &'a [(&'a str, &'a str)],
    prefix: &str,
) -> Vec<(&'a str, &'a str)> {
    let needle = prefix.split_whitespace().next().unwrap_or(prefix);
    commands
        .iter()
        .copied()
        .filter(|(cmd, _)| cmd.starts_with(needle))
        .collect()
}

pub(crate) fn read_interactive_line(
    commands: &[(&str, &str)],
    history: &[String],
    out: &mut impl Write,
) -> io::Result<Option<String>> {
    #[cfg(unix)]
    {
        if let Ok(guard) = RawTermGuard::enable() {
            let res = read_line_raw(commands, history, out);
            drop(guard);
            return res;
        }
    }

    let _ = history;
    write!(out, "\x1b[1;36m>\x1b[0m ")?;
    out.flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Ok(None);
    }
    Ok(Some(line.trim().to_string()))
}

#[cfg(unix)]
pub(crate) struct RawTermGuard {
    saved_state: String,
}

#[cfg(unix)]
impl RawTermGuard {
    pub(crate) fn enable() -> io::Result<Self> {
        let output = Command::new("stty")
            .arg("-g")
            .stdin(Stdio::inherit())
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other("stty -g failed"));
        }
        let saved_state = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let status = Command::new("stty")
            .args(["-icanon", "-echo", "min", "1", "time", "0"])
            .stdin(Stdio::inherit())
            .status()?;
        if !status.success() {
            return Err(io::Error::other("stty raw mode failed"));
        }
        Ok(Self { saved_state })
    }
}

#[cfg(unix)]
impl Drop for RawTermGuard {
    fn drop(&mut self) {
        let _ = Command::new("stty")
            .arg(&self.saved_state)
            .stdin(Stdio::inherit())
            .status();
    }
}

#[cfg(unix)]
fn read_line_raw(
    commands: &[(&str, &str)],
    history: &[String],
    out: &mut impl Write,
) -> io::Result<Option<String>> {
    let mut stdin = io::stdin().lock();
    let mut buffer = String::new();
    let mut selected: usize = 0;
    let mut history_idx: Option<usize> = None;
    let mut draft = String::new();

    render_prompt_and_menu(&buffer, selected, commands, out)?;

    let mut byte = [0u8; 1];
    loop {
        if stdin.read(&mut byte)? == 0 {
            clear_menu(out)?;
            return Ok(None);
        }

        match byte[0] {
            b'\r' | b'\n' => {
                if buffer.starts_with('/') && !buffer.contains(' ') {
                    let matches = matching_commands(commands, &buffer);
                    if let Some((cmd, _)) = matches.get(selected) {
                        let base_cmd = cmd.split_whitespace().next().unwrap_or(cmd);
                        if base_cmd == "/init-case" {
                            buffer = format!("{base_cmd} ");
                            selected = 0;
                            render_prompt_and_menu(&buffer, selected, commands, out)?;
                            continue;
                        }
                        if buffer == "/" || base_cmd != buffer {
                            buffer = base_cmd.to_string();
                        }
                    }
                }
                clear_menu_and_commit(&buffer, out)?;
                return Ok(Some(buffer.trim().to_string()));
            }
            0x03 => {
                clear_menu_and_commit("", out)?;
                return Ok(Some("/exit".to_string()));
            }
            0x04 => {
                if buffer.is_empty() {
                    clear_menu_and_commit("", out)?;
                    return Ok(None);
                }
            }
            0x7f | 0x08 => {
                buffer.pop();
                selected = 0;
                history_idx = None;
            }
            b'\t' => {
                if buffer.starts_with('/') {
                    let matches = matching_commands(commands, &buffer);
                    if let Some((cmd, _)) = matches.get(selected) {
                        let base_cmd = cmd.split_whitespace().next().unwrap_or(cmd);
                        buffer = if cmd.contains('<') {
                            format!("{base_cmd} ")
                        } else {
                            base_cmd.to_string()
                        };
                        selected = 0;
                        history_idx = None;
                    }
                }
            }
            0x1b => {
                let mut seq = [0u8; 2];
                if stdin.read(&mut seq[0..1]).unwrap_or(0) == 1 && seq[0] == b'[' {
                    if stdin.read(&mut seq[1..2]).unwrap_or(0) == 1 {
                        let menu_open = buffer.starts_with('/')
                            && !buffer.contains(' ')
                            && !matching_commands(commands, &buffer).is_empty();
                        if menu_open && history_idx.is_none() {
                            let matches_len = matching_commands(commands, &buffer).len().max(1);
                            match seq[1] {
                                b'A' => {
                                    selected = selected.checked_sub(1).unwrap_or(matches_len - 1);
                                }
                                b'B' => {
                                    selected = (selected + 1) % matches_len;
                                }
                                _ => {}
                            }
                        } else if !history.is_empty() {
                            match seq[1] {
                                b'A' => {
                                    let next = match history_idx {
                                        None => {
                                            draft = buffer.clone();
                                            history.len() - 1
                                        }
                                        Some(i) => i.saturating_sub(1),
                                    };
                                    history_idx = Some(next);
                                    buffer = history[next].clone();
                                    selected = 0;
                                }
                                b'B' => {
                                    if let Some(i) = history_idx {
                                        if i + 1 < history.len() {
                                            let next = i + 1;
                                            history_idx = Some(next);
                                            buffer = history[next].clone();
                                        } else {
                                            history_idx = None;
                                            buffer = draft.clone();
                                        }
                                        selected = 0;
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                } else {
                    buffer.clear();
                    selected = 0;
                    history_idx = None;
                }
            }
            ch if (0x20..=0x7e).contains(&ch) => {
                buffer.push(ch as char);
                selected = 0;
                history_idx = None;
            }
            _ => {}
        }

        render_prompt_and_menu(&buffer, selected, commands, out)?;
    }
}

#[cfg(unix)]
fn render_prompt_and_menu(
    buffer: &str,
    selected: usize,
    commands: &[(&str, &str)],
    out: &mut impl Write,
) -> io::Result<()> {
    let rendered = format_prompt_buffer(buffer);
    write!(out, "\r\x1b[J\x1b[1;36m>\x1b[0m {rendered}")?;

    writeln!(out)?;
    let mut rows_below = 1usize;
    write!(out, "\x1b[90m{}\x1b[0m", "─".repeat(72))?;

    if buffer.starts_with('/') && !buffer.contains(' ') {
        let matches = matching_commands(commands, buffer);
        if !matches.is_empty() {
            let total = matches.len();
            let clamped = selected.min(total - 1);
            let win_start = clamped.saturating_sub(MAX_VISIBLE_ITEMS - 1);
            let win_end = (win_start + MAX_VISIBLE_ITEMS).min(total);

            if win_start > 0 {
                writeln!(out)?;
                rows_below += 1;
                write!(out, "  \x1b[90m↑ {win_start} more\x1b[0m")?;
            }

            for (idx, (cmd, desc)) in matches[win_start..win_end].iter().enumerate() {
                let abs_idx = win_start + idx;
                let short_cmd = truncate_str(cmd, 26);
                let short_desc = truncate_str(desc, 36);
                writeln!(out)?;
                rows_below += 1;
                if abs_idx == clamped {
                    write!(out, "\x1b[1;36m> {short_cmd:<26}\x1b[0m {short_desc}")?;
                } else {
                    write!(out, "  \x1b[36m{short_cmd:<26}\x1b[0m \x1b[90m{short_desc}\x1b[0m")?;
                }
            }

            let below_more = total.saturating_sub(win_end);
            if below_more > 0 {
                writeln!(out)?;
                rows_below += 1;
                write!(out, "  \x1b[90m↓ {below_more} more\x1b[0m")?;
            }

            writeln!(out)?;
            rows_below += 1;
            write!(
                out,
                "  \x1b[90m↑/↓ Navigate · enter Select · tab Complete · esc Clear\x1b[0m"
            )?;
        }
    }

    if rows_below > 0 {
        write!(out, "\x1b[{rows_below}A")?;
    }
    let col = 2 + buffer.len();
    write!(out, "\r\x1b[{col}C")?;
    out.flush()
}

fn truncate_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{prefix}…")
    }
}

#[cfg(unix)]
fn clear_menu(out: &mut impl Write) -> io::Result<()> {
    writeln!(out, "\r\x1b[J")?;
    out.flush()
}

fn format_prompt_buffer(buffer: &str) -> String {
    if !buffer.starts_with('/') {
        return buffer.to_string();
    }
    match buffer.find(char::is_whitespace) {
        Some(idx) => {
            let (cmd, rest) = buffer.split_at(idx);
            format!("\x1b[1;38;5;39m{cmd}\x1b[0m{rest}")
        }
        None => format!("\x1b[1;38;5;39m{buffer}\x1b[0m"),
    }
}

#[cfg(unix)]
fn clear_menu_and_commit(buffer: &str, out: &mut impl Write) -> io::Result<()> {
    let rendered = format_prompt_buffer(buffer);
    writeln!(out, "\r\x1b[J\x1b[1;36m>\x1b[0m {rendered}")?;
    writeln!(out, "\x1b[90m{}\x1b[0m", "─".repeat(72))?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_slash_commands_by_prefix() {
        let cmds = [("/help", "Help"), ("/init-case", "Init"), ("/triage", "Triage")];
        let matched = matching_commands(&cmds, "/tr");
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].0, "/triage");
        assert_eq!(matching_commands(&cmds, "/").len(), 3);
    }

    #[test]
    fn highlights_slash_command_token_only() {
        assert_eq!(format_prompt_buffer("hello"), "hello");
        assert_eq!(
            format_prompt_buffer("/init-case"),
            "\x1b[1;38;5;39m/init-case\x1b[0m"
        );
        assert_eq!(
            format_prompt_buffer("/init-case /home/user/report.txt"),
            "\x1b[1;38;5;39m/init-case\x1b[0m /home/user/report.txt"
        );
    }
}
