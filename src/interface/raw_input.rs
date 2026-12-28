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

pub(crate) fn active_at_token(buffer: &str) -> Option<(usize, &str)> {
    if buffer.is_empty() || buffer.ends_with(char::is_whitespace) {
        return None;
    }
    let start = buffer
        .rfind(char::is_whitespace)
        .map(|i| i + 1)
        .unwrap_or(0);
    let token = &buffer[start..];
    token.strip_prefix('@').map(|q| (start, q))
}

pub(crate) fn active_slash_token(buffer: &str) -> Option<(usize, &str)> {
    if buffer.is_empty() || buffer.ends_with(char::is_whitespace) {
        return None;
    }
    let start = buffer
        .rfind(char::is_whitespace)
        .map(|i| i + 1)
        .unwrap_or(0);
    let token = &buffer[start..];
    if token.starts_with('/') {
        Some((start, token))
    } else {
        None
    }
}

#[cfg(unix)]
fn matching_at_paths(query: &str) -> Vec<(String, String)> {
    let mut results: Vec<(bool, String, String)> = Vec::new();
    if query.is_empty() {
        if let Ok(entries) = std::fs::read_dir("/mnt") {
            let mut drives: Vec<String> = entries
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().into_owned();
                    let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
                    if is_dir && name.len() == 1 && name.chars().all(|c| c.is_ascii_alphabetic()) {
                        Some(format!("/mnt/{name}/"))
                    } else {
                        None
                    }
                })
                .collect();
            drives.sort();
            for d in drives {
                results.push((true, d, "[drive]".to_string()));
            }
        }
        if let Some(home) = dirs::home_dir() {
            let ctf = home.join("ctf");
            if ctf.is_dir() {
                results.push((true, format!("{}/", ctf.display()), "[dir]".to_string()));
            }
            results.push((true, format!("{}/", home.display()), "[home]".to_string()));
        }
        if let Ok(cwd) = std::env::current_dir() {
            results.push((true, format!("{}/", cwd.display()), "[cwd]".to_string()));
        }
        return results.into_iter().map(|(_, p, k)| (p, k)).collect();
    }

    let normalized = crate::core::init_case::normalize_evidence_path(query);
    let ends_with_sep = query.ends_with('/') || query.ends_with('\\');
    let (scan_dir, prefix) = if ends_with_sep {
        (normalized.clone(), String::new())
    } else {
        let parent = normalized
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .map(std::path::Path::to_path_buf)
            .unwrap_or_else(|| std::path::PathBuf::from("."));
        let name = normalized
            .file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default();
        (parent, name)
    };

    if let Ok(entries) = std::fs::read_dir(&scan_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') && !prefix.starts_with('.') {
                continue;
            }
            if !prefix.is_empty() && !name.to_lowercase().starts_with(&prefix) {
                continue;
            }
            let is_dir = entry.file_type().map(|t| t.is_dir()).unwrap_or(false);
            let mut full = entry.path().display().to_string();
            if is_dir && !full.ends_with('/') {
                full.push('/');
            }
            let kind = if is_dir { "[dir]" } else { "[file]" };
            results.push((is_dir, full, kind.to_string()));
        }
    }

    results.sort_by(|a, b| (!a.0, a.1.to_lowercase()).cmp(&(!b.0, b.1.to_lowercase())));
    results.truncate(25);
    results.into_iter().map(|(_, p, k)| (p, k)).collect()
}

#[cfg(unix)]
fn apply_at_selection(buffer: &str, start: usize, picked: &str) -> String {
    format!("{}@{picked}", &buffer[..start])
}

fn move_cursor_left(buffer: &str, cursor: &mut usize) {
    if *cursor > 0 {
        *cursor = buffer[..*cursor]
            .char_indices()
            .next_back()
            .map(|(index, _)| index)
            .unwrap_or(0);
    }
}

fn move_cursor_right(buffer: &str, cursor: &mut usize) {
    if *cursor < buffer.len() {
        *cursor += buffer[*cursor..]
            .chars()
            .next()
            .map(char::len_utf8)
            .unwrap_or(0);
    }
}

fn delete_before_cursor(buffer: &mut String, cursor: &mut usize) {
    if *cursor == 0 {
        return;
    }
    let start = buffer[..*cursor]
        .char_indices()
        .next_back()
        .map(|(index, _)| index)
        .unwrap_or(0);
    buffer.replace_range(start..*cursor, "");
    *cursor = start;
}

fn delete_at_cursor(buffer: &mut String, cursor: usize) {
    if cursor < buffer.len() {
        let end = cursor
            + buffer[cursor..]
                .chars()
                .next()
                .map(char::len_utf8)
                .unwrap_or(0);
        buffer.replace_range(cursor..end, "");
    }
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
    let mut cursor: usize = 0;
    let mut selected: usize = 0;
    let mut history_idx: Option<usize> = None;
    let mut draft = String::new();
    let mut prev_cursor_row: usize = 0;

    prev_cursor_row =
        render_prompt_and_menu(&buffer, cursor, selected, commands, prev_cursor_row, out)?;

    let mut byte = [0u8; 1];
    loop {
        if stdin.read(&mut byte)? == 0 {
            clear_menu(prev_cursor_row, out)?;
            return Ok(None);
        }

        match byte[0] {
            b'\r' | b'\n' => {
                if let Some((start, query)) = active_at_token(&buffer) {
                    let matches = matching_at_paths(query);
                    if let Some((picked, _)) = matches.get(selected) {
                        let replaced = apply_at_selection(&buffer, start, picked);
                        if replaced != buffer {
                            buffer = if picked.ends_with('/') {
                                replaced
                            } else {
                                format!("{replaced} ")
                            };
                            cursor = buffer.len();
                            selected = 0;
                            prev_cursor_row = render_prompt_and_menu(
                                &buffer,
                                cursor,
                                selected,
                                commands,
                                prev_cursor_row,
                                out,
                            )?;
                            continue;
                        }
                    }
                } else if let Some((start, slash)) = active_slash_token(&buffer) {
                    let matches = matching_commands(commands, slash);
                    if let Some((cmd, _)) = matches.get(selected) {
                        let base_cmd = cmd.split_whitespace().next().unwrap_or(cmd);
                        if command_needs_arg_on_enter(cmd, slash) {
                            buffer = format!("{}{base_cmd} ", &buffer[..start]);
                            cursor = buffer.len();
                            selected = 0;
                            prev_cursor_row = render_prompt_and_menu(
                                &buffer,
                                cursor,
                                selected,
                                commands,
                                prev_cursor_row,
                                out,
                            )?;
                            continue;
                        }
                        if slash == "/" || base_cmd != slash {
                            buffer = format!("{}{base_cmd}", &buffer[..start]);
                        }
                    }
                }
                clear_menu_and_commit(&buffer, prev_cursor_row, out)?;
                return Ok(Some(buffer.trim().to_string()));
            }
            0x03 => {
                clear_menu_and_commit("", prev_cursor_row, out)?;
                return Ok(Some("/exit".to_string()));
            }
            0x04 => {
                if buffer.is_empty() {
                    clear_menu_and_commit("", prev_cursor_row, out)?;
                    return Ok(None);
                }
            }
            0x01 => {
                cursor = 0;
                selected = 0;
                history_idx = None;
            }
            0x05 => {
                cursor = buffer.len();
                selected = 0;
                history_idx = None;
            }
            0x7f | 0x08 => {
                delete_before_cursor(&mut buffer, &mut cursor);
                selected = 0;
                history_idx = None;
            }
            b'\t' => {
                if let Some((start, query)) = active_at_token(&buffer) {
                    let matches = matching_at_paths(query);
                    if let Some((picked, _)) = matches.get(selected) {
                        buffer = apply_at_selection(&buffer, start, picked);
                        cursor = buffer.len();
                        selected = 0;
                        history_idx = None;
                    }
                } else if let Some((start, slash)) = active_slash_token(&buffer) {
                    let matches = matching_commands(commands, slash);
                    if let Some((cmd, _)) = matches.get(selected) {
                        let base_cmd = cmd.split_whitespace().next().unwrap_or(cmd);
                        let suffix = if cmd.contains('<') {
                            format!("{base_cmd} ")
                        } else {
                            base_cmd.to_string()
                        };
                        buffer = format!("{}{suffix}", &buffer[..start]);
                        cursor = buffer.len();
                        selected = 0;
                        history_idx = None;
                    }
                }
            }
            0x1b => {
                let mut seq = [0u8; 2];
                if stdin.read(&mut seq[0..1]).unwrap_or(0) == 1 && seq[0] == b'[' {
                    if stdin.read(&mut seq[1..2]).unwrap_or(0) == 1 {
                        let menu_len = if let Some((_, query)) = active_at_token(&buffer) {
                            matching_at_paths(query).len()
                        } else if let Some((_, slash)) = active_slash_token(&buffer) {
                            matching_commands(commands, slash).len()
                        } else {
                            0
                        };
                        match seq[1] {
                            b'C' => {
                                move_cursor_right(&buffer, &mut cursor);
                                selected = 0;
                                history_idx = None;
                            }
                            b'D' => {
                                move_cursor_left(&buffer, &mut cursor);
                                selected = 0;
                                history_idx = None;
                            }
                            b'H' => {
                                cursor = 0;
                                selected = 0;
                                history_idx = None;
                            }
                            b'F' => {
                                cursor = buffer.len();
                                selected = 0;
                                history_idx = None;
                            }
                            b'1' | b'3' | b'4' => {
                                let mut suffix = [0u8; 1];
                                if stdin.read(&mut suffix).unwrap_or(0) == 1 && suffix[0] == b'~' {
                                    if seq[1] == b'1' {
                                        cursor = 0;
                                    } else if seq[1] == b'4' {
                                        cursor = buffer.len();
                                    } else {
                                        delete_at_cursor(&mut buffer, cursor);
                                        selected = 0;
                                        history_idx = None;
                                    }
                                }
                            }
                            b'A' | b'B' if menu_len > 0 && history_idx.is_none() => {
                                if seq[1] == b'A' {
                                    selected = selected.checked_sub(1).unwrap_or(menu_len - 1);
                                } else {
                                    selected = (selected + 1) % menu_len;
                                }
                            }
                            b'A' | b'B' if !history.is_empty() => {
                                if seq[1] == b'A' {
                                    let next = match history_idx {
                                        None => {
                                            draft = buffer.clone();
                                            history.len() - 1
                                        }
                                        Some(i) => i.saturating_sub(1),
                                    };
                                    history_idx = Some(next);
                                    buffer = history[next].clone();
                                    cursor = buffer.len();
                                    selected = 0;
                                } else if let Some(i) = history_idx {
                                    if i + 1 < history.len() {
                                        let next = i + 1;
                                        history_idx = Some(next);
                                        buffer = history[next].clone();
                                    } else {
                                        history_idx = None;
                                        buffer = draft.clone();
                                    }
                                    cursor = buffer.len();
                                    selected = 0;
                                }
                            }
                            _ => {}
                        }
                    }
                } else {
                    buffer.clear();
                    cursor = 0;
                    selected = 0;
                    history_idx = None;
                }
            }
            ch if (0x20..=0x7e).contains(&ch) => {
                buffer.insert(cursor, ch as char);
                cursor += 1;
                selected = 0;
                history_idx = None;
            }
            _ => {}
        }

        prev_cursor_row =
            render_prompt_and_menu(&buffer, cursor, selected, commands, prev_cursor_row, out)?;
    }
}

#[cfg(unix)]
fn rewind_prompt_start(prev_cursor_row: usize, out: &mut impl Write) -> io::Result<()> {
    if prev_cursor_row > 0 {
        write!(out, "\x1b[{prev_cursor_row}A")?;
    }
    write!(out, "\r\x1b[J")
}

#[cfg(unix)]
fn render_prompt_and_menu(
    buffer: &str,
    cursor: usize,
    selected: usize,
    commands: &[(&str, &str)],
    prev_cursor_row: usize,
    out: &mut impl Write,
) -> io::Result<usize> {
    let width = terminal_width().max(20);
    let rendered = format_prompt_buffer(buffer);
    rewind_prompt_start(prev_cursor_row, out)?;
    write!(out, "\x1b[1;36m>\x1b[0m {rendered}")?;

    let visible_len = 2 + buffer.chars().count();
    let end_row = visible_len / width;
    let cursor_chars = buffer[..cursor].chars().count();
    let cursor_offset = 2 + cursor_chars;
    let cursor_row = cursor_offset / width;
    let cursor_col = cursor_offset % width;

    writeln!(out)?;
    let mut rows_below = 1usize;
    write!(out, "\x1b[90m{}\x1b[0m", "─".repeat(width))?;

    let menu_items: Vec<(String, String)> = if let Some((_, query)) = active_at_token(buffer) {
        matching_at_paths(query)
    } else if let Some((_, slash)) = active_slash_token(buffer) {
        matching_commands(commands, slash)
            .into_iter()
            .map(|(c, d)| (c.to_string(), d.to_string()))
            .collect()
    } else {
        Vec::new()
    };

    if !menu_items.is_empty() {
        let total = menu_items.len();
        let clamped = selected.min(total - 1);
        let win_start = clamped.saturating_sub(MAX_VISIBLE_ITEMS - 1);
        let win_end = (win_start + MAX_VISIBLE_ITEMS).min(total);

        if win_start > 0 {
            writeln!(out)?;
            rows_below += 1;
            write!(out, "  \x1b[90m↑ {win_start} more\x1b[0m")?;
        }

        for (idx, (item, desc)) in menu_items[win_start..win_end].iter().enumerate() {
            let abs_idx = win_start + idx;
            let short_item = truncate_str(item, 44);
            let short_desc = truncate_str(desc, 22);
            writeln!(out)?;
            rows_below += 1;
            if abs_idx == clamped {
                write!(out, "\x1b[1;36m> {short_item:<44}\x1b[0m {short_desc}")?;
            } else {
                write!(
                    out,
                    "  \x1b[36m{short_item:<44}\x1b[0m \x1b[90m{short_desc}\x1b[0m"
                )?;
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
            "  \x1b[90m←/→ Move · home/end · backspace/delete · ↑/↓ Select · tab Complete · esc Clear\x1b[0m"
        )?;
    }

    let rows_to_cursor = rows_below + end_row.saturating_sub(cursor_row);
    if rows_to_cursor > 0 {
        write!(out, "\x1b[{rows_to_cursor}A")?;
    }
    write!(out, "\r")?;
    if cursor_col > 0 {
        write!(out, "\x1b[{cursor_col}C")?;
    }
    out.flush()?;
    Ok(cursor_row)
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
fn clear_menu(prev_cursor_row: usize, out: &mut impl Write) -> io::Result<()> {
    rewind_prompt_start(prev_cursor_row, out)?;
    writeln!(out)?;
    out.flush()
}

pub(crate) fn terminal_width() -> usize {
    if let Some(cols) = std::env::var("COLUMNS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n >= 20)
    {
        return cols;
    }
    #[cfg(unix)]
    if let Ok(output) = Command::new("stty")
        .arg("size")
        .stdin(Stdio::inherit())
        .output()
        && output.status.success()
    {
        let text = String::from_utf8_lossy(&output.stdout);
        if let Some(cols) = text
            .split_whitespace()
            .nth(1)
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n >= 20)
        {
            return cols;
        }
    }
    72
}

pub(crate) fn divider_line() -> String {
    "─".repeat(terminal_width())
}

fn format_prompt_buffer(buffer: &str) -> String {
    let mut out = String::with_capacity(buffer.len() + 32);
    let mut chars = buffer.char_indices().peekable();
    while let Some((start, ch)) = chars.next() {
        if ch.is_whitespace() {
            out.push(ch);
            continue;
        }
        let mut end = start + ch.len_utf8();
        while let Some(&(idx, next_ch)) = chars.peek() {
            if next_ch.is_whitespace() {
                break;
            }
            end = idx + next_ch.len_utf8();
            chars.next();
        }
        let token = &buffer[start..end];
        if token.starts_with('@') {
            out.push_str("\x1b[1;38;5;114m");
            out.push_str(token);
            out.push_str("\x1b[0m");
        } else if token.starts_with('/') && !token[1..].contains('/') {
            out.push_str("\x1b[1;38;5;39m");
            out.push_str(token);
            out.push_str("\x1b[0m");
        } else {
            out.push_str(token);
        }
    }
    out
}

#[cfg(unix)]
fn clear_menu_and_commit(
    buffer: &str,
    prev_cursor_row: usize,
    out: &mut impl Write,
) -> io::Result<()> {
    let rendered = format_prompt_buffer(buffer);
    rewind_prompt_start(prev_cursor_row, out)?;
    writeln!(out, "\x1b[1;36m>\x1b[0m {rendered}")?;
    writeln!(out, "\x1b[90m{}\x1b[0m", divider_line())?;
    out.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filters_slash_commands_by_prefix() {
        let cmds = [
            ("/help", "Help"),
            ("/init-case", "Init"),
            ("/triage", "Triage"),
        ];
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
        assert_eq!(
            format_prompt_buffer("@/home/user/report.txt /orchestrator on"),
            "\x1b[1;38;5;114m@/home/user/report.txt\x1b[0m \x1b[1;38;5;39m/orchestrator\x1b[0m on"
        );
    }

    #[test]
    fn detects_active_at_token() {
        assert_eq!(active_at_token(""), None);
        assert_eq!(active_at_token("investigasi "), None);
        assert_eq!(active_at_token("investigasi @"), Some((12, "")));
        assert_eq!(
            active_at_token("investigasi @/mnt/d/ev"),
            Some((12, "/mnt/d/ev"))
        );
        assert_eq!(active_at_token("investigasi @/mnt/d/ev "), None);
    }

    #[test]
    fn cursor_editing_inserts_and_deletes_at_character_boundaries() {
        let mut buffer = "aéz".to_string();
        let mut cursor = "aé".len();

        move_cursor_left(&buffer, &mut cursor);
        buffer.insert(cursor, 'x');
        cursor += 1;
        assert_eq!(buffer, "axéz");

        delete_before_cursor(&mut buffer, &mut cursor);
        assert_eq!(buffer, "aéz");
        assert_eq!(cursor, 1);

        delete_at_cursor(&mut buffer, cursor);
        assert_eq!(buffer, "az");
    }

    #[test]
    fn command_needs_arg_on_enter_waits_for_required_args_and_prompt_tags() {
        assert!(command_needs_arg_on_enter("/install-tool <tool|pkg|git_url>", "/"));
        assert!(command_needs_arg_on_enter("/install-tool <tool|pkg|git_url>", "/inst"));
        assert!(command_needs_arg_on_enter("/init-case [id] <path>", "/init"));
        assert!(command_needs_arg_on_enter("/web <query|https_url>", "/w"));
        assert!(command_needs_arg_on_enter("/export <json|csv>", "/e"));
        assert!(command_needs_arg_on_enter("/log-triage", "/log"));

        assert!(!command_needs_arg_on_enter("/help", "/"));
        assert!(!command_needs_arg_on_enter("/capabilities", "/cap"));
        assert!(!command_needs_arg_on_enter("/delta", "/d"));
        assert!(!command_needs_arg_on_enter("/model <name>", "/mod"));
        assert!(!command_needs_arg_on_enter("/install-tool <tool|pkg|git_url>", "/install-tool"));
    }
}

fn command_needs_arg_on_enter(cmd_label: &str, slash: &str) -> bool {
    let base_cmd = cmd_label.split_whitespace().next().unwrap_or(cmd_label);
    if base_cmd == slash {
        return false;
    }
    let is_builtin = super::tui_commands::SLASH_COMMANDS
        .iter()
        .any(|(cmd, _)| cmd.split_whitespace().next() == Some(base_cmd));
    if !is_builtin {
        // Inline prompt tag (e.g. /log-triage): wait for operator task text.
        return true;
    }
    if base_cmd == "/model" {
        // Opens interactive model/orchestrator panel when invoked without an argument.
        return false;
    }
    cmd_label.contains('<')
}
