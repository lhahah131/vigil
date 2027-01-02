#[cfg(unix)]
use std::io::{self, Write};
#[cfg(unix)]
use std::process::{Command, Stdio};

#[cfg(unix)]
use super::raw_input::{
    MAX_VISIBLE_ITEMS, active_at_token, active_slash_token, matching_at_paths, matching_commands,
};

#[cfg(unix)]
fn rewind_prompt_start(prev_cursor_row: usize, out: &mut impl Write) -> io::Result<()> {
    if prev_cursor_row > 0 {
        write!(out, "\x1b[{prev_cursor_row}A")?;
    }
    write!(out, "\r\x1b[J")
}

#[cfg(unix)]
pub(super) fn render_prompt_and_menu(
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

#[cfg(unix)]
fn truncate_str(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let prefix: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{prefix}…")
    }
}

#[cfg(unix)]
pub(super) fn clear_menu(prev_cursor_row: usize, out: &mut impl Write) -> io::Result<()> {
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

pub(super) fn format_prompt_buffer(buffer: &str) -> String {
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
pub(super) fn clear_menu_and_commit(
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
