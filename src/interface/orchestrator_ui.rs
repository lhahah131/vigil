use std::io::{self, IsTerminal, Write};
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

pub(crate) const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub(crate) fn role_tag(role: &str) -> (&'static str, &'static str) {
    match role {
        "think" => ("THINK", "\x1b[38;5;246m"),
        "manager" => ("MGR", "\x1b[1;36m"),
        "log_surgeon" => ("LOG", "\x1b[38;5;44m"),
        "code_surgeon" => ("CODE", "\x1b[38;5;44m"),
        "os_surgeon" => ("OS", "\x1b[38;5;44m"),
        "surgeons" => ("SURG", "\x1b[38;5;44m"),
        "fallback" => ("RETRY", "\x1b[33m"),
        "cmd" => ("CMD", "\x1b[38;5;214m"),
        "web" => ("WEB", "\x1b[38;5;39m"),
        _ => ("SYS", "\x1b[90m"),
    }
}

#[cfg(unix)]
struct CancelKeyGuard {
    saved_stty: Option<String>,
    tty: Option<std::fs::File>,
}

#[cfg(unix)]
impl CancelKeyGuard {
    fn enter() -> Self {
        let saved = std::process::Command::new("stty")
            .arg("-g")
            .stdin(
                std::fs::File::open("/dev/tty")
                    .ok()
                    .map(std::process::Stdio::from)
                    .unwrap_or_else(std::process::Stdio::inherit),
            )
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string());
        if saved.is_some()
            && let Ok(f) = std::fs::File::open("/dev/tty")
        {
            let _ = std::process::Command::new("stty")
                .args(["-echo", "-icanon", "-isig", "min", "0", "time", "0"])
                .stdin(std::process::Stdio::from(f))
                .status();
        }
        let tty = std::fs::File::open("/dev/tty").ok();
        Self {
            saved_stty: saved,
            tty,
        }
    }

    fn poll_cancel(&mut self) -> bool {
        use std::io::Read;
        let Some(ref mut f) = self.tty else {
            return false;
        };
        let mut buf = [0u8; 1];
        matches!(f.read(&mut buf), Ok(1)) && matches!(buf[0], 0x1b | 0x03)
    }
}

#[cfg(unix)]
impl Drop for CancelKeyGuard {
    fn drop(&mut self) {
        if let Some(ref mode) = self.saved_stty
            && let Ok(f) = std::fs::File::open("/dev/tty")
        {
            let _ = std::process::Command::new("stty")
                .arg(mode)
                .stdin(std::process::Stdio::from(f))
                .status();
        }
    }
}

pub(crate) fn run_with_spinner<T, F, W: Write>(role: &str, message: &str, out: &mut W, work: F) -> T
where
    F: FnOnce() -> T + Send,
    T: Send,
{
    crate::agents::llm_client::reset_cancel();
    if !io::stdout().is_terminal() {
        return work();
    }

    let (tag, color) = role_tag(role);
    let done = Arc::new(AtomicBool::new(false));
    let done_flag = Arc::clone(&done);
    let msg = message.to_string();

    let result = thread::scope(|scope| {
        let handle = scope.spawn(move || {
            let mut idx = 0usize;
            let mut stdout = io::stdout();
            #[cfg(unix)]
            let mut cancel_guard = CancelKeyGuard::enter();
            while !done_flag.load(Ordering::Relaxed) {
                #[cfg(unix)]
                if cancel_guard.poll_cancel() {
                    crate::agents::llm_client::request_cancel();
                    let _ = write!(stdout, "\r\x1b[2K  \x1b[33m!\x1b[0m cancelling...");
                    let _ = stdout.flush();
                    break;
                }
                let frame = SPINNER_FRAMES[idx % SPINNER_FRAMES.len()];
                let _ = write!(
                    stdout,
                    "\r\x1b[2K  \x1b[36m{frame}\x1b[0m {color}{tag:<5}\x1b[0m {msg} \x1b[90m(Esc/Ctrl+C stop)\x1b[0m"
                );
                let _ = stdout.flush();
                idx = idx.wrapping_add(1);
                thread::sleep(Duration::from_millis(90));
            }
        });
        let value = std::panic::catch_unwind(AssertUnwindSafe(work));
        done.store(true, Ordering::Relaxed);
        let _ = handle.join();
        value
    });

    let _ = write!(out, "\r\x1b[2K");
    let _ = out.flush();
    match result {
        Ok(value) => value,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

pub(crate) fn run_model_request_with_spinner<T, F, W: Write>(
    role: &str,
    message: &str,
    out: &mut W,
    work: F,
) -> io::Result<Result<T, String>>
where
    F: FnOnce() -> io::Result<Result<T, String>> + Send,
    T: Send,
{
    match std::panic::catch_unwind(AssertUnwindSafe(|| {
        run_with_spinner(role, message, out, work)
    })) {
        Ok(result) => result,
        Err(_) => Ok(Err(
            "request worker panicked; application continued".to_string(),
        )),
    }
}

pub(crate) fn log_step_done<W: Write>(
    out: &mut W,
    role: &str,
    ok: bool,
    message: &str,
) -> io::Result<()> {
    let (tag, color) = role_tag(role);
    let mark = if ok {
        "\x1b[32m✓\x1b[0m"
    } else {
        "\x1b[31m✗\x1b[0m"
    };
    writeln!(out, "  {mark} {color}{tag:<5}\x1b[0m {message}")
}

#[derive(Clone)]
pub(crate) struct OrchestratorBoard {
    pub(crate) prompt_state: String,
    pub(crate) mgr_model: String,
    pub(crate) mgr_state: String,
    pub(crate) sur_model: String,
    pub(crate) log_state: String,
    pub(crate) code_state: String,
    pub(crate) os_state: String,
    pub(crate) drawn: bool,
}

const BOARD_LINES: usize = 15;

impl OrchestratorBoard {
    pub(crate) fn new(mgr_model: &str, sur_model: &str) -> Self {
        Self {
            prompt_state: "routing".into(),
            mgr_model: short_label(mgr_model, 11),
            mgr_state: "· wait".into(),
            sur_model: short_label(sur_model, 9),
            log_state: "· wait".into(),
            code_state: "· wait".into(),
            os_state: "· wait".into(),
            drawn: false,
        }
    }

    pub(crate) fn render<W: Write>(&mut self, out: &mut W) -> io::Result<()> {
        use std::fmt::Write as _;
        let mut buf = String::with_capacity(1200);
        buf.push_str("\x1b[?2026h");
        if self.drawn {
            let _ = write!(buf, "\x1b[{BOARD_LINES}A\r");
        }
        let c_p = "\x1b[38;5;250m";
        let c_m = "\x1b[38;5;39m";
        let c_l = "\x1b[38;5;214m";
        let c_c = "\x1b[38;5;141m";
        let c_o = "\x1b[38;5;43m";
        let r = "\x1b[0m";

        let ps = short_label(&self.prompt_state, 8);
        let mm = short_label(&self.mgr_model, 12);
        let ms = short_label(&self.mgr_state, 19);
        let sm = short_label(&self.sur_model, 9);
        let ls = short_label(&self.log_state, 9);
        let cs = short_label(&self.code_state, 9);
        let os = short_label(&self.os_state, 9);

        let _ = writeln!(buf, "                  {c_p}╭─────────────────────────╮{r}\x1b[K");
        let _ = writeln!(buf, "                  {c_p}│ ◇ PROMPT   [{ps:<8}]   │{r}\x1b[K");
        let _ = writeln!(buf, "                  {c_p}╰────────────┬────────────╯{r}\x1b[K");
        let _ = writeln!(buf, "                               {c_m}▼{r}\x1b[K");
        let _ = writeln!(buf, "                  {c_m}╭─────────────────────────╮{r}\x1b[K");
        let _ = writeln!(buf, "                  {c_m}│ ◉ MGR  [{mm:<12}]   │{r}\x1b[K");
        let _ = writeln!(buf, "                  {c_m}│   {ms:<19}   │{r}\x1b[K");
        let _ = writeln!(buf, "                  {c_m}╰────────────┬────────────╯{r}\x1b[K");
        let _ = writeln!(
            buf,
            "          {c_m}╭────────────────────┼────────────────────╮{r}\x1b[K"
        );
        let _ = writeln!(
            buf,
            "          {c_l}▼{r}                    {c_c}▼{r}                    {c_o}▼{r}\x1b[K"
        );
        let _ = writeln!(
            buf,
            "    {c_l}╭─────────────╮{r}      {c_c}╭─────────────╮{r}      {c_o}╭─────────────╮{r}\x1b[K"
        );
        let _ = writeln!(
            buf,
            "    {c_l}│ ◈ LOG       │{r}      {c_c}│ ◈ CODE      │{r}      {c_o}│ ◈ OS        │{r}\x1b[K"
        );
        let _ = writeln!(
            buf,
            "    {c_l}│ [{sm:<9}] │{r}      {c_c}│ [{sm:<9}] │{r}      {c_o}│ [{sm:<9}] │{r}\x1b[K"
        );
        let _ = writeln!(
            buf,
            "    {c_l}│ {ls:<11} │{r}      {c_c}│ {cs:<11} │{r}      {c_o}│ {os:<11} │{r}\x1b[K"
        );
        let _ = writeln!(
            buf,
            "    {c_l}╰─────────────╯{r}      {c_c}╰─────────────╯{r}      {c_o}╰─────────────╯{r}\x1b[K"
        );
        buf.push_str("\x1b[?2026l");
        out.write_all(buf.as_bytes())?;
        out.flush()?;
        self.drawn = true;
        Ok(())
    }
}

pub(crate) fn short_label(s: &str, max: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max).collect();
    if chars.next().is_some() && max > 1 {
        let mut p: String = collected.chars().take(max - 1).collect();
        p.push('…');
        p
    } else {
        collected
    }
}

pub(crate) fn set_surgeon_board_state(board: &mut OrchestratorBoard, role: &str, state: &str) {
    match role {
        "log_surgeon" => board.log_state = state.to_string(),
        "code_surgeon" => board.code_state = state.to_string(),
        "os_surgeon" => board.os_state = state.to_string(),
        _ => {
            board.log_state = state.to_string();
            board.code_state = state.to_string();
            board.os_state = state.to_string();
        }
    }
}
