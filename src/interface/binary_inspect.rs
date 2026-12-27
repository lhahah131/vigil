use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, UNIX_EPOCH};

use crate::tools::capability::CapabilitiesReport;
use crate::tools::wrapper::{SubprocessLimits, ToolExecError, run_command_bounded_cancellable};

use super::evidence_inspector::{PendingToolRequest, find_tool_path};
use super::tui::log_agent_event;

const MAX_BINARY_CACHE_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct RequestedBinaryTools {
    pub(super) binwalk: bool,
    pub(super) objdump: bool,
    pub(super) r2: bool,
}

impl RequestedBinaryTools {
    pub(super) fn from_prompt(prompt: &str) -> Self {
        let lower = prompt.to_ascii_lowercase();
        Self {
            binwalk: ["binwalk", "carv", "embed", "firmware", "extract", "hidden"]
                .iter()
                .any(|kw| lower.contains(kw)),
            objdump: ["objdump", "disasm", "disassem", "assembly"]
                .iter()
                .any(|kw| lower.contains(kw)),
            r2: ["r2", "radare", "ghidra", "decompil", "reverse", "bedah"]
                .iter()
                .any(|kw| lower.contains(kw)),
        }
    }

    pub(super) fn mask(self) -> u8 {
        u8::from(self.binwalk) | (u8::from(self.objdump) << 1) | (u8::from(self.r2) << 2)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct BinaryInspectCacheKey {
    pub(super) path: PathBuf,
    pub(super) file_len: u64,
    pub(super) modified_nanos: Option<u128>,
    pub(super) max_tool_bytes: usize,
    pub(super) requested_mask: u8,
}

#[derive(Debug, Clone)]
pub(super) struct BinaryInspectCacheValue {
    pub(super) sha256: String,
    pub(super) report_chunk: String,
    pub(super) pending: Vec<PendingToolRequest>,
}

static BINARY_INSPECT_CACHE: OnceLock<
    Mutex<HashMap<BinaryInspectCacheKey, BinaryInspectCacheValue>>,
> = OnceLock::new();

pub(super) fn binary_inspect_cache()
-> &'static Mutex<HashMap<BinaryInspectCacheKey, BinaryInspectCacheValue>> {
    BINARY_INSPECT_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn clear_binary_inspect_cache() {
    if let Ok(mut guard) = binary_inspect_cache().lock() {
        guard.clear();
    }
}

pub(super) fn cached_binary_inspection(
    path: &Path,
    max_tool_bytes: usize,
    requested: RequestedBinaryTools,
) -> BinaryInspectCacheValue {
    let cache_key = std::fs::metadata(path).ok().map(|meta| {
        let modified_nanos = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos());
        BinaryInspectCacheKey {
            path: path.to_path_buf(),
            file_len: meta.len(),
            modified_nanos,
            max_tool_bytes,
            requested_mask: requested.mask(),
        }
    });
    if let Some(ref key) = cache_key
        && let Ok(guard) = binary_inspect_cache().lock()
        && let Some(hit) = guard.get(key)
    {
        return hit.clone();
    }

    let sha256 = crate::core::evidence::sha256_file(path).unwrap_or_else(|_| "unavailable".into());
    let mut report_chunk = String::new();
    let mut pending = Vec::new();
    inspect_binary_on_demand(
        path,
        &mut report_chunk,
        &mut pending,
        max_tool_bytes,
        requested,
    );
    let value = BinaryInspectCacheValue {
        sha256,
        report_chunk,
        pending,
    };

    if let Some(key) = cache_key
        && let Ok(mut guard) = binary_inspect_cache().lock()
    {
        if guard.len() >= MAX_BINARY_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(key, value.clone());
    }
    value
}

fn inspect_binary_on_demand(
    path: &Path,
    report: &mut String,
    pending: &mut Vec<PendingToolRequest>,
    max_tool_bytes: usize,
    requested: RequestedBinaryTools,
) {
    let p = path.to_string_lossy();
    let cap = max_tool_bytes.max(512);
    if let Some(out) = run_readonly_tool_bounded("file", &["-b", p.as_ref()], cap) {
        let trimmed = out.trim();
        if !trimmed.is_empty() {
            report.push_str(&format!("[FILE]: {trimmed}\n"));
        }
    }

    if requested.binwalk {
        if CapabilitiesReport::detect_optional("binwalk").is_available() {
            if let Some(out) = run_readonly_tool_bounded("binwalk", &["-q", p.as_ref()], cap) {
                let trimmed = out.trim();
                if !trimmed.is_empty() {
                    report.push_str("[BINWALK]\n");
                    report.push_str(trimmed);
                    report.push('\n');
                }
            }
        } else {
            pending.push(PendingToolRequest {
                bin: "binwalk",
                apt_pkg: "binwalk",
                reason: format!("binary carving scan for {}", path.display()),
            });
            report.push_str("[TOOL UNAVAILABLE: 'binwalk' not installed — install binwalk for embedded file carving]\n");
        }
    }

    if !requested.objdump && !requested.r2 {
        return;
    }

    if requested.objdump {
        if CapabilitiesReport::detect_optional("objdump").is_available() {
            if let Some(out) =
                run_readonly_tool_bounded("objdump", &["-d", "--", p.as_ref()], cap)
            {
                let trimmed = out.trim();
                if !trimmed.is_empty() {
                    report.push_str(&format!("[OBJDUMP]\n{trimmed}\n"));
                }
            }
        } else {
            pending.push(PendingToolRequest {
                bin: "objdump",
                apt_pkg: "binutils",
                reason: format!("disassembly for {}", path.display()),
            });
            report.push_str("[TOOL UNAVAILABLE: 'objdump' not installed — install binutils for disassembly]\n");
        }
    }

    if requested.r2 {
        if CapabilitiesReport::detect_optional("r2").is_available() {
            if let Some(out) = run_readonly_tool_bounded(
                "r2",
                &["-q", "-c", "aaa; pdg @ main", "--", p.as_ref()],
                cap,
            ) {
                let trimmed = out.trim();
                if !trimmed.is_empty() {
                    report.push_str(&format!("[R2GHIDRA]\n{trimmed}\n"));
                }
            }
        } else {
            pending.push(PendingToolRequest {
                bin: "r2",
                apt_pkg: "radare2",
                reason: format!("decompilation/RE analysis for {}", path.display()),
            });
            report.push_str("[TOOL UNAVAILABLE: 'r2' not installed — install radare2 for deep RE/decompilation]\n");
        }
    }
}

pub(super) fn run_readonly_tool_bounded(
    program: &str,
    args: &[&str],
    max_bytes: usize,
) -> Option<String> {
    let binary = find_tool_path(program)?;
    let os_args: Vec<std::ffi::OsString> = args.iter().map(std::ffi::OsString::from).collect();
    let limits = SubprocessLimits {
        timeout: Duration::from_secs(20),
        max_output_bytes: max_bytes,
    };
    let result = run_command_bounded_cancellable(
        &binary,
        &os_args,
        None,
        limits,
        crate::agents::llm_client::is_cancelled,
    );
    let (ok, label, output_text) = match result {
        Ok(output) => {
            let mut text = output.stdout;
            if output.stdout_truncated {
                while text.ends_with('\u{FFFD}') {
                    text.pop();
                }
                text.push_str("\n[TRUNCATED]");
            }
            let lbl = format!("✓ ({} bytes)", text.len());
            (true, lbl, Some(text))
        }
        Err(ToolExecError::Timeout { .. } | ToolExecError::Cancelled { .. }) => {
            (false, "✗ (timeout/stopped)".to_string(), None)
        }
        Err(_) => (false, "✗ (failed)".to_string(), None),
    };
    if !cfg!(test) && io::IsTerminal::is_terminal(&io::stdout()) {
        let preview_args: Vec<&str> = args
            .iter()
            .map(|a| Path::new(a).file_name().and_then(|n| n.to_str()).unwrap_or(a))
            .collect();
        let mut stdout = io::stdout();
        let _ = log_agent_event(
            &mut stdout,
            "cmd",
            &format!("{program} {}  {label}", preview_args.join(" ")),
        );
    }
    if ok { output_text } else { None }
}

fn is_high_signal_string(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    const PATTERNS: &[&str] = &[
        "flag", "ctf", "vigil", "secret", "token", "pass", "key", "http", "exfil", "payload",
        "inject", "session", "admin", "root", "ssh", "eval", "exec", "cmd", "{",
    ];
    if PATTERNS.iter().any(|p| lower.contains(p)) {
        return true;
    }
    s.len() >= 16
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
}

pub(super) fn extract_printable_strings(bytes: &[u8], min_len: usize, max_out: usize) -> String {
    let mut high = String::new();
    let mut rest = String::new();
    let mut current = String::new();
    let mut push_token = |tok: &str| {
        if tok.len() < min_len {
            return;
        }
        let target = if is_high_signal_string(tok) {
            &mut high
        } else {
            &mut rest
        };
        if target.len() + tok.len() < max_out {
            target.push_str(tok);
            target.push('\n');
        }
    };
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            current.push(b as char);
        } else if !current.is_empty() {
            push_token(&current);
            current.clear();
        }
    }
    if !current.is_empty() {
        push_token(&current);
    }
    let mut out = high;
    for line in rest.lines() {
        if out.len() + line.len() >= max_out {
            break;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}
