use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::core::config::AppConfig;
use crate::core::watch_daemon::evaluate_with_ai;
use crate::core::watch_sensor::{WatchEvent, WatchSpool};

const MAX_PULL_CHUNK_BYTES: usize = 64 * 1024;
pub const DEFAULT_REMOTE_SPOOL: &str = "$HOME/.local/share/vps-forensic-mcp/watch_spool.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct PullState {
    pub remote_offsets: HashMap<String, u64>,
}

impl PullState {
    pub fn load(path: &Path) -> Self {
        fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating pull state dir {}: {e}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed serializing pull state: {e}"))?;
        fs::write(path, json)
            .map_err(|e| format!("failed writing pull state {}: {e}", path.display()))
    }
}

#[derive(Debug, Clone)]
pub struct PullConfig {
    pub hosts: Vec<String>,
    pub remote_spool: String,
    pub local_spool_path: PathBuf,
    pub max_spool_bytes: u64,
    pub state_path: PathBuf,
    pub interval_secs: u64,
    pub ai_sweep_secs: u64,
    pub enable_ai: bool,
    pub max_ticks: Option<u64>,
}

pub fn validate_ssh_host(host: &str) -> Result<(), String> {
    let h = host.trim();
    if h.is_empty() || h.starts_with('-') {
        return Err(format!("invalid ssh host: '{host}'"));
    }
    if !h
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '@' | ':' | '-'))
    {
        return Err(format!("unsafe characters in ssh host: '{host}'"));
    }
    Ok(())
}

pub fn validate_remote_path(path: &str) -> Result<(), String> {
    let p = path.trim();
    if p.is_empty() {
        return Err("remote spool path cannot be empty".into());
    }
    if !p
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '~' | '$'))
    {
        return Err(format!("unsafe characters in remote spool path: '{path}'"));
    }
    Ok(())
}

fn fetch_remote_delta(host: &str, remote_path: &str, prev_offset: u64) -> Result<(u64, Vec<u8>), String> {
    // 1. Check remote file size to detect rotation/truncation cleanly.
    let size_cmd = format!("test -f \"{remote_path}\" && wc -c < \"{remote_path}\" || echo 0");
    let size_out = Command::new("ssh")
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, &size_cmd])
        .output()
        .map_err(|e| format!("ssh size check failed for {host}: {e}"))?;
    if !size_out.status.success() {
        let err = String::from_utf8_lossy(&size_out.stderr).trim().to_string();
        return Err(format!("ssh error on {host}: {err}"));
    }
    let remote_size: u64 = String::from_utf8_lossy(&size_out.stdout)
        .trim()
        .parse()
        .unwrap_or(0);

    let start_offset = if remote_size < prev_offset { 0 } else { prev_offset };
    if remote_size <= start_offset {
        return Ok((remote_size, Vec::new()));
    }

    // 2. Pull only new bytes starting at start_offset + 1 (1-based for tail -c +N).
    let tail_start = start_offset.saturating_add(1);
    let read_cmd = format!(
        "tail -c +{tail_start} \"{remote_path}\" | head -c {MAX_PULL_CHUNK_BYTES}"
    );
    let out = Command::new("ssh")
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, &read_cmd])
        .output()
        .map_err(|e| format!("ssh pull failed for {host}: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("ssh pull error on {host}: {err}"));
    }
    let bytes = out.stdout;
    // Trim to last complete newline so partial lines aren't lost or corrupted.
    let valid_len = bytes
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|idx| idx + 1)
        .unwrap_or(0);
    let next_offset = start_offset.saturating_add(valid_len as u64);
    Ok((next_offset, bytes[..valid_len].to_vec()))
}

pub fn parse_pulled_events(chunk: &[u8]) -> Vec<WatchEvent> {
    String::from_utf8_lossy(chunk)
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                None
            } else {
                serde_json::from_str::<WatchEvent>(trimmed).ok()
            }
        })
        .collect()
}

pub fn run_watch_pull(cfg: PullConfig) -> Result<(), String> {
    if cfg.hosts.is_empty() {
        return Err("at least one --host <user@ip> is required for vigil watch pull".into());
    }
    for h in &cfg.hosts {
        validate_ssh_host(h)?;
    }
    validate_remote_path(&cfg.remote_spool)?;

    let mut spool = WatchSpool::open(cfg.local_spool_path.clone(), cfg.max_spool_bytes)?;
    let mut state = PullState::load(&cfg.state_path);
    let app_cfg = AppConfig::load_default().unwrap_or_default();
    let mut last_ai_sweep = Instant::now();
    let mut pending_notes: Vec<String> = Vec::new();
    let mut ticks: u64 = 0;

    println!(
        "{}",
        serde_json::json!({
            "status": "pull_started",
            "hosts": cfg.hosts,
            "remote_spool": cfg.remote_spool,
            "ai_enabled": cfg.enable_ai,
            "interval_secs": cfg.interval_secs,
        })
    );

    loop {
        ticks += 1;
        let now_str = Utc::now().to_rfc3339_opts(SecondsFormat::Secs, true);
        let mut realtime_trigger = false;

        for host in &cfg.hosts {
            let key = format!("{host}:{}", cfg.remote_spool);
            let prev_offset = state.remote_offsets.get(&key).copied().unwrap_or(0);
            match fetch_remote_delta(host, &cfg.remote_spool, prev_offset) {
                Ok((next_offset, bytes)) => {
                    state.remote_offsets.insert(key, next_offset);
                    let events = parse_pulled_events(&bytes);
                    for ev in events {
                        if ev.tier == "tier_1" || ev.tier == "tier_2" {
                            realtime_trigger = true;
                        }
                        pending_notes.push(format!(
                            "[host={host} dev={} tier={} kind={}] {}\n{}",
                            ev.device_id,
                            ev.tier,
                            ev.kind,
                            ev.summary,
                            ev.payload_redacted.as_deref().unwrap_or("")
                        ));
                        spool.append(ev)?;
                    }
                }
                Err(err) => {
                    eprintln!("[watch pull] {err}");
                }
            }
        }

        let periodic_due = last_ai_sweep.elapsed() >= Duration::from_secs(cfg.ai_sweep_secs)
            && !pending_notes.is_empty();
        if cfg.enable_ai && (realtime_trigger || periodic_due) && !pending_notes.is_empty() {
            let reason = if realtime_trigger {
                "ssh_pull_realtime_trigger"
            } else {
                "ssh_pull_periodic_sweep"
            };
            let bundle = pending_notes.join("\n---\n");
            if let Some(decision) = evaluate_with_ai(&app_cfg, reason, &bundle) {
                let tier = if decision.alert_human { "tier_2" } else { "tier_1" };
                let kind = if decision.alert_human {
                    "human_alert"
                } else {
                    "ai_silent_audit"
                };
                spool.append(WatchEvent {
                    schema_version: 1,
                    device_id: "device2-pull".into(),
                    seq_id: 0,
                    timestamp_utc: now_str,
                    tier: tier.into(),
                    kind: kind.into(),
                    hit_count: 1,
                    summary: format!(
                        "[{} models={}] verdict={} conf={} alert_human={} :: {}",
                        reason,
                        decision.models_used,
                        decision.verdict,
                        decision.confidence,
                        decision.alert_human,
                        decision.summary
                    ),
                    payload_redacted: None,
                })?;
                println!("{}", serde_json::to_string(&decision).unwrap_or_default());
            }
            pending_notes.clear();
            last_ai_sweep = Instant::now();
        }

        state.save(&cfg.state_path)?;
        if cfg.max_ticks.is_some_and(|m| ticks >= m) {
            break;
        }
        thread::sleep(Duration::from_secs(cfg.interval_secs.max(1)));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_ssh_host_and_remote_path() {
        assert!(validate_ssh_host("ops@100.64.0.10").is_ok());
        assert!(validate_ssh_host("-oProxyCommand=id").is_err());
        assert!(validate_ssh_host("ops@host;rm -rf /").is_err());

        assert!(validate_remote_path(DEFAULT_REMOTE_SPOOL).is_ok());
        assert!(validate_remote_path("/var/lib/vigil/watch_spool.jsonl").is_ok());
        assert!(validate_remote_path("/tmp/a;id").is_err());
    }

    #[test]
    fn parses_pulled_jsonl_events_cleanly() {
        let ev = WatchEvent {
            schema_version: 1,
            device_id: "vps-01".into(),
            seq_id: 1,
            timestamp_utc: "2027-01-02T10:00:00Z".into(),
            tier: "tier_1".into(),
            kind: "hidden_or_suspicious_file".into(),
            hit_count: 1,
            summary: "file_delta:/tmp/.kworker".into(),
            payload_redacted: None,
        };
        let raw = format!("{}\nnot-json\n", serde_json::to_string(&ev).unwrap());
        let parsed = parse_pulled_events(raw.as_bytes());
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].device_id, "vps-01");
    }
}
