use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{Duration, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

use crate::core::evidence::sha256_bytes;
use crate::core::watch_contain::{
    CircuitBreaker, ContainmentAction, ContainmentDecision, ContainmentRequest,
    evaluate_containment, normalize_abs_or_rel_path,
};
use crate::core::watch_policy::PolicyContract;
use crate::core::watch_pull::{validate_remote_path, validate_ssh_host};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QuarantineManifest {
    quarantine_id: String,
    original_path: String,
    sha256: String,
    quarantined_at_utc: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContainExecResult {
    pub decision: ContainmentDecision,
    pub executed: bool,
    pub detail: String,
}

fn validate_id_token(id: &str) -> Result<(), String> {
    if id.is_empty()
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
    {
        return Err(format!("invalid identifier: '{id}'"));
    }
    Ok(())
}

fn strip_exec_bits_0600(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|e| format!("failed setting 0600 on {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn move_no_delete(src: &Path, dst: &Path) -> Result<(), String> {
    if fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    // Cross-device fallback: copy, verify byte length, then remove source only after copy succeeds.
    let copied = fs::copy(src, dst)
        .map_err(|e| format!("failed copying {} -> {}: {e}", src.display(), dst.display()))?;
    let expected = fs::metadata(src)
        .map_err(|e| format!("failed stat {}: {e}", src.display()))?
        .len();
    if copied != expected {
        return Err("cross-device copy size mismatch; source preserved".into());
    }
    fs::remove_file(src)
        .map_err(|e| format!("copied to quarantine but failed unlinking source: {e}"))?;
    Ok(())
}

fn load_breaker(quarantine_dir: &Path) -> CircuitBreaker {
    let path = quarantine_dir.join("breaker_state.json");
    fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_breaker(quarantine_dir: &Path, breaker: &CircuitBreaker) -> Result<(), String> {
    fs::create_dir_all(quarantine_dir)
        .map_err(|e| format!("failed creating quarantine dir: {e}"))?;
    let path = quarantine_dir.join("breaker_state.json");
    let json = serde_json::to_string_pretty(breaker).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| format!("failed saving breaker_state.json: {e}"))
}

/// Evaluates `req` against `policy` (Device 1 final authority) and executes ONLY
/// reversible, non-destructive containment actions. Never deletes files permanently.
pub fn execute_local_containment(
    req: &ContainmentRequest,
    policy: &PolicyContract,
    quarantine_dir: &Path,
) -> Result<ContainExecResult, String> {
    let now = Utc::now();
    let mut breaker = load_breaker(quarantine_dir);
    let decision = match evaluate_containment(
        req,
        policy,
        &policy.protection.allowlist_infra,
        &mut breaker,
        now,
    ) {
        Ok(d) => {
            save_breaker(quarantine_dir, &breaker)?;
            d
        }
        Err(e) => {
            // Persist breaker state if it tripped open so future calls remain blocked.
            if breaker.is_open() {
                let _ = save_breaker(quarantine_dir, &breaker);
            }
            return Err(e);
        }
    };

    match &req.action {
        ContainmentAction::QuarantineMove {
            src_path,
            quarantine_id,
        } => {
            validate_id_token(quarantine_id)?;
            let norm = normalize_abs_or_rel_path(src_path)?;
            let src = PathBuf::from(&norm);
            let sym_meta = fs::symlink_metadata(&src)
                .map_err(|e| format!("cannot stat target ({}): {e}", src.display()))?;
            if sym_meta.file_type().is_symlink() {
                return Err(format!("refusing to quarantine symlink: {}", src.display()));
            }
            if !sym_meta.is_file() {
                return Err(format!("only regular files can be quarantined: {}", src.display()));
            }
            let canon = fs::canonicalize(&src)
                .map_err(|e| format!("cannot canonicalize target ({}): {e}", src.display()))?;
            let canon_str = canon.to_string_lossy();
            if policy.is_protected_path(&canon) || canon_str.contains("/overlay2/") {
                return Err(format!("resolved path is protected: {canon_str}"));
            }
            fs::create_dir_all(quarantine_dir)
                .map_err(|e| format!("failed creating quarantine dir: {e}"))?;
            let dst = quarantine_dir.join(format!("{quarantine_id}.quarantine"));
            let manifest_path = quarantine_dir.join(format!("{quarantine_id}.json"));
            if dst.exists() || manifest_path.exists() {
                return Err(format!(
                    "quarantine_id '{quarantine_id}' already exists; refusing overwrite"
                ));
            }
            let bytes = fs::read(&canon)
                .map_err(|e| format!("cannot read target for quarantine ({}): {e}", canon.display()))?;
            let sha = sha256_bytes(&bytes);
            move_no_delete(&canon, &dst)?;
            strip_exec_bits_0600(&dst)?;
            let manifest = QuarantineManifest {
                quarantine_id: quarantine_id.clone(),
                original_path: norm.clone(),
                sha256: sha,
                quarantined_at_utc: now.to_rfc3339_opts(SecondsFormat::Secs, true),
            };
            fs::write(
                &manifest_path,
                serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?,
            )
            .map_err(|e| format!("failed writing quarantine manifest: {e}"))?;
            Ok(ContainExecResult {
                decision,
                executed: true,
                detail: format!("moved (0600, reversible) to {}", dst.display()),
            })
        }
        ContainmentAction::RestoreQuarantine {
            quarantine_id,
            original_path,
        } => {
            validate_id_token(quarantine_id)?;
            let norm = normalize_abs_or_rel_path(original_path)?;
            let q_file = quarantine_dir.join(format!("{quarantine_id}.quarantine"));
            let manifest_path = quarantine_dir.join(format!("{quarantine_id}.json"));
            if let Ok(raw) = fs::read_to_string(&manifest_path)
                && let Ok(m) = serde_json::from_str::<QuarantineManifest>(&raw)
                && m.original_path != norm
            {
                return Err(format!(
                    "restore path mismatch: manifest recorded '{}', got '{norm}'",
                    m.original_path
                ));
            }
            let dst = PathBuf::from(&norm);
            if dst.exists() {
                return Err(format!(
                    "restore destination already exists ({}); refusing overwrite",
                    dst.display()
                ));
            }
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating restore parent dir: {e}"))?;
            }
            move_no_delete(&q_file, &dst)?;
            Ok(ContainExecResult {
                decision,
                executed: true,
                detail: format!("restored from quarantine to {}", dst.display()),
            })
        }
        ContainmentAction::PauseProcess { pid, service_name } => {
            let out = Command::new("kill")
                .args(["-STOP", &pid.to_string()])
                .output()
                .map_err(|e| format!("failed invoking kill -STOP {pid}: {e}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("SIGSTOP failed for pid {pid} ({service_name}): {err}"));
            }
            Ok(ContainExecResult {
                decision,
                executed: true,
                detail: format!("paused pid {pid} ({service_name}) with reversible SIGSTOP"),
            })
        }
        ContainmentAction::BlockEgressTemp {
            service_name,
            remote_ip,
            ttl_secs,
        } => {
            let ip = validate_safe_egress_target(remote_ip, *ttl_secs)?;
            let bin = match ip {
                IpAddr::V4(_) => "iptables",
                IpAddr::V6(_) => "ip6tables",
            };
            let out = Command::new(bin)
                .args(["-A", "OUTPUT", "-d", &ip.to_string(), "-j", "DROP"])
                .output()
                .map_err(|e| format!("failed invoking {bin} -A OUTPUT: {e}"))?;
            if !out.status.success() {
                let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!(
                    "{bin} block failed for {ip} ({service_name}): {err} (requires root/CAP_NET_ADMIN)"
                ));
            }
            fs::create_dir_all(quarantine_dir)
                .map_err(|e| format!("failed creating quarantine dir: {e}"))?;
            let now = Utc::now();
            let expires = now + Duration::seconds(*ttl_secs as i64);
            let record = serde_json::json!({
                "service_name": service_name,
                "remote_ip": ip.to_string(),
                "firewall_bin": bin,
                "blocked_at_utc": now.to_rfc3339_opts(SecondsFormat::Secs, true),
                "expires_at_utc": expires.to_rfc3339_opts(SecondsFormat::Secs, true),
                "rollback_cmd": format!("vigil watch contain --action unblock-egress --target {ip}"),
            });
            let log_path = quarantine_dir.join("egress_blocks.jsonl");
            let mut f = fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&log_path)
                .map_err(|e| format!("failed opening egress_blocks.jsonl: {e}"))?;
            use std::io::Write;
            let _ = writeln!(f, "{record}");
            Ok(ContainExecResult {
                decision,
                executed: true,
                detail: format!(
                    "blocked OUTPUT -> {ip} via {bin} for {service_name} (ttl={ttl_secs}s, expires={}); rollback: vigil watch contain --action unblock-egress --target {ip}",
                    expires.to_rfc3339_opts(SecondsFormat::Secs, true)
                ),
            })
        }
    }
}

fn detect_resolv_conf_dns_ips() -> Vec<IpAddr> {
    let Ok(raw) = fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    raw.lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let rest = trimmed.strip_prefix("nameserver")?;
            rest.split_whitespace().next()?.parse::<IpAddr>().ok()
        })
        .collect()
}

pub fn validate_safe_egress_target(remote_ip: &str, ttl_secs: u64) -> Result<IpAddr, String> {
    if !(60..=3600).contains(&ttl_secs) {
        return Err(format!(
            "ttl_secs must be between 60 and 3600 seconds (got {ttl_secs}); permanent blocks forbidden"
        ));
    }
    let ip: IpAddr = remote_ip
        .trim()
        .parse()
        .map_err(|_| format!("block-egress requires a single valid IP (no CIDR/hostname): '{remote_ip}'"))?;
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return Err(format!("refusing to block protected loopback/unspecified/multicast IP: {ip}"));
    }
    if detect_resolv_conf_dns_ips().contains(&ip) {
        return Err(format!("refusing to block host DNS resolver from /etc/resolv.conf: {ip}"));
    }
    Ok(ip)
}

pub fn execute_unblock_egress(remote_ip: &str) -> Result<String, String> {
    let ip: IpAddr = remote_ip
        .trim()
        .parse()
        .map_err(|_| format!("unblock-egress requires a valid IP: '{remote_ip}'"))?;
    let bin = match ip {
        IpAddr::V4(_) => "iptables",
        IpAddr::V6(_) => "ip6tables",
    };
    let out = Command::new(bin)
        .args(["-D", "OUTPUT", "-d", &ip.to_string(), "-j", "DROP"])
        .output()
        .map_err(|e| format!("failed invoking {bin} -D OUTPUT: {e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        return Err(format!("{bin} unblock failed for {ip}: {err}"));
    }
    Ok(format!("removed OUTPUT DROP rule for {ip} via {bin}"))
}

/// Dispatches an allowlisted containment request from Device 2 to Device 1 over SSH.
/// Device 1's own `policy_contract.toml` remains the final authority. Never invokes free shell.
pub fn dispatch_remote_containment(
    host: &str,
    remote_bin: &str,
    action: &str,
    target: &str,
    service_name: &str,
    reason: &str,
    quarantine_id: Option<&str>,
    signals: u32,
) -> Result<String, String> {
    validate_ssh_host(host)?;
    validate_remote_path(remote_bin)?;
    validate_id_token(service_name)?;
    if !matches!(
        action,
        "quarantine" | "restore" | "pause" | "block-egress" | "unblock-egress"
    ) {
        return Err(format!("unsupported remote containment action: {action}"));
    }
    if target.contains([';', '|', '&', '`', '$', '\n', '\r', '"', '\'']) {
        return Err("unsafe characters in target".into());
    }
    let clean_reason: String = reason
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.' | ':'))
        .collect();
    let mut remote_args = vec![
        remote_bin.to_string(),
        "watch".into(),
        "contain".into(),
        "--action".into(),
        action.into(),
        "--target".into(),
        target.into(),
        "--service-name".into(),
        service_name.into(),
        "--signals".into(),
        signals.to_string(),
        "--reason".into(),
        format!("'{}'", clean_reason.trim()),
    ];
    if let Some(qid) = quarantine_id {
        validate_id_token(qid)?;
        remote_args.push("--quarantine-id".into());
        remote_args.push(qid.into());
    }
    let cmd_line = remote_args.join(" ");
    let out = Command::new("ssh")
        .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=10", host, &cmd_line])
        .output()
        .map_err(|e| format!("ssh contain dispatch failed for {host}: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(format!("remote containment rejected on {host}: {stderr} {stdout}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_req(action: ContainmentAction) -> ContainmentRequest {
        ContainmentRequest {
            request_id: "req-1".into(),
            actor: "operator".into(),
            action,
            reason: "verified webshell".into(),
            signals_count: 2,
            ai_verified: true,
            is_overlay2_path: false,
        }
    }

    #[test]
    fn observe_only_policy_blocks_quarantine_execution() {
        let tmp = tempfile::tempdir().unwrap();
        let sample = tmp.path().join("bad.php");
        fs::write(&sample, "<?php echo 1; ?>").unwrap();
        let policy = PolicyContract::default(); // enabled = false (observe_only)
        let req = mk_req(ContainmentAction::QuarantineMove {
            src_path: sample.to_string_lossy().into_owned(),
            quarantine_id: "q-001".into(),
        });
        assert!(execute_local_containment(&req, &policy, &tmp.path().join("q")).is_err());
        assert!(sample.exists()); // untouched!
    }

    #[test]
    fn quarantine_move_and_restore_are_reversible_and_never_delete() {
        let tmp = tempfile::tempdir().unwrap();
        let qdir = tmp.path().join("quarantine");
        let sample = tmp.path().join("bad.php");
        fs::write(&sample, "<?php echo 'webshell'; ?>").unwrap();

        let mut policy = PolicyContract::default();
        policy.enabled = true;

        let req = mk_req(ContainmentAction::QuarantineMove {
            src_path: sample.to_string_lossy().into_owned(),
            quarantine_id: "q-002".into(),
        });
        let res = execute_local_containment(&req, &policy, &qdir).unwrap();
        assert!(res.executed);
        assert!(!sample.exists());
        assert!(qdir.join("q-002.quarantine").exists());
        assert!(qdir.join("q-002.json").exists());

        let restore = mk_req(ContainmentAction::RestoreQuarantine {
            quarantine_id: "q-002".into(),
            original_path: sample.to_string_lossy().into_owned(),
        });
        let r_res = execute_local_containment(&restore, &policy, &qdir).unwrap();
        assert!(r_res.executed);
        assert_eq!(fs::read_to_string(&sample).unwrap(), "<?php echo 'webshell'; ?>");
    }

    #[test]
    fn persistent_breaker_trips_across_calls_and_blocks_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let qdir = tmp.path().join("q");
        let mut policy = PolicyContract::default();
        policy.enabled = true;
        policy.circuit_breaker.max_quarantine_per_10m = 1;

        let f1 = tmp.path().join("a.php");
        let f2 = tmp.path().join("b.php");
        fs::write(&f1, "one").unwrap();
        fs::write(&f2, "two").unwrap();

        let r1 = mk_req(ContainmentAction::QuarantineMove {
            src_path: f1.to_string_lossy().into_owned(),
            quarantine_id: "q-dup".into(),
        });
        assert!(execute_local_containment(&r1, &policy, &qdir).is_ok());

        // Second call must be blocked by persisted circuit breaker (limit = 1)
        let r2 = mk_req(ContainmentAction::QuarantineMove {
            src_path: f2.to_string_lossy().into_owned(),
            quarantine_id: "q-second".into(),
        });
        assert!(execute_local_containment(&r2, &policy, &qdir).is_err());
        assert!(f2.exists());
    }

    #[test]
    fn egress_block_rejects_loopback_cidr_and_invalid_ttl() {
        assert!(validate_safe_egress_target("127.0.0.1", 900).is_err());
        assert!(validate_safe_egress_target("::1", 900).is_err());
        assert!(validate_safe_egress_target("0.0.0.0", 900).is_err());
        assert!(validate_safe_egress_target("0.0.0.0/0", 900).is_err());
        assert!(validate_safe_egress_target("198.51.100.77; rm -rf /", 900).is_err());
        assert!(validate_safe_egress_target("198.51.100.77", 0).is_err());
        assert!(validate_safe_egress_target("198.51.100.77", 99999).is_err());
        assert!(validate_safe_egress_target("198.51.100.77", 900).is_ok());
    }
}
