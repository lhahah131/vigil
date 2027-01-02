use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::core::case_state::{CasePhase, CaseState, EvidenceManifestEntry, ExecutionMode, Role};
use crate::core::evidence::sha256_bytes;
use crate::core::findings::{FindingCandidate, ingest_findings, redact_secrets};
use crate::core::state_machine::advance_phase;
use crate::core::watch_ai::is_ip_allowlisted;
use crate::core::watch_memory::{ThreatEntry, ThreatMemory};
use crate::core::watch_policy::PolicyContract;

const BREAKER_WINDOW_SECS: i64 = 600;

fn utc_s(ts: DateTime<Utc>) -> String { ts.to_rfc3339_opts(SecondsFormat::Secs, true) }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum ContainmentAction {
    QuarantineMove { src_path: String, quarantine_id: String },
    RestoreQuarantine { quarantine_id: String, original_path: String },
    PauseProcess { pid: u32, service_name: String },
    BlockEgressTemp { service_name: String, remote_ip: String, ttl_secs: u64 },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainmentRequest {
    pub request_id: String, pub actor: String, pub action: ContainmentAction,
    pub reason: String, pub signals_count: u32, pub ai_verified: bool, pub is_overlay2_path: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainmentDecision {
    pub request_id: String, pub approved: bool, pub action: String, pub reason: String, pub rollback_hint: Option<String>,
}

pub fn reject_forbidden_raw_command(cmd: &str) -> Result<(), String> {
    let trimmed = cmd.trim();
    if trimmed.is_empty() { return Err("empty command rejected".into()); }
    if trimmed.contains(['>', '<', ';', '|', '&', '`', '\n', '\r']) || trimmed.contains("$(") {
        return Err("forbidden shell metacharacter or redirection in command".into());
    }
    let toks: Vec<String> = trimmed.split_whitespace().map(norm_cmd_tok).collect();
    for tok in &toks {
        if matches!(tok.as_str(), "rm" | "shred" | "truncate" | "dd") || tok.starts_with("mkfs") {
            return Err(format!("forbidden permanent/destructive command: {tok}"));
        }
    }
    if toks.iter().any(|t| t == "kill") {
        let bad_sig = toks.iter().any(|t| matches!(t.as_str(), "-9" | "-kill" | "-sigkill" | "-s9" | "-skill" | "-ssigkill"))
            || toks.windows(2).any(|w| w[0] == "-s" && matches!(w[1].as_str(), "9" | "kill" | "sigkill"));
        if bad_sig { return Err("forbidden raw containment command: kill -9/SIGKILL".into()); }
    }
    if toks.iter().any(|t| matches!(t.as_str(), "bash" | "sh" | "dash" | "zsh"))
        && toks.iter().any(|t| t.strip_prefix('-').is_some_and(|f| !f.starts_with('-') && f.contains('c')))
    {
        return Err("forbidden shell -c command execution".into());
    }
    Ok(())
}

fn norm_cmd_tok(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        let next = s.trim_matches(['"', '\'']).trim_start_matches('\\');
        if next == s { break; }
        s = next;
    }
    s.rsplit('/').next().unwrap_or(s).trim_matches(['"', '\'']).trim_start_matches('\\').to_ascii_lowercase()
}

pub fn normalize_abs_or_rel_path(path: &str) -> Result<String, String> {
    if path.trim().is_empty() || path.contains('\0') {
        return Err("path cannot be empty or contain NUL".into());
    }
    let is_abs = path.starts_with('/') || path.starts_with('\\');
    let mut segs = Vec::new();
    for seg in path.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => return Err(format!("path rejects '..' traversal: {path}")),
            other => segs.push(other),
        }
    }
    if Path::new(path).components().any(|c| matches!(c, Component::ParentDir)) || (segs.is_empty() && !is_abs) {
        return Err(format!("invalid or empty normalized path: {path}"));
    }
    Ok(if is_abs { format!("/{}", segs.join("/")) } else { segs.join("/") })
}

fn is_egress_high_risk(policy: &PolicyContract, svc: &str) -> bool {
    policy.protection.egress_high_risk_services.iter().any(|s| s.eq_ignore_ascii_case(svc))
}

fn check_signals(req: &ContainmentRequest, policy: &PolicyContract) -> Result<(), String> {
    if !req.ai_verified || req.signals_count < policy.ai_actions.require_multi_signal_count {
        return Err(format!("requires ai_verified=true and signals >= {}", policy.ai_actions.require_multi_signal_count));
    }
    Ok(())
}

fn check_action_policy(
    req: &ContainmentRequest,
    policy: &PolicyContract,
    infra: &[String],
) -> Result<(&'static str, Option<(BreakerBucket, u32)>, Option<String>), String> {
    match &req.action {
        ContainmentAction::RestoreQuarantine { quarantine_id, original_path } => {
            if !policy.ai_actions.allow_restore_quarantine { return Err("policy forbids restore_quarantine".into()); }
            if quarantine_id.trim().is_empty() { return Err("quarantine_id cannot be empty".into()); }
            if normalize_abs_or_rel_path(original_path)? == "/" { return Err("original_path cannot be root".into()); }
            Ok(("restore_quarantine", None, None))
        }
        ContainmentAction::QuarantineMove { src_path, quarantine_id } => {
            if !policy.ai_actions.allow_quarantine_move { return Err("policy forbids quarantine_move".into()); }
            if quarantine_id.trim().is_empty() { return Err("quarantine_id cannot be empty".into()); }
            let norm = normalize_abs_or_rel_path(src_path)?;
            if norm == "/" { return Err("src_path cannot be root".into()); }
            check_signals(req, policy)?;
            if req.is_overlay2_path || norm == "/var/lib/docker/overlay2" || norm.ends_with("/overlay2") || norm.contains("/overlay2/") {
                return Err("overlay2 quarantine blocked: v1 detect & alert only".into());
            }
            if policy.is_protected_path(Path::new(&norm)) {
                return Err(format!("protected path cannot be quarantined: {norm}"));
            }
            let base = Path::new(&norm).file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !base.is_empty() && (policy.is_protected_service(base) || is_egress_high_risk(policy, base)) {
                return Err(format!("protected/egress_high_risk binary cannot be quarantined: {base}"));
            }
            Ok(("quarantine_move", Some((BreakerBucket::Quarantine, policy.circuit_breaker.max_quarantine_per_10m)), Some(format!("restore_quarantine:{quarantine_id}"))))
        }
        ContainmentAction::PauseProcess { pid, service_name } => {
            if !policy.ai_actions.allow_pause_process { return Err("policy forbids pause_process".into()); }
            if *pid <= 1 || service_name.trim().is_empty() { return Err("pause_process requires pid > 1 and service_name".into()); }
            check_signals(req, policy)?;
            if policy.is_protected_service(service_name) { return Err(format!("protected service cannot be paused: {service_name}")); }
            if is_egress_high_risk(policy, service_name) { return Err(format!("egress_high_risk service allows egress block only: {service_name}")); }
            Ok(("pause_process", Some((BreakerBucket::Pause, policy.circuit_breaker.max_pause_per_10m)), Some(format!("SIGCONT:{pid}"))))
        }
        ContainmentAction::BlockEgressTemp { service_name, remote_ip, ttl_secs } => {
            if !policy.ai_actions.allow_temp_ip_block { return Err("policy forbids temp_ip_block".into()); }
            if *ttl_secs == 0 || service_name.trim().is_empty() { return Err("block_egress_temp requires ttl_secs > 0 and service_name".into()); }
            remote_ip.parse::<IpAddr>().map_err(|_| format!("invalid remote_ip: {remote_ip}"))?;
            check_signals(req, policy)?;
            if policy.is_protected_service(service_name) { return Err(format!("protected service cannot be egress-blocked: {service_name}")); }
            if is_infra_allowlisted(remote_ip, infra) { return Err(format!("refusing to block allowlisted infra IP: {remote_ip}")); }
            Ok(("block_egress_temp", Some((BreakerBucket::IpBlock, policy.circuit_breaker.max_ip_blocks_per_10m)), Some(format!("unblock_egress:{remote_ip}"))))
        }
    }
}

pub fn evaluate_containment(
    req: &ContainmentRequest, policy: &PolicyContract, infra_allowlist: &[String],
    breaker: &mut CircuitBreaker, now: DateTime<Utc>,
) -> Result<ContainmentDecision, String> {
    policy.validate()?;
    if req.request_id.trim().is_empty() || req.actor.trim().is_empty() || req.reason.trim().is_empty() {
        return Err("request_id, actor, and reason cannot be empty".into());
    }
    if !policy.enabled { return Err("policy is in observe_only mode (enabled=false)".into()); }
    let (action, bucket_limit, rollback_hint) = check_action_policy(req, policy, infra_allowlist)?;
    if let Some((bucket, limit)) = bucket_limit { breaker.check_and_record(bucket, limit, now)?; }
    Ok(ContainmentDecision {
        request_id: req.request_id.clone(), approved: true, action: action.into(),
        reason: redact_secrets(&req.reason), rollback_hint,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState { Pending, Stable, Transferred, VerifiedSha256, UnlinkedSource, TransferFailed }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransferRecord {
    pub transfer_id: String, pub source_path: String, pub expected_sha256: String,
    pub state: TransferState, pub failure_reason: Option<String>, pub updated_at_utc: String,
}

fn is_lower_sha256(bytes: &[u8]) -> bool {
    bytes.len() == 64 && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn validate_device3_ack(ack_bytes: &[u8], expected_sha256: &str) -> Result<(), String> {
    if !is_lower_sha256(expected_sha256.as_bytes()) { return Err("expected_sha256 must be 64-byte lowercase hex".into()); }
    if !is_lower_sha256(ack_bytes) { return Err("device3 ACK must be exact 64-byte lowercase hex".into()); }
    if ack_bytes != expected_sha256.as_bytes() { return Err("device3 ACK sha256 mismatch".into()); }
    Ok(())
}

impl TransferRecord {
    pub fn new(id: impl Into<String>, src: impl Into<String>, sha: impl Into<String>, now: DateTime<Utc>) -> Result<Self, String> {
        let (transfer_id, source_path, expected_sha256) = (id.into(), src.into(), sha.into());
        if transfer_id.trim().is_empty() { return Err("transfer_id cannot be empty".into()); }
        normalize_abs_or_rel_path(&source_path)?;
        if !is_lower_sha256(expected_sha256.as_bytes()) { return Err("expected_sha256 must be 64-byte lowercase hex".into()); }
        Ok(Self { transfer_id, source_path, expected_sha256, state: TransferState::Pending, failure_reason: None, updated_at_utc: utc_s(now) })
    }
    fn fail(&mut self, msg: &str, now: DateTime<Utc>) -> String {
        self.state = TransferState::TransferFailed; self.failure_reason = Some(msg.into()); self.updated_at_utc = utc_s(now); msg.into()
    }
    pub fn mark_stable(&mut self, file_stable: bool, now: DateTime<Utc>) -> Result<(), String> {
        if self.state != TransferState::Pending { return Err(format!("invalid transition {:?} -> Stable", self.state)); }
        if !file_stable { return Err(self.fail("source file unstable; transfer aborted", now)); }
        self.state = TransferState::Stable; self.updated_at_utc = utc_s(now); Ok(())
    }
    pub fn mark_transferred(&mut self, now: DateTime<Utc>) -> Result<(), String> {
        if self.state != TransferState::Stable { return Err(format!("invalid transition {:?} -> Transferred", self.state)); }
        self.state = TransferState::Transferred; self.updated_at_utc = utc_s(now); Ok(())
    }
    pub fn verify_ack(&mut self, ack_bytes: &[u8], now: DateTime<Utc>) -> Result<(), String> {
        if self.state != TransferState::Transferred { return Err(format!("invalid transition {:?} -> VerifiedSha256", self.state)); }
        if let Err(err) = validate_device3_ack(ack_bytes, &self.expected_sha256) { return Err(self.fail(&err, now)); }
        self.state = TransferState::VerifiedSha256; self.updated_at_utc = utc_s(now); Ok(())
    }
    pub fn mark_unlinked_source(&mut self, active_fd_holders: usize, now: DateTime<Utc>) -> Result<(), String> {
        if self.state != TransferState::VerifiedSha256 { return Err(format!("cannot unlink before VerifiedSha256 (state={:?})", self.state)); }
        if active_fd_holders > 0 { return Err(format!("refusing unlink: {active_fd_holders} active FD holder(s)")); }
        self.state = TransferState::UnlinkedSource; self.updated_at_utc = utc_s(now); Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BreakerBucket { Quarantine, Pause, IpBlock }

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CircuitBreaker { pub open: bool, quarantine_ts: Vec<i64>, pause_ts: Vec<i64>, ip_block_ts: Vec<i64> }

impl CircuitBreaker {
    pub fn new() -> Self { Self::default() }
    pub fn is_open(&self) -> bool { self.open }
    pub fn reset(&mut self) { self.open = false; self.quarantine_ts.clear(); self.pause_ts.clear(); self.ip_block_ts.clear(); }
    fn check_and_record(&mut self, bucket: BreakerBucket, limit: u32, now: DateTime<Utc>) -> Result<(), String> {
        if self.open { return Err("circuit breaker OPEN: auto-containment blocked until reset".into()); }
        let now_s = now.timestamp();
        let list = match bucket {
            BreakerBucket::Quarantine => &mut self.quarantine_ts,
            BreakerBucket::Pause => &mut self.pause_ts,
            BreakerBucket::IpBlock => &mut self.ip_block_ts,
        };
        list.retain(|&ts| now_s - ts < BREAKER_WINDOW_SECS);
        if list.len() >= limit as usize {
            self.open = true;
            return Err(format!("circuit breaker tripped ({} > {limit} in 10m)", list.len() + 1));
        }
        list.push(now_s);
        Ok(())
    }
}

pub fn parse_resolv_conf_nameservers(content: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in content.lines() {
        let mut parts = line.split(['#', ';']).next().unwrap_or("").split_whitespace();
        if parts.next() == Some("nameserver")
            && let Some(ip) = parts.next()
            && ip.parse::<IpAddr>().is_ok() && !out.iter().any(|x| x == ip) { out.push(ip.into()); }
    }
    out
}

pub fn build_infra_allowlist(policy: &PolicyContract, detected_ips: &[String]) -> Vec<String> {
    let mut merged = Vec::new();
    for raw in ["127.0.0.0/8", "127.0.0.1", "::1"].into_iter()
        .chain(detected_ips.iter().map(String::as_str))
        .chain(policy.protection.allowlist_infra.iter().map(String::as_str))
    {
        let s = raw.trim();
        if !s.is_empty() && !merged.iter().any(|x| x == s) { merged.push(s.into()); }
    }
    merged
}

pub fn is_infra_allowlisted(ip: &str, allowlist: &[String]) -> bool { is_ip_allowlisted(ip, allowlist) }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HealthStatus { Healthy, Down }

pub fn evaluate_healthcheck_rollback(before: HealthStatus, after: HealthStatus) -> bool {
    before == HealthStatus::Healthy && after == HealthStatus::Down
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainmentAuditEntry {
    pub timestamp_utc: String, pub actor: String, pub action: String,
    pub target: String, pub reason: String, pub outcome: String, pub rollback_ref: Option<String>,
}

pub fn append_audit_log(path: &Path, entry: &ContainmentAuditEntry) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| format!("failed creating audit dir: {e}"))?;
    }
    let mut sanitized = entry.clone();
    sanitized.reason = redact_secrets(&entry.reason);
    let json = serde_json::to_string(&sanitized).map_err(|e| format!("serialize audit failed: {e}"))?;
    let mut f = OpenOptions::new().create(true).append(true).open(path).map_err(|e| format!("failed opening audit {}: {e}", path.display()))?;
    writeln!(f, "{json}").map_err(|e| format!("failed writing audit: {e}"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DfirHandoffBundle {
    pub handoff_id: String, pub case_id: String, pub device_id: String, pub triggered_at_utc: String,
    pub trigger_reason: String, pub volatile_snapshot_sha256: String, pub threat_memory_snapshot: Vec<ThreatEntry>,
}

pub fn build_dfir_handoff(
    case_id: &str, device_id: &str, trigger_reason: &str,
    volatile_snapshot_bytes: &[u8], memory: &ThreatMemory, now: DateTime<Utc>,
) -> Result<(DfirHandoffBundle, CaseState), String> {
    let dev = device_id.trim();
    if dev.is_empty() || dev.contains(['/', '\\', '\0']) || dev.contains("..") { return Err("invalid device_id for DFIR handoff".into()); }
    if trigger_reason.trim().is_empty() { return Err("trigger_reason cannot be empty".into()); }
    let sha = sha256_bytes(volatile_snapshot_bytes);
    let reason = redact_secrets(trigger_reason.trim());
    let mut state = CaseState::new(case_id, ExecutionMode::Manual, 15).map_err(|e| e.to_string())?;
    state.evidence_manifest.push(EvidenceManifestEntry {
        artifact_id: "ART-01".into(), source_path: PathBuf::from(format!("volatile/{dev}-snapshot.bin")),
        sha256: sha.clone(), extracted_dir: PathBuf::from("workspace/extracted/ART-01"),
    });
    advance_phase(&mut state, CasePhase::Triage, Role::Manager).map_err(|e| e.to_string())?;
    let mut ioc = BTreeMap::new();
    ioc.insert("device_id".into(), Value::String(dev.into()));
    ioc.insert("volatile_snapshot_sha256".into(), Value::String(sha.clone()));
    ioc.insert("threat_memory_entries".into(), Value::from(memory.entries.len() as u64));
    ingest_findings(&mut state, vec![FindingCandidate {
        reported_by: Role::Manager, timestamp_utc: now, category: "tier2_watch_handoff".into(), summary: reason.clone(), ioc,
    }]).map_err(|e| e.to_string())?;
    Ok((DfirHandoffBundle {
        handoff_id: format!("handoff-{dev}-{}", now.format("%Y%m%dT%H%M%SZ")), case_id: case_id.into(),
        device_id: dev.into(), triggered_at_utc: utc_s(now), trigger_reason: reason,
        volatile_snapshot_sha256: sha, threat_memory_snapshot: memory.entries.values().cloned().collect(),
    }, state))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone};

    fn active_policy() -> PolicyContract { let mut p = PolicyContract::default(); p.enabled = true; p }
    fn req(action: ContainmentAction) -> ContainmentRequest {
        ContainmentRequest {
            request_id: "req-1".into(), actor: "watchd".into(), action,
            reason: "webshell password=s3cr3t".into(), signals_count: 2, ai_verified: true, is_overlay2_path: false,
        }
    }

    #[test]
    fn containment_allowlist_blocks_destructive_cmds_protected_traversal_and_overlay2() {
        let t0 = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        for bad in [
            "rm -rf /var/www/x", r"\rm /var/www/x", r#""rm" /x"#, "'rm' /x", "/bin/rm /x", "shred -u x",
            "truncate -s 0 x", "mkfs.ext4 /dev/sda1", "dd if=/dev/zero", "kill -9 99", "kill -SIGKILL 99",
            "kill -s kill 99", "bash -c id", "bash -lc id", "dash -ec id", "zsh -xc id", "sh -l -c id",
            "echo ok > /etc/passwd", "echo ok; id", "echo $(id)", "echo `id`",
        ] {
            assert!(reject_forbidden_raw_command(bad).is_err(), "{bad}");
        }
        assert!(reject_forbidden_raw_command("quarantine_move /var/www/s.php").is_ok());

        let mut p = active_policy();
        let allow = build_infra_allowlist(&p, &[]);
        let mut cb = CircuitBreaker::new();
        p.enabled = false;
        assert!(evaluate_containment(&req(ContainmentAction::QuarantineMove { src_path: "/var/www/s.php".into(), quarantine_id: "q1".into() }), &p, &allow, &mut cb, t0).is_err());

        p.enabled = true;
        for bad_req in [
            req(ContainmentAction::QuarantineMove { src_path: "/var/www/../../etc/passwd".into(), quarantine_id: "q1".into() }),
            req(ContainmentAction::QuarantineMove { src_path: "/./etc//ssh/sshd_config".into(), quarantine_id: "q1".into() }),
            req(ContainmentAction::QuarantineMove { src_path: "//boot//vmlinuz".into(), quarantine_id: "q1".into() }),
            req(ContainmentAction::QuarantineMove { src_path: "/etc/ssh/sshd_config".into(), quarantine_id: "q1".into() }),
            req(ContainmentAction::QuarantineMove { src_path: "/var/www/nginx".into(), quarantine_id: "q1".into() }),
            req(ContainmentAction::QuarantineMove { src_path: "/var/lib/docker/overlay2".into(), quarantine_id: "q1".into() }),
            req(ContainmentAction::QuarantineMove { src_path: "/var/lib/docker//overlay2/.".into(), quarantine_id: "q1".into() }),
            req(ContainmentAction::PauseProcess { pid: 1, service_name: "app".into() }),
            req(ContainmentAction::PauseProcess { pid: 222, service_name: "sshd".into() }),
            req(ContainmentAction::PauseProcess { pid: 223, service_name: "nginx".into() }),
            req(ContainmentAction::BlockEgressTemp { service_name: "sshd".into(), remote_ip: "203.0.113.9".into(), ttl_secs: 60 }),
            req(ContainmentAction::BlockEgressTemp { service_name: "nginx".into(), remote_ip: "203.0.113.9".into(), ttl_secs: 0 }),
            req(ContainmentAction::BlockEgressTemp { service_name: "nginx".into(), remote_ip: "10.8.0.2/32".into(), ttl_secs: 60 }),
            req(ContainmentAction::BlockEgressTemp { service_name: "nginx".into(), remote_ip: "127.0.0.1; rm -rf /".into(), ttl_secs: 60 }),
            ContainmentRequest { is_overlay2_path: true, ..req(ContainmentAction::QuarantineMove { src_path: "/var/lib/docker/overlay2/x".into(), quarantine_id: "q1".into() }) },
            ContainmentRequest { ai_verified: false, ..req(ContainmentAction::PauseProcess { pid: 99, service_name: "worker".into() }) },
            ContainmentRequest { signals_count: 1, ..req(ContainmentAction::PauseProcess { pid: 99, service_name: "worker".into() }) },
        ] {
            assert!(evaluate_containment(&bad_req, &p, &allow, &mut cb, t0).is_err());
        }

        let ok = evaluate_containment(&req(ContainmentAction::BlockEgressTemp { service_name: "nginx".into(), remote_ip: "203.0.113.9".into(), ttl_secs: 300 }), &p, &allow, &mut cb, t0).unwrap();
        assert!(ok.approved && !ok.reason.contains("s3cr3t"));
        let mut r = req(ContainmentAction::RestoreQuarantine { quarantine_id: "q1".into(), original_path: "/var/www/s.php".into() });
        r.ai_verified = false; r.signals_count = 0;
        assert!(evaluate_containment(&r, &p, &allow, &mut cb, t0).unwrap().approved);
        p.ai_actions.allow_quarantine_move = false;
        assert!(evaluate_containment(&req(ContainmentAction::QuarantineMove { src_path: "/var/www/s.php".into(), quarantine_id: "q1".into() }), &p, &allow, &mut cb, t0).is_err());
    }

    #[test]
    fn device3_transfer_state_machine_and_ack_validation() {
        let t0 = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let h = "a".repeat(64);
        assert!(validate_device3_ack(h.as_bytes(), &h).is_ok());
        for bad in ["a".repeat(63), "a".repeat(65), "A".repeat(64), format!("{h}\n"), "b".repeat(64)] {
            assert!(validate_device3_ack(bad.as_bytes(), &h).is_err());
        }

        let mut fail_rec = TransferRecord::new("t0", "/var/www/x.php", &h, t0).unwrap();
        assert!(fail_rec.mark_stable(false, t0).is_err() && fail_rec.state == TransferState::TransferFailed);
        assert!(fail_rec.mark_unlinked_source(0, t0).is_err());

        let mut rec = TransferRecord::new("t1", "/var/www/s.php", &h, t0).unwrap();
        assert!(rec.mark_unlinked_source(0, t0).is_err());
        rec.mark_stable(true, t0).unwrap(); rec.mark_transferred(t0).unwrap(); rec.verify_ack(h.as_bytes(), t0).unwrap();
        assert!(rec.mark_unlinked_source(1, t0).is_err());
        rec.mark_unlinked_source(0, t0).unwrap();
        assert_eq!(rec.state, TransferState::UnlinkedSource);

        let mut bad_ack = TransferRecord::new("t2", "/var/www/s2.php", &h, t0).unwrap();
        bad_ack.mark_stable(true, t0).unwrap(); bad_ack.mark_transferred(t0).unwrap();
        assert!(bad_ack.verify_ack("b".repeat(64).as_bytes(), t0).is_err() && bad_ack.state == TransferState::TransferFailed);
    }

    #[test]
    fn circuit_breaker_trips_per_bucket_and_slides_window() {
        let t0 = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let mut p = active_policy();
        p.circuit_breaker.max_quarantine_per_10m = 2;
        p.circuit_breaker.max_pause_per_10m = 1;
        p.circuit_breaker.max_ip_blocks_per_10m = 1;
        let allow = build_infra_allowlist(&p, &[]);
        let mut cb = CircuitBreaker::new();

        for i in 0..2 {
            assert!(evaluate_containment(&req(ContainmentAction::QuarantineMove { src_path: format!("/var/www/{i}.php"), quarantine_id: format!("q{i}") }), &p, &allow, &mut cb, t0).is_ok());
        }
        assert!(evaluate_containment(&req(ContainmentAction::QuarantineMove { src_path: "/var/www/2.php".into(), quarantine_id: "q2".into() }), &p, &allow, &mut cb, t0 + Duration::seconds(600)).is_ok());
        cb.reset();
        for i in 0..2 {
            assert!(evaluate_containment(&req(ContainmentAction::QuarantineMove { src_path: format!("/var/www/{i}.php"), quarantine_id: format!("q{i}") }), &p, &allow, &mut cb, t0).is_ok());
        }
        assert!(evaluate_containment(&req(ContainmentAction::QuarantineMove { src_path: "/var/www/2.php".into(), quarantine_id: "q2".into() }), &p, &allow, &mut cb, t0 + Duration::seconds(60)).is_err());
        assert!(cb.is_open());
        assert!(evaluate_containment(&req(ContainmentAction::PauseProcess { pid: 99, service_name: "worker".into() }), &p, &allow, &mut cb, t0).is_err());

        cb.reset();
        assert!(evaluate_containment(&req(ContainmentAction::PauseProcess { pid: 99, service_name: "worker".into() }), &p, &allow, &mut cb, t0).is_ok());
        assert!(evaluate_containment(&req(ContainmentAction::PauseProcess { pid: 100, service_name: "worker".into() }), &p, &allow, &mut cb, t0).is_err());
        cb.reset();
        assert!(evaluate_containment(&req(ContainmentAction::BlockEgressTemp { service_name: "nginx".into(), remote_ip: "203.0.113.5".into(), ttl_secs: 60 }), &p, &allow, &mut cb, t0).is_ok());
        assert!(evaluate_containment(&req(ContainmentAction::BlockEgressTemp { service_name: "nginx".into(), remote_ip: "203.0.113.6".into(), ttl_secs: 60 }), &p, &allow, &mut cb, t0).is_err());
    }

    #[test]
    fn infra_allowlist_healthcheck_audit_log_and_dfir_handoff() {
        let t0 = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let ns = parse_resolv_conf_nameservers("# comment\nnameserver 1.1.1.1\nnameserver 10.0.0.2\n");
        let p = active_policy();
        let allow = build_infra_allowlist(&p, &ns);
        let mut cb = CircuitBreaker::new();
        for ip in ["127.0.0.5", "::1", "1.1.1.1", "10.0.0.2"] {
            assert!(is_infra_allowlisted(ip, &allow));
            assert!(evaluate_containment(&req(ContainmentAction::BlockEgressTemp { service_name: "nginx".into(), remote_ip: ip.into(), ttl_secs: 60 }), &p, &allow, &mut cb, t0).is_err());
        }
        assert!(evaluate_healthcheck_rollback(HealthStatus::Healthy, HealthStatus::Down));
        assert!(!evaluate_healthcheck_rollback(HealthStatus::Down, HealthStatus::Down) && !evaluate_healthcheck_rollback(HealthStatus::Healthy, HealthStatus::Healthy));

        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("audit.jsonl");
        let e1 = ContainmentAuditEntry { timestamp_utc: "2027-01-01T12:00:00Z".into(), actor: "watchd".into(), action: "pause".into(), target: "pid:9".into(), reason: "token=secret123".into(), outcome: "ok".into(), rollback_ref: None };
        append_audit_log(&log_path, &e1).unwrap();
        append_audit_log(&log_path, &ContainmentAuditEntry { target: "pid:10".into(), ..e1 }).unwrap();
        let raw = fs::read_to_string(&log_path).unwrap();
        assert_eq!(raw.lines().count(), 2);
        assert!(!raw.contains("secret123") && raw.contains("<REDACTED>"));

        let mut mem = ThreatMemory::new(10);
        mem.record("fp-1", "webshell", 0, t0);
        let (bundle, case) = build_dfir_handoff("CASE-2027-01", "vps-1", "Tier2 password=pw", b"snap", &mem, t0).unwrap();
        assert!(case.validate().is_ok() && case.current_phase == CasePhase::Triage);
        assert_eq!((case.evidence_manifest.len(), case.findings.len(), bundle.volatile_snapshot_sha256.len()), (1, 1, 64));
        assert!(!bundle.trigger_reason.contains("pw") && bundle.threat_memory_snapshot.len() == 1);
        assert!(serde_json::from_str::<ContainmentRequest>(r#"{"request_id":"r","actor":"a","action":{"action":"pause_process","pid":2,"service_name":"x"},"reason":"r","signals_count":2,"ai_verified":true,"is_overlay2_path":false,"extra":1}"#).is_err());
        assert!(serde_json::from_str::<CircuitBreaker>(r#"{"open":false,"quarantine_ts":[],"pause_ts":[],"ip_block_ts":[],"extra":1}"#).is_err());
        assert!(serde_json::from_str::<ContainmentAuditEntry>(r#"{"timestamp_utc":"2027-01-01T12:00:00Z","actor":"a","action":"p","target":"t","reason":"r","outcome":"o","rollback_ref":null,"extra":1}"#).is_err());
    }
}
