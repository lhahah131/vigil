use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::core::findings::redact_secrets;
use crate::core::watch_ai::{AiVerdict, ModelTrackRecord, VerificationStatus, VerifiedAiResult};
use crate::core::watch_memory::{ThreatDecision, ThreatMemory};
use crate::core::watch_policy::OncallPolicy;
use crate::core::watch_sensor::FileMeta;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertTier { Tier1, Tier2 }

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreMoveActionStatus { AlertOnlyUncertain, AwaitingHumanConfirmation, ReadyForIsolationDevice3 }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreMoveAlert {
    pub alert_id: String,
    pub timestamp_utc: String,
    pub device_id: String,
    pub tier: AlertTier,
    pub ai_reason: String,
    pub ai_confidence: u8,
    pub verification_status: VerificationStatus,
    pub action_status: PreMoveActionStatus,
    pub file_meta: FileMeta,
    pub holders_fd: Vec<String>,
    pub signals: Vec<String>,
}

impl PreMoveAlert {
    pub fn validate(&self) -> Result<(), String> {
        if self.alert_id.trim().is_empty() || self.device_id.trim().is_empty() || self.file_meta.path.trim().is_empty() {
            return Err("alert_id, device_id, and file_meta.path cannot be empty".into());
        }
        if self.ai_confidence > 100 {
            return Err(format!("ai_confidence {} exceeds 100", self.ai_confidence));
        }
        parse_utc_z(&self.timestamp_utc)?;
        validate_ai_reason(&self.ai_reason, &self.file_meta.path)?;
        Ok(())
    }
}

fn parse_utc_z(ts: &str) -> Result<DateTime<Utc>, String> {
    let s = ts.trim();
    if !s.ends_with('Z') {
        return Err(format!("timestamp must end with UTC 'Z': {ts}"));
    }
    DateTime::parse_from_rfc3339(s).map(|dt| dt.with_timezone(&Utc)).map_err(|e| format!("invalid RFC3339 UTC timestamp '{ts}': {e}"))
}

fn fmt_utc(ts: DateTime<Utc>) -> String {
    ts.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn validate_ai_reason<'a>(reason: &'a str, path: &str) -> Result<&'a str, String> {
    let trimmed = reason.trim();
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path).trim();
    if trimmed.is_empty() || trimmed == path.trim() || (!base.is_empty() && trimmed == base) {
        return Err("ai_reason cannot be empty or filename-only".into());
    }
    Ok(trimmed)
}

#[allow(clippy::too_many_arguments)]
pub fn build_pre_move_alert(
    alert_id: impl Into<String>, timestamp_utc: DateTime<Utc>, device_id: impl Into<String>, tier: AlertTier,
    ai: &VerifiedAiResult, ai_reason: &str, file_meta: FileMeta, holders_fd: Vec<String>, signals: Vec<String>,
) -> Result<PreMoveAlert, String> {
    if ai.status == VerificationStatus::Verified && ai.effective_verdict == AiVerdict::Benign {
        return Err("refusing pre-move alert for verified benign file".into());
    }
    let reason_trimmed = validate_ai_reason(ai_reason, &file_meta.path)?;
    let holders_fd: Vec<String> = holders_fd.into_iter().map(|h| redact_secrets(&h)).collect();
    let signals: Vec<String> = signals.into_iter().map(|s| redact_secrets(&s)).collect();
    let action_status = if ai.status != VerificationStatus::Verified || ai.effective_verdict == AiVerdict::Uncertain {
        PreMoveActionStatus::AlertOnlyUncertain
    } else if !holders_fd.is_empty() || tier == AlertTier::Tier1 {
        PreMoveActionStatus::AwaitingHumanConfirmation
    } else {
        PreMoveActionStatus::ReadyForIsolationDevice3
    };
    let alert = PreMoveAlert {
        alert_id: alert_id.into(), timestamp_utc: fmt_utc(timestamp_utc), device_id: device_id.into(), tier,
        ai_reason: redact_secrets(reason_trimmed), ai_confidence: ai.confidence.min(100),
        verification_status: ai.status, action_status, file_meta, holders_fd, signals,
    };
    alert.validate()?;
    Ok(alert)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryChannel { TelegramGroup, OncallDm, SocWebhook, MorningDigest }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationTarget {
    pub channel: DeliveryChannel,
    pub recipient: String,
    pub dnd_bypass: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationPayload {
    pub alert_id: String,
    pub tier: AlertTier,
    pub dnd_bypass: bool,
    pub title: String,
    pub body: String,
    pub targets: Vec<NotificationTarget>,
    pub feedback_actions: Vec<String>,
}

fn feedback_actions() -> Vec<String> {
    vec!["allowlist_hash".into(), "snooze".into(), "confirm_threat".into()]
}

fn format_alert_body(a: &PreMoveAlert) -> String {
    let m = &a.file_meta;
    let holders = if a.holders_fd.is_empty() { "none".into() } else { a.holders_fd.join(",") };
    let sigs = if a.signals.is_empty() { "none".into() } else { a.signals.join(",") };
    redact_secrets(&format!(
        "device={} path={} sha256={} size={} inode={:?} nlink={:?} uid={:?} gid={:?} mode={:?} mtime={:?} atime={:?} ctime={:?} conf={} verify={:?} status={:?} holders={} signals={} reason={}",
        a.device_id, m.path, m.sha256, m.size_bytes, m.inode, m.nlink, m.uid, m.gid, m.mode_octal,
        m.mtime_utc, m.atime_utc, m.ctime_utc, a.ai_confidence, a.verification_status, a.action_status,
        holders, sigs, a.ai_reason,
    ))
}

fn push_dm_targets(out: &mut Vec<NotificationTarget>, recipients: &[String]) {
    for r in recipients.iter().map(|s| s.trim()).filter(|s| !s.is_empty()) {
        out.push(NotificationTarget { channel: DeliveryChannel::OncallDm, recipient: r.into(), dnd_bypass: true });
    }
}

pub fn route_notification(
    alert: &PreMoveAlert, telegram_group_id: Option<&str>, oncall: &OncallPolicy,
    group_delivery_failed: bool, soc_webhook_configured: bool,
) -> NotificationPayload {
    let group_id = telegram_group_id.map(str::trim).filter(|s| !s.is_empty());
    let (dnd_bypass, targets) = match alert.tier {
        AlertTier::Tier1 => (false, vec![NotificationTarget { channel: DeliveryChannel::MorningDigest, recipient: "morning_digest".into(), dnd_bypass: false }]),
        AlertTier::Tier2 => {
            let mut list = Vec::new();
            if let Some(gid) = group_id && !group_delivery_failed {
                list.push(NotificationTarget { channel: DeliveryChannel::TelegramGroup, recipient: gid.into(), dnd_bypass: true });
            }
            push_dm_targets(&mut list, &oncall.oncall_recipients);
            if group_delivery_failed && !list.iter().any(|t| t.channel == DeliveryChannel::OncallDm) {
                push_dm_targets(&mut list, &oncall.fallback_oncall_recipients);
            }
            if soc_webhook_configured {
                list.push(NotificationTarget { channel: DeliveryChannel::SocWebhook, recipient: "soc_webhook".into(), dnd_bypass: true });
            }
            (true, list)
        }
    };
    NotificationPayload {
        alert_id: alert.alert_id.clone(), tier: alert.tier, dnd_bypass,
        title: format!("[{:?}] {} ({})", alert.tier, alert.device_id, alert.alert_id),
        body: format_alert_body(alert), targets, feedback_actions: feedback_actions(),
    }
}

pub fn build_tier1_digest(alerts: &[PreMoveAlert], now: DateTime<Utc>) -> Option<NotificationPayload> {
    let t1: Vec<&PreMoveAlert> = alerts.iter().filter(|a| a.tier == AlertTier::Tier1).collect();
    if t1.is_empty() {
        return None;
    }
    let body = t1
        .iter()
        .map(|a| redact_secrets(&format!("{} | {} | {} | {}% | {}", a.alert_id, a.device_id, a.file_meta.path, a.ai_confidence, a.ai_reason)))
        .collect::<Vec<_>>()
        .join("\n");
    Some(NotificationPayload {
        alert_id: format!("digest-{}", now.format("%Y%m%dT%H%M%SZ")),
        tier: AlertTier::Tier1,
        dnd_bypass: false,
        title: format!("Tier 1 Morning Digest ({} items)", t1.len()),
        body,
        targets: vec![NotificationTarget { channel: DeliveryChannel::MorningDigest, recipient: "morning_digest".into(), dnd_bypass: false }],
        feedback_actions: feedback_actions(),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertAckState {
    pub alert_id: String,
    pub sent_at_utc: String,
    pub claimed_by: Option<String>,
    pub claimed_at_utc: Option<String>,
}

impl AlertAckState {
    pub fn new(alert_id: impl Into<String>, sent_at: DateTime<Utc>) -> Result<Self, String> {
        let alert_id = alert_id.into();
        if alert_id.trim().is_empty() {
            return Err("alert_id cannot be empty".into());
        }
        Ok(Self { alert_id, sent_at_utc: fmt_utc(sent_at), claimed_by: None, claimed_at_utc: None })
    }

    pub fn ack_alert(&mut self, actor: &str, now: DateTime<Utc>) -> Result<String, String> {
        let actor = actor.trim();
        if actor.is_empty() {
            return Err("actor cannot be empty".into());
        }
        if let (Some(by), Some(at)) = (&self.claimed_by, &self.claimed_at_utc) {
            return Err(format!("alert already claimed by {by} at {at}"));
        }
        let ts = fmt_utc(now);
        self.claimed_by = Some(actor.into());
        self.claimed_at_utc = Some(ts.clone());
        Ok(format!("[CLAIMED by {actor} at {ts}]"))
    }

    pub fn claim_banner(&self) -> Option<String> {
        self.claimed_by.as_ref().zip(self.claimed_at_utc.as_ref()).map(|(by, at)| format!("[CLAIMED by {by} at {at}]"))
    }

    pub fn needs_escalation(&self, now: DateTime<Utc>, timeout_mins: u32) -> bool {
        self.claimed_by.is_none()
            && parse_utc_z(&self.sent_at_utc).is_ok_and(|sent| now.signed_duration_since(sent).num_seconds() >= (timeout_mins as i64) * 60)
    }

    pub fn escalation_recipients(&self, now: DateTime<Utc>, timeout_mins: u32, oncall: &OncallPolicy) -> Vec<String> {
        if self.needs_escalation(now, timeout_mins) { oncall.fallback_oncall_recipients.clone() } else { Vec::new() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DedupRecord {
    last_delivered_utc: String,
    suppressed_count: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DedupOutcome { Deliver, Suppressed { suppressed_count: u64 } }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertDeduplicator {
    pub cooldown_secs: u64,
    entries: BTreeMap<String, DedupRecord>,
}

impl AlertDeduplicator {
    pub fn new(cooldown_secs: u64) -> Self {
        Self { cooldown_secs, entries: BTreeMap::new() }
    }

    pub fn should_deliver(&mut self, device_id: &str, dedup_key: &str, now: DateTime<Utc>) -> DedupOutcome {
        let key = format!("{device_id}\x1f{dedup_key}");
        if self.cooldown_secs > 0
            && let Some(rec) = self.entries.get_mut(&key)
            && let Ok(last) = parse_utc_z(&rec.last_delivered_utc)
            && now.signed_duration_since(last).num_seconds() < self.cooldown_secs as i64
        {
            rec.suppressed_count = rec.suppressed_count.saturating_add(1);
            return DedupOutcome::Suppressed { suppressed_count: rec.suppressed_count };
        }
        self.entries.insert(key, DedupRecord { last_delivered_utc: fmt_utc(now), suppressed_count: 0 });
        DedupOutcome::Deliver
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FeedbackAction { AllowlistHash, Snooze { ttl_secs: u64 }, ConfirmThreat }

pub fn apply_feedback(
    mem: &mut ThreatMemory,
    track: Option<&mut ModelTrackRecord>,
    fingerprint: &str,
    kind: &str,
    action: FeedbackAction,
    now: DateTime<Utc>,
) -> Result<(), String> {
    if fingerprint.trim().is_empty() {
        return Err("fingerprint cannot be empty".into());
    }
    if matches!(action, FeedbackAction::Snooze { ttl_secs: 0 }) {
        return Err("snooze ttl_secs must be > 0".into());
    }
    if !mem.entries.contains_key(fingerprint) {
        mem.record(fingerprint, kind, 0, now);
    } else if let Some(entry) = mem.entries.get_mut(fingerprint) {
        entry.last_seen_utc = fmt_utc(now);
    }
    match action {
        FeedbackAction::AllowlistHash => {
            mem.set_decision(fingerprint, ThreatDecision::AllowlistedHash, Some(0))?;
            if let Some(t) = track { t.record_false_positive(); }
        }
        FeedbackAction::Snooze { ttl_secs } => mem.set_decision(fingerprint, ThreatDecision::Snoozed, Some(ttl_secs))?,
        FeedbackAction::ConfirmThreat => {
            mem.set_decision(fingerprint, ThreatDecision::ConfirmedThreat, Some(0))?;
            if let Some(t) = track { t.record_true_positive(); }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredentialAssetKind { MtlsCert, WireguardKey, TelegramToken, AiApiToken, SocWebhookToken }

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExpirySeverity { H30, H14, H3, Expired }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpiringAsset {
    pub asset_id: String,
    pub kind: CredentialAssetKind,
    pub expires_at_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExpiryWarning {
    pub asset_id: String,
    pub kind: CredentialAssetKind,
    pub severity: ExpirySeverity,
    pub days_remaining: i64,
    pub expires_at_utc: String,
}

pub fn check_expiry_warnings(assets: &[ExpiringAsset], warn_days: &[u32], now: DateTime<Utc>) -> Result<Vec<ExpiryWarning>, String> {
    let mut thresholds: Vec<u32> = if warn_days.is_empty() { vec![3, 14, 30] } else { warn_days.iter().copied().filter(|&d| d > 0).collect() };
    thresholds.sort_unstable();
    let mut warnings = Vec::new();
    for asset in assets {
        if asset.asset_id.trim().is_empty() {
            return Err("asset_id cannot be empty".into());
        }
        let secs_left = parse_utc_z(&asset.expires_at_utc)?.signed_duration_since(now).num_seconds();
        let severity = if secs_left <= 0 {
            Some(ExpirySeverity::Expired)
        } else {
            thresholds.iter().copied().find(|&d| secs_left <= (d as i64) * 86_400).map(|d| match d {
                0..=3 => ExpirySeverity::H3,
                4..=14 => ExpirySeverity::H14,
                _ => ExpirySeverity::H30,
            })
        };
        if let Some(severity) = severity {
            warnings.push(ExpiryWarning {
                asset_id: asset.asset_id.clone(),
                kind: asset.kind,
                severity,
                days_remaining: secs_left / 86_400,
                expires_at_utc: asset.expires_at_utc.clone(),
            });
        }
    }
    Ok(warnings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::watch_ai::AiRecommendedAction;
    use chrono::{Duration, TimeZone};

    fn meta() -> FileMeta {
        FileMeta {
            path: "/var/www/html/shell.php".into(), size_bytes: 512, sha256: "a".repeat(64),
            inode: Some(42), nlink: Some(1), uid: Some(33), gid: Some(33), mode_octal: Some("0644".into()),
            mtime_utc: Some("2027-01-01T00:00:00Z".into()), atime_utc: Some("2027-01-01T00:00:00Z".into()), ctime_utc: Some("2027-01-01T00:00:00Z".into()),
        }
    }

    fn ai(status: VerificationStatus, verdict: AiVerdict) -> VerifiedAiResult {
        VerifiedAiResult { status, effective_verdict: verdict, effective_action: AiRecommendedAction::QuarantineMove, confidence: 91, notes: vec![] }
    }

    #[test]
    fn pre_move_alert_validates_redacts_and_sets_action_status() {
        let t0 = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        assert!(build_pre_move_alert("a1", t0, "vps-1", AlertTier::Tier2, &ai(VerificationStatus::Verified, AiVerdict::Benign), "ok", meta(), vec![], vec![]).is_err());
        let mal = ai(VerificationStatus::Verified, AiVerdict::Malicious);
        for bad in ["", "   ", "shell.php", "/var/www/html/shell.php"] {
            assert!(build_pre_move_alert("a1", t0, "vps-1", AlertTier::Tier2, &mal, bad, meta(), vec![], vec![]).is_err());
        }
        let held = build_pre_move_alert("a1", t0, "vps-1", AlertTier::Tier2, &mal, "Webshell password=hunter2", meta(), vec!["pid=99 Bearer tok123".into()], vec!["eval_post".into()]).unwrap();
        assert_eq!(held.action_status, PreMoveActionStatus::AwaitingHumanConfirmation);
        assert!(!held.ai_reason.contains("hunter2") && !held.holders_fd[0].contains("tok123"));
        assert_eq!((held.file_meta.inode, held.file_meta.nlink), (Some(42), Some(1)));
        let ready = build_pre_move_alert("a2", t0, "vps-1", AlertTier::Tier2, &mal, "Unheld drop", meta(), vec![], vec![]).unwrap();
        assert_eq!(ready.action_status, PreMoveActionStatus::ReadyForIsolationDevice3);
    }

    #[test]
    fn routing_handles_tier1_digest_tier2_dual_delivery_and_fallbacks() {
        let t0 = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let mal = ai(VerificationStatus::Verified, AiVerdict::Malicious);
        let oncall = OncallPolicy { oncall_recipients: vec!["@oncall1".into()], fallback_oncall_recipients: vec!["@lead".into()] };
        let a1 = build_pre_move_alert("a1", t0, "vps-1", AlertTier::Tier1, &mal, "Low risk", meta(), vec![], vec![]).unwrap();
        let p1 = route_notification(&a1, Some("-100123"), &oncall, false, true);
        assert!(!p1.dnd_bypass && p1.targets.len() == 1 && p1.targets[0].channel == DeliveryChannel::MorningDigest);
        assert!(build_tier1_digest(&[a1], t0).is_some());

        let a2 = build_pre_move_alert("a2", t0, "vps-1", AlertTier::Tier2, &mal, "Webshell drop", meta(), vec![], vec![]).unwrap();
        let p2 = route_notification(&a2, Some("-100123"), &oncall, false, true);
        assert!(p2.dnd_bypass && p2.targets.iter().all(|t| t.dnd_bypass));
        assert!(p2.targets.iter().any(|t| t.channel == DeliveryChannel::TelegramGroup && t.recipient == "-100123"));
        assert!(p2.targets.iter().any(|t| t.channel == DeliveryChannel::OncallDm && t.recipient == "@oncall1"));
        assert!(p2.targets.iter().any(|t| t.channel == DeliveryChannel::SocWebhook));
        assert!(p2.body.contains("inode=Some(42)") && p2.body.contains("sha256="));

        let blank_group = route_notification(&a2, Some("   "), &oncall, false, false);
        assert!(!blank_group.targets.iter().any(|t| t.channel == DeliveryChannel::TelegramGroup));
        let empty_primary = OncallPolicy { oncall_recipients: vec![], fallback_oncall_recipients: vec!["@lead".into()] };
        let fb = route_notification(&a2, Some("-100123"), &empty_primary, true, false);
        assert_eq!((fb.targets.len(), fb.targets[0].recipient.as_str()), (1, "@lead"));
    }

    #[test]
    fn ack_state_and_dedup_enforce_claims_escalation_and_cooldown() {
        let t0 = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let oncall = OncallPolicy { oncall_recipients: vec![], fallback_oncall_recipients: vec!["@fallback".into()] };
        let mut ack = AlertAckState::new("a1", t0).unwrap();
        assert!(ack.ack_alert("   ", t0).is_err());
        assert!(!ack.needs_escalation(t0 + Duration::minutes(4), 5));
        assert!(ack.needs_escalation(t0 + Duration::minutes(5), 5));
        assert_eq!(ack.escalation_recipients(t0 + Duration::minutes(5), 5, &oncall), vec!["@fallback".to_string()]);
        assert!(ack.ack_alert("alice", t0 + Duration::minutes(1)).unwrap().starts_with("[CLAIMED by alice at 2027-01-01T12:01:00Z]"));
        assert!(ack.ack_alert("bob", t0 + Duration::minutes(2)).is_err());
        assert!(!ack.needs_escalation(t0 + Duration::minutes(10), 5));

        let mut dedup = AlertDeduplicator::new(60);
        assert_eq!(dedup.should_deliver("vps-1", "fp-1", t0), DedupOutcome::Deliver);
        assert_eq!(dedup.should_deliver("vps-1", "fp-1", t0 + Duration::seconds(10)), DedupOutcome::Suppressed { suppressed_count: 1 });
        assert_eq!(dedup.should_deliver("vps-1", "fp-1", t0 + Duration::seconds(60)), DedupOutcome::Deliver);
    }

    #[test]
    fn feedback_loop_rejects_zero_snooze_and_updates_memory_and_track() {
        let t0 = Utc.with_ymd_and_hms(2027, 1, 1, 12, 0, 0).unwrap();
        let mut mem = ThreatMemory::new(10);
        let mut track = ModelTrackRecord::new("claude-sonnet");
        assert!(apply_feedback(&mut mem, Some(&mut track), "fp-1", "upload", FeedbackAction::Snooze { ttl_secs: 0 }, t0).is_err());
        apply_feedback(&mut mem, Some(&mut track), "fp-1", "upload", FeedbackAction::AllowlistHash, t0).unwrap();
        apply_feedback(&mut mem, Some(&mut track), "fp-2", "upload", FeedbackAction::Snooze { ttl_secs: 300 }, t0).unwrap();
        apply_feedback(&mut mem, Some(&mut track), "fp-3", "upload", FeedbackAction::ConfirmThreat, t0).unwrap();
        assert!(mem.is_allowlisted("fp-1") && track.false_positives == 1);
        assert_eq!((mem.entries["fp-2"].decision, mem.entries["fp-3"].decision, track.true_positives), (ThreatDecision::Snoozed, ThreatDecision::ConfirmedThreat, 1));
        assert_eq!(mem.prune_expired(t0 + Duration::seconds(301)), 1);
        assert!(mem.entries.contains_key("fp-1") && mem.entries.contains_key("fp-3"));
    }

    #[test]
    fn expiry_warnings_enforce_utc_z_and_threshold_buckets() {
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 0, 0, 0).unwrap();
        let bad = vec![ExpiringAsset { asset_id: "m".into(), kind: CredentialAssetKind::MtlsCert, expires_at_utc: "2027-01-10T00:00:00+00:00".into() }];
        assert!(check_expiry_warnings(&bad, &[30, 14, 3], now).is_err());
        let assets = vec![
            ExpiringAsset { asset_id: "a-exp".into(), kind: CredentialAssetKind::AiApiToken, expires_at_utc: "2027-01-01T00:00:00Z".into() },
            ExpiringAsset { asset_id: "a-h3".into(), kind: CredentialAssetKind::MtlsCert, expires_at_utc: "2027-01-04T00:00:00Z".into() },
            ExpiringAsset { asset_id: "a-h14".into(), kind: CredentialAssetKind::WireguardKey, expires_at_utc: "2027-01-15T00:00:00Z".into() },
            ExpiringAsset { asset_id: "a-h30".into(), kind: CredentialAssetKind::TelegramToken, expires_at_utc: "2027-01-31T00:00:00Z".into() },
            ExpiringAsset { asset_id: "a-ok".into(), kind: CredentialAssetKind::SocWebhookToken, expires_at_utc: "2027-02-01T00:00:01Z".into() },
        ];
        let got = check_expiry_warnings(&assets, &[30, 14, 3], now).unwrap();
        assert_eq!(got.iter().map(|w| w.severity).collect::<Vec<_>>(), vec![ExpirySeverity::Expired, ExpirySeverity::H3, ExpirySeverity::H14, ExpirySeverity::H30]);
    }

    #[test]
    fn external_structs_deny_unknown_fields_and_validate() {
        assert!(serde_json::from_str::<ExpiringAsset>(r#"{"asset_id":"x","kind":"mtls_cert","expires_at_utc":"2027-01-01T00:00:00Z","extra":1}"#).is_err());
        assert!(serde_json::from_str::<NotificationTarget>(r#"{"channel":"oncall_dm","recipient":"@a","dnd_bypass":true,"extra":1}"#).is_err());
        assert!(serde_json::from_str::<FeedbackAction>(r#"{"snooze":{"ttl_secs":10,"extra":1}}"#).is_err());
        let bad_alert = serde_json::from_str::<PreMoveAlert>(
            r#"{"alert_id":"a","timestamp_utc":"2027-01-01T00:00:00+00:00","device_id":"d","tier":"tier2","ai_reason":"shell.php","ai_confidence":105,"verification_status":"verified","action_status":"alert_only_uncertain","file_meta":{"path":"/var/www/shell.php","size_bytes":1,"sha256":"a","inode":null,"nlink":null,"uid":null,"gid":null,"mode_octal":null,"mtime_utc":null,"atime_utc":null,"ctime_utc":null},"holders_fd":[],"signals":[]}"#,
        ).unwrap();
        assert!(bad_alert.validate().is_err());
    }
}
