use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::watch_sensor::WatchEvent;

pub const DEFAULT_CONTAIN_TTL_SECS: i64 = 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceChannel {
    Ingest,
    Contain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IngestEnvelope {
    pub device_id: String,
    pub sent_at_utc: String,
    pub nonce: String,
    pub signature: String,
    pub event: WatchEvent,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContainCommand {
    pub command_id: String,
    pub action: String,
    pub target: String,
    pub issued_at_utc: String,
    pub ttl_secs: i64,
    pub nonce: String,
    pub signature: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiLinkState {
    Online,
    AiOfflineDegraded,
}

/// Computes SHA-256 tag over `key|payload` (constant-time equality checked on verify).
/// ponytail: stdlib SHA-256 keyed tag for private WireGuard/VPN links; swap to HMAC/Ed25519 or mTLS if traversing untrusted networks.
pub fn sign_payload(key: &str, payload: &str) -> String {
    let mut h = Sha256::new();
    h.update(key.as_bytes());
    h.update(b"|");
    h.update(payload.as_bytes());
    format!("{:x}", h.finalize())
}

fn ct_eq(a: &str, b: &str) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.bytes().zip(b.bytes()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[derive(Debug, Default)]
pub struct NonceReplayGuard {
    seen: HashSet<String>,
}

impl NonceReplayGuard {
    pub fn check_and_record(&mut self, nonce: &str) -> Result<(), String> {
        if nonce.trim().is_empty() {
            return Err("empty nonce rejected".into());
        }
        if !self.seen.insert(nonce.to_string()) {
            return Err(format!("replayed nonce rejected: {nonce}"));
        }
        Ok(())
    }
}

pub fn build_ingest_envelope(
    ingest_key: &str,
    event: WatchEvent,
    nonce: String,
    now: DateTime<Utc>,
) -> IngestEnvelope {
    let sent_at_utc = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let device_id = event.device_id.clone();
    let msg = format!("{device_id}|{sent_at_utc}|{nonce}|{}", event.seq_id);
    let signature = sign_payload(ingest_key, &msg);
    IngestEnvelope {
        device_id,
        sent_at_utc,
        nonce,
        signature,
        event,
    }
}

pub fn verify_ingest_envelope(
    ingest_key: &str,
    env: &IngestEnvelope,
    replay: &mut NonceReplayGuard,
) -> Result<(), String> {
    let msg = format!("{}|{}|{}|{}", env.device_id, env.sent_at_utc, env.nonce, env.event.seq_id);
    let expected = sign_payload(ingest_key, &msg);
    if !ct_eq(&expected, &env.signature) {
        return Err("invalid ingest_key signature".into());
    }
    replay.check_and_record(&env.nonce)
}

pub fn verify_contain_command(
    contain_key: &str,
    ingest_key: &str,
    cmd: &ContainCommand,
    now: DateTime<Utc>,
    replay: &mut NonceReplayGuard,
) -> Result<(), String> {
    if ct_eq(contain_key, ingest_key) {
        return Err("key separation violation: ingest_key and contain_key must differ".into());
    }
    if cmd.ttl_secs <= 0 || cmd.ttl_secs > DEFAULT_CONTAIN_TTL_SECS {
        return Err(format!("contain command TTL out of range: {}", cmd.ttl_secs));
    }
    let issued = DateTime::parse_from_rfc3339(&cmd.issued_at_utc)
        .map_err(|e| format!("invalid issued_at_utc: {e}"))?
        .with_timezone(&Utc);
    let age = now.signed_duration_since(issued).num_seconds();
    if age < -5 || age > cmd.ttl_secs {
        return Err(format!("contain command expired (age={age}s, ttl={}s)", cmd.ttl_secs));
    }
    let msg = format!(
        "{}|{}|{}|{}|{}|{}",
        cmd.command_id, cmd.action, cmd.target, cmd.issued_at_utc, cmd.ttl_secs, cmd.nonce
    );
    let expected = sign_payload(contain_key, &msg);
    if !ct_eq(&expected, &cmd.signature) {
        return Err("invalid contain_key signature".into());
    }
    replay.check_and_record(&cmd.nonce)
}

/// Pushes JSON-lines spool events one-way over private TCP (WireGuard/VPN).
/// Returns `(sent_count, link_state)`. Unsent events remain in `spool_path` for replay.
pub fn replay_spool_to_device2(
    spool_path: &Path,
    addr: &str,
    ingest_key: &str,
    timeout: Duration,
) -> Result<(usize, AiLinkState), String> {
    if !spool_path.exists() {
        return Ok((0, AiLinkState::Online));
    }
    let file = File::open(spool_path)
        .map_err(|e| format!("failed opening spool {}: {e}", spool_path.display()))?;
    let lines: Vec<String> = BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter(|l| !l.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return Ok((0, AiLinkState::Online));
    }

    let sock_addr = addr
        .parse()
        .map_err(|e| format!("invalid device2 addr {addr}: {e}"))?;
    let mut stream = match TcpStream::connect_timeout(&sock_addr, timeout) {
        Ok(s) => s,
        Err(_) => return Ok((0, AiLinkState::AiOfflineDegraded)),
    };
    let _ = stream.set_write_timeout(Some(timeout));

    let mut sent = 0usize;
    for (idx, line) in lines.iter().enumerate() {
        let ev: WatchEvent = serde_json::from_str(line)
            .map_err(|e| format!("corrupt spool event at line {}: {e}", idx + 1))?;
        let env = build_ingest_envelope(
            ingest_key,
            ev,
            format!("{}-{}", std::process::id(), idx),
            Utc::now(),
        );
        let payload = format!(
            "{}\n",
            serde_json::to_string(&env).map_err(|e| format!("serialize envelope failed: {e}"))?
        );
        if stream.write_all(payload.as_bytes()).is_err() {
            // Keep unsent tail in spool for next replay.
            let remaining = lines[sent..].join("\n") + "\n";
            fs::write(spool_path, remaining)
                .map_err(|e| format!("failed updating spool tail: {e}"))?;
            return Ok((sent, AiLinkState::AiOfflineDegraded));
        }
        sent += 1;
    }

    fs::write(spool_path, "").map_err(|e| format!("failed clearing sent spool: {e}"))?;
    Ok((sent, AiLinkState::Online))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as CDuration;

    fn sample_event(seq: u64) -> WatchEvent {
        WatchEvent {
            schema_version: 1,
            device_id: "vps-01".into(),
            seq_id: seq,
            timestamp_utc: "2027-01-01T00:00:00Z".into(),
            tier: "tier_0".into(),
            kind: "heartbeat".into(),
            hit_count: 1,
            summary: "ok".into(),
            payload_redacted: None,
        }
    }

    #[test]
    fn ingest_signature_and_replay_guard() {
        let now = Utc::now();
        let env = build_ingest_envelope("ingest-secret", sample_event(1), "n-1".into(), now);
        let mut replay = NonceReplayGuard::default();
        assert!(verify_ingest_envelope("ingest-secret", &env, &mut replay).is_ok());
        assert!(verify_ingest_envelope("ingest-secret", &env, &mut replay).is_err());
        assert!(verify_ingest_envelope("wrong-key", &env, &mut replay).is_err());
    }

    #[test]
    fn contain_command_enforces_key_separation_and_ttl() {
        let now = Utc::now();
        let issued = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let msg = format!("c-1|pause_process|1234|{issued}|60|nc-1");
        let sig = sign_payload("contain-secret", &msg);
        let cmd = ContainCommand {
            command_id: "c-1".into(),
            action: "pause_process".into(),
            target: "1234".into(),
            issued_at_utc: issued,
            ttl_secs: 60,
            nonce: "nc-1".into(),
            signature: sig,
        };
        let mut replay = NonceReplayGuard::default();
        // Reject when both keys are identical.
        assert!(verify_contain_command("contain-secret", "contain-secret", &cmd, now, &mut replay).is_err());
        // Reject when expired.
        assert!(
            verify_contain_command(
                "contain-secret",
                "ingest-secret",
                &cmd,
                now + CDuration::seconds(120),
                &mut replay
            )
            .is_err()
        );
        // Valid with distinct key and within TTL.
        assert!(verify_contain_command("contain-secret", "ingest-secret", &cmd, now, &mut replay).is_ok());
    }
}
