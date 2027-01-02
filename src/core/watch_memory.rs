use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatDecision {
    Observed,
    AllowlistedHash,
    Snoozed,
    ConfirmedThreat,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreatEntry {
    pub fingerprint: String,
    pub kind: String,
    pub hit_count: u64,
    pub first_seen_utc: String,
    pub last_seen_utc: String,
    pub ttl_secs: u64,
    pub decision: ThreatDecision,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreatMemory {
    pub schema_version: u32,
    pub max_entries: usize,
    pub entries: BTreeMap<String, ThreatEntry>,
}

impl ThreatMemory {
    pub fn new(max_entries: usize) -> Self {
        Self {
            schema_version: 1,
            max_entries: max_entries.max(1),
            entries: BTreeMap::new(),
        }
    }

    pub fn load(path: &Path, max_entries: usize) -> Result<Self, String> {
        if !path.exists() {
            return Ok(Self::new(max_entries));
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed reading threat_memory {}: {e}", path.display()))?;
        let mem: Self = serde_json::from_str(&raw)
            .map_err(|e| format!("invalid threat_memory {}: {e}", path.display()))?;
        if mem.schema_version != 1 {
            return Err(format!("unsupported threat_memory schema_version: {}", mem.schema_version));
        }
        Ok(mem)
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating dir {}: {e}", parent.display()))?;
        }
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("failed serializing threat_memory: {e}"))?;
        fs::write(path, json)
            .map_err(|e| format!("failed writing threat_memory {}: {e}", path.display()))
    }

    pub fn record(&mut self, fingerprint: &str, kind: &str, ttl_secs: u64, now: DateTime<Utc>) -> &ThreatEntry {
        let now_str = now.to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        if self.entries.contains_key(fingerprint) {
            let entry = self.entries.get_mut(fingerprint).expect("checked");
            entry.hit_count = entry.hit_count.saturating_add(1);
            entry.last_seen_utc = now_str;
            return entry;
        }
        self.prune_expired(now);
        self.evict_if_full();
        self.entries.insert(
            fingerprint.to_string(),
            ThreatEntry {
                fingerprint: fingerprint.to_string(),
                kind: kind.to_string(),
                hit_count: 1,
                first_seen_utc: now_str.clone(),
                last_seen_utc: now_str,
                ttl_secs,
                decision: ThreatDecision::Observed,
            },
        );
        self.entries.get(fingerprint).expect("just inserted")
    }

    pub fn set_decision(
        &mut self,
        fingerprint: &str,
        decision: ThreatDecision,
        ttl_secs: Option<u64>,
    ) -> Result<(), String> {
        let entry = self
            .entries
            .get_mut(fingerprint)
            .ok_or_else(|| format!("unknown fingerprint: {fingerprint}"))?;
        entry.decision = decision;
        if let Some(ttl) = ttl_secs {
            entry.ttl_secs = ttl;
        }
        Ok(())
    }

    pub fn is_allowlisted(&self, fingerprint: &str) -> bool {
        self.entries
            .get(fingerprint)
            .is_some_and(|e| e.decision == ThreatDecision::AllowlistedHash)
    }

    pub fn prune_expired(&mut self, now: DateTime<Utc>) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| {
            // Permanent allowlists/confirmed threats do not auto-expire on TTL 0.
            if entry.ttl_secs == 0 {
                return true;
            }
            let Ok(last) = DateTime::parse_from_rfc3339(&entry.last_seen_utc) else {
                return false;
            };
            let age = now.signed_duration_since(last.with_timezone(&Utc)).num_seconds();
            age < entry.ttl_secs as i64
        });
        before - self.entries.len()
    }

    fn evict_if_full(&mut self) {
        while self.entries.len() >= self.max_entries {
            let oldest = self
                .entries
                .iter()
                .filter(|(_, e)| e.decision == ThreatDecision::Observed)
                .min_by(|a, b| a.1.last_seen_utc.cmp(&b.1.last_seen_utc))
                .map(|(k, _)| k.clone())
                .or_else(|| self.entries.keys().next().cloned());
            match oldest {
                Some(key) => {
                    self.entries.remove(&key);
                }
                None => break,
            }
        }
    }
}

#[derive(Debug, Default)]
pub struct HeartbeatTracker {
    last_seen: BTreeMap<String, DateTime<Utc>>,
}

impl HeartbeatTracker {
    pub fn beat(&mut self, device_id: &str, now: DateTime<Utc>) {
        self.last_seen.insert(device_id.to_string(), now);
    }

    pub fn dead_devices(&self, now: DateTime<Utc>, max_silence_secs: i64) -> Vec<String> {
        self.last_seen
            .iter()
            .filter_map(|(id, ts)| {
                let silent = now.signed_duration_since(*ts).num_seconds();
                (silent > max_silence_secs).then(|| id.clone())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn records_folds_prunes_and_persists() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("threat_memory.json");
        let t0 = Utc::now();
        let mut mem = ThreatMemory::new(2);
        mem.record("fp-1", "file_ingress", 60, t0);
        mem.record("fp-1", "file_ingress", 60, t0 + Duration::seconds(10));
        assert_eq!(mem.entries["fp-1"].hit_count, 2);
        mem.set_decision("fp-1", ThreatDecision::AllowlistedHash, Some(0)).unwrap();
        assert!(mem.is_allowlisted("fp-1"));

        mem.record("fp-2", "port_new", 30, t0);
        assert_eq!(mem.prune_expired(t0 + Duration::seconds(61)), 1);
        assert!(mem.entries.contains_key("fp-1"));

        mem.save(&path).unwrap();
        let loaded = ThreatMemory::load(&path, 2).unwrap();
        assert_eq!(loaded, mem);
    }

    #[test]
    fn heartbeat_detects_dead_devices() {
        let t0 = Utc::now();
        let mut hb = HeartbeatTracker::default();
        hb.beat("vps-01", t0);
        hb.beat("vps-02", t0 + Duration::seconds(100));
        let dead = hb.dead_devices(t0 + Duration::seconds(120), 60);
        assert_eq!(dead, vec!["vps-01".to_string()]);
    }
}
