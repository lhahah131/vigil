use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::findings::redact_secrets;
use crate::interface::decoders::auto_decode_findings;

pub const DEFAULT_EXCLUDE_PATHS: &[&str] = &[
    "node_modules",
    "target",
    "/var/cache",
    "/var/lib/mysql",
    "/var/lib/postgresql",
];
const MAX_READ_BYTES: u64 = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcNetListener {
    pub proto: String,
    pub local_addr: String,
    pub local_port: u16,
    pub state: String,
    pub inode: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileMeta {
    pub path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub inode: Option<u64>,
    pub nlink: Option<u64>,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub mode_octal: Option<String>,
    pub mtime_utc: Option<String>,
    pub atime_utc: Option<String>,
    pub ctime_utc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WatchEvent {
    pub schema_version: u32,
    pub device_id: String,
    pub seq_id: u64,
    pub timestamp_utc: String,
    pub tier: String,
    pub kind: String,
    pub hit_count: u64,
    pub summary: String,
    pub payload_redacted: Option<String>,
}

#[derive(Debug, Default)]
pub struct Tier0Folder {
    counts: HashMap<String, u64>,
}

impl Tier0Folder {
    pub fn record(&mut self, fingerprint: &str) -> u64 {
        let entry = self.counts.entry(fingerprint.to_string()).or_insert(0);
        *entry += 1;
        *entry
    }
}

pub struct WatchSpool {
    path: PathBuf,
    max_bytes: u64,
    next_seq_id: u64,
}

impl WatchSpool {
    pub fn open(path: PathBuf, max_bytes: u64) -> Result<Self, String> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating spool dir {}: {e}", parent.display()))?;
        }
        let next_seq_id = last_seq_id(&path) + 1;
        Ok(Self {
            path,
            max_bytes,
            next_seq_id,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&mut self, mut event: WatchEvent) -> Result<u64, String> {
        event.seq_id = self.next_seq_id;
        let line = format!(
            "{}\n",
            serde_json::to_string(&event).map_err(|e| format!("serialize event failed: {e}"))?
        );
        let cur_len = fs::metadata(&self.path).map(|m| m.len()).unwrap_or(0);
        if cur_len.saturating_add(line.len() as u64) > self.max_bytes {
            return Err(format!(
                "spool limit exceeded ({} bytes) at {}",
                self.max_bytes,
                self.path.display()
            ));
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("failed opening spool {}: {e}", self.path.display()))?;
        f.write_all(line.as_bytes())
            .map_err(|e| format!("failed writing spool {}: {e}", self.path.display()))?;
        let seq = self.next_seq_id;
        self.next_seq_id += 1;
        Ok(seq)
    }
}

fn last_seq_id(path: &Path) -> u64 {
    let Ok(file) = File::open(path) else {
        return 0;
    };
    let mut last = 0u64;
    for line in BufReader::new(file).lines().map_while(Result::ok) {
        if let Ok(ev) = serde_json::from_str::<WatchEvent>(&line) {
            last = last.max(ev.seq_id);
        }
    }
    last
}

/// Bounded auto-decode followed by secret redaction so decoded secrets never leak.
pub fn redact_after_decode(raw: &str) -> String {
    let bounded: String = raw.chars().take(MAX_READ_BYTES as usize).collect();
    let decoded = auto_decode_findings(&bounded);
    let redacted_raw = redact_secrets(&bounded);
    if decoded.is_empty() {
        redacted_raw
    } else {
        format!("{redacted_raw}\n[decoded]\n{}", redact_secrets(&decoded))
    }
}

pub fn is_excluded(path: &Path, excludes: &[String]) -> bool {
    let s = path.to_string_lossy();
    excludes.iter().any(|ex| s.contains(ex.as_str()))
}

pub fn parse_proc_net_listeners(content: &str, proto: &str) -> Vec<ProcNetListener> {
    let mut out = Vec::new();
    if proto == "unix" {
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() >= 7 {
                out.push(ProcNetListener {
                    proto: proto.into(),
                    local_addr: cols.get(7).copied().unwrap_or("<anon>").into(),
                    local_port: 0,
                    state: cols[5].into(),
                    inode: cols[6].into(),
                });
            }
        }
        return out;
    }

    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let state = cols[3];
        if (proto.starts_with("tcp") && state != "0A")
            || (proto.starts_with("udp") && state != "07")
        {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        out.push(ProcNetListener {
            proto: proto.into(),
            local_addr: decode_ipv4_or_hex(ip_hex),
            local_port: port,
            state: state.into(),
            inode: cols[9].into(),
        });
    }
    out
}

fn decode_ipv4_or_hex(hex: &str) -> String {
    if hex.len() == 8
        && let Ok(val) = u32::from_str_radix(hex, 16)
    {
        let b = val.to_le_bytes();
        return format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]);
    }
    hex.to_string()
}

pub fn snapshot_proc_net(protos: &[&str]) -> (Vec<ProcNetListener>, Vec<String>) {
    let mut listeners = Vec::new();
    let mut notes = Vec::new();
    for proto in protos {
        let path = Path::new("/proc/net").join(proto);
        match fs::read_to_string(&path) {
            Ok(text) => listeners.extend(parse_proc_net_listeners(&text, proto)),
            Err(e) => notes.push(format!("{} unavailable: {e}", path.display())),
        }
    }
    (listeners, notes)
}

pub fn inspect_file_meta(path: &Path) -> Result<FileMeta, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("failed stat {}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut file = File::open(path)
        .map_err(|e| format!("failed open {}: {e}", path.display()))?;
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf).map_err(|e| format!("failed read: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let sha256 = format!("{:x}", hasher.finalize());

    #[cfg(unix)]
    let (inode, nlink, uid, gid, mode_octal, ctime_utc) = {
        use std::os::unix::fs::MetadataExt;
        (
            Some(meta.ino()),
            Some(meta.nlink()),
            Some(meta.uid()),
            Some(meta.gid()),
            Some(format!("{:04o}", meta.mode() & 0o7777)),
            DateTime::<Utc>::from_timestamp(meta.ctime(), 0).map(|t| t.to_rfc3339()),
        )
    };
    #[cfg(not(unix))]
    let (inode, nlink, uid, gid, mode_octal, ctime_utc) = (None, None, None, None, None, None);

    Ok(FileMeta {
        path: path.display().to_string(),
        size_bytes: meta.len(),
        sha256,
        inode,
        nlink,
        uid,
        gid,
        mode_octal,
        mtime_utc: fmt_systime(meta.modified().ok()),
        atime_utc: fmt_systime(meta.accessed().ok()),
        ctime_utc,
    })
}

fn fmt_systime(t: Option<SystemTime>) -> Option<String> {
    t.map(|st| DateTime::<Utc>::from(st).to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_tcp_listen_entries() {
        let sample = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                      0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 12345\n\
                      1: 0100007F:0050 0100007F:C350 01 00000000:00000000 00:00000000 00000000 0 0 67890\n";
        let got = parse_proc_net_listeners(sample, "tcp");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].local_addr, "127.0.0.1");
        assert_eq!(got[0].local_port, 8080);
        assert_eq!(got[0].inode, "12345");
    }

    #[test]
    fn redacts_secrets_after_base64_decode() {
        // "password=supersecret123" in base64
        let raw = "payload=cGFzc3dvcmQ9c3VwZXJzZWNyZXQxMjM=";
        let out = redact_after_decode(raw);
        assert!(!out.contains("supersecret123"));
        assert!(out.contains("<REDACTED>"));
    }

    #[test]
    fn spool_increments_seq_and_enforces_cap() {
        let tmp = tempfile::tempdir().unwrap();
        let spool_path = tmp.path().join("events.jsonl");
        let mut spool = WatchSpool::open(spool_path.clone(), 450).unwrap();
        let ev = WatchEvent {
            schema_version: 1,
            device_id: "vps-01".into(),
            seq_id: 0,
            timestamp_utc: "2027-01-01T00:00:00Z".into(),
            tier: "tier_0".into(),
            kind: "heartbeat".into(),
            hit_count: 1,
            summary: "ok".into(),
            payload_redacted: None,
        };
        assert_eq!(spool.append(ev.clone()).unwrap(), 1);
        assert_eq!(spool.append(ev.clone()).unwrap(), 2);
        assert!(spool.append(ev).is_err());
    }

    #[test]
    fn tier0_folder_counts_hits() {
        let mut folder = Tier0Folder::default();
        assert_eq!(folder.record("fp-a"), 1);
        assert_eq!(folder.record("fp-a"), 2);
        assert_eq!(folder.record("fp-b"), 1);
    }
}
