use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{JailError, collect_jailed_files, read_jailed_file_bounded};

const DEFAULT_MAX_LOG_BYTES: usize = 2 * 1024 * 1024;
const DEFAULT_MAX_FILES: usize = 200;
const DEFAULT_MAX_HITS: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogCategory {
    SshFailedAuth,
    SshAcceptedAuth,
    PrivilegeEscalation,
    WebSuspiciousRequest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogHit {
    pub path: PathBuf,
    pub line_number: usize,
    pub category: LogCategory,
    pub summary: String,
    pub ip_addresses: Vec<String>,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogScanReport {
    pub scanned_files: usize,
    pub truncated_files: Vec<PathBuf>,
    pub hits: Vec<LogHit>,
    pub hits_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogScanLimits {
    pub max_bytes_per_file: usize,
    pub max_files: usize,
    pub max_hits: usize,
}

impl Default for LogScanLimits {
    fn default() -> Self {
        Self {
            max_bytes_per_file: DEFAULT_MAX_LOG_BYTES,
            max_files: DEFAULT_MAX_FILES,
            max_hits: DEFAULT_MAX_HITS,
        }
    }
}

pub fn scan_logs(
    evidence_root: &Path,
    target_rel: Option<&Path>,
    limits: LogScanLimits,
) -> Result<LogScanReport, JailError> {
    let default_subpath = Path::new("var/log");
    let candidate_files = match target_rel {
        Some(rel) => collect_jailed_files(evidence_root, Some(rel), limits.max_files)?,
        None => {
            if evidence_root.join(default_subpath).is_dir() {
                collect_jailed_files(evidence_root, Some(default_subpath), limits.max_files)?
            } else {
                collect_jailed_files(evidence_root, None, limits.max_files)?
            }
        }
    };

    let mut report = LogScanReport {
        scanned_files: 0,
        truncated_files: Vec::new(),
        hits: Vec::new(),
        hits_truncated: false,
    };

    for rel_path in candidate_files {
        if !is_likely_text_log(&rel_path) {
            continue;
        }
        let (bytes, truncated) =
            read_jailed_file_bounded(evidence_root, &rel_path, limits.max_bytes_per_file)?;
        report.scanned_files += 1;
        if truncated {
            report.truncated_files.push(rel_path.clone());
        }

        let content = String::from_utf8_lossy(&bytes);
        for (idx, line) in content.lines().enumerate() {
            if let Some((category, summary)) = classify_log_line(line) {
                if report.hits.len() >= limits.max_hits {
                    report.hits_truncated = true;
                    return Ok(report);
                }
                report.hits.push(LogHit {
                    path: rel_path.clone(),
                    line_number: idx + 1,
                    category,
                    summary: summary.to_string(),
                    ip_addresses: extract_ipv4_candidates(line),
                    excerpt: truncate_excerpt(line, 200),
                });
            }
        }
    }

    Ok(report)
}

fn is_likely_text_log(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    !lower.ends_with(".gz")
        && !lower.ends_with(".xz")
        && !lower.ends_with(".bz2")
        && !lower.ends_with(".journal")
        && !lower.starts_with("wtmp")
        && !lower.starts_with("btmp")
        && !lower.starts_with("lastlog")
}

fn classify_log_line(line: &str) -> Option<(LogCategory, &'static str)> {
    let lower = line.to_ascii_lowercase();

    if lower.contains("failed password") || lower.contains("authentication failure") {
        return Some((
            LogCategory::SshFailedAuth,
            "SSH/auth authentication failure",
        ));
    }
    if lower.contains("accepted password") || lower.contains("accepted publickey") {
        return Some((LogCategory::SshAcceptedAuth, "SSH login accepted"));
    }
    if (lower.contains("sudo:") || lower.contains("su["))
        && (lower.contains("command=") || lower.contains("session opened for user root"))
    {
        return Some((
            LogCategory::PrivilegeEscalation,
            "Privilege escalation event (sudo/su)",
        ));
    }
    if lower.contains("cmd=")
        || lower.contains("../")
        || lower.contains("union select")
        || lower.contains("/bin/sh")
        || lower.contains("curl ")
        || lower.contains("wget ")
    {
        return Some((
            LogCategory::WebSuspiciousRequest,
            "Suspicious command/payload pattern in log",
        ));
    }

    None
}

fn extract_ipv4_candidates(line: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    for token in line.split(|ch: char| !(ch.is_ascii_digit() || ch == '.')) {
        if token.is_empty() {
            continue;
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() == 4 && parts.iter().all(|part| part.parse::<u8>().is_ok()) {
            seen.insert(token.to_string());
        }
    }
    seen.into_iter().collect()
}

fn truncate_excerpt(line: &str, max_chars: usize) -> String {
    let mut out: String = line.chars().take(max_chars).collect();
    if line.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn temp_evidence_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "vps-forensic-mcp-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(dir.join("var/log")).unwrap();
        dir
    }

    #[test]
    fn detects_ssh_and_sudo_hits_inside_jailed_logs() {
        let root = temp_evidence_dir("logs");
        fs::write(
            root.join("var/log/auth.log"),
            "Dec 16 08:14:22 vps sshd[123]: Failed password for root from 192.0.2.10 port 22 ssh2\n\
             Dec 16 08:15:00 vps sudo: admin : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/bash\n",
        )
        .unwrap();

        let report = scan_logs(&root, None, LogScanLimits::default()).unwrap();
        assert_eq!(report.scanned_files, 1);
        assert_eq!(report.hits.len(), 2);
        assert_eq!(report.hits[0].category, LogCategory::SshFailedAuth);
        assert_eq!(report.hits[0].ip_addresses, vec!["192.0.2.10".to_string()]);
        assert_eq!(report.hits[1].category, LogCategory::PrivilegeEscalation);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_traversal_in_log_target() {
        let root = temp_evidence_dir("logs-jail");
        let err = scan_logs(
            &root,
            Some(Path::new("../outside")),
            LogScanLimits::default(),
        );
        assert!(matches!(err, Err(JailError::InvalidRelativePath(_))));
        fs::remove_dir_all(root).unwrap();
    }
}
