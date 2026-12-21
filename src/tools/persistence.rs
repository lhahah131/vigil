use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{JailError, collect_jailed_files, read_jailed_file_bounded};

const MAX_ARTIFACT_BYTES: usize = 512 * 1024;
const MAX_ENTRIES_PER_DIR: usize = 200;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PersistenceKind {
    CronJob,
    SystemdService,
    SshAuthorizedKey,
    LdPreload,
    RcLocal,
    PrivilegedAccount,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceHit {
    pub path: PathBuf,
    pub line_number: usize,
    pub kind: PersistenceKind,
    pub summary: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistenceReport {
    pub checked_files: usize,
    pub hits: Vec<PersistenceHit>,
}

pub fn scan_persistence(evidence_root: &Path) -> Result<PersistenceReport, JailError> {
    let mut report = PersistenceReport {
        checked_files: 0,
        hits: Vec::new(),
    };

    let fixed_targets = [
        ("etc/crontab", PersistenceKind::CronJob),
        ("etc/rc.local", PersistenceKind::RcLocal),
        ("etc/ld.so.preload", PersistenceKind::LdPreload),
        ("etc/passwd", PersistenceKind::PrivilegedAccount),
        (
            "root/.ssh/authorized_keys",
            PersistenceKind::SshAuthorizedKey,
        ),
    ];

    for (rel_str, kind) in fixed_targets {
        let rel = Path::new(rel_str);
        if evidence_root.join(rel).is_file() {
            inspect_persistence_file(evidence_root, rel, kind, &mut report)?;
        }
    }

    let dir_targets = [
        ("etc/cron.d", PersistenceKind::CronJob),
        ("var/spool/cron/crontabs", PersistenceKind::CronJob),
        ("etc/systemd/system", PersistenceKind::SystemdService),
    ];

    for (dir_str, kind) in dir_targets {
        let dir_rel = Path::new(dir_str);
        if evidence_root.join(dir_rel).is_dir() {
            for rel in collect_jailed_files(evidence_root, Some(dir_rel), MAX_ENTRIES_PER_DIR)? {
                inspect_persistence_file(evidence_root, &rel, kind, &mut report)?;
            }
        }
    }

    let home_rel = Path::new("home");
    if evidence_root.join(home_rel).is_dir() {
        for rel in collect_jailed_files(evidence_root, Some(home_rel), MAX_ENTRIES_PER_DIR)? {
            if rel.ends_with(".ssh/authorized_keys") {
                inspect_persistence_file(
                    evidence_root,
                    &rel,
                    PersistenceKind::SshAuthorizedKey,
                    &mut report,
                )?;
            }
        }
    }

    Ok(report)
}

fn inspect_persistence_file(
    evidence_root: &Path,
    rel: &Path,
    kind: PersistenceKind,
    report: &mut PersistenceReport,
) -> Result<(), JailError> {
    let (bytes, _truncated) = read_jailed_file_bounded(evidence_root, rel, MAX_ARTIFACT_BYTES)?;
    report.checked_files += 1;

    let content = String::from_utf8_lossy(&bytes);
    for (idx, raw_line) in content.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }

        let flagged = match kind {
            PersistenceKind::CronJob | PersistenceKind::RcLocal => {
                Some("Scheduled/startup command")
            }
            PersistenceKind::LdPreload => Some("LD_PRELOAD library entry"),
            PersistenceKind::SshAuthorizedKey => Some("SSH authorized_keys entry"),
            PersistenceKind::SystemdService => {
                if line.starts_with("ExecStart=") {
                    Some("Systemd ExecStart directive")
                } else {
                    None
                }
            }
            PersistenceKind::PrivilegedAccount => {
                let fields: Vec<&str> = line.split(':').collect();
                if fields.len() >= 4 && fields[2] == "0" && fields[0] != "root" {
                    Some("Non-root account with UID 0")
                } else {
                    None
                }
            }
        };

        if let Some(summary) = flagged {
            let excerpt: String = line.chars().take(200).collect();
            report.hits.push(PersistenceHit {
                path: rel.to_path_buf(),
                line_number: idx + 1,
                kind,
                summary: summary.to_string(),
                excerpt,
            });
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn detects_uid0_backdoor_and_cron_persistence() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "vps-forensic-mcp-persist-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("etc/cron.d")).unwrap();
        fs::write(
            root.join("etc/passwd"),
            "root:x:0:0:root:/root:/bin/bash\nsysback:x:0:0::/tmp:/bin/sh\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/cron.d/update"),
            "* * * * * root /tmp/.hidden_beacon\n",
        )
        .unwrap();

        let report = scan_persistence(&root).unwrap();
        assert_eq!(report.checked_files, 2);
        assert_eq!(report.hits.len(), 2);
        assert!(
            report
                .hits
                .iter()
                .any(|hit| hit.kind == PersistenceKind::PrivilegedAccount)
        );
        assert!(
            report
                .hits
                .iter()
                .any(|hit| hit.kind == PersistenceKind::CronJob)
        );

        fs::remove_dir_all(root).unwrap();
    }
}
