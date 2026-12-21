use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::evidence::sha256_file;

use super::{JailError, collect_jailed_files, read_jailed_file_bounded, resolve_jailed_path};

const DEFAULT_MAX_CODE_BYTES: usize = 512 * 1024;
const DEFAULT_MAX_FILES: usize = 300;
const DEFAULT_MAX_HITS: usize = 100;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeHit {
    pub path: PathBuf,
    pub sha256: String,
    pub line_number: usize,
    pub indicator: String,
    pub excerpt: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeScanReport {
    pub scanned_files: usize,
    pub hits: Vec<CodeHit>,
    pub hits_truncated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodeScanLimits {
    pub max_bytes_per_file: usize,
    pub max_files: usize,
    pub max_hits: usize,
}

impl Default for CodeScanLimits {
    fn default() -> Self {
        Self {
            max_bytes_per_file: DEFAULT_MAX_CODE_BYTES,
            max_files: DEFAULT_MAX_FILES,
            max_hits: DEFAULT_MAX_HITS,
        }
    }
}

pub fn scan_code_artifacts(
    evidence_root: &Path,
    target_rel: Option<&Path>,
    limits: CodeScanLimits,
) -> Result<CodeScanReport, JailError> {
    let files = match target_rel {
        Some(rel) => collect_jailed_files(evidence_root, Some(rel), limits.max_files)?,
        None => {
            let mut collected = Vec::new();
            for default_dir in ["var/www", "tmp", "dev/shm", "opt"] {
                let dir_path = Path::new(default_dir);
                if evidence_root.join(dir_path).is_dir() && collected.len() < limits.max_files {
                    let remaining = limits.max_files - collected.len();
                    collected.extend(collect_jailed_files(
                        evidence_root,
                        Some(dir_path),
                        remaining,
                    )?);
                }
            }
            if collected.is_empty() {
                collected = collect_jailed_files(evidence_root, None, limits.max_files)?;
            }
            collected
        }
    };

    let mut report = CodeScanReport {
        scanned_files: 0,
        hits: Vec::new(),
        hits_truncated: false,
    };

    for rel_path in files {
        if !is_scannable_script_or_text(&rel_path) {
            continue;
        }
        let (bytes, _truncated) =
            read_jailed_file_bounded(evidence_root, &rel_path, limits.max_bytes_per_file)?;
        report.scanned_files += 1;

        let content = String::from_utf8_lossy(&bytes);
        let mut cached_hash: Option<String> = None;

        for (idx, line) in content.lines().enumerate() {
            if let Some(indicator) = detect_suspicious_code_pattern(line) {
                if report.hits.len() >= limits.max_hits {
                    report.hits_truncated = true;
                    return Ok(report);
                }
                let sha256 = match &cached_hash {
                    Some(hash) => hash.clone(),
                    None => {
                        let resolved = resolve_jailed_path(evidence_root, &rel_path)?;
                        let hash = sha256_file(&resolved)?;
                        cached_hash = Some(hash.clone());
                        hash
                    }
                };
                let excerpt: String = line.trim().chars().take(200).collect();
                report.hits.push(CodeHit {
                    path: rel_path.clone(),
                    sha256,
                    line_number: idx + 1,
                    indicator: indicator.to_string(),
                    excerpt,
                });
            }
        }
    }

    Ok(report)
}

fn is_scannable_script_or_text(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "php" | "phtml" | "py" | "sh" | "bash" | "pl" | "js" | "jsp" | "asp" | "aspx"
    )
}

fn detect_suspicious_code_pattern(line: &str) -> Option<&'static str> {
    let lower = line.to_ascii_lowercase();
    let patterns = [
        ("eval(", "dynamic code evaluation (eval)"),
        (
            "base64_decode(",
            "obfuscated payload decoding (base64_decode)",
        ),
        ("shell_exec(", "OS command execution (shell_exec)"),
        ("passthru(", "OS command execution (passthru)"),
        ("proc_open(", "process spawn (proc_open)"),
        ("/dev/tcp/", "bash/tcp reverse shell indicator"),
        ("nc -e", "netcat reverse shell indicator"),
        ("pty.spawn(", "python PTY shell spawn"),
    ];

    for (needle, description) in patterns {
        if lower.contains(needle) {
            return Some(description);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn detects_webshell_and_hashes_file() {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "vps-forensic-mcp-code-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(root.join("var/www/html")).unwrap();
        fs::write(
            root.join("var/www/html/shell.php"),
            "<?php eval(base64_decode($_POST['x'])); ?>\n",
        )
        .unwrap();

        let report = scan_code_artifacts(&root, None, CodeScanLimits::default()).unwrap();
        assert_eq!(report.scanned_files, 1);
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].sha256.len(), 64);
        assert_eq!(report.hits[0].line_number, 1);

        fs::remove_dir_all(root).unwrap();
    }
}
