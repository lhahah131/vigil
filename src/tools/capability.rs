use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::config::AppConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilitySource {
    Configured,
    PathLookup,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum BinaryCapability {
    Available {
        path: PathBuf,
        source: CapabilitySource,
    },
    Unavailable {
        reason: String,
    },
    Misconfigured {
        configured_path: PathBuf,
        reason: String,
    },
}

impl BinaryCapability {
    pub fn executable_path(&self) -> Option<&Path> {
        match self {
            Self::Available { path, .. } => Some(path.as_path()),
            Self::Unavailable { .. } | Self::Misconfigured { .. } => None,
        }
    }

    pub fn is_available(&self) -> bool {
        matches!(self, Self::Available { .. })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolCatalogEntry {
    pub bin: &'static str,
    pub install_pkg: &'static str,
    pub aliases: &'static [&'static str],
    pub purpose: &'static str,
}

/// Single flat source of truth matching `scripts/install-tools.sh`.
pub const TOOL_CATALOG: &[ToolCatalogEntry] = &[
    ToolCatalogEntry {
        bin: "yara",
        install_pkg: "yara",
        aliases: &["yara"],
        purpose: "malware/webshell signature scanning",
    },
    ToolCatalogEntry {
        bin: "fls",
        install_pkg: "sleuthkit",
        aliases: &["fls", "sleuthkit"],
        purpose: "disk image file/inode listing",
    },
    ToolCatalogEntry {
        bin: "icat",
        install_pkg: "sleuthkit",
        aliases: &["icat", "sleuthkit"],
        purpose: "disk image inode extraction",
    },
    ToolCatalogEntry {
        bin: "vol",
        install_pkg: "volatility3",
        aliases: &["vol", "volatility3"],
        purpose: "RAM dump forensics",
    },
    ToolCatalogEntry {
        bin: "strings",
        install_pkg: "binutils",
        aliases: &["strings", "binutils"],
        purpose: "printable string/IoC extraction from binaries",
    },
    ToolCatalogEntry {
        bin: "objdump",
        install_pkg: "binutils",
        aliases: &["objdump", "binutils"],
        purpose: "light binary disassembly",
    },
    ToolCatalogEntry {
        bin: "r2",
        install_pkg: "radare2",
        aliases: &["r2", "radare2", "r2ghidra"],
        purpose: "deep binary reverse engineering / decompilation",
    },
    ToolCatalogEntry {
        bin: "binwalk",
        install_pkg: "binwalk",
        aliases: &["binwalk"],
        purpose: "embedded file/firmware carving",
    },
    ToolCatalogEntry {
        bin: "tesseract",
        install_pkg: "tesseract-ocr",
        aliases: &["tesseract", "tesseract-ocr"],
        purpose: "image OCR text extraction",
    },
    ToolCatalogEntry {
        bin: "pdftotext",
        install_pkg: "poppler-utils",
        aliases: &["pdftotext", "poppler-utils"],
        purpose: "PDF text extraction",
    },
    ToolCatalogEntry {
        bin: "tshark",
        install_pkg: "tshark",
        aliases: &["tshark", "wireshark"],
        purpose: "PCAP/PCAPNG network packet capture analysis",
    },
    ToolCatalogEntry {
        bin: "sqlite3",
        install_pkg: "sqlite3",
        aliases: &["sqlite3", "sqlite"],
        purpose: "SQLite database schema and query inspection",
    },
];

pub fn lookup_catalog_tool(name: &str) -> Option<&'static ToolCatalogEntry> {
    let lower = name.trim().to_ascii_lowercase();
    TOOL_CATALOG
        .iter()
        .find(|entry| entry.bin == lower || entry.aliases.contains(&lower.as_str()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilitiesReport {
    pub yara: BinaryCapability,
    pub fls: BinaryCapability,
    pub icat: BinaryCapability,
    pub vol: BinaryCapability,
    pub strings: BinaryCapability,
    pub objdump: BinaryCapability,
    pub r2: BinaryCapability,
    pub binwalk: BinaryCapability,
    pub tesseract: BinaryCapability,
    pub pdftotext: BinaryCapability,
    pub tshark: BinaryCapability,
    pub sqlite3: BinaryCapability,
}

impl CapabilitiesReport {
    pub fn detect(config: &AppConfig) -> Self {
        let fls = detect_binary(config.tools.fls.as_deref(), "fls");
        let icat = detect_icat(&fls);

        Self {
            yara: detect_binary(config.tools.yara.as_deref(), "yara"),
            fls,
            icat,
            vol: detect_binary(config.tools.vol.as_deref(), "vol"),
            // ponytail: PATH lookup only; add AppConfig.tools fields if custom paths are needed
            strings: detect_binary(None, "strings"),
            objdump: detect_binary(None, "objdump"),
            r2: detect_binary(None, "r2"),
            binwalk: detect_binary(None, "binwalk"),
            tesseract: detect_binary(None, "tesseract"),
            pdftotext: detect_binary(None, "pdftotext"),
            tshark: detect_binary(config.tools.tshark.as_deref(), "tshark"),
            sqlite3: detect_binary(config.tools.sqlite3.as_deref(), "sqlite3"),
        }
    }

    pub fn detect_optional(name: &str) -> BinaryCapability {
        detect_binary(None, name)
    }

    pub fn capability_for(&self, bin: &str) -> Option<&BinaryCapability> {
        match bin {
            "yara" => Some(&self.yara),
            "fls" => Some(&self.fls),
            "icat" => Some(&self.icat),
            "vol" => Some(&self.vol),
            "strings" => Some(&self.strings),
            "objdump" => Some(&self.objdump),
            "r2" => Some(&self.r2),
            "binwalk" => Some(&self.binwalk),
            "tesseract" => Some(&self.tesseract),
            "pdftotext" => Some(&self.pdftotext),
            "tshark" => Some(&self.tshark),
            "sqlite3" => Some(&self.sqlite3),
            _ => None,
        }
    }

    /// Flat per-tool `[OK]` / `[MISSING]` lines (no grouping/profiles).
    pub fn status_lines(&self) -> Vec<String> {
        TOOL_CATALOG
            .iter()
            .map(|entry| {
                let cap = self.capability_for(entry.bin);
                match cap {
                    Some(BinaryCapability::Available { path, .. }) => {
                        format!("  [OK] {} -> {}", entry.bin, path.display())
                    }
                    Some(BinaryCapability::Misconfigured { reason, .. }) => {
                        format!("  [MISSING] {} ({reason})", entry.bin)
                    }
                    _ => format!("  [MISSING] {}", entry.bin),
                }
            })
            .collect()
    }

    /// Single-line compact summary suitable for LLM context windows.
    pub fn format_status_summary(&self) -> String {
        let mut ok = Vec::new();
        let mut missing = Vec::new();
        for entry in TOOL_CATALOG {
            if self
                .capability_for(entry.bin)
                .is_some_and(BinaryCapability::is_available)
            {
                ok.push(entry.bin);
            } else {
                missing.push(entry.bin);
            }
        }
        format!(
            "Tools: [OK] {} | [MISSING] {}",
            if ok.is_empty() { "none".to_string() } else { ok.join(", ") },
            if missing.is_empty() { "none".to_string() } else { missing.join(", ") }
        )
    }
}

fn detect_icat(fls: &BinaryCapability) -> BinaryCapability {
    if let Some(fls_path) = fls.executable_path()
        && let Some(parent) = fls_path.parent()
    {
        for candidate in candidate_names("icat") {
            let sibling = parent.join(candidate);
            if is_executable_file(&sibling) {
                return BinaryCapability::Available {
                    path: sibling,
                    source: CapabilitySource::PathLookup,
                };
            }
        }
    }
    detect_binary(None, "icat")
}

pub fn detect_binary(configured: Option<&Path>, default_name: &str) -> BinaryCapability {
    if let Some(path) = configured {
        if is_executable_file(path) {
            return BinaryCapability::Available {
                path: path.to_path_buf(),
                source: CapabilitySource::Configured,
            };
        }
        return BinaryCapability::Misconfigured {
            configured_path: path.to_path_buf(),
            reason: format!(
                "configured executable '{}' does not exist or is not an executable file",
                path.display()
            ),
        };
    }

    match find_in_path(default_name) {
        Some(path) => BinaryCapability::Available {
            path,
            source: CapabilitySource::PathLookup,
        },
        None => BinaryCapability::Unavailable {
            reason: format!("'{}' was not found in PATH", default_name),
        },
    }
}

fn find_in_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    let candidates = candidate_names(binary_name);

    for dir in env::split_paths(&path_var) {
        for candidate in &candidates {
            let full = dir.join(candidate);
            if is_executable_file(&full) {
                return Some(full);
            }
        }
    }
    None
}

fn candidate_names(binary_name: &str) -> Vec<String> {
    if cfg!(windows) {
        let lower = binary_name.to_ascii_lowercase();
        if lower.ends_with(".exe") || lower.ends_with(".cmd") || lower.ends_with(".bat") {
            vec![binary_name.to_string()]
        } else {
            vec![format!("{binary_name}.exe"), binary_name.to_string()]
        }
    } else {
        vec![binary_name.to_string()]
    }
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(metadata) = fs::metadata(path) else {
        return false;
    };
    if !metadata.is_file() {
        return false;
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        metadata.permissions().mode() & 0o111 != 0
    }

    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    fn temp_test_dir(label: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "vps-forensic-mcp-{label}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn reports_misconfigured_for_missing_configured_binary() {
        let dir = temp_test_dir("cap-missing");
        let missing = dir.join("no-such-yara");

        let cap = detect_binary(Some(&missing), "yara");
        assert!(matches!(cap, BinaryCapability::Misconfigured { .. }));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reports_available_for_existing_configured_binary() {
        let dir = temp_test_dir("cap-ok");
        let bin = dir.join(if cfg!(windows) { "yara.exe" } else { "yara" });
        fs::write(&bin, b"stub").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&bin).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&bin, perms).unwrap();
        }

        let cap = detect_binary(Some(&bin), "yara");
        assert_eq!(
            cap,
            BinaryCapability::Available {
                path: bin.clone(),
                source: CapabilitySource::Configured,
            }
        );

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn reports_unavailable_for_nonexistent_path_binary() {
        let cap = detect_binary(None, "definitely-not-a-real-forensic-binary-xyz123");
        assert!(matches!(cap, BinaryCapability::Unavailable { .. }));
    }
}
