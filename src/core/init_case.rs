use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use super::archive::{ArchiveError, ArchiveFormat, ExtractionLimits, extract_archive};
use super::case_state::{CaseState, EvidenceManifestEntry, ExecutionMode, StateValidationError};
use super::case_vault::{CaseVault, CaseVaultError};
use super::evidence::sha256_file;
use super::state_machine::{GuardrailError, ToolName, authorize_tool_call};

const INITIAL_ARTIFACT_ID: &str = "ART-01";
const DEFAULT_TOOL_BUDGET: u32 = 15;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InitCaseOptions {
    pub max_calls: u32,
    pub extraction_limits: ExtractionLimits,
}

impl Default for InitCaseOptions {
    fn default() -> Self {
        Self {
            max_calls: DEFAULT_TOOL_BUDGET,
            extraction_limits: ExtractionLimits::default(),
        }
    }
}

#[derive(Debug)]
pub enum InitCaseError {
    InvalidState(StateValidationError),
    Guardrail(GuardrailError),
    Vault(CaseVaultError),
    Archive(ArchiveError),
    Io(io::Error),
    UnsupportedArchiveFormat(PathBuf),
    InvalidSourceFile(PathBuf),
    SourceChanged(PathBuf),
    CleanupFailed {
        operation: Box<InitCaseError>,
        cleanup: CaseVaultError,
    },
}

impl fmt::Display for InitCaseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidState(error) => write!(formatter, "invalid initial case state: {error}"),
            Self::Guardrail(error) => write!(formatter, "init_case was rejected: {error}"),
            Self::Vault(error) => write!(formatter, "case vault error: {error}"),
            Self::Archive(error) => write!(formatter, "evidence archive error: {error}"),
            Self::Io(error) => write!(formatter, "init_case I/O error: {error}"),
            Self::UnsupportedArchiveFormat(path) => write!(
                formatter,
                "unsupported archive format for {} (expected .tar, .tar.gz, or .tgz)",
                path.display()
            ),
            Self::InvalidSourceFile(path) => write!(
                formatter,
                "evidence source must be a regular, non-symlink file: {}",
                path.display()
            ),
            Self::SourceChanged(path) => write!(
                formatter,
                "evidence source changed during initialization: {}",
                path.display()
            ),
            Self::CleanupFailed { operation, cleanup } => write!(
                formatter,
                "{operation}; failed to remove the incomplete case workspace: {cleanup}"
            ),
        }
    }
}

impl Error for InitCaseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidState(error) => Some(error),
            Self::Guardrail(error) => Some(error),
            Self::Vault(error) => Some(error),
            Self::Archive(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::CleanupFailed { operation, .. } => Some(operation),
            Self::UnsupportedArchiveFormat(_)
            | Self::InvalidSourceFile(_)
            | Self::SourceChanged(_) => None,
        }
    }
}

impl From<StateValidationError> for InitCaseError {
    fn from(error: StateValidationError) -> Self {
        Self::InvalidState(error)
    }
}

impl From<GuardrailError> for InitCaseError {
    fn from(error: GuardrailError) -> Self {
        Self::Guardrail(error)
    }
}

impl From<CaseVaultError> for InitCaseError {
    fn from(error: CaseVaultError) -> Self {
        Self::Vault(error)
    }
}

impl From<ArchiveError> for InitCaseError {
    fn from(error: ArchiveError) -> Self {
        Self::Archive(error)
    }
}

impl From<io::Error> for InitCaseError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

enum SourceKind {
    Archive(ArchiveFormat),
    SingleFile,
    Directory,
}

pub fn normalize_evidence_path(raw: &str) -> PathBuf {
    let cleaned = raw.trim().trim_matches('"').trim_matches('\'');
    if let Some(rest) = cleaned.strip_prefix("~/") {
        return dirs::home_dir()
            .map(|h| h.join(rest))
            .unwrap_or_else(|| PathBuf::from(cleaned));
    }
    #[cfg(target_os = "linux")]
    if let Some(wsl) = windows_path_to_wsl(cleaned) {
        return PathBuf::from(wsl);
    }
    PathBuf::from(cleaned)
}

#[cfg(any(target_os = "linux", test))]
fn windows_path_to_wsl(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        let rest = raw[3..].replace('\\', "/");
        return Some(format!("/mnt/{drive}/{rest}"));
    }
    None
}

pub fn init_case(
    vault: &CaseVault,
    case_id: impl Into<String>,
    archive_path: impl AsRef<Path>,
    mode: ExecutionMode,
    options: InitCaseOptions,
) -> Result<CaseState, InitCaseError> {
    let mut state = CaseState::new(case_id, mode, options.max_calls)?;
    authorize_tool_call(
        &mut state,
        &ToolName::InitCase,
        &super::case_state::Role::Manager,
    )?;

    let normalized_path = archive_path
        .as_ref()
        .to_str()
        .map(normalize_evidence_path)
        .unwrap_or_else(|| archive_path.as_ref().to_path_buf());
    let (source_path, source_kind) = validate_and_classify_source(&normalized_path)?;
    let workspace = vault.create_case_workspace(&state.case_id)?;

    let result = (|| {
        let source_sha256 = compute_source_sha256(&source_path, &source_kind)?;
        initialize_case_contents(
            vault,
            &mut state,
            &source_path,
            source_sha256,
            source_kind,
            &workspace,
            options.extraction_limits,
        )
    })();

    match result {
        Ok(state) => Ok(state),
        Err(operation) => match vault.discard_uninitialized_case(&state.case_id) {
            Ok(()) => Err(operation),
            Err(cleanup) => Err(InitCaseError::CleanupFailed {
                operation: Box::new(operation),
                cleanup,
            }),
        },
    }
}

fn initialize_case_contents(
    vault: &CaseVault,
    state: &mut CaseState,
    source_path: &Path,
    source_sha256: String,
    kind: SourceKind,
    workspace: &Path,
    extraction_limits: ExtractionLimits,
) -> Result<CaseState, InitCaseError> {
    let target_root = workspace.join("extracted").join(INITIAL_ARTIFACT_ID);
    match &kind {
        SourceKind::Archive(format) => {
            let _extracted_path = extract_archive(
                source_path,
                workspace,
                INITIAL_ARTIFACT_ID,
                *format,
                extraction_limits,
            )?;
        }
        SourceKind::SingleFile => {
            let file_size = fs::metadata(source_path)?.len();
            if file_size > extraction_limits.max_total_bytes {
                return Err(InitCaseError::InvalidSourceFile(source_path.to_path_buf()));
            }
            fs::create_dir_all(&target_root)?;
            let file_name = source_path
                .file_name()
                .ok_or_else(|| InitCaseError::InvalidSourceFile(source_path.to_path_buf()))?;
            fs::copy(source_path, target_root.join(file_name))?;
        }
        SourceKind::Directory => {
            fs::create_dir_all(&target_root)?;
            let mut entries = 0usize;
            let mut total_bytes = 0u64;
            copy_dir_bounded(
                source_path,
                &target_root,
                extraction_limits,
                &mut entries,
                &mut total_bytes,
            )?;
        }
    }

    if compute_source_sha256(source_path, &kind)? != source_sha256 {
        return Err(InitCaseError::SourceChanged(source_path.to_path_buf()));
    }

    state.evidence_manifest.push(EvidenceManifestEntry {
        artifact_id: INITIAL_ARTIFACT_ID.to_owned(),
        source_path: source_path.to_path_buf(),
        sha256: source_sha256,
        extracted_dir: PathBuf::from("workspace")
            .join("extracted")
            .join(INITIAL_ARTIFACT_ID),
    });
    state.validate()?;
    vault.save(state)?;

    Ok(state.clone())
}

fn validate_and_classify_source(path: &Path) -> Result<(PathBuf, SourceKind), InitCaseError> {
    let metadata = fs::symlink_metadata(path)?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(InitCaseError::InvalidSourceFile(path.to_path_buf()));
    }
    let canonical_path = fs::canonicalize(path)?;
    let canonical_meta = fs::metadata(&canonical_path)?;
    if canonical_meta.is_dir() {
        return Ok((canonical_path, SourceKind::Directory));
    }
    if canonical_meta.is_file() {
        let kind = match detect_archive_format(&canonical_path) {
            Some(fmt) => SourceKind::Archive(fmt),
            None => SourceKind::SingleFile,
        };
        return Ok((canonical_path, kind));
    }
    Err(InitCaseError::InvalidSourceFile(canonical_path))
}

fn detect_archive_format(path: &Path) -> Option<ArchiveFormat> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Some(ArchiveFormat::TarGz)
    } else if name.ends_with(".tar") {
        Some(ArchiveFormat::Tar)
    } else {
        None
    }
}

fn compute_source_sha256(path: &Path, kind: &SourceKind) -> Result<String, InitCaseError> {
    match kind {
        SourceKind::Archive(_) | SourceKind::SingleFile => Ok(sha256_file(path)?),
        SourceKind::Directory => {
            use sha2::{Digest, Sha256};
            let mut entries = Vec::new();
            collect_dir_hashes(path, path, &mut entries)?;
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let mut hasher = Sha256::new();
            for (rel, digest) in entries {
                hasher.update(rel.as_bytes());
                hasher.update(b":");
                hasher.update(digest.as_bytes());
                hasher.update(b"\n");
            }
            Ok(format!("{:x}", hasher.finalize()))
        }
    }
}

fn collect_dir_hashes(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, String)>,
) -> Result<(), InitCaseError> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            collect_dir_hashes(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push((rel, sha256_file(&path)?));
        }
    }
    Ok(())
}

fn copy_dir_bounded(
    src: &Path,
    dst: &Path,
    limits: ExtractionLimits,
    entries: &mut usize,
    total_bytes: &mut u64,
) -> Result<(), InitCaseError> {
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let src_path = entry.path();
        let meta = fs::symlink_metadata(&src_path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        let dst_path = dst.join(entry.file_name());
        if meta.is_dir() {
            fs::create_dir_all(&dst_path)?;
            copy_dir_bounded(&src_path, &dst_path, limits, entries, total_bytes)?;
        } else if meta.is_file() {
            *entries += 1;
            *total_bytes = total_bytes.saturating_add(meta.len());
            if *entries > limits.max_entries || *total_bytes > limits.max_total_bytes {
                return Err(InitCaseError::InvalidSourceFile(src_path));
            }
            fs::copy(&src_path, &dst_path)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tar::{Builder, Header};
    use tempfile::tempdir;

    use super::*;
    use crate::core::case_state::CasePhase;

    fn write_tar(path: &Path, file_path: &str, contents: &[u8]) {
        let mut builder = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, file_path, &mut Cursor::new(contents))
            .unwrap();
        fs::write(path, builder.into_inner().unwrap()).unwrap();
    }

    #[test]
    fn initializes_case_hashes_extracts_and_saves_manifest() {
        let directory = tempdir().unwrap();
        let archive_path = directory.path().join("evidence.tar");
        write_tar(&archive_path, "var/log/auth.log", b"ssh event\n");
        let source_bytes = fs::read(&archive_path).unwrap();
        let expected_sha256 = sha256_file(&archive_path).unwrap();
        let vault = CaseVault::new(directory.path().join("cases"));

        let state = init_case(
            &vault,
            "CASE-001",
            &archive_path,
            ExecutionMode::Manual,
            InitCaseOptions::default(),
        )
        .unwrap();

        assert_eq!(state.current_phase, CasePhase::Init);
        assert_eq!(state.tool_budget.used_calls, 1);
        assert_eq!(state.evidence_manifest.len(), 1);
        assert_eq!(state.evidence_manifest[0].sha256, expected_sha256);
        assert_eq!(fs::read(&archive_path).unwrap(), source_bytes);
        assert_eq!(
            fs::read(
                directory
                    .path()
                    .join("cases/CASE-001/workspace/extracted/ART-01/var/log/auth.log")
            )
            .unwrap(),
            b"ssh event\n"
        );
        assert_eq!(vault.load("CASE-001").unwrap(), state);
    }

    #[test]
    fn does_not_overwrite_an_existing_case() {
        let directory = tempdir().unwrap();
        let archive_path = directory.path().join("evidence.tar");
        write_tar(&archive_path, "file.txt", b"data");
        let vault = CaseVault::new(directory.path().join("cases"));

        init_case(
            &vault,
            "CASE-001",
            &archive_path,
            ExecutionMode::Manual,
            InitCaseOptions::default(),
        )
        .unwrap();

        assert!(matches!(
            init_case(
                &vault,
                "CASE-001",
                &archive_path,
                ExecutionMode::Auto,
                InitCaseOptions::default()
            ),
            Err(InitCaseError::Vault(CaseVaultError::CaseAlreadyExists(_)))
        ));
        assert_eq!(
            vault.load("CASE-001").unwrap().execution_mode,
            ExecutionMode::Manual
        );
    }

    #[test]
    fn removes_reserved_case_workspace_when_extraction_fails() {
        let directory = tempdir().unwrap();
        let archive_path = directory.path().join("unsafe.tar");
        write_tar(&archive_path, "safe.txt", b"data");
        let mut bytes = fs::read(&archive_path).unwrap();
        bytes[..100].fill(0);
        let traversal = "../outside.txt";
        bytes[..traversal.len()].copy_from_slice(traversal.as_bytes());
        bytes[148..156].fill(b' ');
        let checksum: u64 = bytes[..512].iter().map(|byte| u64::from(*byte)).sum();
        bytes[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        fs::write(&archive_path, bytes).unwrap();
        let vault = CaseVault::new(directory.path().join("cases"));

        assert!(
            init_case(
                &vault,
                "CASE-002",
                &archive_path,
                ExecutionMode::Auto,
                InitCaseOptions::default()
            )
            .is_err()
        );
        assert!(!directory.path().join("cases/CASE-002").exists());
    }

    #[test]
    fn accepts_single_non_archive_file_and_hashes_it() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("auth.log");
        fs::write(&source, b"Failed password for root\n").unwrap();
        let expected_sha = sha256_file(&source).unwrap();
        let vault = CaseVault::new(directory.path().join("cases"));

        let state = init_case(
            &vault,
            "CASE-003",
            &source,
            ExecutionMode::Manual,
            InitCaseOptions::default(),
        )
        .unwrap();

        assert_eq!(state.evidence_manifest[0].sha256, expected_sha);
        assert_eq!(
            fs::read(
                directory
                    .path()
                    .join("cases/CASE-003/workspace/extracted/ART-01/auth.log")
            )
            .unwrap(),
            b"Failed password for root\n"
        );
    }

    #[test]
    fn accepts_directory_source_and_copies_files() {
        let directory = tempdir().unwrap();
        let src_dir = directory.path().join("evidence_dir");
        fs::create_dir_all(src_dir.join("var/log")).unwrap();
        fs::write(src_dir.join("var/log/auth.log"), b"ssh event\n").unwrap();
        let vault = CaseVault::new(directory.path().join("cases"));

        let state = init_case(
            &vault,
            "CASE-004",
            &src_dir,
            ExecutionMode::Manual,
            InitCaseOptions::default(),
        )
        .unwrap();

        assert_eq!(state.evidence_manifest.len(), 1);
        assert_eq!(
            fs::read(
                directory
                    .path()
                    .join("cases/CASE-004/workspace/extracted/ART-01/var/log/auth.log")
            )
            .unwrap(),
            b"ssh event\n"
        );
    }

    #[test]
    fn converts_windows_paths_to_wsl_mounts() {
        assert_eq!(
            windows_path_to_wsl(r"D:\evidence\vps-01.tar.gz"),
            Some("/mnt/d/evidence/vps-01.tar.gz".to_string())
        );
        assert_eq!(
            windows_path_to_wsl("C:/Users/adisu/Downloads/report.txt"),
            Some("/mnt/c/Users/adisu/Downloads/report.txt".to_string())
        );
        assert_eq!(windows_path_to_wsl("/home/user/ctf/report.txt"), None);
    }
}
