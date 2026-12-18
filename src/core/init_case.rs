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

    let source_path = validate_source_file(archive_path.as_ref())?;
    let archive_format = archive_format(&source_path)?;
    let workspace = vault.create_case_workspace(&state.case_id)?;

    let result = (|| {
        let source_sha256 = sha256_file(&source_path)?;
        initialize_case_contents(
            vault,
            &mut state,
            &source_path,
            source_sha256,
            archive_format,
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
    format: ArchiveFormat,
    workspace: &Path,
    extraction_limits: ExtractionLimits,
) -> Result<CaseState, InitCaseError> {
    let _extracted_path = extract_archive(
        source_path,
        workspace,
        INITIAL_ARTIFACT_ID,
        format,
        extraction_limits,
    )?;

    if sha256_file(source_path)? != source_sha256 {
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

fn validate_source_file(path: &Path) -> Result<PathBuf, InitCaseError> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(InitCaseError::InvalidSourceFile(path.to_path_buf()));
    }
    let canonical_path = fs::canonicalize(path)?;
    if !fs::metadata(&canonical_path)?.is_file() {
        return Err(InitCaseError::InvalidSourceFile(canonical_path));
    }
    Ok(canonical_path)
}

fn archive_format(path: &Path) -> Result<ArchiveFormat, InitCaseError> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Ok(ArchiveFormat::TarGz)
    } else if name.ends_with(".tar") {
        Ok(ArchiveFormat::Tar)
    } else {
        Err(InitCaseError::UnsupportedArchiveFormat(path.to_path_buf()))
    }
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
    fn rejects_unknown_extension_before_creating_case() {
        let directory = tempdir().unwrap();
        let source = directory.path().join("source.txt");
        fs::write(&source, b"not an archive").unwrap();
        let vault = CaseVault::new(directory.path().join("cases"));

        assert!(matches!(
            init_case(
                &vault,
                "CASE-003",
                &source,
                ExecutionMode::Manual,
                InitCaseOptions::default()
            ),
            Err(InitCaseError::UnsupportedArchiveFormat(_))
        ));
        assert!(!directory.path().join("cases").exists());
    }
}
