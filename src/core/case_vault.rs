use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use tempfile::NamedTempFile;

use super::case_state::{CaseState, StateValidationError, validate_identifier};

const STATE_FILE_NAME: &str = "case_state.json";

pub struct CaseVault {
    root: PathBuf,
}

#[derive(Debug)]
pub enum CaseVaultError {
    InvalidState(StateValidationError),
    Io(io::Error),
    Json(serde_json::Error),
    PathEscape(PathBuf),
    CaseAlreadyExists(PathBuf),
    StateCaseIdMismatch { expected: String, actual: String },
    SymlinkStateFile(PathBuf),
}

impl fmt::Display for CaseVaultError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidState(error) => write!(formatter, "invalid case state: {error}"),
            Self::Io(error) => write!(formatter, "case vault I/O error: {error}"),
            Self::Json(error) => write!(formatter, "invalid case state JSON: {error}"),
            Self::PathEscape(path) => {
                write!(
                    formatter,
                    "case vault path escapes its root: {}",
                    path.display()
                )
            }
            Self::CaseAlreadyExists(path) => {
                write!(formatter, "case already exists: {}", path.display())
            }
            Self::StateCaseIdMismatch { expected, actual } => write!(
                formatter,
                "case ID mismatch: requested {expected}, loaded {actual}"
            ),
            Self::SymlinkStateFile(path) => write!(
                formatter,
                "case state file must not be a symbolic link: {}",
                path.display()
            ),
        }
    }
}

impl Error for CaseVaultError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidState(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Json(error) => Some(error),
            Self::PathEscape(_)
            | Self::CaseAlreadyExists(_)
            | Self::StateCaseIdMismatch { .. }
            | Self::SymlinkStateFile(_) => None,
        }
    }
}

impl From<StateValidationError> for CaseVaultError {
    fn from(error: StateValidationError) -> Self {
        Self::InvalidState(error)
    }
}

impl From<io::Error> for CaseVaultError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<serde_json::Error> for CaseVaultError {
    fn from(error: serde_json::Error) -> Self {
        Self::Json(error)
    }
}

impl CaseVault {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub(crate) fn create_case_workspace(&self, case_id: &str) -> Result<PathBuf, CaseVaultError> {
        validate_identifier(case_id, "case_id")?;
        let root = self.create_root()?;
        let requested_dir = root.join(case_id);
        match fs::create_dir(&requested_dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(CaseVaultError::CaseAlreadyExists(requested_dir));
            }
            Err(error) => return Err(CaseVaultError::Io(error)),
        }
        let case_dir = fs::canonicalize(requested_dir)?;
        ensure_within(&root, &case_dir)?;
        Ok(case_dir.join("workspace"))
    }

    pub(crate) fn discard_uninitialized_case(&self, case_id: &str) -> Result<(), CaseVaultError> {
        validate_identifier(case_id, "case_id")?;
        let root = match fs::canonicalize(&self.root) {
            Ok(root) => root,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(CaseVaultError::Io(error)),
        };
        let case_dir = match fs::canonicalize(root.join(case_id)) {
            Ok(case_dir) => case_dir,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(CaseVaultError::Io(error)),
        };
        ensure_within(&root, &case_dir)?;

        let state_path = case_dir.join(STATE_FILE_NAME);
        if path_exists(&state_path)? {
            return Err(CaseVaultError::CaseAlreadyExists(state_path));
        }
        fs::remove_dir_all(case_dir)?;
        Ok(())
    }

    pub fn save(&self, state: &CaseState) -> Result<PathBuf, CaseVaultError> {
        state.validate()?;

        let root = self.create_root()?;
        let case_dir = self.create_case_dir(&root, &state.case_id)?;
        let state_path = case_dir.join(STATE_FILE_NAME);
        reject_symlink_if_present(&state_path)?;

        let serialized = serde_json::to_vec_pretty(state)?;
        let mut temporary = NamedTempFile::new_in(&case_dir)?;
        temporary.write_all(&serialized)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist(&state_path)
            .map_err(|error| CaseVaultError::Io(error.error))?;

        Ok(state_path)
    }

    pub fn load(&self, case_id: &str) -> Result<CaseState, CaseVaultError> {
        validate_identifier(case_id, "case_id")?;

        let root = fs::canonicalize(&self.root)?;
        let case_dir = self.existing_case_dir(&root, case_id)?;
        let state_path = case_dir.join(STATE_FILE_NAME);
        reject_symlink_if_present(&state_path)?;

        let canonical_state_path = fs::canonicalize(&state_path)?;
        ensure_within(&case_dir, &canonical_state_path)?;
        let state: CaseState = serde_json::from_slice(&fs::read(canonical_state_path)?)?;
        state.validate()?;

        if state.case_id != case_id {
            return Err(CaseVaultError::StateCaseIdMismatch {
                expected: case_id.to_owned(),
                actual: state.case_id,
            });
        }

        Ok(state)
    }

    fn create_root(&self) -> Result<PathBuf, CaseVaultError> {
        fs::create_dir_all(&self.root)?;
        Ok(fs::canonicalize(&self.root)?)
    }

    fn create_case_dir(&self, root: &Path, case_id: &str) -> Result<PathBuf, CaseVaultError> {
        validate_identifier(case_id, "case_id")?;
        let requested_dir = root.join(case_id);
        fs::create_dir_all(&requested_dir)?;
        let case_dir = fs::canonicalize(requested_dir)?;
        ensure_within(root, &case_dir)?;
        Ok(case_dir)
    }

    fn existing_case_dir(&self, root: &Path, case_id: &str) -> Result<PathBuf, CaseVaultError> {
        let case_dir = fs::canonicalize(root.join(case_id))?;
        ensure_within(root, &case_dir)?;
        Ok(case_dir)
    }
}

fn ensure_within(parent: &Path, candidate: &Path) -> Result<(), CaseVaultError> {
    if candidate == parent || !candidate.starts_with(parent) {
        return Err(CaseVaultError::PathEscape(candidate.to_path_buf()));
    }
    Ok(())
}

fn reject_symlink_if_present(path: &Path) -> Result<(), CaseVaultError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(CaseVaultError::SymlinkStateFile(path.to_path_buf()))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(CaseVaultError::Io(error)),
    }
}

fn path_exists(path: &Path) -> Result<bool, CaseVaultError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(CaseVaultError::Io(error)),
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::core::case_state::ExecutionMode;

    #[test]
    fn saves_and_loads_case_state() {
        let directory = tempdir().unwrap();
        let vault = CaseVault::new(directory.path().join("cases"));
        let state = CaseState::new("CASE-001", ExecutionMode::Manual, 12).unwrap();

        let saved_path = vault.save(&state).unwrap();
        let loaded_state = vault.load("CASE-001").unwrap();

        assert_eq!(saved_path.file_name().unwrap(), STATE_FILE_NAME);
        assert_eq!(loaded_state, state);
    }

    #[test]
    fn save_replaces_existing_state_atomically() {
        let directory = tempdir().unwrap();
        let vault = CaseVault::new(directory.path().join("cases"));
        let mut state = CaseState::new("CASE-001", ExecutionMode::Manual, 12).unwrap();
        vault.save(&state).unwrap();
        state.tool_budget.used_calls = 2;

        vault.save(&state).unwrap();

        assert_eq!(vault.load("CASE-001").unwrap().tool_budget.used_calls, 2);
    }

    #[test]
    fn rejects_invalid_case_id_before_creating_case_directory() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("cases");
        let vault = CaseVault::new(&root);

        assert!(vault.load("../outside").is_err());
        assert!(!root.exists());
    }

    #[test]
    fn refuses_to_save_invalid_state() {
        let directory = tempdir().unwrap();
        let root = directory.path().join("cases");
        let vault = CaseVault::new(&root);
        let mut state = CaseState::new("CASE-001", ExecutionMode::Manual, 12).unwrap();
        state.tool_budget.used_calls = 13;

        assert!(vault.save(&state).is_err());
        assert!(!root.exists());
    }

    #[test]
    fn rejects_state_with_a_different_case_id() {
        let directory = tempdir().unwrap();
        let vault = CaseVault::new(directory.path().join("cases"));
        let state = CaseState::new("CASE-001", ExecutionMode::Manual, 12).unwrap();
        vault.save(&state).unwrap();

        let state_path = directory
            .path()
            .join("cases")
            .join("CASE-001")
            .join(STATE_FILE_NAME);
        let mut serialized: serde_json::Value =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        serialized["case_id"] = serde_json::Value::String("CASE-002".to_owned());
        fs::write(&state_path, serde_json::to_vec(&serialized).unwrap()).unwrap();

        assert!(matches!(
            vault.load("CASE-001"),
            Err(CaseVaultError::StateCaseIdMismatch { .. })
        ));
    }
}
