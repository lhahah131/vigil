pub mod capability;
pub mod code;
pub mod logs;
pub mod persistence;
pub mod timeline;
pub mod volatility;
pub mod wrapper;

use std::error::Error;
use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
pub enum JailError {
    Io(io::Error),
    InvalidRelativePath(PathBuf),
    PathEscape { root: PathBuf, target: PathBuf },
    SymlinkRejected(PathBuf),
    NotAFile(PathBuf),
    NotADirectory(PathBuf),
}

impl fmt::Display for JailError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "workspace jail I/O error: {error}"),
            Self::InvalidRelativePath(path) => {
                write!(
                    formatter,
                    "expected a safe relative path, got: {}",
                    path.display()
                )
            }
            Self::PathEscape { root, target } => write!(
                formatter,
                "path {} escapes workspace root {}",
                target.display(),
                root.display()
            ),
            Self::SymlinkRejected(path) => {
                write!(
                    formatter,
                    "symbolic link is not allowed: {}",
                    path.display()
                )
            }
            Self::NotAFile(path) => {
                write!(formatter, "expected a regular file: {}", path.display())
            }
            Self::NotADirectory(path) => {
                write!(formatter, "expected a directory: {}", path.display())
            }
        }
    }
}

impl Error for JailError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for JailError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Validates that `relative` has no root, prefix, or `..` components, then resolves it inside
/// `root`, rejecting symlinks along the traversed path and ensuring the canonical target stays
/// within the canonical `root`.
pub(crate) fn resolve_jailed_path(root: &Path, relative: &Path) -> Result<PathBuf, JailError> {
    if relative.as_os_str().is_empty() || relative.is_absolute() {
        return Err(JailError::InvalidRelativePath(relative.to_path_buf()));
    }

    let canonical_root = fs::canonicalize(root)?;
    if !canonical_root.is_dir() {
        return Err(JailError::NotADirectory(canonical_root));
    }

    let mut current = canonical_root.clone();
    for component in relative.components() {
        match component {
            Component::Normal(part) => {
                current.push(part);
                let metadata = fs::symlink_metadata(&current)?;
                if metadata.file_type().is_symlink() {
                    return Err(JailError::SymlinkRejected(current));
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(JailError::InvalidRelativePath(relative.to_path_buf()));
            }
        }
    }

    let canonical_target = fs::canonicalize(&current)?;
    if !canonical_target.starts_with(&canonical_root) {
        return Err(JailError::PathEscape {
            root: canonical_root,
            target: canonical_target,
        });
    }

    Ok(canonical_target)
}

/// Resolves a jailed file and reads up to `max_bytes` from it, returning `(content, truncated)`.
pub(crate) fn read_jailed_file_bounded(
    root: &Path,
    relative: &Path,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), JailError> {
    let resolved = resolve_jailed_path(root, relative)?;
    let metadata = fs::symlink_metadata(&resolved)?;
    if !metadata.is_file() {
        return Err(JailError::NotAFile(resolved));
    }

    let mut file = File::open(&resolved)?;
    let mut buffer = Vec::new();
    let limit = max_bytes.saturating_add(1);
    (&mut file).take(limit as u64).read_to_end(&mut buffer)?;

    let truncated = buffer.len() > max_bytes;
    if truncated {
        buffer.truncate(max_bytes);
    }

    Ok((buffer, truncated))
}

/// Collects regular, non-symlink files inside `root` under optional `subpath` (relative to `root`),
/// capped at `max_files` to keep scans bounded.
pub(crate) fn collect_jailed_files(
    root: &Path,
    subpath: Option<&Path>,
    max_files: usize,
) -> Result<Vec<PathBuf>, JailError> {
    let canonical_root = fs::canonicalize(root)?;
    let start_dir = match subpath {
        Some(rel) => resolve_jailed_path(&canonical_root, rel)?,
        None => canonical_root.clone(),
    };

    if !start_dir.is_dir() {
        return Err(JailError::NotADirectory(start_dir));
    }

    let mut collected = Vec::new();
    let mut stack = vec![start_dir];

    while let Some(dir) = stack.pop() {
        if collected.len() >= max_files {
            break;
        }
        let mut entries: Vec<_> = fs::read_dir(&dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());

        for entry in entries {
            if collected.len() >= max_files {
                break;
            }
            let path = entry.path();
            let meta = fs::symlink_metadata(&path)?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(path);
            } else if meta.is_file() {
                if let Ok(rel) = path.strip_prefix(&canonical_root) {
                    collected.push(rel.to_path_buf());
                }
            }
        }
    }

    Ok(collected)
}
