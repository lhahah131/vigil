use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use tar::{Archive, EntryType};
use tempfile::TempDir;

use super::case_state::{StateValidationError, validate_identifier};

const DEFAULT_MAX_ENTRIES: usize = 10_000;
const DEFAULT_MAX_TOTAL_BYTES: u64 = 5_120 * 1024 * 1024;
const DIRECTORY_NAME: &str = "extracted";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveFormat {
    Tar,
    TarGz,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtractionLimits {
    pub max_entries: usize,
    pub max_total_bytes: u64,
}

impl Default for ExtractionLimits {
    fn default() -> Self {
        Self {
            max_entries: DEFAULT_MAX_ENTRIES,
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
        }
    }
}

#[derive(Debug)]
pub enum ArchiveError {
    Io(io::Error),
    InvalidArtifactId(StateValidationError),
    InvalidLimits,
    UnsafePath(PathBuf),
    PathEscape(PathBuf),
    UnsupportedEntry(PathBuf),
    EntryLimitExceeded { max_entries: usize },
    SizeLimitExceeded { max_total_bytes: u64 },
    SizeMismatch { expected: u64, actual: u64 },
    DestinationExists(PathBuf),
}

impl fmt::Display for ArchiveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "archive extraction I/O error: {error}"),
            Self::InvalidArtifactId(error) => write!(formatter, "invalid artifact ID: {error}"),
            Self::InvalidLimits => write!(formatter, "extraction limits must be greater than zero"),
            Self::UnsafePath(path) => {
                write!(
                    formatter,
                    "archive contains an unsafe path: {}",
                    path.display()
                )
            }
            Self::PathEscape(path) => write!(
                formatter,
                "extraction path escapes the workspace: {}",
                path.display()
            ),
            Self::UnsupportedEntry(path) => write!(
                formatter,
                "archive contains a link or unsupported entry: {}",
                path.display()
            ),
            Self::EntryLimitExceeded { max_entries } => {
                write!(formatter, "archive exceeds the {max_entries} entry limit")
            }
            Self::SizeLimitExceeded { max_total_bytes } => write!(
                formatter,
                "archive exceeds the {max_total_bytes}-byte extraction limit"
            ),
            Self::SizeMismatch { expected, actual } => write!(
                formatter,
                "archive entry size mismatch: expected {expected} bytes, read {actual}"
            ),
            Self::DestinationExists(path) => write!(
                formatter,
                "extraction destination already exists: {}",
                path.display()
            ),
        }
    }
}

impl Error for ArchiveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::InvalidArtifactId(error) => Some(error),
            Self::InvalidLimits
            | Self::UnsafePath(_)
            | Self::PathEscape(_)
            | Self::UnsupportedEntry(_)
            | Self::EntryLimitExceeded { .. }
            | Self::SizeLimitExceeded { .. }
            | Self::SizeMismatch { .. }
            | Self::DestinationExists(_) => None,
        }
    }
}

impl From<io::Error> for ArchiveError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub fn extract_archive(
    archive_path: impl AsRef<Path>,
    workspace: impl AsRef<Path>,
    artifact_id: &str,
    format: ArchiveFormat,
    limits: ExtractionLimits,
) -> Result<PathBuf, ArchiveError> {
    validate_identifier(artifact_id, "artifact_id").map_err(ArchiveError::InvalidArtifactId)?;
    if limits.max_entries == 0 || limits.max_total_bytes == 0 {
        return Err(ArchiveError::InvalidLimits);
    }

    let workspace = workspace.as_ref();
    fs::create_dir_all(workspace)?;
    let workspace = fs::canonicalize(workspace)?;
    let extracted_parent = workspace.join(DIRECTORY_NAME);
    reject_symlink_if_present(&extracted_parent)?;
    fs::create_dir_all(&extracted_parent)?;
    let extracted_parent = fs::canonicalize(extracted_parent)?;
    ensure_within(&workspace, &extracted_parent)?;

    let destination = extracted_parent.join(artifact_id);
    if path_exists(&destination)? {
        return Err(ArchiveError::DestinationExists(destination));
    }

    let source = File::open(archive_path)?;
    let staging = TempDir::new_in(&extracted_parent)?;
    let extraction_result = match format {
        ArchiveFormat::Tar => extract_tar(source, staging.path(), limits),
        ArchiveFormat::TarGz => extract_tar(GzDecoder::new(source), staging.path(), limits),
    };
    extraction_result?;

    if path_exists(&destination)? {
        return Err(ArchiveError::DestinationExists(destination));
    }
    fs::rename(staging.path(), &destination)?;

    Ok(destination)
}

fn extract_tar<R: Read>(
    reader: R,
    destination: &Path,
    limits: ExtractionLimits,
) -> Result<(), ArchiveError> {
    let mut archive = Archive::new(reader);
    let mut entries_seen = 0usize;
    let mut total_bytes = 0u64;

    for entry_result in archive.entries()? {
        let mut entry = entry_result?;
        entries_seen = entries_seen
            .checked_add(1)
            .ok_or(ArchiveError::EntryLimitExceeded {
                max_entries: limits.max_entries,
            })?;
        if entries_seen > limits.max_entries {
            return Err(ArchiveError::EntryLimitExceeded {
                max_entries: limits.max_entries,
            });
        }

        let archive_path = entry.path()?.into_owned();
        let entry_type = entry.header().entry_type();
        let raw_path = archive_path.to_string_lossy();
        if entry_type == EntryType::Directory && matches!(raw_path.as_ref(), "." | "./" | ".\\") {
            continue;
        }
        let relative_path = validate_entry_path(&archive_path)?;
        let output_path = destination.join(&relative_path);
        ensure_within(destination, &output_path)?;

        if entry_type == EntryType::Directory {
            if entry.size() != 0 {
                return Err(ArchiveError::UnsupportedEntry(archive_path));
            }
            fs::create_dir_all(output_path)?;
        } else if entry_type.is_file() {
            let entry_size = entry.size();
            total_bytes =
                total_bytes
                    .checked_add(entry_size)
                    .ok_or(ArchiveError::SizeLimitExceeded {
                        max_total_bytes: limits.max_total_bytes,
                    })?;
            if total_bytes > limits.max_total_bytes {
                return Err(ArchiveError::SizeLimitExceeded {
                    max_total_bytes: limits.max_total_bytes,
                });
            }

            let parent = output_path
                .parent()
                .ok_or_else(|| ArchiveError::UnsafePath(archive_path.clone()))?;
            fs::create_dir_all(parent)?;
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&output_path)?;
            let actual_size = io::copy(&mut entry, &mut output)?;
            if actual_size != entry_size {
                return Err(ArchiveError::SizeMismatch {
                    expected: entry_size,
                    actual: actual_size,
                });
            }
            output.flush()?;
        } else {
            return Err(ArchiveError::UnsupportedEntry(archive_path));
        }
    }

    Ok(())
}

fn validate_entry_path(path: &Path) -> Result<PathBuf, ArchiveError> {
    let value = path.to_string_lossy();
    let trimmed = value
        .strip_prefix("./")
        .or_else(|| value.strip_prefix(".\\"))
        .unwrap_or(&value);
    let normalized = trimmed.trim_end_matches('/');
    let has_windows_drive_prefix = normalized.as_bytes().get(1) == Some(&b':');
    let has_unsafe_segment = normalized
        .split(['/', '\\'])
        .any(|segment| segment.is_empty() || segment == "." || segment == "..");
    let has_unsafe_component = Path::new(normalized)
        .components()
        .any(|component| !matches!(component, Component::Normal(_)));

    if normalized.is_empty()
        || normalized.contains('\0')
        || normalized.starts_with('/')
        || normalized.starts_with('\\')
        || has_windows_drive_prefix
        || has_unsafe_segment
        || has_unsafe_component
    {
        return Err(ArchiveError::UnsafePath(path.to_path_buf()));
    }

    Ok(PathBuf::from(normalized))
}

fn ensure_within(parent: &Path, candidate: &Path) -> Result<(), ArchiveError> {
    if candidate == parent || !candidate.starts_with(parent) {
        return Err(ArchiveError::PathEscape(candidate.to_path_buf()));
    }
    Ok(())
}

fn reject_symlink_if_present(path: &Path) -> Result<(), ArchiveError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            Err(ArchiveError::PathEscape(path.to_path_buf()))
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ArchiveError::Io(error)),
    }
}

fn path_exists(path: &Path) -> Result<bool, ArchiveError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(ArchiveError::Io(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use flate2::{Compression, write::GzEncoder};
    use tar::{Builder, Header};
    use tempfile::tempdir;

    use super::*;

    fn create_tar(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut builder = Builder::new(Vec::new());
        for (path, contents) in entries {
            let mut header = Header::new_gnu();
            header.set_size(contents.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder
                .append_data(&mut header, path, &mut Cursor::new(*contents))
                .unwrap();
        }
        builder.into_inner().unwrap()
    }

    fn create_tar_gz(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let tar_bytes = create_tar(entries);
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(&tar_bytes).unwrap();
        encoder.finish().unwrap()
    }

    fn rewrite_first_entry_path(mut tar_bytes: Vec<u8>, path: &str) -> Vec<u8> {
        assert!(path.len() < 100);
        tar_bytes[..100].fill(0);
        tar_bytes[..path.len()].copy_from_slice(path.as_bytes());
        tar_bytes[148..156].fill(b' ');
        let checksum: u64 = tar_bytes[..512].iter().map(|byte| u64::from(*byte)).sum();
        let checksum_field = format!("{checksum:06o}\0 ");
        tar_bytes[148..156].copy_from_slice(checksum_field.as_bytes());
        tar_bytes
    }

    fn write_archive(directory: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = directory.join(name);
        fs::write(&path, bytes).unwrap();
        path
    }

    #[test]
    fn extracts_tar_files_inside_artifact_directory() {
        let directory = tempdir().unwrap();
        let archive = write_archive(
            directory.path(),
            "evidence.tar",
            &create_tar(&[("logs/auth.log", b"event\n")]),
        );

        let extracted = extract_archive(
            archive,
            directory.path().join("workspace"),
            "ART-01",
            ArchiveFormat::Tar,
            ExtractionLimits::default(),
        )
        .unwrap();

        assert_eq!(
            fs::read(extracted.join("logs/auth.log")).unwrap(),
            b"event\n"
        );
    }

    #[test]
    fn extracts_gzip_compressed_tar_archives() {
        let directory = tempdir().unwrap();
        let archive = write_archive(
            directory.path(),
            "evidence.tar.gz",
            &create_tar_gz(&[("etc/hostname", b"vps-01\n")]),
        );

        let extracted = extract_archive(
            archive,
            directory.path().join("workspace"),
            "ART-02",
            ArchiveFormat::TarGz,
            ExtractionLimits::default(),
        )
        .unwrap();

        assert_eq!(
            fs::read(extracted.join("etc/hostname")).unwrap(),
            b"vps-01\n"
        );
    }

    #[test]
    fn rejects_traversal_paths_without_publishing_partial_output() {
        let directory = tempdir().unwrap();
        let archive = write_archive(
            directory.path(),
            "unsafe.tar",
            &rewrite_first_entry_path(
                create_tar(&[("safe.txt", b"not extracted")]),
                "../outside.txt",
            ),
        );
        let workspace = directory.path().join("workspace");

        assert!(matches!(
            extract_archive(
                archive,
                &workspace,
                "ART-03",
                ArchiveFormat::Tar,
                ExtractionLimits::default()
            ),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(!workspace.join("extracted/ART-03").exists());
        assert!(!directory.path().join("outside.txt").exists());
    }

    #[test]
    fn rejects_links_instead_of_following_them() {
        let directory = tempdir().unwrap();
        let mut builder = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Symlink);
        header.set_size(0);
        header.set_link_name("../../outside").unwrap();
        header.set_cksum();
        builder
            .append_link(&mut header, "linked", "../../outside")
            .unwrap();
        let archive = write_archive(directory.path(), "link.tar", &builder.into_inner().unwrap());

        let result = extract_archive(
            archive,
            directory.path().join("workspace"),
            "ART-04",
            ArchiveFormat::Tar,
            ExtractionLimits::default(),
        );

        assert!(matches!(result, Err(ArchiveError::UnsupportedEntry(_))));
    }

    #[test]
    fn rejects_hard_links() {
        let directory = tempdir().unwrap();
        let mut builder = Builder::new(Vec::new());
        let mut header = Header::new_gnu();
        header.set_entry_type(EntryType::Link);
        header.set_size(0);
        header.set_link_name("../../outside").unwrap();
        header.set_cksum();
        builder
            .append_link(&mut header, "linked", "../../outside")
            .unwrap();
        let archive = write_archive(
            directory.path(),
            "hardlink.tar",
            &builder.into_inner().unwrap(),
        );

        assert!(matches!(
            extract_archive(
                archive,
                directory.path().join("workspace"),
                "ART-08",
                ArchiveFormat::Tar,
                ExtractionLimits::default()
            ),
            Err(ArchiveError::UnsupportedEntry(_))
        ));
    }

    #[test]
    fn rejects_windows_absolute_and_cross_platform_traversal_paths() {
        assert!(matches!(
            validate_entry_path(Path::new(r"C:\outside.txt")),
            Err(ArchiveError::UnsafePath(_))
        ));
        assert!(matches!(
            validate_entry_path(Path::new(r"folder\..\outside.txt")),
            Err(ArchiveError::UnsafePath(_))
        ));
    }

    #[test]
    fn enforces_entry_and_uncompressed_size_limits() {
        let directory = tempdir().unwrap();
        let archive = write_archive(
            directory.path(),
            "large.tar",
            &create_tar(&[("one", b"12"), ("two", b"34")]),
        );

        let entry_limit_result = extract_archive(
            &archive,
            directory.path().join("entry-workspace"),
            "ART-05",
            ArchiveFormat::Tar,
            ExtractionLimits {
                max_entries: 1,
                max_total_bytes: 10,
            },
        );
        assert!(matches!(
            entry_limit_result,
            Err(ArchiveError::EntryLimitExceeded { .. })
        ));

        let size_limit_result = extract_archive(
            archive,
            directory.path().join("size-workspace"),
            "ART-06",
            ArchiveFormat::Tar,
            ExtractionLimits {
                max_entries: 10,
                max_total_bytes: 3,
            },
        );
        assert!(matches!(
            size_limit_result,
            Err(ArchiveError::SizeLimitExceeded { .. })
        ));
    }

    #[test]
    fn refuses_to_overwrite_an_existing_artifact_directory() {
        let directory = tempdir().unwrap();
        let workspace = directory.path().join("workspace");
        fs::create_dir_all(workspace.join("extracted/ART-07")).unwrap();
        let archive = write_archive(
            directory.path(),
            "evidence.tar",
            &create_tar(&[("file", b"data")]),
        );

        assert!(matches!(
            extract_archive(
                archive,
                workspace,
                "ART-07",
                ArchiveFormat::Tar,
                ExtractionLimits::default()
            ),
            Err(ArchiveError::DestinationExists(_))
        ));
    }
}
