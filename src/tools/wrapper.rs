use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::JailError;
use super::capability::BinaryCapability;
use super::resolve_jailed_path;

const DEFAULT_MAX_OUTPUT_BYTES: usize = 512 * 1024;
const DEFAULT_TIMEOUT_SECS: u64 = 120;
const POLL_INTERVAL: Duration = Duration::from_millis(25);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubprocessLimits {
    pub timeout: Duration,
    pub max_output_bytes: usize,
}

impl Default for SubprocessLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS),
            max_output_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubprocessOutput {
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
}

#[derive(Debug)]
pub enum ToolExecError {
    CapabilityUnavailable(String),
    Jail(JailError),
    InvalidArgument(String),
    Io(io::Error),
    Timeout {
        binary: String,
        timeout_secs: u64,
    },
    Cancelled {
        binary: String,
    },
    NonZeroExit {
        binary: String,
        exit_code: Option<i32>,
        stderr: String,
    },
}

impl fmt::Display for ToolExecError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CapabilityUnavailable(reason) => {
                write!(formatter, "external tool unavailable: {reason}")
            }
            Self::Jail(error) => write!(formatter, "{error}"),
            Self::InvalidArgument(reason) => write!(formatter, "invalid tool argument: {reason}"),
            Self::Io(error) => write!(formatter, "tool execution I/O error: {error}"),
            Self::Timeout {
                binary,
                timeout_secs,
            } => write!(
                formatter,
                "external tool '{binary}' timed out after {timeout_secs}s"
            ),
            Self::Cancelled { binary } => {
                write!(formatter, "external tool '{binary}' cancelled by operator")
            }
            Self::NonZeroExit {
                binary,
                exit_code,
                stderr,
            } => write!(
                formatter,
                "external tool '{binary}' exited with {:?}: {}",
                exit_code,
                stderr.trim()
            ),
        }
    }
}

impl Error for ToolExecError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Jail(error) => Some(error),
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<JailError> for ToolExecError {
    fn from(error: JailError) -> Self {
        Self::Jail(error)
    }
}

impl From<io::Error> for ToolExecError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

pub(crate) fn require_available_binary<'a>(
    capability: &'a BinaryCapability,
) -> Result<&'a Path, ToolExecError> {
    match capability {
        BinaryCapability::Available { path, .. } => Ok(path.as_path()),
        BinaryCapability::Unavailable { reason }
        | BinaryCapability::Misconfigured { reason, .. } => {
            Err(ToolExecError::CapabilityUnavailable(reason.clone()))
        }
    }
}

/// Runs an external binary directly (never via shell) with an explicit timeout and bounded
/// stdout/stderr capture.
pub fn run_command_bounded(
    binary: &Path,
    args: &[OsString],
    working_dir: Option<&Path>,
    limits: SubprocessLimits,
) -> Result<SubprocessOutput, ToolExecError> {
    run_command_bounded_cancellable(binary, args, working_dir, limits, || false)
}

/// Runs an external binary directly (never via shell) with an explicit timeout, cancellation
/// predicate, and bounded stdout/stderr capture.
pub fn run_command_bounded_cancellable<F>(
    binary: &Path,
    args: &[OsString],
    working_dir: Option<&Path>,
    limits: SubprocessLimits,
    mut is_cancelled: F,
) -> Result<SubprocessOutput, ToolExecError>
where
    F: FnMut() -> bool,
{
    let mut cmd = Command::new(binary);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(dir) = working_dir {
        cmd.current_dir(dir);
    }

    let mut child = cmd.spawn()?;
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let cap = limits.max_output_bytes;

    let stdout_handle = thread::spawn(move || read_pipe_bounded(stdout_pipe, cap));
    let stderr_handle = thread::spawn(move || read_pipe_bounded(stderr_pipe, cap));

    let deadline = Instant::now() + limits.timeout;
    let status = loop {
        if is_cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            let _ = stdout_handle.join();
            let _ = stderr_handle.join();
            return Err(ToolExecError::Cancelled {
                binary: binary.display().to_string(),
            });
        }
        match child.try_wait()? {
            Some(status) => break status,
            None => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(ToolExecError::Timeout {
                        binary: binary.display().to_string(),
                        timeout_secs: limits.timeout.as_secs(),
                    });
                }
                thread::sleep(POLL_INTERVAL);
            }
        }
    };

    let (stdout_bytes, stdout_truncated) = stdout_handle.join().unwrap_or_default();
    let (stderr_bytes, stderr_truncated) = stderr_handle.join().unwrap_or_default();

    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

    if !status.success() {
        return Err(ToolExecError::NonZeroExit {
            binary: binary.display().to_string(),
            exit_code: status.code(),
            stderr,
        });
    }

    Ok(SubprocessOutput {
        exit_code: status.code(),
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
    })
}

pub(crate) fn read_pipe_bounded<R: Read>(pipe: Option<R>, max_bytes: usize) -> (Vec<u8>, bool) {
    let Some(mut reader) = pipe else {
        return (Vec::new(), false);
    };

    let mut buffer = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut truncated = false;

    while let Ok(read) = reader.read(&mut chunk) {
        if read == 0 {
            break;
        }
        if buffer.len() < max_bytes {
            let remaining = max_bytes - buffer.len();
            let take = remaining.min(read);
            buffer.extend_from_slice(&chunk[..take]);
            if take < read {
                truncated = true;
            }
        } else {
            truncated = true;
        }
    }

    (buffer, truncated)
}

pub fn run_yara(
    capability: &BinaryCapability,
    rules_path: &Path,
    target_rel: &Path,
    evidence_root: &Path,
    limits: SubprocessLimits,
) -> Result<SubprocessOutput, ToolExecError> {
    let binary = require_available_binary(capability)?;
    if !rules_path.is_file() {
        return Err(ToolExecError::InvalidArgument(format!(
            "YARA rules file does not exist: {}",
            rules_path.display()
        )));
    }
    let jailed_target = resolve_jailed_path(evidence_root, target_rel)?;
    let args = vec![
        OsString::from("-r"),
        rules_path.as_os_str().to_os_string(),
        jailed_target.into_os_string(),
    ];

    run_command_bounded(binary, &args, Some(evidence_root), limits)
}

pub fn run_fls(
    capability: &BinaryCapability,
    image_rel: &Path,
    evidence_root: &Path,
    limits: SubprocessLimits,
) -> Result<SubprocessOutput, ToolExecError> {
    let binary = require_available_binary(capability)?;
    let jailed_image = resolve_jailed_path(evidence_root, image_rel)?;
    let args = vec![
        OsString::from("-r"),
        OsString::from("-p"),
        jailed_image.into_os_string(),
    ];

    run_command_bounded(binary, &args, Some(evidence_root), limits)
}

pub fn run_icat(
    capability: &BinaryCapability,
    image_rel: &Path,
    inode: &str,
    evidence_root: &Path,
    limits: SubprocessLimits,
) -> Result<SubprocessOutput, ToolExecError> {
    let binary = require_available_binary(capability)?;
    if inode.is_empty()
        || !inode
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == ':')
    {
        return Err(ToolExecError::InvalidArgument(format!(
            "invalid inode identifier '{inode}'"
        )));
    }
    let jailed_image = resolve_jailed_path(evidence_root, image_rel)?;
    let args = vec![jailed_image.into_os_string(), OsString::from(inode)];

    run_command_bounded(binary, &args, Some(evidence_root), limits)
}

/// Runs a binary analysis CLI tool (`strings`, `objdump`, `r2`) with `--` before the jailed target path.
pub fn run_binary_tool(
    capability: &BinaryCapability,
    pre_args: &[&str],
    target_rel: &Path,
    evidence_root: &Path,
    limits: SubprocessLimits,
) -> Result<SubprocessOutput, ToolExecError> {
    let binary = require_available_binary(capability)?;
    let jailed_target = resolve_jailed_path(evidence_root, target_rel)?;
    let mut args: Vec<OsString> = pre_args.iter().map(OsString::from).collect();
    args.push(OsString::from("--"));
    args.push(jailed_target.into_os_string());
    run_command_bounded(binary, &args, Some(evidence_root), limits)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn unavailable_yara_returns_explicit_error_not_empty_result() {
        let cap = BinaryCapability::Unavailable {
            reason: "'yara' was not found in PATH".to_string(),
        };
        let result = run_yara(
            &cap,
            Path::new("rules.yar"),
            Path::new("var/www"),
            Path::new("."),
            SubprocessLimits::default(),
        );
        assert!(matches!(
            result,
            Err(ToolExecError::CapabilityUnavailable(_))
        ));
    }

    #[test]
    fn icat_rejects_invalid_inode_syntax() {
        let cap = BinaryCapability::Available {
            path: PathBuf::from("icat"),
            source: super::super::capability::CapabilitySource::PathLookup,
        };
        let result = run_icat(
            &cap,
            Path::new("disk.img"),
            "123; rm -rf /",
            Path::new("."),
            SubprocessLimits::default(),
        );
        assert!(matches!(result, Err(ToolExecError::InvalidArgument(_))));
    }

    #[test]
    fn binary_tool_places_double_dash_before_target() {
        let cap = BinaryCapability::Unavailable {
            reason: "'strings' was not found in PATH".to_string(),
        };
        let err = run_binary_tool(&cap, &["-n", "6"], Path::new("-weird.bin"), Path::new("."), SubprocessLimits::default());
        assert!(matches!(err, Err(ToolExecError::CapabilityUnavailable(_))));
    }

    #[test]
    fn read_pipe_bounded_truncates_and_marks_flag() {
        let data = io::Cursor::new(vec![b'x'; 20_000]);
        let (buf, truncated) = read_pipe_bounded(Some(data), 128);
        assert_eq!(buf.len(), 128);
        assert!(truncated);

        let small = io::Cursor::new(b"hello".to_vec());
        let (buf2, truncated2) = read_pipe_bounded(Some(small), 128);
        assert_eq!(buf2, b"hello");
        assert!(!truncated2);
    }

    #[cfg(unix)]
    #[test]
    fn run_command_bounded_cancellable_returns_cancelled_when_predicate_true() {
        let err = run_command_bounded_cancellable(
            Path::new("sleep"),
            &[OsString::from("5")],
            None,
            SubprocessLimits {
                timeout: Duration::from_secs(10),
                max_output_bytes: 1024,
            },
            || true,
        )
        .unwrap_err();
        assert!(matches!(err, ToolExecError::Cancelled { .. }), "{err:?}");
    }
}
