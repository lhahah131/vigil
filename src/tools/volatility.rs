use std::ffi::OsString;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::capability::BinaryCapability;
use super::resolve_jailed_path;
use super::wrapper::{
    SubprocessLimits, SubprocessOutput, ToolExecError, require_available_binary,
    run_command_bounded,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VolatilityPlugin {
    PsList,
    NetScan,
    CmdLine,
    Bash,
}

impl VolatilityPlugin {
    pub fn as_cli_arg(self) -> &'static str {
        match self {
            Self::PsList => "linux.pslist.PsList",
            Self::NetScan => "linux.sockstat.Sockstat",
            Self::CmdLine => "linux.bash.Bash",
            Self::Bash => "linux.bash.Bash",
        }
    }
}

pub fn run_volatility(
    capability: &BinaryCapability,
    memory_image_rel: &Path,
    plugin: VolatilityPlugin,
    evidence_root: &Path,
    limits: SubprocessLimits,
) -> Result<SubprocessOutput, ToolExecError> {
    let binary = require_available_binary(capability)?;
    let jailed_image = resolve_jailed_path(evidence_root, memory_image_rel)?;
    let args = vec![
        OsString::from("-f"),
        jailed_image.into_os_string(),
        OsString::from(plugin.as_cli_arg()),
    ];

    run_command_bounded(binary, &args, Some(evidence_root), limits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unavailable_volatility_returns_explicit_error() {
        let cap = BinaryCapability::Unavailable {
            reason: "'vol' was not found in PATH".to_string(),
        };
        let result = run_volatility(
            &cap,
            Path::new("mem.lime"),
            VolatilityPlugin::PsList,
            Path::new("."),
            SubprocessLimits::default(),
        );
        assert!(matches!(
            result,
            Err(ToolExecError::CapabilityUnavailable(_))
        ));
    }
}
