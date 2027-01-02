use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Deserializer, Serialize};

use super::archive::ExtractionLimits;
use super::case_state::ExecutionMode;

const CONFIG_DIRECTORY_NAME: &str = "vps-forensic-mcp";
const CONFIG_FILE_NAME: &str = "config.toml";
const BYTES_PER_MEGABYTE: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SandboxMode {
    #[default]
    Native,
    Docker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelProvider {
    Api,
    Ollama,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AgentRoutingMode {
    Auto,
    #[default]
    Manual,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolPaths {
    #[serde(deserialize_with = "empty_path_as_none")]
    pub yara: Option<PathBuf>,
    #[serde(deserialize_with = "empty_path_as_none")]
    pub fls: Option<PathBuf>,
    #[serde(deserialize_with = "empty_path_as_none")]
    pub vol: Option<PathBuf>,
    #[serde(deserialize_with = "empty_path_as_none")]
    pub tshark: Option<PathBuf>,
    #[serde(deserialize_with = "empty_path_as_none")]
    pub sqlite3: Option<PathBuf>,
}

impl Default for ToolPaths {
    fn default() -> Self {
        Self {
            yara: None,
            fls: None,
            vol: None,
            tshark: None,
            sqlite3: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EffortLevel {
    Low,
    #[default]
    Medium,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelConfig {
    pub name: String,
    pub provider: ModelProvider,
    pub model: String,
    #[serde(default = "model_enabled_by_default")]
    pub enabled: bool,
    #[serde(default)]
    pub endpoint: Option<String>,
    #[serde(default)]
    pub api_key_env: Option<String>,
    #[serde(default)]
    pub auth_profile: Option<String>,
    #[serde(default)]
    pub context_window: Option<u64>,
    #[serde(default)]
    pub effort: Option<EffortLevel>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ToolBudgetConfig {
    pub max_calls: u32,
}

impl Default for ToolBudgetConfig {
    fn default() -> Self {
        Self { max_calls: 15 }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OrchestratorConfig {
    pub default_mode: ExecutionMode,
    pub models: Vec<ModelConfig>,
    pub tool_budget: ToolBudgetConfig,
    #[serde(default)]
    pub routing_mode: AgentRoutingMode,
    #[serde(default)]
    pub manager_model: Option<String>,
    #[serde(default)]
    pub surgeon_model: Option<String>,
    #[serde(default)]
    pub log_surgeon_model: Option<String>,
    #[serde(default)]
    pub code_surgeon_model: Option<String>,
    #[serde(default)]
    pub os_surgeon_model: Option<String>,
}

impl Default for OrchestratorConfig {
    fn default() -> Self {
        Self {
            default_mode: ExecutionMode::Manual,
            models: Vec::new(),
            tool_budget: ToolBudgetConfig::default(),
            routing_mode: AgentRoutingMode::Manual,
            manager_model: None,
            surgeon_model: None,
            log_surgeon_model: None,
            code_surgeon_model: None,
            os_surgeon_model: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SandboxConfig {
    pub mode: SandboxMode,
    pub max_extract_files: usize,
    pub max_extract_mb: u64,
    pub subprocess_timeout_secs: u64,
}

impl Default for SandboxConfig {
    fn default() -> Self {
        Self {
            mode: SandboxMode::Native,
            max_extract_files: 10_000,
            max_extract_mb: 5_120,
            subprocess_timeout_secs: 120,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AppConfig {
    pub tools: ToolPaths,
    pub orchestrator: OrchestratorConfig,
    pub sandbox: SandboxConfig,
}

#[derive(Debug)]
pub enum ConfigError {
    Io {
        path: PathBuf,
        source: io::Error,
    },
    Parse(toml::de::Error),
    InvalidValue {
        field: &'static str,
        message: String,
    },
    ConfigDirectoryUnavailable,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => {
                write!(formatter, "cannot read config {}: {source}", path.display())
            }
            Self::Parse(error) => write!(formatter, "invalid config.toml: {error}"),
            Self::InvalidValue { field, message } => {
                write!(formatter, "invalid config value for {field}: {message}")
            }
            Self::ConfigDirectoryUnavailable => {
                write!(
                    formatter,
                    "the operating system config directory is unavailable"
                )
            }
        }
    }
}

impl Error for ConfigError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Parse(error) => Some(error),
            Self::InvalidValue { .. } | Self::ConfigDirectoryUnavailable => None,
        }
    }
}

impl AppConfig {
    pub fn from_toml(contents: &str) -> Result<Self, ConfigError> {
        let config: Self = toml::from_str(contents).map_err(ConfigError::Parse)?;
        config.validate()?;
        Ok(config)
    }

    pub fn load_from(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        let contents = fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::from_toml(&contents)
    }

    pub fn load_or_default(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let path = path.as_ref();
        match fs::read_to_string(path) {
            Ok(contents) => Self::from_toml(&contents),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(source) => Err(ConfigError::Io {
                path: path.to_path_buf(),
                source,
            }),
        }
    }

    pub fn load_default() -> Result<Self, ConfigError> {
        let path = default_config_path().ok_or(ConfigError::ConfigDirectoryUnavailable)?;
        Self::load_or_default(path)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.orchestrator.tool_budget.max_calls == 0 {
            return Err(invalid_value(
                "orchestrator.tool_budget.max_calls",
                "must be greater than zero",
            ));
        }
        if self.sandbox.max_extract_files == 0 {
            return Err(invalid_value(
                "sandbox.max_extract_files",
                "must be greater than zero",
            ));
        }
        if self.sandbox.max_extract_mb == 0
            || self
                .sandbox
                .max_extract_mb
                .checked_mul(BYTES_PER_MEGABYTE)
                .is_none()
        {
            return Err(invalid_value(
                "sandbox.max_extract_mb",
                "must be positive and fit in a byte count",
            ));
        }
        if self.sandbox.subprocess_timeout_secs == 0 {
            return Err(invalid_value(
                "sandbox.subprocess_timeout_secs",
                "must be greater than zero",
            ));
        }

        for (name, path) in [
            ("tools.yara", &self.tools.yara),
            ("tools.fls", &self.tools.fls),
            ("tools.vol", &self.tools.vol),
        ] {
            if path
                .as_ref()
                .is_some_and(|path| path.as_os_str().is_empty())
            {
                return Err(invalid_value(name, "configured path must not be empty"));
            }
        }

        let mut model_names = BTreeSet::new();
        for model in &self.orchestrator.models {
            if model.name.trim().is_empty() {
                return Err(invalid_value(
                    "orchestrator.models.name",
                    "must not be empty",
                ));
            }
            if model.model.trim().is_empty() {
                return Err(invalid_value(
                    "orchestrator.models.model",
                    "must not be empty",
                ));
            }
            if !model_names.insert(model.name.to_ascii_lowercase()) {
                return Err(invalid_value(
                    "orchestrator.models.name",
                    "names must be unique",
                ));
            }
            if let Some(endpoint) = &model.endpoint {
                validate_endpoint(endpoint)?;
            }
            if let Some(environment_variable) = &model.api_key_env {
                if environment_variable.trim().is_empty() {
                    return Err(invalid_value(
                        "orchestrator.models.api_key_env",
                        "must not be empty",
                    ));
                }
            }
            if let Some(auth_profile) = &model.auth_profile {
                if auth_profile.trim().is_empty() {
                    return Err(invalid_value(
                        "orchestrator.models.auth_profile",
                        "must not be empty",
                    ));
                }
            }
        }

        Ok(())
    }

    pub fn extraction_limits(&self) -> Result<ExtractionLimits, ConfigError> {
        self.validate()?;
        let max_total_bytes = self
            .sandbox
            .max_extract_mb
            .checked_mul(BYTES_PER_MEGABYTE)
            .ok_or_else(|| invalid_value("sandbox.max_extract_mb", "must fit in a byte count"))?;

        Ok(ExtractionLimits {
            max_entries: self.sandbox.max_extract_files,
            max_total_bytes,
        })
    }
}

pub fn default_config_path() -> Option<PathBuf> {
    dirs::config_dir().map(|directory| directory.join(CONFIG_DIRECTORY_NAME).join(CONFIG_FILE_NAME))
}

fn empty_path_as_none<'de, D>(deserializer: D) -> Result<Option<PathBuf>, D::Error>
where
    D: Deserializer<'de>,
{
    let path = Option::<String>::deserialize(deserializer)?;
    Ok(path.filter(|value| !value.is_empty()).map(PathBuf::from))
}

fn model_enabled_by_default() -> bool {
    true
}

fn validate_endpoint(endpoint: &str) -> Result<(), ConfigError> {
    let Some((scheme, remainder)) = endpoint.split_once("://") else {
        return Err(invalid_value(
            "orchestrator.models.endpoint",
            "must use an http:// or https:// URL",
        ));
    };
    let authority = remainder.split(['/', '?', '#']).next().unwrap_or_default();
    if !matches!(scheme, "http" | "https")
        || authority.is_empty()
        || authority.contains('@')
        || endpoint.contains('?')
        || endpoint.contains('#')
    {
        return Err(invalid_value(
            "orchestrator.models.endpoint",
            "must be an HTTP(S) endpoint without embedded credentials or query parameters",
        ));
    }
    Ok(())
}

fn invalid_value(field: &'static str, message: &str) -> ConfigError {
    ConfigError::InvalidValue {
        field,
        message: message.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn parses_documented_config_and_empty_binary_paths() {
        let config = AppConfig::from_toml(
            r#"
            [tools]
            yara = ""
            fls = "/usr/bin/fls"
            vol = ""

            [orchestrator]
            default_mode = "manual"
            models = []

            [orchestrator.tool_budget]
            max_calls = 20

            [sandbox]
            mode = "native"
            max_extract_files = 2500
            max_extract_mb = 1024
            subprocess_timeout_secs = 90
            "#,
        )
        .unwrap();

        assert_eq!(config.tools.yara, None);
        assert_eq!(config.tools.fls, Some(PathBuf::from("/usr/bin/fls")));
        assert_eq!(config.orchestrator.tool_budget.max_calls, 20);
        assert_eq!(config.sandbox.max_extract_files, 2500);
        assert_eq!(
            config.extraction_limits().unwrap(),
            ExtractionLimits {
                max_entries: 2500,
                max_total_bytes: 1024 * BYTES_PER_MEGABYTE,
            }
        );
    }

    #[test]
    fn defaults_missing_config_and_rejects_unknown_fields() {
        let directory = tempdir().unwrap();
        let config = AppConfig::load_or_default(directory.path().join("missing.toml")).unwrap();
        assert_eq!(config, AppConfig::default());

        assert!(AppConfig::from_toml("[tools]\nunknown = true\n").is_err());
    }

    #[test]
    fn validates_budget_and_sandbox_limits() {
        let mut config = AppConfig::default();
        config.orchestrator.tool_budget.max_calls = 0;
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidValue {
                field: "orchestrator.tool_budget.max_calls",
                ..
            })
        ));

        config.orchestrator.tool_budget.max_calls = 10;
        config.sandbox.max_extract_mb = u64::MAX;
        assert!(config.validate().is_err());
    }

    #[test]
    fn model_config_accepts_env_var_reference_or_raw_key() {
        let config = AppConfig::from_toml(
            r#"
            [orchestrator]
            models = [
              { name = "local", provider = "ollama", model = "llama3", endpoint = "http://127.0.0.1:11434" },
              { name = "remote", provider = "api", model = "model-x", endpoint = "https://api.example.test/v1", api_key_env = "FORENSIC_API_KEY" }
            ]
            "#,
        )
        .unwrap();
        assert_eq!(config.orchestrator.models.len(), 2);
        assert!(config.orchestrator.models.iter().all(|model| model.enabled));
        assert_eq!(config.orchestrator.routing_mode, AgentRoutingMode::Manual);

        assert!(
            AppConfig::from_toml(
                r#"
                [[orchestrator.models]]
                name = "remote"
                provider = "api"
                model = "model-x"
                api_key_env = "sk-secret-value"
                "#
            )
            .is_ok()
        );

        assert!(
            AppConfig::from_toml(
                r#"
                [[orchestrator.models]]
                name = "remote"
                provider = "api"
                model = "model-x"
                api_key_env = "   "
                "#
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_endpoints_with_embedded_credentials() {
        let result = AppConfig::from_toml(
            r#"
            [[orchestrator.models]]
            name = "remote"
            provider = "api"
            model = "model-x"
            endpoint = "https://user:password@example.test"
            "#,
        );

        assert!(result.is_err());
    }
}
