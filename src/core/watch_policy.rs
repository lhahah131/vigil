use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

const POLICY_DIR_NAME: &str = "vps-forensic-mcp";
const POLICY_FILE_NAME: &str = "policy_contract.toml";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyContract {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub protection: ProtectionPolicy,
    #[serde(default)]
    pub ai_actions: AiActionsPolicy,
    #[serde(default)]
    pub circuit_breaker: CircuitBreakerPolicy,
    #[serde(default)]
    pub oncall: OncallPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProtectionPolicy {
    pub protected_services: Vec<String>,
    pub protected_paths: Vec<String>,
    pub egress_high_risk_services: Vec<String>,
    pub allowlist_infra: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AiActionsPolicy {
    pub delete_files: bool,
    pub allow_quarantine_move: bool,
    pub allow_restore_quarantine: bool,
    pub allow_pause_process: bool,
    pub allow_temp_ip_block: bool,
    pub require_multi_signal_count: u32,
    pub fast_path_unattended_timeout_mins: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CircuitBreakerPolicy {
    pub max_quarantine_per_10m: u32,
    pub max_pause_per_10m: u32,
    pub max_ip_blocks_per_10m: u32,
    pub healthcheck_url: Option<String>,
    pub healthcheck_timeout_secs: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OncallPolicy {
    pub oncall_recipients: Vec<String>,
    pub fallback_oncall_recipients: Vec<String>,
}

fn default_schema_version() -> u32 {
    1
}

impl Default for PolicyContract {
    fn default() -> Self {
        Self {
            schema_version: 1,
            enabled: false,
            protection: ProtectionPolicy::default(),
            ai_actions: AiActionsPolicy::default(),
            circuit_breaker: CircuitBreakerPolicy::default(),
            oncall: OncallPolicy::default(),
        }
    }
}

impl Default for ProtectionPolicy {
    fn default() -> Self {
        Self {
            protected_services: vec![
                "sshd".into(),
                "postgres".into(),
                "mysql".into(),
                "redis".into(),
                "vigil-watch".into(),
            ],
            protected_paths: vec![
                "/etc/ssh".into(),
                "/boot".into(),
                "/usr/bin".into(),
                "/lib".into(),
            ],
            egress_high_risk_services: vec![
                "nginx".into(),
                "node".into(),
                "python".into(),
                "php-fpm".into(),
            ],
            allowlist_infra: vec!["127.0.0.1".into(), "::1".into()],
        }
    }
}

impl Default for AiActionsPolicy {
    fn default() -> Self {
        Self {
            delete_files: false,
            allow_quarantine_move: true,
            allow_restore_quarantine: true,
            allow_pause_process: true,
            allow_temp_ip_block: true,
            require_multi_signal_count: 2,
            fast_path_unattended_timeout_mins: 5,
        }
    }
}

impl Default for CircuitBreakerPolicy {
    fn default() -> Self {
        Self {
            max_quarantine_per_10m: 5,
            max_pause_per_10m: 3,
            max_ip_blocks_per_10m: 10,
            healthcheck_url: None,
            healthcheck_timeout_secs: 5,
        }
    }
}

impl PolicyContract {
    pub fn mode_label(&self) -> &'static str {
        if self.enabled {
            "active"
        } else {
            "observe_only"
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != 1 {
            return Err(format!(
                "unsupported policy schema_version: {} (expected 1)",
                self.schema_version
            ));
        }
        if self.ai_actions.delete_files {
            return Err(
                "policy rejected: ai_actions.delete_files is permanently locked to false".into(),
            );
        }
        if self.ai_actions.require_multi_signal_count == 0 {
            return Err("policy rejected: require_multi_signal_count must be >= 1".into());
        }
        if self.circuit_breaker.max_quarantine_per_10m == 0
            || self.circuit_breaker.max_pause_per_10m == 0
            || self.circuit_breaker.max_ip_blocks_per_10m == 0
        {
            return Err("policy rejected: circuit_breaker limits must be > 0".into());
        }
        if self.circuit_breaker.healthcheck_timeout_secs == 0 {
            return Err("policy rejected: healthcheck_timeout_secs must be > 0".into());
        }
        Ok(())
    }

    pub fn is_protected_service(&self, service: &str) -> bool {
        self.protection
            .protected_services
            .iter()
            .any(|s| s.eq_ignore_ascii_case(service))
    }

    pub fn is_protected_path(&self, path: &Path) -> bool {
        let p = path.to_string_lossy();
        self.protection
            .protected_paths
            .iter()
            .any(|prefix| p.starts_with(prefix))
    }
}

pub fn default_policy_path() -> Result<PathBuf, String> {
    dirs::config_dir()
        .map(|d| d.join(POLICY_DIR_NAME).join(POLICY_FILE_NAME))
        .ok_or_else(|| "OS config directory is unavailable; pass --policy".into())
}

pub fn load_policy_contract(explicit: Option<&Path>) -> Result<(PolicyContract, Option<PathBuf>), String> {
    let (path, required) = match explicit {
        Some(p) => (p.to_path_buf(), true),
        None => (default_policy_path()?, false),
    };
    if !path.exists() {
        if required {
            return Err(format!("policy contract not found: {}", path.display()));
        }
        return Ok((PolicyContract::default(), None));
    }
    let raw = fs::read_to_string(&path)
        .map_err(|e| format!("failed reading policy {}: {e}", path.display()))?;
    let contract: PolicyContract = toml::from_str(&raw)
        .map_err(|e| format!("invalid policy TOML {}: {e}", path.display()))?;
    contract.validate()?;
    Ok((contract, Some(path)))
}

pub fn write_default_policy(path: &Path) -> Result<(), String> {
    if path.exists() {
        return Err(format!(
            "refusing to overwrite existing policy contract: {}",
            path.display()
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed creating dir {}: {e}", parent.display()))?;
    }
    let body = toml::to_string_pretty(&PolicyContract::default())
        .map_err(|e| format!("failed serializing default policy: {e}"))?;
    fs::write(path, body).map_err(|e| format!("failed writing policy {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_is_fail_safe_observe_only() {
        let p = PolicyContract::default();
        assert!(!p.enabled);
        assert_eq!(p.mode_label(), "observe_only");
        assert!(!p.ai_actions.delete_files);
        assert!(p.validate().is_ok());
    }

    #[test]
    fn rejects_delete_files_true() {
        let mut p = PolicyContract::default();
        p.ai_actions.delete_files = true;
        assert!(p.validate().is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let raw = "schema_version = 1\nenabled = false\nbogus = true\n";
        assert!(toml::from_str::<PolicyContract>(raw).is_err());
    }

    #[test]
    fn missing_default_path_falls_back_explicit_errors() {
        let tmp = tempfile::tempdir().unwrap();
        let missing = tmp.path().join("nope.toml");
        assert!(load_policy_contract(Some(&missing)).is_err());
    }
}
