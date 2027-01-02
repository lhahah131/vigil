use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const SYSTEMD_SERVICE_NAME: &str = "svir-watch.service";
pub const SYSTEMD_UNIT_PATH: &str = "/etc/systemd/system/svir-watch.service";

/// Renders a hardened systemd unit file for 24/7 `svir watch start` operation.
pub fn render_systemd_unit(bin_path: &Path, enable_ai: bool, device_id: &str) -> String {
    let safe_id: String = device_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        .collect();
    let id = if safe_id.is_empty() {
        "local-sensor"
    } else {
        safe_id.as_str()
    };
    let ai_flag = if enable_ai { " --ai" } else { "" };
    format!(
        "[Unit]\n\
         Description=SVIR 24/7 Watch Daemon ({id})\n\
         After=network-online.target\n\
         Wants=network-online.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         ExecStart={bin} watch --device-id {id} start{ai_flag}\n\
         Restart=always\n\
         RestartSec=5\n\
         NoNewPrivileges=true\n\
         StandardOutput=journal\n\
         StandardError=journal\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        bin = bin_path.display()
    )
}

fn run_systemctl(args: &[&str]) -> Result<(), String> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .map_err(|e| format!("failed invoking systemctl {}: {e}", args.join(" ")))?;
    if out.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        Err(format!("systemctl {} failed: {stderr}", args.join(" ")))
    }
}

pub fn resolve_binary_path(explicit: Option<PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p;
    }
    std::env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/local/bin/svir"))
}

pub fn install_systemd_service(
    bin_path: Option<PathBuf>,
    enable_ai: bool,
    device_id: &str,
    dry_run: bool,
) -> Result<serde_json::Value, String> {
    let resolved_bin = resolve_binary_path(bin_path);
    let unit_text = render_systemd_unit(&resolved_bin, enable_ai, device_id);
    if dry_run {
        return Ok(serde_json::json!({
            "status": "dry_run",
            "service": SYSTEMD_SERVICE_NAME,
            "unit_path": SYSTEMD_UNIT_PATH,
            "ai_enabled": enable_ai,
            "unit_content": unit_text,
        }));
    }
    fs::write(SYSTEMD_UNIT_PATH, &unit_text).map_err(|e| {
        format!("failed writing {SYSTEMD_UNIT_PATH} (run with sudo/root on Linux): {e}")
    })?;
    run_systemctl(&["daemon-reload"])?;
    run_systemctl(&["enable", "--now", SYSTEMD_SERVICE_NAME])?;
    Ok(serde_json::json!({
        "status": "installed_and_started",
        "service": SYSTEMD_SERVICE_NAME,
        "unit_path": SYSTEMD_UNIT_PATH,
        "bin_path": resolved_bin.display().to_string(),
        "ai_enabled": enable_ai,
        "logs_hint": format!("journalctl -u {SYSTEMD_SERVICE_NAME} -f"),
    }))
}

pub fn uninstall_systemd_service() -> Result<serde_json::Value, String> {
    let _ = run_systemctl(&["disable", "--now", SYSTEMD_SERVICE_NAME]);
    let removed = if Path::new(SYSTEMD_UNIT_PATH).exists() {
        fs::remove_file(SYSTEMD_UNIT_PATH).map_err(|e| {
            format!("failed removing {SYSTEMD_UNIT_PATH} (run with sudo/root on Linux): {e}")
        })?;
        true
    } else {
        false
    };
    let _ = run_systemctl(&["daemon-reload"]);
    Ok(serde_json::json!({
        "status": "uninstalled",
        "service": SYSTEMD_SERVICE_NAME,
        "unit_removed": removed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_systemd_unit_for_sensor_and_ai_modes() {
        let bin = Path::new("/usr/local/bin/svir");
        let d1 = render_systemd_unit(bin, false, "vps-prod-01");
        assert!(d1.contains("ExecStart=/usr/local/bin/svir watch --device-id vps-prod-01 start\n"));
        assert!(d1.contains("Restart=always"));
        assert!(d1.contains("NoNewPrivileges=true"));

        let d2 = render_systemd_unit(bin, true, "office-ai-01");
        assert!(d2.contains("ExecStart=/usr/local/bin/svir watch --device-id office-ai-01 start --ai\n"));
    }
}
