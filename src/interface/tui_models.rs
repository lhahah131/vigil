use std::io::{self, Write};

use crate::agents::llm_client::fetch_openrouter_free_models;
use crate::core::config::{AppConfig, EffortLevel, ModelConfig};

use super::tui::ShellSession;
use super::ui_widgets::{ModelPanelState, select_menu, select_model_panel};

pub(super) fn handle_model_command<W: Write>(
    session: &mut ShellSession,
    name: Option<&str>,
    out: &mut W,
) -> io::Result<()> {
    match name {
        Some(name) => {
            if let Some(idx) = session
                .config
                .orchestrator
                .models
                .iter()
                .position(|m| m.name == name && m.enabled)
            {
                session.active_model_index = idx;
                session.orchestrator_enabled = false;
                session.config.orchestrator.manager_model = Some(name.to_string());
                save_config_quietly(&session.config);
                writeln!(out, "  \x1b[90m└\x1b[0m switched to '{name}' (single mode, saved)")?;
            } else {
                writeln!(
                    out,
                    "  \x1b[31m└ error:\x1b[0m enabled model '{name}' not found"
                )?;
            }
        }
        None => handle_model_panel(session, out)?,
    }
    Ok(())
}

fn handle_model_panel<W: Write>(session: &mut ShellSession, out: &mut W) -> io::Result<()> {
    let enabled_indices: Vec<usize> = session
        .config
        .orchestrator
        .models
        .iter()
        .enumerate()
        .filter_map(|(idx, model)| model.enabled.then_some(idx))
        .collect();
    if enabled_indices.is_empty() {
        writeln!(
            out,
            "  \x1b[33m└ no enabled models:\x1b[0m run /models to enable one"
        )?;
        return Ok(());
    }
    let names: Vec<String> = enabled_indices
        .iter()
        .map(|&idx| session.config.orchestrator.models[idx].name.clone())
        .collect();
    let resolve = |name: Option<&str>, fallback: usize| {
        name.and_then(|name| names.iter().position(|model| model == name))
            .unwrap_or(fallback)
    };
    let manager_idx = resolve(
        session.config.orchestrator.manager_model.as_deref(),
        enabled_indices
            .iter()
            .position(|&idx| idx == session.active_model_index)
            .unwrap_or(0),
    );
    let legacy_surgeon_idx = resolve(
        session.config.orchestrator.surgeon_model.as_deref(),
        manager_idx,
    );
    let initial = ModelPanelState {
        active_idx: manager_idx,
        manager_idx,
        log_surgeon_idx: resolve(
            session.config.orchestrator.log_surgeon_model.as_deref(),
            legacy_surgeon_idx,
        ),
        code_surgeon_idx: resolve(
            session.config.orchestrator.code_surgeon_model.as_deref(),
            legacy_surgeon_idx,
        ),
        os_surgeon_idx: resolve(
            session.config.orchestrator.os_surgeon_model.as_deref(),
            legacy_surgeon_idx,
        ),
        model_efforts: enabled_indices
            .iter()
            .map(|&idx| {
                session.config.orchestrator.models[idx]
                    .effort
                    .unwrap_or(EffortLevel::Medium)
            })
            .collect(),
        routing_mode: session.config.orchestrator.routing_mode,
        orchestrator_mode: session.orchestrator_enabled,
    };

    if let Some(updated) = select_model_panel(&names, initial, out)? {
        for (visible_idx, &config_idx) in enabled_indices.iter().enumerate() {
            session.config.orchestrator.models[config_idx].effort =
                Some(updated.model_efforts[visible_idx]);
        }
        let manager_config_idx = enabled_indices[updated.manager_idx];
        let log_config_idx = enabled_indices[updated.log_surgeon_idx];
        let code_config_idx = enabled_indices[updated.code_surgeon_idx];
        let os_config_idx = enabled_indices[updated.os_surgeon_idx];
        session.active_model_index = manager_config_idx;
        session.config.orchestrator.routing_mode = updated.routing_mode;
        session.config.orchestrator.manager_model = Some(
            session.config.orchestrator.models[manager_config_idx]
                .name
                .clone(),
        );
        session.config.orchestrator.log_surgeon_model = Some(
            session.config.orchestrator.models[log_config_idx]
                .name
                .clone(),
        );
        session.config.orchestrator.code_surgeon_model = Some(
            session.config.orchestrator.models[code_config_idx]
                .name
                .clone(),
        );
        session.config.orchestrator.os_surgeon_model = Some(
            session.config.orchestrator.models[os_config_idx]
                .name
                .clone(),
        );
        session.config.orchestrator.surgeon_model = Some(
            session.config.orchestrator.models[log_config_idx]
                .name
                .clone(),
        );
        session.orchestrator_enabled = updated.orchestrator_mode;
        save_config_quietly(&session.config);
        writeln!(
            out,
            "  \x1b[90m└\x1b[0m model config saved (manager={}, LOG={}, CODE={}, OS={}, routing={:?})",
            names[updated.manager_idx],
            names[updated.log_surgeon_idx],
            names[updated.code_surgeon_idx],
            names[updated.os_surgeon_idx],
            updated.routing_mode,
        )?;
    }
    Ok(())
}

pub(super) fn handle_model_activation<W: Write>(
    session: &mut ShellSession,
    out: &mut W,
) -> io::Result<()> {
    let names: Vec<String> = session
        .config
        .orchestrator
        .models
        .iter()
        .map(|model| model.name.clone())
        .collect();
    if names.is_empty() {
        writeln!(
            out,
            "  \x1b[33m└ no models configured:\x1b[0m run /add-model first"
        )?;
        return Ok(());
    }

    let initial: Vec<bool> = session
        .config
        .orchestrator
        .models
        .iter()
        .map(|model| model.enabled)
        .collect();
    if let Some(enabled) = super::ui_widgets::select_model_activation(&names, &initial, out)? {
        if !enabled.iter().any(|is_enabled| *is_enabled) {
            writeln!(out, "  \x1b[31m└ error:\x1b[0m enable at least one model")?;
            return Ok(());
        }
        for (model, is_enabled) in session.config.orchestrator.models.iter_mut().zip(enabled) {
            model.enabled = is_enabled;
        }
        let fallback_model = session
            .config
            .orchestrator
            .models
            .iter()
            .find(|model| model.enabled)
            .map(|model| model.name.clone());
        let Some(fallback_model) = fallback_model else {
            writeln!(out, "  \x1b[31m└ error:\x1b[0m enable at least one model")?;
            return Ok(());
        };
        let models = &session.config.orchestrator.models;
        for assignment in [
            &mut session.config.orchestrator.manager_model,
            &mut session.config.orchestrator.surgeon_model,
            &mut session.config.orchestrator.log_surgeon_model,
            &mut session.config.orchestrator.code_surgeon_model,
            &mut session.config.orchestrator.os_surgeon_model,
        ] {
            if assignment.as_ref().is_some_and(|name| {
                !models
                    .iter()
                    .any(|model| model.enabled && model.name == *name)
            }) {
                *assignment = Some(fallback_model.clone());
            }
        }
        if !session
            .config
            .orchestrator
            .models
            .get(session.active_model_index)
            .is_some_and(|model| model.enabled)
        {
            session.active_model_index = session
                .config
                .orchestrator
                .models
                .iter()
                .position(|model| model.enabled)
                .unwrap_or(0);
        }
        save_config_quietly(&session.config);
        writeln!(out, "  \x1b[90m└\x1b[0m model activation saved")?;
    }
    Ok(())
}

fn save_config_quietly(config: &AppConfig) {
    if let Some(cfg_dir) = dirs::config_dir().map(|p| p.join("vps-forensic-mcp")) {
        let _ = std::fs::create_dir_all(&cfg_dir);
        if let Ok(toml_str) = toml::to_string_pretty(config) {
            let _ = std::fs::write(cfg_dir.join("config.toml"), toml_str);
        }
    }
}

pub(super) fn default_config_path_display() -> String {
    dirs::config_dir()
        .map(|p| p.join("vps-forensic-mcp").join("config.toml"))
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "~/.config/vps-forensic-mcp/config.toml".to_string())
}

fn prompt_field_default<W: Write>(
    out: &mut W,
    label: &str,
    default: Option<&str>,
) -> io::Result<String> {
    match default {
        Some(def) => write!(out, "  \x1b[36m{label}\x1b[0m \x1b[90m[{def}]\x1b[0m: ")?,
        None => write!(out, "  \x1b[36m{label}\x1b[0m: ")?,
    }
    out.flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim();
    if trimmed.is_empty() {
        Ok(default.unwrap_or("").to_string())
    } else {
        Ok(trimmed.to_string())
    }
}

pub(super) fn handle_free_models<W: Write>(
    session: &mut ShellSession,
    out: &mut W,
) -> io::Result<()> {
    let timeout = session.config.sandbox.subprocess_timeout_secs;
    writeln!(
        out,
        "  \x1b[90mfetching live free models from OpenRouter...\x1b[0m"
    )?;
    let models = match fetch_openrouter_free_models(timeout) {
        Ok(list) => list,
        Err(err) => {
            writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?;
            return Ok(());
        }
    };
    let refs: Vec<&str> = models.iter().map(String::as_str).collect();
    let Some(idx) = select_menu("Select Free OpenRouter Model", &refs, out)? else {
        writeln!(out, "  \x1b[33m└ cancelled\x1b[0m")?;
        return Ok(());
    };
    let chosen = models[idx].clone();

    let openrouter_idx = session.config.orchestrator.models.iter().position(|m| {
        m.endpoint
            .as_deref()
            .map(|ep| ep.to_ascii_lowercase().contains("openrouter.ai"))
            .unwrap_or(false)
    });

    if let Some(or_idx) = openrouter_idx {
        let entry = &mut session.config.orchestrator.models[or_idx];
        entry.model = chosen.clone();
        entry.enabled = true;
        let entry_name = entry.name.clone();
        session.active_model_index = or_idx;
        save_config_quietly(&session.config);
        writeln!(
            out,
            "  \x1b[90m└\x1b[0m updated OpenRouter entry '{entry_name}' to \x1b[36m{chosen}\x1b[0m (other providers untouched)"
        )?;
    } else {
        let key_raw = prompt_field_default(
            out,
            "OpenRouter API key (or env var)",
            Some("OPENROUTER_API_KEY"),
        )?;
        let api_key_env = if key_raw.is_empty() {
            None
        } else {
            Some(key_raw)
        };
        session.config.orchestrator.models.push(ModelConfig {
            name: "openrouter-free".to_string(),
            provider: crate::core::config::ModelProvider::Api,
            model: chosen.clone(),
            enabled: true,
            endpoint: Some("https://openrouter.ai/api/v1".to_string()),
            api_key_env,
            auth_profile: None,
            context_window: None,
            effort: Some(EffortLevel::Medium),
        });
        session.active_model_index = session.config.orchestrator.models.len() - 1;
        save_config_quietly(&session.config);
        writeln!(
            out,
            "  \x1b[90m└\x1b[0m saved 'openrouter-free' using \x1b[36m{chosen}\x1b[0m"
        )?;
    }
    Ok(())
}

pub(super) fn handle_add_model<W: Write>(
    session: &mut ShellSession,
    out: &mut W,
) -> io::Result<()> {
    writeln!(
        out,
        "  \x1b[90mRegister model (leave Alias empty to cancel)\x1b[0m"
    )?;
    let name = prompt_field_default(out, "Alias name (e.g. cloud-gpt)", None)?;
    if name.is_empty() {
        writeln!(out, "  \x1b[33mcancelled\x1b[0m")?;
        return Ok(());
    }

    let (provider, is_openrouter_free) = match select_menu(
        "Select Provider",
        &[
            "openrouter-free (auto-detect free models)",
            "api (OpenAI-compatible)",
            "ollama (local)",
        ],
        out,
    )? {
        Some(0) => (crate::core::config::ModelProvider::Api, true),
        Some(1) => (crate::core::config::ModelProvider::Api, false),
        Some(2) => (crate::core::config::ModelProvider::Ollama, false),
        _ => {
            writeln!(out, "  \x1b[33m└ cancelled\x1b[0m")?;
            return Ok(());
        }
    };

    let (model, endpoint, api_key_env) = if is_openrouter_free {
        let timeout = session.config.sandbox.subprocess_timeout_secs;
        let chosen = match fetch_openrouter_free_models(timeout) {
            Ok(list) => {
                let refs: Vec<&str> = list.iter().map(String::as_str).collect();
                select_menu("Select Free OpenRouter Model", &refs, out)?
                    .map(|i| list[i].clone())
                    .unwrap_or_else(|| "openrouter/free".to_string())
            }
            Err(_) => "openrouter/free".to_string(),
        };
        let key_raw =
            prompt_field_default(out, "API key (or env var name)", Some("OPENROUTER_API_KEY"))?;
        let key = if key_raw.is_empty() {
            None
        } else {
            Some(key_raw)
        };
        (
            chosen,
            Some("https://openrouter.ai/api/v1".to_string()),
            key,
        )
    } else {
        let (default_model, default_ep, default_key) = match provider {
            crate::core::config::ModelProvider::Api => (
                "gpt-4o-mini",
                "https://api.openai.com",
                Some("OPENAI_API_KEY"),
            ),
            crate::core::config::ModelProvider::Ollama => {
                ("llama3", "http://127.0.0.1:11434", None)
            }
        };
        let model = prompt_field_default(out, "Model ID", Some(default_model))?;
        let ep_raw = prompt_field_default(out, "Endpoint URL", Some(default_ep))?;
        let endpoint = if ep_raw.is_empty() {
            None
        } else {
            Some(ep_raw)
        };
        let api_key_env = match default_key {
            Some(def) => {
                let key_raw = prompt_field_default(out, "API key (or env var name)", Some(def))?;
                if key_raw.is_empty() {
                    None
                } else {
                    Some(key_raw)
                }
            }
            None => None,
        };
        (model, endpoint, api_key_env)
    };

    let context_window = loop {
        let ctx_raw = prompt_field_default(out, "Context window (optional)", None)?;
        if ctx_raw.is_empty() {
            break None;
        }
        match ctx_raw.parse::<u64>() {
            Ok(v) if v > 0 => break Some(v),
            _ => writeln!(
                out,
                "  \x1b[33menter a positive number or leave empty\x1b[0m"
            )?,
        }
    };

    session.config.orchestrator.models.push(ModelConfig {
        name: name.clone(),
        provider,
        model,
        enabled: true,
        endpoint,
        api_key_env,
        auth_profile: None,
        context_window,
        effort: Some(EffortLevel::Medium),
    });
    session.active_model_index = session.config.orchestrator.models.len() - 1;

    if let Some(cfg_dir) = dirs::config_dir().map(|p| p.join("vps-forensic-mcp")) {
        let _ = std::fs::create_dir_all(&cfg_dir);
        let cfg_path = cfg_dir.join("config.toml");
        if let Ok(toml_str) = toml::to_string_pretty(&session.config) {
            if std::fs::write(&cfg_path, toml_str).is_ok() {
                writeln!(out, "  saved model '{name}' to {}", cfg_path.display())?;
                return Ok(());
            }
        }
    }
    writeln!(out, "  registered model '{name}' for this session")?;
    Ok(())
}
