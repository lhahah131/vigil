use std::io::{self, Write};

use crate::agents::llm_client::{
    LlmChatResult, chat_with_model, fetch_openrouter_free_models, ping_model,
};
use crate::core::config::{AgentRoutingMode, AppConfig, ModelConfig};

use super::tui::log_agent_event;

pub(crate) fn resolve_role_models(config: &AppConfig) -> Option<(&ModelConfig, &ModelConfig)> {
    let mgr = config
        .orchestrator
        .models
        .iter()
        .find(|model| {
            model.enabled
                && config
                    .orchestrator
                    .manager_model
                    .as_deref()
                    .is_some_and(|name| model.name == name)
        })
        .or_else(|| {
            config
                .orchestrator
                .models
                .iter()
                .find(|model| model.enabled)
        })?;
    let sur = config
        .orchestrator
        .surgeon_model
        .as_deref()
        .and_then(|name| {
            config
                .orchestrator
                .models
                .iter()
                .find(|model| model.enabled && model.name == name)
        })
        .unwrap_or(mgr);
    Some((mgr, sur))
}

pub(crate) fn role_surgeon_models(
    config: &AppConfig,
    fallback: &ModelConfig,
) -> Vec<(&'static str, ModelConfig)> {
    let enabled_models = config
        .orchestrator
        .models
        .iter()
        .filter(|model| model.enabled);
    if config.orchestrator.routing_mode == AgentRoutingMode::Auto {
        return enabled_models
            .map(|model| ("surgeons", model.clone()))
            .collect();
    }

    [
        (
            "log_surgeon",
            config.orchestrator.log_surgeon_model.as_deref(),
        ),
        (
            "code_surgeon",
            config.orchestrator.code_surgeon_model.as_deref(),
        ),
        (
            "os_surgeon",
            config.orchestrator.os_surgeon_model.as_deref(),
        ),
    ]
    .into_iter()
    .map(|(role, name)| {
        let model = name
            .and_then(|name| {
                config
                    .orchestrator
                    .models
                    .iter()
                    .find(|model| model.enabled && model.name == name)
            })
            .or_else(|| {
                config
                    .orchestrator
                    .surgeon_model
                    .as_deref()
                    .and_then(|name| {
                        config
                            .orchestrator
                            .models
                            .iter()
                            .find(|model| model.enabled && model.name == name)
                    })
            })
            .unwrap_or(fallback);
        (role, model.clone())
    })
    .collect()
}

pub(crate) fn pick_working_model<W: Write>(
    primary: &ModelConfig,
    all_models: &[ModelConfig],
    timeout: u64,
    out: &mut W,
) -> io::Result<Result<ModelConfig, String>> {
    if !primary.enabled {
        return Ok(Err(format!("{} is disabled", primary.name)));
    }
    match ping_model(primary, timeout.min(30)) {
        Ok(_) => Ok(Ok(primary.clone())),
        Err(first_err) => {
            log_agent_event(
                out,
                "fallback",
                &format!("'{}' unavailable, trying backup models...", primary.name),
            )?;
            let mut last_err = format!("{}: {first_err}", primary.name);
            for cand in all_models {
                if !cand.enabled || cand.name == primary.name {
                    continue;
                }
                match ping_model(cand, timeout.min(30)) {
                    Ok(_) => {
                        log_agent_event(out, "fallback", &format!("switched to '{}'", cand.name))?;
                        return Ok(Ok(cand.clone()));
                    }
                    Err(err) => {
                        last_err = format!("{}; {}: {err}", last_err, cand.name);
                    }
                }
            }
            Ok(Err(last_err))
        }
    }
}

fn is_openrouter_model(model: &ModelConfig) -> bool {
    model
        .endpoint
        .as_deref()
        .map(|ep| ep.to_ascii_lowercase().contains("openrouter.ai"))
        .unwrap_or(false)
}

pub(crate) fn chat_with_fallback<W: Write>(
    primary: &ModelConfig,
    all_models: &[ModelConfig],
    system_prompt: &str,
    user_prompt: &str,
    timeout: u64,
    out: &mut W,
) -> io::Result<Result<(ModelConfig, LlmChatResult), String>> {
    if !primary.enabled {
        return Ok(Err(format!("{} is disabled", primary.name)));
    }
    let primary_timeout = timeout.min(60);
    let fallback_timeout = timeout.min(30);
    match chat_with_model(primary, system_prompt, user_prompt, primary_timeout) {
        Ok(res) => Ok(Ok((primary.clone(), res))),
        Err(first_err) => {
            log_agent_event(
                out,
                "fallback",
                &format!("'{}' failed, trying backup models...", primary.name),
            )?;
            let mut last_err = format!("{}: {first_err}", primary.name);
            let mut openrouter_rotated = false;
            let mut tried_openrouter_ids = Vec::new();
            if is_openrouter_model(primary) {
                tried_openrouter_ids.push(primary.model.clone());
                if let Some((used, res)) = try_openrouter_free_rotation(
                    primary,
                    &mut tried_openrouter_ids,
                    system_prompt,
                    user_prompt,
                    fallback_timeout,
                    out,
                )? {
                    return Ok(Ok((used, res)));
                }
                openrouter_rotated = true;
            }

            for cand in all_models {
                if !cand.enabled || cand.name == primary.name {
                    continue;
                }
                match chat_with_model(cand, system_prompt, user_prompt, fallback_timeout) {
                    Ok(res) => {
                        log_agent_event(out, "fallback", &format!("switched to '{}'", cand.name))?;
                        return Ok(Ok((cand.clone(), res)));
                    }
                    Err(err) => {
                        last_err = format!("{}; {}: {err}", last_err, cand.name);
                        if is_openrouter_model(cand) && !openrouter_rotated {
                            tried_openrouter_ids.push(cand.model.clone());
                            if let Some((used, res)) = try_openrouter_free_rotation(
                                cand,
                                &mut tried_openrouter_ids,
                                system_prompt,
                                user_prompt,
                                fallback_timeout,
                                out,
                            )? {
                                return Ok(Ok((used, res)));
                            }
                            openrouter_rotated = true;
                        }
                    }
                }
            }
            Ok(Err(last_err))
        }
    }
}

fn try_openrouter_free_rotation<W: Write>(
    base: &ModelConfig,
    tried_ids: &mut Vec<String>,
    system_prompt: &str,
    user_prompt: &str,
    per_model_timeout: u64,
    out: &mut W,
) -> io::Result<Option<(ModelConfig, LlmChatResult)>> {
    let Ok(free_list) = fetch_openrouter_free_models(15) else {
        return Ok(None);
    };
    for model_id in free_list {
        if tried_ids.contains(&model_id) {
            continue;
        }
        tried_ids.push(model_id.clone());
        let mut alt = base.clone();
        alt.model = model_id.clone();
        alt.name = format!("{} ({})", base.name, model_id);
        if let Ok(res) = chat_with_model(&alt, system_prompt, user_prompt, per_model_timeout) {
            log_agent_event(out, "fallback", &format!("auto-rotated to '{model_id}'"))?;
            return Ok(Some((alt, res)));
        }
    }
    Ok(None)
}
