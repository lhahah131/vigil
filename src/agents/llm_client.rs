use std::env;
use std::error::Error;
use std::fmt;
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);

pub fn request_cancel() {
    CANCEL_REQUESTED.store(true, Ordering::Relaxed);
}

pub fn reset_cancel() {
    CANCEL_REQUESTED.store(false, Ordering::Relaxed);
}

pub fn is_cancelled() -> bool {
    CANCEL_REQUESTED.load(Ordering::Relaxed)
}

use serde::Serialize;
use serde_json::{Value, json};

use crate::core::case_state::{CaseState, Role};
use crate::core::config::{AppConfig, ModelConfig, ModelProvider};

use super::mesh::set_role_ack;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModelProbeResult {
    pub name: String,
    pub provider: ModelProvider,
    pub model: String,
    pub reachable: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeshReport {
    pub configured_models: usize,
    pub all_ok: bool,
    pub results: Vec<ModelProbeResult>,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LlmChatResult {
    pub reply: String,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

#[derive(Debug)]
pub enum LlmClientError {
    MissingApiKeyEnv(String),
    MissingEndpoint(String),
    HttpClientUnavailable(String),
    RequestFailed(String),
}

impl fmt::Display for LlmClientError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingApiKeyEnv(var) => {
                write!(formatter, "environment variable '{var}' is not set")
            }
            Self::MissingEndpoint(name) => {
                write!(formatter, "model '{name}' requires an endpoint URL")
            }
            Self::HttpClientUnavailable(msg) => write!(formatter, "HTTP client unavailable: {msg}"),
            Self::RequestFailed(msg) => write!(formatter, "LLM handshake request failed: {msg}"),
        }
    }
}

impl Error for LlmClientError {}

pub fn verify_model_mesh(config: &AppConfig, mut state: Option<&mut CaseState>) -> MeshReport {
    let models = &config.orchestrator.models;
    if models.is_empty() {
        return MeshReport {
            configured_models: 0,
            all_ok: false,
            results: Vec::new(),
            note: "no models configured under [[orchestrator.models]] in config.toml".to_string(),
        };
    }

    let timeout = config.sandbox.subprocess_timeout_secs.min(30);
    let mut results = Vec::with_capacity(models.len());
    let mut all_ok = true;

    for model in models {
        let probe = match ping_model(model, timeout) {
            Ok(detail) => ModelProbeResult {
                name: model.name.clone(),
                provider: model.provider,
                model: model.model.clone(),
                reachable: true,
                detail,
            },
            Err(err) => {
                all_ok = false;
                ModelProbeResult {
                    name: model.name.clone(),
                    provider: model.provider,
                    model: model.model.clone(),
                    reachable: false,
                    detail: err.to_string(),
                }
            }
        };
        results.push(probe);
    }

    if all_ok && let Some(case_state) = state.as_deref_mut() {
        for role in [
            Role::Manager,
            Role::LogSurgeon,
            Role::CodeSurgeon,
            Role::OsSurgeon,
        ] {
            set_role_ack(case_state, role, true);
        }
    }

    let note = if all_ok {
        "all configured models responded to handshake".to_string()
    } else {
        "one or more configured models failed handshake".to_string()
    };

    MeshReport {
        configured_models: models.len(),
        all_ok,
        results,
        note,
    }
}

fn resolve_api_key(model: &ModelConfig) -> Result<Option<String>, LlmClientError> {
    let Some(raw) = model
        .api_key_env
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };
    if let Ok(val) = env::var(raw) {
        return Ok(Some(val));
    }
    if looks_like_raw_api_key(raw) {
        return Ok(Some(raw.to_string()));
    }
    Err(LlmClientError::MissingApiKeyEnv(raw.to_string()))
}

fn looks_like_raw_api_key(value: &str) -> bool {
    value.starts_with("sk-")
        || value.starts_with("AIza")
        || value.starts_with("gsk_")
        || value.starts_with("xai-")
        || value.starts_with("Bearer ")
        || (value.len() >= 24
            && !value
                .chars()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
}

fn api_chat_url(base: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.ends_with("/chat/completions") {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{trimmed}/chat/completions")
    } else {
        format!("{trimmed}/v1/chat/completions")
    }
}

pub fn ping_model(model: &ModelConfig, timeout_secs: u64) -> Result<String, LlmClientError> {
    let api_key = resolve_api_key(model)?;

    let (url, payload) = match model.provider {
        ModelProvider::Ollama => {
            let base = model
                .endpoint
                .as_deref()
                .unwrap_or("http://127.0.0.1:11434")
                .trim_end_matches('/');
            let url = format!("{base}/api/chat");
            let body = json!({
                "model": model.model,
                "messages": [{ "role": "user", "content": "Reply with OK" }],
                "stream": false
            });
            (url, body.to_string())
        }
        ModelProvider::Api => {
            let base = model
                .endpoint
                .as_deref()
                .ok_or_else(|| LlmClientError::MissingEndpoint(model.name.clone()))?
                .trim_end_matches('/');
            let url = api_chat_url(base);
            let body = json!({
                "model": model.model,
                "messages": [{ "role": "user", "content": "Reply with OK" }],
                "max_tokens": 8
            });
            (url, body.to_string())
        }
    };

    post_json_via_curl(&url, &payload, api_key.as_deref(), timeout_secs)?;
    Ok("ok".to_string())
}

pub fn chat_with_model(
    model: &ModelConfig,
    system_prompt: &str,
    user_prompt: &str,
    timeout_secs: u64,
) -> Result<LlmChatResult, LlmClientError> {
    let api_key = resolve_api_key(model)?;

    let (url, payload) = match model.provider {
        ModelProvider::Ollama => {
            let base = model
                .endpoint
                .as_deref()
                .unwrap_or("http://127.0.0.1:11434")
                .trim_end_matches('/');
            let url = format!("{base}/api/chat");
            let body = json!({
                "model": model.model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ],
                "stream": false
            });
            (url, body.to_string())
        }
        ModelProvider::Api => {
            let base = model
                .endpoint
                .as_deref()
                .ok_or_else(|| LlmClientError::MissingEndpoint(model.name.clone()))?
                .trim_end_matches('/');
            let url = api_chat_url(base);
            let body = json!({
                "model": model.model,
                "messages": [
                    { "role": "system", "content": system_prompt },
                    { "role": "user", "content": user_prompt }
                ]
            });
            (url, body.to_string())
        }
    };

    let raw = post_json_via_curl(&url, &payload, api_key.as_deref(), timeout_secs)?;
    parse_chat_response(
        model.provider,
        &raw,
        system_prompt.len() + user_prompt.len(),
    )
}

fn parse_chat_response(
    provider: ModelProvider,
    raw: &str,
    prompt_chars: usize,
) -> Result<LlmChatResult, LlmClientError> {
    let parsed: Value = serde_json::from_str(raw)
        .map_err(|err| LlmClientError::RequestFailed(format!("invalid JSON response: {err}")))?;

    let reply = match provider {
        ModelProvider::Ollama => parsed["message"]["content"]
            .as_str()
            .unwrap_or("")
            .to_string(),
        ModelProvider::Api => parsed["choices"][0]["message"]["content"]
            .as_str()
            .unwrap_or("")
            .to_string(),
    };

    let (prompt_tokens, completion_tokens) = match provider {
        ModelProvider::Ollama => (
            parsed["prompt_eval_count"].as_u64(),
            parsed["eval_count"].as_u64(),
        ),
        ModelProvider::Api => (
            parsed["usage"]["prompt_tokens"].as_u64(),
            parsed["usage"]["completion_tokens"].as_u64(),
        ),
    };

    let p_tok = prompt_tokens.unwrap_or((prompt_chars as u64).div_ceil(4));
    let c_tok = completion_tokens.unwrap_or((reply.len() as u64).div_ceil(4));
    let total_tokens = parsed["usage"]["total_tokens"]
        .as_u64()
        .unwrap_or(p_tok + c_tok);

    Ok(LlmChatResult {
        reply,
        prompt_tokens: p_tok,
        completion_tokens: c_tok,
        total_tokens,
    })
}

fn post_json_via_curl(
    url: &str,
    payload: &str,
    bearer_token: Option<&str>,
    timeout_secs: u64,
) -> Result<String, LlmClientError> {
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "--fail-with-body",
            "--max-time",
            &timeout_secs.to_string(),
            "-K",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| LlmClientError::HttpClientUnavailable(err.to_string()))?;

    if let Some(mut stdin) = child.stdin.take() {
        let mut cfg = format!(
            "url = \"{}\"\nrequest = \"POST\"\nheader = \"Content-Type: application/json\"\n",
            escape_curl_cfg(url)
        );
        if let Some(token) = bearer_token {
            cfg.push_str(&format!(
                "header = \"Authorization: Bearer {}\"\n",
                escape_curl_cfg(token)
            ));
        }
        cfg.push_str(&format!("data = \"{}\"\n", escape_curl_cfg(payload)));
        stdin
            .write_all(cfg.as_bytes())
            .map_err(|err| LlmClientError::RequestFailed(err.to_string()))?;
    }

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let status = loop {
        if is_cancelled() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(LlmClientError::RequestFailed(
                "cancelled by operator".to_string(),
            ));
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => std::thread::sleep(Duration::from_millis(60)),
            Err(err) => return Err(LlmClientError::RequestFailed(err.to_string())),
        }
    };

    let stdout_bytes = out_handle.join().unwrap_or_default();
    let stderr_bytes = err_handle.join().unwrap_or_default();

    if !status.success() {
        let stderr = String::from_utf8_lossy(&stderr_bytes);
        let stdout = String::from_utf8_lossy(&stdout_bytes);
        return Err(LlmClientError::RequestFailed(format!(
            "{} {}",
            stderr.trim(),
            stdout.trim()
        )));
    }

    Ok(String::from_utf8_lossy(&stdout_bytes).into_owned())
}

fn escape_curl_cfg(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

pub fn fetch_openrouter_free_models(timeout_secs: u64) -> Result<Vec<String>, LlmClientError> {
    let output = Command::new("curl")
        .args([
            "-sS",
            "--fail-with-body",
            "--max-time",
            &timeout_secs.min(20).to_string(),
            "https://openrouter.ai/api/v1/models",
        ])
        .output()
        .map_err(|err| LlmClientError::HttpClientUnavailable(err.to_string()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(LlmClientError::RequestFailed(stderr.trim().to_string()));
    }

    let parsed: Value = serde_json::from_slice(&output.stdout)
        .map_err(|err| LlmClientError::RequestFailed(format!("invalid models JSON: {err}")))?;

    let mut models: Vec<String> = parsed["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["id"].as_str())
        .filter(|id| id.ends_with(":free"))
        .map(str::to_string)
        .collect();
    models.sort();
    models.dedup();
    models.insert(0, "openrouter/free".to_string());
    Ok(models)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_models_returns_explicit_not_ok_report() {
        let config = AppConfig::default();
        let report = verify_model_mesh(&config, None);
        assert_eq!(report.configured_models, 0);
        assert!(!report.all_ok);
    }

    #[test]
    fn missing_api_key_env_fails_before_network_call() {
        let model = ModelConfig {
            name: "cloud".to_string(),
            provider: ModelProvider::Api,
            model: "gpt-4o-mini".to_string(),
            enabled: true,
            endpoint: Some("https://api.example.com".to_string()),
            api_key_env: Some("VPS_FORENSIC_NONEXISTENT_KEY_XYZ".to_string()),
            context_window: None,
            effort: None,
        };
        let err = ping_model(&model, 5).unwrap_err();
        assert!(matches!(err, LlmClientError::MissingApiKeyEnv(_)));
    }
}
