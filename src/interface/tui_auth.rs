use std::io::{self, Write};

use crate::core::auth::{
    AuthProfile, AuthStore, PROVIDER_TOS_WARNING, default_auth_path,
    is_risky_subscription_provider, openrouter_pkce_login,
};

fn prompt_line<W: Write>(label: &str, out: &mut W) -> io::Result<String> {
    write!(out, "{label}")?;
    out.flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_string())
}

pub(super) fn handle_login_command<W: Write>(target: Option<&str>, out: &mut W) -> io::Result<()> {
    writeln!(out, "  \x1b[33m{PROVIDER_TOS_WARNING}\x1b[0m")?;
    let provider = match target {
        Some(name) if !name.trim().is_empty() => name.trim().to_string(),
        _ => {
            writeln!(
                out,
                "  \x1b[33musage:\x1b[0m /login <openrouter|deepseek|qwen|glm|kimi|minimax|profile>"
            )?;
            return Ok(());
        }
    };

    if is_risky_subscription_provider(&provider) {
        let answer = prompt_line(
            &format!(
                "  \x1b[33m[!] '{provider}' mungkin menggunakan kebijakan langganan ketat (risiko suspend/auto-unsubscribe).\x1b[0m Lanjutkan dengan risiko sendiri? [y/N]: "
            ),
            out,
        )?;
        if !matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes") {
            writeln!(out, "  \x1b[90m└ cancelled\x1b[0m")?;
            return Ok(());
        }
    }

    if provider.eq_ignore_ascii_case("openrouter") {
        match openrouter_pkce_login(120, out) {
            Ok(profile) => {
                let mut store = AuthStore::load_default().unwrap_or_default();
                let masked = profile.masked_token();
                store.set("openrouter", profile);
                match store.save_default() {
                    Ok(path) => {
                        writeln!(
                            out,
                            "  \x1b[32m└ saved\x1b[0m auth profile 'openrouter' ({masked}) -> {}",
                            path.display()
                        )?;
                        writeln!(
                            out,
                            "  \x1b[90m  set auth_profile = \"openrouter\" in config.toml under [[orchestrator.models]]\x1b[0m"
                        )?;
                    }
                    Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
                }
            }
            Err(err) => writeln!(out, "  \x1b[31mlogin error:\x1b[0m {err}")?,
        }
        return Ok(());
    }

    let endpoint = prompt_line("  endpoint URL (optional, Enter to skip): ", out)?;
    let token = prompt_line("  API key / token to store locally in auth.json: ", out)?;
    if token.is_empty() {
        writeln!(out, "  \x1b[33m└ cancelled (empty token)\x1b[0m")?;
        return Ok(());
    }
    let profile = AuthProfile {
        provider: provider.clone(),
        token,
        endpoint: (!endpoint.is_empty()).then_some(endpoint),
        created_at: chrono::Utc::now(),
        expires_at: None,
        note: Some("manual local profile (user accepted provider ToS risk)".to_string()),
    };
    let masked = profile.masked_token();
    let mut store = AuthStore::load_default().unwrap_or_default();
    store.set(&provider, profile);
    match store.save_default() {
        Ok(path) => {
            writeln!(
                out,
                "  \x1b[32m└ saved\x1b[0m auth profile '{provider}' ({masked}) -> {}",
                path.display()
            )?;
            writeln!(
                out,
                "  \x1b[90m  set auth_profile = \"{provider}\" in config.toml under [[orchestrator.models]]\x1b[0m"
            )?;
        }
        Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
    }
    Ok(())
}

pub(super) fn handle_logout_command<W: Write>(target: Option<&str>, out: &mut W) -> io::Result<()> {
    let Some(name) = target.map(str::trim).filter(|s| !s.is_empty()) else {
        writeln!(out, "  \x1b[33musage:\x1b[0m /logout <profile>")?;
        return Ok(());
    };
    let mut store = match AuthStore::load_default() {
        Ok(store) => store,
        Err(err) => {
            writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?;
            return Ok(());
        }
    };
    if store.remove(name).is_none() {
        writeln!(out, "  \x1b[33m└ profile '{name}' not found\x1b[0m")?;
        return Ok(());
    }
    match store.save_default() {
        Ok(path) => writeln!(
            out,
            "  \x1b[32m└ removed\x1b[0m '{name}' from {}",
            path.display()
        )?,
        Err(err) => writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?,
    }
    Ok(())
}

pub(super) fn handle_auth_status_command<W: Write>(out: &mut W) -> io::Result<()> {
    writeln!(out, "  \x1b[33m{PROVIDER_TOS_WARNING}\x1b[0m")?;
    let path = default_auth_path()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| "unavailable".to_string());
    writeln!(out, "  auth store: {path}")?;
    let store = match AuthStore::load_default() {
        Ok(store) => store,
        Err(err) => {
            writeln!(out, "  \x1b[31merror:\x1b[0m {err}")?;
            return Ok(());
        }
    };
    if store.profiles.is_empty() {
        writeln!(
            out,
            "  (no saved profiles — run /login openrouter or /login <profile>)"
        )?;
        return Ok(());
    }
    let now = chrono::Utc::now();
    for (name, profile) in &store.profiles {
        let status = if profile.is_expired(now) {
            "expired"
        } else {
            "active"
        };
        let ep = profile.endpoint.as_deref().unwrap_or("default");
        writeln!(
            out,
            "    - {name} ({}) [{status}] token={} endpoint={ep}",
            profile.provider,
            profile.masked_token(),
        )?;
    }
    Ok(())
}
