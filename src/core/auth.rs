use std::collections::BTreeMap;
use std::collections::hash_map::RandomState;
use std::error::Error;
use std::fmt;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tempfile::NamedTempFile;

use crate::tools::capability::CapabilitiesReport;

const CONFIG_DIRECTORY_NAME: &str = "vps-forensic-mcp";
const AUTH_FILE_NAME: &str = "auth.json";
const OPENROUTER_AUTH_BASE: &str = "https://openrouter.ai/auth";
const OPENROUTER_EXCHANGE_URL: &str = "https://openrouter.ai/api/v1/auth/keys";
pub const OPENROUTER_API_ENDPOINT: &str = "https://openrouter.ai/api/v1";

pub const PROVIDER_TOS_WARNING: &str = "[!] Peringatan ToS: Periksa ketentuan masing-masing provider. \
Beberapa layanan (mis. Google Gemini/Antigravity, GitHub Copilot, ChatGPT Plus, Claude Pro) \
dapat menangguhkan atau membatalkan paket langganan secara otomatis (auto-unsubscribe) jika \
token akun dipakai di luar aplikasi resminya. Risiko ditanggung pengguna. \
Alternatif aman: gunakan OpenRouter OAuth, API Key resmi, Ollama lokal, atau mode MCP.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthProfile {
    pub provider: String,
    pub token: String,
    #[serde(default)]
    pub endpoint: Option<String>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub note: Option<String>,
}

impl AuthProfile {
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    pub fn masked_token(&self) -> String {
        let len = self.token.chars().count();
        if len <= 8 {
            return "<REDACTED>".to_string();
        }
        let prefix: String = self.token.chars().take(4).collect();
        let suffix: String = self.token.chars().skip(len - 4).collect();
        format!("{prefix}...{suffix}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct AuthStore {
    #[serde(default)]
    pub profiles: BTreeMap<String, AuthProfile>,
}

#[derive(Debug)]
pub enum AuthError {
    Io(io::Error),
    Parse(serde_json::Error),
    ConfigDirectoryUnavailable,
    HttpClientUnavailable(String),
    OAuthFailed(String),
    Timeout(String),
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "auth store I/O error: {err}"),
            Self::Parse(err) => write!(f, "invalid auth.json: {err}"),
            Self::ConfigDirectoryUnavailable => {
                write!(f, "the operating system config directory is unavailable")
            }
            Self::HttpClientUnavailable(msg) => write!(f, "HTTP client unavailable: {msg}"),
            Self::OAuthFailed(msg) => write!(f, "OAuth login failed: {msg}"),
            Self::Timeout(msg) => write!(f, "OAuth login timed out: {msg}"),
        }
    }
}

impl Error for AuthError {}

impl From<io::Error> for AuthError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

pub fn default_auth_path() -> Option<PathBuf> {
    dirs::config_dir().map(|dir| dir.join(CONFIG_DIRECTORY_NAME).join(AUTH_FILE_NAME))
}

impl AuthStore {
    pub fn load_from(path: impl AsRef<Path>) -> Result<Self, AuthError> {
        let path = path.as_ref();
        match fs::read_to_string(path) {
            Ok(contents) => serde_json::from_str(&contents).map_err(AuthError::Parse),
            Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(AuthError::Io(err)),
        }
    }

    pub fn load_default() -> Result<Self, AuthError> {
        let path = default_auth_path().ok_or(AuthError::ConfigDirectoryUnavailable)?;
        Self::load_from(path)
    }

    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<(), AuthError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(AuthError::Io)?;
        }
        let json = serde_json::to_string_pretty(self).map_err(AuthError::Parse)?;
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let mut tmp = NamedTempFile::new_in(parent).map_err(AuthError::Io)?;
        tmp.write_all(json.as_bytes()).map_err(AuthError::Io)?;
        tmp.flush().map_err(AuthError::Io)?;
        restrict_file_permissions(tmp.path());
        tmp.persist(path).map_err(|err| AuthError::Io(err.error))?;
        restrict_file_permissions(path);
        Ok(())
    }

    pub fn save_default(&self) -> Result<PathBuf, AuthError> {
        let path = default_auth_path().ok_or(AuthError::ConfigDirectoryUnavailable)?;
        self.save_to(&path)?;
        Ok(path)
    }

    pub fn get(&self, name: &str) -> Option<&AuthProfile> {
        self.profiles.get(name)
    }

    pub fn set(&mut self, name: impl Into<String>, profile: AuthProfile) {
        self.profiles.insert(name.into(), profile);
    }

    pub fn remove(&mut self, name: &str) -> Option<AuthProfile> {
        self.profiles.remove(name)
    }

    pub fn resolve_token(&self, name: &str) -> Option<String> {
        let profile = self.profiles.get(name)?;
        if profile.is_expired(Utc::now()) || profile.token.trim().is_empty() {
            return None;
        }
        Some(profile.token.clone())
    }
}

pub fn is_risky_subscription_provider(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    [
        "gemini",
        "agy",
        "antigravity",
        "copilot",
        "github-copilot",
        "chatgpt",
        "openai-sub",
        "claude-sub",
        "claude-pro",
        "9router",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

#[cfg(unix)]
fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file_permissions(_path: &Path) {}

pub fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = ((b0 as u32) << 16) | ((b1 as u32) << 8) | (b2 as u32);
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        }
    }
    out
}

pub fn generate_pkce_pair() -> (String, String) {
    let mut bytes = [0u8; 32];
    for chunk in bytes.chunks_mut(8) {
        let mut hasher = RandomState::new().build_hasher();
        hasher.write_u64(Utc::now().timestamp_nanos_opt().unwrap_or_default() as u64);
        let val = hasher.finish().to_le_bytes();
        chunk.copy_from_slice(&val[..chunk.len()]);
    }
    let verifier = base64url_encode(&bytes);
    let challenge = base64url_encode(&Sha256::digest(verifier.as_bytes()));
    (verifier, challenge)
}

pub fn build_openrouter_auth_url(callback_url: &str, code_challenge: &str) -> String {
    format!(
        "{OPENROUTER_AUTH_BASE}?callback_url={}&code_challenge={}&code_challenge_method=S256",
        percent_encode_query(callback_url),
        percent_encode_query(code_challenge)
    )
}

fn percent_encode_query(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

pub fn parse_callback_code(http_request: &str) -> Option<String> {
    let first_line = http_request.lines().next()?;
    let target = first_line.split_whitespace().nth(1)?;
    let query = target.split_once('?')?.1;
    for pair in query.split('&') {
        if let Some((key, value)) = pair.split_once('=') {
            if key == "code" && !value.is_empty() {
                return Some(percent_decode_query(value));
            }
        }
    }
    None
}

fn percent_decode_query(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(if bytes[i] == b'+' { b' ' } else { bytes[i] });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn openrouter_pkce_login(timeout_secs: u64, out: &mut impl Write) -> Result<AuthProfile, AuthError> {
    let (verifier, challenge) = generate_pkce_pair();
    let listener = TcpListener::bind("127.0.0.1:0").map_err(AuthError::Io)?;
    listener.set_nonblocking(true).map_err(AuthError::Io)?;
    let port = listener.local_addr().map_err(AuthError::Io)?.port();
    let callback_url = format!("http://127.0.0.1:{port}/callback");
    let auth_url = build_openrouter_auth_url(&callback_url, &challenge);

    writeln!(out, "  Open this URL in your browser to authorize OpenRouter:")?;
    writeln!(out, "    \x1b[36m{auth_url}\x1b[0m")?;
    writeln!(out, "  Waiting up to {timeout_secs}s for local callback on {callback_url}...")?;
    let _ = out.flush();
    open_browser_best_effort(&auth_url);

    let code = wait_for_oauth_code(&listener, Duration::from_secs(timeout_secs.max(10)))?;
    let key = exchange_openrouter_code(&code, &verifier)?;
    Ok(AuthProfile {
        provider: "openrouter".to_string(),
        token: key,
        endpoint: Some(OPENROUTER_API_ENDPOINT.to_string()),
        created_at: Utc::now(),
        expires_at: None,
        note: Some("OpenRouter OAuth PKCE (user-scoped API key)".to_string()),
    })
}

fn wait_for_oauth_code(listener: &TcpListener, timeout: Duration) -> Result<String, AuthError> {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                if let Some(code) = handle_callback_stream(stream) {
                    return Ok(code);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(AuthError::Timeout(
                        "did not receive OAuth callback in time".to_string(),
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(err) => return Err(AuthError::Io(err)),
        }
    }
}

fn handle_callback_stream(mut stream: TcpStream) -> Option<String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 4096];
    let n = stream.read(&mut buf).ok()?;
    let request = String::from_utf8_lossy(&buf[..n]);
    let code = parse_callback_code(&request);
    let (status, body) = if code.is_some() {
        (
            "200 OK",
            "<html><body><h3>vigil authorization complete.</h3><p>You can close this tab and return to the terminal.</p></body></html>",
        )
    } else {
        (
            "400 Bad Request",
            "<html><body><h3>Missing authorization code.</h3></body></html>",
        )
    };
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
    code
}

fn exchange_openrouter_code(code: &str, code_verifier: &str) -> Result<String, AuthError> {
    if CapabilitiesReport::detect_optional("curl").executable_path().is_none() {
        return Err(AuthError::HttpClientUnavailable(
            "curl was not found in PATH".to_string(),
        ));
    }
    let payload = json!({
        "code": code,
        "code_verifier": code_verifier,
        "code_challenge_method": "S256"
    })
    .to_string();
    let mut child = Command::new("curl")
        .args([
            "-sS",
            "--fail-with-body",
            "--max-time",
            "20",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            OPENROUTER_EXCHANGE_URL,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| AuthError::HttpClientUnavailable(err.to_string()))?;

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    let output = child.wait_with_output().map_err(AuthError::Io)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(AuthError::OAuthFailed(format!(
            "exchange failed: {} {}",
            stderr.trim(),
            stdout.trim()
        )));
    }
    let parsed: Value = serde_json::from_slice(&output.stdout).map_err(AuthError::Parse)?;
    parsed["key"]
        .as_str()
        .map(str::to_string)
        .filter(|key| !key.trim().is_empty())
        .ok_or_else(|| AuthError::OAuthFailed("response did not include a 'key' field".to_string()))
}

fn open_browser_best_effort(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd")
            .args(["/C", "start", "", url])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open")
            .arg(url)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open")
            .arg(url)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auth_store_roundtrip_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("auth.json");
        let mut store = AuthStore::default();
        store.set(
            "openrouter",
            AuthProfile {
                provider: "openrouter".into(),
                token: "sk-or-v1-testtoken1234".into(),
                endpoint: Some(OPENROUTER_API_ENDPOINT.into()),
                created_at: Utc::now(),
                expires_at: None,
                note: Some("test".into()),
            },
        );
        store.set(
            "expired",
            AuthProfile {
                provider: "custom".into(),
                token: "sk-expired-token".into(),
                endpoint: None,
                created_at: Utc::now() - chrono::Duration::hours(2),
                expires_at: Some(Utc::now() - chrono::Duration::minutes(5)),
                note: None,
            },
        );
        store.save_to(&path).unwrap();

        let loaded = AuthStore::load_from(&path).unwrap();
        assert_eq!(loaded.resolve_token("openrouter").as_deref(), Some("sk-or-v1-testtoken1234"));
        assert_eq!(loaded.resolve_token("expired"), None);
        assert_eq!(loaded.get("openrouter").unwrap().masked_token(), "sk-o...1234");
    }

    #[test]
    fn pkce_pair_and_callback_code_parsing() {
        let (verifier, challenge) = generate_pkce_pair();
        assert!(verifier.len() >= 40);
        assert!(!challenge.contains('='));
        assert!(!challenge.contains('+'));
        assert!(!challenge.contains('/'));

        let req = "GET /callback?code=abc%2D123&state=xyz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
        assert_eq!(parse_callback_code(req).as_deref(), Some("abc-123"));
        assert_eq!(parse_callback_code("GET /callback HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn risky_subscription_provider_detection() {
        assert!(is_risky_subscription_provider("gemini"));
        assert!(is_risky_subscription_provider("agy"));
        assert!(is_risky_subscription_provider("github-copilot"));
        assert!(is_risky_subscription_provider("9router"));
        assert!(!is_risky_subscription_provider("openrouter"));
        assert!(!is_risky_subscription_provider("deepseek"));
    }
}
