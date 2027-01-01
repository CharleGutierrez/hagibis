//! OpenAI-Compatible Provider for Hagibis (hgb)
//!
//! Provides a production-grade HTTP client implementation for:
//! - OpenAI (`https://api.openai.com/v1/chat/completions`)
//! - DeepSeek (`https://api.deepseek.com/chat/completions`)
//! - OpenRouter (`https://openrouter.ai/api/v1/chat/completions`)
//! - Any custom OpenAI-compatible endpoint (vLLM, Ollama OpenAI compatibility, LiteLLM, Groq, etc.)
//!
//! Complies with the `HgbProvider` trait.

use crate::error::{HgbError, Result};
use crate::traits::HgbProvider;
use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::time::Duration;

/// Flavor of the OpenAI-compatible endpoint
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpenAiCompatibleFlavor {
    OpenAi,
    DeepSeek,
    OpenRouter,
    Xai,
    Mistral,
    Groq,
    NvidiaNim,
    Custom(String),
}

impl OpenAiCompatibleFlavor {
    pub fn default_endpoint(&self) -> &'static str {
        match self {
            Self::OpenAi => "https://api.openai.com/v1/chat/completions",
            Self::DeepSeek => "https://api.deepseek.com/chat/completions",
            Self::OpenRouter => "https://openrouter.ai/api/v1/chat/completions",
            Self::Xai => "https://api.x.ai/v1/chat/completions",
            Self::Mistral => "https://api.mistral.ai/v1/chat/completions",
            Self::Groq => "https://api.groq.com/openai/v1/chat/completions",
            Self::NvidiaNim => "https://integrate.api.nvidia.com/v1/chat/completions",
            Self::Custom(_) => "http://127.0.0.1:8000/v1/chat/completions",
        }
    }

    pub fn provider_name(&self) -> &str {
        match self {
            Self::OpenAi => "openai",
            Self::DeepSeek => "deepseek",
            Self::OpenRouter => "openrouter",
            Self::Xai => "xai",
            Self::Mistral => "mistral",
            Self::Groq => "groq",
            Self::NvidiaNim => "nvidia",
            Self::Custom(name) => name.as_str(),
        }
    }

    pub fn default_model(&self) -> &'static str {
        match self {
            Self::OpenAi => "gpt-4o",
            Self::DeepSeek => "deepseek-chat",
            Self::OpenRouter => "deepseek/deepseek-chat",
            Self::Xai => "grok-4.7",
            Self::Mistral => "mistral-large-latest",
            Self::Groq => "llama-3.3-70b-versatile",
            Self::NvidiaNim => "nvidia/nemotron-3-super-120b",
            Self::Custom(_) => "default",
        }
    }
}

/// A single message in a chat completion request
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
}

impl ChatMessage {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: content.into(),
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".to_string(),
            content: content.into(),
        }
    }

    pub fn system(content: impl Into<String>) -> Self {
        Self {
            role: "system".to_string(),
            content: content.into(),
        }
    }
}

#[derive(Serialize)]
struct ChatCompletionRequestBody<'a> {
    model: &'a str,
    messages: &'a [ChatMessage],
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    stream: bool,
}

#[derive(Deserialize, Debug)]
struct ChatCompletionResponseBody {
    #[serde(default)]
    choices: Vec<ChatCompletionChoice>,
    #[serde(default)]
    error: Option<ApiErrorPayload>,
}

#[derive(Deserialize, Debug)]
struct ChatCompletionChoice {
    #[serde(default)]
    message: Option<ChatCompletionMessageContent>,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Deserialize, Debug)]
struct ChatCompletionMessageContent {
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    content: Option<String>,
}

#[derive(Deserialize, Debug)]
struct ApiErrorPayload {
    #[serde(default)]
    message: Option<String>,
    #[serde(default)]
    r#type: Option<String>,
    #[serde(default)]
    code: Option<serde_json::Value>,
}

static SHARED_COMPAT_CLIENT: std::sync::OnceLock<reqwest::Client> = std::sync::OnceLock::new();
static PREWARMED_ORIGINS: std::sync::RwLock<Option<std::collections::HashMap<String, std::time::Instant>>> =
    std::sync::RwLock::new(None);

fn shared_compat_client() -> reqwest::Client {
    SHARED_COMPAT_CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(6))
                .read_timeout(Duration::from_secs(120))
                .pool_max_idle_per_host(4)
                .pool_idle_timeout(Duration::from_secs(90))
                .tcp_nodelay(true)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        })
        .clone()
}

/// Real HTTP client for OpenAI-compatible LLM endpoints
#[derive(Clone)]
pub struct OpenAiCompatibleProvider {
    flavor: OpenAiCompatibleFlavor,
    api_key: String,
    endpoint_url: String,
    provider_name: String,
    client: reqwest::Client,
}

impl OpenAiCompatibleProvider {
    /// Create a new provider with the specified flavor and API key using standard endpoint
    pub fn new(flavor: OpenAiCompatibleFlavor, api_key: impl Into<String>) -> Self {
        let endpoint = flavor.default_endpoint().to_string();
        let name = flavor.provider_name().to_string();
        Self::new_with_url(flavor, api_key, endpoint, name)
    }

    /// Create a new provider with an explicit endpoint URL and provider identifier
    pub fn new_with_url(
        flavor: OpenAiCompatibleFlavor,
        api_key: impl Into<String>,
        endpoint_url: impl Into<String>,
        provider_name: impl Into<String>,
    ) -> Self {
        Self {
            flavor,
            api_key: api_key.into(),
            endpoint_url: endpoint_url.into(),
            provider_name: provider_name.into(),
            client: shared_compat_client(),
        }
    }

    /// Construct provider configured for a specific flavor using an optional override env var (e.g. `OPENAI_BASE_URL`)
    fn from_flavor_with_base_env(
        flavor: OpenAiCompatibleFlavor,
        base_env: Option<&str>,
        api_key: impl Into<String>,
    ) -> Self {
        let endpoint = base_env
            .and_then(|var| std::env::var(var).ok())
            .map(|base| Self::normalize_chat_endpoint(&base))
            .unwrap_or_else(|| flavor.default_endpoint().to_string());
        let name = flavor.provider_name().to_string();
        Self::new_with_url(flavor, api_key, endpoint, name)
    }

    /// Construct provider configured for official OpenAI API
    pub fn openai(api_key: impl Into<String>) -> Self {
        Self::from_flavor_with_base_env(OpenAiCompatibleFlavor::OpenAi, Some("OPENAI_BASE_URL"), api_key)
    }

    /// Construct provider configured for DeepSeek API
    pub fn deepseek(api_key: impl Into<String>) -> Self {
        Self::from_flavor_with_base_env(OpenAiCompatibleFlavor::DeepSeek, Some("DEEPSEEK_BASE_URL"), api_key)
    }

    /// Construct provider configured for OpenRouter API
    pub fn openrouter(api_key: impl Into<String>) -> Self {
        Self::from_flavor_with_base_env(OpenAiCompatibleFlavor::OpenRouter, Some("OPENROUTER_BASE_URL"), api_key)
    }

    /// Construct provider configured for xAI Grok API
    pub fn xai(api_key: impl Into<String>) -> Self {
        Self::from_flavor_with_base_env(OpenAiCompatibleFlavor::Xai, Some("XAI_BASE_URL"), api_key)
    }

    /// Construct provider configured for Mistral AI API
    pub fn mistral(api_key: impl Into<String>) -> Self {
        Self::from_flavor_with_base_env(OpenAiCompatibleFlavor::Mistral, Some("MISTRAL_BASE_URL"), api_key)
    }

    /// Construct provider configured for Groq LPU API
    pub fn groq(api_key: impl Into<String>) -> Self {
        Self::from_flavor_with_base_env(OpenAiCompatibleFlavor::Groq, Some("GROQ_BASE_URL"), api_key)
    }

    /// Construct provider configured for NVIDIA NIM API
    pub fn nvidia(api_key: impl Into<String>) -> Self {
        Self::from_flavor_with_base_env(OpenAiCompatibleFlavor::NvidiaNim, Some("NVIDIA_BASE_URL"), api_key)
    }

    /// Construct provider configured for a custom endpoint
    pub fn custom(api_key: impl Into<String>, endpoint_url: impl Into<String>, name: impl Into<String>) -> Self {
        let n = name.into();
        Self::new_with_url(
            OpenAiCompatibleFlavor::Custom(n.clone()),
            api_key,
            endpoint_url,
            n,
        )
    }

    fn key_field_metadata(field: &str) -> (&'static str, &'static str) {
        match field {
            "openai_api_key" => ("openai_key", "OPENAI_API_KEY="),
            "deepseek_api_key" => ("deepseek_key", "DEEPSEEK_API_KEY="),
            "openrouter_api_key" => ("openrouter_key", "OPENROUTER_API_KEY="),
            "anthropic_api_key" => ("anthropic_key", "ANTHROPIC_API_KEY="),
            "xai_api_key" => ("xai_key", "XAI_API_KEY="),
            "mistral_api_key" => ("mistral_key", "MISTRAL_API_KEY="),
            "groq_api_key" => ("groq_key", "GROQ_API_KEY="),
            "nvidia_api_key" => ("nvidia_key", "NVIDIA_API_KEY="),
            "gemini_api_key" => ("gemini_key", "GEMINI_API_KEY="),
            "google_api_key" => ("google_key", "GOOGLE_API_KEY="),
            _ => ("", ""),
        }
    }

    /// Load an API key from persistent storage (`~/.hgb/credentials.json`, direct key file, or `.env`)
    pub fn load_stored_key(field: &str) -> Option<String> {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let hgb_dir = std::path::PathBuf::from(&home).join(".hgb");

        // 1. Check ~/.hgb/credentials.json (encrypted vault or legacy plaintext)
        let creds_file = hgb_dir.join("credentials.json");
        if creds_file.exists() {
            if let Ok(map) = crate::secret_vault::read_secret_json_map(&creds_file) {
                if let Some(key) = map.get(field).and_then(|k| k.as_str()) {
                    let trimmed = key.trim();
                    if !trimmed.is_empty() && !trimmed.starts_with("your_") {
                        return Some(trimmed.to_string());
                    }
                }
            }
        }

        let (direct_name, env_prefix) = Self::key_field_metadata(field);

        // 2. Check dedicated file e.g. ~/.hgb/openai_key or ~/.hgb/<field>.key
        let direct_file = if !direct_name.is_empty() {
            hgb_dir.join(direct_name)
        } else {
            hgb_dir.join(format!("{}.key", field))
        };
        if direct_file.exists() {
            if let Ok(content) = std::fs::read_to_string(&direct_file) {
                let trimmed = content.trim();
                if !trimmed.is_empty() && !trimmed.starts_with("your_") {
                    return Some(trimmed.to_string());
                }
            }
        }

        // 3. Check workspace .env file
        if !env_prefix.is_empty() {
            if let Ok(content) = std::fs::read_to_string(".env") {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if let Some(rest) = trimmed.strip_prefix(env_prefix) {
                        let val = rest.trim().trim_matches('"').trim_matches('\'').trim();
                        if !val.is_empty() && !val.starts_with("your_") {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }

        None
    }

    /// Resolve a non-placeholder secret key across `env_vars` first, then `load_stored_key(cred_field)`.
    pub fn resolve_key_for(env_vars: &[&str], cred_field: &str) -> Option<String> {
        for var in env_vars {
            if let Ok(key) = std::env::var(var) {
                let trimmed = key.trim();
                if !trimmed.is_empty() && !trimmed.starts_with("your_") {
                    return Some(trimmed.to_string());
                }
            }
        }
        Self::load_stored_key(cred_field)
    }

    /// Save an API key permanently to ~/.hgb/credentials.json
    pub fn save_stored_key(field: &str, key: &str) -> Result<()> {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        let hgb_dir = std::path::PathBuf::from(&home).join(".hgb");
        std::fs::create_dir_all(&hgb_dir)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&hgb_dir, std::fs::Permissions::from_mode(0o700));
        }

        let creds_file = hgb_dir.join("credentials.json");
        let mut map = crate::secret_vault::read_secret_json_map(&creds_file).unwrap_or_default();

        map.insert(field.to_string(), serde_json::Value::String(key.trim().to_string()));
        crate::secret_vault::write_secret_json_map(&creds_file, &map)?;

        Ok(())
    }

    /// Auto-discover OpenAI credentials from `OPENAI_API_KEY`, credentials file, or .env
    pub fn discover_openai() -> Option<Self> {
        Self::resolve_key_for(&["OPENAI_API_KEY"], "openai_api_key").map(Self::openai)
    }

    /// Check if OpenAI credentials are ready
    pub fn is_openai_available() -> bool {
        Self::discover_openai().is_some()
    }

    /// Auto-discover DeepSeek credentials from `DEEPSEEK_API_KEY`, credentials file, or .env
    pub fn discover_deepseek() -> Option<Self> {
        Self::resolve_key_for(&["DEEPSEEK_API_KEY"], "deepseek_api_key").map(Self::deepseek)
    }

    /// Auto-discover OpenRouter credentials from `OPENROUTER_API_KEY`, credentials file, or .env
    pub fn discover_openrouter() -> Option<Self> {
        Self::resolve_key_for(&["OPENROUTER_API_KEY"], "openrouter_api_key").map(Self::openrouter)
    }

    /// Auto-discover xAI Grok credentials from `XAI_API_KEY`, credentials file, or .env
    pub fn discover_xai() -> Option<Self> {
        Self::resolve_key_for(&["XAI_API_KEY"], "xai_api_key").map(Self::xai)
    }

    /// Auto-discover Mistral AI credentials from `MISTRAL_API_KEY`, credentials file, or .env
    pub fn discover_mistral() -> Option<Self> {
        Self::resolve_key_for(&["MISTRAL_API_KEY"], "mistral_api_key").map(Self::mistral)
    }

    /// Auto-discover Groq credentials from `GROQ_API_KEY`, credentials file, or .env
    pub fn discover_groq() -> Option<Self> {
        Self::resolve_key_for(&["GROQ_API_KEY"], "groq_api_key").map(Self::groq)
    }

    /// Auto-discover NVIDIA NIM credentials from `NVIDIA_API_KEY`, credentials file, or .env
    pub fn discover_nvidia() -> Option<Self> {
        Self::resolve_key_for(&["NVIDIA_API_KEY"], "nvidia_api_key").map(Self::nvidia)
    }

    /// Automatically discover any available OpenAI-compatible credentials
    pub fn auto_discover() -> Option<Self> {
        Self::discover_openai()
            .or_else(Self::discover_deepseek)
            .or_else(Self::discover_xai)
            .or_else(Self::discover_mistral)
            .or_else(Self::discover_groq)
            .or_else(Self::discover_nvidia)
            .or_else(Self::discover_openrouter)
    }

    /// Check if any OpenAI-compatible provider credentials are ready in the environment
    pub fn is_available() -> bool {
        Self::auto_discover().is_some()
    }

    /// Returns a human-friendly string of active credentials
    pub fn credential_status() -> String {
        let mut active = Vec::new();
        if Self::discover_openai().is_some() {
            active.push("OpenAI (Configured)");
        }
        if Self::discover_deepseek().is_some() {
            active.push("DeepSeek (Configured)");
        }
        if Self::discover_xai().is_some() {
            active.push("xAI Grok (Configured)");
        }
        if Self::discover_mistral().is_some() {
            active.push("Mistral AI (Configured)");
        }
        if Self::discover_groq().is_some() {
            active.push("Groq (Configured)");
        }
        if Self::discover_nvidia().is_some() {
            active.push("NVIDIA NIM (Configured)");
        }
        if Self::discover_openrouter().is_some() {
            active.push("OpenRouter (Configured)");
        }

        if active.is_empty() {
            "No OpenAI-compatible credentials configured (export OPENAI_API_KEY or run 'hgb auth openai')".to_string()
        } else {
            active.join(", ")
        }
    }

    /// Access flavor
    pub fn flavor(&self) -> &OpenAiCompatibleFlavor {
        &self.flavor
    }

    /// Access active endpoint URL
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// Access API key
    pub fn api_key(&self) -> &str {
        &self.api_key
    }

    /// Normalize an arbitrary base URL to chat completions endpoint
    fn normalize_chat_endpoint(base: &str) -> String {
        let trimmed = base.trim().trim_end_matches('/');
        if trimmed.ends_with("/chat/completions") {
            trimmed.to_string()
        } else if trimmed.ends_with("/v1") {
            format!("{}/chat/completions", trimmed)
        } else {
            format!("{}/v1/chat/completions", trimmed)
        }
    }

    /// Resolve and sanitize model name
    pub fn sanitize_model<'a>(&self, model: Option<&'a str>) -> Cow<'a, str> {
        let raw = model.unwrap_or("auto").trim();
        let lower = raw.to_lowercase();
        match lower.as_str() {
            "" | "auto" | "default" => Cow::Borrowed(self.flavor.default_model()),
            _ => {
                // If it's already an explicit model ID, use it directly
                Cow::Borrowed(raw)
            }
        }
    }

    /// Fire-and-forget DNS/TLS/HTTP2 warm-up HEAD request to the provider origin (deduplicated 15s/host).
    pub fn prewarm_host_async(endpoint_url: &str) {
        if cfg!(test) || std::env::var("RUST_TEST").is_ok() {
            return;
        }
        let Ok(parsed) = reqwest::Url::parse(endpoint_url) else {
            return;
        };
        let Some(host) = parsed.host_str() else {
            return;
        };
        let origin = match parsed.port() {
            Some(port) => format!("{}://{}:{}/", parsed.scheme(), host, port),
            None => format!("{}://{}/", parsed.scheme(), host),
        };
        if let Ok(mut lock) = PREWARMED_ORIGINS.write() {
            let map = lock.get_or_insert_with(std::collections::HashMap::new);
            if let Some(last) = map.get(&origin) {
                if last.elapsed() < Duration::from_secs(15) {
                    return;
                }
            }
            map.insert(origin.clone(), std::time::Instant::now());
        }
        tokio::spawn(async move {
            let _ = shared_compat_client()
                .head(&origin)
                .timeout(Duration::from_secs(3))
                .send()
                .await;
        });
    }

    /// Parse a single OpenAI-compatible SSE `data:` line into its incremental text delta.
    pub fn parse_sse_openai_delta(line: &str) -> Option<String> {
        let data = line.trim().strip_prefix("data:")?.trim();
        if data.is_empty() || data == "[DONE]" {
            return None;
        }
        let val: serde_json::Value = serde_json::from_str(data).ok()?;
        let content = val
            .get("choices")?
            .get(0)?
            .get("delta")?
            .get("content")?
            .as_str()?;
        if content.is_empty() {
            None
        } else {
            Some(content.to_string())
        }
    }

    /// Send a full chat messages array to the completions endpoint
    pub async fn chat_completion(
        &self,
        messages: &[ChatMessage],
        model: Option<&str>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
    ) -> Result<String> {
        let model_name = self.sanitize_model(model);
        let payload = ChatCompletionRequestBody {
            model: &model_name,
            messages,
            temperature,
            max_tokens,
            stream: false,
        };

        let body_json = serde_json::to_string(&payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static("hagibis/0.1.0 (OpenAI-Compatible Engine)"),
        );

        let auth_val = format!("Bearer {}", self.api_key);
        let auth_header = HeaderValue::from_str(&auth_val)
            .map_err(|e| HgbError::Authentication(format!("Invalid auth token format: {e}")))?;
        headers.insert(AUTHORIZATION, auth_header);

        // OpenRouter optional identification headers
        if matches!(self.flavor, OpenAiCompatibleFlavor::OpenRouter) {
            headers.insert(
                "HTTP-Referer",
                HeaderValue::from_static("https://github.com/CharleGutierrez/hagibis"),
            );
            headers.insert("X-Title", HeaderValue::from_static("Hagibis"));
        }

        let response = self
            .client
            .post(&self.endpoint_url)
            .headers(headers)
            .body(body_json)
            .send()
            .await
            .map_err(|e| HgbError::Network(format!("Failed to connect to {}: {e}", self.provider_name)))?;

        let status = response.status();
        if !status.is_success() {
            let err_text = response.text().await.unwrap_or_default();
            // Try to extract structured message
            if let Ok(parsed) = serde_json::from_str::<ChatCompletionResponseBody>(&err_text) {
                if let Some(err) = parsed.error {
                    if let Some(msg) = err.message {
                        return Err(HgbError::Provider(format!(
                            "{} API error (HTTP {}): {}",
                            self.provider_name, status, msg
                        )));
                    }
                }
            }
            return Err(HgbError::Network(format!(
                "{} API returned HTTP {}: {}",
                self.provider_name, status, err_text
            )));
        }

        let resp_json: ChatCompletionResponseBody = response
            .json()
            .await
            .map_err(|e| HgbError::Serialization(format!("Failed to parse {} response: {e}", self.provider_name)))?;

        // 1. Check choices[0].message.content
        if let Some(choice) = resp_json.choices.into_iter().next() {
            if let Some(msg) = choice.message {
                if let Some(cnt) = msg.content {
                    if !cnt.trim().is_empty() {
                        return Ok(cnt);
                    }
                }
            }
            // 2. Fallback to choice.text if any legacy completion response
            if let Some(txt) = choice.text {
                if !txt.trim().is_empty() {
                    return Ok(txt);
                }
            }
        }

        Err(HgbError::Execution(format!(
            "No output content returned by {} chat completions API",
            self.provider_name
        )))
    }

    /// Stream chat completion tokens live via SSE (`stream: true`), invoking `on_delta` per token.
    /// Falls back cleanly to standard JSON parsing if the server returns `application/json`.
    pub async fn chat_completion_streaming<F: FnMut(&str) + Send>(
        &self,
        messages: &[ChatMessage],
        model: Option<&str>,
        temperature: Option<f32>,
        max_tokens: Option<u32>,
        mut on_delta: F,
    ) -> Result<String> {
        let model_name = self.sanitize_model(model);
        let payload = ChatCompletionRequestBody {
            model: &model_name,
            messages,
            temperature,
            max_tokens,
            stream: true,
        };

        let body_json = serde_json::to_string(&payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static("hagibis/0.1.0 (OpenAI-Compatible Engine)"),
        );
        let auth_val = format!("Bearer {}", self.api_key);
        let auth_header = HeaderValue::from_str(&auth_val)
            .map_err(|e| HgbError::Authentication(format!("Invalid auth token format: {e}")))?;
        headers.insert(AUTHORIZATION, auth_header);
        if matches!(self.flavor, OpenAiCompatibleFlavor::OpenRouter) {
            headers.insert(
                "HTTP-Referer",
                HeaderValue::from_static("https://github.com/CharleGutierrez/hagibis"),
            );
            headers.insert("X-Title", HeaderValue::from_static("Hagibis"));
        }

        let mut response = self
            .client
            .post(&self.endpoint_url)
            .headers(headers)
            .body(body_json)
            .send()
            .await
            .map_err(|e| HgbError::Network(format!("Failed to connect to {}: {e}", self.provider_name)))?;

        let status = response.status();
        if !status.is_success() {
            let err_text = response.text().await.unwrap_or_default();
            if let Ok(parsed) = serde_json::from_str::<ChatCompletionResponseBody>(&err_text) {
                if let Some(err) = parsed.error {
                    if let Some(msg) = err.message {
                        return Err(HgbError::Provider(format!(
                            "{} API error (HTTP {}): {}",
                            self.provider_name, status, msg
                        )));
                    }
                }
            }
            return Err(HgbError::Network(format!(
                "{} API returned HTTP {}: {}",
                self.provider_name, status, err_text
            )));
        }

        let is_json = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/json"));
        if is_json {
            let resp_json: ChatCompletionResponseBody = response
                .json()
                .await
                .map_err(|e| HgbError::Serialization(format!("Failed to parse {} response: {e}", self.provider_name)))?;
            if let Some(choice) = resp_json.choices.into_iter().next() {
                if let Some(txt) = choice
                    .message
                    .and_then(|m| m.content)
                    .or(choice.text)
                    .filter(|s| !s.trim().is_empty())
                {
                    on_delta(&txt);
                    return Ok(txt);
                }
            }
            return Err(HgbError::Execution(format!(
                "No output content returned by {} chat completions API",
                self.provider_name
            )));
        }

        let mut line_buf = Vec::<u8>::new();
        let mut full_text = String::new();
        while let Some(bytes) = response
            .chunk()
            .await
            .map_err(|e| HgbError::Network(format!("{} stream read error: {e}", self.provider_name)))?
        {
            line_buf.extend_from_slice(&bytes);
            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = line_buf.drain(..=pos).collect();
                if let Ok(line) = std::str::from_utf8(&raw) {
                    if let Some(delta) = Self::parse_sse_openai_delta(line) {
                        on_delta(&delta);
                        full_text.push_str(&delta);
                    }
                }
            }
        }
        if !line_buf.is_empty() {
            if let Ok(line) = std::str::from_utf8(&line_buf) {
                if let Some(delta) = Self::parse_sse_openai_delta(line) {
                    on_delta(&delta);
                    full_text.push_str(&delta);
                }
            }
        }
        if !full_text.is_empty() {
            Ok(full_text)
        } else {
            Err(HgbError::Execution(format!(
                "No streamed output content returned by {} chat completions API",
                self.provider_name
            )))
        }
    }

    /// Quick ping/health check by requesting a 1-token dummy prompt
    pub async fn ping(&self) -> Result<bool> {
        let messages = vec![ChatMessage::user("ping")];
        match self.chat_completion(&messages, None, Some(0.0), Some(1)).await {
            Ok(_) => Ok(true),
            Err(e) => Err(e),
        }
    }
}

#[async_trait]
impl HgbProvider for OpenAiCompatibleProvider {
    fn name(&self) -> &str {
        &self.provider_name
    }

    async fn complete(&self, prompt: &str, model: Option<&str>) -> Result<String> {
        let messages = vec![ChatMessage::user(prompt)];
        self.chat_completion(&messages, model, None, None).await
    }
}

pub const ANTHROPIC_API_VERSION: &str = "2023-06-01";
pub const DEFAULT_ANTHROPIC_MODEL: &str = "claude-3-5-sonnet-20241022";
pub const DEFAULT_MAX_TOKENS: u32 = 4096;

/// A conversation turn message for the Anthropic Messages API
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AnthropicMessage {
    pub role: String,
    pub content: String,
}

impl AnthropicMessage {
    pub fn user(content: impl Into<String>) -> Self {
        Self {
            role: "user".to_string(),
            content: content.into(),
        }
    }

    pub fn assistant(content: impl Into<String>) -> Self {
        Self {
            role: "assistant".to_string(),
            content: content.into(),
        }
    }
}

#[derive(Serialize)]
struct AnthropicRequestBody<'a> {
    model: &'a str,
    max_tokens: u32,
    messages: &'a [AnthropicMessage],
    #[serde(skip_serializing_if = "Option::is_none")]
    system: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    stream: bool,
}

#[derive(Deserialize, Debug)]
struct AnthropicResponseBody {
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    content: Vec<AnthropicContentBlock>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    stop_reason: Option<String>,
    #[serde(default)]
    error: Option<AnthropicErrorDetails>,
}

#[derive(Deserialize, Debug)]
struct AnthropicContentBlock {
    #[serde(default)]
    r#type: String,
    #[serde(default)]
    text: Option<String>,
}

#[derive(Deserialize, Debug)]
struct AnthropicErrorDetails {
    #[serde(default)]
    r#type: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

/// Real HTTP client for Anthropic Messages API
#[derive(Clone)]
pub struct AnthropicProvider {
    api_key: String,
    endpoint_url: String,
    client: reqwest::Client,
}

impl AnthropicProvider {
    /// Create provider with given API key using default endpoint URL
    pub fn new(api_key: impl Into<String>) -> Self {
        let endpoint = if let Ok(base) = std::env::var("ANTHROPIC_BASE_URL") {
            Self::normalize_messages_endpoint(&base)
        } else {
            "https://api.anthropic.com/v1/messages".to_string()
        };
        Self::new_with_url(api_key, endpoint)
    }

    /// Create provider with given API key and custom endpoint URL
    pub fn new_with_url(api_key: impl Into<String>, endpoint_url: impl Into<String>) -> Self {
        Self {
            api_key: api_key.into(),
            endpoint_url: endpoint_url.into(),
            client: shared_compat_client(),
        }
    }

    /// Auto-discover credentials from `ANTHROPIC_API_KEY`, `~/.hgb/credentials.json`, `~/.hgb/anthropic_key`, or `.env`
    pub fn auto_discover() -> Option<Self> {
        OpenAiCompatibleProvider::resolve_key_for(&["ANTHROPIC_API_KEY"], "anthropic_api_key")
            .map(Self::new)
    }

    /// Check if Anthropic credentials are ready in the environment or stored credentials
    pub fn is_available() -> bool {
        Self::auto_discover().is_some()
    }

    /// Current credential description
    pub fn credential_status() -> String {
        if let Ok(key) = std::env::var("ANTHROPIC_API_KEY") {
            let trimmed = key.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("your_") {
                return "Anthropic API Key (ANTHROPIC_API_KEY)".to_string();
            }
        }
        if Self::is_available() {
            "Anthropic API Key (Configured)".to_string()
        } else {
            "Anthropic unconfigured (export ANTHROPIC_API_KEY)".to_string()
        }
    }

    /// Access active endpoint URL
    pub fn endpoint_url(&self) -> &str {
        &self.endpoint_url
    }

    /// Access active API key
    pub fn api_key(&self) -> &str {
        &self.api_key
    }

    /// Normalize an arbitrary base URL to messages endpoint
    fn normalize_messages_endpoint(base: &str) -> String {
        let trimmed = base.trim().trim_end_matches('/');
        if trimmed.ends_with("/messages") {
            trimmed.to_string()
        } else if trimmed.ends_with("/v1") {
            format!("{}/messages", trimmed)
        } else {
            format!("{}/v1/messages", trimmed)
        }
    }

    /// Sanitize and resolve model aliases to standard Anthropic model IDs (Claude 3.5 / 3.7 / 4.x / 5.x)
    pub fn sanitize_model<'a>(model: Option<&'a str>) -> Cow<'a, str> {
        let raw = model.unwrap_or("auto").trim();
        let lower = raw.to_lowercase();
        match lower.as_str() {
            "" | "auto" | "default" | "claude" | "sonnet" | "claude-3-5-sonnet" | "claude-3.5-sonnet" => {
                Cow::Borrowed(DEFAULT_ANTHROPIC_MODEL)
            }
            "haiku" | "claude-haiku" | "claude-3-5-haiku" | "claude-3.5-haiku" => {
                Cow::Borrowed("claude-3-5-haiku-20241022")
            }
            "opus" | "claude-opus" | "claude-3-opus" => Cow::Borrowed("claude-3-opus-20240229"),
            "3.7-sonnet" | "claude-3-7-sonnet" | "claude-3.7-sonnet" => {
                Cow::Borrowed("claude-3-7-sonnet-20250219")
            }
            "4.5-sonnet" | "claude-4-5-sonnet" | "claude-4.5-sonnet" => Cow::Borrowed("claude-sonnet-4-5"),
            "4.5-opus" | "claude-4-5-opus" | "claude-4.5-opus" => Cow::Borrowed("claude-opus-4-5"),
            "4.6-sonnet" | "claude-4-6-sonnet" | "claude-4.6-sonnet" => Cow::Borrowed("claude-sonnet-4-6"),
            "4.6-opus" | "claude-4-6-opus" | "claude-4.6-opus" => Cow::Borrowed("claude-opus-4-6"),
            "4.7-opus" | "claude-4-7-opus" | "claude-4.7-opus" => Cow::Borrowed("claude-opus-4-7"),
            "5-opus" | "5.0-opus" => Cow::Borrowed("claude-opus-5"),
            "5-sonnet" | "5.0-sonnet" => Cow::Borrowed("claude-sonnet-5"),
            "5-haiku" | "5.0-haiku" => Cow::Borrowed("claude-haiku-5"),
            "5.5-opus" => Cow::Borrowed("claude-opus-5-5"),
            "5.5-sonnet" => Cow::Borrowed("claude-sonnet-5-5"),
            "5.5-haiku" => Cow::Borrowed("claude-haiku-5-5"),
            "fable" | "5.2-fable" | "claude-fable" => Cow::Borrowed("claude-fable-5-2"),
            _ => {
                if raw.starts_with("claude-") {
                    Cow::Borrowed(raw)
                } else {
                    Cow::Borrowed(DEFAULT_ANTHROPIC_MODEL)
                }
            }
        }
    }

    /// Send conversation history to the Anthropic Messages API
    pub async fn messages(
        &self,
        messages: &[AnthropicMessage],
        model: Option<&str>,
        max_tokens: Option<u32>,
        system: Option<&str>,
        temperature: Option<f32>,
    ) -> Result<String> {
        let model_name = Self::sanitize_model(model);
        let tokens_limit = max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);

        let payload = AnthropicRequestBody {
            model: &model_name,
            max_tokens: tokens_limit,
            messages,
            system,
            temperature,
            stream: false,
        };

        let body_json = serde_json::to_string(&payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static("hagibis/0.1.0 (Anthropic Messages API)"),
        );
        headers.insert(
            "anthropic-version",
            HeaderValue::from_static(ANTHROPIC_API_VERSION),
        );

        let key_header = HeaderValue::from_str(&self.api_key)
            .map_err(|e| HgbError::Authentication(format!("Invalid Anthropic API key format: {e}")))?;
        headers.insert("x-api-key", key_header);

        let response = self
            .client
            .post(&self.endpoint_url)
            .headers(headers)
            .body(body_json)
            .send()
            .await
            .map_err(|e| HgbError::Network(format!("Failed to connect to Anthropic API: {e}")))?;

        let status = response.status();
        if !status.is_success() {
            let err_text = response.text().await.unwrap_or_default();
            if let Ok(parsed) = serde_json::from_str::<AnthropicResponseBody>(&err_text) {
                if let Some(err) = parsed.error {
                    if let Some(msg) = err.message {
                        return Err(HgbError::Provider(format!(
                            "Anthropic API error (HTTP {}): {}",
                            status, msg
                        )));
                    }
                }
            }
            return Err(HgbError::Network(format!(
                "Anthropic API returned HTTP {}: {}",
                status, err_text
            )));
        }

        let resp_json: AnthropicResponseBody = response
            .json()
            .await
            .map_err(|e| HgbError::Serialization(format!("Failed to parse Anthropic response: {e}")))?;

        let collected_text: String = resp_json
            .content
            .into_iter()
            .filter(|b| b.r#type == "text")
            .filter_map(|b| b.text)
            .collect::<Vec<String>>()
            .join("\n");

        if !collected_text.trim().is_empty() {
            Ok(collected_text)
        } else {
            Err(HgbError::Execution(
                "No output content returned by Anthropic Messages API".to_string(),
            ))
        }
    }

    /// Parse a single Anthropic SSE `data:` line into its incremental text delta.
    pub fn parse_sse_anthropic_delta(line: &str) -> Option<String> {
        let data = line.trim().strip_prefix("data:")?.trim();
        if data.is_empty() || data == "[DONE]" {
            return None;
        }
        let val: serde_json::Value = serde_json::from_str(data).ok()?;
        if val.get("type")?.as_str()? != "content_block_delta" {
            return None;
        }
        let delta = val.get("delta")?;
        if delta.get("type")?.as_str()? != "text_delta" {
            return None;
        }
        let text = delta.get("text")?.as_str()?;
        if text.is_empty() {
            None
        } else {
            Some(text.to_string())
        }
    }

    /// Stream Anthropic Messages API tokens live via SSE (`stream: true`), invoking `on_delta`
    /// per text delta. Gracefully handles non-SSE `application/json` responses.
    pub async fn messages_streaming<F: FnMut(&str) + Send>(
        &self,
        messages: &[AnthropicMessage],
        model: Option<&str>,
        max_tokens: Option<u32>,
        system: Option<&str>,
        temperature: Option<f32>,
        mut on_delta: F,
    ) -> Result<String> {
        let model_name = Self::sanitize_model(model);
        let tokens_limit = max_tokens.unwrap_or(DEFAULT_MAX_TOKENS);
        let payload = AnthropicRequestBody {
            model: &model_name,
            max_tokens: tokens_limit,
            messages,
            system,
            temperature,
            stream: true,
        };

        let body_json = serde_json::to_string(&payload)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            USER_AGENT,
            HeaderValue::from_static("hagibis/0.1.0 (Anthropic Messages API)"),
        );
        headers.insert(
            "anthropic-version",
            HeaderValue::from_static(ANTHROPIC_API_VERSION),
        );
        let key_header = HeaderValue::from_str(&self.api_key)
            .map_err(|e| HgbError::Authentication(format!("Invalid Anthropic API key format: {e}")))?;
        headers.insert("x-api-key", key_header);

        let mut response = self
            .client
            .post(&self.endpoint_url)
            .headers(headers)
            .body(body_json)
            .send()
            .await
            .map_err(|e| HgbError::Network(format!("Failed to connect to Anthropic API: {e}")))?;

        let status = response.status();
        if !status.is_success() {
            let err_text = response.text().await.unwrap_or_default();
            if let Ok(parsed) = serde_json::from_str::<AnthropicResponseBody>(&err_text) {
                if let Some(err) = parsed.error {
                    if let Some(msg) = err.message {
                        return Err(HgbError::Provider(format!(
                            "Anthropic API error (HTTP {}): {}",
                            status, msg
                        )));
                    }
                }
            }
            return Err(HgbError::Network(format!(
                "Anthropic API returned HTTP {}: {}",
                status, err_text
            )));
        }

        let is_json = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|ct| ct.contains("application/json"));
        if is_json {
            let resp_json: AnthropicResponseBody = response
                .json()
                .await
                .map_err(|e| HgbError::Serialization(format!("Failed to parse Anthropic response: {e}")))?;
            let collected_text: String = resp_json
                .content
                .into_iter()
                .filter(|b| b.r#type == "text")
                .filter_map(|b| b.text)
                .collect::<Vec<String>>()
                .join("\n");
            if !collected_text.trim().is_empty() {
                on_delta(&collected_text);
                return Ok(collected_text);
            }
            return Err(HgbError::Execution(
                "No output content returned by Anthropic Messages API".to_string(),
            ));
        }

        let mut line_buf = Vec::<u8>::new();
        let mut full_text = String::new();
        while let Some(bytes) = response
            .chunk()
            .await
            .map_err(|e| HgbError::Network(format!("Anthropic stream read error: {e}")))?
        {
            line_buf.extend_from_slice(&bytes);
            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = line_buf.drain(..=pos).collect();
                if let Ok(line) = std::str::from_utf8(&raw) {
                    if let Some(delta) = Self::parse_sse_anthropic_delta(line) {
                        on_delta(&delta);
                        full_text.push_str(&delta);
                    }
                }
            }
        }
        if !line_buf.is_empty() {
            if let Ok(line) = std::str::from_utf8(&line_buf) {
                if let Some(delta) = Self::parse_sse_anthropic_delta(line) {
                    on_delta(&delta);
                    full_text.push_str(&delta);
                }
            }
        }
        if !full_text.is_empty() {
            Ok(full_text)
        } else {
            Err(HgbError::Execution(
                "No streamed output content returned by Anthropic Messages API".to_string(),
            ))
        }
    }

    /// Quick ping/health check by requesting a 1-token dummy prompt
    pub async fn ping(&self) -> Result<bool> {
        let messages = vec![AnthropicMessage::user("ping")];
        match self.messages(&messages, None, Some(1), None, Some(0.0)).await {
            Ok(_) => Ok(true),
            Err(e) => Err(e),
        }
    }
}

#[async_trait]
impl HgbProvider for AnthropicProvider {
    fn name(&self) -> &str {
        "anthropic"
    }

    async fn complete(&self, prompt: &str, model: Option<&str>) -> Result<String> {
        let messages = vec![AnthropicMessage::user(prompt)];
        self.messages(&messages, model, None, None, None).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_flavor_endpoints_and_defaults() {
        let openai = OpenAiCompatibleFlavor::OpenAi;
        assert_eq!(openai.default_endpoint(), "https://api.openai.com/v1/chat/completions");
        assert_eq!(openai.provider_name(), "openai");
        assert_eq!(openai.default_model(), "gpt-4o");

        let deepseek = OpenAiCompatibleFlavor::DeepSeek;
        assert_eq!(deepseek.default_endpoint(), "https://api.deepseek.com/chat/completions");
        assert_eq!(deepseek.provider_name(), "deepseek");
        assert_eq!(deepseek.default_model(), "deepseek-chat");

        let openrouter = OpenAiCompatibleFlavor::OpenRouter;
        assert_eq!(openrouter.default_endpoint(), "https://openrouter.ai/api/v1/chat/completions");
        assert_eq!(openrouter.provider_name(), "openrouter");
        assert_eq!(openrouter.default_model(), "deepseek/deepseek-chat");

        let custom = OpenAiCompatibleFlavor::Custom("local_vllm".to_string());
        assert_eq!(custom.provider_name(), "local_vllm");
    }

    #[test]
    fn test_normalize_chat_endpoint() {
        assert_eq!(
            OpenAiCompatibleProvider::normalize_chat_endpoint("https://api.openai.com"),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            OpenAiCompatibleProvider::normalize_chat_endpoint("https://api.openai.com/v1"),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            OpenAiCompatibleProvider::normalize_chat_endpoint("https://api.openai.com/v1/chat/completions"),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            OpenAiCompatibleProvider::normalize_chat_endpoint("http://localhost:8080/"),
            "http://localhost:8080/v1/chat/completions"
        );
    }

    #[test]
    fn test_provider_constructors_and_models() {
        let p_oa = OpenAiCompatibleProvider::openai("sk-test12345");
        assert_eq!(p_oa.name(), "openai");
        assert_eq!(p_oa.api_key(), "sk-test12345");
        assert_eq!(p_oa.sanitize_model(None), "gpt-4o");
        assert_eq!(p_oa.sanitize_model(Some("gpt-4o-mini")), "gpt-4o-mini");

        let p_ds = OpenAiCompatibleProvider::deepseek("sk-ds12345");
        assert_eq!(p_ds.name(), "deepseek");
        assert_eq!(p_ds.sanitize_model(None), "deepseek-chat");

        let p_or = OpenAiCompatibleProvider::openrouter("sk-or12345");
        assert_eq!(p_or.name(), "openrouter");
        assert_eq!(p_or.sanitize_model(None), "deepseek/deepseek-chat");
    }

    #[test]
    fn test_parse_success_response() {
        let raw = r#"{
            "id": "chatcmpl-abc123xyz",
            "object": "chat.completion",
            "created": 1720000000,
            "model": "gpt-4o",
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "Hello from production model!"
                    },
                    "finish_reason": "stop"
                }
            ]
        }"#;

        let parsed: ChatCompletionResponseBody = serde_json::from_str(raw).unwrap();
        assert_eq!(parsed.choices.len(), 1);
        let content = parsed.choices[0].message.as_ref().unwrap().content.as_deref().unwrap();
        assert_eq!(content, "Hello from production model!");
    }

    #[test]
    fn test_parse_error_response() {
        let raw = r#"{
            "error": {
                "message": "Incorrect API key provided: sk-test****",
                "type": "invalid_request_error",
                "param": null,
                "code": "invalid_api_key"
            }
        }"#;

        let parsed: ChatCompletionResponseBody = serde_json::from_str(raw).unwrap();
        assert!(parsed.choices.is_empty());
        let err = parsed.error.unwrap();
        assert_eq!(err.message.unwrap(), "Incorrect API key provided: sk-test****");
        assert_eq!(err.r#type.unwrap(), "invalid_request_error");
    }

    #[test]
    fn test_anthropic_sanitize_model() {
        assert_eq!(AnthropicProvider::sanitize_model(None), DEFAULT_ANTHROPIC_MODEL);
        assert_eq!(AnthropicProvider::sanitize_model(Some("auto")), DEFAULT_ANTHROPIC_MODEL);
        assert_eq!(AnthropicProvider::sanitize_model(Some("sonnet")), DEFAULT_ANTHROPIC_MODEL);
        assert_eq!(AnthropicProvider::sanitize_model(Some("haiku")), "claude-3-5-haiku-20241022");
        assert_eq!(AnthropicProvider::sanitize_model(Some("opus")), "claude-3-opus-20240229");
        assert_eq!(AnthropicProvider::sanitize_model(Some("3.7-sonnet")), "claude-3-7-sonnet-20250219");
        assert_eq!(AnthropicProvider::sanitize_model(Some("claude-custom-tier")), "claude-custom-tier");
    }

    #[test]
    fn test_anthropic_normalize_messages_endpoint() {
        assert_eq!(
            AnthropicProvider::normalize_messages_endpoint("https://api.anthropic.com"),
            "https://api.anthropic.com/v1/messages"
        );
        assert_eq!(
            AnthropicProvider::normalize_messages_endpoint("https://api.anthropic.com/v1"),
            "https://api.anthropic.com/v1/messages"
        );
        assert_eq!(
            AnthropicProvider::normalize_messages_endpoint("https://api.anthropic.com/v1/messages"),
            "https://api.anthropic.com/v1/messages"
        );
    }

    #[test]
    fn test_anthropic_parse_responses() {
        let raw_ok = r#"{
            "id": "msg_01X9z8Y7w6V5u4T3",
            "type": "message",
            "role": "assistant",
            "content": [
                {
                    "type": "text",
                    "text": "Hello, this is Claude."
                }
            ],
            "model": "claude-3-5-sonnet-20241022",
            "stop_reason": "end_turn"
        }"#;

        let parsed_ok: AnthropicResponseBody = serde_json::from_str(raw_ok).unwrap();
        assert_eq!(parsed_ok.content.len(), 1);
        assert_eq!(parsed_ok.content[0].text.as_deref(), Some("Hello, this is Claude."));

        let raw_err = r#"{
            "type": "error",
            "error": {
                "type": "authentication_error",
                "message": "invalid x-api-key"
            }
        }"#;

        let parsed_err: AnthropicResponseBody = serde_json::from_str(raw_err).unwrap();
        let err = parsed_err.error.unwrap();
        assert_eq!(err.r#type.as_deref(), Some("authentication_error"));
        assert_eq!(err.message.as_deref(), Some("invalid x-api-key"));
    }

    #[test]
    fn test_parse_sse_openai_and_anthropic_deltas() {
        let oai = r#"data: {"choices":[{"delta":{"content":"fast"}}]}"#;
        assert_eq!(OpenAiCompatibleProvider::parse_sse_openai_delta(oai).as_deref(), Some("fast"));
        assert_eq!(OpenAiCompatibleProvider::parse_sse_openai_delta("data: [DONE]"), None);

        let ant = r#"data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"stream"}}"#;
        assert_eq!(AnthropicProvider::parse_sse_anthropic_delta(ant).as_deref(), Some("stream"));
        let ant_ping = r#"data: {"type":"ping"}"#;
        assert_eq!(AnthropicProvider::parse_sse_anthropic_delta(ant_ping), None);
    }
}

