//! Google Gemini Provider for Hagibis (hgb)
//!
//! Supports both standard Google AI Studio API Keys (`GEMINI_API_KEY`)
//! and Google AntiGravity OAuth 2.0 Web Authentication tokens.

use crate::auth::GeminiOAuthManager;
use crate::error::{HgbError, Result};
use crate::traits::HgbProvider;
use async_trait::async_trait;
use reqwest::header::{HeaderMap, HeaderValue, AUTHORIZATION, CONTENT_TYPE, USER_AGENT};
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use std::time::Duration;

static SHARED_GEMINI_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static LAST_GEMINI_PREWARM: std::sync::RwLock<Option<std::time::Instant>> = std::sync::RwLock::new(None);

fn shared_gemini_client() -> reqwest::Client {
    SHARED_GEMINI_CLIENT
        .get_or_init(|| {
            reqwest::Client::builder()
                .connect_timeout(Duration::from_secs(4))
                .read_timeout(Duration::from_secs(60))
                .pool_max_idle_per_host(4)
                .pool_idle_timeout(Duration::from_secs(90))
                .tcp_nodelay(true)
                .build()
                .unwrap_or_else(|_| reqwest::Client::new())
        })
        .clone()
}

#[derive(Clone)]
pub enum GeminiAuth {
    ApiKey(String),
    OAuth(GeminiOAuthManager),
}

#[derive(Clone)]
pub struct GeminiProvider {
    auth: GeminiAuth,
    client: reqwest::Client,
}

impl GeminiProvider {
    pub fn new_with_api_key(api_key: impl Into<String>) -> Self {
        Self {
            auth: GeminiAuth::ApiKey(api_key.into()),
            client: shared_gemini_client(),
        }
    }

    pub fn new_with_oauth(oauth_mgr: GeminiOAuthManager) -> Self {
        Self {
            auth: GeminiAuth::OAuth(oauth_mgr),
            client: shared_gemini_client(),
        }
    }

    /// Automatically discover available credentials (API key first, stored creds/.env, then Google OAuth session)
    pub fn auto_discover() -> Option<Self> {
        if let Some(key) = Self::resolve_api_key() {
            return Some(Self::new_with_api_key(key));
        }

        // Check stored Google OAuth session
        if GeminiOAuthManager::is_authenticated() {
            let oauth_mgr = GeminiOAuthManager::new();
            return Some(Self::new_with_oauth(oauth_mgr));
        }

        None
    }

    /// Resolve a non-placeholder Gemini / Google API key from env vars, credentials.json, or .env
    pub fn resolve_api_key() -> Option<String> {
        for var in ["GEMINI_API_KEY", "GOOGLE_API_KEY"] {
            if let Ok(key) = std::env::var(var) {
                let trimmed = key.trim();
                if !trimmed.is_empty() && !trimmed.starts_with("your_") {
                    return Some(trimmed.to_string());
                }
            }
        }
        crate::providers::OpenAiCompatibleProvider::load_stored_key("gemini_api_key")
            .or_else(|| crate::providers::OpenAiCompatibleProvider::load_stored_key("google_api_key"))
    }

    /// Check if either API key or OAuth credentials are ready
    pub fn is_available() -> bool {
        Self::resolve_api_key().is_some() || GeminiOAuthManager::is_authenticated()
    }

    /// Get current credential description (email or API key indicator)
    pub fn credential_status() -> String {
        if let Ok(key) = std::env::var("GEMINI_API_KEY") {
            let trimmed = key.trim();
            if !trimmed.is_empty() && !trimmed.starts_with("your_") {
                return "Google API Key (GEMINI_API_KEY)".to_string();
            }
        }
        if Self::resolve_api_key().is_some() {
            return "Google API Key (Configured)".to_string();
        }
        if let Some(email) = GeminiOAuthManager::get_account_email() {
            return format!("Google OAuth ({email})");
        }
        if GeminiOAuthManager::is_authenticated() {
            return "Google OAuth (Authenticated)".to_string();
        }
        "Unauthenticated (run 'hgb login' or export GEMINI_API_KEY)".to_string()
    }

    /// Normalize model aliases (including Gemini 2.5, 3.0, 3.1, 3.5, 3.6, 3.8 & 4 frontier versions)
    pub fn sanitize_model<'a>(model: Option<&'a str>) -> std::borrow::Cow<'a, str> {
        let raw = model.unwrap_or("auto").trim();
        let lower = raw.to_lowercase();
        match lower.as_str() {
            "" | "auto" | "default" | "gemini" | "flash" | "gemini-flash" | "gemini-2.5-flash" => {
                std::borrow::Cow::Borrowed("gemini-2.5-flash")
            }
            "pro" | "gemini-pro" | "gemini-2.5-pro" => std::borrow::Cow::Borrowed("gemini-2.5-pro"),
            "lite" | "flash-lite" | "gemini-flash-lite" | "gemini-2.5-flash-lite" => {
                std::borrow::Cow::Borrowed("gemini-2.5-flash-lite")
            }
            "gemini-3.8-flash" | "3.8-flash" => std::borrow::Cow::Borrowed("gemini-3.8-flash"),
            "gemini-3.6-flash" | "3.6-flash" => std::borrow::Cow::Borrowed("gemini-3.6-flash"),
            "gemini-3.5-flash" | "3.5-flash" => std::borrow::Cow::Borrowed("gemini-3.5-flash"),
            "gemini-3.5-flash-lite" => std::borrow::Cow::Borrowed("gemini-3.5-flash-lite"),
            "gemini-3.1-pro" | "gemini-3.1-pro-preview" | "3.1-pro" => {
                std::borrow::Cow::Borrowed("gemini-3.1-pro-preview")
            }
            "gemini-3.1-flash-lite" => std::borrow::Cow::Borrowed("gemini-3.1-flash-lite"),
            "gemini-3-flash" | "gemini-3-flash-preview" | "3-flash" => {
                std::borrow::Cow::Borrowed("gemini-3-flash-preview")
            }
            "gemini-4-argon" => std::borrow::Cow::Borrowed("gemini-4-argon"),
            "gemini-4-carbon" => std::borrow::Cow::Borrowed("gemini-4-carbon"),
            "gemini-2.0-flash" | "2.0-flash" => std::borrow::Cow::Borrowed("gemini-2.0-flash"),
            "gemini-2.0-flash-lite" => std::borrow::Cow::Borrowed("gemini-2.0-flash-lite"),
            "gemini-2.0-pro" | "gemini-2.0-pro-exp" | "2.0-pro" => std::borrow::Cow::Borrowed("gemini-2.0-pro-exp"),
            "gemini-1.5-pro" => std::borrow::Cow::Borrowed("gemini-1.5-pro"),
            "gemini-1.5-flash" => std::borrow::Cow::Borrowed("gemini-1.5-flash"),
            _ => {
                if raw.starts_with("gemini-") || raw.starts_with("models/gemini-") {
                    let stripped = raw.strip_prefix("models/").unwrap_or(raw);
                    let valid = !stripped.is_empty()
                        && stripped.len() <= 64
                        && !stripped.contains("..")
                        && stripped
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
                    if valid {
                        std::borrow::Cow::Borrowed(stripped)
                    } else {
                        std::borrow::Cow::Borrowed("gemini-2.5-flash")
                    }
                } else {
                    std::borrow::Cow::Borrowed("gemini-2.5-flash")
                }
            }
        }
    }
}

#[derive(Serialize, Clone)]
pub struct InlineDataPart {
    pub mime_type: String,
    pub data: String,
}

#[derive(Serialize, Clone)]
#[serde(untagged)]
enum ContentPart {
    Text { text: String },
    InlineData { inline_data: InlineDataPart },
}

#[derive(Serialize)]
struct ContentMessage {
    role: String,
    parts: Vec<ContentPart>,
}

#[derive(Serialize)]
struct GeminiSystemInstruction {
    parts: Vec<ContentPart>,
}

#[derive(Serialize, Default)]
#[serde(rename_all = "camelCase")]
struct GeminiGenerationConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_mime_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_schema: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_output_tokens: Option<u32>,
}

#[derive(Serialize)]
struct StandardGeminiPayload {
    contents: Vec<ContentMessage>,
    #[serde(rename = "systemInstruction", skip_serializing_if = "Option::is_none")]
    system_instruction: Option<GeminiSystemInstruction>,
    #[serde(rename = "generationConfig", skip_serializing_if = "Option::is_none")]
    generation_config: Option<GeminiGenerationConfig>,
    #[serde(rename = "cachedContent", skip_serializing_if = "Option::is_none")]
    cached_content: Option<String>,
}

impl StandardGeminiPayload {
    fn from_contents(contents: Vec<ContentMessage>) -> Self {
        Self {
            contents,
            system_instruction: None,
            generation_config: None,
            cached_content: None,
        }
    }
}

/// Request envelope for deterministic structured-JSON Gemini control-loop calls.
#[derive(Debug, Clone)]
pub struct GeminiStructuredRequest {
    pub prompt: String,
    pub system_instruction: Option<String>,
    pub response_schema: serde_json::Value,
    pub model: Option<String>,
    pub temperature: Option<f32>,
    pub cached_content: Option<String>,
    pub max_output_tokens: Option<u32>,
}

#[derive(Serialize)]
struct CloudCodeGeminiPayload<'a> {
    project: &'static str,
    model: &'a str,
    request: StandardGeminiPayload,
}

#[derive(Deserialize, Debug)]
struct GeminiPartResponse {
    text: Option<String>,
    #[serde(default)]
    thought: Option<bool>,
}

#[derive(Deserialize, Debug)]
struct GeminiContentResponse {
    parts: Option<Vec<GeminiPartResponse>>,
}

#[derive(Deserialize, Debug)]
struct GeminiCandidateResponse {
    content: Option<GeminiContentResponse>,
}

#[derive(Deserialize, Debug)]
struct GeminiOuterResponse {
    candidates: Option<Vec<GeminiCandidateResponse>>,
    #[serde(default)]
    response: Option<Box<GeminiOuterResponse>>,
}

#[async_trait]
impl HgbProvider for GeminiProvider {
    fn name(&self) -> &str {
        "gemini"
    }

    async fn complete(&self, prompt: &str, model: Option<&str>) -> Result<String> {
        let sanitized = Self::sanitize_model(model);
        let primary = self.effective_model_for_auth(&sanitized);
        match self.complete_single(prompt, &primary).await {
            Ok(res) => Ok(res),
            Err(primary_err) => {
                let err_msg = primary_err.to_string();
                if Self::should_retry_with_fallback(&err_msg) {
                    let mut last_err = primary_err;
                    for &fallback in self.fallback_models() {
                        if fallback == primary {
                            continue;
                        }
                        match self.complete_single(prompt, fallback).await {
                            Ok(res) => return Ok(res),
                            Err(err) => last_err = err,
                        }
                    }
                    Err(last_err)
                } else {
                    Err(primary_err)
                }
            }
        }
    }
}

impl GeminiProvider {
    /// Normalize a sanitized model ID for the active authentication transport.
    /// Google AI Studio (`ApiKey`) uses `-preview` IDs, while the Google OAuth
    /// Cloud Code endpoint (`daily-cloudcode-pa`) serves bare IDs such as `gemini-3-flash`.
    fn effective_model_for_auth(&self, sanitized: &str) -> String {
        match &self.auth {
            GeminiAuth::ApiKey(_) => sanitized.to_string(),
            GeminiAuth::OAuth(_) => {
                let stripped = sanitized.strip_prefix("models/").unwrap_or(sanitized);
                match stripped {
                    "gemini-3-flash-preview" => "gemini-3-flash".to_string(),
                    other => other.to_string(),
                }
            }
        }
    }

    fn fallback_models(&self) -> &'static [&'static str] {
        match &self.auth {
            GeminiAuth::OAuth(_) => &["gemini-3-flash", "gemini-3.5-flash-lite", "gemini-2.5-flash"],
            GeminiAuth::ApiKey(_) => &["gemini-2.5-flash"],
        }
    }

    fn should_retry_with_fallback(err_msg: &str) -> bool {
        err_msg.contains("404")
            || err_msg.contains("NOT_FOUND")
            || err_msg.contains("Requested entity was not found")
            || err_msg.contains("503")
            || err_msg.contains("MODEL_CAPACITY_EXHAUSTED")
            || err_msg.contains("capacity available")
            || err_msg.contains("429")
            || err_msg.contains("RESOURCE_EXHAUSTED")
            || err_msg.contains("400")
            || err_msg.contains("INVALID_ARGUMENT")
    }

    fn extract_response_text(resp_json: GeminiOuterResponse) -> Option<String> {
        let candidates = resp_json
            .candidates
            .or_else(|| resp_json.response.and_then(|r| r.candidates))?;
        let first_cand = candidates.into_iter().next()?;
        let parts = first_cand.content?.parts?;

        let non_thought: Vec<String> = parts
            .iter()
            .filter(|p| p.thought != Some(true))
            .filter_map(|p| p.text.as_deref())
            .filter(|t| !t.is_empty())
            .map(ToString::to_string)
            .collect();
        if !non_thought.is_empty() {
            return Some(non_thought.join("\n"));
        }

        let all_text: Vec<String> = parts
            .into_iter()
            .filter_map(|p| p.text)
            .filter(|t| !t.is_empty())
            .collect();
        if !all_text.is_empty() {
            Some(all_text.join("\n"))
        } else {
            None
        }
    }

    async fn complete_single(&self, prompt: &str, model_name: &str) -> Result<String> {
        let contents = vec![ContentMessage {
            role: "user".to_string(),
            parts: vec![ContentPart::Text {
                text: prompt.to_string(),
            }],
        }];

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let (url, body_json) = match &self.auth {
            GeminiAuth::ApiKey(key) => {
                if let Ok(hv) = HeaderValue::from_str(key) {
                    headers.insert("x-goog-api-key", hv);
                }
                let u = format!(
                    "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                    model_name
                );
                let payload = StandardGeminiPayload::from_contents(contents);
                let body = serde_json::to_string(&payload)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;
                (u, body)
            }
            GeminiAuth::OAuth(mgr) => {
                let mut mgr_clone = mgr.clone();
                let access_token = mgr_clone.get_valid_access_token().await?;
                let auth_header = HeaderValue::from_str(&format!("Bearer {}", access_token))
                    .map_err(|e| HgbError::Authentication(format!("Invalid auth header: {e}")))?;
                headers.insert(AUTHORIZATION, auth_header);
                headers.insert(USER_AGENT, HeaderValue::from_static("antigravity/2.0.0"));

                let u = "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent".to_string();
                let payload = CloudCodeGeminiPayload {
                    project: "",
                    model: model_name,
                    request: StandardGeminiPayload::from_contents(contents),
                };
                let body = serde_json::to_string(&payload)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;
                (u, body)
            }
        };

        let response = self
            .client
            .post(&url)
            .headers(headers)
            .body(body_json)
            .send()
            .await
            .map_err(|e| HgbError::Network(format!("Failed to connect to Gemini API: {e}")))?;

        let status = response.status();
        if !status.is_success() {
            let err_text = response.text().await.unwrap_or_default();
            return Err(HgbError::Network(format!(
                "Gemini API returned HTTP {}: {}",
                status, err_text
            )));
        }

        let resp_json: GeminiOuterResponse = response
            .json()
            .await
            .map_err(|e| HgbError::Serialization(format!("Failed to parse Gemini response: {e}")))?;

        if let Some(text) = Self::extract_response_text(resp_json) {
            return Ok(text);
        }

        Err(HgbError::Execution("No output content returned by Gemini".to_string()))
    }

    /// Execute a schema-constrained JSON reasoning call (used by the Opencode <-> Hagibis FSM).
    /// Supports both AI Studio API Key (`v1beta`, including `cachedContent`) and Google OAuth
    /// Cloud Code (`v1internal`, pinning `systemInstruction` instead of `cachedContent`).
    pub async fn complete_structured_json(&self, req: &GeminiStructuredRequest) -> Result<String> {
        let sanitized = Self::sanitize_model(req.model.as_deref());
        let primary = self.effective_model_for_auth(&sanitized);
        match self.complete_structured_single(req, &primary).await {
            Ok(res) => Ok(res),
            Err(primary_err) => {
                let err_msg = primary_err.to_string();
                if Self::should_retry_with_fallback(&err_msg) {
                    let mut last_err = primary_err;
                    for &fallback in self.fallback_models() {
                        if fallback == primary {
                            continue;
                        }
                        match self.complete_structured_single(req, fallback).await {
                            Ok(res) => return Ok(res),
                            Err(err) => last_err = err,
                        }
                    }
                    Err(last_err)
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    fn strip_json_markdown_fences(raw: &str) -> &str {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("```json") {
            rest.trim_start().strip_suffix("```").unwrap_or(rest).trim()
        } else if let Some(rest) = trimmed.strip_prefix("```") {
            rest.trim_start().strip_suffix("```").unwrap_or(rest).trim()
        } else {
            trimmed
        }
    }

    async fn complete_structured_single(
        &self,
        req: &GeminiStructuredRequest,
        model_name: &str,
    ) -> Result<String> {
        let contents = vec![ContentMessage {
            role: "user".to_string(),
            parts: vec![ContentPart::Text {
                text: req.prompt.clone(),
            }],
        }];
        let system_instruction = req.system_instruction.as_ref().map(|sys| GeminiSystemInstruction {
            parts: vec![ContentPart::Text { text: sys.clone() }],
        });
        let generation_config = Some(GeminiGenerationConfig {
            temperature: req.temperature.or(Some(0.0)),
            response_mime_type: Some("application/json".to_string()),
            response_schema: Some(req.response_schema.clone()),
            max_output_tokens: req.max_output_tokens,
        });

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let (url, body_json) = match &self.auth {
            GeminiAuth::ApiKey(key) => {
                let hv = HeaderValue::from_str(key).map_err(|e| {
                    HgbError::Authentication(format!("Invalid Gemini API key header: {e}"))
                })?;
                headers.insert("x-goog-api-key", hv);
                let u = format!(
                    "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                    model_name
                );
                let payload = StandardGeminiPayload {
                    contents,
                    system_instruction,
                    generation_config,
                    cached_content: req.cached_content.clone(),
                };
                let body = serde_json::to_string(&payload)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;
                (u, body)
            }
            GeminiAuth::OAuth(mgr) => {
                let mut mgr_clone = mgr.clone();
                let access_token = mgr_clone.get_valid_access_token().await?;
                let auth_header = HeaderValue::from_str(&format!("Bearer {}", access_token))
                    .map_err(|e| HgbError::Authentication(format!("Invalid auth header: {e}")))?;
                headers.insert(AUTHORIZATION, auth_header);
                headers.insert(USER_AGENT, HeaderValue::from_static("antigravity/2.0.0"));

                let u = "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent".to_string();
                let payload = CloudCodeGeminiPayload {
                    project: "",
                    model: model_name,
                    request: StandardGeminiPayload {
                        contents,
                        system_instruction,
                        generation_config,
                        // Explicit cachedContents endpoint is unavailable on v1internal.
                        cached_content: None,
                    },
                };
                let body = serde_json::to_string(&payload)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;
                (u, body)
            }
        };

        let response = self
            .client
            .post(&url)
            .headers(headers)
            .body(body_json)
            .send()
            .await
            .map_err(|e| HgbError::Network(format!("Failed to connect to Gemini API: {e}")))?;

        let status = response.status();
        if !status.is_success() {
            let err_text = response.text().await.unwrap_or_default();
            return Err(HgbError::Network(format!(
                "Gemini API returned HTTP {}: {}",
                status, err_text
            )));
        }

        let resp_json: GeminiOuterResponse = response
            .json()
            .await
            .map_err(|e| HgbError::Serialization(format!("Failed to parse Gemini response: {e}")))?;

        let raw = Self::extract_response_text(resp_json)
            .ok_or_else(|| HgbError::Execution("No output content returned by Gemini".to_string()))?;
        let cleaned = Self::strip_json_markdown_fences(&raw);
        let _: serde_json::Value = serde_json::from_str(cleaned).map_err(|e| {
            HgbError::Serialization(format!("Gemini structured output was not valid JSON: {e}"))
        })?;
        Ok(cleaned.to_string())
    }

    /// Fire-and-forget DNS/TLS/HTTP2 warm-up and OAuth token refresh for Gemini endpoints.
    pub fn prewarm_connection_async() {
        if cfg!(test) || std::env::var("RUST_TEST").is_ok() {
            return;
        }
        if let Ok(mut lock) = LAST_GEMINI_PREWARM.write() {
            if let Some(last) = *lock {
                if last.elapsed() < Duration::from_secs(15) {
                    return;
                }
            }
            *lock = Some(std::time::Instant::now());
        }
        tokio::spawn(async move {
            let client = shared_gemini_client();
            if let Some(prov) = Self::auto_discover() {
                match prov.auth {
                    GeminiAuth::OAuth(mut mgr) => {
                        let _ = mgr.get_valid_access_token().await;
                        let _ = client
                            .head("https://daily-cloudcode-pa.googleapis.com/")
                            .timeout(Duration::from_secs(3))
                            .send()
                            .await;
                    }
                    GeminiAuth::ApiKey(_) => {
                        let _ = client
                            .head("https://generativelanguage.googleapis.com/")
                            .timeout(Duration::from_secs(3))
                            .send()
                            .await;
                    }
                }
            } else {
                let _ = client
                    .head("https://generativelanguage.googleapis.com/")
                    .timeout(Duration::from_secs(3))
                    .send()
                    .await;
            }
        });
    }

    /// Parse a single SSE `data:` line returned by Gemini `:streamGenerateContent?alt=sse`.
    pub fn parse_sse_gemini_chunk(line: &str) -> Option<String> {
        let trimmed = line.trim();
        let data = trimmed.strip_prefix("data:")?.trim();
        if data.is_empty() || data == "[DONE]" {
            return None;
        }
        let parsed: GeminiOuterResponse = serde_json::from_str(data).ok()?;
        Self::extract_response_text(parsed)
    }

    /// Stream Gemini completion tokens live via `:streamGenerateContent?alt=sse`, invoking
    /// `on_delta` as each SSE chunk arrives. Falls back cleanly to fallback models or
    /// `complete_single` if no bytes were emitted yet.
    pub async fn complete_streaming<F: FnMut(&str) + Send>(
        &self,
        prompt: &str,
        model: Option<&str>,
        mut on_delta: F,
    ) -> Result<String> {
        let sanitized = Self::sanitize_model(model);
        let primary = self.effective_model_for_auth(&sanitized);
        match self.complete_streaming_single(prompt, &primary, &mut on_delta).await {
            Ok((text, _emitted)) => Ok(text),
            Err((primary_err, emitted)) => {
                if emitted {
                    return Err(primary_err);
                }
                let err_msg = primary_err.to_string();
                if Self::should_retry_with_fallback(&err_msg) {
                    let mut last_err = primary_err;
                    for &fallback in self.fallback_models() {
                        if fallback == primary {
                            continue;
                        }
                        match self.complete_streaming_single(prompt, fallback, &mut on_delta).await {
                            Ok((res, _)) => return Ok(res),
                            Err((err, fb_emitted)) => {
                                if fb_emitted {
                                    return Err(err);
                                }
                                last_err = err;
                            }
                        }
                    }
                    Err(last_err)
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    async fn complete_streaming_single<F: FnMut(&str) + Send>(
        &self,
        prompt: &str,
        model_name: &str,
        on_delta: &mut F,
    ) -> std::result::Result<(String, bool), (HgbError, bool)> {
        let contents = vec![ContentMessage {
            role: "user".to_string(),
            parts: vec![ContentPart::Text {
                text: prompt.to_string(),
            }],
        }];

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let (url, body_json) = match &self.auth {
            GeminiAuth::ApiKey(key) => {
                if let Ok(hv) = HeaderValue::from_str(key) {
                    headers.insert("x-goog-api-key", hv);
                }
                let u = format!(
                    "https://generativelanguage.googleapis.com/v1beta/models/{}:streamGenerateContent?alt=sse",
                    model_name
                );
                let payload = StandardGeminiPayload::from_contents(contents);
                let body = serde_json::to_string(&payload)
                    .map_err(|e| (HgbError::Serialization(e.to_string()), false))?;
                (u, body)
            }
            GeminiAuth::OAuth(mgr) => {
                let mut mgr_clone = mgr.clone();
                let access_token = mgr_clone
                    .get_valid_access_token()
                    .await
                    .map_err(|e| (e, false))?;
                let auth_header = HeaderValue::from_str(&format!("Bearer {}", access_token))
                    .map_err(|e| (HgbError::Authentication(format!("Invalid auth header: {e}")), false))?;
                headers.insert(AUTHORIZATION, auth_header);
                headers.insert(USER_AGENT, HeaderValue::from_static("antigravity/2.0.0"));

                let u = "https://daily-cloudcode-pa.googleapis.com/v1internal:streamGenerateContent?alt=sse".to_string();
                let payload = CloudCodeGeminiPayload {
                    project: "",
                    model: model_name,
                    request: StandardGeminiPayload::from_contents(contents),
                };
                let body = serde_json::to_string(&payload)
                    .map_err(|e| (HgbError::Serialization(e.to_string()), false))?;
                (u, body)
            }
        };

        let mut response = self
            .client
            .post(&url)
            .headers(headers)
            .body(body_json)
            .send()
            .await
            .map_err(|e| (HgbError::Network(format!("Failed to connect to Gemini API: {e}")), false))?;

        let status = response.status();
        if !status.is_success() {
            let err_text = response.text().await.unwrap_or_default();
            return Err((
                HgbError::Network(format!("Gemini API returned HTTP {}: {}", status, err_text)),
                false,
            ));
        }

        let mut line_buf = Vec::<u8>::new();
        let mut full_text = String::new();
        let mut emitted = false;

        while let Some(bytes) = response
            .chunk()
            .await
            .map_err(|e| (HgbError::Network(format!("Gemini stream read error: {e}")), emitted))?
        {
            line_buf.extend_from_slice(&bytes);
            while let Some(pos) = line_buf.iter().position(|&b| b == b'\n') {
                let raw: Vec<u8> = line_buf.drain(..=pos).collect();
                if let Ok(line) = std::str::from_utf8(&raw) {
                    if let Some(delta) = Self::parse_sse_gemini_chunk(line) {
                        on_delta(&delta);
                        full_text.push_str(&delta);
                        emitted = true;
                    }
                }
            }
        }

        if !line_buf.is_empty() {
            if let Ok(line) = std::str::from_utf8(&line_buf) {
                if let Some(delta) = Self::parse_sse_gemini_chunk(line) {
                    on_delta(&delta);
                    full_text.push_str(&delta);
                    emitted = true;
                }
            }
        }

        if !full_text.is_empty() {
            return Ok((full_text, emitted));
        }

        // If SSE stream returned no parsable frames (e.g. non-SSE proxy), try single-shot once
        match self.complete_single(prompt, model_name).await {
            Ok(txt) => {
                on_delta(&txt);
                Ok((txt, true))
            }
            Err(e) => Err((e, false)),
        }
    }

    /// Multimodal visual completion supporting images encoded as base64 inline payloads
    pub async fn complete_multimodal(
        &self,
        prompt: &str,
        images: &[crate::glance::ImagePayload],
        model: Option<&str>,
    ) -> Result<String> {
        let sanitized = Self::sanitize_model(model);
        let primary = self.effective_model_for_auth(&sanitized);
        match self.complete_multimodal_single(prompt, images, &primary).await {
            Ok(res) => Ok(res),
            Err(primary_err) => {
                let err_msg = primary_err.to_string();
                if Self::should_retry_with_fallback(&err_msg) {
                    let mut last_err = primary_err;
                    for &fallback in self.fallback_models() {
                        if fallback == primary {
                            continue;
                        }
                        match self.complete_multimodal_single(prompt, images, fallback).await {
                            Ok(res) => return Ok(res),
                            Err(err) => last_err = err,
                        }
                    }
                    Err(last_err)
                } else {
                    Err(primary_err)
                }
            }
        }
    }

    async fn complete_multimodal_single(
        &self,
        prompt: &str,
        images: &[crate::glance::ImagePayload],
        model_name: &str,
    ) -> Result<String> {
        let mut parts = Vec::new();

        // 1. Add image inline parts
        for img in images {
            parts.push(ContentPart::InlineData {
                inline_data: InlineDataPart {
                    mime_type: img.mime_type.clone(),
                    data: img.base64_data.clone(),
                },
            });
        }

        // 2. Add text instruction part
        parts.push(ContentPart::Text {
            text: prompt.to_string(),
        });

        let contents = vec![ContentMessage {
            role: "user".to_string(),
            parts,
        }];

        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));

        let (url, body_json) = match &self.auth {
            GeminiAuth::ApiKey(key) => {
                if let Ok(hv) = HeaderValue::from_str(key) {
                    headers.insert("x-goog-api-key", hv);
                }
                let u = format!(
                    "https://generativelanguage.googleapis.com/v1beta/models/{}:generateContent",
                    model_name
                );
                let payload = StandardGeminiPayload::from_contents(contents);
                let body = serde_json::to_string(&payload)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;
                (u, body)
            }
            GeminiAuth::OAuth(mgr) => {
                let mut mgr_clone = mgr.clone();
                let access_token = mgr_clone.get_valid_access_token().await?;
                let auth_header = HeaderValue::from_str(&format!("Bearer {}", access_token))
                    .map_err(|e| HgbError::Authentication(format!("Invalid auth header: {e}")))?;
                headers.insert(AUTHORIZATION, auth_header);
                headers.insert(USER_AGENT, HeaderValue::from_static("antigravity/2.0.0"));

                let u = "https://daily-cloudcode-pa.googleapis.com/v1internal:generateContent".to_string();
                let payload = CloudCodeGeminiPayload {
                    project: "",
                    model: model_name,
                    request: StandardGeminiPayload::from_contents(contents),
                };
                let body = serde_json::to_string(&payload)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;
                (u, body)
            }
        };

        let response = self
            .client
            .post(&url)
            .headers(headers)
            .body(body_json)
            .send()
            .await
            .map_err(|e| HgbError::Network(format!("Failed to connect to Gemini API: {e}")))?;

        let status = response.status();
        if !status.is_success() {
            let err_text = response.text().await.unwrap_or_default();
            return Err(HgbError::Network(format!(
                "Gemini API returned HTTP {}: {}",
                status, err_text
            )));
        }

        let resp_json: GeminiOuterResponse = response
            .json()
            .await
            .map_err(|e| HgbError::Serialization(format!("Failed to parse Gemini response: {e}")))?;

        if let Some(text) = Self::extract_response_text(resp_json) {
            return Ok(text);
        }

        Err(HgbError::Execution("No output content returned by Gemini multimodal model".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oauth_normalizes_preview_model_and_prefixes() {
        let oauth_prov = GeminiProvider::new_with_oauth(GeminiOAuthManager::new());
        assert_eq!(oauth_prov.effective_model_for_auth("gemini-3-flash-preview"), "gemini-3-flash");
        assert_eq!(oauth_prov.effective_model_for_auth("models/gemini-2.5-flash"), "gemini-2.5-flash");

        let key_prov = GeminiProvider::new_with_api_key("test-key");
        assert_eq!(key_prov.effective_model_for_auth("gemini-3-flash-preview"), "gemini-3-flash-preview");
    }

    #[test]
    fn fallback_triggers_on_404_and_503_but_not_401() {
        assert!(GeminiProvider::should_retry_with_fallback(
            "Gemini API returned HTTP 404 Not Found: Requested entity was not found."
        ));
        assert!(GeminiProvider::should_retry_with_fallback(
            "Gemini API returned HTTP 503: MODEL_CAPACITY_EXHAUSTED"
        ));
        assert!(!GeminiProvider::should_retry_with_fallback(
            "Gemini API returned HTTP 401 Unauthorized: Invalid Credentials"
        ));
    }

    #[test]
    fn extract_response_text_skips_thought_parts() {
        let payload = r#"{
            "response": {
                "candidates": [{
                    "content": {
                        "parts": [
                            {"thought": true, "text": "internal chain of thought"},
                            {"thought": false, "text": "Hello from Hagibis"}
                        ]
                    }
                }]
            }
        }"#;
        let parsed: GeminiOuterResponse = serde_json::from_str(payload).unwrap();
        assert_eq!(
            GeminiProvider::extract_response_text(parsed).as_deref(),
            Some("Hello from Hagibis")
        );
    }

    #[test]
    fn parse_sse_gemini_chunk_handles_standard_and_cloudcode() {
        let std_line = r#"data: {"candidates":[{"content":{"parts":[{"text":"hi "}]}}]}"#;
        assert_eq!(GeminiProvider::parse_sse_gemini_chunk(std_line).as_deref(), Some("hi "));

        let cc_line = r#"data: {"response":{"candidates":[{"content":{"parts":[{"thought":true,"text":"think"},{"text":"there"}]}}]}}"#;
        assert_eq!(GeminiProvider::parse_sse_gemini_chunk(cc_line).as_deref(), Some("there"));

        assert_eq!(GeminiProvider::parse_sse_gemini_chunk("data: [DONE]"), None);
        assert_eq!(GeminiProvider::parse_sse_gemini_chunk(": keepalive"), None);
    }

    #[test]
    fn structured_payload_serializes_camel_case_and_omits_none() {
        let plain = StandardGeminiPayload::from_contents(vec![ContentMessage {
            role: "user".to_string(),
            parts: vec![ContentPart::Text { text: "ping".to_string() }],
        }]);
        let plain_val = serde_json::to_value(&plain).unwrap();
        assert!(plain_val.get("systemInstruction").is_none());
        assert!(plain_val.get("generationConfig").is_none());
        assert!(plain_val.get("cachedContent").is_none());

        let rich = StandardGeminiPayload {
            contents: vec![ContentMessage {
                role: "user".to_string(),
                parts: vec![ContentPart::Text { text: "fix".to_string() }],
            }],
            system_instruction: Some(GeminiSystemInstruction {
                parts: vec![ContentPart::Text { text: "strict json".to_string() }],
            }),
            generation_config: Some(GeminiGenerationConfig {
                temperature: Some(0.0),
                response_mime_type: Some("application/json".to_string()),
                response_schema: Some(serde_json::json!({"type": "OBJECT"})),
                max_output_tokens: Some(1024),
            }),
            cached_content: Some("cachedContents/abc123".to_string()),
        };
        let rich_val = serde_json::to_value(&rich).unwrap();
        assert_eq!(rich_val["systemInstruction"]["parts"][0]["text"], "strict json");
        assert_eq!(rich_val["generationConfig"]["responseMimeType"], "application/json");
        assert_eq!(rich_val["generationConfig"]["responseSchema"]["type"], "OBJECT");
        assert_eq!(rich_val["generationConfig"]["maxOutputTokens"], 1024);
        assert_eq!(rich_val["cachedContent"], "cachedContents/abc123");
    }

    #[test]
    fn strip_json_markdown_fences_extracts_clean_json() {
        let fenced = "```json\n{\"action\":\"REWRITE_CODE\"}\n```";
        assert_eq!(
            GeminiProvider::strip_json_markdown_fences(fenced),
            r#"{"action":"REWRITE_CODE"}"#
        );
        let plain = r#"  {"action":"ABORT_ROLLBACK"}  "#;
        assert_eq!(
            GeminiProvider::strip_json_markdown_fences(plain),
            r#"{"action":"ABORT_ROLLBACK"}"#
        );
    }

    #[test]
    fn sanitize_model_blocks_path_traversal_and_query_injection() {
        assert_eq!(
            GeminiProvider::sanitize_model(Some("gemini-2.5-pro")).as_ref(),
            "gemini-2.5-pro"
        );
        assert_eq!(
            GeminiProvider::sanitize_model(Some("models/gemini-2.5-pro")).as_ref(),
            "gemini-2.5-pro"
        );
        assert_eq!(
            GeminiProvider::sanitize_model(Some("gemini-../../files?key=leak")).as_ref(),
            "gemini-2.5-flash"
        );
        assert_eq!(
            GeminiProvider::sanitize_model(Some("models/gemini-foo#bar")).as_ref(),
            "gemini-2.5-flash"
        );
    }
}
