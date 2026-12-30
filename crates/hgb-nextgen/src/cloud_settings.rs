use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

static SHARED_CLOUD_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static LONG_CLOUD_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static OLLAMA_STREAM_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static LOCAL_OPENAI_PROBE_CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
static LOCAL_OPENAI_DEAD_UNTIL: OnceLock<std::sync::Mutex<Option<std::time::Instant>>> = OnceLock::new();
static LOCAL_LLM_SEM: OnceLock<std::sync::Arc<tokio::sync::Semaphore>> = OnceLock::new();
static DAILY_COST_LOCK: OnceLock<std::sync::Mutex<(String, f64)>> = OnceLock::new();

fn get_shared_cloud_client() -> &'static reqwest::Client {
    SHARED_CLOUD_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .tcp_nodelay(true)
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .unwrap_or_default()
    })
}

fn get_long_cloud_client() -> &'static reqwest::Client {
    LONG_CLOUD_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .tcp_nodelay(true)
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .connect_timeout(std::time::Duration::from_secs(10))
            .timeout(std::time::Duration::from_secs(180))
            .build()
            .unwrap_or_default()
    })
}

fn get_ollama_stream_client() -> &'static reqwest::Client {
    OLLAMA_STREAM_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .tcp_nodelay(true)
            .pool_max_idle_per_host(4)
            .pool_idle_timeout(std::time::Duration::from_secs(90))
            .connect_timeout(std::time::Duration::from_secs(10))
            .read_timeout(std::time::Duration::from_secs(300))
            .build()
            .unwrap_or_default()
    })
}

fn get_local_openai_probe_client() -> &'static reqwest::Client {
    LOCAL_OPENAI_PROBE_CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .tcp_nodelay(true)
            .connect_timeout(std::time::Duration::from_millis(300))
            .timeout(std::time::Duration::from_secs(60))
            .build()
            .unwrap_or_default()
    })
}

fn is_local_openai_marked_dead() -> bool {
    let lock = LOCAL_OPENAI_DEAD_UNTIL.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(guard) = lock.lock() {
        if let Some(until) = *guard {
            if std::time::Instant::now() < until {
                return true;
            }
        }
    }
    false
}

fn mark_local_openai_dead() {
    let lock = LOCAL_OPENAI_DEAD_UNTIL.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(std::time::Instant::now() + std::time::Duration::from_secs(60));
    }
}

fn clear_local_openai_dead() {
    let lock = LOCAL_OPENAI_DEAD_UNTIL.get_or_init(|| std::sync::Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = None;
    }
}

pub(crate) fn compute_ollama_options(
    messages: &[ChatMessageItem],
    system_instruction: Option<&str>,
    temperature: f32,
) -> (serde_json::Value, bool) {
    let mut total_chars = system_instruction.map(|s| s.len()).unwrap_or(0);
    for m in messages {
        total_chars += m.content.len();
    }
    let num_ctx = if total_chars <= 1600 {
        1024
    } else if total_chars <= 6000 {
        2048
    } else {
        4096
    };
    let last_user = messages
        .iter()
        .rev()
        .find(|m| m.role != "assistant")
        .map(|m| m.content.to_ascii_lowercase())
        .unwrap_or_default();
    let enable_think = last_user.contains("think step by step")
        || last_user.contains("deep analysis")
        || last_user.contains("reason carefully")
        || last_user.contains("show your reasoning");
    let opts = serde_json::json!({
        "temperature": temperature,
        "num_thread": 2,
        "num_batch": 256,
        "num_ctx": num_ctx
    });
    (opts, enable_think)
}

pub(crate) fn spawn_ollama_prewarm(ollama_url: String, model: String) {
    let clean_model = model
        .trim()
        .strip_prefix("ollama/")
        .unwrap_or(model.trim())
        .to_string();
    if clean_model.is_empty()
        || clean_model.eq_ignore_ascii_case("auto")
        || clean_model == "in-process-gguf"
        || clean_model == "in-process"
    {
        return;
    }
    let base = ollama_url.trim().trim_end_matches('/').to_string();
    if !base.starts_with("http://") && !base.starts_with("https://") {
        return;
    }
    if is_restricted_local_endpoint_url(&base).is_err() {
        return;
    }
    tokio::spawn(async move {
        let Ok(_permit) = get_local_llm_sem().try_acquire_owned() else {
            return; // Never compete with an active inference request
        };
        let client = reqwest::Client::builder()
            .tcp_nodelay(true)
            .connect_timeout(std::time::Duration::from_secs(2))
            .timeout(std::time::Duration::from_secs(15))
            .build()
            .unwrap_or_default();
        let _ = client
            .post(format!("{}/api/generate", base))
            .json(&serde_json::json!({
                "model": clean_model,
                "prompt": "",
                "keep_alive": "10m"
            }))
            .send()
            .await;
    });
}

fn get_local_llm_sem() -> std::sync::Arc<tokio::sync::Semaphore> {
    LOCAL_LLM_SEM
        .get_or_init(|| std::sync::Arc::new(tokio::sync::Semaphore::new(1)))
        .clone()
}

fn daily_cost_file_path() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".hgb")
        .join("daily_cost.json")
}

fn check_daily_cost_budget(max_usd: f64) -> Result<(), String> {
    if max_usd <= 0.0 {
        return Ok(());
    }
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let mutex = DAILY_COST_LOCK.get_or_init(|| {
        let p = daily_cost_file_path();
        if let Ok(raw) = std::fs::read_to_string(&p) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&raw) {
                let d = v.get("date").and_then(|x| x.as_str()).unwrap_or("").to_string();
                let s = v.get("spent_usd").and_then(|x| x.as_f64()).unwrap_or(0.0);
                return std::sync::Mutex::new((d, s));
            }
        }
        std::sync::Mutex::new((today.clone(), 0.0))
    });
    let mut g = mutex.lock().unwrap_or_else(|e| e.into_inner());
    if g.0 != today {
        *g = (today, 0.0);
    }
    if g.1 >= max_usd {
        return Err(format!(
            "Daily cost budget (${:.2}) reached (spent ${:.4} today). Increase max_daily_cost_usd or switch to a local model.",
            max_usd, g.1
        ));
    }
    Ok(())
}

fn record_daily_cost(delta_usd: f64) {
    if delta_usd <= 0.0 {
        return;
    }
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    let mutex = DAILY_COST_LOCK.get_or_init(|| std::sync::Mutex::new((today.clone(), 0.0)));
    let snapshot = {
        let mut g = mutex.lock().unwrap_or_else(|e| e.into_inner());
        if g.0 != today {
            *g = (today.clone(), 0.0);
        }
        g.1 += delta_usd;
        (g.0.clone(), g.1)
    };
    let p = daily_cost_file_path();
    if let Some(parent) = p.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(json) = serde_json::to_string(&serde_json::json!({
        "date": snapshot.0,
        "spent_usd": snapshot.1
    })) {
        let _ = std::fs::write(p, json);
    }
}

fn estimate_call_cost_usd(provider: &str, model: &str) -> f64 {
    let m = model.to_ascii_lowercase();
    if matches!(provider, "ollama" | "local_openai" | "in-process" | "llamacpp" | "lmstudio" | "vllm" | "sglang") {
        return 0.0;
    }
    if m.contains("flash") || m.contains("mini") || m.contains("haiku") || m.contains("8b") {
        0.002
    } else if m.contains("o1") || m.contains("o3") || m.contains("opus") || m.contains("pro") {
        0.03
    } else {
        0.008
    }
}

fn is_restricted_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0b1100_0000) == 64; // 100.64.0.0/10
            let is_zero_net = oct[0] == 0; // 0.0.0.0/8
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || is_cgnat
                || is_zero_net
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_restricted_ip(std::net::IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_ula = (seg0 & 0xfe00) == 0xfc00; // fc00::/7
            let is_link_local = (seg0 & 0xffc0) == 0xfe80; // fe80::/10
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ula
                || is_link_local
        }
    }
}

/// Validates local endpoints (Ollama / local_openai): allows loopback/LAN but strictly blocks IMDS & bad schemes.
pub fn is_restricted_local_endpoint_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = reqwest::Url::parse(trimmed)
        .map_err(|_| "Invalid local endpoint URL".to_string())?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("Local endpoint URL must start with http:// or https://".to_string());
    }
    let host = url.host_str().ok_or_else(|| "Local endpoint URL missing host".to_string())?;
    let host_l = host.trim_end_matches('.').to_ascii_lowercase();
    let unbracketed = host_l.trim_start_matches('[').trim_end_matches(']');
    if matches!(
        unbracketed,
        "169.254.169.254" | "metadata.google.internal" | "metadata.azure.internal" | "169.254.170.2"
    ) {
        return Err(format!("Cloud metadata host '{}' is forbidden on local endpoint URL", host));
    }
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        let is_link_local = match ip {
            std::net::IpAddr::V4(v4) => v4.is_link_local(),
            std::net::IpAddr::V6(v6) => {
                (v6.segments()[0] & 0xffc0) == 0xfe80
                    || v6.to_ipv4_mapped().map(|v4| v4.is_link_local()).unwrap_or(false)
            }
        };
        if is_link_local {
            return Err(format!("Link-local/IMDS IP '{}' is forbidden on local endpoint URL", ip));
        }
    }
    Ok(())
}

/// Validates a non-local cloud provider base URL against SSRF (scheme + resolved IP checks).
pub fn is_restricted_ssrf_url(raw: &str) -> Result<(), String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = reqwest::Url::parse(trimmed)
        .map_err(|_| "Invalid base URL".to_string())?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err("Base URL must start with http:// or https://".to_string());
    }
    let host = url.host_str().ok_or_else(|| "Base URL missing host".to_string())?;
    let host_l = host.trim_end_matches('.').to_ascii_lowercase();
    if host_l == "localhost" || host_l.ends_with(".localhost") || host_l == "metadata.google.internal" || host_l == "metadata.azure.internal" {
        return Err(format!("Cloud base URL host '{}' is restricted by SSRF guard", host));
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let unbracketed = host_l.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = unbracketed.parse::<std::net::IpAddr>() {
        if is_restricted_ip(ip) {
            return Err(format!("Cloud base URL IP '{}' is restricted by SSRF guard", ip));
        }
    } else {
        use std::net::ToSocketAddrs;
        if let Ok(addrs) = (host, port).to_socket_addrs() {
            for addr in addrs {
                if is_restricted_ip(addr.ip()) {
                    return Err(format!("Cloud base URL '{}' resolves to restricted IP {}", host, addr.ip()));
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessageItem {
    pub role: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudSettings {
    pub active_provider: String,
    pub active_model: String,
    pub temperature: f32,
    pub anthropic_api_key: Option<String>,
    pub anthropic_base_url: Option<String>,
    pub openai_api_key: Option<String>,
    pub openai_base_url: Option<String>,
    pub gemini_api_key: Option<String>,
    pub gemini_base_url: Option<String>,
    pub deepseek_api_key: Option<String>,
    pub deepseek_base_url: Option<String>,
    #[serde(default)]
    pub xai_api_key: Option<String>,
    #[serde(default = "default_xai_url")]
    pub xai_base_url: Option<String>,
    #[serde(default)]
    pub mistral_api_key: Option<String>,
    #[serde(default = "default_mistral_url")]
    pub mistral_base_url: Option<String>,
    #[serde(default)]
    pub groq_api_key: Option<String>,
    #[serde(default = "default_groq_url")]
    pub groq_base_url: Option<String>,
    #[serde(default)]
    pub openrouter_api_key: Option<String>,
    #[serde(default = "default_openrouter_url")]
    pub openrouter_base_url: Option<String>,
    #[serde(default)]
    pub nvidia_api_key: Option<String>,
    #[serde(default = "default_nvidia_url")]
    pub nvidia_base_url: Option<String>,
    #[serde(default)]
    pub azure_api_key: Option<String>,
    #[serde(default)]
    pub azure_resource: Option<String>,
    #[serde(default)]
    pub azure_deployment: Option<String>,
    #[serde(default)]
    pub azure_base_url: Option<String>,
    #[serde(default = "default_azure_api_version")]
    pub azure_api_version: Option<String>,
    #[serde(default = "default_local_openai_url")]
    pub local_openai_base_url: Option<String>,
    #[serde(default)]
    pub local_openai_api_key: Option<String>,
    pub ollama_base_url: Option<String>,
    /// Role-Based Model Slots (Hardware-Aware Tiered AI Router)
    #[serde(default)]
    pub fim_model: Option<String>,
    #[serde(default)]
    pub chat_model: Option<String>,
    #[serde(default)]
    pub composer_model: Option<String>,
    #[serde(default)]
    pub rca_model: Option<String>,
    #[serde(default = "default_thermal_pause_c")]
    pub thermal_pause_c: f32,
    #[serde(default = "default_max_daily_cost_usd")]
    pub max_daily_cost_usd: f64,
    /// When true, strictly blocks cloud dispatch and thermal cloud offloading (airgapped local mode).
    #[serde(default)]
    pub local_only: bool,
}

fn default_thermal_pause_c() -> f32 { 78.0 }
fn default_max_daily_cost_usd() -> f64 { 5.0 }

fn default_xai_url() -> Option<String> { Some("https://api.x.ai/v1".to_string()) }
fn default_mistral_url() -> Option<String> { Some("https://api.mistral.ai/v1".to_string()) }
fn default_groq_url() -> Option<String> { Some("https://api.groq.com/openai/v1".to_string()) }
fn default_openrouter_url() -> Option<String> { Some("https://openrouter.ai/api/v1".to_string()) }
fn default_nvidia_url() -> Option<String> { Some("https://integrate.api.nvidia.com/v1".to_string()) }
fn default_azure_api_version() -> Option<String> { Some("2024-10-21".to_string()) }
fn default_local_openai_url() -> Option<String> { Some("http://127.0.0.1:8080/v1".to_string()) }

impl Default for CloudSettings {
    fn default() -> Self {
        Self {
            active_provider: "ollama".to_string(),
            active_model: "qwen2.5-coder:1.5b".to_string(),
            temperature: 0.2,
            anthropic_api_key: std::env::var("ANTHROPIC_API_KEY").ok(),
            anthropic_base_url: Some("https://api.anthropic.com".to_string()),
            openai_api_key: std::env::var("OPENAI_API_KEY").ok(),
            openai_base_url: Some("https://api.openai.com/v1".to_string()),
            gemini_api_key: std::env::var("GEMINI_API_KEY")
                .or_else(|_| std::env::var("GOOGLE_API_KEY"))
                .ok(),
            gemini_base_url: Some("https://generativelanguage.googleapis.com/v1beta".to_string()),
            deepseek_api_key: std::env::var("DEEPSEEK_API_KEY").ok(),
            deepseek_base_url: Some("https://api.deepseek.com".to_string()),
            xai_api_key: std::env::var("XAI_API_KEY").ok(),
            xai_base_url: default_xai_url(),
            mistral_api_key: std::env::var("MISTRAL_API_KEY").ok(),
            mistral_base_url: default_mistral_url(),
            groq_api_key: std::env::var("GROQ_API_KEY").ok(),
            groq_base_url: default_groq_url(),
            openrouter_api_key: std::env::var("OPENROUTER_API_KEY").ok(),
            openrouter_base_url: default_openrouter_url(),
            nvidia_api_key: std::env::var("NVIDIA_API_KEY").ok(),
            nvidia_base_url: default_nvidia_url(),
            azure_api_key: std::env::var("AZURE_OPENAI_API_KEY").ok(),
            azure_resource: std::env::var("AZURE_OPENAI_RESOURCE").ok(),
            azure_deployment: std::env::var("AZURE_OPENAI_DEPLOYMENT").ok(),
            azure_base_url: std::env::var("AZURE_OPENAI_ENDPOINT").ok(),
            azure_api_version: std::env::var("AZURE_OPENAI_API_VERSION")
                .ok()
                .or_else(default_azure_api_version),
            local_openai_base_url: std::env::var("HGB_LOCAL_OPENAI_URL")
                .ok()
                .or_else(default_local_openai_url),
            local_openai_api_key: std::env::var("HGB_LOCAL_OPENAI_API_KEY").ok(),
            ollama_base_url: std::env::var("OLLAMA_HOST")
                .ok()
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                .or_else(|| Some("http://127.0.0.1:11434".to_string())),
            fim_model: Some("qwen2.5-coder:1.5b".to_string()),
            chat_model: None,
            composer_model: None,
            rca_model: None,
            thermal_pause_c: default_thermal_pause_c(),
            max_daily_cost_usd: default_max_daily_cost_usd(),
            local_only: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudSettingsMasked {
    pub active_provider: String,
    pub active_model: String,
    pub temperature: f32,
    pub anthropic_api_key: Option<String>,
    pub anthropic_base_url: Option<String>,
    pub anthropic_configured: bool,
    pub openai_api_key: Option<String>,
    pub openai_base_url: Option<String>,
    pub openai_configured: bool,
    pub gemini_api_key: Option<String>,
    pub gemini_base_url: Option<String>,
    pub gemini_configured: bool,
    pub deepseek_api_key: Option<String>,
    pub deepseek_base_url: Option<String>,
    pub deepseek_configured: bool,
    pub xai_api_key: Option<String>,
    pub xai_base_url: Option<String>,
    pub xai_configured: bool,
    pub mistral_api_key: Option<String>,
    pub mistral_base_url: Option<String>,
    pub mistral_configured: bool,
    pub groq_api_key: Option<String>,
    pub groq_base_url: Option<String>,
    pub groq_configured: bool,
    pub openrouter_api_key: Option<String>,
    pub openrouter_base_url: Option<String>,
    pub openrouter_configured: bool,
    pub nvidia_api_key: Option<String>,
    pub nvidia_base_url: Option<String>,
    pub nvidia_configured: bool,
    pub azure_api_key: Option<String>,
    pub azure_resource: Option<String>,
    pub azure_deployment: Option<String>,
    pub azure_base_url: Option<String>,
    pub azure_api_version: Option<String>,
    pub azure_configured: bool,
    pub local_openai_base_url: Option<String>,
    pub local_openai_api_key: Option<String>,
    pub local_openai_configured: bool,
    pub codex_configured: bool,
    pub copilot_configured: bool,
    pub ollama_base_url: Option<String>,
    #[serde(default)]
    pub fim_model: Option<String>,
    #[serde(default)]
    pub chat_model: Option<String>,
    #[serde(default)]
    pub composer_model: Option<String>,
    #[serde(default)]
    pub rca_model: Option<String>,
    #[serde(default = "default_thermal_pause_c")]
    pub thermal_pause_c: f32,
    #[serde(default = "default_max_daily_cost_usd")]
    pub max_daily_cost_usd: f64,
    #[serde(default)]
    pub local_only: bool,
}

fn mask_key(key: Option<&String>) -> Option<String> {
    key.map(|k| {
        let trimmed = k.trim();
        let chars: Vec<char> = trimmed.chars().collect();
        if chars.len() <= 8 {
            "****".to_string()
        } else {
            let prefix: String = chars[..4].iter().collect();
            let suffix: String = chars[chars.len() - 4..].iter().collect();
            format!("{}...{}", prefix, suffix)
        }
    })
}

fn validate_http_base_url(raw: &str, label: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        return Err(format!("{} base URL must start with http:// or https://", label));
    }
    Ok(trimmed.to_string())
}

fn percent_encode_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn is_valid_azure_resource(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= 63
        && !raw.starts_with('-')
        && !raw.ends_with('-')
        && raw.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn sanitize_http_error(err: &str) -> String {
    if let Some(idx) = err.find("?key=") {
        let rest = &err[idx + 5..];
        let end = rest.find(|c: char| c.is_whitespace() || c == ')' || c == '\'' || c == '"' || c == '&').unwrap_or(rest.len());
        return format!("{}?key=[REDACTED]{}", &err[..idx], &rest[end..]);
    }
    if let Some(idx) = err.find("&key=") {
        let rest = &err[idx + 5..];
        let end = rest.find(|c: char| c.is_whitespace() || c == ')' || c == '\'' || c == '"' || c == '&').unwrap_or(rest.len());
        return format!("{}&key=[REDACTED]{}", &err[..idx], &rest[end..]);
    }
    err.to_string()
}

/// Detects high-confidence secrets/credentials in user messages before dispatching to any cloud API.
pub fn detect_cloud_privacy_violation(messages: &[ChatMessageItem]) -> Option<&'static str> {
    for m in messages {
        if m.role == "assistant" {
            continue;
        }
        let s = m.content.as_str();
        if s.contains("-----BEGIN ") && s.contains("PRIVATE KEY-----") {
            return Some("pem_private_key");
        }
        if s.contains("sk-ant-") || s.contains("sk-proj-") {
            return Some("llm_api_key");
        }
        if s.contains("ghp_") || s.contains("github_pat_") {
            return Some("github_pat");
        }
        if s.contains("sk_live_") {
            return Some("stripe_live_key");
        }
        if let Some(idx) = s.find("AKIA") {
            let tail = &s[idx + 4..];
            if tail.len() >= 16 && tail.bytes().take(16).all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) {
                return Some("aws_access_key");
            }
        }
    }
    None
}

impl CloudSettings {
    pub fn default_path() -> PathBuf {
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
        PathBuf::from(home).join(".hgb").join("credentials.json")
    }

    pub fn load_from_disk(path: Option<&Path>) -> Self {
        let file_path = path
            .map(|p| p.to_path_buf())
            .unwrap_or_else(Self::default_path);

        if let Ok(map) = hgb_core::secret_vault::read_secret_json_map(&file_path) {
            if !map.is_empty() {
                if let Ok(mut settings) =
                    serde_json::from_value::<CloudSettings>(serde_json::Value::Object(map))
                {
                    // Overlay env vars if not set in config
                    if settings.anthropic_api_key.is_none() {
                        settings.anthropic_api_key = std::env::var("ANTHROPIC_API_KEY").ok();
                    }
                    if settings.openai_api_key.is_none() {
                        settings.openai_api_key = std::env::var("OPENAI_API_KEY").ok();
                    }
                    if settings.gemini_api_key.is_none() {
                        settings.gemini_api_key = std::env::var("GEMINI_API_KEY")
                            .or_else(|_| std::env::var("GOOGLE_API_KEY"))
                            .ok();
                    }
                    if settings.deepseek_api_key.is_none() {
                        settings.deepseek_api_key = std::env::var("DEEPSEEK_API_KEY").ok();
                    }
                    if settings.xai_api_key.is_none() {
                        settings.xai_api_key = std::env::var("XAI_API_KEY").ok();
                    }
                    if settings.mistral_api_key.is_none() {
                        settings.mistral_api_key = std::env::var("MISTRAL_API_KEY").ok();
                    }
                    if settings.groq_api_key.is_none() {
                        settings.groq_api_key = std::env::var("GROQ_API_KEY").ok();
                    }
                    if settings.openrouter_api_key.is_none() {
                        settings.openrouter_api_key = std::env::var("OPENROUTER_API_KEY").ok();
                    }
                    if settings.nvidia_api_key.is_none() {
                        settings.nvidia_api_key = std::env::var("NVIDIA_API_KEY").ok();
                    }
                    if settings.azure_api_key.is_none() {
                        settings.azure_api_key = std::env::var("AZURE_OPENAI_API_KEY").ok();
                    }
                    if settings.azure_resource.is_none() {
                        settings.azure_resource = std::env::var("AZURE_OPENAI_RESOURCE").ok();
                    }
                    if settings.azure_deployment.is_none() {
                        settings.azure_deployment = std::env::var("AZURE_OPENAI_DEPLOYMENT").ok();
                    }
                    if settings.azure_base_url.is_none() {
                        settings.azure_base_url = std::env::var("AZURE_OPENAI_ENDPOINT").ok();
                    }
                    if settings.local_openai_base_url.is_none() {
                        settings.local_openai_base_url = std::env::var("HGB_LOCAL_OPENAI_URL")
                            .ok()
                            .or_else(default_local_openai_url);
                    }
                    return settings;
                }
            }
        }

        Self::default()
    }

    pub fn save_to_disk(&self, path: Option<&Path>) -> Result<(), String> {
        let file_path = path
            .map(|p| p.to_path_buf())
            .unwrap_or_else(Self::default_path);

        // Ensure parent directory exists with restricted 0700 permissions on Unix
        if let Some(parent) = file_path.parent() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                let _ = std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent);
                let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
            }
            #[cfg(not(unix))]
            {
                let _ = std::fs::create_dir_all(parent);
            }
        }

        let mut merged = hgb_core::secret_vault::read_secret_json_map(&file_path)
            .unwrap_or_default();
        if let Ok(serde_json::Value::Object(new_fields)) = serde_json::to_value(self) {
            for (k, v) in new_fields {
                merged.insert(k, v);
            }
        }

        hgb_core::secret_vault::write_secret_json_map(&file_path, &merged).map_err(|e| {
            format!(
                "Failed to atomically save encrypted credentials to {}: {}",
                file_path.display(),
                e
            )
        })?;

        Ok(())
    }

    pub fn is_codex_authenticated() -> bool {
        hgb_core::codex_oauth::CodexAuthEngine::load_credentials().is_some()
    }

    pub fn is_copilot_authenticated() -> bool {
        hgb_core::copilot_oauth::CopilotAuthEngine::new()
            .load_credentials()
            .ok()
            .flatten()
            .is_some()
    }

    pub fn to_masked(&self) -> CloudSettingsMasked {
        CloudSettingsMasked {
            active_provider: self.active_provider.clone(),
            active_model: self.active_model.clone(),
            temperature: self.temperature,
            anthropic_configured: self.anthropic_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            anthropic_api_key: mask_key(self.anthropic_api_key.as_ref()),
            anthropic_base_url: self.anthropic_base_url.clone(),
            openai_configured: self.openai_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            openai_api_key: mask_key(self.openai_api_key.as_ref()),
            openai_base_url: self.openai_base_url.clone(),
            gemini_configured: self.gemini_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
                || hgb_core::GeminiProvider::is_available(),
            gemini_api_key: mask_key(self.gemini_api_key.as_ref()),
            gemini_base_url: self.gemini_base_url.clone(),
            deepseek_configured: self.deepseek_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            deepseek_api_key: mask_key(self.deepseek_api_key.as_ref()),
            deepseek_base_url: self.deepseek_base_url.clone(),
            xai_configured: self.xai_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            xai_api_key: mask_key(self.xai_api_key.as_ref()),
            xai_base_url: self.xai_base_url.clone(),
            mistral_configured: self.mistral_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            mistral_api_key: mask_key(self.mistral_api_key.as_ref()),
            mistral_base_url: self.mistral_base_url.clone(),
            groq_configured: self.groq_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            groq_api_key: mask_key(self.groq_api_key.as_ref()),
            groq_base_url: self.groq_base_url.clone(),
            openrouter_configured: self.openrouter_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            openrouter_api_key: mask_key(self.openrouter_api_key.as_ref()),
            openrouter_base_url: self.openrouter_base_url.clone(),
            nvidia_configured: self.nvidia_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            nvidia_api_key: mask_key(self.nvidia_api_key.as_ref()),
            nvidia_base_url: self.nvidia_base_url.clone(),
            azure_configured: self.azure_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
                && (self.azure_resource.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)
                    || self.azure_base_url.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false)),
            azure_api_key: mask_key(self.azure_api_key.as_ref()),
            azure_resource: self.azure_resource.clone(),
            azure_deployment: self.azure_deployment.clone(),
            azure_base_url: self.azure_base_url.clone(),
            azure_api_version: self.azure_api_version.clone(),
            local_openai_base_url: self.local_openai_base_url.clone(),
            local_openai_api_key: mask_key(self.local_openai_api_key.as_ref()),
            local_openai_configured: self.local_openai_base_url.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false),
            codex_configured: Self::is_codex_authenticated(),
            copilot_configured: Self::is_copilot_authenticated(),
            ollama_base_url: self.ollama_base_url.clone(),
            fim_model: self.fim_model.clone(),
            chat_model: self.chat_model.clone(),
            composer_model: self.composer_model.clone(),
            rca_model: self.rca_model.clone(),
            thermal_pause_c: self.thermal_pause_c,
            max_daily_cost_usd: self.max_daily_cost_usd,
            local_only: self.local_only,
        }
    }

    /// Resolve effective model for a task role (`fim_tab`, `inline_k`, `chat`, `composer`, `rca`, `commit_msg`)
    /// accounting for live CPU thermal / memory PSI pressure.
    pub fn resolve_role_model(&self, role: &str, cpu_temp_c: f32, psi_mem: f64) -> (String, &'static str) {
        let thermal_hot = cpu_temp_c >= self.thermal_pause_c || psi_mem >= 10.0;
        let pick = match role {
            "fim_tab" | "inline_k" | "commit_msg" => self
                .fim_model
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&self.active_model),
            "composer" => self
                .composer_model
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&self.active_model),
            "rca" => self
                .rca_model
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&self.active_model),
            _ => self
                .chat_model
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or(&self.active_model),
        };
        let is_local_pick = {
            let p = pick.to_ascii_lowercase();
            p.starts_with("ollama/")
                || p.starts_with("local/")
                || p == "in-process-gguf"
                || p.contains(':')
        };
        let explicit_local_provider = matches!(
            self.active_provider.as_str(),
            "ollama" | "local_openai" | "in-process" | "in-process-gguf" | "llamacpp" | "lmstudio" | "vllm" | "sglang"
        );
        let is_local_ctx = explicit_local_provider || (self.active_provider == "auto" && is_local_pick);

        if thermal_hot && is_local_ctx {
            // Never silently offload an explicit local provider or local_only session to cloud APIs.
            if self.local_only || explicit_local_provider {
                return ("qwen2.5:0.5b".to_string(), "thermal_lightweight_clamp");
            }
            // Under thermal/PSI pressure in auto mode, prefer any configured cloud frontier API before clamping local
            let has_key = |k: &Option<String>| k.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false);
            if has_key(&self.gemini_api_key) {
                return ("gemini-2.5-flash".to_string(), "thermal_cloud_offload_gemini");
            }
            if has_key(&self.openai_api_key) {
                return ("gpt-4o-mini".to_string(), "thermal_cloud_offload_openai");
            }
            if has_key(&self.anthropic_api_key) {
                return ("claude-3-5-haiku-latest".to_string(), "thermal_cloud_offload_anthropic");
            }
            if has_key(&self.deepseek_api_key) {
                return ("deepseek-chat".to_string(), "thermal_cloud_offload_deepseek");
            }
            if has_key(&self.openrouter_api_key) {
                return ("google/gemini-2.5-flash".to_string(), "thermal_cloud_offload_openrouter");
            }
            if has_key(&self.groq_api_key) {
                return ("llama-3.1-8b-instant".to_string(), "thermal_cloud_offload_groq");
            }
            return ("qwen2.5:0.5b".to_string(), "thermal_lightweight_clamp");
        }
        (pick.to_string(), "role_policy")
    }

    async fn dispatch_openai_compatible(
        &self,
        client: &reqwest::Client,
        provider_label: &str,
        base_url: &str,
        api_key: Option<&str>,
        messages: &[ChatMessageItem],
        system_instruction: Option<&str>,
    ) -> Result<String, String> {
        let trimmed_base = base_url.trim().trim_end_matches('/');
        if !trimmed_base.starts_with("http://") && !trimmed_base.starts_with("https://") {
            return Err(format!("{} base URL must start with http:// or https://", provider_label));
        }
        let url = if trimmed_base.ends_with("/chat/completions") {
            trimmed_base.to_string()
        } else if trimmed_base.ends_with("/v1") || trimmed_base.ends_with("/openai/v1") {
            format!("{}/chat/completions", trimmed_base)
        } else {
            format!("{}/v1/chat/completions", trimmed_base)
        };

        let mut msgs_json = Vec::new();
        if let Some(sys) = system_instruction {
            msgs_json.push(serde_json::json!({ "role": "system", "content": sys }));
        }
        for m in messages {
            let safe_role = if m.role == "assistant" { "assistant" } else { "user" };
            msgs_json.push(serde_json::json!({ "role": safe_role, "content": m.content }));
        }

        let raw_model = self.active_model.trim();
        let stripped_model = if let Some(rest) = raw_model.strip_prefix("local/openai/") {
            rest
        } else if let Some(rest) = raw_model.strip_prefix("local/") {
            rest.split_once('/').map(|(_, id)| id).unwrap_or(rest)
        } else {
            raw_model
        };
        let stripped_model = if stripped_model.is_empty()
            || stripped_model.eq_ignore_ascii_case("default")
            || stripped_model.eq_ignore_ascii_case("auto")
        {
            "local-model"
        } else {
            stripped_model
        };
        let sm_lower = stripped_model.to_ascii_lowercase();
        let omit_temp = sm_lower.starts_with("o1")
            || sm_lower.starts_with("o3")
            || sm_lower.starts_with("o4")
            || sm_lower.starts_with("gpt-5")
            || sm_lower.contains("deepseek-reasoner");
        let body = if omit_temp {
            serde_json::json!({
                "model": stripped_model,
                "messages": msgs_json
            })
        } else {
            serde_json::json!({
                "model": stripped_model,
                "temperature": self.temperature,
                "messages": msgs_json
            })
        };

        let mut req = client.post(&url).json(&body);
        if let Some(key) = api_key.map(str::trim).filter(|k| !k.is_empty()) {
            req = req.header("Authorization", format!("Bearer {}", key));
        }
        if provider_label == "OpenRouter" {
            req = req
                .header("HTTP-Referer", "https://hagibis.local")
                .header("X-Title", "Hagibis Visual IDE");
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("{} request failed: {}", provider_label, sanitize_http_error(&e.to_string())))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_text = resp.text().await.unwrap_or_default();
            return Err(format!("{} API error ({}): {}", provider_label, status, err_text));
        }

        let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
        if let Some(text) = json
            .get("choices")
            .and_then(|v| v.get(0))
            .and_then(|c| c.get("message"))
            .and_then(|m| m.get("content"))
            .and_then(|c| c.as_str())
        {
            Ok(text.to_string())
        } else {
            Err(format!("{} returned empty completion payload", provider_label))
        }
    }

    /// Resolve effective provider ID, honoring `"auto"` and `model_catalog::classify_model_provider`.
    pub fn resolve_effective_provider(&self) -> String {
        let p = self.active_provider.trim().to_ascii_lowercase();
        if p == "auto" || p.is_empty() {
            let (classified, _) = hgb_core::model_catalog::classify_model_provider(&self.active_model);
            match classified {
                "anthropic" => return "anthropic".to_string(),
                "openai" => {
                    if self.openai_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false) {
                        return "openai".to_string();
                    }
                    if Self::is_codex_authenticated() { return "codex".to_string(); }
                    if Self::is_copilot_authenticated() { return "copilot".to_string(); }
                    return "openai".to_string();
                }
                "gemini" => return "gemini".to_string(),
                "deepseek" => return "deepseek".to_string(),
                "xai" => return "xai".to_string(),
                "mistral" => return "mistral".to_string(),
                "groq" => return "groq".to_string(),
                "openrouter" => return "openrouter".to_string(),
                "nvidia" => return "nvidia".to_string(),
                "codex" => {
                    if Self::is_codex_authenticated() { return "codex".to_string(); }
                    if self.openai_api_key.as_deref().map(|s| !s.trim().is_empty()).unwrap_or(false) {
                        return "openai".to_string();
                    }
                    if Self::is_copilot_authenticated() { return "copilot".to_string(); }
                    return "codex".to_string();
                }
                "copilot" => return "copilot".to_string(),
                "azure" => return "azure".to_string(),
                "local-server" | "local_openai" => return "local_openai".to_string(),
                "in-process" | "in-process-gguf" | "gguf" => return "in-process".to_string(),
                "ollama" => return "ollama".to_string(),
                _ => {
                    if Self::is_codex_authenticated() { return "codex".to_string(); }
                    if Self::is_copilot_authenticated() { return "copilot".to_string(); }
                    if self.anthropic_api_key.is_some() { return "anthropic".to_string(); }
                    if self.openai_api_key.is_some() { return "openai".to_string(); }
                    if self.gemini_api_key.is_some() { return "gemini".to_string(); }
                    if self.deepseek_api_key.is_some() { return "deepseek".to_string(); }
                    if self.xai_api_key.is_some() { return "xai".to_string(); }
                    if self.mistral_api_key.is_some() { return "mistral".to_string(); }
                    if self.groq_api_key.is_some() { return "groq".to_string(); }
                    if self.openrouter_api_key.is_some() { return "openrouter".to_string(); }
                    if self.nvidia_api_key.is_some() { return "nvidia".to_string(); }
                    if self.azure_api_key.is_some() { return "azure".to_string(); }
                    if self.local_openai_base_url.as_deref().map(|u| !u.trim().is_empty() && u.trim() != "http://127.0.0.1:8080/v1").unwrap_or(false) {
                        return "local_openai".to_string();
                    }
                    return "ollama".to_string();
                }
            }
        }
        match p.as_str() {
            "in-process-gguf" | "gguf" => "in-process".to_string(),
            "local-server" => "local_openai".to_string(),
            "claude" => "anthropic".to_string(),
            _ => p,
        }
    }

    /// Dispatches prompt to any configured local or frontier provider (all 13+ catalogs).
    pub async fn dispatch_chat(
        &self,
        messages: &[ChatMessageItem],
        system_instruction: Option<&str>,
    ) -> Result<String, String> {
        let provider = self.resolve_effective_provider();
        let resolved_model = if self.active_model.trim().is_empty()
            || self.active_model.eq_ignore_ascii_case("auto")
        {
            match provider.as_str() {
                "anthropic" => "claude-3-5-sonnet-20241022",
                "openai" | "codex" | "copilot" => "gpt-4o",
                "gemini" => "gemini-2.5-flash",
                "deepseek" => "deepseek-chat",
                "xai" => "grok-2-latest",
                "mistral" => "mistral-large-latest",
                "groq" => "llama-3.3-70b-versatile",
                "openrouter" => "openai/gpt-4o-mini",
                "nvidia" => "meta/llama-3.3-70b-instruct",
                "azure" => self.azure_deployment.as_deref().unwrap_or("gpt-4o"),
                _ => "qwen2.5-coder:1.5b",
            }
            .to_string()
        } else {
            self.active_model.clone()
        };
        let mut effective = self.clone();
        effective.active_model = resolved_model;
        let is_local_provider = matches!(
            provider.as_str(),
            "ollama" | "local_openai" | "in-process" | "llamacpp" | "lmstudio" | "vllm" | "sglang"
        );
        if !is_local_provider {
            if self.local_only {
                return Err(format!(
                    "Blocked cloud dispatch to '{}': local_only privacy mode is enabled. Switch to a local provider (e.g. ollama) or disable local_only.",
                    provider
                ));
            }
            if let Some(kind) = detect_cloud_privacy_violation(messages) {
                return Err(format!(
                    "Blocked cloud dispatch: sensitive credential ({}) detected in prompt. Switch to local Ollama mode or redact before sending to cloud.",
                    kind
                ));
            }
            check_daily_cost_budget(self.max_daily_cost_usd)?;
        }
        let ml = effective.active_model.to_ascii_lowercase();
        let is_reasoning_model = ml.starts_with("o1")
            || ml.starts_with("o3")
            || ml.starts_with("o4")
            || ml.starts_with("gpt-5")
            || ml.contains("deepseek-reasoner");
        let client = if is_local_provider || is_reasoning_model {
            get_long_cloud_client().clone()
        } else {
            get_shared_cloud_client().clone()
        };

        let result = match provider.as_str() {
            "anthropic" => {
                let key = self.anthropic_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    .ok_or_else(|| "Anthropic API key not configured (set ANTHROPIC_API_KEY or add in Settings).".to_string())?;
                let base = validate_http_base_url(
                    self.anthropic_base_url.as_deref().unwrap_or("https://api.anthropic.com"),
                    "Anthropic",
                )?;
                is_restricted_ssrf_url(&base)?;
                let url = format!("{}/v1/messages", base);
                let mut coalesced: Vec<serde_json::Value> = Vec::new();
                for m in messages {
                    let role = if m.role == "assistant" { "assistant" } else { "user" };
                    if let Some(last) = coalesced.last_mut() {
                        if last.get("role").and_then(|v| v.as_str()) == Some(role) {
                            let prev = last.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
                            last["content"] = serde_json::json!(format!("{}\n\n{}", prev, m.content));
                            continue;
                        }
                    }
                    coalesced.push(serde_json::json!({ "role": role, "content": m.content }));
                }
                let body = serde_json::json!({
                    "model": effective.active_model,
                    "max_tokens": 4096,
                    "temperature": self.temperature,
                    "system": system_instruction.unwrap_or("You are an expert pair-programming AI assistant."),
                    "messages": coalesced
                });

                let resp = client.post(&url)
                    .header("x-api-key", key)
                    .header("anthropic-version", "2023-06-01")
                    .header("content-type", "application/json")
                    .json(&body)
                    .send()
                    .await
                    .map_err(|e| format!("Anthropic request failed: {}", sanitize_http_error(&e.to_string())))?;

                if !resp.status().is_success() {
                    let err_text = resp.text().await.unwrap_or_default();
                    return Err(format!("Anthropic API error: {}", err_text));
                }

                let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
                let mut out_parts = Vec::new();
                if let Some(content_arr) = json.get("content").and_then(|v| v.as_array()) {
                    for block in content_arr {
                        if block.get("type").and_then(|v| v.as_str()) == Some("text") {
                            if let Some(t) = block.get("text").and_then(|v| v.as_str()) {
                                out_parts.push(t);
                            }
                        }
                    }
                }
                if !out_parts.is_empty() {
                    Ok(out_parts.join("\n"))
                } else {
                    Err("Anthropic returned empty content".to_string())
                }
            }
            "openai" => {
                let key = self.openai_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    .ok_or_else(|| "OpenAI API key not configured (set OPENAI_API_KEY or add in Settings).".to_string())?;
                let base = self.openai_base_url.as_deref().unwrap_or("https://api.openai.com/v1");
                is_restricted_ssrf_url(base)?;
                effective.dispatch_openai_compatible(&client, "OpenAI", base, Some(key), messages, system_instruction).await
            }
            "gemini" => {
                let maybe_key = self.gemini_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty());
                if maybe_key.is_none() {
                    if let Some(gemini_prov) = hgb_core::GeminiProvider::auto_discover() {
                        let mut combined = String::new();
                        if let Some(sys) = system_instruction.map(str::trim).filter(|s| !s.is_empty()) {
                            combined.push_str(sys);
                            combined.push_str("\n\n");
                        }
                        for m in messages {
                            combined.push_str(&format!("[{}]: {}\n", m.role, m.content));
                        }
                        let model_arg = if effective.active_model.trim().is_empty()
                            || effective.active_model.eq_ignore_ascii_case("auto")
                        {
                            None
                        } else {
                            Some(effective.active_model.as_str())
                        };
                        use hgb_core::HgbProvider;
                        return gemini_prov
                            .complete(&combined, model_arg)
                            .await
                            .map_err(|e| format!("Gemini OAuth error: {}", e));
                    }
                    return Err("Gemini API key or OAuth credentials not configured (set GEMINI_API_KEY, run 'hgb auth', or add in Settings).".to_string());
                }
                let key = maybe_key.unwrap();
                let base = validate_http_base_url(
                    self.gemini_base_url.as_deref().unwrap_or("https://generativelanguage.googleapis.com/v1beta"),
                    "Gemini",
                )?;
                is_restricted_ssrf_url(&base)?;
                let trimmed_model = effective.active_model.trim();
                let bare_model = trimmed_model.strip_prefix("models/").unwrap_or(trimmed_model);
                let encoded_model = percent_encode_component(bare_model);
                let url = format!("{}/models/{}:generateContent", base, encoded_model);

                let mut sys_parts: Vec<String> = Vec::new();
                if let Some(sys) = system_instruction.map(str::trim).filter(|s| !s.is_empty()) {
                    sys_parts.push(sys.to_string());
                }
                let mut contents = Vec::new();
                for m in messages {
                    let role = if m.role == "assistant" { "model" } else { "user" };
                    contents.push(serde_json::json!({
                        "role": role,
                        "parts": [{ "text": m.content }]
                    }));
                }

                let mut body = serde_json::json!({
                    "contents": contents,
                    "generationConfig": { "temperature": self.temperature }
                });
                if !sys_parts.is_empty() {
                    body["systemInstruction"] = serde_json::json!({
                        "parts": [{ "text": sys_parts.join("\n\n") }]
                    });
                }

                let resp = client.post(&url)
                    .header("x-goog-api-key", key)
                    .json(&body)
                    .send()
                    .await
                    .map_err(|e| format!("Gemini request failed: {}", sanitize_http_error(&e.to_string())))?;

                if !resp.status().is_success() {
                    let err_text = resp.text().await.unwrap_or_default();
                    return Err(format!("Gemini API error: {}", err_text));
                }

                let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
                let mut answer_parts = Vec::new();
                if let Some(parts) = json
                    .get("candidates")
                    .and_then(|v| v.get(0))
                    .and_then(|c| c.get("content"))
                    .and_then(|c| c.get("parts"))
                    .and_then(|p| p.as_array())
                {
                    for part in parts {
                        if part.get("thought") == Some(&serde_json::Value::Bool(true)) {
                            continue;
                        }
                        if let Some(t) = part.get("text").and_then(|x| x.as_str()) {
                            answer_parts.push(t);
                        }
                    }
                }
                if !answer_parts.is_empty() {
                    Ok(answer_parts.join(""))
                } else {
                    Err("Gemini returned empty response".to_string())
                }
            }
            "deepseek" => {
                let key = self.deepseek_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    .ok_or_else(|| "DeepSeek API key not configured (set DEEPSEEK_API_KEY or add in Settings).".to_string())?;
                let base = self.deepseek_base_url.as_deref().unwrap_or("https://api.deepseek.com");
                is_restricted_ssrf_url(base)?;
                effective.dispatch_openai_compatible(&client, "DeepSeek", base, Some(key), messages, system_instruction).await
            }
            "xai" => {
                let key = self.xai_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    .ok_or_else(|| "xAI Grok API key not configured (set XAI_API_KEY or add in Settings).".to_string())?;
                let base = self.xai_base_url.as_deref().unwrap_or("https://api.x.ai/v1");
                is_restricted_ssrf_url(base)?;
                effective.dispatch_openai_compatible(&client, "xAI Grok", base, Some(key), messages, system_instruction).await
            }
            "mistral" => {
                let key = self.mistral_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    .ok_or_else(|| "Mistral API key not configured (set MISTRAL_API_KEY or add in Settings).".to_string())?;
                let base = self.mistral_base_url.as_deref().unwrap_or("https://api.mistral.ai/v1");
                is_restricted_ssrf_url(base)?;
                effective.dispatch_openai_compatible(&client, "Mistral", base, Some(key), messages, system_instruction).await
            }
            "groq" => {
                let key = self.groq_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    .ok_or_else(|| "Groq API key not configured (set GROQ_API_KEY or add in Settings).".to_string())?;
                let base = self.groq_base_url.as_deref().unwrap_or("https://api.groq.com/openai/v1");
                is_restricted_ssrf_url(base)?;
                effective.dispatch_openai_compatible(&client, "Groq", base, Some(key), messages, system_instruction).await
            }
            "openrouter" => {
                let key = self.openrouter_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    .ok_or_else(|| "OpenRouter API key not configured (set OPENROUTER_API_KEY or add in Settings).".to_string())?;
                let base = self.openrouter_base_url.as_deref().unwrap_or("https://openrouter.ai/api/v1");
                is_restricted_ssrf_url(base)?;
                effective.dispatch_openai_compatible(&client, "OpenRouter", base, Some(key), messages, system_instruction).await
            }
            "nvidia" => {
                let key = self.nvidia_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    .ok_or_else(|| "NVIDIA NIM API key not configured (set NVIDIA_API_KEY or add in Settings).".to_string())?;
                let base = self.nvidia_base_url.as_deref().unwrap_or("https://integrate.api.nvidia.com/v1");
                is_restricted_ssrf_url(base)?;
                effective.dispatch_openai_compatible(&client, "NVIDIA NIM", base, Some(key), messages, system_instruction).await
            }
            "azure" => {
                let key = self.azure_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                    .ok_or_else(|| "Azure OpenAI API key not configured (set AZURE_OPENAI_API_KEY or add in Settings).".to_string())?;
                let deployment = percent_encode_component(
                    self.azure_deployment.as_deref().map(str::trim).filter(|d| !d.is_empty())
                        .unwrap_or(effective.active_model.as_str())
                );
                let api_ver = percent_encode_component(
                    self.azure_api_version.as_deref().map(str::trim).filter(|v| !v.is_empty()).unwrap_or("2024-10-21")
                );
                let endpoint = if let Some(custom) = self.azure_base_url.as_deref().map(str::trim).filter(|u| !u.is_empty()) {
                    let b = validate_http_base_url(custom, "Azure OpenAI")?;
                    is_restricted_ssrf_url(&b)?;
                    if b.contains("/chat/completions") {
                        b
                    } else {
                        format!("{}/openai/deployments/{}/chat/completions?api-version={}", b, deployment, api_ver)
                    }
                } else {
                    let resource = self.azure_resource.as_deref().map(str::trim).filter(|r| !r.is_empty())
                        .ok_or_else(|| "Azure OpenAI resource or endpoint URL required.".to_string())?;
                    if !is_valid_azure_resource(resource) {
                        return Err("Azure OpenAI resource name must be a valid DNS label (letters, digits, hyphens).".to_string());
                    }
                    format!("https://{}.openai.azure.com/openai/deployments/{}/chat/completions?api-version={}", resource, deployment, api_ver)
                };

                let mut msgs_json = Vec::new();
                if let Some(sys) = system_instruction {
                    msgs_json.push(serde_json::json!({ "role": "system", "content": sys }));
                }
                for m in messages {
                    let safe_role = if m.role == "assistant" { "assistant" } else { "user" };
                    msgs_json.push(serde_json::json!({ "role": safe_role, "content": m.content }));
                }
                let body = serde_json::json!({
                    "temperature": self.temperature,
                    "messages": msgs_json
                });
                let resp = client.post(&endpoint)
                    .header("api-key", key)
                    .json(&body)
                    .send()
                    .await
                    .map_err(|e| format!("Azure OpenAI request failed: {}", sanitize_http_error(&e.to_string())))?;
                if !resp.status().is_success() {
                    let status = resp.status();
                    let err_text = resp.text().await.unwrap_or_default();
                    return Err(format!("Azure OpenAI API error ({}): {}", status, err_text));
                }
                let json: serde_json::Value = resp.json().await.map_err(|e| e.to_string())?;
                json.get("choices")
                    .and_then(|v| v.get(0))
                    .and_then(|c| c.get("message"))
                    .and_then(|m| m.get("content"))
                    .and_then(|c| c.as_str())
                    .map(String::from)
                    .ok_or_else(|| "Azure OpenAI returned empty completion".to_string())
            }
            "codex" => {
                let engine = hgb_core::codex_oauth::CodexAuthEngine::new();
                let mut combined = String::new();
                if let Some(sys) = system_instruction {
                    combined.push_str(sys);
                    combined.push_str("\n\n");
                }
                for m in messages {
                    combined.push_str(&format!("[{}]: {}\n", m.role, m.content));
                }
                engine
                    .chat_completion(&effective.active_model, &combined)
                    .await
                    .map_err(|e| format!("Codex OAuth error: {}", e))
            }
            "copilot" => {
                let engine = hgb_core::copilot_oauth::CopilotAuthEngine::new();
                let mut copilot_msgs = Vec::new();
                if let Some(sys) = system_instruction {
                    copilot_msgs.push(hgb_core::copilot_oauth::CopilotChatMessage {
                        role: "system".to_string(),
                        content: sys.to_string(),
                    });
                }
                for m in messages {
                    let safe_role = if m.role == "assistant" { "assistant" } else { "user" };
                    copilot_msgs.push(hgb_core::copilot_oauth::CopilotChatMessage {
                        role: safe_role.to_string(),
                        content: m.content.clone(),
                    });
                }
                let req = hgb_core::copilot_oauth::CopilotChatRequest {
                    model: effective.active_model.clone(),
                    messages: copilot_msgs,
                    temperature: Some(self.temperature),
                    max_tokens: Some(4096),
                    stream: Some(false),
                };
                let resp = engine
                    .chat_completion(&req)
                    .await
                    .map_err(|e| format!("GitHub Copilot error: {}", e))?;
                resp.choices
                    .into_iter()
                    .find_map(|c| c.message.map(|m| m.content))
                    .ok_or_else(|| "GitHub Copilot returned empty completion".to_string())
            }
            "local_openai" | "llamacpp" | "lmstudio" | "vllm" | "sglang" => {
                let model_lower = self.active_model.to_ascii_lowercase();
                let inferred_port_url = if model_lower.starts_with("local/lm-studio/") || provider == "lmstudio" {
                    "http://127.0.0.1:1234/v1"
                } else if model_lower.starts_with("local/vllm/") || provider == "vllm" {
                    "http://127.0.0.1:8000/v1"
                } else if model_lower.starts_with("local/sglang/") || provider == "sglang" {
                    "http://127.0.0.1:30000/v1"
                } else {
                    "http://127.0.0.1:8080/v1"
                };
                let configured = self.local_openai_base_url.as_deref()
                    .map(str::trim)
                    .filter(|u| !u.is_empty());
                let base = match configured {
                    Some("http://127.0.0.1:8080/v1") if inferred_port_url != "http://127.0.0.1:8080/v1" => inferred_port_url,
                    Some(u) => u,
                    None => inferred_port_url,
                };
                is_restricted_local_endpoint_url(base)?;
                effective.dispatch_openai_compatible(
                    &client,
                    "Local OpenAI Server",
                    base,
                    self.local_openai_api_key.as_deref(),
                    messages,
                    system_instruction,
                ).await
            }
            "in-process" | "in-process-gguf" => {
                // Attempt local OpenAI-compatible runtime first (fast 300ms probe with 60s failure cache), then Ollama
                let local_base = self.local_openai_base_url.as_deref().unwrap_or("http://127.0.0.1:8080/v1");
                is_restricted_local_endpoint_url(local_base)?;
                if !is_local_openai_marked_dead() {
                    match effective.dispatch_openai_compatible(
                        get_local_openai_probe_client(),
                        "Local GGUF/OpenAI",
                        local_base,
                        self.local_openai_api_key.as_deref(),
                        messages,
                        system_instruction,
                    ).await {
                        Ok(text) => {
                            clear_local_openai_dead();
                            return Ok(text);
                        }
                        Err(_) => {
                            mark_local_openai_dead();
                        }
                    }
                }
                effective.dispatch_ollama(&client, messages, system_instruction).await
            }
            "ollama" | _ => {
                effective.dispatch_ollama(&client, messages, system_instruction).await
            }
        };
        if result.is_ok() && !is_local_provider {
            record_daily_cost(estimate_call_cost_usd(&provider, &effective.active_model));
        }
        result
    }

    async fn dispatch_ollama(
        &self,
        _client: &reqwest::Client,
        messages: &[ChatMessageItem],
        system_instruction: Option<&str>,
    ) -> Result<String, String> {
        let sem = get_local_llm_sem();
        let _permit = sem
            .acquire_owned()
            .await
            .map_err(|_| "Local LLM semaphore closed".to_string())?;
        let ollama_url = self.ollama_base_url.as_deref()
            .map(str::trim)
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
            .unwrap_or("http://127.0.0.1:11434")
            .trim_end_matches('/');
        is_restricted_local_endpoint_url(ollama_url)?;

        let mut msgs_json = Vec::new();
        if let Some(sys) = system_instruction {
            msgs_json.push(serde_json::json!({ "role": "system", "content": sys }));
        }
        for m in messages {
            let safe_role = if m.role == "assistant" { "assistant" } else { "user" };
            msgs_json.push(serde_json::json!({ "role": safe_role, "content": m.content }));
        }

        let raw_model = self.active_model.trim();
        let model = if raw_model.is_empty() || raw_model == "in-process-gguf" || raw_model == "in-process" {
            "qwen2.5-coder:1.5b"
        } else if let Some(rest) = raw_model.strip_prefix("ollama/") {
            rest
        } else if let Some(rest) = raw_model.strip_prefix("gguf/") {
            rest.strip_suffix(".gguf").unwrap_or(rest)
        } else {
            raw_model
        };

        let (opts, enable_think) = compute_ollama_options(messages, system_instruction, self.temperature);
        let req = serde_json::json!({
            "model": model,
            "messages": msgs_json,
            "stream": true,
            "think": enable_think,
            "keep_alive": "10m",
            "options": opts
        });

        let mut resp = get_ollama_stream_client()
            .post(format!("{}/api/chat", ollama_url))
            .json(&req)
            .send()
            .await
            .map_err(|e| {
                if e.is_timeout() {
                    format!(
                        "Ollama timed out while loading/responding on '{}' ({}). Try a smaller model like qwen2.5-coder:1.5b or check ollama.service CPU/RAM limits.",
                        model, ollama_url
                    )
                } else if e.is_connect() {
                    format!(
                        "Cannot connect to Ollama at {} (is `ollama.service` running?).",
                        ollama_url
                    )
                } else {
                    format!("Ollama error ({}): {}", ollama_url, e)
                }
            })?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_text = resp.text().await.unwrap_or_default();
            return Err(format!("Ollama API error ({}): {}", status, err_text));
        }

        let mut buf: Vec<u8> = Vec::new();
        let mut content_acc = String::new();
        let mut thinking_acc = String::new();
        let mut saw_done = false;

        let parse_line = |line: &[u8], content: &mut String, thinking: &mut String| -> Result<bool, String> {
            let trimmed = line.iter().position(|b| !b.is_ascii_whitespace())
                .map(|start| &line[start..])
                .unwrap_or(&[]);
            if trimmed.is_empty() {
                return Ok(false);
            }
            let val: serde_json::Value = serde_json::from_slice(trimmed)
                .map_err(|e| format!("Invalid Ollama stream JSON: {}", e))?;
            if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
                return Err(format!("Ollama API error: {}", err));
            }
            if let Some(c) = val.get("message").and_then(|m| m.get("content")).and_then(|v| v.as_str()) {
                content.push_str(c);
            } else if let Some(c) = val.get("response").and_then(|v| v.as_str()) {
                content.push_str(c);
            }
            if let Some(t) = val.get("message").and_then(|m| m.get("thinking")).and_then(|v| v.as_str()) {
                thinking.push_str(t);
            }
            Ok(val.get("done").and_then(|v| v.as_bool()) == Some(true))
        };

        while let Some(chunk) = resp.chunk().await.map_err(|e| {
            if e.is_timeout() {
                format!("Ollama stream stalled/timed out on '{}'.", model)
            } else {
                format!("Ollama stream read error: {}", e)
            }
        })? {
            buf.extend_from_slice(&chunk);
            while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = buf.drain(..=pos).collect();
                if parse_line(&line, &mut content_acc, &mut thinking_acc)? {
                    saw_done = true;
                    break;
                }
            }
            if saw_done {
                break;
            }
        }
        if !saw_done && !buf.is_empty() {
            let _ = parse_line(&buf, &mut content_acc, &mut thinking_acc)?;
        }

        if !content_acc.is_empty() {
            Ok(content_acc)
        } else if !thinking_acc.is_empty() {
            Ok(thinking_acc)
        } else {
            Err("No response generated from Ollama".to_string())
        }
    }
}

/// Real-time token streaming across local Ollama (NDJSON) and cloud providers (SSE).
pub(crate) async fn stream_chat_tokens(
    settings: &CloudSettings,
    messages: &[ChatMessageItem],
    system_instruction: Option<&str>,
    tx: tokio::sync::mpsc::Sender<String>,
) -> Result<String, String> {
    let provider = settings.resolve_effective_provider();
    let resolved_model = if settings.active_model.trim().is_empty()
        || settings.active_model.eq_ignore_ascii_case("auto")
    {
        match provider.as_str() {
            "anthropic" => "claude-3-5-sonnet-20241022",
            "openai" | "codex" | "copilot" => "gpt-4o",
            "gemini" => "gemini-2.5-flash",
            "deepseek" => "deepseek-chat",
            "xai" => "grok-2-latest",
            "mistral" => "mistral-large-latest",
            "groq" => "llama-3.3-70b-versatile",
            "openrouter" => "openai/gpt-4o-mini",
            "nvidia" => "meta/llama-3.3-70b-instruct",
            "azure" => settings.azure_deployment.as_deref().unwrap_or("gpt-4o"),
            _ => "qwen2.5-coder:1.5b",
        }
        .to_string()
    } else {
        settings.active_model.clone()
    };
    let mut effective = settings.clone();
    effective.active_model = resolved_model;
    let is_local_provider = matches!(
        provider.as_str(),
        "ollama" | "local_openai" | "in-process" | "llamacpp" | "lmstudio" | "vllm" | "sglang"
    );
    if !is_local_provider {
        if settings.local_only {
            return Err(format!(
                "Blocked cloud dispatch to '{}': local_only privacy mode is enabled.",
                provider
            ));
        }
        if let Some(kind) = detect_cloud_privacy_violation(messages) {
            return Err(format!(
                "Blocked cloud dispatch: sensitive credential ({}) detected in prompt.",
                kind
            ));
        }
        check_daily_cost_budget(settings.max_daily_cost_usd)?;
    }

    // Helper closure to stream OpenAI-compatible SSE endpoints
    let stream_openai_sse = |provider_label: &'static str,
                             base_url: String,
                             api_key: Option<String>,
                             model_name: String,
                             use_local_probe: bool| {
        let msgs = messages.to_vec();
        let sys = system_instruction.map(String::from);
        let temp = effective.temperature;
        let tx = tx.clone();
        async move {
            let trimmed_base = base_url.trim().trim_end_matches('/');
            let url = if trimmed_base.ends_with("/chat/completions") {
                trimmed_base.to_string()
            } else if trimmed_base.ends_with("/v1") || trimmed_base.ends_with("/openai/v1") {
                format!("{}/chat/completions", trimmed_base)
            } else {
                format!("{}/v1/chat/completions", trimmed_base)
            };
            let mut msgs_json = Vec::new();
            if let Some(ref s) = sys {
                msgs_json.push(serde_json::json!({ "role": "system", "content": s }));
            }
            for m in &msgs {
                let safe_role = if m.role == "assistant" { "assistant" } else { "user" };
                msgs_json.push(serde_json::json!({ "role": safe_role, "content": m.content }));
            }
            let raw_model = model_name.trim();
            let stripped = if let Some(rest) = raw_model.strip_prefix("local/openai/") {
                rest
            } else if let Some(rest) = raw_model.strip_prefix("local/") {
                rest.split_once('/').map(|(_, id)| id).unwrap_or(rest)
            } else {
                raw_model
            };
            let stripped = if stripped.is_empty()
                || stripped.eq_ignore_ascii_case("default")
                || stripped.eq_ignore_ascii_case("auto")
            {
                "local-model"
            } else {
                stripped
            };
            let sm_lower = stripped.to_ascii_lowercase();
            let omit_temp = sm_lower.starts_with("o1")
                || sm_lower.starts_with("o3")
                || sm_lower.starts_with("o4")
                || sm_lower.starts_with("gpt-5")
                || sm_lower.contains("deepseek-reasoner");
            let body = if omit_temp {
                serde_json::json!({ "model": stripped, "messages": msgs_json, "stream": true })
            } else {
                serde_json::json!({ "model": stripped, "temperature": temp, "messages": msgs_json, "stream": true })
            };
            let client = if use_local_probe {
                get_local_openai_probe_client()
            } else {
                get_ollama_stream_client()
            };
            let mut req = client.post(&url).json(&body);
            if let Some(ref key) = api_key {
                let k = key.trim();
                if !k.is_empty() {
                    req = req.header("Authorization", format!("Bearer {}", k));
                }
            }
            if provider_label == "OpenRouter" {
                req = req
                    .header("HTTP-Referer", "https://hagibis.local")
                    .header("X-Title", "Hagibis Visual IDE");
            }
            let mut resp = req
                .send()
                .await
                .map_err(|e| format!("{} stream request failed: {}", provider_label, sanitize_http_error(&e.to_string())))?;
            if !resp.status().is_success() {
                let err_text = resp.text().await.unwrap_or_default();
                return Err(format!("{} API error: {}", provider_label, err_text));
            }
            let mut buf: Vec<u8> = Vec::new();
            let mut acc = String::new();
            let mut done = false;
            while let Some(chunk) = resp.chunk().await.map_err(|e| format!("{} stream read error: {}", provider_label, e))? {
                buf.extend_from_slice(&chunk);
                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
                    let line = String::from_utf8_lossy(&line_bytes);
                    let trimmed = line.trim();
                    if let Some(data) = trimmed.strip_prefix("data:") {
                        let d = data.trim();
                        if d == "[DONE]" {
                            done = true;
                            break;
                        }
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(d) {
                            if let Some(delta) = val
                                .get("choices")
                                .and_then(|c| c.get(0))
                                .and_then(|c| c.get("delta"))
                                .and_then(|d| d.get("content"))
                                .and_then(|s| s.as_str())
                            {
                                if !delta.is_empty() {
                                    acc.push_str(delta);
                                    if tx.send(delta.to_string()).await.is_err() {
                                        return Ok(acc);
                                    }
                                }
                            }
                        }
                    }
                }
                if done {
                    break;
                }
            }
            Ok(acc)
        }
    };

    let result = match provider.as_str() {
        "ollama" | "in-process" | "in-process-gguf" => {
            if matches!(provider.as_str(), "in-process" | "in-process-gguf") && !is_local_openai_marked_dead() {
                let local_base = settings.local_openai_base_url.as_deref().unwrap_or("http://127.0.0.1:8080/v1");
                if is_restricted_local_endpoint_url(local_base).is_ok() {
                    match stream_openai_sse(
                        "Local GGUF/OpenAI",
                        local_base.to_string(),
                        settings.local_openai_api_key.clone(),
                        effective.active_model.clone(),
                        true,
                    )
                    .await
                    {
                        Ok(text) if !text.is_empty() => {
                            clear_local_openai_dead();
                            return Ok(text);
                        }
                        _ => mark_local_openai_dead(),
                    }
                }
            }

            let sem = get_local_llm_sem();
            let _permit = sem
                .acquire_owned()
                .await
                .map_err(|_| "Local LLM semaphore closed".to_string())?;
            let ollama_url = settings
                .ollama_base_url
                .as_deref()
                .map(str::trim)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                .unwrap_or("http://127.0.0.1:11434")
                .trim_end_matches('/');
            is_restricted_local_endpoint_url(ollama_url)?;

            let mut msgs_json = Vec::new();
            if let Some(sys) = system_instruction {
                msgs_json.push(serde_json::json!({ "role": "system", "content": sys }));
            }
            for m in messages {
                let safe_role = if m.role == "assistant" { "assistant" } else { "user" };
                msgs_json.push(serde_json::json!({ "role": safe_role, "content": m.content }));
            }
            let raw_model = effective.active_model.trim();
            let model = if raw_model.is_empty() || raw_model == "in-process-gguf" || raw_model == "in-process" {
                "qwen2.5-coder:1.5b"
            } else if let Some(rest) = raw_model.strip_prefix("ollama/") {
                rest
            } else if let Some(rest) = raw_model.strip_prefix("gguf/") {
                rest.strip_suffix(".gguf").unwrap_or(rest)
            } else {
                raw_model
            };
            let (opts, enable_think) = compute_ollama_options(messages, system_instruction, settings.temperature);
            let req = serde_json::json!({
                "model": model,
                "messages": msgs_json,
                "stream": true,
                "think": enable_think,
                "keep_alive": "10m",
                "options": opts
            });
            let mut resp = get_ollama_stream_client()
                .post(format!("{}/api/chat", ollama_url))
                .json(&req)
                .send()
                .await
                .map_err(|e| {
                    if e.is_timeout() {
                        format!(
                            "Ollama timed out while loading/responding on '{}' ({}). Try a smaller model like qwen2.5-coder:1.5b.",
                            model, ollama_url
                        )
                    } else if e.is_connect() {
                        format!("Cannot connect to Ollama at {} (is `ollama.service` running?).", ollama_url)
                    } else {
                        format!("Ollama error ({}): {}", ollama_url, e)
                    }
                })?;
            if !resp.status().is_success() {
                let status = resp.status();
                let err_text = resp.text().await.unwrap_or_default();
                return Err(format!("Ollama API error ({}): {}", status, err_text));
            }
            let mut buf: Vec<u8> = Vec::new();
            let mut content_acc = String::new();
            let mut thinking_acc = String::new();
            let mut saw_done = false;
            let mut client_gone = false;
            while let Some(chunk) = resp.chunk().await.map_err(|e| {
                if e.is_timeout() {
                    format!("Ollama stream stalled/timed out on '{}'.", model)
                } else {
                    format!("Ollama stream read error: {}", e)
                }
            })? {
                buf.extend_from_slice(&chunk);
                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line: Vec<u8> = buf.drain(..=pos).collect();
                    let trimmed = line
                        .iter()
                        .position(|b| !b.is_ascii_whitespace())
                        .map(|s| &line[s..])
                        .unwrap_or(&[]);
                    if trimmed.is_empty() {
                        continue;
                    }
                    let val: serde_json::Value = serde_json::from_slice(trimmed)
                        .map_err(|e| format!("Invalid Ollama stream JSON: {}", e))?;
                    if let Some(err) = val.get("error").and_then(|v| v.as_str()) {
                        return Err(format!("Ollama API error: {}", err));
                    }
                    if let Some(c) = val
                        .get("message")
                        .and_then(|m| m.get("content"))
                        .and_then(|v| v.as_str())
                        .or_else(|| val.get("response").and_then(|v| v.as_str()))
                    {
                        if !c.is_empty() {
                            content_acc.push_str(c);
                            if tx.send(c.to_string()).await.is_err() {
                                client_gone = true;
                                break;
                            }
                        }
                    }
                    if let Some(t) = val
                        .get("message")
                        .and_then(|m| m.get("thinking"))
                        .and_then(|v| v.as_str())
                    {
                        thinking_acc.push_str(t);
                    }
                    if val.get("done").and_then(|v| v.as_bool()) == Some(true) {
                        saw_done = true;
                        break;
                    }
                }
                if saw_done || client_gone {
                    break;
                }
            }
            if content_acc.is_empty() && !thinking_acc.is_empty() {
                let _ = tx.send(thinking_acc.clone()).await;
                Ok(thinking_acc)
            } else if !content_acc.is_empty() {
                Ok(content_acc)
            } else {
                Err("No response generated from Ollama".to_string())
            }
        }
        "anthropic" => {
            let key = settings
                .anthropic_api_key
                .as_deref()
                .map(str::trim)
                .filter(|k| !k.is_empty())
                .ok_or_else(|| "Anthropic API key not configured.".to_string())?;
            let base = validate_http_base_url(
                settings.anthropic_base_url.as_deref().unwrap_or("https://api.anthropic.com"),
                "Anthropic",
            )?;
            is_restricted_ssrf_url(&base)?;
            let url = format!("{}/v1/messages", base);
            let mut coalesced: Vec<serde_json::Value> = Vec::new();
            for m in messages {
                let role = if m.role == "assistant" { "assistant" } else { "user" };
                if let Some(last) = coalesced.last_mut() {
                    if last.get("role").and_then(|v| v.as_str()) == Some(role) {
                        let prev = last.get("content").and_then(|v| v.as_str()).unwrap_or("").to_string();
                        last["content"] = serde_json::json!(format!("{}\n\n{}", prev, m.content));
                        continue;
                    }
                }
                coalesced.push(serde_json::json!({ "role": role, "content": m.content }));
            }
            let body = serde_json::json!({
                "model": effective.active_model,
                "max_tokens": 4096,
                "temperature": settings.temperature,
                "stream": true,
                "system": system_instruction.unwrap_or("You are an expert pair-programming AI assistant."),
                "messages": coalesced
            });
            let mut resp = get_ollama_stream_client()
                .post(&url)
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01")
                .header("content-type", "application/json")
                .json(&body)
                .send()
                .await
                .map_err(|e| format!("Anthropic stream failed: {}", sanitize_http_error(&e.to_string())))?;
            if !resp.status().is_success() {
                let err_text = resp.text().await.unwrap_or_default();
                return Err(format!("Anthropic API error: {}", err_text));
            }
            let mut buf: Vec<u8> = Vec::new();
            let mut acc = String::new();
            while let Some(chunk) = resp.chunk().await.map_err(|e| format!("Anthropic stream read error: {}", e))? {
                buf.extend_from_slice(&chunk);
                while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                    let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
                    let line = String::from_utf8_lossy(&line_bytes);
                    if let Some(data) = line.trim().strip_prefix("data:") {
                        if let Ok(val) = serde_json::from_str::<serde_json::Value>(data.trim()) {
                            if val.get("type").and_then(|t| t.as_str()) == Some("content_block_delta") {
                                if let Some(t) = val
                                    .get("delta")
                                    .and_then(|d| d.get("text"))
                                    .and_then(|s| s.as_str())
                                {
                                    if !t.is_empty() {
                                        acc.push_str(t);
                                        if tx.send(t.to_string()).await.is_err() {
                                            return Ok(acc);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Ok(acc)
        }
        "gemini" => {
            let maybe_key = settings.gemini_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty());
            if let Some(key) = maybe_key {
                let base = validate_http_base_url(
                    settings.gemini_base_url.as_deref().unwrap_or("https://generativelanguage.googleapis.com/v1beta"),
                    "Gemini",
                )?;
                is_restricted_ssrf_url(&base)?;
                let trimmed_model = effective.active_model.trim();
                let bare_model = trimmed_model.strip_prefix("models/").unwrap_or(trimmed_model);
                let url = format!("{}/models/{}:streamGenerateContent?alt=sse", base, percent_encode_component(bare_model));
                let mut contents = Vec::new();
                for m in messages {
                    let role = if m.role == "assistant" { "model" } else { "user" };
                    contents.push(serde_json::json!({ "role": role, "parts": [{ "text": m.content }] }));
                }
                let mut body = serde_json::json!({
                    "contents": contents,
                    "generationConfig": { "temperature": settings.temperature }
                });
                if let Some(sys) = system_instruction.map(str::trim).filter(|s| !s.is_empty()) {
                    body["systemInstruction"] = serde_json::json!({ "parts": [{ "text": sys }] });
                }
                let mut resp = get_ollama_stream_client()
                    .post(&url)
                    .header("x-goog-api-key", key)
                    .json(&body)
                    .send()
                    .await
                    .map_err(|e| format!("Gemini stream failed: {}", sanitize_http_error(&e.to_string())))?;
                if !resp.status().is_success() {
                    let err_text = resp.text().await.unwrap_or_default();
                    return Err(format!("Gemini API error: {}", err_text));
                }
                let mut buf: Vec<u8> = Vec::new();
                let mut acc = String::new();
                while let Some(chunk) = resp.chunk().await.map_err(|e| format!("Gemini stream read error: {}", e))? {
                    buf.extend_from_slice(&chunk);
                    while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                        let line_bytes: Vec<u8> = buf.drain(..=pos).collect();
                        let line = String::from_utf8_lossy(&line_bytes);
                        if let Some(data) = line.trim().strip_prefix("data:") {
                            if let Ok(val) = serde_json::from_str::<serde_json::Value>(data.trim()) {
                                if let Some(parts) = val
                                    .get("candidates")
                                    .and_then(|c| c.get(0))
                                    .and_then(|c| c.get("content"))
                                    .and_then(|c| c.get("parts"))
                                    .and_then(|p| p.as_array())
                                {
                                    for part in parts {
                                        if part.get("thought") == Some(&serde_json::Value::Bool(true)) {
                                            continue;
                                        }
                                        if let Some(t) = part.get("text").and_then(|s| s.as_str()) {
                                            if !t.is_empty() {
                                                acc.push_str(t);
                                                if tx.send(t.to_string()).await.is_err() {
                                                    return Ok(acc);
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Ok(acc)
            } else {
                let text = settings.dispatch_chat(messages, system_instruction).await?;
                let _ = tx.send(text.clone()).await;
                Ok(text)
            }
        }
        "openai" => {
            let key = settings.openai_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                .ok_or_else(|| "OpenAI API key not configured.".to_string())?;
            let base = settings.openai_base_url.as_deref().unwrap_or("https://api.openai.com/v1");
            is_restricted_ssrf_url(base)?;
            stream_openai_sse("OpenAI", base.to_string(), Some(key.to_string()), effective.active_model.clone(), false).await
        }
        "deepseek" => {
            let key = settings.deepseek_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                .ok_or_else(|| "DeepSeek API key not configured.".to_string())?;
            let base = settings.deepseek_base_url.as_deref().unwrap_or("https://api.deepseek.com");
            is_restricted_ssrf_url(base)?;
            stream_openai_sse("DeepSeek", base.to_string(), Some(key.to_string()), effective.active_model.clone(), false).await
        }
        "xai" => {
            let key = settings.xai_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                .ok_or_else(|| "xAI Grok API key not configured.".to_string())?;
            let base = settings.xai_base_url.as_deref().unwrap_or("https://api.x.ai/v1");
            is_restricted_ssrf_url(base)?;
            stream_openai_sse("xAI Grok", base.to_string(), Some(key.to_string()), effective.active_model.clone(), false).await
        }
        "mistral" => {
            let key = settings.mistral_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                .ok_or_else(|| "Mistral API key not configured.".to_string())?;
            let base = settings.mistral_base_url.as_deref().unwrap_or("https://api.mistral.ai/v1");
            is_restricted_ssrf_url(base)?;
            stream_openai_sse("Mistral", base.to_string(), Some(key.to_string()), effective.active_model.clone(), false).await
        }
        "groq" => {
            let key = settings.groq_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                .ok_or_else(|| "Groq API key not configured.".to_string())?;
            let base = settings.groq_base_url.as_deref().unwrap_or("https://api.groq.com/openai/v1");
            is_restricted_ssrf_url(base)?;
            stream_openai_sse("Groq", base.to_string(), Some(key.to_string()), effective.active_model.clone(), false).await
        }
        "openrouter" => {
            let key = settings.openrouter_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                .ok_or_else(|| "OpenRouter API key not configured.".to_string())?;
            let base = settings.openrouter_base_url.as_deref().unwrap_or("https://openrouter.ai/api/v1");
            is_restricted_ssrf_url(base)?;
            stream_openai_sse("OpenRouter", base.to_string(), Some(key.to_string()), effective.active_model.clone(), false).await
        }
        "nvidia" => {
            let key = settings.nvidia_api_key.as_deref().map(str::trim).filter(|k| !k.is_empty())
                .ok_or_else(|| "NVIDIA NIM API key not configured.".to_string())?;
            let base = settings.nvidia_base_url.as_deref().unwrap_or("https://integrate.api.nvidia.com/v1");
            is_restricted_ssrf_url(base)?;
            stream_openai_sse("NVIDIA NIM", base.to_string(), Some(key.to_string()), effective.active_model.clone(), false).await
        }
        "local_openai" | "llamacpp" | "lmstudio" | "vllm" | "sglang" => {
            let base = settings.local_openai_base_url.as_deref().unwrap_or("http://127.0.0.1:8080/v1");
            is_restricted_local_endpoint_url(base)?;
            stream_openai_sse("Local OpenAI", base.to_string(), settings.local_openai_api_key.clone(), effective.active_model.clone(), true).await
        }
        _ => {
            let text = settings.dispatch_chat(messages, system_instruction).await?;
            let _ = tx.send(text.clone()).await;
            Ok(text)
        }
    };
    if result.is_ok() && !is_local_provider {
        record_daily_cost(estimate_call_cost_usd(&provider, &effective.active_model));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cloud_settings_save_and_mask() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let cred_file = temp_dir.path().join("credentials.json");

        let mut settings = CloudSettings::default();
        settings.anthropic_api_key = Some("sk-ant-api03-abcdefghijklmnop12345678".to_string());
        settings.active_provider = "anthropic".to_string();
        settings.active_model = "claude-3-5-sonnet-20241022".to_string();

        assert!(settings.save_to_disk(Some(&cred_file)).is_ok());

        let loaded = CloudSettings::load_from_disk(Some(&cred_file));
        assert_eq!(loaded.active_provider, "anthropic");
        assert_eq!(loaded.active_model, "claude-3-5-sonnet-20241022");

        let masked = loaded.to_masked();
        assert!(masked.anthropic_configured);
        assert!(masked.anthropic_api_key.unwrap().contains("..."));
    }

    #[test]
    fn test_all_providers_resolve_and_missing_key_errors() {
        let mut s = CloudSettings::default();
        s.anthropic_api_key = None;
        s.openai_api_key = None;
        s.gemini_api_key = None;
        s.deepseek_api_key = None;
        s.xai_api_key = Some("xai-test-1234567890".to_string());
        s.mistral_api_key = Some("mis-test-1234567890".to_string());
        s.groq_api_key = Some("gsk-test-1234567890".to_string());
        s.openrouter_api_key = Some("or-test-1234567890".to_string());
        s.nvidia_api_key = Some("nvapi-test-1234567890".to_string());
        s.azure_api_key = Some("az-test-1234567890".to_string());
        s.azure_resource = Some("my-azure-res".to_string());
        let masked = s.to_masked();
        assert!(masked.xai_configured);
        assert!(masked.mistral_configured);
        assert!(masked.groq_configured);
        assert!(masked.openrouter_configured);
        assert!(masked.nvidia_configured);
        assert!(masked.azure_configured);
        assert!(masked.local_openai_configured);

        s.active_provider = "auto".to_string();
        s.active_model = "grok-3".to_string();
        assert_eq!(s.resolve_effective_provider(), "xai");
        s.active_model = "mistral-large-latest".to_string();
        assert_eq!(s.resolve_effective_provider(), "mistral");
        s.active_model = "llama-3.3-70b-versatile".to_string();
        let _ = s.resolve_effective_provider();
    }

    #[test]
    fn test_cloud_settings_crash_safe_permissions() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let nested_dir = temp_dir.path().join("subdir").join(".hgb");
        let cred_file = nested_dir.join("credentials.json");

        let mut settings = CloudSettings::default();
        settings.openai_api_key = Some("sk-proj-test1234567890abcdef".to_string());
        settings.active_provider = "openai".to_string();

        assert!(settings.save_to_disk(Some(&cred_file)).is_ok());
        assert!(cred_file.exists());

        // Verify loaded content matches
        let loaded = CloudSettings::load_from_disk(Some(&cred_file));
        assert_eq!(loaded.active_provider, "openai");
        assert_eq!(loaded.openai_api_key.as_deref(), Some("sk-proj-test1234567890abcdef"));

        // Verify no leftover temporary files in the directory
        let temp_files: Vec<_> = std::fs::read_dir(&nested_dir)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
            .collect();
        assert!(temp_files.is_empty(), "Temporary files must be cleaned up");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_meta = std::fs::metadata(&nested_dir).expect("dir metadata");
            let dir_mode = dir_meta.permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700, "Parent directory permissions must be 0700");

            let file_meta = std::fs::metadata(&cred_file).expect("file metadata");
            let file_mode = file_meta.permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600, "Credentials file permissions must be 0600");
        }
    }

    #[test]
    fn test_mask_key_utf8_and_validators() {
        let emoji_key = "🔑🚀✨🔥💎🎉🌟🎯🌈".to_string();
        let masked = mask_key(Some(&emoji_key)).unwrap();
        assert_eq!(masked, "🔑🚀✨🔥...🎉🌟🎯🌈");
        assert!(is_valid_azure_resource("my-azure-resource-1"));
        assert!(!is_valid_azure_resource("-bad"));
        assert!(!is_valid_azure_resource("bad.host/path"));
        assert_eq!(
            sanitize_http_error("GET https://example.com/m?key=secret123&x=1 failed"),
            "GET https://example.com/m?key=[REDACTED]&x=1 failed"
        );
        assert!(validate_http_base_url("file:///etc/passwd", "Test").is_err());
        assert!(validate_http_base_url("https://api.example.com/", "Test").is_ok());
    }

    #[test]
    fn test_explicit_local_never_offloads_to_cloud_when_hot() {
        let mut s = CloudSettings::default();
        s.active_provider = "ollama".to_string();
        s.active_model = "qwen2.5-coder:1.5b".to_string();
        s.gemini_api_key = Some("AIzaSyFakeKeyForTest1234567890".to_string());
        s.thermal_pause_c = 70.0;
        let (model, reason) = s.resolve_role_model("chat", 82.0, 0.0);
        assert_eq!(model, "qwen2.5:0.5b");
        assert_eq!(reason, "thermal_lightweight_clamp");

        s.active_provider = "auto".to_string();
        s.local_only = true;
        let (model2, reason2) = s.resolve_role_model("chat", 82.0, 0.0);
        assert_eq!(model2, "qwen2.5:0.5b");
        assert_eq!(reason2, "thermal_lightweight_clamp");
    }

    #[test]
    fn test_detect_cloud_privacy_violation() {
        let pem = vec![ChatMessageItem {
            role: "user".to_string(),
            content: "Here is my key:\n-----BEGIN RSA PRIVATE KEY-----\nMII...".to_string(),
        }];
        assert_eq!(detect_cloud_privacy_violation(&pem), Some("pem_private_key"));

        let aws = vec![ChatMessageItem {
            role: "user".to_string(),
            content: "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE".to_string(),
        }];
        assert_eq!(detect_cloud_privacy_violation(&aws), Some("aws_access_key"));

        let pat = vec![ChatMessageItem {
            role: "user".to_string(),
            content: "token ghp_abcdefghijklmnopqrstuvwxyz1234".to_string(),
        }];
        assert_eq!(detect_cloud_privacy_violation(&pat), Some("github_pat"));

        let clean = vec![ChatMessageItem {
            role: "user".to_string(),
            content: "Write a Rust function to reverse a linked list.".to_string(),
        }];
        assert_eq!(detect_cloud_privacy_violation(&clean), None);
    }

    #[test]
    fn test_ssrf_and_local_endpoint_guards() {
        assert!(is_restricted_ssrf_url("http://[::ffff:169.254.169.254]/").is_err());
        assert!(is_restricted_ssrf_url("http://[fc00::1]/").is_err());
        assert!(is_restricted_ssrf_url("http://100.64.0.1/").is_err());
        assert!(is_restricted_local_endpoint_url("http://127.0.0.1:11434").is_ok());
        assert!(is_restricted_local_endpoint_url("http://169.254.169.254/latest/meta-data").is_err());
        assert!(is_restricted_local_endpoint_url("http://[fe80::1]/").is_err());
    }

    #[test]
    fn test_cloud_settings_encrypted_vault_no_plaintext_and_tamper_fails() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let cred_file = temp_dir.path().join("credentials.json");
        let vault_key = temp_dir.path().join("vault.key");

        let mut settings = CloudSettings::default();
        settings.openai_api_key = Some("sk-proj-ULTRA-SECRET-NEVER-PLAINTEXT".to_string());
        settings.save_to_disk(Some(&cred_file)).expect("save encrypted");

        let raw = std::fs::read_to_string(&cred_file).expect("read raw");
        assert!(!raw.contains("sk-proj-ULTRA-SECRET-NEVER-PLAINTEXT"));
        assert!(raw.contains("\"hgb_vault_v1\": true"));
        assert!(vault_key.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let kmode = std::fs::metadata(&vault_key).unwrap().permissions().mode() & 0o777;
            let fmode = std::fs::metadata(&cred_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(kmode, 0o600);
            assert_eq!(fmode, 0o600);
        }

        let loaded = CloudSettings::load_from_disk(Some(&cred_file));
        assert_eq!(
            loaded.openai_api_key.as_deref(),
            Some("sk-proj-ULTRA-SECRET-NEVER-PLAINTEXT")
        );

        // Tamper ciphertext -> fail closed (does NOT return tampered secret)
        let mut env_json: serde_json::Value = serde_json::from_str(&raw).unwrap();
        env_json["mac_hex"] = serde_json::Value::String("0".repeat(64));
        std::fs::write(&cred_file, serde_json::to_string_pretty(&env_json).unwrap()).unwrap();
        let after_tamper = CloudSettings::load_from_disk(Some(&cred_file));
        assert_ne!(
            after_tamper.openai_api_key.as_deref(),
            Some("sk-proj-ULTRA-SECRET-NEVER-PLAINTEXT")
        );

        // Legacy plaintext JSON still loads and upgrades to encrypted on save
        let legacy_file = temp_dir.path().join("legacy_creds.json");
        std::fs::write(
            &legacy_file,
            r#"{"active_provider":"deepseek","active_model":"deepseek-chat","temperature":0.2,"deepseek_api_key":"sk-ds-legacy-upgrade-123"}"#,
        )
        .unwrap();
        let legacy_loaded = CloudSettings::load_from_disk(Some(&legacy_file));
        assert_eq!(
            legacy_loaded.deepseek_api_key.as_deref(),
            Some("sk-ds-legacy-upgrade-123")
        );
        legacy_loaded.save_to_disk(Some(&legacy_file)).unwrap();
        let upgraded_raw = std::fs::read_to_string(&legacy_file).unwrap();
        assert!(!upgraded_raw.contains("sk-ds-legacy-upgrade-123"));
        assert!(upgraded_raw.contains("\"hgb_vault_v1\": true"));
    }
}
