//! # Autodetection Model Catalog & Frontier Registry (`model_catalog`)
//!
//! Single source of truth across `hgb-core`, `hgb-daemon`, `hgb-cli`, and `hgb-nextgen`
//! for auto-detecting:
//! 1. **Installed Local LLM Runtimes & Models**:
//!    - Built-in in-process GGUF inference (`in-process-gguf`)
//!    - Local `.gguf` weights on disk (`~/.hgb/models`, `$HGB_MODELS_DIR`, `~/.cache/lm-studio/models`, `~/models`)
//!    - Local Ollama daemon (`/api/tags`) and offline manifests (`~/.ollama/models/manifests`)
//!    - Local OpenAI-compatible inference servers (llama.cpp `:8080`, LM Studio `:1234`, vLLM `:8000`, SGLang `:30000`)
//! 2. **Authenticated / Installed Frontier LLMs + Latest 2025/2026 Versions**:
//!    - Google Gemini (`GEMINI_API_KEY`, `GOOGLE_API_KEY`, Google OAuth, `gemini` CLI)
//!    - OpenAI Codex ChatGPT Web Auth (`~/.hgb/codex_auth.json`, `~/.codex/auth.json`, `codex` CLI, live `/codex/models`)
//!    - OpenAI API & Azure OpenAI (`OPENAI_API_KEY`, `AZURE_OPENAI_*`, live `/v1/models`)
//!    - Anthropic Claude (`ANTHROPIC_API_KEY`, `credentials.json`, `claude` CLI, live `/v1/models`)
//!    - DeepSeek (`DEEPSEEK_API_KEY`, `credentials.json`)
//!    - xAI Grok (`XAI_API_KEY`, `credentials.json`)
//!    - Mistral AI (`MISTRAL_API_KEY`, `credentials.json`)
//!    - Groq LPU, OpenRouter Gateway, NVIDIA NIM, and GitHub Copilot

use std::collections::HashSet;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::sync::{OnceLock, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::auth::GeminiOAuthManager;
use crate::codex_oauth::CodexAuthEngine;
use crate::copilot_oauth::CopilotAuthEngine;
use crate::providers::azure_openai::AzureOpenAiProvider;
use crate::providers::gemini::GeminiProvider;
use crate::providers::ollama::OllamaProvider;
use crate::providers::openai_compatible::{AnthropicProvider, OpenAiCompatibleProvider};

/// Origin backend for a discovered or cataloged model
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ModelOrigin {
    LocalInProcess,
    LocalGgufFile,
    LocalOllama,
    LocalOpenAiServer,
    FrontierGemini,
    FrontierCodex,
    FrontierOpenAi,
    FrontierAnthropic,
    FrontierDeepSeek,
    FrontierXai,
    FrontierMistral,
    FrontierGroq,
    FrontierOpenRouter,
    FrontierNvidiaNim,
    FrontierCopilot,
    FrontierAzureOpenAi,
}

/// Canonical model specification entry for frontier and baseline catalogs
#[derive(Debug, Clone, Copy)]
pub struct FrontierModelSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub provider_id: &'static str,
    pub provider_display: &'static str,
    pub context_window: usize,
    pub tier: &'static str,
    pub origin: ModelOrigin,
}

/// Discovered model entry enriched with live system availability and metadata
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DiscoveredModelEntry {
    pub id: String,
    pub ipc_label: String,
    pub display_name: String,
    pub provider_id: String,
    pub provider_display: String,
    pub is_local: bool,
    pub is_available: bool,
    pub context_window: usize,
    pub tier: String,
    pub details: String,
    pub origin: ModelOrigin,
}

/// Summary status of a local or frontier LLM provider detected on this machine
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DetectedProviderInfo {
    pub provider_id: String,
    pub display_name: String,
    pub is_local: bool,
    pub available: bool,
    pub auth_or_runtime: String,
    pub endpoint: String,
    pub cli_installed: Option<String>,
    pub model_count: usize,
}

/// Options controlling local + frontier autodetection
#[derive(Debug, Clone)]
pub struct ModelDiscoveryOptions {
    pub include_unconfigured_frontier: bool,
    pub query_live_remote_apis: bool,
    pub extra_gguf_dirs: Vec<PathBuf>,
    pub extra_local_servers: Vec<(String, String)>,
    pub remote_timeout_ms: u64,
}

impl Default for ModelDiscoveryOptions {
    fn default() -> Self {
        Self {
            include_unconfigured_frontier: false,
            query_live_remote_apis: true,
            extra_gguf_dirs: Vec::new(),
            extra_local_servers: Vec::new(),
            remote_timeout_ms: 1_200,
        }
    }
}

/// Full discovered inventory of local and frontier models on the installed system
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemModelInventory {
    pub local_models: Vec<DiscoveredModelEntry>,
    pub frontier_models: Vec<DiscoveredModelEntry>,
    pub providers: Vec<DetectedProviderInfo>,
}

/// Cached live-refreshed model inventory stored in memory and at `~/.hgb/model_catalog_cache.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedModelInventory {
    pub refreshed_at_unix: u64,
    pub include_unconfigured_frontier: bool,
    pub live_verified_count: usize,
    pub inventory: SystemModelInventory,
}

static LIVE_MODEL_CACHE: OnceLock<RwLock<Option<CachedModelInventory>>> = OnceLock::new();

fn live_model_cache() -> &'static RwLock<Option<CachedModelInventory>> {
    LIVE_MODEL_CACHE.get_or_init(|| RwLock::new(None))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

impl SystemModelInventory {
    /// Count models backed by live local runtimes or live remote provider `/models` probes.
    pub fn live_verified_count(&self) -> usize {
        let local_live = self.local_models.iter().filter(|m| m.is_available).count();
        let frontier_live = self
            .frontier_models
            .iter()
            .filter(|m| m.details.contains("Live API") || m.details.contains("Live Codex") || m.details.contains("Live Copilot") || m.details.contains("Live • Serving"))
            .count();
        local_live + frontier_live
    }

    /// Filter a full superset inventory down to configured / CLI-detected frontier providers.
    pub fn filtered_for_configured(&self) -> Self {
        let cli_providers: HashSet<&str> = self
            .providers
            .iter()
            .filter(|p| p.available || p.cli_installed.is_some())
            .map(|p| p.provider_id.as_str())
            .collect();
        let frontier_models = self
            .frontier_models
            .iter()
            .filter(|m| m.is_available || cli_providers.contains(m.provider_id.as_str()))
            .cloned()
            .collect();
        Self {
            local_models: self.local_models.clone(),
            frontier_models,
            providers: self.providers.clone(),
        }
    }
    /// Returns all discovered model entries (local runtimes first, then frontier providers).
    pub fn all_models(&self) -> impl Iterator<Item = &DiscoveredModelEntry> {
        self.local_models.iter().chain(self.frontier_models.iter())
    }

    /// Formats the inventory into clean deduplicated strings for `HgbResponse::ModelList`.
    pub fn to_ipc_model_strings(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();

        for entry in self.all_models() {
            let label = if entry.ipc_label.is_empty() {
                entry.id.clone()
            } else {
                entry.ipc_label.clone()
            };
            if seen.insert(entry.id.clone()) {
                seen.insert(label.clone());
                out.push(label);
            }
        }
        out
    }

    /// Formats entries as `(model_id, description)` pairs for the TUI Cockpit modal picker.
    pub fn to_cockpit_items(&self) -> Vec<(String, String)> {
        let mut items = Vec::with_capacity(1 + self.local_models.len() + self.frontier_models.len());
        let mut seen = HashSet::new();

        items.push((
            "auto".to_string(),
            "Smart Auto-Route (Intelligently selects optimal local or frontier model)".to_string(),
        ));
        seen.insert("auto".to_string());

        for m in self.local_models.iter().chain(self.frontier_models.iter()) {
            if !seen.insert(m.id.clone()) {
                continue;
            }
            let status_tag = if m.is_local {
                "Local • 0ms"
            } else if m.details.contains("Live API")
                || m.details.contains("Live Codex")
                || m.details.contains("Live Copilot")
                || m.details.contains("Live • Serving")
            {
                "Live • Serving"
            } else if m.is_available {
                "Ready"
            } else {
                "Unconfigured"
            };
            let desc = if m.details.is_empty() {
                format!("{} ({} • {})", m.provider_display, m.tier, status_tag)
            } else {
                format!("{} ({} • {} • {})", m.provider_display, m.tier, status_tag, m.details)
            };
            items.push((m.id.clone(), desc));
        }
        items
    }

    /// Formats entries as JSON items matching `/api/models` in the Desktop IDE gateway.
    pub fn to_ide_json(&self) -> Vec<serde_json::Value> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();

        for m in self.all_models() {
            if !seen.insert(m.id.clone()) {
                continue;
            }
            out.push(serde_json::json!({
                "id": m.id,
                "name": m.display_name,
                "provider": m.provider_display,
                "provider_id": m.provider_id,
                "is_local": m.is_local,
                "is_available": m.is_available,
                "context_window": m.context_window,
                "tier": m.tier,
            }));
        }
        out
    }
}

// ============================================================================
// Canonical Latest Frontier Model Versions (Dec 2026)
// ============================================================================

pub const FRONTIER_GEMINI_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "gemini-3.8-flash",
        display_name: "Gemini 3.8 Flash (Latest)",
        provider_id: "gemini",
        provider_display: "Google Gemini",
        context_window: 1_048_576,
        tier: "frontier-fast",
        origin: ModelOrigin::FrontierGemini,
    },
    FrontierModelSpec {
        id: "gemini-3.6-flash",
        display_name: "Gemini 3.6 Flash",
        provider_id: "gemini",
        provider_display: "Google Gemini",
        context_window: 1_048_576,
        tier: "frontier-fast",
        origin: ModelOrigin::FrontierGemini,
    },
    FrontierModelSpec {
        id: "gemini-3.5-flash",
        display_name: "Gemini 3.5 Flash",
        provider_id: "gemini",
        provider_display: "Google Gemini",
        context_window: 1_048_576,
        tier: "frontier-fast",
        origin: ModelOrigin::FrontierGemini,
    },
    FrontierModelSpec {
        id: "gemini-3.5-flash-lite",
        display_name: "Gemini 3.5 Flash-Lite",
        provider_id: "gemini",
        provider_display: "Google Gemini",
        context_window: 1_048_576,
        tier: "frontier-lite",
        origin: ModelOrigin::FrontierGemini,
    },
    FrontierModelSpec {
        id: "gemini-3.1-pro-preview",
        display_name: "Gemini 3.1 Pro (Preview Frontier)",
        provider_id: "gemini",
        provider_display: "Google Gemini",
        context_window: 1_048_576,
        tier: "frontier-reasoning",
        origin: ModelOrigin::FrontierGemini,
    },
    FrontierModelSpec {
        id: "gemini-3-flash-preview",
        display_name: "Gemini 3 Flash (Preview)",
        provider_id: "gemini",
        provider_display: "Google Gemini",
        context_window: 1_048_576,
        tier: "frontier-fast",
        origin: ModelOrigin::FrontierGemini,
    },
    FrontierModelSpec {
        id: "gemini-2.5-pro",
        display_name: "Gemini 2.5 Pro",
        provider_id: "gemini",
        provider_display: "Google Gemini",
        context_window: 1_048_576,
        tier: "stable-pro",
        origin: ModelOrigin::FrontierGemini,
    },
    FrontierModelSpec {
        id: "gemini-2.5-flash",
        display_name: "Gemini 2.5 Flash",
        provider_id: "gemini",
        provider_display: "Google Gemini",
        context_window: 1_048_576,
        tier: "stable-fast",
        origin: ModelOrigin::FrontierGemini,
    },
    FrontierModelSpec {
        id: "gemini-2.5-flash-lite",
        display_name: "Gemini 2.5 Flash-Lite",
        provider_id: "gemini",
        provider_display: "Google Gemini",
        context_window: 1_048_576,
        tier: "stable-lite",
        origin: ModelOrigin::FrontierGemini,
    },
];

pub const FRONTIER_CODEX_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "gpt-6.2-astra",
        display_name: "OpenAI Codex GPT-6.2 Astra",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-flagship",
        origin: ModelOrigin::FrontierCodex,
    },
    FrontierModelSpec {
        id: "gpt-6.2-sol",
        display_name: "OpenAI Codex GPT-6.2 Sol",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-reasoning",
        origin: ModelOrigin::FrontierCodex,
    },
    FrontierModelSpec {
        id: "gpt-6.1-sol",
        display_name: "OpenAI Codex GPT-6.1 Sol",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-reasoning",
        origin: ModelOrigin::FrontierCodex,
    },
    FrontierModelSpec {
        id: "gpt-6.1-terra",
        display_name: "OpenAI Codex GPT-6.1 Terra",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-coding",
        origin: ModelOrigin::FrontierCodex,
    },
    FrontierModelSpec {
        id: "gpt-6-astra",
        display_name: "OpenAI Codex GPT-6 Astra",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-flagship",
        origin: ModelOrigin::FrontierCodex,
    },
    FrontierModelSpec {
        id: "gpt-5.6-sol",
        display_name: "OpenAI Codex GPT-5.6 Sol",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-coding",
        origin: ModelOrigin::FrontierCodex,
    },
    FrontierModelSpec {
        id: "gpt-5.6-terra",
        display_name: "OpenAI Codex GPT-5.6 Terra",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-coding",
        origin: ModelOrigin::FrontierCodex,
    },
    FrontierModelSpec {
        id: "gpt-5.4",
        display_name: "OpenAI GPT-5.4",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-general",
        origin: ModelOrigin::FrontierCodex,
    },
    FrontierModelSpec {
        id: "gpt-5.3-codex",
        display_name: "OpenAI GPT-5.3 Codex",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-agentic",
        origin: ModelOrigin::FrontierCodex,
    },
    FrontierModelSpec {
        id: "gpt-5.1-codex",
        display_name: "OpenAI GPT-5.1 Codex",
        provider_id: "codex",
        provider_display: "OpenAI Codex (ChatGPT Web Auth)",
        context_window: 400_000,
        tier: "frontier-agentic",
        origin: ModelOrigin::FrontierCodex,
    },
];

pub const FRONTIER_OPENAI_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "gpt-6.2-astra",
        display_name: "OpenAI GPT-6.2 Astra",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 400_000,
        tier: "frontier-flagship",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "gpt-6.1-sol",
        display_name: "OpenAI GPT-6.1 Sol",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 400_000,
        tier: "frontier-reasoning",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "gpt-5.4",
        display_name: "OpenAI GPT-5.4",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 400_000,
        tier: "frontier-coding",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "gpt-5.3-codex",
        display_name: "OpenAI GPT-5.3 Codex",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 400_000,
        tier: "frontier-agentic",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "gpt-5",
        display_name: "OpenAI GPT-5",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 400_000,
        tier: "stable-flagship",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "gpt-5-mini",
        display_name: "OpenAI GPT-5 Mini",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 400_000,
        tier: "stable-fast",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "o4-mini",
        display_name: "OpenAI o4-mini",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 200_000,
        tier: "reasoning-fast",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "o3-pro",
        display_name: "OpenAI o3-pro",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 200_000,
        tier: "reasoning-pro",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "o3",
        display_name: "OpenAI o3",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 200_000,
        tier: "reasoning",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "gpt-4.1",
        display_name: "OpenAI GPT-4.1",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 1_047_576,
        tier: "stable-1m",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "gpt-4o",
        display_name: "OpenAI GPT-4o",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 128_000,
        tier: "legacy-omni",
        origin: ModelOrigin::FrontierOpenAi,
    },
    FrontierModelSpec {
        id: "gpt-4o-mini",
        display_name: "OpenAI GPT-4o Mini",
        provider_id: "openai",
        provider_display: "OpenAI",
        context_window: 128_000,
        tier: "legacy-fast",
        origin: ModelOrigin::FrontierOpenAi,
    },
];

pub const FRONTIER_ANTHROPIC_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "claude-opus-5-5",
        display_name: "Claude Opus 5.5",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 1_000_000,
        tier: "frontier-flagship",
        origin: ModelOrigin::FrontierAnthropic,
    },
    FrontierModelSpec {
        id: "claude-sonnet-5-5",
        display_name: "Claude Sonnet 5.5",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 1_000_000,
        tier: "frontier-workhorse",
        origin: ModelOrigin::FrontierAnthropic,
    },
    FrontierModelSpec {
        id: "claude-haiku-5-5",
        display_name: "Claude Haiku 5.5",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 1_000_000,
        tier: "frontier-fast",
        origin: ModelOrigin::FrontierAnthropic,
    },
    FrontierModelSpec {
        id: "claude-fable-5-2",
        display_name: "Claude Fable 5.2",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 1_000_000,
        tier: "frontier-research",
        origin: ModelOrigin::FrontierAnthropic,
    },
    FrontierModelSpec {
        id: "claude-opus-4-7",
        display_name: "Claude Opus 4.7",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 1_000_000,
        tier: "stable-flagship",
        origin: ModelOrigin::FrontierAnthropic,
    },
    FrontierModelSpec {
        id: "claude-sonnet-4-6",
        display_name: "Claude Sonnet 4.6",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 1_000_000,
        tier: "stable-coding",
        origin: ModelOrigin::FrontierAnthropic,
    },
    FrontierModelSpec {
        id: "claude-opus-4-5",
        display_name: "Claude Opus 4.5",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 200_000,
        tier: "stable-4.5",
        origin: ModelOrigin::FrontierAnthropic,
    },
    FrontierModelSpec {
        id: "claude-sonnet-4-5",
        display_name: "Claude Sonnet 4.5",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 200_000,
        tier: "stable-4.5",
        origin: ModelOrigin::FrontierAnthropic,
    },
    FrontierModelSpec {
        id: "claude-3-7-sonnet-20250219",
        display_name: "Claude 3.7 Sonnet",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 200_000,
        tier: "legacy",
        origin: ModelOrigin::FrontierAnthropic,
    },
    FrontierModelSpec {
        id: "claude-3-5-sonnet-20241022",
        display_name: "Claude 3.5 Sonnet",
        provider_id: "anthropic",
        provider_display: "Anthropic Claude",
        context_window: 200_000,
        tier: "legacy",
        origin: ModelOrigin::FrontierAnthropic,
    },
];

pub const FRONTIER_DEEPSEEK_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "deepseek-flash",
        display_name: "DeepSeek V4.1 Flash",
        provider_id: "deepseek",
        provider_display: "DeepSeek",
        context_window: 1_000_000,
        tier: "frontier-fast",
        origin: ModelOrigin::FrontierDeepSeek,
    },
    FrontierModelSpec {
        id: "deepseek-v4-pro",
        display_name: "DeepSeek V4 Pro",
        provider_id: "deepseek",
        provider_display: "DeepSeek",
        context_window: 1_000_000,
        tier: "frontier-reasoning",
        origin: ModelOrigin::FrontierDeepSeek,
    },
    FrontierModelSpec {
        id: "deepseek-v3.2",
        display_name: "DeepSeek V3.2",
        provider_id: "deepseek",
        provider_display: "DeepSeek",
        context_window: 128_000,
        tier: "stable",
        origin: ModelOrigin::FrontierDeepSeek,
    },
    FrontierModelSpec {
        id: "deepseek-reasoner",
        display_name: "DeepSeek Reasoner (R1)",
        provider_id: "deepseek",
        provider_display: "DeepSeek",
        context_window: 128_000,
        tier: "reasoning",
        origin: ModelOrigin::FrontierDeepSeek,
    },
    FrontierModelSpec {
        id: "deepseek-chat",
        display_name: "DeepSeek Chat (V3)",
        provider_id: "deepseek",
        provider_display: "DeepSeek",
        context_window: 128_000,
        tier: "general",
        origin: ModelOrigin::FrontierDeepSeek,
    },
];

pub const FRONTIER_XAI_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "grok-4.7",
        display_name: "xAI Grok 4.7 (Flagship)",
        provider_id: "xai",
        provider_display: "xAI Grok",
        context_window: 500_000,
        tier: "frontier-flagship",
        origin: ModelOrigin::FrontierXai,
    },
    FrontierModelSpec {
        id: "grok-4.6",
        display_name: "xAI Grok 4.6",
        provider_id: "xai",
        provider_display: "xAI Grok",
        context_window: 500_000,
        tier: "frontier",
        origin: ModelOrigin::FrontierXai,
    },
    FrontierModelSpec {
        id: "grok-4.5",
        display_name: "xAI Grok 4.5",
        provider_id: "xai",
        provider_display: "xAI Grok",
        context_window: 500_000,
        tier: "frontier",
        origin: ModelOrigin::FrontierXai,
    },
    FrontierModelSpec {
        id: "grok-4.3",
        display_name: "xAI Grok 4.3 (1M Context)",
        provider_id: "xai",
        provider_display: "xAI Grok",
        context_window: 1_000_000,
        tier: "frontier-long",
        origin: ModelOrigin::FrontierXai,
    },
    FrontierModelSpec {
        id: "grok-4.20-reasoning",
        display_name: "xAI Grok 4.20 Reasoning",
        provider_id: "xai",
        provider_display: "xAI Grok",
        context_window: 256_000,
        tier: "reasoning",
        origin: ModelOrigin::FrontierXai,
    },
];

pub const FRONTIER_MISTRAL_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "mistral-large-latest",
        display_name: "Mistral Large (Latest)",
        provider_id: "mistral",
        provider_display: "Mistral AI",
        context_window: 256_000,
        tier: "frontier-flagship",
        origin: ModelOrigin::FrontierMistral,
    },
    FrontierModelSpec {
        id: "mistral-large-4-0",
        display_name: "Mistral Large 4.0",
        provider_id: "mistral",
        provider_display: "Mistral AI",
        context_window: 256_000,
        tier: "frontier-flagship",
        origin: ModelOrigin::FrontierMistral,
    },
    FrontierModelSpec {
        id: "devstral-latest",
        display_name: "Mistral Devstral (Latest SWE Agent)",
        provider_id: "mistral",
        provider_display: "Mistral AI",
        context_window: 256_000,
        tier: "frontier-coding",
        origin: ModelOrigin::FrontierMistral,
    },
    FrontierModelSpec {
        id: "codestral-latest",
        display_name: "Mistral Codestral (Latest)",
        provider_id: "mistral",
        provider_display: "Mistral AI",
        context_window: 256_000,
        tier: "coding-fim",
        origin: ModelOrigin::FrontierMistral,
    },
    FrontierModelSpec {
        id: "ministral-14b-latest",
        display_name: "Ministral 14B (Latest)",
        provider_id: "mistral",
        provider_display: "Mistral AI",
        context_window: 128_000,
        tier: "fast-edge",
        origin: ModelOrigin::FrontierMistral,
    },
];

pub const FRONTIER_GROQ_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "llama-4-maverick-17b-128e-instruct",
        display_name: "Llama 4 Maverick 17B (Groq LPU)",
        provider_id: "groq",
        provider_display: "Groq LPU",
        context_window: 131_072,
        tier: "frontier-fast",
        origin: ModelOrigin::FrontierGroq,
    },
    FrontierModelSpec {
        id: "llama-4-scout-17b-16e-instruct",
        display_name: "Llama 4 Scout 17B (Groq LPU)",
        provider_id: "groq",
        provider_display: "Groq LPU",
        context_window: 131_072,
        tier: "frontier-fast",
        origin: ModelOrigin::FrontierGroq,
    },
    FrontierModelSpec {
        id: "llama-3.3-70b-versatile",
        display_name: "Llama 3.3 70B Versatile (Groq LPU)",
        provider_id: "groq",
        provider_display: "Groq LPU",
        context_window: 131_072,
        tier: "stable",
        origin: ModelOrigin::FrontierGroq,
    },
];

pub const FRONTIER_OPENROUTER_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "openrouter/free",
        display_name: "OpenRouter Free Auto Router",
        provider_id: "openrouter",
        provider_display: "OpenRouter",
        context_window: 128_000,
        tier: "free-router",
        origin: ModelOrigin::FrontierOpenRouter,
    },
    FrontierModelSpec {
        id: "anthropic/claude-opus-5-5",
        display_name: "OpenRouter Claude Opus 5.5",
        provider_id: "openrouter",
        provider_display: "OpenRouter",
        context_window: 1_000_000,
        tier: "frontier",
        origin: ModelOrigin::FrontierOpenRouter,
    },
    FrontierModelSpec {
        id: "openai/gpt-5.4",
        display_name: "OpenRouter GPT-5.4",
        provider_id: "openrouter",
        provider_display: "OpenRouter",
        context_window: 400_000,
        tier: "frontier",
        origin: ModelOrigin::FrontierOpenRouter,
    },
    FrontierModelSpec {
        id: "google/gemini-3.1-pro-preview",
        display_name: "OpenRouter Gemini 3.1 Pro",
        provider_id: "openrouter",
        provider_display: "OpenRouter",
        context_window: 1_048_576,
        tier: "frontier",
        origin: ModelOrigin::FrontierOpenRouter,
    },
    FrontierModelSpec {
        id: "deepseek/deepseek-r1",
        display_name: "OpenRouter DeepSeek R1",
        provider_id: "openrouter",
        provider_display: "OpenRouter",
        context_window: 128_000,
        tier: "reasoning",
        origin: ModelOrigin::FrontierOpenRouter,
    },
];

pub const FRONTIER_NVIDIA_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "nvidia/nemotron-3-super-120b",
        display_name: "NVIDIA Nemotron 3 Super 120B",
        provider_id: "nvidia",
        provider_display: "NVIDIA NIM",
        context_window: 128_000,
        tier: "frontier",
        origin: ModelOrigin::FrontierNvidiaNim,
    },
    FrontierModelSpec {
        id: "meta/llama-3.3-70b-instruct",
        display_name: "Llama 3.3 70B Instruct (NIM)",
        provider_id: "nvidia",
        provider_display: "NVIDIA NIM",
        context_window: 128_000,
        tier: "stable",
        origin: ModelOrigin::FrontierNvidiaNim,
    },
];

pub const FRONTIER_COPILOT_MODELS: &[FrontierModelSpec] = &[
    FrontierModelSpec {
        id: "claude-sonnet-5-5",
        display_name: "Claude Sonnet 5.5 (Copilot Bridge)",
        provider_id: "copilot",
        provider_display: "GitHub Copilot",
        context_window: 200_000,
        tier: "frontier",
        origin: ModelOrigin::FrontierCopilot,
    },
    FrontierModelSpec {
        id: "claude-sonnet-4-6",
        display_name: "Claude Sonnet 4.6 (Copilot Bridge)",
        provider_id: "copilot",
        provider_display: "GitHub Copilot",
        context_window: 200_000,
        tier: "frontier",
        origin: ModelOrigin::FrontierCopilot,
    },
    FrontierModelSpec {
        id: "gpt-5.4",
        display_name: "GPT-5.4 (Copilot Bridge)",
        provider_id: "copilot",
        provider_display: "GitHub Copilot",
        context_window: 400_000,
        tier: "frontier",
        origin: ModelOrigin::FrontierCopilot,
    },
    FrontierModelSpec {
        id: "gpt-4o",
        display_name: "GPT-4o (Copilot Bridge)",
        provider_id: "copilot",
        provider_display: "GitHub Copilot",
        context_window: 128_000,
        tier: "stable",
        origin: ModelOrigin::FrontierCopilot,
    },
];

/// Return all canonical frontier model specifications across all providers.
pub fn canonical_frontier_specs() -> impl Iterator<Item = &'static FrontierModelSpec> {
    FRONTIER_GEMINI_MODELS
        .iter()
        .chain(FRONTIER_CODEX_MODELS.iter())
        .chain(FRONTIER_OPENAI_MODELS.iter())
        .chain(FRONTIER_ANTHROPIC_MODELS.iter())
        .chain(FRONTIER_DEEPSEEK_MODELS.iter())
        .chain(FRONTIER_XAI_MODELS.iter())
        .chain(FRONTIER_MISTRAL_MODELS.iter())
        .chain(FRONTIER_GROQ_MODELS.iter())
        .chain(FRONTIER_OPENROUTER_MODELS.iter())
        .chain(FRONTIER_NVIDIA_MODELS.iter())
        .chain(FRONTIER_COPILOT_MODELS.iter())
}

/// Classify any model ID into `(provider_key, human_display_name)`.
pub fn classify_model_provider(model_id: &str) -> (&'static str, &'static str) {
    let first_tok = model_id.split_whitespace().next().unwrap_or(model_id).trim();
    let lower = first_tok.to_lowercase();

    if lower == "in-process-gguf" {
        return ("in-process", "In-Process Embedded GGUF");
    }
    if lower.starts_with("ollama/") || lower == "ollama" {
        return ("ollama", "Local Ollama Engine");
    }
    if lower.starts_with("gguf/") || lower.ends_with(".gguf") {
        return ("gguf", "Local GGUF Weights (~/.hgb/models)");
    }
    if lower.starts_with("local/") {
        return ("local-server", "Local OpenAI-Compatible Inference Server");
    }
    if lower.starts_with("openrouter/")
        || lower.starts_with("anthropic/")
        || lower.starts_with("openai/")
        || lower.starts_with("google/")
        || lower.starts_with("meta-llama/")
        || lower.starts_with("deepseek/")
    {
        return ("openrouter", "OpenRouter Unified Gateway");
    }
    if lower.starts_with("nvidia/") || lower.starts_with("meta/") {
        return ("nvidia", "NVIDIA NIM");
    }
    // Ollama `:tag` models (e.g. `deepseek-r1:8b`, `mistral:7b`, `qwen2.5-coder:1.5b`, `dynabook-coder:latest`)
    // must be routed to local Ollama BEFORE cloud prefix matching (unless explicitly namespaced under OpenRouter).
    if lower.contains(':') && !lower.contains('/') {
        return ("ollama", "Local Ollama Engine");
    }
    if lower.starts_with("gemini-") || lower.starts_with("models/gemini-") {
        return ("gemini", "Google Gemini Cloud");
    }
    if lower.starts_with("gpt-6") || lower.starts_with("gpt-5.6") || lower.contains("-codex") {
        return ("codex", "OpenAI Codex / GPT Frontier");
    }
    if lower.starts_with("gpt-")
        || lower.starts_with("o1")
        || lower.starts_with("o3")
        || lower.starts_with("o4")
        || lower.starts_with("chatgpt-")
    {
        return ("openai", "OpenAI GPT / Reasoning");
    }
    if lower.starts_with("claude-")
        || lower.contains("sonnet")
        || lower.contains("opus")
        || lower.contains("haiku")
        || lower.contains("fable")
    {
        return ("anthropic", "Anthropic Claude");
    }
    if lower.starts_with("deepseek-") {
        return ("deepseek", "DeepSeek");
    }
    if lower.starts_with("grok-") {
        return ("xai", "xAI Grok");
    }
    if lower.starts_with("mistral-")
        || lower.starts_with("codestral-")
        || lower.starts_with("devstral-")
        || lower.starts_with("ministral-")
        || lower.starts_with("labs-devstral")
    {
        return ("mistral", "Mistral AI");
    }
    if lower.starts_with("llama-4-")
        || lower.starts_with("llama-3.3-")
        || lower.starts_with("llama-3.1-")
        || lower.starts_with("llama-3-")
        || lower.starts_with("qwen-qwq-")
    {
        return ("groq", "Groq LPU");
    }
    if OllamaProvider::is_ollama_model(first_tok) {
        return ("ollama", "Local Ollama Engine");
    }
    ("frontier", "Cloud / Auto-Routed Frontier LLM")
}

/// True when `model_id` targets a known frontier/cloud LLM (not a local GGUF/Ollama model).
pub fn is_known_frontier_model(model_id: &str) -> bool {
    let (provider, _) = classify_model_provider(model_id);
    !matches!(provider, "in-process" | "ollama" | "gguf" | "local-server")
}

/// True when `model_id` targets a local model runtime or GGUF weight.
pub fn is_local_model_id(model_id: &str) -> bool {
    !is_known_frontier_model(model_id)
}

/// Locate an executable binary on `PATH` or common user local bin directories without spawning shells.
pub fn find_binary_in_path(candidates: &[&str]) -> Option<PathBuf> {
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();

    if let Ok(home) = std::env::var("HOME") {
        let local_bin = PathBuf::from(&home).join(".local").join("bin");
        if !dirs.iter().any(|d| d == &local_bin) {
            dirs.push(local_bin);
        }
    }

    for dir in dirs {
        for bin in candidates {
            let candidate = dir.join(bin);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn spec_to_discovered(spec: &FrontierModelSpec, is_available: bool, details: &str) -> DiscoveredModelEntry {
    DiscoveredModelEntry {
        id: spec.id.to_string(),
        ipc_label: spec.id.to_string(),
        display_name: spec.display_name.to_string(),
        provider_id: spec.provider_id.to_string(),
        provider_display: spec.provider_display.to_string(),
        is_local: false,
        is_available,
        context_window: spec.context_window,
        tier: spec.tier.to_string(),
        details: details.to_string(),
        origin: spec.origin,
    }
}

fn push_specs_merged(
    target: &mut Vec<DiscoveredModelEntry>,
    seen_ids: &mut HashSet<String>,
    specs: &[FrontierModelSpec],
    live_ids: Vec<(String, String)>,
    is_available: bool,
    provider_details: &str,
) {
    // 1. Live dynamically fetched IDs from provider endpoint take top priority (preserving server order)
    if let Some(template) = specs.first() {
        for (live_id, live_note) in live_ids {
            if seen_ids.insert(live_id.clone()) {
                let known = specs.iter().find(|s| s.id == live_id);
                let (display_name, ctx, tier) = match known {
                    Some(k) => (k.display_name.to_string(), k.context_window, k.tier.to_string()),
                    None => (live_id.clone(), template.context_window, "live-api".to_string()),
                };
                target.push(DiscoveredModelEntry {
                    id: live_id.clone(),
                    ipc_label: live_id,
                    display_name,
                    provider_id: template.provider_id.to_string(),
                    provider_display: template.provider_display.to_string(),
                    is_local: false,
                    is_available,
                    context_window: ctx,
                    tier,
                    details: if live_note.is_empty() {
                        provider_details.to_string()
                    } else {
                        format!("{} • {}", provider_details, live_note)
                    },
                    origin: template.origin,
                });
            }
        }
    }

    // 2. Append canonical frontier versions not already covered by live query
    for spec in specs {
        if seen_ids.insert(spec.id.to_string()) {
            target.push(spec_to_discovered(spec, is_available, provider_details));
        }
    }
}

fn scan_gguf_dir_recursive(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > 3 || !dir.is_dir() {
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if path.extension().and_then(|e| e.to_str()).map(|e| e.eq_ignore_ascii_case("gguf")).unwrap_or(false) {
                out.push(path);
            }
        } else if path.is_dir() {
            scan_gguf_dir_recursive(&path, depth + 1, out);
        }
    }
}

fn scan_local_gguf_entries(extra_dirs: &[PathBuf]) -> Vec<DiscoveredModelEntry> {
    let mut dirs = Vec::new();
    if let Ok(env_dir) = std::env::var("HGB_MODELS_DIR") {
        if !env_dir.trim().is_empty() {
            dirs.push(PathBuf::from(env_dir));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let h = PathBuf::from(home);
        dirs.push(h.join(".hgb").join("models"));
        dirs.push(h.join(".cache").join("lm-studio").join("models"));
        dirs.push(h.join("models"));
    }
    dirs.extend(extra_dirs.iter().cloned());

    let mut files = Vec::new();
    let mut seen_paths = HashSet::new();
    for d in dirs {
        if let Ok(canon) = std::fs::canonicalize(&d) {
            if seen_paths.insert(canon.clone()) {
                scan_gguf_dir_recursive(&canon, 0, &mut files);
            }
        }
    }
    files.sort();

    let mut entries = Vec::new();
    for path in files {
        let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("model");
        let size_bytes = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        let size_mb = size_bytes as f64 / (1024.0 * 1024.0);
        let id = format!("gguf/{}", stem);
        let size_label = if size_mb >= 1024.0 {
            format!("{:.2} GB", size_mb / 1024.0)
        } else {
            format!("{:.1} MB", size_mb)
        };
        entries.push(DiscoveredModelEntry {
            id: id.clone(),
            ipc_label: format!("{} ({})", id, size_label),
            display_name: format!("{} (GGUF File)", stem),
            provider_id: "gguf".to_string(),
            provider_display: "Local GGUF Weights".to_string(),
            is_local: true,
            is_available: true,
            context_window: 32_768,
            tier: "local-gguf".to_string(),
            details: format!("{} • {}", size_label, path.display()),
            origin: ModelOrigin::LocalGgufFile,
        });
    }
    entries
}

/// Scan `~/.ollama/models/manifests` when the Ollama HTTP daemon is offline.
pub fn scan_offline_ollama_manifests() -> Vec<String> {
    let base = if let Ok(models_dir) = std::env::var("OLLAMA_MODELS") {
        PathBuf::from(models_dir).join("manifests")
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".ollama").join("models").join("manifests")
    } else {
        return Vec::new();
    };

    let mut discovered = Vec::new();
    let Ok(registries) = std::fs::read_dir(&base) else {
        return discovered;
    };
    for reg_entry in registries.flatten() {
        let reg_path = reg_entry.path();
        if !reg_path.is_dir() {
            continue;
        }
        let Ok(namespaces) = std::fs::read_dir(&reg_path) else {
            continue;
        };
        for ns_entry in namespaces.flatten() {
            let ns_path = ns_entry.path();
            if !ns_path.is_dir() {
                continue;
            }
            let ns_name = ns_entry.file_name().to_string_lossy().to_string();
            let Ok(models) = std::fs::read_dir(&ns_path) else {
                continue;
            };
            for model_entry in models.flatten() {
                let model_path = model_entry.path();
                if !model_path.is_dir() {
                    continue;
                }
                let model_name = model_entry.file_name().to_string_lossy().to_string();
                let Ok(tags) = std::fs::read_dir(&model_path) else {
                    continue;
                };
                for tag_entry in tags.flatten() {
                    if tag_entry.path().is_file() {
                        let tag = tag_entry.file_name().to_string_lossy().to_string();
                        let full = if ns_name == "library" {
                            format!("{}:{}", model_name, tag)
                        } else {
                            format!("{}/{}:{}", ns_name, model_name, tag)
                        };
                        discovered.push(full);
                    }
                }
            }
        }
    }
    discovered.sort();
    discovered.dedup();
    discovered
}

fn tcp_endpoint_open(base_url: &str, timeout_ms: u64) -> bool {
    let trimmed = base_url
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://");
    let host_port = trimmed.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        return false;
    }
    let with_port = if host_port.contains(':') {
        host_port.to_string()
    } else if base_url.starts_with("https://") {
        format!("{}:443", host_port)
    } else {
        format!("{}:80", host_port)
    };
    if let Ok(addrs) = with_port.to_socket_addrs() {
        for sa in addrs {
            if std::net::TcpStream::connect_timeout(&sa, Duration::from_millis(timeout_ms)).is_ok() {
                return true;
            }
        }
    }
    false
}

async fn probe_openai_v1_models(
    client: &reqwest::Client,
    models_url: &str,
    bearer: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Vec<String> {
    let mut req = client.get(models_url);
    if let Some(tok) = bearer {
        req = req.header(reqwest::header::AUTHORIZATION, format!("Bearer {}", tok));
    }
    for (k, v) in extra_headers {
        req = req.header(*k, *v);
    }

    let Ok(resp) = req.send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(val) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };

    let arr = val
        .get("data")
        .and_then(|d| d.as_array())
        .or_else(|| val.get("models").and_then(|d| d.as_array()));

    let Some(items) = arr else {
        return Vec::new();
    };

    items
        .iter()
        .filter_map(|item| {
            item.get("id")
                .or_else(|| item.get("slug"))
                .or_else(|| item.get("name"))
                .and_then(|v| v.as_str())
                .map(|s| s.strip_prefix("models/").unwrap_or(s).to_string())
        })
        .collect()
}

fn local_server_candidates(extra_servers: &[(String, String)]) -> Vec<(String, String)> {
    let mut targets: Vec<(String, String)> = Vec::new();
    if let Ok(u) = std::env::var("LLAMA_SERVER_URL") {
        if !u.trim().is_empty() {
            targets.push(("llama.cpp".to_string(), u));
        }
    } else {
        targets.push(("llama.cpp".to_string(), "http://127.0.0.1:8080".to_string()));
    }

    if let Ok(u) = std::env::var("LM_STUDIO_HOST") {
        if !u.trim().is_empty() {
            targets.push(("lm-studio".to_string(), u));
        }
    } else {
        targets.push(("lm-studio".to_string(), "http://127.0.0.1:1234".to_string()));
    }

    if let Ok(u) = std::env::var("VLLM_BASE_URL") {
        if !u.trim().is_empty() {
            targets.push(("vllm".to_string(), u));
        }
    } else {
        targets.push(("vllm".to_string(), "http://127.0.0.1:8000".to_string()));
    }

    targets.push(("sglang".to_string(), "http://127.0.0.1:30000".to_string()));
    targets.extend(extra_servers.iter().cloned());
    targets
}

fn sanitize_models_url(base_url: &str) -> String {
    let trimmed = base_url.trim().trim_end_matches('/');
    if trimmed.ends_with("/models") {
        trimmed.to_string()
    } else if trimmed.ends_with("/v1") {
        format!("{}/models", trimmed)
    } else {
        format!("{}/v1/models", trimmed)
    }
}

async fn probe_gemini_live_models(
    client: &reqwest::Client,
    api_key: Option<&str>,
    oauth_token: Option<&str>,
) -> Vec<(String, String)> {
    let req = if let Some(key) = api_key {
        let url = format!(
            "https://generativelanguage.googleapis.com/v1beta/models?key={}&pageSize=100",
            key
        );
        client.get(url)
    } else if let Some(tok) = oauth_token {
        client
            .get("https://generativelanguage.googleapis.com/v1beta/models?pageSize=100")
            .header(reqwest::header::AUTHORIZATION, format!("Bearer {}", tok))
    } else {
        return Vec::new();
    };

    let Ok(resp) = req.send().await else {
        return Vec::new();
    };
    if !resp.status().is_success() {
        return Vec::new();
    }
    let Ok(val) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    let Some(items) = val.get("models").and_then(|d| d.as_array()) else {
        return Vec::new();
    };

    let mut out: Vec<(String, String)> = Vec::new();
    for item in items {
        let Some(raw_name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let id = raw_name.strip_prefix("models/").unwrap_or(raw_name).to_string();
        let lower = id.to_ascii_lowercase();
        if !lower.starts_with("gemini-")
            || lower.contains("embedding")
            || lower.contains("aqa")
            || lower.contains("tts")
            || lower.contains("imagen")
        {
            continue;
        }
        if let Some(methods) = item
            .get("supportedGenerationMethods")
            .and_then(|m| m.as_array())
        {
            let supports_generate = methods
                .iter()
                .any(|m| m.as_str() == Some("generateContent"));
            if !supports_generate {
                continue;
            }
        }
        out.push((id, "Live API • Serving".to_string()));
    }
    // Sort newest Gemini versions first
    out.sort_by(|a, b| b.0.cmp(&a.0));
    out
}

fn filter_openai_chat_model(id: &str) -> bool {
    let l = id.to_lowercase();
    (l.starts_with("gpt-")
        || l.starts_with("o1")
        || l.starts_with("o3")
        || l.starts_with("o4")
        || l.starts_with("chatgpt-"))
        && !l.contains("audio")
        && !l.contains("realtime")
        && !l.contains("transcribe")
        && !l.contains("tts")
        && !l.contains("image")
        && !l.contains("moderation")
        && !l.contains("embedding")
}

/// System-wide Local + Frontier LLM autodetection engine
pub struct ModelDiscoveryEngine;

impl ModelDiscoveryEngine {
    /// On-disk JSON cache path (`$HGB_MODEL_CACHE_PATH` or `~/.hgb/model_catalog_cache.json`).
    pub fn cache_file_path() -> PathBuf {
        if let Ok(explicit) = std::env::var("HGB_MODEL_CACHE_PATH") {
            if !explicit.trim().is_empty() {
                return PathBuf::from(explicit);
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            PathBuf::from(home).join(".hgb").join("model_catalog_cache.json")
        } else {
            PathBuf::from(".hgb_model_catalog_cache.json")
        }
    }

    fn store_cached_inventory(inv: &SystemModelInventory, include_unconfigured_frontier: bool) -> CachedModelInventory {
        let cached = CachedModelInventory {
            refreshed_at_unix: unix_now_secs(),
            include_unconfigured_frontier,
            live_verified_count: inv.live_verified_count(),
            inventory: inv.clone(),
        };
        if let Ok(mut guard) = live_model_cache().write() {
            *guard = Some(cached.clone());
        }
        let path = Self::cache_file_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&cached) {
            let tmp_path = path.with_extension("json.tmp");
            if std::fs::write(&tmp_path, json).is_ok() {
                let _ = std::fs::rename(&tmp_path, &path);
            }
        }
        cached
    }

    fn load_cached_inventory(max_age_secs: u64) -> Option<CachedModelInventory> {
        let now = unix_now_secs();
        if let Ok(guard) = live_model_cache().read() {
            if let Some(ref cached) = *guard {
                if now.saturating_sub(cached.refreshed_at_unix) <= max_age_secs {
                    return Some(cached.clone());
                }
            }
        }
        let path = Self::cache_file_path();
        if let Ok(content) = std::fs::read_to_string(&path) {
            if let Ok(cached) = serde_json::from_str::<CachedModelInventory>(&content) {
                if now.saturating_sub(cached.refreshed_at_unix) <= max_age_secs {
                    if let Ok(mut guard) = live_model_cache().write() {
                        *guard = Some(cached.clone());
                    }
                    return Some(cached);
                }
            }
        }
        None
    }

    /// Returns `(refreshed_at_unix, local_count, frontier_count, live_verified_count)` if refreshed.
    pub fn last_refresh_summary() -> Option<(u64, usize, usize, usize)> {
        Self::load_cached_inventory(86_400).map(|c| {
            (
                c.refreshed_at_unix,
                c.inventory.local_models.len(),
                c.inventory.frontier_models.len(),
                c.live_verified_count,
            )
        })
    }

    /// Perform a full live refresh of local runtimes and authenticated frontier APIs,
    /// updating both the in-memory cache and `~/.hgb/model_catalog_cache.json`.
    pub async fn refresh_live_catalog(include_unconfigured_frontier: bool) -> SystemModelInventory {
        let full = Self::discover_with_options(ModelDiscoveryOptions {
            include_unconfigured_frontier: true,
            query_live_remote_apis: true,
            extra_gguf_dirs: Vec::new(),
            extra_local_servers: Vec::new(),
            remote_timeout_ms: 2_500,
        })
        .await;
        Self::store_cached_inventory(&full, true);
        if include_unconfigured_frontier {
            full
        } else {
            full.filtered_for_configured()
        }
    }

    /// Spawn a non-blocking startup refresh task on the active Tokio runtime so the UI/CLI
    /// opens immediately while local and frontier serving models refresh in the background.
    pub fn spawn_startup_refresh() {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = Self::refresh_live_catalog(true).await;
            });
        }
    }

    /// Instant non-blocking lookup for TUI/REPL pickers: returns the live-refreshed catalog
    /// from memory or disk cache (up to 30 min old), falling back to a synchronous local scan.
    pub fn cached_or_sync_snapshot(include_unconfigured_frontier: bool) -> SystemModelInventory {
        if let Some(cached) = Self::load_cached_inventory(1_800) {
            if include_unconfigured_frontier {
                if cached.include_unconfigured_frontier {
                    return cached.inventory;
                }
            } else {
                return cached.inventory.filtered_for_configured();
            }
        }
        Self::discover_sync_snapshot(include_unconfigured_frontier)
    }

    /// Discover installed local LLMs and authenticated/installed frontier LLMs using default options.
    pub async fn discover_installed() -> SystemModelInventory {
        Self::discover_with_options(ModelDiscoveryOptions::default()).await
    }

    /// Discover all local + frontier models, optionally including unconfigured frontier catalogs.
    pub async fn discover_with_options(opts: ModelDiscoveryOptions) -> SystemModelInventory {
        let mut local_models = Vec::new();
        let mut frontier_models = Vec::new();
        let mut providers = Vec::new();
        let mut seen_local_ids = HashSet::new();
        let mut seen_frontier_ids = HashSet::new();

        // ------------------------------------------------------------------
        // 1. LOCAL LLM AUTODETECTION
        // ------------------------------------------------------------------

        // 1a. In-process embedded GGUF engine (always built into Hagibis)
        seen_local_ids.insert("in-process-gguf".to_string());
        local_models.push(DiscoveredModelEntry {
            id: "in-process-gguf".to_string(),
            ipc_label: "in-process-gguf".to_string(),
            display_name: "Hagibis In-Process GGUF Engine".to_string(),
            provider_id: "in-process".to_string(),
            provider_display: "Hagibis Embedded Inference".to_string(),
            is_local: true,
            is_available: true,
            context_window: 32_768,
            tier: "embedded".to_string(),
            details: "Zero-HTTP built-in inference engine".to_string(),
            origin: ModelOrigin::LocalInProcess,
        });
        providers.push(DetectedProviderInfo {
            provider_id: "in-process".to_string(),
            display_name: "Hagibis Embedded GGUF".to_string(),
            is_local: true,
            available: true,
            auth_or_runtime: "Built-in Microkernel Runtime".to_string(),
            endpoint: "in-process".to_string(),
            cli_installed: None,
            model_count: 1,
        });

        // 1b. Resident GGUF weight files on disk
        let gguf_entries = scan_local_gguf_entries(&opts.extra_gguf_dirs);
        let gguf_count = gguf_entries.len();
        for g in gguf_entries {
            if seen_local_ids.insert(g.id.clone()) {
                local_models.push(g);
            }
        }
        providers.push(DetectedProviderInfo {
            provider_id: "gguf".to_string(),
            display_name: "Local GGUF Weights (~/.hgb/models)".to_string(),
            is_local: true,
            available: gguf_count > 0,
            auth_or_runtime: if gguf_count > 0 {
                format!("{} GGUF file(s) discovered", gguf_count)
            } else {
                "No .gguf files present (use 'hgb model-pull <name>')".to_string()
            },
            endpoint: "~/.hgb/models".to_string(),
            cli_installed: None,
            model_count: gguf_count,
        });

        // 1c. Local Ollama Engine (live HTTP /api/tags, with offline ~/.ollama/models/manifests fallback)
        let ollama_bin = find_binary_in_path(&["ollama"]).map(|p| p.to_string_lossy().to_string());
        let ollama_online = OllamaProvider::is_available();
        let ollama_host = std::env::var("OLLAMA_HOST")
            .unwrap_or_else(|_| crate::providers::ollama::DEFAULT_OLLAMA_HOST.to_string());
        let mut ollama_count = 0usize;

        if ollama_online {
            if let Some(prov) = OllamaProvider::auto_discover() {
                if let Ok(tags) = prov.list_model_details().await {
                    for tag in tags {
                        let id = format!("ollama/{}", tag.name);
                        let label = format!(
                            "ollama/{} [{}] ({})",
                            tag.name,
                            tag.param_summary(),
                            tag.formatted_size()
                        );
                        let details = format!("{} • {} • {}", tag.param_summary(), tag.formatted_size(), prov.base_url());
                        if seen_local_ids.insert(id.clone()) {
                            ollama_count += 1;
                            local_models.push(DiscoveredModelEntry {
                                id,
                                ipc_label: label,
                                display_name: tag.name.clone(),
                                provider_id: "ollama".to_string(),
                                provider_display: "Local Ollama Engine".to_string(),
                                is_local: true,
                                is_available: true,
                                context_window: tag
                                    .details
                                    .as_ref()
                                    .and_then(|d| d.context_length)
                                    .unwrap_or(32_768) as usize,
                                tier: "local-ollama".to_string(),
                                details,
                                origin: ModelOrigin::LocalOllama,
                            });
                        }
                    }
                }
            }
        }
        if ollama_count == 0 {
            let manifests = scan_offline_ollama_manifests();
            for m_name in manifests {
                let id = format!("ollama/{}", m_name);
                if seen_local_ids.insert(id.clone()) {
                    ollama_count += 1;
                    let status_note = if ollama_online {
                        "Online"
                    } else {
                        "Manifest installed (ollama serve offline)"
                    };
                    local_models.push(DiscoveredModelEntry {
                        id: id.clone(),
                        ipc_label: format!("{} ({})", id, status_note),
                        display_name: m_name,
                        provider_id: "ollama".to_string(),
                        provider_display: "Local Ollama Engine".to_string(),
                        is_local: ollama_online,
                        is_available: ollama_online,
                        context_window: 32_768,
                        tier: "local-ollama".to_string(),
                        details: status_note.to_string(),
                        origin: ModelOrigin::LocalOllama,
                    });
                }
            }
        }
        providers.push(DetectedProviderInfo {
            provider_id: "ollama".to_string(),
            display_name: "Local Ollama Engine".to_string(),
            is_local: true,
            available: ollama_online,
            auth_or_runtime: if ollama_online {
                format!("Online ({} installed model(s))", ollama_count)
            } else if ollama_bin.is_some() || ollama_count > 0 {
                format!("Binary/manifests installed, daemon offline ({} manifest(s))", ollama_count)
            } else {
                "Not running".to_string()
            },
            endpoint: ollama_host,
            cli_installed: ollama_bin,
            model_count: ollama_count,
        });

        // 1d. Local OpenAI-Compatible Inference Servers (llama.cpp, LM Studio, vLLM, SGLang, test targets)
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_millis(opts.remote_timeout_ms))
            .connect_timeout(Duration::from_millis(400))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let local_bins_summary: Vec<(&str, Option<PathBuf>)> = vec![
            ("llama.cpp", find_binary_in_path(&["llama-server", "llama-cli"])),
            ("lm-studio", find_binary_in_path(&["lmstudio", "lms"])),
            ("vllm", find_binary_in_path(&["vllm"])),
            ("sglang", find_binary_in_path(&["sglang"])),
        ];

        let mut detected_server_models = 0usize;
        for (runtime, base_url) in local_server_candidates(&opts.extra_local_servers) {
            if !tcp_endpoint_open(&base_url, 180) {
                continue;
            }
            let models_url = sanitize_models_url(&base_url);
            let fetched = probe_openai_v1_models(&http_client, &models_url, None, &[]).await;
            for raw_id in fetched {
                let prefixed = format!("local/{}/{}", runtime, raw_id);
                if seen_local_ids.insert(prefixed.clone()) {
                    detected_server_models += 1;
                    local_models.push(DiscoveredModelEntry {
                        id: prefixed.clone(),
                        ipc_label: prefixed,
                        display_name: format!("{} ({})", raw_id, runtime),
                        provider_id: "local-server".to_string(),
                        provider_display: format!("Local {} Server", runtime),
                        is_local: true,
                        is_available: true,
                        context_window: 32_768,
                        tier: "local-server".to_string(),
                        details: base_url.clone(),
                        origin: ModelOrigin::LocalOpenAiServer,
                    });
                }
            }
        }
        let installed_server_bins: Vec<&str> = local_bins_summary
            .iter()
            .filter_map(|(name, path)| path.as_ref().map(|_| *name))
            .collect();
        if detected_server_models > 0 || !installed_server_bins.is_empty() {
            providers.push(DetectedProviderInfo {
                provider_id: "local-server".to_string(),
                display_name: "Local OpenAI Inference Servers".to_string(),
                is_local: true,
                available: detected_server_models > 0,
                auth_or_runtime: if detected_server_models > 0 {
                    format!("Active OpenAI-compatible port ({} model(s))", detected_server_models)
                } else {
                    format!("CLI installed [{}], server offline", installed_server_bins.join(", "))
                },
                endpoint: "127.0.0.1:{8080,1234,8000,30000}".to_string(),
                cli_installed: if installed_server_bins.is_empty() {
                    None
                } else {
                    Some(installed_server_bins.join(", "))
                },
                model_count: detected_server_models,
            });
        }

        // ------------------------------------------------------------------
        // 2. FRONTIER LLM AUTODETECTION & CONCURRENT LIVE SERVING PROBES
        // ------------------------------------------------------------------
        let gemini_cli = find_binary_in_path(&["gemini"]).map(|p| p.to_string_lossy().to_string());
        let gemini_key = GeminiProvider::resolve_api_key();
        let gemini_oauth = GeminiOAuthManager::is_authenticated();
        let gemini_available = gemini_key.is_some() || gemini_oauth;
        let gemini_details = GeminiProvider::credential_status();

        let codex_cli = find_binary_in_path(&["codex"]).map(|p| p.to_string_lossy().to_string());
        let codex_creds = CodexAuthEngine::load_credentials();
        let codex_available = codex_creds.is_some();
        let codex_reason = if let Some(ref c) = codex_creds {
            format!("ChatGPT Web Auth ({})", c.email.as_deref().unwrap_or("Authenticated"))
        } else if codex_cli.is_some() {
            "Codex CLI installed (run 'hgb auth-codex' to link)".to_string()
        } else {
            "Unauthenticated (run 'hgb auth-codex')".to_string()
        };

        let openai_key = OpenAiCompatibleProvider::resolve_key_for(&["OPENAI_API_KEY"], "openai_api_key");
        let azure_available = AzureOpenAiProvider::auto_discover().is_some();
        let openai_available = openai_key.is_some() || azure_available;
        let openai_reason = if openai_key.is_some() {
            "OpenAI API Key configured".to_string()
        } else if azure_available {
            "Azure OpenAI Service configured".to_string()
        } else if codex_available {
            "Auto-Routed via Codex ChatGPT Web Auth".to_string()
        } else {
            "Unconfigured (export OPENAI_API_KEY or run 'hgb auth openai')".to_string()
        };

        let claude_cli = find_binary_in_path(&["claude"]).map(|p| p.to_string_lossy().to_string());
        let anthropic_key =
            OpenAiCompatibleProvider::resolve_key_for(&["ANTHROPIC_API_KEY"], "anthropic_api_key");
        let anthropic_available = anthropic_key.is_some();
        let anthropic_reason = if anthropic_available {
            AnthropicProvider::credential_status()
        } else if claude_cli.is_some() {
            "Claude CLI detected (export ANTHROPIC_API_KEY for direct API)".to_string()
        } else {
            AnthropicProvider::credential_status()
        };

        let copilot_engine = CopilotAuthEngine::new();
        let copilot_available = copilot_engine.load_credentials().ok().flatten().is_some();
        let copilot_reason = if copilot_available {
            "Copilot OAuth Device Flow authenticated".to_string()
        } else {
            "Unauthenticated (run 'hgb auth-copilot')".to_string()
        };

        // Fire all authenticated frontier `/models` probes concurrently so startup refresh stays fast
        let query_live = opts.query_live_remote_apis;
        let timeout_ms = opts.remote_timeout_ms;

        let gemini_fut = async {
            if !query_live || !gemini_available {
                return Vec::new();
            }
            let oauth_tok = if gemini_key.is_none() && gemini_oauth {
                let mut mgr = GeminiOAuthManager::new();
                tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    mgr.get_valid_access_token(),
                )
                .await
                .ok()
                .and_then(|r| r.ok())
            } else {
                None
            };
            probe_gemini_live_models(&http_client, gemini_key.as_deref(), oauth_tok.as_deref()).await
        };

        let codex_fut = async {
            let mut out = Vec::new();
            if query_live && codex_available {
                let codex_engine = CodexAuthEngine::new();
                if let Ok(Ok(live_models)) = tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    codex_engine.fetch_models(),
                )
                .await
                {
                    for m in live_models {
                        if m.visibility.as_deref() != Some("hide") {
                            out.push((
                                m.slug,
                                m.title.unwrap_or_else(|| "Live Codex • Serving".to_string()),
                            ));
                        }
                    }
                }
            }
            out
        };

        let openai_fut = async {
            let mut out = Vec::new();
            if query_live {
                if let Some(ref key) = openai_key {
                    let ids = probe_openai_v1_models(
                        &http_client,
                        "https://api.openai.com/v1/models",
                        Some(key),
                        &[],
                    )
                    .await;
                    for id in ids {
                        if filter_openai_chat_model(&id) {
                            out.push((id, "Live API • Serving".to_string()));
                        }
                    }
                    out.sort_by(|a, b| b.0.cmp(&a.0));
                }
            }
            out
        };

        let anthropic_fut = async {
            let mut out = Vec::new();
            if query_live {
                if let Some(ref key) = anthropic_key {
                    if let Ok(resp) = http_client
                        .get("https://api.anthropic.com/v1/models")
                        .header("x-api-key", key)
                        .header("anthropic-version", "2023-06-01")
                        .send()
                        .await
                    {
                        if resp.status().is_success() {
                            if let Ok(v) = resp.json::<serde_json::Value>().await {
                                if let Some(items) = v.get("data").and_then(|d| d.as_array()) {
                                    for it in items {
                                        if let Some(id) = it.get("id").and_then(|s| s.as_str()) {
                                            out.push((id.to_string(), "Live API • Serving".to_string()));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            out
        };

        let copilot_fut = async {
            let mut out = Vec::new();
            if query_live && copilot_available {
                if let Ok(Ok(tok)) = tokio::time::timeout(
                    Duration::from_millis(timeout_ms),
                    copilot_engine.get_valid_session_token(),
                )
                .await
                {
                    let ids = probe_openai_v1_models(
                        &http_client,
                        "https://api.individual.githubcopilot.com/models",
                        Some(&tok),
                        &[
                            ("Editor-Version", "vscode/1.99.0"),
                            ("Copilot-Integration-Id", "vscode-chat"),
                        ],
                    )
                    .await;
                    for id in ids {
                        out.push((id, "Live Copilot • Serving".to_string()));
                    }
                }
            }
            out
        };

        let (live_gemini_ids, live_codex_ids, live_openai_ids, live_anthropic_ids, live_copilot_ids) =
            tokio::join!(gemini_fut, codex_fut, openai_fut, anthropic_fut, copilot_fut);

        // 2a. Google Gemini
        let before_g = frontier_models.len();
        if gemini_available || gemini_cli.is_some() || opts.include_unconfigured_frontier {
            push_specs_merged(
                &mut frontier_models,
                &mut seen_frontier_ids,
                FRONTIER_GEMINI_MODELS,
                live_gemini_ids,
                gemini_available,
                &gemini_details,
            );
        }
        providers.push(DetectedProviderInfo {
            provider_id: "gemini".to_string(),
            display_name: "Google Gemini".to_string(),
            is_local: false,
            available: gemini_available,
            auth_or_runtime: gemini_details,
            endpoint: "https://generativelanguage.googleapis.com/v1beta".to_string(),
            cli_installed: gemini_cli,
            model_count: frontier_models.len().saturating_sub(before_g),
        });

        // 2b. OpenAI Codex ChatGPT Web Auth
        let before_codex = frontier_models.len();
        if codex_available || codex_cli.is_some() || opts.include_unconfigured_frontier {
            push_specs_merged(
                &mut frontier_models,
                &mut seen_frontier_ids,
                FRONTIER_CODEX_MODELS,
                live_codex_ids,
                codex_available,
                &codex_reason,
            );
        }
        providers.push(DetectedProviderInfo {
            provider_id: "codex".to_string(),
            display_name: "OpenAI Codex Web Auth".to_string(),
            is_local: false,
            available: codex_available,
            auth_or_runtime: codex_reason,
            endpoint: "https://chatgpt.com/backend-api/codex".to_string(),
            cli_installed: codex_cli,
            model_count: frontier_models.len().saturating_sub(before_codex),
        });

        // 2c. OpenAI Direct API & Azure OpenAI
        let before_oa = frontier_models.len();
        if openai_available || codex_available || opts.include_unconfigured_frontier {
            push_specs_merged(
                &mut frontier_models,
                &mut seen_frontier_ids,
                FRONTIER_OPENAI_MODELS,
                live_openai_ids,
                openai_available || codex_available,
                &openai_reason,
            );
        }
        providers.push(DetectedProviderInfo {
            provider_id: "openai".to_string(),
            display_name: "OpenAI API / Azure OpenAI".to_string(),
            is_local: false,
            available: openai_available,
            auth_or_runtime: openai_reason,
            endpoint: "https://api.openai.com/v1".to_string(),
            cli_installed: None,
            model_count: frontier_models.len().saturating_sub(before_oa),
        });

        // 2d. Anthropic Claude
        let before_anth = frontier_models.len();
        if anthropic_available || claude_cli.is_some() || opts.include_unconfigured_frontier {
            push_specs_merged(
                &mut frontier_models,
                &mut seen_frontier_ids,
                FRONTIER_ANTHROPIC_MODELS,
                live_anthropic_ids,
                anthropic_available,
                &anthropic_reason,
            );
        }
        providers.push(DetectedProviderInfo {
            provider_id: "anthropic".to_string(),
            display_name: "Anthropic Claude".to_string(),
            is_local: false,
            available: anthropic_available,
            auth_or_runtime: anthropic_reason,
            endpoint: "https://api.anthropic.com/v1".to_string(),
            cli_installed: claude_cli,
            model_count: frontier_models.len().saturating_sub(before_anth),
        });

        // 2e. GitHub Copilot Bridge
        let before_cop = frontier_models.len();
        if copilot_available || opts.include_unconfigured_frontier {
            push_specs_merged(
                &mut frontier_models,
                &mut seen_frontier_ids,
                FRONTIER_COPILOT_MODELS,
                live_copilot_ids,
                copilot_available,
                &copilot_reason,
            );
        }
        providers.push(DetectedProviderInfo {
            provider_id: "copilot".to_string(),
            display_name: "GitHub Copilot".to_string(),
            is_local: false,
            available: copilot_available,
            auth_or_runtime: copilot_reason,
            endpoint: "https://api.individual.githubcopilot.com".to_string(),
            cli_installed: None,
            model_count: frontier_models.len().saturating_sub(before_cop),
        });

        // 2f. Data-driven OpenAI-compatible Frontier APIs (DeepSeek, xAI Grok, Mistral, Groq, OpenRouter, NVIDIA NIM)
        let openai_compat_providers: &[(&str, &str, &str, &[&str], &str, &[FrontierModelSpec])] = &[
            (
                "deepseek",
                "DeepSeek",
                "https://api.deepseek.com",
                &["DEEPSEEK_API_KEY"],
                "deepseek_api_key",
                FRONTIER_DEEPSEEK_MODELS,
            ),
            (
                "xai",
                "xAI Grok",
                "https://api.x.ai/v1",
                &["XAI_API_KEY"],
                "xai_api_key",
                FRONTIER_XAI_MODELS,
            ),
            (
                "mistral",
                "Mistral AI",
                "https://api.mistral.ai/v1",
                &["MISTRAL_API_KEY"],
                "mistral_api_key",
                FRONTIER_MISTRAL_MODELS,
            ),
            (
                "groq",
                "Groq LPU",
                "https://api.groq.com/openai/v1",
                &["GROQ_API_KEY"],
                "groq_api_key",
                FRONTIER_GROQ_MODELS,
            ),
            (
                "openrouter",
                "OpenRouter",
                "https://openrouter.ai/api/v1",
                &["OPENROUTER_API_KEY"],
                "openrouter_api_key",
                FRONTIER_OPENROUTER_MODELS,
            ),
            (
                "nvidia",
                "NVIDIA NIM",
                "https://integrate.api.nvidia.com/v1",
                &["NVIDIA_API_KEY"],
                "nvidia_api_key",
                FRONTIER_NVIDIA_MODELS,
            ),
        ];

        for (pid, pname, base_url, env_vars, cred_field, specs) in openai_compat_providers {
            let key_opt = OpenAiCompatibleProvider::resolve_key_for(env_vars, cred_field);
            let available = key_opt.is_some();
            let reason = if available {
                format!("{} API Key configured", pname)
            } else {
                format!("Unconfigured (export {} or 'hgb key {}')", env_vars[0], pid)
            };

            let mut live_ids = Vec::new();
            if opts.query_live_remote_apis {
                if let Some(ref key) = key_opt {
                    let models_url = sanitize_models_url(base_url);
                    let fetched =
                        probe_openai_v1_models(&http_client, &models_url, Some(key), &[]).await;
                    let cap = if *pid == "openrouter" { 25 } else { 100 };
                    for id in fetched.into_iter().take(cap) {
                        live_ids.push((id, "Live API • Serving".to_string()));
                    }
                }
            }

            let before = frontier_models.len();
            if available || opts.include_unconfigured_frontier {
                push_specs_merged(
                    &mut frontier_models,
                    &mut seen_frontier_ids,
                    specs,
                    live_ids,
                    available,
                    &reason,
                );
            }
            providers.push(DetectedProviderInfo {
                provider_id: pid.to_string(),
                display_name: pname.to_string(),
                is_local: false,
                available,
                auth_or_runtime: reason,
                endpoint: base_url.to_string(),
                cli_installed: None,
                model_count: frontier_models.len().saturating_sub(before),
            });
        }

        SystemModelInventory {
            local_models,
            frontier_models,
            providers,
        }
    }

    /// Synchronous snapshot of installed local + authenticated/cataloged frontier models (for sync TUI contexts).
    pub fn discover_sync_snapshot(include_unconfigured_frontier: bool) -> SystemModelInventory {
        let mut local_models = Vec::new();
        let mut frontier_models = Vec::new();
        let mut providers = Vec::new();
        let mut seen_local = HashSet::new();
        let mut seen_frontier = HashSet::new();

        // 1. Local embedded + GGUF + Ollama
        seen_local.insert("in-process-gguf".to_string());
        local_models.push(DiscoveredModelEntry {
            id: "in-process-gguf".to_string(),
            ipc_label: "in-process-gguf".to_string(),
            display_name: "Hagibis In-Process GGUF Engine".to_string(),
            provider_id: "in-process".to_string(),
            provider_display: "Hagibis Embedded Inference".to_string(),
            is_local: true,
            is_available: true,
            context_window: 32_768,
            tier: "embedded".to_string(),
            details: "Zero-HTTP built-in inference".to_string(),
            origin: ModelOrigin::LocalInProcess,
        });

        for g in scan_local_gguf_entries(&[]) {
            if seen_local.insert(g.id.clone()) {
                local_models.push(g);
            }
        }

        let ollama_online = OllamaProvider::is_available();
        let installed = OllamaProvider::installed_models();
        let mut ollama_count = 0usize;
        for tag in installed {
            let id = tag.name.clone();
            if seen_local.insert(id.clone()) {
                ollama_count += 1;
                local_models.push(DiscoveredModelEntry {
                    id: id.clone(),
                    ipc_label: format!("ollama/{}", tag.name),
                    display_name: tag.name.clone(),
                    provider_id: "ollama".to_string(),
                    provider_display: "Local Ollama".to_string(),
                    is_local: true,
                    is_available: true,
                    context_window: tag.details.as_ref().and_then(|d| d.context_length).unwrap_or(32_768) as usize,
                    tier: "local-ollama".to_string(),
                    details: format!("{} • {}", tag.param_summary(), tag.formatted_size()),
                    origin: ModelOrigin::LocalOllama,
                });
            }
        }
        if ollama_count == 0 {
            for m_name in scan_offline_ollama_manifests() {
                if seen_local.insert(m_name.clone()) {
                    local_models.push(DiscoveredModelEntry {
                        id: m_name.clone(),
                        ipc_label: format!("ollama/{}", m_name),
                        display_name: m_name,
                        provider_id: "ollama".to_string(),
                        provider_display: "Local Ollama (Manifest)".to_string(),
                        is_local: ollama_online,
                        is_available: ollama_online,
                        context_window: 32_768,
                        tier: "local-ollama".to_string(),
                        details: if ollama_online { "Online" } else { "Offline manifest" }.to_string(),
                        origin: ModelOrigin::LocalOllama,
                    });
                }
            }
        }

        // 2. Frontier providers (auth check + new frontier versions)
        let gemini_ok = GeminiProvider::is_available();
        let codex_ok = CodexAuthEngine::is_available();
        let openai_ok = OpenAiCompatibleProvider::is_openai_available() || AzureOpenAiProvider::auto_discover().is_some();
        let anth_ok = AnthropicProvider::is_available();
        let copilot_ok = CopilotAuthEngine::new().load_credentials().ok().flatten().is_some();
        let deepseek_ok = OpenAiCompatibleProvider::discover_deepseek().is_some();
        let xai_ok = OpenAiCompatibleProvider::discover_xai().is_some();
        let mistral_ok = OpenAiCompatibleProvider::discover_mistral().is_some();
        let groq_ok = OpenAiCompatibleProvider::discover_groq().is_some();
        let openrouter_ok = OpenAiCompatibleProvider::discover_openrouter().is_some();
        let nvidia_ok = OpenAiCompatibleProvider::discover_nvidia().is_some();

        let checks: &[(&str, bool, &[FrontierModelSpec], &str)] = &[
            ("gemini", gemini_ok, FRONTIER_GEMINI_MODELS, "Google Gemini"),
            ("codex", codex_ok, FRONTIER_CODEX_MODELS, "ChatGPT Web Auth"),
            ("openai", openai_ok || codex_ok, FRONTIER_OPENAI_MODELS, "OpenAI / Failover"),
            ("anthropic", anth_ok, FRONTIER_ANTHROPIC_MODELS, "Anthropic API"),
            ("copilot", copilot_ok, FRONTIER_COPILOT_MODELS, "Copilot OAuth"),
            ("deepseek", deepseek_ok, FRONTIER_DEEPSEEK_MODELS, "DeepSeek API"),
            ("xai", xai_ok, FRONTIER_XAI_MODELS, "xAI API"),
            ("mistral", mistral_ok, FRONTIER_MISTRAL_MODELS, "Mistral API"),
            ("groq", groq_ok, FRONTIER_GROQ_MODELS, "Groq LPU API"),
            ("openrouter", openrouter_ok, FRONTIER_OPENROUTER_MODELS, "OpenRouter API"),
            ("nvidia", nvidia_ok, FRONTIER_NVIDIA_MODELS, "NVIDIA NIM API"),
        ];

        for (pid, ok, specs, desc) in checks {
            let before = frontier_models.len();
            if *ok || include_unconfigured_frontier {
                push_specs_merged(&mut frontier_models, &mut seen_frontier, specs, Vec::new(), *ok, desc);
            }
            providers.push(DetectedProviderInfo {
                provider_id: (*pid).to_string(),
                display_name: specs.first().map(|s| s.provider_display).unwrap_or(pid).to_string(),
                is_local: false,
                available: *ok,
                auth_or_runtime: (*desc).to_string(),
                endpoint: String::new(),
                cli_installed: None,
                model_count: frontier_models.len().saturating_sub(before),
            });
        }

        SystemModelInventory {
            local_models,
            frontier_models,
            providers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{routing::get, Json, Router};
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn test_classify_provider_and_new_frontier_models() {
        assert_eq!(classify_model_provider("in-process-gguf").0, "in-process");
        assert_eq!(classify_model_provider("ollama/qwen2.5-coder:1.5b").0, "ollama");
        assert_eq!(classify_model_provider("gguf/qwen-local").0, "gguf");
        assert_eq!(classify_model_provider("local/llama.cpp/qwen3:8b").0, "local-server");

        assert_eq!(classify_model_provider("gemini-3.8-flash").0, "gemini");
        assert_eq!(classify_model_provider("gemini-3.1-pro-preview").0, "gemini");
        assert_eq!(classify_model_provider("gpt-6.2-astra").0, "codex");
        assert_eq!(classify_model_provider("gpt-5.3-codex").0, "codex");
        assert_eq!(classify_model_provider("o4-mini").0, "openai");
        assert_eq!(classify_model_provider("o3-pro").0, "openai");
        assert_eq!(classify_model_provider("claude-opus-5-5").0, "anthropic");
        assert_eq!(classify_model_provider("claude-fable-5-2").0, "anthropic");
        assert_eq!(classify_model_provider("deepseek-flash").0, "deepseek");
        assert_eq!(classify_model_provider("deepseek-v4-pro").0, "deepseek");
        assert_eq!(classify_model_provider("grok-4.7").0, "xai");
        assert_eq!(classify_model_provider("mistral-large-4-0").0, "mistral");
        assert_eq!(classify_model_provider("devstral-latest").0, "mistral");

        // Ensure non-Gemini "flash"/"pro" names do not misclassify as Gemini
        assert_ne!(classify_model_provider("deepseek-flash").0, "gemini");
        assert_ne!(classify_model_provider("deepseek-v4-pro").0, "gemini");
        assert_ne!(classify_model_provider("o3-pro").0, "gemini");

        assert!(is_local_model_id("in-process-gguf"));
        assert!(is_local_model_id("ollama/phi3:3.8b"));
        assert!(is_known_frontier_model("gemini-3.8-flash"));
        assert!(is_known_frontier_model("gpt-6.2-astra"));
        assert!(is_known_frontier_model("claude-opus-5-5"));
        assert!(is_known_frontier_model("grok-4.7"));
    }

    #[tokio::test]
    async fn test_autodetect_local_gguf_and_live_local_v1_models_server() {
        let tmp = TempDir::new().unwrap();
        let gguf_dir = tmp.path().join("gguf_models");
        let mgr = crate::gpu_accelerate::GgufModelManager::with_models_dir(&gguf_dir);
        let gguf_path = mgr.pull_model("qwen3-coder-local").unwrap();
        assert!(gguf_path.exists());

        // Real Axum OpenAI-compatible local inference server serving GET /v1/models
        let app = Router::new().route(
            "/v1/models",
            get(|| async {
                Json(json!({
                    "object": "list",
                    "data": [
                        { "id": "qwen3-coder-30b-a3b-instruct" },
                        { "id": "deepseek-r1-distill-32b" }
                    ]
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });

        let opts = ModelDiscoveryOptions {
            include_unconfigured_frontier: true,
            query_live_remote_apis: false,
            extra_gguf_dirs: vec![gguf_dir],
            extra_local_servers: vec![("llama.cpp-test".to_string(), format!("http://{}", addr))],
            remote_timeout_ms: 800,
        };

        let inv = ModelDiscoveryEngine::discover_with_options(opts).await;
        server_task.abort();

        let ids: Vec<&str> = inv.all_models().map(|m| m.id.as_str()).collect();
        assert!(ids.contains(&"in-process-gguf"));
        assert!(ids.contains(&"gguf/qwen3-coder-local"));
        assert!(ids.contains(&"local/llama.cpp-test/qwen3-coder-30b-a3b-instruct"));
        assert!(ids.contains(&"local/llama.cpp-test/deepseek-r1-distill-32b"));

        // Verify all new frontier LLM versions are present when include_unconfigured_frontier=true
        for expected_frontier in [
            "gemini-3.8-flash",
            "gemini-3.1-pro-preview",
            "gpt-6.2-astra",
            "gpt-5.4",
            "gpt-5.3-codex",
            "o4-mini",
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "claude-fable-5-2",
            "claude-sonnet-4-6",
            "deepseek-flash",
            "deepseek-v4-pro",
            "grok-4.7",
            "mistral-large-4-0",
            "devstral-latest",
        ] {
            assert!(
                ids.contains(&expected_frontier),
                "Missing frontier model '{}' in inventory: {:?}",
                expected_frontier,
                ids
            );
        }

        let ipc = inv.to_ipc_model_strings();
        assert!(ipc.contains(&"in-process-gguf".to_string()));
        assert!(ipc.iter().any(|s| s.starts_with("gguf/qwen3-coder-local")));
        assert!(ipc.iter().any(|s| s == "local/llama.cpp-test/qwen3-coder-30b-a3b-instruct"));
    }

    #[tokio::test]
    async fn test_live_cache_roundtrip_and_serving_tag() {
        let tmp = TempDir::new().unwrap();
        let cache_file = tmp.path().join("model_catalog_cache.json");
        std::env::set_var("HGB_MODEL_CACHE_PATH", &cache_file);

        let inv = ModelDiscoveryEngine::discover_with_options(ModelDiscoveryOptions {
            include_unconfigured_frontier: true,
            query_live_remote_apis: false,
            ..Default::default()
        })
        .await;
        let stored = ModelDiscoveryEngine::store_cached_inventory(&inv, true);
        assert!(cache_file.exists(), "Expected model catalog cache file to be written");
        assert!(stored.live_verified_count >= 1);

        let loaded = ModelDiscoveryEngine::cached_or_sync_snapshot(true);
        assert!(loaded.all_models().any(|m| m.id == "in-process-gguf"));
        assert!(loaded.all_models().any(|m| m.id == "gemini-3.8-flash"));

        let summary = ModelDiscoveryEngine::last_refresh_summary();
        assert!(summary.is_some());

        std::env::remove_var("HGB_MODEL_CACHE_PATH");
    }
}
