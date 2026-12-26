//! # Unified AI Provider Router & Cache Fingerprinting
//!
//! Provides a single, unified execution path for LLM completions across
//! Google Gemini, OpenAI / Codex, and local Ollama instances.
//! Calculates BLAKE3 workspace context fingerprints to ensure that cached
//! completions are properly isolated and invalidated when project code changes.

use async_trait::async_trait;
use crate::error::{HgbError, Result};
use crate::traits::HgbProvider;
use crate::codex_oauth::CodexAuthEngine;
use crate::providers::gemini::GeminiProvider;
use crate::providers::ollama::OllamaProvider;
use crate::providers::openai_compatible::{
    AnthropicMessage, AnthropicProvider, ChatMessage, OpenAiCompatibleProvider,
};

/// Unified provider router ensuring consistent model routing and project context fingerprinting
pub struct SharedProviderRouter {
    default_model: Option<String>,
}

impl Default for SharedProviderRouter {
    fn default() -> Self {
        Self::new(None)
    }
}

impl SharedProviderRouter {
    pub fn new(default_model: Option<String>) -> Self {
        Self { default_model }
    }

    /// Compute cryptographic context fingerprint for cache keying
    pub fn compute_context_key(workspace_id: &str, model: &str, prompt: &str) -> String {
        let hash_input = format!("{}:{}:{}", workspace_id, model, prompt.trim());
        blake3::hash(hash_input.as_bytes()).to_hex().to_string()
    }
}

#[async_trait]
impl HgbProvider for SharedProviderRouter {
    fn name(&self) -> &str {
        "shared-provider-router"
    }

    async fn complete(&self, prompt: &str, model: Option<&str>) -> Result<String> {
        let model_name = model
            .map(|s| s.to_string())
            .or_else(|| self.default_model.clone())
            .unwrap_or_else(|| "auto".to_string());

        let (provider_key, _) = crate::model_catalog::classify_model_provider(&model_name);

        // 1. Ollama & Local models — strictly fail closed instead of leaking local prompts to cloud
        let is_explicit_local = model_name != "auto"
            && (matches!(
                provider_key,
                "ollama" | "in-process" | "gguf" | "local-server" | "local_openai" | "llamacpp" | "lmstudio" | "vllm" | "sglang"
            ) || model_name.starts_with("ollama/")
                || model_name.starts_with("local/")
                || model_name.starts_with("gguf/")
                || model_name == "in-process-gguf");
        if is_explicit_local {
            if !OllamaProvider::is_available() {
                return Err(HgbError::Provider(format!(
                    "Local model '{}' requested, but local Ollama runtime is offline. Refusing silent failover to cloud provider (privacy airgap).",
                    model_name
                )));
            }
            let actual_model = model_name
                .strip_prefix("ollama/")
                .or_else(|| model_name.strip_prefix("gguf/"))
                .or_else(|| model_name.strip_prefix("local/"))
                .unwrap_or(&model_name);
            let prov = OllamaProvider::new(None, Some(actual_model.to_string()));
            return prov.complete(prompt, Some(actual_model)).await;
        }

        // 2. OpenAI & ChatGPT Codex Web Auth
        if matches!(provider_key, "openai" | "codex") {
            let is_codex_native = model_name.starts_with("gpt-6")
                || model_name.starts_with("gpt-5.6")
                || model_name.contains("-codex");
            if is_codex_native && CodexAuthEngine::is_available() {
                let codex = CodexAuthEngine::new();
                if let Ok(text) = codex.chat_completion(&model_name, prompt).await {
                    return Ok(text);
                }
            }
            if let Some(prov) = OpenAiCompatibleProvider::discover_openai() {
                let msgs = vec![
                    ChatMessage::system("You are an expert AI software engineer in Hagibis."),
                    ChatMessage::user(prompt),
                ];
                return prov.chat_completion(&msgs, Some(&model_name), None, None).await;
            }
            if CodexAuthEngine::is_available() {
                return CodexAuthEngine::new().chat_completion(&model_name, prompt).await;
            }
        }

        // 3. Anthropic Claude
        if provider_key == "anthropic" {
            if let Some(anth) = AnthropicProvider::auto_discover() {
                let msgs = vec![AnthropicMessage::user(prompt)];
                return anth.messages(&msgs, Some(&model_name), None, None, None).await;
            }
        }

        // 4. DeepSeek, xAI Grok, Mistral, Groq, OpenRouter, NVIDIA NIM
        let openai_compat_opt = match provider_key {
            "deepseek" => OpenAiCompatibleProvider::discover_deepseek()
                .or_else(OpenAiCompatibleProvider::discover_openrouter),
            "xai" => OpenAiCompatibleProvider::discover_xai(),
            "mistral" => OpenAiCompatibleProvider::discover_mistral(),
            "groq" => OpenAiCompatibleProvider::discover_groq(),
            "nvidia" => OpenAiCompatibleProvider::discover_nvidia(),
            "openrouter" => OpenAiCompatibleProvider::discover_openrouter(),
            _ => None,
        };
        if let Some(prov) = openai_compat_opt {
            let msgs = vec![
                ChatMessage::system("You are an expert AI software engineer in Hagibis."),
                ChatMessage::user(prompt),
            ];
            return prov.chat_completion(&msgs, Some(&model_name), None, None).await;
        }

        // 5. Gemini Cloud Provider
        if let Some(gemini) = GeminiProvider::auto_discover() {
            return gemini.complete(prompt, Some(&model_name)).await;
        }

        // 6. Ollama fallback
        if let Some(ollama) = OllamaProvider::auto_discover() {
            return ollama.complete(prompt, None).await;
        }

        Err(HgbError::Provider(
            "No AI LLM provider is currently available. Configure GEMINI_API_KEY, OPENAI_API_KEY, ANTHROPIC_API_KEY, or start Ollama.".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_context_fingerprint_deterministic() {
        let key1 = SharedProviderRouter::compute_context_key("proj_1", "gemini-2.5-flash", "test prompt");
        let key2 = SharedProviderRouter::compute_context_key("proj_1", "gemini-2.5-flash", "test prompt");
        let key3 = SharedProviderRouter::compute_context_key("proj_2", "gemini-2.5-flash", "test prompt");

        assert_eq!(key1, key2);
        assert_ne!(key1, key3);
    }
}
