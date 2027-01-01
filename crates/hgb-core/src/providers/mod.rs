pub mod gemini;
pub mod ollama;
pub mod openai_compatible;
pub mod azure_openai;
pub mod router;

pub use gemini::GeminiProvider;
pub use ollama::{OllamaModelDetails, OllamaModelTag, OllamaProvider};
pub use openai_compatible::{AnthropicProvider, OpenAiCompatibleFlavor, OpenAiCompatibleProvider};
pub use azure_openai::{AzureAuth, AzureOpenAiProvider, AzureTokenUsage, DEFAULT_AZURE_API_VERSION};
pub use router::SharedProviderRouter;

/// Fire-and-forget warm-up when switching models across either local (Ollama) or frontier providers.
/// Unloads a previous local Ollama model when switching away to free RAM on 8 GB hosts,
/// prewarms the new local model with matching inference `options`, or warms DNS/TLS/HTTP2 +
/// OAuth tokens for the selected frontier provider.
pub fn prewarm_model_switch_async(previous_model: Option<&str>, new_model: &str) {
    let trimmed = new_model.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("auto")
        || trimmed.eq_ignore_ascii_case("default")
    {
        return;
    }

    if OllamaProvider::is_ollama_model(trimmed) {
        if OllamaProvider::is_available() {
            OllamaProvider::switch_and_prewarm_model_async(None, previous_model, trimmed);
        }
        return;
    }

    // Switching from local Ollama -> frontier: unload local weights to reclaim RAM immediately.
    if let Some(prev) = previous_model {
        if OllamaProvider::is_ollama_model(prev) && OllamaProvider::is_available() {
            OllamaProvider::unload_model_async(None, prev);
        }
    }

    let (provider_key, _) = crate::classify_model_provider(trimmed);
    match provider_key {
        "gemini" => GeminiProvider::prewarm_connection_async(),
        "anthropic" => OpenAiCompatibleProvider::prewarm_host_async("https://api.anthropic.com"),
        "openai" | "codex" => {
            OpenAiCompatibleProvider::prewarm_host_async(OpenAiCompatibleFlavor::OpenAi.default_endpoint());
        }
        "deepseek" => {
            OpenAiCompatibleProvider::prewarm_host_async(OpenAiCompatibleFlavor::DeepSeek.default_endpoint());
        }
        "xai" => {
            OpenAiCompatibleProvider::prewarm_host_async(OpenAiCompatibleFlavor::Xai.default_endpoint());
        }
        "mistral" => {
            OpenAiCompatibleProvider::prewarm_host_async(OpenAiCompatibleFlavor::Mistral.default_endpoint());
        }
        "groq" => {
            OpenAiCompatibleProvider::prewarm_host_async(OpenAiCompatibleFlavor::Groq.default_endpoint());
        }
        "nvidia" => {
            OpenAiCompatibleProvider::prewarm_host_async(OpenAiCompatibleFlavor::NvidiaNim.default_endpoint());
        }
        "openrouter" => {
            OpenAiCompatibleProvider::prewarm_host_async(OpenAiCompatibleFlavor::OpenRouter.default_endpoint());
        }
        _ => {}
    }
}
