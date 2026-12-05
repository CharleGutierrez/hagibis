//! # Hagibis Natural Tone & Cognitive Nuance Engine (`Humanizer`)
//!
//! Transforms robotic LLM prose, cryptic `rustc` JSON/text compiler diagnostics,
//! and dense governor/chaos telemetry metrics into crisp, human-centered developer guidance
//! while strictly preserving Markdown fenced code blocks, inline code spans, and symbol names.

use std::collections::HashMap;

use colored::Colorize;
use regex::{Captures, Regex};
use serde::{Deserialize, Serialize};

/// Output tone profile for `HagibisHumanizer::humanize_response`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HumanToneProfile {
    Concise,
    Conversational,
    Executive,
}

impl Default for HumanToneProfile {
    fn default() -> Self {
        Self::Conversational
    }
}

impl HumanToneProfile {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Concise => "concise",
            Self::Conversational => "conversational",
            Self::Executive => "executive",
        }
    }

    pub fn from_str_loose(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "concise" | "short" | "terse" | "brief" => Self::Concise,
            "executive" | "exec" | "summary" | "briefing" => Self::Executive,
            _ => Self::Conversational,
        }
    }
}

/// Configuration knobs for `HagibisHumanizer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HumanizerConfig {
    pub default_profile: HumanToneProfile,
    pub preserve_code_blocks: bool,
    pub strip_ai_cliches: bool,
    pub colorize_output: bool,
    pub max_concise_sentences: usize,
}

impl Default for HumanizerConfig {
    fn default() -> Self {
        Self {
            default_profile: HumanToneProfile::Conversational,
            preserve_code_blocks: true,
            strip_ai_cliches: true,
            colorize_output: false,
            max_concise_sentences: 4,
        }
    }
}

/// Result returned by `HagibisHumanizer::humanize_response`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HumanizedOutput {
    pub original_text: String,
    pub humanized_text: String,
    pub profile: HumanToneProfile,
    pub cliches_removed: Vec<String>,
    pub preserved_code_blocks: usize,
    pub detected_diagnostics: Vec<String>,
    pub compression_ratio: f32,
}

/// Natural-language processor for AI output, compiler diagnostics, and hardware telemetry.
#[derive(Debug, Clone)]
pub struct HagibisHumanizer {
    config: HumanizerConfig,
}

impl Default for HagibisHumanizer {
    fn default() -> Self {
        Self::new(HumanizerConfig::default())
    }
}

impl HagibisHumanizer {
    pub fn new(config: HumanizerConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> &HumanizerConfig {
        &self.config
    }

    /// Eliminates hyper-templated AI clichés and robotic filler while preserving
    /// Markdown fenced code blocks and inline `` `code` `` spans verbatim.
    pub fn strip_ai_cliches(&self, text: &str) -> String {
        let (cleaned, _, _) = self.strip_ai_cliches_internal(text);
        cleaned
    }

    /// Translates raw `rustc` JSON (`cargo check --message-format=json`) or plain `rustc`
    /// stderr diagnostics into clear, practical guidance pointing to exact file/line and symbols.
    pub fn humanize_compiler_diagnostic(&self, raw_diagnostic: &str) -> String {
        let trimmed = raw_diagnostic.trim();
        if trimmed.is_empty() {
            return "No compiler diagnostic details were provided.".to_string();
        }

        // 1. Try Cargo/rustc JSON lines or single JSON diagnostic object
        let json_diags = parse_rustc_json_diagnostics(trimmed);
        if !json_diags.is_empty() {
            let rendered: Vec<String> = json_diags
                .iter()
                .map(|d| format_diagnostic_guidance(d, self.config.colorize_output))
                .collect();
            return rendered.join("\n\n");
        }

        // 2. Parse plain-text rustc diagnostic block(s)
        let text_diags = parse_rustc_text_diagnostics(trimmed);
        if !text_diags.is_empty() {
            let rendered: Vec<String> = text_diags
                .iter()
                .map(|d| format_diagnostic_guidance(d, self.config.colorize_output))
                .collect();
            return rendered.join("\n\n");
        }

        // 3. Clean fallback if text doesn't match standard rustc structure
        format!(
            "Compiler note: {}",
            self.strip_ai_cliches(trimmed)
        )
    }

    /// Translates raw JSON or key-value governor & chaos telemetry into a readable narrative.
    pub fn humanize_telemetry_summary(&self, raw_telemetry: &str) -> String {
        let trimmed = raw_telemetry.trim();
        if trimmed.is_empty() {
            return "Telemetry stream is currently idle with no samples reported.".to_string();
        }

        let kv = parse_telemetry_fields(trimmed);
        if kv.is_empty() {
            return self.strip_ai_cliches(trimmed);
        }

        let mut sentences: Vec<String> = Vec::new();

        // 1. Memory exhaustion / OOM prediction & allocation velocity
        let oom_ms = find_numeric_field(
            &kv,
            &[
                "predicted_oom_ms",
                "oom_eta_ms",
                "memory_exhaustion_ms",
                "oom_lead_time_ms",
                "lead_time_ms",
            ],
        );
        let mem_trend_mb_s = find_numeric_field(
            &kv,
            &[
                "mem_alloc_trend_mb_s",
                "alloc_rate_mb_s",
                "memory_growth_mb_s",
            ],
        );
        let mem_pressure_pct = find_numeric_field(
            &kv,
            &["mem_pressure_pct", "psi_memory_some_avg10", "ram_used_pct"],
        );

        if let Some(ms) = oom_ms {
            let rate_clause = mem_trend_mb_s
                .map(|r| format!(" while allocating at {:.1} MB/s", r))
                .unwrap_or_default();
            let urgency = if ms <= 600.0 {
                "Memory pressure is critical"
            } else {
                "Memory usage is trending upward"
            };
            sentences.push(format!(
                "{}: exhaustion is predicted in {:.0}ms{} — trigger heap compaction or shed queued buffers immediately.",
                urgency, ms, rate_clause
            ));
        } else if let Some(rate) = mem_trend_mb_s {
            sentences.push(format!(
                "Memory allocation rate is {:.1} MB/s{}.",
                rate,
                mem_pressure_pct
                    .map(|p| format!(" ({:.1}% memory pressure)", p))
                    .unwrap_or_default()
            ));
        } else if let Some(pct) = mem_pressure_pct {
            sentences.push(format!(
                "Memory pressure is currently sitting at {:.1}%.",
                pct
            ));
        }

        // 2. Hysteresis deadband & damping gain
        let hyst_low = find_numeric_field(&kv, &["hyst_lower_deadband", "deadband_lower", "deadband_low"]);
        let hyst_high = find_numeric_field(&kv, &["hyst_upper_deadband", "deadband_upper", "deadband_high"]);
        let deadband_raw = find_string_field(&kv, &["deadband", "hysteresis_deadband"]);
        let damping_gain = find_numeric_field(&kv, &["damping_gain", "hyst_damping_gain"]);

        if hyst_low.is_some() || hyst_high.is_some() || deadband_raw.is_some() || damping_gain.is_some() {
            let band_desc = match (hyst_low, hyst_high, deadband_raw) {
                (Some(lo), Some(hi), _) => format!(" [{:.2}, {:.2}]", lo, hi),
                (_, _, Some(raw)) => format!(" {}", raw),
                _ => String::new(),
            };
            let gain_desc = damping_gain
                .map(|g| format!(" with {:.2}x damping gain", g))
                .unwrap_or_default();
            sentences.push(format!(
                "Deadband dampening{} is active{} to filter transient spikes and prevent governor oscillation.",
                band_desc, gain_desc
            ));
        }

        // 3. Thermal & CPU governor state transitions
        let temp_c = find_numeric_field(
            &kv,
            &[
                "cpu_pkg_temp_c",
                "peak_temp_c",
                "cpu_temp_c",
                "thermal_c",
                "temp_c",
            ],
        );
        let governor = find_string_field(
            &kv,
            &[
                "governor_profile",
                "recommended_profile",
                "active_governor",
                "governor",
            ],
        );
        let prev_governor = find_string_field(&kv, &["prev_governor", "previous_governor"]);
        let throttling = find_bool_field(&kv, &["is_thermal_throttling", "thermal_throttling", "throttling"]);

        if temp_c.is_some() || governor.is_some() {
            let mut thermal_parts = Vec::new();
            if let Some(t) = temp_c {
                let state_word = if throttling == Some(true) || t >= 85.0 {
                    "running hot"
                } else if t >= 75.0 {
                    "warming up"
                } else {
                    "cool"
                };
                thermal_parts.push(format!("CPU thermals are {} at {:.1}°C", state_word, t));
            }
            if let Some(gov) = governor {
                if let Some(prev) = prev_governor {
                    if prev != gov {
                        thermal_parts.push(format!(
                            "the governor profile shifted from {} to {}",
                            prev, gov
                        ));
                    } else {
                        thermal_parts.push(format!("the governor remains in {} mode", gov));
                    }
                } else {
                    thermal_parts.push(format!("the governor profile is set to {}", gov));
                }
            }
            sentences.push(format!("{}.", capitalize_first(&thermal_parts.join(", and "))));
        }

        // 4. Chaos fault injection & recovery / SLA metrics
        let chaos_faults = find_numeric_field(
            &kv,
            &[
                "chaos_faults",
                "chaos_dropped_packets",
                "injected_faults",
                "fault_count",
            ],
        );
        let resilience_pct = find_numeric_field(&kv, &["resilience_score_pct", "recovery_rate_pct"]);
        let p99_ms = find_numeric_field(&kv, &["p99_latency_ms", "latency_p99_ms"]);
        let fail_prob = find_numeric_field(&kv, &["pred_fail_prob", "fail_prob"]);
        let spike_prob = find_numeric_field(&kv, &["pred_spike_prob", "spike_prob"]);
        let circuit_tripped = find_bool_field(&kv, &["circuit_breaker_tripped", "circuit_open"]);

        if chaos_faults.is_some() || resilience_pct.is_some() || circuit_tripped.is_some() {
            let mut chaos_parts = Vec::new();
            if let Some(cnt) = chaos_faults {
                chaos_parts.push(format!("{:.0} chaos faults were observed", cnt));
            }
            if let Some(res) = resilience_pct {
                chaos_parts.push(format!("autonomous recovery reached {:.1}%", res));
            }
            if circuit_tripped == Some(true) {
                chaos_parts.push("the circuit breaker tripped to contain downstream errors".to_string());
            }
            sentences.push(format!("{}.", capitalize_first(&chaos_parts.join("; "))));
        }

        if p99_ms.is_some() || fail_prob.is_some() || spike_prob.is_some() {
            let mut perf_parts = Vec::new();
            if let Some(p99) = p99_ms {
                perf_parts.push(format!("p99 latency is {:.1}ms", p99));
            }
            if let Some(fp) = fail_prob {
                perf_parts.push(format!("predicted failure probability is {:.0}%", fp * 100.0));
            }
            if let Some(sp) = spike_prob {
                perf_parts.push(format!("spike risk is {:.0}%", sp * 100.0));
            }
            sentences.push(format!("{}.", capitalize_first(&perf_parts.join(", "))));
        }

        if sentences.is_empty() {
            let mut pairs: Vec<(&String, &String)> = kv.iter().collect();
            pairs.sort_by_key(|(k, _)| *k);
            let summary_items: Vec<String> = pairs
                .into_iter()
                .take(6)
                .map(|(k, v)| format!("{} is {}", k.replace('_', " "), v))
                .collect();
            return format!("Telemetry update: {}.", summary_items.join(", "));
        }

        let narrative = sentences.join(" ");
        if self.config.colorize_output {
            format!("{} {}", "[Telemetry]".cyan().bold(), narrative)
        } else {
            narrative
        }
    }

    /// Full response humanizer pipeline honoring the selected `HumanToneProfile` while
    /// keeping fenced code blocks and inline code spans untouched.
    pub fn humanize_response(&self, raw_text: &str, profile: HumanToneProfile) -> HumanizedOutput {
        let original_text = raw_text.to_string();

        // Detect embedded compiler diagnostics for metadata reporting
        let detected_diagnostics = extract_error_codes(raw_text);

        // Protect fenced & inline code segments
        let (protected_text, code_tokens) = if self.config.preserve_code_blocks {
            protect_code_segments(raw_text)
        } else {
            (raw_text.to_string(), Vec::new())
        };

        let (mut prose, cliches_removed) = if self.config.strip_ai_cliches {
            strip_cliches_on_protected(&protected_text)
        } else {
            (protected_text, Vec::new())
        };

        // Apply profile-specific tone shaping solely to non-code prose
        prose = match profile {
            HumanToneProfile::Concise => apply_concise_tone(&prose, self.config.max_concise_sentences),
            HumanToneProfile::Conversational => apply_conversational_tone(&prose),
            HumanToneProfile::Executive => apply_executive_tone(&prose),
        };

        let restored = restore_code_segments(&prose, &code_tokens);
        let final_text = restored.trim().to_string();

        let compression_ratio = final_text.len() as f32 / raw_text.len().max(1) as f32;

        HumanizedOutput {
            original_text,
            humanized_text: final_text,
            profile,
            cliches_removed,
            preserved_code_blocks: code_tokens.len(),
            detected_diagnostics,
            compression_ratio,
        }
    }

    fn strip_ai_cliches_internal(&self, text: &str) -> (String, Vec<String>, usize) {
        let (protected, tokens) = if self.config.preserve_code_blocks {
            protect_code_segments(text)
        } else {
            (text.to_string(), Vec::new())
        };
        let (cleaned_protected, removed) = strip_cliches_on_protected(&protected);
        let restored = restore_code_segments(&cleaned_protected, &tokens);
        (restored.trim().to_string(), removed, tokens.len())
    }
}

#[derive(Debug, Clone)]
struct CodeToken {
    placeholder: String,
    original: String,
}

fn protect_code_segments(text: &str) -> (String, Vec<CodeToken>) {
    let mut out = String::with_capacity(text.len());
    let mut tokens = Vec::new();
    let bytes = text.as_bytes();
    let mut i = 0usize;

    while i < bytes.len() {
        // 1. Check triple-backtick or triple-tilde fenced code block
        if (bytes[i] == b'`' && text[i..].starts_with("```"))
            || (bytes[i] == b'~' && text[i..].starts_with("~~~"))
        {
            let fence = if bytes[i] == b'`' { "```" } else { "~~~" };
            let search_start = i + 3;
            let end = if let Some(rel_close) = text[search_start..].find(fence) {
                search_start + rel_close + 3
            } else {
                bytes.len()
            };
            let placeholder = format!("\u{E000}HGBCODE{}\u{E001}", tokens.len());
            tokens.push(CodeToken {
                placeholder: placeholder.clone(),
                original: text[i..end].to_string(),
            });
            out.push_str(&placeholder);
            i = end;
            continue;
        }

        // 2. Check inline single-backtick code span (stays on same line)
        if bytes[i] == b'`' {
            if let Some(rel_close) = text[i + 1..].find('`') {
                let candidate_end = i + 1 + rel_close + 1;
                if !text[i + 1..candidate_end - 1].contains('\n') {
                    let placeholder = format!("\u{E000}HGBCODE{}\u{E001}", tokens.len());
                    tokens.push(CodeToken {
                        placeholder: placeholder.clone(),
                        original: text[i..candidate_end].to_string(),
                    });
                    out.push_str(&placeholder);
                    i = candidate_end;
                    continue;
                }
            }
        }

        // Advance one UTF-8 char cleanly
        let ch = text[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    (out, tokens)
}

fn restore_code_segments(text: &str, tokens: &[CodeToken]) -> String {
    let mut out = text.to_string();
    for tok in tokens {
        out = out.replace(&tok.placeholder, &tok.original);
    }
    out
}

fn strip_cliches_on_protected(input: &str) -> (String, Vec<String>) {
    let mut text = input.to_string();
    let mut removed = Vec::new();

    let removal_rules: &[(&str, &str)] = &[
        ("As an AI language model", r"(?i)\bAs an AI(?: language model| assistant)?,?\s*"),
        ("As a large language model", r"(?i)\bAs a large language model,?\s*"),
        ("I am an AI", r"(?i)\bI am an AI(?: language model| assistant)?[,.]?\s*"),
        ("Sycophantic opener", r"(?im)^(?:Certainly|Absolutely|Of course|Great question|That'?s a great question|Sure)[!.,:]+\s*"),
        ("Happy to help", r"(?i)\b(?:I'?d|I would) be happy to (?:help|assist)(?: you)?(?: with that)?[!.,]*\s*"),
        ("Here is breakdown", r"(?i)\bHere (?:is|are) (?:the |a )?(?:comprehensive |detailed |concise |step-by-step )?(?:breakdown|overview|summary|explanation|response)[^:\n]*:\s*"),
        ("It is important to note that", r"(?i)\b(?:It is|It'?s) (?:important|crucial|essential|worth|imperative) (?:to note|to remember|to mention|noting|mentioning) that\s+"),
        ("It should be noted that", r"(?i)\bIt should be noted that\s+"),
        ("Please note that", r"(?i)\bPlease note that\s+"),
        ("Without further ado", r"(?i)\bWithout further ado,?\s*"),
        ("In today's fast-paced world", r"(?i)\bIn today'?s fast-paced (?:digital |technological )?(?:world|era|landscape),?\s*"),
        ("Let's unpack this", r"(?i)\bLet'?s unpack (?:this|that)[.:,]?\s*"),
        ("In conclusion", r"(?i)\bIn conclusion,?\s*"),
        ("To summarize", r"(?i)\bTo summarize,?\s*"),
        ("In summary", r"(?i)\bIn summary,?\s*"),
        ("All things considered", r"(?i)\bAll things considered,?\s*"),
        ("At the end of the day", r"(?i)\bAt the end of the day,?\s*"),
        ("Needless to say", r"(?i)\bNeedless to say,?\s*"),
        ("It goes without saying that", r"(?i)\bIt goes without saying that\s+"),
        ("For all intents and purposes", r"(?i)\bFor all intents and purposes,?\s*"),
        ("The fact of the matter is that", r"(?i)\bThe fact of the matter is that\s+"),
        ("I hope this helps", r"(?i)\s*\bI hope this helps[!.]*"),
        ("Feel free to ask", r"(?i)\s*\bFeel free to (?:ask|reach out) if you have any (?:other |further |more )?questions[!.]*"),
        ("Let me know if you need anything else", r"(?i)\s*\bPlease let me know if you need (?:anything else|further assistance)[!.]*"),
    ];

    for &(label, pat) in removal_rules {
        let re = Regex::new(pat).unwrap();
        if re.is_match(&text) {
            removed.push(label.to_string());
            text = re.replace_all(&text, "").to_string();
        }
    }

    let substitution_rules: &[(&str, &str, &str)] = &[
        ("Let's delve into", r"(?i)\bLet'?s delve (?:deep )?into\b", "Let's look at"),
        ("Delving into", r"(?i)\bDelving (?:deep )?into\b", "Looking at"),
        ("delve into", r"(?i)\bdelve (?:deep )?into\b", "examine"),
        ("in order to", r"(?i)\bin order to\b", "to"),
        ("due to the fact that", r"(?i)\bdue to the fact that\b", "because"),
        ("a large number of", r"(?i)\ba large number of\b", "many"),
        ("utilizing", r"(?i)\butilizing\b", "using"),
        ("utilizes", r"(?i)\butilizes\b", "uses"),
        ("utilize", r"(?i)\butilize\b", "use"),
    ];

    for &(label, pat, rep) in substitution_rules {
        let re = Regex::new(pat).unwrap();
        if re.is_match(&text) {
            removed.push(label.to_string());
            text = re
                .replace_all(&text, |caps: &Captures| match_case(caps.get(0).unwrap().as_str(), rep))
                .to_string();
        }
    }

    text = normalize_prose_punctuation_and_caps(&text);
    (text, removed)
}

fn match_case(matched: &str, replacement: &str) -> String {
    let first_upper = matched
        .chars()
        .next()
        .map(|c| c.is_ascii_uppercase())
        .unwrap_or(false);
    if first_upper {
        capitalize_first(replacement)
    } else {
        replacement.to_string()
    }
}

fn capitalize_first(s: &str) -> String {
    let mut chars = s.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {
            format!("{}{}", c.to_ascii_uppercase(), chars.as_str())
        }
        _ => s.to_string(),
    }
}

fn normalize_prose_punctuation_and_caps(input: &str) -> String {
    let multi_space = Regex::new(r"[ \t]{2,}").unwrap();
    let orphan_punct = Regex::new(r"(?m)^[,;:\s]+").unwrap();
    let blank_lines = Regex::new(r"\n{3,}").unwrap();
    let sentence_start = Regex::new(r"(^|[.!?]\s+|\n\s*)([a-z])").unwrap();

    let mut out = multi_space.replace_all(input, " ").to_string();
    out = orphan_punct.replace_all(&out, "").to_string();
    out = blank_lines.replace_all(&out, "\n\n").to_string();
    out = sentence_start
        .replace_all(&out, |caps: &Captures| {
            format!("{}{}", &caps[1], caps[2].to_ascii_uppercase())
        })
        .to_string();
    out.trim().to_string()
}

fn apply_concise_tone(protected_prose: &str, max_sentences: usize) -> String {
    let hedges = Regex::new(
        r"(?i)\b(?:basically|essentially|actually|honestly|simply put,|to be honest,|quite frankly,)\s*",
    )
    .unwrap();
    let filler_trans = Regex::new(r"(?i)\b(?:Furthermore|Moreover|Additionally),?\s+").unwrap();
    let mut text = hedges.replace_all(protected_prose, "").to_string();
    text = filler_trans.replace_all(&text, "").to_string();
    text = normalize_prose_punctuation_and_caps(&text);

    // If prose exceeds max_concise_sentences without bullet formatting, keep crisp leading sentences
    // while preserving any trailing protected code placeholders so code blocks are never dropped!
    if max_sentences > 0 && !text.contains("\n-") && !text.contains("\n*") && !text.contains("\n1.") {
        let split_re = Regex::new(r"([.!?])\s+").unwrap();
        let mut sentence_ends = Vec::new();
        for m in split_re.find_iter(&text) {
            sentence_ends.push(m.end());
        }
        if sentence_ends.len() >= max_sentences {
            let cutoff = sentence_ends[max_sentences - 1];
            let head = text[..cutoff].trim_end();
            let tail = &text[cutoff..];
            // Preserve any code placeholders located in the tail
            let code_ph_re = Regex::new(r"\u{E000}HGBCODE\d+\u{E001}").unwrap();
            let tail_codes: Vec<&str> = code_ph_re.find_iter(tail).map(|m| m.as_str()).collect();
            if tail_codes.is_empty() {
                text = head.to_string();
            } else {
                text = format!("{}\n\n{}", head, tail_codes.join("\n\n"));
            }
        }
    }

    text
}

fn apply_conversational_tone(protected_prose: &str) -> String {
    let rules: &[(&str, &str)] = &[
        (r"(?i)\bFurthermore,\s*", "Also, "),
        (r"(?i)\bMoreover,\s*", "On top of that, "),
        (r"(?i)\bAdditionally,\s*", "Plus, "),
        (r"(?i)\bConsequently,\s*", "So "),
        (r"(?i)\bTherefore,\s*", "So "),
        (r"(?i)\bdo not\b", "don't"),
        (r"(?i)\bcannot\b", "can't"),
        (r"(?i)\bwill not\b", "won't"),
        (r"(?i)\bit is\b", "it's"),
    ];
    let mut out = protected_prose.to_string();
    for &(pat, rep) in rules {
        let re = Regex::new(pat).unwrap();
        out = re
            .replace_all(&out, |caps: &Captures| match_case(caps.get(0).unwrap().as_str(), rep))
            .to_string();
    }
    normalize_prose_punctuation_and_caps(&out)
}

fn apply_executive_tone(protected_prose: &str) -> String {
    let mut out = apply_concise_tone(protected_prose, 0);
    let softeners = Regex::new(r"(?i)\b(?:You might want to|Consider trying to|Perhaps you could)\s+").unwrap();
    out = softeners.replace_all(&out, "Action: ").to_string();
    let trimmed = normalize_prose_punctuation_and_caps(&out);
    if trimmed.is_empty() || trimmed.starts_with("Executive Summary:") {
        trimmed
    } else {
        format!("Executive Summary: {}", trimmed)
    }
}

#[derive(Debug, Clone)]
struct ParsedCompilerDiagnostic {
    error_code: Option<String>,
    level: String,
    message: String,
    file_path: Option<String>,
    line: Option<u64>,
    column: Option<u64>,
    label: Option<String>,
    suggested_replacement: Option<String>,
    helps: Vec<String>,
}

fn parse_rustc_json_diagnostics(raw: &str) -> Vec<ParsedCompilerDiagnostic> {
    let mut out = Vec::new();
    let mut candidates = Vec::new();

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
        candidates.push(val);
    } else {
        for line in raw.lines() {
            let line = line.trim();
            if line.starts_with('{') {
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(line) {
                    candidates.push(val);
                }
            }
        }
    }

    for val in candidates {
        let msg_obj = if val.get("reason").and_then(|r| r.as_str()) == Some("compiler-message") {
            val.get("message")
        } else if val.get("spans").is_some() && val.get("message").is_some() {
            Some(&val)
        } else {
            None
        };

        let Some(msg) = msg_obj else {
            continue;
        };

        let level = msg
            .get("level")
            .and_then(|v| v.as_str())
            .unwrap_or("error")
            .to_string();
        let message = msg
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if message.is_empty() {
            continue;
        }
        let error_code = msg
            .pointer("/code/code")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());

        let spans = msg.get("spans").and_then(|v| v.as_array());
        let primary_span = spans.and_then(|arr| {
            arr.iter()
                .find(|s| s.get("is_primary").and_then(|b| b.as_bool()) == Some(true))
                .or_else(|| arr.first())
        });

        let file_path = primary_span
            .and_then(|s| s.get("file_name"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let line = primary_span
            .and_then(|s| s.get("line_start"))
            .and_then(|v| v.as_u64());
        let column = primary_span
            .and_then(|s| s.get("column_start"))
            .and_then(|v| v.as_u64());
        let label = primary_span
            .and_then(|s| s.get("label"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let suggested_replacement = primary_span
            .and_then(|s| s.get("suggested_replacement"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        let mut helps = Vec::new();
        if let Some(children) = msg.get("children").and_then(|v| v.as_array()) {
            for child in children {
                if let Some(child_msg) = child.get("message").and_then(|v| v.as_str()) {
                    helps.push(child_msg.to_string());
                }
            }
        }

        out.push(ParsedCompilerDiagnostic {
            error_code,
            level,
            message,
            file_path,
            line,
            column,
            label,
            suggested_replacement,
            helps,
        });
    }

    out
}

fn parse_rustc_text_diagnostics(raw: &str) -> Vec<ParsedCompilerDiagnostic> {
    let header_re = Regex::new(r"^(error|warning)(?:\[(E\d{4})\])?:\s*(.+)$").unwrap();
    let span_re = Regex::new(r"^\s*-->\s*([^\s:]+):(\d+):(\d+)").unwrap();
    let help_re = Regex::new(r"^\s*(?:help|note):\s*(.+)$").unwrap();

    let mut out = Vec::new();
    let mut current: Option<ParsedCompilerDiagnostic> = None;

    for line in raw.lines() {
        let trimmed = line.trim_end();
        if let Some(caps) = header_re.captures(trimmed.trim_start()) {
            if let Some(prev) = current.take() {
                out.push(prev);
            }
            current = Some(ParsedCompilerDiagnostic {
                level: caps[1].to_string(),
                error_code: caps.get(2).map(|m| m.as_str().to_string()),
                message: caps[3].to_string(),
                file_path: None,
                line: None,
                column: None,
                label: None,
                suggested_replacement: None,
                helps: Vec::new(),
            });
            continue;
        }

        if let Some(ref mut diag) = current {
            if diag.file_path.is_none() {
                if let Some(caps) = span_re.captures(trimmed) {
                    diag.file_path = Some(caps[1].to_string());
                    diag.line = caps[2].parse::<u64>().ok();
                    diag.column = caps[3].parse::<u64>().ok();
                    continue;
                }
            }
            if let Some(caps) = help_re.captures(trimmed) {
                diag.helps.push(caps[1].trim().to_string());
            }
        }
    }

    if let Some(last) = current {
        out.push(last);
    }
    out
}

fn format_diagnostic_guidance(diag: &ParsedCompilerDiagnostic, colorize: bool) -> String {
    let loc = match (&diag.file_path, diag.line, diag.column) {
        (Some(f), Some(l), Some(c)) => format!("{}:{}:{}", f, l, c),
        (Some(f), Some(l), None) => format!("{}:{}", f, l),
        (Some(f), None, None) => f.clone(),
        _ => "unknown location".to_string(),
    };

    let code_str = diag.error_code.as_deref().unwrap_or("rustc");
    let backtick_syms = extract_backticked_symbols(&diag.message);
    let primary_sym = backtick_syms.first().map(|s| s.as_str()).unwrap_or("value");

    let (what_happened, how_to_fix) = match diag.error_code.as_deref() {
        Some("E0382") => (
            format!(
                "`{}` was already moved to another owner earlier, so Rust blocked reusing it at `{}`.",
                primary_sym, loc
            ),
            format!(
                "Pass a borrow (`&{}`), `.clone()` it before the first move if cloning is cheap, or reorder the calls so all reads happen before the move.",
                primary_sym
            ),
        ),
        Some("E0599") => {
            let method = backtick_syms.first().map(|s| s.as_str()).unwrap_or("that method");
            let receiver = backtick_syms.get(1).map(|s| s.as_str()).unwrap_or("that type");
            (
                format!(
                    "Rust couldn't find method `{}` on `{}` at `{}`.",
                    method, receiver, loc
                ),
                format!(
                    "Check the spelling of `{}` on `{}`, make sure any required trait is imported with `use ...;`, or unwrap/deref an outer `Option`/`Result`/`Arc` first.",
                    method, receiver
                ),
            )
        }
        Some("E0308") => (
            format!(
                "Type mismatch at `{}`: {}.",
                loc, diag.message
            ),
            "Align the returned/passed expression with the expected type — e.g. convert `&str` ↔ `String` (`.to_string()` / `.as_str()`), call `.into()`, wrap in `Some(...)`/`Ok(...)`, or remove a trailing `;` on a return expression.".to_string(),
        ),
        Some("E0499") => (
            format!(
                "`{}` already has an active mutable borrow (`&mut`), so taking a second `&mut` at `{}` would violate aliasing safety.",
                primary_sym, loc
            ),
            format!(
                "Wrap the first mutable use of `{}` in a short `{{ ... }}` block so it drops early, finish using the first `&mut` reference before creating the second, or borrow disjoint struct fields directly.",
                primary_sym
            ),
        ),
        Some("E0433") => (
            format!(
                "Module or crate `{}` isn't declared or reachable at `{}`.",
                primary_sym, loc
            ),
            format!(
                "Add `mod {};` in `lib.rs`/`main.rs`, fix the `use crate::...` path, or ensure the dependency exists in `Cargo.toml`.",
                primary_sym
            ),
        ),
        Some("E0502") => (
            format!(
                "`{}` is borrowed immutably while you try to borrow it mutably at `{}`.",
                primary_sym, loc
            ),
            "Finish reading the immutable borrow (or move it into a smaller scope) before taking `&mut`.".to_string(),
        ),
        Some("E0507") => (
            format!(
                "You tried to move `{}` out of a shared reference at `{}`.",
                primary_sym, loc
            ),
            "Borrow the inner field instead of moving it, or `.clone()` / `std::mem::take(...)` if you own a `&mut`.".to_string(),
        ),
        Some("E0596") => (
            format!(
                "`{}` isn't declared mutable, so `&mut` borrow fails at `{}`.",
                primary_sym, loc
            ),
            format!("Change its binding to `let mut {}` (or parameter to `mut`).", primary_sym),
        ),
        Some("E0425") => (
            format!(
                "Symbol `{}` isn't in scope at `{}`.",
                primary_sym, loc
            ),
            format!("Import `{}` with `use`, check spelling, or verify visibility (`pub`).", primary_sym),
        ),
        Some("E0277") => (
            format!(
                "A required trait bound wasn't satisfied at `{}` ({}).",
                loc, diag.message
            ),
            "Implement or derive the missing trait (`#[derive(Debug, Clone, ...)]`) or relax the generic bound.".to_string(),
        ),
        _ => (
            format!(
                "{} [{}] at `{}`: {}.",
                capitalize_first(&diag.level),
                code_str,
                loc,
                diag.message
            ),
            diag.label
                .clone()
                .unwrap_or_else(|| "Inspect the highlighted expression and align types/ownership with the compiler span.".to_string()),
        ),
    };

    let mut extra = Vec::new();
    if let Some(ref rep) = diag.suggested_replacement {
        extra.push(format!("Suggested replacement: `{}`", rep));
    }
    for h in &diag.helps {
        if !h.is_empty() {
            extra.push(format!("Compiler hint: {}", h));
        }
    }

    let badge = if colorize {
        format!("[{}]", code_str).red().bold().to_string()
    } else {
        format!("[{}]", code_str)
    };

    if extra.is_empty() {
        format!("{} {} Fix: {}", badge, what_happened, how_to_fix)
    } else {
        format!(
            "{} {} Fix: {} ({})",
            badge,
            what_happened,
            how_to_fix,
            extra.join("; ")
        )
    }
}

fn extract_backticked_symbols(msg: &str) -> Vec<String> {
    let re = Regex::new(r"`([^`]+)`").unwrap();
    re.captures_iter(msg)
        .map(|c| c[1].to_string())
        .collect()
}

fn extract_error_codes(text: &str) -> Vec<String> {
    let re = Regex::new(r"\bE\d{4}\b").unwrap();
    let mut codes: Vec<String> = Vec::new();
    for m in re.find_iter(text) {
        let code = m.as_str().to_string();
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    codes
}

fn parse_telemetry_fields(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();

    if let Ok(val) = serde_json::from_str::<serde_json::Value>(raw) {
        flatten_json_telemetry("", &val, &mut map);
        if !map.is_empty() {
            return map;
        }
    }

    // Parse key=value and key: value tokens cleanly (supporting bracketed values like [0.28,0.74])
    let kv_re = Regex::new(r#"([A-Za-z0-9_.-]+)\s*[=:]\s*(\[[^\]]+\]|"[^"]*"|'[^']*'|[^\s,;]+)"#).unwrap();
    for cap in kv_re.captures_iter(raw) {
        let key = cap[1].to_ascii_lowercase();
        let val = cap[2].trim_matches(['"', '\'']).to_string();
        map.insert(key, val);
    }
    map
}

fn flatten_json_telemetry(prefix: &str, val: &serde_json::Value, out: &mut HashMap<String, String>) {
    match val {
        serde_json::Value::Object(obj) => {
            for (k, v) in obj {
                let key_lc = k.to_ascii_lowercase();
                match v {
                    serde_json::Value::Object(_) => flatten_json_telemetry(&key_lc, v, out),
                    serde_json::Value::Array(arr) => {
                        let joined: Vec<String> = arr.iter().map(json_scalar_to_string).collect();
                        out.insert(key_lc.clone(), format!("[{}]", joined.join(", ")));
                        if !prefix.is_empty() {
                            out.insert(format!("{}_{}", prefix, key_lc), format!("[{}]", joined.join(", ")));
                        }
                    }
                    _ => {
                        let s = json_scalar_to_string(v);
                        out.insert(key_lc.clone(), s.clone());
                        if !prefix.is_empty() {
                            out.insert(format!("{}_{}", prefix, key_lc), s);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

fn json_scalar_to_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::Bool(b) => b.to_string(),
        serde_json::Value::Null => "null".to_string(),
        other => other.to_string(),
    }
}

fn find_numeric_field(map: &HashMap<String, String>, keys: &[&str]) -> Option<f64> {
    for &k in keys {
        if let Some(raw) = map.get(k) {
            let clean = raw
                .trim()
                .trim_end_matches("ms")
                .trim_end_matches("°C")
                .trim_end_matches('C')
                .trim_end_matches('%')
                .trim_end_matches('x')
                .trim();
            if let Ok(num) = clean.parse::<f64>() {
                return Some(num);
            }
        }
    }
    None
}

fn find_string_field<'a>(map: &'a HashMap<String, String>, keys: &[&str]) -> Option<&'a str> {
    for &k in keys {
        if let Some(v) = map.get(k) {
            if !v.is_empty() {
                return Some(v.as_str());
            }
        }
    }
    None
}

fn find_bool_field(map: &HashMap<String, String>, keys: &[&str]) -> Option<bool> {
    for &k in keys {
        if let Some(v) = map.get(k) {
            match v.trim().to_ascii_lowercase().as_str() {
                "true" | "1" | "yes" | "active" => return Some(true),
                "false" | "0" | "no" | "inactive" => return Some(false),
                _ => {}
            }
        }
    }
    None
}
