//! # Unslop: Deterministic Token & Output Sanitization / Debloating (`unslop_sanitizer`)
//!
//! Real multi-stage syntactic, comment, and AST canonicalization pipeline designed to strip
//! LLM conversational wrappers, markdown fences, redundant boilerplate comments, duplicate
//! imports, dead no-op statements, and unnecessary brace wrappers before compilation, diff
//! application, or AST vector embedding:
//!
//! - **Stage A — LLM Chatter & Markdown Extraction**: strips conversational preambles/postscripts,
//!   extracts primary fenced code/diff/wit blocks, and collapses duplicate blank lines.
//! - **Stage B — Boilerplate Comment & Placeholder Stripping**: strips `// Step N:` narration,
//!   `// TODO: implement` / `// placeholder` stubs, empty `///` stubs, and tautological restatements
//!   with high token overlap to adjacent code, while strictly preserving `// SAFETY:`, `//!` crate
//!   headers, `#[cfg(...)]`, `#[test]`, and genuine domain comments.
//! - **Stage C — `syn` AST Structural Debloating (Rust)**: parses with `syn`, deduplicates `use`
//!   declarations, flattens trivial double-brace / single-expression outer blocks, prunes dead
//!   `let _ = ();` / `();` statements, verifies AST parse validity, and renders compact Rust.
//! - **Stage D — Unified Diff & WIT Structural Debloating**: strips wrapper prose around unified
//!   diffs while keeping hunk headers (`@@ -a,b +c,d @@`) exact for `patch`, and extracts/verifies
//!   `.wit` packages via `wit_parser::UnresolvedPackage::parse`.

use std::collections::HashSet;
use std::path::Path;
use std::sync::OnceLock;

use quote::ToTokens;
use regex::Regex;
use serde::{Deserialize, Serialize};
use wit_parser::UnresolvedPackage;

/// Target input/output dialect handled by `UnslopSanitizer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UnslopMode {
    RustSource,
    UnifiedDiff,
    WitInterface,
    ZigOrC,
    AutoDetect,
}

impl Default for UnslopMode {
    fn default() -> Self {
        Self::AutoDetect
    }
}

/// Deterministic telemetry & validation report produced by `UnslopSanitizer`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnslopReport {
    pub sanitized_code: String,
    pub original_chars: usize,
    pub sanitized_chars: usize,
    pub original_tokens_est: usize,
    pub sanitized_tokens_est: usize,
    pub tokens_saved: usize,
    pub reduction_ratio: f64,
    pub stripped_comment_lines: usize,
    pub stripped_wrapper_nodes: usize,
    pub ast_syntax_valid: bool,
    pub detected_mode: UnslopMode,
    pub blake3_digest: String,
}

/// Multi-stage AST, syntactic, and LLM-output sanitizer.
#[derive(Debug, Clone, Default)]
pub struct UnslopSanitizer {
    mode: UnslopMode,
}

impl UnslopSanitizer {
    /// Creates an `UnslopSanitizer` configured for automatic mode detection.
    pub fn new() -> Self {
        Self {
            mode: UnslopMode::AutoDetect,
        }
    }

    /// Creates an `UnslopSanitizer` pinned to a specific `UnslopMode`.
    pub fn with_mode(mode: UnslopMode) -> Self {
        Self { mode }
    }

    /// Returns the configured `UnslopMode`.
    pub fn mode(&self) -> UnslopMode {
        self.mode
    }

    /// Sanitizes `input` using the configured mode.
    pub fn sanitize(&self, input: &str) -> UnslopReport {
        self.sanitize_with_mode(input, self.mode)
    }

    /// Sanitizes `input` using an explicit `mode` override.
    pub fn sanitize_with_mode(&self, input: &str, mode: UnslopMode) -> UnslopReport {
        let original_chars = input.chars().count();
        let original_tokens_est = Self::estimate_tokens(input);

        if input.trim().is_empty() {
            let empty = String::new();
            let digest = blake3::hash(empty.as_bytes()).to_hex().to_string();
            return UnslopReport {
                sanitized_code: empty,
                original_chars,
                sanitized_chars: 0,
                original_tokens_est,
                sanitized_tokens_est: 0,
                tokens_saved: original_tokens_est,
                reduction_ratio: if original_chars > 0 { 1.0 } else { 0.0 },
                stripped_comment_lines: 0,
                stripped_wrapper_nodes: 0,
                ast_syntax_valid: false,
                detected_mode: mode,
                blake3_digest: digest,
            };
        }

        // Stage A: LLM Chatter & Markdown Extraction
        let stage_a = stage_a_extract(input, mode);
        let effective_mode = resolve_effective_mode(&stage_a.text, mode, stage_a.fence_lang.as_deref());

        let mut stripped_wrapper_nodes = stage_a.stripped_wrappers;
        let mut stripped_comment_lines = 0usize;

        let (sanitized_code, ast_syntax_valid) = match effective_mode {
            UnslopMode::UnifiedDiff => {
                let diff_res = stage_d_sanitize_unified_diff(&stage_a.text);
                stripped_comment_lines += diff_res.stripped_comments;
                stripped_wrapper_nodes += diff_res.stripped_wrappers;
                (diff_res.text, diff_res.valid)
            }
            UnslopMode::WitInterface => {
                let stage_b = stage_b_strip_comments(&stage_a.text, effective_mode);
                stripped_comment_lines += stage_b.stripped_comments;
                let wit_res = stage_d_sanitize_wit(&stage_b.text);
                stripped_wrapper_nodes += wit_res.stripped_wrappers;
                (wit_res.text, wit_res.valid)
            }
            UnslopMode::RustSource => {
                let stage_b = stage_b_strip_comments(&stage_a.text, effective_mode);
                stripped_comment_lines += stage_b.stripped_comments;
                let stage_c = stage_c_debloat_rust(&stage_b.text);
                stripped_wrapper_nodes += stage_c.stripped_nodes;
                (stage_c.text, stage_c.valid)
            }
            UnslopMode::ZigOrC => {
                let stage_b = stage_b_strip_comments(&stage_a.text, effective_mode);
                stripped_comment_lines += stage_b.stripped_comments;
                let cleaned = collapse_blank_lines(&stage_b.text);
                let valid = check_balanced_delimiters(&cleaned) && !cleaned.trim().is_empty();
                (cleaned, valid)
            }
            UnslopMode::AutoDetect => {
                // Natural-language intent or generic text fallback
                let stage_b = stage_b_strip_comments(&stage_a.text, UnslopMode::AutoDetect);
                stripped_comment_lines += stage_b.stripped_comments;
                let cleaned = collapse_blank_lines(&stage_b.text);
                let valid = !cleaned.trim().is_empty();
                (cleaned, valid)
            }
        };

        let sanitized_chars = sanitized_code.chars().count();
        let sanitized_tokens_est = Self::estimate_tokens(&sanitized_code);
        let tokens_saved = original_tokens_est.saturating_sub(sanitized_tokens_est);
        let reduction_ratio = if original_chars == 0 {
            0.0
        } else {
            (original_chars.saturating_sub(sanitized_chars) as f64 / original_chars as f64)
                .clamp(0.0, 1.0)
        };
        let blake3_digest = blake3::hash(sanitized_code.as_bytes()).to_hex().to_string();

        UnslopReport {
            sanitized_code,
            original_chars,
            sanitized_chars,
            original_tokens_est,
            sanitized_tokens_est,
            tokens_saved,
            reduction_ratio,
            stripped_comment_lines,
            stripped_wrapper_nodes,
            ast_syntax_valid,
            detected_mode: effective_mode,
            blake3_digest,
        }
    }

    /// Deterministic subword-aware token count estimate for source/diff/intent payloads.
    pub fn estimate_tokens(text: &str) -> usize {
        if text.trim().is_empty() {
            return 0;
        }
        let mut count = 0usize;
        let mut chars = text.chars().peekable();
        while let Some(ch) = chars.next() {
            if ch.is_whitespace() {
                continue;
            }
            if ch.is_ascii_alphanumeric() || ch == '_' {
                let mut len = 1usize;
                while let Some(&next) = chars.peek() {
                    if next.is_ascii_alphanumeric() || next == '_' {
                        chars.next();
                        len += 1;
                    } else {
                        break;
                    }
                }
                count += 1 + (len.saturating_sub(1) / 6);
            } else {
                // Group up to 2 adjacent punctuation symbols (e.g. `->`, `::`, `@@`) as 1 token.
                let mut sym_len = 1usize;
                while sym_len < 2 {
                    if let Some(&next) = chars.peek() {
                        if !next.is_whitespace() && !next.is_ascii_alphanumeric() && next != '_' {
                            chars.next();
                            sym_len += 1;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                }
                count += 1;
            }
        }
        count
    }

    /// Returns true if a standalone comment line matches known LLM boilerplate/placeholder patterns.
    pub fn is_slop_comment_line(line: &str) -> bool {
        let trimmed = line.trim();
        if let Some(body) = extract_comment_body(trimmed) {
            is_explicit_slop_comment(body.kind, body.text)
        } else {
            false
        }
    }
}

// ============================================================================
// Stage A: LLM Chatter & Markdown Fence Extraction
// ============================================================================

struct StageAOutput {
    text: String,
    fence_lang: Option<String>,
    stripped_wrappers: usize,
}

#[derive(Debug, Clone)]
struct FencedBlock {
    lang: String,
    body: String,
}

fn preamble_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:sure|certainly|of\s+course|absolutely|definitely|great|happy\s+to\s+help|no\s+problem|okay|ok|alright|got\s+it|understood)[!.,:]*(?:\s+(?:here(?:'s|\s+is)|below\s+is|i(?:'ve|\s+have)|let\s+me|this\s+(?:should|will)|the\s+(?:fixed|updated|corrected|sanitized|refactored)).*)?$|^here(?:'s|\s+is)\s+(?:the|a|an|your|my)\b.*[:.]?$|^below\s+is\s+(?:the|a|an|your)\b.*[:.]?$|^(?:the\s+)?following\s+is\s+(?:the|a|an)\b.*[:.]?$|^as\s+an\s+ai\b.*$|^(?:i(?:'ve|\s+have)|we\s+can|you\s+can)\s+(?:fixed|updated|modified|refactored|corrected|resolved|implemented|created|generated|removed|cleaned|provided)\b.*[:.]?$|^#{1,6}\s+(?:fixed|updated|solution|patch|diff|code|implementation|wit|rust|zig|output|changes)\b.*$|^\*\*(?:fixed|updated|solution|patch|diff|code|implementation|changes|note|explanation)[:*]*\*\*\s*:?$",
        )
        .expect("valid preamble regex")
    })
}

fn inline_preamble_prefix_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:(?:sure|certainly|of\s+course|absolutely)[!.,\s]+)?(?:here(?:'s|\s+is)|below\s+is)\s+(?:the|a|an|your)\s+[^:\n]{1,64}:\s+",
        )
        .expect("valid inline preamble regex")
    })
}

fn postscript_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:let\s+me\s+know|hope\s+this\s+helps|hopefully\s+this|feel\s+free\s+to|if\s+you\s+(?:need|have\s+any)|please\s+let\s+me\s+know|would\s+you\s+like|do\s+you\s+want|cheers[!.]*|best\s+regards[!.]*|explanation\s*:|summary\s+of\s+changes\s*:|key\s+changes\s*:|what\s+changed\s*:|\*\*explanation[:*]*\*\*|\*\*summary[:*]*\*\*|\*\*changes[:*]*\*\*|###\s*(?:explanation|notes?|summary|changes)|this\s+(?:fix|patch|change|code|implementation|update)\s+(?:resolves|fixes|addresses|ensures|removes|cleans)|in\s+this\s+(?:updated|fixed|refactored|sanitized)\b)",
        )
        .expect("valid postscript regex")
    })
}

fn fence_open_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^\s*(`{3,})([a-zA-Z0-9_+.-]*)\s*$").expect("valid fence regex")
    })
}

fn stage_a_extract(input: &str, mode_hint: UnslopMode) -> StageAOutput {
    let normalized = input.replace("\r\n", "\n").replace('\r', "\n");

    // Guard: if the entire input is already valid Rust or valid WIT without outer fences,
    // do not misinterpret doc examples or raw strings containing ``` as outer LLM fences.
    let already_valid_native = match mode_hint {
        UnslopMode::RustSource => syn::parse_file(&normalized).is_ok(),
        UnslopMode::WitInterface => UnresolvedPackage::parse(Path::new("guard.wit"), &normalized).is_ok(),
        UnslopMode::AutoDetect => {
            syn::parse_file(&normalized).is_ok()
                || UnresolvedPackage::parse(Path::new("guard.wit"), &normalized).is_ok()
        }
        UnslopMode::UnifiedDiff | UnslopMode::ZigOrC => false,
    };

    let mut stripped_wrappers = 0usize;
    let mut fence_lang: Option<String> = None;
    let mut working = normalized.clone();

    if !already_valid_native {
        let lines: Vec<&str> = normalized.lines().collect();
        let blocks = extract_fenced_blocks(&lines);
        if !blocks.is_empty() {
            let outside_has_content = has_outside_fence_text(&lines);
            if let Some(best) = select_best_fenced_block(&blocks, mode_hint) {
                working = best.body;
                if !best.lang.is_empty() {
                    fence_lang = Some(best.lang);
                }
                stripped_wrappers += 1;
                if outside_has_content || blocks.len() > 1 {
                    stripped_wrappers += blocks.len().saturating_sub(1);
                    if outside_has_content {
                        stripped_wrappers += 1;
                    }
                }
            }
        }
    }

    // Strip leading conversational preambles & trailing postscripts outside diff hunks
    let mut lines: Vec<String> = working.lines().map(ToString::to_string).collect();

    // Handle inline preamble prefix on first non-empty line (e.g. "Sure! Here's the intent: Create ...")
    for line in &mut lines {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(m) = inline_preamble_prefix_regex().find(t) {
            let rest = t[m.end()..].trim_start();
            if !rest.is_empty() {
                *line = rest.to_string();
                stripped_wrappers += 1;
            }
        }
        break;
    }

    // Trim leading empty lines & conversational preamble lines
    let mut start_idx = 0usize;
    while start_idx < lines.len() {
        let t = lines[start_idx].trim();
        if t.is_empty() {
            start_idx += 1;
            continue;
        }
        if preamble_regex().is_match(t) {
            start_idx += 1;
            stripped_wrappers += 1;
            continue;
        }
        break;
    }
    if start_idx > 0 {
        lines.drain(..start_idx);
    }

    // Trim trailing postscripts & explanation blocks when not inside an active diff hunk
    let is_diff_like = mode_hint == UnslopMode::UnifiedDiff
        || fence_lang
            .as_deref()
            .is_some_and(|l| l.eq_ignore_ascii_case("diff") || l.eq_ignore_ascii_case("patch"))
        || lines
            .iter()
            .any(|l| l.starts_with("--- ") || l.starts_with("+++ ") || l.starts_with("@@ -"));

    if !is_diff_like {
        // Scan backward for trailing empty lines and postscripts
        while let Some(last) = lines.last() {
            let t = last.trim();
            if t.is_empty() {
                lines.pop();
                continue;
            }
            if postscript_regex().is_match(t) {
                lines.pop();
                stripped_wrappers += 1;
                continue;
            }
            break;
        }

        // Also detect an explanation section near the tail after code closes (e.g. "Explanation:\n- ...")
        if let Some(cut_idx) = find_trailing_explanation_cut(&lines) {
            lines.truncate(cut_idx);
            stripped_wrappers += 1;
        }

        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }
    }

    let joined = lines.join("\n");
    let collapsed = if is_diff_like {
        joined
    } else {
        collapse_blank_lines(&joined)
    };

    StageAOutput {
        text: collapsed,
        fence_lang,
        stripped_wrappers,
    }
}

fn extract_fenced_blocks(lines: &[&str]) -> Vec<FencedBlock> {
    let re = fence_open_regex();
    let mut blocks = Vec::new();
    let mut i = 0usize;

    while i < lines.len() {
        if let Some(caps) = re.captures(lines[i]) {
            let fence_ticks = caps.get(1).map_or(3, |m| m.as_str().len());
            let lang = caps.get(2).map_or("", |m| m.as_str()).to_ascii_lowercase();
            let mut body_lines = Vec::new();
            let mut j = i + 1;
            let mut closed = false;
            while j < lines.len() {
                let trimmed = lines[j].trim();
                if trimmed.starts_with(&"`".repeat(fence_ticks))
                    && trimmed.chars().all(|c| c == '`')
                {
                    closed = true;
                    break;
                }
                body_lines.push(lines[j]);
                j += 1;
            }

            if !closed {
                // Unclosed fence (e.g. truncated output): trim trailing postscripts inside it
                while let Some(&last) = body_lines.last() {
                    let t = last.trim();
                    if t.is_empty() || postscript_regex().is_match(t) {
                        body_lines.pop();
                    } else {
                        break;
                    }
                }
            }

            blocks.push(FencedBlock {
                lang,
                body: body_lines.join("\n"),
            });
            i = if closed { j + 1 } else { lines.len() };
        } else {
            i += 1;
        }
    }

    blocks
}

fn has_outside_fence_text(lines: &[&str]) -> bool {
    let re = fence_open_regex();
    let mut in_fence = false;
    let mut ticks = 3usize;
    for line in lines {
        if !in_fence {
            if let Some(caps) = re.captures(line) {
                ticks = caps.get(1).map_or(3, |m| m.as_str().len());
                in_fence = true;
            } else if !line.trim().is_empty() {
                return true;
            }
        } else {
            let trimmed = line.trim();
            if trimmed.starts_with(&"`".repeat(ticks)) && trimmed.chars().all(|c| c == '`') {
                in_fence = false;
            }
        }
    }
    false
}

fn select_best_fenced_block(blocks: &[FencedBlock], mode_hint: UnslopMode) -> Option<FencedBlock> {
    if blocks.is_empty() {
        return None;
    }

    let is_shell = |lang: &str| matches!(lang, "bash" | "sh" | "shell" | "zsh" | "console" | "terminal");

    blocks
        .iter()
        .max_by_key(|b| {
            let mut score: i64 = (b.body.len().min(50_000)) as i64;
            if is_shell(&b.lang) {
                score -= 10_000;
            }
            match mode_hint {
                UnslopMode::UnifiedDiff => {
                    if matches!(b.lang.as_str(), "diff" | "patch" | "udiff") {
                        score += 100_000;
                    } else if b.body.contains("@@ -") || (b.body.contains("--- ") && b.body.contains("+++ ")) {
                        score += 80_000;
                    }
                }
                UnslopMode::WitInterface => {
                    if b.lang == "wit" {
                        score += 100_000;
                    } else if b.body.contains("package ") || b.body.contains("interface ") || b.body.contains("world ") {
                        score += 80_000;
                    }
                }
                UnslopMode::RustSource => {
                    if matches!(b.lang.as_str(), "rust" | "rs") {
                        score += 100_000;
                    } else if syn::parse_file(&b.body).is_ok() {
                        score += 80_000;
                    }
                }
                UnslopMode::ZigOrC => {
                    if matches!(b.lang.as_str(), "zig" | "c" | "cpp" | "cc") {
                        score += 100_000;
                    }
                }
                UnslopMode::AutoDetect => {
                    if matches!(b.lang.as_str(), "rust" | "rs" | "diff" | "patch" | "wit" | "zig" | "c") {
                        score += 50_000;
                    }
                }
            }
            score
        })
        .cloned()
}

fn find_trailing_explanation_cut(lines: &[String]) -> Option<usize> {
    if lines.len() < 2 {
        return None;
    }
    // Look only in the bottom half / after the last code-closing token (`}` or `;`)
    let last_code_close = lines.iter().rposition(|l| {
        let t = l.trim();
        t.ends_with('}') || t.ends_with(';')
    })?;

    for idx in (last_code_close + 1)..lines.len() {
        let t = lines[idx].trim();
        if t.is_empty() {
            continue;
        }
        if postscript_regex().is_match(t)
            || t.starts_with("- ")
            || t.starts_with("* ")
            || (t.len() > 3 && t.as_bytes()[0].is_ascii_digit() && t[1..].starts_with(". "))
        {
            return Some(idx);
        }
        // Only cut if it looks like prose outside braces
        if !t.starts_with("//") && !t.starts_with('#') && !t.contains('{') && !t.contains(';') {
            return Some(idx);
        }
        break;
    }
    None
}

fn resolve_effective_mode(text: &str, mode_hint: UnslopMode, fence_lang: Option<&str>) -> UnslopMode {
    if mode_hint != UnslopMode::AutoDetect {
        return mode_hint;
    }

    if let Some(lang) = fence_lang {
        match lang {
            "diff" | "patch" | "udiff" => return UnslopMode::UnifiedDiff,
            "wit" => return UnslopMode::WitInterface,
            "rust" | "rs" => return UnslopMode::RustSource,
            "zig" | "c" | "cpp" | "cc" => return UnslopMode::ZigOrC,
            _ => {}
        }
    }

    let has_diff_headers = text.lines().any(|l| {
        l.starts_with("diff --git ")
            || l.starts_with("@@ -")
            || (l.starts_with("--- ") && text.lines().any(|p| p.starts_with("+++ ")))
    });
    if has_diff_headers {
        return UnslopMode::UnifiedDiff;
    }

    if (text.contains("package ") && text.contains(';'))
        && (text.contains("interface ") || text.contains("world "))
        && !text.contains("fn ")
    {
        return UnslopMode::WitInterface;
    }

    if text.contains("export fn ")
        || text.contains("@import(")
        || text.contains("@intCast(")
        || text.contains("#include <")
    {
        return UnslopMode::ZigOrC;
    }

    if syn::parse_file(text).is_ok()
        || syn::parse_str::<syn::ItemFn>(text).is_ok()
        || text.lines().any(|l| {
            let t = l.trim_start();
            t.starts_with("pub fn ")
                || t.starts_with("fn ")
                || t.starts_with("pub unsafe fn ")
                || t.starts_with("impl ")
                || t.starts_with("use ")
                || t.starts_with("#[")
                || t.starts_with("//!")
        })
    {
        return UnslopMode::RustSource;
    }

    UnslopMode::AutoDetect
}

fn collapse_blank_lines(text: &str) -> String {
    let mut out = Vec::new();
    let mut prev_blank = true; // trims leading blank lines
    for line in text.lines() {
        let trimmed_end = line.trim_end();
        if trimmed_end.is_empty() {
            if !prev_blank {
                out.push(String::new());
                prev_blank = true;
            }
        } else {
            out.push(trimmed_end.to_string());
            prev_blank = false;
        }
    }
    while out.last().is_some_and(|l| l.is_empty()) {
        out.pop();
    }
    out.join("\n")
}

// ============================================================================
// Stage B: Boilerplate Comment & Placeholder Stripping
// ============================================================================

struct StageBOutput {
    text: String,
    stripped_comments: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CommentKind {
    InnerDoc, // //!
    OuterDoc, // ///
    Line,     // //
}

struct ParsedComment<'a> {
    kind: CommentKind,
    text: &'a str,
}

fn extract_comment_body(trimmed: &str) -> Option<ParsedComment<'_>> {
    if let Some(rest) = trimmed.strip_prefix("//!") {
        Some(ParsedComment {
            kind: CommentKind::InnerDoc,
            text: rest.trim(),
        })
    } else if let Some(rest) = trimmed.strip_prefix("///") {
        Some(ParsedComment {
            kind: CommentKind::OuterDoc,
            text: rest.trim(),
        })
    } else if let Some(rest) = trimmed.strip_prefix("//") {
        Some(ParsedComment {
            kind: CommentKind::Line,
            text: rest.trim(),
        })
    } else {
        None
    }
}

fn has_preserved_domain_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("safety:")
        || lower.contains("safety ")
        || lower.contains("invariant:")
        || lower.contains("#[cfg")
        || lower.contains("#[test")
}

fn explicit_slop_comment_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)^(?:step\s+\d+\s*[:.\-\s]|(?:todo|fixme|xxx|hack)\s*:?\s*(?:implement|add|fix|fill|complete|placeholder|stub|todo|here|later|me)?\s*$|todo\s*:\s*implement\b|placeholder\b|stub\b|boilerplate\b|insert\s+code\s+here\b|your\s+code\s+here\b|add\s+logic\s+here\b|implement\s+here\b|\.\.\.\s*(?:rest\s+of|existing|more|unchanged)?|(?:rest\s+of|existing)\s+(?:the\s+)?(?:code|file|implementation)\b|end\s+of\s+(?:function|fn|loop|if|match|struct|impl|block|file)\b)",
        )
        .expect("valid slop comment regex")
    })
}

fn is_explicit_slop_comment(kind: CommentKind, text: &str) -> bool {
    if kind == CommentKind::InnerDoc {
        return false;
    }
    if has_preserved_domain_marker(text) {
        return false;
    }
    if text.is_empty() {
        return true;
    }
    explicit_slop_comment_regex().is_match(text)
}

fn should_strip_comment(kind: CommentKind, comment_text: &str, adjacent_code: &str) -> bool {
    if kind == CommentKind::InnerDoc {
        return false;
    }
    if has_preserved_domain_marker(comment_text) {
        return false;
    }
    if is_explicit_slop_comment(kind, comment_text) {
        return true;
    }
    if kind == CommentKind::OuterDoc {
        // Real non-empty outer doc comments are preserved unless explicit slop/placeholder above.
        return false;
    }

    // Tautological restatement heuristic with high token overlap to adjacent code
    is_tautological_comment(comment_text, adjacent_code)
}

fn normalize_code_synonym(tok: &str) -> &str {
    match tok {
        "zero" => "0",
        "one" => "1",
        "two" => "2",
        "vector" | "vectors" => "vec",
        "buffer" | "buffers" => "buf",
        "mutable" => "mut",
        "index" => "idx",
        "length" => "len",
        "string" | "strings" => "str",
        "error" | "errors" => "err",
        "reference" | "ref" => "ref",
        "result" | "results" => "res",
        "counter" | "count" => "cnt",
        "value" | "values" => "val",
        "initialize" | "initialized" | "initializing" => "init",
        _ => tok,
    }
}

fn is_narration_stopword(tok: &str) -> bool {
    matches!(
        tok,
        "the"
            | "a"
            | "an"
            | "to"
            | "for"
            | "of"
            | "in"
            | "on"
            | "with"
            | "by"
            | "as"
            | "is"
            | "are"
            | "be"
            | "been"
            | "this"
            | "that"
            | "it"
            | "from"
            | "into"
            | "if"
            | "then"
            | "else"
            | "and"
            | "or"
            | "initialize"
            | "init"
            | "set"
            | "create"
            | "define"
            | "declare"
            | "make"
            | "get"
            | "return"
            | "returns"
            | "returning"
            | "compute"
            | "calculate"
            | "check"
            | "loop"
            | "iterate"
            | "iterating"
            | "over"
            | "through"
            | "increment"
            | "decrement"
            | "update"
            | "assign"
            | "value"
            | "variable"
            | "var"
            | "new"
            | "function"
            | "method"
            | "struct"
            | "end"
            | "following"
            | "here"
            | "we"
            | "now"
            | "next"
            | "finally"
            | "all"
            | "each"
            | "using"
    )
}

fn has_rationale_marker(lower: &str) -> bool {
    const RATIONALE: &[&str] = &[
        "because",
        "since",
        "why",
        "avoid",
        "prevent",
        "ensure",
        "guard",
        "invariant",
        "overflow",
        "underflow",
        "deadlock",
        "race",
        "atomic",
        "alignment",
        "aligned",
        "simd",
        "avx",
        "cache",
        "panic",
        "bounds",
        "latency",
        "thermal",
        "quota",
        "hysteresis",
        "fnv",
        "blake3",
        "crc",
        "protocol",
        "must",
        "never",
        "always",
        "warning",
        "critical",
        "workaround",
        "silicon",
        "runaway",
    ];
    RATIONALE.iter().any(|w| lower.contains(w))
}

fn tokenize_normalized_words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for raw in text.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
        if raw.is_empty() {
            continue;
        }
        // Split snake_case pieces as well as keeping the full token
        let lower = raw.to_ascii_lowercase();
        out.push(normalize_code_synonym(&lower).to_string());
        if lower.contains('_') {
            for part in lower.split('_').filter(|p| !p.is_empty()) {
                out.push(normalize_code_synonym(part).to_string());
            }
        }
    }
    out
}

fn is_tautological_comment(comment_text: &str, adjacent_code: &str) -> bool {
    let trimmed = comment_text.trim();
    if trimmed.is_empty() || adjacent_code.trim().is_empty() {
        return false;
    }

    let raw_words: Vec<&str> = trimmed.split_whitespace().collect();
    if raw_words.len() > 12 {
        return false;
    }

    let lower = trimmed.to_ascii_lowercase();
    if has_rationale_marker(&lower) {
        return false;
    }

    let starts_narration = matches!(
        raw_words.first().map(|w| w.to_ascii_lowercase()).as_deref(),
        Some(
            "initialize"
                | "init"
                | "set"
                | "create"
                | "define"
                | "declare"
                | "return"
                | "returns"
                | "loop"
                | "iterate"
                | "increment"
                | "decrement"
                | "update"
                | "assign"
                | "check"
                | "compute"
                | "calculate"
                | "add"
                | "end"
        )
    );

    let code_tokens: HashSet<String> = tokenize_normalized_words(adjacent_code).into_iter().collect();
    if code_tokens.is_empty() {
        return false;
    }

    let comment_words = tokenize_normalized_words(trimmed);
    let meaningful: Vec<String> = comment_words
        .into_iter()
        .filter(|w| !is_narration_stopword(w))
        .collect();

    if meaningful.is_empty() {
        return starts_narration;
    }

    let matched = meaningful
        .iter()
        .filter(|w| code_tokens.contains(*w) || (w.as_str() == "cnt" && code_tokens.contains("counter")))
        .count();

    let overlap = matched as f64 / meaningful.len() as f64;
    if starts_narration && overlap >= 0.5 {
        return true;
    }
    overlap >= 0.70 && matched >= 1 && raw_words.len() <= 8
}

/// Finds the byte index of an inline `//` comment outside string literals.
fn find_inline_comment_start(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i + 1 < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }

        // Raw string r#"..."# or r"..."
        if b == b'r' && i + 1 < bytes.len() && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#') {
            let mut hashes = 0usize;
            let mut k = i + 1;
            while k < bytes.len() && bytes[k] == b'#' {
                hashes += 1;
                k += 1;
            }
            if k < bytes.len() && bytes[k] == b'"' {
                k += 1;
                while k < bytes.len() {
                    if bytes[k] == b'"' {
                        let mut matched_hashes = 0usize;
                        while matched_hashes < hashes
                            && k + 1 + matched_hashes < bytes.len()
                            && bytes[k + 1 + matched_hashes] == b'#'
                        {
                            matched_hashes += 1;
                        }
                        if matched_hashes == hashes {
                            k += 1 + hashes;
                            break;
                        }
                    }
                    k += 1;
                }
                i = k;
                continue;
            }
        }

        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }

        if b == b'/' && bytes[i + 1] == b'/' {
            return Some(i);
        }

        i += 1;
    }

    None
}

fn find_next_code_line(lines: &[&str], idx: usize) -> String {
    let mut look = idx + 1;
    let mut checked = 0usize;
    while look < lines.len() && checked < 5 {
        let t = lines[look].trim();
        if !t.is_empty() && !t.starts_with("//") {
            return t.to_string();
        }
        look += 1;
        checked += 1;
    }
    String::new()
}

fn stage_b_strip_comments(text: &str, _mode: UnslopMode) -> StageBOutput {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut stripped_comments = 0usize;
    let mut in_slop_block_comment = false;

    for (idx, &raw_line) in lines.iter().enumerate() {
        let trimmed = raw_line.trim();

        if in_slop_block_comment {
            stripped_comments += 1;
            if trimmed.contains("*/") {
                in_slop_block_comment = false;
            }
            continue;
        }

        if trimmed.starts_with("/*") && !has_preserved_domain_marker(trimmed) {
            let inner = trimmed
                .trim_start_matches("/*")
                .trim_end_matches("*/")
                .trim();
            if inner.is_empty()
                || inner == "..."
                || explicit_slop_comment_regex().is_match(inner)
            {
                stripped_comments += 1;
                if !trimmed.contains("*/") {
                    in_slop_block_comment = true;
                }
                continue;
            }
        }

        if let Some(parsed) = extract_comment_body(trimmed) {
            // Full-line comment
            if parsed.kind == CommentKind::OuterDoc && parsed.text.is_empty() {
                // Keep empty `///` ONLY when strictly bridging two non-empty `///` lines
                let prev_is_doc = idx > 0
                    && extract_comment_body(lines[idx - 1].trim())
                        .is_some_and(|p| p.kind == CommentKind::OuterDoc && !p.text.is_empty());
                let next_is_doc = idx + 1 < lines.len()
                    && extract_comment_body(lines[idx + 1].trim())
                        .is_some_and(|p| p.kind == CommentKind::OuterDoc && !p.text.is_empty());
                if prev_is_doc && next_is_doc {
                    out.push(raw_line.trim_end().to_string());
                } else {
                    stripped_comments += 1;
                }
                continue;
            }

            let adj = find_next_code_line(&lines, idx);
            if should_strip_comment(parsed.kind, parsed.text, &adj) {
                stripped_comments += 1;
                continue;
            }
            out.push(raw_line.trim_end().to_string());
            continue;
        }

        // Check inline trailing comment outside string literals
        if let Some(c_idx) = find_inline_comment_start(raw_line) {
            let code_part = &raw_line[..c_idx];
            let comment_part = raw_line[c_idx..].trim();
            if let Some(parsed) = extract_comment_body(comment_part) {
                if should_strip_comment(parsed.kind, parsed.text, code_part) {
                    stripped_comments += 1;
                    let cleaned_code = code_part.trim_end();
                    if !cleaned_code.is_empty() {
                        out.push(cleaned_code.to_string());
                    }
                    continue;
                }
            }
        }

        out.push(raw_line.trim_end().to_string());
    }

    StageBOutput {
        text: collapse_blank_lines(&out.join("\n")),
        stripped_comments,
    }
}

// ============================================================================
// Stage C: `syn` AST Structural Debloating for Rust
// ============================================================================

struct StageCRustOutput {
    text: String,
    stripped_nodes: usize,
    valid: bool,
}

#[derive(Debug, Clone)]
struct AnchoredComment {
    comment_line: String,
    anchor_key: String,
}

fn anchor_token_key(line: &str) -> String {
    line.chars()
        .filter(|c| !c.is_whitespace())
        .take(40)
        .collect()
}

fn capture_non_doc_comments(code: &str) -> Vec<AnchoredComment> {
    let lines: Vec<&str> = code.lines().collect();
    let mut captured = Vec::new();
    for (idx, &raw) in lines.iter().enumerate() {
        let t = raw.trim();
        if t.starts_with("//") && !t.starts_with("///") && !t.starts_with("//!") {
            // Find next meaningful code statement line (skipping bare `{` / `}` wrapper lines)
            for next in lines.iter().skip(idx + 1) {
                let nt = next.trim();
                if nt.is_empty()
                    || nt.starts_with("//")
                    || nt.starts_with('#')
                    || nt == "{"
                    || nt == "}"
                {
                    continue;
                }
                let key = anchor_token_key(nt);
                if !key.is_empty() {
                    captured.push(AnchoredComment {
                        comment_line: t.to_string(),
                        anchor_key: key,
                    });
                }
                break;
            }
        }
    }
    captured
}

fn reattach_non_doc_comments(rendered: &str, anchored: &[AnchoredComment]) -> String {
    if anchored.is_empty() {
        return rendered.to_string();
    }
    let mut used = vec![false; anchored.len()];
    let mut out = Vec::new();

    for line in rendered.lines() {
        let t = line.trim();
        let line_key = anchor_token_key(t);
        if !line_key.is_empty() {
            let indent: String = line.chars().take_while(|c| c.is_whitespace()).collect();
            for (idx, ac) in anchored.iter().enumerate() {
                if !used[idx]
                    && (line_key.starts_with(&ac.anchor_key)
                        || ac.anchor_key.starts_with(&line_key)
                        || (ac.anchor_key.len() >= 8 && line_key.contains(&ac.anchor_key[..8])))
                {
                    if !rendered.contains(&ac.comment_line) {
                        out.push(format!("{}{}", indent, ac.comment_line));
                    }
                    used[idx] = true;
                }
            }
        }
        out.push(line.to_string());
    }

    out.join("\n")
}

fn stage_c_debloat_rust(stage_b_code: &str) -> StageCRustOutput {
    let mut wrapped_fn = false;
    let mut file = match syn::parse_file(stage_b_code) {
        Ok(f) => f,
        Err(_) => match syn::parse_str::<syn::ItemFn>(stage_b_code) {
            Ok(fn_item) => {
                wrapped_fn = true;
                syn::File {
                    shebang: None,
                    attrs: Vec::new(),
                    items: vec![syn::Item::Fn(fn_item)],
                }
            }
            Err(_) => {
                return StageCRustOutput {
                    text: stage_b_code.to_string(),
                    stripped_nodes: 0,
                    valid: false,
                };
            }
        },
    };

    let anchored_comments = capture_non_doc_comments(stage_b_code);
    let mut stripped_nodes = 0usize;

    debloat_items(&mut file.items, &mut stripped_nodes);

    if stripped_nodes == 0 && !wrapped_fn {
        // Syntax verified by `syn::parse_file`; Stage B already stripped comments/wrappers cleanly
        // while keeping exact macro/comment structure.
        return StageCRustOutput {
            text: collapse_blank_lines(stage_b_code),
            stripped_nodes: 0,
            valid: true,
        };
    }

    let rendered = render_syn_file(&file);
    let with_comments = reattach_non_doc_comments(&rendered, &anchored_comments);
    let cleaned = collapse_blank_lines(&with_comments);

    let parse_ok = if wrapped_fn {
        syn::parse_str::<syn::ItemFn>(&cleaned).is_ok() || syn::parse_file(&cleaned).is_ok()
    } else {
        syn::parse_file(&cleaned).is_ok()
    };

    if parse_ok {
        StageCRustOutput {
            text: cleaned,
            stripped_nodes,
            valid: true,
        }
    } else {
        // Fallback to raw quote token stream guaranteed parseable by `syn`
        let raw_tokens = file.to_token_stream().to_string();
        let raw_with_comments = reattach_non_doc_comments(&raw_tokens, &anchored_comments);
        let raw_valid = syn::parse_file(&raw_with_comments).is_ok();
        StageCRustOutput {
            text: raw_with_comments,
            stripped_nodes,
            valid: raw_valid,
        }
    }
}

fn debloat_items(items: &mut Vec<syn::Item>, stripped: &mut usize) {
    // 1. Deduplicate `use` declarations at this module scope
    let mut seen_uses: HashSet<String> = HashSet::new();
    let mut deduped = Vec::with_capacity(items.len());

    for mut item in items.drain(..) {
        if let syn::Item::Use(ref mut use_item) = item {
            dedup_use_tree(&mut use_item.tree, stripped);
            let key = format!(
                "{}|{}|{}",
                attrs_token_key(&use_item.attrs),
                use_item.vis.to_token_stream(),
                use_item.tree.to_token_stream()
            );
            if !seen_uses.insert(key) {
                *stripped += 1;
                continue;
            }
        }

        debloat_single_item(&mut item, stripped);
        deduped.push(item);
    }

    *items = deduped;
}

fn attrs_token_key(attrs: &[syn::Attribute]) -> String {
    attrs
        .iter()
        .map(|a| a.to_token_stream().to_string())
        .collect::<Vec<_>>()
        .join(";")
}

fn dedup_use_tree(tree: &mut syn::UseTree, stripped: &mut usize) {
    match tree {
        syn::UseTree::Path(p) => dedup_use_tree(&mut p.tree, stripped),
        syn::UseTree::Group(g) => {
            let mut seen = HashSet::new();
            let mut new_items = syn::punctuated::Punctuated::new();
            for mut sub in std::mem::take(&mut g.items) {
                dedup_use_tree(&mut sub, stripped);
                let key = sub.to_token_stream().to_string();
                if seen.insert(key) {
                    new_items.push(sub);
                } else {
                    *stripped += 1;
                }
            }
            g.items = new_items;
        }
        _ => {}
    }
}

fn debloat_single_item(item: &mut syn::Item, stripped: &mut usize) {
    match item {
        syn::Item::Fn(item_fn) => {
            debloat_block(&mut item_fn.block, stripped);
        }
        syn::Item::Impl(item_impl) => {
            for impl_item in &mut item_impl.items {
                match impl_item {
                    syn::ImplItem::Fn(m) => debloat_block(&mut m.block, stripped),
                    syn::ImplItem::Const(c) => debloat_expr(&mut c.expr, false, stripped),
                    _ => {}
                }
            }
        }
        syn::Item::Trait(item_trait) => {
            for trait_item in &mut item_trait.items {
                if let syn::TraitItem::Fn(m) = trait_item {
                    if let Some(ref mut body) = m.default {
                        debloat_block(body, stripped);
                    }
                }
            }
        }
        syn::Item::Mod(item_mod) => {
            if let Some((_, ref mut mod_items)) = item_mod.content {
                debloat_items(mod_items, stripped);
            }
        }
        syn::Item::Const(c) => debloat_expr(&mut c.expr, false, stripped),
        syn::Item::Static(s) => debloat_expr(&mut s.expr, false, stripped),
        _ => {}
    }
}

fn is_unit_tuple_expr(expr: &syn::Expr) -> bool {
    matches!(expr, syn::Expr::Tuple(t) if t.attrs.is_empty() && t.elems.is_empty())
}

fn is_safe_expr_unwrap_in_op(expr: &syn::Expr) -> bool {
    matches!(
        expr,
        syn::Expr::Lit(_)
            | syn::Expr::Path(_)
            | syn::Expr::Call(_)
            | syn::Expr::MethodCall(_)
            | syn::Expr::Field(_)
            | syn::Expr::Index(_)
            | syn::Expr::Tuple(_)
            | syn::Expr::Array(_)
            | syn::Expr::Paren(_)
            | syn::Expr::Block(_)
    )
}

fn is_safe_expr_unwrap_in_stmt(expr: &syn::Expr) -> bool {
    is_safe_expr_unwrap_in_op(expr)
        || matches!(
            expr,
            syn::Expr::Binary(_)
                | syn::Expr::Unary(_)
                | syn::Expr::Reference(_)
                | syn::Expr::Cast(_)
                | syn::Expr::If(_)
                | syn::Expr::Match(_)
                | syn::Expr::ForLoop(_)
                | syn::Expr::While(_)
                | syn::Expr::Loop(_)
                | syn::Expr::Assign(_)
                | syn::Expr::Return(_)
        )
}

fn debloat_block(block: &mut syn::Block, stripped: &mut usize) {
    let mut new_stmts = Vec::with_capacity(block.stmts.len());

    for mut stmt in block.stmts.drain(..) {
        match &mut stmt {
            syn::Stmt::Local(local) => {
                if let Some(ref mut init) = local.init {
                    debloat_expr(&mut init.expr, true, stripped);
                    if let Some((_, ref mut div)) = init.diverge {
                        debloat_expr(div, true, stripped);
                    }
                    // Prune degenerate `let _ = ();`
                    if local.attrs.is_empty()
                        && matches!(local.pat, syn::Pat::Wild(_))
                        && init.diverge.is_none()
                        && is_unit_tuple_expr(&init.expr)
                    {
                        *stripped += 1;
                        continue;
                    }
                }
            }
            syn::Stmt::Item(item) => {
                debloat_single_item(item, stripped);
            }
            syn::Stmt::Expr(expr, semi) => {
                debloat_expr(expr, true, stripped);
                // Prune degenerate `();` statement when terminated by semicolon
                if semi.is_some() && is_unit_tuple_expr(expr) {
                    *stripped += 1;
                    continue;
                }
                // Simplify `{ single_expr }` statement wrapper
                if let syn::Expr::Block(eb) = expr {
                    if eb.attrs.is_empty()
                        && eb.label.is_none()
                        && eb.block.stmts.len() == 1
                    {
                        if let Some(syn::Stmt::Expr(inner, None)) = eb.block.stmts.first() {
                            if is_safe_expr_unwrap_in_stmt(inner) {
                                *expr = inner.clone();
                                *stripped += 1;
                            }
                        }
                    }
                }
            }
            syn::Stmt::Macro(_) => {}
        }
        new_stmts.push(stmt);
    }

    // Simplify double-brace `{ { stmts... } }` when outer block holds a single unlabeled block stmt
    if new_stmts.len() == 1 {
        let should_flatten = matches!(
            new_stmts.first(),
            Some(syn::Stmt::Expr(syn::Expr::Block(eb), None))
                if eb.attrs.is_empty() && eb.label.is_none()
        );
        if should_flatten {
            if let Some(syn::Stmt::Expr(syn::Expr::Block(eb), None)) = new_stmts.pop() {
                new_stmts = eb.block.stmts;
                *stripped += 1;
            }
        }
    }

    block.stmts = new_stmts;
}

fn debloat_expr(expr: &mut syn::Expr, allow_stmt_level_unwrap: bool, stripped: &mut usize) {
    match expr {
        syn::Expr::Array(e) => {
            for elem in &mut e.elems {
                debloat_expr(elem, true, stripped);
            }
        }
        syn::Expr::Assign(e) => {
            debloat_expr(&mut e.left, false, stripped);
            debloat_expr(&mut e.right, true, stripped);
        }
        syn::Expr::Async(e) => debloat_block(&mut e.block, stripped),
        syn::Expr::Binary(e) => {
            debloat_expr(&mut e.left, false, stripped);
            debloat_expr(&mut e.right, false, stripped);
        }
        syn::Expr::Block(eb) => {
            debloat_block(&mut eb.block, stripped);
            if eb.attrs.is_empty() && eb.label.is_none() && eb.block.stmts.len() == 1 {
                if let Some(syn::Stmt::Expr(inner, None)) = eb.block.stmts.first() {
                    let can_unwrap = if allow_stmt_level_unwrap {
                        is_safe_expr_unwrap_in_stmt(inner)
                    } else {
                        is_safe_expr_unwrap_in_op(inner)
                    };
                    if can_unwrap {
                        let replacement = inner.clone();
                        *expr = replacement;
                        *stripped += 1;
                    }
                }
            }
        }
        syn::Expr::Call(e) => {
            debloat_expr(&mut e.func, false, stripped);
            for arg in &mut e.args {
                debloat_expr(arg, true, stripped);
            }
        }
        syn::Expr::Cast(e) => debloat_expr(&mut e.expr, false, stripped),
        syn::Expr::Closure(e) => debloat_expr(&mut e.body, true, stripped),
        syn::Expr::Const(e) => debloat_block(&mut e.block, stripped),
        syn::Expr::Field(e) => debloat_expr(&mut e.base, false, stripped),
        syn::Expr::ForLoop(e) => {
            debloat_expr(&mut e.expr, false, stripped);
            debloat_block(&mut e.body, stripped);
        }
        syn::Expr::Group(e) => debloat_expr(&mut e.expr, allow_stmt_level_unwrap, stripped),
        syn::Expr::If(e) => {
            debloat_expr(&mut e.cond, false, stripped);
            debloat_block(&mut e.then_branch, stripped);
            if let Some((_, ref mut else_br)) = e.else_branch {
                debloat_expr(else_br, true, stripped);
            }
        }
        syn::Expr::Index(e) => {
            debloat_expr(&mut e.expr, false, stripped);
            debloat_expr(&mut e.index, true, stripped);
        }
        syn::Expr::Let(e) => debloat_expr(&mut e.expr, false, stripped),
        syn::Expr::Loop(e) => debloat_block(&mut e.body, stripped),
        syn::Expr::Match(e) => {
            debloat_expr(&mut e.expr, false, stripped);
            for arm in &mut e.arms {
                if let Some((_, ref mut guard)) = arm.guard {
                    debloat_expr(guard, false, stripped);
                }
                debloat_expr(&mut arm.body, true, stripped);
            }
        }
        syn::Expr::MethodCall(e) => {
            debloat_expr(&mut e.receiver, false, stripped);
            for arg in &mut e.args {
                debloat_expr(arg, true, stripped);
            }
        }
        syn::Expr::Paren(e) => debloat_expr(&mut e.expr, true, stripped),
        syn::Expr::Range(e) => {
            if let Some(ref mut start) = e.start {
                debloat_expr(start, false, stripped);
            }
            if let Some(ref mut end) = e.end {
                debloat_expr(end, false, stripped);
            }
        }
        syn::Expr::Reference(e) => debloat_expr(&mut e.expr, false, stripped),
        syn::Expr::Repeat(e) => {
            debloat_expr(&mut e.expr, true, stripped);
            debloat_expr(&mut e.len, true, stripped);
        }
        syn::Expr::Return(e) => {
            if let Some(ref mut val) = e.expr {
                debloat_expr(val, true, stripped);
            }
        }
        syn::Expr::Struct(e) => {
            for field in &mut e.fields {
                debloat_expr(&mut field.expr, true, stripped);
            }
            if let Some(ref mut rest) = e.rest {
                debloat_expr(rest, true, stripped);
            }
        }
        syn::Expr::Try(e) => debloat_expr(&mut e.expr, false, stripped),
        syn::Expr::TryBlock(e) => debloat_block(&mut e.block, stripped),
        syn::Expr::Tuple(e) => {
            for elem in &mut e.elems {
                debloat_expr(elem, true, stripped);
            }
        }
        syn::Expr::Unary(e) => debloat_expr(&mut e.expr, false, stripped),
        syn::Expr::Unsafe(e) => debloat_block(&mut e.block, stripped),
        syn::Expr::While(e) => {
            debloat_expr(&mut e.cond, false, stripped);
            debloat_block(&mut e.body, stripped);
        }
        syn::Expr::Yield(e) => {
            if let Some(ref mut val) = e.expr {
                debloat_expr(val, true, stripped);
            }
        }
        _ => {}
    }
}

// ============================================================================
// Pretty Rust AST Renderer
// ============================================================================

fn render_syn_file(file: &syn::File) -> String {
    let mut out = String::new();
    for attr in &file.attrs {
        out.push_str(&render_attr(attr, 0));
        out.push('\n');
    }
    if !file.attrs.is_empty() && !file.items.is_empty() {
        out.push('\n');
    }

    for (idx, item) in file.items.iter().enumerate() {
        if idx > 0 {
            let prev_is_use = matches!(file.items[idx - 1], syn::Item::Use(_));
            let curr_is_use = matches!(item, syn::Item::Use(_));
            if !(prev_is_use && curr_is_use) {
                out.push('\n');
            }
        }
        out.push_str(&render_item(item, 0));
        out.push('\n');
    }

    out.trim_end().to_string()
}

fn render_attr(attr: &syn::Attribute, indent: usize) -> String {
    let pad = "    ".repeat(indent);
    if attr.path().is_ident("doc") {
        if let syn::Meta::NameValue(nv) = &attr.meta {
            if let syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(s),
                ..
            }) = &nv.value
            {
                let prefix = match attr.style {
                    syn::AttrStyle::Inner(_) => "//!",
                    syn::AttrStyle::Outer => "///",
                };
                let val = s.value();
                if val.is_empty() {
                    return format!("{}{}", pad, prefix);
                }
                let trimmed = val.strip_prefix(' ').unwrap_or(&val);
                return format!("{}{} {}", pad, prefix, trimmed.trim_end());
            }
        }
    }
    format!("{}{}", pad, normalize_rust_spacing(&attr.to_token_stream().to_string()))
}

fn render_item(item: &syn::Item, indent: usize) -> String {
    let pad = "    ".repeat(indent);
    match item {
        syn::Item::Use(u) => {
            let mut s = String::new();
            for attr in &u.attrs {
                s.push_str(&render_attr(attr, indent));
                s.push('\n');
            }
            let vis = u.vis.to_token_stream().to_string();
            let vis_pfx = if vis.is_empty() {
                String::new()
            } else {
                format!("{} ", normalize_rust_spacing(&vis))
            };
            let leading = if u.leading_colon.is_some() { "::" } else { "" };
            let tree = normalize_rust_spacing(&u.tree.to_token_stream().to_string());
            s.push_str(&format!("{}{}use {}{};", pad, vis_pfx, leading, tree));
            s
        }
        syn::Item::Fn(f) => {
            let mut s = String::new();
            for attr in &f.attrs {
                s.push_str(&render_attr(attr, indent));
                s.push('\n');
            }
            let vis = f.vis.to_token_stream().to_string();
            let vis_pfx = if vis.is_empty() {
                String::new()
            } else {
                format!("{} ", normalize_rust_spacing(&vis))
            };
            let sig = normalize_rust_spacing(&f.sig.to_token_stream().to_string());
            let body = render_block(&f.block, indent);
            s.push_str(&format!("{}{}{} {}", pad, vis_pfx, sig, body));
            s
        }
        syn::Item::Impl(imp) => {
            let mut s = String::new();
            for attr in &imp.attrs {
                s.push_str(&render_attr(attr, indent));
                s.push('\n');
            }
            let mut header_tokens = Vec::new();
            if imp.defaultness.is_some() {
                header_tokens.push("default".to_string());
            }
            if imp.unsafety.is_some() {
                header_tokens.push("unsafe".to_string());
            }
            let generics = normalize_rust_spacing(&imp.generics.to_token_stream().to_string());
            if generics.is_empty() {
                header_tokens.push("impl".to_string());
            } else {
                header_tokens.push(format!("impl{}", generics));
            }
            if let Some((_, path, _)) = &imp.trait_ {
                header_tokens.push(normalize_rust_spacing(&path.to_token_stream().to_string()));
                header_tokens.push("for".to_string());
            }
            header_tokens.push(normalize_rust_spacing(&imp.self_ty.to_token_stream().to_string()));
            if let Some(wc) = &imp.generics.where_clause {
                header_tokens.push(normalize_rust_spacing(&wc.to_token_stream().to_string()));
            }
            s.push_str(&format!("{}{} {{\n", pad, header_tokens.join(" ")));
            for (idx, ii) in imp.items.iter().enumerate() {
                if idx > 0 {
                    s.push('\n');
                }
                match ii {
                    syn::ImplItem::Fn(m) => {
                        for attr in &m.attrs {
                            s.push_str(&render_attr(attr, indent + 1));
                            s.push('\n');
                        }
                        let vis = m.vis.to_token_stream().to_string();
                        let vis_pfx = if vis.is_empty() {
                            String::new()
                        } else {
                            format!("{} ", normalize_rust_spacing(&vis))
                        };
                        let sig = normalize_rust_spacing(&m.sig.to_token_stream().to_string());
                        let body = render_block(&m.block, indent + 1);
                        let m_pad = "    ".repeat(indent + 1);
                        s.push_str(&format!("{}{}{} {}\n", m_pad, vis_pfx, sig, body));
                    }
                    other => {
                        let m_pad = "    ".repeat(indent + 1);
                        s.push_str(&format!(
                            "{}{}\n",
                            m_pad,
                            normalize_rust_spacing(&other.to_token_stream().to_string())
                        ));
                    }
                }
            }
            s.push_str(&format!("{}}}", pad));
            s
        }
        syn::Item::Mod(m) if m.content.is_some() => {
            let mut s = String::new();
            for attr in &m.attrs {
                s.push_str(&render_attr(attr, indent));
                s.push('\n');
            }
            let vis = m.vis.to_token_stream().to_string();
            let vis_pfx = if vis.is_empty() {
                String::new()
            } else {
                format!("{} ", normalize_rust_spacing(&vis))
            };
            s.push_str(&format!("{}{}mod {} {{\n", pad, vis_pfx, m.ident));
            if let Some((_, ref items)) = m.content {
                for (idx, sub) in items.iter().enumerate() {
                    if idx > 0 {
                        s.push('\n');
                    }
                    s.push_str(&render_item(sub, indent + 1));
                    s.push('\n');
                }
            }
            s.push_str(&format!("{}}}", pad));
            s
        }
        other => {
            let mut s = String::new();
            // Render doc attrs nicely while leaving item tokens intact
            let raw = normalize_rust_spacing(&other.to_token_stream().to_string());
            s.push_str(&format!("{}{}", pad, raw));
            s
        }
    }
}

fn render_block(block: &syn::Block, indent: usize) -> String {
    if block.stmts.is_empty() {
        return "{}".to_string();
    }
    let pad = "    ".repeat(indent);
    let inner_pad = "    ".repeat(indent + 1);
    let mut s = String::from("{\n");
    for stmt in &block.stmts {
        match stmt {
            syn::Stmt::Item(item) => {
                s.push_str(&render_item(item, indent + 1));
                s.push('\n');
            }
            _ => {
                let raw = normalize_rust_spacing(&stmt.to_token_stream().to_string());
                s.push_str(&format!("{}{}\n", inner_pad, raw));
            }
        }
    }
    s.push_str(&format!("{}}}", pad));
    s
}

fn normalize_rust_spacing(tokens: &str) -> String {
    let mut s = tokens.to_string();
    s = s.replace(" :: ", "::");
    s = s.replace(":: ", "::");
    s = s.replace(" ::", "::");
    s = s.replace(" . ", ".");
    s = s.replace(" , ", ", ");
    s = s.replace(" ;", ";");
    s = s.replace(" : ", ": ");
    s = s.replace("# [", "#[");
    s = s.replace("# ! [", "#![");
    s = s.replace("! (", "!(");
    s = s.replace("! [", "![");
    s = s.replace("( ", "(");
    s = s.replace(" )", ")");
    s = s.replace("[ ", "[");
    s = s.replace(" ]", "]");
    s = s.replace("& mut ", "&mut ");
    s = s.replace("& '", "&'");
    s = s.replace(" ::<", "::<");
    s = s.replace("::< ", "::<");

    // Compact space before `(` when preceded by a non-keyword identifier/path or `>`/`]`
    static FN_CALL_PAREN: OnceLock<Regex> = OnceLock::new();
    let fn_call_re = FN_CALL_PAREN.get_or_init(|| {
        Regex::new(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s+\(").expect("valid fn call regex")
    });
    let keywords: HashSet<&'static str> = [
        "if", "else", "while", "for", "match", "in", "return", "let", "as", "where", "mut",
        "ref", "pub", "fn", "loop", "break", "continue", "yield", "unsafe", "async",
    ]
    .into_iter()
    .collect();

    let mut out = String::with_capacity(s.len());
    let mut last = 0usize;
    for m in fn_call_re.find_iter(&s) {
        let caps = fn_call_re.captures(&s[m.start()..m.end()]).unwrap();
        let ident = &caps[1];
        out.push_str(&s[last..m.start()]);
        if keywords.contains(ident) {
            out.push_str(m.as_str());
        } else {
            out.push_str(ident);
            out.push('(');
        }
        last = m.end();
    }
    out.push_str(&s[last..]);

    // Compact indexing `ident [` -> `ident[` (but keep `: [T]`, `= [`, `-> [`)
    static INDEX_BRACKET: OnceLock<Regex> = OnceLock::new();
    let idx_re = INDEX_BRACKET
        .get_or_init(|| Regex::new(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\s+\[").expect("valid idx regex"));
    let mut out2 = String::with_capacity(out.len());
    let mut last2 = 0usize;
    for m in idx_re.find_iter(&out) {
        let caps = idx_re.captures(&out[m.start()..m.end()]).unwrap();
        let ident = &caps[1];
        out2.push_str(&out[last2..m.start()]);
        if keywords.contains(ident) {
            out2.push_str(m.as_str());
        } else {
            out2.push_str(ident);
            out2.push('[');
        }
        last2 = m.end();
    }
    out2.push_str(&out[last2..]);

    // Compact unary `& ` after `(`, `[`, `,`, `:`, `=`, `<`
    out2 = out2
        .replace("(& ", "(&")
        .replace("[& ", "[&")
        .replace(", & ", ", &")
        .replace(": & ", ": &")
        .replace("* const ", "*const ")
        .replace("* mut ", "*mut ")
        .replace("(* ", "(*")
        .replace("-> ", "-> ");

    out2
}

// ============================================================================
// Stage D: Unified Diff & WIT Interface Debloating
// ============================================================================

struct StageDOutput {
    text: String,
    stripped_comments: usize,
    stripped_wrappers: usize,
    valid: bool,
}

fn hunk_header_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$")
            .expect("valid hunk header regex")
    })
}

fn stage_d_sanitize_unified_diff(input: &str) -> StageDOutput {
    let lines: Vec<&str> = input.lines().collect();
    let hunk_re = hunk_header_regex();

    let mut out_lines: Vec<String> = Vec::new();
    let mut stripped_comments = 0usize;
    let mut stripped_wrappers = 0usize;
    let mut has_diff_headers = false;
    let mut hunk_count = 0usize;
    let mut all_hunks_valid = true;

    let mut i = 0usize;
    // Skip any leading non-diff conversational chatter
    while i < lines.len() {
        let l = lines[i];
        if l.starts_with("diff --git ")
            || l.starts_with("--- ")
            || l.starts_with("+++ ")
            || hunk_re.is_match(l)
        {
            break;
        }
        if !l.trim().is_empty() {
            stripped_wrappers += 1;
        }
        i += 1;
    }

    while i < lines.len() {
        let line = lines[i];

        if line.starts_with("diff --git ")
            || line.starts_with("index ")
            || line.starts_with("new file mode ")
            || line.starts_with("deleted file mode ")
            || line.starts_with("old mode ")
            || line.starts_with("new mode ")
        {
            out_lines.push(line.to_string());
            i += 1;
            continue;
        }

        if line.starts_with("--- ") || line.starts_with("+++ ") {
            has_diff_headers = true;
            out_lines.push(line.to_string());
            i += 1;
            continue;
        }

        if let Some(caps) = hunk_re.captures(line) {
            hunk_count += 1;
            let old_start: usize = caps[1].parse().unwrap_or(1);
            let old_count: usize = caps.get(2).map_or(1, |m| m.as_str().parse().unwrap_or(1));
            let new_start: usize = caps[3].parse().unwrap_or(1);
            let orig_new_count: usize =
                caps.get(4).map_or(1, |m| m.as_str().parse().unwrap_or(1));
            let trailing_ctx = caps.get(5).map_or("", |m| m.as_str());

            i += 1;
            let mut old_seen = 0usize;
            let mut new_seen = 0usize;
            let mut hunk_body: Vec<String> = Vec::new();
            let mut removed_plus_comments = 0usize;

            while i < lines.len() && (old_seen < old_count || new_seen < orig_new_count) {
                let hl = lines[i];

                // If another header prematurely appears, the hunk was truncated
                if hl.starts_with("diff --git ")
                    || hl.starts_with("--- ")
                    || hunk_re.is_match(hl)
                {
                    break;
                }

                if hl.starts_with("\\ No newline at end of file") {
                    hunk_body.push(hl.to_string());
                    i += 1;
                    continue;
                }

                if hl.starts_with('-') {
                    // Never alter `-` lines so target matching stays exact
                    hunk_body.push(hl.to_string());
                    old_seen += 1;
                    i += 1;
                } else if hl.starts_with('+') {
                    let added_content = &hl[1..];
                    let trimmed = added_content.trim();
                    if let Some(parsed) = extract_comment_body(trimmed) {
                        let next_added_code = lines
                            .get(i + 1)
                            .and_then(|nl| {
                                if nl.starts_with('+') || nl.starts_with(' ') {
                                    Some(nl[1..].trim())
                                } else {
                                    None
                                }
                            })
                            .unwrap_or("");
                        if should_strip_comment(parsed.kind, parsed.text, next_added_code) {
                            stripped_comments += 1;
                            removed_plus_comments += 1;
                            new_seen += 1;
                            i += 1;
                            continue;
                        }
                    }
                    // Also check inline slop comment on `+` line
                    if let Some(c_idx) = find_inline_comment_start(added_content) {
                        let code_part = &added_content[..c_idx];
                        let comment_part = added_content[c_idx..].trim();
                        if let Some(parsed) = extract_comment_body(comment_part) {
                            if should_strip_comment(parsed.kind, parsed.text, code_part) {
                                stripped_comments += 1;
                                let cleaned_line = code_part.trim_end();
                                hunk_body.push(format!("+{}", cleaned_line));
                                new_seen += 1;
                                i += 1;
                                continue;
                            }
                        }
                    }

                    hunk_body.push(hl.to_string());
                    new_seen += 1;
                    i += 1;
                } else if hl.starts_with(' ') {
                    hunk_body.push(hl.to_string());
                    old_seen += 1;
                    new_seen += 1;
                    i += 1;
                } else if hl.is_empty() && old_seen < old_count && new_seen < orig_new_count {
                    // Blank context line missing leading space
                    hunk_body.push(" ".to_string());
                    old_seen += 1;
                    new_seen += 1;
                    i += 1;
                } else {
                    break;
                }
            }

            if old_seen != old_count || new_seen != orig_new_count {
                all_hunks_valid = false;
            }

            let adj_new_count = orig_new_count.saturating_sub(removed_plus_comments);
            let old_spec = if caps.get(2).is_some() || old_count != 1 {
                format!("-{},{}", old_start, old_count)
            } else {
                format!("-{}", old_start)
            };
            let new_spec = if caps.get(4).is_some() || adj_new_count != 1 {
                format!("+{},{}", new_start, adj_new_count)
            } else {
                format!("+{}", new_start)
            };
            out_lines.push(format!("@@ {} {} @@{}", old_spec, new_spec, trailing_ctx));
            out_lines.extend(hunk_body);
            continue;
        }

        // Non-diff prose/postscript after hunks
        if !line.trim().is_empty() {
            stripped_wrappers += 1;
        }
        i += 1;
    }

    let text = out_lines.join("\n");
    let valid = has_diff_headers && hunk_count > 0 && all_hunks_valid && !text.trim().is_empty();

    StageDOutput {
        text,
        stripped_comments,
        stripped_wrappers,
        valid,
    }
}

fn stage_d_sanitize_wit(input: &str) -> StageDOutput {
    let lines: Vec<&str> = input.lines().collect();
    let mut out_lines: Vec<String> = Vec::new();
    let mut stripped_wrappers = 0usize;

    // Locate first WIT declaration (`package `, `interface `, `world `, or leading `///`/`//` attached right before it)
    let mut first_wit_idx = 0usize;
    let mut found_wit = false;
    for (idx, &l) in lines.iter().enumerate() {
        let t = l.trim();
        if t.starts_with("package ") || t.starts_with("interface ") || t.starts_with("world ") {
            first_wit_idx = idx;
            found_wit = true;
            break;
        }
    }

    if found_wit && first_wit_idx > 0 {
        // Retain contiguous doc/domain comments attached right above the first WIT keyword
        let mut keep_from = first_wit_idx;
        while keep_from > 0 {
            let prev = lines[keep_from - 1].trim();
            if prev.starts_with("///") || prev.starts_with("//") {
                keep_from -= 1;
            } else {
                break;
            }
        }
        for skipped in &lines[..keep_from] {
            if !skipped.trim().is_empty() {
                stripped_wrappers += 1;
            }
        }
        first_wit_idx = keep_from;
    }

    // Track brace balance so trailing prose after final top-level `}` is cleanly stripped
    let mut depth: i32 = 0;
    let mut saw_top_level_block = false;
    for &raw in lines.iter().skip(first_wit_idx) {
        let t = raw.trim();
        if saw_top_level_block
            && depth == 0
            && !t.is_empty()
            && !t.starts_with("package ")
            && !t.starts_with("interface ")
            && !t.starts_with("world ")
            && !t.starts_with("use ")
            && !t.starts_with("///")
            && !t.starts_with("//")
        {
            stripped_wrappers += 1;
            continue;
        }

        // Update brace depth outside string/comment
        let code_only = if let Some(c_idx) = find_inline_comment_start(raw) {
            &raw[..c_idx]
        } else {
            raw
        };
        for ch in code_only.chars() {
            match ch {
                '{' => {
                    depth += 1;
                    saw_top_level_block = true;
                }
                '}' => {
                    depth = (depth - 1).max(0);
                }
                _ => {}
            }
        }
        out_lines.push(raw.trim_end().to_string());
    }

    let cleaned = collapse_blank_lines(&out_lines.join("\n"));
    let valid = UnresolvedPackage::parse(Path::new("unslop-sanitized.wit"), &cleaned).is_ok();

    StageDOutput {
        text: cleaned,
        stripped_comments: 0,
        stripped_wrappers,
        valid,
    }
}

fn check_balanced_delimiters(code: &str) -> bool {
    let mut brace: i32 = 0;
    let mut paren: i32 = 0;
    let mut bracket: i32 = 0;
    let mut in_str = false;
    let mut escaped = false;

    for line in code.lines() {
        let scan = if let Some(c_idx) = find_inline_comment_start(line) {
            &line[..c_idx]
        } else {
            line
        };
        for ch in scan.chars() {
            if in_str {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                '"' => in_str = true,
                '{' => brace += 1,
                '}' => {
                    brace -= 1;
                    if brace < 0 {
                        return false;
                    }
                }
                '(' => paren += 1,
                ')' => {
                    paren -= 1;
                    if paren < 0 {
                        return false;
                    }
                }
                '[' => bracket += 1,
                ']' => {
                    bracket -= 1;
                    if bracket < 0 {
                        return false;
                    }
                }
                _ => {}
            }
        }
    }

    !in_str && brace == 0 && paren == 0 && bracket == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_unslop_rust_pipeline_stages_a_b_c() {
        let bloated = r#"Sure! Here's the fixed Rust implementation:

```rust
//! Crate safety header for SIMD kernels

use std::sync::Arc;
use std::sync::Arc;

/// Computes dot product safely
///
#[inline]
pub unsafe fn dot_kernel(a: *const f32, b: *const f32, len: usize) -> f32 {
    // Step 1: Initialize sum to 0
    let mut sum = 0.0f32;
    let _ = ();
    // TODO: implement
    // SAFETY: Caller guarantees `a` and `b` point to at least `len` initialized f32 elements.
    {
        for i in 0..len {
            sum += *a.add(i) * *b.add(i);
        }
    }
    // Return the sum
    { sum }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sanity_check() {
        let _ = ();
        assert_eq!(2 + 2, 4);
    }
}
```

Let me know if you need anything else!
"#;

        let report = UnslopSanitizer::with_mode(UnslopMode::RustSource).sanitize(bloated);
        assert!(report.ast_syntax_valid, "Sanitized Rust must parse cleanly: {}", report.sanitized_code);
        assert!(report.tokens_saved > 0);
        assert!(report.reduction_ratio > 0.0);
        assert!(report.stripped_comment_lines >= 3);
        assert!(report.stripped_wrapper_nodes >= 3);
        assert!(!report.sanitized_code.contains("Sure!"));
        assert!(!report.sanitized_code.contains("Let me know"));
        assert!(!report.sanitized_code.contains("```"));
        assert!(!report.sanitized_code.contains("Step 1:"));
        assert!(!report.sanitized_code.contains("TODO: implement"));
        assert!(!report.sanitized_code.contains("let _ = ();"));
        assert_eq!(
            report.sanitized_code.matches("use std::sync::Arc;").count(),
            1,
            "Duplicate `use` must be deduplicated"
        );
        assert!(report.sanitized_code.contains("//! Crate safety header"));
        assert!(report.sanitized_code.contains("/// Computes dot product safely"));
        assert!(report.sanitized_code.contains("// SAFETY:"));
        assert!(report.sanitized_code.contains("#[cfg(test)]"));
        assert!(report.sanitized_code.contains("#[test]"));
    }

    #[test]
    fn test_unslop_unified_diff_and_wit() {
        let sloppy_diff = r#"Certainly! Below is the patch:

```diff
--- a/crates/hgb-core/src/lib.rs
+++ b/crates/hgb-core/src/lib.rs
@@ -1,3 +1,5 @@
 pub fn greet() -> String {
+    // Step 1: Return the greeting
+    // placeholder
     "hello".to_string()
 }
```

Hope this helps!
"#;
        let diff_rep = UnslopSanitizer::with_mode(UnslopMode::UnifiedDiff).sanitize(sloppy_diff);
        assert!(diff_rep.ast_syntax_valid);
        assert!(diff_rep.sanitized_code.contains("--- a/crates/hgb-core/src/lib.rs"));
        assert!(diff_rep.sanitized_code.contains("@@ -1,3 +1,3 @@"));
        assert!(!diff_rep.sanitized_code.contains("Certainly!"));
        assert!(!diff_rep.sanitized_code.contains("Step 1:"));
        assert!(!diff_rep.sanitized_code.contains("Hope this helps!"));

        let sloppy_wit = r#"Here's the WIT file:

```wit
package hagibis:clamp@0.1.0;

interface clamp-api {
    // TODO: implement
    /// Clamps temperature within bounds.
    clamp-temp: func(temp: f64) -> f64;
}

world clamp-world {
    export clamp-api;
}
```

Let me know if you want changes!
"#;
        let wit_rep = UnslopSanitizer::with_mode(UnslopMode::WitInterface).sanitize(sloppy_wit);
        assert!(wit_rep.ast_syntax_valid, "WIT should validate via wit-parser: {}", wit_rep.sanitized_code);
        assert!(wit_rep.sanitized_code.contains("package hagibis:clamp@0.1.0;"));
        assert!(!wit_rep.sanitized_code.contains("TODO: implement"));
        assert!(!wit_rep.sanitized_code.contains("Let me know"));
    }
}
