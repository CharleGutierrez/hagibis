//! # Natural-Language-to-Contract Synthesizer (`contract_synthesizer`)
//!
//! Deterministically translates Rust or Blood function signatures, doc comments,
//! and plain-English safety specifications into declarative [`ContractSpec`]
//! definitions, compilable Rust boundary property-test skeletons, optional
//! `#[cfg(kani)]` harness stubs, and optional Blood `0.0.28` property-test blocks.
//!
//! ## Honesty & Security Invariants
//! - **Honest assurance level**: every synthesized bundle carries
//!   `VerificationLevel::Unverified { reason: "synthesized contract not yet executed" }`.
//!   Synthesis NEVER claims `FormallyProven` / `"PROVEN"`.
//! - **Fail-closed Blood effect extraction**: reuses
//!   [`extract_blood_effects`] from `hgb_wasm_kernel::blood_effects`; unparseable
//!   effect clauses and `BloodEffect::Unknown(_)` emit explicit warnings and
//!   never silently downgrade to `Pure`.
//! - **Bounded source reads & NUL guards**: rejects paths containing embedded NUL
//!   bytes, source inputs containing NUL bytes, and files exceeding `1 MiB`.
//! - **Zero `unsafe`, zero `.unwrap()`/`.expect()` in production code paths.**

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use hgb_wasm_kernel::blood_effects::{extract_blood_effects, BloodEffect};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::blood_toolchain::read_bounded_bytes;
use crate::formal_verification::{ContractSpec, VerificationLevel};

/// Maximum source size accepted by the synthesizer (1 MiB).
pub const MAX_SYNTHESIS_SOURCE_BYTES: usize = 1024 * 1024;

/// Request payload describing a function/spec to synthesize into a formal contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractSynthesisRequest {
    pub file_path: Option<String>,
    pub symbol: Option<String>,
    pub source_code: Option<String>,
    pub plain_english_spec: Option<String>,
    pub language: String,
}

/// Synthesized contract specification and unexecuted test/harness artifacts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SynthesizedContractBundle {
    pub spec: ContractSpec,
    pub rust_property_test: String,
    pub kani_harness_stub: Option<String>,
    pub blood_test_block: Option<String>,
    pub honest_level: VerificationLevel,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TargetLanguage {
    Rust,
    Blood,
}

#[derive(Debug, Clone, Default)]
struct ExtractedTarget {
    name: Option<String>,
    signature: Option<String>,
    doc_comments: Vec<String>,
}

/// Deterministic natural-language-to-contract synthesizer.
#[derive(Debug, Clone, Default)]
pub struct ContractSynthesizer;

impl ContractSynthesizer {
    /// Creates a new `ContractSynthesizer` instance.
    pub fn new() -> Self {
        Self
    }

    /// Synthesizes a [`SynthesizedContractBundle`] from source code, doc comments,
    /// and/or a plain-English safety specification.
    ///
    /// Returns `Err` when:
    /// - `file_path` contains an embedded NUL byte.
    /// - `language` is unsupported or cannot be inferred from `file_path`.
    /// - Neither source code nor `plain_english_spec` provides non-empty input.
    /// - A referenced source file exceeds `1 MiB` or contains NUL bytes.
    pub fn synthesize(
        &self,
        req: &ContractSynthesisRequest,
    ) -> Result<SynthesizedContractBundle, String> {
        let mut warnings = Vec::new();

        if let Some(ref fp) = req.file_path {
            if fp.contains('\0') {
                return Err("file_path rejected: embedded NUL byte detected".to_string());
            }
        }

        let lang = resolve_language(&req.language, req.file_path.as_deref())?;

        // Load source code from request body or bounded file read.
        let source_text: Option<String> = match req.source_code.as_deref() {
            Some(src) if !src.trim().is_empty() => {
                if src.len() > MAX_SYNTHESIS_SOURCE_BYTES {
                    return Err(format!(
                        "source_code exceeded {} byte synthesis cap",
                        MAX_SYNTHESIS_SOURCE_BYTES
                    ));
                }
                if src.contains('\0') {
                    return Err("source_code rejected: embedded NUL byte detected".to_string());
                }
                Some(src.to_string())
            }
            _ => match req.file_path.as_deref() {
                Some(fp) if !fp.trim().is_empty() => {
                    let path = Path::new(fp);
                    Some(read_bounded_source(path)?)
                }
                _ => None,
            },
        };

        let spec_text = req
            .plain_english_spec
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        if source_text.is_none() && spec_text.is_none() {
            return Err(
                "synthesis request rejected: provide non-empty source_code, plain_english_spec, or readable file_path"
                    .to_string(),
            );
        }

        // Extract target function signature and adjacent doc/line comments.
        let extracted = source_text
            .as_deref()
            .map(|src| extract_target_function(src, req.symbol.as_deref()))
            .unwrap_or_default();

        let target_name = req
            .symbol
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .or_else(|| extracted.name.clone())
            .unwrap_or_else(|| "target".to_string());

        let safe_ident = sanitize_identifier(&target_name);

        // Combine plain-English spec with extracted doc comments for clause translation.
        let mut combined_clauses = Vec::new();
        if let Some(ref s) = spec_text {
            combined_clauses.push(s.clone());
        }
        for doc in &extracted.doc_comments {
            combined_clauses.push(doc.clone());
        }
        let combined_lower = combined_clauses.join("\n").to_ascii_lowercase();

        let mut requires = Vec::new();
        let mut ensures = Vec::new();
        let mut invariants = Vec::new();
        let mut allowed_effects = Vec::new();

        // For Blood sources, extract authoritative algebraic effects first.
        if lang == TargetLanguage::Blood {
            if let Some(ref src) = source_text {
                let report = extract_blood_effects(src);
                if !report.unparseable_effect_clauses.is_empty() {
                    for clause in &report.unparseable_effect_clauses {
                        warnings.push(format!(
                            "unparseable Blood effect clause (fail-closed): {clause}"
                        ));
                    }
                }

                // Prefer matched function's signature effects when available.
                let sig_effects = report
                    .function_signatures
                    .iter()
                    .find(|sig| sig.name == target_name)
                    .map(|sig| &sig.effects);

                let source_effects = sig_effects.unwrap_or(&report.extracted_effects);
                for eff in source_effects {
                    if let BloodEffect::Unknown(ref raw) = eff {
                        warnings.push(format!(
                            "Blood source declares unknown effect '{raw}'; policy gate will deny by default"
                        ));
                    }
                    push_unique_effect(&mut allowed_effects, eff.clone());
                }

                if !report.unparseable_effect_clauses.is_empty() {
                    allowed_effects.retain(|e| !matches!(e, BloodEffect::Pure));
                }
            }
        }

        // Deterministic plain-English safety clause translation.
        let has_non_empty = combined_lower.contains("non-empty")
            || combined_lower.contains("not empty")
            || combined_lower.contains("nonempty");
        if has_non_empty {
            push_unique_str(&mut requires, "input must be non-empty");
        }

        let has_path_jail = combined_lower.contains("no traversal")
            || combined_lower.contains("path jail")
            || combined_lower.contains("path-jail")
            || combined_lower.contains("contained");
        if has_path_jail {
            push_unique_str(
                &mut requires,
                "path must not contain NUL bytes or parent-directory traversal ('..')",
            );
            push_unique_str(
                &mut ensures,
                "canonical resolved path remains contained within workspace root",
            );
            push_unique_str(
                &mut invariants,
                "Path-Jail containment holds across symlink resolution",
            );
        }

        let has_loopback = combined_lower.contains("loopback")
            || combined_lower.contains("no ssrf")
            || combined_lower.contains("local only")
            || combined_lower.contains("localhost only");
        if has_loopback {
            push_unique_str(
                &mut requires,
                "URL host must be loopback-only (127.0.0.1, localhost, or [::1])",
            );
            push_unique_str(
                &mut ensures,
                "non-loopback, link-local, and IMDS (169.254.169.254) hosts are rejected",
            );
            push_unique_effect(&mut allowed_effects, BloodEffect::NetLoopback);
        }

        let has_non_negative = combined_lower.contains("non-negative")
            || combined_lower.contains(">= 0")
            || combined_lower.contains("not negative");
        if has_non_negative {
            push_unique_str(&mut ensures, "result >= 0");
        }

        let has_bounded = combined_lower.contains("within bounds")
            || combined_lower.contains("bounded")
            || combined_lower.contains("in bounds")
            || combined_lower.contains("no out-of-bounds");
        if has_bounded {
            push_unique_str(
                &mut ensures,
                "accesses remain within slice/collection bounds",
            );
        }

        let has_kill_switch = combined_lower.contains("kill switch")
            || combined_lower.contains("kill-switch")
            || combined_lower.contains("killswitch");
        if has_kill_switch {
            push_unique_str(
                &mut invariants,
                "when kill_switch engaged, mutating actions are blocked",
            );
        }

        let mentions_read_only = combined_lower.contains("read-only")
            || combined_lower.contains("read only")
            || combined_lower.contains("readonly");
        if mentions_read_only {
            let mentions_fs = combined_lower.contains("fs")
                || combined_lower.contains("file")
                || combined_lower.contains("path")
                || combined_lower.contains("disk")
                || combined_lower.contains("dir")
                || combined_lower.contains("directory");
            if mentions_fs {
                push_unique_effect(&mut allowed_effects, BloodEffect::FsRead);
            } else {
                push_unique_effect(&mut allowed_effects, BloodEffect::Pure);
                push_unique_effect(&mut allowed_effects, BloodEffect::State);
            }
        }

        let mentions_pure = combined_lower.contains("pure")
            || combined_lower.contains("no side effects")
            || combined_lower.contains("side-effect free");
        if mentions_pure {
            let has_non_pure_effect = allowed_effects
                .iter()
                .any(|e| !matches!(e, BloodEffect::Pure));
            if has_non_pure_effect {
                warnings.push(
                    "spec requested 'pure' / 'no side effects', but other effects were detected; keeping conservative effect set"
                        .to_string(),
                );
            } else {
                push_unique_effect(&mut allowed_effects, BloodEffect::Pure);
            }
        }

        // Remove Pure when a non-pure effect is also present for crisp least-privilege specs,
        // except when read-only without FS explicitly paired Pure + State.
        let keep_pure_with_state = mentions_read_only
            && allowed_effects.contains(&BloodEffect::Pure)
            && allowed_effects.contains(&BloodEffect::State)
            && allowed_effects.len() == 2;
        if !keep_pure_with_state
            && allowed_effects.len() > 1
            && allowed_effects.iter().any(|e| !matches!(e, BloodEffect::Pure))
        {
            allowed_effects.retain(|e| !matches!(e, BloodEffect::Pure));
        }

        if allowed_effects.is_empty() {
            allowed_effects.push(BloodEffect::Pure);
            warnings.push(
                "no explicit effects inferred; defaulting allowed_effects to [Pure] (review before execution)"
                    .to_string(),
            );
        }

        if requires.is_empty() && ensures.is_empty() && invariants.is_empty() {
            warnings.push(
                "no safety clauses matched; add explicit plain_english_spec rules (e.g., non-empty, no traversal, loopback only)"
                    .to_string(),
            );
        }

        if extracted.name.is_none() && source_text.is_some() {
            warnings.push(format!(
                "could not match function definition for '{target_name}' in source; generated stub from spec text"
            ));
        }

        let spec = ContractSpec {
            target: target_name.clone(),
            requires,
            ensures,
            invariants,
            allowed_effects,
        };

        let rust_property_test = render_rust_property_test(
            &spec,
            &safe_ident,
            extracted.signature.as_deref(),
            has_non_empty,
            has_path_jail,
            has_loopback,
            has_non_negative,
            has_bounded,
            has_kill_switch,
        );

        let kani_harness_stub = match lang {
            TargetLanguage::Rust => Some(render_kani_harness_stub(&spec, &safe_ident)),
            TargetLanguage::Blood => None,
        };

        let blood_test_block = match lang {
            TargetLanguage::Blood => Some(render_blood_test_block(
                &spec,
                &safe_ident,
                has_non_empty,
                has_path_jail,
                has_loopback,
                has_non_negative,
                has_bounded,
            )),
            TargetLanguage::Rust => None,
        };

        // CRITICAL HONESTY INVARIANT: synthesis never claims FormallyProven / PROVEN.
        let honest_level = VerificationLevel::Unverified {
            reason: "synthesized contract not yet executed".to_string(),
        };

        Ok(SynthesizedContractBundle {
            spec,
            rust_property_test,
            kani_harness_stub,
            blood_test_block,
            honest_level,
            warnings,
        })
    }
}

fn resolve_language(raw_lang: &str, file_path: Option<&str>) -> Result<TargetLanguage, String> {
    let normalized = raw_lang.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "rust" | "rs" => Ok(TargetLanguage::Rust),
        "blood" => Ok(TargetLanguage::Blood),
        "" | "auto" => {
            let Some(fp) = file_path else {
                return Err(
                    "unable to auto-infer language without file_path; specify 'rust' or 'blood'"
                        .to_string(),
                );
            };
            match Path::new(fp)
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .as_deref()
            {
                Some("rs") => Ok(TargetLanguage::Rust),
                Some("blood") => Ok(TargetLanguage::Blood),
                other => Err(format!(
                    "unable to infer language from extension {:?}; specify 'rust' or 'blood'",
                    other
                )),
            }
        }
        other => Err(format!(
            "unsupported language '{other}': expected 'rust' or 'blood'"
        )),
    }
}

fn path_contains_nul(path: &Path) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().contains(&0)
    }
    #[cfg(not(unix))]
    {
        path.to_string_lossy().contains('\0')
    }
}

fn read_bounded_source(path: &Path) -> Result<String, String> {
    if path_contains_nul(path) {
        return Err("source file path rejected: embedded NUL byte detected".to_string());
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect source file '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(format!(
            "source file '{}' rejected: must be a regular non-symlink file",
            path.display()
        ));
    }
    let file = fs::File::open(path)
        .map_err(|e| format!("failed to open source file '{}': {e}", path.display()))?;
    let (bytes, truncated) = read_bounded_bytes(file, MAX_SYNTHESIS_SOURCE_BYTES);
    if truncated {
        return Err(format!(
            "source file '{}' exceeded {} byte synthesis cap",
            path.display(),
            MAX_SYNTHESIS_SOURCE_BYTES
        ));
    }
    if bytes.contains(&0) {
        return Err(format!(
            "source file '{}' rejected: embedded NUL byte detected",
            path.display()
        ));
    }
    String::from_utf8(bytes)
        .map_err(|e| format!("source file '{}' is not valid UTF-8: {e}", path.display()))
}

fn fn_decl_re() -> Option<&'static Regex> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:unsafe\s+)?(?:const\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\b",
        )
        .ok()
    })
    .as_ref()
}

fn extract_target_function(source: &str, requested_symbol: Option<&str>) -> ExtractedTarget {
    let Some(re) = fn_decl_re() else {
        return ExtractedTarget::default();
    };
    let lines: Vec<&str> = source.lines().collect();
    let req_sym = requested_symbol
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut first_pub: Option<ExtractedTarget> = None;
    let mut first_any: Option<ExtractedTarget> = None;

    for (idx, line) in lines.iter().enumerate() {
        let Some(caps) = re.captures(line) else {
            continue;
        };
        let Some(fn_name_match) = caps.get(1) else {
            continue;
        };
        let fn_name = fn_name_match.as_str().to_string();
        let docs = collect_preceding_comments(&lines, idx);
        let signature = collect_signature(&lines, idx);
        let candidate = ExtractedTarget {
            name: Some(fn_name.clone()),
            signature: Some(signature),
            doc_comments: docs,
        };

        if let Some(target) = req_sym {
            if fn_name == target {
                return candidate;
            }
        }
        let is_pub = line.trim_start().starts_with("pub ")
            || line.trim_start().starts_with("pub(");
        if is_pub && first_pub.is_none() {
            first_pub = Some(candidate.clone());
        }
        if first_any.is_none() {
            first_any = Some(candidate);
        }
    }

    if req_sym.is_some() {
        // Explicit symbol not found; return default so caller records warning.
        ExtractedTarget::default()
    } else {
        first_pub.or(first_any).unwrap_or_default()
    }
}

fn collect_preceding_comments(lines: &[&str], fn_line_idx: usize) -> Vec<String> {
    let mut rev_docs = Vec::new();
    let mut i = fn_line_idx;
    while i > 0 {
        i -= 1;
        let trimmed = lines[i].trim();
        if let Some(doc) = trimmed.strip_prefix("///") {
            rev_docs.push(doc.trim().to_string());
        } else if let Some(comment) = trimmed.strip_prefix("//") {
            rev_docs.push(comment.trim().to_string());
        } else if trimmed.starts_with("#[") || trimmed.starts_with("@") {
            // Skip attributes/annotations directly above the function.
            continue;
        } else {
            break;
        }
    }
    rev_docs.reverse();
    rev_docs.into_iter().filter(|s| !s.is_empty()).collect()
}

fn collect_signature(lines: &[&str], start_idx: usize) -> String {
    let mut sig = String::new();
    for line in lines.iter().skip(start_idx).take(6) {
        let trimmed = line.trim();
        if !sig.is_empty() {
            sig.push(' ');
        }
        if let Some((before_brace, _)) = trimmed.split_once('{') {
            sig.push_str(before_brace.trim());
            break;
        }
        sig.push_str(trimmed);
        if trimmed.ends_with(';') {
            break;
        }
    }
    sig
}

fn sanitize_identifier(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
        } else if (ch == '_' || ch == '-' || ch == ':' || ch == '.') && !out.ends_with('_') {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_').to_string();
    if trimmed.is_empty() {
        "target".to_string()
    } else if trimmed
        .chars()
        .next()
        .is_some_and(|c| c.is_ascii_digit())
    {
        format!("fn_{trimmed}")
    } else {
        trimmed
    }
}

fn push_unique_str(vec: &mut Vec<String>, item: &str) {
    if !vec.iter().any(|existing| existing == item) {
        vec.push(item.to_string());
    }
}

fn push_unique_effect(vec: &mut Vec<BloodEffect>, eff: BloodEffect) {
    if !vec.iter().any(|existing| existing == &eff) {
        vec.push(eff);
    }
}

fn format_effects_list(effects: &[BloodEffect]) -> String {
    effects
        .iter()
        .map(|e| e.canonical_name())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Replaces `\r`, `\n`, and any control character with a single ASCII space so
/// untrusted strings cannot break out of single-line `//` or `///` comments.
fn sanitize_comment_line(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\r' || ch == '\n' || ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn render_rust_property_test(
    spec: &ContractSpec,
    safe_ident: &str,
    signature: Option<&str>,
    has_non_empty: bool,
    has_path_jail: bool,
    has_loopback: bool,
    has_non_negative: bool,
    has_bounded: bool,
    has_kill_switch: bool,
) -> String {
    let safe_target = sanitize_comment_line(&spec.target);
    let mut out = String::new();
    out.push_str(&format!(
        "/// Synthesized property test skeleton for `{safe_target}`\n"
    ));
    out.push_str("/// Status: UNVERIFIED (synthesized contract not yet executed)\n");
    if let Some(sig) = signature {
        out.push_str(&format!("/// Signature: {}\n", sanitize_comment_line(sig)));
    }
    out.push_str(&format!(
        "/// Allowed effects: [{}]\n",
        sanitize_comment_line(&format_effects_list(&spec.allowed_effects))
    ));
    for req in &spec.requires {
        out.push_str(&format!("/// requires: {}\n", sanitize_comment_line(req)));
    }
    for ens in &spec.ensures {
        out.push_str(&format!("/// ensures: {}\n", sanitize_comment_line(ens)));
    }
    for inv in &spec.invariants {
        out.push_str(&format!("/// invariant: {}\n", sanitize_comment_line(inv)));
    }

    out.push_str("#[cfg(test)]\n");
    out.push_str(&format!("mod prop_{safe_ident}_tests {{\n"));
    out.push_str("    #[test]\n");
    out.push_str(&format!(
        "    fn prop_{safe_ident}_boundary_contract() {{\n"
    ));

    if has_non_empty {
        out.push_str("        let empty_input = \"\";\n");
        out.push_str("        assert!(empty_input.is_empty());\n");
        out.push_str(&format!(
            "        // TODO: assert `{safe_target}` rejects empty_input\n"
        ));
    }
    if has_path_jail {
        out.push_str(
            "        let adversarial_paths = [\"../etc/passwd\", \"/etc/passwd\", \"a\\0b\"];\n",
        );
        out.push_str("        for p in adversarial_paths {\n");
        out.push_str("            assert!(p.contains(\"..\") || p.starts_with('/') || p.contains('\\0'));\n");
        out.push_str(&format!(
            "            // TODO: assert `{safe_target}` rejects adversarial path `p`\n"
        ));
        out.push_str("        }\n");
    }
    if has_loopback {
        out.push_str("        let blocked_urls = [\n");
        out.push_str("            \"http://169.254.169.254/latest/meta-data/\",\n");
        out.push_str("            \"http://0.0.0.0:8080/\",\n");
        out.push_str("            \"https://example.com/\",\n");
        out.push_str("        ];\n");
        out.push_str("        for url in blocked_urls {\n");
        out.push_str("            assert!(!url.starts_with(\"http://127.0.0.1\") && !url.starts_with(\"http://localhost\") && !url.starts_with(\"http://[::1]\"));\n");
        out.push_str(&format!(
            "            // TODO: assert `{safe_target}` rejects non-loopback/IMDS `url`\n"
        ));
        out.push_str("        }\n");
    }
    if has_non_negative {
        out.push_str("        let sample_result: i64 = 0;\n");
        out.push_str("        assert!(sample_result >= 0);\n");
        out.push_str(&format!(
            "        // TODO: replace sample_result with call to `{safe_target}`\n"
        ));
    }
    if has_bounded {
        out.push_str("        let indices = [0usize, 1, usize::MAX];\n");
        out.push_str("        let sample_buf = [0u8; 4];\n");
        out.push_str("        for idx in indices {\n");
        out.push_str("            if idx >= sample_buf.len() {\n");
        out.push_str("                assert!(sample_buf.get(idx).is_none());\n");
        out.push_str("            }\n");
        out.push_str("        }\n");
    }
    if has_kill_switch {
        out.push_str("        let kill_switch_engaged = true;\n");
        out.push_str("        assert!(kill_switch_engaged);\n");
        out.push_str(&format!(
            "        // TODO: assert `{safe_target}` blocks mutating actions when kill_switch_engaged\n"
        ));
    }
    if !has_non_empty
        && !has_path_jail
        && !has_loopback
        && !has_non_negative
        && !has_bounded
        && !has_kill_switch
    {
        out.push_str(&format!(
            "        // TODO: invoke `{safe_target}` with representative boundary inputs and assert contract\n"
        ));
    }

    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

fn render_kani_harness_stub(spec: &ContractSpec, safe_ident: &str) -> String {
    let safe_target = sanitize_comment_line(&spec.target);
    let mut out = String::new();
    out.push_str(&format!(
        "/// Kani bounded model checking stub for `{safe_target}` (NOT yet executed; NOT FormallyProven)\n"
    ));
    out.push_str("#[allow(unexpected_cfgs)]\n");
    out.push_str("#[cfg(kani)]\n");
    out.push_str(&format!("mod kani_{safe_ident}_proofs {{\n"));
    out.push_str("    #[kani::proof]\n");
    out.push_str(&format!("    fn prove_{safe_ident}_contract() {{\n"));
    for req in &spec.requires {
        out.push_str(&format!(
            "        // kani::assume(...) — requires: {}\n",
            sanitize_comment_line(req)
        ));
    }
    for ens in &spec.ensures {
        out.push_str(&format!(
            "        // kani::assert(...) — ensures: {}\n",
            sanitize_comment_line(ens)
        ));
    }
    for inv in &spec.invariants {
        out.push_str(&format!(
            "        // kani::assert(...) — invariant: {}\n",
            sanitize_comment_line(inv)
        ));
    }
    out.push_str(&format!(
        "        // TODO: bind symbolic inputs with kani::any() and verify `{safe_target}`\n"
    ));
    out.push_str("    }\n");
    out.push_str("}\n");
    out
}

fn render_blood_test_block(
    spec: &ContractSpec,
    safe_ident: &str,
    has_non_empty: bool,
    has_path_jail: bool,
    has_loopback: bool,
    has_non_negative: bool,
    has_bounded: bool,
) -> String {
    let safe_target = sanitize_comment_line(&spec.target);
    let mut out = String::new();
    out.push_str("// Synthesized Blood 0.0.28 property test block\n");
    out.push_str("// Run with: blood test --engine vm --fuzz\n");
    out.push_str("// Status: UNVERIFIED (synthesized contract not yet executed)\n");
    out.push_str(&format!(
        "// allowed_effects: [{}]\n",
        sanitize_comment_line(&format_effects_list(&spec.allowed_effects))
    ));
    out.push_str(&format!("test \"prop_{safe_ident}_contract\" {{\n"));
    for req in &spec.requires {
        out.push_str(&format!(
            "    // requires: {}\n",
            sanitize_comment_line(req)
        ));
    }
    for ens in &spec.ensures {
        out.push_str(&format!(
            "    // ensures: {}\n",
            sanitize_comment_line(ens)
        ));
    }
    for inv in &spec.invariants {
        out.push_str(&format!(
            "    // invariant: {}\n",
            sanitize_comment_line(inv)
        ));
    }
    if has_non_empty {
        out.push_str(&format!(
            "    // TODO: assert `{safe_target}` rejects empty input\n"
        ));
    }
    if has_path_jail {
        out.push_str(&format!(
            "    // TODO: assert `{safe_target}` rejects \"../escape\" and NUL-byte paths\n"
        ));
    }
    if has_loopback {
        out.push_str(&format!(
            "    // TODO: assert `{safe_target}` rejects non-loopback and 169.254.169.254 URLs\n"
        ));
    }
    if has_non_negative {
        out.push_str(&format!(
            "    // TODO: assert `{safe_target}` returns value >= 0\n"
        ));
    }
    if has_bounded {
        out.push_str(&format!(
            "    // TODO: assert `{safe_target}` keeps all accesses within bounds\n"
        ));
    }
    out.push_str("    assert(true)\n");
    out.push_str("}\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthesizes_rust_contract_from_plain_english_and_doc_comments() {
        let req = ContractSynthesisRequest {
            file_path: Some("src/guard.rs".to_string()),
            symbol: Some("validate_target".to_string()),
            source_code: Some(
                r#"
/// Ensure input is non-empty and contained with no traversal.
pub fn validate_target(path: &str, url: &str) -> Result<(), String> {
    let _ = (path, url);
    Ok(())
}
"#
                .to_string(),
            ),
            plain_english_spec: Some("URL must be loopback only with no SSRF".to_string()),
            language: "rust".to_string(),
        };

        let synth = ContractSynthesizer::new();
        let bundle = synth.synthesize(&req).expect("synthesize rust contract");

        assert_eq!(bundle.spec.target, "validate_target");
        assert_eq!(bundle.honest_level.badge(), "UNVERIFIED");
        assert!(!bundle.honest_level.is_passing());
        assert!(bundle
            .spec
            .requires
            .iter()
            .any(|r| r.contains("non-empty")));
        assert!(bundle
            .spec
            .requires
            .iter()
            .any(|r| r.contains("traversal")));
        assert!(bundle
            .spec
            .ensures
            .iter()
            .any(|e| e.contains("contained")));
        assert!(bundle
            .spec
            .ensures
            .iter()
            .any(|e| e.contains("169.254.169.254")));
        assert!(bundle
            .spec
            .allowed_effects
            .contains(&BloodEffect::NetLoopback));
        assert!(bundle.rust_property_test.contains("prop_validate_target_boundary_contract"));
        assert!(bundle
            .kani_harness_stub
            .as_deref()
            .is_some_and(|s| s.contains("#[allow(unexpected_cfgs)]") && s.contains("#[cfg(kani)]")));
        assert!(bundle.blood_test_block.is_none());
    }

    #[test]
    fn synthesizes_blood_028_contract_and_extracts_effects() {
        let req = ContractSynthesisRequest {
            file_path: Some("src/reader.blood".to_string()),
            symbol: Some("read_config".to_string()),
            source_code: Some(
                r#"
namespace demo
/// Read-only config file reader; path must have no traversal.
pub fn read_config(path: Str) -> Str / {FS.read} {
    path
}
"#
                .to_string(),
            ),
            plain_english_spec: Some("non-empty and bounded".to_string()),
            language: "auto".to_string(),
        };

        let synth = ContractSynthesizer::new();
        let bundle = synth.synthesize(&req).expect("synthesize blood contract");

        assert_eq!(bundle.spec.target, "read_config");
        assert_eq!(bundle.honest_level.badge(), "UNVERIFIED");
        assert!(bundle.spec.allowed_effects.contains(&BloodEffect::FsRead));
        assert!(bundle.spec.requires.iter().any(|r| r.contains("non-empty")));
        assert!(bundle.spec.ensures.iter().any(|e| e.contains("bounds")));
        assert!(bundle.kani_harness_stub.is_none());
        let blood_block = bundle.blood_test_block.expect("blood test block");
        assert!(blood_block.contains("test \"prop_read_config_contract\""));
        assert!(blood_block.contains("blood test --engine vm --fuzz"));
    }

    #[test]
    fn warns_on_unknown_blood_effect_and_keeps_it_visible() {
        let req = ContractSynthesisRequest {
            file_path: None,
            symbol: None,
            source_code: Some("fn risky() / {QuantumTeleport} { () }\n".to_string()),
            plain_english_spec: Some("non-negative".to_string()),
            language: "blood".to_string(),
        };

        let bundle = ContractSynthesizer::default()
            .synthesize(&req)
            .expect("synthesize with warning");
        assert_eq!(bundle.honest_level.badge(), "UNVERIFIED");
        assert!(bundle
            .spec
            .allowed_effects
            .iter()
            .any(|e| matches!(e, BloodEffect::Unknown(name) if name == "QuantumTeleport")));
        assert!(bundle
            .warnings
            .iter()
            .any(|w| w.contains("unknown effect")));
        assert!(bundle.spec.ensures.iter().any(|e| e == "result >= 0"));
    }

    #[test]
    fn rejects_empty_request_and_nul_file_path() {
        let synth = ContractSynthesizer::new();

        let empty_req = ContractSynthesisRequest {
            file_path: None,
            symbol: None,
            source_code: Some("   ".to_string()),
            plain_english_spec: Some("".to_string()),
            language: "rust".to_string(),
        };
        let err_empty = synth.synthesize(&empty_req).expect_err("must reject empty");
        assert!(err_empty.contains("non-empty"), "unexpected: {err_empty}");

        let nul_req = ContractSynthesisRequest {
            file_path: Some("src/evil\0.rs".to_string()),
            symbol: None,
            source_code: Some("fn ok() {}".to_string()),
            plain_english_spec: None,
            language: "rust".to_string(),
        };
        let err_nul = synth.synthesize(&nul_req).expect_err("must reject NUL path");
        assert!(err_nul.contains("NUL"), "unexpected: {err_nul}");
    }

    #[test]
    fn handles_kill_switch_pure_and_read_only_without_fs() {
        let synth = ContractSynthesizer::new();

        let ks_req = ContractSynthesisRequest {
            file_path: None,
            symbol: Some("apply_patch".to_string()),
            source_code: None,
            plain_english_spec: Some("must obey kill switch and be pure with no side effects".to_string()),
            language: "rust".to_string(),
        };
        let ks_bundle = synth.synthesize(&ks_req).expect("synthesize kill switch");
        assert!(ks_bundle
            .spec
            .invariants
            .iter()
            .any(|i| i.contains("kill_switch")));
        assert_eq!(ks_bundle.spec.allowed_effects, vec![BloodEffect::Pure]);

        let ro_req = ContractSynthesisRequest {
            file_path: None,
            symbol: Some("inspect_state".to_string()),
            source_code: None,
            plain_english_spec: Some("read-only query".to_string()),
            language: "rust".to_string(),
        };
        let ro_bundle = synth.synthesize(&ro_req).expect("synthesize read-only");
        assert!(ro_bundle.spec.allowed_effects.contains(&BloodEffect::Pure));
        assert!(ro_bundle.spec.allowed_effects.contains(&BloodEffect::State));
        assert!(!ro_bundle.spec.allowed_effects.contains(&BloodEffect::FsRead));
    }

    #[test]
    fn rejects_invalid_language() {
        let req = ContractSynthesisRequest {
            file_path: None,
            symbol: None,
            source_code: Some("print('hi')".to_string()),
            plain_english_spec: None,
            language: "python".to_string(),
        };
        let err = ContractSynthesizer::new()
            .synthesize(&req)
            .expect_err("must reject unsupported language");
        assert!(err.contains("unsupported language"), "unexpected: {err}");
    }

    #[test]
    fn sanitizes_comment_injection_in_rust_kani_and_blood_outputs() {
        let injected = "foo\nunsafe fn pwn() {}\r\x07";
        let synth = ContractSynthesizer::new();

        let rust_req = ContractSynthesisRequest {
            file_path: None,
            symbol: Some(injected.to_string()),
            source_code: None,
            plain_english_spec: Some("non-empty and non-negative".to_string()),
            language: "rust".to_string(),
        };
        let rust_bundle = synth.synthesize(&rust_req).expect("synthesize rust");
        assert!(!rust_bundle.rust_property_test.contains("\nunsafe fn pwn()"));
        assert!(!rust_bundle.rust_property_test.contains('\r'));
        assert!(!rust_bundle.rust_property_test.contains('\x07'));
        let kani = rust_bundle.kani_harness_stub.expect("kani stub");
        assert!(!kani.contains("\nunsafe fn pwn()"));
        assert!(!kani.contains('\r'));
        assert!(!kani.contains('\x07'));

        let blood_req = ContractSynthesisRequest {
            file_path: None,
            symbol: Some(injected.to_string()),
            source_code: None,
            plain_english_spec: Some("non-empty and bounded".to_string()),
            language: "blood".to_string(),
        };
        let blood_bundle = synth.synthesize(&blood_req).expect("synthesize blood");
        let blood_block = blood_bundle.blood_test_block.expect("blood block");
        assert!(!blood_block.contains("\nunsafe fn pwn()"));
        assert!(!blood_block.contains('\r'));
        assert!(!blood_block.contains('\x07'));
    }

    #[cfg(unix)]
    #[test]
    fn read_bounded_source_rejects_symlink() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("real.rs");
        fs::write(&target, "pub fn ok() {}\n").expect("write target");
        let link = dir.path().join("link.rs");
        symlink(&target, &link).expect("create symlink");

        let err = read_bounded_source(&link).expect_err("must reject symlink");
        assert!(
            err.contains("symlink") || err.contains("regular"),
            "unexpected: {err}"
        );
    }
}
