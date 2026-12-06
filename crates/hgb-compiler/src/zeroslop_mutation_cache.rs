//! # Zero-Slop Content-Addressable AST Mutation Vector Cache & Compiler Ingest Pipeline
//!
//! Deeply integrates `UnslopSanitizer`, `scripts/unslop_sanitize.py`, and a content-addressable
//! BLAKE3 + 128-D `LanceDbVectorEngine` AST vector store directly ahead of `hgb-compiler`
//! (`syn`, `CodebaseAstCrawler`, `AutonomousNeuralAstRewriter`):
//!
//! - **Stage 1 (Zero-Slop Pre-Compiler Interception)**:
//!   1. **Exact Content-Addressable Lookup**: Computes BLAKE3 on raw input and on fast lexically
//!      normalized code tokens (chatter/slop-comment/dead-noop stripped) to hit cached healed
//!      AST mutations in O(1) without invoking full `UnslopSanitizer` / `syn` / Python bridge.
//!   2. **128-D AST Vector Retrieval + Token-Level Structural Rewrite**: Computes a deterministic
//!      128-D `ponytail`-compatible BLAKE3 embedding over alpha-canonicalized + raw code tokens,
//!      queries `LanceDbVectorEngine` (`DistanceMetric::Cosine`, default threshold `>= 0.90`),
//!      aligns alpha slots (`$ID0..$IDn`) via LCS with strict type/declaration parity and
//!      injective identifier guards, splices renamed identifiers into exact byte spans, and
//!      validates the refactored AST with `syn` before compiler ingest.
//! - **Stage 2 (Fresh Sanitization & Continuous Learning)**:
//!   Falls back to `UnslopSanitizer` (or `PythonUnslopBridge` invoking `scripts/unslop_sanitize.py`
//!   when configured or for Python/non-Rust dialects), validates syntax, and persists newly
//!   healed `(slop_source -> healed_code)` mutations into `LanceDbVectorEngine` + crash-safe
//!   on-disk `manifest.json` / `mutations.jsonl`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use hgb_core::error::{HgbError, Result};
use hgb_storage::lancedb_vector_engine::{
    DistanceMetric, LanceDbVectorEngine, SearchQuery, VectorRecord,
};

use crate::unslop_sanitizer::{UnslopMode, UnslopReport, UnslopSanitizer};

pub const ZEROSLOP_VECTOR_DIM: usize = 128;
pub const ZEROSLOP_LANCE_PARTITION: &str = "zeroslop_mutations";
pub const DEFAULT_SIMILARITY_THRESHOLD: f32 = 0.90;

const JOURNAL_COMPACT_THRESHOLD: usize = 128;
const MANIFEST_SCHEMA_VERSION: u32 = 1;

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn mode_to_dialect_str(mode: UnslopMode) -> &'static str {
    match mode {
        UnslopMode::RustSource => "rust",
        UnslopMode::UnifiedDiff => "diff",
        UnslopMode::WitInterface => "wit",
        UnslopMode::ZigOrC => "zig",
        UnslopMode::AutoDetect => "auto",
    }
}

fn dialect_str_to_mode(dialect: &str) -> UnslopMode {
    match dialect {
        "rust" | "rs" => UnslopMode::RustSource,
        "diff" | "patch" | "udiff" => UnslopMode::UnifiedDiff,
        "wit" => UnslopMode::WitInterface,
        "zig" | "c" | "cpp" | "cc" => UnslopMode::ZigOrC,
        _ => UnslopMode::AutoDetect,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TokenKind {
    Ident,
    Number,
    StringLit,
    Punct,
}

#[derive(Debug, Clone)]
struct CodeToken {
    #[allow(dead_code)]
    kind: TokenKind,
    text: String,
    start: usize,
    end: usize,
    is_user_ident: bool,
}

fn is_rust_protected(tok: &str) -> bool {
    matches!(
        tok,
        "as" | "async"
            | "await"
            | "break"
            | "const"
            | "continue"
            | "crate"
            | "dyn"
            | "else"
            | "enum"
            | "extern"
            | "false"
            | "fn"
            | "for"
            | "if"
            | "impl"
            | "in"
            | "let"
            | "loop"
            | "match"
            | "mod"
            | "move"
            | "mut"
            | "pub"
            | "ref"
            | "return"
            | "self"
            | "Self"
            | "static"
            | "struct"
            | "super"
            | "trait"
            | "true"
            | "type"
            | "unsafe"
            | "use"
            | "where"
            | "while"
            | "yield"
            | "u8"
            | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "bool"
            | "char"
            | "str"
            | "String"
            | "Vec"
            | "Option"
            | "Result"
            | "Some"
            | "None"
            | "Ok"
            | "Err"
            | "Box"
            | "Arc"
            | "Rc"
            | "Mutex"
            | "RwLock"
            | "HashMap"
            | "HashSet"
            | "BTreeMap"
            | "BTreeSet"
            | "Cow"
            | "Path"
            | "PathBuf"
            | "Ordering"
            | "Default"
            | "Clone"
            | "Copy"
            | "Debug"
            | "Display"
            | "Send"
            | "Sync"
            | "From"
            | "Into"
            | "TryFrom"
            | "TryInto"
            | "AsRef"
            | "Iterator"
            | "std"
            | "core"
            | "alloc"
            | "sync"
            | "collections"
            | "new"
            | "with_capacity"
            | "extend_from_slice"
            | "push"
            | "pop"
            | "len"
            | "is_empty"
            | "capacity"
            | "clear"
            | "clone"
            | "into"
            | "to_string"
            | "to_owned"
            | "as_str"
            | "as_slice"
            | "as_bytes"
            | "lock"
            | "try_lock"
            | "read"
            | "write"
            | "unwrap"
            | "expect"
            | "unwrap_or"
            | "unwrap_or_default"
            | "unwrap_or_else"
            | "ok"
            | "err"
            | "map"
            | "and_then"
            | "or_else"
            | "filter"
            | "iter"
            | "into_iter"
            | "iter_mut"
            | "collect"
            | "enumerate"
            | "zip"
            | "sum"
            | "min"
            | "max"
            | "clamp"
            | "contains"
            | "get"
            | "insert"
            | "remove"
            | "entry"
            | "or_insert"
            | "or_insert_with"
            | "format"
            | "println"
            | "eprintln"
            | "assert"
            | "assert_eq"
            | "assert_ne"
            | "panic"
            | "unreachable"
            | "todo"
            | "inline"
            | "cfg"
            | "test"
            | "derive"
            | "allow"
    )
}

fn is_python_protected(tok: &str) -> bool {
    matches!(
        tok,
        "False"
            | "None"
            | "True"
            | "and"
            | "as"
            | "assert"
            | "async"
            | "await"
            | "break"
            | "class"
            | "continue"
            | "def"
            | "del"
            | "elif"
            | "else"
            | "except"
            | "finally"
            | "for"
            | "from"
            | "global"
            | "if"
            | "import"
            | "in"
            | "is"
            | "lambda"
            | "nonlocal"
            | "not"
            | "or"
            | "pass"
            | "raise"
            | "return"
            | "try"
            | "while"
            | "with"
            | "yield"
            | "int"
            | "float"
            | "str"
            | "bool"
            | "list"
            | "dict"
            | "set"
            | "tuple"
            | "bytes"
            | "len"
            | "range"
            | "enumerate"
            | "zip"
            | "map"
            | "filter"
            | "sum"
            | "min"
            | "max"
            | "abs"
            | "round"
            | "sorted"
            | "any"
            | "all"
            | "isinstance"
            | "hasattr"
            | "getattr"
            | "setattr"
            | "append"
            | "extend"
            | "join"
            | "split"
            | "strip"
            | "get"
            | "items"
            | "keys"
            | "values"
            | "update"
            | "copy"
            | "deepcopy"
            | "json"
            | "os"
            | "sys"
            | "re"
            | "self"
            | "cls"
            | "print"
    )
}

fn is_protected_token(tok: &str, dialect: &str) -> bool {
    if dialect == "python" {
        is_python_protected(tok)
    } else {
        is_rust_protected(tok) || is_python_protected(tok)
    }
}

fn is_type_sensitive_token(tok: &str) -> bool {
    matches!(
        tok,
        "u8" | "u16"
            | "u32"
            | "u64"
            | "u128"
            | "usize"
            | "i8"
            | "i16"
            | "i32"
            | "i64"
            | "i128"
            | "isize"
            | "f32"
            | "f64"
            | "bool"
            | "char"
            | "str"
            | "String"
            | "Vec"
            | "Option"
            | "Result"
            | "Mutex"
            | "RwLock"
            | "Arc"
            | "Rc"
            | "Box"
            | "HashMap"
            | "HashSet"
            | "async"
            | "unsafe"
    )
}

const MULTI_OPS: &[&str] = &[
    "::", "->", "=>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "<<",
    ">>", "..=", "..", "#![", "#[",
];

fn tokenize_code_spans(code: &str, dialect: &str) -> Vec<CodeToken> {
    let bytes = code.as_bytes();
    let n = bytes.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;

    while i < n {
        let b = bytes[i];
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // Rust raw string r#"..."# / r"..."
        if b == b'r' && i + 1 < n && (bytes[i + 1] == b'"' || bytes[i + 1] == b'#') && dialect != "python" {
            let mut hashes = 0usize;
            let mut k = i + 1;
            while k < n && bytes[k] == b'#' {
                hashes += 1;
                k += 1;
            }
            if k < n && bytes[k] == b'"' {
                k += 1;
                let close_seq = format!("\"{}", "#".repeat(hashes));
                let end = match code[k..].find(&close_seq) {
                    Some(rel) => k + rel + close_seq.len(),
                    None => n,
                };
                tokens.push(CodeToken {
                    kind: TokenKind::StringLit,
                    text: code[i..end].to_string(),
                    start: i,
                    end,
                    is_user_ident: false,
                });
                i = end;
                continue;
            }
        }

        // String / char literals and Rust lifetimes
        if b == b'"' || b == b'\'' {
            if b == b'\''
                && dialect != "python"
                && i + 1 < n
                && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_')
            {
                let is_char_lit = i + 2 < n && bytes[i + 2] == b'\'';
                if !is_char_lit {
                    let mut j = i + 1;
                    while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                        j += 1;
                    }
                    tokens.push(CodeToken {
                        kind: TokenKind::Ident,
                        text: code[i..j].to_string(),
                        start: i,
                        end: j,
                        is_user_ident: false,
                    });
                    i = j;
                    continue;
                }
            }
            let quote = b;
            let mut j = i + 1;
            let mut escaped = false;
            while j < n {
                let c = bytes[j];
                if escaped {
                    escaped = false;
                } else if c == b'\\' {
                    escaped = true;
                } else if c == quote {
                    j += 1;
                    break;
                }
                j += 1;
            }
            tokens.push(CodeToken {
                kind: TokenKind::StringLit,
                text: code[i..j].to_string(),
                start: i,
                end: j,
                is_user_ident: false,
            });
            i = j;
            continue;
        }

        // Identifiers / keywords
        if b.is_ascii_alphabetic() || b == b'_' {
            let mut j = i + 1;
            while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            let word = &code[i..j];
            let is_user = !is_protected_token(word, dialect) && !word.starts_with("$ID");
            tokens.push(CodeToken {
                kind: TokenKind::Ident,
                text: word.to_string(),
                start: i,
                end: j,
                is_user_ident: is_user,
            });
            i = j;
            continue;
        }

        // Numbers
        if b.is_ascii_digit() {
            let mut j = i + 1;
            while j < n && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'.') {
                if bytes[j] == b'.' && j + 1 < n && bytes[j + 1] == b'.' {
                    break;
                }
                j += 1;
            }
            tokens.push(CodeToken {
                kind: TokenKind::Number,
                text: code[i..j].to_string(),
                start: i,
                end: j,
                is_user_ident: false,
            });
            i = j;
            continue;
        }

        // Multi-character operators
        if let Some(&op) = MULTI_OPS.iter().find(|&&op| code[i..].starts_with(op)) {
            let end = i + op.len();
            tokens.push(CodeToken {
                kind: TokenKind::Punct,
                text: op.to_string(),
                start: i,
                end,
                is_user_ident: false,
            });
            i = end;
            continue;
        }

        // Single ASCII or UTF-8 char
        let ch = code[i..].chars().next().expect("valid char boundary");
        let end = i + ch.len_utf8();
        if ch.is_whitespace() {
            i = end;
            continue;
        }
        tokens.push(CodeToken {
            kind: TokenKind::Punct,
            text: code[i..end].to_string(),
            start: i,
            end,
            is_user_ident: false,
        });
        i = end;
    }

    tokens
}

fn strip_dead_noops_for_norm(tokens: Vec<CodeToken>) -> Vec<CodeToken> {
    let mut out = Vec::with_capacity(tokens.len());
    let n = tokens.len();
    let mut i = 0usize;
    while i < n {
        if i + 5 < n
            && tokens[i].text == "let"
            && tokens[i + 1].text == "_"
            && tokens[i + 2].text == "="
            && tokens[i + 3].text == "("
            && tokens[i + 4].text == ")"
            && tokens[i + 5].text == ";"
        {
            i += 6;
            continue;
        }
        if i + 2 < n
            && tokens[i].text == "("
            && tokens[i + 1].text == ")"
            && tokens[i + 2].text == ";"
            && out
                .last()
                .is_none_or(|prev: &CodeToken| matches!(prev.text.as_str(), "{" | "}" | ";"))
        {
            i += 3;
            continue;
        }
        out.push(tokens[i].clone());
        i += 1;
    }
    out
}

fn looks_like_preamble_line(trimmed: &str) -> bool {
    let low = trimmed.to_ascii_lowercase();
    low.starts_with("sure")
        || low.starts_with("certainly")
        || low.starts_with("of course")
        || low.starts_with("absolutely")
        || low.starts_with("here's ")
        || low.starts_with("here is ")
        || low.starts_with("below is ")
        || low.starts_with("as an ai")
        || low.starts_with("i've ")
        || low.starts_with("i have ")
}

fn looks_like_postscript_line(trimmed: &str) -> bool {
    let low = trimmed.to_ascii_lowercase();
    low.starts_with("let me know")
        || low.starts_with("hope this helps")
        || low.starts_with("hopefully this")
        || low.starts_with("feel free to")
        || low.starts_with("cheers")
        || low.starts_with("best regards")
        || low.starts_with("explanation:")
        || low.starts_with("summary of changes:")
        || low.starts_with("key changes:")
        || low.starts_with("### explanation")
}

fn looks_like_python_source(text: &str) -> bool {
    text.lines().any(|l| {
        let t = l.trim_start();
        (t.starts_with("def ") && t.contains(':'))
            || t.starts_with("import ")
            || (t.starts_with("from ") && t.contains(" import "))
            || (t.starts_with("class ") && t.ends_with(':'))
    }) && !text.contains("fn ")
        && !text.contains("pub fn ")
}

/// Fast lexical Stage A+B preprocessing without running `syn::parse_file` or Stage C AST transforms.
fn fast_strip_chatter_and_comments(raw: &str, hint: UnslopMode) -> (String, UnslopMode, &'static str) {
    let normalized = raw.replace("\r\n", "\n").replace('\r', "\n");
    let lines: Vec<&str> = normalized.lines().collect();

    // Extract primary fenced block if markdown fences exist outside raw Rust strings
    let mut working = normalized.clone();
    let mut fence_lang: Option<String> = None;
    let first_non_empty = lines.iter().find(|l| !l.trim().is_empty()).map(|l| l.trim()).unwrap_or("");
    let starts_like_clean_rust = matches!(hint, UnslopMode::RustSource | UnslopMode::AutoDetect)
        && (first_non_empty.starts_with("use ")
            || first_non_empty.starts_with("pub ")
            || first_non_empty.starts_with("fn ")
            || first_non_empty.starts_with("//!")
            || first_non_empty.starts_with("#["));

    if !starts_like_clean_rust || normalized.contains("```") {
        let mut best_block: Option<(String, String)> = None;
        let mut i = 0usize;
        while i < lines.len() {
            let t = lines[i].trim();
            if let Some(rest) = t.strip_prefix("```") {
                let lang = rest.trim().to_ascii_lowercase();
                let mut body = Vec::new();
                let mut j = i + 1;
                let mut closed = false;
                while j < lines.len() {
                    let tj = lines[j].trim();
                    if tj.starts_with("```") && tj.chars().all(|c| c == '`') {
                        closed = true;
                        break;
                    }
                    body.push(lines[j]);
                    j += 1;
                }
                let body_str = body.join("\n");
                let take = match &best_block {
                    None => true,
                    Some((prev_lang, prev_body)) => {
                        let prev_code = matches!(prev_lang.as_str(), "rust" | "rs" | "python" | "py" | "diff" | "wit" | "zig");
                        let cur_code = matches!(lang.as_str(), "rust" | "rs" | "python" | "py" | "diff" | "wit" | "zig");
                        (cur_code && !prev_code) || (cur_code == prev_code && body_str.len() > prev_body.len())
                    }
                };
                if take && !body_str.trim().is_empty() {
                    best_block = Some((lang, body_str));
                }
                i = if closed { j + 1 } else { lines.len() };
            } else {
                i += 1;
            }
        }
        if let Some((lang, body)) = best_block {
            if !lang.is_empty() {
                fence_lang = Some(lang);
            }
            working = body;
        }
    }

    let mut work_lines: Vec<&str> = working.lines().collect();
    while let Some(&first) = work_lines.first() {
        let t = first.trim();
        if t.is_empty() || looks_like_preamble_line(t) {
            work_lines.remove(0);
        } else {
            break;
        }
    }
    while let Some(&last) = work_lines.last() {
        let t = last.trim();
        if t.is_empty() || looks_like_postscript_line(t) {
            work_lines.pop();
        } else {
            break;
        }
    }

    let body = work_lines.join("\n");
    let (eff_mode, dialect): (UnslopMode, &'static str) = if hint != UnslopMode::AutoDetect {
        (hint, mode_to_dialect_str(hint))
    } else if let Some(ref lang) = fence_lang {
        match lang.as_str() {
            "python" | "py" => (UnslopMode::AutoDetect, "python"),
            "diff" | "patch" | "udiff" => (UnslopMode::UnifiedDiff, "diff"),
            "wit" => (UnslopMode::WitInterface, "wit"),
            "zig" | "c" | "cpp" | "cc" => (UnslopMode::ZigOrC, "zig"),
            "rust" | "rs" => (UnslopMode::RustSource, "rust"),
            _ if looks_like_python_source(&body) => (UnslopMode::AutoDetect, "python"),
            _ => (UnslopMode::RustSource, "rust"),
        }
    } else if body.contains("@@ -") || (body.contains("--- ") && body.contains("+++ ")) {
        (UnslopMode::UnifiedDiff, "diff")
    } else if body.contains("package ") && (body.contains("interface ") || body.contains("world ")) && !body.contains("fn ") {
        (UnslopMode::WitInterface, "wit")
    } else if looks_like_python_source(&body) {
        (UnslopMode::AutoDetect, "python")
    } else {
        (UnslopMode::RustSource, "rust")
    };

    // Strip standalone/inline comments outside SAFETY:/doc attributes
    let allow_hash = dialect == "python";
    let mut cleaned_lines = Vec::with_capacity(work_lines.len());
    for raw_line in &work_lines {
        let t = raw_line.trim();
        if t.starts_with("//") {
            if t.starts_with("//!") || t.starts_with("///") || t.to_ascii_lowercase().contains("safety") {
                cleaned_lines.push(raw_line.trim_end().to_string());
            }
            continue;
        }
        if allow_hash && t.starts_with('#') && !t.starts_with("#!") {
            continue;
        }
        // Strip inline `//` outside strings for token normalization
        if let Some(pos) = find_inline_comment_bytes(raw_line, allow_hash) {
            let comment = raw_line[pos..].trim();
            if !comment.to_ascii_lowercase().contains("safety") {
                let code_part = raw_line[..pos].trim_end();
                if !code_part.is_empty() {
                    cleaned_lines.push(code_part.to_string());
                }
                continue;
            }
        }
        cleaned_lines.push(raw_line.trim_end().to_string());
    }

    (cleaned_lines.join("\n"), eff_mode, dialect)
}

fn find_inline_comment_bytes(line: &str, allow_hash: bool) -> Option<usize> {
    let b = line.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    let mut quote = b'"';
    let mut escaped = false;
    while i < b.len() {
        let ch = b[i];
        if in_str {
            if escaped {
                escaped = false;
            } else if ch == b'\\' {
                escaped = true;
            } else if ch == quote {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == b'"' || (allow_hash && ch == b'\'') {
            in_str = true;
            quote = ch;
            i += 1;
            continue;
        }
        if ch == b'/' && i + 1 < b.len() && b[i + 1] == b'/' {
            return Some(i);
        }
        if allow_hash && ch == b'#' {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn build_alpha_representation(tokens: &[CodeToken]) -> (Vec<String>, Vec<String>, HashMap<String, String>, Vec<String>) {
    let mut canonical = Vec::with_capacity(tokens.len());
    let mut alpha = Vec::with_capacity(tokens.len());
    let mut ident_to_slot: HashMap<String, String> = HashMap::new();
    let mut slot_names = Vec::new();

    for t in tokens {
        canonical.push(t.text.clone());
        if t.is_user_ident && t.text != "_" {
            let slot = if let Some(existing) = ident_to_slot.get(&t.text) {
                existing.clone()
            } else {
                let s = format!("$ID{}", slot_names.len());
                ident_to_slot.insert(t.text.clone(), s.clone());
                slot_names.push(s.clone());
                s
            };
            alpha.push(slot);
        } else {
            alpha.push(t.text.clone());
        }
    }

    (canonical, alpha, ident_to_slot, slot_names)
}

fn compute_ast_signature(tokens: &[CodeToken], alpha_tokens: &[String], dialect: &str) -> String {
    let fn_kw = if dialect == "python" { "def" } else { "fn" };
    let mut fn_name = "anon";
    let mut arity = 0usize;
    for (idx, tok) in alpha_tokens.iter().enumerate() {
        if tok == fn_kw && idx + 1 < alpha_tokens.len() {
            fn_name = alpha_tokens[idx + 1].as_str();
            if idx + 2 < alpha_tokens.len() && alpha_tokens[idx + 2] == "(" {
                let mut depth = 1usize;
                let mut j = idx + 3;
                let mut param_commas = 0usize;
                let mut has_param = false;
                while j < alpha_tokens.len() && depth > 0 {
                    match alpha_tokens[j].as_str() {
                        "(" => depth += 1,
                        ")" => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        "," if depth == 1 => param_commas += 1,
                        _ if depth == 1 => has_param = true,
                        _ => {}
                    }
                    j += 1;
                }
                arity = if has_param { param_commas + 1 } else { 0 };
            }
            break;
        }
    }
    let loops = tokens
        .iter()
        .filter(|t| matches!(t.text.as_str(), "for" | "while" | "loop"))
        .count();
    let branches = tokens
        .iter()
        .filter(|t| matches!(t.text.as_str(), "if" | "match" | "elif"))
        .count();
    format!(
        "{}:{}({}):arity={}:loops={}:branches={}:toks={}",
        dialect,
        fn_kw,
        fn_name,
        arity,
        loops,
        branches,
        tokens.len()
    )
}

fn compute_ponytail_token_embedding(tokens: &[String], dim: usize) -> Vec<f32> {
    if dim == 0 {
        return Vec::new();
    }
    let mut vec = vec![0.0f32; dim];
    if tokens.is_empty() {
        return vec;
    }

    let lowered: Vec<String> = tokens
        .iter()
        .filter(|t| !t.is_empty())
        .map(|t| t.to_ascii_lowercase())
        .collect();

    for (pos, tok) in lowered.iter().enumerate() {
        let mut h = blake3::Hasher::new();
        h.update(b"tok:");
        h.update(tok.as_bytes());
        let bytes = *h.finalize().as_bytes();
        let pos_decay = 1.0f32 / (1.0f32 + (pos as f32) * 0.005);

        for d in 0..dim {
            let b = bytes[d % bytes.len()] as f32;
            let sign = if (bytes[(d + 7) % bytes.len()] & 1) == 0 {
                1.0
            } else {
                -1.0
            };
            vec[d] += (b / 255.0) * sign * pos_decay;
        }

        if pos + 1 < lowered.len() {
            let mut bi = blake3::Hasher::new();
            bi.update(tok.as_bytes());
            bi.update(b"__");
            bi.update(lowered[pos + 1].as_bytes());
            let bh = *bi.finalize().as_bytes();
            let idx = (u32::from_le_bytes([bh[0], bh[1], bh[2], bh[3]]) as usize) % dim;
            let sign = if (bh[4] & 1) == 0 { 1.0 } else { -1.0 };
            vec[idx] += sign * 0.65;
        }
    }

    let norm_sq: f32 = vec.iter().map(|v| v * v).sum();
    if norm_sq > 1e-9 {
        let inv = 1.0f32 / norm_sq.sqrt();
        for v in &mut vec {
            *v *= inv;
        }
    }
    vec
}

/// Generates a deterministic 128-D `ponytail`-compatible AST/token embedding vector
/// combining alpha-normalized structural tokens and raw tokens.
pub fn compute_zeroslop_ast_vector(
    alpha_tokens: &[String],
    canonical_tokens: &[String],
    dim: usize,
) -> Vec<f32> {
    let v_alpha = compute_ponytail_token_embedding(alpha_tokens, dim);
    let v_raw = compute_ponytail_token_embedding(canonical_tokens, dim);
    let mut combined: Vec<f32> = v_alpha
        .iter()
        .zip(v_raw.iter())
        .map(|(a, r)| a + 0.25 * r)
        .collect();
    let norm_sq: f32 = combined.iter().map(|v| v * v).sum();
    if norm_sq > 1e-9 {
        let inv = 1.0f32 / norm_sq.sqrt();
        for v in &mut combined {
            *v *= inv;
        }
    }
    combined
}

fn lcs_aligned_pairs(seq_a: &[String], seq_b: &[String]) -> Vec<(usize, usize)> {
    let m = seq_a.len();
    let n = seq_b.len();
    if m == 0 || n == 0 {
        return Vec::new();
    }
    if m.saturating_mul(n) > 250_000 {
        let mut pairs = Vec::new();
        let mut j = 0usize;
        for (i, tok) in seq_a.iter().enumerate() {
            let end = (j + 16).min(n);
            for k in j..end {
                if &seq_b[k] == tok {
                    pairs.push((i, k));
                    j = k + 1;
                    break;
                }
            }
        }
        return pairs;
    }

    let width = n + 1;
    let mut dp = vec![0u32; (m + 1) * width];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            let val = if seq_a[i] == seq_b[j] {
                1 + dp[(i + 1) * width + (j + 1)]
            } else {
                dp[(i + 1) * width + j].max(dp[i * width + (j + 1)])
            };
            dp[i * width + j] = val;
        }
    }

    let mut pairs = Vec::new();
    let mut i = 0usize;
    let mut j = 0usize;
    while i < m && j < n {
        if seq_a[i] == seq_b[j] {
            pairs.push((i, j));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * width + j] >= dp[i * width + (j + 1)] {
            i += 1;
        } else {
            j += 1;
        }
    }
    pairs
}

fn validate_syntax_for_dialect(code: &str, dialect: &str, mode: UnslopMode) -> bool {
    if code.trim().is_empty() {
        return false;
    }
    match dialect {
        "rust" => syn::parse_file(code).is_ok() || syn::parse_str::<syn::ItemFn>(code).is_ok(),
        "python" => code.lines().any(|l| {
            let t = l.trim();
            t.starts_with("def ") || t.starts_with("class ") || t.starts_with("import ") || t.starts_with("return ")
        }),
        "diff" => code.contains("@@ -") && code.contains("--- ") && code.contains("+++ "),
        "wit" => {
            UnslopSanitizer::with_mode(UnslopMode::WitInterface)
                .sanitize(code)
                .ast_syntax_valid
        }
        _ => {
            if mode == UnslopMode::RustSource {
                syn::parse_file(code).is_ok() || syn::parse_str::<syn::ItemFn>(code).is_ok()
            } else {
                !code.trim().is_empty()
            }
        }
    }
}

fn apply_token_level_structural_rewrite(
    record: &ZeroSlopMutationRecord,
    incoming_tokens: &[CodeToken],
    incoming_alpha: &[String],
    effective_dialect: &str,
    effective_mode: UnslopMode,
) -> Option<String> {
    if record.alpha_tokens.is_empty() || incoming_alpha.is_empty() {
        return None;
    }

    let incoming_norm_stream = incoming_tokens
        .iter()
        .map(|t| t.text.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let incoming_norm_hash = blake3::hash(incoming_norm_stream.as_bytes())
        .to_hex()
        .to_string();
    if incoming_norm_hash == record.healed_blake3 {
        return Some(record.sanitized_or_healed_code.clone());
    }

    let mut slop_types: Vec<&str> = record
        .alpha_tokens
        .iter()
        .map(|s| s.as_str())
        .filter(|s| is_type_sensitive_token(s))
        .collect();
    let mut inc_types: Vec<&str> = incoming_alpha
        .iter()
        .map(|s| s.as_str())
        .filter(|s| is_type_sensitive_token(s))
        .collect();
    slop_types.sort_unstable();
    inc_types.sort_unstable();
    if slop_types != inc_types {
        return None;
    }

    for kw in ["fn", "def", "use", "import", "from"] {
        let c1 = record.alpha_tokens.iter().filter(|t| t.as_str() == kw).count();
        let c2 = incoming_alpha.iter().filter(|t| t.as_str() == kw).count();
        if c1 != c2 {
            return None;
        }
    }

    let pairs = lcs_aligned_pairs(&record.alpha_tokens, incoming_alpha);
    let overlap_ratio =
        (2.0 * pairs.len() as f64) / (record.alpha_tokens.len() + incoming_alpha.len()) as f64;
    if overlap_ratio < 0.70 {
        return None;
    }

    let mut slot_votes: HashMap<&str, BTreeMap<&str, usize>> = HashMap::new();
    for &(idx_a, idx_b) in &pairs {
        let alpha_tok = record.alpha_tokens[idx_a].as_str();
        if alpha_tok.starts_with("$ID") {
            let inc_tok = &incoming_tokens[idx_b];
            if inc_tok.is_user_ident {
                let votes = slot_votes.entry(alpha_tok).or_default();
                *votes.entry(inc_tok.text.as_str()).or_insert(0) += 1;
            }
        }
    }

    let mut slot_map: HashMap<&str, &str> = HashMap::new();
    for (slot, votes) in slot_votes {
        if let Some((&best_ident, _)) = votes
            .iter()
            .max_by(|a, b| a.1.cmp(b.1).then_with(|| a.0.cmp(b.0)))
        {
            slot_map.insert(slot, best_ident);
        }
    }

    let (slop_clean, _, slop_dialect) =
        fast_strip_chatter_and_comments(&record.slop_raw_pattern, record.dialect);
    let slop_tokens = strip_dead_noops_for_norm(tokenize_code_spans(&slop_clean, slop_dialect));
    let (_, _, slop_ident_to_slot, _) = build_alpha_representation(&slop_tokens);

    let healed_tokens = tokenize_code_spans(&record.sanitized_or_healed_code, &record.dialect_label);
    let mut replacements: Vec<(usize, usize, &str)> = Vec::new();
    let mut used_slots: HashMap<&str, &str> = HashMap::new();

    for h_tok in &healed_tokens {
        if h_tok.is_user_ident {
            if let Some(slot) = slop_ident_to_slot.get(&h_tok.text) {
                let mapped = *slot_map.get(slot.as_str())?;
                used_slots.insert(slot.as_str(), mapped);
                replacements.push((h_tok.start, h_tok.end, mapped));
            }
        }
    }

    let unique_mapped: HashSet<&str> = used_slots.values().copied().collect();
    if unique_mapped.len() != used_slots.len() {
        return None;
    }

    let rewritten = if replacements.is_empty() {
        record.sanitized_or_healed_code.clone()
    } else {
        let base = &record.sanitized_or_healed_code;
        let mut out = String::with_capacity(base.len() + 32);
        let mut cursor = 0usize;
        for (start, end, repl) in replacements {
            out.push_str(&base[cursor..start]);
            out.push_str(repl);
            cursor = end;
        }
        out.push_str(&base[cursor..]);
        out
    };

    if !validate_syntax_for_dialect(&rewritten, effective_dialect, effective_mode) {
        return None;
    }
    Some(rewritten)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ZeroSlopMutationRecord {
    pub blake3_hash: String,
    pub raw_blake3: String,
    pub healed_blake3: String,
    pub dialect: UnslopMode,
    pub dialect_label: String,
    pub slop_raw_pattern: String,
    pub sanitized_or_healed_code: String,
    pub ast_signature: String,
    pub canonical_tokens: Vec<String>,
    pub alpha_tokens: Vec<String>,
    pub slot_names: Vec<String>,
    pub is_semantic_heal: bool,
    pub hit_count: u64,
    pub tokens_saved_per_hit: usize,
    pub created_at_ms: u64,
    pub last_hit_at_ms: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ZeroSlopCacheTelemetry {
    pub exact_cache_hits: u64,
    pub vector_cache_hits: u64,
    pub fresh_sanitizations: u64,
    pub tokens_saved_total: u64,
    pub estimated_compile_ms_saved: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ZeroSlopCacheHitKind {
    ExactContentAddressable,
    VectorSimilarityRefactor,
    FreshSanitization,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroSlopIngestResult {
    pub healed_code: String,
    pub hit_kind: ZeroSlopCacheHitKind,
    pub cache_hit: bool,
    pub semantic_mutation: bool,
    pub matched_blake3_hash: String,
    pub similarity_score: f32,
    pub applied_hit_count: u64,
    pub ast_signature: String,
    pub ast_syntax_valid: bool,
    pub detected_mode: UnslopMode,
    pub detected_dialect: String,
    pub tokens_saved: usize,
    pub estimated_compile_ms_saved: f64,
    pub python_bridge_used: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ZeroSlopManifest {
    schema_version: u32,
    similarity_threshold: f32,
    telemetry: ZeroSlopCacheTelemetry,
    records: Vec<ZeroSlopMutationRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum CacheJournalEvent {
    Upsert(ZeroSlopMutationRecord),
    Hit {
        blake3_hash: String,
        hit_kind: ZeroSlopCacheHitKind,
        tokens_saved: usize,
        compile_ms_saved: f64,
        timestamp_ms: u64,
    },
    Fresh {
        tokens_saved: usize,
        compile_ms_saved: f64,
    },
}

struct CacheInner {
    records_by_blake3: HashMap<String, ZeroSlopMutationRecord>,
    raw_to_blake3: HashMap<String, String>,
    telemetry: ZeroSlopCacheTelemetry,
    journal_lines_since_compact: usize,
}

/// Persistent Zero-Slop AST Mutation Vector Store backed by `LanceDbVectorEngine`
/// (`memmap2` + SIMD cosine search) plus crash-safe atomic `manifest.json` + `mutations.jsonl`.
#[derive(Clone)]
pub struct ZeroSlopMutationCache {
    cache_dir: PathBuf,
    manifest_path: PathBuf,
    journal_path: PathBuf,
    lance: LanceDbVectorEngine,
    similarity_threshold: f32,
    inner: Arc<RwLock<CacheInner>>,
}

impl std::fmt::Debug for ZeroSlopMutationCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeroSlopMutationCache")
            .field("cache_dir", &self.cache_dir)
            .field("similarity_threshold", &self.similarity_threshold)
            .field("entries", &self.len())
            .finish_non_exhaustive()
    }
}

impl ZeroSlopMutationCache {
    /// Opens or creates a persistent `ZeroSlopMutationCache` inside `cache_dir`.
    pub fn open_or_create(cache_dir: impl AsRef<Path>) -> Result<Self> {
        let dir = cache_dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;

        let lance_dir = dir.join("lance");
        let lance = LanceDbVectorEngine::open_or_create(
            &lance_dir,
            ZEROSLOP_VECTOR_DIM,
            DistanceMetric::Cosine,
        )?;

        let manifest_path = dir.join("manifest.json");
        let journal_path = dir.join("mutations.jsonl");

        let mut records_by_blake3: HashMap<String, ZeroSlopMutationRecord> = HashMap::new();
        let mut raw_to_blake3: HashMap<String, String> = HashMap::new();
        let mut telemetry = ZeroSlopCacheTelemetry::default();
        let mut threshold = DEFAULT_SIMILARITY_THRESHOLD;

        if manifest_path.exists() {
            let bytes = fs::read(&manifest_path)?;
            if !bytes.is_empty() {
                let manifest: ZeroSlopManifest = serde_json::from_slice(&bytes)
                    .map_err(|e| HgbError::Serialization(e.to_string()))?;
                threshold = manifest.similarity_threshold;
                telemetry = manifest.telemetry;
                for rec in manifest.records {
                    raw_to_blake3.insert(rec.raw_blake3.clone(), rec.blake3_hash.clone());
                    records_by_blake3.insert(rec.blake3_hash.clone(), rec);
                }
            }
        }

        if journal_path.exists() {
            let file = fs::File::open(&journal_path)?;
            let reader = BufReader::new(file);
            for line_res in reader.lines() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(event) = serde_json::from_str::<CacheJournalEvent>(trimmed) {
                    match event {
                        CacheJournalEvent::Upsert(mut rec) => {
                            if let Some(existing) = records_by_blake3.get(&rec.blake3_hash) {
                                rec.hit_count = rec.hit_count.max(existing.hit_count);
                                rec.last_hit_at_ms = rec.last_hit_at_ms.max(existing.last_hit_at_ms);
                            }
                            raw_to_blake3.insert(rec.raw_blake3.clone(), rec.blake3_hash.clone());
                            records_by_blake3.insert(rec.blake3_hash.clone(), rec);
                        }
                        CacheJournalEvent::Hit {
                            blake3_hash,
                            hit_kind,
                            tokens_saved,
                            compile_ms_saved,
                            timestamp_ms,
                        } => {
                            if let Some(rec) = records_by_blake3.get_mut(&blake3_hash) {
                                rec.hit_count += 1;
                                rec.last_hit_at_ms = timestamp_ms;
                            }
                            match hit_kind {
                                ZeroSlopCacheHitKind::ExactContentAddressable => {
                                    telemetry.exact_cache_hits += 1;
                                }
                                ZeroSlopCacheHitKind::VectorSimilarityRefactor => {
                                    telemetry.vector_cache_hits += 1;
                                }
                                ZeroSlopCacheHitKind::FreshSanitization => {}
                            }
                            telemetry.tokens_saved_total += tokens_saved as u64;
                            telemetry.estimated_compile_ms_saved += compile_ms_saved;
                        }
                        CacheJournalEvent::Fresh {
                            tokens_saved,
                            compile_ms_saved,
                        } => {
                            telemetry.fresh_sanitizations += 1;
                            telemetry.tokens_saved_total += tokens_saved as u64;
                            telemetry.estimated_compile_ms_saved += compile_ms_saved;
                        }
                    }
                }
            }
        }

        // Reconcile any records not yet indexed in LanceDbVectorEngine (crash recovery)
        let mut missing_vec_records = Vec::new();
        for rec in records_by_blake3.values() {
            if lance.get(&rec.blake3_hash)?.is_none() {
                let vec = compute_zeroslop_ast_vector(
                    &rec.alpha_tokens,
                    &rec.canonical_tokens,
                    ZEROSLOP_VECTOR_DIM,
                );
                let meta = serde_json::json!({
                    "blake3_hash": rec.blake3_hash,
                    "dialect_label": rec.dialect_label,
                    "ast_signature": rec.ast_signature,
                });
                missing_vec_records.push(
                    VectorRecord::new(rec.blake3_hash.clone(), vec)
                        .with_partition(ZEROSLOP_LANCE_PARTITION)
                        .with_text(rec.canonical_tokens.join(" "))
                        .with_metadata(meta),
                );
            }
        }
        if !missing_vec_records.is_empty() {
            lance.upsert(missing_vec_records)?;
        }

        Ok(Self {
            cache_dir: dir,
            manifest_path,
            journal_path,
            lance,
            similarity_threshold: threshold,
            inner: Arc::new(RwLock::new(CacheInner {
                records_by_blake3,
                raw_to_blake3,
                telemetry,
                journal_lines_since_compact: 0,
            })),
        })
    }

    pub fn with_similarity_threshold(mut self, threshold: f32) -> Self {
        self.similarity_threshold = threshold.clamp(0.0, 1.0);
        self
    }

    pub fn similarity_threshold(&self) -> f32 {
        self.similarity_threshold
    }

    pub fn cache_dir(&self) -> &Path {
        &self.cache_dir
    }

    pub fn len(&self) -> usize {
        self.inner
            .read()
            .map(|g| g.records_by_blake3.len())
            .unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn lance_count(&self) -> usize {
        self.lance.count()
    }

    pub fn telemetry(&self) -> ZeroSlopCacheTelemetry {
        self.inner
            .read()
            .map(|g| g.telemetry.clone())
            .unwrap_or_default()
    }

    pub fn get_record(&self, blake3_hash: &str) -> Option<ZeroSlopMutationRecord> {
        self.inner
            .read()
            .ok()
            .and_then(|g| g.records_by_blake3.get(blake3_hash).cloned())
    }

    fn append_journal_and_maybe_compact(
        &self,
        inner: &mut CacheInner,
        event: &CacheJournalEvent,
    ) -> Result<()> {
        let line = serde_json::to_string(event)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.journal_path)?;
        writeln!(f, "{}", line)?;
        f.flush()?;
        inner.journal_lines_since_compact += 1;

        if inner.journal_lines_since_compact >= JOURNAL_COMPACT_THRESHOLD {
            self.write_manifest_and_truncate_journal(inner)?;
        }
        Ok(())
    }

    fn write_manifest_and_truncate_journal(&self, inner: &mut CacheInner) -> Result<()> {
        let mut records: Vec<ZeroSlopMutationRecord> =
            inner.records_by_blake3.values().cloned().collect();
        records.sort_by(|a, b| a.blake3_hash.cmp(&b.blake3_hash));

        let manifest = ZeroSlopManifest {
            schema_version: MANIFEST_SCHEMA_VERSION,
            similarity_threshold: self.similarity_threshold,
            telemetry: inner.telemetry.clone(),
            records,
        };
        let bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| HgbError::Serialization(e.to_string()))?;

        let tmp_path = self.cache_dir.join("manifest.json.tmp");
        fs::write(&tmp_path, &bytes)?;
        fs::rename(&tmp_path, &self.manifest_path)?;

        if self.journal_path.exists() {
            fs::write(&self.journal_path, b"")?;
        }
        inner.journal_lines_since_compact = 0;
        Ok(())
    }

    /// Atomically flushes and compacts the persistent manifest and journal to disk.
    pub fn flush(&self) -> Result<()> {
        let mut inner = self
            .inner
            .write()
            .map_err(|_| HgbError::Execution("ZeroSlopMutationCache lock poisoned".to_string()))?;
        self.write_manifest_and_truncate_journal(&mut inner)
    }

    fn compute_features(
        raw_input: &str,
        mode_hint: UnslopMode,
        explicit_dialect: Option<&str>,
    ) -> (
        String,
        String,
        UnslopMode,
        &'static str,
        Vec<CodeToken>,
        Vec<String>,
        Vec<String>,
        Vec<String>,
        Vec<f32>,
        String,
    ) {
        let raw_blake3 = blake3::hash(raw_input.trim().as_bytes())
            .to_hex()
            .to_string();
        let (clean_code, eff_mode, inferred_dialect) =
            fast_strip_chatter_and_comments(raw_input, mode_hint);
        let dialect_label: &'static str = match explicit_dialect {
            Some("python") => "python",
            Some("rust") => "rust",
            Some("diff") => "diff",
            Some("wit") => "wit",
            Some("zig") => "zig",
            _ => inferred_dialect,
        };
        let norm_tokens =
            strip_dead_noops_for_norm(tokenize_code_spans(&clean_code, dialect_label));
        let (canonical_tokens, alpha_tokens, _, slot_names) =
            build_alpha_representation(&norm_tokens);
        let norm_stream = if canonical_tokens.is_empty() {
            clean_code.trim().to_string()
        } else {
            canonical_tokens.join(" ")
        };
        let blake3_hash = blake3::hash(format!("{}:{}", dialect_label, norm_stream).as_bytes())
            .to_hex()
            .to_string();
        let ast_sig = compute_ast_signature(&norm_tokens, &alpha_tokens, dialect_label);
        let vec = compute_zeroslop_ast_vector(&alpha_tokens, &canonical_tokens, ZEROSLOP_VECTOR_DIM);

        (
            raw_blake3,
            blake3_hash,
            eff_mode,
            dialect_label,
            norm_tokens,
            canonical_tokens,
            alpha_tokens,
            slot_names,
            vec,
            ast_sig,
        )
    }

    /// Records a healed AST mutation `(slop_raw_pattern -> healed_code)` into both
    /// the exact content-addressable BLAKE3 store and the 128-D `LanceDbVectorEngine`.
    pub fn record_healed_mutation(
        &self,
        slop_raw_pattern: &str,
        healed_code: &str,
        ast_signature: Option<&str>,
        dialect: UnslopMode,
    ) -> Result<ZeroSlopMutationRecord> {
        self.record_mutation_with_options(slop_raw_pattern, healed_code, ast_signature, dialect, None, true)
    }

    pub fn learn_healed_mutation(
        &self,
        slop_raw_pattern: &str,
        healed_code: &str,
        dialect: UnslopMode,
    ) -> Result<ZeroSlopMutationRecord> {
        self.record_mutation_with_options(slop_raw_pattern, healed_code, None, dialect, None, true)
    }

    pub fn record_mutation_with_options(
        &self,
        slop_raw_pattern: &str,
        healed_code: &str,
        ast_signature: Option<&str>,
        dialect: UnslopMode,
        explicit_dialect: Option<&str>,
        is_semantic_heal: bool,
    ) -> Result<ZeroSlopMutationRecord> {
        let (
            raw_blake3,
            blake3_hash,
            eff_mode,
            dialect_label,
            _,
            canonical_tokens,
            alpha_tokens,
            slot_names,
            vec,
            computed_sig,
        ) = Self::compute_features(slop_raw_pattern, dialect, explicit_dialect);

        let healed_tokens =
            strip_dead_noops_for_norm(tokenize_code_spans(healed_code, dialect_label));
        let healed_stream = healed_tokens
            .iter()
            .map(|t| t.text.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let healed_blake3 = blake3::hash(healed_stream.as_bytes()).to_hex().to_string();

        let tokens_saved_per_hit = UnslopSanitizer::estimate_tokens(slop_raw_pattern)
            .saturating_sub(UnslopSanitizer::estimate_tokens(healed_code));
        let now = now_epoch_ms();
        let sig = ast_signature
            .map(ToString::to_string)
            .unwrap_or(computed_sig);

        let mut rec = ZeroSlopMutationRecord {
            blake3_hash: blake3_hash.clone(),
            raw_blake3: raw_blake3.clone(),
            healed_blake3,
            dialect: eff_mode,
            dialect_label: dialect_label.to_string(),
            slop_raw_pattern: slop_raw_pattern.to_string(),
            sanitized_or_healed_code: healed_code.to_string(),
            ast_signature: sig.clone(),
            canonical_tokens: canonical_tokens.clone(),
            alpha_tokens,
            slot_names,
            is_semantic_heal,
            hit_count: 0,
            tokens_saved_per_hit,
            created_at_ms: now,
            last_hit_at_ms: now,
        };

        let meta_val = serde_json::json!({
            "blake3_hash": blake3_hash,
            "dialect_label": dialect_label,
            "ast_signature": sig,
        });
        let vec_record = VectorRecord::new(rec.blake3_hash.clone(), vec)
            .with_partition(ZEROSLOP_LANCE_PARTITION)
            .with_text(canonical_tokens.join(" "))
            .with_metadata(meta_val);
        self.lance.upsert(vec![vec_record])?;

        let mut inner = self
            .inner
            .write()
            .map_err(|_| HgbError::Execution("ZeroSlopMutationCache lock poisoned".to_string()))?;
        if let Some(existing) = inner.records_by_blake3.get(&rec.blake3_hash) {
            rec.hit_count = existing.hit_count;
            rec.last_hit_at_ms = existing.last_hit_at_ms;
            rec.is_semantic_heal = rec.is_semantic_heal || existing.is_semantic_heal;
        }
        inner
            .raw_to_blake3
            .insert(raw_blake3, rec.blake3_hash.clone());
        inner
            .records_by_blake3
            .insert(rec.blake3_hash.clone(), rec.clone());
        self.append_journal_and_maybe_compact(&mut inner, &CacheJournalEvent::Upsert(rec.clone()))?;

        Ok(rec)
    }

    /// Stage 1a: Exact content-addressable lookup on raw BLAKE3 or normalized code-token BLAKE3.
    pub fn lookup_exact(
        &self,
        raw_input: &str,
        mode_hint: UnslopMode,
        explicit_dialect: Option<&str>,
    ) -> Result<Option<ZeroSlopMutationRecord>> {
        let raw_blake3 = blake3::hash(raw_input.trim().as_bytes())
            .to_hex()
            .to_string();

        let matched_key = {
            let inner = self.inner.read().map_err(|_| {
                HgbError::Execution("ZeroSlopMutationCache lock poisoned".to_string())
            })?;
            inner.raw_to_blake3.get(&raw_blake3).cloned()
        };

        let key = match matched_key {
            Some(k) => Some(k),
            None => {
                let (_, norm_hash, _, _, _, _, _, _, _, _) =
                    Self::compute_features(raw_input, mode_hint, explicit_dialect);
                let inner = self.inner.read().map_err(|_| {
                    HgbError::Execution("ZeroSlopMutationCache lock poisoned".to_string())
                })?;
                if inner.records_by_blake3.contains_key(&norm_hash) {
                    Some(norm_hash)
                } else {
                    None
                }
            }
        };

        let Some(blake3_hash) = key else {
            return Ok(None);
        };

        let mut inner = self
            .inner
            .write()
            .map_err(|_| HgbError::Execution("ZeroSlopMutationCache lock poisoned".to_string()))?;

        let (updated_rec, tokens_saved, compile_ms, now) = {
            let Some(rec) = inner.records_by_blake3.get_mut(&blake3_hash) else {
                return Ok(None);
            };
            let saved = rec.tokens_saved_per_hit.max(
                UnslopSanitizer::estimate_tokens(raw_input)
                    .saturating_sub(UnslopSanitizer::estimate_tokens(&rec.sanitized_or_healed_code)),
            );
            let compile_ms = 8.5 + 0.05 * (saved as f64);
            let now = now_epoch_ms();
            rec.hit_count += 1;
            rec.last_hit_at_ms = now;
            (rec.clone(), saved, compile_ms, now)
        };

        inner.telemetry.exact_cache_hits += 1;
        inner.telemetry.tokens_saved_total += tokens_saved as u64;
        inner.telemetry.estimated_compile_ms_saved += compile_ms;

        self.append_journal_and_maybe_compact(
            &mut inner,
            &CacheJournalEvent::Hit {
                blake3_hash: updated_rec.blake3_hash.clone(),
                hit_kind: ZeroSlopCacheHitKind::ExactContentAddressable,
                tokens_saved,
                compile_ms_saved: compile_ms,
                timestamp_ms: now,
            },
        )?;

        Ok(Some(updated_rec))
    }

    /// Stage 1b: 128-D LanceDB cosine similarity lookup + token-level structural rewrite mapping.
    pub fn lookup_vector_and_refactor(
        &self,
        raw_input: &str,
        mode_hint: UnslopMode,
        explicit_dialect: Option<&str>,
    ) -> Result<Option<(String, ZeroSlopMutationRecord, f32, usize, f64)>> {
        if self.lance.count() == 0 {
            return Ok(None);
        }

        let (
            _,
            _,
            eff_mode,
            eff_dialect,
            norm_tokens,
            _,
            alpha_tokens,
            _,
            query_vec,
            _,
        ) = Self::compute_features(raw_input, mode_hint, explicit_dialect);

        if norm_tokens.is_empty() {
            return Ok(None);
        }

        let top_k = self.lance.count().clamp(1, 12);
        let search_query = SearchQuery::new(query_vec, top_k)
            .with_partition(ZEROSLOP_LANCE_PARTITION)
            .with_metric(DistanceMetric::Cosine);
        let results = self.lance.query(&search_query)?;

        let candidates: Vec<(f32, ZeroSlopMutationRecord)> = {
            let inner = self.inner.read().map_err(|_| {
                HgbError::Execution("ZeroSlopMutationCache lock poisoned".to_string())
            })?;
            let mut list = Vec::new();
            for res in results {
                // `res.vector_score` is raw cosine similarity in [-1.0, 1.0].
                if res.vector_score < self.similarity_threshold {
                    continue;
                }
                if let Some(rec) = inner.records_by_blake3.get(&res.id) {
                    if eff_dialect == "auto"
                        || rec.dialect_label == "auto"
                        || rec.dialect_label == eff_dialect
                    {
                        list.push((res.vector_score, rec.clone()));
                    }
                }
            }
            list
        };

        for (sim, cand) in candidates {
            if let Some(rewritten) = apply_token_level_structural_rewrite(
                &cand,
                &norm_tokens,
                &alpha_tokens,
                eff_dialect,
                eff_mode,
            ) {
                let tokens_saved = UnslopSanitizer::estimate_tokens(raw_input)
                    .saturating_sub(UnslopSanitizer::estimate_tokens(&rewritten));
                let compile_ms = 6.0 + 0.05 * (tokens_saved as f64);
                let now = now_epoch_ms();

                let mut inner = self.inner.write().map_err(|_| {
                    HgbError::Execution("ZeroSlopMutationCache lock poisoned".to_string())
                })?;
                let updated_rec = if let Some(rec) = inner.records_by_blake3.get_mut(&cand.blake3_hash) {
                    rec.hit_count += 1;
                    rec.last_hit_at_ms = now;
                    rec.clone()
                } else {
                    cand
                };

                inner.telemetry.vector_cache_hits += 1;
                inner.telemetry.tokens_saved_total += tokens_saved as u64;
                inner.telemetry.estimated_compile_ms_saved += compile_ms;

                self.append_journal_and_maybe_compact(
                    &mut inner,
                    &CacheJournalEvent::Hit {
                        blake3_hash: updated_rec.blake3_hash.clone(),
                        hit_kind: ZeroSlopCacheHitKind::VectorSimilarityRefactor,
                        tokens_saved,
                        compile_ms_saved: compile_ms,
                        timestamp_ms: now,
                    },
                )?;

                return Ok(Some((rewritten, updated_rec, sim, tokens_saved, compile_ms)));
            }
        }

        Ok(None)
    }

    pub fn record_fresh_sanitization_telemetry(&self, tokens_saved: usize) -> Result<f64> {
        let compile_ms = 0.02 * (tokens_saved as f64);
        let mut inner = self
            .inner
            .write()
            .map_err(|_| HgbError::Execution("ZeroSlopMutationCache lock poisoned".to_string()))?;
        inner.telemetry.fresh_sanitizations += 1;
        inner.telemetry.tokens_saved_total += tokens_saved as u64;
        inner.telemetry.estimated_compile_ms_saved += compile_ms;

        self.append_journal_and_maybe_compact(
            &mut inner,
            &CacheJournalEvent::Fresh {
                tokens_saved,
                compile_ms_saved: compile_ms,
            },
        )?;
        Ok(compile_ms)
    }
}

/// JSON response emitted by `scripts/unslop_sanitize.py --json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PythonUnslopResult {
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
    pub detected_mode: String,
    pub blake3_digest: String,
    #[serde(default)]
    pub recorded: bool,
    #[serde(default)]
    pub cache_hit: bool,
    #[serde(default)]
    pub cache_hit_kind: String,
    #[serde(default)]
    pub matched_blake3_hash: String,
    #[serde(default)]
    pub similarity_score: f32,
    #[serde(default)]
    pub hit_count: u64,
    #[serde(default)]
    pub ast_signature: String,
}

/// Configurable subprocess bridge invoking `scripts/unslop_sanitize.py`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PythonUnslopBridge {
    pub enabled: bool,
    pub python_bin: String,
    pub script_path: PathBuf,
    pub cache_db_path: Option<PathBuf>,
    pub similarity_threshold: f32,
    pub invoke_for_non_rust: bool,
    pub always_invoke: bool,
}

impl PythonUnslopBridge {
    /// Discovers `scripts/unslop_sanitize.py` across workspace-relative and repo paths.
    pub fn auto_discover(cache_db_path: Option<PathBuf>) -> Self {
        let candidates = [
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../scripts/unslop_sanitize.py"),
            PathBuf::from("scripts/unslop_sanitize.py"),
            PathBuf::from("../../scripts/unslop_sanitize.py"),
            PathBuf::from("/home/toshiba/hagibis/scripts/unslop_sanitize.py"),
            PathBuf::from("/media/toshiba/Lexar/hagibis/scripts/unslop_sanitize.py"),
        ];
        let script_path = candidates
            .into_iter()
            .find(|p| p.exists())
            .unwrap_or_else(|| PathBuf::from("scripts/unslop_sanitize.py"));

        Self {
            enabled: script_path.exists(),
            python_bin: "python3".to_string(),
            script_path,
            cache_db_path,
            similarity_threshold: DEFAULT_SIMILARITY_THRESHOLD,
            invoke_for_non_rust: true,
            always_invoke: false,
        }
    }

    pub fn with_always_invoke(mut self, always: bool) -> Self {
        self.always_invoke = always;
        self
    }

    pub fn with_script_path(mut self, path: impl AsRef<Path>) -> Self {
        self.script_path = path.as_ref().to_path_buf();
        self.enabled = self.script_path.exists();
        self
    }

    /// Invokes `scripts/unslop_sanitize.py [--cache-db <db>] --mode <mode> --json`.
    pub fn invoke_sanitize(&self, raw_input: &str, mode: &str) -> Result<PythonUnslopResult> {
        self.run_cli(raw_input, mode, None)
    }

    /// Invokes `scripts/unslop_sanitize.py --cache-db <db> --record-healed <tmp> --mode <mode> --json`.
    pub fn invoke_record_healed(
        &self,
        slop_raw: &str,
        healed_code: &str,
        mode: &str,
    ) -> Result<PythonUnslopResult> {
        let mut tmp = NamedTempFile::new()?;
        tmp.write_all(healed_code.as_bytes())?;
        tmp.flush()?;
        self.run_cli(slop_raw, mode, Some(tmp.path()))
    }

    fn run_cli(
        &self,
        stdin_payload: &str,
        mode: &str,
        record_healed_file: Option<&Path>,
    ) -> Result<PythonUnslopResult> {
        if !self.enabled || !self.script_path.exists() {
            return Err(HgbError::NotFound(format!(
                "Python unslop script not found at {}",
                self.script_path.display()
            )));
        }

        let mut cmd = Command::new(&self.python_bin);
        cmd.arg(&self.script_path)
            .arg("--mode")
            .arg(mode)
            .arg("--json")
            .arg("--similarity-threshold")
            .arg(format!("{:.4}", self.similarity_threshold));

        if let Some(ref db) = self.cache_db_path {
            cmd.arg("--cache-db").arg(db);
        }
        if let Some(healed_path) = record_healed_file {
            if self.cache_db_path.is_none() {
                return Err(HgbError::InvalidInput(
                    "PythonUnslopBridge::invoke_record_healed requires cache_db_path".to_string(),
                ));
            }
            cmd.arg("--record-healed").arg(healed_path);
        }

        cmd.stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().map_err(|e| {
            HgbError::Execution(format!("Failed to spawn {}: {}", self.python_bin, e))
        })?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(stdin_payload.as_bytes())?;
        }

        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(HgbError::Execution(format!(
                "unslop_sanitize.py exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }

        let parsed: PythonUnslopResult = serde_json::from_slice(&output.stdout).map_err(|e| {
            HgbError::Serialization(format!("Invalid JSON from unslop_sanitize.py: {}", e))
        })?;
        Ok(parsed)
    }
}

/// Two-stage Zero-Slop ingest pipeline intercepting raw LLM outputs BEFORE `hgb-compiler`
/// AST parsing (`syn`, `CodebaseAstCrawler`, `AutonomousNeuralAstRewriter`).
#[derive(Clone)]
pub struct ZeroSlopCompilerIngestPipeline {
    cache: Arc<ZeroSlopMutationCache>,
    python_bridge: Option<PythonUnslopBridge>,
    auto_learn: bool,
}

impl std::fmt::Debug for ZeroSlopCompilerIngestPipeline {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZeroSlopCompilerIngestPipeline")
            .field("cache", &self.cache)
            .field("python_bridge_enabled", &self.python_bridge.as_ref().is_some_and(|b| b.enabled))
            .field("auto_learn", &self.auto_learn)
            .finish()
    }
}

impl ZeroSlopCompilerIngestPipeline {
    pub fn new(cache: ZeroSlopMutationCache) -> Self {
        Self {
            cache: Arc::new(cache),
            python_bridge: None,
            auto_learn: true,
        }
    }

    pub fn with_shared_cache(cache: Arc<ZeroSlopMutationCache>) -> Self {
        Self {
            cache,
            python_bridge: None,
            auto_learn: true,
        }
    }

    pub fn with_python_bridge(mut self, bridge: PythonUnslopBridge) -> Self {
        self.python_bridge = Some(bridge);
        self
    }

    pub fn with_auto_learn(mut self, auto_learn: bool) -> Self {
        self.auto_learn = auto_learn;
        self
    }

    pub fn cache(&self) -> &ZeroSlopMutationCache {
        &self.cache
    }

    pub fn python_bridge(&self) -> Option<&PythonUnslopBridge> {
        self.python_bridge.as_ref()
    }

    pub fn telemetry(&self) -> ZeroSlopCacheTelemetry {
        self.cache.telemetry()
    }

    /// Explicitly records a healed AST mutation into the backing `ZeroSlopMutationCache`.
    pub fn learn_healed_mutation(
        &self,
        slop_raw_pattern: &str,
        healed_code: &str,
        dialect: UnslopMode,
    ) -> Result<ZeroSlopMutationRecord> {
        self.cache.learn_healed_mutation(slop_raw_pattern, healed_code, dialect)
    }

    /// Intercepts `raw_source` prior to compiler AST parsing (`syn` / `CodebaseAstCrawler` / rewriter).
    pub fn ingest(&self, raw_source: &str, dialect_hint: UnslopMode) -> Result<ZeroSlopIngestResult> {
        self.ingest_with_explicit_dialect(raw_source, dialect_hint, None)
    }

    /// Intercepts `raw_source` with an explicit dialect string (e.g. `"python"`, `"rust"`, `"diff"`, `"wit"`).
    pub fn ingest_with_dialect_str(
        &self,
        raw_source: &str,
        dialect_str: &str,
    ) -> Result<ZeroSlopIngestResult> {
        let mode = dialect_str_to_mode(dialect_str);
        self.ingest_with_explicit_dialect(raw_source, mode, Some(dialect_str))
    }

    fn ingest_with_explicit_dialect(
        &self,
        raw_source: &str,
        dialect_hint: UnslopMode,
        explicit_dialect: Option<&str>,
    ) -> Result<ZeroSlopIngestResult> {
        // Stage 1a: Exact content-addressable lookup (BLAKE3 on raw / normalized token stream)
        if let Some(rec) = self.cache.lookup_exact(raw_source, dialect_hint, explicit_dialect)? {
            let tokens_saved = rec.tokens_saved_per_hit.max(
                UnslopSanitizer::estimate_tokens(raw_source)
                    .saturating_sub(UnslopSanitizer::estimate_tokens(&rec.sanitized_or_healed_code)),
            );
            let valid = validate_syntax_for_dialect(
                &rec.sanitized_or_healed_code,
                &rec.dialect_label,
                rec.dialect,
            );
            return Ok(ZeroSlopIngestResult {
                healed_code: rec.sanitized_or_healed_code,
                hit_kind: ZeroSlopCacheHitKind::ExactContentAddressable,
                cache_hit: true,
                semantic_mutation: rec.is_semantic_heal,
                matched_blake3_hash: rec.blake3_hash,
                similarity_score: 1.0,
                applied_hit_count: rec.hit_count,
                ast_signature: rec.ast_signature,
                ast_syntax_valid: valid,
                detected_mode: rec.dialect,
                detected_dialect: rec.dialect_label,
                tokens_saved,
                estimated_compile_ms_saved: 8.5 + 0.05 * (tokens_saved as f64),
                python_bridge_used: false,
            });
        }

        // Stage 1b: 128-D AST vector match + token-level structural rewrite
        if let Some((refactored, rec, sim, tokens_saved, compile_ms)) = self
            .cache
            .lookup_vector_and_refactor(raw_source, dialect_hint, explicit_dialect)?
        {
            return Ok(ZeroSlopIngestResult {
                healed_code: refactored,
                hit_kind: ZeroSlopCacheHitKind::VectorSimilarityRefactor,
                cache_hit: true,
                semantic_mutation: rec.is_semantic_heal,
                matched_blake3_hash: rec.blake3_hash,
                similarity_score: sim,
                applied_hit_count: rec.hit_count,
                ast_signature: rec.ast_signature,
                ast_syntax_valid: true,
                detected_mode: rec.dialect,
                detected_dialect: rec.dialect_label,
                tokens_saved,
                estimated_compile_ms_saved: compile_ms,
                python_bridge_used: false,
            });
        }

        // Stage 2: Fresh sanitization via PythonUnslopBridge (when enabled for Python/non-Rust or forced)
        // or native Rust `UnslopSanitizer` + `syn` AST validation, followed by cache learning.
        let inferred_is_python = explicit_dialect == Some("python")
            || (dialect_hint == UnslopMode::AutoDetect && looks_like_python_source(raw_source));

        if let Some(ref bridge) = self.python_bridge {
            let should_invoke_python = bridge.enabled
                && (bridge.always_invoke
                    || (bridge.invoke_for_non_rust
                        && (inferred_is_python || !matches!(dialect_hint, UnslopMode::RustSource))));

            if should_invoke_python {
                let py_mode = explicit_dialect.unwrap_or(if inferred_is_python {
                    "python"
                } else {
                    mode_to_dialect_str(dialect_hint)
                });
                if let Ok(py_res) = bridge.invoke_sanitize(raw_source, py_mode) {
                    let eff_mode = dialect_str_to_mode(&py_res.detected_mode);
                    let rust_or_py_valid = if py_res.detected_mode == "rust" {
                        py_res.ast_syntax_valid
                            && (syn::parse_file(&py_res.sanitized_code).is_ok()
                                || syn::parse_str::<syn::ItemFn>(&py_res.sanitized_code).is_ok())
                    } else {
                        py_res.ast_syntax_valid
                    };

                    let mut matched_hash = py_res.blake3_digest.clone();
                    let mut ast_sig = py_res.ast_signature.clone();
                    if self.auto_learn && rust_or_py_valid && !py_res.sanitized_code.trim().is_empty() {
                        let rec = self.cache.record_mutation_with_options(
                            raw_source,
                            &py_res.sanitized_code,
                            None,
                            eff_mode,
                            Some(&py_res.detected_mode),
                            false,
                        )?;
                        matched_hash = rec.blake3_hash;
                        ast_sig = rec.ast_signature;
                    }
                    let compile_ms = self
                        .cache
                        .record_fresh_sanitization_telemetry(py_res.tokens_saved)?;

                    return Ok(ZeroSlopIngestResult {
                        healed_code: py_res.sanitized_code,
                        hit_kind: ZeroSlopCacheHitKind::FreshSanitization,
                        cache_hit: false,
                        semantic_mutation: false,
                        matched_blake3_hash: matched_hash,
                        similarity_score: 0.0,
                        applied_hit_count: 0,
                        ast_signature: ast_sig,
                        ast_syntax_valid: rust_or_py_valid,
                        detected_mode: eff_mode,
                        detected_dialect: py_res.detected_mode,
                        tokens_saved: py_res.tokens_saved,
                        estimated_compile_ms_saved: compile_ms,
                        python_bridge_used: true,
                    });
                }
            }
        }

        // Native Rust `UnslopSanitizer` + `syn` verification
        let report: UnslopReport = UnslopSanitizer::with_mode(dialect_hint).sanitize(raw_source);
        let eff_dialect = explicit_dialect
            .unwrap_or_else(|| mode_to_dialect_str(report.detected_mode))
            .to_string();
        let ast_valid = if report.detected_mode == UnslopMode::RustSource {
            report.ast_syntax_valid
                && (syn::parse_file(&report.sanitized_code).is_ok()
                    || syn::parse_str::<syn::ItemFn>(&report.sanitized_code).is_ok())
        } else {
            report.ast_syntax_valid
        };

        let mut matched_hash = report.blake3_digest.clone();
        let mut ast_sig = String::new();
        if self.auto_learn && ast_valid && !report.sanitized_code.trim().is_empty() {
            let rec = self.cache.record_mutation_with_options(
                raw_source,
                &report.sanitized_code,
                None,
                report.detected_mode,
                Some(&eff_dialect),
                false,
            )?;
            matched_hash = rec.blake3_hash;
            ast_sig = rec.ast_signature;
        }
        let compile_ms = self
            .cache
            .record_fresh_sanitization_telemetry(report.tokens_saved)?;

        Ok(ZeroSlopIngestResult {
            healed_code: report.sanitized_code,
            hit_kind: ZeroSlopCacheHitKind::FreshSanitization,
            cache_hit: false,
            semantic_mutation: false,
            matched_blake3_hash: matched_hash,
            similarity_score: 0.0,
            applied_hit_count: 0,
            ast_signature: ast_sig,
            ast_syntax_valid: ast_valid,
            detected_mode: report.detected_mode,
            detected_dialect: eff_dialect,
            tokens_saved: report.tokens_saved,
            estimated_compile_ms_saved: compile_ms,
            python_bridge_used: false,
        })
    }
}
