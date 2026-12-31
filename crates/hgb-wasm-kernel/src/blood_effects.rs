//! # Blood Algebraic-Effect Model, Comment/String-Safe Extractor & Policy Gate
//!
//! Provides the canonical, zero-`hgb-*`-dependency representation of Blood language
//! algebraic effects (`BloodEffect`), a deterministic comment- and string-safe
//! source/compiler-output extractor, and a deny-by-default capability policy mapper
//! bound to Hagibis's existing `WIT_CAP_*` sandbox capability constants.
//!
//! ## Security Invariants
//! - **Deny-by-default**: any unparseable/malformed effect clause, any
//!   `BloodEffect::Unknown(_)`, or any effect absent from `BloodEffectManifest`
//!   fails closed (`allowed = false`).
//! - **Conservative expansion**: bare `FS` expands to both `FsRead` and `FsWrite`;
//!   bare `Net` / `Net.http` / `Net.tcp` map to `NetExternal`.
//! - **External network & privileged isolation**: `NetExternal` additionally requires
//!   `allow_external_network == true`; `Env` and `Process` additionally require
//!   `allow_hitl_privileged == true` and flag `requires_hitl_approval = true`.
//! - **Silent escalation prevention**: `Io` enables `allow_fs_read`/`allow_fs_write`
//!   and alignment gating, but never silently grants `allow_net_external`.
//! - **Comment/string spoofing immunity**: line comments (`//`), nested block
//!   comments (`/* ... */`), double-quoted strings, raw strings (`r#"..."#`), and
//!   character literals are neutralized before tokenization while preserving line
//!   numbers.

use std::collections::BTreeSet;
use std::path::{Component, Path};

use serde::{Deserialize, Serialize};

use crate::hardened_dual_sandbox::{
    WIT_CAP_FS_RO, WIT_CAP_FS_RW, WIT_CAP_NETWORK_EGRESS, WIT_CAP_NETWORK_READ,
    WIT_CAP_PROCESS_SPAWN,
};

/// Risk classification ordered from least privileged to deny-by-default unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BloodEffectRiskTier {
    ReadOnly,
    Write,
    NetworkLoopback,
    NetworkExternal,
    HighRiskPrivileged,
    UnknownDenied,
}

impl BloodEffectRiskTier {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ReadOnly => "read_only",
            Self::Write => "write",
            Self::NetworkLoopback => "network_loopback",
            Self::NetworkExternal => "network_external",
            Self::HighRiskPrivileged => "high_risk_privileged",
            Self::UnknownDenied => "unknown_denied",
        }
    }
}

/// Canonical algebraic effects recognized across Blood modules and WASM host gates.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum BloodEffect {
    Pure,
    State,
    Clock,
    Random,
    FsRead,
    FsWrite,
    NetLoopback,
    NetExternal,
    Env,
    Process,
    Io,
    Unknown(String),
}

impl BloodEffect {
    /// Canonical display/serialization name for this effect.
    pub fn canonical_name(&self) -> String {
        match self {
            Self::Pure => "Pure".to_string(),
            Self::State => "State".to_string(),
            Self::Clock => "Clock".to_string(),
            Self::Random => "Random".to_string(),
            Self::FsRead => "FS.read".to_string(),
            Self::FsWrite => "FS.write".to_string(),
            Self::NetLoopback => "Net.loopback".to_string(),
            Self::NetExternal => "Net.external".to_string(),
            Self::Env => "Env".to_string(),
            Self::Process => "Process".to_string(),
            Self::Io => "IO".to_string(),
            Self::Unknown(name) => format!("Unknown({name})"),
        }
    }

    /// Risk tier used by policy evaluation, arbiter routing, and alignment gating.
    pub fn risk_tier(&self) -> BloodEffectRiskTier {
        match self {
            Self::Pure | Self::State | Self::Clock | Self::Random | Self::FsRead => {
                BloodEffectRiskTier::ReadOnly
            }
            Self::FsWrite | Self::Io => BloodEffectRiskTier::Write,
            Self::NetLoopback => BloodEffectRiskTier::NetworkLoopback,
            Self::NetExternal => BloodEffectRiskTier::NetworkExternal,
            Self::Env | Self::Process => BloodEffectRiskTier::HighRiskPrivileged,
            Self::Unknown(_) => BloodEffectRiskTier::UnknownDenied,
        }
    }

    /// Returns `true` if this effect mutates local/host state or performs external I/O.
    pub fn is_mutating(&self) -> bool {
        !matches!(self, Self::Pure | Self::Clock | Self::Random | Self::FsRead)
    }

    /// Returns `true` if this effect requires explicit human-in-the-loop approval.
    pub fn requires_hitl(&self) -> bool {
        matches!(self, Self::Process | Self::Env)
    }

    /// Maps this effect to existing `WIT_CAP_*` constants in `hardened_dual_sandbox`.
    pub fn to_wit_cap_names(&self) -> Vec<&'static str> {
        match self {
            Self::Pure | Self::State | Self::Clock | Self::Random | Self::Env | Self::Unknown(_) => {
                Vec::new()
            }
            Self::FsRead => vec![WIT_CAP_FS_RO],
            Self::FsWrite => vec![WIT_CAP_FS_RW],
            Self::Io => vec![WIT_CAP_FS_RO, WIT_CAP_FS_RW],
            Self::NetLoopback => vec![WIT_CAP_NETWORK_READ],
            Self::NetExternal => vec![WIT_CAP_NETWORK_EGRESS],
            Self::Process => vec![WIT_CAP_PROCESS_SPAWN],
        }
    }
}

/// Caller-supplied deny-by-default capability manifest for a Blood module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodEffectManifest {
    pub module_name: String,
    pub granted_effects: BTreeSet<BloodEffect>,
    pub allow_external_network: bool,
    pub allow_hitl_privileged: bool,
    pub workspace_root: Option<String>,
}

impl BloodEffectManifest {
    /// Strictest manifest: permits only `Pure` computation.
    pub fn pure_default(module_name: impl Into<String>) -> Self {
        let mut granted_effects = BTreeSet::new();
        granted_effects.insert(BloodEffect::Pure);
        Self {
            module_name: module_name.into(),
            granted_effects,
            allow_external_network: false,
            allow_hitl_privileged: false,
            workspace_root: None,
        }
    }

    /// Read-only sandbox manifest (no writes, no network, no env/process).
    /// Attach `.with_workspace_root(...)` before authorizing modules using `FS.read`.
    pub fn read_only_sandbox(module_name: impl Into<String>) -> Self {
        let mut granted_effects = BTreeSet::new();
        granted_effects.insert(BloodEffect::Pure);
        granted_effects.insert(BloodEffect::State);
        granted_effects.insert(BloodEffect::Clock);
        granted_effects.insert(BloodEffect::Random);
        granted_effects.insert(BloodEffect::FsRead);
        Self {
            module_name: module_name.into(),
            granted_effects,
            allow_external_network: false,
            allow_hitl_privileged: false,
            workspace_root: None,
        }
    }

    /// Constructs a manifest with explicit effect grants and privilege flags.
    pub fn from_effects(
        module_name: impl Into<String>,
        effects: impl IntoIterator<Item = BloodEffect>,
        allow_external_network: bool,
        allow_hitl_privileged: bool,
        workspace_root: Option<String>,
    ) -> Self {
        let mut granted_effects: BTreeSet<BloodEffect> = effects.into_iter().collect();
        granted_effects.insert(BloodEffect::Pure);
        Self {
            module_name: module_name.into(),
            granted_effects,
            allow_external_network,
            allow_hitl_privileged,
            workspace_root,
        }
    }

    pub fn with_workspace_root(mut self, workspace_root: impl Into<String>) -> Self {
        self.workspace_root = Some(workspace_root.into());
        self
    }

    pub fn with_external_network(mut self, allow: bool) -> Self {
        self.allow_external_network = allow;
        self
    }

    pub fn with_hitl_privileged(mut self, allow: bool) -> Self {
        self.allow_hitl_privileged = allow;
        self
    }
}

/// Extracted effect signature for a single Blood function declaration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodFunctionEffectSignature {
    pub name: String,
    pub effects: BTreeSet<BloodEffect>,
    pub line: usize,
}

/// Result of extracting algebraic effects from Blood source or compiler output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodEffectReport {
    pub extracted_effects: BTreeSet<BloodEffect>,
    pub function_signatures: Vec<BloodFunctionEffectSignature>,
    pub unparseable_effect_clauses: Vec<String>,
    pub source_blake3: String,
}

impl BloodEffectReport {
    /// Returns `true` iff no unparseable clauses exist and all extracted effects are `Pure`.
    pub fn is_pure(&self) -> bool {
        self.unparseable_effect_clauses.is_empty()
            && self
                .extracted_effects
                .iter()
                .all(|e| matches!(e, BloodEffect::Pure))
    }
}

/// Outcome of evaluating a `BloodEffectReport` against a `BloodEffectManifest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodEffectPolicyDecision {
    pub allowed: bool,
    pub denied_effects: Vec<BloodEffect>,
    pub unparseable_clauses: Vec<String>,
    pub required_wit_caps: BTreeSet<String>,
    pub requires_alignment_gate: bool,
    pub requires_hitl_approval: bool,
    pub max_risk_tier: BloodEffectRiskTier,
    pub reasons: Vec<String>,
}

/// Least-privilege WASM capability grant produced only when policy allows execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloodWasmCapabilityGrant {
    pub module_name: String,
    pub granted_effects: BTreeSet<BloodEffect>,
    pub wit_caps: BTreeSet<String>,
    pub allow_fs_read: bool,
    pub allow_fs_write: bool,
    pub allow_net_loopback: bool,
    pub allow_net_external: bool,
    pub allow_env: bool,
    pub allow_process: bool,
    pub workspace_root: Option<String>,
    pub policy_decision: BloodEffectPolicyDecision,
}

// ============================================================================
// Comment- and String-Safe Lexer
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
enum TokenKind {
    Ident(String),
    StringLit,
    Number(String),
    Slash,
    Comma,
    Dot,
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    LAngle,
    RAngle,
    Semi,
    Eq,
    Arrow,
    FatArrow,
    Other(char),
}

#[derive(Debug, Clone)]
struct Token {
    kind: TokenKind,
    line: usize,
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}

fn is_ident_continue(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Neutralizes line comments, nested block comments, normal/raw/byte strings,
/// and character literals while keeping line numbers identical.
///
/// String and char literals are replaced with empty delimiters (`""` / `''`)
/// followed by the exact number of newlines contained inside them so that:
/// - fake effect names inside literals/comments are never parsed as effects, and
/// - a literal placed illegally in effect position (`with "FS.write"`) stays
///   visible as `StringLit` and is rejected as unparseable.
fn strip_comments_and_strings(source: &str) -> (String, Vec<String>) {
    let chars: Vec<char> = source.chars().collect();
    let len = chars.len();
    let mut out = String::with_capacity(source.len());
    let mut errors = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < len {
        let c = chars[i];
        let prev = if i > 0 { Some(chars[i - 1]) } else { None };
        let prev_is_ident = prev.is_some_and(is_ident_continue);

        // Line comment: // ... \n
        if c == '/' && i + 1 < len && chars[i + 1] == '/' {
            i += 2;
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            out.push(' ');
            continue;
        }

        // Nested block comment: /* ... */
        if c == '/' && i + 1 < len && chars[i + 1] == '*' {
            let start_line = line;
            i += 2;
            let mut depth = 1usize;
            while i < len && depth > 0 {
                if chars[i] == '/' && i + 1 < len && chars[i + 1] == '*' {
                    depth += 1;
                    i += 2;
                } else if chars[i] == '*' && i + 1 < len && chars[i + 1] == '/' {
                    depth -= 1;
                    i += 2;
                } else {
                    if chars[i] == '\n' {
                        out.push('\n');
                        line += 1;
                    }
                    i += 1;
                }
            }
            if depth > 0 {
                errors.push(format!(
                    "line {start_line}: unterminated block comment '/*' in source"
                ));
            }
            out.push(' ');
            continue;
        }

        // Raw string literal: r"..." / r#"..."# / br"..." / br#"..."#
        if !prev_is_ident && (c == 'r' || (c == 'b' && i + 1 < len && chars[i + 1] == 'r')) {
            let r_idx = if c == 'b' { i + 1 } else { i };
            let mut j = r_idx + 1;
            let mut hashes = 0usize;
            while j < len && chars[j] == '#' {
                hashes += 1;
                j += 1;
            }
            if j < len && chars[j] == '"' {
                let start_line = line;
                j += 1;
                let mut newlines = 0usize;
                let mut closed = false;
                while j < len {
                    if chars[j] == '"' {
                        let mut k = 0usize;
                        while k < hashes && j + 1 + k < len && chars[j + 1 + k] == '#' {
                            k += 1;
                        }
                        if k == hashes {
                            j += 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    if chars[j] == '\n' {
                        newlines += 1;
                    }
                    j += 1;
                }
                if !closed {
                    errors.push(format!(
                        "line {start_line}: unterminated raw string literal in source"
                    ));
                }
                line += newlines;
                out.push_str("\"\"");
                for _ in 0..newlines {
                    out.push('\n');
                }
                i = j;
                continue;
            }
        }

        // Normal or byte double-quoted string literal: "..." / b"..."
        if c == '"' || (!prev_is_ident && c == 'b' && i + 1 < len && chars[i + 1] == '"') {
            let start_line = line;
            let mut j = if c == 'b' { i + 2 } else { i + 1 };
            let mut newlines = 0usize;
            let mut closed = false;
            while j < len {
                let ch = chars[j];
                if ch == '\\' {
                    if j + 1 < len {
                        if chars[j + 1] == '\n' {
                            newlines += 1;
                        }
                        j += 2;
                    } else {
                        j += 1;
                    }
                    continue;
                }
                if ch == '\n' {
                    newlines += 1;
                }
                if ch == '"' {
                    j += 1;
                    closed = true;
                    break;
                }
                j += 1;
            }
            if !closed {
                errors.push(format!(
                    "line {start_line}: unterminated string literal in source"
                ));
            }
            line += newlines;
            out.push_str("\"\"");
            for _ in 0..newlines {
                out.push('\n');
            }
            i = j;
            continue;
        }

        // Character literal: 'x', '\n', '\x41', '\u{...}' (avoids eating Rust lifetimes like 'a)
        if c == '\'' {
            if let Some(end_idx) = scan_char_literal_end(&chars, i) {
                let newlines = chars[i..end_idx].iter().filter(|&&ch| ch == '\n').count();
                line += newlines;
                out.push_str("''");
                for _ in 0..newlines {
                    out.push('\n');
                }
                i = end_idx;
                continue;
            }
        }

        if c == '\n' {
            line += 1;
        }
        out.push(c);
        i += 1;
    }

    (out, errors)
}

fn scan_char_literal_end(chars: &[char], start: usize) -> Option<usize> {
    let len = chars.len();
    if start + 2 >= len {
        return None;
    }
    let next = chars[start + 1];
    if next == '\'' {
        return None;
    }
    if next == '\\' {
        if start + 3 >= len {
            return None;
        }
        let esc = chars[start + 2];
        if esc == 'u' && start + 4 < len && chars[start + 3] == '{' {
            let mut j = start + 4;
            while j < len && chars[j] != '}' && chars[j] != '\n' && j - start <= 12 {
                j += 1;
            }
            if j + 1 < len && chars[j] == '}' && chars[j + 1] == '\'' {
                return Some(j + 2);
            }
            return None;
        }
        if esc == 'x' && start + 5 < len && chars[start + 5] == '\'' {
            return Some(start + 6);
        }
        if chars[start + 3] == '\'' {
            return Some(start + 4);
        }
        None
    } else if chars[start + 2] == '\'' {
        Some(start + 3)
    } else {
        None
    }
}

fn tokenize(stripped: &str) -> Vec<Token> {
    let chars: Vec<char> = stripped.chars().collect();
    let len = chars.len();
    let mut tokens = Vec::new();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < len {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '"' && i + 1 < len && chars[i + 1] == '"' {
            tokens.push(Token {
                kind: TokenKind::StringLit,
                line,
            });
            i += 2;
            continue;
        }
        if c == '\'' && i + 1 < len && chars[i + 1] == '\'' {
            tokens.push(Token {
                kind: TokenKind::StringLit,
                line,
            });
            i += 2;
            continue;
        }
        if is_ident_start(c) {
            let start = i;
            i += 1;
            while i < len && is_ident_continue(chars[i]) {
                i += 1;
            }
            let ident: String = chars[start..i].iter().collect();
            tokens.push(Token {
                kind: TokenKind::Ident(ident),
                line,
            });
            continue;
        }
        if c.is_ascii_digit() {
            let start = i;
            i += 1;
            while i < len && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                i += 1;
            }
            let num: String = chars[start..i].iter().collect();
            tokens.push(Token {
                kind: TokenKind::Number(num),
                line,
            });
            continue;
        }
        if c == '-' && i + 1 < len && chars[i + 1] == '>' {
            tokens.push(Token {
                kind: TokenKind::Arrow,
                line,
            });
            i += 2;
            continue;
        }
        if c == '=' && i + 1 < len && chars[i + 1] == '>' {
            tokens.push(Token {
                kind: TokenKind::FatArrow,
                line,
            });
            i += 2;
            continue;
        }
        let kind = match c {
            '/' => TokenKind::Slash,
            ',' => TokenKind::Comma,
            '.' => TokenKind::Dot,
            '{' => TokenKind::LBrace,
            '}' => TokenKind::RBrace,
            '(' => TokenKind::LParen,
            ')' => TokenKind::RParen,
            '[' => TokenKind::LBracket,
            ']' => TokenKind::RBracket,
            '<' => TokenKind::LAngle,
            '>' => TokenKind::RAngle,
            ';' => TokenKind::Semi,
            '=' => TokenKind::Eq,
            other => TokenKind::Other(other),
        };
        tokens.push(Token { kind, line });
        i += 1;
    }

    tokens
}

// ============================================================================
// Effect Name Mapping & Clause Parser
// ============================================================================

fn is_declaration_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "fn" | "let"
            | "mut"
            | "const"
            | "struct"
            | "enum"
            | "trait"
            | "impl"
            | "module"
            | "effect"
            | "handler"
            | "perform"
            | "use"
            | "uses"
            | "return"
            | "if"
            | "else"
            | "match"
            | "for"
            | "while"
            | "loop"
            | "where"
            | "pub"
            | "layer"
            | "type"
            | "extern"
            | "provide"
            | "fails"
    )
}

fn map_effect_exact(raw: &str) -> Option<Vec<BloodEffect>> {
    match raw {
        "Pure" | "pure" => Some(vec![BloodEffect::Pure]),
        "State" => Some(vec![BloodEffect::State]),
        "Clock" | "Time" => Some(vec![BloodEffect::Clock]),
        "Random" | "Rand" | "Rng" => Some(vec![BloodEffect::Random]),
        "FS.read" | "Fs.read" | "FsRead" | "FileRead" => Some(vec![BloodEffect::FsRead]),
        "FS.write" | "Fs.write" | "FsWrite" | "FileWrite" => Some(vec![BloodEffect::FsWrite]),
        "FS" | "Fs" | "FileSystem" => Some(vec![BloodEffect::FsRead, BloodEffect::FsWrite]),
        "Net.loopback" | "NetLoopback" => Some(vec![BloodEffect::NetLoopback]),
        "Net.http" | "Net.tcp" | "Net.external" | "NetExternal" | "Net" | "Network" => {
            Some(vec![BloodEffect::NetExternal])
        }
        "Env" | "Environment" | "std.sys.Env" => Some(vec![BloodEffect::Env]),
        "Process" | "Exec" | "Shell" | "Subprocess" | "std.sys.Process" | "std.Unsafe" => {
            Some(vec![BloodEffect::Process])
        }
        "IO" | "Io" | "std.sys.Stdio" | "std.sys.Host" => Some(vec![BloodEffect::Io]),
        "std.sys.Clock" => Some(vec![BloodEffect::Clock]),
        "std.sys.Random" | "std.sys.Rng" => Some(vec![BloodEffect::Random]),
        "std.sys.Fs" | "std.sys.FS" => Some(vec![BloodEffect::FsRead, BloodEffect::FsWrite]),
        "std.sys.Net" => Some(vec![BloodEffect::NetExternal]),
        _ => None,
    }
}

/// Strips `.Fixed`, `.Live`, or `.Mock` provider suffixes strictly for `std.sys.*` paths
/// so known Blood 0.0.28 providers map cleanly while unknown names still fail closed.
fn strip_std_sys_provider_suffix(raw: &str) -> Option<&str> {
    if !raw.starts_with("std.sys.") {
        return None;
    }
    for suffix in [".Fixed", ".Live", ".Mock"] {
        if let Some(base) = raw.strip_suffix(suffix) {
            return Some(base);
        }
    }
    None
}

fn map_effect_clause_name(raw: &str) -> Vec<BloodEffect> {
    if let Some(exact) = map_effect_exact(raw) {
        return exact;
    }
    if let Some(base) = strip_std_sys_provider_suffix(raw) {
        if let Some(mapped) = map_effect_exact(base) {
            return mapped;
        }
    }
    vec![BloodEffect::Unknown(raw.to_string())]
}

fn map_perform_effect_name(raw: &str) -> Vec<BloodEffect> {
    if let Some(exact) = map_effect_exact(raw) {
        return exact;
    }
    if let Some((prefix, _op)) = raw.split_once('.') {
        if let Some(mapped) = map_effect_exact(prefix) {
            return mapped;
        }
    }
    vec![BloodEffect::Unknown(raw.to_string())]
}

fn token_preview(tok: &Token) -> String {
    match &tok.kind {
        TokenKind::Ident(s) => s.clone(),
        TokenKind::StringLit => "\"\"".to_string(),
        TokenKind::Number(n) => n.clone(),
        TokenKind::Slash => "/".to_string(),
        TokenKind::Comma => ",".to_string(),
        TokenKind::Dot => ".".to_string(),
        TokenKind::LBrace => "{".to_string(),
        TokenKind::RBrace => "}".to_string(),
        TokenKind::LParen => "(".to_string(),
        TokenKind::RParen => ")".to_string(),
        TokenKind::LBracket => "[".to_string(),
        TokenKind::RBracket => "]".to_string(),
        TokenKind::LAngle => "<".to_string(),
        TokenKind::RAngle => ">".to_string(),
        TokenKind::Semi => ";".to_string(),
        TokenKind::Eq => "=".to_string(),
        TokenKind::Arrow => "->".to_string(),
        TokenKind::FatArrow => "=>".to_string(),
        TokenKind::Other(c) => c.to_string(),
    }
}

/// Parses `<ident> ( '.' <ident> )*`. Returns `Err(reason)` if a trailing dot is seen.
fn parse_dotted_ident(tokens: &[Token], i: &mut usize) -> Result<String, String> {
    let first = match tokens.get(*i) {
        Some(Token {
            kind: TokenKind::Ident(s),
            ..
        }) => s.clone(),
        Some(tok) => return Err(format!("expected effect identifier, got '{}'", token_preview(tok))),
        None => return Err("unexpected EOF expecting effect identifier".to_string()),
    };
    let line = tokens[*i].line;
    *i += 1;
    let mut name = first;
    while matches!(tokens.get(*i).map(|t| &t.kind), Some(TokenKind::Dot)) {
        *i += 1;
        match tokens.get(*i) {
            Some(Token {
                kind: TokenKind::Ident(seg),
                ..
            }) => {
                name.push('.');
                name.push_str(seg);
                *i += 1;
            }
            Some(tok) => {
                return Err(format!(
                    "line {line}: trailing '.' in effect name '{name}.' before '{}'",
                    token_preview(tok)
                ));
            }
            None => {
                return Err(format!(
                    "line {line}: trailing '.' in effect name '{name}.' at EOF"
                ));
            }
        }
    }
    Ok(name)
}

fn parse_delimited_effect_list(
    tokens: &[Token],
    i: &mut usize,
    trigger_line: usize,
    close_kind: TokenKind,
    open_ch: char,
    close_ch: char,
    out_effects: &mut BTreeSet<BloodEffect>,
    out_unparseable: &mut Vec<String>,
) {
    // Consume opening delimiter
    *i += 1;
    if tokens.get(*i).is_some_and(|t| t.kind == close_kind) {
        *i += 1;
        return;
    }

    let mut expect_effect = true;
    while *i < tokens.len() {
        let tok = &tokens[*i];
        if tok.kind == close_kind {
            if expect_effect {
                out_unparseable.push(format!(
                    "line {trigger_line}: empty item before closing '{close_ch}' in effect clause"
                ));
            }
            *i += 1;
            return;
        }
        if let TokenKind::Ident(ref kw) = tok.kind {
            if is_declaration_keyword(kw) {
                out_unparseable.push(format!(
                    "line {trigger_line}: unclosed '{open_ch}' in effect clause before keyword '{kw}'"
                ));
                return;
            }
        }
        if expect_effect {
            match parse_dotted_ident(tokens, i) {
                Ok(name) => {
                    for eff in map_effect_clause_name(&name) {
                        out_effects.insert(eff);
                    }
                    expect_effect = false;
                }
                Err(msg) => {
                    out_unparseable.push(format!("line {trigger_line}: malformed effect clause: {msg}"));
                    // Advance past offending token so we don't loop indefinitely.
                    if *i < tokens.len()
                        && tokens[*i].kind != close_kind
                        && !matches!(tokens[*i].kind, TokenKind::Semi | TokenKind::LBrace)
                    {
                        *i += 1;
                    }
                    if tokens.get(*i).is_some_and(|t| t.kind == TokenKind::Comma) {
                        *i += 1;
                        expect_effect = true;
                    } else if tokens.get(*i).is_some_and(|t| t.kind == close_kind) {
                        *i += 1;
                        return;
                    } else {
                        return;
                    }
                }
            }
        } else if tok.kind == TokenKind::Comma {
            *i += 1;
            expect_effect = true;
        } else {
            out_unparseable.push(format!(
                "line {trigger_line}: expected ',' or '{close_ch}' in effect clause, got '{}'",
                token_preview(tok)
            ));
            return;
        }
    }

    out_unparseable.push(format!(
        "line {trigger_line}: unclosed '{open_ch}' in effect clause at EOF"
    ));
}

/// Parses and skips a Blood `0.0.28` `fails { ErrorTypeA, ErrorTypeB }` clause inside
/// a function or layer header so error-type identifiers are never misclassified as
/// algebraic effects, while still enforcing balanced braces and valid identifier syntax.
fn skip_fails_clause(
    tokens: &[Token],
    i: &mut usize,
    trigger_line: usize,
    out_unparseable: &mut Vec<String>,
) {
    let Some(first) = tokens.get(*i) else {
        out_unparseable.push(format!(
            "line {trigger_line}: empty fails clause at EOF"
        ));
        return;
    };

    if first.kind != TokenKind::LBrace {
        out_unparseable.push(format!(
            "line {trigger_line}: malformed fails clause; expected '{{' before '{}'",
            token_preview(first)
        ));
        return;
    }

    // Consume opening '{'
    *i += 1;
    if tokens.get(*i).is_some_and(|t| t.kind == TokenKind::RBrace) {
        *i += 1;
        return;
    }

    let mut expect_err_type = true;
    while *i < tokens.len() {
        let tok = &tokens[*i];
        if tok.kind == TokenKind::RBrace {
            if expect_err_type {
                out_unparseable.push(format!(
                    "line {trigger_line}: empty item before closing '}}' in fails clause"
                ));
            }
            *i += 1;
            return;
        }
        if let TokenKind::Ident(ref kw) = tok.kind {
            if is_declaration_keyword(kw) {
                out_unparseable.push(format!(
                    "line {trigger_line}: unclosed '{{' in fails clause before keyword '{kw}'"
                ));
                return;
            }
        }
        if expect_err_type {
            match parse_dotted_ident(tokens, i) {
                Ok(_error_type) => {
                    expect_err_type = false;
                }
                Err(msg) => {
                    out_unparseable.push(format!(
                        "line {trigger_line}: malformed fails clause: {msg}"
                    ));
                    if *i < tokens.len()
                        && tokens[*i].kind != TokenKind::RBrace
                        && !matches!(tokens[*i].kind, TokenKind::Semi | TokenKind::LBrace)
                    {
                        *i += 1;
                    }
                    if tokens.get(*i).is_some_and(|t| t.kind == TokenKind::Comma) {
                        *i += 1;
                        expect_err_type = true;
                    } else if tokens.get(*i).is_some_and(|t| t.kind == TokenKind::RBrace) {
                        *i += 1;
                        return;
                    } else {
                        return;
                    }
                }
            }
        } else if tok.kind == TokenKind::Comma {
            *i += 1;
            expect_err_type = true;
        } else {
            out_unparseable.push(format!(
                "line {trigger_line}: expected ',' or '}}' in fails clause, got '{}'",
                token_preview(tok)
            ));
            return;
        }
    }

    out_unparseable.push(format!(
        "line {trigger_line}: unclosed '{{' in fails clause at EOF"
    ));
}

fn parse_effect_clause(
    tokens: &[Token],
    i: &mut usize,
    trigger_line: usize,
    in_fn_header: bool,
    out_effects: &mut BTreeSet<BloodEffect>,
    out_unparseable: &mut Vec<String>,
) {
    let Some(first) = tokens.get(*i) else {
        out_unparseable.push(format!(
            "line {trigger_line}: empty effect clause at EOF"
        ));
        return;
    };

    match first.kind {
        TokenKind::LBrace => {
            parse_delimited_effect_list(
                tokens,
                i,
                trigger_line,
                TokenKind::RBrace,
                '{',
                '}',
                out_effects,
                out_unparseable,
            );
        }
        TokenKind::LBracket => {
            parse_delimited_effect_list(
                tokens,
                i,
                trigger_line,
                TokenKind::RBracket,
                '[',
                ']',
                out_effects,
                out_unparseable,
            );
        }
        TokenKind::LParen => {
            out_unparseable.push(format!(
                "line {trigger_line}: malformed effect clause using '('; expected '{{...}}', '[...]', or effect list"
            ));
            *i += 1;
            let mut depth = 1usize;
            while *i < tokens.len() && depth > 0 {
                match &tokens[*i].kind {
                    TokenKind::LParen => {
                        depth += 1;
                        *i += 1;
                    }
                    TokenKind::RParen => {
                        depth -= 1;
                        *i += 1;
                    }
                    TokenKind::LBrace | TokenKind::Semi => break,
                    TokenKind::Ident(kw) if is_declaration_keyword(kw) => break,
                    _ => {
                        *i += 1;
                    }
                }
            }
        }
        TokenKind::Ident(_) => {
            let mut expect_effect = true;
            let mut last_line = trigger_line;
            while *i < tokens.len() {
                let tok = &tokens[*i];
                if !in_fn_header && !expect_effect && tok.line > last_line {
                    break;
                }
                if expect_effect {
                    if let TokenKind::Ident(ref kw) = tok.kind {
                        if is_declaration_keyword(kw) {
                            out_unparseable.push(format!(
                                "line {trigger_line}: expected effect name, got keyword '{kw}'"
                            ));
                            break;
                        }
                    }
                    match parse_dotted_ident(tokens, i) {
                        Ok(name) => {
                            last_line = tokens[*i - 1].line;
                            for eff in map_effect_clause_name(&name) {
                                out_effects.insert(eff);
                            }
                            expect_effect = false;
                        }
                        Err(msg) => {
                            out_unparseable.push(format!(
                                "line {trigger_line}: malformed effect clause: {msg}"
                            ));
                            break;
                        }
                    }
                } else if tok.kind == TokenKind::Comma {
                    last_line = tok.line;
                    *i += 1;
                    expect_effect = true;
                } else if matches!(
                    tok.kind,
                    TokenKind::LBrace
                        | TokenKind::Semi
                        | TokenKind::Eq
                        | TokenKind::FatArrow
                        | TokenKind::RBrace
                ) {
                    break;
                } else if let TokenKind::Ident(ref kw) = tok.kind {
                    if kw == "where" || is_declaration_keyword(kw) {
                        break;
                    }
                    out_unparseable.push(format!(
                        "line {trigger_line}: missing ',' before '{kw}' in effect clause"
                    ));
                    break;
                } else {
                    out_unparseable.push(format!(
                        "line {trigger_line}: unexpected token '{}' in effect clause",
                        token_preview(tok)
                    ));
                    break;
                }
            }
            if expect_effect {
                out_unparseable.push(format!(
                    "line {trigger_line}: trailing ',' or missing effect name in effect clause"
                ));
            }
        }
        _ => {
            out_unparseable.push(format!(
                "line {trigger_line}: unexpected token '{}' starting effect clause",
                token_preview(first)
            ));
            if !matches!(first.kind, TokenKind::LBrace | TokenKind::Semi) {
                *i += 1;
            }
        }
    }
}

fn has_unbalanced_delim(tokens: &[Token], start: usize, open: &TokenKind, close: &TokenKind) -> bool {
    let mut depth = 0usize;
    for tok in &tokens[start..] {
        if &tok.kind == open {
            depth += 1;
        } else if &tok.kind == close {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return false;
            }
        }
    }
    true
}

fn scan_nested_header_tokens(
    tokens: &[Token],
    start: usize,
    end: usize,
    out_effects: &mut BTreeSet<BloodEffect>,
    out_unparseable: &mut Vec<String>,
) {
    let mut k = start;
    while k < end {
        let tk = &tokens[k].kind;
        let tk_line = tokens[k].line;
        match tk {
            TokenKind::Ident(kw) if kw == "needs" || kw == "with" || kw == "effects" => {
                k += 1;
                parse_effect_clause(tokens, &mut k, tk_line, true, out_effects, out_unparseable);
                continue;
            }
            TokenKind::Ident(kw) if kw == "fails" => {
                k += 1;
                skip_fails_clause(tokens, &mut k, tk_line, out_unparseable);
                continue;
            }
            TokenKind::Ident(kw) if kw == "extern" => {
                if matches!(tokens.get(k + 1).map(|t| &t.kind), Some(TokenKind::Ident(n)) if n == "service")
                {
                    out_effects.insert(BloodEffect::Process);
                    k += 2;
                    continue;
                }
            }
            TokenKind::Ident(kw) if kw == "ffi" => {
                if matches!(tokens.get(k + 1).map(|t| &t.kind), Some(TokenKind::Dot))
                    && matches!(tokens.get(k + 2).map(|t| &t.kind), Some(TokenKind::Ident(n)) if n == "symbols")
                {
                    out_effects.insert(BloodEffect::Process);
                    k += 3;
                    continue;
                }
            }
            TokenKind::Other('@') => {
                if matches!(tokens.get(k + 1).map(|t| &t.kind), Some(TokenKind::Ident(n)) if n == "indirect" || n == "c_fn")
                {
                    out_effects.insert(BloodEffect::Process);
                    k += 2;
                    continue;
                }
            }
            TokenKind::Ident(kw) if kw == "provide" => {
                k += 1;
                if matches!(tokens.get(k).map(|t| &t.kind), Some(TokenKind::LBrace)) {
                    parse_delimited_effect_list(
                        tokens,
                        &mut k,
                        tk_line,
                        TokenKind::RBrace,
                        '{',
                        '}',
                        out_effects,
                        out_unparseable,
                    );
                    continue;
                }
                out_unparseable.push(format!(
                    "line {tk_line}: malformed 'provide' inside header (expected '{{')"
                ));
                continue;
            }
            _ => {}
        }
        k += 1;
    }
}

fn skip_angle_generics(
    tokens: &[Token],
    i: &mut usize,
    out_effects: &mut BTreeSet<BloodEffect>,
    out_unparseable: &mut Vec<String>,
) {
    if !matches!(tokens.get(*i).map(|t| &t.kind), Some(TokenKind::LAngle)) {
        return;
    }
    let start = *i + 1;
    let mut depth = 0usize;
    while *i < tokens.len() {
        match tokens[*i].kind {
            TokenKind::LAngle => depth += 1,
            TokenKind::RAngle => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let end = *i;
                    scan_nested_header_tokens(tokens, start, end, out_effects, out_unparseable);
                    *i += 1;
                    return;
                }
            }
            TokenKind::LBrace | TokenKind::Semi => {
                scan_nested_header_tokens(tokens, start, *i, out_effects, out_unparseable);
                return;
            }
            _ => {}
        }
        *i += 1;
    }
    scan_nested_header_tokens(tokens, start, *i, out_effects, out_unparseable);
}

fn skip_balanced_parens(
    tokens: &[Token],
    i: &mut usize,
    out_effects: &mut BTreeSet<BloodEffect>,
    out_unparseable: &mut Vec<String>,
) -> bool {
    if !matches!(tokens.get(*i).map(|t| &t.kind), Some(TokenKind::LParen)) {
        return false;
    }
    let start = *i + 1;
    let mut depth = 0usize;
    while *i < tokens.len() {
        match tokens[*i].kind {
            TokenKind::LParen => depth += 1,
            TokenKind::RParen => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let end = *i;
                    scan_nested_header_tokens(tokens, start, end, out_effects, out_unparseable);
                    *i += 1;
                    return true;
                }
            }
            _ => {}
        }
        *i += 1;
    }
    scan_nested_header_tokens(tokens, start, *i, out_effects, out_unparseable);
    false
}

/// Extracts algebraic effects deterministically from Blood source text.
///
/// Immune to spoofed effect names inside line comments, nested block comments,
/// double-quoted strings, raw strings (`r#"..."#`), and char literals.
pub fn extract_blood_effects(source: &str) -> BloodEffectReport {
    let source_blake3 = blake3::hash(source.as_bytes()).to_hex().to_string();
    let (stripped, mut unparseable_effect_clauses) = strip_comments_and_strings(source);
    let tokens = tokenize(&stripped);

    let mut extracted_effects = BTreeSet::new();
    let mut function_signatures: Vec<BloodFunctionEffectSignature> = Vec::new();

    let mut brace_depth = 0usize;
    // Stack of (signature_index, body_entry_brace_depth)
    let mut fn_stack: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;

    while i < tokens.len() {
        let prev_is_dot = i > 0 && tokens[i - 1].kind == TokenKind::Dot;
        let line = tokens[i].line;

        match &tokens[i].kind {
            TokenKind::LBrace => {
                brace_depth += 1;
                i += 1;
                continue;
            }
            TokenKind::RBrace => {
                brace_depth = brace_depth.saturating_sub(1);
                while let Some((_, entry_depth)) = fn_stack.last().copied() {
                    if brace_depth < entry_depth {
                        fn_stack.pop();
                    } else {
                        break;
                    }
                }
                i += 1;
                continue;
            }
            TokenKind::Other('@') => {
                // Blood 0.0.28 privileged/unsafe function attributes: @indirect, @c_fn
                if let Some(Token {
                    kind: TokenKind::Ident(attr),
                    ..
                }) = tokens.get(i + 1)
                {
                    if attr == "indirect" || attr == "c_fn" {
                        extracted_effects.insert(BloodEffect::Process);
                        if let Some((sig_idx, _)) = fn_stack.last().copied() {
                            if let Some(sig) = function_signatures.get_mut(sig_idx) {
                                sig.effects.insert(BloodEffect::Process);
                            }
                        }
                        i += 2;
                        continue;
                    }
                }
                i += 1;
                continue;
            }
            TokenKind::Ident(ident) if !prev_is_dot && ident == "extern" => {
                if matches!(
                    tokens.get(i + 1).map(|t| &t.kind),
                    Some(TokenKind::Ident(next)) if next == "service"
                ) {
                    extracted_effects.insert(BloodEffect::Process);
                    if let Some((sig_idx, _)) = fn_stack.last().copied() {
                        if let Some(sig) = function_signatures.get_mut(sig_idx) {
                            sig.effects.insert(BloodEffect::Process);
                        }
                    }
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }
            TokenKind::Ident(ident) if !prev_is_dot && ident == "ffi" => {
                if matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::Dot))
                    && matches!(
                        tokens.get(i + 2).map(|t| &t.kind),
                        Some(TokenKind::Ident(seg)) if seg == "symbols"
                    )
                {
                    extracted_effects.insert(BloodEffect::Process);
                    if let Some((sig_idx, _)) = fn_stack.last().copied() {
                        if let Some(sig) = function_signatures.get_mut(sig_idx) {
                            sig.effects.insert(BloodEffect::Process);
                        }
                    }
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            TokenKind::Ident(ident) if !prev_is_dot && ident == "provide" => {
                i += 1;
                if matches!(tokens.get(i).map(|t| &t.kind), Some(TokenKind::LBrace)) {
                    let mut provided = BTreeSet::new();
                    parse_delimited_effect_list(
                        &tokens,
                        &mut i,
                        line,
                        TokenKind::RBrace,
                        '{',
                        '}',
                        &mut provided,
                        &mut unparseable_effect_clauses,
                    );
                    for eff in provided {
                        extracted_effects.insert(eff.clone());
                        if let Some((sig_idx, _)) = fn_stack.last().copied() {
                            if let Some(sig) = function_signatures.get_mut(sig_idx) {
                                sig.effects.insert(eff);
                            }
                        }
                    }
                } else {
                    unparseable_effect_clauses.push(format!(
                        "line {line}: malformed provide clause; expected '{{...}}'"
                    ));
                }
                continue;
            }
            TokenKind::Ident(ident) if !prev_is_dot && ident == "layer" => {
                // Blood 0.0.28: `layer S.Wrap: S needs { std.sys.Net } fails { std.sys.IoError }`
                i += 1;
                if matches!(tokens.get(i).map(|t| &t.kind), Some(TokenKind::Ident(_))) {
                    let _ = parse_dotted_ident(&tokens, &mut i);
                }
                let mut paren_depth = 0usize;
                let mut angle_depth = 0usize;
                let mut bracket_depth = 0usize;
                while i < tokens.len() {
                    let tk = &tokens[i].kind;
                    let tk_line = tokens[i].line;
                    if paren_depth == 0 && angle_depth == 0 && bracket_depth == 0 {
                        match tk {
                            TokenKind::Ident(kw)
                                if kw == "needs" || kw == "with" || kw == "effects" =>
                            {
                                i += 1;
                                parse_effect_clause(
                                    &tokens,
                                    &mut i,
                                    tk_line,
                                    true,
                                    &mut extracted_effects,
                                    &mut unparseable_effect_clauses,
                                );
                                continue;
                            }
                            TokenKind::Ident(kw) if kw == "fails" => {
                                i += 1;
                                skip_fails_clause(
                                    &tokens,
                                    &mut i,
                                    tk_line,
                                    &mut unparseable_effect_clauses,
                                );
                                continue;
                            }
                            TokenKind::LBrace | TokenKind::Semi => break,
                            TokenKind::Ident(kw)
                                if matches!(
                                    kw.as_str(),
                                    "fn" | "layer"
                                        | "module"
                                        | "type"
                                        | "extern"
                                        | "provide"
                                        | "pub"
                                ) =>
                            {
                                break;
                            }
                            _ => {}
                        }
                    }
                    match tk {
                        TokenKind::LParen => {
                            let _ = skip_balanced_parens(
                                &tokens,
                                &mut i,
                                &mut extracted_effects,
                                &mut unparseable_effect_clauses,
                            );
                            continue;
                        }
                        TokenKind::LAngle => {
                            skip_angle_generics(
                                &tokens,
                                &mut i,
                                &mut extracted_effects,
                                &mut unparseable_effect_clauses,
                            );
                            continue;
                        }
                        TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
                        TokenKind::RAngle => angle_depth = angle_depth.saturating_sub(1),
                        TokenKind::LBracket => bracket_depth += 1,
                        TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
                        _ => {}
                    }
                    i += 1;
                }
                continue;
            }
            TokenKind::Ident(ident) if !prev_is_dot && ident == "fn" => {
                // Handle anonymous/type-alias function signatures: `fn(...) -> T needs { ... }`
                if matches!(tokens.get(i + 1).map(|t| &t.kind), Some(TokenKind::LParen)) {
                    i += 1;
                    let mut anon_effects = BTreeSet::new();
                    let _params_closed = skip_balanced_parens(
                        &tokens,
                        &mut i,
                        &mut anon_effects,
                        &mut unparseable_effect_clauses,
                    );
                    let mut paren_depth = 0usize;
                    let mut angle_depth = 0usize;
                    let mut bracket_depth = 0usize;

                    while i < tokens.len() {
                        let tk = &tokens[i].kind;
                        let tk_line = tokens[i].line;
                        if paren_depth == 0 && angle_depth == 0 && bracket_depth == 0 {
                            match tk {
                                TokenKind::Ident(kw)
                                    if kw == "with" || kw == "effects" || kw == "needs" =>
                                {
                                    i += 1;
                                    parse_effect_clause(
                                        &tokens,
                                        &mut i,
                                        tk_line,
                                        true,
                                        &mut anon_effects,
                                        &mut unparseable_effect_clauses,
                                    );
                                    continue;
                                }
                                TokenKind::Ident(kw) if kw == "fails" => {
                                    i += 1;
                                    skip_fails_clause(
                                        &tokens,
                                        &mut i,
                                        tk_line,
                                        &mut unparseable_effect_clauses,
                                    );
                                    continue;
                                }
                                TokenKind::Slash => {
                                    i += 1;
                                    parse_effect_clause(
                                        &tokens,
                                        &mut i,
                                        tk_line,
                                        true,
                                        &mut anon_effects,
                                        &mut unparseable_effect_clauses,
                                    );
                                    continue;
                                }
                                TokenKind::LBrace
                                | TokenKind::RBrace
                                | TokenKind::Semi
                                | TokenKind::Comma
                                | TokenKind::RParen
                                | TokenKind::RBracket
                                | TokenKind::Eq => break,
                                TokenKind::Ident(kw) if is_declaration_keyword(kw) => break,
                                _ => {}
                            }
                        }
                        match tk {
                            TokenKind::LParen => {
                                let _ = skip_balanced_parens(
                                    &tokens,
                                    &mut i,
                                    &mut anon_effects,
                                    &mut unparseable_effect_clauses,
                                );
                                continue;
                            }
                            TokenKind::LAngle => {
                                skip_angle_generics(
                                    &tokens,
                                    &mut i,
                                    &mut anon_effects,
                                    &mut unparseable_effect_clauses,
                                );
                                continue;
                            }
                            TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
                            TokenKind::RAngle => angle_depth = angle_depth.saturating_sub(1),
                            TokenKind::LBracket => bracket_depth += 1,
                            TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
                            _ => {}
                        }
                        i += 1;
                    }

                    for eff in anon_effects {
                        extracted_effects.insert(eff.clone());
                        if let Some((sig_idx, _)) = fn_stack.last().copied() {
                            if let Some(sig) = function_signatures.get_mut(sig_idx) {
                                sig.effects.insert(eff);
                            }
                        }
                    }
                    continue;
                }

                // Named function declarations: `fn <name>...`
                let Some(Token {
                    kind: TokenKind::Ident(fn_name),
                    ..
                }) = tokens.get(i + 1)
                else {
                    i += 1;
                    continue;
                };
                let fn_name = fn_name.clone();
                let mut sig_effects = BTreeSet::new();
                i += 2;
                skip_angle_generics(
                    &tokens,
                    &mut i,
                    &mut sig_effects,
                    &mut unparseable_effect_clauses,
                );
                let _params_closed = skip_balanced_parens(
                    &tokens,
                    &mut i,
                    &mut sig_effects,
                    &mut unparseable_effect_clauses,
                );

                let mut paren_depth = 0usize;
                let mut angle_depth = 0usize;
                let mut bracket_depth = 0usize;
                let mut saw_effect_clause = false;

                while i < tokens.len() {
                    let tk = &tokens[i].kind;
                    let tk_line = tokens[i].line;
                    if paren_depth == 0 && angle_depth == 0 && bracket_depth == 0 {
                        match tk {
                            TokenKind::Ident(kw)
                                if kw == "with" || kw == "effects" || kw == "needs" =>
                            {
                                saw_effect_clause = true;
                                i += 1;
                                parse_effect_clause(
                                    &tokens,
                                    &mut i,
                                    tk_line,
                                    true,
                                    &mut sig_effects,
                                    &mut unparseable_effect_clauses,
                                );
                                continue;
                            }
                            TokenKind::Ident(kw) if kw == "fails" => {
                                i += 1;
                                skip_fails_clause(
                                    &tokens,
                                    &mut i,
                                    tk_line,
                                    &mut unparseable_effect_clauses,
                                );
                                continue;
                            }
                            TokenKind::Slash => {
                                saw_effect_clause = true;
                                i += 1;
                                parse_effect_clause(
                                    &tokens,
                                    &mut i,
                                    tk_line,
                                    true,
                                    &mut sig_effects,
                                    &mut unparseable_effect_clauses,
                                );
                                continue;
                            }
                            TokenKind::Ident(kw) if kw == "where" => {
                                // Skip `where` bounds until body `{` or `;`
                                i += 1;
                                while i < tokens.len() {
                                    match tokens[i].kind {
                                        TokenKind::LBrace | TokenKind::Semi => break,
                                        TokenKind::Ident(ref next_kw)
                                            if next_kw == "with"
                                                || next_kw == "effects"
                                                || next_kw == "needs"
                                                || next_kw == "fails" =>
                                        {
                                            break;
                                        }
                                        _ => i += 1,
                                    }
                                }
                                continue;
                            }
                            TokenKind::LBrace | TokenKind::Semi | TokenKind::Eq => break,
                            TokenKind::Ident(kw)
                                if kw == "fn" || kw == "module" || kw == "layer" =>
                            {
                                break;
                            }
                            _ => {}
                        }
                    }
                    match tk {
                        TokenKind::LParen => {
                            let _ = skip_balanced_parens(
                                &tokens,
                                &mut i,
                                &mut sig_effects,
                                &mut unparseable_effect_clauses,
                            );
                            continue;
                        }
                        TokenKind::LAngle => {
                            skip_angle_generics(
                                &tokens,
                                &mut i,
                                &mut sig_effects,
                                &mut unparseable_effect_clauses,
                            );
                            continue;
                        }
                        TokenKind::RParen => paren_depth = paren_depth.saturating_sub(1),
                        TokenKind::RAngle => angle_depth = angle_depth.saturating_sub(1),
                        TokenKind::LBracket => bracket_depth += 1,
                        TokenKind::RBracket => bracket_depth = bracket_depth.saturating_sub(1),
                        _ => {}
                    }
                    i += 1;
                }

                for eff in &sig_effects {
                    extracted_effects.insert(eff.clone());
                }
                if !saw_effect_clause {
                    // Keep empty until body scan finishes; filled with `Pure` at end if no performs.
                }
                let sig_idx = function_signatures.len();
                function_signatures.push(BloodFunctionEffectSignature {
                    name: fn_name,
                    effects: sig_effects,
                    line,
                });

                if matches!(tokens.get(i).map(|t| &t.kind), Some(TokenKind::LBrace)) {
                    brace_depth += 1;
                    fn_stack.push((sig_idx, brace_depth));
                    i += 1;
                } else if matches!(tokens.get(i).map(|t| &t.kind), Some(TokenKind::Semi)) {
                    i += 1;
                }
                continue;
            }
            TokenKind::Ident(ident) if !prev_is_dot && ident == "uses" => {
                i += 1;
                parse_effect_clause(
                    &tokens,
                    &mut i,
                    line,
                    false,
                    &mut extracted_effects,
                    &mut unparseable_effect_clauses,
                );
                continue;
            }
            TokenKind::Ident(ident) if !prev_is_dot && ident == "module" => {
                i += 1;
                if matches!(tokens.get(i).map(|t| &t.kind), Some(TokenKind::Ident(_))) {
                    let mod_line = tokens[i].line;
                    i += 1;
                    while i < tokens.len() && tokens[i].line == mod_line {
                        match &tokens[i].kind {
                            TokenKind::Ident(kw)
                                if kw == "with" || kw == "effects" || kw == "needs" =>
                            {
                                let kw_line = tokens[i].line;
                                i += 1;
                                parse_effect_clause(
                                    &tokens,
                                    &mut i,
                                    kw_line,
                                    false,
                                    &mut extracted_effects,
                                    &mut unparseable_effect_clauses,
                                );
                                break;
                            }
                            TokenKind::LBrace | TokenKind::Semi => break,
                            _ => i += 1,
                        }
                    }
                }
                continue;
            }
            TokenKind::Ident(ident) if !prev_is_dot && ident == "effect" => {
                i += 1;
                match parse_dotted_ident(&tokens, &mut i) {
                    Ok(name) => {
                        for eff in map_effect_clause_name(&name) {
                            extracted_effects.insert(eff);
                        }
                    }
                    Err(msg) => {
                        unparseable_effect_clauses.push(format!(
                            "line {line}: malformed effect declaration: {msg}"
                        ));
                    }
                }
                continue;
            }
            TokenKind::Ident(ident) if !prev_is_dot && ident == "perform" => {
                i += 1;
                match parse_dotted_ident(&tokens, &mut i) {
                    Ok(name) => {
                        let mapped = map_perform_effect_name(&name);
                        for eff in mapped {
                            extracted_effects.insert(eff.clone());
                            if let Some((sig_idx, _)) = fn_stack.last().copied() {
                                if let Some(sig) = function_signatures.get_mut(sig_idx) {
                                    sig.effects.insert(eff);
                                }
                            }
                        }
                    }
                    Err(msg) => {
                        unparseable_effect_clauses.push(format!(
                            "line {line}: malformed perform effect expression: {msg}"
                        ));
                    }
                }
                continue;
            }
            TokenKind::Ident(ident)
                if !prev_is_dot && (ident == "with" || ident == "effects") =>
            {
                // Catch standalone malformed clauses (e.g. `with { FS`, `with (`, `effects [FS`)
                // without false-positiving on balanced `handle expr with { ... }` handlers.
                let next_kind = tokens.get(i + 1).map(|t| &t.kind);
                match next_kind {
                    Some(TokenKind::LParen) => {
                        i += 1;
                        parse_effect_clause(
                            &tokens,
                            &mut i,
                            line,
                            false,
                            &mut extracted_effects,
                            &mut unparseable_effect_clauses,
                        );
                        continue;
                    }
                    Some(TokenKind::LBrace)
                        if has_unbalanced_delim(
                            &tokens,
                            i + 1,
                            &TokenKind::LBrace,
                            &TokenKind::RBrace,
                        ) =>
                    {
                        i += 1;
                        parse_effect_clause(
                            &tokens,
                            &mut i,
                            line,
                            false,
                            &mut extracted_effects,
                            &mut unparseable_effect_clauses,
                        );
                        continue;
                    }
                    Some(TokenKind::LBracket) => {
                        i += 1;
                        parse_effect_clause(
                            &tokens,
                            &mut i,
                            line,
                            false,
                            &mut extracted_effects,
                            &mut unparseable_effect_clauses,
                        );
                        continue;
                    }
                    _ if ident == "effects" => {
                        i += 1;
                        parse_effect_clause(
                            &tokens,
                            &mut i,
                            line,
                            false,
                            &mut extracted_effects,
                            &mut unparseable_effect_clauses,
                        );
                        continue;
                    }
                    _ => {}
                }
                i += 1;
                continue;
            }
            _ => {
                i += 1;
            }
        }
    }

    for sig in &mut function_signatures {
        if sig.effects.is_empty() && unparseable_effect_clauses.is_empty() {
            sig.effects.insert(BloodEffect::Pure);
        }
    }
    if extracted_effects.is_empty() && unparseable_effect_clauses.is_empty() {
        extracted_effects.insert(BloodEffect::Pure);
    }

    BloodEffectReport {
        extracted_effects,
        function_signatures,
        unparseable_effect_clauses,
        source_blake3,
    }
}

fn merge_compiler_json_value(
    json: &serde_json::Value,
    extracted_effects: &mut BTreeSet<BloodEffect>,
    function_signatures: &mut Vec<BloodFunctionEffectSignature>,
    unparseable_effect_clauses: &mut Vec<String>,
) {
    if let Some(raw_effects) = json.get("extracted_effects").or_else(|| json.get("effects")) {
        if let Some(arr) = raw_effects.as_array() {
            for item in arr {
                match item.as_str() {
                    Some(s) => {
                        let name = s.trim();
                        if name.is_empty() {
                            unparseable_effect_clauses
                                .push("empty effect entry in compiler JSON".to_string());
                        } else {
                            for eff in map_effect_clause_name(name) {
                                extracted_effects.insert(eff);
                            }
                        }
                    }
                    None => unparseable_effect_clauses
                        .push(format!("non-string effect entry in compiler JSON: {item}")),
                }
            }
        } else {
            unparseable_effect_clauses.push(format!(
                "expected array for 'effects' in compiler JSON, got: {raw_effects}"
            ));
        }
    }
    if let Some(raw_fns) = json
        .get("function_signatures")
        .or_else(|| json.get("functions"))
    {
        if let Some(fns) = raw_fns.as_array() {
            for (idx, fn_obj) in fns.iter().enumerate() {
                let name = fn_obj
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown")
                    .to_string();
                let line = fn_obj
                    .get("line")
                    .and_then(|v| v.as_u64())
                    .map(|v| v as usize)
                    .unwrap_or(idx + 1);
                let mut sig_effects = BTreeSet::new();
                if let Some(raw_fn_eff) = fn_obj.get("effects") {
                    if let Some(eff_arr) = raw_fn_eff.as_array() {
                        for item in eff_arr {
                            if let Some(s) = item.as_str() {
                                for eff in map_effect_clause_name(s.trim()) {
                                    extracted_effects.insert(eff.clone());
                                    sig_effects.insert(eff);
                                }
                            } else {
                                unparseable_effect_clauses.push(format!(
                                    "non-string effect in function '{name}': {item}"
                                ));
                            }
                        }
                    } else {
                        unparseable_effect_clauses.push(format!(
                            "expected array for function '{name}' effects in compiler JSON, got: {raw_fn_eff}"
                        ));
                    }
                }
                if sig_effects.is_empty() && unparseable_effect_clauses.is_empty() {
                    sig_effects.insert(BloodEffect::Pure);
                }
                function_signatures.push(BloodFunctionEffectSignature {
                    name,
                    effects: sig_effects,
                    line,
                });
            }
        } else {
            unparseable_effect_clauses.push(format!(
                "expected array for 'function_signatures' in compiler JSON, got: {raw_fns}"
            ));
        }
    }
    if let Some(raw_errs) = json.get("unparseable_effect_clauses") {
        if let Some(errs) = raw_errs.as_array() {
            for err in errs {
                match err.as_str() {
                    Some(s) => unparseable_effect_clauses.push(s.to_string()),
                    None => unparseable_effect_clauses.push(err.to_string()),
                }
            }
        } else {
            unparseable_effect_clauses.push(raw_errs.to_string());
        }
    }
}

/// Parses structured effect summaries emitted by the Blood compiler CLI (JSON, JSONL, or line format).
pub fn extract_blood_effects_from_compiler_output(output: &str) -> BloodEffectReport {
    let source_blake3 = blake3::hash(output.as_bytes()).to_hex().to_string();
    let trimmed = output.trim();

    let mut extracted_effects = BTreeSet::new();
    let mut function_signatures = Vec::new();
    let mut unparseable_effect_clauses = Vec::new();

    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(trimmed) {
            merge_compiler_json_value(
                &json,
                &mut extracted_effects,
                &mut function_signatures,
                &mut unparseable_effect_clauses,
            );
            if extracted_effects.is_empty() && unparseable_effect_clauses.is_empty() {
                extracted_effects.insert(BloodEffect::Pure);
            }
            return BloodEffectReport {
                extracted_effects,
                function_signatures,
                unparseable_effect_clauses,
                source_blake3,
            };
        }
    }

    for (idx, raw_line) in output.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        if line.starts_with('{') || line.starts_with('[') {
            match serde_json::from_str::<serde_json::Value>(line) {
                Ok(json) => {
                    if json.is_object() {
                        merge_compiler_json_value(
                            &json,
                            &mut extracted_effects,
                            &mut function_signatures,
                            &mut unparseable_effect_clauses,
                        );
                    } else {
                        unparseable_effect_clauses.push(format!(
                            "line {line_no}: expected JSON object in compiler effect report: {line}"
                        ));
                    }
                }
                Err(e) => {
                    unparseable_effect_clauses.push(format!(
                        "line {line_no}: malformed or truncated JSON compiler effect report: {e}"
                    ));
                }
            }
        } else if let Some(rest) = strip_prefix_ci(line, "effects:")
            .or_else(|| strip_prefix_ci(line, "effect:"))
            .or_else(|| strip_prefix_ci(line, "uses:"))
        {
            parse_compiler_effect_list(
                rest.trim(),
                line_no,
                &mut extracted_effects,
                &mut unparseable_effect_clauses,
            );
        } else if let Some(rest) = strip_prefix_ci(line, "function ") {
            if let Some((fn_name, eff_part)) = rest.split_once(':') {
                let mut sig_effects = BTreeSet::new();
                parse_compiler_effect_list(
                    eff_part.trim(),
                    line_no,
                    &mut sig_effects,
                    &mut unparseable_effect_clauses,
                );
                for eff in &sig_effects {
                    extracted_effects.insert(eff.clone());
                }
                function_signatures.push(BloodFunctionEffectSignature {
                    name: fn_name.trim().to_string(),
                    effects: sig_effects,
                    line: line_no,
                });
            } else {
                unparseable_effect_clauses
                    .push(format!("line {line_no}: malformed function effect line: {line}"));
            }
        } else if lower.starts_with("fn ")
            || lower.starts_with("pub fn ")
            || lower.starts_with("perform ")
            || lower.starts_with("uses ")
            || lower.starts_with("layer ")
            || lower.starts_with("provide ")
            || lower.starts_with("extern ")
            || lower.starts_with("@indirect")
            || lower.starts_with("@c_fn")
            || lower.starts_with("ffi.")
        {
            let sub = extract_blood_effects(line);
            extracted_effects.extend(sub.extracted_effects);
            for mut sig in sub.function_signatures {
                sig.line = line_no;
                function_signatures.push(sig);
            }
            unparseable_effect_clauses.extend(
                sub.unparseable_effect_clauses
                    .into_iter()
                    .map(|c| format!("compiler line {line_no}: {c}")),
            );
        } else if lower.contains("unparseable effect")
            || lower.contains("malformed effect")
            || lower.contains("unknown effect")
        {
            unparseable_effect_clauses.push(format!("line {line_no}: {line}"));
        }
    }

    if extracted_effects.is_empty() && unparseable_effect_clauses.is_empty() {
        extracted_effects.insert(BloodEffect::Pure);
    }

    BloodEffectReport {
        extracted_effects,
        function_signatures,
        unparseable_effect_clauses,
        source_blake3,
    }
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

fn parse_compiler_effect_list(
    raw: &str,
    line_no: usize,
    out_effects: &mut BTreeSet<BloodEffect>,
    out_unparseable: &mut Vec<String>,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") || trimmed == "{}" || trimmed == "[]" {
        out_effects.insert(BloodEffect::Pure);
        return;
    }
    let wrapped = if let Some(inner) = trimmed.strip_prefix('{') {
        match inner.strip_suffix('}') {
            Some(body) => body.trim(),
            None => {
                out_unparseable.push(format!("line {line_no}: unclosed '{{' in compiler output: {trimmed}"));
                return;
            }
        }
    } else if let Some(inner) = trimmed.strip_prefix('[') {
        match inner.strip_suffix(']') {
            Some(body) => body.trim(),
            None => {
                out_unparseable.push(format!("line {line_no}: unclosed '[' in compiler output: {trimmed}"));
                return;
            }
        }
    } else {
        trimmed
    };

    if wrapped.is_empty() {
        out_effects.insert(BloodEffect::Pure);
        return;
    }

    for part in wrapped.split(',') {
        let item = part.trim();
        if item.is_empty() {
            out_unparseable.push(format!("line {line_no}: empty effect entry in '{trimmed}'"));
            continue;
        }
        let valid_ident = item.split('.').all(|seg| {
            let mut chars = seg.chars();
            chars.next().is_some_and(is_ident_start) && chars.all(is_ident_continue)
        });
        if !valid_ident {
            out_unparseable.push(format!(
                "line {line_no}: invalid effect token '{item}' in compiler output"
            ));
            continue;
        }
        for eff in map_effect_clause_name(item) {
            out_effects.insert(eff);
        }
    }
}

// ============================================================================
// Deny-by-Default Policy Evaluation & Capability Grants
// ============================================================================

fn validate_workspace_root(root: Option<&str>, required: bool) -> Result<(), String> {
    let Some(raw) = root else {
        return if required {
            Err("workspace_root is required for filesystem/IO effects".to_string())
        } else {
            Ok(())
        };
    };
    if raw.trim().is_empty() {
        return Err("workspace_root must not be empty".to_string());
    }
    if raw.contains('\0') {
        return Err("workspace_root contains NUL byte".to_string());
    }
    if raw
        .split(|c| c == '/' || c == '\\')
        .any(|seg| seg == "..")
    {
        return Err(format!("workspace_root contains traversal segment ('..'): {raw}"));
    }
    if Path::new(raw)
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!("workspace_root contains parent directory escape: {raw}"));
    }
    Ok(())
}

/// Evaluates extracted Blood effects against a deny-by-default manifest.
pub fn evaluate_blood_effect_policy(
    report: &BloodEffectReport,
    manifest: &BloodEffectManifest,
) -> BloodEffectPolicyDecision {
    let mut denied_effects = Vec::new();
    let unparseable_clauses = report.unparseable_effect_clauses.clone();
    let mut required_wit_caps = BTreeSet::new();
    let mut requires_alignment_gate = false;
    let mut requires_hitl_approval = false;
    let mut max_risk_tier = BloodEffectRiskTier::ReadOnly;
    let mut reasons = Vec::new();
    let mut needs_workspace_root = false;

    if !unparseable_clauses.is_empty() {
        max_risk_tier = BloodEffectRiskTier::UnknownDenied;
        reasons.push("unparseable or malformed effect clause(s) detected (deny-by-default)".to_string());
    }

    for eff in &report.extracted_effects {
        let tier = eff.risk_tier();
        if tier > max_risk_tier {
            max_risk_tier = tier;
        }
        for cap in eff.to_wit_cap_names() {
            required_wit_caps.insert(cap.to_string());
        }

        match eff {
            BloodEffect::Pure => {}
            BloodEffect::Unknown(name) => {
                denied_effects.push(eff.clone());
                reasons.push(format!("unknown effect '{name}' denied by default"));
            }
            BloodEffect::State | BloodEffect::Clock | BloodEffect::Random => {
                if !manifest.granted_effects.contains(eff) {
                    denied_effects.push(eff.clone());
                    reasons.push(format!(
                        "effect '{}' not granted in manifest",
                        eff.canonical_name()
                    ));
                }
            }
            BloodEffect::FsRead => {
                needs_workspace_root = true;
                if !manifest.granted_effects.contains(eff) {
                    denied_effects.push(eff.clone());
                    reasons.push("effect 'FS.read' not granted in manifest".to_string());
                }
            }
            BloodEffect::FsWrite => {
                needs_workspace_root = true;
                requires_alignment_gate = true;
                if !manifest.granted_effects.contains(eff) {
                    denied_effects.push(eff.clone());
                    reasons.push("effect 'FS.write' not granted in manifest".to_string());
                }
            }
            BloodEffect::Io => {
                needs_workspace_root = true;
                requires_alignment_gate = true;
                if !manifest.granted_effects.contains(eff) {
                    denied_effects.push(eff.clone());
                    reasons.push("effect 'IO' not granted in manifest".to_string());
                }
            }
            BloodEffect::NetLoopback => {
                if !manifest.granted_effects.contains(eff) {
                    denied_effects.push(eff.clone());
                    reasons.push("effect 'Net.loopback' not granted in manifest".to_string());
                }
            }
            BloodEffect::NetExternal => {
                requires_alignment_gate = true;
                if !manifest.granted_effects.contains(eff) {
                    denied_effects.push(eff.clone());
                    reasons.push("effect 'Net.external' not granted in manifest".to_string());
                } else if !manifest.allow_external_network {
                    denied_effects.push(eff.clone());
                    reasons.push(
                        "effect 'Net.external' denied: manifest allow_external_network is false"
                            .to_string(),
                    );
                }
            }
            BloodEffect::Env | BloodEffect::Process => {
                requires_alignment_gate = true;
                requires_hitl_approval = true;
                if !manifest.granted_effects.contains(eff) {
                    denied_effects.push(eff.clone());
                    reasons.push(format!(
                        "privileged effect '{}' not granted in manifest",
                        eff.canonical_name()
                    ));
                } else if !manifest.allow_hitl_privileged {
                    denied_effects.push(eff.clone());
                    reasons.push(format!(
                        "privileged effect '{}' denied: allow_hitl_privileged is false (HITL required)",
                        eff.canonical_name()
                    ));
                }
            }
        }
    }

    let mut workspace_root_invalid = false;
    if let Err(msg) = validate_workspace_root(manifest.workspace_root.as_deref(), needs_workspace_root) {
        workspace_root_invalid = true;
        reasons.push(msg);
    }

    let allowed = unparseable_clauses.is_empty() && denied_effects.is_empty() && !workspace_root_invalid;

    BloodEffectPolicyDecision {
        allowed,
        denied_effects,
        unparseable_clauses,
        required_wit_caps,
        requires_alignment_gate,
        requires_hitl_approval,
        max_risk_tier,
        reasons,
    }
}

/// Authorizes an already-extracted `BloodEffectReport` against `manifest`, returning a
/// least-privilege `BloodWasmCapabilityGrant` only when `decision.allowed == true`.
pub fn authorize_blood_report_wasm_module(
    report: &BloodEffectReport,
    manifest: &BloodEffectManifest,
) -> Result<BloodWasmCapabilityGrant, BloodEffectPolicyDecision> {
    let decision = evaluate_blood_effect_policy(report, manifest);
    if !decision.allowed {
        return Err(decision);
    }

    let effects = &report.extracted_effects;
    let allow_fs_read = effects.contains(&BloodEffect::FsRead) || effects.contains(&BloodEffect::Io);
    let allow_fs_write =
        effects.contains(&BloodEffect::FsWrite) || effects.contains(&BloodEffect::Io);
    let allow_net_loopback = effects.contains(&BloodEffect::NetLoopback);
    let allow_net_external = effects.contains(&BloodEffect::NetExternal);
    let allow_env = effects.contains(&BloodEffect::Env);
    let allow_process = effects.contains(&BloodEffect::Process);
    let workspace_root = if allow_fs_read || allow_fs_write {
        manifest.workspace_root.clone()
    } else {
        None
    };

    Ok(BloodWasmCapabilityGrant {
        module_name: manifest.module_name.clone(),
        granted_effects: effects.clone(),
        wit_caps: decision.required_wit_caps.clone(),
        allow_fs_read,
        allow_fs_write,
        allow_net_loopback,
        allow_net_external,
        allow_env,
        allow_process,
        workspace_root,
        policy_decision: decision,
    })
}

/// Extracts algebraic effects from Blood source and authorizes the module against `manifest`.
pub fn authorize_blood_wasm_module(
    source: &str,
    manifest: &BloodEffectManifest,
) -> Result<BloodWasmCapabilityGrant, BloodEffectPolicyDecision> {
    let report = extract_blood_effects(source);
    authorize_blood_report_wasm_module(&report, manifest)
}

/// Builds deterministic sorted capability strings for WASM host wiring.
/// Fails closed (returns an empty vec) if `grant.policy_decision.allowed` is `false`.
pub fn build_wasi_cap_strings(grant: &BloodWasmCapabilityGrant) -> Vec<String> {
    if !grant.policy_decision.allowed {
        return Vec::new();
    }
    let mut caps: BTreeSet<String> = grant.wit_caps.clone();
    if grant.allow_fs_read {
        caps.insert("fs_read".to_string());
    }
    if grant.allow_fs_write {
        caps.insert("fs_write".to_string());
    }
    if grant.allow_net_loopback {
        caps.insert("net_loopback".to_string());
    }
    if grant.allow_net_external {
        caps.insert("net_fetch".to_string());
    }
    if grant.allow_env {
        caps.insert("env_read".to_string());
    }
    if grant.allow_process {
        caps.insert("process_spawn".to_string());
    }
    caps.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pure_module_allowed_by_pure_default() {
        let src = r#"
            fn add(a: i32, b: i32) -> i32 / pure {
                a + b
            }
            fn ratio(x: i32, y: i32) -> i32 {
                x / y
            }
        "#;
        let report = extract_blood_effects(src);
        assert!(report.is_pure());
        assert_eq!(report.unparseable_effect_clauses.len(), 0);
        assert_eq!(report.function_signatures.len(), 2);
        assert_eq!(report.source_blake3.len(), 64);

        let manifest = BloodEffectManifest::pure_default("math_mod");
        let grant = authorize_blood_wasm_module(src, &manifest).unwrap();
        assert!(!grant.allow_fs_read);
        assert!(!grant.allow_fs_write);
        assert!(!grant.allow_net_external);
        assert!(!grant.allow_process);
        assert!(grant.wit_caps.is_empty());
        assert!(build_wasi_cap_strings(&grant).is_empty());
    }

    #[test]
    fn test_comment_and_string_spoofing_immunity() {
        let src = r##"
            // fn fake() with Process, Net.external
            /* outer /* nested perform FS.write("x") */ perform Env.get("KEY") */
            fn benign() -> i32 {
                let s1 = "fn spoof() with Process { perform Net.http(\"evil\") }";
                let s2 = "escaped \" with Env, FS.write \" end";
                let s3 = r#"raw "with Process" perform FS.write(x)"#;
                let _c = '"';
                // Real effect after comments and strings must still be extracted!
                perform Clock.now();
                42
            }
        "##;
        let report = extract_blood_effects(src);
        assert_eq!(report.unparseable_effect_clauses, Vec::<String>::new());
        assert!(report.extracted_effects.contains(&BloodEffect::Clock));
        assert!(!report.extracted_effects.contains(&BloodEffect::Process));
        assert!(!report.extracted_effects.contains(&BloodEffect::Env));
        assert!(!report.extracted_effects.contains(&BloodEffect::FsWrite));
        assert!(!report.extracted_effects.contains(&BloodEffect::NetExternal));
        assert_eq!(report.function_signatures.len(), 1);
        assert!(report.function_signatures[0]
            .effects
            .contains(&BloodEffect::Clock));
    }

    #[test]
    fn test_bare_fs_conservatively_expands_to_read_and_write() {
        let src = "fn sync_data() -> i32 with FS { 0 }";
        let report = extract_blood_effects(src);
        assert!(report.extracted_effects.contains(&BloodEffect::FsRead));
        assert!(report.extracted_effects.contains(&BloodEffect::FsWrite));

        let ro_manifest =
            BloodEffectManifest::read_only_sandbox("sync").with_workspace_root("/tmp/hgb_ws");
        let decision = evaluate_blood_effect_policy(&report, &ro_manifest);
        assert!(!decision.allowed);
        assert!(decision.denied_effects.contains(&BloodEffect::FsWrite));
        assert!(decision.requires_alignment_gate);
    }

    #[test]
    fn test_fs_read_vs_fs_write_and_workspace_root_guard() {
        let read_src = "fn load() -> i32 with {FS.read} { 1 }";
        let write_src = "fn save() -> i32 effects [FS.write] { 1 }";

        // Missing workspace_root must deny FS.read even when granted.
        let no_root = BloodEffectManifest::read_only_sandbox("reader");
        assert!(authorize_blood_wasm_module(read_src, &no_root).is_err());

        // Traversal in workspace_root must deny.
        let bad_root = BloodEffectManifest::read_only_sandbox("reader")
            .with_workspace_root("/tmp/ws/../../etc");
        assert!(authorize_blood_wasm_module(read_src, &bad_root).is_err());

        // Valid workspace_root allows FS.read and denies FS.write.
        let ro = BloodEffectManifest::read_only_sandbox("reader")
            .with_workspace_root("/tmp/hgb_safe_ws");
        let grant = authorize_blood_wasm_module(read_src, &ro).unwrap();
        assert!(grant.allow_fs_read);
        assert!(!grant.allow_fs_write);
        assert!(grant.wit_caps.contains(WIT_CAP_FS_RO));
        assert!(authorize_blood_wasm_module(write_src, &ro).is_err());

        // Explicit FS.write grant succeeds with alignment gate flag.
        let rw = BloodEffectManifest::from_effects(
            "writer",
            [BloodEffect::FsWrite],
            false,
            false,
            Some("/tmp/hgb_safe_ws".to_string()),
        );
        let wgrant = authorize_blood_wasm_module(write_src, &rw).unwrap();
        assert!(wgrant.allow_fs_write);
        assert!(wgrant.policy_decision.requires_alignment_gate);
        assert!(wgrant.wit_caps.contains(WIT_CAP_FS_RW));
    }

    #[test]
    fn test_net_loopback_vs_external_deny_by_default() {
        let loopback_src = "fn local_rpc() -> i32 with Net.loopback { 0 }";
        let external_src = "fn fetch_remote() -> i32 with Net.http { 0 }";

        let loopback_only = BloodEffectManifest::from_effects(
            "local_mod",
            [BloodEffect::NetLoopback],
            false,
            false,
            None,
        );
        let g = authorize_blood_wasm_module(loopback_src, &loopback_only).unwrap();
        assert!(g.allow_net_loopback);
        assert!(!g.allow_net_external);
        assert!(g.wit_caps.contains(WIT_CAP_NETWORK_READ));
        assert!(authorize_blood_wasm_module(external_src, &loopback_only).is_err());

        // Even with NetExternal in granted_effects, allow_external_network=false denies!
        let missing_flag = BloodEffectManifest::from_effects(
            "ext_mod",
            [BloodEffect::NetExternal],
            false,
            false,
            None,
        );
        assert!(authorize_blood_wasm_module(external_src, &missing_flag).is_err());

        let allowed = BloodEffectManifest::from_effects(
            "ext_mod",
            [BloodEffect::NetExternal],
            true,
            false,
            None,
        );
        let ext_g = authorize_blood_wasm_module(external_src, &allowed).unwrap();
        assert!(ext_g.allow_net_external);
        assert!(ext_g.policy_decision.requires_alignment_gate);
        assert!(ext_g.wit_caps.contains(WIT_CAP_NETWORK_EGRESS));
    }

    #[test]
    fn test_process_and_env_require_hitl_privileged() {
        let proc_src = "fn run_tool() -> i32 with Process, Env { 0 }";
        let no_hitl = BloodEffectManifest::from_effects(
            "tool",
            [BloodEffect::Process, BloodEffect::Env],
            false,
            false,
            None,
        );
        let dec = authorize_blood_wasm_module(proc_src, &no_hitl).unwrap_err();
        assert!(!dec.allowed);
        assert!(dec.requires_alignment_gate);
        assert!(dec.requires_hitl_approval);
        assert_eq!(dec.max_risk_tier, BloodEffectRiskTier::HighRiskPrivileged);

        let with_hitl = BloodEffectManifest::from_effects(
            "tool",
            [BloodEffect::Process, BloodEffect::Env],
            false,
            true,
            None,
        );
        let g = authorize_blood_wasm_module(proc_src, &with_hitl).unwrap();
        assert!(g.allow_process);
        assert!(g.allow_env);
        assert!(g.policy_decision.requires_hitl_approval);
        assert!(g.wit_caps.contains(WIT_CAP_PROCESS_SPAWN));
        let caps = build_wasi_cap_strings(&g);
        assert!(caps.contains(&"env_read".to_string()));
        assert!(caps.contains(&"process_spawn".to_string()));
    }

    #[test]
    fn test_unknown_effect_and_io_do_not_silently_escalate() {
        let unknown_src = "fn custom() -> i32 with FooBar { 0 }";
        let manifest = BloodEffectManifest::from_effects(
            "custom",
            [BloodEffect::Unknown("FooBar".to_string())],
            true,
            true,
            Some("/tmp/ws".to_string()),
        );
        let dec = authorize_blood_wasm_module(unknown_src, &manifest).unwrap_err();
        assert!(!dec.allowed);
        assert!(dec
            .denied_effects
            .contains(&BloodEffect::Unknown("FooBar".to_string())));

        let io_src = "fn log_it() -> i32 with IO { 0 }";
        let io_manifest = BloodEffectManifest::from_effects(
            "io_mod",
            [BloodEffect::Io],
            false,
            false,
            Some("/tmp/ws".to_string()),
        );
        let g = authorize_blood_wasm_module(io_src, &io_manifest).unwrap();
        assert!(g.allow_fs_read);
        assert!(g.allow_fs_write);
        assert!(!g.allow_net_external);
        assert!(g.policy_decision.requires_alignment_gate);
    }

    #[test]
    fn test_malformed_effect_clauses_denied_by_default() {
        let manifest = BloodEffectManifest::read_only_sandbox("bad")
            .with_workspace_root("/tmp/hgb_safe_ws");
        for bad in [
            "fn broken() -> i32 with { FS",
            "fn broken() -> i32 with (FS.read)",
            "fn broken() -> i32 effects [FS.read",
            "fn broken() -> i32 with \"FS.write\" { 0 }",
            "with { FS",
        ] {
            let report = extract_blood_effects(bad);
            assert!(
                !report.unparseable_effect_clauses.is_empty(),
                "expected unparseable clause for: {bad}"
            );
            let dec = evaluate_blood_effect_policy(&report, &manifest);
            assert!(!dec.allowed, "expected deny for malformed input: {bad}");
        }
    }

    #[test]
    fn test_compiler_output_effect_extraction_json_and_lines() {
        let json_out = r#"{
            "effects": ["FS.read", "Clock"],
            "functions": [
                {"name": "read_ts", "effects": ["FS.read", "Clock"], "line": 4}
            ]
        }"#;
        let rep = extract_blood_effects_from_compiler_output(json_out);
        assert!(rep.unparseable_effect_clauses.is_empty());
        assert!(rep.extracted_effects.contains(&BloodEffect::FsRead));
        assert!(rep.extracted_effects.contains(&BloodEffect::Clock));
        assert_eq!(rep.function_signatures.len(), 1);

        let text_out = "effects: Net.loopback, State\nfunction ping: Net.loopback\n";
        let rep2 = extract_blood_effects_from_compiler_output(text_out);
        assert!(rep2.unparseable_effect_clauses.is_empty());
        assert!(rep2.extracted_effects.contains(&BloodEffect::NetLoopback));
        assert!(rep2.extracted_effects.contains(&BloodEffect::State));

        let bad_out = "effects: { FS\n";
        let rep3 = extract_blood_effects_from_compiler_output(bad_out);
        assert!(!rep3.unparseable_effect_clauses.is_empty());
    }

    #[test]
    fn test_blood_0028_fails_clause_not_misclassified_and_unclosed_rejected() {
        let src = r#"
            pub fn main() -> i32 needs { std.sys.Stdio } fails { std.sys.IoError, CustomErr } {
                0
            }
            pub fn pure_fallible() -> i32 fails { std.sys.IoError } {
                1
            }
        "#;
        let rep = extract_blood_effects(src);
        assert!(
            rep.unparseable_effect_clauses.is_empty(),
            "unexpected unparseable clauses: {:?}",
            rep.unparseable_effect_clauses
        );
        assert!(rep.extracted_effects.contains(&BloodEffect::Io));
        assert!(
            !rep.extracted_effects
                .iter()
                .any(|e| matches!(e, BloodEffect::Unknown(_))),
            "fails error types must not become Unknown effects: {:?}",
            rep.extracted_effects
        );
        assert_eq!(rep.function_signatures.len(), 2);
        assert_eq!(
            rep.function_signatures[1].effects,
            BTreeSet::from([BloodEffect::Pure])
        );

        let bad = "pub fn broken() -> i32 fails { std.sys.IoError";
        let bad_rep = extract_blood_effects(bad);
        assert!(!bad_rep.unparseable_effect_clauses.is_empty());
        let manifest = BloodEffectManifest::pure_default("broken");
        assert!(!evaluate_blood_effect_policy(&bad_rep, &manifest).allowed);
    }

    #[test]
    fn test_blood_0028_ffi_and_authority_escape_hatches_require_process_hitl() {
        let cases = [
            "extern service NativeBridge { fn ping() -> i32; }",
            "fn grab() -> i32 { ffi.symbols(); 0 }",
            "@indirect\nfn call_ptr() -> i32 { 0 }",
            "@c_fn\nfn raw_c() -> i32 { 0 }",
            "fn unsafe_prov() -> i32 { provide { std.Unsafe } 0 }",
        ];
        let no_hitl = BloodEffectManifest::from_effects(
            "esc",
            [BloodEffect::Process],
            true,
            false,
            Some("/tmp/hgb_safe_ws".to_string()),
        );
        for src in cases {
            let rep = extract_blood_effects(src);
            assert!(
                rep.extracted_effects.contains(&BloodEffect::Process),
                "expected Process effect for: {src}, got {:?}",
                rep.extracted_effects
            );
            let dec = evaluate_blood_effect_policy(&rep, &no_hitl);
            assert!(!dec.allowed, "expected deny without HITL for: {src}");
            assert!(dec.requires_hitl_approval, "expected HITL flag for: {src}");
        }
    }

    #[test]
    fn test_blood_0028_provide_host_clock_fixed_and_unknown_fail_closed() {
        let host_src = "fn run() -> i32 { provide { std.sys.Host } 0 }";
        let host_rep = extract_blood_effects(host_src);
        assert!(host_rep.unparseable_effect_clauses.is_empty());
        assert!(host_rep.extracted_effects.contains(&BloodEffect::Io));
        let pure = BloodEffectManifest::pure_default("host");
        let dec = evaluate_blood_effect_policy(&host_rep, &pure);
        assert!(!dec.allowed);
        assert!(dec.requires_alignment_gate);

        let clock_src = "fn run() -> i32 { provide { std.sys.Clock.Fixed } 0 }";
        let clock_rep = extract_blood_effects(clock_src);
        assert!(clock_rep.unparseable_effect_clauses.is_empty());
        assert_eq!(
            clock_rep.extracted_effects,
            BTreeSet::from([BloodEffect::Clock])
        );

        let fs_live = "fn run() -> i32 { provide { std.sys.Fs.Live } 0 }";
        let fs_rep = extract_blood_effects(fs_live);
        assert!(fs_rep.extracted_effects.contains(&BloodEffect::FsRead));
        assert!(fs_rep.extracted_effects.contains(&BloodEffect::FsWrite));

        let unknown_src = "fn run() -> i32 { provide { CustomDanger } 0 }";
        let unknown_rep = extract_blood_effects(unknown_src);
        assert!(unknown_rep
            .extracted_effects
            .contains(&BloodEffect::Unknown("CustomDanger".to_string())));
        let allow_all = BloodEffectManifest::from_effects(
            "u",
            [BloodEffect::Unknown("CustomDanger".to_string())],
            true,
            true,
            Some("/tmp/hgb_safe_ws".to_string()),
        );
        assert!(!evaluate_blood_effect_policy(&unknown_rep, &allow_all).allowed);
    }

    #[test]
    fn test_blood_0028_layer_and_anonymous_fn_type_effects() {
        let src = r#"
            layer S.Wrap: S needs { std.sys.Net } fails { std.sys.IoError }
            type ExecFn = fn() -> i32 needs { Process }
        "#;
        let rep = extract_blood_effects(src);
        assert!(
            rep.unparseable_effect_clauses.is_empty(),
            "unexpected unparseable: {:?}",
            rep.unparseable_effect_clauses
        );
        assert!(rep.extracted_effects.contains(&BloodEffect::NetExternal));
        assert!(rep.extracted_effects.contains(&BloodEffect::Process));
        assert!(
            !rep.extracted_effects
                .iter()
                .any(|e| matches!(e, BloodEffect::Unknown(_))),
            "unexpected unknown effect: {:?}",
            rep.extracted_effects
        );
    }

    #[test]
    fn test_compiler_output_mixed_text_jsonl_and_non_string_unparseable() {
        let mixed = concat!(
            "checking package hgb_scratch...\n",
            "{\"extracted_effects\":[\"FS.read\"],\"unparseable_effect_clauses\":[{\"code\":42,\"detail\":\"bad_row\"},99]}\n",
            "effects: Clock\n",
            "done.\n"
        );
        let rep = extract_blood_effects_from_compiler_output(mixed);
        assert!(rep.extracted_effects.contains(&BloodEffect::FsRead));
        assert!(rep.extracted_effects.contains(&BloodEffect::Clock));
        assert_eq!(rep.unparseable_effect_clauses.len(), 2);
        assert!(rep.unparseable_effect_clauses[0].contains("bad_row"));
        assert_eq!(rep.unparseable_effect_clauses[1], "99");

        let manifest = BloodEffectManifest::read_only_sandbox("mixed")
            .with_workspace_root("/tmp/hgb_safe_ws");
        assert!(!evaluate_blood_effect_policy(&rep, &manifest).allowed);
    }

    #[test]
    fn test_nested_header_fn_and_generic_effects_extracted() {
        let cases = [
            "fn foo(cb: fn() -> i32 needs { std.sys.Process }) -> i32 { 0 }",
            "fn foo<T: fn() needs { std.sys.Process }>() {}",
            "fn foo() -> (i32, fn() needs { std.sys.Process }) { 0 }",
            "type Cb = fn(inner: fn() -> i32 needs { std.sys.Process }) -> i32;",
        ];
        for src in cases {
            let rep = extract_blood_effects(src);
            assert!(
                rep.extracted_effects.contains(&BloodEffect::Process),
                "expected Process effect for `{src}`, got {:?}",
                rep.extracted_effects
            );
            assert!(!rep.is_pure(), "expected non-pure for `{src}`");
        }
    }
}
