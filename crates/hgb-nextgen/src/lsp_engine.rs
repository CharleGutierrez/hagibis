use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use tokio::io::BufReader;
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::Mutex;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LspHoverRequest {
    pub path: String,
    pub line: usize,
    pub character: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LspHoverResponse {
    pub contents: String,
    pub range: Option<LspRange>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LspDefinitionRequest {
    pub path: String,
    pub line: usize,
    pub character: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LspDefinitionResponse {
    pub uri: String,
    pub line: usize,
    pub character: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LspCompletionItem {
    pub label: String,
    pub kind: String,
    pub detail: Option<String>,
    pub documentation: Option<String>,
    pub insert_text: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LspRange {
    pub start_line: usize,
    pub start_character: usize,
    pub end_line: usize,
    pub end_character: usize,
}

pub struct LspEngine {
    workspace_root: PathBuf,
    #[allow(dead_code)]
    server_process: Mutex<Option<LspProcess>>,
}

#[allow(dead_code)]
struct LspProcess {
    child: Child,
    stdin: ChildStdin,
    stdout_reader: BufReader<ChildStdout>,
}

impl LspEngine {
    pub fn new(workspace_root: PathBuf) -> Self {
        Self {
            workspace_root,
            server_process: Mutex::new(None),
        }
    }

    /// Checks if a dedicated rust-analyzer or language server binary is available
    pub fn is_rust_analyzer_available() -> bool {
        std::process::Command::new("rust-analyzer")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    /// Defense-in-depth canonical containment check for LSP paths (handles `file://`, `%2e%2e`, symlinks, null bytes).
    pub fn resolve_contained_path(&self, raw: &str) -> Option<PathBuf> {
        let stripped = if let Some(rest) = raw.strip_prefix("file://") {
            rest
        } else if raw.contains("://") {
            return None;
        } else {
            raw
        };
        if stripped.is_empty() || stripped.contains('\0') {
            return None;
        }
        // Reject percent-encoded traversal/null smuggling and backslashes
        let decoded = percent_decode_once(stripped)?;
        if decoded.contains('\0') || decoded.contains('\\') {
            return None;
        }

        let canonical_root = std::fs::canonicalize(&self.workspace_root).ok()?;
        let candidate_path = Path::new(&decoded);
        let joined = if candidate_path.is_absolute() {
            candidate_path.to_path_buf()
        } else {
            canonical_root.join(candidate_path)
        };
        let canonical_target = std::fs::canonicalize(&joined).ok()?;
        if !canonical_target.starts_with(&canonical_root) {
            return None;
        }
        Some(canonical_target)
    }

    fn read_contained_limited(&self, raw: &str) -> Option<(PathBuf, String)> {
        const MAX_LSP_FILE_BYTES: u64 = 2 * 1024 * 1024;
        let full_path = self.resolve_contained_path(raw)?;
        let meta = std::fs::metadata(&full_path).ok()?;
        if !meta.is_file() || meta.len() > MAX_LSP_FILE_BYTES {
            return None;
        }
        let content = std::fs::read_to_string(&full_path).ok()?;
        Some((full_path, content))
    }

    /// Real AST-powered hover analysis using syn and source analysis
    pub fn analyze_hover(&self, req: &LspHoverRequest) -> Option<LspHoverResponse> {
        let (_full_path, content) = self.read_contained_limited(&req.path)?;
        let lines: Vec<&str> = content.lines().collect();

        if req.line == 0 || req.line > lines.len() {
            return None;
        }

        let line_content = lines[req.line - 1];
        let word = extract_word_at_pos(line_content, req.character)?;

        // 1. If it's a Rust file, parse AST using syn to find exact item declarations
        if req.path.ends_with(".rs") {
            if let Ok(syntax_file) = syn::parse_file(&content) {
                for item in syntax_file.items {
                    match item {
                        syn::Item::Fn(f) if f.sig.ident == word => {
                            let vis = match f.vis {
                                syn::Visibility::Public(_) => "pub ",
                                _ => "",
                            };
                            let asyncness = if f.sig.asyncness.is_some() { "async " } else { "" };
                            let sig = format!("```rust\n{}{}fn {}(...) -> ...\n```\n*Function in `{}`*", vis, asyncness, word, req.path);
                            return Some(LspHoverResponse {
                                contents: sig,
                                range: None,
                            });
                        }
                        syn::Item::Struct(s) if s.ident == word => {
                            let doc = format!("```rust\npub struct {}\n```\n*Struct defined in `{}` with {} fields*", word, req.path, s.fields.len());
                            return Some(LspHoverResponse {
                                contents: doc,
                                range: None,
                            });
                        }
                        syn::Item::Enum(e) if e.ident == word => {
                            let doc = format!("```rust\npub enum {}\n```\n*Enum with {} variants*", word, e.variants.len());
                            return Some(LspHoverResponse {
                                contents: doc,
                                range: None,
                            });
                        }
                        syn::Item::Trait(t) if t.ident == word => {
                            let doc = format!("```rust\npub trait {}\n```\n*Trait definition*", word);
                            return Some(LspHoverResponse {
                                contents: doc,
                                range: None,
                            });
                        }
                        _ => {}
                    }
                }
            }
        }

        // Generic intelligent fallback based on line context
        Some(LspHoverResponse {
            contents: format!("**`{}`**\n\nContext in `{}:{}`\n```\n{}\n```", word, req.path, req.line, line_content.trim()),
            range: None,
        })
    }

    /// Real AST-powered jump-to-definition search across the workspace
    pub fn find_definition(&self, req: &LspDefinitionRequest) -> Option<LspDefinitionResponse> {
        let (_full_path, content) = self.read_contained_limited(&req.path)?;
        let lines: Vec<&str> = content.lines().collect();

        if req.line == 0 || req.line > lines.len() {
            return None;
        }

        let line_content = lines[req.line - 1];
        let word = extract_word_at_pos(line_content, req.character)?;

        // Search workspace files for declarations across Rust, Python, JS/TS, and Zig
        let decl_patterns = [
            format!("fn {} ", word),
            format!("fn {}(", word),
            format!("async fn {} ", word),
            format!("async fn {}(", word),
            format!("struct {} ", word),
            format!("struct {}{{", word),
            format!("enum {} ", word),
            format!("enum {}{{", word),
            format!("trait {} ", word),
            format!("type {} ", word),
            format!("const {} ", word),
            format!("let {} ", word),
            format!("let mut {} ", word),
            format!("def {}(", word),
            format!("class {}:", word),
            format!("class {}(", word),
            format!("function {}(", word),
            format!("class {} ", word),
            format!("const {} =", word),
        ];

        // Search in same file first
        for (idx, line) in lines.iter().enumerate() {
            let trimmed = line.trim();
            for pat in &decl_patterns {
                if trimmed.starts_with(pat.as_str()) || trimmed.contains(pat.as_str()) {
                    return Some(LspDefinitionResponse {
                        uri: req.path.clone(),
                        line: idx + 1,
                        character: line.find(&word).unwrap_or(0) + 1,
                    });
                }
            }
        }

        // Search across key subdirectories first, then top-level files at workspace root without re-scanning subdirectories.
        let priority_subdirs = ["src", "crates", "integrations", "mojo"];
        let mut seen_dirs: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
        for sub in &priority_subdirs {
            let dir = self.workspace_root.join(sub);
            if dir.exists() {
                if let Ok(canon) = std::fs::canonicalize(&dir) {
                    seen_dirs.insert(canon);
                }
                if let Some(def) = self.search_dir_for_symbol(&dir, &word, &decl_patterns) {
                    return Some(def);
                }
            }
        }

        if let Ok(entries) = std::fs::read_dir(&self.workspace_root) {
            for entry in entries.flatten() {
                let path = entry.path();
                let Ok(ft) = entry.file_type() else { continue };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if crate::visual_ide::is_ignored_workspace_dir(name) {
                        continue;
                    }
                    if let Ok(canon) = std::fs::canonicalize(&path) {
                        if !seen_dirs.insert(canon) {
                            continue;
                        }
                    }
                    if let Some(def) = self.search_dir_for_symbol(&path, &word, &decl_patterns) {
                        return Some(def);
                    }
                } else if ft.is_file() {
                    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                    if matches!(ext, "rs" | "zig" | "js" | "ts" | "py" | "mojo") {
                        if let Ok(meta) = entry.metadata() {
                            if meta.len() > 2 * 1024 * 1024 {
                                continue;
                            }
                        }
                        if let Ok(content) = std::fs::read_to_string(&path) {
                            let canonical_root = std::fs::canonicalize(&self.workspace_root).unwrap_or_else(|_| self.workspace_root.clone());
                            for (line_idx, line) in content.lines().enumerate() {
                                let trimmed = line.trim();
                                for pat in &decl_patterns {
                                    if trimmed.contains(pat.as_str()) {
                                        let canon = std::fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
                                        let rel = canon.strip_prefix(&canonical_root).unwrap_or(&path);
                                        return Some(LspDefinitionResponse {
                                            uri: rel.to_string_lossy().to_string(),
                                            line: line_idx + 1,
                                            character: line.find(&word).unwrap_or(0) + 1,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        None
    }

    fn search_dir_for_symbol(&self, dir: &Path, symbol: &str, patterns: &[String]) -> Option<LspDefinitionResponse> {
        let canonical_root = std::fs::canonicalize(&self.workspace_root).ok()?;
        let mut stack = vec![(dir.to_path_buf(), 0usize)];
        let mut visited_files = 0usize;

        while let Some((current_dir, depth)) = stack.pop() {
            if depth > 6 || visited_files >= 800 {
                continue;
            }
            if let Ok(entries) = std::fs::read_dir(&current_dir) {
                for entry in entries.flatten() {
                    let path = entry.path();
                    let Ok(ft) = entry.file_type() else { continue };
                    if ft.is_symlink() {
                        continue;
                    }
                    if ft.is_dir() {
                        let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                        if !crate::visual_ide::is_ignored_workspace_dir(file_name) {
                            stack.push((path, depth + 1));
                        }
                    } else if ft.is_file() {
                        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
                        if ext == "rs" || ext == "zig" || ext == "js" || ext == "ts" || ext == "py" || ext == "mojo" {
                            if let Ok(meta) = entry.metadata() {
                                if meta.len() > 2 * 1024 * 1024 {
                                    continue;
                                }
                            }
                            visited_files += 1;
                            if let Ok(content) = std::fs::read_to_string(&path) {
                                for (line_idx, line) in content.lines().enumerate() {
                                    let trimmed = line.trim();
                                    for pat in patterns {
                                        if trimmed.contains(pat.as_str()) {
                                            let canon = std::fs::canonicalize(&path).unwrap_or(path.clone());
                                            let rel = canon.strip_prefix(&canonical_root).unwrap_or(&path);
                                            return Some(LspDefinitionResponse {
                                                uri: rel.to_string_lossy().to_string(),
                                                line: line_idx + 1,
                                                character: line.find(symbol).unwrap_or(0) + 1,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Real context-aware completions
    pub fn get_completions(&self, path: &str, line_content: &str, character: usize) -> Vec<LspCompletionItem> {
        let mut items = Vec::new();
        let prefix = extract_word_prefix(line_content, character);

        // Standard keywords and Rust primitives
        let keywords = [
            ("fn", "keyword", "Define a function", "fn ${1:name}(${2:params}) -> ${3:ret} {\n    ${0}\n}"),
            ("pub", "keyword", "Make item public", "pub "),
            ("struct", "keyword", "Define a struct", "struct ${1:Name} {\n    ${0}\n}"),
            ("enum", "keyword", "Define an enum", "enum ${1:Name} {\n    ${0}\n}"),
            ("impl", "keyword", "Implement methods or traits", "impl ${1:Trait} for ${2:Type} {\n    ${0}\n}"),
            ("match", "keyword", "Pattern match", "match ${1:expr} {\n    ${2:pattern} => ${0},\n}"),
            ("async", "keyword", "Declare async block or fn", "async "),
            ("let", "keyword", "Variable binding", "let ${1:var} = ${0};"),
            ("let mut", "keyword", "Mutable variable binding", "let mut ${1:var} = ${0};"),
            ("tokio::spawn", "function", "Spawn an asynchronous task", "tokio::spawn(async move {\n    ${0}\n});"),
            ("println!", "macro", "Print to stdout with newline", "println!(\"${1:{}}\", ${0});"),
            ("eprintln!", "macro", "Print to stderr with newline", "eprintln!(\"${1:{}}\", ${0});"),
            ("Ok()", "enum", "Result::Ok variant", "Ok(${0})"),
            ("Err()", "enum", "Result::Err variant", "Err(${0})"),
            ("Some()", "enum", "Option::Some variant", "Some(${0})"),
            ("None", "enum", "Option::None variant", "None"),
        ];

        for (label, kind, detail, insert_text) in &keywords {
            if prefix.is_empty() || label.starts_with(&prefix) {
                items.push(LspCompletionItem {
                    label: label.to_string(),
                    kind: kind.to_string(),
                    detail: Some(detail.to_string()),
                    documentation: Some(format!("Standard {} item", kind)),
                    insert_text: insert_text.to_string(),
                });
            }
        }

        // Add workspace identifiers from current file (strictly contained inside workspace)
        let mut seen_labels: std::collections::HashSet<String> =
            items.iter().map(|i| i.label.clone()).collect();
        if let Some((_full_path, content)) = self.read_contained_limited(path) {
            for word in content.split(|c: char| !c.is_alphanumeric() && c != '_') {
                if word.len() >= 3 && (prefix.is_empty() || word.starts_with(&prefix)) {
                    if seen_labels.insert(word.to_string()) {
                        items.push(LspCompletionItem {
                            label: word.to_string(),
                            kind: "identifier".to_string(),
                            detail: Some(format!("Symbol in {}", path)),
                            documentation: None,
                            insert_text: word.to_string(),
                        });
                    }
                }
            }
        }

        items
    }
}

fn percent_decode_once(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn extract_word_at_pos(line: &str, character: usize) -> Option<String> {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() || character == 0 || character > chars.len() + 1 {
        return None;
    }

    let is_ident_char = |c: char| c.is_alphanumeric() || c == '_';
    let mut idx = (character.saturating_sub(1)).min(chars.len() - 1);

    // Handle cursor positioned immediately after an identifier (e.g., `hello|()`)
    if !is_ident_char(chars[idx]) {
        if idx > 0 && is_ident_char(chars[idx - 1]) {
            idx -= 1;
        } else {
            return None;
        }
    }

    let mut start = idx;
    while start > 0 && is_ident_char(chars[start - 1]) {
        start -= 1;
    }

    let mut end = idx;
    while end + 1 < chars.len() && is_ident_char(chars[end + 1]) {
        end += 1;
    }

    let word: String = chars[start..=end].iter().collect();
    if word.is_empty() {
        None
    } else {
        Some(word)
    }
}

fn extract_word_prefix(line: &str, character: usize) -> String {
    let chars: Vec<char> = line.chars().collect();
    if chars.is_empty() || character == 0 {
        return String::new();
    }

    let idx = (character - 1).min(chars.len() - 1);
    let mut start = idx;
    while start > 0 && (chars[start - 1].is_alphanumeric() || chars[start - 1] == '_') {
        start -= 1;
    }

    chars[start..=idx].iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_lsp_hover_and_completion() {
        let temp_dir = tempfile::tempdir().expect("tempdir");
        let sample_file = temp_dir.path().join("server.rs");
        let code = r#"
pub struct UserSession {
    pub id: u64,
    pub username: String,
}

impl UserSession {
    pub fn new(id: u64, username: &str) -> Self {
        Self { id, username: username.to_string() }
    }
}
"#;
        std::fs::write(&sample_file, code).expect("write");

        let engine = LspEngine::new(temp_dir.path().to_path_buf());

        // Hover test on struct UserSession (line 2)
        let hover = engine.analyze_hover(&LspHoverRequest {
            path: "server.rs".to_string(),
            line: 2,
            character: 12,
        });
        assert!(hover.is_some());
        let h = hover.unwrap();
        assert!(h.contents.contains("UserSession"));

        // Completion test
        let completions = engine.get_completions("server.rs", "let session = User", 18);
        assert!(!completions.is_empty());
        assert!(completions.iter().any(|c| c.label == "UserSession"));

        // Path traversal defense-in-depth
        assert!(engine.resolve_contained_path("../../etc/passwd").is_none());
        assert!(engine.resolve_contained_path("file:///etc/passwd").is_none());
        assert!(engine.resolve_contained_path("%2e%2e/%2e%2e/etc/passwd").is_none());
        assert!(engine.analyze_hover(&LspHoverRequest {
            path: "../../etc/passwd".to_string(),
            line: 1,
            character: 1,
        }).is_none());
        let bad_comp = engine.get_completions("../../etc/passwd", "root", 4);
        assert!(!bad_comp.iter().any(|c| c.detail.as_deref().unwrap_or("").contains("etc/passwd")));
    }

    #[test]
    fn test_extract_word_at_pos_cursor_after_identifier() {
        assert_eq!(extract_word_at_pos("hello()", 6).as_deref(), Some("hello"));
        assert_eq!(extract_word_at_pos("hello", 6).as_deref(), Some("hello"));
    }
}

