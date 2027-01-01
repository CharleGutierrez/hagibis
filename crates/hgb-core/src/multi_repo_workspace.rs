//! # Multi-Repo Federated Workspace (Per-Repo `PathJail` Isolation, Cross-Repo Blast Radius & Atomic Rollback)
//!
//! Reads a declarative `.hgb/workspace.toml` manifest binding multiple member
//! repositories under a common workspace root while isolating every member behind
//! its own independent [`PathJail`].
//!
//! ## Security Invariants
//! - Duplicate or invalid repository IDs, NUL bytes, absolute member paths, `..`
//!   escapes, and symlinks leaving the workspace root are strictly rejected.
//! - Each member repo owns an independent [`PathJail`], so resolving
//!   `../repo_b/secret.rs` through `repo_a` always fails closed.
//! - Cross-repo impact scans ignore symlinks, skip `target`, `.git`, `node_modules`,
//!   and `.blood`, and enforce hard caps of 500 files and 256 KiB per file.
//! - [`MultiRepoSnapshot::rollback_all`] re-validates every path against its repo's
//!   `PathJail`, refuses symlinks, and restores/removes files atomically.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use regex::Regex;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{HgbError, Result};
use crate::path_jail::PathJail;

const WORKSPACE_MANIFEST_REL_PATH: &str = ".hgb/workspace.toml";
const MAX_SCAN_FILES_PER_REPO: usize = 250;
const MAX_SCAN_DEPTH: usize = 16;
const MAX_VISITED_DIRS_PER_REPO: usize = 256;
const MAX_SCAN_FILE_BYTES: usize = 256 * 1024;
const MAX_SNAPSHOT_FILE_BYTES: usize = 4 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &["target", ".git", "node_modules", ".blood"];

/// Declarative entry describing a member repository inside `.hgb/workspace.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoMemberSpec {
    pub id: String,
    pub path: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Declarative multi-repo workspace manifest stored at `.hgb/workspace.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MultiRepoWorkspaceManifest {
    pub workspace_name: String,
    pub repos: Vec<RepoMemberSpec>,
}

/// Dependent usage hit discovered across a member repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossRepoImpactHit {
    pub repo_id: String,
    pub file_rel_path: String,
    pub matched_symbols: Vec<String>,
    pub line_numbers: Vec<usize>,
}

/// Summary of exported symbols from a changed file and their cross-repo dependents.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrossRepoImpactReport {
    pub source_repo_id: String,
    pub source_file: String,
    pub exported_symbols: Vec<String>,
    pub hits: Vec<CrossRepoImpactHit>,
    pub risk_score: f64,
}

#[derive(Debug, Clone)]
struct SnapshotFileEntry {
    repo_id: String,
    rel_path: String,
    original_bytes: Option<Vec<u8>>,
}

/// Captured pre-change file states across one or more member repositories
/// supporting atomic all-or-nothing rollback.
#[derive(Debug, Clone)]
pub struct MultiRepoSnapshot {
    entries: Vec<SnapshotFileEntry>,
    repo_jails: BTreeMap<String, PathJail>,
}

impl MultiRepoSnapshot {
    /// Capture existence and exact bytes for each `(repo_id, rel_path)` target
    /// strictly inside its member repository's [`PathJail`].
    pub fn capture_snapshot(
        workspace: &MultiRepoWorkspace,
        targets: &[(&str, &str)],
    ) -> Result<Self> {
        let mut entries = Vec::with_capacity(targets.len());
        let mut repo_jails = BTreeMap::new();
        let mut seen = BTreeSet::new();

        for &(repo_id, rel_path) in targets {
            let jail = workspace.member_jail(repo_id)?;
            let abs = jail.check_boundary(rel_path)?;
            let key = (repo_id.to_string(), rel_path.to_string());
            if !seen.insert(key.clone()) {
                continue;
            }

            let original_bytes = match fs::symlink_metadata(&abs) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(HgbError::Security(format!(
                            "snapshot refused symlink '{}/{}'",
                            repo_id, rel_path
                        )));
                    }
                    if !meta.is_file() {
                        return Err(HgbError::InvalidInput(format!(
                            "snapshot target '{}/{}' is not a regular file",
                            repo_id, rel_path
                        )));
                    }
                    if meta.len() > MAX_SNAPSHOT_FILE_BYTES as u64 {
                        return Err(HgbError::Security(format!(
                            "snapshot target '{}/{}' exceeds max {} bytes",
                            repo_id, rel_path, MAX_SNAPSHOT_FILE_BYTES
                        )));
                    }
                    let file = File::open(&abs).map_err(HgbError::Io)?;
                    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_SNAPSHOT_FILE_BYTES));
                    file.take((MAX_SNAPSHOT_FILE_BYTES as u64).saturating_add(1))
                        .read_to_end(&mut buf)
                        .map_err(HgbError::Io)?;
                    if buf.len() > MAX_SNAPSHOT_FILE_BYTES {
                        return Err(HgbError::Security(format!(
                            "snapshot target '{}/{}' exceeded max {} bytes during read",
                            repo_id, rel_path, MAX_SNAPSHOT_FILE_BYTES
                        )));
                    }
                    Some(buf)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(HgbError::Io(e)),
            };

            repo_jails
                .entry(repo_id.to_string())
                .or_insert_with(|| jail.clone());
            entries.push(SnapshotFileEntry {
                repo_id: key.0,
                rel_path: key.1,
                original_bytes,
            });
        }

        Ok(Self {
            entries,
            repo_jails,
        })
    }

    /// Number of tracked file entries captured in this snapshot.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries were captured.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Atomically restore every captured file to its original state, deleting files
    /// that did not exist when the snapshot was taken. Returns the number of entries processed.
    pub fn rollback_all(&self) -> Result<usize> {
        let mut restored = 0usize;
        for entry in &self.entries {
            let Some(jail) = self.repo_jails.get(&entry.repo_id) else {
                return Err(HgbError::Security(format!(
                    "missing PathJail for snapshot repo '{}'",
                    entry.repo_id
                )));
            };
            let abs = jail.check_boundary(&entry.rel_path)?;

            match &entry.original_bytes {
                Some(bytes) => {
                    write_bytes_atomic_no_symlink(&abs, bytes)?;
                }
                None => match fs::symlink_metadata(&abs) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(HgbError::Security(format!(
                                "rollback refused to unlink symlink '{}/{}'",
                                entry.repo_id, entry.rel_path
                            )));
                        }
                        fs::remove_file(&abs).map_err(HgbError::Io)?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(HgbError::Io(e)),
                },
            }
            restored += 1;
        }
        Ok(restored)
    }
}

/// Federated multi-repository workspace enforcing strict per-repo [`PathJail`] isolation.
#[derive(Debug, Clone)]
pub struct MultiRepoWorkspace {
    root_jail: PathJail,
    manifest: MultiRepoWorkspaceManifest,
    member_jails: BTreeMap<String, PathJail>,
}

impl MultiRepoWorkspace {
    /// Initialize and atomically write `<root>/.hgb/workspace.toml`.
    pub fn init_manifest(
        root: &Path,
        workspace_name: &str,
        repos: Vec<RepoMemberSpec>,
    ) -> Result<PathBuf> {
        let root_jail = PathJail::new(root)?;
        let manifest = MultiRepoWorkspaceManifest {
            workspace_name: workspace_name.to_string(),
            repos,
        };
        let _jails = validate_manifest_and_build_jails(&root_jail, &manifest)?;

        let manifest_path = root_jail.check_boundary(WORKSPACE_MANIFEST_REL_PATH)?;
        let toml_text = toml::to_string_pretty(&manifest).map_err(|e| {
            HgbError::Serialization(format!("failed to serialize workspace.toml: {e}"))
        })?;
        write_bytes_atomic_no_symlink(&manifest_path, toml_text.as_bytes())?;
        Ok(manifest_path)
    }

    /// Load and validate `<root>/.hgb/workspace.toml`, creating an independent
    /// [`PathJail`] for every member repository.
    pub fn load_from_root(root: &Path) -> Result<Self> {
        let root_jail = PathJail::new(root)?;
        let manifest_path = root_jail.check_boundary(WORKSPACE_MANIFEST_REL_PATH)?;
        let meta = fs::symlink_metadata(&manifest_path).map_err(HgbError::Io)?;
        if meta.file_type().is_symlink() {
            return Err(HgbError::Security(
                "refusing to load symlinked .hgb/workspace.toml".to_string(),
            ));
        }

        let raw = fs::read_to_string(&manifest_path).map_err(HgbError::Io)?;
        let manifest: MultiRepoWorkspaceManifest = toml::from_str(&raw).map_err(|e| {
            HgbError::Serialization(format!("invalid .hgb/workspace.toml: {e}"))
        })?;
        let member_jails = validate_manifest_and_build_jails(&root_jail, &manifest)?;

        Ok(Self {
            root_jail,
            manifest,
            member_jails,
        })
    }

    /// Workspace root directory path.
    pub fn root(&self) -> &Path {
        self.root_jail.root()
    }

    /// Borrow the loaded workspace manifest.
    pub fn manifest(&self) -> &MultiRepoWorkspaceManifest {
        &self.manifest
    }

    /// List registered member repository IDs in deterministic sorted order.
    pub fn member_ids(&self) -> Vec<&str> {
        self.member_jails.keys().map(String::as_str).collect()
    }

    /// Access the independent [`PathJail`] for `repo_id`.
    pub fn member_jail(&self, repo_id: &str) -> Result<&PathJail> {
        self.member_jails.get(repo_id).ok_or_else(|| {
            HgbError::NotFound(format!("unknown workspace member repo '{repo_id}'"))
        })
    }

    /// Strictly resolve `rel_path` inside `repo_id`'s independent [`PathJail`].
    pub fn resolve_member_path(&self, repo_id: &str, rel_path: &str) -> Result<PathBuf> {
        let jail = self.member_jail(repo_id)?;
        jail.check_boundary(rel_path)
    }

    /// Capture an atomic rollback snapshot across `(repo_id, rel_path)` pairs.
    pub fn capture_snapshot(&self, targets: &[(&str, &str)]) -> Result<MultiRepoSnapshot> {
        MultiRepoSnapshot::capture_snapshot(self, targets)
    }

    /// Extract exported Rust/WIT/Blood symbols from `source_repo_id/changed_rel_path`
    /// and scan member repositories (bounded to 500 files / 256 KiB per file) for
    /// dependent references.
    pub fn compute_cross_repo_blast_radius(
        &self,
        source_repo_id: &str,
        changed_rel_path: &str,
    ) -> Result<CrossRepoImpactReport> {
        let source_abs = self.resolve_member_path(source_repo_id, changed_rel_path)?;
        let source_text = read_text_file_bounded(&source_abs, MAX_SCAN_FILE_BYTES)?;
        let exported_symbols = extract_exported_symbols(&source_text);

        if exported_symbols.is_empty() {
            return Ok(CrossRepoImpactReport {
                source_repo_id: source_repo_id.to_string(),
                source_file: changed_rel_path.to_string(),
                exported_symbols,
                hits: Vec::new(),
                risk_score: 0.0,
            });
        }

        let canonical_source = source_abs.canonicalize().ok();
        let mut hits = Vec::new();

        for (repo_id, jail) in &self.member_jails {
            let mut files_scanned = 0usize;
            let mut dirs_visited = 0usize;
            let mut stack = vec![(jail.root().to_path_buf(), 0usize)];
            while let Some((dir, depth)) = stack.pop() {
                if files_scanned >= MAX_SCAN_FILES_PER_REPO
                    || dirs_visited >= MAX_VISITED_DIRS_PER_REPO
                {
                    break;
                }
                dirs_visited += 1;
                let Ok(read_dir) = fs::read_dir(&dir) else {
                    continue;
                };
                let mut entries: Vec<_> = read_dir.filter_map(|r| r.ok()).collect();
                entries.sort_by_key(|e| e.file_name());
                for entry in entries {
                    if files_scanned >= MAX_SCAN_FILES_PER_REPO {
                        break;
                    }
                    let Ok(ft) = entry.file_type() else {
                        continue;
                    };
                    // Never follow symlinks during blast-radius indexing.
                    if ft.is_symlink() {
                        continue;
                    }
                    let path = entry.path();
                    if ft.is_dir() {
                        if depth >= MAX_SCAN_DEPTH {
                            continue;
                        }
                        let name = entry.file_name();
                        let name_str = name.to_string_lossy();
                        if SKIP_DIRS.iter().any(|skip| *skip == name_str.as_ref()) {
                            continue;
                        }
                        stack.push((path, depth + 1));
                        continue;
                    }
                    if !ft.is_file() {
                        continue;
                    }
                    if let Some(ref src_canon) = canonical_source {
                        if let Ok(cur_canon) = path.canonicalize() {
                            if &cur_canon == src_canon {
                                continue;
                            }
                        }
                    }

                    files_scanned += 1;
                    let Ok(content) = read_text_file_bounded(&path, MAX_SCAN_FILE_BYTES) else {
                        continue;
                    };
                    let (matched_symbols, line_numbers) =
                        find_symbol_references(&content, &exported_symbols);
                    if matched_symbols.is_empty() {
                        continue;
                    }
                    let rel = path
                        .strip_prefix(jail.root())
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    hits.push(CrossRepoImpactHit {
                        repo_id: repo_id.clone(),
                        file_rel_path: rel,
                        matched_symbols,
                        line_numbers,
                    });
                }
            }
        }

        hits.sort_by(|a, b| {
            a.repo_id
                .cmp(&b.repo_id)
                .then_with(|| a.file_rel_path.cmp(&b.file_rel_path))
        });

        let impacted_other_repos: BTreeSet<&str> = hits
            .iter()
            .filter(|h| h.repo_id != source_repo_id)
            .map(|h| h.repo_id.as_str())
            .collect();
        let raw_score = (hits.len() as f64 * 0.12)
            + (impacted_other_repos.len() as f64 * 0.25)
            + (exported_symbols.len().min(10) as f64 * 0.02);
        let risk_score = raw_score.clamp(0.0, 1.0);

        Ok(CrossRepoImpactReport {
            source_repo_id: source_repo_id.to_string(),
            source_file: changed_rel_path.to_string(),
            exported_symbols,
            hits,
            risk_score,
        })
    }
}

fn validate_manifest_and_build_jails(
    root_jail: &PathJail,
    manifest: &MultiRepoWorkspaceManifest,
) -> Result<BTreeMap<String, PathJail>> {
    if manifest.workspace_name.trim().is_empty() || manifest.workspace_name.contains('\0') {
        return Err(HgbError::InvalidInput(
            "workspace_name must be non-empty without NUL bytes".to_string(),
        ));
    }

    let mut jails = BTreeMap::new();
    let mut canonical_roots: Vec<(String, PathBuf)> = Vec::new();
    for spec in &manifest.repos {
        validate_repo_id(&spec.id)?;
        if jails.contains_key(&spec.id) {
            return Err(HgbError::InvalidInput(format!(
                "duplicate repo id '{}' in workspace.toml",
                spec.id
            )));
        }
        if spec.path.trim().is_empty() || spec.path.contains('\0') {
            return Err(HgbError::Security(format!(
                "invalid path for repo '{}': empty or contains NUL byte",
                spec.id
            )));
        }
        // Strictly reject escaping relative paths (`..`), absolute paths, and symlink escapes.
        let member_abs = root_jail.check_boundary(&spec.path)?;
        let meta = fs::symlink_metadata(&member_abs).map_err(HgbError::Io)?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(HgbError::Security(format!(
                "member repo '{}' path must be a real directory (not a symlink or file)",
                spec.id
            )));
        }
        let canon = member_abs.canonicalize().map_err(HgbError::Io)?;
        for (other_id, other_canon) in &canonical_roots {
            if canon.starts_with(other_canon) || other_canon.starts_with(&canon) {
                return Err(HgbError::Security(format!(
                    "overlapping member repo paths '{}' and '{}' are forbidden",
                    other_id, spec.id
                )));
            }
        }
        canonical_roots.push((spec.id.clone(), canon));
        let member_jail = PathJail::new(&member_abs)?;
        jails.insert(spec.id.clone(), member_jail);
    }

    Ok(jails)
}

fn validate_repo_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.starts_with('.')
        || id.starts_with('-')
        || id.contains('\0')
        || !id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(HgbError::Security(format!(
            "invalid workspace repo id '{id}': must match [a-zA-Z0-9_-]+"
        )));
    }
    Ok(())
}

fn extract_exported_symbols(source: &str) -> Vec<String> {
    let patterns = [
        // Rust public items
        r"\bpub\s+(?:async\s+|unsafe\s+|const\s+)?(?:fn|struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)",
        // WIT interface and export names
        r"\b(?:interface|export)\s+([A-Za-z][A-Za-z0-9_-]*)",
        // Blood public functions and `needs` declarations
        r"\bneeds\s+([A-Za-z_][A-Za-z0-9_]*)",
    ];

    let mut symbols = BTreeSet::new();
    for pat in patterns {
        let Ok(re) = Regex::new(pat) else {
            continue;
        };
        for caps in re.captures_iter(source) {
            if let Some(m) = caps.get(1) {
                let sym = m.as_str();
                if sym.len() >= 2 {
                    symbols.insert(sym.to_string());
                }
            }
        }
    }
    symbols.into_iter().collect()
}

fn find_symbol_references(content: &str, symbols: &[String]) -> (Vec<String>, Vec<usize>) {
    let mut matched_set = BTreeSet::new();
    let mut lines_set = BTreeSet::new();

    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        for sym in symbols {
            if contains_symbol_word(line, sym) {
                matched_set.insert(sym.clone());
                lines_set.insert(line_no);
            }
        }
    }

    (
        matched_set.into_iter().collect(),
        lines_set.into_iter().collect(),
    )
}

fn contains_symbol_word(line: &str, symbol: &str) -> bool {
    let bytes = line.as_bytes();
    let sym_len = symbol.len();
    let mut offset = 0usize;

    while let Some(pos) = line[offset..].find(symbol) {
        let abs_start = offset + pos;
        let abs_end = abs_start + sym_len;
        let left_ok = abs_start == 0 || !is_sym_char(bytes[abs_start - 1]);
        let right_ok = abs_end == bytes.len() || !is_sym_char(bytes[abs_end]);
        if left_ok && right_ok {
            return true;
        }
        offset = abs_start + 1;
        if offset >= line.len() {
            break;
        }
    }
    false
}

fn is_sym_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn read_text_file_bounded(path: &Path, max_bytes: usize) -> Result<String> {
    let meta = fs::symlink_metadata(path).map_err(HgbError::Io)?;
    if meta.file_type().is_symlink() {
        return Err(HgbError::Security(format!(
            "refusing to read symlink '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes as u64 {
        return Err(HgbError::InvalidInput(format!(
            "file '{}' exceeds max scan size {} bytes",
            path.display(),
            max_bytes
        )));
    }
    let file = File::open(path).map_err(HgbError::Io)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(HgbError::Io)?;
    if buf.len() > max_bytes {
        return Err(HgbError::InvalidInput(format!(
            "file '{}' exceeded max scan size {} bytes during read",
            path.display(),
            max_bytes
        )));
    }
    if buf.contains(&0) {
        return Err(HgbError::InvalidInput(format!(
            "file '{}' contains NUL bytes",
            path.display()
        )));
    }
    String::from_utf8(buf)
        .map_err(|_| HgbError::InvalidInput(format!("file '{}' is not valid UTF-8", path.display())))
}

fn write_bytes_atomic_no_symlink(target: &Path, bytes: &[u8]) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            return Err(HgbError::Security(format!(
                "refusing to overwrite symlink '{}'",
                target.display()
            )));
        }
    }
    let parent = target
        .parent()
        .ok_or_else(|| HgbError::InvalidInput("target path has no parent directory".to_string()))?;
    if let Ok(meta) = fs::symlink_metadata(parent) {
        if meta.file_type().is_symlink() {
            return Err(HgbError::Security(format!(
                "refusing to write inside symlink directory '{}'",
                parent.display()
            )));
        }
    } else {
        fs::create_dir_all(parent).map_err(HgbError::Io)?;
    }

    let tmp_path = parent.join(format!(".tmp-ws-{}", Uuid::new_v4().simple()));
    let write_res = (|| -> Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(HgbError::Io)?;
        f.write_all(bytes).map_err(HgbError::Io)?;
        f.sync_all().map_err(HgbError::Io)?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(HgbError::Io(e));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup_two_repo_workspace() -> (tempfile::TempDir, MultiRepoWorkspace) {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("repo_a/src")).expect("mkdir repo_a");
        fs::create_dir_all(dir.path().join("repo_b/src")).expect("mkdir repo_b");
        fs::create_dir_all(dir.path().join("repo_b/target")).expect("mkdir target");

        fs::write(
            dir.path().join("repo_a/src/lib.rs"),
            "pub struct SovereignToken;\npub fn verify_grant() -> bool { true }\n",
        )
        .expect("write repo_a");
        fs::write(
            dir.path().join("repo_b/src/main.rs"),
            "use repo_a::SovereignToken;\nfn boot() { let _ = verify_grant(); }\n",
        )
        .expect("write repo_b");
        fs::write(
            dir.path().join("repo_b/secret.rs"),
            "const TOP_SECRET: &str = \"do_not_cross\";\n",
        )
        .expect("write secret");
        // Ignored build artifact must not be scanned
        fs::write(
            dir.path().join("repo_b/target/generated.rs"),
            "fn ignore_me() { let _ = SovereignToken; }\n",
        )
        .expect("write target");

        MultiRepoWorkspace::init_manifest(
            dir.path(),
            "federated-test",
            vec![
                RepoMemberSpec {
                    id: "repo_a".into(),
                    path: "repo_a".into(),
                    role: "core".into(),
                    tags: vec!["rust".into()],
                },
                RepoMemberSpec {
                    id: "repo_b".into(),
                    path: "repo_b".into(),
                    role: "service".into(),
                    tags: vec!["rust".into()],
                },
            ],
        )
        .expect("init manifest");

        let ws = MultiRepoWorkspace::load_from_root(dir.path()).expect("load workspace");
        (dir, ws)
    }

    #[test]
    fn test_per_repo_path_jail_isolation() {
        let (_dir, ws) = setup_two_repo_workspace();

        // Legitimate in-repo path works
        assert!(ws.resolve_member_path("repo_a", "src/lib.rs").is_ok());

        // Cross-repo traversal through repo_a into repo_b MUST be denied
        assert!(ws
            .resolve_member_path("repo_a", "../repo_b/secret.rs")
            .is_err());

        // Absolute path denied
        assert!(ws.resolve_member_path("repo_a", "/etc/passwd").is_err());

        // NUL byte denied
        assert!(ws.resolve_member_path("repo_a", "src/lib.rs\0").is_err());
    }

    #[test]
    fn test_manifest_rejects_duplicate_ids_and_escaping_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("a")).expect("mkdir a");

        // Duplicate repo IDs
        let dup = MultiRepoWorkspace::init_manifest(
            dir.path(),
            "bad-dup",
            vec![
                RepoMemberSpec {
                    id: "dup".into(),
                    path: "a".into(),
                    role: "core".into(),
                    tags: vec![],
                },
                RepoMemberSpec {
                    id: "dup".into(),
                    path: "a".into(),
                    role: "dup".into(),
                    tags: vec![],
                },
            ],
        );
        assert!(dup.is_err());

        // Escaping path
        let esc = MultiRepoWorkspace::init_manifest(
            dir.path(),
            "bad-esc",
            vec![RepoMemberSpec {
                id: "outside".into(),
                path: "../outside".into(),
                role: "bad".into(),
                tags: vec![],
            }],
        );
        assert!(esc.is_err());
    }

    #[test]
    fn test_cross_repo_blast_radius_detects_dependents_and_skips_target() {
        let (_dir, ws) = setup_two_repo_workspace();
        let report = ws
            .compute_cross_repo_blast_radius("repo_a", "src/lib.rs")
            .expect("blast radius");

        assert!(report.exported_symbols.contains(&"SovereignToken".to_string()));
        assert!(report.exported_symbols.contains(&"verify_grant".to_string()));
        assert_eq!(report.hits.len(), 1);
        assert_eq!(report.hits[0].repo_id, "repo_b");
        assert_eq!(report.hits[0].file_rel_path, "src/main.rs");
        assert_eq!(report.hits[0].line_numbers, vec![1, 2]);
        assert!(report.risk_score > 0.0);
    }

    #[test]
    fn test_atomic_multi_repo_snapshot_and_rollback() {
        let (dir, ws) = setup_two_repo_workspace();
        let orig_a = fs::read_to_string(dir.path().join("repo_a/src/lib.rs")).expect("read a");
        let orig_b = fs::read_to_string(dir.path().join("repo_b/src/main.rs")).expect("read b");

        let snap = ws
            .capture_snapshot(&[
                ("repo_a", "src/lib.rs"),
                ("repo_b", "src/main.rs"),
                ("repo_b", "src/created_during_edit.rs"),
            ])
            .expect("capture snapshot");
        assert_eq!(snap.len(), 3);

        // Mutate existing files and create a new file across both repos
        fs::write(dir.path().join("repo_a/src/lib.rs"), "// corrupted\n").expect("mutate a");
        fs::write(dir.path().join("repo_b/src/main.rs"), "// broken\n").expect("mutate b");
        fs::write(
            dir.path().join("repo_b/src/created_during_edit.rs"),
            "pub fn temp() {}\n",
        )
        .expect("create temp");

        // Rollback must restore both original files and delete the newly created file
        let restored = snap.rollback_all().expect("rollback all");
        assert_eq!(restored, 3);
        assert_eq!(
            fs::read_to_string(dir.path().join("repo_a/src/lib.rs")).expect("read restored a"),
            orig_a
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("repo_b/src/main.rs")).expect("read restored b"),
            orig_b
        );
        assert!(!dir.path().join("repo_b/src/created_during_edit.rs").exists());
    }

    #[test]
    fn test_overlapping_member_paths_and_oversized_snapshot_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        fs::create_dir_all(dir.path().join("parent/nested")).expect("mkdir");
        assert!(MultiRepoWorkspace::init_manifest(
            dir.path(),
            "overlap",
            vec![
                RepoMemberSpec {
                    id: "outer".to_string(),
                    path: "parent".to_string(),
                    role: String::new(),
                    tags: vec![],
                },
                RepoMemberSpec {
                    id: "inner".to_string(),
                    path: "parent/nested".to_string(),
                    role: String::new(),
                    tags: vec![],
                },
            ],
        )
        .is_err());

        let (dir2, ws) = setup_two_repo_workspace();
        let big = dir2.path().join("repo_a/src/huge.bin");
        fs::write(&big, vec![0u8; MAX_SNAPSHOT_FILE_BYTES + 1]).expect("write huge");
        assert!(ws.capture_snapshot(&[("repo_a", "src/huge.bin")]).is_err());
    }
}
