//! Microsoft Graph API v1.0 & Office.js Web Edit Client + Conflict Resolution.

use std::collections::{BTreeSet, HashMap};
use std::sync::Mutex;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::types::{
    ConflictPolicy, OfficeApp, OfficeBridgeError, OfficeDocumentRef, OfficeResult,
    OfficeSyncCommand,
};

/// Configuration for connecting to Microsoft Graph API (`https://graph.microsoft.com/v1.0`
/// or a local mock/relay endpoint) with offline graceful fallback.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeGraphConfig {
    pub graph_base_url: String,
    pub drive_id: String,
    pub bearer_token: Option<String>,
    pub request_timeout_ms: u64,
    pub force_offline: bool,
    pub use_in_memory_fallback_when_unconfigured: bool,
}

impl Default for OfficeGraphConfig {
    fn default() -> Self {
        let base_url = std::env::var("HGB_OFFICE_GRAPH_BASE_URL").unwrap_or_default();
        let bearer_token = std::env::var("HGB_OFFICE_GRAPH_TOKEN").ok();
        let drive_id = std::env::var("HGB_OFFICE_DRIVE_ID").unwrap_or_else(|_| "me".to_string());
        Self {
            use_in_memory_fallback_when_unconfigured: base_url.trim().is_empty(),
            graph_base_url: base_url,
            drive_id,
            bearer_token,
            request_timeout_ms: 4_000,
            force_offline: false,
        }
    }
}

/// Result returned by remote or mock Graph HTTP commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphCommitOutcome {
    pub etag: String,
    pub version: u64,
    pub content: String,
    pub conflict_detected: bool,
    pub conflict_resolution: String,
}

/// Resolves content conflicts deterministically using the requested `ConflictPolicy`.
pub fn resolve_document_conflict(
    local_content: &str,
    remote_content: &str,
    policy: ConflictPolicy,
) -> (String, String) {
    match policy {
        ConflictPolicy::KeepLocal | ConflictPolicy::PreferLatest => {
            (local_content.to_string(), "kept_local_revision".to_string())
        }
        ConflictPolicy::KeepRemote => (
            remote_content.to_string(),
            "accepted_remote_revision".to_string(),
        ),
        ConflictPolicy::AutoMergeSections => {
            if local_content == remote_content {
                return (local_content.to_string(), "identical_content".to_string());
            }
            // Preserve remote lines and append any new non-empty lines added locally.
            let mut merged: Vec<String> = remote_content.lines().map(|s| s.to_string()).collect();
            let remote_set: BTreeSet<String> = merged.iter().cloned().collect();
            for line in local_content.lines() {
                if !line.trim().is_empty() && !remote_set.contains(line) {
                    merged.push(line.to_string());
                }
            }
            (merged.join("\n"), "auto_merged_sections".to_string())
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct GraphItemResponse {
    #[serde(default)]
    id: String,
    #[serde(default, rename = "eTag")]
    etag: String,
    #[serde(default)]
    name: String,
    #[serde(default, rename = "webUrl")]
    web_url: String,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    version: Option<u64>,
}

/// Microsoft Graph & Office.js client supporting live HTTP Graph APIs, mock endpoints,
/// and built-in local state when no remote Graph endpoint is configured.
pub struct OfficeGraphClient {
    config: Mutex<OfficeGraphConfig>,
    http: Client,
    local_mirror: Mutex<HashMap<String, OfficeDocumentRef>>,
}

impl OfficeGraphClient {
    pub fn new(config: OfficeGraphConfig) -> Self {
        let timeout = Duration::from_millis(config.request_timeout_ms.max(250));
        let http = Client::builder()
            .timeout(timeout)
            .build()
            .unwrap_or_else(|_| Client::new());
        Self {
            config: Mutex::new(config),
            http,
            local_mirror: Mutex::new(HashMap::new()),
        }
    }

    pub fn set_force_offline(&self, offline: bool) {
        if let Ok(mut cfg) = self.config.lock() {
            cfg.force_offline = offline;
        }
    }

    pub fn active_document_count(&self) -> usize {
        self.local_mirror.lock().map(|m| m.len()).unwrap_or(0)
    }

    fn snapshot_config(&self) -> OfficeGraphConfig {
        self.config
            .lock()
            .map(|c| c.clone())
            .unwrap_or_else(|_| OfficeGraphConfig::default())
    }

    fn drive_prefix(cfg: &OfficeGraphConfig, drive_id: &str) -> String {
        let trimmed = cfg.graph_base_url.trim_end_matches('/');
        if drive_id.is_empty() || drive_id == "me" {
            format!("{}/me/drive", trimmed)
        } else {
            format!("{}/drives/{}", trimmed, drive_id)
        }
    }

    /// Opens / fetches document metadata from Microsoft Graph or updates the local Office.js mirror.
    pub async fn open_document(&self, mut doc: OfficeDocumentRef) -> OfficeResult<OfficeDocumentRef> {
        let cfg = self.snapshot_config();
        if cfg.force_offline {
            return Err(OfficeBridgeError::NetworkDropout(
                "Graph client forced offline during open".to_string(),
            ));
        }

        if cfg.graph_base_url.trim().is_empty() && cfg.use_in_memory_fallback_when_unconfigured {
            let mut mirror = self.local_mirror.lock().map_err(|_| {
                OfficeBridgeError::Storage("local mirror mutex poisoned".to_string())
            })?;
            let entry = mirror.entry(doc.document_id.clone()).or_insert_with(|| {
                if doc.etag.is_empty() {
                    doc.etag = format!("\"{}-v{}\"", doc.document_id, doc.version.max(1));
                }
                if doc.version == 0 {
                    doc.version = 1;
                }
                doc.clone()
            });
            return Ok(entry.clone());
        }

        let item_id = if doc.item_id.is_empty() {
            doc.document_id.as_str()
        } else {
            doc.item_id.as_str()
        };
        let url = format!(
            "{}/items/{}",
            Self::drive_prefix(&cfg, &doc.drive_id),
            item_id
        );
        let mut req = self.http.get(&url);
        if let Some(ref token) = cfg.bearer_token {
            req = req.bearer_auth(token);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| OfficeBridgeError::NetworkDropout(format!("Graph GET {}: {}", url, e)))?;
        let status = resp.status();
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            if status.is_server_error() {
                return Err(OfficeBridgeError::NetworkDropout(format!(
                    "Graph GET {} returned {}: {}",
                    url, status, body
                )));
            }
            return Err(OfficeBridgeError::GraphApiFailure {
                status: Some(status.as_u16()),
                message: body,
            });
        }

        let item: GraphItemResponse = resp.json().await.map_err(|e| {
            OfficeBridgeError::GraphApiFailure {
                status: Some(status.as_u16()),
                message: format!("invalid Graph JSON item response: {}", e),
            }
        })?;
        if !item.id.is_empty() {
            doc.item_id = item.id;
        }
        if !item.etag.is_empty() {
            doc.etag = item.etag;
        }
        if !item.name.is_empty() && doc.title.is_empty() {
            doc.title = item.name;
        }
        if !item.web_url.is_empty() {
            doc.web_url = item.web_url;
        }
        if let Some(c) = item.content {
            doc.last_content = c;
        }
        doc.version = item.version.unwrap_or_else(|| doc.version.max(1));

        if let Ok(mut mirror) = self.local_mirror.lock() {
            mirror.insert(doc.document_id.clone(), doc.clone());
        }
        Ok(doc)
    }

    /// Commits an Office document save via Microsoft Graph (`PUT /items/{id}/content`),
    /// resolving HTTP 412 ETag conflicts according to `cmd.conflict_policy`.
    pub async fn save_document(&self, cmd: &OfficeSyncCommand) -> OfficeResult<GraphCommitOutcome> {
        let cfg = self.snapshot_config();
        if cfg.force_offline {
            return Err(OfficeBridgeError::NetworkDropout(
                "Graph network unavailable (forced offline)".to_string(),
            ));
        }

        if cfg.graph_base_url.trim().is_empty() && cfg.use_in_memory_fallback_when_unconfigured {
            return self.save_in_memory_mirror(cmd);
        }

        let drive_id = cmd
            .drive_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&cfg.drive_id);
        let item_id = cmd
            .item_id
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(&cmd.document_id);
        let url = format!("{}/items/{}/content", Self::drive_prefix(&cfg, drive_id), item_id);

        let outcome = self.send_put_content(&cfg, &url, cmd, &cmd.content, &cmd.base_etag).await;
        match outcome {
            Ok(commit) => Ok(commit),
            Err(OfficeBridgeError::EtagConflict {
                remote_etag, ..
            }) => {
                // Fetch remote content and apply configured conflict resolution, then retry PUT.
                let remote_content = self.fetch_remote_content(&cfg, drive_id, item_id).await?;
                let (merged_content, resolution) =
                    resolve_document_conflict(&cmd.content, &remote_content, cmd.conflict_policy);
                let mut retried = self
                    .send_put_content(&cfg, &url, cmd, &merged_content, &remote_etag)
                    .await?;
                retried.conflict_detected = true;
                retried.conflict_resolution = resolution;
                Ok(retried)
            }
            Err(other) => Err(other),
        }
    }

    fn save_in_memory_mirror(&self, cmd: &OfficeSyncCommand) -> OfficeResult<GraphCommitOutcome> {
        let mut mirror = self.local_mirror.lock().map_err(|_| {
            OfficeBridgeError::Storage("local mirror mutex poisoned".to_string())
        })?;
        let existing = mirror.get(&cmd.document_id).cloned();
        let (final_content, conflict_detected, resolution, next_ver) = match existing {
            Some(ref doc)
                if !cmd.base_etag.is_empty()
                    && !doc.etag.is_empty()
                    && cmd.base_etag != doc.etag =>
            {
                let (merged, res) =
                    resolve_document_conflict(&cmd.content, &doc.last_content, cmd.conflict_policy);
                (merged, true, res, doc.version + 1)
            }
            Some(ref doc) => (cmd.content.clone(), false, "clean_commit".to_string(), doc.version + 1),
            None => (cmd.content.clone(), false, "created".to_string(), 1),
        };

        let digest = blake3::hash(final_content.as_bytes()).to_hex().to_string();
        let new_etag = format!("\"v{}-{}\"", next_ver, &digest[..12]);
        let title = cmd
            .title
            .clone()
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| default_title(&cmd.document_id, cmd.app));

        mirror.insert(
            cmd.document_id.clone(),
            OfficeDocumentRef {
                document_id: cmd.document_id.clone(),
                drive_id: cmd.drive_id.clone().unwrap_or_else(|| "me".to_string()),
                item_id: cmd.item_id.clone().unwrap_or_else(|| cmd.document_id.clone()),
                title,
                app: cmd.app,
                web_url: format!("https://onedrive.live.com/edit.aspx?doc={}", cmd.document_id),
                local_path: String::new(),
                etag: new_etag.clone(),
                version: next_ver,
                last_content: final_content.clone(),
            },
        );

        Ok(GraphCommitOutcome {
            etag: new_etag,
            version: next_ver,
            content: final_content,
            conflict_detected,
            conflict_resolution: resolution,
        })
    }

    async fn send_put_content(
        &self,
        cfg: &OfficeGraphConfig,
        url: &str,
        cmd: &OfficeSyncCommand,
        content: &str,
        if_match_etag: &str,
    ) -> OfficeResult<GraphCommitOutcome> {
        let mut req = self
            .http
            .put(url)
            .header("Content-Type", cmd.app.mime_type())
            .header("X-Hagibis-Office-App", cmd.app.protocol_scheme())
            .body(content.as_bytes().to_vec());
        if let Some(ref token) = cfg.bearer_token {
            req = req.bearer_auth(token);
        }
        if !if_match_etag.is_empty() {
            req = req.header("If-Match", if_match_etag);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| OfficeBridgeError::NetworkDropout(format!("Graph PUT {}: {}", url, e)))?;
        let status = resp.status();
        let remote_etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();

        if status.as_u16() == 412 {
            return Err(OfficeBridgeError::EtagConflict {
                document_id: cmd.document_id.clone(),
                local_etag: cmd.base_etag.clone(),
                remote_etag,
            });
        }
        if status.is_server_error() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OfficeBridgeError::NetworkDropout(format!(
                "Graph PUT {} returned {}: {}",
                url, status, body
            )));
        }
        if !status.is_success() {
            let body = resp.text().await.unwrap_or_default();
            return Err(OfficeBridgeError::GraphApiFailure {
                status: Some(status.as_u16()),
                message: body,
            });
        }

        let parsed: serde_json::Value = resp.json().await.unwrap_or_else(|_| json!({}));
        let new_etag = parsed
            .get("eTag")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if remote_etag.is_empty() {
                    let h = blake3::hash(content.as_bytes()).to_hex().to_string();
                    format!("\"v1-{}\"", &h[..12])
                } else {
                    remote_etag
                }
            });
        let version = parsed.get("version").and_then(|v| v.as_u64()).unwrap_or(1);

        if let Ok(mut mirror) = self.local_mirror.lock() {
            mirror.insert(
                cmd.document_id.clone(),
                OfficeDocumentRef {
                    document_id: cmd.document_id.clone(),
                    drive_id: cmd.drive_id.clone().unwrap_or_else(|| cfg.drive_id.clone()),
                    item_id: cmd.item_id.clone().unwrap_or_else(|| cmd.document_id.clone()),
                    title: cmd
                        .title
                        .clone()
                        .unwrap_or_else(|| default_title(&cmd.document_id, cmd.app)),
                    app: cmd.app,
                    web_url: parsed
                        .get("webUrl")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string(),
                    local_path: String::new(),
                    etag: new_etag.clone(),
                    version,
                    last_content: content.to_string(),
                },
            );
        }

        Ok(GraphCommitOutcome {
            etag: new_etag,
            version,
            content: content.to_string(),
            conflict_detected: false,
            conflict_resolution: "clean_commit".to_string(),
        })
    }

    async fn fetch_remote_content(
        &self,
        cfg: &OfficeGraphConfig,
        drive_id: &str,
        item_id: &str,
    ) -> OfficeResult<String> {
        let url = format!(
            "{}/items/{}/content",
            Self::drive_prefix(cfg, drive_id),
            item_id
        );
        let mut req = self.http.get(&url);
        if let Some(ref token) = cfg.bearer_token {
            req = req.bearer_auth(token);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| OfficeBridgeError::NetworkDropout(format!("Graph GET content {}: {}", url, e)))?;
        if !resp.status().is_success() {
            return Err(OfficeBridgeError::GraphApiFailure {
                status: Some(resp.status().as_u16()),
                message: "failed fetching remote revision for conflict resolution".to_string(),
            });
        }
        resp.text().await.map_err(|e| OfficeBridgeError::NetworkDropout(e.to_string()))
    }
}

fn default_title(document_id: &str, app: OfficeApp) -> String {
    let ext = match app {
        OfficeApp::Word => "docx",
        OfficeApp::Excel => "xlsx",
        OfficeApp::PowerPoint => "pptx",
    };
    format!("{}.{}", document_id, ext)
}
