//! Shared domain types for the Hagibis Microsoft Office 365 integration bridge.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Canonical WIT contract embedded at compile time for cross-layer schema checks.
pub const OFFICE365_WIT_SOURCE: &str = include_str!("../wit/office365-bridge.wit");

/// Errors returned by the Hagibis Microsoft Office 365 integration layer.
#[derive(Debug, Error)]
pub enum OfficeBridgeError {
    #[error("invalid Office URI or path: {0}")]
    InvalidUriOrPath(String),

    #[error("Microsoft Graph API request failed (status={status:?}): {message}")]
    GraphApiFailure {
        status: Option<u16>,
        message: String,
    },

    #[error("network dropout encountered during Office sync: {0}")]
    NetworkDropout(String),

    #[error("ETag conflict on document '{document_id}': local={local_etag}, remote={remote_etag}")]
    EtagConflict {
        document_id: String,
        local_etag: String,
        remote_etag: String,
    },

    #[error("storage / persistence error: {0}")]
    Storage(String),

    #[error("WIT component validation failed: {0}")]
    WitValidation(String),

    #[error("desktop launcher error: {0}")]
    DesktopLaunch(String),
}

pub type OfficeResult<T> = std::result::Result<T, OfficeBridgeError>;

/// Supported Microsoft 365 applications across Web (Office.js) and Desktop protocol schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OfficeApp {
    #[serde(alias = "ms-word", alias = "docx")]
    Word,
    #[serde(alias = "ms-excel", alias = "xlsx")]
    Excel,
    #[serde(rename = "powerpoint", alias = "power_point", alias = "ms-powerpoint", alias = "pptx")]
    PowerPoint,
}

impl OfficeApp {
    /// Returns the Microsoft Office URI scheme for desktop handoffs.
    pub fn protocol_scheme(self) -> &'static str {
        match self {
            Self::Word => "ms-word",
            Self::Excel => "ms-excel",
            Self::PowerPoint => "ms-powerpoint",
        }
    }

    /// Parses an application name or extension hint into `OfficeApp`.
    pub fn from_hint(hint: &str) -> Option<Self> {
        let lower = hint.trim().to_ascii_lowercase();
        if lower.contains("word") || lower.ends_with(".docx") || lower.ends_with(".doc") || lower == "ms-word" {
            Some(Self::Word)
        } else if lower.contains("excel") || lower.ends_with(".xlsx") || lower.ends_with(".csv") || lower == "ms-excel" {
            Some(Self::Excel)
        } else if lower.contains("powerpoint") || lower.contains("ppt") || lower.ends_with(".pptx") || lower == "ms-powerpoint" {
            Some(Self::PowerPoint)
        } else {
            None
        }
    }

    /// Returns MIME type used when uploading item contents through Microsoft Graph.
    pub fn mime_type(self) -> &'static str {
        match self {
            Self::Word => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            Self::Excel => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            Self::PowerPoint => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        }
    }
}

/// Originating execution surface for an Office operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditSurface {
    WebOfficeJs,
    DesktopHandler,
    OfflineQueued,
    CockpitWasm,
}

impl Default for EditSurface {
    fn default() -> Self {
        Self::WebOfficeJs
    }
}

/// Conflict resolution strategy when Graph ETag diverges from local base revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    PreferLatest,
    KeepLocal,
    KeepRemote,
    AutoMergeSections,
}

impl Default for ConflictPolicy {
    fn default() -> Self {
        Self::AutoMergeSections
    }
}

/// Office desktop URI open verb (`ofe|u|`, `ofv|u|`, `nft|u|`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DesktopOpenMode {
    #[serde(alias = "ofe", alias = "edit")]
    EditOfe,
    #[serde(alias = "ofv", alias = "view")]
    ViewOfv,
    #[serde(alias = "nft", alias = "template")]
    TemplateNft,
}

impl Default for DesktopOpenMode {
    fn default() -> Self {
        Self::EditOfe
    }
}

impl DesktopOpenMode {
    /// Returns the Microsoft Office URI command token.
    pub fn command_token(self) -> &'static str {
        match self {
            Self::EditOfe => "ofe",
            Self::ViewOfv => "ofv",
            Self::TemplateNft => "nft",
        }
    }
}

/// Adaptive circuit-breaker state matching `scripts/circuit-breaker-governor.sh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum CircuitBreakerState {
    Closed,
    HalfOpen,
    Open,
}

/// Descriptor for an Office 365 document stored in OneDrive/SharePoint or local workspace.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeDocumentRef {
    pub document_id: String,
    pub drive_id: String,
    pub item_id: String,
    pub title: String,
    pub app: OfficeApp,
    #[serde(default)]
    pub web_url: String,
    #[serde(default)]
    pub local_path: String,
    #[serde(default)]
    pub etag: String,
    #[serde(default)]
    pub version: u64,
    #[serde(default)]
    pub last_content: String,
}

/// Input command for synchronizing an Office document save via Office.js / Graph API.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeSyncCommand {
    pub document_id: String,
    pub app: OfficeApp,
    #[serde(default)]
    pub surface: EditSurface,
    pub content: String,
    #[serde(default)]
    pub base_etag: String,
    #[serde(default = "default_author")]
    pub author: String,
    #[serde(default)]
    pub conflict_policy: ConflictPolicy,
    #[serde(default = "default_tenant")]
    pub tenant_id: String,
    #[serde(default)]
    pub item_id: Option<String>,
    #[serde(default)]
    pub drive_id: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
}

fn default_author() -> String {
    "hagibis-agent".to_string()
}

fn default_tenant() -> String {
    "default".to_string()
}

/// Incremental diff snapshot stored in SQLite and indexed in LanceDB.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IncrementalDiffSnapshot {
    pub snapshot_id: String,
    pub document_id: String,
    pub app: OfficeApp,
    pub base_version: u64,
    pub new_version: u64,
    pub base_blake3: String,
    pub new_blake3: String,
    pub added_lines: usize,
    pub removed_lines: usize,
    pub unified_diff: String,
    pub vector_indexed: bool,
    pub created_at_ms: u64,
}

/// Receipt produced by opening, saving, or resolving conflicts on an Office document.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GraphSyncReceipt {
    pub document_id: String,
    pub new_etag: String,
    pub version: u64,
    pub surface: EditSurface,
    pub queued_offline: bool,
    pub conflict_detected: bool,
    pub conflict_resolution: String,
    pub diff_blake3: String,
    pub sync_latency_ms: f64,
    pub snapshot_id: String,
    pub resolved_content: String,
}

/// Desktop protocol handoff launch request managed by `hgb-daemon`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopLaunchRequest {
    pub document_id: String,
    pub app: OfficeApp,
    pub target_uri_or_path: String,
    #[serde(default)]
    pub mode: DesktopOpenMode,
    #[serde(default = "default_dry_run")]
    pub dry_run: bool,
}

fn default_dry_run() -> bool {
    true
}

/// Desktop protocol handoff audit receipt.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesktopLaunchReceipt {
    pub document_id: String,
    pub app: OfficeApp,
    pub protocol_uri: String,
    pub launched: bool,
    pub pid: u32,
    pub diagnostic: String,
}

/// Queued Office operation staged into the POSIX SHM SPSC ring and SQLite WAL store.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedOfficeOp {
    pub op_id: String,
    pub document_id: String,
    pub app: OfficeApp,
    pub command: OfficeSyncCommand,
    pub enqueued_at_ms: u64,
    pub attempts: u32,
}

/// Summary report returned after replaying queued offline edits.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReplayReport {
    pub replayed_count: u32,
    pub failed_count: u32,
    pub remaining_depth: u32,
    pub elapsed_ms: f64,
    pub last_error: String,
}

/// OpenTelemetry instrumentation span emitted for every Office operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeOtelSpan {
    pub trace_id: String,
    pub span_id: String,
    pub traceparent: String,
    pub operation: String,
    pub document_id: String,
    pub app: OfficeApp,
    pub surface: EditSurface,
    pub sync_latency_ms: f64,
    pub conflict_resolved: bool,
    pub queued_offline: bool,
    pub circuit_state: CircuitBreakerState,
    pub pid_output: f64,
    pub status_ok: bool,
    pub timestamp_iso: String,
}

/// Live summary exposed to `hgb-daemon`, MCP tools, and `hgb-cockpit-wasm`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeCockpitSnapshot {
    pub connected: bool,
    pub active_documents: usize,
    pub pending_offline_queue: usize,
    pub shm_ring_unread_bytes: usize,
    pub total_opens: u64,
    pub total_saves: u64,
    pub total_conflicts_resolved: u64,
    pub total_replayed: u64,
    pub total_desktop_launches: u64,
    pub last_sync_latency_ms: f64,
    pub ema_sync_latency_ms: f64,
    pub circuit_state: CircuitBreakerState,
    pub pid_output: f64,
    pub last_protocol_uri: String,
    pub recent_spans: Vec<OfficeOtelSpan>,
    pub wit_validated: bool,
    pub wit_interfaces: Vec<String>,
}

/// Report returned by validating `wit/office365-bridge.wit` via `wit-parser`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OfficeWitValidationReport {
    pub package_name: String,
    pub world_name: String,
    pub interfaces: Vec<String>,
    pub exported_functions: usize,
}
