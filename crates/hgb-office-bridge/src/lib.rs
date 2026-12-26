//! # Hagibis Microsoft Office 365 Integration Bridge (`hgb-office-bridge`)
//!
//! Coordinates:
//! - Office.js & Microsoft Graph API v1.0 web editing and cloud sync (`graph_client`)
//! - Microsoft Office Desktop URI protocol handler & safe launcher (`protocol_handler`)
//! - SPSC shared-memory ring buffer + SQLite WAL offline resilience queue (`resilience_queue`)
//! - Incremental diff snapshots + `hgb-storage` LanceDB vector indexing (`storage_sync`)
//! - OpenTelemetry span emission & adaptive PID circuit breaker telemetry (`telemetry_governor`)
//! - WASI 0.2 Component Model WIT schema verification (`validate_office_wit_contract`)

pub mod apex_context;
pub mod graph_client;
pub mod oss_drivers;
pub mod oss_governor;
pub mod oss_traits;
pub mod protocol_handler;
pub mod resilience_queue;
pub mod storage_sync;
pub mod telemetry_governor;
pub mod types;

use std::path::{Path, PathBuf};
use std::time::Instant;

use protocol_handler::DesktopLauncher;
use resilience_queue::OfficeResilienceQueue;
use storage_sync::OfficeStorageHook;
use telemetry_governor::OfficeTelemetryGovernor;
use wit_parser::{Resolve, SizeAlign, UnresolvedPackage, WorldItem};

pub use graph_client::{resolve_document_conflict, OfficeGraphClient, OfficeGraphConfig};
pub use oss_drivers::*;
pub use oss_governor::{
    validate_oss_office_wit_contract, OssSandboxAndGovernor, OSS_LIGHTWEIGHT_WAT_PARSER,
};
pub use oss_traits::*;
pub use types::*;

/// Validates `wit/office365-bridge.wit` using `wit-parser` and summarizes exported interfaces.
pub fn validate_office_wit_contract() -> OfficeResult<OfficeWitValidationReport> {
    validate_office_wit_source(OFFICE365_WIT_SOURCE)
}

/// Validates arbitrary Office 365 WIT source text via `wit_parser::UnresolvedPackage`.
pub fn validate_office_wit_source(wit_source: &str) -> OfficeResult<OfficeWitValidationReport> {
    let unresolved = UnresolvedPackage::parse(Path::new("office365-bridge.wit"), wit_source)
        .map_err(|e| OfficeBridgeError::WitValidation(format!("parse error: {:?}", e)))?;
    let mut resolve = Resolve::new();
    let pkg_id = resolve
        .push(unresolved)
        .map_err(|e| OfficeBridgeError::WitValidation(format!("resolve error: {:?}", e)))?;
    let mut sizes = SizeAlign::default();
    sizes.fill(&resolve);

    let pkg = &resolve.packages[pkg_id];
    let package_name = format!("{}", pkg.name);
    let mut interfaces: Vec<String> = pkg.interfaces.keys().cloned().collect();
    interfaces.sort();

    let mut exported_functions = 0usize;
    for &iface_id in pkg.interfaces.values() {
        exported_functions += resolve.interfaces[iface_id].functions.len();
    }

    let world_name = pkg
        .worlds
        .iter()
        .find(|(_, &wid)| {
            resolve.worlds[wid]
                .exports
                .values()
                .any(|item| matches!(item, WorldItem::Interface(_)))
        })
        .map(|(name, _)| name.clone())
        .unwrap_or_else(|| "office365-bridge-runtime".to_string());

    Ok(OfficeWitValidationReport {
        package_name,
        world_name,
        interfaces,
        exported_functions,
    })
}

/// Unified Microsoft Office 365 orchestrator managed by `hgb-daemon` or standalone callers.
pub struct OfficeBridgeEngine {
    runtime_dir: PathBuf,
    graph: OfficeGraphClient,
    launcher: DesktopLauncher,
    queue: OfficeResilienceQueue,
    storage: OfficeStorageHook,
    telemetry: OfficeTelemetryGovernor,
    wit_report: OfficeWitValidationReport,
    oss_registry: OssOfficeRegistry,
    oss_wit_report: OssWitValidationReport,
}

impl OfficeBridgeEngine {
    /// Initializes the Office 365 + Top 10 OSS Office engine with SQLite, SPSC SHM ring,
    /// LanceDB, Firecracker/Wasm sandboxes, Mojo PID governor, and OTel telemetry.
    pub fn open(runtime_dir: impl AsRef<Path>, graph_config: OfficeGraphConfig) -> OfficeResult<Self> {
        let rt = runtime_dir.as_ref().to_path_buf();
        let office_dir = rt.join("office365");
        let queue = OfficeResilienceQueue::open(&office_dir, "default")?;
        let storage = OfficeStorageHook::open(&rt)?;
        let wit_report = validate_office_wit_contract()?;
        let oss_wit_report = validate_oss_office_wit_contract()?;
        let oss_registry = OssOfficeRegistry::new(&rt);

        Ok(Self {
            runtime_dir: rt,
            graph: OfficeGraphClient::new(graph_config),
            launcher: DesktopLauncher::new(),
            queue,
            storage,
            telemetry: OfficeTelemetryGovernor::default(),
            wit_report,
            oss_registry,
            oss_wit_report,
        })
    }

    pub fn runtime_dir(&self) -> &Path {
        &self.runtime_dir
    }

    pub fn graph(&self) -> &OfficeGraphClient {
        &self.graph
    }

    pub fn queue(&self) -> &OfficeResilienceQueue {
        &self.queue
    }

    pub fn storage(&self) -> &OfficeStorageHook {
        &self.storage
    }

    pub fn telemetry(&self) -> &OfficeTelemetryGovernor {
        &self.telemetry
    }

    pub fn oss_registry(&self) -> &OssOfficeRegistry {
        &self.oss_registry
    }

    pub fn oss_wit_report(&self) -> &OssWitValidationReport {
        &self.oss_wit_report
    }

    /// Loads any of the Top 10 OSS Office documents, indexes into `hgb-storage` LanceDB,
    /// and emits an OTel telemetry span with circuit-breaker tracking.
    pub fn load_oss_document(
        &self,
        req: &OssLoadRequest,
    ) -> OfficeResult<(OssDocument, OfficeOtelSpan)> {
        let start = Instant::now();
        let drv = self.oss_registry.driver(req.software)?;
        let doc = drv.load_document(req)?;
        let app_hint = match doc.source_format {
            OssFormat::Ods | OssFormat::Xlsx | OssFormat::Csv | OssFormat::SocialCalc => {
                OfficeApp::Excel
            }
            OssFormat::Odp | OssFormat::Pptx => OfficeApp::PowerPoint,
            _ => OfficeApp::Word,
        };
        let _ = self.storage.record_diff_and_index(
            &doc.document_id,
            app_hint,
            &doc.title,
            &format!("\"{}\"", &doc.blake3_digest[..12.min(doc.blake3_digest.len())]),
            &doc.markdown_body,
            doc.software.canonical_id(),
        )?;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let span = self.telemetry.record_span(
            &format!("oss_{}_load", doc.software.canonical_id()),
            &doc.document_id,
            app_hint,
            EditSurface::WebOfficeJs,
            elapsed_ms,
            false,
            false,
            true,
            None,
        );
        Ok((doc, span))
    }

    /// Streams an OSS document into zero-copy Apache Arrow IPC + `"HGBF"` FlatBuffers chunks.
    pub fn stream_oss_arrow(
        &self,
        doc: &OssDocument,
        chunk_rows: usize,
    ) -> OfficeResult<Vec<OssStreamFrame>> {
        self.oss_registry
            .driver(doc.software)?
            .stream_chunks(doc, chunk_rows)
    }

    /// Exports an OSS document into target interchange format via its unified driver.
    pub fn export_oss_document(
        &self,
        doc: &OssDocument,
        target_format: OssFormat,
    ) -> OfficeResult<OssExportArtifact> {
        self.oss_registry
            .driver(doc.software)?
            .export_document(doc, target_format)
    }

    pub fn oss_catalog(&self) -> Vec<OssDriverCapabilities> {
        self.oss_registry.catalog()
    }

    pub fn oss_telemetry(&self) -> Vec<OssDriverTelemetry> {
        self.oss_registry.all_telemetry()
    }

    pub fn check_oss_resource_budget(
        &self,
        software: OssOfficeSoftware,
        mem_used_pct: f64,
        cpu_load_pct: f64,
        payload_bytes: u64,
    ) -> OssResourceBudgetDecision {
        self.oss_registry.governor().evaluate_resource_budget(
            software,
            mem_used_pct,
            cpu_load_pct,
            payload_bytes,
        )
    }

    /// Configures simulated offline mode cleanly for chaos & dropout testing.
    pub fn set_force_offline(&self, offline: bool) {
        self.graph.set_force_offline(offline);
    }

    /// Opens an Office 365 document via Graph / Office.js metadata lookup and records OTel telemetry.
    pub async fn open_document(
        &self,
        doc_ref: OfficeDocumentRef,
        surface: EditSurface,
    ) -> OfficeResult<(OfficeDocumentRef, OfficeOtelSpan)> {
        let start = Instant::now();
        let res = self.graph.open_document(doc_ref.clone()).await;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;

        match res {
            Ok(opened) => {
                let span = self.telemetry.record_span(
                    "document_open",
                    &opened.document_id,
                    opened.app,
                    surface,
                    elapsed_ms,
                    false,
                    false,
                    true,
                    None,
                );
                Ok((opened, span))
            }
            Err(err) => {
                let is_dropout = matches!(err, OfficeBridgeError::NetworkDropout(_));
                self.telemetry.record_span(
                    "document_open",
                    &doc_ref.document_id,
                    doc_ref.app,
                    surface,
                    elapsed_ms,
                    false,
                    is_dropout,
                    false,
                    None,
                );
                Err(err)
            }
        }
    }

    /// Saves an Office revision governed by an `EnterpriseContextHeader`, enforcing tenant
    /// isolation and stamping `enterprise_context` + `context_blake3` into `raft_proposal`.
    pub async fn save_document_governed(
        &self,
        cmd: OfficeSyncCommand,
        ctx: hgb_core::apex_governance::EnterpriseContextHeader,
    ) -> OfficeResult<(
        GraphSyncReceipt,
        serde_json::Value,
        OfficeOtelSpan,
        hgb_core::apex_governance::EnterpriseContextHeader,
    )> {
        ctx.validate()
            .map_err(|e| OfficeBridgeError::WitValidation(e.to_string()))?;
        if cmd.tenant_id != ctx.tenant_id {
            return Err(OfficeBridgeError::WitValidation(format!(
                "cross-tenant context mismatch: cmd='{}' ctx='{}'",
                cmd.tenant_id, ctx.tenant_id
            )));
        }
        let (receipt, mut raft_proposal, span) = self.save_document(cmd).await?;
        if let Some(obj) = raft_proposal.as_object_mut() {
            let meta = obj
                .entry("metadata".to_string())
                .or_insert_with(|| serde_json::json!({}));
            if let Some(meta_obj) = meta.as_object_mut() {
                meta_obj.insert(
                    "enterprise_context".to_string(),
                    serde_json::to_value(&ctx).unwrap_or_default(),
                );
                meta_obj.insert(
                    "context_blake3".to_string(),
                    serde_json::Value::String(ctx.canonical_digest()),
                );
            }
        }
        Ok((receipt, raft_proposal, span, ctx))
    }

    /// Saves an Office revision via Graph/Office.js, triggering incremental diff snapshots + LanceDB indexing,
    /// or queueing seamlessly into the SPSC/SQLite resilience spool on network dropout.
    pub async fn save_document(
        &self,
        cmd: OfficeSyncCommand,
    ) -> OfficeResult<(GraphSyncReceipt, serde_json::Value, OfficeOtelSpan)> {
        let start = Instant::now();
        let title = cmd
            .title
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{}.docx", cmd.document_id));

        match self.graph.save_document(&cmd).await {
            Ok(commit) => {
                let (snap, raft_proposal) = self.storage.record_diff_and_index(
                    &cmd.document_id,
                    cmd.app,
                    &title,
                    &commit.etag,
                    &commit.content,
                    &cmd.author,
                )?;
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                let span = self.telemetry.record_span(
                    "document_save",
                    &cmd.document_id,
                    cmd.app,
                    cmd.surface,
                    elapsed_ms,
                    commit.conflict_detected,
                    false,
                    true,
                    None,
                );
                let receipt = GraphSyncReceipt {
                    document_id: cmd.document_id,
                    new_etag: commit.etag,
                    version: commit.version,
                    surface: cmd.surface,
                    queued_offline: false,
                    conflict_detected: commit.conflict_detected,
                    conflict_resolution: commit.conflict_resolution,
                    diff_blake3: snap.new_blake3,
                    sync_latency_ms: elapsed_ms,
                    snapshot_id: snap.snapshot_id,
                    resolved_content: commit.content,
                };
                Ok((receipt, raft_proposal, span))
            }
            Err(OfficeBridgeError::NetworkDropout(reason)) => {
                let queued = self.queue.enqueue(&cmd, &reason)?;
                let offline_etag = format!("\"offline-{}\"", &queued.op_id);
                let (snap, raft_proposal) = self.storage.record_diff_and_index(
                    &cmd.document_id,
                    cmd.app,
                    &title,
                    &offline_etag,
                    &cmd.content,
                    &cmd.author,
                )?;
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                let span = self.telemetry.record_span(
                    "document_save",
                    &cmd.document_id,
                    cmd.app,
                    EditSurface::OfflineQueued,
                    elapsed_ms,
                    false,
                    true,
                    false,
                    None,
                );
                let receipt = GraphSyncReceipt {
                    document_id: cmd.document_id,
                    new_etag: offline_etag,
                    version: snap.new_version,
                    surface: EditSurface::OfflineQueued,
                    queued_offline: true,
                    conflict_detected: false,
                    conflict_resolution: format!("queued_offline:{}", queued.op_id),
                    diff_blake3: snap.new_blake3,
                    sync_latency_ms: elapsed_ms,
                    snapshot_id: snap.snapshot_id,
                    resolved_content: cmd.content,
                };
                Ok((receipt, raft_proposal, span))
            }
            Err(err) => {
                let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
                self.telemetry.record_span(
                    "document_save",
                    &cmd.document_id,
                    cmd.app,
                    cmd.surface,
                    elapsed_ms,
                    false,
                    false,
                    false,
                    None,
                );
                Err(err)
            }
        }
    }

    /// Resolves a conflicting local vs remote Office draft and persists the converged snapshot.
    pub async fn resolve_conflict(
        &self,
        document_id: &str,
        app: OfficeApp,
        local_content: &str,
        remote_content: &str,
        policy: ConflictPolicy,
    ) -> OfficeResult<(GraphSyncReceipt, serde_json::Value, OfficeOtelSpan)> {
        let start = Instant::now();
        let (merged, strategy) = resolve_document_conflict(local_content, remote_content, policy);
        let cmd = OfficeSyncCommand {
            document_id: document_id.to_string(),
            app,
            surface: EditSurface::WebOfficeJs,
            content: merged,
            base_etag: String::new(),
            author: "conflict-resolver".to_string(),
            conflict_policy: policy,
            tenant_id: "default".to_string(),
            item_id: None,
            drive_id: None,
            title: None,
        };
        let (mut receipt, raft_proposal, _) = self.save_document(cmd).await?;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        receipt.conflict_detected = true;
        receipt.conflict_resolution = strategy;
        receipt.sync_latency_ms = elapsed_ms;

        let span = self.telemetry.record_span(
            "conflict_resolve",
            document_id,
            app,
            EditSurface::WebOfficeJs,
            elapsed_ms,
            true,
            receipt.queued_offline,
            true,
            None,
        );
        Ok((receipt, raft_proposal, span))
    }

    /// Builds an Office desktop URI (`ms-word:ofe|u|...`, `ms-excel:...`) and executes optional handoff.
    pub fn launch_desktop(
        &self,
        req: &DesktopLaunchRequest,
    ) -> OfficeResult<(DesktopLaunchReceipt, OfficeOtelSpan)> {
        let start = Instant::now();
        let receipt = self.launcher.launch(req)?;
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let span = self.telemetry.record_span(
            "desktop_handoff",
            &req.document_id,
            req.app,
            EditSurface::DesktopHandler,
            elapsed_ms,
            false,
            false,
            true,
            Some(&receipt.protocol_uri),
        );
        Ok((receipt, span))
    }

    /// Replays queued offline mutations in FIFO order once Microsoft Graph connectivity recovers.
    pub async fn replay_offline_queue(&self, max_batch: usize) -> OfficeResult<ReplayReport> {
        let start = Instant::now();
        let pending = self.queue.peek_batch(max_batch)?;
        let mut replayed = 0u32;
        let mut failed = 0u32;
        let mut last_error = String::new();

        for op in pending {
            match self.graph.save_document(&op.command).await {
                Ok(commit) => {
                    self.queue.mark_replayed(&op.op_id)?;
                    let title = op
                        .command
                        .title
                        .clone()
                        .unwrap_or_else(|| format!("{}.docx", op.document_id));
                    let _ = self.storage.record_diff_and_index(
                        &op.document_id,
                        op.app,
                        &title,
                        &commit.etag,
                        &commit.content,
                        &op.command.author,
                    );
                    self.telemetry.record_span(
                        "offline_replay",
                        &op.document_id,
                        op.app,
                        EditSurface::OfflineQueued,
                        0.5,
                        commit.conflict_detected,
                        false,
                        true,
                        None,
                    );
                    replayed += 1;
                }
                Err(err) => {
                    let msg = err.to_string();
                    let _ = self.queue.mark_attempt_failed(&op.op_id, &msg);
                    last_error = msg;
                    failed += 1;
                    if matches!(err, OfficeBridgeError::NetworkDropout(_)) {
                        break;
                    }
                }
            }
        }

        Ok(ReplayReport {
            replayed_count: replayed,
            failed_count: failed,
            remaining_depth: self.queue.pending_count() as u32,
            elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            last_error,
        })
    }

    /// Builds live Office 365 status telemetry for `hgb-daemon` and `hgb-cockpit-wasm`.
    pub fn cockpit_snapshot(&self) -> OfficeCockpitSnapshot {
        let st = self.telemetry.stats();
        let pending = self.queue.pending_count();
        OfficeCockpitSnapshot {
            connected: st.circuit_state != CircuitBreakerState::Open && pending == 0,
            active_documents: self.graph.active_document_count(),
            pending_offline_queue: pending,
            shm_ring_unread_bytes: self.queue.shm_unread_bytes(),
            total_opens: st.total_opens,
            total_saves: st.total_saves,
            total_conflicts_resolved: st.total_conflicts_resolved,
            total_replayed: st.total_replayed,
            total_desktop_launches: st.total_desktop_launches,
            last_sync_latency_ms: st.last_latency_ms,
            ema_sync_latency_ms: st.ema_latency_ms,
            circuit_state: st.circuit_state,
            pid_output: st.pid_output,
            last_protocol_uri: st.last_protocol_uri,
            recent_spans: st.recent_spans,
            wit_validated: !self.wit_report.interfaces.is_empty(),
            wit_interfaces: self.wit_report.interfaces.clone(),
        }
    }
}
