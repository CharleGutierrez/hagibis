//! # Native Model Context Protocol (MCP) Server-Sent Events (SSE) Server
//!
//! Exposes a fully compliant Model Context Protocol (MCP) HTTP/SSE transport server.
//! Allows any MCP-compatible IDE (Cursor, Windsurf, Claude Desktop, Cline, Roo Code) to stream
//! tool outputs, vector searches, and WASM executions live directly into the coding environment.
//!
//! Specification:
//! - `GET /sse`: Connects client to Server-Sent Events stream, generates session UUID, emits
//!   `event: endpoint\ndata: /message?sessionId=<uuid>`, and holds open bi-directional channel.
//! - `POST /message?sessionId=<uuid>`: Handles JSON-RPC 2.0 messages (`initialize`, `tools/list`,
//!   `tools/call`), streaming progress chunks and intermediate telemetry over the active SSE stream.

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::mpsc::{self, Sender};
use tokio::sync::RwLock;

use axum::extract::{Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use futures_util::stream::{self, Stream};
use serde::{Deserialize, Serialize};

use hgb_core::HagibisMcpServer;

/// Default port for the Hagibis MCP SSE server
pub const DEFAULT_MCP_SSE_PORT: u16 = 8083;

/// Resolve the path for the MCP auth token file (~/.hgb/mcp_auth_token)
pub fn auth_token_path() -> PathBuf {
    if let Ok(path) = std::env::var("HGB_MCP_AUTH_TOKEN_PATH") {
        PathBuf::from(path)
    } else if let Ok(home) = std::env::var("HOME") {
        PathBuf::from(home).join(".hgb").join("mcp_auth_token")
    } else {
        PathBuf::from(".hgb").join("mcp_auth_token")
    }
}

/// Generate a 256-bit cryptographically secure hex token (32 bytes = 64 hex characters).
/// Fails closed to an empty string if OS entropy is unavailable (which auth rejects).
pub fn generate_256bit_hex_token() -> String {
    crate::control_plane_auth::generate_csprng_hex_token().unwrap_or_default()
}

/// Load existing 256-bit hex token or generate and save with 0600 permissions
pub fn get_or_create_auth_token() -> std::io::Result<String> {
    if let Ok(env_token) = std::env::var("HGB_MCP_AUTH_TOKEN") {
        let trimmed = env_token.trim().to_string();
        if !trimmed.is_empty() {
            return Ok(trimmed);
        }
    }

    let path = auth_token_path();
    get_or_create_auth_token_at(&path)
}

/// Explicit-path token loader/creator (atomic `0600` + `O_NOFOLLOW` + CSPRNG).
pub fn get_or_create_auth_token_at(path: &Path) -> std::io::Result<String> {
    crate::control_plane_auth::load_or_create_csprng_token_0600(path)
}

/// Query parameters for POST /message
#[derive(Debug, Deserialize)]
pub struct MessageQuery {
    #[serde(rename = "sessionId")]
    pub session_id: Option<String>,
    pub profile: Option<String>,
}

/// Status telemetry for the MCP SSE server
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpSseServerStatus {
    pub bind_addr: String,
    pub active_sse_sessions: usize,
    pub total_connections: u64,
    pub total_messages_received: u64,
    pub total_events_streamed: u64,
    pub tools_count: usize,
}

/// Shared internal state for the MCP SSE server
pub struct McpSseState {
    pub workspace_root: PathBuf,
    pub sessions: Arc<RwLock<HashMap<String, Sender<Event>>>>,
    pub total_connections: AtomicU64,
    pub total_messages: AtomicU64,
    pub total_streamed_events: AtomicU64,
    pub mcp_server: Arc<HagibisMcpServer>,
    pub port: u16,
    pub auth_token: String,
    pub dynamic_registry: Arc<std::sync::RwLock<Option<Arc<crate::dynamic_mcp_registry::DynamicMcpRegistry>>>>,
    pub semantic_cache: Arc<hgb_storage::semantic_response_cache::SemanticResponseCache>,
    pub ipc_governor: Arc<crate::dynatune_ipc_governor::DynatuneIpcGovernor>,
    pub tenant_manager: Arc<hgb_core::multitenant_wasm_sandbox::TenantSessionManager>,
    #[cfg(feature = "swarm-p2p")]
    pub swarm_orchestrator: Arc<std::sync::RwLock<Option<Arc<crate::distributed_swarm_orchestrator::DistributedSwarmOrchestrator>>>>,
    pub unified_hardware_loop: Arc<crate::unified_neural_hardware_loop::UnifiedNeuralHardwareLoop>,
    pub vector_memory_mesh: Arc<hgb_storage::vector_mcp_memory_mesh::VectorMcpMemoryMesh>,
    pub opencode_bridge: Arc<crate::opencode_bridge::OpencodeBridgeEngine>,
}

impl McpSseState {
    pub fn new<P: AsRef<Path>>(workspace_root: P, port: u16) -> Self {
        let auth_token = get_or_create_auth_token().unwrap_or_else(|_| generate_256bit_hex_token());
        Self::with_auth_token(workspace_root, port, auth_token)
    }

    pub fn with_auth_token<P: AsRef<Path>>(workspace_root: P, port: u16, auth_token: impl Into<String>) -> Self {
        let ws = workspace_root.as_ref().to_path_buf();
        let cache_db = ws.join(".hgb").join("semantic_cache.db");
        let semantic_cache = Arc::new(
            hgb_storage::semantic_response_cache::SemanticResponseCache::open(&cache_db, 10000, 0.92, 3600)
                .unwrap_or_else(|_| hgb_storage::semantic_response_cache::SemanticResponseCache::in_memory(10000, 0.92, 3600))
        );
        let mem_db = ws.join(".hgb").join("vector_memory.db");
        let vector_memory_mesh = Arc::new(
            hgb_storage::vector_mcp_memory_mesh::VectorMcpMemoryMesh::open_or_create(&mem_db)
                .unwrap_or_else(|_| hgb_storage::vector_mcp_memory_mesh::VectorMcpMemoryMesh::in_memory().expect("in-memory vector mesh"))
        );

        // Pre-warm and register dynamic skills and WASM plugins from plugins/wasm/
        let reloader = hgb_core::dynamic_skill_mcp_hot_reloader::DynamicSkillMcpHotReloader::new(
            ws.join("skills"),
            Some(ws.join("hagibis.mcp.json")),
            true,
        );
        let _ = reloader.scan_and_register_all();

        Self {
            workspace_root: ws.clone(),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            total_connections: AtomicU64::new(0),
            total_messages: AtomicU64::new(0),
            total_streamed_events: AtomicU64::new(0),
            mcp_server: Arc::new(HagibisMcpServer::new(ws.clone())),
            port,
            auth_token: auth_token.into(),
            dynamic_registry: Arc::new(std::sync::RwLock::new(None)),
            semantic_cache,
            ipc_governor: Arc::new(crate::dynatune_ipc_governor::DynatuneIpcGovernor::new()),
            tenant_manager: Arc::new(hgb_core::multitenant_wasm_sandbox::TenantSessionManager::new().unwrap_or_else(|_| {
                hgb_core::multitenant_wasm_sandbox::TenantSessionManager::with_base_root(ws.join(".hgb").join("tenants")).expect("tenant manager")
            })),
            #[cfg(feature = "swarm-p2p")]
            swarm_orchestrator: Arc::new(std::sync::RwLock::new(None)),
            unified_hardware_loop: crate::unified_neural_hardware_loop::UnifiedNeuralHardwareLoop::new(),
            vector_memory_mesh,
            opencode_bridge: Arc::new(crate::opencode_bridge::OpencodeBridgeEngine::new(ws)),
        }
    }

    pub async fn set_dynamic_registry(&self, reg: Arc<crate::dynamic_mcp_registry::DynamicMcpRegistry>) {
        let mut guard = self.dynamic_registry.write().unwrap();
        *guard = Some(reg);
    }

    pub fn set_dynamic_registry_sync(&self, reg: Arc<crate::dynamic_mcp_registry::DynamicMcpRegistry>) {
        let mut guard = self.dynamic_registry.write().unwrap();
        *guard = Some(reg);
    }

    /// Emit an SSE event to a specific session with backpressure protection & closed-session pruning.
    pub async fn emit_to_session(&self, session_id: &str, event: Event) -> bool {
        let mut closed = false;
        let sent = {
            let sessions = self.sessions.read().await;
            if let Some(tx) = sessions.get(session_id) {
                match tx.try_send(event) {
                    Ok(_) => {
                        self.total_streamed_events.fetch_add(1, Ordering::Relaxed);
                        true
                    }
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        tracing::warn!("SSE session {} channel full, dropping event due to slow consumer backpressure", session_id);
                        false
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        closed = true;
                        false
                    }
                }
            } else {
                false
            }
        };
        if closed {
            let mut sessions = self.sessions.write().await;
            sessions.remove(session_id);
        }
        sent
    }
}

/// The MCP SSE Server instance
pub struct McpSseServer {
    state: Arc<McpSseState>,
}

impl McpSseServer {
    pub fn new<P: AsRef<Path>>(workspace_root: P, port: u16) -> Self {
        Self {
            state: Arc::new(McpSseState::new(workspace_root, port)),
        }
    }

    pub fn with_auth_token<P: AsRef<Path>>(workspace_root: P, port: u16, auth_token: impl Into<String>) -> Self {
        Self {
            state: Arc::new(McpSseState::with_auth_token(workspace_root, port, auth_token)),
        }
    }

    pub fn state(&self) -> Arc<McpSseState> {
        Arc::clone(&self.state)
    }

    /// Construct Axum router for MCP SSE, Opencode Bridge & alerts with constant-time Bearer + loopback auth.
    pub fn create_router(state: Arc<McpSseState>) -> Router {
        let protected_routes = Router::new()
            .route("/sse", get(handle_sse_connect).post(handle_client_message_http))
            .route(
                "/mcp",
                get(handle_sse_connect)
                    .post(handle_client_message_http)
                    .delete(handle_mcp_session_delete),
            )
            .route("/message", post(handle_client_message_http).get(handle_sse_connect))
            .route("/api/v1/alerts", post(handle_security_alert))
            .route(
                "/v1/opencode/execute/stream",
                post(crate::opencode_bridge::handle_opencode_execute_stream),
            )
            .route(
                "/v1/opencode/execute/:idempotency_key",
                delete(crate::opencode_bridge::handle_opencode_cancel_execution),
            )
            .route(
                "/v1/opencode/status",
                get(crate::opencode_bridge::handle_opencode_status),
            )
            .route_layer(middleware::from_fn_with_state(
                Arc::clone(&state),
                require_bearer_auth,
            ));

        Router::new()
            .merge(protected_routes)
            .route("/status", get(handle_status))
            .with_state(state)
    }

    /// Launch the background MCP SSE HTTP server on localhost (127.0.0.1)
    pub async fn spawn_background(workspace_root: PathBuf, port: u16) -> tokio::task::JoinHandle<()> {
        let server = Self::new(workspace_root, port);
        let router = Self::create_router(server.state());
        let addr = SocketAddr::from(([127, 0, 0, 1], port));

        tokio::spawn(async move {
            if let Ok(listener) = tokio::net::TcpListener::bind(addr).await {
                let _ = axum::serve(listener, router).await;
            }
        })
    }

    /// Construct MCP SSE server pre-wired with DynamicMcpRegistry
    pub fn with_dynamic_registry<P: AsRef<Path>>(
        workspace_root: P,
        port: u16,
        dynamic_registry: Arc<crate::dynamic_mcp_registry::DynamicMcpRegistry>,
    ) -> Self {
        let state = Arc::new(McpSseState::new(workspace_root, port));
        state.set_dynamic_registry_sync(Arc::clone(&dynamic_registry));
        dynamic_registry.attach_sse_state_sync(Arc::clone(&state));
        Self { state }
    }

    /// Launch background MCP SSE HTTP server pre-wired with DynamicMcpRegistry
    pub async fn spawn_background_with_registry(
        workspace_root: PathBuf,
        port: u16,
        dynamic_registry: Arc<crate::dynamic_mcp_registry::DynamicMcpRegistry>,
    ) -> tokio::task::JoinHandle<()> {
        let server = Self::with_dynamic_registry(workspace_root, port, dynamic_registry);
        let router = Self::create_router(server.state());
        let addr = SocketAddr::from(([127, 0, 0, 1], port));

        tokio::spawn(async move {
            if let Ok(listener) = tokio::net::TcpListener::bind(addr).await {
                let _ = axum::serve(listener, router).await;
            }
        })
    }
}

/// Validate that an HTTP `Host` or `Origin` header references strictly loopback (`127.0.0.1`, `localhost`, `[::1]`)
/// with an optional valid port (`1..=65535`) and no trailing hostname/authority garbage.
pub fn is_loopback_header_value(raw: &str) -> bool {
    crate::control_plane_auth::is_strict_loopback_authority(raw)
}

/// Axum middleware enforcing loopback Host/Origin (anti-DNS-rebinding/CSRF) and
/// length-hiding constant-time Bearer auth (SHA-256 + `subtle::ConstantTimeEq`).
pub async fn require_bearer_auth(
    State(state): State<Arc<McpSseState>>,
    req: Request,
    next: Next,
) -> Result<Response, StatusCode> {
    crate::control_plane_auth::enforce_loopback_headers(req.headers())?;
    if state.auth_token.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if let Some(token) = crate::control_plane_auth::extract_bearer_or_ws_token(req.headers(), None) {
        if crate::control_plane_auth::constant_time_token_eq(&token, &state.auth_token) {
            return Ok(next.run(req).await);
        }
    }
    Err(StatusCode::UNAUTHORIZED)
}

/// RAII guard that immediately evicts an SSE session from `McpSseState::sessions`
/// when the client stream is dropped (preventing unbounded session map leaks).
struct SseSessionDropGuard {
    sessions: Arc<RwLock<HashMap<String, Sender<Event>>>>,
    session_id: String,
}

impl Drop for SseSessionDropGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.sessions.try_write() {
            guard.remove(&self.session_id);
        } else {
            let sessions = Arc::clone(&self.sessions);
            let id = self.session_id.clone();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                handle.spawn(async move {
                    let mut guard = sessions.write().await;
                    guard.remove(&id);
                });
            }
        }
    }
}

/// GET /sse - Establishes Server-Sent Events connection
async fn handle_sse_connect(
    State(state): State<Arc<McpSseState>>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let session_id = uuid::Uuid::new_v4().to_string();
    let (tx, rx) = mpsc::channel::<Event>(256);

    // Initial endpoint announcement per MCP SSE spec
    let endpoint_data = format!("/message?sessionId={}", session_id);
    let initial_event = Event::default().event("endpoint").data(endpoint_data);
    let _ = tx.try_send(initial_event);

    state.total_connections.fetch_add(1, Ordering::Relaxed);
    state.total_streamed_events.fetch_add(1, Ordering::Relaxed);

    // Register session
    {
        let mut sessions = state.sessions.write().await;
        sessions.insert(session_id.clone(), tx);
    }

    // RAII guard ensures immediate eviction on disconnect/stream drop.
    let drop_guard = SseSessionDropGuard {
        sessions: Arc::clone(&state.sessions),
        session_id,
    };

    let stream = stream::unfold((rx, drop_guard), |(mut rx, guard)| async move {
        rx.recv().await.map(|event| (Ok(event), (rx, guard)))
    });

    Sse::new(stream).keep_alive(KeepAlive::default())
}

/// DELETE /mcp - Terminates an MCP Streamable HTTP session and cancels its active executions.
async fn handle_mcp_session_delete(
    State(state): State<Arc<McpSseState>>,
    headers: HeaderMap,
    Query(query): Query<MessageQuery>,
) -> StatusCode {
    let session_id = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or(query.session_id)
        .unwrap_or_default();
    if session_id.is_empty() {
        return StatusCode::BAD_REQUEST;
    }
    let removed = {
        let mut sessions = state.sessions.write().await;
        sessions.remove(&session_id).is_some()
    };
    let cancelled = state.opencode_bridge.cancel_session_executions(&session_id);
    if removed || cancelled > 0 {
        StatusCode::NO_CONTENT
    } else {
        StatusCode::NOT_FOUND
    }
}

/// HTTP wrapper adding MCP `2025-03-26` `Mcp-Session-Id` header handling on top of `handle_client_message`.
async fn handle_client_message_http(
    State(state): State<Arc<McpSseState>>,
    headers: HeaderMap,
    Query(mut query): Query<MessageQuery>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let header_sid = headers
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if query.session_id.is_none() {
        query.session_id = header_sid.clone();
    }
    let is_init = body.get("method").and_then(|m| m.as_str()) == Some("initialize");
    let assigned_sid = if is_init {
        Some(
            query
                .session_id
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()),
        )
    } else {
        header_sid
    };

    let (status, json_body) = handle_client_message(State(state), Query(query), Json(body)).await;
    let mut resp = (status, json_body).into_response();
    if let Some(sid) = assigned_sid {
        if let Ok(hv) = HeaderValue::from_str(&sid) {
            resp.headers_mut().insert("mcp-session-id", hv);
        }
    }
    resp
}

/// POST /message?sessionId=<uuid> - Receives JSON-RPC 2.0 requests from MCP clients
pub async fn handle_client_message(
    State(state): State<Arc<McpSseState>>,
    Query(query): Query<MessageQuery>,
    Json(body): Json<serde_json::Value>,
) -> (StatusCode, Json<serde_json::Value>) {
    state.total_messages.fetch_add(1, Ordering::Relaxed);

    let id = body.get("id").cloned();
    let method = body.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let params = body.get("params").cloned().unwrap_or(serde_json::json!({}));

    let session_id = query.session_id.unwrap_or_default();

    match method {
        "initialize" => {
            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        },
                        "logging": {}
                    },
                    "serverInfo": {
                        "name": "hagibis-mcp-sse",
                        "version": "0.2.0"
                    }
                }
            });
            (StatusCode::OK, Json(resp))
        }

        "notifications/initialized" => {
            // MCP 2025-03-26 notification acknowledgement
            (StatusCode::ACCEPTED, Json(serde_json::json!({})))
        }

        "notifications/cancelled" => {
            let target_id = params
                .get("requestId")
                .or_else(|| params.get("idempotencyKey"))
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let mut cancelled = false;
            if let Some(tid) = target_id {
                cancelled = state.opencode_bridge.cancel_execution(tid);
            } else if !session_id.is_empty() {
                cancelled = state.opencode_bridge.cancel_session_executions(&session_id) > 0;
            }
            (StatusCode::ACCEPTED, Json(serde_json::json!({ "cancelled": cancelled })))
        }

        "ping" => {
            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            });
            (StatusCode::OK, Json(resp))
        }

        "tools/list" => {
            let profile_str = query.profile.as_deref().or_else(|| params.get("profile").and_then(|p| p.as_str()));
            let profile = hgb_core::HgbMcpProfile::from_str_opt(profile_str);
            let mut tools_val = HagibisMcpServer::list_tools_for_profile(profile);

            // Dynamically inject dynamic registry tools & prompt-driven tool creation interface
            if let Some(arr) = tools_val.as_array_mut() {
                arr.push(crate::multitenant_mcp_tool::MultitenantMcpTool::tool_definition());
                #[cfg(feature = "swarm-p2p")]
                for swarm_tool in crate::distributed_swarm_orchestrator::SwarmMcpTools::tool_definitions() {
                    arr.push(swarm_tool);
                }
                for auto_tool in crate::dynamic_mcp_registry::autonomous_mcp_self_healing_loop::AutonomousMcpSelfHealingLoop::tool_definitions() {
                    arr.push(auto_tool);
                }
                arr.push(serde_json::json!({
                    "name": "index_codebase_memory",
                    "description": "Recursively scans, extracts symbols/functions, chunks, computes IEEE-754 semantic embeddings, and stores codebase chunks into persistent Vector MCP Memory Mesh",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "target_dir": { "type": "string", "description": "Optional target directory or crate to index (defaults to workspace root)" },
                            "file_extensions": { "type": "array", "items": { "type": "string" }, "description": "File extensions to index (defaults to ['rs', 'py', 'toml', 'json', 'md', 'c', 'cpp', 'zig', 'ts', 'js'])" },
                            "max_files": { "type": "integer", "description": "Maximum number of files to process", "default": 500 },
                            "force_reindex": { "type": "boolean", "description": "Force reindexing of all matching files", "default": false },
                            "namespace": { "type": "string", "description": "Memory namespace to isolate indexed codebase", "default": "codebase" }
                        }
                    }
                }));
                arr.push(serde_json::json!({
                    "name": "semantic_memory_search",
                    "description": "Queries the persistent Vector MCP Memory Mesh using hybrid semantic vector similarity (HNSW / SIMD cosine) and lexical SQLite FTS5 matching",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "query": { "type": "string", "description": "Natural language or technical query to match semantically against memory mesh" },
                            "top_k": { "type": "integer", "description": "Maximum number of nearest neighbor results to return", "default": 10 },
                            "category": { "type": "string", "description": "Optional memory category filter: interaction, command_outcome, user_preference, code_context, past_fix_pattern, code_chunk" },
                            "namespace": { "type": "string", "description": "Optional namespace filter (e.g. codebase, developer_habits, default)" },
                            "min_score": { "type": "number", "description": "Minimum similarity score threshold (0.0 to 1.0)", "default": 0.0 },
                            "query_vector": { "type": "array", "items": { "type": "number" }, "description": "Optional dense f32 embedding vector for direct vector query" }
                        },
                        "required": ["query"]
                    }
                }));
                arr.push(serde_json::json!({
                    "name": "recall_developer_context",
                    "description": "Retrieves long-term developer context, learned habits, architectural rules, past fix patterns, and debugging sessions from persistent memory",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "topic": { "type": "string", "description": "Optional topic or concept to recall context for" },
                            "category": { "type": "string", "description": "Optional category filter: user_preference, past_fix_pattern, code_context, interaction, command_outcome" },
                            "limit": { "type": "integer", "description": "Maximum number of context memories to recall", "default": 5 }
                        }
                    }
                }));
                arr.push(serde_json::json!({
                    "name": "update_long_term_memory",
                    "description": "Records a new persistent long-term memory insight, developer habit, command outcome, or fix pattern into the Vector MCP Memory Mesh",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "category": { "type": "string", "description": "Category: user_preference, past_fix_pattern, code_context, interaction, command_outcome" },
                            "title": { "type": "string", "description": "Descriptive title or headline for the memory insight" },
                            "content": { "type": "string", "description": "Detailed body content, rule, error trace, or fix diff" },
                            "metadata": { "type": "object", "description": "Optional arbitrary JSON metadata key-value mapping" },
                            "symbols": { "type": "array", "items": { "type": "string" }, "description": "Associated code symbols (functions, structs, traits, classes)" },
                            "namespace": { "type": "string", "description": "Target memory namespace", "default": "default" }
                        },
                        "required": ["category", "title", "content"]
                    }
                }));
                arr.push(serde_json::json!({
                    "name": "hgb_mcp_request_tool",
                    "description": "On-demand prompt-driven WASM tool generation and dynamic hot-swapping into MCP registry",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "tool_name": { "type": "string", "description": "Unique identifier for the dynamic tool" },
                            "intent": { "type": "string", "description": "Natural language prompt or intent specifying tool behavior" },
                            "schema": { "type": "object", "description": "Optional JSON schema describing expected input arguments" }
                        },
                        "required": ["tool_name", "intent"]
                    }
                }));

                let reg_opt = state.dynamic_registry.read().unwrap().clone();
                if let Some(reg) = reg_opt {
                    let dynamic_tools = reg.list_tools_mcp_format().await;
                    for dt in dynamic_tools {
                        arr.push(dt);
                    }
                }
            }

            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": tools_val
                }
            });
            (StatusCode::OK, Json(resp))
        }

        "tools/call" => {
            let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or(serde_json::json!({}));
            let args_str = arguments.to_string();

            // Intercept multi-tenant WASM sandbox tool execution
            if tool_name == crate::multitenant_mcp_tool::MULTITENANT_WASM_TOOL_NAME {
                let (res_val, _is_error) = crate::multitenant_mcp_tool::MultitenantMcpTool::handle_tool_call(
                    &state,
                    &arguments,
                    &session_id,
                ).await;
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": res_val
                });
                return (StatusCode::OK, Json(resp));
            }

            // Intercept Distributed Swarm MicroVM tool calls
            #[cfg(feature = "swarm-p2p")]
            if tool_name == crate::distributed_swarm_orchestrator::SWARM_DISPATCH_TOOL_NAME {
                let orch_opt = state.swarm_orchestrator.read().unwrap().clone();
                let orch = match orch_opt {
                    Some(o) => o,
                    None => Arc::new(crate::distributed_swarm_orchestrator::DistributedSwarmOrchestrator::new(&state.workspace_root).unwrap()),
                };
                let (res_val, _is_err) = crate::distributed_swarm_orchestrator::SwarmMcpTools::handle_dispatch_tool_call(&orch, &arguments).await;
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": res_val
                });
                return (StatusCode::OK, Json(resp));
            } else if tool_name == crate::distributed_swarm_orchestrator::SWARM_TELEMETRY_TOOL_NAME {
                let orch_opt = state.swarm_orchestrator.read().unwrap().clone();
                let orch = match orch_opt {
                    Some(o) => o,
                    None => Arc::new(crate::distributed_swarm_orchestrator::DistributedSwarmOrchestrator::new(&state.workspace_root).unwrap()),
                };
                let (res_val, _is_err) = crate::distributed_swarm_orchestrator::SwarmMcpTools::handle_telemetry_tool_call(&orch, &arguments).await;
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": res_val
                });
                return (StatusCode::OK, Json(resp));
            }

            // Intercept Autonomous Self-Healing & Profiling Loop tools
            if tool_name == crate::dynamic_mcp_registry::autonomous_mcp_self_healing_loop::MCP_TOOL_SELF_HEALING_DIAGNOSE
                || tool_name == crate::dynamic_mcp_registry::autonomous_mcp_self_healing_loop::MCP_TOOL_PGO_TUNE_PASS
                || tool_name == crate::dynamic_mcp_registry::autonomous_mcp_self_healing_loop::MCP_TOOL_AUTO_PATCH_BOTTLENECK
            {
                let auto_loop = match crate::dynamic_mcp_registry::autonomous_mcp_self_healing_loop::AutonomousMcpSelfHealingLoop::new(&state.workspace_root) {
                    Ok(l) => l,
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Failed to initialize AutonomousMcpSelfHealingLoop: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                };

                match auto_loop.dispatch_tool(tool_name, &arguments).await {
                    Ok(res_val) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&res_val).unwrap_or_else(|_| res_val.to_string()) }],
                                "isError": false
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Error executing {}: {}", tool_name, e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                }
            }

            // Intercept Self-Evolving Agent Loop & Zero-Copy Vector Storage Federation tools
            if tool_name == "hgb_self_evolving_loop_trigger" {
                let auto_loop = match hgb_core::mcp_self_evolving_loop::SelfEvolvingAgentLoop::new(&state.workspace_root) {
                    Ok(l) => l,
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Failed to initialize SelfEvolvingAgentLoop: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                };

                let mode = arguments.get("mode").and_then(|v| v.as_str()).unwrap_or("single_cycle");
                let dry_run = mode == "dry_run";

                match auto_loop.run_cycle(dry_run) {
                    Ok(rep) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&rep).unwrap_or_default() }],
                                "isError": false
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Self-evolving loop error: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                }
            } else if tool_name == "hgb_self_evolving_loop_status" {
                let auto_loop = match hgb_core::mcp_self_evolving_loop::SelfEvolvingAgentLoop::new(&state.workspace_root) {
                    Ok(l) => l,
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Failed to initialize SelfEvolvingAgentLoop: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                };

                let status_val = auto_loop.export_status_json();
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&status_val).unwrap_or_default() }],
                        "isError": false
                    }
                });
                return (StatusCode::OK, Json(resp));
            } else if tool_name == "hgb_zero_copy_vector_federation" {
                let lance_dir = state.workspace_root.join(".hgb").join("zero_copy_lancedb");
                let dimension = 768usize;
                let engine = match hgb_storage::zero_copy_lancedb_mmap::ZeroCopyLanceDbMmapEngine::open_or_create(
                    &lance_dir.join("vectors.lance_mmap"),
                    dimension,
                    100_000,
                    hgb_storage::zero_copy_lancedb_mmap::ZeroCopyMetric::Cosine,
                ) {
                    Ok(e) => e,
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Failed to open ZeroCopyLanceDbMmapEngine: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                };

                let query_vec = if let Some(q_arr) = arguments.get("query_vector").and_then(|v| v.as_array()) {
                    let v: Vec<f32> = q_arr.iter().filter_map(|x| x.as_f64().map(|f| f as f32)).collect();
                    if v.len() == dimension { v } else { hgb_core::deterministic_semantic_embedding("query", dimension) }
                } else if let Some(q_txt) = arguments.get("query_text").and_then(|v| v.as_str()) {
                    hgb_core::deterministic_semantic_embedding(q_txt, dimension)
                } else {
                    vec![0.0f32; dimension]
                };

                let top_k = arguments.get("top_k").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
                let min_score = arguments.get("min_score").and_then(|v| v.as_f64()).unwrap_or(0.0) as f32;
                let partition = arguments.get("partition").and_then(|v| v.as_str()).map(|s| s.to_string());
                let federate = arguments.get("federate_edge").and_then(|v| v.as_bool()).unwrap_or(true);

                let options = hgb_storage::zero_copy_lancedb_mmap::ZeroCopyQueryOptions {
                    top_k,
                    min_similarity: min_score,
                    partition_filter: partition,
                    edge_node_filter: None,
                    federate_with_edge: federate,
                };

                let report = engine.search(&query_vec, &options);
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&report).unwrap_or_default() }],
                        "isError": false
                    }
                });
                return (StatusCode::OK, Json(resp));
            }

            // Intercept Vector MCP Memory Mesh tools (confined strictly via PathJail)
            if tool_name == "index_codebase_memory" || tool_name == "hgb_index_codebase_memory" {
                let target_dir_str = arguments.get("target_dir").and_then(|v| v.as_str()).unwrap_or(".");
                let jail = match hgb_core::path_jail::PathJail::new(&state.workspace_root) {
                    Ok(j) => j,
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("PathJail init failed: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                };
                let rel_candidate = if Path::new(target_dir_str).is_absolute() {
                    match Path::new(target_dir_str).strip_prefix(jail.root()) {
                        Ok(rel) => rel.to_string_lossy().to_string(),
                        Err(_) => {
                            let resp = serde_json::json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{ "type": "text", "text": format!("PathJail blocked target_dir outside workspace root: {}", target_dir_str) }],
                                    "isError": true
                                }
                            });
                            return (StatusCode::OK, Json(resp));
                        }
                    }
                } else {
                    target_dir_str.to_string()
                };
                let target_path = match jail.check_boundary(&rel_candidate) {
                    Ok(p) => p,
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("PathJail blocked target_dir: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                };

                let extensions = arguments.get("file_extensions")
                    .and_then(|v| v.as_array())
                    .map(|arr| arr.iter().filter_map(|e| e.as_str().map(|s| s.to_string())).collect())
                    .unwrap_or_else(|| hgb_storage::vector_mcp_memory_mesh::IndexOptions::default().extensions);

                let max_files = arguments
                    .get("max_files")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(500)
                    .clamp(1, 2000) as usize;
                let force_reindex = arguments.get("force_reindex").and_then(|v| v.as_bool()).unwrap_or(false);
                let namespace = arguments.get("namespace").and_then(|v| v.as_str()).unwrap_or("codebase").to_string();

                let opts = hgb_storage::vector_mcp_memory_mesh::IndexOptions {
                    extensions,
                    max_files,
                    chunk_size_lines: 40,
                    overlap_lines: 8,
                    namespace,
                    force_reindex,
                };

                match state.vector_memory_mesh.index_codebase(&target_path, &opts) {
                    Ok(report) => {
                        let resp_val = serde_json::json!({
                            "status": "success",
                            "indexed_files": report.indexed_files,
                            "total_chunks": report.total_chunks,
                            "extracted_symbols": report.extracted_symbols,
                            "duration_ms": report.duration_ms,
                            "errors": report.errors
                        });
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&resp_val).unwrap_or_default() }],
                                "isError": false
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Error indexing codebase: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                }
            } else if tool_name == "semantic_memory_search" || tool_name == "hgb_semantic_memory_search" {
                let query_str = arguments.get("query").and_then(|v| v.as_str()).unwrap_or("");
                let top_k = arguments.get("top_k").and_then(|v| v.as_u64()).unwrap_or(10) as usize;
                let category = arguments.get("category").and_then(|v| v.as_str());
                let namespace = arguments.get("namespace").and_then(|v| v.as_str());
                let min_score = arguments.get("min_score").and_then(|v| v.as_f64()).map(|s| s as f32);

                let filter = hgb_storage::vector_mcp_memory_mesh::MemoryFilter {
                    namespace: namespace.map(|n| n.to_string()),
                    category: category.map(|c| c.to_string()),
                    min_score,
                    ..Default::default()
                };

                let search_res = if let Some(q_vec) = arguments.get("query_vector").and_then(|v| v.as_array()) {
                    let f32_vec: Vec<f32> = q_vec.iter().filter_map(|x| x.as_f64().map(|f| f as f32)).collect();
                    if !f32_vec.is_empty() {
                        state.vector_memory_mesh.search_semantic_memory(&f32_vec, top_k, Some(&filter))
                    } else {
                        state.vector_memory_mesh.search_by_text(query_str, top_k, Some(&filter))
                    }
                } else {
                    state.vector_memory_mesh.search_by_text(query_str, top_k, Some(&filter))
                };

                match search_res {
                    Ok(results) => {
                        let formatted_hits: Vec<serde_json::Value> = results.into_iter().map(|hit| {
                            serde_json::json!({
                                "id": hit.item.id,
                                "title": hit.item.title,
                                "category": hit.item.category,
                                "namespace": hit.item.namespace,
                                "content": hit.item.content,
                                "symbols": hit.item.symbols,
                                "similarity_score": hit.similarity_score,
                                "combined_score": hit.combined_score,
                                "lexical_score": hit.lexical_score,
                                "snippet": hit.snippet,
                                "metadata": hit.item.metadata,
                                "access_count": hit.item.access_count
                            })
                        }).collect();

                        let resp_val = serde_json::json!({
                            "query": query_str,
                            "count": formatted_hits.len(),
                            "results": formatted_hits
                        });
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&resp_val).unwrap_or_default() }],
                                "isError": false
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Semantic memory search error: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                }
            } else if tool_name == "recall_developer_context" || tool_name == "hgb_recall_developer_context" {
                let topic = arguments.get("topic").and_then(|v| v.as_str());
                let category = arguments.get("category").and_then(|v| v.as_str());
                let limit = arguments.get("limit").and_then(|v| v.as_u64()).unwrap_or(5) as usize;

                match state.vector_memory_mesh.recall_developer_context(topic, category, limit) {
                    Ok(items) => {
                        let formatted: Vec<serde_json::Value> = items.into_iter().map(|item| {
                            serde_json::json!({
                                "id": item.id,
                                "title": item.title,
                                "category": item.category,
                                "namespace": item.namespace,
                                "content": item.content,
                                "symbols": item.symbols,
                                "metadata": item.metadata,
                                "access_count": item.access_count,
                                "updated_at": item.updated_at
                            })
                        }).collect();

                        let resp_val = serde_json::json!({
                            "topic": topic,
                            "category": category,
                            "recalled_items": formatted
                        });
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&resp_val).unwrap_or_default() }],
                                "isError": false
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Recall developer context error: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                }
            } else if tool_name == "update_long_term_memory" || tool_name == "hgb_update_long_term_memory" {
                let category = arguments.get("category").and_then(|v| v.as_str()).unwrap_or("general");
                let title = arguments.get("title").and_then(|v| v.as_str()).unwrap_or("Untitled Insight");
                let content = arguments.get("content").and_then(|v| v.as_str()).unwrap_or("");
                let metadata = arguments.get("metadata").cloned().unwrap_or(serde_json::json!({}));
                let symbols: Vec<String> = arguments.get("symbols")
                    .and_then(|v| v.as_array())
                    .map(|arr| arr.iter().filter_map(|s| s.as_str().map(|s| s.to_string())).collect())
                    .unwrap_or_default();
                let namespace = arguments.get("namespace").and_then(|v| v.as_str()).unwrap_or("default");

                let vector = hgb_core::deterministic_semantic_embedding(content, hgb_storage::vector_mcp_memory_mesh::DEFAULT_VECTOR_DIM);
                let item = hgb_storage::vector_mcp_memory_mesh::MemoryItem::new(category, title, content, vector)
                    .with_namespace(namespace)
                    .with_metadata(metadata)
                    .with_symbols(symbols);

                match state.vector_memory_mesh.insert_item(item.clone()) {
                    Ok(()) => {
                        let resp_val = serde_json::json!({
                            "status": "stored",
                            "id": item.id,
                            "category": item.category,
                            "namespace": item.namespace,
                            "title": item.title,
                            "updated_at": item.updated_at
                        });
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": serde_json::to_string_pretty(&resp_val).unwrap_or_default() }],
                                "isError": false
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                    Err(e) => {
                        let resp = serde_json::json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{ "type": "text", "text": format!("Error storing long-term memory: {}", e) }],
                                "isError": true
                            }
                        });
                        return (StatusCode::OK, Json(resp));
                    }
                }
            }

            // Intercept semantic cache inspection and purge tools directly
            if tool_name == "hgb_semantic_cache_stats" {
                let stats = state.semantic_cache.stats();
                let resp_str = serde_json::to_string_pretty(&stats).unwrap_or_default();
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": resp_str }],
                        "isError": false
                    }
                });
                return (StatusCode::OK, Json(resp));
            } else if tool_name == "hgb_semantic_cache_purge" {
                let purge_all = arguments.get("purge_all").and_then(|v| v.as_bool()).unwrap_or(false);
                let target_tool = arguments.get("tool_name").and_then(|v| v.as_str());

                let purged = if purge_all {
                    state.semantic_cache.purge_all()
                } else if let Some(t) = target_tool {
                    state.semantic_cache.purge_tool(t)
                } else {
                    state.semantic_cache.prune_expired()
                };

                let report = serde_json::json!({
                    "status": "purged",
                    "purged_entries": purged,
                    "purge_all": purge_all,
                    "target_tool": target_tool
                });
                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&report).unwrap_or_default() }],
                        "isError": false
                    }
                });
                return (StatusCode::OK, Json(resp));
            }

            // 1. Semantic cache lookup before dispatching
            let query_emb = hgb_core::deterministic_semantic_embedding(&args_str, 768);
            if let Some(cached) = state.semantic_cache.lookup_semantic(tool_name, &args_str, &query_emb, 0.92) {
                let sim = cached.similarity_score.unwrap_or(1.0);
                let saved_ms = cached.execution_duration_ms;

                // Emit SSE chunk with metadata tag
                if !session_id.is_empty() {
                    let meta_evt = Event::default().event("message").data(
                        serde_json::json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/message",
                            "params": {
                                "level": "info",
                                "logger": "semantic_cache",
                                "data": {
                                    "cached": true,
                                    "semantic_similarity": sim,
                                    "saved_ms": saved_ms
                                }
                            }
                        })
                        .to_string(),
                    );
                    state.emit_to_session(&session_id, meta_evt).await;
                }

                let resp = serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": cached.response_text
                            }
                        ],
                        "_meta": {
                            "cached": true,
                            "semantic_similarity": sim,
                            "saved_ms": saved_ms
                        },
                        "isError": false
                    }
                });
                return (StatusCode::OK, Json(resp));
            }

            let _ipc_lease = state.ipc_governor.acquire_lease(tool_name);
            let _governor_guard = hgb_core::dynatune_subsystem_fuse::DynatuneWorkloadGuard::acquire_for_workspace(
                &state.workspace_root,
                tool_name,
            );

            let exec_start = std::time::Instant::now();

            let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<(u32, String)>();
            let state_clone = Arc::clone(&state);
            let s_id = session_id.clone();
            let progress_token = params
                .get("_meta")
                .and_then(|m| m.get("progressToken"))
                .cloned()
                .unwrap_or_else(|| serde_json::json!(1));

            // Background task to pump granular progress notifications over SSE stream
            let progress_pump = tokio::spawn(async move {
                while let Some((pct, msg)) = progress_rx.recv().await {
                    if !s_id.is_empty() {
                        let evt = Event::default().event("message").data(
                            serde_json::json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {
                                    "progressToken": progress_token,
                                    "progress": pct,
                                    "total": 100,
                                    "message": msg
                                }
                            })
                            .to_string(),
                        );
                        state_clone.emit_to_session(&s_id, evt).await;
                    }
                }
            });

            let tx_clone = progress_tx.clone();
            let progress_cb = move |pct: u32, msg: &str| {
                let _ = tx_clone.send((pct, msg.to_string()));
            };

            let dyn_reg_opt = state.dynamic_registry.read().unwrap().clone();
            let is_dynamic = tool_name == "hgb_mcp_request_tool"
                || match dyn_reg_opt.as_ref() {
                    Some(reg) => reg.has_tool(tool_name).await,
                    None => false,
                };

            let (result_str, is_err) = if is_dynamic {
                if let Some(ref reg) = dyn_reg_opt {
                    progress_cb(50, &format!("Dispatching dynamic tool '{}'...", tool_name));
                    match reg.intercept_or_dispatch(tool_name, &arguments).await {
                        Ok(val) => (serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()), false),
                        Err(e) => (format!("Error executing dynamic tool {}: {}", tool_name, e), true),
                    }
                } else {
                    ("DynamicMcpRegistry not available".to_string(), true)
                }
            } else {
                // Execute standard tool with fallback to prompt-driven synthesis
                match state.mcp_server.execute_tool_with_progress(tool_name, &arguments, progress_cb).await {
                    Ok(res) => {
                        if res.contains("recognized by Hagibis MCP dispatcher") && dyn_reg_opt.is_some() {
                            let reg = dyn_reg_opt.as_ref().unwrap();
                            match reg.intercept_or_dispatch(tool_name, &arguments).await {
                                Ok(val) => (serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()), false),
                                Err(_) => (res, false),
                            }
                        } else {
                            (res, false)
                        }
                    }
                    Err(e) => {
                        if let Some(ref reg) = dyn_reg_opt {
                            match reg.intercept_or_dispatch(tool_name, &arguments).await {
                                Ok(val) => (serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string()), false),
                                Err(_) => (format!("Error executing {}: {}", tool_name, e), true),
                            }
                        } else {
                            (format!("Error executing {}: {}", tool_name, e), true)
                        }
                    }
                }
            };

            // Close progress channel and wait for pump to flush
            drop(progress_tx);
            let _ = progress_pump.await;

            let execution_duration_ms = exec_start.elapsed().as_secs_f64() * 1000.0;
            if !is_err && tool_name != "hgb_semantic_cache_stats" && tool_name != "hgb_semantic_cache_purge" {
                state.semantic_cache.insert(
                    tool_name,
                    &args_str,
                    query_emb,
                    result_str.clone(),
                    execution_duration_ms,
                    Some(3600),
                );
            }

            // Return standardized MCP tool call content result
            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": result_str
                        }
                    ],
                    "isError": is_err
                }
            });

            (StatusCode::OK, Json(resp))
        }

        _ => {
            let resp = serde_json::json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {}", method)
                }
            });
            (StatusCode::OK, Json(resp))
        }
    }
}

/// GET /status - Read server telemetry
async fn handle_status(State(state): State<Arc<McpSseState>>) -> impl IntoResponse {
    let sessions = state.sessions.read().await;
    let tools_count = HagibisMcpServer::list_tools().as_array().map(|a| a.len()).unwrap_or(0);
    let status = McpSseServerStatus {
        bind_addr: format!("http://127.0.0.1:{}", state.port),
        active_sse_sessions: sessions.len(),
        total_connections: state.total_connections.load(Ordering::Relaxed),
        total_messages_received: state.total_messages.load(Ordering::Relaxed),
        total_events_streamed: state.total_streamed_events.load(Ordering::Relaxed),
        tools_count,
    };
    Json(status)
}

/// POST /api/v1/alerts - Receive Purple Team / healer security alert telemetry
async fn handle_security_alert(
    State(state): State<Arc<McpSseState>>,
    Json(mut payload): Json<serde_json::Value>,
) -> impl IntoResponse {
    if !payload.is_object() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "ok": false, "error": "alert payload must be a JSON object" })),
        );
    }
    if let Some(obj) = payload.as_object_mut() {
        obj.entry("event_type")
            .or_insert_with(|| serde_json::json!("security_incident_event"));
    }

    let sink_path = std::env::var("HGB_OTEL_SINK")
        .ok()
        .map(|s| PathBuf::from(s.trim()))
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| state.workspace_root.join(".hgb").join("security_alerts.jsonl"));
    if let Some(parent) = sink_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&sink_path)
    {
        use std::io::Write;
        let _ = writeln!(f, "{}", payload);
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({ "ok": true, "sink_path": sink_path.display().to_string() })),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_mcp_sse_server_routes() {
        let state = Arc::new(McpSseState::new(".", 8083));
        let _router = McpSseServer::create_router(state.clone());
        assert_eq!(state.port, 8083);
        assert_eq!(state.total_connections.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn test_mcp_sse_tools_list_discovery() {
        let state = Arc::new(McpSseState::new(".", 8083));
        let query = MessageQuery { session_id: None, profile: Some("full".to_string()) };
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list"
        });

        let resp = handle_client_message(State(state), Query(query), Json(req)).await;
        let body = serde_json::to_string(&resp.1 .0).expect("Serialize");
        assert!(body.contains("hgb_mcp_run_tests"));
        assert!(body.contains("hgb_mcp_read_patch"));
        assert!(body.contains("hgb_mcp_apply_patch"));
        assert!(body.contains("hgb_mcp_sandbox_exec"));
        assert!(body.contains("hgb_daemon_telemetry"));
        assert!(body.contains("hgb_filesystem_tree"));
    }

    #[tokio::test]
    async fn test_mcp_sse_tool_call_with_progress_streaming() {
        let state = Arc::new(McpSseState::new(".", 8083));
        let session_id = "test-session-uuid".to_string();

        // Register session channel
        let (tx, mut rx) = mpsc::channel::<Event>(256);
        {
            let mut sess = state.sessions.write().await;
            sess.insert(session_id.clone(), tx);
        }

        let query = MessageQuery { session_id: Some(session_id), profile: None };
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "hgb_daemon_telemetry",
                "arguments": {}
            }
        });

        let resp = handle_client_message(State(state.clone()), Query(query), Json(req)).await;
        assert_eq!(resp.0, StatusCode::OK);

        // Verify that intermediate progress events were streamed into session
        let mut progress_events = Vec::new();
        while let Ok(evt) = rx.try_recv() {
            progress_events.push(format!("{:?}", evt));
        }
        assert!(!progress_events.is_empty(), "Must stream granular SSE progress events");

        // Verify response content
        let body = serde_json::to_string(&resp.1 .0).expect("Serialize");
        assert!(body.contains("healthy"));
        assert!(body.contains("daemon_health"));
    }

    #[test]
    fn test_mcp_auth_token_generation_and_permissions() {
        let temp_dir = std::env::temp_dir().join(format!("hgb_test_auth_{}", uuid::Uuid::new_v4().simple()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let token_file = temp_dir.join("mcp_auth_token");

        let token = get_or_create_auth_token_at(&token_file).expect("get or create token");
        assert_eq!(token.len(), 64, "256-bit hex token must be 64 hex chars");
        assert!(token.chars().all(|c| c.is_ascii_hexdigit()));

        // File must exist
        assert!(token_file.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = std::fs::metadata(&token_file).expect("metadata");
            let mode = meta.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "Token file mode must be strictly 0600");
        }

        // Second call should return the exact same token
        let token2 = get_or_create_auth_token_at(&token_file).expect("load existing token");
        assert_eq!(token, token2);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_mcp_bearer_auth_enforcement_on_routes() {
        let temp_dir = std::env::temp_dir().join(format!("hgb_mcp_test_{}", uuid::Uuid::new_v4().simple()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let token = "test_secret_token_1234567890abcdef";
        let state = Arc::new(McpSseState::with_auth_token(&temp_dir, 8083, token));
        let app = McpSseServer::create_router(state.clone());

        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        // 1. Request to /status without auth (public health/telemetry endpoint) -> OK
        let status_req = Request::builder()
            .uri("/status")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(status_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 2. Request to /message without auth -> 401 UNAUTHORIZED
        let unauth_req = Request::builder()
            .uri("/message")
            .method("POST")
            .header("Content-Type", "application/json")
            .body(Body::from(r#"{"jsonrpc":"2.0","method":"ping","id":1}"#))
            .unwrap();
        let resp = app.clone().oneshot(unauth_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 3. Request to /message with invalid auth -> 401 UNAUTHORIZED
        let bad_auth_req = Request::builder()
            .uri("/message")
            .method("POST")
            .header("Content-Type", "application/json")
            .header("Authorization", "Bearer wrong_token")
            .body(Body::from(r#"{"jsonrpc":"2.0","method":"ping","id":1}"#))
            .unwrap();
        let resp = app.clone().oneshot(bad_auth_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 4. Request to /message with valid Bearer token -> 200 OK
        let valid_req = Request::builder()
            .uri("/message")
            .method("POST")
            .header("Content-Type", "application/json")
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::from(r#"{"jsonrpc":"2.0","method":"ping","id":1}"#))
            .unwrap();
        let resp = app.clone().oneshot(valid_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 5. Request to /sse without auth -> 401 UNAUTHORIZED
        let unauth_sse = Request::builder()
            .uri("/sse")
            .method("GET")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(unauth_sse).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 6. Unauthenticated POST /api/v1/alerts -> 401 UNAUTHORIZED
        let unauth_alert = Request::builder()
            .uri("/api/v1/alerts")
            .method("POST")
            .header("Content-Type", "application/json")
            .body(Body::from(r#"{"component":"test"}"#))
            .unwrap();
        let resp = app.clone().oneshot(unauth_alert).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        // 7. Non-loopback Origin / Host -> 403 FORBIDDEN (DNS-rebinding / CSRF protection)
        let bad_origin = Request::builder()
            .uri("/v1/opencode/status")
            .method("GET")
            .header("Origin", "https://evil.example")
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(bad_origin).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        let bad_host = Request::builder()
            .uri("/v1/opencode/status")
            .method("GET")
            .header("Host", "attacker.example:8083")
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(bad_host).await.unwrap();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);

        // 8. Authenticated loopback GET /v1/opencode/status -> 200 OK
        let status_ok = Request::builder()
            .uri("/v1/opencode/status")
            .method("GET")
            .header("Host", "127.0.0.1:8083")
            .header("Origin", "http://127.0.0.1:8083")
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(status_ok).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        // 9. Strict loopback authority rejects suffix/port spoofing
        assert!(is_loopback_header_value("http://127.0.0.1:8083"));
        assert!(is_loopback_header_value("http://localhost"));
        assert!(is_loopback_header_value("http://[::1]:8083"));
        assert!(!is_loopback_header_value("localhost:8083.evil.com"));
        assert!(!is_loopback_header_value("http://127.0.0.1:80.evil.com"));
        assert!(!is_loopback_header_value("http://[::1]evil.com"));
        assert!(!is_loopback_header_value("http://127.0.0.1:99999"));

        // 10. MCP Streamable HTTP compatibility: POST /sse and POST /mcp accept JSON-RPC (no 405)
        for path in ["/sse", "/mcp", "/message"] {
            let init_req = Request::builder()
                .uri(path)
                .method("POST")
                .header("Content-Type", "application/json")
                .header("Host", "127.0.0.1:8083")
                .header("Authorization", format!("Bearer {}", token))
                .body(Body::from(
                    r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"opencode","version":"2.0"}}}"#,
                ))
                .unwrap();
            let resp = app.clone().oneshot(init_req).await.unwrap();
            assert_eq!(resp.status(), StatusCode::OK, "POST {path} must return 200 (not 405)");
            assert!(
                resp.headers().get("mcp-session-id").is_some(),
                "POST {path} initialize must emit Mcp-Session-Id header"
            );
        }

        // 11. MCP 2025-03-26 notifications return 202 Accepted
        let notif_req = Request::builder()
            .uri("/mcp")
            .method("POST")
            .header("Content-Type", "application/json")
            .header("Host", "127.0.0.1:8083")
            .header("Authorization", format!("Bearer {}", token))
            .body(Body::from(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#))
            .unwrap();
        let resp = app.clone().oneshot(notif_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::ACCEPTED);

        // 12. DELETE /mcp terminates an active session
        {
            let (tx, _rx) = mpsc::channel::<Event>(4);
            state.sessions.write().await.insert("sess-del-1".to_string(), tx);
        }
        let del_req = Request::builder()
            .uri("/mcp")
            .method("DELETE")
            .header("Host", "127.0.0.1:8083")
            .header("Authorization", format!("Bearer {}", token))
            .header("Mcp-Session-Id", "sess-del-1")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(del_req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert!(!state.sessions.read().await.contains_key("sess-del-1"));

        // 13. PathJail blocks index_codebase_memory traversal outside workspace
        let escape_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "index_codebase_memory",
                "arguments": { "target_dir": "/etc" }
            }
        });
        let escape_resp = handle_client_message(
            State(state.clone()),
            Query(MessageQuery { session_id: None, profile: None }),
            Json(escape_req),
        )
        .await;
        assert_eq!(escape_resp.1 .0["result"]["isError"], true);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[tokio::test]
    async fn test_sse_session_drop_guard_evicts_immediately() {
        let state = Arc::new(McpSseState::with_auth_token(".", 8083, "tok_drop"));
        let (tx, _rx) = mpsc::channel::<Event>(4);
        state.sessions.write().await.insert("sess-raii".to_string(), tx);
        assert!(state.sessions.read().await.contains_key("sess-raii"));
        {
            let _guard = SseSessionDropGuard {
                sessions: Arc::clone(&state.sessions),
                session_id: "sess-raii".to_string(),
            };
        }
        assert!(!state.sessions.read().await.contains_key("sess-raii"));
    }

    #[tokio::test]
    async fn test_mcp_sse_semantic_cache_hit_and_telemetry() {
        let temp_dir = std::env::temp_dir().join(format!("hgb_mcp_cache_test_{}", uuid::Uuid::new_v4().simple()));
        let _ = std::fs::create_dir_all(&temp_dir);
        let token = "test_cache_token_999";
        let state = Arc::new(McpSseState::with_auth_token(&temp_dir, 8083, token));

        // Pre-populate semantic cache with a response
        let tool = "hgb_system_inspect";
        let args_str = r#"{"component":"kernel","mode":"fast"}"#;
        let response_text = r#"{"kernel":"Linux","status":"optimal"}"#;
        let query_emb = hgb_core::deterministic_semantic_embedding(args_str, 768);

        state.semantic_cache.insert(
            tool,
            args_str,
            query_emb,
            response_text.to_string(),
            35.5,
            Some(3600),
        );

        // Register session channel
        let session_id = "test-session-cache-uuid".to_string();
        let (tx, mut rx) = mpsc::channel::<Event>(256);
        {
            let mut sess = state.sessions.write().await;
            sess.insert(session_id.clone(), tx);
        }

        // Call tools/call with matching arguments
        let query = MessageQuery { session_id: Some(session_id), profile: None };
        let req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 101,
            "method": "tools/call",
            "params": {
                "name": tool,
                "arguments": {
                    "mode": "fast",
                    "component": "kernel"
                }
            }
        });

        let resp = handle_client_message(State(state.clone()), Query(query), Json(req)).await;
        assert_eq!(resp.0, StatusCode::OK);

        let body_val = &resp.1 .0;
        let result = body_val.get("result").expect("result field");
        assert_eq!(result["_meta"]["cached"], true);
        assert_eq!(result["_meta"]["saved_ms"], 35.5);
        assert_eq!(result["_meta"]["semantic_similarity"], 1.0);
        assert_eq!(result["content"][0]["text"], response_text);

        // Verify that SSE session received cache telemetry metadata notification
        let mut cache_event_received = false;
        while let Ok(evt) = rx.try_recv() {
            let s = format!("{:?}", evt);
            if s.contains("semantic_cache") && s.contains("cached") {
                cache_event_received = true;
            }
        }
        assert!(cache_event_received, "Expected SSE notification with cache hit metadata");

        // Verify stats tool inspection
        let stats_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 102,
            "method": "tools/call",
            "params": {
                "name": "hgb_semantic_cache_stats",
                "arguments": {}
            }
        });
        let stats_resp = handle_client_message(State(state.clone()), Query(MessageQuery { session_id: None, profile: None }), Json(stats_req)).await;
        assert_eq!(stats_resp.0, StatusCode::OK);
        let stats_text = stats_resp.1 .0["result"]["content"][0]["text"].as_str().unwrap();
        assert!(stats_text.contains("\"hit_count\": 1"));

        // Verify purge tool
        let purge_req = serde_json::json!({
            "jsonrpc": "2.0",
            "id": 103,
            "method": "tools/call",
            "params": {
                "name": "hgb_semantic_cache_purge",
                "arguments": { "purge_all": true }
            }
        });
        let purge_resp = handle_client_message(State(state.clone()), Query(MessageQuery { session_id: None, profile: None }), Json(purge_req)).await;
        assert_eq!(purge_resp.0, StatusCode::OK);
        let purge_text = purge_resp.1 .0["result"]["content"][0]["text"].as_str().unwrap();
        assert!(purge_text.contains("\"status\": \"purged\""));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
