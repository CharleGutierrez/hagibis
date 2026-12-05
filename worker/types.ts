/**
 * Shared Cloudflare Workers runtime declarations, protocol constants,
 * and domain interfaces for the Hagibis Edge Gateway.
 */

declare global {
  interface KVNamespaceListKey<Metadata = unknown> {
    name: string;
    expiration?: number;
    metadata?: Metadata;
  }

  interface KVNamespaceListResult<Metadata = unknown> {
    keys: KVNamespaceListKey<Metadata>[];
    list_complete: boolean;
    cursor?: string;
  }

  interface KVNamespace {
    get(key: string, options?: any): Promise<string | null>;
    get(key: string, type: "text"): Promise<string | null>;
    get<ExpectedValue = unknown>(key: string, type: "json"): Promise<ExpectedValue | null>;
    get(key: string, type: "arrayBuffer"): Promise<ArrayBuffer | null>;
    get(key: string, type: "stream"): Promise<ReadableStream | null>;
    put(
      key: string,
      value: string | ArrayBuffer | ArrayBufferView | ReadableStream,
      options?: { expiration?: number; expirationTtl?: number; metadata?: any }
    ): Promise<void>;
    delete(key: string): Promise<void>;
    list<Metadata = unknown>(options?: {
      prefix?: string;
      limit?: number;
      cursor?: string;
    }): Promise<KVNamespaceListResult<Metadata>>;
  }

  interface D1Result<T = unknown> {
    results?: T[];
    success: boolean;
    meta?: any;
    error?: string;
  }

  interface D1PreparedStatement {
    bind(...values: any[]): D1PreparedStatement;
    first<T = unknown>(colName?: string): Promise<T | null>;
    run<T = unknown>(): Promise<D1Result<T>>;
    all<T = unknown>(): Promise<D1Result<T>>;
    raw<T = unknown>(): Promise<T[]>;
  }

  interface D1Database {
    prepare(query: string): D1PreparedStatement;
    dump(): Promise<ArrayBuffer>;
    batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]>;
    exec(query: string): Promise<D1Result<unknown>>;
  }

  interface ExecutionContext {
    waitUntil(promise: Promise<any>): void;
    passThroughOnException(): void;
  }

  interface WebSocketPair {
    0: WebSocket;
    1: WebSocket;
  }

  var WebSocketPair: {
    new (): WebSocketPair;
  };
}

/** Cloudflare Workers server-side WebSocket extension supporting `.accept()`. */
export interface CloudflareWebSocket extends WebSocket {
  accept(): void;
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): any;
  get(id: any): {
    fetch(request: Request | string, init?: RequestInit): Promise<Response>;
  };
}

export interface Env {
  ENVIRONMENT: string;
  DEPLOYED_BY: string;
  TUNNEL_PROTOCOL_VERSION: string;
  HMAC_ALGORITHM: string;
  HAGIBIS_EDGE_KV: KVNamespace;
  HAGIBIS_D1_DB: D1Database;
  EDGE_SHARED_SECRET?: string;
  EDGE_NODE_ID?: string;
  POWER_AUTOMATE_WEBHOOK_URL?: string;
  POWER_AUTOMATE_SECRET?: string;
  HGB_DAEMON_URL?: string;
  HAGIBIS_API_KEY?: string;
  ORACLE_ORDS_URL?: string;
  ORACLE_ORDS_TOKEN?: string;
  ORACLE_HMAC_SECRET?: string;
  STRICT_TIMESTAMP_REPLAY?: string;
  ENTRA_JWT_SECRET?: string;
  ENTRA_TENANT_ID?: string;
  ENTRA_AUDIENCE?: string;
  MESH_STATE_DO?: DurableObjectNamespaceLike;
  TELEMETRY_BUFFER_DO?: DurableObjectNamespaceLike;
  ASSETS?: { fetch: (request: Request | string) => Promise<Response> };
}

export interface EdgeSwarmPeerDescriptor {
  node_id: string;
  role: "edge_bridge" | "local_daemon" | "microvm_hypervisor" | "cloud_orchestrator";
  quic_endpoint?: string;
  ws_signaling_url?: string;
  multiaddrs: string[];
  public_key_blake3?: string;
  capabilities: string[];
  vcpus: number;
  available_ram_mb: number;
  has_hardware_kvm: boolean;
  has_gpu: boolean;
  load_score: number;
  registered_at: number;
  last_heartbeat: number;
}

// ==============================================================================
// Pillar 4: Binary Wire Protocol, Webhook Reasoning, & MicroVM Dispatch Types
// ==============================================================================

export const QUIC_TUNNEL_MAGIC = new Uint8Array([0x48, 0x47, 0x42, 0x51]); // "HGBQ"
export const QUIC_TUNNEL_VERSION = 1;
export const QUIC_HEADER_SIZE = 100;
export const STREAM_TYPE_MICROVM = 0x04;

export interface MicrovmDispatchTask {
  task_id: string;
  tool_or_command: string;
  payload: Record<string, unknown>;
  vcpus: number;
  mem_mib: number;
  timeout_secs: number;
  source_event: string;
  target_node_id?: string;
  created_at_epoch_ms: number;
}

export interface EdgeWebhookAnalysis {
  event_source: string;
  event_type: string;
  action: string;
  priority: "Low" | "Normal" | "High" | "Critical";
  directive: "ExecuteAtEdgeWasm" | "DispatchToFirecracker" | "Ignore";
  suggested_task?: MicrovmDispatchTask;
  reasoning_summary: string;
  latency_us: number;
}

export interface EdgeVectorItem {
  id: string;
  embedding: number[];
  metadata?: Record<string, unknown>;
}

export interface EdgeVectorMatch {
  id: string;
  score: number;
  metadata?: Record<string, unknown>;
}

// ==============================================================================
// Pillar 3: Cloudflare Edge CRDT Mesh State & Durable Object Synchronization
// ==============================================================================

export interface LwwRegisterState<T> {
  value: T;
  timestamp_ms: number;
  generation: number;
  author_node_id: string;
}

export interface OrSetState<T> {
  add_set: Record<string, string[]>; // element -> array of unique addition tags
  remove_set: string[];              // tombstone array of removed addition tags
}

export interface LamportEventLogItem {
  event_id: string;
  lamport_clock: number;
  author_node_id: string;
  event_type: string;
  payload_summary: string;
  timestamp_ms: number;
}

export interface AgentStateSnapshotEdge {
  agent_id: string;
  role: string;
  status: "Active" | "MigratingToEdge" | "MigratedAtEdge" | "MigratingToLocal" | "Suspended";
  runtime_location: "LocalSilicon" | "CloudflareEdgeWorker" | "FirecrackerMicroVm";
  memory_context_hash: string;
  vector_embedding_refs: string[];
  metadata: Record<string, unknown>;
  updated_at_ms: number;
}

export interface CrdtVectorEmbeddingEntryEdge {
  vector_id: string;
  crate_name: string;
  module_id: string;
  embedding: number[];
  text_summary: string;
  lancedb_watermark: string;
  blake3_digest: string;
  deleted: boolean;
}

export interface CrdtAgentMemoryEntryEdge {
  memory_key: string;
  agent_id: string;
  namespace: string;
  content: string;
  token_estimate: number;
  pinned: boolean;
}

export interface MeshCrdtWireEnvelope {
  envelope_id: string;
  source_node_id: string;
  target_role: string;
  lamport_clock: number;
  timestamp_ms: number;
  agent_states: Record<string, LwwRegisterState<AgentStateSnapshotEdge>>;
  active_nodes: OrSetState<string>;
  event_logs: LamportEventLogItem[];
  vector_embeddings?: Record<string, LwwRegisterState<CrdtVectorEmbeddingEntryEdge>>;
  agent_memories?: Record<string, LwwRegisterState<CrdtAgentMemoryEntryEdge>>;
  sha256_payload_hash: string;
  hmac_signature: string;
}

export interface PersistedMeshSnapshot {
  lamportClock: number;
  agentStates: Array<[string, LwwRegisterState<AgentStateSnapshotEdge>]>;
  activeNodesAddSet: Array<[string, string[]]>;
  activeNodesRemoveSet: string[];
  eventLogs: LamportEventLogItem[];
  vectorEmbeddings: Array<[string, LwwRegisterState<CrdtVectorEmbeddingEntryEdge>]>;
  agentMemories: Array<[string, LwwRegisterState<CrdtAgentMemoryEntryEdge>]>;
  agentWatermarks?: Array<[string, number]>;
  vectorWatermarks?: Array<[string, number]>;
  memoryWatermarks?: Array<[string, number]>;
  activeNodesWatermark?: number;
}

// ==============================================================================
// Pillar 5: Bidirectional WebSocket Tunnel Protocol for Local Mesh Federation
// ==============================================================================

export type EdgeTunnelMessageType =
  | "HandshakeSyn"
  | "HandshakeAck"
  | "CapabilityAdvertisement"
  | "CapabilityAck"
  | "TaskDispatch"
  | "TaskResult"
  | "HeartbeatPing"
  | "HeartbeatPong"
  | "TunnelError";

export interface EdgeTunnelEnvelope {
  envelope_id: string;
  node_id: string;
  seq: number;
  message_type: EdgeTunnelMessageType;
  payload_json: string;
  timestamp_epoch_ms: number;
  hmac_sha256_hex: string;
}

export interface HardwareCapabilityProfile {
  node_id: string;
  vcpus: number;
  total_ram_mb: number;
  available_ram_mb: number;
  kvm_microvm_available: boolean;
  lancedb_vector_search_available: boolean;
  wasm_kernel_available: boolean;
  storage_mount_path: string;
  storage_capacity_gb: number;
  active_microvm_count: number;
  uptime_seconds: number;
}

export interface FederatedTaskRequest {
  task_id: string;
  source: string;
  execution_engine: "FirecrackerMicroVm" | "WasmSandbox";
  payload: string;
  timeout_ms: number;
  priority: number;
}

export interface FederatedTaskResult {
  task_id: string;
  node_id: string;
  execution_engine: "FirecrackerMicroVm" | "WasmSandbox";
  status_code: number;
  output: string;
  execution_duration_us: number;
  signature_hex: string;
}

export interface ConnectedLocalNode {
  nodeId: string;
  webSocket: WebSocket;
  capabilities?: HardwareCapabilityProfile;
  lastHeartbeat: number;
  pendingTasks: Map<
    string,
    {
      resolve: (result: FederatedTaskResult) => void;
      reject: (error: Error) => void;
      timeoutTimer: ReturnType<typeof setTimeout>;
    }
  >;
}

// ==============================================================================
// Section A, B & C: Enterprise Control Plane, Auth & EWMA Analytics Types
// ==============================================================================

export interface HealingTriggerRequest {
  repositoryUri: string;
  targetCrate: string;
  severityLevel: "LOW" | "MEDIUM" | "CRITICAL";
  errorSignature?: string;
  compilerCode?: string;
  proposedPatch?: string;
  branchRef?: string;
  operatorDirective?: string;
  traceId?: string;
  requireRaftConsensus?: boolean;
}

export interface NpuRouteRequest {
  prompt: string;
  tensorContext?: {
    dimensions?: number;
    quantization?: "INT8" | "FP16" | "FP32";
    thermalBudgetC?: number;
    maxLatencyMs?: number;
    lancedbPartition?: string;
    embedding?: number[];
    [key: string]: unknown;
  };
  preferredTier?: string;
  topK?: number;
}

export interface IncidentCardActionRequest {
  action: "heal" | "rollback";
  crate: string;
  operatorDirective?: string;
  errorSig?: string;
  governorState?: string;
  incidentId?: string;
  hmacSignature?: string;
  timestamp?: string;
  nonce?: string;
  operatorId?: string;
}

export interface OracleBridgeJobRequest {
  job_type: "HEAL" | "ROLLBACK" | "TELEMETRY" | "VECTOR_SYNC";
  payload: Record<string, unknown>;
  operator_id?: string;
  trace_id?: string;
}

export interface StoredEdgeVectorRecord {
  chunkId: string;
  crateName: string;
  filePath: string;
  errorSignature: string;
  patchDiff: string;
  lancedbWatermark: string;
  embedding128: number[];
  vectorText: string;
  updatedAt: string;
}

export interface StoredOracleBridgeJob {
  job_id: string;
  job_type: string;
  status: string;
  vector_sync_status: string | null;
  recorded_at_ms: number;
  mirror_outbox_id: string;
  operator_id: string;
  trace_id: string;
  payload: Record<string, unknown>;
}

export interface EntraTokenClaims {
  sub: string;
  tid?: string;
  aud?: string;
  iss?: string;
  oid?: string;
  upn?: string;
  scp?: string;
  roles?: string[];
  exp: number;
  iat?: number;
}

export interface EdgeResourceSample {
  timestampUnixMs?: number;
  cpuUtilizationPct: number;
  memoryUsagePct: number;
  npuLatencyUs: number;
  queueDepth?: number;
}

export interface EdgeEwmaPrediction {
  sampleCount: number;
  alpha: number;
  ewmaCpuPct: number;
  ewmaMemoryPct: number;
  ewmaNpuLatencyUs: number;
  memorySlopePctPerSample: number;
  ewmaPredictedScore: number;
  projectedMemoryNextPct: number;
  projectedSamplesToExhaustion: number | null;
  exhaustionRiskLevel: "LOW" | "ELEVATED" | "HIGH" | "CRITICAL";
  recommendAstCompaction: boolean;
  recommendGovernorAction: string;
}
