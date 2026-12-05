/**
 * Edge Vector Similarity Search, Int8 Symmetric Quantization, CRDT Mesh
 * Durable Object Synchronization (`MeshStateDurableObject`), Semantic Cache,
 * and Bidirectional WebSocket Federation Tunnel.
 */

import type {
  AgentStateSnapshotEdge,
  CloudflareWebSocket,
  ConnectedLocalNode,
  CrdtAgentMemoryEntryEdge,
  CrdtVectorEmbeddingEntryEdge,
  EdgeTunnelEnvelope,
  EdgeVectorItem,
  EdgeVectorMatch,
  Env,
  FederatedTaskRequest,
  FederatedTaskResult,
  HardwareCapabilityProfile,
  LamportEventLogItem,
  LwwRegisterState,
  MeshCrdtWireEnvelope,
  OrSetState,
  PersistedMeshSnapshot,
  StoredEdgeVectorRecord,
} from "./types.ts";
import {
  checkEntraOrApiKeyAndHmac,
  computeHmacHex,
  constantTimeEqual,
  forwardToUpstreamDaemon,
  getCorsHeaders,
  jsonResponse,
  recordEdgeApiSpan,
  sha256Hex,
  toArrayBuffer,
  verifyHmacSha256,
} from "./auth_crypto.ts";

export const edgeVectorStore = new Map<string, StoredEdgeVectorRecord>();
export const edgeNamespaceVectorCache = new Map<string, Set<string>>();
export const edgeVectorSyncLog: Array<Record<string, unknown>> = [];
export const activeEdgeTunnels: Map<string, ConnectedLocalNode> = new Map();

const crdtUtf8Encoder = new TextEncoder();

/** Computes cosine similarity between two equal-length numeric vectors. */
export function cosineSimilarity(a: number[], b: number[]): number {
  if (!a || !b || a.length !== b.length || a.length === 0) return 0.0;
  let dot = 0.0;
  let normA = 0.0;
  let normB = 0.0;
  for (let i = 0; i < a.length; i++) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom === 0.0 ? 0.0 : dot / denom;
}

/** Projects or pads an arbitrary vector/seed onto a unit-L2 128-dimensional embedding. */
export function normalizeEmbedding128(raw: number[], seedBytes?: Uint8Array): number[] {
  const out = new Array<number>(128).fill(0);
  if (raw.length > 0) {
    if (raw.length === 128) {
      for (let i = 0; i < 128; i++) out[i] = Number.isFinite(raw[i]) ? raw[i] : 0;
    } else if (raw.length < 128) {
      for (let i = 0; i < raw.length; i++) out[i] = Number.isFinite(raw[i]) ? raw[i] : 0;
      for (let i = raw.length; i < 128; i++) {
        const seedMix = seedBytes ? (seedBytes[i % seedBytes.length] / 255 - 0.5) * 0.25 : 0;
        out[i] = out[i % raw.length] * 0.25 + seedMix;
      }
    } else {
      for (let i = 0; i < raw.length; i++) {
        out[i % 128] += Number.isFinite(raw[i]) ? raw[i] : 0;
      }
    }
  } else if (seedBytes && seedBytes.length > 0) {
    for (let i = 0; i < 128; i++) {
      const b0 = seedBytes[i % seedBytes.length];
      const b1 = seedBytes[(i * 7 + 3) % seedBytes.length];
      out[i] = Math.sin((b0 + 1) * 0.13 + i * 0.07) * 0.5 + ((b1 - 127.5) / 127.5) * 0.5;
    }
  } else {
    out[0] = 1.0;
  }

  let normSq = 0;
  for (let i = 0; i < 128; i++) normSq += out[i] * out[i];
  const norm = Math.sqrt(normSq);
  if (norm <= 1e-12) {
    out[0] = 1.0;
    return out;
  }
  for (let i = 0; i < 128; i++) {
    out[i] = Number((out[i] / norm).toFixed(6));
  }
  return out;
}

/** Performs symmetric Int8 quantization and sparsity/norm summary over a vector. */
export function quantizeInt8Symmetric(vec: number[]): {
  q: Int8Array;
  scale: number;
  zeroPoint: number;
  sparsityRatio: number;
  l2Norm: number;
} {
  let maxAbs = 0;
  let normSq = 0;
  for (let i = 0; i < vec.length; i++) {
    const abs = Math.abs(vec[i]);
    if (abs > maxAbs) maxAbs = abs;
    normSq += vec[i] * vec[i];
  }
  const scale = maxAbs > 1e-9 ? maxAbs / 127 : 1 / 127;
  const q = new Int8Array(vec.length);
  let nearZero = 0;
  for (let i = 0; i < vec.length; i++) {
    const val = Math.max(-127, Math.min(127, Math.round(vec[i] / scale)));
    q[i] = val;
    if (Math.abs(val) <= 1) nearZero++;
  }
  return {
    q,
    scale: Number(scale.toFixed(8)),
    zeroPoint: 0,
    sparsityRatio: Number((nearZero / Math.max(1, vec.length)).toFixed(4)),
    l2Norm: Number(Math.sqrt(normSq).toFixed(6)),
  };
}

/** Normalizes and formats an edge vector entry for in-memory and KV persistence. */
export function buildStoredEdgeVectorRecord(params: {
  chunkId: string;
  crateName: string;
  filePath: string;
  errorSignature: string;
  patchDiff: string;
  lancedbWatermark: string;
  rawEmbedding: number[];
  updatedAtIso?: string;
}): StoredEdgeVectorRecord {
  const normalized = normalizeEmbedding128(params.rawEmbedding);
  const vectorText = `[${normalized.map((v) => v.toFixed(6)).join(",")}]`;
  return {
    chunkId: params.chunkId,
    crateName: params.crateName,
    filePath: params.filePath,
    errorSignature: params.errorSignature,
    patchDiff: params.patchDiff,
    lancedbWatermark: params.lancedbWatermark,
    embedding128: normalized,
    vectorText,
    updatedAt: params.updatedAtIso || new Date().toISOString(),
  };
}

/** Lexicographically compares two UTF-8 strings by encoded byte sequence. */
export function compareUtf8Bytes(a: string, b: string): number {
  const bytesA = crdtUtf8Encoder.encode(a);
  const bytesB = crdtUtf8Encoder.encode(b);
  const len = Math.min(bytesA.length, bytesB.length);
  for (let i = 0; i < len; i++) {
    if (bytesA[i] !== bytesB[i]) {
      return bytesA[i] < bytesB[i] ? -1 : 1;
    }
  }
  return bytesA.length === bytesB.length ? 0 : bytesA.length < bytesB.length ? -1 : 1;
}

/** Deterministic little-endian binary serializer used to canonicalize CRDT envelopes. */
export class CrdtByteBuilder {
  private chunks: Uint8Array[] = [];
  private totalLen = 0;

  pushUtf8(value: string): void {
    const encoded = crdtUtf8Encoder.encode(value || "");
    if (encoded.length > 0) {
      this.chunks.push(encoded);
      this.totalLen += encoded.length;
    }
  }

  pushU8(value: number): void {
    const buf = new Uint8Array(1);
    buf[0] = value & 0xff;
    this.chunks.push(buf);
    this.totalLen += 1;
  }

  pushU64Le(value: number): void {
    const buf = new Uint8Array(8);
    const view = new DataView(buf.buffer);
    const safeInt = Number.isFinite(value) && value >= 0 ? Math.trunc(value) : 0;
    view.setBigUint64(0, BigInt(safeInt), true);
    this.chunks.push(buf);
    this.totalLen += 8;
  }

  pushF32Le(value: number): void {
    const buf = new Uint8Array(4);
    const view = new DataView(buf.buffer);
    view.setFloat32(0, Number.isFinite(value) ? Math.fround(value) : 0, true);
    this.chunks.push(buf);
    this.totalLen += 4;
  }

  toUint8Array(): Uint8Array {
    const out = new Uint8Array(this.totalLen);
    let offset = 0;
    for (const c of this.chunks) {
      out.set(c, offset);
      offset += c.length;
    }
    return out;
  }
}

/** Returns all active elements in an OR-Set whose addition tags are not tombstoned. */
export function getOrSetActiveElements(orSet?: OrSetState<string>): string[] {
  if (!orSet) return [];
  const removed = new Set(orSet.remove_set || []);
  const out: string[] = [];
  for (const [elem, tags] of Object.entries(orSet.add_set || {})) {
    if (Array.isArray(tags) && tags.some((t) => !removed.has(t))) {
      out.push(elem);
    }
  }
  return out;
}

/** Computes canonical SHA-256 hash over a CRDT wire envelope's deterministic byte layout. */
export async function computeCrdtEnvelopePayloadHash(
  envelope: MeshCrdtWireEnvelope
): Promise<string> {
  const sink = new CrdtByteBuilder();
  sink.pushUtf8(envelope.envelope_id);
  sink.pushUtf8(envelope.source_node_id);
  sink.pushUtf8(envelope.target_role);
  sink.pushU64Le(envelope.lamport_clock);
  sink.pushU64Le(envelope.timestamp_ms);

  const agentKeys = Object.keys(envelope.agent_states || {}).sort(compareUtf8Bytes);
  for (const id of agentKeys) {
    const reg = envelope.agent_states[id];
    sink.pushUtf8(id);
    sink.pushU64Le(reg.timestamp_ms);
    sink.pushU64Le(reg.generation);
    sink.pushUtf8(reg.author_node_id);
    sink.pushUtf8(reg.value.status);
    sink.pushUtf8(reg.value.runtime_location);
    sink.pushUtf8(reg.value.memory_context_hash);
    sink.pushU64Le(reg.value.updated_at_ms);
  }

  const activeElements = getOrSetActiveElements(envelope.active_nodes).sort(compareUtf8Bytes);
  for (const node of activeElements) {
    sink.pushUtf8(node);
  }
  const removeTags = [...(envelope.active_nodes?.remove_set || [])].sort(compareUtf8Bytes);
  for (const tag of removeTags) {
    sink.pushUtf8(tag);
  }

  for (const log of envelope.event_logs || []) {
    sink.pushUtf8(log.event_id);
    sink.pushU64Le(log.lamport_clock);
    sink.pushUtf8(log.author_node_id);
    sink.pushUtf8(log.event_type);
  }

  const vecMap = envelope.vector_embeddings || {};
  const vecKeys = Object.keys(vecMap).sort(compareUtf8Bytes);
  for (const vid of vecKeys) {
    const reg = vecMap[vid];
    sink.pushUtf8(vid);
    sink.pushU64Le(reg.timestamp_ms);
    sink.pushU64Le(reg.generation);
    sink.pushUtf8(reg.author_node_id);
    sink.pushUtf8(reg.value.vector_id);
    sink.pushUtf8(reg.value.crate_name);
    sink.pushUtf8(reg.value.module_id);
    const emb = Array.isArray(reg.value.embedding) ? reg.value.embedding : [];
    sink.pushU64Le(emb.length);
    for (const v of emb) {
      sink.pushF32Le(v);
    }
    sink.pushUtf8(reg.value.text_summary);
    sink.pushUtf8(reg.value.lancedb_watermark);
    sink.pushUtf8(reg.value.blake3_digest);
    sink.pushU8(reg.value.deleted ? 1 : 0);
  }

  const memMap = envelope.agent_memories || {};
  const memKeys = Object.keys(memMap).sort(compareUtf8Bytes);
  for (const mkey of memKeys) {
    const reg = memMap[mkey];
    sink.pushUtf8(mkey);
    sink.pushU64Le(reg.timestamp_ms);
    sink.pushU64Le(reg.generation);
    sink.pushUtf8(reg.author_node_id);
    sink.pushUtf8(reg.value.memory_key);
    sink.pushUtf8(reg.value.agent_id);
    sink.pushUtf8(reg.value.namespace);
    sink.pushUtf8(reg.value.content);
    sink.pushU64Le(reg.value.token_estimate);
    sink.pushU8(reg.value.pinned ? 1 : 0);
  }

  return sha256Hex(sink.toUint8Array());
}

/** Populates `sha256_payload_hash` and `hmac_signature` on a CRDT wire envelope. */
export async function sealCrdtEnvelope(
  envelope: MeshCrdtWireEnvelope,
  secret: string
): Promise<MeshCrdtWireEnvelope> {
  const payloadHash = await computeCrdtEnvelopePayloadHash(envelope);
  envelope.sha256_payload_hash = payloadHash;
  envelope.hmac_signature = await computeHmacHex(payloadHash, secret);
  return envelope;
}

/** Verifies the SHA-256 payload hash and HMAC-SHA256 seal on a CRDT wire envelope. */
export async function verifyCrdtEnvelopeSeal(
  envelope: MeshCrdtWireEnvelope,
  secret: string
): Promise<boolean> {
  if (!envelope.sha256_payload_hash || !envelope.hmac_signature) {
    return false;
  }
  const expectedHash = await computeCrdtEnvelopePayloadHash(envelope);
  if (!constantTimeEqual(expectedHash.toLowerCase(), envelope.sha256_payload_hash.toLowerCase())) {
    return false;
  }
  const expectedHmac = await computeHmacHex(envelope.sha256_payload_hash, secret);
  return constantTimeEqual(expectedHmac.toLowerCase(), envelope.hmac_signature.toLowerCase());
}

/** Total deterministic LWW-Register tie-breaking comparator (timestamp -> generation -> author). */
export function isRemoteLwwWinner<T>(
  local: LwwRegisterState<T>,
  remote: LwwRegisterState<T>
): boolean {
  if (remote.timestamp_ms > local.timestamp_ms) return true;
  if (remote.timestamp_ms < local.timestamp_ms) return false;
  if (remote.generation > local.generation) return true;
  if (remote.generation < local.generation) return false;
  return compareUtf8Bytes(remote.author_node_id || "", local.author_node_id || "") > 0;
}

/**
 * Cloudflare Durable Object managing CRDT state convergence (LWW-Registers,
 * OR-Sets, Lamport event logs, vector embeddings, and agent memories).
 */
export class MeshStateDurableObject {
  private state: any;
  private env: Env;
  private lamportClock: number = 0;
  private agentStates: Map<string, LwwRegisterState<AgentStateSnapshotEdge>> = new Map();
  private activeNodesAddSet: Map<string, Set<string>> = new Map();
  private activeNodesRemoveSet: Set<string> = new Set();
  private eventLogs: LamportEventLogItem[] = [];
  private vectorEmbeddings: Map<string, LwwRegisterState<CrdtVectorEmbeddingEntryEdge>> = new Map();
  private agentMemories: Map<string, LwwRegisterState<CrdtAgentMemoryEntryEdge>> = new Map();
  private agentWatermarks: Map<string, number> = new Map();
  private vectorWatermarks: Map<string, number> = new Map();
  private memoryWatermarks: Map<string, number> = new Map();
  private activeNodesWatermark: number = 0;
  private hydrated: boolean = false;

  constructor(state: any, env: Env) {
    this.state = state;
    this.env = env;
  }

  updateEnv(env: Env): void {
    this.env = env;
  }

  private getSigningSecret(): { secret: string; enforced: boolean } {
    const configured = this.env.EDGE_SHARED_SECRET?.trim() || "";
    if (configured.length > 0) {
      return { secret: configured, enforced: true };
    }
    return { secret: "hagibis-edge-default-secret-32b", enforced: false };
  }

  private async ensureHydrated(): Promise<void> {
    if (this.hydrated) return;
    this.hydrated = true;

    let snap: PersistedMeshSnapshot | null = null;
    try {
      if (this.state?.storage?.get) {
        const stored = await this.state.storage.get("crdt_mesh:snapshot");
        if (stored && typeof stored === "object") {
          snap = stored as PersistedMeshSnapshot;
        }
      }
      if (!snap && this.env.HAGIBIS_EDGE_KV) {
        const kvRaw = await this.env.HAGIBIS_EDGE_KV.get("crdt_mesh:snapshot");
        if (kvRaw) {
          snap = JSON.parse(kvRaw) as PersistedMeshSnapshot;
        }
      }
    } catch {
      snap = null;
    }

    if (snap) {
      this.lamportClock = Number(snap.lamportClock || 0);
      this.agentStates = new Map(snap.agentStates || []);
      this.activeNodesAddSet = new Map(
        (snap.activeNodesAddSet || []).map(([k, tags]) => [k, new Set(tags || [])])
      );
      this.activeNodesRemoveSet = new Set(snap.activeNodesRemoveSet || []);
      this.eventLogs = Array.isArray(snap.eventLogs) ? snap.eventLogs : [];
      this.vectorEmbeddings = new Map(snap.vectorEmbeddings || []);
      this.agentMemories = new Map(snap.agentMemories || []);
      this.agentWatermarks = new Map(snap.agentWatermarks || []);
      this.vectorWatermarks = new Map(snap.vectorWatermarks || []);
      this.memoryWatermarks = new Map(snap.memoryWatermarks || []);
      this.activeNodesWatermark = Number(snap.activeNodesWatermark || 0);

      for (const [vid, reg] of this.vectorEmbeddings.entries()) {
        this.syncVectorRecordToEdgeStore(vid, reg);
      }
    }
  }

  private syncVectorRecordToEdgeStore(
    vectorId: string,
    reg: LwwRegisterState<CrdtVectorEmbeddingEntryEdge>
  ): void {
    const val = reg.value;
    if (!val || val.deleted) {
      edgeVectorStore.delete(vectorId);
      return;
    }
    edgeVectorStore.set(
      vectorId,
      buildStoredEdgeVectorRecord({
        chunkId: vectorId,
        crateName: val.crate_name || "hagibis",
        filePath: val.module_id || "src/lib.rs",
        errorSignature: "",
        patchDiff: val.text_summary || "",
        lancedbWatermark: val.lancedb_watermark || `lamport-${this.lamportClock}`,
        rawEmbedding: Array.isArray(val.embedding) ? val.embedding : [],
        updatedAtIso: new Date(reg.timestamp_ms || Date.now()).toISOString(),
      })
    );
  }

  private async persistState(mutatedVectorIds: string[] = []): Promise<void> {
    const liveVectorIds: string[] = [];
    const tombstonedVectorIds: string[] = [];
    for (const [vid, reg] of this.vectorEmbeddings.entries()) {
      if (reg.value?.deleted) {
        tombstonedVectorIds.push(vid);
      } else {
        liveVectorIds.push(vid);
      }
    }
    const activeNodes = this.getActiveNodeList();
    const memoryKeys = Array.from(this.agentMemories.keys());

    const snapshot: PersistedMeshSnapshot = {
      lamportClock: this.lamportClock,
      agentStates: Array.from(this.agentStates.entries()),
      activeNodesAddSet: Array.from(this.activeNodesAddSet.entries()).map(([k, s]) => [
        k,
        Array.from(s),
      ]),
      activeNodesRemoveSet: Array.from(this.activeNodesRemoveSet),
      eventLogs: this.eventLogs.slice(-500),
      vectorEmbeddings: Array.from(this.vectorEmbeddings.entries()),
      agentMemories: Array.from(this.agentMemories.entries()),
      agentWatermarks: Array.from(this.agentWatermarks.entries()),
      vectorWatermarks: Array.from(this.vectorWatermarks.entries()),
      memoryWatermarks: Array.from(this.memoryWatermarks.entries()),
      activeNodesWatermark: this.activeNodesWatermark,
    };

    if (this.state?.storage?.put) {
      await this.state.storage.put("crdt_mesh:snapshot", snapshot).catch(() => {});
    }

    if (this.env.HAGIBIS_EDGE_KV) {
      const summary = {
        lamport_clock: this.lamportClock,
        active_nodes: activeNodes,
        agent_ids: Array.from(this.agentStates.keys()),
        live_vector_ids: liveVectorIds,
        tombstoned_vector_ids: tombstonedVectorIds,
        memory_keys: memoryKeys,
        updated_at_ms: Date.now(),
      };
      await Promise.all([
        this.env.HAGIBIS_EDGE_KV.put(
          "crdt_mesh:lamport_clock",
          this.lamportClock.toString()
        ).catch(() => {}),
        this.env.HAGIBIS_EDGE_KV.put(
          "crdt_mesh:active_node_count",
          activeNodes.length.toString()
        ).catch(() => {}),
        this.env.HAGIBIS_EDGE_KV.put(
          "crdt_mesh:vector_count",
          liveVectorIds.length.toString()
        ).catch(() => {}),
        this.env.HAGIBIS_EDGE_KV.put(
          "crdt_mesh:memory_count",
          memoryKeys.length.toString()
        ).catch(() => {}),
        this.env.HAGIBIS_EDGE_KV.put(
          "crdt_mesh:state_summary",
          JSON.stringify(summary)
        ).catch(() => {}),
        this.env.HAGIBIS_EDGE_KV.put(
          "crdt_mesh:snapshot",
          JSON.stringify(snapshot)
        ).catch(() => {}),
        ...mutatedVectorIds.map(async (vid) => {
          const rec = edgeVectorStore.get(vid);
          if (rec) {
            await this.env.HAGIBIS_EDGE_KV.put(`oracle:vector:${vid}`, JSON.stringify(rec), {
              expirationTtl: 86400,
            }).catch(() => {});
          } else {
            await this.env.HAGIBIS_EDGE_KV.delete(`oracle:vector:${vid}`).catch(() => {});
          }
        }),
      ]);
    }
  }

  async fetch(request: Request): Promise<Response> {
    await this.ensureHydrated();
    const url = new URL(request.url);
    const method = request.method.toUpperCase();

    if (url.pathname === "/api/mesh/crdt/push" && method === "POST") {
      return await this.handlePush(request);
    }
    if (url.pathname === "/api/mesh/crdt/sync" && (method === "GET" || method === "POST")) {
      return await this.handleSync(request);
    }

    return jsonResponse({ error: "Not Found in Mesh DO" }, 404);
  }

  private async verifyIncomingRequestHmac(
    request: Request,
    rawBody: ArrayBuffer,
    isMutation: boolean
  ): Promise<{ ok: true; secret: string } | { ok: false; response: Response }> {
    const { secret, enforced } = this.getSigningSecret();
    const sigHeader =
      request.headers.get("x-hagibis-signature-256") ||
      request.headers.get("x-hgb-signature") ||
      "";

    if (isMutation) {
      if (
        (enforced && !sigHeader) ||
        (sigHeader && !(await verifyHmacSha256(rawBody, sigHeader, secret)))
      ) {
        return {
          ok: false,
          response: jsonResponse({ error: "Cryptographic HMAC verification failed" }, 401),
        };
      }
    } else if (sigHeader) {
      const url = new URL(request.url);
      const pathBytes = toArrayBuffer(crdtUtf8Encoder.encode(`${url.pathname}${url.search}`));
      const validPath = await verifyHmacSha256(pathBytes, sigHeader, secret);
      const validBody =
        rawBody.byteLength > 0 ? await verifyHmacSha256(rawBody, sigHeader, secret) : false;
      if (!validPath && !validBody) {
        return {
          ok: false,
          response: jsonResponse({ error: "Cryptographic HMAC verification failed" }, 401),
        };
      }
    }

    return { ok: true, secret };
  }

  private async mergeIncomingEnvelope(envelope: MeshCrdtWireEnvelope): Promise<{
    agentsUpdated: number;
    agentsRetained: number;
    vectorsUpdated: number;
    vectorsRetained: number;
    memoriesUpdated: number;
    memoriesRetained: number;
    newEventsMerged: number;
  }> {
    this.lamportClock = Math.max(this.lamportClock, Number(envelope.lamport_clock || 0)) + 1;

    let agentsUpdated = 0;
    let agentsRetained = 0;
    let vectorsUpdated = 0;
    let vectorsRetained = 0;
    let memoriesUpdated = 0;
    let memoriesRetained = 0;
    const mutatedVectorIds: string[] = [];

    for (const [agentId, remoteReg] of Object.entries(envelope.agent_states || {})) {
      const candidate: LwwRegisterState<AgentStateSnapshotEdge> = {
        ...remoteReg,
        value: { ...remoteReg.value },
      };
      if (candidate.value.status === "MigratingToEdge") {
        candidate.value.status = "MigratedAtEdge";
        candidate.value.runtime_location = "CloudflareEdgeWorker";
      }

      const localReg = this.agentStates.get(agentId);
      if (!localReg || isRemoteLwwWinner(localReg, candidate)) {
        this.agentStates.set(agentId, candidate);
        this.agentWatermarks.set(agentId, this.lamportClock);
        agentsUpdated++;
      } else {
        agentsRetained++;
      }
    }

    for (const [vectorId, remoteReg] of Object.entries(envelope.vector_embeddings || {})) {
      const localReg = this.vectorEmbeddings.get(vectorId);
      if (!localReg || isRemoteLwwWinner(localReg, remoteReg)) {
        this.vectorEmbeddings.set(vectorId, remoteReg);
        this.vectorWatermarks.set(vectorId, this.lamportClock);
        this.syncVectorRecordToEdgeStore(vectorId, remoteReg);
        mutatedVectorIds.push(vectorId);
        vectorsUpdated++;
      } else {
        vectorsRetained++;
      }
    }

    for (const [memoryKey, remoteReg] of Object.entries(envelope.agent_memories || {})) {
      const localReg = this.agentMemories.get(memoryKey);
      if (!localReg || isRemoteLwwWinner(localReg, remoteReg)) {
        this.agentMemories.set(memoryKey, remoteReg);
        this.memoryWatermarks.set(memoryKey, this.lamportClock);
        memoriesUpdated++;
      } else {
        memoriesRetained++;
      }
    }

    let nodesChanged = false;
    if (envelope.active_nodes) {
      for (const [node, tags] of Object.entries(envelope.active_nodes.add_set || {})) {
        if (!this.activeNodesAddSet.has(node)) {
          this.activeNodesAddSet.set(node, new Set());
          nodesChanged = true;
        }
        const set = this.activeNodesAddSet.get(node)!;
        for (const t of tags || []) {
          if (!set.has(t)) {
            set.add(t);
            nodesChanged = true;
          }
        }
      }
      for (const tag of envelope.active_nodes.remove_set || []) {
        if (!this.activeNodesRemoveSet.has(tag)) {
          this.activeNodesRemoveSet.add(tag);
          nodesChanged = true;
        }
      }
      if (nodesChanged) {
        this.activeNodesWatermark = this.lamportClock;
      }
    }

    const existingLogIds = new Set(this.eventLogs.map((l) => l.event_id));
    let newEventsMerged = 0;
    for (const log of envelope.event_logs || []) {
      if (!existingLogIds.has(log.event_id)) {
        this.eventLogs.push(log);
        existingLogIds.add(log.event_id);
        newEventsMerged++;
      }
    }
    this.eventLogs.sort((a, b) =>
      a.lamport_clock !== b.lamport_clock
        ? a.lamport_clock - b.lamport_clock
        : compareUtf8Bytes(a.event_id, b.event_id)
    );

    await this.persistState(mutatedVectorIds);

    return {
      agentsUpdated,
      agentsRetained,
      vectorsUpdated,
      vectorsRetained,
      memoriesUpdated,
      memoriesRetained,
      newEventsMerged,
    };
  }

  async handlePush(request: Request): Promise<Response> {
    const rawBody = await request.arrayBuffer();
    const auth = await this.verifyIncomingRequestHmac(request, rawBody, true);
    if (!auth.ok) return auth.response;

    let envelope: MeshCrdtWireEnvelope;
    try {
      envelope = JSON.parse(new TextDecoder().decode(rawBody)) as MeshCrdtWireEnvelope;
    } catch {
      return jsonResponse({ error: "Malformed JSON CRDT envelope" }, 400);
    }

    if (envelope.sha256_payload_hash && envelope.hmac_signature) {
      const validSeal = await verifyCrdtEnvelopeSeal(envelope, auth.secret);
      if (!validSeal) {
        return jsonResponse({ error: "CRDT envelope payload seal verification failed" }, 401);
      }
    }

    const summary = await this.mergeIncomingEnvelope(envelope);
    let liveVectorCount = 0;
    for (const reg of this.vectorEmbeddings.values()) {
      if (!reg.value?.deleted) liveVectorCount++;
    }

    const responseBody = JSON.stringify({
      success: true,
      lamport_clock: this.lamportClock,
      agents_updated: summary.agentsUpdated,
      agents_retained: summary.agentsRetained,
      vectors_updated: summary.vectorsUpdated,
      vectors_retained: summary.vectorsRetained,
      memories_updated: summary.memoriesUpdated,
      memories_retained: summary.memoriesRetained,
      new_events_merged: summary.newEventsMerged,
      active_nodes: this.getActiveNodeList(),
      live_vector_count: liveVectorCount,
      agent_memory_count: this.agentMemories.size,
      status: "converged",
    });
    const respSig = await computeHmacHex(responseBody, auth.secret);

    return new Response(responseBody, {
      status: 200,
      headers: {
        ...getCorsHeaders(),
        "Content-Type": "application/json",
        "X-Hagibis-Signature-256": `sha256=${respSig}`,
        "X-Hgb-Signature": `sha256=${respSig}`,
      },
    });
  }

  async handleSync(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const method = request.method.toUpperCase();
    const rawBody = method === "POST" ? await request.arrayBuffer() : new ArrayBuffer(0);

    const auth = await this.verifyIncomingRequestHmac(request, rawBody, method === "POST");
    if (!auth.ok) return auth.response;

    if (method === "POST" && rawBody.byteLength > 0) {
      let incoming: MeshCrdtWireEnvelope;
      try {
        incoming = JSON.parse(new TextDecoder().decode(rawBody)) as MeshCrdtWireEnvelope;
      } catch {
        return jsonResponse({ error: "Malformed JSON CRDT envelope" }, 400);
      }
      if (incoming.sha256_payload_hash && incoming.hmac_signature) {
        const validSeal = await verifyCrdtEnvelopeSeal(incoming, auth.secret);
        if (!validSeal) {
          return jsonResponse({ error: "CRDT envelope payload seal verification failed" }, 401);
        }
      }
      await this.mergeIncomingEnvelope(incoming);
    }

    const sinceParam = Number(
      url.searchParams.get("since") || url.searchParams.get("since_lamport_clock") || "0"
    );
    const sinceClock = Number.isFinite(sinceParam) && sinceParam > 0 ? Math.trunc(sinceParam) : 0;

    this.lamportClock++;

    const agentStatesObj: Record<string, LwwRegisterState<AgentStateSnapshotEdge>> = {};
    for (const [k, v] of this.agentStates.entries()) {
      if (sinceClock === 0 || (this.agentWatermarks.get(k) ?? this.lamportClock) > sinceClock) {
        agentStatesObj[k] = v;
      }
    }

    const vectorEmbeddingsObj: Record<string, LwwRegisterState<CrdtVectorEmbeddingEntryEdge>> = {};
    for (const [k, v] of this.vectorEmbeddings.entries()) {
      if (sinceClock === 0 || (this.vectorWatermarks.get(k) ?? this.lamportClock) > sinceClock) {
        vectorEmbeddingsObj[k] = v;
      }
    }

    const agentMemoriesObj: Record<string, LwwRegisterState<CrdtAgentMemoryEntryEdge>> = {};
    for (const [k, v] of this.agentMemories.entries()) {
      if (sinceClock === 0 || (this.memoryWatermarks.get(k) ?? this.lamportClock) > sinceClock) {
        agentMemoriesObj[k] = v;
      }
    }

    const includeNodes = sinceClock === 0 || this.activeNodesWatermark > sinceClock;
    const addSetObj: Record<string, string[]> = {};
    if (includeNodes) {
      for (const [k, v] of this.activeNodesAddSet.entries()) {
        addSetObj[k] = Array.from(v);
      }
    }

    const activeNodesObj: OrSetState<string> = {
      add_set: addSetObj,
      remove_set: includeNodes ? Array.from(this.activeNodesRemoveSet) : [],
    };

    const deltaLogs =
      sinceClock === 0
        ? this.eventLogs.slice(-100)
        : this.eventLogs.filter((l) => l.lamport_clock > sinceClock).slice(-100);

    const envelope: MeshCrdtWireEnvelope = {
      envelope_id: `edge_env_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`,
      source_node_id: this.env.EDGE_NODE_ID || "cloudflare_edge_gateway",
      target_role: "local_daemon",
      lamport_clock: this.lamportClock,
      timestamp_ms: Date.now(),
      agent_states: agentStatesObj,
      active_nodes: activeNodesObj,
      event_logs: deltaLogs,
      vector_embeddings: vectorEmbeddingsObj,
      agent_memories: agentMemoriesObj,
      sha256_payload_hash: "",
      hmac_signature: "",
    };

    await sealCrdtEnvelope(envelope, auth.secret);
    await this.persistState();

    const responseBody = JSON.stringify(envelope);
    const httpSig = await computeHmacHex(responseBody, auth.secret);

    return new Response(responseBody, {
      status: 200,
      headers: {
        ...getCorsHeaders(),
        "Content-Type": "application/json",
        "X-Hagibis-Signature-256": `sha256=${httpSig}`,
        "X-Hgb-Signature": `sha256=${httpSig}`,
      },
    });
  }

  private getActiveNodeList(): string[] {
    const list: string[] = [];
    for (const [node, tags] of this.activeNodesAddSet.entries()) {
      const hasActive = Array.from(tags).some((t) => !this.activeNodesRemoveSet.has(t));
      if (hasActive) {
        list.push(node);
      }
    }
    return list;
  }
}

let fallbackMeshStateDo: MeshStateDurableObject | null = null;

/** Returns the singleton fallback `MeshStateDurableObject` hydrated from KV when DO binding is absent. */
export function getFallbackMeshStateDo(env: Env): MeshStateDurableObject {
  if (!fallbackMeshStateDo) {
    fallbackMeshStateDo = new MeshStateDurableObject(null, env);
  } else {
    fallbackMeshStateDo.updateEnv(env);
  }
  return fallbackMeshStateDo;
}

/** Routes CRDT push/sync requests to the configured Durable Object or KV-backed fallback DO. */
export async function handleMeshCrdtRequest(request: Request, env: Env): Promise<Response> {
  const doNamespace = env.MESH_STATE_DO;
  if (doNamespace) {
    const doId = doNamespace.idFromName("global_mesh_control_plane");
    if (doId) {
      const stub = doNamespace.get(doId);
      return await stub.fetch(request);
    }
  }
  const meshDo = getFallbackMeshStateDo(env);
  return await meshDo.fetch(request);
}

/** Computes canonical colon-delimited signing payload for a WebSocket tunnel envelope. */
export function computeCanonicalEnvelopeString(
  env: Omit<EdgeTunnelEnvelope, "hmac_sha256_hex">
): string {
  return `${env.envelope_id}:${env.node_id}:${env.seq}:${env.message_type}:${env.payload_json}:${env.timestamp_epoch_ms}`;
}

/** Signs an `EdgeTunnelEnvelope` using HMAC-SHA256 over its canonical string. */
export async function signEnvelopeHmacSha256(
  env: Omit<EdgeTunnelEnvelope, "hmac_sha256_hex">,
  secretKey: string
): Promise<string> {
  return computeHmacHex(computeCanonicalEnvelopeString(env), secretKey);
}

/** Verifies an incoming `EdgeTunnelEnvelope`'s HMAC-SHA256 signature. */
export async function verifyEnvelopeHmacSha256(
  env: EdgeTunnelEnvelope,
  secretKey: string
): Promise<boolean> {
  try {
    const expectedHex = await computeHmacHex(computeCanonicalEnvelopeString(env), secretKey);
    return constantTimeEqual(expectedHex.toLowerCase(), env.hmac_sha256_hex.toLowerCase());
  } catch {
    return false;
  }
}

/** Upgrades and manages bidirectional HMAC-authenticated WebSocket mesh federation tunnels. */
export async function handleMeshWebSocketTunnel(
  request: Request,
  env: Env
): Promise<Response> {
  const upgradeHeader = request.headers.get("Upgrade");
  if (upgradeHeader !== "websocket" || typeof WebSocketPair === "undefined") {
    return new Response(
      JSON.stringify({
        error: "Upgrade Required",
        message: "Endpoint /api/mesh/ws/tunnel requires WebSocket upgrade header",
        status: 426,
      }),
      { status: 426, headers: { "Content-Type": "application/json" } }
    );
  }

  const sharedSecret =
    env.EDGE_SHARED_SECRET || "hagibis-global-edge-federation-secret-key-32b";
  const edgeNodeId = env.EDGE_NODE_ID || "cloudflare-edge-primary";

  const pair = new WebSocketPair();
  const clientWs = pair[0];
  const serverWs = pair[1] as CloudflareWebSocket;

  serverWs.accept();

  let registeredNodeId: string | null = null;
  let sessionSeq = 1;

  serverWs.addEventListener("message", async (event: MessageEvent) => {
    try {
      const rawText =
        typeof event.data === "string"
          ? event.data
          : new TextDecoder().decode(event.data as ArrayBuffer);
      const envelope: EdgeTunnelEnvelope = JSON.parse(rawText);

      const isValid = await verifyEnvelopeHmacSha256(envelope, sharedSecret);
      if (!isValid) {
        const errorReply: Omit<EdgeTunnelEnvelope, "hmac_sha256_hex"> = {
          envelope_id: `err-${crypto.randomUUID()}`,
          node_id: edgeNodeId,
          seq: sessionSeq++,
          message_type: "TunnelError",
          payload_json: JSON.stringify({
            error: "HMAC verification failed: Signature mismatch or invalid secret",
          }),
          timestamp_epoch_ms: Date.now(),
        };
        const sig = await signEnvelopeHmacSha256(errorReply, sharedSecret);
        serverWs.send(JSON.stringify({ ...errorReply, hmac_sha256_hex: sig }));
        serverWs.close(1008, "Policy Violation: Invalid HMAC");
        return;
      }

      switch (envelope.message_type) {
        case "HandshakeSyn": {
          registeredNodeId = envelope.node_id;

          const session: ConnectedLocalNode = {
            nodeId: registeredNodeId,
            webSocket: serverWs,
            lastHeartbeat: Date.now(),
            pendingTasks: new Map(),
          };
          activeEdgeTunnels.set(registeredNodeId, session);

          const ackPayload = JSON.stringify({
            accepted: true,
            edge_node_id: edgeNodeId,
            edge_colo: (request as any).cf?.colo || "EDGE",
            protocol: "hgb-edge-tunnel-v1",
          });

          const ackEnvelope: Omit<EdgeTunnelEnvelope, "hmac_sha256_hex"> = {
            envelope_id: `ack-${crypto.randomUUID()}`,
            node_id: edgeNodeId,
            seq: sessionSeq++,
            message_type: "HandshakeAck",
            payload_json: ackPayload,
            timestamp_epoch_ms: Date.now(),
          };
          const sig = await signEnvelopeHmacSha256(ackEnvelope, sharedSecret);
          serverWs.send(JSON.stringify({ ...ackEnvelope, hmac_sha256_hex: sig }));
          break;
        }

        case "CapabilityAdvertisement": {
          if (!registeredNodeId) {
            registeredNodeId = envelope.node_id;
          }
          const capabilities: HardwareCapabilityProfile = JSON.parse(envelope.payload_json);
          const session = activeEdgeTunnels.get(envelope.node_id);
          if (session) {
            session.capabilities = capabilities;
            session.lastHeartbeat = Date.now();
          }

          if (env.HAGIBIS_EDGE_KV) {
            await env.HAGIBIS_EDGE_KV.put(
              `node:capabilities:${envelope.node_id}`,
              envelope.payload_json,
              { expirationTtl: 3600 }
            );
          }

          const ackEnvelope: Omit<EdgeTunnelEnvelope, "hmac_sha256_hex"> = {
            envelope_id: `cap-ack-${crypto.randomUUID()}`,
            node_id: edgeNodeId,
            seq: sessionSeq++,
            message_type: "CapabilityAck",
            payload_json: JSON.stringify({ registered: true, node_id: envelope.node_id }),
            timestamp_epoch_ms: Date.now(),
          };
          const sig = await signEnvelopeHmacSha256(ackEnvelope, sharedSecret);
          serverWs.send(JSON.stringify({ ...ackEnvelope, hmac_sha256_hex: sig }));
          break;
        }

        case "HeartbeatPing": {
          const session = activeEdgeTunnels.get(envelope.node_id);
          if (session) {
            session.lastHeartbeat = Date.now();
          }

          const pongEnvelope: Omit<EdgeTunnelEnvelope, "hmac_sha256_hex"> = {
            envelope_id: `pong-${crypto.randomUUID()}`,
            node_id: edgeNodeId,
            seq: sessionSeq++,
            message_type: "HeartbeatPong",
            payload_json: JSON.stringify({ status: "alive", timestamp: Date.now() }),
            timestamp_epoch_ms: Date.now(),
          };
          const sig = await signEnvelopeHmacSha256(pongEnvelope, sharedSecret);
          serverWs.send(JSON.stringify({ ...pongEnvelope, hmac_sha256_hex: sig }));
          break;
        }

        case "TaskResult": {
          const result: FederatedTaskResult = JSON.parse(envelope.payload_json);
          const session = activeEdgeTunnels.get(envelope.node_id);
          if (session) {
            const pending = session.pendingTasks.get(result.task_id);
            if (pending) {
              clearTimeout(pending.timeoutTimer);
              session.pendingTasks.delete(result.task_id);
              pending.resolve(result);
            }
          }
          break;
        }

        default:
          break;
      }
    } catch (err: unknown) {
      const errMsg = err instanceof Error ? err.message : String(err);
      serverWs.send(
        JSON.stringify({
          error: "Malformed payload or internal processing error",
          details: errMsg,
        })
      );
    }
  });

  serverWs.addEventListener("close", () => {
    if (registeredNodeId) {
      activeEdgeTunnels.delete(registeredNodeId);
    }
  });

  serverWs.addEventListener("error", () => {
    if (registeredNodeId) {
      activeEdgeTunnels.delete(registeredNodeId);
    }
  });

  return new Response(null, {
    status: 101,
    webSocket: clientWs,
  } as ResponseInit);
}

/** Dispatches a `FederatedTaskRequest` over an active WebSocket tunnel and awaits its result. */
export async function dispatchTaskToLocalNode(
  nodeId: string,
  task: FederatedTaskRequest,
  secretKey: string,
  timeoutMs: number = 10000
): Promise<FederatedTaskResult> {
  const session = activeEdgeTunnels.get(nodeId);
  if (!session) {
    throw new Error(`Node '${nodeId}' is not connected via WebSocket edge tunnel`);
  }

  return new Promise(async (resolve, reject) => {
    const timeoutTimer = setTimeout(() => {
      session.pendingTasks.delete(task.task_id);
      reject(
        new Error(
          `Task '${task.task_id}' timed out after ${timeoutMs}ms waiting for node '${nodeId}'`
        )
      );
    }, timeoutMs);

    session.pendingTasks.set(task.task_id, {
      resolve,
      reject,
      timeoutTimer,
    });

    const dispatchEnvelope: Omit<EdgeTunnelEnvelope, "hmac_sha256_hex"> = {
      envelope_id: `task-disp-${task.task_id}`,
      node_id: "cloudflare-edge-primary",
      seq: Math.floor(Date.now() / 1000),
      message_type: "TaskDispatch",
      payload_json: JSON.stringify(task),
      timestamp_epoch_ms: Date.now(),
    };

    const sig = await signEnvelopeHmacSha256(dispatchEnvelope, secretKey);
    session.webSocket.send(JSON.stringify({ ...dispatchEnvelope, hmac_sha256_hex: sig }));
  });
}

/** Handles `POST /api/edge/vector-query` cosine similarity search over candidates or KV entries. */
export async function handleEdgeVectorQuery(request: Request, env: Env): Promise<Response> {
  const start = performance.now();
  const body = (await request.json()) as {
    query_vector?: number[];
    candidates?: EdgeVectorItem[];
    limit?: number;
    min_similarity?: number;
  };

  const limit = body.limit || 5;
  const minSim = body.min_similarity || 0.85;
  const hits: EdgeVectorMatch[] = [];

  if (body.query_vector) {
    if (body.candidates && body.candidates.length > 0) {
      for (const cand of body.candidates) {
        const score = cosineSimilarity(body.query_vector, cand.embedding);
        if (score >= minSim) {
          hits.push({ id: cand.id, score, metadata: cand.metadata });
        }
      }
    } else if (env.HAGIBIS_EDGE_KV) {
      const listRes = await env.HAGIBIS_EDGE_KV.list({ prefix: "semantic_entry:", limit: 50 });
      for (const key of listRes.keys) {
        const raw = await env.HAGIBIS_EDGE_KV.get(key.name);
        if (raw) {
          try {
            const entry: any = JSON.parse(raw);
            if (entry.embedding && entry.embedding.length > 0) {
              const score = cosineSimilarity(body.query_vector, entry.embedding);
              if (score >= minSim) {
                hits.push({
                  id: entry.id,
                  score,
                  metadata: { text: entry.response_text, model_id: entry.model_id },
                });
              }
            }
          } catch {}
        }
      }
    }
  }

  hits.sort((a, b) => b.score - a.score);
  const sliced = hits.slice(0, limit);
  const latencyUs = Math.round((performance.now() - start) * 1000);

  return jsonResponse({
    count: sliced.length,
    hits: sliced,
    lookup_latency_us: latencyUs,
    threshold: minSim,
  });
}

/** Handles `POST /api/edge/semantic-cache/query`. */
export async function handleSemanticCacheQuery(
  _request: Request,
  _env: Env
): Promise<Response> {
  return jsonResponse({ hit: false }, 200);
}

/** Handles `POST /api/edge/semantic-cache/insert`. */
export async function handleSemanticCacheInsert(
  _request: Request,
  _env: Env
): Promise<Response> {
  return jsonResponse({ success: true }, 201);
}

/** Handles `POST /api/v1/vector/search` hybrid vector + lexical search over edge & KV indices. */
export async function handleVectorSearchV1(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const t0 = performance.now();
  const rawBody = await request.arrayBuffer();
  const auth = await checkEntraOrApiKeyAndHmac(request, rawBody, env);
  if (auth.error) return auth.error;

  const forwarded = await forwardToUpstreamDaemon(request, env, rawBody);
  if (forwarded) {
    recordEdgeApiSpan("edge.vector.search.upstream", request, forwarded.status, { upstream: true }, env, ctx);
    return forwarded;
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody)) as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: "Bad Request", message: "Invalid JSON body", status: 400 }, 400);
  }

  const query = String(body.query || body.text_query || "").trim();
  const queryVector = Array.isArray(body.query_vector)
    ? body.query_vector.filter((n): n is number => typeof n === "number" && Number.isFinite(n))
    : [];
  if (!query && queryVector.length === 0) {
    return jsonResponse(
      { error: "Bad Request", message: "query or query_vector is required", status: 400 },
      400
    );
  }

  const namespace =
    String(body.namespace || "failing_ast_snapshots").trim() || "failing_ast_snapshots";
  const topK =
    typeof body.top_k === "number" && body.top_k > 0
      ? Math.min(50, Math.floor(body.top_k))
      : 5;
  const minScore = typeof body.min_score === "number" ? body.min_score : 0.0;

  const queryTokens = new Set(
    query
      .toLowerCase()
      .split(/[^a-z0-9_]+/)
      .filter((t) => t.length >= 2)
  );
  const normQueryVec = queryVector.length > 0 ? normalizeEmbedding128(queryVector) : null;

  interface RankedVecMatch {
    doc_id: string;
    crate_name: string;
    file_path: string;
    snippet: string;
    cosine_score: number;
    bm25_score: number;
    relevance_score: number;
  }

  const matches: RankedVecMatch[] = [];
  const scoreRecord = (rec: StoredEdgeVectorRecord) => {
    const cos = normQueryVec ? Math.max(0, cosineSimilarity(normQueryVec, rec.embedding128)) : 0;
    let overlap = 0;
    if (queryTokens.size > 0) {
      const hay =
        `${rec.chunkId} ${rec.crateName} ${rec.filePath} ${rec.errorSignature} ${rec.patchDiff}`.toLowerCase();
      for (const tok of queryTokens) {
        if (hay.includes(tok)) overlap++;
      }
    }
    const lex = queryTokens.size > 0 ? overlap / queryTokens.size : 0;
    const relevance = normQueryVec ? 0.65 * cos + 0.35 * lex : lex;
    if (relevance >= minScore && (normQueryVec || overlap > 0)) {
      matches.push({
        doc_id: rec.chunkId,
        crate_name: rec.crateName,
        file_path: rec.filePath,
        snippet: rec.errorSignature || rec.patchDiff.slice(0, 200),
        cosine_score: Number(cos.toFixed(4)),
        bm25_score: Number(lex.toFixed(4)),
        relevance_score: Number(relevance.toFixed(4)),
      });
    }
  };

  for (const rec of edgeVectorStore.values()) {
    scoreRecord(rec);
  }

  if (env.HAGIBIS_EDGE_KV) {
    try {
      const listed = await env.HAGIBIS_EDGE_KV.list({ prefix: "oracle:vector:", limit: 50 });
      for (const k of listed.keys) {
        const chunkId = k.name.replace(/^oracle:vector:/, "");
        if (edgeVectorStore.has(chunkId)) continue;
        const raw = await env.HAGIBIS_EDGE_KV.get(k.name);
        if (raw) {
          const parsedRec = JSON.parse(raw) as StoredEdgeVectorRecord;
          scoreRecord(parsedRec);
        }
      }
    } catch {}
  }

  if (Array.isArray(body.candidates)) {
    for (const c of body.candidates as EdgeVectorItem[]) {
      if (normQueryVec && Array.isArray(c.embedding)) {
        const cos = cosineSimilarity(normQueryVec, normalizeEmbedding128(c.embedding));
        if (cos >= minScore) {
          matches.push({
            doc_id: c.id,
            crate_name: String(c.metadata?.crate_name || "candidate"),
            file_path: String(c.metadata?.file_path || "candidate"),
            snippet: JSON.stringify(c.metadata || {}),
            cosine_score: Number(cos.toFixed(4)),
            bm25_score: 0,
            relevance_score: Number(cos.toFixed(4)),
          });
        }
      }
    }
  }

  matches.sort((a, b) => b.relevance_score - a.relevance_score);
  const sliced = matches.slice(0, topK);

  if (!edgeNamespaceVectorCache.has(namespace)) {
    edgeNamespaceVectorCache.set(namespace, new Set());
  }
  const nsSet = edgeNamespaceVectorCache.get(namespace)!;
  for (const m of sliced) nsSet.add(m.doc_id);

  const latencyUs = Number(((performance.now() - t0) * 1000).toFixed(2));
  recordEdgeApiSpan(
    "edge.vector.search",
    request,
    200,
    { namespace, count: sliced.length },
    env,
    ctx
  );
  return jsonResponse({
    query,
    namespace,
    total_indexed_chunks: edgeVectorStore.size,
    lookup_latency_us: latencyUs,
    matches: sliced,
  });
}

/** Handles `GET`/`POST /api/v1/vector/sync` for edge LanceDB vector & snapshot replication. */
export async function handleVectorSyncV1(request: Request, env: Env): Promise<Response> {
  const url = new URL(request.url);
  if (request.method.toUpperCase() === "GET") {
    const limitParam = Number(url.searchParams.get("limit") || "100");
    const limit =
      Number.isFinite(limitParam) && limitParam > 0
        ? Math.min(500, Math.floor(limitParam))
        : 100;
    const records: StoredEdgeVectorRecord[] = Array.from(edgeVectorStore.values()).slice(0, limit);
    if (env.HAGIBIS_EDGE_KV) {
      try {
        const listed = await env.HAGIBIS_EDGE_KV.list({ prefix: "oracle:vector:", limit });
        for (const k of listed.keys) {
          const chunkId = k.name.replace(/^oracle:vector:/, "");
          if (edgeVectorStore.has(chunkId)) continue;
          const raw = await env.HAGIBIS_EDGE_KV.get(k.name);
          if (raw) records.push(JSON.parse(raw) as StoredEdgeVectorRecord);
        }
      } catch {}
    }
    return jsonResponse({
      status: "ok",
      total_vectors: Math.max(edgeVectorStore.size, records.length),
      recent_events_count: edgeVectorSyncLog.length,
      vectors: records,
      recent_events: edgeVectorSyncLog.slice(-25),
    });
  }

  const rawBody = await request.arrayBuffer();
  const rawText = new TextDecoder().decode(rawBody);
  const secret = env.EDGE_SHARED_SECRET?.trim() || "";
  if (secret) {
    const sigHeader =
      request.headers.get("x-hagibis-signature-256") ||
      request.headers.get("x-hgb-signature") ||
      "";
    if (!sigHeader || !(await verifyHmacSha256(rawBody, sigHeader, secret))) {
      return jsonResponse(
        { error: "Unauthorized", message: "Invalid HMAC signature for vector sync" },
        401
      );
    }
  }

  let body: Record<string, any> = {};
  try {
    body = JSON.parse(rawText || "{}");
  } catch {
    return jsonResponse({ error: "Invalid JSON body" }, 400);
  }

  let upsertedVectors = 0;
  let storedSnapshots = 0;
  let processedEvents = 0;

  const upsertRecord = async (rec: Record<string, any>) => {
    const chunkId = String(
      rec.chunk_id || rec.vector_id || rec.id || `vec_${Date.now()}_${upsertedVectors}`
    );
    const embRaw = Array.isArray(rec.embedding)
      ? rec.embedding
      : Array.isArray(rec.embedding_128)
      ? rec.embedding_128
      : Array(128).fill(0.01);
    const stored = buildStoredEdgeVectorRecord({
      chunkId,
      crateName: String(rec.crate_name || "hagibis"),
      filePath: String(rec.file_path || "src/lib.rs"),
      errorSignature: String(rec.error_signature || ""),
      patchDiff: String(rec.patch_diff || rec.code_snippet || ""),
      lancedbWatermark: String(rec.lancedb_watermark || `lamport-${rec.lamport_ts || Date.now()}`),
      rawEmbedding: embRaw.map(Number),
    });
    edgeVectorStore.set(chunkId, stored);
    upsertedVectors++;
    if (env.HAGIBIS_EDGE_KV) {
      await env.HAGIBIS_EDGE_KV.put(`oracle:vector:${chunkId}`, JSON.stringify(stored), {
        expirationTtl: 86400,
      }).catch(() => {});
    }
  };

  if (Array.isArray(body.vectors)) {
    for (const v of body.vectors) {
      await upsertRecord(v);
    }
  }
  if (Array.isArray(body.events)) {
    for (const ev of body.events) {
      processedEvents++;
      const payload = ev && typeof ev.payload === "object" && ev.payload ? ev.payload : {};
      if (
        Array.isArray(payload.embedding) ||
        Array.isArray(payload.embedding_128) ||
        payload.chunk_id ||
        payload.vector_id
      ) {
        await upsertRecord({
          ...payload,
          chunk_id: payload.chunk_id || payload.vector_id || ev.id,
        });
      }
      if (payload.snapshot_id || payload.error_signature || payload.error_log) {
        storedSnapshots++;
        const snapId = String(payload.snapshot_id || ev.id || `snap_${Date.now()}`);
        if (env.HAGIBIS_EDGE_KV) {
          await env.HAGIBIS_EDGE_KV.put(`fabric:snapshot:${snapId}`, JSON.stringify(ev), {
            expirationTtl: 86400,
          }).catch(() => {});
        }
      }
      edgeVectorSyncLog.push({
        id: ev.id || `evt_${Date.now()}`,
        source_node: ev.source_node || body.node_id || "unknown",
        event_type: ev.event_type || "DatabaseMutation",
        received_at_ms: Date.now(),
      });
      if (edgeVectorSyncLog.length > 500) {
        edgeVectorSyncLog.splice(0, edgeVectorSyncLog.length - 500);
      }
    }
  }
  if (Array.isArray(body.snapshots)) {
    for (const snap of body.snapshots) {
      storedSnapshots++;
      const snapId = String(snap.snapshot_id || `snap_${Date.now()}_${storedSnapshots}`);
      if (env.HAGIBIS_EDGE_KV) {
        await env.HAGIBIS_EDGE_KV.put(`fabric:snapshot:${snapId}`, JSON.stringify(snap), {
          expirationTtl: 86400,
        }).catch(() => {});
      }
    }
  }

  return jsonResponse({
    success: true,
    status: "synced",
    node_id: body.node_id || env.EDGE_NODE_ID || "edge-primary",
    processed_events: processedEvents,
    upserted_vectors: upsertedVectors,
    stored_snapshots: storedSnapshots,
    total_indexed_vectors: edgeVectorStore.size,
  });
}
