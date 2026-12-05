/**
 * Comprehensive verification suite for the modularized Hagibis Cloudflare Worker
 * ES-module bundle (`worker/index.ts` and supporting modules).
 *
 * Runs directly under `node --experimental-strip-types` and strictly type-checks
 * under `tsc --noEmit` with realistic KV, D1, ExecutionContext, and DO mocks
 * isolated exclusively within this test harness.
 */

import * as workerModule from "./index.ts";
import workerDefault, {
  MeshStateDurableObject,
  buildHagibisIncidentCard,
  buildHagibisStatusCardTs,
  computeHmacHex,
  encodeAuthenticatedBinaryQuicFrame,
  humanizeEdgeText,
  predictResourceExhaustionEwmaTs,
  sealCrdtEnvelope,
  signEntraJwtHs256,
  verifyEntraJwtHs256,
  verifyHmacSha256,
  type Env,
  type MeshCrdtWireEnvelope,
} from "./index.ts";

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) {
    throw new Error(`Assertion failed: ${message}`);
  }
}

function createTestEnv(): {
  env: Env;
  kvStore: Map<string, string>;
  d1Rows: Array<{ sql: string; args: unknown[] }>;
  waitUntilPromises: Promise<unknown>[];
  ctx: ExecutionContext;
} {
  const kvStore = new Map<string, string>();
  const d1Rows: Array<{ sql: string; args: unknown[] }> = [];
  const waitUntilPromises: Promise<unknown>[] = [];

  const kv: KVNamespace = {
    async get(key: string, options?: any): Promise<any> {
      const val = kvStore.get(key) ?? null;
      if (val !== null && options === "json") {
        return JSON.parse(val);
      }
      return val;
    },
    async put(key: string, value: string | ArrayBuffer | ArrayBufferView | ReadableStream) {
      kvStore.set(key, typeof value === "string" ? value : String(value));
    },
    async delete(key: string) {
      kvStore.delete(key);
    },
    async list(options?: { prefix?: string; limit?: number }) {
      const prefix = options?.prefix || "";
      const limit = options?.limit ?? 1000;
      const keys = Array.from(kvStore.keys())
        .filter((k) => k.startsWith(prefix))
        .slice(0, limit)
        .map((name) => ({ name }));
      return { keys, list_complete: true };
    },
  };

  const d1: D1Database = {
    prepare(query: string): D1PreparedStatement {
      let boundArgs: unknown[] = [];
      const stmt: D1PreparedStatement = {
        bind(...values: unknown[]) {
          boundArgs = values;
          return stmt;
        },
        async first<T = unknown>(): Promise<T | null> {
          return null;
        },
        async run<T = unknown>(): Promise<D1Result<T>> {
          d1Rows.push({ sql: query, args: boundArgs });
          return { success: true, results: [] };
        },
        async all<T = unknown>(): Promise<D1Result<T>> {
          return { success: true, results: [] };
        },
        async raw<T = unknown>(): Promise<T[]> {
          return [];
        },
      };
      return stmt;
    },
    async dump() {
      return new ArrayBuffer(0);
    },
    async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
      const out: D1Result<T>[] = [];
      for (const s of statements) {
        out.push(await s.run<T>());
      }
      return out;
    },
    async exec() {
      return { success: true };
    },
  };

  const doStorageMap = new Map<string, unknown>();
  const doInstances = new Map<string, MeshStateDurableObject>();

  const env: Env = {
    ENVIRONMENT: "test",
    DEPLOYED_BY: "hagibis-modular-verifier",
    TUNNEL_PROTOCOL_VERSION: "2",
    HMAC_ALGORITHM: "SHA-256",
    HAGIBIS_EDGE_KV: kv,
    HAGIBIS_D1_DB: d1,
    EDGE_SHARED_SECRET: "test-edge-shared-secret-32bytes!",
    EDGE_NODE_ID: "edge-test-node-01",
    HAGIBIS_API_KEY: "test-hagibis-api-key",
    ENTRA_JWT_SECRET: "test-entra-jwt-secret-32bytes!!",
    ENTRA_TENANT_ID: "tenant-hagibis-001",
    ENTRA_AUDIENCE: "api://hagibis-control-plane",
    MESH_STATE_DO: {
      idFromName(name: string) {
        return name;
      },
      get(id: string) {
        let instance = doInstances.get(id);
        if (!instance) {
          instance = new MeshStateDurableObject(
            {
              storage: {
                get: async (k: string) => doStorageMap.get(k) ?? null,
                put: async (k: string, v: unknown) => {
                  doStorageMap.set(k, v);
                },
              },
            },
            env
          );
          doInstances.set(id, instance);
        }
        return {
          fetch: (req: Request | string) =>
            instance!.fetch(typeof req === "string" ? new Request(req) : req),
        };
      },
    },
  };

  const ctx: ExecutionContext = {
    waitUntil(promise: Promise<unknown>) {
      waitUntilPromises.push(promise);
    },
    passThroughOnException() {},
  };

  return { env, kvStore, d1Rows, waitUntilPromises, ctx };
}

async function signedJsonRequest(
  url: string,
  payload: unknown,
  secret: string,
  extraHeaders: Record<string, string> = {}
): Promise<Request> {
  const bodyStr = JSON.stringify(payload);
  const sig = await computeHmacHex(bodyStr, secret);
  return new Request(url, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "X-Hagibis-Signature-256": `sha256=${sig}`,
      ...extraHeaders,
    },
    body: bodyStr,
  });
}

async function run(): Promise<void> {
  const expectedBaselineExports = [
    "AsyncTelemetryQueue",
    "EdgeSpan",
    "EdgeTracer",
    "MeshStateDurableObject",
    "QUIC_HEADER_SIZE",
    "QUIC_TUNNEL_MAGIC",
    "QUIC_TUNNEL_VERSION",
    "STREAM_TYPE_MICROVM",
    "TelemetryBatchBuffer",
    "TelemetryBufferDurableObject",
    "TelemetryCircuitBreaker",
    "activeEdgeTunnels",
    "buildEdgePowerAutomateAdaptiveCard",
    "buildHagibisIncidentCard",
    "buildHagibisStatusCardTs",
    "buildPowerPlatformOtelSummary",
    "computeCanonicalEnvelopeString",
    "default",
    "dispatchPowerAutomateAlert",
    "dispatchTaskToLocalNode",
    "encodeAuthenticatedBinaryQuicFrame",
    "exportEdgeTelemetry",
    "extractTraceContext",
    "formatTraceparent",
    "generateHexId",
    "generateRootTraceContext",
    "getGlobalTelemetryQueue",
    "handleMeshWebSocketTunnel",
    "humanizeEdgeText",
    "injectTraceContext",
    "predictResourceExhaustionEwmaTs",
    "propagateToMicrovmTask",
    "queueEdgeSpan",
    "resetGlobalTelemetryQueue",
    "signEntraJwtHs256",
    "signEnvelopeHmacSha256",
    "verifyEntraJwtHs256",
    "verifyEnvelopeHmacSha256",
    "withEdgeTracing",
  ];

  const actualKeys = Object.keys(workerModule);
  for (const name of expectedBaselineExports) {
    assert(name in workerModule, `Missing export '${name}' from worker/index.ts`);
  }
  assert(typeof workerDefault.fetch === "function", "default.fetch must be a function");
  console.log(`✓ Verified ${actualKeys.length} runtime exports (including all ${expectedBaselineExports.length} baseline+required exports)`);

  // Verify direct ESM loading of every submodule
  const submoduleNames = [
    "./types.ts",
    "./auth_crypto.ts",
    "./telemetry_proxy.ts",
    "./vector_crdt_proxy.ts",
    "./mcp_router.ts",
    "./enterprise_integrations.ts",
  ];
  for (const modPath of submoduleNames) {
    const mod = await import(modPath);
    assert(Object.keys(mod).length > 0, `Submodule ${modPath} should export symbols`);
  }
  console.log(`✓ Verified all ${submoduleNames.length} submodules load cleanly via ESM`);

  // Unit checks for exported primitives
  const quicPayload = new TextEncoder().encode(JSON.stringify({ hello: "microvm" }));
  const quicFrame = await encodeAuthenticatedBinaryQuicFrame(
    quicPayload,
    7,
    4,
    "test-secret"
  );
  assert(quicFrame.frame.length === 100 + quicPayload.length, "QUIC frame length mismatch");
  assert(
    String.fromCharCode(...quicFrame.frame.slice(0, 4)) === "HGBQ",
    "QUIC magic mismatch"
  );
  assert(quicFrame.sha256Hex.length === 64 && quicFrame.hmacHex.length === 64, "Invalid QUIC digests");

  const ewma = predictResourceExhaustionEwmaTs([
    { cpuUtilizationPct: 40, memoryUsagePct: 72, npuLatencyUs: 120, queueDepth: 4 },
    { cpuUtilizationPct: 68, memoryUsagePct: 86, npuLatencyUs: 190, queueDepth: 8 },
  ]);
  assert(ewma.recommendAstCompaction === true, "EWMA should recommend AST compaction above 80%");
  assert(ewma.exhaustionRiskLevel === "HIGH" || ewma.exhaustionRiskLevel === "CRITICAL", "Expected elevated risk");

  const incidentCard = buildHagibisIncidentCard({
    crateName: "hgb-core",
    errorSig: "E0308: mismatched types",
    governorState: "OPEN",
    severityLevel: "CRITICAL",
    repositoryUri: "https://github.com/hagibis/core",
    incidentId: "inc-1",
    timestamp: new Date().toISOString(),
    hmacSignature: "sha256=deadbeef",
    nonce: "nonce-1",
  });
  assert(incidentCard.type === "AdaptiveCard" && incidentCard.version === "1.5", "Incident card invalid");

  const statusCard = buildHagibisStatusCardTs({
    pidGovernorState: "CLOSED",
    ewmaPredictedScore: 0.25,
    cpuUtilizationPct: 22.5,
    memoryUsagePct: 44.0,
    microvmHealth: "HEALTHY",
    npuLatencyUs: 135.2,
    oracleCorrelationSummary: "synced",
    targetCrate: "hgb-core",
    vectorNamespace: "failing_ast_snapshots",
  });
  assert(statusCard.type === "AdaptiveCard", "Status card invalid");

  const jwtSecret = "test-entra-jwt-secret-32bytes!!";
  const jwt = await signEntraJwtHs256(
    {
      sub: "ops-admin@hagibis.dev",
      tid: "tenant-hagibis-001",
      aud: "api://hagibis-control-plane",
      exp: Math.floor(Date.now() / 1000) + 300,
    },
    jwtSecret
  );
  const jwtCheck = await verifyEntraJwtHs256(
    jwt,
    jwtSecret,
    "tenant-hagibis-001",
    "api://hagibis-control-plane"
  );
  assert(jwtCheck.valid && jwtCheck.claims?.sub === "ops-admin@hagibis.dev", "JWT verification failed");
  const badJwtCheck = await verifyEntraJwtHs256(jwt, "wrong-secret");
  assert(!badJwtCheck.valid, "JWT with wrong secret must fail");

  const humanized = humanizeEdgeText(
    "As an AI language model, error[E0382]: use of moved value in `let x = y;`.",
    "executive"
  );
  assert(humanized.startsWith("Status:") && humanized.includes("`let x = y;`"), "Humanizer failed");
  console.log("✓ Verified QUIC HGBQ framing, EWMA, Adaptive Cards, Entra HS256 JWT, and humanizer");

  const { env, kvStore, d1Rows, ctx } = createTestEnv();
  const base = "https://edge.hagibis.test";
  const secret = env.EDGE_SHARED_SECRET!;
  const apiKey = env.HAGIBIS_API_KEY!;

  // 1. CORS OPTIONS
  const optRes = await workerDefault.fetch(new Request(`${base}/health`, { method: "OPTIONS" }), env, ctx);
  assert(optRes.status === 204 && optRes.headers.get("Access-Control-Allow-Origin") === "*", "OPTIONS failed");

  // 2. Status & Telemetry
  const healthRes = await workerDefault.fetch(new Request(`${base}/api/edge/status`), env, ctx);
  assert(healthRes.status === 200, "/api/edge/status failed");
  const healthJson = (await healthRes.json()) as any;
  assert(healthJson.status === "healthy", "Unexpected status payload");

  const telRes = await workerDefault.fetch(
    new Request(`${base}/api/edge/telemetry`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ cpu_temp_c: 54.2, memory_used_pct: 41.0 }),
    }),
    env,
    ctx
  );
  assert(telRes.status === 200 && kvStore.has("edge_telemetry:latest"), "Telemetry ingest failed");

  // 3. Humanize route + 405 enforcement
  const humRes = await workerDefault.fetch(
    new Request(`${base}/api/v1/humanize`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ text: "In conclusion, error[E0308]: mismatched types in `foo()`." }),
    }),
    env,
    ctx
  );
  assert(humRes.status === 200, "/api/v1/humanize failed");
  const humJson = (await humRes.json()) as any;
  assert(humJson.ok === true && humJson.humanized_text.includes("`foo()`"), "Humanize output mismatch");

  const hum405 = await workerDefault.fetch(new Request(`${base}/api/v1/humanize`, { method: "GET" }), env, ctx);
  assert(hum405.status === 405 && hum405.headers.get("Allow")?.includes("POST"), "Expected 405 on GET /api/v1/humanize");

  // 4. Vector query & v1 vector sync + search
  const vecQueryRes = await workerDefault.fetch(
    new Request(`${base}/api/edge/vector-query`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        query_vector: [1, 0, 0],
        candidates: [
          { id: "match-1", embedding: [0.99, 0.1, 0], metadata: { crate: "hgb-core" } },
          { id: "miss-1", embedding: [0, 1, 0] },
        ],
        min_similarity: 0.85,
      }),
    }),
    env,
    ctx
  );
  assert(vecQueryRes.status === 200, "/api/edge/vector-query failed");
  const vecQueryJson = (await vecQueryRes.json()) as any;
  assert(vecQueryJson.count === 1 && vecQueryJson.hits[0].id === "match-1", "Vector query ranking failed");

  const syncReq = await signedJsonRequest(
    `${base}/api/v1/vector/sync`,
    {
      node_id: "local-node-1",
      vectors: [
        {
          chunk_id: "vec-ast-01",
          crate_name: "hgb-mesh",
          file_path: "src/crdt.rs",
          error_signature: "E0382 borrow checker conflict",
          embedding: Array.from({ length: 128 }, (_, i) => (i === 0 ? 1 : 0)),
        },
      ],
    },
    secret
  );
  const syncRes = await workerDefault.fetch(syncReq, env, ctx);
  assert(syncRes.status === 200, "/api/v1/vector/sync failed");

  const searchReq = await signedJsonRequest(
    `${base}/api/v1/vector/search`,
    { query: "E0382 borrow", query_vector: [1, 0, 0], top_k: 3 },
    secret,
    { Authorization: `Bearer ${jwt}` }
  );
  const searchRes = await workerDefault.fetch(searchReq, env, ctx);
  assert(searchRes.status === 200, "/api/v1/vector/search failed");
  const searchJson = (await searchRes.json()) as any;
  assert(searchJson.matches.some((m: any) => m.doc_id === "vec-ast-01"), "Synced vector not found in search");

  // 5. CRDT Durable Object Push & Sync
  const crdtEnvelope: MeshCrdtWireEnvelope = {
    envelope_id: "env-crdt-test-1",
    source_node_id: "local-daemon-1",
    target_role: "edge_bridge",
    lamport_clock: 10,
    timestamp_ms: Date.now(),
    agent_states: {
      "agent-1": {
        timestamp_ms: Date.now(),
        generation: 1,
        author_node_id: "local-daemon-1",
        value: {
          agent_id: "agent-1",
          role: "healer",
          status: "MigratingToEdge",
          runtime_location: "LocalSilicon",
          memory_context_hash: "abc123",
          vector_embedding_refs: ["vec-ast-01"],
          metadata: {},
          updated_at_ms: Date.now(),
        },
      },
    },
    active_nodes: { add_set: { "local-daemon-1": ["tag-1"] }, remove_set: [] },
    event_logs: [
      {
        event_id: "evt-1",
        lamport_clock: 10,
        author_node_id: "local-daemon-1",
        event_type: "AgentMigrated",
        payload_summary: "migrated",
        timestamp_ms: Date.now(),
      },
    ],
    sha256_payload_hash: "",
    hmac_signature: "",
  };
  await sealCrdtEnvelope(crdtEnvelope, secret);
  const crdtPushReq = await signedJsonRequest(`${base}/api/mesh/crdt/push`, crdtEnvelope, secret);
  const crdtPushRes = await workerDefault.fetch(crdtPushReq, env, ctx);
  assert(crdtPushRes.status === 200, "CRDT push failed");
  const crdtPushJson = (await crdtPushRes.json()) as any;
  assert(crdtPushJson.status === "converged" && crdtPushJson.agents_updated === 1, "CRDT convergence failed");

  const crdtSyncRes = await workerDefault.fetch(new Request(`${base}/api/mesh/crdt/sync?since=0`), env, ctx);
  assert(crdtSyncRes.status === 200, "CRDT sync failed");
  const crdtSyncBody = await crdtSyncRes.text();
  const crdtSyncSig = crdtSyncRes.headers.get("X-Hagibis-Signature-256") || "";
  assert(
    await verifyHmacSha256(new TextEncoder().encode(crdtSyncBody).buffer, crdtSyncSig, secret),
    "CRDT sync response HMAC invalid"
  );
  const crdtSyncJson = JSON.parse(crdtSyncBody) as MeshCrdtWireEnvelope;
  assert(crdtSyncJson.agent_states["agent-1"].value.status === "MigratedAtEdge", "Agent migration status failed");

  // 6. MCP & Execution routes (Webhook, MicroVM, WASI, Compile, Chaos, GraphQL, OpenAPI)
  const webhookPayload = JSON.stringify({
    action: "synchronize",
    repository: { full_name: "hagibis/hagibis" },
    ref: "refs/heads/main",
  });
  const webhookSig = await computeHmacHex(webhookPayload, secret);
  const webhookRes = await workerDefault.fetch(
    new Request(`${base}/api/edge/webhook`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-github-event": "pull_request",
        "x-hub-signature-256": `sha256=${webhookSig}`,
      },
      body: webhookPayload,
    }),
    env,
    ctx
  );
  assert(webhookRes.status === 200, "/api/edge/webhook failed");
  const webhookJson = (await webhookRes.json()) as any;
  assert(webhookJson.analysis.directive === "DispatchToFirecracker" && d1Rows.length >= 1, "Webhook directive failed");

  const microvmReq = await signedJsonRequest(
    `${base}/api/edge/microvm/dispatch`,
    { task_id: "vm-task-1", tool_or_command: "uname -a", payload: {} },
    secret
  );
  const microvmRes = await workerDefault.fetch(microvmReq, env, ctx);
  assert(microvmRes.status === 202 && kvStore.has("microvm:queue:vm-task-1"), "MicroVM dispatch failed");

  const wasiReq = await signedJsonRequest(
    `${base}/api/edge/wasm/execute`,
    { task_id: "wasi-1", tool_name: "ast_check" },
    secret
  );
  const wasiRes = await workerDefault.fetch(wasiReq, env, ctx);
  assert(wasiRes.status === 200, "WASI execute failed");

  const compileReq = await signedJsonRequest(
    `${base}/api/v1/compile`,
    { crateName: "hgb-core", simulateFailure: true, compilerDiagnostics: "error[E0308]" },
    secret,
    { Authorization: `Bearer ${jwt}` }
  );
  const compileRes = await workerDefault.fetch(compileReq, env, ctx);
  assert(compileRes.status === 200, "/api/v1/compile failed");
  const compileJson = (await compileRes.json()) as any;
  assert(compileJson.healerInvoked === true && Boolean(compileJson.astDiffPatch), "Compile healer flag failed");

  const chaosReq = await signedJsonRequest(
    `${base}/api/v1/chaos/inject`,
    { targetComponent: "edge-gateway", faultMode: "latency_spike" },
    secret,
    { Authorization: `Bearer ${jwt}` }
  );
  const chaosRes = await workerDefault.fetch(chaosReq, env, ctx);
  assert(chaosRes.status === 200, "/api/v1/chaos/inject failed");

  const openApiRes = await workerDefault.fetch(new Request(`${base}/openapi-3.1.json`), env, ctx);
  assert(openApiRes.status === 200, "/openapi-3.1.json failed");

  const gqlReq = await signedJsonRequest(
    `${base}/graphql`,
    { query: "query { health { status raftConsensusTerm } otelSummary { window_minutes } }" },
    secret,
    { Authorization: `Bearer ${jwt}` }
  );
  const gqlRes = await workerDefault.fetch(gqlReq, env, ctx);
  assert(gqlRes.status === 200, "/graphql failed");
  const gqlJson = (await gqlRes.json()) as any;
  assert(gqlJson.data.health.status === "healthy", "GraphQL health query failed");

  // 7. Enterprise & Telemetry routes
  const otelD3Res = await workerDefault.fetch(
    new Request(`${base}/api/v1/power-platform/otel-d3?window_minutes=30`),
    env,
    ctx
  );
  assert(otelD3Res.status === 200, "Otel D3 route failed");

  const flowReq = await signedJsonRequest(
    `${base}/api/v1/power-platform/trigger-flow`,
    { target_id: "hgb-core", circuit_state: "OPEN", failure_rate: 0.25 },
    secret
  );
  const flowRes = await workerDefault.fetch(flowReq, env, ctx);
  assert(flowRes.status === 200, "Power Automate trigger-flow failed");

  const healReq = await signedJsonRequest(
    `${base}/api/v1/healing/trigger`,
    { repositoryUri: "https://github.com/hagibis/core", targetCrate: "hgb-core", severityLevel: "CRITICAL" },
    secret,
    { "X-Hagibis-Api-Key": apiKey }
  );
  const healRes = await workerDefault.fetch(healReq, env, ctx);
  assert(healRes.status === 200, "Healing trigger failed");

  const npuReq = await signedJsonRequest(
    `${base}/api/v1/ai/npu-route`,
    { prompt: "Optimize INT8 tensor dispatch", tensorContext: { quantization: "INT8" } },
    secret,
    { "X-Hagibis-Api-Key": apiKey }
  );
  const npuRes = await workerDefault.fetch(npuReq, env, ctx);
  assert(npuRes.status === 200, "NPU route failed");

  const incPayload = {
    action: "heal",
    crate: "hgb-core",
    nonce: "nonce-unique-001",
    timestamp: new Date().toISOString(),
  };
  const incRes1 = await workerDefault.fetch(
    await signedJsonRequest(`${base}/api/v1/incident-card/action`, incPayload, secret, {
      "X-Hagibis-Api-Key": apiKey,
    }),
    env,
    ctx
  );
  assert(incRes1.status === 200, "Incident card action failed");
  const incRes2 = await workerDefault.fetch(
    await signedJsonRequest(`${base}/api/v1/incident-card/action`, incPayload, secret, {
      "X-Hagibis-Api-Key": apiKey,
    }),
    env,
    ctx
  );
  assert(incRes2.status === 401, "Duplicate nonce must be rejected");

  const oracleRes = await workerDefault.fetch(
    await signedJsonRequest(
      `${base}/api/v1/oracle-bridge`,
      { job_type: "VECTOR_SYNC", payload: { chunk_id: "ora-vec-1", embedding: [0.5, 0.5] } },
      secret,
      { "X-Hagibis-Api-Key": apiKey }
    ),
    env,
    ctx
  );
  assert(oracleRes.status === 200, "Oracle bridge failed");

  const oracleGetRes = await workerDefault.fetch(new Request(`${base}/api/v1/oracle-bridge`), env, ctx);
  assert(oracleGetRes.status === 200, "Oracle bridge GET failed");

  const swaggerRes = await workerDefault.fetch(
    new Request(`${base}/api/v1/power-platform/connector.swagger.json`),
    env,
    ctx
  );
  assert(swaggerRes.status === 200, "Connector swagger GET failed");

  const statusCardActRes = await workerDefault.fetch(
    await signedJsonRequest(
      `${base}/api/v1/status-card/action`,
      { action: "run_chaos_simulation", targetCrate: "hgb-core", faultMode: "latency_spike" },
      secret,
      { Authorization: `Bearer ${jwt}` }
    ),
    env,
    ctx
  );
  assert(statusCardActRes.status === 200, "Status card action failed");

  const quicHttpRes = await workerDefault.fetch(new Request(`${base}/api/edge/quic-tunnel`), env, ctx);
  assert(quicHttpRes.status === 200, "QUIC tunnel HTTP status probe failed");

  const wsUpgradeMissingRes = await workerDefault.fetch(
    new Request(`${base}/api/mesh/ws/tunnel`),
    env,
    ctx
  );
  assert(wsUpgradeMissingRes.status === 426, "Expected 426 when Upgrade header missing");

  const semQueryRes = await workerDefault.fetch(
    new Request(`${base}/api/edge/semantic-cache/query`, { method: "POST", body: "{}" }),
    env,
    ctx
  );
  assert(semQueryRes.status === 200, "Semantic cache query failed");

  const semInsertRes = await workerDefault.fetch(
    new Request(`${base}/api/edge/semantic-cache/insert`, { method: "POST", body: "{}" }),
    env,
    ctx
  );
  assert(semInsertRes.status === 201, "Semantic cache insert failed");

  const predReq = await signedJsonRequest(
    `${base}/api/v1/enterprise/predictive-analytics`,
    { targetCrate: "hgb-core", samples: [{ cpuUtilizationPct: 70, memoryUsagePct: 84, npuLatencyUs: 200 }] },
    secret,
    { Authorization: `Bearer ${jwt}` }
  );
  const predRes = await workerDefault.fetch(predReq, env, ctx);
  assert(predRes.status === 200, "Predictive analytics failed");

  const swarmReq = await signedJsonRequest(
    `${base}/api/v1/enterprise/copilot-swarm`,
    { prompt: "Check NPU latency and compact AST over 80%", memoryUsagePct: 88, humanize: true },
    secret,
    { Authorization: `Bearer ${jwt}` }
  );
  const swarmRes = await workerDefault.fetch(swarmReq, env, ctx);
  assert(swarmRes.status === 200, "Copilot swarm failed");
  const swarmJson = (await swarmRes.json()) as any;
  assert(swarmJson.astCompactionTriggered === true && swarmJson.humanized === true, "Swarm output invalid");

  // 7b. Agent Reach Distributed Swarm Routes
  const arRegReq1 = await signedJsonRequest(
    `${base}/api/v1/agent-reach/register`,
    {
      node_id: "edge-node-heal-1",
      endpoint: "127.0.0.1:19101",
      roles: ["CompilerHealer"],
      cpu_cores: 16,
      free_ram_mb: 8192,
      thermal_c: 55.0,
      current_load: 0.15,
      supported_crates: ["hgb-compiler", "*"],
    },
    secret,
    { Authorization: `Bearer ${jwt}` }
  );
  const arRegRes1 = await workerDefault.fetch(arRegReq1, env, ctx);
  assert(arRegRes1.status === 200, "Agent Reach register failed");

  const arDiscRes = await workerDefault.fetch(
    new Request(`${base}/api/v1/agent-reach/discover?role=CompilerHealer&max_thermal_c=70`),
    env,
    ctx
  );
  assert(arDiscRes.status === 200, "Agent Reach discover failed");
  const arDiscJson = (await arDiscRes.json()) as any;
  assert(arDiscJson.count === 1 && arDiscJson.peers[0].node_id === "edge-node-heal-1", "Agent Reach discover mismatch");

  const arNegReq = await signedJsonRequest(
    `${base}/api/v1/agent-reach/negotiate`,
    {
      rfps: [
        {
          rfp_id: "rfp-worker-1",
          task_kind: "CompilerHeal",
          target_crate: "hgb-compiler",
          max_thermal_c: 75.0,
          min_free_ram_mb: 1024,
        },
      ],
    },
    secret,
    { Authorization: `Bearer ${jwt}` }
  );
  const arNegRes = await workerDefault.fetch(arNegReq, env, ctx);
  assert(arNegRes.status === 200, "Agent Reach negotiate failed");
  const arNegJson = (await arNegRes.json()) as any;
  assert(arNegJson.assigned_count === 1 && arNegJson.assignments[0].awarded_node_id === "edge-node-heal-1", "Agent Reach assignment mismatch");

  // 8. 404 Not Found check
  const notFoundRes = await workerDefault.fetch(new Request(`${base}/api/does-not-exist`), env, ctx);
  assert(notFoundRes.status === 404, "Expected 404 for unknown route");

  console.log("✓ Exercised all edge, CRDT, MCP, vector, telemetry, and enterprise fetch routes successfully!");
}

run().catch((err) => {
  console.error("Verification failed:", err);
  throw err;
});
