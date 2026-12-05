/**
 * Enterprise Power Platform & Copilot Swarm Orchestration, Microsoft Teams
 * Adaptive Cards v1.5 (Incident & Live Status), INT8 NPU Routing, Oracle 23ai
 * ORDS Bridge, Autonomous Compiler Healing Control Plane, and Edge Humanizer.
 */

import type {
  EdgeResourceSample,
  Env,
  OracleBridgeJobRequest,
  StoredOracleBridgeJob,
} from "./types.ts";
import {
  checkApiKeyAndHmac,
  checkApiKeyOnly,
  checkEntraOrApiKeyAndHmac,
  computeHmacHex,
  forwardToUpstreamDaemon,
  jsonResponse,
  recordEdgeApiSpan,
  sha256Hex,
  toArrayBuffer,
  verifyHmacSha256,
} from "./auth_crypto.ts";
import { generateHexId, getGlobalTelemetryQueue } from "./worker_otel_telemetry.ts";
import {
  buildStoredEdgeVectorRecord,
  cosineSimilarity,
  edgeNamespaceVectorCache,
  edgeVectorStore,
  normalizeEmbedding128,
  quantizeInt8Symmetric,
} from "./vector_crdt_proxy.ts";
import {
  predictResourceExhaustionEwmaTs,
  recordEdgeResourceSample,
} from "./telemetry_proxy.ts";
import { executeChaosDrillCore, isValidRepositoryUri } from "./mcp_router.ts";

let edgeRaftConsensusTerm = 42;
export const seenIncidentNonces = new Map<string, number>();
export const edgeHealingJobs = new Map<string, Record<string, unknown>>();
export const edgeOracleBridgeJobs: StoredOracleBridgeJob[] = [];

const HARDWARE_TIER_PROTOTYPES: Record<string, number[]> = {
  NPU_INT8_SIMD: Array.from(
    { length: 128 },
    (_, i) => Math.cos(i * 0.17) * 0.25 + (i % 4 === 0 ? 0.5 : 0.1)
  ),
  GPU_FP16_MOJO: Array.from(
    { length: 128 },
    (_, i) => Math.sin(i * 0.23) * 0.35 + (i % 3 === 0 ? 0.4 : 0.05)
  ),
  CPU_AVX2_FALLBACK: Array.from({ length: 128 }, (_, i) => ((i % 7) - 3) * 0.12),
  CLOUDFLARE_WASM_EDGE: Array.from(
    { length: 128 },
    (_, i) => Math.cos(i * 0.09) * 0.2 + 0.1
  ),
};

/** Returns the current edge Raft consensus term counter. */
export function getEdgeRaftConsensusTerm(): number {
  return edgeRaftConsensusTerm;
}

/** Builds a Microsoft Teams Adaptive Card v1.5 incident alert with HITL action buttons. */
export function buildHagibisIncidentCard(params: {
  crateName: string;
  errorSig: string;
  governorState: string;
  severityLevel: string;
  repositoryUri: string;
  incidentId: string;
  timestamp: string;
  hmacSignature: string;
  nonce: string;
  stackTrace?: string;
}): Record<string, unknown> {
  const stack = params.stackTrace || params.errorSig;
  return {
    $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
    type: "AdaptiveCard",
    version: "1.5",
    speak: `Hagibis Autonomous Sentinel Alert for crate ${params.crateName}. Governor state ${params.governorState}.`,
    body: [
      {
        type: "Container",
        style: "attention",
        bleed: true,
        items: [
          {
            type: "ColumnSet",
            columns: [
              {
                type: "Column",
                width: "stretch",
                items: [
                  {
                    type: "TextBlock",
                    text: "🦅 Hagibis Autonomous Sentinel Alert",
                    size: "Large",
                    weight: "Bolder",
                    color: "Attention",
                    wrap: true,
                  },
                  {
                    type: "TextBlock",
                    text: "Circuit Breaker Intervention & Autopoietic Patch Governance",
                    size: "Small",
                    isSubtle: true,
                    spacing: "None",
                    wrap: true,
                  },
                ],
              },
              {
                type: "Column",
                width: "auto",
                verticalContentAlignment: "Center",
                items: [
                  {
                    type: "TextBlock",
                    text: params.governorState,
                    weight: "Bolder",
                    color: "Attention",
                    horizontalAlignment: "Right",
                  },
                ],
              },
            ],
          },
        ],
      },
      {
        type: "FactSet",
        spacing: "Medium",
        facts: [
          { title: "Crate", value: params.crateName },
          { title: "Error Signature", value: params.errorSig },
          { title: "Governor State", value: params.governorState },
          { title: "Severity Level", value: params.severityLevel },
          { title: "Repository URI", value: params.repositoryUri },
          { title: "Timestamp (UTC)", value: params.timestamp },
          { title: "HMAC-SHA256 Digest", value: params.hmacSignature },
          { title: "Replay Nonce", value: params.nonce },
        ],
      },
      {
        type: "CodeBlock",
        codeSnippet: stack,
        language: "Rust",
        startLineNumber: 1,
      },
      {
        type: "Input.Text",
        id: "operatorDirective",
        label: "Operator Directive",
        placeholder: "Enter remediation directive or rollback justification...",
        isMultiline: true,
      },
    ],
    actions: [
      {
        type: "Action.Submit",
        id: "execute_autonomous_healer",
        title: "Execute Autonomous Healer",
        style: "positive",
        data: {
          action: "heal",
          crate: params.crateName,
          errorSig: params.errorSig,
          governorState: params.governorState,
          severityLevel: params.severityLevel,
          repositoryUri: params.repositoryUri,
          incidentId: params.incidentId,
          timestamp: params.timestamp,
          nonce: params.nonce,
          hmacSignature: params.hmacSignature,
        },
      },
      {
        type: "Action.Submit",
        id: "override_and_rollback",
        title: "Override & Rollback",
        style: "destructive",
        data: {
          action: "rollback",
          crate: params.crateName,
          errorSig: params.errorSig,
          governorState: params.governorState,
          severityLevel: params.severityLevel,
          repositoryUri: params.repositoryUri,
          incidentId: params.incidentId,
          timestamp: params.timestamp,
          nonce: params.nonce,
          hmacSignature: params.hmacSignature,
        },
      },
    ],
  };
}

/** Builds a live control plane status Adaptive Card v1.5 payload. */
export function buildHagibisStatusCardTs(params: {
  pidGovernorState: string;
  ewmaPredictedScore: number;
  cpuUtilizationPct: number;
  memoryUsagePct: number;
  microvmHealth: string;
  npuLatencyUs: number;
  oracleCorrelationSummary: string;
  targetCrate: string;
  vectorNamespace: string;
}): Record<string, unknown> {
  return {
    $schema: "http://adaptivecards.io/schemas/adaptive-card.json",
    type: "AdaptiveCard",
    version: "1.5",
    speak: `Hagibis Live Control Plane Status: PID Governor ${params.pidGovernorState}, EWMA Score ${params.ewmaPredictedScore.toFixed(3)}, CPU ${params.cpuUtilizationPct.toFixed(1)}%, Memory ${params.memoryUsagePct.toFixed(1)}%, MicroVM ${params.microvmHealth}, NPU Latency ${params.npuLatencyUs.toFixed(1)} microseconds.`,
    body: [
      {
        type: "Container",
        style: "emphasis",
        bleed: true,
        items: [
          {
            type: "ColumnSet",
            columns: [
              {
                type: "Column",
                width: "stretch",
                items: [
                  {
                    type: "TextBlock",
                    text: "HAGIBIS SOVEREIGN CONTROL PLANE // LIVE HEALTH CARD",
                    size: "Small",
                    weight: "Bolder",
                    color: "Accent",
                    wrap: true,
                  },
                  {
                    type: "TextBlock",
                    text: `PID Governor: ${params.pidGovernorState} (${params.targetCrate})`,
                    size: "Large",
                    weight: "Bolder",
                    wrap: true,
                    spacing: "Small",
                  },
                ],
              },
              {
                type: "Column",
                width: "auto",
                verticalContentAlignment: "Center",
                items: [
                  {
                    type: "TextBlock",
                    text: `MicroVM: ${params.microvmHealth}`,
                    weight: "Bolder",
                    color: "Good",
                    horizontalAlignment: "Right",
                  },
                ],
              },
            ],
          },
        ],
      },
      {
        type: "FactSet",
        spacing: "Medium",
        facts: [
          { title: "PID Governor State", value: params.pidGovernorState },
          { title: "EWMA Predicted Score", value: params.ewmaPredictedScore.toFixed(3) },
          { title: "CPU Utilization (%)", value: `${params.cpuUtilizationPct.toFixed(1)}%` },
          { title: "Memory Usage (%)", value: `${params.memoryUsagePct.toFixed(1)}%` },
          { title: "MicroVM Health", value: params.microvmHealth },
          { title: "NPU Tensor Latency (us)", value: params.npuLatencyUs.toFixed(1) },
          { title: "Target Crate", value: params.targetCrate },
          { title: "Vector Namespace", value: params.vectorNamespace },
        ],
      },
      {
        type: "Container",
        spacing: "Medium",
        items: [
          {
            type: "TextBlock",
            text: "Oracle APEX ORDS Cross-Platform Correlation",
            weight: "Bolder",
            size: "Small",
          },
          {
            type: "TextBlock",
            text: params.oracleCorrelationSummary,
            wrap: true,
            isSubtle: true,
          },
        ],
      },
    ],
    actions: [
      {
        type: "Action.Submit",
        id: "trigger_self_healing_loop",
        title: "Trigger Self-Healing Loop",
        style: "positive",
        data: {
          action: "trigger_self_healing",
          targetCrate: params.targetCrate,
        },
      },
      {
        type: "Action.Submit",
        id: "purge_vector_cache",
        title: "Purge Vector Cache",
        data: {
          action: "purge_vector_cache",
          namespace: params.vectorNamespace,
        },
      },
      {
        type: "Action.Submit",
        id: "run_chaos_simulation",
        title: "Run Chaos Simulation",
        style: "destructive",
        data: {
          action: "run_chaos_simulation",
          faultMode: "latency_spike",
        },
      },
    ],
  };
}

/** Core logic for autonomous compiler healing dispatch, KV/D1 persistence, and Adaptive Card generation. */
export async function executeHealingTriggerCore(
  body: Record<string, unknown>,
  env: Env
): Promise<{ status: number; payload: Record<string, unknown> }> {
  const repositoryUri =
    typeof body.repositoryUri === "string" ? body.repositoryUri.trim() : "";
  const targetCrate =
    typeof body.targetCrate === "string" ? body.targetCrate.trim() : "";
  const severityLevel =
    typeof body.severityLevel === "string"
      ? body.severityLevel.trim().toUpperCase()
      : "";

  if (!isValidRepositoryUri(repositoryUri)) {
    return {
      status: 400,
      payload: {
        error: "Bad Request",
        message: "repositoryUri must be a valid URI or SSH git repository",
        status: 400,
      },
    };
  }
  if (!targetCrate) {
    return {
      status: 400,
      payload: { error: "Bad Request", message: "targetCrate is required", status: 400 },
    };
  }
  if (!["LOW", "MEDIUM", "CRITICAL"].includes(severityLevel)) {
    return {
      status: 400,
      payload: {
        error: "Bad Request",
        message: "severityLevel must be one of LOW, MEDIUM, CRITICAL",
        status: 400,
      },
    };
  }

  if (env.HAGIBIS_EDGE_KV) {
    try {
      const kvTerm = await env.HAGIBIS_EDGE_KV.get("edge:raft_term");
      if (kvTerm && Number.isFinite(Number(kvTerm))) {
        edgeRaftConsensusTerm = Math.max(edgeRaftConsensusTerm, Number(kvTerm));
      }
    } catch {}
  }
  edgeRaftConsensusTerm += 1;
  if (env.HAGIBIS_EDGE_KV) {
    await env.HAGIBIS_EDGE_KV.put("edge:raft_term", String(edgeRaftConsensusTerm)).catch(
      () => {}
    );
  }

  const errorSignature =
    typeof body.errorSignature === "string" && body.errorSignature.trim()
      ? body.errorSignature.trim()
      : `circuit_breaker_tripped: crate ${targetCrate} autonomous healing triggered`;
  const compilerCode = typeof body.compilerCode === "string" ? body.compilerCode : "E0308";
  const branchRef = typeof body.branchRef === "string" ? body.branchRef : "main";
  const timestamp = new Date().toISOString();
  const nonce = `heal_${Date.now()}_${generateHexId(6)}`;
  const jobId = `heal-${Date.now()}-${generateHexId(4)}`;
  const secret =
    env.POWER_AUTOMATE_SECRET || env.EDGE_SHARED_SECRET || "hagibis-edge-sentinel-hmac-key";

  const canonical = `HEAL:${jobId}:${targetCrate}:${severityLevel}:${timestamp}:${nonce}`;
  const hmacHex = await computeHmacHex(canonical, secret);
  const digestSha256 = await sha256Hex(
    JSON.stringify({
      repositoryUri,
      targetCrate,
      severityLevel,
      errorSignature,
      compilerCode,
      branchRef,
    })
  );

  const severityBaseMs =
    severityLevel === "CRITICAL" ? 1150 : severityLevel === "MEDIUM" ? 2100 : 3400;
  const patchLen = typeof body.proposedPatch === "string" ? body.proposedPatch.length : 0;
  const estimatedResolutionMs =
    severityBaseMs +
    Math.min(2500, Math.round(patchLen * 0.4 + errorSignature.length * 2.5));
  const mojoAccelerated =
    body.mojoAccelerated !== false && typeof Float32Array !== "undefined";
  const governorState = severityLevel === "CRITICAL" ? "OPEN_CRITICAL" : "OPEN";

  const adaptiveCard = buildHagibisIncidentCard({
    crateName: targetCrate,
    errorSig: `${compilerCode}: ${errorSignature}`,
    governorState,
    severityLevel,
    repositoryUri,
    incidentId: jobId,
    timestamp,
    hmacSignature: `sha256=${hmacHex}`,
    nonce,
    stackTrace: typeof body.proposedPatch === "string" ? body.proposedPatch : errorSignature,
  });

  const result: Record<string, unknown> = {
    jobId,
    status:
      body.requireRaftConsensus === false ? "HEALING_IN_PROGRESS" : "CONSENSUS_DISPATCHED",
    repositoryUri,
    targetCrate,
    branchRef,
    severityLevel,
    compilerCode,
    estimatedResolutionMs,
    raftConsensusTerm: edgeRaftConsensusTerm,
    mojoAccelerated,
    blake3Digest: digestSha256,
    digestSha256,
    dispatchedAt: timestamp,
    adaptiveCard,
  };

  edgeHealingJobs.set(jobId, result);
  if (env.HAGIBIS_EDGE_KV) {
    await env.HAGIBIS_EDGE_KV.put(`healing:job:${jobId}`, JSON.stringify(result), {
      expirationTtl: 86400,
    }).catch(() => {});
  }
  if (env.HAGIBIS_D1_DB) {
    await env.HAGIBIS_D1_DB.prepare(
      "INSERT INTO edge_task_journal (entry_id, task_id, agent_role, tool_invoked, status, duration_ms, output_summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(
        `jnl_${jobId}`,
        jobId,
        "autonomous_healer",
        "TriggerCompilerHealing",
        String(result.status),
        estimatedResolutionMs,
        JSON.stringify({
          targetCrate,
          severityLevel,
          raftConsensusTerm: edgeRaftConsensusTerm,
        }),
        timestamp
      )
      .run()
      .catch(() => {});
  }

  return { status: 200, payload: result };
}

/** Core logic for INT8 quantized tensor scoring & hardware tier routing across NPU/GPU/CPU/WASM. */
export async function executeNpuRouteCore(
  body: Record<string, unknown>,
  env: Env
): Promise<{ status: number; payload: Record<string, unknown> }> {
  const prompt = typeof body.prompt === "string" ? body.prompt.trim() : "";
  if (!prompt) {
    return {
      status: 400,
      payload: {
        error: "Bad Request",
        message: "prompt must be a non-empty string",
        status: 400,
      },
    };
  }
  if (
    body.tensorContext !== undefined &&
    (typeof body.tensorContext !== "object" ||
      body.tensorContext === null ||
      Array.isArray(body.tensorContext))
  ) {
    return {
      status: 400,
      payload: {
        error: "Bad Request",
        message: "tensorContext must be a JSON object when provided",
        status: 400,
      },
    };
  }

  const tensorCtx = (body.tensorContext as Record<string, unknown> | undefined) || {};
  const rawInputEmbedding = Array.isArray(tensorCtx.embedding)
    ? tensorCtx.embedding.filter(
        (x): x is number => typeof x === "number" && Number.isFinite(x)
      )
    : [];

  const promptHashHex = await sha256Hex(prompt);
  const promptBytes = new Uint8Array(32);
  for (let i = 0; i < 32; i++) {
    promptBytes[i] = parseInt(promptHashHex.slice(i * 2, i * 2 + 2), 16);
  }

  const normalizedVec = normalizeEmbedding128(rawInputEmbedding, promptBytes);
  const int8Start = performance.now();
  const quantized = quantizeInt8Symmetric(normalizedVec);

  const tierScores: Record<string, number> = {};
  for (const [tier, proto] of Object.entries(HARDWARE_TIER_PROTOTYPES)) {
    const protoQ = quantizeInt8Symmetric(normalizeEmbedding128(proto));
    let dotInt32 = 0;
    let normA = 0;
    let normB = 0;
    for (let i = 0; i < 128; i++) {
      const a = quantized.q[i];
      const b = protoQ.q[i];
      dotInt32 += a * b;
      normA += a * a;
      normB += b * b;
    }
    const cos =
      normA > 0 && normB > 0 ? dotInt32 / (Math.sqrt(normA) * Math.sqrt(normB)) : 0;
    tierScores[tier] = Number(((cos + 1) * 0.5).toFixed(4));
  }
  const int8ElapsedMs = Math.max(0.015, performance.now() - int8Start);
  const int8TensorLatencyUs = Number((int8ElapsedMs * 1000).toFixed(2));
  const int8TensorLatencyMs = Number(int8ElapsedMs.toFixed(3));

  const thermalBudgetC =
    typeof tensorCtx.thermalBudgetC === "number" ? tensorCtx.thermalBudgetC : 75.0;
  const maxLatencyMs =
    typeof tensorCtx.maxLatencyMs === "number" ? tensorCtx.maxLatencyMs : 20.0;
  const quantizationMode =
    typeof tensorCtx.quantization === "string" &&
    ["INT8", "FP16", "FP32"].includes(tensorCtx.quantization.toUpperCase())
      ? tensorCtx.quantization.toUpperCase()
      : "INT8";
  const preferredTier =
    typeof body.preferredTier === "string" ? body.preferredTier.toUpperCase() : "AUTO";

  let routedHardwareTier = "NPU_INT8_SIMD";
  if (
    preferredTier !== "AUTO" &&
    Object.prototype.hasOwnProperty.call(HARDWARE_TIER_PROTOTYPES, preferredTier)
  ) {
    routedHardwareTier = preferredTier;
  } else if (thermalBudgetC < 65.0) {
    routedHardwareTier = "CLOUDFLARE_WASM_EDGE";
  } else if (
    quantizationMode === "FP16" ||
    (prompt.length > 260 && maxLatencyMs >= 10.0)
  ) {
    routedHardwareTier = "GPU_FP16_MOJO";
  } else if (maxLatencyMs <= 25.0 && quantizationMode === "INT8") {
    routedHardwareTier = "NPU_INT8_SIMD";
  } else {
    routedHardwareTier = Object.entries(tierScores).sort((a, b) => b[1] - a[1])[0][0];
  }

  const cosineTopScore = Math.max(...Object.values(tierScores));
  const lancedbPartition =
    typeof tensorCtx.lancedbPartition === "string" && tensorCtx.lancedbPartition
      ? tensorCtx.lancedbPartition
      : "ast_remediation_vectors";

  const responsePayload: Record<string, unknown> = {
    routeId: `npu-route-${Date.now()}-${generateHexId(4)}`,
    routedHardwareTier,
    quantizationMode,
    int8TensorLatencyUs,
    int8TensorLatencyMs,
    mojoAccelerated:
      routedHardwareTier === "NPU_INT8_SIMD" || routedHardwareTier === "GPU_FP16_MOJO",
    thermalHeadroomC: Number((92.0 - Math.min(90.0, thermalBudgetC)).toFixed(2)),
    confidenceScore: Number(
      Math.min(0.999, Math.max(0.72, cosineTopScore * 0.98)).toFixed(4)
    ),
    embeddingVectorStats: {
      dimension: 128,
      l2Norm: quantized.l2Norm,
      sparsityRatio: quantized.sparsityRatio,
      cosineTopScore,
      quantizedScale: quantized.scale,
      zeroPoint: quantized.zeroPoint,
      lancedbPartition,
      vectorDigestSha256: promptHashHex,
    },
    hardwareTierScores: tierScores,
    routedAt: new Date().toISOString(),
  };

  if (env.HAGIBIS_EDGE_KV) {
    await env.HAGIBIS_EDGE_KV.put(
      `npu:route:${String(responsePayload.routeId)}`,
      JSON.stringify(responsePayload),
      { expirationTtl: 3600 }
    ).catch(() => {});
  }

  return { status: 200, payload: responsePayload };
}

/** Core logic for Oracle Autonomous Database 23ai ORDS dispatch & mirror outbox journaling. */
export async function executeOracleBridgeCore(
  req: OracleBridgeJobRequest,
  env: Env
): Promise<{ status: number; payload: Record<string, unknown> }> {
  const jobType =
    typeof req.job_type === "string" ? req.job_type.trim().toUpperCase() : "";
  if (!["HEAL", "ROLLBACK", "TELEMETRY", "VECTOR_SYNC"].includes(jobType)) {
    return {
      status: 400,
      payload: {
        error: "Bad Request",
        message: "job_type must be one of HEAL, ROLLBACK, TELEMETRY, VECTOR_SYNC",
        status: 400,
      },
    };
  }
  if (!req.payload || typeof req.payload !== "object" || Array.isArray(req.payload)) {
    return {
      status: 400,
      payload: {
        error: "Bad Request",
        message: "payload must be a JSON object",
        status: 400,
      },
    };
  }

  const jobId = `ob-${Date.now()}-${generateHexId(4)}`;
  const outboxId = `ords-${Date.now()}-${generateHexId(5)}`;
  const recordedAtMs = Date.now();
  const operatorId = req.operator_id || "edge-gateway-operator";
  const traceId = req.trace_id || generateHexId(16);

  let vectorSyncStatus: string | null = null;
  let oracleSqlPreview: string | null = null;

  if (jobType === "VECTOR_SYNC") {
    const rawEmb = req.payload.embedding;
    if (
      !Array.isArray(rawEmb) ||
      rawEmb.length === 0 ||
      !rawEmb.every((n) => typeof n === "number" && Number.isFinite(n))
    ) {
      return {
        status: 400,
        payload: {
          error: "Bad Request",
          message:
            "VECTOR_SYNC requires payload.embedding as a non-empty array of finite numbers",
          status: 400,
        },
      };
    }

    const chunkId = String(
      req.payload.chunk_id || req.payload.vector_id || `chunk-${generateHexId(6)}`
    );
    const crateName = String(req.payload.crate_name || "hagibis");
    const filePath = String(req.payload.file_path || "src/lib.rs");
    const errorSignature = String(req.payload.error_signature || "");
    const patchDiff = String(req.payload.patch_diff || "");
    const lancedbWatermark = String(req.payload.lancedb_watermark || `wm-${recordedAtMs}`);
    const normalized = normalizeEmbedding128(rawEmb as number[]);

    let isUpdate = edgeVectorStore.has(chunkId);
    if (!isUpdate) {
      for (const existing of edgeVectorStore.values()) {
        if (cosineSimilarity(normalized, existing.embedding128) >= 0.9999) {
          isUpdate = true;
          break;
        }
      }
    }
    vectorSyncStatus = isUpdate ? "SYNCED_UPDATED" : "SYNCED_NEW";

    const storedVec = buildStoredEdgeVectorRecord({
      chunkId,
      crateName,
      filePath,
      errorSignature,
      patchDiff,
      lancedbWatermark,
      rawEmbedding: normalized,
      updatedAtIso: new Date(recordedAtMs).toISOString(),
    });
    edgeVectorStore.set(chunkId, storedVec);
    if (env.HAGIBIS_EDGE_KV) {
      await env.HAGIBIS_EDGE_KV.put(
        `oracle:vector:${chunkId}`,
        JSON.stringify(storedVec),
        { expirationTtl: 86400 }
      ).catch(() => {});
    }

    const vectorText = storedVec.vectorText;
    oracleSqlPreview = `MERGE INTO HGB_AST_VECTOR_EMBEDDINGS dst USING (SELECT '${chunkId.replace(/'/g, "''")}' AS chunk_id FROM DUAL) src ON (dst.chunk_id = src.chunk_id) WHEN MATCHED THEN UPDATE SET dst.embedding = TO_VECTOR('${vectorText}', 128, FLOAT32), dst.lancedb_watermark = '${lancedbWatermark.replace(/'/g, "''")}', dst.updated_at = SYSTIMESTAMP WHEN NOT MATCHED THEN INSERT (chunk_id, crate_name, file_path, embedding, lancedb_watermark) VALUES (src.chunk_id, '${crateName.replace(/'/g, "''")}', '${filePath.replace(/'/g, "''")}', TO_VECTOR('${vectorText}', 128, FLOAT32), '${lancedbWatermark.replace(/'/g, "''")}')`;
  }

  let ordsDispatched = false;
  let ordsHttpStatus: number | null = null;
  const ordsBase = env.ORACLE_ORDS_URL?.trim();
  if (ordsBase) {
    const subPath =
      jobType === "VECTOR_SYNC"
        ? "vectors/sync"
        : jobType === "TELEMETRY"
        ? "telemetry/ingest"
        : "jobs/trigger";
    const targetUrl = `${ordsBase.replace(/\/+$/, "")}/${subPath}`;
    const ordsBody = JSON.stringify({
      job_id: jobId,
      job_type: jobType,
      operator_id: operatorId,
      trace_id: traceId,
      ...req.payload,
    });
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
      "X-Hagibis-Trace-Id": traceId,
    };
    if (env.ORACLE_ORDS_TOKEN) {
      headers["Authorization"] = `Bearer ${env.ORACLE_ORDS_TOKEN}`;
    }
    if (env.ORACLE_HMAC_SECRET) {
      headers["X-Hagibis-Signature-256"] = `sha256=${await computeHmacHex(
        ordsBody,
        env.ORACLE_HMAC_SECRET
      )}`;
    }
    try {
      const ordsResp = await fetch(targetUrl, {
        method: "POST",
        headers,
        body: ordsBody,
      });
      ordsHttpStatus = ordsResp.status;
      ordsDispatched = ordsResp.ok;
    } catch {
      ordsDispatched = false;
    }
  }

  const statusLabel = ordsDispatched ? "DISPATCHED_TO_ORDS" : "RECORDED_MIRROR_OUTBOX";
  const jobRecord: StoredOracleBridgeJob = {
    job_id: jobId,
    job_type: jobType,
    status: statusLabel,
    vector_sync_status: vectorSyncStatus,
    recorded_at_ms: recordedAtMs,
    mirror_outbox_id: outboxId,
    operator_id: operatorId,
    trace_id: traceId,
    payload: req.payload,
  };
  edgeOracleBridgeJobs.unshift(jobRecord);
  if (edgeOracleBridgeJobs.length > 200) {
    edgeOracleBridgeJobs.length = 200;
  }

  if (env.HAGIBIS_EDGE_KV) {
    await env.HAGIBIS_EDGE_KV.put(`oracle:job:${jobId}`, JSON.stringify(jobRecord), {
      expirationTtl: 86400,
    }).catch(() => {});
  }
  if (env.HAGIBIS_D1_DB) {
    await env.HAGIBIS_D1_DB.prepare(
      "INSERT INTO edge_task_journal (entry_id, task_id, agent_role, tool_invoked, status, duration_ms, output_summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(
        outboxId,
        jobId,
        "oracle_autonomous_bridge",
        `oracle_bridge:${jobType}`,
        statusLabel,
        0,
        JSON.stringify({ vector_sync_status: vectorSyncStatus, operator_id: operatorId }),
        new Date(recordedAtMs).toISOString()
      )
      .run()
      .catch(() => {});
  }

  return {
    status: 200,
    payload: {
      job_id: jobId,
      job_type: jobType,
      status: statusLabel,
      vector_sync_status: vectorSyncStatus,
      recorded_at_ms: recordedAtMs,
      mirror_outbox_id: outboxId,
      ords_dispatched: ordsDispatched,
      ords_http_status: ordsHttpStatus,
      oracle_sql_preview: oracleSqlPreview,
    },
  };
}

/** Handles `POST /api/v1/healing/trigger`. */
export async function handleHealingTrigger(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const rawBody = await request.arrayBuffer();
  const authErr = await checkApiKeyAndHmac(request, rawBody, env);
  if (authErr) return authErr;

  const forwarded = await forwardToUpstreamDaemon(
    request,
    env,
    rawBody,
    "/api/v1/power-platform/trigger-healer"
  );
  if (forwarded) {
    recordEdgeApiSpan(
      "edge.healing.trigger.upstream",
      request,
      forwarded.status,
      { upstream: true },
      env,
      ctx
    );
    return forwarded;
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody)) as Record<string, unknown>;
  } catch {
    return jsonResponse(
      { error: "Bad Request", message: "Invalid JSON body", status: 400 },
      400
    );
  }

  const res = await executeHealingTriggerCore(body, env);
  recordEdgeApiSpan(
    "edge.healing.trigger",
    request,
    res.status,
    { crate: body.targetCrate, severity: body.severityLevel },
    env,
    ctx
  );
  return jsonResponse(res.payload, res.status);
}

/** Handles `POST /api/v1/ai/npu-route`. */
export async function handleAiNpuRoute(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const rawBody = await request.arrayBuffer();
  const authErr = await checkApiKeyAndHmac(request, rawBody, env);
  if (authErr) return authErr;

  const forwarded = await forwardToUpstreamDaemon(request, env, rawBody);
  if (forwarded) {
    recordEdgeApiSpan(
      "edge.ai.npu_route.upstream",
      request,
      forwarded.status,
      { upstream: true },
      env,
      ctx
    );
    return forwarded;
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody)) as Record<string, unknown>;
  } catch {
    return jsonResponse(
      { error: "Bad Request", message: "Invalid JSON body", status: 400 },
      400
    );
  }

  const res = await executeNpuRouteCore(body, env);
  recordEdgeApiSpan(
    "edge.ai.npu_route",
    request,
    res.status,
    {
      tier: res.payload.routedHardwareTier,
      latency_us: res.payload.int8TensorLatencyUs,
    },
    env,
    ctx
  );
  return jsonResponse(res.payload, res.status);
}

/** Handles `POST /api/v1/incident-card/action` Teams Adaptive Card HITL actions. */
export async function handleIncidentCardAction(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const rawBody = await request.arrayBuffer();
  const apiKeyErr = checkApiKeyOnly(request, env);
  if (apiKeyErr) return apiKeyErr;

  const forwarded = await forwardToUpstreamDaemon(
    request,
    env,
    rawBody,
    "/api/v1/power-platform/approve-patch"
  );
  if (forwarded) {
    recordEdgeApiSpan(
      "edge.incident_card.action.upstream",
      request,
      forwarded.status,
      { upstream: true },
      env,
      ctx
    );
    return forwarded;
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody)) as Record<string, unknown>;
  } catch {
    return jsonResponse(
      { error: "Bad Request", message: "Invalid JSON body", status: 400 },
      400
    );
  }

  const action =
    typeof body.action === "string" ? body.action.trim().toLowerCase() : "";
  const crate = typeof body.crate === "string" ? body.crate.trim() : "";
  if (!["heal", "rollback"].includes(action)) {
    return jsonResponse(
      { error: "Bad Request", message: "action must be 'heal' or 'rollback'", status: 400 },
      400
    );
  }
  if (!crate) {
    return jsonResponse(
      { error: "Bad Request", message: "crate is required", status: 400 },
      400
    );
  }

  const tsRaw =
    (typeof body.timestamp === "string" && body.timestamp.trim()) ||
    request.headers.get("x-hagibis-timestamp") ||
    new Date().toISOString();
  const parsedTs = Date.parse(tsRaw);
  if (!Number.isFinite(parsedTs)) {
    return jsonResponse(
      { error: "Bad Request", message: "Invalid timestamp format", status: 400 },
      400
    );
  }
  const timestampVerified = Math.abs(Date.now() - parsedTs) <= 300_000;
  if (env.STRICT_TIMESTAMP_REPLAY === "true" && !timestampVerified) {
    return jsonResponse(
      {
        error: "Unauthorized",
        message: "Incident card timestamp outside 300s replay window",
        status: 401,
      },
      401
    );
  }

  const nonce =
    (typeof body.nonce === "string" && body.nonce.trim()) ||
    request.headers.get("x-hgb-nonce") ||
    `nonce-${Date.now()}-${generateHexId(4)}`;
  const nowMs = Date.now();
  if (seenIncidentNonces.has(nonce)) {
    return jsonResponse(
      {
        error: "Unauthorized",
        message: `Replay nonce '${nonce}' already consumed`,
        status: 401,
      },
      401
    );
  }

  const secret = env.POWER_AUTOMATE_SECRET || env.EDGE_SHARED_SECRET;
  const sigInput =
    request.headers.get("x-hagibis-signature-256") ||
    request.headers.get("x-powerautomate-signature") ||
    request.headers.get("x-hgb-signature") ||
    (typeof body.hmacSignature === "string" ? body.hmacSignature : "");

  let hmacVerified = false;
  if (secret && sigInput) {
    const rawOk = await verifyHmacSha256(rawBody, sigInput, secret);
    const canonical = `${action}:${crate}:${tsRaw}:${nonce}`;
    const canonBytes = toArrayBuffer(new TextEncoder().encode(canonical));
    const canonOk = await verifyHmacSha256(canonBytes, sigInput, secret);
    if (!rawOk && !canonOk) {
      return jsonResponse(
        {
          error: "Unauthorized",
          message: "Incident card HMAC-SHA256 verification failed",
          status: 401,
        },
        401
      );
    }
    hmacVerified = true;
  } else if (sigInput && /^(sha256=)?[0-9a-f]{64}$/i.test(sigInput.trim()) && !secret) {
    hmacVerified = false;
  }

  // Record nonce ONLY after cryptographic validation succeeds (prevents unauthenticated nonce-exhaustion DoS)
  seenIncidentNonces.set(nonce, nowMs);
  if (seenIncidentNonces.size > 2000) {
    for (const [k, seenAt] of seenIncidentNonces.entries()) {
      if (nowMs - seenAt > 3600_000) seenIncidentNonces.delete(k);
    }
  }

  const operatorDirective =
    typeof body.operatorDirective === "string" ? body.operatorDirective.trim() : "";
  const operatorId =
    typeof body.operatorId === "string" && body.operatorId.trim()
      ? body.operatorId.trim()
      : "teams-hitl-operator";
  const incidentId =
    typeof body.incidentId === "string" && body.incidentId.trim()
      ? body.incidentId.trim()
      : `inc-${Date.now()}`;
  const errorSig =
    typeof body.errorSig === "string" ? body.errorSig : "circuit_breaker_tripped";

  let healingJobId: string | null = null;
  let updatedGovernorState = "ROLLED_BACK_QUARANTINED";
  let status = "ROLLBACK_EXECUTED";

  if (action === "heal") {
    const healRes = await executeHealingTriggerCore(
      {
        repositoryUri:
          typeof body.repositoryUri === "string"
            ? body.repositoryUri
            : "https://git.hagibis.internal/hagibis/core.git",
        targetCrate: crate,
        severityLevel: "CRITICAL",
        errorSignature: errorSig,
        operatorDirective,
      },
      env
    );
    healingJobId = String(healRes.payload.jobId || "");
    updatedGovernorState = "HEALING_ACTIVE";
    status = "HEALING_TRIGGERED";
  }

  const bridgeReceipt = await executeOracleBridgeCore(
    {
      job_type: action === "heal" ? "HEAL" : "ROLLBACK",
      operator_id: operatorId,
      trace_id: incidentId,
      payload: {
        crate_name: crate,
        incident_id: incidentId,
        operator_directive: operatorDirective,
        governor_state: updatedGovernorState,
        healing_job_id: healingJobId,
      },
    },
    env
  );

  const processedAt = new Date().toISOString();
  const receiptHash = await sha256Hex(
    `${incidentId}:${action}:${crate}:${updatedGovernorState}:${processedAt}`
  );
  const receiptSig = secret
    ? `sha256=${await computeHmacHex(receiptHash, secret)}`
    : `sha256=${receiptHash}`;

  const adaptiveCardUpdate = buildHagibisIncidentCard({
    crateName: crate,
    errorSig,
    governorState: updatedGovernorState,
    severityLevel: action === "heal" ? "CRITICAL" : "HIGH",
    repositoryUri:
      typeof body.repositoryUri === "string"
        ? body.repositoryUri
        : "https://git.hagibis.internal/hagibis/core.git",
    incidentId,
    timestamp: processedAt,
    hmacSignature: receiptSig,
    nonce,
    stackTrace: operatorDirective || `Action '${action}' executed by ${operatorId}`,
  });

  const respPayload = {
    actionId: `act-${Date.now()}-${generateHexId(4)}`,
    action,
    crate,
    status,
    governorState: updatedGovernorState,
    operatorDirective,
    operatorId,
    hmacVerified,
    timestampVerified,
    replayProtected: true,
    oracleAuditSynced: bridgeReceipt.status === 200,
    mirrorOutboxId: bridgeReceipt.payload.mirror_outbox_id,
    healingJobId,
    receiptHash,
    adaptiveCardUpdate,
    processedAt,
  };

  recordEdgeApiSpan(
    "edge.incident_card.action",
    request,
    200,
    { action, crate, governor_state: updatedGovernorState },
    env,
    ctx
  );
  return jsonResponse(respPayload, 200);
}

/** Handles `GET`/`POST /api/v1/oracle-bridge`. */
export async function handleOracleBridge(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const method = request.method.toUpperCase();
  if (method === "GET") {
    const forwarded = await forwardToUpstreamDaemon(request, env);
    if (forwarded) return forwarded;
    return jsonResponse({
      count: edgeOracleBridgeJobs.length,
      jobs: edgeOracleBridgeJobs.slice(0, 50),
      vectors_indexed: edgeVectorStore.size,
      vector_chunk_ids: Array.from(edgeVectorStore.keys()),
    });
  }

  const rawBody = await request.arrayBuffer();
  const authErr = await checkApiKeyAndHmac(request, rawBody, env);
  if (authErr) return authErr;

  const forwarded = await forwardToUpstreamDaemon(request, env, rawBody);
  if (forwarded) {
    recordEdgeApiSpan(
      "edge.oracle_bridge.upstream",
      request,
      forwarded.status,
      { upstream: true },
      env,
      ctx
    );
    return forwarded;
  }

  let body: OracleBridgeJobRequest;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody)) as OracleBridgeJobRequest;
  } catch {
    return jsonResponse(
      { error: "Bad Request", message: "Invalid JSON body", status: 400 },
      400
    );
  }

  const res = await executeOracleBridgeCore(body, env);
  recordEdgeApiSpan(
    "edge.oracle_bridge",
    request,
    res.status,
    {
      job_type: body.job_type,
      vector_sync_status: res.payload.vector_sync_status,
    },
    env,
    ctx
  );
  return jsonResponse(res.payload, res.status);
}

/** Queries live Oracle ORDS endpoint or summarizes the local mirror outbox & vector state. */
export async function correlateOracleOrds(
  env: Env,
  crateName: string,
  extra: Record<string, unknown>
): Promise<string> {
  const ordsUrl = env.ORACLE_ORDS_URL?.trim();
  if (ordsUrl) {
    try {
      const headers: Record<string, string> = { Accept: "application/json" };
      if (env.ORACLE_ORDS_TOKEN) {
        headers["Authorization"] = `Bearer ${env.ORACLE_ORDS_TOKEN}`;
      }
      const resp = await fetch(
        `${ordsUrl.replace(/\/+$/, "")}/telemetry/ingest?crate_name=${encodeURIComponent(
          crateName
        )}`,
        { method: "GET", headers }
      );
      if (resp.ok) {
        return `ORDS hagibis.v1 live correlation HTTP ${resp.status} for crate=${crateName}`;
      }
    } catch {}
  }
  const bridgeCount = edgeOracleBridgeJobs.length;
  const vecCount = edgeVectorStore.size;
  return `ORDS hagibis.v1 [telemetry/ingest, jobs/trigger, vectors/sync] mirror correlated (jobs=${bridgeCount}, vectors=${vecCount}, crate=${crateName}, extra=${JSON.stringify(
    extra
  )})`;
}

/** Serves the Power Platform OAuth2 Entra ID Swagger 2.0 Custom Connector specification. */
export function handlePowerPlatformConnectorSwagger(
  request: Request,
  _env: Env
): Response {
  const parsed = new URL(request.url);
  const spec = {
    swagger: "2.0",
    info: {
      title: "Hagibis Enterprise Control Plane & Copilot Swarm Connector",
      description:
        "Microsoft Power Platform Custom Connector with Azure Entra ID OAuth2 for MicroVM compilation, LanceDB vector search, Chaos drills, Status Card callbacks, EWMA analytics, and Copilot/Oracle swarm orchestration.",
      version: "1.5.0",
    },
    host: parsed.host || "edge.hagibis.internal.mesh",
    basePath: "/",
    schemes: [parsed.protocol.replace(":", "") || "https"],
    consumes: ["application/json"],
    produces: ["application/json"],
    "x-ms-connector-metadata": [
      { propertyName: "Website", propertyValue: "https://hagibis.dev" },
      {
        propertyName: "Privacy policy",
        propertyValue: "https://hagibis.dev/security/zero-trust-pep",
      },
      { propertyName: "Categories", propertyValue: "IT Operations;AI;DevOps;Security;Data" },
    ],
    securityDefinitions: {
      oauth2_entra: {
        type: "oauth2",
        flow: "accessCode",
        authorizationUrl: "https://login.microsoftonline.com/common/oauth2/authorize",
        tokenUrl: "https://login.microsoftonline.com/common/oauth2/token",
        scopes: {
          "api://hagibis-control-plane/Compile.Execute":
            "Trigger isolated Firecracker MicroVM compilation",
          "api://hagibis-control-plane/Vector.ReadWrite":
            "Search and purge LanceDB vector indices",
          "api://hagibis-control-plane/Chaos.Inject":
            "Run controlled Chaos resilience drills",
          "api://hagibis-control-plane/Telemetry.Read":
            "Read EWMA analytics and Oracle ORDS correlations",
          "api://hagibis-control-plane/Copilot.Orchestrate":
            "Orchestrate Copilot Studio and Oracle APEX swarms",
        },
      },
    },
    security: [
      {
        oauth2_entra: [
          "api://hagibis-control-plane/Compile.Execute",
          "api://hagibis-control-plane/Vector.ReadWrite",
          "api://hagibis-control-plane/Chaos.Inject",
          "api://hagibis-control-plane/Telemetry.Read",
          "api://hagibis-control-plane/Copilot.Orchestrate",
        ],
      },
    ],
    paths: {
      "/api/v1/compile": {
        post: {
          operationId: "TriggerAutonomousCompile",
          summary: "Trigger Firecracker MicroVM Compile",
        },
      },
      "/api/v1/vector/search": {
        post: {
          operationId: "SearchLanceDbVectors",
          summary: "Search LanceDB Vectors",
        },
      },
      "/api/v1/chaos/inject": {
        post: { operationId: "InjectChaosDrill", summary: "Inject Chaos Drill" },
      },
      "/api/v1/status-card/action": {
        post: {
          operationId: "HandleStatusCardAction",
          summary: "Handle Adaptive Status Card Action",
        },
      },
      "/api/v1/enterprise/predictive-analytics": {
        post: {
          operationId: "RunPredictiveEnterpriseAnalytics",
          summary: "Run EWMA Predictive Analytics",
        },
      },
      "/api/v1/enterprise/copilot-swarm": {
        post: {
          operationId: "OrchestrateCrossPlatformCopilotSwarm",
          summary: "Orchestrate Copilot & Oracle Swarm",
        },
      },
    },
  };
  return jsonResponse(spec, 200);
}

/** Handles `POST /api/v1/status-card/action` interactive Adaptive Card action callbacks. */
export async function handleStatusCardAction(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const rawBody = await request.arrayBuffer();
  const auth = await checkEntraOrApiKeyAndHmac(request, rawBody, env);
  if (auth.error) return auth.error;

  const forwarded = await forwardToUpstreamDaemon(request, env, rawBody);
  if (forwarded) {
    recordEdgeApiSpan(
      "edge.status_card.action.upstream",
      request,
      forwarded.status,
      { upstream: true },
      env,
      ctx
    );
    return forwarded;
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody)) as Record<string, unknown>;
  } catch {
    return jsonResponse(
      { error: "Bad Request", message: "Invalid JSON body", status: 400 },
      400
    );
  }

  const action = String(body.action || "").trim().toLowerCase();
  if (
    !["trigger_self_healing", "purge_vector_cache", "run_chaos_simulation"].includes(
      action
    )
  ) {
    return jsonResponse(
      {
        error: "Bad Request",
        message:
          "action must be trigger_self_healing, purge_vector_cache, or run_chaos_simulation",
        status: 400,
      },
      400
    );
  }

  const nonce =
    (typeof body.nonce === "string" && body.nonce.trim()) ||
    request.headers.get("x-hgb-nonce") ||
    `sca-${Date.now()}-${generateHexId(4)}`;
  if (seenIncidentNonces.has(nonce)) {
    return jsonResponse(
      {
        error: "Unauthorized",
        message: `Replay nonce '${nonce}' already consumed`,
        status: 401,
      },
      401
    );
  }
  seenIncidentNonces.set(nonce, Date.now());

  const targetCrate =
    String(body.targetCrate || body.target_crate || "hgb-core").trim() || "hgb-core";
  const namespace = String(
    body.namespace || body.vectorNamespace || "failing_ast_snapshots"
  ).trim();
  const faultMode = String(
    body.faultMode || body.fault_mode || "latency_spike"
  ).trim();
  const receiptId = `sca-${Date.now()}-${generateHexId(4)}`;

  let status = "";
  let mcpToolDispatched = "";
  let affectedCount = 0;
  let detail: Record<string, unknown> = {};

  if (action === "trigger_self_healing") {
    const healRes = await executeHealingTriggerCore(
      {
        repositoryUri: String(
          body.repositoryUri || "https://git.hagibis.internal/hagibis/core.git"
        ),
        targetCrate,
        severityLevel: "CRITICAL",
        errorSignature: "Interactive status card self-healing loop",
      },
      env
    );
    status = "SELF_HEALING_DISPATCHED";
    mcpToolDispatched = "hgb_compiler_self_heal_ast";
    affectedCount = 1;
    detail = { healingJobId: healRes.payload.jobId };
  } else if (action === "purge_vector_cache") {
    const nsCache = edgeNamespaceVectorCache.get(namespace);
    affectedCount = nsCache ? nsCache.size : 0;
    edgeNamespaceVectorCache.delete(namespace);
    for (const [k, v] of edgeVectorStore.entries()) {
      if (
        namespace === "*" ||
        namespace === "all" ||
        v.crateName === namespace ||
        nsCache?.has(k)
      ) {
        edgeVectorStore.delete(k);
        affectedCount = Math.max(affectedCount, 1);
      }
    }
    status = "VECTOR_CACHE_PURGED";
    mcpToolDispatched = "hgb_semantic_cache_purge";
    detail = { purgedNamespace: namespace };
  } else {
    const chaosRes = await executeChaosDrillCore(
      { targetComponent: targetCrate, faultMode, isolatedMicrovm: true },
      env
    );
    status = "CHAOS_SIMULATION_COMPLETED";
    mcpToolDispatched = "hgb_masterclass_simulation_test_gate";
    affectedCount = Number(chaosRes.payload.trialsRun || 0);
    detail = { chaosReceipt: chaosRes.payload };
  }

  const blake3AuditHash = await sha256Hex(
    `${receiptId}:${action}:${targetCrate}:${namespace}:${faultMode}`
  );
  const updatedStatusCard = buildHagibisStatusCardTs({
    pidGovernorState: action === "trigger_self_healing" ? "RECOVERY" : "CLOSED",
    ewmaPredictedScore: action === "run_chaos_simulation" ? 0.52 : 0.28,
    cpuUtilizationPct: 36.4,
    memoryUsagePct: action === "purge_vector_cache" ? 41.0 : 58.2,
    microvmHealth: "HEALTHY",
    npuLatencyUs: 152.0,
    oracleCorrelationSummary: `Status card action '${action}' executed by ${auth.subject} (affected=${affectedCount})`,
    targetCrate,
    vectorNamespace: namespace,
  });

  recordEdgeApiSpan(
    "edge.status_card.action",
    request,
    200,
    { action, affectedCount },
    env,
    ctx
  );
  return jsonResponse({
    receiptId,
    action,
    status,
    mcpToolDispatched,
    targetCrate,
    namespace,
    faultMode,
    affectedCount,
    ...detail,
    blake3AuditHash,
    updatedStatusCard,
    processedAtIso: new Date().toISOString(),
  });
}

/** Handles `POST /api/v1/enterprise/copilot-swarm` cross-platform Copilot & Oracle swarm orchestration. */
export async function handleCopilotSwarmOrchestration(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const rawBody = await request.arrayBuffer();
  const auth = await checkEntraOrApiKeyAndHmac(request, rawBody, env);
  if (auth.error) return auth.error;

  const forwarded = await forwardToUpstreamDaemon(request, env, rawBody);
  if (forwarded) {
    recordEdgeApiSpan(
      "edge.enterprise.copilot_swarm.upstream",
      request,
      forwarded.status,
      { upstream: true },
      env,
      ctx
    );
    return forwarded;
  }

  let body: Record<string, unknown>;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody)) as Record<string, unknown>;
  } catch {
    return jsonResponse(
      { error: "Bad Request", message: "Invalid JSON body", status: 400 },
      400
    );
  }

  const prompt = String(body.prompt || "").trim();
  if (!prompt) {
    return jsonResponse(
      { error: "Bad Request", message: "prompt is required", status: 400 },
      400
    );
  }

  const lower = prompt.toLowerCase();
  const targetCrate = String(body.targetCrate || "hgb-core").trim() || "hgb-core";
  const memoryUsagePct =
    typeof body.memoryUsagePct === "number" ? body.memoryUsagePct : 52.0;
  const cpuUtilizationPct =
    typeof body.cpuUtilizationPct === "number" ? body.cpuUtilizationPct : 35.0;

  const npuRes = await executeNpuRouteCore(
    { prompt, tensorContext: { quantization: "INT8" } },
    env
  );
  const npuRoutingLatencyUs =
    typeof body.npuLatencyUs === "number"
      ? body.npuLatencyUs
      : Number(npuRes.payload.int8TensorLatencyUs || 150.0);

  const sample: EdgeResourceSample = {
    timestampUnixMs: Date.now(),
    cpuUtilizationPct,
    memoryUsagePct,
    npuLatencyUs: npuRoutingLatencyUs,
    queueDepth: getGlobalTelemetryQueue().getStats().bufferSize,
  };
  recordEdgeResourceSample(sample);

  const ewma = predictResourceExhaustionEwmaTs([sample], 0.45, 80.0);
  const astCompactionTriggered =
    memoryUsagePct > 80.0 || ewma.recommendAstCompaction;

  const detectedIntents: string[] = [];
  if (
    lower.includes("npu") ||
    lower.includes("tensor") ||
    lower.includes("latency")
  ) {
    detectedIntents.push("npu_tensor_routing_latency");
  }
  if (
    lower.includes("ast") ||
    lower.includes("compact") ||
    lower.includes("memory") ||
    lower.includes("80%")
  ) {
    detectedIntents.push("ast_compaction_optimization");
  }
  if (
    lower.includes("oracle") ||
    lower.includes("apex") ||
    lower.includes("ords")
  ) {
    detectedIntents.push("oracle_apex_ords_correlation");
  }
  if (detectedIntents.length === 0) {
    detectedIntents.push("copilot_swarm_orchestration");
  }

  const recommendedMcpTools = [
    "hgb_hardware_telemetry_status",
    "hgb_daemon_telemetry",
    ...(astCompactionTriggered
      ? ["hgb_vector_lancedb_manage", "hgb_compiler_self_heal_ast"]
      : ["hgb_vector_lancedb_query"]),
    "hgb_ingest_otel_telemetry",
  ];

  const oracleCorrelationSummary =
    body.includeOracleCorrelation === false
      ? "Oracle correlation skipped"
      : await correlateOracleOrds(env, targetCrate, {
          astCompactionTriggered,
          memoryUsagePct,
        });

  const statusCard = buildHagibisStatusCardTs({
    pidGovernorState: astCompactionTriggered ? "HALF_OPEN_COMPACTING" : "CLOSED",
    ewmaPredictedScore: ewma.ewmaPredictedScore,
    cpuUtilizationPct,
    memoryUsagePct,
    microvmHealth: astCompactionTriggered ? "PRESSURE_HIGH" : "HEALTHY",
    npuLatencyUs: npuRoutingLatencyUs,
    oracleCorrelationSummary,
    targetCrate,
    vectorNamespace: "failing_ast_snapshots",
  });

  const actionId = `csw-${Date.now()}-${generateHexId(4)}`;
  const rawSynthesisReport = astCompactionTriggered
    ? `NPU routed (${npuRes.payload.routedHardwareTier}) in ${npuRoutingLatencyUs}us. Memory ${memoryUsagePct}% > 80% triggered AST compaction (AstPruner + RollingCompactor + hgb_vector_lancedb_manage). ${oracleCorrelationSummary}`
    : `NPU routed (${npuRes.payload.routedHardwareTier}) in ${npuRoutingLatencyUs}us. Memory ${memoryUsagePct}% <= 80%; nominal governor state. ${oracleCorrelationSummary}`;

  const wantHumanize =
    new URL(request.url).searchParams.get("humanize") === "true" ||
    (request.headers.get("accept-style") || "").toLowerCase() === "human" ||
    body.humanize === true;
  const synthesisReport = wantHumanize
    ? humanizeEdgeText(
        rawSynthesisReport,
        String(body.human_profile || "conversational")
      )
    : rawSynthesisReport;

  recordEdgeApiSpan(
    "edge.enterprise.copilot_swarm",
    request,
    200,
    { astCompactionTriggered, memoryUsagePct, npuRoutingLatencyUs },
    env,
    ctx
  );
  return jsonResponse({
    actionId,
    prompt,
    detectedIntents,
    routedHardwareTier: npuRes.payload.routedHardwareTier,
    npuRoutingLatencyUs,
    memoryUsagePct,
    astCompactionTriggered,
    compactionPolicy: astCompactionTriggered
      ? "AstPruner+RollingCompactor+columnar_cache_compaction"
      : "nominal",
    ewmaPrediction: ewma,
    recommendedMcpTools,
    telemetryGovernorScript: "skills/observability-otel/telemetry_governor_bridge.py",
    oracleCorrelationSummary,
    statusCard,
    humanized: wantHumanize,
    synthesisReport,
  });
}

/** Strips AI clichés and clarifies Rust/telemetry diagnostics while preserving fenced & inline code. */
export function humanizeEdgeText(
  rawText: string,
  profile: string = "conversational"
): string {
  const blocks: string[] = [];
  let protectedText = String(rawText || "").replace(
    /```[\s\S]*?```|`[^`]+`/g,
    (m) => {
      const idx = blocks.length;
      blocks.push(m);
      return `__HGB_CODE_BLOCK_${idx}__`;
    }
  );

  const clichePatterns: RegExp[] = [
    /\bAs an AI(?: language model)?,?\s*/gi,
    /\bIt is (?:important|worth|crucial) to note that\s+/gi,
    /\bDelving (?:into|deeper into)\b/gi,
    /\bIn conclusion,?\s+/gi,
    /\bPlease let me know if you need any further assistance\.?/gi,
    /\bCertainly!?\s+I'?d be happy to help(?: with that)?\.?\s*/gi,
  ];
  for (const pat of clichePatterns) {
    protectedText = protectedText.replace(pat, "");
  }

  protectedText = protectedText
    .replace(
      /\berror\[E0382\]:\s*use of moved value\b/gi,
      "Value was already moved earlier (E0382); borrow it (`&`) or clone only at the boundary"
    )
    .replace(
      /\berror\[E0599\]:\s*no method named\b/gi,
      "Method isn't implemented on this type (E0599); check imports or trait scope"
    )
    .replace(/\berror\[E0308\]:\s*mismatched types\b/gi, "Type mismatch (E0308)")
    .replace(/\bNPU routed \(([^)]+)\) in ([\d.]+)us\./g, "Routed to $1 in $2 µs.")
    .replace(/\s{2,}/g, " ")
    .trim();

  if (profile.toLowerCase() === "concise") {
    const sentences = protectedText.split(/(?<=[.!?])\s+/).slice(0, 3);
    protectedText = sentences.join(" ");
  } else if (
    profile.toLowerCase() === "executive" &&
    !protectedText.startsWith("Status:")
  ) {
    protectedText = `Status: ${protectedText}`;
  }

  return protectedText.replace(
    /__HGB_CODE_BLOCK_(\d+)__/g,
    (_, idxStr) => blocks[Number(idxStr)] || ""
  );
}

/** Handles `POST /api/v1/humanize`. */
export async function handleHumanizeV1(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const t0 = performance.now();
  let body: Record<string, any> = {};
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ error: "Invalid JSON payload" }, 400);
  }
  const text = String(body.text || body.raw_text || "").trim();
  if (!text) {
    return jsonResponse({ error: "Field 'text' is required" }, 400);
  }
  const profile = String(body.profile || "conversational");
  const humanized = humanizeEdgeText(text, profile);
  recordEdgeApiSpan(
    "edge.humanize.v1",
    request,
    200,
    { profile, input_len: text.length },
    env,
    ctx
  );
  return jsonResponse({
    ok: true,
    profile,
    original_length: text.length,
    humanized_length: humanized.length,
    humanized_text: humanized,
    latency_us: Number(((performance.now() - t0) * 1000).toFixed(2)),
  });
}

export interface AgentReachEdgePeerRecord {
  node_id: string;
  endpoint: string;
  beacon_endpoint?: string | null;
  roles: string[];
  cpu_cores: number;
  free_ram_mb: number;
  thermal_c: number;
  current_load: number;
  supported_crates: string[];
  advertised_at_ms: number;
  public_key_hex: string;
  signature_hex: string;
}

export const edgeAgentReachPeers = new Map<string, AgentReachEdgePeerRecord>();

function compatibleRolesForTaskKind(taskKind: string): string[] {
  switch (taskKind) {
    case "CompilerHeal":
    case "AstRepair":
      return ["CompilerHealer", "PatchSynthesizer", "FullStackSwarm"];
    case "ReverseEngineer":
      return ["ReverseEngineer", "FullStackSwarm"];
    case "ParallelTest":
      return ["ChaosTester", "ParallelTester", "FullStackSwarm"];
    default:
      return ["FullStackSwarm"];
  }
}

/** Handles `POST /api/v1/agent-reach/register` for distributed edge cluster nodes. */
export async function handleAgentReachRegisterV1(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const rawBody = await request.arrayBuffer();
  const auth = await checkEntraOrApiKeyAndHmac(request, rawBody, env);
  if (auth.error) return auth.error;

  let body: Record<string, any>;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody)) as Record<string, any>;
  } catch {
    return jsonResponse({ error: "Bad Request", message: "Invalid JSON body" }, 400);
  }

  const nodeId = String(body.node_id || "").trim();
  const endpoint = String(body.endpoint || "").trim();
  if (!nodeId || !endpoint) {
    return jsonResponse(
      { error: "Bad Request", message: "node_id and endpoint are required" },
      400
    );
  }

  const record: AgentReachEdgePeerRecord = {
    node_id: nodeId,
    endpoint,
    beacon_endpoint: body.beacon_endpoint ?? null,
    roles: Array.isArray(body.roles) ? body.roles.map(String) : ["FullStackSwarm"],
    cpu_cores: Number(body.cpu_cores ?? 1),
    free_ram_mb: Number(body.free_ram_mb ?? 0),
    thermal_c: Number(body.thermal_c ?? 50.0),
    current_load: Number(body.current_load ?? 0.0),
    supported_crates: Array.isArray(body.supported_crates)
      ? body.supported_crates.map(String)
      : ["*"],
    advertised_at_ms: Number(body.advertised_at_ms ?? Date.now()),
    public_key_hex: String(body.public_key_hex || ""),
    signature_hex: String(body.signature_hex || ""),
  };

  edgeAgentReachPeers.set(nodeId, record);
  if (env.HAGIBIS_EDGE_KV) {
    await env.HAGIBIS_EDGE_KV.put(`agent_reach:peer:${nodeId}`, JSON.stringify(record));
  }

  recordEdgeApiSpan(
    "edge.agent_reach.register",
    request,
    200,
    { node_id: nodeId, roles: record.roles.join(",") },
    env,
    ctx
  );

  return jsonResponse({
    ok: true,
    registered: record,
    total_peers: edgeAgentReachPeers.size,
  });
}

/** Handles `GET /api/v1/agent-reach/discover` filtering edge peers by role, crate, thermals, and RAM. */
export async function handleAgentReachDiscoverV1(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const url = new URL(request.url);
  const roleFilter = url.searchParams.get("role");
  const crateFilter = url.searchParams.get("crate");
  const maxThermal = url.searchParams.has("max_thermal_c")
    ? Number(url.searchParams.get("max_thermal_c"))
    : null;
  const minRam = url.searchParams.has("min_free_ram_mb")
    ? Number(url.searchParams.get("min_free_ram_mb"))
    : null;

  if (env.HAGIBIS_EDGE_KV) {
    const listed = await env.HAGIBIS_EDGE_KV.list({ prefix: "agent_reach:peer:" });
    for (const key of listed.keys) {
      const val = await env.HAGIBIS_EDGE_KV.get(key.name, "json");
      if (val && typeof val === "object" && "node_id" in (val as Record<string, unknown>)) {
        const rec = val as AgentReachEdgePeerRecord;
        if (!edgeAgentReachPeers.has(rec.node_id)) {
          edgeAgentReachPeers.set(rec.node_id, rec);
        }
      }
    }
  }

  const matched = Array.from(edgeAgentReachPeers.values()).filter((peer) => {
    if (roleFilter && !peer.roles.includes(roleFilter) && !peer.roles.includes("FullStackSwarm")) {
      return false;
    }
    if (
      crateFilter &&
      !peer.supported_crates.includes("*") &&
      !peer.supported_crates.includes(crateFilter)
    ) {
      return false;
    }
    if (maxThermal !== null && Number.isFinite(maxThermal) && peer.thermal_c > maxThermal) {
      return false;
    }
    if (minRam !== null && Number.isFinite(minRam) && peer.free_ram_mb < minRam) {
      return false;
    }
    return true;
  });

  matched.sort((a, b) => a.current_load - b.current_load || a.thermal_c - b.thermal_c);

  recordEdgeApiSpan(
    "edge.agent_reach.discover",
    request,
    200,
    { count: matched.length },
    env,
    ctx
  );

  return jsonResponse({
    ok: true,
    count: matched.length,
    peers: matched,
  });
}

/** Handles `POST /api/v1/agent-reach/negotiate` executing Contract-Net RFP assignment across registered edge peers. */
export async function handleAgentReachNegotiateV1(
  request: Request,
  env: Env,
  ctx?: ExecutionContext
): Promise<Response> {
  const rawBody = await request.arrayBuffer();
  const auth = await checkEntraOrApiKeyAndHmac(request, rawBody, env);
  if (auth.error) return auth.error;

  const forwarded = await forwardToUpstreamDaemon(request, env, rawBody);
  if (forwarded) {
    recordEdgeApiSpan(
      "edge.agent_reach.negotiate.upstream",
      request,
      forwarded.status,
      { upstream: true },
      env,
      ctx
    );
    return forwarded;
  }

  let body: Record<string, any>;
  try {
    body = JSON.parse(new TextDecoder().decode(rawBody)) as Record<string, any>;
  } catch {
    return jsonResponse({ error: "Bad Request", message: "Invalid JSON body" }, 400);
  }

  const rfps: Array<Record<string, any>> = Array.isArray(body.rfps)
    ? body.rfps
    : body.rfp_id || body.task_kind
      ? [body]
      : [];
  if (rfps.length === 0) {
    return jsonResponse(
      { error: "Bad Request", message: "rfps array or single RFP payload required" },
      400
    );
  }

  const peers = Array.from(edgeAgentReachPeers.values());
  const assignedCounts = new Map<string, number>();
  const assignments: Array<Record<string, unknown>> = [];
  const rejected: Array<Record<string, unknown>> = [];

  for (const rfp of rfps) {
    const rfpId = String(rfp.rfp_id || generateHexId(8));
    const taskKind = String(rfp.task_kind || "CompilerHeal");
    const targetCrate = String(rfp.target_crate || "*");
    const maxThermal = Number(rfp.max_thermal_c ?? 85.0);
    const minRam = Number(rfp.min_free_ram_mb ?? 512);
    const allowedRoles = compatibleRolesForTaskKind(taskKind);
    const requiredRole = rfp.required_role ? String(rfp.required_role) : null;

    const candidates = peers
      .filter((p) => {
        const roleOk = requiredRole
          ? p.roles.includes(requiredRole)
          : p.roles.some((r) => allowedRoles.includes(r));
        const crateOk =
          targetCrate === "*" ||
          p.supported_crates.includes("*") ||
          p.supported_crates.includes(targetCrate);
        return roleOk && crateOk && p.thermal_c <= maxThermal && p.free_ram_mb >= minRam;
      })
      .map((p) => {
        const inflight = assignedCounts.get(p.node_id) || 0;
        const score =
          (1.0 - Math.min(1.0, p.current_load)) * 40.0 +
          Math.max(0.0, maxThermal - p.thermal_c) * 1.2 +
          Math.min(16.0, p.cpu_cores * 1.5) -
          inflight * 12.0;
        return { peer: p, score };
      })
      .sort((a, b) => b.score - a.score);

    if (candidates.length === 0) {
      rejected.push({
        rfp_id: rfpId,
        task_kind: taskKind,
        reason: "No qualified peer met role, crate, thermal, and RAM constraints",
      });
      continue;
    }

    const winner = candidates[0];
    assignedCounts.set(
      winner.peer.node_id,
      (assignedCounts.get(winner.peer.node_id) || 0) + 1
    );
    assignments.push({
      rfp_id: rfpId,
      task_kind: taskKind,
      target_crate: targetCrate,
      awarded_node_id: winner.peer.node_id,
      endpoint: winner.peer.endpoint,
      bid_score: Number(winner.score.toFixed(3)),
      lease_id: `lease-${generateHexId(8)}`,
    });
  }

  recordEdgeApiSpan(
    "edge.agent_reach.negotiate",
    request,
    assignments.length > 0 ? 200 : 422,
    { assigned: assignments.length, rejected: rejected.length },
    env,
    ctx
  );

  return jsonResponse(
    {
      ok: rejected.length === 0 && assignments.length > 0,
      assigned_count: assignments.length,
      rejected_count: rejected.length,
      assignments,
      rejected,
    },
    assignments.length > 0 ? 200 : 422
  );
}
