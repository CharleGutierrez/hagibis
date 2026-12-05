/**
 * Edge Health/Status, Telemetry Ingestion, QUIC/HTTP3 Tunnel Handshake,
 * Power Platform D3 OTel Telemetry, Power Automate Flow Triggers, and
 * EWMA Predictive Resource Exhaustion Analytics.
 */

import type {
  CloudflareWebSocket,
  EdgeEwmaPrediction,
  EdgeResourceSample,
  Env,
} from "./types.ts";
import {
  checkEntraOrApiKeyAndHmac,
  forwardToUpstreamDaemon,
  jsonResponse,
  recordEdgeApiSpan,
  verifyHmacSha256,
} from "./auth_crypto.ts";
import {
  buildPowerPlatformOtelSummary,
  dispatchPowerAutomateAlert,
  getGlobalTelemetryQueue,
  type CompletedEdgeSpan,
  type PowerPlatformCircuitBreakerSnapshot,
} from "./worker_otel_telemetry.ts";
import {
  buildHagibisStatusCardTs,
  correlateOracleOrds,
} from "./enterprise_integrations.ts";

export const edgeResourceHistory: EdgeResourceSample[] = [];

/** Appends a resource telemetry sample into the bounded rolling history buffer (max 64). */
export function recordEdgeResourceSample(sample: EdgeResourceSample): void {
  edgeResourceHistory.push(sample);
  if (edgeResourceHistory.length > 64) {
    edgeResourceHistory.shift();
  }
}

/** Handles `GET /health` and `/api/edge/status`. */
export async function handleStatus(env: Env): Promise<Response> {
  return jsonResponse({
    service: "hagibis-edge-core-sync",
    status: "healthy",
    version: env.TUNNEL_PROTOCOL_VERSION || "2",
    capabilities: [
      "pillar3_wasm_firecracker_dual_sandbox",
      "pillar4_edge_worker_reasoning_pipeline",
      "zero_overhead_quic_binary_framing",
      "sub_millisecond_vector_similarity",
    ],
  });
}

/** Handles `POST /api/edge/telemetry` ingestion into Cloudflare KV. */
export async function handleTelemetryIngest(
  request: Request,
  env: Env
): Promise<Response> {
  const telemetry = await request.json();
  if (env.HAGIBIS_EDGE_KV) {
    await env.HAGIBIS_EDGE_KV.put(
      "edge_telemetry:latest",
      JSON.stringify(telemetry),
      { expirationTtl: 3600 }
    );
  }
  return jsonResponse({ success: true, timestamp: Date.now() });
}

/** Handles `/api/edge/quic-tunnel` and `/api/v1/tunnel/handshake` WebSocket or HTTP probes. */
export async function handleQuicTunnel(
  request: Request,
  env: Env
): Promise<Response> {
  const upgradeHeader = request.headers.get("Upgrade");
  if (upgradeHeader === "websocket" && typeof WebSocketPair !== "undefined") {
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1] as CloudflareWebSocket;
    server.accept();

    server.addEventListener("message", async (event: MessageEvent) => {
      try {
        const raw =
          typeof event.data === "string"
            ? event.data
            : new TextDecoder().decode(event.data as ArrayBuffer);
        const frame = JSON.parse(raw);
        server.send(
          JSON.stringify({
            tunnel: "quic_h3_bidirectional",
            status: "ack",
            frame_type: frame.event_type || "generic",
          })
        );
      } catch {
        server.send(JSON.stringify({ error: "malformed_frame" }));
      }
    });

    return new Response(null, { status: 101, webSocket: client } as ResponseInit);
  }

  return jsonResponse({
    tunnel: "quic_h3_bidirectional",
    status: "active",
    edge_node: env.EDGE_NODE_ID || "edge-primary",
  });
}

/** Handles `GET /api/v1/power-platform/otel-d3` telemetry export formatted for D3 dashboards. */
export async function handlePowerPlatformOtelD3(
  request: Request,
  env: Env
): Promise<Response> {
  const url = new URL(request.url);
  const windowParam = Number(url.searchParams.get("window_minutes") || "60");
  const windowMinutes =
    Number.isFinite(windowParam) && windowParam > 0 ? windowParam : 60;

  const queue = getGlobalTelemetryQueue();
  let spans = queue.getBuffer().drainAll();
  // Re-enqueue drained spans non-destructively so other telemetry consumers still observe them
  for (const s of spans) {
    queue.enqueue(s);
  }

  let kvCircuitBreakers: PowerPlatformCircuitBreakerSnapshot[] | undefined;
  let kvCpuTemp: number | undefined;
  let kvMemMb: number | undefined;
  let kvMemPct: number | undefined;

  if (env.HAGIBIS_EDGE_KV) {
    try {
      const latestRaw = await env.HAGIBIS_EDGE_KV.get("edge_telemetry:latest");
      if (latestRaw) {
        const parsed = JSON.parse(latestRaw) as {
          latest_spans?: CompletedEdgeSpan[];
          cpu_temp_c?: number;
          memory_used_mb?: number;
          memory_used_pct?: number;
          circuit_breakers?: PowerPlatformCircuitBreakerSnapshot[];
        };
        if (spans.length === 0 && Array.isArray(parsed.latest_spans)) {
          spans = parsed.latest_spans;
        }
        kvCpuTemp = parsed.cpu_temp_c;
        kvMemMb = parsed.memory_used_mb;
        kvMemPct = parsed.memory_used_pct;
        kvCircuitBreakers = parsed.circuit_breakers;
      }
    } catch {
      // Fallback to in-memory ring stats
    }
  }

  const summary = buildPowerPlatformOtelSummary(spans, queue.getStats(), {
    windowMinutes,
    cpuTempC: kvCpuTemp,
    memoryUsedMb: kvMemMb,
    memoryUsedPct: kvMemPct,
    circuitBreakers: kvCircuitBreakers,
  });

  return jsonResponse(summary);
}

/** Handles `POST /api/v1/power-platform/trigger-flow` Power Automate Adaptive Card alert dispatch. */
export async function handlePowerPlatformTriggerFlow(
  request: Request,
  env: Env
): Promise<Response> {
  const rawBody = await request.arrayBuffer();
  const textBody = new TextDecoder().decode(rawBody);
  const sigHeader =
    request.headers.get("x-powerautomate-signature") ||
    request.headers.get("x-hgb-signature") ||
    "";

  const secret = env.POWER_AUTOMATE_SECRET || env.EDGE_SHARED_SECRET;
  if (secret && sigHeader) {
    const valid = await verifyHmacSha256(rawBody, sigHeader, secret);
    if (!valid) {
      return jsonResponse(
        { error: "Power Platform HMAC-SHA256 verification failed" },
        401
      );
    }
  }

  let bodyJson: Record<string, unknown> = {};
  try {
    bodyJson = JSON.parse(textBody) as Record<string, unknown>;
  } catch {
    return jsonResponse(
      { error: "Invalid JSON payload for Power Automate flow trigger" },
      400
    );
  }

  const targetWebhookUrl =
    (typeof bodyJson.webhook_url === "string" && bodyJson.webhook_url) ||
    env.POWER_AUTOMATE_WEBHOOK_URL;

  const result = await dispatchPowerAutomateAlert(targetWebhookUrl, bodyJson, secret);

  if (env.HAGIBIS_EDGE_KV) {
    await env.HAGIBIS_EDGE_KV.put(
      `power_automate:event:${result.nonce}`,
      JSON.stringify(result.power_automate_event),
      { expirationTtl: 86400 }
    ).catch(() => {});
  }

  if (env.HAGIBIS_D1_DB) {
    await env.HAGIBIS_D1_DB.prepare(
      "INSERT INTO edge_task_journal (entry_id, task_id, agent_role, tool_invoked, status, duration_ms, output_summary, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
    )
      .bind(
        `pa_${result.nonce}`,
        String(result.power_automate_event.target_id || "unknown"),
        "power_automate_flow",
        "circuit_breaker_remediation_flow",
        result.dispatched ? "dispatched" : "prepared",
        0,
        JSON.stringify(result.power_automate_event),
        new Date().toISOString()
      )
      .run()
      .catch(() => {});
  }

  return jsonResponse({ success: true, ...result }, result.dispatched ? 202 : 200);
}

/** Computes EWMA & linear-slope resource exhaustion forecast across telemetry samples. */
export function predictResourceExhaustionEwmaTs(
  samples: EdgeResourceSample[],
  alpha = 0.35,
  memoryThresholdPct = 80.0
): EdgeEwmaPrediction {
  const a = Math.max(0.05, Math.min(0.95, Number.isFinite(alpha) ? alpha : 0.35));
  const threshold = memoryThresholdPct > 0 ? memoryThresholdPct : 80.0;
  if (!samples || samples.length === 0) {
    return {
      sampleCount: 0,
      alpha: a,
      ewmaCpuPct: 0,
      ewmaMemoryPct: 0,
      ewmaNpuLatencyUs: 0,
      memorySlopePctPerSample: 0,
      ewmaPredictedScore: 0,
      projectedMemoryNextPct: 0,
      projectedSamplesToExhaustion: null,
      exhaustionRiskLevel: "LOW",
      recommendAstCompaction: false,
      recommendGovernorAction: "balanced",
    };
  }

  const clampPct = (v: number) =>
    Math.max(0, Math.min(100, Number.isFinite(v) ? v : 0));
  let ewmaCpu = clampPct(samples[0].cpuUtilizationPct);
  let ewmaMem = clampPct(samples[0].memoryUsagePct);
  let ewmaNpu = Math.max(
    0,
    Number.isFinite(samples[0].npuLatencyUs) ? samples[0].npuLatencyUs : 0
  );
  let ewmaQueue = Math.max(0, samples[0].queueDepth || 0);

  for (let i = 1; i < samples.length; i++) {
    const s = samples[i];
    ewmaCpu = a * clampPct(s.cpuUtilizationPct) + (1 - a) * ewmaCpu;
    ewmaMem = a * clampPct(s.memoryUsagePct) + (1 - a) * ewmaMem;
    ewmaNpu =
      a * Math.max(0, Number.isFinite(s.npuLatencyUs) ? s.npuLatencyUs : 0) +
      (1 - a) * ewmaNpu;
    ewmaQueue = a * Math.max(0, s.queueDepth || 0) + (1 - a) * ewmaQueue;
  }

  let slope = 0;
  if (samples.length >= 2) {
    const n = samples.length;
    const meanX = (n - 1) / 2;
    const meanY =
      samples.reduce((acc, s) => acc + clampPct(s.memoryUsagePct), 0) / n;
    let num = 0;
    let den = 0;
    for (let i = 0; i < n; i++) {
      const dx = i - meanX;
      const dy = clampPct(samples[i].memoryUsagePct) - meanY;
      num += dx * dy;
      den += dx * dx;
    }
    slope = den > 1e-9 ? num / den : 0;
  }

  const lastMem = clampPct(samples[samples.length - 1].memoryUsagePct);
  const projectedNext = Math.max(0, Math.min(100, ewmaMem + Math.max(0, slope)));
  const samplesToExhaustion =
    slope > 0.05 && lastMem < 98
      ? Math.ceil(Math.max(0, 98 - lastMem) / slope)
      : null;

  const memNorm = Math.min(1, Math.max(ewmaMem, lastMem) / 100);
  const cpuNorm = Math.min(1, ewmaCpu / 100);
  const npuNorm = Math.min(1, ewmaNpu / 25000);
  const queueNorm = Math.min(1, ewmaQueue / 32);
  const trendBoost = Math.min(0.2, Math.max(0, slope) / 20);
  const score = Math.max(
    0,
    Math.min(
      1,
      0.5 * memNorm + 0.25 * cpuNorm + 0.15 * npuNorm + 0.1 * queueNorm + trendBoost
    )
  );
  const recommendAstCompaction =
    lastMem > threshold || ewmaMem > threshold || projectedNext > threshold;

  const riskLevel: EdgeEwmaPrediction["exhaustionRiskLevel"] =
    score >= 0.8 || lastMem >= 90
      ? "CRITICAL"
      : recommendAstCompaction || score >= 0.65
      ? "HIGH"
      : score >= 0.45
      ? "ELEVATED"
      : "LOW";

  const recommendGovernorAction = recommendAstCompaction
    ? "compact_and_scale"
    : ewmaCpu > 75 || ewmaNpu > 10000
    ? "performance_boost"
    : ewmaCpu < 20 && ewmaQueue < 1
    ? "powersave"
    : "balanced";

  return {
    sampleCount: samples.length,
    alpha: Number(a.toFixed(4)),
    ewmaCpuPct: Number(ewmaCpu.toFixed(2)),
    ewmaMemoryPct: Number(ewmaMem.toFixed(2)),
    ewmaNpuLatencyUs: Number(ewmaNpu.toFixed(2)),
    memorySlopePctPerSample: Number(slope.toFixed(4)),
    ewmaPredictedScore: Number(score.toFixed(4)),
    projectedMemoryNextPct: Number(projectedNext.toFixed(2)),
    projectedSamplesToExhaustion: samplesToExhaustion,
    exhaustionRiskLevel: riskLevel,
    recommendAstCompaction,
    recommendGovernorAction,
  };
}

/** Handles `POST /api/v1/enterprise/predictive-analytics` EWMA & Oracle telemetry correlation. */
export async function handlePredictiveEnterpriseAnalytics(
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
      "edge.enterprise.predictive_analytics.upstream",
      request,
      forwarded.status,
      { upstream: true },
      env,
      ctx
    );
    return forwarded;
  }

  let body: Record<string, unknown> = {};
  const decoded = new TextDecoder().decode(rawBody).trim();
  if (decoded) {
    try {
      body = JSON.parse(decoded) as Record<string, unknown>;
    } catch {
      return jsonResponse(
        { error: "Bad Request", message: "Invalid JSON body", status: 400 },
        400
      );
    }
  }

  const targetCrate = String(body.targetCrate || "hgb-core").trim() || "hgb-core";
  const alpha = typeof body.alpha === "number" ? body.alpha : 0.35;
  const memoryThresholdPct =
    typeof body.memoryThresholdPct === "number" ? body.memoryThresholdPct : 80.0;

  let samples: EdgeResourceSample[] = Array.isArray(body.samples)
    ? (body.samples as EdgeResourceSample[])
    : [...edgeResourceHistory];

  if (samples.length === 0) {
    const queue = getGlobalTelemetryQueue();
    const spans = queue.getBuffer().drainAll();
    for (const s of spans) queue.enqueue(s);
    if (spans.length > 0) {
      samples = spans.map((sp) => ({
        timestampUnixMs: sp.endTimeMs,
        cpuUtilizationPct: Number(sp.attributes["cpu.util_pct"] ?? 32),
        memoryUsagePct: Number(sp.attributes["mem.pct"] ?? 48),
        npuLatencyUs: Number(sp.attributes["npu.latency_us"] ?? sp.durationMs * 1000),
        queueDepth: queue.getStats().bufferSize,
      }));
    } else {
      samples = [
        {
          timestampUnixMs: Date.now(),
          cpuUtilizationPct: 28.0,
          memoryUsagePct: 46.5,
          npuLatencyUs: 175.0,
          queueDepth: queue.getStats().bufferSize,
        },
      ];
    }
  }

  const ewma = predictResourceExhaustionEwmaTs(samples, alpha, memoryThresholdPct);
  const oracleCorrelationSummary =
    body.correlateOracle === false
      ? "Oracle correlation skipped by request"
      : await correlateOracleOrds(env, targetCrate, { risk: ewma.exhaustionRiskLevel });

  const pidGovernorState =
    ewma.exhaustionRiskLevel === "CRITICAL"
      ? "OPEN"
      : ewma.recommendAstCompaction
      ? "HALF_OPEN"
      : "CLOSED";
  const statusCard = buildHagibisStatusCardTs({
    pidGovernorState,
    ewmaPredictedScore: ewma.ewmaPredictedScore,
    cpuUtilizationPct: ewma.ewmaCpuPct,
    memoryUsagePct: ewma.ewmaMemoryPct,
    microvmHealth: ewma.exhaustionRiskLevel === "CRITICAL" ? "DEGRADED" : "HEALTHY",
    npuLatencyUs: ewma.ewmaNpuLatencyUs,
    oracleCorrelationSummary,
    targetCrate,
    vectorNamespace: "failing_ast_snapshots",
  });

  recordEdgeApiSpan(
    "edge.enterprise.predictive_analytics",
    request,
    200,
    { risk: ewma.exhaustionRiskLevel, score: ewma.ewmaPredictedScore },
    env,
    ctx
  );
  return jsonResponse({
    ...ewma,
    targetCrate,
    pidGovernorState,
    oracleCorrelationSummary,
    statusCard,
  });
}
