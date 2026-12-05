/**
 * Hagibis Production Cloudflare Workers Edge Gateway, WASI Agent Tool Runner &
 * Enterprise Control Plane Router.
 *
 * Modular ES-module entrypoint delegating to isolated domain modules while
 * re-exporting all public types, constants, classes, Durable Objects, and handlers.
 */

import type { Env } from "./types.ts";
import { getCorsHeaders, jsonResponse } from "./auth_crypto.ts";
import { dispatchEdgeRoute } from "./mcp_router.ts";

export type {
  AgentStateSnapshotEdge,
  CloudflareWebSocket,
  ConnectedLocalNode,
  CrdtAgentMemoryEntryEdge,
  CrdtVectorEmbeddingEntryEdge,
  DurableObjectNamespaceLike,
  EdgeEwmaPrediction,
  EdgeResourceSample,
  EdgeSwarmPeerDescriptor,
  EdgeTunnelEnvelope,
  EdgeTunnelMessageType,
  EdgeVectorItem,
  EdgeVectorMatch,
  EdgeWebhookAnalysis,
  EntraTokenClaims,
  Env,
  FederatedTaskRequest,
  FederatedTaskResult,
  HardwareCapabilityProfile,
  HealingTriggerRequest,
  IncidentCardActionRequest,
  LamportEventLogItem,
  LwwRegisterState,
  MeshCrdtWireEnvelope,
  MicrovmDispatchTask,
  NpuRouteRequest,
  OracleBridgeJobRequest,
  OrSetState,
  PersistedMeshSnapshot,
  StoredEdgeVectorRecord,
  StoredOracleBridgeJob,
} from "./types.ts";

export {
  QUIC_HEADER_SIZE,
  QUIC_TUNNEL_MAGIC,
  QUIC_TUNNEL_VERSION,
  STREAM_TYPE_MICROVM,
} from "./types.ts";

export {
  base64UrlDecodeToBytes,
  base64UrlEncodeBytes,
  checkApiKeyAndHmac,
  checkApiKeyOnly,
  checkEntraOrApiKeyAndHmac,
  computeHmacHex,
  constantTimeEqual,
  encodeAuthenticatedBinaryQuicFrame,
  encodeBinaryQuicFrame,
  forwardToUpstreamDaemon,
  getCorsHeaders,
  jsonResponse,
  methodNotAllowedResponse,
  recordEdgeApiSpan,
  sha256Hex,
  signEntraJwtHs256,
  toArrayBuffer,
  verifyEntraJwtHs256,
  verifyHmacSha256,
} from "./auth_crypto.ts";

export {
  edgeResourceHistory,
  handlePowerPlatformOtelD3,
  handlePowerPlatformTriggerFlow,
  handlePredictiveEnterpriseAnalytics,
  handleQuicTunnel,
  handleStatus,
  handleTelemetryIngest,
  predictResourceExhaustionEwmaTs,
  recordEdgeResourceSample,
} from "./telemetry_proxy.ts";

export {
  activeEdgeTunnels,
  buildStoredEdgeVectorRecord,
  compareUtf8Bytes,
  computeCanonicalEnvelopeString,
  computeCrdtEnvelopePayloadHash,
  cosineSimilarity,
  CrdtByteBuilder,
  dispatchTaskToLocalNode,
  edgeNamespaceVectorCache,
  edgeVectorStore,
  edgeVectorSyncLog,
  getFallbackMeshStateDo,
  getOrSetActiveElements,
  handleEdgeVectorQuery,
  handleMeshCrdtRequest,
  handleMeshWebSocketTunnel,
  handleSemanticCacheInsert,
  handleSemanticCacheQuery,
  handleVectorSearchV1,
  handleVectorSyncV1,
  isRemoteLwwWinner,
  MeshStateDurableObject,
  normalizeEmbedding128,
  quantizeInt8Symmetric,
  sealCrdtEnvelope,
  signEnvelopeHmacSha256,
  verifyCrdtEnvelopeSeal,
  verifyEnvelopeHmacSha256,
} from "./vector_crdt_proxy.ts";

export {
  dispatchEdgeRoute,
  edgeChaosDrills,
  edgeCompileReceipts,
  executeChaosDrillCore,
  handleAutonomousCompile,
  handleChaosInjectV1,
  handleEdgeWebhookIngest,
  handleGraphql,
  handleMicrovmTaskDispatch,
  handleOpenApi31Spec,
  handleWasiExecution,
  isValidRepositoryUri,
} from "./mcp_router.ts";

export {
  buildHagibisIncidentCard,
  buildHagibisStatusCardTs,
  correlateOracleOrds,
  edgeAgentReachPeers,
  edgeHealingJobs,
  edgeOracleBridgeJobs,
  executeHealingTriggerCore,
  executeNpuRouteCore,
  executeOracleBridgeCore,
  getEdgeRaftConsensusTerm,
  handleAgentReachDiscoverV1,
  handleAgentReachNegotiateV1,
  handleAgentReachRegisterV1,
  handleAiNpuRoute,
  handleCopilotSwarmOrchestration,
  handleHealingTrigger,
  handleHumanizeV1,
  handleIncidentCardAction,
  handleOracleBridge,
  handlePowerPlatformConnectorSwagger,
  handleStatusCardAction,
  humanizeEdgeText,
  seenIncidentNonces,
} from "./enterprise_integrations.ts";

// Phase 3: Polyglot Observability Mesh - OpenTelemetry Edge Integration
export * from "./worker_otel_telemetry.ts";

export default {
  async fetch(
    request: Request,
    env: Env,
    ctx: ExecutionContext
  ): Promise<Response> {
    if (request.method.toUpperCase() === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: getCorsHeaders(),
      });
    }

    try {
      return await dispatchEdgeRoute(request, env, ctx);
    } catch (err: unknown) {
      const errorMsg = err instanceof Error ? err.message : String(err);
      return jsonResponse(
        { error: "Internal Server Error", message: errorMsg, status: 500 },
        500
      );
    }
  },
};
