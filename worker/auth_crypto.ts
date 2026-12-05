/**
 * Edge HTTP responses, CORS, Web Crypto HMAC/SHA-256 helpers, HGBQ binary QUIC
 * frame encoding, Entra ID HS256 JWT signing/verification, upstream daemon proxy,
 * and non-blocking OpenTelemetry span recording.
 */

import type { Env, EntraTokenClaims } from "./types.ts";
import {
  QUIC_TUNNEL_MAGIC,
  QUIC_TUNNEL_VERSION,
  QUIC_HEADER_SIZE,
  STREAM_TYPE_MICROVM,
} from "./types.ts";
import {
  EdgeSpan,
  extractTraceContext,
  formatTraceparent,
  queueEdgeSpan,
} from "./worker_otel_telemetry.ts";

const utf8Encoder = new TextEncoder();

/** Copies a Uint8Array view into an owned ArrayBuffer compatible with Web Crypto BufferSource. */
export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(copy).set(bytes);
  return copy;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function importHmacSha256Key(
  secret: string,
  usages: KeyUsage[]
): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    toArrayBuffer(utf8Encoder.encode(secret)),
    { name: "HMAC", hash: "SHA-256" },
    false,
    usages
  );
}

/** Standard permissive CORS and no-store cache headers for edge gateway responses. */
export function getCorsHeaders(): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
    "Access-Control-Allow-Headers":
      "Content-Type, Authorization, X-Hgb-Signature, X-Hagibis-Signature-256, X-Hgb-Node-Id, X-Hub-Signature-256, X-Hgb-Api-Key, X-Hagibis-Api-Key, X-Hagibis-Timestamp, X-PowerAutomate-Signature, X-Hgb-Nonce, traceparent, tracestate",
    "Cache-Control": "no-store, max-age=0",
  };
}

/** Serializes a JSON body with CORS headers and optional extra response headers. */
export function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {}
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...getCorsHeaders(),
      "Content-Type": "application/json",
      ...extraHeaders,
    },
  });
}

/** Returns a standardized HTTP 405 Method Not Allowed JSON response with Allow header. */
export function methodNotAllowedResponse(allowed: string, pathname: string): Response {
  return jsonResponse(
    {
      error: "Method Not Allowed",
      message: `Endpoint ${pathname} only accepts ${allowed}`,
      allowed,
      status: 405,
    },
    405,
    { Allow: `${allowed}, OPTIONS` }
  );
}

/** Constant-time ASCII/UTF-16 string equality check to mitigate timing side-channels. */
export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

/** Computes lowercase hex SHA-256 digest using Web Crypto API. */
export async function sha256Hex(input: string | ArrayBuffer | Uint8Array): Promise<string> {
  const bufferSource: BufferSource =
    typeof input === "string"
      ? toArrayBuffer(utf8Encoder.encode(input))
      : input instanceof Uint8Array
      ? toArrayBuffer(input)
      : input;
  const digest = await crypto.subtle.digest("SHA-256", bufferSource);
  return bytesToHex(new Uint8Array(digest));
}

/** Computes lowercase hex HMAC-SHA256 signature for a UTF-8 message. */
export async function computeHmacHex(message: string, secret: string): Promise<string> {
  const key = await importHmacSha256Key(secret, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, toArrayBuffer(utf8Encoder.encode(message)));
  return bytesToHex(new Uint8Array(sig));
}

/** Verifies an incoming `sha256=` / `v1=` / raw hex HMAC-SHA256 signature over raw body bytes. */
export async function verifyHmacSha256(
  body: ArrayBuffer,
  signatureHeader: string,
  secret: string
): Promise<boolean> {
  try {
    const trimmed = signatureHeader.trim();
    const hexSig = trimmed.startsWith("sha256=")
      ? trimmed.slice(7)
      : trimmed.startsWith("v1=")
      ? trimmed.slice(3)
      : trimmed;
    const key = await importHmacSha256Key(secret, ["sign", "verify"]);
    const expectedSigBuf = await crypto.subtle.sign("HMAC", key, body);
    const expectedHex = bytesToHex(new Uint8Array(expectedSigBuf));
    return constantTimeEqual(expectedHex.toLowerCase(), hexSig.toLowerCase());
  } catch {
    return false;
  }
}

/** Encodes a synchronous 100-byte header HGBQ v1 binary QUIC frame with deterministic tag. */
export function encodeBinaryQuicFrame(
  payloadBytes: Uint8Array,
  seq: number,
  streamId: number
): Uint8Array {
  const buf = new Uint8Array(QUIC_HEADER_SIZE + payloadBytes.length);
  const view = new DataView(buf.buffer);

  // 0..4: Magic "HGBQ"
  buf.set(QUIC_TUNNEL_MAGIC, 0);
  // 4: Version 1
  buf[4] = QUIC_TUNNEL_VERSION;
  // 5: Stream Type MicrovmFirecracker (0x04)
  buf[5] = STREAM_TYPE_MICROVM;
  // 6..8: Flags (FLAG_SIMD_ACCELERATED)
  view.setUint16(6, 0x0010, true);
  // 8..16: Seq
  view.setBigUint64(8, BigInt(seq), true);
  // 16..24: StreamId
  view.setBigUint64(16, BigInt(streamId), true);
  // 24..32: TimestampNanos
  view.setBigUint64(24, BigInt(Date.now()) * 1000000n, true);
  // 32..36: PayloadLen
  view.setUint32(32, payloadBytes.length, true);

  // 36..68: Deterministic folding integrity tag when called synchronously without WebCrypto
  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  for (let i = 0; i < payloadBytes.length; i++) {
    h0 = Math.imul(h0 ^ payloadBytes[i], 0x01000193) >>> 0;
    h1 = Math.imul(h1 ^ ((payloadBytes[i] + i) & 0xff), 0x85ebca6b) >>> 0;
  }
  const digestView = new DataView(buf.buffer, 36, 32);
  for (let w = 0; w < 8; w += 2) {
    digestView.setUint32(w * 4, (h0 ^ (w * 0x9e3779b9)) >>> 0, true);
    digestView.setUint32((w + 1) * 4, (h1 ^ (w * 0x7f4a7c15)) >>> 0, true);
  }
  // 100.. Payload
  buf.set(payloadBytes, QUIC_HEADER_SIZE);
  return buf;
}

/** Encodes a SHA-256 + HMAC-SHA256 authenticated HGBQ v1 binary QUIC frame. */
export async function encodeAuthenticatedBinaryQuicFrame(
  payloadBytes: Uint8Array,
  seq: number,
  streamId: number,
  hmacSecret?: string,
  streamType: number = STREAM_TYPE_MICROVM
): Promise<{ frame: Uint8Array; sha256Hex: string; hmacHex: string }> {
  const buf = new Uint8Array(QUIC_HEADER_SIZE + payloadBytes.length);
  const view = new DataView(buf.buffer);
  const hasSecret = Boolean(hmacSecret && hmacSecret.trim().length > 0);

  buf.set(QUIC_TUNNEL_MAGIC, 0);
  buf[4] = QUIC_TUNNEL_VERSION;
  buf[5] = streamType;
  view.setUint16(6, hasSecret ? 0x0014 : 0x0010, true);
  view.setBigUint64(8, BigInt(seq), true);
  view.setBigUint64(16, BigInt(streamId), true);
  view.setBigUint64(24, BigInt(Date.now()) * 1000000n, true);
  view.setUint32(32, payloadBytes.length, true);

  const payloadDigest = new Uint8Array(
    await crypto.subtle.digest("SHA-256", toArrayBuffer(payloadBytes))
  );
  buf.set(payloadDigest, 36);
  buf.set(payloadBytes, QUIC_HEADER_SIZE);

  const authMaterial = new Uint8Array(68 + payloadBytes.length);
  authMaterial.set(buf.subarray(0, 68), 0);
  authMaterial.set(payloadBytes, 68);

  const keyMaterial = hasSecret
    ? hmacSecret!.trim()
    : "hagibis-edge-unauthenticated-integrity";
  const key = await importHmacSha256Key(keyMaterial, ["sign"]);
  const macBuf = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, toArrayBuffer(authMaterial))
  );
  buf.set(macBuf, 68);

  return {
    frame: buf,
    sha256Hex: bytesToHex(payloadDigest),
    hmacHex: bytesToHex(macBuf),
  };
}

/** Encodes raw bytes as unpadded base64url (RFC 4648 section 5). */
export function base64UrlEncodeBytes(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

/** Decodes a base64url string into raw bytes. */
export function base64UrlDecodeToBytes(input: string): Uint8Array {
  const norm = input.replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (norm.length % 4)) % 4;
  const padded = norm + "=".repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/** Signs an Entra ID-compatible JWT with HS256 using Web Crypto HMAC-SHA256. */
export async function signEntraJwtHs256(
  claims: EntraTokenClaims,
  secret: string
): Promise<string> {
  const headerB64 = base64UrlEncodeBytes(
    utf8Encoder.encode(JSON.stringify({ alg: "HS256", typ: "JWT" }))
  );
  const payloadB64 = base64UrlEncodeBytes(utf8Encoder.encode(JSON.stringify(claims)));
  const signingInput = `${headerB64}.${payloadB64}`;
  const key = await importHmacSha256Key(secret, ["sign"]);
  const sigBuf = await crypto.subtle.sign(
    "HMAC",
    key,
    toArrayBuffer(utf8Encoder.encode(signingInput))
  );
  const sigB64 = base64UrlEncodeBytes(new Uint8Array(sigBuf));
  return `${signingInput}.${sigB64}`;
}

/** Verifies an HS256 Entra ID JWT's signature, expiration, and optional tenant/audience claims. */
export async function verifyEntraJwtHs256(
  token: string,
  secret: string,
  expectedTenantId?: string,
  expectedAudience?: string
): Promise<{ valid: boolean; reason?: string; claims?: EntraTokenClaims }> {
  try {
    const parts = token.split(".");
    if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) {
      return { valid: false, reason: "Malformed JWT structure" };
    }
    const header = JSON.parse(new TextDecoder().decode(base64UrlDecodeToBytes(parts[0]))) as {
      alg?: string;
    };
    if (header.alg !== "HS256") {
      return {
        valid: false,
        reason: `Unsupported JWT algorithm '${header.alg || "none"}'`,
      };
    }

    const key = await importHmacSha256Key(secret, ["verify"]);
    const sigBytes = base64UrlDecodeToBytes(parts[2]);
    const signingInput = utf8Encoder.encode(`${parts[0]}.${parts[1]}`);
    const sigValid = await crypto.subtle.verify(
      "HMAC",
      key,
      toArrayBuffer(sigBytes),
      toArrayBuffer(signingInput)
    );
    if (!sigValid) {
      return { valid: false, reason: "JWT HS256 signature mismatch" };
    }

    const claims = JSON.parse(
      new TextDecoder().decode(base64UrlDecodeToBytes(parts[1]))
    ) as EntraTokenClaims;
    if (!claims || typeof claims.sub !== "string" || !claims.sub.trim()) {
      return { valid: false, reason: "JWT missing non-empty sub claim" };
    }
    const nowSecs = Math.floor(Date.now() / 1000);
    if (typeof claims.exp !== "number" || claims.exp <= nowSecs) {
      return { valid: false, reason: "Entra ID JWT has expired" };
    }
    if (expectedTenantId && claims.tid !== expectedTenantId) {
      return {
        valid: false,
        reason: `Entra ID tenant mismatch (expected ${expectedTenantId})`,
      };
    }
    if (expectedAudience && claims.aud !== expectedAudience) {
      return {
        valid: false,
        reason: `Entra ID audience mismatch (expected ${expectedAudience})`,
      };
    }
    return { valid: true, claims };
  } catch (err: unknown) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : "Invalid Entra JWT",
    };
  }
}

/** Records a completed SERVER OpenTelemetry span onto the non-blocking global telemetry queue. */
export function recordEdgeApiSpan(
  name: string,
  request: Request,
  statusCode: number,
  attrs: Record<string, unknown>,
  env?: Env,
  ctx?: ExecutionContext
): void {
  try {
    const traceCtx = extractTraceContext(request.headers);
    const span = new EdgeSpan(name, "hagibis-edge-gateway", "SERVER", traceCtx);
    span.setAttribute("http.method", request.method);
    span.setAttribute("http.status_code", statusCode);
    for (const [k, v] of Object.entries(attrs)) {
      span.setAttribute(k, v);
    }
    const completed = span.finish(statusCode >= 500 ? "ERROR" : "OK");
    queueEdgeSpan(completed, env ?? {}, ctx);
  } catch {
    // Non-blocking telemetry guarantee
  }
}

/** Enforces configured `HAGIBIS_API_KEY` via API-key headers or Bearer token. */
export function checkApiKeyOnly(request: Request, env: Env): Response | null {
  if (env.HAGIBIS_API_KEY) {
    const providedKey =
      request.headers.get("x-hagibis-api-key") ||
      request.headers.get("x-hgb-api-key") ||
      (request.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
    if (!providedKey || !constantTimeEqual(providedKey, env.HAGIBIS_API_KEY)) {
      return jsonResponse(
        { error: "Unauthorized", message: "Missing or invalid Hagibis API key", status: 401 },
        401
      );
    }
  }
  return null;
}

/** Enforces configured API key and, when signature header & secret exist, HMAC-SHA256 verification. */
export async function checkApiKeyAndHmac(
  request: Request,
  rawBody: ArrayBuffer,
  env: Env
): Promise<Response | null> {
  const apiKeyErr = checkApiKeyOnly(request, env);
  if (apiKeyErr) return apiKeyErr;

  const secret = env.POWER_AUTOMATE_SECRET || env.EDGE_SHARED_SECRET;
  const sigHeader =
    request.headers.get("x-hagibis-signature-256") ||
    request.headers.get("x-powerautomate-signature") ||
    request.headers.get("x-hgb-signature") ||
    "";
  if (secret && sigHeader) {
    const valid = await verifyHmacSha256(rawBody, sigHeader, secret);
    if (!valid) {
      return jsonResponse(
        {
          error: "Unauthorized",
          message: "HMAC-SHA256 signature verification failed",
          status: 401,
        },
        401
      );
    }
  }
  return null;
}

/** Authenticates requests using Entra ID HS256 JWT or API key, plus optional HMAC-SHA256 body check. */
export async function checkEntraOrApiKeyAndHmac(
  request: Request,
  rawBody: ArrayBuffer,
  env: Env
): Promise<{ error: Response | null; subject: string; authMethod: string }> {
  const authHeader = request.headers.get("authorization") || "";
  const apiKeyHeader =
    request.headers.get("x-hagibis-api-key") || request.headers.get("x-hgb-api-key") || "";
  const jwtSecret =
    env.ENTRA_JWT_SECRET || env.EDGE_SHARED_SECRET || env.POWER_AUTOMATE_SECRET || "";

  let authenticatedViaJwt = false;
  let subject = "edge-anonymous";
  let authMethod = "none";

  if (authHeader.trim()) {
    if (!/^Bearer\s+/i.test(authHeader.trim())) {
      return {
        error: jsonResponse(
          {
            error: "Unauthorized",
            message: "Authorization header must use Bearer scheme",
            status: 401,
          },
          401
        ),
        subject,
        authMethod,
      };
    }
    const bearerToken = authHeader.replace(/^Bearer\s+/i, "").trim();
    if (!bearerToken) {
      return {
        error: jsonResponse(
          { error: "Unauthorized", message: "Empty Bearer token", status: 401 },
          401
        ),
        subject,
        authMethod,
      };
    }

    if (env.HAGIBIS_API_KEY && constantTimeEqual(bearerToken, env.HAGIBIS_API_KEY)) {
      subject = "api-key-bearer";
      authMethod = "api_key";
    } else if (bearerToken.includes(".") || env.ENTRA_JWT_SECRET) {
      if (!jwtSecret) {
        return {
          error: jsonResponse(
            {
              error: "Unauthorized",
              message: "Entra JWT verification secret is not configured",
              status: 401,
            },
            401
          ),
          subject,
          authMethod,
        };
      }
      const verified = await verifyEntraJwtHs256(
        bearerToken,
        jwtSecret,
        env.ENTRA_TENANT_ID,
        env.ENTRA_AUDIENCE
      );
      if (!verified.valid || !verified.claims) {
        return {
          error: jsonResponse(
            {
              error: "Unauthorized",
              message: verified.reason || "Entra ID JWT rejected",
              status: 401,
            },
            401
          ),
          subject,
          authMethod,
        };
      }
      authenticatedViaJwt = true;
      subject = verified.claims.sub;
      authMethod = "entra_oauth2_jwt";
    } else if (env.HAGIBIS_API_KEY) {
      return {
        error: jsonResponse(
          { error: "Unauthorized", message: "Invalid Bearer token or API key", status: 401 },
          401
        ),
        subject,
        authMethod,
      };
    }
  }

  if (!authenticatedViaJwt && env.HAGIBIS_API_KEY) {
    const providedKey =
      apiKeyHeader || (authHeader.trim() ? authHeader.replace(/^Bearer\s+/i, "").trim() : "");
    if (!providedKey || !constantTimeEqual(providedKey, env.HAGIBIS_API_KEY)) {
      return {
        error: jsonResponse(
          {
            error: "Unauthorized",
            message: "Missing or invalid Hagibis API key or Entra JWT",
            status: 401,
          },
          401
        ),
        subject,
        authMethod,
      };
    }
    subject = "api-key-header";
    authMethod = "api_key";
  }

  const secret = env.POWER_AUTOMATE_SECRET || env.EDGE_SHARED_SECRET;
  const sigHeader =
    request.headers.get("x-hagibis-signature-256") ||
    request.headers.get("x-powerautomate-signature") ||
    request.headers.get("x-hgb-signature") ||
    "";
  if (secret && sigHeader) {
    const valid = await verifyHmacSha256(rawBody, sigHeader, secret);
    if (!valid) {
      return {
        error: jsonResponse(
          {
            error: "Unauthorized",
            message: "HMAC-SHA256 signature verification failed",
            status: 401,
          },
          401
        ),
        subject,
        authMethod,
      };
    }
    authMethod = authMethod === "none" ? "hmac_sha256" : `${authMethod}+hmac`;
  }

  return { error: null, subject, authMethod };
}

/** Forwards an edge request to `env.HGB_DAEMON_URL` with trace context propagation when configured. */
export async function forwardToUpstreamDaemon(
  request: Request,
  env: Env,
  rawBody?: ArrayBuffer,
  fallbackPath?: string
): Promise<Response | null> {
  const baseUrl = env.HGB_DAEMON_URL?.trim();
  if (!baseUrl) {
    return null;
  }
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const reqUrl = new URL(request.url);
  const primaryUrl = `${cleanBase}${reqUrl.pathname}${reqUrl.search}`;

  const forwardHeaders = new Headers();
  const passthroughHeaderNames = [
    "content-type",
    "accept",
    "authorization",
    "x-hagibis-api-key",
    "x-hgb-api-key",
    "x-hagibis-signature-256",
    "x-powerautomate-signature",
    "x-hgb-signature",
    "x-hagibis-timestamp",
    "x-hgb-nonce",
    "traceparent",
    "tracestate",
  ];
  for (const name of passthroughHeaderNames) {
    const val = request.headers.get(name);
    if (val) forwardHeaders.set(name, val);
  }
  if (!forwardHeaders.has("traceparent")) {
    forwardHeaders.set(
      "traceparent",
      formatTraceparent(extractTraceContext(request.headers))
    );
  }

  const method = request.method.toUpperCase();
  const bodyInit = method === "GET" || method === "HEAD" ? undefined : rawBody;

  try {
    let upstreamResp = await fetch(primaryUrl, {
      method,
      headers: forwardHeaders,
      body: bodyInit,
    });

    if (upstreamResp.status === 404 && fallbackPath) {
      const fallbackUrl = `${cleanBase}${fallbackPath}${reqUrl.search}`;
      upstreamResp = await fetch(fallbackUrl, {
        method,
        headers: forwardHeaders,
        body: bodyInit,
      });
    }

    const respHeaders = new Headers(upstreamResp.headers);
    for (const [k, v] of Object.entries(getCorsHeaders())) {
      respHeaders.set(k, v);
    }
    respHeaders.set("X-Hagibis-Upstream-Forwarded", "true");
    const respBuf = await upstreamResp.arrayBuffer();
    return new Response(respBuf, {
      status: upstreamResp.status,
      headers: respHeaders,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return jsonResponse(
      {
        error: "Bad Gateway",
        message: `Failed forwarding to HGB_DAEMON_URL (${primaryUrl}): ${msg}`,
        status: 502,
      },
      502
    );
  }
}
