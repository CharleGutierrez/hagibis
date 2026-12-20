# Power-User Vol. 4 — Key Rotation, Secret Hygiene & mTLS Operations Guide

Day-2 lifecycle management for `HGB_MCP_SIGNING_SECRET`, capability tokens, signed policy manifests, and TLS 1.3 mTLS certificates.

## 1. Generate a High-Entropy Signing Secret (Never Commit)
```bash
python3 -c "import secrets; print(secrets.token_hex(32))"
```
Store in `~/.config/hagibis/paths.env` (mode `0600`) rather than inside git-tracked manifests.

## 2. Zero-Downtime Secret & Policy Rollover Sequence
1. Re-sign `deploy/policy/unified_sandbox_policy.toml` with the new secret via `sign_policy_manifest(policy_path, new_secret)`.
2. Mint fresh short-lived `McpCapabilityToken`s bound to the current `compute_policy_sha256(policy_path)`.
3. Verify both old-drain and new-key verification windows pass `verify_mcp_invocation_zero_trust(..., strict=True)`.
4. Revoke the old secret and confirm stale tokens fail closed with `ZeroTrustMcpError`.

## 3. Generating Local TLS 1.3 mTLS CA & Leaf Certs (for `build_mtls_ssl_context`)
```bash
mkdir -p ~/.config/hagibis/mtls && chmod 700 ~/.config/hagibis/mtls
openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -keyout ~/.config/hagibis/mtls/ca.key -out ~/.config/hagibis/mtls/ca.crt -subj "/CN=Hagibis-Local-CA"
openssl req -newkey rsa:2048 -nodes \
  -keyout ~/.config/hagibis/mtls/peer.key -out ~/.config/hagibis/mtls/peer.csr -subj "/CN=hagibis-mcp-peer"
openssl x509 -req -in ~/.config/hagibis/mtls/peer.csr \
  -CA ~/.config/hagibis/mtls/ca.crt -CAkey ~/.config/hagibis/mtls/ca.key -CAcreateserial \
  -out ~/.config/hagibis/mtls/peer.crt -days 90
```
Wire into `integrations.zero_trust_mcp.build_mtls_ssl_context(ca_cert_path=..., cert_path=..., key_path=..., server_side=...)` — enforces **TLS 1.3 minimum** and `ssl.CERT_REQUIRED`.
