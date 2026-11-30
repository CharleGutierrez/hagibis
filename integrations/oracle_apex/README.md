# Hagibis Oracle APEX & Autonomous Database 23ai Integration

Enterprise Governance, AI Vector Healing RAG, and Firecracker MicroVM Dynamic Auto-Scaling integration between the Hagibis Rust engine and **Oracle Autonomous Database 23ai / Oracle APEX / ORDS**.

## Components

1. **[`sql/01_hagibis_23ai_vector_schema.sql`](sql/01_hagibis_23ai_vector_schema.sql)**
   - `HGB_TELEMETRY_EVENTS` (native `JSON` payload + DB transaction latency, thermal, and MicroVM p99 telemetry)
   - `HGB_AST_VECTORS` (native Oracle 23ai `VECTOR(128, FLOAT32)` + `IDX_HGB_AST_HNSW` In-Memory Neighbor Graph Cosine Vector Index with 95% target accuracy)
   - `HGB_PATCH_AUDIT_LEDGER` (append-only immutable ledger with `TRG_HGB_PATCH_AUDIT_IMMUTABLE` guard, Ed25519 signature, BLAKE3 Merkle root, and compliance verdict)
   - `HGB_MICROVM_RESOURCE_STATE` (Firecracker MicroVM vCPU/RAM allocations and scaling targets)
   - `HGB_COMPLIANCE_POLICIES` (seeded enterprise static & cryptographic governance rules)
   - Analytical views `V_HGB_LATENCY_PERCENTILES` & `V_HGB_COMPLIANCE_SUMMARY`

2. **[`plsql/hgb_autonomous_apex_pkg.sql`](plsql/hgb_autonomous_apex_pkg.sql)** (`PKG_HGB_AUTONOMOUS_CTRL`)
   - `FIND_OPTIMAL_HEALING_PATCH` / `FIND_OPTIMAL_HEALING_PATCH_TXT`: Oracle 23ai `VECTOR_DISTANCE(..., COSINE)` top-K historical verified patch lookup returning `SYS_REFCURSOR`
   - `MONITOR_LATENCY_AND_SCALE_VMS`: Evaluates rolling `HGB_TELEMETRY_EVENTS` p95/p99 + `V$SYSMETRIC`, computes Firecracker vCPU/RAM targets, and dispatches HMAC-SHA256 + Bearer-signed `POST /api/v1/apex/scale-microvms` via `APEX_WEB_SERVICE.MAKE_REST_REQUEST`
   - `EVALUATE_PATCH_COMPLIANCE` & `SIGN_OFF_PATCH`: Runs deterministic SQL/regex policy checks + optional external LLM Policy Evaluator REST hook, records immutable audit verdicts, and emits compliance alerts

3. **[`ords/hagibis_ords_rest_module.sql`](ords/hagibis_ords_rest_module.sql)** (`hagibis.v1` at `/hagibis/v1/`)
   - `GET / POST telemetry/`
   - `POST ast-vectors/` & `POST ast-vectors/search`
   - `GET / POST audit-ledger/` & `POST audit-ledger/:patch_id/signoff`
   - `GET / POST scale-callback/`

4. **[`apex_app/f100_hagibis_enterprise_control_plane.sql`](apex_app/f100_hagibis_enterprise_control_plane.sql)**
   - Oracle APEX Application 100 (`HAGIBIS-CTRL`) with Fleet & MicroVM Health Interactive Grid, Database Latency & Dynamic Scaling JET Chart, 23ai AI Vector Error Similarity Report, and Patch Audit Ledger + Compliance Sign-Off Modal.

## Deployment Order

```sql
@sql/01_hagibis_23ai_vector_schema.sql
@plsql/hgb_autonomous_apex_pkg.sql
@ords/hagibis_ords_rest_module.sql
@apex_app/f100_hagibis_enterprise_control_plane.sql
```

## Rust Runtime Environment Variables

- `HGB_ORACLE_ORDS_URL`: Base ORDS module URL (e.g. `https://adb.example.oraclecloudapps.com/ords/hagibis/hagibis/v1` or `http://127.0.0.1:8080/ords/hagibis/hagibis/v1`)
- `HGB_ORACLE_ORDS_TOKEN`: Optional Bearer token for ORDS endpoints
- `HGB_ORACLE_HMAC_SECRET`: Optional HMAC-SHA256 shared secret for payload signing (`X-Hagibis-Signature-256`)
- `HGB_POLICY_LLM_URL`: Optional LLM Policy Evaluator REST endpoint used by `EnterpriseComplianceGovernor`
