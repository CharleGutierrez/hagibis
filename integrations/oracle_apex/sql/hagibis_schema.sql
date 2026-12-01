-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle Database 23ai Unified Schema
-- File: integrations/oracle_apex/sql/hagibis_schema.sql
-- Target: Oracle Database 23ai (23.4+ / Autonomous Database Serverless/Dedicated)
-- Description:
--   Idempotent Oracle 23ai relational + AI Vector DDL establishing Part B/C
--   enterprise telemetry, Oracle Wallet / Entra ID config, Firecracker MicroVM
--   lifecycles, EWMA/PID predictive governor logs, self-healing AST audit
--   trails, and 128-D FLOAT32 HNSW Cosine vector knowledge base metadata.
-- =============================================================================

SET DEFINE OFF;
WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK;

-- -----------------------------------------------------------------------------
-- 1. HGB_WALLET_CONFIG
--    Stores daemon endpoints, Oracle Wallet path/alias, and Microsoft Entra ID /
--    APEX_CREDENTIAL authentication bindings used by HAGIBIS_BRIDGE.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_WALLET_CONFIG (
    config_key             VARCHAR2(64)                  PRIMARY KEY,
    daemon_base_url        VARCHAR2(1024)                NOT NULL,
    wallet_path            VARCHAR2(512),
    wallet_password_alias  VARCHAR2(128),
    entra_token_endpoint   VARCHAR2(1024),
    entra_client_id        VARCHAR2(256),
    entra_scope            VARCHAR2(512),
    credential_static_id   VARCHAR2(128),
    bearer_token           VARCHAR2(2048),
    hmac_secret            VARCHAR2(512),
    timeout_secs           NUMBER(5)                     DEFAULT 15 NOT NULL,
    active_flag            NUMBER(1)                     DEFAULT 1 NOT NULL,
    updated_at             TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_WALLET_CFG_ACT CHECK (active_flag IN (0, 1)),
    CONSTRAINT CHK_HGB_WALLET_CFG_TMO CHECK (timeout_secs BETWEEN 1 AND 300)
);

MERGE INTO HGB_WALLET_CONFIG dst
USING (SELECT 'DEFAULT' AS config_key FROM DUAL) src
ON (dst.config_key = src.config_key)
WHEN NOT MATCHED THEN
    INSERT (
        config_key,
        daemon_base_url,
        wallet_path,
        wallet_password_alias,
        entra_token_endpoint,
        entra_client_id,
        entra_scope,
        credential_static_id,
        bearer_token,
        hmac_secret,
        timeout_secs,
        active_flag
    ) VALUES (
        'DEFAULT',
        'https://hagibis.internal.mesh',
        'file:/etc/oracle/wallets/hagibis',
        'HGB_ORACLE_WALLET_PWD',
        NULL,
        NULL,
        'api://hagibis-control-plane/.default',
        'HAGIBIS_ENTRA_CRED',
        NULL,
        NULL,
        15,
        1
    );

-- -----------------------------------------------------------------------------
-- 2. HGB_MICROVM_LIFECYCLES
--    Tracks Firecracker MicroVM lifecycle state machine transitions, vCPU/RAM
--    allocations, boot latency, seccomp isolation profile, and status.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_MICROVM_LIFECYCLES (
    vm_id              VARCHAR2(128)                 PRIMARY KEY,
    tenant_id          VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    node_id            VARCHAR2(128)                 DEFAULT 'hgb-node-01' NOT NULL,
    isolation_backend  VARCHAR2(64)                  DEFAULT 'FIRECRACKER_KVM' NOT NULL,
    lifecycle_state    VARCHAR2(32)                  DEFAULT 'IDLE' NOT NULL,
    previous_state     VARCHAR2(32),
    status             VARCHAR2(32)                  DEFAULT 'IDLE' NOT NULL,
    vcpu_count         NUMBER(4)                     DEFAULT 2 NOT NULL,
    mem_size_mib       NUMBER(10)                    DEFAULT 512 NOT NULL,
    boot_latency_ms    NUMBER(12, 3)                 DEFAULT 0 NOT NULL,
    seccomp_profile    VARCHAR2(128)                 DEFAULT 'seccomp-firecracker-strict-v2' NOT NULL,
    jail_socket_path   VARCHAR2(512),
    snapshot_id        VARCHAR2(128),
    last_error         VARCHAR2(2000),
    metadata           JSON,
    created_at         TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    updated_at         TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_MVM_LC_STATE CHECK (
        lifecycle_state IN ('IDLE', 'SPAWNING', 'RUNNING', 'SCALING', 'PAUSED', 'QUARANTINED', 'TERMINATED')
    ),
    CONSTRAINT CHK_HGB_MVM_STATUS_VAL CHECK (
        status IN ('IDLE', 'SPAWNING', 'RUNNING', 'SCALING', 'PAUSED', 'QUARANTINED', 'TERMINATED')
    ),
    CONSTRAINT CHK_HGB_MVM_VCPU_RANGE CHECK (vcpu_count BETWEEN 1 AND 128),
    CONSTRAINT CHK_HGB_MVM_MEM_MIN    CHECK (mem_size_mib >= 128),
    CONSTRAINT CHK_HGB_MVM_BOOT_LAT   CHECK (boot_latency_ms >= 0)
);

CREATE INDEX IF NOT EXISTS IDX_HGB_MVM_LC_TENANT_STATUS
    ON HGB_MICROVM_LIFECYCLES (tenant_id, status, updated_at DESC);

CREATE INDEX IF NOT EXISTS IDX_HGB_MVM_LC_NODE
    ON HGB_MICROVM_LIFECYCLES (node_id, lifecycle_state, updated_at DESC);

-- -----------------------------------------------------------------------------
-- 3. HGB_EXECUTION_TELEMETRY
--    High-resolution execution telemetry: CPU load, Mojo NPU latency (us),
--    tensor throughput, root disk usage %, p99 latency (ms), W3C traceparent.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_EXECUTION_TELEMETRY (
    telemetry_id           VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    tenant_id              VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    node_id                VARCHAR2(128)                 DEFAULT 'hgb-node-01' NOT NULL,
    crate_name             VARCHAR2(128),
    cpu_load_pct           NUMBER(6, 2)                  DEFAULT 0 NOT NULL,
    cpu_temp_c             NUMBER(6, 2)                  DEFAULT 0 NOT NULL,
    mojo_npu_latency_us    NUMBER(14, 2)                 DEFAULT 0 NOT NULL,
    mojo_tensor_throughput NUMBER(14, 2)                 DEFAULT 0 NOT NULL,
    disk_usage_pct         NUMBER(5, 2)                  DEFAULT 0 NOT NULL,
    p95_ms                 NUMBER(12, 3)                 DEFAULT 0 NOT NULL,
    p99_ms                 NUMBER(12, 3)                 DEFAULT 0 NOT NULL,
    traceparent            VARCHAR2(128),
    hardware_tier          VARCHAR2(64)                  DEFAULT 'MOJO_INT8_NPU_SIMD' NOT NULL,
    payload                JSON,
    recorded_at            TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_EXETEL_CPU   CHECK (cpu_load_pct BETWEEN 0 AND 100),
    CONSTRAINT CHK_HGB_EXETEL_DISK  CHECK (disk_usage_pct BETWEEN 0 AND 100),
    CONSTRAINT CHK_HGB_EXETEL_NPU   CHECK (mojo_npu_latency_us >= 0),
    CONSTRAINT CHK_HGB_EXETEL_P95   CHECK (p95_ms >= 0),
    CONSTRAINT CHK_HGB_EXETEL_P99   CHECK (p99_ms >= 0)
);

CREATE INDEX IF NOT EXISTS IDX_HGB_EXETEL_TENANT_TS
    ON HGB_EXECUTION_TELEMETRY (tenant_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS IDX_HGB_EXETEL_NODE_TS
    ON HGB_EXECUTION_TELEMETRY (node_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS IDX_HGB_EXETEL_TRACE
    ON HGB_EXECUTION_TELEMETRY (traceparent);

-- -----------------------------------------------------------------------------
-- 4. HGB_VECTOR_METADATA
--    Oracle 23ai AI Vector store tracking semantic AST & telemetry snapshots
--    with 128-D FLOAT32 embeddings, EWMA risk scores, and HNSW COSINE index.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_VECTOR_METADATA (
    chunk_id          VARCHAR2(256)                 PRIMARY KEY,
    tenant_id         VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    namespace         VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    crate_name        VARCHAR2(128)                 NOT NULL,
    symbol_name       VARCHAR2(256),
    file_path         VARCHAR2(512),
    compiler_code     VARCHAR2(32),
    vector_dim        NUMBER(5)                     DEFAULT 128 NOT NULL,
    embedding         VECTOR(128, FLOAT32)          NOT NULL,
    ewma_risk_score   NUMBER(10, 6)                 DEFAULT 0 NOT NULL,
    blake3_hash       VARCHAR2(64),
    lancedb_watermark VARCHAR2(128),
    metadata          JSON,
    created_at        TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    updated_at        TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_VECMETA_DIM  CHECK (vector_dim = 128),
    CONSTRAINT CHK_HGB_VECMETA_RISK CHECK (ewma_risk_score >= 0)
);

CREATE INDEX IF NOT EXISTS IDX_HGB_VECMETA_NS_CRATE
    ON HGB_VECTOR_METADATA (namespace, crate_name, updated_at DESC);

CREATE INDEX IF NOT EXISTS IDX_HGB_VECMETA_RISK
    ON HGB_VECTOR_METADATA (namespace, ewma_risk_score DESC);

DECLARE
    l_idx_count PLS_INTEGER := 0;
BEGIN
    SELECT COUNT(*)
    INTO l_idx_count
    FROM user_indexes
    WHERE index_name = 'IDX_HGB_VECMETA_HNSW';

    IF l_idx_count = 0 THEN
        EXECUTE IMMEDIATE '
            CREATE VECTOR INDEX IDX_HGB_VECMETA_HNSW ON HGB_VECTOR_METADATA (embedding)
                ORGANIZATION INMEMORY NEIGHBOR GRAPH
                DISTANCE COSINE
                WITH TARGET ACCURACY 95
        ';
    END IF;
END;
/

-- -----------------------------------------------------------------------------
-- 5. HGB_PID_GOVERNOR_LOG
--    Records Holt-Winters EWMA smoothed level, trend slope, 1-step forecast,
--    PID control output, hysteresis circuit state, and exhaustion predictions.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_PID_GOVERNOR_LOG (
    event_id                VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    tenant_id               VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    target_id               VARCHAR2(128)                 NOT NULL,
    raw_error_rate          NUMBER(12, 6)                 NOT NULL,
    ewma_smoothed_level     NUMBER(12, 6)                 NOT NULL,
    ewma_trend              NUMBER(12, 6)                 DEFAULT 0 NOT NULL,
    forecast_1_step         NUMBER(12, 6)                 NOT NULL,
    pid_output              NUMBER(12, 6)                 DEFAULT 0 NOT NULL,
    circuit_state           VARCHAR2(32)                  DEFAULT 'CLOSED' NOT NULL,
    exhaustion_predicted    NUMBER(1)                     DEFAULT 0 NOT NULL,
    predicted_horizon_steps NUMBER(6),
    alpha_param             NUMBER(6, 4)                  DEFAULT 0.3000 NOT NULL,
    beta_param              NUMBER(6, 4)                  DEFAULT 0.1500 NOT NULL,
    exhaustion_threshold    NUMBER(12, 6)                 DEFAULT 0.8500 NOT NULL,
    traceparent             VARCHAR2(128),
    recorded_at             TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_PID_STATE CHECK (
        circuit_state IN ('CLOSED', 'HALF_OPEN', 'OPEN', 'QUARANTINED', 'LOCAL_OPEN', 'GLOBAL_OPEN', 'RECOVERY')
    ),
    CONSTRAINT CHK_HGB_PID_EXHAUST CHECK (exhaustion_predicted IN (0, 1))
);

CREATE INDEX IF NOT EXISTS IDX_HGB_PID_GOV_TARGET_TS
    ON HGB_PID_GOVERNOR_LOG (target_id, recorded_at DESC);

CREATE INDEX IF NOT EXISTS IDX_HGB_PID_GOV_TENANT_RISK
    ON HGB_PID_GOVERNOR_LOG (tenant_id, exhaustion_predicted, recorded_at DESC);

-- -----------------------------------------------------------------------------
-- 6. HGB_SELF_HEALING_AUDIT
--    Tracks autonomous compilation & AST self-healing attempts, compiler error
--    codes, unified AST diffs, patch outcomes, success rate, MicroVM & Copilot ID.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_SELF_HEALING_AUDIT (
    audit_id               VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    tenant_id              VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    repo_id                VARCHAR2(256)                 DEFAULT 'hagibis' NOT NULL,
    crate_name             VARCHAR2(128)                 NOT NULL,
    file_path              VARCHAR2(512),
    compiler_error_code    VARCHAR2(32),
    error_signature        VARCHAR2(1024),
    ast_diff               CLOB,
    patch_status           VARCHAR2(32)                  DEFAULT 'PROPOSED' NOT NULL,
    attempts_count         NUMBER(6)                     DEFAULT 1 NOT NULL,
    first_green_flag       NUMBER(1)                     DEFAULT 0 NOT NULL,
    success_rate_pct       NUMBER(5, 2)                  DEFAULT 0 NOT NULL,
    compile_latency_ms     NUMBER(12, 3)                 DEFAULT 0 NOT NULL,
    microvm_id             VARCHAR2(128),
    operator_id            VARCHAR2(128),
    copilot_correlation_id VARCHAR2(128),
    traceparent            VARCHAR2(128),
    blake3_patch_digest    VARCHAR2(64),
    metadata               JSON,
    recorded_at            TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    updated_at             TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_SHA_STATUS CHECK (
        patch_status IN ('PROPOSED', 'COMPILING', 'VERIFIED_GREEN', 'APPLIED', 'FAILED', 'ROLLED_BACK', 'BLOCKED')
    ),
    CONSTRAINT CHK_HGB_SHA_FIRST_GREEN CHECK (first_green_flag IN (0, 1)),
    CONSTRAINT CHK_HGB_SHA_SUCCESS_PCT CHECK (success_rate_pct BETWEEN 0 AND 100),
    CONSTRAINT CHK_HGB_SHA_ATTEMPTS    CHECK (attempts_count >= 1)
);

CREATE INDEX IF NOT EXISTS IDX_HGB_SHA_CRATE_TS
    ON HGB_SELF_HEALING_AUDIT (crate_name, recorded_at DESC);

CREATE INDEX IF NOT EXISTS IDX_HGB_SHA_ERR_STATUS
    ON HGB_SELF_HEALING_AUDIT (compiler_error_code, patch_status, recorded_at DESC);

CREATE INDEX IF NOT EXISTS IDX_HGB_SHA_COPILOT
    ON HGB_SELF_HEALING_AUDIT (copilot_correlation_id);

-- -----------------------------------------------------------------------------
-- 7. Companion Operational Tables (Idempotent Synchronization Support)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_AST_VECTOR_EMBEDDINGS (
    chunk_id            VARCHAR2(256)                  PRIMARY KEY,
    crate_name          VARCHAR2(128)                  DEFAULT 'hagibis' NOT NULL,
    file_path           VARCHAR2(512)                  DEFAULT 'src/lib.rs' NOT NULL,
    error_signature     VARCHAR2(1024),
    patch_diff          CLOB,
    embedding           VECTOR(128, FLOAT32)           NOT NULL,
    lancedb_watermark   VARCHAR2(128),
    nearest_neighbor_id VARCHAR2(256),
    nearest_cosine_dist NUMBER(10, 6),
    sync_count          NUMBER(12)                     DEFAULT 1 NOT NULL,
    created_at          TIMESTAMP(6) WITH TIME ZONE    DEFAULT SYSTIMESTAMP NOT NULL,
    updated_at          TIMESTAMP(6) WITH TIME ZONE    DEFAULT SYSTIMESTAMP NOT NULL
);

DECLARE
    l_idx_count PLS_INTEGER := 0;
BEGIN
    SELECT COUNT(*)
    INTO l_idx_count
    FROM user_indexes
    WHERE index_name = 'IDX_HGB_AST_EMB_HNSW';

    IF l_idx_count = 0 THEN
        EXECUTE IMMEDIATE '
            CREATE VECTOR INDEX IDX_HGB_AST_EMB_HNSW ON HGB_AST_VECTOR_EMBEDDINGS (embedding)
                ORGANIZATION INMEMORY NEIGHBOR GRAPH
                DISTANCE COSINE
                WITH TARGET ACCURACY 95
        ';
    END IF;
END;
/

CREATE TABLE IF NOT EXISTS HGB_VECTOR_SYNC_WATERMARK (
    source_engine      VARCHAR2(64)                  PRIMARY KEY,
    last_chunk_id      VARCHAR2(256),
    last_watermark     VARCHAR2(128)                 NOT NULL,
    total_synced_count NUMBER(14)                    DEFAULT 0 NOT NULL,
    updated_at         TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS HGB_TELEMETRY_STREAM (
    stream_id       VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    tenant_id       VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    crate_name      VARCHAR2(128)                 NOT NULL,
    node_id         VARCHAR2(128)                 DEFAULT 'hgb-node-01' NOT NULL,
    governor_state  VARCHAR2(64)                  DEFAULT 'CLOSED' NOT NULL,
    severity_level  VARCHAR2(32)                  DEFAULT 'LOW' NOT NULL,
    db_latency_ms   NUMBER(12, 3)                 DEFAULT 0 NOT NULL,
    cpu_temp_c      NUMBER(6, 2)                  DEFAULT 0 NOT NULL,
    error_signature VARCHAR2(1024),
    payload         JSON                          NOT NULL,
    recorded_at     TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS HGB_CIRCUIT_BREAKER_EVENTS (
    cb_event_id      VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    crate_name       VARCHAR2(128)                 NOT NULL,
    vm_id            VARCHAR2(128)                 DEFAULT 'microvm-default' NOT NULL,
    governor_state   VARCHAR2(64)                  NOT NULL,
    error_signature  VARCHAR2(1024),
    failure_rate     NUMBER(6, 4)                  DEFAULT 0 NOT NULL,
    blake3_digest    VARCHAR2(128),
    lockout_id       VARCHAR2(128),
    recorded_at      TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS HGB_AUTOPOIETIC_AUDIT_LEDGER (
    audit_id          VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    job_id            VARCHAR2(128),
    job_type          VARCHAR2(64)                  NOT NULL,
    crate_name        VARCHAR2(128)                 NOT NULL,
    repository_uri    VARCHAR2(512),
    severity_level    VARCHAR2(32)                  DEFAULT 'MEDIUM' NOT NULL,
    policy_verdict    VARCHAR2(32)                  DEFAULT 'PENDING' NOT NULL,
    operator_id       VARCHAR2(128),
    trace_id          VARCHAR2(128),
    merkle_root       VARCHAR2(128),
    payload           JSON,
    recorded_at       TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL
);

-- -----------------------------------------------------------------------------
-- 8. Analytical Views for Oracle APEX Command Center & Copilot Correlation
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW V_HGB_EXECUTION_TELEMETRY_HOURLY AS
SELECT
    tenant_id,
    node_id,
    TRUNC(CAST(recorded_at AS DATE), 'MI') AS bucket_minute,
    COUNT(*)                               AS sample_count,
    ROUND(AVG(cpu_load_pct), 2)            AS avg_cpu_load_pct,
    ROUND(MAX(cpu_load_pct), 2)            AS max_cpu_load_pct,
    ROUND(AVG(mojo_npu_latency_us), 2)     AS avg_mojo_npu_latency_us,
    ROUND(AVG(mojo_tensor_throughput), 2)  AS avg_mojo_tensor_throughput,
    ROUND(AVG(disk_usage_pct), 2)          AS avg_disk_usage_pct,
    ROUND(MAX(p99_ms), 3)                  AS max_p99_ms
FROM HGB_EXECUTION_TELEMETRY
GROUP BY tenant_id, node_id, TRUNC(CAST(recorded_at AS DATE), 'MI');

CREATE OR REPLACE VIEW V_HGB_SELF_HEALING_METRICS AS
SELECT
    tenant_id,
    crate_name,
    NVL(compiler_error_code, 'UNKNOWN') AS compiler_error_code,
    COUNT(*)                            AS total_heal_attempts,
    SUM(CASE WHEN patch_status IN ('VERIFIED_GREEN', 'APPLIED') THEN 1 ELSE 0 END) AS successful_patches,
    SUM(first_green_flag)               AS first_green_count,
    ROUND(AVG(success_rate_pct), 2)     AS avg_success_rate_pct,
    ROUND(AVG(compile_latency_ms), 2)   AS avg_compile_latency_ms,
    MAX(recorded_at)                    AS latest_attempt_at
FROM HGB_SELF_HEALING_AUDIT
GROUP BY tenant_id, crate_name, NVL(compiler_error_code, 'UNKNOWN');

CREATE OR REPLACE VIEW V_HGB_PID_RISK_SUMMARY AS
SELECT
    tenant_id,
    target_id,
    circuit_state,
    COUNT(*)                                     AS observation_count,
    SUM(exhaustion_predicted)                    AS exhaustion_alerts,
    ROUND(AVG(raw_error_rate), 6)                AS avg_raw_error_rate,
    ROUND(MAX(forecast_1_step), 6)               AS peak_forecast_1_step,
    ROUND(AVG(pid_output), 6)                    AS avg_pid_output,
    MAX(recorded_at)                             AS latest_recorded_at
FROM HGB_PID_GOVERNOR_LOG
GROUP BY tenant_id, target_id, circuit_state;

COMMIT;
