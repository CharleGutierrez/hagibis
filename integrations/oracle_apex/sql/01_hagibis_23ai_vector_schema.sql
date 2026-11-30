-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle Autonomous Database 23ai Schema
-- File: integrations/oracle_apex/sql/01_hagibis_23ai_vector_schema.sql
-- Target: Oracle Database 23ai (23.4+ / Autonomous Serverless or Dedicated)
-- Description:
--   Authentic Oracle 23ai DDL establishing the enterprise telemetry mirror,
--   native VECTOR(128, FLOAT32) AST & compiler-diagnostic embedding store with
--   HNSW In-Memory Neighbor Graph indexing, immutable cryptographic patch audit
--   ledger, Firecracker MicroVM fleet state, and governance policy rules.
-- =============================================================================

SET DEFINE OFF;
WHENEVER SQLERROR CONTINUE;

-- -----------------------------------------------------------------------------
-- 1. HGB_TELEMETRY_EVENTS
--    Stores real-time OpenTelemetry, database transaction latency, thermal,
--    and microVM execution p99 telemetry streamed from Hagibis Rust nodes.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_TELEMETRY_EVENTS (
    event_id        VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    tenant_id       VARCHAR2(128)                 NOT NULL,
    node_id         VARCHAR2(128)                 NOT NULL,
    event_type      VARCHAR2(64)                  NOT NULL,
    db_latency_ms   NUMBER(12, 3)                 DEFAULT 0 NOT NULL,
    cpu_temp_c      NUMBER(6, 2)                  DEFAULT 0 NOT NULL,
    p99_exec_us     NUMBER(14, 2)                 DEFAULT 0 NOT NULL,
    payload         JSON                          NOT NULL,
    created_at      TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_TEL_LATENCY   CHECK (db_latency_ms >= 0),
    CONSTRAINT CHK_HGB_TEL_P99       CHECK (p99_exec_us >= 0),
    CONSTRAINT CHK_HGB_TEL_EVENT_TYP CHECK (
        event_type IN (
            'DB_TX_METRIC',
            'MICROVM_EXEC',
            'THERMAL_SAMPLE',
            'SCALE_DIRECTIVE',
            'COMPLIANCE_ALERT',
            'AUTOPOIETIC_CYCLE'
        )
    )
);

CREATE INDEX IF NOT EXISTS IDX_HGB_TEL_TENANT_TS
    ON HGB_TELEMETRY_EVENTS (tenant_id, created_at DESC);

CREATE INDEX IF NOT EXISTS IDX_HGB_TEL_NODE_TYPE_TS
    ON HGB_TELEMETRY_EVENTS (node_id, event_type, created_at DESC);

-- -----------------------------------------------------------------------------
-- 2. HGB_AST_VECTORS
--    Native Oracle 23ai AI Vector table indexing 128-dimensional FLOAT32 code AST
--    & historical compilation error embeddings for First-Green self-healing RAG.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_AST_VECTORS (
    vector_id             VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    tenant_id             VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    crate_name            VARCHAR2(128)                 NOT NULL,
    file_path             VARCHAR2(512)                 NOT NULL,
    symbol_name           VARCHAR2(256),
    error_signature       VARCHAR2(1024),
    compiler_code         VARCHAR2(32),
    ast_snippet           CLOB,
    blake3_hash           VARCHAR2(64)                  NOT NULL,
    patch_diff            CLOB                          NOT NULL,
    cyclomatic_complexity NUMBER(10, 2)                 DEFAULT 1.0 NOT NULL,
    verified_first_green  NUMBER(1)                     DEFAULT 1 NOT NULL,
    embedding             VECTOR(128, FLOAT32)          NOT NULL,
    created_at            TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    updated_at            TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT UQ_HGB_AST_TENANT_HASH UNIQUE (tenant_id, blake3_hash),
    CONSTRAINT CHK_HGB_AST_COMPLEXITY CHECK (cyclomatic_complexity >= 0),
    CONSTRAINT CHK_HGB_AST_FIRST_GRN  CHECK (verified_first_green IN (0, 1))
);

CREATE INDEX IF NOT EXISTS IDX_HGB_AST_COMPILER_CODE
    ON HGB_AST_VECTORS (tenant_id, compiler_code, verified_first_green);

-- Native Oracle 23ai HNSW In-Memory Vector Index (Cosine Similarity, 95% target accuracy)
CREATE VECTOR INDEX IDX_HGB_AST_HNSW ON HGB_AST_VECTORS (EMBEDDING)
    ORGANIZATION INMEMORY NEIGHBOR GRAPH
    DISTANCE COSINE
    WITH TARGET ACCURACY 95;

-- -----------------------------------------------------------------------------
-- 3. HGB_PATCH_AUDIT_LEDGER
--    Immutable enterprise compliance & cryptographic provenance ledger binding
--    Ed25519 signatures, BLAKE3 Merkle roots, compliance scores, and verdicts.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_PATCH_AUDIT_LEDGER (
    patch_id               VARCHAR2(64)                  PRIMARY KEY,
    tenant_id              VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    target_crate           VARCHAR2(128)                 DEFAULT 'unknown' NOT NULL,
    target_file            VARCHAR2(512)                 NOT NULL,
    agent_id               VARCHAR2(128)                 NOT NULL,
    model_name             VARCHAR2(128),
    pre_hash               VARCHAR2(64)                  NOT NULL,
    post_hash              VARCHAR2(64)                  NOT NULL,
    patch_diff             CLOB,
    ed25519_sig            VARCHAR2(256)                 NOT NULL,
    public_key_hex         VARCHAR2(128),
    merkle_root            VARCHAR2(64)                  NOT NULL,
    merkle_leaf_hash       VARCHAR2(64),
    compliance_score       NUMBER(5, 2)                  NOT NULL,
    policy_verdict         VARCHAR2(32)                  NOT NULL,
    policy_violations_json JSON                          NOT NULL,
    llm_rationale          CLOB,
    approved_by            VARCHAR2(128),
    approved_at            TIMESTAMP(6) WITH TIME ZONE,
    created_at             TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_AUDIT_SCORE   CHECK (compliance_score BETWEEN 0 AND 100),
    CONSTRAINT CHK_HGB_AUDIT_VERDICT CHECK (
        policy_verdict IN ('APPROVED', 'BLOCKED', 'PENDING_REVIEW', 'OVERRIDDEN')
    )
);

CREATE INDEX IF NOT EXISTS IDX_HGB_AUDIT_VERDICT_TS
    ON HGB_PATCH_AUDIT_LEDGER (tenant_id, policy_verdict, created_at DESC);

CREATE INDEX IF NOT EXISTS IDX_HGB_AUDIT_MERKLE
    ON HGB_PATCH_AUDIT_LEDGER (merkle_root);

-- Immutability guard: forbids row deletion or cryptographic field mutation.
-- Only PENDING_REVIEW rows may transition to APPROVED/BLOCKED/OVERRIDDEN sign-off.
CREATE OR REPLACE TRIGGER TRG_HGB_PATCH_AUDIT_IMMUTABLE
BEFORE UPDATE OR DELETE ON HGB_PATCH_AUDIT_LEDGER
FOR EACH ROW
BEGIN
    IF DELETING THEN
        RAISE_APPLICATION_ERROR(
            -20901,
            'HGB_PATCH_AUDIT_LEDGER is append-only immutable: DELETE is prohibited.'
        );
    END IF;

    IF UPDATING THEN
        IF :OLD.patch_id       != :NEW.patch_id
        OR :OLD.target_file    != :NEW.target_file
        OR :OLD.agent_id       != :NEW.agent_id
        OR :OLD.pre_hash       != :NEW.pre_hash
        OR :OLD.post_hash      != :NEW.post_hash
        OR :OLD.ed25519_sig    != :NEW.ed25519_sig
        OR :OLD.merkle_root    != :NEW.merkle_root THEN
            RAISE_APPLICATION_ERROR(
                -20902,
                'Cryptographic provenance fields in HGB_PATCH_AUDIT_LEDGER are immutable.'
            );
        END IF;

        IF :OLD.policy_verdict IN ('APPROVED', 'BLOCKED') THEN
            RAISE_APPLICATION_ERROR(
                -20903,
                'Finalized compliance verdict (' || :OLD.policy_verdict || ') cannot be altered.'
            );
        END IF;
    END IF;
END;
/

-- -----------------------------------------------------------------------------
-- 4. HGB_MICROVM_RESOURCE_STATE
--    Live state and scaling directives for Firecracker MicroVM execution jails.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_MICROVM_RESOURCE_STATE (
    vm_id               VARCHAR2(128)                 PRIMARY KEY,
    tenant_id           VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    node_id             VARCHAR2(128)                 NOT NULL,
    isolation_backend   VARCHAR2(64)                  DEFAULT 'FIRECRACKER_KVM' NOT NULL,
    status              VARCHAR2(32)                  NOT NULL,
    vcpu_count          NUMBER(4)                     NOT NULL,
    mem_size_mib        NUMBER(10)                    NOT NULL,
    target_vcpu_count   NUMBER(4),
    target_mem_size_mib NUMBER(10),
    p95_db_latency_ms   NUMBER(12, 3)                 DEFAULT 0 NOT NULL,
    p99_db_latency_ms   NUMBER(12, 3)                 DEFAULT 0 NOT NULL,
    cpu_utilization_pct NUMBER(5, 2)                  DEFAULT 0 NOT NULL,
    scale_action        VARCHAR2(32)                  DEFAULT 'HOLD' NOT NULL,
    last_scaled_at      TIMESTAMP(6) WITH TIME ZONE,
    heartbeat_at        TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    metadata            JSON,
    CONSTRAINT CHK_HGB_VM_STATUS CHECK (
        status IN ('IDLE', 'SPAWNING', 'RUNNING', 'SCALING', 'QUARANTINED', 'TERMINATED')
    ),
    CONSTRAINT CHK_HGB_VM_VCPU   CHECK (vcpu_count BETWEEN 1 AND 128),
    CONSTRAINT CHK_HGB_VM_MEM    CHECK (mem_size_mib >= 128),
    CONSTRAINT CHK_HGB_VM_ACTION CHECK (
        scale_action IN ('HOLD', 'SCALE_UP', 'SCALE_DOWN', 'QUARANTINE')
    )
);

CREATE INDEX IF NOT EXISTS IDX_HGB_VM_TENANT_STATUS
    ON HGB_MICROVM_RESOURCE_STATE (tenant_id, status, heartbeat_at DESC);

-- -----------------------------------------------------------------------------
-- 5. HGB_COMPLIANCE_POLICIES
--    Enterprise deterministic & semantic governance rules evaluated against
--    every autonomous patch before merge / APEX sign-off.
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_COMPLIANCE_POLICIES (
    policy_id         VARCHAR2(64)                  PRIMARY KEY,
    policy_code       VARCHAR2(64)                  NOT NULL UNIQUE,
    policy_name       VARCHAR2(256)                 NOT NULL,
    category          VARCHAR2(64)                  NOT NULL,
    severity          VARCHAR2(32)                  NOT NULL,
    rule_expression   VARCHAR2(1000)                NOT NULL,
    pattern_regex     VARCHAR2(512),
    max_risk_penalty  NUMBER(5, 2)                  DEFAULT 25.0 NOT NULL,
    blocking_flag     NUMBER(1)                     DEFAULT 1 NOT NULL,
    enabled_flag      NUMBER(1)                     DEFAULT 1 NOT NULL,
    remediation_hint  VARCHAR2(1000),
    created_at        TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_POL_SEV      CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    CONSTRAINT CHK_HGB_POL_BLOCK    CHECK (blocking_flag IN (0, 1)),
    CONSTRAINT CHK_HGB_POL_ENABLED  CHECK (enabled_flag IN (0, 1)),
    CONSTRAINT CHK_HGB_POL_PENALTY  CHECK (max_risk_penalty BETWEEN 0 AND 100)
);

-- Seed Enterprise Compliance Policies (Idempotent MERGE)
MERGE INTO HGB_COMPLIANCE_POLICIES dst
USING (
    SELECT 'pol-sec-001' AS policy_id,
           'POL-SEC-001' AS policy_code,
           'Forbid Unapproved Unsafe Rust Blocks' AS policy_name,
           'MEMORY_SAFETY' AS category,
           'CRITICAL' AS severity,
           'REGEX_NOT_MATCH(patch_diff, unsafe_without_attestation)' AS rule_expression,
           '(^|[^[:alnum:]_])unsafe([^[:alnum:]_]|$)' AS pattern_regex,
           45.0 AS max_risk_penalty,
           1 AS blocking_flag,
           1 AS enabled_flag,
           'Rewrite using safe Rust abstractions or annotate with #[allow_attested_unsafe] and safety invariants.' AS remediation_hint
    FROM DUAL
    UNION ALL
    SELECT 'pol-sec-002',
           'POL-SEC-002',
           'Block OS Command Injection & Shell Spawning',
           'COMMAND_EXECUTION',
           'CRITICAL',
           'REGEX_NOT_MATCH(patch_diff, command_execution_primitives)',
           '(Command::new|libc::system|execve|std::process::Command|/bin/sh|/bin/bash|curl[[:space:]]+.*\|[[:space:]]*sh|nc[[:space:]]+-e)',
           50.0,
           1,
           1,
           'Eliminate shell spawning and OS process execution primitives from autonomous patches.'
    FROM DUAL
    UNION ALL
    SELECT 'pol-sec-003',
           'POL-SEC-003',
           'Detect Hardcoded Credentials & Private Key Material',
           'SECRETS_HYGIENE',
           'CRITICAL',
           'REGEX_NOT_MATCH(patch_diff, hardcoded_secret_patterns)',
           '(AKIA[0-9A-Z]{16}|BEGIN (RSA|EC|OPENSSH|PRIVATE) KEY|ghp_[[:alnum:]]{20,}|(api_key|secret_key|password)[[:space:]]*[:=][[:space:]]*"[^"]{8,}")',
           50.0,
           1,
           1,
           'Remove embedded credentials and retrieve secrets dynamically via Oracle Vault / env_sentinel.'
    FROM DUAL
    UNION ALL
    SELECT 'pol-sec-004',
           'POL-SEC-004',
           'Prohibit Unapproved Transmute & Dynamic Code Loading',
           'SUPPLY_CHAIN',
           'HIGH',
           'REGEX_NOT_MATCH(patch_diff, banned_ffi_or_transmute)',
           '(std::mem::transmute|mem::transmute|libloading|dlopen|Library::new)',
           35.0,
           1,
           1,
           'Use safe TryFrom/From conversions and statically linked audited workspace dependencies.'
    FROM DUAL
    UNION ALL
    SELECT 'pol-arch-005',
           'POL-ARCH-005',
           'Enforce Autonomous Patch Blast Radius Cap (<= 250 Lines)',
           'CHANGE_CONTROL',
           'HIGH',
           'DIFF_LINE_COUNT <= 250',
           NULL,
           30.0,
           1,
           1,
           'Split large multi-subsystem mutations into smaller atomic, sandbox-verified patches.'
    FROM DUAL
    UNION ALL
    SELECT 'pol-perf-006',
           'POL-PERF-006',
           'Flag Unbounded Panic or Blocking Sleep in Hot Paths',
           'RELIABILITY',
           'MEDIUM',
           'REGEX_NOT_MATCH(patch_diff, blocking_or_panic_in_hot_path)',
           '(\.unwrap\(\)|panic!\(|std::thread::sleep)',
           15.0,
           0,
           1,
           'Prefer Result propagation (?) and tokio::time::sleep in async daemon paths.'
    FROM DUAL
    UNION ALL
    SELECT 'pol-crypto-007',
           'POL-CRYPTO-007',
           'Require Non-Empty Ed25519 Signature & BLAKE3 Merkle Root',
           'CRYPTO_PROVENANCE',
           'CRITICAL',
           'LENGTH(ed25519_sig) >= 128 AND LENGTH(merkle_root) = 64',
           NULL,
           50.0,
           1,
           1,
           'Sign the patch provenance envelope via ProvenanceMerkleLedger before submitting to Oracle Ledger.'
    FROM DUAL
) src
ON (dst.policy_code = src.policy_code)
WHEN MATCHED THEN
    UPDATE SET
        dst.policy_name      = src.policy_name,
        dst.category         = src.category,
        dst.severity         = src.severity,
        dst.rule_expression  = src.rule_expression,
        dst.pattern_regex    = src.pattern_regex,
        dst.max_risk_penalty = src.max_risk_penalty,
        dst.blocking_flag    = src.blocking_flag,
        dst.enabled_flag     = src.enabled_flag,
        dst.remediation_hint = src.remediation_hint
WHEN NOT MATCHED THEN
    INSERT (
        policy_id, policy_code, policy_name, category, severity,
        rule_expression, pattern_regex, max_risk_penalty, blocking_flag,
        enabled_flag, remediation_hint
    ) VALUES (
        src.policy_id, src.policy_code, src.policy_name, src.category, src.severity,
        src.rule_expression, src.pattern_regex, src.max_risk_penalty, src.blocking_flag,
        src.enabled_flag, src.remediation_hint
    );

-- -----------------------------------------------------------------------------
-- 6. Analytical Views for Oracle APEX Dashboards & JET Charts
-- -----------------------------------------------------------------------------
CREATE OR REPLACE VIEW V_HGB_LATENCY_PERCENTILES AS
SELECT
    tenant_id,
    TRUNC(CAST(created_at AS DATE), 'MI') AS bucket_minute,
    COUNT(*)                              AS sample_count,
    ROUND(AVG(db_latency_ms), 3)          AS avg_db_latency_ms,
    ROUND(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY db_latency_ms), 3) AS p95_db_latency_ms,
    ROUND(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY db_latency_ms), 3) AS p99_db_latency_ms,
    ROUND(AVG(cpu_temp_c), 2)             AS avg_cpu_temp_c,
    ROUND(MAX(p99_exec_us), 2)            AS max_p99_exec_us
FROM HGB_TELEMETRY_EVENTS
GROUP BY tenant_id, TRUNC(CAST(created_at AS DATE), 'MI');

CREATE OR REPLACE VIEW V_HGB_COMPLIANCE_SUMMARY AS
SELECT
    tenant_id,
    policy_verdict,
    COUNT(*)                             AS total_patches,
    ROUND(AVG(compliance_score), 2)      AS avg_compliance_score,
    MIN(compliance_score)                AS min_compliance_score,
    MAX(created_at)                      AS latest_event_at
FROM HGB_PATCH_AUDIT_LEDGER
GROUP BY tenant_id, policy_verdict;

COMMIT;
