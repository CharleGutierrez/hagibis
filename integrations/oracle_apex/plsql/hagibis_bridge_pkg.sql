-- =============================================================================
-- Hagibis Enterprise Autonomous Bridge - Oracle Database 23ai PL/SQL Package
-- File: integrations/oracle_apex/plsql/hagibis_bridge_pkg.sql
-- Package: hagibis_bridge_pkg
-- Target: Oracle Database 23ai (23.4+ / Autonomous Database Serverless or Dedicated)
-- Description:
--   Production PL/SQL integration layer connecting Oracle APEX & ORDS with the
--   Hagibis Sovereign Control Plane (/api/v1/oracle-bridge):
--     1. trigger_hagibis_job: Authenticated REST invocation via
--        APEX_WEB_SERVICE.make_rest_request with configurable endpoint table lookup,
--        Oracle Wallet TLS support, strict X-Hagibis-Auth credential verification
--        (never falling back to dummy tokens), HMAC-SHA256 signing, and autonomous
--        audit logging into HGB_ORDS_DISPATCH_LOG.
--     2. sync_vector_embeddings: Native Oracle 23ai VECTOR SQL executing cosine
--        nearest-neighbor deduplication (VECTOR_DISTANCE(..., COSINE)), atomic
--        MERGE INTO HGB_AST_VECTOR_EMBEDDINGS, LanceDB watermark advancement,
--        and deterministic status ('SYNCED_NEW' / 'SYNCED_UPDATED').
-- =============================================================================

SET DEFINE OFF;
WHENEVER SQLERROR CONTINUE;

-- -----------------------------------------------------------------------------
-- Supporting Enterprise Bridge Tables (Idempotent Oracle 23ai DDL)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_BRIDGE_CONFIG (
    config_key           VARCHAR2(64)                  PRIMARY KEY,
    endpoint_url         VARCHAR2(1024)                NOT NULL,
    wallet_path          VARCHAR2(512),
    wallet_pwd_alias     VARCHAR2(128),
    credential_static_id VARCHAR2(128),
    auth_token           VARCHAR2(512),
    hmac_secret          VARCHAR2(512),
    timeout_secs         NUMBER(5)                     DEFAULT 15 NOT NULL,
    active_flag          NUMBER(1)                     DEFAULT 1 NOT NULL,
    updated_at           TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_CFG_ACTIVE CHECK (active_flag IN (0, 1))
);

MERGE INTO HGB_BRIDGE_CONFIG dst
USING (SELECT 'ORACLE_BRIDGE_DEFAULT' AS config_key FROM DUAL) src
ON (dst.config_key = src.config_key)
WHEN NOT MATCHED THEN
    INSERT (
        config_key,
        endpoint_url,
        wallet_path,
        credential_static_id,
        auth_token,
        hmac_secret,
        timeout_secs,
        active_flag
    ) VALUES (
        'ORACLE_BRIDGE_DEFAULT',
        'https://hagibis.internal.mesh/api/v1/oracle-bridge',
        'file:/etc/oracle/wallets/hagibis',
        'HAGIBIS_BRIDGE_CRED',
        NULL,
        NULL,
        15,
        1
    );

CREATE TABLE IF NOT EXISTS HGB_ORDS_DISPATCH_LOG (
    dispatch_id      VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    job_type         VARCHAR2(64)                  NOT NULL,
    endpoint_url     VARCHAR2(1024)                NOT NULL,
    request_payload  CLOB                          NOT NULL,
    response_payload CLOB,
    http_status_code NUMBER(5)                     NOT NULL,
    auth_mode        VARCHAR2(64)                  NOT NULL,
    hmac_signature   VARCHAR2(160),
    error_message    VARCHAR2(2000),
    dispatched_at    TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS IDX_HGB_DISPATCH_JOB_TS
    ON HGB_ORDS_DISPATCH_LOG (job_type, dispatched_at DESC);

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

CREATE VECTOR INDEX IDX_HGB_AST_EMB_HNSW ON HGB_AST_VECTOR_EMBEDDINGS (embedding)
    ORGANIZATION INMEMORY NEIGHBOR GRAPH
    DISTANCE COSINE
    WITH TARGET ACCURACY 95;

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

CREATE INDEX IF NOT EXISTS IDX_HGB_TEL_STREAM_CRATE_TS
    ON HGB_TELEMETRY_STREAM (crate_name, recorded_at DESC);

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

CREATE INDEX IF NOT EXISTS IDX_HGB_CB_CRATE_TS
    ON HGB_CIRCUIT_BREAKER_EVENTS (crate_name, recorded_at DESC);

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

CREATE INDEX IF NOT EXISTS IDX_HGB_AUTO_AUDIT_CRATE_TS
    ON HGB_AUTOPOIETIC_AUDIT_LEDGER (crate_name, recorded_at DESC);

-- -----------------------------------------------------------------------------
-- PL/SQL Package Specification: hagibis_bridge_pkg
-- -----------------------------------------------------------------------------
CREATE OR REPLACE PACKAGE hagibis_bridge_pkg AS
    EX_MISSING_BRIDGE_CREDENTIAL EXCEPTION;
    PRAGMA EXCEPTION_INIT(EX_MISSING_BRIDGE_CREDENTIAL, -20920);

    EX_INVALID_BRIDGE_JOB EXCEPTION;
    PRAGMA EXCEPTION_INIT(EX_INVALID_BRIDGE_JOB, -20921);

    PROCEDURE trigger_hagibis_job(
        p_job_type    IN  VARCHAR2,
        p_payload     IN  CLOB,
        p_response    OUT CLOB,
        p_status_code OUT NUMBER
    );

    FUNCTION sync_vector_embeddings(
        p_chunk_id  IN VARCHAR2,
        p_embedding IN VECTOR
    ) RETURN VARCHAR2;

    FUNCTION sync_vector_embeddings_ctx(
        p_chunk_id          IN VARCHAR2,
        p_embedding_json    IN CLOB,
        p_crate_name        IN VARCHAR2 DEFAULT 'hagibis',
        p_file_path         IN VARCHAR2 DEFAULT 'src/lib.rs',
        p_error_signature   IN VARCHAR2 DEFAULT NULL,
        p_patch_diff        IN CLOB     DEFAULT NULL,
        p_lancedb_watermark IN VARCHAR2 DEFAULT NULL
    ) RETURN VARCHAR2;
END hagibis_bridge_pkg;
/

-- -----------------------------------------------------------------------------
-- PL/SQL Package Body: hagibis_bridge_pkg
-- -----------------------------------------------------------------------------
CREATE OR REPLACE PACKAGE BODY hagibis_bridge_pkg AS

    PROCEDURE log_dispatch_audit(
        p_job_type         IN VARCHAR2,
        p_endpoint_url     IN VARCHAR2,
        p_request_payload  IN CLOB,
        p_response_payload IN CLOB,
        p_http_status_code IN NUMBER,
        p_auth_mode        IN VARCHAR2,
        p_hmac_signature   IN VARCHAR2,
        p_error_message    IN VARCHAR2
    ) IS
        PRAGMA AUTONOMOUS_TRANSACTION;
    BEGIN
        INSERT INTO HGB_ORDS_DISPATCH_LOG (
            job_type,
            endpoint_url,
            request_payload,
            response_payload,
            http_status_code,
            auth_mode,
            hmac_signature,
            error_message
        ) VALUES (
            NVL(p_job_type, 'UNKNOWN'),
            NVL(p_endpoint_url, 'UNCONFIGURED'),
            NVL(p_request_payload, TO_CLOB('{}')),
            p_response_payload,
            NVL(p_http_status_code, 500),
            NVL(p_auth_mode, 'NONE'),
            p_hmac_signature,
            SUBSTR(p_error_message, 1, 2000)
        );
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END log_dispatch_audit;

    FUNCTION compute_hmac_sha256_hex(
        p_payload IN CLOB,
        p_secret  IN VARCHAR2
    ) RETURN VARCHAR2 IS
        l_raw_src RAW(32767);
        l_raw_key RAW(2000);
        l_mac_raw RAW(64);
    BEGIN
        IF p_secret IS NULL OR LENGTH(TRIM(p_secret)) = 0 THEN
            RETURN NULL;
        END IF;
        l_raw_src := UTL_RAW.CAST_TO_RAW(DBMS_LOB.SUBSTR(p_payload, 32000, 1));
        l_raw_key := UTL_RAW.CAST_TO_RAW(p_secret);
        l_mac_raw := DBMS_CRYPTO.MAC(
            src => l_raw_src,
            typ => DBMS_CRYPTO.HMAC_SH256,
            key => l_raw_key
        );
        RETURN LOWER(RAWTOHEX(l_mac_raw));
    END compute_hmac_sha256_hex;

    PROCEDURE trigger_hagibis_job(
        p_job_type    IN  VARCHAR2,
        p_payload     IN  CLOB,
        p_response    OUT CLOB,
        p_status_code OUT NUMBER
    ) IS
        l_job_type        VARCHAR2(64);
        l_endpoint_url    VARCHAR2(1024);
        l_wallet_path     VARCHAR2(512);
        l_wallet_pwd_ref  VARCHAR2(128);
        l_cred_static_id  VARCHAR2(128);
        l_auth_token      VARCHAR2(512);
        l_hmac_secret     VARCHAR2(512);
        l_timeout_secs    NUMBER(5) := 15;
        l_auth_mode       VARCHAR2(64) := 'UNCONFIGURED';
        l_timestamp_utc   VARCHAR2(64);
        l_request_obj     JSON_OBJECT_T := JSON_OBJECT_T();
        l_payload_elem    JSON_ELEMENT_T;
        l_envelope_clob   CLOB;
        l_hmac_hex        VARCHAR2(160);
        l_hdr_idx         PLS_INTEGER := 1;
        l_err_msg         VARCHAR2(2000);
    BEGIN
        l_job_type := UPPER(TRIM(NVL(p_job_type, '')));
        IF l_job_type NOT IN ('HEAL', 'ROLLBACK', 'TELEMETRY', 'VECTOR_SYNC') THEN
            p_status_code := 400;
            p_response := JSON_OBJECT(
                'status'  VALUE 'error',
                'code'    VALUE 'INVALID_JOB_TYPE',
                'message' VALUE 'p_job_type must be HEAL, ROLLBACK, TELEMETRY, or VECTOR_SYNC'
            );
            log_dispatch_audit(
                l_job_type,
                'https://hagibis.internal.mesh/api/v1/oracle-bridge',
                NVL(p_payload, TO_CLOB('{}')),
                p_response,
                p_status_code,
                'VALIDATION_ERROR',
                NULL,
                'Unsupported job_type: ' || l_job_type
            );
            RETURN;
        END IF;

        IF p_payload IS NULL OR DBMS_LOB.GETLENGTH(p_payload) = 0 THEN
            p_status_code := 400;
            p_response := JSON_OBJECT(
                'status'  VALUE 'error',
                'code'    VALUE 'EMPTY_PAYLOAD',
                'message' VALUE 'p_payload JSON CLOB must not be empty'
            );
            log_dispatch_audit(
                l_job_type,
                'https://hagibis.internal.mesh/api/v1/oracle-bridge',
                TO_CLOB('{}'),
                p_response,
                p_status_code,
                'VALIDATION_ERROR',
                NULL,
                'Empty p_payload rejected'
            );
            RETURN;
        END IF;

        -- Lookup configurable endpoint, Oracle Wallet, and credential metadata
        BEGIN
            SELECT
                endpoint_url,
                wallet_path,
                wallet_pwd_alias,
                credential_static_id,
                auth_token,
                hmac_secret,
                timeout_secs
            INTO
                l_endpoint_url,
                l_wallet_path,
                l_wallet_pwd_ref,
                l_cred_static_id,
                l_auth_token,
                l_hmac_secret,
                l_timeout_secs
            FROM HGB_BRIDGE_CONFIG
            WHERE config_key = 'ORACLE_BRIDGE_DEFAULT'
              AND active_flag = 1;
        EXCEPTION
            WHEN NO_DATA_FOUND THEN
                l_endpoint_url   := 'https://hagibis.internal.mesh/api/v1/oracle-bridge';
                l_wallet_path    := NULL;
                l_cred_static_id := 'HAGIBIS_BRIDGE_CRED';
                l_auth_token     := NULL;
                l_hmac_secret    := NULL;
                l_timeout_secs   := 15;
        END;

        -- Enforce strict credential provisioning: NEVER inject hardcoded dummy tokens
        IF l_auth_token IS NOT NULL AND LENGTH(TRIM(l_auth_token)) > 0 THEN
            l_auth_mode := 'CONFIG_TOKEN_AND_HMAC';
        ELSIF l_cred_static_id IS NOT NULL AND LENGTH(TRIM(l_cred_static_id)) > 0 THEN
            l_auth_mode := 'APEX_CREDENTIAL:' || l_cred_static_id;
        ELSE
            p_status_code := 401;
            l_err_msg := 'Missing X-Hagibis-Auth credential: configure HGB_BRIDGE_CONFIG.auth_token or credential_static_id';
            p_response := JSON_OBJECT(
                'status'  VALUE 'error',
                'code'    VALUE 'MISSING_HAGIBIS_CREDENTIAL',
                'message' VALUE l_err_msg
            );
            log_dispatch_audit(
                l_job_type,
                l_endpoint_url,
                p_payload,
                p_response,
                p_status_code,
                'MISSING_CREDENTIAL',
                NULL,
                l_err_msg
            );
            RAISE_APPLICATION_ERROR(-20920, l_err_msg);
        END IF;

        -- Build canonical JSON envelope for /api/v1/oracle-bridge
        l_payload_elem := JSON_ELEMENT_T.PARSE(p_payload);
        l_request_obj.PUT('job_type', l_job_type);
        l_request_obj.PUT('payload', l_payload_elem);
        l_request_obj.PUT('operator_id', NVL(SYS_CONTEXT('APEX$SESSION', 'APP_USER'), USER));
        l_envelope_clob := l_request_obj.TO_CLOB();

        l_timestamp_utc := TO_CHAR(SYS_EXTRACT_UTC(SYSTIMESTAMP), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"');
        l_hmac_hex      := compute_hmac_sha256_hex(l_envelope_clob, l_hmac_secret);

        -- Configure REST headers (Content-Type, X-Hagibis-Auth, HMAC, Timestamp)
        APEX_WEB_SERVICE.G_REQUEST_HEADERS.DELETE();
        l_hdr_idx := 1;
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'Content-Type';
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := 'application/json';
        l_hdr_idx := l_hdr_idx + 1;

        APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'Accept';
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := 'application/json';
        l_hdr_idx := l_hdr_idx + 1;

        APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'X-Hagibis-Timestamp';
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := l_timestamp_utc;
        l_hdr_idx := l_hdr_idx + 1;

        IF l_auth_token IS NOT NULL AND LENGTH(TRIM(l_auth_token)) > 0 THEN
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'X-Hagibis-Auth';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := l_auth_token;
            l_hdr_idx := l_hdr_idx + 1;
        END IF;

        IF l_hmac_hex IS NOT NULL THEN
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'X-Hagibis-Signature-256';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := 'sha256=' || l_hmac_hex;
        END IF;

        BEGIN
            IF l_auth_token IS NULL AND l_cred_static_id IS NOT NULL THEN
                p_response := APEX_WEB_SERVICE.make_rest_request(
                    p_url                  => l_endpoint_url,
                    p_http_method          => 'POST',
                    p_body                 => l_envelope_clob,
                    p_credential_static_id => l_cred_static_id,
                    p_wallet_path          => l_wallet_path,
                    p_wallet_pwd           => l_wallet_pwd_ref,
                    p_transfer_timeout     => l_timeout_secs
                );
            ELSIF l_wallet_path IS NOT NULL AND LENGTH(TRIM(l_wallet_path)) > 0 THEN
                p_response := APEX_WEB_SERVICE.make_rest_request(
                    p_url              => l_endpoint_url,
                    p_http_method      => 'POST',
                    p_body             => l_envelope_clob,
                    p_wallet_path      => l_wallet_path,
                    p_wallet_pwd       => l_wallet_pwd_ref,
                    p_transfer_timeout => l_timeout_secs
                );
            ELSE
                p_response := APEX_WEB_SERVICE.make_rest_request(
                    p_url              => l_endpoint_url,
                    p_http_method      => 'POST',
                    p_body             => l_envelope_clob,
                    p_transfer_timeout => l_timeout_secs
                );
            END IF;

            p_status_code := NVL(APEX_WEB_SERVICE.G_STATUS_CODE, 200);
            l_err_msg := CASE
                WHEN p_status_code >= 400 THEN 'Remote oracle-bridge returned HTTP ' || TO_CHAR(p_status_code)
                ELSE NULL
            END;
        EXCEPTION
            WHEN OTHERS THEN
                p_status_code := 502;
                l_err_msg     := SQLERRM;
                p_response    := JSON_OBJECT(
                    'status'       VALUE 'error',
                    'code'         VALUE 'ORDS_REST_DISPATCH_FAILED',
                    'endpoint_url' VALUE l_endpoint_url,
                    'message'      VALUE l_err_msg
                );
        END;

        log_dispatch_audit(
            l_job_type,
            l_endpoint_url,
            l_envelope_clob,
            p_response,
            p_status_code,
            l_auth_mode,
            l_hmac_hex,
            l_err_msg
        );
    END trigger_hagibis_job;

    FUNCTION sync_vector_embeddings_internal(
        p_chunk_id          IN VARCHAR2,
        p_embedding         IN VECTOR,
        p_crate_name        IN VARCHAR2,
        p_file_path         IN VARCHAR2,
        p_error_signature   IN VARCHAR2,
        p_patch_diff        IN CLOB,
        p_lancedb_watermark IN VARCHAR2
    ) RETURN VARCHAR2 IS
        l_existing_cnt      NUMBER := 0;
        l_nearest_id        VARCHAR2(256);
        l_nearest_dist      NUMBER;
        l_watermark         VARCHAR2(128);
        l_sync_status       VARCHAR2(32);
    BEGIN
        IF p_chunk_id IS NULL OR LENGTH(TRIM(p_chunk_id)) = 0 THEN
            RAISE_APPLICATION_ERROR(-20922, 'p_chunk_id must not be null or empty');
        END IF;

        l_watermark := NVL(
            p_lancedb_watermark,
            'lancedb-wm-' || TO_CHAR(SYS_EXTRACT_UTC(SYSTIMESTAMP), 'YYYYMMDDHH24MISSFF3')
        );

        -- Check whether chunk_id already exists
        SELECT COUNT(*)
        INTO l_existing_cnt
        FROM HGB_AST_VECTOR_EMBEDDINGS
        WHERE chunk_id = p_chunk_id;

        -- Nearest-neighbor cosine deduplication check using native Oracle 23ai VECTOR_DISTANCE
        BEGIN
            SELECT chunk_id, cosine_dist
            INTO l_nearest_id, l_nearest_dist
            FROM (
                SELECT
                    e.chunk_id,
                    ROUND(VECTOR_DISTANCE(e.embedding, p_embedding, COSINE), 6) AS cosine_dist
                FROM HGB_AST_VECTOR_EMBEDDINGS e
                WHERE e.chunk_id != p_chunk_id
                ORDER BY VECTOR_DISTANCE(e.embedding, p_embedding, COSINE) ASC
                FETCH FIRST 1 ROWS ONLY
            );
        EXCEPTION
            WHEN NO_DATA_FOUND THEN
                l_nearest_id   := NULL;
                l_nearest_dist := NULL;
        END;

        -- Merge embedding & nearest-neighbor deduplication metadata into HGB_AST_VECTOR_EMBEDDINGS
        MERGE INTO HGB_AST_VECTOR_EMBEDDINGS dst
        USING (
            SELECT
                p_chunk_id                         AS chunk_id,
                NVL(p_crate_name, 'hagibis')       AS crate_name,
                NVL(p_file_path, 'src/lib.rs')     AS file_path,
                p_error_signature                  AS error_signature,
                p_patch_diff                       AS patch_diff,
                p_embedding                        AS embedding,
                l_watermark                        AS lancedb_watermark,
                l_nearest_id                       AS nearest_neighbor_id,
                l_nearest_dist                     AS nearest_cosine_dist
            FROM DUAL
        ) src
        ON (dst.chunk_id = src.chunk_id)
        WHEN MATCHED THEN
            UPDATE SET
                dst.crate_name          = NVL(src.crate_name, dst.crate_name),
                dst.file_path           = NVL(src.file_path, dst.file_path),
                dst.error_signature     = NVL(src.error_signature, dst.error_signature),
                dst.patch_diff          = NVL(src.patch_diff, dst.patch_diff),
                dst.embedding           = src.embedding,
                dst.lancedb_watermark   = src.lancedb_watermark,
                dst.nearest_neighbor_id = src.nearest_neighbor_id,
                dst.nearest_cosine_dist = src.nearest_cosine_dist,
                dst.sync_count          = dst.sync_count + 1,
                dst.updated_at          = SYSTIMESTAMP
        WHEN NOT MATCHED THEN
            INSERT (
                chunk_id,
                crate_name,
                file_path,
                error_signature,
                patch_diff,
                embedding,
                lancedb_watermark,
                nearest_neighbor_id,
                nearest_cosine_dist,
                sync_count
            ) VALUES (
                src.chunk_id,
                src.crate_name,
                src.file_path,
                src.error_signature,
                src.patch_diff,
                src.embedding,
                src.lancedb_watermark,
                src.nearest_neighbor_id,
                src.nearest_cosine_dist,
                1
            );

        -- Advance LanceDB synchronization watermark
        MERGE INTO HGB_VECTOR_SYNC_WATERMARK wm
        USING (SELECT 'LANCEDB' AS source_engine FROM DUAL) src
        ON (wm.source_engine = src.source_engine)
        WHEN MATCHED THEN
            UPDATE SET
                wm.last_chunk_id      = p_chunk_id,
                wm.last_watermark     = l_watermark,
                wm.total_synced_count = wm.total_synced_count + 1,
                wm.updated_at         = SYSTIMESTAMP
        WHEN NOT MATCHED THEN
            INSERT (source_engine, last_chunk_id, last_watermark, total_synced_count)
            VALUES ('LANCEDB', p_chunk_id, l_watermark, 1);

        IF l_existing_cnt > 0 OR (l_nearest_dist IS NOT NULL AND l_nearest_dist <= 0.000100) THEN
            l_sync_status := 'SYNCED_UPDATED';
        ELSE
            l_sync_status := 'SYNCED_NEW';
        END IF;

        RETURN l_sync_status;
    END sync_vector_embeddings_internal;

    FUNCTION sync_vector_embeddings(
        p_chunk_id  IN VARCHAR2,
        p_embedding IN VECTOR
    ) RETURN VARCHAR2 IS
    BEGIN
        RETURN sync_vector_embeddings_internal(
            p_chunk_id          => p_chunk_id,
            p_embedding         => p_embedding,
            p_crate_name        => 'hagibis',
            p_file_path         => 'src/lib.rs',
            p_error_signature   => NULL,
            p_patch_diff        => NULL,
            p_lancedb_watermark => NULL
        );
    END sync_vector_embeddings;

    FUNCTION sync_vector_embeddings_ctx(
        p_chunk_id          IN VARCHAR2,
        p_embedding_json    IN CLOB,
        p_crate_name        IN VARCHAR2 DEFAULT 'hagibis',
        p_file_path         IN VARCHAR2 DEFAULT 'src/lib.rs',
        p_error_signature   IN VARCHAR2 DEFAULT NULL,
        p_patch_diff        IN CLOB     DEFAULT NULL,
        p_lancedb_watermark IN VARCHAR2 DEFAULT NULL
    ) RETURN VARCHAR2 IS
        l_vec VECTOR(128, FLOAT32);
    BEGIN
        l_vec := TO_VECTOR(p_embedding_json, 128, FLOAT32);
        RETURN sync_vector_embeddings_internal(
            p_chunk_id          => p_chunk_id,
            p_embedding         => l_vec,
            p_crate_name        => p_crate_name,
            p_file_path         => p_file_path,
            p_error_signature   => p_error_signature,
            p_patch_diff        => p_patch_diff,
            p_lancedb_watermark => p_lancedb_watermark
        );
    END sync_vector_embeddings_ctx;

END hagibis_bridge_pkg;
/

SHOW ERRORS PACKAGE hagibis_bridge_pkg;
SHOW ERRORS PACKAGE BODY hagibis_bridge_pkg;
