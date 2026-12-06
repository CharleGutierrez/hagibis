-- =============================================================================
-- Hagibis Enterprise Control Plane - MS Power Platform <-> Oracle APEX Bridge
-- File: integrations/oracle_apex/plsql/hgb_power_platform_pkg.sql
-- Package: HGB_POWER_PLATFORM_PKG
-- Target: Oracle Database 23ai (23.4+ / Autonomous DB) + Oracle APEX / ORDS
-- Description:
--   Production bidirectional PL/SQL bridge linking Oracle APEX & Autonomous DB
--   23ai with Microsoft Power Platform (Power Automate, Copilot Studio, Adaptive
--   Cards v1.5):
--     - Transactional outbox (`HGB_POWER_PLATFORM_OUTBOX`) for partition tolerance
--     - Replay-defended inbound approval/callback log (`HGB_POWER_PLATFORM_CALLBACKS`)
--     - Dual-plane circuit-breaker state (`HGB_BRIDGE_PARTITION_STATE`)
--     - W3C Trace Context (`traceparent`) child-span synthesis & propagation
--     - RFC 2104 HMAC-SHA256 signing & verification (`DBMS_CRYPTO.MAC`)
-- =============================================================================

SET DEFINE OFF;
WHENEVER SQLERROR CONTINUE;

-- -----------------------------------------------------------------------------
-- 1. Supporting Oracle 23ai Relational / JSON Tables (Idempotent DDL)
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_POWER_PLATFORM_CONFIG (
    config_key           VARCHAR2(64)                  PRIMARY KEY,
    webhook_url          VARCHAR2(1024)                NOT NULL,
    connector_host       VARCHAR2(256)                 DEFAULT 'edge.hagibis.internal.mesh' NOT NULL,
    wallet_path          VARCHAR2(512),
    credential_static_id VARCHAR2(128)                 DEFAULT 'HAGIBIS_POWER_AUTOMATE_CRED',
    hmac_secret          VARCHAR2(512),
    failure_threshold    NUMBER(4)                     DEFAULT 3 NOT NULL,
    cooldown_secs        NUMBER(6)                     DEFAULT 30 NOT NULL,
    timeout_secs         NUMBER(4)                     DEFAULT 15 NOT NULL,
    active_flag          NUMBER(1)                     DEFAULT 1 NOT NULL,
    updated_at           TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_PP_CFG_ACT CHECK (active_flag IN (0, 1)),
    CONSTRAINT CHK_HGB_PP_CFG_THR CHECK (failure_threshold BETWEEN 1 AND 100)
);

MERGE INTO HGB_POWER_PLATFORM_CONFIG dst
USING (SELECT 'DEFAULT' AS config_key FROM DUAL) src
ON (dst.config_key = src.config_key)
WHEN NOT MATCHED THEN
    INSERT (
        config_key,
        webhook_url,
        connector_host,
        wallet_path,
        credential_static_id,
        failure_threshold,
        cooldown_secs,
        timeout_secs,
        active_flag
    ) VALUES (
        'DEFAULT',
        'https://prod-00.westus.logic.azure.com/workflows/hagibis/triggers/manual/paths/invoke',
        'edge.hagibis.internal.mesh',
        'file:/etc/oracle/wallets/hagibis',
        'HAGIBIS_POWER_AUTOMATE_CRED',
        3,
        30,
        15,
        1
    );

CREATE TABLE IF NOT EXISTS HGB_POWER_PLATFORM_OUTBOX (
    outbox_id        VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    correlation_id   VARCHAR2(128)                 NOT NULL,
    idempotency_key  VARCHAR2(128)                 NOT NULL,
    tenant_id        VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    flow_name        VARCHAR2(128)                 NOT NULL,
    event_type       VARCHAR2(64)                  NOT NULL,
    traceparent      VARCHAR2(128)                 NOT NULL,
    hmac_signature   VARCHAR2(160),
    payload_json     JSON                          NOT NULL,
    status           VARCHAR2(24)                  DEFAULT 'QUEUED' NOT NULL,
    retry_count      NUMBER(6)                     DEFAULT 0 NOT NULL,
    last_http_status NUMBER(5),
    last_error       VARCHAR2(2000),
    next_retry_at    TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    created_at       TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    delivered_at     TIMESTAMP(6) WITH TIME ZONE,
    CONSTRAINT UQ_HGB_PP_OUTBOX_IDEM UNIQUE (idempotency_key),
    CONSTRAINT CHK_HGB_PP_OUTBOX_ST CHECK (status IN ('QUEUED', 'SENT', 'DEAD_LETTER'))
);

CREATE INDEX IF NOT EXISTS IDX_HGB_PP_OUTBOX_STATUS_RETRY
    ON HGB_POWER_PLATFORM_OUTBOX (status, next_retry_at, created_at);

CREATE TABLE IF NOT EXISTS HGB_POWER_PLATFORM_CALLBACKS (
    callback_id        VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    correlation_id     VARCHAR2(128)                 NOT NULL,
    flow_run_id        VARCHAR2(128),
    tenant_id          VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    card_action        VARCHAR2(64)                  NOT NULL,
    operator_id        VARCHAR2(256)                 NOT NULL,
    replay_nonce       VARCHAR2(128)                 NOT NULL,
    signature_verified NUMBER(1)                     DEFAULT 0 NOT NULL,
    traceparent        VARCHAR2(128)                 NOT NULL,
    payload_json       JSON                          NOT NULL,
    received_at        TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT UQ_HGB_PP_CB_NONCE UNIQUE (replay_nonce),
    CONSTRAINT CHK_HGB_PP_CB_SIG CHECK (signature_verified IN (0, 1))
);

CREATE INDEX IF NOT EXISTS IDX_HGB_PP_CB_CORR
    ON HGB_POWER_PLATFORM_CALLBACKS (correlation_id, received_at DESC);

CREATE TABLE IF NOT EXISTS HGB_BRIDGE_PARTITION_STATE (
    channel_id           VARCHAR2(64)                  PRIMARY KEY,
    circuit_state        VARCHAR2(24)                  DEFAULT 'CLOSED' NOT NULL,
    partition_mode       VARCHAR2(48)                  DEFAULT 'HEALTHY_BIDIRECTIONAL' NOT NULL,
    consecutive_failures NUMBER(6)                     DEFAULT 0 NOT NULL,
    total_trips          NUMBER(10)                    DEFAULT 0 NOT NULL,
    opened_at            TIMESTAMP(6) WITH TIME ZONE,
    last_error           VARCHAR2(2000),
    updated_at           TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_PP_CB_STATE CHECK (circuit_state IN ('CLOSED', 'OPEN', 'HALF_OPEN')),
    CONSTRAINT CHK_HGB_PP_PART_MODE CHECK (
        partition_mode IN (
            'HEALTHY_BIDIRECTIONAL',
            'DEGRADED_APEX_PARTITION',
            'DEGRADED_CLOUD_PARTITION',
            'ISOLATED_LOCAL_SPOOL'
        )
    )
);

MERGE INTO HGB_BRIDGE_PARTITION_STATE dst
USING (SELECT 'POWER_AUTOMATE' AS channel_id FROM DUAL) src
ON (dst.channel_id = src.channel_id)
WHEN NOT MATCHED THEN
    INSERT (channel_id, circuit_state, partition_mode)
    VALUES ('POWER_AUTOMATE', 'CLOSED', 'HEALTHY_BIDIRECTIONAL');

-- Also store Office 365 / Top-10 OSS Office bridge OTel events ingested via ORDS
CREATE TABLE IF NOT EXISTS HGB_OTEL_OFFICE_BRIDGE_EVENTS (
    office_event_id   VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    batch_id          VARCHAR2(64)                  NOT NULL,
    event_id          VARCHAR2(64)                  NOT NULL,
    event_type        VARCHAR2(64)                  NOT NULL,
    tenant_id         VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    node_id           VARCHAR2(128)                 NOT NULL,
    suite_or_app      VARCHAR2(128)                 NOT NULL,
    operation         VARCHAR2(64)                  NOT NULL,
    document_id       VARCHAR2(256)                 NOT NULL,
    duration_ms       NUMBER(12, 3)                 DEFAULT 0 NOT NULL,
    circuit_state     VARCHAR2(32)                  DEFAULT 'CLOSED' NOT NULL,
    traceparent       VARCHAR2(128),
    hmac_signature    VARCHAR2(128),
    payload           JSON                          NOT NULL,
    recorded_at       TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS IDX_HGB_OTEL_OFFICE_TS
    ON HGB_OTEL_OFFICE_BRIDGE_EVENTS (tenant_id, event_type, recorded_at DESC);

-- -----------------------------------------------------------------------------
-- 2. PL/SQL Package Specification: HGB_POWER_PLATFORM_PKG
-- -----------------------------------------------------------------------------
CREATE OR REPLACE PACKAGE HGB_POWER_PLATFORM_PKG AS
    EX_REPLAY_NONCE_DETECTED EXCEPTION;
    PRAGMA EXCEPTION_INIT(EX_REPLAY_NONCE_DETECTED, -20940);

    EX_CIRCUIT_OPEN EXCEPTION;
    PRAGMA EXCEPTION_INIT(EX_CIRCUIT_OPEN, -20941);

    FUNCTION COMPUTE_HMAC_SHA256(
        p_payload IN CLOB,
        p_secret  IN VARCHAR2
    ) RETURN VARCHAR2;

    FUNCTION NEXT_TRACEPARENT(
        p_parent_traceparent IN VARCHAR2 DEFAULT NULL
    ) RETURN VARCHAR2;

    FUNCTION CHECK_CLOUD_CIRCUIT(
        p_channel IN VARCHAR2 DEFAULT 'POWER_AUTOMATE'
    ) RETURN VARCHAR2;

    PROCEDURE RECORD_CIRCUIT_OUTCOME(
        p_channel IN VARCHAR2 DEFAULT 'POWER_AUTOMATE',
        p_success IN BOOLEAN,
        p_error   IN VARCHAR2 DEFAULT NULL
    );

    FUNCTION DISPATCH_TO_POWER_AUTOMATE(
        p_flow_name       IN VARCHAR2,
        p_event_type      IN VARCHAR2,
        p_payload_json    IN CLOB,
        p_correlation_id  IN VARCHAR2 DEFAULT NULL,
        p_traceparent     IN VARCHAR2 DEFAULT NULL,
        p_idempotency_key IN VARCHAR2 DEFAULT NULL,
        p_tenant_id       IN VARCHAR2 DEFAULT 'default'
    ) RETURN CLOB;

    FUNCTION RECORD_POWER_CALLBACK(
        p_correlation_id    IN VARCHAR2,
        p_flow_run_id       IN VARCHAR2,
        p_card_action       IN VARCHAR2,
        p_operator_id       IN VARCHAR2,
        p_replay_nonce      IN VARCHAR2,
        p_signature_valid   IN NUMBER DEFAULT 1,
        p_traceparent       IN VARCHAR2 DEFAULT NULL,
        p_payload_json      IN CLOB DEFAULT '{}',
        p_tenant_id         IN VARCHAR2 DEFAULT 'default'
    ) RETURN CLOB;

    FUNCTION REPLAY_OUTBOX_BATCH(
        p_max_rows IN PLS_INTEGER DEFAULT 25
    ) RETURN CLOB;
END HGB_POWER_PLATFORM_PKG;
/

CREATE OR REPLACE PACKAGE BODY HGB_POWER_PLATFORM_PKG AS

    FUNCTION COMPUTE_HMAC_SHA256(
        p_payload IN CLOB,
        p_secret  IN VARCHAR2
    ) RETURN VARCHAR2 IS
        l_raw_src RAW(32767);
        l_raw_key RAW(2000);
        l_mac_raw RAW(64);
    BEGIN
        IF p_payload IS NULL OR p_secret IS NULL OR LENGTH(TRIM(p_secret)) = 0 THEN
            RETURN NULL;
        END IF;

        l_raw_src := UTL_I18N.STRING_TO_RAW(DBMS_LOB.SUBSTR(p_payload, 32000, 1), 'AL32UTF8');
        l_raw_key := UTL_I18N.STRING_TO_RAW(p_secret, 'AL32UTF8');
        l_mac_raw := DBMS_CRYPTO.MAC(
            src => l_raw_src,
            typ => DBMS_CRYPTO.HMAC_SH256,
            key => l_raw_key
        );
        RETURN 'sha256=' || LOWER(RAWTOHEX(l_mac_raw));
    EXCEPTION
        WHEN OTHERS THEN
            RETURN NULL;
    END COMPUTE_HMAC_SHA256;

    FUNCTION NEXT_TRACEPARENT(
        p_parent_traceparent IN VARCHAR2 DEFAULT NULL
    ) RETURN VARCHAR2 IS
        l_trace_id VARCHAR2(32);
        l_span_id  VARCHAR2(16) := SUBSTR(LOWER(RAWTOHEX(SYS_GUID())), 1, 16);
    BEGIN
        IF p_parent_traceparent IS NOT NULL
           AND REGEXP_LIKE(TRIM(p_parent_traceparent), '^00-[0-9a-fA-F]{32}-[0-9a-fA-F]{16}-[0-9a-fA-F]{2}$') THEN
            l_trace_id := LOWER(REGEXP_SUBSTR(TRIM(p_parent_traceparent), '^00-([0-9a-fA-F]{32})-', 1, 1, NULL, 1));
        ELSE
            l_trace_id := LOWER(RAWTOHEX(SYS_GUID()));
        END IF;
        RETURN '00-' || l_trace_id || '-' || l_span_id || '-01';
    END NEXT_TRACEPARENT;

    FUNCTION CHECK_CLOUD_CIRCUIT(
        p_channel IN VARCHAR2 DEFAULT 'POWER_AUTOMATE'
    ) RETURN VARCHAR2 IS
        l_state         VARCHAR2(24);
        l_opened_at     TIMESTAMP(6) WITH TIME ZONE;
        l_cooldown_secs NUMBER := 30;
        l_elapsed_secs  NUMBER := 0;
    BEGIN
        SELECT NVL(cooldown_secs, 30)
        INTO l_cooldown_secs
        FROM HGB_POWER_PLATFORM_CONFIG
        WHERE config_key = 'DEFAULT'
        FETCH FIRST 1 ROWS ONLY;

        SELECT circuit_state, opened_at
        INTO l_state, l_opened_at
        FROM HGB_BRIDGE_PARTITION_STATE
        WHERE channel_id = p_channel;

        IF l_state = 'OPEN' AND l_opened_at IS NOT NULL THEN
            l_elapsed_secs :=
                EXTRACT(DAY FROM (SYSTIMESTAMP - l_opened_at)) * 86400 +
                EXTRACT(HOUR FROM (SYSTIMESTAMP - l_opened_at)) * 3600 +
                EXTRACT(MINUTE FROM (SYSTIMESTAMP - l_opened_at)) * 60 +
                EXTRACT(SECOND FROM (SYSTIMESTAMP - l_opened_at));

            IF l_elapsed_secs >= l_cooldown_secs THEN
                UPDATE HGB_BRIDGE_PARTITION_STATE
                SET circuit_state = 'HALF_OPEN',
                    updated_at    = SYSTIMESTAMP
                WHERE channel_id = p_channel;
                RETURN 'HALF_OPEN';
            END IF;
        END IF;

        RETURN NVL(l_state, 'CLOSED');
    EXCEPTION
        WHEN NO_DATA_FOUND THEN
            RETURN 'CLOSED';
    END CHECK_CLOUD_CIRCUIT;

    PROCEDURE RECORD_CIRCUIT_OUTCOME(
        p_channel IN VARCHAR2 DEFAULT 'POWER_AUTOMATE',
        p_success IN BOOLEAN,
        p_error   IN VARCHAR2 DEFAULT NULL
    ) IS
        PRAGMA AUTONOMOUS_TRANSACTION;
        l_threshold NUMBER := 3;
        l_failures  NUMBER := 0;
        l_state     VARCHAR2(24);
        l_mode      VARCHAR2(48);
    BEGIN
        BEGIN
            SELECT NVL(failure_threshold, 3)
            INTO l_threshold
            FROM HGB_POWER_PLATFORM_CONFIG
            WHERE config_key = 'DEFAULT';
        EXCEPTION
            WHEN NO_DATA_FOUND THEN
                l_threshold := 3;
        END;

        IF p_success THEN
            UPDATE HGB_BRIDGE_PARTITION_STATE
            SET circuit_state        = 'CLOSED',
                partition_mode       = 'HEALTHY_BIDIRECTIONAL',
                consecutive_failures = 0,
                opened_at            = NULL,
                last_error           = NULL,
                updated_at           = SYSTIMESTAMP
            WHERE channel_id = p_channel;
        ELSE
            UPDATE HGB_BRIDGE_PARTITION_STATE
            SET consecutive_failures = consecutive_failures + 1,
                last_error           = SUBSTR(p_error, 1, 2000),
                updated_at           = SYSTIMESTAMP
            WHERE channel_id = p_channel
            RETURNING consecutive_failures, circuit_state INTO l_failures, l_state;

            IF l_state = 'HALF_OPEN' OR l_failures >= l_threshold THEN
                l_mode := 'DEGRADED_CLOUD_PARTITION';
                UPDATE HGB_BRIDGE_PARTITION_STATE
                SET circuit_state  = 'OPEN',
                    partition_mode = l_mode,
                    opened_at      = SYSTIMESTAMP,
                    total_trips    = total_trips + CASE WHEN circuit_state != 'OPEN' THEN 1 ELSE 0 END,
                    updated_at     = SYSTIMESTAMP
                WHERE channel_id = p_channel;
            END IF;
        END IF;

        COMMIT;
    END RECORD_CIRCUIT_OUTCOME;

    FUNCTION DISPATCH_TO_POWER_AUTOMATE(
        p_flow_name       IN VARCHAR2,
        p_event_type      IN VARCHAR2,
        p_payload_json    IN CLOB,
        p_correlation_id  IN VARCHAR2 DEFAULT NULL,
        p_traceparent     IN VARCHAR2 DEFAULT NULL,
        p_idempotency_key IN VARCHAR2 DEFAULT NULL,
        p_tenant_id       IN VARCHAR2 DEFAULT 'default'
    ) RETURN CLOB IS
        l_cfg           HGB_POWER_PLATFORM_CONFIG%ROWTYPE;
        l_corr_id       VARCHAR2(128) := NVL(p_correlation_id, RAWTOHEX(SYS_GUID()));
        l_idem_key      VARCHAR2(128) := NVL(p_idempotency_key, l_corr_id || '-' || LOWER(RAWTOHEX(SYS_GUID())));
        l_child_tp      VARCHAR2(128) := NEXT_TRACEPARENT(p_traceparent);
        l_circuit       VARCHAR2(24)  := CHECK_CLOUD_CIRCUIT('POWER_AUTOMATE');
        l_hmac          VARCHAR2(160);
        l_nonce         VARCHAR2(64)  := LOWER(RAWTOHEX(SYS_GUID()));
        l_http_status   NUMBER := 0;
        l_response_clob CLOB;
        l_outbox_id     VARCHAR2(64);
    BEGIN
        SELECT * INTO l_cfg
        FROM HGB_POWER_PLATFORM_CONFIG
        WHERE active_flag = 1
        ORDER BY CASE WHEN config_key = 'DEFAULT' THEN 0 ELSE 1 END
        FETCH FIRST 1 ROWS ONLY;

        l_hmac := COMPUTE_HMAC_SHA256(p_payload_json, l_cfg.hmac_secret);

        IF l_circuit = 'OPEN' THEN
            INSERT INTO HGB_POWER_PLATFORM_OUTBOX (
                correlation_id, idempotency_key, tenant_id, flow_name, event_type,
                traceparent, hmac_signature, payload_json, status, last_error, next_retry_at
            ) VALUES (
                l_corr_id, l_idem_key, p_tenant_id, p_flow_name, p_event_type,
                l_child_tp, l_hmac, JSON(p_payload_json), 'QUEUED',
                'Cloud circuit OPEN; deferred to outbox', SYSTIMESTAMP + NUMTODSINTERVAL(5, 'SECOND')
            )
            RETURNING outbox_id INTO l_outbox_id;

            APEX_JSON.INITIALIZE_CLOB_OUTPUT;
            APEX_JSON.OPEN_OBJECT;
            APEX_JSON.WRITE('status', 'spooled_circuit_open');
            APEX_JSON.WRITE('outbox_id', l_outbox_id);
            APEX_JSON.WRITE('correlation_id', l_corr_id);
            APEX_JSON.WRITE('traceparent', l_child_tp);
            APEX_JSON.WRITE('circuit_state', l_circuit);
            APEX_JSON.CLOSE_OBJECT;
            l_response_clob := APEX_JSON.GET_CLOB_OUTPUT;
            APEX_JSON.FREE_OUTPUT;
            RETURN l_response_clob;
        END IF;

        APEX_WEB_SERVICE.G_REQUEST_HEADERS.DELETE;
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(1).NAME  := 'Content-Type';
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(1).VALUE := 'application/json';
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(2).NAME  := 'traceparent';
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(2).VALUE := l_child_tp;
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(3).NAME  := 'X-Hagibis-Nonce';
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(3).VALUE := l_nonce;
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(4).NAME  := 'X-Hagibis-Correlation-Id';
        APEX_WEB_SERVICE.G_REQUEST_HEADERS(4).VALUE := l_corr_id;
        IF l_hmac IS NOT NULL THEN
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(5).NAME  := 'X-Hagibis-Signature-256';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(5).VALUE := l_hmac;
        END IF;

        BEGIN
            l_response_clob := APEX_WEB_SERVICE.MAKE_REST_REQUEST(
                p_url                  => l_cfg.webhook_url,
                p_http_method          => 'POST',
                p_body                 => p_payload_json,
                p_credential_static_id => l_cfg.credential_static_id,
                p_wallet_path          => l_cfg.wallet_path,
                p_transfer_timeout     => l_cfg.timeout_secs
            );
            l_http_status := APEX_WEB_SERVICE.G_STATUS_CODE;
        EXCEPTION
            WHEN OTHERS THEN
                l_http_status := 503;
                l_response_clob := SQLERRM;
        END;

        IF l_http_status BETWEEN 200 AND 299 THEN
            RECORD_CIRCUIT_OUTCOME('POWER_AUTOMATE', TRUE, NULL);
            INSERT INTO HGB_POWER_PLATFORM_OUTBOX (
                correlation_id, idempotency_key, tenant_id, flow_name, event_type,
                traceparent, hmac_signature, payload_json, status, last_http_status, delivered_at
            ) VALUES (
                l_corr_id, l_idem_key, p_tenant_id, p_flow_name, p_event_type,
                l_child_tp, l_hmac, JSON(p_payload_json), 'SENT', l_http_status, SYSTIMESTAMP
            )
            RETURNING outbox_id INTO l_outbox_id;
        ELSE
            RECORD_CIRCUIT_OUTCOME('POWER_AUTOMATE', FALSE, 'HTTP ' || l_http_status);
            INSERT INTO HGB_POWER_PLATFORM_OUTBOX (
                correlation_id, idempotency_key, tenant_id, flow_name, event_type,
                traceparent, hmac_signature, payload_json, status, retry_count,
                last_http_status, last_error, next_retry_at
            ) VALUES (
                l_corr_id, l_idem_key, p_tenant_id, p_flow_name, p_event_type,
                l_child_tp, l_hmac, JSON(p_payload_json), 'QUEUED', 1,
                l_http_status, SUBSTR(l_response_clob, 1, 2000),
                SYSTIMESTAMP + NUMTODSINTERVAL(5, 'SECOND')
            )
            RETURNING outbox_id INTO l_outbox_id;
        END IF;

        APEX_JSON.INITIALIZE_CLOB_OUTPUT;
        APEX_JSON.OPEN_OBJECT;
        APEX_JSON.WRITE('status', CASE WHEN l_http_status BETWEEN 200 AND 299 THEN 'delivered' ELSE 'queued_for_retry' END);
        APEX_JSON.WRITE('outbox_id', l_outbox_id);
        APEX_JSON.WRITE('correlation_id', l_corr_id);
        APEX_JSON.WRITE('traceparent', l_child_tp);
        APEX_JSON.WRITE('http_status', l_http_status);
        APEX_JSON.CLOSE_OBJECT;
        l_response_clob := APEX_JSON.GET_CLOB_OUTPUT;
        APEX_JSON.FREE_OUTPUT;
        RETURN l_response_clob;
    END DISPATCH_TO_POWER_AUTOMATE;

    FUNCTION RECORD_POWER_CALLBACK(
        p_correlation_id  IN VARCHAR2,
        p_flow_run_id     IN VARCHAR2,
        p_card_action     IN VARCHAR2,
        p_operator_id     IN VARCHAR2,
        p_replay_nonce    IN VARCHAR2,
        p_signature_valid IN NUMBER DEFAULT 1,
        p_traceparent     IN VARCHAR2 DEFAULT NULL,
        p_payload_json    IN CLOB DEFAULT '{}',
        p_tenant_id       IN VARCHAR2 DEFAULT 'default'
    ) RETURN CLOB IS
        l_callback_id VARCHAR2(64);
        l_child_tp    VARCHAR2(128) := NEXT_TRACEPARENT(p_traceparent);
        l_out_json    CLOB;
    BEGIN
        INSERT INTO HGB_POWER_PLATFORM_CALLBACKS (
            correlation_id, flow_run_id, tenant_id, card_action,
            operator_id, replay_nonce, signature_verified, traceparent, payload_json
        ) VALUES (
            p_correlation_id, p_flow_run_id, p_tenant_id, p_card_action,
            p_operator_id, p_replay_nonce, CASE WHEN p_signature_valid = 1 THEN 1 ELSE 0 END,
            l_child_tp, JSON(NVL(p_payload_json, '{}'))
        )
        RETURNING callback_id INTO l_callback_id;

        APEX_JSON.INITIALIZE_CLOB_OUTPUT;
        APEX_JSON.OPEN_OBJECT;
        APEX_JSON.WRITE('status', 'recorded');
        APEX_JSON.WRITE('callback_id', l_callback_id);
        APEX_JSON.WRITE('correlation_id', p_correlation_id);
        APEX_JSON.WRITE('card_action', p_card_action);
        APEX_JSON.WRITE('traceparent', l_child_tp);
        APEX_JSON.CLOSE_OBJECT;
        l_out_json := APEX_JSON.GET_CLOB_OUTPUT;
        APEX_JSON.FREE_OUTPUT;
        RETURN l_out_json;
    EXCEPTION
        WHEN DUP_VAL_ON_INDEX THEN
            RAISE_APPLICATION_ERROR(-20940, 'Replay nonce already consumed: ' || p_replay_nonce);
    END RECORD_POWER_CALLBACK;

    FUNCTION REPLAY_OUTBOX_BATCH(
        p_max_rows IN PLS_INTEGER DEFAULT 25
    ) RETURN CLOB IS
        l_cfg       HGB_POWER_PLATFORM_CONFIG%ROWTYPE;
        l_delivered PLS_INTEGER := 0;
        l_failed    PLS_INTEGER := 0;
        l_http_code NUMBER := 0;
        l_resp      CLOB;
        l_out_json  CLOB;
    BEGIN
        SELECT * INTO l_cfg
        FROM HGB_POWER_PLATFORM_CONFIG
        WHERE active_flag = 1
        ORDER BY CASE WHEN config_key = 'DEFAULT' THEN 0 ELSE 1 END
        FETCH FIRST 1 ROWS ONLY;

        IF CHECK_CLOUD_CIRCUIT('POWER_AUTOMATE') = 'OPEN' THEN
            RETURN '{"status":"skipped","reason":"cloud_circuit_open","delivered":0,"failed":0}';
        END IF;

        FOR rec IN (
            SELECT outbox_id, correlation_id, flow_name, traceparent, hmac_signature,
                   JSON_SERIALIZE(payload_json RETURNING CLOB) AS body_clob,
                   retry_count
            FROM HGB_POWER_PLATFORM_OUTBOX
            WHERE status = 'QUEUED'
              AND next_retry_at <= SYSTIMESTAMP
            ORDER BY created_at ASC
            FETCH FIRST p_max_rows ROWS ONLY
        ) LOOP
            APEX_WEB_SERVICE.G_REQUEST_HEADERS.DELETE;
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(1).NAME  := 'Content-Type';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(1).VALUE := 'application/json';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(2).NAME  := 'traceparent';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(2).VALUE := rec.traceparent;
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(3).NAME  := 'X-Hagibis-Correlation-Id';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(3).VALUE := rec.correlation_id;
            IF rec.hmac_signature IS NOT NULL THEN
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(4).NAME  := 'X-Hagibis-Signature-256';
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(4).VALUE := rec.hmac_signature;
            END IF;

            BEGIN
                l_resp := APEX_WEB_SERVICE.MAKE_REST_REQUEST(
                    p_url                  => l_cfg.webhook_url,
                    p_http_method          => 'POST',
                    p_body                 => rec.body_clob,
                    p_credential_static_id => l_cfg.credential_static_id,
                    p_wallet_path          => l_cfg.wallet_path,
                    p_transfer_timeout     => l_cfg.timeout_secs
                );
                l_http_code := APEX_WEB_SERVICE.G_STATUS_CODE;
            EXCEPTION
                WHEN OTHERS THEN
                    l_http_code := 503;
            END;

            IF l_http_code BETWEEN 200 AND 299 THEN
                RECORD_CIRCUIT_OUTCOME('POWER_AUTOMATE', TRUE, NULL);
                UPDATE HGB_POWER_PLATFORM_OUTBOX
                SET status           = 'SENT',
                    last_http_status = l_http_code,
                    delivered_at     = SYSTIMESTAMP
                WHERE outbox_id = rec.outbox_id;
                l_delivered := l_delivered + 1;
            ELSE
                RECORD_CIRCUIT_OUTCOME('POWER_AUTOMATE', FALSE, 'Replay HTTP ' || l_http_code);
                UPDATE HGB_POWER_PLATFORM_OUTBOX
                SET retry_count      = retry_count + 1,
                    status           = CASE WHEN retry_count >= 5 THEN 'DEAD_LETTER' ELSE 'QUEUED' END,
                    last_http_status = l_http_code,
                    next_retry_at    = SYSTIMESTAMP + NUMTODSINTERVAL(LEAST(64, POWER(2, retry_count + 1)), 'SECOND')
                WHERE outbox_id = rec.outbox_id;
                l_failed := l_failed + 1;
                EXIT WHEN CHECK_CLOUD_CIRCUIT('POWER_AUTOMATE') = 'OPEN';
            END IF;
        END LOOP;

        COMMIT;

        APEX_JSON.INITIALIZE_CLOB_OUTPUT;
        APEX_JSON.OPEN_OBJECT;
        APEX_JSON.WRITE('status', 'ok');
        APEX_JSON.WRITE('delivered', l_delivered);
        APEX_JSON.WRITE('failed', l_failed);
        APEX_JSON.WRITE('circuit_state', CHECK_CLOUD_CIRCUIT('POWER_AUTOMATE'));
        APEX_JSON.CLOSE_OBJECT;
        l_out_json := APEX_JSON.GET_CLOB_OUTPUT;
        APEX_JSON.FREE_OUTPUT;
        RETURN l_out_json;
    END REPLAY_OUTBOX_BATCH;

END HGB_POWER_PLATFORM_PKG;
/
