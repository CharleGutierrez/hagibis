-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle APEX ORDS Real-Time OTel Sink
-- File: integrations/oracle_apex/ords/hagibis_ords_otel_sink.sql
-- Module: hagibis.otel.v1 (Base Path: /v1/otel/)
-- Under schema pattern /ords/hagibis/, exposes:
--   - POST / GET /ords/hagibis/v1/otel/metrics
--   - POST / GET /ords/hagibis/v1/otel/canary-events
--   - POST / GET /ords/hagibis/v1/otel/healing-events
-- Target: Oracle Database 23ai + ORDS 23.x / 24.x
-- =============================================================================

SET DEFINE OFF;
WHENEVER SQLERROR CONTINUE;

-- -----------------------------------------------------------------------------
-- 1. Oracle 23ai Backing Tables for Real-Time OTel Sinks
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS HGB_OTEL_HARDWARE_METRICS (
    metric_id           VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    batch_id            VARCHAR2(64)                  NOT NULL,
    event_id            VARCHAR2(64)                  NOT NULL,
    tenant_id           VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    node_id             VARCHAR2(128)                 NOT NULL,
    severity            VARCHAR2(16)                  DEFAULT 'INFO' NOT NULL,
    cadence_mode        VARCHAR2(32)                  DEFAULT 'active' NOT NULL,
    cpu_count           NUMBER(6)                     DEFAULT 1 NOT NULL,
    cpu_pkg_temp_c      NUMBER(6, 2)                  DEFAULT 0 NOT NULL,
    max_temp_c          NUMBER(6, 2)                  DEFAULT 0 NOT NULL,
    mem_total_mb        NUMBER(12)                    DEFAULT 0 NOT NULL,
    mem_available_mb    NUMBER(12)                    DEFAULT 0 NOT NULL,
    mem_used_pct        NUMBER(6, 2)                  DEFAULT 0 NOT NULL,
    load_1m             NUMBER(10, 4)                 DEFAULT 0 NOT NULL,
    psi_mem_some_avg10  NUMBER(8, 4)                  DEFAULT 0 NOT NULL,
    psi_cpu_some_avg10  NUMBER(8, 4)                  DEFAULT 0 NOT NULL,
    traceparent         VARCHAR2(128),
    hmac_signature      VARCHAR2(128),
    otlp_payload        JSON                          NOT NULL,
    recorded_at         TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_OTEL_MET_MEM_PCT CHECK (mem_used_pct BETWEEN 0 AND 100)
);

CREATE INDEX IF NOT EXISTS IDX_HGB_OTEL_MET_NODE_TS
    ON HGB_OTEL_HARDWARE_METRICS (tenant_id, node_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS HGB_OTEL_CANARY_EVENTS (
    canary_event_id     VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    batch_id            VARCHAR2(64)                  NOT NULL,
    event_id            VARCHAR2(64)                  NOT NULL,
    tenant_id           VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    node_id             VARCHAR2(128)                 NOT NULL,
    vm_id               VARCHAR2(128)                 NOT NULL,
    failed_sha256       VARCHAR2(128),
    restored_sha256     VARCHAR2(128),
    rollback_reason     VARCHAR2(1024),
    boot_duration_ms    NUMBER(12, 2)                 DEFAULT 0 NOT NULL,
    rollback_count      NUMBER(10)                    DEFAULT 1 NOT NULL,
    traceparent         VARCHAR2(128),
    hmac_signature      VARCHAR2(128),
    payload             JSON                          NOT NULL,
    recorded_at         TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS IDX_HGB_OTEL_CANARY_TS
    ON HGB_OTEL_CANARY_EVENTS (tenant_id, vm_id, recorded_at DESC);

CREATE TABLE IF NOT EXISTS HGB_OTEL_HEALING_EVENTS (
    healing_event_id    VARCHAR2(64)                  DEFAULT RAWTOHEX(SYS_GUID()) PRIMARY KEY,
    batch_id            VARCHAR2(64)                  NOT NULL,
    event_id            VARCHAR2(64)                  NOT NULL,
    tenant_id           VARCHAR2(128)                 DEFAULT 'default' NOT NULL,
    node_id             VARCHAR2(128)                 NOT NULL,
    target_crate        VARCHAR2(128)                 NOT NULL,
    target_file         VARCHAR2(512)                 NOT NULL,
    diagnostic_code     VARCHAR2(32),
    patch_blake3        VARCHAR2(128),
    healing_duration_ms NUMBER(12, 2)                 DEFAULT 0 NOT NULL,
    first_green_flag    NUMBER(1)                     DEFAULT 1 NOT NULL,
    compiler_backend    VARCHAR2(64),
    traceparent         VARCHAR2(128),
    hmac_signature      VARCHAR2(128),
    payload             JSON                          NOT NULL,
    recorded_at         TIMESTAMP(6) WITH TIME ZONE   DEFAULT SYSTIMESTAMP NOT NULL,
    CONSTRAINT CHK_HGB_OTEL_HEAL_FG CHECK (first_green_flag IN (0, 1))
);

CREATE INDEX IF NOT EXISTS IDX_HGB_OTEL_HEAL_CRATE_TS
    ON HGB_OTEL_HEALING_EVENTS (tenant_id, target_crate, recorded_at DESC);

-- -----------------------------------------------------------------------------
-- 2. ORDS Module & Handlers: /ords/hagibis/v1/otel/*
-- -----------------------------------------------------------------------------
BEGIN
    ORDS.ENABLE_SCHEMA(
        p_enabled             => TRUE,
        p_schema              => SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'),
        p_url_mapping_type    => 'BASE_PATH',
        p_url_mapping_pattern => LOWER(SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')),
        p_auto_rest_auth      => FALSE
    );

    BEGIN
        ORDS.DELETE_MODULE(p_module_name => 'hagibis.otel.v1');
    EXCEPTION
        WHEN OTHERS THEN NULL;
    END;

    ORDS.DEFINE_MODULE(
        p_module_name    => 'hagibis.otel.v1',
        p_base_path      => '/v1/otel/',
        p_items_per_page => 50,
        p_status         => 'PUBLISHED',
        p_comments       => 'Hagibis Real-Time OpenTelemetry Hardware, Canary Rollback, and Autonomous Healing Sink'
    );

    -- =========================================================================
    -- 2.1 POST & GET /ords/hagibis/v1/otel/metrics
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.otel.v1',
        p_pattern     => 'metrics',
        p_comments    => 'Ingest batched hardware OTel metrics (POST) and query latest samples (GET)'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.otel.v1',
        p_pattern        => 'metrics',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 50,
        p_source         => q'~
            SELECT
                metric_id,
                batch_id,
                event_id,
                tenant_id,
                node_id,
                severity,
                cadence_mode,
                cpu_count,
                cpu_pkg_temp_c,
                max_temp_c,
                mem_total_mb,
                mem_available_mb,
                mem_used_pct,
                load_1m,
                psi_mem_some_avg10,
                psi_cpu_some_avg10,
                traceparent,
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS recorded_at_utc
            FROM HGB_OTEL_HARDWARE_METRICS
            WHERE (:node_id IS NULL OR node_id = :node_id)
              AND (:tenant_id IS NULL OR tenant_id = :tenant_id)
            ORDER BY recorded_at DESC
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.otel.v1',
        p_pattern     => 'metrics',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body       CLOB := :body_text;
                l_normalized CLOB;
                l_batch_id   VARCHAR2(64);
                l_cadence    VARCHAR2(32) := 'active';
                l_hmac       VARCHAR2(128);
                l_ingested   PLS_INTEGER := 0;
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"OTel metrics JSON payload is required"}');
                    RETURN;
                END IF;

                l_hmac := SUBSTR(NVL(OWA_UTIL.GET_CGI_ENV('HTTP_X_HAGIBIS_SIGNATURE_256'), ''), 1, 128);

                IF JSON_EXISTS(l_body, '$.items') THEN
                    l_batch_id := NVL(JSON_VALUE(l_body, '$.batch_id'), RAWTOHEX(SYS_GUID()));
                    l_cadence  := NVL(JSON_VALUE(l_body, '$.cadence_mode'), 'active');
                    l_normalized := JSON_QUERY(l_body, '$.items');
                ELSIF SUBSTR(LTRIM(DBMS_LOB.SUBSTR(l_body, 16, 1)), 1, 1) = '[' THEN
                    l_batch_id := RAWTOHEX(SYS_GUID());
                    l_normalized := l_body;
                ELSE
                    l_batch_id := RAWTOHEX(SYS_GUID());
                    l_normalized := '[' || l_body || ']';
                END IF;

                FOR rec IN (
                    SELECT
                        NVL(jt.event_id, RAWTOHEX(SYS_GUID()))        AS event_id,
                        NVL(jt.tenant_id, 'default')                  AS tenant_id,
                        NVL(jt.node_id, 'unknown-node')               AS node_id,
                        UPPER(NVL(jt.severity, 'INFO'))               AS severity,
                        GREATEST(1, NVL(jt.cpu_count, 1))             AS cpu_count,
                        NVL(jt.cpu_pkg_temp_c, 0)                     AS cpu_pkg_temp_c,
                        NVL(jt.max_temp_c, 0)                         AS max_temp_c,
                        GREATEST(0, NVL(jt.mem_total_mb, 0))          AS mem_total_mb,
                        GREATEST(0, NVL(jt.mem_available_mb, 0))      AS mem_available_mb,
                        LEAST(100, GREATEST(0, NVL(jt.mem_used_pct, 0))) AS mem_used_pct,
                        GREATEST(0, NVL(jt.load_1m, 0))               AS load_1m,
                        GREATEST(0, NVL(jt.psi_mem_some_avg10, 0))    AS psi_mem_some_avg10,
                        GREATEST(0, NVL(jt.psi_cpu_some_avg10, 0))    AS psi_cpu_some_avg10,
                        jt.traceparent                                AS traceparent,
                        NVL(jt.raw_item, '{}')                        AS raw_item
                    FROM JSON_TABLE(
                        l_normalized,
                        '$[*]'
                        COLUMNS (
                            event_id           VARCHAR2(64)  PATH '$.event_id',
                            tenant_id          VARCHAR2(128) PATH '$.tenant_id',
                            node_id            VARCHAR2(128) PATH '$.node_id',
                            severity           VARCHAR2(16)  PATH '$.severity',
                            cpu_count          NUMBER        PATH '$.hardware_sample.cpu_count',
                            cpu_pkg_temp_c     NUMBER        PATH '$.hardware_sample.cpu_pkg_temp_c',
                            max_temp_c         NUMBER        PATH '$.hardware_sample.max_temp_c',
                            mem_total_mb       NUMBER        PATH '$.hardware_sample.mem_total_mb',
                            mem_available_mb   NUMBER        PATH '$.hardware_sample.mem_available_mb',
                            mem_used_pct       NUMBER        PATH '$.hardware_sample.mem_used_pct',
                            load_1m            NUMBER        PATH '$.hardware_sample.load_1m',
                            psi_mem_some_avg10 NUMBER        PATH '$.hardware_sample.psi_memory.some_avg10',
                            psi_cpu_some_avg10 NUMBER        PATH '$.hardware_sample.psi_cpu.some_avg10',
                            traceparent        VARCHAR2(128) PATH '$.traceparent',
                            raw_item           CLOB FORMAT JSON PATH '$'
                        )
                    ) jt
                ) LOOP
                    INSERT INTO HGB_OTEL_HARDWARE_METRICS (
                        batch_id, event_id, tenant_id, node_id, severity, cadence_mode,
                        cpu_count, cpu_pkg_temp_c, max_temp_c, mem_total_mb, mem_available_mb,
                        mem_used_pct, load_1m, psi_mem_some_avg10, psi_cpu_some_avg10,
                        traceparent, hmac_signature, otlp_payload
                    ) VALUES (
                        l_batch_id, rec.event_id, rec.tenant_id, rec.node_id, rec.severity, l_cadence,
                        rec.cpu_count, rec.cpu_pkg_temp_c, rec.max_temp_c, rec.mem_total_mb, rec.mem_available_mb,
                        rec.mem_used_pct, rec.load_1m, rec.psi_mem_some_avg10, rec.psi_cpu_some_avg10,
                        rec.traceparent, l_hmac, JSON(rec.raw_item)
                    );
                    l_ingested := l_ingested + 1;
                END LOOP;

                COMMIT;
                :status := 201;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'accepted');
                APEX_JSON.WRITE('endpoint', 'otel/metrics');
                APEX_JSON.WRITE('batch_id', l_batch_id);
                APEX_JSON.WRITE('ingested_count', l_ingested);
                APEX_JSON.CLOSE_OBJECT;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    -- =========================================================================
    -- 2.2 POST & GET /ords/hagibis/v1/otel/canary-events
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.otel.v1',
        p_pattern     => 'canary-events',
        p_comments    => 'Ingest MicroVM canary rollback OTel events (POST) and query rollback history (GET)'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.otel.v1',
        p_pattern        => 'canary-events',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 50,
        p_source         => q'~
            SELECT
                canary_event_id,
                batch_id,
                event_id,
                tenant_id,
                node_id,
                vm_id,
                failed_sha256,
                restored_sha256,
                rollback_reason,
                boot_duration_ms,
                rollback_count,
                traceparent,
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS recorded_at_utc
            FROM HGB_OTEL_CANARY_EVENTS
            WHERE (:vm_id IS NULL OR vm_id = :vm_id)
            ORDER BY recorded_at DESC
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.otel.v1',
        p_pattern     => 'canary-events',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body       CLOB := :body_text;
                l_normalized CLOB;
                l_batch_id   VARCHAR2(64);
                l_hmac       VARCHAR2(128);
                l_ingested   PLS_INTEGER := 0;
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"OTel canary-events JSON payload is required"}');
                    RETURN;
                END IF;

                l_hmac := SUBSTR(NVL(OWA_UTIL.GET_CGI_ENV('HTTP_X_HAGIBIS_SIGNATURE_256'), ''), 1, 128);

                IF JSON_EXISTS(l_body, '$.items') THEN
                    l_batch_id   := NVL(JSON_VALUE(l_body, '$.batch_id'), RAWTOHEX(SYS_GUID()));
                    l_normalized := JSON_QUERY(l_body, '$.items');
                ELSIF SUBSTR(LTRIM(DBMS_LOB.SUBSTR(l_body, 16, 1)), 1, 1) = '[' THEN
                    l_batch_id   := RAWTOHEX(SYS_GUID());
                    l_normalized := l_body;
                ELSE
                    l_batch_id   := RAWTOHEX(SYS_GUID());
                    l_normalized := '[' || l_body || ']';
                END IF;

                FOR rec IN (
                    SELECT
                        NVL(jt.event_id, RAWTOHEX(SYS_GUID())) AS event_id,
                        NVL(jt.tenant_id, 'default')           AS tenant_id,
                        NVL(jt.node_id, 'unknown-node')        AS node_id,
                        NVL(jt.vm_id, 'microvm-canary')        AS vm_id,
                        jt.failed_sha256                       AS failed_sha256,
                        jt.restored_sha256                     AS restored_sha256,
                        jt.rollback_reason                     AS rollback_reason,
                        GREATEST(0, NVL(jt.boot_duration_ms, 0)) AS boot_duration_ms,
                        GREATEST(1, NVL(jt.rollback_count, 1))   AS rollback_count,
                        jt.traceparent                         AS traceparent,
                        NVL(jt.raw_item, '{}')                 AS raw_item
                    FROM JSON_TABLE(
                        l_normalized,
                        '$[*]'
                        COLUMNS (
                            event_id         VARCHAR2(64)   PATH '$.event_id',
                            tenant_id        VARCHAR2(128)  PATH '$.tenant_id',
                            node_id          VARCHAR2(128)  PATH '$.node_id',
                            vm_id            VARCHAR2(128)  PATH '$.attributes.vm_id',
                            failed_sha256    VARCHAR2(128)  PATH '$.attributes.failed_sha256',
                            restored_sha256  VARCHAR2(128)  PATH '$.attributes.restored_sha256',
                            rollback_reason  VARCHAR2(1024) PATH '$.attributes.rollback_reason',
                            boot_duration_ms NUMBER         PATH '$.attributes.boot_duration_ms',
                            rollback_count   NUMBER         PATH '$.attributes.rollback_count',
                            traceparent      VARCHAR2(128)  PATH '$.traceparent',
                            raw_item         CLOB FORMAT JSON PATH '$'
                        )
                    ) jt
                ) LOOP
                    INSERT INTO HGB_OTEL_CANARY_EVENTS (
                        batch_id, event_id, tenant_id, node_id, vm_id,
                        failed_sha256, restored_sha256, rollback_reason,
                        boot_duration_ms, rollback_count, traceparent,
                        hmac_signature, payload
                    ) VALUES (
                        l_batch_id, rec.event_id, rec.tenant_id, rec.node_id, rec.vm_id,
                        rec.failed_sha256, rec.restored_sha256, rec.rollback_reason,
                        rec.boot_duration_ms, rec.rollback_count, rec.traceparent,
                        l_hmac, JSON(rec.raw_item)
                    );
                    l_ingested := l_ingested + 1;
                END LOOP;

                COMMIT;
                :status := 201;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'accepted');
                APEX_JSON.WRITE('endpoint', 'otel/canary-events');
                APEX_JSON.WRITE('batch_id', l_batch_id);
                APEX_JSON.WRITE('ingested_count', l_ingested);
                APEX_JSON.CLOSE_OBJECT;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    -- =========================================================================
    -- 2.3 POST & GET /ords/hagibis/v1/otel/healing-events
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.otel.v1',
        p_pattern     => 'healing-events',
        p_comments    => 'Ingest autonomous compiler healing OTel events (POST) and query history (GET)'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.otel.v1',
        p_pattern        => 'healing-events',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 50,
        p_source         => q'~
            SELECT
                healing_event_id,
                batch_id,
                event_id,
                tenant_id,
                node_id,
                target_crate,
                target_file,
                diagnostic_code,
                patch_blake3,
                healing_duration_ms,
                first_green_flag,
                compiler_backend,
                traceparent,
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS recorded_at_utc
            FROM HGB_OTEL_HEALING_EVENTS
            WHERE (:target_crate IS NULL OR target_crate = :target_crate)
            ORDER BY recorded_at DESC
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.otel.v1',
        p_pattern     => 'healing-events',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body       CLOB := :body_text;
                l_normalized CLOB;
                l_batch_id   VARCHAR2(64);
                l_hmac       VARCHAR2(128);
                l_ingested   PLS_INTEGER := 0;
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"OTel healing-events JSON payload is required"}');
                    RETURN;
                END IF;

                l_hmac := SUBSTR(NVL(OWA_UTIL.GET_CGI_ENV('HTTP_X_HAGIBIS_SIGNATURE_256'), ''), 1, 128);

                IF JSON_EXISTS(l_body, '$.items') THEN
                    l_batch_id   := NVL(JSON_VALUE(l_body, '$.batch_id'), RAWTOHEX(SYS_GUID()));
                    l_normalized := JSON_QUERY(l_body, '$.items');
                ELSIF SUBSTR(LTRIM(DBMS_LOB.SUBSTR(l_body, 16, 1)), 1, 1) = '[' THEN
                    l_batch_id   := RAWTOHEX(SYS_GUID());
                    l_normalized := l_body;
                ELSE
                    l_batch_id   := RAWTOHEX(SYS_GUID());
                    l_normalized := '[' || l_body || ']';
                END IF;

                FOR rec IN (
                    SELECT
                        NVL(jt.event_id, RAWTOHEX(SYS_GUID()))    AS event_id,
                        NVL(jt.tenant_id, 'default')              AS tenant_id,
                        NVL(jt.node_id, 'unknown-node')           AS node_id,
                        NVL(jt.target_crate, 'hgb-core')          AS target_crate,
                        NVL(jt.target_file, 'src/lib.rs')         AS target_file,
                        jt.diagnostic_code                        AS diagnostic_code,
                        jt.patch_blake3                           AS patch_blake3,
                        GREATEST(0, NVL(jt.healing_duration_ms, 0)) AS healing_duration_ms,
                        CASE WHEN LOWER(NVL(jt.first_green, 'true')) = 'true' THEN 1 ELSE 0 END AS first_green_flag,
                        NVL(jt.compiler_backend, 'intent-to-wit') AS compiler_backend,
                        jt.traceparent                            AS traceparent,
                        NVL(jt.raw_item, '{}')                    AS raw_item
                    FROM JSON_TABLE(
                        l_normalized,
                        '$[*]'
                        COLUMNS (
                            event_id            VARCHAR2(64)  PATH '$.event_id',
                            tenant_id           VARCHAR2(128) PATH '$.tenant_id',
                            node_id             VARCHAR2(128) PATH '$.node_id',
                            target_crate        VARCHAR2(128) PATH '$.attributes.target_crate',
                            target_file         VARCHAR2(512) PATH '$.attributes.target_file',
                            diagnostic_code     VARCHAR2(32)  PATH '$.attributes.diagnostic_code',
                            patch_blake3        VARCHAR2(128) PATH '$.attributes.patch_blake3',
                            healing_duration_ms NUMBER        PATH '$.attributes.healing_duration_ms',
                            first_green         VARCHAR2(10)  PATH '$.attributes.first_green',
                            compiler_backend    VARCHAR2(64)  PATH '$.attributes.compiler_backend',
                            traceparent         VARCHAR2(128) PATH '$.traceparent',
                            raw_item            CLOB FORMAT JSON PATH '$'
                        )
                    ) jt
                ) LOOP
                    INSERT INTO HGB_OTEL_HEALING_EVENTS (
                        batch_id, event_id, tenant_id, node_id, target_crate,
                        target_file, diagnostic_code, patch_blake3,
                        healing_duration_ms, first_green_flag, compiler_backend,
                        traceparent, hmac_signature, payload
                    ) VALUES (
                        l_batch_id, rec.event_id, rec.tenant_id, rec.node_id, rec.target_crate,
                        rec.target_file, rec.diagnostic_code, rec.patch_blake3,
                        rec.healing_duration_ms, rec.first_green_flag, rec.compiler_backend,
                        rec.traceparent, l_hmac, JSON(rec.raw_item)
                    );
                    l_ingested := l_ingested + 1;
                END LOOP;

                COMMIT;
                :status := 201;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'accepted');
                APEX_JSON.WRITE('endpoint', 'otel/healing-events');
                APEX_JSON.WRITE('batch_id', l_batch_id);
                APEX_JSON.WRITE('ingested_count', l_ingested);
                APEX_JSON.CLOSE_OBJECT;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    COMMIT;
END;
/
