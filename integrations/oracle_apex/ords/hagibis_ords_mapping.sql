-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle REST Data Services (ORDS) Mapping
-- File: integrations/oracle_apex/ords/hagibis_ords_mapping.sql
-- Module: hagibis.v1 (p_base_path => 'hagibis/v1/')
-- Target: Oracle ORDS 23.x / 24.x on Oracle Autonomous Database 23ai
-- Description:
--   Production bidirectional ORDS REST module wiring:
--     Legacy / Core v1 Endpoints (Preserved):
--       - telemetry/ingest    (GET & POST): JSON_TABLE ingestion & stream query
--       - jobs/trigger        (POST):       JSON_TABLE parse + audit + bridge dispatch
--       - vectors/sync        (POST):       JSON_TABLE parse + 23ai VECTOR MERGE & cosine cursor
--     Part B / C Predictive & Autonomous Control Endpoints:
--       - pid-governor/ingest (GET & POST): JSON_TABLE insert into HGB_PID_GOVERNOR_LOG & time-series
--       - microvms/lifecycle  (GET & POST): JSON_TABLE MERGE into HGB_MICROVM_LIFECYCLES & query
--       - self-healing/audit  (GET & POST): JSON_TABLE MERGE into HGB_SELF_HEALING_AUDIT & query
--       - copilot/report      (GET):        Multi-table SQL correlation across telemetry, PID,
--                                           MicroVM lifecycles, and self-healing audit trail
--       - mcp/nl-query        (POST):       Allowlisted parameterized NL-to-MCP query bridge via
--                                           HAGIBIS_BRIDGE.EXECUTE_NL_MCP_QUERY
-- =============================================================================

SET DEFINE OFF;

BEGIN
    ORDS.ENABLE_SCHEMA(
        p_enabled             => TRUE,
        p_schema              => SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'),
        p_url_mapping_type    => 'BASE_PATH',
        p_url_mapping_pattern => LOWER(SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')),
        p_auto_rest_auth      => FALSE
    );

    BEGIN
        ORDS.DELETE_MODULE(p_module_name => 'hagibis.v1');
    EXCEPTION
        WHEN OTHERS THEN NULL;
    END;

    ORDS.DEFINE_MODULE(
        p_module_name    => 'hagibis.v1',
        p_base_path      => 'hagibis/v1/',
        p_items_per_page => 50,
        p_status         => 'PUBLISHED',
        p_comments       => 'Hagibis Autonomous Control Plane <-> Oracle 23ai ORDS REST API'
    );

    -- =========================================================================
    -- 1. Telemetry Stream Endpoint: hagibis/v1/telemetry/ingest (GET & POST)
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'telemetry/ingest',
        p_comments    => 'Ingest telemetry & circuit-breaker events (POST) and query telemetry stream (GET)'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.v1',
        p_pattern        => 'telemetry/ingest',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 50,
        p_source         => q'~
            SELECT
                s.stream_id,
                s.tenant_id,
                s.crate_name,
                s.node_id,
                s.governor_state,
                s.severity_level,
                s.db_latency_ms,
                s.cpu_temp_c,
                s.error_signature,
                JSON_SERIALIZE(s.payload RETURNING CLOB) AS payload_json,
                TO_CHAR(SYS_EXTRACT_UTC(s.recorded_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS recorded_at_utc
            FROM HGB_TELEMETRY_STREAM s
            WHERE (:crate_name IS NULL OR s.crate_name = :crate_name)
              AND (:governor_state IS NULL OR s.governor_state = :governor_state)
            ORDER BY s.recorded_at DESC
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'telemetry/ingest',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body          CLOB := :body_text;
                l_normalized    CLOB;
                l_ingested      PLS_INTEGER := 0;
                l_cb_recorded   PLS_INTEGER := 0;
                l_last_stream   VARCHAR2(64);
                l_cursor        SYS_REFCURSOR;
                l_c_stream_id   VARCHAR2(64);
                l_c_crate       VARCHAR2(128);
                l_c_state       VARCHAR2(64);
                l_c_latency     NUMBER;
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"Request body JSON is required"}');
                    RETURN;
                END IF;

                -- Wrap single JSON object into array uniformly so JSON_TABLE handles 1..N records
                IF SUBSTR(LTRIM(DBMS_LOB.SUBSTR(l_body, 16, 1)), 1, 1) = '[' THEN
                    l_normalized := l_body;
                ELSE
                    l_normalized := '[' || l_body || ']';
                END IF;

                FOR rec IN (
                    SELECT
                        NVL(jt.stream_id, RAWTOHEX(SYS_GUID())) AS stream_id,
                        NVL(jt.tenant_id, 'default')            AS tenant_id,
                        NVL(jt.crate_name, 'hagibis-core')      AS crate_name,
                        NVL(jt.node_id, 'hgb-node-01')          AS node_id,
                        UPPER(NVL(jt.governor_state, 'CLOSED')) AS governor_state,
                        UPPER(NVL(jt.severity_level, 'LOW'))    AS severity_level,
                        NVL(jt.db_latency_ms, 0)                AS db_latency_ms,
                        NVL(jt.cpu_temp_c, 0)                   AS cpu_temp_c,
                        jt.error_signature                      AS error_signature,
                        jt.vm_id                                AS vm_id,
                        NVL(jt.failure_rate, 0)                 AS failure_rate,
                        jt.blake3_digest                        AS blake3_digest,
                        jt.lockout_id                           AS lockout_id,
                        NVL(jt.payload_json, '{}')              AS payload_json
                    FROM JSON_TABLE(
                        l_normalized,
                        '$[*]'
                        COLUMNS (
                            stream_id       VARCHAR2(64)   PATH '$.stream_id',
                            tenant_id       VARCHAR2(128)  PATH '$.tenant_id',
                            crate_name      VARCHAR2(128)  PATH '$.crate_name',
                            node_id         VARCHAR2(128)  PATH '$.node_id',
                            governor_state  VARCHAR2(64)   PATH '$.governor_state',
                            severity_level  VARCHAR2(32)   PATH '$.severity_level',
                            db_latency_ms   NUMBER         PATH '$.db_latency_ms',
                            cpu_temp_c      NUMBER         PATH '$.cpu_temp_c',
                            error_signature VARCHAR2(1024) PATH '$.error_signature',
                            vm_id           VARCHAR2(128)  PATH '$.vm_id',
                            failure_rate    NUMBER         PATH '$.failure_rate',
                            blake3_digest   VARCHAR2(128)  PATH '$.blake3_digest',
                            lockout_id      VARCHAR2(128)  PATH '$.lockout_id',
                            payload_json    CLOB FORMAT JSON PATH '$.payload'
                        )
                    ) jt
                ) LOOP
                    INSERT INTO HGB_TELEMETRY_STREAM (
                        stream_id, tenant_id, crate_name, node_id,
                        governor_state, severity_level, db_latency_ms, cpu_temp_c,
                        error_signature, payload
                    ) VALUES (
                        rec.stream_id, rec.tenant_id, rec.crate_name, rec.node_id,
                        rec.governor_state, rec.severity_level, rec.db_latency_ms, rec.cpu_temp_c,
                        rec.error_signature, JSON(rec.payload_json)
                    );
                    l_last_stream := rec.stream_id;
                    l_ingested    := l_ingested + 1;

                    IF rec.governor_state != 'CLOSED' OR rec.error_signature IS NOT NULL THEN
                        INSERT INTO HGB_CIRCUIT_BREAKER_EVENTS (
                            crate_name, vm_id, governor_state, error_signature,
                            failure_rate, blake3_digest, lockout_id
                        ) VALUES (
                            rec.crate_name, NVL(rec.vm_id, 'microvm-' || rec.crate_name),
                            rec.governor_state, rec.error_signature,
                            rec.failure_rate, rec.blake3_digest, rec.lockout_id
                        );
                        l_cb_recorded := l_cb_recorded + 1;
                    END IF;
                END LOOP;

                COMMIT;

                OPEN l_cursor FOR
                    SELECT stream_id, crate_name, governor_state, db_latency_ms
                    FROM HGB_TELEMETRY_STREAM
                    WHERE stream_id = l_last_stream;

                :status := 201;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'ingested');
                APEX_JSON.WRITE('events_ingested', l_ingested);
                APEX_JSON.WRITE('circuit_breaker_events', l_cb_recorded);
                APEX_JSON.OPEN_ARRAY('latest_records');
                LOOP
                    FETCH l_cursor INTO l_c_stream_id, l_c_crate, l_c_state, l_c_latency;
                    EXIT WHEN l_cursor%NOTFOUND;
                    APEX_JSON.OPEN_OBJECT;
                    APEX_JSON.WRITE('stream_id', l_c_stream_id);
                    APEX_JSON.WRITE('crate_name', l_c_crate);
                    APEX_JSON.WRITE('governor_state', l_c_state);
                    APEX_JSON.WRITE('db_latency_ms', l_c_latency);
                    APEX_JSON.CLOSE_OBJECT;
                END LOOP;
                CLOSE l_cursor;
                APEX_JSON.CLOSE_ARRAY;
                APEX_JSON.CLOSE_OBJECT;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    IF l_cursor%ISOPEN THEN CLOSE l_cursor; END IF;
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    -- =========================================================================
    -- 2. Job Trigger Endpoint: hagibis/v1/jobs/trigger (POST)
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'jobs/trigger',
        p_comments    => 'Parse autonomous job request via JSON_TABLE, audit, and dispatch via hagibis_bridge_pkg'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'jobs/trigger',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body          CLOB := :body_text;
                l_audit_id      VARCHAR2(64);
                l_job_id        VARCHAR2(128);
                l_job_type      VARCHAR2(64);
                l_crate_name    VARCHAR2(128);
                l_repo_uri      VARCHAR2(512);
                l_severity      VARCHAR2(32);
                l_operator_id   VARCHAR2(128);
                l_trace_id      VARCHAR2(128);
                l_payload_json  CLOB;
                l_bridge_resp   CLOB;
                l_bridge_code   NUMBER;
                l_verdict       VARCHAR2(32);
                l_cursor        SYS_REFCURSOR;
                l_r_audit_id    VARCHAR2(64);
                l_r_verdict     VARCHAR2(32);
                l_r_recorded    VARCHAR2(64);
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"Job trigger JSON payload is required"}');
                    RETURN;
                END IF;

                SELECT
                    RAWTOHEX(SYS_GUID()),
                    NVL(jt.job_id, 'ords-job-' || LOWER(RAWTOHEX(SYS_GUID()))),
                    UPPER(NVL(jt.job_type, 'HEAL')),
                    NVL(jt.crate_name, 'hagibis-core'),
                    jt.repository_uri,
                    UPPER(NVL(jt.severity_level, 'MEDIUM')),
                    NVL(jt.operator_id, NVL(SYS_CONTEXT('APEX$SESSION', 'APP_USER'), 'ords-api')),
                    jt.trace_id,
                    NVL(jt.payload_json, '{}')
                INTO
                    l_audit_id,
                    l_job_id,
                    l_job_type,
                    l_crate_name,
                    l_repo_uri,
                    l_severity,
                    l_operator_id,
                    l_trace_id,
                    l_payload_json
                FROM JSON_TABLE(
                    l_body,
                    '$'
                    COLUMNS (
                        job_id         VARCHAR2(128) PATH '$.job_id',
                        job_type       VARCHAR2(64)  PATH '$.job_type',
                        crate_name     VARCHAR2(128) PATH '$.crate_name',
                        repository_uri VARCHAR2(512) PATH '$.repository_uri',
                        severity_level VARCHAR2(32)  PATH '$.severity_level',
                        operator_id    VARCHAR2(128) PATH '$.operator_id',
                        trace_id       VARCHAR2(128) PATH '$.trace_id',
                        payload_json   CLOB FORMAT JSON PATH '$.payload'
                    )
                ) jt;

                hagibis_bridge_pkg.trigger_hagibis_job(
                    p_job_type    => l_job_type,
                    p_payload     => l_payload_json,
                    p_response    => l_bridge_resp,
                    p_status_code => l_bridge_code
                );

                l_verdict := CASE
                    WHEN l_bridge_code BETWEEN 200 AND 299 THEN 'DISPATCHED'
                    ELSE 'QUEUED_RETRY'
                END;

                INSERT INTO HGB_AUTOPOIETIC_AUDIT_LEDGER (
                    audit_id, job_id, job_type, crate_name, repository_uri,
                    severity_level, policy_verdict, operator_id, trace_id, payload
                ) VALUES (
                    l_audit_id, l_job_id, l_job_type, l_crate_name, l_repo_uri,
                    l_severity, l_verdict, l_operator_id, l_trace_id, JSON(l_payload_json)
                );
                COMMIT;

                OPEN l_cursor FOR
                    SELECT
                        audit_id,
                        policy_verdict,
                        TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"')
                    FROM HGB_AUTOPOIETIC_AUDIT_LEDGER
                    WHERE audit_id = l_audit_id;

                FETCH l_cursor INTO l_r_audit_id, l_r_verdict, l_r_recorded;
                CLOSE l_cursor;

                :status := CASE WHEN l_bridge_code BETWEEN 200 AND 299 THEN 202 ELSE 207 END;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('audit_id', l_r_audit_id);
                APEX_JSON.WRITE('job_id', l_job_id);
                APEX_JSON.WRITE('job_type', l_job_type);
                APEX_JSON.WRITE('crate_name', l_crate_name);
                APEX_JSON.WRITE('policy_verdict', l_r_verdict);
                APEX_JSON.WRITE('bridge_http_status', l_bridge_code);
                APEX_JSON.WRITE('bridge_response', l_bridge_resp);
                APEX_JSON.WRITE('recorded_at_utc', l_r_recorded);
                APEX_JSON.CLOSE_OBJECT;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    IF l_cursor%ISOPEN THEN CLOSE l_cursor; END IF;
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    -- =========================================================================
    -- 3. Vector Sync Endpoint: hagibis/v1/vectors/sync (POST)
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'vectors/sync',
        p_comments    => 'Parse embedding JSON via JSON_TABLE, MERGE into HGB_AST_VECTOR_EMBEDDINGS, and return cosine neighbors'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'vectors/sync',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body          CLOB := :body_text;
                l_normalized    CLOB;
                l_sync_status   VARCHAR2(32);
                l_last_chunk_id VARCHAR2(256);
                l_last_vec      VECTOR(128, FLOAT32);
                l_synced_cnt    PLS_INTEGER := 0;
                l_neighbor_cur  SYS_REFCURSOR;
                l_n_chunk_id    VARCHAR2(256);
                l_n_crate       VARCHAR2(128);
                l_n_dist        NUMBER;
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"Vector sync JSON payload is required"}');
                    RETURN;
                END IF;

                IF SUBSTR(LTRIM(DBMS_LOB.SUBSTR(l_body, 16, 1)), 1, 1) = '[' THEN
                    l_normalized := l_body;
                ELSE
                    l_normalized := '[' || l_body || ']';
                END IF;

                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.OPEN_ARRAY('synced');

                FOR rec IN (
                    SELECT
                        NVL(jt.chunk_id, 'chunk-' || LOWER(RAWTOHEX(SYS_GUID()))) AS chunk_id,
                        NVL(jt.crate_name, 'hagibis')                              AS crate_name,
                        NVL(jt.file_path, 'src/lib.rs')                            AS file_path,
                        jt.error_signature                                         AS error_signature,
                        jt.patch_diff                                              AS patch_diff,
                        jt.lancedb_watermark                                       AS lancedb_watermark,
                        jt.embedding_json                                          AS embedding_json
                    FROM JSON_TABLE(
                        l_normalized,
                        '$[*]'
                        COLUMNS (
                            chunk_id          VARCHAR2(256)  PATH '$.chunk_id',
                            crate_name        VARCHAR2(128)  PATH '$.crate_name',
                            file_path         VARCHAR2(512)  PATH '$.file_path',
                            error_signature   VARCHAR2(1024) PATH '$.error_signature',
                            patch_diff        CLOB           PATH '$.patch_diff',
                            lancedb_watermark VARCHAR2(128)  PATH '$.lancedb_watermark',
                            embedding_json    CLOB FORMAT JSON PATH '$.embedding'
                        )
                    ) jt
                ) LOOP
                    l_sync_status := hagibis_bridge_pkg.sync_vector_embeddings_ctx(
                        p_chunk_id          => rec.chunk_id,
                        p_embedding_json    => rec.embedding_json,
                        p_crate_name        => rec.crate_name,
                        p_file_path         => rec.file_path,
                        p_error_signature   => rec.error_signature,
                        p_patch_diff        => rec.patch_diff,
                        p_lancedb_watermark => rec.lancedb_watermark
                    );

                    l_last_chunk_id := rec.chunk_id;
                    l_last_vec      := TO_VECTOR(rec.embedding_json, 128, FLOAT32);
                    l_synced_cnt    := l_synced_cnt + 1;

                    APEX_JSON.OPEN_OBJECT;
                    APEX_JSON.WRITE('chunk_id', rec.chunk_id);
                    APEX_JSON.WRITE('sync_status', l_sync_status);
                    APEX_JSON.CLOSE_OBJECT;
                END LOOP;

                COMMIT;
                APEX_JSON.CLOSE_ARRAY;
                APEX_JSON.WRITE('total_synced', l_synced_cnt);

                APEX_JSON.OPEN_ARRAY('nearest_neighbors');
                IF l_last_chunk_id IS NOT NULL THEN
                    OPEN l_neighbor_cur FOR
                        SELECT
                            e.chunk_id,
                            e.crate_name,
                            ROUND(VECTOR_DISTANCE(e.embedding, l_last_vec, COSINE), 6) AS cosine_distance
                        FROM HGB_AST_VECTOR_EMBEDDINGS e
                        ORDER BY VECTOR_DISTANCE(e.embedding, l_last_vec, COSINE) ASC
                        FETCH FIRST 5 ROWS ONLY;

                    LOOP
                        FETCH l_neighbor_cur INTO l_n_chunk_id, l_n_crate, l_n_dist;
                        EXIT WHEN l_neighbor_cur%NOTFOUND;
                        APEX_JSON.OPEN_OBJECT;
                        APEX_JSON.WRITE('chunk_id', l_n_chunk_id);
                        APEX_JSON.WRITE('crate_name', l_n_crate);
                        APEX_JSON.WRITE('cosine_distance', l_n_dist);
                        APEX_JSON.CLOSE_OBJECT;
                    END LOOP;
                    CLOSE l_neighbor_cur;
                END IF;
                APEX_JSON.CLOSE_ARRAY;
                APEX_JSON.CLOSE_OBJECT;

                :status := 200;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    IF l_neighbor_cur%ISOPEN THEN CLOSE l_neighbor_cur; END IF;
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    -- =========================================================================
    -- 4. PID Predictive Governor Endpoint: hagibis/v1/pid-governor/ingest (GET & POST)
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'pid-governor/ingest',
        p_comments    => 'Ingest Holt-Winters EWMA PID predictive governor records (POST) and query time-series (GET)'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.v1',
        p_pattern        => 'pid-governor/ingest',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 100,
        p_source         => q'~
            SELECT
                p.event_id,
                p.tenant_id,
                p.target_id,
                p.raw_error_rate,
                p.ewma_smoothed_level,
                p.ewma_trend,
                p.forecast_1_step,
                p.pid_output,
                p.circuit_state,
                p.exhaustion_predicted,
                p.predicted_horizon_steps,
                p.alpha_param,
                p.beta_param,
                p.exhaustion_threshold,
                p.traceparent,
                TO_CHAR(SYS_EXTRACT_UTC(p.recorded_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS recorded_at_utc
            FROM HGB_PID_GOVERNOR_LOG p
            WHERE (:tenant_id IS NULL OR p.tenant_id = :tenant_id)
              AND (:target_id IS NULL OR p.target_id = :target_id)
              AND (:circuit_state IS NULL OR p.circuit_state = UPPER(:circuit_state))
              AND (:exhaustion_predicted IS NULL OR p.exhaustion_predicted = TO_NUMBER(:exhaustion_predicted))
            ORDER BY p.recorded_at DESC
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'pid-governor/ingest',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body          CLOB := :body_text;
                l_normalized    CLOB;
                l_ingested      PLS_INTEGER := 0;
                l_exhaust_cnt   PLS_INTEGER := 0;
                l_last_event_id VARCHAR2(64);
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"PID governor JSON payload is required"}');
                    RETURN;
                END IF;

                IF JSON_EXISTS(l_body, '$.items') THEN
                    l_normalized := JSON_QUERY(l_body, '$.items');
                ELSIF SUBSTR(LTRIM(DBMS_LOB.SUBSTR(l_body, 16, 1)), 1, 1) = '[' THEN
                    l_normalized := l_body;
                ELSE
                    l_normalized := '[' || l_body || ']';
                END IF;

                FOR rec IN (
                    SELECT
                        NVL(jt.event_id, RAWTOHEX(SYS_GUID()))                   AS event_id,
                        NVL(jt.tenant_id, 'default')                             AS tenant_id,
                        NVL(jt.target_id, 'hgb-node-01')                         AS target_id,
                        NVL(jt.raw_error_rate, 0)                                AS raw_error_rate,
                        NVL(jt.ewma_smoothed_level, NVL(jt.raw_error_rate, 0))   AS ewma_smoothed_level,
                        NVL(jt.ewma_trend, 0)                                    AS ewma_trend,
                        NVL(jt.forecast_1_step, NVL(jt.ewma_smoothed_level, 0))  AS forecast_1_step,
                        NVL(jt.pid_output, 0)                                    AS pid_output,
                        UPPER(NVL(jt.circuit_state, 'CLOSED'))                   AS circuit_state,
                        CASE
                            WHEN UPPER(NVL(jt.exhaustion_flag_raw, '0')) IN ('1', 'TRUE', 'Y') THEN 1
                            ELSE 0
                        END                                                      AS exhaustion_predicted,
                        jt.predicted_horizon_steps                               AS predicted_horizon_steps,
                        NVL(jt.alpha_param, 0.30)                                AS alpha_param,
                        NVL(jt.beta_param, 0.15)                                 AS beta_param,
                        NVL(jt.exhaustion_threshold, 0.85)                       AS exhaustion_threshold,
                        jt.traceparent                                           AS traceparent
                    FROM JSON_TABLE(
                        l_normalized,
                        '$[*]'
                        COLUMNS (
                            event_id                VARCHAR2(64)  PATH '$.event_id',
                            tenant_id               VARCHAR2(128) PATH '$.tenant_id',
                            target_id               VARCHAR2(128) PATH '$.target_id',
                            raw_error_rate          NUMBER        PATH '$.raw_error_rate',
                            ewma_smoothed_level     NUMBER        PATH '$.ewma_smoothed_level',
                            ewma_trend              NUMBER        PATH '$.ewma_trend',
                            forecast_1_step         NUMBER        PATH '$.forecast_1_step',
                            pid_output              NUMBER        PATH '$.pid_output',
                            circuit_state           VARCHAR2(32)  PATH '$.circuit_state',
                            exhaustion_flag_raw     VARCHAR2(16)  PATH '$.exhaustion_predicted',
                            predicted_horizon_steps NUMBER        PATH '$.predicted_horizon_steps',
                            alpha_param             NUMBER        PATH '$.alpha_param',
                            beta_param              NUMBER        PATH '$.beta_param',
                            exhaustion_threshold    NUMBER        PATH '$.exhaustion_threshold',
                            traceparent             VARCHAR2(128) PATH '$.traceparent'
                        )
                    ) jt
                ) LOOP
                    INSERT INTO HGB_PID_GOVERNOR_LOG (
                        event_id, tenant_id, target_id, raw_error_rate,
                        ewma_smoothed_level, ewma_trend, forecast_1_step, pid_output,
                        circuit_state, exhaustion_predicted, predicted_horizon_steps,
                        alpha_param, beta_param, exhaustion_threshold, traceparent
                    ) VALUES (
                        rec.event_id, rec.tenant_id, rec.target_id, rec.raw_error_rate,
                        rec.ewma_smoothed_level, rec.ewma_trend, rec.forecast_1_step, rec.pid_output,
                        rec.circuit_state, rec.exhaustion_predicted, rec.predicted_horizon_steps,
                        rec.alpha_param, rec.beta_param, rec.exhaustion_threshold, rec.traceparent
                    );
                    l_last_event_id := rec.event_id;
                    l_ingested      := l_ingested + 1;
                    IF rec.exhaustion_predicted = 1 THEN
                        l_exhaust_cnt := l_exhaust_cnt + 1;
                    END IF;
                END LOOP;

                COMMIT;

                :status := 201;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'ingested');
                APEX_JSON.WRITE('records_ingested', l_ingested);
                APEX_JSON.WRITE('exhaustion_alerts', l_exhaust_cnt);
                APEX_JSON.WRITE('latest_event_id', l_last_event_id);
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
    -- 5. Firecracker MicroVM Lifecycle Endpoint: hagibis/v1/microvms/lifecycle (GET & POST)
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'microvms/lifecycle',
        p_comments    => 'Upsert Firecracker MicroVM lifecycle states (POST) and query active fleet (GET)'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.v1',
        p_pattern        => 'microvms/lifecycle',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 100,
        p_source         => q'~
            SELECT
                m.vm_id,
                m.tenant_id,
                m.node_id,
                m.isolation_backend,
                m.lifecycle_state,
                m.previous_state,
                m.status,
                m.vcpu_count,
                m.mem_size_mib,
                m.boot_latency_ms,
                m.seccomp_profile,
                m.jail_socket_path,
                m.snapshot_id,
                m.last_error,
                JSON_SERIALIZE(m.metadata RETURNING CLOB) AS metadata_json,
                TO_CHAR(SYS_EXTRACT_UTC(m.created_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS created_at_utc,
                TO_CHAR(SYS_EXTRACT_UTC(m.updated_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS updated_at_utc
            FROM HGB_MICROVM_LIFECYCLES m
            WHERE (:tenant_id IS NULL OR m.tenant_id = :tenant_id)
              AND (:node_id IS NULL OR m.node_id = :node_id)
              AND (:status IS NULL OR m.status = UPPER(:status))
              AND (:lifecycle_state IS NULL OR m.lifecycle_state = UPPER(:lifecycle_state))
            ORDER BY m.updated_at DESC
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'microvms/lifecycle',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body       CLOB := :body_text;
                l_normalized CLOB;
                l_upserted   PLS_INTEGER := 0;
                l_last_vm    VARCHAR2(128);
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"MicroVM lifecycle JSON payload is required"}');
                    RETURN;
                END IF;

                IF JSON_EXISTS(l_body, '$.items') THEN
                    l_normalized := JSON_QUERY(l_body, '$.items');
                ELSIF SUBSTR(LTRIM(DBMS_LOB.SUBSTR(l_body, 16, 1)), 1, 1) = '[' THEN
                    l_normalized := l_body;
                ELSE
                    l_normalized := '[' || l_body || ']';
                END IF;

                FOR rec IN (
                    SELECT
                        NVL(jt.vm_id, 'fc-vm-' || LOWER(RAWTOHEX(SYS_GUID())))     AS vm_id,
                        NVL(jt.tenant_id, 'default')                               AS tenant_id,
                        NVL(jt.node_id, 'hgb-node-01')                             AS node_id,
                        NVL(jt.isolation_backend, 'FIRECRACKER_KVM')               AS isolation_backend,
                        UPPER(NVL(jt.lifecycle_state, NVL(jt.status, 'RUNNING')))  AS lifecycle_state,
                        UPPER(NVL(jt.status, NVL(jt.lifecycle_state, 'RUNNING')))  AS status,
                        GREATEST(1, NVL(jt.vcpu_count, 2))                         AS vcpu_count,
                        GREATEST(128, NVL(jt.mem_size_mib, 512))                   AS mem_size_mib,
                        GREATEST(0, NVL(jt.boot_latency_ms, 0))                    AS boot_latency_ms,
                        NVL(jt.seccomp_profile, 'seccomp-firecracker-strict-v2')   AS seccomp_profile,
                        jt.jail_socket_path                                        AS jail_socket_path,
                        jt.snapshot_id                                             AS snapshot_id,
                        jt.last_error                                              AS last_error,
                        NVL(jt.metadata_json, '{}')                                AS metadata_json
                    FROM JSON_TABLE(
                        l_normalized,
                        '$[*]'
                        COLUMNS (
                            vm_id             VARCHAR2(128) PATH '$.vm_id',
                            tenant_id         VARCHAR2(128) PATH '$.tenant_id',
                            node_id           VARCHAR2(128) PATH '$.node_id',
                            isolation_backend VARCHAR2(64)  PATH '$.isolation_backend',
                            lifecycle_state   VARCHAR2(32)  PATH '$.lifecycle_state',
                            status            VARCHAR2(32)  PATH '$.status',
                            vcpu_count        NUMBER        PATH '$.vcpu_count',
                            mem_size_mib      NUMBER        PATH '$.mem_size_mib',
                            boot_latency_ms   NUMBER        PATH '$.boot_latency_ms',
                            seccomp_profile   VARCHAR2(128) PATH '$.seccomp_profile',
                            jail_socket_path  VARCHAR2(512) PATH '$.jail_socket_path',
                            snapshot_id       VARCHAR2(128) PATH '$.snapshot_id',
                            last_error        VARCHAR2(2000) PATH '$.last_error',
                            metadata_json     CLOB FORMAT JSON PATH '$.metadata'
                        )
                    ) jt
                ) LOOP
                    MERGE INTO HGB_MICROVM_LIFECYCLES dst
                    USING (SELECT rec.vm_id AS vm_id FROM DUAL) src
                    ON (dst.vm_id = src.vm_id)
                    WHEN MATCHED THEN
                        UPDATE SET
                            dst.tenant_id         = rec.tenant_id,
                            dst.node_id           = rec.node_id,
                            dst.isolation_backend = rec.isolation_backend,
                            dst.previous_state    = dst.lifecycle_state,
                            dst.lifecycle_state   = rec.lifecycle_state,
                            dst.status            = rec.status,
                            dst.vcpu_count        = rec.vcpu_count,
                            dst.mem_size_mib      = rec.mem_size_mib,
                            dst.boot_latency_ms   = rec.boot_latency_ms,
                            dst.seccomp_profile   = rec.seccomp_profile,
                            dst.jail_socket_path  = NVL(rec.jail_socket_path, dst.jail_socket_path),
                            dst.snapshot_id       = NVL(rec.snapshot_id, dst.snapshot_id),
                            dst.last_error        = rec.last_error,
                            dst.metadata          = JSON(rec.metadata_json),
                            dst.updated_at        = SYSTIMESTAMP
                    WHEN NOT MATCHED THEN
                        INSERT (
                            vm_id, tenant_id, node_id, isolation_backend,
                            lifecycle_state, previous_state, status,
                            vcpu_count, mem_size_mib, boot_latency_ms,
                            seccomp_profile, jail_socket_path, snapshot_id,
                            last_error, metadata
                        ) VALUES (
                            rec.vm_id, rec.tenant_id, rec.node_id, rec.isolation_backend,
                            rec.lifecycle_state, NULL, rec.status,
                            rec.vcpu_count, rec.mem_size_mib, rec.boot_latency_ms,
                            rec.seccomp_profile, rec.jail_socket_path, rec.snapshot_id,
                            rec.last_error, JSON(rec.metadata_json)
                        );
                    l_last_vm  := rec.vm_id;
                    l_upserted := l_upserted + 1;
                END LOOP;

                COMMIT;

                :status := 200;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'upserted');
                APEX_JSON.WRITE('vms_upserted', l_upserted);
                APEX_JSON.WRITE('latest_vm_id', l_last_vm);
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
    -- 6. Self-Healing Audit Trail Endpoint: hagibis/v1/self-healing/audit (GET & POST)
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'self-healing/audit',
        p_comments    => 'Record autonomous AST healing & compilation outcomes (POST) and query audit trail (GET)'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.v1',
        p_pattern        => 'self-healing/audit',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 50,
        p_source         => q'~
            SELECT
                a.audit_id,
                a.tenant_id,
                a.repo_id,
                a.crate_name,
                a.file_path,
                a.compiler_error_code,
                a.error_signature,
                a.ast_diff,
                a.patch_status,
                a.attempts_count,
                a.first_green_flag,
                a.success_rate_pct,
                a.compile_latency_ms,
                a.microvm_id,
                a.operator_id,
                a.copilot_correlation_id,
                a.traceparent,
                a.blake3_patch_digest,
                TO_CHAR(SYS_EXTRACT_UTC(a.recorded_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS recorded_at_utc,
                TO_CHAR(SYS_EXTRACT_UTC(a.updated_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS updated_at_utc
            FROM HGB_SELF_HEALING_AUDIT a
            WHERE (:tenant_id IS NULL OR a.tenant_id = :tenant_id)
              AND (:crate_name IS NULL OR a.crate_name = :crate_name)
              AND (:compiler_error_code IS NULL OR a.compiler_error_code = :compiler_error_code)
              AND (:patch_status IS NULL OR a.patch_status = UPPER(:patch_status))
              AND (:copilot_correlation_id IS NULL OR a.copilot_correlation_id = :copilot_correlation_id)
            ORDER BY a.recorded_at DESC
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'self-healing/audit',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body          CLOB := :body_text;
                l_normalized    CLOB;
                l_recorded      PLS_INTEGER := 0;
                l_last_audit_id VARCHAR2(64);
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"Self-healing audit JSON payload is required"}');
                    RETURN;
                END IF;

                IF JSON_EXISTS(l_body, '$.items') THEN
                    l_normalized := JSON_QUERY(l_body, '$.items');
                ELSIF SUBSTR(LTRIM(DBMS_LOB.SUBSTR(l_body, 16, 1)), 1, 1) = '[' THEN
                    l_normalized := l_body;
                ELSE
                    l_normalized := '[' || l_body || ']';
                END IF;

                FOR rec IN (
                    SELECT
                        NVL(jt.audit_id, RAWTOHEX(SYS_GUID()))             AS audit_id,
                        NVL(jt.tenant_id, 'default')                       AS tenant_id,
                        NVL(jt.repo_id, 'hagibis')                         AS repo_id,
                        NVL(jt.crate_name, 'hagibis-core')                 AS crate_name,
                        jt.file_path                                       AS file_path,
                        jt.compiler_error_code                             AS compiler_error_code,
                        jt.error_signature                                 AS error_signature,
                        jt.ast_diff                                        AS ast_diff,
                        UPPER(NVL(jt.patch_status, 'PROPOSED'))            AS patch_status,
                        GREATEST(1, NVL(jt.attempts_count, 1))             AS attempts_count,
                        CASE
                            WHEN UPPER(NVL(jt.first_green_raw, '0')) IN ('1', 'TRUE', 'Y') THEN 1
                            ELSE 0
                        END                                                AS first_green_flag,
                        LEAST(100, GREATEST(0, NVL(jt.success_rate_pct, 0))) AS success_rate_pct,
                        GREATEST(0, NVL(jt.compile_latency_ms, 0))         AS compile_latency_ms,
                        jt.microvm_id                                      AS microvm_id,
                        NVL(jt.operator_id, 'ords-api')                    AS operator_id,
                        jt.copilot_correlation_id                          AS copilot_correlation_id,
                        jt.traceparent                                     AS traceparent,
                        jt.blake3_patch_digest                             AS blake3_patch_digest,
                        NVL(jt.metadata_json, '{}')                        AS metadata_json
                    FROM JSON_TABLE(
                        l_normalized,
                        '$[*]'
                        COLUMNS (
                            audit_id               VARCHAR2(64)   PATH '$.audit_id',
                            tenant_id              VARCHAR2(128)  PATH '$.tenant_id',
                            repo_id                VARCHAR2(256)  PATH '$.repo_id',
                            crate_name             VARCHAR2(128)  PATH '$.crate_name',
                            file_path              VARCHAR2(512)  PATH '$.file_path',
                            compiler_error_code    VARCHAR2(32)   PATH '$.compiler_error_code',
                            error_signature        VARCHAR2(1024) PATH '$.error_signature',
                            ast_diff               CLOB           PATH '$.ast_diff',
                            patch_status           VARCHAR2(32)   PATH '$.patch_status',
                            attempts_count         NUMBER         PATH '$.attempts_count',
                            first_green_raw        VARCHAR2(16)   PATH '$.first_green_flag',
                            success_rate_pct       NUMBER         PATH '$.success_rate_pct',
                            compile_latency_ms     NUMBER         PATH '$.compile_latency_ms',
                            microvm_id             VARCHAR2(128)  PATH '$.microvm_id',
                            operator_id            VARCHAR2(128)  PATH '$.operator_id',
                            copilot_correlation_id VARCHAR2(128)  PATH '$.copilot_correlation_id',
                            traceparent            VARCHAR2(128)  PATH '$.traceparent',
                            blake3_patch_digest    VARCHAR2(64)   PATH '$.blake3_patch_digest',
                            metadata_json          CLOB FORMAT JSON PATH '$.metadata'
                        )
                    ) jt
                ) LOOP
                    MERGE INTO HGB_SELF_HEALING_AUDIT dst
                    USING (SELECT rec.audit_id AS audit_id FROM DUAL) src
                    ON (dst.audit_id = src.audit_id)
                    WHEN MATCHED THEN
                        UPDATE SET
                            dst.patch_status           = rec.patch_status,
                            dst.ast_diff               = NVL(rec.ast_diff, dst.ast_diff),
                            dst.attempts_count         = rec.attempts_count,
                            dst.first_green_flag       = rec.first_green_flag,
                            dst.success_rate_pct       = rec.success_rate_pct,
                            dst.compile_latency_ms     = rec.compile_latency_ms,
                            dst.microvm_id             = NVL(rec.microvm_id, dst.microvm_id),
                            dst.copilot_correlation_id = NVL(rec.copilot_correlation_id, dst.copilot_correlation_id),
                            dst.blake3_patch_digest    = NVL(rec.blake3_patch_digest, dst.blake3_patch_digest),
                            dst.metadata               = JSON(rec.metadata_json),
                            dst.updated_at             = SYSTIMESTAMP
                    WHEN NOT MATCHED THEN
                        INSERT (
                            audit_id, tenant_id, repo_id, crate_name, file_path,
                            compiler_error_code, error_signature, ast_diff, patch_status,
                            attempts_count, first_green_flag, success_rate_pct, compile_latency_ms,
                            microvm_id, operator_id, copilot_correlation_id, traceparent,
                            blake3_patch_digest, metadata
                        ) VALUES (
                            rec.audit_id, rec.tenant_id, rec.repo_id, rec.crate_name, rec.file_path,
                            rec.compiler_error_code, rec.error_signature, rec.ast_diff, rec.patch_status,
                            rec.attempts_count, rec.first_green_flag, rec.success_rate_pct, rec.compile_latency_ms,
                            rec.microvm_id, rec.operator_id, rec.copilot_correlation_id, rec.traceparent,
                            rec.blake3_patch_digest, JSON(rec.metadata_json)
                        );
                    l_last_audit_id := rec.audit_id;
                    l_recorded      := l_recorded + 1;
                END LOOP;

                COMMIT;

                :status := 201;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'recorded');
                APEX_JSON.WRITE('audits_recorded', l_recorded);
                APEX_JSON.WRITE('latest_audit_id', l_last_audit_id);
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
    -- 7. Copilot Swarm Correlation Report: hagibis/v1/copilot/report (GET)
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'copilot/report',
        p_comments    => 'Joins HGB_EXECUTION_TELEMETRY, HGB_PID_GOVERNOR_LOG, HGB_MICROVM_LIFECYCLES, and HGB_SELF_HEALING_AUDIT for Copilot Swarm correlation'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'copilot/report',
        p_method      => 'GET',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_tenant_id         VARCHAR2(128) := :tenant_id;
                l_node_id           VARCHAR2(128) := :node_id;
                l_crate_name        VARCHAR2(128) := :crate_name;
                l_tel_samples       NUMBER := 0;
                l_avg_cpu           NUMBER := 0;
                l_avg_npu_us        NUMBER := 0;
                l_avg_disk_pct      NUMBER := 0;
                l_max_p99_ms        NUMBER := 0;
                l_pid_events        NUMBER := 0;
                l_exhaust_alerts    NUMBER := 0;
                l_peak_forecast     NUMBER := 0;
                l_total_vms         NUMBER := 0;
                l_active_vms        NUMBER := 0;
                l_avg_boot_ms       NUMBER := 0;
                l_total_audits      NUMBER := 0;
                l_green_audits      NUMBER := 0;
                l_avg_success_pct   NUMBER := 0;
            BEGIN
                SELECT
                    COUNT(*),
                    NVL(ROUND(AVG(cpu_load_pct), 2), 0),
                    NVL(ROUND(AVG(mojo_npu_latency_us), 2), 0),
                    NVL(ROUND(AVG(disk_usage_pct), 2), 0),
                    NVL(ROUND(MAX(p99_ms), 3), 0)
                INTO
                    l_tel_samples,
                    l_avg_cpu,
                    l_avg_npu_us,
                    l_avg_disk_pct,
                    l_max_p99_ms
                FROM HGB_EXECUTION_TELEMETRY
                WHERE (l_tenant_id IS NULL OR tenant_id = l_tenant_id)
                  AND (l_node_id IS NULL OR node_id = l_node_id);

                SELECT
                    COUNT(*),
                    NVL(SUM(exhaustion_predicted), 0),
                    NVL(ROUND(MAX(forecast_1_step), 6), 0)
                INTO
                    l_pid_events,
                    l_exhaust_alerts,
                    l_peak_forecast
                FROM HGB_PID_GOVERNOR_LOG
                WHERE (l_tenant_id IS NULL OR tenant_id = l_tenant_id)
                  AND (l_node_id IS NULL OR target_id = l_node_id);

                SELECT
                    COUNT(*),
                    NVL(SUM(CASE WHEN status != 'TERMINATED' THEN 1 ELSE 0 END), 0),
                    NVL(ROUND(AVG(boot_latency_ms), 3), 0)
                INTO
                    l_total_vms,
                    l_active_vms,
                    l_avg_boot_ms
                FROM HGB_MICROVM_LIFECYCLES
                WHERE (l_tenant_id IS NULL OR tenant_id = l_tenant_id)
                  AND (l_node_id IS NULL OR node_id = l_node_id);

                SELECT
                    COUNT(*),
                    NVL(SUM(CASE WHEN patch_status IN ('VERIFIED_GREEN', 'APPLIED') THEN 1 ELSE 0 END), 0),
                    NVL(ROUND(AVG(success_rate_pct), 2), 0)
                INTO
                    l_total_audits,
                    l_green_audits,
                    l_avg_success_pct
                FROM HGB_SELF_HEALING_AUDIT
                WHERE (l_tenant_id IS NULL OR tenant_id = l_tenant_id)
                  AND (l_crate_name IS NULL OR crate_name = l_crate_name);

                :status := 200;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'ok');
                APEX_JSON.WRITE('generated_at_utc', TO_CHAR(SYS_EXTRACT_UTC(SYSTIMESTAMP), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"'));

                APEX_JSON.OPEN_OBJECT('telemetry_summary');
                APEX_JSON.WRITE('sample_count', l_tel_samples);
                APEX_JSON.WRITE('avg_cpu_load_pct', l_avg_cpu);
                APEX_JSON.WRITE('avg_mojo_npu_latency_us', l_avg_npu_us);
                APEX_JSON.WRITE('avg_disk_usage_pct', l_avg_disk_pct);
                APEX_JSON.WRITE('max_p99_ms', l_max_p99_ms);
                APEX_JSON.CLOSE_OBJECT;

                APEX_JSON.OPEN_OBJECT('pid_governor_summary');
                APEX_JSON.WRITE('event_count', l_pid_events);
                APEX_JSON.WRITE('exhaustion_alerts', l_exhaust_alerts);
                APEX_JSON.WRITE('peak_forecast_1_step', l_peak_forecast);
                APEX_JSON.CLOSE_OBJECT;

                APEX_JSON.OPEN_OBJECT('microvm_lifecycle_summary');
                APEX_JSON.WRITE('total_vms', l_total_vms);
                APEX_JSON.WRITE('active_vms', l_active_vms);
                APEX_JSON.WRITE('avg_boot_latency_ms', l_avg_boot_ms);
                APEX_JSON.CLOSE_OBJECT;

                APEX_JSON.OPEN_OBJECT('self_healing_summary');
                APEX_JSON.WRITE('total_audits', l_total_audits);
                APEX_JSON.WRITE('verified_or_applied_count', l_green_audits);
                APEX_JSON.WRITE('avg_success_rate_pct', l_avg_success_pct);
                APEX_JSON.CLOSE_OBJECT;

                APEX_JSON.OPEN_ARRAY('correlated_incidents');
                FOR rec IN (
                    SELECT
                        a.audit_id,
                        a.crate_name,
                        a.compiler_error_code,
                        a.patch_status,
                        a.success_rate_pct,
                        a.copilot_correlation_id,
                        m.vm_id,
                        m.lifecycle_state                                                AS vm_lifecycle_state,
                        m.vcpu_count                                                     AS vm_vcpu_count,
                        m.mem_size_mib                                                   AS vm_mem_size_mib,
                        t.node_id                                                        AS telemetry_node_id,
                        t.cpu_load_pct                                                   AS latest_cpu_load_pct,
                        t.mojo_npu_latency_us                                            AS latest_mojo_npu_latency_us,
                        t.p99_ms                                                         AS latest_p99_ms,
                        p.circuit_state                                                  AS pid_circuit_state,
                        p.ewma_smoothed_level                                            AS pid_ewma_level,
                        p.forecast_1_step                                                AS pid_forecast_1_step,
                        p.exhaustion_predicted                                           AS pid_exhaustion_predicted,
                        TO_CHAR(SYS_EXTRACT_UTC(a.recorded_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS audit_recorded_at_utc
                    FROM HGB_SELF_HEALING_AUDIT a
                    LEFT JOIN HGB_MICROVM_LIFECYCLES m
                        ON m.vm_id = a.microvm_id
                    LEFT JOIN (
                        SELECT
                            et.*,
                            ROW_NUMBER() OVER (PARTITION BY et.node_id ORDER BY et.recorded_at DESC) AS rn
                        FROM HGB_EXECUTION_TELEMETRY et
                    ) t
                        ON t.node_id = NVL(m.node_id, 'hgb-node-01') AND t.rn = 1
                    LEFT JOIN (
                        SELECT
                            pg.*,
                            ROW_NUMBER() OVER (PARTITION BY pg.target_id ORDER BY pg.recorded_at DESC) AS rn
                        FROM HGB_PID_GOVERNOR_LOG pg
                    ) p
                        ON p.target_id IN (a.crate_name, NVL(m.node_id, 'hgb-node-01')) AND p.rn = 1
                    WHERE (l_tenant_id IS NULL OR a.tenant_id = l_tenant_id)
                      AND (l_crate_name IS NULL OR a.crate_name = l_crate_name)
                    ORDER BY a.recorded_at DESC
                    FETCH FIRST 20 ROWS ONLY
                ) LOOP
                    APEX_JSON.OPEN_OBJECT;
                    APEX_JSON.WRITE('audit_id', rec.audit_id);
                    APEX_JSON.WRITE('crate_name', rec.crate_name);
                    APEX_JSON.WRITE('compiler_error_code', rec.compiler_error_code);
                    APEX_JSON.WRITE('patch_status', rec.patch_status);
                    APEX_JSON.WRITE('success_rate_pct', rec.success_rate_pct);
                    APEX_JSON.WRITE('copilot_correlation_id', rec.copilot_correlation_id);
                    APEX_JSON.WRITE('vm_id', rec.vm_id);
                    APEX_JSON.WRITE('vm_lifecycle_state', rec.vm_lifecycle_state);
                    APEX_JSON.WRITE('vm_vcpu_count', rec.vm_vcpu_count);
                    APEX_JSON.WRITE('vm_mem_size_mib', rec.vm_mem_size_mib);
                    APEX_JSON.WRITE('telemetry_node_id', rec.telemetry_node_id);
                    APEX_JSON.WRITE('latest_cpu_load_pct', rec.latest_cpu_load_pct);
                    APEX_JSON.WRITE('latest_mojo_npu_latency_us', rec.latest_mojo_npu_latency_us);
                    APEX_JSON.WRITE('latest_p99_ms', rec.latest_p99_ms);
                    APEX_JSON.WRITE('pid_circuit_state', rec.pid_circuit_state);
                    APEX_JSON.WRITE('pid_ewma_level', rec.pid_ewma_level);
                    APEX_JSON.WRITE('pid_forecast_1_step', rec.pid_forecast_1_step);
                    APEX_JSON.WRITE('pid_exhaustion_predicted', NVL(rec.pid_exhaustion_predicted, 0) = 1);
                    APEX_JSON.WRITE('audit_recorded_at_utc', rec.audit_recorded_at_utc);
                    APEX_JSON.CLOSE_OBJECT;
                END LOOP;
                APEX_JSON.CLOSE_ARRAY;

                APEX_JSON.CLOSE_OBJECT;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    :status := 500;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    -- =========================================================================
    -- 8. Natural-Language MCP Query Bridge: hagibis/v1/mcp/nl-query (POST)
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'mcp/nl-query',
        p_comments    => 'Executes allowlisted parameterized NL-MCP queries via HAGIBIS_BRIDGE.EXECUTE_NL_MCP_QUERY'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'mcp/nl-query',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body        CLOB := :body_text;
                l_req_obj     JSON_OBJECT_T;
                l_nl_prompt   VARCHAR2(4000);
                l_tenant_id   VARCHAR2(128) := 'default';
                l_max_rows    PLS_INTEGER   := 25;
                l_result_clob CLOB;
                l_offset      INTEGER := 1;
                l_total_len   INTEGER := 0;
                l_chunk_len   INTEGER := 32000;
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"JSON request body with nl_prompt is required"}');
                    RETURN;
                END IF;

                l_req_obj := JSON_OBJECT_T.PARSE(l_body);
                IF l_req_obj.HAS('nl_prompt') THEN
                    l_nl_prompt := l_req_obj.GET_STRING('nl_prompt');
                ELSIF l_req_obj.HAS('prompt') THEN
                    l_nl_prompt := l_req_obj.GET_STRING('prompt');
                END IF;

                IF l_nl_prompt IS NULL OR LENGTH(TRIM(l_nl_prompt)) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"nl_prompt must not be empty"}');
                    RETURN;
                END IF;

                IF l_req_obj.HAS('tenant_id') AND l_req_obj.GET_STRING('tenant_id') IS NOT NULL THEN
                    l_tenant_id := l_req_obj.GET_STRING('tenant_id');
                END IF;

                IF l_req_obj.HAS('max_rows') THEN
                    l_max_rows := LEAST(GREATEST(TRUNC(NVL(l_req_obj.GET_NUMBER('max_rows'), 25)), 1), 100);
                END IF;

                l_result_clob := HAGIBIS_BRIDGE.EXECUTE_NL_MCP_QUERY(
                    p_nl_prompt => l_nl_prompt,
                    p_tenant_id => l_tenant_id,
                    p_max_rows  => l_max_rows
                );

                :status := 200;
                l_total_len := NVL(DBMS_LOB.GETLENGTH(l_result_clob), 0);
                IF l_total_len = 0 THEN
                    HTP.P('{}');
                ELSE
                    WHILE l_offset <= l_total_len LOOP
                        HTP.PRN(DBMS_LOB.SUBSTR(l_result_clob, l_chunk_len, l_offset));
                        l_offset := l_offset + l_chunk_len;
                    END LOOP;
                END IF;
            EXCEPTION
                WHEN HAGIBIS_BRIDGE.EX_INVALID_BRIDGE_ARGUMENT THEN
                    :status := 400;
                    HTP.P('{"status":"rejected","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
                WHEN OTHERS THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    COMMIT;
END;
/
