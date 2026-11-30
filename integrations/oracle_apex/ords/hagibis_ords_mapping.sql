-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle REST Data Services (ORDS) Mapping
-- File: integrations/oracle_apex/ords/hagibis_ords_mapping.sql
-- Module: hagibis.v1 (p_base_path => 'hagibis/v1/')
-- Target: Oracle ORDS 23.x / 24.x on Oracle Autonomous Database 23ai
-- Description:
--   Production ORDS REST module wiring:
--     - telemetry/ingest (POST & GET): JSON_TABLE ingestion & stream query
--     - jobs/trigger     (POST):       JSON_TABLE parse + atomic audit + bridge dispatch
--     - vectors/sync     (POST):       JSON_TABLE parse + 23ai VECTOR MERGE & cosine cursor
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

    COMMIT;
END;
/
