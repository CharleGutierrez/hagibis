-- =============================================================================
-- Hagibis Enterprise Control Plane - Power Platform <-> Oracle APEX ORDS Module
-- File: integrations/oracle_apex/ords/hagibis_ords_power_platform_bridge.sql
-- Module: hagibis.powerplatform.v1 (Base Path: /v1/power-platform/)
-- Target: Oracle Database 23ai + ORDS 23.x / 24.x
-- Endpoints exposed for Power Platform Custom Connector ingestion:
--   - GET  / POST /ords/hagibis/v1/power-platform/events
--   - GET  / POST /ords/hagibis/v1/power-platform/approvals
--   - POST        /ords/hagibis/v1/power-platform/workflow-trigger
--   - POST        /ords/hagibis/v1/power-platform/outbox/replay
--   - GET  / PUT  /ords/hagibis/v1/power-platform/circuit-state
--   - GET  / POST /ords/hagibis/v1/power-platform/otel/office365-events
--   - GET  / POST /ords/hagibis/v1/power-platform/otel/oss-office-events
-- =============================================================================

SET DEFINE OFF;
WHENEVER SQLERROR CONTINUE;

BEGIN
    ORDS.ENABLE_SCHEMA(
        p_enabled             => TRUE,
        p_schema              => SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'),
        p_url_mapping_type    => 'BASE_PATH',
        p_url_mapping_pattern => LOWER(SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')),
        p_auto_rest_auth      => FALSE
    );

    BEGIN
        ORDS.DELETE_MODULE(p_module_name => 'hagibis.powerplatform.v1');
    EXCEPTION
        WHEN OTHERS THEN NULL;
    END;

    ORDS.DEFINE_MODULE(
        p_module_name    => 'hagibis.powerplatform.v1',
        p_base_path      => '/v1/power-platform/',
        p_items_per_page => 50,
        p_status         => 'PUBLISHED',
        p_comments       => 'Bidirectional Microsoft Power Platform Custom Connector <-> Oracle APEX ORDS Bridge'
    );

    -- =========================================================================
    -- 1. Bidirectional Outbox Events: GET & POST events
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'events',
        p_comments    => 'Query and ingest bidirectional Power Platform <-> Oracle APEX events'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.powerplatform.v1',
        p_pattern        => 'events',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 50,
        p_source         => q'~
            SELECT
                outbox_id,
                correlation_id,
                idempotency_key,
                tenant_id,
                flow_name,
                event_type,
                traceparent,
                status,
                retry_count,
                last_http_status,
                last_error,
                TO_CHAR(SYS_EXTRACT_UTC(created_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS created_at_utc,
                TO_CHAR(SYS_EXTRACT_UTC(delivered_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS delivered_at_utc
            FROM HGB_POWER_PLATFORM_OUTBOX
            WHERE (:tenant_id IS NULL OR tenant_id = :tenant_id)
              AND (:status IS NULL OR status = UPPER(:status))
            ORDER BY created_at DESC
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'events',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body          CLOB := :body_text;
                l_req           JSON_OBJECT_T;
                l_flow_name     VARCHAR2(128) := 'hagibis_power_automate_flow';
                l_event_type    VARCHAR2(64)  := 'power_apex_sync';
                l_corr_id       VARCHAR2(128);
                l_tenant_id     VARCHAR2(128) := 'default';
                l_traceparent   VARCHAR2(128);
                l_outbox_id     VARCHAR2(64);
            BEGIN
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"JSON event payload required"}');
                    RETURN;
                END IF;

                l_req         := JSON_OBJECT_T.PARSE(l_body);
                l_corr_id     := NVL(l_req.GET_STRING('correlation_id'), RAWTOHEX(SYS_GUID()));
                l_tenant_id   := NVL(l_req.GET_STRING('tenant_id'), 'default');
                l_flow_name   := NVL(l_req.GET_STRING('flow_name'), l_flow_name);
                l_event_type  := NVL(l_req.GET_STRING('event_type'), l_event_type);
                l_traceparent := HGB_POWER_PLATFORM_PKG.NEXT_TRACEPARENT(
                    NVL(l_req.GET_STRING('traceparent'), OWA_UTIL.GET_CGI_ENV('HTTP_TRACEPARENT'))
                );

                INSERT INTO HGB_POWER_PLATFORM_OUTBOX (
                    correlation_id, idempotency_key, tenant_id, flow_name, event_type,
                    traceparent, payload_json, status
                ) VALUES (
                    l_corr_id,
                    NVL(l_req.GET_STRING('idempotency_key'), l_corr_id),
                    l_tenant_id,
                    l_flow_name,
                    l_event_type,
                    l_traceparent,
                    JSON(l_body),
                    'QUEUED'
                )
                RETURNING outbox_id INTO l_outbox_id;

                COMMIT;
                :status := 201;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'accepted');
                APEX_JSON.WRITE('outbox_id', l_outbox_id);
                APEX_JSON.WRITE('correlation_id', l_corr_id);
                APEX_JSON.WRITE('traceparent', l_traceparent);
                APEX_JSON.CLOSE_OBJECT;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN DUP_VAL_ON_INDEX THEN
                    :status := 200;
                    HTP.P('{"status":"deduplicated","message":"Idempotent event already recorded"}');
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    -- =========================================================================
    -- 2. Teams Adaptive Card Approvals & Callbacks: GET & POST approvals
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'approvals',
        p_comments    => 'Record and audit Power Platform Adaptive Card HITL approvals'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.powerplatform.v1',
        p_pattern        => 'approvals',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 50,
        p_source         => q'~
            SELECT
                callback_id,
                correlation_id,
                flow_run_id,
                tenant_id,
                card_action,
                operator_id,
                replay_nonce,
                signature_verified,
                traceparent,
                TO_CHAR(SYS_EXTRACT_UTC(received_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS received_at_utc
            FROM HGB_POWER_PLATFORM_CALLBACKS
            WHERE (:correlation_id IS NULL OR correlation_id = :correlation_id)
            ORDER BY received_at DESC
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'approvals',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body      CLOB := :body_text;
                l_req       JSON_OBJECT_T;
                l_res_json  CLOB;
                l_tp        VARCHAR2(128);
            BEGIN
                l_req := JSON_OBJECT_T.PARSE(l_body);
                l_tp  := NVL(l_req.GET_STRING('traceparent'), OWA_UTIL.GET_CGI_ENV('HTTP_TRACEPARENT'));

                l_res_json := HGB_POWER_PLATFORM_PKG.RECORD_POWER_CALLBACK(
                    p_correlation_id  => NVL(l_req.GET_STRING('correlation_id'), RAWTOHEX(SYS_GUID())),
                    p_flow_run_id     => l_req.GET_STRING('flow_run_id'),
                    p_card_action     => NVL(l_req.GET_STRING('card_action'), 'approve_and_sync'),
                    p_operator_id     => NVL(l_req.GET_STRING('operator_id'), 'power-automate-operator'),
                    p_replay_nonce    => NVL(l_req.GET_STRING('nonce'), RAWTOHEX(SYS_GUID())),
                    p_signature_valid => CASE WHEN l_req.HAS('signature_verified') AND NOT l_req.GET_BOOLEAN('signature_verified') THEN 0 ELSE 1 END,
                    p_traceparent     => l_tp,
                    p_payload_json    => l_body,
                    p_tenant_id       => NVL(l_req.GET_STRING('tenant_id'), 'default')
                );
                COMMIT;
                :status := 201;
                HTP.P(l_res_json);
            EXCEPTION
                WHEN HGB_POWER_PLATFORM_PKG.EX_REPLAY_NONCE_DETECTED THEN
                    :status := 409;
                    HTP.P('{"status":"replay_rejected","message":"Duplicate replay nonce"}');
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    -- =========================================================================
    -- 3. Workflow Trigger (APEX -> Power Automate) & Outbox Replay
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'workflow-trigger',
        p_comments    => 'Dispatch Power Automate cloud flow from Oracle APEX with outbox fallback'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'workflow-trigger',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body     CLOB := :body_text;
                l_req      JSON_OBJECT_T;
                l_res_json CLOB;
            BEGIN
                l_req := JSON_OBJECT_T.PARSE(l_body);
                l_res_json := HGB_POWER_PLATFORM_PKG.DISPATCH_TO_POWER_AUTOMATE(
                    p_flow_name       => NVL(l_req.GET_STRING('flow_name'), 'hagibis_apex_incident_flow'),
                    p_event_type      => NVL(l_req.GET_STRING('event_type'), 'apex_workflow_dispatch'),
                    p_payload_json    => l_body,
                    p_correlation_id  => l_req.GET_STRING('correlation_id'),
                    p_traceparent     => NVL(l_req.GET_STRING('traceparent'), OWA_UTIL.GET_CGI_ENV('HTTP_TRACEPARENT')),
                    p_idempotency_key => l_req.GET_STRING('idempotency_key'),
                    p_tenant_id       => NVL(l_req.GET_STRING('tenant_id'), 'default')
                );
                COMMIT;
                :status := 202;
                HTP.P(l_res_json);
            EXCEPTION
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 502;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'outbox/replay',
        p_comments    => 'Replay spooled Power Automate events after network partition recovery'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'outbox/replay',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            BEGIN
                :status := 200;
                HTP.P(HGB_POWER_PLATFORM_PKG.REPLAY_OUTBOX_BATCH(25));
            END;
        ~'
    );

    -- =========================================================================
    -- 4. Dual-Plane Partition & Circuit-Breaker State: GET & PUT circuit-state
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'circuit-state',
        p_comments    => 'Inspect or operator-reset Oracle APEX <-> Power Platform circuit state'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.powerplatform.v1',
        p_pattern        => 'circuit-state',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 10,
        p_source         => q'~
            SELECT
                channel_id,
                circuit_state,
                partition_mode,
                consecutive_failures,
                total_trips,
                last_error,
                TO_CHAR(SYS_EXTRACT_UTC(updated_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS updated_at_utc
            FROM HGB_BRIDGE_PARTITION_STATE
            ORDER BY channel_id
        ~'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'circuit-state',
        p_method      => 'PUT',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_req JSON_OBJECT_T := JSON_OBJECT_T.PARSE(:body_text);
            BEGIN
                UPDATE HGB_BRIDGE_PARTITION_STATE
                SET circuit_state        = UPPER(NVL(l_req.GET_STRING('circuit_state'), 'CLOSED')),
                    partition_mode       = UPPER(NVL(l_req.GET_STRING('partition_mode'), 'HEALTHY_BIDIRECTIONAL')),
                    consecutive_failures = CASE WHEN UPPER(NVL(l_req.GET_STRING('circuit_state'), 'CLOSED')) = 'CLOSED' THEN 0 ELSE consecutive_failures END,
                    opened_at            = CASE WHEN UPPER(NVL(l_req.GET_STRING('circuit_state'), 'CLOSED')) = 'CLOSED' THEN NULL ELSE opened_at END,
                    updated_at           = SYSTIMESTAMP
                WHERE channel_id = NVL(l_req.GET_STRING('channel_id'), 'POWER_AUTOMATE');
                COMMIT;
                :status := 200;
                HTP.P('{"status":"updated"}');
            EXCEPTION
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ~'
    );

    -- =========================================================================
    -- 5. Office 365 & OSS Office OTel ORDS Ingestion Endpoints
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'otel/office365-events',
        p_comments    => 'Ingest Microsoft Office 365 OTel sync spans'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'otel/office365-events',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body     CLOB := :body_text;
                l_batch_id VARCHAR2(64) := NVL(JSON_VALUE(l_body, '$.batch_id'), RAWTOHEX(SYS_GUID()));
                l_items    CLOB := CASE WHEN JSON_EXISTS(l_body, '$.items') THEN JSON_QUERY(l_body, '$.items') ELSE '[' || l_body || ']' END;
                l_hmac     VARCHAR2(128) := SUBSTR(NVL(OWA_UTIL.GET_CGI_ENV('HTTP_X_HAGIBIS_SIGNATURE_256'), ''), 1, 128);
                l_cnt      PLS_INTEGER := 0;
            BEGIN
                FOR r IN (
                    SELECT
                        NVL(jt.event_id, RAWTOHEX(SYS_GUID())) AS event_id,
                        NVL(jt.tenant_id, 'default')           AS tenant_id,
                        NVL(jt.node_id, 'unknown-node')        AS node_id,
                        NVL(jt.app, 'word')                    AS app_name,
                        NVL(jt.operation, 'sync')              AS op_name,
                        NVL(jt.document_id, 'doc-0')           AS doc_id,
                        NVL(jt.latency_ms, 0)                  AS lat_ms,
                        NVL(jt.circuit_state, 'CLOSED')        AS cb_state,
                        jt.traceparent                         AS traceparent,
                        NVL(jt.raw_item, '{}')                 AS raw_item
                    FROM JSON_TABLE(l_items, '$[*]' COLUMNS (
                        event_id      VARCHAR2(64)   PATH '$.event_id',
                        tenant_id     VARCHAR2(128)  PATH '$.tenant_id',
                        node_id       VARCHAR2(128)  PATH '$.node_id',
                        app           VARCHAR2(128)  PATH '$.attributes."office.app"',
                        operation     VARCHAR2(64)   PATH '$.attributes."office.operation"',
                        document_id   VARCHAR2(256)  PATH '$.attributes."office.document_id"',
                        latency_ms    NUMBER         PATH '$.attributes."office.sync_latency_ms"',
                        circuit_state VARCHAR2(32)   PATH '$.attributes."office.circuit_state"',
                        traceparent   VARCHAR2(128)  PATH '$.traceparent',
                        raw_item      CLOB FORMAT JSON PATH '$'
                    )) jt
                ) LOOP
                    INSERT INTO HGB_OTEL_OFFICE_BRIDGE_EVENTS (
                        batch_id, event_id, event_type, tenant_id, node_id,
                        suite_or_app, operation, document_id, duration_ms,
                        circuit_state, traceparent, hmac_signature, payload
                    ) VALUES (
                        l_batch_id, r.event_id, 'office365_sync_event', r.tenant_id, r.node_id,
                        r.app_name, r.op_name, r.doc_id, r.lat_ms,
                        r.cb_state, r.traceparent, l_hmac, JSON(r.raw_item)
                    );
                    l_cnt := l_cnt + 1;
                END LOOP;
                COMMIT;
                :status := 201;
                HTP.P('{"status":"accepted","endpoint":"otel/office365-events","ingested_count":' || l_cnt || '}');
            END;
        ~'
    );

    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'otel/oss-office-events',
        p_comments    => 'Ingest Top-10 OSS Office OTel spans'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.powerplatform.v1',
        p_pattern     => 'otel/oss-office-events',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'~
            DECLARE
                l_body     CLOB := :body_text;
                l_batch_id VARCHAR2(64) := NVL(JSON_VALUE(l_body, '$.batch_id'), RAWTOHEX(SYS_GUID()));
                l_items    CLOB := CASE WHEN JSON_EXISTS(l_body, '$.items') THEN JSON_QUERY(l_body, '$.items') ELSE '[' || l_body || ']' END;
                l_hmac     VARCHAR2(128) := SUBSTR(NVL(OWA_UTIL.GET_CGI_ENV('HTTP_X_HAGIBIS_SIGNATURE_256'), ''), 1, 128);
                l_cnt      PLS_INTEGER := 0;
            BEGIN
                FOR r IN (
                    SELECT
                        NVL(jt.event_id, RAWTOHEX(SYS_GUID())) AS event_id,
                        NVL(jt.tenant_id, 'default')           AS tenant_id,
                        NVL(jt.node_id, 'unknown-node')        AS node_id,
                        NVL(jt.software, 'libre_office')       AS sw_name,
                        NVL(jt.operation, 'convert')           AS op_name,
                        NVL(jt.document_id, 'doc-0')           AS doc_id,
                        NVL(jt.duration_ms, 0)                 AS dur_ms,
                        NVL(jt.circuit_state, 'CLOSED')        AS cb_state,
                        jt.traceparent                         AS traceparent,
                        NVL(jt.raw_item, '{}')                 AS raw_item
                    FROM JSON_TABLE(l_items, '$[*]' COLUMNS (
                        event_id      VARCHAR2(64)   PATH '$.event_id',
                        tenant_id     VARCHAR2(128)  PATH '$.tenant_id',
                        node_id       VARCHAR2(128)  PATH '$.node_id',
                        software      VARCHAR2(128)  PATH '$.attributes."oss_office.software"',
                        operation     VARCHAR2(64)   PATH '$.attributes."oss_office.operation"',
                        document_id   VARCHAR2(256)  PATH '$.attributes."oss_office.document_id"',
                        duration_ms   NUMBER         PATH '$.attributes."oss_office.duration_ms"',
                        circuit_state VARCHAR2(32)   PATH '$.attributes."oss_office.circuit_state"',
                        traceparent   VARCHAR2(128)  PATH '$.traceparent',
                        raw_item      CLOB FORMAT JSON PATH '$'
                    )) jt
                ) LOOP
                    INSERT INTO HGB_OTEL_OFFICE_BRIDGE_EVENTS (
                        batch_id, event_id, event_type, tenant_id, node_id,
                        suite_or_app, operation, document_id, duration_ms,
                        circuit_state, traceparent, hmac_signature, payload
                    ) VALUES (
                        l_batch_id, r.event_id, 'oss_office_event', r.tenant_id, r.node_id,
                        r.sw_name, r.op_name, r.doc_id, r.dur_ms,
                        r.cb_state, r.traceparent, l_hmac, JSON(r.raw_item)
                    );
                    l_cnt := l_cnt + 1;
                END LOOP;
                COMMIT;
                :status := 201;
                HTP.P('{"status":"accepted","endpoint":"otel/oss-office-events","ingested_count":' || l_cnt || '}');
            END;
        ~'
    );

    COMMIT;
END;
/
