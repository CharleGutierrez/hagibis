-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle REST Data Services (ORDS) Module
-- File: integrations/oracle_apex/ords/hagibis_ords_rest_module.sql
-- Module: hagibis.v1 (Base Path: /hagibis/v1/)
-- Description:
--   Exposes bidirectional REST API endpoints for Hagibis Rust Daemon,
--   OracleAutonomousBridge, and Oracle APEX Control Plane integration:
--     - telemetry/             (GET / POST)
--     - ast-vectors/           (POST upsert batch)
--     - ast-vectors/search     (POST Oracle 23ai VECTOR_DISTANCE cosine RAG)
--     - audit-ledger/          (GET / POST compliance evaluation & Merkle proof)
--     - audit-ledger/:patch_id/signoff (POST APEX sign-off action)
--     - scale-callback/        (GET / POST Firecracker MicroVM state sync)
-- =============================================================================

SET DEFINE OFF;

BEGIN
    -- Enable ORDS on current schema (safe if already enabled)
    ORDS.ENABLE_SCHEMA(
        p_enabled             => TRUE,
        p_schema              => SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'),
        p_url_mapping_type    => 'BASE_PATH',
        p_url_mapping_pattern => LOWER(SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')),
        p_auto_rest_auth      => FALSE
    );

    -- Remove previous module definition cleanly for idempotent re-deployment
    BEGIN
        ORDS.DELETE_MODULE(p_module_name => 'hagibis.v1');
    EXCEPTION
        WHEN OTHERS THEN NULL;
    END;

    ORDS.DEFINE_MODULE(
        p_module_name    => 'hagibis.v1',
        p_base_path      => '/hagibis/v1/',
        p_items_per_page => 50,
        p_status         => 'PUBLISHED',
        p_comments       => 'Hagibis Autonomous Rust Daemon <-> Oracle Autonomous DB 23ai Bidirectional ORDS API'
    );

    -- =========================================================================
    -- 1. Telemetry Endpoint: hagibis/v1/telemetry/
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'telemetry/',
        p_comments    => 'Ingest telemetry events (POST) and query rolling latency metrics (GET)'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.v1',
        p_pattern        => 'telemetry/',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 50,
        p_source         => q'[
            SELECT
                event_id,
                tenant_id,
                node_id,
                event_type,
                db_latency_ms,
                cpu_temp_c,
                p99_exec_us,
                JSON_SERIALIZE(payload RETURNING CLOB) AS payload_json,
                TO_CHAR(SYS_EXTRACT_UTC(created_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS created_at_utc
            FROM HGB_TELEMETRY_EVENTS
            WHERE (:tenant_id IS NULL OR tenant_id = :tenant_id)
              AND (:event_type IS NULL OR event_type = :event_type)
            ORDER BY created_at DESC
        ]'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'telemetry/',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'[
            DECLARE
                l_body          CLOB;
                l_root          JSON_ELEMENT_T;
                l_arr           JSON_ARRAY_T;
                l_item          JSON_OBJECT_T;
                l_inserted      PLS_INTEGER := 0;
                l_tenant_id     VARCHAR2(128) := 'default';
                l_evaluate      BOOLEAN := FALSE;
                l_threshold_ms  NUMBER := 120.0;
                l_scale_json    CLOB;

                PROCEDURE INSERT_EVENT(p_obj IN JSON_OBJECT_T) IS
                    l_ev_id      VARCHAR2(64);
                    l_t_id       VARCHAR2(128);
                    l_node_id    VARCHAR2(128);
                    l_ev_type    VARCHAR2(64);
                    l_lat_ms     NUMBER;
                    l_cpu_temp   NUMBER;
                    l_p99_us     NUMBER;
                    l_payload    CLOB;
                BEGIN
                    l_ev_id    := NVL(p_obj.GET_STRING('event_id'), RAWTOHEX(SYS_GUID()));
                    l_t_id     := NVL(p_obj.GET_STRING('tenant_id'), 'default');
                    l_node_id  := NVL(p_obj.GET_STRING('node_id'), 'unknown-node');
                    l_ev_type  := NVL(p_obj.GET_STRING('event_type'), 'DB_TX_METRIC');
                    l_lat_ms   := NVL(p_obj.GET_NUMBER('db_latency_ms'), 0);
                    l_cpu_temp := NVL(p_obj.GET_NUMBER('cpu_temp_c'), 0);
                    l_p99_us   := NVL(p_obj.GET_NUMBER('p99_exec_us'), 0);
                    IF p_obj.HAS('payload') THEN
                        l_payload := p_obj.GET('payload').TO_CLOB();
                    ELSE
                        l_payload := p_obj.TO_CLOB();
                    END IF;

                    INSERT INTO HGB_TELEMETRY_EVENTS (
                        event_id, tenant_id, node_id, event_type,
                        db_latency_ms, cpu_temp_c, p99_exec_us, payload
                    ) VALUES (
                        l_ev_id, l_t_id, l_node_id, l_ev_type,
                        l_lat_ms, l_cpu_temp, l_p99_us, JSON(l_payload)
                    );
                    l_tenant_id := l_t_id;
                    l_inserted  := l_inserted + 1;
                END INSERT_EVENT;
            BEGIN
                l_body := :body_text;
                IF l_body IS NULL OR DBMS_LOB.GETLENGTH(l_body) = 0 THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"Empty telemetry JSON payload"}');
                    RETURN;
                END IF;

                l_root := JSON_ELEMENT_T.PARSE(l_body);
                IF l_root.IS_ARRAY THEN
                    l_arr := TREAT(l_root AS JSON_ARRAY_T);
                    FOR i IN 0 .. l_arr.GET_SIZE() - 1 LOOP
                        INSERT_EVENT(TREAT(l_arr.GET(i) AS JSON_OBJECT_T));
                    END LOOP;
                ELSE
                    l_item := TREAT(l_root AS JSON_OBJECT_T);
                    IF l_item.HAS('items') AND l_item.GET('items').IS_ARRAY THEN
                        l_arr := TREAT(l_item.GET('items') AS JSON_ARRAY_T);
                        FOR i IN 0 .. l_arr.GET_SIZE() - 1 LOOP
                            INSERT_EVENT(TREAT(l_arr.GET(i) AS JSON_OBJECT_T));
                        END LOOP;
                    ELSE
                        INSERT_EVENT(l_item);
                    END IF;

                    IF l_item.HAS('evaluate_scaling') THEN
                        l_evaluate := l_item.GET_BOOLEAN('evaluate_scaling');
                    END IF;
                    IF l_item.HAS('threshold_ms') THEN
                        l_threshold_ms := l_item.GET_NUMBER('threshold_ms');
                    END IF;
                END IF;

                COMMIT;

                IF l_evaluate THEN
                    PKG_HGB_AUTONOMOUS_CTRL.MONITOR_LATENCY_AND_SCALE_VMS(
                        p_tenant_id    => l_tenant_id,
                        p_threshold_ms => l_threshold_ms,
                        p_result_json  => l_scale_json
                    );
                END IF;

                :status := 201;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'accepted');
                APEX_JSON.WRITE('events_ingested', l_inserted);
                APEX_JSON.WRITE('tenant_id', l_tenant_id);
                IF l_scale_json IS NOT NULL THEN
                    APEX_JSON.WRITE('scaling_evaluation', l_scale_json);
                END IF;
                APEX_JSON.CLOSE_OBJECT;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ]'
    );

    -- =========================================================================
    -- 2. AST Vector Upsert & 23ai Cosine Search:
    --    hagibis/v1/ast-vectors/ & hagibis/v1/ast-vectors/search
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'ast-vectors/',
        p_comments    => 'Upsert 128-D FLOAT32 AST & error remediation vectors into HGB_AST_VECTORS'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'ast-vectors/',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'[
            DECLARE
                l_body      CLOB := :body_text;
                l_obj       JSON_OBJECT_T;
                l_arr       JSON_ARRAY_T;
                l_upserted  PLS_INTEGER := 0;

                PROCEDURE UPSERT_VEC(p_rec IN JSON_OBJECT_T) IS
                    l_vec_id      VARCHAR2(64);
                    l_tenant_id   VARCHAR2(128);
                    l_crate       VARCHAR2(128);
                    l_file_path   VARCHAR2(512);
                    l_symbol      VARCHAR2(256);
                    l_err_sig     VARCHAR2(1024);
                    l_comp_code   VARCHAR2(32);
                    l_ast_snip    CLOB;
                    l_blake3      VARCHAR2(64);
                    l_patch_diff  CLOB;
                    l_complexity  NUMBER;
                    l_verified    NUMBER;
                    l_vec_text    CLOB;
                BEGIN
                    l_vec_id     := NVL(p_rec.GET_STRING('vector_id'), RAWTOHEX(SYS_GUID()));
                    l_tenant_id  := NVL(p_rec.GET_STRING('tenant_id'), 'default');
                    l_crate      := NVL(p_rec.GET_STRING('crate_name'), 'hagibis');
                    l_file_path  := NVL(p_rec.GET_STRING('file_path'), 'src/lib.rs');
                    l_symbol     := p_rec.GET_STRING('symbol_name');
                    l_err_sig    := p_rec.GET_STRING('error_signature');
                    l_comp_code  := p_rec.GET_STRING('compiler_code');
                    l_ast_snip   := p_rec.GET_CLOB('ast_snippet');
                    l_blake3     := p_rec.GET_STRING('blake3_hash');
                    l_patch_diff := NVL(p_rec.GET_CLOB('patch_diff'), TO_CLOB(''));
                    l_complexity := NVL(p_rec.GET_NUMBER('cyclomatic_complexity'), 1.0);
                    l_verified   := CASE WHEN p_rec.HAS('verified_first_green') AND p_rec.GET_BOOLEAN('verified_first_green') THEN 1 ELSE 0 END;

                    IF p_rec.GET('embedding').IS_ARRAY THEN
                        l_vec_text := p_rec.GET('embedding').TO_CLOB();
                    ELSE
                        l_vec_text := p_rec.GET_CLOB('embedding_vector_text');
                    END IF;

                    MERGE INTO HGB_AST_VECTORS dst
                    USING (SELECT l_tenant_id AS tenant_id, l_blake3 AS blake3_hash FROM DUAL) src
                    ON (dst.tenant_id = src.tenant_id AND dst.blake3_hash = src.blake3_hash)
                    WHEN MATCHED THEN
                        UPDATE SET
                            dst.patch_diff            = l_patch_diff,
                            dst.ast_snippet           = l_ast_snip,
                            dst.error_signature       = l_err_sig,
                            dst.compiler_code         = l_comp_code,
                            dst.cyclomatic_complexity = l_complexity,
                            dst.verified_first_green  = l_verified,
                            dst.embedding             = TO_VECTOR(l_vec_text, 128, FLOAT32),
                            dst.updated_at            = SYSTIMESTAMP
                    WHEN NOT MATCHED THEN
                        INSERT (
                            vector_id, tenant_id, crate_name, file_path, symbol_name,
                            error_signature, compiler_code, ast_snippet, blake3_hash,
                            patch_diff, cyclomatic_complexity, verified_first_green, embedding
                        ) VALUES (
                            l_vec_id, l_tenant_id, l_crate, l_file_path, l_symbol,
                            l_err_sig, l_comp_code, l_ast_snip, l_blake3,
                            l_patch_diff, l_complexity, l_verified, TO_VECTOR(l_vec_text, 128, FLOAT32)
                        );
                    l_upserted := l_upserted + 1;
                END UPSERT_VEC;
            BEGIN
                l_obj := JSON_OBJECT_T.PARSE(l_body);
                IF l_obj.HAS('items') AND l_obj.GET('items').IS_ARRAY THEN
                    l_arr := TREAT(l_obj.GET('items') AS JSON_ARRAY_T);
                    FOR i IN 0 .. l_arr.GET_SIZE() - 1 LOOP
                        UPSERT_VEC(TREAT(l_arr.GET(i) AS JSON_OBJECT_T));
                    END LOOP;
                ELSE
                    UPSERT_VEC(l_obj);
                END IF;

                COMMIT;
                :status := 201;
                HTP.P('{"status":"upserted","count":' || l_upserted || '}');
            EXCEPTION
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ]'
    );

    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'ast-vectors/search',
        p_comments    => 'Execute Oracle 23ai AI Vector COSINE similarity search for healing patches'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'ast-vectors/search',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'[
            DECLARE
                l_req           JSON_OBJECT_T;
                l_vec_text      CLOB;
                l_tenant_id     VARCHAR2(128);
                l_compiler_code VARCHAR2(32);
                l_top_k         PLS_INTEGER;
                l_only_verified NUMBER;
                l_cursor        SYS_REFCURSOR;
                l_vector_id     VARCHAR2(64);
                l_r_tenant      VARCHAR2(128);
                l_crate         VARCHAR2(128);
                l_file_path     VARCHAR2(512);
                l_symbol        VARCHAR2(256);
                l_err_sig       VARCHAR2(1024);
                l_comp_code     VARCHAR2(32);
                l_blake3        VARCHAR2(64);
                l_patch_diff    CLOB;
                l_complexity    NUMBER;
                l_verified      NUMBER;
                l_cos_dist      NUMBER;
                l_cos_sim       NUMBER;
                l_created_at    TIMESTAMP WITH TIME ZONE;
            BEGIN
                l_req := JSON_OBJECT_T.PARSE(:body_text);
                IF l_req.GET('query_vector').IS_ARRAY THEN
                    l_vec_text := l_req.GET('query_vector').TO_CLOB();
                ELSE
                    l_vec_text := l_req.GET_CLOB('query_vector_text');
                END IF;

                l_tenant_id     := NVL(l_req.GET_STRING('tenant_id'), 'default');
                l_compiler_code := l_req.GET_STRING('compiler_code');
                l_top_k         := NVL(l_req.GET_NUMBER('top_k'), 5);
                l_only_verified := CASE WHEN l_req.HAS('only_verified') AND NOT l_req.GET_BOOLEAN('only_verified') THEN 0 ELSE 1 END;

                PKG_HGB_AUTONOMOUS_CTRL.FIND_OPTIMAL_HEALING_PATCH_TXT(
                    p_query_vector_txt => l_vec_text,
                    p_tenant_id        => l_tenant_id,
                    p_compiler_code    => l_compiler_code,
                    p_top_k            => l_top_k,
                    p_only_verified    => l_only_verified,
                    p_results_cursor   => l_cursor
                );

                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('status', 'ok');
                APEX_JSON.WRITE('metric', 'COSINE');
                APEX_JSON.OPEN_ARRAY('matches');
                LOOP
                    FETCH l_cursor INTO
                        l_vector_id, l_r_tenant, l_crate, l_file_path, l_symbol,
                        l_err_sig, l_comp_code, l_blake3, l_patch_diff, l_complexity,
                        l_verified, l_cos_dist, l_cos_sim, l_created_at;
                    EXIT WHEN l_cursor%NOTFOUND;

                    APEX_JSON.OPEN_OBJECT;
                    APEX_JSON.WRITE('vector_id', l_vector_id);
                    APEX_JSON.WRITE('tenant_id', l_r_tenant);
                    APEX_JSON.WRITE('crate_name', l_crate);
                    APEX_JSON.WRITE('file_path', l_file_path);
                    APEX_JSON.WRITE('symbol_name', l_symbol);
                    APEX_JSON.WRITE('error_signature', l_err_sig);
                    APEX_JSON.WRITE('compiler_code', l_comp_code);
                    APEX_JSON.WRITE('blake3_hash', l_blake3);
                    APEX_JSON.WRITE('patch_diff', l_patch_diff);
                    APEX_JSON.WRITE('cyclomatic_complexity', l_complexity);
                    APEX_JSON.WRITE('verified_first_green', l_verified = 1);
                    APEX_JSON.WRITE('vector_distance', l_cos_dist);
                    APEX_JSON.WRITE('cosine_similarity', l_cos_sim);
                    APEX_JSON.CLOSE_OBJECT;
                END LOOP;
                CLOSE l_cursor;
                APEX_JSON.CLOSE_ARRAY;
                APEX_JSON.CLOSE_OBJECT;

                :status := 200;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    IF l_cursor%ISOPEN THEN CLOSE l_cursor; END IF;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ]'
    );

    -- =========================================================================
    -- 3. Patch Compliance & Merkle Audit Ledger:
    --    hagibis/v1/audit-ledger/ & hagibis/v1/audit-ledger/:patch_id/signoff
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'audit-ledger/',
        p_comments    => 'Query immutable audit ledger (GET) and evaluate/record patch compliance (POST)'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.v1',
        p_pattern        => 'audit-ledger/',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 50,
        p_source         => q'[
            SELECT
                patch_id,
                tenant_id,
                target_crate,
                target_file,
                agent_id,
                model_name,
                pre_hash,
                post_hash,
                ed25519_sig,
                merkle_root,
                merkle_leaf_hash,
                compliance_score,
                policy_verdict,
                JSON_SERIALIZE(policy_violations_json RETURNING CLOB) AS policy_violations_json,
                approved_by,
                TO_CHAR(SYS_EXTRACT_UTC(created_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS created_at_utc
            FROM HGB_PATCH_AUDIT_LEDGER
            WHERE (:tenant_id IS NULL OR tenant_id = :tenant_id)
              AND (:verdict IS NULL OR policy_verdict = :verdict)
            ORDER BY created_at DESC
        ]'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'audit-ledger/',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'[
            DECLARE
                l_req              JSON_OBJECT_T;
                l_verdict          VARCHAR2(32);
                l_score            NUMBER;
                l_violations_json  CLOB;
            BEGIN
                l_req := JSON_OBJECT_T.PARSE(:body_text);

                PKG_HGB_AUTONOMOUS_CTRL.EVALUATE_PATCH_COMPLIANCE(
                    p_patch_id         => NVL(l_req.GET_STRING('patch_id'), RAWTOHEX(SYS_GUID())),
                    p_tenant_id        => NVL(l_req.GET_STRING('tenant_id'), 'default'),
                    p_target_crate     => NVL(l_req.GET_STRING('target_crate'), 'unknown'),
                    p_target_file      => l_req.GET_STRING('target_file'),
                    p_agent_id         => NVL(l_req.GET_STRING('agent_id'), 'hagibis-autopoietic'),
                    p_model_name       => NVL(l_req.GET_STRING('model_name'), 'hagibis-slm'),
                    p_pre_hash         => l_req.GET_STRING('pre_hash'),
                    p_post_hash        => l_req.GET_STRING('post_hash'),
                    p_patch_diff       => l_req.GET_CLOB('patch_diff'),
                    p_ed25519_sig      => l_req.GET_STRING('ed25519_sig'),
                    p_public_key_hex   => l_req.GET_STRING('public_key_hex'),
                    p_merkle_root      => l_req.GET_STRING('merkle_root'),
                    p_merkle_leaf_hash => l_req.GET_STRING('merkle_leaf_hash'),
                    p_llm_policy_url   => l_req.GET_STRING('llm_policy_url'),
                    p_llm_bearer_token => NULL,
                    p_approved_by      => l_req.GET_STRING('approved_by'),
                    p_raise_on_block   => 0,
                    p_verdict          => l_verdict,
                    p_compliance_score => l_score,
                    p_violations_json  => l_violations_json
                );

                :status := CASE WHEN l_verdict = 'BLOCKED' THEN 403 ELSE 201 END;
                APEX_JSON.INITIALIZE_CLOB_OUTPUT;
                APEX_JSON.OPEN_OBJECT;
                APEX_JSON.WRITE('patch_id', l_req.GET_STRING('patch_id'));
                APEX_JSON.WRITE('policy_verdict', l_verdict);
                APEX_JSON.WRITE('compliance_score', l_score);
                APEX_JSON.WRITE('violations_raw', l_violations_json);
                APEX_JSON.CLOSE_OBJECT;
                HTP.P(APEX_JSON.GET_CLOB_OUTPUT);
                APEX_JSON.FREE_OUTPUT;
            EXCEPTION
                WHEN OTHERS THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ]'
    );

    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'audit-ledger/:patch_id/signoff',
        p_comments    => 'Security officer compliance sign-off transition for PENDING_REVIEW patches'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'audit-ledger/:patch_id/signoff',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'[
            DECLARE
                l_req JSON_OBJECT_T := JSON_OBJECT_T.PARSE(:body_text);
            BEGIN
                PKG_HGB_AUTONOMOUS_CTRL.SIGN_OFF_PATCH(
                    p_patch_id       => :patch_id,
                    p_new_verdict    => l_req.GET_STRING('policy_verdict'),
                    p_approved_by    => l_req.GET_STRING('approved_by'),
                    p_review_comment => l_req.GET_STRING('review_comment')
                );
                :status := 200;
                HTP.P('{"status":"signed_off","patch_id":"' || :patch_id || '"}');
            EXCEPTION
                WHEN OTHERS THEN
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ]'
    );

    -- =========================================================================
    -- 4. Firecracker MicroVM Scaling Callback: hagibis/v1/scale-callback/
    -- =========================================================================
    ORDS.DEFINE_TEMPLATE(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'scale-callback/',
        p_comments    => 'Bidirectional Firecracker MicroVM resource state & scaling callback'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name    => 'hagibis.v1',
        p_pattern        => 'scale-callback/',
        p_method         => 'GET',
        p_source_type    => ORDS.source_type_collection_feed,
        p_items_per_page => 100,
        p_source         => q'[
            SELECT
                vm_id,
                tenant_id,
                node_id,
                isolation_backend,
                status,
                vcpu_count,
                mem_size_mib,
                target_vcpu_count,
                target_mem_size_mib,
                p95_db_latency_ms,
                p99_db_latency_ms,
                cpu_utilization_pct,
                scale_action,
                TO_CHAR(SYS_EXTRACT_UTC(heartbeat_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS heartbeat_at_utc
            FROM HGB_MICROVM_RESOURCE_STATE
            WHERE (:tenant_id IS NULL OR tenant_id = :tenant_id)
            ORDER BY heartbeat_at DESC
        ]'
    );

    ORDS.DEFINE_HANDLER(
        p_module_name => 'hagibis.v1',
        p_pattern     => 'scale-callback/',
        p_method      => 'POST',
        p_source_type => ORDS.source_type_plsql,
        p_source      => q'[
            DECLARE
                l_req      JSON_OBJECT_T;
                l_arr      JSON_ARRAY_T;
                l_updated  PLS_INTEGER := 0;

                PROCEDURE SYNC_VM(p_vm IN JSON_OBJECT_T) IS
                    l_vm_id      VARCHAR2(128);
                    l_tenant_id  VARCHAR2(128);
                    l_node_id    VARCHAR2(128);
                    l_backend    VARCHAR2(64);
                    l_status     VARCHAR2(32);
                    l_vcpu       NUMBER;
                    l_mem        NUMBER;
                    l_t_vcpu     NUMBER;
                    l_t_mem      NUMBER;
                    l_p95        NUMBER;
                    l_p99        NUMBER;
                    l_cpu_pct    NUMBER;
                    l_action     VARCHAR2(32);
                    l_meta       CLOB;
                BEGIN
                    l_vm_id     := p_vm.GET_STRING('vm_id');
                    l_tenant_id := NVL(p_vm.GET_STRING('tenant_id'), 'default');
                    l_node_id   := NVL(p_vm.GET_STRING('node_id'), 'local-kvm-host');
                    l_backend   := NVL(p_vm.GET_STRING('isolation_backend'), 'FIRECRACKER_KVM');
                    l_status    := UPPER(NVL(p_vm.GET_STRING('status'), 'RUNNING'));
                    l_vcpu      := NVL(p_vm.GET_NUMBER('vcpu_count'), 2);
                    l_mem       := NVL(p_vm.GET_NUMBER('mem_size_mib'), 512);
                    l_t_vcpu    := NVL(p_vm.GET_NUMBER('target_vcpu_count'), l_vcpu);
                    l_t_mem     := NVL(p_vm.GET_NUMBER('target_mem_size_mib'), l_mem);
                    l_p95       := NVL(p_vm.GET_NUMBER('p95_db_latency_ms'), 0);
                    l_p99       := NVL(p_vm.GET_NUMBER('p99_db_latency_ms'), 0);
                    l_cpu_pct   := NVL(p_vm.GET_NUMBER('cpu_utilization_pct'), 0);
                    l_action    := UPPER(NVL(p_vm.GET_STRING('scale_action'), 'HOLD'));
                    l_meta      := CASE WHEN p_vm.HAS('metadata') THEN p_vm.GET('metadata').TO_CLOB() ELSE '{}' END;

                    MERGE INTO HGB_MICROVM_RESOURCE_STATE dst
                    USING (SELECT l_vm_id AS vm_id FROM DUAL) src
                    ON (dst.vm_id = src.vm_id)
                    WHEN MATCHED THEN
                        UPDATE SET
                            dst.tenant_id           = l_tenant_id,
                            dst.node_id             = l_node_id,
                            dst.isolation_backend   = l_backend,
                            dst.status              = l_status,
                            dst.vcpu_count          = l_vcpu,
                            dst.mem_size_mib        = l_mem,
                            dst.target_vcpu_count   = l_t_vcpu,
                            dst.target_mem_size_mib = l_t_mem,
                            dst.p95_db_latency_ms   = l_p95,
                            dst.p99_db_latency_ms   = l_p99,
                            dst.cpu_utilization_pct = l_cpu_pct,
                            dst.scale_action        = l_action,
                            dst.heartbeat_at        = SYSTIMESTAMP,
                            dst.metadata            = JSON(l_meta)
                    WHEN NOT MATCHED THEN
                        INSERT (
                            vm_id, tenant_id, node_id, isolation_backend, status,
                            vcpu_count, mem_size_mib, target_vcpu_count, target_mem_size_mib,
                            p95_db_latency_ms, p99_db_latency_ms, cpu_utilization_pct,
                            scale_action, metadata
                        ) VALUES (
                            l_vm_id, l_tenant_id, l_node_id, l_backend, l_status,
                            l_vcpu, l_mem, l_t_vcpu, l_t_mem,
                            l_p95, l_p99, l_cpu_pct,
                            l_action, JSON(l_meta)
                        );
                    l_updated := l_updated + 1;
                END SYNC_VM;
            BEGIN
                l_req := JSON_OBJECT_T.PARSE(:body_text);
                IF l_req.HAS('items') AND l_req.GET('items').IS_ARRAY THEN
                    l_arr := TREAT(l_req.GET('items') AS JSON_ARRAY_T);
                    FOR i IN 0 .. l_arr.GET_SIZE() - 1 LOOP
                        SYNC_VM(TREAT(l_arr.GET(i) AS JSON_OBJECT_T));
                    END LOOP;
                ELSE
                    SYNC_VM(l_req);
                END IF;

                COMMIT;
                :status := 200;
                HTP.P('{"status":"synced","vms_updated":' || l_updated || '}');
            EXCEPTION
                WHEN OTHERS THEN
                    ROLLBACK;
                    :status := 400;
                    HTP.P('{"status":"error","message":"' || REPLACE(SQLERRM, '"', '\"') || '"}');
            END;
        ]'
    );

    COMMIT;
END;
/
