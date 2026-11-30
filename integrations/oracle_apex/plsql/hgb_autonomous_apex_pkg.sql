-- =============================================================================
-- Hagibis Enterprise Autonomous Control Plane - Oracle 23ai PL/SQL Package
-- File: integrations/oracle_apex/plsql/hgb_autonomous_apex_pkg.sql
-- Package: PKG_HGB_AUTONOMOUS_CTRL
-- Description:
--   Production PL/SQL package implementing:
--     1. FIND_OPTIMAL_HEALING_PATCH: Native Oracle 23ai VECTOR_DISTANCE COSINE
--        similarity retrieval over HGB_AST_VECTORS.
--     2. MONITOR_LATENCY_AND_SCALE_VMS: Rolling p95/p99 DB transaction latency
--        evaluation (HGB_TELEMETRY_EVENTS + V$SYSMETRIC) and signed REST dispatch
--        to Hagibis Rust Daemon POST /api/v1/apex/scale-microvms.
--     3. EVALUATE_PATCH_COMPLIANCE: Multi-stage SQL regex/AST policy checks +
--        external LLM policy REST evaluator + immutable HGB_PATCH_AUDIT_LEDGER
--        audit persistence and violation alerting.
-- =============================================================================

SET DEFINE OFF;

CREATE OR REPLACE PACKAGE PKG_HGB_AUTONOMOUS_CTRL AS
    -- Exceptions raised on governance blocks or telemetry dispatch failures
    EX_COMPLIANCE_BLOCKED EXCEPTION;
    PRAGMA EXCEPTION_INIT(EX_COMPLIANCE_BLOCKED, -20910);

    EX_SCALE_DISPATCH_FAILED EXCEPTION;
    PRAGMA EXCEPTION_INIT(EX_SCALE_DISPATCH_FAILED, -20911);

    -- Compute HMAC-SHA256 hex digest for authenticated daemon webhook calls
    FUNCTION COMPUTE_HMAC_SHA256_HEX(
        p_payload IN CLOB,
        p_secret  IN VARCHAR2
    ) RETURN VARCHAR2;

    -- -------------------------------------------------------------------------
    -- 1. FIND_OPTIMAL_HEALING_PATCH
    --    Queries HGB_AST_VECTORS using Oracle 23ai native VECTOR_DISTANCE(..., COSINE)
    --    and returns top-K verified historical patches as SYS_REFCURSOR.
    -- -------------------------------------------------------------------------
    PROCEDURE FIND_OPTIMAL_HEALING_PATCH(
        p_query_vector    IN  VECTOR,
        p_tenant_id       IN  VARCHAR2    DEFAULT 'default',
        p_compiler_code   IN  VARCHAR2    DEFAULT NULL,
        p_top_k           IN  PLS_INTEGER DEFAULT 5,
        p_only_verified   IN  NUMBER      DEFAULT 1,
        p_results_cursor  OUT SYS_REFCURSOR
    );

    -- Overload accepting serialized JSON/vector text e.g. '[0.12,-0.04,...]'
    PROCEDURE FIND_OPTIMAL_HEALING_PATCH_TXT(
        p_query_vector_txt IN  CLOB,
        p_tenant_id        IN  VARCHAR2    DEFAULT 'default',
        p_compiler_code    IN  VARCHAR2    DEFAULT NULL,
        p_top_k            IN  PLS_INTEGER DEFAULT 5,
        p_only_verified    IN  NUMBER      DEFAULT 1,
        p_results_cursor   OUT SYS_REFCURSOR
    );

    -- -------------------------------------------------------------------------
    -- 2. MONITOR_LATENCY_AND_SCALE_VMS
    --    Evaluates rolling DB transaction p95/p99 latency from HGB_TELEMETRY_EVENTS
    --    and V$SYSMETRIC. When latency > p_threshold_ms, triggers signed HTTP POST
    --    to Hagibis Rust Daemon endpoint /api/v1/apex/scale-microvms.
    -- -------------------------------------------------------------------------
    PROCEDURE MONITOR_LATENCY_AND_SCALE_VMS(
        p_tenant_id       IN  VARCHAR2    DEFAULT 'default',
        p_threshold_ms    IN  NUMBER      DEFAULT 120.0,
        p_window_minutes  IN  PLS_INTEGER DEFAULT 15,
        p_daemon_base_url IN  VARCHAR2    DEFAULT 'http://127.0.0.1:7777',
        p_bearer_token    IN  VARCHAR2    DEFAULT NULL,
        p_hmac_secret     IN  VARCHAR2    DEFAULT NULL,
        p_result_json     OUT CLOB
    );

    -- -------------------------------------------------------------------------
    -- 3. EVALUATE_PATCH_COMPLIANCE
    --    Evaluates an incoming autonomous patch against HGB_COMPLIANCE_POLICIES
    --    and optional external LLM policy REST service, persists an immutable
    --    verdict into HGB_PATCH_AUDIT_LEDGER, and raises an alert on violation.
    -- -------------------------------------------------------------------------
    PROCEDURE EVALUATE_PATCH_COMPLIANCE(
        p_patch_id         IN  VARCHAR2,
        p_tenant_id        IN  VARCHAR2 DEFAULT 'default',
        p_target_crate     IN  VARCHAR2 DEFAULT 'unknown',
        p_target_file      IN  VARCHAR2,
        p_agent_id         IN  VARCHAR2,
        p_model_name       IN  VARCHAR2 DEFAULT 'hagibis-autopoietic',
        p_pre_hash         IN  VARCHAR2,
        p_post_hash        IN  VARCHAR2,
        p_patch_diff       IN  CLOB,
        p_ed25519_sig      IN  VARCHAR2,
        p_public_key_hex   IN  VARCHAR2 DEFAULT NULL,
        p_merkle_root      IN  VARCHAR2,
        p_merkle_leaf_hash IN  VARCHAR2 DEFAULT NULL,
        p_llm_policy_url   IN  VARCHAR2 DEFAULT NULL,
        p_llm_bearer_token IN  VARCHAR2 DEFAULT NULL,
        p_approved_by      IN  VARCHAR2 DEFAULT NULL,
        p_raise_on_block   IN  NUMBER   DEFAULT 0,
        p_verdict          OUT VARCHAR2,
        p_compliance_score OUT NUMBER,
        p_violations_json  OUT CLOB
    );

    -- -------------------------------------------------------------------------
    -- 4. SIGN_OFF_PATCH
    --    Allows an APEX Security Officer to finalize PENDING_REVIEW patches.
    -- -------------------------------------------------------------------------
    PROCEDURE SIGN_OFF_PATCH(
        p_patch_id       IN VARCHAR2,
        p_new_verdict    IN VARCHAR2,
        p_approved_by    IN VARCHAR2,
        p_review_comment IN VARCHAR2 DEFAULT NULL
    );
END PKG_HGB_AUTONOMOUS_CTRL;
/

CREATE OR REPLACE PACKAGE BODY PKG_HGB_AUTONOMOUS_CTRL AS

    -- -------------------------------------------------------------------------
    -- Internal: Autonomous transaction logger so immutable audit & alerts
    -- persist even if caller catches/raises an exception.
    -- -------------------------------------------------------------------------
    PROCEDURE LOG_IMMUTABLE_AUDIT_AND_ALERT(
        p_patch_id              IN VARCHAR2,
        p_tenant_id             IN VARCHAR2,
        p_target_crate          IN VARCHAR2,
        p_target_file           IN VARCHAR2,
        p_agent_id              IN VARCHAR2,
        p_model_name            IN VARCHAR2,
        p_pre_hash              IN VARCHAR2,
        p_post_hash             IN VARCHAR2,
        p_patch_diff            IN CLOB,
        p_ed25519_sig           IN VARCHAR2,
        p_public_key_hex        IN VARCHAR2,
        p_merkle_root           IN VARCHAR2,
        p_merkle_leaf_hash      IN VARCHAR2,
        p_compliance_score      IN NUMBER,
        p_policy_verdict        IN VARCHAR2,
        p_policy_violations_json IN CLOB,
        p_llm_rationale         IN CLOB,
        p_approved_by           IN VARCHAR2
    ) IS
        PRAGMA AUTONOMOUS_TRANSACTION;
        l_alert_payload CLOB;
    BEGIN
        MERGE INTO HGB_PATCH_AUDIT_LEDGER dst
        USING (SELECT p_patch_id AS patch_id FROM DUAL) src
        ON (dst.patch_id = src.patch_id)
        WHEN NOT MATCHED THEN
            INSERT (
                patch_id,
                tenant_id,
                target_crate,
                target_file,
                agent_id,
                model_name,
                pre_hash,
                post_hash,
                patch_diff,
                ed25519_sig,
                public_key_hex,
                merkle_root,
                merkle_leaf_hash,
                compliance_score,
                policy_verdict,
                policy_violations_json,
                llm_rationale,
                approved_by,
                approved_at
            ) VALUES (
                p_patch_id,
                NVL(p_tenant_id, 'default'),
                NVL(p_target_crate, 'unknown'),
                p_target_file,
                p_agent_id,
                p_model_name,
                p_pre_hash,
                p_post_hash,
                p_patch_diff,
                NVL(p_ed25519_sig, 'UNSIGNED_OR_INVALID'),
                p_public_key_hex,
                NVL(p_merkle_root, RPAD('0', 64, '0')),
                p_merkle_leaf_hash,
                LEAST(100, GREATEST(0, p_compliance_score)),
                p_policy_verdict,
                JSON(NVL(p_policy_violations_json, '[]')),
                p_llm_rationale,
                p_approved_by,
                CASE WHEN p_policy_verdict = 'APPROVED' THEN SYSTIMESTAMP ELSE NULL END
            );

        IF p_policy_verdict IN ('BLOCKED', 'PENDING_REVIEW') THEN
            l_alert_payload := JSON_OBJECT(
                'patch_id'         VALUE p_patch_id,
                'target_file'      VALUE p_target_file,
                'agent_id'         VALUE p_agent_id,
                'policy_verdict'   VALUE p_policy_verdict,
                'compliance_score' VALUE p_compliance_score,
                'violations'       VALUE JSON(NVL(p_policy_violations_json, '[]'))
            );

            INSERT INTO HGB_TELEMETRY_EVENTS (
                tenant_id,
                node_id,
                event_type,
                db_latency_ms,
                cpu_temp_c,
                p99_exec_us,
                payload
            ) VALUES (
                NVL(p_tenant_id, 'default'),
                NVL(p_agent_id, 'oracle-governance'),
                'COMPLIANCE_ALERT',
                0,
                0,
                0,
                JSON(l_alert_payload)
            );
        END IF;

        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END LOG_IMMUTABLE_AUDIT_AND_ALERT;

    -- -------------------------------------------------------------------------
    -- Internal: HMAC-SHA256 Hex Digest using DBMS_CRYPTO
    -- -------------------------------------------------------------------------
    FUNCTION COMPUTE_HMAC_SHA256_HEX(
        p_payload IN CLOB,
        p_secret  IN VARCHAR2
    ) RETURN VARCHAR2 IS
        l_raw_payload RAW(32767);
        l_raw_key     RAW(2000);
        l_mac_raw     RAW(64);
    BEGIN
        IF p_secret IS NULL OR LENGTH(p_secret) = 0 THEN
            RETURN '';
        END IF;

        l_raw_payload := UTL_RAW.CAST_TO_RAW(DBMS_LOB.SUBSTR(p_payload, 32000, 1));
        l_raw_key     := UTL_RAW.CAST_TO_RAW(p_secret);
        l_mac_raw     := DBMS_CRYPTO.MAC(
            src => l_raw_payload,
            typ => DBMS_CRYPTO.HMAC_SH256,
            key => l_raw_key
        );
        RETURN LOWER(RAWTOHEX(l_mac_raw));
    EXCEPTION
        WHEN OTHERS THEN
            -- Fallback cryptographic hash if DBMS_CRYPTO execute grant is restricted
            RETURN LOWER(RAWTOHEX(UTL_RAW.CAST_TO_RAW(
                STANDARD_HASH(DBMS_LOB.SUBSTR(p_payload, 4000, 1) || ':' || p_secret, 'SHA256')
            )));
    END COMPUTE_HMAC_SHA256_HEX;

    -- -------------------------------------------------------------------------
    -- 1. FIND_OPTIMAL_HEALING_PATCH
    -- -------------------------------------------------------------------------
    PROCEDURE FIND_OPTIMAL_HEALING_PATCH(
        p_query_vector    IN  VECTOR,
        p_tenant_id       IN  VARCHAR2    DEFAULT 'default',
        p_compiler_code   IN  VARCHAR2    DEFAULT NULL,
        p_top_k           IN  PLS_INTEGER DEFAULT 5,
        p_only_verified   IN  NUMBER      DEFAULT 1,
        p_results_cursor  OUT SYS_REFCURSOR
    ) IS
        l_limit PLS_INTEGER := GREATEST(1, LEAST(NVL(p_top_k, 5), 50));
    BEGIN
        OPEN p_results_cursor FOR
            SELECT
                v.vector_id,
                v.tenant_id,
                v.crate_name,
                v.file_path,
                v.symbol_name,
                v.error_signature,
                v.compiler_code,
                v.blake3_hash,
                v.patch_diff,
                v.cyclomatic_complexity,
                v.verified_first_green,
                ROUND(VECTOR_DISTANCE(v.embedding, p_query_vector, COSINE), 6) AS cosine_distance,
                ROUND(1 - VECTOR_DISTANCE(v.embedding, p_query_vector, COSINE), 6) AS cosine_similarity,
                v.created_at
            FROM HGB_AST_VECTORS v
            WHERE v.tenant_id = NVL(p_tenant_id, 'default')
              AND (p_compiler_code IS NULL OR v.compiler_code = p_compiler_code)
              AND (NVL(p_only_verified, 1) = 0 OR v.verified_first_green = 1)
            ORDER BY VECTOR_DISTANCE(v.embedding, p_query_vector, COSINE) ASC
            FETCH FIRST l_limit ROWS ONLY;
    END FIND_OPTIMAL_HEALING_PATCH;

    PROCEDURE FIND_OPTIMAL_HEALING_PATCH_TXT(
        p_query_vector_txt IN  CLOB,
        p_tenant_id        IN  VARCHAR2    DEFAULT 'default',
        p_compiler_code    IN  VARCHAR2    DEFAULT NULL,
        p_top_k            IN  PLS_INTEGER DEFAULT 5,
        p_only_verified    IN  NUMBER      DEFAULT 1,
        p_results_cursor   OUT SYS_REFCURSOR
    ) IS
        l_vec VECTOR(128, FLOAT32);
    BEGIN
        l_vec := TO_VECTOR(p_query_vector_txt, 128, FLOAT32);
        FIND_OPTIMAL_HEALING_PATCH(
            p_query_vector   => l_vec,
            p_tenant_id      => p_tenant_id,
            p_compiler_code  => p_compiler_code,
            p_top_k          => p_top_k,
            p_only_verified  => p_only_verified,
            p_results_cursor => p_results_cursor
        );
    END FIND_OPTIMAL_HEALING_PATCH_TXT;

    -- -------------------------------------------------------------------------
    -- 2. MONITOR_LATENCY_AND_SCALE_VMS
    -- -------------------------------------------------------------------------
    PROCEDURE MONITOR_LATENCY_AND_SCALE_VMS(
        p_tenant_id       IN  VARCHAR2    DEFAULT 'default',
        p_threshold_ms    IN  NUMBER      DEFAULT 120.0,
        p_window_minutes  IN  PLS_INTEGER DEFAULT 15,
        p_daemon_base_url IN  VARCHAR2    DEFAULT 'http://127.0.0.1:7777',
        p_bearer_token    IN  VARCHAR2    DEFAULT NULL,
        p_hmac_secret     IN  VARCHAR2    DEFAULT NULL,
        p_result_json     OUT CLOB
    ) IS
        l_p95_ms           NUMBER := 0;
        l_p99_ms           NUMBER := 0;
        l_avg_ms           NUMBER := 0;
        l_sample_cnt       NUMBER := 0;
        l_sysmetric_ms     NUMBER := 0;
        l_effective_p99_ms NUMBER := 0;
        l_scale_triggered  BOOLEAN := FALSE;
        l_scale_action     VARCHAR2(32) := 'HOLD';
        l_vm_array         JSON_ARRAY_T := JSON_ARRAY_T();
        l_vm_obj           JSON_OBJECT_T;
        l_req_obj          JSON_OBJECT_T := JSON_OBJECT_T();
        l_res_obj          JSON_OBJECT_T := JSON_OBJECT_T();
        l_req_body         CLOB;
        l_resp_body        CLOB;
        l_endpoint_url     VARCHAR2(1024);
        l_timestamp_iso    VARCHAR2(64);
        l_hmac_hex         VARCHAR2(128);
        l_http_status      PLS_INTEGER := 0;
        l_header_idx       PLS_INTEGER := 1;
        l_new_vcpu         NUMBER;
        l_new_mem_mib      NUMBER;
        l_scaled_vm_count  PLS_INTEGER := 0;
    BEGIN
        -- 1. Compute rolling p95/p99 DB latency from HGB_TELEMETRY_EVENTS
        SELECT
            COUNT(*),
            NVL(AVG(db_latency_ms), 0),
            NVL(PERCENTILE_CONT(0.95) WITHIN GROUP (ORDER BY db_latency_ms), 0),
            NVL(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY db_latency_ms), 0)
        INTO
            l_sample_cnt,
            l_avg_ms,
            l_p95_ms,
            l_p99_ms
        FROM HGB_TELEMETRY_EVENTS
        WHERE tenant_id = NVL(p_tenant_id, 'default')
          AND created_at >= SYSTIMESTAMP - NUMTODSINTERVAL(GREATEST(1, NVL(p_window_minutes, 15)), 'MINUTE');

        -- 2. Query V$SYSMETRIC SQL Service Response Time (centiseconds -> ms)
        BEGIN
            SELECT NVL(MAX(value) * 10, 0)
            INTO l_sysmetric_ms
            FROM V$SYSMETRIC
            WHERE metric_name IN ('SQL Service Response Time', 'Database CPU Time Ratio')
              AND group_id = 2;
        EXCEPTION
            WHEN OTHERS THEN
                l_sysmetric_ms := 0;
        END;

        l_effective_p99_ms := GREATEST(l_p99_ms, l_sysmetric_ms);

        -- 3. Evaluate latency breach against threshold
        IF l_effective_p99_ms > p_threshold_ms OR l_p95_ms > p_threshold_ms THEN
            l_scale_triggered := TRUE;
            l_scale_action    := 'SCALE_UP';
        ELSIF l_sample_cnt > 5 AND l_effective_p99_ms < (p_threshold_ms * 0.25) THEN
            l_scale_action    := 'SCALE_DOWN';
        ELSE
            l_scale_action    := 'HOLD';
        END IF;

        -- 4. Build scaling directives for active Firecracker MicroVMs
        FOR vm_rec IN (
            SELECT vm_id, node_id, status, vcpu_count, mem_size_mib, cpu_utilization_pct
            FROM HGB_MICROVM_RESOURCE_STATE
            WHERE tenant_id = NVL(p_tenant_id, 'default')
              AND status IN ('IDLE', 'RUNNING', 'SCALING')
            ORDER BY cpu_utilization_pct DESC
        ) LOOP
            IF l_scale_action = 'SCALE_UP' THEN
                l_new_vcpu    := LEAST(16, vm_rec.vcpu_count + GREATEST(1, CEIL(vm_rec.vcpu_count * 0.5)));
                l_new_mem_mib := LEAST(16384, vm_rec.mem_size_mib + 512);
            ELSIF l_scale_action = 'SCALE_DOWN' AND vm_rec.vcpu_count > 2 THEN
                l_new_vcpu    := GREATEST(2, vm_rec.vcpu_count - 1);
                l_new_mem_mib := GREATEST(512, vm_rec.mem_size_mib - 256);
            ELSE
                l_new_vcpu    := vm_rec.vcpu_count;
                l_new_mem_mib := vm_rec.mem_size_mib;
            END IF;

            UPDATE HGB_MICROVM_RESOURCE_STATE
            SET target_vcpu_count   = l_new_vcpu,
                target_mem_size_mib = l_new_mem_mib,
                p95_db_latency_ms   = ROUND(l_p95_ms, 3),
                p99_db_latency_ms   = ROUND(l_effective_p99_ms, 3),
                scale_action        = l_scale_action,
                last_scaled_at      = CASE WHEN l_scale_triggered THEN SYSTIMESTAMP ELSE last_scaled_at END
            WHERE vm_id = vm_rec.vm_id;

            l_vm_obj := JSON_OBJECT_T();
            l_vm_obj.PUT('vm_id', vm_rec.vm_id);
            l_vm_obj.PUT('node_id', vm_rec.node_id);
            l_vm_obj.PUT('current_vcpu', vm_rec.vcpu_count);
            l_vm_obj.PUT('target_vcpu', l_new_vcpu);
            l_vm_obj.PUT('current_mem_mib', vm_rec.mem_size_mib);
            l_vm_obj.PUT('target_mem_mib', l_new_mem_mib);
            l_vm_obj.PUT('action', l_scale_action);
            l_vm_array.APPEND(l_vm_obj);
            l_scaled_vm_count := l_scaled_vm_count + 1;
        END LOOP;

        l_timestamp_iso := TO_CHAR(SYS_EXTRACT_UTC(SYSTIMESTAMP), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"');

        -- 5. On latency spike, invoke Hagibis Rust Daemon POST /api/v1/apex/scale-microvms
        IF l_scale_triggered THEN
            l_req_obj.PUT('tenant_id', NVL(p_tenant_id, 'default'));
            l_req_obj.PUT('triggered_at', l_timestamp_iso);
            l_req_obj.PUT('reason', 'DB_LATENCY_THRESHOLD_BREACH');
            l_req_obj.PUT('threshold_ms', p_threshold_ms);
            l_req_obj.PUT('p95_db_latency_ms', ROUND(l_p95_ms, 3));
            l_req_obj.PUT('p99_db_latency_ms', ROUND(l_effective_p99_ms, 3));
            l_req_obj.PUT('sysmetric_response_ms', ROUND(l_sysmetric_ms, 3));
            l_req_obj.PUT('scale_action', l_scale_action);
            l_req_obj.PUT('directives', l_vm_array);

            l_req_body     := l_req_obj.TO_CLOB();
            l_endpoint_url := RTRIM(NVL(p_daemon_base_url, 'http://127.0.0.1:7777'), '/') || '/api/v1/apex/scale-microvms';
            l_hmac_hex     := COMPUTE_HMAC_SHA256_HEX(l_req_body, p_hmac_secret);

            APEX_WEB_SERVICE.G_REQUEST_HEADERS.DELETE();
            l_header_idx := 1;
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_header_idx).NAME  := 'Content-Type';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_header_idx).VALUE := 'application/json';
            l_header_idx := l_header_idx + 1;

            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_header_idx).NAME  := 'X-Hagibis-Timestamp';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_header_idx).VALUE := l_timestamp_iso;
            l_header_idx := l_header_idx + 1;

            IF p_bearer_token IS NOT NULL THEN
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_header_idx).NAME  := 'Authorization';
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_header_idx).VALUE := 'Bearer ' || p_bearer_token;
                l_header_idx := l_header_idx + 1;
            END IF;

            IF l_hmac_hex IS NOT NULL THEN
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_header_idx).NAME  := 'X-Hagibis-Signature-256';
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_header_idx).VALUE := 'sha256=' || l_hmac_hex;
            END IF;

            BEGIN
                l_resp_body := APEX_WEB_SERVICE.MAKE_REST_REQUEST(
                    p_url              => l_endpoint_url,
                    p_http_method      => 'POST',
                    p_body             => l_req_body,
                    p_transfer_timeout => 10
                );
                l_http_status := APEX_WEB_SERVICE.G_STATUS_CODE;
            EXCEPTION
                WHEN OTHERS THEN
                    l_http_status := 599;
                    l_resp_body   := JSON_OBJECT('dispatch_error' VALUE SQLERRM);
            END;

            INSERT INTO HGB_TELEMETRY_EVENTS (
                tenant_id,
                node_id,
                event_type,
                db_latency_ms,
                cpu_temp_c,
                p99_exec_us,
                payload
            ) VALUES (
                NVL(p_tenant_id, 'default'),
                'oracle-apex-ctrl',
                'SCALE_DIRECTIVE',
                ROUND(l_effective_p99_ms, 3),
                0,
                0,
                JSON(JSON_OBJECT(
                    'http_status' VALUE l_http_status,
                    'endpoint'    VALUE l_endpoint_url,
                    'action'      VALUE l_scale_action,
                    'vm_count'    VALUE l_scaled_vm_count
                ))
            );
        END IF;

        COMMIT;

        l_res_obj.PUT('tenant_id', NVL(p_tenant_id, 'default'));
        l_res_obj.PUT('sample_count', l_sample_cnt);
        l_res_obj.PUT('avg_db_latency_ms', ROUND(l_avg_ms, 3));
        l_res_obj.PUT('p95_db_latency_ms', ROUND(l_p95_ms, 3));
        l_res_obj.PUT('p99_db_latency_ms', ROUND(l_effective_p99_ms, 3));
        l_res_obj.PUT('threshold_ms', p_threshold_ms);
        l_res_obj.PUT('scale_triggered', l_scale_triggered);
        l_res_obj.PUT('scale_action', l_scale_action);
        l_res_obj.PUT('vms_evaluated', l_scaled_vm_count);
        l_res_obj.PUT('daemon_http_status', l_http_status);
        l_res_obj.PUT('directives', l_vm_array);

        p_result_json := l_res_obj.TO_CLOB();
    END MONITOR_LATENCY_AND_SCALE_VMS;

    -- -------------------------------------------------------------------------
    -- 3. EVALUATE_PATCH_COMPLIANCE
    -- -------------------------------------------------------------------------
    PROCEDURE EVALUATE_PATCH_COMPLIANCE(
        p_patch_id         IN  VARCHAR2,
        p_tenant_id        IN  VARCHAR2 DEFAULT 'default',
        p_target_crate     IN  VARCHAR2 DEFAULT 'unknown',
        p_target_file      IN  VARCHAR2,
        p_agent_id         IN  VARCHAR2,
        p_model_name       IN  VARCHAR2 DEFAULT 'hagibis-autopoietic',
        p_pre_hash         IN  VARCHAR2,
        p_post_hash        IN  VARCHAR2,
        p_patch_diff       IN  CLOB,
        p_ed25519_sig      IN  VARCHAR2,
        p_public_key_hex   IN  VARCHAR2 DEFAULT NULL,
        p_merkle_root      IN  VARCHAR2,
        p_merkle_leaf_hash IN  VARCHAR2 DEFAULT NULL,
        p_llm_policy_url   IN  VARCHAR2 DEFAULT NULL,
        p_llm_bearer_token IN  VARCHAR2 DEFAULT NULL,
        p_approved_by      IN  VARCHAR2 DEFAULT NULL,
        p_raise_on_block   IN  NUMBER   DEFAULT 0,
        p_verdict          OUT VARCHAR2,
        p_compliance_score OUT NUMBER,
        p_violations_json  OUT CLOB
    ) IS
        l_score            NUMBER := 100.0;
        l_has_blocking     BOOLEAN := FALSE;
        l_viol_arr         JSON_ARRAY_T := JSON_ARRAY_T();
        l_viol_obj         JSON_OBJECT_T;
        l_diff_text        CLOB := NVL(p_patch_diff, TO_CLOB(''));
        l_diff_lines       NUMBER := 0;
        l_matched          BOOLEAN := FALSE;
        l_llm_req          JSON_OBJECT_T;
        l_llm_resp_clob    CLOB;
        l_llm_resp_obj     JSON_OBJECT_T;
        l_llm_approved     BOOLEAN := TRUE;
        l_llm_risk_score   NUMBER := 0;
        l_llm_rationale    CLOB := 'Deterministic SQL/PLSQL compliance policy evaluation completed.';
        l_hdr_idx          PLS_INTEGER := 1;
    BEGIN
        -- Count diff lines for blast radius rule
        IF DBMS_LOB.GETLENGTH(l_diff_text) > 0 THEN
            l_diff_lines := LENGTH(l_diff_text) - LENGTH(REPLACE(l_diff_text, CHR(10), '')) + 1;
        END IF;

        -- 1. Evaluate deterministic active rules in HGB_COMPLIANCE_POLICIES
        FOR pol IN (
            SELECT
                policy_code,
                policy_name,
                category,
                severity,
                pattern_regex,
                max_risk_penalty,
                blocking_flag,
                remediation_hint
            FROM HGB_COMPLIANCE_POLICIES
            WHERE enabled_flag = 1
            ORDER BY blocking_flag DESC, policy_code ASC
        ) LOOP
            l_matched := FALSE;

            IF pol.policy_code = 'POL-ARCH-005' THEN
                IF l_diff_lines > 250 THEN
                    l_matched := TRUE;
                END IF;
            ELSIF pol.policy_code = 'POL-CRYPTO-007' THEN
                IF p_ed25519_sig IS NULL OR LENGTH(TRIM(p_ed25519_sig)) < 128
                   OR p_merkle_root IS NULL OR LENGTH(TRIM(p_merkle_root)) != 64 THEN
                    l_matched := TRUE;
                END IF;
            ELSIF pol.pattern_regex IS NOT NULL AND DBMS_LOB.GETLENGTH(l_diff_text) > 0 THEN
                -- Evaluate regex against added lines or diff body
                IF REGEXP_LIKE(l_diff_text, pol.pattern_regex, 'im') THEN
                    -- Allow POL-SEC-001 if explicit attested unsafe attribute exists
                    IF pol.policy_code = 'POL-SEC-001'
                       AND REGEXP_LIKE(l_diff_text, '#\[(allow_attested_unsafe|trusted_autopoietic_primitive)\]', 'i') THEN
                        l_matched := FALSE;
                    ELSE
                        l_matched := TRUE;
                    END IF;
                END IF;
            END IF;

            IF l_matched THEN
                l_score := GREATEST(0, l_score - pol.max_risk_penalty);
                IF pol.blocking_flag = 1 THEN
                    l_has_blocking := TRUE;
                END IF;

                l_viol_obj := JSON_OBJECT_T();
                l_viol_obj.PUT('policy_code', pol.policy_code);
                l_viol_obj.PUT('policy_name', pol.policy_name);
                l_viol_obj.PUT('category', pol.category);
                l_viol_obj.PUT('severity', pol.severity);
                l_viol_obj.PUT('blocking', pol.blocking_flag = 1);
                l_viol_obj.PUT('risk_penalty', pol.max_risk_penalty);
                l_viol_obj.PUT('remediation_hint', NVL(pol.remediation_hint, ''));
                l_viol_arr.APPEND(l_viol_obj);
            END IF;
        END LOOP;

        -- 2. Optional external LLM Policy Evaluator REST call via APEX_WEB_SERVICE
        IF p_llm_policy_url IS NOT NULL AND LENGTH(TRIM(p_llm_policy_url)) > 0 THEN
            l_llm_req := JSON_OBJECT_T();
            l_llm_req.PUT('patch_id', p_patch_id);
            l_llm_req.PUT('target_crate', NVL(p_target_crate, 'unknown'));
            l_llm_req.PUT('target_file', p_target_file);
            l_llm_req.PUT('agent_id', p_agent_id);
            l_llm_req.PUT('patch_diff', DBMS_LOB.SUBSTR(l_diff_text, 16000, 1));
            l_llm_req.PUT('deterministic_violations', l_viol_arr);

            APEX_WEB_SERVICE.G_REQUEST_HEADERS.DELETE();
            l_hdr_idx := 1;
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'Content-Type';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := 'application/json';
            IF p_llm_bearer_token IS NOT NULL THEN
                l_hdr_idx := l_hdr_idx + 1;
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'Authorization';
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := 'Bearer ' || p_llm_bearer_token;
            END IF;

            BEGIN
                l_llm_resp_clob := APEX_WEB_SERVICE.MAKE_REST_REQUEST(
                    p_url              => p_llm_policy_url,
                    p_http_method      => 'POST',
                    p_body             => l_llm_req.TO_CLOB(),
                    p_transfer_timeout => 15
                );

                IF APEX_WEB_SERVICE.G_STATUS_CODE BETWEEN 200 AND 299 AND l_llm_resp_clob IS NOT NULL THEN
                    l_llm_resp_obj := JSON_OBJECT_T.PARSE(l_llm_resp_clob);
                    IF l_llm_resp_obj.HAS('approved') THEN
                        l_llm_approved := l_llm_resp_obj.GET_BOOLEAN('approved');
                    END IF;
                    IF l_llm_resp_obj.HAS('risk_score') THEN
                        l_llm_risk_score := l_llm_resp_obj.GET_NUMBER('risk_score');
                        l_score := LEAST(l_score, GREATEST(0, 100 - l_llm_risk_score));
                    END IF;
                    IF l_llm_resp_obj.HAS('rationale') THEN
                        l_llm_rationale := l_llm_resp_obj.GET_STRING('rationale');
                    END IF;

                    IF NOT l_llm_approved THEN
                        l_has_blocking := TRUE;
                        l_viol_obj := JSON_OBJECT_T();
                        l_viol_obj.PUT('policy_code', 'POL-LLM-EVAL');
                        l_viol_obj.PUT('policy_name', 'External LLM Governance Policy Gate');
                        l_viol_obj.PUT('category', 'SEMANTIC_SECURITY');
                        l_viol_obj.PUT('severity', 'HIGH');
                        l_viol_obj.PUT('blocking', TRUE);
                        l_viol_obj.PUT('risk_penalty', l_llm_risk_score);
                        l_viol_obj.PUT('remediation_hint', DBMS_LOB.SUBSTR(l_llm_rationale, 1000, 1));
                        l_viol_arr.APPEND(l_viol_obj);
                    END IF;
                END IF;
            EXCEPTION
                WHEN OTHERS THEN
                    l_llm_rationale := 'External LLM policy endpoint unreachable (' || SQLERRM || '); enforced deterministic policy matrix.';
            END;
        END IF;

        -- 3. Finalize Verdict
        IF l_has_blocking OR l_score < 60 THEN
            p_verdict := 'BLOCKED';
        ELSIF l_score < 85 THEN
            p_verdict := 'PENDING_REVIEW';
        ELSE
            p_verdict := 'APPROVED';
        END IF;

        p_compliance_score := ROUND(LEAST(100, GREATEST(0, l_score)), 2);
        p_violations_json  := l_viol_arr.TO_CLOB();

        -- 4. Persist immutable audit ledger record and alert event
        LOG_IMMUTABLE_AUDIT_AND_ALERT(
            p_patch_id               => p_patch_id,
            p_tenant_id              => p_tenant_id,
            p_target_crate           => p_target_crate,
            p_target_file            => p_target_file,
            p_agent_id               => p_agent_id,
            p_model_name             => p_model_name,
            p_pre_hash               => p_pre_hash,
            p_post_hash              => p_post_hash,
            p_patch_diff             => l_diff_text,
            p_ed25519_sig            => p_ed25519_sig,
            p_public_key_hex         => p_public_key_hex,
            p_merkle_root            => p_merkle_root,
            p_merkle_leaf_hash       => p_merkle_leaf_hash,
            p_compliance_score       => p_compliance_score,
            p_policy_verdict         => p_verdict,
            p_policy_violations_json => p_violations_json,
            p_llm_rationale          => l_llm_rationale,
            p_approved_by            => CASE WHEN p_verdict = 'APPROVED' THEN NVL(p_approved_by, 'AUTOPOIETIC_POLICY_GATE') ELSE p_approved_by END
        );

        -- 5. Raise governance alert if caller requested strict enforcement
        IF p_verdict = 'BLOCKED' AND NVL(p_raise_on_block, 0) = 1 THEN
            RAISE_APPLICATION_ERROR(
                -20910,
                'Patch ' || p_patch_id || ' blocked by Hagibis Enterprise Compliance Policy (score='
                || TO_CHAR(p_compliance_score) || ').'
            );
        END IF;
    END EVALUATE_PATCH_COMPLIANCE;

    -- -------------------------------------------------------------------------
    -- 4. SIGN_OFF_PATCH
    -- -------------------------------------------------------------------------
    PROCEDURE SIGN_OFF_PATCH(
        p_patch_id       IN VARCHAR2,
        p_new_verdict    IN VARCHAR2,
        p_approved_by    IN VARCHAR2,
        p_review_comment IN VARCHAR2 DEFAULT NULL
    ) IS
    BEGIN
        IF p_new_verdict NOT IN ('APPROVED', 'BLOCKED', 'OVERRIDDEN') THEN
            RAISE_APPLICATION_ERROR(-20912, 'Invalid sign-off verdict: ' || p_new_verdict);
        END IF;

        UPDATE HGB_PATCH_AUDIT_LEDGER
        SET policy_verdict = p_new_verdict,
            approved_by    = p_approved_by,
            approved_at    = SYSTIMESTAMP,
            llm_rationale  = CASE
                WHEN p_review_comment IS NOT NULL
                THEN llm_rationale || CHR(10) || '[APEX SIGN-OFF ' || p_approved_by || ']: ' || p_review_comment
                ELSE llm_rationale
            END
        WHERE patch_id = p_patch_id;

        IF SQL%ROWCOUNT = 0 THEN
            RAISE_APPLICATION_ERROR(-20913, 'Patch ID not found in HGB_PATCH_AUDIT_LEDGER: ' || p_patch_id);
        END IF;

        COMMIT;
    END SIGN_OFF_PATCH;

END PKG_HGB_AUTONOMOUS_CTRL;
/

SHOW ERRORS PACKAGE PKG_HGB_AUTONOMOUS_CTRL;
SHOW ERRORS PACKAGE BODY PKG_HGB_AUTONOMOUS_CTRL;
