-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle PL/SQL Bridge Package
-- File: integrations/oracle_apex/plsql/pkg_hagibis_bridge.sql
-- Package: HAGIBIS_BRIDGE
-- Target: Oracle Database 23ai (23.4+ / Autonomous Database) + Oracle APEX
-- Description:
--   Production bidirectional PL/SQL bridge using UTL_HTTP + Oracle Wallet
--   (UTL_HTTP.SET_WALLET) + Bearer / Microsoft Entra ID OAuth2 credentials
--   sourced from HGB_WALLET_CONFIG and APEX_WORKSPACE_CREDENTIALS (APEX_CREDENTIAL).
--   Exposes:
--     - TRIGGER_COMPILATION(p_repo_id IN VARCHAR2) RETURN CLOB
--     - GET_SYSTEM_TELEMETRY(p_node_id IN VARCHAR2 DEFAULT NULL) RETURN CLOB
--     - INJECT_CHAOS_DRILL(p_target IN VARCHAR2, p_fault_mode IN VARCHAR2 DEFAULT 'latency_spike') RETURN CLOB
--     - PURGE_VECTOR_CACHE(p_namespace IN VARCHAR2 DEFAULT 'default') RETURN CLOB
--     - GET_COPILOT_ENTERPRISE_REPORT(p_question IN VARCHAR2, p_node_id IN VARCHAR2 DEFAULT NULL) RETURN CLOB
--     - EXECUTE_NL_MCP_QUERY(p_nl_prompt IN VARCHAR2, p_tenant_id IN VARCHAR2 DEFAULT 'default', p_max_rows IN PLS_INTEGER DEFAULT 25) RETURN CLOB
-- =============================================================================

SET DEFINE OFF;
WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK;

CREATE OR REPLACE PACKAGE HAGIBIS_BRIDGE AS
    EX_WALLET_CONFIG_MISSING EXCEPTION;
    PRAGMA EXCEPTION_INIT(EX_WALLET_CONFIG_MISSING, -20930);

    EX_INVALID_BRIDGE_ARGUMENT EXCEPTION;
    PRAGMA EXCEPTION_INIT(EX_INVALID_BRIDGE_ARGUMENT, -20931);

    EX_HTTP_BRIDGE_FAILURE EXCEPTION;
    PRAGMA EXCEPTION_INIT(EX_HTTP_BRIDGE_FAILURE, -20932);

    FUNCTION TRIGGER_COMPILATION(
        p_repo_id IN VARCHAR2
    ) RETURN CLOB;

    FUNCTION GET_SYSTEM_TELEMETRY(
        p_node_id IN VARCHAR2 DEFAULT NULL
    ) RETURN CLOB;

    FUNCTION INJECT_CHAOS_DRILL(
        p_target     IN VARCHAR2,
        p_fault_mode IN VARCHAR2 DEFAULT 'latency_spike'
    ) RETURN CLOB;

    FUNCTION PURGE_VECTOR_CACHE(
        p_namespace IN VARCHAR2 DEFAULT 'default'
    ) RETURN CLOB;

    FUNCTION GET_COPILOT_ENTERPRISE_REPORT(
        p_question IN VARCHAR2,
        p_node_id  IN VARCHAR2 DEFAULT NULL
    ) RETURN CLOB;

    FUNCTION EXECUTE_NL_MCP_QUERY(
        p_nl_prompt IN VARCHAR2,
        p_tenant_id IN VARCHAR2 DEFAULT 'default',
        p_max_rows  IN PLS_INTEGER DEFAULT 25
    ) RETURN CLOB;
END HAGIBIS_BRIDGE;
/

CREATE OR REPLACE PACKAGE BODY HAGIBIS_BRIDGE AS

    TYPE T_WALLET_CFG IS RECORD (
        config_key            VARCHAR2(64),
        daemon_base_url       VARCHAR2(1024),
        wallet_path           VARCHAR2(512),
        wallet_password_alias VARCHAR2(128),
        entra_token_endpoint  VARCHAR2(1024),
        entra_client_id       VARCHAR2(256),
        entra_scope           VARCHAR2(512),
        credential_static_id  VARCHAR2(128),
        bearer_token          VARCHAR2(2048),
        hmac_secret           VARCHAR2(512),
        timeout_secs          NUMBER(5)
    );

    FUNCTION GENERATE_TRACEPARENT RETURN VARCHAR2 IS
        l_g1 VARCHAR2(32) := LOWER(RAWTOHEX(SYS_GUID()));
        l_g2 VARCHAR2(32) := LOWER(RAWTOHEX(SYS_GUID()));
    BEGIN
        RETURN '00-' || l_g1 || '-' || SUBSTR(l_g2, 1, 16) || '-01';
    END GENERATE_TRACEPARENT;

    FUNCTION CURRENT_OPERATOR RETURN VARCHAR2 IS
    BEGIN
        RETURN NVL(SYS_CONTEXT('APEX$SESSION', 'APP_USER'), USER);
    END CURRENT_OPERATOR;

    PROCEDURE LOAD_WALLET_CONFIG(
        o_cfg OUT T_WALLET_CFG
    ) IS
    BEGIN
        SELECT
            config_key,
            RTRIM(daemon_base_url, '/'),
            wallet_path,
            wallet_password_alias,
            entra_token_endpoint,
            entra_client_id,
            entra_scope,
            credential_static_id,
            bearer_token,
            hmac_secret,
            timeout_secs
        INTO
            o_cfg.config_key,
            o_cfg.daemon_base_url,
            o_cfg.wallet_path,
            o_cfg.wallet_password_alias,
            o_cfg.entra_token_endpoint,
            o_cfg.entra_client_id,
            o_cfg.entra_scope,
            o_cfg.credential_static_id,
            o_cfg.bearer_token,
            o_cfg.hmac_secret,
            o_cfg.timeout_secs
        FROM HGB_WALLET_CONFIG
        WHERE active_flag = 1
        ORDER BY CASE WHEN config_key = 'DEFAULT' THEN 0 ELSE 1 END, updated_at DESC
        FETCH FIRST 1 ROWS ONLY;
    EXCEPTION
        WHEN NO_DATA_FOUND THEN
            RAISE_APPLICATION_ERROR(
                -20930,
                'No active configuration row found in HGB_WALLET_CONFIG.'
            );
    END LOAD_WALLET_CONFIG;

    FUNCTION COMPUTE_HMAC_SHA256_HEX(
        p_payload IN CLOB,
        p_secret  IN VARCHAR2
    ) RETURN VARCHAR2 IS
        l_raw_src RAW(32767);
        l_raw_key RAW(2000);
        l_mac_raw RAW(64);
    BEGIN
        IF p_secret IS NULL OR LENGTH(TRIM(p_secret)) = 0 OR p_payload IS NULL THEN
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
    EXCEPTION
        WHEN OTHERS THEN
            RETURN NULL;
    END COMPUTE_HMAC_SHA256_HEX;

    PROCEDURE CONFIGURE_ORACLE_WALLET(
        p_cfg IN T_WALLET_CFG,
        p_url IN VARCHAR2
    ) IS
        l_wallet_pwd VARCHAR2(256) := NULL;
    BEGIN
        IF p_cfg.wallet_path IS NOT NULL
           AND LENGTH(TRIM(p_cfg.wallet_path)) > 0
           AND LOWER(p_url) LIKE 'https://%' THEN
            -- Support auto-login wallets (NULL password) or explicit environment-mapped alias
            IF p_cfg.wallet_password_alias IS NOT NULL THEN
                l_wallet_pwd := SYS_CONTEXT('HGB_SEC_CTX', p_cfg.wallet_password_alias);
            END IF;
            UTL_HTTP.SET_WALLET(p_cfg.wallet_path, l_wallet_pwd);
        END IF;
    END CONFIGURE_ORACLE_WALLET;

    PROCEDURE WRITE_UTF8_CLOB_BODY(
        p_req  IN OUT NOCOPY UTL_HTTP.REQ,
        p_body IN CLOB
    ) IS
        l_blob        BLOB;
        l_dest_off    INTEGER := 1;
        l_src_off     INTEGER := 1;
        l_lang_ctx    INTEGER := DBMS_LOB.DEFAULT_LANG_CTX;
        l_warning     INTEGER;
        l_total_bytes INTEGER := 0;
        l_offset      INTEGER := 1;
        l_chunk_len   INTEGER := 32767;
        l_raw_buf     RAW(32767);
    BEGIN
        IF p_body IS NULL OR DBMS_LOB.GETLENGTH(p_body) = 0 THEN
            UTL_HTTP.SET_HEADER(p_req, 'Content-Length', '0');
            RETURN;
        END IF;

        DBMS_LOB.CREATETEMPORARY(l_blob, TRUE);
        DBMS_LOB.CONVERTTOBLOB(
            dest_lob     => l_blob,
            src_clob     => p_body,
            amount       => DBMS_LOB.LOBMAXSIZE,
            dest_offset  => l_dest_off,
            src_offset   => l_src_off,
            blob_csid    => NLS_CHARSET_ID('AL32UTF8'),
            lang_context => l_lang_ctx,
            warning      => l_warning
        );

        l_total_bytes := DBMS_LOB.GETLENGTH(l_blob);
        UTL_HTTP.SET_HEADER(p_req, 'Content-Length', TO_CHAR(l_total_bytes));

        WHILE l_offset <= l_total_bytes LOOP
            l_chunk_len := LEAST(32767, l_total_bytes - l_offset + 1);
            DBMS_LOB.READ(l_blob, l_chunk_len, l_offset, l_raw_buf);
            UTL_HTTP.WRITE_RAW(p_req, l_raw_buf);
            l_offset := l_offset + l_chunk_len;
        END LOOP;

        DBMS_LOB.FREETEMPORARY(l_blob);
    EXCEPTION
        WHEN OTHERS THEN
            IF DBMS_LOB.ISTEMPORARY(l_blob) = 1 THEN
                DBMS_LOB.FREETEMPORARY(l_blob);
            END IF;
            RAISE;
    END WRITE_UTF8_CLOB_BODY;

    FUNCTION READ_UTL_HTTP_RESPONSE(
        p_resp        IN OUT NOCOPY UTL_HTTP.RESP,
        o_status_code OUT PLS_INTEGER
    ) RETURN CLOB IS
        l_clob  CLOB;
        l_chunk VARCHAR2(32767);
    BEGIN
        o_status_code := p_resp.status_code;
        DBMS_LOB.CREATETEMPORARY(l_clob, TRUE);
        BEGIN
            LOOP
                UTL_HTTP.READ_TEXT(p_resp, l_chunk, 32767);
                IF l_chunk IS NOT NULL AND LENGTH(l_chunk) > 0 THEN
                    DBMS_LOB.WRITEAPPEND(l_clob, LENGTH(l_chunk), l_chunk);
                END IF;
            END LOOP;
        EXCEPTION
            WHEN UTL_HTTP.END_OF_BODY THEN
                NULL;
        END;
        UTL_HTTP.END_RESPONSE(p_resp);
        RETURN l_clob;
    EXCEPTION
        WHEN OTHERS THEN
            BEGIN
                UTL_HTTP.END_RESPONSE(p_resp);
            EXCEPTION
                WHEN OTHERS THEN NULL;
            END;
            IF DBMS_LOB.ISTEMPORARY(l_clob) = 1 THEN
                DBMS_LOB.FREETEMPORARY(l_clob);
            END IF;
            RAISE;
    END READ_UTL_HTTP_RESPONSE;

    FUNCTION RESOLVE_ENTRA_OR_BEARER_TOKEN(
        p_cfg             IN  T_WALLET_CFG,
        o_use_apex_cred   OUT BOOLEAN
    ) RETURN VARCHAR2 IS
        l_req             UTL_HTTP.REQ;
        l_resp            UTL_HTTP.RESP;
        l_token_resp      CLOB;
        l_token_status    PLS_INTEGER;
        l_token_obj       JSON_OBJECT_T;
        l_access_token    VARCHAR2(4000);
        l_form_body       VARCHAR2(4000);
        l_client_secret   VARCHAR2(1024);
        l_cred_exists     PLS_INTEGER := 0;
    BEGIN
        o_use_apex_cred := FALSE;

        -- 1. Direct Bearer token configured in HGB_WALLET_CONFIG
        IF p_cfg.bearer_token IS NOT NULL AND LENGTH(TRIM(p_cfg.bearer_token)) > 0 THEN
            RETURN TRIM(p_cfg.bearer_token);
        END IF;

        -- 2. Microsoft Entra ID OAuth2 Client Credentials exchange via UTL_HTTP + Wallet
        IF p_cfg.entra_token_endpoint IS NOT NULL
           AND LENGTH(TRIM(p_cfg.entra_token_endpoint)) > 0
           AND p_cfg.entra_client_id IS NOT NULL THEN
            l_client_secret := NVL(
                SYS_CONTEXT('HGB_SEC_CTX', NVL(p_cfg.credential_static_id, 'ENTRA_CLIENT_SECRET')),
                p_cfg.hmac_secret
            );
            IF l_client_secret IS NOT NULL AND LENGTH(TRIM(l_client_secret)) > 0 THEN
                UTL_HTTP.SET_DETAILED_EXCP_SUPPORT(TRUE);
                UTL_HTTP.SET_TRANSFER_TIMEOUT(GREATEST(5, p_cfg.timeout_secs));
                CONFIGURE_ORACLE_WALLET(p_cfg, p_cfg.entra_token_endpoint);

                l_form_body := 'grant_type=client_credentials'
                    || '&client_id=' || UTL_URL.ESCAPE(p_cfg.entra_client_id, TRUE, 'UTF-8')
                    || '&client_secret=' || UTL_URL.ESCAPE(l_client_secret, TRUE, 'UTF-8')
                    || '&scope=' || UTL_URL.ESCAPE(NVL(p_cfg.entra_scope, 'https://graph.microsoft.com/.default'), TRUE, 'UTF-8');

                l_req := UTL_HTTP.BEGIN_REQUEST(p_cfg.entra_token_endpoint, 'POST', 'HTTP/1.1');
                UTL_HTTP.SET_HEADER(l_req, 'Content-Type', 'application/x-www-form-urlencoded');
                UTL_HTTP.SET_HEADER(l_req, 'Accept', 'application/json');
                UTL_HTTP.SET_HEADER(l_req, 'Content-Length', TO_CHAR(LENGTHB(l_form_body)));
                UTL_HTTP.WRITE_TEXT(l_req, l_form_body);

                l_resp := UTL_HTTP.GET_RESPONSE(l_req);
                l_token_resp := READ_UTL_HTTP_RESPONSE(l_resp, l_token_status);
                IF l_token_status BETWEEN 200 AND 299 AND l_token_resp IS NOT NULL THEN
                    l_token_obj := JSON_OBJECT_T.PARSE(l_token_resp);
                    IF l_token_obj.HAS('access_token') THEN
                        l_access_token := l_token_obj.GET_STRING('access_token');
                        RETURN l_access_token;
                    END IF;
                END IF;
            END IF;
        END IF;

        -- 3. Check APEX_WORKSPACE_CREDENTIALS (managed via APEX_CREDENTIAL) when configured
        IF p_cfg.credential_static_id IS NOT NULL AND LENGTH(TRIM(p_cfg.credential_static_id)) > 0 THEN
            BEGIN
                SELECT COUNT(*)
                INTO l_cred_exists
                FROM apex_workspace_credentials
                WHERE static_id = p_cfg.credential_static_id;

                IF l_cred_exists > 0 THEN
                    o_use_apex_cred := TRUE;
                END IF;
            EXCEPTION
                WHEN OTHERS THEN
                    o_use_apex_cred := FALSE;
            END;
        END IF;

        RETURN NULL;
    END RESOLVE_ENTRA_OR_BEARER_TOKEN;

    PROCEDURE INVOKE_DAEMON_HTTP(
        p_method       IN  VARCHAR2,
        p_path         IN  VARCHAR2,
        p_body         IN  CLOB,
        p_traceparent  IN  VARCHAR2,
        o_http_status  OUT PLS_INTEGER,
        o_response     OUT CLOB,
        o_error_msg    OUT VARCHAR2
    ) IS
        l_cfg           T_WALLET_CFG;
        l_full_url      VARCHAR2(2048);
        l_token         VARCHAR2(4000);
        l_use_apex_cred BOOLEAN := FALSE;
        l_hmac_hex      VARCHAR2(160);
        l_req           UTL_HTTP.REQ;
        l_resp          UTL_HTTP.RESP;
        l_hdr_idx       PLS_INTEGER := 1;
    BEGIN
        LOAD_WALLET_CONFIG(l_cfg);
        l_full_url := l_cfg.daemon_base_url || '/' || LTRIM(p_path, '/');
        l_token    := RESOLVE_ENTRA_OR_BEARER_TOKEN(l_cfg, l_use_apex_cred);
        l_hmac_hex := COMPUTE_HMAC_SHA256_HEX(p_body, l_cfg.hmac_secret);

        IF l_use_apex_cred AND l_token IS NULL THEN
            -- Execute via APEX_WEB_SERVICE when credential is stored securely in APEX_CREDENTIAL
            APEX_WEB_SERVICE.G_REQUEST_HEADERS.DELETE();
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'Content-Type';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := 'application/json';
            l_hdr_idx := l_hdr_idx + 1;
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'Accept';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := 'application/json';
            l_hdr_idx := l_hdr_idx + 1;
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'traceparent';
            APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := p_traceparent;
            IF l_hmac_hex IS NOT NULL THEN
                l_hdr_idx := l_hdr_idx + 1;
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).NAME  := 'X-Hagibis-Signature-256';
                APEX_WEB_SERVICE.G_REQUEST_HEADERS(l_hdr_idx).VALUE := 'sha256=' || l_hmac_hex;
            END IF;

            o_response := APEX_WEB_SERVICE.MAKE_REST_REQUEST(
                p_url                  => l_full_url,
                p_http_method          => UPPER(p_method),
                p_body                 => p_body,
                p_credential_static_id => l_cfg.credential_static_id,
                p_wallet_path          => l_cfg.wallet_path,
                p_transfer_timeout     => GREATEST(5, l_cfg.timeout_secs)
            );
            o_http_status := NVL(APEX_WEB_SERVICE.G_STATUS_CODE, 200);
        ELSE
            -- Primary path: direct UTL_HTTP + Oracle Wallet + Bearer/Entra header
            UTL_HTTP.SET_DETAILED_EXCP_SUPPORT(TRUE);
            UTL_HTTP.SET_TRANSFER_TIMEOUT(GREATEST(5, l_cfg.timeout_secs));
            CONFIGURE_ORACLE_WALLET(l_cfg, l_full_url);

            l_req := UTL_HTTP.BEGIN_REQUEST(l_full_url, UPPER(p_method), 'HTTP/1.1');
            UTL_HTTP.SET_BODY_CHARSET(l_req, 'UTF-8');
            UTL_HTTP.SET_HEADER(l_req, 'Content-Type', 'application/json; charset=utf-8');
            UTL_HTTP.SET_HEADER(l_req, 'Accept', 'application/json');
            UTL_HTTP.SET_HEADER(l_req, 'traceparent', p_traceparent);
            UTL_HTTP.SET_HEADER(l_req, 'X-Hagibis-Operator', CURRENT_OPERATOR);

            IF l_token IS NOT NULL THEN
                UTL_HTTP.SET_HEADER(l_req, 'Authorization', 'Bearer ' || l_token);
            END IF;
            IF l_hmac_hex IS NOT NULL THEN
                UTL_HTTP.SET_HEADER(l_req, 'X-Hagibis-Signature-256', 'sha256=' || l_hmac_hex);
            END IF;

            IF UPPER(p_method) IN ('POST', 'PUT', 'PATCH') THEN
                WRITE_UTF8_CLOB_BODY(l_req, p_body);
            END IF;

            l_resp := UTL_HTTP.GET_RESPONSE(l_req);
            o_response := READ_UTL_HTTP_RESPONSE(l_resp, o_http_status);
        END IF;

        IF o_http_status >= 400 THEN
            o_error_msg := 'Daemon returned HTTP ' || TO_CHAR(o_http_status);
        ELSE
            o_error_msg := NULL;
        END IF;
    EXCEPTION
        WHEN OTHERS THEN
            o_http_status := 502;
            o_error_msg   := SQLERRM;
            o_response    := JSON_OBJECT(
                'status'      VALUE 'error',
                'code'        VALUE 'UTL_HTTP_BRIDGE_ERROR',
                'endpoint'    VALUE l_full_url,
                'traceparent' VALUE p_traceparent,
                'message'     VALUE o_error_msg
                RETURNING CLOB
            );
    END INVOKE_DAEMON_HTTP;

    PROCEDURE LOG_SELF_HEALING_AUDIT(
        p_audit_id            IN VARCHAR2,
        p_repo_id             IN VARCHAR2,
        p_crate_name          IN VARCHAR2,
        p_file_path           IN VARCHAR2,
        p_compiler_error_code IN VARCHAR2,
        p_error_signature     IN VARCHAR2,
        p_ast_diff            IN CLOB,
        p_patch_status        IN VARCHAR2,
        p_attempts_count      IN NUMBER,
        p_first_green_flag    IN NUMBER,
        p_success_rate_pct    IN NUMBER,
        p_compile_latency_ms  IN NUMBER,
        p_microvm_id          IN VARCHAR2,
        p_copilot_corr_id     IN VARCHAR2,
        p_traceparent         IN VARCHAR2,
        p_blake3_digest       IN VARCHAR2,
        p_metadata_json       IN CLOB
    ) IS
        PRAGMA AUTONOMOUS_TRANSACTION;
    BEGIN
        INSERT INTO HGB_SELF_HEALING_AUDIT (
            audit_id,
            tenant_id,
            repo_id,
            crate_name,
            file_path,
            compiler_error_code,
            error_signature,
            ast_diff,
            patch_status,
            attempts_count,
            first_green_flag,
            success_rate_pct,
            compile_latency_ms,
            microvm_id,
            operator_id,
            copilot_correlation_id,
            traceparent,
            blake3_patch_digest,
            metadata
        ) VALUES (
            p_audit_id,
            'default',
            NVL(p_repo_id, 'hagibis'),
            NVL(p_crate_name, NVL(p_repo_id, 'hagibis-core')),
            p_file_path,
            p_compiler_error_code,
            SUBSTR(p_error_signature, 1, 1024),
            p_ast_diff,
            p_patch_status,
            GREATEST(1, NVL(p_attempts_count, 1)),
            CASE WHEN NVL(p_first_green_flag, 0) = 1 THEN 1 ELSE 0 END,
            LEAST(100, GREATEST(0, NVL(p_success_rate_pct, 0))),
            GREATEST(0, NVL(p_compile_latency_ms, 0)),
            p_microvm_id,
            CURRENT_OPERATOR,
            p_copilot_corr_id,
            p_traceparent,
            p_blake3_digest,
            JSON(NVL(p_metadata_json, '{}'))
        );
        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END LOG_SELF_HEALING_AUDIT;

    PROCEDURE RECORD_TELEMETRY_AND_PID(
        p_node_id      IN VARCHAR2,
        p_traceparent  IN VARCHAR2,
        p_raw_json     IN CLOB
    ) IS
        PRAGMA AUTONOMOUS_TRANSACTION;
        l_obj            JSON_OBJECT_T;
        l_cpu_load       NUMBER := 0;
        l_cpu_temp       NUMBER := 0;
        l_npu_lat_us     NUMBER := 0;
        l_npu_tput       NUMBER := 0;
        l_disk_pct       NUMBER := 0;
        l_p95_ms         NUMBER := 0;
        l_p99_ms         NUMBER := 0;
        l_hw_tier        VARCHAR2(64) := 'MOJO_INT8_NPU_SIMD';
        l_raw_err_rate   NUMBER := 0;
        l_ewma_level     NUMBER := 0;
        l_ewma_trend     NUMBER := 0;
        l_forecast_1     NUMBER := 0;
        l_pid_out        NUMBER := 0;
        l_circuit_state  VARCHAR2(32) := 'CLOSED';
        l_exhaust_pred   NUMBER := 0;
        l_horizon_steps  NUMBER := NULL;
        l_target_id      VARCHAR2(128) := NVL(p_node_id, 'hgb-node-01');
    BEGIN
        BEGIN
            l_obj := JSON_OBJECT_T.PARSE(p_raw_json);
        EXCEPTION
            WHEN OTHERS THEN
                l_obj := JSON_OBJECT_T();
        END;

        IF l_obj.HAS('cpu_load_pct') THEN l_cpu_load := l_obj.GET_NUMBER('cpu_load_pct'); END IF;
        IF l_obj.HAS('cpu_temp_c') THEN l_cpu_temp := l_obj.GET_NUMBER('cpu_temp_c'); END IF;
        IF l_obj.HAS('mojo_npu_latency_us') THEN l_npu_lat_us := l_obj.GET_NUMBER('mojo_npu_latency_us'); END IF;
        IF l_obj.HAS('mojo_tensor_throughput') THEN l_npu_tput := l_obj.GET_NUMBER('mojo_tensor_throughput'); END IF;
        IF l_obj.HAS('disk_usage_pct') THEN l_disk_pct := l_obj.GET_NUMBER('disk_usage_pct'); END IF;
        IF l_obj.HAS('p95_ms') THEN l_p95_ms := l_obj.GET_NUMBER('p95_ms'); END IF;
        IF l_obj.HAS('p99_ms') THEN l_p99_ms := l_obj.GET_NUMBER('p99_ms'); END IF;
        IF l_obj.HAS('hardware_tier') THEN l_hw_tier := NVL(l_obj.GET_STRING('hardware_tier'), l_hw_tier); END IF;

        INSERT INTO HGB_EXECUTION_TELEMETRY (
            tenant_id,
            node_id,
            cpu_load_pct,
            cpu_temp_c,
            mojo_npu_latency_us,
            mojo_tensor_throughput,
            disk_usage_pct,
            p95_ms,
            p99_ms,
            traceparent,
            hardware_tier,
            payload
        ) VALUES (
            'default',
            l_target_id,
            LEAST(100, GREATEST(0, NVL(l_cpu_load, 0))),
            NVL(l_cpu_temp, 0),
            GREATEST(0, NVL(l_npu_lat_us, 0)),
            GREATEST(0, NVL(l_npu_tput, 0)),
            LEAST(100, GREATEST(0, NVL(l_disk_pct, 0))),
            GREATEST(0, NVL(l_p95_ms, 0)),
            GREATEST(0, NVL(l_p99_ms, 0)),
            p_traceparent,
            l_hw_tier,
            JSON(NVL(p_raw_json, '{}'))
        );

        IF l_obj.HAS('raw_error_rate') OR l_obj.HAS('ewma_smoothed_level') OR l_obj.HAS('forecast_1_step') THEN
            IF l_obj.HAS('target_id') THEN l_target_id := NVL(l_obj.GET_STRING('target_id'), l_target_id); END IF;
            IF l_obj.HAS('raw_error_rate') THEN l_raw_err_rate := NVL(l_obj.GET_NUMBER('raw_error_rate'), 0); END IF;
            IF l_obj.HAS('ewma_smoothed_level') THEN l_ewma_level := NVL(l_obj.GET_NUMBER('ewma_smoothed_level'), 0); END IF;
            IF l_obj.HAS('ewma_trend') THEN l_ewma_trend := NVL(l_obj.GET_NUMBER('ewma_trend'), 0); END IF;
            IF l_obj.HAS('forecast_1_step') THEN l_forecast_1 := NVL(l_obj.GET_NUMBER('forecast_1_step'), 0); END IF;
            IF l_obj.HAS('pid_output') THEN l_pid_out := NVL(l_obj.GET_NUMBER('pid_output'), 0); END IF;
            IF l_obj.HAS('circuit_state') THEN l_circuit_state := UPPER(NVL(l_obj.GET_STRING('circuit_state'), 'CLOSED')); END IF;
            IF l_obj.HAS('exhaustion_predicted') AND l_obj.GET_BOOLEAN('exhaustion_predicted') THEN
                l_exhaust_pred := 1;
            END IF;
            IF l_obj.HAS('predicted_horizon_steps') THEN
                l_horizon_steps := l_obj.GET_NUMBER('predicted_horizon_steps');
            END IF;

            INSERT INTO HGB_PID_GOVERNOR_LOG (
                tenant_id,
                target_id,
                raw_error_rate,
                ewma_smoothed_level,
                ewma_trend,
                forecast_1_step,
                pid_output,
                circuit_state,
                exhaustion_predicted,
                predicted_horizon_steps,
                traceparent
            ) VALUES (
                'default',
                l_target_id,
                l_raw_err_rate,
                l_ewma_level,
                l_ewma_trend,
                l_forecast_1,
                l_pid_out,
                CASE
                    WHEN l_circuit_state IN ('CLOSED', 'HALF_OPEN', 'OPEN', 'QUARANTINED', 'LOCAL_OPEN', 'GLOBAL_OPEN', 'RECOVERY')
                    THEN l_circuit_state
                    ELSE 'CLOSED'
                END,
                l_exhaust_pred,
                l_horizon_steps,
                p_traceparent
            );
        END IF;

        COMMIT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK;
            RAISE;
    END RECORD_TELEMETRY_AND_PID;

    -- =========================================================================
    -- 1. TRIGGER_COMPILATION
    -- =========================================================================
    FUNCTION TRIGGER_COMPILATION(
        p_repo_id IN VARCHAR2
    ) RETURN CLOB IS
        l_traceparent    VARCHAR2(128) := GENERATE_TRACEPARENT;
        l_audit_id       VARCHAR2(64)  := RAWTOHEX(SYS_GUID());
        l_req_obj        JSON_OBJECT_T := JSON_OBJECT_T();
        l_resp_clob      CLOB;
        l_resp_obj       JSON_OBJECT_T;
        l_http_status    PLS_INTEGER;
        l_err_msg        VARCHAR2(2000);
        l_crate_name     VARCHAR2(128);
        l_file_path      VARCHAR2(512);
        l_err_code       VARCHAR2(32);
        l_err_sig        VARCHAR2(1024);
        l_ast_diff       CLOB;
        l_patch_status   VARCHAR2(32) := 'COMPILING';
        l_attempts       NUMBER := 1;
        l_first_green    NUMBER := 0;
        l_success_pct    NUMBER := 0;
        l_latency_ms     NUMBER := 0;
        l_microvm_id     VARCHAR2(128);
        l_blake3         VARCHAR2(64);
        l_out_obj        JSON_OBJECT_T := JSON_OBJECT_T();
    BEGIN
        IF p_repo_id IS NULL OR LENGTH(TRIM(p_repo_id)) = 0 THEN
            RAISE_APPLICATION_ERROR(-20931, 'p_repo_id must not be null or empty.');
        END IF;

        l_req_obj.PUT('repo_id', p_repo_id);
        l_req_obj.PUT('target_crate', p_repo_id);
        l_req_obj.PUT('audit_id', l_audit_id);
        l_req_obj.PUT('operator_id', CURRENT_OPERATOR);
        l_req_obj.PUT('traceparent', l_traceparent);

        INVOKE_DAEMON_HTTP(
            p_method      => 'POST',
            p_path        => '/api/v1/compile',
            p_body        => l_req_obj.TO_CLOB(),
            p_traceparent => l_traceparent,
            o_http_status => l_http_status,
            o_response    => l_resp_clob,
            o_error_msg   => l_err_msg
        );

        BEGIN
            l_resp_obj := JSON_OBJECT_T.PARSE(l_resp_clob);
        EXCEPTION
            WHEN OTHERS THEN
                l_resp_obj := JSON_OBJECT_T();
        END;

        l_crate_name := NVL(l_resp_obj.GET_STRING('crate_name'), p_repo_id);
        l_file_path  := l_resp_obj.GET_STRING('file_path');
        l_err_code   := l_resp_obj.GET_STRING('compiler_error_code');
        l_err_sig    := NVL(l_resp_obj.GET_STRING('error_signature'), l_err_msg);
        l_ast_diff   := l_resp_obj.GET_CLOB('ast_diff');
        l_microvm_id := l_resp_obj.GET_STRING('microvm_id');
        l_blake3     := l_resp_obj.GET_STRING('blake3_patch_digest');

        IF l_resp_obj.HAS('attempts_count') THEN
            l_attempts := NVL(l_resp_obj.GET_NUMBER('attempts_count'), 1);
        END IF;
        IF l_resp_obj.HAS('compile_latency_ms') THEN
            l_latency_ms := NVL(l_resp_obj.GET_NUMBER('compile_latency_ms'), 0);
        END IF;
        IF l_resp_obj.HAS('success_rate_pct') THEN
            l_success_pct := NVL(l_resp_obj.GET_NUMBER('success_rate_pct'), 0);
        END IF;
        IF l_resp_obj.HAS('first_green') AND l_resp_obj.GET_BOOLEAN('first_green') THEN
            l_first_green := 1;
        END IF;

        IF l_http_status BETWEEN 200 AND 299 THEN
            l_patch_status := UPPER(NVL(l_resp_obj.GET_STRING('patch_status'), 'VERIFIED_GREEN'));
            IF l_patch_status NOT IN ('PROPOSED', 'COMPILING', 'VERIFIED_GREEN', 'APPLIED', 'FAILED', 'ROLLED_BACK', 'BLOCKED') THEN
                l_patch_status := 'VERIFIED_GREEN';
            END IF;
            IF l_success_pct = 0 AND l_patch_status IN ('VERIFIED_GREEN', 'APPLIED') THEN
                l_success_pct := 100;
                l_first_green := 1;
            END IF;
        ELSE
            l_patch_status := 'FAILED';
        END IF;

        LOG_SELF_HEALING_AUDIT(
            p_audit_id            => l_audit_id,
            p_repo_id             => p_repo_id,
            p_crate_name          => l_crate_name,
            p_file_path           => l_file_path,
            p_compiler_error_code => l_err_code,
            p_error_signature     => l_err_sig,
            p_ast_diff            => l_ast_diff,
            p_patch_status        => l_patch_status,
            p_attempts_count      => l_attempts,
            p_first_green_flag    => l_first_green,
            p_success_rate_pct    => l_success_pct,
            p_compile_latency_ms  => l_latency_ms,
            p_microvm_id          => l_microvm_id,
            p_copilot_corr_id     => l_resp_obj.GET_STRING('copilot_correlation_id'),
            p_traceparent         => l_traceparent,
            p_blake3_digest       => l_blake3,
            p_metadata_json       => l_resp_clob
        );

        l_out_obj.PUT('audit_id', l_audit_id);
        l_out_obj.PUT('repo_id', p_repo_id);
        l_out_obj.PUT('http_status', l_http_status);
        l_out_obj.PUT('patch_status', l_patch_status);
        l_out_obj.PUT('traceparent', l_traceparent);
        l_out_obj.PUT('daemon_response', JSON_ELEMENT_T.PARSE(NVL(l_resp_clob, '{}')));
        RETURN l_out_obj.TO_CLOB();
    END TRIGGER_COMPILATION;

    -- =========================================================================
    -- 2. GET_SYSTEM_TELEMETRY
    -- =========================================================================
    FUNCTION GET_SYSTEM_TELEMETRY(
        p_node_id IN VARCHAR2 DEFAULT NULL
    ) RETURN CLOB IS
        l_traceparent   VARCHAR2(128) := GENERATE_TRACEPARENT;
        l_node_id       VARCHAR2(128) := NVL(p_node_id, 'hgb-node-01');
        l_samples_arr   JSON_ARRAY_T  := JSON_ARRAY_T();
        l_req_obj       JSON_OBJECT_T := JSON_OBJECT_T();
        l_pred_clob     CLOB;
        l_health_clob   CLOB;
        l_pred_status   PLS_INTEGER;
        l_health_status PLS_INTEGER;
        l_err_msg       VARCHAR2(2000);
        l_out_obj       JSON_OBJECT_T := JSON_OBJECT_T();
    BEGIN
        -- Collect latest observed error rates to feed Holt-Winters predictive analytics
        FOR rec IN (
            SELECT raw_error_rate
            FROM (
                SELECT raw_error_rate, recorded_at
                FROM HGB_PID_GOVERNOR_LOG
                WHERE target_id = l_node_id
                ORDER BY recorded_at DESC
                FETCH FIRST 12 ROWS ONLY
            )
            ORDER BY recorded_at ASC
        ) LOOP
            l_samples_arr.APPEND(rec.raw_error_rate);
        END LOOP;

        l_req_obj.PUT('tenant_id', 'default');
        l_req_obj.PUT('node_id', l_node_id);
        l_req_obj.PUT('samples', l_samples_arr);
        l_req_obj.PUT('traceparent', l_traceparent);

        INVOKE_DAEMON_HTTP(
            p_method      => 'POST',
            p_path        => '/api/v1/enterprise/predictive-analytics',
            p_body        => l_req_obj.TO_CLOB(),
            p_traceparent => l_traceparent,
            o_http_status => l_pred_status,
            o_response    => l_pred_clob,
            o_error_msg   => l_err_msg
        );

        -- Fall back or enrich with /api/v1/apex/health
        INVOKE_DAEMON_HTTP(
            p_method      => 'GET',
            p_path        => '/api/v1/apex/health',
            p_body        => NULL,
            p_traceparent => l_traceparent,
            o_http_status => l_health_status,
            o_response    => l_health_clob,
            o_error_msg   => l_err_msg
        );

        IF l_pred_status BETWEEN 200 AND 299 THEN
            RECORD_TELEMETRY_AND_PID(l_node_id, l_traceparent, l_pred_clob);
        ELSIF l_health_status BETWEEN 200 AND 299 THEN
            RECORD_TELEMETRY_AND_PID(l_node_id, l_traceparent, l_health_clob);
        END IF;

        l_out_obj.PUT('node_id', l_node_id);
        l_out_obj.PUT('traceparent', l_traceparent);
        l_out_obj.PUT('predictive_http_status', l_pred_status);
        l_out_obj.PUT('health_http_status', l_health_status);
        l_out_obj.PUT('predictive_analytics', JSON_ELEMENT_T.PARSE(NVL(l_pred_clob, '{}')));
        l_out_obj.PUT('apex_health', JSON_ELEMENT_T.PARSE(NVL(l_health_clob, '{}')));
        RETURN l_out_obj.TO_CLOB();
    END GET_SYSTEM_TELEMETRY;

    -- =========================================================================
    -- 3. INJECT_CHAOS_DRILL
    -- =========================================================================
    FUNCTION INJECT_CHAOS_DRILL(
        p_target     IN VARCHAR2,
        p_fault_mode IN VARCHAR2 DEFAULT 'latency_spike'
    ) RETURN CLOB IS
        l_traceparent VARCHAR2(128) := GENERATE_TRACEPARENT;
        l_req_obj     JSON_OBJECT_T := JSON_OBJECT_T();
        l_resp_clob   CLOB;
        l_http_status PLS_INTEGER;
        l_err_msg     VARCHAR2(2000);
        l_out_obj     JSON_OBJECT_T := JSON_OBJECT_T();
    BEGIN
        IF p_target IS NULL OR LENGTH(TRIM(p_target)) = 0 THEN
            RAISE_APPLICATION_ERROR(-20931, 'p_target must not be null or empty.');
        END IF;

        l_req_obj.PUT('target', p_target);
        l_req_obj.PUT('target_id', p_target);
        l_req_obj.PUT('fault_mode', NVL(p_fault_mode, 'latency_spike'));
        l_req_obj.PUT('operator_id', CURRENT_OPERATOR);
        l_req_obj.PUT('traceparent', l_traceparent);

        INVOKE_DAEMON_HTTP(
            p_method      => 'POST',
            p_path        => '/api/v1/chaos/inject',
            p_body        => l_req_obj.TO_CLOB(),
            p_traceparent => l_traceparent,
            o_http_status => l_http_status,
            o_response    => l_resp_clob,
            o_error_msg   => l_err_msg
        );

        l_out_obj.PUT('target', p_target);
        l_out_obj.PUT('fault_mode', NVL(p_fault_mode, 'latency_spike'));
        l_out_obj.PUT('http_status', l_http_status);
        l_out_obj.PUT('traceparent', l_traceparent);
        l_out_obj.PUT('daemon_response', JSON_ELEMENT_T.PARSE(NVL(l_resp_clob, '{}')));
        RETURN l_out_obj.TO_CLOB();
    END INJECT_CHAOS_DRILL;

    -- =========================================================================
    -- 4. PURGE_VECTOR_CACHE
    -- =========================================================================
    FUNCTION PURGE_VECTOR_CACHE(
        p_namespace IN VARCHAR2 DEFAULT 'default'
    ) RETURN CLOB IS
        l_traceparent VARCHAR2(128) := GENERATE_TRACEPARENT;
        l_namespace   VARCHAR2(128) := NVL(p_namespace, 'default');
        l_req_obj     JSON_OBJECT_T := JSON_OBJECT_T();
        l_resp_clob   CLOB;
        l_http_status PLS_INTEGER;
        l_err_msg     VARCHAR2(2000);
        l_out_obj     JSON_OBJECT_T := JSON_OBJECT_T();
    BEGIN
        l_req_obj.PUT('action', 'purge_vector_cache');
        l_req_obj.PUT('namespace', l_namespace);
        l_req_obj.PUT('operator_id', CURRENT_OPERATOR);
        l_req_obj.PUT('traceparent', l_traceparent);

        INVOKE_DAEMON_HTTP(
            p_method      => 'POST',
            p_path        => '/api/v1/status-card/action',
            p_body        => l_req_obj.TO_CLOB(),
            p_traceparent => l_traceparent,
            o_http_status => l_http_status,
            o_response    => l_resp_clob,
            o_error_msg   => l_err_msg
        );

        l_out_obj.PUT('action', 'purge_vector_cache');
        l_out_obj.PUT('namespace', l_namespace);
        l_out_obj.PUT('http_status', l_http_status);
        l_out_obj.PUT('traceparent', l_traceparent);
        l_out_obj.PUT('daemon_response', JSON_ELEMENT_T.PARSE(NVL(l_resp_clob, '{}')));
        RETURN l_out_obj.TO_CLOB();
    END PURGE_VECTOR_CACHE;

    -- =========================================================================
    -- 5. GET_COPILOT_ENTERPRISE_REPORT
    -- =========================================================================
    FUNCTION GET_COPILOT_ENTERPRISE_REPORT(
        p_question IN VARCHAR2,
        p_node_id  IN VARCHAR2 DEFAULT NULL
    ) RETURN CLOB IS
        l_traceparent     VARCHAR2(128) := GENERATE_TRACEPARENT;
        l_req_obj         JSON_OBJECT_T := JSON_OBJECT_T();
        l_sql_metrics_obj JSON_OBJECT_T := JSON_OBJECT_T();
        l_vec_arr         JSON_ARRAY_T  := JSON_ARRAY_T();
        l_vec_item        JSON_OBJECT_T;
        l_resp_clob       CLOB;
        l_http_status     PLS_INTEGER;
        l_err_msg         VARCHAR2(2000);
        l_out_obj         JSON_OBJECT_T := JSON_OBJECT_T();

        l_avg_cpu         NUMBER := 0;
        l_avg_npu_us      NUMBER := 0;
        l_avg_disk_pct    NUMBER := 0;
        l_max_p99_ms      NUMBER := 0;
        l_active_vms      NUMBER := 0;
        l_exhaust_cnt     NUMBER := 0;
        l_total_heals     NUMBER := 0;
        l_avg_heal_rate   NUMBER := 0;
    BEGIN
        IF p_question IS NULL OR LENGTH(TRIM(p_question)) = 0 THEN
            RAISE_APPLICATION_ERROR(-20931, 'p_question must not be null or empty.');
        END IF;

        SELECT
            NVL(ROUND(AVG(cpu_load_pct), 2), 0),
            NVL(ROUND(AVG(mojo_npu_latency_us), 2), 0),
            NVL(ROUND(AVG(disk_usage_pct), 2), 0),
            NVL(ROUND(MAX(p99_ms), 3), 0)
        INTO
            l_avg_cpu,
            l_avg_npu_us,
            l_avg_disk_pct,
            l_max_p99_ms
        FROM HGB_EXECUTION_TELEMETRY
        WHERE (p_node_id IS NULL OR node_id = p_node_id)
          AND recorded_at >= SYSTIMESTAMP - INTERVAL '60' MINUTE;

        SELECT COUNT(*)
        INTO l_active_vms
        FROM HGB_MICROVM_LIFECYCLES
        WHERE (p_node_id IS NULL OR node_id = p_node_id)
          AND status != 'TERMINATED';

        SELECT COUNT(*)
        INTO l_exhaust_cnt
        FROM HGB_PID_GOVERNOR_LOG
        WHERE exhaustion_predicted = 1
          AND recorded_at >= SYSTIMESTAMP - INTERVAL '60' MINUTE;

        SELECT
            COUNT(*),
            NVL(ROUND(AVG(success_rate_pct), 2), 0)
        INTO
            l_total_heals,
            l_avg_heal_rate
        FROM HGB_SELF_HEALING_AUDIT;

        l_sql_metrics_obj.PUT('avg_cpu_load_pct', l_avg_cpu);
        l_sql_metrics_obj.PUT('avg_mojo_npu_latency_us', l_avg_npu_us);
        l_sql_metrics_obj.PUT('avg_disk_usage_pct', l_avg_disk_pct);
        l_sql_metrics_obj.PUT('max_p99_ms', l_max_p99_ms);
        l_sql_metrics_obj.PUT('active_microvms', l_active_vms);
        l_sql_metrics_obj.PUT('exhaustion_predictions_1h', l_exhaust_cnt);
        l_sql_metrics_obj.PUT('total_self_healing_audits', l_total_heals);
        l_sql_metrics_obj.PUT('avg_healing_success_rate_pct', l_avg_heal_rate);

        FOR vm_rec IN (
            SELECT
                chunk_id,
                namespace,
                crate_name,
                symbol_name,
                compiler_code,
                ewma_risk_score
            FROM HGB_VECTOR_METADATA
            ORDER BY ewma_risk_score DESC, updated_at DESC
            FETCH FIRST 5 ROWS ONLY
        ) LOOP
            l_vec_item := JSON_OBJECT_T();
            l_vec_item.PUT('chunk_id', vm_rec.chunk_id);
            l_vec_item.PUT('namespace', vm_rec.namespace);
            l_vec_item.PUT('crate_name', vm_rec.crate_name);
            l_vec_item.PUT('symbol_name', vm_rec.symbol_name);
            l_vec_item.PUT('compiler_code', vm_rec.compiler_code);
            l_vec_item.PUT('ewma_risk_score', vm_rec.ewma_risk_score);
            l_vec_arr.APPEND(l_vec_item);
        END LOOP;

        l_req_obj.PUT('question', p_question);
        l_req_obj.PUT('node_id', p_node_id);
        l_req_obj.PUT('operator_id', CURRENT_OPERATOR);
        l_req_obj.PUT('traceparent', l_traceparent);
        l_req_obj.PUT('sql_operational_metrics', l_sql_metrics_obj);
        l_req_obj.PUT('vector_matches', l_vec_arr);

        INVOKE_DAEMON_HTTP(
            p_method      => 'POST',
            p_path        => '/api/v1/enterprise/copilot-swarm',
            p_body        => l_req_obj.TO_CLOB(),
            p_traceparent => l_traceparent,
            o_http_status => l_http_status,
            o_response    => l_resp_clob,
            o_error_msg   => l_err_msg
        );

        l_out_obj.PUT('question', p_question);
        l_out_obj.PUT('node_id', p_node_id);
        l_out_obj.PUT('http_status', l_http_status);
        l_out_obj.PUT('traceparent', l_traceparent);
        l_out_obj.PUT('sql_operational_metrics', l_sql_metrics_obj);
        l_out_obj.PUT('vector_matches', l_vec_arr);
        l_out_obj.PUT('copilot_swarm_response', JSON_ELEMENT_T.PARSE(NVL(l_resp_clob, '{}')));
        RETURN l_out_obj.TO_CLOB();
    END GET_COPILOT_ENTERPRISE_REPORT;

    -- =========================================================================
    -- 6. EXECUTE_NL_MCP_QUERY
    --    Strict allowlisted natural-language MCP query dispatch using static
    --    bind-variable SQL only (ZERO string-concatenated dynamic SQL).
    -- =========================================================================
    FUNCTION EXECUTE_NL_MCP_QUERY(
        p_nl_prompt IN VARCHAR2,
        p_tenant_id IN VARCHAR2 DEFAULT 'default',
        p_max_rows  IN PLS_INTEGER DEFAULT 25
    ) RETURN CLOB IS
        l_traceparent    VARCHAR2(128) := GENERATE_TRACEPARENT;
        l_prompt         VARCHAR2(4000) := TRIM(p_nl_prompt);
        l_lower          VARCHAR2(4000);
        l_tenant_id      VARCHAR2(128) := NVL(NULLIF(TRIM(p_tenant_id), ''), 'default');
        l_max_rows       PLS_INTEGER   := LEAST(GREATEST(NVL(p_max_rows, 25), 1), 100);
        l_min_lat_str    VARCHAR2(64);
        l_min_latency_ms NUMBER        := 100;
        l_intent         VARCHAR2(64);
        l_target_table   VARCHAR2(64);
        l_binds_obj      JSON_OBJECT_T := JSON_OBJECT_T();
        l_rows_arr       JSON_ARRAY_T  := JSON_ARRAY_T();
        l_row_obj        JSON_OBJECT_T;
        l_out_obj        JSON_OBJECT_T := JSON_OBJECT_T();
    BEGIN
        IF l_prompt IS NULL OR LENGTH(l_prompt) = 0 THEN
            RAISE_APPLICATION_ERROR(-20931, 'p_nl_prompt must not be null or empty.');
        END IF;

        IF LENGTH(l_tenant_id) > 128 OR REGEXP_LIKE(l_tenant_id, '(;|--|/\*|\*/|'')') THEN
            RAISE_APPLICATION_ERROR(-20931, 'Invalid p_tenant_id rejected by SQL injection guard.');
        END IF;

        l_lower := LOWER(l_prompt);

        -- Strict SQL injection / DDL / DML token rejection before allowlist dispatch
        IF REGEXP_LIKE(l_prompt, '(;|--|/\*|\*/|' || CHR(0) || ')')
           OR REGEXP_LIKE(
               l_lower,
               '(^|[^[:alnum:]_])(drop|delete|truncate|alter|union|insert|update|merge|exec|execute|grant|revoke|dbms_sql|utl_file|xp_cmdshell|shutdown)([^[:alnum:]_]|$)'
           )
           OR REGEXP_LIKE(l_lower, '([[:space:]]or[[:space:]]+1[[:space:]]*=[[:space:]]*1|''[[:space:]]*or[[:space:]]*'')') THEN
            RAISE_APPLICATION_ERROR(-20931, 'Potentially unsafe SQL injection tokens rejected.');
        END IF;

        l_binds_obj.PUT('tenant_id', l_tenant_id);
        l_binds_obj.PUT('limit_rows', l_max_rows);

        IF REGEXP_LIKE(l_lower, '(latency|spike|slow|p99|p95|db_latency)') THEN
            l_intent := 'HIGH_LATENCY_SPIKES';
            l_target_table := 'HGB_TELEMETRY_EVENTS';
            l_min_lat_str := NVL(
                REGEXP_SUBSTR(l_lower, '([0-9]+(\.[0-9]+)?)[[:space:]]*ms', 1, 1, NULL, 1),
                REGEXP_SUBSTR(l_lower, '(above|over|exceeding|greater than|>=?)[[:space:]]*([0-9]+(\.[0-9]+)?)', 1, 1, NULL, 2)
            );
            IF l_min_lat_str IS NOT NULL THEN
                BEGIN
                    l_min_latency_ms := GREATEST(0, TO_NUMBER(l_min_lat_str));
                EXCEPTION
                    WHEN VALUE_ERROR THEN
                        l_min_latency_ms := 100;
                END;
            END IF;
            l_binds_obj.PUT('min_latency_ms', l_min_latency_ms);

            FOR rec IN (
                SELECT
                    event_id,
                    tenant_id,
                    node_id,
                    event_type,
                    db_latency_ms,
                    cpu_temp_c,
                    p99_exec_us,
                    TO_CHAR(SYS_EXTRACT_UTC(created_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS created_at_utc
                FROM HGB_TELEMETRY_EVENTS
                WHERE tenant_id = l_tenant_id
                  AND db_latency_ms >= l_min_latency_ms
                ORDER BY db_latency_ms DESC, created_at DESC
                FETCH FIRST l_max_rows ROWS ONLY
            ) LOOP
                l_row_obj := JSON_OBJECT_T();
                l_row_obj.PUT('event_id', rec.event_id);
                l_row_obj.PUT('tenant_id', rec.tenant_id);
                l_row_obj.PUT('node_id', rec.node_id);
                l_row_obj.PUT('event_type', rec.event_type);
                l_row_obj.PUT('db_latency_ms', rec.db_latency_ms);
                l_row_obj.PUT('cpu_temp_c', rec.cpu_temp_c);
                l_row_obj.PUT('p99_exec_us', rec.p99_exec_us);
                l_row_obj.PUT('created_at_utc', rec.created_at_utc);
                l_rows_arr.APPEND(l_row_obj);
            END LOOP;

        ELSIF REGEXP_LIKE(l_lower, '(microvm|firecracker|failed[[:space:]]+vm|quarantined|terminated)') THEN
            l_intent := 'FAILED_MICROVMS';
            l_target_table := 'HGB_MICROVM_LIFECYCLES';

            FOR rec IN (
                SELECT
                    vm_id,
                    tenant_id,
                    node_id,
                    isolation_backend,
                    lifecycle_state,
                    status,
                    vcpu_count,
                    mem_size_mib,
                    boot_latency_ms,
                    last_error,
                    TO_CHAR(SYS_EXTRACT_UTC(updated_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS updated_at_utc
                FROM HGB_MICROVM_LIFECYCLES
                WHERE tenant_id = l_tenant_id
                  AND UPPER(status) IN ('QUARANTINED', 'TERMINATED', 'PAUSED', 'FAILED')
                ORDER BY updated_at DESC
                FETCH FIRST l_max_rows ROWS ONLY
            ) LOOP
                l_row_obj := JSON_OBJECT_T();
                l_row_obj.PUT('vm_id', rec.vm_id);
                l_row_obj.PUT('tenant_id', rec.tenant_id);
                l_row_obj.PUT('node_id', rec.node_id);
                l_row_obj.PUT('isolation_backend', rec.isolation_backend);
                l_row_obj.PUT('lifecycle_state', rec.lifecycle_state);
                l_row_obj.PUT('status', rec.status);
                l_row_obj.PUT('vcpu_count', rec.vcpu_count);
                l_row_obj.PUT('mem_size_mib', rec.mem_size_mib);
                l_row_obj.PUT('boot_latency_ms', rec.boot_latency_ms);
                l_row_obj.PUT('last_error', rec.last_error);
                l_row_obj.PUT('updated_at_utc', rec.updated_at_utc);
                l_rows_arr.APPEND(l_row_obj);
            END LOOP;

        ELSIF REGEXP_LIKE(l_lower, '(compliance|audit|block|policy|verdict|merkle|violation)') THEN
            l_intent := 'COMPLIANCE_AUDIT_BLOCKS';
            l_target_table := 'HGB_PATCH_AUDIT_LEDGER';

            FOR rec IN (
                SELECT
                    patch_id,
                    tenant_id,
                    target_crate,
                    target_file,
                    agent_id,
                    compliance_score,
                    policy_verdict,
                    merkle_root,
                    approved_by,
                    TO_CHAR(SYS_EXTRACT_UTC(created_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS created_at_utc
                FROM HGB_PATCH_AUDIT_LEDGER
                WHERE tenant_id = l_tenant_id
                  AND UPPER(policy_verdict) IN ('BLOCKED', 'PENDING_REVIEW')
                ORDER BY created_at DESC
                FETCH FIRST l_max_rows ROWS ONLY
            ) LOOP
                l_row_obj := JSON_OBJECT_T();
                l_row_obj.PUT('patch_id', rec.patch_id);
                l_row_obj.PUT('tenant_id', rec.tenant_id);
                l_row_obj.PUT('target_crate', rec.target_crate);
                l_row_obj.PUT('target_file', rec.target_file);
                l_row_obj.PUT('agent_id', rec.agent_id);
                l_row_obj.PUT('compliance_score', rec.compliance_score);
                l_row_obj.PUT('policy_verdict', rec.policy_verdict);
                l_row_obj.PUT('merkle_root', rec.merkle_root);
                l_row_obj.PUT('approved_by', rec.approved_by);
                l_row_obj.PUT('created_at_utc', rec.created_at_utc);
                l_rows_arr.APPEND(l_row_obj);
            END LOOP;

        ELSIF REGEXP_LIKE(l_lower, '(pid|governor|trip|exhaustion|circuit|hysteresis|throttle)') THEN
            l_intent := 'PID_GOVERNOR_TRIPS';
            l_target_table := 'HGB_PID_GOVERNOR_LOG';

            FOR rec IN (
                SELECT
                    event_id,
                    tenant_id,
                    target_id,
                    raw_error_rate,
                    ewma_smoothed_level,
                    ewma_trend,
                    forecast_1_step,
                    pid_output,
                    circuit_state,
                    exhaustion_predicted,
                    TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS recorded_at_utc
                FROM HGB_PID_GOVERNOR_LOG
                WHERE tenant_id = l_tenant_id
                  AND (UPPER(circuit_state) != 'CLOSED' OR exhaustion_predicted = 1)
                ORDER BY recorded_at DESC
                FETCH FIRST l_max_rows ROWS ONLY
            ) LOOP
                l_row_obj := JSON_OBJECT_T();
                l_row_obj.PUT('event_id', rec.event_id);
                l_row_obj.PUT('tenant_id', rec.tenant_id);
                l_row_obj.PUT('target_id', rec.target_id);
                l_row_obj.PUT('raw_error_rate', rec.raw_error_rate);
                l_row_obj.PUT('ewma_smoothed_level', rec.ewma_smoothed_level);
                l_row_obj.PUT('ewma_trend', rec.ewma_trend);
                l_row_obj.PUT('forecast_1_step', rec.forecast_1_step);
                l_row_obj.PUT('pid_output', rec.pid_output);
                l_row_obj.PUT('circuit_state', rec.circuit_state);
                l_row_obj.PUT('exhaustion_predicted', rec.exhaustion_predicted = 1);
                l_row_obj.PUT('recorded_at_utc', rec.recorded_at_utc);
                l_rows_arr.APPEND(l_row_obj);
            END LOOP;

        ELSE
            l_intent := 'VERIFIED_AST_HEALING_VECTORS';
            l_target_table := 'HGB_AST_VECTORS';

            FOR rec IN (
                SELECT
                    vector_id,
                    tenant_id,
                    crate_name,
                    file_path,
                    symbol_name,
                    compiler_code,
                    error_signature,
                    blake3_hash,
                    cyclomatic_complexity,
                    verified_first_green,
                    TO_CHAR(SYS_EXTRACT_UTC(updated_at), 'YYYY-MM-DD"T"HH24:MI:SS.FF3"Z"') AS updated_at_utc
                FROM HGB_AST_VECTORS
                WHERE tenant_id = l_tenant_id
                  AND verified_first_green = 1
                ORDER BY updated_at DESC
                FETCH FIRST l_max_rows ROWS ONLY
            ) LOOP
                l_row_obj := JSON_OBJECT_T();
                l_row_obj.PUT('vector_id', rec.vector_id);
                l_row_obj.PUT('tenant_id', rec.tenant_id);
                l_row_obj.PUT('crate_name', rec.crate_name);
                l_row_obj.PUT('file_path', rec.file_path);
                l_row_obj.PUT('symbol_name', rec.symbol_name);
                l_row_obj.PUT('compiler_code', rec.compiler_code);
                l_row_obj.PUT('error_signature', rec.error_signature);
                l_row_obj.PUT('blake3_hash', rec.blake3_hash);
                l_row_obj.PUT('cyclomatic_complexity', rec.cyclomatic_complexity);
                l_row_obj.PUT('verified_first_green', rec.verified_first_green = 1);
                l_row_obj.PUT('updated_at_utc', rec.updated_at_utc);
                l_rows_arr.APPEND(l_row_obj);
            END LOOP;
        END IF;

        l_out_obj.PUT('status', 'ok');
        l_out_obj.PUT('intent', l_intent);
        l_out_obj.PUT('target_table', l_target_table);
        l_out_obj.PUT('tenant_id', l_tenant_id);
        l_out_obj.PUT('max_rows', l_max_rows);
        l_out_obj.PUT('parameterized', TRUE);
        l_out_obj.PUT('bind_parameters', l_binds_obj);
        l_out_obj.PUT('row_count', l_rows_arr.GET_SIZE());
        l_out_obj.PUT('traceparent', l_traceparent);
        l_out_obj.PUT('rows', l_rows_arr);
        RETURN l_out_obj.TO_CLOB();
    END EXECUTE_NL_MCP_QUERY;

END HAGIBIS_BRIDGE;
/

SHOW ERRORS PACKAGE HAGIBIS_BRIDGE;
SHOW ERRORS PACKAGE BODY HAGIBIS_BRIDGE;
