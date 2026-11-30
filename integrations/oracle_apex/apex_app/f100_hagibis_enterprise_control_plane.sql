-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle APEX Application 100 Export
-- File: integrations/oracle_apex/apex_app/f100_hagibis_enterprise_control_plane.sql
-- Target: Oracle APEX 23.2 / 24.1 on Oracle Autonomous Database 23ai
-- Description:
--   Workspace bootstrap + Application 100 installation script using wwv_flow_imp
--   and wwv_flow_imp_page APIs creating:
--     - Page 1: Fleet & MicroVM Health Interactive Grid
--     - Page 2: Database Latency & Dynamic Scaling Chart (Oracle JET)
--     - Page 3: 23ai AI Vector Error Similarity Report (VECTOR_DISTANCE COSINE)
--     - Page 4: Autonomous Patch Audit Ledger Report
--     - Page 5: Compliance Sign-Off & Merkle Verification Modal Dialog
-- =============================================================================

prompt -- Set environment & begin Oracle APEX Application 100 import
SET DEFINE OFF VERIFY OFF FEEDBACK OFF;
WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK;

-- -----------------------------------------------------------------------------
-- Optional Workspace Provisioning (Run as ADMIN / APEX_ADMINISTRATOR_ROLE)
-- -----------------------------------------------------------------------------
DECLARE
    l_ws_id NUMBER;
BEGIN
    SELECT workspace_id
    INTO l_ws_id
    FROM apex_workspaces
    WHERE workspace = 'HAGIBIS_ENTERPRISE';
EXCEPTION
    WHEN NO_DATA_FOUND THEN
        APEX_INSTANCE_ADMIN.ADD_WORKSPACE(
            p_workspace      => 'HAGIBIS_ENTERPRISE',
            p_primary_schema => SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')
        );
        COMMIT;
END;
/

BEGIN
    wwv_flow_imp.import_begin(
        p_version_yyyy_mm_dd => '2024.05.31',
        p_release            => '24.1.0',
        p_default_workspace_id => 100000000000001,
        p_default_application_id => 100,
        p_default_id_offset  => 0,
        p_default_owner      => SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')
    );
END;
/

prompt -- Creating Application 100: Hagibis Autonomous Enterprise Control Plane
BEGIN
    wwv_flow_imp.create_flow(
        p_id                        => 100,
        p_display_id                => 100,
        p_owner                     => SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'),
        p_name                      => 'Hagibis Enterprise Control Plane',
        p_alias                     => 'HAGIBIS-CTRL',
        p_page_view_logging         => 'YES',
        p_default_page_template     => wwv_flow_imp.id(10001001),
        p_printer_friendly_template => wwv_flow_imp.id(10001002),
        p_home_link                 => 'f?p=&APP_ID.:1:&SESSION.',
        p_flow_language             => 'en',
        p_flow_language_derived_from => 'FLOW_PRIMARY_LANGUAGE',
        p_date_format               => 'YYYY-MM-DD HH24:MI:SS',
        p_timestamp_tz_format       => 'YYYY-MM-DD"T"HH24:MI:SS"Z"',
        p_flow_version              => 'v1.0.0-23ai',
        p_flow_status               => 'AVAILABLE_W_EDIT_LINK',
        p_exact_substitutions_only  => 'Y',
        p_browser_cache             => 'N',
        p_deep_linking              => 'Y',
        p_rejoin_existing_sessions  => 'N',
        p_csv_encoding              => 'Y',
        p_auto_time_zone            => 'Y',
        p_substitution_string_01    => 'HGB_DAEMON_URL',
        p_substitution_value_01     => 'http://127.0.0.1:7777',
        p_substitution_string_02    => 'HGB_TENANT_ID',
        p_substitution_value_02     => 'default'
    );

    -- Navigation Menu List
    wwv_flow_imp_shared.create_list(
        p_id          => wwv_flow_imp.id(10002000),
        p_name        => 'Desktop Navigation Menu',
        p_list_status => 'PUBLIC'
    );

    wwv_flow_imp_shared.create_list_item(
        p_id                  => wwv_flow_imp.id(10002001),
        p_list_id             => wwv_flow_imp.id(10002000),
        p_list_item_display_sequence => 10,
        p_list_item_link_text => 'Fleet & MicroVM Health',
        p_list_item_link_target => 'f?p=&APP_ID.:1:&SESSION.',
        p_list_item_icon      => 'fa-server',
        p_list_item_current_type => 'COLON_DELIMITED_PAGE_LIST',
        p_list_item_current_for_pages => '1'
    );

    wwv_flow_imp_shared.create_list_item(
        p_id                  => wwv_flow_imp.id(10002002),
        p_list_id             => wwv_flow_imp.id(10002000),
        p_list_item_display_sequence => 20,
        p_list_item_link_text => 'DB Latency & Dynamic Scaling',
        p_list_item_link_target => 'f?p=&APP_ID.:2:&SESSION.',
        p_list_item_icon      => 'fa-line-chart',
        p_list_item_current_type => 'COLON_DELIMITED_PAGE_LIST',
        p_list_item_current_for_pages => '2'
    );

    wwv_flow_imp_shared.create_list_item(
        p_id                  => wwv_flow_imp.id(10002003),
        p_list_id             => wwv_flow_imp.id(10002000),
        p_list_item_display_sequence => 30,
        p_list_item_link_text => '23ai Vector Healing RAG',
        p_list_item_link_target => 'f?p=&APP_ID.:3:&SESSION.',
        p_list_item_icon      => 'fa-cubes',
        p_list_item_current_type => 'COLON_DELIMITED_PAGE_LIST',
        p_list_item_current_for_pages => '3'
    );

    wwv_flow_imp_shared.create_list_item(
        p_id                  => wwv_flow_imp.id(10002004),
        p_list_id             => wwv_flow_imp.id(10002000),
        p_list_item_display_sequence => 40,
        p_list_item_link_text => 'Patch Audit & Merkle Ledger',
        p_list_item_link_target => 'f?p=&APP_ID.:4:&SESSION.',
        p_list_item_icon      => 'fa-shield',
        p_list_item_current_type => 'COLON_DELIMITED_PAGE_LIST',
        p_list_item_current_for_pages => '4:5'
    );
END;
/

-- =============================================================================
-- PAGE 1: Fleet & MicroVM Health Interactive Grid
-- =============================================================================
prompt -- Creating Page 1: Fleet & MicroVM Health Interactive Grid
BEGIN
    wwv_flow_imp_page.create_page(
        p_id              => 1,
        p_name            => 'Fleet & MicroVM Health',
        p_alias           => 'FLEET-MICROVM-HEALTH',
        p_step_title      => 'Hagibis Fleet & Firecracker MicroVM Health',
        p_autocomplete_on_off => 'OFF',
        p_page_template_options => '#DEFAULT#'
    );

    -- Interactive Grid Region on HGB_MICROVM_RESOURCE_STATE
    wwv_flow_imp_page.create_page_plug(
        p_id                 => wwv_flow_imp.id(10101001),
        p_plug_name          => 'Firecracker MicroVM Fleet State',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template      => wwv_flow_imp.id(10003001),
        p_plug_display_sequence => 20,
        p_query_type         => 'SQL',
        p_plug_source        => q'[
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
                last_scaled_at,
                heartbeat_at
            FROM HGB_MICROVM_RESOURCE_STATE
            WHERE tenant_id = NVL(:P1_TENANT_FILTER, tenant_id)
            ORDER BY heartbeat_at DESC
        ]',
        p_plug_source_type   => 'NATIVE_IG',
        p_prn_units          => 'INCHES'
    );

    wwv_flow_imp_page.create_interactive_grid(
        p_id                    => wwv_flow_imp.id(10101002),
        p_internal_uid          => 10101002,
        p_is_editable           => true,
        p_edit_operations       => 'u',
        p_lost_update_check_type => 'VALUES',
        p_add_row_if_empty      => false,
        p_pagination_type       => 'SCROLL',
        p_show_toolbar          => true,
        p_toolbar_buttons       => 'SEARCH_COLUMN:SEARCH_FIELD:ACTIONS_MENU:SAVE'
    );

    wwv_flow_imp_page.create_ig_report(
        p_id           => wwv_flow_imp.id(10101003),
        p_interactive_grid_id => wwv_flow_imp.id(10101002),
        p_name         => 'Default Fleet View',
        p_type         => 'PRIMARY',
        p_default_view => 'GRID'
    );

    wwv_flow_imp_page.create_page_item(
        p_id             => wwv_flow_imp.id(10101010),
        p_name           => 'P1_TENANT_FILTER',
        p_item_sequence  => 10,
        p_item_plug_id   => wwv_flow_imp.id(10101001),
        p_prompt         => 'Tenant Filter',
        p_display_as     => 'NATIVE_TEXT_FIELD',
        p_item_default   => 'default'
    );

    wwv_flow_imp_page.create_page_item(
        p_id             => wwv_flow_imp.id(10101011),
        p_name           => 'P1_SCALE_STATUS_JSON',
        p_item_sequence  => 20,
        p_item_plug_id   => wwv_flow_imp.id(10101001),
        p_prompt         => 'Last Autonomous Scaling Response',
        p_display_as     => 'NATIVE_DISPLAY_ONLY'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                       => wwv_flow_imp.id(10101020),
        p_button_sequence          => 10,
        p_button_plug_id           => wwv_flow_imp.id(10101001),
        p_button_name              => 'BTN_EVALUATE_AND_SCALE',
        p_button_action            => 'DEFINED_BY_DA',
        p_button_template_options  => '#DEFAULT#:t-Button--hot',
        p_button_position          => 'NEXT',
        p_button_label             => 'Run Latency & MicroVM Auto-Scaler'
    );

    -- Dynamic Action triggering PKG_HGB_AUTONOMOUS_CTRL.MONITOR_LATENCY_AND_SCALE_VMS
    wwv_flow_imp_page.create_page_da_event(
        p_id                 => wwv_flow_imp.id(10101030),
        p_name               => 'DA_TRIGGER_AUTONOMOUS_VM_SCALE',
        p_event_sequence     => 10,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id => wwv_flow_imp.id(10101020),
        p_bind_type          => 'bind',
        p_bind_event_type    => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                    => wwv_flow_imp.id(10101031),
        p_event_id              => wwv_flow_imp.id(10101030),
        p_event_result          => 'TRUE',
        p_action_sequence       => 10,
        p_execute_on_page_init  => 'N',
        p_action                => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01          => q'[
            DECLARE
                l_res CLOB;
            BEGIN
                PKG_HGB_AUTONOMOUS_CTRL.MONITOR_LATENCY_AND_SCALE_VMS(
                    p_tenant_id       => NVL(:P1_TENANT_FILTER, 'default'),
                    p_threshold_ms    => 120.0,
                    p_window_minutes  => 15,
                    p_daemon_base_url => :HGB_DAEMON_URL,
                    p_result_json     => l_res
                );
                :P1_SCALE_STATUS_JSON := DBMS_LOB.SUBSTR(l_res, 4000, 1);
            END;
        ]',
        p_attribute_02          => 'P1_TENANT_FILTER',
        p_attribute_03          => 'P1_SCALE_STATUS_JSON',
        p_attribute_04          => 'N',
        p_wait_for_result       => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                    => wwv_flow_imp.id(10101032),
        p_event_id              => wwv_flow_imp.id(10101030),
        p_event_result          => 'TRUE',
        p_action_sequence       => 20,
        p_execute_on_page_init  => 'N',
        p_action                => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id    => wwv_flow_imp.id(10101001)
    );
END;
/

-- =============================================================================
-- PAGE 2: Database Latency & Dynamic Scaling Chart (Oracle JET)
-- =============================================================================
prompt -- Creating Page 2: Database Latency & Dynamic Scaling Chart
BEGIN
    wwv_flow_imp_page.create_page(
        p_id              => 2,
        p_name            => 'Database Latency & Dynamic Scaling',
        p_alias           => 'DB-LATENCY-SCALING',
        p_step_title      => 'Oracle 23ai Latency & Firecracker Scaling Telemetry',
        p_autocomplete_on_off => 'OFF'
    );

    wwv_flow_imp_page.create_page_plug(
        p_id                 => wwv_flow_imp.id(10201001),
        p_plug_name          => 'DB Transaction Latency (p95 / p99 ms) & Scaling Threshold',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template      => wwv_flow_imp.id(10003001),
        p_plug_display_sequence => 10,
        p_plug_source_type   => 'NATIVE_JET_CHART'
    );

    wwv_flow_imp_page.create_jet_chart(
        p_id                     => wwv_flow_imp.id(10201002),
        p_region_id              => wwv_flow_imp.id(10201001),
        p_chart_type             => 'lineWithArea',
        p_height                 => '420',
        p_animation_on_display   => 'auto',
        p_animation_on_data_change => 'auto',
        p_orientation            => 'vertical',
        p_stack                  => 'off',
        p_tooltip_rendered       => 'Y',
        p_legend_rendered        => 'Y',
        p_legend_position        => 'top'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id               => wwv_flow_imp.id(10201003),
        p_chart_id         => wwv_flow_imp.id(10201002),
        p_seq              => 10,
        p_name             => 'p99 DB Latency (ms)',
        p_data_source_type => 'SQL',
        p_data_source      => q'[
            SELECT
                TO_CHAR(bucket_minute, 'HH24:MI') AS label,
                p99_db_latency_ms                 AS val
            FROM V_HGB_LATENCY_PERCENTILES
            WHERE tenant_id = NVL(:P2_TENANT_ID, 'default')
            ORDER BY bucket_minute ASC
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color            => '#E53935'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id               => wwv_flow_imp.id(10201004),
        p_chart_id         => wwv_flow_imp.id(10201002),
        p_seq              => 20,
        p_name             => 'p95 DB Latency (ms)',
        p_data_source_type => 'SQL',
        p_data_source      => q'[
            SELECT
                TO_CHAR(bucket_minute, 'HH24:MI') AS label,
                p95_db_latency_ms                 AS val
            FROM V_HGB_LATENCY_PERCENTILES
            WHERE tenant_id = NVL(:P2_TENANT_ID, 'default')
            ORDER BY bucket_minute ASC
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color            => '#FB8C00'
    );

    wwv_flow_imp_page.create_page_item(
        p_id             => wwv_flow_imp.id(10201010),
        p_name           => 'P2_TENANT_ID',
        p_item_sequence  => 10,
        p_item_plug_id   => wwv_flow_imp.id(10201001),
        p_prompt         => 'Tenant ID',
        p_display_as     => 'NATIVE_TEXT_FIELD',
        p_item_default   => 'default'
    );

    wwv_flow_imp_page.create_page_item(
        p_id             => wwv_flow_imp.id(10201011),
        p_name           => 'P2_THRESHOLD_MS',
        p_item_sequence  => 20,
        p_item_plug_id   => wwv_flow_imp.id(10201001),
        p_prompt         => 'Spike Threshold (ms)',
        p_display_as     => 'NATIVE_NUMBER_FIELD',
        p_item_default   => '120'
    );

    wwv_flow_imp_page.create_page_item(
        p_id             => wwv_flow_imp.id(10201012),
        p_name           => 'P2_DISPATCH_RECEIPT',
        p_item_sequence  => 30,
        p_item_plug_id   => wwv_flow_imp.id(10201001),
        p_prompt         => 'Scale Dispatch Telemetry',
        p_display_as     => 'NATIVE_DISPLAY_ONLY'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(10201020),
        p_button_sequence         => 10,
        p_button_plug_id          => wwv_flow_imp.id(10201001),
        p_button_name             => 'BTN_SCALE_NOW',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--hot',
        p_button_position         => 'NEXT',
        p_button_label            => 'Evaluate Spike & Dispatch Scale Directive'
    );

    wwv_flow_imp_page.create_page_da_event(
        p_id                   => wwv_flow_imp.id(10201030),
        p_name                 => 'DA_MONITOR_LATENCY_CHART',
        p_event_sequence       => 10,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id => wwv_flow_imp.id(10201020),
        p_bind_type            => 'bind',
        p_bind_event_type      => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(10201031),
        p_event_id             => wwv_flow_imp.id(10201030),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_json CLOB;
            BEGIN
                PKG_HGB_AUTONOMOUS_CTRL.MONITOR_LATENCY_AND_SCALE_VMS(
                    p_tenant_id       => NVL(:P2_TENANT_ID, 'default'),
                    p_threshold_ms    => TO_NUMBER(NVL(:P2_THRESHOLD_MS, '120')),
                    p_window_minutes  => 15,
                    p_daemon_base_url => :HGB_DAEMON_URL,
                    p_result_json     => l_json
                );
                :P2_DISPATCH_RECEIPT := DBMS_LOB.SUBSTR(l_json, 4000, 1);
            END;
        ]',
        p_attribute_02         => 'P2_TENANT_ID,P2_THRESHOLD_MS',
        p_attribute_03         => 'P2_DISPATCH_RECEIPT',
        p_wait_for_result      => 'Y'
    );
END;
/

-- =============================================================================
-- PAGE 3: 23ai AI Vector Error Similarity Report
-- =============================================================================
prompt -- Creating Page 3: 23ai AI Vector Error Similarity Report
BEGIN
    wwv_flow_imp_page.create_page(
        p_id              => 3,
        p_name            => '23ai AI Vector Error Similarity',
        p_alias           => 'VECTOR-ERROR-SIMILARITY',
        p_step_title      => 'Oracle 23ai AI Vector Compiler Error & Healing Patch Search',
        p_autocomplete_on_off => 'OFF'
    );

    wwv_flow_imp_page.create_page_plug(
        p_id                 => wwv_flow_imp.id(10301001),
        p_plug_name          => 'Vector Search Parameters',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template      => wwv_flow_imp.id(10003001),
        p_plug_display_sequence => 10,
        p_plug_source_type   => 'NATIVE_SQL_REPORT'
    );

    wwv_flow_imp_page.create_page_item(
        p_id             => wwv_flow_imp.id(10301010),
        p_name           => 'P3_QUERY_VECTOR_JSON',
        p_item_sequence  => 10,
        p_item_plug_id   => wwv_flow_imp.id(10301001),
        p_prompt         => '128-D FLOAT32 Query Vector ([...])',
        p_display_as     => 'NATIVE_TEXTAREA'
    );

    wwv_flow_imp_page.create_page_item(
        p_id             => wwv_flow_imp.id(10301011),
        p_name           => 'P3_COMPILER_CODE',
        p_item_sequence  => 20,
        p_item_plug_id   => wwv_flow_imp.id(10301001),
        p_prompt         => 'Rustc Compiler Code Filter (e.g. E0308)',
        p_display_as     => 'NATIVE_TEXT_FIELD'
    );

    -- Interactive Report using native Oracle 23ai VECTOR_DISTANCE(..., COSINE)
    wwv_flow_imp_page.create_page_plug(
        p_id                 => wwv_flow_imp.id(10301002),
        p_plug_name          => 'HGB_AST_VECTORS Cosine Similarity Matches',
        p_region_template_options => '#DEFAULT#:t-IRR-region--hideHeader js-addActions',
        p_plug_template      => wwv_flow_imp.id(10003002),
        p_plug_display_sequence => 20,
        p_query_type         => 'SQL',
        p_plug_source        => q'[
            SELECT
                v.vector_id,
                v.crate_name,
                v.file_path,
                v.symbol_name,
                v.compiler_code,
                v.error_signature,
                v.blake3_hash,
                v.cyclomatic_complexity,
                CASE WHEN v.verified_first_green = 1 THEN 'FIRST-GREEN VERIFIED' ELSE 'UNVERIFIED' END AS verification_badge,
                CASE
                    WHEN :P3_QUERY_VECTOR_JSON IS NOT NULL THEN
                        ROUND(VECTOR_DISTANCE(v.embedding, TO_VECTOR(:P3_QUERY_VECTOR_JSON, 128, FLOAT32), COSINE), 6)
                    ELSE 0
                END AS vector_distance_cosine,
                CASE
                    WHEN :P3_QUERY_VECTOR_JSON IS NOT NULL THEN
                        ROUND((1 - VECTOR_DISTANCE(v.embedding, TO_VECTOR(:P3_QUERY_VECTOR_JSON, 128, FLOAT32), COSINE)) * 100, 2)
                    ELSE 100
                END AS similarity_pct,
                DBMS_LOB.SUBSTR(v.patch_diff, 1000, 1) AS patch_diff_preview,
                v.created_at
            FROM HGB_AST_VECTORS v
            WHERE (:P3_COMPILER_CODE IS NULL OR v.compiler_code = :P3_COMPILER_CODE)
            ORDER BY vector_distance_cosine ASC, v.created_at DESC
            FETCH FIRST 25 ROWS ONLY
        ]',
        p_plug_source_type   => 'NATIVE_IR'
    );
END;
/

-- =============================================================================
-- PAGE 4: Autonomous Patch Audit Ledger Report
-- =============================================================================
prompt -- Creating Page 4: Autonomous Patch Audit Ledger Report
BEGIN
    wwv_flow_imp_page.create_page(
        p_id              => 4,
        p_name            => 'Autonomous Patch Audit Ledger',
        p_alias           => 'PATCH-AUDIT-LEDGER',
        p_step_title      => 'Immutable Enterprise Patch Audit & Merkle Provenance Ledger',
        p_autocomplete_on_off => 'OFF'
    );

    wwv_flow_imp_page.create_page_plug(
        p_id                 => wwv_flow_imp.id(10401001),
        p_plug_name          => 'HGB_PATCH_AUDIT_LEDGER - Cryptographic Compliance Records',
        p_region_template_options => '#DEFAULT#',
        p_plug_template      => wwv_flow_imp.id(10003002),
        p_plug_display_sequence => 10,
        p_query_type         => 'SQL',
        p_plug_source        => q'[
            SELECT
                patch_id,
                tenant_id,
                target_crate,
                target_file,
                agent_id,
                SUBSTR(pre_hash, 1, 12) || '...'     AS pre_hash_short,
                SUBSTR(post_hash, 1, 12) || '...'    AS post_hash_short,
                SUBSTR(merkle_root, 1, 16) || '...'  AS merkle_root_short,
                SUBSTR(ed25519_sig, 1, 16) || '...'  AS ed25519_sig_short,
                compliance_score,
                policy_verdict,
                approved_by,
                created_at,
                'Inspect & Sign-Off'                 AS signoff_link_label
            FROM HGB_PATCH_AUDIT_LEDGER
            ORDER BY created_at DESC
        ]',
        p_plug_source_type   => 'NATIVE_IR'
    );

    wwv_flow_imp_page.create_worksheet(
        p_id                       => wwv_flow_imp.id(10401002),
        p_max_row_count            => '100000',
        p_show_detail_link         => 'Y',
        p_detail_link              => 'f?p=&APP_ID.:5:&SESSION.::&DEBUG.:5:P5_PATCH_ID:#PATCH_ID#',
        p_detail_link_text         => '<span class="t-Button t-Button--small t-Button--primary">Compliance Sign-Off</span>'
    );
END;
/

-- =============================================================================
-- PAGE 5: Compliance Sign-Off & Policy Evaluation Modal Dialog
-- =============================================================================
prompt -- Creating Page 5: Compliance Sign-Off Modal Dialog
BEGIN
    wwv_flow_imp_page.create_page(
        p_id              => 5,
        p_name            => 'Patch Compliance Sign-Off Modal',
        p_alias           => 'COMPLIANCE-SIGNOFF-MODAL',
        p_step_title      => 'Enterprise Patch Compliance & Merkle Verification',
        p_page_mode       => 'MODAL',
        p_dialog_width    => '760',
        p_dialog_height   => '640',
        p_autocomplete_on_off => 'OFF'
    );

    wwv_flow_imp_page.create_page_plug(
        p_id                 => wwv_flow_imp.id(10501001),
        p_plug_name          => 'Cryptographic Provenance & Governance Verdict',
        p_region_template_options => '#DEFAULT#',
        p_plug_template      => wwv_flow_imp.id(10003001),
        p_plug_display_sequence => 10,
        p_query_type         => 'TABLE',
        p_query_table        => 'HGB_PATCH_AUDIT_LEDGER',
        p_plug_source_type   => 'NATIVE_FORM'
    );

    wwv_flow_imp_page.create_page_item(
        p_id => wwv_flow_imp.id(10501010), p_name => 'P5_PATCH_ID',
        p_item_sequence => 10, p_item_plug_id => wwv_flow_imp.id(10501001),
        p_prompt => 'Patch ID', p_display_as => 'NATIVE_DISPLAY_ONLY',
        p_source => 'PATCH_ID', p_source_type => 'REGION_SOURCE_COLUMN', p_is_primary_key => 'Y'
    );

    wwv_flow_imp_page.create_page_item(
        p_id => wwv_flow_imp.id(10501011), p_name => 'P5_TARGET_FILE',
        p_item_sequence => 20, p_item_plug_id => wwv_flow_imp.id(10501001),
        p_prompt => 'Target File', p_display_as => 'NATIVE_DISPLAY_ONLY',
        p_source => 'TARGET_FILE', p_source_type => 'REGION_SOURCE_COLUMN'
    );

    wwv_flow_imp_page.create_page_item(
        p_id => wwv_flow_imp.id(10501012), p_name => 'P5_ED25519_SIG',
        p_item_sequence => 30, p_item_plug_id => wwv_flow_imp.id(10501001),
        p_prompt => 'Ed25519 Signature', p_display_as => 'NATIVE_DISPLAY_ONLY',
        p_source => 'ED25519_SIG', p_source_type => 'REGION_SOURCE_COLUMN'
    );

    wwv_flow_imp_page.create_page_item(
        p_id => wwv_flow_imp.id(10501013), p_name => 'P5_MERKLE_ROOT',
        p_item_sequence => 40, p_item_plug_id => wwv_flow_imp.id(10501001),
        p_prompt => 'BLAKE3 Merkle Root', p_display_as => 'NATIVE_DISPLAY_ONLY',
        p_source => 'MERKLE_ROOT', p_source_type => 'REGION_SOURCE_COLUMN'
    );

    wwv_flow_imp_page.create_page_item(
        p_id => wwv_flow_imp.id(10501014), p_name => 'P5_COMPLIANCE_SCORE',
        p_item_sequence => 50, p_item_plug_id => wwv_flow_imp.id(10501001),
        p_prompt => 'Compliance Score (0-100)', p_display_as => 'NATIVE_DISPLAY_ONLY',
        p_source => 'COMPLIANCE_SCORE', p_source_type => 'REGION_SOURCE_COLUMN'
    );

    wwv_flow_imp_page.create_page_item(
        p_id => wwv_flow_imp.id(10501015), p_name => 'P5_POLICY_VIOLATIONS_JSON',
        p_item_sequence => 60, p_item_plug_id => wwv_flow_imp.id(10501001),
        p_prompt => 'Policy Violations JSON', p_display_as => 'NATIVE_TEXTAREA',
        p_read_only_when_type => 'ALWAYS',
        p_source => 'POLICY_VIOLATIONS_JSON', p_source_type => 'REGION_SOURCE_COLUMN'
    );

    wwv_flow_imp_page.create_page_item(
        p_id => wwv_flow_imp.id(10501016), p_name => 'P5_NEW_VERDICT',
        p_item_sequence => 70, p_item_plug_id => wwv_flow_imp.id(10501001),
        p_prompt => 'Sign-Off Decision', p_display_as => 'NATIVE_SELECT_LIST',
        p_lov => 'STATIC:Approve Patch;APPROVED,Block Patch;BLOCKED,Security Override;OVERRIDDEN'
    );

    wwv_flow_imp_page.create_page_item(
        p_id => wwv_flow_imp.id(10501017), p_name => 'P5_REVIEW_COMMENT',
        p_item_sequence => 80, p_item_plug_id => wwv_flow_imp.id(10501001),
        p_prompt => 'Auditor Sign-Off Rationale', p_display_as => 'NATIVE_TEXTAREA'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(10501020),
        p_button_sequence         => 10,
        p_button_plug_id          => wwv_flow_imp.id(10501001),
        p_button_name             => 'BTN_SIGN_OFF_COMMIT',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--hot',
        p_button_position         => 'NEXT',
        p_button_label            => 'Commit Cryptographic Sign-Off'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(10501021),
        p_button_sequence         => 20,
        p_button_plug_id          => wwv_flow_imp.id(10501001),
        p_button_name             => 'BTN_RE_EVALUATE_POLICY',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#',
        p_button_position         => 'PREVIOUS',
        p_button_label            => 'Re-Run Policy & LLM Gate'
    );

    -- Dynamic Action: Commit Sign-Off via PKG_HGB_AUTONOMOUS_CTRL.SIGN_OFF_PATCH
    wwv_flow_imp_page.create_page_da_event(
        p_id                   => wwv_flow_imp.id(10501030),
        p_name                 => 'DA_SIGN_OFF_PATCH',
        p_event_sequence       => 10,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id => wwv_flow_imp.id(10501020),
        p_bind_type            => 'bind',
        p_bind_event_type      => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(10501031),
        p_event_id             => wwv_flow_imp.id(10501030),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            BEGIN
                PKG_HGB_AUTONOMOUS_CTRL.SIGN_OFF_PATCH(
                    p_patch_id       => :P5_PATCH_ID,
                    p_new_verdict    => :P5_NEW_VERDICT,
                    p_approved_by    => :APP_USER,
                    p_review_comment => :P5_REVIEW_COMMENT
                );
            END;
        ]',
        p_attribute_02         => 'P5_PATCH_ID,P5_NEW_VERDICT,P5_REVIEW_COMMENT',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(10501032),
        p_event_id             => wwv_flow_imp.id(10501030),
        p_event_result         => 'TRUE',
        p_action_sequence      => 20,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_DIALOG_CLOSE'
    );

    -- Dynamic Action: Re-evaluate Policy via PKG_HGB_AUTONOMOUS_CTRL.EVALUATE_PATCH_COMPLIANCE
    wwv_flow_imp_page.create_page_da_event(
        p_id                   => wwv_flow_imp.id(10501040),
        p_name                 => 'DA_RE_EVALUATE_COMPLIANCE',
        p_event_sequence       => 20,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id => wwv_flow_imp.id(10501021),
        p_bind_type            => 'bind',
        p_bind_event_type      => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(10501041),
        p_event_id             => wwv_flow_imp.id(10501040),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_rec       HGB_PATCH_AUDIT_LEDGER%ROWTYPE;
                l_verdict   VARCHAR2(32);
                l_score     NUMBER;
                l_viol_json CLOB;
            BEGIN
                SELECT * INTO l_rec
                FROM HGB_PATCH_AUDIT_LEDGER
                WHERE patch_id = :P5_PATCH_ID;

                PKG_HGB_AUTONOMOUS_CTRL.EVALUATE_PATCH_COMPLIANCE(
                    p_patch_id         => l_rec.patch_id || '-RECHECK',
                    p_tenant_id        => l_rec.tenant_id,
                    p_target_crate     => l_rec.target_crate,
                    p_target_file      => l_rec.target_file,
                    p_agent_id         => l_rec.agent_id,
                    p_model_name       => l_rec.model_name,
                    p_pre_hash         => l_rec.pre_hash,
                    p_post_hash        => l_rec.post_hash,
                    p_patch_diff       => l_rec.patch_diff,
                    p_ed25519_sig      => l_rec.ed25519_sig,
                    p_public_key_hex   => l_rec.public_key_hex,
                    p_merkle_root      => l_rec.merkle_root,
                    p_merkle_leaf_hash => l_rec.merkle_leaf_hash,
                    p_approved_by      => :APP_USER,
                    p_raise_on_block   => 0,
                    p_verdict          => l_verdict,
                    p_compliance_score => l_score,
                    p_violations_json  => l_viol_json
                );
                :P5_COMPLIANCE_SCORE       := l_score;
                :P5_POLICY_VIOLATIONS_JSON := DBMS_LOB.SUBSTR(l_viol_json, 4000, 1);
            END;
        ]',
        p_attribute_02         => 'P5_PATCH_ID',
        p_attribute_03         => 'P5_COMPLIANCE_SCORE,P5_POLICY_VIOLATIONS_JSON',
        p_wait_for_result      => 'Y'
    );
END;
/

BEGIN
    wwv_flow_imp.import_end(p_auto_install_sup_obj => TRUE);
    COMMIT;
END;
/
prompt -- Oracle APEX Application 100 (Hagibis Enterprise Control Plane) installed cleanly.
