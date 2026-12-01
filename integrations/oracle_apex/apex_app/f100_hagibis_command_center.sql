-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle APEX Command Center (App 100)
-- File: integrations/oracle_apex/apex_app/f100_hagibis_command_center.sql
-- Target: Oracle APEX 23.2 / 24.1 on Oracle Autonomous Database 23ai
-- Description:
--   Native Oracle APEX Application 100 installation script using
--   apex_application_install + wwv_flow_imp / wwv_flow_imp_page APIs:
--     - Page 1: System Cockpit (CPU load, Mojo NPU tensor throughput, root disk
--       usage %, EWMA PID predictive governor forecasts, MicroVM lifecycles,
--       and declarative Dynamic Action buttons invoking HAGIBIS_BRIDGE)
--     - Page 2: Self-Healing Audit Trail (Interactive Grid over
--       HGB_SELF_HEALING_AUDIT + compiler error success rate chart)
--     - Page 3: Vector Knowledge Base Explorer (Oracle 23ai VECTOR_DISTANCE
--       COSINE search across HGB_VECTOR_METADATA & HGB_AST_VECTOR_EMBEDDINGS)
--     - Page 4: Copilot Swarm & Chaos Lab Operations (Multi-table operational
--       correlation + GET_COPILOT_ENTERPRISE_REPORT / INJECT_CHAOS_DRILL)
-- =============================================================================

prompt -- Set environment & configure apex_application_install for App 100
SET DEFINE OFF VERIFY OFF FEEDBACK OFF;
WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK;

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
    apex_application_install.set_workspace('HAGIBIS_ENTERPRISE');
    apex_application_install.set_application_id(100);
    apex_application_install.set_application_alias('HAGIBIS-COMMAND-CENTER');
    apex_application_install.set_application_name('Hagibis Sovereign Command Center');
    apex_application_install.set_schema(SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'));
    apex_application_install.set_offset(0);
END;
/

BEGIN
    wwv_flow_imp.import_begin(
        p_version_yyyy_mm_dd   => '2024.05.31',
        p_release              => '24.1.0',
        p_default_workspace_id => NVL(apex_application_install.get_workspace_id, 100000000000001),
        p_default_application_id => NVL(apex_application_install.get_application_id, 100),
        p_default_id_offset    => NVL(apex_application_install.get_offset, 0),
        p_default_owner        => NVL(apex_application_install.get_schema, SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA'))
    );
END;
/

prompt -- Creating Application 100: Hagibis Sovereign Command Center
BEGIN
    wwv_flow_imp.create_flow(
        p_id                         => 100,
        p_display_id                 => 100,
        p_owner                      => NVL(apex_application_install.get_schema, SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')),
        p_name                       => 'Hagibis Sovereign Command Center',
        p_alias                      => 'HAGIBIS-COMMAND-CENTER',
        p_page_view_logging          => 'YES',
        p_default_page_template      => wwv_flow_imp.id(20001001),
        p_printer_friendly_template  => wwv_flow_imp.id(20001002),
        p_home_link                  => 'f?p=&APP_ID.:1:&SESSION.',
        p_flow_language              => 'en',
        p_flow_language_derived_from => 'FLOW_PRIMARY_LANGUAGE',
        p_date_format                => 'YYYY-MM-DD HH24:MI:SS',
        p_timestamp_tz_format        => 'YYYY-MM-DD"T"HH24:MI:SS"Z"',
        p_flow_version               => 'v2.0.0-23ai',
        p_flow_status                => 'AVAILABLE_W_EDIT_LINK',
        p_exact_substitutions_only   => 'Y',
        p_browser_cache              => 'N',
        p_deep_linking               => 'Y',
        p_rejoin_existing_sessions   => 'N',
        p_csv_encoding               => 'Y',
        p_auto_time_zone             => 'Y',
        p_substitution_string_01     => 'HGB_TENANT_ID',
        p_substitution_value_01      => 'default',
        p_substitution_string_02     => 'HGB_DEFAULT_NODE',
        p_substitution_value_02      => 'hgb-node-01'
    );

    -- Desktop Navigation Menu
    wwv_flow_imp_shared.create_list(
        p_id          => wwv_flow_imp.id(20002000),
        p_name        => 'Command Center Navigation',
        p_list_status => 'PUBLIC'
    );

    wwv_flow_imp_shared.create_list_item(
        p_id                         => wwv_flow_imp.id(20002001),
        p_list_id                    => wwv_flow_imp.id(20002000),
        p_list_item_display_sequence => 10,
        p_list_item_link_text        => 'System Cockpit & PID Governor',
        p_list_item_link_target      => 'f?p=&APP_ID.:1:&SESSION.',
        p_list_item_icon             => 'fa-dashboard',
        p_list_item_current_type     => 'COLON_DELIMITED_PAGE_LIST',
        p_list_item_current_for_pages => '1'
    );

    wwv_flow_imp_shared.create_list_item(
        p_id                         => wwv_flow_imp.id(20002002),
        p_list_id                    => wwv_flow_imp.id(20002000),
        p_list_item_display_sequence => 20,
        p_list_item_link_text        => 'Self-Healing Audit Trail',
        p_list_item_link_target      => 'f?p=&APP_ID.:2:&SESSION.',
        p_list_item_icon             => 'fa-wrench',
        p_list_item_current_type     => 'COLON_DELIMITED_PAGE_LIST',
        p_list_item_current_for_pages => '2'
    );

    wwv_flow_imp_shared.create_list_item(
        p_id                         => wwv_flow_imp.id(20002003),
        p_list_id                    => wwv_flow_imp.id(20002000),
        p_list_item_display_sequence => 30,
        p_list_item_link_text        => 'Vector Knowledge Base Explorer',
        p_list_item_link_target      => 'f?p=&APP_ID.:3:&SESSION.',
        p_list_item_icon             => 'fa-cubes',
        p_list_item_current_type     => 'COLON_DELIMITED_PAGE_LIST',
        p_list_item_current_for_pages => '3'
    );

    wwv_flow_imp_shared.create_list_item(
        p_id                         => wwv_flow_imp.id(20002004),
        p_list_id                    => wwv_flow_imp.id(20002000),
        p_list_item_display_sequence => 40,
        p_list_item_link_text        => 'Copilot Swarm & Chaos Lab',
        p_list_item_link_target      => 'f?p=&APP_ID.:4:&SESSION.',
        p_list_item_icon             => 'fa-bolt',
        p_list_item_current_type     => 'COLON_DELIMITED_PAGE_LIST',
        p_list_item_current_for_pages => '4'
    );
END;
/

-- =============================================================================
-- PAGE 1: System Cockpit & EWMA PID Predictive Governor
-- =============================================================================
prompt -- Creating Page 1: System Cockpit & EWMA PID Predictive Governor
BEGIN
    wwv_flow_imp_page.create_page(
        p_id                    => 1,
        p_name                  => 'System Cockpit',
        p_alias                 => 'SYSTEM-COCKPIT',
        p_step_title            => 'Hagibis System Cockpit - Mojo NPU, Disk & EWMA PID Governor',
        p_autocomplete_on_off   => 'OFF',
        p_page_template_options => '#DEFAULT#'
    );

    -- Region 1.1: Declarative Operations Deck (HAGIBIS_BRIDGE Dynamic Actions)
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20101001),
        p_plug_name               => 'Hagibis Bridge Control Deck',
        p_region_name             => 'HGB_BRIDGE_CONTROL_DECK',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 10,
        p_plug_source_type        => 'NATIVE_STATIC'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20101010),
        p_name          => 'P1_REPO_ID',
        p_item_sequence => 10,
        p_item_plug_id  => wwv_flow_imp.id(20101001),
        p_prompt        => 'Target Repository / Crate ID',
        p_display_as    => 'NATIVE_TEXT_FIELD',
        p_item_default  => 'hagibis'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20101011),
        p_name          => 'P1_NODE_ID',
        p_item_sequence => 20,
        p_item_plug_id  => wwv_flow_imp.id(20101001),
        p_prompt        => 'Telemetry Node ID',
        p_display_as    => 'NATIVE_TEXT_FIELD',
        p_item_default  => 'hgb-node-01'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20101012),
        p_name          => 'P1_CHAOS_TARGET',
        p_item_sequence => 30,
        p_item_plug_id  => wwv_flow_imp.id(20101001),
        p_prompt        => 'Chaos Drill Target',
        p_display_as    => 'NATIVE_TEXT_FIELD',
        p_item_default  => 'hgb-node-01'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20101013),
        p_name          => 'P1_CHAOS_FAULT_MODE',
        p_item_sequence => 40,
        p_item_plug_id  => wwv_flow_imp.id(20101001),
        p_prompt        => 'Chaos Fault Mode',
        p_display_as    => 'NATIVE_SELECT_LIST',
        p_lov           => 'STATIC:Latency Spike;latency_spike,Packet Loss;packet_loss,Memory Pressure;memory_pressure,MicroVM Kill;microvm_kill',
        p_item_default  => 'latency_spike'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20101014),
        p_name          => 'P1_VECTOR_NAMESPACE',
        p_item_sequence => 50,
        p_item_plug_id  => wwv_flow_imp.id(20101001),
        p_prompt        => 'Vector Cache Namespace',
        p_display_as    => 'NATIVE_TEXT_FIELD',
        p_item_default  => 'default'
    );

    wwv_flow_imp_page.create_page_item(
        p_id                  => wwv_flow_imp.id(20101015),
        p_name                => 'P1_BRIDGE_RESPONSE_JSON',
        p_item_sequence       => 60,
        p_item_plug_id        => wwv_flow_imp.id(20101001),
        p_prompt              => 'HAGIBIS_BRIDGE Response JSON',
        p_display_as          => 'NATIVE_TEXTAREA',
        p_read_only_when_type => 'ALWAYS'
    );

    -- Declarative Dynamic Action Buttons
    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(20101020),
        p_button_sequence         => 10,
        p_button_plug_id          => wwv_flow_imp.id(20101001),
        p_button_name             => 'BTN_TRIGGER_COMPILATION',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--hot',
        p_button_position         => 'NEXT',
        p_button_label            => 'Trigger Compilation'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(20101021),
        p_button_sequence         => 20,
        p_button_plug_id          => wwv_flow_imp.id(20101001),
        p_button_name             => 'BTN_GET_SYSTEM_TELEMETRY',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--primary',
        p_button_position         => 'NEXT',
        p_button_label            => 'Refresh System Telemetry'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(20101022),
        p_button_sequence         => 30,
        p_button_plug_id          => wwv_flow_imp.id(20101001),
        p_button_name             => 'BTN_INJECT_CHAOS_DRILL',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--danger',
        p_button_position         => 'NEXT',
        p_button_label            => 'Inject Chaos Drill'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(20101023),
        p_button_sequence         => 40,
        p_button_plug_id          => wwv_flow_imp.id(20101001),
        p_button_name             => 'BTN_PURGE_VECTOR_CACHE',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--warning',
        p_button_position         => 'NEXT',
        p_button_label            => 'Purge Vector Cache'
    );

    -- Region 1.2: JET Chart - CPU Load % & Root Disk Usage %
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20102001),
        p_plug_name               => 'CPU Load %, Root Disk Usage % & P99 Latency (ms)',
        p_region_name             => 'HGB_CPU_DISK_CHART_REG',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 20,
        p_plug_source_type        => 'NATIVE_JET_CHART'
    );

    wwv_flow_imp_page.create_jet_chart(
        p_id                       => wwv_flow_imp.id(20102002),
        p_region_id                => wwv_flow_imp.id(20102001),
        p_chart_type               => 'lineWithArea',
        p_height                   => '340',
        p_animation_on_display     => 'auto',
        p_animation_on_data_change => 'auto',
        p_orientation              => 'vertical',
        p_stack                    => 'off',
        p_tooltip_rendered         => 'Y',
        p_legend_rendered          => 'Y',
        p_legend_position          => 'top'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20102003),
        p_chart_id                => wwv_flow_imp.id(20102002),
        p_seq                     => 10,
        p_name                    => 'CPU Load (%)',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'HH24:MI:SS') AS label,
                cpu_load_pct                                        AS val
            FROM HGB_EXECUTION_TELEMETRY
            WHERE (:P1_NODE_ID IS NULL OR node_id = :P1_NODE_ID)
            ORDER BY recorded_at ASC
            FETCH FIRST 100 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#1E88E5'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20102004),
        p_chart_id                => wwv_flow_imp.id(20102002),
        p_seq                     => 20,
        p_name                    => 'Root Disk Usage (%)',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'HH24:MI:SS') AS label,
                disk_usage_pct                                      AS val
            FROM HGB_EXECUTION_TELEMETRY
            WHERE (:P1_NODE_ID IS NULL OR node_id = :P1_NODE_ID)
            ORDER BY recorded_at ASC
            FETCH FIRST 100 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#FB8C00'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20102005),
        p_chart_id                => wwv_flow_imp.id(20102002),
        p_seq                     => 30,
        p_name                    => 'P99 Execution Latency (ms)',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'HH24:MI:SS') AS label,
                p99_ms                                              AS val
            FROM HGB_EXECUTION_TELEMETRY
            WHERE (:P1_NODE_ID IS NULL OR node_id = :P1_NODE_ID)
            ORDER BY recorded_at ASC
            FETCH FIRST 100 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#E53935'
    );

    -- Region 1.3: JET Chart - Mojo NPU Tensor Throughput & Latency (us)
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20103001),
        p_plug_name               => 'Mojo NPU Tensor Throughput & Inference Latency (us)',
        p_region_name             => 'HGB_MOJO_NPU_CHART_REG',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 30,
        p_plug_source_type        => 'NATIVE_JET_CHART'
    );

    wwv_flow_imp_page.create_jet_chart(
        p_id                       => wwv_flow_imp.id(20103002),
        p_region_id                => wwv_flow_imp.id(20103001),
        p_chart_type               => 'combo',
        p_height                   => '340',
        p_animation_on_display     => 'auto',
        p_animation_on_data_change => 'auto',
        p_orientation              => 'vertical',
        p_stack                    => 'off',
        p_tooltip_rendered         => 'Y',
        p_legend_rendered          => 'Y',
        p_legend_position          => 'top'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20103003),
        p_chart_id                => wwv_flow_imp.id(20103002),
        p_seq                     => 10,
        p_name                    => 'Mojo NPU Tensor Throughput (ops/s)',
        p_series_type             => 'bar',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'HH24:MI:SS') AS label,
                mojo_tensor_throughput                              AS val
            FROM HGB_EXECUTION_TELEMETRY
            WHERE (:P1_NODE_ID IS NULL OR node_id = :P1_NODE_ID)
            ORDER BY recorded_at ASC
            FETCH FIRST 100 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#00897B'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20103004),
        p_chart_id                => wwv_flow_imp.id(20103002),
        p_seq                     => 20,
        p_name                    => 'Mojo NPU Latency (us)',
        p_series_type             => 'line',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'HH24:MI:SS') AS label,
                mojo_npu_latency_us                                 AS val
            FROM HGB_EXECUTION_TELEMETRY
            WHERE (:P1_NODE_ID IS NULL OR node_id = :P1_NODE_ID)
            ORDER BY recorded_at ASC
            FETCH FIRST 100 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#8E24AA'
    );

    -- Region 1.4: JET Chart - EWMA PID Predictive Governor Forecasts
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20104001),
        p_plug_name               => 'EWMA & Holt-Winters PID Predictive Governor Forecasts',
        p_region_name             => 'HGB_PID_FORECAST_CHART_REG',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 40,
        p_plug_source_type        => 'NATIVE_JET_CHART'
    );

    wwv_flow_imp_page.create_jet_chart(
        p_id                       => wwv_flow_imp.id(20104002),
        p_region_id                => wwv_flow_imp.id(20104001),
        p_chart_type               => 'line',
        p_height                   => '340',
        p_animation_on_display     => 'auto',
        p_animation_on_data_change => 'auto',
        p_orientation              => 'vertical',
        p_stack                    => 'off',
        p_tooltip_rendered         => 'Y',
        p_legend_rendered          => 'Y',
        p_legend_position          => 'top'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20104003),
        p_chart_id                => wwv_flow_imp.id(20104002),
        p_seq                     => 10,
        p_name                    => 'Raw Error Rate',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'HH24:MI:SS') || ' (' || target_id || ')' AS label,
                raw_error_rate                                                                    AS val
            FROM HGB_PID_GOVERNOR_LOG
            WHERE (:P1_NODE_ID IS NULL OR target_id = :P1_NODE_ID)
            ORDER BY recorded_at ASC
            FETCH FIRST 100 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#90A4AE'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20104004),
        p_chart_id                => wwv_flow_imp.id(20104002),
        p_seq                     => 20,
        p_name                    => 'EWMA Smoothed Level',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'HH24:MI:SS') || ' (' || target_id || ')' AS label,
                ewma_smoothed_level                                                               AS val
            FROM HGB_PID_GOVERNOR_LOG
            WHERE (:P1_NODE_ID IS NULL OR target_id = :P1_NODE_ID)
            ORDER BY recorded_at ASC
            FETCH FIRST 100 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#1565C0'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20104005),
        p_chart_id                => wwv_flow_imp.id(20104002),
        p_seq                     => 30,
        p_name                    => '1-Step Predictive Forecast',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'HH24:MI:SS') || ' (' || target_id || ')' AS label,
                forecast_1_step                                                                   AS val
            FROM HGB_PID_GOVERNOR_LOG
            WHERE (:P1_NODE_ID IS NULL OR target_id = :P1_NODE_ID)
            ORDER BY recorded_at ASC
            FETCH FIRST 100 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#D81B60'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20104006),
        p_chart_id                => wwv_flow_imp.id(20104002),
        p_seq                     => 40,
        p_name                    => 'PID Control Output',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                TO_CHAR(SYS_EXTRACT_UTC(recorded_at), 'HH24:MI:SS') || ' (' || target_id || ')' AS label,
                pid_output                                                                        AS val
            FROM HGB_PID_GOVERNOR_LOG
            WHERE (:P1_NODE_ID IS NULL OR target_id = :P1_NODE_ID)
            ORDER BY recorded_at ASC
            FETCH FIRST 100 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#43A047'
    );

    -- Region 1.5: Interactive Grid - Active Firecracker MicroVM Lifecycles
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20105001),
        p_plug_name               => 'Firecracker MicroVM Lifecycles & Seccomp State Machine',
        p_region_name             => 'HGB_MICROVM_LIFECYCLES_IG',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 50,
        p_query_type              => 'SQL',
        p_plug_source             => q'[
            SELECT
                vm_id,
                tenant_id,
                node_id,
                isolation_backend,
                lifecycle_state,
                previous_state,
                status,
                vcpu_count,
                mem_size_mib,
                boot_latency_ms,
                seccomp_profile,
                jail_socket_path,
                snapshot_id,
                updated_at
            FROM HGB_MICROVM_LIFECYCLES
            WHERE (:P1_NODE_ID IS NULL OR node_id = :P1_NODE_ID)
            ORDER BY updated_at DESC
        ]',
        p_plug_source_type        => 'NATIVE_IG'
    );

    wwv_flow_imp_page.create_interactive_grid(
        p_id                     => wwv_flow_imp.id(20105002),
        p_internal_uid           => 20105002,
        p_is_editable            => false,
        p_lost_update_check_type => 'VALUES',
        p_pagination_type        => 'SCROLL',
        p_show_toolbar           => true,
        p_toolbar_buttons        => 'SEARCH_COLUMN:SEARCH_FIELD:ACTIONS_MENU:RESET'
    );

    wwv_flow_imp_page.create_ig_report(
        p_id                  => wwv_flow_imp.id(20105003),
        p_interactive_grid_id => wwv_flow_imp.id(20105002),
        p_name                => 'MicroVM Lifecycles Default View',
        p_type                => 'PRIMARY',
        p_default_view        => 'GRID'
    );

    -- Dynamic Action 1: Trigger Compilation -> HAGIBIS_BRIDGE.TRIGGER_COMPILATION
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(20101030),
        p_name                    => 'DA_CMD_TRIGGER_COMPILATION',
        p_event_sequence          => 10,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(20101020),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(20101031),
        p_event_id             => wwv_flow_imp.id(20101030),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
            BEGIN
                l_resp := HAGIBIS_BRIDGE.TRIGGER_COMPILATION(NVL(:P1_REPO_ID, 'hagibis'));
                :P1_BRIDGE_RESPONSE_JSON := DBMS_LOB.SUBSTR(l_resp, 32000, 1);
            END;
        ]',
        p_attribute_02         => 'P1_REPO_ID',
        p_attribute_03         => 'P1_BRIDGE_RESPONSE_JSON',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20101032),
        p_event_id               => wwv_flow_imp.id(20101030),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20105001)
    );

    -- Dynamic Action 2: Refresh System Telemetry -> HAGIBIS_BRIDGE.GET_SYSTEM_TELEMETRY
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(20101040),
        p_name                    => 'DA_CMD_GET_SYSTEM_TELEMETRY',
        p_event_sequence          => 20,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(20101021),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(20101041),
        p_event_id             => wwv_flow_imp.id(20101040),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
            BEGIN
                l_resp := HAGIBIS_BRIDGE.GET_SYSTEM_TELEMETRY(:P1_NODE_ID);
                :P1_BRIDGE_RESPONSE_JSON := DBMS_LOB.SUBSTR(l_resp, 32000, 1);
            END;
        ]',
        p_attribute_02         => 'P1_NODE_ID',
        p_attribute_03         => 'P1_BRIDGE_RESPONSE_JSON',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20101042),
        p_event_id               => wwv_flow_imp.id(20101040),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20102001)
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20101043),
        p_event_id               => wwv_flow_imp.id(20101040),
        p_event_result           => 'TRUE',
        p_action_sequence        => 30,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20103001)
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20101044),
        p_event_id               => wwv_flow_imp.id(20101040),
        p_event_result           => 'TRUE',
        p_action_sequence        => 40,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20104001)
    );

    -- Dynamic Action 3: Inject Chaos Drill -> HAGIBIS_BRIDGE.INJECT_CHAOS_DRILL
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(20101050),
        p_name                    => 'DA_CMD_INJECT_CHAOS_DRILL',
        p_event_sequence          => 30,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(20101022),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(20101051),
        p_event_id             => wwv_flow_imp.id(20101050),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
            BEGIN
                l_resp := HAGIBIS_BRIDGE.INJECT_CHAOS_DRILL(
                    p_target     => NVL(:P1_CHAOS_TARGET, 'hgb-node-01'),
                    p_fault_mode => NVL(:P1_CHAOS_FAULT_MODE, 'latency_spike')
                );
                :P1_BRIDGE_RESPONSE_JSON := DBMS_LOB.SUBSTR(l_resp, 32000, 1);
            END;
        ]',
        p_attribute_02         => 'P1_CHAOS_TARGET,P1_CHAOS_FAULT_MODE',
        p_attribute_03         => 'P1_BRIDGE_RESPONSE_JSON',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20101052),
        p_event_id               => wwv_flow_imp.id(20101050),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20104001)
    );

    -- Dynamic Action 4: Purge Vector Cache -> HAGIBIS_BRIDGE.PURGE_VECTOR_CACHE
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(20101060),
        p_name                    => 'DA_CMD_PURGE_VECTOR_CACHE',
        p_event_sequence          => 40,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(20101023),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(20101061),
        p_event_id             => wwv_flow_imp.id(20101060),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
            BEGIN
                l_resp := HAGIBIS_BRIDGE.PURGE_VECTOR_CACHE(NVL(:P1_VECTOR_NAMESPACE, 'default'));
                :P1_BRIDGE_RESPONSE_JSON := DBMS_LOB.SUBSTR(l_resp, 32000, 1);
            END;
        ]',
        p_attribute_02         => 'P1_VECTOR_NAMESPACE',
        p_attribute_03         => 'P1_BRIDGE_RESPONSE_JSON',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );
END;
/

-- =============================================================================
-- PAGE 2: Self-Healing Audit Trail (HGB_SELF_HEALING_AUDIT)
-- =============================================================================
prompt -- Creating Page 2: Self-Healing Audit Trail
BEGIN
    wwv_flow_imp_page.create_page(
        p_id                    => 2,
        p_name                  => 'Self-Healing Audit Trail',
        p_alias                 => 'SELF-HEALING-AUDIT',
        p_step_title            => 'Autonomous Compiler Self-Healing Audit & Success Rates',
        p_autocomplete_on_off   => 'OFF',
        p_page_template_options => '#DEFAULT#'
    );

    -- Region 2.1: JET Bar Chart - Success Rate % by Compiler Error Code
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20201001),
        p_plug_name               => 'Autonomous Patch Success Rate (%) by Compiler Error Code',
        p_region_name             => 'HGB_HEAL_SUCCESS_CHART_REG',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 10,
        p_plug_source_type        => 'NATIVE_JET_CHART'
    );

    wwv_flow_imp_page.create_jet_chart(
        p_id                       => wwv_flow_imp.id(20201002),
        p_region_id                => wwv_flow_imp.id(20201001),
        p_chart_type               => 'bar',
        p_height                   => '300',
        p_animation_on_display     => 'auto',
        p_animation_on_data_change => 'auto',
        p_orientation              => 'vertical',
        p_stack                    => 'off',
        p_tooltip_rendered         => 'Y',
        p_legend_rendered          => 'Y',
        p_legend_position          => 'top'
    );

    wwv_flow_imp_page.create_jet_chart_series(
        p_id                      => wwv_flow_imp.id(20201003),
        p_chart_id                => wwv_flow_imp.id(20201002),
        p_seq                     => 10,
        p_name                    => 'Average Patch Success Rate (%)',
        p_data_source_type        => 'SQL',
        p_data_source             => q'[
            SELECT
                compiler_error_code AS label,
                avg_success_rate_pct AS val
            FROM V_HGB_SELF_HEALING_METRICS
            ORDER BY total_heal_attempts DESC
            FETCH FIRST 20 ROWS ONLY
        ]',
        p_items_value_column_name => 'VAL',
        p_items_label_column_name => 'LABEL',
        p_color                   => '#2E7D32'
    );

    -- Region 2.2: Interactive Grid over HGB_SELF_HEALING_AUDIT
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20202001),
        p_plug_name               => 'Self-Healing Audit Trail (HGB_SELF_HEALING_AUDIT)',
        p_region_name             => 'HGB_SELF_HEALING_AUDIT_IG',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 20,
        p_query_type              => 'SQL',
        p_plug_source             => q'[
            SELECT
                audit_id,
                tenant_id,
                repo_id,
                crate_name,
                file_path,
                compiler_error_code,
                error_signature,
                DBMS_LOB.SUBSTR(ast_diff, 4000, 1) AS ast_diff_preview,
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
                recorded_at,
                updated_at
            FROM HGB_SELF_HEALING_AUDIT
            WHERE (:P2_CRATE_FILTER IS NULL OR crate_name = :P2_CRATE_FILTER)
              AND (:P2_ERROR_CODE_FILTER IS NULL OR compiler_error_code = :P2_ERROR_CODE_FILTER)
              AND (:P2_STATUS_FILTER IS NULL OR patch_status = :P2_STATUS_FILTER)
            ORDER BY recorded_at DESC
        ]',
        p_plug_source_type        => 'NATIVE_IG'
    );

    wwv_flow_imp_page.create_interactive_grid(
        p_id                     => wwv_flow_imp.id(20202002),
        p_internal_uid           => 20202002,
        p_is_editable            => false,
        p_lost_update_check_type => 'VALUES',
        p_pagination_type        => 'SCROLL',
        p_show_toolbar           => true,
        p_toolbar_buttons        => 'SEARCH_COLUMN:SEARCH_FIELD:ACTIONS_MENU:RESET'
    );

    wwv_flow_imp_page.create_ig_report(
        p_id                  => wwv_flow_imp.id(20202003),
        p_interactive_grid_id => wwv_flow_imp.id(20202002),
        p_name                => 'Self-Healing Audit Trail View',
        p_type                => 'PRIMARY',
        p_default_view        => 'GRID'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20202010),
        p_name          => 'P2_CRATE_FILTER',
        p_item_sequence => 10,
        p_item_plug_id  => wwv_flow_imp.id(20202001),
        p_prompt        => 'Filter by Crate',
        p_display_as    => 'NATIVE_TEXT_FIELD'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20202011),
        p_name          => 'P2_ERROR_CODE_FILTER',
        p_item_sequence => 20,
        p_item_plug_id  => wwv_flow_imp.id(20202001),
        p_prompt        => 'Compiler Error Code (e.g. E0308)',
        p_display_as    => 'NATIVE_TEXT_FIELD'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20202012),
        p_name          => 'P2_STATUS_FILTER',
        p_item_sequence => 30,
        p_item_plug_id  => wwv_flow_imp.id(20202001),
        p_prompt        => 'Patch Status',
        p_display_as    => 'NATIVE_SELECT_LIST',
        p_lov           => 'STATIC:All;;,VERIFIED_GREEN;VERIFIED_GREEN,APPLIED;APPLIED,PROPOSED;PROPOSED,COMPILING;COMPILING,FAILED;FAILED,ROLLED_BACK;ROLLED_BACK,BLOCKED;BLOCKED'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20202013),
        p_name          => 'P2_COMPILE_REPO_ID',
        p_item_sequence => 40,
        p_item_plug_id  => wwv_flow_imp.id(20202001),
        p_prompt        => 'Repo / Crate to Compile',
        p_display_as    => 'NATIVE_TEXT_FIELD',
        p_item_default  => 'hagibis'
    );

    wwv_flow_imp_page.create_page_item(
        p_id                  => wwv_flow_imp.id(20202014),
        p_name                => 'P2_COMPILE_RESULT',
        p_item_sequence       => 50,
        p_item_plug_id        => wwv_flow_imp.id(20202001),
        p_prompt              => 'Latest Compilation Receipt',
        p_display_as          => 'NATIVE_DISPLAY_ONLY'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(20202020),
        p_button_sequence         => 10,
        p_button_plug_id          => wwv_flow_imp.id(20202001),
        p_button_name             => 'BTN_P2_TRIGGER_COMPILE',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--hot',
        p_button_position         => 'NEXT',
        p_button_label            => 'Run Autonomous Compile & Heal'
    );

    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(20202030),
        p_name                    => 'DA_P2_TRIGGER_COMPILATION',
        p_event_sequence          => 10,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(20202020),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(20202031),
        p_event_id             => wwv_flow_imp.id(20202030),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
            BEGIN
                l_resp := HAGIBIS_BRIDGE.TRIGGER_COMPILATION(NVL(:P2_COMPILE_REPO_ID, 'hagibis'));
                :P2_COMPILE_RESULT := DBMS_LOB.SUBSTR(l_resp, 4000, 1);
            END;
        ]',
        p_attribute_02         => 'P2_COMPILE_REPO_ID',
        p_attribute_03         => 'P2_COMPILE_RESULT',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20202032),
        p_event_id               => wwv_flow_imp.id(20202030),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20202001)
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20202033),
        p_event_id               => wwv_flow_imp.id(20202030),
        p_event_result           => 'TRUE',
        p_action_sequence        => 30,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20201001)
    );
END;
/

-- =============================================================================
-- PAGE 3: Vector Knowledge Base Explorer (Oracle 23ai VECTOR_DISTANCE COSINE)
-- =============================================================================
prompt -- Creating Page 3: Vector Knowledge Base Explorer
BEGIN
    wwv_flow_imp_page.create_page(
        p_id                    => 3,
        p_name                  => 'Vector Knowledge Base Explorer',
        p_alias                 => 'VECTOR-KNOWLEDGE-BASE',
        p_step_title            => 'Oracle 23ai HNSW Cosine Vector Knowledge Base Explorer',
        p_autocomplete_on_off   => 'OFF',
        p_page_template_options => '#DEFAULT#'
    );

    -- Region 3.1: Search & Cache Control Parameters
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20301001),
        p_plug_name               => '23ai Cosine Similarity Query & Cache Controls',
        p_region_name             => 'HGB_VECTOR_EXPLORER_PARAMS',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 10,
        p_plug_source_type        => 'NATIVE_STATIC'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20301010),
        p_name          => 'P3_NAMESPACE_FILTER',
        p_item_sequence => 10,
        p_item_plug_id  => wwv_flow_imp.id(20301001),
        p_prompt        => 'Vector Namespace',
        p_display_as    => 'NATIVE_TEXT_FIELD',
        p_item_default  => 'default'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20301011),
        p_name          => 'P3_CRATE_FILTER',
        p_item_sequence => 20,
        p_item_plug_id  => wwv_flow_imp.id(20301001),
        p_prompt        => 'Crate Filter',
        p_display_as    => 'NATIVE_TEXT_FIELD'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20301012),
        p_name          => 'P3_QUERY_VECTOR_JSON',
        p_item_sequence => 30,
        p_item_plug_id  => wwv_flow_imp.id(20301001),
        p_prompt        => '128-D FLOAT32 Query Vector JSON ([v0, v1, ...])',
        p_display_as    => 'NATIVE_TEXTAREA'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20301013),
        p_name          => 'P3_CACHE_PURGE_STATUS',
        p_item_sequence => 40,
        p_item_plug_id  => wwv_flow_imp.id(20301001),
        p_prompt        => 'Vector Cache Action Status',
        p_display_as    => 'NATIVE_DISPLAY_ONLY'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(20301020),
        p_button_sequence         => 10,
        p_button_plug_id          => wwv_flow_imp.id(20301001),
        p_button_name             => 'BTN_P3_RUN_COSINE_SEARCH',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--hot',
        p_button_position         => 'NEXT',
        p_button_label            => 'Search 23ai Cosine Vectors'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(20301021),
        p_button_sequence         => 20,
        p_button_plug_id          => wwv_flow_imp.id(20301001),
        p_button_name             => 'BTN_P3_PURGE_VECTOR_CACHE',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--warning',
        p_button_position         => 'NEXT',
        p_button_label            => 'Purge Vector Cache'
    );

    -- Region 3.2: HGB_VECTOR_METADATA Cosine Similarity Report
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20302001),
        p_plug_name               => 'Vector Metadata Knowledge Base (HGB_VECTOR_METADATA)',
        p_region_name             => 'HGB_VECTOR_METADATA_IR',
        p_region_template_options => '#DEFAULT#:t-IRR-region--hideHeader js-addActions',
        p_plug_template           => wwv_flow_imp.id(20003002),
        p_plug_display_sequence   => 20,
        p_query_type              => 'SQL',
        p_plug_source             => q'[
            SELECT
                vm.chunk_id,
                vm.namespace,
                vm.crate_name,
                vm.symbol_name,
                vm.file_path,
                vm.compiler_code,
                vm.vector_dim,
                vm.ewma_risk_score,
                vm.blake3_hash,
                CASE
                    WHEN :P3_QUERY_VECTOR_JSON IS NOT NULL THEN
                        ROUND(VECTOR_DISTANCE(vm.embedding, TO_VECTOR(:P3_QUERY_VECTOR_JSON, 128, FLOAT32), COSINE), 6)
                    ELSE 0
                END AS cosine_distance,
                CASE
                    WHEN :P3_QUERY_VECTOR_JSON IS NOT NULL THEN
                        ROUND((1 - VECTOR_DISTANCE(vm.embedding, TO_VECTOR(:P3_QUERY_VECTOR_JSON, 128, FLOAT32), COSINE)) * 100, 2)
                    ELSE 100
                END AS similarity_pct,
                vm.updated_at
            FROM HGB_VECTOR_METADATA vm
            WHERE (:P3_NAMESPACE_FILTER IS NULL OR vm.namespace = :P3_NAMESPACE_FILTER)
              AND (:P3_CRATE_FILTER IS NULL OR vm.crate_name = :P3_CRATE_FILTER)
            ORDER BY cosine_distance ASC, vm.ewma_risk_score DESC, vm.updated_at DESC
            FETCH FIRST 50 ROWS ONLY
        ]',
        p_plug_source_type        => 'NATIVE_IR'
    );

    -- Region 3.3: HGB_AST_VECTOR_EMBEDDINGS Cosine Similarity Report
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20303001),
        p_plug_name               => 'AST Remediation Embeddings (HGB_AST_VECTOR_EMBEDDINGS)',
        p_region_name             => 'HGB_AST_VECTOR_EMBEDDINGS_IR',
        p_region_template_options => '#DEFAULT#:t-IRR-region--hideHeader js-addActions',
        p_plug_template           => wwv_flow_imp.id(20003002),
        p_plug_display_sequence   => 30,
        p_query_type              => 'SQL',
        p_plug_source             => q'[
            SELECT
                ve.chunk_id,
                ve.crate_name,
                ve.file_path,
                ve.error_signature,
                ve.lancedb_watermark,
                ve.nearest_neighbor_id,
                ve.nearest_cosine_dist,
                ve.sync_count,
                CASE
                    WHEN :P3_QUERY_VECTOR_JSON IS NOT NULL THEN
                        ROUND(VECTOR_DISTANCE(ve.embedding, TO_VECTOR(:P3_QUERY_VECTOR_JSON, 128, FLOAT32), COSINE), 6)
                    ELSE 0
                END AS cosine_distance,
                CASE
                    WHEN :P3_QUERY_VECTOR_JSON IS NOT NULL THEN
                        ROUND((1 - VECTOR_DISTANCE(ve.embedding, TO_VECTOR(:P3_QUERY_VECTOR_JSON, 128, FLOAT32), COSINE)) * 100, 2)
                    ELSE 100
                END AS similarity_pct,
                DBMS_LOB.SUBSTR(ve.patch_diff, 1000, 1) AS patch_diff_preview,
                ve.updated_at
            FROM HGB_AST_VECTOR_EMBEDDINGS ve
            WHERE (:P3_CRATE_FILTER IS NULL OR ve.crate_name = :P3_CRATE_FILTER)
            ORDER BY cosine_distance ASC, ve.updated_at DESC
            FETCH FIRST 50 ROWS ONLY
        ]',
        p_plug_source_type        => 'NATIVE_IR'
    );

    -- Dynamic Action: Run 23ai Cosine Vector Search -> Refresh both IR regions
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(20301030),
        p_name                    => 'DA_P3_SEARCH_VECTORS',
        p_event_sequence          => 10,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(20301020),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20301031),
        p_event_id               => wwv_flow_imp.id(20301030),
        p_event_result           => 'TRUE',
        p_action_sequence        => 10,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20302001)
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20301032),
        p_event_id               => wwv_flow_imp.id(20301030),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20303001)
    );

    -- Dynamic Action: Purge Vector Cache via HAGIBIS_BRIDGE.PURGE_VECTOR_CACHE
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(20301040),
        p_name                    => 'DA_P3_PURGE_VECTOR_CACHE',
        p_event_sequence          => 20,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(20301021),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(20301041),
        p_event_id             => wwv_flow_imp.id(20301040),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
            BEGIN
                l_resp := HAGIBIS_BRIDGE.PURGE_VECTOR_CACHE(NVL(:P3_NAMESPACE_FILTER, 'default'));
                :P3_CACHE_PURGE_STATUS := DBMS_LOB.SUBSTR(l_resp, 4000, 1);
            END;
        ]',
        p_attribute_02         => 'P3_NAMESPACE_FILTER',
        p_attribute_03         => 'P3_CACHE_PURGE_STATUS',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20301042),
        p_event_id               => wwv_flow_imp.id(20301040),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20302001)
    );
END;
/

-- =============================================================================
-- PAGE 4: Copilot Swarm Correlation & Chaos Drill Operations
-- =============================================================================
prompt -- Creating Page 4: Copilot Swarm & Chaos Lab Operations
BEGIN
    wwv_flow_imp_page.create_page(
        p_id                    => 4,
        p_name                  => 'Copilot Swarm & Chaos Operations',
        p_alias                 => 'COPILOT-CHAOS-OPS',
        p_step_title            => 'Enterprise Copilot Swarm Synthesis & Chaos Drill Operations',
        p_autocomplete_on_off   => 'OFF',
        p_page_template_options => '#DEFAULT#'
    );

    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20401001),
        p_plug_name               => 'Copilot Enterprise Swarm & Chaos Drill Console',
        p_region_name             => 'HGB_COPILOT_CHAOS_CONSOLE',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 10,
        p_plug_source_type        => 'NATIVE_STATIC'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20401010),
        p_name          => 'P4_COPILOT_QUESTION',
        p_item_sequence => 10,
        p_item_plug_id  => wwv_flow_imp.id(20401001),
        p_prompt        => 'Copilot Enterprise Diagnostic Question',
        p_display_as    => 'NATIVE_TEXTAREA',
        p_item_default  => 'Correlate recent compiler E0308 self-healing audits with EWMA PID exhaustion risks and active Firecracker MicroVMs.'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20401011),
        p_name          => 'P4_NODE_ID',
        p_item_sequence => 20,
        p_item_plug_id  => wwv_flow_imp.id(20401001),
        p_prompt        => 'Target Node ID',
        p_display_as    => 'NATIVE_TEXT_FIELD',
        p_item_default  => 'hgb-node-01'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(20401012),
        p_name          => 'P4_CHAOS_FAULT_MODE',
        p_item_sequence => 30,
        p_item_plug_id  => wwv_flow_imp.id(20401001),
        p_prompt        => 'Chaos Drill Fault Mode',
        p_display_as    => 'NATIVE_SELECT_LIST',
        p_lov           => 'STATIC:Latency Spike;latency_spike,Packet Loss;packet_loss,Memory Pressure;memory_pressure,MicroVM Kill;microvm_kill',
        p_item_default  => 'latency_spike'
    );

    wwv_flow_imp_page.create_page_item(
        p_id                  => wwv_flow_imp.id(20401013),
        p_name                => 'P4_CONSOLE_OUTPUT_JSON',
        p_item_sequence       => 40,
        p_item_plug_id        => wwv_flow_imp.id(20401001),
        p_prompt              => 'Synthesized Copilot Swarm / Chaos Report JSON',
        p_display_as          => 'NATIVE_TEXTAREA',
        p_read_only_when_type => 'ALWAYS'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(20401020),
        p_button_sequence         => 10,
        p_button_plug_id          => wwv_flow_imp.id(20401001),
        p_button_name             => 'BTN_P4_COPILOT_REPORT',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--hot',
        p_button_position         => 'NEXT',
        p_button_label            => 'Generate Copilot Enterprise Report'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(20401021),
        p_button_sequence         => 20,
        p_button_plug_id          => wwv_flow_imp.id(20401001),
        p_button_name             => 'BTN_P4_INJECT_CHAOS',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--danger',
        p_button_position         => 'NEXT',
        p_button_label            => 'Inject Chaos Drill'
    );

    -- Region 4.2: Multi-table Operational Correlation Interactive Grid
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(20402001),
        p_plug_name               => 'Live Multi-Table Operational Correlation Matrix',
        p_region_name             => 'HGB_CORRELATED_OPS_IG',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(20003001),
        p_plug_display_sequence   => 20,
        p_query_type              => 'SQL',
        p_plug_source             => q'[
            SELECT
                a.audit_id,
                a.crate_name,
                a.compiler_error_code,
                a.patch_status,
                a.success_rate_pct,
                a.copilot_correlation_id,
                m.vm_id,
                m.lifecycle_state,
                m.vcpu_count,
                m.mem_size_mib,
                t.cpu_load_pct,
                t.mojo_npu_latency_us,
                t.disk_usage_pct,
                t.p99_ms,
                p.circuit_state,
                p.ewma_smoothed_level,
                p.forecast_1_step,
                p.exhaustion_predicted,
                a.recorded_at
            FROM HGB_SELF_HEALING_AUDIT a
            LEFT JOIN HGB_MICROVM_LIFECYCLES m
                ON m.vm_id = a.microvm_id
            LEFT JOIN (
                SELECT
                    et.*,
                    ROW_NUMBER() OVER (PARTITION BY et.node_id ORDER BY et.recorded_at DESC) AS rn
                FROM HGB_EXECUTION_TELEMETRY et
            ) t
                ON t.node_id = NVL(m.node_id, NVL(:P4_NODE_ID, 'hgb-node-01')) AND t.rn = 1
            LEFT JOIN (
                SELECT
                    pg.*,
                    ROW_NUMBER() OVER (PARTITION BY pg.target_id ORDER BY pg.recorded_at DESC) AS rn
                FROM HGB_PID_GOVERNOR_LOG pg
            ) p
                ON p.target_id IN (a.crate_name, NVL(m.node_id, NVL(:P4_NODE_ID, 'hgb-node-01'))) AND p.rn = 1
            ORDER BY a.recorded_at DESC
        ]',
        p_plug_source_type        => 'NATIVE_IG'
    );

    wwv_flow_imp_page.create_interactive_grid(
        p_id                     => wwv_flow_imp.id(20402002),
        p_internal_uid           => 20402002,
        p_is_editable            => false,
        p_lost_update_check_type => 'VALUES',
        p_pagination_type        => 'SCROLL',
        p_show_toolbar           => true,
        p_toolbar_buttons        => 'SEARCH_COLUMN:SEARCH_FIELD:ACTIONS_MENU:RESET'
    );

    wwv_flow_imp_page.create_ig_report(
        p_id                  => wwv_flow_imp.id(20402003),
        p_interactive_grid_id => wwv_flow_imp.id(20402002),
        p_name                => 'Correlated Operations Default View',
        p_type                => 'PRIMARY',
        p_default_view        => 'GRID'
    );

    -- Dynamic Action: Copilot Enterprise Report
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(20401030),
        p_name                    => 'DA_P4_COPILOT_REPORT',
        p_event_sequence          => 10,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(20401020),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(20401031),
        p_event_id             => wwv_flow_imp.id(20401030),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
            BEGIN
                l_resp := HAGIBIS_BRIDGE.GET_COPILOT_ENTERPRISE_REPORT(
                    p_question => :P4_COPILOT_QUESTION,
                    p_node_id  => :P4_NODE_ID
                );
                :P4_CONSOLE_OUTPUT_JSON := DBMS_LOB.SUBSTR(l_resp, 32000, 1);
            END;
        ]',
        p_attribute_02         => 'P4_COPILOT_QUESTION,P4_NODE_ID',
        p_attribute_03         => 'P4_CONSOLE_OUTPUT_JSON',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );

    -- Dynamic Action: Inject Chaos Drill on Page 4
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(20401040),
        p_name                    => 'DA_P4_INJECT_CHAOS',
        p_event_sequence          => 20,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(20401021),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(20401041),
        p_event_id             => wwv_flow_imp.id(20401040),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
            BEGIN
                l_resp := HAGIBIS_BRIDGE.INJECT_CHAOS_DRILL(
                    p_target     => NVL(:P4_NODE_ID, 'hgb-node-01'),
                    p_fault_mode => NVL(:P4_CHAOS_FAULT_MODE, 'latency_spike')
                );
                :P4_CONSOLE_OUTPUT_JSON := DBMS_LOB.SUBSTR(l_resp, 32000, 1);
            END;
        ]',
        p_attribute_02         => 'P4_NODE_ID,P4_CHAOS_FAULT_MODE',
        p_attribute_03         => 'P4_CONSOLE_OUTPUT_JSON',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(20401042),
        p_event_id               => wwv_flow_imp.id(20401040),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(20402001)
    );
END;
/

BEGIN
    wwv_flow_imp.import_end(p_auto_install_sup_obj => TRUE);
    COMMIT;
END;
/
prompt -- Oracle APEX Application 100 (Hagibis Sovereign Command Center) installed cleanly.
