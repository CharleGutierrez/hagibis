-- =============================================================================
-- Hagibis Enterprise Control Plane - Oracle APEX Cockpit Page (Page 10)
-- File: integrations/oracle_apex/apex_app/hagibis_cockpit_page.sql
-- Target: Oracle APEX 23.2 / 24.1 on Oracle Autonomous Database 23ai
-- Description:
--   Declarative Oracle APEX page module (Page 10: HAGIBIS-COCKPIT) defining:
--     1. Interactive Grid (HGB_COCKPIT_TELEMETRY_IG) joining
--        HGB_TELEMETRY_STREAM + HGB_CIRCUIT_BREAKER_EVENTS + HGB_AUTOPOIETIC_AUDIT_LEDGER
--     2. Dynamic Action button "Trigger Autonomous Heal" executing PL/SQL:
--        hagibis_bridge_pkg.trigger_hagibis_job('HEAL', :SELECTED_ROW_PAYLOAD, l_resp, l_code);
--     3. Dynamic Action button "Trigger Rollback" executing PL/SQL:
--        hagibis_bridge_pkg.trigger_hagibis_job('ROLLBACK', :SELECTED_ROW_PAYLOAD, l_resp, l_code);
--     4. Vector Similarity Search Region (HGB_COCKPIT_VECTOR_SEARCH_IR) using
--        Oracle 23ai VECTOR_DISTANCE(..., COSINE) over HGB_AST_VECTOR_EMBEDDINGS
--        plus live vector sync action via hagibis_bridge_pkg.sync_vector_embeddings.
-- =============================================================================

prompt -- Installing Oracle APEX Hagibis Sovereign Cockpit Page (Page 10)
SET DEFINE OFF VERIFY OFF FEEDBACK OFF;
WHENEVER SQLERROR EXIT SQL.SQLCODE ROLLBACK;

BEGIN
    wwv_flow_imp.import_begin(
        p_version_yyyy_mm_dd   => '2024.05.31',
        p_release              => '24.1.0',
        p_default_workspace_id => 100000000000001,
        p_default_application_id => 100,
        p_default_id_offset    => 0,
        p_default_owner        => SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA')
    );
END;
/

BEGIN
    -- Application Item bound directly as :SELECTED_ROW_PAYLOAD in Dynamic Actions
    wwv_flow_imp_shared.create_flow_item(
        p_id        => wwv_flow_imp.id(11000001),
        p_name      => 'SELECTED_ROW_PAYLOAD',
        p_data_type => 'VARCHAR2',
        p_protection_level => 'N'
    );

    wwv_flow_imp_page.create_page(
        p_id                    => 10,
        p_name                  => 'Hagibis Autonomous Sentinel Cockpit',
        p_alias                 => 'HAGIBIS-COCKPIT',
        p_step_title            => 'Hagibis Autonomous Sentinel Cockpit & 23ai Vector Search',
        p_autocomplete_on_off   => 'OFF',
        p_page_template_options => '#DEFAULT#'
    );

    -- =========================================================================
    -- Region 1: Interactive Grid (HGB_COCKPIT_TELEMETRY_IG)
    -- Joins HGB_TELEMETRY_STREAM + HGB_CIRCUIT_BREAKER_EVENTS + HGB_AUTOPOIETIC_AUDIT_LEDGER
    -- =========================================================================
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(11001001),
        p_plug_name               => 'HGB_COCKPIT_TELEMETRY_IG',
        p_region_name             => 'HGB_COCKPIT_TELEMETRY_IG',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(10003001),
        p_plug_display_sequence   => 10,
        p_query_type              => 'SQL',
        p_plug_source             => q'[
            SELECT
                ts.stream_id                                                          AS row_id,
                ts.tenant_id                                                          AS tenant_id,
                ts.crate_name                                                         AS crate_name,
                ts.node_id                                                            AS node_id,
                NVL(cb.vm_id, 'microvm-' || ts.crate_name)                            AS vm_id,
                NVL(cb.governor_state, ts.governor_state)                             AS governor_state,
                ts.severity_level                                                     AS severity_level,
                ts.db_latency_ms                                                      AS db_latency_ms,
                ts.cpu_temp_c                                                         AS cpu_temp_c,
                NVL(cb.error_signature, ts.error_signature)                           AS error_signature,
                NVL(cb.failure_rate, 0)                                               AS failure_rate,
                cb.lockout_id                                                         AS lockout_id,
                al.job_id                                                             AS latest_job_id,
                al.job_type                                                           AS latest_job_type,
                al.policy_verdict                                                     AS audit_policy_verdict,
                al.merkle_root                                                        AS audit_merkle_root,
                al.operator_id                                                        AS audit_operator_id,
                JSON_OBJECT(
                    'stream_id'       VALUE ts.stream_id,
                    'tenant_id'       VALUE ts.tenant_id,
                    'crate_name'      VALUE ts.crate_name,
                    'node_id'         VALUE ts.node_id,
                    'vm_id'           VALUE NVL(cb.vm_id, 'microvm-' || ts.crate_name),
                    'governor_state'  VALUE NVL(cb.governor_state, ts.governor_state),
                    'severity_level'  VALUE ts.severity_level,
                    'error_signature' VALUE NVL(cb.error_signature, ts.error_signature),
                    'lockout_id'      VALUE cb.lockout_id,
                    'merkle_root'     VALUE al.merkle_root
                )                                                                     AS row_payload_json,
                ts.recorded_at                                                        AS recorded_at
            FROM HGB_TELEMETRY_STREAM ts
            LEFT JOIN (
                SELECT
                    cbe.*,
                    ROW_NUMBER() OVER (PARTITION BY cbe.crate_name ORDER BY cbe.recorded_at DESC) AS rn
                FROM HGB_CIRCUIT_BREAKER_EVENTS cbe
            ) cb
                ON cb.crate_name = ts.crate_name AND cb.rn = 1
            LEFT JOIN (
                SELECT
                    aud.*,
                    ROW_NUMBER() OVER (PARTITION BY aud.crate_name ORDER BY aud.recorded_at DESC) AS rn
                FROM HGB_AUTOPOIETIC_AUDIT_LEDGER aud
            ) al
                ON al.crate_name = ts.crate_name AND al.rn = 1
            WHERE (:P10_CRATE_FILTER IS NULL OR ts.crate_name = :P10_CRATE_FILTER)
            ORDER BY ts.recorded_at DESC
        ]',
        p_plug_source_type        => 'NATIVE_IG',
        p_prn_units               => 'INCHES'
    );

    wwv_flow_imp_page.create_interactive_grid(
        p_id                     => wwv_flow_imp.id(11001002),
        p_internal_uid           => 11001002,
        p_is_editable            => false,
        p_lost_update_check_type => 'VALUES',
        p_pagination_type        => 'SCROLL',
        p_show_toolbar           => true,
        p_toolbar_buttons        => 'SEARCH_COLUMN:SEARCH_FIELD:ACTIONS_MENU:RESET'
    );

    wwv_flow_imp_page.create_ig_report(
        p_id           => wwv_flow_imp.id(11001003),
        p_interactive_grid_id => wwv_flow_imp.id(11001002),
        p_name         => 'Sentinel Cockpit Primary View',
        p_type         => 'PRIMARY',
        p_default_view => 'GRID'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(11001010),
        p_name          => 'P10_CRATE_FILTER',
        p_item_sequence => 10,
        p_item_plug_id  => wwv_flow_imp.id(11001001),
        p_prompt        => 'Filter by Crate Name',
        p_display_as    => 'NATIVE_TEXT_FIELD'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(11001011),
        p_name          => 'P10_BRIDGE_STATUS_CODE',
        p_item_sequence => 20,
        p_item_plug_id  => wwv_flow_imp.id(11001001),
        p_prompt        => 'ORDS Bridge HTTP Status',
        p_display_as    => 'NATIVE_DISPLAY_ONLY'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(11001012),
        p_name          => 'P10_BRIDGE_RESPONSE',
        p_item_sequence => 30,
        p_item_plug_id  => wwv_flow_imp.id(11001001),
        p_prompt        => 'ORDS Bridge Dispatch Response JSON',
        p_display_as    => 'NATIVE_TEXTAREA',
        p_read_only_when_type => 'ALWAYS'
    );

    -- Buttons: "Trigger Autonomous Heal" and "Trigger Rollback"
    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(11001020),
        p_button_sequence         => 10,
        p_button_plug_id          => wwv_flow_imp.id(11001001),
        p_button_name             => 'BTN_TRIGGER_AUTONOMOUS_HEAL',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--hot:t-Button--success',
        p_button_position         => 'NEXT',
        p_button_label            => 'Trigger Autonomous Heal'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(11001021),
        p_button_sequence         => 20,
        p_button_plug_id          => wwv_flow_imp.id(11001001),
        p_button_name             => 'BTN_TRIGGER_ROLLBACK',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--danger',
        p_button_position         => 'NEXT',
        p_button_label            => 'Trigger Rollback'
    );

    -- Dynamic Action 1: IG Selection Change -> populate :SELECTED_ROW_PAYLOAD
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(11001030),
        p_name                    => 'DA_SYNC_SELECTED_ROW_PAYLOAD',
        p_event_sequence          => 10,
        p_triggering_element_type => 'REGION',
        p_triggering_region_id    => wwv_flow_imp.id(11001001),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'interactivegridselectionchange'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(11001031),
        p_event_id             => wwv_flow_imp.id(11001030),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_JAVASCRIPT_CODE',
        p_attribute_01         => q'[
            var ig = apex.region("HGB_COCKPIT_TELEMETRY_IG").widget().interactiveGrid("getViews", "grid");
            var recs = ig.getSelectedRecords();
            if (recs && recs.length > 0) {
                var model = ig.model;
                var payload = model.getValue(recs[0], "ROW_PAYLOAD_JSON");
                apex.item("SELECTED_ROW_PAYLOAD").setValue(payload || "{}");
            }
        ]'
    );

    -- Dynamic Action 2: "Trigger Autonomous Heal" -> Execute PL/SQL
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(11001040),
        p_name                    => 'DA_TRIGGER_AUTONOMOUS_HEAL',
        p_event_sequence          => 20,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(11001020),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(11001041),
        p_event_id             => wwv_flow_imp.id(11001040),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
                l_code NUMBER;
            BEGIN
                hagibis_bridge_pkg.trigger_hagibis_job('HEAL', :SELECTED_ROW_PAYLOAD, l_resp, l_code);
                :P10_BRIDGE_STATUS_CODE := TO_CHAR(l_code);
                :P10_BRIDGE_RESPONSE    := DBMS_LOB.SUBSTR(l_resp, 4000, 1);
            END;
        ]',
        p_attribute_02         => 'SELECTED_ROW_PAYLOAD',
        p_attribute_03         => 'P10_BRIDGE_STATUS_CODE,P10_BRIDGE_RESPONSE',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(11001042),
        p_event_id               => wwv_flow_imp.id(11001040),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(11001001)
    );

    -- Dynamic Action 3: "Trigger Rollback" -> Execute PL/SQL
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(11001050),
        p_name                    => 'DA_TRIGGER_ROLLBACK',
        p_event_sequence          => 30,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(11001021),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(11001051),
        p_event_id             => wwv_flow_imp.id(11001050),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_resp CLOB;
                l_code NUMBER;
            BEGIN
                hagibis_bridge_pkg.trigger_hagibis_job('ROLLBACK', :SELECTED_ROW_PAYLOAD, l_resp, l_code);
                :P10_BRIDGE_STATUS_CODE := TO_CHAR(l_code);
                :P10_BRIDGE_RESPONSE    := DBMS_LOB.SUBSTR(l_resp, 4000, 1);
            END;
        ]',
        p_attribute_02         => 'SELECTED_ROW_PAYLOAD',
        p_attribute_03         => 'P10_BRIDGE_STATUS_CODE,P10_BRIDGE_RESPONSE',
        p_attribute_04         => 'N',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(11001052),
        p_event_id               => wwv_flow_imp.id(11001050),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(11001001)
    );

    -- =========================================================================
    -- Region 2: Vector Similarity Search Region (Oracle 23ai VECTOR_DISTANCE)
    -- =========================================================================
    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(11002001),
        p_plug_name               => 'Oracle 23ai Vector Similarity Search',
        p_region_name             => 'HGB_COCKPIT_VECTOR_SEARCH_PARAMS',
        p_region_template_options => '#DEFAULT#:t-Region--scrollBody',
        p_plug_template           => wwv_flow_imp.id(10003001),
        p_plug_display_sequence   => 20,
        p_plug_source_type        => 'NATIVE_STATIC'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(11002010),
        p_name          => 'P10_VECTOR_CHUNK_ID',
        p_item_sequence => 10,
        p_item_plug_id  => wwv_flow_imp.id(11002001),
        p_prompt        => 'Chunk ID (for Vector Sync)',
        p_display_as    => 'NATIVE_TEXT_FIELD'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(11002011),
        p_name          => 'P10_QUERY_VECTOR',
        p_item_sequence => 20,
        p_item_plug_id  => wwv_flow_imp.id(11002001),
        p_prompt        => '128-D FLOAT32 Vector JSON Array ([...])',
        p_display_as    => 'NATIVE_TEXTAREA'
    );

    wwv_flow_imp_page.create_page_item(
        p_id            => wwv_flow_imp.id(11002012),
        p_name          => 'P10_VECTOR_SYNC_STATUS',
        p_item_sequence => 30,
        p_item_plug_id  => wwv_flow_imp.id(11002001),
        p_prompt        => 'Vector Sync Result',
        p_display_as    => 'NATIVE_DISPLAY_ONLY'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(11002020),
        p_button_sequence         => 10,
        p_button_plug_id          => wwv_flow_imp.id(11002001),
        p_button_name             => 'BTN_VECTOR_SEARCH',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#:t-Button--hot',
        p_button_position         => 'NEXT',
        p_button_label            => 'Run 23ai Cosine Similarity Search'
    );

    wwv_flow_imp_page.create_page_button(
        p_id                      => wwv_flow_imp.id(11002021),
        p_button_sequence         => 20,
        p_button_plug_id          => wwv_flow_imp.id(11002001),
        p_button_name             => 'BTN_SYNC_VECTOR_EMBEDDING',
        p_button_action           => 'DEFINED_BY_DA',
        p_button_template_options => '#DEFAULT#',
        p_button_position         => 'NEXT',
        p_button_label            => 'Sync Vector Embedding'
    );

    wwv_flow_imp_page.create_page_plug(
        p_id                      => wwv_flow_imp.id(11002002),
        p_plug_name               => 'HGB_COCKPIT_VECTOR_SEARCH_IR',
        p_region_name             => 'HGB_COCKPIT_VECTOR_SEARCH_IR',
        p_region_template_options => '#DEFAULT#:t-IRR-region--hideHeader js-addActions',
        p_plug_template           => wwv_flow_imp.id(10003002),
        p_plug_display_sequence   => 30,
        p_query_type              => 'SQL',
        p_plug_source             => q'[
            SELECT
                v.chunk_id,
                v.crate_name,
                v.file_path,
                v.error_signature,
                v.lancedb_watermark,
                v.nearest_neighbor_id,
                v.nearest_cosine_dist,
                v.sync_count,
                CASE
                    WHEN :P10_QUERY_VECTOR IS NOT NULL THEN
                        ROUND(VECTOR_DISTANCE(v.embedding, TO_VECTOR(:P10_QUERY_VECTOR, 128, FLOAT32), COSINE), 6)
                    ELSE 0
                END AS cosine_distance,
                CASE
                    WHEN :P10_QUERY_VECTOR IS NOT NULL THEN
                        ROUND((1 - VECTOR_DISTANCE(v.embedding, TO_VECTOR(:P10_QUERY_VECTOR, 128, FLOAT32), COSINE)) * 100, 2)
                    ELSE 100
                END AS similarity_pct,
                DBMS_LOB.SUBSTR(v.patch_diff, 1000, 1) AS patch_diff_preview,
                v.updated_at
            FROM HGB_AST_VECTOR_EMBEDDINGS v
            ORDER BY cosine_distance ASC, v.updated_at DESC
            FETCH FIRST 25 ROWS ONLY
        ]',
        p_plug_source_type        => 'NATIVE_IR'
    );

    -- Dynamic Action 4: Refresh Vector Similarity Search IR
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(11002030),
        p_name                    => 'DA_RUN_VECTOR_SIMILARITY_SEARCH',
        p_event_sequence          => 40,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(11002020),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(11002031),
        p_event_id               => wwv_flow_imp.id(11002030),
        p_event_result           => 'TRUE',
        p_action_sequence        => 10,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(11002002)
    );

    -- Dynamic Action 5: Sync Vector Embedding -> hagibis_bridge_pkg.sync_vector_embeddings
    wwv_flow_imp_page.create_page_da_event(
        p_id                      => wwv_flow_imp.id(11002040),
        p_name                    => 'DA_SYNC_VECTOR_EMBEDDING',
        p_event_sequence          => 50,
        p_triggering_element_type => 'BUTTON',
        p_triggering_button_id    => wwv_flow_imp.id(11002021),
        p_bind_type               => 'bind',
        p_bind_event_type         => 'click'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                   => wwv_flow_imp.id(11002041),
        p_event_id             => wwv_flow_imp.id(11002040),
        p_event_result         => 'TRUE',
        p_action_sequence      => 10,
        p_execute_on_page_init => 'N',
        p_action               => 'NATIVE_EXECUTE_PLSQL_CODE',
        p_attribute_01         => q'[
            DECLARE
                l_vec VECTOR(128, FLOAT32);
            BEGIN
                l_vec := TO_VECTOR(:P10_QUERY_VECTOR, 128, FLOAT32);
                :P10_VECTOR_SYNC_STATUS := hagibis_bridge_pkg.sync_vector_embeddings(:P10_VECTOR_CHUNK_ID, l_vec);
            END;
        ]',
        p_attribute_02         => 'P10_VECTOR_CHUNK_ID,P10_QUERY_VECTOR',
        p_attribute_03         => 'P10_VECTOR_SYNC_STATUS',
        p_wait_for_result      => 'Y'
    );

    wwv_flow_imp_page.create_page_da_action(
        p_id                     => wwv_flow_imp.id(11002042),
        p_event_id               => wwv_flow_imp.id(11002040),
        p_event_result           => 'TRUE',
        p_action_sequence        => 20,
        p_execute_on_page_init   => 'N',
        p_action                 => 'NATIVE_REFRESH',
        p_affected_elements_type => 'REGION',
        p_affected_region_id     => wwv_flow_imp.id(11002002)
    );
END;
/

BEGIN
    wwv_flow_imp.import_end(p_auto_install_sup_obj => TRUE);
    COMMIT;
END;
/
prompt -- Oracle APEX Page 10 (Hagibis Autonomous Sentinel Cockpit) installed cleanly.
