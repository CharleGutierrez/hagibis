//! # Bi-Directional Polyglot MCP Bridge Integration Suite
//! File: crates/hgb-core/tests/test_polyglot_mcp_bridge.rs
//!
//! 100% Real, Zero Mocks:
//! 1. Loads `/home/toshiba/hagibis/hagibis.mcp.json` (166 tools, 58 servers, 6 scopes, PEP policy).
//! 2. Verifies Forward Translation 1: MCP -> OpenAPI 3.1.0 JSON & YAML.
//! 3. Verifies Reverse Translation 1: OpenAPI 3.1 REST -> MCP JSON-RPC 2.0 validation,
//!    PEP destructive tool gating + BLAKE3 HITL cryptographic tokens, and real workspace execution.
//! 4. Verifies Forward Translation 2 & Reverse Translation 2: GraphQL SDL synthesis,
//!    `__schema`/`__type` introspection, `$variable` substitution, field projection pruning,
//!    and `mutation invokeMcpTool` / `call_<tool>` round-trips through MCP JSON-RPC 2.0.
//! 5. Verifies external OpenAPI 3.1.0 import (with `$ref` + live ephemeral HTTP server) and
//!    GraphQL SDL import across all 3 protocols.
//! 6. Verifies AI-assisted natural-language-to-polyglot synthesis (`synthesize_polyglot_invocation`).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use axum::{extract::Path as AxumPath, routing::post, Json, Router};
use hgb_core::polyglot_mcp_bridge::{
    GraphQlExecutionRequest, PepEvaluationDecision, PolyglotMcpBridge, RealWorkspaceMcpExecutor,
};
use serde_json::{json, Value};
use tokio::net::TcpListener;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("hagibis root")
        .to_path_buf()
}

fn load_real_bridge() -> PolyglotMcpBridge {
    let mcp_json_path = workspace_root().join("hagibis.mcp.json");
    PolyglotMcpBridge::from_mcp_json_file(&mcp_json_path)
        .expect("Failed to load real hagibis.mcp.json")
}

#[tokio::test]
async fn test_polyglot_mcp_bridge_load_and_forward_openapi_31_json_and_yaml() {
    let bridge = load_real_bridge();

    assert!(
        bridge.tool_count() >= 160,
        "Expected >= 160 tools from hagibis.mcp.json, got {}",
        bridge.tool_count()
    );
    assert!(
        bridge.server_count() >= 50,
        "Expected >= 50 servers from hagibis.mcp.json, got {}",
        bridge.server_count()
    );
    assert!(bridge.scope_count() >= 6);

    let policy = bridge.pep_policy();
    assert!(policy.enabled);
    assert!((policy.hitl_approval_threshold - 0.70).abs() < 1e-6);
    assert!(policy
        .destructive_tools
        .contains("hgb_microvm_firecracker_orchestrate"));

    // Verify parameter-level `required: true` merging works (e.g. hgb_microvm_execute.vm_id)
    let microvm_exec = bridge
        .get_tool("hgb_microvm_execute")
        .expect("hgb_microvm_execute present");
    assert!(
        microvm_exec.required.contains(&"vm_id".to_string()),
        "Expected parameter-level required=true for vm_id to be promoted to tool.required"
    );
    let vm_id_prop = microvm_exec.input_schema["properties"]["vm_id"]
        .as_object()
        .expect("vm_id schema object");
    assert!(
        !vm_id_prop.contains_key("required"),
        "OpenAPI 3.1 property subschema must strip boolean 'required'"
    );

    // Forward Translation 1: OpenAPI 3.1.0 JSON
    let openapi_json = bridge
        .to_openapi_31_json()
        .expect("Failed to generate OpenAPI 3.1.0 JSON");
    assert_eq!(openapi_json["openapi"], "3.1.0");
    assert!(openapi_json["info"]["x-hagibis-tool-count"].as_u64().unwrap() >= 160);

    // Shared discovery & GraphQL paths
    let paths = openapi_json["paths"].as_object().expect("paths object");
    assert!(paths.contains_key("/api/v1/polyglot/tools"));
    assert!(paths.contains_key("/graphql"));

    // Per-tool REST POST operations & schema metadata
    let decompile_op = &paths["/api/v1/polyglot/tools/hagibis_decompile_binary"]["post"];
    assert_eq!(decompile_op["operationId"], "invoke_hagibis_decompile_binary");
    assert_eq!(decompile_op["tags"][0], "compiler");
    assert_eq!(decompile_op["x-mcp-tool"], "hagibis_decompile_binary");
    assert_eq!(decompile_op["x-mcp-scope"], "compiler");
    assert_eq!(decompile_op["x-pep-destructive"], false);
    let decompile_schema = &decompile_op["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(decompile_schema["type"], "object");
    assert_eq!(
        decompile_schema["properties"]["target_format"]["default"],
        "auto"
    );
    assert!(decompile_schema["properties"]["target_format"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("elf")));
    assert!(decompile_schema["required"]
        .as_array()
        .unwrap()
        .contains(&json!("binary_path")));

    let firecracker_op =
        &paths["/api/v1/polyglot/tools/hgb_microvm_firecracker_orchestrate"]["post"];
    assert_eq!(firecracker_op["x-pep-destructive"], true);
    assert_eq!(firecracker_op["x-mcp-scope"], "microvm");

    // Components & securitySchemes
    let schemas = openapi_json["components"]["schemas"]
        .as_object()
        .expect("components.schemas");
    assert!(schemas.contains_key("McpJsonRpcCallRequest"));
    assert!(schemas.contains_key("McpJsonRpcCallResponse"));
    assert!(schemas.contains_key("HagibisDecompileBinaryInput"));
    assert!(schemas.contains_key("HgbIngestOtelTelemetryInput"));

    let sec_schemes = openapi_json["components"]["securitySchemes"]
        .as_object()
        .expect("securitySchemes");
    assert!(sec_schemes.contains_key("BearerAuth"));
    assert!(sec_schemes.contains_key("ApiKeyHeader"));

    // Forward Translation 1: OpenAPI 3.1.0 YAML
    let openapi_yaml = bridge
        .to_openapi_31_yaml()
        .expect("Failed to serialize OpenAPI 3.1.0 YAML");
    assert!(openapi_yaml.contains("openapi: \"3.1.0\""));
    assert!(openapi_yaml.contains("/api/v1/polyglot/tools/hagibis_decompile_binary:"));
    assert!(openapi_yaml.contains("x-pep-destructive: true"));
    assert!(openapi_yaml.contains("BearerAuth:"));
    assert!(openapi_yaml.contains("ApiKeyHeader:"));
}

#[tokio::test]
async fn test_polyglot_mcp_bridge_rest_to_mcp_pep_hitl_and_real_workspace_execution() {
    let bridge = load_real_bridge();
    let empty_qp = HashMap::new();

    // 1. Reject missing required parameter (`binary_path`)
    let missing_err = bridge
        .rest_to_mcp_jsonrpc("hagibis_decompile_binary", &empty_qp, Some(json!({})))
        .await
        .expect_err("Missing required parameter should fail");
    assert!(
        missing_err.to_string().contains("binary_path"),
        "Unexpected error message: {}",
        missing_err
    );

    // 2. Reject invalid enum parameter (`target_format: "unknown_bin"`)
    let bad_enum_err = bridge
        .rest_to_mcp_jsonrpc(
            "hagibis_decompile_binary",
            &empty_qp,
            Some(json!({ "binary_path": "Cargo.toml", "target_format": "unknown_bin" })),
        )
        .await
        .expect_err("Invalid enum value should fail");
    assert!(bad_enum_err.to_string().contains("enum"));

    // 3. Reject invalid query param type (`include_hardware=not_a_bool`)
    let mut bad_qp = HashMap::new();
    bad_qp.insert("include_hardware".to_string(), "not_a_bool".to_string());
    let bad_type_err = bridge
        .rest_to_mcp_jsonrpc("hgb_ingest_otel_telemetry", &bad_qp, None)
        .await
        .expect_err("Invalid boolean query param should fail");
    assert!(bad_type_err.to_string().contains("boolean"));

    // 4. Block unapproved destructive tool (`hgb_microvm_firecracker_orchestrate`)
    let destructive_args = json!({
        "action": "trace",
        "vm_id": "polyglot-vm-test",
        "vcpus": 2,
        "mem_mib": 256
    });
    let blocked_err = bridge
        .rest_to_mcp_jsonrpc(
            "hgb_microvm_firecracker_orchestrate",
            &empty_qp,
            Some(destructive_args.clone()),
        )
        .await
        .expect_err("Unapproved destructive tool must be blocked by PEP");
    assert!(blocked_err.to_string().contains("HITL approval token"));

    // 5. Issue real cryptographic BLAKE3 HITL token and execute destructive tool
    let hitl_token = bridge
        .issue_hitl_approval_token(
            "operator-charle",
            "hgb_microvm_firecracker_orchestrate",
            &destructive_args,
        )
        .expect("Issue HITL token");

    let mut headers = HashMap::new();
    headers.insert("X-Hagibis-HITL-Token".to_string(), hitl_token.clone());

    let approved_resp = bridge
        .rest_to_mcp_jsonrpc_with_headers(
            "hgb_microvm_firecracker_orchestrate",
            &empty_qp,
            Some(destructive_args.clone()),
            &headers,
        )
        .await
        .expect("Approved destructive tool must execute");
    assert_eq!(approved_resp.status_code, 200);
    assert_eq!(
        approved_resp.pep_decision,
        PepEvaluationDecision::ApprovedWithHitl
    );
    assert!(approved_resp.pep_risk_score >= 0.80);
    assert_eq!(approved_resp.mcp_jsonrpc_request["jsonrpc"], "2.0");
    assert_eq!(approved_resp.mcp_jsonrpc_request["method"], "tools/call");
    assert_eq!(
        approved_resp.mcp_jsonrpc_request["params"]["name"],
        "hgb_microvm_firecracker_orchestrate"
    );
    assert_eq!(approved_resp.data["status"], "orchestrated");
    assert_eq!(approved_resp.data["vm_id"], "polyglot-vm-test");

    // 6. Replay defense: reusing the same single-use HITL token must fail
    let replay_err = bridge
        .rest_to_mcp_jsonrpc_with_headers(
            "hgb_microvm_firecracker_orchestrate",
            &empty_qp,
            Some(destructive_args),
            &headers,
        )
        .await
        .expect_err("Replaying consumed HITL token must be blocked");
    assert!(replay_err.to_string().contains("replay"));

    // 7. Elevated risk override header blocks even low-risk read tool when >= 0.70 without HITL
    let mut risk_headers = HashMap::new();
    risk_headers.insert("X-PEP-Risk-Override".to_string(), "0.88".to_string());
    let elevated_err = bridge
        .rest_to_mcp_jsonrpc_with_headers(
            "hgb_ingest_otel_telemetry",
            &empty_qp,
            Some(json!({})),
            &risk_headers,
        )
        .await
        .expect_err("Elevated risk override without HITL must block");
    assert!(elevated_err.to_string().contains("HITL"));

    // 8. Real workspace telemetry execution via query params + defaults
    let mut otel_qp = HashMap::new();
    otel_qp.insert("include_hardware".to_string(), "true".to_string());
    otel_qp.insert("include_memory_psi".to_string(), "true".to_string());
    let otel_resp = bridge
        .rest_to_mcp_jsonrpc("hgb_ingest_otel_telemetry", &otel_qp, None)
        .await
        .expect("OTel telemetry execution should succeed");
    assert_eq!(otel_resp.status_code, 200);
    assert_eq!(otel_resp.pep_decision, PepEvaluationDecision::Allowed);
    assert!(otel_resp.pep_risk_score < 0.70);
    assert!(!otel_resp.trace_id.is_empty());
    assert_eq!(otel_resp.data["status"], "success");
    assert_eq!(otel_resp.data["service"], "hagibis-observability");
    assert!(otel_resp.data["hardware_telemetry"]["active_governor"].is_string());

    // 9. Real filesystem tree execution via REST -> MCP
    let fs_resp = bridge
        .rest_to_mcp_jsonrpc(
            "hgb_filesystem_tree",
            &empty_qp,
            Some(json!({ "path": "crates/hgb-core/src", "depth": 1, "include_git_status": false })),
        )
        .await
        .expect("hgb_filesystem_tree execution should succeed");
    assert_eq!(fs_resp.status_code, 200);
    assert!(fs_resp.data["total_files"].as_u64().unwrap_or(0) > 10);
    assert!(fs_resp.data["tree_ascii"]
        .as_str()
        .unwrap_or("")
        .contains("polyglot_mcp_bridge.rs"));
}

#[tokio::test]
async fn test_polyglot_mcp_bridge_graphql_sdl_introspection_variables_projection_and_mutations() {
    let bridge = load_real_bridge();

    // 1. GraphQL SDL verification
    let sdl = bridge.to_graphql_sdl();
    assert!(sdl.contains("scalar JSON"));
    assert!(sdl.contains("type McpTool {"));
    assert!(sdl.contains("type McpParameterField {"));
    assert!(sdl.contains("type McpServer {"));
    assert!(sdl.contains("type McpExecutionResult {"));
    assert!(sdl.contains("type PepSecurityPolicy {"));
    assert!(sdl.contains("type OpenApiTranslationSummary {"));
    assert!(sdl.contains("mcpTools(scope: String, limit: Int): [McpTool!]!"));
    assert!(sdl.contains("invokeMcpTool(name: String!, input: JSON, hitlToken: String): McpExecutionResult!"));
    assert!(sdl.contains("call_hagibis_decompile_binary(input: JSON, hitlToken: String): McpExecutionResult!"));
    assert!(sdl.contains("call_hgb_ingest_otel_telemetry(input: JSON, hitlToken: String): McpExecutionResult!"));

    // 2. GraphQL __schema and __type introspection queries
    let introspection_query = r#"
        query IntrospectSchema {
            __schema {
                queryType { name }
                mutationType { name }
                types {
                    name
                    kind
                }
            }
            toolType: __type(name: "McpTool") {
                name
                kind
                fields {
                    name
                    type {
                        kind
                        name
                        ofType { kind name }
                    }
                }
            }
        }
    "#;
    let intro_res = bridge
        .execute_graphql_query(introspection_query, None, Some("IntrospectSchema"))
        .await;
    assert!(
        intro_res.errors.is_empty(),
        "Introspection errors: {:?}",
        intro_res.errors
    );
    assert_eq!(intro_res.data["__schema"]["queryType"]["name"], "Query");
    assert_eq!(
        intro_res.data["__schema"]["mutationType"]["name"],
        "Mutation"
    );
    let schema_types = intro_res.data["__schema"]["types"].as_array().unwrap();
    assert!(schema_types.iter().any(|t| t["name"] == "McpTool"));
    assert!(schema_types
        .iter()
        .any(|t| t["name"] == "OpenApiTranslationSummary"));
    assert_eq!(intro_res.data["toolType"]["name"], "McpTool");
    let mcp_tool_fields = intro_res.data["toolType"]["fields"].as_array().unwrap();
    assert!(mcp_tool_fields.iter().any(|f| f["name"] == "name"));
    assert!(mcp_tool_fields.iter().any(|f| f["name"] == "parameters"));

    // 3. Variable-parameterized GraphQL query with alias, fragment, @include, and strict projection pruning
    let query_with_vars = r#"
        fragment ToolCoreFields on McpTool {
            toolTitle: name
            scope
        }
        query InspectScopeAndTool(
            $scope: String!,
            $limit: Int!,
            $toolName: String!,
            $includeServers: Boolean!
        ) {
            scopedTools: mcpTools(scope: $scope, limit: $limit) {
                ...ToolCoreFields
            }
            singleTool: mcpTool(name: $toolName) {
                name
                isDestructive
                parameters {
                    name
                    required
                }
            }
            servers: mcpServers(limit: 2) @include(if: $includeServers) {
                name
                transport
            }
            openApiMeta: translateToOpenApi(scope: $scope) {
                openapiVersion
                toolCount
            }
        }
    "#;
    let vars = json!({
        "scope": "diagnostics",
        "limit": 3,
        "toolName": "hagibis_decompile_binary",
        "includeServers": true
    });
    let q_res = bridge
        .execute_graphql_query(query_with_vars, Some(vars), Some("InspectScopeAndTool"))
        .await;
    assert!(q_res.errors.is_empty(), "Query errors: {:?}", q_res.errors);
    assert_eq!(
        q_res.extensions["translatedProtocol"],
        "mcp-2024-11-05"
    );

    let scoped = q_res.data["scopedTools"].as_array().unwrap();
    assert_eq!(scoped.len(), 3);
    for item in scoped {
        let obj = item.as_object().unwrap();
        assert_eq!(obj["scope"], "diagnostics");
        // Strictly projected: ONLY toolTitle and scope (no description, inputSchema, etc.)
        assert_eq!(obj.len(), 2);
        assert!(obj.contains_key("toolTitle"));
        assert!(!obj.contains_key("description"));
        assert!(!obj.contains_key("inputSchema"));
    }

    let single_obj = q_res.data["singleTool"].as_object().unwrap();
    assert_eq!(single_obj.len(), 3);
    assert_eq!(single_obj["name"], "hagibis_decompile_binary");
    assert_eq!(single_obj["isDestructive"], false);
    let single_params = single_obj["parameters"].as_array().unwrap();
    for p in single_params {
        let pobj = p.as_object().unwrap();
        assert_eq!(pobj.len(), 2, "Parameter projection pruning failed: {:?}", pobj);
        assert!(pobj.contains_key("name"));
        assert!(pobj.contains_key("required"));
    }
    assert_eq!(q_res.data["servers"].as_array().unwrap().len(), 2);
    assert_eq!(q_res.data["openApiMeta"]["openapiVersion"], "3.1.0");
    assert!(q_res.data["openApiMeta"]["toolCount"].as_u64().unwrap() >= 10);

    // 4. GraphQL Mutation `invokeMcpTool` round-tripping through MCP JSON-RPC 2.0
    let mutation_doc = r#"
        mutation CallOtel($name: String!, $input: JSON) {
            exec: invokeMcpTool(name: $name, input: $input) {
                toolName
                isError
                pepDecision
                mcpJsonRpcRequest
                data
            }
        }
    "#;
    let mut_res = bridge
        .execute_graphql_query(
            mutation_doc,
            Some(json!({
                "name": "hgb_ingest_otel_telemetry",
                "input": { "include_hardware": true, "include_circuit_breaker": true }
            })),
            Some("CallOtel"),
        )
        .await;
    assert!(
        mut_res.errors.is_empty(),
        "Mutation errors: {:?}",
        mut_res.errors
    );
    assert_eq!(mut_res.extensions["mcpCallsDispatched"], 1);
    assert_eq!(mut_res.data["exec"]["toolName"], "hgb_ingest_otel_telemetry");
    assert_eq!(mut_res.data["exec"]["isError"], false);
    assert_eq!(mut_res.data["exec"]["pepDecision"], "allowed");
    assert_eq!(
        mut_res.data["exec"]["mcpJsonRpcRequest"]["method"],
        "tools/call"
    );
    assert_eq!(mut_res.data["exec"]["data"]["status"], "success");

    // 5. Typed per-tool GraphQL convenience mutation (`call_hgb_read_system_logs`)
    let typed_mutation = r#"
        mutation {
            call_hgb_read_system_logs(input: { source: "loadavg", limit: 5 }) {
                toolName
                isError
                data
            }
        }
    "#;
    let typed_res = bridge
        .execute_graphql_query(typed_mutation, None, None)
        .await;
    assert!(
        typed_res.errors.is_empty(),
        "Typed mutation errors: {:?}",
        typed_res.errors
    );
    assert_eq!(
        typed_res.data["call_hgb_read_system_logs"]["toolName"],
        "hgb_read_system_logs"
    );
    assert_eq!(
        typed_res.data["call_hgb_read_system_logs"]["data"]["status"],
        "success"
    );

    // 6. Destructive tool via GraphQL blocked without HITL, succeeds with valid HITL
    let blocked_gql = bridge
        .execute_graphql_query(
            r#"mutation { invokeMcpTool(name: "hgb_microvm_firecracker_orchestrate", input: { action: "trace" }) { toolName } }"#,
            None,
            None,
        )
        .await;
    assert!(!blocked_gql.errors.is_empty());
    assert_eq!(
        blocked_gql.errors[0].extensions.as_ref().unwrap()["code"],
        "PEP_SECURITY_BLOCKED"
    );

    let hitl = bridge
        .issue_hitl_approval_token(
            "operator-charle",
            "hgb_microvm_firecracker_orchestrate",
            &json!({ "action": "trace" }),
        )
        .unwrap();
    let approved_gql = bridge
        .execute_graphql_query(
            r#"mutation ApprovedVm($token: String!) {
                invokeMcpTool(name: "hgb_microvm_firecracker_orchestrate", input: { action: "trace" }, hitlToken: $token) {
                    toolName
                    pepDecision
                    data
                }
            }"#,
            Some(json!({ "token": hitl })),
            Some("ApprovedVm"),
        )
        .await;
    assert!(
        approved_gql.errors.is_empty(),
        "Approved GraphQL mutation failed: {:?}",
        approved_gql.errors
    );
    assert_eq!(
        approved_gql.data["invokeMcpTool"]["pepDecision"],
        "approved_with_hitl"
    );
}

#[tokio::test]
async fn test_polyglot_mcp_bridge_external_openapi_31_and_graphql_sdl_import_live_http() {
    // Spin up a real local Axum HTTP server to verify live OpenAPI -> MCP -> HTTP roundtrip
    async fn handle_invoice(
        AxumPath(invoice_id): AxumPath<String>,
        Json(body): Json<Value>,
    ) -> Json<Value> {
        Json(json!({
            "invoice_id": invoice_id,
            "amount_cents": body["amount_cents"],
            "currency": body["currency"],
            "settled": true
        }))
    }

    let app = Router::new().route("/v1/invoices/:invoice_id", post(handle_invoice));
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral HTTP server");
    let addr = listener.local_addr().unwrap();
    let server_url = format!("http://{}", addr);
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let ws = workspace_root();
    let live_executor = Arc::new(RealWorkspaceMcpExecutor::new(&ws).with_live_http(true));
    let bridge = PolyglotMcpBridge::with_executor(&ws, live_executor);

    // Import external OpenAPI 3.1.0 spec with $ref resolution
    let external_spec = json!({
        "openapi": "3.1.0",
        "info": { "title": "Billing Mesh API", "version": "2.0.0" },
        "servers": [{ "url": server_url }],
        "paths": {
            "/v1/invoices/{invoice_id}": {
                "post": {
                    "operationId": "create_billing_invoice",
                    "summary": "Create and settle a billing invoice",
                    "tags": ["billing"],
                    "parameters": [
                        {
                            "name": "invoice_id",
                            "in": "path",
                            "required": true,
                            "schema": { "type": "string" }
                        }
                    ],
                    "requestBody": {
                        "required": true,
                        "content": {
                            "application/json": {
                                "schema": { "$ref": "#/components/schemas/InvoicePayload" }
                            }
                        }
                    }
                }
            }
        },
        "components": {
            "schemas": {
                "InvoicePayload": {
                    "type": "object",
                    "required": ["amount_cents"],
                    "properties": {
                        "amount_cents": { "type": "integer", "minimum": 1 },
                        "currency": { "type": "string", "enum": ["USD", "EUR", "PHP"], "default": "PHP" }
                    }
                }
            }
        }
    });

    let report = bridge
        .import_openapi_31_as_mcp_tools(&external_spec)
        .expect("OpenAPI import should succeed");
    assert_eq!(report.tools_imported, 1);
    assert_eq!(report.tool_names, vec!["create_billing_invoice"]);

    // Verify queryable via GraphQL mcpTool AND __schema introspection
    let gql_inspect = bridge
        .execute_graphql_query(
            r#"{
                mcpTool(name: "create_billing_invoice") {
                    name
                    scope
                    sourceProtocol
                    requiredParameters
                }
                __type(name: "Mutation") {
                    fields { name }
                }
            }"#,
            None,
            None,
        )
        .await;
    assert!(gql_inspect.errors.is_empty());
    assert_eq!(
        gql_inspect.data["mcpTool"]["sourceProtocol"],
        "openapi_3_1"
    );
    let mut_fields = gql_inspect.data["__type"]["fields"].as_array().unwrap();
    assert!(mut_fields
        .iter()
        .any(|f| f["name"] == "call_create_billing_invoice"));

    // Invoke imported OpenAPI tool through GraphQL -> MCP JSON-RPC -> Real Live HTTP Server
    let gql_invoke = bridge
        .execute_graphql_query(
            r#"mutation {
                call_create_billing_invoice(input: { invoice_id: "INV-2026-99", amount_cents: 4200 }) {
                    toolName
                    isError
                    data
                }
            }"#,
            None,
            None,
        )
        .await;
    assert!(
        gql_invoke.errors.is_empty(),
        "Imported OpenAPI invocation error: {:?}",
        gql_invoke.errors
    );
    let data = &gql_invoke.data["call_create_billing_invoice"]["data"];
    assert_eq!(data["http_status"], 200);
    assert_eq!(data["response"]["invoice_id"], "INV-2026-99");
    assert_eq!(data["response"]["amount_cents"], 4200);
    assert_eq!(data["response"]["currency"], "PHP");
    assert_eq!(data["response"]["settled"], true);

    // Also test GraphQL SDL import -> OpenAPI & MCP
    let external_sdl = r#"
        input TelemetryFilterInput {
            zone: String!
            thresholdC: Float
        }
        type Query {
            "Inspect host thermal alert status"
            inspectThermalZone(filter: TelemetryFilterInput!): JSON
        }
    "#;
    let sdl_report = bridge
        .import_graphql_sdl(external_sdl)
        .expect("GraphQL SDL import should succeed");
    assert_eq!(sdl_report.tools_imported, 1);
    assert_eq!(sdl_report.input_types_parsed, 1);
    assert!(bridge.get_tool("inspectThermalZone").is_some());

    let exported_openapi = bridge.to_openapi_31_json().unwrap();
    assert!(exported_openapi["paths"]
        .as_object()
        .unwrap()
        .contains_key("/api/v1/polyglot/tools/inspectThermalZone"));

    server_handle.abort();
}

#[tokio::test]
async fn test_polyglot_mcp_bridge_ai_natural_language_synthesis_and_execution() {
    let bridge = load_real_bridge();

    let synth = bridge
        .synthesize_polyglot_invocation(
            "Ingest OpenTelemetry hardware CPU thermal and memory PSI pressure metrics",
        )
        .expect("NL synthesis should succeed");

    assert_eq!(synth.primary_tool, "hgb_ingest_otel_telemetry");
    assert_eq!(synth.primary_openapi_rest["method"], "POST");
    assert_eq!(
        synth.primary_openapi_rest["path"],
        "/api/v1/polyglot/tools/hgb_ingest_otel_telemetry"
    );
    assert_eq!(synth.primary_mcp_jsonrpc["jsonrpc"], "2.0");
    assert_eq!(synth.primary_mcp_jsonrpc["method"], "tools/call");
    assert_eq!(
        synth.primary_mcp_jsonrpc["params"]["name"],
        "hgb_ingest_otel_telemetry"
    );
    assert_eq!(synth.primary_graphql_mutation["operationType"], "mutation");
    assert!(synth.primary_graphql_mutation["query"]
        .as_str()
        .unwrap()
        .contains("call_hgb_ingest_otel_telemetry"));

    // Execute the synthesized GraphQL mutation envelope directly against the bridge
    let req = GraphQlExecutionRequest::new(
        synth.primary_graphql_mutation["query"]
            .as_str()
            .unwrap()
            .to_string(),
    )
    .with_variables(synth.primary_graphql_mutation["variables"].clone());
    let gql_exec = bridge.execute_graphql(&req).await;
    assert!(
        gql_exec.errors.is_empty(),
        "Synthesized GraphQL execution errors: {:?}",
        gql_exec.errors
    );
    assert_eq!(
        gql_exec.data["call_hgb_ingest_otel_telemetry"]["data"]["status"],
        "success"
    );
}
