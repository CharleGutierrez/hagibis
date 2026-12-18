#!/usr/bin/env python3
"""Comprehensive Async & Integration Test Suite for Hagibis Unified ERP Suite.

Covers:
- Abstract Base Class (`BaseErpAdapter`) interface & instantiation enforcement
- Concurrent async operations across all 5 ERP connectors against live loopback HTTP servers:
    1. SAP S/4HANA / NetWeaver (OData CSRF Fetch + Cookie jar + 403 refresh + RFC/BAPI)
    2. Oracle NetSuite (SuiteTalk REST, SuiteQL, RESTlet + OAuth 1.0 TBA HMAC-SHA256 verification)
    3. Microsoft Dynamics 365 (Dataverse v9.2 OData v4 headers + ETag + F&O OType)
    4. Odoo (JSON-RPC 2.0 + XXE-guarded XML-RPC)
    5. ERPNext (Frappe REST API DocTypes & token auth)
- Zero-copy Apache Arrow IPC + HGBF FlatBuffers (`libhgb_mojo_arrow_ipc.so`) POSIX mmap verification
- Isolated Wasm protocol connectors (`libhgb_wasm_kernel.so` / `wit/erp-protocol-connectors.wit`),
  Ed25519/BLAKE3 audit signatures, and SSRF / AWS IMDS (`169.254.169.254`) blocking
- PID Adaptive Governor (`libhgb_mojo_governor.so`) runaway shedding & 429 rate-limit damping
- Circuit breaker state machine (`CLOSED` -> `OPEN` -> `HALF_OPEN` -> `CLOSED`), flapping detection
  (`PERM_TRIPPED_CRYPTOLOCKED`), idempotency hashing dedup, and `hgb-storage` WAL/SHM offline replay
- Real-time `erp_integration_event` OpenTelemetry spans delivered to `OtelSinkDaemon`
"""

from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import threading
import unittest
import xmlrpc.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.erp_suite import (  # noqa: E402
    BidirectionalSyncReport,
    CB_PERM_CRYPTOLOCKED,
    Dynamics365Connector,
    ErpCircuitGovernor,
    ErpConflictError,
    ErpConflictPolicy,
    ErpConnectorConfig,
    ErpNextConnector,
    ErpProvider,
    ErpValidationError,
    InventoryItem,
    InvoiceLine,
    InvoicePayload,
    LedgerEntry,
    NetSuiteConnector,
    OdooConnector,
    SapNetWeaverConnector,
    SovereignPlanetaryAgencyEngine,
    StrategicEnterpriseWorkflow,
    WasmErpConnectorRuntime,
    BaseErpAdapter,
    compute_idempotency_key,
    resolve_erp_conflict,
)
from integrations.enterprise_bus import (  # noqa: E402
    RecursiveAuthorizationAuthority,
    RecursiveAuthorizationChain,
    UnifiedEnterpriseEventBus,
)
from integrations.office365.office_graph_client import OfficeGraphConfig  # noqa: E402
from integrations.office365.office_sync_service import (  # noqa: E402
    Office365SyncService,
    OfficeSyncConfig,
)
from integrations.oracle_apex.ords_client import (  # noqa: E402
    OracleApexOrdsClient,
    OrdsClientConfig,
)
from integrations.planetary_ontology_graph import PlanetaryOntologyGraph  # noqa: E402
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.resilience import CB_CLOSED, CB_OPEN, RetryPolicy  # noqa: E402
from integrations.telemetry.otel_hardware_collector import EVENT_ERP_INTEGRATION  # noqa: E402


class _ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


class _MultiErpMockHarness:
    """Thread-safe loopback HTTP/1.1 harness emulating SAP, NetSuite, Dynamics, Odoo, ERPNext, and OTel."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.requests: List[Dict[str, Any]] = []
        self.erp_requests: List[Dict[str, Any]] = []
        self.otel_posts: List[Dict[str, Any]] = []
        self.outage_providers: set[str] = set()
        self.rate_limit_once_providers: set[str] = set()
        self.sap_csrf_token = "csrf-tok-hagibis-2026"
        self.sap_require_refresh_once = False

        parent = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send(
                self,
                code: int,
                body: bytes,
                content_type: str = "application/json",
                extra_headers: Optional[Dict[str, str]] = None,
            ) -> None:
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                if extra_headers:
                    for k, v in extra_headers.items():
                        self.send_header(k, v)
                self.end_headers()
                self.wfile.write(body)

            def _send_json(self, code: int, obj: Any, extra_headers: Optional[Dict[str, str]] = None) -> None:
                self._send(code, json.dumps(obj).encode("utf-8"), "application/json", extra_headers)

            def _record(self, method: str, raw_body: bytes) -> Dict[str, str]:
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with parent.lock:
                    entry = {
                        "method": method,
                        "path": self.path,
                        "headers": hdrs,
                        "body": raw_body,
                    }
                    parent.requests.append(entry)
                    if not self.path.startswith("/ords/") and self.path != "/otel-sink":
                        parent.erp_requests.append(entry)
                return hdrs

            def _match_provider_set(self, provider_set: set[str]) -> Optional[str]:
                for p in list(provider_set):
                    if p in self.path or (
                        p == "erpnext" and self.path.startswith("/api/resource/")
                    ) or (
                        p == "sap" and self.path.startswith("/sap/")
                    ) or (
                        p == "odoo" and (self.path.startswith("/jsonrpc") or self.path.startswith("/xmlrpc"))
                    ) or (
                        p == "netsuite" and ("suite" in self.path or "restlet" in self.path)
                    ) or (
                        p == "dynamics" and (self.path.startswith("/api/data/") or self.path.startswith("/data/"))
                    ):
                        return p
                return None

            def _detect_provider_outage(self) -> Optional[str]:
                with parent.lock:
                    return self._match_provider_set(parent.outage_providers)

            def _pop_rate_limit(self) -> Optional[str]:
                with parent.lock:
                    hit = self._match_provider_set(parent.rate_limit_once_providers)
                    if hit:
                        parent.rate_limit_once_providers.discard(hit)
                    return hit

            def do_GET(self) -> None:  # noqa: N802
                hdrs = self._record("GET", b"")
                outage = self._detect_provider_outage()
                if outage:
                    self._send_json(503, {"error": f"{outage} temporary maintenance"})
                    return

                # SAP CSRF fetch
                if self.path.startswith("/sap/opu/odata/") and hdrs.get("x-csrf-token", "").lower() == "fetch":
                    self._send_json(
                        200,
                        {"d": {"service": "ok"}},
                        {
                            "x-csrf-token": parent.sap_csrf_token,
                            "Set-Cookie": "SAP_SESSIONID=sess_abc123; Path=/",
                        },
                    )
                    return

                # SAP Ledger OData
                if "/API_JOURNALENTRYITEMBASIC_SRV/A_JournalEntryItemBasic" in self.path:
                    self._send_json(
                        200,
                        {
                            "d": {
                                "results": [
                                    {
                                        "AccountingDocument": "SAPDOC-001",
                                        "GLAccount": "400000",
                                        "AmountInCompanyCodeCurrency": "1250.00",
                                        "CompanyCodeCurrency": "USD",
                                        "PostingDate": "2026-12-01",
                                    },
                                    {
                                        "AccountingDocument": "SAPDOC-002",
                                        "GLAccount": "110000",
                                        "AmountInCompanyCodeCurrency": "-1250.00",
                                        "CompanyCodeCurrency": "USD",
                                        "PostingDate": "2026-12-01",
                                    },
                                ]
                            }
                        },
                    )
                    return

                # ERPNext GL Entry
                if self.path.startswith("/api/resource/GL%20Entry"):
                    self._send_json(
                        200,
                        {
                            "data": [
                                {
                                    "name": "GL-2026-0001",
                                    "account": "Debtors - HGB",
                                    "debit": 500.0,
                                    "credit": 0.0,
                                    "account_currency": "USD",
                                    "posting_date": "2026-12-02",
                                },
                                {
                                    "name": "GL-2026-0002",
                                    "account": "Sales - HGB",
                                    "debit": 0.0,
                                    "credit": 500.0,
                                    "account_currency": "USD",
                                    "posting_date": "2026-12-02",
                                },
                            ]
                        },
                    )
                    return

                # Dynamics 365 Ledger OData & Inventory
                if self.path.startswith("/api/data/v9.2/msdyn_inventories") or self.path.startswith(
                    "/data/InventoryOnHandByWarehouse"
                ):
                    self._send_json(
                        200,
                        {
                            "value": [
                                {
                                    "ItemNumber": "SKU-DYN-1",
                                    "InventoryWarehouseId": "WH-DYN",
                                    "OnHandQuantity": 20.0,
                                    "UnitCost": 4.25,
                                    "CurrencyCode": "USD",
                                    "UnitOfMeasureSymbol": "EA",
                                    "ModifiedOn": "2026-12-08T09:00:00Z",
                                }
                            ]
                        },
                    )
                    return

                if "/API_MATERIAL_STOCK_SRV/A_MatlStkInAcctMod" in self.path:
                    self._send_json(
                        200,
                        {
                            "d": {
                                "results": [
                                    {
                                        "Material": "SKU-SHARED",
                                        "StorageLocation": "WH-01",
                                        "Plant": "1000",
                                        "MatlWrhsStkQtyInMatlBaseUnit": 42.0,
                                        "StandardPrice": 12.5,
                                        "Currency": "USD",
                                        "MaterialBaseUnit": "EA",
                                        "LastChangeDateTime": "2026-12-08T08:00:00Z",
                                    },
                                    {
                                        "Material": "SKU-REMOTE-ONLY",
                                        "StorageLocation": "WH-01",
                                        "Plant": "1000",
                                        "MatlWrhsStkQtyInMatlBaseUnit": 15.0,
                                        "StandardPrice": 7.0,
                                        "Currency": "USD",
                                        "MaterialBaseUnit": "EA",
                                        "LastChangeDateTime": "2026-12-08T09:00:00Z",
                                    },
                                ]
                            }
                        },
                    )
                    return

                if self.path.startswith("/api/resource/Bin"):
                    self._send_json(
                        200,
                        {
                            "data": [
                                {
                                    "item_code": "SKU-SHARED",
                                    "warehouse": "WH-01",
                                    "actual_qty": 13.0,
                                    "valuation_rate": 5.0,
                                    "stock_uom": "EA",
                                    "modified": "2026-12-08 08:30:00",
                                },
                                {
                                    "item_code": "SKU-ERP-ONLY",
                                    "warehouse": "WH-01",
                                    "actual_qty": 9.0,
                                    "valuation_rate": 3.0,
                                    "stock_uom": "EA",
                                    "modified": "2026-12-08 08:00:00",
                                },
                            ]
                        },
                    )
                    return

                if self.path.startswith("/api/data/v9.2/msdyn_generalledgerentries") or self.path.startswith(
                    "/data/GeneralJournalAccountEntryBiEntities"
                ):
                    self._send_json(
                        200,
                        {
                            "value": [
                                {
                                    "msdyn_entryid": "D365-GL-1",
                                    "msdyn_accountcode": "1200",
                                    "msdyn_debit": 750.0,
                                    "msdyn_credit": 0.0,
                                    "msdyn_currency": "USD",
                                    "msdyn_postingdate": "2026-12-03",
                                },
                                {
                                    "msdyn_entryid": "D365-GL-2",
                                    "msdyn_accountcode": "4100",
                                    "msdyn_debit": 0.0,
                                    "msdyn_credit": 750.0,
                                    "msdyn_currency": "USD",
                                    "msdyn_postingdate": "2026-12-03",
                                },
                            ]
                        },
                    )
                    return

                self._send_json(200, {"status": "ok"})

            def do_POST(self) -> None:  # noqa: N802
                n = int(self.headers.get("Content-Length", "0"))
                raw_body = self.rfile.read(n)
                hdrs = self._record("POST", raw_body)

                if self.path.startswith("/ords/") or self.path == "/otel-sink":
                    with parent.lock:
                        parent.otel_posts.append(
                            {"path": self.path, "payload": json.loads(raw_body.decode("utf-8"))}
                        )
                    self._send_json(201, {"status": "accepted"})
                    return

                outage = self._detect_provider_outage()
                if outage:
                    self._send_json(503, {"error": f"{outage} unavailable"})
                    return
                rl = self._pop_rate_limit()
                if rl:
                    self._send_json(429, {"error": f"{rl} rate limit exceeded"}, {"Retry-After": "0.02"})
                    return

                # Odoo XML-RPC
                if self.path == "/xmlrpc/2/common":
                    xml_resp = xmlrpc.client.dumps((42,), methodresponse=True).encode("utf-8")
                    self._send(200, xml_resp, "text/xml")
                    return
                if self.path == "/xmlrpc/2/object":
                    params, _ = xmlrpc.client.loads(raw_body.decode("utf-8"), use_builtin_types=True)
                    model = params[3]
                    if model == "account.move.line":
                        rows = [{"id": 101, "account_id": [7, "4000"], "debit": 0.0, "credit": 300.0, "currency_id": [1, "USD"], "date": "2026-12-04", "name": "INV/001"}]
                        xml_resp = xmlrpc.client.dumps((rows,), methodresponse=True).encode("utf-8")
                    elif model == "stock.quant":
                        rows = [{"id": 501, "product_id": [1, "SKU-ODOO-1"], "location_id": [8, "WH/Stock"], "quantity": 18.0, "value": 90.0, "write_date": "2026-12-08 07:00:00"}]
                        xml_resp = xmlrpc.client.dumps((rows,), methodresponse=True).encode("utf-8")
                    else:
                        xml_resp = xmlrpc.client.dumps(({"status": "ok", "xmlrpc": True},), methodresponse=True).encode("utf-8")
                    self._send(200, xml_resp, "text/xml")
                    return

                # Odoo JSON-RPC
                if self.path == "/jsonrpc":
                    rpc = json.loads(raw_body.decode("utf-8"))
                    svc = rpc.get("params", {}).get("service")
                    args = rpc.get("params", {}).get("args", [])
                    if svc == "common":
                        self._send_json(200, {"jsonrpc": "2.0", "id": rpc.get("id"), "result": 7})
                        return
                    model = args[3] if len(args) > 3 else ""
                    if model == "account.move.line":
                        result: Any = [
                            {"id": 11, "account_id": [1, "1100"], "debit": 200.0, "credit": 0.0, "currency_id": [1, "USD"], "date": "2026-12-04", "name": "JE-1"},
                            {"id": 12, "account_id": [2, "4000"], "debit": 0.0, "credit": 200.0, "currency_id": [1, "USD"], "date": "2026-12-04", "name": "JE-1"},
                        ]
                    elif model == "stock.quant":
                        result = [{"id": 501, "product_id": [1, "SKU-ODOO-1"], "location_id": [8, "WH/Stock"], "quantity": 18.0, "value": 90.0, "write_date": "2026-12-08 07:00:00"}]
                    else:
                        result = {"id": 9001, "model": model, "state": "posted"}
                    self._send_json(200, {"jsonrpc": "2.0", "id": rpc.get("id"), "result": result})
                    return

                # SAP OData / RFC
                if self.path.startswith("/sap/opu/odata/"):
                    with parent.lock:
                        force_403 = parent.sap_require_refresh_once
                        if force_403:
                            parent.sap_require_refresh_once = False
                    if force_403:
                        self._send_json(403, {"error": "CSRF token expired"})
                        return
                    if not hdrs.get("x-csrf-token"):
                        self._send_json(403, {"error": "Missing x-csrf-token"})
                        return
                    self._send_json(201, {"d": {"BillingDocument": "SAP-INV-100", "status": "posted"}})
                    return

                if self.path.startswith("/sap/bc/soap/rfc/"):
                    if self.path.endswith("BAPI_MATERIAL_STOCK_REQ_LIST"):
                        self._send_json(
                            200,
                            {
                                "STOCK_ITEMS": [
                                    {
                                        "Material": "SKU-RFC-1",
                                        "StorageLocation": "WH-RFC",
                                        "MatlWrhsStkQtyInMatlBaseUnit": 50.0,
                                        "StandardPrice": 2.0,
                                        "Currency": "EUR",
                                        "MaterialBaseUnit": "EA",
                                        "LastChangeDateTime": "2026-12-08T06:00:00Z",
                                    }
                                ]
                            },
                        )
                        return
                    if self.path.endswith("BAPI_GL_ACC_GETPERIODBALANCES"):
                        self._send_json(
                            200,
                            {
                                "LINE_ITEMS": [
                                    {"AccountingDocument": "RFC-1", "GLAccount": "4000", "debit": 0.0, "credit": 400.0, "CURRENCY": "EUR", "PostingDate": "2026-12-01"},
                                    {"AccountingDocument": "RFC-2", "GLAccount": "1000", "debit": 400.0, "credit": 0.0, "CURRENCY": "EUR", "PostingDate": "2026-12-01"},
                                ]
                            },
                        )
                        return
                    self._send_json(200, {"RETURN": {"TYPE": "S", "MESSAGE": "BAPI executed"}})
                    return

                # NetSuite SuiteTalk / SuiteQL / RESTlet
                if self.path.startswith("/services/rest/query/v1/suiteql"):
                    sql_q = json.loads(raw_body.decode("utf-8")).get("q", "")
                    if "itemLocation" in sql_q:
                        self._send_json(
                            200,
                            {
                                "items": [
                                    {
                                        "itemid": "SKU-NS-1",
                                        "location": "WH-NS",
                                        "quantityavailable": 30.0,
                                        "averagecost": 11.0,
                                        "lastmodifieddate": "2026-12-08T07:30:00Z",
                                    }
                                ]
                            },
                        )
                        return
                    self._send_json(
                        200,
                        {
                            "items": [
                                {"entry_id": "NS-1", "account_code": "1200", "debit": 999.0, "credit": 0.0, "currency": "USD", "posting_date": "2026-12-05"},
                                {"entry_id": "NS-2", "account_code": "4000", "debit": 0.0, "credit": 999.0, "currency": "USD", "posting_date": "2026-12-05"},
                            ]
                        },
                    )
                    return
                if self.path.startswith("/services/rest/record/v1/") or self.path.startswith("/app/site/hosting/restlet.nl"):
                    auth = hdrs.get("authorization", "")
                    if not auth.startswith("OAuth ") or "oauth_signature=" not in auth:
                        self._send_json(401, {"error": "Missing OAuth 1.0 TBA header"})
                        return
                    parsed_body = json.loads(raw_body.decode("utf-8"))
                    if parsed_body.get("action") == "pull_inventory":
                        self._send_json(
                            200,
                            {
                                "items": [
                                    {
                                        "itemid": "SKU-NS-RL-1",
                                        "location": "WH-NS",
                                        "quantityavailable": 25.0,
                                        "averagecost": 9.0,
                                        "lastmodifieddate": "2026-12-08T07:35:00Z",
                                    }
                                ]
                            },
                        )
                        return
                    if parsed_body.get("action") == "fetch_ledger":
                        self._send_json(
                            200,
                            {
                                "items": [
                                    {"entry_id": "NS-RL-1", "account_code": "1010", "debit": 100.0, "credit": 0.0, "currency": "USD", "posting_date": "2026-12-05"},
                                    {"entry_id": "NS-RL-2", "account_code": "4010", "debit": 0.0, "credit": 100.0, "currency": "USD", "posting_date": "2026-12-05"},
                                ]
                            },
                        )
                        return
                    self._send_json(201, {"id": "NS-REC-77", "status": "created"})
                    return

                # Dynamics 365 Dataverse & F&O OType
                if self.path.startswith("/api/data/v9.2/") or self.path.startswith("/data/"):
                    if hdrs.get("odata-maxversion") != "4.0" or hdrs.get("odata-version") != "4.0":
                        self._send_json(400, {"error": "Missing OData v4 headers"})
                        return
                    self._send_json(201, {"invoiceid": "DYN-900", "@odata.etag": 'W/"etag-v2"'})
                    return

                # ERPNext Frappe REST
                if self.path.startswith("/api/resource/") or self.path.startswith("/api/method/"):
                    auth = hdrs.get("authorization", "")
                    if not auth.startswith("token "):
                        self._send_json(401, {"error": "Missing Frappe token"})
                        return
                    self._send_json(200, {"data": {"name": "SINV-2026-0009", "docstatus": 1}})
                    return

                self._send_json(404, {"error": f"Unhandled mock path {self.path}"})

        self.srv = _ReusableHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.srv.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()


class TestUnifiedErpIntegrationSuite(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self) -> None:
        self.tmpdir = tempfile.TemporaryDirectory()
        self.base_dir = Path(self.tmpdir.name)
        self.harness = _MultiErpMockHarness()
        self.otel = OtelSinkDaemon(
            OtelSinkDaemonConfig(
                apex_url=self.harness.base_url,
                spool_dir=self.base_dir / "otel_spool",
                jsonl_sink=self.base_dir / "erp_otel_events.jsonl",
            )
        )

    async def asyncTearDown(self) -> None:
        self.otel.close()
        self.harness.close()
        self.tmpdir.cleanup()

    def _sample_inventory(self) -> List[InventoryItem]:
        return [
            InventoryItem(sku="SKU-HGB-001", warehouse="WH-MNL-01", quantity_on_hand=150.0, unit_cost=42.5, updated_at="2026-12-07"),
            InventoryItem(sku="SKU-HGB-002", warehouse="WH-SGP-02", quantity_on_hand=80.0, unit_cost=19.75, updated_at="2026-12-07"),
        ]

    def _sample_invoice(self, inv_id: str, idem_key: Optional[str] = None, meta: Optional[Dict[str, Any]] = None) -> InvoicePayload:
        return InvoicePayload(
            invoice_id=inv_id,
            customer_id="CUST-ENTERPRISE-01",
            currency="USD",
            issue_date="2026-12-07",
            due_date="2027-01-06",
            company_code="1000",
            idempotency_key=idem_key,
            metadata=meta or {},
            lines=[
                InvoiceLine(sku="SKU-HGB-001", description="Hagibis NPU Node", quantity=2, unit_price=500.0, tax_rate=0.1),
                InvoiceLine(sku="SKU-HGB-002", description="Edge Gateway", quantity=1, unit_price=150.0, tax_rate=0.0),
            ],
        )

    def test_base_adapter_is_abstract_and_enforces_contract(self) -> None:
        with self.assertRaises(TypeError):
            BaseErpAdapter(ErpConnectorConfig(provider=ErpProvider.ODOO, base_url=self.harness.base_url))  # type: ignore[abstract]

    def test_wasm_erp_runtime_wit_and_ssrf_isolation(self) -> None:
        wasm = WasmErpConnectorRuntime()
        wit_info = wasm.validate_wit()
        self.assertTrue(wit_info.get("ok"), f"WIT validation failed: {wit_info}")
        self.assertEqual(wit_info["package_name"], "hagibis:erp-connectors@0.2.0")

        rep = wasm.execute_codec(
            provider="sap_s4hana",
            allowed_url="https://sap.corp.internal:443",
            target_url="https://sap.corp.internal:443/sap/opu/odata/sap/API_BILLING_DOCUMENT_SRV",
            payload_bytes=b'{"BillingDocument":"90001"}',
            allow_private_loopback=False,
        )
        self.assertTrue(rep["ssrf_allowed"])
        self.assertIn("input_blake3_hex", rep)

        # SSRF attempt toward cloud metadata IMDS endpoint MUST be denied
        with self.assertRaises(ErpValidationError):
            wasm.execute_codec(
                provider="sap_s4hana",
                allowed_url="http://127.0.0.1:8085",
                target_url="http://169.254.169.254:80/latest/meta-data/",
                payload_bytes=b"ssrf",
                allow_private_loopback=True,
            )

    async def test_all_five_erps_concurrent_async_arrow_wasm_and_otel(self) -> None:
        inv_items = self._sample_inventory()
        connectors: List[BaseErpAdapter] = [
            SapNetWeaverConnector(
                ErpConnectorConfig(
                    provider=ErpProvider.SAP_S4HANA,
                    base_url=self.harness.base_url,
                    protocol_mode="odata",
                    credentials={"username": "sap_user", "password": "secret"},
                    state_dir=self.base_dir / "sap",
                ),
                otel_daemon=self.otel,
            ),
            NetSuiteConnector(
                ErpConnectorConfig(
                    provider=ErpProvider.ORACLE_NETSUITE,
                    base_url=self.harness.base_url,
                    protocol_mode="suitetalk",
                    credentials={
                        "account_id": "TSTDRV_HGB",
                        "consumer_key": "ck1",
                        "consumer_secret": "cs1",
                        "token_id": "tk1",
                        "token_secret": "ts1",
                    },
                    state_dir=self.base_dir / "netsuite",
                ),
                otel_daemon=self.otel,
            ),
            Dynamics365Connector(
                ErpConnectorConfig(
                    provider=ErpProvider.MS_DYNAMICS365,
                    base_url=self.harness.base_url,
                    protocol_mode="dataverse",
                    credentials={"bearer_token": "entra-jwt-token"},
                    state_dir=self.base_dir / "dynamics",
                ),
                otel_daemon=self.otel,
            ),
            OdooConnector(
                ErpConnectorConfig(
                    provider=ErpProvider.ODOO,
                    base_url=self.harness.base_url,
                    protocol_mode="jsonrpc",
                    credentials={"db": "hgb_prod", "username": "admin", "password": "pw"},
                    state_dir=self.base_dir / "odoo",
                ),
                otel_daemon=self.otel,
            ),
            ErpNextConnector(
                ErpConnectorConfig(
                    provider=ErpProvider.ERPNEXT,
                    base_url=self.harness.base_url,
                    credentials={"api_key": "frappe_key", "api_secret": "frappe_sec"},
                    state_dir=self.base_dir / "erpnext",
                ),
                otel_daemon=self.otel,
            ),
        ]

        try:
            # Verify SAP refreshes expired CSRF token transparently on first POST
            self.harness.sap_require_refresh_once = True

            async def _run_full_lifecycle(conn: BaseErpAdapter, idx: int) -> Tuple[Any, Any, Any, Any]:
                s_inv = await conn.sync_inventory(inv_items)
                p_inv = await conn.post_invoice(
                    self._sample_invoice(f"INV-{idx}-2026", meta={"@odata.etag": 'W/"etag-v1"'})
                )
                f_gl = await conn.fetch_ledger("2026-12-01", "2026-12-07")
                val = await conn.validate_transaction(
                    f"TX-{idx}",
                    {
                        "@odata.type": "Microsoft.Dynamics.CRM.journal",
                        "currency": "USD",
                        "posting_date": "2026-12-07",
                        "lines": [
                            {"account_code": "1100", "debit": 250.0, "credit": 0.0},
                            {"account_code": "4000", "debit": 0.0, "credit": 250.0},
                        ],
                    },
                )
                return s_inv, p_inv, f_gl, val

            results = await asyncio.gather(
                *(_run_full_lifecycle(conn, idx) for idx, conn in enumerate(connectors))
            )

            for s_inv, p_inv, f_gl, val in results:
                self.assertEqual(s_inv.status, "ok")
                self.assertEqual(p_inv.status, "ok")
                self.assertEqual(f_gl.status, "ok")
                self.assertTrue(val.valid, f"Validation errors: {val.errors}")
                self.assertTrue(val.balanced_debit_credit)

                # Arrow IPC + HGBF FlatBuffers + Mojo SIMD verification
                assert s_inv.arrow_packet is not None
                self.assertEqual(s_inv.arrow_packet.num_rows, 2)
                self.assertEqual(s_inv.arrow_packet.flatbuf_hgbf_bytes[4:8], b"HGBF")
                if s_inv.arrow_packet.mojo_accelerated:
                    self.assertEqual(len(s_inv.arrow_packet.mojo_cosine_scores), 2)

                assert f_gl.arrow_packet is not None
                self.assertEqual(f_gl.arrow_packet.num_rows, 2)
                self.assertEqual(len(f_gl.ledger_entries), 2)

                # Wasmtime audit check
                assert p_inv.wasm_audit is not None
                self.assertTrue(p_inv.wasm_audit["ssrf_allowed"])

            # Verify OTel events emitted to JSONL & collector server (4 ops x 5 ERPs = 20 spans)
            jsonl_lines = [
                json.loads(line)
                for line in (self.base_dir / "erp_otel_events.jsonl").read_text(encoding="utf-8").splitlines()
                if line.strip()
            ]
            self.assertEqual(len(jsonl_lines), 20)
            self.assertTrue(all(ev["event_type"] == EVENT_ERP_INTEGRATION for ev in jsonl_lines))
            self.assertGreaterEqual(len(self.harness.otel_posts), 20)
        finally:
            for c in connectors:
                await c.aclose()

    async def test_secondary_protocol_modes_and_netsuite_tba_signature(self) -> None:
        # Test SAP RFC/BAPI, Odoo XML-RPC, NetSuite RESTlet + TBA OAuth, Dynamics F&O OType
        sap_rfc = SapNetWeaverConnector(
            ErpConnectorConfig(
                provider=ErpProvider.SAP_S4HANA,
                base_url=self.harness.base_url,
                protocol_mode="rfc",
                credentials={"username": "rfc_u", "password": "pw"},
                state_dir=self.base_dir / "sap_rfc",
            ),
            otel_daemon=self.otel,
        )
        odoo_xml = OdooConnector(
            ErpConnectorConfig(
                provider=ErpProvider.ODOO,
                base_url=self.harness.base_url,
                protocol_mode="xmlrpc",
                credentials={"db": "hgb_xml", "username": "xml_u", "password": "pw"},
                state_dir=self.base_dir / "odoo_xml",
            ),
            otel_daemon=self.otel,
        )
        ns_rl = NetSuiteConnector(
            ErpConnectorConfig(
                provider=ErpProvider.ORACLE_NETSUITE,
                base_url=self.harness.base_url,
                protocol_mode="restlet",
                credentials={
                    "account_id": "ACCT99",
                    "consumer_key": "ck",
                    "consumer_secret": "cs",
                    "token_id": "tk",
                    "token_secret": "ts",
                    "restlet_script": "555",
                    "restlet_deploy": "2",
                },
                state_dir=self.base_dir / "ns_rl",
            ),
            otel_daemon=self.otel,
        )
        dyn_otype = Dynamics365Connector(
            ErpConnectorConfig(
                provider=ErpProvider.MS_DYNAMICS365,
                base_url=self.harness.base_url,
                protocol_mode="otype",
                credentials={"bearer_token": "tok"},
                state_dir=self.base_dir / "dyn_otype",
            ),
            otel_daemon=self.otel,
        )
        try:
            # Verify NetSuite TBA header format deterministically
            hdr = ns_rl.build_tba_auth_header(
                "POST",
                "/app/site/hosting/restlet.nl?script=555&deploy=2",
                timestamp="1765000000",
                nonce="fixednonce123",
            )
            self.assertIn('realm="ACCT99"', hdr)
            self.assertIn('oauth_signature_method="HMAC-SHA256"', hdr)
            self.assertIn("oauth_signature=", hdr)

            # Verify XML-RPC XXE defense
            with self.assertRaises(ErpValidationError):
                odoo_xml._decode_xmlrpc_response(b'<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><methodResponse/>')

            r_sap = await sap_rfc.fetch_ledger("2026-12-01", "2026-12-07")
            r_odoo = await odoo_xml.post_invoice(self._sample_invoice("INV-XML-1"))
            r_ns = await ns_rl.fetch_ledger("2026-12-01", "2026-12-07")
            r_dyn = await dyn_otype.sync_inventory(self._sample_inventory())

            self.assertEqual(r_sap.status, "ok")
            self.assertEqual(len(r_sap.ledger_entries), 2)
            self.assertEqual(r_odoo.status, "ok")
            self.assertEqual(r_ns.status, "ok")
            self.assertEqual(len(r_ns.ledger_entries), 2)
            self.assertEqual(r_dyn.status, "ok")
        finally:
            for c in (sap_rfc, odoo_xml, ns_rl, dyn_otype):
                await c.aclose()

    async def test_idempotency_pid_shedding_circuit_breaker_and_hgb_storage_replay(self) -> None:
        conn = ErpNextConnector(
            ErpConnectorConfig(
                provider=ErpProvider.ERPNEXT,
                base_url=self.harness.base_url,
                credentials={"api_key": "k", "api_secret": "s"},
                state_dir=self.base_dir / "resilience_erpnext",
            ),
            otel_daemon=self.otel,
        )
        conn.resilience.pid_governor.reset()
        conn.resilience.retry_policy = RetryPolicy(max_attempts=2, base_delay_ms=5.0, max_delay_ms=20.0, sleep_enabled=False)
        conn.resilience.circuit = ErpCircuitGovernor(
            provider="erpnext",
            state_dir=self.base_dir / "resilience_erpnext",
            failure_threshold=2,
            recovery_timeout_secs=0.1,
            flapping_enabled=True,
        )

        try:
            # 1. Idempotent invoice deduplication (second call MUST NOT hit ERP HTTP server)
            inv = self._sample_invoice("INV-IDEM-777")
            key1 = compute_idempotency_key("erpnext", "post_invoice", inv.invoice_id, inv.to_dict())
            key2 = compute_idempotency_key("erpnext", "post_invoice", inv.invoice_id, inv.to_dict())
            self.assertEqual(key1, key2)

            res1 = await conn.post_invoice(inv, mem_used_pct=35.0, cpu_load_pct=20.0)
            self.assertEqual(res1.status, "ok")
            self.assertFalse(res1.idempotent_replay)
            before_erp_hits = len(self.harness.erp_requests)

            res2 = await conn.post_invoice(inv, mem_used_pct=35.0, cpu_load_pct=20.0)
            self.assertEqual(res2.status, "replayed_idempotent")
            self.assertTrue(res2.idempotent_replay)
            self.assertEqual(len(self.harness.erp_requests), before_erp_hits)

            # Negative validation check: unbalanced GL lines MUST fail cleanly without remote hit
            bad_val = await conn.validate_transaction(
                "TX-UNBALANCED",
                {
                    "currency": "USD",
                    "posting_date": "2026-12-07",
                    "lines": [{"account_code": "1100", "debit": 100.0, "credit": 0.0}],
                },
            )
            self.assertFalse(bad_val.valid)
            self.assertFalse(bad_val.balanced_debit_credit)
            self.assertEqual(len(self.harness.erp_requests), before_erp_hits)

            # 2. PID Adaptive Governor shedding under runaway memory pressure (95%) -> offline WAL queue
            inv_pid = self._sample_invoice("INV-PID-SHED-888")
            shed = await conn.post_invoice(inv_pid, mem_used_pct=96.0, cpu_load_pct=98.0)
            self.assertEqual(shed.status, "queued_offline")
            self.assertTrue(shed.queued_offline)
            self.assertGreaterEqual(conn.resilience.storage_queue.pending_count("erpnext"), 1)

            # 3. Upstream ERP outage -> circuit trips OPEN & queues offline mutation durably
            conn.resilience.pid_governor.reset()
            with self.harness.lock:
                self.harness.outage_providers.add("erpnext")

            q1 = await conn.post_invoice(self._sample_invoice("INV-OUTAGE-1"), mem_used_pct=35.0, cpu_load_pct=20.0)
            q2 = await conn.sync_inventory(self._sample_inventory(), mem_used_pct=35.0, cpu_load_pct=20.0)
            self.assertTrue(q1.queued_offline)
            self.assertTrue(q2.queued_offline)
            self.assertEqual(conn.resilience.storage_queue.pending_count("erpnext"), 3)

            # 4. Upstream recovers -> wait past recovery_timeout_secs -> replay_offline_queue drains cleanly
            with self.harness.lock:
                self.harness.outage_providers.discard("erpnext")
            await asyncio.sleep(0.15)

            replay = await conn.replay_offline_queue(max_batch=16)
            self.assertEqual(replay.failed_count, 0, replay.last_error)
            self.assertEqual(replay.replayed_count, 3)
            self.assertEqual(replay.remaining_depth, 0)
            self.assertEqual(conn.resilience.circuit.snapshot()["state"], CB_CLOSED)

            # 5. Flapping oscillation (A -> B -> A -> B) -> PERM_TRIPPED_CRYPTOLOCKED until operator_unlock
            cb = ErpCircuitGovernor(
                provider="sap_flapping",
                state_dir=self.base_dir / "resilience_flap",
                failure_threshold=2,
                flapping_enabled=True,
            )
            cb.record_failure(RuntimeError("error_alpha"))
            cb.record_failure(RuntimeError("error_beta"))
            cb.record_failure(RuntimeError("error_alpha"))
            state_final = cb.record_failure(RuntimeError("error_beta"))
            self.assertEqual(state_final, CB_PERM_CRYPTOLOCKED)
            allowed, _ = cb.allow_request()
            self.assertFalse(allowed)
            self.assertEqual(cb.operator_unlock(operator_id="sre-lead"), CB_CLOSED)

            # 6. HTTP 429 rate-limit recovery & PID governor feedback + HTTP 401 non-retryable auth failure
            conn.resilience.pid_governor.reset()
            with self.harness.lock:
                self.harness.rate_limit_once_providers.add("erpnext")
            rl_res = await conn.post_invoice(
                self._sample_invoice("INV-RL-429"),
                mem_used_pct=35.0,
                cpu_load_pct=20.0,
            )
            self.assertEqual(rl_res.status, "ok")

            # Verify PID governor adapts smoothly to simulated 429 burst spikes
            for _ in range(4):
                conn.resilience.pid_governor.record_outcome(ok=False, rate_limited=True)
            pid_spike = conn.resilience.pid_governor.evaluate("erpnext", mem_used_pct=45.0, cpu_load_pct=40.0)
            self.assertFalse(pid_spike.allow_execution)
            self.assertEqual(pid_spike.circuit_state, CB_OPEN)

            # Non-retryable 401 must fail in 1 attempt without queueing as transient outage
            bad_auth_conn = ErpNextConnector(
                ErpConnectorConfig(
                    provider=ErpProvider.ERPNEXT,
                    base_url=self.harness.base_url,
                    credentials={},  # Missing token -> HTTP 401
                    state_dir=self.base_dir / "resilience_auth_fail",
                ),
                otel_daemon=self.otel,
            )
            try:
                auth_res = await bad_auth_conn.post_invoice(
                    self._sample_invoice("INV-AUTH-401"),
                    mem_used_pct=35.0,
                    cpu_load_pct=20.0,
                )
                self.assertEqual(auth_res.status, "failed")
                self.assertFalse(auth_res.queued_offline)
                self.assertEqual(bad_auth_conn.resilience.storage_queue.pending_count("erpnext"), 0)
            finally:
                await bad_auth_conn.aclose()
        finally:
            await conn.aclose()

    async def test_bidirectional_sync_and_conflict_resolution_across_all_erps(self) -> None:
        # 1. Pure conflict-resolution matrix verification (LWW, DELTA_MERGE, FAIL_ON_CONFLICT, LOCAL/REMOTE)
        baseline = InventoryItem("SKU-01", "WH-01", quantity_on_hand=10.0, unit_cost=5.0, updated_at="2026-12-08T07:00:00Z")
        local_newer = InventoryItem("SKU-01", "WH-01", quantity_on_hand=15.0, unit_cost=5.2, updated_at="2026-12-08T09:00:00Z")
        remote_older = InventoryItem("SKU-01", "WH-01", quantity_on_hand=13.0, unit_cost=5.1, updated_at="2026-12-08T08:00:00Z")

        w1, it1, _ = resolve_erp_conflict(local_newer, remote_older, policy=ErpConflictPolicy.LAST_WRITE_WINS)
        self.assertEqual(w1, "local")
        self.assertAlmostEqual(it1.quantity_on_hand, 15.0)

        w2, it2, _ = resolve_erp_conflict(
            local_newer,
            remote_older,
            policy=ErpConflictPolicy.DELTA_MERGE,
            baseline=baseline,
        )
        self.assertEqual(w2, "merged")
        self.assertAlmostEqual(it2.quantity_on_hand, 18.0)  # 10 + (15-10) + (13-10)

        # 2. Live pull across all 5 ERP connectors + bidirectional reconciliation + outage offline fallback
        sap = SapNetWeaverConnector(
            ErpConnectorConfig(
                provider=ErpProvider.SAP_S4HANA,
                base_url=self.harness.base_url,
                protocol_mode="odata",
                credentials={"username": "u", "password": "p"},
                state_dir=self.base_dir / "bidir_sap",
            ),
            otel_daemon=self.otel,
        )
        odoo = OdooConnector(
            ErpConnectorConfig(
                provider=ErpProvider.ODOO,
                base_url=self.harness.base_url,
                protocol_mode="jsonrpc",
                credentials={"db": "hgb", "username": "u", "password": "p"},
                state_dir=self.base_dir / "bidir_odoo",
            ),
            otel_daemon=self.otel,
        )
        ns = NetSuiteConnector(
            ErpConnectorConfig(
                provider=ErpProvider.ORACLE_NETSUITE,
                base_url=self.harness.base_url,
                protocol_mode="suitetalk",
                credentials={
                    "account_id": "ACCT1",
                    "consumer_key": "ck",
                    "consumer_secret": "cs",
                    "token_id": "tk",
                    "token_secret": "ts",
                },
                state_dir=self.base_dir / "bidir_ns",
            ),
            otel_daemon=self.otel,
        )
        dyn = Dynamics365Connector(
            ErpConnectorConfig(
                provider=ErpProvider.MS_DYNAMICS365,
                base_url=self.harness.base_url,
                protocol_mode="dataverse",
                credentials={"bearer_token": "tok"},
                state_dir=self.base_dir / "bidir_dyn",
            ),
            otel_daemon=self.otel,
        )
        erpnext = ErpNextConnector(
            ErpConnectorConfig(
                provider=ErpProvider.ERPNEXT,
                base_url=self.harness.base_url,
                credentials={"api_key": "k", "api_secret": "s"},
                state_dir=self.base_dir / "bidir_erpnext",
            ),
            otel_daemon=self.otel,
        )

        try:
            self.assertEqual((await odoo.pull_inventory_records())[0].sku, "SKU-ODOO-1")
            self.assertEqual((await ns.pull_inventory_records())[0].sku, "SKU-NS-1")
            self.assertEqual((await dyn.pull_inventory_records())[0].sku, "SKU-DYN-1")

            # SAP bidirectional LWW (local SKU-SHARED newer than remote 08:00Z + local-only SKU-LOCAL-NEW + remote SKU-REMOTE-ONLY)
            sap_local = [
                InventoryItem("SKU-SHARED", "WH-01", 99.0, 12.5, updated_at="2026-12-08T10:00:00Z"),
                InventoryItem("SKU-LOCAL-NEW", "WH-01", 5.0, 8.0, updated_at="2026-12-08T10:05:00Z"),
            ]
            rep_sap: BidirectionalSyncReport = await sap.sync_bidirectional_inventory(
                sap_local,
                warehouse="WH-01",
                conflict_policy=ErpConflictPolicy.LAST_WRITE_WINS,
            )
            self.assertEqual(rep_sap.status, "ok")
            self.assertEqual(rep_sap.conflict_count, 1)
            self.assertEqual(rep_sap.resolutions[0].winner, "local")
            self.assertEqual(rep_sap.pushed_count, 2)  # SKU-SHARED (winner) + SKU-LOCAL-NEW
            self.assertEqual(rep_sap.pulled_count, 1)  # SKU-REMOTE-ONLY
            self.assertIsNotNone(rep_sap.arrow_packet)

            # ERPNext bidirectional DELTA_MERGE + FAIL_ON_CONFLICT error check + outage queueing
            en_local = [
                InventoryItem("SKU-SHARED", "WH-01", 16.0, 5.0, updated_at="2026-12-08 09:00:00"),
                InventoryItem("SKU-LOCAL-2", "WH-01", 4.0, 2.0, updated_at="2026-12-08 09:00:00"),
            ]
            en_base = [
                InventoryItem("SKU-SHARED", "WH-01", 10.0, 5.0, updated_at="2026-12-08 07:00:00"),
            ]
            rep_merge = await erpnext.sync_bidirectional_inventory(
                en_local,
                conflict_policy=ErpConflictPolicy.DELTA_MERGE,
                baseline_items=en_base,
            )
            self.assertEqual(rep_merge.conflict_count, 1)
            self.assertEqual(rep_merge.resolutions[0].winner, "merged")
            # baseline=10, local=16 (+6), remote=13 (+3) -> 19.0
            self.assertAlmostEqual(rep_merge.resolutions[0].resolved_item.quantity_on_hand, 19.0)

            with self.assertRaises(ErpConflictError):
                await erpnext.sync_bidirectional_inventory(
                    en_local,
                    conflict_policy=ErpConflictPolicy.FAIL_ON_CONFLICT,
                    raise_on_conflict=True,
                )

            # Outage during bidirectional sync -> safely queues local mutations into offline WAL
            erpnext.resilience.retry_policy = RetryPolicy(max_attempts=1, sleep_enabled=False)
            with self.harness.lock:
                self.harness.outage_providers.add("erpnext")
            rep_offline = await erpnext.sync_bidirectional_inventory(en_local)
            self.assertEqual(rep_offline.status, "queued_offline")
            self.assertTrue(rep_offline.queued_offline)
            with self.harness.lock:
                self.harness.outage_providers.discard("erpnext")
        finally:
            await asyncio.gather(
                sap.aclose(),
                odoo.aclose(),
                ns.aclose(),
                dyn.aclose(),
                erpnext.aclose(),
            )

    async def test_sovereign_planetary_agency_recursive_simulate_test_execute_and_merkle_proof(self) -> None:
        bus = UnifiedEnterpriseEventBus(otel_daemon=self.otel)
        graph = PlanetaryOntologyGraph(db_path=self.base_dir / "sovereign_ontology.db")
        graph.ingest_erp_inventory(
            ErpProvider.ODOO,
            [
                InventoryItem(
                    sku="NPU-BLADE-V3",
                    warehouse="WH-ZURICH-1",
                    quantity_on_hand=40.0,
                    unit_cost=1500.0,
                    currency="USD",
                )
            ],
        )

        odoo = OdooConnector(
            ErpConnectorConfig(
                provider=ErpProvider.ODOO,
                base_url=self.harness.base_url,
                protocol_mode="jsonrpc",
                credentials={"db": "hgb_sovereign", "username": "asi", "password": "pw"},
                state_dir=self.base_dir / "sov_odoo",
            ),
            otel_daemon=self.otel,
        )
        sap = SapNetWeaverConnector(
            ErpConnectorConfig(
                provider=ErpProvider.SAP_S4HANA,
                base_url=self.harness.base_url,
                protocol_mode="odata",
                credentials={"username": "sap_asi", "password": "pw"},
                state_dir=self.base_dir / "sov_sap",
            ),
            otel_daemon=self.otel,
        )
        netsuite = NetSuiteConnector(
            ErpConnectorConfig(
                provider=ErpProvider.ORACLE_NETSUITE,
                base_url=self.harness.base_url,
                protocol_mode="suitetalk",
                credentials={
                    "account_id": "TSTDRV_SOV",
                    "consumer_key": "ck_sov",
                    "consumer_secret": "cs_sov",
                    "token_id": "tk_sov",
                    "token_secret": "ts_sov",
                },
                state_dir=self.base_dir / "sov_netsuite",
            ),
            otel_daemon=self.otel,
        )
        apex = OracleApexOrdsClient(
            OrdsClientConfig(
                base_url=f"{self.harness.base_url}/ords/hagibis",
                spool_db_path=self.base_dir / "sov_apex_dlq.db",
            ),
            event_bus=bus,
        )
        office = Office365SyncService(
            OfficeSyncConfig(
                runtime_dir=self.base_dir / "sov_office",
                graph_config=OfficeGraphConfig(),
            ),
            otel_daemon=self.otel,
            event_bus=bus,
        )

        root_authority = RecursiveAuthorizationAuthority(
            "spiffe://hagibis.mesh/ns/sovereign/sa/root-council"
        )
        asi_planner = RecursiveAuthorizationAuthority(
            "spiffe://hagibis.mesh/ns/sovereign/sa/superintelligence-v3"
        )
        engine = SovereignPlanetaryAgencyEngine(
            ontology_graph=graph,
            event_bus=bus,
            odoo_connector=odoo,
            sap_connector=sap,
            netsuite_connector=netsuite,
            apex_client=apex,
            office365_service=office,
            trusted_root_public_key_hex=root_authority.public_key_hex,
        )

        try:
            root_grant = root_authority.issue_root_grant(
                delegate_spiffe_id=asi_planner.spiffe_id,
                delegate_public_key_hex=asi_planner.public_key_hex,
                allowed_actions=("simulate", "test", "execute"),
                allowed_environments=("odoo", "sap_s4hana", "oracle_netsuite", "oracle_apex", "office365"),
                max_financial_amount=250_000.0,
                max_recursion_depth=2,
            )
            exec_grant = asi_planner.delegate_child_grant(
                root_grant,
                delegate_spiffe_id=engine.agency_authority.spiffe_id,
                delegate_public_key_hex=engine.agency_authority.public_key_hex,
                max_financial_amount=50_000.0,
            )
            auth_chain = RecursiveAuthorizationChain(grants=(root_grant, exec_grant))

            workflow = StrategicEnterpriseWorkflow(
                workflow_id="wf-sovereign-2026-01",
                title="Autonomous NPU Blade Allocation & Settlement",
                sku="NPU-BLADE-V3",
                warehouse="WH-ZURICH-1",
                quantity=6.0,
                unit_price=2500.0,
                currency="USD",
                customer_id="CUST-CERN-AI",
                company_code="1000",
                invoice_id="INV-SOV-2026-001",
                ledger_entries=[
                    LedgerEntry(
                        entry_id="sov-le-1",
                        account_code="1200",
                        debit=15000.0,
                        credit=0.0,
                        currency="USD",
                        posting_date="2026-12-16",
                        reference="INV-SOV-2026-001",
                    ),
                    LedgerEntry(
                        entry_id="sov-le-2",
                        account_code="4000",
                        debit=0.0,
                        credit=15000.0,
                        currency="USD",
                        posting_date="2026-12-16",
                        reference="INV-SOV-2026-001",
                    ),
                ],
                office_document_id="doc-sovereign-capex-001",
                office_memo_title="Sovereign Allocation Board Record INV-SOV-2026-001",
                office_memo_content="Verified autonomous allocation across Odoo, SAP, NetSuite, Oracle APEX, and Microsoft 365.",
                target_environments=("odoo", "sap_s4hana", "oracle_netsuite", "oracle_apex", "office365"),
            )

            reqs_before = len(self.harness.requests)
            sim_report = engine.simulate_strategic_workflow(workflow, auth_chain)
            self.assertTrue(sim_report.passed, sim_report.reason)
            self.assertTrue(sim_report.balanced_ledger)
            self.assertAlmostEqual(sim_report.projected_remaining_stock, 34.0)
            self.assertEqual(len(self.harness.requests), reqs_before)

            # Confirm live ontology stock was untouched during counterfactual simulation
            live_sku_before = graph.get_node("erp:sku:NPU-BLADE-V3:WH-ZURICH-1")
            self.assertAlmostEqual(live_sku_before.attributes["quantity_on_hand"], 40.0)

            test_report = engine.test_strategic_workflow(workflow, auth_chain)
            self.assertTrue(test_report.passed, str(test_report.diagnostics))
            self.assertTrue(test_report.unbalanced_perturbation_rejected)
            self.assertTrue(test_report.stock_underflow_rejected)
            self.assertTrue(test_report.ssrf_guard_verified)
            self.assertTrue(test_report.idempotency_determinism_verified)

            attestation = await engine.execute_strategic_workflow(workflow, auth_chain)
            self.assertTrue(attestation.approved, attestation.reason)
            self.assertEqual(attestation.authorization_chain_depth, 2)
            self.assertEqual(
                set(attestation.environment_receipts.keys()),
                {"odoo", "sap_s4hana", "oracle_netsuite", "oracle_apex", "office365"},
            )
            self.assertTrue(attestation.verify_cryptographic_proof())

            # Verify live ontology stock decremented and holographic cognitive trace archived
            live_sku_after = graph.get_node("erp:sku:NPU-BLADE-V3:WH-ZURICH-1")
            self.assertAlmostEqual(live_sku_after.attributes["quantity_on_hand"], 34.0)
            decompressed_trace = graph.decompress_holographic_memory(attestation.holographic_memory_id)
            self.assertIsNotNone(decompressed_trace)
            self.assertEqual(decompressed_trace["output"]["invoice_id"], "INV-SOV-2026-001")
        finally:
            await asyncio.gather(odoo.aclose(), sap.aclose(), netsuite.aclose())
            apex.close()
            office.close()


if __name__ == "__main__":
    unittest.main()
