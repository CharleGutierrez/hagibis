#!/usr/bin/env python3
"""Asynchronous SAP S/4HANA & NetWeaver Connector (OData v2/v4 + RFC/BAPI).

Handles SAP S/4HANA Gateway CSRF token acquisition (`x-csrf-token: Fetch` + cookie
persistence) with automatic 403 stale-token refresh, as well as NetWeaver RFC/BAPI
over-HTTP calls (`BAPI_GOODSMVT_CREATE`, `BAPI_ACC_DOCUMENT_POST`,
`BAPI_GL_ACC_GETPERIODBALANCES`, `BAPI_ACC_DOCUMENT_CHECK`).
"""

from __future__ import annotations

import base64
import json
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import quote

from integrations.erp_suite.base_adapter import (
    BaseErpAdapter,
    ErpAuthError,
    ErpProtocol,
    ErpProvider,
    ErpValidationError,
    InventoryItem,
    InvoicePayload,
    LedgerEntry,
    SyncResult,
    TransactionValidationResult,
)


class SapNetWeaverConnector(BaseErpAdapter):
    """SAP S/4HANA OData & NetWeaver RFC/BAPI connector."""

    provider = ErpProvider.SAP_S4HANA
    protocol = ErpProtocol.SAP_ODATA_RFC

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._csrf_token: Optional[str] = None
        self.mode: str = str(self.config.protocol_mode or "odata").lower()
        if self.mode not in ("odata", "rfc"):
            raise ErpValidationError(
                f"Unsupported SAP protocol_mode '{self.mode}' (expected 'odata' or 'rfc')",
                provider=self.provider.value,
            )

    def _base_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        creds = self.config.credentials
        hdrs: Dict[str, str] = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "sap-client": str(creds.get("sap_client", "100")),
        }
        bearer = creds.get("bearer_token")
        user = creds.get("username")
        pw = creds.get("password")
        if bearer:
            hdrs["Authorization"] = f"Bearer {bearer}"
        elif user and pw is not None:
            tok = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
            hdrs["Authorization"] = f"Basic {tok}"
        if extra:
            hdrs.update(extra)
        return hdrs

    async def _ensure_csrf_token(self, service_path: str, traceparent: Optional[str] = None) -> str:
        if self._csrf_token:
            return self._csrf_token
        hdrs = self._base_headers({"x-csrf-token": "Fetch"})
        if traceparent:
            hdrs["traceparent"] = traceparent
        _, resp_hdrs, _ = await self.http.request_json(
            "GET",
            service_path,
            provider=self.provider.value,
            operation="fetch_csrf_token",
            traceparent=traceparent,
            headers=hdrs,
        )
        token = resp_hdrs.get("x-csrf-token") or "sap-csrf-fallback"
        self._csrf_token = token
        return token

    async def _odata_write(
        self,
        service_root: str,
        entity_path: str,
        payload: Dict[str, Any],
        operation: str,
        traceparent: str,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> Dict[str, Any]:
        for attempt in range(2):
            token = await self._ensure_csrf_token(service_root, traceparent=traceparent)
            hdrs = self._base_headers({"x-csrf-token": token, **(extra_headers or {})})
            try:
                _, _, resp = await self.http.request_json(
                    "POST",
                    entity_path,
                    provider=self.provider.value,
                    operation=operation,
                    traceparent=traceparent,
                    headers=hdrs,
                    json_body=payload,
                )
                return resp
            except ErpAuthError:
                self._csrf_token = None
                if attempt == 0:
                    continue
                raise
        raise ErpAuthError("SAP CSRF token negotiation exhausted", provider=self.provider.value, operation=operation)

    async def _call_rfc(
        self,
        bapi_name: str,
        parameters: Dict[str, Any],
        operation: str,
        traceparent: str,
    ) -> Dict[str, Any]:
        _, _, resp = await self.http.request_json(
            "POST",
            f"/sap/bc/soap/rfc/{bapi_name}",
            provider=self.provider.value,
            operation=operation,
            traceparent=traceparent,
            headers=self._base_headers({"X-SAP-RFC-BAPI": bapi_name}),
            json_body={"bapi": bapi_name, "import": parameters},
        )
        return resp

    async def sync_inventory(
        self,
        items: Sequence[InventoryItem],
        *,
        idempotency_key: Optional[str] = None,
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
    ) -> SyncResult:
        arrow_pkt = self._encode_arrow_inventory(items)
        payload = {
            "company_code": self.config.company_code,
            "mode": self.mode,
            "items": [it.to_dict() for it in items],
        }

        async def _call(tp: str) -> Dict[str, Any]:
            if self.mode == "rfc":
                return await self._call_rfc(
                    "BAPI_GOODSMVT_CREATE",
                    {
                        "GOODSMVT_HEADER": {"PSTNG_DATE": items[0].updated_at if items else ""},
                        "GOODSMVT_ITEM": [
                            {
                                "MATERIAL": it.sku,
                                "PLANT": self.config.company_code,
                                "STGE_LOC": it.warehouse,
                                "ENTRY_QNT": it.quantity_on_hand,
                                "ENTRY_UOM": it.uom,
                            }
                            for it in items
                        ],
                    },
                    "sync_inventory",
                    tp,
                )
            return await self._odata_write(
                "/sap/opu/odata/sap/API_MATERIAL_DOCUMENT_SRV",
                "/sap/opu/odata/sap/API_MATERIAL_DOCUMENT_SRV/A_MaterialDocumentHeader",
                {
                    "GoodsMovementCode": "04",
                    "to_MaterialDocumentItem": {
                        "results": [
                            {
                                "Material": it.sku,
                                "Plant": self.config.company_code,
                                "StorageLocation": it.warehouse,
                                "QuantityInEntryUnit": str(it.quantity_on_hand),
                                "EntryUnit": it.uom,
                            }
                            for it in items
                        ]
                    },
                },
                "sync_inventory",
                tp,
            )

        return await self._execute_guarded(
            "sync_inventory",
            f"sap-matdoc-{len(items)}",
            payload,
            _call,
            explicit_idempotency_key=idempotency_key,
            arrow_packet=arrow_pkt,
            mem_used_pct=mem_used_pct,
            cpu_load_pct=cpu_load_pct,
        )

    async def post_invoice(
        self,
        invoice: InvoicePayload,
        *,
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
    ) -> SyncResult:
        canonical = invoice.to_dict()

        async def _call(tp: str) -> Dict[str, Any]:
            if self.mode == "rfc":
                return await self._call_rfc(
                    "BAPI_ACC_DOCUMENT_POST",
                    {
                        "DOCUMENTHEADER": {
                            "COMP_CODE": invoice.company_code or self.config.company_code,
                            "DOC_DATE": invoice.issue_date,
                            "REF_DOC_NO": invoice.invoice_id,
                        },
                        "CURRENCYAMOUNT": [
                            {"CURRENCY": invoice.currency, "AMT_DOCCUR": invoice.total_amount}
                        ],
                    },
                    "post_invoice",
                    tp,
                )
            return await self._odata_write(
                "/sap/opu/odata/sap/API_BILLING_DOCUMENT_SRV",
                "/sap/opu/odata/sap/API_BILLING_DOCUMENT_SRV/A_BillingDocument",
                {
                    "BillingDocument": invoice.invoice_id,
                    "PayerParty": invoice.customer_id,
                    "CompanyCode": invoice.company_code or self.config.company_code,
                    "TransactionCurrency": invoice.currency,
                    "BillingDocumentDate": invoice.issue_date,
                    "to_Item": {
                        "results": [
                            {
                                "Material": ln.sku,
                                "BillingQuantity": str(ln.quantity),
                                "NetAmount": str(ln.line_total),
                            }
                            for ln in invoice.lines
                        ]
                    },
                },
                "post_invoice",
                tp,
                extra_headers={"SAP-Idempotency-Key": invoice.idempotency_key or invoice.invoice_id},
            )

        return await self._execute_guarded(
            "post_invoice",
            invoice.invoice_id,
            canonical,
            _call,
            explicit_idempotency_key=invoice.idempotency_key,
            mem_used_pct=mem_used_pct,
            cpu_load_pct=cpu_load_pct,
        )

    async def fetch_ledger(
        self,
        start_date: str,
        end_date: str,
        account_code: Optional[str] = None,
        *,
        limit: int = 500,
    ) -> SyncResult:
        async def _call(tp: str) -> Dict[str, Any]:
            if self.mode == "rfc":
                return await self._call_rfc(
                    "BAPI_GL_ACC_GETPERIODBALANCES",
                    {
                        "COMPANYCODE": self.config.company_code,
                        "GLACCT": account_code or "*",
                        "START_DATE": start_date,
                        "END_DATE": end_date,
                        "MAX_ROWS": limit,
                    },
                    "fetch_ledger",
                    tp,
                )
            flt = f"PostingDate ge datetime'{start_date}T00:00:00' and PostingDate le datetime'{end_date}T23:59:59'"
            if account_code:
                flt += f" and GLAccount eq '{account_code}'"
            path = (
                "/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/A_JournalEntryItemBasic"
                f"?$filter={quote(flt)}&$top={int(limit)}&$format=json"
            )
            _, _, resp = await self.http.request_json(
                "GET",
                path,
                provider=self.provider.value,
                operation="fetch_ledger",
                traceparent=tp,
                headers=self._base_headers(),
            )
            return resp

        def _extract(resp: Dict[str, Any]) -> List[LedgerEntry]:
            rows = (
                resp.get("d", {}).get("results")
                if isinstance(resp.get("d"), dict)
                else resp.get("value") or resp.get("LINE_ITEMS") or []
            )
            entries: List[LedgerEntry] = []
            for r in rows:
                amt = float(r.get("AmountInCompanyCodeCurrency", 0.0))
                debit = float(r.get("debit", amt if amt > 0 else 0.0))
                credit = float(r.get("credit", abs(amt) if amt < 0 else 0.0))
                entries.append(
                    LedgerEntry(
                        entry_id=str(r.get("AccountingDocument", r.get("entry_id", ""))),
                        account_code=str(r.get("GLAccount", r.get("GLACCT", ""))),
                        debit=debit,
                        credit=credit,
                        currency=str(r.get("CompanyCodeCurrency", r.get("CURRENCY", "USD"))),
                        posting_date=str(r.get("PostingDate", start_date)),
                        cost_center=str(r.get("CostCenter", "")),
                        reference=str(r.get("DocumentReferenceID", "")),
                    )
                )
            return entries

        return await self._execute_guarded(
            "fetch_ledger",
            f"sap-gl-{start_date}-{end_date}",
            {"start_date": start_date, "end_date": end_date, "account_code": account_code, "limit": limit},
            _call,
            idempotent_write=False,
            queue_on_failure=False,
            ledger_extractor=_extract,
        )

    async def validate_transaction(
        self,
        transaction_id: str,
        payload: Dict[str, Any],
    ) -> TransactionValidationResult:
        extra_errors = (
            ["Missing SAP CompanyCode (BUKRS)"]
            if not payload.get("company_code", self.config.company_code)
            else []
        )

        async def _call(traceparent: str) -> Dict[str, Any]:
            if self.mode == "rfc":
                return await self._call_rfc(
                    "BAPI_ACC_DOCUMENT_CHECK",
                    {"TRANSACTION_ID": transaction_id, "PAYLOAD": payload},
                    "validate_transaction",
                    traceparent,
                )
            return await self._odata_write(
                "/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV",
                "/sap/opu/odata/sap/API_JOURNALENTRYITEMBASIC_SRV/A_JournalEntryValidate",
                {"TransactionId": transaction_id, **payload},
                "validate_transaction",
                traceparent,
            )

        return await self._validate_with_balance_and_remote(
            transaction_id,
            payload,
            _call,
            account_keys=("GLAccount", "account_code"),
            extra_errors=extra_errors,
        )

    async def pull_inventory_records(
        self,
        warehouse: Optional[str] = None,
        *,
        limit: int = 500,
    ) -> List[InventoryItem]:
        async def _call(tp: str) -> Dict[str, Any]:
            if self.mode == "rfc":
                return await self._call_rfc(
                    "BAPI_MATERIAL_STOCK_REQ_LIST",
                    {"PLANT": warehouse or "", "MAX_ROWS": int(limit)},
                    "pull_inventory_records",
                    tp,
                )
            path = f"/sap/opu/odata/sap/API_MATERIAL_STOCK_SRV/A_MatlStkInAcctMod?$top={int(limit)}&$format=json"
            if warehouse:
                flt = f"StorageLocation eq '{warehouse}'"
                path += f"&$filter={quote(flt)}"
            _, _, resp = await self.http.request_json(
                "GET",
                path,
                provider=self.provider.value,
                operation="pull_inventory_records",
                traceparent=tp,
                headers=self._base_headers(),
            )
            return resp

        return await self._execute_pull_inventory(
            f"sap-inv-pull:{warehouse or 'ALL'}",
            _call,
            lambda r: InventoryItem(
                sku=str(r.get("Material", r.get("sku", ""))),
                warehouse=str(r.get("StorageLocation", r.get("Plant", r.get("warehouse", warehouse or "WH-01")))),
                quantity_on_hand=float(r.get("MatlWrhsStkQtyInMatlBaseUnit", r.get("quantity_on_hand", 0.0))),
                unit_cost=float(r.get("StandardPrice", r.get("unit_cost", 0.0))),
                currency=str(r.get("Currency", r.get("currency", "USD"))),
                uom=str(r.get("MaterialBaseUnit", r.get("uom", "EA"))),
                updated_at=str(r.get("LastChangeDateTime", r.get("updated_at", ""))),
                metadata={"sap_plant": r.get("Plant", "")},
            ),
        )
