#!/usr/bin/env python3
"""Asynchronous ERPNext / Frappe REST API Connector.

Integrates with ERPNext DocTypes (`/api/resource/Item`, `/api/resource/Stock Reconciliation`,
`/api/resource/Sales Invoice`, `/api/resource/GL Entry`) and Frappe RPC methods
(`/api/method/...`) using token authentication (`token <api_key>:<api_secret>`).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import quote

from integrations.erp_suite.base_adapter import (
    BaseErpAdapter,
    ErpProtocol,
    ErpProvider,
    InventoryItem,
    InvoicePayload,
    LedgerEntry,
    SyncResult,
    TransactionValidationResult,
)


class ErpNextConnector(BaseErpAdapter):
    """Frappe REST API connector for ERPNext open-source ERP."""

    provider = ErpProvider.ERPNEXT
    protocol = ErpProtocol.ERPNEXT_FRAPPE_REST

    def _auth_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        creds = self.config.credentials
        hdrs: Dict[str, str] = {"Accept": "application/json", "Content-Type": "application/json"}
        api_key = creds.get("api_key")
        api_secret = creds.get("api_secret")
        bearer = creds.get("bearer_token")
        if api_key and api_secret:
            hdrs["Authorization"] = f"token {api_key}:{api_secret}"
        elif bearer:
            hdrs["Authorization"] = f"Bearer {bearer}"
        if extra:
            hdrs.update(extra)
        return hdrs

    async def sync_inventory(
        self,
        items: Sequence[InventoryItem],
        *,
        idempotency_key: Optional[str] = None,
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
    ) -> SyncResult:
        arrow_pkt = self._encode_arrow_inventory(items)
        wire_payload = {
            "doctype": "Stock Reconciliation",
            "company": self.config.company_code,
            "purpose": "Stock Reconciliation",
            "items": [
                {
                    "item_code": it.sku,
                    "warehouse": it.warehouse,
                    "qty": it.quantity_on_hand,
                    "valuation_rate": it.unit_cost,
                    "stock_uom": it.uom,
                }
                for it in items
            ],
        }
        canonical = {"company": self.config.company_code, "items": [it.to_dict() for it in items]}

        async def _call(tp: str) -> Dict[str, Any]:
            _, _, resp = await self.http.request_json(
                "POST",
                f"/api/resource/{quote('Stock Reconciliation')}",
                provider=self.provider.value,
                operation="sync_inventory",
                traceparent=tp,
                headers=self._auth_headers(),
                json_body=wire_payload,
            )
            return resp

        return await self._execute_guarded(
            "sync_inventory",
            f"erpnext-stock-{len(items)}",
            canonical,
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
        payload = {
            "doctype": "Sales Invoice",
            "name": invoice.invoice_id,
            "customer": invoice.customer_id,
            "posting_date": invoice.issue_date,
            "due_date": invoice.due_date or invoice.issue_date,
            "currency": invoice.currency,
            "company": invoice.company_code or self.config.company_code,
            "docstatus": 1,
            "items": [
                {
                    "item_code": ln.sku,
                    "description": ln.description,
                    "qty": ln.quantity,
                    "rate": ln.unit_price,
                    "income_account": ln.account_code,
                }
                for ln in invoice.lines
            ],
        }
        canonical = invoice.to_dict()

        async def _call(tp: str) -> Dict[str, Any]:
            _, _, resp = await self.http.request_json(
                "POST",
                f"/api/resource/{quote('Sales Invoice')}",
                provider=self.provider.value,
                operation="post_invoice",
                traceparent=tp,
                headers=self._auth_headers(
                    {"X-Idempotency-Key": invoice.idempotency_key or invoice.invoice_id}
                ),
                json_body=payload,
            )
            return resp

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
        filters: List[Any] = [
            ["GL Entry", "posting_date", ">=", start_date],
            ["GL Entry", "posting_date", "<=", end_date],
        ]
        if account_code:
            filters.append(["GL Entry", "account", "=", account_code])
        fields_param = quote(
            json.dumps(["name", "account", "debit", "credit", "account_currency", "posting_date", "cost_center", "voucher_no"])
        )
        filters_param = quote(json.dumps(filters))
        query_path = (
            f"/api/resource/{quote('GL Entry')}?fields={fields_param}"
            f"&filters={filters_param}&limit_page_length={int(limit)}"
        )

        async def _call(tp: str) -> Dict[str, Any]:
            _, _, resp = await self.http.request_json(
                "GET",
                query_path,
                provider=self.provider.value,
                operation="fetch_ledger",
                traceparent=tp,
                headers=self._auth_headers(),
            )
            return resp

        def _extract(resp: Dict[str, Any]) -> List[LedgerEntry]:
            rows = resp.get("data") or []
            return [
                LedgerEntry(
                    entry_id=str(r.get("name", "")),
                    account_code=str(r.get("account", "")),
                    debit=float(r.get("debit", 0.0)),
                    credit=float(r.get("credit", 0.0)),
                    currency=str(r.get("account_currency", "USD")),
                    posting_date=str(r.get("posting_date", start_date)),
                    cost_center=str(r.get("cost_center", "")),
                    reference=str(r.get("voucher_no", "")),
                )
                for r in rows
            ]

        return await self._execute_guarded(
            "fetch_ledger",
            f"erpnext-gl-{start_date}-{end_date}",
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
        async def _call(traceparent: str) -> Dict[str, Any]:
            _, _, resp = await self.http.request_json(
                "POST",
                "/api/method/erpnext.accounts.utils.validate_journal_entry",
                provider=self.provider.value,
                operation="validate_transaction",
                traceparent=traceparent,
                headers=self._auth_headers(),
                json_body={"transaction_id": transaction_id, "payload": payload},
            )
            return resp

        return await self._validate_with_balance_and_remote(
            transaction_id,
            payload,
            _call,
            account_keys=("account", "account_code"),
        )

    async def pull_inventory_records(
        self,
        warehouse: Optional[str] = None,
        *,
        limit: int = 500,
    ) -> List[InventoryItem]:
        async def _call(tp: str) -> Dict[str, Any]:
            fields_param = quote(
                json.dumps(["item_code", "warehouse", "actual_qty", "valuation_rate", "stock_uom", "modified"])
            )
            path = f"/api/resource/Bin?fields={fields_param}&limit_page_length={int(limit)}"
            if warehouse:
                filters_param = quote(json.dumps([["Bin", "warehouse", "=", warehouse]]))
                path += f"&filters={filters_param}"
            _, _, resp = await self.http.request_json(
                "GET",
                path,
                provider=self.provider.value,
                operation="pull_inventory_records",
                traceparent=tp,
                headers=self._auth_headers(),
            )
            return resp

        return await self._execute_pull_inventory(
            f"erpnext-inv-pull:{warehouse or 'ALL'}",
            _call,
            lambda r: InventoryItem(
                sku=str(r.get("item_code", r.get("sku", ""))),
                warehouse=str(r.get("warehouse", warehouse or "Stores - HGB")),
                quantity_on_hand=float(r.get("actual_qty", r.get("quantity_on_hand", 0.0))),
                unit_cost=float(r.get("valuation_rate", r.get("unit_cost", 0.0))),
                currency=str(r.get("currency", "USD")),
                uom=str(r.get("stock_uom", r.get("uom", "EA"))),
                updated_at=str(r.get("modified", r.get("updated_at", ""))),
                metadata={"frappe_doctype": "Bin"},
            ),
        )
