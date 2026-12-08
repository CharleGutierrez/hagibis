#!/usr/bin/env python3
"""Asynchronous Microsoft Dynamics 365 Dataverse / OData OType Connector.

Implements Dataverse Web API v9.2 (`/api/data/v9.2/...`) and Dynamics 365 F&O
typed OData v4 entities (`/data/...`) with strict `OData-MaxVersion: 4.0`,
`OData-Version: 4.0`, `@odata.type` / `@odata.etag` optimistic concurrency, and
Microsoft Entra ID Bearer token headers.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import quote

from integrations.erp_suite.base_adapter import (
    BaseErpAdapter,
    ErpProtocol,
    ErpProvider,
    ErpValidationError,
    InventoryItem,
    InvoicePayload,
    LedgerEntry,
    SyncResult,
    TransactionValidationResult,
)


class Dynamics365Connector(BaseErpAdapter):
    """Microsoft Dynamics 365 Dataverse & F&O OType OData v4 connector."""

    provider = ErpProvider.MS_DYNAMICS365
    protocol = ErpProtocol.DYNAMICS_DATAVERSE_ODATA

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.mode: str = str(self.config.protocol_mode or "dataverse").lower()
        if self.mode not in ("dataverse", "otype"):
            raise ErpValidationError(
                f"Unsupported Dynamics protocol_mode '{self.mode}' (expected 'dataverse' or 'otype')",
                provider=self.provider.value,
            )

    def _odata_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        creds = self.config.credentials
        hdrs: Dict[str, str] = {
            "Accept": "application/json;odata.metadata=minimal",
            "Content-Type": "application/json; charset=utf-8",
            "OData-MaxVersion": "4.0",
            "OData-Version": "4.0",
            "Prefer": "return=representation",
        }
        token = creds.get("bearer_token") or creds.get("access_token")
        if token:
            hdrs["Authorization"] = f"Bearer {token}"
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
        payload = {
            "company": self.config.company_code,
            "mode": self.mode,
            "items": [it.to_dict() for it in items],
        }

        async def _call(tp: str) -> Dict[str, Any]:
            if self.mode == "otype":
                path = "/data/InventoryOnHandByWarehouse"
                body = {
                    "@odata.type": "Microsoft.Dynamics.DataEntities.InventoryOnHandByWarehouse",
                    "dataAreaId": self.config.company_code,
                    "Entries": [
                        {
                            "@odata.type": "Microsoft.Dynamics.DataEntities.InventoryMovementLine",
                            "ItemNumber": it.sku,
                            "InventoryWarehouseId": it.warehouse,
                            "OnHandQuantity": it.quantity_on_hand,
                            "UnitCost": it.unit_cost,
                        }
                        for it in items
                    ],
                }
            else:
                path = "/api/data/v9.2/msdyn_inventories"
                body = {
                    "@odata.type": "Microsoft.Dynamics.CRM.msdyn_inventorybatch",
                    "msdyn_company": self.config.company_code,
                    "msdyn_items": [
                        {
                            "msdyn_productnumber": it.sku,
                            "msdyn_warehousecode": it.warehouse,
                            "msdyn_quantityonhand": it.quantity_on_hand,
                            "msdyn_unitcost": it.unit_cost,
                        }
                        for it in items
                    ],
                }
            _, _, resp = await self.http.request_json(
                "POST",
                path,
                provider=self.provider.value,
                operation="sync_inventory",
                traceparent=tp,
                headers=self._odata_headers(),
                json_body=body,
            )
            return resp

        return await self._execute_guarded(
            "sync_inventory",
            f"d365-inv-{len(items)}",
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
            extra_hdrs: Dict[str, str] = {"MSCRM.SuppressDuplicateDetection": "false"}
            etag = invoice.metadata.get("@odata.etag") or invoice.metadata.get("etag")
            if etag:
                extra_hdrs["If-Match"] = str(etag)

            if self.mode == "otype":
                path = "/data/SalesInvoiceHeadersV2"
                body = {
                    "@odata.type": "Microsoft.Dynamics.DataEntities.SalesInvoiceHeaderV2",
                    "dataAreaId": invoice.company_code or self.config.company_code,
                    "InvoiceNumber": invoice.invoice_id,
                    "InvoiceCustomerAccountNumber": invoice.customer_id,
                    "CurrencyCode": invoice.currency,
                    "InvoiceDate": invoice.issue_date,
                    "TotalInvoiceAmount": invoice.total_amount,
                    "SalesInvoiceLines": [
                        {
                            "@odata.type": "Microsoft.Dynamics.DataEntities.SalesInvoiceLineV2",
                            "ItemNumber": ln.sku,
                            "InvoicedQuantity": ln.quantity,
                            "SalesPrice": ln.unit_price,
                            "LineAmount": ln.line_total,
                        }
                        for ln in invoice.lines
                    ],
                }
            else:
                path = "/api/data/v9.2/invoices"
                body = {
                    "@odata.type": "Microsoft.Dynamics.CRM.invoice",
                    "invoicenumber": invoice.invoice_id,
                    "name": f"Invoice {invoice.invoice_id}",
                    "customerid_account@odata.bind": f"/accounts({invoice.customer_id})",
                    "transactioncurrencyid@odata.bind": f"/transactioncurrencies({invoice.currency})",
                    "duedate": invoice.due_date or invoice.issue_date,
                    "totalamount": invoice.total_amount,
                    "invoice_details": [
                        {
                            "productdescription": ln.description or ln.sku,
                            "quantity": ln.quantity,
                            "priceperunit": ln.unit_price,
                            "extendedamount": ln.line_total,
                        }
                        for ln in invoice.lines
                    ],
                }

            _, _, resp = await self.http.request_json(
                "POST",
                path,
                provider=self.provider.value,
                operation="post_invoice",
                traceparent=tp,
                headers=self._odata_headers(extra_hdrs),
                json_body=body,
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
        async def _call(tp: str) -> Dict[str, Any]:
            if self.mode == "otype":
                flt = f"AccountingDate ge {start_date} and AccountingDate le {end_date}"
                if account_code:
                    flt += f" and MainAccountId eq '{account_code}'"
                path = f"/data/GeneralJournalAccountEntryBiEntities?$filter={quote(flt)}&$top={int(limit)}"
            else:
                flt = f"msdyn_postingdate ge {start_date} and msdyn_postingdate le {end_date}"
                if account_code:
                    flt += f" and msdyn_accountcode eq '{account_code}'"
                path = (
                    "/api/data/v9.2/msdyn_generalledgerentries"
                    f"?$select=msdyn_entryid,msdyn_accountcode,msdyn_debit,msdyn_credit,msdyn_currency,msdyn_postingdate"
                    f"&$filter={quote(flt)}&$top={int(limit)}"
                )
            _, _, resp = await self.http.request_json(
                "GET",
                path,
                provider=self.provider.value,
                operation="fetch_ledger",
                traceparent=tp,
                headers=self._odata_headers(),
            )
            return resp

        def _extract(resp: Dict[str, Any]) -> List[LedgerEntry]:
            rows = resp.get("value") or []
            return [
                LedgerEntry(
                    entry_id=str(r.get("msdyn_entryid", r.get("GeneralJournalAccountEntryRecId", ""))),
                    account_code=str(r.get("msdyn_accountcode", r.get("MainAccountId", ""))),
                    debit=float(r.get("msdyn_debit", r.get("AccountingCurrencyDebitAmount", 0.0))),
                    credit=float(r.get("msdyn_credit", r.get("AccountingCurrencyCreditAmount", 0.0))),
                    currency=str(r.get("msdyn_currency", r.get("TransactionCurrencyCode", "USD"))),
                    posting_date=str(r.get("msdyn_postingdate", r.get("AccountingDate", start_date))),
                )
                for r in rows
            ]

        return await self._execute_guarded(
            "fetch_ledger",
            f"d365-gl-{start_date}-{end_date}",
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
            ["Dynamics 365 OType validation requires '@odata.type' annotation"]
            if "@odata.type" not in payload and self.mode == "otype"
            else []
        )

        async def _call(traceparent: str) -> Dict[str, Any]:
            path = (
                "/data/LedgerJournalHeaders/Microsoft.Dynamics.DataEntities.Validate"
                if self.mode == "otype"
                else "/api/data/v9.2/msdyn_ValidateLedgerJournal"
            )
            _, _, resp = await self.http.request_json(
                "POST",
                path,
                provider=self.provider.value,
                operation="validate_transaction",
                traceparent=traceparent,
                headers=self._odata_headers(),
                json_body={"TransactionId": transaction_id, **payload},
            )
            return resp

        return await self._validate_with_balance_and_remote(
            transaction_id,
            payload,
            _call,
            extra_errors=extra_errors,
        )

    async def pull_inventory_records(
        self,
        warehouse: Optional[str] = None,
        *,
        limit: int = 500,
    ) -> List[InventoryItem]:
        async def _call(tp: str) -> Dict[str, Any]:
            if self.mode == "otype":
                path = f"/data/InventoryOnHandByWarehouse?$top={int(limit)}"
                if warehouse:
                    flt = f"InventoryWarehouseId eq '{warehouse}'"
                    path += f"&$filter={quote(flt)}"
            else:
                path = f"/api/data/v9.2/msdyn_inventories?$top={int(limit)}"
                if warehouse:
                    flt = f"msdyn_warehouse eq '{warehouse}'"
                    path += f"&$filter={quote(flt)}"
            _, _, resp = await self.http.request_json(
                "GET",
                path,
                provider=self.provider.value,
                operation="pull_inventory_records",
                traceparent=tp,
                headers=self._odata_headers(),
            )
            return resp

        return await self._execute_pull_inventory(
            f"dynamics-inv-pull:{warehouse or 'ALL'}",
            _call,
            lambda r: InventoryItem(
                sku=str(r.get("ItemNumber", r.get("msdyn_sku", r.get("sku", "")))),
                warehouse=str(r.get("InventoryWarehouseId", r.get("msdyn_warehouse", r.get("warehouse", warehouse or "WH-DYN")))),
                quantity_on_hand=float(r.get("OnHandQuantity", r.get("msdyn_quantityonhand", r.get("quantity_on_hand", 0.0)))),
                unit_cost=float(r.get("UnitCost", r.get("msdyn_unitcost", r.get("unit_cost", 0.0)))),
                currency=str(r.get("CurrencyCode", r.get("currency", "USD"))),
                uom=str(r.get("UnitOfMeasureSymbol", r.get("uom", "EA"))),
                updated_at=str(r.get("ModifiedOn", r.get("modifiedon", r.get("updated_at", "")))),
                metadata={"odata_etag": r.get("@odata.etag", "")},
            ),
        )
