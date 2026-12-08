#!/usr/bin/env python3
"""Asynchronous Odoo ERP Connector (JSON-RPC 2.0 & XML-RPC Driver).

Supports Odoo 16/17/18 External API (`object.execute_kw`, `common.authenticate`)
with both JSON-RPC 2.0 (`/jsonrpc`, `/web/session/authenticate`) and XXE-safe
XML-RPC (`/xmlrpc/2/common`, `/xmlrpc/2/object`) transports.
"""

from __future__ import annotations

import itertools
import xmlrpc.client
from typing import Any, Dict, List, Optional, Sequence

from integrations.erp_suite.base_adapter import (
    BaseErpAdapter,
    ErpAuthError,
    ErpIntegrationError,
    ErpProtocol,
    ErpProvider,
    ErpTransportError,
    ErpValidationError,
    InventoryItem,
    InvoicePayload,
    LedgerEntry,
    SyncResult,
    TransactionValidationResult,
)


class OdooConnector(BaseErpAdapter):
    """Unified Odoo connector supporting JSON-RPC 2.0 and XML-RPC object calls."""

    provider = ErpProvider.ODOO
    protocol = ErpProtocol.ODOO_JSONRPC_XMLRPC

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._rpc_seq = itertools.count(1)
        creds = self.config.credentials
        self.db: str = str(creds.get("db", self.config.company_code or "hagibis_odoo"))
        self.username: str = str(creds.get("username", "admin"))
        self.password: str = str(creds.get("password") or creds.get("api_key") or "")
        self.uid: Optional[int] = creds.get("uid")
        self.mode: str = str(self.config.protocol_mode or "jsonrpc").lower()
        if self.mode not in ("jsonrpc", "xmlrpc"):
            raise ErpValidationError(
                f"Unsupported Odoo protocol_mode '{self.mode}' (expected 'jsonrpc' or 'xmlrpc')",
                provider=self.provider.value,
            )

    async def authenticate(self, traceparent: Optional[str] = None) -> int:
        if self.uid is not None:
            return int(self.uid)

        if self.mode == "jsonrpc":
            payload = {
                "jsonrpc": "2.0",
                "method": "call",
                "id": next(self._rpc_seq),
                "params": {
                    "service": "common",
                    "method": "authenticate",
                    "args": [self.db, self.username, self.password, {}],
                },
            }
            _, _, resp = await self.http.request_json(
                "POST",
                "/jsonrpc",
                provider=self.provider.value,
                operation="authenticate",
                traceparent=traceparent,
                json_body=payload,
            )
            uid = resp.get("result")
        else:
            xml_bytes = xmlrpc.client.dumps(
                (self.db, self.username, self.password, {}), methodname="authenticate"
            ).encode("utf-8")
            status, _, raw = await self.http.request(
                "POST",
                "/xmlrpc/2/common",
                headers={
                    "Content-Type": "text/xml",
                    "Accept": "text/xml",
                    **({"traceparent": traceparent} if traceparent else {}),
                },
                raw_body=xml_bytes,
            )
            if status >= 400:
                raise ErpTransportError(
                    f"Odoo XML-RPC authenticate HTTP {status}",
                    provider=self.provider.value,
                    operation="authenticate",
                    status_code=status,
                )
            uid = self._decode_xmlrpc_response(raw)

        if not uid:
            raise ErpAuthError("Odoo authentication failed (empty uid)", provider=self.provider.value)
        self.uid = int(uid)
        return self.uid

    @staticmethod
    def _decode_xmlrpc_response(raw_bytes: bytes) -> Any:
        text = raw_bytes.decode("utf-8", errors="replace")
        upper = text.upper()
        if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
            raise ErpValidationError("Rejected unsafe XML-RPC DOCTYPE/ENTITY payload", provider="odoo")
        try:
            params, _ = xmlrpc.client.loads(text, use_builtin_types=True)
            return params[0] if params else {}
        except xmlrpc.client.Fault as fault:
            raise ErpValidationError(
                f"Odoo XML-RPC Fault {fault.faultCode}: {fault.faultString}",
                provider="odoo",
            ) from fault

    async def execute_kw(
        self,
        model: str,
        method: str,
        args: List[Any],
        kwargs: Optional[Dict[str, Any]] = None,
        *,
        operation: str,
        traceparent: Optional[str] = None,
    ) -> Dict[str, Any]:
        uid = await self.authenticate(traceparent=traceparent)
        kw = kwargs or {}
        if self.mode == "jsonrpc":
            rpc_body = {
                "jsonrpc": "2.0",
                "method": "call",
                "id": next(self._rpc_seq),
                "params": {
                    "service": "object",
                    "method": "execute_kw",
                    "args": [self.db, uid, self.password, model, method, args, kw],
                },
            }
            _, _, resp = await self.http.request_json(
                "POST",
                "/jsonrpc",
                provider=self.provider.value,
                operation=operation,
                traceparent=traceparent,
                json_body=rpc_body,
            )
            if "error" in resp and resp["error"]:
                err = resp["error"]
                raise ErpValidationError(
                    f"Odoo JSON-RPC error: {err.get('message', err)}",
                    provider=self.provider.value,
                    operation=operation,
                    traceparent=traceparent,
                )
            res = resp.get("result")
            return res if isinstance(res, dict) else {"result": res}

        xml_bytes = xmlrpc.client.dumps(
            (self.db, uid, self.password, model, method, args, kw),
            methodname="execute_kw",
        ).encode("utf-8")
        headers = {"Content-Type": "text/xml", "Accept": "text/xml"}
        if traceparent:
            headers["traceparent"] = traceparent
        status, _, raw = await self.http.request("POST", "/xmlrpc/2/object", headers=headers, raw_body=xml_bytes)
        if status == 429 or status >= 500:
            raise ErpTransportError(
                f"Odoo XML-RPC object HTTP {status}",
                provider=self.provider.value,
                operation=operation,
                status_code=status,
            )
        if status >= 400:
            raise ErpValidationError(
                f"Odoo XML-RPC object HTTP {status}",
                provider=self.provider.value,
                operation=operation,
                status_code=status,
            )
        decoded = self._decode_xmlrpc_response(raw)
        return decoded if isinstance(decoded, dict) else {"result": decoded}

    async def sync_inventory(
        self,
        items: Sequence[InventoryItem],
        *,
        idempotency_key: Optional[str] = None,
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
    ) -> SyncResult:
        arrow_pkt = self._encode_arrow_inventory(items)
        payload = {"db": self.db, "mode": self.mode, "items": [i.to_dict() for i in items]}
        batch_id = f"odoo-inv-{len(items)}"

        async def _call(tp: str) -> Dict[str, Any]:
            rows = [
                {
                    "product_default_code": it.sku,
                    "location_name": it.warehouse,
                    "inventory_quantity": it.quantity_on_hand,
                    "standard_price": it.unit_cost,
                }
                for it in items
            ]
            return await self.execute_kw(
                "stock.quant",
                "create_or_update_inventory",
                [rows],
                {"context": {"tracking_disable": True}},
                operation="sync_inventory",
                traceparent=tp,
            )

        return await self._execute_guarded(
            "sync_inventory",
            batch_id,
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
        payload = invoice.to_dict()

        async def _call(tp: str) -> Dict[str, Any]:
            move_vals = {
                "move_type": "out_invoice",
                "partner_id": invoice.customer_id,
                "invoice_date": invoice.issue_date,
                "invoice_date_due": invoice.due_date or invoice.issue_date,
                "currency_name": invoice.currency,
                "ref": invoice.invoice_id,
                "invoice_line_ids": [
                    [
                        0,
                        0,
                        {
                            "name": ln.description or ln.sku,
                            "product_sku": ln.sku,
                            "quantity": ln.quantity,
                            "price_unit": ln.unit_price,
                            "tax_rate": ln.tax_rate,
                            "account_code": ln.account_code,
                        },
                    ]
                    for ln in invoice.lines
                ],
            }
            return await self.execute_kw(
                "account.move",
                "create",
                [[move_vals]],
                {"context": {"default_move_type": "out_invoice"}},
                operation="post_invoice",
                traceparent=tp,
            )

        return await self._execute_guarded(
            "post_invoice",
            invoice.invoice_id,
            payload,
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
        domain: List[Any] = [["date", ">=", start_date], ["date", "<=", end_date]]
        if account_code:
            domain.append(["account_id.code", "=", account_code])
        query_payload = {"start_date": start_date, "end_date": end_date, "account_code": account_code, "limit": limit}

        async def _call(tp: str) -> Dict[str, Any]:
            return await self.execute_kw(
                "account.move.line",
                "search_read",
                [domain],
                {"fields": ["id", "account_id", "debit", "credit", "currency_id", "date", "name"], "limit": limit},
                operation="fetch_ledger",
                traceparent=tp,
            )

        def _extract(resp: Dict[str, Any]) -> List[LedgerEntry]:
            raw_rows = resp.get("result") or resp.get("records") or []
            if isinstance(raw_rows, dict):
                raw_rows = [raw_rows]
            entries: List[LedgerEntry] = []
            for row in raw_rows:
                acct = row.get("account_id")
                acct_code = acct[1] if isinstance(acct, (list, tuple)) and len(acct) > 1 else str(row.get("account_code", acct or ""))
                curr = row.get("currency_id")
                curr_code = curr[1] if isinstance(curr, (list, tuple)) and len(curr) > 1 else str(row.get("currency", curr or "USD"))
                entries.append(
                    LedgerEntry(
                        entry_id=str(row.get("id", "")),
                        account_code=acct_code,
                        debit=float(row.get("debit", 0.0)),
                        credit=float(row.get("credit", 0.0)),
                        currency=curr_code,
                        posting_date=str(row.get("date", start_date)),
                        reference=str(row.get("name", "")),
                    )
                )
            return entries

        return await self._execute_guarded(
            "fetch_ledger",
            f"odoo-gl-{start_date}-{end_date}",
            query_payload,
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
            return await self.execute_kw(
                "account.move",
                "check_move_validity",
                [payload],
                {},
                operation="validate_transaction",
                traceparent=traceparent,
            )

        return await self._validate_with_balance_and_remote(
            transaction_id,
            payload,
            _call,
            account_keys=("account_code",),
            date_key="date",
        )

    async def pull_inventory_records(
        self,
        warehouse: Optional[str] = None,
        *,
        limit: int = 500,
    ) -> List[InventoryItem]:
        async def _call(tp: str) -> Dict[str, Any]:
            domain: List[Any] = [["location_id", "ilike", warehouse]] if warehouse else [["quantity", ">=", 0]]
            return await self.execute_kw(
                "stock.quant",
                "search_read",
                [domain],
                {
                    "fields": ["product_id", "location_id", "quantity", "value", "write_date"],
                    "limit": int(limit),
                },
                operation="pull_inventory_records",
                traceparent=tp,
            )

        def _map_row(r: Dict[str, Any]) -> InventoryItem:
            prod = r.get("product_id", r.get("sku", ""))
            sku = str(prod[1] if isinstance(prod, (list, tuple)) and len(prod) > 1 else prod)
            loc = r.get("location_id", r.get("warehouse", warehouse or "WH/Stock"))
            wh = str(loc[1] if isinstance(loc, (list, tuple)) and len(loc) > 1 else loc)
            qty = float(r.get("quantity", r.get("quantity_on_hand", 0.0)))
            val = float(r.get("value", 0.0))
            unit_cost = float(r.get("unit_cost", (val / qty) if qty > 0 else 0.0))
            return InventoryItem(
                sku=sku,
                warehouse=wh,
                quantity_on_hand=qty,
                unit_cost=unit_cost,
                currency=str(r.get("currency", "USD")),
                uom=str(r.get("uom", "EA")),
                updated_at=str(r.get("write_date", r.get("updated_at", ""))),
                metadata={"odoo_quant_id": r.get("id")},
            )

        return await self._execute_pull_inventory(
            f"odoo-inv-pull:{warehouse or 'ALL'}",
            _call,
            _map_row,
        )
