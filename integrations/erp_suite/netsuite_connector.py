#!/usr/bin/env python3
"""Asynchronous Oracle NetSuite Connector (SuiteTalk REST, SuiteQL & RESTlet).

Implements authentic RFC 5849 OAuth 1.0 Token-Based Authentication (`HMAC-SHA256`)
request signing for both SuiteTalk REST (`/services/rest/record/v1/...`,
`/services/rest/query/v1/suiteql`) and custom NetSuite RESTlets (`/app/site/hosting/restlet.nl`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import parse_qsl, quote, urlparse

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


def _pct(val: str) -> str:
    return quote(str(val), safe="~-._")


class NetSuiteConnector(BaseErpAdapter):
    """Oracle NetSuite SuiteTalk REST & RESTlet connector with OAuth 1.0 TBA HMAC-SHA256."""

    provider = ErpProvider.ORACLE_NETSUITE
    protocol = ErpProtocol.NETSUITE_SUITETALK_RESTLET

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        creds = self.config.credentials
        self.account_id: str = str(creds.get("account_id", self.config.company_code or "TSTDRV1000"))
        self.consumer_key: str = str(creds.get("consumer_key", "ns_consumer_key"))
        self.consumer_secret: str = str(creds.get("consumer_secret", "ns_consumer_secret"))
        self.token_id: str = str(creds.get("token_id", "ns_token_id"))
        self.token_secret: str = str(creds.get("token_secret", "ns_token_secret"))
        self.restlet_script: str = str(creds.get("restlet_script", "101"))
        self.restlet_deploy: str = str(creds.get("restlet_deploy", "1"))
        self.mode: str = str(self.config.protocol_mode or "suitetalk").lower()
        if self.mode not in ("suitetalk", "restlet"):
            raise ErpValidationError(
                f"Unsupported NetSuite protocol_mode '{self.mode}' (expected 'suitetalk' or 'restlet')",
                provider=self.provider.value,
            )

    def build_tba_auth_header(
        self,
        method: str,
        path_or_url: str,
        *,
        timestamp: Optional[str] = None,
        nonce: Optional[str] = None,
    ) -> str:
        """Builds an OAuth 1.0 Token-Based Authentication `HMAC-SHA256` Authorization header."""
        full_url = (
            path_or_url
            if path_or_url.startswith(("http://", "https://"))
            else f"{self.config.base_url.rstrip('/')}/{path_or_url.lstrip('/')}"
        )
        parsed = urlparse(full_url)
        base_url = f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{parsed.path}"

        oauth_params = {
            "oauth_consumer_key": self.consumer_key,
            "oauth_nonce": nonce or secrets.token_hex(12),
            "oauth_signature_method": "HMAC-SHA256",
            "oauth_timestamp": timestamp or str(int(time.time())),
            "oauth_token": self.token_id,
            "oauth_version": "1.0",
        }
        all_params: List[tuple[str, str]] = list(parse_qsl(parsed.query, keep_blank_values=True))
        all_params.extend(oauth_params.items())
        encoded_pairs = sorted((_pct(k), _pct(v)) for k, v in all_params)
        param_str = "&".join(f"{k}={v}" for k, v in encoded_pairs)
        base_string = f"{method.upper()}&{_pct(base_url)}&{_pct(param_str)}"
        signing_key = f"{_pct(self.consumer_secret)}&{_pct(self.token_secret)}".encode("utf-8")
        sig = base64.b64encode(
            hmac.new(signing_key, base_string.encode("utf-8"), hashlib.sha256).digest()
        ).decode("ascii")

        header_items = [f'realm="{self.account_id}"']
        for k in sorted(oauth_params):
            header_items.append(f'{k}="{_pct(oauth_params[k])}"')
        header_items.append(f'oauth_signature="{_pct(sig)}"')
        return "OAuth " + ",".join(header_items)

    def _headers(self, method: str, path: str, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        hdrs = {
            "Authorization": self.build_tba_auth_header(method, path),
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if extra:
            hdrs.update(extra)
        return hdrs

    def _restlet_path(self) -> str:
        return f"/app/site/hosting/restlet.nl?script={quote(self.restlet_script)}&deploy={quote(self.restlet_deploy)}"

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
            "account_id": self.account_id,
            "subsidiary": {"id": self.config.company_code},
            "inventory": {
                "items": [
                    {
                        "item": {"refName": it.sku},
                        "location": {"refName": it.warehouse},
                        "adjustQtyBy": it.quantity_on_hand,
                        "unitCost": it.unit_cost,
                    }
                    for it in items
                ]
            },
        }
        canonical = {
            "account_id": self.account_id,
            "subsidiary": self.config.company_code,
            "items": [it.to_dict() for it in items],
        }

        async def _call(tp: str) -> Dict[str, Any]:
            path = (
                self._restlet_path()
                if self.mode == "restlet"
                else "/services/rest/record/v1/inventoryAdjustment"
            )
            body = {"action": "sync_inventory", **wire_payload} if self.mode == "restlet" else wire_payload
            _, _, resp = await self.http.request_json(
                "POST",
                path,
                provider=self.provider.value,
                operation="sync_inventory",
                traceparent=tp,
                headers=self._headers("POST", path),
                json_body=body,
            )
            return resp

        return await self._execute_guarded(
            "sync_inventory",
            f"ns-inv-{len(items)}",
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
            "externalId": invoice.idempotency_key or invoice.invoice_id,
            "entity": {"id": invoice.customer_id},
            "tranId": invoice.invoice_id,
            "tranDate": invoice.issue_date,
            "dueDate": invoice.due_date or invoice.issue_date,
            "currency": {"refName": invoice.currency},
            "subsidiary": {"id": invoice.company_code or self.config.company_code},
            "item": {
                "items": [
                    {
                        "item": {"refName": ln.sku},
                        "description": ln.description,
                        "quantity": ln.quantity,
                        "rate": ln.unit_price,
                    }
                    for ln in invoice.lines
                ]
            },
        }
        canonical = invoice.to_dict()

        async def _call(tp: str) -> Dict[str, Any]:
            path = self._restlet_path() if self.mode == "restlet" else "/services/rest/record/v1/invoice"
            body = {"action": "post_invoice", **payload} if self.mode == "restlet" else payload
            _, _, resp = await self.http.request_json(
                "POST",
                path,
                provider=self.provider.value,
                operation="post_invoice",
                traceparent=tp,
                headers=self._headers("POST", path, {"Prefer": "transient"}),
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
        where_acct = f" AND a.acctnumber = '{account_code}'" if account_code else ""
        suiteql = (
            "SELECT t.id AS entry_id, a.acctnumber AS account_code, tal.debit, tal.credit, "
            "c.symbol AS currency, t.trandate AS posting_date "
            "FROM transactionAccountingLine tal "
            "JOIN transaction t ON t.id = tal.transaction "
            "JOIN account a ON a.id = tal.account "
            "JOIN currency c ON c.id = t.currency "
            f"WHERE t.trandate BETWEEN '{start_date}' AND '{end_date}'{where_acct}"
        )

        async def _call(tp: str) -> Dict[str, Any]:
            if self.mode == "restlet":
                path = self._restlet_path()
                _, _, resp = await self.http.request_json(
                    "POST",
                    path,
                    provider=self.provider.value,
                    operation="fetch_ledger",
                    traceparent=tp,
                    headers=self._headers("POST", path),
                    json_body={
                        "action": "fetch_ledger",
                        "start_date": start_date,
                        "end_date": end_date,
                        "account_code": account_code,
                        "limit": limit,
                    },
                )
                return resp
            path = f"/services/rest/query/v1/suiteql?limit={int(limit)}"
            _, _, resp = await self.http.request_json(
                "POST",
                path,
                provider=self.provider.value,
                operation="fetch_ledger",
                traceparent=tp,
                headers=self._headers("POST", path, {"Prefer": "transient"}),
                json_body={"q": suiteql},
            )
            return resp

        def _extract(resp: Dict[str, Any]) -> List[LedgerEntry]:
            rows = resp.get("items") or []
            return [
                LedgerEntry(
                    entry_id=str(r.get("entry_id", r.get("id", ""))),
                    account_code=str(r.get("account_code", r.get("acctnumber", ""))),
                    debit=float(r.get("debit", 0.0)),
                    credit=float(r.get("credit", 0.0)),
                    currency=str(r.get("currency", "USD")),
                    posting_date=str(r.get("posting_date", start_date)),
                )
                for r in rows
            ]

        return await self._execute_guarded(
            "fetch_ledger",
            f"ns-gl-{start_date}-{end_date}",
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
            path = (
                self._restlet_path()
                if self.mode == "restlet"
                else "/services/rest/query/v1/suiteql?limit=1"
            )
            body = (
                {"action": "validate_transaction", "transaction_id": transaction_id, **payload}
                if self.mode == "restlet"
                else {"q": f"SELECT id FROM transaction WHERE tranid = '{transaction_id}'"}
            )
            _, _, resp = await self.http.request_json(
                "POST",
                path,
                provider=self.provider.value,
                operation="validate_transaction",
                traceparent=traceparent,
                headers=self._headers("POST", path, {"Prefer": "transient"}),
                json_body=body,
            )
            return resp

        return await self._validate_with_balance_and_remote(
            transaction_id,
            payload,
            _call,
            date_key="tranDate",
        )

    async def pull_inventory_records(
        self,
        warehouse: Optional[str] = None,
        *,
        limit: int = 500,
    ) -> List[InventoryItem]:
        async def _call(tp: str) -> Dict[str, Any]:
            if self.mode == "restlet":
                path = self._restlet_path()
                _, _, resp = await self.http.request_json(
                    "POST",
                    path,
                    provider=self.provider.value,
                    operation="pull_inventory_records",
                    traceparent=tp,
                    headers=self._headers("POST", path),
                    json_body={"action": "pull_inventory", "warehouse": warehouse, "limit": int(limit)},
                )
                return resp
            where = f"WHERE location = '{warehouse}'" if warehouse else ""
            sql = (
                "SELECT itemid, location, quantityavailable, averagecost, lastmodifieddate "
                f"FROM itemLocation {where} FETCH FIRST {int(limit)} ROWS ONLY"
            )
            path = "/services/rest/query/v1/suiteql"
            _, _, resp = await self.http.request_json(
                "POST",
                path,
                provider=self.provider.value,
                operation="pull_inventory_records",
                traceparent=tp,
                headers=self._headers("POST", path, {"Prefer": "transient"}),
                json_body={"q": sql},
            )
            return resp

        return await self._execute_pull_inventory(
            f"netsuite-inv-pull:{warehouse or 'ALL'}",
            _call,
            lambda r: InventoryItem(
                sku=str(r.get("itemid", r.get("sku", ""))),
                warehouse=str(r.get("location", r.get("warehouse", warehouse or "WH-NS"))),
                quantity_on_hand=float(r.get("quantityavailable", r.get("quantity_on_hand", 0.0))),
                unit_cost=float(r.get("averagecost", r.get("unit_cost", 0.0))),
                currency=str(r.get("currency", "USD")),
                uom=str(r.get("uom", "EA")),
                updated_at=str(r.get("lastmodifieddate", r.get("updated_at", ""))),
                metadata={"netsuite_account": self.account_id},
            ),
        )
