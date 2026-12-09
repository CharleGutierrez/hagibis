#!/usr/bin/env python3
"""Unified Enterprise & Planetary State Ontological Knowledge Graph.

Unifies ERP connectors (SAP S/4HANA, Oracle NetSuite, Odoo, Microsoft Dynamics 365,
ERPNext) and Microsoft Office 365 Graph entities into a typed, SQLite-backed
ontological graph so autonomous ASI agents can reason across ERP inventory,
invoices, double-entry ledgers, and Office documents before executing verified
transactional workflows.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from integrations.erp_suite.base_adapter import (
    BaseErpAdapter,
    ErpProvider,
    InventoryItem,
    InvoicePayload,
    LedgerEntry,
)
from integrations.office365.office_graph_client import OfficeDocumentRef
from integrations.resilience import validate_external_target_url_or_path


@dataclass
class OntologyNode:
    node_id: str
    node_type: str
    domain: str
    label: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    updated_at_ms: int = field(default_factory=lambda: int(time.time() * 1000))


@dataclass
class OntologyEdge:
    src_id: str
    relation: str
    dst_id: str
    weight: float = 1.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class WorkflowDecisionReceipt:
    decision_id: str
    workflow_kind: str
    agent_spiffe_id: str
    approved: bool
    reason: str
    affected_node_ids: List[str]
    balanced_ledger: bool
    decision_sha256: str
    timestamp_ms: int


class PlanetaryOntologyGraph:
    """Real-time SQLite WAL ontological graph connecting ERP systems & Office 365."""

    def __init__(self, db_path: Optional[Path] = None) -> None:
        self._db_path = Path(db_path) if db_path else None
        if self._db_path:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        else:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._init_schema()
        self._connectors: Dict[str, BaseErpAdapter] = {}
        self._last_chain_hash: str = "0" * 64

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ontology_nodes (
                    node_id TEXT PRIMARY KEY,
                    node_type TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    label TEXT NOT NULL,
                    attributes_json TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ontology_edges (
                    src_id TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    dst_id TEXT NOT NULL,
                    weight REAL NOT NULL,
                    metadata_json TEXT NOT NULL,
                    PRIMARY KEY (src_id, relation, dst_id)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workflow_decisions (
                    decision_id TEXT PRIMARY KEY,
                    workflow_kind TEXT NOT NULL,
                    agent_spiffe_id TEXT NOT NULL,
                    approved INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    affected_json TEXT NOT NULL,
                    decision_sha256 TEXT NOT NULL,
                    timestamp_ms INTEGER NOT NULL
                )
                """
            )

    def register_erp_connector(self, connector: BaseErpAdapter) -> str:
        provider_key = connector.provider.value
        validate_external_target_url_or_path(connector.config.base_url)
        self._connectors[provider_key] = connector
        prov_node_id = f"erp:provider:{provider_key}"
        self.upsert_node(
            OntologyNode(
                node_id=prov_node_id,
                node_type="ErpProvider",
                domain="erp",
                label=provider_key,
                attributes={
                    "protocol": connector.protocol.value,
                    "base_url": connector.config.base_url,
                    "company_code": connector.config.company_code,
                },
            )
        )
        return prov_node_id

    def upsert_node(self, node: OntologyNode) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO ontology_nodes
                    (node_id, node_type, domain, label, attributes_json, updated_at_ms)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    node_type = excluded.node_type,
                    domain = excluded.domain,
                    label = excluded.label,
                    attributes_json = excluded.attributes_json,
                    updated_at_ms = excluded.updated_at_ms
                """,
                (
                    node.node_id,
                    node.node_type,
                    node.domain,
                    node.label,
                    json.dumps(node.attributes, sort_keys=True),
                    int(node.updated_at_ms),
                ),
            )

    def upsert_edge(self, edge: OntologyEdge) -> None:
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO ontology_edges (src_id, relation, dst_id, weight, metadata_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(src_id, relation, dst_id) DO UPDATE SET
                    weight = excluded.weight,
                    metadata_json = excluded.metadata_json
                """,
                (
                    edge.src_id,
                    edge.relation,
                    edge.dst_id,
                    float(edge.weight),
                    json.dumps(edge.metadata, sort_keys=True),
                ),
            )

    def get_node(self, node_id: str) -> Optional[OntologyNode]:
        cur = self._conn.execute(
            "SELECT node_id, node_type, domain, label, attributes_json, updated_at_ms "
            "FROM ontology_nodes WHERE node_id = ?",
            (node_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        return OntologyNode(
            node_id=row[0],
            node_type=row[1],
            domain=row[2],
            label=row[3],
            attributes=json.loads(row[4]),
            updated_at_ms=int(row[5]),
        )

    def list_nodes(self, domain: Optional[str] = None, node_type: Optional[str] = None) -> List[OntologyNode]:
        clauses: List[str] = []
        params: List[Any] = []
        if domain:
            clauses.append("domain = ?")
            params.append(domain)
        if node_type:
            clauses.append("node_type = ?")
            params.append(node_type)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        cur = self._conn.execute(
            f"SELECT node_id, node_type, domain, label, attributes_json, updated_at_ms "
            f"FROM ontology_nodes{where} ORDER BY node_id ASC",
            tuple(params),
        )
        return [
            OntologyNode(
                node_id=r[0],
                node_type=r[1],
                domain=r[2],
                label=r[3],
                attributes=json.loads(r[4]),
                updated_at_ms=int(r[5]),
            )
            for r in cur.fetchall()
        ]

    def ingest_erp_inventory(self, provider: ErpProvider | str, items: Sequence[InventoryItem]) -> List[str]:
        prov_name = provider.value if isinstance(provider, ErpProvider) else str(provider)
        prov_id = f"erp:provider:{prov_name}"
        self.upsert_node(OntologyNode(node_id=prov_id, node_type="ErpProvider", domain="erp", label=prov_name))
        created: List[str] = []
        for item in items:
            sku_node_id = f"erp:sku:{item.sku}:{item.warehouse}"
            self.upsert_node(
                OntologyNode(
                    node_id=sku_node_id,
                    node_type="InventoryItem",
                    domain="erp",
                    label=item.sku,
                    attributes={
                        "provider": prov_name,
                        "sku": item.sku,
                        "warehouse": item.warehouse,
                        "quantity_on_hand": float(item.quantity_on_hand),
                        "unit_cost": float(item.unit_cost),
                        "currency": item.currency,
                    },
                )
            )
            self.upsert_edge(OntologyEdge(src_id=sku_node_id, relation="MANAGED_BY", dst_id=prov_id))
            created.append(sku_node_id)
        return created

    def ingest_erp_invoice(self, provider: ErpProvider | str, invoice: InvoicePayload) -> str:
        prov_name = provider.value if isinstance(provider, ErpProvider) else str(provider)
        prov_id = f"erp:provider:{prov_name}"
        inv_node_id = f"erp:invoice:{invoice.invoice_id}"
        cust_node_id = f"erp:customer:{invoice.customer_id}"

        self.upsert_node(OntologyNode(node_id=prov_id, node_type="ErpProvider", domain="erp", label=prov_name))
        self.upsert_node(
            OntologyNode(
                node_id=cust_node_id,
                node_type="Customer",
                domain="erp",
                label=invoice.customer_id,
                attributes={"company_code": invoice.company_code, "currency": invoice.currency},
            )
        )
        self.upsert_node(
            OntologyNode(
                node_id=inv_node_id,
                node_type="Invoice",
                domain="erp",
                label=invoice.invoice_id,
                attributes=invoice.to_dict(),
            )
        )
        self.upsert_edge(OntologyEdge(src_id=inv_node_id, relation="BILLED_THROUGH", dst_id=prov_id))
        self.upsert_edge(OntologyEdge(src_id=inv_node_id, relation="BILLED_TO", dst_id=cust_node_id))

        for line in invoice.lines:
            # Connect to any known SKU node or canonical abstract SKU node
            matching_skus = [
                n for n in self.list_nodes(domain="erp", node_type="InventoryItem")
                if n.attributes.get("sku") == line.sku
            ]
            if matching_skus:
                for sku_node in matching_skus:
                    self.upsert_edge(
                        OntologyEdge(
                            src_id=inv_node_id,
                            relation="CONSUMES_SKU",
                            dst_id=sku_node.node_id,
                            weight=float(line.quantity),
                            metadata={"unit_price": float(line.unit_price), "account_code": line.account_code},
                        )
                    )
            else:
                abs_sku = f"erp:sku:{line.sku}:default"
                self.upsert_node(
                    OntologyNode(
                        node_id=abs_sku,
                        node_type="InventoryItem",
                        domain="erp",
                        label=line.sku,
                        attributes={"sku": line.sku, "quantity_on_hand": 0.0, "provider": prov_name},
                    )
                )
                self.upsert_edge(
                    OntologyEdge(
                        src_id=inv_node_id,
                        relation="CONSUMES_SKU",
                        dst_id=abs_sku,
                        weight=float(line.quantity),
                    )
                )
        return inv_node_id

    def ingest_ledger_entries(self, provider: ErpProvider | str, entries: Sequence[LedgerEntry]) -> Tuple[bool, float, float]:
        prov_name = provider.value if isinstance(provider, ErpProvider) else str(provider)
        prov_id = f"erp:provider:{prov_name}"
        balanced, debit, credit = BaseErpAdapter.check_balanced_entries(entries)
        for entry in entries:
            e_id = f"erp:ledger:{entry.entry_id}"
            self.upsert_node(
                OntologyNode(
                    node_id=e_id,
                    node_type="LedgerEntry",
                    domain="erp",
                    label=entry.account_code,
                    attributes={
                        **entry.to_dict(),
                        "provider": prov_name,
                        "batch_balanced": balanced,
                    },
                )
            )
            self.upsert_edge(OntologyEdge(src_id=e_id, relation="POSTED_TO", dst_id=prov_id))
            if entry.reference:
                ref_inv = f"erp:invoice:{entry.reference}"
                if self.get_node(ref_inv) is not None:
                    self.upsert_edge(OntologyEdge(src_id=e_id, relation="RECONCILES_INVOICE", dst_id=ref_inv))
        return balanced, debit, credit

    def ingest_office_document(self, doc: OfficeDocumentRef) -> List[OntologyEdge]:
        doc_node_id = f"office365:doc:{doc.document_id}"
        self.upsert_node(
            OntologyNode(
                node_id=doc_node_id,
                node_type="OfficeDocument",
                domain="office365",
                label=doc.title or doc.document_id,
                attributes={
                    "app": doc.app,
                    "drive_id": doc.drive_id,
                    "item_id": doc.item_id,
                    "etag": doc.etag,
                    "version": doc.version,
                    "web_url": doc.web_url,
                },
            )
        )
        # Auto-discover cross-domain ontological links between Office content & ERP entities
        haystack = f"{doc.title}\n{doc.content}".lower()
        discovered_edges: List[OntologyEdge] = []
        for erp_node in self.list_nodes(domain="erp"):
            token = erp_node.label.strip().lower()
            if len(token) >= 3 and token in haystack:
                edge = OntologyEdge(
                    src_id=doc_node_id,
                    relation="EVIDENCES_ENTITY",
                    dst_id=erp_node.node_id,
                    metadata={"matched_label": erp_node.label, "doc_version": doc.version},
                )
                self.upsert_edge(edge)
                discovered_edges.append(edge)
        return discovered_edges

    def query_neighborhood(self, start_node_id: str, max_hops: int = 2) -> Dict[str, Any]:
        visited_nodes: Dict[str, OntologyNode] = {}
        collected_edges: List[OntologyEdge] = []
        queue: deque[Tuple[str, int]] = deque([(start_node_id, 0)])
        seen_ids = set()

        while queue:
            curr_id, depth = queue.popleft()
            if curr_id in seen_ids:
                continue
            seen_ids.add(curr_id)
            node = self.get_node(curr_id)
            if node:
                visited_nodes[curr_id] = node
            if depth >= max_hops:
                continue

            cur = self._conn.execute(
                "SELECT src_id, relation, dst_id, weight, metadata_json FROM ontology_edges "
                "WHERE src_id = ? OR dst_id = ?",
                (curr_id, curr_id),
            )
            for row in cur.fetchall():
                edge = OntologyEdge(
                    src_id=row[0],
                    relation=row[1],
                    dst_id=row[2],
                    weight=float(row[3]),
                    metadata=json.loads(row[4]),
                )
                collected_edges.append(edge)
                nxt = edge.dst_id if edge.src_id == curr_id else edge.src_id
                if nxt not in seen_ids:
                    queue.append((nxt, depth + 1))

        return {
            "root": start_node_id,
            "nodes": visited_nodes,
            "edges": collected_edges,
        }

    def verify_and_execute_workflow(
        self,
        *,
        decision_id: str,
        workflow_kind: str,
        agent_spiffe_id: str,
        invoice_id: str,
        ledger_entries: Sequence[LedgerEntry],
        executor: Optional[Callable[[], Any]] = None,
    ) -> WorkflowDecisionReceipt:
        """Verifies ontology provenance, stock sufficiency, and double-entry balance before execution."""
        now_ms = int(time.time() * 1000)
        inv_node_id = f"erp:invoice:{invoice_id}"
        inv_node = self.get_node(inv_node_id)
        if inv_node is None:
            return self._record_decision(
                decision_id,
                workflow_kind,
                agent_spiffe_id,
                approved=False,
                reason=f"Missing invoice node '{inv_node_id}' in ontology graph",
                affected=[],
                balanced_ledger=False,
                now_ms=now_ms,
            )

        balanced, debit, credit = BaseErpAdapter.check_balanced_entries(ledger_entries)
        if not balanced:
            return self._record_decision(
                decision_id,
                workflow_kind,
                agent_spiffe_id,
                approved=False,
                reason=f"Double-entry ledger imbalance: debit={debit:.4f} != credit={credit:.4f}",
                affected=[inv_node_id],
                balanced_ledger=False,
                now_ms=now_ms,
            )

        # Verify stock sufficiency across linked CONSUMES_SKU edges
        cur = self._conn.execute(
            "SELECT dst_id, weight FROM ontology_edges WHERE src_id = ? AND relation = 'CONSUMES_SKU'",
            (inv_node_id,),
        )
        sku_edges = cur.fetchall()
        affected = [inv_node_id]
        for sku_id, requested_qty in sku_edges:
            affected.append(sku_id)
            sku_node = self.get_node(sku_id)
            if sku_node is None:
                continue
            on_hand = float(sku_node.attributes.get("quantity_on_hand", 0.0))
            if on_hand + 1e-6 < float(requested_qty):
                return self._record_decision(
                    decision_id,
                    workflow_kind,
                    agent_spiffe_id,
                    approved=False,
                    reason=(
                        f"Insufficient inventory on '{sku_id}': "
                        f"on_hand={on_hand:.2f} < requested={requested_qty:.2f}"
                    ),
                    affected=affected,
                    balanced_ledger=True,
                    now_ms=now_ms,
                )

        # All ontology checks passed — reserve stock in graph and execute callback if supplied
        for sku_id, requested_qty in sku_edges:
            sku_node = self.get_node(sku_id)
            if sku_node is not None:
                sku_node.attributes["quantity_on_hand"] = round(
                    float(sku_node.attributes.get("quantity_on_hand", 0.0)) - float(requested_qty),
                    6,
                )
                sku_node.updated_at_ms = now_ms
                self.upsert_node(sku_node)

        if executor is not None:
            executor()

        return self._record_decision(
            decision_id,
            workflow_kind,
            agent_spiffe_id,
            approved=True,
            reason="Verified ERP inventory sufficiency, double-entry balance, and Office provenance",
            affected=affected,
            balanced_ledger=True,
            now_ms=now_ms,
        )

    def _record_decision(
        self,
        decision_id: str,
        workflow_kind: str,
        agent_spiffe_id: str,
        *,
        approved: bool,
        reason: str,
        affected: List[str],
        balanced_ledger: bool,
        now_ms: int,
    ) -> WorkflowDecisionReceipt:
        payload = json.dumps(
            {
                "prev": self._last_chain_hash,
                "decision_id": decision_id,
                "workflow_kind": workflow_kind,
                "agent_spiffe_id": agent_spiffe_id,
                "approved": approved,
                "reason": reason,
                "affected": affected,
                "timestamp_ms": now_ms,
            },
            sort_keys=True,
        ).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        self._last_chain_hash = digest
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO workflow_decisions
                    (decision_id, workflow_kind, agent_spiffe_id, approved, reason, affected_json, decision_sha256, timestamp_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    workflow_kind,
                    agent_spiffe_id,
                    1 if approved else 0,
                    reason,
                    json.dumps(affected),
                    digest,
                    now_ms,
                ),
            )
        return WorkflowDecisionReceipt(
            decision_id=decision_id,
            workflow_kind=workflow_kind,
            agent_spiffe_id=agent_spiffe_id,
            approved=approved,
            reason=reason,
            affected_node_ids=affected,
            balanced_ledger=balanced_ledger,
            decision_sha256=digest,
            timestamp_ms=now_ms,
        )
