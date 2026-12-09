#!/usr/bin/env python3
"""Unit tests for PlanetaryOntologyGraph uniting ERP Suite and Office 365 Graph."""

import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.erp_suite.base_adapter import (
    ErpProvider,
    InventoryItem,
    InvoiceLine,
    InvoicePayload,
    LedgerEntry,
)
from integrations.office365.office_graph_client import OfficeDocumentRef
from integrations.planetary_ontology_graph import PlanetaryOntologyGraph


class TestPlanetaryOntologyGraph(unittest.TestCase):
    def test_cross_domain_erp_office_linkage_and_verified_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            graph = PlanetaryOntologyGraph(db_path=Path(tmp) / "ontology.db")

            # 1. Ingest SAP & Odoo inventory
            graph.ingest_erp_inventory(
                ErpProvider.SAP_S4HANA,
                [
                    InventoryItem(sku="NPU-TILE-900", warehouse="MANILA-DC1", quantity_on_hand=25.0, unit_cost=120.0),
                ],
            )
            graph.ingest_erp_inventory(
                ErpProvider.ODOO,
                [
                    InventoryItem(sku="WASM-EDGE-BOX", warehouse="EU-WEST-2", quantity_on_hand=10.0, unit_cost=300.0),
                ],
            )

            # 2. Ingest NetSuite invoice consuming SAP SKU
            inv = InvoicePayload(
                invoice_id="INV-2026-0042",
                customer_id="CUST-PLANET-01",
                currency="USD",
                issue_date="2026-12-09",
                lines=[
                    InvoiceLine(sku="NPU-TILE-900", description="Edge NPU tiles", quantity=5.0, unit_price=180.0),
                ],
            )
            inv_id = graph.ingest_erp_invoice(ErpProvider.ORACLE_NETSUITE, inv)

            # 3. Ingest Office 365 Word board spec referencing the invoice & SKU
            edges = graph.ingest_office_document(
                OfficeDocumentRef(
                    document_id="doc-capex-q4",
                    title="Q4 Capex Approval for INV-2026-0042",
                    app="word",
                    etag="etag-v3",
                    version=3,
                    content="Approve allocation of NPU-TILE-900 units for CUST-PLANET-01.",
                )
            )
            self.assertGreaterEqual(len(edges), 2)

            neighborhood = graph.query_neighborhood("office365:doc:doc-capex-q4", max_hops=2)
            self.assertIn(inv_id, neighborhood["nodes"])

            # 4. Reject unbalanced double-entry ledger workflow
            unbalanced_receipt = graph.verify_and_execute_workflow(
                decision_id="dec-unbalanced",
                workflow_kind="allocate_and_post",
                agent_spiffe_id="spiffe://hagibis.mesh/ns/erp/sa/planner-0",
                invoice_id="INV-2026-0042",
                ledger_entries=[
                    LedgerEntry(entry_id="le-1", account_code="1200", debit=900.0, credit=0.0, currency="USD", posting_date="2026-12-09"),
                    LedgerEntry(entry_id="le-2", account_code="4000", debit=0.0, credit=500.0, currency="USD", posting_date="2026-12-09"),
                ],
            )
            self.assertFalse(unbalanced_receipt.approved)
            self.assertFalse(unbalanced_receipt.balanced_ledger)

            # 5. Approve balanced double-entry workflow and decrement SKU stock in graph
            executed = []
            approved_receipt = graph.verify_and_execute_workflow(
                decision_id="dec-balanced",
                workflow_kind="allocate_and_post",
                agent_spiffe_id="spiffe://hagibis.mesh/ns/erp/sa/planner-0",
                invoice_id="INV-2026-0042",
                ledger_entries=[
                    LedgerEntry(entry_id="le-3", account_code="1200", debit=900.0, credit=0.0, currency="USD", posting_date="2026-12-09", reference="INV-2026-0042"),
                    LedgerEntry(entry_id="le-4", account_code="4000", debit=0.0, credit=900.0, currency="USD", posting_date="2026-12-09", reference="INV-2026-0042"),
                ],
                executor=lambda: executed.append("committed"),
            )
            self.assertTrue(approved_receipt.approved)
            self.assertTrue(approved_receipt.balanced_ledger)
            self.assertEqual(executed, ["committed"])

            sku_node = graph.get_node("erp:sku:NPU-TILE-900:MANILA-DC1")
            self.assertIsNotNone(sku_node)
            self.assertAlmostEqual(sku_node.attributes["quantity_on_hand"], 20.0)


if __name__ == "__main__":
    unittest.main()
