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

    def test_planetary_holographic_hdv_memory_relational_unbinding_and_zeroslop_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            graph = PlanetaryOntologyGraph(db_path=Path(tmp) / "holographic_ontology.db")

            # 1. Ingest ERP & Office ontology entities (automatically indexed as holographic triples)
            graph.ingest_erp_inventory(
                ErpProvider.SAP_S4HANA,
                [
                    InventoryItem(
                        sku="HGB-PHOTONIC-400",
                        warehouse="TOKYO-AZ1",
                        quantity_on_hand=64.0,
                        unit_cost=420.0,
                    ),
                ],
            )
            inv = InvoicePayload(
                invoice_id="INV-HOLO-9001",
                customer_id="CUST-ORBITAL-7",
                currency="USD",
                issue_date="2026-12-16",
                lines=[
                    InvoiceLine(
                        sku="HGB-PHOTONIC-400",
                        description="Photonic tensor interconnect",
                        quantity=4.0,
                        unit_price=650.0,
                    ),
                ],
            )
            inv_node_id = graph.ingest_erp_invoice(ErpProvider.SAP_S4HANA, inv)

            # Verify O(1) algebraic holographic unbinding of relational edges
            rel_hits = graph.holographic_relational_recall(inv_node_id, "CONSUMES_SKU", top_k=2)
            self.assertGreaterEqual(len(rel_hits), 1)
            self.assertEqual(rel_hits[0].memory_id, "erp:sku:HGB-PHOTONIC-400:TOKYO-AZ1")
            self.assertGreater(rel_hits[0].similarity, 0.25)

            # 2. Compress historical telemetry, code states, and cognitive outputs
            telem_payload = {
                "service": "hgb-npu-router",
                "cpu_temp_c": 61.4,
                "mem_psi_pct": 4.2,
                "zero_copy_shm_slots": 1024,
                "notes": "apache arrow shared memory cognitive tensor streaming " * 6,
            }
            r_telem = graph.ingest_historical_telemetry("evt-otel-1001", telem_payload)
            self.assertGreater(r_telem.compression_ratio, 1.1)

            code_src = "pub fn neural_causal_homeostatic_step(dt_s: f64) -> i32 { 0 }\n" * 8
            r_code = graph.ingest_code_state(
                "ast-gov-v3",
                "mojo/governance/pid_adaptive_governor.mojo",
                code_src,
                metadata={"phase": 1, "horizon_ms": 100},
            )
            self.assertLess(r_code.compressed_bytes, r_code.raw_bytes)

            r_cog = graph.ingest_cognitive_output(
                "cog-plan-77",
                "spiffe://hagibis.mesh/ns/core/sa/superintelligence",
                {
                    "strategy": "autopoietic_simd_unroll_4x",
                    "verified_chaos_gate": True,
                },
            )

            # Instant associative recall across compressed holographic states
            recall_hits = graph.holographic_associative_recall(
                "neural_causal_homeostatic_step pid_adaptive_governor",
                top_k=3,
            )
            self.assertGreaterEqual(len(recall_hits), 1)
            self.assertEqual(recall_hits[0].memory_id, r_code.memory_id)
            self.assertEqual(recall_hits[0].payload["source_code"], code_src)

            # 3. Inject near-duplicate semantic redundancy + zero-entropy slop and run zero-slop pruning
            base_words = graph.hdv.text_to_hdv(
                "cognitive_output spiffe://hagibis.mesh/ns/core/sa/superintelligence "
                + '{"strategy": "autopoietic_simd_unroll_4x", "verified_chaos_gate": true}'
            )
            near_dup_words = list(base_words)
            near_dup_words[0] ^= 0b111  # 3 flipped bits out of 2048 -> similarity > 0.99
            r_dup = graph.ingest_cognitive_output(
                "cog-plan-77-dup",
                "spiffe://hagibis.mesh/ns/core/sa/superintelligence",
                {"strategy": "autopoietic_simd_unroll_4x", "duplicate_retry": 2},
                override_hdv_words=near_dup_words,
            )
            r_slop = graph.ingest_historical_telemetry(
                "evt-degenerate-slop",
                {"noise": "zero_entropy"},
                override_hdv_words=[0] * graph.hdv.n_words,
            )

            prune_summary = graph.zeroslop_semantic_prune(redundancy_threshold=0.90)
            self.assertGreaterEqual(prune_summary.degenerate_slop_evicted, 1)
            self.assertGreaterEqual(prune_summary.folded_into_prototypes, 1)
            self.assertLess(prune_summary.active_after, prune_summary.total_before)

            # Verify full v5.0 holographic memory purification + lossless SHA-256 audit
            purify_report = graph.purify_holographic_memory_and_verify(redundancy_threshold=0.90)
            self.assertTrue(purify_report.all_archives_lossless_verified)
            self.assertGreaterEqual(purify_report.verified_record_count, 5)
            self.assertGreater(purify_report.aggregate_compression_ratio, 1.0)

            # 4. Verify 100% loss-free decompression for every historical record (kept, folded, and evicted)
            self.assertEqual(
                graph.decompress_holographic_memory(r_telem.memory_id)["telemetry"],
                telem_payload,
            )
            self.assertEqual(
                graph.decompress_holographic_memory(r_dup.memory_id)["output"]["duplicate_retry"],
                2,
            )
            self.assertEqual(
                graph.decompress_holographic_memory(r_slop.memory_id)["telemetry"]["noise"],
                "zero_entropy",
            )
            self.assertIsNotNone(graph.decompress_holographic_memory(r_cog.memory_id))


if __name__ == "__main__":
    unittest.main()
