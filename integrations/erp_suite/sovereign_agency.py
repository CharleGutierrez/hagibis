#!/usr/bin/env python3
"""Sovereign Planetary Agency Engine — Active Cognitive Enterprise Orchestration.

Elevates Odoo, SAP S/4HANA, Oracle APEX ORDS, and Microsoft 365 connectors from
passive bridges into Ed25519-authenticated active cognitive nodes with recursive
authorization, counterfactual shadow-graph simulation, adversarial invariant
self-testing, mathematical double-entry & stock resilience, and Merkle-attested
execution receipts.
"""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from integrations.enterprise_bus import (
    EnterpriseBusEvent,
    RecursiveAuthorizationAuthority,
    RecursiveAuthorizationChain,
    UnifiedEnterpriseEventBus,
)
from integrations.erp_suite.base_adapter import (
    BaseErpAdapter,
    ErpProvider,
    ErpValidationError,
    InventoryItem,
    InvoiceLine,
    InvoicePayload,
    LedgerEntry,
    WasmErpConnectorRuntime,
)
from integrations.erp_suite.netsuite_connector import NetSuiteConnector
from integrations.erp_suite.odoo_connector import OdooConnector
from integrations.erp_suite.resilience_wrapper import ErpPidGovernor, compute_idempotency_key
from integrations.erp_suite.sap_netweaver_connector import SapNetWeaverConnector
from integrations.office365.office_graph_client import (
    OfficeApp,
    OfficeDocumentRef,
    OfficeJsCommand,
)
from integrations.office365.office_sync_service import Office365SyncService
from integrations.oracle_apex.ords_client import OracleApexOrdsClient
from integrations.planetary_ontology_graph import (
    OntologyEdge,
    OntologyNode,
    PlanetaryOntologyGraph,
)


def _compute_merkle_root_sha256(leaf_hashes: Sequence[str]) -> str:
    if not leaf_hashes:
        return hashlib.sha256(b"hagibis-empty-merkle-v3").hexdigest()
    level = [h.lower() for h in leaf_hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        next_level: List[str] = []
        for idx in range(0, len(level), 2):
            combined = f"{level[idx]}:{level[idx + 1]}".encode("utf-8")
            next_level.append(hashlib.sha256(combined).hexdigest())
        level = next_level
    return level[0]


@dataclass
class StrategicEnterpriseWorkflow:
    """Cross-enterprise strategic workflow spanning Odoo, SAP, Oracle APEX, and Microsoft 365."""

    workflow_id: str
    title: str
    sku: str
    warehouse: str
    quantity: float
    unit_price: float
    currency: str
    customer_id: str
    company_code: str
    invoice_id: str
    ledger_entries: List[LedgerEntry]
    office_document_id: str
    office_memo_title: str
    office_memo_content: str
    apex_workflow_name: str = "hagibis_sovereign_capex_settlement"
    target_environments: Tuple[str, ...] = ("odoo", "sap_s4hana", "oracle_apex", "office365")

    @property
    def total_financial_exposure(self) -> float:
        return round(float(self.quantity) * float(self.unit_price), 6)


@dataclass(frozen=True)
class NodeExecutionReceipt:
    node_id: str
    environment: str
    spiffe_id: str
    operation: str
    status: str
    queued_offline: bool
    idempotency_key: str
    traceparent: str
    details: Dict[str, Any]
    receipt_sha256: str
    node_public_key_hex: str
    node_ed25519_signature_hex: str

    @staticmethod
    def canonical_bytes(
        *,
        node_id: str,
        environment: str,
        spiffe_id: str,
        operation: str,
        status: str,
        queued_offline: bool,
        idempotency_key: str,
        traceparent: str,
        details: Dict[str, Any],
    ) -> bytes:
        body = {
            "node_id": node_id,
            "environment": environment,
            "spiffe_id": spiffe_id,
            "operation": operation,
            "status": status,
            "queued_offline": bool(queued_offline),
            "idempotency_key": idempotency_key,
            "traceparent": traceparent,
            "details": details,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def verify_signature(self) -> bool:
        raw = self.canonical_bytes(
            node_id=self.node_id,
            environment=self.environment,
            spiffe_id=self.spiffe_id,
            operation=self.operation,
            status=self.status,
            queued_offline=self.queued_offline,
            idempotency_key=self.idempotency_key,
            traceparent=self.traceparent,
            details=self.details,
        )
        if hashlib.sha256(raw).hexdigest() != self.receipt_sha256:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.node_public_key_hex))
            pub.verify(bytes.fromhex(self.node_ed25519_signature_hex), raw)
            return True
        except (ValueError, InvalidSignature):
            return False


@dataclass
class WorkflowSimulationReport:
    workflow_id: str
    passed: bool
    reason: str
    balanced_ledger: bool
    total_debit: float
    total_credit: float
    projected_remaining_stock: float
    pid_governor_allowed: bool
    pid_control_signal: float
    healthy_environments: List[str]
    external_mutations: int = 0


@dataclass
class WorkflowAdversarialTestReport:
    workflow_id: str
    passed: bool
    unbalanced_perturbation_rejected: bool
    stock_underflow_rejected: bool
    ssrf_guard_verified: bool
    idempotency_determinism_verified: bool
    diagnostics: List[str] = field(default_factory=list)


@dataclass
class SovereignExecutionAttestation:
    attestation_id: str
    workflow_id: str
    approved: bool
    reason: str
    authorization_chain_depth: int
    leaf_grant_sha256: str
    ontology_decision_sha256: str
    holographic_memory_id: str
    simulation_passed: bool
    adversarial_tests_passed: bool
    environment_receipts: Dict[str, NodeExecutionReceipt]
    merkle_root_sha256: str
    signer_spiffe_id: str
    signer_public_key_hex: str
    superintelligence_signature_hex: str
    timestamp_ms: int

    def canonical_attestation_bytes(self) -> bytes:
        body = {
            "attestation_id": self.attestation_id,
            "workflow_id": self.workflow_id,
            "approved": self.approved,
            "authorization_chain_depth": self.authorization_chain_depth,
            "leaf_grant_sha256": self.leaf_grant_sha256,
            "ontology_decision_sha256": self.ontology_decision_sha256,
            "holographic_memory_id": self.holographic_memory_id,
            "merkle_root_sha256": self.merkle_root_sha256,
            "signer_spiffe_id": self.signer_spiffe_id,
            "timestamp_ms": self.timestamp_ms,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def verify_cryptographic_proof(self) -> bool:
        for env_key, receipt in self.environment_receipts.items():
            if receipt.environment != env_key or not receipt.verify_signature():
                return False
        ordered_leaves = [
            self.leaf_grant_sha256,
            self.ontology_decision_sha256,
            *(
                self.environment_receipts[k].receipt_sha256
                for k in sorted(self.environment_receipts.keys())
            ),
        ]
        if _compute_merkle_root_sha256(ordered_leaves) != self.merkle_root_sha256:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.signer_public_key_hex))
            pub.verify(
                bytes.fromhex(self.superintelligence_signature_hex),
                self.canonical_attestation_bytes(),
            )
            return True
        except (ValueError, InvalidSignature):
            return False


class ActiveCognitiveEnterpriseNode:
    """Wraps an enterprise connector with autonomous cognitive state, bus telemetry, and Ed25519 signing."""

    def __init__(
        self,
        *,
        node_id: str,
        environment: str,
        connector: Any,
        event_bus: UnifiedEnterpriseEventBus,
        capabilities: Sequence[str],
    ) -> None:
        self.node_id = node_id
        self.environment = environment.strip().lower()
        self.connector = connector
        self.event_bus = event_bus
        self.authority = RecursiveAuthorizationAuthority(
            f"spiffe://hagibis.mesh/ns/enterprise/sa/{self.node_id}"
        )
        self.directives_received: List[str] = []
        self.registration = self.event_bus.register_cognitive_node(
            node_id=self.node_id,
            spiffe_id=self.authority.spiffe_id,
            environment=self.environment,
            public_key_hex=self.authority.public_key_hex,
            capabilities=capabilities,
            handler=self._on_sovereign_directive,
        )

    def _on_sovereign_directive(self, event: EnterpriseBusEvent) -> None:
        self.directives_received.append(f"{event.topic}:{event.entity_id}")

    def sign_execution_receipt(
        self,
        *,
        operation: str,
        status: str,
        queued_offline: bool,
        idempotency_key: str,
        traceparent: str,
        details: Dict[str, Any],
    ) -> NodeExecutionReceipt:
        raw = NodeExecutionReceipt.canonical_bytes(
            node_id=self.node_id,
            environment=self.environment,
            spiffe_id=self.authority.spiffe_id,
            operation=operation,
            status=status,
            queued_offline=queued_offline,
            idempotency_key=idempotency_key,
            traceparent=traceparent,
            details=details,
        )
        digest = hashlib.sha256(raw).hexdigest()
        sig = self.authority.sign_bytes(raw)
        return NodeExecutionReceipt(
            node_id=self.node_id,
            environment=self.environment,
            spiffe_id=self.authority.spiffe_id,
            operation=operation,
            status=status,
            queued_offline=queued_offline,
            idempotency_key=idempotency_key,
            traceparent=traceparent,
            details=details,
            receipt_sha256=digest,
            node_public_key_hex=self.authority.public_key_hex,
            node_ed25519_signature_hex=sig,
        )


class SovereignPlanetaryAgencyEngine:
    """Autonomous Super Intelligence coordinator across Odoo, SAP S/4HANA, Oracle NetSuite,
    Oracle APEX ORDS & Microsoft 365."""

    def __init__(
        self,
        *,
        ontology_graph: PlanetaryOntologyGraph,
        event_bus: UnifiedEnterpriseEventBus,
        odoo_connector: OdooConnector,
        sap_connector: SapNetWeaverConnector,
        apex_client: OracleApexOrdsClient,
        office365_service: Office365SyncService,
        netsuite_connector: Optional[NetSuiteConnector] = None,
        trusted_root_public_key_hex: Optional[str] = None,
    ) -> None:
        self.graph = ontology_graph
        self.bus = event_bus
        self.trusted_root_public_key_hex = trusted_root_public_key_hex
        self.agency_authority = RecursiveAuthorizationAuthority(
            "spiffe://hagibis.mesh/ns/sovereign/sa/planetary-agency-core"
        )
        self.pid_governor = ErpPidGovernor()
        self.wasm_runtime = WasmErpConnectorRuntime()

        self.odoo_node = ActiveCognitiveEnterpriseNode(
            node_id="cog-odoo-erp",
            environment="odoo",
            connector=odoo_connector,
            event_bus=event_bus,
            capabilities=("inventory_sync", "invoice_ledger", "simulate"),
        )
        self.sap_node = ActiveCognitiveEnterpriseNode(
            node_id="cog-sap-s4hana",
            environment="sap_s4hana",
            connector=sap_connector,
            event_bus=event_bus,
            capabilities=("odata_billing", "gl_reconcile", "simulate"),
        )
        self.apex_node = ActiveCognitiveEnterpriseNode(
            node_id="cog-oracle-apex",
            environment="oracle_apex",
            connector=apex_client,
            event_bus=event_bus,
            capabilities=("ords_workflow_trigger", "outbox_dlq", "simulate"),
        )
        self.office_node = ActiveCognitiveEnterpriseNode(
            node_id="cog-office365-graph",
            environment="office365",
            connector=office365_service,
            event_bus=event_bus,
            capabilities=("document_provenance", "diff_vector_sync", "simulate"),
        )
        self.nodes: Dict[str, ActiveCognitiveEnterpriseNode] = {
            "odoo": self.odoo_node,
            "sap_s4hana": self.sap_node,
            "oracle_apex": self.apex_node,
            "office365": self.office_node,
        }
        self.netsuite_node: Optional[ActiveCognitiveEnterpriseNode] = None
        if netsuite_connector is not None:
            self.netsuite_node = ActiveCognitiveEnterpriseNode(
                node_id="cog-oracle-netsuite",
                environment="oracle_netsuite",
                connector=netsuite_connector,
                event_bus=event_bus,
                capabilities=("suitetalk_invoice", "suiteql_ledger", "tba_oauth_hmac", "simulate"),
            )
            self.nodes["oracle_netsuite"] = self.netsuite_node
            self.graph.register_erp_connector(netsuite_connector)

        self.graph.register_erp_connector(odoo_connector)
        self.graph.register_erp_connector(sap_connector)

    def _clone_shadow_ontology(self) -> PlanetaryOntologyGraph:
        shadow = PlanetaryOntologyGraph(db_path=None)
        for node in self.graph.list_nodes():
            shadow.upsert_node(
                OntologyNode(
                    node_id=node.node_id,
                    node_type=node.node_type,
                    domain=node.domain,
                    label=node.label,
                    attributes=dict(node.attributes),
                    updated_at_ms=node.updated_at_ms,
                )
            )
        cur = self.graph._conn.execute(
            "SELECT src_id, relation, dst_id, weight, metadata_json FROM ontology_edges"
        )
        for src_id, relation, dst_id, weight, meta_json in cur.fetchall():
            shadow.upsert_edge(
                OntologyEdge(
                    src_id=src_id,
                    relation=relation,
                    dst_id=dst_id,
                    weight=float(weight),
                    metadata=json.loads(meta_json),
                )
            )
        return shadow

    def _build_invoice_payload(self, wf: StrategicEnterpriseWorkflow) -> InvoicePayload:
        idem = compute_idempotency_key(
            "sap_s4hana",
            "post_invoice",
            wf.invoice_id,
            {
                "workflow_id": wf.workflow_id,
                "invoice_id": wf.invoice_id,
                "sku": wf.sku,
                "qty": wf.quantity,
                "unit_price": wf.unit_price,
            },
        )
        return InvoicePayload(
            invoice_id=wf.invoice_id,
            customer_id=wf.customer_id,
            currency=wf.currency,
            issue_date="2026-12-16",
            company_code=wf.company_code,
            idempotency_key=idem,
            lines=[
                InvoiceLine(
                    sku=wf.sku,
                    description=wf.title,
                    quantity=wf.quantity,
                    unit_price=wf.unit_price,
                )
            ],
        )

    def simulate_strategic_workflow(
        self,
        workflow: StrategicEnterpriseWorkflow,
        auth_chain: RecursiveAuthorizationChain,
    ) -> WorkflowSimulationReport:
        """Counterfactual shadow-graph simulation with zero external mutations."""
        ok_auth, auth_reason = self.bus.verify_recursive_grant(
            auth_chain,
            required_action="simulate",
            required_environments=workflow.target_environments,
            financial_amount=workflow.total_financial_exposure,
            trusted_root_public_key_hex=self.trusted_root_public_key_hex,
        )
        if not ok_auth:
            return WorkflowSimulationReport(
                workflow_id=workflow.workflow_id,
                passed=False,
                reason=f"Simulation authorization denied: {auth_reason}",
                balanced_ledger=False,
                total_debit=0.0,
                total_credit=0.0,
                projected_remaining_stock=0.0,
                pid_governor_allowed=False,
                pid_control_signal=0.0,
                healthy_environments=[],
                external_mutations=0,
            )

        shadow = self._clone_shadow_ontology()
        inv_payload = self._build_invoice_payload(workflow)
        shadow.ingest_erp_invoice(ErpProvider.SAP_S4HANA, inv_payload)
        balanced, debit, credit = BaseErpAdapter.check_balanced_entries(workflow.ledger_entries)

        receipt = shadow.verify_and_execute_workflow(
            decision_id=f"sim-{workflow.workflow_id}",
            workflow_kind="sovereign_counterfactual_simulation",
            agent_spiffe_id=auth_chain.leaf.delegate_spiffe_id,
            invoice_id=workflow.invoice_id,
            ledger_entries=workflow.ledger_entries,
        )

        sku_id = f"erp:sku:{workflow.sku}:{workflow.warehouse}"
        sku_node = shadow.get_node(sku_id)
        rem_stock = float(sku_node.attributes.get("quantity_on_hand", 0.0)) if sku_node else 0.0

        pid_dec = self.pid_governor.evaluate("sovereign_planetary_agency")
        healthy_envs = [env for env in workflow.target_environments if env in self.nodes]
        passed = bool(receipt.approved and balanced and pid_dec.allow_execution)

        return WorkflowSimulationReport(
            workflow_id=workflow.workflow_id,
            passed=passed,
            reason=receipt.reason if passed else f"Simulation rejected: {receipt.reason}",
            balanced_ledger=balanced,
            total_debit=debit,
            total_credit=credit,
            projected_remaining_stock=rem_stock,
            pid_governor_allowed=pid_dec.allow_execution,
            pid_control_signal=pid_dec.pid_output,
            healthy_environments=healthy_envs,
            external_mutations=0,
        )

    def test_strategic_workflow(
        self,
        workflow: StrategicEnterpriseWorkflow,
        auth_chain: RecursiveAuthorizationChain,
    ) -> WorkflowAdversarialTestReport:
        """Autonomously synthesizes & runs adversarial double-entry, stock, SSRF, and idempotency invariants."""
        ok_auth, auth_reason = self.bus.verify_recursive_grant(
            auth_chain,
            required_action="test",
            required_environments=workflow.target_environments,
            financial_amount=workflow.total_financial_exposure,
            trusted_root_public_key_hex=self.trusted_root_public_key_hex,
        )
        if not ok_auth:
            return WorkflowAdversarialTestReport(
                workflow_id=workflow.workflow_id,
                passed=False,
                unbalanced_perturbation_rejected=False,
                stock_underflow_rejected=False,
                ssrf_guard_verified=False,
                idempotency_determinism_verified=False,
                diagnostics=[f"Test authorization denied: {auth_reason}"],
            )

        diagnostics: List[str] = []

        # 1. Perturb ledger by +0.01 credit -> must deterministically fail double-entry verification
        shadow_unbal = self._clone_shadow_ontology()
        shadow_unbal.ingest_erp_invoice(ErpProvider.SAP_S4HANA, self._build_invoice_payload(workflow))
        perturbed_ledger = [
            LedgerEntry(
                entry_id=e.entry_id,
                account_code=e.account_code,
                debit=e.debit,
                credit=e.credit + (0.01 if idx == 0 else 0.0),
                currency=e.currency,
                posting_date=e.posting_date,
                reference=e.reference,
            )
            for idx, e in enumerate(workflow.ledger_entries)
        ]
        r_unbal = shadow_unbal.verify_and_execute_workflow(
            decision_id=f"test-unbal-{workflow.workflow_id}",
            workflow_kind="adversarial_ledger_perturbation",
            agent_spiffe_id=auth_chain.leaf.delegate_spiffe_id,
            invoice_id=workflow.invoice_id,
            ledger_entries=perturbed_ledger,
        )
        unbalanced_rejected = not r_unbal.approved
        diagnostics.append(f"unbalanced_perturbation_rejected={unbalanced_rejected}")

        # 2. Perturb invoice quantity above available warehouse stock -> must fail stock conservation
        shadow_underflow = self._clone_shadow_ontology()
        sku_id = f"erp:sku:{workflow.sku}:{workflow.warehouse}"
        sku_node = shadow_underflow.get_node(sku_id)
        avail = float(sku_node.attributes.get("quantity_on_hand", 0.0)) if sku_node else 0.0
        overflow_inv = InvoicePayload(
            invoice_id=f"{workflow.invoice_id}-OVERFLOW",
            customer_id=workflow.customer_id,
            currency=workflow.currency,
            issue_date="2026-12-16",
            company_code=workflow.company_code,
            lines=[
                InvoiceLine(
                    sku=workflow.sku,
                    description="Adversarial stock overflow probe",
                    quantity=avail + 100.0,
                    unit_price=workflow.unit_price,
                )
            ],
        )
        shadow_underflow.ingest_erp_invoice(ErpProvider.SAP_S4HANA, overflow_inv)
        r_underflow = shadow_underflow.verify_and_execute_workflow(
            decision_id=f"test-underflow-{workflow.workflow_id}",
            workflow_kind="adversarial_stock_underflow",
            agent_spiffe_id=auth_chain.leaf.delegate_spiffe_id,
            invoice_id=overflow_inv.invoice_id,
            ledger_entries=workflow.ledger_entries,
        )
        stock_underflow_rejected = not r_underflow.approved
        diagnostics.append(f"stock_underflow_rejected={stock_underflow_rejected}")

        # 3. Verify Wasm SSRF boundary blocks cloud metadata IMDS endpoint
        ssrf_blocked = False
        try:
            self.wasm_runtime.execute_codec(
                provider="sap_s4hana",
                allowed_url="http://127.0.0.1:8080",
                target_url="http://169.254.169.254:80/latest/meta-data/",
                payload_bytes=b"{}",
                allow_private_loopback=True,
            )
        except ErpValidationError:
            ssrf_blocked = True
        diagnostics.append(f"ssrf_guard_verified={ssrf_blocked}")

        # 4. Verify idempotency key determinism across canonical key reorderings
        k1 = compute_idempotency_key("odoo", "sync_inventory", workflow.sku, {"a": 1, "b": [2, 3]})
        k2 = compute_idempotency_key("odoo", "sync_inventory", workflow.sku, {"b": [2, 3], "a": 1})
        idem_ok = k1 == k2 and len(k1) >= 16
        diagnostics.append(f"idempotency_determinism_verified={idem_ok}")

        passed = unbalanced_rejected and stock_underflow_rejected and ssrf_blocked and idem_ok
        return WorkflowAdversarialTestReport(
            workflow_id=workflow.workflow_id,
            passed=passed,
            unbalanced_perturbation_rejected=unbalanced_rejected,
            stock_underflow_rejected=stock_underflow_rejected,
            ssrf_guard_verified=ssrf_blocked,
            idempotency_determinism_verified=idem_ok,
            diagnostics=diagnostics,
        )

    async def execute_strategic_workflow(
        self,
        workflow: StrategicEnterpriseWorkflow,
        auth_chain: RecursiveAuthorizationChain,
        *,
        require_pre_simulation_and_tests: bool = True,
    ) -> SovereignExecutionAttestation:
        """Executes a verified strategic workflow across Odoo, SAP, Oracle APEX & Microsoft 365."""
        now_ms = int(time.time() * 1000)
        att_id = f"att-{uuid.uuid4().hex[:16]}"
        traceparent = f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01"

        ok_auth, auth_reason = self.bus.verify_recursive_grant(
            auth_chain,
            required_action="execute",
            required_environments=workflow.target_environments,
            financial_amount=workflow.total_financial_exposure,
            trusted_root_public_key_hex=self.trusted_root_public_key_hex,
        )
        if not ok_auth:
            return self._build_rejected_attestation(
                att_id,
                workflow,
                auth_chain,
                reason=f"Execution authorization denied: {auth_reason}",
                sim_ok=False,
                test_ok=False,
                now_ms=now_ms,
            )

        sim_ok = True
        test_ok = True
        if require_pre_simulation_and_tests:
            sim_rep = self.simulate_strategic_workflow(workflow, auth_chain)
            sim_ok = sim_rep.passed
            if not sim_ok:
                return self._build_rejected_attestation(
                    att_id,
                    workflow,
                    auth_chain,
                    reason=sim_rep.reason,
                    sim_ok=False,
                    test_ok=False,
                    now_ms=now_ms,
                )
            test_rep = self.test_strategic_workflow(workflow, auth_chain)
            test_ok = test_rep.passed
            if not test_ok:
                return self._build_rejected_attestation(
                    att_id,
                    workflow,
                    auth_chain,
                    reason=f"Adversarial self-test failed: {test_rep.diagnostics}",
                    sim_ok=True,
                    test_ok=False,
                    now_ms=now_ms,
                )

        # Broadcast cognitive coordination intent on UnifiedEnterpriseEventBus
        await self.bus.publish_async(
            EnterpriseBusEvent(
                topic="sovereign.broadcast.workflow_commit",
                domain="erp",
                provider="sovereign_agency",
                operation="workflow_commit",
                entity_id=workflow.workflow_id,
                status_ok=True,
                duration_ms=0.25,
                traceparent=traceparent,
                payload={"environments": list(workflow.target_environments)},
            )
        )

        # Commit ontological reservation & provenance first
        inv_payload = self._build_invoice_payload(workflow)
        self.graph.ingest_erp_invoice(ErpProvider.SAP_S4HANA, inv_payload)
        self.graph.ingest_ledger_entries(ErpProvider.SAP_S4HANA, workflow.ledger_entries)
        ont_receipt = self.graph.verify_and_execute_workflow(
            decision_id=f"exec-{workflow.workflow_id}",
            workflow_kind="sovereign_planetary_execution",
            agent_spiffe_id=auth_chain.leaf.delegate_spiffe_id,
            invoice_id=workflow.invoice_id,
            ledger_entries=workflow.ledger_entries,
        )
        if not ont_receipt.approved:
            return self._build_rejected_attestation(
                att_id,
                workflow,
                auth_chain,
                reason=ont_receipt.reason,
                sim_ok=sim_ok,
                test_ok=test_ok,
                now_ms=now_ms,
            )

        sku_node = self.graph.get_node(f"erp:sku:{workflow.sku}:{workflow.warehouse}")
        remaining_qty = (
            float(sku_node.attributes.get("quantity_on_hand", 0.0)) if sku_node else 0.0
        )

        env_receipts: Dict[str, NodeExecutionReceipt] = {}

        # 1. Odoo Active Cognitive Node: synchronize post-allocation warehouse stock
        odoo_conn: OdooConnector = self.odoo_node.connector
        odoo_item = InventoryItem(
            sku=workflow.sku,
            warehouse=workflow.warehouse,
            quantity_on_hand=remaining_qty,
            unit_cost=workflow.unit_price,
            currency=workflow.currency,
            updated_at="2026-12-16T00:00:00Z",
        )
        odoo_res = await odoo_conn.sync_inventory([odoo_item])
        env_receipts["odoo"] = self.odoo_node.sign_execution_receipt(
            operation="sync_inventory",
            status=odoo_res.status,
            queued_offline=(odoo_res.status == "queued_offline"),
            idempotency_key=odoo_res.idempotency_key or compute_idempotency_key(
                "odoo",
                "sync_inventory",
                workflow.sku,
                {"wf": workflow.workflow_id, "qty": remaining_qty},
            ),
            traceparent=odoo_res.traceparent or traceparent,
            details={"sku": workflow.sku, "remaining_qty": remaining_qty},
        )

        # 2. SAP S/4HANA Active Cognitive Node: post balanced billing invoice
        sap_conn: SapNetWeaverConnector = self.sap_node.connector
        sap_res = await sap_conn.post_invoice(inv_payload)
        env_receipts["sap_s4hana"] = self.sap_node.sign_execution_receipt(
            operation="post_invoice",
            status=sap_res.status,
            queued_offline=(sap_res.status == "queued_offline"),
            idempotency_key=inv_payload.idempotency_key or "",
            traceparent=sap_res.traceparent or traceparent,
            details={
                "invoice_id": workflow.invoice_id,
                "exposure": workflow.total_financial_exposure,
            },
        )

        # 2b. Oracle NetSuite Active Cognitive Node (when configured or requested in target_environments)
        if self.netsuite_node is not None and "oracle_netsuite" in workflow.target_environments:
            ns_conn: NetSuiteConnector = self.netsuite_node.connector
            ns_inv_idem = compute_idempotency_key(
                "oracle_netsuite",
                "post_invoice",
                workflow.invoice_id,
                {"workflow_id": workflow.workflow_id, "exposure": workflow.total_financial_exposure},
            )
            ns_inv = InvoicePayload(
                invoice_id=workflow.invoice_id,
                customer_id=workflow.customer_id,
                currency=workflow.currency,
                issue_date=inv_payload.issue_date,
                company_code=workflow.company_code,
                idempotency_key=ns_inv_idem,
                lines=inv_payload.lines,
            )
            ns_res = await ns_conn.post_invoice(ns_inv)
            env_receipts["oracle_netsuite"] = self.netsuite_node.sign_execution_receipt(
                operation="post_invoice",
                status=ns_res.status,
                queued_offline=(ns_res.status == "queued_offline"),
                idempotency_key=ns_inv_idem,
                traceparent=ns_res.traceparent or traceparent,
                details={
                    "invoice_id": workflow.invoice_id,
                    "protocol_mode": ns_conn.mode,
                    "account_id": ns_conn.account_id,
                },
            )

        # 3. Oracle APEX ORDS Active Cognitive Node: trigger enterprise settlement workflow
        apex_conn: OracleApexOrdsClient = self.apex_node.connector
        apex_idem = compute_idempotency_key(
            "oracle_apex",
            "trigger_power_workflow",
            workflow.workflow_id,
            {"workflow_id": workflow.workflow_id, "invoice_id": workflow.invoice_id},
        )
        apex_res = apex_conn.trigger_power_workflow(
            {
                "workflow_name": workflow.apex_workflow_name,
                "correlation_id": workflow.workflow_id,
                "invoice_id": workflow.invoice_id,
                "amount": workflow.total_financial_exposure,
                "currency": workflow.currency,
                "ontology_decision_sha256": ont_receipt.decision_sha256,
            },
            parent_traceparent=traceparent,
        )
        apex_status = "ok" if apex_res.get("ok") else (
            "queued_offline" if apex_res.get("queued_offline") else "degraded"
        )
        env_receipts["oracle_apex"] = self.apex_node.sign_execution_receipt(
            operation="trigger_power_workflow",
            status=apex_status,
            queued_offline=bool(apex_res.get("queued_offline")),
            idempotency_key=apex_idem,
            traceparent=str(apex_res.get("traceparent") or traceparent),
            details={
                "workflow_name": workflow.apex_workflow_name,
                "http_status": apex_res.get("http_status"),
            },
        )

        # 4. Microsoft 365 Active Cognitive Node: persist executive governance memo & link ontology
        o365_svc: Office365SyncService = self.office_node.connector
        o365_cmd = OfficeJsCommand(
            document_id=workflow.office_document_id,
            action="save",
            app=OfficeApp.WORD.value,
            title=workflow.office_memo_title,
            content=(
                f"{workflow.office_memo_content}\n"
                f"Invoice: {workflow.invoice_id} | SKU: {workflow.sku} | "
                f"Customer: {workflow.customer_id} | DecisionSHA256: {ont_receipt.decision_sha256}"
            ),
            author=auth_chain.leaf.delegate_spiffe_id,
        )
        o365_res = o365_svc.save_document(o365_cmd)
        self.graph.ingest_office_document(
            OfficeDocumentRef(
                document_id=o365_res.document_id,
                title=workflow.office_memo_title,
                app=OfficeApp.WORD.value,
                etag=o365_res.new_etag,
                version=o365_res.version,
                content=o365_res.resolved_content,
            )
        )
        o365_idem = compute_idempotency_key(
            "office365",
            "save_document",
            workflow.office_document_id,
            {"doc_id": workflow.office_document_id, "version": o365_res.version},
        )
        env_receipts["office365"] = self.office_node.sign_execution_receipt(
            operation="save_document",
            status="queued_offline" if o365_res.queued_offline else "ok",
            queued_offline=o365_res.queued_offline,
            idempotency_key=o365_idem,
            traceparent=o365_res.traceparent,
            details={
                "document_id": o365_res.document_id,
                "snapshot_id": o365_res.snapshot_id,
                "version": o365_res.version,
            },
        )

        # Archive lossless cognitive execution trace into holographic HDV knowledge graph
        holo_receipt = self.graph.ingest_cognitive_output(
            output_id=f"sovereign-{workflow.workflow_id}",
            agent_id=self.agency_authority.spiffe_id,
            output_payload={
                "workflow_id": workflow.workflow_id,
                "invoice_id": workflow.invoice_id,
                "exposure": workflow.total_financial_exposure,
                "environments": sorted(env_receipts.keys()),
                "ontology_decision_sha256": ont_receipt.decision_sha256,
            },
        )

        merkle_leaves = [
            auth_chain.leaf.grant_sha256,
            ont_receipt.decision_sha256,
            *(env_receipts[k].receipt_sha256 for k in sorted(env_receipts.keys())),
        ]
        merkle_root = _compute_merkle_root_sha256(merkle_leaves)

        attestation = SovereignExecutionAttestation(
            attestation_id=att_id,
            workflow_id=workflow.workflow_id,
            approved=True,
            reason="Executed across Odoo, SAP S/4HANA, Oracle APEX, and Microsoft 365 with Ed25519 Merkle proof",
            authorization_chain_depth=len(auth_chain.grants),
            leaf_grant_sha256=auth_chain.leaf.grant_sha256,
            ontology_decision_sha256=ont_receipt.decision_sha256,
            holographic_memory_id=holo_receipt.memory_id,
            simulation_passed=sim_ok,
            adversarial_tests_passed=test_ok,
            environment_receipts=env_receipts,
            merkle_root_sha256=merkle_root,
            signer_spiffe_id=self.agency_authority.spiffe_id,
            signer_public_key_hex=self.agency_authority.public_key_hex,
            superintelligence_signature_hex="",
            timestamp_ms=now_ms,
        )
        attestation.superintelligence_signature_hex = self.agency_authority.sign_bytes(
            attestation.canonical_attestation_bytes()
        )
        return attestation

    def _build_rejected_attestation(
        self,
        att_id: str,
        workflow: StrategicEnterpriseWorkflow,
        auth_chain: RecursiveAuthorizationChain,
        *,
        reason: str,
        sim_ok: bool,
        test_ok: bool,
        now_ms: int,
    ) -> SovereignExecutionAttestation:
        leaf_sha = auth_chain.leaf.grant_sha256 if auth_chain.grants else "0" * 64
        zero_ont = "0" * 64
        merkle_root = _compute_merkle_root_sha256([leaf_sha, zero_ont])
        att = SovereignExecutionAttestation(
            attestation_id=att_id,
            workflow_id=workflow.workflow_id,
            approved=False,
            reason=reason,
            authorization_chain_depth=len(auth_chain.grants),
            leaf_grant_sha256=leaf_sha,
            ontology_decision_sha256=zero_ont,
            holographic_memory_id="",
            simulation_passed=sim_ok,
            adversarial_tests_passed=test_ok,
            environment_receipts={},
            merkle_root_sha256=merkle_root,
            signer_spiffe_id=self.agency_authority.spiffe_id,
            signer_public_key_hex=self.agency_authority.public_key_hex,
            superintelligence_signature_hex="",
            timestamp_ms=now_ms,
        )
        att.superintelligence_signature_hex = self.agency_authority.sign_bytes(
            att.canonical_attestation_bytes()
        )
        return att
