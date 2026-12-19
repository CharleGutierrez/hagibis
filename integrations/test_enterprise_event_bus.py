#!/usr/bin/env python3
"""Tests for UnifiedEnterpriseEventBus & ZeroConfigTokenManager across ERP, Office 365 & Oracle APEX."""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.enterprise_bus import (  # noqa: E402
    EnterpriseBusEvent,
    RecursiveAuthorizationAuthority,
    RecursiveAuthorizationChain,
    UnifiedEnterpriseEventBus,
    ZeroConfigTokenManager,
)
from integrations.office365.office_graph_client import OfficeGraphConfig  # noqa: E402
from integrations.office365.office_sync_service import (  # noqa: E402
    OfficeSyncConfig,
    Office365SyncService,
)
from integrations.oracle_apex.ords_client import (  # noqa: E402
    OracleApexOrdsClient,
    OrdsClientConfig,
)
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.resilient_outbox import PersistentTransactionalOutbox  # noqa: E402


class UnifiedEnterpriseBusTests(unittest.TestCase):
    def test_zero_config_token_precedence_and_rotation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_tok_") as tmp:
            vault = Path(tmp) / "tokens.json"
            vault.write_text(
                json.dumps(
                    {
                        "office365": {"bearer_token": "vault-o365-tok"},
                        "oracle_apex": "vault-apex-tok",
                    }
                ),
                encoding="utf-8",
            )
            tm = ZeroConfigTokenManager(token_file=vault, cache_ttl_secs=60.0)

            # 1. Explicit always wins
            b_exp = tm.resolve("office365", explicit_bearer="explicit-tok")
            self.assertEqual(b_exp.bearer_token, "explicit-tok")
            self.assertEqual(b_exp.source, "explicit")

            # 2. Env beats vault
            with patch.dict(os.environ, {"HGB_OFFICE_GRAPH_TOKEN": "env-o365-tok"}):
                tm.invalidate("office365")
                b_env = tm.resolve("office365")
                self.assertEqual(b_env.bearer_token, "env-o365-tok")
                self.assertEqual(b_env.source, "env:HGB_OFFICE_GRAPH_TOKEN")

            # 3. Vault beats zero-config ephemeral
            tm.invalidate("office365")
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("HGB_OFFICE_GRAPH_TOKEN", None)
                b_vault = tm.resolve("office365")
                self.assertEqual(b_vault.bearer_token, "vault-o365-tok")
                self.assertTrue(b_vault.source.startswith("keystore:"))

            # 4. Unconfigured provider synthesizes deterministic dev token
            b_dev = tm.resolve("sap_s4hana")
            self.assertIsNotNone(b_dev.bearer_token)
            self.assertEqual(b_dev.source, "zero_config_ephemeral")
            self.assertTrue(b_dev.bearer_token.startswith("hgb-zc-sap_s4hana-"))

    def test_unified_bus_async_pub_sub_otel_streaming_and_outbox_spill(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_bus_") as tmp:
            sink = Path(tmp) / "bus_otel.jsonl"
            otel = OtelSinkDaemon(
                OtelSinkDaemonConfig(spool_dir=Path(tmp) / "otel_spool", jsonl_sink=sink)
            )
            outbox = PersistentTransactionalOutbox(Path(tmp) / "bus_outbox.db")
            bus = UnifiedEnterpriseEventBus(otel_daemon=otel, fallback_outbox=outbox)

            seen_sync: list[str] = []
            seen_async: list[str] = []

            bus.subscribe("erp.*", lambda ev: seen_sync.append(ev.topic))

            async def _async_sub(ev: EnterpriseBusEvent) -> None:
                await asyncio.sleep(0)
                seen_async.append(ev.entity_id)

            bus.subscribe("office365.*", _async_sub)

            def _failing_sub(_ev: EnterpriseBusEvent) -> None:
                raise RuntimeError("transient downstream handler failure")

            bus.subscribe("oracle_apex.*", _failing_sub)

            async def _run() -> None:
                await bus.publish_async(
                    EnterpriseBusEvent(
                        topic="erp.sap_s4hana.post_invoice",
                        domain="erp",
                        provider="sap_s4hana",
                        operation="post_invoice",
                        entity_id="INV-701",
                        status_ok=True,
                        duration_ms=1.5,
                        traceparent="00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                    )
                )
                await bus.publish_async(
                    EnterpriseBusEvent(
                        topic="office365.word.document_save",
                        domain="office365",
                        provider="office365",
                        operation="document_save",
                        entity_id="DOC-702",
                        status_ok=True,
                        duration_ms=2.2,
                        traceparent="00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b8-01",
                    )
                )
                await bus.publish_async(
                    EnterpriseBusEvent(
                        topic="oracle_apex.ords.post",
                        domain="oracle_apex",
                        provider="oracle_apex",
                        operation="POST",
                        entity_id="ORDS-703",
                        status_ok=True,
                        duration_ms=3.1,
                        traceparent="00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b9-01",
                    )
                )

            asyncio.run(_run())
            self.assertEqual(otel.flush_async(timeout_secs=3.0), 0)
            self.assertEqual(seen_sync, ["erp.sap_s4hana.post_invoice"])
            self.assertEqual(seen_async, ["DOC-702"])
            self.assertEqual(bus.outbox_spilled_count, 1)
            self.assertEqual(outbox.pending_count("oracle_apex"), 1)

            lines = [json.loads(ln) for ln in sink.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 3)
            self.assertEqual(
                [ln["event_type"] for ln in lines],
                ["erp_integration_event", "office365_sync_event", "erp_integration_event"],
            )
            self.assertEqual(
                [ln["attributes"]["enterprise.domain"] for ln in lines],
                ["erp", "office365", "oracle_apex"],
            )
            otel.close()
            outbox.close()

    def test_ords_and_office_zero_config_header_integration(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_zc_hdr_") as tmp:
            tm = ZeroConfigTokenManager(token_file=Path(tmp) / "missing.json")
            ords = OracleApexOrdsClient(
                OrdsClientConfig(base_url="http://127.0.0.1:8999/ords/hagibis"),
                token_manager=tm,
            )
            hdrs = ords._headers(b"{}", "00-trace-00-01")
            self.assertIn("Authorization", hdrs)
            self.assertTrue(hdrs["Authorization"].startswith("Bearer hgb-zc-oracle_apex-"))
            ords.close()

            svc = Office365SyncService(
                OfficeSyncConfig(runtime_dir=Path(tmp), graph_config=OfficeGraphConfig())
            )
            o_hdrs = svc.graph._auth_headers()
            self.assertIn("Authorization", o_hdrs)
            self.assertTrue(o_hdrs["Authorization"].startswith("Bearer "))
            svc.close()

    def test_ed25519_recursive_authorization_attenuation_and_revocation(self) -> None:
        bus = UnifiedEnterpriseEventBus()
        root_auth = RecursiveAuthorizationAuthority(
            "spiffe://hagibis.mesh/ns/sovereign/sa/root-governor"
        )
        planner_auth = RecursiveAuthorizationAuthority(
            "spiffe://hagibis.mesh/ns/sovereign/sa/asi-planner"
        )
        exec_node_auth = RecursiveAuthorizationAuthority(
            "spiffe://hagibis.mesh/ns/enterprise/sa/agency-executor"
        )

        reg = bus.register_cognitive_node(
            node_id="cog-sap-01",
            spiffe_id=exec_node_auth.spiffe_id,
            environment="sap_s4hana",
            public_key_hex=exec_node_auth.public_key_hex,
            capabilities=("simulate", "test", "execute"),
        )
        self.assertEqual(reg.environment, "sap_s4hana")
        self.assertEqual(len(bus.list_cognitive_nodes()), 1)

        root_grant = root_auth.issue_root_grant(
            delegate_spiffe_id=planner_auth.spiffe_id,
            delegate_public_key_hex=planner_auth.public_key_hex,
            allowed_actions=("simulate", "test", "execute"),
            allowed_environments=("odoo", "sap_s4hana", "oracle_apex", "office365"),
            max_financial_amount=500_000.0,
            max_recursion_depth=2,
        )
        child_grant = planner_auth.delegate_child_grant(
            root_grant,
            delegate_spiffe_id=exec_node_auth.spiffe_id,
            delegate_public_key_hex=exec_node_auth.public_key_hex,
            allowed_actions=("simulate", "test", "execute"),
            allowed_environments=("odoo", "sap_s4hana", "oracle_apex", "office365"),
            max_financial_amount=150_000.0,
        )

        # Escalation beyond parent cap MUST be rejected at delegation time
        with self.assertRaises(PermissionError):
            planner_auth.delegate_child_grant(
                root_grant,
                delegate_spiffe_id=exec_node_auth.spiffe_id,
                delegate_public_key_hex=exec_node_auth.public_key_hex,
                max_financial_amount=750_000.0,
            )

        chain = RecursiveAuthorizationChain(grants=(root_grant, child_grant))
        ok, msg = bus.verify_recursive_grant(
            chain,
            required_action="execute",
            required_environments=("odoo", "sap_s4hana", "oracle_apex", "office365"),
            financial_amount=120_000.0,
            trusted_root_public_key_hex=root_auth.public_key_hex,
        )
        self.assertTrue(ok, msg)

        # Exceeding leaf financial exposure cap is denied
        ok_over, _ = bus.verify_recursive_grant(
            chain,
            required_action="execute",
            required_environments=("odoo", "sap_s4hana"),
            financial_amount=200_000.0,
            trusted_root_public_key_hex=root_auth.public_key_hex,
        )
        self.assertFalse(ok_over)

        # Grant revocation immediately invalidates chain
        bus.revoke_grant(child_grant.grant_id)
        ok_rev, reason_rev = bus.verify_recursive_grant(
            chain,
            required_action="simulate",
            required_environments=("odoo",),
            financial_amount=10.0,
            trusted_root_public_key_hex=root_auth.public_key_hex,
        )
        self.assertFalse(ok_rev)
        self.assertIn("revoked", reason_rev)

    def test_outbox_backpressure_ring_dedup_and_csprng_dev_tokens(self) -> None:
        from integrations.resilient_outbox import (
            OutboxBackpressureError,
            PersistentTransactionalOutbox,
        )

        with tempfile.TemporaryDirectory() as tmp:
            pushes: list[bytes] = []

            class MockRing:
                def push(self, b: bytes) -> None:
                    pushes.append(b)

                def pop(self) -> bytes | None:
                    return pushes.pop(0) if pushes else None

            ob = PersistentTransactionalOutbox(
                Path(tmp) / "outbox.db",
                event_bus_path=Path(tmp) / "events.jsonl",
                ring=MockRing(),
                max_pending_messages=2,
                max_payload_bytes=2048,
                max_event_log_bytes=4096,
            )
            ob.enqueue("k1", "erp", "post", "e1", {"v": 1})
            ob.enqueue("k1", "erp", "post", "e1", {"v": 1})
            self.assertEqual(len(pushes), 1, "Duplicate idempotency_key must not double-push SPSC ring")

            ob.enqueue("k2", "erp", "post", "e2", {"v": 2})
            with self.assertRaises(OutboxBackpressureError):
                ob.enqueue("k3", "erp", "post", "e3", {"v": 3})
            with self.assertRaises(OutboxBackpressureError):
                ob.enqueue("k4", "erp", "post", "e4", {"blob": "x" * 4096})

            tm1 = ZeroConfigTokenManager(token_file=Path(tmp) / "none1.json")
            tm2 = ZeroConfigTokenManager(token_file=Path(tmp) / "none2.json")
            b1 = tm1.resolve("sap_s4hana")
            b2 = tm2.resolve("sap_s4hana")
            self.assertNotEqual(b1.hmac_secret, b2.hmac_secret)
            self.assertNotEqual(b1.bearer_token, b2.bearer_token)


if __name__ == "__main__":
    unittest.main()
