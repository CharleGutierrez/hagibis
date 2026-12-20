"""Comprehensive tests for OpenClaw resilient web_crawler_agent package."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.security_sandbox_guard import SandboxSecurityError  # noqa: E402
from integrations.web_crawler_agent import (  # noqa: E402
    AntiBotChallengeDetected,
    OpenClawWebCrawlerAgent,
)


class TestOpenClawWebCrawlerAgent(unittest.TestCase):
    def setUp(self) -> None:
        self.agent = OpenClawWebCrawlerAgent(min_host_interval_s=0.0)

    def test_dom_extraction_grounding_healing_and_mojo_flatbuf(self) -> None:
        html = (
            "<html><head><title>Procurement Dashboard</title></head>"
            "<body><h1>Open POs</h1>"
            "<button id='submit_order_btn'>Submit Order</button>"
            "<a id='export_csv' href='https://example.com/export'>Export CSV</a>"
            "</body></html>"
        )
        res = self.agent.process_html_snapshot(
            "https://example.com/procurement",
            html,
            expected_selectors=["#submit_ordr_btn", "#export_csv"],
        )
        self.assertEqual(res.title, "Procurement Dashboard")
        self.assertTrue(res.flatbuf_verified_by_mojo)
        self.assertEqual(res.flatbuf_elem_count, 8)
        self.assertEqual(res.flatbuf_bytes[4:8], b"HGBF")
        self.assertGreaterEqual(len(res.grounded_elements), 3)
        self.assertEqual(res.healed_selectors.get("#submit_ordr_btn"), "#submit_order_btn")
        self.assertIsInstance(res.ebpf_posture, dict)

    def test_anti_bot_challenge_halts_and_reports(self) -> None:
        challenge_html = "<html><body><div class='cf-turnstile'>Verify you are human</div></body></html>"
        with self.assertRaises(AntiBotChallengeDetected):
            self.agent.process_html_snapshot("https://example.com/gated", challenge_html)

        soft = self.agent.process_html_snapshot(
            "https://example.com/gated", challenge_html, fail_on_challenge=False
        )
        self.assertTrue(soft.blocked_by_challenge)
        self.assertIn("cf-turnstile", soft.challenge_reason or "")

    def test_ssrf_and_payload_guard_enforced(self) -> None:
        with self.assertRaises(SandboxSecurityError):
            self.agent.process_html_snapshot("http://169.254.169.254/latest/meta-data/", "<html></html>")
        with self.assertRaises(SandboxSecurityError):
            self.agent.process_html_snapshot("http://127.0.0.1:8080/internal", "<html></html>")


if __name__ == "__main__":
    unittest.main()
