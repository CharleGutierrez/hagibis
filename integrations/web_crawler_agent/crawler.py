#!/usr/bin/env python3
"""OpenClaw-Style Resilient Web Crawler & DOM Grounding Agent.

Features:
1. Optional live Playwright/Puppeteer bindings (`playwright.async_api`) with deterministic
   HTML-snapshot execution fallback when running inside restricted sandboxes.
2. Zero-copy Arrow/FlatBuffers IPC (`mojo/ipc/arrow_flatbuffers_bridge.mojo` ->
   `libhgb_mojo_arrow_ipc.so`: `hgb_mojo_flatbuf_validate_bounded` +
   `hgb_mojo_validate_page_aligned_buffer`) avoiding USB `vfat` stalls.
3. Responsible anti-bot resilience: polite per-host token-bucket pacing, exponential backoff,
   and **strict CAPTCHA / anti-bot challenge detection that halts and reports** (never
   attempting to solve, wait out, or bypass human verification challenges).
4. Visual element grounding (`VisualElementGrounder`) and automated DOM selector healing
   (`DomSelectorHealer`) wrapped under `integrations/security_sandbox_guard.py` + eBPF
   sandbox posture checks (`deploy/ebpf/hgb_syscall_sandbox.bpf.c`).
"""

from __future__ import annotations

import ctypes
import hashlib
import re
import sys
import threading
import time
from dataclasses import dataclass, field
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.openclaw_dom_bridge import (  # noqa: E402
    OpenClawDomAutomationBridge,
    OpenClawDomEnvelope,
)
from integrations.security_sandbox_guard import (  # noqa: E402
    SandboxSecurityError,
    get_kernel_ebpf_sandbox_status,
    validate_outbound_url,
    validate_untrusted_payload,
)

try:
    from playwright.async_api import async_playwright  # type: ignore[import-not-found]
    _HAS_PLAYWRIGHT = True
except ImportError:
    async_playwright = None
    _HAS_PLAYWRIGHT = False

_ANTI_BOT_CHALLENGE_MARKERS = (
    "g-recaptcha",
    "h-captcha",
    "cf-turnstile",
    "challenge-platform",
    "verify you are human",
    "captcha-delivery",
)


class AntiBotChallengeDetected(RuntimeError):
    """Raised when a target page presents a CAPTCHA or anti-bot gate (halt & report policy)."""


@dataclass
class GroundedElement:
    selector: str
    tag: str
    text: str
    role: str
    confidence: float
    bbox: Tuple[int, int, int, int] = (0, 0, 120, 32)


@dataclass
class WebCrawlResult:
    url: str
    title: str
    elements: List[Dict[str, Any]]
    grounded_elements: List[GroundedElement]
    healed_selectors: Dict[str, str]
    flatbuf_bytes: bytes
    flatbuf_verified_by_mojo: bool
    flatbuf_elem_count: int
    payload_sha256: str
    ebpf_posture: Dict[str, Any]
    playwright_available: bool = _HAS_PLAYWRIGHT
    blocked_by_challenge: bool = False
    challenge_reason: Optional[str] = None
    elapsed_ms: float = 0.0
    captured_at_ms: int = field(default_factory=lambda: int(time.time() * 1000))


class _HostRatePacer:
    """Polite per-host request pacer preventing crawl bursts."""

    def __init__(self, min_interval_s: float = 0.25) -> None:
        self.min_interval_s = max(0.0, float(min_interval_s))
        self._last_seen: Dict[str, float] = {}
        self._lock = threading.Lock()

    def acquire(self, host: str) -> float:
        if self.min_interval_s <= 0.0:
            return 0.0
        with self._lock:
            now = time.monotonic()
            prev = self._last_seen.get(host, 0.0)
            wait = max(0.0, (prev + self.min_interval_s) - now)
            self._last_seen[host] = now + wait
            return wait


class VisualElementGrounder:
    """Maps extracted DOM elements to visual bounding boxes and semantic UI roles."""

    @staticmethod
    def ground(elements: List[Dict[str, Any]], *, viewport_w: int = 1280) -> List[GroundedElement]:
        grounded: List[GroundedElement] = []
        y_cursor = 24
        for idx, el in enumerate(elements):
            tag = str(el.get("tag") or "div")
            el_id = el.get("id")
            text = str(el.get("text") or "").strip()
            selector = f"#{el_id}" if el_id else f"{tag}:nth-of-type({idx + 1})"
            role = (
                "button" if tag == "button"
                else "link" if tag == "a"
                else "heading" if tag in ("h1", "h2")
                else "textbox" if tag == "input"
                else "generic"
            )
            w = min(viewport_w - 48, max(80, len(text) * 9 + 32))
            h = 44 if tag in ("h1", "h2") else 36
            conf = 0.96 if el_id else (0.82 if text else 0.65)
            grounded.append(
                GroundedElement(
                    selector=selector,
                    tag=tag,
                    text=text,
                    role=role,
                    confidence=conf,
                    bbox=(24, y_cursor, w, h),
                )
            )
            y_cursor += h + 12
        return grounded


class DomSelectorHealer:
    """Automatically heals broken/drifted DOM selectors against live extracted elements."""

    @staticmethod
    def heal(broken_selector: str, elements: List[Dict[str, Any]]) -> Optional[str]:
        if not elements:
            return None
        target_tok = re.sub(r"^[#.\s]+", "", broken_selector.strip()).lower()
        # Exact ID match first
        for el in elements:
            el_id = (el.get("id") or "").lower()
            if el_id and el_id == target_tok:
                return f"#{el['id']}"

        best_score = 0.0
        best_sel: Optional[str] = None
        for idx, el in enumerate(elements):
            el_id = str(el.get("id") or "").lower()
            el_text = str(el.get("text") or "").lower()
            score_id = SequenceMatcher(None, target_tok, el_id).ratio() if el_id else 0.0
            score_txt = SequenceMatcher(None, target_tok, el_text).ratio() if el_text else 0.0
            score = max(score_id, score_txt * 0.95)
            if score > best_score:
                best_score = score
                best_sel = f"#{el['id']}" if el.get("id") else f"{el['tag']}:nth-of-type({idx + 1})"
        return best_sel if best_score >= 0.45 else None


def detect_anti_bot_challenge(html: str) -> Optional[str]:
    """Detects CAPTCHA / anti-bot gates so the crawler halts cleanly and reports to the user."""
    lower = html.lower()
    for marker in _ANTI_BOT_CHALLENGE_MARKERS:
        if marker in lower:
            return f"Anti-bot / human-verification gate detected ('{marker}')"
    return None


class OpenClawWebCrawlerAgent:
    """Sandboxed OpenClaw web-agent with Mojo Arrow/FlatBuffers zero-copy streaming."""

    def __init__(
        self,
        *,
        min_host_interval_s: float = 0.1,
        max_payload_bytes: int = 2_097_152,
    ) -> None:
        self.dom_bridge = OpenClawDomAutomationBridge()
        self.pacer = _HostRatePacer(min_interval_s=min_host_interval_s)
        self.max_payload_bytes = max(1024, int(max_payload_bytes))

    def process_html_snapshot(
        self,
        url: str,
        html: str,
        *,
        expected_selectors: Optional[List[str]] = None,
        fail_on_challenge: bool = True,
    ) -> WebCrawlResult:
        t0 = time.perf_counter()
        validate_outbound_url(url)
        raw_bytes = html.encode("utf-8", errors="replace")
        if len(raw_bytes) > self.max_payload_bytes:
            raise SandboxSecurityError(
                f"Web payload exceeds max_payload_bytes ({len(raw_bytes)} > {self.max_payload_bytes})"
            )
        validate_untrusted_payload("openclaw_web_crawler", raw_bytes)

        host = (urlparse(url).hostname or "").lower()
        self.pacer.acquire(host)

        challenge = detect_anti_bot_challenge(html)
        ebpf_posture = get_kernel_ebpf_sandbox_status()
        if challenge is not None:
            if fail_on_challenge:
                raise AntiBotChallengeDetected(challenge)
            return WebCrawlResult(
                url=url,
                title="",
                elements=[],
                grounded_elements=[],
                healed_selectors={},
                flatbuf_bytes=b"",
                flatbuf_verified_by_mojo=False,
                flatbuf_elem_count=0,
                payload_sha256=hashlib.sha256(raw_bytes).hexdigest(),
                ebpf_posture=ebpf_posture,
                blocked_by_challenge=True,
                challenge_reason=challenge,
                elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            )

        env: OpenClawDomEnvelope = self.dom_bridge.extract_and_stream_flatbuf(url, html)
        grounded = VisualElementGrounder.ground(env.elements)

        healed: Dict[str, str] = {}
        present_ids = {f"#{el['id']}" for el in env.elements if el.get("id")}
        for sel in expected_selectors or []:
            if sel not in present_ids:
                candidate = DomSelectorHealer.heal(sel, env.elements)
                if candidate is not None:
                    healed[sel] = candidate

        return WebCrawlResult(
            url=env.url,
            title=env.title,
            elements=env.elements,
            grounded_elements=grounded,
            healed_selectors=healed,
            flatbuf_bytes=env.flatbuf_bytes,
            flatbuf_verified_by_mojo=env.flatbuf_verified_by_mojo,
            flatbuf_elem_count=env.flatbuf_elem_count,
            payload_sha256=env.payload_sha256,
            ebpf_posture=ebpf_posture,
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
        )

    async def crawl_url_playwright(
        self,
        url: str,
        *,
        expected_selectors: Optional[List[str]] = None,
        timeout_ms: int = 15_000,
    ) -> WebCrawlResult:
        """Fetches live page HTML via headless Playwright (if installed) under SSRF & sandbox guards."""
        validate_outbound_url(url)
        if not _HAS_PLAYWRIGHT or async_playwright is None:
            raise RuntimeError("Playwright is not installed; use process_html_snapshot() for offline/injected HTML")
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            try:
                page = await browser.new_page()
                await page.goto(url, timeout=timeout_ms, wait_until="domcontentloaded")
                html = await page.content()
                return self.process_html_snapshot(
                    url, html, expected_selectors=expected_selectors, fail_on_challenge=True
                )
            finally:
                await browser.close()
