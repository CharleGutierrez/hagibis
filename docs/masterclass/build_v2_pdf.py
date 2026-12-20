#!/usr/bin/env python3
"""Repeatable HTML/CSS/SVG -> print-grade PDF builder for Hagibis v2.0.0 Masterclass.

Uses only Python stdlib + headless Google Chrome (`/usr/bin/google-chrome`).
Generates `/media/toshiba/Lexar/hagibis/HAGIBIS_VIBE_CODING_MASTERCLASS.pdf`.
"""

from __future__ import annotations

import base64
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OUTPUT_PDF = REPO_ROOT / "HAGIBIS_VIBE_CODING_MASTERCLASS.pdf"
COVER_ASSET = REPO_ROOT / "assets" / "hagibis-winged-sandal.png"
CHROME_BIN = "/usr/bin/google-chrome"


def _embed_cover_image() -> str:
    if not COVER_ASSET.is_file():
        return ""
    raw = COVER_ASSET.read_bytes()
    # Live asset is JPEG data (1024x1024, 300 DPI); detect header safely.
    mime = "image/jpeg" if raw[:3] == b"\xff\xd8\xff" else "image/png"
    b64 = base64.b64encode(raw).decode("ascii")
    return f'<img class="cover-logo" src="data:{mime};base64,{b64}" alt="Hagibis Winged Sandal" />'


SVG_ARCH_STACK = """
<svg viewBox="0 0 760 295" xmlns="http://www.w3.org/2000/svg" class="diagram">
  <defs>
    <linearGradient id="gTop" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#0f172a"/><stop offset="100%" stop-color="#1e293b"/></linearGradient>
    <linearGradient id="gMid" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#0284c7"/><stop offset="100%" stop-color="#0ea5e9"/></linearGradient>
    <linearGradient id="gBot" x1="0" y1="0" x2="1" y2="0"><stop offset="0%" stop-color="#047857"/><stop offset="100%" stop-color="#10b981"/></linearGradient>
  </defs>
  <rect x="8" y="8" width="744" height="279" rx="12" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="380" y="30" text-anchor="middle" font-size="12" font-weight="700" fill="#0f172a">HAGIBIS v2.0.0 POLYGLOT SYSTEMS ARCHITECTURE</text>
  <!-- Layer 1: Control & Cognitive -->
  <rect x="28" y="44" width="704" height="52" rx="8" fill="url(#gTop)"/>
  <text x="44" y="64" font-size="10" font-weight="700" fill="#38bdf8">CONTROL &amp; AGENT PLANE</text>
  <text x="44" y="82" font-size="10.5" fill="#f8fafc">hgb CLI / Cockpit PWA (8998)  ·  Antigravity CLI (hgb agy)  ·  Zero-Trust MCP Bridge  ·  Hermes Swarm  ·  OpenClaw DOM</text>
  <!-- Arrows -->
  <path d="M190 96 L190 112 M380 96 L380 112 M570 96 L570 112" stroke="#64748b" stroke-width="2" marker-end="url(#arr)"/>
  <!-- Layer 2: Rust Microkernel & Compute -->
  <rect x="28" y="114" width="224" height="62" rx="8" fill="url(#gMid)"/>
  <text x="140" y="136" text-anchor="middle" font-size="10.5" font-weight="700" fill="#ffffff">12-Crate Rust Workspace</text>
  <text x="140" y="152" text-anchor="middle" font-size="9.5" fill="#e0f2fe">hgb-core · hgbd · hgb-storage</text>
  <text x="140" y="165" text-anchor="middle" font-size="9.5" fill="#e0f2fe">hgb-mesh · ffi_safety.rs</text>
  <rect x="268" y="114" width="224" height="62" rx="8" fill="#4f46e5"/>
  <text x="380" y="136" text-anchor="middle" font-size="10.5" font-weight="700" fill="#ffffff">Mojo 1.2.0 &amp; Hardened C FFI</text>
  <text x="380" y="152" text-anchor="middle" font-size="9.5" fill="#e0e7ff">pid_adaptive_governor · Arrow IPC</text>
  <text x="380" y="165" text-anchor="middle" font-size="9.5" fill="#e0e7ff">FORTIFY_SOURCE=3 · RefCountedView</text>
  <rect x="508" y="114" width="224" height="62" rx="8" fill="#7c3aed"/>
  <text x="620" y="136" text-anchor="middle" font-size="10.5" font-weight="700" fill="#ffffff">Sandboxed Runtimes</text>
  <text x="620" y="152" text-anchor="middle" font-size="9.5" fill="#ede9fe">hgb-wasm-kernel · Firecracker</text>
  <text x="620" y="165" text-anchor="middle" font-size="9.5" fill="#ede9fe">WasmCapabilityToken · JIT WAT</text>
  <!-- Arrows -->
  <path d="M140 176 L140 194 M380 176 L380 194 M620 176 L620 194" stroke="#64748b" stroke-width="2"/>
  <!-- Layer 3: Kernel & Storage -->
  <rect x="28" y="196" width="344" height="72" rx="8" fill="url(#gBot)"/>
  <text x="200" y="218" text-anchor="middle" font-size="10.5" font-weight="700" fill="#ffffff">Linux Kernel Enforcement (Fail-Closed)</text>
  <text x="200" y="236" text-anchor="middle" font-size="9.5" fill="#d1fae5">hgb_syscall_sandbox.bpf.o (20,832 B) · Dynamic Hash Maps</text>
  <text x="200" y="252" text-anchor="middle" font-size="9.5" fill="#d1fae5">W^X mmap/mprotect · IMDS SSRF · hgb_pid_governor_map</text>
  <rect x="388" y="196" width="344" height="72" rx="8" fill="#b45309"/>
  <text x="560" y="218" text-anchor="middle" font-size="10.5" font-weight="700" fill="#ffffff">Resilient Storage, Outbox &amp; Telemetry</text>
  <text x="560" y="236" text-anchor="middle" font-size="9.5" fill="#fef3c7">storage_paths.py · OverlayFS · SQLite WAL Leases</text>
  <text x="560" y="252" text-anchor="middle" font-size="9.5" fill="#fef3c7">MmapTelemetryRingStager · hgb-otel · Shared Circuit Breakers</text>
</svg>
"""

SVG_ZERO_TRUST = """
<svg viewBox="0 0 760 155" xmlns="http://www.w3.org/2000/svg" class="diagram">
  <rect x="8" y="8" width="744" height="139" rx="12" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="380" y="28" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f172a">ZERO-TRUST DEFENSE-IN-DEPTH EXECUTION FLOW</text>
  <rect x="24" y="48" width="122" height="74" rx="8" fill="#0f172a"/>
  <text x="85" y="75" text-anchor="middle" font-size="9.8" font-weight="700" fill="#38bdf8">1. Signed Request</text>
  <text x="85" y="92" text-anchor="middle" font-size="8.8" fill="#e2e8f0">HMAC-SHA256</text>
  <text x="85" y="106" text-anchor="middle" font-size="8.8" fill="#e2e8f0">Nonce + TLS 1.3 mTLS</text>
  <polygon points="152,85 166,77 166,93" fill="#0ea5e9" transform="rotate(180 159 85)"/>
  <rect x="172" y="48" width="128" height="74" rx="8" fill="#0284c7"/>
  <text x="236" y="75" text-anchor="middle" font-size="9.8" font-weight="700" fill="#fff">2. Policy Manifest</text>
  <text x="236" y="92" text-anchor="middle" font-size="8.8" fill="#e0f2fe">unified_sandbox_</text>
  <text x="236" y="106" text-anchor="middle" font-size="8.8" fill="#e0f2fe">policy.toml SHA-256</text>
  <polygon points="306,85 320,77 320,93" fill="#0ea5e9" transform="rotate(180 313 85)"/>
  <rect x="326" y="48" width="128" height="74" rx="8" fill="#4f46e5"/>
  <text x="390" y="75" text-anchor="middle" font-size="9.8" font-weight="700" fill="#fff">3. Capability Token</text>
  <text x="390" y="92" text-anchor="middle" font-size="8.8" fill="#e0e7ff">Tool allowlist + TTL</text>
  <text x="390" y="106" text-anchor="middle" font-size="8.8" fill="#e0e7ff">BLAKE3 memory range</text>
  <polygon points="460,85 474,77 474,93" fill="#4f46e5" transform="rotate(180 467 85)"/>
  <rect x="480" y="48" width="122" height="74" rx="8" fill="#7c3aed"/>
  <text x="541" y="75" text-anchor="middle" font-size="9.8" font-weight="700" fill="#fff">4. Sandbox Tier</text>
  <text x="541" y="92" text-anchor="middle" font-size="8.8" fill="#ede9fe">Wasm / Firecracker</text>
  <text x="541" y="106" text-anchor="middle" font-size="8.8" fill="#ede9fe">GuardedZeroCopyView</text>
  <polygon points="608,85 622,77 622,93" fill="#047857" transform="rotate(180 615 85)"/>
  <rect x="628" y="48" width="108" height="74" rx="8" fill="#047857"/>
  <text x="682" y="75" text-anchor="middle" font-size="9.8" font-weight="700" fill="#fff">5. eBPF Kernel</text>
  <text x="682" y="92" text-anchor="middle" font-size="8.8" fill="#d1fae5">Fail-Closed Maps</text>
  <text x="682" y="106" text-anchor="middle" font-size="8.8" fill="#d1fae5">SIGKILL / -EPERM</text>
</svg>
"""

SVG_TELEMETRY_LOOP = """
<svg viewBox="0 0 760 175" xmlns="http://www.w3.org/2000/svg" class="diagram">
  <rect x="8" y="8" width="744" height="159" rx="12" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="380" y="29" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f172a">DECOUPLED HIGH-THROUGHPUT TELEMETRY &amp; PID CONTROL LOOP</text>
  <rect x="28" y="54" width="152" height="62" rx="8" fill="#0f172a"/>
  <text x="104" y="79" text-anchor="middle" font-size="10" font-weight="700" fill="#38bdf8">Hardware / NPU</text>
  <text x="104" y="96" text-anchor="middle" font-size="8.8" fill="#cbd5e1">Thermal · PSI · Power</text>
  <text x="104" y="109" text-anchor="middle" font-size="8.8" fill="#cbd5e1">AdaptiveTelemetrySampler</text>
  <rect x="210" y="54" width="160" height="62" rx="8" fill="#0284c7"/>
  <text x="290" y="79" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">Lock-Free Ring Stage</text>
  <text x="290" y="96" text-anchor="middle" font-size="8.8" fill="#e0f2fe">LockFreeMetricsRing</text>
  <text x="290" y="109" text-anchor="middle" font-size="8.8" fill="#e0f2fe">MmapTelemetryRingStager</text>
  <rect x="400" y="54" width="160" height="62" rx="8" fill="#4f46e5"/>
  <text x="480" y="79" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">Mojo PID Governor</text>
  <text x="480" y="96" text-anchor="middle" font-size="8.8" fill="#e0e7ff">Anti-Windup + LPF</text>
  <text x="480" y="109" text-anchor="middle" font-size="8.8" fill="#e0e7ff">Zero-I/O Ring Stage</text>
  <rect x="590" y="54" width="142" height="62" rx="8" fill="#047857"/>
  <text x="661" y="79" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">Async Sinks</text>
  <text x="661" y="96" text-anchor="middle" font-size="8.8" fill="#d1fae5">AsyncBatchedSink</text>
  <text x="661" y="109" text-anchor="middle" font-size="8.8" fill="#d1fae5">hgb-otel · WriteBack</text>
  <path d="M180 85 L208 85 M370 85 L398 85 M560 85 L588 85" stroke="#334155" stroke-width="2.2"/>
  <path d="M480 116 L480 144 L104 144 L104 118" fill="none" stroke="#dc2626" stroke-width="1.8" stroke-dasharray="5,4"/>
  <text x="292" y="158" text-anchor="middle" font-size="8.8" font-weight="600" fill="#b91c1c">Closed-loop thermal/power throttle feedback &amp; kernel hgb_pid_governor_map trigger</text>
</svg>
"""

SVG_ROADMAP = """
<svg viewBox="0 0 760 132" xmlns="http://www.w3.org/2000/svg" class="diagram">
  <rect x="8" y="8" width="744" height="116" rx="12" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.5"/>
  <text x="380" y="28" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f172a">HAGIBIS v2.0.0 LEARNING ROADMAP</text>
  <line x1="80" y1="68" x2="680" y2="68" stroke="#94a3b8" stroke-width="4"/>
  <circle cx="105" cy="68" r="14" fill="#0ea5e9"/><text x="105" y="72" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">1</text>
  <text x="105" y="96" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Explorer</text>
  <text x="105" y="110" text-anchor="middle" font-size="8.5" fill="#475569">hgb doctor · agy map</text>
  <circle cx="290" cy="68" r="14" fill="#4f46e5"/><text x="290" y="72" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">2</text>
  <text x="290" y="96" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Builder</text>
  <text x="290" y="110" text-anchor="middle" font-size="8.5" fill="#475569">Outboxes · Connectors</text>
  <circle cx="475" cy="68" r="14" fill="#7c3aed"/><text x="475" y="72" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">3</text>
  <text x="475" y="96" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Systems Engineer</text>
  <text x="475" y="110" text-anchor="middle" font-size="8.5" fill="#475569">Mojo · C-FFI · Wasm</text>
  <circle cx="655" cy="68" r="14" fill="#047857"/><text x="655" y="72" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">4</text>
  <text x="655" y="96" text-anchor="middle" font-size="9.5" font-weight="700" fill="#0f172a">Sovereign Architect</text>
  <text x="655" y="110" text-anchor="middle" font-size="8.5" fill="#475569">eBPF · Zero-Trust MCP</text>
</svg>
"""


CSS = """
@page {
  size: letter;
  margin: 0.54in 0.52in 0.56in 0.52in;
  @top-left { content: "HAGIBIS v2.0.0 VIBE CODING MASTERCLASS"; font-size: 7pt; letter-spacing: 0.08em; color: #64748b; font-family: system-ui, sans-serif; }
  @top-right { content: "SOVEREIGN POLYGLOT EDITION"; font-size: 7pt; letter-spacing: 0.08em; color: #0284c7; font-family: system-ui, sans-serif; }
  @bottom-left { content: "github.com/CharleGutierrez/hagibis · Commit 476e512"; font-size: 7pt; color: #64748b; font-family: system-ui, sans-serif; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 7pt; font-weight: 600; color: #334155; font-family: system-ui, sans-serif; }
}
@page :first {
  margin: 0;
  @top-left { content: none; } @top-right { content: none; }
  @bottom-left { content: none; } @bottom-right { content: none; }
}
* { box-sizing: border-box; }
body { font-family: "Inter", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; font-size: 8.85pt; line-height: 1.40; color: #1e293b; margin: 0; }
.cover {
  width: 8.5in; height: 11in; padding: 0.85in 0.8in; color: #f8fafc;
  background: linear-gradient(150deg, #0b1120 0%, #0f172a 48%, #0c4a6e 100%);
  display: flex; flex-direction: column; justify-content: space-between;
  page-break-after: always;
}
.cover-badge { display: inline-block; padding: 6px 14px; border-radius: 999px; background: rgba(56,189,248,0.16); border: 1px solid rgba(56,189,248,0.45); color: #7dd3fc; font-size: 8.2pt; font-weight: 700; letter-spacing: 0.14em; }
.cover-hero { display: flex; flex-direction: column; align-items: flex-start; gap: 18px; }
.cover-logo { width: 162px; height: 162px; object-fit: cover; border-radius: 24px; border: 2px solid rgba(56,189,248,0.55); box-shadow: 0 20px 50px rgba(0,0,0,0.45); display: block; margin-top: 6px; }
.cover h1 { font-size: 38pt; line-height: 1.04; margin: 2px 0 8px; letter-spacing: -0.025em; color: #ffffff; }
.cover h2 { font-size: 13pt; line-height: 1.45; font-weight: 400; color: #bae6fd; max-width: 6.3in; margin: 0; }
.cover-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-top: 28px; width: 100%; }
.cover-stat { background: rgba(255,255,255,0.06); border: 1px solid rgba(148,163,184,0.22); border-radius: 10px; padding: 12px 14px; }
.cover-stat .val { font-size: 16pt; font-weight: 800; color: #38bdf8; }
.cover-stat .lbl { font-size: 7.9pt; color: #cbd5e1; margin-top: 2px; }
.cover-foot { display: flex; justify-content: space-between; font-size: 8.4pt; color: #94a3b8; border-top: 1px solid rgba(148,163,184,0.25); padding-top: 14px; }

.chapter { break-before: page; }
.chapter-kicker { font-size: 7.4pt; font-weight: 700; letter-spacing: 0.14em; color: #0284c7; text-transform: uppercase; margin-bottom: 3px; }
h1.ch-title { font-size: 18pt; color: #0f172a; margin: 0 0 8px; padding-bottom: 6px; border-bottom: 2.5px solid #0284c7; letter-spacing: -0.015em; }
h2.sec { font-size: 11pt; color: #0f172a; margin: 11px 0 4px; }
p { margin: 4px 0 6px; }
ul, ol { margin: 3px 0 7px 17px; padding: 0; }
li { margin-bottom: 2.5px; }
code { font-family: "JetBrains Mono", "Fira Code", ui-monospace, monospace; font-size: 7.6pt; background: #f1f5f9; color: #0f172a; padding: 0.5px 3.5px; border-radius: 3px; }
pre { background: #0f172a; color: #e2e8f0; border: 1px solid #1e293b; border-radius: 7px; padding: 7.5px 10px; font-size: 7.2pt; line-height: 1.38; overflow-wrap: anywhere; white-space: pre-wrap; margin: 4px 0 8px; break-inside: avoid; }
pre code { background: transparent; color: inherit; padding: 0; font-size: inherit; }
table { width: 100%; border-collapse: collapse; margin: 5px 0 9px; font-size: 7.85pt; break-inside: auto; }
thead { display: table-header-group; }
tr { break-inside: avoid; }
th { background: #0f172a; color: #f8fafc; text-align: left; padding: 5px 7px; font-weight: 700; }
td { padding: 4px 7px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
tbody tr:nth-child(even) td { background: #f8fafc; }
.diagram { width: 100%; height: auto; margin: 7px 0 9px; break-inside: avoid; }
.cards { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; margin: 6px 0 9px; break-inside: avoid; }
.card { background: #f8fafc; border: 1px solid #cbd5e1; border-top: 3px solid #0284c7; border-radius: 7px; padding: 8px 10px; }
.card h4 { margin: 0 0 3px; font-size: 9pt; color: #0f172a; }
.card p { margin: 0; font-size: 8pt; color: #334155; }
.callout { border-radius: 6px; padding: 7px 10px; margin: 6px 0 8px; font-size: 8.15pt; break-inside: avoid; }
.callout.tip { background: #eff6ff; border-left: 4px solid #0284c7; }
.callout.sec { background: #fef2f2; border-left: 4px solid #dc2626; }
.callout.lab { background: #ecfdf5; border-left: 4px solid #059669; }
.callout.gotcha { background: #fffbeb; border-left: 4px solid #d97706; }
.quote { background: #f1f5f9; border-left: 4px solid #0f172a; padding: 8px 12px; font-style: italic; color: #334155; border-radius: 0 7px 7px 0; margin: 7px 0 10px; font-size: 8.5pt; }
.toc-list { list-style: none; margin: 10px 0; padding: 0; }
.toc-list li { display: flex; justify-content: space-between; padding: 7px 10px; border-bottom: 1px dashed #cbd5e1; font-size: 9.5pt; }
.toc-list li span.num { font-weight: 800; color: #0284c7; width: 78px; display: inline-block; }
.pill { display: inline-block; font-size: 7.4pt; font-weight: 700; padding: 1px 6px; border-radius: 999px; background: #e0f2fe; color: #0369a1; }
"""


def build_html() -> str:
    cover_img = _embed_cover_image()
    template = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Hagibis v2.0.0 Vibe Coding Masterclass</title>
<style>__CSS__</style>
</head>
<body>

<section class="cover">
  <div class="cover-hero">
    <span class="cover-badge">OFFICIAL v2.0.0 EDITION · SOVEREIGN POLYGLOT GUIDE</span>
    __COVER_IMG__
    <h1>HAGIBIS<br/>VIBE CODING<br/>MASTERCLASS</h1>
    <h2>The Flagship Field Manual for Sub-Millisecond Rust Systems, Mojo 1.2 Kernels, Fail-Closed eBPF, Zero-Trust MCP, Autonomous Swarms &amp; Resilient Enterprise Architecture</h2>
    <div class="cover-grid">
      <div class="cover-stat"><div class="val">12</div><div class="lbl">Rust Workspace Crates</div></div>
      <div class="cover-stat"><div class="val">1.2.0</div><div class="lbl">Mojo Kernel Runtime</div></div>
      <div class="cover-stat"><div class="val">19</div><div class="lbl">Unified Denied Syscalls</div></div>
      <div class="cover-stat"><div class="val">6 Labs</div><div class="lbl">Runnable Production Drills</div></div>
    </div>
  </div>
  <div class="cover-foot">
    <span>By Charle Gutierrez &amp; Talaria Architecture Team</span>
    <span>Baseline Commit: <strong>476e512</strong> · December 2026</span>
  </div>
</section>

<section class="chapter">
  <div class="chapter-kicker">Course Overview &amp; Manifesto</div>
  <h1 class="ch-title">Table of Contents &amp; Foreword</h1>
  <div class="quote">“The greatest impediment to software engineering has never been syntax, type systems, or algorithmic complexity. The true killer of great software has always been <strong>friction</strong>.” — <strong>Talaria</strong>, Avatar of Swiftness</div>
  <p>Hagibis <strong>v2.0.0</strong> transforms the sub-millisecond developer CLI into a hardened, sovereign polyglot platform. This edition brings together every architectural upgrade from the live repository — from fortified C/Mojo ABI contracts and fail-closed kernel eBPF enforcement to zero-trust MCP interoperability with Google Antigravity CLI, distributed SQLite WAL outbox leases, and decoupled mmap telemetry staging.</p>
  __SVG_ROADMAP__
  <ul class="toc-list">
    <li><span><span class="num">Chapter 1</span>The Vibe Coding Paradigm in v2.0.0</span><span>Flow · Verification · Guardrails</span></li>
    <li><span><span class="num">Chapter 2</span>Polyglot Systems Architecture</span><span>Rust · Mojo 1.2 · Hardened C FFI</span></li>
    <li><span><span class="num">Chapter 3</span>Zero-Trust Security &amp; Unified Sandbox Policy</span><span>eBPF · Firecracker · Wasm · mTLS</span></li>
    <li><span><span class="num">Chapter 4</span>Autonomous Agents, Antigravity CLI &amp; Swarms</span><span>hgb agy · Hermes · OpenClaw · JIT</span></li>
    <li><span><span class="num">Chapter 5</span>Resilient Storage, Outboxes &amp; Telemetry</span><span>XDG · Leases · Circuit Breakers · Ring</span></li>
    <li><span><span class="num">Chapter 6</span>Six Hands-On v2.0.0 Production Labs</span><span>Copy-Paste Verified Workflows</span></li>
    <li><span><span class="num">Chapter 7</span>Operator Cheat-Sheet &amp; Troubleshooting Matrix</span><span>Commands · vfat · ABI · Systemd</span></li>
  </ul>
  <div class="callout tip"><strong>How to Use This Masterclass:</strong> Explorers should start with Chapter 1 and Lab 1 (<code>hgb doctor</code> &amp; <code>hgb agy map</code>). Systems engineers can dive directly into Chapters 2–5 and Labs 2–6 to master cross-language memory safety, kernel policy parity, and non-blocking telemetry pipelines.</div>
</section>

<section class="chapter">
  <div class="chapter-kicker">Chapter 1 · Engineering Philosophy</div>
  <h1 class="ch-title">The Vibe Coding Paradigm in v2.0.0</h1>
  <p>True vibe coding is <strong>high-velocity engineering backed by deterministic verification</strong>. When every safety boundary — memory bounds, capability tokens, syscall filters, and storage degradation — is enforced automatically by code, developers stay immersed in product design and architecture.</p>
  <div class="cards">
    <div class="card"><h4>1. Invert the 80/20 Cognitive Tax</h4><p>Delegate boilerplate, AST edits, and repetitive test scaffolding to <code>hgb</code> and Antigravity agents while keeping architectural invariants firmly in human hands.</p></div>
    <div class="card"><h4>2. Verify Every Boundary</h4><p>Combine <code>hgb speculative-sandbox</code>, <code>hgb cow-sandbox</code>, <code>hgb agy heal-middleware</code>, and <code>scripts/unslop_sanitize.py</code> so broken diffs never land on your main branch.</p></div>
    <div class="card"><h4>3. Fail Closed, Degrade Gracefully</h4><p>Security layers (eBPF, MCP strict mode) abort on missing policy. Storage layers degrade smoothly to local NVMe/RAMFS buffers when external USB mounts drop.</p></div>
    <div class="card"><h4>4. Zero-Blocking Observability</h4><p>Decouple high-frequency PID control loops from disk writes via adaptive sampling, lock-free rings, and asynchronous batch sinks so monitoring never taxes throughput.</p></div>
  </div>
  <h2 class="sec">Interactive Entry Points in <code>hgb 2.0.0</code></h2>
  <table>
    <thead><tr><th>Command</th><th>Purpose</th></tr></thead>
    <tbody>
      <tr><td><code>hgb</code> / <code>hgb chat</code></td><td>Launches the interactive AGY Conversational Chat Canvas &amp; Cockpit (add <code>--classic</code> for line REPL).</td></tr>
      <tr><td><code>hgb do</code></td><td>Unified autonomous driver combining RAM CoW isolation, Graph-of-Thought reasoning, and distillation.</td></tr>
      <tr><td><code>hgb doctor</code></td><td>Audits system health, clipboard, providers, native libraries, and runtime environment.</td></tr>
      <tr><td><code>hgb agy &lt;verb&gt;</code></td><td>Bridges Google Antigravity CLI to Mojo NPU routing, Wasm Arrow tools, eBPF sandboxes, and OTel sinks.</td></tr>
      <tr><td><code>hgb tournament</code> / <code>hgb bisect</code></td><td>Builder vs. Red-Teamer security tournaments and autonomous agentic regression hunting.</td></tr>
      <tr><td><code>hgb submarine</code></td><td>Air-gapped offline operating mode using local models and cached indices.</td></tr>
    </tbody>
  </table>
</section>

<section class="chapter">
  <div class="chapter-kicker">Chapter 2 · Core Runtime</div>
  <h1 class="ch-title">Polyglot v2.0.0 Systems Architecture</h1>
  <p>Hagibis pairs Rust’s fearless concurrency and ownership model with Mojo 1.2.0 hardware-aware kernels, fortified C-ABI guards, WebAssembly microkernels, and Linux eBPF enforcement. The workspace builds with <code>lto="fat"</code>, <code>opt-level=3</code>, <code>strip=true</code>, and <code>panic="abort"</code> in release profile.</p>
  __SVG_ARCH_STACK__
  <h2 class="sec">2.1 Centralized 12-Crate Rust Workspace (<code>Cargo.toml</code>)</h2>
  <table>
    <thead><tr><th>Crate</th><th>Primary Binaries / Modules</th><th>Architectural Role</th></tr></thead>
    <tbody>
      <tr><td><code>hgb-cli</code></td><td><code>hgb</code></td><td>User CLI, Cockpit canvas, <code>doctor</code>, <code>agy</code>, <code>proxy</code>, auth flows</td></tr>
      <tr><td><code>hgb-daemon</code></td><td><code>hgbd</code>, <code>hgb-otel</code></td><td>Ambient daemon, <code>swarm_orchestrator.rs</code>, Cockpit PWA (<code>8998</code>/<code>8084</code>), Enterprise API (<code>8085</code>)</td></tr>
      <tr><td><code>hgb-core</code></td><td><code>ffi_safety.rs</code>, <code>antigravity_cli_bridge.rs</code></td><td>Panic boundaries, <code>HgbFfiStatus</code>, Arrow IPC bridge, <code>firecracker.toml</code>, replay guard</td></tr>
      <tr><td><code>hgb-storage</code></td><td><code>local_overlay_resilience.rs</code></td><td>Dynamic mount discovery, OverlayFS cache, whiteouts, BLAKE3 dirty journal, SQLite/LanceDB</td></tr>
      <tr><td><code>hgb-wasm-kernel</code></td><td><code>hgb-wasm-kernel</code>, <code>guarded_vector_dot.rs</code></td><td>Wasmtime guest sandbox, <code>WasmCapabilityToken</code>, <code>GuardedZeroCopyView</code>, SIMD dot-product</td></tr>
      <tr><td><code>hgb-npu-router</code></td><td><code>mojo_accelerator_bridge.rs</code></td><td>NPU/iGPU/CPU tensor routing, Pareto omniroute scoring, hot-swap governor</td></tr>
      <tr><td><code>hgb-compiler</code></td><td><code>ast_neural_rewriter.rs</code></td><td>AST compaction, compiler self-healing, PGO/BOLT feedback loop</td></tr>
      <tr><td><code>hgb-mesh</code></td><td>Raft &amp; vector-clock consensus</td><td>Causal ordering, quorum verification, distributed edge state sync</td></tr>
      <tr><td><code>hgb-autopoietic</code></td><td><code>hermes_reflection.rs</code></td><td>Autonomous failure capture, remediation synthesis, ontology memory</td></tr>
      <tr><td><code>hgb-nextgen</code></td><td><code>openclaw_browser.rs</code></td><td>Headless DOM extraction streaming through zero-copy Arrow/FlatBuffers</td></tr>
      <tr><td><code>hgb-office-bridge</code> / <code>wat</code></td><td>Enterprise &amp; WAT tooling</td><td>Office/enterprise integration bridge and WebAssembly Text support</td></tr>
    </tbody>
  </table>
  <p><span class="pill">UI WASM</span> Standalone crate <code>crates/hgb-cockpit-wasm</code> compiles to <code>assets/hgb_cockpit_wasm.wasm</code>.</p>

  <h2 class="sec">2.2 Mojo 1.2.0 Hardware Governors &amp; Hardened C-FFI</h2>
  <ul>
    <li><strong>Adaptive Governor (<code>mojo/governance/pid_adaptive_governor.mojo</code>):</strong> Back-calculation anti-windup clamping, derivative low-pass filter (<code>deriv_tau_s</code>), thermal hysteresis, 100ms predictive neural-causal step, and zero-I/O <code>hgb_mojo_pid_stage_telemetry_sample</code>.</li>
    <li><strong>Arrow/FlatBuffers Bridge (<code>mojo/ipc/arrow_flatbuffers_bridge.mojo</code>):</strong> Pinned page-aligned buffers, prefetch streaming, and bounded FlatBuffer validation (<code>hgb_mojo_flatbuf_validate_bounded</code>).</li>
    <li><strong>Fortified C Library (<code>scripts/build-mojo-c-hardened.sh</code>):</strong> Compiles <code>mojo/governor/libhgb_mojo_governor.c</code> with <code>zig cc -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fno-strict-overflow -Wall -Wextra -Werror -Wl,-z,relro,-z,now</code>.</li>
    <li><strong>Compile-Time ABI &amp; Panic Safety:</strong> <code>_Static_assert</code> locks <code>HgbFfiError</code> (136 B), <code>HgbByteSpan</code> (24 B), <code>HgbTrackedView</code> (40 B), <code>HgbRefCountedView</code> (40 B), and <code>HgbArrowRingControlHeader</code> (128 B, 64 B aligned). Rust exports wrap work in <code>catch_ffi_panic()</code> (<code>crates/hgb-core/src/ffi_safety.rs</code>), and Python verifies return codes via <code>integrations/ffi_contracts.py</code>.</li>
  </ul>
  <pre><code>// mojo/include/hagibis_mojo_ffi.h — Result-code &amp; ref-counted zero-copy view contracts
typedef struct HgbFfiError { int32_t code; uint32_t reserved; char message[128]; } HgbFfiError;
typedef struct HgbRefCountedView {
    HgbByteSpan span;
    uint32_t ref_count; uint32_t imm_borrows; uint32_t mut_locked; uint32_t sealed_immutable;
} HgbRefCountedView;
// Atomic borrow checks return HGB_FFI_ERR_MUT_REQUIRED (-3) on sealed/shared mutation
// and HGB_FFI_ERR_USE_AFTER_RELEASE (-30) once ref_count hits 0.</code></pre>
</section>

<section class="chapter">
  <div class="chapter-kicker">Chapter 3 · Defense in Depth</div>
  <h1 class="ch-title">Zero-Trust Security &amp; Unified Sandbox Policy</h1>
  <p>Every untrusted tool, dynamically generated plugin, and remote MCP request passes through five independent, fail-closed security gates governed by a single declarative manifest: <code>deploy/policy/unified_sandbox_policy.toml</code>.</p>
  __SVG_ZERO_TRUST__
  <h2 class="sec">3.1 Declarative Policy Parity (<code>integrations/unified_sandbox_policy.py</code>)</h2>
  <p><code>verify_cross_runtime_parity()</code> proves that native eBPF, Firecracker MicroVM, <code>hgb-wasm-kernel</code>, and every plugin manifest under <code>plugins/wasm/*.capabilities.json</code> agree on identical limits:</p>
  <table>
    <thead><tr><th>Tier</th><th>Source File</th><th>Enforced Invariants</th></tr></thead>
    <tbody>
      <tr><td><strong>Policy Schema</strong></td><td><code>deploy/policy/unified_sandbox_policy.toml</code></td><td><code>profile = "sovereign-fail-closed"</code>, <code>fail_closed = true</code>, <code>allow_wx_pages = false</code>, 19 denied syscalls</td></tr>
      <tr><td><strong>Linux eBPF</strong></td><td><code>deploy/ebpf/hgb_syscall_sandbox.bpf.c</code></td><td>Dynamic allow/deny hash maps, W^X <code>mmap</code>/<code>mprotect</code> filter, IPv4/IPv6 IMDS SSRF block, <code>hgb_pid_governor_map</code>, ringbuf events</td></tr>
      <tr><td><strong>Firecracker VM</strong></td><td><code>crates/hgb-core/firecracker.toml</code></td><td>2 vCPUs, 1024 MiB RAM, <code>smt = false</code>, <code>isolation_level = "strict"</code>, <code>ebpf_cgroup_enforced = true</code></td></tr>
      <tr><td><strong>Wasm Kernel</strong></td><td><code>crates/hgb-wasm-kernel/src/guarded_vector_dot.rs</code></td><td>BLAKE3 <code>WasmCapabilityToken</code>, overflow-checked linear memory bounds, immutable <code>GuardedZeroCopyView</code></td></tr>
      <tr><td><strong>Wasm Plugins</strong></td><td><code>plugins/wasm/*.capabilities.json</code></td><td><code>max_memory_bytes &le; 256 MiB</code>, <code>fuel_limit &le; 10,000,000</code>, zero IMDS hosts allowed</td></tr>
    </tbody>
  </table>
  <h2 class="sec">3.2 Zero-Trust MCP &amp; Mutual TLS (<code>integrations/zero_trust_mcp.py</code>)</h2>
  <ul>
    <li><strong>Payload Signing:</strong> <code>sign_mcp_payload()</code> &amp; <code>verify_mcp_payload()</code> compute canonical RFC 2104 HMAC-SHA256 digests with constant-time comparison and bounded replay protection (<code>NonceReplayGuard</code>).</li>
    <li><strong>Mutual TLS (mTLS):</strong> <code>build_mtls_ssl_context()</code> enforces <code>ssl.TLSVersion.TLSv1_3</code> minimum and <code>ssl.CERT_REQUIRED</code> peer verification.</li>
    <li><strong>Policy-Bound Capability Tokens:</strong> <code>McpCapabilityToken</code> binds allowed tool names, expiration TTL, and the exact SHA-256 hash of <code>unified_sandbox_policy.toml</code>.</li>
    <li><strong>Fail-Closed Strict Mode:</strong> Wired into <code>antigravity_mcp_bridge.py</code> (<code>tools/call</code>) and <code>external_skill_mcp_bridge.py</code>; set <code>HGB_MCP_ZERO_TRUST_STRICT=1</code> with <code>HGB_MCP_SIGNING_SECRET</code> in production.</li>
  </ul>
  <div class="callout sec"><strong>Fail-Closed Guarantee:</strong> If eBPF maps fail to load or <code>HGB_EBPF_FAIL_CLOSED=1</code> detects a missing sandbox object (<code>deploy/ebpf/hgb_syscall_sandbox.bpf.o</code>), <code>hagibis-system.service</code> aborts startup via <code>ExecStartPre</code> rather than running unconstrained.</div>
</section>

<section class="chapter">
  <div class="chapter-kicker">Chapter 4 · Cognitive Orchestration</div>
  <h1 class="ch-title">Autonomous Agents, Antigravity CLI &amp; Swarms</h1>
  <p>Hagibis v2.0.0 connects local hardware-accelerated execution directly to cloud-native agentic workflows through clean MCP and CLI contracts.</p>
  <div class="cards">
    <div class="card"><h4>Google Antigravity CLI (<code>hgb agy</code>)</h4><p>Exposes <code>map</code>, <code>route-npu</code>, <code>wasm</code>, <code>sanitize</code>, <code>compact</code>, <code>sandbox-exec</code>, <code>run-manifest</code>, <code>jobs</code>, <code>heal-middleware</code>, and <code>otel</code> via <code>integrations/antigravity_mcp_bridge.py</code> and <code>scripts/agy-hagibis-cli-bridge.sh</code> (<code>AF_UNIX</code> <code>/tmp/hgb_antigravity_mcp.sock</code>, stdio, or loopback HTTP).</p></div>
    <div class="card"><h4>Hermes Reflection &amp; Swarm</h4><p><code>crates/hgb-autopoietic/src/hermes_reflection.rs</code> turns tool/ERP failures into remediation nodes in <code>integrations/planetary_ontology_graph.py</code>. <code>crates/hgb-daemon/src/swarm_orchestrator.rs</code> negotiates peer roles and regulates token budgets using the Mojo PID governor.</p></div>
    <div class="card"><h4>OpenClaw DOM Automation</h4><p><code>crates/hgb-nextgen/src/openclaw_browser.rs</code> and <code>integrations/web_crawler_agent/</code> stream DOM snapshots through zero-copy Arrow/FlatBuffers IPC while honoring strict <strong>halt-and-report anti-bot ethics</strong> (never solving or bypassing CAPTCHAs).</p></div>
    <div class="card"><h4>Dynamic JIT Wasm Plugins</h4><p><code>integrations/dynamic_wasm_jit_sandbox.py</code> audits WAT modules, enforces structural safety, and registers custom tools exclusively inside capability-bounded Wasm + eBPF execution lanes.</p></div>
  </div>
  <h2 class="sec">Allowlisted MCP Control Plane Verbs</h2>
  <p><code>antigravity_mcp_bridge.py</code> restricts remote CLI invocations to an explicit verb allowlist (<code>map</code>, <code>otel</code>, <code>wasm_list</code>, <code>jobs</code>, <code>auth</code>, <code>version</code>) and blocks dangerous Rust/shell mutation tokens (<code>std::process::Command</code>, <code>libc::system</code>, <code>libc::execve</code>, <code>libc::ptrace</code>, <code>libc::dlopen</code>).</p>
</section>

<section class="chapter">
  <div class="chapter-kicker">Chapter 5 · Operations &amp; Reliability</div>
  <h1 class="ch-title">Resilient Storage, Outboxes &amp; Telemetry</h1>
  <h2 class="sec">5.1 Flexible Mount Discovery &amp; Graceful Degradation</h2>
  <p>Hardcoded removable USB paths are eliminated by <code>integrations/storage_paths.py</code> (<code>resolve_storage_paths()</code>, <code>resync_pending_file()</code>, <code>auto_resync_directory()</code>) and <code>discover_hagibis_storage_paths()</code> in <code>crates/hgb-storage/src/local_overlay_resilience.rs</code>.</p>
  <ol>
    <li>Checks explicit overrides: <code>HGB_ROOT</code>, <code>HGB_EXTERNAL_STORAGE_ROOT</code>, <code>HGB_EXTERNAL_MOUNT</code>.</li>
    <li>Checks standard XDG directories: <code>XDG_RUNTIME_DIR</code>, <code>XDG_STATE_HOME</code>, <code>XDG_DATA_HOME</code>.</li>
    <li>Probes fallback roots: <code>/var/lib/hagibis</code>, <code>~/hagibis</code>, optional <code>/media/toshiba/Lexar/hagibis</code>.</li>
    <li>Systemd drop-in <code>deploy/systemd/10-lexar-mount.conf</code> uses <code>EnvironmentFile=-%h/.config/hagibis/paths.env</code>, <code>Wants=</code> (no hard <code>BindsTo=</code> crash), and <code>HGB_STORAGE_GRACEFUL_DEGRADE=1</code>.</li>
  </ol>

  <h2 class="sec">5.2 Transactional Outboxes &amp; Shared Circuit Breakers</h2>
  <ul>
    <li><strong>ACID Outbox (<code>integrations/resilient_outbox.py</code>):</strong> SQLite WAL (<code>synchronous=FULL</code> under <code>strict_acid=True</code>), BLAKE2b checksummed JSONL event logs, idempotent deduplication, disk-spill queues, and DLQ offloading for poisoned payloads.</li>
    <li><strong>Distributed Lease Locks:</strong> <code>claim_due_batch()</code> uses <code>BEGIN IMMEDIATE</code> with unique <code>lease_token</code>, <code>lease_owner</code>, and <code>lease_expires_at_ms</code> plus jittered exponential <code>_run_with_busy_retry()</code> on SQLite <code>BUSY</code>/<code>LOCKED</code>. <code>release_lease()</code> verifies token ownership before releasing.</li>
    <li><strong>Unified Connector Singletons:</strong> <code>SharedResilienceRegistry</code> (<code>integrations/resilience.py</code>), <code>get_shared_outbox()</code>, and <code>get_shared_erp_resilience_wrapper()</code> standardize retries and breakers across <code>erp_suite/</code> (SAP, NetSuite, Odoo, Dynamics, ERPNext), <code>office365/</code>, <code>oracle_apex/</code>, and <code>power_platform/</code>.</li>
    <li><strong>Clean Python Isolation:</strong> <code>pyproject.toml</code> declares modular extras (<code>erp</code>, <code>telemetry</code>, <code>browser</code>, <code>dev</code>) and <code>[dependency-groups]</code> for <code>uv</code>/<code>pip</code>.</li>
  </ul>

  <h2 class="sec">5.3 Decoupled High-Throughput Telemetry</h2>
  __SVG_TELEMETRY_LOOP__
  <p><code>integrations/telemetry/otel_hardware_collector.py</code> isolates hot governor loops from external USB latency using <code>AdaptiveTelemetrySampler</code>, power-of-two <code>LockFreeMetricsRing</code> (with <code>check_burst_overshoot()</code>), <code>MmapTelemetryRingStager</code> (<code>HGBTRNG1</code>), <code>AsyncBatchedTelemetrySink</code>, and <code>AsyncWriteBackCache</code> feeding <code>hgb-otel-sink.service</code>.</p>
</section>

<section class="chapter">
  <div class="chapter-kicker">Chapter 6 · Applied Practice</div>
  <h1 class="ch-title">Six Hands-On v2.0.0 Production Labs</h1>

  <div class="callout lab"><strong>Lab 1 — Verify Your Installed Laptop Stack:</strong> Audit CLI version, hardware discovery, and Antigravity bindings in under 5 seconds.</div>
  <pre><code>hgb --version
hgb doctor
hgb agy map --json
hgb agy otel --collect-hardware --json
hgb-wasm-kernel --status</code></pre>

  <div class="callout lab"><strong>Lab 2 — Rebuild Hardened C-FFI &amp; Fail-Closed eBPF Object:</strong> Zero warnings allowed (<code>-Werror</code>).</div>
  <pre><code>cd /media/toshiba/Lexar/hagibis
bash scripts/build-mojo-c-hardened.sh
zig cc -target bpfel-freestanding-none -O2 -Wall -Werror -c \
  -I/usr/include -I/usr/include/x86_64-linux-gnu \
  deploy/ebpf/hgb_syscall_sandbox.bpf.c \
  -o /tmp/hgb_syscall_sandbox.bpf.o</code></pre>

  <div class="callout lab"><strong>Lab 3 — Assert Cross-Runtime Security Policy Parity:</strong> Confirms eBPF, Firecracker, Wasm kernel, and plugin manifests match <code>unified_sandbox_policy.toml</code>.</div>
  <pre><code>PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "
from integrations.unified_sandbox_policy import verify_cross_runtime_parity
r = verify_cross_runtime_parity()
print(r); assert r.ok
"</code></pre>

  <div class="callout lab"><strong>Lab 4 — Exclusive Outbox Leasing &amp; Replay Safety:</strong> Prevents double-delivery across concurrent enterprise workers.</div>
  <pre><code>from pathlib import Path
from integrations.resilient_outbox import PersistentTransactionalOutbox
ob = PersistentTransactionalOutbox(Path("/tmp/lab_outbox.db"), strict_acid=True)
rec = ob.enqueue("idem-lab-1", "sap", "sync", "ORD-42", {"total": 1250})
batch = ob.claim_due_batch(max_batch=4, channel="sap", lease_owner="worker-a")
lease = ob.get_active_lease(rec.op_id)
assert lease and not ob.release_lease(rec.op_id, "wrong-token")
ob.mark_delivered(rec.op_id, response={"ok": True})
ob.close()</code></pre>

  <div class="callout lab"><strong>Lab 5 — Zero-Trust MCP Payload Signing &amp; Replay Blocking:</strong> Validates signed policy digest, HMAC envelope, and capability token.</div>
  <pre><code>from pathlib import Path
from integrations.zero_trust_mcp import (
    NonceReplayGuard, compute_policy_sha256, issue_mcp_capability_token,
    sign_mcp_payload, sign_policy_manifest, verify_mcp_invocation_zero_trust,
)
secret, policy = b"demo-32byte-secret-change-in-prod", Path("deploy/policy/unified_sandbox_policy.toml")
args = {
    "_signed_policy": sign_policy_manifest(policy, secret),
    "_signed_envelope": sign_mcp_payload(secret, "hagibis_mojo_npu_route", {"metrics": [0.4, 0.8]}),
    "_capability_token": issue_mcp_capability_token(
        secret, "agy-cli", ["hagibis_mojo_npu_route"], compute_policy_sha256(policy)
    ).to_dict(),
}
assert verify_mcp_invocation_zero_trust(
    tool_name="hagibis_mojo_npu_route", arguments=args,
    policy_path=policy, secret=secret, strict=True, replay_guard=NonceReplayGuard(),
)</code></pre>

  <div class="callout lab"><strong>Lab 6 — Execute All Four Python Hardening Verification Suites:</strong> Passes 20/20 tests in ~2 seconds with zero bytecode clutter.</div>
  <pre><code>cd /media/toshiba/Lexar/hagibis
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest -v \
  tests.test_zero_trust_and_realtime_hardening \
  tests.test_five_pillar_remediation \
  tests.test_remediation_hardening_v3 \
  tests.test_platform_hardening_suite</code></pre>
</section>

<section class="chapter">
  <div class="chapter-kicker">Chapter 7 · Field Reference</div>
  <h1 class="ch-title">Operator Cheat-Sheet &amp; Troubleshooting Matrix</h1>
  <h2 class="sec">7.1 Daily Operator Commands</h2>
  <table>
    <thead><tr><th>Workflow</th><th>Verified Command</th></tr></thead>
    <tbody>
      <tr><td>Inspect live user services</td><td><code>systemctl --user status hgbd.service hgb-otel-sink.service hagibis.service</code></td></tr>
      <tr><td>Verify user systemd syntax</td><td><code>systemd-analyze --user verify ~/.config/systemd/user/*.service</code></td></tr>
      <tr><td>Compile Mojo 1.2 governor</td><td><code>mojo build -I mojo --optimization-level 3 --emit shared-lib -o /var/tmp/libhgb_mojo_governor.so mojo/governance/pid_adaptive_governor.mojo</code></td></tr>
      <tr><td>Build release binaries (off <code>vfat</code>)</td><td><code>CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target cargo build --release --offline -p hgb-cli -p hgb-daemon --bin hgb --bin hgbd --bin hgb-otel</code></td></tr>
      <tr><td>Test Rust FFI panic boundary</td><td><code>CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target cargo test --offline -p hgb-core --lib ffi_safety::tests</code></td></tr>
      <tr><td>Test Wasm capability guards</td><td><code>CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target cargo test --offline -p hgb-wasm-kernel --lib guarded_vector_dot</code></td></tr>
    </tbody>
  </table>

  <h2 class="sec">7.2 Troubleshooting &amp; Known Gotchas</h2>
  <table>
    <thead><tr><th>Symptom</th><th>Root Cause</th><th>Fix</th></tr></thead>
    <tbody>
      <tr><td><code>chmod +x</code> fails or socket bind errors on <code>/media/…</code></td><td>Lexar USB volume is formatted <code>vfat</code></td><td>Invoke scripts via <code>bash</code>/<code>python3</code>; keep sockets in <code>/tmp/</code>; build with <code>CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target</code>.</td></tr>
      <tr><td>Mojo symbol lookup misses in <code>~/.local/lib/</code></td><td>Hardened C library and Mojo governor share the name <code>libhgb_mojo_governor.so</code></td><td>Keep Mojo <code>.so</code> in <code>/var/tmp/hagibis-target/release/</code> (or set <code>HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so</code>).</td></tr>
      <tr><td><code>WorkingDirectory= path is not absolute</code></td><td>Systemd does not expand env vars in <code>WorkingDirectory=</code></td><td>Use an absolute fallback path in <code>WorkingDirectory=-…</code>; use env vars inside <code>ExecStart=</code>.</td></tr>
      <tr><td>Port <code>8970</code> address-in-use warning</td><td>Secondary P2P swarm init shares <code>DEFAULT_P2P_MCP_PORT</code> (<code>8970</code>)</td><td>Verify primary listener owns the socket via <code>ss -tlnp | grep 8970</code>.</td></tr>
      <tr><td><code>ZeroTrustMcpError</code> on tool call</td><td><code>HGB_MCP_ZERO_TRUST_STRICT=1</code> requires signed policy, envelope &amp; cap token</td><td>Attach <code>_signed_policy</code>, <code>_signed_envelope</code>, <code>_capability_token</code> with matching <code>HGB_MCP_SIGNING_SECRET</code>.</td></tr>
    </tbody>
  </table>

  <h2 class="sec">7.3 Environment Variables Quick Reference</h2>
  <div class="callout gotcha">
    <code>HGB_ROOT</code> · <code>HGB_EXTERNAL_MOUNT</code> · <code>HGB_LOCAL_FALLBACK_DIR</code> · <code>HGB_NVME_WRITEBACK_DIR</code> · <code>HGB_TMPFS_RING_BUFFER_DIR</code> · <code>HGB_STORAGE_GRACEFUL_DEGRADE=1</code> · <code>HGB_EBPF_FAIL_CLOSED=1</code> · <code>HGB_SANDBOX_POLICY</code> · <code>HGB_MCP_ZERO_TRUST_STRICT=1</code> · <code>HGB_MCP_SIGNING_SECRET</code> · <code>HGB_MOJO_C_LIB_NAME</code>
  </div>

  <div class="quote"><strong>The Vibe Coder’s Oath (v2.0.0):</strong> Move at the speed of thought. Never bypass a sandbox. Verify every cross-language boundary. Measure real latency. Ship resilient, sovereign systems.</div>
</section>

</body>
</html>
"""
    return (
        template.replace("__CSS__", CSS)
        .replace("__COVER_IMG__", cover_img)
        .replace("__SVG_ROADMAP__", SVG_ROADMAP)
        .replace("__SVG_ARCH_STACK__", SVG_ARCH_STACK)
        .replace("__SVG_ZERO_TRUST__", SVG_ZERO_TRUST)
        .replace("__SVG_TELEMETRY_LOOP__", SVG_TELEMETRY_LOOP)
    )


def main() -> int:
    html = build_html()
    with tempfile.TemporaryDirectory(prefix="hgb_mc_v2_") as tmp:
        html_path = Path(tmp) / "masterclass_v2.html"
        html_path.write_text(html, encoding="utf-8")
        cmd = [
            CHROME_BIN,
            "--headless=new",
            "--no-sandbox",
            "--disable-gpu",
            "--no-pdf-header-footer",
            f"--print-to-pdf={OUTPUT_PDF}",
            html_path.as_uri(),
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if res.returncode != 0 or not OUTPUT_PDF.is_file():
            print("Chrome PDF build failed:", res.stderr, file=sys.stderr)
            return 1
    print(f"[OK] Built {OUTPUT_PDF} ({OUTPUT_PDF.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
