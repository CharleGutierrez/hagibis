#!/usr/bin/env python3
"""Builds `HAGIBIS_INSTRUCTOR_DECK.pdf`: 12 widescreen (16:9) live presentation slides."""

from __future__ import annotations

import base64
import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OUT_PDF = REPO_ROOT / "HAGIBIS_INSTRUCTOR_DECK.pdf"
COVER_ASSET = REPO_ROOT / "assets" / "hagibis-winged-sandal.png"
CHROME_BIN = "/usr/bin/google-chrome"


def _logo_html() -> str:
    if not COVER_ASSET.is_file():
        return ""
    raw = COVER_ASSET.read_bytes()
    mime = "image/jpeg" if raw[:3] == b"\xff\xd8\xff" else "image/png"
    b64 = base64.b64encode(raw).decode("ascii")
    return f'<img src="data:{mime};base64,{b64}" class="logo" alt="Hagibis" />'


SLIDES = [
    ("WELCOME · 15 MIN", "Hagibis v2.0.0 Live Training", "From First <code>hgb doctor</code> to Zero-Trust Kernel-Enforced Agent Swarms",
     ["4 progressive tracks · 12 hands-on lab modules", "1-Day Intensive (6.5h) or 2-Day Deep Dive (11–12h)", "Every learner leaves with <code>scripts/workshop_check.py</code> 10/10 PASS"], "hero"),
    ("AGENDA · 10 MIN", "1-Day vs. 2-Day Pacing", "Choose the cadence that fits your team",
     ["<strong>1-Day Intensive:</strong> M1–M6 (AM) → M7, M9, M10, M12 + Capstone (PM)", "<strong>2-Day Deep Dive:</strong> Day 1 (T1–T2 + M7) → Day 2 (M8–M12 + Red/Blue + Capstone)", "Keep <code>HAGIBIS_DESK_CARDS.pdf</code> printed on every desk"], "dark"),
    ("PRE-FLIGHT · 10 MIN", "Five Verified Gotchas First", "Eliminate 90% of workshop friction before Lab 1",
     ["<code>/media/toshiba/Lexar/hagibis</code> is <code>vfat</code> → use <code>bash</code>/<code>python3</code> + <code>/var/tmp/</code>", "Avoid <code>libhgb_mojo_governor.so</code> collision via <code>HGB_MOJO_C_LIB_NAME</code>", "Systemd never expands env vars in <code>WorkingDirectory=</code>", "Port <code>8970</code> secondary warning is benign when primary <code>hgbd</code> owns it", "Anti-bot ethics: halt and report — never bypass CAPTCHAs"], "light"),
    ("TRACK 1 · ~2 HRS", "Complete Beginner (M1–M3)", "Build confidence with safe interactive defaults",
     ["<strong>M1:</strong> Audit 4 binaries, <code>hgb --version</code>, <code>hgb doctor</code>, <code>hgb-wasm-kernel --status</code>", "<strong>M2:</strong> <code>hgb</code>, <code>--classic</code>, <code>menu</code>, <code>login</code>, <code>resume</code>, <code>do</code>", "<strong>M3:</strong> <code>blast-radius</code> → <code>cow-sandbox</code> / <code>speculative-sandbox</code> / <code>submarine</code>"], "t1"),
    ("TRACK 2 · ~2.5 HRS", "Intermediate Operator (M4–M6)", "Operate daemons, dynamic storage &amp; Antigravity CLI",
     ["<strong>M4:</strong> 5 user systemd units/timers + ports <code>8998</code>, <code>8084</code>, <code>8085</code>, <code>8970</code>", "<strong>M5:</strong> Dynamic XDG/env paths + <code>auto_resync_directory()</code> on remount", "<strong>M6:</strong> Structured JSON pipelines via <code>hgb agy</code> (<code>map</code>, <code>wasm</code>, <code>jobs</code>, <code>otel</code>)"], "t2"),
    ("TRACK 3 · ~3 HRS", "Advanced Systems Engineer (M7–M9)", "Durability, lock-free observability &amp; memory-safe FFI",
     ["<strong>M7:</strong> SQLite WAL, BLAKE2b event logs, <code>claim_due_batch</code> leases, DLQ &amp; shared breakers", "<strong>M8:</strong> <code>AdaptiveTelemetrySampler</code> → <code>LockFreeMetricsRing</code> → <code>MmapTelemetryRingStager</code>", "<strong>M9:</strong> <code>-D_FORTIFY_SOURCE=3 -Werror</code> C FFI, <code>HgbRefCountedView</code>, <code>catch_ffi_panic</code>"], "t3"),
    ("TRACK 4 · ~3 HRS", "Sovereign Security Architect (M10–M12)", "Defense-in-depth enforced identically across tiers",
     ["<strong>M10:</strong> <code>unified_sandbox_policy.toml</code> parity + <code>WasmCapabilityToken</code> + <code>GuardedZeroCopyView</code>", "<strong>M11:</strong> Fail-closed eBPF (<code>20,832</code> B), W^X, IMDS SSRF, <code>hgb_pid_governor_map</code>", "<strong>M12:</strong> HMAC-SHA256 MCP envelopes, <code>NonceReplayGuard</code>, TLS 1.3 mTLS, Hermes/OpenClaw"], "t4"),
    ("LIVE DEMO · 20 MIN", "Automated Lab Checker Walkthrough", "Zero guesswork grading during live sessions",
     ["Run <code>PYTHONDONTWRITEBYTECODE=1 python3 scripts/workshop_check.py --run-tests</code>", "Demonstrates binaries, systemd, ports, outbox leases, C ABI, parity, eBPF, MCP &amp; 20 tests", "Supports <code>--json</code> for automated cohort scoring"], "dark"),
    ("SECURITY DRILLS · 30 MIN", "Red-Team vs. Blue-Team Checkpoints", "Prove every defense triggers deterministically",
     ["<strong>R1:</strong> Replay nonce rejected by <code>NonceReplayGuard</code>", "<strong>R2:</strong> Tampered policy digest caught by <code>verify_signed_policy_manifest()</code>", "<strong>R3–R4:</strong> OOB Wasm read &amp; sealed <code>HgbRefCountedView</code> mutation (<code>-3</code> / <code>-30</code>)", "<strong>R5:</strong> IMDS SSRF blocked in eBPF + plugin parity check"], "light"),
    ("CHAOS DRILLS · 25 MIN", "Practice Failure Before It Happens", "Four repeatable, zero-risk local drills",
     ["<strong>Drill 1:</strong> USB disconnect &amp; <code>auto_resync_directory()</code> recovery", "<strong>Drill 2:</strong> Poisoned ERP payload → DLQ quarantine &amp; requeue", "<strong>Drill 3:</strong> Expired / stale-policy <code>McpCapabilityToken</code> rejection", "<strong>Drill 4:</strong> Thermal/power overshoot trigger in <code>LockFreeMetricsRing</code>"], "light"),
    ("CAPSTONE · 90 MIN", "End-to-End Sovereign Workflow Drill", "Tie every module together under real verification",
     ["1. Confirm stack health &amp; live ports via <code>systemctl --user</code> + <code>ss</code>", "2. Validate <code>verify_cross_runtime_parity()</code> (0 violations)", "3. Execute leased outbox cycle + signed zero-trust MCP call", "4. Pass <code>workshop_check.py --run-tests</code> (10/10) + 3 Rust lib suites"], "cap"),
    ("WRAP-UP · 10 MIN", "Certification &amp; Next Steps", "Keep momentum going after the workshop",
     ["Complete the Self-Grading Scorecard &amp; Certificate (Workshop Appendix B)", "Keep <code>HAGIBIS_DESK_CARDS.pdf</code> &amp; <code>HAGIBIS_TRAINING_COMPANION.pdf</code> handy", "Explore <code>HAGIBIS_VIBE_CODING_MASTERCLASS.pdf</code> for deep architecture reference"], "hero"),
]

CSS = """
@page { size: 13.333in 7.5in; margin: 0; }
* { box-sizing: border-box; }
body { margin: 0; font-family: "Inter", system-ui, -apple-system, "Segoe UI", sans-serif; }
.slide { width: 13.333in; height: 7.5in; padding: 0.72in 0.85in; display: flex; flex-direction: column; justify-content: space-between; page-break-after: always; position: relative; }
.slide:last-child { page-break-after: auto; }
.slide.hero { background: linear-gradient(135deg, #0b1120 0%, #0f172a 55%, #064e3b 100%); color: #f8fafc; }
.slide.dark { background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: #f8fafc; }
.slide.light { background: #f8fafc; color: #0f172a; border-top: 10px solid #0284c7; }
.slide.t1 { background: linear-gradient(135deg, #0c4a6e 0%, #0284c7 100%); color: #fff; }
.slide.t2 { background: linear-gradient(135deg, #312e81 0%, #4f46e5 100%); color: #fff; }
.slide.t3 { background: linear-gradient(135deg, #4c1d95 0%, #7c3aed 100%); color: #fff; }
.slide.t4 { background: linear-gradient(135deg, #064e3b 0%, #059669 100%); color: #fff; }
.slide.cap { background: linear-gradient(135deg, #78350f 0%, #d97706 100%); color: #fff; }
.badge { display: inline-block; padding: 6px 15px; border-radius: 999px; font-size: 11pt; font-weight: 800; letter-spacing: 0.14em; background: rgba(255,255,255,0.16); border: 1px solid rgba(255,255,255,0.38); }
.slide.light .badge { background: #e0f2fe; border-color: #7dd3fc; color: #0369a1; }
h1 { font-size: 40pt; line-height: 1.08; margin: 18px 0 10px; letter-spacing: -0.025em; }
.sub { font-size: 18pt; opacity: 0.88; margin: 0 0 22px; max-width: 9.8in; }
ul { font-size: 17pt; line-height: 1.55; margin: 6px 0 0 26px; max-width: 10.6in; }
li { margin-bottom: 10px; }
code { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 14pt; background: rgba(15,23,42,0.28); padding: 2px 7px; border-radius: 5px; }
.slide.light code { background: #e2e8f0; color: #0f172a; }
.foot { display: flex; justify-content: space-between; font-size: 10.5pt; opacity: 0.72; border-top: 1px solid currentColor; padding-top: 12px; }
.logo { width: 110px; height: 110px; border-radius: 18px; position: absolute; right: 0.85in; top: 0.72in; border: 2px solid rgba(52,211,153,0.6); }
"""


def main() -> int:
    logo = _logo_html()
    blocks = []
    for idx, (badge, title, sub, bullets, theme) in enumerate(SLIDES, start=1):
        lis = "".join(f"<li>{b}</li>" for b in bullets)
        extra_logo = logo if idx == 1 else ""
        blocks.append(
            f'<section class="slide {theme}">'
            f'{extra_logo}'
            f'<div><span class="badge">{badge}</span><h1>{title}</h1><p class="sub">{sub}</p><ul>{lis}</ul></div>'
            f'<div class="foot"><span>Hagibis v2.0.0 Instructor Deck · github.com/CharleGutierrez/hagibis</span><span>Slide {idx} / {len(SLIDES)}</span></div>'
            f'</section>'
        )
    html = f'<!DOCTYPE html><html lang="en"><head><meta charset="utf-8" /><title>Hagibis v2.0.0 Instructor Deck</title><style>{CSS}</style></head><body>{"".join(blocks)}</body></html>'
    with tempfile.TemporaryDirectory(prefix="hgb_deck_") as tmp:
        hp = Path(tmp) / "deck.html"
        hp.write_text(html, encoding="utf-8")
        res = subprocess.run(
            [CHROME_BIN, "--headless=new", "--no-sandbox", "--disable-gpu", "--no-pdf-header-footer", f"--print-to-pdf={OUT_PDF}", hp.as_uri()],
            capture_output=True, text=True, check=False,
        )
        if res.returncode != 0 or not OUT_PDF.is_file():
            print("Failed:", res.stderr, file=sys.stderr)
            return 1
    print(f"[OK] Built {OUT_PDF} ({OUT_PDF.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
