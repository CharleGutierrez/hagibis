#!/usr/bin/env python3
"""Builds `HAGIBIS_DESK_CARDS.pdf`: 4 single-page Letter Landscape printable desk cards."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
OUT_PDF = REPO_ROOT / "HAGIBIS_DESK_CARDS.pdf"
CHROME_BIN = "/usr/bin/google-chrome"

CSS = """
@page { size: letter landscape; margin: 0.36in; }
* { box-sizing: border-box; }
body { font-family: "Inter", system-ui, -apple-system, "Segoe UI", sans-serif; margin: 0; color: #0f172a; font-size: 8.6pt; line-height: 1.38; }
.card-page { width: 100%; height: 7.7in; display: flex; flex-direction: column; justify-content: space-between; page-break-after: always; border: 2px solid #cbd5e1; border-radius: 12px; padding: 18px 22px; background: #ffffff; }
.card-page:last-child { page-break-after: auto; }
.hdr { display: flex; justify-content: space-between; align-items: center; border-bottom: 3px solid #0284c7; padding-bottom: 8px; margin-bottom: 12px; }
.hdr.g { border-color: #059669; } .hdr.p { border-color: #6d28d9; } .hdr.a { border-color: #b45309; }
.hdr h1 { margin: 0; font-size: 18pt; letter-spacing: -0.02em; color: #0f172a; }
.badge { font-size: 8pt; font-weight: 800; letter-spacing: 0.12em; padding: 4px 10px; border-radius: 999px; color: #fff; background: #0284c7; }
.badge.g { background: #059669; } .badge.p { background: #6d28d9; } .badge.a { background: #b45309; }
.cols2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; flex: 1; }
.cols3 { display: grid; grid-template-columns: 1fr 1fr 1fr; gap: 12px; flex: 1; }
.box { background: #f8fafc; border: 1px solid #cbd5e1; border-radius: 8px; padding: 10px 12px; }
.box h3 { margin: 0 0 6px; font-size: 9.8pt; color: #0f172a; border-bottom: 1px solid #e2e8f0; padding-bottom: 3px; }
table { width: 100%; border-collapse: collapse; font-size: 8pt; }
th { background: #0f172a; color: #fff; text-align: left; padding: 4.5px 6px; }
td { padding: 4px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
tr:nth-child(even) td { background: #f1f5f9; }
code { font-family: "JetBrains Mono", "Fira Code", ui-monospace, monospace; font-size: 7.6pt; background: #e2e8f0; padding: 1px 3.5px; border-radius: 3px; }
.foot { display: flex; justify-content: space-between; font-size: 7.4pt; color: #64748b; border-top: 1px solid #e2e8f0; padding-top: 6px; margin-top: 8px; }
svg.abi { width: 100%; height: auto; margin-top: 4px; }
.pill { display: inline-block; font-size: 7.3pt; font-weight: 700; padding: 2px 7px; border-radius: 999px; background: #dbeafe; color: #1e40af; margin: 2px; }
"""

HTML = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8" /><title>Hagibis v2.0.0 Printable Desk Cards</title><style>{CSS}</style></head><body>

<section class="card-page">
  <div class="hdr"><h1>hgb &amp; hgb agy Command Map</h1><span class="badge">DESK CARD 1 OF 4</span></div>
  <div class="cols2">
    <div class="box">
      <h3>Core Interactive &amp; Safety Commands (<code>hgb 2.0.0</code>)</h3>
      <table>
        <thead><tr><th>Command</th><th>Purpose</th></tr></thead>
        <tbody>
          <tr><td><code>hgb --version</code></td><td>Verify installed CLI version</td></tr>
          <tr><td><code>hgb doctor</code></td><td>Full system, provider &amp; runtime audit</td></tr>
          <tr><td><code>hgb</code> / <code>hgb chat</code></td><td>AGY Conversational Cockpit Canvas</td></tr>
          <tr><td><code>hgb --classic</code></td><td>Low-overhead scrolling terminal REPL</td></tr>
          <tr><td><code>hgb menu</code> / <code>resume</code></td><td>Fuzzy navigator / restore saved session</td></tr>
          <tr><td><code>hgb login</code></td><td>Authenticate cloud provider credentials</td></tr>
          <tr><td><code>hgb do</code></td><td>Unified autonomous CoW/GoT driver</td></tr>
          <tr><td><code>hgb cow-sandbox</code></td><td>Copy-on-Write workspace edit isolation</td></tr>
          <tr><td><code>hgb speculative-sandbox</code></td><td>Trial diffs safely before promotion</td></tr>
          <tr><td><code>hgb submarine</code></td><td>Air-gapped offline execution mode</td></tr>
          <tr><td><code>hgb tournament</code> / <code>bisect</code></td><td>Candidate racing / regression hunt</td></tr>
          <tr><td><code>hgb blast-radius</code></td><td>Analyze change impact scope</td></tr>
        </tbody>
      </table>
    </div>
    <div class="box">
      <h3>Google Antigravity CLI Bridge (<code>hgb agy</code>)</h3>
      <table>
        <thead><tr><th>Subcommand</th><th>Action</th></tr></thead>
        <tbody>
          <tr><td><code>hgb agy map --json</code></td><td>Topology &amp; bridge capability map</td></tr>
          <tr><td><code>hgb agy route-npu</code></td><td>Mojo NPU tensor routing envelope</td></tr>
          <tr><td><code>hgb agy wasm --list --json</code></td><td>List Wasm plugins &amp; capabilities</td></tr>
          <tr><td><code>hgb agy sanitize</code></td><td>Run <code>unslop_sanitize.py</code> guard</td></tr>
          <tr><td><code>hgb agy compact</code></td><td>AST / vector compaction pass</td></tr>
          <tr><td><code>hgb agy sandbox-exec</code></td><td>Run inside eBPF + MicroVM lane</td></tr>
          <tr><td><code>hgb agy run-manifest</code></td><td>Execute JSON/TOML/YAML workflow</td></tr>
          <tr><td><code>hgb agy jobs --json</code></td><td>Inspect background daemon jobs</td></tr>
          <tr><td><code>hgb agy heal-middleware</code></td><td>Circuit-breaker + healer wrapper</td></tr>
          <tr><td><code>hgb agy otel --collect-hardware --json</code></td><td>Live hardware telemetry JSON</td></tr>
        </tbody>
      </table>
      <div style="margin-top:8px;">
        <strong>Automated Checker:</strong><br/>
        <code>PYTHONDONTWRITEBYTECODE=1 python3 scripts/workshop_check.py --run-tests</code>
      </div>
    </div>
  </div>
  <div class="foot"><span>Hagibis v2.0.0 Desk Cards · Print at 100% Scale (Landscape)</span><span>github.com/CharleGutierrez/hagibis · Commit ef99528</span></div>
</section>

<section class="card-page">
  <div class="hdr g"><h1>Live Ports, Systemd Units &amp; Storage Paths</h1><span class="badge g">DESK CARD 2 OF 4</span></div>
  <div class="cols3">
    <div class="box">
      <h3>User Systemd Stack</h3>
      <table>
        <thead><tr><th>Unit / Timer</th><th>Role</th></tr></thead>
        <tbody>
          <tr><td><code>hgbd.service</code></td><td>Resident daemon &amp; swarm</td></tr>
          <tr><td><code>hgb-otel-sink.service</code></td><td>Rust OTel sink (<code>hgb-otel</code>)</td></tr>
          <tr><td><code>hagibis.service</code></td><td>Host controller loop</td></tr>
          <tr><td><code>hgb-build-hygiene.timer</code></td><td>Periodic build hygiene</td></tr>
          <tr><td><code>hgb-governor-loop.timer</code></td><td>Adaptive governor tick</td></tr>
        </tbody>
      </table>
      <p style="margin-top:8px;"><strong>Quick Health:</strong><br/><code>systemctl --user status hgbd hgb-otel-sink hagibis</code></p>
      <p><strong>Verify Drop-Ins:</strong><br/><code>systemd-analyze --user verify ~/.config/systemd/user/*.service</code></p>
    </div>
    <div class="box">
      <h3>Live TCP Listeners</h3>
      <table>
        <thead><tr><th>Bind : Port</th><th>Subsystem</th></tr></thead>
        <tbody>
          <tr><td><code>127.0.0.1:8998</code></td><td>Cockpit PWA</td></tr>
          <tr><td><code>127.0.0.1:8084</code></td><td>Cockpit HUD WebSocket</td></tr>
          <tr><td><code>127.0.0.1:8085</code></td><td>Enterprise Control Plane</td></tr>
          <tr><td><code>0.0.0.0:8970</code></td><td>P2P MCP Swarm (<code>DEFAULT_P2P_MCP_PORT</code>)</td></tr>
        </tbody>
      </table>
      <p style="margin-top:8px;"><strong>Check Listeners:</strong><br/><code>ss -tlnp | grep -E '8084|8085|8970|8998'</code></p>
      <p><strong>Systemd Gotcha:</strong><br/>Never put <code>${{VAR}}</code> in <code>WorkingDirectory=</code>; systemd only expands env vars in <code>ExecStart=</code>.</p>
    </div>
    <div class="box">
      <h3>Storage Path Precedence</h3>
      <ol style="padding-left:16px;margin:4px 0;">
        <li><code>HGB_EXTERNAL_STORAGE_ROOT</code></li>
        <li><code>HGB_EXTERNAL_MOUNT</code></li>
        <li><code>HGB_ROOT</code></li>
        <li><code>$XDG_DATA_HOME/hagibis</code></li>
        <li><code>/var/lib/hagibis</code></li>
        <li><code>~/hagibis</code></li>
        <li><code>/media/toshiba/Lexar/hagibis</code></li>
      </ol>
      <p style="margin-top:8px;"><strong>Local Fast Fallbacks:</strong><br/>
        <code>~/.hgb/local_overlay</code><br/>
        <code>~/.hgb/writeback_cache</code><br/>
        <code>$XDG_RUNTIME_DIR/hagibis_ring</code>
      </p>
      <p><strong><code>vfat</code> Rules:</strong> Use <code>bash</code>/<code>python3</code>, sockets in <code>/tmp/</code>, build with <code>CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target</code>.</p>
    </div>
  </div>
  <div class="foot"><span>Config template: deploy/systemd/hagibis.env.example → ~/.config/hagibis/paths.env</span><span>Drop-in: deploy/systemd/10-lexar-mount.conf</span></div>
</section>

<section class="card-page">
  <div class="hdr p"><h1>Zero-Trust 5-Gate Execution Flow</h1><span class="badge p">DESK CARD 3 OF 4</span></div>
  <div style="flex:1;display:flex;flex-direction:column;justify-content:center;gap:14px;">
    <svg viewBox="0 0 960 190" xmlns="http://www.w3.org/2000/svg" class="abi">
      <rect x="6" y="6" width="948" height="178" rx="14" fill="#f8fafc" stroke="#cbd5e1" stroke-width="2"/>
      <rect x="26" y="34" width="160" height="122" rx="10" fill="#0f172a"/>
      <text x="106" y="64" text-anchor="middle" font-size="13" font-weight="800" fill="#38bdf8">GATE 1</text>
      <text x="106" y="86" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">Signed Request</text>
      <text x="106" y="108" text-anchor="middle" font-size="10.2" fill="#cbd5e1">HMAC-SHA256 Envelope</text>
      <text x="106" y="124" text-anchor="middle" font-size="10.2" fill="#cbd5e1">NonceReplayGuard</text>
      <text x="106" y="140" text-anchor="middle" font-size="10.2" fill="#7dd3fc">TLS 1.3 mTLS</text>
      <polygon points="193,95 206,86 206,104" fill="#0284c7" transform="rotate(180 199.5 95)"/>
      <rect x="213" y="34" width="160" height="122" rx="10" fill="#0284c7"/>
      <text x="293" y="64" text-anchor="middle" font-size="13" font-weight="800" fill="#bae6fd">GATE 2</text>
      <text x="293" y="86" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">Policy Manifest</text>
      <text x="293" y="108" text-anchor="middle" font-size="10.2" fill="#e0f2fe">unified_sandbox_policy</text>
      <text x="293" y="124" text-anchor="middle" font-size="10.2" fill="#e0f2fe">SHA-256 Digest Match</text>
      <text x="293" y="140" text-anchor="middle" font-size="10.2" fill="#fff">sovereign-fail-closed</text>
      <polygon points="380,95 393,86 393,104" fill="#4f46e5" transform="rotate(180 386.5 95)"/>
      <rect x="400" y="34" width="160" height="122" rx="10" fill="#4f46e5"/>
      <text x="480" y="64" text-anchor="middle" font-size="13" font-weight="800" fill="#c7d2fe">GATE 3</text>
      <text x="480" y="86" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">Capability Token</text>
      <text x="480" y="108" text-anchor="middle" font-size="10.2" fill="#e0e7ff">Tool Allowlist + TTL</text>
      <text x="480" y="124" text-anchor="middle" font-size="10.2" fill="#e0e7ff">BLAKE3 Mem Range</text>
      <text x="480" y="140" text-anchor="middle" font-size="10.2" fill="#fff">Policy Hash Bound</text>
      <polygon points="567,95 580,86 580,104" fill="#7c3aed" transform="rotate(180 573.5 95)"/>
      <rect x="587" y="34" width="160" height="122" rx="10" fill="#7c3aed"/>
      <text x="667" y="64" text-anchor="middle" font-size="13" font-weight="800" fill="#ddd6fe">GATE 4</text>
      <text x="667" y="86" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">Sandbox Runtime</text>
      <text x="667" y="108" text-anchor="middle" font-size="10.2" fill="#ede9fe">Wasm / Firecracker</text>
      <text x="667" y="124" text-anchor="middle" font-size="10.2" fill="#ede9fe">GuardedZeroCopyView</text>
      <text x="667" y="140" text-anchor="middle" font-size="10.2" fill="#fff">Fuel &amp; Mem Caps</text>
      <polygon points="754,95 767,86 767,104" fill="#047857" transform="rotate(180 760.5 95)"/>
      <rect x="774" y="34" width="160" height="122" rx="10" fill="#047857"/>
      <text x="854" y="64" text-anchor="middle" font-size="13" font-weight="800" fill="#a7f3d0">GATE 5</text>
      <text x="854" y="86" text-anchor="middle" font-size="12" font-weight="700" fill="#fff">Linux eBPF Kernel</text>
      <text x="854" y="108" text-anchor="middle" font-size="10.2" fill="#d1fae5">Dynamic Hash Maps</text>
      <text x="854" y="124" text-anchor="middle" font-size="10.2" fill="#d1fae5">W^X mmap · IMDS Block</text>
      <text x="854" y="140" text-anchor="middle" font-size="10.2" fill="#fff">Fail-Closed SIGKILL</text>
    </svg>
    <div class="cols2" style="flex:none;">
      <div class="box">
        <h3>Key Strict Env Vars</h3>
        <span class="pill">HGB_EBPF_FAIL_CLOSED=1</span>
        <span class="pill">HGB_MCP_ZERO_TRUST_STRICT=1</span>
        <span class="pill">HGB_MCP_SIGNING_SECRET</span>
        <span class="pill">HGB_SANDBOX_POLICY</span>
      </div>
      <div class="box">
        <h3>One-Line Parity Check</h3>
        <code>PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c "from integrations.unified_sandbox_policy import verify_cross_runtime_parity as v; r=v(); print(r); assert r.ok"</code>
      </div>
    </div>
  </div>
  <div class="foot"><span>Policy: deploy/policy/unified_sandbox_policy.toml · Validator: integrations/unified_sandbox_policy.py</span><span>eBPF: deploy/ebpf/hgb_syscall_sandbox.bpf.o (20,832 B)</span></div>
</section>

<section class="card-page">
  <div class="hdr a"><h1>C / Rust / Mojo FFI ABI Byte-Layout Map</h1><span class="badge a">DESK CARD 4 OF 4</span></div>
  <div style="flex:1;display:flex;flex-direction:column;gap:10px;">
    <svg viewBox="0 0 960 280" xmlns="http://www.w3.org/2000/svg" class="abi">
      <rect x="6" y="6" width="948" height="268" rx="12" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.5"/>
      <text x="24" y="34" font-size="11.5" font-weight="800" fill="#0f172a">HgbByteSpan — 24 bytes (aligned 8)</text>
      <rect x="24" y="42" width="220" height="32" rx="4" fill="#0284c7"/><text x="134" y="62" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">ptr (*const u8) [0..8]</text>
      <rect x="246" y="42" width="220" height="32" rx="4" fill="#0ea5e9"/><text x="356" y="62" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">len (size_t) [8..16]</text>
      <rect x="468" y="42" width="140" height="32" rx="4" fill="#4f46e5"/><text x="538" y="62" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">alignment [16..20]</text>
      <rect x="610" y="42" width="140" height="32" rx="4" fill="#6366f1"/><text x="680" y="62" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">ownership [20..24]</text>

      <text x="24" y="102" font-size="11.5" font-weight="800" fill="#0f172a">HgbTrackedView — 40 bytes (prevents use-after-release, returns -30)</text>
      <rect x="24" y="110" width="380" height="32" rx="4" fill="#0284c7"/><text x="214" y="130" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">span: HgbMutByteSpan [0..24]</text>
      <rect x="406" y="110" width="190" height="32" rx="4" fill="#7c3aed"/><text x="501" y="130" text-anchor="middle" font-size="9.8" font-weight="700" fill="#fff">generation (u64) [24..32]</text>
      <rect x="598" y="110" width="110" height="32" rx="4" fill="#059669"/><text x="653" y="130" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">active [32..36]</text>
      <rect x="710" y="110" width="110" height="32" rx="4" fill="#64748b"/><text x="765" y="130" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">reserved [36..40]</text>

      <text x="24" y="168" font-size="11.5" font-weight="800" fill="#0f172a">HgbRefCountedView — 40 bytes (atomic refcount, sealed immutable guard)</text>
      <rect x="24" y="176" width="380" height="32" rx="4" fill="#0284c7"/><text x="214" y="196" text-anchor="middle" font-size="10" font-weight="700" fill="#fff">span: HgbByteSpan [0..24]</text>
      <rect x="406" y="176" width="128" height="32" rx="4" fill="#047857"/><text x="470" y="196" text-anchor="middle" font-size="9.2" font-weight="700" fill="#fff">ref_count [24..28]</text>
      <rect x="536" y="176" width="128" height="32" rx="4" fill="#059669"/><text x="600" y="196" text-anchor="middle" font-size="9.2" font-weight="700" fill="#fff">imm_borrows [28..32]</text>
      <rect x="666" y="176" width="128" height="32" rx="4" fill="#b45309"/><text x="730" y="196" text-anchor="middle" font-size="9.2" font-weight="700" fill="#fff">mut_locked [32..36]</text>
      <rect x="796" y="176" width="140" height="32" rx="4" fill="#dc2626"/><text x="866" y="196" text-anchor="middle" font-size="9.2" font-weight="700" fill="#fff">sealed_imm [36..40]</text>

      <text x="24" y="232" font-size="11.5" font-weight="800" fill="#0f172a">HgbFfiError — 136 bytes · HgbArrowRingControlHeader — 128 bytes (64-byte aligned)</text>
      <rect x="24" y="240" width="120" height="26" rx="4" fill="#dc2626"/><text x="84" y="257" text-anchor="middle" font-size="9.2" font-weight="700" fill="#fff">code (i32) [0..4]</text>
      <rect x="146" y="240" width="120" height="26" rx="4" fill="#64748b"/><text x="206" y="257" text-anchor="middle" font-size="9.2" font-weight="700" fill="#fff">reserved [4..8]</text>
      <rect x="268" y="240" width="668" height="26" rx="4" fill="#0f172a"/><text x="602" y="257" text-anchor="middle" font-size="9.6" font-weight="700" fill="#38bdf8">message: char[128] NUL-terminated UTF-8 [8..136]</text>
    </svg>
    <div class="cols2" style="flex:none;">
      <div class="box">
        <h3>Canonical Status Codes (<code>HgbFfiStatus</code>)</h3>
        <code>0</code> OK · <code>-1</code> NULL_PTR · <code>-2</code> BAD_OWNERSHIP · <code>-3</code> MUT_REQUIRED · <code>-4</code> BAD_ALIGN · <code>-5</code> MISALIGNED · <code>-6</code> NON_FINITE · <code>-10</code> BAD_MAGIC · <code>-30</code> USE_AFTER_RELEASE · <code>-31</code> STALE_GEN · <code>-40</code> PANIC_CAUGHT · <code>-41</code> BUF_TOO_SMALL
      </div>
      <div class="box">
        <h3>Collision-Safe Hardened C Build</h3>
        <code>HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so bash scripts/build-mojo-c-hardened.sh</code><br/>
        Flags: <code>-D_FORTIFY_SOURCE=3 -fstack-protector-strong -fno-strict-overflow -Werror -Wl,-z,relro,-z,now</code>
      </div>
    </div>
  </div>
  <div class="foot"><span>Header: mojo/include/hagibis_mojo_ffi.h · Rust: crates/hgb-core/src/ffi_safety.rs</span><span>Python: integrations/ffi_contracts.py</span></div>
</section>
</body></html>"""


def main() -> int:
    with tempfile.TemporaryDirectory(prefix="hgb_cards_") as tmp:
        hp = Path(tmp) / "desk_cards.html"
        hp.write_text(HTML, encoding="utf-8")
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
