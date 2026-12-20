#!/usr/bin/env python3
"""Builds `HAGIBIS_POWERUSER_MANUAL.pdf` bundling docs/poweruser/01..10 with custom SVG maps."""

from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "masterclass"))
from build_workshop_pdf import _embed_logo, _md_to_html  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
PU_DIR = REPO_ROOT / "docs" / "poweruser"
OUT_PDF = REPO_ROOT / "HAGIBIS_POWERUSER_MANUAL.pdf"
CHROME_BIN = "/usr/bin/google-chrome"

VOLUMES = [
    "01_CLI_AUTOMATION_RECIPES.md",
    "02_UPGRADE_ROLLBACK_MANUAL.md",
    "03_FORENSICS_INCIDENT_GUIDE.md",
    "04_KEY_ROTATION_MTLS_OPS.md",
    "05_LIVE_EBPF_POLICY_EVOLUTION.md",
    "06_MOJO_PID_TUNING_LAB.md",
    "07_MULTINODE_MESH_SWARM_MANUAL.md",
    "08_PGO_BOLT_OPTIMIZATION_LAB.md",
    "09_MULTITENANT_BUDGET_GOVERNANCE.md",
    "10_INTERNALS_CODE_ARCHAEOLOGY_MAP.md",
]

SVG_UPGRADE = """<svg viewBox="0 0 760 88" xmlns="http://www.w3.org/2000/svg" class="diagram">
  <rect x="4" y="4" width="752" height="80" rx="9" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
  <rect x="18" y="22" width="124" height="44" rx="6" fill="#0f172a"/><text x="80" y="41" text-anchor="middle" font-size="8.6" font-weight="700" fill="#fbbf24">1. Backup</text><text x="80" y="55" text-anchor="middle" font-size="7.4" fill="#cbd5e1">*.bak + SHA256SUMS</text>
  <polygon points="148,44 157,38 157,50" fill="#475569" transform="rotate(180 152.5 44)"/>
  <rect x="163" y="22" width="124" height="44" rx="6" fill="#0284c7"/><text x="225" y="41" text-anchor="middle" font-size="8.6" font-weight="700" fill="#fff">2. Build Off vfat</text><text x="225" y="55" text-anchor="middle" font-size="7.4" fill="#e0f2fe">/var/tmp target</text>
  <polygon points="293,44 302,38 302,50" fill="#475569" transform="rotate(180 297.5 44)"/>
  <rect x="308" y="22" width="128" height="44" rx="6" fill="#4f46e5"/><text x="372" y="41" text-anchor="middle" font-size="8.6" font-weight="700" fill="#fff">3. Atomic Swap</text><text x="372" y="55" text-anchor="middle" font-size="7.4" fill="#e0e7ff">install .new + mv -f</text>
  <polygon points="442,44 451,38 451,50" fill="#475569" transform="rotate(180 446.5 44)"/>
  <rect x="457" y="22" width="132" height="44" rx="6" fill="#047857"/><text x="523" y="41" text-anchor="middle" font-size="8.6" font-weight="700" fill="#fff">4. Verify Live</text><text x="523" y="55" text-anchor="middle" font-size="7.4" fill="#d1fae5">maps + workshop_check</text>
  <polygon points="595,44 604,38 604,50" fill="#b91c1c" transform="rotate(180 599.5 44)"/>
  <rect x="610" y="22" width="132" height="44" rx="6" fill="#b91c1c"/><text x="676" y="41" text-anchor="middle" font-size="8.6" font-weight="700" fill="#fff">Rollback (&lt;30s)</text><text x="676" y="55" text-anchor="middle" font-size="7.4" fill="#fecaca">restore .bak + restart</text>
</svg>"""

CSS = """
@page {
  size: letter; margin: 0.54in 0.50in 0.56in 0.50in;
  @top-left { content: "HAGIBIS v2.0.0 POWER-USER MANUAL"; font-size: 6.8pt; letter-spacing: 0.08em; color: #64748b; font-family: system-ui, sans-serif; }
  @top-right { content: "DAY-2 OPS · INTERNALS · TUNING"; font-size: 6.8pt; letter-spacing: 0.08em; color: #b45309; font-family: system-ui, sans-serif; }
  @bottom-left { content: "github.com/CharleGutierrez/hagibis · Commit af5bd6b"; font-size: 6.8pt; color: #64748b; font-family: system-ui, sans-serif; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 6.8pt; font-weight: 700; color: #334155; font-family: system-ui, sans-serif; }
}
@page :first { margin: 0; @top-left{content:none;} @top-right{content:none;} @bottom-left{content:none;} @bottom-right{content:none;} }
* { box-sizing: border-box; }
body { font-family: "Inter", system-ui, -apple-system, "Segoe UI", sans-serif; font-size: 8.35pt; line-height: 1.40; color: #1e293b; margin: 0; }
.cover { width: 8.5in; height: 11in; padding: 0.85in 0.78in; color: #f8fafc; background: linear-gradient(148deg, #09090b 0%, #1c1917 48%, #78350f 100%); display: flex; flex-direction: column; justify-content: space-between; page-break-after: always; }
.cover-badge { display: inline-block; padding: 6px 14px; border-radius: 999px; background: rgba(251,191,36,0.16); border: 1px solid rgba(251,191,36,0.55); color: #fcd34d; font-size: 8pt; font-weight: 700; letter-spacing: 0.14em; }
.cover-logo { width: 152px; height: 152px; border-radius: 22px; border: 2px solid rgba(251,191,36,0.6); margin: 16px 0; display: block; }
.cover h1 { font-size: 36pt; line-height: 1.05; margin: 6px 0 10px; color: #fff; }
.cover h2 { font-size: 12.6pt; line-height: 1.45; font-weight: 400; color: #fde68a; max-width: 6.3in; margin: 0; }
.cover-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 11px; margin-top: 26px; }
.cover-stat { background: rgba(255,255,255,0.06); border: 1px solid rgba(251,191,36,0.28); border-radius: 10px; padding: 11px 13px; }
.cover-stat .val { font-size: 15pt; font-weight: 800; color: #fbbf24; }
.cover-stat .lbl { font-size: 7.7pt; color: #e7e5e4; margin-top: 2px; }
.cover-foot { display: flex; justify-content: space-between; font-size: 8.2pt; color: #a8a29e; border-top: 1px solid rgba(168,162,158,0.28); padding-top: 14px; }
.vol { break-before: page; }
.vol-hdr { background: linear-gradient(90deg, #1c1917, #b45309); color: #fff; border-radius: 8px; padding: 9px 14px; margin: 0 0 10px; }
.vol-hdr span { font-size: 7pt; letter-spacing: 0.14em; opacity: 0.88; font-weight: 700; }
.vol-hdr h1 { font-size: 15.2pt; margin: 2px 0 0; }
h2.mod-title, h2.sec-title { font-size: 11.4pt; color: #0f172a; border-bottom: 1.5px solid #cbd5e1; padding-bottom: 2px; margin: 10px 0 4px; break-after: avoid; }
h3 { font-size: 9.2pt; color: #0f172a; margin: 7px 0 3px; }
p { margin: 3px 0 5px; }
p.step-item { margin: 5px 0 2px; font-weight: 600; color: #0f172a; }
p.step-item span.step-num { display: inline-block; min-width: 15px; color: #b45309; font-weight: 800; }
ul { margin: 2.5px 0 5px 16px; padding: 0; }
li { margin-bottom: 2px; }
code { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 7.3pt; background: #f1f5f9; color: #0f172a; padding: 0.5px 3px; border-radius: 2.5px; overflow-wrap: anywhere; }
pre { background: #0f172a; color: #e2e8f0; border: 1px solid #1e293b; border-radius: 6px; padding: 6.5px 9px; font-size: 7pt; line-height: 1.36; overflow-wrap: anywhere; white-space: pre-wrap; margin: 4px 0 7px; break-inside: avoid; }
pre code { background: transparent; color: inherit; padding: 0; font-size: inherit; }
table { width: 100%; border-collapse: collapse; margin: 5px 0 8px; font-size: 7.5pt; table-layout: fixed; }
th { background: #1c1917; color: #fff; text-align: left; padding: 4.5px 6px; }
td { padding: 4px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; overflow-wrap: anywhere; }
tr:nth-child(even) td { background: #f8fafc; }
.diagram { width: 100%; height: auto; margin: 7px 0 9px; break-inside: avoid; }
"""


def main() -> int:
    sections = []
    for idx, fname in enumerate(VOLUMES, start=1):
        md = (PU_DIR / fname).read_text(encoding="utf-8")
        first_line = md.splitlines()[0].lstrip("# ").strip()
        body = _md_to_html("## Welcome\n" + "\n".join(md.splitlines()[1:]))
        body = body.replace('<h2 class="mod-title">Welcome</h2>', "", 1)
        extra = SVG_UPGRADE if idx == 2 else ""
        sections.append(
            f'<section class="vol"><div class="vol-hdr"><span>VOLUME {idx} OF {len(VOLUMES)}</span><h1>{first_line}</h1></div>{extra}{body}</section>'
        )
    logo = _embed_logo()
    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8" /><title>Hagibis v2.0.0 Power-User Manual</title><style>{CSS}</style></head><body>
    <section class="cover"><div>
      <span class="cover-badge">POWER-USER MANUAL · 10 DAY-2 OPS VOLUMES</span>
      {logo}
      <h1>HAGIBIS v2.0.0<br/>POWER-USER<br/>MANUAL</h1>
      <h2>CLI Automation · Zero-Downtime Upgrades · Forensics Bundles · mTLS &amp; Key Rotation · Live eBPF Evolution · Mojo PID Tuning · Multi-Node Mesh · PGO/BOLT · Budget Governance · Code-Archaeology Map</h2>
      <div class="cover-grid">
        <div class="cover-stat"><div class="val">10</div><div class="lbl">Power-User Volumes</div></div>
        <div class="cover-stat"><div class="val">2 Tools</div><div class="lbl">Forensics + Recipes</div></div>
        <div class="cover-stat"><div class="val">&lt;30s</div><div class="lbl">Binary Rollback Drill</div></div>
        <div class="cover-stat"><div class="val">TLS 1.3</div><div class="lbl">mTLS + Rotation Ops</div></div>
      </div>
    </div><div class="cover-foot"><span>Companion to Masterclass, Workshop &amp; Desk Cards</span><span>Baseline: <strong>af5bd6b</strong> · December 2026</span></div></section>
    {"".join(sections)}
    </body></html>"""
    with tempfile.TemporaryDirectory(prefix="hgb_pu_") as tmp:
        hp = Path(tmp) / "poweruser.html"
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
