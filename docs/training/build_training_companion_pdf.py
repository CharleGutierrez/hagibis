#!/usr/bin/env python3
"""Builds `HAGIBIS_TRAINING_COMPANION.pdf` bundling docs/training/01..08 into one print-ready book."""

from __future__ import annotations

import sys
import tempfile
import subprocess
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "masterclass"))
from build_workshop_pdf import _md_to_html, _embed_logo  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]
TRAIN_DIR = REPO_ROOT / "docs" / "training"
OUT_PDF = REPO_ROOT / "HAGIBIS_TRAINING_COMPANION.pdf"
CHROME_BIN = "/usr/bin/google-chrome"

VOLUMES = [
    "01_FAILURE_CASEBOOK.md",
    "02_BUILD_FROM_SCRATCH_GUIDES.md",
    "03_INCIDENT_CHAOS_RUNBOOK.md",
    "04_RED_BLUE_SECURITY_PLAYBOOK.md",
    "05_ADR_STUDY_PACK.md",
    "06_BENCHMARK_WORKBOOK.md",
    "07_ROLE_ONBOARDING_CHECKLISTS.md",
    "08_INSTRUCTOR_FACILITATION_GUIDE.md",
]

CSS = """
@page {
  size: letter; margin: 0.54in 0.50in 0.56in 0.50in;
  @top-left { content: "HAGIBIS v2.0.0 COMPLETE TRAINING COMPANION"; font-size: 6.8pt; letter-spacing: 0.08em; color: #64748b; font-family: system-ui, sans-serif; }
  @top-right { content: "CASEBOOK · GUIDES · DRILLS · ADRs"; font-size: 6.8pt; letter-spacing: 0.08em; color: #0284c7; font-family: system-ui, sans-serif; }
  @bottom-left { content: "github.com/CharleGutierrez/hagibis · Commit ef99528"; font-size: 6.8pt; color: #64748b; font-family: system-ui, sans-serif; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 6.8pt; font-weight: 700; color: #334155; font-family: system-ui, sans-serif; }
}
@page :first { margin: 0; @top-left{content:none;} @top-right{content:none;} @bottom-left{content:none;} @bottom-right{content:none;} }
* { box-sizing: border-box; }
body { font-family: "Inter", system-ui, -apple-system, "Segoe UI", sans-serif; font-size: 8.3pt; line-height: 1.40; color: #1e293b; margin: 0; }
.cover { width: 8.5in; height: 11in; padding: 0.85in 0.78in; color: #f8fafc; background: linear-gradient(148deg, #0b1120 0%, #1e1b4b 52%, #0284c7 100%); display: flex; flex-direction: column; justify-content: space-between; page-break-after: always; }
.cover-badge { display: inline-block; padding: 6px 14px; border-radius: 999px; background: rgba(56,189,248,0.18); border: 1px solid rgba(56,189,248,0.5); color: #7dd3fc; font-size: 8pt; font-weight: 700; letter-spacing: 0.14em; }
.cover-logo { width: 152px; height: 152px; border-radius: 22px; border: 2px solid rgba(56,189,248,0.55); margin: 16px 0; display: block; }
.cover h1 { font-size: 36pt; line-height: 1.05; margin: 6px 0 10px; color: #fff; }
.cover h2 { font-size: 12.8pt; line-height: 1.45; font-weight: 400; color: #bae6fd; max-width: 6.3in; margin: 0; }
.cover-foot { display: flex; justify-content: space-between; font-size: 8.2pt; color: #94a3b8; border-top: 1px solid rgba(148,163,184,0.25); padding-top: 14px; }
.vol { break-before: page; }
.track-banner { display: none; }
.vol-hdr { background: linear-gradient(90deg, #0f172a, #0284c7); color: #fff; border-radius: 8px; padding: 9px 14px; margin: 0 0 10px; }
.vol-hdr span { font-size: 7pt; letter-spacing: 0.14em; opacity: 0.85; font-weight: 700; }
.vol-hdr h1 { font-size: 15.5pt; margin: 2px 0 0; }
h2.mod-title, h2.sec-title { font-size: 11.4pt; color: #0f172a; border-bottom: 1.5px solid #cbd5e1; padding-bottom: 2px; margin: 10px 0 4px; break-after: avoid; }
h3 { font-size: 9.2pt; color: #0f172a; margin: 7px 0 3px; }
p { margin: 3px 0 5px; }
p.step-item { margin: 5px 0 2px; font-weight: 600; color: #0f172a; }
p.step-item span.step-num { display: inline-block; min-width: 15px; color: #0284c7; font-weight: 800; }
ul { margin: 2.5px 0 5px 16px; padding: 0; }
li { margin-bottom: 2px; }
code { font-family: "JetBrains Mono", ui-monospace, monospace; font-size: 7.3pt; background: #f1f5f9; color: #0f172a; padding: 0.5px 3px; border-radius: 2.5px; }
pre { background: #0f172a; color: #e2e8f0; border: 1px solid #1e293b; border-radius: 6px; padding: 6.5px 9px; font-size: 7pt; line-height: 1.36; overflow-wrap: anywhere; white-space: pre-wrap; margin: 4px 0 7px; break-inside: avoid; }
pre code { background: transparent; color: inherit; padding: 0; font-size: inherit; }
table { width: 100%; border-collapse: collapse; margin: 5px 0 8px; font-size: 7.7pt; }
th { background: #0f172a; color: #fff; text-align: left; padding: 4.5px 6px; }
td { padding: 4px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
tr:nth-child(even) td { background: #f8fafc; }
"""


def main() -> int:
    sections = []
    for idx, fname in enumerate(VOLUMES, start=1):
        md = (TRAIN_DIR / fname).read_text(encoding="utf-8")
        first_line = md.splitlines()[0].lstrip("# ").strip()
        # Ensure `_md_to_html` keeps full content by adding a dummy header line it strips past.
        body = _md_to_html("## Welcome\n" + "\n".join(md.splitlines()[1:]))
        # Remove the dummy `<h2>Welcome</h2>` emitted at the top of each volume.
        body = body.replace('<h2 class="mod-title">Welcome</h2>', "", 1)
        sections.append(f'<section class="vol"><div class="vol-hdr"><span>VOLUME {idx} OF {len(VOLUMES)}</span><h1>{first_line}</h1></div>{body}</section>')
    logo = _embed_logo()
    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8" /><title>Hagibis v2.0.0 Complete Training Companion</title><style>{CSS}</style></head><body>
    <section class="cover"><div>
      <span class="cover-badge">COMPLETE TRAINING COMPANION · 8 VOLUMES</span>
      {logo}
      <h1>HAGIBIS v2.0.0<br/>TRAINING<br/>COMPANION</h1>
      <h2>Failure Casebook · Build-From-Scratch Guides · Incident Chaos Drills · Red/Blue Security Playbook · ADR Study Pack · Benchmark Workbook · Role Onboarding Checklists · Instructor Guide</h2>
    </div><div class="cover-foot"><span>Companion to Masterclass &amp; Workshop PDFs</span><span>Baseline: <strong>ef99528</strong> · December 2026</span></div></section>
    {"".join(sections)}
    </body></html>"""
    with tempfile.TemporaryDirectory(prefix="hgb_comp_") as tmp:
        hp = Path(tmp) / "companion.html"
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
