#!/usr/bin/env python3
"""Magazine-grade HTML/CSS/SVG -> PDF builder for Hagibis v2.0.0 Interactive Workshop.

Converts `/media/toshiba/Lexar/hagibis/docs/HAGIBIS_INTERACTIVE_WORKSHOP.md` into
`/media/toshiba/Lexar/hagibis/HAGIBIS_INTERACTIVE_WORKSHOP.pdf` using only Python
stdlib + headless Google Chrome (`/usr/bin/google-chrome`).
"""

from __future__ import annotations

import base64
import html as _html
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import List

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_MD = REPO_ROOT / "docs" / "HAGIBIS_INTERACTIVE_WORKSHOP.md"
OUT_PDF = REPO_ROOT / "HAGIBIS_INTERACTIVE_WORKSHOP.pdf"
COVER_ASSET = REPO_ROOT / "assets" / "hagibis-winged-sandal.png"
CHROME_BIN = "/usr/bin/google-chrome"


def _embed_logo() -> str:
    if not COVER_ASSET.is_file():
        return ""
    raw = COVER_ASSET.read_bytes()
    mime = "image/jpeg" if raw[:3] == b"\xff\xd8\xff" else "image/png"
    b64 = base64.b64encode(raw).decode("ascii")
    return f'<img class="cover-logo" src="data:{mime};base64,{b64}" alt="Hagibis Winged Sandal" />'


def _svg_for_mermaid(src: str) -> str:
    if "Track 1: Complete Beginner" in src:
        return """<svg viewBox="0 0 760 112" xmlns="http://www.w3.org/2000/svg" class="diagram">
          <rect x="6" y="6" width="748" height="100" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
          <rect x="20" y="24" width="128" height="64" rx="8" fill="#0ea5e9"/>
          <text x="84" y="49" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">TRACK 1 · M1–M3</text>
          <text x="84" y="66" text-anchor="middle" font-size="8.6" fill="#e0f2fe">Complete Beginner</text>
          <text x="84" y="79" text-anchor="middle" font-size="7.8" fill="#bae6fd">~2 hours</text>
          <polygon points="154,56 164,49 164,63" fill="#0284c7" transform="rotate(180 159 56)"/>
          <rect x="170" y="24" width="128" height="64" rx="8" fill="#4f46e5"/>
          <text x="234" y="49" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">TRACK 2 · M4–M6</text>
          <text x="234" y="66" text-anchor="middle" font-size="8.6" fill="#e0e7ff">Intermediate Ops</text>
          <text x="234" y="79" text-anchor="middle" font-size="7.8" fill="#c7d2fe">~2.5 hours</text>
          <polygon points="304,56 314,49 314,63" fill="#4f46e5" transform="rotate(180 309 56)"/>
          <rect x="320" y="24" width="128" height="64" rx="8" fill="#7c3aed"/>
          <text x="384" y="49" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">TRACK 3 · M7–M9</text>
          <text x="384" y="66" text-anchor="middle" font-size="8.6" fill="#ede9fe">Advanced Systems</text>
          <text x="384" y="79" text-anchor="middle" font-size="7.8" fill="#ddd6fe">~3 hours</text>
          <polygon points="454,56 464,49 464,63" fill="#7c3aed" transform="rotate(180 459 56)"/>
          <rect x="470" y="24" width="128" height="64" rx="8" fill="#047857"/>
          <text x="534" y="49" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">TRACK 4 · M10–M12</text>
          <text x="534" y="66" text-anchor="middle" font-size="8.6" fill="#d1fae5">Security Architect</text>
          <text x="534" y="79" text-anchor="middle" font-size="7.8" fill="#a7f3d0">~3 hours</text>
          <polygon points="604,56 614,49 614,63" fill="#b45309" transform="rotate(180 609 56)"/>
          <rect x="620" y="24" width="120" height="64" rx="8" fill="#b45309"/>
          <text x="680" y="49" text-anchor="middle" font-size="9.5" font-weight="700" fill="#fff">CAPSTONE</text>
          <text x="680" y="66" text-anchor="middle" font-size="8.6" fill="#fef3c7">Sovereign Drill</text>
          <text x="680" y="79" text-anchor="middle" font-size="7.8" fill="#fde68a">~1.5 hours</text>
        </svg>"""
    if "hgb blast-radius" in src:
        return """<svg viewBox="0 0 760 116" xmlns="http://www.w3.org/2000/svg" class="diagram">
          <rect x="6" y="6" width="748" height="104" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
          <rect x="22" y="34" width="130" height="48" rx="7" fill="#0f172a"/><text x="87" y="55" text-anchor="middle" font-size="9" font-weight="700" fill="#38bdf8">Proposed Change</text><text x="87" y="70" text-anchor="middle" font-size="8" fill="#cbd5e1">hgb blast-radius</text>
          <polygon points="158,58 168,51 168,65" fill="#475569" transform="rotate(180 163 58)"/>
          <rect x="176" y="18" width="170" height="24" rx="5" fill="#0284c7"/><text x="261" y="33" text-anchor="middle" font-size="8.2" font-weight="700" fill="#fff">Low Risk: hgb cow-sandbox</text>
          <rect x="176" y="46" width="170" height="24" rx="5" fill="#4f46e5"/><text x="261" y="61" text-anchor="middle" font-size="8.2" font-weight="700" fill="#fff">Uncertain: speculative / tournament</text>
          <rect x="176" y="74" width="170" height="24" rx="5" fill="#7c3aed"/><text x="261" y="89" text-anchor="middle" font-size="8.2" font-weight="700" fill="#fff">High Risk: hgb submarine</text>
          <polygon points="354,58 364,51 364,65" fill="#475569" transform="rotate(180 359 58)"/>
          <rect x="372" y="34" width="128" height="48" rx="7" fill="#0f172a"/><text x="436" y="55" text-anchor="middle" font-size="9" font-weight="700" fill="#f8fafc">Tests Pass?</text><text x="436" y="70" text-anchor="middle" font-size="8" fill="#94a3b8">Verify Gate</text>
          <polygon points="508,46 518,39 518,53" fill="#059669" transform="rotate(180 513 46)"/>
          <rect x="526" y="20" width="208" height="32" rx="6" fill="#047857"/><text x="630" y="40" text-anchor="middle" font-size="8.8" font-weight="700" fill="#fff">YES → Promote Verified Change</text>
          <polygon points="508,72 518,65 518,79" fill="#dc2626" transform="rotate(180 513 72)"/>
          <rect x="526" y="62" width="208" height="32" rx="6" fill="#b91c1c"/><text x="630" y="82" text-anchor="middle" font-size="8.8" font-weight="700" fill="#fff">NO → hgb bisect Regression Hunt</text>
        </svg>"""
    if "resolve_storage_paths" in src:
        return """<svg viewBox="0 0 760 98" xmlns="http://www.w3.org/2000/svg" class="diagram">
          <rect x="6" y="6" width="748" height="86" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
          <rect x="22" y="26" width="146" height="46" rx="7" fill="#0f172a"/><text x="95" y="46" text-anchor="middle" font-size="8.8" font-weight="700" fill="#38bdf8">paths.env / Env Vars</text><text x="95" y="61" text-anchor="middle" font-size="7.8" fill="#cbd5e1">XDG + Mount Overrides</text>
          <polygon points="174,49 184,42 184,56" fill="#0284c7" transform="rotate(180 179 49)"/>
          <rect x="192" y="26" width="178" height="46" rx="7" fill="#0284c7"/><text x="281" y="46" text-anchor="middle" font-size="8.6" font-weight="700" fill="#fff">Python &amp; Rust Discovery</text><text x="281" y="61" text-anchor="middle" font-size="7.4" fill="#e0f2fe">resolve / discover_hagibis_storage_paths</text>
          <polygon points="376,49 386,42 386,56" fill="#4f46e5" transform="rotate(180 381 49)"/>
          <rect x="394" y="26" width="168" height="46" rx="7" fill="#4f46e5"/><text x="478" y="46" text-anchor="middle" font-size="8.6" font-weight="700" fill="#fff">Remount Resync</text><text x="478" y="61" text-anchor="middle" font-size="7.4" fill="#e0e7ff">auto_resync_directory()</text>
          <polygon points="568,49 578,42 578,56" fill="#047857" transform="rotate(180 573 49)"/>
          <rect x="586" y="26" width="152" height="46" rx="7" fill="#047857"/><text x="662" y="46" text-anchor="middle" font-size="8.6" font-weight="700" fill="#fff">Zero Lost Writes</text><text x="662" y="61" text-anchor="middle" font-size="7.4" fill="#d1fae5">SHA-256 Verified Sync</text>
        </svg>"""
    if "claim_due_batch" in src:
        return """<svg viewBox="0 0 760 100" xmlns="http://www.w3.org/2000/svg" class="diagram">
          <rect x="6" y="6" width="748" height="88" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
          <rect x="24" y="27" width="150" height="46" rx="7" fill="#0f172a"/><text x="99" y="47" text-anchor="middle" font-size="9" font-weight="700" fill="#38bdf8">PENDING (SQLite WAL)</text><text x="99" y="61" text-anchor="middle" font-size="7.6" fill="#cbd5e1">strict_acid + BLAKE2b</text>
          <polygon points="180,50 190,43 190,57" fill="#0284c7" transform="rotate(180 185 50)"/>
          <rect x="198" y="27" width="154" height="46" rx="7" fill="#0284c7"/><text x="275" y="47" text-anchor="middle" font-size="9" font-weight="700" fill="#fff">LEASED (IN_FLIGHT)</text><text x="275" y="61" text-anchor="middle" font-size="7.6" fill="#e0f2fe">claim_due_batch()</text>
          <polygon points="358,50 368,43 368,57" fill="#047857" transform="rotate(180 363 50)"/>
          <rect x="376" y="27" width="158" height="46" rx="7" fill="#047857"/><text x="455" y="47" text-anchor="middle" font-size="9" font-weight="700" fill="#fff">DELIVERED (OK)</text><text x="455" y="61" text-anchor="middle" font-size="7.6" fill="#d1fae5">Circuit Closed / Token Checked</text>
          <polygon points="540,50 550,43 550,57" fill="#b91c1c" transform="rotate(180 545 50)"/>
          <rect x="558" y="27" width="176" height="46" rx="7" fill="#b45309"/><text x="646" y="47" text-anchor="middle" font-size="9" font-weight="700" fill="#fff">RETRY / DLQ</text><text x="646" y="61" text-anchor="middle" font-size="7.6" fill="#fef3c7">release_lease() or Dead-Letter</text>
        </svg>"""
    if "AdaptiveTelemetrySampler" in src:
        return """<svg viewBox="0 0 760 98" xmlns="http://www.w3.org/2000/svg" class="diagram">
          <rect x="6" y="6" width="748" height="86" rx="10" fill="#f8fafc" stroke="#cbd5e1" stroke-width="1.4"/>
          <rect x="20" y="26" width="132" height="46" rx="7" fill="#0f172a"/><text x="86" y="46" text-anchor="middle" font-size="8.2" font-weight="700" fill="#38bdf8">AdaptiveSampler</text><text x="86" y="61" text-anchor="middle" font-size="7.5" fill="#cbd5e1">Hardware Telemetry</text>
          <rect x="168" y="26" width="132" height="46" rx="7" fill="#0284c7"/><text x="234" y="46" text-anchor="middle" font-size="8.2" font-weight="700" fill="#fff">LockFreeMetricsRing</text><text x="234" y="61" text-anchor="middle" font-size="7.5" fill="#e0f2fe">Zero-Lock Buffer</text>
          <rect x="316" y="26" width="136" height="46" rx="7" fill="#4f46e5"/><text x="384" y="46" text-anchor="middle" font-size="8.2" font-weight="700" fill="#fff">MmapRingStager</text><text x="384" y="61" text-anchor="middle" font-size="7.5" fill="#e0e7ff">Local RAMFS/NVMe</text>
          <rect x="468" y="26" width="132" height="46" rx="7" fill="#7c3aed"/><text x="534" y="46" text-anchor="middle" font-size="8.2" font-weight="700" fill="#fff">AsyncBatchedSink</text><text x="534" y="61" text-anchor="middle" font-size="7.5" fill="#ede9fe">Off-Thread Flush</text>
          <rect x="616" y="26" width="124" height="46" rx="7" fill="#047857"/><text x="678" y="46" text-anchor="middle" font-size="8.2" font-weight="700" fill="#fff">hgb-otel Sink</text><text x="678" y="61" text-anchor="middle" font-size="7.5" fill="#d1fae5">AsyncWriteBackCache</text>
        </svg>"""
    return f'<pre class="mermaid-fallback"><code>{_html.escape(src)}</code></pre>'


def _inline(text: str) -> str:
    esc = _html.escape(text)
    esc = re.sub(r"`([^`]+)`", lambda m: f"<code>{m.group(1)}</code>", esc)
    esc = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", esc)
    esc = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", esc)
    return esc


def _md_to_html(md: str) -> str:
    lines = md.splitlines()
    out: List[str] = []
    i = 0
    in_ul = False
    in_ol = False
    in_table = False
    table_header_done = False

    def close_lists() -> None:
        nonlocal in_ul, in_ol
        if in_ul:
            out.append("</ul>")
            in_ul = False
        if in_ol:
            out.append("</ol>")
            in_ol = False

    def close_table() -> None:
        nonlocal in_table, table_header_done
        if in_table:
            out.append("</tbody></table>")
            in_table = False
            table_header_done = False

    # Skip leading title block (rendered as bespoke Cover Page).
    while i < len(lines) and not lines[i].startswith("## Welcome"):
        i += 1

    while i < len(lines):
        raw = lines[i]
        s = raw.strip()

        if s.startswith("```"):
            close_lists()
            close_table()
            lang = s[3:].strip().lower()
            i += 1
            buf: List[str] = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            code_txt = "\n".join(buf)
            if lang == "mermaid":
                out.append(_svg_for_mermaid(code_txt))
            else:
                out.append(f'<pre><code>{_html.escape(code_txt)}</code></pre>')
            continue

        if not s or s == "---":
            close_lists()
            close_table()
            i += 1
            continue

        if s.startswith("|") and s.endswith("|"):
            close_lists()
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(re.fullmatch(r":?-+:?", c) for c in cells):
                i += 1
                continue
            if not in_table:
                out.append("<table><thead><tr>" + "".join(f"<th>{_inline(c)}</th>" for c in cells) + "</tr></thead><tbody>")
                in_table = True
                table_header_done = True
            else:
                out.append("<tr>" + "".join(f"<td>{_inline(c)}</td>" for c in cells) + "</tr>")
            i += 1
            continue
        else:
            close_table()

        if s.startswith("# "):
            close_lists()
            title = s[2:].strip()
            cls = "track-banner"
            if "Track 1" in title:
                cls += " t1"
            elif "Track 2" in title:
                cls += " t2"
            elif "Track 3" in title:
                cls += " t3"
            elif "Track 4" in title:
                cls += " t4"
            elif "Capstone" in title:
                cls += " cap"
            else:
                cls += " app"
            out.append(f'<div class="{cls}"><div class="track-kicker">HAGIBIS v2.0.0 WORKSHOP</div><h1>{_inline(title)}</h1></div>')
            i += 1
            continue

        if s.startswith("## "):
            close_lists()
            title = s[3:].strip()
            pb = ' class="mod-title"' if (title.startswith("Module ") or title.startswith("Welcome")) else ' class="sec-title"'
            out.append(f"<h2{pb}>{_inline(title)}</h2>")
            i += 1
            continue

        if s.startswith("### "):
            close_lists()
            out.append(f"<h3>{_inline(s[4:].strip())}</h3>")
            i += 1
            continue

        if s.startswith("> "):
            close_lists()
            qbuf: List[str] = []
            while i < len(lines) and lines[i].strip().startswith(">"):
                qbuf.append(lines[i].strip().lstrip(">").strip())
                i += 1
            qhtml = "<br/>".join(_inline(x) for x in qbuf)
            kind = "quiz" if ("**Q" in " ".join(qbuf) or "Checkpoint" in " ".join(qbuf)) else "callout"
            out.append(f'<div class="{kind}">{qhtml}</div>')
            continue

        m_ul = re.match(r"^[-*]\s+(.*)$", s)
        if m_ul:
            if in_ol:
                out.append("</ol>")
                in_ol = False
            if not in_ul:
                out.append("<ul>")
                in_ul = True
            item = m_ul.group(1)
            if item.startswith("[ ] "):
                out.append(f'<li class="chk">&#9744; {_inline(item[4:])}</li>')
            elif item.startswith("[x] ") or item.startswith("[X] "):
                out.append(f'<li class="chk">&#9745; {_inline(item[4:])}</li>')
            else:
                out.append(f"<li>{_inline(item)}</li>")
            i += 1
            continue

        m_ol = re.match(r"^(\d+)\.\s+(.*)$", s)
        if m_ol:
            close_lists()
            out.append(f'<p class="step-item"><span class="step-num">{m_ol.group(1)}.</span> {_inline(m_ol.group(2))}</p>')
            i += 1
            continue

        close_lists()
        out.append(f"<p>{_inline(s)}</p>")
        i += 1

    close_lists()
    close_table()
    return "\n".join(out)


CSS = """
@page {
  size: letter;
  margin: 0.54in 0.50in 0.56in 0.50in;
  @top-left { content: "HAGIBIS v2.0.0 INTERACTIVE WORKSHOP"; font-size: 6.8pt; letter-spacing: 0.09em; color: #64748b; font-family: system-ui, sans-serif; }
  @top-right { content: "BEGINNER → SOVEREIGN ARCHITECT"; font-size: 6.8pt; letter-spacing: 0.09em; color: #0284c7; font-family: system-ui, sans-serif; }
  @bottom-left { content: "github.com/CharleGutierrez/hagibis · Commit afa74f0 / 476e512"; font-size: 6.8pt; color: #64748b; font-family: system-ui, sans-serif; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font-size: 6.8pt; font-weight: 700; color: #334155; font-family: system-ui, sans-serif; }
}
@page :first {
  margin: 0;
  @top-left { content: none; } @top-right { content: none; }
  @bottom-left { content: none; } @bottom-right { content: none; }
}
* { box-sizing: border-box; }
body { font-family: "Inter", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; font-size: 8.2pt; line-height: 1.38; color: #1e293b; margin: 0; }
.cover {
  width: 8.5in; height: 11in; padding: 0.85in 0.78in; color: #f8fafc;
  background: linear-gradient(148deg, #0b1120 0%, #0f172a 46%, #064e3b 100%);
  display: flex; flex-direction: column; justify-content: space-between;
  page-break-after: always;
}
.cover-hero { display: flex; flex-direction: column; align-items: flex-start; gap: 16px; }
.cover-badge { display: inline-block; padding: 6px 14px; border-radius: 999px; background: rgba(16,185,129,0.18); border: 1px solid rgba(52,211,153,0.55); color: #6ee7b7; font-size: 8pt; font-weight: 700; letter-spacing: 0.14em; }
.cover-logo { width: 152px; height: 152px; object-fit: cover; border-radius: 22px; border: 2px solid rgba(52,211,153,0.55); box-shadow: 0 20px 50px rgba(0,0,0,0.45); display: block; }
.cover h1 { font-size: 36pt; line-height: 1.04; margin: 2px 0 6px; letter-spacing: -0.025em; color: #fff; }
.cover h2 { font-size: 12.8pt; line-height: 1.44; font-weight: 400; color: #d1fae5; max-width: 6.4in; margin: 0; }
.cover-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 11px; margin-top: 26px; width: 100%; }
.cover-stat { background: rgba(255,255,255,0.06); border: 1px solid rgba(148,163,184,0.25); border-radius: 10px; padding: 11px 13px; }
.cover-stat .val { font-size: 15pt; font-weight: 800; color: #34d399; }
.cover-stat .lbl { font-size: 7.7pt; color: #cbd5e1; margin-top: 2px; }
.cover-foot { display: flex; justify-content: space-between; font-size: 8.2pt; color: #94a3b8; border-top: 1px solid rgba(148,163,184,0.25); padding-top: 14px; }

.track-banner { break-before: page; border-radius: 9px; padding: 11px 16px; color: #fff; margin: 0 0 10px; }
.track-banner.t1 { background: linear-gradient(90deg, #0284c7, #0ea5e9); }
.track-banner.t2 { background: linear-gradient(90deg, #4338ca, #6366f1); }
.track-banner.t3 { background: linear-gradient(90deg, #6d28d9, #8b5cf6); }
.track-banner.t4 { background: linear-gradient(90deg, #047857, #10b981); }
.track-banner.cap { background: linear-gradient(90deg, #b45309, #f59e0b); }
.track-banner.app { background: linear-gradient(90deg, #0f172a, #334155); }
.track-kicker { font-size: 6.8pt; font-weight: 700; letter-spacing: 0.14em; opacity: 0.88; }
.track-banner h1 { font-size: 17pt; margin: 2px 0 0; letter-spacing: -0.015em; }

h2.mod-title { font-size: 13pt; color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 3px; margin: 12px 0 6px; break-after: avoid; }
h2.sec-title { font-size: 12pt; color: #0f172a; border-bottom: 1.5px solid #cbd5e1; padding-bottom: 2px; margin: 10px 0 5px; break-after: avoid; }
h3 { font-size: 9.2pt; color: #0f172a; margin: 8px 0 3px; break-after: avoid; }
p { margin: 3px 0 5px; }
ul, ol { margin: 2.5px 0 5px 16px; padding: 0; }
li { margin-bottom: 2px; }
li.chk { list-style: none; margin-left: -14px; }
p.step-item { margin: 5px 0 2px; font-weight: 600; color: #0f172a; }
p.step-item span.step-num { display: inline-block; min-width: 15px; color: #0284c7; font-weight: 800; }
code { font-family: "JetBrains Mono", "Fira Code", ui-monospace, monospace; font-size: 7.2pt; background: #f1f5f9; color: #0f172a; padding: 0.5px 3px; border-radius: 2.5px; }
pre { background: #0f172a; color: #e2e8f0; border: 1px solid #1e293b; border-radius: 6px; padding: 6.5px 9px; font-size: 6.85pt; line-height: 1.34; overflow-wrap: anywhere; white-space: pre-wrap; margin: 3.5px 0 6px; break-inside: avoid; }
pre code { background: transparent; color: inherit; padding: 0; font-size: inherit; }
table { width: 100%; border-collapse: collapse; margin: 5px 0 8px; font-size: 7.45pt; break-inside: auto; }
thead { display: table-header-group; }
tr { break-inside: avoid; }
th { background: #0f172a; color: #f8fafc; text-align: left; padding: 4px 6px; font-weight: 700; }
td { padding: 3.5px 6px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
tbody tr:nth-child(even) td { background: #f8fafc; }
.diagram { width: 100%; height: auto; margin: 6px 0 8px; break-inside: avoid; }
.callout { background: #fffbeb; border-left: 3.5px solid #d97706; border-radius: 0 6px 6px 0; padding: 6px 9px; margin: 5px 0 7px; font-size: 7.75pt; break-inside: avoid; }
.quiz { background: #eff6ff; border-left: 3.5px solid #0284c7; border-radius: 0 6px 6px 0; padding: 6px 9px; margin: 5px 0 7px; font-size: 7.75pt; break-inside: avoid; }
"""


def main() -> int:
    md = SRC_MD.read_text(encoding="utf-8")
    body = _md_to_html(md)
    logo = _embed_logo()
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<title>Hagibis v2.0.0 Beginner-to-Advanced Interactive Workshop</title>
<style>{CSS}</style>
</head>
<body>
<section class="cover">
  <div class="cover-hero">
    <span class="cover-badge">HANDS-ON INTERACTIVE WORKSHOP · v2.0.0 EDITION</span>
    {logo}
    <h1>HAGIBIS<br/>BEGINNER TO<br/>ADVANCED WORKSHOP</h1>
    <h2>4 Tracks · 12 Progressive Lab Modules · Capstone Sovereign Drill · Checkpoint Quizzes, Answer Key, Self-Grading Scorecard &amp; Operator Reference</h2>
    <div class="cover-grid">
      <div class="cover-stat"><div class="val">4 Tracks</div><div class="lbl">Beginner → Architect</div></div>
      <div class="cover-stat"><div class="val">12 Labs</div><div class="lbl">Guided Modules + Checks</div></div>
      <div class="cover-stat"><div class="val">12 Quizzes</div><div class="lbl">With Full Answer Key</div></div>
      <div class="cover-stat"><div class="val">~10–12 h</div><div class="lbl">Self-Paced or Live</div></div>
    </div>
  </div>
  <div class="cover-foot">
    <span>Authored by AI Workshop Curriculum Expert · Hagibis Project</span>
    <span>Baseline: <strong>afa74f0 / 476e512</strong> · December 2026</span>
  </div>
</section>
<main>{body}</main>
</body>
</html>
"""
    with tempfile.TemporaryDirectory(prefix="hgb_ws_") as tmp:
        html_path = Path(tmp) / "workshop.html"
        html_path.write_text(html, encoding="utf-8")
        res = subprocess.run(
            [
                CHROME_BIN,
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--no-pdf-header-footer",
                f"--print-to-pdf={OUT_PDF}",
                html_path.as_uri(),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode != 0 or not OUT_PDF.is_file():
            print("Chrome PDF build failed:", res.stderr, file=sys.stderr)
            return 1
    print(f"[OK] Built {OUT_PDF} ({OUT_PDF.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
