#!/usr/bin/env python3
"""Verify Web IDE / Cockpit UI parity against canonical L1-L15 contract & JS hygiene."""

import collections
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONTRACT_RS = ROOT / "crates/hgb-core/src/cockpit_contract.rs"
INDEX_HTML = ROOT / "crates/hgb-nextgen/dist/index.html"
HUB_RS = ROOT / "crates/hgb-nextgen/src/telemetry_websocket_hub.rs"


def main() -> int:
    contract_src = CONTRACT_RS.read_text(encoding="utf-8")
    html = INDEX_HTML.read_text(encoding="utf-8")
    hub = HUB_RS.read_text(encoding="utf-8")

    ids = re.findall(r'id:\s*"([^"]+)"', contract_src)
    errors: list[str] = []

    if len(ids) != 15:
        errors.append(f"Expected 15 canonical pipelines in cockpit_contract.rs, found {len(ids)}")

    missing_html = [pid for pid in ids if pid not in html]
    missing_hub = [pid for pid in ids if pid not in hub]
    if missing_html:
        errors.append(f"Missing in dist/index.html: {missing_html}")
    if missing_hub:
        errors.append(f"Missing in telemetry_websocket_hub.rs: {missing_hub}")

    scripts = "\n".join(re.findall(r"<script[^>]*>(.*?)</script>", html, re.S))
    fns = re.findall(r"^\s*(?:async\s+)?function\s+([A-Za-z0-9_]+)\s*\(", scripts, re.M)
    dups = sorted(k for k, v in collections.Counter(fns).items() if v > 1)
    if dups:
        errors.append(f"Duplicate top-level JS functions in dist/index.html: {dups}")

    fn_set = set(fns)
    onclicks = re.findall(r'onclick="([A-Za-z0-9_]+)\(', html)
    missing_onclick = sorted(set(x for x in onclicks if x not in fn_set))
    if missing_onclick:
        errors.append(f"Unresolved onclick handlers in dist/index.html: {missing_onclick}")

    if "plaintext JSON" in html:
        errors.append("Stale 'plaintext JSON' credential claim still present in dist/index.html")

    if errors:
        for e in errors:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1

    print(
        f"[OK] UI parity verified: {len(ids)}/15 L1-L15 pipelines, "
        f"{len(fns)} JS funcs (0 dups), {len(onclicks)} onclicks (0 missing), encrypted vault copy OK"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
