#!/usr/bin/env python3
"""Verify canonical WIT interface parity across root `wit/`, `crates/*/wit/`, and `skills/*/wit/`.

Also checks `wit/WIT_MANIFEST.json` SHA-256 digests to prevent interface drift
between native Rust/Mojo builds and WebAssembly Component Model targets.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parents[1]
CANONICAL_DIR = REPO_ROOT / "wit"
MANIFEST_PATH = CANONICAL_DIR / "WIT_MANIFEST.json"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def discover_wit_files() -> Dict[str, List[Path]]:
    groups: Dict[str, List[Path]] = {}
    for pattern in ("wit/*.wit", "crates/*/wit/*.wit", "skills/*/wit/*.wit"):
        for p in sorted(REPO_ROOT.glob(pattern)):
            if p.is_file():
                groups.setdefault(p.name, []).append(p)
    return groups


def verify_parity(*, update_manifest: bool = False) -> int:
    groups = discover_wit_files()
    mismatches: List[str] = []
    manifest_entries: Dict[str, Dict[str, object]] = {}

    for name, paths in sorted(groups.items()):
        digests = {str(p.relative_to(REPO_ROOT)): sha256_file(p) for p in paths}
        unique = set(digests.values())
        if len(unique) > 1:
            mismatches.append(f"WIT divergence detected for {name}: {digests}")
        canonical = CANONICAL_DIR / name
        manifest_entries[name] = {
            "sha256": sha256_file(canonical) if canonical.is_file() else next(iter(unique)),
            "canonical_in_root": canonical.is_file(),
            "locations": list(digests.keys()),
        }

    if update_manifest:
        MANIFEST_PATH.write_text(
            json.dumps({"schema_version": "1.0.0", "interfaces": manifest_entries}, indent=2, sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
    elif MANIFEST_PATH.is_file():
        saved = json.loads(MANIFEST_PATH.read_text(encoding="utf-8")).get("interfaces", {})
        for name, entry in manifest_entries.items():
            if name not in saved or saved[name].get("sha256") != entry["sha256"]:
                mismatches.append(f"Manifest digest drift for {name}")

    if mismatches:
        for m in mismatches:
            print(f"[ERROR] {m}", file=sys.stderr)
        return 1
    print(f"[OK] Verified {len(groups)} unique WIT interfaces with 0 divergences.")
    return 0


if __name__ == "__main__":
    raise SystemExit(verify_parity(update_manifest="--update-manifest" in sys.argv))
