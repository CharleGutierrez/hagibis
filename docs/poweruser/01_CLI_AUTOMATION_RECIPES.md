# Power-User Vol. 1 — CLI Composition, Aliases & Automation Recipes

Chain Hagibis JSON outputs into deterministic shell, hook, and CI workflows.

## 1. Load the `vfat`-Safe Helper Pack
```bash
source /media/toshiba/Lexar/hagibis/scripts/hgb_poweruser_recipes.sh
hgb_check --run-tests
hgb_forensics --markdown
hgb_parity
hgb_deleted_libs
```

## 2. Pipe `hgb agy` JSON into Python / `jq`
```bash
hgb agy map --json | python3 -m json.tool | head -n 30
hgb agy wasm --list --json | python3 -c "import json,sys; print(len(json.load(sys.stdin)))"
hgb agy otel --collect-hardware --json | python3 -m json.tool | head -n 35
hgb agy jobs --json | python3 -m json.tool
```

## 3. Declarative Workflow Manifests & Guarded Middleware
```bash
hgb agy run-manifest path/to/workflow.toml
hgb agy heal-middleware -- <command>
hgb agy sanitize < patch.diff
```

## 4. Pre-Push Verification Gate (CI / Git Hook)
```bash
PYTHONDONTWRITEBYTECODE=1 python3 scripts/workshop_check.py --json \
  | python3 -c "import json,sys; d=json.load(sys.stdin); print(d['passed'],'/',d['total']); raise SystemExit(0 if d['passed']==d['total'] else 1)"
```
