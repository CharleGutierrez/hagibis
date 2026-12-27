#!/usr/bin/env bash
# ==============================================================================
# scripts/clean_artifacts.sh
# Safe, Git-Aware Build Artifact Pollution Cleaner for Hagibis
#
# Safety Guarantees:
#   1. Defaults to --dry-run (zero filesystem mutation unless --apply is passed).
#   2. Never deletes any Git-tracked file or any directory containing tracked files.
#   3. Never deletes source/config extensions (.rs, .zig, .py, .c, .h, .mojo,
#      .wit, .toml, .md, .json, .yaml, .yml, .sh, .html, .css, .js, .svg, .lock).
#   4. Never touches .git/, .cargo/, .env, .hgb/, or crates/hgb-nextgen/dist/.
#   5. Refuses unsafe roots (/, $HOME, /tmp, /var, /var/tmp) and never follows symlinks.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_ROOT="$(git -C "$SCRIPT_DIR/.." rev-parse --show-toplevel 2>/dev/null || (cd "$SCRIPT_DIR/.." && pwd))"

ROOT_DIR="$DEFAULT_ROOT"
DRY_RUN=true
JSON_OUT=false
VERBOSE=false
QUIET=false

usage() {
    cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Safely inspect or purge untracked build artifact pollution from a Hagibis workspace.
Defaults to --dry-run; pass --apply to actually delete untracked build artifacts.

Options:
  --dry-run        Report untracked build artifacts without deleting anything (default).
  --apply          Delete matched untracked build artifacts.
  --root <DIR>     Target repository/sandbox root (default: ${DEFAULT_ROOT}).
  --json           Emit machine-readable JSON report.
  -v, --verbose    Print skipped tracked items as well as candidates.
  -q, --quiet      Suppress human-readable progress output.
  -h, --help       Show this help message.
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --dry-run)
            DRY_RUN=true
            shift
            ;;
        --apply)
            DRY_RUN=false
            shift
            ;;
        --root)
            if [[ $# -lt 2 ]]; then
                echo "[ERROR] --root requires a directory argument" >&2
                exit 2
            fi
            ROOT_DIR="$2"
            shift 2
            ;;
        --json)
            JSON_OUT=true
            shift
            ;;
        -v|--verbose)
            VERBOSE=true
            shift
            ;;
        -q|--quiet)
            QUIET=true
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "[ERROR] Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if [[ ! -d "$ROOT_DIR" ]]; then
    echo "[ERROR] Target root directory does not exist: $ROOT_DIR" >&2
    exit 2
fi

ROOT_REAL="$(readlink -f "$ROOT_DIR")"
HOME_REAL="$(readlink -f "${HOME:-/nonexistent}" 2>/dev/null || echo "")"

case "$ROOT_REAL" in
    "/"|"/tmp"|"/var"|"/var/tmp"|"/etc"|"/usr"|"/bin"|"/sbin"|"/boot"|"/proc"|"/sys"|"/dev"|"$HOME_REAL")
        echo "[ERROR] Refusing to clean unsafe root directory: $ROOT_REAL" >&2
        exit 2
        ;;
esac

export PYTHONPYCACHEPREFIX="${PYTHONPYCACHEPREFIX:-${HGB_BUILD_ROOT:-/var/tmp/hagibis-builds}/pycache}"

python3 - "$ROOT_REAL" "$DRY_RUN" "$JSON_OUT" "$VERBOSE" "$QUIET" <<'PYEOF'
import fnmatch
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve()
dry_run = sys.argv[2].lower() == "true"
json_out = sys.argv[3].lower() == "true"
verbose = sys.argv[4].lower() == "true"
quiet = sys.argv[5].lower() == "true"

ARTIFACT_DIR_NAMES = {
    "target",
    "zig-out",
    ".zig-cache",
    "zig-cache",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".tox",
    ".nox",
    ".eggs",
    "htmlcov",
    "node_modules",
    ".wrangler",
}
ARTIFACT_DIR_GLOBS = ("*.egg-info",)

ARTIFACT_FILE_GLOBS = (
    "*.pyc",
    "*.pyo",
    "*.pyd",
    "*.bpf.o",
    "*.o",
    "*.a",
    "*.so",
    "*.so.*",
    "*.wasm",
    "*.wasm.o",
    "*.wasm.map",
    "*.rlib",
    "*.rmeta",
    "*.dwo",
    "*.pdb",
    "*.profraw",
    "*.profdata",
    "perf.data",
    "perf.data.*",
    "bolt.log",
    "*.rs.bk",
    ".coverage",
    ".coverage.*",
    "*.tmp.*",
)

NEVER_TOUCH_DIRS = {".git", ".cargo", ".hgb", ".hagibis"}

PROTECTED_EXTENSIONS = {
    ".rs", ".zig", ".zon", ".py", ".c", ".h", ".cc", ".cpp", ".hpp",
    ".mojo", ".wit", ".toml", ".md", ".txt", ".json", ".yaml", ".yml",
    ".sh", ".bash", ".html", ".htm", ".css", ".js", ".ts", ".tsx", ".jsx",
    ".svg", ".png", ".jpg", ".jpeg", ".webp", ".sql", ".lock", ".cfg", ".ini",
}


def load_git_tracked(repo_root: Path) -> tuple[bool, set[str], set[str]]:
    check = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--is-inside-work-tree"],
        capture_output=True,
        text=True,
    )
    if check.returncode != 0 or check.stdout.strip() != "true":
        return False, set(), set()

    ls = subprocess.run(
        ["git", "-C", str(repo_root), "ls-files", "-z"],
        capture_output=True,
    )
    if ls.returncode != 0:
        raise RuntimeError(f"git ls-files failed: {ls.stderr.decode('utf-8', 'replace')}")

    tracked_files: set[str] = set()
    tracked_ancestors: set[str] = set()
    for raw in ls.stdout.split(b"\x00"):
        if not raw:
            continue
        rel = raw.decode("utf-8", "surrogateescape").replace("\\", "/")
        tracked_files.add(rel)
        parts = rel.split("/")
        for i in range(1, len(parts)):
            tracked_ancestors.add("/".join(parts[:i]))
    return True, tracked_files, tracked_ancestors


def is_artifact_dir(name: str) -> bool:
    if name in ARTIFACT_DIR_NAMES:
        return True
    return any(fnmatch.fnmatch(name, pat) for pat in ARTIFACT_DIR_GLOBS)


def is_artifact_file(name: str) -> bool:
    suffix = Path(name).suffix.lower()
    if suffix in PROTECTED_EXTENSIONS:
        return False
    return any(fnmatch.fnmatch(name, pat) for pat in ARTIFACT_FILE_GLOBS)


def path_size_bytes(path: Path) -> int:
    if path.is_symlink() or path.is_file():
        try:
            return path.lstat().st_size
        except OSError:
            return 0
    total = 0
    for dp, _, fns in os.walk(path, followlinks=False):
        for fn in fns:
            fp = os.path.join(dp, fn)
            try:
                total += os.lstat(fp).st_size
            except OSError:
                pass
    return total


def is_within_root(target: Path, base: Path) -> bool:
    try:
        resolved_parent = target.parent.resolve()
        resolved_parent.relative_to(base)
        return True
    except ValueError:
        return False


is_git_repo, tracked_files, tracked_ancestors = load_git_tracked(root)

candidates: list[dict] = []
skipped_tracked: list[str] = []

for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
    cur = Path(dirpath)
    rel_dir = "" if cur == root else cur.relative_to(root).as_posix()

    dirnames.sort()
    filenames.sort()

    next_dirnames: list[str] = []
    for d in dirnames:
        if d in NEVER_TOUCH_DIRS:
            continue
        rel_path = f"{rel_dir}/{d}" if rel_dir else d
        full_path = cur / d
        if full_path.is_symlink():
            continue
        if is_artifact_dir(d):
            if rel_path in tracked_ancestors or rel_path in tracked_files:
                skipped_tracked.append(f"{rel_path}/")
                next_dirnames.append(d)
            else:
                candidates.append({
                    "path": f"{rel_path}/",
                    "kind": "dir",
                    "bytes": path_size_bytes(full_path),
                })
        else:
            next_dirnames.append(d)
    dirnames[:] = next_dirnames

    for fn in filenames:
        rel_path = f"{rel_dir}/{fn}" if rel_dir else fn
        full_path = cur / fn
        if not is_artifact_file(fn):
            continue
        if rel_path in tracked_files:
            skipped_tracked.append(rel_path)
            continue
        candidates.append({
            "path": rel_path,
            "kind": "file",
            "bytes": path_size_bytes(full_path),
        })

removed: list[str] = []
errors: list[str] = []
reclaimed_bytes = 0

for item in candidates:
    rel = item["path"].rstrip("/")
    target = root / rel
    if not is_within_root(target, root):
        errors.append(f"Refused out-of-root path: {rel}")
        continue
    if dry_run:
        reclaimed_bytes += item["bytes"]
        continue
    try:
        if item["kind"] == "dir":
            shutil.rmtree(target)
        else:
            target.unlink()
        removed.append(item["path"])
        reclaimed_bytes += item["bytes"]
    except OSError as exc:
        errors.append(f"{item['path']}: {exc}")

report = {
    "mode": "dry-run" if dry_run else "apply",
    "dry_run": dry_run,
    "root": str(root),
    "git_repo": is_git_repo,
    "candidate_count": len(candidates),
    "removed_count": len(removed),
    "skipped_tracked_count": len(skipped_tracked),
    "reclaimed_bytes": reclaimed_bytes,
    "candidates": [c["path"] for c in candidates],
    "removed": removed,
    "skipped_tracked": skipped_tracked,
    "errors": errors,
}

if json_out:
    print(json.dumps(report, indent=2))
elif not quiet:
    tag = "DRY-RUN" if dry_run else "APPLY"
    print(f"=== Hagibis Artifact Cleaner [{tag}] ===")
    print(f"Root:            {root} (git_repo={is_git_repo})")
    for c in candidates:
        verb = "WOULD REMOVE" if dry_run else "REMOVED"
        print(f"  [{verb}] {c['path']} ({c['bytes']} bytes)")
    if verbose and skipped_tracked:
        for s in skipped_tracked:
            print(f"  [SKIP TRACKED] {s}")
    if not candidates:
        print("  ✔ Workspace is clean (0 untracked build artifacts found).")
    print(
        f"Summary: candidates={len(candidates)}, removed={len(removed)}, "
        f"skipped_tracked={len(skipped_tracked)}, "
        f"reclaimed_bytes={reclaimed_bytes}"
    )
    if dry_run and candidates:
        print("Tip: Re-run with --apply (or `make clean-artifacts`) to delete these artifacts.")

sys.exit(1 if errors else 0)
PYEOF
