#!/usr/bin/env bash
# Hardware-Safe Launcher for Hagibis Visual IDE (`hgb ide`)
# Tuned for 8GB RAM / Intel Core i3 (2-core/4-thread) / Intel HD 620 ultraportables
# Eliminates OOM spikes, thermal runaway, and sudden laptop restarts.

set -euo pipefail

export TOKIO_WORKER_THREADS="${TOKIO_WORKER_THREADS:-2}"
export RAYON_NUM_THREADS="${RAYON_NUM_THREADS:-2}"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-2}"
export OLLAMA_NUM_PARALLEL="${OLLAMA_NUM_PARALLEL:-1}"
export OLLAMA_MAX_LOADED_MODELS="${OLLAMA_MAX_LOADED_MODELS:-1}"
export OLLAMA_NUM_THREADS="${OLLAMA_NUM_THREADS:-2}"
export OMP_NUM_THREADS="${OMP_NUM_THREADS:-2}"
export MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}"

HGB_BIN="${HGB_BIN:-hgb}"
if ! command -v "$HGB_BIN" >/dev/null 2>&1; then
    if [[ -x "$HOME/.cargo/bin/hgb" ]]; then
        HGB_BIN="$HOME/.cargo/bin/hgb"
    else
        echo "Error: hgb binary not found in PATH or ~/.cargo/bin/hgb" >&2
        exit 1
    fi
fi

# Run with lower CPU scheduling priority (nice 12) and low I/O priority (ionice)
# so desktop compositor, browser UI, and thermal governor stay responsive.
exec nice -n 12 ionice -c 2 -n 6 "$HGB_BIN" ide "$@"
