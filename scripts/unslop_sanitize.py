#!/usr/bin/env python3
"""
scripts/unslop_sanitize.py

Hagibis Unslop Sanitizer (Integration 2):
Deterministic multi-stage LLM output debloating and structural hygiene CLI tool
supporting unified diffs, Rust, WIT, Zig/C, Python, and auto-detection.

Stages:
  - Stage A: LLM conversational preamble/postscript & markdown fence extraction
  - Stage B: Boilerplate comment, placeholder, and tautological comment stripping
             (strictly preserving // SAFETY:, //!, #[cfg(...)], #[test], and domain notes)
  - Stage C: Structural AST/token hygiene (duplicate use/import & dead `let _ = ();` pruning)
  - Stage D: Unified diff hunk validation/header-count preservation & WIT block extraction
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import re
import sqlite3
import struct
import sys
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union


PREAMBLE_RE = re.compile(
    r"^(?:"
    r"(?:sure|certainly|of\s+course|absolutely|definitely|great|happy\s+to\s+help|no\s+problem|okay|ok|alright|got\s+it|understood)[!.,:]*(?:\s+(?:here(?:'s|\s+is)|below\s+is|i(?:'ve|\s+have)|let\s+me|this\s+(?:should|will)|the\s+(?:fixed|updated|corrected|sanitized|refactored)).*)?"
    r"|here(?:'s|\s+is)\s+(?:the|a|an|your|my)\b.*[:.]?"
    r"|below\s+is\s+(?:the|a|an|your)\b.*[:.]?"
    r"|(?:the\s+)?following\s+is\s+(?:the|a|an)\b.*[:.]?"
    r"|as\s+an\s+ai\b.*"
    r"|(?:i(?:'ve|\s+have)|we\s+can|you\s+can)\s+(?:fixed|updated|modified|refactored|corrected|resolved|implemented|created|generated|removed|cleaned|provided)\b.*[:.]?"
    r"|#{1,6}\s+(?:fixed|updated|solution|patch|diff|code|implementation|wit|rust|zig|output|changes)\b.*"
    r"|\*\*(?:fixed|updated|solution|patch|diff|code|implementation|changes|note|explanation)[:*]*\*\*\s*:?"
    r")$",
    re.IGNORECASE,
)

INLINE_PREAMBLE_RE = re.compile(
    r"^(?:(?:sure|certainly|of\s+course|absolutely)[!.,\s]+)?(?:here(?:'s|\s+is)|below\s+is)\s+(?:the|a|an|your)\s+[^:\n]{1,64}:\s+",
    re.IGNORECASE,
)

POSTSCRIPT_RE = re.compile(
    r"^(?:"
    r"let\s+me\s+know"
    r"|hope\s+this\s+helps"
    r"|hopefully\s+this"
    r"|feel\s+free\s+to"
    r"|if\s+you\s+(?:need|have\s+any)"
    r"|please\s+let\s+me\s+know"
    r"|would\s+you\s+like"
    r"|do\s+you\s+want"
    r"|cheers[!.]*"
    r"|best\s+regards[!.]*"
    r"|explanation\s*:"
    r"|summary\s+of\s+changes\s*:"
    r"|key\s+changes\s*:"
    r"|what\s+changed\s*:"
    r"|\*\*explanation[:*]*\*\*"
    r"|\*\*summary[:*]*\*\*"
    r"|\*\*changes[:*]*\*\*"
    r"|###\s*(?:explanation|notes?|summary|changes)"
    r"|this\s+(?:fix|patch|change|code|implementation|update)\s+(?:resolves|fixes|addresses|ensures|removes|cleans)"
    r"|in\s+this\s+(?:updated|fixed|refactored|sanitized)\b"
    r")",
    re.IGNORECASE,
)

FENCE_OPEN_RE = re.compile(r"^\s*(`{3,})([a-zA-Z0-9_+.-]*)\s*$")
HUNK_HEADER_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@(.*)$")
EXPLICIT_SLOP_COMMENT_RE = re.compile(
    r"^(?:"
    r"step\s+\d+\s*[:.\-\s]"
    r"|(?:todo|fixme|xxx|hack)\s*:?\s*(?:implement|add|fix|fill|complete|placeholder|stub|todo|here|later|me)?\s*$"
    r"|todo\s*:\s*implement\b"
    r"|placeholder\b"
    r"|stub\b"
    r"|boilerplate\b"
    r"|insert\s+code\s+here\b"
    r"|your\s+code\s+here\b"
    r"|add\s+logic\s+here\b"
    r"|implement\s+here\b"
    r"|\.\.\.\s*(?:rest\s+of|existing|more|unchanged)?"
    r"|(?:rest\s+of|existing)\s+(?:the\s+)?(?:code|file|implementation)\b"
    r"|end\s+of\s+(?:function|fn|loop|if|match|struct|impl|block|file)\b"
    r")",
    re.IGNORECASE,
)

RATIONALE_MARKERS = (
    "because",
    "since",
    "why",
    "avoid",
    "prevent",
    "ensure",
    "guard",
    "invariant",
    "overflow",
    "underflow",
    "deadlock",
    "race",
    "atomic",
    "alignment",
    "aligned",
    "simd",
    "avx",
    "cache",
    "panic",
    "bounds",
    "latency",
    "thermal",
    "quota",
    "hysteresis",
    "fnv",
    "blake3",
    "crc",
    "protocol",
    "must",
    "never",
    "always",
    "warning",
    "critical",
    "workaround",
    "silicon",
    "runaway",
)

NARRATION_STOPWORDS = {
    "the", "a", "an", "to", "for", "of", "in", "on", "with", "by", "as", "is",
    "are", "be", "been", "this", "that", "it", "from", "into", "if", "then",
    "else", "and", "or", "initialize", "init", "set", "create", "define",
    "declare", "make", "get", "return", "returns", "returning", "compute",
    "calculate", "check", "loop", "iterate", "iterating", "over", "through",
    "increment", "decrement", "update", "assign", "value", "variable", "var",
    "new", "function", "method", "struct", "end", "following", "here", "we",
    "now", "next", "finally", "all", "each", "using",
}

NARRATION_STARTERS = {
    "initialize", "init", "set", "create", "define", "declare", "return",
    "returns", "loop", "iterate", "increment", "decrement", "update",
    "assign", "check", "compute", "calculate", "add", "end",
}

CODE_SYNONYMS = {
    "zero": "0",
    "one": "1",
    "two": "2",
    "vector": "vec",
    "vectors": "vec",
    "buffer": "buf",
    "buffers": "buf",
    "mutable": "mut",
    "index": "idx",
    "length": "len",
    "string": "str",
    "strings": "str",
    "error": "err",
    "errors": "err",
    "result": "res",
    "results": "res",
    "counter": "cnt",
    "count": "cnt",
    "value": "val",
    "values": "val",
    "initialize": "init",
    "initialized": "init",
    "initializing": "init",
}


@dataclass
class UnslopReport:
    sanitized_code: str
    original_chars: int
    sanitized_chars: int
    original_tokens_est: int
    sanitized_tokens_est: int
    tokens_saved: int
    reduction_ratio: float
    stripped_comment_lines: int
    stripped_wrapper_nodes: int
    ast_syntax_valid: bool
    detected_mode: str
    blake3_digest: str


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


_BLAKE3_IV = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)
_BLAKE3_MSG_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)
_BLAKE3_CHUNK_START = 1 << 0
_BLAKE3_CHUNK_END = 1 << 1
_BLAKE3_PARENT = 1 << 2
_BLAKE3_ROOT = 1 << 3


def _blake3_g(state: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _blake3_round(state: List[int], m: Sequence[int]) -> None:
    _blake3_g(state, 0, 4, 8, 12, m[0], m[1])
    _blake3_g(state, 1, 5, 9, 13, m[2], m[3])
    _blake3_g(state, 2, 6, 10, 14, m[4], m[5])
    _blake3_g(state, 3, 7, 11, 15, m[6], m[7])
    _blake3_g(state, 0, 5, 10, 15, m[8], m[9])
    _blake3_g(state, 1, 6, 11, 12, m[10], m[11])
    _blake3_g(state, 2, 7, 8, 13, m[12], m[13])
    _blake3_g(state, 3, 4, 9, 14, m[14], m[15])


def _blake3_compress(
    chaining_value: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    block_len: int,
    flags: int,
) -> List[int]:
    state = [
        chaining_value[0],
        chaining_value[1],
        chaining_value[2],
        chaining_value[3],
        chaining_value[4],
        chaining_value[5],
        chaining_value[6],
        chaining_value[7],
        _BLAKE3_IV[0],
        _BLAKE3_IV[1],
        _BLAKE3_IV[2],
        _BLAKE3_IV[3],
        counter & 0xFFFFFFFF,
        (counter >> 32) & 0xFFFFFFFF,
        block_len,
        flags,
    ]
    m = list(block_words)
    for round_idx in range(7):
        _blake3_round(state, m)
        if round_idx < 6:
            m = [m[p] for p in _BLAKE3_MSG_PERM]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= chaining_value[i]
    return state


def _words_from_le_bytes(buf: bytes) -> List[int]:
    padded = buf + b"\x00" * (64 - len(buf))
    return list(struct.unpack("<16I", padded))


def _blake3_chunk_output(
    chunk_bytes: bytes, chunk_counter: int, flags: int
) -> Tuple[List[int], List[int], int, int]:
    cv = list(_BLAKE3_IV)
    n = len(chunk_bytes)
    if n == 0:
        return cv, [0] * 16, 0, flags | _BLAKE3_CHUNK_START | _BLAKE3_CHUNK_END
    offset = 0
    block_count = (n + 63) // 64
    for b_idx in range(block_count):
        block = chunk_bytes[offset : offset + 64]
        offset += 64
        b_flags = flags
        if b_idx == 0:
            b_flags |= _BLAKE3_CHUNK_START
        if b_idx == block_count - 1:
            b_flags |= _BLAKE3_CHUNK_END
            return cv, _words_from_le_bytes(block), len(block), b_flags
        out = _blake3_compress(cv, _words_from_le_bytes(block), chunk_counter, len(block), b_flags)
        cv = out[:8]
    return cv, [0] * 16, 0, flags


def _pure_blake3_bytes(raw: bytes) -> bytes:
    chunk_len = 1024
    if len(raw) <= chunk_len:
        cv, bw, blen, bflags = _blake3_chunk_output(raw, 0, 0)
        out = _blake3_compress(cv, bw, 0, blen, bflags | _BLAKE3_ROOT)
        return struct.pack("<8I", *out[:8])

    cv_stack: List[List[int]] = []
    num_chunks = (len(raw) + chunk_len - 1) // chunk_len
    for chunk_idx in range(num_chunks):
        chunk = raw[chunk_idx * chunk_len : (chunk_idx + 1) * chunk_len]
        cv, bw, blen, bflags = _blake3_chunk_output(chunk, chunk_idx, 0)
        if chunk_idx == num_chunks - 1 and not cv_stack:
            out = _blake3_compress(cv, bw, chunk_idx, blen, bflags | _BLAKE3_ROOT)
            return struct.pack("<8I", *out[:8])
        chunk_cv = _blake3_compress(cv, bw, chunk_idx, blen, bflags)[:8]
        total_chunks = chunk_idx + 1
        while (total_chunks & 1) == 0 and chunk_idx < num_chunks - 1:
            left_cv = cv_stack.pop()
            parent_words = left_cv + chunk_cv
            chunk_cv = _blake3_compress(_BLAKE3_IV, parent_words, 0, 64, _BLAKE3_PARENT)[:8]
            total_chunks >>= 1
        cv_stack.append(chunk_cv)

    right_cv = cv_stack.pop()
    while len(cv_stack) > 1:
        left_cv = cv_stack.pop()
        right_cv = _blake3_compress(_BLAKE3_IV, left_cv + right_cv, 0, 64, _BLAKE3_PARENT)[:8]
    left_cv = cv_stack.pop()
    root_out = _blake3_compress(_BLAKE3_IV, left_cv + right_cv, 0, 64, _BLAKE3_PARENT | _BLAKE3_ROOT)
    return struct.pack("<8I", *root_out[:8])


def blake3_bytes(raw: bytes) -> bytes:
    try:
        import blake3  # type: ignore

        return blake3.blake3(raw).digest()
    except Exception:
        return _pure_blake3_bytes(raw)


def compute_digest(data: str) -> str:
    return blake3_bytes(data.encode("utf-8")).hex()


def estimate_tokens(text: str) -> int:
    if not text.strip():
        return 0
    count = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if ch.isalnum() or ch == "_":
            start = i
            i += 1
            while i < n and (text[i].isalnum() or text[i] == "_"):
                i += 1
            length = i - start
            count += 1 + ((length - 1) // 6)
        else:
            sym_len = 1
            i += 1
            while sym_len < 2 and i < n and not text[i].isspace() and not text[i].isalnum() and text[i] != "_":
                i += 1
                sym_len += 1
            count += 1
    return count


def collapse_blank_lines(text: str) -> str:
    out: List[str] = []
    prev_blank = True
    for line in text.splitlines():
        stripped = line.rstrip()
        if not stripped:
            if not prev_blank:
                out.append("")
                prev_blank = True
        else:
            out.append(stripped)
            prev_blank = False
    while out and not out[-1]:
        out.pop()
    return "\n".join(out)


def extract_fenced_blocks(lines: List[str]) -> List[Tuple[str, str]]:
    blocks: List[Tuple[str, str]] = []
    i = 0
    while i < len(lines):
        m = FENCE_OPEN_RE.match(lines[i])
        if m:
            ticks = len(m.group(1))
            lang = m.group(2).lower()
            body: List[str] = []
            j = i + 1
            closed = False
            close_prefix = "`" * ticks
            while j < len(lines):
                t = lines[j].strip()
                if t.startswith(close_prefix) and set(t) == {"`"}:
                    closed = True
                    break
                body.append(lines[j])
                j += 1
            if not closed:
                while body and (not body[-1].strip() or POSTSCRIPT_RE.match(body[-1].strip())):
                    body.pop()
            blocks.append((lang, "\n".join(body)))
            i = (j + 1) if closed else len(lines)
        else:
            i += 1
    return blocks


def has_outside_fence_text(lines: List[str]) -> bool:
    in_fence = False
    ticks = 3
    for line in lines:
        if not in_fence:
            m = FENCE_OPEN_RE.match(line)
            if m:
                ticks = len(m.group(1))
                in_fence = True
            elif line.strip():
                return True
        else:
            t = line.strip()
            if t.startswith("`" * ticks) and set(t) == {"`"}:
                in_fence = False
    return False


def select_best_fenced_block(blocks: List[Tuple[str, str]], mode_hint: str) -> Optional[Tuple[str, str]]:
    if not blocks:
        return None
    shell_langs = {"bash", "sh", "shell", "zsh", "console", "terminal"}

    def score_block(item: Tuple[str, str]) -> int:
        lang, body = item
        score = min(len(body), 50000)
        if lang in shell_langs:
            score -= 10000
        if mode_hint == "diff":
            if lang in {"diff", "patch", "udiff"}:
                score += 100000
            elif "@@ -" in body or ("--- " in body and "+++ " in body):
                score += 80000
        elif mode_hint == "wit":
            if lang == "wit":
                score += 100000
            elif "package " in body or "interface " in body or "world " in body:
                score += 80000
        elif mode_hint == "rust":
            if lang in {"rust", "rs"}:
                score += 100000
            elif "fn " in body or "impl " in body or "use " in body:
                score += 70000
        elif mode_hint == "zig":
            if lang in {"zig", "c", "cpp", "cc"}:
                score += 100000
        elif mode_hint == "python":
            if lang in {"python", "py"}:
                score += 100000
        else:
            if lang in {"rust", "rs", "diff", "patch", "wit", "zig", "c", "python", "py"}:
                score += 50000
        return score

    return max(blocks, key=score_block)


def find_trailing_explanation_cut(lines: List[str]) -> Optional[int]:
    if len(lines) < 2:
        return None
    last_close = None
    for idx in range(len(lines) - 1, -1, -1):
        t = lines[idx].strip()
        if t.endswith("}") or t.endswith(";"):
            last_close = idx
            break
    if last_close is None:
        return None

    for idx in range(last_close + 1, len(lines)):
        t = lines[idx].strip()
        if not t:
            continue
        if (
            POSTSCRIPT_RE.match(t)
            or t.startswith("- ")
            or t.startswith("* ")
            or (len(t) > 3 and t[0].isdigit() and t[1:].startswith(". "))
        ):
            return idx
        if not t.startswith("//") and not t.startswith("#") and "{" not in t and ";" not in t:
            return idx
        break
    return None


def stage_a_extract(raw_input: str, mode_hint: str) -> Tuple[str, Optional[str], int]:
    normalized = raw_input.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.splitlines()
    stripped_wrappers = 0
    fence_lang: Optional[str] = None
    working = normalized

    # Extract fenced blocks if fences exist (avoiding Rust raw string false positives when already clean Rust)
    blocks = extract_fenced_blocks(lines)
    if blocks:
        outside_text = has_outside_fence_text(lines)
        best = select_best_fenced_block(blocks, mode_hint)
        if best is not None:
            lang, body = best
            working = body
            fence_lang = lang or None
            stripped_wrappers += 1 + max(0, len(blocks) - 1)
            if outside_text:
                stripped_wrappers += 1

    work_lines = working.splitlines()

    # Inline preamble prefix on first non-empty line
    for idx, line in enumerate(work_lines):
        t = line.strip()
        if not t:
            continue
        m = INLINE_PREAMBLE_RE.match(t)
        if m:
            rest = t[m.end():].lstrip()
            if rest:
                work_lines[idx] = rest
                stripped_wrappers += 1
        break

    # Leading preamble lines
    start_idx = 0
    while start_idx < len(work_lines):
        t = work_lines[start_idx].strip()
        if not t:
            start_idx += 1
            continue
        if PREAMBLE_RE.match(t):
            start_idx += 1
            stripped_wrappers += 1
            continue
        break
    if start_idx > 0:
        work_lines = work_lines[start_idx:]

    is_diff_like = (
        mode_hint == "diff"
        or (fence_lang in {"diff", "patch", "udiff"})
        or any(l.startswith("--- ") or l.startswith("+++ ") or l.startswith("@@ -") for l in work_lines)
    )

    if not is_diff_like:
        while work_lines:
            t = work_lines[-1].strip()
            if not t:
                work_lines.pop()
                continue
            if POSTSCRIPT_RE.match(t):
                work_lines.pop()
                stripped_wrappers += 1
                continue
            break
        cut = find_trailing_explanation_cut(work_lines)
        if cut is not None:
            work_lines = work_lines[:cut]
            stripped_wrappers += 1
        while work_lines and not work_lines[-1].strip():
            work_lines.pop()

    joined = "\n".join(work_lines)
    if not is_diff_like:
        joined = collapse_blank_lines(joined)
    return joined, fence_lang, stripped_wrappers


def resolve_mode(text: str, mode_hint: str, fence_lang: Optional[str]) -> str:
    if mode_hint != "auto":
        return mode_hint
    if fence_lang:
        if fence_lang in {"diff", "patch", "udiff"}:
            return "diff"
        if fence_lang == "wit":
            return "wit"
        if fence_lang in {"rust", "rs"}:
            return "rust"
        if fence_lang in {"zig", "c", "cpp", "cc"}:
            return "zig"
        if fence_lang in {"python", "py"}:
            return "python"

    lines = text.splitlines()
    has_diff = any(
        l.startswith("diff --git ")
        or l.startswith("@@ -")
        for l in lines
    ) or (any(l.startswith("--- ") for l in lines) and any(l.startswith("+++ ") for l in lines))
    if has_diff:
        return "diff"

    if (
        "package " in text
        and ";" in text
        and ("interface " in text or "world " in text)
        and "fn " not in text
    ):
        return "wit"

    if any(tok in text for tok in ("export fn ", "@import(", "@intCast(", "#include <")):
        return "zig"

    if any(
        l.lstrip().startswith(("pub fn ", "fn ", "pub unsafe fn ", "impl ", "use ", "#[", "//!"))
        for l in lines
    ):
        return "rust"

    if any(l.lstrip().startswith(("def ", "class ", "import ", "from ")) for l in lines):
        return "python"

    return "auto"


def has_preserved_marker(text: str) -> bool:
    low = text.lower()
    return (
        "safety:" in low
        or "safety " in low
        or "invariant:" in low
        or "#[cfg" in low
        or "#[test" in low
    )


def tokenize_normalized_words(text: str) -> List[str]:
    out: List[str] = []
    for raw in re.split(r"[^a-zA-Z0-9_]+", text):
        if not raw:
            continue
        low = raw.lower()
        out.append(CODE_SYNONYMS.get(low, low))
        if "_" in low:
            for part in low.split("_"):
                if part:
                    out.append(CODE_SYNONYMS.get(part, part))
    return out


def is_tautological_comment(comment_text: str, adjacent_code: str) -> bool:
    trimmed = comment_text.strip()
    if not trimmed or not adjacent_code.strip():
        return False
    raw_words = trimmed.split()
    if len(raw_words) > 12:
        return False
    low = trimmed.lower()
    if any(m in low for m in RATIONALE_MARKERS):
        return False
    starts_narration = raw_words[0].lower() in NARRATION_STARTERS
    code_tokens = set(tokenize_normalized_words(adjacent_code))
    if not code_tokens:
        return False
    meaningful = [w for w in tokenize_normalized_words(trimmed) if w not in NARRATION_STOPWORDS]
    if not meaningful:
        return starts_narration
    matched = sum(1 for w in meaningful if w in code_tokens or (w == "cnt" and "counter" in code_tokens))
    overlap = matched / len(meaningful)
    if starts_narration and overlap >= 0.5:
        return True
    return overlap >= 0.70 and matched >= 1 and len(raw_words) <= 8


def extract_comment(trimmed: str, allow_hash: bool = False) -> Optional[Tuple[str, str]]:
    if trimmed.startswith("//!"):
        return ("inner_doc", trimmed[3:].strip())
    if trimmed.startswith("///"):
        return ("outer_doc", trimmed[3:].strip())
    if trimmed.startswith("//"):
        return ("line", trimmed[2:].strip())
    if allow_hash and trimmed.startswith("#") and not trimmed.startswith("#!") and not trimmed.startswith("#["):
        return ("line", trimmed[1:].strip())
    return None


def should_strip_comment(kind: str, text: str, adjacent_code: str) -> bool:
    if kind == "inner_doc":
        return False
    if has_preserved_marker(text):
        return False
    if not text or EXPLICIT_SLOP_COMMENT_RE.match(text):
        return True
    if kind == "outer_doc":
        return False
    return is_tautological_comment(text, adjacent_code)


def find_inline_comment_start(line: str, allow_hash: bool = False) -> Optional[int]:
    n = len(line)
    i = 0
    in_str = False
    escaped = False
    while i < n:
        ch = line[i]
        if in_str:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == "r" and i + 1 < n and line[i + 1] in ('"', "#"):
            hashes = 0
            k = i + 1
            while k < n and line[k] == "#":
                hashes += 1
                k += 1
            if k < n and line[k] == '"':
                k += 1
                close_seq = '"' + ("#" * hashes)
                end = line.find(close_seq, k)
                if end != -1:
                    i = end + len(close_seq)
                    continue
        if ch == '"':
            in_str = True
            i += 1
            continue
        if ch == "/" and i + 1 < n and line[i + 1] == "/":
            return i
        if allow_hash and ch == "#":
            return i
        i += 1
    return None


def stage_b_strip_comments(text: str, mode: str) -> Tuple[str, int]:
    allow_hash = mode == "python"
    lines = text.splitlines()
    out: List[str] = []
    stripped = 0
    in_slop_block = False

    for idx, raw_line in enumerate(lines):
        t = raw_line.strip()
        if in_slop_block:
            stripped += 1
            if "*/" in t:
                in_slop_block = False
            continue
        if t.startswith("/*") and not has_preserved_marker(t):
            inner = t.lstrip("/*").rstrip("*/").strip()
            if not inner or inner == "..." or EXPLICIT_SLOP_COMMENT_RE.match(inner):
                stripped += 1
                if "*/" not in t:
                    in_slop_block = True
                continue

        parsed = extract_comment(t, allow_hash=allow_hash)
        if parsed is not None:
            kind, body = parsed
            if kind == "outer_doc" and not body:
                prev_doc = idx > 0 and (
                    (p := extract_comment(lines[idx - 1].strip())) is not None
                    and p[0] == "outer_doc"
                    and bool(p[1])
                )
                next_doc = idx + 1 < len(lines) and (
                    (p := extract_comment(lines[idx + 1].strip())) is not None
                    and p[0] == "outer_doc"
                    and bool(p[1])
                )
                if prev_doc and next_doc:
                    out.append(raw_line.rstrip())
                else:
                    stripped += 1
                continue

            adj = ""
            for k in range(idx + 1, min(len(lines), idx + 6)):
                nt = lines[k].strip()
                if nt and not nt.startswith("//") and not (allow_hash and nt.startswith("#")):
                    adj = nt
                    break

            if should_strip_comment(kind, body, adj):
                stripped += 1
                continue
            out.append(raw_line.rstrip())
            continue

        c_idx = find_inline_comment_start(raw_line, allow_hash=allow_hash)
        if c_idx is not None:
            code_part = raw_line[:c_idx]
            comment_part = raw_line[c_idx:].strip()
            parsed_inline = extract_comment(comment_part, allow_hash=allow_hash)
            if parsed_inline is not None and should_strip_comment(parsed_inline[0], parsed_inline[1], code_part):
                stripped += 1
                clean_code = code_part.rstrip()
                if clean_code:
                    out.append(clean_code)
                continue

        out.append(raw_line.rstrip())

    return collapse_blank_lines("\n".join(out)), stripped


def check_balanced_delimiters(code: str) -> bool:
    brace = paren = bracket = 0
    in_str = False
    escaped = False
    for line in code.splitlines():
        c_idx = find_inline_comment_start(line)
        scan = line[:c_idx] if c_idx is not None else line
        for ch in scan:
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch == "{":
                brace += 1
            elif ch == "}":
                brace -= 1
                if brace < 0:
                    return False
            elif ch == "(":
                paren += 1
            elif ch == ")":
                paren -= 1
                if paren < 0:
                    return False
            elif ch == "[":
                bracket += 1
            elif ch == "]":
                bracket -= 1
                if bracket < 0:
                    return False
    return not in_str and brace == 0 and paren == 0 and bracket == 0


def stage_c_rust_hygiene(code: str) -> Tuple[str, int, bool]:
    """Structural Rust hygiene: deduplicate `use` lines & prune dead `let _ = ();` / `();`."""
    lines = code.splitlines()
    out: List[str] = []
    seen_uses = set()
    stripped_nodes = 0
    use_re = re.compile(r"^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+([^;]+);\s*$")
    dead_noop_re = re.compile(r"^\s*(?:let\s+_\s*=\s*\(\s*\)\s*;|\(\s*\)\s*;)\s*$")
    single_expr_block_re = re.compile(r"^(\s*)\{\s*([a-zA-Z0-9_.*&:\s()]+?)\s*\}\s*$")

    for line in lines:
        m_use = use_re.match(line)
        if m_use:
            norm_key = re.sub(r"\s+", "", m_use.group(1))
            if norm_key in seen_uses:
                stripped_nodes += 1
                continue
            seen_uses.add(norm_key)
        if dead_noop_re.match(line):
            stripped_nodes += 1
            continue
        m_blk = single_expr_block_re.match(line)
        if m_blk and ";" not in m_blk.group(2):
            line = f"{m_blk.group(1)}{m_blk.group(2).strip()}"
            stripped_nodes += 1
        out.append(line)

    cleaned = collapse_blank_lines("\n".join(out))
    valid = check_balanced_delimiters(cleaned) and bool(cleaned.strip())
    return cleaned, stripped_nodes, valid


def stage_c_python_hygiene(code: str) -> Tuple[str, int, bool]:
    """AST-verified Python hygiene using stdlib `ast`."""
    try:
        ast.parse(code)
    except SyntaxError:
        return code, 0, False

    lines = code.splitlines()
    seen_imports = set()
    out: List[str] = []
    stripped_nodes = 0
    imp_re = re.compile(r"^\s*(?:import|from)\s+.+$")
    for line in lines:
        if imp_re.match(line):
            key = re.sub(r"\s+", " ", line.strip())
            if key in seen_imports:
                stripped_nodes += 1
                continue
            seen_imports.add(key)
        out.append(line)
    cleaned = collapse_blank_lines("\n".join(out))
    try:
        ast.parse(cleaned)
        valid = True
    except SyntaxError:
        cleaned = code
        valid = True
    return cleaned, stripped_nodes, valid


def stage_d_sanitize_unified_diff(text: str) -> Tuple[str, int, int, bool]:
    lines = text.splitlines()
    out: List[str] = []
    stripped_comments = 0
    stripped_wrappers = 0
    has_diff_headers = False
    hunk_count = 0
    all_hunks_valid = True

    i = 0
    while i < len(lines):
        l = lines[i]
        if l.startswith(("diff --git ", "--- ", "+++ ")) or HUNK_HEADER_RE.match(l):
            break
        if l.strip():
            stripped_wrappers += 1
        i += 1

    while i < len(lines):
        line = lines[i]
        if line.startswith((
            "diff --git ",
            "index ",
            "new file mode ",
            "deleted file mode ",
            "old mode ",
            "new mode ",
        )):
            out.append(line)
            i += 1
            continue

        if line.startswith(("--- ", "+++ ")):
            has_diff_headers = True
            out.append(line)
            i += 1
            continue

        m = HUNK_HEADER_RE.match(line)
        if m:
            hunk_count += 1
            old_start = int(m.group(1))
            old_count = int(m.group(2)) if m.group(2) is not None else 1
            new_start = int(m.group(3))
            orig_new_count = int(m.group(4)) if m.group(4) is not None else 1
            trailing_ctx = m.group(5) or ""

            i += 1
            old_seen = 0
            new_seen = 0
            hunk_body: List[str] = []
            removed_plus_comments = 0

            while i < len(lines) and (old_seen < old_count or new_seen < orig_new_count):
                hl = lines[i]
                if hl.startswith(("diff --git ", "--- ")) or HUNK_HEADER_RE.match(hl):
                    break
                if hl.startswith("\\ No newline at end of file"):
                    hunk_body.append(hl)
                    i += 1
                    continue
                if hl.startswith("-"):
                    hunk_body.append(hl)
                    old_seen += 1
                    i += 1
                elif hl.startswith("+"):
                    added = hl[1:]
                    t = added.strip()
                    parsed = extract_comment(t)
                    if parsed is not None:
                        next_code = ""
                        if i + 1 < len(lines) and lines[i + 1].startswith(("+", " ")):
                            next_code = lines[i + 1][1:].strip()
                        if should_strip_comment(parsed[0], parsed[1], next_code):
                            stripped_comments += 1
                            removed_plus_comments += 1
                            new_seen += 1
                            i += 1
                            continue
                    c_idx = find_inline_comment_start(added)
                    if c_idx is not None:
                        code_part = added[:c_idx]
                        c_part = added[c_idx:].strip()
                        parsed_in = extract_comment(c_part)
                        if parsed_in is not None and should_strip_comment(parsed_in[0], parsed_in[1], code_part):
                            stripped_comments += 1
                            hunk_body.append(f"+{code_part.rstrip()}")
                            new_seen += 1
                            i += 1
                            continue
                    hunk_body.append(hl)
                    new_seen += 1
                    i += 1
                elif hl.startswith(" "):
                    hunk_body.append(hl)
                    old_seen += 1
                    new_seen += 1
                    i += 1
                elif hl == "" and old_seen < old_count and new_seen < orig_new_count:
                    hunk_body.append(" ")
                    old_seen += 1
                    new_seen += 1
                    i += 1
                else:
                    break

            if old_seen != old_count or new_seen != orig_new_count:
                all_hunks_valid = False

            adj_new_count = max(0, orig_new_count - removed_plus_comments)
            old_spec = f"-{old_start},{old_count}" if (m.group(2) is not None or old_count != 1) else f"-{old_start}"
            new_spec = f"+{new_start},{adj_new_count}" if (m.group(4) is not None or adj_new_count != 1) else f"+{new_start}"
            out.append(f"@@ {old_spec} {new_spec} @@{trailing_ctx}")
            out.extend(hunk_body)
            continue

        if line.strip():
            stripped_wrappers += 1
        i += 1

    text_out = "\n".join(out)
    valid = has_diff_headers and hunk_count > 0 and all_hunks_valid and bool(text_out.strip())
    return text_out, stripped_comments, stripped_wrappers, valid


def stage_d_sanitize_wit(text: str) -> Tuple[str, int, bool]:
    lines = text.splitlines()
    stripped_wrappers = 0
    first_wit = 0
    found_wit = False

    for idx, line in enumerate(lines):
        if line.strip().startswith(("package ", "interface ", "world ")):
            first_wit = idx
            found_wit = True
            break

    if found_wit and first_wit > 0:
        keep_from = first_wit
        while keep_from > 0 and lines[keep_from - 1].strip().startswith(("///", "//")):
            keep_from -= 1
        stripped_wrappers += sum(1 for l in lines[:keep_from] if l.strip())
        first_wit = keep_from

    out: List[str] = []
    depth = 0
    saw_block = False
    for raw in lines[first_wit:]:
        t = raw.strip()
        if (
            saw_block
            and depth == 0
            and t
            and not t.startswith(("package ", "interface ", "world ", "use ", "///", "//"))
        ):
            stripped_wrappers += 1
            continue
        c_idx = find_inline_comment_start(raw)
        code_only = raw[:c_idx] if c_idx is not None else raw
        for ch in code_only:
            if ch == "{":
                depth += 1
                saw_block = True
            elif ch == "}":
                depth = max(0, depth - 1)
        out.append(raw.rstrip())

    cleaned = collapse_blank_lines("\n".join(out))
    has_wit_decl = any(
        l.strip().startswith(("package ", "interface ", "world "))
        for l in cleaned.splitlines()
    )
    valid = has_wit_decl and check_balanced_delimiters(cleaned) and depth == 0 and bool(cleaned.strip())
    return cleaned, stripped_wrappers, valid


def sanitize_text(raw_input: str, mode: str = "auto") -> UnslopReport:
    original_chars = len(raw_input)
    original_tokens = estimate_tokens(raw_input)

    if not raw_input.strip():
        return UnslopReport(
            sanitized_code="",
            original_chars=original_chars,
            sanitized_chars=0,
            original_tokens_est=original_tokens,
            sanitized_tokens_est=0,
            tokens_saved=original_tokens,
            reduction_ratio=1.0 if original_chars > 0 else 0.0,
            stripped_comment_lines=0,
            stripped_wrapper_nodes=0,
            ast_syntax_valid=False,
            detected_mode=mode,
            blake3_digest=compute_digest(""),
        )

    stage_a_text, fence_lang, stripped_wrappers = stage_a_extract(raw_input, mode)
    effective_mode = resolve_mode(stage_a_text, mode, fence_lang)
    stripped_comments = 0
    ast_valid = False

    if effective_mode == "diff":
        sanitized, dc, dw, ast_valid = stage_d_sanitize_unified_diff(stage_a_text)
        stripped_comments += dc
        stripped_wrappers += dw
    elif effective_mode == "wit":
        stage_b_text, sc = stage_b_strip_comments(stage_a_text, effective_mode)
        stripped_comments += sc
        sanitized, dw, ast_valid = stage_d_sanitize_wit(stage_b_text)
        stripped_wrappers += dw
    elif effective_mode == "rust":
        stage_b_text, sc = stage_b_strip_comments(stage_a_text, effective_mode)
        stripped_comments += sc
        sanitized, sn, ast_valid = stage_c_rust_hygiene(stage_b_text)
        stripped_wrappers += sn
    elif effective_mode == "python":
        stage_b_text, sc = stage_b_strip_comments(stage_a_text, effective_mode)
        stripped_comments += sc
        sanitized, sn, ast_valid = stage_c_python_hygiene(stage_b_text)
        stripped_wrappers += sn
    elif effective_mode == "zig":
        sanitized, sc = stage_b_strip_comments(stage_a_text, effective_mode)
        stripped_comments += sc
        ast_valid = check_balanced_delimiters(sanitized) and bool(sanitized.strip())
    else:
        sanitized, sc = stage_b_strip_comments(stage_a_text, effective_mode)
        stripped_comments += sc
        ast_valid = bool(sanitized.strip())

    sanitized_chars = len(sanitized)
    sanitized_tokens = estimate_tokens(sanitized)
    tokens_saved = max(0, original_tokens - sanitized_tokens)
    reduction_ratio = (
        max(0.0, min(1.0, (original_chars - sanitized_chars) / original_chars))
        if original_chars > 0
        else 0.0
    )

    return UnslopReport(
        sanitized_code=sanitized,
        original_chars=original_chars,
        sanitized_chars=sanitized_chars,
        original_tokens_est=original_tokens,
        sanitized_tokens_est=sanitized_tokens,
        tokens_saved=tokens_saved,
        reduction_ratio=reduction_ratio,
        stripped_comment_lines=stripped_comments,
        stripped_wrapper_nodes=stripped_wrappers,
        ast_syntax_valid=ast_valid,
        detected_mode=effective_mode,
        blake3_digest=compute_digest(sanitized),
    )


# ==============================================================================
# ZeroSlop AST/Token Mutation Cache (SQLite WAL + 128-D Ponytail Vector Index)
# ==============================================================================

ZEROSLOP_VECTOR_DIM = 128
DEFAULT_ZEROSLOP_SIMILARITY_THRESHOLD = 0.90

_RUST_PROTECTED_TOKENS = frozenset({
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else",
    "enum", "extern", "false", "fn", "for", "if", "impl", "in", "let", "loop",
    "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self", "static",
    "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while",
    "yield", "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64",
    "i128", "isize", "f32", "f64", "bool", "char", "str", "String", "Vec", "Option",
    "Result", "Some", "None", "Ok", "Err", "Box", "Arc", "Rc", "Mutex", "RwLock",
    "HashMap", "HashSet", "BTreeMap", "BTreeSet", "Cow", "Path", "PathBuf",
    "Ordering", "Default", "Clone", "Copy", "Debug", "Display", "Send", "Sync",
    "From", "Into", "TryFrom", "TryInto", "AsRef", "Iterator", "std", "core",
    "alloc", "sync", "collections", "new", "with_capacity", "extend_from_slice",
    "push", "pop", "len", "is_empty", "capacity", "clear", "clone", "into",
    "to_string", "to_owned", "as_str", "as_slice", "as_bytes", "lock", "try_lock",
    "read", "write", "unwrap", "expect", "unwrap_or", "unwrap_or_default",
    "unwrap_or_else", "ok", "err", "map", "and_then", "or_else", "filter", "iter",
    "into_iter", "iter_mut", "collect", "enumerate", "zip", "sum", "min", "max",
    "clamp", "contains", "get", "insert", "remove", "entry", "or_insert",
    "or_insert_with", "format", "println", "eprintln", "assert", "assert_eq",
    "assert_ne", "panic", "unreachable", "todo", "inline", "cfg", "test", "derive",
    "allow",
})

_PYTHON_METHOD_NAMES = frozenset({
    "append", "extend", "join", "split", "strip", "get", "items", "keys",
    "values", "update", "copy", "deepcopy",
})

_PYTHON_PROTECTED_TOKENS = frozenset({
    "False", "None", "True", "and", "as", "assert", "async", "await", "break",
    "class", "continue", "def", "del", "elif", "else", "except", "finally", "for",
    "from", "global", "if", "import", "in", "is", "lambda", "nonlocal", "not", "or",
    "pass", "raise", "return", "try", "while", "with", "yield", "int", "float",
    "str", "bool", "list", "dict", "set", "tuple", "bytes", "len", "range",
    "enumerate", "zip", "map", "filter", "sum", "min", "max", "abs", "round",
    "sorted", "any", "all", "isinstance", "hasattr", "getattr", "setattr",
    "json", "os", "sys", "re", "self", "cls", "print",
})

_TYPE_SENSITIVE_TOKENS = frozenset({
    "u8", "u16", "u32", "u64", "u128", "usize",
    "i8", "i16", "i32", "i64", "i128", "isize",
    "f32", "f64", "bool", "char", "str", "String", "Vec", "Option", "Result",
    "Mutex", "RwLock", "Arc", "Rc", "Box", "HashMap", "HashSet",
    "async", "unsafe",
})

_MULTI_OPS = (
    "::", "->", "=>", "<=", ">=", "==", "!=", "&&", "||",
    "+=", "-=", "*=", "/=", "%=", "<<", ">>", "..=", "..", "#![", "#[",
)


@dataclass
class CodeToken:
    kind: str  # "ident" | "number" | "string" | "punct"
    text: str
    start: int
    end: int
    is_user_ident: bool = False


@dataclass
class ZeroSlopCacheRecord:
    blake3_hash: str
    raw_blake3: str
    healed_blake3: str
    mode: str
    slop_raw_pattern: str
    sanitized_or_healed_code: str
    ast_signature: str
    canonical_tokens: List[str]
    alpha_tokens: List[str]
    slot_names: List[str]
    hit_count: int
    tokens_saved_per_hit: int
    created_at_ms: int
    last_hit_at_ms: int


@dataclass
class ZeroSlopCacheMatch:
    hit_kind: str  # "exact" | "vector" | "fresh"
    refactored_code: str
    matched_blake3_hash: str
    similarity_score: float
    hit_count: int
    ast_signature: str
    detected_mode: str
    tokens_saved: int


def _protected_tokens_for_mode(mode: str) -> frozenset:
    if mode == "python":
        return _PYTHON_PROTECTED_TOKENS
    return _RUST_PROTECTED_TOKENS | _PYTHON_PROTECTED_TOKENS


def tokenize_code_spans(code: str, mode: str = "auto") -> List[CodeToken]:
    protected = _protected_tokens_for_mode(mode)
    tokens: List[CodeToken] = []
    n = len(code)
    i = 0
    while i < n:
        ch = code[i]
        if ch.isspace():
            i += 1
            continue

        # Rust raw string r#"..."# / r"..."
        if ch == "r" and i + 1 < n and code[i + 1] in ('"', "#") and mode != "python":
            hashes = 0
            k = i + 1
            while k < n and code[k] == "#":
                hashes += 1
                k += 1
            if k < n and code[k] == '"':
                k += 1
                close_seq = '"' + ("#" * hashes)
                end_pos = code.find(close_seq, k)
                end = (end_pos + len(close_seq)) if end_pos != -1 else n
                tokens.append(CodeToken("string", code[i:end], i, end, False))
                i = end
                continue

        # String / char literals & Rust lifetimes
        if ch in ('"', "'"):
            if ch == "'" and mode != "python" and i + 1 < n and (code[i + 1].isalpha() or code[i + 1] == "_"):
                is_char_lit = i + 2 < n and code[i + 2] == "'"
                if not is_char_lit:
                    j = i + 1
                    while j < n and (code[j].isalnum() or code[j] == "_"):
                        j += 1
                    tokens.append(CodeToken("ident", code[i:j], i, j, False))
                    i = j
                    continue
            quote = ch
            j = i + 1
            escaped = False
            while j < n:
                c = code[j]
                if escaped:
                    escaped = False
                elif c == "\\":
                    escaped = True
                elif c == quote:
                    j += 1
                    break
                j += 1
            tokens.append(CodeToken("string", code[i:j], i, j, False))
            i = j
            continue

        # Identifiers / keywords
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (code[j].isalnum() or code[j] == "_"):
                j += 1
            word = code[i:j]
            after_dot = bool(tokens and tokens[-1].text == ".")
            is_method = after_dot and (word in _PYTHON_METHOD_NAMES)
            is_user = (word not in protected) and (not is_method) and not word.startswith("$ID")
            tokens.append(CodeToken("ident", word, i, j, is_user))
            i = j
            continue

        # Numbers
        if ch.isdigit():
            j = i + 1
            while j < n and (code[j].isalnum() or code[j] in ("_", ".")):
                if code[j] == "." and j + 1 < n and code[j + 1] == ".":
                    break
                j += 1
            tokens.append(CodeToken("number", code[i:j], i, j, False))
            i = j
            continue

        # Multi-character punctuation
        matched_op = None
        for op in _MULTI_OPS:
            if code.startswith(op, i):
                matched_op = op
                break
        if matched_op is not None:
            tokens.append(CodeToken("punct", matched_op, i, i + len(matched_op), False))
            i += len(matched_op)
            continue

        tokens.append(CodeToken("punct", ch, i, i + 1, False))
        i += 1

    return tokens


def _strip_dead_noops_for_norm(tokens: List[CodeToken]) -> List[CodeToken]:
    """Strip degenerate `let _ = ();` and standalone `();` for canonical AST/token hashing."""
    out: List[CodeToken] = []
    i = 0
    n = len(tokens)
    while i < n:
        if (
            i + 5 < n
            and tokens[i].text == "let"
            and tokens[i + 1].text == "_"
            and tokens[i + 2].text == "="
            and tokens[i + 3].text == "("
            and tokens[i + 4].text == ")"
            and tokens[i + 5].text == ";"
        ):
            i += 6
            continue
        if (
            i + 2 < n
            and tokens[i].text == "("
            and tokens[i + 1].text == ")"
            and tokens[i + 2].text == ";"
            and (not out or out[-1].text in ("{", "}", ";"))
        ):
            i += 3
            continue
        out.append(tokens[i])
        i += 1
    return out


def extract_clean_code_for_cache(raw_input: str, mode: str = "auto") -> Tuple[str, str, int]:
    stage_a_text, fence_lang, stripped_wrappers = stage_a_extract(raw_input, mode)
    effective_mode = resolve_mode(stage_a_text, mode, fence_lang)
    if effective_mode == "diff":
        cleaned, _, dw, _ = stage_d_sanitize_unified_diff(stage_a_text)
        return cleaned, effective_mode, stripped_wrappers + dw
    if effective_mode == "wit":
        stage_b_text, _ = stage_b_strip_comments(stage_a_text, effective_mode)
        cleaned, dw, _ = stage_d_sanitize_wit(stage_b_text)
        return cleaned, effective_mode, stripped_wrappers + dw
    stage_b_text, _ = stage_b_strip_comments(stage_a_text, effective_mode)
    return stage_b_text, effective_mode, stripped_wrappers


def build_alpha_representation(
    tokens: Sequence[CodeToken],
    mode: str = "auto",
) -> Tuple[List[str], List[str], Dict[str, str], List[str]]:
    canonical = [t.text for t in tokens]
    ident_to_slot: Dict[str, str] = {}
    slot_names: List[str] = []
    alpha: List[str] = []
    for t in tokens:
        if t.is_user_ident and t.text != "_":
            slot = ident_to_slot.get(t.text)
            if slot is None:
                slot = f"$ID{len(slot_names)}"
                ident_to_slot[t.text] = slot
                slot_names.append(slot)
            alpha.append(slot)
        else:
            alpha.append(t.text)
    return canonical, alpha, ident_to_slot, slot_names


def compute_ast_signature(tokens: Sequence[CodeToken], alpha_tokens: Sequence[str], mode: str) -> str:
    fn_kw = "def" if mode == "python" else "fn"
    fn_name = "anon"
    arity = 0
    for idx, tok in enumerate(alpha_tokens):
        if tok == fn_kw and idx + 1 < len(alpha_tokens):
            fn_name = alpha_tokens[idx + 1]
            if idx + 2 < len(alpha_tokens) and alpha_tokens[idx + 2] == "(":
                depth = 1
                j = idx + 3
                param_items = 0
                has_param_tok = False
                while j < len(alpha_tokens) and depth > 0:
                    cur = alpha_tokens[j]
                    if cur == "(":
                        depth += 1
                    elif cur == ")":
                        depth -= 1
                        if depth == 0:
                            break
                    elif depth == 1 and cur == ",":
                        param_items += 1
                    elif depth == 1:
                        has_param_tok = True
                    j += 1
                arity = (param_items + 1) if has_param_tok else 0
            break

    loops = sum(1 for t in tokens if t.text in ("for", "while", "loop"))
    branches = sum(1 for t in tokens if t.text in ("if", "match", "elif"))
    return f"{mode}:{fn_kw}({fn_name}):arity={arity}:loops={loops}:branches={branches}:toks={len(tokens)}"


def compute_ponytail_embedding(
    text_or_tokens: Union[str, Sequence[str]],
    dim: int = ZEROSLOP_VECTOR_DIM,
) -> List[float]:
    if dim <= 0:
        return []
    if isinstance(text_or_tokens, str):
        tokens = [t.lower() for t in re.split(r"[^a-zA-Z0-9_]+", text_or_tokens) if t]
    else:
        tokens = [t.lower() for t in text_or_tokens if t]

    vec = [0.0] * dim
    if not tokens:
        return vec

    for pos, tok in enumerate(tokens):
        b = blake3_bytes(b"tok:" + tok.encode("utf-8"))
        pos_decay = 1.0 / (1.0 + pos * 0.005)
        for d in range(dim):
            byte_val = float(b[d % len(b)])
            sign = 1.0 if (b[(d + 7) % len(b)] & 1) == 0 else -1.0
            vec[d] += (byte_val / 255.0) * sign * pos_decay

        if pos + 1 < len(tokens):
            bh = blake3_bytes(tok.encode("utf-8") + b"__" + tokens[pos + 1].encode("utf-8"))
            idx = struct.unpack_from("<I", bh, 0)[0] % dim
            sign = 1.0 if (bh[4] & 1) == 0 else -1.0
            vec[idx] += sign * 0.65

    norm_sq = sum(v * v for v in vec)
    if norm_sq > 1e-9:
        inv = 1.0 / math.sqrt(norm_sq)
        vec = [v * inv for v in vec]
    return vec


def compute_zeroslop_ast_vector(
    alpha_tokens: Sequence[str],
    canonical_tokens: Sequence[str],
    dim: int = ZEROSLOP_VECTOR_DIM,
) -> List[float]:
    v_alpha = compute_ponytail_embedding(alpha_tokens, dim=dim)
    v_raw = compute_ponytail_embedding(canonical_tokens, dim=dim)
    combined = [a + 0.25 * r for a, r in zip(v_alpha, v_raw)]
    norm_sq = sum(v * v for v in combined)
    if norm_sq > 1e-9:
        inv = 1.0 / math.sqrt(norm_sq)
        combined = [v * inv for v in combined]
    return combined


def cosine_similarity_vec(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b) or not a:
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na <= 1e-9 or nb <= 1e-9:
        return 0.0
    return max(-1.0, min(1.0, dot / (na * nb)))


def _lcs_aligned_pairs(seq_a: Sequence[str], seq_b: Sequence[str]) -> List[Tuple[int, int]]:
    m, n = len(seq_a), len(seq_b)
    if m == 0 or n == 0:
        return []
    if m * n > 250_000:
        pairs: List[Tuple[int, int]] = []
        j = 0
        for i, tok in enumerate(seq_a):
            for k in range(j, min(n, j + 16)):
                if seq_b[k] == tok:
                    pairs.append((i, k))
                    j = k + 1
                    break
        return pairs

    dp = [[0] * (n + 1) for _ in range(m + 1)]
    for i in range(m - 1, -1, -1):
        row_cur = dp[i]
        row_next = dp[i + 1]
        ai = seq_a[i]
        for j in range(n - 1, -1, -1):
            if ai == seq_b[j]:
                row_cur[j] = 1 + row_next[j + 1]
            else:
                row_cur[j] = row_next[j] if row_next[j] >= row_cur[j + 1] else row_cur[j + 1]

    pairs = []
    i = j = 0
    while i < m and j < n:
        if seq_a[i] == seq_b[j]:
            pairs.append((i, j))
            i += 1
            j += 1
        elif dp[i + 1][j] >= dp[i][j + 1]:
            i += 1
        else:
            j += 1
    return pairs


def _validate_candidate_syntax(code: str, mode: str) -> bool:
    if not code.strip():
        return False
    if mode == "python":
        try:
            ast.parse(code)
            return True
        except SyntaxError:
            return False
    if mode == "diff":
        return bool(HUNK_HEADER_RE.search(code)) and ("--- " in code and "+++ " in code)
    if mode == "wit":
        return (
            any(l.strip().startswith(("package ", "interface ", "world ")) for l in code.splitlines())
            and check_balanced_delimiters(code)
        )
    return check_balanced_delimiters(code)


def apply_token_level_structural_rewrite(
    record: ZeroSlopCacheRecord,
    incoming_tokens: Sequence[CodeToken],
    incoming_alpha: Sequence[str],
    effective_mode: str,
) -> Optional[str]:
    if not record.alpha_tokens or not incoming_alpha:
        return None

    incoming_norm_hash = compute_digest(" ".join(t.text for t in incoming_tokens))
    if incoming_norm_hash == record.healed_blake3:
        return record.sanitized_or_healed_code

    # Enforce type/safety/declaration parity between recorded slop and incoming code
    slop_types = sorted(t for t in record.alpha_tokens if t in _TYPE_SENSITIVE_TOKENS)
    inc_types = sorted(t for t in incoming_alpha if t in _TYPE_SENSITIVE_TOKENS)
    if slop_types != inc_types:
        return None

    for decl_kw in ("fn", "def", "use", "import", "from"):
        if record.alpha_tokens.count(decl_kw) != incoming_alpha.count(decl_kw):
            return None

    pairs = _lcs_aligned_pairs(record.alpha_tokens, incoming_alpha)
    overlap_ratio = (2.0 * len(pairs)) / float(len(record.alpha_tokens) + len(incoming_alpha))
    if overlap_ratio < 0.70:
        return None

    slot_votes: Dict[str, Dict[str, int]] = {}
    for idx_a, idx_b in pairs:
        alpha_tok = record.alpha_tokens[idx_a]
        if alpha_tok.startswith("$ID"):
            inc_tok = incoming_tokens[idx_b]
            if inc_tok.is_user_ident:
                votes = slot_votes.setdefault(alpha_tok, {})
                votes[inc_tok.text] = votes.get(inc_tok.text, 0) + 1

    slot_map: Dict[str, str] = {}
    for slot, votes in slot_votes.items():
        slot_map[slot] = max(votes.items(), key=lambda kv: (kv[1], kv[0]))[0]

    slop_clean, _, _ = extract_clean_code_for_cache(record.slop_raw_pattern, record.mode)
    slop_tokens = _strip_dead_noops_for_norm(tokenize_code_spans(slop_clean, record.mode))
    _, _, slop_ident_to_slot, _ = build_alpha_representation(slop_tokens, record.mode)

    healed_tokens = tokenize_code_spans(record.sanitized_or_healed_code, record.mode)
    replacements: List[Tuple[int, int, str]] = []
    used_slots: Dict[str, str] = {}
    for h_tok in healed_tokens:
        if h_tok.is_user_ident and h_tok.text in slop_ident_to_slot:
            slot = slop_ident_to_slot[h_tok.text]
            mapped = slot_map.get(slot)
            if mapped is None:
                return None
            used_slots[slot] = mapped
            replacements.append((h_tok.start, h_tok.end, mapped))

    # Reject non-injective renaming (would cause variable capture/shadowing)
    if len(set(used_slots.values())) != len(used_slots):
        return None

    if not replacements:
        rewritten = record.sanitized_or_healed_code
    else:
        chunks: List[str] = []
        cursor = 0
        base = record.sanitized_or_healed_code
        for start, end, repl in replacements:
            chunks.append(base[cursor:start])
            chunks.append(repl)
            cursor = end
        chunks.append(base[cursor:])
        rewritten = "".join(chunks)

    if not _validate_candidate_syntax(rewritten, effective_mode):
        return None
    return rewritten


class ZeroSlopMutationCache:
    """Persistent SQLite WAL + 128-D Ponytail vector mutation cache for Unslop."""

    def __init__(
        self,
        db_path: Union[str, Path],
        similarity_threshold: float = DEFAULT_ZEROSLOP_SIMILARITY_THRESHOLD,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.similarity_threshold = float(similarity_threshold)
        self.conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA synchronous=NORMAL;")
        self.conn.execute("PRAGMA temp_store=MEMORY;")
        self._init_schema()

    def __enter__(self) -> "ZeroSlopMutationCache":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        if getattr(self, "conn", None) is not None:
            self.conn.close()
            self.conn = None  # type: ignore[assignment]

    def _init_schema(self) -> None:
        with self.conn:
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS zeroslop_mutations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    blake3_hash TEXT NOT NULL UNIQUE,
                    raw_blake3 TEXT NOT NULL,
                    healed_blake3 TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    slop_raw_pattern TEXT NOT NULL,
                    sanitized_or_healed_code TEXT NOT NULL,
                    ast_signature TEXT NOT NULL,
                    canonical_tokens TEXT NOT NULL,
                    alpha_tokens TEXT NOT NULL,
                    slot_names_json TEXT NOT NULL,
                    embedding_blob BLOB NOT NULL,
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    tokens_saved_per_hit INTEGER NOT NULL DEFAULT 0,
                    created_at_ms INTEGER NOT NULL,
                    last_hit_at_ms INTEGER NOT NULL
                )
                """
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_zeroslop_raw_blake3 ON zeroslop_mutations(raw_blake3)"
            )
            self.conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_zeroslop_mode ON zeroslop_mutations(mode)"
            )
            self.conn.execute(
                """
                CREATE TABLE IF NOT EXISTS zeroslop_telemetry (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    exact_cache_hits INTEGER NOT NULL DEFAULT 0,
                    vector_cache_hits INTEGER NOT NULL DEFAULT 0,
                    fresh_sanitizations INTEGER NOT NULL DEFAULT 0,
                    tokens_saved_total INTEGER NOT NULL DEFAULT 0,
                    estimated_compile_ms_saved REAL NOT NULL DEFAULT 0.0
                )
                """
            )
            self.conn.execute(
                """
                INSERT OR IGNORE INTO zeroslop_telemetry
                    (id, exact_cache_hits, vector_cache_hits, fresh_sanitizations, tokens_saved_total, estimated_compile_ms_saved)
                VALUES (1, 0, 0, 0, 0, 0.0)
                """
            )

    def _prepare_features(
        self, raw_input: str, mode: str
    ) -> Tuple[str, str, str, str, List[CodeToken], List[str], List[str], List[str], List[float], str]:
        raw_blake3 = compute_digest(raw_input.strip())
        clean_code, effective_mode, _ = extract_clean_code_for_cache(raw_input, mode)
        raw_tokens = tokenize_code_spans(clean_code, effective_mode)
        norm_tokens = _strip_dead_noops_for_norm(raw_tokens)
        canonical_tokens, alpha_tokens, _, slot_names = build_alpha_representation(norm_tokens, effective_mode)
        norm_stream = " ".join(canonical_tokens) if canonical_tokens else clean_code.strip()
        blake3_hash = compute_digest(f"{effective_mode}:{norm_stream}")
        ast_sig = compute_ast_signature(norm_tokens, alpha_tokens, effective_mode)
        vec = compute_zeroslop_ast_vector(alpha_tokens, canonical_tokens, dim=ZEROSLOP_VECTOR_DIM)
        return (
            raw_blake3,
            blake3_hash,
            effective_mode,
            clean_code,
            norm_tokens,
            canonical_tokens,
            alpha_tokens,
            slot_names,
            vec,
            ast_sig,
        )

    def _row_to_record(self, row: sqlite3.Row) -> ZeroSlopCacheRecord:
        return ZeroSlopCacheRecord(
            blake3_hash=row["blake3_hash"],
            raw_blake3=row["raw_blake3"],
            healed_blake3=row["healed_blake3"],
            mode=row["mode"],
            slop_raw_pattern=row["slop_raw_pattern"],
            sanitized_or_healed_code=row["sanitized_or_healed_code"],
            ast_signature=row["ast_signature"],
            canonical_tokens=json.loads(row["canonical_tokens"]),
            alpha_tokens=json.loads(row["alpha_tokens"]),
            slot_names=json.loads(row["slot_names_json"]),
            hit_count=int(row["hit_count"]),
            tokens_saved_per_hit=int(row["tokens_saved_per_hit"]),
            created_at_ms=int(row["created_at_ms"]),
            last_hit_at_ms=int(row["last_hit_at_ms"]),
        )

    def record_mutation(
        self,
        slop_raw_pattern: str,
        sanitized_or_healed_code: str,
        mode: str = "auto",
        ast_signature: Optional[str] = None,
    ) -> ZeroSlopCacheRecord:
        (
            raw_blake3,
            blake3_hash,
            effective_mode,
            _,
            _,
            canonical_tokens,
            alpha_tokens,
            slot_names,
            vec,
            computed_sig,
        ) = self._prepare_features(slop_raw_pattern, mode)

        sig = ast_signature or computed_sig
        healed_tokens = _strip_dead_noops_for_norm(
            tokenize_code_spans(sanitized_or_healed_code, effective_mode)
        )
        healed_blake3 = compute_digest(" ".join(t.text for t in healed_tokens))
        tokens_saved = max(0, estimate_tokens(slop_raw_pattern) - estimate_tokens(sanitized_or_healed_code))
        now_ms = int(time.time() * 1000)
        blob = struct.pack(f"<{ZEROSLOP_VECTOR_DIM}f", *vec)

        with self.conn:
            self.conn.execute(
                """
                INSERT INTO zeroslop_mutations (
                    blake3_hash, raw_blake3, healed_blake3, mode,
                    slop_raw_pattern, sanitized_or_healed_code, ast_signature,
                    canonical_tokens, alpha_tokens, slot_names_json,
                    embedding_blob, hit_count, tokens_saved_per_hit,
                    created_at_ms, last_hit_at_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?)
                ON CONFLICT(blake3_hash) DO UPDATE SET
                    raw_blake3 = excluded.raw_blake3,
                    healed_blake3 = excluded.healed_blake3,
                    mode = excluded.mode,
                    slop_raw_pattern = excluded.slop_raw_pattern,
                    sanitized_or_healed_code = excluded.sanitized_or_healed_code,
                    ast_signature = excluded.ast_signature,
                    canonical_tokens = excluded.canonical_tokens,
                    alpha_tokens = excluded.alpha_tokens,
                    slot_names_json = excluded.slot_names_json,
                    embedding_blob = excluded.embedding_blob,
                    tokens_saved_per_hit = excluded.tokens_saved_per_hit
                """,
                (
                    blake3_hash,
                    raw_blake3,
                    healed_blake3,
                    effective_mode,
                    slop_raw_pattern,
                    sanitized_or_healed_code,
                    sig,
                    json.dumps(canonical_tokens),
                    json.dumps(alpha_tokens),
                    json.dumps(slot_names),
                    blob,
                    tokens_saved,
                    now_ms,
                    now_ms,
                ),
            )
            row = self.conn.execute(
                "SELECT * FROM zeroslop_mutations WHERE blake3_hash = ?",
                (blake3_hash,),
            ).fetchone()
        return self._row_to_record(row)

    def _record_hit_telemetry(
        self,
        blake3_hash: str,
        hit_kind: str,
        tokens_saved: int,
    ) -> int:
        now_ms = int(time.time() * 1000)
        compile_ms = (8.5 if hit_kind == "exact" else 6.0) + 0.05 * max(0, tokens_saved)
        with self.conn:
            self.conn.execute(
                "UPDATE zeroslop_mutations SET hit_count = hit_count + 1, last_hit_at_ms = ? WHERE blake3_hash = ?",
                (now_ms, blake3_hash),
            )
            if hit_kind == "exact":
                self.conn.execute(
                    """
                    UPDATE zeroslop_telemetry
                    SET exact_cache_hits = exact_cache_hits + 1,
                        tokens_saved_total = tokens_saved_total + ?,
                        estimated_compile_ms_saved = estimated_compile_ms_saved + ?
                    WHERE id = 1
                    """,
                    (tokens_saved, compile_ms),
                )
            else:
                self.conn.execute(
                    """
                    UPDATE zeroslop_telemetry
                    SET vector_cache_hits = vector_cache_hits + 1,
                        tokens_saved_total = tokens_saved_total + ?,
                        estimated_compile_ms_saved = estimated_compile_ms_saved + ?
                    WHERE id = 1
                    """,
                    (tokens_saved, compile_ms),
                )
            row = self.conn.execute(
                "SELECT hit_count FROM zeroslop_mutations WHERE blake3_hash = ?",
                (blake3_hash,),
            ).fetchone()
        return int(row["hit_count"]) if row is not None else 1

    def lookup_exact(self, raw_input: str, mode: str = "auto") -> Optional[ZeroSlopCacheMatch]:
        raw_blake3 = compute_digest(raw_input.strip())
        row = self.conn.execute(
            "SELECT * FROM zeroslop_mutations WHERE raw_blake3 = ? LIMIT 1",
            (raw_blake3,),
        ).fetchone()
        if row is None:
            _, blake3_hash, _, _, _, _, _, _, _, _ = self._prepare_features(raw_input, mode)
            row = self.conn.execute(
                "SELECT * FROM zeroslop_mutations WHERE blake3_hash = ? LIMIT 1",
                (blake3_hash,),
            ).fetchone()
        if row is None:
            return None

        rec = self._row_to_record(row)
        tokens_saved = max(
            rec.tokens_saved_per_hit,
            max(0, estimate_tokens(raw_input) - estimate_tokens(rec.sanitized_or_healed_code)),
        )
        new_hits = self._record_hit_telemetry(rec.blake3_hash, "exact", tokens_saved)
        return ZeroSlopCacheMatch(
            hit_kind="exact",
            refactored_code=rec.sanitized_or_healed_code,
            matched_blake3_hash=rec.blake3_hash,
            similarity_score=1.0,
            hit_count=new_hits,
            ast_signature=rec.ast_signature,
            detected_mode=rec.mode,
            tokens_saved=tokens_saved,
        )

    def lookup_vector(
        self,
        raw_input: str,
        mode: str = "auto",
        min_similarity: Optional[float] = None,
    ) -> Optional[ZeroSlopCacheMatch]:
        threshold = self.similarity_threshold if min_similarity is None else float(min_similarity)
        (
            _,
            _,
            effective_mode,
            _,
            norm_tokens,
            _,
            alpha_tokens,
            _,
            query_vec,
            _,
        ) = self._prepare_features(raw_input, mode)

        if not norm_tokens:
            return None

        if mode == "auto":
            rows = self.conn.execute("SELECT * FROM zeroslop_mutations").fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM zeroslop_mutations WHERE mode = ? OR mode = 'auto'",
                (effective_mode,),
            ).fetchall()

        scored: List[Tuple[float, ZeroSlopCacheRecord]] = []
        for row in rows:
            blob = row["embedding_blob"]
            if len(blob) != ZEROSLOP_VECTOR_DIM * 4:
                continue
            cand_vec = struct.unpack(f"<{ZEROSLOP_VECTOR_DIM}f", blob)
            sim = cosine_similarity_vec(query_vec, cand_vec)
            if sim >= threshold:
                scored.append((sim, self._row_to_record(row)))

        scored.sort(key=lambda item: item[0], reverse=True)
        for sim, rec in scored:
            rewritten = apply_token_level_structural_rewrite(
                rec,
                norm_tokens,
                alpha_tokens,
                effective_mode,
            )
            if rewritten is None:
                continue
            tokens_saved = max(0, estimate_tokens(raw_input) - estimate_tokens(rewritten))
            new_hits = self._record_hit_telemetry(rec.blake3_hash, "vector", tokens_saved)
            return ZeroSlopCacheMatch(
                hit_kind="vector",
                refactored_code=rewritten,
                matched_blake3_hash=rec.blake3_hash,
                similarity_score=sim,
                hit_count=new_hits,
                ast_signature=rec.ast_signature,
                detected_mode=effective_mode,
                tokens_saved=tokens_saved,
            )
        return None

    def sanitize_with_cache(
        self,
        raw_input: str,
        mode: str = "auto",
        learn_if_miss: bool = True,
    ) -> Tuple[UnslopReport, ZeroSlopCacheMatch]:
        original_chars = len(raw_input)
        original_tokens = estimate_tokens(raw_input)

        exact = self.lookup_exact(raw_input, mode=mode)
        if exact is not None:
            sanitized_chars = len(exact.refactored_code)
            sanitized_tokens = estimate_tokens(exact.refactored_code)
            rep = UnslopReport(
                sanitized_code=exact.refactored_code,
                original_chars=original_chars,
                sanitized_chars=sanitized_chars,
                original_tokens_est=original_tokens,
                sanitized_tokens_est=sanitized_tokens,
                tokens_saved=max(0, original_tokens - sanitized_tokens),
                reduction_ratio=(
                    max(0.0, min(1.0, (original_chars - sanitized_chars) / original_chars))
                    if original_chars > 0
                    else 0.0
                ),
                stripped_comment_lines=0,
                stripped_wrapper_nodes=0,
                ast_syntax_valid=_validate_candidate_syntax(exact.refactored_code, exact.detected_mode),
                detected_mode=exact.detected_mode,
                blake3_digest=compute_digest(exact.refactored_code),
            )
            return rep, exact

        vec_hit = self.lookup_vector(raw_input, mode=mode)
        if vec_hit is not None:
            sanitized_chars = len(vec_hit.refactored_code)
            sanitized_tokens = estimate_tokens(vec_hit.refactored_code)
            rep = UnslopReport(
                sanitized_code=vec_hit.refactored_code,
                original_chars=original_chars,
                sanitized_chars=sanitized_chars,
                original_tokens_est=original_tokens,
                sanitized_tokens_est=sanitized_tokens,
                tokens_saved=max(0, original_tokens - sanitized_tokens),
                reduction_ratio=(
                    max(0.0, min(1.0, (original_chars - sanitized_chars) / original_chars))
                    if original_chars > 0
                    else 0.0
                ),
                stripped_comment_lines=0,
                stripped_wrapper_nodes=0,
                ast_syntax_valid=_validate_candidate_syntax(vec_hit.refactored_code, vec_hit.detected_mode),
                detected_mode=vec_hit.detected_mode,
                blake3_digest=compute_digest(vec_hit.refactored_code),
            )
            return rep, vec_hit

        rep = sanitize_text(raw_input, mode=mode)
        matched_hash = rep.blake3_digest
        ast_sig = ""
        if learn_if_miss and rep.ast_syntax_valid and rep.sanitized_code.strip():
            rec = self.record_mutation(raw_input, rep.sanitized_code, mode=rep.detected_mode)
            matched_hash = rec.blake3_hash
            ast_sig = rec.ast_signature

        with self.conn:
            compile_ms = 0.02 * max(0, rep.tokens_saved)
            self.conn.execute(
                """
                UPDATE zeroslop_telemetry
                SET fresh_sanitizations = fresh_sanitizations + 1,
                    tokens_saved_total = tokens_saved_total + ?,
                    estimated_compile_ms_saved = estimated_compile_ms_saved + ?
                WHERE id = 1
                """,
                (rep.tokens_saved, compile_ms),
            )

        fresh = ZeroSlopCacheMatch(
            hit_kind="fresh",
            refactored_code=rep.sanitized_code,
            matched_blake3_hash=matched_hash,
            similarity_score=0.0,
            hit_count=0,
            ast_signature=ast_sig,
            detected_mode=rep.detected_mode,
            tokens_saved=rep.tokens_saved,
        )
        return rep, fresh

    def get_record(self, blake3_hash: str) -> Optional[ZeroSlopCacheRecord]:
        row = self.conn.execute(
            "SELECT * FROM zeroslop_mutations WHERE blake3_hash = ?",
            (blake3_hash,),
        ).fetchone()
        return self._row_to_record(row) if row is not None else None

    def get_stats(self) -> Dict[str, Any]:
        counts_row = self.conn.execute(
            "SELECT COUNT(*) AS cnt, COALESCE(SUM(hit_count), 0) AS total_hits FROM zeroslop_mutations"
        ).fetchone()
        tel_row = self.conn.execute("SELECT * FROM zeroslop_telemetry WHERE id = 1").fetchone()
        return {
            "total_entries": int(counts_row["cnt"]) if counts_row else 0,
            "total_hits": int(counts_row["total_hits"]) if counts_row else 0,
            "exact_cache_hits": int(tel_row["exact_cache_hits"]) if tel_row else 0,
            "vector_cache_hits": int(tel_row["vector_cache_hits"]) if tel_row else 0,
            "fresh_sanitizations": int(tel_row["fresh_sanitizations"]) if tel_row else 0,
            "tokens_saved_total": int(tel_row["tokens_saved_total"]) if tel_row else 0,
            "estimated_compile_ms_saved": float(tel_row["estimated_compile_ms_saved"]) if tel_row else 0.0,
        }


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hagibis Unslop Sanitizer: strip LLM chatter, fences, and boilerplate slop."
    )
    parser.add_argument(
        "--mode",
        choices=["diff", "rust", "wit", "zig", "python", "auto"],
        default="auto",
        help="Sanitization mode (default: auto)",
    )
    parser.add_argument("--input", "-i", help="Input file path (defaults to stdin)")
    parser.add_argument("--output", "-o", help="Optional output path for sanitized code")
    parser.add_argument("--json", action="store_true", help="Emit full JSON report to stdout")
    parser.add_argument("--cache-db", help="Optional SQLite WAL ZeroSlopMutationCache database path")
    parser.add_argument(
        "--record-healed",
        help="Record healed code from file against stdin/--input slop pattern into --cache-db",
    )
    parser.add_argument(
        "--similarity-threshold",
        type=float,
        default=DEFAULT_ZEROSLOP_SIMILARITY_THRESHOLD,
        help="Cosine similarity threshold for ZeroSlop vector retrieval (default: 0.90)",
    )
    args = parser.parse_args(argv)

    if args.record_healed and not args.cache_db:
        parser.error("--record-healed requires --cache-db")

    if args.input:
        with open(args.input, "r", encoding="utf-8", errors="replace") as fh:
            raw_text = fh.read()
    else:
        raw_text = sys.stdin.read()

    if args.cache_db:
        with ZeroSlopMutationCache(args.cache_db, similarity_threshold=args.similarity_threshold) as cache:
            if args.record_healed:
                with open(args.record_healed, "r", encoding="utf-8", errors="replace") as hfh:
                    healed_code = hfh.read().rstrip("\n")
                rec = cache.record_mutation(raw_text, healed_code, mode=args.mode)
                original_chars = len(raw_text)
                sanitized_chars = len(healed_code)
                original_tokens = estimate_tokens(raw_text)
                sanitized_tokens = estimate_tokens(healed_code)
                report = UnslopReport(
                    sanitized_code=healed_code,
                    original_chars=original_chars,
                    sanitized_chars=sanitized_chars,
                    original_tokens_est=original_tokens,
                    sanitized_tokens_est=sanitized_tokens,
                    tokens_saved=max(0, original_tokens - sanitized_tokens),
                    reduction_ratio=(
                        max(0.0, min(1.0, (original_chars - sanitized_chars) / original_chars))
                        if original_chars > 0
                        else 0.0
                    ),
                    stripped_comment_lines=0,
                    stripped_wrapper_nodes=0,
                    ast_syntax_valid=_validate_candidate_syntax(healed_code, rec.mode),
                    detected_mode=rec.mode,
                    blake3_digest=compute_digest(healed_code),
                )
                extra: Dict[str, Any] = {
                    "recorded": True,
                    "cache_hit": False,
                    "cache_hit_kind": "recorded",
                    "matched_blake3_hash": rec.blake3_hash,
                    "similarity_score": 1.0,
                    "hit_count": rec.hit_count,
                    "ast_signature": rec.ast_signature,
                    "cache_stats": cache.get_stats(),
                }
            else:
                report, match = cache.sanitize_with_cache(raw_text, mode=args.mode)
                extra = {
                    "recorded": False,
                    "cache_hit": match.hit_kind in ("exact", "vector"),
                    "cache_hit_kind": match.hit_kind,
                    "matched_blake3_hash": match.matched_blake3_hash,
                    "similarity_score": match.similarity_score,
                    "hit_count": match.hit_count,
                    "ast_signature": match.ast_signature,
                    "cache_stats": cache.get_stats(),
                }

        if args.output:
            with open(args.output, "w", encoding="utf-8") as fh:
                fh.write(report.sanitized_code)
                if report.sanitized_code and not report.sanitized_code.endswith("\n"):
                    fh.write("\n")

        if args.json:
            payload = asdict(report)
            payload.update(extra)
            print(json.dumps(payload, indent=2))
        elif not args.output:
            sys.stdout.write(report.sanitized_code)
            if report.sanitized_code and not report.sanitized_code.endswith("\n"):
                sys.stdout.write("\n")
        return 0

    report = sanitize_text(raw_text, mode=args.mode)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report.sanitized_code)
            if report.sanitized_code and not report.sanitized_code.endswith("\n"):
                fh.write("\n")

    if args.json:
        print(json.dumps(asdict(report), indent=2))
    elif not args.output:
        sys.stdout.write(report.sanitized_code)
        if report.sanitized_code and not report.sanitized_code.endswith("\n"):
            sys.stdout.write("\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
