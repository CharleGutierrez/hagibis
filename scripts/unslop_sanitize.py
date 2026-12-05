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
import re
import sys
from dataclasses import asdict, dataclass
from typing import List, Optional, Tuple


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


def compute_digest(data: str) -> str:
    raw = data.encode("utf-8")
    try:
        import blake3  # type: ignore

        return blake3.blake3(raw).hexdigest()
    except Exception:
        return hashlib.blake2b(raw, digest_size=32).hexdigest()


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
    args = parser.parse_args(argv)

    if args.input:
        with open(args.input, "r", encoding="utf-8", errors="replace") as fh:
            raw_text = fh.read()
    else:
        raw_text = sys.stdin.read()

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
