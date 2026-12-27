#!/usr/bin/env python3
"""
Deterministic WASI 0.2 WebAssembly Interface Types (WIT) Lexer, Parser & Semantic Validator.
Zero external dependencies (Python 3.12+ stdlib only).
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import json
from pathlib import Path
import re
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple

WIT_KEYWORDS: Set[str] = {
    "use", "type", "func", "u8", "u16", "u32", "u64",
    "s8", "s16", "s32", "s64", "f32", "f64", "float32", "float64",
    "char", "resource", "own", "borrow", "record", "flags",
    "variant", "enum", "bool", "string", "option", "result",
    "future", "stream", "list", "as", "from", "static",
    "interface", "tuple", "world", "import", "export",
    "package", "constructor", "include", "with",
}

WIT_PRIMITIVES: Set[str] = {
    "u8", "u16", "u32", "u64", "s8", "s16", "s32", "s64",
    "f32", "f64", "float32", "float64", "bool", "char", "string",
}

KEBAB_WORD_RE = re.compile(r"^[A-Za-z][A-Za-z0-9]*$")
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")


@dataclass(frozen=True)
class Token:
    kind: str
    value: str
    line: int
    col: int


@dataclass
class WitDiagnostic:
    file: str
    line: int
    col: int
    code: str
    message: str

    def format(self) -> str:
        return f"{self.file}:{self.line}:{self.col}: [{self.code}] {self.message}"


@dataclass
class WitParam:
    name: str
    type_expr: str


@dataclass
class WitFunc:
    name: str
    params: List[WitParam]
    return_type: Optional[str]
    is_static: bool = False
    is_constructor: bool = False
    line: int = 0


@dataclass
class WitTypeDef:
    name: str
    kind: str
    fields: List[Tuple[str, Optional[str]]] = field(default_factory=list)
    methods: List[WitFunc] = field(default_factory=list)
    target: Optional[str] = None
    line: int = 0


@dataclass
class WitUse:
    source_interface: str
    items: Dict[str, str]
    is_external: bool = False
    line: int = 0


@dataclass
class WitInterface:
    name: str
    uses: List[WitUse] = field(default_factory=list)
    types: Dict[str, WitTypeDef] = field(default_factory=dict)
    functions: Dict[str, WitFunc] = field(default_factory=dict)
    line: int = 0


@dataclass
class WitWorld:
    name: str
    imports: List[str] = field(default_factory=list)
    exports: List[str] = field(default_factory=list)
    inline_functions: Dict[str, WitFunc] = field(default_factory=dict)
    line: int = 0


@dataclass
class WitDocument:
    path: str
    package: Optional[str] = None
    package_namespace: Optional[str] = None
    package_name: Optional[str] = None
    package_version: Optional[str] = None
    interfaces: Dict[str, WitInterface] = field(default_factory=dict)
    worlds: Dict[str, WitWorld] = field(default_factory=dict)
    diagnostics: List[WitDiagnostic] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.diagnostics) == 0


class WitSyntaxError(Exception):
    def __init__(self, line: int, col: int, code: str, message: str):
        super().__init__(message)
        self.line = line
        self.col = col
        self.code = code
        self.message = message


def validate_kebab_ident(raw: str, line: int, col: int, escaped: bool) -> str:
    if not raw:
        raise WitSyntaxError(line, col, "WIT001", "Empty identifier")
    if not escaped and raw in WIT_KEYWORDS:
        raise WitSyntaxError(
            line, col, "WIT002",
            f"Reserved WIT keyword '{raw}' used as identifier; escape as '%{raw}'",
        )
    for part in raw.split("-"):
        if not part or not KEBAB_WORD_RE.match(part):
            raise WitSyntaxError(
                line, col, "WIT003",
                f"Invalid WIT kebab-case identifier '{raw}': segment '{part}' must start with an ASCII letter",
            )
    return raw


def tokenize_wit(src: str) -> List[Token]:
    tokens: List[Token] = []
    i = 0
    n = len(src)
    line = 1
    col = 1

    while i < n:
        ch = src[i]
        if ch in " \t\r":
            i += 1
            col += 1
            continue
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and src[i + 1] == "*":
            depth = 1
            start_line, start_col = line, col
            i += 2
            col += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    i += 2
                    col += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    i += 2
                    col += 2
                elif src[i] == "\n":
                    i += 1
                    line += 1
                    col = 1
                else:
                    i += 1
                    col += 1
            if depth != 0:
                raise WitSyntaxError(start_line, start_col, "WIT004", "Unterminated block comment '/*'")
            continue
        if ch == "-" and i + 1 < n and src[i + 1] == ">":
            tokens.append(Token("PUNCT", "->", line, col))
            i += 2
            col += 2
            continue
        if ch == "@":
            tokens.append(Token("PUNCT", "@", line, col))
            i += 1
            col += 1
            v_start = i
            v_col = col
            while i < n and (src[i].isalnum() or src[i] in ".-+"):
                i += 1
                col += 1
            ver = src[v_start:i]
            if not ver or not SEMVER_RE.match(ver):
                raise WitSyntaxError(line, v_col, "WIT005", f"Invalid semver version '@{ver}'")
            tokens.append(Token("VERSION", ver, line, v_col))
            continue
        if ch in "{}:;,()<>./=_":
            tokens.append(Token("PUNCT", ch, line, col))
            i += 1
            col += 1
            continue
        if ch == "%":
            start_col = col
            i += 1
            col += 1
            start = i
            while i < n and (src[i].isalnum() or src[i] in "-_"):
                i += 1
                col += 1
            val = src[start:i]
            if not val:
                raise WitSyntaxError(line, start_col, "WIT006", "Expected identifier after '%'")
            tokens.append(Token("ESC_IDENT", val, line, start_col))
            continue
        if ch.isalpha():
            start_col = col
            start = i
            while i < n and (src[i].isalnum() or src[i] == "-"):
                if src[i] == "-" and i + 1 < n and src[i + 1] == ">":
                    break
                i += 1
                col += 1
            tokens.append(Token("IDENT", src[start:i], line, start_col))
            continue
        raise WitSyntaxError(line, col, "WIT007", f"Unexpected character {ch!r}")

    tokens.append(Token("EOF", "", line, col))
    return tokens


class WitParser:
    def __init__(self, path: str, tokens: List[Token], allow_legacy_slash_pkg: bool = False):
        self.path = path
        self.tokens = tokens
        self.pos = 0
        self.allow_legacy_slash_pkg = allow_legacy_slash_pkg
        self.doc = WitDocument(path=path)

    def peek(self, offset: int = 0) -> Token:
        idx = min(self.pos + offset, len(self.tokens) - 1)
        return self.tokens[idx]

    def advance(self) -> Token:
        tok = self.tokens[self.pos]
        if self.pos < len(self.tokens) - 1:
            self.pos += 1
        return tok

    def expect_punct(self, val: str) -> Token:
        tok = self.peek()
        if tok.kind != "PUNCT" or tok.value != val:
            raise WitSyntaxError(tok.line, tok.col, "WIT010", f"Expected '{val}', found '{tok.value or tok.kind}'")
        return self.advance()

    def expect_kw(self, kw: str) -> Token:
        tok = self.peek()
        if tok.kind != "IDENT" or tok.value != kw:
            raise WitSyntaxError(tok.line, tok.col, "WIT011", f"Expected keyword '{kw}', found '{tok.value or tok.kind}'")
        return self.advance()

    def expect_ident(self) -> Tuple[str, Token]:
        tok = self.peek()
        if tok.kind == "ESC_IDENT":
            self.advance()
            return validate_kebab_ident(tok.value, tok.line, tok.col, escaped=True), tok
        if tok.kind == "IDENT":
            self.advance()
            return validate_kebab_ident(tok.value, tok.line, tok.col, escaped=False), tok
        raise WitSyntaxError(tok.line, tok.col, "WIT012", f"Expected identifier, found '{tok.value or tok.kind}'")

    def parse(self) -> WitDocument:
        try:
            self._parse_document()
            self._validate_semantics()
        except WitSyntaxError as err:
            self.doc.diagnostics.append(WitDiagnostic(self.path, err.line, err.col, err.code, err.message))
        return self.doc

    def _parse_document(self) -> None:
        if self.peek().kind == "IDENT" and self.peek().value == "package":
            self._parse_package()
        else:
            tok = self.peek()
            raise WitSyntaxError(tok.line, tok.col, "WIT020", "WIT file must begin with 'package <ns>:<name>[@<ver>];'")

        while self.peek().kind != "EOF":
            tok = self.peek()
            if tok.kind == "IDENT" and tok.value == "interface":
                iface = self._parse_interface()
                if iface.name in self.doc.interfaces:
                    raise WitSyntaxError(iface.line, 1, "WIT021", f"Duplicate interface '{iface.name}'")
                self.doc.interfaces[iface.name] = iface
            elif tok.kind == "IDENT" and tok.value == "world":
                world = self._parse_world()
                if world.name in self.doc.worlds:
                    raise WitSyntaxError(world.line, 1, "WIT022", f"Duplicate world '{world.name}'")
                self.doc.worlds[world.name] = world
            elif tok.kind == "IDENT" and tok.value == "use":
                self._parse_use()
            else:
                raise WitSyntaxError(tok.line, tok.col, "WIT023", f"Unexpected top-level token '{tok.value}'")

    def _parse_package(self) -> None:
        self.expect_kw("package")
        ns, _ = self.expect_ident()
        self.expect_punct(":")
        pkg, _ = self.expect_ident()
        sub_parts: List[str] = []
        while self.peek().kind == "PUNCT" and self.peek().value in (":", "/"):
            sep = self.advance()
            if sep.value == "/" and not self.allow_legacy_slash_pkg:
                raise WitSyntaxError(
                    sep.line, sep.col, "WIT024",
                    f"Invalid '/' in WIT package header '{ns}:{pkg}/...'; "
                    "WASI 0.2 package syntax is 'package <namespace>:<name>[@<version>];'",
                )
            part, _ = self.expect_ident()
            sub_parts.append(f"{sep.value}{part}")
        ver: Optional[str] = None
        if self.peek().kind == "PUNCT" and self.peek().value == "@":
            self.advance()
            ver = self.advance().value
        self.expect_punct(";")
        full_name = pkg + "".join(sub_parts)
        self.doc.package_namespace = ns
        self.doc.package_name = full_name
        self.doc.package_version = ver
        self.doc.package = f"{ns}:{full_name}" + (f"@{ver}" if ver else "")

    def _parse_interface(self) -> WitInterface:
        kw = self.expect_kw("interface")
        name, _ = self.expect_ident()
        self.expect_punct("{")
        iface = WitInterface(name=name, line=kw.line)
        while not (self.peek().kind == "PUNCT" and self.peek().value == "}"):
            if self.peek().kind == "EOF":
                raise WitSyntaxError(kw.line, kw.col, "WIT030", f"Unclosed interface '{name}'")
            tok = self.peek()
            if tok.kind == "IDENT" and tok.value == "use":
                iface.uses.append(self._parse_use())
            elif tok.kind == "IDENT" and tok.value == "record":
                self._register_type(iface, self._parse_record())
            elif tok.kind == "IDENT" and tok.value == "enum":
                self._register_type(iface, self._parse_enum())
            elif tok.kind == "IDENT" and tok.value == "variant":
                self._register_type(iface, self._parse_variant())
            elif tok.kind == "IDENT" and tok.value == "flags":
                self._register_type(iface, self._parse_flags())
            elif tok.kind == "IDENT" and tok.value == "resource":
                self._register_type(iface, self._parse_resource())
            elif tok.kind == "IDENT" and tok.value == "type":
                self._register_type(iface, self._parse_type_alias())
            else:
                fn = self._parse_func_item()
                if fn.name in iface.functions:
                    raise WitSyntaxError(fn.line, 1, "WIT031", f"Duplicate function '{fn.name}' in interface '{name}'")
                iface.functions[fn.name] = fn
        self.expect_punct("}")
        return iface

    def _register_type(self, iface: WitInterface, td: WitTypeDef) -> None:
        if td.name in iface.types:
            raise WitSyntaxError(td.line, 1, "WIT032", f"Duplicate type '{td.name}' in interface '{iface.name}'")
        iface.types[td.name] = td

    def _parse_use(self) -> WitUse:
        kw = self.expect_kw("use")
        first, _ = self.expect_ident()
        is_external = False
        src_iface = first
        if self.peek().kind == "PUNCT" and self.peek().value == ":":
            is_external = True
            self.advance()
            pkg, _ = self.expect_ident()
            self.expect_punct("/")
            iface_name, _ = self.expect_ident()
            ver = ""
            if self.peek().kind == "PUNCT" and self.peek().value == "@":
                self.advance()
                ver = "@" + self.advance().value
            src_iface = f"{first}:{pkg}/{iface_name}{ver}"
        self.expect_punct(".")
        self.expect_punct("{")
        items: Dict[str, str] = {}
        while not (self.peek().kind == "PUNCT" and self.peek().value == "}"):
            orig, _ = self.expect_ident()
            local = orig
            if self.peek().kind == "IDENT" and self.peek().value == "as":
                self.advance()
                local, _ = self.expect_ident()
            items[local] = orig
            if self.peek().kind == "PUNCT" and self.peek().value == ",":
                self.advance()
            else:
                break
        self.expect_punct("}")
        self.expect_punct(";")
        return WitUse(source_interface=src_iface, items=items, is_external=is_external, line=kw.line)

    def _parse_record(self) -> WitTypeDef:
        kw = self.expect_kw("record")
        name, _ = self.expect_ident()
        self.expect_punct("{")
        fields: List[Tuple[str, Optional[str]]] = []
        seen: Set[str] = set()
        while not (self.peek().kind == "PUNCT" and self.peek().value == "}"):
            fname, ftok = self.expect_ident()
            if fname in seen:
                raise WitSyntaxError(ftok.line, ftok.col, "WIT033", f"Duplicate field '{fname}' in record '{name}'")
            seen.add(fname)
            self.expect_punct(":")
            fields.append((fname, self._parse_type_expr()))
            if self.peek().kind == "PUNCT" and self.peek().value == ",":
                self.advance()
            else:
                break
        self.expect_punct("}")
        return WitTypeDef(name=name, kind="record", fields=fields, line=kw.line)

    def _parse_enum(self) -> WitTypeDef:
        kw = self.expect_kw("enum")
        name, _ = self.expect_ident()
        self.expect_punct("{")
        cases: List[Tuple[str, Optional[str]]] = []
        seen: Set[str] = set()
        while not (self.peek().kind == "PUNCT" and self.peek().value == "}"):
            cname, ctok = self.expect_ident()
            if cname in seen:
                raise WitSyntaxError(ctok.line, ctok.col, "WIT034", f"Duplicate enum case '{cname}' in '{name}'")
            seen.add(cname)
            if self.peek().kind == "PUNCT" and self.peek().value == "(":
                raise WitSyntaxError(
                    self.peek().line, self.peek().col, "WIT035",
                    f"WIT enum '{name}' case '{cname}' cannot carry a payload; use 'variant' instead of 'enum'",
                )
            cases.append((cname, None))
            if self.peek().kind == "PUNCT" and self.peek().value == ",":
                self.advance()
            else:
                break
        self.expect_punct("}")
        return WitTypeDef(name=name, kind="enum", fields=cases, line=kw.line)

    def _parse_variant(self) -> WitTypeDef:
        kw = self.expect_kw("variant")
        name, _ = self.expect_ident()
        self.expect_punct("{")
        cases: List[Tuple[str, Optional[str]]] = []
        seen: Set[str] = set()
        while not (self.peek().kind == "PUNCT" and self.peek().value == "}"):
            cname, ctok = self.expect_ident()
            if cname in seen:
                raise WitSyntaxError(ctok.line, ctok.col, "WIT036", f"Duplicate variant case '{cname}' in '{name}'")
            seen.add(cname)
            payload: Optional[str] = None
            if self.peek().kind == "PUNCT" and self.peek().value == "(":
                self.advance()
                payload = self._parse_type_expr()
                self.expect_punct(")")
            cases.append((cname, payload))
            if self.peek().kind == "PUNCT" and self.peek().value == ",":
                self.advance()
            else:
                break
        self.expect_punct("}")
        return WitTypeDef(name=name, kind="variant", fields=cases, line=kw.line)

    def _parse_flags(self) -> WitTypeDef:
        kw = self.expect_kw("flags")
        name, _ = self.expect_ident()
        self.expect_punct("{")
        members: List[Tuple[str, Optional[str]]] = []
        seen: Set[str] = set()
        while not (self.peek().kind == "PUNCT" and self.peek().value == "}"):
            mname, mtok = self.expect_ident()
            if mname in seen:
                raise WitSyntaxError(mtok.line, mtok.col, "WIT037", f"Duplicate flag '{mname}' in '{name}'")
            seen.add(mname)
            members.append((mname, None))
            if self.peek().kind == "PUNCT" and self.peek().value == ",":
                self.advance()
            else:
                break
        self.expect_punct("}")
        return WitTypeDef(name=name, kind="flags", fields=members, line=kw.line)

    def _parse_resource(self) -> WitTypeDef:
        kw = self.expect_kw("resource")
        name, _ = self.expect_ident()
        methods: List[WitFunc] = []
        if self.peek().kind == "PUNCT" and self.peek().value == ";":
            self.advance()
            return WitTypeDef(name=name, kind="resource", methods=methods, line=kw.line)
        self.expect_punct("{")
        while not (self.peek().kind == "PUNCT" and self.peek().value == "}"):
            if self.peek().kind == "IDENT" and self.peek().value == "constructor":
                ctok = self.advance()
                params = self._parse_param_list()
                self.expect_punct(";")
                methods.append(WitFunc(name="constructor", params=params, return_type=None, is_constructor=True, line=ctok.line))
            else:
                methods.append(self._parse_func_item(allow_static=True))
        self.expect_punct("}")
        return WitTypeDef(name=name, kind="resource", methods=methods, line=kw.line)

    def _parse_type_alias(self) -> WitTypeDef:
        kw = self.expect_kw("type")
        name, _ = self.expect_ident()
        self.expect_punct("=")
        target = self._parse_type_expr()
        self.expect_punct(";")
        return WitTypeDef(name=name, kind="alias", target=target, line=kw.line)

    def _parse_func_item(self, allow_static: bool = False) -> WitFunc:
        fname, ftok = self.expect_ident()
        self.expect_punct(":")
        is_static = False
        if allow_static and self.peek().kind == "IDENT" and self.peek().value == "static":
            self.advance()
            is_static = True
        self.expect_kw("func")
        params = self._parse_param_list()
        ret_type: Optional[str] = None
        if self.peek().kind == "PUNCT" and self.peek().value == "->":
            self.advance()
            if self.peek().kind == "PUNCT" and self.peek().value == "(":
                named = self._parse_param_list()
                ret_type = "(" + ", ".join(f"{p.name}: {p.type_expr}" for p in named) + ")"
            else:
                ret_type = self._parse_type_expr()
        self.expect_punct(";")
        return WitFunc(name=fname, params=params, return_type=ret_type, is_static=is_static, line=ftok.line)

    def _parse_param_list(self) -> List[WitParam]:
        self.expect_punct("(")
        params: List[WitParam] = []
        seen: Set[str] = set()
        while not (self.peek().kind == "PUNCT" and self.peek().value == ")"):
            pname, ptok = self.expect_ident()
            if pname in seen:
                raise WitSyntaxError(ptok.line, ptok.col, "WIT038", f"Duplicate parameter '{pname}'")
            seen.add(pname)
            self.expect_punct(":")
            params.append(WitParam(name=pname, type_expr=self._parse_type_expr()))
            if self.peek().kind == "PUNCT" and self.peek().value == ",":
                self.advance()
            else:
                break
        self.expect_punct(")")
        return params

    def _parse_type_expr(self) -> str:
        tok = self.peek()
        if tok.kind == "PUNCT" and tok.value == "_":
            self.advance()
            return "_"
        if tok.kind == "IDENT" and tok.value in WIT_PRIMITIVES:
            self.advance()
            return tok.value
        if tok.kind == "IDENT" and tok.value in ("list", "option", "borrow", "own", "future", "stream"):
            head = self.advance().value
            self.expect_punct("<")
            inner = self._parse_type_expr()
            self.expect_punct(">")
            return f"{head}<{inner}>"
        if tok.kind == "IDENT" and tok.value == "tuple":
            self.advance()
            self.expect_punct("<")
            elems: List[str] = []
            while not (self.peek().kind == "PUNCT" and self.peek().value == ">"):
                elems.append(self._parse_type_expr())
                if self.peek().kind == "PUNCT" and self.peek().value == ",":
                    self.advance()
                else:
                    break
            self.expect_punct(">")
            return f"tuple<{', '.join(elems)}>"
        if tok.kind == "IDENT" and tok.value == "result":
            self.advance()
            if self.peek().kind == "PUNCT" and self.peek().value == "<":
                self.advance()
                first = self._parse_type_expr()
                if self.peek().kind == "PUNCT" and self.peek().value == ",":
                    self.advance()
                    second = self._parse_type_expr()
                    self.expect_punct(">")
                    return f"result<{first}, {second}>"
                self.expect_punct(">")
                return f"result<{first}>"
            return "result"
        name, _ = self.expect_ident()
        return name

    def _parse_world(self) -> WitWorld:
        kw = self.expect_kw("world")
        name, _ = self.expect_ident()
        self.expect_punct("{")
        world = WitWorld(name=name, line=kw.line)
        while not (self.peek().kind == "PUNCT" and self.peek().value == "}"):
            if self.peek().kind == "EOF":
                raise WitSyntaxError(kw.line, kw.col, "WIT040", f"Unclosed world '{name}'")
            tok = self.peek()
            if tok.kind == "IDENT" and tok.value in ("import", "export"):
                direction = self.advance().value
                target = self._parse_world_item_ref()
                if self.peek().kind == "PUNCT" and self.peek().value == ":":
                    self.advance()
                    if self.peek().kind == "IDENT" and self.peek().value == "func":
                        self.advance()
                        params = self._parse_param_list()
                        ret = None
                        if self.peek().kind == "PUNCT" and self.peek().value == "->":
                            self.advance()
                            ret = self._parse_type_expr()
                        self.expect_punct(";")
                        world.inline_functions[target] = WitFunc(name=target, params=params, return_type=ret, line=tok.line)
                    else:
                        self.expect_kw("interface")
                        self.expect_punct("{")
                        depth = 1
                        while depth > 0 and self.peek().kind != "EOF":
                            t = self.advance()
                            if t.kind == "PUNCT" and t.value == "{":
                                depth += 1
                            elif t.kind == "PUNCT" and t.value == "}":
                                depth -= 1
                else:
                    self.expect_punct(";")
                if direction == "import":
                    world.imports.append(target)
                else:
                    world.exports.append(target)
            elif tok.kind == "IDENT" and tok.value == "use":
                self._parse_use()
            elif tok.kind == "IDENT" and tok.value == "include":
                self.advance()
                self._parse_world_item_ref()
                self.expect_punct(";")
            else:
                raise WitSyntaxError(tok.line, tok.col, "WIT041", f"Unexpected token '{tok.value}' in world '{name}'")
        self.expect_punct("}")
        return world

    def _parse_world_item_ref(self) -> str:
        first, _ = self.expect_ident()
        if self.peek().kind == "PUNCT" and self.peek().value == ":":
            if self.peek(1).kind == "IDENT" and self.peek(1).value in ("func", "interface"):
                return first
            self.advance()
            pkg, _ = self.expect_ident()
            self.expect_punct("/")
            iface, _ = self.expect_ident()
            ver = ""
            if self.peek().kind == "PUNCT" and self.peek().value == "@":
                self.advance()
                ver = "@" + self.advance().value
            return f"{first}:{pkg}/{iface}{ver}"
        return first

    @staticmethod
    def _extract_named_types(type_expr: Optional[str]) -> List[str]:
        if not type_expr or type_expr in ("_", "result"):
            return []
        refs: List[str] = []
        for m in re.finditer(r"\b([A-Za-z][A-Za-z0-9-]*)\b", type_expr):
            word = m.group(1)
            if word in WIT_PRIMITIVES or word in ("list", "option", "result", "tuple", "borrow", "own", "future", "stream"):
                continue
            refs.append(word)
        return refs

    def _validate_semantics(self) -> None:
        for iface in self.doc.interfaces.values():
            known_types: Set[str] = set(iface.types.keys())
            for use in iface.uses:
                if use.is_external:
                    known_types.update(use.items.keys())
                    continue
                if use.source_interface not in self.doc.interfaces:
                    self.doc.diagnostics.append(WitDiagnostic(
                        self.path, use.line, 1, "WIT050",
                        f"Interface '{iface.name}' uses unknown local interface '{use.source_interface}'",
                    ))
                    continue
                src = self.doc.interfaces[use.source_interface]
                for local_name, orig_name in use.items.items():
                    if orig_name not in src.types:
                        self.doc.diagnostics.append(WitDiagnostic(
                            self.path, use.line, 1, "WIT051",
                            f"Interface '{iface.name}' imports unknown type '{orig_name}' from '{use.source_interface}'",
                        ))
                    else:
                        known_types.add(local_name)

            for td in iface.types.values():
                if td.kind == "alias" and td.target:
                    for ref in self._extract_named_types(td.target):
                        if ref not in known_types:
                            self.doc.diagnostics.append(WitDiagnostic(
                                self.path, td.line, 1, "WIT052",
                                f"Unknown type '{ref}' in alias '{td.name}' of interface '{iface.name}'",
                            ))
                for _, ftype in td.fields:
                    for ref in self._extract_named_types(ftype):
                        if ref not in known_types:
                            self.doc.diagnostics.append(WitDiagnostic(
                                self.path, td.line, 1, "WIT053",
                                f"Unknown type '{ref}' in '{td.kind} {td.name}' of interface '{iface.name}'",
                            ))
                for m in td.methods:
                    for p in m.params:
                        for ref in self._extract_named_types(p.type_expr):
                            if ref not in known_types:
                                self.doc.diagnostics.append(WitDiagnostic(
                                    self.path, m.line, 1, "WIT054",
                                    f"Unknown type '{ref}' in method '{td.name}.{m.name}'",
                                ))
                    for ref in self._extract_named_types(m.return_type):
                        if ref not in known_types:
                            self.doc.diagnostics.append(WitDiagnostic(
                                self.path, m.line, 1, "WIT054",
                                f"Unknown return type '{ref}' in method '{td.name}.{m.name}'",
                            ))

            for fn in iface.functions.values():
                for p in fn.params:
                    for ref in self._extract_named_types(p.type_expr):
                        if ref not in known_types:
                            self.doc.diagnostics.append(WitDiagnostic(
                                self.path, fn.line, 1, "WIT055",
                                f"Unknown parameter type '{ref}' in '{iface.name}.{fn.name}'",
                            ))
                for ref in self._extract_named_types(fn.return_type):
                    if ref not in known_types:
                        self.doc.diagnostics.append(WitDiagnostic(
                            self.path, fn.line, 1, "WIT056",
                            f"Unknown return type '{ref}' in '{iface.name}.{fn.name}'",
                        ))

        for world in self.doc.worlds.values():
            for ref in world.imports + world.exports:
                if ":" in ref or ref in world.inline_functions:
                    continue
                if ref not in self.doc.interfaces:
                    self.doc.diagnostics.append(WitDiagnostic(
                        self.path, world.line, 1, "WIT057",
                        f"World '{world.name}' references undefined local interface '{ref}'",
                    ))


def parse_wit_text(path: str, text: str, *, allow_legacy_slash_pkg: bool = False) -> WitDocument:
    try:
        tokens = tokenize_wit(text)
    except WitSyntaxError as err:
        doc = WitDocument(path=path)
        doc.diagnostics.append(WitDiagnostic(path, err.line, err.col, err.code, err.message))
        return doc
    return WitParser(path, tokens, allow_legacy_slash_pkg=allow_legacy_slash_pkg).parse()


def parse_wit_file(path: Path, *, allow_legacy_slash_pkg: bool = False) -> WitDocument:
    text = path.read_text(encoding="utf-8")
    return parse_wit_text(str(path), text, allow_legacy_slash_pkg=allow_legacy_slash_pkg)


def discover_wit_files(root: Path, include_skills: bool = False) -> List[Path]:
    found: List[Path] = []
    for p in sorted(root.rglob("*.wit")):
        parts = set(p.relative_to(root).parts)
        if parts & {".git", ".hgb", ".hagibis", "target", "node_modules", ".zig-cache", "zig-out"}:
            continue
        if not include_skills and "skills" in parts:
            continue
        found.append(p)
    return found


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic WASI 0.2 WIT Validator")
    parser.add_argument("--root", type=Path, default=Path.cwd(), help="Workspace root")
    parser.add_argument("--include-skills", action="store_true", help="Also validate skills/*/wit/*.wit")
    parser.add_argument("--allow-legacy-slash-pkg", action="store_true", help="Permit legacy 'ns:pkg/sub' package headers")
    parser.add_argument("--json", action="store_true", help="Emit JSON report")
    parser.add_argument("files", nargs="*", type=Path, help="Explicit .wit files to validate")
    args = parser.parse_args(argv)

    targets = args.files if args.files else discover_wit_files(args.root, include_skills=args.include_skills)
    if not targets:
        print("ERROR: No .wit files found to validate.", file=sys.stderr)
        return 2

    results = []
    failed = 0
    for f in targets:
        doc = parse_wit_file(f, allow_legacy_slash_pkg=args.allow_legacy_slash_pkg)
        results.append({
            "file": str(f),
            "package": doc.package,
            "interfaces": sorted(doc.interfaces.keys()),
            "worlds": sorted(doc.worlds.keys()),
            "functions": sum(len(i.functions) for i in doc.interfaces.values()),
            "ok": doc.ok,
            "diagnostics": [d.format() for d in doc.diagnostics],
        })
        if not doc.ok:
            failed += 1

    if args.json:
        print(json.dumps({"total": len(results), "failed": failed, "files": results}, indent=2))
    else:
        for r in results:
            status = "PASS" if r["ok"] else "FAIL"
            print(f"  [{status}] {r['file']} ({r['package'] or 'unknown'}, {len(r['interfaces'])} interfaces, {r['functions']} funcs)")
            for diag in r["diagnostics"]:
                print(f"         -> {diag}", file=sys.stderr)
        print(f"WIT validation complete: {len(results) - failed}/{len(results)} passed.")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
