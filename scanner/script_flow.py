"""Aliases, constants and wrappers in Python and JavaScript/TypeScript.

    import hashlib as h                 ALG = "m" + "d5"; hashlib.new(ALG)
    make = rsa.generate_private_key     def digest(name): return hashlib.new(name)   ->  digest("md5")

Every call to a crypto library is written out again with the names and texts it really uses, and the ordinary
rules judge that. Unlike java_flow.py the order of statements is not followed: a variable may hold anything that is
ever assigned to it. A value we cannot tell is reported as such. Nothing of the scanned code is run.
"""

import ast
import itertools
import os
import re
import time
from collections import defaultdict
from typing import Any, Dict, List, Optional

import tree_sitter_typescript
from tree_sitter import Language, Node, Parser

MAX_SECONDS, MAX_DEPTH, MAX_VALUES = 6.0, 12, 12
LIBRARIES = re.compile(r"^(?:hashlib|hmac|ssl|random|jwt|jose|Crypto|Cryptodome|cryptography|OpenSSL|rsa|ecdsa|paramiko|nacl|crypto|node:crypto|node-rsa|"
                       r"crypto-js|CryptoJS|node-forge|forge|elliptic|jsonwebtoken|window|self|globalThis|webcrypto|md5|sha1|js-md5|js-sha1)(?:\.|$)")
# Reports are saved, and must not hold texts from the customer's code. Only texts made of these words are written out.
_WORDS = re.compile(r"(?i)(?:rsa|rsaes|rsassa|dsa|ec|ecc|ecdsa|ecdh|dh|x25519|x448|ed25519|ed448|curve25519|md2|md4|md5|ripemd\d*|rmd160|sha|sha\d{1,3}|shake|shake\d+|blake\w{0,3}|hmac|"
                    r"des|ede|ede3|3des|tripledes|desede|rc2|rc4|arc2|arc4|idea|bf|blowfish|cast5?|seed|aes|aes\d{3}|chacha20|poly1305|camellia|ecb|cbc|cfb\d?|ofb|ctr|gcm|ccm|siv|xts|wrap|"
                    r"p\d{3}|prime\d+v\d|sec[pt]\d+[rk]\d|brainpool\w+|pss|oaep|oaeppadding|pkcs\d*|pkcs[157]padding|v1_5|nopadding|with|and|mgf1|none|[hrpe]s\d{3}|eddsa|"
                    r"tls|ssl|tlsv\d|tlsv1_\d|sslv\d|ml|kem|slh|ssh|x509|spki|pkcs8|\d{1,5})")


def _is_algorithm(text: str) -> bool:
    return len(text) <= 60 and all(_WORDS.fullmatch(w) for w in re.split(r"[-/. ]", text))


# Calls that take the algorithm as a text, and which argument it is
CHOOSERS = {"hashlib.new": 0, "crypto.createHash": 0, "crypto.createHmac": 0, "crypto.createCipheriv": 0, "crypto.createDecipheriv": 0,
            "crypto.createSign": 0, "crypto.createVerify": 0, "crypto.generateKeyPair": 0, "crypto.generateKeyPairSync": 0, "crypto.subtle.digest": 0}
# expressions: ("s", text) ("n", name) (".", object, field) ("+", a, b) ("|", [..]) ("{", {key: expr}) ("c", callee, args, named) or None


class Module:
    def __init__(self, path: str):
        self.path = path
        self.parent: Dict[int, int] = {0: -1}                      # scope -> outer scope
        self.defs: Dict[tuple, list] = defaultdict(list)            # (scope, name) -> [(scope, expression)]
        self.params: Dict[tuple, tuple] = {}                        # (scope, name) -> (function name, position)
        self.functions: Dict[str, list] = defaultdict(list)         # name -> [(scope, [returned expressions])]
        self.classes: Dict[str, int] = {}
        self.owner: Dict[int, int] = {}                             # scope of a method -> scope of its class
        self.imports: Dict[str, tuple] = {}                         # local name -> (module, name in it or None)
        self.calls: List[tuple] = []                                # (scope, callee, args, named, line, source text)

    def scope(self, parent: int) -> int:
        self.parent[len(self.parent)] = parent
        return len(self.parent) - 1


# ── Python ───────────────────────────────────────────────────

class _Python(ast.NodeVisitor):
    def __init__(self, module: Module, code: str):
        self.m, self.now, self.cls, self.returns = module, 0, None, None
        self.lines = code.splitlines()

    def expr(self, n: Optional[ast.AST]) -> Any:
        if isinstance(n, ast.Constant):
            return ("s", n.value) if isinstance(n.value, (str, int)) and not isinstance(n.value, bool) else None
        if isinstance(n, ast.Name):
            return "n", n.id
        if isinstance(n, ast.Attribute):
            return ".", self.expr(n.value), n.attr
        if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
            return "+", self.expr(n.left), self.expr(n.right)
        if isinstance(n, ast.JoinedStr):
            out: Any = ("s", "")
            for v in n.values:
                out = "+", out, self.expr(v.value if isinstance(v, ast.FormattedValue) else v)
            return out
        if isinstance(n, (ast.IfExp, ast.BoolOp)):
            return "|", [self.expr(x) for x in ([n.body, n.orelse] if isinstance(n, ast.IfExp) else n.values)]
        if isinstance(n, ast.Dict):
            return "{", {k.value: self.expr(v) for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant)}
        if isinstance(n, ast.Subscript):
            key = self.expr(n.slice)
            return ".", self.expr(n.value), key[1] if key and key[0] == "s" else None
        if isinstance(n, ast.Call):
            return "c", self.expr(n.func), [self.expr(a) for a in n.args], {k.arg: self.expr(k.value) for k in n.keywords if k.arg}
        if isinstance(n, (ast.NamedExpr, ast.Await, ast.Starred)):
            return self.expr(n.value)
        return None

    def visit_Import(self, n):
        for a in n.names:
            self.m.imports[a.asname or a.name.split(".")[0]] = (a.name if a.asname else a.name.split(".")[0], None)

    def visit_ImportFrom(self, n):
        for a in n.names:
            self.m.imports[a.asname or a.name] = ("." * n.level + (n.module or ""), a.name)

    def store(self, target, value) -> None:
        if isinstance(target, ast.Name):
            self.m.defs[self.now, target.id].append((self.now, value))
        elif isinstance(target, ast.Attribute) and isinstance(target.value, ast.Name) and target.value.id in ("self", "cls") and self.cls:
            self.m.defs[self.cls, target.attr].append((self.now, value))
        elif isinstance(target, (ast.Tuple, ast.List)):
            for i, t in enumerate(target.elts):
                self.store(t, None)

    def visit_Assign(self, n):
        for t in n.targets:
            if isinstance(t, ast.Tuple) and isinstance(n.value, ast.Tuple) and len(t.elts) == len(n.value.elts):
                for a, b in zip(t.elts, n.value.elts):
                    self.store(a, self.expr(b))
            else:
                self.store(t, self.expr(n.value))
        self.generic_visit(n)

    def visit_AnnAssign(self, n):
        if n.value:
            self.store(n.target, self.expr(n.value))
        self.generic_visit(n)

    def visit_AugAssign(self, n):
        self.store(n.target, None)
        self.generic_visit(n)

    def visit_For(self, n):
        items = n.iter.elts if isinstance(n.iter, (ast.Tuple, ast.List, ast.Set)) else None
        self.store(n.target, ("|", [self.expr(x) for x in items]) if items else None)
        self.generic_visit(n)

    def visit_ClassDef(self, n):
        before = self.now, self.cls
        self.now = self.cls = self.m.classes[n.name] = self.m.scope(self.now)
        self.generic_visit(n)
        self.now, self.cls = before

    def visit_FunctionDef(self, n):
        for d in n.decorator_list + n.args.defaults:
            self.visit(d)
        before = self.now, self.returns
        method = self.cls is not None and self.now == self.cls
        self.now, self.returns = self.m.scope(self.now), []
        if self.cls is not None:
            self.m.owner[self.now] = self.cls
        args = n.args.posonlyargs + n.args.args
        plain = any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in n.decorator_list)
        skip = 1 if method and not plain else 0
        name = next((k for k, v in self.m.classes.items() if v == self.cls), n.name) if method and n.name == "__init__" else n.name
        for i, a in enumerate(args[skip:] + n.args.kwonlyargs):
            self.m.params[self.now, a.arg] = (name, i if i < len(args) - skip else None)
        for a, d in list(zip(reversed(args), reversed(n.args.defaults))) + [(a, d) for a, d in zip(n.args.kwonlyargs, n.args.kw_defaults) if d]:
            self.m.defs[self.now, a.arg].append((before[0], self.expr(d)))
        for s in n.body:
            self.visit(s)
        self.m.functions[n.name].append((self.now, self.returns))
        self.now, self.returns = before

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Lambda(self, n):
        return

    def visit_Return(self, n):
        if self.returns is not None:
            self.returns.append(self.expr(n.value))
        self.generic_visit(n)

    def visit_Call(self, n):
        _, callee, args, named = self.expr(n)
        text = " ".join(self.lines[n.lineno - 1:(n.end_lineno or n.lineno)][:12])
        self.m.calls.append((self.now, callee, args, named, n.lineno, text))
        self.generic_visit(n)


# ── JavaScript and TypeScript ────────────────────────────────

_TS = Parser(Language(tree_sitter_typescript.language_typescript()))
_TSX = Parser(Language(tree_sitter_typescript.language_tsx()))
_FUNCTIONS = {"function_declaration", "function_expression", "arrow_function", "method_definition", "generator_function_declaration"}


class _Script:
    def __init__(self, module: Module, code: str):
        self.m, self.returns, self.cls = module, None, None
        parser = _TS if module.path.endswith((".ts", ".mts", ".cts")) else _TSX
        self.tree = parser.parse(code.encode("utf-8", "ignore"))
        self.walk(self.tree.root_node, 0)

    @staticmethod
    def text(n: Optional[Node]) -> str:
        return n.text.decode("utf-8", "ignore") if n else ""

    def expr(self, n: Optional[Node]) -> Any:
        if n is None:
            return None
        kind, text = n.type, self.text
        if kind == "string":
            return "s", re.sub(r"\\(.)", r"\1", text(n)[1:-1])
        if kind == "number":
            return ("s", int(text(n))) if text(n).isdigit() else None
        if kind == "template_string":
            out: Any = ("s", "")
            for c in n.children:
                if c.type in ("string_fragment", "template_substitution"):
                    out = "+", out, ("s", text(c)) if c.type == "string_fragment" else self.expr(c.named_children[0] if c.named_children else None)
            return out
        if kind in ("identifier", "this", "shorthand_property_identifier"):
            return "n", text(n)
        if kind == "member_expression":
            return ".", self.expr(n.child_by_field_name("object")), text(n.child_by_field_name("property"))
        if kind == "subscript_expression":
            key = self.expr(n.child_by_field_name("index"))
            return ".", self.expr(n.child_by_field_name("object")), key if key and key[0] != "s" else key and key[1]
        if kind == "binary_expression":
            op = text(n.child_by_field_name("operator"))
            pair = self.expr(n.child_by_field_name("left")), self.expr(n.child_by_field_name("right"))
            return ("+", *pair) if op == "+" else ("|", list(pair)) if op in ("||", "??") else None
        if kind == "ternary_expression":
            return "|", [self.expr(n.child_by_field_name(k)) for k in ("consequence", "alternative")]
        if kind in ("parenthesized_expression", "await_expression", "as_expression", "satisfies_expression", "non_null_expression"):
            return self.expr(n.named_children[0]) if n.named_children else None
        if kind == "object":
            pairs = {}
            for p in n.named_children:
                if p.type == "pair":
                    pairs[text(p.child_by_field_name("key")).strip("\"'")] = self.expr(p.child_by_field_name("value"))
                elif p.type == "shorthand_property_identifier":
                    pairs[text(p)] = ("n", text(p))
            return "{", pairs
        if kind in ("call_expression", "new_expression"):
            callee = n.child_by_field_name("function") or n.child_by_field_name("constructor")
            args = n.child_by_field_name("arguments")
            found = [self.expr(a) for a in args.named_children if a.type != "comment"] if args and args.type == "arguments" else []
            return "c", self.expr(callee), found, {}
        return None

    def bind(self, target: Node, value: Any, scope: int) -> None:
        if target.type == "identifier":
            self.m.defs[scope, self.text(target)].append((scope, value))
            if value and value[0] == "c" and value[1] == ("n", "require") and value[2] and value[2][0] and value[2][0][0] == "s":
                self.m.imports[self.text(target)] = (value[2][0][1], None)
                self.m.defs.pop((scope, self.text(target)))
        elif target.type == "object_pattern":
            for p in target.named_children:
                if p.type == "shorthand_property_identifier_pattern":
                    key = local = self.text(p)
                elif p.type == "pair_pattern":
                    key, local = self.text(p.child_by_field_name("key")), self.text(p.child_by_field_name("value"))
                else:
                    continue
                if value and value[0] == "c" and value[1] == ("n", "require") and value[2] and value[2][0] and value[2][0][0] == "s":
                    self.m.imports[local] = (value[2][0][1], key)
                else:
                    self.m.defs[scope, local].append((scope, (".", value, key)))
        elif target.type == "member_expression":
            owner, name = target.child_by_field_name("object"), self.text(target.child_by_field_name("property"))
            if owner.type == "this" and self.cls:
                self.m.defs[self.cls, name].append((scope, value))
            elif self.text(owner) in ("module.exports", "exports"):
                self.m.defs[0, name].append((scope, value))

    def function(self, n: Node, scope: int, name: str) -> None:
        inner = self.m.scope(scope)
        if self.cls:
            self.m.owner[inner] = self.cls
        params = n.child_by_field_name("parameters")
        nodes = [p for p in params.named_children if p.type != "comment"] if params else [n.child_by_field_name("parameter")] if n.child_by_field_name("parameter") else []
        for i, p in enumerate(nodes):
            target, default = p, None
            if p.type in ("required_parameter", "optional_parameter"):
                target, default = p.child_by_field_name("pattern"), p.child_by_field_name("value")
            elif p.type == "assignment_pattern":
                target, default = p.child_by_field_name("left"), p.child_by_field_name("right")
            if target is not None and target.type == "identifier" and name:
                self.m.params[inner, self.text(target)] = (name, i)
            if default is not None and target is not None:
                self.bind(target, self.expr(default), inner)
        before, self.returns = self.returns, []
        body = n.child_by_field_name("body")
        if body is not None and body.type != "statement_block":
            self.returns.append(self.expr(body))
        if body is not None:
            self.walk(body, inner)
        if name:
            self.m.functions[name].append((inner, self.returns))
        self.returns = before

    def walk(self, root: Node, scope: int) -> None:
        stack = [root]
        while stack:
            n = stack.pop()
            kind = n.type
            if kind in _FUNCTIONS and n is not root:
                name = self.text(n.child_by_field_name("name"))
                up = n.parent
                if not name and up is not None and up.type in ("variable_declarator", "pair", "assignment_expression", "public_field_definition"):
                    name = self.text(up.child_by_field_name("name") or up.child_by_field_name("key") or up.child_by_field_name("left")).split(".")[-1]
                if name == "constructor" and self.cls:
                    name = next(k for k, v in self.m.classes.items() if v == self.cls)
                self.function(n, scope, name)
                continue
            if kind in ("class_declaration", "class") and n.child_by_field_name("body") is not None:
                before, self.cls = self.cls, self.m.scope(scope)
                self.m.classes[self.text(n.child_by_field_name("name"))] = self.cls
                self.walk(n.child_by_field_name("body"), self.cls)
                self.cls = before
                continue
            if kind == "import_statement":
                self.imported(n)
                continue
            if kind == "variable_declarator" and n.child_by_field_name("value") is not None:
                self.bind(n.child_by_field_name("name"), self.expr(n.child_by_field_name("value")), scope)
            elif kind == "assignment_expression":
                target = n.child_by_field_name("left")
                home = scope
                if target.type == "identifier":
                    while home >= 0 and (home, self.text(target)) not in self.m.defs and (home, self.text(target)) not in self.m.params:
                        home = self.m.parent[home]
                self.bind(target, self.expr(n.child_by_field_name("right")), max(home, 0))
            elif kind == "augmented_assignment_expression":
                self.bind(n.child_by_field_name("left"), None, scope)
            elif kind == "public_field_definition" and self.cls:
                self.m.defs[self.cls, self.text(n.child_by_field_name("name"))].append((scope, self.expr(n.child_by_field_name("value"))))
            elif kind == "return_statement" and self.returns is not None:
                self.returns.append(self.expr(n.named_children[0]) if n.named_children else None)
            elif kind in ("call_expression", "new_expression"):
                found = self.expr(n)
                line = (n.child_by_field_name("function") or n.child_by_field_name("constructor")).end_point[0] + 1
                self.m.calls.append((scope, found[1], found[2], {"new": True} if kind == "new_expression" else {}, line, self.text(n)[:1500]))
            stack.extend(reversed(n.children))

    def imported(self, n: Node) -> None:
        source = self.text(n.child_by_field_name("source")).strip("\"'")
        for c in n.named_children:
            if c.type != "import_clause":
                continue
            for part in c.named_children:
                if part.type == "identifier":
                    self.m.imports[self.text(part)] = (source, None)
                elif part.type == "namespace_import":
                    self.m.imports[self.text(part.named_children[0])] = (source, None)
                elif part.type == "named_imports":
                    for s in part.named_children:
                        name = self.text(s.child_by_field_name("name"))
                        self.m.imports[self.text(s.child_by_field_name("alias")) or name] = (source, name)


# ── Values ───────────────────────────────────────────────────

class Ref(str):
    """The dotted name of something in a library, e.g. hashlib.md5."""


class Flow:
    def __init__(self, sources: Dict[str, str]):
        self.modules: Dict[str, Module] = {}
        self.stop = time.monotonic() + MAX_SECONDS
        self.complete = True
        for path, code in sources.items():
            m = Module(path)
            try:
                if path.endswith(".py"):
                    _Python(m, code).visit(ast.parse(code))
                else:
                    _Script(m, code)
            except (SyntaxError, ValueError, RecursionError):
                continue                       # the line rules still read it
            self.modules[path] = m
            if time.monotonic() > self.stop - MAX_SECONDS / 2:      # leave half the time for following names
                self.complete = False
                break
        self.callers = defaultdict(list)
        for m in self.modules.values():
            for call in m.calls:
                callee = call[1]
                name = callee[1] if callee and callee[0] == "n" else callee[2] if callee and callee[0] == "." else None
                if isinstance(name, str):
                    self.callers[name].append((m, call))
                    if name in m.imports and m.imports[name][1] not in (None, name):
                        self.callers[m.imports[name][1]].append((m, call))
        self.files = defaultdict(list)
        for path in self.modules:
            stem = re.sub(r"(/__init__|/index)?\.\w+$", "", path)
            self.files[stem.split("/")[-1]].append((stem, path))
        self.memo: Dict[tuple, frozenset] = {}

    def module(self, name: str, asking: Module) -> Optional[Module]:
        """The project file an import means, if there is exactly one."""
        name = re.sub(r"\.(js|ts|mjs|cjs|jsx|tsx)$", "", name) if "/" in name else name.lstrip(".").replace(".", "/")
        parts = [p for p in name.split("/") if p not in ("", ".", "..", "@", "~")]
        if not parts:
            return None
        found = [p for stem, p in self.files.get(parts[-1], []) if ("/" + stem).endswith("/" + "/".join(parts)) and p.endswith(".py") == asking.path.endswith(".py")]
        near = [p for p in found if os.path.dirname(p) == os.path.dirname(asking.path)]
        found = near if len(near) == 1 else found
        return self.modules[found[0]] if len(found) == 1 else None

    def values(self, m: Module, scope: int, e: Any, depth: int = 0) -> frozenset:
        """Every text or library name this can be. None among them: something we cannot tell."""
        if e is None or depth > MAX_DEPTH or time.monotonic() > self.stop:
            self.complete = self.complete and time.monotonic() <= self.stop
            return frozenset([None])
        kind, out, deeper = e[0], set(), depth + 1
        if kind == "s":
            return frozenset([e[1]])
        if kind == "n":
            return self.name(m, scope, e[1], deeper)
        if kind == "|":
            for x in e[1]:
                out |= self.values(m, scope, x, deeper)
        elif kind == "+":
            for a, b in itertools.islice(itertools.product(self.values(m, scope, e[1], deeper), self.values(m, scope, e[2], deeper)), 64):
                out.add(f"{a}{b}" if a is not None and b is not None and not isinstance(a, Ref) and not isinstance(b, Ref) else None)
        elif kind == ".":
            out = self.field(m, scope, e, deeper)
        elif kind == "c":
            out = self.result(m, scope, e, deeper)
        elif kind == "{":
            return frozenset([None])
        return frozenset(out) if out and len(out) <= MAX_VALUES else frozenset([None])

    def name(self, m: Module, scope: int, name: str, depth: int) -> frozenset:
        key = (m.path, scope, name)
        if key in self.memo:
            return self.memo[key]
        self.memo[key] = frozenset([None])                      # an answer for definitions that refer to themselves
        out, at, found = set(), scope, False
        while at >= 0 and not found:
            if (at, name) in m.params:
                found = True
                function, position = m.params[at, name]
                known = [(cm, c) for cm, c in self.callers.get(function, []) if self.same(m, cm, c, function)]
                for cm, (cscope, _callee, args, named, _line, _text) in known[:200]:
                    given = named.get(name) if name in named else args[position] if position is not None and position < len(args) else 0
                    out |= self.values(cm, cscope, given, depth) if given != 0 else set()
                if not known and (at, name) not in m.defs:
                    out.add(None)
            if (at, name) in m.defs:
                found = True
                for where, e in m.defs[at, name]:
                    out |= self.values(m, where, e, depth)
            at = m.parent[at]
        if not found:
            if name in m.imports:
                source, item = m.imports[name]
                other = self.module(source, m)
                if other is not None and other is not m and item:
                    out = self.name(other, 0, item, depth)
                elif other is None:
                    out = {Ref(f"{source.lstrip('.')}.{item}" if item else source)}
            elif name in ("crypto", "window", "globalThis", "CryptoJS", "forge", "self") and not m.path.endswith(".py"):
                out = {Ref(name)}
        value = frozenset(out) if out and len(out) <= MAX_VALUES else frozenset([None])
        if depth < MAX_DEPTH - 2:
            self.memo[key] = value
        else:
            del self.memo[key]
        return value

    def same(self, m: Module, cm: Module, call: tuple, function: str) -> bool:
        """Is this a call of the function defined in m, and not of another one with its name?"""
        callee = call[1]
        if cm is m:
            return True
        if callee[0] == "n":
            return callee[1] in cm.imports and self.module(cm.imports[callee[1]][0], cm) is m
        return sum(function in x.functions or function in x.classes for x in self.modules.values()) == 1

    def field(self, m: Module, scope: int, e: tuple, depth: int) -> set:
        _, owner, name = e
        if isinstance(name, tuple):
            name = next(iter(v)) if len(v := self.values(m, scope, name, depth)) == 1 else None
        if name is None:
            return {None}
        if owner and owner[0] == "n":
            if owner[1] in ("self", "cls", "this") and scope in m.owner or owner[1] in m.classes:
                cls = m.classes[owner[1]] if owner[1] in m.classes else m.owner[scope]
                return set().union(*[self.values(m, w, x, depth) for w, x in m.defs.get((cls, name), [])]) or {None}
            if owner[1] in m.imports:
                source, item = m.imports[owner[1]]
                other = self.module(source, m)
                if other is not None and other is not m:
                    if item is None:
                        return set(self.name(other, 0, name, depth))
                    if item in other.classes:
                        return set().union(*[self.values(other, w, x, depth) for w, x in other.defs.get((other.classes[item], name), [])]) or {None}
                    return self.of_object(other, 0, ("n", item), name, depth)
        out = self.of_object(m, scope, owner, name, depth)
        if out != {None}:
            return out
        return {Ref(f"{v}.{name}") if isinstance(v, Ref) else None for v in self.values(m, scope, owner, depth)}

    def of_object(self, m: Module, scope: int, owner: Any, name: str, depth: int) -> set:
        """A key of a dictionary or object written in the code."""
        for _ in range(4):
            if owner and owner[0] == "{":
                return set(self.values(m, scope, owner[1][name], depth)) if name in owner[1] else {None}
            if owner and owner[0] == "c" and owner[1] and owner[1][0] == "." and owner[1][2] == "freeze" and owner[2]:
                owner = owner[2][0]
                continue
            if not owner or owner[0] != "n":
                break
            at = scope
            while at >= 0 and (at, owner[1]) not in m.defs:
                at = m.parent[at]
            if at < 0 or len(m.defs[at, owner[1]]) != 1:
                break
            scope, owner = m.defs[at, owner[1]][0]
        return {None}

    def result(self, m: Module, scope: int, e: tuple, depth: int) -> set:
        """What a call returns: a text method, getattr, or a function of the project."""
        _, callee, args, _named = e
        if callee is None:
            return {None}
        if callee == ("n", "getattr") and len(args) >= 2:
            return {Ref(f"{a}.{b}") if isinstance(a, Ref) and isinstance(b, str) else None
                    for a in self.values(m, scope, args[0], depth) for b in self.values(m, scope, args[1], depth)}
        if callee[0] == "n" and callee[1] in ("str", "String") and args:
            return set(self.values(m, scope, args[0], depth))
        if callee[0] == "." and isinstance(callee[2], str):
            change = {"lower": str.lower, "upper": str.upper, "strip": str.strip, "toLowerCase": str.lower, "toUpperCase": str.upper, "trim": str.strip,
                      "toString": str}.get(callee[2])
            owners = self.values(m, scope, callee[1], depth)
            if change and not args:
                return {change(v) if type(v) is str else None for v in owners}
            texts = [self.values(m, scope, a, depth) for a in args]
            if callee[2] in ("replace", "replaceAll", "concat") and all(len(t) == 1 and type(next(iter(t))) is str for t in texts):
                given = [next(iter(t)) for t in texts]
                if callee[2] == "concat":
                    return {v + "".join(given) if type(v) is str else None for v in owners}
                return {v.replace(*given[:2]) if type(v) is str and len(given) == 2 else None for v in owners}
        name = callee[1] if callee[0] == "n" else callee[2] if callee[0] == "." else None
        if not isinstance(name, str):
            return {None}
        homes = [m] + ([x] if callee[0] == "n" and name in m.imports and (x := self.module(m.imports[name][0], m)) else [])
        for home in homes:
            item = name if home is m else m.imports[name][1] or name
            if len(home.functions.get(item, [])) == 1:
                inner, returned = home.functions[item][0]
                return set().union(*[self.values(home, inner, r, depth) for r in returned]) or {None}
        return {None}

    # ── The crypto calls ─────────────────────────────────────

    def analyse(self) -> dict:
        values: Dict[str, Dict[int, List[str]]] = defaultdict(lambda: defaultdict(list))
        unresolved = []
        for path, m in sorted(self.modules.items()):
            for scope, callee, args, named, line, text in m.calls:
                for target in self.values(m, scope, callee):
                    if not isinstance(target, Ref) or not LIBRARIES.match(target) or len(target) > 120:
                        continue
                    short = _short(target)
                    position = CHOOSERS.get(short)
                    given = [self._shown(m, scope, a, i == position) for i, a in enumerate(args[:4])]
                    if position is not None:
                        chosen = given[position] if position < len(given) else self._shown(m, scope, named.get("name"), True)
                        if chosen == ["_"]:
                            unresolved.append({"file": path, "line": line, "call": short})
                    keys = [f"{k}={v}" for k, x in named.items() if k != "new" for v in self._shown(m, scope, x)[:3] if v != "_"]
                    new = "new " if "new" in named else ""
                    for combination in itertools.islice(itertools.product(*given), MAX_VALUES):
                        written = f"{new}{short}({', '.join([*combination, *keys])})"
                        fresh = any(w not in re.findall(r"[\w.-]+", text) for w in re.findall(r"[\w-]+", written) if w != "_") or short.split(".")[0] not in text
                        if fresh and len(written) < 400 and written not in values[path][line]:
                            values[path][line].append(written)
        return {"values": {f: {n: v for n, v in lines.items() if v} for f, lines in values.items()}, "unresolved": unresolved, "complete": self.complete}

    def _shown(self, m: Module, scope: int, e: Any, choice: bool = False) -> List[str]:
        """The value as it may be written in a report. `choice`: this argument is the algorithm, so an unusual name counts too."""
        out = []
        for v in sorted(self.values(m, scope, e), key=str):
            safe = isinstance(v, (str, int)) and (not isinstance(v, Ref) or LIBRARIES.match(v)) and re.fullmatch(r"[\w./+\- ]{1,60}", str(v))
            safe = safe and (choice or type(v) is not str or _is_algorithm(v))
            out.append("_" if not safe else _short(v) if isinstance(v, Ref) else f'"{v}"' if isinstance(v, str) else str(v))
        known = [v for v in out if v != "_"]
        return known or ["_"]


def _short(name: str) -> str:
    """The way the rules expect a library name: Crypto.PublicKey.RSA.generate -> RSA.generate"""
    name = re.sub(r"^(?:node:crypto|webcrypto|(?:window|globalThis|self)\.crypto|crypto\.webcrypto)\b", "crypto", name)
    name = re.sub(r"^crypto-js\b", "CryptoJS", name)
    name = re.sub(r"^node-forge\b", "forge", name)
    if name == "node-rsa":
        return "NodeRSA"
    if re.match(r"(?:Crypto|Cryptodome|cryptography)\.", name):
        parts = name.split(".")
        return ".".join(parts[-2:])
    return name


def analyse(sources: Dict[str, str]) -> dict:
    return Flow(sources).analyse()
