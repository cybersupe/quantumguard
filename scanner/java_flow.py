"""Which algorithm does Java code ask for when the name is not written in the call itself?

    static final String ALG = "RSA";             Cipher.getInstance(ALG)
    String name = "R" + "SA";                    crypto.open(name)  ->  Cipher.getInstance(param)

The files of a project are parsed and their methods are run on known values only: strings, numbers,
objects and their fields. An unknown value stays unknown, and is reported as such rather than guessed.
It never compiles or runs the scanned code. Work is limited, and reaching a limit is reported.
"""

import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

import tree_sitter_java
from tree_sitter import Language, Node, Parser

SINKS = {"Cipher", "KeyPairGenerator", "KeyFactory", "Signature", "KeyAgreement", "MessageDigest", "Mac", "KeyGenerator",
         "SecretKeyFactory", "SSLContext", "AlgorithmParameters", "AlgorithmParameterGenerator"}
MAX_SECONDS, MAX_STEPS, MAX_DEPTH, MAX_CHOICES = 8.0, 60_000, 7, 12
_parser = Parser(Language(tree_sitter_java.language()))


@dataclass(frozen=True)
class Const:
    """A known value and where it was written."""
    value: Any
    file: str = ""
    line: int = 0


@dataclass(eq=False)
class Obj:
    """An object whose class is part of the scanned project, or a builder, array or map."""
    kind: str
    fields: Dict[Any, Any] = field(default_factory=dict)


UNKNOWN = frozenset([None])              # a set of possible values; None means "something we cannot tell"
Values = frozenset


@dataclass
class Method:
    name: str
    node: Node
    cls: str
    file: str
    params: List[str]
    static: bool


@dataclass
class Class:
    name: str
    file: str
    parent: Optional[str]
    fields: List[tuple] = field(default_factory=list)       # name, initialiser node, static
    methods: Dict[str, List[Method]] = field(default_factory=lambda: defaultdict(list))
    constants: List[tuple] = field(default_factory=list)     # enum constant name, argument nodes


class _Return(Exception):
    pass


class _Limit(Exception):
    pass


def _text(node: Optional[Node]) -> str:
    return node.text.decode("utf-8", "ignore") if node else ""


def _string(node: Node) -> str:
    body = _text(node)
    body = re.sub(r'^"""[ \t]*\n?|"""$', "", body) if body.startswith('"""') else body[1:-1]
    return re.sub(r"\\(u+[0-9a-fA-F]{4}|.)", lambda m: chr(int(m[1][-4:], 16)) if m[1][0] == "u" and len(m[1]) > 4
                  else {"n": "\n", "t": "\t", "r": "\r"}.get(m[1], m[1]), body)


class Project:
    def __init__(self, sources: Dict[str, str], settings: Optional[Dict[str, str]] = None):
        self.deadline = time.monotonic() + MAX_SECONDS
        self.parsed_all = True
        self.classes: Dict[str, Class] = {}
        self.by_name: Dict[str, List[Method]] = defaultdict(list)
        self.settings = settings or {}
        self.sinks: Dict[tuple, dict] = {}
        self.seen: set = set()             # places of text constants that were followed
        self.escaped: set = set()          # of these, the ones handed to code we do not know
        self.dead: set = set()             # texts in branches that a known condition rules out
        self.static: Dict[tuple, Values] = {}
        self.trees = []
        for path, code in sources.items():
            if time.monotonic() > self.deadline - MAX_SECONDS / 2:      # leave half the time for following names
                self.parsed_all = False
                break
            tree = _parser.parse(code.encode("utf-8", "ignore"))
            self.trees.append(tree)
            self._collect(tree.root_node, path)

    # ── What the project defines ─────────────────────────────

    def _collect(self, root: Node, path: str) -> None:
        stack = [root]
        while stack:
            node = stack.pop()
            if node.type in ("class_declaration", "enum_declaration", "record_declaration", "interface_declaration"):
                self._class(node, path)
            stack.extend(node.children)

    def _class(self, node: Node, path: str) -> None:
        name = _text(node.child_by_field_name("name"))
        parent = node.child_by_field_name("superclass")
        cls = Class(name, path, re.sub(r"^extends\s+|<.*", "", _text(parent)) or None)
        members = []
        for child in (node.child_by_field_name("body") or node).children:
            members += child.children if child.type == "enum_body_declarations" else [child]
        for m in members:
            words = _text(next((c for c in m.children if c.type == "modifiers"), None)).split()
            static = "static" in words or node.type == "interface_declaration"
            if m.type in ("field_declaration", "constant_declaration"):
                for d in m.children_by_field_name("declarator"):
                    cls.fields.append((_text(d.child_by_field_name("name")), d.child_by_field_name("value"), static))
            elif m.type in ("method_declaration", "constructor_declaration"):
                params = [_text(p.child_by_field_name("name")) for p in m.child_by_field_name("parameters").named_children if p.type == "formal_parameter"]
                method = Method("<init>" if m.type == "constructor_declaration" else _text(m.child_by_field_name("name")), m, name, path, params, static)
                cls.methods[method.name].append(method)
                self.by_name[method.name].append(method)
            elif m.type == "static_initializer":
                cls.methods["<static>"].append(Method("<static>", m, name, path, [], True))
            elif m.type == "enum_constant":
                args = m.child_by_field_name("arguments")
                cls.constants.append((_text(m.child_by_field_name("name")), args.named_children if args else []))
        self.classes[name] = cls         # with two classes of one name the last wins, and values may be missed

    def method(self, cls: Optional[str], name: str, count: int) -> Optional[Method]:
        seen = set()
        while cls in self.classes and cls not in seen:
            seen.add(cls)
            for m in self.classes[cls].methods.get(name, []):
                if len(m.params) == count:
                    return m
            cls = self.classes[cls].parent
        return None

    # ── Running it ───────────────────────────────────────────

    def analyse(self) -> dict:
        """values:     {file: {line: [java call with the name filled in]}}
        unresolved: calls whose algorithm we could not tell
        chosen:     {file: {line}} where those names are written
        unused:     {file: {line}} where a name is written that never reaches a crypto call or unknown code
        complete:   False if a limit was reached before every indirect call was looked at"""
        first, rest = self._roots()
        complete = self._run(first, self.deadline) and self.parsed_all
        whole = complete and self._run(rest, self.deadline)
        values: Dict[str, Dict[int, List[str]]] = defaultdict(lambda: defaultdict(list))
        unresolved, unused, chosen = [], defaultdict(set), defaultdict(set)
        for (path, line, api), hit in sorted(self.sinks.items()):
            for const in sorted(hit["known"], key=lambda c: (str(c.value), c.file, c.line)):
                call = f'{api}.getInstance("{const.value}")'
                if not re.fullmatch(r"[\w/.+\- ]{1,60}", str(const.value)):
                    continue
                if call not in values[path][line]:
                    values[path][line].append(call)
                if const.file:
                    chosen[const.file].add(const.line)
            if not hit["known"]:
                unresolved.append({"file": path, "line": line, "call": f"{api}.getInstance"})
        if whole and not unresolved:            # any doubt, and every written name keeps counting
            for path, line in (self.seen | self.dead) - self.escaped:
                unused[path].add(line)
        for path, line in self.escaped:          # used elsewhere too, so the place itself keeps counting
            chosen[path].discard(line)
        return {"values": {f: dict(v) for f, v in values.items()}, "unresolved": unresolved, "unused": dict(unused),
                "chosen": dict(chosen), "complete": complete}

    def _run(self, roots: List[Method], deadline: float) -> bool:
        done = True
        for root in roots:
            try:
                Run(self, deadline).start(root)
            except (_Limit, RecursionError):
                done = False
            if time.monotonic() > deadline:
                return False
        return done

    def _roots(self) -> tuple:
        """Methods with an indirect call and whatever calls them by name, up to MAX_DEPTH steps away. Then the others."""
        calls: Dict[str, List[Method]] = defaultdict(list)
        wanted, every = [], []
        for cls in self.classes.values():
            for group in cls.methods.values():
                for m in group:
                    every.append(m)
                    stack, sink = [m.node], False
                    while stack:
                        n = stack.pop()
                        if n.type == "method_invocation":
                            calls[_text(n.child_by_field_name("name"))].append(m)
                            sink = sink or _is_sink(n)
                        elif n.type == "object_creation_expression":
                            calls["new " + _bare(n.child_by_field_name("type"))].append(m)
                        elif n.type == "explicit_constructor_invocation":
                            calls["new " + m.cls].append(m)
                        stack.extend(n.children)
                    if sink:
                        wanted.append(m)
        done, frontier = {id(m.node): m for m in wanted}, wanted
        for _ in range(MAX_DEPTH):
            step = []
            for m in frontier:
                for caller in calls["new " + m.cls if m.name == "<init>" else m.name]:
                    if id(caller.node) not in done:
                        done[id(caller.node)] = caller
                        step.append(caller)
            frontier = step
        return list(done.values()), [m for m in every if id(m.node) not in done]


def _bare(node: Optional[Node]) -> str:
    return re.sub(r"<.*", "", _text(node)).split(".")[-1].strip()


def _is_sink(node: Node) -> bool:
    """X.getInstance(name) of the Java crypto interface, where the name is not simply written out."""
    if _text(node.child_by_field_name("name")) != "getInstance" or _bare(node.child_by_field_name("object")) not in SINKS:
        return False
    args = node.child_by_field_name("arguments").named_children
    return bool(args) and args[0].type != "string_literal"


class Run:
    """One entry method, run with unknown arguments."""

    def __init__(self, project: Project, deadline: float):
        self.p, self.deadline, self.steps, self.depth = project, deadline, 0, 0
        self.static: Dict[tuple, Values] = {}
        self.ready: set = set()
        self.active: List[int] = []

    def start(self, m: Method) -> None:
        this = None if m.static else self.create(m.cls, None)
        self.escape(self.invoke(m, this, [UNKNOWN] * len(m.params)), Values([this]) if this else Values())

    def tick(self) -> None:
        self.steps += 1
        if self.steps > MAX_STEPS or (self.steps % 500 == 0 and time.monotonic() > self.deadline):
            raise _Limit

    # objects and static fields

    def load(self, cls: str) -> None:
        """Static fields, in the order they are written, then static blocks."""
        if cls in self.ready or cls not in self.p.classes:
            return
        self.ready.add(cls)
        c = self.p.classes[cls]
        env = Env(self, c.file, cls, None)
        for name, args in c.constants:
            obj = self.create(cls, [env.eval(a) for a in args], enum=name)
            self.static[cls, name] = Values([obj])
        for name, value, static in c.fields:
            if static:
                self.static[cls, name] = env.eval(value) if value else Values([Const(None)])
        for m in c.methods.get("<static>", []):
            self.invoke(m, None, [])

    def create(self, cls: str, args: Optional[List[Values]], enum: Optional[str] = None) -> Obj:
        """args=None: some object of this class, made by whichever constructor."""
        obj = Obj(cls)
        if enum:
            obj.fields["<enum>"] = Values([Const(enum, self.p.classes[cls].file, 0)])
        chain, name = [], cls
        while name in self.p.classes and name not in chain:
            chain.append(name)
            name = self.p.classes[name].parent
        for name in reversed(chain):
            c = self.p.classes[name]
            if not enum:
                self.load(name)
            env = Env(self, c.file, name, obj)
            for f, value, static in c.fields:
                if not static:
                    obj.fields[f] = env.eval(value) if value else UNKNOWN if args is None else Values([Const(None)])
            makers = c.methods.get("<init>", [])
            if args is None:
                results = []
                for m in makers:
                    before = dict(obj.fields)
                    self.invoke(m, obj, [UNKNOWN] * len(m.params))
                    results.append(obj.fields)
                    obj.fields = before
                if results:
                    obj.fields = _join_all(results)
            elif name == cls:
                for m in makers:
                    if len(m.params) == len(args):
                        self.invoke(m, obj, args)
                        break
        return obj

    def invoke(self, m: Method, this: Optional[Obj], args: List[Values]) -> Values:
        body = m.node.child_by_field_name("body") or next((c for c in m.node.children if c.type == "block"), None)
        if body is None or self.depth >= MAX_DEPTH or self.active.count(m.node.id) > 1:
            self.escape(*args)
            return UNKNOWN
        self.load(m.cls)
        env = Env(self, m.file, m.cls, this)
        env.vars.update(zip(m.params, args))
        self.depth += 1
        self.active.append(m.node.id)
        try:
            env.block(body)
        except _Return:
            pass
        finally:
            self.depth -= 1
            self.active.pop()
        return _limit(env.returned) if env.returned else UNKNOWN

    def escape(self, *groups: Values) -> None:
        """These values went to code outside the project, or to nobody we know."""
        queue, seen = [v for g in groups for v in g], set()
        while queue:
            v = queue.pop()
            if isinstance(v, Const) and v.file:
                self.p.escaped.add((v.file, v.line))
            elif isinstance(v, Obj) and id(v) not in seen:
                seen.add(id(v))
                queue += [x for vs in v.fields.values() for x in vs]


def _limit(values: Iterable) -> Values:
    values = Values(values)
    return values if len(values) <= MAX_CHOICES else UNKNOWN


def _join_all(states: List[dict]) -> dict:
    if len(states) == 1:
        return dict(states[0])            # joining keeps every possible value, so nothing is lost here
    out = {}
    for key in {k for s in states for k in s}:
        merged: set = set()
        for s in states:
            merged |= s.get(key, UNKNOWN if not isinstance(key, tuple) else Values())
        out[key] = _limit(merged)
    return out


class Env:
    def __init__(self, run: Run, file: str, cls: str, this: Optional[Obj]):
        self.run, self.file, self.cls, self.this = run, file, cls, this
        self.vars: Dict[str, Values] = {}
        self.returned: set = set()

    # ── Statements ───────────────────────────────────────────

    def block(self, node: Node) -> None:
        for child in node.named_children:
            self.statement(child)

    def _objects(self) -> List[Obj]:
        """Objects this code can change: whatever variables, fields and static fields lead to."""
        found, queue = {}, [self.this] if self.this else []
        queue += [v for vs in [*self.vars.values(), *self.run.static.values()] for v in vs if isinstance(v, Obj)]
        while queue and len(found) < 200:
            o = queue.pop()
            if id(o) not in found:
                found[id(o)] = o
                queue += [v for vs in o.fields.values() for v in vs if isinstance(v, Obj)]
        return list(found.values())

    def branches(self, *bodies) -> None:
        """Run alternatives from the same start and combine what they leave behind."""
        objects = self._objects()
        start = dict(self.vars), dict(self.run.static), [dict(o.fields) for o in objects]
        ends = []
        for body in bodies:
            self.vars, self.run.static = dict(start[0]), dict(start[1])
            for o, f in zip(objects, start[2]):
                o.fields = dict(f)
            try:
                body()
            except _Return:
                continue
            ends.append((self.vars, self.run.static, [o.fields for o in objects]))
        if not ends:
            raise _Return
        self.vars, self.run.static = _join_all([e[0] for e in ends]), _join_all([e[1] for e in ends])
        for i, o in enumerate(objects):
            o.fields = _join_all([e[2][i] for e in ends])

    def statement(self, n: Node) -> None:
        self.run.tick()
        kind = n.type
        if kind == "block":
            self.block(n)
        elif kind == "local_variable_declaration":
            for d in n.children_by_field_name("declarator"):
                value = d.child_by_field_name("value")
                self.vars[_text(d.child_by_field_name("name"))] = self.eval(value) if value else Values([Const(None)])
        elif kind == "expression_statement":
            self.eval(n.named_children[0])
        elif kind == "return_statement":
            self.returned |= self.eval(n.named_children[0]) if n.named_children else set()
            raise _Return
        elif kind == "throw_statement":
            for c in n.named_children:
                self.eval(c)
            raise _Return
        elif kind == "if_statement":
            test = _truth(self.eval(n.child_by_field_name("condition")))
            yes, no = n.child_by_field_name("consequence"), n.child_by_field_name("alternative")
            run_yes, run_no = (lambda: self.statement(yes)), (lambda: self.statement(no) if no else None)
            if test is True:
                self.rule_out(no)
                run_yes()
            elif test is False:
                self.rule_out(yes)
                run_no()
            else:
                self.branches(run_yes, run_no)
        elif kind in ("while_statement", "for_statement", "enhanced_for_statement", "do_statement"):
            self.loop(n)
        elif kind in ("try_statement", "try_with_resources_statement"):
            resources = n.child_by_field_name("resources")
            for r in resources.named_children if resources else []:
                if r.child_by_field_name("value"):
                    self.vars[_text(r.child_by_field_name("name"))] = self.eval(r.child_by_field_name("value"))
            handlers = [c for c in n.named_children if c.type == "catch_clause"]
            body = n.child_by_field_name("body")
            # The normal course decides the values. Handlers are read for their own calls.
            saved = dict(self.vars)
            left = None
            try:
                self.statement(body)
            except _Return as e:
                left = e
            after = self.vars
            for h in handlers:
                self.vars = dict(saved)
                try:
                    self.statement(h.child_by_field_name("body"))
                except _Return:
                    pass
            self.vars = after
            for c in n.named_children:
                if c.type == "finally_clause":
                    self.block(c)
            if left:
                raise left
        elif kind in ("switch_expression", "switch_statement"):
            self.switch(n)
        elif kind in ("labeled_statement", "synchronized_statement", "finally_clause"):
            for c in n.named_children:
                self.statement(c) if c.type.endswith(("statement", "block")) else None
        elif kind in ("explicit_constructor_invocation",):
            args = [self.eval(a) for a in n.child_by_field_name("arguments").named_children]
            target = self.cls if _text(n.child_by_field_name("constructor")) == "this" else getattr(self.run.p.classes.get(self.cls), "parent", None)
            m = self.run.p.method(target, "<init>", len(args))
            if m and m.cls == target:
                self.run.invoke(m, self.this, args)
        elif kind.endswith("_expression") or kind in ("method_invocation",):
            self.eval(n)

    def rule_out(self, node: Optional[Node]) -> None:
        stack = [node] if node else []
        while stack:
            n = stack.pop()
            if n.type == "string_literal":
                self.run.p.dead.add((self.file, n.start_point[0] + 1))
            stack.extend(n.children)

    def loop(self, n: Node) -> None:
        """The body, once, starting from known values. What it changes may or may not have happened."""
        if n.type == "enhanced_for_statement":
            items = self.eval(n.child_by_field_name("value"))
            each: set = set()
            for v in items:
                each |= set().union(*[f for k, f in v.fields.items() if isinstance(k, int)]) if isinstance(v, Obj) and any(isinstance(k, int) for k in v.fields) else {None}
            self.vars[_text(n.child_by_field_name("name"))] = _limit(each) if each else UNKNOWN
        for start in n.children_by_field_name("init"):
            self.statement(start) if start.type.endswith("declaration") else self.eval(start)
        body, test = n.child_by_field_name("body"), n.child_by_field_name("condition")

        def once():
            if test:
                self.eval(test)
            self.statement(body)
            for u in n.children_by_field_name("update"):
                self.eval(u)
        if n.type == "do_statement":
            once()
        elif test and _truth(self.eval(test)) is False:
            return
        else:
            self.branches(once, lambda: None) if n.type != "for_statement" or not test or _truth(self.eval(test)) is not True else once()
        # counters are not followed through the turns of a loop
        for name, values in list(self.vars.items()):
            if any(isinstance(v, Const) and isinstance(v.value, int) and not isinstance(v.value, bool) for v in values) and re.search(rf"\b{re.escape(name)}\s*(\+\+|--|[-+*/]?=[^=])|(\+\+|--)\s*{re.escape(name)}\b", _text(n)):
                self.vars[name] = UNKNOWN

    def switch(self, n: Node) -> Values:
        chosen = _only(self.eval(n.child_by_field_name("condition")))
        groups, results = [], set()
        for g in n.child_by_field_name("body").named_children:
            labels = [c for c in g.children if c.type == "switch_label"]
            tests = [t for lab in labels for t in lab.named_children]
            groups.append((g, tests, any(_text(lab).strip().startswith("default") for lab in labels)))

        def matches(t: Node) -> bool:
            if isinstance(chosen, Obj) and "<enum>" in chosen.fields:
                return _only(chosen.fields["<enum>"]).value == _text(t).split(".")[-1]
            return isinstance(chosen, Const) and any(isinstance(v, Const) and v.value == chosen.value for v in self.eval(t))
        known = chosen is not None
        first = next((i for i, (_, tests, _d) in enumerate(groups) if known and any(matches(t) for t in tests)), None)
        if known and first is None:
            first = next((i for i, g in enumerate(groups) if g[2]), None)

        def run(i: int) -> None:
            for g, _t, _d in groups[i:]:
                arrow = g.type == "switch_rule"
                for c in g.named_children:
                    if c.type == "switch_label":
                        continue
                    if c.type == "break_statement":
                        return
                    if c.type == "yield_statement":
                        results.update(self.eval(c.named_children[0]))
                        return
                    if arrow and c.type == "expression_statement":
                        results.update(self.eval(c.named_children[0]))
                    elif c.type == "block" and any(x.type in ("break_statement", "yield_statement") for x in c.named_children):
                        for x in c.named_children:
                            if x.type == "yield_statement":
                                results.update(self.eval(x.named_children[0]))
                            if x.type in ("break_statement", "yield_statement"):
                                return
                            self.statement(x)
                    else:
                        self.statement(c)
                if arrow:
                    return
        if known:
            if first is not None:
                run(first)
        elif groups:
            paths = [(lambda i=i: run(i)) for i in range(len(groups))]
            if not any(g[2] for g in groups):
                paths.append(lambda: None)
            self.branches(*paths[:MAX_CHOICES])
        return _limit(results) if results else UNKNOWN

    # ── Expressions ──────────────────────────────────────────

    def const(self, value: Any, n: Node) -> Values:
        return Values([Const(value, self.file, n.start_point[0] + 1)])

    def eval(self, n: Optional[Node]) -> Values:
        if n is None:
            return UNKNOWN
        self.run.tick()
        handler = getattr(self, "x_" + n.type, None)
        if handler:
            return handler(n)
        for c in n.named_children:                  # unknown kind of expression: still look inside for calls
            if c.type.endswith(("expression", "invocation", "literal", "identifier")):
                self.run.escape(self.eval(c))
        return UNKNOWN

    def x_string_literal(self, n):
        self.run.p.seen.add((self.file, n.start_point[0] + 1))
        return self.const(_string(n), n)

    def x_character_literal(self, n): return self.const(_string(n), n)
    def x_true(self, n): return self.const(True, n)
    def x_false(self, n): return self.const(False, n)
    def x_null_literal(self, n): return self.const(None, n)
    def x_this(self, n): return Values([self.this]) if self.this else UNKNOWN
    def x_parenthesized_expression(self, n): return self.eval(n.named_children[0])
    def x_cast_expression(self, n): return self.eval(n.child_by_field_name("value"))
    def x_switch_expression(self, n): return self.switch(n)

    def x_decimal_integer_literal(self, n):
        return self.const(int(_text(n).rstrip("lL").replace("_", "")), n)

    def x_lambda_expression(self, n):
        saved, returned = dict(self.vars), set(self.returned)
        params = n.child_by_field_name("parameters")
        for name in re.findall(r"\b(\w+)\s*(?=[,)]|$)", _text(params)):
            self.vars[name] = UNKNOWN
        body = n.child_by_field_name("body")
        try:
            self.statement(body) if body.type == "block" else self.run.escape(self.eval(body))
        except _Return:
            pass
        self.run.escape(Values(self.returned))
        self.vars, self.returned = saved, returned
        return UNKNOWN

    def x_identifier(self, n):
        name = _text(n)
        if name in self.vars:
            return self.vars[name]
        if self.this and name in self.this.fields:
            return self.this.fields[name]
        return self.static_field(self.cls, name)

    def static_field(self, cls: Optional[str], name: str) -> Values:
        seen = set()
        start = cls
        while cls in self.run.p.classes and cls not in seen:
            seen.add(cls)
            self.run.load(cls)
            if (cls, name) in self.run.static:
                return self.run.static[cls, name]
            cls = self.run.p.classes[cls].parent
        # an outer class, or a static import
        owners = [c for c in self.run.p.classes.values() if c.name != start and any(f == name and s for f, _v, s in c.fields)]
        same = [c for c in owners if c.file == self.file] or (owners if len(owners) == 1 else [])
        if len(same) == 1 and start == self.cls:
            self.run.load(same[0].name)
            return self.run.static.get((same[0].name, name), UNKNOWN)
        return UNKNOWN

    def x_field_access(self, n):
        name, target = _text(n.child_by_field_name("field")), n.child_by_field_name("object")
        if target.type in ("identifier", "field_access", "scoped_identifier") and _text(target).split(".")[0] not in self.vars:
            cls = _text(target).split(".")[-1]
            if cls in self.run.p.classes and not (self.this and cls in self.this.fields):
                return self.static_field(cls, name)
        out: set = set()
        for v in self.eval(target):
            if isinstance(v, Obj):
                out |= Values([Const(len([k for k in v.fields if isinstance(k, int)]))]) if name == "length" and v.kind == "[]" else v.fields.get(name) or self.static_field(v.kind, name)
            else:
                out.add(None)
        return _limit(out)

    def x_array_access(self, n):
        index, out = _only(self.eval(n.child_by_field_name("index"))), set()
        for v in self.eval(n.child_by_field_name("array")):
            if not isinstance(v, Obj):
                out.add(None)
            elif isinstance(index, Const):
                out |= v.fields.get(index.value, UNKNOWN)
            else:
                out |= set().union(*v.fields.values()) if v.fields else {None}
        return _limit(out)

    def x_array_initializer(self, n):
        return Values([Obj("[]", {i: self.eval(c) for i, c in enumerate(n.named_children)})])

    def x_array_creation_expression(self, n):
        value = n.child_by_field_name("value")
        for d in n.children_by_field_name("dimensions"):
            for c in d.named_children:
                self.eval(c)
        return self.eval(value) if value else Values([Obj("[]")])

    def x_ternary_expression(self, n):
        test = _truth(self.eval(n.child_by_field_name("condition")))
        yes = self.eval(n.child_by_field_name("consequence")) if test is not False else Values()
        no = self.eval(n.child_by_field_name("alternative")) if test is not True else Values()
        return _limit(yes | no)

    def x_unary_expression(self, n):
        v = _only(self.eval(n.child_by_field_name("operand")))
        op = _text(n.child_by_field_name("operator"))
        if isinstance(v, Const) and op == "!" and isinstance(v.value, bool):
            return self.const(not v.value, n)
        if isinstance(v, Const) and op == "-" and isinstance(v.value, int):
            return self.const(-v.value, n)
        return UNKNOWN

    def x_update_expression(self, n):
        target = n.named_children[0]
        v = _only(self.eval(target))
        step = 1 if "++" in _text(n) else -1
        self.assign(target, self.const(v.value + step, n) if isinstance(v, Const) and type(v.value) is int else UNKNOWN)
        return UNKNOWN

    def x_binary_expression(self, n):
        op = _text(n.child_by_field_name("operator"))
        left = self.eval(n.child_by_field_name("left"))
        if op in ("&&", "||") and _truth(left) is (op == "||"):
            return self.const(op == "||", n)
        return self.binary(op, left, self.eval(n.child_by_field_name("right")), n)

    def binary(self, op: str, left: Values, right: Values, n: Node) -> Values:
        out: set = set()
        for a in left:
            for b in right:
                result = _combine(op, a, b, self.file, n.start_point[0] + 1)
                out.add(result)
                if result is None:          # the text went into something we cannot follow
                    self.run.escape(Values([a, b]))
        return _limit(out)

    def x_assignment_expression(self, n):
        target, op = n.child_by_field_name("left"), _text(n.child_by_field_name("operator"))
        value = self.eval(n.child_by_field_name("right"))
        if op != "=":
            value = self.binary(op[:-1], self.eval(target), value, n)
        self.assign(target, value)
        return value

    def assign(self, target: Node, value: Values) -> None:
        if target.type == "identifier":
            name = _text(target)
            if name in self.vars:
                self.vars[name] = value
            elif self.this and name in self.this.fields:
                self.this.fields[name] = value
            else:
                cls, seen = self.cls, set()
                while cls in self.run.p.classes and cls not in seen:
                    seen.add(cls)
                    if any(f == name for f, _v, _s in self.run.p.classes[cls].fields):
                        self.run.load(cls)
                        self.run.static[cls, name] = value
                        return
                    cls = self.run.p.classes[cls].parent
                self.vars[name] = value
        elif target.type == "field_access":
            name, owner = _text(target.child_by_field_name("field")), target.child_by_field_name("object")
            if _text(owner) in self.run.p.classes and _text(owner) not in self.vars:
                self.run.load(_text(owner))
                self.run.static[_text(owner), name] = value
                return
            owners = self.eval(owner)
            for o in owners:
                if isinstance(o, Obj):
                    o.fields[name] = value if len(owners) == 1 else _limit(o.fields.get(name, UNKNOWN) | value)
        elif target.type == "array_access":
            index = _only(self.eval(target.child_by_field_name("index")))
            for o in self.eval(target.child_by_field_name("array")):
                if isinstance(o, Obj):
                    if isinstance(index, Const):
                        o.fields[index.value] = value
                    else:
                        o.fields = {k: _limit(v | value) for k, v in o.fields.items()}

    def x_object_creation_expression(self, n):
        cls, holder = _bare(n.child_by_field_name("type")), n.child_by_field_name("arguments")
        args = [self.eval(a) for a in holder.named_children] if holder else []
        body = next((c for c in n.children if c.type == "class_body"), None)
        if cls in self.run.p.classes and not body and self.run.depth < MAX_DEPTH:
            return Values([self.run.create(cls, args)])
        if cls == "String":
            return _limit(set().union(*[self.text_of(v) for v in args[0]])) if args else self.const("", n)
        if cls in ("StringBuilder", "StringBuffer"):
            first = args[0] if args else self.const("", n)
            text = _only(first)
            return Values([Obj("builder", {"text": first if text is None or isinstance(text.value, str) else self.const("", n)})])
        if cls.endswith("Map") or cls == "Properties":
            return Values([Obj("map")])
        if cls.endswith("List") or cls == "Vector":
            return Values([Obj("list")])
        self.run.escape(*args)
        return UNKNOWN

    def x_method_invocation(self, n):
        name, target = _text(n.child_by_field_name("name")), n.child_by_field_name("object")
        nodes = n.child_by_field_name("arguments").named_children
        args = [self.eval(a) for a in nodes]
        if _is_sink(n):
            self.sink(n, args[0])
            return UNKNOWN
        p = self.run.p
        if target is None or target.type == "super":
            m = p.method(self.cls if target is None else p.classes[self.cls].parent if self.cls in p.classes else None, name, len(args))
            if m is None and target is None:             # an outer class or a static import
                near = [x for x in p.by_name.get(name, []) if len(x.params) == len(args) and x.static]
                m = next((x for x in near if x.file == self.file), near[0] if len(near) == 1 else None)
            if m is None:
                self.run.escape(*args)
                return UNKNOWN
            return self.run.invoke(m, None if m.static else self.this, args)
        word = _text(target)
        if target.type in ("identifier", "field_access", "scoped_identifier") and word.split(".")[0] not in self.vars and not (self.this and word in self.this.fields):
            cls = word.split(".")[-1]
            m = p.method(cls, name, len(args))
            if m and m.static:
                return self.run.invoke(m, None, args)
            if cls in p.classes and name == "valueOf" and args and (c := _only(args[0])) and isinstance(c, Const):
                return self.static_field(cls, c.value)
            known = self.library(cls, name, args, n)
            if known is not None:
                if None in known:
                    self.run.escape(*args)
                return known
        out: set = set()
        owners = self.eval(target)
        if any(not isinstance(v, (Const, Obj)) for v in owners):
            self.run.escape(*args)
        for v in owners:
            result = self.call_on(v, name, args, n)
            if None in result:
                self.run.escape(*args, Values([v]))
            out |= result
        return _limit(out) if out else UNKNOWN

    def sink(self, n: Node, values: Values) -> None:
        key = (self.file, n.start_point[0] + 1, _bare(n.child_by_field_name("object")))
        hit = self.run.p.sinks.setdefault(key, {"known": set(), "unknown": False})
        for v in values:
            if isinstance(v, Const) and isinstance(v.value, str):
                hit["known"].add(v)
            else:
                hit["unknown"] = True

    def library(self, cls: str, name: str, args: List[Values], n: Node) -> Optional[Values]:
        """Static methods of Java itself that hand a text on."""
        if cls == "String" and name in ("valueOf", "copyValueOf") and args:
            return _limit(set().union(*[self.text_of(v) for v in args[0]]))
        if cls == "String" and name in ("format", "join") and args:
            parts = [_only(a) for a in args]
            if all(isinstance(a, Const) for a in parts):
                values = [a.value for a in parts]
                try:
                    return self.const(values[0] % tuple(values[1:]) if name == "format" else str(values[0]).join(map(str, values[1:])), n)
                except (TypeError, ValueError):
                    return UNKNOWN
            return UNKNOWN
        if cls in ("Objects", "Optional") and name in ("requireNonNull", "requireNonNullElse", "of", "ofNullable") and args:
            return args[0]
        if cls == "System" and name == "getProperty" or name == "getenv":
            key = _only(args[0]) if args else None
            if isinstance(key, Const) and key.value in self.run.p.settings:
                return self.const(self.run.p.settings[key.value], n)
            return _limit(args[1] | UNKNOWN) if len(args) == 2 else UNKNOWN
        if cls in ("Arrays", "List", "Set") and name in ("asList", "of"):
            return Values([Obj("list", dict(enumerate(args)))])
        if cls == "Map" and name == "of":
            made = {k.value: v for k, v in ((_only(a), b) for a, b in zip(args[::2], args[1::2])) if isinstance(k, Const)}
            return Values([Obj("map", made)])
        return None

    def text_of(self, v: Any) -> Values:
        """String.valueOf or new String of one value, which may be an array of characters."""
        if isinstance(v, Obj) and v.kind == "[]":
            letters = [_only(v.fields[k]) for k in sorted(k for k in v.fields if isinstance(k, int))]
            if letters and all(isinstance(c, Const) and isinstance(c.value, str) for c in letters):
                return Values([Const("".join(c.value for c in letters), letters[0].file, letters[0].line)])
            return UNKNOWN
        return self.each(Values([v]), lambda c: str(c.value))

    def each(self, values: Values, change) -> Values:
        out = set()
        for v in values:
            try:
                out.add(Const(change(v), v.file, v.line) if isinstance(v, Const) and v.value is not None else None)
            except (TypeError, ValueError, IndexError):
                out.add(None)
        return _limit(out)

    def call_on(self, v: Any, name: str, args: List[Values], n: Node) -> Values:
        first = _only(args[0]) if args else None
        if isinstance(v, Const) and isinstance(v.value, str):
            one = Values([v])
            simple = {"trim": str.strip, "strip": str.strip, "toUpperCase": str.upper, "toLowerCase": str.lower, "intern": str, "toString": str, "stripIndent": str}
            if name in simple:
                return self.each(one, lambda c: simple[name](c.value))
            if name == "concat" and args:
                return self.binary("+", one, args[0], n)
            if name in ("equals", "equalsIgnoreCase", "startsWith", "endsWith", "contains", "isEmpty", "length", "charAt", "substring", "replace", "split", "toCharArray", "formatted"):
                a = [_only(x) for x in args]
                if not all(isinstance(x, Const) and x.value is not None for x in a):
                    return UNKNOWN
                s, a = v.value, [x.value for x in a]
                if name in ("split", "toCharArray"):
                    parts = list(s) if name == "toCharArray" else re.split(re.escape(a[0]).replace(r"\\", "\\") if len(a[0]) <= 2 else r"(?!)", s)
                    return Values([Obj("[]", {i: Values([Const(x, v.file, v.line)]) for i, x in enumerate(parts)})])
                try:
                    result = {"equals": lambda: s == a[0], "equalsIgnoreCase": lambda: s.lower() == a[0].lower(), "startsWith": lambda: s.startswith(a[0]), "endsWith": lambda: s.endswith(a[0]),
                              "contains": lambda: a[0] in s, "isEmpty": lambda: not s, "length": lambda: len(s), "charAt": lambda: s[a[0]], "substring": lambda: s[a[0]:a[1]] if len(a) > 1 else s[a[0]:],
                              "replace": lambda: s.replace(str(a[0]), str(a[1])), "formatted": lambda: s % tuple(a)}[name]()
                except (TypeError, ValueError, IndexError, AttributeError):
                    return UNKNOWN
                return Values([Const(result, v.file, v.line)])
            return UNKNOWN
        if not isinstance(v, Obj):
            return UNKNOWN
        if v.kind == "builder":
            if name in ("append", "insert") and args:
                extra = args[0] if name == "append" else args[1] if len(args) > 1 and isinstance(first, Const) and first.value == 0 else UNKNOWN
                v.fields["text"] = self.binary("+", v.fields["text"], extra, n) if name == "append" else self.binary("+", extra, v.fields["text"], n)
                return Values([v])
            if name == "reverse":
                v.fields["text"] = self.each(v.fields["text"], lambda c: c.value[::-1])
                return Values([v])
            if name == "toString":
                return v.fields["text"]
            v.fields["text"] = UNKNOWN
            return UNKNOWN
        if v.kind == "map":
            if name in ("put", "setProperty", "putIfAbsent") and len(args) == 2 and isinstance(first, Const):
                v.fields[first.value] = args[1]
                return UNKNOWN
            if name in ("get", "getProperty", "getOrDefault") and isinstance(first, Const):
                return v.fields.get(first.value) or (args[1] if len(args) > 1 else UNKNOWN)
            return UNKNOWN
        if v.kind in ("list", "[]"):
            if name == "add" and len(args) == 1:
                v.fields[len(v.fields)] = args[0]
                return UNKNOWN
            if name == "get" and isinstance(first, Const):
                return v.fields.get(first.value, UNKNOWN)
            return UNKNOWN
        if "<enum>" in v.fields and name in ("name", "toString") and not self.run.p.method(v.kind, name, 0):
            return v.fields["<enum>"]
        m = self.run.p.method(v.kind, name, len(args))
        if m and m.node.child_by_field_name("body"):
            return self.run.invoke(m, v, args)
        return UNKNOWN


def _only(values: Values) -> Any:
    """The single possible value, or None if there is doubt."""
    return next(iter(values)) if len(values) == 1 else None


def _truth(values: Values) -> Optional[bool]:
    v = _only(values)
    return v.value if isinstance(v, Const) and isinstance(v.value, bool) else None


def _combine(op: str, a: Any, b: Any, file: str, line: int) -> Any:
    if not isinstance(a, Const) or not isinstance(b, Const):
        if op in ("==", "!=") and (isinstance(a, Obj) and isinstance(b, Obj)):
            return Const((a is b) == (op == "=="), file, line)
        return None
    x, y = a.value, b.value
    where = a if isinstance(x, str) and x else b
    try:
        if op == "+" and (isinstance(x, str) or isinstance(y, str)):
            word = lambda v: "null" if v is None else str(v).lower() if isinstance(v, bool) else str(v)  # noqa: E731
            return Const(word(x) + word(y), where.file or file, where.line or line)
        if op in ("==", "!="):
            return Const((x == y) == (op == "=="), file, line)
        if op in ("&&", "||") and isinstance(x, bool) and isinstance(y, bool):
            return Const(x and y if op == "&&" else x or y, file, line)
        if type(x) is int and type(y) is int:
            result = {"+": lambda: x + y, "-": lambda: x - y, "*": lambda: x * y, "/": lambda: int(x / y), "%": lambda: x - y * int(x / y),
                      "<": lambda: x < y, ">": lambda: x > y, "<=": lambda: x <= y, ">=": lambda: x >= y}.get(op, lambda: None)()
            return Const(result, file, line) if result is not None and abs(result) < 2 ** 63 else None
    except (ZeroDivisionError, OverflowError):
        pass
    return None


def analyse(sources: Dict[str, str], settings: Optional[Dict[str, str]] = None) -> dict:
    return Project(sources, settings).analyse()
