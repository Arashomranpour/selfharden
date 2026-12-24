"""AgentGuard's decision semantics as Z3 formulas.

Soundness rule for everything here: when something cannot be modelled exactly, allow
*more* behaviour, never less. Then "no counterexample" is still a proof, and a
counterexample that is not real is caught by replaying it through AgentGuard.
"""

from __future__ import annotations

import ctypes
import math
import re
import sys
from collections.abc import Sequence
from fractions import Fraction
from typing import Any

import z3
from agentguard_policy import Condition, Effect, Policy, Request, Rule

if sys.version_info >= (3, 11):
    from re import _constants as sre
    from re import _parser as sre_parse
else:  # pragma: no cover - version dependent
    import sre_constants as sre
    import sre_parse


class Unsupported(ValueError):
    """The policy uses something this encoder cannot model."""


def _value_sort() -> Any:
    d = z3.Datatype("Value")
    d.declare("missing")
    d.declare("none")
    d.declare("num", ("real", z3.RealSort()))
    d.declare("nan")
    d.declare("pinf")
    d.declare("ninf")
    d.declare("text", ("str", z3.StringSort()))
    d.declare("boolean", ("truth", z3.BoolSort()))
    d.declare("container", ("ident", z3.IntSort()))  # a list or an object
    return d.create()


V: Any = _value_sort()
_RE = z3.ReSort(z3.StringSort())
_ANY = z3.AllChar(_RE)
_MAX_CHAR = 0x2FFFF


class Encoder:
    """One symbolic request, and formulas about what policies decide for it."""

    def __init__(self) -> None:
        self.agent, self.action, self.resource = z3.Strings("agent action resource")
        self.fields: dict[str, Any] = {}

    def field(self, path: str) -> Any:
        head, _, rest = path.partition(".")
        if head in ("agent", "action", "resource"):
            return V.missing if rest else V.text(getattr(self, head))
        if path not in self.fields:
            self.fields[path] = z3.Const(f"field:{path}", V)
        return self.fields[path]

    def constraints(self) -> list[Any]:
        """``args`` and ``context`` themselves are always objects."""
        return [V.is_container(v) for p, v in self.fields.items() if "." not in p]

    # conditions -------------------------------------------------------------
    def condition(self, c: Condition) -> Any:
        x = self.field(c.field)
        if c.op == "missing":
            return V.is_missing(x)
        present = z3.Not(V.is_missing(x))
        if c.op == "exists":
            return present
        if c.op == "eq":
            return self._equals(x, c.value)
        if c.op == "ne":
            return z3.And(present, z3.Not(self._equals(x, c.value)))
        if c.op in ("gt", "gte", "lt", "lte"):
            return self._compare(x, c.op, c.value)
        if c.op == "in":
            return z3.Or([self._equals(x, v) for v in c.value])
        if c.op == "not_in":
            return z3.And(present, *[z3.Not(self._equals(x, v)) for v in c.value])
        if c.op in ("contains", "not_contains"):
            return self._contains(x, c)
        if c.op == "matches":
            return z3.And(V.is_text(x), search(V.str(x), c.value))
        raise Unsupported(f"operator {c.op!r}")

    def _equals(self, x: Any, v: Any) -> Any:
        if v is None:
            return V.is_none(x)
        if isinstance(v, str):
            return z3.And(V.is_text(x), V.str(x) == text(v))
        if isinstance(v, (bool, int, float)):
            if isinstance(v, float) and not math.isfinite(v):
                if math.isnan(v):
                    raise Unsupported("comparing with NaN")
                return V.is_pinf(x) if v > 0 else V.is_ninf(x)
            same = z3.And(V.is_num(x), V.real(x) == real(v))
            if v in (0, 1):  # in Python, True == 1
                return z3.Or(same, z3.And(V.is_boolean(x), V.truth(x) == bool(v)))
            return same
        raise Unsupported(f"comparing with a {type(v).__name__}")

    def _compare(self, x: Any, op: str, v: float) -> Any:
        if isinstance(v, float) and not math.isfinite(v):
            raise Unsupported(f"{op} with a non-finite number")
        r = V.real(x)
        order = {"gt": r > real(v), "gte": r >= real(v), "lt": r < real(v), "lte": r <= real(v)}
        infinite = V.is_pinf(x) if op in ("gt", "gte") else V.is_ninf(x)
        return z3.Or(z3.And(V.is_num(x), order[op]), infinite)

    def _contains(self, x: Any, c: Condition) -> Any:
        if not isinstance(c.value, (str, int, float, bool, type(None))):
            raise Unsupported(f"{c.op} with a {type(c.value).__name__}")
        # What is inside a list is not modelled: any answer is possible.
        holds = z3.Function(f"contains:{c.value!r}", z3.IntSort(), z3.BoolSort())(V.ident(x))
        in_text: Any = z3.BoolVal(False)
        positive = c.op == "contains"
        if isinstance(c.value, str):
            inside = z3.Contains(V.str(x), text(c.value))
            in_text = z3.And(V.is_text(x), inside if positive else z3.Not(inside))
        return z3.Or(in_text, z3.And(V.is_container(x), holds if positive else z3.Not(holds)))

    # rules ------------------------------------------------------------------
    def rule(self, rule: Rule, policy: Policy) -> Any:
        agents: list[str] = []
        for a in rule.agents:
            agents += policy.roles.get(a[5:], ()) if a.startswith("role:") else [a]
        return z3.And(
            one_of(self.agent, agents),
            one_of(self.action, rule.actions),
            one_of(self.resource, rule.resources),
            *[self.condition(c) for c in rule.when],
        )

    def rank(self, policy: Policy) -> Any:
        """0 allow, 1 require approval, 2 deny. Rate limits are not modelled."""
        hit = {
            e: z3.Or([self.rule(r, policy) for r in policy.rules if r.effect is e]) for e in Effect
        }
        out: Any = z3.IntVal(policy.default.rank)
        for e in (Effect.ALLOW, Effect.REQUIRE_APPROVAL, Effect.DENY):
            out = z3.If(hit[e], z3.IntVal(e.rank), out)
        return out

    # back to Python -----------------------------------------------------------
    def request(self, model: Any) -> Request | None:
        """The concrete call a model describes. None if its fields contradict each other."""

        def get(term: Any) -> Any:
            return model.eval(term, model_completion=True)

        roots: dict[str, Any] = {"args": {}, "context": {}}
        for path, var in sorted(self.fields.items()):
            value = get(var)
            if "." not in path or z3.is_true(get(V.is_missing(value))):
                continue
            node, parts = roots, path.split(".")
            for part in parts[:-1]:
                node = node.setdefault(part, {})
                if not isinstance(node, dict):
                    return None
            node[parts[-1]] = _python(value, get)
        return Request(
            agent=_string(get(self.agent)),
            action=_string(get(self.action)),
            resource=_string(get(self.resource)),
            args=roots["args"],
            context=roots["context"],
        )


def _string(value: Any) -> str:
    """The exact characters. ``as_string`` leaves some of them escaped."""
    ctx, ast = value.ctx_ref(), value.as_ast()
    size = z3.Z3_get_string_length(ctx, ast)
    chars = (ctypes.c_uint * size)()
    z3.Z3_get_string_contents(ctx, ast, size, chars)
    return "".join(map(chr, chars))


def _python(value: Any, get: Any) -> Any:
    if z3.is_true(get(V.is_num(value))):
        frac = get(V.real(value)).as_fraction()
        return int(frac) if frac.denominator == 1 else float(frac)
    if z3.is_true(get(V.is_text(value))):
        return _string(get(V.str(value)))
    if z3.is_true(get(V.is_boolean(value))):
        return z3.is_true(get(V.truth(value)))
    for name, py in (("nan", math.nan), ("pinf", math.inf), ("ninf", -math.inf), ("none", None)):
        if z3.is_true(get(getattr(V, f"is_{name}")(value))):
            return py
    return []


# text -------------------------------------------------------------------------
def real(v: float) -> Any:
    return z3.RealVal(str(Fraction(v)))  # exact, also for floats


def text(s: str) -> Any:
    out = []
    for ch in s:
        if ord(ch) > _MAX_CHAR:
            raise Unsupported(f"character {ch!r}")
        # A plain backslash would let Z3 read "\\u{41}" as an escape.
        out.append(ch if " " <= ch <= "~" and ch != "\\" else f"\\u{{{ord(ch):x}}}")
    return z3.StringVal("".join(out))


def one_of(term: Any, patterns: Sequence[str]) -> Any:
    return z3.Or([_glob(term, p) for p in patterns])


def _glob(term: Any, pattern: str) -> Any:
    """fnmatch.fnmatchcase."""
    if not any(c in pattern for c in "*?["):
        return term == text(pattern)
    if set(pattern) == {"*"}:
        return z3.BoolVal(True)
    parts: list[Any] = []
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        i += 1
        if ch == "*":
            parts.append(z3.Star(_ANY))
        elif ch == "?":
            parts.append(_ANY)
        elif ch == "[":
            end = pattern.find("]", i + 1 + (pattern[i : i + 1] == "!"))
            if end < 0:
                parts.append(z3.Re(text("[")))
                continue
            body, i = pattern[i:end], end + 1
            if "\\" in body or "[" in body or not re.fullmatch(r"!?(?:[^-](?:-[^-])?)+", body):
                raise Unsupported(f"pattern {pattern!r}")
            tree = sre_parse.parse("[" + ("^" + body[1:] if body[0] == "!" else
                                          body.replace("^", "\\^")) + "]")  # fmt: skip
            converted = _node(tree[0][0], tree[0][1])
            parts.append(converted)
        else:
            parts.append(z3.Re(text(ch)))
    return z3.InRe(term, _join(parts))


def _join(parts: list[Any]) -> Any:
    if not parts:
        return z3.Re(z3.StringVal(""))
    return parts[0] if len(parts) == 1 else z3.Concat(*parts)


class _Opaque(Exception):
    pass


def search(term: Any, pattern: str) -> Any:
    """re.search. A pattern outside the supported subset becomes an unknown predicate:
    proofs then only use that the same pattern gives the same answer for the same text."""
    try:
        return z3.InRe(term, _regex(pattern))
    except (_Opaque, Unsupported):
        return z3.Function(f"matches:{pattern}", z3.StringSort(), z3.BoolSort())(term)


def _regex(pattern: str) -> Any:
    tree = sre_parse.parse(pattern)
    if tree.state.flags & ~re.UNICODE.value:
        raise _Opaque
    items: list[Any] = list(tree)  # type: ignore[call-overload]
    start, end = z3.Star(_ANY), z3.Star(_ANY)
    if items and items[0][0] is sre.AT and items[0][1] in (
        sre.AT_BEGINNING, sre.AT_BEGINNING_STRING,
    ):  # fmt: skip
        start, items = None, items[1:]
    if items and items[-1][0] is sre.AT:
        if items[-1][1] is sre.AT_END_STRING:
            end = None
        elif items[-1][1] is sre.AT_END:  # "$" also matches before a final newline
            end = z3.Option(z3.Re(text("\n")))
        else:
            raise _Opaque
        items = items[:-1]
    middle = [_node(op, arg) for op, arg in items]
    return _join([p for p in (start, *middle, end) if p is not None])


def _node(op: Any, arg: Any) -> Any:
    if op is sre.LITERAL:
        return z3.Re(text(chr(arg)))
    if op is sre.NOT_LITERAL:
        return _not_char(z3.Re(text(chr(arg))))
    if op is sre.ANY:
        return _not_char(z3.Re(text("\n")))
    if op is sre.IN:
        negated = arg[0][0] is sre.NEGATE
        options = []
        for kind, value in arg[1:] if negated else arg:
            if kind is sre.LITERAL:
                options.append(z3.Re(text(chr(value))))
            elif kind is sre.RANGE:
                options.append(z3.Range(text(chr(value[0])), text(chr(value[1]))))
            else:
                raise _Opaque  # \d, \w and \s cover hundreds of Unicode characters
        union = options[0] if len(options) == 1 else z3.Union(*options)
        return _not_char(union) if negated else union
    if op is sre.BRANCH:
        return z3.Union(*[_join([_node(*n) for n in branch]) for branch in arg[1]])
    if op is sre.SUBPATTERN:
        if arg[1] or arg[2]:
            raise _Opaque
        return _join([_node(*n) for n in arg[3]])
    if op in (sre.MAX_REPEAT, sre.MIN_REPEAT):
        low, high, body = arg
        inner = _join([_node(*n) for n in body])
        if high is sre.MAXREPEAT:
            return z3.Concat(_loop(inner, low, low), z3.Star(inner)) if low else z3.Star(inner)
        return _loop(inner, low, high)
    raise _Opaque


def _loop(inner: Any, low: int, high: int) -> Any:
    if high == 0:
        return z3.Re(z3.StringVal(""))
    return z3.Loop(inner, low, high)


def _not_char(chars: Any) -> Any:
    return z3.Intersect(_ANY, z3.Complement(chars))
