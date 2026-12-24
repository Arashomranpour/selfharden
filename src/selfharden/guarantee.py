"""A guarantee: the one sentence a policy must never break."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

from agentguard_policy import Condition, Effect, Policy, PolicyError, Request
from agentguard_policy.policy import check_condition

_SYMBOLS = {"<=": "lte", ">=": "gte", "==": "eq", "!=": "ne", "<": "lt", ">": "gt"}
_WORDS = ("not_in", "not_contains", "in", "contains", "matches", "eq", "ne", "gte", "gt", "lte",
          "lt", "exists", "missing")  # fmt: skip
_OP = re.compile(r"\s*(<=|>=|==|!=|<|>|(?:" + "|".join(_WORDS) + r")\b)\s*")
_FIELD = re.compile(r"\s*((?:args|context|agent|resource)(?:\.[^\s<>=!]+)?)")
_NEGATED = {
    "lte": "gt", "gt": "lte", "lt": "gte", "gte": "lt", "eq": "ne", "ne": "eq",
    "in": "not_in", "not_in": "in", "contains": "not_contains", "not_contains": "contains",
    "exists": "missing", "missing": "exists",
}  # fmt: skip


@dataclass(frozen=True)
class Guarantee:
    """``actions`` may be ALLOWED only when every condition holds.

    ``only_when=()`` with ``never=True`` means the actions may never be allowed
    without a human. ``otherwise`` says what should happen to the calls that no longer
    pass: "deny" or "require_approval".

    The conditions state what is *good*, not what is bad. That matters: a call with
    amount="480" (text) or no amount at all is not "greater than 100", but it is not
    "at most 100" either, so it is covered.
    """

    actions: tuple[str, ...]
    only_when: tuple[Condition, ...] = ()
    never: bool = False
    otherwise: str = "deny"

    def __post_init__(self) -> None:
        if not self.actions:
            raise ValueError("a guarantee needs at least one action")
        for a in self.actions:
            if any(c in a for c in "*?["):
                raise ValueError(f"use exact action names in a guarantee, not a pattern: {a!r}")
        if self.never == bool(self.only_when):
            raise ValueError("give conditions, or never=True, but not both")
        if self.otherwise not in ("deny", "require_approval"):
            raise ValueError("otherwise must be 'deny' or 'require_approval'")
        # AgentGuard's own validation: bad operators, regexes and value types.
        when = [condition_dict(c) for c in self.only_when]
        try:
            Policy.from_dict({"rules": [{"effect": "allow", "actions": "x", "when": when}]})
        except PolicyError as e:
            raise ValueError(f"bad condition in guarantee: {e}") from e

    @classmethod
    def parse(cls, text: str, otherwise: str = "deny") -> Guarantee:
        """Read ``"payments.refund only when args.amount <= 100 and args.currency == \\"EUR\\""``
        or ``"account.delete never"``. Values are JSON."""
        text = text.strip()
        if text.endswith(" never"):
            return cls(_names(text[: -len(" never")]), never=True, otherwise=otherwise)
        head, found, rest = text.partition(" only when ")
        if not found:
            raise ValueError(
                f"cannot read guarantee {text!r}: write 'ACTION only when FIELD OP VALUE [and ...]'"
                " or 'ACTION never'"
            )
        conditions = []
        while True:
            field = _FIELD.match(rest)
            op = _OP.match(rest, field.end()) if field else None
            if not field or not op:
                raise ValueError(f"cannot read condition at {rest!r}: write FIELD OP VALUE")
            name, end = _SYMBOLS.get(op[1], op[1]), op.end()
            value: Any = None
            if name not in ("exists", "missing"):
                try:
                    value, end = json.JSONDecoder().raw_decode(rest, end)
                except ValueError:
                    raise ValueError(
                        f"cannot read the value at {rest[end:]!r}: values are JSON, "
                        'so text needs double quotes, like "EUR"'
                    ) from None
            value = tuple(value) if isinstance(value, list) else value
            conditions.append(Condition(field[1], name, value))
            rest = rest[end:].strip()
            if not rest:
                return cls(_names(head), tuple(conditions), otherwise=otherwise)
            if not rest.startswith("and "):
                raise ValueError(f"expected 'and' at {rest!r}")
            rest = rest[4:]

    def __str__(self) -> str:
        head = ", ".join(self.actions)
        if self.never:
            return f"{head} never"
        return f"{head} only when " + " and ".join(condition_text(c) for c in self.only_when)

    def in_scope(self, request: Request) -> bool:
        return request.action in self.actions

    def forbids(self, request: Request) -> bool:
        """True if this call must not be allowed."""
        if not self.in_scope(request):
            return False
        return self.never or not all(check_condition(c, request)[0] for c in self.only_when)

    def broken_by(self, policy: Policy, request: Request) -> bool:
        return self.forbids(request) and policy.evaluate(request).effect is Effect.ALLOW

    def to_dict(self) -> dict[str, Any]:
        return {
            "actions": list(self.actions),
            "only_when": [condition_dict(c) for c in self.only_when],
            "never": self.never,
            "otherwise": self.otherwise,
        }


def _names(text: str) -> tuple[str, ...]:
    return tuple(a.strip() for a in text.split(",") if a.strip())


def condition_dict(c: Condition) -> dict[str, Any]:
    out: dict[str, Any] = {"field": c.field, "op": c.op}
    if c.op not in ("exists", "missing"):
        out["value"] = list(c.value) if isinstance(c.value, tuple) else c.value
    return out


def condition_text(c: Condition) -> str:
    if c.op in ("exists", "missing"):
        return f"{c.field} {c.op}"
    symbol = {v: k for k, v in _SYMBOLS.items()}.get(c.op, c.op)
    return f"{c.field} {symbol} {json.dumps(c.value, ensure_ascii=False)}"


def negate(c: Condition) -> Condition | None:
    """The opposite operator, or None. Not a full complement: see Guarantee."""
    op = _NEGATED.get(c.op)
    return Condition(c.field, op, c.value) if op else None
