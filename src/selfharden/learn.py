"""Guess a guarantee from examples, when nobody wrote one down.

A guess is only a proposal: it separates the calls you showed it, and a human has to
decide whether it is the right rule.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from typing import Any

from agentguard_policy import Condition, Request
from agentguard_policy.policy import _MISSING, check_condition, resolve_field

from .guarantee import Guarantee

MAX_CHOICES = 8
# Names and numbers of things. "order <= 1041" separates examples but means nothing.
_IDENTIFIER = re.compile(r"(^|[._-])(id|uuid|key|ref|number|no|index|timestamp|date)$|[a-z]I[dD]$")
_EMAIL = re.compile(r"[^@\s]+@([A-Za-z0-9.-]+)")


@dataclass(frozen=True)
class Suggestion:
    guarantee: Guarantee
    support: int  # healthy calls to the same actions that agree with it
    why: str


def suggest(
    bad: Sequence[Request], good: Sequence[Request], *, otherwise: str = "deny"
) -> list[Suggestion]:
    """Guarantees that forbid every bad call and no good one, best guess first."""
    if not bad:
        raise ValueError("need at least one bad call")
    actions = tuple(dict.fromkeys(r.action for r in bad))
    peers = [r for r in good if r.action in actions]
    if not peers:
        g = Guarantee(actions, never=True, otherwise=otherwise)
        return [Suggestion(g, 0, "no healthy run ever made this call")]
    out = []
    for path in _paths([*bad, *peers]):
        for condition, why in _separators(path, bad, peers):
            if all(check_condition(condition, r)[0] for r in peers) and not any(
                check_condition(condition, r)[0] for r in bad
            ):
                g = Guarantee(actions, (condition,), otherwise=otherwise)
                out.append(Suggestion(g, len(peers), why))
    return out


def _paths(requests: Sequence[Request]) -> list[str]:
    """Scalar fields of the calls, arguments first."""
    found: dict[str, None] = {}

    def walk(prefix: str, value: Any) -> None:
        if isinstance(value, dict):
            for k, v in value.items():
                if isinstance(k, str) and k and not re.search(r"[.\s<>=!]", k):
                    walk(f"{prefix}.{k}", v)
        elif not isinstance(value, (list, tuple)) and not _IDENTIFIER.search(prefix):
            found[prefix] = None

    for r in requests:
        walk("args", r.args)
    if any(r.resource for r in requests):
        found["resource"] = None
    for r in requests:
        walk("context", r.context)
    return list(found)


def _separators(
    path: str, bad: Sequence[Request], good: Sequence[Request]
) -> Iterator[tuple[Condition, str]]:
    bads = [resolve_field(path, r) for r in bad]
    goods = [resolve_field(path, r) for r in good]
    if any(v is _MISSING for v in goods):
        return
    if all(_number(v) for v in goods):
        # The limit is the largest value seen to be fine, not a point in between:
        # nothing is known about the gap, so the gap goes to a human.
        yield Condition(path, "lte", max(goods)), f"healthy runs never went above {max(goods)}"
        yield Condition(path, "gte", min(goods)), f"healthy runs never went below {min(goods)}"
        return
    if not all(isinstance(v, str) for v in goods):
        return
    domains = [m[1].lower() if (m := _EMAIL.fullmatch(v)) else None for v in goods]
    if all(domains) and len(set(domains)) <= MAX_CHOICES:
        names = sorted({d for d in domains if d})
        choice = "|".join(re.escape(d) for d in names)
        pattern = rf"^[^@\s]+@({choice})\Z"
        yield Condition(path, "matches", pattern), f"healthy runs only used {', '.join(names)}"
        return
    values = sorted(set(goods))
    # A value list only means something if values repeat; ids and free text do not.
    if len(values) <= MAX_CHOICES and (len(goods) >= 2 * len(values)) and any(
        isinstance(v, str) or v is _MISSING for v in bads
    ):  # fmt: skip
        yield Condition(path, "in", tuple(values)), f"healthy runs only used {', '.join(values)}"


def _number(v: Any) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and abs(v) != 1e999
