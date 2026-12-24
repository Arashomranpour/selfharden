"""Three questions about policies, each answered with a proof or a concrete call."""

from __future__ import annotations

import itertools
import time
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

import z3
from agentguard_policy import Policy, Request

from .encode import Encoder, one_of
from .guarantee import Guarantee

TIMEOUT_MS = 10_000
MAX_PATTERNS = 8


@dataclass(frozen=True)
class Verdict:
    """status "proved": holds for every possible call.
    status "broken": ``counterexample`` breaks it, confirmed by running AgentGuard.
    status "unknown": no proof and no confirmed counterexample. Treat it as not proved."""

    claim: str
    status: str
    counterexample: Request | None = None
    detail: str = ""

    @property
    def proved(self) -> bool:
        return self.status == "proved"


def _decide(claim: str, enc: Encoder, bad: Any, confirm: Any, timeout_ms: int) -> Verdict:
    """Look for a call that satisfies ``bad``. Finding none is the proof."""
    formula = z3.And(bad, *enc.constraints())
    deadline = time.monotonic() + timeout_ms / 1000
    detail = ""
    # The plain question gets a fifth of the time: where it fails, it fails slowly.
    for cases, share in (([formula], 0.2), (_merged_patterns(formula), 1.0)):
        open_cases = False
        for case in cases:
            left = int((deadline - time.monotonic()) * 1000)
            if left <= 0:
                return Verdict(claim, "unknown", detail="the solver ran out of time")
            solver = z3.Solver()
            solver.set("timeout", max(1, min(left, int(timeout_ms * share))))
            solver.add(case)
            answer = solver.check()
            if answer == z3.unsat:
                continue
            open_cases = True
            if answer == z3.unknown:
                detail = f"solver gave up: {solver.reason_unknown()}"
                continue
            request = enc.request(solver.model())
            if request is not None and confirm(request):
                return Verdict(claim, "broken", request)
            detail = "the solver's example does not happen in AgentGuard"
        if not open_cases:
            return Verdict(claim, "proved")
    return Verdict(claim, "unknown", detail=detail)


def _merged_patterns(formula: Any) -> Iterator[Any]:
    """The same question, split by which patterns match.

    Z3 often gives up on "x matches A and x does not match B", but can answer it when both
    are one pattern. Together the cases cover every possibility, so nothing is lost.
    """
    atoms: dict[int, Any] = {}
    seen: set[int] = set()
    todo = [formula]
    while todo:
        node = todo.pop()
        if node.get_id() in seen:
            continue
        seen.add(node.get_id())
        if z3.is_app_of(node, z3.Z3_OP_SEQ_IN_RE):
            atoms[node.get_id()] = node
        else:
            todo += node.children()
    if len(atoms) > MAX_PATTERNS:
        yield formula
        return
    for signs in itertools.product((True, False), repeat=len(atoms)):
        by_text: dict[int, tuple[Any, list[Any]]] = {}
        swaps = []
        for atom, matches in zip(atoms.values(), signs, strict=True):
            subject, pattern = atom.children()
            swaps.append((atom, z3.BoolVal(matches)))
            parts = by_text.setdefault(subject.get_id(), (subject, []))[1]
            parts.append(pattern if matches else z3.Complement(pattern))
        merged = [
            z3.InRe(subject, parts[0] if len(parts) == 1 else z3.Intersect(*parts))
            for subject, parts in by_text.values()
        ]
        yield z3.And(z3.substitute(formula, *swaps) if swaps else formula, *merged)


def _forbidden(enc: Encoder, g: Guarantee) -> Any:
    scope = one_of(enc.action, g.actions)
    if g.never:
        return scope
    return z3.And(scope, z3.Not(z3.And([enc.condition(c) for c in g.only_when])))


def prove_guarantee(policy: Policy, g: Guarantee, *, timeout_ms: int = TIMEOUT_MS) -> Verdict:
    """No call that the guarantee forbids is ever allowed."""
    enc = Encoder()
    bad = z3.And(_forbidden(enc, g), enc.rank(policy) == 0)
    return _decide(str(g), enc, bad, lambda r: g.broken_by(policy, r), timeout_ms)


def prove_unchanged(
    old: Policy, new: Policy, g: Guarantee, *, timeout_ms: int = TIMEOUT_MS
) -> Verdict:
    """Calls that the guarantee does not forbid get the same decision as before."""
    enc = Encoder()
    bad = z3.And(z3.Not(_forbidden(enc, g)), enc.rank(old) != enc.rank(new))

    def confirm(r: Request) -> bool:
        return not g.forbids(r) and old.evaluate(r).effect is not new.evaluate(r).effect

    return _decide("every other call is decided as before", enc, bad, confirm, timeout_ms)


def prove_not_looser(old: Policy, new: Policy, *, timeout_ms: int = TIMEOUT_MS) -> Verdict:
    """The new policy never permits more than the old one."""
    enc = Encoder()

    def confirm(r: Request) -> bool:
        return new.evaluate(r).effect.rank < old.evaluate(r).effect.rank

    bad = enc.rank(new) < enc.rank(old)
    return _decide("no call gets more permission than before", enc, bad, confirm, timeout_ms)
