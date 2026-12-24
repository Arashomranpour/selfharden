"""harden(): from a bad call to a policy that provably cannot allow it again."""

from __future__ import annotations

import difflib
import json
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentguard_policy import Effect, Policy, Request

from .guarantee import Guarantee
from .learn import Suggestion, suggest
from .prove import TIMEOUT_MS, Verdict, prove_guarantee, prove_not_looser, prove_unchanged
from .repair import CannotRepair, PolicyDoc, repairs


class Conflict(ValueError):
    """A healthy call breaks the guarantee, so one of the two is wrong."""


class Ambiguous(ValueError):
    """Several rules explain the examples. A human has to pick one."""

    def __init__(self, options: Sequence[Suggestion]) -> None:
        self.options = tuple(options)
        lines = [f"  {o.guarantee}   ({o.why})" for o in options]
        super().__init__(
            "the examples fit more than one rule. Pick the one you mean:\n" + "\n".join(lines)
        )


@dataclass(frozen=True)
class Attempt:
    edits: tuple[str, ...]
    verdict: Verdict  # the first claim that failed, or the guarantee itself


@dataclass(frozen=True)
class HardenResult:
    guarantee: Guarantee
    learned: Suggestion | None  # set if the guarantee was guessed from examples
    before: PolicyDoc
    after: PolicyDoc
    edits: tuple[str, ...]
    attempts: tuple[Attempt, ...]  # rejected repairs, with the call that broke each one
    proofs: tuple[Verdict, ...]
    bad: tuple[Request, ...]
    good: tuple[Request, ...]

    @property
    def changed(self) -> bool:
        return self.before.text != self.after.text

    def diff(self, name: str = "policy") -> str:
        lines = difflib.unified_diff(
            self.before.text.splitlines(), self.after.text.splitlines(),
            f"a/{name}", f"b/{name}", lineterm="",
        )  # fmt: skip
        return "\n".join(lines)

    def report(self, name: str = "policy") -> str:
        """Markdown for a pull request."""
        from .report import render

        return render(self, name)


def harden(
    policy: PolicyDoc | str | Path | dict[str, Any],
    bad: Sequence[Request] = (),
    good: Sequence[Request] = (),
    guarantee: Guarantee | str | None = None,
    *,
    otherwise: str = "deny",
    timeout_ms: int = TIMEOUT_MS,
) -> HardenResult:
    """Find a small policy change that enforces ``guarantee``, and prove it.

    bad: calls that should not have been allowed. good: calls from healthy runs.
    guarantee: what must always hold. Without one, it is guessed from ``bad`` and
        ``good``; check the guess before you use the result.
    otherwise: "deny", or "require_approval" to send the blocked calls to a human.
        Ignored if ``guarantee`` is a Guarantee object, which carries its own.

    Raises Ambiguous if the examples fit several rules, CannotRepair if no change could be proved,
    and Conflict if a good call breaks the guarantee. It never returns an unproved policy.
    """
    if isinstance(policy, dict):
        doc = PolicyDoc.from_dict(policy)
    else:
        doc = policy if isinstance(policy, PolicyDoc) else PolicyDoc.read(policy)
    old = doc.policy()
    # Healthy calls the policy already refuses say nothing about what must keep working.
    good = [r for r in good if old.evaluate(r).effect is not Effect.DENY]
    learned = None
    if guarantee is None:
        options = suggest(bad, good, otherwise=otherwise)
        if not options:
            raise CannotRepair(
                "no simple rule separates the bad calls from the good ones; write a guarantee"
            )
        if len(options) > 1:
            raise Ambiguous(options)
        learned = options[0]
        guarantee = learned.guarantee
    elif isinstance(guarantee, str):
        guarantee = Guarantee.parse(guarantee, otherwise)

    uncovered = [r for r in bad if not guarantee.forbids(r)]
    if uncovered:
        raise Conflict(f"the guarantee does not forbid this bad call: {show(uncovered[0])}")
    broken = [r for r in good if guarantee.broken_by(old, r)]
    if broken:
        raise Conflict(
            f"{len(broken)} healthy call(s) break the guarantee, for example {show(broken[0])}"
        )

    def result(after: PolicyDoc, edits: Any, attempts: Any, proofs: Any) -> HardenResult:
        return HardenResult(guarantee, learned, doc, after, tuple(edits), tuple(attempts),
                            tuple(proofs), tuple(bad), tuple(good))  # fmt: skip

    first = prove_guarantee(old, guarantee, timeout_ms=timeout_ms)
    if first.proved:
        return result(doc, (), (), (first,))
    attempts: list[Attempt] = []
    for repair in repairs(doc, guarantee):
        new = repair.doc.policy()
        proofs = []
        for check in (
            lambda new=new: prove_guarantee(new, guarantee, timeout_ms=timeout_ms),
            lambda new=new: prove_not_looser(old, new, timeout_ms=timeout_ms),
            lambda new=new: prove_unchanged(old, new, guarantee, timeout_ms=timeout_ms),
        ):
            proofs.append(check())
            if not proofs[-1].proved:
                attempts.append(Attempt(repair.edits, proofs[-1]))
                break
        else:
            _replay(old, new, bad, good)
            return result(repair.doc, repair.edits, attempts, proofs)
    last = attempts[-1].verdict
    example = f": {show(last.counterexample)}" if last.counterexample else f" ({last.detail})"
    hint = (
        ". The policy's default is 'allow'; change it to 'deny' first"
        if old.default is Effect.ALLOW
        else ""
    )
    raise CannotRepair(f"no change could be proved. Still open{example}{hint}")


def _replay(old: Policy, new: Policy, bad: Sequence[Request], good: Sequence[Request]) -> None:
    """The proofs imply this. Run it anyway: it does not depend on the Z3 model."""
    for r in bad:
        if new.evaluate(r).effect is Effect.ALLOW:
            raise AssertionError(f"selfharden bug: still allowed: {show(r)}")
    for r in good:
        if new.evaluate(r).effect is not old.evaluate(r).effect:
            raise AssertionError(f"selfharden bug: healthy call changed: {show(r)}")


def show(r: Request) -> str:
    """One call on one line."""
    parts = [f"{r.action or '(empty action)'} {json.dumps(r.args, ensure_ascii=False)}"]
    if r.resource:
        parts.append(f"on {r.resource!r}")
    if r.agent:
        parts.append(f"by {r.agent!r}")
    if r.context:
        parts.append(f"with context {json.dumps(r.context, ensure_ascii=False)}")
    return " ".join(parts)
