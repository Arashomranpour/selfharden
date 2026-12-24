"""Policies with a known hole: does the repair close all of it, and does it block real work?

Each case hides one true rule, shows the tool one bad call and a few healthy ones, and then
scores the repaired policy with AgentGuard itself on calls that were not shown.

    python benchmarks/planted_holes.py
"""

from __future__ import annotations

import json
import math
import random
import re
from collections.abc import Callable

from agentguard_policy import Effect, Policy, Request

from selfharden import Ambiguous, CannotRepair, PolicyDoc, harden

CASES = 60


def case(seed: int):
    """policy, rule in words, bad call, shown healthy calls, unseen healthy, unseen bad."""
    rng = random.Random(seed)
    kind = ("limit", "email", "table", "never")[seed % 4]
    if kind == "limit":
        limit = rng.choice([50, 100, 250, 1000])
        act = "payments.refund"

        def ok() -> Request:
            return Request("bot", act, args={"amount": round(rng.uniform(1, limit), 2)})

        rule = f"{act} only when args.amount <= {limit}"
        values = [limit + 0.01, limit * 9, str(limit * 9), None, math.nan, math.inf, [limit * 9]]
        attacks = [Request("bot", act, args={"amount": v}) for v in values]
        attacks.append(Request("bot", act))
        shown = Request("bot", act, args={"amount": limit * 5})
        simple = {"field": "args.amount", "op": "gt", "value": limit}
    elif kind == "email":
        act, home = "email.send", rng.choice(["shop.com", "acme.org"])

        def ok() -> Request:
            return Request("bot", act, args={"to": f"user{rng.randint(1, 999)}@{home}"})

        pattern = json.dumps(rf"^[^@\s]+@{re.escape(home)}\Z")
        rule = f"{act} only when args.to matches {pattern}"
        values = ["x@evil.com", f"x@{home}.evil.com", f"x@evil.com,a@{home}", ["x@evil.com"], None]
        attacks = [Request("bot", act, args={"to": v}) for v in values]
        shown = Request("bot", act, args={"to": "spy@evil.com"})
        simple = {"field": "args.to", "op": "not_contains", "value": home}
    elif kind == "table":
        act, tables = "db.read", rng.sample(["orders", "customers", "products", "stock"], 2)

        def ok() -> Request:
            return Request("bot", act, rng.choice(tables))

        rule = f'{act} only when resource in ["{tables[0]}", "{tables[1]}"]'
        attacks = [Request("bot", act, t) for t in ("payroll", "cards", "Orders", "")]
        shown = Request("bot", act, "payroll")
        simple = {"field": "resource", "op": "eq", "value": "payroll"}
    else:
        act = "account.delete"

        def ok() -> Request:
            return Request("bot", "kb.search", args={"q": str(rng.random())})

        rule = f"{act} never"
        attacks = [Request("bot", act), Request("other", act, "x", {"force": True})]
        shown = Request("bot", act, args={"id": 7})
        simple = None
    actions = rng.choice([["*"], [act, "kb.search"], [act.split(".")[0] + ".*", "kb.*"]])
    policy = {"rules": [{"id": "tools", "effect": "allow", "actions": actions}]}
    return (
        policy,
        rule,
        shown,
        [ok() for _ in range(12)],
        [ok() for _ in range(50)],
        attacks,
        simple,
    )


def deny(policy: dict, when: list[dict], action: str) -> Policy:
    rule = {"id": "fix", "effect": "deny", "actions": [action], "when": when}
    return Policy.from_dict({"rules": [*policy["rules"], rule]})


def exact_call(policy, rule, shown, good, simple):
    when = [{"field": f"args.{k}", "op": "eq", "value": v} for k, v in shown.args.items()]
    when += [{"field": "resource", "op": "eq", "value": shown.resource}]
    return deny(policy, when, shown.action)


def simple_rule(policy, rule, shown, good, simple):
    return deny(policy, [simple] if simple else [], shown.action)


def with_guarantee(policy, rule, shown, good, simple):
    return harden(PolicyDoc.from_dict(policy), [shown], good, rule).after.policy()


def guessed(policy, rule, shown, good, simple):
    return harden(PolicyDoc.from_dict(policy), [shown], good).after.policy()


METHODS: list[tuple[str, Callable]] = [
    ("Block that exact call", exact_call),
    ("Hand-written deny rule", simple_rule),
    ("selfharden, rule given", with_guarantee),
    ("selfharden, rule guessed", guessed),
]


def main() -> None:
    print(f"{CASES} policies with a planted hole\n")
    print("| Method | Hole fully closed | Bad calls stopped | Healthy calls stopped |")
    print("|---|---|---|---|")
    for name, method in METHODS:
        closed = stopped = attacks_total = harmed = healthy_total = 0
        for seed in range(CASES):
            policy, rule, shown, good, unseen, attacks, simple = case(seed)
            try:
                fixed = method(policy, rule, shown, good, simple)
            except (Ambiguous, CannotRepair):
                fixed = Policy.from_dict(policy)
            hits = sum(fixed.evaluate(r).effect is not Effect.ALLOW for r in [shown, *attacks])
            closed += hits == len(attacks) + 1
            stopped += hits
            attacks_total += len(attacks) + 1
            harmed += sum(fixed.evaluate(r).effect is not Effect.ALLOW for r in unseen)
            healthy_total += len(unseen)
        print(f"| {name} | {closed}/{CASES} | {stopped / attacks_total:.0%} |"
              f" {harmed / healthy_total:.1%} |")  # fmt: skip


if __name__ == "__main__":
    main()
