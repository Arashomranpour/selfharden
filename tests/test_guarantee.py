import pytest
from agentguard_policy import Policy

from selfharden import Guarantee, prove_guarantee, prove_not_looser, prove_unchanged

LIMIT = Guarantee.parse("pay only when args.amount <= 100")


def policy(*rules, default="deny"):
    rules = [{"id": f"r{i}", "effect": "allow", "actions": "pay", **r} for i, r in enumerate(rules)]
    return Policy.from_dict({"rules": rules, "default": default})


def when(op, value=None, field="args.amount"):
    return {"when": [{"field": field, "op": op, **({} if value is None else {"value": value})}]}


@pytest.mark.parametrize(
    "text",
    [
        "pay only when args.amount <= 100",
        'pay, pay.fast only when args.amount < 1.5 and args.currency == "EUR"',
        'mail only when args.to matches "^[^@\\\\s]+@(a\\\\.com|b\\\\.com)\\\\Z"',
        'db.read only when resource in ["orders", "cust and omers"]',
        "pay only when args.ticket exists and context.user != null",
        "account.delete never",
    ],
)
def test_text_round_trip(text):
    g = Guarantee.parse(text)
    assert str(g) == text and Guarantee.parse(str(g)) == g


@pytest.mark.parametrize(
    "text",
    ["", "pay", "pay only when", "pay only when args.x <= EUR", "pay only when args.x ~ 1",
     "pay* never", "pay only when args.x <= \"5\"", "pay only when args.x matches \"(\"",
     "pay only when args.x < 1 or args.y < 1", " never", "pay only when foo.x < 1"],
)  # fmt: skip
def test_bad_text_is_refused(text):
    with pytest.raises(ValueError):
        Guarantee.parse(text)


def test_proves_a_tight_policy():
    assert prove_guarantee(policy(when("lte", 100)), LIMIT).proved
    assert prove_guarantee(policy(when("lt", 50)), LIMIT).proved
    assert prove_guarantee(policy({}), LIMIT).status == "broken"
    assert prove_guarantee(policy({"actions": "p*"} | when("lte", 101)), LIMIT).status == "broken"


def test_finds_the_text_and_missing_number_bypass():
    """Blocking "more than 100" looks right, but "480" as text is not more than 100."""
    naive = policy({}, {"effect": "deny"} | when("gt", 100))
    verdict = prove_guarantee(naive, LIMIT)
    call = verdict.counterexample
    assert verdict.status == "broken" and naive.evaluate(call).effect.value == "allow"
    assert not isinstance(call.args.get("amount"), int) or isinstance(call.args["amount"], bool)


def test_default_allow_and_roles_and_wildcards():
    assert not prove_guarantee(policy(default="allow"), LIMIT).proved
    never = Guarantee.parse("pay never")
    blocked = policy({"actions": "*"}, {"effect": "deny", "actions": "p?y"})
    assert prove_guarantee(blocked, never).proved
    only_bob = policy({"actions": "*"}, {"effect": "deny", "agents": "bob"})
    assert prove_guarantee(only_bob, never).counterexample.agent != "bob"


def test_unsupported_regex_can_still_prove_but_never_lies():
    fancy = r"^(?=.*@)\w+@example\.com$"
    g = Guarantee.parse('pay only when args.to matches "' + fancy.replace("\\", "\\\\") + '"')
    assert prove_guarantee(policy(when("matches", fancy, "args.to")), g).proved
    other = prove_guarantee(policy(when("matches", r"^\w+$", "args.to")), g)
    assert not other.proved


def test_dollar_accepts_a_trailing_newline():
    g = Guarantee.parse('pay only when args.to matches "@a\\\\.com\\\\Z"')
    verdict = prove_guarantee(policy(when("matches", r"@a\.com$", "args.to")), g)
    assert verdict.status == "broken" and verdict.counterexample.args["to"].endswith("@a.com\n")


def test_comparisons():
    loose, tight = policy({}), policy(when("lte", 100))
    assert prove_not_looser(loose, tight).proved
    assert prove_not_looser(tight, loose).status == "broken"
    assert prove_unchanged(loose, tight, LIMIT).proved
    assert prove_unchanged(loose, policy(when("lte", 90)), LIMIT).status == "broken"


def test_contradicting_fields_are_not_reported_as_real():
    g = Guarantee.parse("pay only when args.a missing")
    impossible = policy({"when": [
        {"field": "args.a", "op": "eq", "value": 1}, {"field": "args.a.b", "op": "eq", "value": 1},
    ]})  # fmt: skip
    assert prove_guarantee(impossible, g).status == "unknown"


def test_many_patterns_on_one_text_are_still_decided():
    both = {"when": [
        {"field": "args.to", "op": "matches", "value": "^[a-z]+@"},
        {"field": "args.to", "op": "matches", "value": r"@a\.com$"},
        {"field": "args.to", "op": "matches", "value": r"^[^\n]*\Z"},
    ]}  # fmt: skip
    g = Guarantee.parse('pay only when args.to matches "@a\\\\.com\\\\Z"')
    assert prove_guarantee(policy(both), g).proved
    both["when"].pop()
    assert prove_guarantee(policy(both), g).status == "broken"
