import json
import random

import pytest
import tomlkit
from agentguard_policy import Effect, Request

from selfharden import (
    Ambiguous,
    CannotRepair,
    Conflict,
    Guarantee,
    PolicyDoc,
    harden,
    prove_guarantee,
    suggest,
)

G = "pay only when args.amount <= 100"
TRICKS = [101, 1e9, "480", "5", None, True, float("nan"), float("inf"), [5], {"a": 5}]


def call(action="pay", resource="", agent="bot", **args):
    return Request(agent, action, resource, args)


def doc(*rules, **top):
    rules = [{"id": f"r{i}", "effect": "allow", "actions": ["pay"], **r}
             for i, r in enumerate(rules)]  # fmt: skip
    return {"rules": rules, **top}


def effects(result, *calls):
    return [result.after.policy().evaluate(c).effect.value for c in calls]


SHAPES = [
    [{}],
    [{"actions": ["pay", "read"]}],
    [{"actions": ["*"]}],
    [{"actions": ["p*", "read"]}, {"actions": ["pay"], "agents": ["boss"]}],
    [{"when": {"field": "args.cur", "op": "eq", "value": "EUR"}}, {"actions": ["read"]}],
    [{"rate_limit": {"max": 1, "per_seconds": 9}}],
    [
        {},
        {"effect": "deny", "agents": ["evil"]},
        {"effect": "require_approval", "resources": ["x"]},
    ],
]


@pytest.mark.parametrize("otherwise", ["deny", "require_approval"])
@pytest.mark.parametrize("default", ["deny", "require_approval"])
@pytest.mark.parametrize("shape", range(len(SHAPES)))
def test_repairs_every_policy_shape(shape, default, otherwise):
    before = doc(*SHAPES[shape], default=default)
    result = harden(before, guarantee=G, otherwise=otherwise)
    old, new = PolicyDoc.from_dict(before).policy(), result.after.policy()
    assert all(p.proved for p in result.proofs) and len(result.proofs) == 3
    rng = random.Random(shape)
    amounts = [*TRICKS, 100, 5, -1, 99.9]
    for _ in range(600):  # checked with AgentGuard alone, without Z3
        args = {"amount": rng.choice(amounts), "cur": rng.choice(["EUR", "USD"])}
        if rng.random() < 0.2:
            del args["amount"]
        r = Request(rng.choice(["bot", "boss", "evil"]), rng.choice(["pay", "read", "play"]),
                    rng.choice(["", "x"]), args)  # fmt: skip
        a, b = old.evaluate(r).effect, new.evaluate(r).effect
        assert b.rank >= a.rank
        if Guarantee.parse(G).forbids(r):
            assert b is not Effect.ALLOW
        else:
            assert a is b


def test_ask_human_does_not_open_what_was_closed():
    result = harden(doc({"agents": ["bot"]}), guarantee=G, otherwise="require_approval")
    assert effects(result, call(amount=480), call(amount=480, agent="stranger")) == [
        "require_approval", "deny",
    ]  # fmt: skip


def test_reports_why_the_simple_fix_failed():
    result = harden(doc({}), guarantee=G)
    assert len(result.attempts) == 1
    assert result.attempts[0].verdict.counterexample is not None
    assert "Simpler changes that were not enough" in result.report()


def test_simple_fix_is_used_when_it_is_enough():
    numeric = {"when": [{"field": "args.amount", "op": "gte", "value": 0}]}
    result = harden(doc(numeric), guarantee=G)
    assert not result.attempts and len(result.edits) == 1 and "guard" in result.edits[0]


def test_already_safe_policy_is_left_alone():
    safe = doc({"when": [{"field": "args.amount", "op": "lt", "value": 10}]})
    result = harden(safe, guarantee=G)
    assert not result.changed and "Nothing to change" in result.report()


def test_never():
    result = harden(doc({"actions": ["*"]}), [call("wipe")], [call("read")])
    assert str(result.guarantee) == "wipe never"
    assert effects(result, call("wipe"), call("read")) == ["deny", "allow"]
    asked = harden(doc({"actions": ["*"]}), guarantee="wipe never", otherwise="require_approval")
    assert effects(asked, call("wipe")) == ["require_approval"]


def test_refuses_what_it_cannot_prove():
    with pytest.raises(CannotRepair, match="default is 'allow'"):
        harden(doc(default="allow"), guarantee=G)
    shared = {"actions": ["pay", "read"], "rate_limit": {"max": 3, "per_seconds": 60}}
    with pytest.raises(CannotRepair, match="rate limit"):
        harden(doc(shared), guarantee=G)


def test_conflicts():
    with pytest.raises(Conflict, match="healthy"):
        harden(doc({}), good=[call(amount=300)], guarantee=G)
    with pytest.raises(Conflict, match="does not forbid"):
        harden(doc({}), bad=[call(amount=3)], guarantee=G)


def test_guessing():
    good = [call(amount=a, order_id=i) for i, a in enumerate((5, 20, 90))]
    result = harden(doc({}), [call(amount=480, order_id=99)], good)
    assert str(result.guarantee) == "pay only when args.amount <= 90"
    assert "Please check this rule" in result.report()
    with pytest.raises(Ambiguous) as info:
        harden(doc({}), [call(amount=480, items=50)], [call(amount=5, items=1)])
    assert len(info.value.options) == 2
    with pytest.raises(CannotRepair, match="separates"):
        harden(doc({}), [call(amount=5)], [call(amount=5)])


def test_guessing_email_domains():
    good = [call("mail", to=f"{n}@shop.com") for n in "abc"]
    (option,) = suggest([call("mail", to="x@evil.com")], good)
    result = harden(doc({"actions": ["mail"]}), guarantee=option.guarantee)
    tricks = ["x@evil.com", "a@shop.com.evil.com", "a@shop.com\n", "x@evil.com, a@shop.com",
              "a@shopXcom", ["a@shop.com"]]  # fmt: skip
    assert effects(result, *[call("mail", to=t) for t in tricks]) == ["deny"] * len(tricks)
    assert effects(result, call("mail", to="new.person@shop.com")) == ["allow"]


def test_guessing_resources():
    good = [call("db.read", r) for r in ("orders", "customers") * 2]
    (option,) = suggest([call("db.read", "payroll")], good)
    assert str(option.guarantee) == 'db.read only when resource in ["customers", "orders"]'


def test_toml_comments_survive_and_result_is_valid():
    text = """# top comment
version = 1

[[rules]]
id = "a"  # why
effect = "allow"
actions = ["pay"]
when = { field = "args.cur", op = "eq", value = "EUR" }

[roles]
staff = ["bot"]  # people
"""
    result = harden(PolicyDoc(text), guarantee=G, otherwise="require_approval")
    out = result.after.text
    assert all(c in out for c in ("# top comment", "# why", "# people"))
    data = tomlkit.parse(out).unwrap()
    assert data["roles"] == {"staff": ["bot"]} and len(data["rules"]) == 2
    assert [c["field"] for c in data["rules"][0]["when"]] == ["args.cur", "args.amount"]


@pytest.mark.parametrize("name", ['we"ird.täsk\\u{41}', "a b"])
def test_strange_names(name):
    g = Guarantee((name,), never=True)
    result = harden(json.loads(json.dumps(doc({"actions": ["*"]}))), guarantee=g)
    assert effects(result, call(name)) == ["deny"]
    assert prove_guarantee(result.after.policy(), g).proved
