"""The proofs are only worth something if the Z3 model decides like AgentGuard does.

These tests compare the two on random policies and random calls.
"""

import math
from fnmatch import fnmatchcase

import pytest
import z3
from agentguard_policy import Condition, Effect, Policy, Request
from agentguard_policy.policy import _MISSING, check_condition, resolve_field
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from selfharden.encode import Encoder, Unsupported, V, one_of, real, text

NAMES = ["pay", "pay.refund", "db.read", "x", ""]
GLOBS = ["*", "pay*", "*.read", "?", "[px]*", "[!p]*", "pay.refund", "db.?ead", "[", "a[b"]
TEXTS = ["", "a", "EUR", "a@example.com", "a@example.com\n", "480", "é\\u{41}", "x\ny", "true"]
REGEXES = ["", "^a", "@example\\.com$", r"@example\.com\Z", "[a-z]+", "[^a]", "a|E", "^(a|x)?$",
           r"\d+", "(?i)eur", "a{2,3}", "^.*$", r"\bEUR\b", "(?=a)"]  # fmt: skip
SCALARS = st.one_of(
    st.sampled_from(TEXTS), st.integers(-3, 3), st.sampled_from([0.5, 100, 1e300]),
    st.booleans(), st.none(),
)  # fmt: skip
VALUES = st.one_of(
    SCALARS, st.sampled_from([math.nan, math.inf, -math.inf]), st.lists(SCALARS, max_size=2)
)
PATHS = ["args.a", "args.b.c", "context.k", "agent", "resource", "agent.z", "args"]
FIELDS = st.sampled_from(PATHS)


@st.composite
def conditions(draw):
    op = draw(st.sampled_from(["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains",
                               "not_contains", "matches", "exists", "missing"]))  # fmt: skip
    out = {"field": draw(FIELDS), "op": op}
    if op in ("gt", "gte", "lt", "lte"):
        out["value"] = draw(st.sampled_from([0, 1, 0.5, 100, -2]))
    elif op in ("in", "not_in"):
        out["value"] = draw(st.lists(SCALARS, max_size=3))
    elif op == "matches":
        out["value"] = draw(st.sampled_from(REGEXES))
    elif op not in ("exists", "missing"):
        out["value"] = draw(SCALARS)
    return out


RULES = st.fixed_dictionaries(
    {
        "effect": st.sampled_from([e.value for e in Effect]),
        "actions": st.lists(st.sampled_from(GLOBS), min_size=1, max_size=2),
        "agents": st.lists(
            st.sampled_from([*GLOBS, "role:r", "role:nope"]), min_size=1, max_size=2
        ),
        "resources": st.lists(st.sampled_from(GLOBS), min_size=1, max_size=2),
        "when": st.lists(conditions(), max_size=2),
    }
)


@st.composite
def requests(draw):
    args = draw(st.dictionaries(st.just("a"), VALUES))
    args |= draw(st.dictionaries(st.just("b"), st.dictionaries(st.just("c"), VALUES)))
    return Request(
        draw(st.sampled_from(NAMES)), draw(st.sampled_from(NAMES)),
        draw(st.sampled_from([*NAMES, *TEXTS])), args,
        draw(st.dictionaries(st.just("k"), VALUES)),
    )  # fmt: skip


def as_z3(value):
    if value is _MISSING:
        return V.missing
    if value is None:
        return V.none
    if isinstance(value, bool):
        return V.boolean(value)
    if isinstance(value, str):
        return V.text(text(value))
    if isinstance(value, (int, float)):
        if math.isnan(value):
            return V.nan
        if math.isinf(value):
            return V.pinf if value > 0 else V.ninf
        return V.num(real(value))
    return V.container(0)


def possible_ranks(policy, request):
    enc = Encoder()
    rank = enc.rank(policy)
    solver = z3.Solver()
    solver.add(*enc.constraints())
    for name in ("agent", "action", "resource"):
        solver.add(getattr(enc, name) == text(getattr(request, name)))
    for path, var in enc.fields.items():
        solver.add(var == as_z3(resolve_field(path, request)))
    return {r for r in range(3) if solver.check(rank == r) != z3.unsat}


def holds(formula, enc, request):
    """The answers the model allows for one concrete call."""
    pairs = [(getattr(enc, n), text(getattr(request, n))) for n in ("agent", "action", "resource")]
    pairs += [(var, as_z3(resolve_field(path, request))) for path, var in enc.fields.items()]
    value = z3.simplify(z3.substitute(formula, *pairs))
    if z3.is_true(value) or z3.is_false(value):
        return {z3.is_true(value)}
    solver = z3.Solver()
    solver.add(value)
    can_be_true = solver.check() != z3.unsat
    solver = z3.Solver()
    solver.add(z3.Not(value))
    return {b for b, ok in ((True, can_be_true), (False, solver.check() != z3.unsat)) if ok}


ACTUAL = [_MISSING, None, True, False, 0, 1, -1, 2, 0.5, 1.0, 100, 100.5, math.nan, math.inf,
          -math.inf, *TEXTS, "aa", "E", "1", [], ["a"], [1], {"a": 1}]  # fmt: skip
EXPECTED = [None, True, False, 0, 1, 0.5, 100, 1.0, math.inf, "", "a", "EUR", "480", "1"]


@pytest.mark.parametrize("op", ["eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in", "contains",
                                "not_contains", "matches", "exists", "missing"])  # fmt: skip
def test_every_operator_on_every_kind_of_value(op):
    if op in ("in", "not_in"):
        values = [(), *[(v,) for v in EXPECTED], (1, "a", None), ("EUR", True)]
    elif op == "matches":
        values = REGEXES
    elif op in ("gt", "gte", "lt", "lte"):
        values = [v for v in EXPECTED if type(v) in (int, float) and v != math.inf]
    else:
        values = [None] if op in ("exists", "missing") else EXPECTED
    for value in values:
        condition = Condition("args.a", op, value)
        for actual in ACTUAL:
            enc = Encoder()
            formula = enc.condition(condition)
            request = Request("", "", "", {} if actual is _MISSING else {"a": actual})
            real_answer = check_condition(condition, request)[0]
            answers = holds(formula, enc, request)
            vague = (op == "matches" and value in OPAQUE and isinstance(actual, str)) or (
                "contains" in op and isinstance(actual, (list, dict))
            )
            assert answers == {real_answer} or (vague and real_answer in answers), (
                f"{condition} on {actual!r}: AgentGuard says {real_answer}, the model {answers}"
            )


def test_every_pattern_on_every_name():
    names = [*NAMES, *TEXTS, "[", "a[b", "a", "p", "db.\nead", "PAY"]
    for pattern in GLOBS:
        for name in names:
            enc = Encoder()
            answers = holds(one_of(enc.agent, [pattern]), enc, Request(name, "", ""))
            assert answers == {fnmatchcase(name, pattern)}, (pattern, name)


OPAQUE = (r"\d+", "(?i)eur", r"\bEUR\b", "(?=a)")


@pytest.mark.parametrize("part", range(4))  # so that parts can run in parallel
@settings(max_examples=400, deadline=None, suppress_health_check=list(HealthCheck))
@given(st.lists(RULES, max_size=3), st.sampled_from([e.value for e in Effect]), requests())
def test_model_agrees_with_agentguard(part, rules, default, request):
    rules = [{"id": f"r{i}", **r} for i, r in enumerate(rules)]
    policy = Policy.from_dict({"rules": rules, "roles": {"r": ["pay*"]}, "default": default})
    ranks = possible_ranks(policy, request)
    assert policy.evaluate(request).effect.rank in ranks
    exact = not any(
        c["op"] in ("contains", "not_contains") or c.get("value") in OPAQUE
        for r in rules for c in r["when"]
    )  # fmt: skip
    if exact:
        assert len(ranks) == 1


@pytest.mark.parametrize(
    "s", [*TEXTS, "\\", "\n", "\\u{41}", "سلام", "\U0001f600", "\x00", "\\u{5c}u{41}"]
)
def test_text_survives_the_round_trip(s):
    enc = Encoder()
    solver = z3.Solver()
    solver.add(enc.agent == text(s))
    assert solver.check() == z3.sat
    assert enc.request(solver.model()).agent == s


@pytest.mark.parametrize("value", [math.nan, [["x"]], {"a": 1}])
def test_unmodelled_values_are_refused(value):
    op = "in" if isinstance(value, list) else "eq"
    with pytest.raises(Unsupported):
        Encoder().condition(Condition("args.a", op, value))
