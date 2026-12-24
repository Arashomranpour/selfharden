"""Edits to a policy file that enforce a guarantee. Comments in TOML files survive."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any

import tomlkit
from agentguard_policy import Effect, Policy

from .guarantee import Guarantee, condition_dict, negate


class CannotRepair(ValueError):
    """No edit was found that provably enforces the guarantee."""


@dataclass
class PolicyDoc:
    """A policy file as text, plus its parsed form."""

    text: str
    format: str = "toml"

    @classmethod
    def read(cls, path: str | Path) -> PolicyDoc:
        p = Path(path)
        fmt = p.suffix.lower().lstrip(".")
        if fmt not in ("toml", "json"):
            raise ValueError(f"cannot edit {p.name}: only .toml and .json policies are supported")
        return cls(p.read_text(encoding="utf-8"), fmt)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PolicyDoc:
        return cls(json.dumps(data, indent=2, ensure_ascii=False) + "\n", "json")

    def data(self) -> Any:
        return tomlkit.parse(self.text) if self.format == "toml" else json.loads(self.text)

    def policy(self) -> Policy:
        data = self.data()
        return Policy.from_dict(data.unwrap() if self.format == "toml" else data)

    def replaced(self, data: Any) -> PolicyDoc:
        if self.format == "toml":
            return PolicyDoc(tomlkit.dumps(data), "toml")
        return PolicyDoc(json.dumps(data, indent=2, ensure_ascii=False) + "\n", "json")


@dataclass(frozen=True)
class Repair:
    doc: PolicyDoc
    edits: tuple[str, ...]


def repairs(doc: PolicyDoc, g: Guarantee) -> Iterator[Repair]:
    """Possible repairs, smallest first. None is trusted: the caller proves each one."""
    yield _apply(doc, g, tighten=False)
    if not g.never:
        yield _apply(doc, g, tighten=True)


def _apply(doc: PolicyDoc, g: Guarantee, *, tighten: bool) -> Repair:
    data = doc.data()
    policy = doc.policy()
    rules = data["rules"] if "rules" in data else []
    # Raw rules line up with the parsed ones, which carry defaults and generated ids.
    pairs = [
        (raw, rule)
        for raw, rule in zip(list(rules), policy.rules, strict=True)
        if rule.effect is Effect.ALLOW and _covered(rule.actions, g)
    ]
    ids = {r.id for r in policy.rules}
    new: list[dict[str, Any]] = []
    edits: list[str] = []

    def add(rule: dict[str, Any], base: str, what: str) -> None:
        name, n = base, 2
        while name in ids:
            name, n = f"{base}-{n}", n + 1
        ids.add(name)
        new.append({"id": name, **rule})
        edits.append(f"add rule `{name}`: {what}")

    reason = f"selfharden: {g}"
    opposites = [None] if g.never else [o for c in g.only_when if (o := negate(c))]
    slug = "-".join(g.actions).replace(".", "-")
    if g.otherwise == "require_approval" and policy.default is Effect.DENY:
        # Only where a rule allowed the call: a call that was refused must stay refused.
        for raw, rule in pairs:
            for o in opposites:
                scoped = _scoped(raw, rule.actions, g)
                scoped.pop("rate_limit", None)
                scoped |= {"effect": "require_approval", "reason": reason}
                if o:
                    scoped["when"] = [*_when(raw), condition_dict(o)]
                add(scoped, f"{rule.id}-approval", "ask a human for these calls")
    elif not (tighten and policy.default is Effect.DENY):  # else the default already refuses
        for o in opposites:
            blocked: dict[str, Any] = {"effect": g.otherwise, "actions": list(g.actions)}
            if o:
                blocked["when"] = [condition_dict(o)]
            add(blocked | {"reason": reason}, f"{slug}-guard", f"{g.otherwise} these calls")

    if tighten:
        for raw, rule in pairs:
            missing = [condition_dict(c) for c in g.only_when if c not in rule.when]
            if not missing:
                continue
            if all(a in g.actions for a in rule.actions):
                _set(doc, raw, "when", [*_when(raw), *missing])
                edits.append(f"tighten rule `{rule.id}`: only allow when the guarantee holds")
                continue
            if rule.rate_limit:
                raise CannotRepair(
                    f"rule {rule.id!r} has a rate limit shared by several actions; splitting it "
                    "would give each part its own quota. Give the guarded action its own rule first"
                )
            strict = _scoped(raw, rule.actions, g)
            strict["when"] = [*_when(raw), *missing]
            add(strict, f"{rule.id}-guarded", f"the part of `{rule.id}` the guarantee covers")
            others = [a for a in rule.actions if a not in g.actions]
            _set(doc, raw, "actions", others)
            if _covered(tuple(others), g):  # a pattern still matches the guarded action
                excluded = {"field": "action", "op": "not_in", "value": list(g.actions)}
                _set(doc, raw, "when", [*_when(raw), excluded])
            edits.append(f"narrow rule `{rule.id}`: no longer covers {', '.join(g.actions)}")

    if new and "rules" not in data:
        data["rules"] = tomlkit.aot() if doc.format == "toml" else []
        rules = data["rules"]
    for rule_data in new:
        rules.append(_table(rule_data) if doc.format == "toml" else rule_data)
    return Repair(doc.replaced(data), tuple(edits))


def _covered(patterns: tuple[str, ...], g: Guarantee) -> list[str]:
    return [a for a in g.actions if any(fnmatchcase(a, p) for p in patterns)]


def _plain(value: Any) -> Any:
    return copy.deepcopy(value.unwrap() if hasattr(value, "unwrap") else value)


def _scoped(raw: Any, actions: tuple[str, ...], g: Guarantee) -> dict[str, Any]:
    rule = _plain(raw)
    rule.pop("id", None)
    return {**rule, "actions": _covered(actions, g)}


def _when(raw: Any) -> list[dict[str, Any]]:
    when = _plain(raw.get("when", []))
    return [when] if isinstance(when, dict) else list(when)


def _set(doc: PolicyDoc, raw: Any, key: str, value: Any) -> None:
    raw[key] = _toml(value) if doc.format == "toml" else value


def _toml(value: Any) -> Any:
    if isinstance(value, dict):
        table = tomlkit.inline_table()
        for k, v in value.items():
            table[k] = _toml(v)
        return table
    if isinstance(value, list):
        array = tomlkit.array()
        for v in value:
            array.append(_toml(v))
        return array.multiline(len(value) > 1 and isinstance(value[0], dict))
    return tomlkit.item(value)


def _table(rule: dict[str, Any]) -> Any:
    table = tomlkit.table()
    table.trivia.indent = "\n"  # a blank line before the new rule
    for k, v in rule.items():
        table[k] = _toml(v)
    return table
