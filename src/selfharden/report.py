"""The text a human reads before accepting a policy change."""

from __future__ import annotations

from .harden import HardenResult, show


def render(result: HardenResult, name: str) -> str:
    g = result.guarantee
    out = [f"# Policy change for `{', '.join(g.actions)}`", "", f"**Guarantee:** `{g}`", ""]
    if result.learned:
        out += [
            f"> **Please check this rule.** Nobody wrote it down: it was guessed because "
            f"{result.learned.why} ({result.learned.support} healthy calls looked at). "
            "The proofs below show that the policy enforces the rule, not that the rule is right.",
            "",
        ]
    if not result.changed:
        out += ["The policy already enforces this for every possible call. Nothing to change.", ""]
    else:
        out += ["## Changes", ""] + [f"- {e}" for e in result.edits]
        out += ["", "```diff", result.diff(name), "```", ""]
    out += ["## Proved for every possible call", ""] + [f"- {p.claim}" for p in result.proofs]
    if result.attempts:
        out += ["", "## Simpler changes that were not enough", ""]
        for a in result.attempts:
            why = f"`{show(a.verdict.counterexample)}`" if a.verdict.counterexample else (
                a.verdict.detail)  # fmt: skip
            out.append(f"- {'; '.join(a.edits) or 'no edit'}. Still open: {why}")
    if result.bad or result.good:
        out += ["", "## Replayed through AgentGuard", ""]
        out.append(f"- {len(result.bad)} bad call(s): none is allowed")
        out.append(f"- {len(result.good)} healthy call(s): all decided as before")
    out += [
        "",
        "Not covered by the proofs: rate limits, tools that are not behind AgentGuard, and "
        "argument values that are not JSON types.",
        "",
    ]
    return "\n".join(out)
