"""MCP server. Everything goes in and out as text: it reads and writes no files."""

from __future__ import annotations

from typing import Any

from agentguard_policy import AgentGuardError
from mcp.server.fastmcp import FastMCP

from .calls import request
from .guarantee import Guarantee
from .harden import harden, show
from .learn import suggest
from .prove import prove_guarantee
from .repair import PolicyDoc

INSTRUCTIONS = """selfharden proves things about AgentGuard policies and proposes repairs.
A guarantee is written as 'payments.refund only when args.amount <= 100' or
'account.delete never'; values are JSON. Use prove_policy to check one, suggest_guarantee
to guess one from examples, harden_policy to get a policy that provably enforces it.
Nothing is written to disk: show the diff to the user and let them decide.
A guessed guarantee must be confirmed by the user before it is used."""


def build() -> FastMCP:
    server = FastMCP("selfharden", instructions=INSTRUCTIONS)

    def guarded(work: Any) -> dict[str, Any]:
        try:
            return {"ok": True, **work()}
        except (ValueError, AgentGuardError) as e:
            return {"ok": False, "error": str(e)}

    @server.tool()
    def prove_policy(policy: str, guarantee: str, format: str = "toml") -> dict[str, Any]:
        """Prove that an AgentGuard policy (TOML or JSON text) enforces a guarantee for every
        possible call, or return a call that breaks it."""

        def work() -> dict[str, Any]:
            verdict = prove_guarantee(PolicyDoc(policy, format).policy(),
                                      Guarantee.parse(guarantee))  # fmt: skip
            example = verdict.counterexample
            return {
                "status": verdict.status,
                "allowed_call": show(example) if example else None,
                "detail": verdict.detail,
            }

        return guarded(work)

    @server.tool()
    def suggest_guarantee(
        bad_calls: list[dict[str, Any]], good_calls: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Guess guarantees that forbid the bad calls and none of the good ones. A call is
        {"agent", "action", "resource", "args", "context"}; only "action" is required."""

        def work() -> dict[str, Any]:
            options = suggest([request(c) for c in bad_calls], [request(c) for c in good_calls])
            return {
                "suggestions": [
                    {"guarantee": str(o.guarantee), "why": o.why, "healthy_calls": o.support}
                    for o in options
                ]
            }

        return guarded(work)

    @server.tool()
    def harden_policy(
        policy: str,
        guarantee: str,
        format: str = "toml",
        ask_human: bool = False,
        good_calls: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """Propose a policy that provably enforces the guarantee and changes nothing else.
        Returns the new policy text and a report with the diff. Writes nothing."""

        def work() -> dict[str, Any]:
            result = harden(
                PolicyDoc(policy, format), (), [request(c) for c in good_calls or []], guarantee,
                otherwise="require_approval" if ask_human else "deny",
            )  # fmt: skip
            return {
                "changed": result.changed,
                "policy": result.after.text,
                "report": result.report(),
            }

        return guarded(work)

    return server
