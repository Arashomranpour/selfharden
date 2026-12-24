"""Command line: selfharden prove | suggest | harden | mcp."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from agentguard_policy import AgentGuardError, Request

from . import __version__
from .calls import load_calls
from .encode import Unsupported
from .export import export_pytest
from .guarantee import Guarantee
from .harden import harden, show
from .learn import suggest
from .prove import prove_guarantee
from .repair import PolicyDoc


def _load(paths: Sequence[str] | None, agent: str, actions: Sequence[str] = ()) -> list[Request]:
    return [c for p in paths or () for c in load_calls(p, agent=agent, actions=actions)]


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="selfharden", description=__doc__)
    p.add_argument("--version", action="version", version=f"selfharden {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("prove", help="prove that a policy enforces a guarantee")
    c.add_argument("policy")
    c.add_argument("guarantee", help="'payments.refund only when args.amount <= 100'")

    for name, text in (
        ("suggest", "guess guarantees from bad and healthy calls"),
        ("harden", "change a policy so that it provably enforces a guarantee"),
    ):
        c = sub.add_parser(name, help=text)
        if name == "harden":
            c.add_argument("policy")
            c.add_argument("--guarantee", help="what must hold; guessed from the calls if left out")
            c.add_argument("--ask-human", action="store_true",
                           help="send blocked calls to a human, not deny them")  # fmt: skip
            c.add_argument("--write", action="store_true", help="change the policy file")
            c.add_argument("--report", help="write a Markdown report, for a pull request")
            c.add_argument("--pytest", metavar="DIR", help="with --write: add a regression test")
        c.add_argument("--bad", action="append", required=name == "suggest",
                       help="file with calls that must not happen")  # fmt: skip
        c.add_argument("--good", action="append", help="file with calls from healthy runs")
        c.add_argument("--action", action="append", default=[],
                       help="use only these actions from the --bad files")  # fmt: skip
        c.add_argument("--agent", default="", help="agent name, for files that do not have one")

    sub.add_parser("mcp", help="run the MCP server (stdio)")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    """0: proved or done. 1: the policy breaks the guarantee. 2: could not do it."""
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
    parser = _parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "mcp":
            from .mcp_server import build

            build().run()
            return 0
        if args.command == "prove":
            return _prove(args)
        bad = _load(args.bad, args.agent, args.action)
        if args.bad and not bad:
            raise ValueError("the --bad files contain no matching calls")
        good = _load(args.good, args.agent)
        if args.command == "suggest":
            options = suggest(bad, good)
            for o in options:
                print(f"{o.guarantee}\n    {o.why} ({o.support} healthy calls)")
            if not options:
                print("no simple rule separates these calls", file=sys.stderr)
            return 0 if options else 2
        if args.pytest and not args.write:
            parser.error("--pytest needs --write: the test checks the policy file")
        return _harden(args, bad, good)
    except (ValueError, OSError, AgentGuardError, Unsupported) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2


def _prove(args: argparse.Namespace) -> int:
    g = Guarantee.parse(args.guarantee)
    verdict = prove_guarantee(PolicyDoc.read(args.policy).policy(), g)
    if verdict.proved:
        print(f"PROVED for every possible call: {g}")
        return 0
    if verdict.counterexample:
        print(f"BROKEN: {g}\nthe policy allows: {show(verdict.counterexample)}")
        return 1
    print(f"UNKNOWN: {g}\n{verdict.detail}")
    return 2


def _harden(args: argparse.Namespace, bad: list[Request], good: list[Request]) -> int:
    otherwise = "require_approval" if args.ask_human else "deny"
    result = harden(args.policy, bad, good, args.guarantee, otherwise=otherwise)
    report = result.report(Path(args.policy).name)
    print(report)
    if args.report:
        Path(args.report).write_text(report, encoding="utf-8")
    if args.write:
        if result.changed:
            with open(args.policy, "w", encoding="utf-8", newline="\n") as f:
                f.write(result.after.text)
        if args.pytest:
            print(f"wrote {export_pytest(args.policy, result.guarantee, args.pytest)}")
    elif result.changed:
        print("Nothing was written. Use --write to change the policy file.")
    return 0
