# selfharden

<!-- mcp-name: io.github.Arashomranpour/selfharden -->

[![CI](https://github.com/Arashomranpour/selfharden/actions/workflows/ci.yml/badge.svg)](https://github.com/Arashomranpour/selfharden/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/selfharden?cacheSeconds=3600&label=pypi)](https://pypi.org/project/selfharden/)
[![Python](https://img.shields.io/pypi/pyversions/selfharden?cacheSeconds=3600&label=python)](https://pypi.org/project/selfharden/)
[![MCP Registry](https://img.shields.io/badge/MCP%20Registry-io.github.Arashomranpour%2Fselfharden-blue)](https://registry.modelcontextprotocol.io/?q=io.github.Arashomranpour/selfharden)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

**Turn an AI agent failure into a policy rule that is mathematically proved to stop it.**

Your agent refunded 480 EUR because a document told it to. So you add a rule: block refunds over 100. Is the hole closed? No:

```console
$ selfharden prove policy.toml "issue_refund only when args.amount_eur <= 100"
BROKEN: issue_refund only when args.amount_eur <= 100
the policy allows: issue_refund {}
```

A call without an amount is not "over 100". Neither is the text `"480"`. selfharden finds such gaps with the [Z3](https://github.com/Z3Prover/z3) solver, repairs the policy, and proves the repair for **every possible call**, not just for the ones you tested.

It works on [AgentGuard](https://github.com/Arashomranpour/AgentGuard) policies, which decide in the tool layer what an agent may do.

## Install

```bash
pip install selfharden
```

Python 3.10 or newer.

## Use it

Say what must always hold, and let selfharden change the policy:

```bash
selfharden harden policy.toml --guarantee "issue_refund only when args.amount_eur <= 100" --ask-human
```

```diff
 id = "refunds"  # the prompt says "never over 100 EUR", but nothing enforces it
 effect = "allow"
 actions = ["issue_refund"]
+when = [{field = "args.amount_eur", op = "lte", value = 100}]
+
+[[rules]]
+id = "refunds-approval"
+effect = "require_approval"
+actions = ["issue_refund"]
+reason = "selfharden: issue_refund only when args.amount_eur <= 100"
+when = [{field = "args.amount_eur", op = "gt", value = 100}]
```

Three things are proved before you see a result:

1. The guarantee holds for every possible call.
2. No call gets more permission than before.
3. Every call the guarantee does not forbid is decided exactly as before.

If they cannot all be proved, you get an error with the call that is still open, never an unproved policy. Nothing is written without `--write`. Then:

- `--report pr.md` writes the text for a pull request.
- `--pytest tests` adds a test that proves the guarantee again in CI, so a later policy edit cannot reopen the hole.

### From recorded runs

Give it bad and healthy calls. Without `--guarantee` it guesses a rule from them:

```bash
selfharden harden policy.toml --bad failing.json --action issue_refund --good ~/.agentguard/guard.db
```

It reads chat histories (OpenAI or Anthropic), [agentshrink](https://github.com/Arashomranpour/agentshrink) cases, [AgentTrace](https://github.com/Arashomranpour/AgentTrace) databases, AgentGuard audit logs, and JSONL files with one `{"agent", "action", "resource", "args", "context"}` per line.

A guess is only a guess. The proof shows that the policy enforces the rule, not that the rule is right, so the report asks you to check it. If several rules fit the examples, selfharden lists them and stops.

### Python

```python
from selfharden import harden

result = harden(
    "policy.toml",
    guarantee="issue_refund only when args.amount_eur <= 100",
    otherwise="require_approval",
)
print(result.report())
result.after.text       # the new policy
```

`python examples/refund_agent.py` runs the whole loop with a simulated agent: the attack works, the policy is repaired, the same attack stops at a human.

### Guarantees

```text
payments.refund only when args.amount <= 100 and args.currency == "EUR"
email.send only when args.to matches "^[^@\\s]+@shop\\.com\\Z"
db.read only when resource in ["orders", "customers"]
account.delete never
```

Fields and operators are those of AgentGuard conditions (`<=`, `<`, `>=`, `>`, `==`, `!=` are short forms). Values are JSON. Write what is *allowed*, not what is bad: everything else, including wrong types and missing values, is then covered.

## Benchmark

60 generated policies with a known hole. Each method sees one bad call and 12 healthy ones, and is then scored by AgentGuard itself on calls it did not see.

| Method | Hole fully closed | Bad calls stopped | Healthy calls stopped |
|---|---|---|---|
| Block that exact call | 0/60 | 22% | 0.0% |
| Hand-written deny rule | 15/60 | 52% | 0.0% |
| selfharden, rule given | 60/60 | 100% | 0.0% |
| selfharden, rule guessed | 60/60 | 100% | 1.9% |

"Rule guessed" stops some healthy calls because it only allows what it has seen, such as refunds up to the largest healthy one. These are synthetic cases with one hole each, not real incidents. Reproduce with `python benchmarks/planted_holes.py`.

## MCP server

Listed in the [MCP Registry](https://registry.modelcontextprotocol.io/?q=io.github.Arashomranpour/selfharden) as `io.github.Arashomranpour/selfharden`.

```json
{
  "mcpServers": {
    "selfharden": { "command": "uvx", "args": ["selfharden", "mcp"] }
  }
}
```

Tools: `prove_policy`, `suggest_guarantee`, `harden_policy`. They take and return text and never touch files.

## What the proofs do not cover

- **Tools that are not behind AgentGuard.** A policy only controls calls that go through it.
- **What the model says or decides.** Only which tool calls are allowed.
- **Rate limits.** They are ignored, which is safe for the guarantee: they only ever refuse calls.
- **Values that are not JSON types**, such as `Decimal` objects.
- **Bugs in the model of AgentGuard.** The proofs are about a Z3 model of its decision rules. The test suite compares that model with AgentGuard for every operator on many kinds of values and on 1,600 random policies and calls, and every counterexample and repair is replayed through AgentGuard.

Regular expressions with `\d`, `\w`, lookaheads or flags are not modelled in detail. Proofs that need their details end as "unknown", which counts as not proved. TOML and JSON policies can be repaired; YAML cannot. Policies with `default = "allow"` usually cannot be repaired, because unexpected values fall through.

## Related work

Research has explored synthesising agent guardrails from failures, for example [this paper](https://arxiv.org/html/2608.27990). selfharden is a small tool for one policy format.

## Related tools

More open-source MCP servers for reliable AI agents:

- [AgentTrace](https://github.com/Arashomranpour/AgentTrace) records what an agent did: LLM calls, tools, errors, latency and tokens.
- [agentshrink](https://github.com/Arashomranpour/agentshrink) reduces a failing run to the few steps that cause the failure.
- [AgentGuard](https://github.com/Arashomranpour/AgentGuard) allows, denies or asks a human for every tool call.
- [VerifierMCP](https://github.com/Arashomranpour/Verifier_MCP) lets a model check its math, code, SQL, JSON and regex.

## Development

```bash
pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy && pytest
```

MIT License. Made by Alex Omra.
