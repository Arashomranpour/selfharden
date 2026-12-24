import asyncio
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from agentguard_policy import Guard, Request
from agenttrace import AgentTrace
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from selfharden import Guarantee, assert_holds, export_pytest, load_calls
from selfharden.cli import main

POLICY = Path(__file__).parent.parent / "examples" / "support_policy.toml"
G = "issue_refund only when args.amount_eur <= 100"


@pytest.fixture
def project(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    shutil.copy(POLICY, "policy.toml")
    bad = [{"agent": "s", "action": "issue_refund", "args": {"amount_eur": 480}}]
    good = [{"agent": "s", "action": "issue_refund", "args": {"amount_eur": a}} for a in (5, 90)]
    Path("bad.jsonl").write_text("\n".join(map(json.dumps, bad)))
    Path("good.jsonl").write_text("\n".join(map(json.dumps, good)) + "\n")
    return tmp_path


def test_cli(project, capsys):
    before = Path("policy.toml").read_text()
    assert main(["prove", "policy.toml", G]) == 1
    assert "the policy allows" in capsys.readouterr().out
    files = ["--bad", "bad.jsonl", "--good", "good.jsonl"]
    assert main(["suggest", *files]) == 0
    assert "issue_refund only when args.amount_eur <= 90" in capsys.readouterr().out
    assert main(["harden", "policy.toml", *files, "--guarantee", G]) == 0
    assert Path("policy.toml").read_text() == before  # nothing written without --write
    assert main(["harden", "policy.toml", *files, "--guarantee", G, "--ask-human", "--write",
                 "--pytest", "tests", "--report", "r.md"]) == 0  # fmt: skip
    assert main(["prove", "policy.toml", G]) == 0
    assert "Proved for every possible call" in Path("r.md").read_text()
    assert main(["prove", "missing.toml", G]) == 2
    assert main(["prove", "policy.toml", "nonsense"]) == 2


def test_exported_test_catches_a_later_edit(project):
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "t"]
    export_pytest("policy.toml", Guarantee.parse(G), "t")
    failed = subprocess.run(cmd, capture_output=True, text=True)
    assert failed.returncode == 1 and "not enforced" in failed.stdout
    main(["harden", "policy.toml", "--guarantee", G, "--write"])
    assert subprocess.run(cmd, capture_output=True).returncode == 0
    with pytest.raises(FileExistsError):
        export_pytest("policy.toml", Guarantee.parse("issue_refund never"), "t")


def test_assert_holds(project):
    with pytest.raises(AssertionError, match="allows issue_refund"):
        assert_holds("policy.toml", G)


def test_calls_from_agentguard_audit_log(tmp_path):
    db = tmp_path / "guard.db"
    guard = Guard(str(POLICY), db=str(db))
    guard.check(agent="s", action="issue_refund", args={"amount_eur": 5}, context={"u": 1})
    guard.check(agent="s", action="unknown")
    assert load_calls(db) == [Request("s", "issue_refund", "", {"amount_eur": 5}, {"u": 1})]


def test_calls_from_agenttrace(tmp_path):
    db = tmp_path / "t.db"
    tracer = AgentTrace("shop", store=str(db))
    with tracer.trace("run", input="x"), tracer.tool("issue_refund", input={"amount_eur": 5}):
        pass
    tracer.shutdown()
    assert load_calls(db, agent="s") == [Request("s", "issue_refund", "", {"amount_eur": 5})]


def test_calls_from_chats_and_agentshrink_cases(tmp_path):
    fn = {"name": "f", "arguments": '{"x": 1}'}
    calls = [{"id": "1", "type": "function", "function": fn}]
    openai = {"role": "assistant", "content": None, "tool_calls": calls}
    anthropic = {"role": "assistant", "content": [
        {"type": "text", "text": "hi"},
        {"type": "tool_use", "id": "2", "name": "g", "input": {"y": 2}}]}  # fmt: skip
    chat = tmp_path / "chat.json"
    chat.write_text(json.dumps([{"role": "user", "content": "go"}, openai, anthropic]))
    want = [Request("", "f", "", {"x": 1}), Request("", "g", "", {"y": 2})]
    assert load_calls(chat) == want and load_calls(chat, actions=["g"]) == want[1:]
    tool = {"name": "g", "input": '{"y": 2}', "output": "z"}
    steps = [{"kind": "message", "data": openai}, {"kind": "tool", "data": tool}]
    chat.write_text(json.dumps({"version": 1, "steps": steps}))
    assert load_calls(chat) == want
    chat.write_text('[{"action": "f", "arg": {}}]')
    with pytest.raises(ValueError, match="action"):
        load_calls(chat)


def test_mcp_server_end_to_end(tmp_path):
    async def session():
        params = StdioServerParameters(command=sys.executable, args=["-m", "selfharden", "mcp"])
        async with stdio_client(params) as (read, write), ClientSession(read, write) as client:
            await client.initialize()
            names = {t.name for t in (await client.list_tools()).tools}
            assert names == {"prove_policy", "suggest_guarantee", "harden_policy"}

            async def call(name, **args):
                return json.loads((await client.call_tool(name, args)).content[0].text)

            text = POLICY.read_text(encoding="utf-8")
            broken = await call("prove_policy", policy=text, guarantee=G)
            assert broken["status"] == "broken" and broken["allowed_call"]
            fixed = await call("harden_policy", policy=text, guarantee=G, ask_human=True)
            assert fixed["ok"] and fixed["changed"]
            proved = await call("prove_policy", policy=fixed["policy"], guarantee=G)
            assert proved["status"] == "proved"
            assert not (await call("prove_policy", policy="[[", guarantee=G))["ok"]
            guess = await call("suggest_guarantee", bad_calls=[{"action": "x"}], good_calls=[])
            assert guess["suggestions"][0]["guarantee"] == "x never"

    asyncio.run(session())
