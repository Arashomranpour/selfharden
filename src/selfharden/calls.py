"""Read tool calls from the places where runs are recorded."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterable, Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from agentguard_policy import Request

_KEYS = {"agent", "action", "resource", "args", "context"}


def request(data: Mapping[str, Any], agent: str = "") -> Request:
    unknown = set(data) - _KEYS
    if unknown or not isinstance(data.get("action"), str):
        raise ValueError(f"a call needs 'action' and may have {sorted(_KEYS)}; got {dict(data)!r}")
    if not all(isinstance(data.get(k, {}), dict) for k in ("args", "context")):
        raise ValueError("'args' and 'context' must be objects")
    return Request(data.get("agent", agent), data["action"], data.get("resource", ""),
                   data.get("args", {}), data.get("context", {}))  # fmt: skip


def load_calls(path: str | Path, *, agent: str = "", actions: Iterable[str] = ()) -> list[Request]:
    """Calls from a file. The format is detected:

    - .jsonl: one {"agent", "action", "resource", "args", "context"} per line
    - .json: a list of those, a chat history (OpenAI or Anthropic), or an agentshrink case
    - .db: an AgentGuard audit log (only calls it allowed) or an AgentTrace database

    ``actions`` keeps only these. ``agent`` is used where the file does not name one.
    """
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"no such file: {p}")
    if p.suffix.lower() in (".db", ".sqlite"):
        calls = _from_db(p, agent)
    elif p.suffix.lower() == ".jsonl":
        lines = p.read_text(encoding="utf-8").splitlines()
        calls = [request(json.loads(line), agent) for line in lines if line.strip()]
    else:
        calls = from_json(json.loads(p.read_text(encoding="utf-8")), agent)
    wanted = set(actions)
    return [c for c in calls if not wanted or c.action in wanted]


def from_json(raw: Any, agent: str = "") -> list[Request]:
    if isinstance(raw, dict) and "steps" in raw:  # agentshrink case
        out: list[Request] = []
        for step in raw["steps"]:
            data = step["data"]
            if step["kind"] == "message":
                out += _from_message(data, agent)
            elif step["kind"] == "tool":
                out.append(Request(agent, data.get("name", ""), "", _args(data.get("input"))))
        return out
    if not isinstance(raw, list) or not all(isinstance(x, dict) for x in raw):
        raise ValueError("expected a list of calls, a chat history or an agentshrink case")
    if raw and all("role" in x for x in raw):
        return [call for message in raw for call in _from_message(message, agent)]
    return [request(x, agent) for x in raw]


def _from_message(message: Mapping[str, Any], agent: str) -> list[Request]:
    out = []
    for call in message.get("tool_calls") or []:
        fn = call.get("function", {})
        out.append(Request(agent, fn.get("name", ""), "", _args(fn.get("arguments"))))
    content = message.get("content")
    for block in content if isinstance(content, list) else []:
        if isinstance(block, dict) and block.get("type") == "tool_use":
            out.append(Request(agent, block.get("name", ""), "", _args(block.get("input"))))
    return out


def _args(value: Any) -> dict[str, Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return {}
    return value if isinstance(value, dict) else {}


def _from_db(path: Path, agent: str) -> list[Request]:
    uri = f"{path.resolve().as_uri()}?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=10)) as conn:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "audit" in tables:
            rows = conn.execute(
                "SELECT agent, action, resource, data FROM audit"
                " WHERE effect = 'allow' AND action IS NOT NULL ORDER BY seq"
            )
            out = []
            for who, action, resource, data in rows:
                body = json.loads(data)
                out.append(Request(who or agent, action, resource or "",
                                   body.get("args") or {}, body.get("context") or {}))  # fmt: skip
            return out
        if "spans" in tables:
            rows = conn.execute(
                "SELECT name, input FROM spans WHERE span_type = 'tool' ORDER BY start_ns, rowid"
            )
            return [Request(agent, name, "", _args(args)) for name, args in rows]
    raise ValueError(f"{path.name} is neither an AgentGuard nor an AgentTrace database")
