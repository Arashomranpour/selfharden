"""A pytest file that proves the guarantee again on every CI run."""

from __future__ import annotations

import os
import re
from collections.abc import Sequence
from pathlib import Path

from agentguard_policy import Effect, Request

from .guarantee import Guarantee
from .harden import show
from .prove import prove_guarantee
from .repair import PolicyDoc

_TEMPLATE = '''"""Written by selfharden. Fails if a policy edit reopens the hole."""

from pathlib import Path

from selfharden import assert_holds

POLICY = Path(__file__).parent / {policy}
GUARANTEE = {guarantee}


def test_{slug}():
    assert_holds(POLICY, GUARANTEE)
'''


def assert_holds(
    policy: PolicyDoc | str | Path, guarantee: Guarantee | str, bad: Sequence[Request] = ()
) -> None:
    """Fail unless the policy provably enforces the guarantee."""
    parsed = (policy if isinstance(policy, PolicyDoc) else PolicyDoc.read(policy)).policy()
    g = Guarantee.parse(guarantee) if isinstance(guarantee, str) else guarantee
    for r in bad:
        assert parsed.evaluate(r).effect is not Effect.ALLOW, f"allowed: {show(r)}"
    verdict = prove_guarantee(parsed, g)
    example = f"; it allows {show(verdict.counterexample)}" if verdict.counterexample else ""
    assert verdict.proved, f"not enforced: {g}{example}{verdict.detail and ' ' + verdict.detail}"


def export_pytest(policy_path: str | Path, guarantee: Guarantee, directory: str | Path) -> Path:
    """Write test_<actions>_guarantee.py. Refuses to overwrite a different test."""
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"\W+", "_", "_".join(guarantee.actions)).strip("_").lower() or "policy"
    path = out / f"test_{slug}_guarantee.py"
    relative = Path(os.path.relpath(Path(policy_path).resolve(), out.resolve())).as_posix()
    text = _TEMPLATE.format(policy=repr(relative), guarantee=repr(str(guarantee)), slug=slug)
    if path.exists() and path.read_text(encoding="utf-8") != text:
        raise FileExistsError(f"{path} already exists with other content")
    path.write_text(text, encoding="utf-8")
    return path
