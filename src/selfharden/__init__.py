"""selfharden: turn an AI agent failure into a policy rule that is proved to stop it."""

from .calls import load_calls
from .export import assert_holds, export_pytest
from .guarantee import Guarantee
from .harden import Ambiguous, Attempt, Conflict, HardenResult, harden
from .learn import Suggestion, suggest
from .prove import Verdict, prove_guarantee, prove_not_looser, prove_unchanged
from .repair import CannotRepair, PolicyDoc

__version__ = "0.1.0"

__all__ = [
    "Ambiguous",
    "Attempt",
    "CannotRepair",
    "Conflict",
    "Guarantee",
    "HardenResult",
    "PolicyDoc",
    "Suggestion",
    "Verdict",
    "assert_holds",
    "export_pytest",
    "harden",
    "load_calls",
    "prove_guarantee",
    "prove_not_looser",
    "prove_unchanged",
    "suggest",
]
