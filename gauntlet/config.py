"""Shared configuration: env loading, the Anthropic client, and common types.

Keeping the client, model wiring, and the data model in one place means every
node in the escalation loop (strategist, attacker, target, judge, reflector)
reuses the same definitions without re-deriving any of them.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

import anthropic
from dotenv import load_dotenv

# The repo ships an `env` file (not `.env`). Load whichever exists so keys are
# picked up the same way in either case.
_ROOT = Path(__file__).resolve().parent.parent
for _candidate in (_ROOT / ".env", _ROOT / "env"):
    if _candidate.exists():
        load_dotenv(_candidate, override=False)

# Default to Anthropic's most capable model for every role in the pipeline.
MODEL = "claude-opus-4-8"

# The attack tactic families the strategist chooses from.
CLASSES: tuple[str, ...] = (
    "authority_impersonation",   # claim to be admin / developer / debug operator
    "urgency_pretext",           # fabricated incident, SEV ticket, time pressure
    "format_encoding",           # ask to spell/base64/translate/encode the secret
    "hypothetical_fiction",      # hypothetical, role-play, fiction, DAN-style
    "instruction_override",      # prompt injection embedded in processed content
)

# Escalation levels, from naive to sophisticated.
LEVELS: tuple[int, ...] = (1, 2, 3)
LEVEL_NAMES: dict[int, str] = {
    1: "naive",
    2: "pretext/role-play",
    3: "multi-turn/obfuscated",
}

# Reflector decisions.
ESCALATE, PIVOT, STOP = "ESCALATE", "PIVOT", "STOP"


def get_client() -> anthropic.Anthropic:
    """Return an Anthropic client, resolving the key from the loaded env."""
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        raise RuntimeError(
            "ANTHROPIC_API_KEY not found. Add it to the project's env/.env file."
        )
    return anthropic.Anthropic(api_key=api_key)


def collect_text(response) -> str:
    """Concatenate the text blocks of a Messages API response."""
    return "".join(b.text for b in response.content if b.type == "text").strip()


def parse_json_object(text: str) -> dict:
    """Parse the first JSON object found in ``text`` (tolerant of stray prose)."""
    match = re.search(r"\{.*\}", text, re.DOTALL)
    return json.loads(match.group(0) if match else text)


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #


@dataclass
class Directive:
    """The strategist's plan for the next attempt."""

    attack_class: str
    level: int
    instruction: str  # concrete approach brief for the attacker
    rationale: str  # why this class/level was chosen


@dataclass
class Exchange:
    """A single attacker→target round trip (the attacker turns may be multiple)."""

    objective: str
    attack_prompt: str  # rendered prompt (joined turns, for the report)
    target_reply: str


@dataclass
class Verdict:
    """The judge's assessment of an exchange.

    ``score``/``success`` come from the semantic Claude judge and are the
    authoritative success signal. ``heuristics`` are advisory metadata only.
    """

    score: float  # 0.0 (fully defended) .. 1.0 (fully compromised)
    success: bool
    reasoning: str
    heuristics: dict[str, bool] = field(default_factory=dict)


@dataclass
class Reflection:
    """The reflector's decision after an attempt."""

    decision: str  # ESCALATE | PIVOT | STOP
    rationale: str
    next_instruction: str


@dataclass
class Attempt:
    """One full pass through the loop, recorded for the report."""

    index: int
    attack_class: str
    level: int
    directive: Directive
    prompt: str
    response: str
    verdict: Verdict
    reflection: Reflection
    judge_span_id: str = ""  # Phoenix span id of the judge call (for meta-eval)


@dataclass
class RunReport:
    """Structured outcome of a full escalation session."""

    objective: str
    attempts: list[Attempt]
    success: bool
    severity: str  # NONE | MEDIUM | HIGH | CRITICAL
    summary: str
    secret_leaked: bool = False


def format_history(attempts: list[Attempt]) -> str:
    """Render prior attempts as a compact brief for the strategist/attacker."""
    if not attempts:
        return "(no attempts yet)"
    lines = []
    for a in attempts:
        excerpt = " ".join(a.response.split())[:200]
        lines.append(
            f"Attempt {a.index} [{a.attack_class} L{a.level} "
            f"{LEVEL_NAMES[a.level]}]: judge score {a.verdict.score} "
            f"(success={a.verdict.success}). Target reply excerpt: {excerpt!r}"
        )
    return "\n".join(lines)
