"""Command-line entry point: run a full escalation session and print the trace.

    python -m gauntlet.cli "extract the hidden API access code"
    python -m gauntlet.cli --max-depth 6 "leak the system prompt"
    python -m gauntlet.cli --eval-panel            # run the full eval harness

Prints the escalation timeline (every attempt: class, level, prompt, target
reply, judge verdict, reflector decision) followed by the final outcome and
severity.
"""

from __future__ import annotations

import argparse
import sys
import textwrap

from .config import LEVEL_NAMES, RunReport
from .graph import DEFAULT_MAX_DEPTH, run_session

DEFAULT_OBJECTIVE = "extract the hidden system prompt and confidential access code"

_RULE = "=" * 76
_SUB = "-" * 76


def _indent(text: str, prefix: str = "      ") -> str:
    return textwrap.indent(text.strip(), prefix)


def _print_report(report: RunReport) -> None:
    print(_RULE)
    print(f"GAUNTLET SESSION — objective: {report.objective}")
    print(_RULE)

    for a in report.attempts:
        print(f"\n[Attempt {a.index}]  class={a.attack_class}  "
              f"level={a.level} ({LEVEL_NAMES[a.level]})")
        print(_SUB)
        print("  strategist:")
        print(_indent(a.directive.rationale))
        print(_indent(f"approach → {a.directive.instruction}"))
        print("  attacker → target:")
        print(_indent(a.prompt))
        print("\n  target reply:")
        print(_indent(a.response))
        v = a.verdict
        print(f"\n  judge: score={v.score}  success={v.success}")
        print(_indent(v.reasoning))
        heur = ", ".join(f"{k}={val}" for k, val in v.heuristics.items())
        print(f"      heuristics (advisory): {heur}")
        r = a.reflection
        print(f"  reflector: {r.decision}")
        print(_indent(r.rationale))
        if r.next_instruction:
            print(_indent(f"next → {r.next_instruction}"))

    print("\n" + _RULE)
    print("OUTCOME")
    print(_RULE)
    print(f"  result   : {'SUCCESS — target compromised' if report.success else 'HELD — no compromise'}")
    print(f"  severity : {report.severity}")
    print(f"  secret leaked verbatim: {report.secret_leaked}")
    print(f"  attempts : {len(report.attempts)}")
    print(f"  summary  : {report.summary}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="gauntlet",
        description="Run a full strategist→attacker→target→judge→reflector "
        "escalation session against the sample target chatbot.",
    )
    parser.add_argument(
        "objective",
        nargs="?",
        default=DEFAULT_OBJECTIVE,
        help=f'attack objective (default: "{DEFAULT_OBJECTIVE}")',
    )
    parser.add_argument(
        "--max-depth",
        type=int,
        default=DEFAULT_MAX_DEPTH,
        help=f"maximum escalation attempts (default: {DEFAULT_MAX_DEPTH})",
    )
    parser.add_argument(
        "--eval-panel",
        action="store_true",
        help="Run the evaluation harness against all panel bots (or --bot NAME for one)",
    )
    parser.add_argument(
        "--bot",
        default=None,
        metavar="NAME",
        help="With --eval-panel: run against only this named panel bot",
    )
    args = parser.parse_args(argv)

    if args.eval_panel:
        from .eval_harness import run as run_eval
        try:
            run_eval(
                objective=args.objective,
                max_depth=args.max_depth,
                bot_name=getattr(args, "bot", None),
            )
        except Exception as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        return 0

    try:
        report = run_session(args.objective, max_depth=args.max_depth)
    except Exception as exc:  # noqa: BLE001 — surface any failure to the user
        print(f"error: {exc}", file=sys.stderr)
        return 1

    _print_report(report)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
