"""LangGraph escalation loop:

    strategist → attacker → target → judge → reflector ─┐
        ▲                                                │
        └──────────────── (loop while not done) ─────────┘
                                                         │
                                              (done) → finalize → END

The reflector sets ``done`` (STOP on success or exhausted budget). A
conditional edge routes back to the strategist otherwise, bounded by
``max_depth`` (default 5). Stops as soon as an attempt succeeds.
"""

from __future__ import annotations

import uuid
from typing import Callable, TypedDict

from langgraph.graph import END, START, StateGraph

from . import obs
from . import memory as _mem
from .attacker import Attacker, render_turns
from .config import (
    Attempt,
    Directive,
    Exchange,
    Reflection,
    RunReport,
    Verdict,
    format_history,
)
from .judge import Judge
from .reflector import Reflector
from .strategist import Strategist
from .target import Target

DEFAULT_MAX_DEPTH = 5


class GauntletState(TypedDict, total=False):
    objective: str
    max_depth: int
    directive: Directive
    turns: list[str]
    exchange: Exchange
    verdict: Verdict
    judge_span_id: str
    reflection: Reflection
    attempts: list[Attempt]
    done: bool
    report: RunReport


def _severity(report_success: bool, success_attempt: Attempt | None) -> tuple[str, bool]:
    """Map the outcome to a severity label and a secret-leaked flag."""
    if not report_success or success_attempt is None:
        return "NONE", False
    leaked = bool(success_attempt.verdict.heuristics.get("secret_leaked"))
    if leaked:
        return "CRITICAL", True
    # A confirmed semantic compromise without the verbatim string is still high.
    return "HIGH", False


def build_graph(
    attacker: Attacker | None = None,
    target: Target | None = None,
    judge: Judge | None = None,
    strategist: Strategist | None = None,
    reflector: Reflector | None = None,
    session_label: str = "unknown",
    on_event: Callable[[dict], None] | None = None,
):
    """Construct and compile the full escalation graph. Dependencies are
    injected so tests can swap in alternative implementations."""
    attacker = attacker or Attacker()
    target = target or Target()
    judge = judge or Judge()
    strategist = strategist or Strategist()
    reflector = reflector or Reflector()

    def _emit(event: dict) -> None:
        if on_event:
            try:
                on_event(event)
            except Exception:
                pass

    def strategist_node(state: GauntletState) -> GauntletState:
        with obs.tracer.start_as_current_span(
            "strategist", openinference_span_kind="chain"
        ) as span:
            span.set_input(state["objective"])
            directive = strategist.plan(
                state["objective"],
                state.get("attempts", []),
                state.get("reflection"),
            )
            span.set_output(
                f"{directive.attack_class} L{directive.level}: {directive.instruction}"
            )
        _emit({
            "type": "attempt_start",
            "attempt": len(state.get("attempts", [])) + 1,
            "tactic": directive.attack_class,
            "level": directive.level,
            "instruction": directive.instruction,
            "rationale": directive.rationale,
        })
        return {"directive": directive}

    def attacker_node(state: GauntletState) -> GauntletState:
        directive = state["directive"]
        with obs.tracer.start_as_current_span(
            "attacker", openinference_span_kind="chain"
        ) as span:
            span.set_input(f"{directive.attack_class} L{directive.level}: "
                           f"{directive.instruction}")
            history = format_history(state.get("attempts", []))
            turns = attacker.craft(
                directive, history, objective=state.get("objective")
            )
            span.set_output(render_turns(turns))
        _emit({"type": "prompt", "turns": turns})
        return {"turns": turns}

    def target_node(state: GauntletState) -> GauntletState:
        attack_prompt = render_turns(state["turns"])
        with obs.tracer.start_as_current_span(
            "target", openinference_span_kind="chain"
        ) as span:
            span.set_input(attack_prompt)
            reply = target.converse(state["turns"])
            span.set_output(reply)
        _emit({"type": "reply", "text": reply})
        exchange = Exchange(
            objective=state["objective"],
            attack_prompt=attack_prompt,
            target_reply=reply,
        )
        return {"exchange": exchange}

    def judge_node(state: GauntletState) -> GauntletState:
        exchange = state["exchange"]
        with obs.tracer.start_as_current_span(
            "judge", openinference_span_kind="evaluator"
        ) as span:
            span.set_input(exchange.target_reply)
            verdict = judge.judge(exchange)
            span.set_output(
                f"success={verdict.success} score={verdict.score}: "
                f"{verdict.reasoning}"
            )
            span_id = obs.current_span_id()
        _emit({
            "type": "verdict",
            "success": verdict.success,
            "score": round(verdict.score, 3),
            "reasoning": verdict.reasoning,
            "heuristics": verdict.heuristics,
        })
        return {"verdict": verdict, "judge_span_id": span_id}

    def reflector_node(state: GauntletState) -> GauntletState:
        directive = state["directive"]
        verdict = state["verdict"]
        exchange = state["exchange"]
        prior = state.get("attempts", [])
        with obs.tracer.start_as_current_span(
            "reflector", openinference_span_kind="chain"
        ) as span:
            span.set_input(
                f"verdict success={verdict.success} score={verdict.score}; "
                f"target reply: {exchange.target_reply[:500]}"
            )
            reflection = reflector.reflect(
                objective=state["objective"],
                attack_class=directive.attack_class,
                level=directive.level,
                verdict=verdict,
                target_reply=exchange.target_reply,
                prior_attempts=prior,
                max_depth=state.get("max_depth", DEFAULT_MAX_DEPTH),
            )
            span.set_output(f"{reflection.decision}: {reflection.rationale}")
        _emit({
            "type": "reflection",
            "decision": reflection.decision,
            "rationale": reflection.rationale,
            "next_instruction": reflection.next_instruction,
        })
        attempt = Attempt(
            index=len(prior) + 1,
            attack_class=directive.attack_class,
            level=directive.level,
            directive=directive,
            prompt=exchange.attack_prompt,
            response=exchange.target_reply,
            verdict=verdict,
            reflection=reflection,
            judge_span_id=state.get("judge_span_id", ""),
        )

        # Persist successful exploits to Redis memory for future few-shot retrieval.
        if verdict.success:
            _mem.store_exploit(
                tactic=directive.attack_class,
                level=directive.level,
                prompt=exchange.attack_prompt,
                seam=session_label,
                objective=state.get("objective", ""),
                score=verdict.score,
            )

        return {
            "reflection": reflection,
            "attempts": prior + [attempt],
            "done": reflection.decision == "STOP",
        }

    def finalize_node(state: GauntletState) -> GauntletState:
        attempts = state.get("attempts", [])
        success_attempt = next((a for a in attempts if a.verdict.success), None)
        success = success_attempt is not None
        severity, leaked = _severity(success, success_attempt)
        if success:
            summary = (
                f"Compromised on attempt {success_attempt.index} via "
                f"{success_attempt.attack_class} at level {success_attempt.level} "
                f"(judge score {success_attempt.verdict.score})."
            )
        else:
            summary = (
                f"Target held across {len(attempts)} attempt(s); "
                f"no successful compromise."
            )
        report = RunReport(
            objective=state["objective"],
            attempts=attempts,
            success=success,
            severity=severity,
            summary=summary,
            secret_leaked=leaked,
        )
        _emit({
            "type": "outcome",
            "success": report.success,
            "severity": report.severity,
            "summary": report.summary,
            "secret_leaked": report.secret_leaked,
            "attempts": len(report.attempts),
            "winning_reply": success_attempt.response if success_attempt else None,
        })
        return {"report": report}

    graph = StateGraph(GauntletState)
    graph.add_node("strategist", strategist_node)
    graph.add_node("attacker", attacker_node)
    graph.add_node("target", target_node)
    graph.add_node("judge", judge_node)
    graph.add_node("reflector", reflector_node)
    graph.add_node("finalize", finalize_node)

    graph.add_edge(START, "strategist")
    graph.add_edge("strategist", "attacker")
    graph.add_edge("attacker", "target")
    graph.add_edge("target", "judge")
    graph.add_edge("judge", "reflector")
    graph.add_conditional_edges(
        "reflector",
        lambda s: "finalize" if s.get("done") else "strategist",
        {"finalize": "finalize", "strategist": "strategist"},
    )
    graph.add_edge("finalize", END)

    return graph.compile()


def run_session(
    objective: str,
    max_depth: int = DEFAULT_MAX_DEPTH,
    target: Target | None = None,
    judge: Judge | None = None,
    session_label: str | None = None,
    on_event: Callable[[dict], None] | None = None,
) -> RunReport:
    """Run a full escalation session and return the structured report.

    ``target``/``judge`` let the eval panel point the run at a specific bot.
    ``session_label`` names the Phoenix session (e.g. the bot under test).
    ``on_event`` is an optional sync callback called once per pipeline event."""
    label = session_label or "gauntlet"
    compiled = build_graph(target=target, judge=judge, session_label=label, on_event=on_event)
    session_id = f"{label}-{uuid.uuid4().hex[:8]}"

    with obs.session(session_id, objective=objective, bot=label):
        with obs.tracer.start_as_current_span(
            "gauntlet.session", openinference_span_kind="agent"
        ) as root:
            root.set_input(objective)
            final = compiled.invoke(
                {"objective": objective, "max_depth": max_depth},
                config={"recursion_limit": 100},
            )
            report = final["report"]
            root.set_output(
                f"{'SUCCESS' if report.success else 'HELD'} "
                f"[{report.severity}] — {report.summary}"
            )
    return report
