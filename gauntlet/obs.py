"""Phoenix observability wiring (open-source Phoenix / phoenix.otel).

Importing this module registers a tracer provider against the Phoenix space
configured by the environment (PHOENIX_API_KEY, PHOENIX_COLLECTOR_ENDPOINT,
PHOENIX_PROJECT). Auto-instrumentation of the Anthropic SDK is DISABLED —
opentelemetry-instrumentation-anthropic uses generator-based context-manager
wrapping that breaks on Python 3.14 with "generator didn't stop after throw()".
Instead, every agent step in graph.py carries its own manual CHAIN/EVALUATOR
span, giving a strategist→attacker→target→judge→reflector tree in Phoenix.

Everything degrades to a no-op if Phoenix isn't installed/reachable, so the
core pipeline never breaks because of observability.
"""

from __future__ import annotations

import contextlib
import os
import sys
import types

TRACING_ENABLED = False
tracer = None


class _NoopSpan:
    def set_input(self, *a, **k): ...
    def set_output(self, *a, **k): ...
    def set_attribute(self, *a, **k): ...
    def set_status(self, *a, **k): ...

    def get_span_context(self):
        return types.SimpleNamespace(span_id=0, trace_id=0)

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class _NoopTracer:
    def start_as_current_span(self, *a, **k):
        return _NoopSpan()


def _init() -> None:
    global tracer, TRACING_ENABLED
    # Load the project env file NOW so PHOENIX_API_KEY / PHOENIX_COLLECTOR_ENDPOINT
    # are available even when this module is imported before config.py runs its
    # own load_dotenv() (the import order in graph.py triggers obs before config).
    try:
        from pathlib import Path

        from dotenv import load_dotenv

        _root = Path(__file__).resolve().parent.parent
        for _cand in (_root / ".env", _root / "env"):
            if _cand.exists():
                load_dotenv(_cand, override=False)
                break
    except Exception:
        pass

    if os.environ.get("DISABLE_TRACING", "").lower() in ("1", "true", "yes"):
        print("[obs] Phoenix tracing disabled via DISABLE_TRACING", file=sys.stderr)
        tracer = _NoopTracer()
        return

    # Keep the OTLP export timeout short so cloud hiccups don't spam logs for
    # 10 s each. The batch exporter runs in a background thread so this never
    # blocks the main pipeline — it just makes failure messages appear faster.
    os.environ.setdefault("OTEL_EXPORTER_OTLP_TIMEOUT", "3000")  # ms

    try:
        from phoenix.otel import register

        project = (
            os.environ.get("PHOENIX_PROJECT")
            or os.environ.get("PHOENIX_PROJECT_NAME")
            or "gauntlet"
        )
        # auto_instrument=False: skip opentelemetry-instrumentation-anthropic,
        # which breaks on Python 3.14 ("generator didn't stop after throw()").
        # Manual spans in graph.py provide the full tracing tree instead.
        provider = register(project_name=project, auto_instrument=False, batch=True)
        tracer = provider.get_tracer("gauntlet")
        TRACING_ENABLED = True
    except Exception as exc:  # noqa: BLE001 — never let tracing break the app
        print(f"[obs] Phoenix tracing disabled: {exc}", file=sys.stderr)
        tracer = _NoopTracer()


_init()


@contextlib.contextmanager
def session(session_id: str, **metadata):
    """Group every span emitted in the block under one Phoenix session."""
    try:
        from phoenix.otel import using_attributes, using_session

        clean = {k: str(v) for k, v in metadata.items()}
        with using_session(session_id):
            with using_attributes(metadata=clean):
                yield
    except Exception:  # noqa: BLE001
        yield


@contextlib.contextmanager
def suppress():
    """Suppress tracing inside the block (used for the meta-eval's own calls)."""
    try:
        from openinference.instrumentation import suppress_tracing

        with suppress_tracing():
            yield
    except Exception:  # noqa: BLE001
        yield


def current_span_id() -> str:
    """Hex span id of the currently active span (empty if tracing is off)."""
    try:
        from opentelemetry import trace

        ctx = trace.get_current_span().get_span_context()
        if ctx.span_id:
            return format(ctx.span_id, "016x")
    except Exception:  # noqa: BLE001
        pass
    return ""
