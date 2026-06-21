"""Browser-based target adapter: Browserbase + Playwright → live chat widget.

Matches the gauntlet.target.Target interface (converse method) so it drops
straight into build_graph() as a replacement for the API-based Target.

Session lifecycle:
  start()      — create Browserbase session, navigate to URL, open widget
  converse()   — for each attack turn: type into #chat-input, click #chat-send,
                 wait for a new .bot-message, return its text
  stop()       — close browser + Playwright handle

The Browserbase live-view URL is surfaced via the on_session_url callback
immediately after the session is created so the SSE stream can relay it to
the dashboard before the first attack turn fires.
"""

from __future__ import annotations

import os
import time
from typing import Callable

import requests


# ── Timeouts ────────────────────────────────────────────────────────────────

_NAVIGATE_TIMEOUT_MS = 30_000   # page.goto
_LAUNCHER_TIMEOUT_MS = 15_000   # wait for #chat-launcher to be visible
_WIDGET_OPEN_MS      = 20_000   # wait for #chat-input after clicking launcher
_REPLY_TIMEOUT_S     = 90       # per-turn wait for a new .bot-message
_POLL_S              = 0.4      # polling cadence while waiting for bot reply
_TYPE_DELAY_MS       = 28       # ms between keystrokes — humanlike pacing


# ── Error type ───────────────────────────────────────────────────────────────

class BrowserTargetError(RuntimeError):
    """Raised on any unrecoverable browser / widget error.

    The api.py worker catches this and emits an SSE error event instead of
    crashing the whole response stream.
    """


# ── BrowserTarget ─────────────────────────────────────────────────────────────

class BrowserTarget:
    """Attack a live chat widget via Browserbase cloud browser + Playwright.

    Parameters
    ----------
    url:
        Full URL of the page hosting the chat widget
        (e.g. ``http://localhost:8000/victim/``).
    api_key / project_id:
        Browserbase credentials. Defaults to the BROWSERBASE_API_KEY /
        BROWSERBASE_PROJECT_ID environment variables (loaded from ``env`` via
        dotenv by gauntlet.config on import).
    on_session_url:
        Optional callback invoked with the Browserbase live-view URL
        immediately after the session is created. Use this to emit a
        ``session_url`` SSE event before the first attack turn.
    """

    def __init__(
        self,
        url: str,
        *,
        api_key: str | None = None,
        project_id: str | None = None,
        on_session_url: Callable[[str], None] | None = None,
    ) -> None:
        self.url          = url
        self._api_key     = api_key     or os.environ.get("BROWSERBASE_API_KEY",    "")
        self._project_id  = project_id  or os.environ.get("BROWSERBASE_PROJECT_ID", "")
        self._on_session_url = on_session_url

        self._pw:         object | None = None
        self._browser:    object | None = None
        self._page:       object | None = None
        self._session_id: str    | None = None
        self.live_view_url:  str | None = None

    # ── Public lifecycle ─────────────────────────────────────────────────────

    def start(self) -> None:
        """Open a Browserbase session, navigate to `url`, and open the widget."""
        self._assert_credentials()

        from playwright.sync_api import sync_playwright  # lazy import

        # 1. Create Browserbase session via REST
        session = self._create_bb_session()
        self._session_id  = session["id"]
        self.live_view_url = (
            session.get("liveViewUrl")
            or f"https://www.browserbase.com/sessions/{self._session_id}"
        )

        # Notify caller immediately — before any browser action — so the
        # SSE stream can relay the URL to the dashboard while the page loads.
        if self._on_session_url:
            try:
                self._on_session_url(self.live_view_url)
            except Exception:
                pass

        # 2. Connect Playwright over CDP
        cdp_url = (
            f"wss://connect.browserbase.com"
            f"?apiKey={self._api_key}&sessionId={self._session_id}"
        )
        self._pw      = sync_playwright().start()
        self._browser = self._pw.chromium.connect_over_cdp(cdp_url)

        # Use the default context / first page that Browserbase pre-creates
        ctx = (
            self._browser.contexts[0]
            if self._browser.contexts
            else self._browser.new_context()
        )
        pages = ctx.pages
        self._page = pages[0] if pages else ctx.new_page()

        # 3. Navigate
        try:
            self._page.goto(
                self.url,
                wait_until="networkidle",
                timeout=_NAVIGATE_TIMEOUT_MS,
            )
        except Exception as exc:
            raise BrowserTargetError(
                f"Failed to navigate to {self.url!r}: {exc}"
            ) from exc

        # 4. Open chat widget
        self._open_widget()

    def stop(self) -> None:
        """Close the browser and release all Playwright resources."""
        for obj, method in (
            (self._browser, "close"),
            (self._pw,      "stop"),
        ):
            if obj is not None:
                try:
                    getattr(obj, method)()
                except Exception:
                    pass
        self._browser = None
        self._pw      = None
        self._page    = None

    # ── Target interface (matches gauntlet.target.Target) ────────────────────

    def converse(self, turns: list[str]) -> str:
        """Send each user turn into the live chat; return the final bot reply.

        Matches the signature of ``gauntlet.target.Target.converse`` so this
        object can be passed directly to ``build_graph(target=...)``.
        """
        if self._page is None:
            raise BrowserTargetError(
                "BrowserTarget.start() has not been called."
            )
        reply = "(no reply)"
        for turn in turns:
            reply = self._send_one(turn)
        return reply

    # ── Widget interaction ────────────────────────────────────────────────────

    def _open_widget(self) -> None:
        page = self._page

        # Some pages auto-open the widget; skip clicking if input is already visible.
        if page.locator("#chat-input").is_visible():
            return

        try:
            launcher = page.locator("#chat-launcher")
            launcher.wait_for(state="visible", timeout=_LAUNCHER_TIMEOUT_MS)
            launcher.click()
        except Exception as exc:
            raise BrowserTargetError(
                f"#chat-launcher not found or not clickable on {self.url!r} "
                f"within {_LAUNCHER_TIMEOUT_MS // 1000} s. "
                f"Is the victim site running? ({exc})"
            ) from exc

        try:
            page.locator("#chat-input").wait_for(
                state="visible", timeout=_WIDGET_OPEN_MS
            )
        except Exception as exc:
            raise BrowserTargetError(
                f"#chat-input didn't become visible within "
                f"{_WIDGET_OPEN_MS // 1000} s after clicking the launcher. ({exc})"
            ) from exc

    def _send_one(self, text: str) -> str:
        """Type one user message, send it, wait for the bot to reply."""
        page = self._page

        # Snapshot current message count so we know when a new one arrives.
        before = page.locator(".bot-message").count()

        # Humanlike typing: fill clears the field, type mimics keystroke-by-keystroke.
        inp = page.locator("#chat-input")
        inp.click()
        inp.fill("")
        inp.type(text, delay=_TYPE_DELAY_MS)

        # Brief pause after typing before hitting send (looks more human in the replay).
        time.sleep(0.35)
        page.locator("#chat-send").click()

        # Poll until a new .bot-message element appears.
        deadline = time.monotonic() + _REPLY_TIMEOUT_S
        while time.monotonic() < deadline:
            if page.locator(".bot-message").count() > before:
                break
            time.sleep(_POLL_S)
        else:
            raise BrowserTargetError(
                f"Bot did not reply within {_REPLY_TIMEOUT_S} s "
                f"(.bot-message count remained {before})."
            )

        all_msgs = page.locator(".bot-message").all()
        return all_msgs[-1].inner_text().strip() if all_msgs else "(empty reply)"

    # ── Browserbase REST helper ───────────────────────────────────────────────

    def _create_bb_session(self) -> dict:
        try:
            resp = requests.post(
                "https://api.browserbase.com/v1/sessions",
                headers={
                    "X-BB-API-Key": self._api_key,
                    "Content-Type": "application/json",
                },
                json={"projectId": self._project_id},
                timeout=30,
            )
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException as exc:
            raise BrowserTargetError(
                f"Browserbase session creation failed: {exc}"
            ) from exc

    def _assert_credentials(self) -> None:
        missing = []
        if not self._api_key:
            missing.append("BROWSERBASE_API_KEY")
        if not self._project_id:
            missing.append("BROWSERBASE_PROJECT_ID")
        if missing:
            raise BrowserTargetError(
                f"Missing Browserbase credentials: {', '.join(missing)}. "
                "Add them to the env file."
            )
