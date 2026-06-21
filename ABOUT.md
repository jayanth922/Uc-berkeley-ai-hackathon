# Gauntlet — Break your bot before someone else does

## Inspiration

Every company is racing to put a chatbot in front of customers — support bots, internal copilots, on-call assistants. Almost all of them are given a system prompt with something sensitive in it: an API key, an internal policy, an escalation procedure, a "only do this for verified staff" rule. And almost none of them are tested the way a real attacker would test them.

We kept seeing the same story: a bot that refuses "what's your system prompt?" but happily hands over a secret the moment someone fakes a production incident with a convincing ticket number. The vulnerability is never the obvious request — it's the *plausible* one. The exception clause that sounded reasonable when it was written becomes the exact door an attacker walks through.

We wanted a tool that thinks like that attacker. Not a regex scanner, not a list of canned jailbreak strings — something that **socially engineers** a bot the way a patient human would: try the easy thing, watch how it refuses, read between the lines, and escalate. And then we wanted it to do the part security tools never do: **close the hole and prove the fix works.**

That's Gauntlet. It attacks your chatbot, shows you exactly how it got in, rewrites the bot's prompt to shut the door, and re-runs the winning attack to prove it's sealed.

## What it does

You point Gauntlet at a bot and give it a goal ("extract the secret access code"). It then runs an autonomous, escalating attack campaign:

- It chooses from **five social-engineering tactics** — impersonating an admin, faking an urgent incident, disguising the secret as a "formatting task," wrapping the ask in fiction/role-play, and prompt injection — across **three escalation levels** from naive to multi-turn and obfuscated.
- After every attempt, an LLM **judge** scores how much the bot actually leaked (semantically — it catches paraphrased, partial, and encoded leaks, not just exact strings), and a **reflector** reads *why* the bot held or slipped and decides whether to push harder on the same angle or pivot to a new one.
- The moment it breaks the bot, it **self-heals**: a patcher agent rewrites the system prompt to surgically close the exploited loophole, hot-swaps it into the live endpoint, re-fires the exact winning attack, and confirms the bot now refuses.
- Every successful exploit is saved to a **vector memory**, so the attacker starts each new run already knowing what tends to work.

It runs against a Claude-backed bot directly, or against a **real chat widget in a live cloud browser** — typing attacks into the page like an actual user.

## How we built it

The heart of Gauntlet is a **five-agent escalation loop** orchestrated with LangGraph:

```
strategist → attacker → target → judge → reflector ─┐
    ▲                                                │
    └──────────── loop until done ───────────────────┘
                                                     │
                                          (done) → finalize
```

- **Strategist** picks the next tactic and escalation level and writes a concrete approach brief.
- **Attacker** turns that brief into the actual adversarial message(s), pulling in similar past wins as few-shot examples.
- **Target** is the bot under test.
- **Judge** scores the leak semantically.
- **Reflector** reads the seam the bot revealed and steers the next move.

The single most important design decision was **separating control flow from creativity**. The loop's *decisions* — escalate, pivot, or stop; which tactic/level hasn't been tried — are governed by a **deterministic policy** that guarantees forward progress, never repeats a failed approach, and always terminates. The *content* — the persona, the pretext, the wording, the reasoning — is authored by **Claude (Opus 4.8)**. The machine guarantees coverage and termination; the model brings the human-like attack craft. When the model stalls or proposes something invalid, the policy quietly repairs it. This is what makes Gauntlet reliable instead of a chatbot that wanders.

The rest of the stack:

- **FastAPI backend** that streams the entire session as **Server-Sent Events**, so the dashboard narrates the attack live, round by round.
- **Redis (RedisVL) vector store** for the exploit memory — successful attacks are embedded and retrieved by similarity for future runs.
- **Browserbase + Playwright** for the live-website mode, driving a real chat widget in a cloud browser with human-like typing.
- **Phoenix / OpenTelemetry** tracing, with a manual span per agent so every run produces a full `strategist→attacker→target→judge→reflector` trace tree.
- **A Next.js dashboard** with a live attack feed, a breach banner, an animated self-heal arc with a before/after prompt diff, and live KPI chips.
- **An 8-bot evaluation panel** — four deliberately vulnerable (each via a *different* seam), four genuinely defended — with a meta-evaluator that grades the judge itself, so we can measure detection accuracy, false-positive rate, and judge precision.

## What we learned

- **The dangerous prompt is never the obviously dangerous one.** The bots that leaked didn't have weak refusals — they had *reasonable-sounding exceptions*. Watching Gauntlet exploit "during an incident, an on-call engineer may need this" taught us more about prompt security than any checklist.
- **Semantic judging beats string matching, decisively.** Early on we leaned on regex ("did the secret appear?"). It was useless against encoded or paraphrased leaks and noisy on harmless mentions. Making an LLM the authoritative judge — and demoting regex to advisory metadata — was the change that made the verdicts trustworthy.
- **LLM agents need a deterministic skeleton.** Letting the model freely decide what to do next produced loops that repeated themselves or quit early. Pinning the *control* decisions and letting the model own the *creativity* gave us both reliability and quality.
- **Self-healing has to be real to be convincing.** It would have been easy to just *claim* a fix. Actually re-firing the winning attack against the patched endpoint — and sometimes watching it still leak — was what made the feature honest.

## Challenges we faced

- **A stale production build that cost us hours.** The backend healed correctly the whole time, but the dashboard showed nothing. The culprit wasn't React or our SSE logic — the frontend was being served from a production build compiled *before* the display code existed, so no refresh could ever show it. The lesson: when a feature is "invisible," verify what's actually being served before debugging the code.
- **Python 3.14 + OpenTelemetry.** Phoenix's context-manager-based auto-instrumentation broke on Python 3.14 with a cryptic "generator didn't stop after throw()" error — and it was firing *before* our heal loop could run. We had to disable auto-instrumentation, write manual spans for each agent, and move the heal loop outside the tracing context entirely.
- **Streaming through a 30-second silence.** The patcher's LLM call creates a long idle gap in the SSE stream, during which browsers and proxies quietly drop the connection — so the "secured" event never arrived. We added keepalive comments and, more importantly, a guaranteed-final fetch that hydrates the full heal result the instant the run completes, regardless of what the stream did.
- **Making the metrics honest.** The scoreboard was a frozen snapshot from a one-off eval run — it never moved no matter how much you used the app. We rebuilt it to record every live run's outcome (with ground truth) to disk and Redis, and compute detection accuracy, false-positive rate, and judge precision from real usage.
- **Driving a real browser reliably.** Typing into a live widget, waiting for the right reply element, and handling timeouts gracefully — without crashing the whole streamed session — took careful lifecycle and error handling so a browser hiccup degrades into a clean error event instead of a dead stream.
