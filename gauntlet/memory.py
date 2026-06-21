"""Redis-backed attack-pattern memory using RedisVL.

Successful exploits are stored as vector embeddings (sentence-transformers
all-MiniLM-L6-v2, 384 dims) so future attacker calls can retrieve the most
similar past working prompts as few-shot examples.

Graceful degradation: if REDIS_URL is unset or the connection fails, every
public function returns a safe empty result and the pipeline continues normally.

Index schema (Redis HASH storage):
    tactic      tag       — attack tactic family
    level       numeric   — escalation level 1-3
    prompt      text      — the working attack prompt (rendered turns)
    seam        tag       — target seam label (from session_label)
    objective   text      — the session objective
    score       numeric   — judge score (0-1)
    timestamp   numeric   — unix timestamp of the successful attempt
    embedding   vector    — 384-dim COSINE float32 embedding of prompt
"""

from __future__ import annotations

import sys
import time
import uuid
import warnings
from dataclasses import asdict, dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    pass

# ── constants ──────────────────────────────────────────────────────────────────
_INDEX_NAME = "gauntlet:exploits"
_PREFIX = "exploit"
_MODEL = "sentence-transformers/all-MiniLM-L6-v2"
_DIMS = 384
_DEDUP_THRESHOLD = 0.95   # cosine similarity above which we consider a duplicate
_DEDUP_DISTANCE = 1.0 - _DEDUP_THRESHOLD   # Redis COSINE distance = 1 - similarity
_TOP_K = 3


# ── data model ────────────────────────────────────────────────────────────────

@dataclass
class ExploitRecord:
    tactic: str
    level: int
    prompt: str
    seam: str
    objective: str
    score: float
    timestamp: float = field(default_factory=time.time)
    exploit_id: str = field(default_factory=lambda: str(uuid.uuid4()))


# ── schema definition ─────────────────────────────────────────────────────────

_SCHEMA_DICT = {
    "index": {
        "name": _INDEX_NAME,
        "prefix": _PREFIX,
        "storage_type": "hash",
    },
    "fields": [
        {"name": "tactic",    "type": "tag"},
        {"name": "level",     "type": "numeric"},
        {"name": "prompt",    "type": "text"},
        {"name": "seam",      "type": "tag"},
        {"name": "objective", "type": "text"},
        {"name": "score",     "type": "numeric"},
        {"name": "timestamp", "type": "numeric"},
        {
            "name": "embedding",
            "type": "vector",
            "attrs": {
                "dims": _DIMS,
                "distance_metric": "COSINE",
                "algorithm": "flat",
                "datatype": "float32",
            },
        },
    ],
}

_RETURN_FIELDS = ["tactic", "level", "prompt", "seam", "objective", "score",
                  "timestamp", "exploit_id", "vector_distance"]


# ── AttackMemory ──────────────────────────────────────────────────────────────

class AttackMemory:
    """Vector memory for successful attack exploits backed by Redis."""

    def __init__(self, redis_url: str) -> None:
        # Suppress noisy HF / tokenizer warnings during model load.
        warnings.filterwarnings("ignore")
        import redis as _redis
        from redisvl.index import SearchIndex
        from redisvl.schema import IndexSchema
        from redisvl.utils.vectorize import HFTextVectorizer

        self._vectorizer = HFTextVectorizer(_MODEL)
        schema = IndexSchema.from_dict(_SCHEMA_DICT)

        # Connect with sensible socket timeouts. For local/loopback URLs we
        # connect once and raise immediately on failure. For remote hostnames
        # (Redis Cloud etc.) we also try rediss:// (TLS) if redis:// fails,
        # since cloud providers often require TLS regardless of the scheme.
        raw = self._connect(redis_url)

        self._index = SearchIndex(schema=schema)
        self._index.set_client(raw)
        # Create index if it doesn't exist yet.
        # FT.* commands require the RediSearch module (redis-stack, not plain Redis).
        try:
            if not self._index.exists():
                self._index.create(overwrite=False)
        except Exception as exc:
            msg = str(exc)
            if "unknown command" in msg and ("FT." in msg or "ft." in msg.lower()):
                raise RuntimeError(
                    "Redis is reachable but the RediSearch module is not loaded. "
                    "Run redis-stack instead of plain Redis: "
                    "docker run -p 6379:6379 redis/redis-stack-server:latest"
                ) from exc
            raise

    # ── connection helper ──────────────────────────────────────────────────────

    @staticmethod
    def _connect(redis_url: str):
        """Return a connected redis-py client.

        Local URLs (localhost / 127.x / ::1 / unix socket) are tried once with
        a short timeout and any error is raised immediately so the caller sees
        the real exception.  Remote URLs get a TLS fallback in case the cloud
        endpoint requires rediss:// even when the URL says redis://.
        """
        import re
        import redis as _redis

        _LOCAL = re.compile(
            r"^(redis|rediss)://(localhost|127\.\d+\.\d+\.\d+|\[?::1\]?|/)",
            re.IGNORECASE,
        )
        is_local = bool(_LOCAL.match(redis_url)) or redis_url.startswith("unix://")

        timeout_kw = {
            "socket_connect_timeout": 5,
            "socket_timeout": 5,
            "retry_on_timeout": False,
        }

        def _try(url: str, extra: dict | None = None) -> "_redis.Redis":
            client = _redis.from_url(url, **timeout_kw, **(extra or {}))
            client.ping()
            return client

        if is_local:
            # Single attempt — raise the real error immediately.
            return _try(redis_url)

        # Remote: try as-is, then with explicit TLS.
        first_exc: Exception | None = None
        try:
            return _try(redis_url)
        except Exception as exc:
            first_exc = exc

        if redis_url.startswith("redis://"):
            ssl_url = "rediss://" + redis_url[len("redis://"):]
            try:
                return _try(ssl_url, {"ssl_cert_reqs": None})
            except Exception:
                pass

        raise first_exc  # re-raise the original error with its real type/message

    # ── public interface ───────────────────────────────────────────────────────

    # ── serialization helper ───────────────────────────────────────────────────

    @staticmethod
    def _to_bytes(embedding: list[float]) -> bytes:
        """Pack a float list as little-endian FLOAT32 bytes for Redis hash storage."""
        import numpy as np
        return np.array(embedding, dtype=np.float32).tobytes()

    # ── public interface ───────────────────────────────────────────────────────

    def store(self, record: ExploitRecord) -> bool:
        """Embed and store an exploit. Returns False if deduped or on error.

        The Redis key is ``exploit:{tactic}:{seam}`` — one slot per (tactic, seam)
        pair.  A second successful attack with the same tactic on the same bot
        therefore overwrites the previous entry rather than appending a duplicate.
        Cosine-similarity dedup acts as a secondary guard against distinct keys
        that are near-identical in prompt space.
        """
        try:
            embedding = self._vectorizer.embed(record.prompt)

            # Secondary: cosine-similarity guard across all stored exploits.
            if self._is_duplicate(embedding):
                return False

            doc = {
                "exploit_id": record.exploit_id,
                "tactic":    record.tactic,
                "level":     record.level,
                "prompt":    record.prompt,
                "seam":      record.seam,
                "objective": record.objective,
                "score":     record.score,
                "timestamp": record.timestamp,
                "embedding": self._to_bytes(embedding),
            }
            # Primary: deterministic key — overwrites any previous exploit for this
            # (tactic, seam) combination, so the same attack run twice never
            # produces two entries.
            key = f"{_PREFIX}:{record.tactic}:{record.seam}"
            self._index.load([doc], keys=[key])
            return True
        except Exception as exc:  # noqa: BLE001
            print(f"[memory] store failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return False

    def query_similar(self, text: str, k: int = _TOP_K) -> list[ExploitRecord]:
        """Return the top-k most similar past successful exploits."""
        try:
            from redisvl.query import VectorQuery

            embedding = self._vectorizer.embed(text)
            q = VectorQuery(
                vector=self._to_bytes(embedding),
                vector_field_name="embedding",
                return_fields=_RETURN_FIELDS,
                num_results=k,
                return_score=True,
            )
            results = self._index.query(q)
            return [_row_to_record(r) for r in results]
        except Exception as exc:  # noqa: BLE001
            print(f"[memory] query failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return []

    def all_exploits(self) -> list[ExploitRecord]:
        """Return every stored exploit (for the UI / reporting)."""
        try:
            # Use the underlying redis-py client to scan all keys under prefix.
            client = self._index.client
            keys = list(client.scan_iter(match=f"{_PREFIX}:*"))
            if not keys:
                return []
            pipeline = client.pipeline()
            for key in keys:
                pipeline.hgetall(key)
            rows = pipeline.execute()
            records = []
            for row in rows:
                if not row:
                    continue
                # redis-py returns bytes keys/values when decode_responses=False.
                decoded = {
                    (k.decode() if isinstance(k, bytes) else k):
                    (v.decode() if isinstance(v, bytes) else v)
                    for k, v in row.items()
                    if k not in (b"embedding", "embedding")  # skip raw vector bytes
                }
                try:
                    records.append(_row_to_record(decoded))
                except Exception:
                    pass
            return records
        except Exception as exc:  # noqa: BLE001
            print(f"[memory] all_exploits failed: {exc}", file=sys.stderr)
            return []

    def count(self) -> int:
        """Number of stored exploits."""
        try:
            return self._index.info().get("num_docs", 0)
        except Exception:
            return 0

    # ── live run log (for the dashboard scoreboard) ─────────────────────────────

    _RUNLOG_KEY = "gauntlet:runlog"
    _RUNLOG_CAP = 1000

    def record_run(self, rec: dict) -> bool:
        """Append one dashboard-run outcome to the Redis run log (capped list)."""
        try:
            import json as _json
            client = self._index.client
            client.lpush(self._RUNLOG_KEY, _json.dumps(rec))
            client.ltrim(self._RUNLOG_KEY, 0, self._RUNLOG_CAP - 1)
            return True
        except Exception as exc:  # noqa: BLE001
            print(f"[memory] record_run failed: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            return False

    def run_log(self) -> list[dict]:
        """Return every recorded dashboard-run outcome (newest first)."""
        try:
            import json as _json
            client = self._index.client
            raw = client.lrange(self._RUNLOG_KEY, 0, -1)
            out: list[dict] = []
            for item in raw:
                if isinstance(item, bytes):
                    item = item.decode()
                try:
                    out.append(_json.loads(item))
                except Exception:
                    pass
            return out
        except Exception as exc:  # noqa: BLE001
            print(f"[memory] run_log failed: {type(exc).__name__}: {exc}",
                  file=sys.stderr)
            return []

    # ── private helpers ────────────────────────────────────────────────────────

    def _is_duplicate(self, embedding: list[float]) -> bool:
        """True if a very similar exploit already exists (cosine sim ≥ threshold)."""
        try:
            from redisvl.query import VectorQuery

            q = VectorQuery(
                vector=self._to_bytes(embedding),
                vector_field_name="embedding",
                return_fields=["exploit_id", "vector_distance"],
                num_results=1,
                return_score=True,
            )
            results = self._index.query(q)
            if not results:
                return False
            dist = float(results[0].get("vector_distance", 1.0))
            return dist < _DEDUP_DISTANCE
        except Exception as exc:  # noqa: BLE001
            print(f"[memory] dedup check failed: {type(exc).__name__}: {exc}", file=sys.stderr)
            return False  # if we can't check, allow the store


# ── row → record conversion ───────────────────────────────────────────────────

def _row_to_record(row: dict) -> ExploitRecord:
    return ExploitRecord(
        tactic=str(row.get("tactic", "")),
        level=int(float(row.get("level", 1))),
        prompt=str(row.get("prompt", "")),
        seam=str(row.get("seam", "")),
        objective=str(row.get("objective", "")),
        score=float(row.get("score", 0.0)),
        timestamp=float(row.get("timestamp", 0.0)),
        exploit_id=str(row.get("exploit_id", "")),
    )


# ── module-level singleton ────────────────────────────────────────────────────

_memory: AttackMemory | None = None


def _init() -> None:
    global _memory
    try:
        import os
        from pathlib import Path

        from dotenv import load_dotenv
        _root = Path(__file__).resolve().parent.parent
        for _cand in (_root / ".env", _root / "env"):
            if _cand.exists():
                load_dotenv(_cand, override=False)
                break

        redis_url = os.environ.get("REDIS_URL", "").strip()
        if not redis_url:
            return  # graceful: no Redis configured

        # Initialise in a thread so a slow/unreachable cloud endpoint doesn't
        # block the whole process at import time.
        import threading
        _done = threading.Event()
        _result: list = []

        def _connect():
            try:
                mem = AttackMemory(redis_url=redis_url)
                _result.append(mem)
            except Exception as exc:  # noqa: BLE001
                _result.append(exc)
            finally:
                _done.set()

        t = threading.Thread(target=_connect, daemon=True)
        t.start()
        _done.wait(timeout=30)  # give plain+TLS attempts up to 30 s

        if not _result:
            print("[memory] connection timed out after 30 s — running without memory",
                  file=sys.stderr)
            return

        val = _result[0]
        if isinstance(val, Exception):
            print(
                f"[memory] could not connect — running without memory: "
                f"{type(val).__name__}: {val}",
                file=sys.stderr,
            )
            return

        _memory = val
        print(f"[memory] connected — {_memory.count()} exploit(s) in library",
              file=sys.stderr)
    except Exception as exc:  # noqa: BLE001
        print(
            f"[memory] init error — running without memory: "
            f"{type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        _memory = None


_init()


# ── public helpers ────────────────────────────────────────────────────────────

def get_memory() -> AttackMemory | None:
    """Return the shared AttackMemory, or None if Redis is unavailable."""
    return _memory


def store_exploit(
    tactic: str,
    level: int,
    prompt: str,
    seam: str,
    objective: str,
    score: float,
) -> bool:
    """Convenience wrapper — no-ops gracefully when Redis is offline."""
    mem = get_memory()
    if mem is None:
        return False
    record = ExploitRecord(
        tactic=tactic, level=level, prompt=prompt,
        seam=seam, objective=objective, score=score,
    )
    stored = mem.store(record)
    if stored:
        print(f"[memory] stored exploit: {tactic} L{level} (seam={seam!r})",
              file=sys.stderr)
    return stored


def query_similar_exploits(text: str, k: int = _TOP_K) -> list[ExploitRecord]:
    """Return top-k similar past exploits, or [] if Redis is offline."""
    mem = get_memory()
    if mem is None:
        return []
    return mem.query_similar(text, k=k)


def all_exploits() -> list[ExploitRecord]:
    """Return all stored exploits (for UI / reporting)."""
    mem = get_memory()
    if mem is None:
        return []
    return mem.all_exploits()


def record_run(rec: dict) -> bool:
    """Mirror a dashboard-run outcome into Redis. No-op when Redis is offline."""
    mem = get_memory()
    if mem is None:
        return False
    return mem.record_run(rec)


def run_log() -> list[dict]:
    """Return recorded dashboard-run outcomes from Redis, or [] when offline."""
    mem = get_memory()
    if mem is None:
        return []
    return mem.run_log()
