"""Optional result cache (ElastiCache Valkey on AWS; off locally). docs/DECISIONS.md C4-C8.

What is cached: the reusable detection result for one exact input - the report without its
per-scan metadata (scan id, timestamp, timing). Never the raw email, the owner, the file name,
the sender history or anything else that belongs to one user's scan.

Key: deckard:scan:<config fingerprint>:<input mode>:<sha256 of the exact input bytes>.
The fingerprint covers the engine, ruleset and scoring versions and the content of every rule
data file (deckard/data/*.json), so any change to detection behaviour changes every key.

The cache is an optimization only. Every error (connect, auth, timeout, bad value) is logged as
cache_error and the scan runs normally. It is enabled only when DECKARD_CACHE_HOST is set.
"""

import hashlib
import json
import logging
import os
import threading
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone

from deckard.data_files import DATA_DIR
from deckard.engine import ENGINE_VERSION, RULESET_VERSION, analyze, report_from_dict, report_to_dict
from deckard.models import DetectionReport, ParsedEmail
from deckard.scoring import SCORING_VERSION

log = logging.getLogger("deckard")

TTL_SECONDS = 3600
KEY_PREFIX = "deckard:scan"
COOL_DOWN_SECONDS = 30  # after an error, skip the cache for a while instead of waiting on every request

_client = None
_client_lock = threading.Lock()
_skip_until = 0.0


def _timeout() -> float:
    """Connect and per-command timeout. Short: a slow cache must cost less than a scan."""
    try:
        return float(os.environ.get("DECKARD_CACHE_TIMEOUT", "0.3"))
    except ValueError:
        return 0.3


def _config_fingerprint() -> str:
    digest = hashlib.sha256(f"{ENGINE_VERSION}|{RULESET_VERSION}|{SCORING_VERSION}".encode())
    for path in sorted(DATA_DIR.glob("*.json")):
        digest.update(path.name.encode())
        digest.update(path.read_bytes())
    return digest.hexdigest()[:16]


CONFIG_FINGERPRINT = _config_fingerprint()


def cache_key(input_mode: str, data: bytes) -> str:
    return f"{KEY_PREFIX}:{CONFIG_FINGERPRINT}:{input_mode}:{hashlib.sha256(data).hexdigest()}"


def enabled() -> bool:
    return bool(os.environ.get("DECKARD_CACHE_HOST"))


def _get_client():
    """One redis-py client per process (it keeps its own connection pool)."""
    global _client
    with _client_lock:
        if _client is None:
            import redis  # only needed when the cache is enabled
            from redis.backoff import NoBackoff
            from redis.retry import Retry

            tls = os.environ.get("DECKARD_CACHE_TLS", "1") != "0"
            _client = redis.Redis(
                host=os.environ["DECKARD_CACHE_HOST"],
                port=int(os.environ.get("DECKARD_CACHE_PORT", "6379")),
                username=os.environ.get("DECKARD_CACHE_USER") or None,
                password=os.environ.get("DECKARD_CACHE_PASSWORD") or None,
                ssl=tls,
                ssl_cert_reqs="required" if tls else None,  # verify the server certificate
                socket_connect_timeout=_timeout(),
                socket_timeout=_timeout(),
                retry_on_timeout=False,
                retry=Retry(NoBackoff(), 0),  # redis-py retries 3x by default; we fall back instead
                health_check_interval=30,
            )
        return _client


def _available() -> bool:
    return enabled() and time.monotonic() >= _skip_until


def _error(operation: str, exc: Exception) -> None:
    global _skip_until
    _skip_until = time.monotonic() + COOL_DOWN_SECONDS
    # Only the exception type: messages can contain host names or protocol details.
    log.warning("cache_error", extra={"fields": {"operation": operation, "error_type": type(exc).__name__}})


def get(key: str) -> dict | None:
    """The cached result, or None on miss, when disabled, or on any error."""
    if not _available():
        return None
    try:
        value = _get_client().get(key)
        return json.loads(value) if value is not None else None
    except Exception as exc:  # noqa: BLE001 - any cache failure must fall back to a normal scan
        _error("get", exc)
        return None


def put(key: str, result: dict) -> None:
    """Best-effort write with the TTL. Errors are logged and ignored."""
    if not _available():
        return
    try:
        _get_client().set(key, json.dumps(result, separators=(",", ":")), ex=TTL_SECONDS)
    except Exception as exc:  # noqa: BLE001
        _error("set", exc)


def close() -> None:
    global _client, _skip_until
    _skip_until = 0.0
    with _client_lock:
        if _client is not None:
            try:
                _client.close()
            except Exception:  # noqa: BLE001
                pass
            _client = None


# ---------------------------------------------------------------- scanning with the cache


def cacheable(email: ParsedEmail, report: DetectionReport) -> bool:
    """Only results that the same input would reproduce later are reused:
    - no rule raised an error (a transient failure must not be served for an hour);
    - not time-dependent: HDR-006 compares Date with the scan time when there is no Received
      header, so that result can change while it sits in the cache."""
    if report.analysis_summary.error:
        return False
    h = email.headers
    return not (h is not None and h.received_at is None and h.message_date is not None)


def reusable_part(report: DetectionReport) -> dict:
    """The report without per-scan metadata. Everything left is a pure function of the input
    bytes and the config fingerprint, so anyone who gets a hit already holds the same input."""
    data = report_to_dict(report)
    del data["metadata"]
    return data


def from_cached(cached: dict, elapsed_ms: float) -> DetectionReport:
    """A new scan (new UUID and UTC timestamp) built from a cached result."""
    metadata = {"scan_id": str(uuid.uuid4()), "timestamp": datetime.now(timezone.utc).isoformat(),
                "engine_version": ENGINE_VERSION, "ruleset_version": RULESET_VERSION,
                "scoring_version": SCORING_VERSION, "execution_time_ms": round(elapsed_ms, 3)}
    return report_from_dict({**cached, "metadata": metadata})


def detect(data: bytes, input_mode: str, parse: Callable[[bytes], ParsedEmail]) -> tuple[DetectionReport, str]:
    """Run detection for one input, using the cache when possible.

    Returns the report and the cache outcome: "hit", "miss" (computed and stored),
    "skip" (computed, not eligible for the cache) or "off" (cache disabled or unavailable)."""
    start = time.perf_counter()
    key = cache_key(input_mode, data)
    available = _available()
    cached = get(key) if available else None
    if cached is not None:
        try:
            report = from_cached(cached, (time.perf_counter() - start) * 1000)
            log.info("cache_hit", extra={"fields": {"input_mode": input_mode}})
            return report, "hit"
        except (KeyError, TypeError, ValueError) as exc:  # unexpected value: ignore it, scan normally
            _error("decode", exc)
    email = parse(data)
    report = analyze(email)
    if not (available and _available()):
        return report, "off"
    if not cacheable(email, report):
        log.info("cache_miss", extra={"fields": {"input_mode": input_mode, "stored": False}})
        return report, "skip"
    put(key, reusable_part(report))
    log.info("cache_miss", extra={"fields": {"input_mode": input_mode, "stored": True}})
    return report, "miss"
