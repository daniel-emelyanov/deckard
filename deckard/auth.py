"""Owner binding for the private demo: one owner, two independent secrets.

Deckard had no user accounts. Gmail scans must not land in the anonymous history, so the
smallest explicit binding is used (docs/DECISIONS.md G3):

- DECKARD_OWNER_KEY  - the owner types it on /login; the browser gets a signed session cookie.
- DECKARD_ADDON_KEY  - the Gmail add-on sends it as "Authorization: Bearer ...".
- DECKARD_OWNER_ID   - the owner name both credentials map to (default "owner").

The owner comes only from a verified credential, never from anything inside an email.
A missing or too-short secret disables that path (fail closed). Secrets are read from the
environment, never from files in Git, and are never logged.
"""

import hashlib
import hmac
import os
import re
import time

MIN_SECRET_LENGTH = 16
SESSION_COOKIE = "deckard_session"
SESSION_SECONDS = 12 * 3600
OWNER_ID_PATTERN = re.compile(r"^[a-z0-9_-]{1,32}$")


def _secret(name: str) -> str | None:
    value = os.environ.get(name, "")
    return value if len(value) >= MIN_SECRET_LENGTH else None


def owner_id() -> str:
    value = os.environ.get("DECKARD_OWNER_ID", "owner").strip().lower()
    return value if OWNER_ID_PATTERN.match(value) else "owner"


def sign_in_configured() -> bool:
    return _secret("DECKARD_OWNER_KEY") is not None


def addon_configured() -> bool:
    return _secret("DECKARD_ADDON_KEY") is not None and sign_in_configured()


def _equal(given: str, expected: str) -> bool:
    return hmac.compare_digest(given.encode("utf-8"), expected.encode("utf-8"))


def check_owner_key(given: str) -> str | None:
    """The owner id if the sign-in key is right, else None."""
    expected = _secret("DECKARD_OWNER_KEY")
    if expected is None or not given:
        return None
    return owner_id() if _equal(given, expected) else None


def check_addon_header(authorization: str | None) -> str | None:
    """The owner id if the add-on's bearer key is right, else None."""
    expected = _secret("DECKARD_ADDON_KEY")
    if expected is None or not sign_in_configured() or not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    return owner_id() if _equal(token.strip(), expected) else None


# ---------------------------------------------------------------- session cookie


def _session_key() -> bytes | None:
    # Derived from the owner key: rotating the key also ends every session.
    owner_key = _secret("DECKARD_OWNER_KEY")
    if owner_key is None:
        return None
    return hmac.new(owner_key.encode("utf-8"), b"deckard-session-v1", hashlib.sha256).digest()


def make_session(owner: str, now: float | None = None) -> str:
    key = _session_key()
    if key is None:
        raise RuntimeError("sign-in is not configured")
    expires = int((now or time.time()) + SESSION_SECONDS)
    payload = f"{owner}|{expires}"
    signature = hmac.new(key, payload.encode("utf-8"), hashlib.sha256).hexdigest()
    return f"{payload}|{signature}"


def read_session(cookie: str | None, now: float | None = None) -> str | None:
    """The owner id from a valid, unexpired session cookie, else None."""
    key = _session_key()
    if key is None or not cookie or cookie.count("|") != 2:
        return None
    owner, expires, signature = cookie.split("|")
    expected = hmac.new(key, f"{owner}|{expires}".encode("utf-8"), hashlib.sha256).hexdigest()
    if not _equal(signature, expected) or not expires.isdigit():
        return None
    if int(expires) < (now or time.time()) or owner != owner_id():
        return None
    return owner


def cookie_secure() -> bool:
    """Secure cookies unless explicitly turned off for plain-http local testing."""
    return os.environ.get("DECKARD_COOKIE_SECURE", "1") != "0"


def safe_next(path: str | None) -> str:
    """Only a local path may be a post-login redirect target (no open redirect)."""
    if not path or not path.startswith("/") or path.startswith("//") or "\\" in path:
        return "/"
    if any(ord(ch) < 32 for ch in path):
        return "/"
    return path
