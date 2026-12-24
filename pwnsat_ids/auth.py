"""Single-passphrase gate for the IDS console, session in a signed cookie.

Not a user system: one operator passphrase (PWNSAT_IDS_PASSPHRASE). It keeps
the detector's window off a shared network, nothing more. If the env var is
unset, a passphrase is generated and logged at startup, like C3's MCP token.
"""
from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import time

log = logging.getLogger("pwnsat_ids.auth")

COOKIE_NAME = "pwnids_session"
_TTL = 12 * 3600


def _secret() -> bytes:
    s = os.environ.get("PWNSAT_IDS_SECRET")
    if not s:
        s = secrets.token_hex(16)
        os.environ["PWNSAT_IDS_SECRET"] = s
    return s.encode()


def passphrase() -> str:
    p = os.environ.get("PWNSAT_IDS_PASSPHRASE")
    if not p:
        p = secrets.token_urlsafe(9)
        os.environ["PWNSAT_IDS_PASSPHRASE"] = p
        log.warning("IDS console passphrase: %s", p)
    return p


def check_passphrase(candidate: str) -> bool:
    return hmac.compare_digest(candidate or "", passphrase())


def issue_session() -> str:
    exp = str(int(time.time()) + _TTL)
    sig = hmac.new(_secret(), exp.encode(), hashlib.sha256).hexdigest()
    return f"{exp}.{sig}"


def verify_session(token: str | None) -> bool:
    if not token or "." not in token:
        return False
    exp, sig = token.rsplit(".", 1)
    good = hmac.new(_secret(), exp.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, good):
        return False
    try:
        return int(exp) > time.time()
    except ValueError:
        return False
