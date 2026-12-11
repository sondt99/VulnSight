"""Accounts, browser sessions and API tokens, stored in PostgreSQL.

Tables (see modules/schema.py):
  users          email + scrypt password hash (modules/crypto).
  user_sessions  one row per signed-in browser; only the SHA-256 of the
                 cookie value is stored.
  api_tokens     bearer tokens for scripts; only the SHA-256 is stored, and
                 the plaintext is shown once, at creation.

Every page and API call checks a session or a token, so the lookup is cached
in-process for a few seconds. Signing out evicts the entry in the process
that served the request; other processes notice within the cache TTL.
"""

from __future__ import annotations

import threading
import time
import unicodedata
from dataclasses import dataclass

from . import crypto, db

MIN_PASSWORD_LENGTH = 8
DEFAULT_SESSION_TTL = 7 * 24 * 3600
#: A label says what uses a token, so it is a few words. The column is
#: unbounded text and the value now arrives from a request rather than
#: from an operator's own terminal.
MAX_LABEL_LENGTH = 100
_LOOKUP_TTL = 30.0


class AccountError(ValueError):
    """A request to change accounts that cannot be honoured, safe to show."""


@dataclass(frozen=True)
class User:
    id: int
    email: str


def _is_invisible(ch: str) -> bool:
    """Whitespace, or a Unicode "other" character: control, format (zero-width
    joiners, bidi overrides), surrogate, private-use or unassigned."""
    return ch.isspace() or unicodedata.category(ch).startswith("C")


def normalize_email(email: str) -> str:
    """The stored form of an email address: trimmed and lower-cased.

    Not an RFC 5322 parser -- an account name. It refuses what no real
    address contains and what would let two accounts look identical: any
    whitespace or invisible character inside it (a tab, a NUL, a zero-width
    space), and more than one "@". Only a space was refused before, so
    `a\\t@example.com` and `a@b@c` were accepted, and a NUL reached the
    database as a query parameter.
    """
    value = (email or "").strip().lower()
    local, sep, domain = value.partition("@")
    if (not sep or not local or not domain or "@" in domain
            or any(_is_invisible(ch) for ch in value)):
        raise AccountError("not a valid email address")
    return value


def _check_password(password: str) -> None:
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise AccountError(
            f"password must be at least {MIN_PASSWORD_LENGTH} characters")


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

def create_user(email: str, password: str) -> User:
    email = normalize_email(email)
    _check_password(password)
    password_hash = crypto.hash_password(password)
    with db.autocommit() as conn:
        row = conn.execute(
            """INSERT INTO users (email, password_hash) VALUES (%s, %s)
               ON CONFLICT (email) DO NOTHING
               RETURNING id, email""",
            (email, password_hash),
        ).fetchone()
    if row is None:
        raise AccountError(f"a user with email {email} already exists")
    return User(**row)


def set_password(email: str, password: str) -> None:
    """Replace a user's password and sign out every one of their sessions."""
    email = normalize_email(email)
    _check_password(password)
    password_hash = crypto.hash_password(password)
    with db.connection() as conn:
        row = conn.execute(
            """UPDATE users SET password_hash = %s, updated_at = now()
                WHERE email = %s RETURNING id""",
            (password_hash, email),
        ).fetchone()
        if row is None:
            raise AccountError(f"no user with email {email}")
        conn.execute("DELETE FROM user_sessions WHERE user_id = %s", (row["id"],))
    _forget_all()


def set_active(email: str, active: bool) -> None:
    email = normalize_email(email)
    with db.connection() as conn:
        row = conn.execute(
            """UPDATE users SET is_active = %s, updated_at = now()
                WHERE email = %s RETURNING id""",
            (active, email),
        ).fetchone()
        if row is None:
            raise AccountError(f"no user with email {email}")
        if not active:
            conn.execute("DELETE FROM user_sessions WHERE user_id = %s", (row["id"],))
    _forget_all()


def list_users() -> list[dict]:
    with db.autocommit() as conn:
        return conn.execute(
            """SELECT email, is_active, created_at, last_login_at
                 FROM users ORDER BY email"""
        ).fetchall()


def count_users() -> int:
    with db.autocommit() as conn:
        row = conn.execute("SELECT count(*) AS n FROM users").fetchone()
    return int(row["n"]) if row else 0


def authenticate(email: str, password: str) -> User | None:
    """The user these credentials belong to, or None.

    An unknown or disabled account costs the same scrypt evaluation as a wrong
    password, so response time does not reveal which emails have accounts.
    """
    try:
        email = normalize_email(email)
    except AccountError:
        crypto.burn_password_check(password or "")
        return None
    with db.autocommit() as conn:
        row = conn.execute(
            "SELECT id, email, password_hash, is_active FROM users WHERE email = %s",
            (email,),
        ).fetchone()
    if row is None or not row["is_active"]:
        crypto.burn_password_check(password or "")
        return None
    if not crypto.verify_password(password or "", row["password_hash"]):
        return None
    with db.connection() as conn:
        if crypto.needs_rehash(row["password_hash"]):
            conn.execute(
                "UPDATE users SET password_hash = %s, updated_at = now() WHERE id = %s",
                (crypto.hash_password(password), row["id"]),
            )
        conn.execute("UPDATE users SET last_login_at = now() WHERE id = %s", (row["id"],))
    return User(id=row["id"], email=row["email"])


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------

_sessions: dict[bytes, tuple[float, User | None]] = {}
_tokens: dict[bytes, tuple[float, bool]] = {}
_lookup_lock = threading.Lock()


def _forget_all() -> None:
    with _lookup_lock:
        _sessions.clear()
        _tokens.clear()


def create_session(user: User, *, ttl_seconds: int = DEFAULT_SESSION_TTL,
                   ip: str | None = None, user_agent: str | None = None) -> str:
    """Start a session; returns the cookie value (never stored)."""
    token = crypto.new_token()
    with db.connection() as conn:
        conn.execute(
            """INSERT INTO user_sessions (user_id, token_hash, expires_at, ip, user_agent)
               VALUES (%s, %s, now() + make_interval(secs => %s), %s, %s)""",
            (user.id, crypto.token_hash(token), ttl_seconds, ip,
             (user_agent or "")[:300] or None),
        )
        # Housekeeping rides on sign-in, which is rare and already slow.
        conn.execute("DELETE FROM user_sessions WHERE expires_at < now()")
    return token


def session_user(token: str | None) -> User | None:
    """The signed-in user for a session cookie, or None."""
    if not token:
        return None
    digest = crypto.token_hash(token)
    now = time.monotonic()
    with _lookup_lock:
        hit = _sessions.get(digest)
    if hit is not None and now - hit[0] < _LOOKUP_TTL:
        return hit[1]
    with db.autocommit() as conn:
        row = conn.execute(
            """UPDATE user_sessions s SET last_seen_at = now()
                 FROM users u
                WHERE s.token_hash = %s AND s.expires_at > now()
                  AND u.id = s.user_id AND u.is_active
            RETURNING u.id, u.email""",
            (digest,),
        ).fetchone()
    user = User(**row) if row else None
    with _lookup_lock:
        if len(_sessions) > 4096:
            _sessions.clear()
        _sessions[digest] = (now, user)
    return user


def end_session(token: str | None) -> None:
    if not token:
        return
    digest = crypto.token_hash(token)
    with db.autocommit() as conn:
        conn.execute("DELETE FROM user_sessions WHERE token_hash = %s", (digest,))
    with _lookup_lock:
        _sessions.pop(digest, None)


# ---------------------------------------------------------------------------
# API tokens
# ---------------------------------------------------------------------------

#: What a token minted without a stated lifetime gets. A token is pasted into
#: a script and forgotten, so the default is an end date rather than forever;
#: `days=None` still means "until revoked" for the cases that need it.
DEFAULT_TOKEN_DAYS = 90
#: Longer than this is indistinguishable from forever, and `days` arrives from
#: a request, so it is bounded rather than trusted.
MAX_TOKEN_DAYS = 365


def token_lifetime(days: int | None) -> int | None:
    """The stored lifetime for a requested one, or None for "until revoked"."""
    if days is None:
        return None
    if not isinstance(days, int) or isinstance(days, bool):
        raise AccountError("the number of days must be a whole number")
    if not 1 <= days <= MAX_TOKEN_DAYS:
        raise AccountError(
            f"a token lasts between 1 and {MAX_TOKEN_DAYS} days, or until revoked")
    return days


def create_api_token(label: str, *, created_by: User | None = None,
                     days: int | None = DEFAULT_TOKEN_DAYS) -> str:
    """Mint a bearer token; returns the plaintext, which is not stored.

    `days` is how long it stays valid; None means until it is revoked.
    """
    label = (label or "").strip()
    if not label:
        raise AccountError("an API token needs a label saying what uses it")
    if len(label) > MAX_LABEL_LENGTH:
        raise AccountError(f"a label may not exceed {MAX_LABEL_LENGTH} characters")
    lifetime = token_lifetime(days)
    token = crypto.new_token()
    # Computed by the database, not by this process: a host whose clock is
    # minutes off would otherwise mint tokens that expire early or late by
    # that much, against a now() the validator reads from the server.
    with db.autocommit() as conn:
        conn.execute(
            "INSERT INTO api_tokens (label, token_hash, created_by, expires_at) "
            "VALUES (%s, %s, %s, CASE WHEN %s::int IS NULL THEN NULL "
            "                         ELSE now() + make_interval(days => %s::int) END)",
            (label, crypto.token_hash(token),
             created_by.id if created_by else None, lifetime, lifetime),
        )
    return token


def api_token_valid(token: str | None) -> bool:
    if not token:
        return False
    digest = crypto.token_hash(token)
    now = time.monotonic()
    with _lookup_lock:
        hit = _tokens.get(digest)
    if hit is not None and now - hit[0] < _LOOKUP_TTL:
        return hit[1]
    with db.autocommit() as conn:
        row = conn.execute(
            """UPDATE api_tokens SET last_used_at = now()
                WHERE token_hash = %s AND revoked_at IS NULL
                  AND (expires_at IS NULL OR expires_at > now())
            RETURNING id""",
            (digest,),
        ).fetchone()
    valid = row is not None
    with _lookup_lock:
        if len(_tokens) > 4096:
            _tokens.clear()
        _tokens[digest] = (now, valid)
    return valid


def revoke_api_token(token_id: int) -> bool:
    with db.autocommit() as conn:
        cur = conn.execute(
            "UPDATE api_tokens SET revoked_at = now() "
            "WHERE id = %s AND revoked_at IS NULL",
            (token_id,),
        )
        revoked = bool(cur.rowcount)
    _forget_all()
    return revoked


def delete_api_token(token_id: int) -> bool:
    """Remove a token's row entirely. True when there was one to remove.

    Revoking keeps the record: who made it, what used it, when it stopped.
    Deleting throws that away, which is why the caller asks for a password
    first. The lookup cache is cleared either way, so a deleted token stops
    being accepted at once rather than within 30 seconds.
    """
    with db.autocommit() as conn:
        cur = conn.execute("DELETE FROM api_tokens WHERE id = %s", (token_id,))
        deleted = bool(cur.rowcount)
    _forget_all()
    return deleted


def password_matches(user: User, password: str) -> bool:
    """Whether this is the signed-in person's own password.

    For re-authenticating a step that cannot be undone. It costs the same
    scrypt evaluation whatever the answer, and reads the hash fresh rather
    than trusting the session, so a password changed in another browser
    takes effect here immediately.
    """
    with db.autocommit() as conn:
        row = conn.execute(
            "SELECT password_hash, is_active FROM users WHERE id = %s", (user.id,)
        ).fetchone()
    if row is None or not row["is_active"]:
        crypto.burn_password_check(password or "")
        return False
    return crypto.verify_password(password or "", row["password_hash"])


def list_api_tokens(*, live_only: bool = False) -> list[dict]:
    """Every token, or only the ones a request would still be accepted with.

    `state` is what the row means rather than three timestamps a caller has
    to compare for itself: a page that renders "expired" from a date does the
    comparison in the browser's clock, which is not the one the validator
    uses.
    """
    with db.autocommit() as conn:
        rows = conn.execute(
            """SELECT t.id, t.label, u.email AS created_by, t.created_at,
                      t.last_used_at, t.revoked_at, t.expires_at,
                      CASE WHEN t.revoked_at IS NOT NULL THEN 'revoked'
                           WHEN t.expires_at IS NOT NULL
                            AND t.expires_at <= now() THEN 'expired'
                           ELSE 'live' END AS state
                 FROM api_tokens t LEFT JOIN users u ON u.id = t.created_by
                ORDER BY t.id"""
        ).fetchall()
    return [r for r in rows if r["state"] == "live"] if live_only else rows
