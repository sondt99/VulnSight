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

def create_api_token(label: str, *, created_by: User | None = None) -> str:
    """Mint a bearer token; returns the plaintext, which is not stored."""
    label = (label or "").strip()
    if not label:
        raise AccountError("an API token needs a label saying what uses it")
    token = crypto.new_token()
    with db.autocommit() as conn:
        conn.execute(
            "INSERT INTO api_tokens (label, token_hash, created_by) VALUES (%s, %s, %s)",
            (label, crypto.token_hash(token), created_by.id if created_by else None),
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


def list_api_tokens() -> list[dict]:
    with db.autocommit() as conn:
        return conn.execute(
            """SELECT t.id, t.label, u.email AS created_by, t.created_at,
                      t.last_used_at, t.revoked_at
                 FROM api_tokens t LEFT JOIN users u ON u.id = t.created_by
                ORDER BY t.id"""
        ).fetchall()
