"""AI providers, their API keys, and key cooldowns, stored in PostgreSQL.

Tables (see modules/schema.py):
  ai_providers      endpoint and model per provider; at most one is active.
  ai_api_keys       the provider's keys, AES-256-GCM encrypted (modules/crypto),
                    in rotation order.
  ai_key_cooldowns  keys known to be spent, by fingerprint, until when.

ai_classifier.load_config() reads the active provider from here on every
call, so the read is cached for a few seconds: the index page and every
classify request ask for it, and a round trip each time would be paid on the
hot path for data that changes when an operator runs an admin command.
"""

from __future__ import annotations

import logging
import re
import threading
import time
from dataclasses import dataclass, field

from . import crypto, db

logger = logging.getLogger(__name__)

_CACHE_TTL = 30.0
# The CHECK on ai_providers.name, checked here first so a bad name is a
# sentence rather than a CheckViolation traceback.
_PROVIDER_NAME_RE = re.compile(r"[a-z][a-z0-9_]*")


class StoreError(ValueError):
    """A request the store cannot honour, worded to be shown to the operator."""


@dataclass(frozen=True)
class StoredProvider:
    name: str
    base_url: str
    model: str
    tokens: list[str] = field(repr=False)


@dataclass(frozen=True)
class StoredKey:
    fingerprint: str
    label: str | None
    position: int


# A failure to decrypt is cached like any other answer: it is a configuration
# state, not a transient error, and without the entry every page load paid a
# database round trip and wrote an ERROR line to report the same thing again.
_CacheValue = StoredProvider | None | crypto.SecretKeyError | crypto.DecryptionError
_cache: dict[str | None, tuple[float, _CacheValue]] = {}
_cache_lock = threading.Lock()


def invalidate() -> None:
    with _cache_lock:
        _cache.clear()


def _name(provider: str) -> str:
    """Provider names are stored lowercase; every lookup folds the same way,
    so `ai key add GLM` finds the provider `ai provider set GLM` created."""
    return provider.strip().lower()


def _context(provider: str) -> str:
    return f"ai_api_key:{provider}"


def _cached(value: _CacheValue) -> StoredProvider | None:
    if isinstance(value, (crypto.SecretKeyError, crypto.DecryptionError)):
        # A fresh instance per raise: re-raising the one cached object from
        # several request threads would have them overwrite each other's
        # traceback on it.
        raise type(value)(*value.args)
    return value


def _decrypt_keys(provider: str, fingerprints: list[str], blobs: list[bytes]) -> list[str]:
    """The provider's keys that decrypt, in rotation order.

    One key that does not -- added with `ai key add` while
    VULNSIGHT_SECRET_KEY was wrong, say -- used to fail the whole list, so a
    single bad row took every good key down with it and the provider read as
    not configured. It is skipped, with an ERROR naming its fingerprint so it
    can be removed. Only when no key decrypts is that the failure it looks
    like, and it is raised.
    """
    context = _context(provider)
    tokens: list[str] = []
    unreadable: list[str] = []
    last_error: crypto.DecryptionError | None = None
    for fingerprint, blob in zip(fingerprints, blobs, strict=True):
        try:
            tokens.append(crypto.decrypt(blob, context=context))
        except crypto.DecryptionError as exc:
            unreadable.append(fingerprint)
            last_error = exc
    if unreadable and not tokens:
        raise crypto.DecryptionError(
            f"none of the {len(unreadable)} key(s) stored for AI provider "
            f"{provider!r} decrypt ({', '.join(unreadable)}): {last_error}")
    for fingerprint in unreadable:
        logger.error(
            "AI key %s of provider %r does not decrypt under the current %s "
            "and is skipped (%s). Remove it with `python -m modules.admin ai "
            "key remove %s %s`, or restore the secret it was stored with.",
            fingerprint, provider, crypto.SECRET_KEY_ENV, last_error,
            provider, fingerprint)
    return tokens


def load_provider(name: str | None = None) -> StoredProvider | None:
    """The named provider, or the active one when *name* is None.

    None when there is no such provider in the database. A key that does not
    decrypt is skipped and logged; when none of them decrypt -- or
    VULNSIGHT_SECRET_KEY is missing -- this raises: a wrong secret is a
    configuration error the operator must see, not a provider that quietly
    has no keys. The answer, failure included, is cached for _CACHE_TTL.
    """
    name = _name(name) if name is not None else None
    now = time.monotonic()
    with _cache_lock:
        hit = _cache.get(name)
    if hit is not None and now - hit[0] < _CACHE_TTL:
        return _cached(hit[1])
    # Provider and keys in one statement: one round trip, one snapshot.
    with db.autocommit() as conn:
        row = conn.execute(
            """SELECT p.name, p.base_url, p.model,
                      COALESCE(array_agg(k.fingerprint ORDER BY k.position, k.id)
                               FILTER (WHERE k.id IS NOT NULL), '{}') AS fingerprints,
                      COALESCE(array_agg(k.ciphertext ORDER BY k.position, k.id)
                               FILTER (WHERE k.id IS NOT NULL), '{}') AS keys
                 FROM ai_providers p
                 LEFT JOIN ai_api_keys k ON k.provider = p.name
                WHERE (%s::text IS NULL AND p.is_active) OR p.name = %s
                GROUP BY p.name""",
            (name, name),
        ).fetchone()
    value: _CacheValue = None
    if row is not None:
        try:
            value = StoredProvider(
                name=row["name"],
                base_url=row["base_url"],
                model=row["model"],
                tokens=_decrypt_keys(row["name"], row["fingerprints"], row["keys"]),
            )
        except (crypto.SecretKeyError, crypto.DecryptionError) as exc:
            # Logged here, once per read, rather than by each caller once per
            # request: the cached failure is re-raised silently until it expires.
            logger.error("AI provider %r has keys stored and none can be used, "
                         "so AI is unconfigured: %s", row["name"], exc)
            value = exc
    with _cache_lock:
        _cache[name] = (now, value)
    return _cached(value)


def has_providers() -> bool:
    with db.autocommit() as conn:
        row = conn.execute("SELECT EXISTS (SELECT 1 FROM ai_providers) AS any").fetchone()
    return bool(row and row["any"])


def save_provider(name: str, base_url: str, model: str, *, activate: bool = False) -> None:
    name = _name(name)
    if not _PROVIDER_NAME_RE.fullmatch(name):
        raise StoreError(f"invalid provider name {name!r}: use lowercase letters, "
                         f"digits and _, starting with a letter")
    if not base_url.strip() or not model.strip():
        raise StoreError("a provider needs a base URL and a model; neither may be blank")
    with db.connection() as conn:
        if activate:
            conn.execute("UPDATE ai_providers SET is_active = false WHERE is_active "
                         "AND name <> %s", (name,))
        conn.execute(
            """INSERT INTO ai_providers (name, base_url, model, is_active)
               VALUES (%s, %s, %s, %s)
               ON CONFLICT (name) DO UPDATE SET
                 base_url = excluded.base_url,
                 model = excluded.model,
                 is_active = ai_providers.is_active OR excluded.is_active,
                 updated_at = now()""",
            (name, base_url.strip(), model.strip(), activate),
        )
    invalidate()


def activate_provider(name: str) -> bool:
    name = _name(name)
    with db.connection() as conn:
        conn.execute("UPDATE ai_providers SET is_active = false WHERE is_active")
        cur = conn.execute(
            "UPDATE ai_providers SET is_active = true, updated_at = now() WHERE name = %s",
            (name,),
        )
        found = bool(cur.rowcount)
        if not found:
            conn.rollback()
    invalidate()
    return found


def list_providers() -> list[dict]:
    with db.autocommit() as conn:
        return conn.execute(
            """SELECT p.name, p.base_url, p.model, p.is_active,
                      count(k.id) AS key_count
                 FROM ai_providers p LEFT JOIN ai_api_keys k ON k.provider = p.name
                GROUP BY p.name ORDER BY p.name"""
        ).fetchall()


def _check_existing_keys(conn: db.Connection, provider: str) -> None:
    """Refuse unless *provider* exists and each key it holds decrypts now.

    `ai key add` under a wrong VULNSIGHT_SECRET_KEY used to succeed, sealing
    the new key under a different secret from its neighbours: whichever
    secret the server then ran with, part of the rotation could not be read.
    """
    rows = conn.execute(
        """SELECT k.fingerprint, k.ciphertext
             FROM ai_providers p LEFT JOIN ai_api_keys k ON k.provider = p.name
            WHERE p.name = %s
            ORDER BY k.position, k.id""",
        (provider,),
    ).fetchall()
    if not rows:
        raise StoreError(f"no provider named {provider!r}; create it first with "
                         f"`ai provider set {provider} --base-url URL --model MODEL`")
    stored = [row for row in rows if row["fingerprint"] is not None]
    context = _context(provider)
    unreadable = []
    for row in stored:
        try:
            crypto.decrypt(row["ciphertext"], context=context)
        except crypto.DecryptionError:
            unreadable.append(row["fingerprint"])
    if unreadable:
        raise crypto.DecryptionError(
            f"{len(unreadable)} of the {len(stored)} key(s) already stored for "
            f"{provider!r} do not decrypt under the current {crypto.SECRET_KEY_ENV} "
            f"({', '.join(unreadable)}), so nothing was added: a new key would be "
            f"sealed under a different secret from them. Set "
            f"{crypto.SECRET_KEY_ENV} to the secret they were stored with, or "
            f"remove them with `ai key remove {provider} FINGERPRINT`.")


def check_keys_addable(provider: str) -> None:
    """Raise StoreError or DecryptionError if add_keys would refuse *provider*.

    For the admin CLI to call before prompting for a key, so an operator does
    not paste a secret only to be told the provider does not exist.
    """
    with db.autocommit() as conn:
        _check_existing_keys(conn, _name(provider))


def add_keys(provider: str, tokens: list[str], *,
             label: str | None = None) -> list[tuple[str, bool]]:
    """Append *tokens* to the provider's rotation, in one transaction.

    Returns (fingerprint, added) per token. A key already stored for the
    provider is left where it is: the rotation order is the order keys were
    added, and re-adding one must not move it.
    """
    provider = _name(provider)
    tokens = [token.strip() for token in tokens]
    if not tokens or not all(tokens):
        raise StoreError("empty API key")
    # Encrypted first: a missing VULNSIGHT_SECRET_KEY fails before any I/O.
    sealed = [(crypto.key_fingerprint(token), crypto.encrypt(token, context=_context(provider)))
              for token in tokens]
    results = []
    with db.connection() as conn:
        _check_existing_keys(conn, provider)
        for fingerprint, ciphertext in sealed:
            cur = conn.execute(
                """INSERT INTO ai_api_keys (provider, fingerprint, ciphertext, position, label)
                   SELECT %s, %s, %s,
                          COALESCE((SELECT max(position) FROM ai_api_keys
                                     WHERE provider = %s), 0) + 1,
                          %s
                   ON CONFLICT (provider, fingerprint) DO NOTHING""",
                (provider, fingerprint, ciphertext, provider, label),
            )
            results.append((fingerprint, bool(cur.rowcount)))
    invalidate()
    return results


def add_key(provider: str, token: str, *, label: str | None = None) -> tuple[str, bool]:
    """Append one key; see add_keys. Returns (fingerprint, added)."""
    return add_keys(provider, [token], label=label)[0]


def remove_key(provider: str, fingerprint_prefix: str) -> int:
    """Delete the provider's keys whose fingerprint starts with the prefix."""
    provider = _name(provider)
    prefix = fingerprint_prefix.strip().lower()
    # Hex only: the prefix goes into LIKE, where `_` and `%` are wildcards --
    # `______` passed a length check and deleted every key the provider had.
    if not re.fullmatch(r"[0-9a-f]{6,32}", prefix):
        raise StoreError("give at least 6 hex characters of the fingerprint "
                         "(see `ai key list`)")
    with db.autocommit() as conn:
        cur = conn.execute(
            "DELETE FROM ai_api_keys WHERE provider = %s AND fingerprint LIKE %s",
            (provider, prefix + "%"),
        )
        removed = cur.rowcount or 0
    invalidate()
    return removed


def list_keys(provider: str) -> list[StoredKey]:
    provider = _name(provider)
    with db.autocommit() as conn:
        rows = conn.execute(
            "SELECT fingerprint, label, position FROM ai_api_keys "
            "WHERE provider = %s ORDER BY position, id",
            (provider,),
        ).fetchall()
    return [StoredKey(**row) for row in rows]


# ---------------------------------------------------------------------------
# Cooldowns
# ---------------------------------------------------------------------------

def load_cooldowns(fingerprints: list[str]) -> dict[str, float]:
    """Unexpired cooldowns among *fingerprints*, as {fingerprint: epoch until}."""
    if not fingerprints:
        return {}
    with db.autocommit() as conn:
        rows = conn.execute(
            """SELECT fingerprint, cooldown_until FROM ai_key_cooldowns
                WHERE fingerprint = ANY(%s) AND cooldown_until > %s""",
            (fingerprints, time.time()),
        ).fetchall()
    return {row["fingerprint"]: float(row["cooldown_until"]) for row in rows}


def extend_cooldown(fingerprint: str, until: float) -> None:
    """Record a cooldown, never shortening one already recorded.

    GREATEST() in the upsert, so a 30-second throttle cannot overwrite a
    12-hour quota cooldown -- and the max is taken by the database, so two
    processes marking keys at once cannot lose each other's writes the way
    two writers of one JSON file did.
    """
    with db.autocommit() as conn:
        conn.execute(
            """INSERT INTO ai_key_cooldowns (fingerprint, cooldown_until)
               VALUES (%s, %s)
               ON CONFLICT (fingerprint) DO UPDATE SET
                 cooldown_until = GREATEST(ai_key_cooldowns.cooldown_until,
                                           excluded.cooldown_until),
                 updated_at = now()""",
            (fingerprint, until),
        )
