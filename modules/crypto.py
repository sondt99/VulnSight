"""Secrets at rest.

Two different problems, two different tools:

* **Credentials the app must use** (AI provider keys) are encrypted with
  AES-256-GCM under ``VULNSIGHT_SECRET_KEY``. The key lives in the
  environment, never in the database, so a leaked dump or backup is not a
  leaked key. GCM authenticates as well as encrypts, and every ciphertext is
  bound to what it belongs to (``context``), so a blob copied onto another
  row fails to decrypt instead of silently becoming that row's key.
* **Passwords the app must only verify** are hashed with scrypt, which is
  memory-hard: each guess costs an attacker 128 MiB and a measurable fraction
  of a second, which is the point. Nothing can turn a stored hash back into
  the password.

Session cookies and API tokens are high-entropy random strings, so a plain
SHA-256 is the right storage form for them: there is nothing to brute-force.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import threading
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SECRET_KEY_ENV = "VULNSIGHT_SECRET_KEY"

_CIPHER_VERSION = b"\x01"
_NONCE_BYTES = 12


class SecretKeyError(RuntimeError):
    """VULNSIGHT_SECRET_KEY is missing or malformed."""


class DecryptionError(RuntimeError):
    """A ciphertext did not authenticate: wrong key, wrong row, or tampered."""


def generate_secret_key() -> str:
    """A fresh 256-bit key, in the form VULNSIGHT_SECRET_KEY expects."""
    return base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")


def _master_key() -> bytes:
    raw = os.environ.get(SECRET_KEY_ENV, "").strip()
    if not raw:
        raise SecretKeyError(
            f"{SECRET_KEY_ENV} is not set. It encrypts the AI keys stored in "
            f"the database; generate one with `python -m modules.admin "
            f"secret-key` and keep it out of the database."
        )
    try:
        key = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
    except ValueError as exc:
        raise SecretKeyError(f"{SECRET_KEY_ENV} is not valid base64") from exc
    if len(key) != 32:
        raise SecretKeyError(
            f"{SECRET_KEY_ENV} must decode to 32 bytes, got {len(key)}")
    return key


def secret_key_configured() -> bool:
    try:
        _master_key()
    except SecretKeyError:
        return False
    return True


def encrypt(plaintext: str, *, context: str) -> bytes:
    """Encrypt *plaintext*, bound to *context* (e.g. "ai_api_key:glm")."""
    nonce = os.urandom(_NONCE_BYTES)
    sealed = AESGCM(_master_key()).encrypt(
        nonce, plaintext.encode("utf-8"), context.encode("utf-8"))
    return _CIPHER_VERSION + nonce + sealed


def decrypt(blob: bytes, *, context: str) -> str:
    blob = bytes(blob)
    if len(blob) < 1 + _NONCE_BYTES + 16 or blob[:1] != _CIPHER_VERSION:
        raise DecryptionError("unrecognised ciphertext format")
    nonce = blob[1:1 + _NONCE_BYTES]
    try:
        plain = AESGCM(_master_key()).decrypt(
            nonce, blob[1 + _NONCE_BYTES:], context.encode("utf-8"))
    except InvalidTag as exc:
        raise DecryptionError(
            "ciphertext did not authenticate (wrong VULNSIGHT_SECRET_KEY, "
            "or the value was moved or altered)") from exc
    return plain.decode("utf-8")


def key_fingerprint(token: str) -> str:
    """Stable, non-reversible id for an API key: SHA-256, first 32 hex chars."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:32]


def token_hash(token: str) -> bytes:
    """Storage form of a session cookie or API token."""
    return hashlib.sha256(token.encode("utf-8")).digest()


def new_token() -> str:
    return secrets.token_urlsafe(32)


# ---------------------------------------------------------------------------
# Passwords
# ---------------------------------------------------------------------------

# OWASP's floor for scrypt: N=2^17, r=8, p=1 -- 128 MiB per evaluation.
SCRYPT_N = 2 ** 17
SCRYPT_R = 8
SCRYPT_P = 1
_SALT_BYTES = 16
_HASH_BYTES = 32
_SCHEME = "scrypt"

# How many scrypt evaluations may run at once in this process. Each holds
# 128 MiB for its duration, and the sign-in form is the one route anyone can
# reach without credentials: eight concurrent attempts against the default
# eight-thread worker took it to 1.1 GB. Past the cap an attempt waits for a
# slot instead of allocating, so memory is bounded at cap x 128 MiB however
# many arrive. The wait is short -- one evaluation is a fraction of a second.
SCRYPT_CONCURRENCY_ENV = "VULNSIGHT_SCRYPT_CONCURRENCY"
DEFAULT_SCRYPT_CONCURRENCY = 2

_scrypt_gate: threading.BoundedSemaphore | None = None
_scrypt_gate_lock = threading.Lock()


def scrypt_concurrency() -> int:
    """VULNSIGHT_SCRYPT_CONCURRENCY, at least 1; the default when unset or bad."""
    raw = os.environ.get(SCRYPT_CONCURRENCY_ENV, "").strip()
    try:
        value = int(raw) if raw else DEFAULT_SCRYPT_CONCURRENCY
    except ValueError:
        value = DEFAULT_SCRYPT_CONCURRENCY
    return max(1, value)


def _gate() -> threading.BoundedSemaphore:
    """The process-wide scrypt semaphore, sized on first use.

    Built lazily rather than at import: this module is imported before
    modules.config has loaded .env, so a cap set there would be missed.
    """
    global _scrypt_gate
    gate = _scrypt_gate
    if gate is None:
        with _scrypt_gate_lock:
            if _scrypt_gate is None:
                _scrypt_gate = threading.BoundedSemaphore(scrypt_concurrency())
            gate = _scrypt_gate
    return gate


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    # NFKC, so the same password typed on two keyboards (composed vs.
    # decomposed accents, full-width digits) is the same password.
    normalized = unicodedata.normalize("NFKC", password).encode("utf-8")
    # Every evaluation -- hashing, verifying, and the decoy for an unknown
    # account -- passes through the one gate. A decoy that skipped it would
    # answer faster under load than a real check, and the difference would
    # say which emails have accounts.
    with _gate():
        return hashlib.scrypt(normalized, salt=salt, n=n, r=r, p=p,
                              maxmem=256 * 1024 * 1024, dklen=_HASH_BYTES)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii").rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.b64decode(text + "=" * (-len(text) % 4))


def hash_password(password: str) -> str:
    """`scrypt$<n>$<r>$<p>$<salt>$<hash>` -- self-describing, so the cost can
    be raised later without invalidating existing hashes."""
    salt = os.urandom(_SALT_BYTES)
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"{_SCHEME}${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64(salt)}${_b64(digest)}"


def _parse(encoded: str) -> tuple[int, int, int, bytes, bytes] | None:
    parts = encoded.split("$")
    if len(parts) != 6 or parts[0] != _SCHEME:
        return None
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        return n, r, p, _unb64(parts[4]), _unb64(parts[5])
    except ValueError:
        return None


def verify_password(password: str, encoded: str) -> bool:
    parsed = _parse(encoded or "")
    if parsed is None:
        return False
    n, r, p, salt, expected = parsed
    return hmac.compare_digest(_scrypt(password, salt, n, r, p), expected)


def needs_rehash(encoded: str) -> bool:
    """True when *encoded* was made with weaker parameters than today's."""
    parsed = _parse(encoded or "")
    if parsed is None:
        return True
    n, r, p, _salt, _digest = parsed
    return (n, r, p) != (SCRYPT_N, SCRYPT_R, SCRYPT_P)


_dummy_hash: str | None = None


def burn_password_check(password: str) -> None:
    """Spend the same time as a real verification, for an unknown account.

    Without it, "no such user" answers in microseconds and "wrong password"
    in a third of a second, and the difference enumerates accounts.
    """
    global _dummy_hash
    if _dummy_hash is None:
        _dummy_hash = hash_password(secrets.token_urlsafe(16))
    verify_password(password, _dummy_hash)
