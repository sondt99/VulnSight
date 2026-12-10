"""Request security: CSRF origin checks, bearer tokens, rate limits.

Authentication itself -- accounts, sessions, API tokens -- lives in
modules/accounts.py; this module holds the request-level checks around it.
"""

from __future__ import annotations

import hmac
import ipaddress
import logging
import os
import threading
import time
from collections import OrderedDict, deque
from urllib.parse import urlsplit

from . import db

logger = logging.getLogger(__name__)

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_CROSS_SITE = frozenset({"cross-site", "same-site"})


def env_flag(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on", "enabled")


def env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


def configured_host(value: str) -> str:
    """Normalize an allowlisted host from config (name, IPv4/IPv6, optional port)."""
    text = (value or "").strip()
    if not text:
        return ""
    bare = text.strip("[]")
    try:
        return canonical_host(str(ipaddress.ip_address(bare)))
    except ValueError:
        pass
    if "://" not in text:
        text = "http://" + text
    host, ok = _hostname_from_url(text)
    return host if ok else ""


#: Vercel sets these on every function to the deployment's own domains: the
#: project's production domain, the branch's, and the one this deployment was
#: built under. They come from the platform, not from a request, so they are
#: as trustworthy as VULNSIGHT_PUBLIC_HOST -- and without them a fresh Vercel
#: deploy refused its own sign-in form as cross-origin.
VERCEL_HOST_VARS = ("VERCEL_PROJECT_PRODUCTION_URL", "VERCEL_BRANCH_URL", "VERCEL_URL")


def public_hosts_from_env() -> list[str]:
    """Host names the CSRF check accepts besides loopback and the server's
    literal IP: VULNSIGHT_PUBLIC_HOST, and on Vercel the deployment's own."""
    parts = os.environ.get("VULNSIGHT_PUBLIC_HOST", "").split(",")
    if os.environ.get("VERCEL") == "1":
        parts += [os.environ.get(name, "") for name in VERCEL_HOST_VARS]
    hosts: list[str] = []
    for part in parts:
        host = configured_host(part)
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def canonical_host(host: str | None) -> str:
    """Lowercase hostname; compress IPs; map every loopback address to one of LOOPBACK_HOSTS."""
    if not host:
        return ""
    text = host.strip().lower().rstrip(".")
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return text
    if ip.is_loopback:
        return "127.0.0.1" if ip.version == 4 else "::1"
    return ip.compressed


def is_loopback_bind(host: str) -> bool:
    """True if *host* is a loopback listen address (not 0.0.0.0 / ::)."""
    text = (host or "").strip().lower().strip("[]")
    if text in {"127.0.0.1", "localhost", "::1"}:
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


def assert_safe_debug(host: str, debug: bool) -> None:
    """Werkzeug's debugger is RCE; never enable it on a non-loopback bind."""
    if not debug:
        return
    if is_loopback_bind(host):
        return
    raise SystemExit(
        "Refusing --debug on a non-loopback bind. The Werkzeug debugger "
        "is remote code execution if the port is reachable."
    )


def _hostname_from_url(value: str) -> tuple[str, bool]:
    """Return (canonical hostname, ok). ok is False if the URL is unusable as an Origin."""
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return "", False
    if parts.scheme not in ("http", "https"):
        return "", False
    # Reject userinfo and parser tricks such as http://evil@127.0.0.1
    if "@" in (parts.netloc or ""):
        return "", False
    if parts.username is not None or parts.password is not None:
        return "", False
    try:
        # Invalid ports (e.g. http://127.0.0.1:5000.evil.com) raise here.
        # hostname itself still returns 127.0.0.1, so this check is required.
        # Assigned, not a bare expression: the point is the ValueError.
        _ = parts.port
    except ValueError:
        return "", False
    host = canonical_host(parts.hostname)
    if not host:
        return "", False
    return host, True


def origin_allowed(origin: str, request_host: str, extra_hosts: list[str] | None = None) -> bool:
    """Allow an Origin/Referer only for loopback, configured hosts, or a matching literal IP."""
    host, ok = _hostname_from_url(origin)
    if not ok:
        return False
    if host in LOOPBACK_HOSTS:
        return True
    extras = {configured_host(item) for item in (extra_hosts or []) if item}
    extras.discard("")
    if host in extras:
        return True
    try:
        req_host = canonical_host(urlsplit("//" + (request_host or "")).hostname)
    except ValueError:
        req_host = ""
    if not req_host:
        return False
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return host == req_host


def mutating_request_allowed(
    *,
    origin: str | None,
    referer: str | None,
    host: str,
    sec_fetch_site: str | None,
    extra_hosts: list[str] | None = None,
) -> bool:
    """CSRF gate for POST/PUT/PATCH/DELETE.

    A present Origin/Referer must parse to an allowed host. Missing Origin is
    allowed for non-browser clients, unless Sec-Fetch-Site says the request
    is cross-site (or same-site from another host).
    """
    extras = extra_hosts or []
    origin_value = (origin or "").strip()
    if origin_value:
        return origin_allowed(origin_value, host, extras)

    site = (sec_fetch_site or "").strip().lower()
    if site in _CROSS_SITE:
        return False

    referer_value = (referer or "").strip()
    if referer_value:
        return origin_allowed(referer_value, host, extras)
    return True


def extract_request_token(x_token: str | None, authorization: str | None) -> str:
    if x_token and x_token.strip():
        return x_token.strip()
    if authorization:
        scheme, _, remainder = authorization.strip().partition(" ")
        if scheme.lower() == "bearer" and remainder.strip():
            return remainder.strip()
    return ""


def client_key(remote_addr: str | None, forwarded_for: str | None) -> str:
    """Bucket key for rate limiting.

    ``X-Forwarded-For`` is honoured only when VULNSIGHT_TRUST_PROXY is set: the
    header is client-controlled, so trusting it by default would let one caller
    mint unlimited buckets. Ignoring it means everyone behind a proxy shares the
    proxy's address, which is wrong in the other direction — so which failure
    you get has to be the operator's choice, not a default.

    The entry is counted from the RIGHT. A proxy does not overwrite this
    header, it appends to it — nginx's own `$proxy_add_x_forwarded_for` is
    "whatever the client sent, plus the peer address I saw" — so the leftmost
    entry is still the attacker's string even behind a proxy you fully
    control. Reading it meant anyone could mint a fresh rate-limit bucket per
    request with `X-Forwarded-For: 10.0.0.<n>`, and the limiter is the only
    thing metering the operator's paid AI calls and GitHub quota. It also ran
    the other way: sending a colleague's address 30 times locked them out.

    VULNSIGHT_TRUSTED_HOPS is how many proxies append before the request
    reaches this process; with the default of 1 the last entry is the address
    the single trusted proxy observed.
    """
    if forwarded_for and env_flag("VULNSIGHT_TRUST_PROXY", False):
        chain = [part.strip() for part in forwarded_for.split(",") if part.strip()]
        hops = max(env_int("VULNSIGHT_TRUSTED_HOPS", 1), 1)
        if len(chain) >= hops:
            return chain[-hops]
        # Fewer entries than hops means the chain is shorter than configured:
        # the client stripped it or a proxy did not append. Falling back to
        # the leftmost here would hand back the only entry the client chose,
        # so use the peer address, which no client can forge.
        return remote_addr or "unknown"
    return remote_addr or "unknown"


def token_matches(expected: str, provided: str) -> bool:
    """Constant-time compare that fails closed.

    An empty *expected* returns False rather than "auth is not configured".
    Deciding that auth is off is the caller's job (see _auth_check); making it
    this function's job put a total auth bypass one deleted line away.
    """
    if not expected or not provided:
        return False
    left = provided.encode("utf-8")
    right = expected.encode("utf-8")
    if len(left) != len(right):
        hmac.compare_digest(right, right)
        return False
    return hmac.compare_digest(left, right)


class RateLimiter:
    """Sliding window: *max_requests* hits per *window_seconds* per key.

    Shared through the database (``rate_limit_hits``) when one is configured,
    so every process on every host counts against one window -- an
    in-process window multiplies the limit by the number of processes, which
    on a platform that scales instances on demand means no limit at all.

    The in-process window is the fallback when the database is unreachable.
    Failing open would leave the operator's paid AI calls and GitHub quota
    unmetered during an outage; failing closed would turn a database blip
    into a full outage of the endpoints the limiter guards.
    """

    def __init__(self, max_requests: int, window_seconds: int, max_keys: int = 4096,
                 *, scope: str = "default"):
        self.max_requests = max(1, int(max_requests))
        self.window_seconds = max(1, int(window_seconds))
        self.max_keys = max(1, int(max_keys))
        self.scope = scope
        # OrderedDict, so eviction is popitem(last=False) rather than an
        # O(n) min() over up to max_keys entries while holding the lock --
        # which an attacker could trigger on every request by varying the
        # key, whenever VULNSIGHT_TRUST_PROXY lets them choose it.
        self._hits: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()

    def allow(self, key: str) -> bool:
        """Record a hit for *key* and say whether it was within the budget.

        A refused hit is not recorded, so a client that keeps hammering
        cannot push its own window forward forever.
        """
        if db.configured():
            try:
                return self._allow_shared(key)
            except db.Error:
                logger.warning("shared rate limit unavailable; counting in-process",
                               exc_info=True)
        return self._allow_local(key)

    def exhausted(self, key: str) -> bool:
        """True when *key* has no budget left in the window. Records nothing.

        For a limit that counts only some outcomes -- sign-in counts failures
        -- the caller peeks here before doing the work and calls allow() only
        for an outcome that should count. The peek and the later record are
        two steps, so attempts already being served when the budget runs
        out can each still finish: a burst overshoots by at most the number
        of requests the server handles at once.
        """
        if db.configured():
            try:
                return self._exhausted_shared(key)
            except db.Error:
                logger.warning("shared rate limit unavailable; counting in-process",
                               exc_info=True)
        return self._exhausted_local(key)

    def _exhausted_shared(self, key: str) -> bool:
        # The same window rate_limit_hit() keeps: a hit counts while
        # hit_at > now - window. One statement, so autocommit and one trip.
        with db.autocommit() as conn:
            row = conn.execute(
                "SELECT count(*) AS n FROM rate_limit_hits "
                "WHERE scope = %s AND client_key = %s AND hit_at > %s",
                (self.scope, key, time.time() - self.window_seconds),
            ).fetchone()
        return bool(row) and int(row["n"]) >= self.max_requests

    def _exhausted_local(self, key: str) -> bool:
        cutoff = time.monotonic() - self.window_seconds
        with self._lock:
            bucket = self._hits.get(key)
            if not bucket:
                return False
            return sum(1 for hit in bucket if hit > cutoff) >= self.max_requests

    def _allow_shared(self, key: str) -> bool:
        # One statement, one round trip: the lock, prune, count and insert
        # run inside rate_limit_hit() (migration 2), which is what makes
        # concurrent hits on one key safe without a client-side transaction.
        with db.autocommit() as conn:
            row = conn.execute(
                "SELECT rate_limit_hit(%s, %s, %s, %s, %s) AS allowed",
                (self.scope, key, time.time(), float(self.window_seconds),
                 self.max_requests),
            ).fetchone()
        return bool(row and row["allowed"])

    def _allow_local(self, key: str) -> bool:
        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            bucket = self._hits.get(key)
            if bucket is None:
                if len(self._hits) >= self.max_keys:
                    # Least recently touched, in O(1).
                    self._hits.popitem(last=False)
                bucket = deque()
                self._hits[key] = bucket
            else:
                self._hits.move_to_end(key)
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if len(bucket) >= self.max_requests:
                return False
            bucket.append(now)
            return True
