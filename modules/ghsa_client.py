"""GitHub Security Advisory (GHSA) client.

Fetches advisories from the global GitHub Advisory Database via the
authenticated `gh` CLI (`gh api /advisories`). Using `gh` means we reuse the
user's existing credentials and rate limits without handling tokens ourselves.

Docs: https://docs.github.com/rest/security-advisories/global-advisories

Supported server-side filters we use:
  ecosystem, cwes (comma list), affects (package), severity, type,
  published/updated (date ranges), sort, direction.

Pagination is cursor based via the `Link` response header; we follow `rel=next`
until we hit `max_results` so the caller can bound cost.
"""

from __future__ import annotations

import functools
import json
import logging
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit

from . import http_retry
from .cwe_categories import normalize_cwe_id

logger = logging.getLogger(__name__)


class GhCliError(RuntimeError):
    """Raised when the gh CLI is missing, unauthenticated, or errors out."""


_LINK_NEXT_RE = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


@functools.lru_cache(maxsize=1)
def gh_executable() -> str | None:
    """Absolute path to `gh`, resolved once.

    Invoking it by bare name resolved through the inherited PATH on every
    call. gh_available() already did the lookup, so this reuses it and the
    subprocess calls below get an absolute path.
    """
    return shutil.which("gh")


def gh_available() -> bool:
    return gh_executable() is not None


#: How long a `gh auth status` result is reused. Logging in or out is rare;
#: rendering a page is not.
AUTH_CACHE_SECONDS = 300.0
_auth_cache: tuple[float, bool] | None = None
_auth_lock = threading.Lock()


def _gh_auth_uncached() -> bool:
    if not gh_available():
        return False
    try:
        r = subprocess.run(
            [gh_executable() or "gh", "auth", "status"],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except Exception:
        return False
    else:
        return r.returncode == 0


def gh_auth_ok(*, force: bool = False) -> bool:
    """Whether the `gh` CLI is authenticated. Cached for AUTH_CACHE_SECONDS.

    This forks a process and makes an authenticated round trip to GitHub —
    measured at 639 ms, and again at 626 ms immediately afterwards, because
    nothing cached it. It is called while rendering `GET /` and `GET
    /api/meta`, neither of which requires authentication or is rate limited,
    and the Docker healthcheck hits `/api/meta` every 30 seconds. An
    unauthenticated caller could therefore spend two thirds of a second of
    server time, and a slice of the operator's GitHub quota, per request — on
    endpoints that are otherwise sub-millisecond.
    """
    global _auth_cache
    now = time.monotonic()
    with _auth_lock:
        if not force and _auth_cache is not None:
            cached_at, value = _auth_cache
            if now - cached_at < AUTH_CACHE_SECONDS:
                return value
    # Deliberately outside the lock: the subprocess must not block other
    # threads, and a duplicated check costs less than serialising every caller.
    value = _gh_auth_uncached()
    with _auth_lock:
        _auth_cache = (time.monotonic(), value)
    return value


def reset_auth_cache() -> None:
    """Forget the cached result. For tests, and after logging in or out."""
    global _auth_cache
    with _auth_lock:
        _auth_cache = None


@dataclass
class SearchParams:
    ecosystem: str | None = None
    cwes: list[str] = field(default_factory=list)      # bare numeric ids
    affects: str | None = None                         # package name
    severity: str | None = None                        # low|medium|high|critical
    type: str = "reviewed"                             # reviewed|unreviewed|malware
    published: str | None = None                       # e.g. ">=2024-01-01"
    updated: str | None = None
    sort: str = "published"                            # published|updated|cve_id
    direction: str = "desc"
    per_page: int = 100                                # GHSA max is 100
    max_results: int = 200                             # hard cap for our fetch

    def to_query(self) -> dict[str, str]:
        """Build the querystring pieces (excluding pagination cursor)."""
        q: dict[str, str] = {
            "type": self.type,
            "sort": self.sort,
            "direction": self.direction,
            "per_page": str(min(self.per_page, 100)),
        }
        if self.ecosystem and self.ecosystem != "any":
            q["ecosystem"] = self.ecosystem
        if self.cwes:
            # API accepts comma separated; normalise to bare numeric.
            q["cwes"] = ",".join(normalize_cwe_id(c) for c in self.cwes)
        if self.affects:
            q["affects"] = self.affects
        if self.severity and self.severity != "any":
            q["severity"] = self.severity
        if self.published:
            q["published"] = self.published
        if self.updated:
            q["updated"] = self.updated
        return q


def _run_gh_api(path_with_query: str, timeout: int = 60) -> tuple[list | dict, str | None]:
    """Call `gh api -i <path>` and return (json_body, next_url).

    json_body is a list for /advisories, a dict for /advisories/{id}, or []
    on an empty body. `-i` includes response headers so we can read the Link
    header for the pagination cursor.
    """
    cmd = [gh_executable() or "gh", "api", "-i", "-X", "GET", path_with_query,
           "-H", "Accept: application/vnd.github+json"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError as e:
        raise GhCliError("gh CLI not found on PATH") from e
    except subprocess.TimeoutExpired as e:
        raise GhCliError(f"gh api timed out after {timeout}s") from e

    if proc.returncode != 0:
        raise GhCliError(
            f"gh api failed (exit {proc.returncode}): {proc.stderr.strip() or proc.stdout.strip()}"
        )

    raw = proc.stdout
    # Split headers from body: headers end at the first blank line, which may
    # be \n\n or \r\n\r\n depending on how gh emits the response.
    parts = re.split(r"\r?\n\r?\n", raw, maxsplit=1)
    header_blob = parts[0]
    body = parts[1] if len(parts) > 1 else ""

    next_url = None
    for line in header_blob.splitlines():
        if not line.lower().startswith("link:"):
            continue
        m = _LINK_NEXT_RE.search(line)
        if m:
            next_url = m.group(1)
            break
        # Keep scanning: HTTP permits repeated Link headers, and breaking on
        # the first one regardless of whether it held rel="next" stopped
        # pagination at page 1 if rel="prev" happened to arrive first.

    body = body.strip()
    if not body:
        return [], next_url
    try:
        data = json.loads(body)
    except json.JSONDecodeError as e:
        raise GhCliError(f"could not parse gh api response: {e}") from e

    if isinstance(data, dict) and "message" in data and "documentation_url" in data:
        raise GhCliError(f"GitHub API error: {data['message']}")
    # data is a list for /advisories, a dict for /advisories/{id}; callers decide.
    return data, next_url


# GitHub answers through the `gh` CLI, so a transient failure arrives as a
# subprocess result rather than an HTTPError. These are the ones worth another
# attempt; anything else (a bad query, no credentials) will fail identically.
# Phrases, matched anywhere in the message.
_TRANSIENT_GH_PHRASES = (
    "timed out", "bad gateway", "service unavailable",
    "gateway timeout", "connection reset", "connection refused",
    "temporary failure", "tls handshake",
)
# Short tokens that must match as whole words. As bare substrings these were
# false positives waiting to happen: "502"/"503"/"504" sit inside any GHSA id
# or CVE number containing those digits, and "eof" inside words. A permanent
# `HTTP 404: ... GHSA-xxxx-1503-xxxx` was retried three times.
_TRANSIENT_GH_TOKENS = ("502", "503", "504", "eof")
_TRANSIENT_TOKEN_RE = re.compile(
    r"(?<![0-9a-z])(?:" + "|".join(_TRANSIENT_GH_TOKENS) + r")(?![0-9a-z])")

# Deliberately NOT transient: a rate limit is not a "try again in 1.5
# seconds" condition. GitHub's primary limit resets up to an hour out and
# its secondary-limit guidance says to stop rather than retry; retry_after_of
# cannot help because a GhCliError is not an HTTPError, so the reset time in
# the response was never read. Three futile retries per page, across five
# pages and four sources, is ~15 extra authenticated calls against the same
# exhausted budget -- which is what abuse detection looks for.
_PERMANENT_GH_PHRASES = ("rate limit", "secondary rate limit")


def _is_transient_gh_error(exc: BaseException) -> bool:
    if not isinstance(exc, GhCliError):
        return False
    text = str(exc).lower()
    if any(phrase in text for phrase in _PERMANENT_GH_PHRASES):
        return False
    if any(phrase in text for phrase in _TRANSIENT_GH_PHRASES):
        return True
    return bool(_TRANSIENT_TOKEN_RE.search(text))


# A whole fetch, pagination included, may not outlast this. The 50-page guard
# times a 60s per-call timeout was otherwise a 50-minute worst case inside one
# request, against the 180s the shipped gunicorn config allows.
FETCH_DEADLINE_SECONDS = 150.0


def fetch_advisories(params: SearchParams) -> list[dict]:
    """Fetch advisories following pagination up to params.max_results.

    A page that fails transiently is retried. If it keeps failing, whatever
    has already been collected is returned rather than discarded: losing 200
    advisories because page 3 of 5 hit a 502 made a flaky page look like a
    dead source.
    """
    q = params.to_query()
    path = "/advisories?" + urlencode(q)
    deadline = time.monotonic() + FETCH_DEADLINE_SECONDS

    results: list[dict] = []
    guard = 0
    while path and len(results) < params.max_results:
        guard += 1
        if guard > 50:  # safety: never loop forever
            break
        if time.monotonic() >= deadline:
            logger.warning("GHSA: stopping after %d page(s); fetch deadline reached", guard - 1)
            break
        try:
            batch, next_url = http_retry.with_retries(
                lambda p=path: _run_gh_api(p),
                what=f"GHSA page {guard}",
                deadline=deadline,
                retryable=_is_transient_gh_error,
            )
        except GhCliError:
            if not results:
                raise          # nothing collected: the source really did fail
            logger.warning("GHSA: keeping %d advisory(ies) from the pages that "
                           "succeeded; a later page kept failing", len(results))
            break
        # Both of the checks below used to raise from inside this loop,
        # three lines under the handler that exists to keep earlier pages --
        # so a bad shape or a bad cursor on page 4 discarded pages 1-3, which
        # is the regression that handler was written for. They end the walk
        # instead, and only fail the source outright if nothing was collected.
        if not isinstance(batch, list):
            if not results:
                raise GhCliError("unexpected GHSA response shape (expected a list)")
            logger.warning("GHSA: page %d was not a list; keeping %d advisory(ies) "
                           "from the pages that parsed", guard, len(results))
            break
        results.extend(batch)
        if not next_url:
            break
        # next_url is a full https URL; gh api accepts a full URL too, but we
        # strip to the path+query for consistency.
        try:
            path = _strip_to_path(next_url)
        except GhCliError:
            if not results:
                raise
            logger.warning("GHSA: refusing the page-%d cursor; keeping %d "
                           "advisory(ies) already fetched", guard + 1, len(results))
            break

    return results[: params.max_results]


def _strip_to_path(url: str) -> str:
    """The pagination cursor, reduced to the path+query `gh api` accepts.

    The value comes from a response header and becomes an argv element, so it
    is checked rather than trusted: anything that is not an /advisories path
    would otherwise be handed to gh's flag parser.

    The check is equality, not a prefix. `startswith("/advisories")` also
    accepted "/advisories/../user" -- which the API server resolves back to
    /user, the endpoint that returns the operator's account -- as well as a
    sibling route like "/advisories-beta". This endpoint paginates one list,
    so the only cursor it can legitimately hand back is a query string on
    /advisories itself.
    """
    parts = urlsplit(url)
    if parts.path != "/advisories":
        raise GhCliError(f"refusing a pagination cursor outside /advisories: {url!r}")
    return f"{parts.path}?{parts.query}" if parts.query else parts.path


# ---------------------------------------------------------------------------
# Normalisation: turn a raw GHSA record into a compact, UI-friendly dict.
# ---------------------------------------------------------------------------

def normalize(adv: dict) -> dict:
    cwes = [c.get("cwe_id") for c in adv.get("cwes") or [] if c.get("cwe_id")]
    packages = []
    for v in adv.get("vulnerabilities") or []:
        pkg = (v or {}).get("package") or {}
        name = pkg.get("name")
        if not name:
            continue
        packages.append({
            "ecosystem": pkg.get("ecosystem"),
            "name": name,
            "vulnerable_version_range": v.get("vulnerable_version_range"),
            "first_patched_version": v.get("first_patched_version"),
        })
    return {
        "advisory_id": adv.get("ghsa_id"),
        "ghsa_id": adv.get("ghsa_id"),
        "cve_id": adv.get("cve_id"),
        "summary": adv.get("summary") or "",
        "description": adv.get("description") or "",
        "severity": (adv.get("severity") or "unknown").lower(),
        "cvss_score": ((adv.get("cvss") or {}).get("score")),
        "cwes": cwes,
        "packages": packages,
        "ecosystems": sorted({p["ecosystem"] for p in packages if p.get("ecosystem")}),
        "html_url": adv.get("html_url"),
        "references": [r for r in (adv.get("references") or []) if isinstance(r, str)],
        "published_at": adv.get("published_at"),
        "updated_at": adv.get("updated_at"),
        # Dropped here, a withdrawn advisory looked live: no Withdrawn badge,
        # and the AI pass paid to score it. osv_client.normalize_osv already
        # carries the same field from OSV's `withdrawn`.
        "withdrawn_at": adv.get("withdrawn_at"),
        "type": adv.get("type"),
        "source": "ghsa",
        "aliases": [i.get("value") for i in (adv.get("identifiers") or []) if i.get("value")],
    }
