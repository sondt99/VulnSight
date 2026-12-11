"""GitHub Security Advisory (GHSA) client.

Fetches advisories from the global GitHub Advisory Database over its REST
API, `GET https://api.github.com/advisories`.

Docs: https://docs.github.com/rest/security-advisories/global-advisories

Requests carry a token when one can be found, in this order:

  1. GH_TOKEN, then GITHUB_TOKEN, from the environment;
  2. `gh auth token`, when the GitHub CLI is installed and signed in, so a
     workstation that already ran `gh auth login` needs no setup;
  3. none. The endpoint is public and answers without a token, but GitHub
     allows an unauthenticated address 60 requests an hour, and on a shared
     platform such as Vercel that address is shared with strangers.

The endpoint needs no permission, so the right token is a fine-grained one
with read access to public repositories and nothing else.

This used to shell out to `gh api`, which made the CLI a hard dependency:
where it is not installed (Vercel's functions, a slim container image) every
GHSA search failed. Calling the API directly removes that, together with a
process per page and the parsing of gh's output.

Supported server-side filters we use:
  ecosystem, cwes (comma list), affects (package), severity, type,
  published/updated (date ranges), sort, direction.

Pagination is cursor based via the `Link` response header; we follow
`rel=next` until we hit `max_results` so the caller can bound cost.
"""

from __future__ import annotations

import functools
import http.client
import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.message import Message
from urllib.parse import urlencode, urlsplit

from . import http_retry
from .cwe_categories import normalize_cwe_id

logger = logging.getLogger(__name__)

API_HOST = "api.github.com"
ADVISORIES_URL = f"https://{API_HOST}/advisories"
API_VERSION = "2022-11-28"
USER_AGENT = "vulnsight/1.0 (+ghsa)"
REQUEST_TIMEOUT_SECONDS = 30

#: Where a token is looked for first, in order.
TOKEN_ENV_VARS = ("GH_TOKEN", "GITHUB_TOKEN")


class GhsaError(RuntimeError):
    """A GHSA request that failed.

    `transient` says whether another attempt could succeed. It is decided
    where the failure is raised, from the HTTP status or the kind of network
    error, rather than guessed later from the message.
    """

    def __init__(self, message: str, *, transient: bool = False) -> None:
        super().__init__(message)
        self.transient = transient


_LINK_NEXT_RE = re.compile(r'<([^>]+)>\s*;\s*rel="next"')


# ---------------------------------------------------------------------------
# The token
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=1)
def gh_executable() -> str | None:
    """Absolute path to `gh`, resolved once.

    A bare `gh` would be resolved against PATH at exec time, so whatever came
    first on an operator's PATH would be asked for their GitHub token.
    """
    return shutil.which("gh")


#: How long a token read from `gh auth token` is reused. Signing in or out
#: is rare; rendering a page is not.
TOKEN_CACHE_SECONDS = 300.0
_gh_token_cache: tuple[float, str | None] | None = None
_gh_token_lock = threading.Lock()


def _gh_cli_token_uncached() -> str | None:
    exe = gh_executable()
    if exe is None:
        return None
    try:
        r = subprocess.run([exe, "auth", "token"], capture_output=True,
                           text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):
        return None
    token = r.stdout.strip()
    return token if r.returncode == 0 and token else None


def _gh_cli_token() -> str | None:
    """The token `gh auth token` prints, cached for TOKEN_CACHE_SECONDS.

    It is asked for while rendering `GET /` and `GET /api/meta`, and the
    Docker healthcheck polls the second every 30 seconds, so a process per
    call would be paid on endpoints that are otherwise sub-millisecond. A
    missing token is cached too.
    """
    global _gh_token_cache
    now = time.monotonic()
    with _gh_token_lock:
        if _gh_token_cache is not None and now - _gh_token_cache[0] < TOKEN_CACHE_SECONDS:
            return _gh_token_cache[1]
    # Deliberately outside the lock: the subprocess must not block other
    # threads, and a duplicated lookup costs less than serialising every caller.
    token = _gh_cli_token_uncached()
    with _gh_token_lock:
        _gh_token_cache = (time.monotonic(), token)
    return token


def reset_token_cache() -> None:
    """Forget the token read from `gh`. For tests, and after signing in or out."""
    global _gh_token_cache
    with _gh_token_lock:
        _gh_token_cache = None


def api_token() -> str | None:
    """The token GHSA requests carry, or None to go unauthenticated."""
    for name in TOKEN_ENV_VARS:
        value = os.environ.get(name, "").strip()
        if value:
            return value
    return _gh_cli_token()


def has_token() -> bool:
    """Whether GHSA requests are authenticated: `gh_ok` in `GET /api/v1/meta`,
    and the GitHub status in the top bar.

    Configured, not verified. Verifying would cost a round trip to GitHub on
    every page render and healthcheck; a token GitHub refuses fails the
    first search instead, and the log says why.
    """
    return api_token() is not None


# ---------------------------------------------------------------------------
# Query
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# One page
# ---------------------------------------------------------------------------

#: GitHub's answers worth another attempt. Every other 4xx says the request
#: itself is wrong, or the token is, and fails identically next time; a rate
#: limit is handled on its own, below.
_TRANSIENT_STATUSES = frozenset({500, 502, 503, 504})


def _urlopen(request: urllib.request.Request, timeout: float):
    """The one network call, kept apart so the tests can stand in for GitHub."""
    return urllib.request.urlopen(request, timeout=timeout)


def _get_page(url: str) -> tuple[list | dict, str | None]:
    """GET one page of advisories: (json body, URL of the next page or None)."""
    request = urllib.request.Request(url, method="GET", headers={
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": API_VERSION,
        "User-Agent": USER_AGENT,
    })
    token = api_token()
    if token:
        # Unredirected: urllib copies ordinary headers onto a redirect, to
        # whichever host its Location names. The token is for GitHub alone.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    try:
        with _urlopen(request, REQUEST_TIMEOUT_SECONDS) as response:
            raw = response.read()
            next_url = _next_link(response.headers)
    except urllib.error.HTTPError as e:
        raise _refusal(e, authenticated=bool(token)) from None
    except (urllib.error.URLError, http.client.HTTPException, OSError) as e:
        # No answer at all: DNS, a refused or reset connection, TLS, a
        # timeout, a truncated body. Another attempt may well get one.
        reason = getattr(e, "reason", None) or e
        raise GhsaError(f"GitHub could not be reached: {reason}", transient=True) from e

    text = raw.decode("utf-8", errors="replace").strip()
    if not text:
        return [], next_url
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        raise GhsaError(f"could not parse the GHSA response: {e}") from e
    # A list for /advisories; the caller decides what anything else means.
    return data, next_url


def fetch_repo_facts(repo: str) -> dict | None:
    """What GitHub says about one repository: its description and topics.

    `repo` is `host/owner/name` as modules/repos.py writes it; anything not
    on github.com returns None, because this reads GitHub's API and has
    nothing to say about another forge.

    A repository that is gone, renamed or private answers 404, which is not
    a failure of the caller's request: it gets None and carries on, because
    one missing description must not cost a whole board.
    """
    parts = repo.split("/")
    if len(parts) != 3 or parts[0] != "github.com":
        return None
    try:
        body, _ = _get_page(f"https://{API_HOST}/repos/{parts[1]}/{parts[2]}")
    except GhsaError as e:
        logger.info("No repository facts for %s: %s", repo, e)
        return None
    if not isinstance(body, dict):
        return None
    return {
        "description": body.get("description") or "",
        "topics": [t for t in (body.get("topics") or []) if isinstance(t, str)],
        "archived": bool(body.get("archived")),
        "stars": body.get("stargazers_count"),
        "pushed_at": body.get("pushed_at"),
    }


def _next_link(headers: Message) -> str | None:
    """The rel="next" target of the Link header, or None on the last page.

    HTTP permits the field to repeat, so every Link header is read. Stopping
    at the first one whether or not it held rel="next" ended pagination at
    page 1 whenever rel="prev" happened to arrive first.
    """
    for value in headers.get_all("Link") or ():
        m = _LINK_NEXT_RE.search(value)
        if m:
            return m.group(1)
    return None


def _refusal(e: urllib.error.HTTPError, *, authenticated: bool) -> GhsaError:
    """The GhsaError for an error answer from GitHub, transient or not."""
    status = e.code
    message = _message_of(e)
    if status == 429 or (status == 403 and _rate_limited(e, message)):
        # Not transient. The primary limit resets up to an hour out, and
        # GitHub's guidance for the secondary one is to stop rather than
        # retry: more requests against a spent budget are what its abuse
        # detection looks for.
        hint = "" if authenticated else (
            " Without a token GitHub allows 60 requests an hour; set GH_TOKEN.")
        return GhsaError(f"GitHub rate limit reached{_reset_note(e)}.{hint}",
                         transient=False)
    if status == 401:
        return GhsaError("GitHub refused the token (401). Check GH_TOKEN.")
    if status in _TRANSIENT_STATUSES:
        return GhsaError(f"GitHub answered {status}.", transient=True)
    return GhsaError(f"GitHub answered {status}: {message}")


def _header(e: urllib.error.HTTPError, name: str) -> str | None:
    return e.headers.get(name) if e.headers is not None else None


def _rate_limited(e: urllib.error.HTTPError, message: str) -> bool:
    """Whether a 403 is a rate limit rather than a refusal.

    The primary limit says so in x-ratelimit-remaining; the secondary one
    sends Retry-After, or only says so in its message.
    """
    return (_header(e, "x-ratelimit-remaining") == "0"
            or _header(e, "retry-after") is not None
            or "rate limit" in message.lower())


def _reset_note(e: urllib.error.HTTPError) -> str:
    """When the limit resets, from x-ratelimit-reset; empty when GitHub did not say."""
    try:
        when = datetime.fromtimestamp(int(_header(e, "x-ratelimit-reset") or ""), timezone.utc)
    except (ValueError, OverflowError, OSError):
        return ""
    return f"; it resets at {when:%H:%M} UTC"


def _message_of(e: urllib.error.HTTPError) -> str:
    """GitHub's own `message` for an error, shortened, or the reason phrase."""
    message = ""
    try:
        data = json.loads(e.read().decode("utf-8", errors="replace"))
        if isinstance(data, dict):
            message = str(data.get("message") or "")
    except (OSError, ValueError, AttributeError):
        pass
    return (message or str(e.reason or ""))[:200]


def _is_transient(exc: BaseException) -> bool:
    """Whether a failed page is worth another attempt."""
    return isinstance(exc, GhsaError) and exc.transient


# ---------------------------------------------------------------------------
# Every page
# ---------------------------------------------------------------------------

# A whole fetch, pagination included, may not outlast this. The 50-page guard
# times a 30s per-request timeout would otherwise be a 25-minute worst case
# inside one request, against the 180s the shipped gunicorn config allows and
# the 300s a Vercel function gets.
FETCH_DEADLINE_SECONDS = 150.0


def fetch_advisories(params: SearchParams) -> list[dict]:
    """Fetch advisories following pagination up to params.max_results.

    A page that fails transiently is retried. If it keeps failing, whatever
    has already been collected is returned rather than discarded: losing 200
    advisories because page 3 of 5 hit a 502 made a flaky page look like a
    dead source.
    """
    url = ADVISORIES_URL + "?" + urlencode(params.to_query())
    deadline = time.monotonic() + FETCH_DEADLINE_SECONDS

    results: list[dict] = []
    guard = 0
    while url and len(results) < params.max_results:
        guard += 1
        if guard > 50:  # safety: never loop forever
            break
        if time.monotonic() >= deadline:
            logger.warning("GHSA: stopping after %d page(s); fetch deadline reached", guard - 1)
            break
        try:
            batch, next_url = http_retry.with_retries(
                lambda u=url: _get_page(u),
                what=f"GHSA page {guard}",
                deadline=deadline,
                retryable=_is_transient,
            )
        except GhsaError:
            if not results:
                raise          # nothing collected: the source really did fail
            logger.warning("GHSA: keeping %d advisory(ies) from the pages that "
                           "succeeded; a later page kept failing", len(results))
            break
        # Both of the checks below used to raise from inside this loop,
        # three lines under the handler that exists to keep earlier pages,
        # so a bad shape or a bad cursor on page 4 discarded pages 1-3: the
        # regression that handler was written for. They end the walk
        # instead, and only fail the source outright if nothing was collected.
        if not isinstance(batch, list):
            if not results:
                raise GhsaError("unexpected GHSA response shape (expected a list)")
            logger.warning("GHSA: page %d was not a list; keeping %d advisory(ies) "
                           "from the pages that parsed", guard, len(results))
            break
        results.extend(batch)
        if not next_url:
            break
        try:
            url = _checked_next_url(next_url)
        except GhsaError:
            if not results:
                raise
            logger.warning("GHSA: refusing the page-%d cursor; keeping %d "
                           "advisory(ies) already fetched", guard + 1, len(results))
            break

    return results[: params.max_results]


def _checked_next_url(url: str) -> str:
    """The pagination cursor, accepted only as another page of this list.

    The URL comes from a response header and is fetched with the token on
    it, so it is checked rather than trusted. Another host would be handed
    the token. Another path on GitHub would be answered with the token's
    authority: "/advisories/../user" resolves at the server to /user, the
    token owner's account, which is why the path test is equality and not a
    prefix ("/advisories-beta" is a sibling route, too).
    """
    parts = urlsplit(url)
    if parts.scheme != "https" or parts.netloc != API_HOST:
        raise GhsaError(f"refusing a pagination cursor for another host: {url!r}")
    if parts.path != "/advisories":
        raise GhsaError(f"refusing a pagination cursor outside /advisories: {url!r}")
    return url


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
        # The project the bug is in, as GitHub states it. Kept because a
        # bug class says what mistake was made and this says who keeps
        # making it, which is what a repository ranking is counted on.
        "source_repo": adv.get("source_code_location"),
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
