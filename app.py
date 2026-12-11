"""VulnSight: a Flask web UI for browsing security advisories by bug class.

Run:
    ./run.sh          # or: python app.py
Then open http://127.0.0.1:5000

Environment: reads .env in this folder (see .env.example). DATABASE_URL is
required: every piece of state lives in PostgreSQL (modules/schema.py).
"""

from __future__ import annotations

import functools
import hashlib
import logging
import os
import posixpath
import re
import secrets
import sys
from urllib.parse import unquote, urlsplit

from flask import (
    Flask,
    g,
    jsonify,
    make_response,
    redirect,
    render_template,
    request,
    url_for,
)

from modules import (
    accounts,
    ai_classifier,
    config,
    db,
    jobs,
    openapi,
    osv_client,
    repo_board,
    search_service,
    security,
)
from modules.config import MAX_AI_BATCH, MAX_AI_CALLS_PER_REQUEST
from modules import ghsa_client as ghsa
from modules.cwe_categories import (
    CATEGORIES,
    CWE_VERSION,
    KEYWORDS,
    ECOSYSTEMS,
    POPULAR_PACKAGES,
    SEVERITIES,
    canonical_category,
    is_known_category,
    picker_catalog,
)

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s %(name)s %(levelname)s %(message)s")

logger = logging.getLogger(__name__)



@functools.lru_cache(maxsize=1)
def _cwe_payload() -> dict:
    """The CWE picker catalog, serialized shape built once per process."""
    return picker_catalog()


def _json_object() -> tuple[dict | None, tuple | None]:
    """Require a JSON object so cross-origin text/plain requests are rejected."""
    if not request.is_json:
        return None, (jsonify({"error": "Content-Type must be application/json."}), 415)
    try:
        body = request.get_json(silent=True)
    except RecursionError:
        # silent=True swallows ValueError only. A body of a few hundred KB
        # of "[" -- well inside MAX_REQUEST_BYTES -- exhausts the decoder's
        # recursion limit, and that escaped as a 500.
        return None, (jsonify({"error": "Request body is nested too deeply."}), 400)
    if not isinstance(body, dict):
        return None, (jsonify({"error": "Request body must be a JSON object."}), 400)
    return body, None


def _iso(value) -> str | None:
    """A timestamp as ISO-8601 UTC, or None. The database returns datetimes;
    JSON has no date, and a client that parses one needs the zone said out
    loud rather than inferred from the server's own."""
    return value.isoformat() if value is not None else None


def _search_payload(q: search_service.SearchQuery, outcome) -> dict:
    """The body of a search response.

    Shared with the job runner so a polled result is identical to a synchronous
    one: a client that switches to /jobs for a slow query should not have to
    parse a second shape to read the same search.
    """
    return {
        "count": len(outcome.results),
        "query": {
            "categories": q.categories,
            "cwes": q.cwes,
            "ecosystem": q.ecosystem,
            "severity": q.severity,
            "affects": q.affects,
            "published": q.published,
            "type": q.adv_type,
            "sort": q.sort,
            "direction": q.direction,
            "include_extended": q.include_extended,
            "max_results": q.max_results,
            "sources": q.sources,
            "per_source": outcome.per_source,
        },
        # Row counts per pipeline stage. `count` alone could not tell a
        # de-duplicated row from one dropped by max_results, so a paging
        # client had no way to know whether more existed.
        "stats": outcome.stats,
        "warnings": outcome.warnings,
        "results": outcome.results,
    }


def _run_search_job(request_body: dict) -> dict:
    """Job runner for a queued search. Executes off the request thread."""
    try:
        q = search_service.parse_search_query(request_body)
        outcome = search_service.run_search(q)
    except search_service.SearchError as e:
        raise jobs.JobFailure(e.public_message, e.status) from e
    return _search_payload(q, outcome)


SESSION_COOKIE = "vulnsight_session"

# Paths a browser must never be sent back to after signing in. /logout only
# answers POST, so landing on it -- `/login?next=/logout`, which an expired
# session's sign-out used to produce -- was a 405 page.
_NO_RETURN_PATHS = frozenset({"/logout"})


def _safe_next(target: str | None) -> str:
    """Where to send a user after sign-in: a local path, never another site.

    `next` arrives in the query string, so anything that is not a plain
    same-origin path -- `//evil.example`, `https://...`, a backslash that some
    browsers read as a slash -- is an open redirect and becomes "/". So does
    a path in _NO_RETURN_PATHS, compared the way the browser and the router
    will resolve it: percent-decoded, slashes merged, dot segments removed.
    """
    value = (target or "").strip()
    if (not value.startswith("/") or value.startswith("//")
            or "\\" in value or any(ord(ch) < 32 for ch in value)):
        return "/"
    resolved = posixpath.normpath(re.sub(r"/{2,}", "/", unquote(urlsplit(value).path)))
    if resolved in _NO_RETURN_PATHS:
        return "/"
    return value


def _history_scope(user: accounts.User | None) -> str:
    """The namespace for this account's recent searches in localStorage.

    History never leaves the browser, and it was kept under one global key,
    so a second account signing in on the same browser was shown the first
    account's searches. The namespace is per account without naming it: 16
    hex characters of SHA-256 over the id and email, where the email itself
    would sit in plain view in any storage inspector. A bearer-token caller
    has no account, so it gets a namespace of its own.
    """
    if user is None:
        return "token"
    return hashlib.sha256(f"{user.id}:{user.email}".encode()).hexdigest()[:16]


# HTML pages that live under /api/. Everything else there is for scripts.
_HTML_UNDER_API = frozenset({"api_docs"})


def _is_api_request() -> bool:
    """Whether the caller is a script that expects JSON, not a browser page.

    By path, because a path that matches no route has no endpoint to ask --
    except /api/docs, which is a page a person opens in a browser.
    """
    return request.path.startswith("/api/") and request.endpoint not in _HTML_UNDER_API


def _error_response(message: str, status: int):
    """An error in the shape the caller can read.

    `{"error": ...}` for a script; a line of plain text for a browser, which
    rendered the JSON object raw when the database was down or a form post
    failed the same-origin check. Plain text, not a template: an error page
    that needs the template engine, the static files and a nonce has more
    ways to fail than the error it reports.
    """
    if _is_api_request():
        return jsonify({"error": message}), status
    return message + "\n", status, {"Content-Type": "text/plain; charset=utf-8"}


def _etag_matches(header: str | None, etag: str) -> bool:
    """RFC 9110 S13.1.2 If-None-Match, not a string equality.

    `== etag` rejected both legal forms a caller may send: a comma-separated
    tag list, and `*`. That matters more than a style nit on /openapi.json,
    which is exempt from the rate limiter precisely because the 304 is
    supposed to be the cheap path -- so a caller sending a tag list walked
    straight past the control and re-serialised the whole document every
    time. Comparison is weak, which is correct for the weak
    validators both endpoints emit.
    """
    if not header:
        return False
    header = header.strip()
    if header == "*":
        return True
    wanted = etag[2:] if etag.startswith("W/") else etag
    for candidate in header.split(","):
        candidate = candidate.strip()
        if candidate.startswith("W/"):
            candidate = candidate[2:]
        if candidate and candidate == wanted:
            return True
    return False


def _not_modified(etag: str, cache_control: str):
    """A 304 that still carries its validators.

    RFC 9110 S15.4.5 says a 304 SHOULD send the headers a 200 would have
    sent for caching; dropping ETag and Cache-Control makes the next
    request unconditional, so the 304 saves one round trip and then stops
    saving anything.
    """
    response = make_response("", 304)
    response.headers["ETag"] = etag
    response.headers["Cache-Control"] = cache_control
    return response


def create_app():
    """Application factory: build and return a fully configured Flask app."""
    config.load_dotenv()
    try:
        db.migrate()
    except db.DatabaseNotConfigured as exc:
        raise SystemExit(str(exc)) from None
    # Jobs whose owner has stopped heartbeating are not running any more, so
    # fail them now rather than leaving a poller waiting forever.
    jobs.startup()

    app = Flask(__name__)

    try:
        _max_request_bytes = int(os.environ.get("MAX_REQUEST_BYTES", "1048576"))
    except ValueError:
        _max_request_bytes = 1048576
    app.config["MAX_CONTENT_LENGTH"] = max(1024, _max_request_bytes)
    # Optional static bearer token for scripts, alongside the api_tokens table.
    app.config["VULNSIGHT_TOKEN"] = os.environ.get("VULNSIGHT_API_TOKEN", "").strip()
    app.config["SESSION_TTL"] = max(
        300, security.env_int("VULNSIGHT_SESSION_TTL", accounts.DEFAULT_SESSION_TTL))
    app.config["PUBLIC_HOSTS"] = security.public_hosts_from_env()
    _rate_off = os.environ.get("VULNSIGHT_RATE_LIMIT", "on").strip().lower() in (
        "0", "off", "false", "no",
    )
    app.config["RATE_LIMIT_ENABLED"] = not _rate_off
    _rate_window = security.env_int("VULNSIGHT_RATE_WINDOW", 60)
    app.config["SEARCH_LIMITER"] = security.RateLimiter(
        security.env_int("VULNSIGHT_SEARCH_RATE", 30), _rate_window, scope="search"
    )
    app.config["AI_LIMITER"] = security.RateLimiter(
        security.env_int("VULNSIGHT_AI_RATE", 20), _rate_window, scope="ai"
    )
    # Per client address, over five minutes: enough for a typo or two, far
    # too few to guess a password.
    app.config["LOGIN_LIMITER"] = security.RateLimiter(
        security.env_int("VULNSIGHT_LOGIN_RATE", 10), 300, scope="login"
    )

    # -----------------------------------------------------------------------
    # Request lifecycle hooks
    # -----------------------------------------------------------------------

    # Registered before the guards: before_request hooks run in registration
    # order, and a request short-circuited by CSRF, auth or the rate limiter
    # skipped this one -- so its response carried
    # `script-src 'self' 'nonce-'`, a malformed source expression. Harmless
    # while those responses are JSON, but it is backwards.
    @app.before_request
    def create_csp_nonce():
        """A fresh nonce per response for the inline scripts in the templates.

        index.html has two (the pre-paint theme read and window.BOOT) and
        apidocs.html one; the comment here used to claim a single script.
        """
        g.csp_nonce = secrets.token_urlsafe(18)

    @app.before_request
    def _csrf_check():
        if request.method not in ("POST", "PUT", "PATCH", "DELETE"):
            return None
        if security.mutating_request_allowed(
            origin=request.headers.get("Origin"),
            referer=request.headers.get("Referer"),
            host=request.host,
            sec_fetch_site=request.headers.get("Sec-Fetch-Site"),
            extra_hosts=app.config.get("PUBLIC_HOSTS") or [],
        ):
            return None
        # Readable text for the sign-in and sign-out forms, JSON for /api.
        return _error_response("Cross-origin request blocked.", 403)

    # Auth is registered before rate limiting, and the order is load-bearing:
    # Flask runs before_request hooks in registration order, so with it the
    # other way round an unauthenticated caller spent the operator's own bucket
    # and locked them out with a 429 while every one of its requests was 401.
    #
    # Signing in is mandatory. The only endpoints reachable without a session
    # or a bearer token are the sign-in page itself, sign-out, static assets,
    # and /api/meta, which container healthchecks poll. Everything else --
    # including an endpoint added later, and an unknown path (404) -- is
    # guarded until it is listed here.
    #
    # Sign-out is public because it must work for a session that has already
    # expired: guarded, that POST was redirected to the sign-in form, and the
    # stale cookie stayed. It is still a POST behind the same-origin check,
    # and without a valid session it only clears the cookie.
    _PUBLIC_ENDPOINTS = frozenset({"static", "login", "logout", "api_meta"})

    @app.before_request
    def _auth_check():
        g.user = None
        # OPTIONS is protocol, not data: it returns Flask's method list and
        # no application content, and refusing it would only break a
        # preflight that CSRF already refuses on its own terms.
        if request.method == "OPTIONS":
            return None
        if request.endpoint in _PUBLIC_ENDPOINTS:
            return None
        # No try/except here: a database error raised by these lookups goes
        # to the same error handlers as one raised in a view, so an outage is
        # a 503, a refused value a 400 and a bug a 500 -- one mapping, not a
        # second copy of it that turned every psycopg error into "outage".
        user = accounts.session_user(request.cookies.get(SESSION_COOKIE))
        if user is not None:
            g.user = user
            return None
        provided = security.extract_request_token(
            request.headers.get("X-VulnSight-Token"),
            request.headers.get("Authorization"),
        )
        if provided and (
            security.token_matches(app.config.get("VULNSIGHT_TOKEN") or "", provided)
            or accounts.api_token_valid(provided)
        ):
            return None
        if _is_api_request():
            return jsonify({"error": "Authentication required."}), 401
        # A page -- /api/docs included -- sends the browser to sign in.
        target = request.full_path if request.query_string else request.path
        return redirect(url_for("login", next=_safe_next(target)))

    @app.before_request
    def _rate_limit():
        if request.method != "POST" or not app.config.get("RATE_LIMIT_ENABLED", True):
            return None
        # Matched on the endpoint, not the path: every route answers on both
        # /api/... and /api/v1/..., and a path match would have left the
        # versioned alias unlimited.
        limiter = None
        # Queueing a search costs the same upstream budget as running one, so
        # /jobs shares the search bucket. Leaving it out would have made the job
        # endpoint a free way around the very limit it exists to work with.
        if request.endpoint in ("api_search", "api_jobs_create"):
            limiter = app.config.get("SEARCH_LIMITER")
        elif request.endpoint == "api_repos":
            # Serving a kept board is a read of one row and is not limited.
            # Refreshing one walks GHSA, which is exactly what the search
            # bucket exists to protect, so it spends from that one.
            asked = request.get_json(silent=True)
            if isinstance(asked, dict) and asked.get("refresh"):
                limiter = app.config.get("SEARCH_LIMITER")
        elif request.endpoint in ("api_ai_classify", "api_ai_test"):
            limiter = app.config.get("AI_LIMITER")
        if limiter is None:
            return None
        key = security.client_key(
            request.remote_addr, request.headers.get("X-Forwarded-For")
        )
        if limiter.allow(key):
            return None
        retry_after = str(getattr(limiter, "window_seconds", 60))
        response = jsonify({"error": "Too many requests. Try again shortly."})
        response.status_code = 429
        response.headers["Retry-After"] = retry_after
        return response

    @app.after_request
    def add_security_headers(response):
        nonce = g.get("csp_nonce", "")
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        # same-origin, not no-referrer: under no-referrer a browser sends
        # `Origin: null` on an HTML form POST (Fetch spec, "append a request
        # Origin header"), so the CSRF gate refused the sign-in and sign-out
        # forms. same-origin still sends nothing to any other site.
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Permissions-Policy", "camera=(), microphone=(), geolocation=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "; ".join((
                "default-src 'self'",
                f"script-src 'self' 'nonce-{nonce}'",
                "style-src 'self'",
                "img-src 'self' data:",
                "connect-src 'self'",
                "object-src 'none'",
                "base-uri 'none'",
                "frame-ancestors 'none'",
                "form-action 'self'",
            )),
        )
        # Nothing here may be kept by an HTTP cache unless the endpoint says
        # so: a signed-in page -- results, verdicts, the account's email --
        # must not be replayable after sign-out. It is not the whole fix for
        # Back: Chrome restores even no-store pages from its back/forward
        # cache without a request, which the pages handle themselves on
        # `pageshow` (frontend/src/main.ts, templates/apidocs.html).
        # setdefault, so the endpoints that choose their own caching keep it:
        # /api/v1/cwes and /api/v1/openapi.json (ETag, `private`), and static
        # files (`no-cache`, revalidated).
        response.headers.setdefault("Cache-Control", "no-store")
        return response

    # Error handlers. A script driving /api/ is promised {"error": ...} on every
    # failure, but only 413 was handled, so a wrong path or an unhandled
    # exception answered with a Werkzeug HTML page, and a client doing
    # r.json() got a parse error instead of the reason. HTML is still correct
    # for the UI, so the shape is chosen by _is_api_request().
    def _api_error(message: str, status: int, original):
        if _is_api_request():
            return jsonify({"error": message}), status
        return original

    @app.errorhandler(413)
    def request_too_large(error):
        return _api_error("Request body is too large.", 413, error)

    @app.errorhandler(404)
    def not_found(error):
        return _api_error("No such endpoint.", 404, error)

    @app.errorhandler(405)
    def method_not_allowed(error):
        return _api_error("Method not allowed for this endpoint.", 405, error)

    # Database errors, from a view or from the auth hook. Only "the database
    # cannot answer right now" is a 503: every psycopg error used to be one,
    # so a NUL byte in a sign-in email gave any anonymous client a way to
    # fake an outage (with an ERROR line to match), and a broken query read
    # as transient. Flask picks the handler by the exception's MRO, so the
    # most specific class below wins.
    def database_unavailable(error):
        logger.error("Database unavailable on %s: %s", request.path, error)
        return _error_response("Database unavailable. Try again shortly.", 503)

    # Registered per class, from db.Unavailable itself, so whatever db.py
    # counts as "unavailable" is answered as one here.
    for unavailable in db.Unavailable:
        app.register_error_handler(unavailable, database_unavailable)

    @app.errorhandler(db.BadInput)
    def database_refused_input(error):
        # The client's mistake, not ours: no traceback, and not at ERROR,
        # where anyone could otherwise page the operator with one request.
        logger.info("Database refused a value on %s (%s)", request.path,
                    type(error).__name__)
        return _error_response("Invalid input.", 400)

    @app.errorhandler(db.Error)
    def database_error(error):
        logger.error("Database error on %s", request.path, exc_info=error)
        return _error_response("Internal error. See server logs.", 500)

    @app.errorhandler(500)
    def internal_error(error):
        logger.exception("Unhandled error on %s", request.path)
        return _api_error("Internal error. See server logs.", 500, error)

    # -----------------------------------------------------------------------
    # Pages
    # -----------------------------------------------------------------------

    def _secure_cookies() -> bool:
        """Mark the session cookie Secure whenever the client reached us over TLS."""
        if request.is_secure or security.env_flag("VULNSIGHT_SECURE_COOKIES", False):
            return True
        return (security.env_flag("VULNSIGHT_TRUST_PROXY", False)
                and request.headers.get("X-Forwarded-Proto", "").lower() == "https")

    @app.route("/login", methods=["GET", "POST"])
    def login():
        next_url = _safe_next(request.values.get("next"))

        def _form(error: str | None, status: int, email: str = "",
                  headers: dict[str, str] | None = None):
            body = render_template("login.html", error=error, email=email,
                                   next_url=next_url, csp_nonce=g.csp_nonce)
            return body, status, headers or {}

        if request.method == "GET":
            if accounts.session_user(request.cookies.get(SESSION_COOKIE)) is not None:
                return redirect(next_url)
            return _form(None, 200)

        email = (request.form.get("email") or "").strip()
        password = request.form.get("password") or ""
        # Failed attempts are what is limited, not attempts. Counting every
        # sign-in locked out a team behind one proxy after ten successful
        # sign-ins in five minutes. So the budget is peeked before any
        # password is checked -- spent means 429 with no scrypt, even for the
        # right password, which would otherwise tell a guesser when they hit
        # it -- and a hit is recorded only once an attempt has failed.
        #
        # Keyed per client address, not per email: a per-email limit lets
        # anyone lock any user out by failing ten times with their address.
        # The cost is that people sharing an address share one failure budget.
        limiter: security.RateLimiter | None = (
            app.config.get("LOGIN_LIMITER")
            if app.config.get("RATE_LIMIT_ENABLED", True) else None)
        key = security.client_key(request.remote_addr, request.headers.get("X-Forwarded-For"))
        if limiter is not None and limiter.exhausted(key):
            return _form("Too many failed sign-in attempts. Wait a few minutes and try again.",
                         429, email, {"Retry-After": str(limiter.window_seconds)})
        user = accounts.authenticate(email, password)
        if user is None:
            if limiter is not None:
                limiter.allow(key)
            # One message for unknown email and wrong password: telling them
            # apart tells an attacker which accounts exist.
            return _form("Incorrect email or password.", 401, email)
        ttl = app.config["SESSION_TTL"]
        token = accounts.create_session(
            user, ttl_seconds=ttl, ip=request.remote_addr,
            user_agent=request.headers.get("User-Agent"))
        response = redirect(next_url)
        response.set_cookie(SESSION_COOKIE, token, max_age=ttl, httponly=True,
                            secure=_secure_cookies(), samesite="Lax", path="/")
        return response

    @app.route("/logout", methods=["POST"])
    def logout():
        """End the session, if there is one, and clear the cookie either way.

        Public (see _PUBLIC_ENDPOINTS), so an expired or unknown cookie is
        simply cleared; the same-origin check still applies to the POST.
        """
        accounts.end_session(request.cookies.get(SESSION_COOKIE))
        response = redirect(url_for("login"))
        response.delete_cookie(SESSION_COOKIE, path="/")
        return response

    @app.route("/")
    def index():
        categories = [
            {
                "key": k,
                "code": v["code"],
                "group": v["group"],
                "label": v["label"],
                "description": v["description"],
                # The community terms people actually type ("__proto__",
                # "toctou", "samesite", "md5"); searchable, and the first few
                # are shown as aliases in the picker.
                "terms": KEYWORDS.get(k, []),
                # The CWE finder needs these to flag which CWEs a class already
                # covers, so picking one is an informed choice rather than a
                # redundant extra AI pass, and to size the NVD cost estimate.
                "core": list(dict.fromkeys(v["core"])),
                "extended": [c for c in dict.fromkeys(v["extended"]) if c not in v["core"]],
            }
            for k, v in CATEGORIES.items()
        ]
        # 29 classes is too many for a flat list, so the picker renders them
        # under their group headings in declaration order.
        groups: list[dict] = []
        for category in categories:
            name = category["group"]
            if not groups or groups[-1]["name"] != name:
                # Not `g`: that is the imported Flask request global, used
                # further down this same function. The genexp has its own
                # scope so it worked, but it reads like a bug.
                existing = next(
                    (grp for grp in groups if grp["name"] == name), None)
                if existing is None:
                    groups.append({"name": name, "items": [category]})
                    continue
                existing["items"].append(category)
            else:
                groups[-1]["items"].append(category)

        ai_cfg = ai_classifier.load_config()
        return render_template(
            "index.html",
            categories=categories,
            category_groups=groups,
            ecosystems=ECOSYSTEMS,
            severities=SEVERITIES,
            cwe_version=CWE_VERSION,
            cwe_count=len(_cwe_payload()["rows"]),
            ai_call_budget=MAX_AI_CALLS_PER_REQUEST,
            popular_packages=POPULAR_PACKAGES,
            osv_supported=list(osv_client.ECOSYSTEM_MAP.keys()),
            ai_configured=ai_cfg.configured,
            gh_ok=ghsa.has_token(),
            csp_nonce=g.csp_nonce,
            user_email=g.user.email if g.get("user") else None,
            history_scope=_history_scope(g.get("user")),
        )

    # -----------------------------------------------------------------------
    # API
    # -----------------------------------------------------------------------

    @app.route("/api/meta")
    @app.route("/api/v1/meta")
    def api_meta():
        return jsonify(
            {
                "categories": {
                    k: {
                        "code": v["code"],
                        "label": v["label"],
                        "description": v["description"],
                        "core": v["core"],
                        "extended": v["extended"],
                    }
                    for k, v in CATEGORIES.items()
                },
                "ecosystems": ECOSYSTEMS,
                "severities": SEVERITIES,
                "gh_ok": ghsa.has_token(),
                "ai_configured": ai_classifier.load_config().configured,
            }
        )

    @app.route("/api/cwes")
    @app.route("/api/v1/cwes")
    def api_cwes():
        """Full MITRE CWE catalog powering the UI's CWE/bug-name search box.

        The whole table is sent once so the search itself never needs a round
        trip. It only changes when MITRE ships a release and the generated
        module is refreshed, so it is served with a version ETag the browser can
        revalidate cheaply.
        """
        payload = _cwe_payload()
        etag = f'W/"cwe-{payload["version"]}"'
        if _etag_matches(request.headers.get("If-None-Match"), etag):
            return _not_modified(etag, "private, max-age=86400")
        response = jsonify(payload)
        response.headers["ETag"] = etag
        response.headers["Cache-Control"] = "private, max-age=86400"
        return response

    @app.route("/api/ai/test", methods=["POST"])
    @app.route("/api/v1/ai/test", methods=["POST"])
    def api_ai_test():
        _body, error = _json_object()
        if error:
            return error
        return jsonify(ai_classifier.ping())

    @app.route("/api/docs")
    def api_docs():
        """Human-readable reference, rendered in the browser from the spec.

        Not Swagger UI: that means ~1.4 MB of vendored minified JavaScript in a
        tool whose stated constraint is that an operator can read it end to end,
        and relaxing style-src to 'unsafe-inline' for the styles it injects at
        runtime. The spec itself remains the interoperable artefact: load
        /api/v1/openapi.json into Swagger Editor, Postman or a generator.
        """
        return render_template("apidocs.html", csp_nonce=g.get("csp_nonce", ""))

    @app.route("/api/openapi.json")
    @app.route("/api/v1/openapi.json")
    def api_openapi():
        """The machine-readable contract, for client generators and Postman."""
        # The ETag already declares this immutable per API_VERSION, so the
        # 304 is checked before anything is built. This endpoint is exempt
        # from the rate limiter (POST only), which made rebuilding and
        # re-serialising a 449-line document per request the cheapest CPU on
        # the box to burn for any signed-in caller or token holder.
        etag = f'W/"openapi-{openapi.API_VERSION}"'
        if _etag_matches(request.headers.get("If-None-Match"), etag):
            return _not_modified(etag, "private, max-age=3600")
        response = jsonify(openapi.build_spec())
        response.headers["ETag"] = etag
        response.headers["Cache-Control"] = "private, max-age=3600"
        return response

    @app.route("/api/osv/status")
    @app.route("/api/v1/osv/status")
    def api_osv_status():
        return jsonify({
            "supported": list(osv_client.ECOSYSTEM_MAP.keys()),
            "cached": osv_client.cache_status(),
        })

    @app.route("/api/repos", methods=["POST"])
    @app.route("/api/v1/repos", methods=["POST"])
    def api_repos():
        """Repositories ranked by how often a bug class comes back in them.

        POST, not GET, because it takes the same category vocabulary a
        search does, and that is a list: a GET would have to spell it in a
        query string and then agree with /search about the spelling. It
        reads rather than writes, so it is not rate limited with the
        search; a build it cannot serve from the kept board walks GHSA,
        which the search bucket is there to protect, so that path is.
        """
        body, error = _json_object()
        if error:
            return error
        assert body is not None
        try:
            return jsonify(repo_board.build_board(body, force=bool(body.get("refresh"))))
        except repo_board.BoardError as e:
            return jsonify({"error": e.public_message}), e.status

    # ------------------------------------------------------------- tokens
    # Minting, listing and revoking are the one part of the API a bearer
    # token cannot reach. A token is pasted into scripts and CI, so it is the
    # credential most likely to leak; if it could mint more, revoking the one
    # that leaked would not end the access it bought. A person at a browser,
    # who signed in with a password, is the only thing that can.
    def _signed_in_person():
        if g.get("user") is None:
            return None, (jsonify({
                "error": "Sign in from a browser to manage API tokens. "
                         "A token cannot create or revoke tokens."}), 403)
        return g.user, None

    def _api_origin() -> str:
        """The scheme and host the caller reached us on, for a snippet they
        paste elsewhere. Taken from this request, not from configuration: a
        deployment answers on several names, and the one that works from
        their machine is the one they are using now."""
        root = request.url_root.rstrip("/")
        # Behind a TLS-terminating proxy the request itself looks like http,
        # and a snippet that said http would send the token in the clear.
        if root.startswith("http://") and _secure_cookies():
            root = "https://" + root[len("http://"):]
        return root

    def _snippets(token: str) -> dict:
        """A command line and a program, each complete and each carrying the
        token and host already. The point of minting from the browser is that
        what comes back runs when pasted, rather than sending the person to
        the reference to assemble it.

        Composed here rather than in the page because no browser source may
        contain the name of the auth header (tests/frontend/dom.test.ts):
        the session is an HttpOnly cookie, and script that knows how to
        present a credential is script that can be made to leak one.
        """
        origin = _api_origin()
        query = '{"categories":["sqli"],"ecosystem":"maven","max_results":20}'
        curl = (f"curl -s -X POST {origin}/api/v1/search \\\n"
                f'  -H "X-VulnSight-Token: {token}" \\\n'
                f'  -H "Content-Type: application/json" \\\n'
                f"  -d '{query}'")
        # The URL and the token get lines of their own: they are the two
        # values a person edits, and the rest then fits a terminal without
        # scrolling sideways.
        python = (
            "import json, urllib.request\n"
            "\n"
            f'URL = "{origin}/api/v1/search"\n'
            f'TOKEN = "{token}"\n'
            "\n"
            'body = json.dumps({"categories": ["sqli"], "ecosystem": "maven",\n'
            '                   "max_results": 20}).encode()\n'
            "request = urllib.request.Request(URL, data=body, headers={\n"
            '    "X-VulnSight-Token": TOKEN, "Content-Type": "application/json"})\n'
            "with urllib.request.urlopen(request) as response:\n"
            "    found = json.load(response)\n"
            'print(found["count"], "advisories")')
        return {"curl": curl, "python": python}

    def _token_row(row: dict) -> dict:
        """One token as the UI reads it: never the secret, which is not stored."""
        return {
            "id": row["id"],
            "label": row["label"],
            "state": row["state"],
            "created_at": _iso(row["created_at"]),
            "created_by": row["created_by"],
            "last_used_at": _iso(row["last_used_at"]),
            "expires_at": _iso(row["expires_at"]),
        }

    @app.route("/api/tokens")
    @app.route("/api/v1/tokens")
    def api_tokens_list():
        _person, error = _signed_in_person()
        if error:
            return error
        return jsonify({"tokens": [_token_row(r) for r in accounts.list_api_tokens()],
                        "default_days": accounts.DEFAULT_TOKEN_DAYS,
                        "max_days": accounts.MAX_TOKEN_DAYS})

    @app.route("/api/tokens", methods=["POST"])
    @app.route("/api/v1/tokens", methods=["POST"])
    def api_tokens_create():
        person, error = _signed_in_person()
        if error:
            return error
        body, error = _json_object()
        if error:
            return error
        assert body is not None
        days = body.get("days", accounts.DEFAULT_TOKEN_DAYS)
        if days is not None and not isinstance(days, bool) and isinstance(days, float):
            # 90.0 from JSON is a whole number of days; 90.5 is not a day count.
            days = int(days) if days.is_integer() else days
        try:
            token = accounts.create_api_token(
                str(body.get("label") or ""), created_by=person, days=days)
        except accounts.AccountError as e:
            return jsonify({"error": str(e)}), 400
        # The only time the secret exists outside the caller's own script.
        return jsonify({"token": token, "shown_once": True,
                        "snippets": _snippets(token)}), 201

    @app.route("/api/tokens/<int:token_id>/delete", methods=["POST"])
    @app.route("/api/v1/tokens/<int:token_id>/delete", methods=["POST"])
    def api_tokens_delete(token_id: int):
        """Remove a token's row, after the person proves it is them.

        Revoking ends a token and keeps the record of it. Deleting throws
        the record away and cannot be undone, so it asks for the password
        again: a borrowed unlocked browser can revoke, which is recoverable
        in the sense that the record survives, but should not be able to
        erase the evidence that a token ever existed.
        """
        person, error = _signed_in_person()
        if error:
            return error
        body, error = _json_object()
        if error:
            return error
        assert body is not None
        password = body.get("password")
        if not isinstance(password, str) or not password:
            return jsonify({"error": "Enter your password to delete a token."}), 400
        # The same bucket a sign-in spends, because it is the same guess at
        # the same password: a limit of its own would hand a guesser a
        # second budget. Like sign-in, only a *failure* is counted, so
        # deleting several tokens in a row cannot lock anyone out.
        limiter = (app.config.get("LOGIN_LIMITER")
                   if app.config.get("RATE_LIMIT_ENABLED", True) else None)
        key = security.client_key(request.remote_addr,
                                  request.headers.get("X-Forwarded-For"))
        if limiter is not None and limiter.exhausted(key):
            response = jsonify({"error": "Too many failed attempts. "
                                         "Wait a few minutes and try again."})
            response.headers["Retry-After"] = str(limiter.window_seconds)
            return response, 429
        if not accounts.password_matches(person, password):
            if limiter is not None:
                limiter.allow(key)
            # The same message a sign-in gives, for the same reason.
            return jsonify({"error": "Incorrect password."}), 403
        if not accounts.delete_api_token(token_id):
            return jsonify({"error": "No such token."}), 404
        return jsonify({"deleted": token_id})

    @app.route("/api/tokens/<int:token_id>/revoke", methods=["POST"])
    @app.route("/api/v1/tokens/<int:token_id>/revoke", methods=["POST"])
    def api_tokens_revoke(token_id: int):
        _person, error = _signed_in_person()
        if error:
            return error
        if not accounts.revoke_api_token(token_id):
            return jsonify({"error": "No such active token."}), 404
        return jsonify({"revoked": token_id})

    @app.route("/api/search", methods=["POST"])
    @app.route("/api/v1/search", methods=["POST"])
    def api_search():
        body, error = _json_object()
        if error:
            return error
        assert body is not None
        try:
            q = search_service.parse_search_query(body)
            outcome = search_service.run_search(q)
        except search_service.SearchError as e:
            return jsonify({"error": e.public_message}), e.status
        return jsonify(_search_payload(q, outcome))

    @app.route("/api/jobs", methods=["POST"])
    @app.route("/api/v1/jobs", methods=["POST"])
    def api_jobs_create():
        """Queue a search and return immediately with an id to poll.

        Takes exactly the body /api/v1/search takes, so moving a slow query off
        the request thread is a URL change and nothing else. The query is
        validated here rather than inside the worker: a malformed request should
        be a 400 the caller sees now, not a job that fails a minute later.
        """
        body, error = _json_object()
        if error:
            return error
        assert body is not None
        try:
            search_service.parse_search_query(body)
        except search_service.SearchError as e:
            return jsonify({"error": e.public_message}), e.status
        try:
            job_id = jobs.submit("search", body, _run_search_job)
        except jobs.JobFailure as e:
            # A full queue is refused with 503 ("back off and retry"); it
            # reached the client as a 500 because nothing here caught it.
            return jsonify({"error": e.public_message}), e.status
        response = jsonify({
            "job_id": job_id,
            "kind": "search",
            "status": "queued",
            "poll": f"/api/v1/jobs/{job_id}",
        })
        response.status_code = 202
        response.headers["Location"] = f"/api/v1/jobs/{job_id}"
        return response

    @app.route("/api/jobs/<job_id>")
    @app.route("/api/v1/jobs/<job_id>")
    def api_jobs_get(job_id: str):
        job = jobs.get(job_id)
        if job is None:
            return jsonify({"error": "No such job."}), 404
        return jsonify(jobs.public_view(job))

    @app.route("/api/ai/classify", methods=["POST"])
    @app.route("/api/v1/ai/classify", methods=["POST"])
    def api_ai_classify():
        body, error = _json_object()
        if error:
            return error
        assert body is not None

        try:
            categories = search_service.parse_str_list(
                body.get("categories"),
                field_name="categories",
                max_items=search_service.MAX_CATEGORY_INPUTS,
                max_item_length=64,
            )
            if not categories:
                # No default. parse_text would have returned "bac" for a
                # missing value, so a request with no category at all ran a
                # paid pass against Broken Access Control and returned
                # verdicts the caller never asked for -- up to MAX_AI_BATCH
                # model calls, silently. /api/v1/search rejects the same
                # omission, and openapi.py declares `categories` required.
                single = body.get("category")
                if not isinstance(single, str) or not single.strip():
                    return jsonify(
                        {"error": "Select at least one bug class or CWE."}
                    ), 400
                categories = [single.strip()]
            # Fold 'CWE:639' / 'cwe:639' into one key so the verdict cache and
            # the search path agree on the category name.
            categories = list(dict.fromkeys(canonical_category(c) for c in categories))
            advisory_ids = list(dict.fromkeys(search_service.parse_str_list(
                body.get("advisory_ids") or body.get("ghsa_ids"),
                field_name="advisory IDs",
                max_items=MAX_AI_BATCH,
                max_item_length=200,
            )))
            force = search_service.parse_bool(body.get("force"), False)
        except search_service.SearchError as exc:
            return jsonify({"error": exc.public_message}), exc.status

        invalid_categories = [
            category for category in categories if not is_known_category(category)
        ]
        if invalid_categories:
            return jsonify({"error": f"Unsupported categories: {', '.join(invalid_categories)}"}), 400

        cfg = ai_classifier.load_config()
        if not cfg.configured:
            # Keys live in the database now; .env is only an import source.
            return jsonify({"error": "AI not configured: no provider with keys "
                                     "(see `python -m modules.admin ai`)."}), 400
        if not advisory_ids:
            return jsonify({"error": "No advisories to classify."}), 400
        # No batch-size check here: parse_str_list above was given
        # max_items=MAX_AI_BATCH and raises on overflow, and the dict.fromkeys
        # de-duplication can only shrink the list. The check that used to sit
        # here was unreachable, and its wording is what docs/api.md quoted.
        if any(len(gid) > 128 for gid in advisory_ids):
            return jsonify({"error": "Advisory identifiers may not exceed 128 characters."}), 400
        planned_calls = len(categories) * len(advisory_ids)
        if planned_calls > MAX_AI_CALLS_PER_REQUEST:
            return jsonify({
                "error": (
                    f"Request would issue {planned_calls} AI calls "
                    f"({len(categories)} categories × {len(advisory_ids)} advisories); "
                    f"the per-request limit is {MAX_AI_CALLS_PER_REQUEST}. "
                    "Send fewer advisories per request or select fewer categories."
                )
            }), 400

        # Orchestration lives in the module, not the view: it is callable
        # from a script, and docs/architecture.md's "app.py ... No logic" is
        # true again.
        payload = ai_classifier.classify_batch(
            cfg, advisory_ids, categories, force=force)
        # `category` is the first requested one, kept for the older clients
        # that read it.
        return jsonify({"category": categories[0], **payload})

    return app


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "5000"))
    host = os.environ.get("HOST", "127.0.0.1").strip() or "127.0.0.1"
    debug = "--debug" in sys.argv
    security.assert_safe_debug(host, debug)
    app = create_app()
    print(f"  VulnSight -> http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)
