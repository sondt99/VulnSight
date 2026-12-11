"""End-to-end Flask endpoint tests.

Offline: gh CLI, OSV, EPSS and AI are all mocked. Every test runs against an
empty PostgreSQL database (tests/pgtest.py), and -- because signing in is
mandatory -- through a client holding a real session, unless the test is
about what happens without one.
"""

import json
import os
import re
import shlex
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import time
import unittest
from typing import Any
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import psycopg
import psycopg_pool

from modules import accounts, ai_classifier, cache, db, jobs
from modules import ghsa_client as ghsa
from modules import nvd_client
from modules import osv_client
from pgtest import PgTestCase
from samples import (
    NVD_VULN, OSV_GHSA, SAMPLE, SORT_A, SORT_B, SORT_C, http_error,
    make_sortable_raw,
)

import app as app_module

EMAIL = "analyst@example.test"
PASSWORD = "correct horse battery staple"

# config.load_dotenv() runs at import and copies a developer's .env into
# os.environ, so every setting a guard reads is pinned here rather than
# inherited. An unpinned VULNSIGHT_SECURE_COOKIES or VULNSIGHT_TRUST_PROXY
# would make these tests pass or fail on whoever runs them.
_BASE_ENV = {
    "VULNSIGHT_API_TOKEN": "",
    "VULNSIGHT_RATE_LIMIT": "off",
    "VULNSIGHT_PUBLIC_HOST": "",
    "VULNSIGHT_SECURE_COOKIES": "",
    "VULNSIGHT_TRUST_PROXY": "",
    "VULNSIGHT_TRUSTED_HOPS": "",
    "VULNSIGHT_SESSION_TTL": "",
    "VULNSIGHT_LOGIN_RATE": "",
    "VULNSIGHT_SEARCH_RATE": "",
    "VULNSIGHT_AI_RATE": "",
    "VULNSIGHT_RATE_WINDOW": "",
    "MAX_REQUEST_BYTES": "",
    "HOST": "127.0.0.1",
}

_module_patches: list[Any] = []


def setUpModule():
    # EPSS enrichment runs inside run_search, and nothing was mocking it, so
    # the "offline" suite made 26 live DNS lookups to api.first.org per run.
    # It passed only because epss_client swallows every failure -- which also
    # meant these tests would pass identically if EPSS enrichment were
    # entirely broken. A test that patches fetch_epss itself still wins.
    #
    # scrypt at its production cost is 128 MiB and a third of a second per
    # hash, and nearly every test here creates a user. The parameters travel
    # inside each hash, so a cheaper N changes nothing these tests assert.
    for patcher in (mock.patch("modules.epss_client.fetch_epss", return_value={}),
                    mock.patch("modules.crypto.SCRYPT_N", 2 ** 12)):
        patcher.start()
        _module_patches.append(patcher)


def tearDownModule():
    while _module_patches:
        _module_patches.pop().stop()


def _cookie_attrs(response) -> dict[str, str]:
    """The session cookie's attributes, lower-cased names -> values."""
    header = next(value for value in response.headers.getlist("Set-Cookie")
                  if value.startswith(app_module.SESSION_COOKIE + "="))
    attrs = {}
    for part in header.split(";")[1:]:
        name, _, value = part.strip().partition("=")
        attrs[name.lower()] = value
    return attrs


def _session_rows() -> int:
    with db.connection() as conn:
        row = conn.execute("SELECT count(*) AS n FROM user_sessions").fetchone()
    return row["n"] if row else 0


_FRONTEND_SRC = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frontend", "src")
# `$('#x')` / `$<T>('#x')` and the `input('x')` / `select('x')` shorthands
# throw when the element is missing; `$maybe('#x')` tolerates it. The
# lookbehinds keep `$$(...)` and `$maybe(...)` out of the first pattern.
_REQUIRED_LOOKUPS = (
    re.compile(r"(?<![\w$])\$(?:<[^>()]*>)?\('#([\w-]+)"),
    re.compile(r"(?<![\w.$'\"])(?:input|select)(?:<[^>()]*>)?\('([\w-]+)'\)"),
)
_OPTIONAL_LOOKUP = re.compile(r"\$maybe(?:<[^>()]*>)?\('#([\w-]+)")


def _controller_ids() -> tuple[set[str], set[str]]:
    """The element ids frontend/src looks up: (required, optional)."""
    required: set[str] = set()
    optional: set[str] = set()
    for name in sorted(os.listdir(_FRONTEND_SRC)):
        if not name.endswith(".ts"):
            continue
        with open(os.path.join(_FRONTEND_SRC, name), encoding="utf-8") as handle:
            source = handle.read()
        for pattern in _REQUIRED_LOOKUPS:
            required.update(pattern.findall(source))
        optional.update(_OPTIONAL_LOOKUP.findall(source))
    return required, optional


def _opening_tag(html: str, element_id: str) -> str:
    """The start tag of the element with this id, or "" when there is none."""
    match = re.search(rf'<[a-z][a-z0-9]*\b[^>]*(?<![\w-])id="{re.escape(element_id)}"[^>]*>',
                      html)
    return match.group(0) if match else ""


class _AppCase(PgTestCase, unittest.TestCase):
    """Shared fixture. Holds no tests, so subclasses do not re-run each other's."""

    user: accounts.User | None = None

    def _make(self, env=None, *, signed_in=True):
        merged = dict(_BASE_ENV)
        merged.update(env or {})
        patcher = mock.patch.dict(os.environ, merged)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.app = app_module.create_app()
        self.app.config["TESTING"] = True
        self.client = self.app.test_client()
        if signed_in:
            self.session_token = self._sign_in(self.client)
        return self.client

    def _sign_in(self, client) -> str:
        """A real session row and cookie, without a /login round trip."""
        if self.user is None:
            self.user = accounts.create_user(EMAIL, PASSWORD)
        token = accounts.create_session(self.user)
        client.set_cookie(app_module.SESSION_COOKIE, token)
        return token


class TestFlaskApp(_AppCase):
    def setUp(self):
        super().setUp()
        self._make()

    # ------------------------------------------------------------------ meta

    def test_meta(self):
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            r = self.client.get("/api/meta")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertIn("bac", data["categories"])
        self.assertIn("maven", data["ecosystems"])

    # ---------------------------------------------------------------- search

    def test_search_mocked(self):
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            r = self.client.post("/api/search", json={"categories": ["bac"], "ecosystem": "maven"})
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["results"][0]["ghsa_id"], "GHSA-h3m5-97jq-qjrf")
        self.assertTrue(data["results"][0]["cwe_labels"])
        # persisted to the database
        self.assertEqual(cache.count_advisories(), 1)

    def test_search_merge_dedupe_ghsa_osv(self):
        # Same CVE from both sources should collapse into ONE row tagged both.
        ghsa_rec = dict(SAMPLE, ghsa_id="GHSA-dupe", cve_id="CVE-2026-777")
        osv_rec = dict(OSV_GHSA, id="GHSA-dupe", aliases=["CVE-2026-777"])
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[ghsa_rec]), \
             mock.patch("modules.osv_client.fetch_osv",
                        return_value=[osv_client.normalize_osv(osv_rec)]):
            r = self.client.post("/api/search",
                                 json={"categories": ["bac"], "ecosystem": "go",
                                       "sources": ["ghsa", "osv"]})
        data = r.get_json()
        self.assertEqual(data["count"], 1)                       # deduped
        self.assertEqual(sorted(data["results"][0]["sources"]), ["ghsa", "osv"])
        self.assertEqual(data["results"][0]["source"], "ghsa")   # GHSA base kept
        self.assertEqual(data["query"]["per_source"], {"ghsa": 1, "osv": 1})

    def test_search_osv_only_native_record(self):
        with mock.patch("modules.osv_client.fetch_osv",
                        return_value=[osv_client.normalize_osv(OSV_GHSA)]):
            r = self.client.post("/api/search",
                                 json={"categories": ["bac"], "ecosystem": "go",
                                       "sources": ["osv"]})
        data = r.get_json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["results"][0]["sources"], ["osv"])

    def test_search_osv_any_ecosystem_warns(self):
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[]):
            r = self.client.post("/api/search",
                                 json={"categories": ["bac"], "ecosystem": "any",
                                       "sources": ["ghsa", "osv"]})
        data = r.get_json()
        self.assertTrue(any("OSV" in w for w in data["warnings"]))

    def test_search_no_category_returns_400(self):
        r = self.client.post("/api/search", json={})
        self.assertEqual(r.status_code, 400)
        self.assertIn("bug class", r.get_json()["error"].lower())

    def test_search_ghsa_error_502(self):
        with mock.patch("modules.ghsa_client.fetch_advisories", side_effect=ghsa.GhsaError("nope")):
            r = self.client.post("/api/search", json={"categories": ["bac"]})
        self.assertEqual(r.status_code, 502)
        self.assertEqual(r.get_json()["error"], "GHSA fetch failed.")
        self.assertNotIn("nope", r.get_data(as_text=True))

    def test_mutating_apis_require_json_content_type(self):
        r = self.client.post(
            "/api/search", data='{"categories":["bac"]}', content_type="text/plain"
        )
        self.assertEqual(r.status_code, 415)
        r = self.client.post(
            "/api/ai/classify", data='{"advisory_ids":["X"]}', content_type="text/plain"
        )
        self.assertEqual(r.status_code, 415)
        with mock.patch("modules.ai_classifier.ping") as ping:
            r = self.client.post(
                "/api/ai/test", data="{}", content_type="text/plain"
            )
        self.assertEqual(r.status_code, 415)
        ping.assert_not_called()

    def test_ai_health_check_accepts_json_and_sets_security_headers(self):
        with mock.patch(
            "modules.ai_classifier.ping", return_value={"ok": True}
        ) as ping:
            r = self.client.post("/api/ai/test", json={})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.get_json()["ok"])
        ping.assert_called_once_with()
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r.headers["Referrer-Policy"], "same-origin")
        self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])

    def test_search_sort_updated_end_to_end(self):
        # Regression: body.sort="updated" used to be ignored (always published_at).
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=make_sortable_raw()):
            r = self.client.post("/api/search",
                                 json={"categories": ["bac"], "sort": "updated"})
        self.assertEqual(r.status_code, 200)
        ids = [x["ghsa_id"] for x in r.get_json()["results"]]
        # updated desc is now A, B, C -- distinct from every other
        # (field, direction) pair in the fixture. It used to be the exact
        # reverse of published, which made `published desc` and
        # `updated asc` the same order and hid a direction-flipped mix-up.
        self.assertEqual(ids, [SORT_A, SORT_B, SORT_C])

    # ------------------------------------------------------------ ai/classify

    def test_ai_classify_not_configured(self):
        with mock.patch("modules.ai_classifier.load_config",
                        return_value=ai_classifier.AIConfig("anthropic", "", [], "")):
            r = self.client.post("/api/ai/classify", json={"category": "bac", "advisory_ids": ["X"]})
        self.assertEqual(r.status_code, 400)
        # Keys live in the database now; pointing at .env sent the operator
        # to a file the app no longer reads them from.
        error = r.get_json()["error"]
        self.assertIn("python -m modules.admin ai", error)
        self.assertNotIn(".env", error)

    def test_ai_classify_flow(self):
        # Seed the database with an advisory, then classify with mocked AI.
        cache.upsert_advisories([ghsa.normalize(SAMPLE)])
        cfg = ai_classifier.AIConfig("anthropic", "https://x", ["tok"], "PRO")
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg), \
             mock.patch("modules.ai_classifier._call_messages",
                        return_value='{"is_match": true, "confidence": 0.9, "vuln_type": "IDOR", "reason": "r"}'):
            r = self.client.post("/api/ai/classify",
                                 json={"category": "bac", "advisory_ids": [SAMPLE["ghsa_id"]]})
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(data["verdicts"][SAMPLE["ghsa_id"]]["is_match"])
        self.assertEqual(data["missing"], [])  # everything was in the database

    def test_ai_classifies_every_selected_category(self):
        cache.upsert_advisories([ghsa.normalize(SAMPLE)])
        cfg = ai_classifier.AIConfig("anthropic", "https://x", ["tok"], "PRO")
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg), \
             mock.patch(
                 "modules.ai_classifier._call_messages",
                 return_value=(
                     '{"is_match": true, "confidence": 0.9, '
                     '"vuln_type": "match", "reason": "r"}'
                 ),
             ) as call:
            r = self.client.post(
                "/api/ai/classify",
                json={
                    "categories": ["xss", "sqli"],
                    "advisory_ids": [SAMPLE["ghsa_id"]],
                },
            )
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["categories"], ["xss", "sqli"])
        self.assertEqual(set(data["by_category"]), {"xss", "sqli"})
        self.assertEqual(call.call_count, 2)
        self.assertEqual(
            data["verdicts"][SAMPLE["ghsa_id"]]["scored_categories"],
            ["sqli", "xss"],
        )

    def test_ai_batch_is_bounded(self):
        cfg = ai_classifier.AIConfig("anthropic", "https://x", ["tok"], "PRO")
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg):
            r = self.client.post(
                "/api/ai/classify",
                json={
                    "category": "bac",
                    "advisory_ids": [f"GHSA-{index}" for index in range(101)],
                },
            )
        self.assertEqual(r.status_code, 400)
        self.assertIn("maximum is", r.get_json()["error"])

    def test_ai_classify_rejects_nested_and_oversized_list_values(self):
        cfg = ai_classifier.AIConfig("anthropic", "https://x", ["tok"], "PRO")
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg):
            for body in (
                {"categories": [{"name": "bac"}], "advisory_ids": ["X"]},
                {"categories": ["bac"], "advisory_ids": [{"id": "X"}]},
                {"categories": ["bac"], "advisory_ids": ["X" * 201]},
            ):
                with self.subTest(body=body):
                    r = self.client.post("/api/ai/classify", json=body)
                    self.assertEqual(r.status_code, 400)

    def test_ai_health_check_is_post_only(self):
        self.assertEqual(self.client.get("/api/ai/test").status_code, 405)

    def test_ai_classify_reports_missing_ids(self):
        # Regression: ids absent from the database used to be dropped
        # silently; now they must come back in "missing" (and the call still
        # succeeds).
        cache.upsert_advisories([ghsa.normalize(SAMPLE)])
        cfg = ai_classifier.AIConfig("anthropic", "https://x", ["tok"], "PRO")
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg), \
             mock.patch("modules.ai_classifier._call_messages",
                        return_value='{"is_match": true, "confidence": 0.9, "vuln_type": "IDOR", "reason": "r"}'):
            r = self.client.post(
                "/api/ai/classify",
                json={"category": "bac",
                      "advisory_ids": [SAMPLE["ghsa_id"], "GHSA-not-in-cache"]})
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(
            set(data.keys()),
            {"category", "categories", "verdicts", "by_category", "missing"},
        )
        self.assertEqual(data["missing"], ["GHSA-not-in-cache"])
        self.assertIn(SAMPLE["ghsa_id"], data["verdicts"])
        self.assertNotIn("GHSA-not-in-cache", data["verdicts"])

    # -------------------------------------------------------------- NVD source

    def test_search_nvd_source(self):
        nvd_normalized = nvd_client.normalize(NVD_VULN)
        with mock.patch("modules.nvd_client.fetch_nvd",
                        return_value=[nvd_normalized]):
            r = self.client.post("/api/search",
                                 json={"categories": ["bac"], "sources": ["nvd"]})
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["count"], 1)
        self.assertEqual(data["results"][0]["cve_id"], "CVE-2021-44228")
        self.assertEqual(data["results"][0]["source"], "nvd")
        self.assertEqual(data["query"]["per_source"], {"nvd": 1})

    def test_search_nvd_and_ghsa_dedupe(self):
        ghsa_raw = dict(SAMPLE, cve_id="CVE-2021-44228")
        nvd_normalized = nvd_client.normalize(NVD_VULN)
        with mock.patch("modules.ghsa_client.fetch_advisories",
                        return_value=[ghsa_raw]), \
             mock.patch("modules.nvd_client.fetch_nvd",
                        return_value=[nvd_normalized]):
            r = self.client.post("/api/search",
                                 json={"categories": ["bac"],
                                       "sources": ["ghsa", "nvd"]})
        data = r.get_json()
        self.assertEqual(data["count"], 1)
        self.assertIn("ghsa", data["results"][0]["sources"])
        self.assertIn("nvd", data["results"][0]["sources"])
        self.assertEqual(data["results"][0]["source"], "ghsa")

    def test_search_nvd_error_502_when_only_source(self):
        with mock.patch("modules.nvd_client.fetch_nvd",
                        side_effect=nvd_client.NvdError("rate limited")):
            r = self.client.post("/api/search",
                                 json={"categories": ["bac"], "sources": ["nvd"]})
        self.assertEqual(r.status_code, 502)

    def test_search_nvd_error_warning_with_other_sources(self):
        with mock.patch("modules.ghsa_client.fetch_advisories",
                        return_value=[SAMPLE]), \
             mock.patch("modules.nvd_client.fetch_nvd",
                        side_effect=nvd_client.NvdError("rate limited")):
            r = self.client.post("/api/search",
                                 json={"categories": ["bac"],
                                       "sources": ["ghsa", "nvd"]})
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertTrue(any("NVD fetch failed" in w for w in data["warnings"]))
        self.assertEqual(data["query"]["per_source"].get("ghsa"), 1)

    def test_index_has_nvd_checkbox(self):
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            r = self.client.get("/")
        self.assertIn(b'value="nvd"', r.data)

    # ----------------------------------------------------------------- pages

    def test_index_renders(self):
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            r = self.client.get("/")
        self.assertEqual(r.status_code, 200)
        self.assertIn(b"VulnSight", r.data)
        self.assertIn(b"window.BOOT", r.data)  # server data is injected via BOOT

    def test_index_boot_and_static_assets(self):
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            r = self.client.get("/")
        self.assertIn(b"window.BOOT", r.data)
        self.assertIn(b"app.js", r.data)
        self.assertIn(b"style.css", r.data)

    def test_index_keeps_frontend_dom_contract(self):
        """The visual shell may change, but every element the controller
        looks up must be on the page exactly once.

        Derived from frontend/src rather than hand-listed: the old list named
        ids from the previous layout, so a rebuilt page could drop an element
        main.ts throws without -- `$()` raises on a missing element and stops
        the whole controller -- while this test checked ids nothing read."""
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            html = self.client.get("/").get_data(as_text=True)

        required, optional = _controller_ids()
        # A floor, so a refactor that renames the helpers cannot turn this
        # into a loop over nothing.
        self.assertGreaterEqual(len(required), 30,
                                f"found only {sorted(required)} in frontend/src")
        for element_id in sorted(required):
            with self.subTest(required=element_id):
                self.assertEqual(html.count(f'id="{element_id}"'), 1, element_id)
        for element_id in sorted(optional - required):
            with self.subTest(optional=element_id):
                self.assertLessEqual(html.count(f'id="{element_id}"'), 1, element_id)

        # Ids are unique page-wide, and every id an attribute points at
        # exists: a label, a popup or a description that names a missing
        # element is announced as nothing.
        ids = re.findall(r'(?<![\w-])id="([^"]+)"', html)
        self.assertEqual(sorted({i for i in ids if ids.count(i) > 1}), [],
                         "duplicate ids on the page")
        for attr, target in re.findall(
                r'(?<![\w-])(for|aria-controls|aria-labelledby|aria-describedby)="([^"]+)"',
                html):
            for ref in target.split():
                with self.subTest(attr=attr, ref=ref):
                    self.assertIn(ref, ids, f'{attr}="{ref}" names no element')

        for name in ("category", "source"):
            self.assertIn(f'name="{name}"', html)
        # The CWE catalog is fetched from /api/cwes, never inlined in the page.
        self.assertNotIn("cwe_catalog", html)
        # Screen-reader landmarks: one h1, and no aria-label stranded on a bare
        # <div> (role=generic drops the label).
        self.assertEqual(html.count("<h1"), 1)
        # Derived, not a hand-listed set of classes: the list named three,
        # one of which has since been deleted, and a new labelled <div> would
        # never have been added to it. Every bare <div> carrying an
        # aria-label needs a role, because role=generic drops the label.
        for tag in re.findall(r"<div\b[^>]*>", html):
            if "aria-label" not in tag:
                continue
            with self.subTest(tag=tag[:70]):
                self.assertRegex(
                    tag, r'role="[a-z]+"',
                    "a <div> with an aria-label and no role is announced "
                    "as role=generic, which drops the label")
        self.assertLess(len(html), 60000, "index page should stay lean")
        for export_format in ("csv", "json", "csv-matches"):
            self.assertIn(f'data-fmt="{export_format}"', html)
        # The bundle reads window.BOOT when it loads, so the data has to be
        # defined above the tag. Match the tag itself: a bare "app.js" also
        # matches any comment that happens to name the file, which made this
        # pass or fail on prose rather than on script order.
        self.assertIn('<script src="/static/app.js">', html)
        self.assertLess(html.index("window.BOOT"),
                        html.index('<script src="/static/app.js">'))
        # Controls that act in place are type="button": inside a form, a bare
        # <button> submits it.
        for element_id in ("ai-test", "theme-toggle", "search-btn", "auto-btn",
                           "filters-toggle", "ai-btn"):
            with self.subTest(button=element_id):
                self.assertRegex(_opening_tag(html, element_id),
                                 r'^<button\b[^>]*\btype="button"')
        self.assertIn('value="epss_percentage"', html)
        self.assertIn('value="epss_percentile"', html)

    def test_static_assets_served(self):
        # send_file streams from an open file; `with` closes it.
        with self.client.get("/static/style.css") as css, \
                self.client.get("/static/app.js") as js:
            self.assertEqual(css.status_code, 200)
            self.assertIn("text/css", css.headers.get("Content-Type", ""))
            self.assertEqual(js.status_code, 200)
            self.assertIn("function csvCell", js.get_data(as_text=True))
            self.assertIn("epss_percentage", js.get_data(as_text=True))

    def test_every_asset_the_pages_reference_is_served(self):
        """The build writes static/app.js, static/style.css and
        static/fonts/, and the templates preload fonts by file name. A
        renamed font file or a build that was not committed leaves the page
        pointing at a 404 that no Python test would otherwise notice --
        the CSP allows nothing but 'self', so there is no CDN to fall back on."""
        anonymous = self.app.test_client()
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            pages = {"/": self.client.get("/").get_data(as_text=True),
                     "/login": anonymous.get("/login").get_data(as_text=True)}
        expected = {"/static/app.js", "/static/style.css", "/static/favicon.svg"}
        seen = set()
        for page, html in pages.items():
            refs = set(re.findall(r'\b(?:src|href)="(/static/[^"?#]+)"', html))
            self.assertTrue(any(r.startswith("/static/fonts/") for r in refs),
                            f"{page} preloads no self-hosted font")
            seen |= refs
            for ref in sorted(refs):
                with self.subTest(page=page, ref=ref), self.client.get(ref) as r:
                    self.assertEqual(r.status_code, 200)
                    self.assertGreater(len(r.get_data()), 0)
        self.assertEqual(expected - seen, set(), "a page stopped referencing a core asset")

    def test_rendering_the_page_does_not_count_the_cache(self):
        """The redesign dropped the "N cached" pill, and index() kept calling
        cache.count_advisories() for it: a `count(*)` over the advisories
        table on every page load, against a database that may be a hosted
        round trip away, for a value no template read."""
        with mock.patch("modules.ghsa_client.has_token", return_value=False), \
                mock.patch.object(cache, "count_advisories",
                                  side_effect=AssertionError("index() counted the cache")):
            r = self.client.get("/")
        self.assertEqual(r.status_code, 200)

    def test_osv_status_endpoint(self):
        r = self.client.get("/api/osv/status")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertIn("supported", data)
        self.assertIn("cached", data)

    def test_cwe_catalog_endpoint(self):
        r = self.client.get("/api/cwes")
        self.assertEqual(r.status_code, 200)
        data = r.get_json()
        self.assertEqual(data["columns"], ["id", "label", "aliases", "level"])
        self.assertGreater(len(data["rows"]), 900)
        by_id = {row[0]: row for row in data["rows"]}
        # Full name and code for every entry: that is the point of the picker.
        self.assertEqual(by_id["639"][1], "Authorization Bypass Through User-Controlled Key")
        self.assertIn("IDOR", by_id["639"][2].split("|"))
        self.assertEqual(by_id["639"][3], "Base")

    def test_cwe_catalog_is_cacheable(self):
        """The browser must reuse the catalog instead of refetching 60+ KB."""
        first = self.client.get("/api/cwes")
        etag = first.headers["ETag"]
        self.assertIn("max-age=", first.headers["Cache-Control"])
        again = self.client.get("/api/cwes", headers={"If-None-Match": etag})
        self.assertEqual(again.status_code, 304)
        self.assertEqual(again.get_data(), b"")

    def test_classify_accepts_single_cwe_pseudo_category(self):
        # get_advisories, plural: classify_batch reads advisories in one
        # batched query, so that is the call to stub.
        cfg = ai_classifier.AIConfig("anthropic", "https://x", ["tok"], "PRO")
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg), \
                mock.patch("modules.cache.get_advisories", return_value={}):
            r = self.client.post(
                "/api/ai/classify",
                json={"categories": ["cwe:1321", "bac"], "advisory_ids": ["GHSA-x"]},
            )
        self.assertEqual(r.status_code, 200)
        body = r.get_json()
        self.assertEqual(body["categories"], ["cwe:1321", "bac"])
        self.assertEqual(body["missing"], ["GHSA-x"])

    def test_classify_rejects_over_budget_fan_out(self):
        """categories × advisories is the real cost; cap the product, not each."""
        from modules.cwe_categories import picker_catalog

        real_cwes = [f"cwe:{row[0]}" for row in picker_catalog()["rows"][:30]]
        advisory_ids = [f"GHSA-x-{i}" for i in range(30)]
        cfg = ai_classifier.AIConfig("anthropic", "https://x", ["tok"], "PRO")
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg):
            r = self.client.post(
                "/api/ai/classify",
                json={"categories": real_cwes, "advisory_ids": advisory_ids},
            )
        self.assertEqual(r.status_code, 400)
        error = r.get_json()["error"]
        self.assertIn("900", error)
        self.assertIn(str(app_module.MAX_AI_CALLS_PER_REQUEST), error)

    def test_classify_allows_fan_out_within_budget(self):
        from modules.cwe_categories import picker_catalog

        real_cwes = [f"cwe:{row[0]}" for row in picker_catalog()["rows"][:10]]
        cfg = ai_classifier.AIConfig("anthropic", "https://x", ["tok"], "PRO")
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg), \
                mock.patch("modules.cache.get_advisories", return_value={}):
            r = self.client.post(
                "/api/ai/classify",
                json={"categories": real_cwes,
                      "advisory_ids": [f"GHSA-x-{i}" for i in range(20)]},
            )
        self.assertEqual(r.status_code, 200)

    def test_index_exposes_the_ai_call_budget_to_the_client(self):
        """The UI sizes its batches from this, so it must be in BOOT."""
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            html = self.client.get("/").get_data(as_text=True)
        self.assertIn(
            f"AI_CALL_BUDGET: {app_module.MAX_AI_CALLS_PER_REQUEST}", html
        )

    def test_classify_rejects_malformed_cwe_pseudo_category(self):
        r = self.client.post(
            "/api/ai/classify",
            json={"categories": ["cwe:0"], "advisory_ids": ["GHSA-x"]},
        )
        self.assertEqual(r.status_code, 400)
        self.assertIn("Unsupported categories", r.get_json()["error"])

    def test_csrf_blocks_foreign_origin(self):
        r = self.client.post(
            "/api/search",
            json={"categories": ["bac"]},
            headers={"Origin": "http://evil.example"},
        )
        self.assertEqual(r.status_code, 403)
        self.assertIn("Cross-origin", r.get_json()["error"])

    def test_csrf_allows_localhost_origin(self):
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            r = self.client.post(
                "/api/search",
                json={"categories": ["bac"], "ecosystem": "maven"},
                headers={"Origin": "http://127.0.0.1:5000"},
            )
        self.assertEqual(r.status_code, 200)

    def test_csrf_blocks_prefix_lookalike_origins(self):
        for origin in (
            "http://localhost.evil.com",
            "http://localhostevil.com",
            "http://127.0.0.1.attacker.com",
            "http://127.0.0.1.example",
            "http://127.0.0.1:5000.evil.com",
        ):
            with self.subTest(origin=origin):
                r = self.client.post(
                    "/api/search",
                    json={"categories": ["bac"]},
                    headers={"Origin": origin},
                )
                self.assertEqual(r.status_code, 403, origin)

    def test_csrf_blocks_cross_site_fetch_metadata(self):
        r = self.client.post(
            "/api/search",
            json={"categories": ["bac"]},
            headers={"Sec-Fetch-Site": "cross-site"},
        )
        self.assertEqual(r.status_code, 403)

    def test_csrf_blocks_evil_referer_without_origin(self):
        r = self.client.post(
            "/api/search",
            json={"categories": ["bac"]},
            headers={"Referer": "http://evil.example/page"},
        )
        self.assertEqual(r.status_code, 403)

    def test_search_ghsa_error_does_not_leak_cli_stderr(self):
        with mock.patch(
            "modules.ghsa_client.fetch_advisories",
            side_effect=ghsa.GhsaError("token ghp_LEAKED"),
        ):
            r = self.client.post("/api/search", json={"categories": ["bac"]})
        self.assertEqual(r.status_code, 502)
        body = r.get_data(as_text=True)
        self.assertNotIn("ghp_LEAKED", body)
        self.assertEqual(r.get_json()["error"], "GHSA fetch failed.")

    def test_ai_test_hides_provider_error_body(self):
        cfg = ai_classifier.AIConfig("glm", "https://x", ["tok"], "m")
        err = http_error(
            401,
            url="https://x/chat/completions",
            reason="Unauthorized",
            headers=None,
            body=b'{"error":"invalid api_key sk-secret-abc"}',
        )
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg), \
             mock.patch("urllib.request.urlopen", side_effect=err):
            r = self.client.post("/api/ai/test", json={})
        self.assertEqual(r.status_code, 200)
        body = r.get_data(as_text=True)
        self.assertFalse(r.get_json()["ok"])
        self.assertEqual(r.get_json()["error"], "AI provider returned HTTP 401")
        self.assertNotIn("sk-secret-abc", body)
        self.assertNotIn("invalid api_key", body)

    def test_ai_classify_hides_provider_error_body(self):
        cache.upsert_advisories([ghsa.normalize(SAMPLE)])
        cfg = ai_classifier.AIConfig("glm", "https://x", ["tok"], "m")
        err = http_error(
            403,
            url="https://x/chat/completions",
            reason="Forbidden",
            headers=None,
            body=b'{"error":"token ghp_LEAKED rejected"}',
        )
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg), \
             mock.patch("urllib.request.urlopen", side_effect=err):
            r = self.client.post(
                "/api/ai/classify",
                json={"category": "bac", "advisory_ids": [SAMPLE["ghsa_id"]]},
            )
        self.assertEqual(r.status_code, 200)
        body = r.get_data(as_text=True)
        data = r.get_json()
        self.assertEqual(
            data["by_category"]["bac"][SAMPLE["ghsa_id"]]["error"],
            "AI provider returned HTTP 403",
        )
        self.assertIn("AI provider returned HTTP 403", data["verdicts"][SAMPLE["ghsa_id"]]["error"])
        self.assertNotIn("ghp_LEAKED", body)

    def test_index_csp_nonce_matches_header(self):
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            r = self.client.get("/")
        html = r.get_data(as_text=True)
        csp = r.headers["Content-Security-Policy"]
        marker = 'script nonce="'
        nonce = html.split(marker, 1)[1].split('"', 1)[0]
        self.assertGreaterEqual(len(nonce), 20)
        self.assertIn(f"'nonce-{nonce}'", csp)

    def test_the_pages_carry_nothing_the_csp_would_refuse(self):
        """`script-src 'self' 'nonce-…'` and `style-src 'self'`: an inline
        script without this response's nonce, a `<style>` block or a
        `style="…"` attribute is dropped by the browser without a word, and
        a stylesheet, script or font from another origin is refused. Both
        pages have an inline script (the pre-paint theme), and the index a
        second one (BOOT); each must carry the nonce the header names."""
        anonymous = self.app.test_client()
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            responses = {"/": self.client.get("/"), "/login": anonymous.get("/login")}
        for page, r in responses.items():
            html = r.get_data(as_text=True)
            nonce = re.search(r"'nonce-([^']+)'", r.headers["Content-Security-Policy"])
            self.assertIsNotNone(nonce, page)
            assert nonce is not None
            inline = re.findall(r"<script\b(?![^>]*\bsrc=)([^>]*)>", html)
            self.assertGreaterEqual(len(inline), 2 if page == "/" else 1, page)
            for attrs in inline:
                with self.subTest(page=page, script=attrs):
                    self.assertIn(f'nonce="{nonce.group(1)}"', attrs)
            with self.subTest(page=page, check="styles"):
                self.assertNotRegex(html, r"<style\b", "an inline <style> block")
                self.assertNotRegex(html, r"\sstyle=", "an inline style attribute")
            with self.subTest(page=page, check="origins"):
                self.assertEqual(
                    re.findall(r'<(?:script|link)\b[^>]*\b(?:src|href)="((?:https?:)?//[^"]*)"',
                               html), [],
                    "a script, stylesheet or font from another origin")

    def test_a_guard_blocked_response_still_carries_a_real_csp_nonce(self):
        """before_request hooks run in registration order, so with the nonce
        hook registered after the guards every response short-circuited by
        CSRF, auth or the rate limiter carried `script-src 'self' 'nonce-'`:
        a malformed source expression."""
        r = self.client.post(
            "/api/search",
            json={"categories": ["bac"]},
            headers={"Origin": "https://evil.example"},
        )
        self.assertEqual(r.status_code, 403)
        self.assertNotIn("'nonce-'", r.headers["Content-Security-Policy"])


class TestApiVersioning(_AppCase):
    """Every API route answers on both /api/... and /api/v1/...."""

    def setUp(self):
        super().setUp()
        self._make()

    def test_every_api_route_has_a_v1_twin(self):
        """Fails when a new /api/ route ships without its versioned alias."""
        # /api/docs is an HTML reference page, not versioned API surface: it
        # renders whatever the current spec says, so there is nothing to pin.
        not_api_surface = {"/api/docs"}
        rules = [
            str(rule) for rule in self.app.url_map.iter_rules()
            if str(rule).startswith("/api/") and str(rule) not in not_api_surface
        ]
        legacy = {r for r in rules if not r.startswith("/api/v1/")}
        versioned = {
            "/api" + r[len("/api/v1"):] for r in rules if r.startswith("/api/v1/")
        }
        self.assertTrue(legacy, "no /api routes found, so the check would be vacuous")
        self.assertEqual(
            legacy - versioned, set(),
            "these /api routes have no /api/v1 alias",
        )

    def test_v1_and_legacy_return_the_same_payload(self):
        for legacy, versioned in (
            ("/api/meta", "/api/v1/meta"),
            ("/api/cwes", "/api/v1/cwes"),
            ("/api/osv/status", "/api/v1/osv/status"),
        ):
            with self.subTest(path=versioned):
                with mock.patch("modules.ghsa_client.has_token", return_value=True):
                    a = self.client.get(legacy)
                    b = self.client.get(versioned)
                self.assertEqual(a.status_code, 200)
                self.assertEqual(b.status_code, 200)
                self.assertEqual(a.get_json(), b.get_json())

    def test_v1_search_is_rate_limited_like_the_legacy_path(self):
        """The limiter matches on endpoint; a path match left /api/v1 unlimited."""
        client = self._make({"VULNSIGHT_RATE_LIMIT": "on",
                             "VULNSIGHT_SEARCH_RATE": "1",
                             "VULNSIGHT_RATE_WINDOW": "60"})
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            first = client.post("/api/v1/search",
                                json={"categories": ["bac"], "ecosystem": "maven"})
            second = client.post("/api/v1/search",
                                 json={"categories": ["bac"], "ecosystem": "maven"})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)

    def test_search_reports_row_counts_per_pipeline_stage(self):
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            r = self.client.post("/api/v1/search",
                                 json={"categories": ["bac"], "ecosystem": "maven"})
        stats = r.get_json()["stats"]
        self.assertEqual(stats["fetched_per_source"], {"ghsa": 1})
        self.assertEqual(
            [stats["fetched_total"], stats["after_merge"],
             stats["after_filter"], stats["returned"]],
            [1, 1, 1, 1],
        )
        self.assertFalse(stats["truncated"])

    def test_truncated_flag_distinguishes_paging_from_dedupe(self):
        """`count` alone could not tell a dropped row from a de-duplicated one."""
        raw = [dict(SAMPLE, ghsa_id=f"GHSA-{n}", cve_id=f"CVE-2026-{n}")
               for n in range(5)]
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=raw):
            r = self.client.post("/api/v1/search", json={
                "categories": ["bac"], "ecosystem": "maven", "max_results": 2,
            })
        stats = r.get_json()["stats"]
        self.assertEqual(stats["after_filter"], 5)
        self.assertEqual(stats["returned"], 2)
        self.assertTrue(stats["truncated"])


class TestTheRequestGuardsNobodyExercised(_AppCase):
    """Three guards the docs promise and no test reached. Each was
    confirmed by mutation: the suite stayed green with the guard removed.
    """

    def test_an_oversized_body_is_refused(self):
        """docs/automation.md promises MAX_REQUEST_BYTES. Setting
        MAX_CONTENT_LENGTH to None left every test green -- the cap could
        have been removed and shipped."""
        client = self._make({"MAX_REQUEST_BYTES": "2048"})
        huge = {"categories": ["bac"], "pad": "x" * 8192}
        self.assertEqual(client.post("/api/v1/search", json=huge).status_code, 413)

    def test_a_body_inside_the_cap_is_accepted(self):
        client = self._make({"MAX_REQUEST_BYTES": "65536"})
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[]):
            r = client.post("/api/v1/search", json={"categories": ["bac"]})
        self.assertNotEqual(r.status_code, 413)

    def test_the_versioned_ai_endpoint_is_rate_limited_too(self):
        """Only the legacy path was tested, so mutating just the AI branch
        of _rate_limit to path-matching left the suite green."""
        client = self._make({"VULNSIGHT_RATE_LIMIT": "on",
                             "VULNSIGHT_AI_RATE": "1",
                             "VULNSIGHT_RATE_WINDOW": "60"})
        body = {"categories": ["bac"], "advisory_ids": ["GHSA-x"]}
        with mock.patch("modules.cache.get_advisories", return_value={}):
            first = client.post("/api/v1/ai/classify", json=body)
            second = client.post("/api/v1/ai/classify", json=body)
        self.assertNotEqual(first.status_code, 429)
        self.assertEqual(second.status_code, 429)

    def test_a_non_object_json_body_is_a_400(self):
        client = self._make()
        r = client.post("/api/v1/search", data="[1, 2, 3]",
                        content_type="application/json")
        self.assertEqual(r.status_code, 400)
        self.assertIn("error", r.get_json())


class TestMalformedJsonIsAClientError(_AppCase):
    """Both of these were 500s: an error the caller made, reported as ours."""

    def test_a_non_finite_max_results_is_a_400(self):
        """Python's json accepts the non-standard Infinity, and int(inf)
        raises OverflowError."""
        self._make()
        for path in ("/api/v1/search", "/api/v1/jobs"):
            for constant in ("Infinity", "-Infinity", "NaN"):
                with self.subTest(path=path, constant=constant):
                    r = self.client.post(
                        path, content_type="application/json",
                        data=f'{{"categories": ["bac"], "max_results": {constant}}}')
                    self.assertEqual(r.status_code, 400)
                    self.assertIn("max_results", r.get_json()["error"])

    def test_a_deeply_nested_body_is_a_400(self):
        """A few hundred KB of "[" -- inside MAX_REQUEST_BYTES -- exhausts the
        decoder's recursion limit, and get_json(silent=True) swallows only
        ValueError."""
        self._make()
        depth = 100_000
        for path in ("/api/v1/search", "/api/v1/jobs", "/api/v1/ai/classify"):
            with self.subTest(path=path):
                r = self.client.post(path, content_type="application/json",
                                     data="[" * depth + "]" * depth)
                self.assertEqual(r.status_code, 400)
                self.assertEqual(r.get_json(),
                                 {"error": "Request body is nested too deeply."})


class TestNothingSignedInIsCached(_AppCase):
    """Back after signing out redrew the signed-in page -- results, verdicts,
    the account's email -- from the browser's cache."""

    def test_responses_are_no_store_unless_the_endpoint_chose_otherwise(self):
        client = self._make()
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            for path in ("/", "/api/docs", "/api/v1/osv/status", "/api/v1/meta"):
                with self.subTest(path=path):
                    r = client.get(path)
                    self.assertEqual(r.status_code, 200)
                    self.assertEqual(r.headers.get("Cache-Control"), "no-store")
        anonymous = self.app.test_client()
        self.assertEqual(anonymous.get("/login").headers.get("Cache-Control"), "no-store")
        # Endpoints with their own caching keep it, and it is private.
        for path, policy in (("/api/v1/cwes", "private, max-age=86400"),
                             ("/api/v1/openapi.json", "private, max-age=3600")):
            with self.subTest(path=path):
                self.assertEqual(client.get(path).headers.get("Cache-Control"), policy)
        # Static files are revalidated, not refetched: no-store there would
        # only cost the sign-in page its stylesheet cache.
        with client.get("/static/style.css") as r:
            self.assertEqual(r.headers.get("Cache-Control"), "no-cache")


class TestJobEndpoints(_AppCase):
    """The async path: submit, poll, and the guards around both."""

    def _make(self, env=None, *, signed_in=True):
        # For the whole test, not just the POST. A job is run by a worker
        # thread *after* the request returns, so a `with mock.patch(...)`
        # around the submit call has already exited by the time the search
        # happens -- and the worker then called the real `gh api`, reaching
        # GitHub with the operator's credentials. This file's header and
        # docs/testing.md both promise the suite needs no network and no
        # credentials; two tests here were quietly breaking that.
        for target, value in (("modules.ghsa_client.fetch_advisories", [SAMPLE]),
                              ("modules.ghsa_client.has_token", True)):
            patcher = mock.patch(target, return_value=value)
            patcher.start()
            self.addCleanup(patcher.stop)
        return super()._make(env, signed_in=signed_in)

    def tearDown(self):
        # Before the database goes: a worker still running a search would
        # otherwise write its result into a database that is being released.
        jobs.shutdown(wait=True)
        jobs.resume()
        super().tearDown()

    def _poll(self, job_id, timeout=10.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            r = self.client.get(f"/api/v1/jobs/{job_id}")
            body = r.get_json()
            if body["status"] in ("done", "failed"):
                return body
            time.sleep(0.01)
        raise AssertionError("job never finished")

    def test_submit_returns_202_with_a_pollable_location(self):
        self._make()
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            r = self.client.post("/api/v1/jobs",
                                 json={"categories": ["bac"], "ecosystem": "maven"})
            self.assertEqual(r.status_code, 202)
            body = r.get_json()
            self.assertEqual(body["status"], "queued")
            self.assertEqual(body["kind"], "search")
            self.assertEqual(r.headers["Location"], f"/api/v1/jobs/{body['job_id']}")
            done = self._poll(body["job_id"])
        self.assertEqual(done["status"], "done")
        self.assertEqual(done["result"]["count"], 1)

    def test_job_result_matches_the_synchronous_response(self):
        """Moving a slow query to /jobs must not mean parsing a second shape."""
        self._make()
        query = {"categories": ["bac"], "ecosystem": "maven"}
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            sync = self.client.post("/api/v1/search", json=query).get_json()
            job_id = self.client.post("/api/v1/jobs", json=query).get_json()["job_id"]
            async_result = self._poll(job_id)["result"]
        self.assertEqual(sync.keys(), async_result.keys())
        self.assertEqual(sync["query"], async_result["query"])
        self.assertEqual(sync["stats"], async_result["stats"])
        self.assertEqual(sync["results"], async_result["results"])

    def test_a_bad_query_is_rejected_now_not_a_minute_later(self):
        self._make()
        r = self.client.post("/api/v1/jobs", json={"categories": []})
        self.assertEqual(r.status_code, 400)
        self.assertNotIn("job_id", r.get_json())

    def test_a_failing_search_becomes_a_failed_job_with_its_status(self):
        self._make()
        with mock.patch("modules.ghsa_client.fetch_advisories",
                        side_effect=ghsa.GhsaError("nope")):
            job_id = self.client.post(
                "/api/v1/jobs",
                json={"categories": ["bac"], "sources": ["ghsa"]},
            ).get_json()["job_id"]
            done = self._poll(job_id)
        self.assertEqual(done["status"], "failed")
        self.assertEqual(done["error"], "GHSA fetch failed.")
        self.assertNotIn("nope", done["error"])
        self.assertNotIn("result", done)

    def test_a_full_queue_is_a_503_the_caller_can_read(self):
        """jobs.submit refuses a full queue with JobFailure(503), and nothing
        caught it, so the caller got "500 Internal error" instead of "back off"."""
        self._make()
        refusal = jobs.JobFailure(
            "50 searches are already queued or running. Wait for them to "
            "finish before submitting another.", status=503)
        with mock.patch("modules.jobs.submit", side_effect=refusal):
            r = self.client.post("/api/v1/jobs",
                                 json={"categories": ["bac"], "ecosystem": "maven"})
        self.assertEqual(r.status_code, 503)
        self.assertEqual(r.get_json(), {"error": refusal.public_message})
        self.assertNotIn("Location", r.headers)

    def test_unknown_and_malformed_job_ids_are_404(self):
        self._make()
        for job_id in ("0" * 24, "not-a-job", "a" * 23, "A" * 24, "1;DROP TABLE jobs"):
            with self.subTest(job_id=job_id):
                r = self.client.get(f"/api/v1/jobs/{job_id}")
                self.assertEqual(r.status_code, 404)
                self.assertEqual(r.get_json(), {"error": "No such job."})

    def test_traversal_in_a_job_id_never_reaches_the_handler(self):
        """Werkzeug normalises the path, so it matches no route at all."""
        self._make()
        r = self.client.get("/api/v1/jobs/%2e%2e%2f%2e%2e%2fetc%2fpasswd")
        self.assertEqual(r.status_code, 404)
        self.assertEqual(r.get_json(), {"error": "No such endpoint."})

    def test_api_errors_are_json_even_when_no_route_matches(self):
        """A script doing r.json() on a wrong path used to get a parse error."""
        self._make()
        missing = self.client.get("/api/v1/nope")
        self.assertEqual(missing.status_code, 404)
        self.assertEqual(missing.get_json(), {"error": "No such endpoint."})

        wrong_method = self.client.get("/api/v1/search")
        self.assertEqual(wrong_method.status_code, 405)
        self.assertIn("error", wrong_method.get_json())

        # The UI still gets HTML, because a browser is not a script.
        html = self.client.get("/definitely-not-a-page")
        self.assertEqual(html.status_code, 404)
        self.assertIsNone(html.get_json(silent=True))

    def test_submitting_a_job_spends_the_search_rate_limit(self):
        """Otherwise /jobs is a free way around the limit it exists to work with."""
        self._make({"VULNSIGHT_RATE_LIMIT": "on", "VULNSIGHT_SEARCH_RATE": "1",
                    "VULNSIGHT_RATE_WINDOW": "60"})
        query = {"categories": ["bac"], "ecosystem": "maven"}
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            first = self.client.post("/api/v1/jobs", json=query)
            second = self.client.post("/api/v1/jobs", json=query)
            third = self.client.post("/api/v1/search", json=query)
        self.assertEqual(first.status_code, 202)
        self.assertEqual(second.status_code, 429)
        self.assertEqual(third.status_code, 429)  # shared bucket, not two budgets

    def test_legacy_job_paths_work_too(self):
        self._make()
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            r = self.client.post("/api/jobs",
                                 json={"categories": ["bac"], "ecosystem": "maven"})
            self.assertEqual(r.status_code, 202)
            job_id = r.get_json()["job_id"]
            self._poll(job_id)
        self.assertEqual(self.client.get(f"/api/jobs/{job_id}").status_code, 200)


class TestStartupNeedsADatabase(unittest.TestCase):
    def test_a_missing_database_url_is_a_clear_exit_not_a_traceback(self):
        """Every piece of state lives in PostgreSQL, so there is no degraded
        mode to fall back to; the operator needs the reason, not a stack."""
        db.use_database(None)
        with mock.patch.dict(os.environ, {"DATABASE_URL": ""}), \
                self.assertRaises(SystemExit) as caught:
            app_module.create_app()
        self.assertIn("DATABASE_URL", str(caught.exception))


class TestSignInIsMandatory(_AppCase):
    """Only the sign-in page, sign-out, static assets and /api/meta (which
    container healthchecks poll) answer without a session or a bearer token."""

    PUBLIC = frozenset({"static", "login", "logout", "api_meta"})
    # Under /api/ but opened in a browser, so refused like any page.
    PAGES_UNDER_API = frozenset({"/api/docs"})

    def _assert_refused(self, response, path):
        if path.startswith("/api/") and path not in self.PAGES_UNDER_API:
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.get_json(), {"error": "Authentication required."})
        else:
            self.assertEqual(response.status_code, 302)
            self.assertTrue(response.headers["Location"].startswith("/login?next="),
                            response.headers["Location"])

    def test_every_route_but_the_public_ones_refuses_an_anonymous_caller(self):
        """Walked from url_map, so a route added later is checked without
        anyone remembering to list it here. The old rule made reference data
        public and guarded writes; now nothing is public by omission."""
        client = self._make(signed_in=False)
        checked = 0
        for rule in self.app.url_map.iter_rules():
            if rule.endpoint in self.PUBLIC:
                continue
            path = re.sub(r"<[^>]+>", "0" * 24, str(rule))
            for method in sorted((rule.methods or set()) & {"GET", "POST"}):
                with self.subTest(method=method, path=path):
                    self._assert_refused(client.open(path, method=method), path)
                    checked += 1
        self.assertGreaterEqual(checked, 15, "the url_map walk found almost nothing")

    def test_an_unknown_path_is_refused_before_it_is_a_404(self):
        """A 404 to an anonymous caller would map which paths exist."""
        client = self._make(signed_in=False)
        for path in ("/api/v1/nope", "/api/nope", "/nope", "/admin"):
            with self.subTest(path=path):
                self._assert_refused(client.get(path), path)

    def test_the_public_reads_answer_without_credentials(self):
        client = self._make(signed_in=False)
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            for path in ("/login", "/static/style.css", "/static/app.js",
                         "/api/meta", "/api/v1/meta"):
                with self.subTest(path=path), client.get(path) as response:
                    self.assertEqual(response.status_code, 200)

    def test_a_page_sends_the_visitor_to_sign_in_and_back(self):
        client = self._make(signed_in=False)
        r = client.get("/?ecosystem=npm&severity=high")
        self.assertEqual(r.status_code, 302)
        location = urlsplit(r.headers["Location"])
        self.assertEqual(location.path, "/login")
        self.assertEqual(parse_qs(location.query)["next"], ["/?ecosystem=npm&severity=high"])

    def test_the_api_reference_page_sends_an_anonymous_visitor_to_sign_in(self):
        """/api/docs is an HTML page a person opens; a 401 JSON body is not
        something a browser can do anything with."""
        client = self._make(signed_in=False)
        r = client.get("/api/docs")
        self.assertEqual(r.status_code, 302)
        location = urlsplit(r.headers["Location"])
        self.assertEqual(location.path, "/login")
        self.assertEqual(parse_qs(location.query)["next"], ["/api/docs"])

    def test_recent_searches_are_kept_per_account(self):
        """History lives in localStorage under one global key, so a second
        account signing in on the same browser saw the first one's searches.
        BOOT now names a per-account namespace that does not name the account."""
        client = self._make()
        other = accounts.create_user("second@example.test", PASSWORD)

        def scope(page_client):
            with mock.patch("modules.ghsa_client.has_token", return_value=False):
                html = page_client.get("/").get_data(as_text=True)
            match = re.search(r'HISTORY_SCOPE: "([^"]*)"', html)
            self.assertIsNotNone(match, "BOOT carries no HISTORY_SCOPE")
            assert match is not None
            return match.group(1)

        mine = scope(client)
        second_client = self.app.test_client()
        second_client.set_cookie(app_module.SESSION_COOKIE, accounts.create_session(other))
        theirs = scope(second_client)
        # A digest, so neither the email nor the id is readable in it.
        self.assertRegex(mine, r"^[0-9a-f]{16}$")
        self.assertNotEqual(mine, theirs)
        self.assertEqual(mine, scope(client), "the namespace must be stable")

    def test_a_route_added_later_is_guarded_until_it_is_listed(self):
        """The allowlist used to be unreachable: a method check above it
        returned first, so a GET route added later was public by default."""
        client = self._make({"VULNSIGHT_API_TOKEN": "s3cret"}, signed_in=False)

        @self.app.route("/api/v1/secrets")
        def api_secrets():
            return {"ok": True}

        self.assertEqual(client.get("/api/v1/secrets").status_code, 401,
                         "a new GET route is public by default again")
        self.assertEqual(
            client.get("/api/v1/secrets",
                       headers={"X-VulnSight-Token": "s3cret"}).status_code, 200)
        self._sign_in(client)
        self.assertEqual(client.get("/api/v1/secrets").status_code, 200)

    def test_a_route_outside_api_is_guarded_too(self):
        """Auth once matched on `request.path.startswith("/api/")`, so the
        next POST /export or /admin/reindex would have been open."""
        client = self._make({"VULNSIGHT_API_TOKEN": "s3cret"}, signed_in=False)

        @self.app.route("/admin/reindex", methods=["POST"])
        def _admin_reindex():
            return {"ok": True}

        self._assert_refused(client.post("/admin/reindex"), "/admin/reindex")
        self.assertEqual(
            client.post("/admin/reindex",
                        headers={"X-VulnSight-Token": "s3cret"}).status_code,
            200)

    def test_the_page_offers_sign_out_to_the_user_it_belongs_to(self):
        client = self._make()
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            html = client.get("/").get_data(as_text=True)
        form = re.search(r'(<form\b[^>]*\baction="/logout"[^>]*>)(.*?)</form>', html, re.S)
        self.assertIsNotNone(form, "no sign-out form on the page")
        assert form is not None
        opening, body = form.groups()
        # A POST, so signing out is a state change the CSRF guard sees, not
        # a link any page can trigger.
        self.assertIn('method="post"', opening)
        self.assertRegex(body, r'<button\b[^>]*\btype="submit"[^>]*>Sign out</button>')
        # The account it belongs to is on screen, beside the button.
        self.assertIn(f">{EMAIL}</span>", body)
        self.assertIn(f'title="Signed in as {EMAIL}"', body)
        self.assertNotIn(self.session_token, html)

    def test_a_bearer_caller_gets_the_page_without_a_sign_out_form(self):
        """A token has no user behind it, so there is no one to sign out."""
        client = self._make({"VULNSIGHT_API_TOKEN": "s3cret"}, signed_in=False)
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            r = client.get("/", headers={"X-VulnSight-Token": "s3cret"})
        self.assertEqual(r.status_code, 200)
        self.assertNotIn('action="/logout"', r.get_data(as_text=True))


class TestLogin(_AppCase):
    def setUp(self):
        super().setUp()
        self._make(signed_in=False)
        self.user = accounts.create_user(EMAIL, PASSWORD)

    def _login(self, email=EMAIL, password=PASSWORD, **fields):
        return self.client.post("/login", data={"email": email, "password": password,
                                                **fields})

    @staticmethod
    def _error(response) -> str:
        """The error the form shows. Found by its role, not a class name: the
        alert role is what makes a screen reader announce it, and a restyle
        renamed the class out from under this helper once already."""
        match = re.search(r'<p\b[^>]*\brole="alert"[^>]*>(.*?)</p>',
                          response.get_data(as_text=True), re.S)
        return match.group(1).strip() if match else ""

    def test_the_form_carries_next_through_to_the_post(self):
        r = self.client.get("/login?next=/api/docs")
        self.assertEqual(r.status_code, 200)
        html = r.get_data(as_text=True)
        self.assertIn('name="password"', html)
        self.assertIn('<input type="hidden" name="next" value="/api/docs">', html)
        # A clean visit shows no error.
        self.assertEqual(self._error(r), "")

    def test_the_sign_in_page_is_kept_out_of_search_engines(self):
        html = self.client.get("/login").get_data(as_text=True)
        self.assertIn('<meta name="robots" content="noindex">', html)

    def test_what_the_form_echoes_back_is_escaped(self):
        """The email a failed attempt typed and the `next` path are both
        written back into the form. Either one unescaped is reflected XSS on
        the one page every visitor is sent to."""
        payload = '"><script>alert(1)</script>'
        r = self._login(email=payload, password="wrong", next=f"/?q={payload}")
        self.assertEqual(r.status_code, 401)
        html = r.get_data(as_text=True)
        self.assertNotIn("<script>alert(1)", html)
        self.assertIn('value="&#34;&gt;&lt;script&gt;alert(1)&lt;/script&gt;"', html)
        self.assertIn('name="next" value="/?q=&#34;&gt;&lt;script&gt;', html)

    def test_the_form_pages_let_their_own_posts_keep_origin(self):
        """Under `Referrer-Policy: no-referrer` a browser sends `Origin: null`
        on an HTML form POST (Fetch, "append a request Origin header"), so
        the CSRF gate refused the sign-in and sign-out forms: nobody could
        sign in from a browser, while this test client, which sends no
        Origin at all, passed. These policies keep the real Origin on a
        same-origin POST and still send no path to any other site."""
        keeps_origin = {"same-origin", "strict-origin", "strict-origin-when-cross-origin"}
        sign_in_page = self.client.get("/login")
        self._sign_in(self.client)
        with mock.patch("modules.ghsa_client.has_token", return_value=False):
            index_page = self.client.get("/")   # carries the sign-out form
        self.assertEqual([sign_in_page.status_code, index_page.status_code], [200, 200])
        self.assertIn(sign_in_page.headers["Referrer-Policy"], keeps_origin)
        self.assertIn(index_page.headers["Referrer-Policy"], keeps_origin)

    def test_a_form_post_with_a_null_origin_is_still_refused(self):
        """The fix above is the policy, not a looser gate. `Origin: null` is
        also what a sandboxed iframe or a data: URL sends, so letting it
        through would let any page post the sign-in form -- login CSRF,
        signing the victim into an account the attacker reads."""
        for path in ("/login", "/logout"):
            with self.subTest(path=path):
                r = self.client.post(path, data={"email": EMAIL, "password": PASSWORD},
                                     headers={"Origin": "null"})
                self.assertEqual(r.status_code, 403)
                # A browser submitted a form, so it gets a sentence, not a
                # JSON object rendered raw.
                self.assertEqual(r.mimetype, "text/plain")
                self.assertEqual(r.get_data(as_text=True).strip(),
                                 "Cross-origin request blocked.")
        self.assertEqual(_session_rows(), 0)

    def test_correct_credentials_start_a_session_and_go_where_asked(self):
        # Email is matched case- and whitespace-insensitively, as typed.
        r = self._login(email="  Analyst@Example.TEST ", next="/?ecosystem=npm")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/?ecosystem=npm")
        attrs = _cookie_attrs(r)
        self.assertIn("httponly", attrs)
        self.assertEqual(attrs.get("samesite"), "Lax")
        self.assertEqual(attrs.get("path"), "/")
        self.assertEqual(attrs.get("max-age"), str(accounts.DEFAULT_SESSION_TTL))
        self.assertNotIn("secure", attrs)  # plain http; see TestSessionCookie
        # The cookie it set is a working session.
        self.assertEqual(self.client.get("/api/v1/osv/status").status_code, 200)

    def test_every_failure_gets_the_same_answer(self):
        """Telling "no such account" from "wrong password" tells an attacker
        which emails have accounts."""
        accounts.create_user("disabled@example.test", PASSWORD)
        accounts.set_active("disabled@example.test", False)
        for label, email, password in (
            ("wrong password", EMAIL, "not the password"),
            ("unknown email", "nobody@example.test", PASSWORD),
            ("not an email", "not-an-email", PASSWORD),
            ("disabled account", "disabled@example.test", PASSWORD),
        ):
            with self.subTest(label):
                r = self._login(email=email, password=password)
                self.assertEqual(r.status_code, 401)
                self.assertEqual(self._error(r), "Incorrect email or password.")
                self.assertNotIn("Set-Cookie", r.headers)
        self.assertEqual(_session_rows(), 0)

    def test_next_cannot_send_the_user_to_another_site(self):
        """`next` arrives in the query string, so anything but a same-origin
        path is an open redirect off a trusted sign-in page."""
        for target in (None, "", "evil.example", "//evil.example",
                       " //evil.example", "https://evil.example/",
                       "javascript:alert(1)", "/\\evil.example",
                       "\\\\evil.example", "/\t/evil.example", "/\r\nX: y"):
            with self.subTest(target=target):
                self.assertEqual(app_module._safe_next(target), "/")
        # /logout answers POST only, so landing there after sign-in is a
        # 405 -- however the path is spelled, since the browser and the
        # router both resolve these to /logout.
        for target in ("/logout", "/logout?x=1", "/logout/", "/%6cogout",
                       "/./logout", "/static/../logout", "/%2Flogout"):
            with self.subTest(target=target):
                self.assertEqual(app_module._safe_next(target), "/")
        for target in ("/", "/?ecosystem=npm", "/api/docs#search", "/logouts"):
            with self.subTest(target=target):
                self.assertEqual(app_module._safe_next(target), target)
        # And it is what both sign-in paths actually redirect through.
        self.assertEqual(self._login(next="//evil.example").headers["Location"], "/")
        signed_in = self.client.get("/login?next=https://evil.example/")
        self.assertEqual(signed_in.status_code, 302)
        self.assertEqual(signed_in.headers["Location"], "/")

    def test_a_signed_in_visitor_skips_the_form(self):
        self._sign_in(self.client)
        r = self.client.get("/login?next=/api/docs")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/api/docs")

    def test_sign_in_attempts_are_rate_limited(self):
        self._make({"VULNSIGHT_RATE_LIMIT": "on", "VULNSIGHT_LOGIN_RATE": "2"},
                   signed_in=False)
        self.assertEqual([self._login(password="guess-0001").status_code,
                          self._login(password="guess-0002").status_code],
                         [401, 401])
        # Spent, so even the right password waits: a limiter that let a
        # correct guess through would tell the attacker when they hit it.
        blocked = self._login()
        self.assertEqual(blocked.status_code, 429)
        self.assertIn("Too many failed sign-in attempts", self._error(blocked))
        self.assertNotIn("Set-Cookie", blocked.headers)
        self.assertEqual(blocked.headers.get("Retry-After"), "300")

    def test_successful_sign_ins_do_not_spend_the_limit(self):
        """Every attempt was counted, so a team behind one proxy address was
        locked out after ten sign-ins in five minutes. Only failures count."""
        self._make({"VULNSIGHT_RATE_LIMIT": "on", "VULNSIGHT_LOGIN_RATE": "2"},
                   signed_in=False)
        for attempt in range(4):
            with self.subTest(attempt=attempt):
                self.assertEqual(self._login().status_code, 302)
        # The failures still count from zero: two are allowed, then 429.
        self.assertEqual([self._login(password="guess-0001").status_code,
                          self._login(password="guess-0002").status_code,
                          self._login(password="guess-0003").status_code],
                         [401, 401, 429])

    def test_a_spent_budget_answers_before_any_password_is_checked(self):
        """No scrypt for a refused attempt: it is 128 MiB of work, and its
        verdict would tell a guesser when they had hit the password."""
        self._make({"VULNSIGHT_RATE_LIMIT": "on", "VULNSIGHT_LOGIN_RATE": "1"},
                   signed_in=False)
        self.assertEqual(self._login(password="guess-0001").status_code, 401)
        with mock.patch("modules.accounts.authenticate") as authenticate:
            self.assertEqual(self._login().status_code, 429)
        authenticate.assert_not_called()

    def test_signing_in_never_lands_on_sign_out(self):
        """An expired session's sign-out used to be sent to
        /login?next=/logout, and signing in then followed it to a 405."""
        page = self.client.get("/login?next=/logout")
        self.assertIn('<input type="hidden" name="next" value="/">',
                      page.get_data(as_text=True))
        r = self._login(next="/logout")
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/")

    def test_an_expired_session_can_still_sign_out(self):
        """Sign-out was guarded, so with an expired session the POST was
        redirected to the sign-in form and the stale cookie stayed."""
        token = self._sign_in(self.client)
        with db.connection() as conn:
            conn.execute("UPDATE user_sessions SET expires_at = now() - interval '1 second'")
        accounts._forget_all()
        r = self.client.post("/logout", headers={"Origin": "http://localhost"})
        self.assertEqual(r.status_code, 302)
        self.assertEqual(r.headers["Location"], "/login")
        self.assertIsNone(self.client.get_cookie(app_module.SESSION_COOKIE))
        self.assertIsNone(accounts.session_user(token))

    def test_signing_out_with_no_session_only_clears_the_cookie(self):
        for cookie in (None, "not-a-session"):
            with self.subTest(cookie=cookie):
                client = self.app.test_client()
                if cookie:
                    client.set_cookie(app_module.SESSION_COOKIE, cookie)
                r = client.post("/logout", headers={"Origin": "http://localhost"})
                self.assertEqual(r.status_code, 302)
                self.assertEqual(r.headers["Location"], "/login")
                self.assertIsNone(client.get_cookie(app_module.SESSION_COOKIE))

    def test_signing_out_ends_the_session_on_the_server(self):
        """Clearing the cookie is not enough: a copied cookie value must
        stop working too, in this process and every other."""
        self.assertEqual(self._login().status_code, 302)
        cookie = self.client.get_cookie(app_module.SESSION_COOKIE)
        assert cookie is not None
        self.assertEqual(_session_rows(), 1)

        out = self.client.post("/logout", headers={"Origin": "http://localhost"})
        self.assertEqual(out.status_code, 302)
        self.assertEqual(out.headers["Location"], "/login")
        self.assertIsNone(self.client.get_cookie(app_module.SESSION_COOKIE))
        self.assertEqual(_session_rows(), 0)

        self.client.set_cookie(app_module.SESSION_COOKIE, cookie.value)
        self.assertEqual(self.client.get("/api/v1/osv/status").status_code, 401)


class TestSessionCookie(_AppCase):
    def test_secure_exactly_when_the_browser_reached_us_over_tls(self):
        """Without Secure, a session cookie set over HTTPS is replayed in
        clear on any http:// request to the same host. With it on plain
        http, the browser drops it and nobody can sign in."""
        client = self._make(signed_in=False)
        accounts.create_user(EMAIL, PASSWORD)
        forwarded = {"headers": {"X-Forwarded-Proto": "https"}}
        for label, env, request, secure in (
            ("plain http", {}, {}, False),
            ("https", {}, {"base_url": "https://localhost"}, True),
            ("forced by the operator", {"VULNSIGHT_SECURE_COOKIES": "1"}, {}, True),
            # The header is client-controlled unless a proxy we trust set it.
            ("X-Forwarded-Proto from anyone", {}, forwarded, False),
            ("X-Forwarded-Proto behind a trusted proxy",
             {"VULNSIGHT_TRUST_PROXY": "1"}, forwarded, True),
        ):
            with self.subTest(label), mock.patch.dict(os.environ, env):
                r = client.post("/login", data={"email": EMAIL, "password": PASSWORD},
                                **request)
                self.assertEqual(r.status_code, 302)
                self.assertEqual("secure" in _cookie_attrs(r), secure)


class TestBearerTokens(_AppCase):
    def test_the_environment_token_works_in_either_header(self):
        client = self._make({"VULNSIGHT_API_TOKEN": "s3cret"}, signed_in=False)
        for headers in ({"X-VulnSight-Token": "s3cret"},
                        {"Authorization": "Bearer s3cret"}):
            with self.subTest(headers=headers):
                self.assertEqual(
                    client.get("/api/v1/osv/status", headers=headers).status_code, 200)
                with mock.patch("modules.ghsa_client.fetch_advisories",
                                return_value=[SAMPLE]):
                    r = client.post("/api/v1/search", headers=headers,
                                    json={"categories": ["bac"], "ecosystem": "maven"})
                self.assertEqual(r.status_code, 200)
        for headers in ({"X-VulnSight-Token": "wrong"},
                        {"X-VulnSight-Token": "s3cret-and-more"},
                        {"Authorization": "Basic s3cret"},
                        {"Authorization": "Bearer"}):
            with self.subTest(headers=headers):
                self.assertEqual(
                    client.get("/api/v1/osv/status", headers=headers).status_code, 401)

    def test_a_database_token_works_until_it_is_revoked(self):
        client = self._make(signed_in=False)
        token = accounts.create_api_token("nightly sweep")
        headers = {"Authorization": f"Bearer {token}"}
        self.assertEqual(client.get("/api/v1/osv/status", headers=headers).status_code, 200)
        self.assertEqual(
            client.get("/api/v1/osv/status",
                       headers={"Authorization": f"Bearer {token[:-1]}"}).status_code,
            401)

        token_id = accounts.list_api_tokens()[0]["id"]
        self.assertTrue(accounts.revoke_api_token(token_id))
        self.assertEqual(client.get("/api/v1/osv/status", headers=headers).status_code, 401)


class TestDatabaseOutageDuringAuth(_AppCase):
    def test_an_outage_is_a_503_not_a_401(self):
        """A 401 would bounce a signed-in user to the sign-in form for a
        fault that is ours, and tell a script its token is wrong."""
        client = self._make()
        outage = psycopg.OperationalError("server closed the connection unexpectedly")
        with mock.patch("modules.accounts.session_user", side_effect=outage):
            with self.assertLogs("app", "ERROR"):
                r = client.get("/api/v1/osv/status")
            self.assertEqual(r.status_code, 503)
            self.assertEqual(r.get_json(),
                             {"error": "Database unavailable. Try again shortly."})

        # The token lookup is the same database, and fails the same way.
        anonymous = self.app.test_client()
        with mock.patch("modules.accounts.api_token_valid", side_effect=outage), \
                self.assertLogs("app", "ERROR"):
            r = anonymous.get("/api/v1/osv/status",
                              headers={"Authorization": "Bearer some-token"})
        self.assertEqual(r.status_code, 503)

    def test_sign_in_and_sign_out_answer_an_outage_with_503(self):
        """Both run outside the auth hook, so its try/except did not cover
        them: an outage there rendered a 500 page, which reads as a bug."""
        client = self._make(signed_in=False)
        outage = psycopg.OperationalError("server closed the connection unexpectedly")
        origin = {"Origin": "http://localhost"}
        with mock.patch("modules.accounts.authenticate", side_effect=outage), \
                self.assertLogs("app", "ERROR"):
            r = client.post("/login", data={"email": "a@example.com", "password": "x" * 10},
                            headers=origin)
        self.assertEqual(r.status_code, 503)
        self.assertIn(b"Database unavailable", r.data)
        signed_in = self._make()
        with mock.patch("modules.accounts.end_session", side_effect=outage), \
                self.assertLogs("app", "ERROR"):
            r = signed_in.post("/logout", headers=origin)
        self.assertEqual(r.status_code, 503)

    def test_a_page_answers_an_outage_with_text_not_raw_json(self):
        """The auth hook built every refusal with jsonify, so a browser
        opening / during an outage was shown a raw JSON object."""
        client = self._make()
        for outage in (psycopg.OperationalError("server closed the connection"),
                       psycopg_pool.PoolTimeout("couldn't get a connection after 15 s")):
            with self.subTest(outage=type(outage).__name__), \
                    mock.patch("modules.accounts.session_user", side_effect=outage), \
                    self.assertLogs("app", "ERROR"):
                r = client.get("/")
            self.assertEqual(r.status_code, 503)
            self.assertEqual(r.mimetype, "text/plain")
            self.assertEqual(r.get_data(as_text=True).strip(),
                             "Database unavailable. Try again shortly.")
            # Still dressed like every other response.
            self.assertIn("default-src 'self'", r.headers["Content-Security-Policy"])


class TestDatabaseErrorsAreNotAllOutages(_AppCase):
    """Every psycopg error used to be "503 Database unavailable", logged at
    ERROR: a NUL byte from an anonymous client faked an outage, and a broken
    query looked transient. Only db.Unavailable is a 503 now."""

    def test_a_nul_byte_in_advisory_ids_is_a_400_not_an_outage(self):
        """Through the real database: the NUL is refused by psycopg as a
        DataError, which is the caller's input, not our outage."""
        client = self._make()
        cfg = ai_classifier.AIConfig("anthropic", "https://x", ["tok"], "PRO")
        with mock.patch("modules.ai_classifier.load_config", return_value=cfg), \
                self.assertNoLogs("app", "ERROR"):
            r = client.post("/api/v1/ai/classify",
                            json={"categories": ["bac"], "advisory_ids": ["GHSA-\x00x"]})
        self.assertEqual(r.status_code, 400)
        self.assertEqual(r.get_json(), {"error": "Invalid input."})

    def test_a_value_refused_during_the_auth_check_is_a_400(self):
        client = self._make()
        refused = psycopg.DataError("PostgreSQL text fields cannot contain NUL (0x00) bytes")
        with mock.patch("modules.accounts.session_user", side_effect=refused), \
                self.assertNoLogs("app", "ERROR"):
            api = client.get("/api/v1/osv/status")
            page = client.get("/")
        self.assertEqual(api.status_code, 400)
        self.assertEqual(api.get_json(), {"error": "Invalid input."})
        self.assertEqual(page.status_code, 400)
        self.assertEqual(page.get_data(as_text=True).strip(), "Invalid input.")

    def test_a_broken_query_is_a_500_with_its_traceback(self):
        """A bug must look like one: a 500, and a traceback in the log."""
        client = self._make()
        bug = psycopg.errors.UndefinedColumn('column "nope" does not exist')
        with mock.patch("modules.accounts.session_user", side_effect=bug), \
                self.assertLogs("app", "ERROR") as logged:
            r = client.get("/api/v1/osv/status")
        self.assertEqual(r.status_code, 500)
        self.assertEqual(r.get_json(), {"error": "Internal error. See server logs."})
        self.assertNotIn("nope", r.get_data(as_text=True))
        self.assertTrue(any(record.exc_info for record in logged.records),
                        "the 500 was logged without its traceback")

    def test_a_nul_byte_in_the_sign_in_email_is_just_a_failed_sign_in(self):
        """It used to reach the database as a query parameter: 503, and an
        ERROR line, for one anonymous request."""
        client = self._make(signed_in=False)
        with self.assertNoLogs("app", "ERROR"):
            r = client.post("/login", data={"email": "a\x00@example.com",
                                            "password": "x" * 10})
        self.assertEqual(r.status_code, 401)


class TestRateLimits(_AppCase):
    def _make(self, env=None, *, signed_in=True):
        merged = {"VULNSIGHT_RATE_LIMIT": "on", "VULNSIGHT_SEARCH_RATE": "30",
                  "VULNSIGHT_AI_RATE": "20", "VULNSIGHT_RATE_WINDOW": "60"}
        merged.update(env or {})
        return super()._make(merged, signed_in=signed_in)

    def test_csrf_allows_configured_public_host(self):
        self._make({"VULNSIGHT_PUBLIC_HOST": "vulnsight.example"})
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            r = self.client.post(
                "/api/search",
                json={"categories": ["bac"], "ecosystem": "maven"},
                headers={"Origin": "https://vulnsight.example"},
            )
        self.assertEqual(r.status_code, 200)

    def test_search_rate_limit(self):
        self._make({"VULNSIGHT_SEARCH_RATE": "1", "VULNSIGHT_RATE_WINDOW": "60"})
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            first = self.client.post(
                "/api/search", json={"categories": ["bac"], "ecosystem": "maven"}
            )
            second = self.client.post(
                "/api/search", json={"categories": ["bac"], "ecosystem": "maven"}
            )
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)
        self.assertEqual(second.headers.get("Retry-After"), "60")

    def test_unauthenticated_posts_do_not_consume_the_rate_limit(self):
        """Auth runs before rate limiting, so a rejected caller spends nothing.

        With the hooks the other way round an unauthenticated flood drained the
        shared bucket and the operator's own next request came back 429.
        Every anonymous request here is 401; none reaches the limiter, and
        the signed-in request that follows still succeeds.
        """
        self._make({"VULNSIGHT_SEARCH_RATE": "2", "VULNSIGHT_RATE_WINDOW": "60"},
                   signed_in=False)
        rejected = [
            self.client.post("/api/search", json={"categories": ["bac"]}).status_code
            for _ in range(6)
        ]
        self.assertEqual(rejected, [401] * 6)
        self._sign_in(self.client)
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            operator = self.client.post(
                "/api/search", json={"categories": ["bac"], "ecosystem": "maven"})
        self.assertEqual(operator.status_code, 200)

    def test_rate_limit_key_ignores_forwarded_for_by_default(self):
        """X-Forwarded-For is client-controlled; trusting it mints free buckets."""
        self._make({"VULNSIGHT_SEARCH_RATE": "1", "VULNSIGHT_RATE_WINDOW": "60"})
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            first = self.client.post(
                "/api/search", json={"categories": ["bac"], "ecosystem": "maven"},
                headers={"X-Forwarded-For": "1.1.1.1"},
            )
            second = self.client.post(
                "/api/search", json={"categories": ["bac"], "ecosystem": "maven"},
                headers={"X-Forwarded-For": "2.2.2.2"},
            )
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)

    def test_rate_limit_key_honours_forwarded_for_when_proxy_trusted(self):
        self._make({
            "VULNSIGHT_SEARCH_RATE": "1",
            "VULNSIGHT_RATE_WINDOW": "60",
            "VULNSIGHT_TRUST_PROXY": "1",
        })
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            first = self.client.post(
                "/api/search", json={"categories": ["bac"], "ecosystem": "maven"},
                headers={"X-Forwarded-For": "1.1.1.1"},
            )
            other_client = self.client.post(
                "/api/search", json={"categories": ["bac"], "ecosystem": "maven"},
                headers={"X-Forwarded-For": "2.2.2.2"},
            )
            same_client = self.client.post(
                "/api/search", json={"categories": ["bac"], "ecosystem": "maven"},
                headers={"X-Forwarded-For": "1.1.1.1"},
            )
        self.assertEqual(first.status_code, 200)
        self.assertEqual(other_client.status_code, 200)  # separate bucket
        self.assertEqual(same_client.status_code, 429)   # same bucket, exhausted

    def test_classify_without_a_category_is_rejected_not_billed(self):
        """parse_text defaulted a missing category to "bac", so a request with
        no category at all ran a paid pass against Broken Access Control and
        returned verdicts the caller never asked for. /api/v1/search rejects
        the same omission and openapi.py declares categories required."""
        self._make({"GLM_TOKEN": "live-key", "VULNSIGHT_RATE_LIMIT": "off"})
        with mock.patch("modules.ai_classifier.classify_many") as spend:
            response = self.client.post("/api/v1/ai/classify",
                                        json={"advisory_ids": ["GHSA-aaaa"]})
        self.assertEqual(response.status_code, 400)
        self.assertIn("bug class", (response.get_json() or {}).get("error", ""))
        spend.assert_not_called()

    def test_ai_rate_limit(self):
        self._make({"VULNSIGHT_AI_RATE": "1", "VULNSIGHT_RATE_WINDOW": "60"})
        with mock.patch("modules.ai_classifier.ping", return_value={"ok": True}):
            first = self.client.post("/api/ai/test", json={})
            second = self.client.post("/api/ai/test", json={})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)


class TestConditionalRequestsFollowTheSpec(_AppCase):
    """`If-None-Match == etag` rejected both legal forms a caller may send:
    a comma-separated tag list and `*`.

    That matters more than a style nit here. app.py frames the 304 on
    /openapi.json as the cheap path -- the endpoint is exempt from the rate
    limiter, which only meters POSTs -- so a caller sending a tag list
    walked past it and re-serialised the whole document every time."""

    def setUp(self):
        super().setUp()
        self._make()

    def _etag(self, path):
        response = self.client.get(path)
        self.assertEqual(response.status_code, 200)
        return response.headers["ETag"]

    def test_a_tag_list_containing_the_match_is_a_304(self):
        for path in ("/api/v1/openapi.json", "/api/v1/cwes"):
            etag = self._etag(path)
            for header in (etag, f'{etag}, W/"other"', f'W/"other", {etag}', "*"):
                with self.subTest(path=path, header=header):
                    response = self.client.get(
                        path, headers={"If-None-Match": header})
                    self.assertEqual(response.status_code, 304, header)

    def test_a_tag_list_without_the_match_still_serves_the_body(self):
        for path in ("/api/v1/openapi.json", "/api/v1/cwes"):
            with self.subTest(path=path):
                response = self.client.get(
                    path, headers={"If-None-Match": 'W/"a", W/"b"'})
                self.assertEqual(response.status_code, 200)

    def test_the_304_still_carries_its_validators(self):
        """RFC 9110 S15.4.5: a 304 SHOULD send what a 200 would have sent
        for caching. Dropping them makes the next request unconditional, so
        the 304 saves one round trip and then stops saving anything."""
        for path in ("/api/v1/openapi.json", "/api/v1/cwes"):
            etag = self._etag(path)
            with self.subTest(path=path):
                response = self.client.get(
                    path, headers={"If-None-Match": etag})
                self.assertEqual(response.status_code, 304)
                self.assertEqual(response.headers.get("ETag"), etag)
                self.assertTrue(response.headers.get("Cache-Control"),
                                "the 304 dropped Cache-Control")


class TestTheRepositoryBoard(_AppCase):
    """Which project to look at, rather than which advisories match."""

    def setUp(self):
        super().setUp()
        self._make()

    def _raw(self, ghsa_id, repo, severity="high"):
        return dict(SAMPLE, ghsa_id=ghsa_id, cve_id=None, severity=severity,
                    identifiers=[], source_code_location=f"https://{repo}")

    def _board(self, body=None, found=None, **kwargs):
        rows = found if found is not None else [
            self._raw("GHSA-a1", "github.com/busy/one"),
            self._raw("GHSA-a2", "github.com/busy/one", "critical"),
            self._raw("GHSA-b1", "github.com/quiet/two"),
        ]
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=rows):
            return self.client.post("/api/v1/repos", json=body or {"categories": ["bac"]},
                                    **kwargs)

    def test_it_ranks_the_repositories_behind_a_bug_class(self):
        r = self._board()
        self.assertEqual(r.status_code, 200)
        board = r.get_json()
        self.assertEqual([row["repo"] for row in board["repos"]],
                         ["github.com/busy/one", "github.com/quiet/two"])
        self.assertEqual(board["repos"][0]["advisories"], 2)
        self.assertEqual(board["repos"][0]["url"], "https://github.com/busy/one")
        self.assertFalse(board["cached"])

    def test_a_second_ask_is_served_from_the_kept_board(self):
        self._board()
        with mock.patch("modules.ghsa_client.fetch_advisories") as walk:
            again = self.client.post("/api/v1/repos", json={"categories": ["bac"]})
        self.assertTrue(again.get_json()["cached"])
        walk.assert_not_called()

    def test_a_refresh_walks_github_again(self):
        self._board()
        r = self._board({"categories": ["bac"], "refresh": True},
                        found=[self._raw("GHSA-z1", "github.com/fresh/three")])
        self.assertEqual([row["repo"] for row in r.get_json()["repos"]],
                         ["github.com/fresh/three"])

    def test_a_question_it_cannot_answer_is_a_400_naming_the_reason(self):
        for body in ({}, {"categories": []}, {"categories": ["bac"], "ecosystem": "cobol"},
                     {"categories": ["bac"], "years": 0}, {"categories": ["bac"], "limit": 0}):
            with self.subTest(body=body):
                r = self.client.post("/api/v1/repos", json=body)
                self.assertEqual(r.status_code, 400)
                self.assertIn("error", r.get_json())

    def test_an_unreachable_github_with_nothing_kept_is_a_502(self):
        with mock.patch("modules.ghsa_client.fetch_advisories",
                        side_effect=ghsa.GhsaError("GitHub answered 503")):
            r = self.client.post("/api/v1/repos", json={"categories": ["bac"]})
        self.assertEqual(r.status_code, 502)
        self.assertEqual(r.get_json()["error"], "GHSA fetch failed.")

    def test_it_needs_credentials_like_every_other_endpoint(self):
        anonymous = self._make(signed_in=False)
        self.assertEqual(
            anonymous.post("/api/v1/repos", json={"categories": ["bac"]}).status_code, 401)

    def test_serving_a_kept_board_is_not_rate_limited_but_refreshing_is(self):
        """A read of one row costs nothing; a walk spends the budget the
        search bucket exists to protect."""
        self._board()
        client = self._make({"VULNSIGHT_SEARCH_RATE": "1", "VULNSIGHT_RATE_LIMIT": "on"})
        for _ in range(3):
            self.assertEqual(
                client.post("/api/v1/repos", json={"categories": ["bac"]}).status_code, 200)
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[]):
            first = client.post("/api/v1/repos", json={"categories": ["bac"], "refresh": True})
            second = client.post("/api/v1/repos", json={"categories": ["bac"], "refresh": True})
        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 429)

    def test_both_the_versioned_and_legacy_paths_answer(self):
        self._board()
        for path in ("/api/repos", "/api/v1/repos"):
            with self.subTest(path=path):
                self.assertEqual(
                    self.client.post(path, json={"categories": ["bac"]}).status_code, 200)


class TestTokensAreManagedFromTheBrowser(_AppCase):
    """Minting, listing and revoking are the one part of the API a bearer
    token cannot reach. A token is pasted into scripts and CI, so it is the
    credential most likely to leak; if it could mint more, revoking the one
    that leaked would not end the access it bought."""

    def setUp(self):
        super().setUp()
        self._make()

    def test_a_signed_in_person_mints_a_token_and_sees_it_once(self):
        r = self.client.post("/api/v1/tokens", json={"label": "nightly cron"})
        self.assertEqual(r.status_code, 201)
        minted = r.get_json()["token"]
        self.assertTrue(minted)

        listed = self.client.get("/api/v1/tokens").get_json()["tokens"]
        self.assertEqual([t["label"] for t in listed], ["nightly cron"])
        self.assertEqual(listed[0]["state"], "live")
        self.assertEqual(listed[0]["created_by"], EMAIL)
        self.assertNotIn(minted, json.dumps(listed),
                         "the secret came back from a later read")

        # It is a working credential, on a client with no session at all.
        other = self._make(signed_in=False)
        self.assertEqual(
            other.get("/api/v1/osv/status",
                      headers={"Authorization": f"Bearer {minted}"}).status_code, 200)

    def test_what_comes_back_runs_when_pasted(self):
        """The point of minting from the browser: not a secret to go and read
        the reference about, but a command that works."""
        payload = self.client.post(
            "/api/v1/tokens", json={"label": "nightly cron"}).get_json()
        minted, snippets = payload["token"], payload["snippets"]

        self.assertIn("curl -s -X POST", snippets["curl"])
        self.assertIn(f"X-VulnSight-Token: {minted}", snippets["curl"])
        self.assertIn("/api/v1/search", snippets["curl"])
        for snippet in snippets.values():
            self.assertIn('"categories"', snippet)
            self.assertIn(minted, snippet)

        # The Python one is a whole program, so it has to compile.
        compile(snippets["python"], "<snippet>", "exec")

        # And the curl one is one shell command, continuations and all.
        argv = shlex.split(snippets["curl"].replace("\\\n", " "))
        self.assertEqual(argv[0], "curl")
        self.assertIn("-d", argv)
        body = json.loads(argv[argv.index("-d") + 1])
        self.assertEqual(body["categories"], ["sqli"])

        # Running exactly what it says gets a real answer.
        header, value = argv[argv.index("-H") + 1].split(": ", 1)
        with mock.patch("modules.ghsa_client.fetch_advisories", return_value=[SAMPLE]):
            r = self._make(signed_in=False).post(
                "/api/v1/search", json=body, headers={header: value})
        self.assertEqual(r.status_code, 200, "the snippet's own request was refused")

    def test_the_snippet_never_offers_to_send_a_token_in_the_clear(self):
        """Behind a TLS-terminating proxy the request itself looks like http,
        and a snippet that said http would put the token on the wire."""
        client = self._make({"VULNSIGHT_SECURE_COOKIES": "1"})
        snippets = client.post(
            "/api/v1/tokens", json={"label": "nightly cron"}).get_json()["snippets"]
        for name, snippet in snippets.items():
            with self.subTest(snippet=name):
                self.assertNotIn("http://", snippet)
                self.assertIn("https://", snippet)

    def test_a_token_cannot_mint_or_revoke_tokens(self):
        person = self.client
        minted = person.post(
            "/api/v1/tokens", json={"label": "nightly cron"}).get_json()["token"]
        token_id = person.get("/api/v1/tokens").get_json()["tokens"][0]["id"]

        holder = self._make(signed_in=False)
        headers = {"Authorization": f"Bearer {minted}"}
        for method, path in (("post", "/api/v1/tokens"),
                             ("get", "/api/v1/tokens"),
                             ("post", f"/api/v1/tokens/{token_id}/revoke")):
            with self.subTest(path=path, method=method):
                call = getattr(holder, method)
                r = call(path, headers=headers, json={"label": "escalated"})
                self.assertEqual(r.status_code, 403, "a token reached token management")
                self.assertIn("cannot create or revoke", r.get_json()["error"])
        self.assertEqual(len(accounts.list_api_tokens()), 1, "a second token was minted")

    def test_signing_out_is_enough_to_stop_minting(self):
        anonymous = self._make(signed_in=False)
        r = anonymous.post("/api/v1/tokens", json={"label": "nightly cron"})
        self.assertEqual(r.status_code, 401, "an anonymous caller reached minting")

    def test_revoking_ends_the_token_and_is_not_repeatable(self):
        # _make() rebinds self.client, so the signed-in one is held here: the
        # second half of this test is about what the *person* can still do.
        person = self.client
        minted = person.post(
            "/api/v1/tokens", json={"label": "nightly cron"}).get_json()["token"]
        token_id = person.get("/api/v1/tokens").get_json()["tokens"][0]["id"]

        self.assertEqual(person.post(f"/api/v1/tokens/{token_id}/revoke").status_code, 200)
        holder = self._make(signed_in=False)
        self.assertEqual(
            holder.get("/api/v1/osv/status",
                       headers={"Authorization": f"Bearer {minted}"}).status_code, 401)
        self.assertEqual(person.post(f"/api/v1/tokens/{token_id}/revoke").status_code, 404)
        self.assertEqual(
            person.get("/api/v1/tokens").get_json()["tokens"][0]["state"], "revoked")

    def test_the_lifetime_is_the_caller_s_choice_within_bounds(self):
        self.assertEqual(
            self.client.post("/api/v1/tokens",
                             json={"label": "default"}).status_code, 201)
        self.assertEqual(
            self.client.post("/api/v1/tokens",
                             json={"label": "until revoked", "days": None}).status_code, 201)
        rows = {t["label"]: t for t in self.client.get("/api/v1/tokens").get_json()["tokens"]}
        self.assertIsNotNone(rows["default"]["expires_at"])
        self.assertIsNone(rows["until revoked"]["expires_at"])

        for days in (0, -1, 400, "90", True, 1.5):
            with self.subTest(days=days):
                r = self.client.post("/api/v1/tokens",
                                     json={"label": "bad", "days": days})
                self.assertEqual(r.status_code, 400, f"days={days!r} was accepted")
        self.assertEqual(len(accounts.list_api_tokens()), 2)

    def test_a_whole_number_of_days_survives_json(self):
        """JSON has one number type, so 90 arrives as 90.0 from several
        clients. Refusing it would fail the request the UI itself makes."""
        r = self.client.post("/api/v1/tokens", json={"label": "from json", "days": 90.0})
        self.assertEqual(r.status_code, 201)
        self.assertIsNotNone(
            self.client.get("/api/v1/tokens").get_json()["tokens"][0]["expires_at"])

    def test_a_label_is_required_and_bounded(self):
        for label in ("", "   ", None, "x" * 200):
            with self.subTest(label=label):
                r = self.client.post("/api/v1/tokens", json={"label": label})
                self.assertEqual(r.status_code, 400)
                self.assertIn("error", r.get_json())

    def test_minting_is_same_origin_like_every_other_post(self):
        r = self.client.post("/api/v1/tokens", json={"label": "cross site"},
                             headers={"Origin": "https://evil.example"})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(len(accounts.list_api_tokens()), 0)

    def test_deleting_needs_the_password_and_removes_the_record(self):
        """Revoking ends a token and keeps its record; deleting throws the
        record away, so it asks who you are again."""
        person = self.client
        minted = person.post("/api/v1/tokens", json={"label": "nightly cron"}).get_json()["token"]
        token_id = person.get("/api/v1/tokens").get_json()["tokens"][0]["id"]

        refused = person.post(f"/api/v1/tokens/{token_id}/delete", json={"password": "wrong"})
        self.assertEqual(refused.status_code, 403)
        self.assertEqual(refused.get_json()["error"], "Incorrect password.")
        self.assertEqual(len(accounts.list_api_tokens()), 1, "a wrong password deleted it")

        done = person.post(f"/api/v1/tokens/{token_id}/delete", json={"password": PASSWORD})
        self.assertEqual(done.status_code, 200)
        self.assertEqual(done.get_json(), {"deleted": token_id})
        self.assertEqual(accounts.list_api_tokens(), [])

        holder = self._make(signed_in=False)
        self.assertEqual(
            holder.get("/api/v1/osv/status",
                       headers={"Authorization": f"Bearer {minted}"}).status_code, 401)

    def test_deleting_without_a_password_says_so_rather_than_deleting(self):
        person = self.client
        person.post("/api/v1/tokens", json={"label": "nightly cron"})
        token_id = person.get("/api/v1/tokens").get_json()["tokens"][0]["id"]
        for body in ({}, {"password": ""}, {"password": None}, {"password": 1}):
            with self.subTest(body=body):
                r = person.post(f"/api/v1/tokens/{token_id}/delete", json=body)
                self.assertEqual(r.status_code, 400)
        self.assertEqual(len(accounts.list_api_tokens()), 1)

    def test_a_token_cannot_delete_tokens(self):
        person = self.client
        minted = person.post("/api/v1/tokens", json={"label": "nightly cron"}).get_json()["token"]
        token_id = person.get("/api/v1/tokens").get_json()["tokens"][0]["id"]
        holder = self._make(signed_in=False)
        r = holder.post(f"/api/v1/tokens/{token_id}/delete",
                        headers={"Authorization": f"Bearer {minted}"},
                        json={"password": PASSWORD})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(len(accounts.list_api_tokens()), 1)

    def test_deleting_a_token_that_is_gone_is_a_404(self):
        r = self.client.post("/api/v1/tokens/9999/delete", json={"password": PASSWORD})
        self.assertEqual(r.status_code, 404)

    def test_a_revoked_token_can_be_deleted(self):
        person = self.client
        person.post("/api/v1/tokens", json={"label": "nightly cron"})
        token_id = person.get("/api/v1/tokens").get_json()["tokens"][0]["id"]
        person.post(f"/api/v1/tokens/{token_id}/revoke")
        self.assertEqual(
            person.post(f"/api/v1/tokens/{token_id}/delete",
                        json={"password": PASSWORD}).status_code, 200)
        self.assertEqual(accounts.list_api_tokens(), [])

    def test_guessing_the_password_here_spends_the_sign_in_budget(self):
        """It takes a password, so it is a place to guess one, and a limit
        of its own would hand a guesser a second budget."""
        client = self._make({"VULNSIGHT_LOGIN_RATE": "2", "VULNSIGHT_RATE_LIMIT": "on"})
        client.post("/api/v1/tokens", json={"label": "nightly cron"})
        token_id = client.get("/api/v1/tokens").get_json()["tokens"][0]["id"]
        for _ in range(2):
            self.assertEqual(
                client.post(f"/api/v1/tokens/{token_id}/delete",
                            json={"password": "wrong"}).status_code, 403)
        refused = client.post(f"/api/v1/tokens/{token_id}/delete", json={"password": "wrong"})
        self.assertEqual(refused.status_code, 429)
        self.assertTrue(refused.headers.get("Retry-After"))
        # And the sign-in form is now refused too, because it is one budget.
        self.assertEqual(client.post("/login", data={"email": EMAIL, "password": PASSWORD}).status_code, 429)

    def test_deleting_several_tokens_does_not_lock_the_person_out(self):
        """Only failures are counted, as on the sign-in form: a few
        successful deletes must not cost someone their own sign-in."""
        client = self._make({"VULNSIGHT_LOGIN_RATE": "2", "VULNSIGHT_RATE_LIMIT": "on"})
        for n in range(4):
            client.post("/api/v1/tokens", json={"label": f"token {n}"})
        for row in client.get("/api/v1/tokens").get_json()["tokens"]:
            self.assertEqual(
                client.post(f"/api/v1/tokens/{row['id']}/delete",
                            json={"password": PASSWORD}).status_code, 200)
        self.assertEqual(accounts.list_api_tokens(), [])
        self.assertIn(client.post("/login", data={"email": EMAIL, "password": PASSWORD}).status_code,
                      (302, 303), "deleting tokens spent the sign-in budget")

    def test_both_the_versioned_and_legacy_paths_answer(self):
        self.assertEqual(self.client.get("/api/tokens").status_code, 200)
        self.assertEqual(self.client.get("/api/v1/tokens").status_code, 200)


if __name__ == "__main__":
    unittest.main(verbosity=2)
