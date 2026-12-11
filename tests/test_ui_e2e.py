"""End-to-end UI tests driven through a real browser.

The rest of the suite is offline and dependency-free; this module is the one
exception and **skips itself** unless Playwright and a browser are both present:

    pip install -r requirements-dev.txt
    playwright install chromium      # or rely on a system Chrome

It exists because the page (frontend/src, built into static/app.js) carries
the parts of this tool that decide what the user believes -- which advisories
are hidden, which verdict belongs to which advisory, and when real AI budget
gets spent -- and none of that is reachable from a Python unit test or from
the Node tests of the pure modules. Every assertion here corresponds to a
defect that actually shipped, or to a promise the page makes on screen.

Assert on **rendered** state, not on DOM properties. A `.cat { display: grid }`
rule once beat the UA sheet's `[hidden] { display: none }`, so the class filter
set `hidden` on every row and changed nothing on screen while a property-based
test stayed green.

No test can spend AI budget. The browser's /api/ai/classify is answered by a
route in the page, and on the server the provider call itself
(`ai_classifier._post`) is replaced by a recorder that refuses -- every test
ends by asserting it was never reached.
"""

import csv
import io
import json
import os
import re
import socket
import sys
import threading
import unittest
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any
from unittest import mock
import wsgiref.simple_server
from wsgiref.simple_server import WSGIRequestHandler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:  # pragma: no cover - import guard
    from playwright.sync_api import sync_playwright
except ImportError:  # pragma: no cover
    sync_playwright = None

import app as app_module
import pgtest
from modules import accounts, ai_classifier
from modules import ghsa_client as ghsa

E2E_EMAIL = "e2e@example.test"
E2E_PASSWORD = "e2e-password-not-a-secret"
# Where an unauthenticated page lands: the sign-in form, carrying `next`.
SIGN_IN_URL = re.compile(r"/login\?next=")
# The widths the layout promises to hold at: the narrowest phone, a common
# phone, a portrait tablet, a small laptop, a desktop.
WIDTHS = (320, 390, 768, 1024, 1440)

# Reported as a console error, so a violation fails the test that caused it
# through the same check as any other error. Installed before any page
# script runs, through CDP, so the page's own CSP does not block it.
CSP_PROBE = """
document.addEventListener('securitypolicyviolation', (e) => {
  console.error(`CSP violation: ${e.violatedDirective} blocked ${e.blockedURI || 'inline'}`);
});
"""


class _QuietHandler(WSGIRequestHandler):
    """The default handler prints every request to stderr."""

    def log_message(self, format, *args):
        pass


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _launch(playwright, **kwargs):
    """Prefer the Playwright browser, fall back to a system Chrome."""
    try:
        return playwright.chromium.launch(**kwargs)
    except Exception:
        return playwright.chromium.launch(channel="chrome", **kwargs)


def _advisory(index, **overrides):
    record = {
        "advisory_id": f"GHSA-{index}", "ghsa_id": f"GHSA-{index}",
        "cve_id": f"CVE-2026-{index}", "summary": f"advisory {index}",
        "description": f"The full description of advisory {index}.",
        "severity": ("critical", "high", "medium", "low")[index % 4],
        "cvss_score": 7.5, "sources": ["ghsa"],
        "ecosystems": ["maven"], "cwes": ["639"],
        "packages": [{"ecosystem": "maven", "name": f"org.example:lib{index}",
                      "vulnerable_version_range": "< 1.2.0",
                      "first_patched_version": "1.2.0"}],
        "cwe_labels": [{"id": "639",
                        "label": "Authorization Bypass Through User-Controlled Key"}],
        "published_at": f"2026-01-{(index % 28) + 1:02d}T00:00:00Z",
        "html_url": "https://example.test/a",
        "references": ["https://example.test/ref", "javascript:alert(document.domain)"],
    }
    record.update(overrides)
    return record


def _search_body(records, max_results=100):
    return json.dumps({
        "count": len(records), "warnings": [],
        "query": {"categories": ["bac"], "cwes": ["639", "862"],
                  "ecosystem": "maven", "severity": "any", "affects": None,
                  "max_results": max_results, "sources": ["ghsa"],
                  "per_source": {"ghsa": len(records)}},
        "results": records,
    })


def _verdict(categories, is_match=True):
    return {"is_match": is_match, "confidence": 0.9, "vuln_type": "t",
            "reason": "r", "scored_categories": categories,
            "cached": False, "has_errors": False}


# A verdict for every advisory, or a rule deciding per advisory id.
Matcher = bool | Callable[[str], bool]


def _verdicts_body(request, is_match: Matcher = True):
    """`is_match` is a bool, or a callable from advisory id to bool."""
    payload = json.loads(request.post_data or "{}")
    categories = payload.get("categories", [])
    decide = is_match if callable(is_match) else (lambda _id: is_match)
    return json.dumps({
        "categories": categories, "by_category": {}, "missing": [],
        "verdicts": {advisory_id: _verdict(categories, decide(advisory_id))
                     for advisory_id in payload.get("advisory_ids", [])},
    })


def _even_ids_match(advisory_id):
    return int(advisory_id.rsplit("-", 1)[1]) % 2 == 0


@unittest.skipIf(sync_playwright is None, "playwright is not installed")
class UITestCase(unittest.TestCase):
    """Serves the real app once for the whole class; a fresh page per test."""

    # The AI provider as the page sees it. Off by default: what a fresh
    # deploy shows, and the longer status text the top bar has to hold.
    ai_configured = False

    @classmethod
    def setUpClass(cls):
        # Class cleanups, not tearDownClass: they also run when setUpClass
        # fails part-way, so a sign-in that times out cannot leave a live
        # Playwright loop behind to break every later class with "Sync API
        # inside the asyncio loop".
        #
        # The server runs in this process, so it shares pgtest's throwaway
        # database: modules.db ignores DATABASE_URL under a test runner,
        # because the .env that sets it names production.
        pgtest.use_test_database()
        cls.addClassCleanup(pgtest.release_test_database)
        config = (ai_classifier.AIConfig("anthropic", "http://127.0.0.1:9",
                                         ["e2e-not-a-key"], "e2e-model")
                  if cls.ai_configured
                  else ai_classifier.AIConfig("anthropic", "", [], ""))
        provider = mock.patch.object(
            ai_classifier, "_post",
            side_effect=ai_classifier.AIError("e2e: provider calls are blocked"))
        for patcher in (
            # Pinned rather than inherited from a developer's .env: a Secure
            # cookie or a token requirement would change what every test sees.
            mock.patch.dict(os.environ, {
                "VULNSIGHT_API_TOKEN": "", "VULNSIGHT_RATE_LIMIT": "off",
                "VULNSIGHT_SECURE_COOKIES": "", "VULNSIGHT_TRUST_PROXY": "",
            }),
            # The browser suite renders the real shell, which reports gh auth
            # status -- unmocked that is a real `gh auth status` with the
            # operator's credentials, from a suite documented as needing
            # neither network nor credentials.
            mock.patch.object(ghsa, "has_token", return_value=True),
            # Production scrypt is 128 MiB a hash; it buys nothing here.
            mock.patch("modules.crypto.SCRYPT_N", 2 ** 12),
            # The AI status reads "ready" or "not configured" depending on the
            # developer's .env, and the top-bar tests measure that text.
            mock.patch.object(ai_classifier, "load_config", return_value=config),
        ):
            patcher.start()
            cls.addClassCleanup(patcher.stop)
        # The provider itself: anything that got past the page's routes would
        # be refused here and counted, and tearDown fails on any count.
        cls.provider = provider.start()
        cls.addClassCleanup(provider.stop)
        accounts.create_user(E2E_EMAIL, E2E_PASSWORD)

        cls.port = _free_port()
        cls.server = wsgiref.simple_server.make_server(
            "127.0.0.1", cls.port, app_module.create_app(),
            handler_class=_QuietHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.addClassCleanup(cls._stop_server)

        assert sync_playwright is not None   # guarded by skipIf on the class
        cls.playwright = sync_playwright().start()
        cls.addClassCleanup(cls.playwright.stop)
        try:
            cls.browser = _launch(cls.playwright)
        except Exception as exc:  # pragma: no cover - no browser available
            raise unittest.SkipTest(f"no usable browser: {exc}") from exc
        cls.addClassCleanup(cls.browser.close)
        cls.base = f"http://127.0.0.1:{cls.port}/"
        cls.signed_in = cls._sign_in_once()

    @classmethod
    def sign_in(cls, page, email=E2E_EMAIL, password=E2E_PASSWORD):
        """Fill and submit the real sign-in form the page was sent to."""
        # A regex, not the glob "**/login?next=*": a glob `*` stops at "/",
        # and `next` is a path.
        page.wait_for_url(SIGN_IN_URL)
        page.fill("#login-email", email)
        page.fill("#login-password", password)
        page.click("form button[type=submit]")

    @classmethod
    def _sign_in_once(cls):
        """Through the form, once per class. Every test page then starts
        from the cookie it set, as a returning browser would."""
        context = cls.browser.new_context()
        try:
            page = context.new_page()
            page.goto(cls.base)
            cls.sign_in(page)
            page.wait_for_url(cls.base)
            return context.storage_state()
        finally:
            context.close()

    @classmethod
    def _stop_server(cls):
        """shutdown() only stops serve_forever; the listening socket stays
        open until server_close(). Without it each test class leaked a
        descriptor and held its port for the rest of the run."""
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def watch(self, page):
        """Collect this page's errors and CSP violations into the test's."""
        page.add_init_script(CSP_PROBE)
        page.on("pageerror", lambda e: self.errors.append(str(e)))
        page.on("console",
                lambda m: self.errors.append(m.text) if m.type == "error" else None)
        return page

    def new_page(self, signed_in=True, browser=None, **kwargs):
        """A page in a fresh context: signed in unless told otherwise."""
        kwargs.setdefault("viewport", {"width": 1400, "height": 1000})
        if signed_in:
            kwargs["storage_state"] = self.signed_in
        page = (browser or self.browser).new_page(**kwargs)
        self.pages.append(page)
        return self.watch(page)

    def setUp(self):
        self.errors: list[str] = []
        # Substrings a test declares it expects to see logged, e.g. when it
        # deliberately makes an endpoint return 500.
        self.tolerated_errors: list[str] = []
        self.pages = []
        self.provider.reset_mock()
        self.page = self.new_page()

    def tearDown(self):
        for page in self.pages:
            page.close()
        unexpected = [
            message for message in self.errors
            if not any(allowed in message for allowed in self.tolerated_errors)
        ]
        self.assertEqual(unexpected, [], "unexpected JS errors or CSP violations")
        self.assertEqual(self.provider.call_count, 0,
                         "a test reached the AI provider: that is real spend")

    # -- helpers ----------------------------------------------------------
    def route(self, page=None, records=None, max_results=100, classify=True,
              is_match: Matcher = True):
        """Answer search and classify at the network boundary of *page*."""
        page = page or self.page
        records = records if records is not None else [_advisory(i) for i in range(4)]
        self.records = records
        self.searches = []
        self.classifies = []

        def on_search(route):
            self.searches.append(json.loads(route.request.post_data or "{}"))
            route.fulfill(status=200, content_type="application/json",
                          body=_search_body(records, max_results))
        page.route("**/api/search", on_search)

        if classify:
            def on_classify(route):
                self.classifies.append(json.loads(route.request.post_data or "{}"))
                route.fulfill(status=200, content_type="application/json",
                              body=_verdicts_body(route.request, is_match))
            page.route("**/api/ai/classify", on_classify)

    def open(self, records=None, max_results=100, classify=True,
             is_match: Matcher = True):
        self.route(records=records, max_results=max_results,
                   classify=classify, is_match=is_match)
        self.page.goto(self.base, wait_until="networkidle")

    def search_and_wait(self, page=None):
        page = page or self.page
        page.click("#search-btn")
        page.wait_for_selector("#results .row")

    def search_again(self, page=None):
        """Press Search and wait for that search to finish. The button is
        disabled for the whole request, so "enabled again" is "done"."""
        page = page or self.page
        page.click("#search-btn")
        page.wait_for_function("() => !document.querySelector('#search-btn').disabled")

    def tick_class(self, key, on=True, page=None):
        """Through the sheet: the register is off screen once results show."""
        page = page or self.page
        self.open_filters(page)
        box = f'input[name=category][value="{key}"]'
        if on:
            page.check(box)
        else:
            page.uncheck(box)
        self.close_filters(page)

    def text(self, selector, page=None):
        return ((page or self.page).text_content(selector) or "").strip()

    def shown(self, selector, page=None):
        """Painted: in the layout and not hidden by CSS or an ancestor."""
        return (page or self.page).eval_on_selector(
            selector, "el => el.checkVisibility({checkVisibilityCSS: true})")

    def spend_dialog(self):
        """Wait for the spend dialog and return what it says."""
        self.page.wait_for_selector("#spend-dialog[open]", timeout=4000)
        return {"body": self.text("#spend-body"), "confirm": self.text("#spend-confirm")}

    def answer_spend(self, confirm):
        self.mark_toasts()
        self.page.click("#spend-confirm" if confirm else "#spend-dialog button[value=cancel]")
        self.page.wait_for_selector("#spend-dialog", state="hidden")

    def classify_all(self):
        """Run the toolbar's AI pass through its dialog, to completion."""
        self.page.click("#ai-btn")
        self.spend_dialog()
        self.answer_spend(True)
        self.wait_for_toast("Classified")

    def mark_toasts(self, page=None):
        """Mark the toasts on screen, so wait_for_toast() ignores them. A
        five-second-old "Classified" toast once satisfied the wait for the
        next pass, and the assertions ran while that pass was in flight."""
        (page or self.page).evaluate(
            "() => document.querySelectorAll('.toast').forEach(t => { t.dataset.seen = '1'; })")

    def wait_for_toast(self, words, page=None):
        """A toast with these words that arrived since the last mark."""
        (page or self.page).wait_for_selector(
            f".toast-region .toast:not([data-seen]):has-text({json.dumps(words)})", timeout=6000)

    def toasts(self):
        return self.page.eval_on_selector_all(
            ".toast-region .toast", "els => els.map(e => e.textContent.trim())")

    def selection(self, page=None):
        """Every place the selected bug classes are drawn, read back."""
        return (page or self.page).evaluate("""() => ({
          pressed: [...document.querySelectorAll('#class-map .register-entry[aria-pressed="true"]')]
            .map(b => b.dataset.class).sort(),
          boxes: [...document.querySelectorAll('input[name=category]:checked')]
            .map(c => c.value).sort(),
          chips: [...document.querySelectorAll('#selected-chips .chip-x')]
            .map(x => x.dataset.dropClass || ('cwe:' + x.dataset.dropCwe)).sort(),
        })""")

    def click_class(self, key, page=None):
        (page or self.page).click(f'#class-map .register-entry[data-class="{key}"]')

    def open_filters(self, page=None):
        page = page or self.page
        page.click("#filters-toggle")
        page.wait_for_selector("#filters", state="visible")

    def close_filters(self, page=None):
        page = page or self.page
        page.click("#filters-done")
        page.wait_for_selector("#filters", state="hidden")

    def selected_row(self):
        return self.page.eval_on_selector_all(
            '#results .row[aria-selected="true"]', "els => els.map(e => e.dataset.id)")

    def detail_id(self):
        return self.page.eval_on_selector("#detail", "el => el.querySelector('article')?.dataset.id")

    def history_rows(self):
        return self.page.locator("#history-list .history-run").count()


class TestTheFinder(UITestCase):
    """The command field in the top bar: one combobox over the 29 bug
    classes and every CWE in MITRE's catalog, by number, name or alias."""

    def type_query(self, query):
        self.page.click("#cwe-search")
        self.page.fill("#cwe-search", query)
        self.page.wait_for_selector("#cwe-options .combo-option, #cwe-options .combo-empty")

    def options(self):
        return self.page.eval_on_selector_all(
            "#cwe-options .combo-option",
            "els => els.map(e => ({key: e.dataset.key,"
            " code: e.querySelector('.combo-code').textContent.trim(),"
            " label: e.querySelector('.combo-label').textContent.trim(),"
            " note: e.querySelector('.combo-note').textContent.trim(),"
            " selected: e.getAttribute('aria-selected') === 'true',"
            " disabled: e.getAttribute('aria-disabled') === 'true'}))")

    def list_is_open(self):
        return self.shown("#cwe-options")

    def rows(self):
        """The listbox top to bottom: "#Heading" for a group heading, the
        data-key for an option."""
        return self.page.eval_on_selector_all(
            "#cwe-options li",
            "els => els.map(li => li.classList.contains('combo-group')"
            " ? '#' + li.textContent.trim() : (li.dataset.key || li.className))")

    def test_community_alias_finds_the_cwe_with_its_full_name(self):
        self.open()
        self.type_query("idor")
        match = next((r for r in self.options() if r["code"] == "CWE-639"), None)
        self.assertIsNotNone(match, f"CWE-639 not offered for 'idor': {self.options()[:5]}")
        assert match is not None
        self.assertEqual(match["label"], "Authorization Bypass Through User-Controlled Key")

    def test_exact_id_outranks_everything_else(self):
        self.open()
        for query, expected in (("639", "CWE-639"), ("CWE-1321", "CWE-1321")):
            self.type_query(query)
            self.assertEqual(self.options()[0]["code"], expected, query)

    def test_a_match_is_highlighted_before_any_key_is_pressed(self):
        """Enter adds match 0, so match 0 is what must be marked -- by eye
        and for a screen reader, through aria-activedescendant."""
        self.open()
        self.type_query("idor")
        rows = self.options()
        self.assertGreater(len(rows), 1)
        self.assertEqual([r["selected"] for r in rows].count(True), 1)
        self.assertTrue(rows[0]["selected"])
        self.assertEqual(self.page.get_attribute("#cwe-search", "aria-activedescendant"),
                         "cwe-option-0")
        self.assertEqual(self.page.get_attribute("#cwe-search", "aria-expanded"), "true")

    def test_arrow_keys_move_the_highlight_and_enter_adds_that_entry(self):
        self.open()
        self.type_query("CWE-79")
        rows = self.options()
        self.assertGreater(len(rows), 2)
        self.page.keyboard.press("ArrowDown")
        self.page.keyboard.press("ArrowDown")
        self.page.keyboard.press("ArrowUp")
        moved = self.options()
        self.assertTrue(moved[1]["selected"], "ArrowDown twice, ArrowUp once is row 1")
        self.assertEqual(self.page.get_attribute("#cwe-search", "aria-activedescendant"),
                         "cwe-option-1")
        self.page.keyboard.press("Enter")
        self.assertIn(moved[1]["key"], self.selection()["chips"])

    def test_enter_adds_a_cwe_chip_and_does_not_start_a_search(self):
        self.open()
        self.type_query("CWE-1321")
        self.page.press("#cwe-search", "Enter")
        self.assertIn("cwe:1321", self.selection()["chips"])
        self.assertEqual(
            self.page.eval_on_selector_all("#selected-chips .chip-code",
                                           "els => els.map(e => e.textContent.trim())"),
            ["CWE-1321"])
        self.assertEqual(self.searches, [], "picking a CWE must not run a search")
        self.assertEqual(self.page.input_value("#cwe-search"), "", "the field clears")
        self.assertFalse(self.list_is_open())

    def test_enter_adds_a_bug_class_and_ticks_it_everywhere(self):
        self.open()
        self.type_query("ssrf")
        self.assertEqual(self.options()[0]["key"], "ssrf")
        self.page.press("#cwe-search", "Enter")
        state = self.selection()
        self.assertIn("ssrf", state["chips"])
        self.assertIn("ssrf", state["boxes"])
        self.assertIn("ssrf", state["pressed"])

    def test_control_enter_in_the_finder_adds_rather_than_searching(self):
        """Ctrl+Enter is the page-wide Search shortcut; inside an open finder
        it must mean "add this", or picking spends a search."""
        self.open()
        self.type_query("CWE-1321")
        self.page.keyboard.press("Control+Enter")
        self.assertIn("cwe:1321", self.selection()["chips"])
        self.page.wait_for_timeout(300)
        self.assertEqual(self.searches, [])
        self.assertEqual(self.page.eval_on_selector("#workspace", "el => el.dataset.view"),
                         "browse")

    def test_escape_closes_the_list_and_keeps_the_text(self):
        self.open()
        self.type_query("auth")
        self.assertTrue(self.list_is_open())
        self.page.keyboard.press("Escape")
        self.assertFalse(self.list_is_open())
        self.assertEqual(self.page.get_attribute("#cwe-search", "aria-expanded"), "false")
        self.assertEqual(self.page.input_value("#cwe-search"), "auth")
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"), "cwe-search")

    def test_the_list_closes_when_focus_leaves_by_tab(self):
        self.open()
        self.type_query("auth")
        self.page.press("#cwe-search", "Tab")
        self.page.wait_for_timeout(150)
        self.assertFalse(self.list_is_open())

    def test_a_mouse_pick_adds_the_entry_it_was_pressed_on(self):
        """mousedown, not click: the field's blur would close the list
        before a click landed."""
        self.open()
        self.type_query("sql")
        target = self.options()[1]
        self.page.click(f'#cwe-options .combo-option[data-key="{target["key"]}"]')
        self.assertIn(target["key"], self.selection()["chips"])
        self.assertFalse(self.list_is_open())

    def test_an_entry_already_picked_is_marked_added(self):
        self.open()
        self.type_query("CWE-1321")
        self.page.press("#cwe-search", "Enter")
        self.type_query("CWE-1321")
        first = self.options()[0]
        self.assertEqual(first["code"], "CWE-1321")
        self.assertTrue(first["disabled"], "a picked entry is not offered as new")
        self.assertEqual(first["note"], "added")
        # bac starts selected, so its class row says so too.
        self.type_query("broken access")
        bac = next(r for r in self.options() if r["key"] == "bac")
        self.assertEqual(bac["note"], "added")

    def test_matches_come_in_two_groups_and_the_best_match_still_leads(self):
        """Classes and CWEs interleaved by score read as one undifferentiated
        list. Grouped, the group holding the best match comes first, so Enter
        still adds what was best."""
        self.open()
        self.type_query("sql")
        rows = self.rows()
        self.assertEqual([r for r in rows if r.startswith("#")], ["#Bug classes", "#CWEs"], rows)
        self.assertEqual(rows[:2], ["#Bug classes", "sqli"])
        self.type_query("639")
        rows = self.rows()
        self.assertEqual(rows[:2], ["#CWEs", "cwe:639"], "a number leads with its CWE")
        # Headings are not options: option 0 is still the first match.
        self.assertEqual(self.page.get_attribute("#cwe-search", "aria-activedescendant"), "cwe-option-0")
        self.assertEqual(self.page.get_attribute("#cwe-option-0", "data-key"), "cwe:639")
        roles = self.page.eval_on_selector_all("#cwe-options .combo-group", "els => els.map(e => e.getAttribute('role'))")
        self.assertEqual(set(roles), {"presentation"})

    def test_what_matched_the_query_is_marked(self):
        self.open()
        self.type_query("idor")
        hits = self.page.eval_on_selector_all("#cwe-options .combo-hit", "els => els.map(e => e.textContent)")
        self.assertTrue(hits, "nothing was marked")
        self.assertEqual({h.lower() for h in hits}, {"idor"})

    def test_cwe_names_wrap_instead_of_being_cut(self):
        """The best match for "sql" was "Improper Neutralization of Special
        Elements used in an SQL C...": the one row that could not be read."""
        for width in (390, 1440):
            page = self.new_page(viewport={"width": width, "height": 900})
            page.goto(self.base, wait_until="networkidle")
            page.fill("#cwe-search", "sql")
            page.wait_for_selector('#cwe-options .combo-option[data-key="cwe:89"]')
            cut = page.eval_on_selector(
                '#cwe-options .combo-option[data-key="cwe:89"] .combo-label',
                "el => el.scrollWidth > el.clientWidth + 1 || getComputedStyle(el).textOverflow === 'ellipsis'")
            with self.subTest(width=width):
                self.assertFalse(cut)

    def test_an_empty_field_with_focus_says_what_it_can_find(self):
        self.open()
        self.page.click("#cwe-search")
        self.assertTrue(self.shown("#finder-intro"))
        self.assertFalse(self.list_is_open())
        self.assertEqual(self.page.get_attribute("#cwe-search", "aria-expanded"), "false",
                         "the intro is help text, not a popup of options")
        self.assertIn("29 bug classes", self.text("#finder-intro"))
        self.page.click('#finder-intro [data-example="IDOR"]')
        self.assertEqual(self.page.input_value("#cwe-search"), "IDOR")
        self.assertTrue(self.list_is_open())
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"), "cwe-search")
        self.page.keyboard.press("Escape")
        self.assertFalse(self.shown("#finder-panel"))
        self.page.click("#cwe-search")
        self.assertTrue(self.list_is_open(), "a click on the focused field opens the panel again")

    def test_the_foot_counts_the_matches(self):
        self.open()
        self.type_query("sql")
        count = len(self.options())
        self.assertEqual(self.text("#finder-count"), f"{count} match{'' if count == 1 else 'es'}")
        self.type_query("zzzzz-no-such-bug-class")
        self.assertFalse(self.shown("#finder-foot"), "no count under no matches")

    def test_the_slash_hint_goes_once_the_field_is_in_use(self):
        self.open()
        self.page.evaluate("() => document.activeElement.blur()")
        self.assertTrue(self.shown(".finder-key"))
        self.page.click("#cwe-search")
        self.assertFalse(self.shown(".finder-key"))

    def test_the_no_matches_row_is_not_announced_as_an_option(self):
        self.open()
        self.type_query("zzzzz-no-such-bug-class")
        rows = self.page.eval_on_selector_all(
            "#cwe-options li", "els => els.map(li => li.getAttribute('role'))")
        self.assertTrue(rows, "the listbox rendered nothing at all")
        for role in rows:
            self.assertIn(role, ("presentation", "none"),
                          "a non-option row inside role=listbox must be presentational")
        self.assertIsNone(self.page.get_attribute("#cwe-search", "aria-activedescendant"))


class TestKeyboardShortcuts(UITestCase):
    def test_slash_focuses_the_finder_without_typing_a_slash(self):
        self.open()
        self.page.evaluate("() => document.activeElement.blur()")
        self.page.keyboard.press("/")
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"), "cwe-search")
        self.assertEqual(self.page.input_value("#cwe-search"), "")

    def test_slash_is_just_a_character_while_typing_in_another_field(self):
        self.open()
        self.open_filters()
        self.page.click("#class-search")
        self.page.keyboard.type("a/b")
        self.assertEqual(self.page.input_value("#class-search"), "a/b")
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"), "class-search")

    def test_slash_does_not_steal_focus_from_a_select(self):
        self.open()
        self.page.focus("#severity")
        self.page.keyboard.press("/")
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"), "severity")

    def test_control_enter_runs_the_free_search_and_spends_nothing(self):
        """The shortcut is printed on Search, so it is Search: never the
        button that classifies."""
        self.open()
        self.page.evaluate("() => document.activeElement.blur()")
        self.page.keyboard.press("Control+Enter")
        self.page.wait_for_selector("#results .row")
        self.assertEqual(len(self.searches), 1)
        self.assertEqual(self.classifies, [])
        self.assertEqual(self.text("#search-kbd"), "Ctrl ↵",
                         "Linux and Windows say Ctrl, not the Mac symbol")

    def test_j_and_k_do_nothing_while_typing_in_the_finder(self):
        self.open()
        self.search_and_wait()
        before = self.selected_row()
        self.page.click("#cwe-search")
        self.page.keyboard.type("jk")
        self.assertEqual(self.selected_row(), before)
        self.assertEqual(self.page.input_value("#cwe-search"), "jk")


class TestToastsShareOneLiveRegion(UITestCase):
    """Each toast used to be appended to <body> with its own aria-live, so
    two at once were two competing live regions: screen readers interleave
    or drop them, and the visual stack had nothing positioning it.

    The toast is driven through a real user path with no network behind it
    -- clearing the selection and pressing Search -- so the assertion is
    unconditional. An earlier version only checked the region "if one
    exists", which passed vacuously whenever no toast fired."""

    def raise_a_toast(self):
        for _ in range(12):
            chip = self.page.query_selector("#selected-chips .chip-x")
            if not chip:
                break
            chip.click()
        self.page.click("#search-btn")
        self.page.wait_for_selector(".toast", timeout=4000)

    def test_a_toast_appears_at_all(self):
        """If this fails the other two prove nothing."""
        self.open()
        self.raise_a_toast()
        self.assertIn("Pick a bug class or a CWE first", self.toasts())

    def test_every_toast_lives_in_one_named_region(self):
        self.open()
        self.raise_a_toast()
        state = self.page.evaluate("""() => {
          const regions = [...document.querySelectorAll('.toast-region')];
          return {
            regions: regions.length,
            role: regions[0] && regions[0].getAttribute('role'),
            label: regions[0] && regions[0].getAttribute('aria-label'),
            strays: [...document.querySelectorAll('.toast')]
              .filter(t => !t.closest('.toast-region')).length,
            errorRole: document.querySelector('.toast.is-error')?.getAttribute('role'),
          };
        }""")
        self.assertEqual(state["regions"], 1)
        self.assertEqual(state["role"], "region")
        self.assertTrue(state["label"], "the toast region needs an accessible name")
        self.assertEqual(state["strays"], 0)
        self.assertEqual(state["errorRole"], "alert")

    def test_a_second_toast_joins_the_same_region(self):
        self.open()
        self.raise_a_toast()
        self.page.click("#search-btn")
        self.page.wait_for_function(
            "() => document.querySelectorAll('.toast-region .toast').length >= 2")
        self.assertEqual(self.page.evaluate(
            "() => document.querySelectorAll('.toast-region').length"), 1)


class TestTheRegister(UITestCase):
    """The opening screen is the bug-class register: every class, by
    family, each a toggle. It and the chips and the sheet's checkboxes are
    three views of one selection, so they must never disagree -- if they
    drift, the page shows one selection and searches another."""

    def test_every_bug_class_is_on_the_opening_screen(self):
        self.open()
        state = self.page.evaluate("""() => ({
          entries: [...document.querySelectorAll('#class-map .register-entry')]
            .map(b => b.dataset.class),
          families: document.querySelectorAll('#class-map .register-family h4').length,
          total: window.BOOT.CLASSES.length,
          groups: new Set(window.BOOT.CLASSES.map(c => c.group)).size,
        })""")
        self.assertEqual(len(state["entries"]), state["total"])
        self.assertEqual(len(set(state["entries"])), state["total"], "a class is listed twice")
        self.assertEqual(state["families"], state["groups"])
        self.assertTrue(self.shown("#class-map"))

    def test_each_class_states_how_many_cwes_it_covers(self):
        self.open()
        counts = self.page.eval_on_selector_all(
            "#class-map .register-count", "els => els.map(e => e.textContent.trim())")
        self.assertTrue(counts)
        for text in counts:
            self.assertRegex(text, r"^\d+ CWEs?$")

    def test_the_register_chips_and_sheet_never_disagree(self):
        self.open()
        for key in ("xss", "sqli", "ssrf"):
            self.click_class(key)
            state = self.selection()
            with self.subTest(after=key):
                self.assertIn(key, state["boxes"])
                self.assertEqual(state["pressed"], state["boxes"])
                self.assertEqual(state["chips"], state["boxes"])

    def test_ticking_in_the_sheet_reaches_the_register_and_the_chips(self):
        self.open()
        self.open_filters()
        self.page.check('input[name=category][value="csrf"]')
        self.page.uncheck('input[name=category][value="bac"]')
        self.close_filters()
        state = self.selection()
        self.assertEqual(state["boxes"], ["csrf"])
        self.assertEqual(state["pressed"], ["csrf"])
        self.assertEqual(state["chips"], ["csrf"])

    def test_a_second_click_removes_the_class(self):
        """A one-way door with no visible way back is not a toggle."""
        self.open()
        self.click_class("xss")
        self.assertIn("xss", self.selection()["boxes"])
        self.click_class("xss")
        state = self.selection()
        self.assertNotIn("xss", state["boxes"])
        self.assertNotIn("xss", state["chips"])

    def test_picking_a_class_leaves_focus_where_it_was_clicked(self):
        """The register is rebuilt on every change; focus must land back on
        the entry, not on <body> or the finder across the page."""
        self.open()
        self.click_class("sqli")
        self.assertEqual(self.page.evaluate("() => document.activeElement.dataset.class"), "sqli")

    def test_the_register_is_operable_from_the_keyboard(self):
        self.open()
        self.page.focus('#class-map .register-entry[data-class="xss"]')
        self.page.keyboard.press("Enter")
        self.assertIn("xss", self.selection()["boxes"])
        self.page.keyboard.press("Space")
        self.assertNotIn("xss", self.selection()["boxes"])

    def test_the_selection_states_its_size(self):
        self.open()
        self.assertRegex(self.text("#selection-count"), r"^\(\d+ CWEs\)$")
        self.click_class("xss")
        self.assertRegex(self.text("#selection-count"),
                         r"^\(\d+ CWEs, 2 AI passes per advisory\)$")

    def test_a_search_replaces_the_register_with_results(self):
        """The register is the opening screen, not a permanent fixture."""
        self.open()
        self.search_and_wait()
        self.assertEqual(self.page.eval_on_selector("#workspace", "el => el.dataset.view"),
                         "results")
        self.assertFalse(self.shown("#browse"))
        self.assertTrue(self.shown("#results-view"))
        # Changing the selection with the register off screen must not throw.
        self.page.click('#selected-chips .chip-x[data-drop-class="bac"]')
        self.assertEqual(self.selection()["boxes"], [])


class TestChips(UITestCase):
    def test_removing_a_chip_keeps_keyboard_focus_on_the_chips(self):
        """The chip row is rebuilt on removal. Focus goes to the chip that
        took the removed one's place, then the last one, then the finder --
        never to <body>, which would send a keyboard user to the top."""
        self.open()
        self.click_class("xss")
        self.click_class("ssrf")
        self.assertEqual(self.selection()["chips"], ["bac", "ssrf", "xss"])
        order = self.page.eval_on_selector_all(
            "#selected-chips .chip-x", "els => els.map(x => x.dataset.dropClass)")
        self.assertEqual(order, ["bac", "xss", "ssrf"], "chips follow the register order")

        self.page.focus('#selected-chips .chip-x[data-drop-class="xss"]')
        self.page.keyboard.press("Enter")
        self.assertEqual(self.page.evaluate("() => document.activeElement.dataset.dropClass"),
                         "ssrf", "focus moves to the chip that took its place")
        self.page.keyboard.press("Enter")
        self.assertEqual(self.page.evaluate("() => document.activeElement.dataset.dropClass"),
                         "bac", "the last chip removed hands focus back one")
        self.page.keyboard.press("Enter")
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"), "cwe-search",
                         "with no chips left, focus goes to the finder")
        self.assertEqual(self.selection(), {"pressed": [], "boxes": [], "chips": []})

    def test_removing_a_cwe_chip_drops_it_from_the_query(self):
        self.open()
        self.page.fill("#cwe-search", "CWE-1321")
        self.page.wait_for_selector("#cwe-options .combo-option")
        self.page.press("#cwe-search", "Enter")
        self.page.click('#selected-chips .chip-x[data-drop-cwe="1321"]')
        self.search_and_wait()
        self.assertEqual(self.searches[0]["categories"], ["bac"])

    def test_the_query_sends_classes_and_cwes_as_one_list(self):
        self.open()
        self.page.fill("#cwe-search", "CWE-1321")
        self.page.wait_for_selector("#cwe-options .combo-option")
        self.page.press("#cwe-search", "Enter")
        self.click_class("xss")
        self.search_and_wait()
        self.assertEqual(self.searches[0]["categories"], ["bac", "xss", "cwe:1321"])


class TestTheTaxonomyIsOnScreenOnce(UITestCase):
    """The old page printed all twenty-nine classes twice at rest: once as
    the map and again as a rail list with a description under every label.
    A second copy of the taxonomy is the same way in, printed twice. The
    register is the taxonomy; the sheet's list is the control that edits
    it, and it is not painted until the sheet is asked for."""

    def painted_class_names(self):
        """Nodes whose own text is exactly a class label, and painted."""
        return self.page.evaluate("""() => {
          const labels = new Set(window.BOOT.CLASSES.map(c => c.label));
          const own = el => [...el.childNodes].filter(n => n.nodeType === 3)
            .map(n => n.textContent.trim()).join(' ').trim();
          return [...document.querySelectorAll('body *')].filter(el =>
            labels.has(own(el)) && el.checkVisibility({checkVisibilityCSS: true})).length;
        }""")

    def test_a_class_name_is_painted_once_at_rest(self):
        self.open()
        total = self.page.evaluate("() => window.BOOT.CLASSES.length")
        # A chip names a class by its short label; one that has no
        # parenthesis spells the full label and is a second, meaningful place.
        full_label_chips = self.page.evaluate("""() => {
          const labels = new Set(window.BOOT.CLASSES.map(c => c.label));
          return [...document.querySelectorAll('#selected-chips .chip-text')]
            .filter(c => labels.has(c.textContent.trim())).length;
        }""")
        self.assertEqual(self.painted_class_names(), total + full_label_chips)

    def test_the_sheet_list_is_painted_only_when_asked_for(self):
        self.open()
        self.assertFalse(self.shown("#taxonomy-list"))
        self.open_filters()
        self.assertTrue(self.shown("#taxonomy-list"))

    def test_the_sheet_list_carries_one_line_per_class(self):
        """A description under every label was the largest block of small
        grey text on the old page. It is the entry's `title` now, and in
        docs/bug-classes.md, which has the width for a sentence."""
        self.open()
        state = self.page.evaluate("""() => {
          const items = [...document.querySelectorAll('#taxonomy-list .taxonomy-item')];
          return {
            items: items.length,
            lines: items.filter(el => el.querySelectorAll('span').length === 1).length,
            titled: items.filter(el => (el.getAttribute('title') || '').length > 20).length,
            registerTitled: [...document.querySelectorAll('#class-map .register-entry')]
              .filter(el => (el.getAttribute('title') || '').length > 20).length,
          };
        }""")
        self.assertGreater(state["items"], 20)
        self.assertEqual(state["lines"], state["items"])
        self.assertEqual(state["titled"], state["items"])
        self.assertEqual(state["registerTitled"], state["items"])


class TestTheClassFilter(UITestCase):
    """The filter box over the sheet's bug-class list."""

    def visible_classes(self):
        return self.page.eval_on_selector_all(
            "#taxonomy-list .taxonomy-item",
            "els => els.filter(e => getComputedStyle(e).display !== 'none')"
            "         .map(e => e.dataset.key)")

    def filter(self, query):
        self.page.fill("#class-search", query)
        self.page.wait_for_timeout(80)

    def test_filter_hides_rows_on_screen_not_just_in_the_dom(self):
        self.open()
        self.open_filters()
        before = self.visible_classes()
        self.assertGreaterEqual(len(before), 20)
        self.filter("prototype")
        after = self.visible_classes()
        self.assertIn("protopollution", after)
        self.assertNotIn("sqli", after)
        self.assertLess(len(after), len(before))
        self.assertRegex(self.text("#class-count"), r"^\d+ of \d+ shown$")

    def test_a_selected_class_is_never_hidden(self):
        self.open()
        self.open_filters()
        self.filter("prototype")
        self.assertIn("bac", self.visible_classes(), "bac is selected and part of the query")

    def test_community_terms_are_searchable(self):
        self.open()
        self.open_filters()
        for query, expected in (("__proto__", "protopollution"), ("toctou", "race"),
                                ("samesite", "csrf"), ("webshell", "upload")):
            self.filter(query)
            self.assertIn(expected, self.visible_classes(), query)

    def test_a_family_heading_shows_exactly_when_it_has_visible_rows(self):
        self.open()
        self.open_filters()
        self.filter("prototype")
        self.assertTrue(self.page.evaluate("""() => {
          const shown = el => getComputedStyle(el).display !== 'none';
          const items = [...document.querySelectorAll('#taxonomy-list .taxonomy-item')];
          return [...document.querySelectorAll('#taxonomy-list p[data-group]')].every(h =>
            shown(h) === items.some(i => shown(i) && i.dataset.group === h.dataset.group));
        }"""))

    def test_a_filter_with_no_match_says_so(self):
        self.open()
        self.open_filters()
        self.page.uncheck('input[name=category][value="bac"]')
        self.filter("zzzz-nothing")
        self.assertEqual(self.visible_classes(), [])
        self.assertTrue(self.shown("#taxonomy-empty"))


class TestTheFiltersSheet(UITestCase):
    """The settings a search rarely needs, in a modal sheet. Modal means
    modal: focus goes in, stays in, the page behind cannot be reached, and
    focus comes back to the button that opened it."""

    def background_inert(self):
        return self.page.evaluate(
            "() => ['topbar', 'querybar', 'workspace']"
            "  .map(id => document.getElementById(id).inert)")

    def assert_closed_back_on_the_toggle(self):
        self.page.wait_for_selector("#filters", state="hidden")
        self.assertFalse(self.shown("#filters-scrim"))
        self.assertEqual(self.background_inert(), [False, False, False])
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"),
                         "filters-toggle")
        self.assertEqual(self.page.get_attribute("#filters-toggle", "aria-expanded"), "false")

    def test_opening_moves_focus_in_and_makes_the_page_inert(self):
        self.open()
        self.open_filters()
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"), "filters-close")
        self.assertEqual(self.background_inert(), [True, True, True])
        self.assertEqual(self.page.get_attribute("#filters-toggle", "aria-expanded"), "true")
        self.assertEqual(self.page.get_attribute("#filters", "aria-modal"), "true")

    def test_done_closes_and_returns_focus(self):
        self.open()
        self.open_filters()
        self.page.click("#filters-done")
        self.assert_closed_back_on_the_toggle()

    def test_the_close_button_closes_and_returns_focus(self):
        self.open()
        self.open_filters()
        self.page.click("#filters-close")
        self.assert_closed_back_on_the_toggle()

    def test_escape_closes_and_returns_focus(self):
        self.open()
        self.open_filters()
        self.page.keyboard.press("Escape")
        self.assert_closed_back_on_the_toggle()

    def test_clicking_the_scrim_closes_and_returns_focus(self):
        self.open()
        self.open_filters()
        self.page.mouse.click(60, 500)
        self.assert_closed_back_on_the_toggle()

    def test_tab_and_shift_tab_stay_inside_the_sheet(self):
        self.open()
        self.open_filters()
        for key in ("Tab", "Shift+Tab"):
            for _ in range(40):
                self.page.keyboard.press(key)
                self.assertTrue(
                    self.page.evaluate("() => !!document.activeElement.closest('#filters')"),
                    f"{key} let focus escape the modal sheet")

    def test_the_sheet_is_opaque_at_every_width(self):
        """The old phone drawer set position, z-index and a shadow and never
        a background, so the page read straight through the controls."""
        for width in (320, 390, 1440):
            page = self.new_page(viewport={"width": width, "height": 844})
            page.goto(self.base, wait_until="networkidle")
            self.open_filters(page)
            colour = page.eval_on_selector("#filters", "el => getComputedStyle(el).backgroundColor")
            parts = re.findall(r"[\d.]+", colour)
            alpha = float(parts[3]) if len(parts) > 3 else 1.0
            self.assertGreaterEqual(alpha, 0.99, f"at {width}px the sheet paints {colour}")

    def test_the_sheet_fits_a_phone(self):
        page = self.new_page(viewport={"width": 320, "height": 640})
        page.goto(self.base, wait_until="networkidle")
        self.open_filters(page)
        box = page.eval_on_selector("#filters", "el => el.getBoundingClientRect().toJSON()")
        self.assertLessEqual(box["right"], 320.5)
        self.assertGreaterEqual(box["left"], -0.5)
        self.assertTrue(page.locator("#filters-done").is_visible(),
                        "Done must be reachable without scrolling the sheet")


class TestTheFiltersButtonStatesItsSettings(UITestCase):
    """Folding settings away is only honest if they stay on screen: with
    nothing saying so, a query could run against OSV's ~220MB npm export.
    The More filters button names every setting that is not the default."""

    def value(self):
        return self.text("#filters-value")

    def test_the_defaults_say_nothing(self):
        self.open()
        self.assertEqual(self.value(), "")

    def test_each_non_default_setting_is_named(self):
        self.open()
        self.open_filters()
        self.page.check("input[name=source][value=nvd]")
        self.page.select_option("#max_results", "25")
        self.page.select_option("#published", "30d")
        self.page.select_option("#type", "unreviewed")
        self.page.uncheck("#include_extended")
        self.close_filters()
        self.assertEqual(
            self.value(),
            "(GHSA + NVD, last 30 days, 25 results, unreviewed, core CWEs only)")

    def test_no_source_at_all_is_named(self):
        self.open()
        self.open_filters()
        self.page.uncheck("input[name=source][value=ghsa]")
        self.close_filters()
        self.assertEqual(self.value(), "(no source)")

    def test_replaying_a_saved_search_rewrites_the_button(self):
        """applyState() writes .value and .checked, which fire no change
        event, so the button would otherwise describe the query the replay
        just replaced."""
        self.open()
        self.open_filters()
        self.page.select_option("#max_results", "25")
        self.close_filters()
        self.search_and_wait()
        self.page.goto(self.base, wait_until="networkidle")   # home: the register
        self.open_filters()
        self.page.check("input[name=source][value=nvd]")
        self.page.select_option("#max_results", "200")
        self.close_filters()
        self.assertEqual(self.value(), "(GHSA + NVD, 200 results)")
        self.page.click("#history-list .history-run")
        self.page.wait_for_selector("#results .row")
        self.assertEqual(self.value(), "(25 results)")

    def test_the_osv_re_download_is_named_and_lasts_one_search(self):
        """It is a ~220MB request for npm. It turns itself off after the
        search it was ticked for, and says so on the button while on."""
        self.open()
        self.open_filters()
        self.page.check("#refresh_osv")
        self.close_filters()
        self.assertIn("OSV re-download", self.value())
        self.search_and_wait()
        self.assertTrue(self.searches[0]["refresh_osv"])
        self.assertFalse(self.page.is_checked("#refresh_osv"))
        self.assertNotIn("OSV re-download", self.value())
        self.search_again()
        self.assertEqual(len(self.searches), 2)
        self.assertFalse(self.searches[1]["refresh_osv"])


class TestSearch(UITestCase):
    def test_no_bug_class_is_refused_with_a_toast_and_no_request(self):
        self.open()
        self.page.click('#selected-chips .chip-x[data-drop-class="bac"]')
        self.page.click("#search-btn")
        self.wait_for_toast("Pick a bug class or a CWE first")
        self.assertEqual(self.searches, [])
        self.assertEqual(self.page.eval_on_selector("#workspace", "el => el.dataset.view"),
                         "browse", "a refused query never ran, so the page is still browsing")

    def test_no_source_is_refused_with_a_toast_and_no_request(self):
        self.open()
        self.open_filters()
        self.page.uncheck("input[name=source][value=ghsa]")
        self.close_filters()
        self.page.click("#search-btn")
        self.wait_for_toast("Choose at least one source under More filters")
        self.assertEqual(self.searches, [])
        self.assertEqual(self.page.eval_on_selector("#workspace", "el => el.dataset.view"),
                         "browse")

    def test_the_query_on_screen_is_the_query_sent(self):
        self.open()
        self.page.select_option("#ecosystem", "npm")
        self.page.select_option("#severity", "high")
        self.page.select_option("#affects_pick", index=1)
        package = self.page.input_value("#affects_pick")
        self.search_and_wait()
        sent = self.searches[0]
        self.assertEqual((sent["ecosystem"], sent["severity"], sent["affects"]),
                         ("npm", "high", package))
        self.assertEqual(sent["sources"], ["ghsa"])
        self.assertEqual(sent["max_results"], 100)

    def test_rows_render_severity_id_package_and_date(self):
        self.open()
        self.search_and_wait()
        rows = self.page.eval_on_selector_all("#results .row", """els => els.map(r => ({
          role: r.getAttribute('role'), id: r.dataset.id,
          sev: r.querySelector('.sev').textContent.trim(),
          sevBand: r.dataset.sev,
          ghsa: r.querySelector('.row-id').textContent.trim(),
          title: r.querySelector('.row-title').textContent.trim(),
          date: r.querySelector('time').textContent.trim(),
          fix: r.querySelector('.row-meta').textContent.replace(/\\s+/g, ' '),
        }))""")
        self.assertEqual([r["id"] for r in rows], ["GHSA-0", "GHSA-1", "GHSA-2", "GHSA-3"])
        first = rows[0]
        self.assertEqual(first["role"], "option")
        self.assertEqual((first["sev"], first["sevBand"]), ("critical", "critical"))
        self.assertEqual(first["ghsa"], "GHSA-0")
        self.assertEqual(first["title"], "advisory 0")
        self.assertEqual(first["date"], "2026-01-01")
        self.assertIn("org.example:lib0 → 1.2.0", first["fix"])
        self.assertIn("4 advisories", self.text("#summary"))

    def test_the_first_row_is_selected_and_the_detail_shows_it(self):
        self.open()
        self.search_and_wait()
        self.assertEqual(self.selected_row(), ["GHSA-0"])
        self.assertEqual(self.page.get_attribute("#results .row >> nth=0", "tabindex"), "0")
        self.assertEqual(self.page.get_attribute("#results .row >> nth=1", "tabindex"), "-1")
        self.assertEqual(self.detail_id(), "GHSA-0")

    def test_the_detail_shows_the_description_packages_and_safe_references(self):
        self.open()
        self.search_and_wait()
        detail = self.page.evaluate("""() => {
          const d = document.querySelector('#detail');
          return {
            title: d.querySelector('h2').textContent.trim(),
            text: d.textContent.replace(/\\s+/g, ' '),
            packages: [...d.querySelectorAll('.pkg-table tbody tr')]
              .map(tr => [...tr.cells].map(td => td.textContent.trim())),
            hrefs: [...d.querySelectorAll('.refs a')].map(a => a.getAttribute('href')),
            cve: d.querySelector('a[href*="nvd.nist.gov"]')?.textContent.trim(),
          };
        }""")
        self.assertEqual(detail["title"], "advisory 0")
        self.assertIn("The full description of advisory 0.", detail["text"])
        self.assertIn("Authorization Bypass", detail["text"])
        self.assertEqual(detail["packages"], [["maven org.example:lib0", "< 1.2.0", "1.2.0"]])
        self.assertEqual(detail["cve"], "CVE-2026-0")
        self.assertIn("https://example.test/ref", detail["hrefs"])
        for href in detail["hrefs"]:
            self.assertTrue(href == "#" or href.startswith(("http://", "https://")),
                            f"a reference became a {href!r} link")

    def test_missing_epss_is_not_rendered_as_a_measured_zero(self):
        """Number(null) is 0 and finite; it once printed 0.00% for a CVE
        with no EPSS data at all."""
        self.open(records=[
            _advisory(0, epss_percentage=None, epss_percentile=None),
            _advisory(1, epss_percentage=0.5, epss_percentile=0.9),
        ])
        self.search_and_wait()
        first = self.page.text_content("#detail .facts") or ""
        self.assertIn("no data", first)
        self.assertNotIn("0.00%", first)
        self.page.click('#results .row[data-id="GHSA-1"]')
        second = self.page.text_content("#detail .facts") or ""
        self.assertIn("50.00% chance of exploitation in 30 days", second)
        self.assertIn("higher than 90% of CVEs", second)

    def test_a_refused_search_keeps_the_previous_results(self):
        """Validating after the results were cleared once left a spinner up
        while export still acted on the old, invisible rows."""
        self.open()
        self.search_and_wait()
        self.open_filters()
        self.page.uncheck("input[name=source][value=ghsa]")
        self.close_filters()
        self.page.click("#search-btn")
        self.wait_for_toast("Choose at least one source")
        self.assertEqual(self.page.locator("#results .spinner").count(), 0)
        self.assertEqual(self.page.locator("#results .row").count(), 4)

    def test_a_failed_search_says_why_in_place(self):
        self.tolerated_errors.append("502")
        self.route(classify=False)
        self.page.unroute("**/api/search")
        self.page.route("**/api/search", lambda route: route.fulfill(
            status=502, content_type="application/json",
            body='{"error": "GHSA is unreachable"}'))
        self.page.goto(self.base, wait_until="networkidle")
        self.page.click("#search-btn")
        self.page.wait_for_selector("#results .notice")
        self.assertIn("GHSA is unreachable", self.text("#results .notice"))
        self.assertEqual(self.text("#summary"), "The search failed.")
        self.assertTrue(self.page.is_disabled("#ai-btn"))


class TestMovingThroughResults(UITestCase):
    def test_j_and_k_move_the_selection_and_the_detail_follows(self):
        self.open()
        self.search_and_wait()
        self.page.keyboard.press("j")
        self.assertEqual(self.selected_row(), ["GHSA-1"])
        self.assertEqual(self.detail_id(), "GHSA-1")
        self.page.keyboard.press("j")
        self.page.keyboard.press("k")
        self.assertEqual(self.selected_row(), ["GHSA-1"])
        self.assertEqual(self.detail_id(), "GHSA-1")
        self.assertEqual(self.page.evaluate("() => document.activeElement.dataset.id"), "GHSA-1",
                         "the selected row takes focus, so arrows work next")

    def test_arrows_home_and_end_move_the_selection_inside_the_list(self):
        self.open()
        self.search_and_wait()
        self.page.focus('#results .row[aria-selected="true"]')
        self.page.keyboard.press("ArrowDown")
        self.assertEqual(self.selected_row(), ["GHSA-1"])
        self.page.keyboard.press("End")
        self.assertEqual(self.selected_row(), ["GHSA-3"])
        self.assertEqual(self.detail_id(), "GHSA-3")
        self.page.keyboard.press("ArrowDown")
        self.assertEqual(self.selected_row(), ["GHSA-3"], "the last row stays selected")
        self.page.keyboard.press("Home")
        self.assertEqual(self.selected_row(), ["GHSA-0"])
        self.page.keyboard.press("ArrowUp")
        self.assertEqual(self.selected_row(), ["GHSA-0"])
        roving = self.page.eval_on_selector_all(
            "#results .row", "els => els.map(e => e.getAttribute('tabindex'))")
        self.assertEqual(roving, ["0", "-1", "-1", "-1"], "one tab stop in the list")

    def test_enter_on_a_row_moves_focus_into_the_detail(self):
        self.open()
        self.search_and_wait()
        self.page.focus('#results .row[aria-selected="true"]')
        self.page.keyboard.press("ArrowDown")
        self.page.keyboard.press("Enter")
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"), "detail")
        self.assertEqual(self.detail_id(), "GHSA-1")

    def test_clicking_a_row_selects_it(self):
        self.open()
        self.search_and_wait()
        self.page.click('#results .row[data-id="GHSA-2"]')
        self.assertEqual(self.selected_row(), ["GHSA-2"])
        self.assertEqual(self.detail_id(), "GHSA-2")
        self.assertTrue(self.shown("#detail"), "beside the list on a wide screen")
        self.assertIsNone(self.page.get_attribute("#detail", "data-open"),
                          "a wide screen does not open the detail as a sheet")

    def test_a_resort_keeps_the_selected_advisory_selected(self):
        """A re-sort rebuilds every row. The advisory being read must stay
        the selected one, wherever it moved to."""
        records = [_advisory(i) for i in range(12)]
        self.open(records=records)
        self.search_and_wait()
        self.page.click('#results .row[data-id="GHSA-7"]')
        self.open_filters()
        self.page.select_option("#sort", "cve_id")
        self.close_filters()
        self.assertEqual(self.selected_row(), ["GHSA-7"])
        self.assertEqual(self.detail_id(), "GHSA-7")
        self.assertIn("highest CVE ID first", self.text("#summary"))
        order = self.page.eval_on_selector_all("#results .row", "els => els.map(e => e.dataset.id)")
        self.assertEqual(order[:3], ["GHSA-11", "GHSA-10", "GHSA-9"], "CVE ids sort numerically")


    def test_the_register_is_a_round_trip_from_the_results(self):
        """After a search the register came back only through the wordmark,
        which reloads the page and drops the results on screen."""
        self.open()
        self.search_and_wait()
        self.page.keyboard.press("j")
        self.page.click("#browse-btn")
        self.assertTrue(self.shown("#browse"))
        self.assertFalse(self.shown("#results-view"))
        self.assertEqual(self.text("#results-back"), "Back to the 4 results")
        self.assertEqual(self.page.evaluate("() => document.activeElement.id"), "results-back")
        self.page.click("#results-back")
        self.assertTrue(self.shown("#results-view"))
        self.assertFalse(self.shown("#results-back"))
        self.assertEqual(self.selected_row(), ["GHSA-1"], "the selection came back too")
        self.assertEqual(self.page.evaluate("() => document.activeElement.dataset.id"), "GHSA-1")


class TestTheDetailSheetOnAPhone(UITestCase):
    """Below 72rem the detail is a full-screen sheet over the list."""

    def phone(self):
        page = self.new_page(viewport={"width": 390, "height": 844})
        self.route(page=page)
        page.goto(self.base, wait_until="networkidle")
        self.search_and_wait(page)
        return page

    def is_open(self, page):
        return page.get_attribute("#detail", "data-open") == "true"

    def test_the_detail_is_not_on_screen_until_a_row_is_opened(self):
        page = self.phone()
        self.assertFalse(self.shown("#detail", page))

    def test_clicking_a_row_opens_the_sheet_over_the_list(self):
        page = self.phone()
        page.click('#results .row[data-id="GHSA-2"]')
        self.assertTrue(self.is_open(page))
        box = page.eval_on_selector("#detail", "el => el.getBoundingClientRect().toJSON()")
        self.assertEqual((round(box["left"]), round(box["top"]), round(box["width"])), (0, 0, 390))
        self.assertGreaterEqual(box["height"], 843)
        self.assertEqual(page.evaluate("() => document.activeElement.id"), "detail")
        self.assertEqual(page.eval_on_selector("#detail article", "el => el.dataset.id"), "GHSA-2")
        self.assertTrue(page.locator("[data-close-detail]").is_visible())

    def test_back_to_results_closes_the_sheet_and_returns_to_the_row(self):
        page = self.phone()
        page.click('#results .row[data-id="GHSA-2"]')
        page.click("[data-close-detail]")
        self.assertFalse(self.is_open(page))
        self.assertFalse(self.shown("#detail", page))
        self.assertEqual(page.evaluate("() => document.activeElement.dataset.id"), "GHSA-2")

    def test_escape_closes_the_sheet_and_returns_to_the_row(self):
        page = self.phone()
        page.click('#results .row[data-id="GHSA-1"]')
        page.keyboard.press("Escape")
        self.assertFalse(self.is_open(page))
        self.assertEqual(page.evaluate("() => document.activeElement.dataset.id"), "GHSA-1")

    def test_ids_are_never_broken_across_lines(self):
        """"CWE-639" once broke after its hyphen in the Weakness list, where
        the row shrank the id to make room for the name beside it."""
        page = self.phone()
        page.click('#results .row[data-id="GHSA-1"]')
        broken = page.evaluate("""() => [...document.querySelectorAll('#detail .font-mono')]
          .filter(el => /^(CWE|CVE|GHSA)-/.test(el.textContent.trim()))
          .filter(el => {
            const range = document.createRange();
            range.selectNodeContents(el);
            const tops = new Set([...range.getClientRects()].map(r => Math.round(r.top)));
            return tops.size > 1;
          })
          .map(el => el.textContent.trim())""")
        self.assertEqual(broken, [])

    def test_what_the_sheet_covers_cannot_take_focus(self):
        """A full-screen sheet with the list still focusable under it sent
        Tab to rows nobody could see."""
        page = self.phone()
        page.click('#results .row[data-id="GHSA-1"]')
        covered = ("() => ['#topbar', '#querybar', '#results-view > section']"
                   ".map(s => document.querySelector(s).inert)")
        self.assertEqual(page.evaluate(covered), [True, True, True])
        for _ in range(15):
            page.keyboard.press("Tab")
            self.assertFalse(
                page.evaluate("() => !!document.activeElement.closest('#results, #querybar, #topbar')"),
                "Tab reached a control under the detail sheet")
        page.keyboard.press("Escape")
        self.assertEqual(page.evaluate(covered), [False, False, False])


class TestEverySpendAsksFirst(UITestCase):
    """Every AI pass names its cost before it runs: advisories x bug
    classes = calls. Cancel spends nothing."""

    def test_classify_states_the_arithmetic_before_spending(self):
        self.open(records=[_advisory(i) for i in range(5)])
        self.click_class("xss")
        self.click_class("ssrf")
        self.search_and_wait()
        self.assertEqual(self.text("#ai-btn"), "Classify 5 with AI")
        self.page.click("#ai-btn")
        said = self.spend_dialog()
        self.assertEqual(said["body"], "5 advisories × 3 bug classes = about 15 AI calls.")
        self.assertEqual(said["confirm"], "Classify (15 calls)")
        self.answer_spend(False)

    def test_cancel_spends_nothing(self):
        self.open()
        self.search_and_wait()
        self.page.click("#ai-btn")
        self.spend_dialog()
        self.answer_spend(False)
        self.page.wait_for_timeout(300)
        self.assertEqual(self.classifies, [], "cancelling must not spend budget")
        self.assertEqual(self.provider.call_count, 0, "nor reach the provider")
        self.assertEqual(self.page.locator("#results .verdict-mark").count(), 0)
        self.assertFalse(self.page.is_disabled("#ai-btn"))

    def test_escape_on_the_dialog_is_a_cancel(self):
        self.open()
        self.search_and_wait()
        self.page.click("#ai-btn")
        self.spend_dialog()
        self.page.keyboard.press("Escape")
        self.page.wait_for_selector("#spend-dialog", state="hidden")
        self.page.wait_for_timeout(300)
        self.assertEqual(self.classifies, [])

    def test_the_dialog_opens_on_cancel_not_on_spend(self):
        """Enter straight after the click must not be the expensive answer."""
        self.open()
        self.search_and_wait()
        self.page.click("#ai-btn")
        self.spend_dialog()
        self.assertEqual(self.page.evaluate("() => document.activeElement.value"), "cancel")

    def test_confirm_classifies_and_verdicts_render_in_rows_and_detail(self):
        self.open(is_match=_even_ids_match)
        self.search_and_wait()
        self.classify_all()
        self.assertEqual(len(self.classifies), 1)
        self.assertEqual(self.classifies[0]["categories"], ["bac"])
        self.assertEqual(sorted(self.classifies[0]["advisory_ids"]),
                         ["GHSA-0", "GHSA-1", "GHSA-2", "GHSA-3"])
        marks = self.page.eval_on_selector_all("#results .row", """els => els.map(r => [
          r.dataset.id, r.querySelector('.verdict-mark')?.textContent.trim()])""")
        self.assertEqual(marks, [["GHSA-0", "Confirmed 90%"], ["GHSA-2", "Confirmed 90%"],
                                 ["GHSA-1", "Not a match 90%"], ["GHSA-3", "Not a match 90%"]],
                         "confirmed rows rise to the top, each marked")
        self.assertEqual(self.text("#detail .verdict-state"), "Confirmed match")
        self.page.click('#results .row[data-id="GHSA-1"]')
        self.assertEqual(self.text("#detail .verdict-state"), "Not a match")
        self.assertIn("Classified: 2 confirmed", self.toasts())
        self.assertEqual(self.text("#ai-btn"), "Classify with AI", "nothing is left to classify")

    def test_confirmed_only_asks_first_and_reverts_on_cancel(self):
        self.open()
        self.search_and_wait()
        self.page.check("#only_match")
        self.assertIn("4 advisories × 1 bug class", self.spend_dialog()["body"])
        self.answer_spend(False)
        self.page.wait_for_timeout(300)
        self.assertEqual(self.classifies, [])
        self.assertFalse(self.page.is_checked("#only_match"))
        self.assertEqual(self.page.locator("#results .row").count(), 4)

    def test_confirmed_only_confirmed_classifies_then_filters(self):
        self.open(is_match=_even_ids_match)
        self.search_and_wait()
        self.page.check("#only_match")
        self.spend_dialog()
        self.answer_spend(True)
        self.page.wait_for_function("() => document.querySelectorAll('#results .row').length === 2")
        self.assertTrue(self.page.is_checked("#only_match"))
        self.assertIn("2 of 4", self.text("#summary"))

    def test_confirmed_only_on_classified_rows_spends_nothing_and_asks_nothing(self):
        self.open(is_match=_even_ids_match)
        self.search_and_wait()
        self.classify_all()
        self.page.check("#only_match")
        self.page.wait_for_function("() => document.querySelectorAll('#results .row').length === 2")
        self.assertFalse(self.shown("#spend-dialog"))
        self.assertEqual(len(self.classifies), 1)


    def test_a_retry_asks_first_and_cancel_spends_nothing(self):
        """Retry used to spend without asking -- and after the classes
        change it scores the failed rows against a question nobody
        confirmed."""
        records = [_advisory(i) for i in range(3)]
        self.route(records=records, classify=False)

        def on_classify(route):
            payload = json.loads(route.request.post_data or "{}")
            self.classifies.append(payload)
            verdicts = {advisory_id: {"error": "upstream refused", "has_errors": True}
                        for advisory_id in payload.get("advisory_ids", [])}
            route.fulfill(status=200, content_type="application/json",
                          body=json.dumps({"categories": payload.get("categories", []),
                                           "by_category": {}, "missing": [],
                                           "verdicts": verdicts}))
        self.page.route("**/api/ai/classify", on_classify)
        self.page.goto(self.base, wait_until="networkidle")
        self.search_and_wait()
        self.classify_all()
        before = len(self.classifies)
        for opener in ("#retry-btn", "#detail [data-retry]"):
            with self.subTest(opener=opener):
                self.page.click(opener)
                said = self.spend_dialog()
                self.assertIn("about", said["body"])
                self.answer_spend(False)
                self.page.wait_for_timeout(200)
                self.assertEqual(len(self.classifies), before, f"{opener} spent after Cancel")


class TestAFailedPass(UITestCase):
    def open_failing(self):
        self.tolerated_errors.append("500 (Internal Server Error)")
        self.open(classify=False)
        self.page.route("**/api/ai/classify", lambda route: route.fulfill(
            status=500, content_type="application/json",
            body='{"error": "AI quota exhausted"}'))

    def test_a_failed_pass_restores_the_raw_queue(self):
        self.open_failing()
        self.search_and_wait()
        self.page.check("#only_match")
        self.spend_dialog()
        self.answer_spend(True)
        self.wait_for_toast("The AI pass failed")
        self.assertFalse(self.page.is_checked("#only_match"))
        self.assertEqual(self.page.locator("#results .row").count(), 4)
        self.assertFalse(self.page.is_disabled("#ai-btn"), "the button comes back")

    def test_a_failed_pass_is_not_recorded_as_zero_confirmed(self):
        """"0 confirmed" in history reads as "nothing here is vulnerable"."""
        self.open_failing()
        self.search_and_wait()
        self.page.click("#ai-btn")
        self.spend_dialog()
        self.answer_spend(True)
        self.wait_for_toast("AI quota exhausted")
        self.page.goto(self.base, wait_until="networkidle")
        self.assertEqual(self.history_rows(), 1)
        self.assertEqual(self.page.locator("#history-list .history-matches").count(), 0)

    def test_a_completed_pass_with_no_matches_is_recorded(self):
        """The other half: a real zero is a fact worth keeping."""
        self.open(is_match=False)
        self.search_and_wait()
        self.classify_all()
        self.page.goto(self.base, wait_until="networkidle")
        self.assertEqual(self.text("#history-list .history-matches"), "0 confirmed")


class TestVerdictsFollowTheQuery(UITestCase):
    def test_changing_the_classes_marks_verdicts_stale_and_blocks_the_filter(self):
        self.open()
        self.search_and_wait()
        self.classify_all()
        self.assertFalse(self.shown("#stale-banner"))
        self.tick_class("bac", on=False)
        self.tick_class("xss")
        self.assertTrue(self.shown("#stale-banner"), "stale verdicts were not flagged")
        self.assertIn("Broken Access Control", self.text("#stale-banner"))
        self.assertTrue(self.page.is_disabled("#only_match"))

    def test_the_classify_button_counts_what_the_new_question_needs(self):
        self.open()
        self.search_and_wait()
        self.classify_all()
        self.tick_class("xss")
        self.assertEqual(self.text("#ai-btn"), "Classify 4 with AI")
        self.page.click("#ai-btn")
        self.assertEqual(self.spend_dialog()["body"],
                         "4 advisories × 2 bug classes = about 8 AI calls.")
        self.answer_spend(True)
        self.wait_for_toast("Classified")
        self.assertFalse(self.shown("#stale-banner"))
        self.assertFalse(self.page.is_disabled("#only_match"))

    def test_a_partial_rescore_does_not_clear_the_stale_banner(self):
        """Staleness used to be one global flag. Score everything against
        BAC, switch the class, retry the one advisory that errored -- the
        flag became the new class and the banner vanished, re-enabling
        "Confirmed only" while every other verdict still answered "is this
        BAC?". Staleness is per verdict now."""
        records = [_advisory(i) for i in range(3)]
        self.route(records=records, classify=False)

        def on_classify(route):
            payload = json.loads(route.request.post_data or "{}")
            self.classifies.append(payload)
            categories = payload.get("categories", [])
            verdicts = {
                advisory_id: ({"error": "upstream refused", "has_errors": True}
                              if advisory_id == records[0]["advisory_id"]
                              else _verdict(categories))
                for advisory_id in payload.get("advisory_ids", [])}
            route.fulfill(status=200, content_type="application/json",
                          body=json.dumps({"categories": categories, "by_category": {},
                                           "missing": [], "verdicts": verdicts}))
        self.page.route("**/api/ai/classify", on_classify)
        self.page.goto(self.base, wait_until="networkidle")
        self.search_and_wait()
        self.classify_all()
        self.assertFalse(self.shown("#stale-banner"))
        self.assertEqual(self.text("#retry-btn"), "Retry 1 failed")

        self.tick_class("xss")
        self.assertTrue(self.shown("#stale-banner"))
        before = len(self.classifies)
        self.mark_toasts()
        self.page.click("#retry-btn")
        # A retry is a spend: it asks first, with the count.
        self.page.wait_for_selector("#spend-dialog[open]")
        self.assertIn("1 advisory", self.text("#spend-body"))
        self.page.click("#spend-confirm")
        self.wait_for_toast("still failing")
        self.assertEqual(len(self.classifies), before + 1)
        self.assertEqual(self.classifies[-1]["advisory_ids"], [records[0]["advisory_id"]],
                         "retry re-scores only the failed advisory")
        self.assertTrue(self.shown("#stale-banner"),
                        "a one-row rescore cleared the banner for rows still scored "
                        "against the previous selection")
        self.assertTrue(self.page.is_disabled("#only_match"))

    def test_the_summary_reports_the_visible_count(self):
        self.open(is_match=False)
        self.search_and_wait()
        self.assertIn("4 advisories", self.text("#summary"))
        self.classify_all()
        self.page.check("#only_match")
        self.page.wait_for_function("() => !document.querySelector('#results .row')")
        self.assertIn("0 of 4 shown", self.text("#summary"))
        self.assertIn("hidden by “Confirmed only”", self.text("#results"))

    def test_retrying_from_the_detail_keeps_focus_in_the_detail(self):
        """The detail is rebuilt when the retry lands. A keyboard user who
        pressed Retry there lost focus to <body> and started Tabbing from
        the top of the document again."""
        records = [_advisory(i) for i in range(3)]
        self.route(records=records, classify=False)

        def on_classify(route):
            payload = json.loads(route.request.post_data or "{}")
            self.classifies.append(payload)
            verdicts = {advisory_id: {"error": "upstream refused", "has_errors": True}
                        for advisory_id in payload.get("advisory_ids", [])}
            route.fulfill(status=200, content_type="application/json",
                          body=json.dumps({"categories": payload.get("categories", []),
                                           "by_category": {}, "missing": [],
                                           "verdicts": verdicts}))
        self.page.route("**/api/ai/classify", on_classify)
        self.page.goto(self.base, wait_until="networkidle")
        self.search_and_wait()
        self.classify_all()
        self.page.focus("#detail [data-retry]")
        before = len(self.classifies)
        self.page.keyboard.press("Enter")
        self.page.wait_for_selector("#spend-dialog[open]")
        # The retry runs after the dialog closes, asynchronously: wait for
        # its request, or the button still reads "Retry" from before it.
        with self.page.expect_response("**/api/ai/classify"):
            self.page.click("#spend-confirm")
        # 'Retrying…' while the request runs; 'Retry' again once the pane
        # has been rebuilt around the new (still failing) verdict.
        self.page.wait_for_function(
            "() => document.querySelector('#detail [data-retry]')?.textContent.trim() === 'Retry'")
        self.assertEqual(len(self.classifies), before + 1)
        self.assertTrue(
            self.page.evaluate("() => !!document.activeElement.closest('#detail')"),
            "focus fell out of the detail when it was rebuilt")


class TestSearchAndClassify(UITestCase):
    """"Search and classify with AI" used to spend up to 500 calls on one
    click. It searches, then asks with the number, then classifies, then
    shows only what the AI confirmed."""

    ai_configured = True

    def test_it_asks_before_classifying_and_ends_on_confirmed_matches(self):
        self.open(is_match=_even_ids_match)
        self.page.click("#auto-btn")
        said = self.spend_dialog()
        self.assertEqual(len(self.searches), 1, "the search runs first and is free")
        self.assertEqual(self.classifies, [], "nothing is classified before the answer")
        self.assertEqual(said["body"], "4 advisories × 1 bug class = about 4 AI calls.")
        self.answer_spend(True)
        self.page.wait_for_function("() => document.querySelectorAll('#results .row').length === 2")
        self.assertTrue(self.page.is_checked("#only_match"))
        self.assertEqual(self.page.eval_on_selector_all(
            "#results .row", "els => els.map(e => e.dataset.id)"), ["GHSA-0", "GHSA-2"])
        self.assertEqual(len(self.classifies), 1)

    def test_cancel_shows_the_results_unclassified_and_spends_nothing(self):
        self.open()
        self.page.click("#auto-btn")
        self.spend_dialog()
        self.answer_spend(False)
        self.wait_for_toast("Showing the results unclassified")
        self.assertEqual(self.classifies, [])
        self.assertFalse(self.page.is_checked("#only_match"))
        self.assertEqual(self.page.locator("#results .row").count(), 4)

    def test_it_picks_sources_for_this_run_only(self):
        """GHSA has the CWE-tagged advisories; OSV's untagged records are
        the ones only the AI can catch. The user's own choice stays put."""
        self.open()
        self.page.click("#auto-btn")
        self.spend_dialog()
        self.answer_spend(False)
        self.assertEqual(sorted(self.searches[0]["sources"]), ["ghsa", "osv-native"])
        self.assertTrue(any("your sources are unchanged" in t for t in self.toasts()))
        self.open_filters()
        checked = self.page.eval_on_selector_all(
            "input[name=source]:checked", "els => els.map(e => e.value)")
        self.assertEqual(checked, ["ghsa"])

    def test_the_status_says_ai_is_ready(self):
        self.open()
        self.assertEqual(self.text("#ai-test-state"), "ready")


class TestSearchAndClassifyWithoutAI(UITestCase):
    def test_without_a_provider_it_searches_and_says_why_it_stopped(self):
        self.open()
        self.page.click("#auto-btn")
        self.wait_for_toast("AI is not configured")
        self.assertEqual(len(self.searches), 1)
        self.assertFalse(self.shown("#spend-dialog"))
        self.assertEqual(self.classifies, [])
        self.assertEqual(self.text("#ai-test-state"), "not configured")


class TestExport(UITestCase):
    def export(self, fmt):
        self.page.click("#export-btn")
        with self.page.expect_download() as info:
            self.page.click(f'.export-menu [data-fmt="{fmt}"]')
        download = info.value
        path = download.path()
        assert path is not None
        with open(path, encoding="utf-8-sig") as handle:
            return download.suggested_filename, handle.read()

    def test_csv_carries_every_row_shown(self):
        self.open(records=[_advisory(0, kev=True), _advisory(1), _advisory(2, kev=False)])
        self.search_and_wait()
        name, text = self.export("csv")
        self.assertRegex(name, r"^vulnerability-advisories-[\d-]+\.csv$")
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual([r["advisory_id"] for r in rows], ["GHSA-0", "GHSA-1", "GHSA-2"])
        self.assertEqual([r["kev"] for r in rows], ["yes", "", "no"],
                         "no KEV data is blank, not a claimed 'no'")
        self.assertEqual(rows[0]["packages"], "maven:org.example:lib0@1.2.0")
        self.assertTrue(any("Exported 3 rows as CSV" in t for t in self.toasts()))
        self.assertFalse(self.page.eval_on_selector(".export-menu", "el => el.open"),
                         "the menu closes after a pick")

    def test_json_carries_full_records_with_verdicts(self):
        self.open(is_match=_even_ids_match)
        self.search_and_wait()
        self.classify_all()
        name, text = self.export("json")
        self.assertRegex(name, r"\.json$")
        data = json.loads(text)
        self.assertEqual(len(data), 4)
        self.assertEqual(data[0]["advisory_id"], "GHSA-0")
        self.assertEqual(data[0]["description"], "The full description of advisory 0.")
        self.assertEqual(data[0]["ai"]["scored_categories"], ["bac"])

    def test_csv_of_confirmed_matches_carries_only_those(self):
        self.open(is_match=_even_ids_match)
        self.search_and_wait()
        self.classify_all()
        _, text = self.export("csv-matches")
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertEqual(sorted(r["advisory_id"] for r in rows), ["GHSA-0", "GHSA-2"])
        self.assertEqual({r["ai_match"] for r in rows}, {"yes"})

    def test_a_spreadsheet_formula_in_a_title_is_neutralised(self):
        self.open(records=[_advisory(0, summary="=HYPERLINK(\"http://x\")")])
        self.search_and_wait()
        _, text = self.export("csv")
        rows = list(csv.DictReader(io.StringIO(text)))
        self.assertTrue(rows[0]["summary"].startswith("'="))

    def test_export_is_not_offered_before_there_is_anything_to_export(self):
        self.open(records=[])
        self.page.click("#search-btn")
        self.page.wait_for_selector("#results >> text=No advisories matched")
        self.assertEqual(self.page.get_attribute("#export-btn", "aria-disabled"), "true")
        self.page.click("#export-btn")
        self.assertFalse(self.page.eval_on_selector(".export-menu", "el => el.open"))


class TestRecentSearches(UITestCase):
    def go_home(self):
        self.page.goto(self.base, wait_until="networkidle")

    def test_a_search_is_listed_on_the_opening_screen(self):
        self.open()
        self.assertFalse(self.shown("#history-section"), "no history, no section")
        self.search_and_wait()
        self.go_home()
        self.assertTrue(self.shown("#history-section"))
        label = self.text("#history-list .history-label")
        self.assertIn("Broken Access Control", label)
        self.assertIn("maven", label)
        self.assertIn("4 results", self.text("#history-list .history-meta"))

    def test_repeating_a_search_does_not_duplicate_the_entry(self):
        self.open()
        self.search_and_wait()
        self.search_again()
        self.assertEqual(len(self.searches), 2)
        self.go_home()
        self.assertEqual(self.history_rows(), 1)

    def test_entries_are_keyed_by_signature_not_position(self):
        self.open()
        self.search_and_wait()
        self.go_home()
        self.assertTrue(self.page.evaluate(
            "() => [...document.querySelectorAll('#history-list .history-run')]"
            ".every(r => r.dataset.sig && !r.dataset.index)"))

    def test_replaying_reapplies_the_stored_query(self):
        self.open()
        self.click_class("xss")
        self.search_and_wait()
        self.go_home()
        # A reload starts from the page's defaults, not the last query.
        self.assertEqual(self.selection()["boxes"], ["bac"])
        self.page.select_option("#ecosystem", "npm")
        self.page.click('#selected-chips .chip-x[data-drop-class="bac"]')
        self.assertEqual(self.selection()["boxes"], [])
        self.page.click("#history-list .history-run")
        self.page.wait_for_selector("#results .row")
        self.assertEqual(self.page.input_value("#ecosystem"), "maven")
        self.assertEqual(self.selection()["boxes"], ["bac", "xss"])
        self.assertEqual(self.searches[-1]["categories"], ["bac", "xss"])

    def test_one_entry_can_be_forgotten_and_all_of_them(self):
        self.open()
        self.search_and_wait()
        self.page.select_option("#severity", "high")
        self.search_again()
        self.go_home()
        self.assertEqual(self.history_rows(), 2)
        self.page.click("#history-list .history-drop >> nth=0")
        self.assertEqual(self.history_rows(), 1)
        self.page.click("#history-clear")
        self.assertEqual(self.history_rows(), 0)
        self.assertFalse(self.shown("#history-section"))

    def test_another_account_on_the_same_browser_does_not_see_these_searches(self):
        """History was one global localStorage key, so whoever signed in
        next on the same browser was shown the previous account's searches."""
        self.open()
        self.search_and_wait()
        self.go_home()
        self.assertEqual(self.history_rows(), 1)
        # Same context, so the same localStorage; only the account changes.
        # Cookies are cleared rather than signing out, which would end the
        # session every other test in this class starts from.
        other = "second-e2e@example.test"
        if not any(row["email"] == other for row in accounts.list_users()):
            accounts.create_user(other, E2E_PASSWORD)
        self.page.context.clear_cookies()
        self.page.goto(self.base)
        self.sign_in(self.page, email=other)
        self.page.wait_for_url(self.base)
        self.page.wait_for_load_state("networkidle")
        self.assertEqual(self.history_rows(), 0)
        self.assertFalse(self.shown("#history-section"))
        keys = self.page.evaluate(
            "() => Object.keys(localStorage).filter(k => k.startsWith('vulnsight_history'))")
        self.assertEqual(len(keys), 1, "the first account's list is still under its own key")

    def test_the_old_shared_list_is_dropped_not_inherited(self):
        """It has no owner, so it must not become whoever loads first's."""
        self.open()
        self.page.evaluate("""() => localStorage.setItem('vulnsight_history',
            JSON.stringify([{sig: 's', at: Date.now(), count: 1,
                             query: {categories: ['bac'], sources: ['ghsa']}}]))""")
        self.page.reload(wait_until="networkidle")
        self.assertIsNone(self.page.evaluate("() => localStorage.getItem('vulnsight_history')"))
        self.assertEqual(self.history_rows(), 0)


class TestSignIn(UITestCase):
    """The page is served only to a signed-in browser. These drive the real
    form from a browser with no cookie, rather than starting from the
    session every other class shares -- which is also why signing out here
    uses a session of its own."""

    # A second browser, launched on first use by restoring_browser().
    _restoring: Any = None

    def anonymous(self, browser=None):
        return self.new_page(signed_in=False, browser=browser)

    def restoring_browser(self):
        """A browser that keeps a back/forward cache.

        Playwright launches Chromium with --disable-back-forward-cache, so in
        the shared browser Back always re-requests the page and the server
        answers it -- which hides exactly the restore these tests are about.
        """
        cls = type(self)
        if cls._restoring is None:
            cls._restoring = _launch(cls.playwright,
                                     ignore_default_args=["--disable-back-forward-cache"])
            cls.addClassCleanup(cls._restoring.close)
        return cls._restoring

    def sign_out(self, page):
        page.click("#account button[type=submit]")
        page.wait_for_url(re.compile(r"/login$"))

    def test_signing_in_returns_to_the_page_that_asked(self):
        # The wrong password is answered 401, which Chrome logs.
        self.tolerated_errors.append("401")
        page = self.anonymous()
        page.goto(self.base + "?from=e2e")
        # A wrong password re-renders the form, and `next` must survive that
        # round trip in its hidden field or the user lands on "/".
        self.sign_in(page, password="not the password")
        page.wait_for_selector(".notice[role=alert]")
        self.assertEqual(self.text(".notice[role=alert]", page), "Incorrect email or password.")
        self.assertEqual(page.input_value("#login-email"), E2E_EMAIL, "the email is kept")
        self.assertEqual(page.evaluate("() => document.activeElement.id"), "login-password",
                         "focus is on the field to retype")
        page.fill("#login-password", E2E_PASSWORD)
        page.click("form button[type=submit]")
        page.wait_for_url(self.base + "?from=e2e")
        self.assertTrue(page.locator("#account button[type=submit]").is_visible())

    def test_the_signed_in_account_is_shown(self):
        self.open()
        self.assertEqual(self.text("#account span"), E2E_EMAIL)
        self.assertEqual(self.page.get_attribute("#account button", "aria-label"),
                         f"Sign out {E2E_EMAIL}")

    def test_signing_out_closes_the_page_again(self):
        page = self.anonymous()
        page.goto(self.base)
        self.sign_in(page)
        page.wait_for_url(self.base)
        self.sign_out(page)
        self.assertEqual([c for c in page.context.cookies()
                          if c.get("name") == app_module.SESSION_COOKIE], [],
                         "signing out left the session cookie in the browser")
        page.goto(self.base)
        page.wait_for_url(SIGN_IN_URL)
        self.assertTrue(page.locator("#login-password").is_visible())

    def test_back_after_signing_out_does_not_bring_the_page_back(self):
        """Back after signing out redrew the signed-in page -- results,
        verdicts, the account's email. `Cache-Control: no-store` keeps it
        out of the HTTP cache, but Chrome restores even a no-store page from
        the back/forward cache without asking the server, so the page checks
        the session itself when it is restored."""
        self.tolerated_errors.append("401")
        page = self.anonymous(self.restoring_browser())
        page.goto(self.base)
        self.sign_in(page)
        page.wait_for_url(self.base)
        page.wait_for_load_state("networkidle")
        self.sign_out(page)
        # "commit": a restored page fires pageshow, never load.
        page.go_back(wait_until="commit")
        page.wait_for_url(SIGN_IN_URL, timeout=5000)
        self.assertTrue(page.locator("#login-password").is_visible())
        self.assertEqual(page.locator("#account").count(), 0)

    def test_back_while_still_signed_in_keeps_the_page_as_it_was(self):
        """The check must not cost a signed-in user their results: a page
        restored while the session holds is shown again untouched. It also
        proves the browser above really restores pages, without which the
        sign-out test would pass on the server's redirect alone."""
        page = self.anonymous(self.restoring_browser())
        page.goto(self.base)
        self.sign_in(page)
        page.wait_for_url(self.base)
        page.wait_for_load_state("networkidle")
        page.evaluate("() => { window.__untouched = true; }")
        page.goto(self.base + "api/docs")
        page.go_back(wait_until="commit")
        page.wait_for_url(self.base, wait_until="commit")
        page.wait_for_function("() => document.documentElement.style.visibility === ''")
        # True only if this is the same document, restored -- a reload would
        # have started a fresh window.
        self.assertTrue(page.evaluate("() => window.__untouched === true"),
                        "the page was reloaded, not restored")
        self.assertTrue(page.locator("#account button[type=submit]").is_visible())

    def test_a_session_that_ends_under_the_page_restores_the_query_after_sign_in(self):
        """Expired, signed out in another tab, or revoked: the next API call
        is a 401. The page goes through sign-in and back, and the query
        that was on screen comes back with it.

        The session is really ended, not a 401 faked by a route: with the
        cookie still valid, /login would bounce the browser straight back."""
        self.tolerated_errors.append("401")
        page = self.anonymous()
        page.goto(self.base)
        self.sign_in(page)
        page.wait_for_url(self.base)
        page.wait_for_load_state("networkidle")
        self.click_class("xss", page)
        page.select_option("#severity", "high")
        cookie = next(c for c in page.context.cookies()
                      if c.get("name") == app_module.SESSION_COOKIE)
        accounts.end_session(cookie.get("value"))   # revoked elsewhere
        page.click("#search-btn")                   # unrouted: the real server
        page.wait_for_url(re.compile(r"/login\?next=%2F$"))
        self.assertTrue(page.locator("#login-password").is_visible())
        self.sign_in(page)
        page.wait_for_url(self.base)
        page.wait_for_selector(".toast:has-text('Your query is back')")
        self.assertEqual(self.selection(page)["boxes"], ["bac", "xss"])
        self.assertEqual(self.selection(page)["chips"], ["bac", "xss"])
        self.assertEqual(page.input_value("#severity"), "high")
        self.assertIsNone(page.evaluate(
            "() => sessionStorage.getItem('vulnsight_pending_query')"),
            "the parked query is used once")


class TestTheCommandBarArrivesWithTheData(UITestCase):
    """Classify, Confirmed only and Export are all dead until a result
    exists, and dead controls above the fold read as a broken page rather
    than an early one. They arrive with the results view."""

    def test_the_bar_is_not_painted_before_a_search(self):
        self.open()
        self.assertEqual(self.page.eval_on_selector("#workspace", "el => el.dataset.view"),
                         "browse")
        self.assertFalse(self.shown("#result-command"))

    def test_the_bar_arrives_with_the_results(self):
        self.open()
        self.search_and_wait()
        self.assertTrue(self.shown("#result-command"))
        self.assertFalse(self.page.is_disabled("#ai-btn"))
        self.assertFalse(self.page.is_disabled("#only_match"))
        self.assertEqual(self.page.get_attribute("#export-btn", "aria-disabled"), "false")
        self.assertFalse(self.shown("#retry-btn"), "Retry appears only when something failed")

    def test_an_empty_result_keeps_the_actions_disabled(self):
        self.open(records=[])
        self.page.click("#search-btn")
        self.page.wait_for_selector("#results >> text=No advisories matched")
        self.assertTrue(self.page.is_disabled("#ai-btn"))
        self.assertTrue(self.page.is_disabled("#only_match"))
        self.assertEqual(self.page.get_attribute("#ai-btn", "aria-describedby"),
                         "needs-search-hint")


class TestThemeAndWidths(UITestCase):
    def background(self, page=None):
        return (page or self.page).evaluate(
            "() => getComputedStyle(document.documentElement).backgroundColor")

    def test_the_theme_toggle_cycles_light_dark_system(self):
        page = self.new_page(color_scheme="dark")
        page.goto(self.base, wait_until="networkidle")
        system = self.background(page)
        seen = []
        for _ in range(3):
            page.click("#theme-toggle")
            seen.append({
                "theme": page.evaluate("() => document.documentElement.dataset.theme || ''"),
                "stored": page.evaluate("() => localStorage.getItem('theme')"),
                "label": page.get_attribute("#theme-toggle", "aria-label"),
                "background": self.background(page),
            })
        self.assertEqual([s["theme"] for s in seen], ["light", "dark", ""])
        self.assertEqual([s["stored"] for s in seen], ["light", "dark", None])
        self.assertEqual([s["label"] for s in seen], [
            "Theme: light. Switch to dark.",
            "Theme: dark. Follow the system instead.",
            "Theme: following the system. Switch to light.",
        ])
        self.assertNotEqual(seen[0]["background"], system, "light did not repaint")
        self.assertEqual(seen[1]["background"], system, "dark should match a dark system")
        self.assertEqual(seen[2]["background"], system, "system follows the OS again")

    def test_a_stored_theme_applies_before_the_first_paint(self):
        page = self.new_page(color_scheme="light")
        page.goto(self.base, wait_until="networkidle")
        light = self.background(page)
        page.evaluate("() => localStorage.setItem('theme', 'dark')")
        page.reload(wait_until="networkidle")
        self.assertEqual(page.evaluate("() => document.documentElement.dataset.theme"), "dark")
        self.assertNotEqual(self.background(page), light)
        self.assertEqual(page.get_attribute('meta[name="theme-color"]', "content"),
                         page.evaluate("() => getComputedStyle(document.documentElement)"
                                       ".getPropertyValue('--vs-ground').trim()"))

    def test_no_horizontal_scroll_at_any_width_in_either_theme(self):
        for theme in ("light", "dark"):
            for width in WIDTHS:
                page = self.new_page(viewport={"width": width, "height": 844},
                                     color_scheme=theme)
                self.route(page=page)
                page.goto(self.base, wait_until="networkidle")
                for view in ("browse", "results"):
                    if view == "results":
                        self.search_and_wait(page)
                    with self.subTest(theme=theme, width=width, view=view):
                        state = page.evaluate(
                            "() => ({sw: document.documentElement.scrollWidth, iw: innerWidth})")
                        self.assertLessEqual(state["sw"], state["iw"],
                                             f"the page scrolls sideways: {state}")
                page.close()
                self.pages.remove(page)


class TestTopbarLayoutHolds(UITestCase):
    """Only geometry catches this. The old top bar's wordmark painted under
    the status pills at phone width -- "VulnSigh" with a badge over the
    rest -- while every property-based check passed: right size, right
    string, fine contrast."""

    BOXES = """() => {
      const painted = el => {
        if (!el) return false;
        const c = getComputedStyle(el);
        if (c.display === 'none' || c.visibility === 'hidden') return false;
        const b = el.getBoundingClientRect();
        return b.width > 2 && b.height > 2;    // a visually-hidden 1px box paints nothing
      };
      const box = (name, el) => {
        const b = el.getBoundingClientRect();
        return {name, l: b.left, r: b.right, t: b.top, b: b.bottom, w: b.width};
      };
      const items = [
        ['wordmark', document.querySelector('#topbar a[href="/"] > span')],
        ['subtitle', document.querySelector('#topbar a[href="/"] > span + span')],
        ['finder', document.querySelector('#finder')],
        ...[...document.querySelectorAll('#topbar [role=group] > :not(form), #account > *')]
          .map(el => [el.id || el.textContent.trim().slice(0, 24), el]),
      ];
      return {boxes: items.filter(([, el]) => painted(el)).map(([n, el]) => box(n, el)),
              width: innerWidth};
    }"""

    def at(self, width):
        page = self.new_page(viewport={"width": width, "height": 844})
        page.goto(self.base, wait_until="networkidle")
        return page

    def test_nothing_in_the_top_bar_overlaps_at_any_width(self):
        for width in WIDTHS:
            page = self.at(width)
            state = page.evaluate(self.BOXES)
            names = [b["name"] for b in state["boxes"]]
            with self.subTest(width=width):
                # Either list being empty would make "no overlap" vacuous.
                self.assertIn("wordmark", names)
                self.assertIn("finder", names)
                self.assertIn("theme-toggle", names)
                self.assertIn("Sign out", names)
                hits = [(a["name"], c["name"])
                        for i, a in enumerate(state["boxes"])
                        for c in state["boxes"][i + 1:]
                        if a["l"] < c["r"] - 0.5 and c["l"] < a["r"] - 0.5
                        and a["t"] < c["b"] - 0.5 and c["t"] < a["b"] - 0.5]
                self.assertEqual(hits, [], f"at {width}px: {hits}")
                outside = [b["name"] for b in state["boxes"]
                           if b["l"] < -0.5 or b["r"] > state["width"] + 0.5]
                self.assertEqual(outside, [], f"at {width}px these leave the screen")

    def test_the_wordmark_is_never_clipped_where_it_is_shown(self):
        """Hidden is fine; half-painted is not. No ancestor that clips may be
        narrower than the name it holds."""
        for width in WIDTHS:
            page = self.at(width)
            clipped = page.evaluate("""() => {
              const mark = document.querySelector('#topbar a[href="/"] > span');
              const m = mark.getBoundingClientRect();
              const out = [];
              for (let n = mark.parentElement; n && n.id !== 'topbar'; n = n.parentElement) {
                const c = getComputedStyle(n);
                if (c.overflowX === 'visible' && c.overflowY === 'visible') continue;
                const b = n.getBoundingClientRect();
                if (b.left > m.left + 0.5 || b.right < m.right - 0.5) out.push(n.tagName);
              }
              return {text: mark.textContent.trim(), width: m.width, out};
            }""")
            with self.subTest(width=width):
                self.assertEqual(clipped["text"], "VulnSight")
                self.assertGreater(clipped["width"], 60)
                self.assertEqual(clipped["out"], [])

    def test_the_finder_is_wide_enough_to_read_at_every_width(self):
        """It is the command field. Squeezed beside the wordmark and Sign out
        on a 320px phone it was 56px wide: one letter of the query showed,
        and the list of matches was too narrow to read a CWE name."""
        for width in WIDTHS:
            page = self.at(width)
            page.fill("#cwe-search", "sql")
            page.wait_for_selector("#cwe-options .combo-option")
            state = page.evaluate("""() => {
              const field = document.querySelector('#cwe-search');
              const style = getComputedStyle(field);
              const pen = document.createElement('canvas').getContext('2d');
              pen.font = `${style.fontWeight} ${style.fontSize} ${style.fontFamily}`;
              return {
                field: field.getBoundingClientRect().width,
                // The field must at least show what it is for.
                needs: pen.measureText('Find a bug class or CWE').width,
                list: document.querySelector('#cwe-options').getBoundingClientRect().width,
              };
            }""")
            with self.subTest(width=width):
                self.assertGreaterEqual(state["field"], state["needs"], f"{state}")
                self.assertGreaterEqual(state["list"], 280, f"{state}")

    def test_the_finder_sits_centred_between_the_wordmark_and_the_status_line(self):
        """Left-aligned at 36rem it hugged the wordmark and left a band of
        nothing before the status line."""
        for width in (768, 1024, 1440, 1920):
            page = self.at(width)
            gaps = page.evaluate("""() => {
              const r = s => document.querySelector(s).getBoundingClientRect();
              const mark = r('#topbar a[href="/"]'), field = r('.finder-field');
              const status = r('#topbar [role=group]');
              return {left: field.left - mark.right, right: status.left - field.right, width: field.width};
            }""")
            with self.subTest(width=width):
                self.assertAlmostEqual(gaps["left"], gaps["right"], delta=1, msg=f"{gaps}")
                self.assertGreaterEqual(gaps["left"], 23.5, f"{gaps}")
                self.assertLessEqual(gaps["width"], 640.5, f"{gaps}")

    def test_the_home_link_is_announced_in_full(self):
        self.open()
        self.assertEqual(self.page.get_attribute('#topbar a[href="/"]', "aria-label"),
                         "VulnSight home")


class TestAccessibility(UITestCase):
    def test_the_page_has_exactly_one_h1(self):
        self.open()
        self.assertEqual(self.page.evaluate("() => document.querySelectorAll('h1').length"), 1)

    def test_labelled_containers_expose_their_label(self):
        """aria-label is ignored on a bare <div>: role=generic prohibits it."""
        self.open()
        self.search_and_wait()
        self.assertTrue(self.page.evaluate(
            "() => [...document.querySelectorAll('div[aria-label]')]"
            "  .every(el => el.getAttribute('role'))"))

    def test_the_result_list_is_a_listbox_with_one_selected_option(self):
        self.open()
        self.search_and_wait()
        state = self.page.evaluate("""() => {
          const list = document.querySelector('#results');
          const options = [...list.querySelectorAll('[role=option]')];
          return {role: list.getAttribute('role'), label: list.getAttribute('aria-label'),
                  options: options.length,
                  selected: options.filter(o => o.getAttribute('aria-selected') === 'true').length,
                  busy: list.getAttribute('aria-busy')};
        }""")
        self.assertEqual(state, {"role": "listbox", "label": "Advisories", "options": 4,
                                 "selected": 1, "busy": "false"})

    def test_the_skip_link_leads_to_the_results(self):
        self.open()
        self.page.keyboard.press("Tab")
        self.assertEqual(self.page.evaluate("() => document.activeElement.className"), "skip-link")
        self.assertTrue(self.page.locator(".skip-link").is_visible(),
                        "the skip link shows itself when focused")

    def test_the_spend_dialog_is_a_labelled_modal(self):
        self.open()
        self.search_and_wait()
        self.page.click("#ai-btn")
        self.spend_dialog()
        state = self.page.evaluate("""() => {
          const d = document.querySelector('#spend-dialog');
          return {modal: d.matches(':modal'), label: d.getAttribute('aria-labelledby'),
                  title: document.getElementById(d.getAttribute('aria-labelledby')).textContent};
        }""")
        self.assertEqual(state, {"modal": True, "label": "spend-title",
                                 "title": "Classify with AI?"})
        self.answer_spend(False)


class TestNothingLeaksToTheWindow(UITestCase):
    """The old static/app.js had no wrapper, so every function and every
    piece of its state was a property of `window` -- `let AI = {}` shared a
    name with the browser's own `AI` global. The bundle is an IIFE now."""

    PRIVATE = [
        "CLASSES", "CLASS_KEYS", "catalog", "Catalog", "HISTORY_KEY", "ORIGIN",
        "items", "verdicts", "selectedId", "pickedCwes", "comboMatches",
        "search", "render", "renderDetail", "renderSummary", "renderHistory",
        "selectRow", "moveSelection", "classifyAll", "classifyIds", "confirmSpend",
        "searchAndClassify", "doExport", "applyState", "formState", "pickEntry",
        "setFilters", "toast", "esc", "safeUrl", "apiPost", "trapTab", "rowHtml",
        "detailHtml", "registerHtml", "loadHistory", "stateSignature",
    ]

    def test_the_bundle_puts_nothing_on_window(self):
        self.open()
        leaked = self.page.evaluate(
            "names => names.filter(n => Object.prototype.hasOwnProperty.call(window, n))",
            self.PRIVATE)
        self.assertEqual(leaked, [])

    def test_the_boot_payload_is_the_only_thing_the_server_sets(self):
        self.open()
        boot = self.page.evaluate("() => Object.keys(window.BOOT).sort()")
        self.assertEqual(boot, ["AI_CALL_BUDGET", "AI_CONFIGURED", "CLASSES",
                                "HISTORY_SCOPE", "OSV_SUPPORTED", "POPULAR"])


class TestThePageKeepsItsPolicy(UITestCase):
    """The CSP refuses inline styles and scripts without the nonce. A
    violation is reported as a console error, which every test fails on --
    this class proves that detector works, then drives a whole session
    through it."""

    def test_the_detector_sees_a_violation(self):
        self.tolerated_errors += ["CSP violation", "Content Security Policy"]
        self.open()
        self.page.evaluate("() => document.body.setAttribute('style', 'color: red')")
        self.page.wait_for_timeout(200)
        self.assertTrue(any("CSP violation: style-src" in e for e in self.errors),
                        f"an inline style raised no violation: {self.errors}")

    def test_a_whole_session_raises_no_violation_and_no_error(self):
        self.open(is_match=_even_ids_match)
        self.page.fill("#cwe-search", "idor")
        self.page.wait_for_selector("#cwe-options .combo-option")
        self.page.keyboard.press("Enter")
        self.click_class("xss")
        self.open_filters()
        self.page.check("input[name=source][value=nvd]")
        self.close_filters()
        self.search_and_wait()
        self.page.keyboard.press("j")
        self.classify_all()
        self.page.check("#only_match")
        self.page.click("#theme-toggle")
        self.page.click("#theme-toggle")
        self.page.wait_for_timeout(300)
        self.assertEqual(self.errors, [])


class TestTheRepositoryBoard(UITestCase):
    """Which project to look at. The page has to be able to ask for it
    before a search has been run, because that is when the question is
    asked, and what it shows has to be the question the bar is set to."""

    BOARD = {
        "query": {"categories": ["bac"], "ecosystem": "any", "years": 3, "kinds": []},
        "repos": [
            {"repo": "github.com/busy/one", "url": "https://github.com/busy/one",
             "advisories": 27, "confirmed": 9, "scored": 10, "worst_severity": "critical",
             "last_published": "2026-10-21", "top_cwes": ["639", "862"],
             "advisory_ids": ["GHSA-0000-0000-0000"],
             "kind": "library", "kind_reason": 'its description says "framework"'},
            {"repo": "github.com/quiet/two", "url": "https://github.com/quiet/two",
             "advisories": 4, "confirmed": 0, "scored": 0, "worst_severity": "high",
             "last_published": None, "top_cwes": [], "advisory_ids": [],
             "kind": "unknown", "kind_reason": "nothing in the project says what it is"},
        ],
        "total_repos": 2, "total_repos_unfiltered": 2, "advisories": 31, "truncated": False,
        "built_at": 1800000000.0, "age_hours": 3.0, "cached": True, "warnings": [],
    }

    def route_board(self, page=None, board=None, record=None):
        (page or self.page).route("**/api/repos", lambda route: route.fulfill(
            status=200, content_type="application/json",
            body=json.dumps(board if board is not None else self.BOARD)))
        if record is not None:
            record.clear()
            (page or self.page).on("request", lambda r: r.url.endswith("/api/repos")
                                   and record.append(r.post_data_json))

    def open_board(self):
        self.page.click("#board-btn")
        self.page.wait_for_selector("#board-list .board-row")

    def test_it_can_be_asked_for_before_any_search(self):
        """The question comes first; the results do not have to."""
        self.open(records=[])
        self.open_board()
        self.assertEqual(self.page.locator("#board-list .board-row").count(), 2)
        self.assertIn("27", self.page.text_content("#board-list") or "")

    def test_each_row_links_to_the_repository(self):
        self.open()
        self.open_board()
        link = self.page.locator("#board-list .board-row a").first
        self.assertEqual(link.get_attribute("href"), "https://github.com/busy/one")
        self.assertEqual(link.get_attribute("rel"), "noopener noreferrer")

    def test_it_says_what_it_counted_and_how_old_it_is(self):
        self.open()
        self.open_board()
        said = self.page.text_content("#board-count") or ""
        self.assertIn("2 repositories", said)
        self.assertIn("31 advisories", said)
        self.assertIn("3 hours ago", said)

    def test_it_asks_about_the_class_the_query_bar_is_set_to(self):
        sent: list = []
        self.open()
        self.route_board(record=sent)
        self.open_board()
        self.assertEqual(sent[-1]["categories"], ["bac"])
        self.assertEqual(sent[-1]["years"], 3)
        self.assertFalse(sent[-1]["refresh"])

    def test_the_window_changes_what_is_asked_for(self):
        sent: list = []
        self.open()
        self.route_board(record=sent)
        self.open_board()
        self.page.select_option("#board-years", "10")
        self.page.wait_for_function("() => true")
        self.page.wait_for_timeout(300)
        self.assertEqual(sent[-1]["years"], 10)

    def test_only_refresh_asks_for_a_fresh_walk(self):
        sent: list = []
        self.open()
        self.route_board(record=sent)
        self.open_board()
        self.page.click("#board-refresh")
        self.page.wait_for_timeout(300)
        self.assertTrue(sent[-1]["refresh"], "Refresh served the kept board")

    def test_back_returns_to_where_it_was_opened_from(self):
        """Before a search there are no results to go back to, and a button
        that says there are is a lie."""
        self.open()
        self.open_board()
        self.assertEqual((self.page.text_content("#board-back") or "").strip(),
                         "Back to bug classes")
        self.page.click("#board-back")
        self.assertTrue(self.page.is_visible("#browse"))

        self.search_and_wait()
        self.open_board()
        self.assertEqual((self.page.text_content("#board-back") or "").strip(),
                         "Back to results")
        self.page.click("#board-back")
        self.assertTrue(self.page.is_visible("#results-view"))

    def test_a_row_says_what_the_repository_is(self):
        self.open()
        self.open_board()
        first = self.page.locator("#board-list .board-row").first
        self.assertEqual(first.get_attribute("data-kind"), "library")
        self.assertIn("library", first.text_content() or "")
        self.assertIn("framework", first.get_attribute("title") or "",
                      "the evidence is not on the row")

    def test_an_unclassified_row_carries_the_kind_without_printing_it(self):
        self.open()
        self.open_board()
        second = self.page.locator("#board-list .board-row").nth(1)
        self.assertEqual(second.get_attribute("data-kind"), "unknown")
        self.assertNotIn("unknown", second.text_content() or "")

    def test_the_kind_filter_asks_the_server_for_that_kind(self):
        sent: list = []
        self.open()
        self.route_board(record=sent)
        self.open_board()
        self.page.select_option("#board-kind", "library")
        self.page.wait_for_timeout(300)
        self.assertEqual(sent[-1]["kinds"], ["library"])
        self.page.select_option("#board-kind", "")
        self.page.wait_for_timeout(300)
        self.assertEqual(sent[-1]["kinds"], [], "clearing the filter kept it")

    def test_a_board_it_cannot_build_says_why_in_place_of_rows(self):
        # The 502 is this test's own doing, and the browser logs every
        # failed request to the console.
        self.tolerated_errors.append("Failed to load resource")
        self.open()
        self.page.route("**/api/repos", lambda route: route.fulfill(
            status=502, content_type="application/json",
            body=json.dumps({"error": "GHSA fetch failed."})))
        self.page.click("#board-btn")
        self.page.wait_for_selector("#board-list .board-empty")
        self.assertIn("GHSA fetch failed.", self.page.text_content("#board-list") or "")

    def setUp(self):
        super().setUp()
        self.route_board()


class TestApiTokensFromThePage(UITestCase):
    """A signed-in person mints a token from the top bar, sees it once with
    a command that runs, and can revoke it; nobody needs the command line.

    The token is then used the way a script would use it: a separate HTTP
    client with no session cookie, sending only the header."""

    def _call_with(self, token):
        request = urllib.request.Request(
            self.base + "api/v1/osv/status", headers={"X-VulnSight-Token": token})
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return response.status
        except urllib.error.HTTPError as e:
            return e.code

    def _mint(self, label="nightly scan"):
        self.open()
        self.page.click("#tokens-open")
        self.page.wait_for_selector("#tokens-dialog[open]")
        self.page.fill("#token-label", label)
        self.page.click("#token-create")
        self.page.wait_for_selector("#token-minted:not([hidden])")
        return self.page.text_content("#token-value") or ""

    def test_a_minted_token_works_from_a_script(self):
        token = self._mint()
        self.assertGreater(len(token), 30)
        self.assertEqual(self._call_with(token), 200)
        self.assertEqual(self._call_with(token + "x"), 401)

    def test_what_is_shown_is_a_command_that_carries_it(self):
        token = self._mint()
        curl = self.page.text_content("#token-curl") or ""
        python = self.page.text_content("#token-python") or ""
        self.assertIn(token, curl)
        self.assertIn(token, python)
        self.assertIn(self.base.rstrip("/") + "/api/v1/search", curl,
                      "the command names a different host than the one in use")

    def test_the_list_shows_it_and_the_secret_is_gone_on_reopen(self):
        token = self._mint("weekly report")
        self.page.wait_for_selector("#token-list .token-row")
        self.assertIn("weekly report", self.page.text_content("#token-list") or "")
        self.assertNotIn(token, self.page.text_content("#token-list") or "",
                         "the list repeats the secret")

        self.page.click("#tokens-close")
        self.page.click("#tokens-open")
        self.page.wait_for_selector("#tokens-dialog[open]")
        self.assertTrue(self.page.is_hidden("#token-minted"))
        self.assertEqual(self.page.text_content("#token-value"), "",
                         "a secret from an earlier open came back")

    def test_revoking_from_the_list_ends_it(self):
        token = self._mint()
        self.page.on("dialog", lambda d: d.accept())
        self.page.wait_for_selector("#token-list [data-revoke]")
        self.page.click("#token-list [data-revoke]")
        self.page.wait_for_selector("#token-list .token-row-done")
        self.assertEqual(self._call_with(token), 401)

    def _delete_first(self, password):
        """The first row's Delete, through the dialog. Rows are newest
        first, so it is the token the calling test just minted."""
        self.page.click("#token-list [data-delete]")
        self.page.wait_for_selector("#token-delete-dialog[open]")
        self.page.fill("#token-delete-password", password)
        self.page.click("#token-delete-confirm")
        self.page.wait_for_timeout(600)

    def _labels(self):
        return [t["label"] for t in accounts.list_api_tokens()]

    def test_deleting_asks_for_the_password_and_then_removes_the_row(self):
        self._mint("to be deleted")
        self.page.wait_for_selector("#token-list .token-row")
        self._delete_first(E2E_PASSWORD)
        self.assertNotIn("to be deleted", self.page.text_content("#token-list") or "")
        self.assertNotIn("to be deleted", self._labels(), "the row is gone but the record is not")

    def test_a_wrong_password_keeps_the_token(self):
        # The 403 is this test's doing, and the browser logs every failed
        # request to the console.
        self.tolerated_errors.append("Failed to load resource")
        token = self._mint("kept through a wrong password")
        self.page.wait_for_selector("#token-list .token-row")
        self._delete_first("not the password")
        self.assertIn("kept through a wrong password", self._labels())
        self.assertEqual(self._call_with(token), 200, "a refused delete ended the token")

    def test_cancelling_deletes_nothing(self):
        self._mint("kept through a cancel")
        self.page.wait_for_selector("#token-list .token-row")
        self.page.click("#token-list [data-delete]")
        self.page.wait_for_selector("#token-delete-dialog[open]")
        self.page.fill("#token-delete-password", E2E_PASSWORD)
        self.page.click("#token-delete-dialog button[value=cancel]")
        self.page.wait_for_timeout(400)
        self.assertIn("kept through a cancel", self._labels())

    def test_the_password_field_is_emptied_between_opens(self):
        """It is a password sitting in the DOM of a page that stays open."""
        self._mint("one")
        self.page.wait_for_selector("#token-list .token-row")
        self.page.click("#token-list [data-delete]")
        self.page.wait_for_selector("#token-delete-dialog[open]")
        self.page.fill("#token-delete-password", "typed and abandoned")
        self.page.click("#token-delete-dialog button[value=cancel]")
        self.page.wait_for_timeout(300)
        self.page.click("#token-list [data-delete]")
        self.page.wait_for_selector("#token-delete-dialog[open]")
        self.assertEqual(self.page.input_value("#token-delete-password"), "")

    def test_the_confirmation_says_a_live_token_stops_working(self):
        self._mint("live one")
        self.page.wait_for_selector("#token-list .token-row")
        self.page.click("#token-list [data-delete]")
        self.page.wait_for_selector("#token-delete-dialog[open]")
        self.assertIn("stops it working", self.page.text_content("#token-delete-body") or "")
        self.page.click("#token-delete-dialog button[value=cancel]")

    def test_a_label_is_asked_for_before_anything_is_sent(self):
        before = len(accounts.list_api_tokens())
        self.open()
        self.page.click("#tokens-open")
        self.page.wait_for_selector("#tokens-dialog[open]")
        self.page.click("#token-create")
        self.assertTrue(self.page.is_hidden("#token-minted"))
        self.assertEqual(len(accounts.list_api_tokens()), before,
                         "a token was minted with no label")


if __name__ == "__main__":
    unittest.main()
