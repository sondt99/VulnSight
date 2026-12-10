"""Tests for ghsa_client: the token, the request, retries, pagination, normalisation.

GitHub is stood in for at ghsa_client._urlopen and `gh` at subprocess.run, so
nothing here touches the network or the operator's credentials.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import email.message
import http.client
import io
import json
import unittest
import urllib.error
from unittest import mock

from modules import ghsa_client as ghsa
from samples import SAMPLE


def _headers(*pairs):
    message = email.message.Message()
    for name, value in pairs:
        message[name] = value          # appends, so a header can repeat
    return message


class _Response:
    """What urlopen returns: a context manager with a body and headers."""

    def __init__(self, body=(), headers=()):
        self._body = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.headers = _headers(*headers)

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _page(ids, next_url=None):
    links = [("Link", f'<{next_url}>; rel="next"')] if next_url else []
    return _Response([{"ghsa_id": i} for i in ids], links)


def _refused(status, message="nope", *headers):
    return urllib.error.HTTPError(
        ghsa.ADVISORIES_URL, status, "Reason", _headers(*headers),
        io.BytesIO(json.dumps({"message": message}).encode()))


class _GitHub:
    """Stands in for _urlopen: answers the queued responses, or raises the
    queued errors, in order, and keeps every request it was sent."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, request, timeout):
        self.requests.append(request)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


class GhsaTestCase(unittest.TestCase):
    """No token in the environment, no `gh`, no real sleeping, unless a test
    says otherwise."""

    def setUp(self):
        ghsa.reset_token_cache()
        self.addCleanup(ghsa.reset_token_cache)
        for patcher in (
            mock.patch.dict(os.environ, {"GH_TOKEN": "", "GITHUB_TOKEN": ""}),
            mock.patch.object(ghsa, "gh_executable", return_value=None),
            mock.patch.object(ghsa.http_retry.time, "sleep"),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)

    def github(self, *answers):
        fake = _GitHub(*answers)
        patcher = mock.patch.object(ghsa, "_urlopen", fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        return fake

    def fetch(self, **params):
        return ghsa.fetch_advisories(ghsa.SearchParams(**params))


class TestTheToken(GhsaTestCase):
    def test_gh_token_comes_first(self):
        with mock.patch.dict(os.environ, {"GH_TOKEN": "from-gh-token",
                                          "GITHUB_TOKEN": "from-github-token"}):
            self.assertEqual(ghsa.api_token(), "from-gh-token")

    def test_github_token_is_used_when_gh_token_is_empty(self):
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": " from-github-token \n"}):
            self.assertEqual(ghsa.api_token(), "from-github-token")

    def test_a_signed_in_gh_supplies_one_when_the_environment_has_none(self):
        """A workstation that already ran `gh auth login` needs no setup."""
        done = mock.Mock(returncode=0, stdout="gho_fromcli\n", stderr="")
        with mock.patch.object(ghsa, "gh_executable", return_value="/opt/gh/bin/gh"), \
             mock.patch.object(ghsa.subprocess, "run", return_value=done) as run:
            self.assertEqual(ghsa.api_token(), "gho_fromcli")
        self.assertEqual(run.call_args.args[0], ["/opt/gh/bin/gh", "auth", "token"])

    def test_gh_is_not_asked_when_the_environment_has_a_token(self):
        with mock.patch.dict(os.environ, {"GH_TOKEN": "from-env"}), \
             mock.patch.object(ghsa, "gh_executable", return_value="/opt/gh/bin/gh"), \
             mock.patch.object(ghsa.subprocess, "run") as run:
            self.assertEqual(ghsa.api_token(), "from-env")
        run.assert_not_called()

    def test_no_environment_and_no_gh_means_no_token(self):
        """Where Vercel runs the app there is no `gh` at all."""
        self.assertIsNone(ghsa.api_token())
        self.assertFalse(ghsa.has_token())

    def test_a_gh_that_is_not_signed_in_gives_none(self):
        failed = mock.Mock(returncode=1, stdout="", stderr="no oauth token found")
        with mock.patch.object(ghsa, "gh_executable", return_value="/opt/gh/bin/gh"), \
             mock.patch.object(ghsa.subprocess, "run", return_value=failed):
            self.assertIsNone(ghsa.api_token())

    def test_a_gh_that_cannot_run_gives_none(self):
        with mock.patch.object(ghsa, "gh_executable", return_value="/opt/gh/bin/gh"), \
             mock.patch.object(ghsa.subprocess, "run", side_effect=OSError("exec format error")):
            self.assertIsNone(ghsa.api_token())


class TestTheGhTokenIsCached(GhsaTestCase):
    """The token is asked for while rendering GET / and GET /api/meta, and
    the Docker healthcheck polls the second every 30 seconds: a process per
    call would be paid on endpoints that are otherwise sub-millisecond."""

    def test_repeated_calls_fork_once(self):
        with mock.patch.object(ghsa, "_gh_cli_token_uncached", return_value="t") as probe:
            results = [ghsa.has_token() for _ in range(20)]
        self.assertEqual(results, [True] * 20)
        self.assertEqual(probe.call_count, 1)

    def test_a_missing_token_is_cached_too(self):
        with mock.patch.object(ghsa, "_gh_cli_token_uncached", return_value=None) as probe:
            self.assertFalse(ghsa.has_token())
            self.assertFalse(ghsa.has_token())
        self.assertEqual(probe.call_count, 1)

    def test_reset_bypasses_the_cache(self):
        with mock.patch.object(ghsa, "_gh_cli_token_uncached", return_value="t") as probe:
            ghsa.has_token()
            ghsa.reset_token_cache()
            ghsa.has_token()
        self.assertEqual(probe.call_count, 2)

    def test_the_cache_expires(self):
        with mock.patch.object(ghsa, "_gh_cli_token_uncached", return_value="t") as probe, \
             mock.patch.object(ghsa, "TOKEN_CACHE_SECONDS", 0):
            ghsa.has_token()
            ghsa.has_token()
        self.assertEqual(probe.call_count, 2)


class TestTheRequest(GhsaTestCase):
    def test_the_query_goes_to_the_advisories_endpoint(self):
        github = self.github(_page(["A"]))
        self.fetch(cwes=["CWE-639"], ecosystem="maven", max_results=5)
        (request,) = github.requests
        self.assertTrue(request.full_url.startswith("https://api.github.com/advisories?"),
                        request.full_url)
        self.assertIn("cwes=639", request.full_url)
        self.assertIn("ecosystem=maven", request.full_url)
        self.assertEqual(request.get_method(), "GET")
        self.assertEqual(request.get_header("Accept"), "application/vnd.github+json")
        self.assertEqual(request.get_header("X-github-api-version"), ghsa.API_VERSION)
        self.assertEqual(request.get_header("User-agent"), ghsa.USER_AGENT)

    def test_a_token_goes_as_a_bearer_header_that_no_redirect_carries(self):
        """urllib copies ordinary headers onto a redirect, to whichever host
        its Location names; an unredirected header stays with GitHub."""
        github = self.github(_page(["A"]))
        with mock.patch.dict(os.environ, {"GH_TOKEN": "s3cret"}):
            self.fetch(max_results=5)
        (request,) = github.requests
        self.assertEqual(request.unredirected_hdrs.get("Authorization"), "Bearer s3cret")
        self.assertNotIn("Authorization", request.headers,
                         "the token would follow a redirect to any host")

    def test_without_a_token_no_authorization_is_sent(self):
        github = self.github(_page(["A"]))
        self.fetch(max_results=5)
        self.assertIsNone(github.requests[0].get_header("Authorization"))


class TestRetries(GhsaTestCase):
    """A page that fails transiently is retried; one that would fail the same
    way again is not."""

    def test_a_gateway_error_is_retried_and_the_fetch_succeeds(self):
        for status in (500, 502, 503, 504):
            with self.subTest(status=status):
                github = self.github(_refused(status), _page(["A"]))
                out = self.fetch(max_results=10)
                self.assertEqual(len(github.requests), 2, "the transient page was not retried")
                self.assertEqual([a["ghsa_id"] for a in out], ["A"])

    def test_a_dropped_connection_or_a_timeout_is_retried(self):
        for failure in (urllib.error.URLError(ConnectionResetError("reset by peer")),
                        urllib.error.URLError("temporary failure in name resolution"),
                        TimeoutError("The read operation timed out"),
                        http.client.RemoteDisconnected("Remote end closed connection"),
                        http.client.IncompleteRead(b"[")):
            with self.subTest(failure=repr(failure)):
                github = self.github(failure, _page(["A"]))
                self.assertEqual(len(self.fetch(max_results=10)), 1)
                self.assertEqual(len(github.requests), 2, "the dropped page was not retried")

    def test_a_rate_limit_is_not_retried(self):
        """The primary limit resets up to an hour out, and GitHub's guidance for
        the secondary one is to stop rather than retry. Retrying a spent
        budget, across pages and sources, is what abuse detection looks for."""
        for refusal in (_refused(403, "API rate limit exceeded", ("x-ratelimit-remaining", "0")),
                        _refused(429, "slow down", ("retry-after", "60")),
                        _refused(403, "You have exceeded a secondary rate limit")):
            with self.subTest(status=refusal.code):
                github = self.github(refusal)
                with self.assertRaises(ghsa.GhsaError) as caught:
                    self.fetch(max_results=10)
                self.assertEqual(len(github.requests), 1, "a rate limit was retried")
                self.assertIn("rate limit", str(caught.exception))

    def test_a_query_github_refused_is_not_retried(self):
        for status in (400, 401, 403, 404, 422):
            with self.subTest(status=status):
                github = self.github(_refused(status, "Validation Failed"))
                with self.assertRaises(ghsa.GhsaError):
                    self.fetch(max_results=10)
                self.assertEqual(len(github.requests), 1, "a permanent failure was retried")

    def test_a_rate_limit_says_when_it_resets_and_how_to_lift_it(self):
        self.github(_refused(403, "API rate limit exceeded",
                             ("x-ratelimit-remaining", "0"),
                             ("x-ratelimit-reset", "1767225600")))   # 2026-01-01 00:00 UTC
        with self.assertRaises(ghsa.GhsaError) as caught:
            self.fetch(max_results=10)
        self.assertIn("resets at 00:00 UTC", str(caught.exception))
        self.assertIn("set GH_TOKEN", str(caught.exception))

    def test_with_a_token_a_rate_limit_does_not_ask_for_one(self):
        self.github(_refused(403, "API rate limit exceeded", ("x-ratelimit-remaining", "0")))
        with mock.patch.dict(os.environ, {"GH_TOKEN": "t"}), \
             self.assertRaises(ghsa.GhsaError) as caught:
            self.fetch(max_results=10)
        self.assertNotIn("set GH_TOKEN", str(caught.exception))

    def test_a_refused_token_says_so_without_repeating_it(self):
        self.github(_refused(401, "Bad credentials"))
        with mock.patch.dict(os.environ, {"GH_TOKEN": "expired-token"}), \
             self.assertRaises(ghsa.GhsaError) as caught:
            self.fetch(max_results=10)
        self.assertIn("refused the token", str(caught.exception))
        self.assertNotIn("expired-token", str(caught.exception))

    def test_only_a_transient_ghsa_error_counts(self):
        self.assertTrue(ghsa._is_transient(ghsa.GhsaError("x", transient=True)))
        self.assertFalse(ghsa._is_transient(ghsa.GhsaError("x")))
        self.assertFalse(ghsa._is_transient(OSError("502")))

    def test_the_whole_fetch_has_a_deadline(self):
        """50 pages times a 30s per-request timeout would be 25 minutes inside
        a request the shipped gunicorn allows 180s and Vercel 300s."""
        self.assertLessEqual(ghsa.FETCH_DEADLINE_SECONDS, 180)
        self.assertGreater(ghsa.FETCH_DEADLINE_SECONDS, 0)


class TestSearchParams(unittest.TestCase):
    def test_query_build(self):
        p = ghsa.SearchParams(ecosystem="maven", cwes=["CWE-639", "862"],
                              severity="high", affects="a:b")
        q = p.to_query()
        self.assertEqual(q["ecosystem"], "maven")
        self.assertEqual(q["cwes"], "639,862")   # CWE- prefix stripped
        self.assertEqual(q["severity"], "high")
        self.assertEqual(q["affects"], "a:b")

    def test_any_omitted(self):
        p = ghsa.SearchParams(ecosystem="any", severity="any")
        q = p.to_query()
        self.assertNotIn("ecosystem", q)
        self.assertNotIn("severity", q)

    def test_per_page_capped(self):
        self.assertEqual(ghsa.SearchParams(per_page=500).to_query()["per_page"], "100")


class TestNormalize(unittest.TestCase):
    def test_normalize(self):
        n = ghsa.normalize(SAMPLE)
        self.assertEqual(n["ghsa_id"], "GHSA-h3m5-97jq-qjrf")
        self.assertEqual(n["cwes"], ["CWE-639"])
        self.assertEqual(n["severity"], "high")
        self.assertEqual(n["cvss_score"], 7.5)
        self.assertEqual(len(n["packages"]), 1)  # malformed skipped
        self.assertEqual(n["packages"][0]["name"], "org.openremote:manager")
        self.assertEqual(n["ecosystems"], ["maven"])
        self.assertEqual(n["references"], ["https://example.com/a"])  # non-str dropped

    def test_a_withdrawn_advisory_says_so(self):
        """normalize() dropped `withdrawn_at`, so a withdrawn GHSA advisory
        got no Withdrawn badge and the AI pass paid to score it. The OSV
        normaliser already carried the same field."""
        withdrawn = ghsa.normalize(dict(SAMPLE, withdrawn_at="2026-07-01T09:00:00Z"))
        self.assertEqual(withdrawn["withdrawn_at"], "2026-07-01T09:00:00Z")
        live = ghsa.normalize(SAMPLE)
        self.assertIn("withdrawn_at", live, "the record shapes of GHSA and OSV differ")
        self.assertIsNone(live["withdrawn_at"])


class TestPagination(GhsaTestCase):
    def test_follows_cursor_and_caps(self):
        github = self.github(_page(["A"], "https://api.github.com/advisories?after=x"),
                             _page(["B"], "https://api.github.com/advisories?after=y"),
                             _page(["C"]))
        res = self.fetch(per_page=1, max_results=2)
        self.assertEqual([r["ghsa_id"] for r in res], ["A", "B"])  # capped at 2
        self.assertEqual(len(github.requests), 2)  # stopped early, didn't fetch page C
        self.assertEqual(github.requests[1].full_url,
                         "https://api.github.com/advisories?after=x")

    def test_stops_when_no_next(self):
        github = self.github(_page(["A"]))
        self.assertEqual(len(self.fetch(max_results=100)), 1)
        self.assertEqual(len(github.requests), 1)

    def test_an_empty_body_is_an_empty_page(self):
        self.github(_Response(b""))
        self.assertEqual(self.fetch(max_results=100), [])

    def test_a_body_that_is_not_json_fails_the_source(self):
        self.github(_Response(b"<html>unicorn</html>"))
        with self.assertRaises(ghsa.GhsaError):
            self.fetch(max_results=100)


class TestPaginationCursorHandling(GhsaTestCase):
    """The cursor arrives in a response header and is fetched with the token
    on it."""

    def _next_of(self, *links):
        self.github(_Response([], [("Link", link) for link in links]))
        return ghsa._get_page(ghsa.ADVISORIES_URL)[1]

    def test_a_prev_link_before_next_does_not_stop_pagination(self):
        """HTTP permits repeated Link headers. Stopping at the first one,
        whether or not it held rel="next", ended a response that sent
        rel="prev" first at page 1: 100 results for a max_results=500 query,
        with no error. Driven through _get_page, not a copy of its loop."""
        next_url = self._next_of(
            '<https://api.github.com/advisories?page=1>; rel="prev"',
            '<https://api.github.com/advisories?page=3>; rel="next"')
        self.assertIsNotNone(next_url)
        assert next_url is not None
        self.assertIn("page=3", next_url)

    def test_one_header_holding_both_relations(self):
        """What GitHub actually sends: one Link header, comma separated."""
        next_url = self._next_of(
            '<https://api.github.com/advisories?page=1>; rel="prev", '
            '<https://api.github.com/advisories?page=3>; rel="next"')
        assert next_url is not None
        self.assertIn("page=3", next_url)

    def test_no_next_link_ends_pagination(self):
        self.assertIsNone(self._next_of('<https://api.github.com/advisories?page=1>; rel="prev"'))

    def test_a_cursor_for_another_host_is_refused(self):
        """Fetching it would hand the token to that host."""
        for hostile in ("https://evil.test/advisories?after=x",
                        "https://evil.test/--input=/etc/passwd",
                        "http://api.github.com/advisories?after=x",
                        "https://api.github.com.evil.test/advisories?after=x",
                        "https://user@api.github.com/advisories?after=x",
                        "https://api.github.com:8443/advisories?after=x"):
            with self.subTest(url=hostile), self.assertRaises(ghsa.GhsaError):
                ghsa._checked_next_url(hostile)

    def test_a_cursor_outside_advisories_is_refused(self):
        for hostile in ("https://api.github.com/user",
                        "https://api.github.com/",
                        # Prefix-matched "/advisories" and resolves to /user
                        # at the server, which returns the token owner's account.
                        "https://api.github.com/advisories/../user",
                        "https://api.github.com/advisories/../../user",
                        # A sibling route, not this list endpoint.
                        "https://api.github.com/advisories-beta?page=2",
                        "https://api.github.com/advisories/GHSA-xxxx"):
            with self.subTest(url=hostile), self.assertRaises(ghsa.GhsaError):
                ghsa._checked_next_url(hostile)

    def test_a_legitimate_cursor_is_accepted(self):
        url = "https://api.github.com/advisories?per_page=100&after=abc"
        self.assertEqual(ghsa._checked_next_url(url), url)


class TestABadLaterPageAlsoKeepsWhatSucceeded(GhsaTestCase):
    """The handler that preserves earlier pages catches GhsaError raised by
    the fetch. Two more raise sites sat in the same loop body a few lines
    below it, outside the try, so a page that parsed to the wrong shape, or a
    cursor pointing somewhere it should not, discarded every page already
    paid for: the regression the handler was written for, reached by the
    paths it did not cover."""

    def test_a_later_page_of_the_wrong_shape_keeps_the_earlier_ones(self):
        self.github(_page(["A"], "https://api.github.com/advisories?page=2"),
                    _Response({"message": "Not Found"}))
        out = self.fetch(cwes=["79"])
        self.assertEqual([a["ghsa_id"] for a in out], ["A"],
                         "page 1 was discarded because page 2 was an object")

    def test_a_refused_cursor_keeps_the_pages_already_fetched(self):
        github = self.github(_page(["A"], "https://api.github.com/advisories/../user"),
                             _page(["B"]))
        out = self.fetch(cwes=["79"])
        self.assertEqual([a["ghsa_id"] for a in out], ["A"],
                         "a hostile cursor must cost the rest of the walk, "
                         "not the advisories already collected")
        self.assertEqual(len(github.requests), 1, "the hostile cursor was fetched")

    def test_a_cursor_for_another_host_is_never_fetched(self):
        github = self.github(_page(["A"], "https://evil.test/advisories?after=x"),
                             _page(["B"]))
        with mock.patch.dict(os.environ, {"GH_TOKEN": "s3cret"}):
            out = self.fetch(cwes=["79"])
        self.assertEqual([a["ghsa_id"] for a in out], ["A"])
        self.assertEqual([r.full_url for r in github.requests][1:], [],
                         "the token was sent to another host")

    def test_a_bad_shape_on_the_very_first_page_still_fails_the_source(self):
        """Keeping nothing is not the same as succeeding with nothing: with
        no results at all the source really did fail and must say so."""
        self.github(_Response({"message": "nope"}))
        with self.assertRaises(ghsa.GhsaError):
            self.fetch(cwes=["79"])


class TestAFailingLaterPageKeepsWhatSucceeded(GhsaTestCase):
    """Losing 200 advisories because page 3 of 5 failed made a flaky page look
    like a dead source. Whatever has already been collected is returned."""

    def test_the_pages_that_succeeded_are_still_returned(self):
        github = self.github(_page(["A"], "https://api.github.com/advisories?after=x"),
                             _refused(404, "Not Found"))
        res = self.fetch(per_page=1, max_results=10)
        self.assertEqual([r["ghsa_id"] for r in res], ["A"])
        self.assertEqual(len(github.requests), 2, "the second page was never attempted")

    def test_a_later_page_that_keeps_failing_transiently_keeps_the_earlier_ones(self):
        github = self.github(_page(["A"], "https://api.github.com/advisories?after=x"),
                             _refused(502), _refused(502), _refused(502))
        res = self.fetch(per_page=1, max_results=10)
        self.assertEqual([r["ghsa_id"] for r in res], ["A"])
        self.assertEqual(len(github.requests), 4, "page 2 was not retried before giving up")

    def test_a_first_page_that_fails_is_still_an_error(self):
        """Nothing collected means the source really did fail; degrading to an
        empty list there would report "no advisories" for an outage."""
        self.github(_refused(404, "Not Found"))
        with self.assertRaises(ghsa.GhsaError):
            self.fetch(max_results=10)


if __name__ == "__main__":
    unittest.main(verbosity=2)
