"""Unit tests for CSRF origin parsing, tokens, the debug guard, and rate limits."""

import inspect
import os
import re
import sys
import threading
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import unittest
from unittest import mock

import psycopg
import psycopg_pool
from pgtest import PgTestCase

from modules import db, security


class TestOriginAllowed(unittest.TestCase):
    def test_loopback_origins(self):
        for origin in (
            "http://127.0.0.1",
            "http://127.0.0.1:5000",
            "http://localhost",
            "http://localhost:5000",
            "https://localhost",
            "http://[::1]:5000",
        ):
            with self.subTest(origin=origin):
                self.assertTrue(security.origin_allowed(origin, "example.com:80"))

    def test_prefix_lookalikes_rejected(self):
        for origin in (
            "http://localhost.evil.com",
            "http://localhostevil.com",
            "http://127.0.0.1.attacker.com",
            "http://127.0.0.1.example",
            "https://localhost.example.com",
            "http://127.0.0.1:5000.evil.com",
            "http://127.0.0.1:5000evil",
        ):
            with self.subTest(origin=origin):
                self.assertFalse(security.origin_allowed(origin, "127.0.0.1:5000"))

    def test_userinfo_rejected(self):
        self.assertFalse(
            security.origin_allowed("http://evil@127.0.0.1", "127.0.0.1:5000")
        )

    def test_non_http_scheme_rejected(self):
        self.assertFalse(security.origin_allowed("javascript:alert(1)", "127.0.0.1"))
        self.assertFalse(security.origin_allowed("null", "127.0.0.1"))

    def test_configured_dns_host(self):
        extras = ["vulnsight.example"]
        self.assertTrue(
            security.origin_allowed("https://vulnsight.example", "127.0.0.1:5000", extras)
        )
        self.assertFalse(
            security.origin_allowed("https://other.example", "127.0.0.1:5000", extras)
        )
        self.assertTrue(
            security.origin_allowed(
                "https://vulnsight.example", "127.0.0.1:5000",
                ["vulnsight.example:443"],
            )
        )

    def test_matching_literal_ip(self):
        self.assertTrue(
            security.origin_allowed("http://192.168.1.9:5000", "192.168.1.9:5000")
        )
        self.assertFalse(
            security.origin_allowed("http://192.168.1.9:5000", "10.0.0.1:5000")
        )

    def test_dns_name_does_not_match_request_host(self):
        # DNS rebinding: Origin host == Host header, but the name is not allowlisted.
        self.assertFalse(
            security.origin_allowed("http://localhost.evil.com", "localhost.evil.com")
        )

    def test_on_vercel_the_deployments_own_domains_are_same_origin(self):
        """A fresh Vercel deploy refused its own sign-in form: the CSRF check
        takes a host name only from configuration, and nothing had named
        vuln-sight-five.vercel.app. Vercel names it in its own variables."""
        platform = {
            "VERCEL": "1",
            "VERCEL_PROJECT_PRODUCTION_URL": "vuln-sight-five.vercel.app",
            "VERCEL_BRANCH_URL": "vuln-sight-git-main-team.vercel.app",
            "VERCEL_URL": "vuln-sight-abc123-team.vercel.app",
            "VULNSIGHT_PUBLIC_HOST": "vuln-sight-five.vercel.app",
        }
        with mock.patch.dict(os.environ, platform, clear=False):
            hosts = security.public_hosts_from_env()
            self.assertEqual(hosts, ["vuln-sight-five.vercel.app", "vuln-sight-git-main-team.vercel.app",
                                     "vuln-sight-abc123-team.vercel.app"], "listed once each")
            for host in hosts:
                self.assertTrue(security.origin_allowed(f"https://{host}", host, hosts), host)
            self.assertFalse(security.origin_allowed("https://evil.example", hosts[0], hosts))

    def test_vercel_names_count_only_on_vercel_and_only_when_well_formed(self):
        with mock.patch.dict(os.environ, {"VERCEL_URL": "stale.vercel.app"}, clear=False):
            for name in ("VERCEL", "VULNSIGHT_PUBLIC_HOST"):
                os.environ.pop(name, None)
            self.assertEqual(security.public_hosts_from_env(), [], "VERCEL_URL off Vercel is not the platform's")
        tricks = {"VERCEL": "1", "VERCEL_URL": "evil.example@vuln-sight.vercel.app",
                  "VERCEL_BRANCH_URL": "http://127.0.0.1:5000.evil.example", "VULNSIGHT_PUBLIC_HOST": "vulnsight.example"}
        with mock.patch.dict(os.environ, tricks, clear=False):
            os.environ.pop("VERCEL_PROJECT_PRODUCTION_URL", None)
            self.assertEqual(security.public_hosts_from_env(), ["vulnsight.example"])

    def test_public_hosts_strip_ports(self):
        with mock.patch.dict(
            os.environ, {"VULNSIGHT_PUBLIC_HOST": "vulnsight.example:443, 10.0.0.8:5000"},
            clear=False,
        ):
            self.assertEqual(
                security.public_hosts_from_env(),
                ["vulnsight.example", "10.0.0.8"],
            )


class TestMutatingRequestAllowed(unittest.TestCase):
    def test_missing_origin_allows_non_browser(self):
        self.assertTrue(
            security.mutating_request_allowed(
                origin=None, referer=None, host="127.0.0.1:5000",
                sec_fetch_site=None,
            )
        )

    def test_cross_site_fetch_metadata_rejected(self):
        self.assertFalse(
            security.mutating_request_allowed(
                origin="", referer="", host="127.0.0.1:5000",
                sec_fetch_site="cross-site",
            )
        )

    def test_bad_referer_without_origin_rejected(self):
        self.assertFalse(
            security.mutating_request_allowed(
                origin="", referer="http://evil.example/page",
                host="127.0.0.1:5000", sec_fetch_site=None,
            )
        )


class TestToken(unittest.TestCase):
    def test_empty_expected_fails_closed(self):
        """Deciding auth is off is the caller's job, not this function's."""
        self.assertFalse(security.token_matches("", ""))
        self.assertFalse(security.token_matches("", "anything"))

    def test_comparison_is_constant_time(self):
        """Pins hmac.compare_digest; a plain `==` passes every other assertion."""
        source = inspect.getsource(security.token_matches)
        self.assertIn("compare_digest", source)

    def test_match_and_mismatch(self):
        self.assertTrue(security.token_matches("secret", "secret"))
        self.assertFalse(security.token_matches("secret", "Secret"))
        self.assertFalse(security.token_matches("secret", "nope"))
        self.assertFalse(security.token_matches("secret", ""))

    def test_extract_headers(self):
        self.assertEqual(
            security.extract_request_token("abc", "Bearer ignored"), "abc"
        )
        self.assertEqual(
            security.extract_request_token(None, "Bearer xyz"), "xyz"
        )
        self.assertEqual(
            security.extract_request_token("", "bearer xyz"), "xyz"
        )
        self.assertEqual(security.extract_request_token(None, "Basic xyz"), "")


class TestClientKey(unittest.TestCase):
    def test_forwarded_for_ignored_unless_proxy_is_trusted(self):
        with mock.patch.dict(os.environ, {"VULNSIGHT_TRUST_PROXY": ""}, clear=False):
            self.assertEqual(security.client_key("10.0.0.1", "1.2.3.4"), "10.0.0.1")

    def test_forwarded_for_used_when_proxy_is_trusted(self):
        """The entry is counted from the right, because a proxy appends to
        this header rather than overwriting it. This test used to assert the
        leftmost entry, which is the half the client wrote."""
        with mock.patch.dict(os.environ, {"VULNSIGHT_TRUST_PROXY": "1"}, clear=False):
            self.assertEqual(
                security.client_key("10.0.0.1", "1.2.3.4, 203.0.113.9"), "203.0.113.9"
            )
            # A trusted proxy sending nothing usable falls back rather than crashing.
            self.assertEqual(security.client_key("10.0.0.1", "  "), "10.0.0.1")

    def test_a_client_cannot_mint_a_fresh_rate_limit_bucket_per_request(self):
        """nginx's own `$proxy_add_x_forwarded_for` is "what the client sent,
        plus the peer I saw", so reading the leftmost entry let anyone send
        `X-Forwarded-For: 10.0.0.<n>` and get a new bucket every time. The
        limiter is the only thing metering the operator's paid AI calls."""
        with mock.patch.dict(os.environ, {"VULNSIGHT_TRUST_PROXY": "1"}, clear=False):
            keys = {security.client_key("10.0.0.5", f"10.0.0.{n}, 10.0.0.5")
                    for n in range(50)}
        self.assertEqual(keys, {"10.0.0.5"},
                         f"50 forged headers produced {len(keys)} buckets")

    def test_a_client_cannot_lock_someone_else_out(self):
        """The same hole ran the other way: 30 searches carrying a
        colleague's address spent their bucket for the window."""
        with mock.patch.dict(os.environ, {"VULNSIGHT_TRUST_PROXY": "1"}, clear=False):
            victim = security.client_key("10.0.0.9", "198.51.100.7, 10.0.0.9")
        self.assertNotEqual(victim, "198.51.100.7")

    def test_two_proxies_are_counted_with_trusted_hops(self):
        env = {"VULNSIGHT_TRUST_PROXY": "1", "VULNSIGHT_TRUSTED_HOPS": "2"}
        with mock.patch.dict(os.environ, env, clear=False):
            self.assertEqual(
                security.client_key("10.0.0.1", "1.2.3.4, 203.0.113.9, 10.0.0.1"),
                "203.0.113.9")

    def test_a_chain_shorter_than_the_configured_hops_uses_the_peer(self):
        """A client that strips the header leaves one entry it chose itself.
        Falling back to the leftmost would hand that straight back."""
        env = {"VULNSIGHT_TRUST_PROXY": "1", "VULNSIGHT_TRUSTED_HOPS": "2"}
        with mock.patch.dict(os.environ, env, clear=False):
            self.assertEqual(security.client_key("10.0.0.1", "1.2.3.4"), "10.0.0.1")

    def test_missing_remote_addr_still_yields_a_key(self):
        self.assertEqual(security.client_key(None, None), "unknown")


class TestDebugGuard(unittest.TestCase):
    def test_debug_refused_off_loopback(self):
        with self.assertRaises(SystemExit):
            security.assert_safe_debug("0.0.0.0", True)
        security.assert_safe_debug("127.0.0.1", True)
        security.assert_safe_debug("0.0.0.0", False)

    def test_every_loopback_spelling_counts_and_wildcards_do_not(self):
        """The Werkzeug debugger is RCE: a wildcard bind must never pass for
        loopback, and a loopback spelling must not be refused by accident."""
        for host in ("127.0.0.1", "127.0.0.2", "localhost", "::1", "[::1]"):
            with self.subTest(host=host):
                self.assertTrue(security.is_loopback_bind(host))
        for host in ("0.0.0.0", "::", "", "192.168.1.9", "localhost.evil.com"):
            with self.subTest(host=host):
                self.assertFalse(security.is_loopback_bind(host))


class TestRateLimiter(unittest.TestCase):
    """The in-process window: what a process without a database counts with,
    and what every process falls back to when the database is down."""

    def setUp(self):
        # Pinned rather than assumed: these must exercise _allow_local even if
        # an earlier test left a database configured.
        patcher = mock.patch.object(db, "configured", return_value=False)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_blocks_after_budget(self):
        limiter = security.RateLimiter(2, 60)
        self.assertTrue(limiter.allow("a"))
        self.assertTrue(limiter.allow("a"))
        self.assertFalse(limiter.allow("a"))
        self.assertTrue(limiter.allow("b"))

    def test_exhausted_counts_the_window_and_records_nothing(self):
        clock = [1_000.0]
        fake_time = types.SimpleNamespace(time=time.time, monotonic=lambda: clock[0])
        limiter = security.RateLimiter(2, 60)
        with mock.patch.object(security, "time", fake_time):
            self.assertFalse(limiter.exhausted("a"))
            self.assertNotIn("a", limiter._hits, "a peek created a bucket")
            limiter.allow("a")
            limiter.allow("a")
            self.assertTrue(limiter.exhausted("a"))
            self.assertEqual(len(limiter._hits["a"]), 2)
            clock[0] = 1_061.0
            self.assertFalse(limiter.exhausted("a"), "expired hits still counted")

    def test_evicts_when_key_cap_reached(self):
        limiter = security.RateLimiter(1, 60, max_keys=2)
        self.assertTrue(limiter.allow("a"))
        self.assertTrue(limiter.allow("b"))
        self.assertTrue(limiter.allow("c"))
        self.assertLessEqual(len(limiter._hits), 2)

    def test_the_key_being_rate_limited_is_not_the_one_evicted(self):
        """Eviction used to scan every key for the oldest *hit*, under the
        lock. A caller over its budget stops appending hits, so its own
        bucket became the oldest and was the one dropped -- which hands the
        window back to exactly the caller the limiter is holding down."""
        limiter = security.RateLimiter(1, 60, max_keys=2)
        self.assertTrue(limiter.allow("attacker"))
        self.assertTrue(limiter.allow("quiet"))
        self.assertFalse(limiter.allow("attacker"))   # over budget, still active
        self.assertTrue(limiter.allow("newcomer"))    # cap reached: one is evicted
        self.assertLessEqual(len(limiter._hits), 2)
        self.assertFalse(limiter.allow("attacker"),
                         "evicting the limited key resets its window")


class TestSharedRateLimiter(PgTestCase, unittest.TestCase):
    """The database-backed window.

    Two RateLimiter instances stand in for two processes: they share nothing
    in memory, so anything they agree on came through rate_limit_hits. An
    in-process window multiplies the limit by the number of processes, which
    on a platform that scales instances on demand is no limit at all.
    """

    def _hits(self, scope):
        with db.connection() as conn:
            row = conn.execute(
                "SELECT count(*) AS n FROM rate_limit_hits WHERE scope = %s", (scope,)
            ).fetchone()
        assert row is not None
        return row["n"]

    def test_two_processes_with_one_scope_share_one_window(self):
        first = security.RateLimiter(2, 60, scope="search")
        second = security.RateLimiter(2, 60, scope="search")
        self.assertTrue(first.allow("10.0.0.1"))
        self.assertTrue(second.allow("10.0.0.1"))
        self.assertFalse(first.allow("10.0.0.1"))
        self.assertFalse(second.allow("10.0.0.1"))
        # Per key, still: a neighbour is not punished for someone else's burst.
        self.assertTrue(second.allow("10.0.0.2"))
        # Nothing was counted locally, so the agreement is the database's.
        self.assertEqual(len(first._hits), 0)
        self.assertEqual(len(second._hits), 0)

    def test_a_refused_request_is_not_recorded(self):
        """Recording refusals would let a client that keeps hammering grow
        the table without bound and push its own lockout forward forever."""
        limiter = security.RateLimiter(2, 60, scope="search")
        for _ in range(10):
            limiter.allow("10.0.0.1")
        self.assertEqual(self._hits("search"), 2)

    def test_different_scopes_do_not_share_a_window(self):
        """Spending the search budget must not lock a user out of sign-in."""
        search = security.RateLimiter(1, 60, scope="search")
        login = security.RateLimiter(1, 60, scope="login")
        self.assertTrue(search.allow("10.0.0.1"))
        self.assertFalse(search.allow("10.0.0.1"))
        self.assertTrue(login.allow("10.0.0.1"))

    def test_the_window_slides_and_expired_hits_are_deleted(self):
        clock = [1_000.0]
        fake_time = types.SimpleNamespace(time=lambda: clock[0], monotonic=time.monotonic)
        limiter = security.RateLimiter(1, 60, scope="ai")
        with mock.patch.object(security, "time", fake_time):
            self.assertTrue(limiter.allow("k"))
            clock[0] = 1_059.0
            self.assertFalse(limiter.allow("k"), "the hit at t=1000 is still inside 60s")
            clock[0] = 1_061.0
            self.assertTrue(limiter.allow("k"), "the window never slid")
        # The expired hit is gone, not merely ignored: UNLOGGED or not, a
        # table written on every request must not keep every row forever.
        self.assertEqual(self._hits("ai"), 1)

    def test_concurrent_requests_cannot_both_take_the_last_slot(self):
        """Without the advisory lock in rate_limit_hit(), two requests both
        count max-1 and both get in.

        A real race, at the function's signature: the limiter's own callers
        queue on a pool that starts with one connection, so they rarely
        overlapped and the lock's removal went unnoticed 7 runs in 8. Here
        every caller holds its own connection, opened and warmed up front,
        and a barrier releases all of them into the same statement at once,
        several rounds over."""
        budget, callers, rounds = 4, 12, 5
        conns = [psycopg.connect(db.database_url(), autocommit=True)
                 for _ in range(callers)]
        for conn in conns:
            self.addCleanup(conn.close)
            # Compile the plpgsql body on every session first, so no caller
            # trails the others by its first-call cost.
            conn.execute("SELECT rate_limit_hit('warm-up', 'k', 0, 60, 1)")

        for round_no in range(rounds):
            key, now = f"10.0.1.{round_no}", time.time()
            barrier = threading.Barrier(callers)
            results: list[bool | None] = [None] * callers

            def hit(index, key=key, now=now, barrier=barrier, results=results):
                barrier.wait()
                row = conns[index].execute(
                    "SELECT rate_limit_hit(%s, %s, %s, %s, %s)",
                    ("search", key, now, 60.0, budget)).fetchone()
                results[index] = bool(row and row[0])

            threads = [threading.Thread(target=hit, args=(i,)) for i in range(callers)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=60)
            with self.subTest(round=round_no):
                self.assertNotIn(None, results, "a caller never answered")
                self.assertEqual(results.count(True), budget)
        self.assertEqual(self._hits("search"), budget * rounds)

    def test_exhausted_peeks_without_recording(self):
        """Sign-in counts failures only, so it must be able to ask "is this
        address out of budget?" without that question being a hit."""
        limiter = security.RateLimiter(2, 60, scope="login")
        for _ in range(5):
            self.assertFalse(limiter.exhausted("10.0.0.1"))
        self.assertEqual(self._hits("login"), 0)
        self.assertTrue(limiter.allow("10.0.0.1"))
        self.assertFalse(limiter.exhausted("10.0.0.1"))
        self.assertTrue(limiter.allow("10.0.0.1"))
        self.assertTrue(limiter.exhausted("10.0.0.1"))
        self.assertFalse(limiter.exhausted("10.0.0.2"), "the budget is per key")
        # Another process sees the same window.
        self.assertTrue(security.RateLimiter(2, 60, scope="login").exhausted("10.0.0.1"))
        self.assertEqual(self._hits("login"), 2)

    def test_exhausted_honours_the_sliding_window(self):
        clock = [1_000.0]
        fake_time = types.SimpleNamespace(time=lambda: clock[0], monotonic=time.monotonic)
        limiter = security.RateLimiter(1, 60, scope="login")
        with mock.patch.object(security, "time", fake_time):
            self.assertTrue(limiter.allow("k"))
            clock[0] = 1_059.0
            self.assertTrue(limiter.exhausted("k"))
            clock[0] = 1_060.5
            self.assertFalse(limiter.exhausted("k"), "an expired hit still counted")

    def test_exhausted_falls_back_to_the_in_process_window(self):
        limiter = security.RateLimiter(1, 60, scope="login")
        outage = psycopg.OperationalError("server closed the connection")
        with mock.patch.object(db, "pool", side_effect=outage), \
                self.assertLogs("modules.security", "WARNING"):
            self.assertFalse(limiter.exhausted("10.0.0.1"))
            self.assertTrue(limiter.allow("10.0.0.1"))
            self.assertTrue(limiter.exhausted("10.0.0.1"))

    def test_a_database_error_falls_back_to_counting_in_process(self):
        """Failing open would leave paid AI calls unmetered for the length of
        an outage; failing closed would turn a database blip into an outage
        of every limited endpoint. It keeps counting, locally."""
        for label, error in (
            ("connection lost", psycopg.OperationalError("server closed the connection")),
            # A saturated pool raises PoolTimeout, which is a psycopg.Error too.
            ("pool exhausted", psycopg_pool.PoolTimeout("couldn't get a connection")),
        ):
            with self.subTest(outage=label):
                limiter = security.RateLimiter(1, 60, scope="search")
                # pool() is under both connection() and autocommit(), so this
                # holds whichever one the limiter checks a connection out with.
                with mock.patch.object(db, "pool", side_effect=error), \
                     self.assertLogs("modules.security", "WARNING"):
                    self.assertTrue(limiter.allow("10.0.0.1"))
                    self.assertFalse(limiter.allow("10.0.0.1"), "failed open")
                self.assertIn("10.0.0.1", limiter._hits)


class TestDocsHygiene(unittest.TestCase):
    """Docs must not imply a token ships with the repo, and must not leak one."""

    ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    def _doc_files(self):
        names = [".env.example"]
        for entry in sorted(os.listdir(self.ROOT)):
            if entry.endswith(".md"):
                names.append(entry)
        docs = os.path.join(self.ROOT, "docs")
        for entry in sorted(os.listdir(docs)):
            if entry.endswith(".md"):
                names.append(os.path.join("docs", entry))
        return names

    def test_every_doc_is_checked(self):
        names = self._doc_files()
        self.assertIn("README.md", names)
        self.assertIn(os.path.join("docs", "configuration.md"), names)
        self.assertGreaterEqual(len(names), 10)

    def test_docs_do_not_claim_prefilled_tokens(self):
        for name in self._doc_files():
            with open(os.path.join(self.ROOT, name), encoding="utf-8") as fh:
                text = fh.read().lower()
            self.assertNotIn("already filled", text, name)

    def test_docs_contain_no_token_shaped_strings(self):
        # A doc is the easiest place to paste a real key by accident.
        pattern = re.compile(
            r"(sk-[a-z0-9]{16,}|ghp_[a-z0-9]{20,}|gho_[a-z0-9]{20,}"
            r"|[a-f0-9]{32}\.[a-z0-9]{16,})", re.IGNORECASE)
        for name in self._doc_files():
            with open(os.path.join(self.ROOT, name), encoding="utf-8") as fh:
                hit = pattern.search(fh.read())
            self.assertIsNone(hit, f"{name}: possible credential {hit.group(0) if hit else ''}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
