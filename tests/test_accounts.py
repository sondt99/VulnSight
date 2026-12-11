"""Accounts, browser sessions and API tokens (modules/accounts.py)."""

import hashlib
import inspect
import os
import sys
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import unittest
from unittest import mock

from pgtest import PgTestCase

from modules import accounts, crypto, db

PASSWORD = "correct horse battery"


def _one(query, params=()):
    with db.connection() as conn:
        row = conn.execute(query, params).fetchone()
    assert row is not None, f"no row for {query!r}"
    return row


class AccountsTestCase(PgTestCase, unittest.TestCase):
    def setUp(self):
        super().setUp()
        # Production N costs 128 MiB and ~0.3 s per hash; the parameters
        # travel in the hash, so a cheaper N runs exactly the same code.
        for name, value in (("SCRYPT_N", 2 ** 12), ("_dummy_hash", None)):
            patcher = mock.patch.object(crypto, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def _user(self, email="alice@example.com", password=PASSWORD):
        return accounts.create_user(email, password)


class TestUsers(AccountsTestCase):
    def test_one_person_is_one_account_whatever_the_case(self):
        user = self._user(" Alice@Example.COM ")
        self.assertEqual(user.email, "alice@example.com")
        with self.assertRaises(accounts.AccountError):
            self._user("ALICE@example.com")
        self.assertEqual(accounts.authenticate("ALICE@EXAMPLE.com", PASSWORD), user)

    def test_bad_input_is_refused_before_anything_is_stored(self):
        for email in ("", "alice", "@example.com", "alice@", "a b@example.com"):
            with self.subTest(email=email), self.assertRaises(accounts.AccountError):
                self._user(email)
        with self.assertRaises(accounts.AccountError):
            self._user(password="x" * (accounts.MIN_PASSWORD_LENGTH - 1))
        self.assertEqual(accounts.count_users(), 0)

    def test_whitespace_invisible_characters_and_a_second_at_are_refused(self):
        """Only a space was refused, so a tab, a NUL or a zero-width space
        made an address that looks like another account's, and `a@b@c`
        was an account name."""
        for email in ("tab\t@example.com", "new\nline@example.com",
                      "nul\x00@example.com", "zero​width@example.com",
                      "rtl‮@example.com", "nbsp @example.com",
                      "a@b@c", "a@@example.com", "alice@exam ple.com"):
            with self.subTest(email=email), self.assertRaises(accounts.AccountError):
                accounts.normalize_email(email)
        # Surrounding whitespace is still trimmed, as typed into a form.
        self.assertEqual(accounts.normalize_email("\t Alice@Example.com \n"),
                         "alice@example.com")

    def test_a_malformed_email_never_reaches_the_database(self):
        """A NUL in the sign-in email was sent as a query parameter, and the
        DataError it raised was reported as a database outage."""
        with mock.patch.object(db, "autocommit") as query, \
                mock.patch.object(crypto, "burn_password_check") as burn:
            self.assertIsNone(accounts.authenticate("a\x00@example.com", PASSWORD))
        query.assert_not_called()
        burn.assert_called_once_with(PASSWORD)

    def test_the_password_is_stored_only_as_a_scrypt_hash(self):
        self._user()
        row = _one("SELECT password_hash FROM users")
        self.assertTrue(row["password_hash"].startswith("scrypt$"))
        self.assertNotIn(PASSWORD, row["password_hash"])

    def test_listing_users_never_returns_the_hash(self):
        self._user("zoe@example.com")
        self._user("bob@example.com")
        rows = accounts.list_users()
        self.assertEqual([r["email"] for r in rows], ["bob@example.com", "zoe@example.com"])
        self.assertNotIn("password_hash", rows[0])

    def test_changing_an_unknown_user_is_an_error(self):
        with self.assertRaises(accounts.AccountError):
            accounts.set_password("nobody@example.com", PASSWORD)
        with self.assertRaises(accounts.AccountError):
            accounts.set_active("nobody@example.com", False)


class TestAuthenticate(AccountsTestCase):
    def test_the_right_password_signs_in_and_is_recorded(self):
        user = self._user()
        self.assertIsNone(_one("SELECT last_login_at FROM users")["last_login_at"])
        self.assertEqual(accounts.authenticate("alice@example.com", PASSWORD), user)
        self.assertIsNotNone(_one("SELECT last_login_at FROM users")["last_login_at"])

    def test_a_wrong_password_is_refused_and_not_recorded_as_a_login(self):
        self._user()
        self.assertIsNone(accounts.authenticate("alice@example.com", PASSWORD + "!"))
        self.assertIsNone(_one("SELECT last_login_at FROM users")["last_login_at"])

    def test_an_unknown_account_costs_a_password_check(self):
        """Otherwise "no such user" answers in microseconds and "wrong
        password" in a third of a second, and the gap lists the accounts."""
        for email in ("nobody@example.com", "not-an-email"):
            with self.subTest(email=email), \
                 mock.patch.object(crypto, "burn_password_check") as burn:
                self.assertIsNone(accounts.authenticate(email, PASSWORD))
                burn.assert_called_once_with(PASSWORD)

    def test_a_disabled_account_is_refused_and_costs_the_same(self):
        self._user()
        accounts.set_active("alice@example.com", False)
        with mock.patch.object(crypto, "burn_password_check") as burn:
            self.assertIsNone(accounts.authenticate("alice@example.com", PASSWORD))
        burn.assert_called_once_with(PASSWORD)

    def test_a_weaker_hash_is_upgraded_at_the_next_successful_sign_in(self):
        """Raising SCRYPT_N must reach existing accounts, and can only do so
        when the plaintext is in hand -- which is a correct sign-in, never a
        failed one."""
        self._user()
        with mock.patch.object(crypto, "SCRYPT_N", 2 ** 13):
            self.assertIsNone(accounts.authenticate("alice@example.com", "wrong password"))
            self.assertIn("$4096$", _one("SELECT password_hash FROM users")["password_hash"])
            self.assertIsNotNone(accounts.authenticate("alice@example.com", PASSWORD))
            upgraded = _one("SELECT password_hash FROM users")["password_hash"]
            self.assertIn("$8192$", upgraded)
            self.assertTrue(crypto.verify_password(PASSWORD, upgraded))


class TestSessions(AccountsTestCase):
    def test_the_cookie_value_is_never_stored(self):
        """Only its SHA-256 is, so reading user_sessions -- a backup, a
        replica, a leaked dump -- does not let anyone wear the session."""
        token = accounts.create_session(self._user(), ip="10.0.0.1", user_agent="curl/8")
        row = _one("SELECT token_hash, ip, user_agent FROM user_sessions")
        self.assertEqual(bytes(row["token_hash"]), hashlib.sha256(token.encode()).digest())
        self.assertNotIn(token, (row["ip"], row["user_agent"]))

    def test_a_session_resolves_to_its_user_and_nothing_else_does(self):
        user = self._user()
        token = accounts.create_session(user)
        self.assertEqual(accounts.session_user(token), user)
        for forged in (None, "", "forged", token + "x"):
            with self.subTest(token=forged):
                self.assertIsNone(accounts.session_user(forged))

    def test_an_expired_session_is_refused(self):
        token = accounts.create_session(self._user())
        with db.connection() as conn:
            conn.execute("UPDATE user_sessions SET expires_at = now() - interval '1 second'")
        accounts._forget_all()
        self.assertIsNone(accounts.session_user(token))

    def test_expired_sessions_are_swept_at_the_next_sign_in(self):
        user = self._user()
        accounts.create_session(user)
        with db.connection() as conn:
            conn.execute("UPDATE user_sessions SET expires_at = now() - interval '1 second'")
        accounts.create_session(user)
        self.assertEqual(_one("SELECT count(*) AS n FROM user_sessions")["n"], 1)

    def test_signing_out_ends_the_session_at_once_in_this_process(self):
        token = accounts.create_session(self._user())
        self.assertIsNotNone(accounts.session_user(token))     # now cached
        accounts.end_session(token)
        self.assertIsNone(accounts.session_user(token))
        self.assertEqual(_one("SELECT count(*) AS n FROM user_sessions")["n"], 0)

    def test_a_sign_out_elsewhere_is_noticed_within_the_cache_ttl(self):
        """Lookups are cached so every request does not pay a round trip.
        The price is bounded: another process's sign-out (here, the row
        vanishing underneath us) lands within _LOOKUP_TTL, not never."""
        user = self._user()
        token = accounts.create_session(user)
        clock = [1_000.0]
        fake_time = types.SimpleNamespace(monotonic=lambda: clock[0], time=time.time)
        with mock.patch.object(accounts, "time", fake_time):
            self.assertEqual(accounts.session_user(token), user)
            with db.connection() as conn:
                conn.execute("DELETE FROM user_sessions")
            clock[0] += accounts._LOOKUP_TTL - 1
            self.assertEqual(accounts.session_user(token), user, "served from cache")
            clock[0] += 2
            self.assertIsNone(accounts.session_user(token), "the cache never expired")

    def test_changing_a_password_signs_out_that_user_everywhere_and_no_one_else(self):
        alice = self._user()
        bob = self._user("bob@example.com")
        alice_tokens = [accounts.create_session(alice) for _ in range(2)]
        bob_token = accounts.create_session(bob)
        for token in alice_tokens:
            accounts.session_user(token)                        # warm the cache
        accounts.set_password("alice@example.com", "a new long password")
        for token in alice_tokens:
            self.assertIsNone(accounts.session_user(token))
        self.assertEqual(accounts.session_user(bob_token), bob)
        self.assertIsNone(accounts.authenticate("alice@example.com", PASSWORD))
        self.assertEqual(accounts.authenticate("alice@example.com", "a new long password"),
                         alice)

    def test_disabling_a_user_kills_their_sessions_for_good(self):
        """Re-enabling restores the account, not the sessions: a device
        that was signed in when access was pulled has to sign in again."""
        token = accounts.create_session(self._user())
        accounts.session_user(token)
        accounts.set_active("alice@example.com", False)
        self.assertIsNone(accounts.session_user(token))
        accounts.set_active("alice@example.com", True)
        self.assertIsNone(accounts.session_user(token))
        self.assertIsNotNone(accounts.authenticate("alice@example.com", PASSWORD))

    def test_a_user_disabled_behind_the_apps_back_is_still_refused(self):
        """The lookup joins on is_active, so a row edited by hand (or a
        set_active that failed half-way) cannot leave a live session."""
        token = accounts.create_session(self._user())
        with db.connection() as conn:
            conn.execute("UPDATE users SET is_active = false")
        accounts._forget_all()
        self.assertIsNone(accounts.session_user(token))


class TestApiTokens(AccountsTestCase):
    def test_the_plaintext_is_shown_once_and_only_its_hash_is_kept(self):
        token = accounts.create_api_token("nightly cron")
        row = _one("SELECT label, token_hash FROM api_tokens")
        self.assertEqual(row["label"], "nightly cron")
        self.assertEqual(bytes(row["token_hash"]), hashlib.sha256(token.encode()).digest())
        listed = accounts.list_api_tokens()[0]
        self.assertNotIn("token_hash", listed)
        self.assertNotIn(token, [str(v) for v in listed.values()])

    def test_a_token_works_until_it_is_revoked(self):
        token = accounts.create_api_token("nightly cron")
        self.assertTrue(accounts.api_token_valid(token))        # now cached
        token_id = accounts.list_api_tokens()[0]["id"]
        self.assertTrue(accounts.revoke_api_token(token_id))
        self.assertFalse(accounts.api_token_valid(token), "revocation waited on the cache")
        self.assertFalse(accounts.revoke_api_token(token_id), "revoked twice")
        self.assertIsNotNone(accounts.list_api_tokens()[0]["revoked_at"])

    def test_anything_else_is_refused(self):
        accounts.create_api_token("nightly cron")
        for token in (None, "", "forged"):
            with self.subTest(token=token):
                self.assertFalse(accounts.api_token_valid(token))

    def test_a_token_expires_on_its_own(self):
        """A token is pasted into a script and forgotten, so it outlives the
        reason it was made. Nothing but an expiry ends those."""
        token = accounts.create_api_token("nightly cron", days=90)
        self.assertTrue(accounts.api_token_valid(token))
        row = accounts.list_api_tokens()[0]
        self.assertEqual(row["state"], "live")
        self.assertIsNotNone(row["expires_at"])
        days = (row["expires_at"] - row["created_at"]).total_seconds() / 86400
        self.assertAlmostEqual(days, 90, delta=0.01)

    def test_an_expired_token_is_refused_and_says_so(self):
        token = accounts.create_api_token("nightly cron", days=1)
        self.assertTrue(accounts.api_token_valid(token))        # now cached
        with db.connection() as conn:
            conn.execute("UPDATE api_tokens SET expires_at = now() - interval '1 second'")
        accounts._forget_all()
        self.assertFalse(accounts.api_token_valid(token), "an expired token was accepted")
        row = accounts.list_api_tokens()[0]
        self.assertEqual(row["state"], "expired")
        self.assertIsNone(row["revoked_at"], "expiry is not revocation")
        self.assertEqual(accounts.list_api_tokens(live_only=True), [])

    def test_the_default_is_an_end_date_not_forever(self):
        accounts.create_api_token("nightly cron")
        self.assertIsNotNone(accounts.list_api_tokens()[0]["expires_at"],
                             "a token minted without a stated lifetime never ends")
        self.assertEqual(accounts.DEFAULT_TOKEN_DAYS, 90)

    def test_until_revoked_is_still_available(self):
        """Some callers genuinely want one: a deploy key an operator rotates
        on their own schedule."""
        token = accounts.create_api_token("the long-lived one", days=None)
        self.assertTrue(accounts.api_token_valid(token))
        self.assertIsNone(accounts.list_api_tokens()[0]["expires_at"])
        self.assertEqual(accounts.list_api_tokens()[0]["state"], "live")

    def test_a_lifetime_is_bounded_and_whole(self):
        """`days` arrives from a request body, so it is checked, not trusted.
        A bool is an int in Python, and True would otherwise mint a one-day
        token for a caller who sent `"days": true`."""
        for days in (0, -1, 366, 1.5, "90", True):
            with self.subTest(days=days), self.assertRaises(accounts.AccountError):
                accounts.create_api_token("nightly cron", days=days)
        self.assertEqual(_one("SELECT count(*) AS n FROM api_tokens")["n"], 0)

    def test_a_label_is_bounded(self):
        """The column is unbounded text and the value now arrives from a
        request rather than from an operator's own terminal."""
        with self.assertRaises(accounts.AccountError):
            accounts.create_api_token("x" * (accounts.MAX_LABEL_LENGTH + 1))

    def test_the_expiry_is_the_database_clock_not_this_process(self):
        """A host whose clock is minutes off would otherwise mint tokens that
        expire early or late by that much, measured against the now() the
        validator reads from the server."""
        source = inspect.getsource(accounts.create_api_token)
        self.assertIn("now() + make_interval", source)
        self.assertNotIn("datetime", source)

    def test_deleting_removes_the_row_and_stops_the_token_at_once(self):
        """Revoking keeps the record; deleting throws it away. Either way
        the lookup cache must not keep answering for 30 seconds."""
        token = accounts.create_api_token("nightly cron")
        self.assertTrue(accounts.api_token_valid(token))        # now cached
        token_id = accounts.list_api_tokens()[0]["id"]
        self.assertTrue(accounts.delete_api_token(token_id))
        self.assertFalse(accounts.api_token_valid(token), "a deleted token was accepted")
        self.assertEqual(accounts.list_api_tokens(), [])
        self.assertEqual(_one("SELECT count(*) AS n FROM api_tokens")["n"], 0)

    def test_deleting_what_is_not_there_says_so(self):
        self.assertFalse(accounts.delete_api_token(999))

    def test_a_revoked_token_can_still_be_deleted(self):
        """Which is the point: the list fills with revoked rows."""
        accounts.create_api_token("nightly cron")
        token_id = accounts.list_api_tokens()[0]["id"]
        accounts.revoke_api_token(token_id)
        self.assertTrue(accounts.delete_api_token(token_id))
        self.assertEqual(accounts.list_api_tokens(), [])

    def test_the_password_check_reads_the_hash_fresh(self):
        """A password changed in another browser takes effect here at once,
        so the check cannot be satisfied by an old session's idea of it."""
        user = self._user()
        self.assertTrue(accounts.password_matches(user, PASSWORD))
        self.assertFalse(accounts.password_matches(user, PASSWORD + "x"))
        accounts.set_password("alice@example.com", "a different long password")
        self.assertFalse(accounts.password_matches(user, PASSWORD))
        self.assertTrue(accounts.password_matches(user, "a different long password"))

    def test_a_disabled_account_matches_nothing(self):
        user = self._user()
        with db.connection() as conn:
            conn.execute("UPDATE users SET is_active = false")
        self.assertFalse(accounts.password_matches(user, PASSWORD))

    def test_an_empty_password_is_not_a_match(self):
        user = self._user()          # creating it twice is an error, not a test
        for password in ("", None):
            with self.subTest(password=password):
                self.assertFalse(accounts.password_matches(user, password))

    def test_a_token_needs_a_label_saying_what_uses_it(self):
        """An unlabeled token cannot be revoked with confidence later."""
        for label in ("", "   "):
            with self.subTest(label=label), self.assertRaises(accounts.AccountError):
                accounts.create_api_token(label)

    def test_creator_and_last_use_are_recorded(self):
        user = self._user()
        token = accounts.create_api_token("ci", created_by=user)
        self.assertIsNone(accounts.list_api_tokens()[0]["last_used_at"])
        accounts.api_token_valid(token)
        listed = accounts.list_api_tokens()[0]
        self.assertEqual(listed["created_by"], "alice@example.com")
        self.assertIsNotNone(listed["last_used_at"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
