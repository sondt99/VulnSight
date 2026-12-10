"""Operator commands (modules/admin.py) and the import from the pre-PostgreSQL files."""

import base64
import contextlib
import hashlib
import io
import json
import os
import sqlite3
import sys
import tempfile
import time
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import unittest
from unittest import mock

import psycopg
import psycopg_pool
from pgtest import PgTestCase
from psycopg import conninfo, sql

from modules import accounts, admin, ai_store, crypto, db, osv_client
from modules.schema import MIGRATIONS

PASSWORD = "correct horse battery"


def run(argv, stdin=""):
    """admin.main(argv) with *stdin* piped in; returns what it printed.

    A StringIO is not a TTY, so secrets are read one per line, the way a
    script or `echo ... |` would supply them.
    """
    out = io.StringIO()
    with mock.patch.object(sys, "stdin", io.StringIO(stdin)), \
         contextlib.redirect_stdout(out):
        admin.main(argv)
    return out.getvalue()


def exit_message(argv, stdin=""):
    """What the command exits with. An exit is the expected outcome here, so
    returning normally is the failure."""
    try:
        run(argv, stdin)
    except SystemExit as exc:
        return str(exc.code)
    raise AssertionError(f"{argv} exited normally")


class TestWithoutADatabase(unittest.TestCase):
    def setUp(self):
        patcher = mock.patch.object(db, "database_url", return_value="")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_secret_key_needs_no_database(self):
        """It is the first command of a fresh install, before any database."""
        key = run(["secret-key"]).strip()
        self.assertEqual(len(base64.urlsafe_b64decode(key + "=")), 32)

    def test_everything_else_says_what_is_missing(self):
        with self.assertRaises(SystemExit) as caught:
            run(["user", "list"])
        self.assertIn("DATABASE_URL is not set", str(caught.exception.code))


class AdminTestCase(PgTestCase, unittest.TestCase):
    def setUp(self):
        super().setUp()
        for name, value in (("SCRYPT_N", 2 ** 12), ("_dummy_hash", None)):
            patcher = mock.patch.object(crypto, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.dict(os.environ,
                                  {crypto.SECRET_KEY_ENV: crypto.generate_secret_key()})
        patcher.start()
        self.addCleanup(patcher.stop)



class TestMigrate(AdminTestCase):
    def test_it_reports_every_applied_version(self):
        output = run(["migrate"])
        self.assertIn("applied 0 migration(s)", output)
        self.assertIn(str([m.version for m in MIGRATIONS]), output)


class TestUsers(AdminTestCase):
    def test_the_password_comes_from_stdin_exactly_as_typed(self):
        """Never from argv, where it lands in shell history and `ps`. Only
        the line ending is stripped: a .strip() would silently change a
        password that begins or ends with a space."""
        output = run(["user", "add", "alice@example.com"], stdin="  spaced pass  \n")
        self.assertIn("created user alice@example.com", output)
        self.assertNotIn("spaced pass", output)
        self.assertIsNotNone(accounts.authenticate("alice@example.com", "  spaced pass  "))
        self.assertIsNone(accounts.authenticate("alice@example.com", "spaced pass"))

    def test_on_a_terminal_the_password_is_asked_for_twice(self):
        tty = mock.Mock(isatty=mock.Mock(return_value=True))
        with mock.patch.object(sys, "stdin", tty), \
             mock.patch.object(admin.getpass, "getpass",
                               side_effect=[PASSWORD, PASSWORD + "typo"]), \
             contextlib.redirect_stdout(io.StringIO()), \
             self.assertRaises(SystemExit) as caught:
            admin.main(["user", "add", "alice@example.com"])
        self.assertIn("did not match", str(caught.exception.code))
        self.assertEqual(accounts.count_users(), 0)

    def test_empty_stdin_is_an_error_not_an_empty_password(self):
        self.assertIn("nothing on standard input",
                      exit_message(["user", "add", "alice@example.com"]))

    def test_bad_requests_are_one_line_messages_not_tracebacks(self):
        run(["user", "add", "alice@example.com"], stdin=PASSWORD + "\n")
        self.assertIn("already exists",
                      exit_message(["user", "add", "alice@example.com"], stdin=PASSWORD + "\n"))
        self.assertIn("not a valid email",
                      exit_message(["user", "add", "not-an-email"], stdin=PASSWORD + "\n"))
        self.assertIn("at least",
                      exit_message(["user", "add", "bob@example.com"], stdin="short\n"))
        self.assertIn("needs an email", exit_message(["user", "add"]))
        self.assertIn("no user", exit_message(["user", "disable", "nobody@example.com"]))

    def test_passwd_disable_and_enable(self):
        run(["user", "add", "alice@example.com"], stdin=PASSWORD + "\n")
        output = run(["user", "passwd", "alice@example.com"], stdin="a brand new password\n")
        self.assertIn("signed out", output)
        self.assertIsNotNone(accounts.authenticate("alice@example.com", "a brand new password"))
        run(["user", "disable", "alice@example.com"])
        self.assertIsNone(accounts.authenticate("alice@example.com", "a brand new password"))
        run(["user", "enable", "alice@example.com"])
        self.assertIsNotNone(accounts.authenticate("alice@example.com", "a brand new password"))

    def test_the_list_shows_accounts_and_no_hashes(self):
        run(["user", "add", "alice@example.com"], stdin=PASSWORD + "\n")
        output = run(["user", "list"])
        self.assertIn("alice@example.com", output)
        self.assertNotIn("scrypt$", output)


class TestAiCommands(AdminTestCase):
    URL = "https://open.bigmodel.cn/api/paas/v4"

    def test_provider_set_list_and_activate(self):
        run(["ai", "provider", "set", "glm", "--base-url", self.URL, "--model", "glm-5.3",
             "--activate"])
        run(["ai", "provider", "set", "openai", "--base-url", "https://o.example",
             "--model", "gpt"])
        self.assertIn("openai", run(["ai", "provider", "list"]))
        provider = ai_store.load_provider()
        self.assertEqual(provider.name if provider else None, "glm")
        run(["ai", "provider", "activate", "openai"])
        provider = ai_store.load_provider()
        self.assertEqual(provider.name if provider else None, "openai")
        self.assertIn("no provider named", exit_message(["ai", "provider", "activate", "nope"]))
        self.assertIn("needs NAME",
                      exit_message(["ai", "provider", "set", "x", "--model", "m"]))

    def test_keys_are_read_from_stdin_and_only_fingerprints_are_printed(self):
        run(["ai", "provider", "set", "glm", "--base-url", self.URL, "--model", "glm-5.3"])
        output = run(["ai", "key", "add", "glm"], stdin="sk-one, sk-two,,sk-one\n")
        fp_one, fp_two = crypto.key_fingerprint("sk-one"), crypto.key_fingerprint("sk-two")
        self.assertEqual(output.splitlines(),
                         [f"added: {fp_one}", f"added: {fp_two}", f"already stored: {fp_one}"])
        listed = run(["ai", "key", "list", "glm"])
        self.assertIn(fp_one, listed)
        self.assertNotIn("sk-one", listed)
        self.assertIn("removed 1 key(s)", run(["ai", "key", "remove", "glm", fp_one[:8]]))
        provider = ai_store.load_provider("glm")
        self.assertEqual(provider.tokens if provider else None, ["sk-two"])

    def test_a_missing_secret_key_is_a_message_not_a_traceback(self):
        """`ai key add` without VULNSIGHT_SECRET_KEY died with a traceback; the
        fix is one line in the environment, and the message has to say so."""
        run(["ai", "provider", "set", "glm", "--base-url", self.URL, "--model", "glm-5.3"])
        with mock.patch.dict(os.environ, {crypto.SECRET_KEY_ENV: ""}):
            message = exit_message(["ai", "key", "add", "glm"], stdin="sk-one\n")
        self.assertIn(crypto.SECRET_KEY_ENV, message)
        self.assertEqual(ai_store.list_keys("glm"), [])

    def test_import_env_moves_the_environment_provider_into_the_database(self):
        """The upgrade path from keys-in-.env. Running it twice must not
        duplicate keys, so an operator can re-run it without thinking."""
        env = {"CVE_AI_PROVIDER": "glm", "GLM_TOKEN": "env-k1, env-k2", "GLM_MODEL": "glm-5.3",
               "GLM_BASE_URL": "", "AI_TOKEN": "", "AI_BASE_URL": "", "AI_MODEL": ""}
        with mock.patch.dict(os.environ, env):
            output = run(["ai", "import-env"])
            self.assertIn("with 2 new key(s) of 2", output)
            self.assertNotIn("env-k1", output)
            self.assertIn("with 0 new key(s) of 2", run(["ai", "import-env"]))
        provider = ai_store.load_provider()
        assert provider is not None
        # GLM_BASE_URL unset: the provider's documented default applies.
        self.assertEqual((provider.name, provider.base_url, provider.tokens),
                         ("glm", self.URL, ["env-k1", "env-k2"]))

    def test_import_env_with_nothing_to_import_says_so(self):
        with mock.patch.dict(os.environ, {"CVE_AI_PROVIDER": ""}):
            self.assertIn("CVE_AI_PROVIDER is not set", exit_message(["ai", "import-env"]))


class TestMistakesAreOneLineMessages(AdminTestCase):
    """Each of these was a traceback: the database's own refusal (a CHECK, a
    foreign key), or a library error nobody turned into a sentence."""

    URL = "https://open.bigmodel.cn/api/paas/v4"

    def _provider(self):
        run(["ai", "provider", "set", "glm", "--base-url", self.URL, "--model", "glm-5.3"])

    def test_a_bad_provider_name(self):
        message = exit_message(["ai", "provider", "set", "Bad Name!",
                                "--base-url", self.URL, "--model", "m"])
        self.assertIn("invalid provider name", message)

    def test_a_blank_base_url_or_model(self):
        for flags in (["--base-url", "  ", "--model", "m"],
                      ["--base-url", self.URL, "--model", ""]):
            with self.subTest(flags=flags):
                self.assertIn("none of them blank",
                              exit_message(["ai", "provider", "set", "glm", *flags]))
        self.assertEqual(ai_store.list_providers(), [])

    def test_a_key_for_a_provider_that_does_not_exist_is_refused_before_the_prompt(self):
        """Empty stdin: had it prompted first, the message would be "nothing
        on standard input" -- the operator pastes a secret, then learns the
        provider was never there."""
        self.assertIn("no provider named 'nope'", exit_message(["ai", "key", "add", "nope"]))

    def test_no_keys_given_is_a_failure_not_a_silent_success(self):
        self._provider()
        for stdin in ("\n", " , ,\n"):
            with self.subTest(stdin=stdin):
                self.assertEqual(exit_message(["ai", "key", "add", "glm"], stdin=stdin),
                                 "no keys given")

    def test_adding_a_key_under_the_wrong_secret_is_refused(self):
        self._provider()
        run(["ai", "key", "add", "glm"], stdin="sk-one\n")
        with mock.patch.dict(os.environ, {crypto.SECRET_KEY_ENV: crypto.generate_secret_key()}):
            message = exit_message(["ai", "key", "add", "glm"], stdin="sk-two\n")
        self.assertIn(crypto.key_fingerprint("sk-one"), message)
        self.assertIn("do not decrypt", message)
        provider = ai_store.load_provider("glm")
        self.assertEqual(provider.tokens if provider else None, ["sk-one"])

    def test_a_bad_fingerprint_prefix(self):
        self._provider()
        self.assertIn("6 hex characters", exit_message(["ai", "key", "remove", "glm", "zz"]))

    def test_a_blank_token_label(self):
        self.assertIn("needs a label", exit_message(["token", "create", "   "]))

    def test_token_revoke_takes_ascii_digits_only(self):
        """"١" passed isdigit() and int() read it as 1 -- revoking a token
        nobody named; "²" passed isdigit() and int() raised."""
        token = run(["token", "create", "kept"]).splitlines()[-1]
        self.assertEqual(accounts.list_api_tokens()[0]["id"], 1)
        for value in ("١", "²", "1٢", "+1", " 1"):
            with self.subTest(value=value):
                self.assertIn("numeric ID", exit_message(["token", "revoke", value]))
        self.assertTrue(accounts.api_token_valid(token))

    def test_an_unknown_ecosystem(self):
        self.assertIn("not supported", exit_message(["osv", "refresh", "cobol"]))

    def test_a_migration_whose_body_changed(self):
        first = MIGRATIONS[0]
        with db.connection() as conn:
            conn.execute("UPDATE schema_migrations SET checksum = 'tampered' "
                         "WHERE version = %s", (first.version,))
        try:
            message = exit_message(["migrate"])
        finally:
            # Not addCleanup: that runs after tearDown has let go of the
            # test database, and this process keeps using it afterwards.
            with db.connection() as conn:
                conn.execute(
                    "UPDATE schema_migrations SET checksum = %s WHERE version = %s",
                    (hashlib.sha256(first.sql.encode("utf-8")).hexdigest(), first.version))
        self.assertTrue(message.startswith("cannot migrate:"), message)
        self.assertIn("different body", message)

    def _unreachable(self, **overrides):
        """main() as it runs when the pool cannot get a connection, against
        a DSN that really fails, so the cause in the message is libpq's."""
        dsn = conninfo.make_conninfo(db.database_url(), **overrides)
        timeout = psycopg_pool.PoolTimeout("couldn't get a connection after 15.00 sec")
        with mock.patch.object(db, "database_url", return_value=dsn), \
             mock.patch.object(db, "migrate", side_effect=timeout):
            return exit_message(["user", "list"])

    def test_a_wrong_database_password_names_the_cause(self):
        message = self._unreachable(password="not-the-password")
        self.assertTrue(message.startswith("could not reach the database: "), message)
        self.assertIn("password authentication failed", message)
        self.assertNotIn("not-the-password", message)
        self.assertEqual(len(message.splitlines()), 1)

    def test_a_server_that_is_not_there_names_the_cause(self):
        message = self._unreachable(host="127.0.0.1", port="1")
        self.assertTrue(message.startswith("could not reach the database: "), message)
        self.assertIn("refused", message)
        self.assertEqual(len(message.splitlines()), 1)


class TestTokenAndOsvCommands(AdminTestCase):
    def test_a_token_is_printed_once_at_creation_and_never_listed(self):
        token = run(["token", "create", "nightly cron"]).splitlines()[-1]
        self.assertTrue(accounts.api_token_valid(token))
        listed = run(["token", "list"])
        self.assertIn("nightly cron", listed)
        self.assertNotIn(token, listed)
        token_id = str(accounts.list_api_tokens()[0]["id"])
        self.assertIn(f"revoked token {token_id}", run(["token", "revoke", token_id]))
        self.assertFalse(accounts.api_token_valid(token))

    def test_token_mistakes_are_messages(self):
        self.assertIn("needs a LABEL", exit_message(["token", "create"]))
        self.assertIn("numeric ID", exit_message(["token", "revoke", "abc"]))
        self.assertIn("no active token", exit_message(["token", "revoke", "999"]))

    def test_osv_refresh_forces_a_download_of_the_named_ecosystems(self):
        state = types.SimpleNamespace(record_count=3, skipped_count=1)
        with mock.patch.object(osv_client, "ingest_ecosystem", return_value=state) as ingest:
            output = run(["osv", "refresh", "npm", "--rebuild"])
        ingest.assert_called_once_with("npm", force=True, rebuild_dictionary=True)
        self.assertIn("npm: 3 records (1 skipped)", output)

    def test_osv_with_nothing_ingested(self):
        self.assertIn("(none)", run(["osv", "status"]))
        self.assertIn("nothing ingested yet", exit_message(["osv", "refresh"]))


# The two SQLite schemas that shipped. v1/v2 keyed rows by ghsa_id and had
# no fingerprint column; v3 renamed the key, and v4 started writing
# advisory_id inside the JSON too.
_V1_SCHEMA = """
CREATE TABLE advisories (ghsa_id TEXT PRIMARY KEY, cve_id TEXT, severity TEXT,
                         data TEXT NOT NULL, fetched_at REAL NOT NULL);
CREATE TABLE ai_classification (ghsa_id TEXT NOT NULL, category TEXT NOT NULL,
                                is_match INTEGER NOT NULL, confidence REAL NOT NULL,
                                vuln_type TEXT, reason TEXT, model TEXT,
                                created_at REAL NOT NULL,
                                PRIMARY KEY (ghsa_id, category));
"""
_CURRENT_SCHEMA = """
CREATE TABLE advisories (advisory_id TEXT PRIMARY KEY, cve_id TEXT, severity TEXT,
                         data TEXT NOT NULL, fetched_at REAL NOT NULL);
CREATE TABLE ai_classification (advisory_id TEXT NOT NULL, category TEXT NOT NULL,
                                is_match INTEGER NOT NULL, confidence REAL NOT NULL,
                                vuln_type TEXT, reason TEXT, model TEXT,
                                fingerprint TEXT, created_at REAL NOT NULL,
                                PRIMARY KEY (advisory_id, category));
"""


class TestImportLegacy(AdminTestCase):
    def setUp(self):
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def _sqlite(self, schema, advisories=(), verdicts=(), name="advisories.db"):
        path = os.path.join(self.tmp, name)
        with contextlib.closing(sqlite3.connect(path)) as conn, conn:
            conn.executescript(schema)
            conn.executemany("INSERT INTO advisories VALUES (?, ?, ?, ?, ?)", advisories)
            width = 9 if "fingerprint" in schema else 8
            conn.executemany(
                f"INSERT INTO ai_classification VALUES ({', '.join('?' * width)})", verdicts)
        return path

    def _row(self, table, advisory_id):
        with db.connection() as conn:
            row = conn.execute(
                sql.SQL("SELECT * FROM {} WHERE advisory_id = %s").format(
                    sql.Identifier(table)),
                (advisory_id,)).fetchone()
        assert row is not None, f"{advisory_id} is not in {table}"
        return row

    def _advisory(self, advisory_id):
        return self._row("advisories", advisory_id)

    def _verdict(self, advisory_id):
        return self._row("ai_classifications", advisory_id)

    def test_a_v1_database_imports_with_the_id_written_into_the_record(self):
        """/api/ai/classify keys results by the record's own advisory_id;
        a v1 record without one would be read back and dropped."""
        path = self._sqlite(_V1_SCHEMA, advisories=[
            ("GHSA-aaaa", "CVE-2024-1", "high", json.dumps({"summary": "old row"}), 100.0),
            ("GHSA-torn", None, None, '{"summary": "half writ', 100.0),
            ("GHSA-list", None, None, "[1, 2]", 100.0),
        ], verdicts=[("GHSA-aaaa", "idor", 1, 0.9, "IDOR", "why", "glm-4", 100.0)])
        stats = admin.import_legacy_sqlite(path)
        self.assertEqual(stats, {"advisories": 1, "advisories_skipped": 2,
                                 "classifications": 1, "classifications_skipped": 0})
        row = self._advisory("GHSA-aaaa")
        self.assertEqual(row["data"], {"summary": "old row", "advisory_id": "GHSA-aaaa"})
        self.assertEqual((row["cve_id"], row["severity"]), ("CVE-2024-1", "high"))
        verdict = self._verdict("GHSA-aaaa")
        self.assertEqual((verdict["category"], verdict["is_match"], verdict["fingerprint"]),
                         ("idor", True, None))

    def test_a_current_database_keeps_its_verdict_fingerprints(self):
        """Without the fingerprint every imported verdict is a cache miss,
        and the first classify pass pays for all of them again."""
        record = {"advisory_id": "GHSA-bbbb", "summary": "s"}
        path = self._sqlite(_CURRENT_SCHEMA,
                            advisories=[("GHSA-bbbb", None, "low", json.dumps(record), 5.0)],
                            verdicts=[("GHSA-bbbb", "ssrf", 0, 0.2, None, "no", "m",
                                       "fp-123", 5.0)])
        admin.import_legacy_sqlite(path)
        self.assertEqual(self._advisory("GHSA-bbbb")["data"], record)
        self.assertEqual(self._verdict("GHSA-bbbb")["fingerprint"], "fp-123")

    def test_an_older_copy_never_replaces_a_newer_row(self):
        """The import may run after the app has been live on PostgreSQL for
        a while. A stale advisories.db must not roll fresh rows back."""
        with db.connection() as conn:
            for advisory_id in ("GHSA-live", "GHSA-stale"):
                conn.execute(
                    "INSERT INTO advisories VALUES (%s, NULL, NULL, %s, 200)",
                    (advisory_id, json.dumps({"advisory_id": advisory_id, "v": "postgres"})))
                conn.execute(
                    """INSERT INTO ai_classifications VALUES
                       (%s, 'idor', true, 0.9, NULL, 'postgres', 'm', NULL, 200)""",
                    (advisory_id,))
        path = self._sqlite(_CURRENT_SCHEMA, advisories=[
            ("GHSA-live", None, None, json.dumps({"v": "sqlite"}), 100.0),
            ("GHSA-stale", None, None, json.dumps({"v": "sqlite"}), 300.0),
        ], verdicts=[
            ("GHSA-live", "idor", 0, 0.1, None, "sqlite", "m", None, 100.0),
            ("GHSA-stale", "idor", 0, 0.1, None, "sqlite", "m", None, 300.0),
        ])
        admin.import_legacy_sqlite(path)
        self.assertEqual(self._advisory("GHSA-live")["data"]["v"], "postgres")
        self.assertEqual(self._verdict("GHSA-live")["reason"], "postgres")
        self.assertEqual(self._advisory("GHSA-stale")["data"]["v"], "sqlite")
        self.assertEqual(self._verdict("GHSA-stale")["reason"], "sqlite")

    def test_the_source_file_is_never_written(self):
        """It is often the operator's only copy of years of verdicts."""
        path = self._sqlite(_V1_SCHEMA, advisories=[
            ("GHSA-aaaa", None, None, json.dumps({}), 1.0)])
        with open(path, "rb") as fh:
            before = hashlib.sha256(fh.read()).hexdigest()
        admin.import_legacy_sqlite(path)
        admin.import_legacy_sqlite(path)
        with open(path, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(), before)
        self.assertEqual(sorted(os.listdir(self.tmp)), ["advisories.db"])

    def test_the_cli_reports_what_it_read_and_what_the_database_holds(self):
        path = self._sqlite(_V1_SCHEMA, advisories=[
            ("GHSA-aaaa", None, None, json.dumps({}), 1.0),
            ("GHSA-torn", None, None, "{", 1.0)])
        output = run(["import-legacy", "--sqlite", path])
        self.assertIn("advisories: read 1 (skipped 1 unreadable); database now holds 1", output)
        self.assertIn("give --sqlite", exit_message(["import-legacy"]))
        missing = os.path.join(self.tmp, "nope.db")
        self.assertIn("no such file", exit_message(["import-legacy", "--sqlite", missing]))

    def test_cooldowns_import_without_shortening_a_live_one(self):
        now = time.time()
        ai_store.extend_cooldown("fp-long", now + 7200)
        path = os.path.join(self.tmp, ".ai_key_cooldown.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"fp-long": now + 60, "fp-new": now + 3600,
                       "fp-junk": "tomorrow"}, fh)
        self.assertIn("key cooldowns: imported 2", run(["import-legacy", "--cooldown", path]))
        self.assertEqual(ai_store.load_cooldowns(["fp-long", "fp-new", "fp-junk"]),
                         {"fp-long": now + 7200, "fp-new": now + 3600})

    def test_a_cooldown_file_that_is_not_a_mapping(self):
        path = os.path.join(self.tmp, "cooldown.json")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("[1, 2]")
        self.assertEqual(admin.import_legacy_cooldowns(path), (0, 0))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{not json")
        with self.assertRaises(SystemExit):
            admin.import_legacy_cooldowns(path)

    def test_only_a_plausible_future_time_is_a_cooldown(self):
        """`true` is an int to isinstance, and 1e400 parses as infinity --
        stored as such, it parked that key for ever."""
        now = time.time()
        path = os.path.join(self.tmp, "cooldown.json")
        with open(path, "w", encoding="utf-8") as fh:
            # Written by hand: json.dump cannot produce 1e400 or a 400-digit int.
            big = "1" + "0" * 400
            fh.write(f'{{"bool": true, "inf": 1e400, "nan": NaN, "big": {big}, '
                     f'"past": {now - 10!r}, "far": {now + 2 * 365 * 86400!r}, '
                     f'"text": "soon", "": {now + 60!r}, "ok": {now + 3600!r}}}')
        self.assertEqual(admin.import_legacy_cooldowns(path), (1, 8))
        stored = ai_store.load_cooldowns(
            ["bool", "inf", "nan", "big", "past", "far", "text", "", "ok"])
        self.assertEqual(stored, {"ok": now + 3600})

    def test_one_bad_value_skips_its_row_not_its_table(self):
        """A non-numeric confidence, a text timestamp or a lone surrogate
        used to abort the whole table -- after the other table had already
        committed."""
        bad_utf8 = "CAST(X'ff' AS TEXT)"     # bytes no UTF-8 decoder accepts
        path = self._sqlite(_CURRENT_SCHEMA, advisories=[
            ("GHSA-good", "CVE-1", "high", json.dumps({"s": "fine"}), 1.0),
            # An escaped lone surrogate: valid JSON, not encodable as UTF-8.
            ("GHSA-surrogate", None, None, '{"s": "\\ud800"}', 1.0),
            ("GHSA-text-time", None, None, json.dumps({}), "yesterday"),
            ("GHSA-nan", None, None, '{"s": NaN}', 1.0),
        ], verdicts=[
            ("GHSA-good", "idor", 1, 0.9, None, "ok", "m", "fp", 1.0),
            ("GHSA-good", "sqli", 0, "high", None, "bad conf", "m", None, 1.0),
            ("GHSA-good", "xss", 0, 0.1, None, "bad time", "m", None, "2024-01-01"),
            ("GHSA-good", "ssrf", "false", 0.1, None, "bad bool", "m", None, 1.0),
            ("GHSA-good", "rce", 1, 7.5, None, "clamped", "m", None, 1.0),
        ])
        with contextlib.closing(sqlite3.connect(path)) as conn, conn:
            conn.execute(f"INSERT INTO advisories VALUES ('GHSA-bytes', {bad_utf8}, "
                         f"NULL, '{{}}', 1.0)")
            conn.execute(f"INSERT INTO ai_classification VALUES ('GHSA-good', 'lfi', 0, "
                         f"0.5, NULL, {bad_utf8}, 'm', NULL, 1.0)")
        stats = admin.import_legacy_sqlite(path)
        self.assertEqual(stats, {"advisories": 2, "advisories_skipped": 3,
                                 "classifications": 2, "classifications_skipped": 4})
        self.assertEqual(self._advisory("GHSA-surrogate")["data"],
                         {"s": "\ud800", "advisory_id": "GHSA-surrogate"})
        with db.connection() as conn:
            rows = conn.execute("SELECT category, confidence FROM ai_classifications "
                                "ORDER BY category").fetchall()
        self.assertEqual([(r["category"], r["confidence"]) for r in rows],
                         [("idor", 0.9), ("rce", 1.0)])

    def test_both_tables_land_in_one_transaction(self):
        """The advisories committed on their own, so a failure in the
        verdicts left half an import behind."""
        path = self._sqlite(_CURRENT_SCHEMA,
                            advisories=[("GHSA-a", None, None, json.dumps({}), 1.0)],
                            verdicts=[("GHSA-a", "idor", 1, 0.9, None, "r", "m", None, 1.0)])
        real = psycopg.Cursor.executemany
        calls = []

        def second_one_fails(cursor, query, params_seq, **kwargs):
            calls.append(query)
            if len(calls) == 2:
                raise psycopg.errors.QueryCanceled("injected")
            return real(cursor, query, params_seq, **kwargs)

        with mock.patch.object(psycopg.Cursor, "executemany", second_one_fails), \
             self.assertRaises(psycopg.errors.QueryCanceled):
            admin.import_legacy_sqlite(path)
        self.assertEqual(len(calls), 2)
        with db.connection() as conn:
            row = conn.execute("SELECT count(*) AS n FROM advisories").fetchone()
        self.assertEqual(row["n"] if row else None, 0, "the advisories committed alone")

    def _wal(self, path):
        with contextlib.closing(sqlite3.connect(path)) as conn:
            self.assertEqual(conn.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")

    @unittest.skipIf(hasattr(os, "geteuid") and os.geteuid() == 0,
                     "root ignores directory permissions")
    def test_a_wal_database_in_a_read_only_directory_still_imports(self):
        """The shipped advisories.db is in WAL mode. `mode=ro` needs a -shm
        file beside it, so from a read-only directory every read failed with
        "attempt to write a readonly database"."""
        folder = os.path.join(self.tmp, "readonly")
        os.mkdir(folder)
        path = os.path.join(folder, "advisories.db")
        with contextlib.closing(sqlite3.connect(path)) as conn, conn:
            conn.executescript(_V1_SCHEMA)
            conn.execute("INSERT INTO advisories VALUES ('GHSA-a', NULL, NULL, '{}', 1.0)")
        self._wal(path)
        os.chmod(folder, 0o555)
        self.addCleanup(os.chmod, folder, 0o755)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            stats = admin.import_legacy_sqlite(path)
        self.assertEqual(stats["advisories"], 1)
        self.assertIn("immutable=1", err.getvalue())
        self.assertIn("-wal", err.getvalue(), "the warning does not say what is lost")
        self.assertEqual(os.listdir(folder), ["advisories.db"])

    def test_a_readable_wal_database_is_read_with_its_log(self):
        """immutable=1 is the fallback, not the default: it ignores rows
        still in the -wal, and a writable directory has no reason to lose
        them."""
        path = self._sqlite(_V1_SCHEMA)
        self._wal(path)
        writer = sqlite3.connect(path)
        self.addCleanup(writer.close)
        writer.execute("PRAGMA wal_autocheckpoint=0")
        writer.execute("INSERT INTO advisories VALUES ('GHSA-in-wal', NULL, NULL, '{}', 1.0)")
        writer.commit()
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            stats = admin.import_legacy_sqlite(path)
        self.assertEqual(stats["advisories"], 1, "a row still in the WAL was missed")
        self.assertEqual(err.getvalue(), "")

    def test_a_file_that_is_not_a_sqlite_database(self):
        path = os.path.join(self.tmp, "notes.db")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("these are not the rows you are looking for\n" * 20)
        self.assertIn("cannot be read as a SQLite database",
                      exit_message(["import-legacy", "--sqlite", path]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
