"""Tests for modules/db.py: which database is used, transactions, migrations."""

import contextlib
import json
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import threading
import time
import unittest
from unittest import mock

import psycopg
import psycopg_pool
from psycopg import sql
from psycopg.conninfo import make_conninfo

import pgtest
from modules import cache, db, schema
from modules.schema import MIGRATIONS, TABLES, Migration
from pgtest import PgTestCase

VERSIONS = [m.version for m in MIGRATIONS]
# .invalid never resolves: nothing here may connect to it, and if something
# tried, it could not reach a real server.
PRODUCTION = "postgresql://vulnsight@prod.invalid:5432/vulnsight"
INSERT = ("INSERT INTO advisories (advisory_id, data, fetched_at) "
          "VALUES (%s, '{}', 0)")


class _Boom(Exception):
    pass


@contextlib.contextmanager
def _scratch_database():
    """A database of its own with no schema at all, dropped afterwards.

    For tests that change the schema: the per-process test database is only
    truncated between tests, so a tampered checksum or a half-applied
    migration left there would fail every test after it.
    """
    home = pgtest.database_url_for_tests()
    name = f"vulnsight_scratch_{os.getpid()}_{secrets.token_hex(4)}"
    with pgtest._connect_admin(home) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    try:
        yield pgtest._with_dbname(home, name)
    finally:
        db.use_database(None)
        with pgtest._connect_admin(home, timeout=5) as admin:
            admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)")
                          .format(sql.Identifier(name)))


class TestTheTestRunnerNeverReachesProduction(unittest.TestCase):
    """config.load_dotenv() runs at import, so a developer's .env -- which
    holds the production DATABASE_URL -- is in os.environ before any test can
    intervene. Honouring it would let a suite run truncate production."""

    def tearDown(self):
        db.use_database(None)

    def test_database_url_in_the_environment_is_ignored(self):
        with mock.patch.dict(os.environ, {"DATABASE_URL": PRODUCTION}):
            db.use_database(None)
            self.assertEqual(db.database_url(), "")
            self.assertFalse(db.configured())

    def test_use_database_is_what_counts(self):
        with mock.patch.dict(os.environ, {"DATABASE_URL": PRODUCTION}):
            db.use_database("postgresql://vulnsight@override.invalid/test")
            self.assertEqual(db.database_url(), "postgresql://vulnsight@override.invalid/test")
            db.use_database(None)
            self.assertEqual(db.database_url(), "")

    def test_outside_a_test_runner_the_environment_is_used(self):
        """The other half: the guard must not also blind production."""
        with mock.patch.dict(os.environ, {"DATABASE_URL": f"  {PRODUCTION}\n"}), \
                mock.patch.object(db, "_under_test_runner", return_value=False):
            db.use_database(None)
            self.assertEqual(db.database_url(), PRODUCTION)

    def test_nothing_connects_without_a_database(self):
        db.use_database(None)
        with self.assertRaises(db.DatabaseNotConfigured):
            db.pool()
        with self.assertRaises(db.DatabaseNotConfigured), db.connection():
            pass
        with self.assertRaises(db.DatabaseNotConfigured), db.autocommit():
            pass


class TestTransactions(PgTestCase, unittest.TestCase):
    def test_a_block_that_raises_lands_nothing(self):
        with self.assertRaises(_Boom), db.connection() as conn:
            conn.execute(INSERT, ("GHSA-first",))
            conn.execute(INSERT, ("GHSA-second",))
            raise _Boom
        self.assertEqual(cache.count_advisories(), 0)

    def test_a_block_that_exits_normally_is_committed(self):
        with db.connection() as conn:
            conn.execute(INSERT, ("GHSA-kept",))
        # From outside the pool: a write only its own connection can see is
        # not committed.
        with psycopg.connect(db.database_url()) as other:
            row = other.execute("SELECT count(*) FROM advisories").fetchone()
        self.assertEqual(row, (1,))

    def test_a_connection_autocommit_handed_back_is_transactional_again(self):
        """autocommit() returns its connections to the pool with autocommit
        on. If connection() inherited that, its one transaction would be
        several, and a block that raised half-way would keep its first half."""
        with mock.patch.dict(os.environ, {"VULNSIGHT_DB_POOL_SIZE": "2"}):
            db.close()     # rebuilt with room for exactly two connections
            with contextlib.ExitStack() as stack:
                for _ in range(2):      # every connection the pool can hold
                    stack.enter_context(db.autocommit())
        with self.assertRaises(_Boom), db.connection() as conn:
            self.assertFalse(conn.autocommit)
            conn.execute(INSERT, ("GHSA-first",))
            conn.execute(INSERT, ("GHSA-second",))
            raise _Boom
        self.assertEqual(cache.count_advisories(), 0)

    def test_autocommit_lands_each_statement_on_its_own(self):
        """Its whole point is no BEGIN/COMMIT round trips, which also means
        it is no place for statements that must land together."""
        with self.assertRaises(_Boom), db.autocommit() as conn:
            conn.execute(INSERT, ("GHSA-landed",))
            raise _Boom
        self.assertEqual(cache.count_advisories(), 1)


class TestMigrations(PgTestCase, unittest.TestCase):
    def test_migrating_a_current_schema_changes_nothing(self):
        cache.upsert_advisories([{"advisory_id": "GHSA-keep", "summary": "keep"}])
        for _ in range(3):
            self.assertEqual(db.migrate(force=True), 0)
        self.assertEqual(db.applied_versions(), VERSIONS)
        self.assertEqual(cache.count_advisories(), 1)

    def test_a_second_migrate_in_one_process_costs_no_round_trip(self):
        """create_app() migrates, and so does every admin command. Against a
        remote database each check is a round trip per migration."""
        db.migrate()
        with mock.patch.object(db, "pool") as pool:
            self.assertEqual(db.migrate(), 0)
        pool.assert_not_called()

    def test_the_table_list_names_every_table(self):
        """pgtest truncates TABLES between tests. A table a migration adds but
        TABLES omits would carry rows from one test into the next."""
        with db.connection() as conn:
            rows = conn.execute(
                "SELECT table_name FROM information_schema.tables "
                "WHERE table_schema = 'public'").fetchall()
        self.assertEqual({r["table_name"] for r in rows} - {"schema_migrations"}, set(TABLES))


    def test_a_database_newer_than_the_code_is_reported_not_refused(self):
        """A deploy rolled back past a schema change used to start in
        silence against a schema it may not understand."""
        with db.connection() as conn:
            conn.execute("INSERT INTO schema_migrations (version, name, checksum) "
                         "VALUES (999, 'from the future', 'x')")
        try:
            with self.assertLogs("modules.db", level="WARNING") as logs:
                self.assertEqual(db.migrate(force=True), 0)
        finally:
            # schema_migrations is not among the tables truncated between tests.
            with db.connection() as conn:
                conn.execute("DELETE FROM schema_migrations WHERE version = 999")
        self.assertTrue(any("999" in line for line in logs.output), logs.output)


def _setting(conn, name: str) -> str:
    """A setting as this session sees it, from a pooled (dict rows) or a
    plain psycopg connection (tuples)."""
    row = conn.execute("SELECT current_setting(%s) AS value", (name,)).fetchone()
    return row["value"] if isinstance(row, dict) else row[0]


class TestTimeouts(PgTestCase, unittest.TestCase):
    """A database that stopped making progress -- a lock nobody released,
    a query that could not finish -- held every request that reached it,
    and through them every server thread, for as long as it lasted."""

    def setUp(self):
        super().setUp()
        # Server defaults reach new sessions only, and this process's pool
        # opened its first connections before the migration that sets them.
        db.close()
        self.addCleanup(db.close)

    def test_every_new_session_gets_a_statement_and_lock_timeout(self):
        with psycopg.connect(db.database_url()) as fresh:
            self.assertEqual(_setting(fresh, "statement_timeout"), "30s")
            self.assertEqual(_setting(fresh, "lock_timeout"), "10s")

    def test_a_long_transaction_lifts_them_for_itself_only(self):
        """An OSV ingest and a migration run past 30 s legitimately. SET
        LOCAL ends with the transaction, so the next borrower of the same
        connection is bounded again."""
        with mock.patch.dict(os.environ, {"VULNSIGHT_DB_POOL_SIZE": "2"}):
            db.close()
            with db.long_transaction() as conn:
                self.assertEqual(_setting(conn, "statement_timeout"), "0")
                self.assertEqual(_setting(conn, "lock_timeout"), db.LONG_LOCK_TIMEOUT)
            for _ in range(2):
                with db.autocommit() as conn:
                    self.assertEqual(_setting(conn, "statement_timeout"), "30s")
                    self.assertEqual(_setting(conn, "lock_timeout"), "10s")

    def test_a_role_that_does_not_own_the_database_sets_its_own_defaults(self):
        """Only the owner may ALTER DATABASE. A deployment whose role does not
        own its database must still boot, and still get the timeouts."""
        role = f"vulnsight_tenant_{os.getpid()}"
        with psycopg.connect(db.database_url(), autocommit=True) as admin:
            try:
                admin.execute(sql.SQL("CREATE ROLE {} LOGIN PASSWORD 'tenant'")
                              .format(sql.Identifier(role)))
            except psycopg.errors.InsufficientPrivilege:
                self.skipTest("the test server's role cannot CREATE ROLE")
        self.addCleanup(self._drop_role, role)
        with _scratch_database() as scratch:
            with psycopg.connect(scratch, autocommit=True) as admin:
                admin.execute(sql.SQL("GRANT CREATE ON SCHEMA public TO {}")
                              .format(sql.Identifier(role)))
            tenant = make_conninfo(scratch, user=role, password="tenant")
            db.use_database(tenant)
            db.migrate()
            db.close()
            with psycopg.connect(tenant) as fresh:
                self.assertEqual(_setting(fresh, "statement_timeout"), "30s")
                self.assertEqual(_setting(fresh, "lock_timeout"), "10s")

    @staticmethod
    def _drop_role(role: str) -> None:
        with psycopg.connect(pgtest.database_url_for_tests(), autocommit=True) as admin:
            admin.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(role)))

    def test_a_server_that_stops_answering_fails_the_statement(self):
        """statement_timeout is enforced by the server, so a server that is
        frozen -- a paused container, a backend stuck on a hung disk --
        never enforces it, and its kernel keeps acknowledging packets, so
        no TCP timeout fires either. A pg_sleep past a tiny reply deadline
        stands in for the reply that never comes."""
        self.addCleanup(db._breaker.reset)
        with mock.patch.object(db, "REPLY_TIMEOUT_SECONDS", 0.3):
            started = time.monotonic()
            with self.assertRaises(db.NoReply), db.autocommit() as conn:
                conn.execute("SELECT pg_sleep(3)")
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertTrue(conn.closed, "a connection in an unknown state went back to the pool")
            self.assertIsInstance(db.NoReply("x"), db.Unavailable)

    def test_a_long_transaction_is_exempt_from_the_reply_deadline(self):
        with mock.patch.object(db, "REPLY_TIMEOUT_SECONDS", 0.2), \
                db.long_transaction() as conn:
            row = conn.execute("SELECT 1 AS one FROM pg_sleep(0.5)").fetchone()
        self.assertEqual(row, {"one": 1})


class TestTheCircuitBreaker(PgTestCase, unittest.TestCase):
    """During an outage every request waited out the full pool timeout, then
    the rate limiter waited out its own; the server's threads filled with
    requests waiting on a database that was not there, and routes that never
    touch the database stalled behind them."""

    POOL_TIMEOUT = 0.3

    def setUp(self):
        super().setUp()
        timeout = mock.patch.object(db, "POOL_TIMEOUT_SECONDS", self.POOL_TIMEOUT)
        timeout.start()
        self.addCleanup(timeout.stop)
        size = mock.patch.dict(os.environ, {"VULNSIGHT_DB_POOL_SIZE": "2"})
        size.start()
        self.addCleanup(size.stop)
        db.close()                          # rebuilt with the settings above
        self.addCleanup(db.close)
        db._breaker.reset()
        self.addCleanup(db._breaker.reset)
        db._breaker.seconds = 0.5
        self.addCleanup(setattr, db._breaker, "seconds", db.BREAKER_SECONDS)

    @contextlib.contextmanager
    def _no_connection_to_be_had(self):
        """Every connection the pool may open is checked out: to a new
        caller, indistinguishable from a database it cannot reach."""
        with contextlib.ExitStack() as stack:
            for _ in range(2):
                stack.enter_context(db.autocommit())
            yield

    def _fails_fast(self) -> float:
        started = time.monotonic()
        with self.assertRaises(db.CircuitOpen), db.autocommit():
            pass
        return time.monotonic() - started

    def test_after_a_pool_timeout_checkouts_fail_at_once_then_recover(self):
        with self._no_connection_to_be_had():
            with self.assertRaises(psycopg_pool.PoolTimeout), db.autocommit():
                pass
            self.assertLess(self._fails_fast(), self.POOL_TIMEOUT / 3)
        self.assertLess(self._fails_fast(), self.POOL_TIMEOUT / 3,
                        "the breaker closed before its window was over")
        time.sleep(db._breaker.seconds)
        with db.autocommit() as conn:      # the trial, and the database is back
            conn.execute("SELECT 1")
        with db.autocommit() as conn:
            conn.execute("SELECT 1")

    def test_while_the_trial_is_out_everyone_else_still_fails_fast(self):
        """After the window one checkout tries; the rest do not all queue up
        behind the same timeout again."""
        with self._no_connection_to_be_had():
            with self.assertRaises(psycopg_pool.PoolTimeout), db.autocommit():
                pass
            time.sleep(db._breaker.seconds)
            trial_result: list[BaseException] = []

            def trial() -> None:
                try:
                    with db.autocommit():
                        pass
                except BaseException as e:
                    trial_result.append(e)

            thread = threading.Thread(target=trial)
            thread.start()
            time.sleep(self.POOL_TIMEOUT / 3)    # the trial is waiting on the pool
            self.assertLess(self._fails_fast(), self.POOL_TIMEOUT / 3)
            thread.join(10)
        self.assertEqual(len(trial_result), 1)
        self.assertIsInstance(trial_result[0], psycopg_pool.PoolTimeout)
        self.assertLess(self._fails_fast(), self.POOL_TIMEOUT / 3,
                        "a failed trial must open the breaker again")

    def test_the_server_answering_with_an_error_opens_nothing(self):
        """A statement or lock timeout is the database answering; tripping
        the breaker on it would turn one slow query into an outage."""
        with self.assertRaises(psycopg.errors.QueryCanceled), db.connection() as conn:
            conn.execute("SET LOCAL statement_timeout = '50ms'")
            conn.execute("SELECT pg_sleep(1)")
        with db.autocommit() as conn:
            self.assertEqual(conn.execute("SELECT 1 AS one").fetchone(), {"one": 1})

    def test_the_breaker_is_a_database_unavailable_error(self):
        """The web layer maps db.Unavailable to 503; the rate limiter falls
        back to counting in-process on db.Error. Both must recognise it."""
        self.assertTrue(issubclass(db.CircuitOpen, db.Unavailable))
        self.assertTrue(issubclass(db.CircuitOpen, db.Error))


class TestAfterTheServerDropsEveryConnection(PgTestCase, unittest.TestCase):
    """A connection returned less than IDLE_PROBE_SECONDS ago skips the
    probe. After a quick database restart every pooled connection is dead,
    so the first requests in every process failed with a 503 each -- one per
    stale connection -- although the database was already back."""

    def setUp(self):
        super().setUp()
        size = mock.patch.dict(os.environ, {"VULNSIGHT_DB_POOL_SIZE": "3"})
        size.start()
        self.addCleanup(size.stop)
        db.close()
        self.addCleanup(db.close)
        self.addCleanup(db._breaker.reset)

    def _warm(self, n: int) -> None:
        with contextlib.ExitStack() as stack:
            for _ in range(n):
                stack.enter_context(db.autocommit()).execute("SELECT 1")

    def _terminate_the_pool(self) -> None:
        """What a restart does to every backend: FATAL, then close."""
        query = ("SELECT pid FROM pg_stat_activity WHERE datname = current_database() "
                 "AND application_name = 'vulnsight'")
        with psycopg.connect(db.database_url(), autocommit=True) as admin:
            admin.execute(f"SELECT pg_terminate_backend(pid) FROM ({query}) AS pool")
            deadline = time.monotonic() + 10
            while admin.execute(f"SELECT count(*) FROM ({query}) AS pool").fetchone() != (0,):
                if time.monotonic() > deadline:
                    self.fail("the pool's backends did not go away")
                time.sleep(0.01)

    def test_the_next_requests_get_working_connections(self):
        self._warm(3)
        self._terminate_the_pool()
        answers = []
        for _ in range(4):
            with db.autocommit() as conn:
                answers.append(conn.execute("SELECT 1 AS one").fetchone())
        self.assertEqual(answers, [{"one": 1}] * 4)

    def test_a_dropped_connection_does_not_open_the_breaker(self):
        """The server is already back after a restart; failing everyone
        fast for a few seconds would be an outage of its own."""
        self._warm(1)
        with self.assertRaises(psycopg.OperationalError), db.autocommit() as conn:
            conn.execute("SELECT 1")
            with psycopg.connect(db.database_url(), autocommit=True) as admin:
                admin.execute("SELECT pg_terminate_backend(%s)", (conn.info.backend_pid,))
            conn.execute("SELECT 1")
        with db.autocommit() as conn:
            self.assertEqual(conn.execute("SELECT 1 AS one").fetchone(), {"one": 1})


class TestTheRateLimitFunction(PgTestCase, unittest.TestCase):
    """Version 2 pruned the whole scope's expired rows while holding its own
    key's lock. Two calls for different keys then locked overlapping sets of
    other keys' rows in different orders, and under 40 connections Postgres
    aborted them with DeadlockDetected. A call that never waits on another
    key's rows cannot be part of such a cycle."""

    def _seed(self, rows: list[tuple[str, float]]) -> None:
        with db.connection() as conn, conn.cursor() as cur:
            cur.executemany("INSERT INTO rate_limit_hits (scope, client_key, hit_at) "
                            "VALUES ('scope', %s, %s)", rows)

    def _keys(self) -> list[str]:
        with db.connection() as conn:
            rows = conn.execute("SELECT client_key FROM rate_limit_hits "
                                "ORDER BY client_key").fetchall()
        return [row["client_key"] for row in rows]

    def test_a_hit_never_waits_on_another_keys_rows(self):
        now = time.time()
        self._seed([("a", now - 120), ("b", now - 120), ("b", now - 130)])
        with psycopg.connect(db.database_url()) as other_call:
            # Another call, part-way through its prune, holding key b's rows.
            other_call.execute(
                "SELECT 1 FROM rate_limit_hits WHERE client_key = 'b' FOR UPDATE")
            with psycopg.connect(db.database_url(), autocommit=True) as caller:
                caller.execute("SET lock_timeout = '2s'")
                allowed = caller.execute(
                    "SELECT rate_limit_hit('scope', 'a', %s, 60, 5)", (now,)).fetchone()
            other_call.rollback()
        self.assertEqual(allowed, (True,))
        # Its own expired hit is gone; key b's wait for a call that can lock them.
        self.assertEqual(self._keys(), ["a", "b", "b"])

        with db.autocommit() as conn:
            conn.execute("SELECT rate_limit_hit('scope', 'c', %s, 60, 5)", (now,))
        self.assertEqual(self._keys(), ["a", "c"])

    def test_the_limit_still_counts_only_live_hits_of_the_key(self):
        now = time.time()
        self._seed([("a", now - 10), ("a", now - 20), ("a", now - 120), ("z", now - 5)])
        with db.autocommit() as conn:
            hit = conn.execute("SELECT rate_limit_hit('scope', 'a', %s, 60, 3) AS ok",
                               (now,)).fetchone()
            self.assertEqual(hit, {"ok": True})        # 2 live hits + this one
            hit = conn.execute("SELECT rate_limit_hit('scope', 'a', %s, 60, 3) AS ok",
                               (now,)).fetchone()
            self.assertEqual(hit, {"ok": False})       # the window is full


class TestStorableText(unittest.TestCase):
    def test_what_a_text_column_can_hold(self):
        for text, expected in (("GHSA-xxxx", True), ("Trần … ü 😀", True),
                               ("a\x00b", False), ("\ud83d", False), ("", True)):
            with self.subTest(text=text):
                self.assertEqual(db.storable(text), expected)

    def test_json_text_is_unescaped_unless_it_cannot_be(self):
        self.assertEqual(db.json_text({"s": "Trần"}), '{"s": "Trần"}')
        for value in ({"s": "half \ud83d an emoji"}, {"s": "a\x00b"}):
            with self.subTest(value=value):
                text = db.json_text(value)
                self.assertTrue(db.storable(text))
                self.assertEqual(json.loads(text), value)


class TestSchemaChanges(unittest.TestCase):
    def tearDown(self):
        db.use_database(None)

    def test_a_database_rebuilt_under_the_same_url_is_migrated_again(self):
        """migrate() remembers, per URL, that it brought a database up to date,
        and use_database() is how a test or an admin tool says "look again".
        A memo that survived it would skip migrating the empty schema of a
        database recreated under the same URL."""
        with _scratch_database() as scratch:
            db.use_database(scratch)
            db.migrate()
            with db.connection() as conn:
                conn.execute("DROP SCHEMA public CASCADE; CREATE SCHEMA public")
            db.use_database(scratch)
            self.assertEqual(db.migrate(), len(MIGRATIONS))
            self.assertEqual(db.applied_versions(), VERSIONS)

    def test_an_edited_migration_is_refused(self):
        """Editing a shipped migration forks the schema between databases that
        ran the old text and those that run the new one."""
        with _scratch_database() as scratch:
            db.use_database(scratch)
            db.migrate()
            with db.connection() as conn:
                conn.execute("UPDATE schema_migrations SET checksum = 'edited' "
                             "WHERE version = %s", (VERSIONS[0],))
            with self.assertRaisesRegex(RuntimeError, "different body"):
                db.migrate(force=True)

    def test_a_failing_migration_lands_nothing_and_runs_again_once_fixed(self):
        """Postgres DDL is transactional: a migration that fails half-way must
        leave neither its first half nor a schema_migrations row, or the fixed
        version would never run."""
        following = VERSIONS[-1] + 1
        broken = (*MIGRATIONS, Migration(following, "broken",
                                         "CREATE TABLE half_applied (id int);"
                                         "SELECT no_such_function();"))
        fixed = (*MIGRATIONS, Migration(following, "fixed",
                                        "CREATE TABLE half_applied (id int);"))
        with _scratch_database() as scratch:
            db.use_database(scratch)
            db.migrate()
            with mock.patch.object(schema, "MIGRATIONS", broken), \
                    self.assertRaises(db.Error):
                db.migrate(force=True)
            self.assertEqual(db.applied_versions(), VERSIONS)
            with db.connection() as conn:
                row = conn.execute("SELECT to_regclass('half_applied') AS t").fetchone()
            self.assertEqual(row, {"t": None})

            with mock.patch.object(schema, "MIGRATIONS", fixed):
                self.assertEqual(db.migrate(force=True), 1)
            self.assertEqual(db.applied_versions(), [*VERSIONS, following])

    def test_two_instances_booting_together_apply_each_migration_once(self):
        """Without the advisory lock both see version N missing and both run
        it; the second CREATE TABLE fails and that instance does not boot.

        Another holder takes the lock first and keeps it until both threads
        are queued behind it, so they really do contend for it.
        """
        with _scratch_database() as scratch:
            db.use_database(scratch)
            applied: list[int] = []
            errors: list[BaseException] = []

            def boot():
                try:
                    applied.append(db.migrate(force=True))
                except BaseException as e:     # reported below, not lost in a thread
                    errors.append(e)

            threads = [threading.Thread(target=boot) for _ in range(2)]
            with psycopg.connect(scratch) as holder, \
                    psycopg.connect(scratch, autocommit=True) as observer:
                holder.execute("SELECT pg_advisory_xact_lock(%s)", (db._MIGRATION_LOCK,))
                for thread in threads:
                    thread.start()
                deadline = time.monotonic() + 10
                while True:
                    row = observer.execute(
                        "SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' "
                        "AND NOT granted AND database = "
                        "(SELECT oid FROM pg_database WHERE datname = current_database())"
                    ).fetchone()
                    if row == (2,):
                        break
                    if time.monotonic() > deadline:
                        holder.rollback()
                        self.fail("migrate() did not wait on the migration lock")
                    time.sleep(0.01)
                holder.rollback()           # release: let them race
            for thread in threads:
                thread.join(timeout=30)

            self.assertEqual(errors, [])
            # Each migration takes the lock on its own, so the two may split
            # the work between them; what may not happen is running one twice.
            self.assertEqual(len(applied), 2)
            self.assertEqual(sum(applied), len(MIGRATIONS))
            self.assertEqual(db.applied_versions(), VERSIONS)

    def test_a_migration_queued_behind_another_outlasts_the_lock_timeout(self):
        """Every session's lock_timeout (10 s, migration 3) would fail an
        instance that boots while another applies a slow migration. The
        server here is set to 100 ms so that waiting half a second shows it."""
        with _scratch_database() as scratch:
            db.use_database(scratch)
            db.migrate()
            with psycopg.connect(scratch, autocommit=True) as admin:
                name = admin.execute("SELECT current_database()").fetchone()
                assert name is not None
                admin.execute(sql.SQL("ALTER DATABASE {} SET lock_timeout = '100ms'")
                              .format(sql.Identifier(name[0])))
            db.use_database(scratch)        # new sessions, with that default
            errors: list[BaseException] = []

            def boot() -> None:
                try:
                    db.migrate(force=True)
                except BaseException as e:     # reported below, not lost in a thread
                    errors.append(e)

            with psycopg.connect(scratch) as holder:
                holder.execute("SELECT pg_advisory_xact_lock(%s)", (db._MIGRATION_LOCK,))
                thread = threading.Thread(target=boot)
                thread.start()
                time.sleep(0.5)
                holder.rollback()
            thread.join(30)
            self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
