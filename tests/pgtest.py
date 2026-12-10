"""A throwaway PostgreSQL database for the test suite.

The suite never touches the database named in `.env`: modules/db.py ignores
DATABASE_URL whenever a test runner is loaded, because that variable usually
holds the production connection string. Tests get a database of their own:

* ``VULNSIGHT_TEST_DATABASE_URL``, when set, names a server (any database on
  it) whose role may CREATE DATABASE -- CI, or a local server you already run.
* Otherwise a Docker container, ``vulnsight-test-postgres`` (postgres:18-alpine,
  127.0.0.1:55432), is started on first use and left running for the next run.

Each test process creates its own database, ``vulnsight_test_<pid>_<random>``,
migrates it once, and drops it at exit, so concurrent runs -- the nested
suites tools/revert_checks.py and test_cleanup_stays_clean.py start -- never
share state. Between tests every table is truncated.

There is no silent skip. A database test that cannot reach a server fails
with the instructions above, because a test that skips itself when its
dependency is missing is a test that can no longer fail.
"""

from __future__ import annotations

import atexit
import os
import secrets
import shutil
import subprocess
import time
import unittest
from typing import TYPE_CHECKING

import psycopg
from psycopg import conninfo, sql

from modules import db
from modules.schema import TABLES

CONTAINER = "vulnsight-test-postgres"
CONTAINER_IMAGE = "postgres:18-alpine"
CONTAINER_PORT = 55432
CONTAINER_DSN = f"postgresql://vulnsight:vulnsight@127.0.0.1:{CONTAINER_PORT}/vulnsight"

_test_dsn: str | None = None


def _docker(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["docker", *args], capture_output=True, text=True,
                          check=check, timeout=120)


def _ensure_container() -> str:
    if shutil.which("docker") is None:
        raise RuntimeError(
            "Database tests need PostgreSQL. Set VULNSIGHT_TEST_DATABASE_URL to a "
            "server whose role can CREATE DATABASE, or install Docker so the "
            f"suite can start {CONTAINER} itself.")
    state = _docker("inspect", "-f", "{{.State.Running}}", CONTAINER, check=False)
    if state.returncode != 0:
        _docker("run", "-d", "--name", CONTAINER,
                "-e", "POSTGRES_USER=vulnsight", "-e", "POSTGRES_PASSWORD=vulnsight",
                "-e", "POSTGRES_DB=vulnsight",
                "-p", f"127.0.0.1:{CONTAINER_PORT}:5432", CONTAINER_IMAGE)
    elif state.stdout.strip() != "true":
        _docker("start", CONTAINER)
    return CONTAINER_DSN


def _server_dsn() -> str:
    return os.environ.get("VULNSIGHT_TEST_DATABASE_URL", "").strip() or _ensure_container()


def _connect_admin(dsn: str, timeout: float = 60.0) -> psycopg.Connection:
    deadline = time.monotonic() + timeout
    while True:
        try:
            return psycopg.connect(dsn, autocommit=True, connect_timeout=5)
        except psycopg.OperationalError:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.5)


def _with_dbname(dsn: str, dbname: str) -> str:
    # make_conninfo merges keyword arguments over the string, URL or key=value.
    return conninfo.make_conninfo(dsn, dbname=dbname)


def database_url_for_tests() -> str:
    """This process's test database, created and migrated on first call."""
    global _test_dsn
    if _test_dsn is not None:
        return _test_dsn
    server = _server_dsn()
    name = f"vulnsight_test_{os.getpid()}_{secrets.token_hex(4)}"
    with _connect_admin(server) as admin:
        admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    _test_dsn = _with_dbname(server, name)

    def _drop() -> None:
        db.close()
        try:
            with _connect_admin(server, timeout=5) as admin:
                admin.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)")
                              .format(sql.Identifier(name)))
        except psycopg.Error:
            pass

    atexit.register(_drop)
    db.use_database(_test_dsn)
    db.migrate()
    return _test_dsn


def reset_state() -> None:
    """Empty every table and every in-process cache that mirrors one."""
    from modules import accounts, ai_classifier, ai_store, osv_client

    with db.connection() as conn:
        conn.execute(
            sql.SQL("TRUNCATE {} RESTART IDENTITY CASCADE").format(
                sql.SQL(", ").join(sql.Identifier(t) for t in TABLES)))
    accounts._forget_all()
    ai_store.invalidate()
    with ai_classifier._CONFIG_LOCK:
        ai_classifier._CONFIG_CACHE.clear()
    with osv_client._STATE_GUARD:
        osv_client._STATE.clear()
    with osv_client._DICTS_GUARD:
        osv_client._DICTS.clear()


def use_test_database() -> None:
    """Point modules.db at this process's test database, empty."""
    dsn = database_url_for_tests()
    if db.database_url() != dsn:
        db.use_database(dsn)
    reset_state()


def release_test_database() -> None:
    """Back to "no database", so the next test that does not ask for one has none."""
    db.use_database(None)


# At runtime this is a plain mixin: inheriting unittest.TestCase here would
# make the loader collect it as a test class of its own. A type checker
# still has to know where super().setUp() goes, hence the split.
if TYPE_CHECKING:
    _MixinBase = unittest.TestCase
else:
    _MixinBase = object


class PgTestCase(_MixinBase):
    """Run each test against an empty test database.

    Mix in before unittest.TestCase so setUp/tearDown resolve here first.
    """

    def setUp(self):
        use_test_database()
        super().setUp()

    def tearDown(self):
        super().tearDown()
        release_test_database()
