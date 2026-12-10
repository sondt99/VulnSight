"""PostgreSQL access: one connection pool per process, and the schema migrations.

Every piece of state VulnSight keeps -- advisories, AI verdicts, jobs, the OSV
index, AI provider keys, accounts, sessions, rate-limit hits -- lives in the
database named by ``DATABASE_URL``. Nothing is written to local disk, so any
number of processes on any number of hosts (gunicorn workers, containers,
serverless instances) share one consistent view.

Latency shapes this module. From a developer laptop a round trip to a hosted
Postgres is tens of milliseconds and a fresh TLS connection is several hundred,
so connections are pooled and reused, and a connection is only probed before
use when it has sat idle long enough for the server or a middlebox to have
dropped it -- or when the server has visibly hung up on it.

So does failure. A database that is down, frozen or wedged on a lock must cost
a request a few seconds, not a server thread for as long as the outage lasts:
every wait below has a bound (see "Timeouts"), and after a connection-level
failure a short circuit breaker fails checkouts at once instead of letting
each one wait out the same timeout.

The pooled endpoints of hosted providers (Neon's ``-pooler`` host, Supabase's
port 6543) run PgBouncer in transaction mode. Everything here stays inside
what that mode supports: no server-side prepared statements, no session-level
advisory locks, no session state carried between transactions.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import selectors
import sys
import threading
import time
import weakref
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any, LiteralString, cast

import psycopg
from psycopg.abc import PQGen, RV
# Private to psycopg, and imported anyway: _PooledConnection.wait() overrides
# Connection.wait() and must keep its default and recognise its timeout.
# requirements.txt pins psycopg exactly, and tests/test_db.py exercises the
# override, so an upgrade that moves either fails there rather than in
# production.
from psycopg.connection import _WAIT_INTERVAL
from psycopg.errors import _WaitTimeout
from psycopg.rows import DictRow, dict_row
from psycopg_pool import ConnectionPool

# Importing config loads .env, which is where DATABASE_URL usually comes from.
from . import config  # noqa: F401

logger = logging.getLogger(__name__)

#: Raised by every query helper; callers catch this rather than importing psycopg.
Error = psycopg.Error

#: The failures that mean "the database cannot answer right now": unreachable,
#: pool exhausted (PoolTimeout), statement or lock timeout, deadlock, the
#: circuit breaker below. The app reports these as 503 and a client may retry.
#: Anything else from psycopg is a bad statement (a bug: 500) or a value the
#: database refused (BadInput: 400) -- never "try again later", which would
#: page someone for a NUL byte.
Unavailable: tuple[type[Exception], ...] = (psycopg.OperationalError, psycopg.InterfaceError)

#: The database refused a value the client supplied, e.g. a NUL byte in text.
BadInput = psycopg.DataError

Connection = psycopg.Connection[DictRow]


class DatabaseNotConfigured(RuntimeError):
    """``DATABASE_URL`` is unset, so there is nowhere to keep state."""


class CircuitOpen(psycopg.OperationalError):
    """Refused without trying: the database failed moments ago (BREAKER_SECONDS)."""


class NoReply(psycopg.OperationalError):
    """The server took a statement and then said nothing for REPLY_TIMEOUT_SECONDS."""


# ---------------------------------------------------------------------------
# Timeouts
# ---------------------------------------------------------------------------
#
# Server side, migration 3 gives every session statement_timeout = 30s and
# lock_timeout = 10s: a query that cannot finish, or a lock nobody releases,
# fails its request instead of holding it. long_transaction() is the opt-out
# for the work that legitimately runs longer. The rest are client side:

#: Waiting for a free pooled connection. Past this the pool raises PoolTimeout.
POOL_TIMEOUT_SECONDS = 5.0
#: Establishing a new connection, TLS included.
CONNECT_TIMEOUT_SECONDS = 5
#: Sent data left unacknowledged this long means the network path is gone (a
#: dropped route, a vanished host). Without it the kernel retransmits for
#: ~15 minutes before giving up.
TCP_USER_TIMEOUT_MS = 20_000
#: Any one exchange with the server. Longer than statement_timeout, so a
#: healthy server always answers first; this only fires when the server cannot
#: enforce its own timeout -- see _PooledConnection.
REPLY_TIMEOUT_SECONDS = 45.0
#: The probe of a connection before it is handed out.
PROBE_TIMEOUT_SECONDS = 5.0
#: After a connection-level failure, how long checkouts fail at once.
BREAKER_SECONDS = 4.0
#: How long the pool keeps retrying one failed connection before giving up.
#: It backs off exponentially (1, 2, 4, 8, 16 s ...), and at psycopg_pool's
#: default of five minutes the next attempt after a 40 s outage was up to half
#: a minute away: measured, the first request succeeded 27 s after the
#: database was back. Giving up resets the backoff -- the next checkout
#: starts a fresh attempt at once.
RECONNECT_TIMEOUT_SECONDS = 10.0
#: The lock wait allowed inside long_transaction(): an OSV ingest queued behind
#: another process's ingest of the same ecosystem, a migration behind another
#: instance's migration.
LONG_LOCK_TIMEOUT = "5min"

# A connection idle for longer than this is probed with `SELECT 1` before it
# is handed out. Shorter idles skip the probe: on a remote database the probe
# is a full round trip, and paying it on every checkout would double the cost
# of every query.
IDLE_PROBE_SECONDS = 30.0

_override_dsn: str | None = None
_pool: ConnectionPool[_PooledConnection] | None = None
_pool_pid: int | None = None
_pool_dsn: str | None = None
_pool_lock = threading.Lock()
_returned_at: weakref.WeakKeyDictionary[Any, float] = weakref.WeakKeyDictionary()
_migrated_dsn: str | None = None


class _PooledConnection(psycopg.Connection[DictRow]):
    """A pooled connection that gives up on a server that stops answering.

    statement_timeout bounds a slow server and tcp_user_timeout a network
    that drops packets. Neither sees a server whose kernel still acknowledges
    every packet while the database process does nothing -- a frozen
    container, a backend stuck on a hung disk. The reply simply never comes,
    and the thread waiting for it waits for as long as that lasts. So every
    exchange has a client-side deadline of its own.
    """

    #: None while inside long_transaction(); reset whenever the connection
    #: goes back to the pool or comes out of it.
    reply_timeout: float | None = REPLY_TIMEOUT_SECONDS

    def wait(self, gen: PQGen[RV], interval: float = _WAIT_INTERVAL,
             timeout: float | None = None) -> RV:
        if timeout is not None or self.reply_timeout is None:
            # psycopg's own timed waits (cancel, notifies) keep their meaning.
            return super().wait(gen, interval=interval, timeout=timeout)
        try:
            return super().wait(gen, interval=interval, timeout=self.reply_timeout)
        except _WaitTimeout:
            # The statement may still be running on the server, if the server
            # is there at all: the connection is in an unknown state, and the
            # pool discards a closed one rather than handing it out again.
            self.close()
            raise NoReply(
                f"the database did not answer within {self.reply_timeout:g} s") from None


class _Breaker:
    """Fail checkouts at once for a moment after a connection-level failure.

    Without it every request during an outage waited out the full pool
    timeout, then the rate limiter waited out its own, and the server's
    threads filled with requests waiting on a database that was not there --
    so routes that never touch the database stalled too.

    Closed, it costs one attribute read. Open, it refuses for `seconds`; then
    one checkout is let through as a trial while the rest keep failing fast,
    and that trial closes it or opens it again.
    """

    def __init__(self, seconds: float):
        self.seconds = seconds
        self._lock = threading.Lock()
        self._open_until = 0.0          # time.monotonic(); 0.0 means closed
        self._trial = False

    def admit(self) -> bool:
        """Raise CircuitOpen while open; True when this caller is the trial."""
        if not self._open_until:
            return False
        with self._lock:
            if not self._open_until:
                return False
            remaining = self._open_until - time.monotonic()
            if remaining > 0 or self._trial:
                raise CircuitOpen(
                    "the database was unreachable moments ago; not trying again "
                    f"for another {max(remaining, 0.0):.1f} s")
            self._trial = True
            return True

    def succeeded(self) -> None:
        if self._open_until or self._trial:
            with self._lock:
                self._open_until, self._trial = 0.0, False

    def failed(self) -> None:
        with self._lock:
            self._open_until = time.monotonic() + self.seconds
            self._trial = False

    def end_trial(self) -> None:
        """The trial ended without a verdict (an exception that says nothing
        about the database): let the next caller try instead."""
        with self._lock:
            self._trial = False

    def reset(self) -> None:
        # A new lock, not the old one: this also runs in a forked child, where
        # a lock held by a parent thread at fork() would never be released.
        self._lock = threading.Lock()
        self._open_until, self._trial = 0.0, False


_breaker = _Breaker(BREAKER_SECONDS)
_purge_lock = threading.Lock()
_purging = False


def _reset_after_fork() -> None:
    global _purge_lock, _purging
    _breaker.reset()
    _purge_lock, _purging = threading.Lock(), False


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


def _under_test_runner() -> bool:
    """True inside unittest/pytest, where `.env`'s DATABASE_URL must not apply.

    config.load_dotenv() runs at import, so a developer's `.env` -- which holds
    the production connection string -- reaches os.environ before any test
    can intervene. A suite run would then truncate and rewrite production
    tables. Under a runner the database is whatever the test harness names
    through use_database(), and nothing else.
    """
    return "unittest" in sys.modules or "pytest" in sys.modules


def database_url() -> str:
    """The connection string in effect, or "" when none is configured."""
    if _override_dsn is not None:
        return _override_dsn
    if _under_test_runner():
        return ""
    return os.environ.get("DATABASE_URL", "").strip()


def configured() -> bool:
    return bool(database_url())


def use_database(dsn: str | None) -> None:
    """Point this process at *dsn* (tests, admin tools); None reverts to the env."""
    global _override_dsn, _migrated_dsn
    _override_dsn = dsn
    _migrated_dsn = None
    close()
    _breaker.reset()


def storable(text: str) -> bool:
    """Can a text column hold *text*? Not with a NUL in it, and not with an
    unpaired surrogate ("\\ud83d", half an emoji), which has no UTF-8 form --
    psycopg raises UnicodeEncodeError for that, not even a psycopg.Error."""
    if "\x00" in text:
        return False
    if text.isascii():
        return True
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def json_text(value: Any) -> str:
    """*value* as JSON text a `json` column accepts, whatever strings it holds.

    Written unescaped, as the columns have always held it. A lone surrogate
    is valid in JSON and in a Python str but cannot be sent as UTF-8, so a
    value holding one is written with escapes instead, which read back as the
    identical string. NUL needs nothing: json.dumps always escapes it.
    """
    text = json.dumps(value, ensure_ascii=False)
    return text if storable(text) else json.dumps(value)


def _server_hung_up(conn: _PooledConnection) -> bool:
    """Has the server written to, or closed, this idle connection?

    A zero-timeout poll of the socket: no round trip. An idle connection has
    nothing to read unless the server is saying goodbye -- the FATAL that a
    restart, an idle timeout or pg_terminate_backend() sends, or the close
    itself. Without this, a connection returned moments before a database
    restart skipped the probe and failed its request with a 503, once per
    stale connection in every process.
    """
    try:
        fd = conn.pgconn.socket
    except psycopg.OperationalError:
        return True
    with selectors.DefaultSelector() as sel:
        sel.register(fd, selectors.EVENT_READ)
        return bool(sel.select(timeout=0))


def _probe_if_idle(conn: _PooledConnection) -> None:
    returned = _returned_at.get(conn)
    if returned is not None and time.monotonic() - returned < IDLE_PROBE_SECONDS:
        if not _server_hung_up(conn):
            return
        # It worked moments ago, so the server went away since: a restart,
        # which every idle sibling has seen too. Clear them out now -- the
        # pool waits a second between failed checks, and three stale
        # connections in a row would run this checkout into its timeout.
        _purge_idle()
    conn.reply_timeout = PROBE_TIMEOUT_SECONDS
    try:
        ConnectionPool.check_connection(cast(Any, conn))
    finally:
        conn.reply_timeout = REPLY_TIMEOUT_SECONDS


def _note_returned(conn: _PooledConnection) -> None:
    _returned_at[conn] = time.monotonic()
    conn.reply_timeout = REPLY_TIMEOUT_SECONDS


def _purge_idle() -> None:
    """Check every idle pooled connection in the background, dropping the dead.

    For when one connection has turned out dead and its siblings probably are
    too -- a restarted server, a dropped network path -- so that the next
    checkouts are not handed them one after another. pool.check() takes all
    of them out of circulation at once, then tests each.
    """
    global _purging
    pool_ = _pool
    if pool_ is None or _pool_pid != os.getpid():
        return
    with _purge_lock:
        if _purging:
            return
        _purging = True

    def run() -> None:
        global _purging
        try:
            pool_.check()
        except Exception:
            logger.debug("purging idle connections failed", exc_info=True)
        finally:
            with _purge_lock:
                _purging = False

    threading.Thread(target=run, name="vulnsight-db-purge", daemon=True).start()


def _pool_max_size() -> int:
    raw = os.environ.get("VULNSIGHT_DB_POOL_SIZE", "").strip()
    try:
        return max(2, min(50, int(raw))) if raw else 10
    except ValueError:
        return 10


def pool() -> ConnectionPool[_PooledConnection]:
    """This process's pool, created on first use.

    Recreated when the DSN changes (tests) or the process has forked: a pool
    inherited across fork() shares its sockets with the parent, so the child
    builds its own and leaves the parent's untouched rather than closing it.
    """
    global _pool, _pool_pid, _pool_dsn
    dsn = database_url()
    if not dsn:
        raise DatabaseNotConfigured(
            "DATABASE_URL is not set. VulnSight keeps all of its state in "
            "PostgreSQL; point DATABASE_URL at a database (see .env.example)."
        )
    with _pool_lock:
        if _pool is not None and (_pool_pid != os.getpid() or _pool_dsn != dsn):
            if _pool_pid == os.getpid():
                _pool.close()
            _pool = None
        if _pool is None:
            # dict_row in kwargs is what makes these Connection[DictRow];
            # the pool's generic cannot infer that from a kwargs mapping.
            new_pool = cast(ConnectionPool[_PooledConnection], ConnectionPool(
                dsn,
                connection_class=_PooledConnection,
                kwargs={
                    "row_factory": dict_row,
                    # PgBouncer in transaction mode cannot route a named
                    # prepared statement back to the backend that holds it.
                    "prepare_threshold": None,
                    "application_name": "vulnsight",
                    "connect_timeout": CONNECT_TIMEOUT_SECONDS,
                    "tcp_user_timeout": TCP_USER_TIMEOUT_MS,
                    "keepalives": 1,
                    "keepalives_idle": 30,
                    "keepalives_interval": 10,
                    "keepalives_count": 3,
                },
                min_size=1,
                max_size=_pool_max_size(),
                open=False,
                check=_probe_if_idle,
                reset=_note_returned,
                name="vulnsight",
                timeout=POOL_TIMEOUT_SECONDS,
                reconnect_timeout=RECONNECT_TIMEOUT_SECONDS,
                max_idle=300.0,
                max_lifetime=1800.0,
            ))
            new_pool.open(wait=False)
            _pool, _pool_pid, _pool_dsn = new_pool, os.getpid(), dsn
        return _pool


def close() -> None:
    """Close this process's pool (tests, shutdown). Safe to call repeatedly."""
    global _pool
    with _pool_lock:
        pool_, _pool = _pool, None
    if pool_ is not None and _pool_pid == os.getpid():
        pool_.close()


@contextmanager
def _checkout() -> Iterator[_PooledConnection]:
    """A pooled connection, through the circuit breaker.

    What counts against the database is a failure to get a working connection
    at all (PoolTimeout: nothing could be connected in time) or a server that
    stopped answering (NoReply). A connection that died under its statement
    opens nothing -- after a quick restart the server is already back -- but
    its idle siblings are checked before anyone is handed one. A statement
    error (statement or lock timeout, deadlock) is the server answering, and
    changes neither.
    """
    pool_ = pool()
    trial = _breaker.admit()
    conn: _PooledConnection | None = None
    try:
        with pool_.connection() as conn:
            _breaker.succeeded()
            conn.reply_timeout = REPLY_TIMEOUT_SECONDS
            yield conn
    except Unavailable as e:
        if conn is None or isinstance(e, NoReply):
            _breaker.failed()
        if conn is not None and conn.closed:
            _purge_idle()
        raise
    finally:
        if trial and conn is None:
            _breaker.end_trial()


@contextmanager
def connection() -> Iterator[Connection]:
    """A pooled connection inside one transaction.

    Commits when the block exits normally and rolls back when it raises -- the
    pool's own contract -- so a caller never leaves a transaction open on a
    connection someone else will be handed next. Use it when statements must
    land together; a single statement is cheaper through autocommit().
    """
    with _checkout() as conn:
        # Set on every checkout rather than restored on return: a connection
        # that went back to the pool in autocommit mode (a broken restore, a
        # caller that changed it) must not silently turn the next caller's
        # multi-statement transaction into several independent ones.
        conn.autocommit = False
        yield conn


@contextmanager
def autocommit() -> Iterator[Connection]:
    """A pooled connection where each statement is its own transaction.

    For single-statement work. A transaction costs two round trips on top of
    the statement -- BEGIN before it, COMMIT after -- measured at 126 ms
    against 45 ms for the same `SELECT 1` on a hosted database from a laptop.
    Every lookup on the request path goes through here.
    """
    with _checkout() as conn:
        conn.autocommit = True
        yield conn


@contextmanager
def long_transaction() -> Iterator[Connection]:
    """connection(), exempt from the statement timeout and the reply deadline.

    For the work that legitimately runs past them: an OSV ingest (npm's COPY
    alone takes ~35 s) and a migration. Lock waits are bounded by
    LONG_LOCK_TIMEOUT instead of the session's 10 s, since both queue behind
    the same work in another process. set_config(..., true) is SET LOCAL: it
    ends with the transaction, so the exemption never reaches the next
    borrower of the connection, and it works through PgBouncer's transaction
    pooling, where a session-level SET would not.
    """
    with _checkout() as conn:
        conn.autocommit = False
        conn.reply_timeout = None
        conn.execute(
            "SELECT set_config('statement_timeout', '0', true),"
            "       set_config('lock_timeout', %s, true)",
            (LONG_LOCK_TIMEOUT,),
        )
        yield conn


# ---------------------------------------------------------------------------
# Migrations
# ---------------------------------------------------------------------------

# Key for the transaction-level advisory lock that serialises migrations
# across processes. Two instances booting together would otherwise both see
# version N missing and both run it.
_MIGRATION_LOCK = 0x76756C6E73696768  # "vulnsigh"


def _checksum(sql: str) -> str:
    return hashlib.sha256(sql.encode("utf-8")).hexdigest()


def migrate(*, force: bool = False) -> int:
    """Bring the schema up to date. Returns the number of migrations applied.

    Each migration runs in its own transaction under an advisory lock, and
    Postgres DDL is transactional, so a migration either lands completely or
    not at all -- there is no half-applied schema to repair by hand. A
    migration that was applied with a different body than the one in
    modules/schema.py is refused: editing a shipped migration silently forks
    the schema between databases that ran the old text and those that run
    the new one.

    A database that holds migrations this code does not know was migrated by
    a newer release -- a deploy rolled back past a schema change. That is
    logged, not refused: migrations add, so the older code usually still
    runs, and refusing to boot would turn a rollback into an outage.
    """
    global _migrated_dsn
    from .schema import MIGRATIONS

    dsn = database_url()
    if not force and dsn and _migrated_dsn == dsn:
        return 0
    applied = 0
    with long_transaction() as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK,))
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            "  version    integer PRIMARY KEY,"
            "  name       text NOT NULL,"
            "  checksum   text NOT NULL,"
            "  applied_at timestamptz NOT NULL DEFAULT now()"
            ")"
        )
        recorded = conn.execute("SELECT version FROM schema_migrations").fetchall()
    unknown = sorted({row["version"] for row in recorded} - {m.version for m in MIGRATIONS})
    if unknown:
        logger.warning(
            "The database has migration(s) %s that this code does not know: a "
            "newer release migrated it, and this one may not understand every "
            "part of the schema. Starting anyway; roll forward to that release "
            "when you can.", ", ".join(map(str, unknown)))
    for migration in MIGRATIONS:
        checksum = _checksum(migration.sql)
        with long_transaction() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK,))
            row = conn.execute(
                "SELECT checksum FROM schema_migrations WHERE version = %s",
                (migration.version,),
            ).fetchone()
            if row is not None:
                if row["checksum"] != checksum:
                    raise RuntimeError(
                        f"migration {migration.version} ({migration.name}) was "
                        f"applied with a different body. Shipped migrations are "
                        f"immutable; add a new one instead of editing it."
                    )
                continue
            # Module constants in modules/schema.py, never built from input.
            conn.execute(cast(LiteralString, migration.sql))
            conn.execute(
                "INSERT INTO schema_migrations (version, name, checksum) "
                "VALUES (%s, %s, %s)",
                (migration.version, migration.name, checksum),
            )
            applied += 1
            logger.info("Applied migration %d: %s", migration.version, migration.name)
    _migrated_dsn = dsn
    return applied


def applied_versions() -> list[int]:
    with connection() as conn:
        rows = conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version"
        ).fetchall()
    return [row["version"] for row in rows]
