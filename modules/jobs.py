"""Background jobs, so a long search is not an HTTP round trip.

A search that includes NVD sleeps ~6.5 s per CWE to stay inside the unauthenticated
rate limit. With extended CWEs enabled a single query resolves to well over a
hundred of them, which is minutes of wall clock before any HTTP client's default
timeout — the request is not slow, it is un-completable. Submitting it as a job
lets a script poll a cheap endpoint instead of holding a socket open and hoping.

State lives in PostgreSQL (the ``jobs`` table) rather than in memory. That is
not for durability of the *work* — the work dies with the process — but for
durability of the *fact*: a job orphaned by a restart is still visible, and is
reported failed rather than leaving a poller waiting on something that will never
finish.

Liveness is a heartbeat, not a PID. Job rows are shared by every process on
every host that points at the database, so "is PID 4711 alive on this machine"
says nothing about a job another container accepted. The owning process
refreshes ``heartbeat_at`` every ``cache.HEARTBEAT_SECONDS`` on the jobs it is
actually running -- the in-flight set, from submission until the worker is
done with the job -- and a job whose heartbeat is older than
``cache.ORPHAN_AFTER_SECONDS`` is failed by whichever process notices first,
at startup or when someone polls it. That includes this process's own jobs
once no thread holds them: one whose terminal state could not be recorded is
otherwise a poller waiting on nothing.

Known limits, both documented in docs/automation.md rather than discovered:

- **Execution is pinned to the process that accepted the job.** The pool is
  in-process. Job rows are shared, so polling works from any process, but the
  work itself only runs where it was submitted. On a platform that freezes a
  process once its response is sent (serverless functions), the heartbeat
  stops with it and the job is reported failed rather than left hanging.
- **There is no cancellation.** Python cannot interrupt a thread blocked in
  ``time.sleep``, and the fetch loop has no cancellation points, so a running job
  runs to completion or until the process exits.
"""

from __future__ import annotations

import atexit
import logging
import os
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import cache, db
from .security import env_int

logger = logging.getLogger(__name__)

JOB_ID_BYTES = 12
# How many jobs may be queued or running before a submission is refused.
# The pool is one worker on purpose (the sources are rate-limited per
# account, not per request), so this is a depth, not a concurrency limit:
# past it the honest answer is 503, not a poll URL that resolves in days.
MAX_UNFINISHED_JOBS = env_int("VULNSIGHT_MAX_QUEUED_JOBS", 50)
_JOB_ID_RE = re.compile(rf"[0-9a-f]{{{JOB_ID_BYTES * 2}}}")
#: Finished jobs are dropped after this long. Long enough that a cron run which
#: polls slowly still finds its result; short enough that the table stays small.
DEFAULT_RETENTION_SECONDS = 24 * 3600

_POOL: ThreadPoolExecutor | None = None
_POOL_LOCK = threading.Lock()
_EXIT_HOOK_REGISTERED = False
_HEARTBEAT: threading.Thread | None = None
# Each heartbeat thread gets its own stop event. Sharing _SHUTTING_DOWN meant
# a shutdown() followed quickly by submit() saw the old thread still alive,
# started none, and then watched it exit -- the new pool's jobs never beat,
# and peers failed them as orphans after ORPHAN_AFTER_SECONDS.
_HEARTBEAT_STOP = threading.Event()
# Set once shutdown has begun. A running job polls it so that stopping the
# process does not have to mean killing the process.
_SHUTTING_DOWN = threading.Event()

# The jobs a thread of this process holds: added before the row is written,
# removed when the worker is done with it however that ends -- including a
# queued job dropped at shutdown, which never reaches _run at all. Only these
# are heartbeated, and only these are exempt from this process's own orphan
# check.
_IN_FLIGHT: set[str] = set()
_IN_FLIGHT_LOCK = threading.Lock()

#: Seconds to wait before each retry of recording a job's terminal state:
#: three attempts over half a minute, enough to ride out a database restart.
FINISH_RETRY_DELAYS: tuple[float, ...] = (10.0, 20.0)
# After a failed heartbeat, retry this soon rather than a full interval later:
# beats that lapsed during an outage leave the jobs open to a peer's
# reconcile from the moment the database is back.
_HEARTBEAT_RETRY_SECONDS = 2.0


def in_flight() -> frozenset[str]:
    """The ids of the jobs this process is running or has queued."""
    with _IN_FLIGHT_LOCK:
        return frozenset(_IN_FLIGHT)


def _track(job_id: str) -> None:
    with _IN_FLIGHT_LOCK:
        _IN_FLIGHT.add(job_id)


def _untrack(job_id: str) -> None:
    with _IN_FLIGHT_LOCK:
        _IN_FLIGHT.discard(job_id)


def _forget_in_flight_after_fork() -> None:
    """A forked child runs none of its parent's jobs. New lock too: one held
    by a parent thread at fork() would never be released in the child."""
    global _IN_FLIGHT, _IN_FLIGHT_LOCK
    _IN_FLIGHT, _IN_FLIGHT_LOCK = set(), threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_forget_in_flight_after_fork)


def shutting_down() -> bool:
    """True once shutdown() has been called in this process.

    Long fetch loops check this between upstream calls. It is a module
    function rather than the Event itself so a caller cannot clear it by
    accident -- clearing it is `resume()`, which says what it means.
    """
    return _SHUTTING_DOWN.is_set()


def resume() -> None:
    """Withdraw a shutdown signal: this process is serving again.

    Without this, `shutdown()` is a one-way latch for the life of the
    interpreter, and the latch was read asymmetrically. Queued work came
    back by itself -- `_pool()` builds a new pool, so a job submitted
    after a shutdown ran normally -- while `/api/search`, which runs the
    pipeline inline and never touches the pool, consulted the same flag
    and stopped at its first CWE. One signal, two subsystems, and only one
    of them could ever come back up: a process that survived a shutdown
    request would serve empty result sets, reporting `timed_out` on every
    search, for as long as it stayed alive.
    """
    _SHUTTING_DOWN.clear()


def _register_exit_hook() -> None:
    """Drop queued work at interpreter exit, once per process."""
    global _EXIT_HOOK_REGISTERED
    if _EXIT_HOOK_REGISTERED:
        return
    atexit.register(shutdown)
    _EXIT_HOOK_REGISTERED = True


def _pool() -> ThreadPoolExecutor:
    """One shared pool, created on first use.

    Defaults to a single worker on purpose: the sources are rate-limited per
    *account*, not per request, so running searches concurrently would spend the
    same NVD and GitHub budget faster without finishing any job sooner.
    """
    global _POOL
    with _POOL_LOCK:
        if _POOL is None:
            # A new pool means this process is running again.
            resume()
            _register_exit_hook()
            workers = max(1, min(8, env_int("VULNSIGHT_JOB_WORKERS", 1)))
            _POOL = ThreadPoolExecutor(
                max_workers=workers, thread_name_prefix="vulnsight-job"
            )
            logger.info("Job pool started with %d worker(s)", workers)
            _start_heartbeat()
        return _POOL


def _start_heartbeat() -> None:
    """Keep this process's in-flight jobs visibly alive. Caller holds _POOL_LOCK."""
    global _HEARTBEAT, _HEARTBEAT_STOP
    if (_HEARTBEAT is not None and _HEARTBEAT.is_alive()
            and not _HEARTBEAT_STOP.is_set()):
        return
    _HEARTBEAT_STOP = threading.Event()
    _HEARTBEAT = threading.Thread(target=_heartbeat_loop, args=(_HEARTBEAT_STOP,),
                                  name="vulnsight-job-heartbeat", daemon=True)
    _HEARTBEAT.start()


def _heartbeat_loop(stop: threading.Event) -> None:
    interval = cache.HEARTBEAT_SECONDS
    while not stop.wait(interval):
        interval = cache.HEARTBEAT_SECONDS
        running = in_flight()
        # Nothing in flight, nothing to say: an idle process costs the
        # database no write every interval.
        if not running or not db.configured():
            continue
        try:
            cache.heartbeat(running)
        except Exception:
            # A missed beat is survivable -- the orphan threshold spans
            # several -- and this thread must outlive a database blip.
            logger.warning("Job heartbeat failed", exc_info=True)
            interval = min(interval, _HEARTBEAT_RETRY_SECONDS)


def new_job_id() -> str:
    return secrets.token_hex(JOB_ID_BYTES)


ORPHAN_MESSAGE = ("The server running this job stopped while it was in flight; "
                  "resubmit it.")


def startup() -> int:
    """Reconcile jobs left behind by processes that are gone. Returns how many."""
    orphaned = cache.fail_orphaned_jobs(ORPHAN_MESSAGE, running=in_flight())
    if orphaned:
        logger.warning("Failed %d orphaned job(s)", orphaned)
    _prune(force=True)
    return orphaned


# Pruning ran only here, at process start. docs/api.md, docs/automation.md and
# docs/configuration.md all state that finished jobs are removed after
# VULNSIGHT_JOB_RETENTION -- but the shipped deployment is one gunicorn worker
# in a container that runs for weeks, so in practice nothing ever pruned. Each
# row stores the full search payload, so a nightly cron doing one
# max_results=500 sweep grew the jobs table without bound.
_PRUNE_INTERVAL_SECONDS = 3600.0
# -inf, not 0.0: this is compared against time.monotonic(), whose zero is
# the host's boot, not the epoch. 0.0 therefore means "pruned at boot" --
# so a worker starting on a freshly booted machine skipped pruning for its
# first hour, which is the opposite of what the sentinel was for. -inf is
# the only value that means "never pruned" on a monotonic clock.
_last_prune = float("-inf")
_prune_lock = threading.Lock()


def _prune(*, force: bool = False) -> None:
    """Prune finished jobs, at most once an hour unless *force*."""
    global _last_prune
    now = time.monotonic()
    with _prune_lock:
        if not force and (now - _last_prune) < _PRUNE_INTERVAL_SECONDS:
            return
        _last_prune = now
    try:
        cache.prune_jobs(env_int("VULNSIGHT_JOB_RETENTION", DEFAULT_RETENTION_SECONDS))
    except Exception:
        # Housekeeping must never be the reason a submission fails.
        logger.exception("Could not prune finished jobs")


def submit(kind: str, request: dict, runner) -> str:
    """Persist a job, queue *runner*, and return the id to poll.

    *runner* takes the request dict and returns the JSON-serialisable payload
    that becomes the job's result. Raising ``JobFailure`` reports an
    operator-facing message with a chosen HTTP status; any other exception is
    logged in full and reported generically, because a job result is a response
    body and exception text is not safe to put in one.
    """
    # Backpressure. ThreadPoolExecutor's work queue is unbounded and the
    # pool is one worker by design, so nothing here looked at the depth: the
    # search limiter allows 30 submissions a minute and an NVD search takes
    # minutes each, so a loop or a careless script left thousands of rows
    # queued, every POST still answering 202 with a poll URL that would not
    # resolve for days. There is no cancellation, so the only way out was a
    # restart -- which then failed all of them at once. The depth check and
    # the insert are one transaction (cache.create_job), so a burst of
    # concurrent submissions cannot all count one short of the limit.
    _prune()
    job_id = new_job_id()
    pool = _pool()
    # In flight before the row exists, so no heartbeat or reconcile can see
    # the row without it.
    _track(job_id)
    try:
        depth = cache.create_job(job_id, kind, request,
                                 max_unfinished=MAX_UNFINISHED_JOBS)
    except BaseException:
        _untrack(job_id)
        raise
    if depth is not None:
        _untrack(job_id)
        raise JobFailure(
            f"{depth} searches are already queued or running. Wait for them "
            f"to finish before submitting another.",
            status=503,
        )
    try:
        future = pool.submit(_run, job_id, request, runner)
    except RuntimeError:
        # shutdown() released the pool between _pool() and here.
        _untrack(job_id)
        stopping = "The server is shutting down. Resubmit the search."
        try:
            cache.finish_job(job_id, error=stopping, error_status=503)
        except Exception:
            # Not in flight any more, so the reconciler fails it in time.
            logger.exception("Could not record terminal state for job %s", job_id)
        raise JobFailure(stopping, status=503) from None
    # However the job ends -- _run returning, raising, or the future being
    # cancelled at shutdown before it ever ran -- it leaves the in-flight set.
    future.add_done_callback(lambda _future: _untrack(job_id))
    return job_id


class JobFailure(Exception):
    """A failure with a message that is safe to hand back to the caller."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.public_message = message
        self.status = status


def _try_finish(job_id: str, outcome: dict, retry_in: float) -> bool:
    try:
        cache.finish_job(job_id, **outcome)
    except Exception as e:
        logger.warning("Could not record terminal state for job %s (%s: %s); "
                       "retrying in %gs", job_id, type(e).__name__, e, retry_in)
        return False
    return True


def _finish(job_id: str, **outcome) -> None:
    """Record a terminal state, and never let that recording be what fails.

    finish_job was called bare in all three branches. If it raised -- the
    database unreachable for a moment, a non-serialisable field creeping into
    a normalized record -- the exception was captured by a Future nobody
    holds and the row stayed `running` with a live heartbeat, so a poller on
    a live server waited for it until the staleness backstop.

    A blip is worth riding out, so the write is retried (FINISH_RETRY_DELAYS).
    Past the last attempt the job is left to the reconciler: the worker
    finishing takes it out of the in-flight set, its heartbeat stops, and the
    next process to look -- this one included -- fails it once the heartbeat
    is ORPHAN_AFTER_SECONDS old.
    """
    for delay in FINISH_RETRY_DELAYS:
        if _try_finish(job_id, outcome, delay):
            return
        if _SHUTTING_DOWN.wait(delay):
            break        # stopping: one last try, not half a minute of them
    try:
        cache.finish_job(job_id, **outcome)
    except Exception:
        logger.exception("Could not record terminal state for job %s", job_id)


def _run(job_id: str, request: dict, runner) -> None:
    try:
        if not cache.mark_job_running(job_id):
            # Reconciled while queued -- its process looked dead to a peer,
            # and the caller was already told to resubmit. Running it now
            # would spend minutes of rate-limited source budget on a result
            # nobody will read.
            logger.warning("Job %s was reconciled before it started; not running it",
                           job_id)
            return
    except Exception:
        # This branch used to return without recording anything, so the job
        # sat in `queued` forever: the runner never executed and nothing ever
        # told the caller. Failing to start is itself a terminal state.
        logger.exception("Could not mark job %s running", job_id)
        _finish(job_id, error="Job could not be started. See server logs.",
                error_status=503)
        return
    try:
        result = runner(request)
    except JobFailure as e:
        _finish(job_id, error=e.public_message, error_status=e.status)
    except Exception:
        # Full detail to the log, a generic message to the caller: the same
        # split the HTTP handlers make, for the same reason.
        logger.exception("Job %s failed", job_id)
        _finish(job_id, error="Job failed. See server logs.", error_status=500)
    else:
        _finish(job_id, result=result)


def get(job_id: str) -> dict | None:
    """Look up a job. Malformed ids are "not found", never a database round trip.

    A poll is also where an orphan is noticed: the process that owned the job
    may be on another host and gone for good, and nothing else would ever
    move the row out of `running`.
    """
    if not isinstance(job_id, str) or not _JOB_ID_RE.fullmatch(job_id):
        return None
    job = cache.get_job(job_id)
    if job is None:
        return None
    running = in_flight()
    if cache.job_is_orphaned(job, running=running):
        cache.fail_orphaned_jobs(ORPHAN_MESSAGE, running=running)
        job = cache.get_job(job_id)
    return job


def public_view(job: dict) -> dict:
    """The job as a client should see it: no internals, no partial results."""
    view = {
        "job_id": job["job_id"],
        "kind": job["kind"],
        "status": job["status"],
        "created_at": job["created_at"],
        "started_at": job["started_at"],
        "finished_at": job["finished_at"],
    }
    if job["status"] == "done":
        view["result"] = job["result"]
    elif job["status"] == "failed":
        view["error"] = job["error"]
        # error_status was persisted, covered by a test named for it, and then
        # dropped here -- so it never reached a client. app.py promises "a
        # polled result is identical to a synchronous one", but the
        # synchronous path answers a gh failure with 502 while this one
        # answered 200 + {"status":"failed"} with no way to tell 400 (your
        # query is wrong, do not retry) from 502/503 (upstream, back off).
        # For the cron client this API is built for, that is the difference
        # between backing off and hammering.
        if job.get("error_status"):
            view["error_status"] = job["error_status"]
    return view


def shutdown(wait: bool = False) -> None:
    """Release the pool, dropping anything still queued.

    The docstring used to say "the process exit handles the real case". It
    does the opposite: ThreadPoolExecutor's workers are non-daemon and
    CPython joins them through threading._register_atexit, so interpreter
    exit BLOCKS on an in-flight job. A four-minute NVD sweep therefore held
    shutdown open until Docker's 10s stop timeout turned SIGTERM into
    SIGKILL -- neither graceful (the job died mid-flight anyway) nor prompt,
    and the row was left `running` until the next process reconciled it.

    `cancel_futures` drops the queued work that nothing is waiting on.
    `_SHUTTING_DOWN` is how the job already executing finds out: a long
    NVD sweep checks it between CWEs and stops, instead of holding
    interpreter exit open until Docker's stop timeout turns SIGTERM into
    SIGKILL. Without that, `wait=False` only means "do not block here" --
    the atexit join blocks anyway, because executor threads are
    non-daemon and CPython joins them.
    """
    global _POOL
    _SHUTTING_DOWN.set()
    _HEARTBEAT_STOP.set()
    with _POOL_LOCK:
        pool, _POOL = _POOL, None
    if pool is not None:
        pool.shutdown(wait=wait, cancel_futures=True)
