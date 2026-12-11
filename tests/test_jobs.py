"""Tests for the background job store and runner.

The pool is real here (these submit work and wait for it) because the thing
worth testing is that a job actually leaves the request thread, lands in the
database, and comes back with the right terminal state.
"""

import contextlib
import os
import pathlib
import sys
import threading
import subprocess
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import unittest
from typing import Any, cast
from unittest import mock

import psycopg
from psycopg import sql

from modules import cache, db, jobs
from pgtest import PgTestCase

# Owners other than this process. Liveness is read from heartbeat_at alone,
# so the names only have to differ from cache.PROCESS_ID.
DEAD_OWNER = "gone-host-1-deadbeef"
PEER = "peer-host-2-0123abcd"


def _wait_for(job_id, statuses=("done", "failed"), timeout=10.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        job = cache.get_job(job_id)
        if job and job["status"] in statuses:
            return job
        time.sleep(0.01)
    raise AssertionError(f"job {job_id} never reached {statuses}")


def _job(job_id):
    """cache.get_job() is Optional; every call routed through here expects
    a row that exists, so a missing one is a test failure, not a None."""
    row = cache.get_job(job_id)
    assert row is not None, f"no job row for {job_id}"
    return row


def _polled(job_id):
    row = jobs.get(job_id)
    assert row is not None, f"jobs.get found no row for {job_id}"
    return row


def _stage(job_id: str, **columns: object) -> None:
    """Rewrite a job row the way another process, or elapsed time, left it."""
    assignments = sql.SQL(", ").join(
        sql.SQL("{} = %s").format(sql.Identifier(name)) for name in columns)
    with db.connection() as conn:
        conn.execute(sql.SQL("UPDATE jobs SET {} WHERE job_id = %s").format(assignments),
                     (*columns.values(), job_id))


def _orphan(job_id: str) -> None:
    """Owned by a process on some other host that stopped heartbeating."""
    _stage(job_id, owner=DEAD_OWNER,
           heartbeat_at=time.time() - cache.ORPHAN_AFTER_SECONDS - 60)


def _unfinished() -> int:
    with db.connection() as conn:
        row = conn.execute(
            "SELECT count(*) AS n FROM jobs WHERE status IN ('queued', 'running')").fetchone()
    assert row is not None
    return row["n"]


def _until(condition, what: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while not condition():
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting until {what}")
        time.sleep(0.01)


@contextlib.contextmanager
def _a_running_job():
    """A job submitted through the pool whose runner holds until released."""
    started, release = threading.Event(), threading.Event()

    def runner(_req):
        started.set()
        release.wait(10)
        return {"ok": True}

    job_id = jobs.submit("search", {}, runner)
    try:
        assert started.wait(10), "the job never started"
        yield job_id
    finally:
        release.set()


def _stop_pool() -> None:
    """Dispose of the job pool and its heartbeat thread before the database goes.

    The heartbeat thread is joined before resume(): once the stop signal is
    withdrawn, a thread that has not yet noticed it would carry on beating
    into whatever database the next test points at.
    """
    jobs.shutdown(wait=True)
    if jobs._HEARTBEAT is not None:
        jobs._HEARTBEAT.join(timeout=5)
    jobs.resume()


class TestJobLifecycle(PgTestCase, unittest.TestCase):
    def tearDown(self):
        _stop_pool()
        super().tearDown()

    def test_successful_job_stores_its_result(self):
        job_id = jobs.submit("search", {"n": 2}, lambda req: {"doubled": req["n"] * 2})
        job = _wait_for(job_id)
        self.assertEqual(job["status"], "done")
        self.assertEqual(job["result"], {"doubled": 4})
        self.assertIsNone(job["error"])
        self.assertIsNotNone(job["started_at"])
        self.assertIsNotNone(job["finished_at"])

    def test_job_failure_carries_the_public_message_and_status(self):
        def runner(_req):
            raise jobs.JobFailure("GHSA fetch failed.", 502)

        job_id = jobs.submit("search", {}, runner)
        job = _wait_for(job_id)
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["error"], "GHSA fetch failed.")
        self.assertEqual(job["error_status"], 502)
        self.assertIsNone(job["result"])

    def test_unexpected_exception_is_not_leaked_to_the_caller(self):
        """A job result is a response body; exception text does not belong in one."""
        def runner(_req):
            raise RuntimeError("connection to 10.0.0.5 failed: password=hunter2")

        job_id = jobs.submit("search", {}, runner)
        job = _wait_for(job_id)
        self.assertEqual(job["status"], "failed")
        self.assertNotIn("hunter2", job["error"])
        self.assertNotIn("10.0.0.5", job["error"])
        self.assertEqual(job["error_status"], 500)

    def test_public_view_hides_internals_and_unfinished_results(self):
        job_id = jobs.submit("search", {"secret": "in-request"}, lambda _r: {"ok": 1})
        job = _wait_for(job_id)
        view = jobs.public_view(job)
        self.assertEqual(view["result"], {"ok": 1})
        self.assertNotIn("request", view)   # the echo belongs in the result, not here
        self.assertNotIn("error", view)

        queued = {**job, "status": "running", "result": {"partial": True}}
        running_view = jobs.public_view(queued)
        self.assertNotIn("result", running_view)  # no partial results

    def test_a_failed_job_tells_the_poller_which_status_to_expect(self):
        """error_status was persisted, covered by a test named for it, and
        then dropped here -- so it never reached a client. app.py promises "a
        polled result is identical to a synchronous one", but the synchronous
        path answers a gh failure with 502 while this one answered 200 +
        {"status": "failed"} with no way to tell 400 (your query is wrong, do
        not retry) from 502/503 (upstream, back off)."""
        def runner(_req):
            raise jobs.JobFailure("GHSA fetch failed.", 502)

        job_id = jobs.submit("search", {}, runner)
        view = jobs.public_view(_wait_for(job_id))
        self.assertEqual(view["status"], "failed")
        self.assertEqual(view["error"], "GHSA fetch failed.")
        self.assertEqual(view["error_status"], 502)

    def test_polling_never_parses_the_stored_request(self):
        """Each row holds the whole submitted body, and public_view discards
        it, so parsing it made every poll a multi-megabyte json.loads for a
        field no response has ever carried. The raw text stays in the row."""
        cache.create_job("d" * 24, "search", {"categories": ["bac"]})
        self.assertIsNone(_job("d" * 24)["request"])

    def test_a_request_and_result_holding_a_lone_surrogate_are_stored(self):
        """Valid JSON, valid in a Python str, and no UTF-8 form: written
        unescaped, the result of a finished search raised on the way to the
        database, and with it every retry of recording that the job ended."""
        job_id = jobs.new_job_id()
        cache.create_job(job_id, "search", {"affects": "\ud800"})
        cache.finish_job(job_id, result={"summary": "half \ud83d an emoji"})
        self.assertEqual(_job(job_id)["result"], {"summary": "half \ud83d an emoji"})

    def test_prune_drops_finished_jobs_only(self):
        done = jobs.submit("search", {}, lambda _r: {"ok": 1})
        _wait_for(done)
        cache.create_job("c" * 24, "search", {})  # unfinished

        removed = cache.prune_jobs(-1)  # everything is "old"
        self.assertEqual(removed, 1)
        self.assertIsNone(cache.get_job(done))
        self.assertIsNotNone(cache.get_job("c" * 24))

    def test_malformed_job_id_is_not_found_without_a_query(self):
        for bad in ("", "nothex", "../../etc/passwd", "a" * 23, "A" * 24, 42):
            with self.subTest(job_id=bad):
                # The int in that list is the wrong type on purpose: an id that
                # is not a str must be rejected like any other malformed one.
                # `is None` alone is what a valid-but-absent id returns
                # too. The point of the guard is that a malformed id never
                # reaches the database at all.
                with mock.patch.object(cache, "get_job") as queried:
                    self.assertIsNone(jobs.get(cast(Any, bad)))
                queried.assert_not_called()

    def test_job_ids_are_unguessable(self):
        ids = {jobs.new_job_id() for _ in range(200)}
        self.assertEqual(len(ids), 200)
        self.assertTrue(all(len(i) == jobs.JOB_ID_BYTES * 2 for i in ids))


class TestOrphanReconciliation(PgTestCase, unittest.TestCase):
    """Job rows are shared by every process on every host; the worker pool
    is not. Liveness used to be "is the owner's PID alive on this machine",
    which says nothing about a job another container accepted. It is now a
    heartbeat: a job whose owner stopped refreshing heartbeat_at is failed by
    whichever process notices first."""

    def test_jobs_whose_owner_stopped_heartbeating_are_failed_on_startup(self):
        cache.create_job("a" * 24, "search", {})
        cache.mark_job_running("a" * 24)
        cache.create_job("b" * 24, "search", {})  # still queued
        for job_id in ("a" * 24, "b" * 24):
            _orphan(job_id)

        self.assertEqual(jobs.startup(), 2)
        for job_id in ("a" * 24, "b" * 24):
            job = _job(job_id)
            self.assertEqual(job["status"], "failed")
            self.assertEqual(job["error_status"], 503)
            self.assertEqual(job["error"], jobs.ORPHAN_MESSAGE)
            self.assertIsNotNone(job["finished_at"])

    def test_a_live_peer_keeps_its_job(self):
        """The unqualified reconcile meant a second worker booting 200ms after
        the first marked the first's in-flight job failed. The poller
        resubmitted, then the original worker's finish flipped the same row
        to "done": one job, two terminal states, on every respawn."""
        cache.create_job("c" * 24, "search", {})
        cache.mark_job_running("c" * 24)
        # Behind by a couple of beats, still inside the threshold.
        _stage("c" * 24, owner=PEER,
               heartbeat_at=time.time() - cache.ORPHAN_AFTER_SECONDS + 30)
        self.assertEqual(jobs.startup(), 0)
        self.assertEqual(_job("c" * 24)["status"], "running")

    def test_this_process_never_declares_a_job_it_is_running_dead(self):
        """A busy process can miss beats, but it is plainly alive: it is the
        one running the reconcile. Polling its own job must not fail it either."""
        try:
            with _a_running_job() as job_id:
                _stage(job_id, heartbeat_at=time.time() - cache.ORPHAN_AFTER_SECONDS - 60)
                self.assertEqual(jobs.startup(), 0)
                self.assertEqual(_polled(job_id)["status"], "running")
        finally:
            _stop_pool()

    def test_this_process_fails_its_own_job_once_no_thread_holds_it(self):
        """The exemption was "owned by this process", so a job whose thread
        was gone -- its terminal state lost to a database blip -- was never
        failed by the process that owned it. In a one-process deployment
        that meant `running` until the three-hour backstop."""
        job_id = jobs.new_job_id()
        cache.create_job(job_id, "search", {})
        cache.mark_job_running(job_id)
        _stage(job_id, heartbeat_at=time.time() - cache.ORPHAN_AFTER_SECONDS - 1)
        job = _polled(job_id)
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["error"], jobs.ORPHAN_MESSAGE)

    def test_the_staleness_backstop_applies_even_to_this_process(self):
        """A runner wedged on a socket with no timeout heartbeats forever.
        Nothing searches for three hours, so past that the job is dead
        whoever owns it."""
        cache.create_job("e" * 24, "search", {})
        cache.mark_job_running("e" * 24)
        _stage("e" * 24, created_at=time.time() - cache.STALE_JOB_SECONDS - 60)
        self.assertEqual(jobs.startup(), 1)
        self.assertEqual(_job("e" * 24)["status"], "failed")

    def test_finished_jobs_are_never_reconciled(self):
        ancient = time.time() - cache.STALE_JOB_SECONDS - 60
        cache.create_job("f" * 24, "search", {})
        cache.finish_job("f" * 24, result={"ok": 1})
        cache.create_job("0" * 24, "search", {})
        cache.finish_job("0" * 24, error="GHSA fetch failed.", error_status=502)
        for job_id in ("f" * 24, "0" * 24):
            _stage(job_id, owner=DEAD_OWNER, heartbeat_at=ancient, created_at=ancient)

        self.assertEqual(jobs.startup(), 0)
        done, failed = _job("f" * 24), _job("0" * 24)
        self.assertEqual((done["status"], done["result"]), ("done", {"ok": 1}))
        self.assertEqual((failed["error"], failed["error_status"]), ("GHSA fetch failed.", 502))

    def test_a_late_finish_cannot_overturn_a_reconciled_failure(self):
        """The owner was only frozen -- a paused container, a serverless
        instance thawed -- and finishes after a peer reported the job failed.
        The poller has already been told to resubmit; flipping the row to
        "done" now is one job with two terminal states."""
        cache.create_job("1" * 24, "search", {})
        cache.mark_job_running("1" * 24)
        _orphan("1" * 24)
        self.assertEqual(cache.fail_orphaned_jobs(jobs.ORPHAN_MESSAGE), 1)

        cache.finish_job("1" * 24, result={"late": True})
        job = _job("1" * 24)
        self.assertEqual(job["status"], "failed")
        self.assertIsNone(job["result"])
        self.assertEqual(job["error"], jobs.ORPHAN_MESSAGE)

    def test_a_reconciled_job_is_not_revived_when_its_worker_reaches_it(self):
        """Reconciled while still queued: if mark_job_running moved it back to
        running, the finish guard would then let it end "done"."""
        cache.create_job("2" * 24, "search", {})
        _orphan("2" * 24)
        cache.fail_orphaned_jobs(jobs.ORPHAN_MESSAGE)

        jobs._run("2" * 24, {}, lambda _req: {"late": True})
        job = _job("2" * 24)
        self.assertEqual(job["status"], "failed")
        self.assertIsNone(job["started_at"])
        self.assertIsNone(job["result"])

    def test_a_job_reconciled_while_queued_never_runs(self):
        """A thawed process used to run the search anyway -- minutes of
        rate-limited source budget spent on a job whose caller had already
        been told to resubmit."""
        cache.create_job("3" * 24, "search", {})
        _orphan("3" * 24)
        cache.fail_orphaned_jobs(jobs.ORPHAN_MESSAGE)
        calls: list[dict] = []
        jobs._run("3" * 24, {}, lambda req: calls.append(req) or {})
        self.assertEqual(calls, [], "the runner ran for a reconciled job")
        self.assertEqual(_job("3" * 24)["status"], "failed")

    def test_polling_an_orphan_reports_it_failed(self):
        """Its owner may have been on another host and gone for good, so no
        startup() will ever run there again. Without this the poller waits on
        "running" forever."""
        job_id = jobs.new_job_id()
        cache.create_job(job_id, "search", {})
        cache.mark_job_running(job_id)
        _orphan(job_id)
        job = _polled(job_id)
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["error"], jobs.ORPHAN_MESSAGE)

    def test_polling_a_live_job_does_not_reconcile(self):
        """A poll is a hot path; the reconcile is a write over the jobs table."""
        job_id = jobs.new_job_id()
        cache.create_job(job_id, "search", {})
        cache.mark_job_running(job_id)
        _stage(job_id, owner=PEER)
        with mock.patch.object(cache, "fail_orphaned_jobs",
                               wraps=cache.fail_orphaned_jobs) as reconcile:
            self.assertEqual(_polled(job_id)["status"], "running")
        reconcile.assert_not_called()

    def test_the_poll_check_and_the_reconcile_draw_the_same_line(self):
        """jobs.get() runs the reconcile only when job_is_orphaned() says so.
        If the two disagreed, a poll would either never fail a dead job or pay
        for a reconcile that fails nothing, on every poll."""
        now = 2_000_000.0
        for age, orphaned in ((cache.ORPHAN_AFTER_SECONDS, False),
                              (cache.ORPHAN_AFTER_SECONDS + 1, True)):
            with self.subTest(heartbeat_age=age):
                job_id = jobs.new_job_id()
                cache.create_job(job_id, "search", {})
                _stage(job_id, owner=PEER, created_at=now - 120, heartbeat_at=now - age)
                with mock.patch.object(cache, "time") as clock:
                    clock.time.return_value = now
                    self.assertEqual(cache.job_is_orphaned(_job(job_id)), orphaned)
                    self.assertEqual(cache.fail_orphaned_jobs(jobs.ORPHAN_MESSAGE),
                                     int(orphaned))


class TestOrphanPredicate(unittest.TestCase):
    def test_only_unfinished_jobs_past_a_threshold_are_orphans(self):
        now = 1_000_000.0
        live = {"status": "running", "created_at": now - 60,
                "heartbeat_at": now - cache.ORPHAN_AFTER_SECONDS}
        ours = {**live, "job_id": "e" * 24, "owner": cache.PROCESS_ID}
        for label, job, expected in [
            ("a beat exactly at the threshold", live, False),
            ("a beat just past it",
             {**live, "heartbeat_at": now - cache.ORPHAN_AFTER_SECONDS - 1}, True),
            ("queued is unfinished too", {**live, "status": "queued", "heartbeat_at": 0}, True),
            ("done is never orphaned",
             {**live, "status": "done", "heartbeat_at": 0, "created_at": 0}, False),
            ("failed is never orphaned", {**live, "status": "failed", "heartbeat_at": 0}, False),
            ("a fresh beat on a job older than any search",
             {**live, "heartbeat_at": now, "created_at": now - cache.STALE_JOB_SECONDS - 1},
             True),
            # Polling a job this process is running while its beat is late
            # ran a reconcile that could change nothing, on every poll until
            # the next beat.
            ("a job this process is running, with a late beat",
             {**ours, "heartbeat_at": 0}, False),
            ("a job this process is running, past the staleness backstop",
             {**ours, "created_at": now - cache.STALE_JOB_SECONDS - 1}, True),
            ("this process's own job that no thread holds",
             {**ours, "job_id": "f" * 24, "heartbeat_at": 0}, True),
            ("another process's job that happens to share an id",
             {**ours, "owner": PEER, "heartbeat_at": 0}, True),
        ]:
            with self.subTest(label):
                self.assertEqual(cache.job_is_orphaned(job, now, running={"e" * 24}),
                                 expected)


class TestTheHeartbeat(PgTestCase, unittest.TestCase):
    def setUp(self):
        super().setUp()
        # Start from no heartbeat thread, so the one observed is this test's.
        _stop_pool()

    def tearDown(self):
        _stop_pool()
        super().tearDown()

    def test_a_beat_refreshes_only_the_named_unfinished_jobs_of_this_process(self):
        cache.create_job("a" * 24, "search", {})                  # ours, queued
        cache.create_job("b" * 24, "search", {})
        cache.finish_job("b" * 24, result={})                     # ours, done
        cache.create_job("c" * 24, "search", {})
        _stage("c" * 24, owner=PEER)                              # a peer's
        cache.create_job("e" * 24, "search", {})                  # ours, not named
        for job_id in ("a" * 24, "b" * 24, "c" * 24, "e" * 24):
            _stage(job_id, heartbeat_at=1000.0)

        with mock.patch.object(cache, "time") as clock:
            clock.time.return_value = 5000.0
            self.assertEqual(cache.heartbeat(["a" * 24, "b" * 24, "c" * 24]), 1)
        self.assertEqual(_job("a" * 24)["heartbeat_at"], 5000.0)
        # A peer's beat is the peer's to give: refreshing it from here would
        # keep a dead process's jobs alive for as long as this one runs.
        self.assertEqual(_job("b" * 24)["heartbeat_at"], 1000.0)
        self.assertEqual(_job("c" * 24)["heartbeat_at"], 1000.0)
        # Nor is a job of ours that no thread is running: its beat is a lie.
        self.assertEqual(_job("e" * 24)["heartbeat_at"], 1000.0)

    def test_the_default_owner_is_read_when_the_beat_is_given(self):
        """A default bound at definition time kept beating for the id the
        module had at import -- the parent's, in a forked worker."""
        cache.create_job("d" * 24, "search", {})
        _stage("d" * 24, owner=PEER, heartbeat_at=1000.0)
        with mock.patch.object(cache, "PROCESS_ID", PEER):
            self.assertEqual(cache.heartbeat(["d" * 24]), 1)
        self.assertGreater(_job("d" * 24)["heartbeat_at"], 1000.0)

    def test_only_jobs_a_thread_holds_are_kept_alive(self):
        """The loop beat every unfinished job the process owned. A job whose
        terminal state a database blip kept from being recorded had no thread
        left, and was kept `running` anyway -- for up to the three-hour
        backstop, since the poll path exempted the owner's own jobs too."""
        stranded = jobs.new_job_id()
        cache.create_job(stranded, "search", {})
        cache.mark_job_running(stranded)        # ours, and nothing is running it
        with mock.patch.object(cache, "HEARTBEAT_SECONDS", 0.02), \
                _a_running_job() as live:
            for job_id in (live, stranded):
                _stage(job_id, heartbeat_at=0.0)
            _until(lambda: _job(live)["heartbeat_at"] > 0.0,
                   "the running job's heartbeat was refreshed")
            time.sleep(0.1)                     # several more beats
            self.assertEqual(_job(stranded)["heartbeat_at"], 0.0,
                             "a job no thread holds was heartbeated")

    def test_an_idle_process_does_not_beat_at_all(self):
        """Nothing in flight, nothing to refresh: no write every interval."""
        with mock.patch.object(cache, "HEARTBEAT_SECONDS", 0.01), \
                mock.patch.object(cache, "heartbeat") as beat:
            jobs._pool()
            time.sleep(0.1)
        beat.assert_not_called()

    def test_a_job_dropped_at_shutdown_leaves_the_in_flight_set(self):
        """A queued job cancelled by shutdown() never reaches _run. Left in
        the set, a resumed pool's heartbeat would keep its row `queued` and
        alive with nothing ever going to run it."""
        with _a_running_job() as first:
            queued = jobs.submit("search", {}, lambda _req: {"ok": True})
            self.assertEqual(jobs.in_flight(), {first, queued})
            jobs.shutdown(wait=False)           # the one worker is busy: queued is dropped
            self.assertNotIn(queued, jobs.in_flight())
        _until(lambda: not jobs.in_flight(), "the running job left the set")
        self.assertEqual(_wait_for(first)["status"], "done")

    def test_a_forked_child_gets_its_own_identity(self):
        """Imported before a fork (gunicorn --preload), every worker shared
        one id: a live sibling's beat kept a dead worker's jobs alive."""
        script = (
            "import os, sys\n"
            "from modules import cache\n"
            "r, w = os.pipe()\n"
            "pid = os.fork()\n"
            "if pid == 0:\n"
            "    os.write(w, cache.PROCESS_ID.encode()); os._exit(0)\n"
            "os.waitpid(pid, 0)\n"
            "child = os.read(r, 200).decode()\n"
            "print(cache.PROCESS_ID); print(child)\n"
        )
        repo = pathlib.Path(__file__).resolve().parent.parent
        out = subprocess.run([sys.executable, "-c", script], cwd=repo, check=True,
                             capture_output=True, text=True, timeout=60).stdout.split()
        self.assertEqual(len(out), 2, out)
        self.assertNotEqual(out[0], out[1])

    def test_a_shutdown_then_submit_restarts_the_heartbeat(self):
        """The old thread shared the process-wide stop signal: submitting
        right after shutdown() found it still alive, started none, and then
        watched it exit -- the new pool's jobs never beat, and peers failed
        them as orphans."""
        jobs._pool()
        old = jobs._HEARTBEAT
        self.assertIsNotNone(old)
        jobs.shutdown(wait=True)           # no join: the old thread may still be alive
        jobs.resume()
        jobs._pool()
        self.assertIsNot(jobs._HEARTBEAT, old, "no new heartbeat thread was started")
        new = jobs._HEARTBEAT
        assert new is not None
        self.assertTrue(new.is_alive())

    def test_a_running_job_is_kept_alive_by_the_pool(self):
        """Without the thread every search that outlives ORPHAN_AFTER_SECONDS
        is failed by a peer while it is still working -- and an NVD sweep
        runs for minutes."""
        started, release = threading.Event(), threading.Event()

        def runner(_req):
            started.set()
            release.wait(10)
            return {"ok": True}

        with mock.patch.object(cache, "HEARTBEAT_SECONDS", 0.02):
            job_id = jobs.submit("search", {}, runner)
            try:
                self.assertTrue(started.wait(10), "the job never started")
                _stage(job_id, heartbeat_at=0.0)    # as if every beat had been missed
                deadline = time.monotonic() + 10
                while _job(job_id)["heartbeat_at"] == 0.0:
                    if time.monotonic() > deadline:
                        self.fail("nothing refreshed the heartbeat of a running job")
                    time.sleep(0.01)
            finally:
                release.set()
        self.assertEqual(_wait_for(job_id)["status"], "done")


class TestAJobAlwaysReachesATerminalState(PgTestCase, unittest.TestCase):
    """A job stuck in `queued` or `running` is a poller that waits forever.

    The owner is alive and heartbeating, so no reconcile will ever rescue a
    row that the worker itself stranded.
    """

    def setUp(self):
        super().setUp()
        # Retried as in production, without the half minute between attempts.
        retries = mock.patch.object(jobs, "FINISH_RETRY_DELAYS", (0.0, 0.0))
        retries.start()
        self.addCleanup(retries.stop)

    def tearDown(self):
        _stop_pool()
        super().tearDown()

    def _run_sync(self, job_id, request, runner):
        jobs._run(job_id, request, runner)
        return _job(job_id)

    def test_recording_the_terminal_state_rides_out_a_blip(self):
        """One attempt meant a database restart at the moment a search
        finished threw its result away and left the row `running`."""
        job_id = jobs.new_job_id()
        cache.create_job(job_id, "search", {})
        real_finish = cache.finish_job
        outage = [psycopg.OperationalError("connection lost")] * 2

        def finish_after_the_outage(*args, **kwargs):
            if outage:
                raise outage.pop()
            return real_finish(*args, **kwargs)

        with mock.patch.object(cache, "finish_job", side_effect=finish_after_the_outage):
            row = self._run_sync(job_id, {}, lambda req: {"count": 7})
        self.assertEqual((row["status"], row["result"]), ("done", {"count": 7}))

    def test_a_job_whose_end_was_never_recorded_is_failed_not_left_running(self):
        """End to end, the zombie QA found: the database stayed away through
        every retry, so the row says `running` with no thread behind it. It
        must leave the in-flight set -- so its heartbeat stops -- and the
        next poll once that heartbeat is past the threshold reports it
        failed, even from the process that owned it."""
        with mock.patch.object(cache, "finish_job",
                               side_effect=psycopg.OperationalError("connection lost")) as finish:
            job_id = jobs.submit("search", {}, lambda req: {"ok": True})
            _until(lambda: job_id not in jobs.in_flight(), "the worker let the job go")
        self.assertEqual(finish.call_count, len(jobs.FINISH_RETRY_DELAYS) + 1)
        self.assertEqual(_job(job_id)["status"], "running")

        _stage(job_id, heartbeat_at=time.time() - cache.ORPHAN_AFTER_SECONDS - 1)
        job = _polled(job_id)
        self.assertEqual(job["status"], "failed")
        self.assertEqual(job["error"], jobs.ORPHAN_MESSAGE)

    def test_a_job_that_cannot_be_marked_running_is_failed_not_abandoned(self):
        """This branch used to log and return, leaving the row in `queued`
        with the runner never executed and nothing telling the caller."""
        job_id = jobs.new_job_id()
        cache.create_job(job_id, "search", {})
        ran = []
        with mock.patch.object(cache, "mark_job_running",
                               side_effect=psycopg.OperationalError("server closed the connection")):
            row = self._run_sync(job_id, {}, lambda req: ran.append(1))
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_status"], 503)
        self.assertEqual(ran, [], "the runner must not have executed")

    def test_a_failure_to_record_success_does_not_raise_out_of_the_worker(self):
        job_id = jobs.new_job_id()
        cache.create_job(job_id, "search", {})
        with mock.patch.object(cache, "finish_job",
                               side_effect=psycopg.OperationalError("connection lost")):
            # Must not raise out of the worker; the Future holds nobody.
            jobs._run(job_id, {}, lambda req: {"ok": True})
        self.assertEqual(_job(job_id)["status"], "running")

    def test_a_normal_job_still_completes(self):
        job_id = jobs.new_job_id()
        cache.create_job(job_id, "search", {})
        row = self._run_sync(job_id, {"q": 1}, lambda req: {"count": 7})
        self.assertEqual(row["status"], "done")
        self.assertEqual(row["result"]["count"], 7)

    def test_a_job_failure_keeps_its_status(self):
        job_id = jobs.new_job_id()
        cache.create_job(job_id, "search", {})

        def runner(req):
            raise jobs.JobFailure("GHSA fetch failed.", status=502)

        row = self._run_sync(job_id, {}, runner)
        self.assertEqual(row["status"], "failed")
        self.assertEqual(row["error_status"], 502)


class TestFinishedJobsArePruned(PgTestCase, unittest.TestCase):
    """docs/api.md, docs/automation.md and docs/configuration.md all promise
    retention-based pruning. It ran only in startup(), so the shipped
    deployment -- one gunicorn worker in a long-lived container -- never
    pruned at all, and every row stores a full search payload."""

    def setUp(self):
        super().setUp()
        jobs._last_prune = float("-inf")

    def tearDown(self):
        _stop_pool()
        jobs._last_prune = float("-inf")
        super().tearDown()

    def test_submitting_prunes_old_finished_jobs(self):
        stale = jobs.new_job_id()
        cache.create_job(stale, "search", {})
        cache.finish_job(stale, result={"count": 0})
        _stage(stale, created_at=time.time() - 90000, finished_at=time.time() - 90000)

        with mock.patch.dict(os.environ, {"VULNSIGHT_JOB_RETENTION": "3600"}):
            jobs.submit("search", {}, lambda req: {"count": 1})
        # No sleep: _prune runs synchronously inside submit(), before the
        # work reaches the pool, so the row is already gone when submit
        # returns.
        self.assertIsNone(cache.get_job(stale))

    def test_pruning_is_rate_limited_not_run_on_every_submission(self):
        calls = []
        with mock.patch.object(cache, "prune_jobs", side_effect=lambda *a, **k: calls.append(1)):
            for _ in range(5):
                jobs._prune()
        self.assertEqual(len(calls), 1)

    def test_a_freshly_booted_host_still_prunes(self):
        """`_last_prune` is compared against time.monotonic(), whose zero is
        the host's boot rather than the epoch. It was initialised to 0.0,
        which therefore meant "pruned at boot" -- so a worker starting on a
        machine that had been up less than an hour skipped pruning for its
        whole first hour, and these very tests failed on a rebooted laptop
        while passing everywhere else."""
        # Read the source, not the attribute: setUp has already assigned
        # this module global, so asserting on it here would pass whatever
        # the module initialises it to.
        source = pathlib.Path(jobs.__file__).read_text(encoding="utf-8")
        self.assertIn(
            '_last_prune = float("-inf")', source,
            "the module's sentinel must mean 'never pruned', not 'at boot'")
        self.assertNotIn("_last_prune = 0.0", source)

        calls = []
        # jobs.time, not time.monotonic itself: the pool's own threads read
        # the real clock, and a patched global one breaks them.
        with mock.patch.object(jobs, "time") as clock, \
                mock.patch.object(cache, "prune_jobs",
                                  side_effect=lambda *a, **k: calls.append(1)):
            clock.monotonic.return_value = 5.0
            jobs._last_prune = float("-inf")
            jobs._prune()          # 5 seconds after boot
        self.assertEqual(calls, [1],
                         "a worker five seconds into a boot must still prune")

    def test_the_interval_still_holds_once_something_has_been_pruned(self):
        """The other half: having pruned, it must not prune again for an
        hour, or every submission pays for a scan of the jobs table."""
        calls = []
        with mock.patch.object(jobs, "time") as clock, \
                mock.patch.object(cache, "prune_jobs",
                                  side_effect=lambda *a, **k: calls.append(1)):
            clock.monotonic.side_effect = [10.0, 20.0]
            jobs._last_prune = float("-inf")
            jobs._prune()          # prunes, records monotonic 10
            jobs._prune()          # 10s later: far inside the interval
        self.assertEqual(calls, [1])

    def test_a_pruning_failure_never_fails_the_submission(self):
        with mock.patch.object(cache, "prune_jobs",
                               side_effect=psycopg.OperationalError("connection lost")):
            jobs._prune(force=True)   # must not raise


class TestTheQueueHasABottom(PgTestCase, unittest.TestCase):
    """ThreadPoolExecutor's work queue is unbounded and the pool is one
    worker by design, and `submit` never looked at the depth. The search
    limiter allows 30 submissions a minute and an NVD search takes minutes
    each, so a loop or a careless script left thousands of rows queued --
    every POST still answering 202 with a poll URL that would not resolve
    for days. There is no cancellation, so the only way out was a restart,
    which then failed all of them at once."""

    def tearDown(self):
        _stop_pool()
        super().tearDown()

    def test_a_submission_past_the_depth_is_refused_with_503(self):
        for n in range(jobs.MAX_UNFINISHED_JOBS):
            cache.create_job(f"job{n}", "search", {})
        with self.assertRaises(jobs.JobFailure) as caught:
            jobs.submit("search", {}, lambda req: None)
        self.assertEqual(caught.exception.status, 503)
        self.assertIn("queued", caught.exception.public_message)

    def test_the_refusal_does_not_create_a_row_nobody_will_ever_poll(self):
        for n in range(jobs.MAX_UNFINISHED_JOBS):
            cache.create_job(f"job{n}", "search", {})
        before = _unfinished()
        with contextlib.suppress(jobs.JobFailure):
            jobs.submit("search", {}, lambda req: None)
        self.assertEqual(_unfinished(), before)
        self.assertEqual(jobs.in_flight(), set(), "a refused job was left in flight")

    def test_a_normal_submission_below_the_depth_still_works(self):
        self.assertTrue(jobs.submit("search", {}, lambda req: {"ok": True}))

    def test_finished_jobs_do_not_count_against_the_depth(self):
        """Otherwise the queue fills permanently after enough searches."""
        for n in range(jobs.MAX_UNFINISHED_JOBS + 10):
            cache.create_job(f"done{n}", "search", {})
            cache.finish_job(f"done{n}", result={"ok": True})
        self.assertEqual(_unfinished(), 0)
        self.assertTrue(jobs.submit("search", {}, lambda req: None))

    def test_concurrent_submissions_cannot_overshoot_the_depth(self):
        """The depth was counted, then the row inserted, as two statements:
        twelve submissions at once against a limit of one all counted zero
        and all got in -- QA measured 12 accepted of 12."""
        release = threading.Event()
        accepted: list[str] = []
        refused: list[int] = []
        errors: list[BaseException] = []
        barrier = threading.Barrier(12)

        def submit() -> None:
            barrier.wait()
            try:
                accepted.append(jobs.submit("search", {}, lambda req: release.wait(10)))
            except jobs.JobFailure as e:
                refused.append(e.status)
            except BaseException as e:     # reported below, not lost in a thread
                errors.append(e)

        with mock.patch.object(jobs, "MAX_UNFINISHED_JOBS", 1):
            threads = [threading.Thread(target=submit) for _ in range(12)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(30)
        try:
            self.assertEqual(errors, [])
            self.assertEqual(len(accepted), 1, f"{len(accepted)} of 12 got past a limit of 1")
            self.assertEqual(refused, [503] * 11)
            # Counted while the accepted job is still held open. Released
            # first, its worker could finish it before the count, and the
            # depth read 0: the test failed on a race of its own, between
            # its two last lines, and not on anything the code does.
            self.assertEqual(_unfinished(), 1)
        finally:
            release.set()


class TestTheStopSignalIsNotAOneWayLatch(unittest.TestCase):
    """`shutdown()` raises a process-wide stop signal that long fetch loops
    poll between upstream calls, so `docker stop` does not have to mean
    SIGKILL. Nothing withdrew it.

    That was read asymmetrically by the two halves of the system. Queued
    work came back on its own -- `_pool()` builds a fresh pool, so a job
    submitted after a shutdown ran normally -- while `/api/search`, which
    runs the pipeline inline and never touches the pool, polled the same
    flag and stopped at its first CWE. A process that survived a shutdown
    request would therefore keep accepting searches and answer every one
    of them with an empty result set marked `timed_out`, indefinitely.

    In the suite it showed up as five NVD tests that passed alone and
    failed in a full run, because three tearDowns call `shutdown()` to
    dispose of the pool and the signal outlived them."""

    def tearDown(self):
        jobs.resume()

    def test_a_fetch_loop_stops_when_shutdown_is_requested(self):
        """The signal has to work, or the rest of this is moot."""
        jobs.resume()
        self.assertFalse(jobs.shutting_down())
        jobs.shutdown(wait=True)
        self.assertTrue(jobs.shutting_down())

    def test_resume_withdraws_it(self):
        jobs.shutdown(wait=True)
        jobs.resume()
        self.assertFalse(jobs.shutting_down())

    def test_the_inline_search_path_recovers_as_the_pool_does(self):
        """The asymmetry itself: submitting a job used to revive one half
        of the system and leave the other half stopped."""
        from modules import nvd_client

        jobs.shutdown(wait=True)
        self.assertTrue(nvd_client._shutting_down(),
                        "precondition: the fetch loop sees the signal")

        # Whatever brings the queue back must bring the inline path back
        # too -- they read one flag, so they cannot disagree about it.
        jobs.resume()
        self.assertFalse(
            nvd_client._shutting_down(),
            "the inline pipeline is still stopped while the pool is live")

    def test_disposing_of_the_pool_in_a_teardown_leaves_the_process_usable(self):
        """What the three tearDowns actually do, asserted end to end: a
        later NVD fetch must return its records rather than nothing."""
        from modules import nvd_client

        jobs.shutdown(wait=True)   # as test_app / test_jobs / test_openapi do
        jobs.resume()

        fetched: list[str] = []

        def fake_fetch(cwe, params):
            fetched.append(cwe)
            return []

        report: dict = {}
        with mock.patch.object(nvd_client, "_fetch_cves_for_cwe", fake_fetch), \
             mock.patch.object(nvd_client, "_request_delay", lambda: 0.0):
            nvd_client.fetch_nvd(
                nvd_client.NvdSearchParams(cwes=["79", "89"]), report=report)

        self.assertEqual(fetched, ["79", "89"],
                         "the fetch loop stopped although nothing is stopping")
        self.assertFalse(report.get("timed_out"),
                         "the search reported a shutdown that is over")


if __name__ == "__main__":
    unittest.main(verbosity=2)
