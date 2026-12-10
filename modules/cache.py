"""Advisories, AI verdicts and jobs, stored in PostgreSQL.

Three tables (see modules/schema.py):
  advisories          normalized advisory record, keyed by advisory_id. The AI
                      pass reads records back from here by id.
  ai_classifications  AI verdict per (advisory_id, category), so re-running a
                      search does not re-spend AI tokens on the same advisory.
  jobs                searches submitted to run off the request thread.

Writes from the search path are best-effort: run_search() logs and carries on
when the database refuses a write, because a completed multi-source search is
worth more than the copy of it this module keeps.

Every function here but one is a single statement, so each runs through
db.autocommit(): one round trip instead of three. The exception is queueing a
job under a depth limit, where the count and the insert must share a
transaction.
"""

from __future__ import annotations

import logging
import os
import socket
import time
import uuid
from collections.abc import Collection

from . import db

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Advisories
# ---------------------------------------------------------------------------

def _keyable(record: dict) -> bool:
    """Whether the record's column values can be stored at all. An upstream
    id carrying a NUL would otherwise fail the whole batch it arrived in."""
    columns = (record.get("advisory_id"), record.get("cve_id"), record.get("severity"))
    return bool(columns[0]) and all(db.storable(str(v)) for v in columns if v is not None)


def upsert_advisories(records: list[dict]) -> None:
    """Store each record, rewriting a row only when the record changed.

    Every search upserts every record it returns, and most come back
    unchanged; an unconditional update left a dead tuple per record per
    search for vacuum to clear. `fetched_at` therefore means "when this
    content was last written", not "when a search last saw it".
    """
    now = time.time()
    rows = [
        (r["advisory_id"], r.get("cve_id"), r.get("severity"), db.json_text(r), now)
        for r in records
        if _keyable(r)
    ]
    unkeyable = sum(1 for r in records if r.get("advisory_id")) - len(rows)
    if unkeyable:
        logger.warning("Not caching %d advisory record(s) whose id, CVE or severity "
                       "the database cannot store (a NUL or unpaired surrogate)",
                       unkeyable)
    if not rows:
        return
    with db.autocommit() as conn, conn.cursor() as cur:
        # executemany pipelines the statements: one network round trip for
        # the batch, not one per record.
        cur.executemany(
            """INSERT INTO advisories (advisory_id, cve_id, severity, data, fetched_at)
               VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (advisory_id) DO UPDATE SET
                 cve_id     = excluded.cve_id,
                 severity   = excluded.severity,
                 data       = excluded.data,
                 fetched_at = excluded.fetched_at
               WHERE (advisories.cve_id, advisories.severity, advisories.data::text)
                     IS DISTINCT FROM
                     (excluded.cve_id, excluded.severity, excluded.data::text)""",
            rows,
        )


def get_advisories(advisory_ids) -> dict[str, dict]:
    """Read many advisories in one round trip, keyed by advisory_id.

    The ids travel as one array parameter, so there is no IN-list to build
    and no bind-parameter ceiling to chunk around.
    """
    ids = list(dict.fromkeys(advisory_ids))
    if not ids:
        return {}
    with db.autocommit() as conn:
        rows = conn.execute(
            "SELECT advisory_id, data FROM advisories WHERE advisory_id = ANY(%s)",
            (ids,),
        ).fetchall()
    found: dict[str, dict] = {}
    for row in rows:
        data = row["data"]
        if isinstance(data, dict):        # one unreadable row must not sink the batch
            found[row["advisory_id"]] = data
    return found


def count_advisories() -> int:
    with db.autocommit() as conn:
        row = conn.execute("SELECT count(*) AS n FROM advisories").fetchone()
    return int(row["n"]) if row else 0


# ---------------------------------------------------------------------------
# AI classifications
# ---------------------------------------------------------------------------

def save_classification(
    advisory_id: str,
    category: str,
    verdict: dict,
    model: str,
    *,
    fingerprint: str | None = None,
) -> None:
    with db.autocommit() as conn:
        conn.execute(
            """INSERT INTO ai_classifications
               (advisory_id, category, is_match, confidence, vuln_type, reason,
                model, fingerprint, created_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (advisory_id, category) DO UPDATE SET
                 is_match    = excluded.is_match,
                 confidence  = excluded.confidence,
                 vuln_type   = excluded.vuln_type,
                 reason      = excluded.reason,
                 model       = excluded.model,
                 fingerprint = excluded.fingerprint,
                 created_at  = excluded.created_at""",
            (
                advisory_id,
                category,
                bool(verdict.get("is_match")),
                float(verdict.get("confidence", 0.0)),
                verdict.get("vuln_type"),
                verdict.get("reason"),
                model,
                fingerprint,
                time.time(),
            ),
        )


def get_cached_verdicts(
    advisory_ids: list[str],
    categories: list[str],
    *,
    expected_fingerprints: dict[str, dict[str, str]] | None = None,
) -> dict[str, dict[str, dict]]:
    """Cached verdicts for every (category, advisory) pair, in one round trip.

    Returns {category: {advisory_id: verdict}}, with an entry for every
    requested category. With *expected_fingerprints* -- {category:
    {advisory_id: fingerprint}} -- a row is returned only when its stored
    fingerprint matches: a verdict computed for a different prompt, model or
    record is not an answer to this question.

    One query for all categories, not one per category: a search over every
    bug class asks about 29 of them, and against a remote database each
    query is a round trip paid before the results render.
    """
    out: dict[str, dict[str, dict]] = {category: {} for category in categories}
    if not advisory_ids or not categories:
        return out
    with db.autocommit() as conn:
        rows = conn.execute(
            """SELECT advisory_id, category, is_match, confidence, vuln_type,
                      reason, model, fingerprint
                 FROM ai_classifications
                WHERE category = ANY(%s) AND advisory_id = ANY(%s)""",
            (list(categories), list(advisory_ids)),
        ).fetchall()
    for r in rows:
        if expected_fingerprints is not None:
            expected = (expected_fingerprints.get(r["category"]) or {}).get(r["advisory_id"])
            if not expected or r["fingerprint"] != expected:
                continue
        out[r["category"]][r["advisory_id"]] = {
            "is_match": bool(r["is_match"]),
            "confidence": r["confidence"],
            "vuln_type": r["vuln_type"],
            "reason": r["reason"],
            "model": r["model"],
            "cached": True,
        }
    return out


def get_classifications(
    advisory_ids: list[str],
    category: str,
    *,
    expected_fingerprints: dict[str, str] | None = None,
) -> dict[str, dict]:
    """Cached verdicts for one category, keyed by advisory_id."""
    expected = (None if expected_fingerprints is None
                else {category: expected_fingerprints})
    return get_cached_verdicts(advisory_ids, [category],
                               expected_fingerprints=expected)[category]


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------

# Identifies this process for its lifetime, across hosts: jobs execute in the
# process that accepted them, so a job is orphaned exactly when its owner
# stops heartbeating. The hostname is there for an operator reading the
# table; uniqueness comes from the uuid.
def _new_process_id() -> str:
    return f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:8]}"


PROCESS_ID = _new_process_id()


def _reset_process_id() -> None:
    """A forked child is a different process and must not share its parent's id.

    Imported before a fork (gunicorn --preload), every worker would otherwise
    carry one identity: a live sibling's heartbeat would keep a dead worker's
    jobs looking alive, and the own-process exemption would shield them.
    """
    global PROCESS_ID
    PROCESS_ID = _new_process_id()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_process_id)

#: How often a process refreshes heartbeat_at on the jobs it owns.
HEARTBEAT_SECONDS = 20.0
#: A heartbeat older than this means the owner is gone. Several missed beats,
#: so a briefly busy process is not declared dead.
ORPHAN_AFTER_SECONDS = 90.0
#: Backstop for a job still "alive" far longer than any search can take.
STALE_JOB_SECONDS = 3 * 3600

_JOB_COLUMNS = ("job_id, kind, status, result, error, error_status, owner, "
                "created_at, started_at, finished_at, heartbeat_at")


def _job_row_to_dict(row: dict) -> dict:
    return {
        "job_id": row["job_id"],
        "kind": row["kind"],
        "status": row["status"],
        # Not read back. public_view discards it and nothing else uses it,
        # so for a max_results=500 search it was a multi-megabyte parse on
        # every poll for a field no response has ever contained.
        "request": None,
        "result": row["result"],
        "error": row["error"],
        "error_status": row["error_status"],
        "owner": row["owner"],
        "created_at": row["created_at"],
        "started_at": row["started_at"],
        "finished_at": row["finished_at"],
        "heartbeat_at": row["heartbeat_at"],
    }


def job_is_orphaned(job: dict, now: float | None = None, *,
                    running: Collection[str] = ()) -> bool:
    """Is this unfinished job one that nothing is running any more?

    *running* names the jobs a thread of this process is executing (or has
    queued). Those are exempt from the heartbeat test -- this process is
    plainly alive, it is the one asking -- which is the same exemption
    fail_orphaned_jobs makes. Any other job, this process's own included, is
    judged by its heartbeat: an own job no thread is running is a job whose
    terminal state could not be recorded, and nothing will ever finish it.
    """
    if job["status"] not in ("queued", "running"):
        return False
    now = time.time() if now is None else now
    if now - (job.get("created_at") or 0) > STALE_JOB_SECONDS:
        return True
    if job.get("owner") == PROCESS_ID and job.get("job_id") in running:
        return False
    return now - (job.get("heartbeat_at") or 0) > ORPHAN_AFTER_SECONDS


_INSERT_JOB = """INSERT INTO jobs (job_id, kind, status, request, owner,
                                   created_at, heartbeat_at)"""


def create_job(job_id: str, kind: str, request: dict, *,
               max_unfinished: int | None = None) -> int | None:
    """Queue a job owned by this process.

    With *max_unfinished*, the job is refused when that many jobs are already
    queued or running: the return value is then how many are, and None means
    the row was written. The count and the insert share one transaction
    under an advisory lock. As two separate statements, twelve concurrent
    submissions against a limit of one all counted zero and all got in.
    """
    now = time.time()
    values = (job_id, kind, db.json_text(request), PROCESS_ID, now, now)
    if max_unfinished is None:
        with db.autocommit() as conn:
            conn.execute(f"{_INSERT_JOB} VALUES (%s, %s, 'queued', %s, %s, %s, %s)", values)
        return None
    with db.connection() as conn:
        # Pipelined: BEGIN, the lock and the conditional insert travel in one
        # round trip. The insert is a separate statement from the lock, so its
        # snapshot is taken after the lock is granted and sees every job a
        # previous holder committed.
        with conn.pipeline():
            conn.execute("SELECT pg_advisory_xact_lock(hashtextextended('jobs:queue', 0))")
            cur = conn.execute(
                f"""WITH depth AS (
                        SELECT count(*) AS n FROM jobs WHERE status IN ('queued', 'running')
                    ), created AS (
                        {_INSERT_JOB}
                        SELECT %s, %s, 'queued', %s, %s, %s, %s FROM depth WHERE n < %s
                        RETURNING 1
                    )
                    SELECT n, EXISTS (SELECT FROM created) AS created FROM depth""",
                (*values, max_unfinished),
            )
        row = cur.fetchone()
    assert row is not None
    return None if row["created"] else int(row["n"])


def mark_job_running(job_id: str) -> bool:
    """Move a queued job to running. False when it was no longer queued --
    already failed by the reconciler -- in which case it must not run."""
    now = time.time()
    with db.autocommit() as conn:
        cur = conn.execute(
            """UPDATE jobs SET status = 'running', started_at = %s, heartbeat_at = %s
                WHERE job_id = %s AND status = 'queued'""",
            (now, now, job_id),
        )
        return cur.rowcount == 1


def finish_job(
    job_id: str,
    *,
    result: dict | None = None,
    error: str | None = None,
    error_status: int | None = None,
) -> None:
    status = "failed" if error is not None else "done"
    with db.autocommit() as conn:
        # The status guard keeps one job to one terminal state: a job the
        # reconciler already failed (its owner looked dead) is not flipped
        # to "done" by a late finish from a process that came back.
        conn.execute(
            """UPDATE jobs
                  SET status = %s, result = %s, error = %s, error_status = %s,
                      finished_at = %s
                WHERE job_id = %s AND status IN ('queued', 'running')""",
            (
                status,
                db.json_text(result) if result is not None else None,
                error,
                error_status,
                time.time(),
                job_id,
            ),
        )


def get_job(job_id: str) -> dict | None:
    with db.autocommit() as conn:
        row = conn.execute(
            f"SELECT {_JOB_COLUMNS} FROM jobs WHERE job_id = %s", (job_id,)
        ).fetchone()
    return _job_row_to_dict(row) if row else None


def heartbeat(job_ids: Collection[str], owner: str | None = None) -> int:
    """Refresh heartbeat_at on the given unfinished jobs of *owner* (default:
    this process, resolved at call time so it follows a fork).

    The caller names the jobs it is actually running. Beating every
    unfinished job the process owned kept a job alive after its thread had
    gone -- one whose terminal state a database blip kept from being
    recorded -- so it sat in `running` until the three-hour backstop.
    """
    with db.autocommit() as conn:
        cur = conn.execute(
            """UPDATE jobs SET heartbeat_at = %s
                WHERE owner = %s AND job_id = ANY(%s)
                  AND status IN ('queued', 'running')""",
            (time.time(), owner or PROCESS_ID, list(job_ids)),
        )
        return cur.rowcount or 0


def fail_orphaned_jobs(message: str, *, running: Collection[str] = ()) -> int:
    """Fail unfinished jobs that nothing is running any more.

    One statement, so there is no read-then-write window in which a live
    owner finishes the job and this flips it back to failed. The jobs this
    process is *running* are exempt from the heartbeat test -- it is plainly
    alive, it is running this -- but not from the staleness backstop. Every
    other job is judged by its heartbeat, whoever owns it.
    """
    now = time.time()
    with db.autocommit() as conn:
        cur = conn.execute(
            """UPDATE jobs
                  SET status = 'failed', error = %s, error_status = 503,
                      finished_at = %s
                WHERE status IN ('queued', 'running')
                  AND (((owner <> %s OR job_id <> ALL(%s)) AND heartbeat_at < %s)
                       OR created_at < %s)""",
            (message, now, PROCESS_ID, list(running), now - ORPHAN_AFTER_SECONDS,
             now - STALE_JOB_SECONDS),
        )
        return cur.rowcount or 0


def prune_jobs(max_age_seconds: float) -> int:
    """Drop finished jobs older than *max_age_seconds*; unfinished ones stay."""
    with db.autocommit() as conn:
        cur = conn.execute(
            "DELETE FROM jobs WHERE finished_at IS NOT NULL AND finished_at < %s",
            (time.time() - max_age_seconds,),
        )
        return cur.rowcount or 0
