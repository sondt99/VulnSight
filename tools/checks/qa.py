"""Checks for what QA found in the PostgreSQL build: outages, races, refused input.

QA drove the new build through database outages, pauses and restarts, bursts
of concurrent requests, hostile values and a second account on one browser.
Each entry is one of the bugs that turned up, with the edit that puts it
back. See tools/revert_checks.py for how they run and tools/checks/__init__.py
for the shape of an entry.

Not here, because no test can reliably fail without it: the advisory lock
that makes cache.create_job's depth check and insert one decision. Removing
it went red in 7 of 10 runs of the twelve-thread test -- whether the
submissions overlap depends on scheduling, and a check that passes on a
coin toss scores the battery, not the guard.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    # --- jobs through an outage --------------------------------------------
    (
        # Beating every unfinished job the process owned kept one alive after
        # its thread had gone -- a job whose terminal state a blip kept from
        # being recorded -- so it sat in `running` for three hours.
        "a job whose worker is gone keeps beating because its process does",
        [("modules/cache.py",
          "WHERE owner = %s AND job_id = ANY(%s)",
          "WHERE owner = %s AND (job_id = ANY(%s) OR true)")],
        "test_jobs",
    ),
    (
        "a job whose terminal state was lost is exempt from its own process's reconcile",
        [("modules/cache.py",
          "AND (((owner <> %s OR job_id <> ALL(%s)) AND heartbeat_at < %s)",
          "AND (((owner <> %s AND job_id <> ALL(%s)) AND heartbeat_at < %s)")],
        "test_jobs",
    ),
    (
        "a terminal state lost to a database blip is never retried",
        [("modules/jobs.py",
          "    for delay in FINISH_RETRY_DELAYS:\n",
          "    for delay in ():\n")],
        "test_jobs",
    ),

    # --- the database layer ------------------------------------------------
    (
        # Without the breaker every request during an outage waited out the
        # pool timeout, the server's threads filled, and routes that never
        # touch the database stalled too.
        "every request during an outage waits out the full pool timeout",
        [("modules/db.py",
          "        if not self._open_until:\n"
          "            return False\n"
          "        with self._lock:",
          "        if True:\n"
          "            return False\n"
          "        with self._lock:")],
        "test_db",
    ),
    (
        "every search rewrites every advisory row it returns, changed or not",
        [("modules/cache.py",
          "\n               WHERE (advisories.cve_id, advisories.severity, advisories.data::text)\n"
          "                     IS DISTINCT FROM\n"
          "                     (excluded.cve_id, excluded.severity, excluded.data::text)\"\"\",",
          "\"\"\",")],
        "test_cache",
    ),

    # --- the request layer -------------------------------------------------
    (
        # Every psycopg error was "outage", so a NUL byte from an anonymous
        # client faked one -- with an ERROR line to page someone.
        "a value the database refuses is a server error instead of a 400",
        [("app.py",
          "    @app.errorhandler(db.BadInput)\n",
          "")],
        "test_app",
    ),
    (
        # Every attempt was counted, so a team behind one proxy address was
        # locked out after ten successful sign-ins in five minutes.
        "successful sign-ins spend the failed-attempt budget",
        [("app.py",
          "        if limiter is not None and limiter.exhausted(key):",
          "        if limiter is not None and not limiter.allow(key):")],
        "test_app",
    ),
    (
        "signed-in pages are cacheable and replay after sign-out",
        [("app.py",
          '        response.headers.setdefault("Cache-Control", "no-store")\n',
          "")],
        "test_app",
    ),
    (
        # Each evaluation holds 128 MiB, and the sign-in form is the one route
        # anyone can reach: eight concurrent attempts took a worker to 1.1 GB.
        "every concurrent sign-in allocates its own 128 MiB of scrypt",
        [("modules/crypto.py",
          "    with _gate():\n        return hashlib.scrypt(normalized,",
          "    if True:\n        return hashlib.scrypt(normalized,")],
        "test_crypto",
    ),
    (
        # The whole fix: the per-account key, and dropping the old shared
        # list (with only the key reverted the drop deletes the shared list
        # on every load, so a second account still sees nothing -- a false
        # pass). historyKey leaves the import with it, or ESLint refuses
        # the revert for an unused name.
        "a second account on the same browser sees the first one's recent searches",
        [("frontend/src/main.ts",
          "  LEGACY_HISTORY_KEY, categoryName, historyDetail, historyKey, historyLabel, loadHistory,",
          "  LEGACY_HISTORY_KEY, categoryName, historyDetail, historyLabel, loadHistory,"),
         ("frontend/src/main.ts",
          "const HISTORY_KEY = historyKey(BOOT.HISTORY_SCOPE);",
          "const HISTORY_KEY = LEGACY_HISTORY_KEY;"),
         ("frontend/src/main.ts",
          "try {\n"
          "  storage()?.removeItem(LEGACY_HISTORY_KEY);\n"
          "} catch {\n"
          "  // Storage disabled: nothing to drop.\n"
          "}\n\n",
          "")],
        "test_ui_e2e",
    ),

    # --- AI keys and providers ---------------------------------------------
    (
        # Z.ai answers an empty balance with a 429 that names no quota, so it
        # was read as an unknown 429: retried, never parked, every attempt a
        # paid request on a key with no money behind it.
        "an empty-balance error is retried as if it were a throttle",
        [("modules/ai_classifier.py",
          "        if _out_of_balance(text):\n"
          "            # Spent, like a quota, but with no reset to wait for:\n"
          "            # _quota_skip_seconds applies the shorter balance ceiling.\n"
          "            return False, True, _quota_skip_seconds(text)\n",
          "")],
        "test_ai_classifier",
    ),
    (
        "a model that always thinks fails every verdict",
        [("modules/ai_classifier.py",
          "    except _ThinkingCannotBeDisabled:\n",
          "    except _ThinkingCannotBeDisabled:\n        raise\n")],
        "test_ai_classifier",
    ),
    (
        "one key that does not decrypt takes every key of its provider down",
        [("modules/ai_store.py",
          "            unreadable.append(fingerprint)\n"
          "            last_error = exc\n",
          "            raise exc\n")],
        "test_ai_store",
    ),

    # --- sources -------------------------------------------------------------
    (
        "a withdrawn GHSA advisory is shown as live",
        [("modules/ghsa_client.py",
          '        "withdrawn_at": adv.get("withdrawn_at"),\n',
          "")],
        "test_ghsa_client",
    ),
    (
        "one OSV record with a NUL in a column fails the whole ingest",
        [("modules/osv_client.py",
          "        if not all(db.storable(str(value)) for value in columns):",
          "        if not columns:")],
        "test_osv_client",
    ),
    (
        # Pages are separate snapshots, so a refresh between two of them can
        # move a record's `published` older and hand it back a second time.
        "a record a refresh moved between pages is returned twice",
        [("modules/osv_client.py",
          '                if row["osv_id"] in seen:\n'
          "                    continue\n",
          "")],
        "test_osv_client",
    ),
]
