"""Checks for the move to PostgreSQL, mandatory sign-in and stored AI keys.

All state left local files for one database that every process on every host
shares, signing in became mandatory, and AI keys moved into that database,
encrypted. Each entry is a bug that change fixed -- several of them in its
own first draft -- with the edit that puts it back. See tools/revert_checks.py
for how they run and tools/checks/__init__.py for the shape of an entry.

Not here, because no test can reliably fail without it: the advisory lock
inside rate_limit_hit(). Removing it went red in 1 of 8 runs of
test_security and 0 of 8 runs of the concurrency test alone -- the twelve
"concurrent" callers queue for connections from a pool that starts with
one, so they rarely overlap. A check that passes on a coin toss scores the
battery, not the guard.
"""

from __future__ import annotations

Edit = tuple[str, str, str]

CHECKS: list[tuple[str, list[Edit], str]] = [
    # --- the connection layer --------------------------------------------
    (
        # config.load_dotenv() puts the developer's production DATABASE_URL
        # into os.environ at import, before any test can intervene.
        "the test suite reads DATABASE_URL and can truncate production",
        [("modules/db.py",
          "    if _under_test_runner():\n        return \"\"\n",
          "")],
        "test_db",
    ),
    (
        "a connection handed back in autocommit mode splits the next transaction",
        [("modules/db.py",
          "        conn.autocommit = False\n        yield conn\n",
          "        yield conn\n")],
        "test_db",
    ),
    (
        "an edited migration is skipped as if it had already run",
        [("modules/db.py",
          '                if row["checksum"] != checksum:',
          "                if False:")],
        "test_db",
    ),
    (
        # Both copies of the lock: one guards creating schema_migrations, the
        # other each migration. Either alone still lets two booting
        # instances race on the other.
        "two instances booting together run the same migration twice",
        [("modules/db.py",
          'conn.execute("SELECT pg_advisory_xact_lock(%s)", (_MIGRATION_LOCK,))',
          'conn.execute("SELECT 1")')],
        "test_db",
    ),

    # --- signing in -------------------------------------------------------
    (
        "sign-in sends the user wherever the next parameter says",
        [("app.py",
          '    if (not value.startswith("/") or value.startswith("//")\n'
          '            or "\\\\" in value or any(ord(ch) < 32 for ch in value)):\n'
          '        return "/"',
          "    if not value:\n"
          '        return "/"')],
        "test_app",
    ),
    (
        # Under no-referrer a browser sends `Origin: null` on a form POST,
        # and the CSRF gate refuses the sign-in and sign-out forms.
        "Referrer-Policy goes back to no-referrer and the CSRF gate refuses sign-in",
        [("app.py",
          'response.headers.setdefault("Referrer-Policy", "same-origin")',
          'response.headers.setdefault("Referrer-Policy", "no-referrer")')],
        "test_app",
    ),
    (
        "reference data is public again without a session",
        [("app.py",
          '_PUBLIC_ENDPOINTS = frozenset({"static", "login", "logout", "api_meta"})',
          '_PUBLIC_ENDPOINTS = frozenset({"static", "login", "logout", "api_meta", "api_cwes"})')],
        "test_app",
    ),
    (
        "sign-in attempts are not rate limited",
        [("app.py",
          "        if limiter is not None and limiter.exhausted(key):",
          "        if False:")],
        "test_app",
    ),
    (
        # Every psycopg error used to be "outage"; now only db.Unavailable
        # is, and the handler for it is what makes an outage a 503 rather
        # than the 500 a bug gets -- in a view, in the auth hook, and in
        # sign-in and sign-out, which the hook's old try/except never covered.
        "a database outage renders a 500 page instead of a 503",
        [("app.py",
          "        app.register_error_handler(unavailable, database_unavailable)\n",
          "        pass\n")],
        "test_app",
    ),
    (
        # All three places, so sessions still work end to end and the only
        # thing that changed is what a dump of user_sessions hands over.
        "the session cookie value is stored as-is",
        [("modules/accounts.py",
          "            (user.id, crypto.token_hash(token), ttl_seconds, ip,",
          "            (user.id, token.encode(), ttl_seconds, ip,"),
         ("modules/accounts.py",
          "    digest = crypto.token_hash(token)\n"
          "    now = time.monotonic()\n"
          "    with _lookup_lock:\n"
          "        hit = _sessions.get(digest)",
          "    digest = token.encode()\n"
          "    now = time.monotonic()\n"
          "    with _lookup_lock:\n"
          "        hit = _sessions.get(digest)"),
         ("modules/accounts.py",
          "    digest = crypto.token_hash(token)\n"
          "    with db.autocommit() as conn:\n"
          '        conn.execute("DELETE FROM user_sessions WHERE token_hash = %s", (digest,))',
          "    digest = token.encode()\n"
          "    with db.autocommit() as conn:\n"
          '        conn.execute("DELETE FROM user_sessions WHERE token_hash = %s", (digest,))')],
        "test_accounts",
    ),
    (
        "an API token is stored as-is",
        [("modules/accounts.py",
          "            (label, crypto.token_hash(token), created_by.id if created_by else None),",
          "            (label, token.encode(), created_by.id if created_by else None),"),
         ("modules/accounts.py",
          "    digest = crypto.token_hash(token)\n"
          "    now = time.monotonic()\n"
          "    with _lookup_lock:\n"
          "        hit = _tokens.get(digest)",
          "    digest = token.encode()\n"
          "    now = time.monotonic()\n"
          "    with _lookup_lock:\n"
          "        hit = _tokens.get(digest)")],
        "test_accounts",
    ),
    (
        # Both early exits: a malformed email and an unknown one each
        # answered in microseconds, against a third of a second for a wrong
        # password, and the gap lists the accounts.
        "an unknown account is refused before a password check is paid",
        [("modules/accounts.py",
          "    except AccountError:\n"
          '        crypto.burn_password_check(password or "")\n'
          "        return None",
          "    except AccountError:\n"
          "        return None"),
         ("modules/accounts.py",
          '    if row is None or not row["is_active"]:\n'
          '        crypto.burn_password_check(password or "")\n'
          "        return None",
          '    if row is None or not row["is_active"]:\n'
          "        return None")],
        "test_accounts",
    ),
    (
        "changing a password leaves the old sessions signed in",
        [("modules/accounts.py",
          '        conn.execute("DELETE FROM user_sessions WHERE user_id = %s", (row["id"],))\n'
          "    _forget_all()\n\n\ndef set_active",
          "    _forget_all()\n\n\ndef set_active")],
        "test_accounts",
    ),

    # --- AI providers and keys ------------------------------------------
    (
        # `_` and `%` are LIKE wildcards: `______` passed a length check and
        # deleted every key the provider had.
        "a LIKE wildcard in a fingerprint prefix deletes every key",
        [("modules/ai_store.py",
          '    if not re.fullmatch(r"[0-9a-f]{6,32}", prefix):',
          "    if len(prefix) < 6:")],
        "test_ai_store",
    ),
    (
        "a provider name typed in another case is a different provider",
        [("modules/ai_store.py",
          "    return provider.strip().lower()",
          "    return provider.strip()")],
        "test_ai_store",
    ),
    (
        # Whoever can write the table could re-point a key at an endpoint
        # they control by copying its ciphertext into their provider's row.
        "an AI key's ciphertext opens under any provider's row",
        [("modules/ai_store.py",
          '    return f"ai_api_key:{provider}"',
          '    return "ai_api_key"')],
        "test_ai_store",
    ),
    (
        # The cross-process half on its own: another worker has no memory of
        # a long cooldown to max against, so only the upsert stands between
        # its 30 seconds and the recorded 12 hours.
        "the cooldown store keeps the last write, not the longest",
        [("modules/ai_store.py",
          "                 cooldown_until = GREATEST(ai_key_cooldowns.cooldown_until,\n"
          "                                           excluded.cooldown_until),",
          "                 cooldown_until = excluded.cooldown_until,")],
        "test_ai_store",
    ),

    # --- jobs across processes -------------------------------------------
    (
        "a job reconciled while queued still runs when its worker reaches it",
        [("modules/jobs.py",
          "        if not cache.mark_job_running(job_id):",
          "        if cache.mark_job_running(job_id) is None:")],
        "test_jobs",
    ),
    (
        "a reconciled job is moved back to running by its worker",
        [("modules/cache.py",
          "                WHERE job_id = %s AND status = 'queued'\"\"\",",
          "                WHERE job_id = %s\"\"\",")],
        "test_jobs",
    ),
    (
        "a late finish overturns a reconciled failure",
        [("modules/cache.py",
          "                WHERE job_id = %s AND status IN ('queued', 'running')\"\"\",",
          "                WHERE job_id = %s\"\"\",")],
        "test_jobs",
    ),
    (
        # The heartbeat thread shared one stop signal with every pool: a
        # submit right after shutdown() found the old thread still alive,
        # started none, and watched it exit.
        "a shutdown then submit leaves the new pool's jobs without a heartbeat",
        [("modules/jobs.py",
          "    if (_HEARTBEAT is not None and _HEARTBEAT.is_alive()\n"
          "            and not _HEARTBEAT_STOP.is_set()):",
          "    if _HEARTBEAT is not None and _HEARTBEAT.is_alive():")],
        "test_jobs",
    ),

    # --- the OSV index -----------------------------------------------------
    (
        "an ingest that waited on another one rewrites the index from its own download",
        [("modules/osv_client.py",
          "        if not force and current is not None and current.fresh(max_age):\n"
          "            return current",
          "        if False:\n"
          "            return current")],
        "test_osv_client",
    ),
    (
        "GHSA-sourced OSV records are sent to the AI as source-native",
        [("modules/osv_client.py",
          '    if str(record.get("ghsa_id", "")).upper().startswith("GHSA"):',
          "    if False:")],
        "test_osv_client",
    ),
    (
        "a lowercase GHSA id is counted as source-native again",
        [("modules/osv_client.py",
          '    if str(record.get("ghsa_id", "")).upper().startswith("GHSA"):',
          '    if str(record.get("ghsa_id", "")).startswith("GHSA"):')],
        "test_osv_client",
    ),
    (
        # Tags are computed once, at ingest, so a keyword the tagger misses
        # is a record silently missing from the AI pool until the next
        # re-ingest. The trie returns only the longest match at a position;
        # the shorter keywords starting there are recovered as its prefixes.
        "the keyword tagger drops every keyword that prefixes a longer match",
        [("modules/osv_client.py",
          "                found.update(self._prefixes[longest])",
          "                found.add(longest)")],
        "test_osv_client",
    ),
    (
        "a page is decoded with a dictionary rebuilt after it was read",
        [("modules/osv_client.py",
          "    if hashlib.md5(zdict, usedforsecurity=False).hexdigest() != digest:\n"
          "        return None         # rebuilt between the page and this read\n",
          "")],
        "test_osv_client",
    ),

    # --- the image ---------------------------------------------------------
    (
        # Every `docker run` then creates an anonymous volume, and anything
        # written there diverges per container -- the split PostgreSQL
        # replaced.
        "the image declares a local data volume again",
        [("Dockerfile",
          "USER vulnsight\n",
          "VOLUME /data\nUSER vulnsight\n")],
        "test_deployment",
    ),
]
