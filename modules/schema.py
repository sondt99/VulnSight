"""The database schema, as an append-only list of migrations.

Rules, enforced by db.migrate():

* A migration that has shipped is never edited. Its checksum is recorded when
  it is applied, and a database that ran a different body refuses to start.
  Change the schema by appending a migration.
* One table per kind of record. Nothing is folded into a generic key/value
  table: each table carries its own constraints, and a reader can see from
  the schema alone what the application stores.
* Columns whose values flow into API responses or into the application's own
  timing logic as epoch seconds (`fetched_at`, job timestamps, cooldowns,
  rate-limit hits) are `double precision`. Bookkeeping columns nothing
  computes with (`created_at` on accounts and keys) are `timestamptz`.
* Blobs are `json`, not `jsonb`. `jsonb` reorders object keys, and the AI
  verdict fingerprint and several exports are built from records read back
  out of these columns; `json` returns exactly the text that was stored.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    sql: str


_V1_INITIAL = """
-- Advisories ---------------------------------------------------------------

-- Every normalized advisory a search has returned. /api/ai/classify reads
-- records back from here by id, so this is the input to the AI pass, not a
-- convenience copy.
CREATE TABLE advisories (
    advisory_id text PRIMARY KEY,
    cve_id      text,
    severity    text,
    data        json NOT NULL,
    fetched_at  double precision NOT NULL
);

-- One AI verdict per (advisory, bug class). `fingerprint` hashes every input
-- that can change the verdict, so a cached row is reused only when the
-- prompt, model and record are the ones it answered.
CREATE TABLE ai_classifications (
    advisory_id text NOT NULL,
    category    text NOT NULL,
    is_match    boolean NOT NULL,
    confidence  double precision NOT NULL,
    vuln_type   text,
    reason      text,
    model       text,
    fingerprint text,
    created_at  double precision NOT NULL,
    PRIMARY KEY (advisory_id, category)
);

-- Jobs ---------------------------------------------------------------------

-- Searches too slow to hold an HTTP request open. The owning process
-- refreshes `heartbeat_at` while a job is unfinished; a job whose heartbeat
-- has gone stale belongs to a process that is gone, whatever host it ran on.
CREATE TABLE jobs (
    job_id       text PRIMARY KEY,
    kind         text NOT NULL,
    status       text NOT NULL
                 CHECK (status IN ('queued', 'running', 'done', 'failed')),
    request      json NOT NULL,
    result       json,
    error        text,
    error_status integer,
    owner        text NOT NULL,
    created_at   double precision NOT NULL,
    started_at   double precision,
    finished_at  double precision,
    heartbeat_at double precision NOT NULL
);
CREATE INDEX jobs_unfinished ON jobs (owner, heartbeat_at)
    WHERE status IN ('queued', 'running');
CREATE INDEX jobs_finished_at ON jobs (finished_at)
    WHERE finished_at IS NOT NULL;

-- OSV ----------------------------------------------------------------------

-- One row per ecosystem that has been ingested from OSV's bulk export.
-- `compression_dict` is the zlib preset dictionary every payload of this
-- ecosystem was compressed with; `keyword_fingerprint` identifies the
-- keyword list `osv_records.keywords` was computed from, so a code change to
-- the keyword list marks the ingest stale instead of silently answering with
-- tags from the old list.
CREATE TABLE osv_ingests (
    ecosystem           text PRIMARY KEY,
    ingested_at         double precision NOT NULL,
    record_count        integer NOT NULL,
    skipped_count       integer NOT NULL,
    source_bytes        bigint NOT NULL,
    keyword_fingerprint text NOT NULL,
    compression_dict    bytea NOT NULL
);

-- One normalized OSV record. `payload` is the record's JSON, raw-deflate
-- compressed against the ecosystem's preset dictionary: npm's export is
-- ~310 MB of JSON and ~42 MB this way. `published` sorts with COLLATE "C"
-- so the order is code-point order, as Python sorted it.
CREATE TABLE osv_records (
    ecosystem text NOT NULL REFERENCES osv_ingests (ecosystem) ON DELETE CASCADE,
    osv_id    text NOT NULL,
    published text COLLATE "C" NOT NULL,
    cwes      text[] NOT NULL,
    native    boolean NOT NULL,
    keywords  text[] NOT NULL,
    -- SHA-256 prefix of the record JSON + keyword_fingerprint: a refresh
    -- rewrites only the rows whose hash changed.
    content_hash bytea NOT NULL,
    payload   bytea NOT NULL,
    PRIMARY KEY (ecosystem, osv_id)
);
-- Already compressed: storing it EXTERNAL stops Postgres spending CPU on a
-- second, useless compression pass.
ALTER TABLE osv_records ALTER COLUMN payload SET STORAGE EXTERNAL;
CREATE INDEX osv_records_cwe_tagged ON osv_records (ecosystem, published DESC, osv_id)
    WHERE cardinality(cwes) > 0;
CREATE INDEX osv_records_native ON osv_records (ecosystem, published DESC, osv_id)
    WHERE native;
CREATE INDEX osv_records_cwes ON osv_records USING gin (cwes);
CREATE INDEX osv_records_keywords ON osv_records USING gin (keywords)
    WHERE native;

-- AI providers and keys ----------------------------------------------------

CREATE TABLE ai_providers (
    name       text PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]*$'),
    base_url   text NOT NULL,
    model      text NOT NULL,
    is_active  boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now()
);
-- At most one provider is active.
CREATE UNIQUE INDEX ai_providers_one_active ON ai_providers (is_active)
    WHERE is_active;

-- Keys are AES-256-GCM encrypted under VULNSIGHT_SECRET_KEY, which is never
-- stored here: a database dump alone does not yield a usable key.
-- `fingerprint` is a SHA-256 prefix of the plaintext, for de-duplication,
-- display and cooldown bookkeeping.
CREATE TABLE ai_api_keys (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    provider    text NOT NULL REFERENCES ai_providers (name) ON DELETE CASCADE,
    fingerprint text NOT NULL,
    ciphertext  bytea NOT NULL,
    position    integer NOT NULL,
    label       text,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (provider, fingerprint)
);

-- Keys known to be spent (quota exhausted, revoked), so a new process does
-- not re-learn that by paying for a request on each one.
CREATE TABLE ai_key_cooldowns (
    fingerprint    text PRIMARY KEY,
    cooldown_until double precision NOT NULL,
    updated_at     timestamptz NOT NULL DEFAULT now()
);

-- Accounts -----------------------------------------------------------------

-- Passwords are scrypt hashes (see modules/crypto.py), never reversible.
CREATE TABLE users (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email         text NOT NULL UNIQUE
                  CHECK (email = lower(email) AND email LIKE '%_@_%'),
    password_hash text NOT NULL,
    is_active     boolean NOT NULL DEFAULT true,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now(),
    last_login_at timestamptz
);

-- A signed-in browser. Only the SHA-256 of the cookie value is stored, so
-- reading this table does not let anyone impersonate a session.
CREATE TABLE user_sessions (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash   bytea NOT NULL UNIQUE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    ip           text,
    user_agent   text
);
CREATE INDEX user_sessions_user_id ON user_sessions (user_id);
CREATE INDEX user_sessions_expires_at ON user_sessions (expires_at);

-- Bearer tokens for scripts and cron. Stored as SHA-256; the plaintext is
-- shown once, when the token is created.
CREATE TABLE api_tokens (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    label        text NOT NULL,
    token_hash   bytea NOT NULL UNIQUE,
    created_by   bigint REFERENCES users (id) ON DELETE SET NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_used_at timestamptz,
    revoked_at   timestamptz
);

-- Rate limiting ------------------------------------------------------------

-- Sliding-window hit log shared by every process. UNLOGGED: losing it in a
-- crash forgives at most one window of requests, and it is written on every
-- rate-limited request.
CREATE UNLOGGED TABLE rate_limit_hits (
    scope      text NOT NULL,
    client_key text NOT NULL,
    hit_at     double precision NOT NULL
);
CREATE INDEX rate_limit_hits_lookup ON rate_limit_hits (scope, client_key, hit_at);
"""


_V2_RATE_LIMIT_FUNCTION = """
-- One rate-limit decision in one statement, so it costs one round trip.
--
-- Done client-side it took a transaction: lock, prune, count, insert,
-- commit -- five round trips, ~190 ms against a hosted database from a
-- laptop, paid on every search and classify request. Inside a function the
-- advisory lock is held for the statement, and each statement in the body
-- takes a fresh READ COMMITTED snapshot, so the count after the lock sees
-- every hit committed before it: two concurrent requests cannot both count
-- max-1 and both get in.
CREATE FUNCTION rate_limit_hit(p_scope text, p_key text, p_now double precision,
                               p_window double precision, p_max integer)
RETURNS boolean
LANGUAGE plpgsql
AS $$
DECLARE
    hits integer;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('rate:' || p_scope || ':' || p_key, 0));
    DELETE FROM rate_limit_hits WHERE scope = p_scope AND hit_at <= p_now - p_window;
    SELECT count(*) INTO hits FROM rate_limit_hits
     WHERE scope = p_scope AND client_key = p_key;
    IF hits >= p_max THEN
        RETURN false;
    END IF;
    INSERT INTO rate_limit_hits (scope, client_key, hit_at) VALUES (p_scope, p_key, p_now);
    RETURN true;
END
$$;
"""


_V3_TIMEOUTS_AND_RATE_LIMIT_PRUNE = """
-- Timeouts -----------------------------------------------------------------

-- Without them a database that stops making progress -- a lock nobody
-- releases, a query that cannot finish -- holds every request that reaches
-- it, and through those requests every server thread. Set as defaults on the
-- server rather than with SET per session: through PgBouncer's transaction
-- pooling a session-level SET lands on whichever backend ran it, while these
-- apply to every backend from the moment it starts. Work that legitimately
-- runs longer (an OSV ingest, a migration) lifts them for its own
-- transaction with SET LOCAL; see db.long_transaction().
--
-- Only the database's owner may change its defaults. A role that does not
-- own the database may still change its own defaults there, which covers
-- every connection VulnSight makes.
DO $$
BEGIN
    BEGIN
        EXECUTE format('ALTER DATABASE %I SET statement_timeout = %L',
                       current_database(), '30s');
        EXECUTE format('ALTER DATABASE %I SET lock_timeout = %L',
                       current_database(), '10s');
    EXCEPTION WHEN insufficient_privilege THEN
        EXECUTE format('ALTER ROLE %I IN DATABASE %I SET statement_timeout = %L',
                       current_user, current_database(), '30s');
        EXECUTE format('ALTER ROLE %I IN DATABASE %I SET lock_timeout = %L',
                       current_user, current_database(), '10s');
    END;
END
$$;

-- Rate limiting, without deadlocks -------------------------------------------

-- Version 2 pruned every expired row of the scope while holding its own
-- key's lock. Two calls for different keys then locked overlapping sets of
-- other keys' rows in different orders, and under load Postgres aborted one
-- of them with a deadlock. Now a call deletes only its own key's expired
-- rows -- the ones its advisory lock protects -- and prunes a bounded batch
-- of everyone else's with SKIP LOCKED, so it never waits on a row another
-- call holds. Rows a call skips are pruned by a later one.
CREATE OR REPLACE FUNCTION rate_limit_hit(p_scope text, p_key text, p_now double precision,
                                          p_window double precision, p_max integer)
RETURNS boolean
LANGUAGE plpgsql
AS $$
DECLARE
    hits integer;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended('rate:' || p_scope || ':' || p_key, 0));
    DELETE FROM rate_limit_hits
     WHERE scope = p_scope AND client_key = p_key AND hit_at <= p_now - p_window;
    DELETE FROM rate_limit_hits
     WHERE ctid IN (SELECT ctid FROM rate_limit_hits
                     WHERE scope = p_scope AND hit_at <= p_now - p_window
                     LIMIT 500
                     FOR UPDATE SKIP LOCKED);
    SELECT count(*) INTO hits FROM rate_limit_hits
     WHERE scope = p_scope AND client_key = p_key;
    IF hits >= p_max THEN
        RETURN false;
    END IF;
    INSERT INTO rate_limit_hits (scope, client_key, hit_at) VALUES (p_scope, p_key, p_now);
    RETURN true;
END
$$;
"""


# A token minted from the browser is handed to a script, pasted into a shell
# and forgotten, so it outlives the reason it was made. An expiry gives every
# one of them an end even when nobody comes back to revoke it. NULL keeps the
# old meaning, "until revoked", which the operator can still choose, and which
# every token minted before this migration already has.
_V4_API_TOKEN_EXPIRY = """
ALTER TABLE api_tokens ADD COLUMN expires_at timestamptz;

-- Validation reads one row by hash and now also compares the expiry, so the
-- index that serves it covers both. Partial: a revoked token is never looked
-- up by hash again.
CREATE INDEX api_tokens_live_idx ON api_tokens (token_hash, expires_at)
    WHERE revoked_at IS NULL;
"""


# A ranking is built from every advisory of a bug class, not the page a
# search returns, so building one walks GHSA for as long as it takes. That
# is not a thing to do inside a page load, and the answer barely moves from
# day to day: advisories are published, not retracted. So a built board is
# kept and re-served until an operator asks for a fresh one, or it ages out.
#
# The row is the whole board, as JSON. It is read and written whole, never
# queried into, and it is derived data: nothing else references it, and
# losing the table costs one rebuild.
_V5_REPO_RANKINGS = """
CREATE TABLE repo_rankings (
    query_key  text PRIMARY KEY,
    query      json NOT NULL,
    board      json NOT NULL,
    advisories integer NOT NULL,
    built_at   double precision NOT NULL
);
"""


MIGRATIONS: tuple[Migration, ...] = (
    Migration(1, "initial schema", _V1_INITIAL),
    Migration(2, "rate limit function", _V2_RATE_LIMIT_FUNCTION),
    Migration(3, "timeouts; rate limit prune without deadlocks",
              _V3_TIMEOUTS_AND_RATE_LIMIT_PRUNE),
    Migration(4, "api tokens expire", _V4_API_TOKEN_EXPIRY),
    Migration(5, "cached repository rankings", _V5_REPO_RANKINGS),
)

#: Every application table, for maintenance and the test harness. Order is
#: irrelevant to TRUNCATE ... CASCADE but kept dependency-first for readers.
TABLES: tuple[str, ...] = (
    "advisories",
    "ai_classifications",
    "jobs",
    "osv_ingests",
    "osv_records",
    "ai_providers",
    "ai_api_keys",
    "ai_key_cooldowns",
    "users",
    "user_sessions",
    "api_tokens",
    "rate_limit_hits",
    "repo_rankings",
)
