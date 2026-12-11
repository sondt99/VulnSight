"""Operator commands: schema, accounts, AI keys, API tokens, OSV, legacy import.

    python -m modules.admin migrate
    python -m modules.admin secret-key
    python -m modules.admin user add alice@example.com        # prompts for the password
    python -m modules.admin user passwd alice@example.com
    python -m modules.admin user list | disable EMAIL | enable EMAIL
    python -m modules.admin ai provider set glm --base-url URL --model MODEL --activate
    python -m modules.admin ai provider list | activate NAME
    python -m modules.admin ai key add glm                    # prompts; comma-separate several
    python -m modules.admin ai key list glm | remove glm FINGERPRINT
    python -m modules.admin ai import-env                     # .env provider + keys -> database
    python -m modules.admin token create "nightly cron" | list | revoke ID
    python -m modules.admin osv refresh npm go [--rebuild] | status
    python -m modules.admin import-legacy --sqlite advisories.db --cooldown .ai_key_cooldown.json

Secrets are never taken as command-line arguments, where they would land in
shell history and in every process listing. They are prompted for on a
terminal, or read from standard input (one per line) when piped.
"""

from __future__ import annotations

import argparse
import getpass
import json
import logging
import math
import os
import pathlib
import re
import sqlite3
import sys
import time
from collections.abc import Callable

import psycopg

from . import accounts, ai_store, crypto, db, osv_client

# Raised by the commands for a request they cannot honour. Each carries a
# message written for the operator, so main() prints it as one line instead
# of a traceback.
_OPERATOR_ERRORS: tuple[type[Exception], ...] = (
    crypto.SecretKeyError,      # VULNSIGHT_SECRET_KEY missing or malformed
    crypto.DecryptionError,     # ...or not the one the keys were stored with
    ai_store.StoreError,        # bad provider name, unknown provider, bad prefix
    accounts.AccountError,      # bad email, short password, blank token label
    osv_client.OsvError,        # unknown ecosystem, unusable download
)


def _secret(prompt: str, *, confirm: bool = False) -> str:
    if not sys.stdin.isatty():
        line = sys.stdin.readline()
        if not line:
            raise SystemExit(f"{prompt}: nothing on standard input")
        return line.rstrip("\r\n")
    value = getpass.getpass(f"{prompt}: ")
    if confirm and getpass.getpass(f"{prompt} (again): ") != value:
        raise SystemExit("the two entries did not match")
    return value


def _one_line(exc: BaseException) -> str:
    """An exception's message on one line: libpq's span several."""
    return " ".join(str(exc).split()) or type(exc).__name__


def _connect_failure() -> str | None:
    """Why a fresh connection to DATABASE_URL fails, or None when one succeeds.

    The pool reports an unreachable server and a wrong password alike as
    "couldn't get a connection after 15.00 sec": the cause is logged by its
    background worker, not attached to the exception. Asking libpq directly
    gets the sentence an operator can act on. libpq never puts the password
    in its messages; a DSN it cannot parse is described rather than quoted,
    because its parse errors do quote fragments of the string.
    """
    dsn = db.database_url()
    if not dsn:
        return None
    try:
        psycopg.connect(dsn, connect_timeout=5).close()
    except psycopg.OperationalError as exc:
        return _one_line(exc)
    except psycopg.Error:
        return "DATABASE_URL is not a valid connection string"
    return None


def _migrate(*, force: bool = False) -> int:
    try:
        return db.migrate(force=force)
    except db.DatabaseNotConfigured as e:
        raise SystemExit(str(e)) from None
    except RuntimeError as e:
        # db.migrate's own refusal: a shipped migration whose body changed.
        raise SystemExit(f"cannot migrate: {e}") from None


def _print_rows(rows: list[dict], columns: list[str]) -> None:
    if not rows:
        print("(none)")
        return
    widths = {c: max(len(c), *(len(str(r.get(c, ""))) for r in rows)) for c in columns}
    print("  ".join(c.ljust(widths[c]) for c in columns))
    for row in rows:
        print("  ".join(str(row.get(c, "")).ljust(widths[c]) for c in columns))


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_migrate(_args) -> None:
    applied = _migrate(force=True)
    print(f"applied {applied} migration(s); schema at versions {db.applied_versions()}")


def cmd_secret_key(_args) -> None:
    print(crypto.generate_secret_key())


def cmd_user(args) -> None:
    if args.action == "list":
        _print_rows(accounts.list_users(), ["email", "is_active", "created_at", "last_login_at"])
        return
    if not args.email:
        raise SystemExit(f"user {args.action} needs an email")
    try:
        if args.action == "add":
            user = accounts.create_user(args.email, _secret("Password", confirm=True))
            print(f"created user {user.email}")
        elif args.action == "passwd":
            accounts.set_password(args.email, _secret("New password", confirm=True))
            print(f"password changed for {args.email}; their sessions were signed out")
        elif args.action in ("disable", "enable"):
            accounts.set_active(args.email, args.action == "enable")
            print(f"{args.email} {args.action}d")
    except accounts.AccountError as e:
        raise SystemExit(str(e)) from None


def cmd_ai_provider(args) -> None:
    if args.action == "list":
        _print_rows(ai_store.list_providers(),
                    ["name", "is_active", "model", "base_url", "key_count"])
    elif args.action == "set":
        # Blank counts as missing: `--model ""` stored a provider that every
        # request then failed against.
        if not (args.name and (args.base_url or "").strip() and (args.model or "").strip()):
            raise SystemExit("ai provider set needs NAME --base-url and --model, "
                             "none of them blank")
        ai_store.save_provider(args.name, args.base_url, args.model, activate=args.activate)
        print(f"saved provider {args.name}" + (" (active)" if args.activate else ""))
    elif args.action == "activate":
        if not args.name or not ai_store.activate_provider(args.name):
            raise SystemExit(f"no provider named {args.name!r}")
        print(f"{args.name} is now the active provider")


def cmd_ai_key(args) -> None:
    if args.action == "list":
        keys = ai_store.list_keys(args.provider)
        _print_rows([{"position": k.position, "fingerprint": k.fingerprint,
                      "label": k.label or ""} for k in keys],
                    ["position", "fingerprint", "label"])
    elif args.action == "add":
        # Before the prompt: an operator should not paste a secret only to be
        # told the provider does not exist or its keys are unreadable.
        ai_store.check_keys_addable(args.provider)
        raw = _secret(f"API key(s) for {args.provider}")
        tokens = [t.strip() for t in raw.split(",") if t.strip()]
        if not tokens:
            raise SystemExit("no keys given")
        for fingerprint, added in ai_store.add_keys(args.provider, tokens, label=args.label):
            print(f"{'added' if added else 'already stored'}: {fingerprint}")
    elif args.action == "remove":
        if not args.fingerprint:
            raise SystemExit("ai key remove needs PROVIDER FINGERPRINT")
        print(f"removed {ai_store.remove_key(args.provider, args.fingerprint)} key(s)")


def cmd_ai_import_env(_args) -> None:
    """Move the environment's AI provider and keys into the database."""
    from .ai_classifier import _PROVIDER_DEFAULT_BASE_URL, _env

    provider = os.environ.get("CVE_AI_PROVIDER", "").strip().lower()
    if not provider:
        raise SystemExit("CVE_AI_PROVIDER is not set; nothing to import")
    base_url = _env(provider, "BASE_URL") or _PROVIDER_DEFAULT_BASE_URL.get(provider, "")
    model = _env(provider, "MODEL")
    tokens = [t.strip() for t in _env(provider, "TOKEN").split(",") if t.strip()]
    if not (base_url and model and tokens):
        raise SystemExit(f"{provider}: need a base URL, a model and at least one key")
    ai_store.save_provider(provider, base_url, model, activate=True)
    added = sum(added for _, added in ai_store.add_keys(provider, tokens))
    print(f"imported provider {provider} (active) with {added} new key(s) "
          f"of {len(tokens)}. The keys can now be removed from the environment.")


def cmd_token(args) -> None:
    if args.action == "list":
        _print_rows(accounts.list_api_tokens(),
                    ["id", "label", "state", "created_by", "created_at",
                     "last_used_at", "expires_at", "revoked_at"])
    elif args.action == "create":
        if not args.value:
            raise SystemExit("token create needs a LABEL")
        token = accounts.create_api_token(
            args.value, days=None if args.forever else args.days)
        print("Store this now; it is not shown again:")
        print(token)
    elif args.action == "revoke":
        # ASCII digits only. str.isdigit() also accepts "١" (which int()
        # reads as 1, revoking a token nobody named) and "²" (which int()
        # refuses, with a traceback).
        if not re.fullmatch(r"[0-9]+", args.value or ""):
            raise SystemExit("token revoke needs a numeric ID (see `token list`)")
        if not accounts.revoke_api_token(int(args.value)):
            raise SystemExit(f"no active token with id {args.value}")
        print(f"revoked token {args.value}")


def cmd_osv(args) -> None:
    if args.action == "status":
        _print_rows(osv_client.cache_status(), ["ecosystem", "records", "size_mb", "age_hours"])
        return
    ecosystems = args.ecosystems or [s["ecosystem"] for s in osv_client.cache_status()]
    if not ecosystems:
        raise SystemExit("nothing ingested yet; name the ecosystems to refresh")
    for eco in ecosystems:
        state = osv_client.ingest_ecosystem(eco, force=True,
                                            rebuild_dictionary=args.rebuild)
        print(f"{eco}: {state.record_count} records ({state.skipped_count} skipped)")


# ---------------------------------------------------------------------------
# Legacy import
# ---------------------------------------------------------------------------

def _sqlite_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}


def _open_legacy_sqlite(path: str) -> sqlite3.Connection:
    """Open the old database without writing to it, as far as SQLite allows.

    The shipped advisories.db is in WAL mode, and a WAL database opened
    `mode=ro` still needs its -shm file: in a read-only directory SQLite
    cannot create one and every read fails with "attempt to write a readonly
    database". `immutable=1` reads the main file with no -shm at all, but it
    also ignores the -wal, so anything written since the last checkpoint is
    invisible -- which is why it is the fallback and says so, not the default.
    """
    # as_uri() percent-encodes: a path containing `?`, `#` or `%` spliced
    # raw into "file:...?mode=ro" is read as a different file or query.
    uri = pathlib.Path(path).resolve().as_uri()
    try:
        source = _probe_sqlite(uri + "?mode=ro")
    except sqlite3.OperationalError as exc:
        print(f"warning: {path} cannot be read in place ({exc}); reading it with "
              f"immutable=1 instead. That ignores its write-ahead log, so rows "
              f"written since the last checkpoint (in {path}-wal) are not "
              f"imported. To include them, copy {path} and {path}-wal into a "
              f"writable directory and import the copy.", file=sys.stderr)
        source = _probe_sqlite(uri + "?mode=ro&immutable=1")
    return source


def _probe_sqlite(uri: str) -> sqlite3.Connection:
    source = sqlite3.connect(uri, uri=True)
    try:
        # connect() is lazy; the first read is what actually opens the file.
        source.execute("SELECT count(*) FROM sqlite_master").fetchone()
    except BaseException:
        source.close()
        raise
    source.row_factory = sqlite3.Row
    # Text that is not UTF-8 would otherwise raise out of the cursor and end
    # the whole read; decoded with surrogateescape it reaches _legacy_text,
    # which refuses that one row.
    source.text_factory = lambda raw: raw.decode("utf-8", "surrogateescape")
    return source


class _BadRow(ValueError):
    """A legacy value that cannot be carried into PostgreSQL as it is."""


def _finite_real(value: object) -> float | None:
    """*value* as a finite float, or None if it is not a real number.

    bool is refused even though it is an int: `true` is not a time.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        number = float(value)
    except OverflowError:       # an int too large for a float
        return None
    return number if math.isfinite(number) else None


def _legacy_real(value: object) -> float:
    if value is None:
        return 0.0
    number = _finite_real(value)
    if number is None:
        raise _BadRow(f"not a finite number: {value!r:.40}")
    return number


def _legacy_text(value: object) -> str | None:
    """A text column: None, or a str PostgreSQL will store unchanged."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise _BadRow(f"expected text, got {type(value).__name__}")
    if "\x00" in value:
        raise _BadRow("text holds a NUL byte")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise _BadRow("text is not valid UTF-8") from None
    return value


def _legacy_json(data: dict) -> str:
    try:
        # allow_nan=False: NaN is valid to Python and invalid JSON to
        # PostgreSQL, which would refuse it mid-transaction.
        text = json.dumps(data, ensure_ascii=False, allow_nan=False)
    except ValueError as exc:
        raise _BadRow(f"data cannot be stored as JSON: {exc}") from None
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        # A lone surrogate, decoded from a "\ud800" escape in the stored
        # JSON: valid JSON, not encodable as UTF-8. Escaped again it is
        # plain ASCII, and the json column keeps it exactly as it was.
        return json.dumps(data, ensure_ascii=True, allow_nan=False)
    return text


def _legacy_advisory(row: sqlite3.Row) -> tuple:
    advisory_id = _legacy_text(row["id"])
    if not advisory_id:
        raise _BadRow("no advisory id")
    raw = row["data"]
    if isinstance(raw, bytes):          # a BLOB rather than TEXT
        try:
            raw = raw.decode("utf-8")
        except UnicodeDecodeError:
            raise _BadRow("data is not valid UTF-8") from None
    try:
        data = json.loads(_legacy_text(raw) or "")
    except (ValueError, RecursionError):
        raise _BadRow("data is not JSON") from None
    if not isinstance(data, dict):
        raise _BadRow("data is not a JSON object")
    data["advisory_id"] = data.get("advisory_id") or advisory_id
    return (advisory_id, _legacy_text(row["cve_id"]), _legacy_text(row["severity"]),
            _legacy_json(data), _legacy_real(row["fetched_at"]))


def _legacy_verdict(row: sqlite3.Row) -> tuple:
    advisory_id = _legacy_text(row["id"])
    category = _legacy_text(row["category"])
    if not advisory_id or not category:
        raise _BadRow("no advisory id or category")
    is_match = row["is_match"]
    # bool(row["is_match"]) read the text "false" as True.
    if not isinstance(is_match, int) or is_match not in (0, 1):
        raise _BadRow(f"is_match is not 0 or 1: {is_match!r:.40}")
    # Clamped the way _parse_verdict clamps a live reply.
    confidence = min(1.0, max(0.0, _legacy_real(row["confidence"])))
    return (advisory_id, category, bool(is_match), confidence,
            _legacy_text(row["vuln_type"]), _legacy_text(row["reason"]),
            _legacy_text(row["model"]), _legacy_text(row["fingerprint"]),
            _legacy_real(row["created_at"]))


def _read_legacy(cursor: sqlite3.Cursor,
                 convert: Callable[[sqlite3.Row], tuple]) -> tuple[list[tuple], int]:
    rows, skipped = [], 0
    for row in cursor:
        try:
            rows.append(convert(row))
        except _BadRow:
            skipped += 1
    return rows, skipped


def import_legacy_sqlite(path: str) -> dict[str, int]:
    """Copy advisories and AI verdicts out of a pre-PostgreSQL advisories.db.

    Handles every schema version that shipped: v1/v2 keyed rows by `ghsa_id`,
    and rows written before v4 carry no `advisory_id` inside their JSON. A
    row already in PostgreSQL is replaced only by a newer copy, so running
    this twice, or after the app has been live for a while, loses nothing.

    Each row is checked on its own and a bad one is skipped and counted: one
    non-numeric confidence used to abort its whole table -- after the other
    table had already committed. Both tables now land in one transaction.
    """
    if not os.path.isfile(path):
        raise SystemExit(f"{path}: no such file")
    try:
        source = _open_legacy_sqlite(path)
    except sqlite3.DatabaseError as exc:
        raise SystemExit(f"{path}: cannot be read as a SQLite database ({exc})") from None
    advisories: list[tuple] = []
    verdicts: list[tuple] = []
    stats = {"advisories": 0, "advisories_skipped": 0,
             "classifications": 0, "classifications_skipped": 0}
    try:
        tables = {r[0] for r in source.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'")}
        if "advisories" in tables:
            key = "advisory_id" if "advisory_id" in _sqlite_columns(source, "advisories") \
                else "ghsa_id"
            advisories, stats["advisories_skipped"] = _read_legacy(source.execute(
                f"SELECT {key} AS id, cve_id, severity, data, fetched_at FROM advisories"),
                _legacy_advisory)
        if "ai_classification" in tables:
            cols = _sqlite_columns(source, "ai_classification")
            key = "advisory_id" if "advisory_id" in cols else "ghsa_id"
            fingerprint = "fingerprint" if "fingerprint" in cols else "NULL"
            verdicts, stats["classifications_skipped"] = _read_legacy(source.execute(
                f"""SELECT {key} AS id, category, is_match, confidence, vuln_type,
                           reason, model, {fingerprint} AS fingerprint, created_at
                      FROM ai_classification"""), _legacy_verdict)
    finally:
        source.close()
    with db.connection() as conn, conn.cursor() as cur:
        cur.executemany(
            """INSERT INTO advisories (advisory_id, cve_id, severity, data, fetched_at)
               VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (advisory_id) DO UPDATE SET
                 cve_id = excluded.cve_id, severity = excluded.severity,
                 data = excluded.data, fetched_at = excluded.fetched_at
               WHERE advisories.fetched_at < excluded.fetched_at""",
            advisories,
        )
        cur.executemany(
            """INSERT INTO ai_classifications
               (advisory_id, category, is_match, confidence, vuln_type, reason,
                model, fingerprint, created_at)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (advisory_id, category) DO UPDATE SET
                 is_match = excluded.is_match, confidence = excluded.confidence,
                 vuln_type = excluded.vuln_type, reason = excluded.reason,
                 model = excluded.model, fingerprint = excluded.fingerprint,
                 created_at = excluded.created_at
               WHERE ai_classifications.created_at < excluded.created_at""",
            verdicts,
        )
    stats["advisories"] = len(advisories)
    stats["classifications"] = len(verdicts)
    return stats


# No cooldown the app writes is longer than a day. A deadline further out
# than this is a corrupt file, and taken at its word it parks a key for good:
# 1e400 parsed as infinity and was stored as such.
_MAX_LEGACY_COOLDOWN = 365 * 24 * 3600.0


def import_legacy_cooldowns(path: str) -> tuple[int, int]:
    """Copy the old .ai_key_cooldown.json. Returns (imported, skipped).

    Skipped: anything that is not a finite real number of epoch seconds,
    already in the past, or more than a year ahead.
    """
    if not os.path.isfile(path):
        raise SystemExit(f"{path}: no such file")
    with open(path, encoding="utf-8") as handle:
        try:
            data = json.load(handle)
        except ValueError:
            raise SystemExit(f"{path}: not valid JSON") from None
    now = time.time()
    imported = skipped = 0
    for fingerprint, raw in (data.items() if isinstance(data, dict) else []):
        until = _finite_real(raw)
        if not fingerprint or until is None or not now < until <= now + _MAX_LEGACY_COOLDOWN:
            skipped += 1
            continue
        ai_store.extend_cooldown(fingerprint, until)
        imported += 1
    return imported, skipped


def cmd_import_legacy(args) -> None:
    if not (args.sqlite or args.cooldown):
        raise SystemExit("give --sqlite and/or --cooldown")
    if args.sqlite:
        stats = import_legacy_sqlite(args.sqlite)
        with db.connection() as conn:
            counts = conn.execute(
                """SELECT (SELECT count(*) FROM advisories) AS advisories,
                          (SELECT count(*) FROM ai_classifications) AS classifications"""
            ).fetchone()
        assert counts is not None
        print(f"advisories: read {stats['advisories']} "
              f"(skipped {stats['advisories_skipped']} unreadable); "
              f"database now holds {counts['advisories']}")
        print(f"AI verdicts: read {stats['classifications']} "
              f"(skipped {stats['classifications_skipped']} unreadable); "
              f"database now holds {counts['classifications']}")
    if args.cooldown:
        imported, skipped = import_legacy_cooldowns(args.cooldown)
        print(f"key cooldowns: imported {imported} "
              f"(skipped {skipped} expired or implausible)")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m modules.admin",
                                     description="VulnSight operator commands")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("migrate", help="apply pending schema migrations").set_defaults(
        func=cmd_migrate)
    sub.add_parser("secret-key", help="print a new VULNSIGHT_SECRET_KEY").set_defaults(
        func=cmd_secret_key)

    user = sub.add_parser("user", help="manage accounts")
    user.add_argument("action", choices=["add", "passwd", "list", "disable", "enable"])
    user.add_argument("email", nargs="?")
    user.set_defaults(func=cmd_user)

    ai = sub.add_parser("ai", help="AI providers and keys").add_subparsers(
        dest="ai_command", required=True)
    provider = ai.add_parser("provider")
    provider.add_argument("action", choices=["set", "list", "activate"])
    provider.add_argument("name", nargs="?")
    provider.add_argument("--base-url")
    provider.add_argument("--model")
    provider.add_argument("--activate", action="store_true")
    provider.set_defaults(func=cmd_ai_provider)
    key = ai.add_parser("key")
    key.add_argument("action", choices=["add", "list", "remove"])
    key.add_argument("provider")
    key.add_argument("fingerprint", nargs="?")
    key.add_argument("--label")
    key.set_defaults(func=cmd_ai_key)
    ai.add_parser("import-env", help="store the environment's AI provider and keys").set_defaults(
        func=cmd_ai_import_env)

    token = sub.add_parser("token", help="API tokens for scripts")
    token.add_argument("action", choices=["create", "list", "revoke"])
    token.add_argument("value", nargs="?", help="label (create) or id (revoke)")
    token.add_argument("--days", type=int, default=accounts.DEFAULT_TOKEN_DAYS,
                       help=f"how long a new token lasts "
                            f"(default {accounts.DEFAULT_TOKEN_DAYS}, "
                            f"maximum {accounts.MAX_TOKEN_DAYS})")
    token.add_argument("--forever", action="store_true",
                       help="the token lasts until it is revoked")
    token.set_defaults(func=cmd_token)

    osv = sub.add_parser("osv", help="the OSV index")
    osv.add_argument("action", choices=["refresh", "status"])
    osv.add_argument("ecosystems", nargs="*")
    osv.add_argument("--rebuild", action="store_true",
                     help="build a fresh compression dictionary and rewrite every row")
    osv.set_defaults(func=cmd_osv)

    legacy = sub.add_parser("import-legacy",
                            help="copy data from the pre-PostgreSQL files")
    legacy.add_argument("--sqlite", help="path to the old advisories.db")
    legacy.add_argument("--cooldown", help="path to the old .ai_key_cooldown.json")
    legacy.set_defaults(func=cmd_import_legacy)
    return parser


def main(argv: list[str] | None = None) -> None:
    args = build_parser().parse_args(argv)
    # The pool logs a WARNING per failed connection attempt, each carrying
    # libpq's full multi-host report; on a terminal that buried the one-line
    # reason this command prints below under four copies of it.
    logging.getLogger("psycopg.pool").setLevel(logging.ERROR)
    try:
        # `migrate` reports what it applied, so it must be the one applying it.
        if args.command not in ("secret-key", "migrate"):
            _migrate()
        args.func(args)
    except db.Unavailable as e:
        # An unreachable server, a wrong password, a pool that timed out:
        # an operator mistake with a one-line fix, not a traceback.
        cause = _connect_failure() or _one_line(e)
        raise SystemExit(f"could not reach the database: {cause}") from None
    except _OPERATOR_ERRORS as e:
        raise SystemExit(str(e)) from None


if __name__ == "__main__":
    main()
