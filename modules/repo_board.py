"""Building, keeping and re-serving a repository ranking.

A search is bounded by `max_results` because a person reads the rows. A
ranking is counted, not read, so bounding it would be the wrong answer
quietly: with a cap of 500 the board says which repositories lead *among
the 500 newest*, which is a different and much weaker claim. It walks GHSA
instead, for as long as the fetch deadline allows, and says in the response
how many advisories it counted.

That walk is too slow for a page load, and its answer barely moves from one
day to the next, so a built board is kept and re-served. An operator
refreshes it when they want today's; otherwise it ages out on its own.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time

from . import cache, db, ghsa_client as ghsa, ranking, records as records_mod, repo_kind
from .cwe_categories import ECOSYSTEMS, resolve_cwes

logger = logging.getLogger(__name__)

#: How long a board is served before it is called stale. Advisories are
#: published, not retracted, so a week-old board is still true about the
#: past; it is only missing the newest week.
MAX_AGE_SECONDS = 7 * 24 * 3600
#: The ceiling on one walk. GHSA pages at 100, and its client stops at 50
#: pages or 150 seconds, whichever comes first.
MAX_ADVISORIES = 5000
#: Rows returned. Past this a board is a database dump, not a shortlist.
DEFAULT_LIMIT = 50
MAX_LIMIT = 200


class BoardError(ValueError):
    """A request for a board that cannot be answered, safe to show."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.public_message = message
        self.status = status


def query_key(categories: list[str], ecosystem: str, years: int) -> str:
    """One board per question. The categories are sorted, so asking for
    `bac,sqli` and `sqli,bac` reuses one board rather than building two."""
    payload = json.dumps(
        {"categories": sorted(categories), "ecosystem": ecosystem, "years": years},
        sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()[:32]


#: How many rows are classified when a board is built. One GitHub call
#: each, against a 5,000/hour budget, and a reader acts on the top of a
#: board rather than its tail.
CLASSIFY_ROWS = 60


def classify_rows(rows: list[dict], packages_by_repo: dict[str, list[str]],
                  limit: int = CLASSIFY_ROWS) -> None:
    """Give each of the first *limit* rows a kind, in place.

    Rows past the limit are marked `unknown` with a reason that says so,
    rather than left without the field: a row whose kind is missing and a
    row whose kind could not be decided look identical to a filter, and
    only one of them is a fact about the project.
    """
    for index, row in enumerate(rows):
        if index >= limit:
            row.update({"kind": repo_kind.UNKNOWN,
                        "kind_reason": "too far down the board to have been looked up"})
            continue
        facts = ghsa.fetch_repo_facts(row["repo"]) or {}
        verdict = repo_kind.classify(
            row["repo"],
            description=facts.get("description", ""),
            topics=facts.get("topics", []),
            packages=packages_by_repo.get(row["repo"], []),
        )
        row.update(verdict.as_dict())


def parse_board_query(body: dict) -> tuple[list[str], str, int, int]:
    """Read and bound a board request. Shares the search vocabulary: a bug
    class here means what it means there, so what the board counts is what
    a search of the same class would return."""
    raw = body.get("categories")
    categories = [c for c in (raw if isinstance(raw, list) else []) if isinstance(c, str) and c]
    if not categories:
        raise BoardError("Select at least one bug class or CWE.")
    try:
        cwes = resolve_cwes(categories)
    except Exception as e:                       # the same message a search gives
        raise BoardError(str(e)) from e
    if not cwes:
        raise BoardError("No CWEs resolved from the selected categories.")

    ecosystem = str(body.get("ecosystem") or "any").strip().lower()
    if ecosystem not in ("any", *ECOSYSTEMS):
        raise BoardError(f"Unsupported ecosystem: {ecosystem}")

    years = body.get("years", ranking.DEFAULT_YEARS)
    if isinstance(years, float) and years.is_integer():
        years = int(years)
    if isinstance(years, bool) or not isinstance(years, int) or not 1 <= years <= ranking.MAX_YEARS:
        raise BoardError(f"The window is 1 to {ranking.MAX_YEARS} years.")

    limit = body.get("limit", DEFAULT_LIMIT)
    if isinstance(limit, float) and limit.is_integer():
        limit = int(limit)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= MAX_LIMIT:
        raise BoardError(f"The row count is 1 to {MAX_LIMIT}.")

    # The kinds are not part of the key: one board holds every row with its
    # kind on it, and asking for libraries only filters what is served.
    # Keyed, "libraries only" and "everything" would be two walks of GHSA
    # for one question.
    try:
        kinds = repo_kind.valid_kinds(body.get("kinds"))
    except (TypeError, ValueError) as e:
        raise BoardError(str(e)) from e
    return categories, ecosystem, years, limit, kinds


#: What a row has to carry for a kept board to answer today's questions.
#: A board kept before a fact existed has rows without it, and serving one
#: answers a filter on that fact with silence. Listed rather than
#: versioned by hand, because the number nobody remembers to raise is the
#: one that makes this silent again.
REQUIRED_ROW_FACTS = ("repo", "advisories", "worst_severity", "kind")


def _carries_every_fact(rows: list[dict]) -> bool:
    """Whether a kept board can still answer what is asked of boards now."""
    return all(fact in row for row in rows for fact in REQUIRED_ROW_FACTS)


def read_board(key: str) -> dict | None:
    """The kept board, or None when there is not one to be had.

    A board is worth building without a database to keep it in: the walk
    is the expensive part and the answer is the same. So a database that
    cannot be reached costs the caller the cache, not the answer, exactly
    as it does for a search.
    """
    try:
        return _read_board(key)
    except db.DatabaseNotConfigured:
        return None
    except Exception:
        logger.warning("board cache read failed; building this one fresh",
                       exc_info=True)
        return None


def _read_board(key: str) -> dict | None:
    with db.autocommit() as conn:
        row = conn.execute(
            "SELECT board, advisories, built_at FROM repo_rankings WHERE query_key = %s",
            (key,)).fetchone()
    if row is None:
        return None
    board = row["board"]
    return {
        "repos": json.loads(board) if isinstance(board, str) else board,
        "advisories": row["advisories"],
        "built_at": row["built_at"],
    }


def write_board(key: str, query: dict, rows: list[dict], advisories: int) -> float:
    """Keeps the board, and returns when it was built either way.

    The timestamp is the caller's answer to "how old is this", so it is
    returned even when the keeping failed: the board in hand was still
    built just now, and saying otherwise would be a lie about the only
    number a reader uses to judge it.
    """
    try:
        return _write_board(key, query, rows, advisories)
    except db.DatabaseNotConfigured:
        return time.time()
    except Exception:
        logger.warning("board cache write failed; returning this board uncached",
                       exc_info=True)
        return time.time()


def _write_board(key: str, query: dict, rows: list[dict], advisories: int) -> float:
    built_at = time.time()
    with db.autocommit() as conn:
        conn.execute(
            """INSERT INTO repo_rankings (query_key, query, board, advisories, built_at)
                    VALUES (%s, %s, %s, %s, %s)
               ON CONFLICT (query_key) DO UPDATE
                    SET query = excluded.query, board = excluded.board,
                        advisories = excluded.advisories, built_at = excluded.built_at""",
            (key, json.dumps(query), json.dumps(rows), advisories, built_at))
    return built_at


def fetch_for_board(categories: list[str], ecosystem: str) -> list[dict]:
    """Every GHSA advisory of these classes that one walk can reach.

    GHSA only: it is the source that states which repository an advisory is
    about, and the one whose CWE tags are curated rather than inferred. A
    board built from OSV's untagged records would rank repositories by how
    often the keyword matcher fired, which is not the same claim.
    """
    params = ghsa.SearchParams(
        ecosystem=None if ecosystem == "any" else ecosystem,
        cwes=resolve_cwes(categories), type="reviewed",
        sort="published", direction="desc",
        per_page=100, max_results=MAX_ADVISORIES,
    )
    raw = ghsa.fetch_advisories(params)
    normalized, skipped = records_mod.normalize_all(
        raw, ghsa.normalize, source="GHSA",
        identify=lambda a: records_mod.identify(a, "ghsa_id"))
    if skipped:
        logger.warning("Board: skipped %d advisory record(s) that could not be read", skipped)
    return normalized


def build_board(body: dict, *, force: bool = False) -> dict:
    """The board for this question: the kept one, or a freshly built one.

    `force` is an operator asking for today's numbers; it is the only thing
    that spends a walk on a question already answered.
    """
    categories, ecosystem, years, limit, kinds = parse_board_query(body)
    key = query_key(categories, ecosystem, years)
    query = {"categories": sorted(categories), "ecosystem": ecosystem, "years": years}

    # Read whatever is kept even when forcing: a refresh that cannot reach
    # GitHub must still have something to fall back on, and losing the
    # board an operator already had is the worst answer to "give me a
    # fresher one".
    kept = read_board(key)
    fresh = kept is not None and time.time() - kept["built_at"] < MAX_AGE_SECONDS
    if not force and fresh and _carries_every_fact(kept["repos"]):
        return _payload(query, kept["repos"], kept["advisories"], kept["built_at"],
                        limit, kinds, cached=True)

    try:
        found = fetch_for_board(categories, ecosystem)
    except ghsa.GhsaError as e:
        logger.warning("Board: GHSA walk failed: %s", e)
        # A kept board, however old, beats an error page: it is still true
        # about everything up to the day it was built.
        if kept is not None:
            warning = ("GHSA could not be reached, so this is the board as it "
                       "was last built.")
            if kinds and not _carries_every_fact(kept["repos"]):
                # Filtering rows that were never classified answers "none",
                # which reads as "there are none of those" rather than
                # "this board predates the question".
                warning += (" It was built before repositories were "
                            "classified, so it cannot be filtered by kind, "
                            "and every row it has is shown.")
                kinds = []
            return _payload(query, kept["repos"], kept["advisories"], kept["built_at"],
                            limit, kinds, cached=True, warning=warning)
        raise BoardError("GHSA fetch failed.", 502) from e

    try:
        cache.upsert_advisories(found)
    except Exception:
        logger.warning("advisory cache write failed; the board is still built "
                       "from what was fetched", exc_info=True)
    try:
        verdicts = aggregate_verdicts(
            cache.get_cached_verdicts([r["advisory_id"] for r in found], categories))
    except Exception:
        # Verdicts are what the AI confirmed earlier. Without them a row
        # shows no "ai" figure, which _payload already renders as "not
        # scored"; the counts and the ranking do not depend on them.
        logger.warning("verdict lookup failed; the board is built without "
                       "the AI column", exc_info=True)
        verdicts = {}
    rows = ranking.rank_repos(found, years=years, verdicts=verdicts)
    classify_rows(rows, packages_by_repo(found, rows))
    built_at = write_board(key, query, rows, len(found))
    return _payload(query, rows, len(found), built_at, limit, kinds, cached=False)


def packages_by_repo(records: list[dict], rows: list[dict]) -> dict[str, list[str]]:
    """The package names each repository's advisories name, for the rules
    that read a coordinate rather than prose."""
    by_id = {row_id: row["repo"] for row in rows for row_id in row["advisory_ids"]}
    found: dict[str, list[str]] = {}
    for record in records:
        repo = by_id.get(record.get("advisory_id"))
        if repo is None:
            continue
        for package in record.get("packages") or []:
            name = (package or {}).get("name")
            if isinstance(name, str) and name:
                found.setdefault(repo, []).append(name)
    return found


def aggregate_verdicts(by_category: dict) -> dict:
    """{category: {advisory: verdict}} flattened to {advisory: verdict}.

    An advisory counts as confirmed when the model placed it in *any* of
    the classes asked about: a board for "access control" asks about
    several CWEs at once, and a row matching one of them is a match for the
    question the board was built to answer.
    """
    flat: dict[str, dict] = {}
    for verdicts in (by_category or {}).values():
        for advisory_id, verdict in (verdicts or {}).items():
            previous = flat.get(advisory_id)
            matched = bool(verdict.get("is_match")) or bool(previous and previous["is_match"])
            flat[advisory_id] = {"is_match": matched}
    return flat


def _payload(query: dict, rows: list[dict], advisories: int, built_at: float,
             limit: int, kinds: list[str], *, cached: bool,
             warning: str | None = None) -> dict:
    # Filtered before the limit, so "the 20 libraries" means twenty
    # libraries rather than however many of the top 20 happened to be one.
    shown = [r for r in rows if not kinds or r.get("kind") in kinds]
    return {
        "query": {**query, "kinds": kinds},
        "repos": shown[:limit],
        "total_repos": len(shown),
        "total_repos_unfiltered": len(rows),
        "advisories": advisories,
        "truncated": advisories >= MAX_ADVISORIES,
        "built_at": built_at,
        "age_hours": round(max(0.0, time.time() - built_at) / 3600, 1),
        "cached": cached,
        "warnings": [warning] if warning else [],
    }
