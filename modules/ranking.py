"""Repositories ranked by how often a bug class comes back in them.

A search answers "which advisories match this class". This answers the
question an operator asks next: *which project should I look at*. The two
need different shapes. A list of advisories is read one row at a time; a
ranking is read down a column, so what each row has to carry is a count, a
recency and enough of a profile to tell a stale project from a live one.

Ranked by the count of advisories in the window, because that is the
evidence that the mistake is habitual rather than a single bad week. Ties
break on the most recent advisory: between two projects with five each, the
one that had one last month is the better target. Severity is reported, not
ranked on: one critical in an abandoned project is not a better target than
five highs in a project still shipping, and a ranking that put it first
would say the opposite.
"""

from __future__ import annotations

import collections
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from .repos import repo_of
from .search_service import canonical_severity, severity_rank

#: The window a ranking counts in, when the caller names none. Long enough
#: that a habit shows, short enough that a project which was bad in 2019 and
#: has since been rewritten does not lead the board.
DEFAULT_YEARS = 3
MAX_YEARS = 20
#: Per row, and only the ones that earned their place: a project with
#: fourteen CWEs says nothing by listing all fourteen.
TOP_CWES = 3


@dataclass
class RepoRow:
    repo: str
    advisories: int = 0
    confirmed: int = 0          # AI said the class really is the root cause
    scored: int = 0             # AI looked at it at all
    worst: str = "unknown"
    last_published: str | None = None
    cwes: collections.Counter = field(default_factory=collections.Counter)
    advisory_ids: list[str] = field(default_factory=list)

    @property
    def url(self) -> str:
        return f"https://{self.repo}"

    def as_dict(self) -> dict:
        return {
            "repo": self.repo,
            "url": self.url,
            "advisories": self.advisories,
            "confirmed": self.confirmed,
            "scored": self.scored,
            "worst_severity": self.worst,
            "last_published": self.last_published,
            "top_cwes": [cwe for cwe, _ in self.cwes.most_common(TOP_CWES)],
            "advisory_ids": self.advisory_ids,
        }


def window_start(years: int, now: datetime | None = None) -> datetime:
    """The oldest publication date a ranking counts."""
    if not isinstance(years, int) or isinstance(years, bool) or not 1 <= years <= MAX_YEARS:
        raise ValueError(f"the window is 1 to {MAX_YEARS} years")
    return (now or datetime.now(timezone.utc)) - timedelta(days=365 * years)


def _published(record: dict) -> datetime | None:
    """A record's publication instant, or None when it is unreadable.

    Dates arrive as ISO-8601 from three sources and in several shapes, `Z`
    among them, which fromisoformat refused before 3.11. A record whose date
    cannot be read is counted but never used to date a repository: dropping
    it would undercount a project, and trusting it would date one to 1970.
    """
    raw = record.get("published_at")
    if not isinstance(raw, str) or not raw:
        return None
    try:
        when = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def rank_repos(records: list[dict], *, years: int = DEFAULT_YEARS,
               verdicts: dict | None = None, now: datetime | None = None,
               limit: int | None = None) -> list[dict]:
    """Rank the repositories behind *records*.

    *verdicts* maps an advisory id to the aggregated AI verdict for it, as
    `/api/v1/ai/classify` returns them; a repository's `confirmed` counts
    only the advisories the model was actually run on, so an unscored
    ranking reports 0 of 0 rather than implying the model disagreed.

    A record that names no repository is left out: it cannot be ranked, and
    inventing a row for "unknown" would put it at the top of every board.
    """
    cutoff = window_start(years, now)
    rows: dict[str, RepoRow] = {}
    for record in records:
        name = repo_of(record)
        if not name:
            continue
        when = _published(record)
        if when is not None and when < cutoff:
            continue
        row = rows.setdefault(name, RepoRow(repo=name))
        row.advisories += 1
        advisory_id = record.get("advisory_id")
        if isinstance(advisory_id, str) and advisory_id:
            row.advisory_ids.append(advisory_id)
        severity = canonical_severity(record.get("severity"))
        if severity_rank(severity) > severity_rank(row.worst):
            row.worst = severity
        if when is not None:
            stamp = when.date().isoformat()
            if row.last_published is None or stamp > row.last_published:
                row.last_published = stamp
        for cwe in record.get("cwes") or []:
            if isinstance(cwe, str) and cwe:
                row.cwes[cwe.removeprefix("CWE-")] += 1
        verdict = (verdicts or {}).get(advisory_id)
        if verdict is not None:
            row.scored += 1
            if verdict.get("is_match"):
                row.confirmed += 1

    # The tie-break reads "most recent first", so the date has to sort
    # descending while everything around it sorts ascending: _recency_key
    # inverts it rather than the comparison.
    ordered = sorted(
        rows.values(),
        key=lambda r: (-r.advisories, _recency_key(r), -severity_rank(r.worst), r.repo),
    )
    return [row.as_dict() for row in ordered[:limit]]


def _recency_key(row: RepoRow) -> str:
    """Sorts the most recent repository first, with undated ones last.

    Dates are ISO-8601, so they compare as text; inverting them without
    arithmetic means mapping each digit to its complement.
    """
    if not row.last_published:
        return "~"          # after every digit in ASCII, so: last
    return "".join(str(9 - int(c)) if c.isdigit() else c for c in row.last_published)
