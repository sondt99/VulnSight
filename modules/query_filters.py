"""Source-independent advisory filters.

Every upstream API has slightly different query semantics.  These helpers are
the final, local gate applied to normalized records so one UI query means the
same thing regardless of the source that produced a record.
"""

from __future__ import annotations

import functools
import re
from datetime import datetime, time, timedelta, timezone


_DATE_FILTER_RE = re.compile(
    r"^(?:(>=|>|<=|<))?(\d{4}-\d{2}-\d{2})(?:\.\.(\d{4}-\d{2}-\d{2}))?$"
)


def parse_timestamp(value: str | None) -> datetime | None:
    """Parse an ISO-8601 timestamp, accepting a plain YYYY-MM-DD date.

    A timestamp with no offset is read as UTC, not as host-local time.  NVD's
    API v2 returns naive timestamps (``2024-04-11T20:15:07.253``) that are
    documented as UTC, while GHSA and OSV send an explicit ``Z``.  Letting
    ``astimezone()`` apply the machine's offset to the naive form would shift
    NVD records by hours and silently drop the ones near a day boundary from
    every date filter (on a UTC+07 host, the same instant matched from GHSA
    and missed from NVD).
    """
    if not value:
        return None
    value = str(value).strip()
    try:
        if len(value) == 10:
            return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=timezone.utc)
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (TypeError, ValueError, OverflowError):
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def valid_published_filter(value: str | None) -> bool:
    if value is None or value == "":
        return True
    if not isinstance(value, str):
        return False
    try:
        published_bounds(value)
    except (TypeError, ValueError):
        return False
    return True


# Memoised: matches_published calls this once per record, on a string that is
# constant for the whole request. Measured at 17.5 us per call, which is 34.9
# of the 48.7 ms the post-merge re-filter costs at 2000 rows -- 72% of the
# stage spent re-deriving the same two datetimes. Pure function of a short
# string: _DATE_FILTER_RE accepts absolute dates only, and the UI resolves
# relative windows ("30d", "1y") to absolute ones before sending them, so no
# bound here depends on the current time and a cached one cannot go stale.
def published_bounds(value: str | None) -> tuple[datetime | None, datetime | None]:
    """Return inclusive UTC bounds for the supported date-filter syntax."""
    if value is None or value == "":
        return None, None
    # The type check stays out here: lru_cache would raise TypeError on an
    # unhashable argument before the function could reject it as invalid, and
    # rejecting non-strings with ValueError is part of this contract.
    if not isinstance(value, str):
        # ValueError, not TypeError: every rejection from this function is a
        # ValueError, callers catch exactly that, and a test pins it.
        raise ValueError(f"invalid published filter: {value}")  # noqa: TRY004
    return _published_bounds_cached(value)


@functools.lru_cache(maxsize=64)
def _published_bounds_cached(value: str) -> tuple[datetime | None, datetime | None]:
    match = _DATE_FILTER_RE.fullmatch(value.strip())
    if not match:
        raise ValueError(f"invalid published filter: {value}")

    op, first, second = match.groups()
    first_dt = parse_timestamp(first)
    second_dt = parse_timestamp(second) if second else None
    if first_dt is None or (second and second_dt is None):
        raise ValueError(f"invalid published filter: {value}")
    if op and second:
        raise ValueError(f"invalid published filter: {value}")
    if second_dt is not None and first_dt > second_dt:
        raise ValueError(f"invalid published filter: {value}")

    first_end = datetime.combine(first_dt.date(), time.max, tzinfo=timezone.utc)

    if second_dt is not None:
        return first_dt, datetime.combine(second_dt.date(), time.max, tzinfo=timezone.utc)
    if op == ">=":
        return first_dt, None
    if op == ">":
        if first_dt.date() == datetime.max.date():  # noqa: DTZ901 - calendar bound
            raise ValueError(f"published filter is outside the supported range: {value}")
        return first_end + timedelta(microseconds=1), None
    if op == "<=":
        return None, first_end
    if op == "<":
        if first_dt.date() == datetime.min.date():  # noqa: DTZ901 - calendar bound
            raise ValueError(f"published filter is outside the supported range: {value}")
        return None, first_dt - timedelta(microseconds=1)
    return first_dt, first_end


def matches_published(record: dict, value: str | None) -> bool:
    if not value:
        return True
    published = parse_timestamp(record.get("published_at"))
    if published is None:
        return False
    start, end = published_bounds(value)
    return (start is None or published >= start) and (end is None or published <= end)


def matches_package(record: dict, affects: str | None) -> bool:
    """Match the canonical package name exactly, case-insensitively.

    NVD names packages `vendor:product`, built from the CPE criteria, while
    GHSA and OSV use the ecosystem's own name. An exact comparison therefore
    could never match an NVD-only record: searching `affects=lodash` against
    a row named `lodash:lodash` was always False, so every NVD-only group
    was dropped after NVD had reported a healthy count for it -- silently,
    although the same pipeline warns about the `type` and `ecosystem`
    filters it cannot honour.

    The product half of a `vendor:product` name counts as a match. A bare
    name is still compared whole, so `affects=foo` does not match `foobar`.
    """
    if not affects:
        return True
    wanted = affects.strip().casefold()
    for package in record.get("packages") or []:
        name = str(package.get("name") or "").strip().casefold()
        if not name:
            continue
        if name == wanted:
            return True
        # vendor:product -- match either half, not a substring of either.
        if ":" in name and wanted in name.split(":", 1):
            return True
    return False


def matches_severity(record: dict, severity: str | None) -> bool:
    return not severity or severity == "any" or record.get("severity") == severity


def matches_common_filters(
    record: dict,
    *,
    published: str | None = None,
    affects: str | None = None,
    severity: str | None = None,
) -> bool:
    return (
        matches_published(record, published)
        and matches_package(record, affects)
        and matches_severity(record, severity)
    )
