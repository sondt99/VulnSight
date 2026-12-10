"""Tests for osv_client: normalisation, the PostgreSQL-backed OSV index, and
the queries answered from it.

Nothing downloads. Every ingest is fed by patching `osv_client._download` with
a function that writes an in-memory zip into the temp file it is handed, and
every database test runs against an empty, migrated test database (pgtest).
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import contextlib
import hashlib
import io
import json
import random
import threading
import time
import unittest
import zipfile
from collections.abc import Iterator
from typing import IO, Any, LiteralString, cast
from unittest import mock

from modules import db, osv_client
from pgtest import PgTestCase
from samples import OSV_GHSA, OSV_NATIVE, make_osv_zip

# ---------------------------------------------------------------------------
# Fixtures and helpers
# ---------------------------------------------------------------------------


def _osv(osv_id: str, published: str | None = "2026-01-01T00:00:00Z", *,
         cwes: tuple[str, ...] = (), summary: str = "s", details: str = "d",
         severity: str | None = None, package: str = "example.com/p",
         aliases: tuple[str, ...] = ()) -> dict[str, Any]:
    """A raw OSV record, as one member of the bulk export holds it."""
    database_specific: dict[str, Any] = {}
    if cwes:
        database_specific["cwe_ids"] = list(cwes)
    if severity:
        database_specific["severity"] = severity
    record: dict[str, Any] = {
        "id": osv_id, "summary": summary, "details": details,
        "aliases": list(aliases), "database_specific": database_specific,
        "affected": [{"package": {"ecosystem": "Go", "name": package}, "ranges": []}],
    }
    if published is not None:
        record["published"] = published
    return record


def _zip(members: dict[str, Any]) -> bytes:
    """An export holding exactly these members; a str body is written verbatim."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for name, body in members.items():
            zf.writestr(name, body if isinstance(body, str) else json.dumps(body))
    return buf.getvalue()


@contextlib.contextmanager
def _serving(export: bytes | list[dict[str, Any]]) -> Iterator[list[str]]:
    """Patch the download to hand back *export*; yields the ecosystems fetched."""
    data = export if isinstance(export, bytes) else make_osv_zip(export)
    fetched: list[str] = []

    def fake_download(osv_eco: str, dest: IO[bytes], timeout: int = 120) -> int:
        fetched.append(osv_eco)
        dest.write(data)
        return len(data)

    with mock.patch.object(osv_client, "_download", fake_download):
        yield fetched


def _failing(error: Exception):
    return mock.patch.object(osv_client, "_download", side_effect=error)


def _select(query: LiteralString, params: tuple = ()) -> list[dict[str, Any]]:
    with db.connection() as conn:
        return conn.execute(query, params).fetchall()


def _execute(query: LiteralString, params: tuple = ()) -> None:
    with db.connection() as conn:
        conn.execute(query, params)


def _stored(ecosystem: str = "go") -> dict[str, dict[str, Any]]:
    """osv_records by id. `xmin` names the transaction that last wrote a row."""
    rows = _select(
        "SELECT osv_id, published, cwes, native, keywords, content_hash,"
        " xmin::text AS xmin, payload FROM osv_records WHERE ecosystem = %s",
        (ecosystem,))
    return {row["osv_id"]: row for row in rows}


def _ingest_row(ecosystem: str = "go") -> dict[str, Any]:
    rows = _select("SELECT * FROM osv_ingests WHERE ecosystem = %s", (ecosystem,))
    if not rows:
        raise AssertionError(f"no osv_ingests row for {ecosystem}")
    return rows[0]


def _decoded(row: dict[str, Any], ingest: dict[str, Any]) -> dict:
    return osv_client._decompress(row["payload"], bytes(ingest["compression_dict"]))


def _ids(records: list[dict]) -> list[str]:
    return [record["osv_id"] for record in records]


def _summaries(records: list[dict]) -> list[str]:
    return [record["summary"] for record in records]


def _naive_tags(universe: tuple[str, ...], text: str) -> list[str]:
    """The native filter's semantics, which the stored tags must equal."""
    return sorted({keyword for keyword in universe if keyword in text})


def _wait_until_blocked(thread: threading.Thread, timeout: float = 10.0) -> None:
    """Until a session on the test database waits on a lock, or *thread* ends."""
    deadline = time.monotonic() + timeout
    while thread.is_alive() and time.monotonic() < deadline:
        waiting = _select(
            "SELECT count(*) AS n FROM pg_stat_activity"
            " WHERE datname = current_database() AND wait_event_type = 'Lock'")
        if waiting[0]["n"]:
            return
        time.sleep(0.01)


class _NeverEnter:
    """A lock that fails the test the moment anything tries to take it.

    A held real lock reproduces the bug as well, but the reverted code then
    blocks for as long as the ingest takes instead of failing in milliseconds.
    """

    def __enter__(self):
        raise AssertionError(
            "a query against a fresh index took the ingest lock, so it would "
            "queue behind another search's download")

    def __exit__(self, *exc: object) -> bool:
        return False


def _no_sleep_retries(call, **kwargs):
    """http_retry.with_retries with the backoff sleep stubbed out.

    `sleep` is a default argument bound at import, so patching
    http_retry.time.sleep does not reach it.
    """
    kwargs.setdefault("sleep", lambda _seconds: None)
    return _REAL_WITH_RETRIES(call, **kwargs)


_REAL_WITH_RETRIES = osv_client.http_retry.with_retries


class _OsvDbCase(PgTestCase, unittest.TestCase):
    """An empty test database; `ingest` feeds an export through the real path."""

    def ingest(self, export: bytes | list[dict[str, Any]], ecosystem: str = "go", *,
               force: bool = False, rebuild_dictionary: bool = False
               ) -> osv_client.IngestState:
        with _serving(export):
            return osv_client.ingest_ecosystem(
                ecosystem, force=force, rebuild_dictionary=rebuild_dictionary)

    def age(self, seconds: float, ecosystem: str = "go") -> None:
        """Back-date the ingest, as if it had run *seconds* earlier."""
        _execute("UPDATE osv_ingests SET ingested_at = ingested_at - %s WHERE ecosystem = %s",
                 (seconds, ecosystem))
        osv_client._forget_state(ecosystem)


# ---------------------------------------------------------------------------
# Normalisation
# ---------------------------------------------------------------------------

class TestNormalizeOsv(unittest.TestCase):
    def test_normalize_ghsa_sourced(self):
        n = osv_client.normalize_osv(OSV_GHSA)
        self.assertEqual(n["advisory_id"], "GHSA-xr65-5cpm-g36x")
        self.assertEqual(n["ghsa_id"], "GHSA-xr65-5cpm-g36x")
        self.assertEqual(n["cve_id"], "CVE-2026-11122")
        self.assertEqual(n["cwes"], ["CWE-863"])
        self.assertEqual(n["severity"], "critical")
        self.assertEqual(n["source"], "osv")
        self.assertEqual(n["packages"][0]["first_patched_version"], "0.9.5")
        self.assertTrue(n["html_url"].endswith("GHSA-xr65-5cpm-g36x"))

    def test_normalize_native(self):
        n = osv_client.normalize_osv(OSV_NATIVE)
        self.assertEqual(n["advisory_id"], "GO-2023-1737")  # no GHSA alias -> keeps OSV id
        self.assertEqual(n["ghsa_id"], "GO-2023-1737")  # no GHSA alias -> keeps OSV id
        self.assertEqual(n["cve_id"], "CVE-2023-29401")
        self.assertEqual(n["cwes"], [])
        self.assertEqual(n["severity"], "low")  # derived from CVSS vector

    def test_supported(self):
        self.assertTrue(osv_client.supported_ecosystem("maven"))
        self.assertTrue(osv_client.supported_ecosystem("go"))
        self.assertFalse(osv_client.supported_ecosystem("any"))


class TestNormalisedPackagesCarryOnlyWhatIsRead(unittest.TestCase):
    """purl, ranges and versions were written into every package and read
    nowhere -- not by the UI, not by app.py, not by search_service -- while
    being ~49% of the package payload and persisted verbatim into SQLite.
    The one thing a reader wants out of `ranges` is the version window, which
    sat hard-coded None right beside the raw copy."""

    def _normalise(self, ranges=None, versions=None):
        record = {
            "id": "GHSA-x", "summary": "s", "details": "d",
            "affected": [{
                "package": {"ecosystem": "Go", "name": "example.com/p",
                            "purl": "pkg:golang/example.com/p"},
                "ranges": ranges if ranges is not None else [],
                "versions": versions if versions is not None else [],
            }],
        }
        return osv_client.normalize_osv(record)["packages"][0]

    def test_the_unread_fields_are_gone(self):
        pkg = self._normalise(
            ranges=[{"events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}],
            versions=["1.0.0", "1.1.0"])
        for dropped in ("purl", "ranges", "versions"):
            self.assertNotIn(dropped, pkg, dropped)

    def test_what_is_read_is_still_there(self):
        pkg = self._normalise(
            ranges=[{"events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}])
        self.assertEqual(pkg["ecosystem"], "Go")
        self.assertEqual(pkg["name"], "example.com/p")
        self.assertEqual(pkg["first_patched_version"], "1.2.3")
        self.assertEqual(pkg["fixed_versions"], ["1.2.3"])

    def test_the_version_range_is_populated_not_hard_coded_none(self):
        pkg = self._normalise(
            ranges=[{"events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}])
        self.assertEqual(pkg["vulnerable_version_range"], ">= 1.0.0, < 1.2.3")

    def test_range_shapes(self):
        for ranges, expected in (
            ([{"events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}]}],
             ">= 1.0.0, < 1.2.3"),
            # OSV writes "0" for "since the beginning"; not a bound worth showing.
            ([{"events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}], "< 2.0.0"),
            ([{"events": [{"introduced": "1.5"}]}], ">= 1.5"),
            ([{"events": [{"introduced": "0"}]}], None),
            ([], None),
        ):
            with self.subTest(ranges=ranges):
                self.assertEqual(osv_client._introduced_range(ranges), expected)


class TestEveryVulnerableBranchIsRendered(unittest.TestCase):
    """OSV expresses several vulnerable branches as repeated
    introduced/fixed pairs inside one range. Folding the event list into a
    single pair kept only the last of each, so everything but the final
    branch vanished.

    Measured against this repo's own osv_cache/Go.zip: 928 of 15,341
    affected entries carry more than one `introduced`, and 906 rendered a
    range that contradicted the `first_patched_version` printed beside it.
    An operator on Go 1.13 read GO-2021-0068 as ">= 1.15.0-0, < 1.15.7" and
    concluded they were unaffected -- an under-report, which is the
    expensive direction for a triage tool.
    """

    GO_2021_0068 = [{"events": [{"introduced": "0"}, {"fixed": "1.14.14"},
                                {"introduced": "1.15.0-0"}, {"fixed": "1.15.7"}]}]

    def _rendered(self, ranges):
        out = osv_client._introduced_range(ranges)
        self.assertIsNotNone(out, "no range was rendered at all")
        assert out is not None
        return out

    def test_both_branches_survive(self):
        rendered = self._rendered(self.GO_2021_0068)
        self.assertIn("1.14.14", rendered)
        self.assertIn("1.15.7", rendered)
        self.assertIn("1.15.0-0", rendered)

    def test_the_range_does_not_contradict_the_first_patched_version(self):
        """These two fields sit next to each other in the same dict."""
        rendered = self._rendered(self.GO_2021_0068)
        first_patched = "1.14.14"
        self.assertIn(
            first_patched, rendered,
            f"the range {rendered!r} omits the version it was patched in")

    def test_a_single_branch_is_unchanged(self):
        self.assertEqual(
            osv_client._introduced_range(
                [{"events": [{"introduced": "1.0"}, {"fixed": "2.0"}]}]),
            ">= 1.0, < 2.0")

    def test_introduced_zero_is_still_not_rendered_as_a_bound(self):
        self.assertEqual(
            osv_client._introduced_range(
                [{"events": [{"introduced": "0"}, {"fixed": "2.0"}]}]),
            "< 2.0")

    def test_a_branch_left_open_is_still_reported(self):
        """No `fixed` event means it is still vulnerable, which must not
        read as "not affected"."""
        self.assertEqual(
            osv_client._introduced_range([{"events": [{"introduced": "3.0"}]}]),
            ">= 3.0")

    def test_last_affected_closes_a_branch(self):
        rendered = self._rendered(
            [{"events": [{"introduced": "1.0"}, {"last_affected": "1.9"}]}])
        self.assertEqual(rendered, ">= 1.0")


# ---------------------------------------------------------------------------
# Download
# ---------------------------------------------------------------------------

class TestDownload(unittest.TestCase):
    """_download streams OSV's all.zip into the temp file it is handed."""

    @staticmethod
    def _response(*reads: object) -> mock.MagicMock:
        """A streamed response: each read() returns (or raises) the next item."""
        response = mock.MagicMock()
        response.read.side_effect = list(reads)
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        return response

    def test_the_body_lands_in_dest_from_a_percent_encoded_url(self):
        """Several OSV ecosystem names contain a space ("GitHub Actions").
        Interpolated raw, http.client rejects the request path outright, so
        the `actions` ecosystem the UI offers could never be fetched."""
        payload = make_osv_zip([OSV_NATIVE])
        urls: list[str] = []

        def urlopen(req, timeout=None):
            urls.append(req.full_url)
            return self._response(payload, b"")

        dest = io.BytesIO()
        with mock.patch("modules.osv_client.urllib.request.urlopen", side_effect=urlopen):
            size = osv_client._download(osv_client.ECOSYSTEM_MAP["actions"], dest)
        self.assertEqual((size, dest.getvalue()), (len(payload), payload))
        self.assertIn("GitHub%20Actions", urls[0])
        self.assertNotIn(" ", urls[0])

    def test_an_endless_response_is_cut_off_at_the_cap(self):
        """The cap is what stops a response that never ends from filling the
        disk; no Content-Length check would catch one. Writing the original
        test is how the loop was found to run away against a mock whose
        read() never returns b"" -- it wrote 119 MB before it was killed.

        So this stream is endless only as far as the cap matters: past four
        times the cap it raises instead, and with the cap gone the test fails
        in milliseconds rather than eating memory until the runner dies."""
        cap = 1 << 20
        served = [0]

        def read(_size: int) -> bytes:
            served[0] += 65536
            if served[0] > 4 * cap:
                raise AssertionError("the download read 4x past its cap")
            return b"x" * 65536

        response = mock.MagicMock()
        response.read.side_effect = read
        response.__enter__.return_value = response
        response.__exit__.return_value = False
        dest = io.BytesIO()
        with mock.patch.object(osv_client, "MAX_BULK_BYTES", cap), \
             mock.patch("modules.osv_client.urllib.request.urlopen", return_value=response), \
             self.assertRaises(osv_client.OsvError) as caught:
            osv_client._download("Go", dest)
        self.assertIn("exceeded", str(caught.exception))
        self.assertLessEqual(len(dest.getvalue()), cap)

    def test_a_retry_after_a_partial_body_starts_the_file_over(self):
        """Both attempts write into the same file. The partial body is longer
        than the real one, so a retry that only rewound -- or only truncated
        -- leaves its tail behind and corrupts the archive."""
        payload = make_osv_zip([OSV_NATIVE])
        attempts = [self._response(b"x" * (len(payload) + 100), OSError("connection reset")),
                    self._response(payload, b"")]
        dest = io.BytesIO()
        with mock.patch.object(osv_client.http_retry, "with_retries", _no_sleep_retries), \
             mock.patch("modules.osv_client.urllib.request.urlopen", side_effect=attempts):
            size = osv_client._download("Go", dest)
        self.assertEqual((size, dest.getvalue()), (len(payload), payload))

    def test_a_network_failure_is_retried_then_reported_as_an_osv_error(self):
        """OsvError is what search_service degrades on; a raw OSError would
        500 the whole search instead of dropping OSV."""
        with mock.patch.object(osv_client.http_retry, "with_retries", _no_sleep_retries), \
             mock.patch("modules.osv_client.urllib.request.urlopen",
                        side_effect=OSError("connection reset")) as urlopen, \
             self.assertRaises(osv_client.OsvError):
            osv_client._download("Go", io.BytesIO())
        self.assertEqual(urlopen.call_count, 2)


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------

class TestIngest(_OsvDbCase):
    def test_each_record_becomes_one_row_carrying_its_search_columns(self):
        """The CWE path reads `cwes`, the native path `native` and `keywords`,
        and every result is decoded from `payload`. Each is computed once, at
        ingest, so each has to be right there: no query recomputes it."""
        tagged = _osv("GO-2026-0001", cwes=("CWE-79", "cwe-89"))
        native = _osv("GO-2026-0002", summary="Missing authorization on the admin route")
        export = make_osv_zip([tagged, native])
        state = self.ingest(export)

        self.assertEqual((state.record_count, state.skipped_count, state.source_bytes),
                         (2, 0, len(export)))
        self.assertEqual(state.keyword_fingerprint, osv_client.keyword_fingerprint())
        ingest = _ingest_row()
        self.assertEqual((ingest["record_count"], ingest["skipped_count"]), (2, 0))
        rows = _stored()
        self.assertEqual(sorted(rows), ["GO-2026-0001", "GO-2026-0002"])
        self.assertEqual(rows["GO-2026-0001"]["cwes"], ["79", "89"])
        self.assertFalse(rows["GO-2026-0001"]["native"])
        self.assertEqual(rows["GO-2026-0001"]["keywords"], [])
        self.assertTrue(rows["GO-2026-0002"]["native"])
        self.assertIn("authoriz", rows["GO-2026-0002"]["keywords"])
        self.assertEqual(
            rows["GO-2026-0002"]["keywords"],
            _naive_tags(osv_client.keyword_universe(),
                        "missing authorization on the admin route d"))
        for raw in (tagged, native):
            with self.subTest(record=raw["id"]):
                self.assertEqual(rows[raw["id"]]["published"], raw["published"])
                self.assertEqual(_decoded(rows[raw["id"]], ingest),
                                 osv_client.normalize_osv(raw))

    def test_unusable_oversized_and_duplicate_members_are_skipped_and_counted(self):
        """One wrong-shaped record must not make a 230k-record export
        all-or-nothing, an oversized member must not be inflated at all, and
        every skip is counted rather than lost in silence. The oversized
        member is a VALID advisory: were it malformed, the per-record handler
        would skip it anyway and the size bound could go unnoticed."""
        export = _zip({
            "GO-2026-0001.json": _osv("GO-2026-0001", summary="first copy"),
            "array.json": ["not", "a", "record"],
            "broken.json": "{not json",
            "no-id.json": {"affected": []},
            "duplicate.json": _osv("GO-2026-0001", summary="second copy"),
            "huge.json": _osv("GO-2026-0003", summary="x" * 4096),
            "GO-2026-0002.json": _osv("GO-2026-0002"),
            "README.txt": "not a member the ingest reads",
        })
        with mock.patch.object(osv_client, "MAX_MEMBER_BYTES", 2048), \
             self.assertLogs("modules.osv_client", level="INFO") as logs:
            state = self.ingest(export)
        self.assertEqual((state.record_count, state.skipped_count), (2, 5))
        rows = _stored()
        self.assertEqual(sorted(rows), ["GO-2026-0001", "GO-2026-0002"])
        self.assertEqual(_decoded(rows["GO-2026-0001"], _ingest_row())["summary"], "first copy")
        self.assertTrue(any("skipped 5 unusable record(s) of 7" in line
                            for line in logs.output), logs.output)

    def test_a_lone_surrogate_is_indexed_losslessly(self):
        """Half an emoji ("\\ud83d") is valid JSON and a valid Python str,
        but has no UTF-8 form: one such record raised UnicodeEncodeError out
        of the encoder and left the entire export unindexed. With two
        records, both are also sampled into the compression dictionary."""
        odd = _osv("GO-2026-0001", cwes=("CWE-79",), summary="half \ud83d an emoji")
        state = self.ingest(_zip({"odd.json": odd,
                                  "plain.json": _osv("GO-2026-0002", cwes=("CWE-79",))}))
        self.assertEqual((state.record_count, state.skipped_count), (2, 0))
        found = {record["osv_id"]: record for record in osv_client.fetch_osv("go", ["79"])}
        self.assertEqual(found["GO-2026-0001"], osv_client.normalize_osv(odd))

    def test_a_value_no_text_column_can_hold_skips_only_its_record(self):
        """A NUL in an id, a date or a CWE failed the COPY, and with it every
        row of the export: 0 records indexed for one bad one. Such a record
        is skipped and counted like any other unusable one; a NUL in the
        record's text is stored, inside the compressed payload."""
        export = _zip({
            "nul-id.json": _osv("GO-2026-0001\x00"),
            "nul-date.json": _osv("GO-2026-0002", "2026-01-01\x00"),
            "nul-cwe.json": _osv("GO-2026-0003", cwes=("CWE-79\x00",)),
            "surrogate-id.json": _osv("GO-2026-\ud83d"),
            "fine.json": _osv("GO-2026-0005", cwes=("CWE-79",), details="NUL \x00 in text"),
        })
        state = self.ingest(export)
        self.assertEqual((state.record_count, state.skipped_count), (1, 4))
        rows = _stored()
        self.assertEqual(sorted(rows), ["GO-2026-0005"])
        self.assertEqual(_decoded(rows["GO-2026-0005"], _ingest_row())["description"],
                         "NUL \x00 in text")

    def test_the_ingest_runs_without_the_statement_timeout(self):
        """Every session gets a 30 s statement timeout (migration 3), and
        npm's COPY alone takes ~35 s; the advisory lock may also queue behind
        another process's ingest for longer than the session's 10 s."""
        db.close()      # sessions opened after migration 3 carry its defaults
        seen: list[tuple[str, str]] = []
        real_read_state = osv_client._read_state

        def recording(conn: db.Connection, ecosystem: str):
            row = conn.execute("SELECT current_setting('statement_timeout') AS s,"
                               "       current_setting('lock_timeout') AS l").fetchone()
            assert row is not None
            seen.append((row["s"], row["l"]))
            return real_read_state(conn, ecosystem)

        with mock.patch.object(osv_client, "_read_state", recording):
            self.ingest([_osv("GO-2026-0001")])
        self.assertTrue(seen, "the ingest never read its state inside the transaction")
        self.assertEqual(set(seen), {("0", db.LONG_LOCK_TIMEOUT)})

    def test_a_download_that_is_not_a_zip_leaves_the_index_untouched(self):
        """A half-written or error-page download must never replace an index
        that still works."""
        self.ingest([_osv("GO-2026-0001", cwes=("CWE-79",))])
        rows, ingest = _stored(), _ingest_row()
        with _serving(b"<html>503 Service Unavailable</html>"), \
             self.assertRaises(osv_client.OsvError):
            osv_client.ingest_ecosystem("go", force=True)
        self.assertEqual(_stored(), rows)
        self.assertEqual(_ingest_row(), ingest)

    def test_a_refresh_writes_only_changed_rows_and_deletes_vanished_ones(self):
        """A diff, not a replace: rewriting all 230k of npm's rows on every
        refresh left as many dead tuples behind. An untouched row keeps the
        xmin of the ingest that first wrote it."""
        kept = _osv("GO-2026-0001", cwes=("CWE-79",))
        changed = _osv("GO-2026-0002", cwes=("CWE-79",), summary="before")
        vanished = _osv("GO-2026-0003", cwes=("CWE-79",))
        self.ingest([kept, changed, vanished])
        first = _stored()

        added = _osv("GO-2026-0004", cwes=("CWE-79",))
        state = self.ingest([kept, dict(changed, summary="after"), added], force=True)

        second = _stored()
        self.assertEqual(state.record_count, 3)
        self.assertEqual(sorted(second), ["GO-2026-0001", "GO-2026-0002", "GO-2026-0004"])
        self.assertEqual(second["GO-2026-0001"]["xmin"], first["GO-2026-0001"]["xmin"],
                         "an unchanged row was rewritten")
        self.assertNotEqual(second["GO-2026-0002"]["xmin"], first["GO-2026-0002"]["xmin"])
        self.assertNotEqual(second["GO-2026-0002"]["content_hash"],
                            first["GO-2026-0002"]["content_hash"])
        self.assertEqual(_decoded(second["GO-2026-0002"], _ingest_row())["summary"], "after")

    def test_the_dictionary_survives_a_refresh_and_is_rebuilt_on_request(self):
        """A new dictionary changes every payload's bytes and forces a full
        rewrite, so a refresh keeps the old one; rebuild_dictionary is the
        deliberate full rewrite, and seeded, so one export yields one
        dictionary. The query before the rebuild warms the reader's
        dictionary cache, which the rebuilt rows must not be decoded with."""
        first_export = [_osv("GO-2026-0001", cwes=("CWE-79",), summary="first")]
        second_export = [*first_export,
                         _osv("GO-2026-0002", cwes=("CWE-79",),
                              summary="an advisory the first export never had " * 4)]

        self.ingest(first_export)
        original = bytes(_ingest_row()["compression_dict"])
        self.assertEqual(_ids(osv_client.fetch_osv("go", ["79"])), ["GO-2026-0001"])

        self.ingest(second_export, force=True)
        self.assertEqual(bytes(_ingest_row()["compression_dict"]), original)
        before_rebuild = _stored()

        self.ingest(second_export, force=True, rebuild_dictionary=True)
        rebuilt = bytes(_ingest_row()["compression_dict"])
        self.assertNotEqual(rebuilt, original)
        after = _stored()
        self.assertTrue(all(after[i]["xmin"] != before_rebuild[i]["xmin"] for i in after),
                        "rows encoded against the replaced dictionary survived it")
        self.assertEqual(_summaries(osv_client.fetch_osv("go", ["79"])),
                         [record["summary"] for record in second_export])

        self.ingest(second_export, force=True, rebuild_dictionary=True)
        self.assertEqual(bytes(_ingest_row()["compression_dict"]), rebuilt)

    def test_an_ingest_that_waited_on_another_one_is_a_no_op(self):
        """Two processes ingesting one ecosystem serialise on the advisory
        lock, and the one that waited finds a fresh ingest under it and
        writes nothing. Without the lock the two interleave; without the
        re-check the loser rewrites the index from its own download."""
        exports = {"first": [_osv("GO-2026-0001")], "second": [_osv("GO-2026-0002")]}
        inside = threading.Event()
        release = threading.Event()
        real_build = osv_client._build_dictionary
        results: dict[str, Any] = {}

        def fake_download(osv_eco: str, dest: IO[bytes], timeout: int = 120) -> int:
            data = make_osv_zip(exports[threading.current_thread().name])
            dest.write(data)
            return len(data)

        def build_holding_the_lock(zf, names):
            # Runs under the advisory lock: the first ingest parks here.
            if threading.current_thread().name == "first":
                inside.set()
                release.wait(10)
            return real_build(zf, names)

        def run() -> None:
            name = threading.current_thread().name
            try:
                results[name] = osv_client.ingest_ecosystem("go")
            except Exception as e:  # asserted below, not lost in the thread
                results[name] = e

        with mock.patch.object(osv_client, "_download", fake_download), \
             mock.patch.object(osv_client, "_build_dictionary", build_holding_the_lock):
            first = threading.Thread(target=run, name="first")
            second = threading.Thread(target=run, name="second")
            first.start()
            self.assertTrue(inside.wait(10), "the first ingest never reached its write")
            second.start()
            _wait_until_blocked(second)
            release.set()
            first.join(30)
            second.join(30)

        self.assertIsInstance(results.get("first"), osv_client.IngestState, results)
        self.assertEqual(results.get("second"), results["first"],
                         "the ingest that waited did not return the one it waited on")
        self.assertEqual(sorted(_stored()), ["GO-2026-0001"])


# ---------------------------------------------------------------------------
# Freshness
# ---------------------------------------------------------------------------

class TestFreshness(_OsvDbCase):
    def test_a_fresh_index_answers_without_a_download_and_a_stale_one_refreshes_first(self):
        """DEFAULT_MAX_AGE is the contract: at most one ingest per ecosystem
        a day, and no query answered from an older index while a refresh is
        possible."""
        self.ingest([_osv("GO-2026-0001", cwes=("CWE-79",))])
        with _serving([_osv("GO-2026-0002", cwes=("CWE-79",))]) as fetched:
            self.assertEqual(_ids(osv_client.fetch_osv("go", ["79"])), ["GO-2026-0001"])
            self.assertEqual(fetched, [])
            self.age(osv_client.DEFAULT_MAX_AGE + 60)
            self.assertEqual(_ids(osv_client.fetch_osv("go", ["79"])), ["GO-2026-0002"])
            self.assertEqual(fetched, ["Go"])

    def test_a_changed_keyword_list_makes_the_index_stale(self):
        """`keywords` was computed from the keyword list in force at ingest;
        a code change to that list must re-tag, not answer from the old
        tags. The fingerprint is folded into each row's content hash, so
        every row is rewritten although no record changed."""
        export = [_osv("GO-2026-0001", summary="missing authorization")]
        self.ingest(export)
        before = _stored()
        with mock.patch.object(osv_client, "keyword_fingerprint", return_value="f" * 32), \
             _serving(export) as fetched:
            self.assertEqual(_ids(osv_client.fetch_osv_native("go", ["bac"])),
                             ["GO-2026-0001"])
        self.assertEqual(fetched, ["Go"])
        self.assertEqual(_ingest_row()["keyword_fingerprint"], "f" * 32)
        self.assertNotEqual(_stored()["GO-2026-0001"]["xmin"], before["GO-2026-0001"]["xmin"])

    def test_concurrent_cold_queries_download_once(self):
        """On a cold index, N concurrent searches for one ecosystem each
        downloaded the 220 MB export. The per-ecosystem lock and the re-check
        under it leave one download and N answers."""
        fetched: list[str] = []
        data = make_osv_zip([_osv("GO-2026-0001", cwes=("CWE-79",))])
        barrier = threading.Barrier(8)
        answers: list[Any] = []

        def slow_download(osv_eco: str, dest: IO[bytes], timeout: int = 120) -> int:
            fetched.append(osv_eco)
            time.sleep(0.05)
            dest.write(data)
            return len(data)

        def search() -> None:
            barrier.wait()
            try:
                answers.append(_ids(osv_client.fetch_osv("go", ["79"])))
            except Exception as e:  # asserted below, not lost in the thread
                answers.append(e)

        with mock.patch.object(osv_client, "_download", slow_download):
            threads = [threading.Thread(target=search) for _ in range(8)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(30)
        self.assertEqual(answers, [["GO-2026-0001"]] * 8)
        self.assertEqual(fetched, ["Go"], f"downloaded {len(fetched)} times")

    def test_a_warm_index_never_takes_the_ingest_lock(self):
        """A search must not queue behind an ingest -- npm's takes minutes --
        when the index it needs is already fresh: the freshness check comes
        before the lock."""
        self.ingest([_osv("GO-2026-0001", cwes=("CWE-79",))])
        with mock.patch.object(osv_client, "_ingest_lock", return_value=_NeverEnter()):
            self.assertEqual(_ids(osv_client.fetch_osv("go", ["79"])), ["GO-2026-0001"])


class TestAFailedRefreshFallsBackToTheStaleIndex(_OsvDbCase):
    """A stale index beats no index: once it was a day old, a transient
    download failure used to drop OSV from the search entirely."""

    def setUp(self):
        super().setUp()
        self.ingest([_osv("GO-2026-0001", cwes=("CWE-79",)),
                     _osv("GO-2026-0002", summary="missing authorization")])
        self.age(osv_client.DEFAULT_MAX_AGE + 3600)

    def test_both_paths_answer_from_the_stale_index(self):
        with _failing(osv_client.OsvError("connection reset")), \
             self.assertLogs("modules.osv_client", level="WARNING") as logs:
            self.assertEqual(_ids(osv_client.fetch_osv("go", ["79"])), ["GO-2026-0001"])
            self.assertEqual(_ids(osv_client.fetch_osv_native("go", ["bac"])),
                             ["GO-2026-0002"])
        self.assertTrue(any("using the existing index" in line for line in logs.output),
                        logs.output)

    def test_an_explicit_refresh_still_reports_the_failure(self):
        """force_refresh is the user asking for fresh data; handing back the
        old index silently would be the same silence in a different place."""
        with _failing(osv_client.OsvError("connection reset")):
            with self.assertRaises(osv_client.OsvError):
                osv_client.fetch_osv("go", ["79"], force_refresh=True)
            with self.assertRaises(osv_client.OsvError):
                osv_client.fetch_osv_native("go", ["bac"], force_refresh=True)

    def test_the_native_path_refuses_tags_from_another_keyword_list(self):
        """Tags from a different keyword list would answer with wrong rows,
        not old ones. The CWE path reads no tags, so it still falls back."""
        _execute("UPDATE osv_ingests SET keyword_fingerprint = %s WHERE ecosystem = 'go'",
                 ("0" * 32,))
        osv_client._forget_state("go")
        with _failing(osv_client.OsvError("connection reset")), \
             self.assertLogs("modules.osv_client", level="WARNING"):
            with self.assertRaises(osv_client.OsvError):
                osv_client.fetch_osv_native("go", ["bac"])
            self.assertEqual(_ids(osv_client.fetch_osv("go", ["79"])), ["GO-2026-0001"])

    def test_no_index_at_all_reports_the_failure_as_an_osv_error(self):
        """search_service degrades per source on OsvError only; anything else
        escaping here would 500 the whole search instead of dropping OSV."""
        with _failing(RuntimeError("disk full")), self.assertRaises(osv_client.OsvError):
            osv_client.fetch_osv("npm", ["79"])


# ---------------------------------------------------------------------------
# Query
# ---------------------------------------------------------------------------

class TestQuery(_OsvDbCase):
    def test_a_cwe_matches_however_either_side_writes_it(self):
        """OSV writes "CWE-79", the taxonomy hands over "79", and a caller
        once passed an int, which raised AttributeError -- not an OsvError --
        and 500'd the search. All of them meet in normalize_cwe_id."""
        self.ingest([
            _osv("GO-2026-0001", "2026-01-02T00:00:00Z", cwes=("CWE-79",)),
            _osv("GO-2026-0002", "2026-01-01T00:00:00Z", cwes=("cwe-89",)),
            _osv("GO-2026-0003"),         # no CWE: never on this path
        ])
        for cwes, expected in (
            (["79"], ["GO-2026-0001"]),
            (["CWE-79"], ["GO-2026-0001"]),
            ([" cwe-89 "], ["GO-2026-0002"]),
            (cast("list[str]", [79]), ["GO-2026-0001"]),
            (["CWE-79", "89"], ["GO-2026-0001", "GO-2026-0002"]),
            (["862"], []),
            ([], []),
        ):
            with self.subTest(cwes=cwes):
                self.assertEqual(_ids(osv_client.fetch_osv("go", cwes)), expected)
        # The record itself comes back as OSV wrote it.
        self.assertEqual(osv_client.fetch_osv("go", ["79"])[0]["cwes"], ["CWE-79"])

    def test_results_are_newest_first_whatever_the_page_size(self):
        """Newest first by `published`, ties by id, an undated record last --
        and keyset pages neither skip nor repeat rows that share a timestamp
        across a page boundary."""
        tie = "2026-03-01T00:00:00Z"
        self.ingest([
            _osv("GO-2026-0004", tie, cwes=("CWE-79",)),
            _osv("GO-2026-0099", None, cwes=("CWE-79",)),
            _osv("GO-2026-0002", tie, cwes=("CWE-79",)),
            _osv("GO-2026-0010", "2026-04-01T00:00:00Z", cwes=("CWE-79",)),
            _osv("GO-2026-0003", tie, cwes=("CWE-79",)),
            _osv("GO-2026-0001", tie, cwes=("CWE-79",)),
            _osv("GO-2026-0005", "2025-12-31T00:00:00Z", cwes=("CWE-79",)),
        ])
        expected = ["GO-2026-0010", "GO-2026-0001", "GO-2026-0002", "GO-2026-0003",
                    "GO-2026-0004", "GO-2026-0005", "GO-2026-0099"]
        for page_size in (500, 2, 1):
            with self.subTest(page_size=page_size), \
                 mock.patch.object(osv_client, "_PAGE_SIZE", page_size):
                self.assertEqual(_ids(osv_client.fetch_osv("go", ["79"])), expected)

    def test_max_results_truncates_across_a_page_boundary_and_stops_decoding(self):
        """Decoding is the expensive step: it stops as soon as max_results
        rows have passed, not at the end of the page or of the table."""
        self.ingest([_osv(f"GO-2026-000{day}", f"2026-01-0{day}T00:00:00Z", cwes=("CWE-79",))
                     for day in range(1, 6)])
        with mock.patch.object(osv_client, "_PAGE_SIZE", 2), \
             mock.patch.object(osv_client, "_decompress",
                               wraps=osv_client._decompress) as decompress:
            out = osv_client.fetch_osv("go", ["79"], max_results=3)
            self.assertEqual(_ids(out), ["GO-2026-0005", "GO-2026-0004", "GO-2026-0003"])
            self.assertEqual(decompress.call_count, 3)
            self.assertEqual(osv_client.fetch_osv("go", ["79"], max_results=0), [])

    def test_the_common_filters_run_before_truncation(self):
        """Truncating first would return fewer matches than exist -- here
        none, since the two newest pages hold no high-severity record."""
        self.ingest([_osv(f"GO-2026-000{day}", f"2026-01-0{day}T00:00:00Z", cwes=("CWE-79",),
                          severity="LOW" if day > 2 else "HIGH")
                     for day in range(1, 7)])
        with mock.patch.object(osv_client, "_PAGE_SIZE", 2):
            out = osv_client.fetch_osv("go", ["79"], severity="high", max_results=2)
        self.assertEqual(_ids(out), ["GO-2026-0002", "GO-2026-0001"])

    def test_the_common_filters_mean_what_they_mean_for_every_source(self):
        """query_filters is the one vocabulary every source is filtered with;
        OSV applies it to the decoded record, not a SQL look-alike of it."""
        low = dict(
            OSV_GHSA, id="GHSA-low1-low1-low1", aliases=["CVE-2026-99999"],
            database_specific={"cwe_ids": ["CWE-863"], "severity": "LOW"},
            affected=[{"package": {"ecosystem": "Go", "name": "github.com/other/pkg"},
                       "ranges": []}])
        self.ingest([OSV_GHSA, low])
        critical = ["GHSA-xr65-5cpm-g36x"]
        both = ["GHSA-low1-low1-low1", "GHSA-xr65-5cpm-g36x"]
        for label, affects, severity, published, expected in (
            ("severity", None, "critical", None, critical),
            ("severity any", None, "any", None, both),
            ("published in range", None, None, ">=2026-01-01", both),
            ("published out of range", None, None, ">=2099-01-01", []),
            ("affects ignores case", "GITHUB.COM/RANCHER/FLEET", None, None, critical),
            ("affects is exact, not a substring", "RANCHER/Fleet", None, None, []),
            ("affects names no package", "no-such-package", None, None, []),
        ):
            with self.subTest(label):
                out = osv_client.fetch_osv("go", ["863"], affects=affects,
                                           severity=severity, published=published)
                self.assertEqual(_ids(out), expected)


class TestNativePath(_OsvDbCase):
    """fetch_osv_native returns what CWE filtering can never reach: records
    neither GHSA-sourced nor CWE-tagged, narrowed by bug-class keywords."""

    RECORDS = [
        _osv("GHSA-aaaa-bbbb-cccc", "2026-01-07T00:00:00Z", summary="missing authorization"),
        # Lowercase: _GHSA_RE is case-insensitive, so this IS GHSA-sourced. A
        # case-sensitive check returned it from both paths and queued it for
        # an AI classification it did not need.
        _osv("ghsa-dddd-eeee-ffff", "2026-01-06T00:00:00Z", summary="missing authorization"),
        _osv("GO-2026-0001", "2026-01-05T00:00:00Z", summary="missing authorization",
             aliases=("GHSA-gggg-hhhh-iiii",)),
        _osv("GO-2026-0002", "2026-01-04T00:00:00Z", summary="missing authorization",
             cwes=("CWE-862",)),
        _osv("GO-2026-0003", "2026-01-03T00:00:00Z", severity="HIGH",
             summary="missing authorization on the admin route"),
        _osv("PYSEC-2026-1", "2026-01-02T00:00:00Z",
             summary="server-side request forgery in the fetcher"),
        _osv("GO-2026-0004", "2026-01-01T00:00:00Z",
             summary="denial of service via large input"),
    ]

    def setUp(self):
        super().setUp()
        self.ingest(self.RECORDS)

    def test_an_empty_keyword_list_returns_every_native_record_and_nothing_else(self):
        out = osv_client.fetch_osv_native("go", [])
        self.assertEqual(_ids(out), ["GO-2026-0003", "PYSEC-2026-1", "GO-2026-0004"])
        self.assertTrue(all(record["native"] is True for record in out))

    def test_keywords_narrow_the_pool_to_records_whose_text_carries_one(self):
        for categories, expected in (
            (["bac"], ["GO-2026-0003"]),
            (["cwe:918"], ["PYSEC-2026-1"]),
            (["bac", "cwe:918"], ["GO-2026-0003", "PYSEC-2026-1"]),
        ):
            with self.subTest(categories=categories):
                self.assertEqual(_ids(osv_client.fetch_osv_native("go", categories)), expected)

    def test_the_common_filters_apply_to_native_records_too(self):
        self.assertEqual(
            _ids(osv_client.fetch_osv_native("go", ["bac"], affects="EXAMPLE.COM/P",
                                             severity="high", published=">=2026-01-03")),
            ["GO-2026-0003"])
        self.assertEqual(osv_client.fetch_osv_native("go", ["bac"], severity="low"), [])
        self.assertEqual(osv_client.fetch_osv_native("go", ["bac"], published=">=2026-01-04"),
                         [])
        self.assertEqual(osv_client.fetch_osv_native("go", ["bac"], affects="example.com"), [])


class TestRequestsRefusedBeforeAnyWork(unittest.TestCase):
    """A plain TestCase, with no database: a refusal that reached for one
    would raise DatabaseNotConfigured here rather than pass."""

    def test_any_and_unsupported_ecosystems_are_osv_errors(self):
        """'any' cannot be answered from per-ecosystem exports, and OsvError
        is what search_service degrades on."""
        calls = {
            "fetch_osv": lambda eco: osv_client.fetch_osv(eco, ["79"]),
            "fetch_osv_native": lambda eco: osv_client.fetch_osv_native(eco, ["bac"]),
            "ingest_ecosystem": lambda eco: osv_client.ingest_ecosystem(eco),
        }
        with mock.patch.object(osv_client, "_download") as download:
            for name, call in calls.items():
                for ecosystem in ("any", "", "cobol"):
                    with self.subTest(call=name, ecosystem=ecosystem), \
                         self.assertRaises(osv_client.OsvError):
                        call(ecosystem)
        download.assert_not_called()

    def test_a_keyword_outside_the_index_is_refused(self):
        """The stored tags only ever looked for the universe's keywords, so a
        keyword outside it would match nothing, silently."""
        osv_client.keyword_universe()   # memoised before category_keywords is patched
        with mock.patch.object(osv_client, "category_keywords",
                               return_value=["a-keyword-nobody-indexed"]), \
             mock.patch.object(osv_client, "_download") as download, \
             self.assertRaises(osv_client.OsvError) as caught:
            osv_client.fetch_osv_native("go", ["bac"])
        self.assertIn("a-keyword-nobody-indexed", str(caught.exception))
        download.assert_not_called()


# ---------------------------------------------------------------------------
# Keyword tagger
# ---------------------------------------------------------------------------

class TestKeywordTagger(unittest.TestCase):
    """Tags are computed once, at ingest, so the trie tagger must equal the
    naive `{k for k in universe if k in text}` the native filter always
    meant: any difference is a record silently missing from the AI pool."""

    def assertSameAsNaive(self, universe: tuple[str, ...], texts) -> None:
        tagger = osv_client._KeywordTagger(universe)
        for text in texts:
            self.assertEqual(tagger.tags(text), _naive_tags(universe, text), f"text={text!r}")

    def test_overlaps_prefixes_and_regex_metacharacters(self):
        universe = (
            "a", "ab", "abc", "abcd", "bc", "bcd", "cd",   # nested prefixes, overlaps
            "aa", "aaa",                                   # self-overlapping
            "a.b", "a+", "a*", "(x)", "[y]", "x|y", "\\d", "^z", "z$", "?", "{2}",
        )
        texts = ("", "abcd", "xabcdx", "aaaa", "bcab", "a.b", "axb", "aa+", "a*", "(x)",
                 "x", "x|y", "y", "\\d", "1", "^z$", "z", "?{2}", "[y]", "dcba")
        self.assertSameAsNaive(universe, texts)

    def test_random_universes_over_a_hostile_alphabet(self):
        rng = random.Random(20261210)
        alphabet = "ab.*("
        for _ in range(300):
            universe = tuple(sorted({
                "".join(rng.choices(alphabet, k=rng.randint(1, 4)))
                for _ in range(rng.randint(1, 10))}))
            self.assertSameAsNaive(
                universe, ["".join(rng.choices(alphabet, k=rng.randint(0, 30)))])

    def test_the_real_keyword_universe(self):
        universe = osv_client.keyword_universe()
        rng = random.Random(7)
        texts = ["missing authorization lets a tenant escalate privileges via idor",
                 "server-side request forgery (ssrf) and stored xss in the admin ui"]
        texts += [" ".join(rng.sample(universe, 6)) for _ in range(20)]
        # Truncated keywords run together: prefixes and overlaps of real ones.
        texts += ["".join(word[:rng.randint(1, len(word))] for word in rng.sample(universe, 8))
                  for _ in range(20)]
        tagger = osv_client._tagger()
        for text in texts:
            self.assertEqual(tagger.tags(text), _naive_tags(universe, text), f"text={text!r}")


# ---------------------------------------------------------------------------
# Reader consistency
# ---------------------------------------------------------------------------

class TestTheDictionaryCacheIsKeyedByContent(unittest.TestCase):
    """Payloads decode only against the dictionary that compressed them. The
    reader's cache is keyed by (ecosystem, md5 of the dictionary) -- the
    digest each page reads in the same statement as its rows -- so a rebuilt
    dictionary is a miss, never a stale hit, and one replaced since the page
    was read comes back as None rather than as the wrong bytes."""

    NEW = hashlib.md5(b"new", usedforsecurity=False).hexdigest()

    def setUp(self):
        with osv_client._DICTS_GUARD:
            osv_client._DICTS.clear()

    def tearDown(self):
        with osv_client._DICTS_GUARD:
            osv_client._DICTS.clear()

    @staticmethod
    def _conn(stored: bytes | None) -> mock.MagicMock:
        conn = mock.MagicMock()
        conn.execute.return_value.fetchone.return_value = (
            None if stored is None else {"compression_dict": stored})
        return conn

    def test_a_hit_costs_no_round_trip_and_a_miss_evicts_only_its_ecosystem(self):
        osv_client._DICTS.update({("go", "old-digest"): b"old", ("npm", "npm-digest"): b"npm"})
        conn = self._conn(b"new")
        self.assertEqual(osv_client._dictionary(conn, "go", "old-digest"), b"old")
        conn.execute.assert_not_called()
        self.assertEqual(osv_client._dictionary(conn, "go", self.NEW), b"new")
        self.assertEqual(osv_client._DICTS,
                         {("go", self.NEW): b"new", ("npm", "npm-digest"): b"npm"})

    def test_a_dictionary_replaced_since_the_page_was_read_is_none(self):
        for stored in (b"rebuilt since", None):
            with self.subTest(stored=stored):
                self.assertIsNone(osv_client._dictionary(self._conn(stored), "go", self.NEW))
                self.assertEqual(osv_client._DICTS, {})


class TestAReadAcrossAnIngest(_OsvDbCase):
    """Each page is one autocommit statement that returns the md5 of the
    dictionary its payloads were compressed with, read in the same snapshot
    as the rows. An ingest committing mid-read can change what later pages
    hold, but never pair a payload with the wrong dictionary."""

    OLD = [_osv(f"GO-2026-000{day}", f"2026-01-0{day}T00:00:00Z", cwes=("CWE-79",),
                summary=f"old {day}") for day in range(1, 5)]
    NEW = [dict(record, summary=f"rewritten {record['id']} " * 8) for record in OLD]
    NEWER = [dict(record, summary=f"rewritten again {record['id']} " * 8) for record in OLD]

    def setUp(self):
        super().setUp()
        self.ingest(self.OLD)

    def rebuild(self, export: list[dict[str, Any]]) -> osv_client.IngestState:
        return self.ingest(export, force=True, rebuild_dictionary=True)

    def test_a_rebuild_between_pages_is_decoded_with_its_own_dictionary(self):
        """Page one was read before the rebuild and the rest after it; each
        decodes against the dictionary of its own snapshot. Cached by
        ecosystem alone, page two would decode with the old dictionary."""
        real_decompress = osv_client._decompress
        rebuilt: list[osv_client.IngestState] = []

        def decompress_then_rebuild(payload: bytes, zdict: bytes) -> dict:
            if not rebuilt:
                rebuilt.append(self.rebuild(self.NEW))
            return real_decompress(payload, zdict)

        with mock.patch.object(osv_client, "_PAGE_SIZE", 1), \
             mock.patch.object(osv_client, "_decompress", decompress_then_rebuild):
            out = osv_client.fetch_osv("go", ["79"])
        self.assertEqual(len(rebuilt), 1, "the rebuild never ran mid-read")
        self.assertEqual(_summaries(out),
                         ["old 4", *(record["summary"] for record in reversed(self.NEW[:3]))])

    def test_a_rebuild_between_a_page_and_its_dictionary_rereads_the_page(self):
        """The page carries the old digest while the stored dictionary is
        already the new one: the mismatch is refused and the page read
        again, now from the rebuilt rows."""
        real_dictionary = osv_client._dictionary
        looked_up: list[bytes | None] = []

        def rebuild_then_look_up(conn, ecosystem: str, digest: str) -> bytes | None:
            if not looked_up:
                self.rebuild(self.NEW)
            looked_up.append(real_dictionary(conn, ecosystem, digest))
            return looked_up[-1]

        with mock.patch.object(osv_client, "_dictionary", rebuild_then_look_up):
            out = osv_client.fetch_osv("go", ["79"])
        self.assertEqual(len(looked_up), 2)
        self.assertIsNone(looked_up[0])
        self.assertEqual(_summaries(out), [record["summary"] for record in reversed(self.NEW)])

    def test_a_record_moved_older_between_pages_is_returned_once(self):
        """Pages are separate snapshots. A refresh committing between two of
        them can move a record's `published` older than the keyset cursor,
        and the next pages then hand it back a second time -- a duplicate
        row in the results and a second AI classification of it."""
        moved: list[str] = []
        real_dictionary = osv_client._dictionary

        def refresh_after_the_first_page(conn, ecosystem: str, digest: str) -> bytes | None:
            if not moved:
                # The newest record, already returned on page one, now sorts last.
                _execute("UPDATE osv_records SET published = '2025-01-01T00:00:00Z'"
                         " WHERE ecosystem = 'go' AND osv_id = 'GO-2026-0004'")
                moved.append("GO-2026-0004")
            return real_dictionary(conn, ecosystem, digest)

        with mock.patch.object(osv_client, "_PAGE_SIZE", 2), \
             mock.patch.object(osv_client, "_dictionary", refresh_after_the_first_page):
            out = osv_client.fetch_osv("go", ["79"])
        self.assertEqual(moved, ["GO-2026-0004"], "the refresh never ran mid-read")
        self.assertEqual(_ids(out), ["GO-2026-0004", "GO-2026-0003",
                                     "GO-2026-0002", "GO-2026-0001"])

    def test_a_dictionary_that_keeps_changing_is_an_osv_error(self):
        """One re-read, not a loop: a second mismatch is reported, and as an
        OsvError, so the search drops OSV instead of failing."""
        real_dictionary = osv_client._dictionary
        exports = iter([self.NEW, self.NEWER])

        def rebuild_every_time(conn, ecosystem: str, digest: str) -> bytes | None:
            self.rebuild(next(exports))
            return real_dictionary(conn, ecosystem, digest)

        with mock.patch.object(osv_client, "_dictionary", rebuild_every_time), \
             self.assertRaises(osv_client.OsvError):
            osv_client.fetch_osv("go", ["79"])


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------

class TestCacheStatus(_OsvDbCase):
    def test_it_lists_indexed_ecosystems_in_ecosystem_map_order(self):
        """/api/meta renders this on every healthcheck, and the UI reads
        exactly these four keys, in the order its ecosystem picker lists."""
        self.assertEqual(osv_client.cache_status(), [])
        self.ingest([_osv("GO-2026-0001")], ecosystem="npm")
        export = make_osv_zip([_osv("GO-2026-0001"), _osv("GO-2026-0002")])
        self.ingest(export, ecosystem="go")
        _execute("UPDATE osv_ingests SET source_bytes = 2500000, ingested_at = %s"
                 " WHERE ecosystem = 'npm'", (time.time() - 36 * 3600,))
        self.assertEqual(osv_client.cache_status(), [
            {"ecosystem": "go", "size_mb": round(len(export) / 1e6, 1),
             "age_hours": 0.0, "records": 2},
            {"ecosystem": "npm", "size_mb": 2.5, "age_hours": 36.0, "records": 1},
        ])


if __name__ == "__main__":
    unittest.main(verbosity=2)
