"""Tests for cache: advisories and AI verdicts in PostgreSQL.

The jobs half of modules/cache.py is tested in test_jobs.py, next to the
runner that writes those rows.
"""

import contextlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import json
import unittest
from typing import Any
from unittest import mock

import psycopg

from modules import cache, db
from modules import ghsa_client as ghsa
from pgtest import PgTestCase
from samples import SAMPLE


@contextlib.contextmanager
def _statements_touching(table: str):
    """Collect every statement sent to the server that mentions *table*.

    Cursor.execute is where conn.execute ends up too, so this counts what
    actually crosses the wire rather than how many connections were taken.
    """
    seen: list[str] = []
    # Any: execute is overloaded (str, sql.Composable, Template), and this
    # passes through whatever the caller sent.
    real_execute: Any = psycopg.Cursor.execute

    def recording(cur, query, *args, **kwargs):
        text = query if isinstance(query, str) else str(query)
        if table in text:
            seen.append(text)
        return real_execute(cur, query, *args, **kwargs)

    with mock.patch.object(psycopg.Cursor, "execute", recording):
        yield seen


VERDICT = {"is_match": True, "confidence": 0.9, "vuln_type": "BOLA", "reason": "r"}


class TestAdvisories(PgTestCase, unittest.TestCase):
    def test_upsert_and_read_back(self):
        n = ghsa.normalize(SAMPLE)
        cache.upsert_advisories([n])
        self.assertEqual(cache.count_advisories(), 1)
        self.assertEqual(cache.get_advisories([n["advisory_id"]]), {n["advisory_id"]: n})

    def test_a_second_upsert_replaces_the_row_and_its_columns(self):
        """cve_id and severity are columns operators query by hand; an upsert
        that refreshed only the JSON would leave them describing the old record."""
        n = ghsa.normalize(SAMPLE)
        cache.upsert_advisories([n])
        cache.upsert_advisories([{**n, "severity": "critical"}])
        self.assertEqual(cache.count_advisories(), 1)
        with db.connection() as conn:
            row = conn.execute("SELECT severity, data FROM advisories").fetchone()
        assert row is not None
        self.assertEqual(row["severity"], "critical")
        self.assertEqual(row["data"]["severity"], "critical")

    def test_records_without_an_id_are_skipped(self):
        cache.upsert_advisories(
            [{"cve_id": "CVE-2026-1", "severity": "high"},
             {"advisory_id": "GHSA-okok", "cve_id": "CVE-2026-2", "severity": "low"}])
        self.assertEqual(cache.count_advisories(), 1)
        self.assertEqual(set(cache.get_advisories(["GHSA-okok"])), {"GHSA-okok"})

    def test_an_empty_upsert_does_not_touch_the_database(self):
        with mock.patch.object(db, "pool") as pool:
            cache.upsert_advisories([])
            cache.upsert_advisories([{"cve_id": "CVE-2026-1"}])   # nothing keyable
        pool.assert_not_called()

    def test_a_record_reads_back_exactly_as_it_was_written(self):
        """The column is json, not jsonb. jsonb stores keys shortest-first and
        normalises whitespace; the AI verdict fingerprint and several exports
        are built from records read back out of this table, so a reordered
        record is a different record to them."""
        record = {"advisory_id": "GHSA-order", "zeta": 1, "summary": "Trần … ü",
                  "alpha": {"b": 2, "a": 1}, "mid": [3, 1, 2]}
        cache.upsert_advisories([record])
        got = cache.get_advisories(["GHSA-order"])["GHSA-order"]
        self.assertEqual(list(got), list(record))
        self.assertEqual(list(got["alpha"]), ["b", "a"])
        with db.connection() as conn:
            stored = conn.execute(
                "SELECT data::text AS text FROM advisories WHERE advisory_id = %s",
                ("GHSA-order",)).fetchone()
        assert stored is not None
        self.assertEqual(stored["text"], json.dumps(record, ensure_ascii=False))

    def test_an_unchanged_record_is_not_rewritten(self):
        """Every search upserts every record it returns, and most come back
        unchanged. An unconditional update wrote a new row version -- and
        left a dead one for vacuum -- per record per search."""
        n = ghsa.normalize(SAMPLE)
        cache.upsert_advisories([n])
        first = self._xmin(n["advisory_id"])
        cache.upsert_advisories([dict(n)])
        self.assertEqual(self._xmin(n["advisory_id"]), first, "an unchanged record was rewritten")
        cache.upsert_advisories([{**n, "summary": "changed upstream"}])
        self.assertNotEqual(self._xmin(n["advisory_id"]), first)
        self.assertEqual(cache.get_advisories([n["advisory_id"]])[n["advisory_id"]]["summary"],
                         "changed upstream")

    @staticmethod
    def _xmin(advisory_id: str) -> str:
        """The transaction that wrote the row's current version."""
        with db.connection() as conn:
            row = conn.execute("SELECT xmin::text AS xmin FROM advisories "
                               "WHERE advisory_id = %s", (advisory_id,)).fetchone()
        assert row is not None
        return row["xmin"]

    def test_a_record_the_database_cannot_key_does_not_sink_the_batch(self):
        """A NUL or a lone surrogate in an id failed the whole executemany,
        so one odd upstream record cost every record of the search its copy.
        In the body of a record either is fine, and reads back intact."""
        records = [
            {"advisory_id": "GHSA-good"},
            {"advisory_id": "GHSA-nul\x00"},
            {"advisory_id": "GHSA-half-\ud83d"},
            {"advisory_id": "GHSA-cve", "cve_id": "CVE-2026-1\x00"},
            {"advisory_id": "GHSA-body", "summary": "half \ud83d an emoji", "details": "a\x00b"},
        ]
        with self.assertLogs("modules.cache", level="WARNING") as logs:
            cache.upsert_advisories(records)
        self.assertTrue(any("3 advisory record(s)" in line for line in logs.output), logs.output)
        got = cache.get_advisories(["GHSA-good", "GHSA-body"])
        self.assertEqual(set(got), {"GHSA-good", "GHSA-body"})
        self.assertEqual(got["GHSA-body"], records[-1])
        self.assertEqual(cache.count_advisories(), 2)

    def test_no_index_is_kept_on_a_column_no_query_uses(self):
        """Every read of advisories is by advisory_id (the primary key) or
        count(*). An index on cve_id served none of them and cost a write on
        every upsert."""
        with db.connection() as conn:
            rows = conn.execute(
                "SELECT indexdef FROM pg_indexes WHERE tablename = 'advisories'").fetchall()
        self.assertTrue(rows, "precondition: the primary key index exists")
        for row in rows:
            self.assertNotIn("cve_id", row["indexdef"])


class TestBatchedAdvisoryReads(PgTestCase, unittest.TestCase):
    """The classify endpoint reads up to a few hundred records back by id.
    Against a remote database each statement is a round trip paid before the
    first model call, so the batch has to be one statement however large."""

    def setUp(self):
        super().setUp()
        self.records = [
            {"advisory_id": f"GHSA-{i:05d}", "cve_id": f"CVE-2026-{i}",
             "severity": "high", "summary": "s", "description": "d"}
            for i in range(120)
        ]
        cache.upsert_advisories(self.records)

    def test_it_returns_every_known_record(self):
        ids = [r["advisory_id"] for r in self.records]
        self.assertEqual(cache.get_advisories(ids), {r["advisory_id"]: r for r in self.records})

    def test_a_large_batch_is_one_statement(self):
        """The SQLite version chunked ids under a bind-parameter ceiling. The
        ids now travel as one array parameter, so 1,620 of them -- past the
        old 999 limit -- must still be a single SELECT."""
        ids = [r["advisory_id"] for r in self.records] + [f"missing-{i}" for i in range(1500)]
        with _statements_touching("FROM advisories") as statements:
            found = cache.get_advisories(ids)
        self.assertEqual(len(found), 120)
        self.assertEqual(len(statements), 1, statements)

    def test_unknown_ids_are_simply_absent(self):
        found = cache.get_advisories(["GHSA-00001", "GHSA-does-not-exist"])
        self.assertEqual(set(found), {"GHSA-00001"})

    def test_an_empty_request_does_not_touch_the_database(self):
        with mock.patch.object(db, "pool") as pool:
            self.assertEqual(cache.get_advisories([]), {})
        pool.assert_not_called()

    def test_duplicate_ids_are_collapsed(self):
        found = cache.get_advisories(["GHSA-00001"] * 5)
        self.assertEqual(list(found), ["GHSA-00001"])

    def test_one_unreadable_row_does_not_sink_the_batch(self):
        """json NOT NULL still admits a value that is not an object -- a JSON
        string, an array, a JSON null -- and nothing downstream can use one."""
        with db.connection() as conn:
            conn.execute("UPDATE advisories SET data = '\"not a record\"' "
                         "WHERE advisory_id = 'GHSA-00002'")
            conn.execute("UPDATE advisories SET data = 'null' "
                         "WHERE advisory_id = 'GHSA-00004'")
        found = cache.get_advisories(["GHSA-00001", "GHSA-00002", "GHSA-00003", "GHSA-00004"])
        self.assertEqual(set(found), {"GHSA-00001", "GHSA-00003"})


class TestClassifications(PgTestCase, unittest.TestCase):
    def test_roundtrip(self):
        cache.save_classification("GHSA-xxxx", "bac", VERDICT, "PRO")
        got = cache.get_classifications(["GHSA-xxxx"], "bac")
        self.assertEqual(got, {"GHSA-xxxx": {**VERDICT, "model": "PRO", "cached": True}})
        self.assertEqual(cache.get_classifications(["GHSA-xxxx"], "sqli"), {})

    def test_saving_again_replaces_the_verdict(self):
        cache.save_classification("GHSA-xxxx", "bac", VERDICT, "PRO", fingerprint="v1")
        cache.save_classification("GHSA-xxxx", "bac",
                                  {**VERDICT, "is_match": False, "confidence": 0.2},
                                  "PRO-2", fingerprint="v2")
        got = cache.get_classifications(["GHSA-xxxx"], "bac",
                                        expected_fingerprints={"GHSA-xxxx": "v2"})
        self.assertFalse(got["GHSA-xxxx"]["is_match"])
        self.assertEqual(got["GHSA-xxxx"]["model"], "PRO-2")

    def test_fingerprint_invalidates_a_stale_verdict(self):
        """A verdict computed for a different prompt, model or record is not
        an answer to this question, and re-using it is a wrong answer for free."""
        gid = "GHSA-fingerprint"
        cache.save_classification(gid, "bac", VERDICT, "PRO", fingerprint="fingerprint-v1")
        cache.save_classification("GHSA-unprinted", "bac", VERDICT, "PRO")
        self.assertIn(gid, cache.get_classifications(
            [gid], "bac", expected_fingerprints={gid: "fingerprint-v1"}))
        self.assertEqual(cache.get_classifications(
            [gid], "bac", expected_fingerprints={gid: "fingerprint-v2"}), {})
        # An id the caller has no expectation for is a miss, not a free pass;
        # nor does a row saved without a fingerprint match anything.
        self.assertEqual(cache.get_classifications(
            [gid, "GHSA-unprinted"], "bac",
            expected_fingerprints={"GHSA-unprinted": "fingerprint-v1"}), {})

    def test_an_empty_request_does_not_touch_the_database(self):
        with mock.patch.object(db, "pool") as pool:
            self.assertEqual(cache.get_classifications([], "bac"), {})
            self.assertEqual(cache.get_cached_verdicts(["GHSA-x"], []), {})
        pool.assert_not_called()


class TestCachedVerdictsAcrossCategories(PgTestCase, unittest.TestCase):
    """A search over every bug class asks about 29 categories. One query per
    category was 29 round trips to a remote database before results render."""

    CATEGORIES = ("bac", "sqli", "xss", "ssrf", "rce")

    def setUp(self):
        super().setUp()
        for category in self.CATEGORIES[:-1]:      # rce has no rows on purpose
            for gid in ("GHSA-1", "GHSA-2"):
                cache.save_classification(gid, category, VERDICT, "PRO",
                                          fingerprint=f"{category}:{gid}")

    def test_every_category_is_one_statement(self):
        with _statements_touching("FROM ai_classifications") as statements:
            got = cache.get_cached_verdicts(["GHSA-1", "GHSA-2"], list(self.CATEGORIES))
        self.assertEqual(len(statements), 1, statements)
        self.assertEqual(set(got["bac"]), {"GHSA-1", "GHSA-2"})
        # Every requested category has an entry, so callers can index it.
        self.assertEqual(got["rce"], {})

    def test_fingerprints_are_checked_per_category(self):
        """The same advisory has a different fingerprint per category: the
        prompt differs. One category's fingerprint must not validate another's."""
        got = cache.get_cached_verdicts(
            ["GHSA-1"], ["bac", "sqli"],
            expected_fingerprints={"bac": {"GHSA-1": "bac:GHSA-1"},
                                   "sqli": {"GHSA-1": "bac:GHSA-1"}})
        self.assertEqual(set(got["bac"]), {"GHSA-1"})
        self.assertEqual(got["sqli"], {})

    def test_the_single_category_wrapper_agrees(self):
        expected = {"GHSA-1": "xss:GHSA-1", "GHSA-2": "stale"}
        self.assertEqual(
            cache.get_classifications(["GHSA-1", "GHSA-2"], "xss",
                                      expected_fingerprints=expected),
            cache.get_cached_verdicts(["GHSA-1", "GHSA-2"], ["xss"],
                                      expected_fingerprints={"xss": expected})["xss"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
