"""The per-record guard the three source clients share.

GHSA, NVD and OSV each used to normalize a page with a list comprehension,
so one malformed advisory raised an AttributeError that was not the module's
own error type, slipped past the per-source degradation in
`search_service.run_search`, and came out of `app.py` as a 500 -- discarding
the results the other sources had already paid for.

These tests pin the contract the clients rely on: a bad record costs one
record, the count is reported rather than silently swallowed, and nothing in
the guard itself can raise -- including the identifier callback it uses only
to write a log line.
"""

import logging
import os
import pathlib
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules import records


def _double(item):
    return {"value": item * 2}


class TestNormalizeAll(unittest.TestCase):
    def test_a_clean_page_is_unchanged_and_reports_nothing_skipped(self):
        got, skipped = records.normalize_all([1, 2, 3], _double, source="test")
        self.assertEqual(got, [{"value": 2}, {"value": 4}, {"value": 6}])
        self.assertEqual(skipped, 0)

    def test_one_bad_record_costs_exactly_one_record(self):
        def normalize(item):
            if item == 2:
                raise AttributeError("'NoneType' object has no attribute 'get'")
            return _double(item)

        got, skipped = records.normalize_all([1, 2, 3], normalize, source="test")
        self.assertEqual(got, [{"value": 2}, {"value": 6}])
        self.assertEqual(skipped, 1)

    def test_every_record_failing_is_an_empty_list_not_an_exception(self):
        def normalize(_item):
            raise TypeError("unsupported")

        got, skipped = records.normalize_all([1, 2], normalize, source="test")
        self.assertEqual(got, [])
        self.assertEqual(skipped, 2)

    def test_the_skipped_count_is_logged_against_the_page_total(self):
        """The caller surfaces this as a warning. Returning a short list and
        saying nothing is the exact failure this module exists to prevent."""
        def normalize(item):
            if item % 2:
                raise ValueError("odd")
            return _double(item)

        with self.assertLogs(records.logger, logging.WARNING) as logs:
            _, skipped = records.normalize_all(range(4), normalize, source="osv")
        self.assertEqual(skipped, 2)
        self.assertTrue(
            any("Skipped 2 unusable osv record(s) of 4" in line
                for line in logs.output), logs.output)

    def test_a_clean_page_logs_no_warning(self):
        with self.assertNoLogs(records.logger, logging.WARNING):
            records.normalize_all([1], _double, source="ghsa")

    def test_an_identify_callback_that_raises_cannot_sink_the_page(self):
        """identify() exists only to put a name in a DEBUG line. A guard that
        crashes while reporting the thing it guarded against is worse than no
        guard, and the records it is asked about are malformed by definition."""
        def normalize(_item):
            raise KeyError("id")

        def identify(_item):
            raise RuntimeError("this record is too broken to even name")

        with self.assertLogs(records.logger, logging.DEBUG) as logs:
            got, skipped = records.normalize_all(
                [{"bad": True}], normalize, source="nvd", identify=identify)
        self.assertEqual((got, skipped), ([], 1))
        self.assertTrue(any("<unidentified>" in line for line in logs.output),
                        logs.output)

    def test_a_working_identify_names_the_record_in_the_log(self):
        def normalize(_item):
            raise KeyError("boom")

        with self.assertLogs(records.logger, logging.DEBUG) as logs:
            records.normalize_all(
                [{"ghsa_id": "GHSA-xxxx"}], normalize, source="ghsa",
                identify=lambda item: records.identify(item, "ghsa_id"))
        self.assertTrue(any("GHSA-xxxx" in line for line in logs.output),
                        logs.output)

    def test_it_accepts_any_iterable_not_just_a_list(self):
        got, skipped = records.normalize_all(
            (n for n in range(3)), _double, source="test")
        self.assertEqual(len(got), 3)
        self.assertEqual(skipped, 0)


class TestIdentify(unittest.TestCase):
    """Best-effort id for a log line, over records of unverified shape."""

    def test_the_first_key_that_holds_a_non_empty_string_wins(self):
        item = {"cve_id": "", "ghsa_id": "GHSA-1", "id": "OSV-1"}
        self.assertEqual(records.identify(item, "cve_id", "ghsa_id", "id"),
                         "GHSA-1")

    def test_a_non_string_value_is_skipped_rather_than_coerced(self):
        self.assertEqual(records.identify({"id": 7, "alt": "A-1"}, "id", "alt"),
                         "A-1")

    def test_no_match_is_the_empty_string(self):
        self.assertEqual(records.identify({"other": "x"}, "id"), "")

    def test_a_record_that_is_not_a_dict_does_not_raise(self):
        for item in (None, "a string", 42, ["a", "list"], object()):
            with self.subTest(item=type(item).__name__):
                self.assertEqual(records.identify(item, "id"), "")

    def test_no_keys_asked_for_is_the_empty_string(self):
        self.assertEqual(records.identify({"id": "x"}), "")


class TestTheRevertBatteryActuallyMeasuredEverything(unittest.TestCase):
    """`N/M caught` is only evidence if all M were measured.

    This lives in test_records.py for one reason: no revert check routes to
    this module. The gate belongs somewhere the harness does not run,
    because an assertion that the last battery had no gaps would otherwise
    make its own module red, and a red module is precisely what produces a
    gap -- a fixed point that can never be reached.

    Two shapes of unmeasured pass are counted here. `BASELINE RED` means the
    module was already failing before the revert, so "red afterwards" proved
    nothing; the harness could not tell the two apart at all until it began
    running each module unpatched first. `ANCHOR MISSING` means the text a
    check edits has moved, so the check has silently stopped checking.
    """

    def _measured(self):
        import sys
        sys.path.insert(0, os.path.dirname(os.path.dirname(
            os.path.abspath(__file__))))
        from tools import sync_check_counts
        return sync_check_counts.read_results()

    def test_a_measurement_exists_at_all(self):
        measured = self._measured()
        self.assertIsNotNone(
            measured,
            "docs/revert-results.json is missing. Run "
            "`python tools/revert_checks.py` and commit what it writes; the "
            "docs quote it rather than asserting a score.")

    def test_the_recorded_run_covers_the_checks_that_exist_today(self):
        from tools.checks import GROUPS

        measured = self._measured()
        assert measured is not None
        self.assertEqual(
            measured["checked"], sum(len(c) for c in GROUPS.values()),
            "checks were added or removed since the last recorded run")

    def test_no_check_was_scored_without_being_measured(self):
        measured = self._measured()
        assert measured is not None
        self.assertEqual(
            measured.get("baseline_red", 0), 0,
            "a module was already red before its revert, so every check "
            "routed to it was scored without being measured")
        self.assertEqual(
            measured.get("anchor_missing", 0), 0,
            "a check's anchor text has moved, so it silently stopped "
            "checking anything")
        self.assertEqual(
            measured.get("timed_out", 0), 0,
            "a module ran out of time under a revert, so that guard was "
            "neither confirmed nor refuted and must not be counted")
        self.assertIn(
            "timed_out", measured,
            "this record predates timeouts being counted, so a timeout in "
            "it was scored as a caught revert; re-run the battery")


class TestOnePassIsEnough(unittest.TestCase):
    """A changed check count used to cost two whole battery runs.

    The reason was circular: the docs quote what the last run measured, so
    adding a check left the figure stale; test_docs asserted the record
    covered today's checks and went red; the one check routed to test_docs
    was then scored BASELINE RED rather than measured; and test_records
    refuses to accept a record with an unmeasured check in it. The second
    run existed only to escape that loop, at about 55 minutes a time.

    The loop is broken by having the figure carry its own denominator and
    date, so quoting an older run is honest rather than a claim about
    today, and by keeping the "does this record still cover us" gate in
    this module, where no check is routed and baseline redness costs
    nothing. These tests hold that arrangement in place.
    """

    def test_no_check_is_routed_to_the_module_holding_the_gate(self):
        """Routing one here would put the loop straight back: this module
        is red for the whole of a run whenever checks were added."""
        from tools.checks import all_checks

        routed = [label for label, _, module in all_checks()
                  if module == "test_records"]
        self.assertEqual(routed, [], "a check routed here re-creates the two-pass loop")

    def test_the_quoted_figure_says_when_it_was_measured(self):
        """Without a date, a record from before a check was added reads as
        a claim about today, which is the thing the gate exists to stop
        anyone believing."""
        root = pathlib.Path(__file__).resolve().parent.parent
        page = (root / "docs" / "review-dispositions.md").read_text(encoding="utf-8")
        found = re.findall(r"\*\*(\d+)/(\d+) caught\*\* \((\d{4}-\d{2}-\d{2})\)", page)
        self.assertTrue(found, "the tally no longer carries a date")
        measured = self._measured()
        assert measured is not None
        for caught, checked, when in found:
            self.assertEqual(
                (int(caught), int(checked), when),
                (measured["caught"], measured["checked"], measured["ran_at"][:10]))

    def _measured(self):
        from tools import sync_check_counts
        return sync_check_counts.read_results()


if __name__ == "__main__":
    unittest.main()
