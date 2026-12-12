#!/usr/bin/env python3
"""Prove each behavioural fix is actually locked by a test.

A test suite that is green tells you nothing about which fixes it defends.
This reverts each fix in the working tree, runs the test module that is
supposed to catch it, and confirms the suite goes RED -- then restores the
file. A fix whose revert leaves the suite green is not covered, whatever a
summary claims.

This is mutation testing aimed at a specific list of known-real bugs rather
than at random operators: every entry below is a bug that was actually in
this codebase, with the exact edit that reintroduces it.

    python3 tools/revert_checks.py              # all checks
    python3 tools/revert_checks.py cooldown     # only matching labels

Exit status is 0 only when every revert is caught.

It runs in a disposable copy of the tree, never in your checkout.

That is not a nicety. The first version edited tracked files in place and
restored them in a `finally`, which is correct in isolation and wrong the
moment anyone else is using the repo: during a long run of this harness
somebody ran `docker compose up --build`, and the image they got had a
deliberately-broken `app.js` baked into it and a compose file that
published on every interface. A warning in a docstring is not a guard. The
checkout is now read-only to this tool, and `--in-place` is the only way
back to the old behaviour.

    python3 tools/revert_checks.py              # all checks
    python3 tools/revert_checks.py cooldown     # only matching labels
    python3 tools/revert_checks.py --jobs=8     # eight checks at a time
    python3 tools/revert_checks.py --in-place   # edit the checkout (unsafe)

A pass is one test-module run per check -- 257 of them -- so run serially it
takes about an hour. --jobs=N gives each of N workers its own copy of the
tree and a share of the queue, and runs the per-module baselines N at a time
first. Every suite already brings its own database (tests/pgtest.py makes
one per process), so nothing is shared between workers but the checks list.
--in-place always runs one at a time: there is only one checkout to edit.

Exit status is 0 only when every revert is caught.

A revert of the frontend is held to two more rules, because the browser
runs a build of it. It must pass what `npm run check` asks of the sources
-- the type-check of the sources and of the unit tests, ESLint, Stylelint --
so that it is caught by a behaviour test rather than by a linter; and
static/ is rebuilt from it before the module runs, so the browser suite
measures the reverted code and not the bundle from before. A revert that
fails either is reported UNCLEAN REVERT and counts as not caught: the edit
is wrong, and nothing about the guard was measured.

A whole run publishes what it measured to docs/revert-results.json, which
`tools/sync_check_counts.py` quotes and `tests/test_docs.py` checks. The
quoted figure carries the run's own denominator and date, so a record taken
before a check was added reads as what it is and leaves that module green.
What is not survivable is drift in the figures the generators derive from
the code: tests/test_docs.py asserts those, so the module is red at
baseline and the check routed to it is never measured. A whole run
therefore asks the generators first and refuses to start on a drifted
tree.
"""
from __future__ import annotations

import contextlib
import fnmatch
import importlib
import io
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

REPO = pathlib.Path(__file__).resolve().parent.parent
# The interpreter already running this harness, not one resolved inside the
# tree under test. `REPO/.venv/bin/python` is correct in a real checkout and
# absent in a sandbox copy, because `.venv` is deliberately not copied -- so
# a nested run (which tests/test_cleanup_stays_clean.py performs, to prove
# the harness never edits the checkout) died with FileNotFoundError before
# reaching its first check. That made test_cleanup_stays_clean permanently
# red inside a sandbox, and under the old scoring every one of the 15 checks
# routed to it reported `caught` without being measured. They were counted
# in the "129/129" this tool used to print.
PY = sys.executable

# Copied into the sandbox; everything else is build output, caches, or
# large downloads that no check reads.
SKIP = {".git", ".venv", "node_modules", "__pycache__", "osv_cache",
        ".coverage", "htmlcov", ".ruff_cache", ".pytest_cache",
        # Secrets. copytree preserved the 0600 mode, so this was never a
        # world-readable leak, but it put the operator's live GitHub and AI
        # credentials in /tmp on every run -- and the cleanup is a `finally`
        # that a SIGKILL skips. It also meant the sandboxed suite ran with
        # the real keys in os.environ (modules/config.py calls load_dotenv at
        # import) while the code under test was deliberately broken, so a
        # check that reverts a redaction could print a live key.
        ".env", ".vulnsight_api_token", ".ai_key_cooldown.json"}
SKIP_GLOBS = ("*.db*", ".env.*")
# ...except the tracked, secret-free templates. `.env.*` on its own also
# matched `.env.example`, which three test modules read -- so the sandbox
# suite went red before any revert was applied, and every check routed to
# those modules would have been scored `caught` by a harness that could not
# tell "red because of the revert" from "red already".
SKIP_EXCEPTIONS = {".env.example", ".env.sample", ".env.template"}

# Never handed to the sandboxed suite. Leaving .env behind is not enough on
# its own: several checks deliberately break the guard that keeps a test
# runner off DATABASE_URL (modules/db.py), and an operator who exported
# DATABASE_URL in their shell would hand those deliberately broken suites
# the production connection string -- a suite that truncates every table
# between tests. The suite finds its own throwaway server (tests/pgtest.py).
# A module run with a revert applied is told which one, and which files it
# edited. Two tests in test_cleanup_stays_clean react to *any* revert: one
# asserts every check's anchor is in the tree (the applied check's own
# anchor never is, while it is applied), the other runs ruff over the whole
# tree (and a revert's lint state is not what it measures). Without being
# told, both went red under every revert routed there, so every such check
# was scored caught whatever its real guard did. Baselines never carry them.
REVERTED_CHECK_ENV = "VULNSIGHT_REVERTED_CHECK"
REVERTED_FILES_ENV = "VULNSIGHT_REVERTED_FILES"

SCRUBBED_ENV = frozenset({"DATABASE_URL", REVERTED_CHECK_ENV, REVERTED_FILES_ENV})


def _suite_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in SCRUBBED_ENV}

# The checks themselves live in tools/checks/, one module per area, so that
# two people adding checks at once do not collide in a single long list.
# See tools/checks/__init__.py for the shape of an entry and the rule that
# a fix guarded in two places must be reverted in one entry.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from tools.checks import all_checks  # noqa: E402  (needs the path above)

CHECKS = all_checks()

# What the last whole-battery run actually measured.
RESULTS_PATH = REPO / "docs" / "revert-results.json"


# The generators behind the derived figures in docs/. tests/test_docs.py
# runs every one of them in --check mode, so a document any of them would
# rewrite is a red test module.
DOC_GENERATORS = (
    "tools.sync_module_map",
    "tools.sync_bug_classes_doc",
    "tools.sync_testing_doc",
    "tools.sync_check_counts",
    "tools.sync_cwe_catalog_doc",
)


def stale_docs() -> list[str]:
    """The doc generators that would rewrite a document right now.

    Asked before a whole run, because a run against drifted docs is an hour
    spent to measure one check less than it reports. tests/test_docs.py
    asserts those figures, so that module is red before a single revert is
    made, and the check routed to it comes back BASELINE RED rather than
    measured. That is exactly how 309 checks once produced a 308/309 record
    that no gate would accept. The generators take milliseconds; ask them.
    """
    stale = []
    for name in DOC_GENERATORS:
        tool = importlib.import_module(name)
        with contextlib.redirect_stdout(io.StringIO()):
            if tool.main(["--check"]) != 0:
                stale.append(name.replace(".", "/") + ".py")
    return stale


def _ignore(_dir: str, names: list[str]) -> set[str]:
    return {n for n in names
            if n not in SKIP_EXCEPTIONS
            and (n in SKIP
                 or any(fnmatch.fnmatch(n, pattern) for pattern in SKIP_GLOBS))}


def apply_edits(
    originals: dict[str, str],
    edits: list[tuple[str, str, str]],
) -> tuple[dict[str, str], tuple[str, str] | None]:
    """Apply one check's edits, or name the first anchor that is not there.

    Two things this gets right that the inline version did not.

    Each anchor is re-checked against the text *as it now stands*. The
    caller's pre-check reads the original file while the replacements apply
    cumulatively, so when edit 1 consumed or altered edit 2's anchor,
    `str.replace` returned the string unchanged and nothing said so -- a
    half-applied revert scored as a pass. `tools/checks/__init__.py` warns
    about exactly that consequence and nothing enforced it.

    And every occurrence is replaced, not the first. A fix applied in three
    places is not reverted by undoing one of them: the behaviour stays
    correct and the check reports NOT CAUGHT for a guard that is sound.
    Two live checks have that shape -- `if sort_field == "cve_id":` occurs
    three times in search_service.py, and `"maxItems":
    MAX_CATEGORY_INPUTS,` twice in openapi.py.
    """
    patched = dict(originals)
    for path, find, replace in edits:
        if find not in patched[path]:
            return patched, (path, find)
        patched[path] = patched[path].replace(find, replace)
    return patched, None


def sandbox(root: pathlib.Path) -> pathlib.Path:
    """A throwaway copy of the tree, including uncommitted work.

    Not `git worktree`: the checks have to run against what is on disk
    right now, which is usually not what is committed.

    node_modules is not copied -- it is hundreds of megabytes and no check
    edits it -- but it is linked, read-only in use, from the real checkout.
    Without it the frontend toolchain tests skipped themselves in every
    sandbox, and nothing could rebuild static/ from a reverted source, so a
    frontend revert was measured against the bundle built before it. The
    link points at the resolved path, so a sandbox copied from a sandbox
    (the nested run test_cleanup_stays_clean makes) reaches the same tree
    rather than a link that dies with the first copy.
    """
    dest = pathlib.Path(tempfile.mkdtemp(prefix="revert-checks-")) / root.name
    shutil.copytree(root, dest, ignore=_ignore, symlinks=True)
    modules = root / "node_modules"
    if modules.is_dir():
        (dest / "node_modules").symlink_to(modules.resolve(), target_is_directory=True)
    return dest


# The frontend is compiled: frontend/src and frontend/styles build into
# static/app.js and static/style.css, and templates/ feed Tailwind's class
# scan. A revert of any of them is applied only once static/ is rebuilt from
# it -- otherwise the browser suite measures the old bundle, and the
# build-drift test fails for the wrong reason.
FRONTEND_INPUTS = ("frontend/", "templates/", "tests/frontend/", "static/apidocs.css")
# Snapshotted before the rebuild and put back after, byte for byte: cheaper
# than a second build, and exactly what was there.
BUILT_FILES = ("static/app.js", "static/style.css")
# What `npm run check` holds the sources to besides behaviour. A revert must
# pass all of it, so that it is caught by a behaviour test and never by tsc
# or a linter -- a check scored "caught" because the edit did not type-check
# measured the edit, not the guard.
GATE = (
    ("tsc", ("npm", "run", "--silent", "typecheck")),
    ("tsc on the unit tests", ("node", "node_modules/typescript/bin/tsc",
                               "-p", "tests/frontend/tsconfig.json")),
    ("eslint", ("npm", "run", "--silent", "lint")),
    ("stylelint", ("npm", "run", "--silent", "lint:css")),
)
BUILD = ("node", "frontend/build.mjs")


def _is_frontend(path: str) -> bool:
    return path.startswith(FRONTEND_INPUTS)


def _tool(argv: tuple[str, ...], tree: pathlib.Path) -> bool:
    try:
        proc = subprocess.run(list(argv), cwd=tree, capture_output=True, text=True,
                              timeout=300, check=False, env=_suite_env())
    except (OSError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _frontend_gate(tree: pathlib.Path) -> str | None:
    """The first toolchain step the reverted tree fails, or None."""
    for name, argv in GATE:
        if not _tool(argv, tree):
            return name
    return None


def _rebuild(tree: pathlib.Path) -> bool:
    return _tool(BUILD, tree)


#: How long one module gets. The browser suite takes about 240s alone, and
#: the battery runs four at a time, so four browser revertscompeting for
#: the machine is the worst case this has to clear. 900s did not clear it:
#: every run of 12 December timed one out, and a timeout used to score as
#: "caught".
SUITE_TIMEOUT = 2400

GREEN, RED, TIMEOUT = "green", "red", "timeout"


def suite_outcome(module: str, cwd: pathlib.Path, *,
                  reverted: tuple[str, list[str]] | None = None) -> str:
    """Run one test module and say which of three things happened.

    Three, not two. A suite that never finishes has not passed, but it has
    not failed either: nothing about the guard was measured. Collapsing
    that into "not green" is what let a timeout be reported as a caught
    revert, which is the one thing this harness exists not to do.

    *reverted* is (label, edited paths) when a revert is applied, and is
    passed on in REVERTED_CHECK_ENV / REVERTED_FILES_ENV.
    """
    env = _suite_env()
    if reverted is not None:
        env[REVERTED_CHECK_ENV] = reverted[0]
        env[REVERTED_FILES_ENV] = os.pathsep.join(reverted[1])
    try:
        proc = subprocess.run(
            [PY, "-m", "unittest", "discover", "-s", "tests", "-p", module + ".py"],
            capture_output=True, text=True, timeout=SUITE_TIMEOUT, cwd=cwd, env=env,
        )
    except subprocess.TimeoutExpired:
        # Caught rather than left to propagate: uncaught, one revert that
        # deadlocks -- several now touch locks -- ended the whole battery
        # and threw away every result measured before it.
        which = f"{module}, under {reverted[0]!r}" if reverted else module
        print(f"  ({which} did not finish within {SUITE_TIMEOUT}s)", file=sys.stderr)
        return TIMEOUT
    return GREEN if "\nOK" in proc.stderr else RED


def suite_is_green(module: str, cwd: pathlib.Path, *,
                   reverted: tuple[str, list[str]] | None = None) -> bool:
    """Whether the module passed. A timeout is not a pass."""
    return suite_outcome(module, cwd, reverted=reverted) == GREEN


def _baselines(modules: list[str], tree: pathlib.Path, jobs: int) -> dict[str, bool]:
    """Each module run once unpatched, up to *jobs* at a time.

    In parallel, each run gets its own copy of the tree. A suite is not
    read-only on the tree it runs in: test_cleanup_stays_clean runs this
    harness and edits files in its cwd while it does, so a test_jobs
    baseline sharing that tree was measured against a half-edited checkout
    and came back red -- and every check routed to it was scored BASELINE
    RED by a run that measured nothing.
    """
    if jobs <= 1 or len(modules) <= 1:
        return {module: suite_is_green(module, tree) for module in modules}

    def measure(module: str) -> bool:
        own = sandbox(tree)
        try:
            return suite_is_green(module, own)
        finally:
            shutil.rmtree(own.parent, ignore_errors=True)

    with ThreadPoolExecutor(max_workers=jobs) as pool:
        return dict(zip(modules, pool.map(measure, modules)))


def summarise(results: list[tuple[str, str, str]]) -> dict:
    """The published record of a run.

    Every way a check can end without being measured is counted by name,
    because the gate in tests/test_records.py can only refuse what the
    record admits to. A status that stops being counted here is a status
    that silently joins the caught figure.
    """
    def how_many(status: str) -> int:
        return sum(1 for _, found, _ in results if found == status)

    return {
        "checked": len(results),
        "caught": how_many("caught"),
        "baseline_red": how_many("BASELINE RED"),
        "anchor_missing": how_many("ANCHOR MISSING"),
        "unclean_revert": how_many("UNCLEAN REVERT"),
        "timed_out": how_many("TIMED OUT"),
        "ran_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def _run_one(check, tree: pathlib.Path, baseline: dict[str, bool],
             unrestored: list[str]) -> tuple[str, str, str]:
    """Apply one revert in *tree*, run its module, restore, and score it.

    A revert of a frontend input also has to pass the toolchain gate and is
    built into static/ before the module runs; the built files are put back
    from a snapshot afterwards. One that fails either is UNCLEAN REVERT:
    the edit is wrong, so nothing about the guard was measured.
    """
    label, edits, module = check
    if not baseline[module]:
        return (label, "BASELINE RED", module)
    originals = {path: (tree / path).read_text(encoding="utf-8")
                 for path, _, _ in edits}
    if any(find not in originals[path] for path, find, _ in edits):
        return (label, "ANCHOR MISSING", module)
    frontend = any(_is_frontend(path) for path, _, _ in edits)
    built = {path: (tree / path).read_bytes() for path in BUILT_FILES
             if frontend and (tree / path).exists()}
    try:
        # Each anchor is re-checked against the text as it now stands, not
        # against the original: if edit 1 consumed or altered edit 2's
        # anchor, `str.replace` returned the string unchanged and nothing
        # said so -- a half-applied revert scored as a pass.
        patched, stale = apply_edits(originals, edits)
        if stale is not None:
            return (label, "ANCHOR MISSING", module)
        for path, text in patched.items():
            (tree / path).write_text(text, encoding="utf-8")
        if frontend:
            problem = _frontend_gate(tree)
            if problem is None and not _rebuild(tree):
                problem = "the build"
            if problem is not None:
                print(f"  ({label}: the revert fails {problem})", file=sys.stderr)
                return (label, "UNCLEAN REVERT", module)
        outcome = suite_outcome(module, tree, reverted=(label, sorted(originals)))
    finally:
        for path, text in originals.items():
            (tree / path).write_text(text, encoding="utf-8")
            if (tree / path).read_text(encoding="utf-8") != text:
                unrestored.append(f"{path} (after: {label})")
        for path, data in built.items():
            (tree / path).write_bytes(data)
            if (tree / path).read_bytes() != data:
                unrestored.append(f"{path} (after: {label})")
    if outcome == TIMEOUT:
        # Not "caught": the suite neither passed nor failed, so this guard
        # was not measured and must not be counted as evidence of one.
        return (label, "TIMED OUT", module)
    return (label, "NOT CAUGHT" if outcome == GREEN else "caught", module)


def run_checks(checks, tree: pathlib.Path, jobs: int = 1):
    """Apply each revert in *tree*, run its module, restore, record.

    Each module is run once *unpatched* first. Without that the harness
    could only observe "red after the revert", which is also what an
    already-failing module looks like -- so every check routed to a red
    module reported `caught`, and the tool printed "N/N reverts caught by
    the suite", which is the one claim it exists to make. A revert whose
    replacement text breaks an import does the same thing: every test in the
    module errors, the suite is red, and the harness calls it a pass.
    """
    unrestored: list[str] = []
    modules = list(dict.fromkeys(module for _, _, module in checks))
    baseline = _baselines(modules, tree, jobs)

    if jobs <= 1 or len(checks) <= 1:
        return [_run_one(c, tree, baseline, unrestored) for c in checks], unrestored

    # One private copy of *tree* per worker: a revert edits files, and two
    # reverts in one tree would each be measured with the other applied.
    # Results are kept by index, so the report reads in the checks' order.
    results: list[tuple[str, str, str] | None] = [None] * len(checks)
    queue = iter(range(len(checks)))
    lock = threading.Lock()

    def worker() -> None:
        own = sandbox(tree)
        try:
            while True:
                with lock:
                    index = next(queue, None)
                if index is None:
                    return
                results[index] = _run_one(checks[index], own, baseline, unrestored)
        finally:
            shutil.rmtree(own.parent, ignore_errors=True)

    threads = [threading.Thread(target=worker, name=f"revert-{n}")
               for n in range(min(jobs, len(checks)))]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    missing = [checks[i][0] for i, r in enumerate(results) if r is None]
    if missing:
        raise RuntimeError(f"no result recorded for: {', '.join(missing)}")
    return [r for r in results if r is not None], unrestored


def _jobs(argv: list[str]) -> int:
    for arg in argv:
        if arg.startswith("--jobs="):
            value = arg.split("=", 1)[1]
            if value == "auto":
                return max(1, min(8, (os.cpu_count() or 2) // 2))
            if value.isdigit() and int(value) >= 1:
                return int(value)
            raise SystemExit(f"--jobs takes a positive integer or 'auto', not {value!r}")
    return 1


def main(argv: list[str]) -> int:
    in_place = "--in-place" in argv
    jobs = 1 if in_place else _jobs(argv)
    wanted = [a.lower() for a in argv[1:] if not a.startswith("--")]
    checks = [c for c in CHECKS
              if not wanted or any(w in c[0].lower() for w in wanted)]
    if not checks:
        print(f"no check matches {wanted}", file=sys.stderr)
        return 2

    if in_place:
        print("!! --in-place: editing the checkout. Anything else reading this "
              "tree -- a build, an editor, a running server -- will see "
              "deliberately broken files while this runs.", file=sys.stderr)
        tree, throwaway = REPO, None
    else:
        tree = sandbox(REPO)
        throwaway = tree.parent
        print(f"running in {tree}")

    results_are_partial = len(checks) != len(CHECKS)
    # The same condition the publishing step below uses: a run that will
    # write the record is the run that has to be able to measure
    # everything. A label filter publishes nothing, so holding it to
    # this would only make trying one check the slow way.
    if not wanted and not results_are_partial \
            and "--stale-docs-ok" not in argv:
        stale = stale_docs()
        if stale:
            print("the generated figures in docs/ have drifted, so "
                  "tests/test_docs.py is red before anything is reverted "
                  "and the check routed to it cannot be measured. Run:",
                  file=sys.stderr)
            for name in stale:
                print(f"  python {name}", file=sys.stderr)
            print("then commit, and start the run again "
                  "(--stale-docs-ok runs anyway).", file=sys.stderr)
            return 2

    started = time.monotonic()
    try:
        results, unrestored = run_checks(checks, tree, jobs=jobs)
    finally:
        if throwaway is not None:
            shutil.rmtree(throwaway, ignore_errors=True)

    width = max(len(r[0]) for r in results)
    caught = sum(1 for _, status, _ in results if status == "caught")
    for label, status, module in results:
        tail = "" if status == "caught" else f"   <-- {module}"
        print(f"  {label:<{width}}  {status}{tail}")
    print(f"\n{caught}/{len(results)} reverts caught by the suite"
          f" ({time.monotonic() - started:.0f}s, {jobs} at a time)")

    # Published so docs/review-dispositions.md can quote a measurement
    # instead of an assertion. sync_check_counts.py used to write
    # "**N/N caught**" unconditionally -- the document's strongest evidence
    # row was generated to read as a perfect score whether or not anything
    # had ever been run. A partial run (a label filter) is not evidence
    # about the whole battery, so it does not publish.
    if not wanted and not results_are_partial:
        RESULTS_PATH.write_text(json.dumps(summarise(results), indent=2) + "\n",
                                encoding="utf-8")
        print(f"wrote {RESULTS_PATH.relative_to(REPO)}")

    # Only reachable with --in-place; in a sandbox the tree is deleted.
    if unrestored:
        print("\nWARNING: restore failed, these files are NOT as they were:",
              file=sys.stderr)
        print("\n".join(f"  {line}" for line in unrestored), file=sys.stderr)
        return 2

    return 0 if caught == len(results) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
