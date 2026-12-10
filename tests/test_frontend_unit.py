"""The frontend's behaviour tests, and nothing else.

`node --test "tests/frontend/*.test.ts"` -- the unit tests over the pure
modules in frontend/src (finder, history, queue, render, text, and dom
against fakes) -- run inside the Python suite.

They are a module of their own so that a red run here means one thing: some
behaviour changed. tests/test_frontend_js.py also runs the type-check,
ESLint, Stylelint and the build-drift check, any of which goes red for an
edit that is merely untidy; tools/revert_checks.py routes the reverts of
pure-module fixes here, so a revert is only ever scored "caught" by a test
of what the code does.

Skips only when Node or node_modules is absent, as on the Python-only
service image.
"""

import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NODE = shutil.which("node") or ""
# Quoted for Node, not expanded by a shell: `node --test` globs it itself, so
# the set of files is the one npm test runs.
PATTERN = "tests/frontend/*.test.ts"


def _toolchain_missing() -> str:
    if not NODE:
        return "node is not installed"
    if not os.path.isdir(os.path.join(ROOT, "node_modules", ".bin")):
        return "node_modules is missing: run `npm ci` first"
    return ""


@unittest.skipIf(_toolchain_missing(), _toolchain_missing() or "toolchain present")
class TestTheNodeUnitTests(unittest.TestCase):

    def test_the_unit_tests_pass(self):
        """`npm test` used to be `node --test tests/frontend/`, which Node 22
        reads as a module path and fails on before running anything; and a
        glob that matched nothing would pass with zero tests. So the count
        is checked as well as the exit code, and the failures are quoted."""
        proc = subprocess.run([NODE, "--test", PATTERN], cwd=ROOT, capture_output=True,
                              text=True, timeout=300, check=False)
        output = proc.stdout + proc.stderr
        ran = re.search(r"^# tests (\d+)$", output, re.M)
        self.assertIsNotNone(ran, f"no TAP summary in the output:\n{output[-20000:]}")
        assert ran is not None
        self.assertGreater(int(ran.group(1)), 0, "node --test ran no tests")
        failures = [block for block in re.split(r"(?m)^(?=not ok )", output)
                    if block.startswith("not ok ")]
        self.assertEqual(proc.returncode, 0, "".join(failures)[:20000] or output[-20000:])
        self.assertRegex(output, r"(?m)^# fail 0$")


if __name__ == "__main__":
    unittest.main()
