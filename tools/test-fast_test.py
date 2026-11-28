# SPDX-License-Identifier: MIT
"""Check that a zero Go exit cannot hide incomplete fast test selection."""

import importlib.util
import io
import json
from pathlib import Path
import unittest


SPEC = importlib.util.spec_from_file_location("test_fast", Path(__file__).with_name("test-fast.py"))
FAST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FAST)

PACKAGE = "example.org/verifier"
EXPECTED = {(PACKAGE, "TestSelected")}


def event(action, name=None, **fields):
    data = {"Action": action, "Package": PACKAGE, **fields}
    if name is not None:
        data["Test"] = name
    return json.dumps(data).encode() + b"\n"


class FastSelectionTests(unittest.TestCase):
    def check(self, *lines):
        output = io.StringIO()
        return FAST.check_events(lines, EXPECTED, output), output.getvalue()

    def test_selected_root_subtest_and_package_pass(self):
        errors, output = self.check(
            event("run", "TestSelected"),
            event("run", "TestSelected/child/with/slashes"),
            event("output", Output="fixture output\n"),
            event("pass", "TestSelected/child/with/slashes"),
            event("pass", "TestSelected"),
            event("pass"),
        )
        self.assertEqual(errors, [])
        self.assertEqual(output, "fixture output\n")

    def test_passing_package_with_no_selected_test_fails(self):
        errors, _ = self.check(event("pass"))
        self.assertEqual(errors, [f"Missing passing test {PACKAGE} TestSelected"])

    def test_skipped_subtest_fails(self):
        errors, _ = self.check(
            event("run", "TestSelected"),
            event("run", "TestSelected/child"),
            event("skip", "TestSelected/child"),
            event("pass", "TestSelected"),
            event("pass"),
        )
        self.assertTrue(errors)

    def test_missing_package_completion_fails(self):
        errors, _ = self.check(event("run", "TestSelected"), event("pass", "TestSelected"))
        self.assertEqual(errors, [f"Missing passing package {PACKAGE}"])

    def test_unexpected_repeated_or_incomplete_events_fail(self):
        for records in (
            (event("run", "TestOther"), event("pass", "TestOther")),
            (event("run", "TestSelected"),),
            (b'{"Action":\n',),
        ):
            with self.subTest(records=records):
                errors, _ = self.check(
                    event("run", "TestSelected"), *records, event("pass", "TestSelected"), event("pass")
                )
                self.assertTrue(errors)


if __name__ == "__main__":
    unittest.main()
