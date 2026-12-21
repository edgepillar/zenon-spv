# SPDX-License-Identifier: GPL-3.0-only

from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest


spec = spec_from_file_location("core_ci", Path(__file__).with_name("check-core-ci.py"))
core = module_from_spec(spec)
spec.loader.exec_module(core)


def events(actions):
    return b"".join(
        (json.dumps(dict(Action=action, Package=core.MODULE, **fields)) + "\n").encode("ascii")
        for action, fields in actions
    )


class CoreEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.expected = {core.MODULE}
        self.run = [
            ("start", {}),
            ("run", {"Test": "TestRead"}),
            ("pass", {"Test": "TestRead"}),
            ("run", {"Test": "TestOther/private-fixture"}),
            ("skip", {"Test": "TestOther/private-fixture"}),
            ("pass", {}),
        ]

    def test_complete_test_stream(self):
        result = core.inspect_events(events(self.run), self.expected)
        self.assertEqual(result["package_results"], {core.MODULE: {"pass": 1, "skip": 1}})
        self.assertEqual(result["test_roots"], {core.MODULE: {"TestRead": "pass"}})
        self.assertEqual(result["skips"][0]["root"], "TestOther")
        self.assertNotIn("private-fixture", str(result))

    def test_partial_or_unexpected_stream_refuses(self):
        for data, expected in (
            (events(self.run)[:-1], self.expected),
            (events(self.run[:-1]), self.expected),
            (events(self.run[:5] + [("skip", {})]), self.expected),
            (events(self.run[:-1] + [("fail", {})]), self.expected),
            (events(self.run), self.expected | {core.MODULE + "/other"}),
            (events(self.run[:3] + self.run[1:3] + self.run[3:]), self.expected),
        ):
            with self.subTest(data=data), self.assertRaises(core.Refused):
                core.inspect_events(data, expected)

    def test_runnable_public_examples_are_tested_and_built(self):
        examples = core.ROOT / "examples"
        runnable = {path.parent.relative_to(core.ROOT).as_posix()
                    for path in examples.glob("*/main.go")}
        self.assertTrue(runnable)
        self.assertEqual({path for path in core.PACKAGES if path.startswith(core.MODULE + "/examples/")},
                         {core.MODULE + "/" + path for path in runnable})
        self.assertEqual({path for path in core.BUILD_TARGETS if path.startswith("./examples/")},
                         {"./" + path for path in runnable})

    def test_projection_only_contains_exact_selected_research_inputs(self):
        materialized = b"".join(b"H " + name.encode("ascii") + b"\0" for name in sorted(core.RESEARCH_INPUTS))
        other = (core.RESEARCH + "research-only.go").encode("ascii") + b"\0"
        self.assertEqual(core.research_checkout(materialized + b"S " + other), core.RESEARCH_INPUTS)
        for data in (materialized + b"H " + other, materialized[:-1],
                     materialized[materialized.index(b"\0") + 1:], materialized + materialized):
            with self.subTest(data=data), self.assertRaises(core.Refused):
                core.research_checkout(data)

    def test_every_tracked_root_go_file_is_checked_out(self):
        names = ("notices_test.go", "spv.go", "spv_internal_test.go", "spv_test.go")
        listed = b"".join(b"H " + name.encode("ascii") + b"\0" for name in names)
        self.assertEqual(core.root_go_checkout(listed), set(names))
        for data in (listed + b"S spv_new_test.go\0", listed[:-1], listed + b"H cmd/main.go\0",
                     listed + b"H README.md\0", listed + listed, b"H spv_test.go\0"):
            with self.subTest(data=data), self.assertRaises(core.Refused):
                core.root_go_checkout(data)


if __name__ == "__main__":
    unittest.main()
