#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Controls for fuzz target discovery and the sequential fuzz runner."""

import importlib.util
import io
import json
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("fuzz_all", Path(__file__).with_name("fuzz-all.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

LISTING = """FuzzRoot
ok  \tgithub.com/edgepillar/zenon-spv\t0.020s
FuzzA
FuzzB
ok  \tgithub.com/edgepillar/zenon-spv/internal/one\t0.012s
?   \tgithub.com/edgepillar/zenon-spv/internal/empty\t[no test files]
ok  \tgithub.com/edgepillar/zenon-spv/internal/none\t0.010s
FuzzC
ok  \tgithub.com/edgepillar/zenon-spv/tools/two\t(cached)
"""


class FakeGo:
    """Record go commands and fail the selected fuzz targets."""

    def __init__(self, listing=LISTING, fail=(), list_status=0):
        self.listing, self.fail, self.list_status, self.calls = listing, set(fail), list_status, []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        if "-list" in argv:
            return subprocess.CompletedProcess(argv, self.list_status, self.listing, "listing failed\n")
        target = argv[argv.index("-fuzz") + 1].strip("^$")
        return subprocess.CompletedProcess(argv, 1 if target in self.fail else 0)


class FuzzAllControls(unittest.TestCase):
    def run_tool(self, argv, go):
        output = io.StringIO()
        return tool.main(argv, run=go, output=output), output.getvalue()

    def test_listing_groups_targets_by_package(self):
        self.assertEqual(tool.parse_listing(LISTING),
                         [(".", ["FuzzRoot"]), ("./internal/one", ["FuzzA", "FuzzB"]), ("./tools/two", ["FuzzC"])])

    def test_listing_refuses_unexpected_shapes(self):
        for listing in ("FuzzA\n", "FuzzA\nok  \texample.com/other\t0.1s\n", "panic: init\n",
                        "FuzzA\nok  \tgithub.com/edgepillar/zenon-spv-fork/x\t0.1s\n",
                        "FuzzA extra\nok  \tgithub.com/edgepillar/zenon-spv/x\t0.1s\n"):
            with self.subTest(listing=listing), self.assertRaises(tool.ListingError):
                tool.parse_listing(listing)

    def test_every_target_runs_after_a_failure(self):
        go = FakeGo(fail={"FuzzA"})
        status, output = self.run_tool(["--fuzztime", "2s"], go)
        self.assertEqual(status, 1)
        runs = [call for call in go.calls if "-fuzz" in call]
        self.assertEqual(runs, [tool.fuzz_command(".", "FuzzRoot", "2s"),
                                tool.fuzz_command("./internal/one", "FuzzA", "2s"),
                                tool.fuzz_command("./internal/one", "FuzzB", "2s"),
                                tool.fuzz_command("./tools/two", "FuzzC", "2s")])
        self.assertIn("3 of 4 targets passed", output)
        self.assertIn("FAILED ./internal/one FuzzA", output)

    def test_success_lists_and_matrix(self):
        status, output = self.run_tool([], FakeGo())
        self.assertEqual((status, output.splitlines()[-1]), (0, "4 of 4 targets passed"))
        status, output = self.run_tool(["--list"], FakeGo())
        self.assertEqual(status, 0)
        self.assertEqual(output.splitlines(), [". FuzzRoot", "./internal/one FuzzA", "./internal/one FuzzB",
                                               "./tools/two FuzzC", "4 targets in 3 packages"])
        status, output = self.run_tool(["--matrix"], FakeGo())
        self.assertEqual(status, 0)
        self.assertEqual(json.loads(output), [
            {"package": ".", "name": "root", "targets": 1},
            {"package": "./internal/one", "name": "internal-one", "targets": 2},
            {"package": "./tools/two", "name": "tools-two", "targets": 1}])

    def test_selected_packages_reach_discovery(self):
        go = FakeGo()
        self.run_tool(["--list", "--package", ".", "--package", "./internal/one", "--package", "./tools/two"], go)
        self.assertEqual(go.calls[0], ["go", "test", "-list", "^Fuzz", ".", "./internal/one", "./tools/two"])

    def test_discovery_failures_and_empty_results_fail(self):
        for go in (FakeGo(list_status=1), FakeGo(listing="ok  \tgithub.com/edgepillar/zenon-spv/x\t0.1s\n")):
            with self.subTest(status=go.list_status):
                status, _ = self.run_tool(["--list"], go)
                self.assertEqual(status, 1)
                self.assertEqual(len(go.calls), 1)

    def test_invalid_arguments_are_refused_before_go(self):
        for argv in (["--fuzztime", "1h"], ["--fuzztime", "0s"], ["--fuzztime", "10"],
                     ["--package", "../outside"], ["--package", "./x;rm"], ["--package", ".."],
                     ["--list", "--matrix"]):
            with self.subTest(argv=argv), self.assertRaises(SystemExit):
                go = FakeGo()
                try:
                    self.run_tool(argv, go)
                finally:
                    self.assertEqual(go.calls, [])

    def test_go_environment_disables_ambient_settings(self):
        environment = tool.go_environment()
        self.assertEqual((environment["GOWORK"], environment["GOENV"], environment["GOFLAGS"]), ("off", "off", ""))

    def test_repository_targets_are_discovered(self):
        found = tool.discover(["./..."])
        self.assertGreaterEqual(sum(len(targets) for _, targets in found), 44)
        self.assertIn("FuzzEndpointKeyIsStable", dict(found)["./internal/fetch"])
        self.assertIn("FuzzPublicBundleInputs", dict(found)["."])


if __name__ == "__main__":
    unittest.main()
