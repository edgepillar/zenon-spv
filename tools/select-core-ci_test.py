# SPDX-License-Identifier: GPL-3.0-only

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
import unittest


spec = spec_from_file_location("route", Path(__file__).with_name("select-core-ci.py"))
route = module_from_spec(spec)
spec.loader.exec_module(route)


def change(path, previous=b"100644", new=b"100644", kind=b"M", before=b"1"):
    return b":" + previous + b" " + new + b" " + before * 40 + b" " + b"2" * 40 + b" " + kind + b"\0" + path + b"\0"


class CoreRouteTests(unittest.TestCase):
    def setUp(self):
        self.selection = {
            "repository": route.scope.REPOSITORY, "event": "pull_request",
            "base_revision": "a" * 40, "feature_revision": "b" * 40,
            "checkout_revision": "c" * 40, "run_id": 1, "run_attempt": 1,
        }
        self.prior = {
            "selection": self.selection, "source_binding_complete": True,
            "runtime_qualification_transferred": False, "status": "RUNTIME_REQUIRED",
            "reason": "outside_documentation",
        }

    def read(self, raw, complete=True):
        def run(_root, args, cap):
            self.assertEqual(args[-3:], [self.selection["base_revision"], self.selection["checkout_revision"], "--"])
            self.assertEqual(cap, route.scope.MAX_DIFF_BYTES)
            return raw, {"actual_exit": 0, "capture_complete": complete}
        return run

    def test_reviewed_go_and_docs(self):
        patches = change(b"spv.go") + change(b"internal/verify/retention_test.go") + change(b"docs/STATUS.md")
        result = route.select(route.ROOT, self.prior, self.selection, self.read(patches))
        self.assertEqual(result["route"], "core")
        self.assertEqual(len(result["paths"]), 3)

    def test_root_package_tests_are_eligible(self):
        for name in (b"spv_test.go", b"spv_internal_test.go"):
            with self.subTest(name=name):
                result = route.select(route.ROOT, self.prior, self.selection, self.read(change(b"spv.go") + change(name)))
                self.assertEqual(result["route"], "core")

    def test_every_core_ci_package_directory_is_eligible(self):
        patches = change(b"internal/bitcoin/tx.go") + change(b"examples/verify-header-archive/main_test.go")
        result = route.select(route.ROOT, self.prior, self.selection, self.read(patches))
        self.assertEqual(result["route"], "core")
        fixture = change(b"internal/bitcoin/testdata/mainnet-vectors.json")
        self.assertEqual(route.select(route.ROOT, self.prior, self.selection, self.read(fixture))["route"], "existing")
        core = spec_from_file_location("core_packages", Path(__file__).with_name("check-core-ci.py"))
        packages = module_from_spec(core)
        core.loader.exec_module(packages)
        tested = {name[len(packages.MODULE) + 1:] for name in packages.PACKAGES if name != packages.MODULE}
        self.assertEqual(set(route.CORE_DIRECTORIES), tested)

    def test_mixed_changed_mode_unknown_and_new_files_use_existing_route(self):
        for data in (
            change(b"internal/chain/momentum.go"), change(b"internal/verify/experimental_v3_state.go"),
            change(b".github/workflows/ci.yml"), change(b"internal/testdata/control.go"),
            change(b"internal/newpackage/control.go"),
            change(b"spv.go", new=b"100755"),
            change(b"spv.go", new=b"120000"),
            change(b"spv.go", previous=b"000000", kind=b"A", before=b"0"),
            change(b"internal/conformance/Foo.go") + change(b"internal/conformance/foo.go"),
            change(b"spv.go")[:-1],
        ):
            with self.subTest(diff=data):
                result = route.select(route.ROOT, self.prior, self.selection,
                                      self.read(change(b"spv_test.go") + data))
                self.assertEqual(result["route"], "existing")

    def test_missing_source_and_main_push_use_existing_route(self):
        for selection, prior in (
            (self.selection, dict(self.prior, source_binding_complete=False)),
            (self.selection, dict(self.prior, selection={})),
            (dict(self.selection, event="push"), self.prior),
            (self.selection, dict(self.prior, status="PORTABLE_WORKFLOWS_ONLY")),
            (self.selection, dict(self.prior, runtime_qualification_transferred=True)),
        ):
            with self.subTest(selection=selection, prior=prior):
                self.assertEqual(route.select(route.ROOT, prior, selection, self.fail)["route"], "existing")
        result = route.select(route.ROOT, self.prior, self.selection, self.read(change(b"spv.go"), False))
        self.assertEqual(result["route"], "existing")

    def test_core_lane_changes_require_both_workflows(self):
        only_core_workflow = change(b".github/workflows/core-ci.yml", previous=b"000000", kind=b"A", before=b"0")
        result = route.select(route.ROOT, self.prior, self.selection,
                              self.read(change(b"spv.go") + only_core_workflow))
        self.assertEqual(result["route"], "existing")
        self.assertTrue(result["core_preview"])
        result = route.select(route.ROOT, self.prior, self.selection,
                              self.read(change(b".github/workflows/ledger-export.yml")))
        self.assertEqual(result["route"], "existing")
        self.assertFalse(result["core_preview"])


if __name__ == "__main__":
    unittest.main()
