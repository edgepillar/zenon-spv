# SPDX-License-Identifier: MIT
"""Check collection of short Go tests and propagation of the Go tool exit."""

import contextlib
import errno
import importlib.util
import io
import os
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location("test_fast", Path(__file__).with_name("test-fast.py"))
FAST = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(FAST)


class FastSuiteTests(unittest.TestCase):
    def test_runs_short_suite_in_all_core_package_trees(self):
        ambient = {
            "PATH": "local-toolchain",
            "GOWORK": "unrelated.go.work",
            "GOENV": "unrelated-go-env",
            "GOFLAGS": "-run=^$",
        }
        with patch.dict(os.environ, ambient, clear=True):
            with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
                self.assertEqual(FAST.main(), 0)

        run.assert_called_once_with(
            ["go", "test", "-short", "-count=1", "-timeout=2m",
             ".", "./cmd/...", "./internal/...", "./examples/..."],
            cwd=Path(__file__).resolve().parent.parent,
            env={"PATH": "local-toolchain", "GOWORK": "off", "GOENV": "off", "GOFLAGS": ""},
        )

    def test_json_output_preserves_the_short_suite_selection(self):
        with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], 0)) as run:
            self.assertEqual(FAST.main(json_output=True), 0)

        self.assertEqual(
            run.call_args.args[0],
            ["go", "test", "-json", "-short", "-count=1", "-timeout=2m",
             ".", "./cmd/...", "./internal/...", "./examples/..."],
        )

    def test_preserves_nonzero_exit_and_signal_status(self):
        for result, expected in ((1, 1), (2, 2), (-9, 137)):
            with self.subTest(result=result):
                with patch.object(subprocess, "run", return_value=subprocess.CompletedProcess([], result)):
                    self.assertEqual(FAST.main(), expected)

    def test_missing_go_tool_fails(self):
        missing = FileNotFoundError(errno.ENOENT, "Go executable unavailable")
        with patch.object(subprocess, "run", side_effect=missing):
            with contextlib.redirect_stderr(io.StringIO()) as stderr:
                self.assertEqual(FAST.main(), 1)
        self.assertIn("Unable to run the fast native tests", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
