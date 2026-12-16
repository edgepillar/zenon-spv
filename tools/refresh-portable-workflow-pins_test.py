#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Controls for refreshing the portable workflow byte pins in a copied tree."""

import importlib.util
import io
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("refresh_pins", Path(__file__).with_name("refresh-portable-workflow-pins.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)


class RefreshPortableWorkflowPins(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="refresh-pins-")
        self.root = Path(self.temporary.name)
        selector = (ROOT / tool.SELECTOR).read_text("utf-8")
        paths = [m.group(1) for m in tool.SELECTOR_PIN.finditer(selector)]
        self.assertEqual(len(paths), 5)
        for path in [tool.SELECTOR, tool.CALLER, *paths]:
            (self.root / path).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, self.root / path)
        self.paths = paths

    def tearDown(self):
        self.temporary.cleanup()

    def run_tool(self, *args):
        output = io.StringIO()
        return tool.main([*args, "--root", str(self.root)], output), output.getvalue()

    def test_repository_pins_are_current(self):
        self.assertEqual(self.run_tool("--check"), (0, "all portable workflow pins match\n"))

    def test_refresh_rewrites_only_both_copies_of_the_changed_pin(self):
        target = self.root / self.paths[1]
        before = {p: (self.root / p).read_bytes() for p in (tool.SELECTOR, tool.CALLER)}
        target.write_bytes(target.read_bytes() + b"# changed\n")
        code, text = self.run_tool("--check")
        self.assertEqual(code, 1)
        self.assertIn("stale " + self.paths[1], text)
        self.assertEqual({p: (self.root / p).read_bytes() for p in before}, before)

        self.assertEqual(self.run_tool()[0], 0)
        self.assertEqual(self.run_tool("--check")[0], 0)
        size, digest = tool.current(self.root, self.paths[1])
        for path, old in before.items():
            new = (self.root / path).read_bytes()
            self.assertIn(digest.encode(), new)
            self.assertIn(str(size).encode(), new)
            # Only the changed workflow's size and digest differ.
            self.assertEqual(len(new.splitlines()), len(old.splitlines()))
            changed = [a for a, b in zip(old.splitlines(), new.splitlines()) if a != b]
            self.assertLessEqual(len(changed), 2, path)

        target.write_bytes(target.read_bytes()[:-len(b"# changed\n")])
        self.assertEqual(self.run_tool()[0], 0)
        self.assertEqual({p: (self.root / p).read_bytes() for p in before}, before)

    def test_disagreeing_copies_are_refused_without_writing(self):
        caller = self.root / tool.CALLER
        text = caller.read_text("utf-8")
        match = tool.CALLER_PIN.search(text)
        caller.write_text(text[:match.start(2)] + "0" * 64 + text[match.end(2):], "utf-8")
        before = (self.root / tool.SELECTOR).read_bytes()
        code, text = self.run_tool()
        self.assertEqual(code, 2)
        self.assertIn("disagree", text)
        self.assertEqual((self.root / tool.SELECTOR).read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
