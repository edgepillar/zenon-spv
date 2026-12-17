#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Controls for the Markdown link checker on a synthetic tree."""

import importlib.util
import io
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("doc_links", Path(__file__).with_name("check-doc-links.py"))
tool = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tool)

TARGET = """# Target page

## Repeated
## Repeated
## `Code` and *emphasis*: a [link](x.md)
<a id="explicit-anchor"></a>
<a id="MixedCase"></a>

````md
```sh
## Not a heading inside a longer fence
```
````

```md
## Not a heading
```
"""


class DocLinkControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="doc-links-")
        self.root = Path(self.temporary.name)
        (self.root / "docs").mkdir()
        (self.root / "docs" / "target.md").write_text(TARGET, "utf-8")
        (self.root / "tools").mkdir()
        (self.root / "tools" / "x.py").write_text("", "utf-8")

    def tearDown(self):
        self.temporary.cleanup()

    def run_check(self, text, name="docs/source.md"):
        (self.root / name).write_text(text, "utf-8")
        return tool.check(self.root, [name])

    def test_valid_links_and_anchors_pass(self):
        checked, problems = self.run_check("\n".join([
            "[a](target.md) [b](target.md#target-page) [c](target.md#repeated)",
            "[d](target.md#repeated-1) [e](target.md#code-and-emphasis-a-link)",
            "[f](target.md#explicit-anchor) [g](../tools/x.py) [h](../tools/) [m](target.md#MixedCase)",
            "[i](#local) [j](https://example.com/missing.md) [k](mailto:a@example.com)",
            "`[not](checked.md)` and ``[also](not-checked.md)``",
            "[label]: target.md#repeated",
            "```", "[fenced](missing.md)", "```",
            "## Local",
        ]))
        self.assertEqual(problems, [])
        self.assertEqual(checked, 11)

    def test_missing_files_and_anchors_are_reported(self):
        _, problems = self.run_check("\n".join([
            "[a](missing.md)",
            "[b](target.md#not-a-heading)",
            "[c](target.md#repeated-2)",
            "[label]: ../tools/missing.py",
            "[d](#nowhere)",
            "[e](target.md#mixedcase)",
            "[f](target.md#not-a-heading-inside-a-longer-fence)",
        ]))
        self.assertEqual(problems, [
            "docs/source.md:1: missing target missing.md",
            "docs/source.md:2: missing anchor target.md#not-a-heading",
            "docs/source.md:3: missing anchor target.md#repeated-2",
            "docs/source.md:4: missing target ../tools/missing.py",
            "docs/source.md:5: missing anchor #nowhere",
            "docs/source.md:6: missing anchor target.md#mixedcase",
            "docs/source.md:7: missing anchor target.md#not-a-heading-inside-a-longer-fence",
        ])

    def test_nested_fences_hide_their_contents(self):
        checked, problems = self.run_check("\n".join([
            "````md", "```sh", "[inner](missing.md)", "```", "[still](missing.md)", "````",
            "~~~", "```", "[tilde](missing.md)", "~~~",
            "```js", "[code](missing.md)", "```", "[after](target.md)",
        ]))
        self.assertEqual((checked, problems), (1, []))

    def test_historical_findings_are_skipped(self):
        checked, problems = self.run_check("[editor](internal/x.go:12)",
                                           name="docs/adversarial-review-findings-claude.md")
        self.assertEqual((checked, problems), (0, []))

    def test_repository_links_resolve(self):
        output = io.StringIO()
        self.assertEqual(tool.main([], output), 0, output.getvalue())


if __name__ == "__main__":
    unittest.main()
