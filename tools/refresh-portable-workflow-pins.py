#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check or refresh the portable workflow byte pins in both of their copies.

The change-scope selector pins each portable workflow's size and SHA-256 in
PORTABLE_WORKFLOWS, and ci.yml repeats them. A workflow edit makes both
stale. This computes the values from the LF bytes Git stores and either
reports stale pins (--check) or rewrites both copies together. It changes no
other text and does not review the workflow change itself.
"""

import argparse
import hashlib
import re
import sys
from pathlib import Path

SELECTOR = "tools/check-ci-change-scope.py"
CALLER = ".github/workflows/ci.yml"
SELECTOR_PIN = re.compile(r'\("(\.github/workflows/[a-z0-9-]+\.yml)",(?:[^"]|"[^"]*")*?(\d+),\s*"([0-9a-f]{64})"\)')
CALLER_PIN = re.compile(r"required\['(\.github/workflows/[a-z0-9-]+\.yml)'\] = \(\s*'([0-9a-f]{64})', (\d+)\)")


def current(root, path):
    raw = (root / path).read_bytes().replace(b"\r\n", b"\n")
    return len(raw), hashlib.sha256(raw).hexdigest()


def refresh(root, write):
    """Return (path, old, new) for each stale pin; rewrite both files if asked."""
    selector_path, caller_path = root / SELECTOR, root / CALLER
    selector, caller = selector_path.read_text("utf-8"), caller_path.read_text("utf-8")
    selector_pins = {m.group(1): m for m in SELECTOR_PIN.finditer(selector)}
    caller_pins = {m.group(1): m for m in CALLER_PIN.finditer(caller)}
    if not selector_pins or set(selector_pins) != set(caller_pins):
        raise ValueError("the selector and ci.yml do not pin the same portable workflows")
    stale, selector_edits, caller_edits = [], [], []
    for path in sorted(selector_pins):
        size, digest = current(root, path)
        chosen = selector_pins[path]
        mirror = caller_pins[path]
        old = (int(chosen.group(2)), chosen.group(3))
        if old != (int(mirror.group(3)), mirror.group(2)):
            raise ValueError(f"{path}: the selector and ci.yml disagree")
        if old != (size, digest):
            stale.append((path, old, (size, digest)))
            between = selector[chosen.end(2):chosen.start(3)]
            selector_edits.append((chosen.start(2), chosen.end(3), f"{size}{between}{digest}"))
            caller_edits.append((mirror.start(2), mirror.end(3), f"{digest}', {size}"))
    if write and stale:
        for edits, path, text in ((selector_edits, selector_path, selector), (caller_edits, caller_path, caller)):
            for start, end, replacement in sorted(edits, reverse=True):
                text = text[:start] + replacement + text[end:]
            path.write_bytes(text.encode("utf-8"))
    return stale


def main(argv=None, output=None):
    output = sys.stdout if output is None else output
    parser = argparse.ArgumentParser(prog="refresh-portable-workflow-pins", allow_abbrev=False)
    parser.add_argument("--check", action="store_true", help="report stale pins without writing")
    parser.add_argument("--root", default=Path(__file__).resolve().parent.parent, type=Path)
    args = parser.parse_args(argv)
    try:
        stale = refresh(args.root, write=not args.check)
    except (OSError, ValueError) as error:
        print(f"refresh-portable-workflow-pins: {error}", file=output)
        return 2
    for path, (old_size, old_digest), (size, digest) in stale:
        verb = "stale" if args.check else "updated"
        print(f"{verb} {path}: {old_size} {old_digest[:12]} -> {size} {digest[:12]}", file=output)
    if not stale:
        print("all portable workflow pins match", file=output)
    return 1 if args.check and stale else 0


if __name__ == "__main__":
    sys.exit(main())
