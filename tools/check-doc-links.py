#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Check relative links and heading anchors in tracked Markdown files.

Inline links and reference definitions must name an existing file or
directory. A link into a Markdown file must also name one of its headings,
using GitHub's anchor rules, or an explicit <a id> or <a name>. Absolute URLs
and fenced code are not checked. The historical review findings keep their
original editor-style file:line links and are skipped.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

SKIP = re.compile(r"docs/adversarial-review-findings-[a-z]+\.md\Z")
FENCE = re.compile(r"^\s*(`{3,}|~{3,})(.*)$")
INLINE = re.compile(r"\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REFERENCE = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$")
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
EXPLICIT = re.compile(r"<a\s+(?:id|name)=\"([^\"]+)\"", re.IGNORECASE)
SCHEME = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*:")


def prose_lines(text):
    """Yield (line number, line) outside fenced code blocks.

    A fence closes only on the same character repeated at least as often and
    with nothing after it, so a ```` block can show ``` examples.
    """
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE.match(line)
        if fence is None:
            # A backtick fence's info string cannot contain backticks.
            if match and not (match.group(1)[0] == "`" and "`" in match.group(2)):
                fence = match.group(1)
                continue
            yield number, line
        elif match and match.group(1)[0] == fence[0] and len(match.group(1)) >= len(fence) and not match.group(2).strip():
            fence = None


def slug(heading):
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>]+>", "", text).lower()
    text = "".join(c for c in text if c.isalnum() or c in "_- " or c in "‍")
    return text.replace(" ", "-")


def anchors(text):
    """Heading slugs are lowercase; explicit HTML ids keep their case."""
    found, seen = set(), {}
    for _, line in prose_lines(text):
        found.update(m.group(1) for m in EXPLICIT.finditer(line))
        heading = HEADING.match(line)
        if heading:
            base = slug(heading.group(2))
            count = seen.get(base, 0)
            seen[base] = count + 1
            found.add(base if count == 0 else f"{base}-{count}")
    return found


def links(text):
    for number, line in prose_lines(text):
        line = re.sub(r"``[^`]*``|`[^`]*`", "", line)
        for match in INLINE.finditer(line):
            yield number, match.group(1)
        reference = REFERENCE.match(line)
        if reference:
            yield number, reference.group(1)


def check(root, files):
    root = root.resolve()
    cache, problems, checked = {}, [], 0
    for name in files:
        if SKIP.fullmatch(name):
            continue
        source = root / name
        text = source.read_text("utf-8")
        for number, target in links(text):
            if SCHEME.match(target) or target.startswith("//"):
                continue
            checked += 1
            path, _, fragment = target.partition("#")
            resolved = (source.parent / path).resolve() if path else source
            if path and not resolved.exists():
                problems.append(f"{name}:{number}: missing target {target}")
                continue
            if fragment and resolved.suffix == ".md" and resolved.is_file():
                if resolved not in cache:
                    cache[resolved] = anchors(resolved.read_text("utf-8"))
                found = cache[resolved]
                if fragment not in found and fragment.lower() not in found:
                    problems.append(f"{name}:{number}: missing anchor {target}")
    return checked, problems


def tracked_markdown(root):
    raw = subprocess.run(["git", "ls-files", "-z", "--", "*.md"], cwd=root,
                         capture_output=True, check=True).stdout
    return sorted(name for name in raw.decode("utf-8").split("\0") if name)


def main(argv=None, output=None):
    output = sys.stdout if output is None else output
    parser = argparse.ArgumentParser(prog="check-doc-links", allow_abbrev=False)
    parser.add_argument("--root", default=Path(__file__).resolve().parent.parent, type=Path)
    args = parser.parse_args(argv)
    files = tracked_markdown(args.root)
    checked, problems = check(args.root, files)
    for problem in problems:
        print(problem, file=output)
    print(f"{len(files)} Markdown files, {checked} relative links, {len(problems)} broken", file=output)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
