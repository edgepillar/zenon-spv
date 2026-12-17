#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Discover the root module's Go fuzz targets and fuzz each one in turn.

Targets come from `go test -list '^Fuzz'`, so a new target needs no list
edit. Every target runs even after an earlier failure. `--matrix` prints the
packages that have targets as compact JSON for the fuzz workflow.
"""

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MODULE = "github.com/edgepillar/zenon-spv"
FUZZTIME = re.compile(r"[1-9][0-9]{0,4}(s|m|x)")
PACKAGE = re.compile(r"\.|\./[a-z0-9_/-]+|\./\.\.\.")
TARGET = re.compile(r"Fuzz[A-Za-z0-9_]*")


class ListingError(ValueError):
    pass


def go_environment():
    # Ambient workspace and flag settings could change discovery or skip tests.
    return dict(os.environ, GOWORK="off", GOENV="off", GOFLAGS="")


def relative_package(path):
    """Map an import path in this module to the path go test accepts."""
    if path == MODULE:
        return "."  # The root package holds the public spv API.
    if path.startswith(MODULE + "/"):
        return "./" + path[len(MODULE) + 1:]
    raise ListingError(f"fuzz targets outside this module: {path}")


def matrix_name(package):
    return "root" if package == "." else package[2:].replace("/", "-")


def parse_listing(text):
    """Return [(relative package, [targets])] from `go test -list` output."""
    packages, pending = [], []
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        if TARGET.fullmatch(fields[0]) and len(fields) == 1:
            pending.append(fields[0])
        elif fields[0] == "ok" and len(fields) >= 2:
            if pending:
                packages.append((relative_package(fields[1]), pending))
            pending = []
        elif fields[0] == "?" and len(fields) >= 2:
            pending = []  # A package without test files lists nothing.
        else:
            raise ListingError(f"unexpected go test -list line: {line.strip()[:80]}")
    if pending:
        raise ListingError("fuzz targets were listed without their package")
    return packages


def discover(packages, run=subprocess.run):
    result = run(["go", "test", "-list", "^Fuzz", *packages], cwd=ROOT, env=go_environment(),
                 capture_output=True, text=True)
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        raise ListingError("go test -list failed")
    return parse_listing(result.stdout)


def fuzz_command(package, target, fuzztime):
    return ["go", "test", "-run", "^$", "-fuzz", f"^{target}$", "-fuzztime", fuzztime, package]


def main(argv=None, run=subprocess.run, output=None):
    output = sys.stdout if output is None else output
    parser = argparse.ArgumentParser(prog="fuzz-all", allow_abbrev=False)
    parser.add_argument("--fuzztime", default="10s", help="time or iterations per target, such as 10s, 2m or 500x")
    parser.add_argument("--package", action="append", default=[], help="package such as . or ./internal/fetch (repeatable; default ./...)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--list", action="store_true", help="list the targets without fuzzing")
    mode.add_argument("--matrix", action="store_true", help="print packages with targets as JSON")
    args = parser.parse_args(argv)
    if not FUZZTIME.fullmatch(args.fuzztime):
        parser.error("--fuzztime must be like 10s, 2m or 500x")
    packages = args.package or ["./..."]
    for package in packages:
        if not PACKAGE.fullmatch(package):
            parser.error("--package must be . or a relative package path such as ./internal/fetch")

    try:
        found = discover(packages, run)
    except (ListingError, OSError) as error:
        print(f"fuzz-all: {error}", file=sys.stderr)
        return 1
    if not found:
        print("fuzz-all: no fuzz targets found", file=sys.stderr)
        return 1
    total = sum(len(targets) for _, targets in found)
    if args.matrix:
        print(json.dumps([{"package": package, "name": matrix_name(package), "targets": len(targets)}
                          for package, targets in found], separators=(",", ":")), file=output)
        return 0
    if args.list:
        for package, targets in found:
            for target in targets:
                print(f"{package} {target}", file=output)
        print(f"{total} targets in {len(found)} packages", file=output)
        return 0

    failed = []
    for package, targets in found:
        for target in targets:
            print(f"== {package} {target} ({args.fuzztime})", file=output, flush=True)
            result = run(fuzz_command(package, target, args.fuzztime), cwd=ROOT, env=go_environment())
            if result.returncode != 0:
                failed.append(f"{package} {target}")
    print(f"{total - len(failed)} of {total} targets passed", file=output)
    for item in failed:
        print(f"FAILED {item}", file=output)
    if failed:
        print("Failing inputs are under each package's testdata/fuzz directory; see docs/fuzzing.md.", file=output)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
