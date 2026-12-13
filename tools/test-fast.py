#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run the short Go suite for all native core packages."""

import argparse
import os
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent


PACKAGE_PATTERNS = (".", "./cmd/...", "./internal/...", "./examples/...")


def main(*, json_output=False):
    argv = [
        "go", "test", "-short", "-count=1", "-timeout=2m",
        *PACKAGE_PATTERNS,
    ]
    if json_output:
        argv.insert(2, "-json")
    # A configured -run, -skip, or -list could silently omit tests.
    env = dict(os.environ, GOWORK="off", GOENV="off", GOFLAGS="")
    try:
        result = subprocess.run(argv, cwd=ROOT, env=env)
    except OSError as error:
        print(f"Unable to run the fast native tests ({error.strerror}).", file=sys.stderr)
        return 1
    return result.returncode if result.returncode >= 0 else 128 - result.returncode


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="emit Go test events")
    sys.exit(main(json_output=parser.parse_args().json))
