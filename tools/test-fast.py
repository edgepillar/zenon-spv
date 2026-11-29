#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Run and check the reviewed native test selection for local feedback."""

import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parent.parent
MODULE = "github.com/edgepillar/zenon-spv"
TESTS = {
    "internal/chain": (
        "TestCandidateV3HeaderRecordedNodeBytes",
        "TestCandidateV3HeaderVersionBoundary",
        "TestMomentumContentHashSerializationContract",
        "TestMomentumContentHash_KnownFixture",
    ),
    "internal/proof": (
        "TestBundleDecodeCountLimits",
        "TestCandidateBatchEntryRecordedNodeValues",
        "TestCandidateBatchEntryRejectsNoncanonicalLayout",
        "TestCandidateDomainContextConfigCanonical",
        "TestCandidateSMTClaimBindings",
        "TestCandidateSMTRecordedNodeCases",
        "TestCandidateSMTResourceLimits",
    ),
    "internal/verify": (
        "TestExperimentalBatchContextOwnedWorkflowAndIndependentBytes",
        "TestExperimentalBatchContextRequiredRowsNoAbsenceFallback",
        "TestExperimentalV3OwnedHeaderRootFlow",
        "TestRequireContextFingerprintUsesOwnedSettings",
        "TestVerifyCommitment_Accept",
        "TestVerifyHeaders_AcceptValidWindow",
        "TestVerifyHeaders_WindowNotMet",
        "TestVerifySegment_AllAccept",
    ),
    "cmd/zenon-spv": (
        "TestContextPinPreservesOutcomesAndRejectsPolicyDrift",
        "TestExperimentalBatchContextCLIConsumerAndGateway",
        "TestExperimentalBatchContextCLIFailuresAndBounds",
        "TestPreflightBundleBounds_AggregateCapsDoNotFireUnderCap",
        "TestRetainedQueryNodeEvidenceAndReadOnlyState",
    ),
}


def check_events(stream, expected, output):
    packages = {package for package, _ in expected}
    started, passed, completed_packages = set(), set(), set()
    inconsistent = False
    for raw in stream:
        try:
            event = json.loads(raw)
        except ValueError:
            output.write(raw.decode("utf-8", errors="replace"))
            inconsistent = True
            continue
        if not isinstance(event, dict) or not raw.endswith(b"\n"):
            inconsistent = True
            continue
        action = event.get("Action")
        if action in ("output", "build-output"):
            message = event.get("Output")
            if isinstance(message, str):
                output.write(message)
            continue
        if action in ("fail", "skip", "build-fail"):
            inconsistent = True
            continue
        if action not in ("run", "pass"):
            continue

        package, name = event.get("Package"), event.get("Test")
        if not isinstance(package, str) or package not in packages or package in completed_packages:
            inconsistent = True
            continue
        if action == "pass" and name is None:
            completed_packages.add(package)
            continue
        if not isinstance(name, str) or (package, name.partition("/")[0]) not in expected:
            inconsistent = True
            continue

        test = (package, name)
        if action == "run" and test not in started:
            started.add(test)
        elif action == "pass" and test in started and test not in passed:
            passed.add(test)
        else:
            inconsistent = True

    errors = []
    if inconsistent or started != passed:
        errors.append("The Go test stream contains skipped, failed, or inconsistent results.")
    for package, name in sorted(expected - passed):
        errors.append(f"Missing passing test {package} {name}")
    for package in sorted(packages - completed_packages):
        errors.append(f"Missing passing package {package}")
    return errors


def main():
    expected = {(f"{MODULE}/{path}", name) for path, names in TESTS.items() for name in names}
    pattern = "^(" + "|".join(re.escape(name) for name in sorted({name for _, name in expected})) + ")$"
    argv = ["go", "test", "-json", "-count=1", "-timeout=2m", "-run", pattern,
            *(f"./{path}" for path in TESTS)]
    try:
        with subprocess.Popen(argv, cwd=ROOT, env=dict(os.environ, GOWORK="off"), stdout=subprocess.PIPE) as process:
            errors = check_events(process.stdout, expected, sys.stdout)
            code = process.wait()
    except OSError as error:
        print(f"Unable to run the fast native tests ({error.strerror}).", file=sys.stderr)
        return 1
    if code != 0:
        return code if code > 0 else 128 - code
    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1
    print(f"Fast native tests passed ({len(expected)} roots in {len(TESTS)} packages).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
