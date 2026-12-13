#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Measure the existing short tests and core builds on one exact PR checkout."""

from collections import Counter
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
from io import BytesIO
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parent.parent
MODULE = "github.com/edgepillar/zenon-spv"
BUILD_TARGETS = ("./cmd/zenon-spv", "./cmd/fetch-bundle", "./examples/verify-bundle")


def load_tool(name, filename):
    spec = spec_from_file_location(name, ROOT / "tools" / filename)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


FAST = load_tool("test_fast", "test-fast.py")
SCOPE = load_tool("ci_change_scope", "check-ci-change-scope.py")

CAP = 16 * 1024 * 1024


class EvidenceError(ValueError):
    pass


def inspect(stream, command, expected):
    if command["state"] != "COMPLETE" or not command["output_complete"]:
        raise EvidenceError("incomplete_process")
    if command["actual_exit"] != 0:
        raise EvidenceError("nonzero_exit")
    bound = command["stdout"]
    if not 0 < bound["bytes"] <= CAP:
        raise EvidenceError("stream_size_out_of_range")

    digest = sha256()
    byte_count = 0
    running_packages = set()
    completed_packages = set()
    active_tests = set()
    counts = Counter()
    skipped_roots = []
    tests_started = set()

    for line in iter(lambda: stream.readline(1_048_577), b""):
        byte_count += len(line)
        if len(line) > 1_048_576 or byte_count > bound["bytes"]:
            raise EvidenceError("stream_size_mismatch")
        if not line.endswith(b"\n"):
            raise EvidenceError("incomplete_event")
        digest.update(line)
        try:
            event = json.loads(line)
            action = event["Action"]
        except (ValueError, KeyError, TypeError) as error:
            raise EvidenceError("invalid_event") from error
        if action == "build-fail" or action == "fail":
            raise EvidenceError("reported_failure")
        if action in ("output", "build-output"):
            continue
        package = event.get("Package")
        name = event.get("Test")
        if not isinstance(package, str) or package not in expected:
            raise EvidenceError("unexpected_package")
        if name is None:
            if action == "start" and package not in running_packages | completed_packages:
                running_packages.add(package)
            elif action in ("pass", "skip") and package in running_packages:
                if any(key[0] == package for key in active_tests):
                    raise EvidenceError("unfinished_test")
                if action == "skip" and expected[package]:
                    raise EvidenceError("test_package_skipped")
                if expected[package] and package not in tests_started:
                    raise EvidenceError("no_tests_started")
                running_packages.remove(package)
                completed_packages.add(package)
            else:
                raise EvidenceError("invalid_package_event")
            continue

        if not isinstance(name, str) or not name or len(name) > 4096 or package not in running_packages:
            raise EvidenceError("invalid_test_event")
        key = (package, name)
        if action == "run" and key not in active_tests:
            active_tests.add(key)
            tests_started.add(package)
        elif action in ("pass", "skip") and key in active_tests:
            active_tests.remove(key)
            counts[action] += 1
            if action == "skip" and re.fullmatch(r"Test[A-Za-z0-9_]{1,127}", name):
                skipped_roots.append([package, name])
        elif action not in ("pause", "cont") or key not in active_tests:
            raise EvidenceError("invalid_test_event")

    if byte_count != bound["bytes"] or digest.hexdigest() != bound["sha256"]:
        raise EvidenceError("stream_binding_mismatch")
    if completed_packages != expected.keys() or running_packages or active_tests:
        raise EvidenceError("missing_package_completion")
    return {
        "stdout": {"bytes": byte_count, "sha256": digest.hexdigest()},
        "packages": sorted(completed_packages),
        "test_results": dict(counts),
        "skipped_test_roots": sorted(skipped_roots),
    }

def capture(root, env, records, name, argv, limit=64 << 10, timeout=60):
    start = perf_counter_ns()
    raw, receipt = SCOPE.bounded_command(argv, root, limit, timeout=timeout, env=env)
    receipt["elapsed_ns"] = perf_counter_ns() - start
    records[name] = receipt
    if receipt["actual_exit"] != 0 or not receipt["capture_complete"]:
        raise EvidenceError("command_incomplete_or_failed")
    return raw


def package_inventory(raw):
    packages = {}
    for line in raw.decode("ascii").splitlines():
        name, has_tests = line.split(" ")
        if name != MODULE and not name.startswith(MODULE + "/"):
            raise EvidenceError("unexpected_inventory_package")
        if name in packages or has_tests not in ("true", "false"):
            raise EvidenceError("invalid_inventory_record")
        packages[name] = has_tests == "true"
    if MODULE not in packages or not any(packages.values()):
        raise EvidenceError("incomplete_inventory")
    return packages


def build_info(directory, extension):
    result = {}
    for target in BUILD_TARGETS:
        path = directory / (target.rsplit("/", 1)[-1] + extension)
        size = path.stat().st_size
        if size <= 0 or size > 64 << 20:
            raise EvidenceError("binary_size_out_of_range")
        digest = sha256()
        with path.open("rb") as stream:
            for chunk in iter(lambda: stream.read(64 << 10), b""):
                digest.update(chunk)
        result[target] = {"bytes": size, "sha256": digest.hexdigest()}
    return result


def measure(root, temp, env, packages, goos, phases):
    with TemporaryDirectory(prefix="core-ci-", dir=temp) as directory:
        scratch = Path(directory)
        cache = scratch / "build-cache"
        cache.mkdir()
        env = dict(env, GOCACHE=str(cache))
        for mode in ("cold", "warm"):
            phase = phases[mode] = {"commands": {}}
            started = perf_counter_ns()
            commands = phase["commands"]
            output_dir = scratch / mode
            output_dir.mkdir()
            try:
                stream = capture(root, env, commands, "short_tests",
                                 [sys.executable, "-I", "-B", str(root / "tools/test-fast.py"), "--json"],
                                 limit=CAP, timeout=360)
                command = commands["short_tests"]
                stdout = command["streams"]["stdout"]
                phase["short_tests"] = inspect(BytesIO(stream), {
                    "state": "COMPLETE", "output_complete": command["capture_complete"],
                    "actual_exit": command["actual_exit"],
                    "stdout": {"bytes": stdout["captured_bytes"], "sha256": stdout["sha256"]},
                }, packages)
                capture(root, env, commands, "build",
                        ["go", "build", "-trimpath", "-o", str(output_dir) + os.sep, *BUILD_TARGETS],
                        timeout=180)
                phase["binaries"] = build_info(output_dir, ".exe" if goos == "windows" else "")
                if goos == "linux":
                    capture(root, env, commands, "vet", ["go", "vet", *FAST.PACKAGE_PATTERNS], timeout=180)
            finally:
                phase["elapsed_ns"] = perf_counter_ns() - started


def bind_inputs(root, env, commands, revision, paths):
    inputs = {}
    for name in paths:
        source = capture(root, env, commands, "source " + name,
                         ["git", "show", revision + ":" + name], limit=256 << 10)
        with (root / name).open("rb") as stream:
            actual = stream.read((512 << 10) + 1)
        relation = "exact" if actual == source else "CRLF-only"
        if relation == "CRLF-only" and (b"\r\n" in source or actual != source.replace(b"\n", b"\r\n")):
            raise EvidenceError("source_input_mismatch")
        inputs[name] = {"git_sha256": sha256(source).hexdigest(), "checkout_sha256": sha256(actual).hexdigest(),
                        "checkout_relation": relation}
    return inputs


def main():
    env = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0",
               GOWORK="off", GOENV="off", GOFLAGS="", GOPROXY="off", GOSUMDB="off")
    report = {"format": "zenon-core-ci-comparison/v1", "state": "INCOMPLETE", "commands": {}, "phases": {}}
    temp = Path(env["RUNNER_TEMP"])
    scripts = ["tools/compare-core-ci.py", "tools/test-fast.py", "tools/check-ci-change-scope.py",
               ".github/workflows/core-ci-comparison.yml", ".github/workflows/ci.yml",
               "go.mod", "go.sum"]
    try:
        commands = report["commands"]
        revision, tree = capture(ROOT, env, commands, "checkout",
                                 ["git", "rev-parse", "HEAD", "HEAD^{tree}"]).decode("ascii").splitlines()
        if revision != env["GITHUB_SHA"] or not re.fullmatch(r"[0-9a-f]{40}", tree):
            raise EvidenceError("checkout_mismatch")
        raw = capture(ROOT, env, commands, "merge_commit", ["git", "cat-file", "commit", revision])
        header, separator, _ = raw.partition(b"\n\n")
        parents = [line[7:].decode("ascii") for line in header.splitlines() if line.startswith(b"parent ")]
        if not separator or parents != [env["CORE_BASE_REVISION"], env["CORE_FEATURE_REVISION"]]:
            raise EvidenceError("merge_parent_mismatch")
        report.update(source_revision=revision, source_tree=tree, run_id=int(env["GITHUB_RUN_ID"]),
                      run_attempt=int(env["GITHUB_RUN_ATTEMPT"]), runner_label=env["CORE_RUNNER_LABEL"],
                      base_revision=env["CORE_BASE_REVISION"], feature_revision=env["CORE_FEATURE_REVISION"],
                      image_os=env.get("ImageOS"), image_version=env.get("ImageVersion"),
                      source_inputs=bind_inputs(ROOT, env, commands, revision, scripts))
        changes = ["git", "status", "--porcelain=v1", "--untracked-files=no"]
        if capture(ROOT, env, commands, "source_clean_before", changes):
            raise EvidenceError("source_modified")
        go = json.loads(capture(ROOT, env, commands, "go_environment",
                                ["go", "env", "-json", "GOOS", "GOARCH", "GOHOSTOS", "GOHOSTARCH", "GOVERSION"]))
        targets = {"ubuntu-latest": ("linux", "amd64"), "macos-15-intel": ("darwin", "amd64"),
                   "windows-latest": ("windows", "amd64")}
        expected_target = targets[report["runner_label"]]
        if (go["GOOS"], go["GOARCH"]) != expected_target or (go["GOHOSTOS"], go["GOHOSTARCH"]) != expected_target:
            raise EvidenceError("non_native_go_target")
        report["go"] = go
        template = "{{.ImportPath}} {{if or .TestGoFiles .XTestGoFiles}}true{{else}}false{{end}}"
        expected = package_inventory(capture(ROOT, env, commands, "package_inventory",
                                             ["go", "list", "-f", template, *FAST.PACKAGE_PATTERNS]))
        report["expected_packages"] = sorted(expected)
        measure(ROOT, temp, env, expected, go["GOOS"], report["phases"])
        if capture(ROOT, env, commands, "source_clean_after", changes):
            raise EvidenceError("source_modified")
        report["state"] = "PASS"
    except (EvidenceError, ValueError, OSError, KeyError) as error:
        report["state"] = "REFUSED"
        report["reason"] = str(error) if isinstance(error, EvidenceError) else "measurement_unavailable"
    finally:
        with (temp / "core-ci-comparison.json").open("x", encoding="utf-8") as stream:
            json.dump(report, stream, sort_keys=True)
            stream.write("\n")
    return 0 if report["state"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
