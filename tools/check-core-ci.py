# SPDX-License-Identifier: GPL-3.0-only
"""Run and record the full core package suite on a projected CI checkout."""

from collections import Counter
from hashlib import sha256
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import re
import sys
from tempfile import TemporaryDirectory
from time import perf_counter_ns


ROOT = Path(__file__).resolve().parent.parent
MODULE = "github.com/edgepillar/zenon-spv"
CORE = (".", "./cmd/...", "./internal/...", "./examples/...")
PACKAGES = frozenset(MODULE + suffix for suffix in (
    "", "/cmd/fetch-bundle", "/cmd/zenon-spv", "/examples/verify-bundle",
    "/examples/verify-header-archive",
    "/internal/bitcoin", "/internal/buildinfo", "/internal/chain", "/internal/conformance",
    "/internal/fetch", "/internal/proof", "/internal/statelock", "/internal/syncer",
    "/internal/verify",
))
BUILD_TARGETS = (
    "./cmd/fetch-bundle", "./cmd/zenon-spv", "./examples/verify-bundle",
    "./examples/verify-header-archive",
)
RESEARCH = "tools/gen-state-root-vectors/"
RESEARCH_INPUTS = frozenset(RESEARCH + name for name in (
    "batch-entry-abi_test.go.txt", "candidate-v3-rpc-capture_test.go.txt",
    "domain-context-abi_test.go.txt", "first-v3-header-capture_test.go.txt",
    "selected-devnet-genesis-lifecycle_test.go.txt", "testdata/candidate-v3-balances.json",
))
INPUTS = (
    ".github/workflows/ci.yml", ".github/workflows/core-ci.yml",
    "go.mod", "go.sum", "tools/check-core-ci.py", "tools/check-core-ci_test.py",
    "tools/check-ci-change-scope.py",
)
PLATFORMS = {"ubuntu-latest": "linux", "macos-15-intel": "darwin", "windows-latest": "windows"}
STREAM_LIMIT = 24 << 20
SAFE_ROOT = re.compile(r"(?:Test|Fuzz|Example)[A-Za-z0-9_]{0,127}\Z")
OID = re.compile(r"[0-9a-f]{40}\Z")

spec = spec_from_file_location("ci_scope_capture", ROOT / "tools/check-ci-change-scope.py")
capture_tool = module_from_spec(spec)
spec.loader.exec_module(capture_tool)


class Refused(ValueError):
    pass


def inspect_events(raw, expected=PACKAGES):
    running, finished, active, outcomes = set(), set(), set(), {}
    counts = {name: Counter() for name in expected}
    for line in raw.splitlines(keepends=True):
        if not line.endswith(b"\n") or len(line) > 1 << 20:
            raise Refused("incomplete_or_oversized_test_event")
        try:
            row = json.loads(line)
            action = row["Action"]
        except (KeyError, TypeError, ValueError) as error:
            raise Refused("invalid_test_event") from error
        if action in ("output", "build-output"):
            continue
        package, test = row.get("Package"), row.get("Test")
        if not isinstance(package, str) or package not in expected:
            raise Refused("unexpected_test_package")
        if test is None:
            if action == "start" and package not in running | finished:
                running.add(package)
            elif (action == "pass" and package in running and counts[package]["pass"]
                  and not any(key[0] == package for key in active)):
                running.remove(package)
                finished.add(package)
            else:
                raise Refused("invalid_package_completion")
            continue
        if not isinstance(test, str) or not 0 < len(test) <= 4096 or package not in running:
            raise Refused("invalid_test_identity")
        key = (package, test)
        if action == "run" and key not in active and key not in outcomes:
            active.add(key)
        elif action in ("pass", "skip") and key in active:
            active.remove(key)
            outcomes[key] = action
            counts[package][action] += 1
        elif action not in ("pause", "cont") or key not in active:
            raise Refused("invalid_test_completion")
    if finished != expected or running or active:
        raise Refused("incomplete_test_inventory")
    # Compare exact outcome identities without publishing arbitrary subtest text.
    rows = sorted((pkg, name, result) for (pkg, name), result in outcomes.items())
    encoded = json.dumps(rows, separators=(",", ":")).encode("ascii")
    roots = {pkg: {} for pkg in sorted(finished)}
    for pkg, name, result in rows:
        if "/" not in name:
            if not SAFE_ROOT.fullmatch(name):
                raise Refused("invalid_test_root")
            roots[pkg][name] = result
    skips = [{"package": pkg, "root": name.split("/", 1)[0],
              "name_sha256": sha256(name.encode("utf-8")).hexdigest()}
             for pkg, name, result in rows
             if result == "skip" and SAFE_ROOT.fullmatch(name.split("/", 1)[0])]
    if len(skips) != sum(c["skip"] for c in counts.values()):
        raise Refused("invalid_skip_identity")
    return {"outcomes_sha256": sha256(encoded).hexdigest(),
            "package_results": {p: dict(counts[p]) for p in sorted(finished)},
            "test_roots": roots, "skips": skips}


def research_checkout(raw):
    present = set()
    if not raw.endswith(b"\0"):
        raise Refused("incomplete_research_inventory")
    for row in raw[:-1].split(b"\0"):
        state, _, name = row.partition(b" ")
        path = name.decode("ascii")
        if state not in (b"H", b"S") or not path.startswith(RESEARCH):
            raise Refused("invalid_research_inventory")
        if state == b"H":
            if path in present:
                raise Refused("duplicate_research_input")
            present.add(path)
    if present != RESEARCH_INPUTS:
        raise Refused("unexpected_research_projection")
    return present


def root_go_checkout(raw):
    # Core tests build the root package from the sparse checkout, so a tracked
    # root Go file left out of it would drop its tests without a failure.
    names = set()
    if not raw.endswith(b"\0"):
        raise Refused("incomplete_root_go_inventory")
    for row in raw[:-1].split(b"\0"):
        state, _, name = row.partition(b" ")
        path = name.decode("ascii")
        if "/" in path or not path.endswith(".go") or path in names:
            raise Refused("invalid_root_go_inventory")
        if state != b"H":
            raise Refused("root_go_file_not_checked_out")
        names.add(path)
    if "spv.go" not in names:
        raise Refused("invalid_root_go_inventory")
    return names


def command(env, records, label, args, limit=64 << 10, timeout=15):
    start = perf_counter_ns()
    raw, receipt = capture_tool.bounded_command(args, ROOT, limit, timeout=timeout, env=env)
    receipt["elapsed_ns"] = perf_counter_ns() - start
    records[label] = receipt
    if receipt["actual_exit"] != 0 or not receipt["capture_complete"]:
        raise Refused("command_did_not_complete")
    return raw


def exact_input(env, records, name):
    source = command(env, records, "source:" + name, ["git", "show", "HEAD:" + name], 512 << 10)
    path = ROOT / name
    if not path.is_file() or path.is_symlink() or path.stat().st_size > 512 << 10:
        raise Refused("invalid_checkout_input")
    installed = path.read_bytes()
    if installed != source and not (b"\r\n" not in source and installed == source.replace(b"\n", b"\r\n")):
        raise Refused("checkout_input_mismatch")
    if name.startswith(RESEARCH) and installed != source:
        raise Refused("research_input_bytes_changed")
    return {"bytes": len(source), "sha256": sha256(source).hexdigest()}


def phase(env, root, report, race, goos):
    records = report["commands"] = {}
    binaries = root / "binaries"
    binaries.mkdir()
    start = perf_counter_ns()
    try:
        tests = ["go", "test", "-json", "-count=1", "-timeout=8m"]
        if race:
            tests += ["-race", "-covermode=atomic"]
        raw = command(env, records, "tests", [*tests, *CORE], STREAM_LIMIT, timeout=510)
        report["tests"] = inspect_events(raw)
        command(env, records, "build", [
            "go", "build", "-trimpath", "-o", str(binaries) + os.sep, *BUILD_TARGETS,
        ], timeout=120)
        suffix = ".exe" if goos == "windows" else ""
        pins = {}
        for target in BUILD_TARGETS:
            binary = binaries / (target.rsplit("/", 1)[1] + suffix)
            if not binary.is_file() or not 0 < binary.stat().st_size <= 64 << 20:
                raise Refused("invalid_core_binary")
            with binary.open("rb") as stream:
                digest = sha256()
                for chunk in iter(lambda: stream.read(64 << 10), b""):
                    digest.update(chunk)
            pins[target] = {"bytes": binary.stat().st_size, "sha256": digest.hexdigest()}
        report["binaries"] = pins
    finally:
        report["elapsed_ns"] = perf_counter_ns() - start


def qualify(report, env, scratch):
    records = report["commands"]
    git = lambda label, *args: command(env, records, label, ["git", *args])
    revision, tree = git("source", "rev-parse", "HEAD", "HEAD^{tree}").decode("ascii").splitlines()
    if revision != env["GITHUB_SHA"] or not all(OID.fullmatch(x) for x in (revision, tree)):
        raise Refused("checkout_mismatch")
    parents = git("parents", "show", "-s", "--format=%P", revision).decode("ascii").split()
    if parents != [env["CORE_BASE_REVISION"], env["CORE_FEATURE_REVISION"]]:
        raise Refused("merge_parent_mismatch")
    changes = ("status", "--porcelain=v1", "--untracked-files=no")
    if git("clean_before", *changes):
        raise Refused("source_modified")
    root_go_checkout(git("root_go_inventory", "ls-files", "-t", "-z", "--", ":(top,glob)*.go"))
    roots = git("research_inventory", "ls-files", "-t", "-z", "--", RESEARCH)
    inputs = {p: exact_input(env, records, p) for p in sorted(INPUTS + tuple(research_checkout(roots)))}
    for path in roots[:-1].split(b"\0"):
        if path.startswith(b"S ") and (ROOT / path[2:].decode("ascii")).exists():
            raise Refused("unexpected_research_materialization")
    go = json.loads(command(env, records, "go_environment", [
        "go", "env", "-json", "GOHOSTOS", "GOHOSTARCH", "GOOS", "GOARCH", "GOVERSION",
    ]))
    goos = PLATFORMS[env["CORE_RUNNER_LABEL"]]
    if any(go[x] != goos for x in ("GOHOSTOS", "GOOS")) or any(
            go[x] != "amd64" for x in ("GOHOSTARCH", "GOARCH")):
        raise Refused("non_native_go_platform")
    # Cold hosted Windows runners have needed more than the 15-second default
    # to list the core packages; allow the build step's 120 seconds.
    inventory = command(env, records, "package_inventory", ["go", "list", *CORE],
                        timeout=120).decode("ascii").splitlines()
    if len(inventory) != len(PACKAGES) or set(inventory) != PACKAGES:
        raise Refused("core_package_inventory_changed")
    report.update(source_revision=revision, source_tree=tree, base_revision=parents[0],
                  feature_revision=parents[1], source_inputs=inputs, go=go, race=goos == "linux",
                  research_inputs=len(RESEARCH_INPUTS),
                  research_bytes=sum(inputs[p]["bytes"] for p in RESEARCH_INPUTS))
    cache = scratch / "cache"
    cache.mkdir()
    env["GOCACHE"] = str(cache)
    phases = report["phases"]
    compare_warm = env.get("CORE_COMPARE_WARM") == "true"
    for label in (("cold", "warm") if compare_warm else ("cold",)):
        output = scratch / label
        output.mkdir()
        phase(env, output, phases.setdefault(label, {}), report["race"], goos)
    for key in ("tests", "binaries"):
        if compare_warm and phases["cold"][key] != phases["warm"][key]:
            raise Refused("cold_and_warm_disagree")
    if git("clean_after", *changes):
        raise Refused("source_modified")


def main():
    temp = Path(os.environ["RUNNER_TEMP"])
    env = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1", GIT_OPTIONAL_LOCKS="0",
               GOWORK="off", GOENV="off", GOFLAGS="", GOTOOLCHAIN="local", GOPROXY="off", GOSUMDB="off")
    report = {
        "format": "zenon-core-ci/v2", "state": "REFUSED", "commands": {}, "phases": {},
        "mode": "comparison" if env.get("CORE_COMPARE_WARM") == "true" else "qualification",
        "run_id": int(env["GITHUB_RUN_ID"]), "run_attempt": int(env["GITHUB_RUN_ATTEMPT"]),
        "runner": env["CORE_RUNNER_LABEL"], "event": env["GITHUB_EVENT_NAME"],
    }
    try:
        with TemporaryDirectory(prefix="core-ci-", dir=temp) as scratch:
            qualify(report, env, Path(scratch))
        report["state"] = "PASS"
    except (OSError, ValueError, KeyError) as error:
        report["reason"] = str(error) if isinstance(error, Refused) else "qualification_unavailable"
    finally:
        with (temp / "core-ci.json").open("x", encoding="utf-8") as output:
            json.dump(report, output, sort_keys=True, separators=(",", ":"))
            output.write("\n")
    return 0 if report["state"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
