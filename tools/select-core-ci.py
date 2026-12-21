# SPDX-License-Identifier: GPL-3.0-only
"""Allow the projected core lane for a bounded, source-bound PR diff."""

from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path, PurePosixPath
import sys


ROOT = Path(__file__).resolve().parent.parent
spec = spec_from_file_location("core_scope", ROOT / "tools/check-ci-change-scope.py")
scope = module_from_spec(spec)
spec.loader.exec_module(scope)

# Every package check-core-ci.py builds and tests. Only modified .go files in
# these directories qualify; fixtures and new files keep the full route.
CORE_DIRECTORIES = frozenset((
    "cmd/fetch-bundle", "cmd/zenon-spv", "examples/verify-bundle",
    "examples/verify-header-archive", "internal/bitcoin", "internal/buildinfo",
    "internal/chain", "internal/conformance", "internal/fetch", "internal/proof",
    "internal/statelock", "internal/syncer", "internal/verify",
))
RESEARCH_PREFIXES = ("candidate_", "experimental_", "selected_devnet_", "reference_gas_")
SHARED_PROTOCOL = frozenset(("internal/chain", "internal/proof"))
CORE_LANE_FILES = frozenset((
    b".github/workflows/core-ci.yml", b"tools/check-core-ci.py",
    b"tools/check-core-ci_test.py", b"tools/select-core-ci.py", b"tools/select-core-ci_test.py",
))


def core_path(raw):
    try:
        name = raw.decode("ascii")
    except UnicodeError:
        return False
    if name in ("spv.go", "spv_test.go", "spv_internal_test.go"):
        return True
    path = PurePosixPath(name)
    if (str(path) != name or str(path.parent) not in CORE_DIRECTORIES
            or not scope.COMPONENT.fullmatch(path.name) or path.suffix != ".go"
            or path.name.split(".", 1)[0].upper() in scope.RESERVED
            or path.name.startswith(RESEARCH_PREFIXES)):
        return False
    # Shared protocol implementations can change what recorded proofs mean.
    return str(path.parent) not in SHARED_PROTOCOL or path.name.endswith("_test.go")


def core_changes(raw):
    path_bytes = raw.split(b"\0")[1::2]
    eligible = {p.decode("ascii") for p in path_bytes if core_path(p)}
    if not eligible:
        raise scope.ScopeError("no_reviewed_core_paths")
    paths = scope.parse_diff(raw, eligible, "core_paths_must_be_modified")
    if not any(row["path"] in eligible for row in paths):
        raise scope.ScopeError("no_reviewed_core_paths")
    return paths


def core_lane_changed(raw):
    fields = raw.split(b"\0")
    if not fields or fields[-1] or len(fields) % 2 != 1:
        return False
    for header, path in zip(fields[::2], fields[1::2]):
        identity = scope.RAW_HEADER.fullmatch(header)
        if path in CORE_LANE_FILES and identity is not None and identity.group(5) in (b"A", b"M"):
            return True
    return False


def select(root, prior, selection, runner=scope.run_git):
    if (not scope.selection_valid(selection) or selection["event"] != "pull_request"
            or not isinstance(prior, dict) or prior.get("selection") != selection
            or prior.get("source_binding_complete") is not True
            or prior.get("runtime_qualification_transferred") is not False
            or prior.get("status") != "RUNTIME_REQUIRED"
            or prior.get("reason") != "outside_documentation"):
        return {"route": "existing", "reason": "scope_not_eligible"}
    base, checkout = selection["base_revision"], selection["checkout_revision"]
    raw, capture = runner(root, ["diff", "--raw", "-z", "--no-abbrev", "--no-renames",
                                 "--no-ext-diff", "--no-textconv", "--ignore-submodules=none",
                                 base, checkout, "--"], scope.MAX_DIFF_BYTES)
    if capture["actual_exit"] != 0 or not capture["capture_complete"]:
        return {"route": "existing", "reason": "diff_did_not_complete"}
    try:
        return {"route": "core", "paths": core_changes(raw)}
    except scope.ScopeError as error:
        return {"route": "existing", "reason": error.reason, "core_preview": core_lane_changed(raw)}


def main():
    env = os.environ
    selection = {
        "repository": env["GITHUB_REPOSITORY"], "event": env["GITHUB_EVENT_NAME"],
        "base_revision": env["CI_SCOPE_BASE"], "feature_revision": env["CI_SCOPE_FEATURE"],
        "checkout_revision": env["GITHUB_SHA"], "run_id": int(env["GITHUB_RUN_ID"]),
        "run_attempt": int(env["GITHUB_RUN_ATTEMPT"]),
    }
    try:
        with (Path(env["RUNNER_TEMP"]) / "ci-change-scope.json").open("rb") as stream:
            raw = stream.read(scope.MAX_REPORT_BYTES + 1)
        if len(raw) > scope.MAX_REPORT_BYTES:
            raise ValueError("scope report bounds")
        result = select(ROOT, json.loads(raw), selection)
    except (OSError, TypeError, KeyError, ValueError):
        result = {"route": "existing", "reason": "scope_unavailable"}
    print(json.dumps({"format": "zenon-core-ci-route/v1", "selection": selection, **result}, sort_keys=True))
    with open(env["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        output.write("core_only=" + ("true" if result["route"] == "core" else "false") + "\n")
        output.write("core_preview=" + ("true" if result.get("core_preview") is True else "false") + "\n")


if __name__ == "__main__":
    sys.exit(main())
