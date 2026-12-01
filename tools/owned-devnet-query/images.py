# SPDX-License-Identifier: GPL-3.0-only
"""Two source-bound images through one owned, resource-limited remote builder.

The caller must already have an explicitly authorized fresh hosted execution.
This module does not grant that permission or provide distribution provenance.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from artifacts import api_json
from engine import Engine, NODE_ROLES
import model
from model import canonical, require
from packages import _regular_below
from process import regular_pin
from sources import PreparedSources, _directory_identity

RECIPES = {"node": "docker/devnet/Dockerfile", "executor": "Dockerfile"}
IMAGE_FORMAT = ('{"Id":{{json .Id}},"Os":{{json .Os}},'
                '"Architecture":{{json .Architecture}},"RepoDigests":{{json .RepoDigests}},'
                '"Config":{"Labels":{{json .Config.Labels}}}}')
RECIPE_LABEL = "org.zenon.spv.recipe-sha256"
SOURCE_LABEL = "org.zenon.spv.source-revision"
NODE_LABEL = "org.zenon.spv.node-context-revision"
TRACE_LABEL = model.OPENING_TRACE_LABEL
TRACE_CONTEXT = "spv-opening-trace"
TRACE_SOURCE = "spv_opening_trace.go"
TRACE_NODE_REVISION = "2835c436b197fece5c76adf4ba8dc1decca2e3ea"
TRACE_NODE_TREE = "f89d645c7f5be85dfe10dc7a510d80df7965d22f"
TRACE_CONFIG_INPUT = {"sha256": "bfa89782fe92ad631ac1b593475ecddb464a6a98f391162c7315c2f335422b6a",
                      "bytes": 3782}
TRACE_CONFIG_OUTPUT = {"sha256": "47b39a87f2558146b057b32c19f7ae5c3e4c5f0374752a7f8e673ad90d4f7c8e",
                       "bytes": 3807}
TRACE_SOURCE_PIN = {"sha256": "dcb5a261404523ac4ac4dabe5ee3b82d347bdd4cd9e22907a9efec7c01fc67c1", "bytes": 6707}
TRACE_POINTS = "points.go"
TRACE_POINTS_INPUT = {"sha256": "42984c2d60c5a5bc6f168445669d61adca16ce56c3ae8e02c701b02bd1bfc1fc", "bytes": 8494}
TRACE_POINTS_OUTPUT = {"sha256": "17f148103d947adf776eded543efd5af2a7a8fa9f6160ef409cc87a2fd53b48e", "bytes": 8875}
TRACE_POINTS_START = (
    b'func (p *points) InsertMomentum(detailed *nom.DetailedMomentum) {\n'
    b'\tblock := detailed.Momentum\n'
)
TRACE_POINTS_END = (
    b'\tif p.lastCompletedEpoch < epochTick-1 {\n'
    b'\t\tp.lastCompletedEpoch = epochTick - 1\n'
    b'\t}\n'
    b'}\n'
)
TRACE_POINTS_MARKERS = (
    b'\ttracePoints := block.Height == 2 && os.Getenv("ZNND_ROLE") == "rpc" &&\n'
    b'\t\tos.Getenv("ZNND_SPV_OPENING_TRACE") == "1"\n'
    b'\tpointsComplete := false\n'
    b'\tif tracePoints {\n'
    b'\t\tp.log.Debug("spv h2 points started")\n'
    b'\t\tdefer func() {\n'
    b'\t\t\tif pointsComplete {\n'
    b'\t\t\t\tp.log.Debug("spv h2 points completed")\n'
    b'\t\t\t} else {\n'
    b'\t\t\t\tp.log.Debug("spv h2 points incomplete")\n'
    b'\t\t\t}\n'
    b'\t\t}()\n'
    b'\t}\n'
)


def opening_points_overlay(raw):
    require(all(raw.count(anchor) == 1 for anchor in (b"import (\n", TRACE_POINTS_START, TRACE_POINTS_END)),
            "opening_trace_points_anchors")
    return (raw.replace(b"import (\n", b'import (\n\t"os"\n', 1)
               .replace(TRACE_POINTS_START, TRACE_POINTS_START + TRACE_POINTS_MARKERS, 1)
               .replace(TRACE_POINTS_END, TRACE_POINTS_END[:-2] + b"\tpointsComplete = true\n}\n", 1))
TRACE_CONFIG_ANCHOR = b"\tcommon.InitLogging(cfg.DataPath, cfg.LogLevel)\n"


def verify_trace_context(directory, identity):
    require(_directory_identity(directory) == identity
            and {path.name for path in directory.iterdir()} == {"config.go", TRACE_SOURCE, TRACE_POINTS},
            "opening_trace_context_members")
    for name, expected in (("config.go", TRACE_CONFIG_OUTPUT), (TRACE_SOURCE, TRACE_SOURCE_PIN),
                           (TRACE_POINTS, TRACE_POINTS_OUTPUT)):
        observed, _ = _regular_below(directory, name, expected["bytes"])
        require(observed == expected, "opening_trace_context_pin")
    require(_directory_identity(directory) == identity, "opening_trace_context_replaced")


def opening_trace_build():
    return {"format": "owned-devnet-opening-trace-build/v2", "node_revision": TRACE_NODE_REVISION,
            "node_tree": TRACE_NODE_TREE, "original_config": TRACE_CONFIG_INPUT.copy(),
            "original_points": TRACE_POINTS_INPUT.copy(),
            "files": {"config.go": TRACE_CONFIG_OUTPUT.copy(), TRACE_SOURCE: TRACE_SOURCE_PIN.copy(),
                      TRACE_POINTS: TRACE_POINTS_OUTPUT.copy()}}


def stage_opening_trace(contract, sources, directory):
    node = next(checkout for checkout in sources.checkouts if checkout.role == "node")
    require(node.revision == contract.data["sources"]["node"]["revision"] == TRACE_NODE_REVISION
            and node.tree == TRACE_NODE_TREE, "opening_trace_node_source")
    config_pin, config = _regular_below(node.path, "app/config.go", TRACE_CONFIG_INPUT["bytes"], keep=True)
    require(config_pin == TRACE_CONFIG_INPUT and config.count(TRACE_CONFIG_ANCHOR) == 1,
            "opening_trace_config_source")
    points_pin, points = _regular_below(node.path, "consensus/" + TRACE_POINTS,
                                        TRACE_POINTS_INPUT["bytes"], keep=True)
    require(points_pin == TRACE_POINTS_INPUT, "opening_trace_points_source")
    original = Path(__file__).absolute().parent / "testdata"
    trace_pin, trace = _regular_below(original, TRACE_SOURCE, TRACE_SOURCE_PIN["bytes"], keep=True)
    require(trace_pin == TRACE_SOURCE_PIN, "opening_trace_source_pin")
    config = config.replace(TRACE_CONFIG_ANCHOR,
                            TRACE_CONFIG_ANCHOR + b"\tattachSPVOpeningTrace()\n")
    directory.mkdir(mode=0o700)
    identity = _directory_identity(directory)
    for name, raw in (("config.go", config), (TRACE_SOURCE, trace),
                      (TRACE_POINTS, opening_points_overlay(points))):
        target = directory / name
        with target.open("xb") as stream:
            stream.write(raw)
        target.chmod(0o400)
    verify_trace_context(directory, identity)
    return identity


def image_id(value):
    require(type(value) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", value) is not None,
            "built_image_identity")
    return value


def recipe(contract, role, raw, *, opening_trace=False):
    """Derive the reviewed base recipe and optional node-only source overlay."""
    require(role in RECIPES and type(raw) is bytes and len(raw) <= 64 << 10, "build_recipe_scope")
    require(type(opening_trace) is bool and (not opening_trace or role == "node"),
            "opening_trace_recipe_scope")
    selected = next(row for row in contract.data["source_files"]
                    if row["role"] == role and row["path"] == RECIPES[role])
    original = {"sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw)}
    require(original == {key: selected[key] for key in ("sha256", "bytes")}, "build_recipe_source_pin")
    text = raw.decode("ascii")
    images = contract.data["images"]
    expected = (["FROM golang:1.23-alpine AS builder", "FROM alpine:latest"] if role == "node"
                else ["FROM " + images["node_build"] + " AS build", "FROM " + images["runtime"] + " AS runtime"])
    lines = text.splitlines(keepends=True)
    require([line.rstrip("\r\n") for line in lines if line.startswith("FROM ")] == expected
            and text.endswith("\n") and "\r" not in text, "build_recipe_from_lines")
    replacements = ["FROM " + images["node_build"] + (" AS builder" if role == "node" else " AS build"),
                    "FROM " + images["runtime"] + ("" if role == "node" else " AS runtime")]
    result, index = [], 0
    for line in lines:
        if line.startswith("FROM "):
            result.append(replacements[index] + "\n")
            if index == 0:
                result.append("ENV GOMAXPROCS=2 GOFLAGS=-p=2" + (" CGO_ENABLED=1" if role == "node" else "") + "\n")
            index += 1
        else:
            result.append(line)
    derived = "".join(result).encode("ascii")
    if opening_trace:
        anchor = b"\nCOPY . .\n"
        require(derived.count(anchor) == 1, "opening_trace_recipe_anchor")
        overlay = (f"COPY --from={TRACE_CONTEXT} config.go {TRACE_SOURCE} /app/app/\n"
                   f"COPY --from={TRACE_CONTEXT} {TRACE_POINTS} /app/consensus/\n").encode("ascii")
        derived = derived.replace(anchor, anchor + overlay)
    return derived, {"original": original, "original_git_blob": selected["git_blob"],
        "derived": {"sha256": hashlib.sha256(derived).hexdigest(), "bytes": len(derived)},
        "compiler_parallelism": 2, "CGO_ENABLED": 1 if role == "node" else 0,
        "original_and_derived_recipes_byte_identical": False}


def build_labels(contract, admission, role, recipe_sha256):
    require(role in RECIPES and model.digest(recipe_sha256) == recipe_sha256, "build_label_scope")
    return {model.LABEL_OWNER: admission.nonce, model.LABEL_CONTRACT: contract.sha256,
            model.LABEL_PROJECT: model.PROJECT, model.LABEL_SERVICE: role + "-image",
            RECIPE_LABEL: recipe_sha256, SOURCE_LABEL: contract.data["sources"][role]["revision"],
            NODE_LABEL: contract.data["sources"]["node"]["revision"]}


def require_image(value, *, expected_id=None, labels=None, distribution=None):
    require(type(value) is dict and value.get("Os") == "linux"
            and value.get("Architecture") == "amd64", "image_platform")
    identity = image_id(value.get("Id"))
    if expected_id is not None:
        require(identity == image_id(expected_id), "image_id_changed")
    if labels is not None:
        actual = value.get("Config", {}).get("Labels")
        require(type(actual) is dict and all(actual.get(k) == v for k, v in labels.items())
                and actual.get(TRACE_LABEL) == labels.get(TRACE_LABEL),
                "image_build_binding")
    if distribution is not None:
        require(type(value.get("RepoDigests")) is list and distribution in value["RepoDigests"],
                "image_distribution_digest")
    return identity


def build_result(iid, metadata, inspected, labels):
    require(type(iid) is bytes and re.fullmatch(rb"sha256:[0-9a-f]{64}\n?", iid) is not None,
            "build_iid_file")
    identity = image_id(iid.decode("ascii").rstrip("\n"))
    require(type(metadata) is dict and metadata.get("containerimage.config.digest") == identity,
            "build_metadata_config_digest")
    require_image(inspected, expected_id=identity, labels=labels)
    return identity


@dataclass(frozen=True)
class PreparedImages:
    engine: Engine
    values_raw: bytes

    @property
    def values(self):
        return json.loads(self.values_raw)

    def image_for(self, role):
        require(role in model.SERVICES and self.engine.builder_closed
                and (not self.engine.execution.opening_trace or role in NODE_ROLES),
                "runtime_image_scope")
        selected = self.values["node" if role in NODE_ROLES else "executor"]
        self.engine._info()
        actual = self.engine._run("verify-runtime-image-" + role,
            ["image", "inspect", "--format", IMAGE_FORMAT, selected["id"]])
        return require_image(api_json(actual.stdout(128 << 10)), expected_id=selected["id"],
                             labels=selected["labels"])


class Builder:
    """One attempt, no image archive, second shared-image build or global prune."""
    def __init__(self, contract, engine, sources, directory):
        require(type(engine) is Engine and type(sources) is PreparedSources
                and engine.admission is not None and engine.contract.sha256 == contract.sha256,
                "image_build_context")
        self.contract, self.engine, self.sources = contract, engine, sources
        self.opening_trace = engine.execution.opening_trace
        self.root = Path(directory)
        require(not self.root.exists() and not self.root.is_symlink(), "image_workspace_exists")
        self.root.mkdir(mode=0o700)
        info = self.root.lstat()
        self.identity = info.st_dev, info.st_ino, info.st_uid
        self.started = False

    def _check(self):
        import stat
        info = self.root.lstat()
        require(stat.S_ISDIR(info.st_mode) and (info.st_dev, info.st_ino, info.st_uid)
                == self.identity, "image_workspace_changed")
        self.engine.guard()

    def prepare(self):
        require(not self.started, "image_build_already_attempted")
        self.started = True
        self._check()
        self.sources.verify()
        require(not self.engine.owned and not self.engine.started, "builder_must_precede_runtime")
        trace_directory = self.root / TRACE_CONTEXT
        if self.opening_trace:
            trace_report = opening_trace_build()
            trace_digest = hashlib.sha256(canonical(trace_report)).hexdigest()
            require(trace_digest == model.OPENING_TRACE_PIN, "opening_trace_build_pin")
            trace_identity = stage_opening_trace(self.contract, self.sources, trace_directory)
        reference = self.contract.data["images"]["buildkit"]
        # Distribution content equality is recorded; no signed distribution or
        # independently reproducible image claim follows from this pull.
        self.engine._info()
        self.engine._run("pull-buildkit", ["image", "pull", "--quiet", "--platform", "linux/amd64", reference],
                         timeout=180)
        inspection = self.engine._run("inspect-buildkit-image",
            ["image", "inspect", "--format", IMAGE_FORMAT, reference])
        buildkit = require_image(api_json(inspection.stdout(128 << 10)), distribution=reference)
        self.engine.create("buildkit", buildkit)
        self.engine.start("buildkit")
        name = "spv-" + self.engine.nonce
        self.engine._run("buildx-version", ["buildx", "version"])
        created = self.engine._run("create-remote-builder", ["buildx", "create", "--name", name,
            "--driver", "remote", "tcp://127.0.0.1:12340"])
        require(created.stdout(128) == (name + "\n").encode("ascii"), "remote_builder_creation")
        self.engine._run("remote-builder-ready", ["buildx", "inspect", "--bootstrap", name], timeout=60)
        values, reports = {}, {}
        for role in ("node",) if self.opening_trace else ("node", "executor"):
            self._check()
            self.sources.verify()
            context = self.sources.paths[role]
            raw = (context / RECIPES[role]).read_bytes()
            trace_build = self.opening_trace and role == "node"
            derived, pins = recipe(self.contract, role, raw, opening_trace=trace_build)
            dockerfile = self.root / (role + ".Dockerfile")
            with dockerfile.open("xb") as stream:
                stream.write(derived)
            dockerfile.chmod(0o400)
            labels = build_labels(self.contract, self.engine.admission, role, pins["derived"]["sha256"])
            if trace_build:
                labels[TRACE_LABEL] = trace_digest
            iidfile, metafile = self.root / (role + ".iid"), self.root / (role + ".metadata.json")
            arguments = ["buildx", "build", "--builder", name, "--platform", "linux/amd64",
                "--load", "--progress", "plain", "--provenance=false", "--file", str(dockerfile),
                "--iidfile", str(iidfile), "--metadata-file", str(metafile),
                "--tag", "spv-owned-" + role + ":" + self.engine.nonce]
            for key, value in sorted(labels.items()):
                arguments += ["--label", key + "=" + value]
            if role == "executor":
                arguments += ["--build-context", "go-zenon=" + str(self.sources.paths["node"])]
            if trace_build:
                verify_trace_context(trace_directory, trace_identity)
                arguments += ["--build-context", TRACE_CONTEXT + "=" + str(trace_directory)]
            arguments.append(str(context))
            built = self.engine._run("build-" + role, arguments, timeout=900,
                stdout_cap=self.contract.data["limits"]["stdout_bytes"],
                stderr_cap=self.contract.data["limits"]["stderr_bytes"])
            self._check()
            self.sources.verify()
            require(regular_pin(dockerfile, 64 << 10) == pins["derived"], "derived_recipe_changed")
            if trace_build:
                verify_trace_context(trace_directory, trace_identity)
            iid_pin, iid = _regular_below(self.root, iidfile.name, 128, keep=True)
            metadata_pin, metadata = _regular_below(self.root, metafile.name, 256 << 10, keep=True)
            identity = image_id(iid.decode("ascii").rstrip("\n"))
            inspected = self.engine._run("inspect-built-" + role,
                ["image", "inspect", "--format", IMAGE_FORMAT, identity])
            identity = build_result(iid, api_json(metadata), api_json(inspected.stdout(128 << 10)), labels)
            values[role] = {"id": identity, "labels": labels}
            reports[role] = {"image": values[role], "recipe": pins, "iid_file": iid_pin,
                "metadata_file": metadata_pin, "command": built.receipt,
                "additional_node_context": role == "executor"}
            if trace_build:
                reports[role]["opening_trace"] = trace_report
            self.engine.recorder.seal("image-build-" + role + ".json", canonical(reports[role]))
        # Resource closure precedes returning images, even after both builds.
        shutdown = self.engine.close_builder()
        report = {"format": "owned-devnet-image-preparation/v1", "images": reports,
            "buildkit_distribution": reference, "buildkit_image_id": buildkit,
            "builder_closed_before_runtime": True, "shared_images_built": len(values),
            "builder_shutdown": shutdown,
            "image_archive_written": False, "independently_reproduced_images": False,
            "manual_volume_or_image_removal_performed": False}
        self.engine.recorder.seal("image-preparation.json", canonical(report))
        return PreparedImages(self.engine, canonical(values))
