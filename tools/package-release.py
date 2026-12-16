#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Package checked CI candidate archives as reproducible release assets."""

import argparse
import gzip
import hashlib
import importlib.util
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import time
import zipfile
from pathlib import Path

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("candidate_archive", Path(__file__).with_name("check-candidate-archive.py"))
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)
Rejected, require = checker.Rejected, checker.require

VERSION = re.compile(r"v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?\Z")
HEX = re.compile(r"[0-9a-f]+\Z")
ASSET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.zip\Z")
TEXT_LIMIT = 1 << 20


def hex_digest(value, length):
    return type(value) is str and len(value) == length and HEX.fullmatch(value) is not None


def read_bounded(path, limit, category):
    with open(path, "rb") as stream:
        raw = stream.read(limit + 1)
    require(0 < len(raw) <= limit, category)
    return raw


def candidate_members(raw):
    """Return the payload members of a checked candidate ZIP held in memory."""
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        if names == [checker.STREAM_PAYLOAD_NAME]:
            stream = archive.read(names[0])
            with tarfile.open(fileobj=io.BytesIO(stream), mode="r:xz") as tar:
                members = {}
                for member in tar.getmembers():
                    require(member.isfile() and member.name not in members, "layout")
                    members[member.name] = tar.extractfile(member).read()
                return members
        return {name: archive.read(name) for name in names}


def load_candidate(spec, revision, inputs, scratch):
    """Check one candidate and return its OS, architecture, bytes and members."""
    os_name, architecture, digest, path = spec
    require(os_name in ("linux", "darwin", "windows")
            and re.fullmatch(r"[a-z0-9_]{1,24}", architecture) is not None
            and hex_digest(digest, 64) and ASSET.fullmatch(Path(path).name) is not None, "arguments")
    raw = read_bounded(path, checker.ARCHIVE_LIMIT, "archive")
    require(hashlib.sha256(raw).hexdigest() == digest, "archive_pin")
    # Check the exact bytes that will be packaged, not the path a second time.
    private = Path(scratch) / f"{os_name}-{architecture}.zip"
    private.write_bytes(raw)
    result = checker.check(private, digest, revision, inputs, os_name, architecture, require_skip_ledger=True)
    require(result.get("status") == "verified", "candidate")
    members = candidate_members(raw)
    manifest = json.loads(members["manifest.json"])
    require(manifest["source"] == {"revision": revision, "modified": False, "inputs_sha256": inputs}
            and manifest["os"] == os_name and manifest["architecture"] == architecture, "candidate")
    binaries = {}
    for record in manifest["binaries"]:
        data = members[record["filename"]]
        require(hashlib.sha256(data).hexdigest() == record["sha256"] and len(data) == record["bytes"], "candidate")
        binaries[record["filename"]] = data
    return {"os": os_name, "architecture": architecture, "raw": raw, "name": Path(path).name,
            "binaries": binaries, "manifest": members["manifest.json"]}


def release_files(candidate, license_raw, notices_raw):
    files = [(name, data, 0o755) for name, data in candidate["binaries"].items()]
    files += [("LICENSE", license_raw, 0o644), ("THIRD_PARTY_NOTICES", notices_raw, 0o644),
              ("manifest.json", candidate["manifest"], 0o644)]
    return sorted(files)


def tar_gz(prefix, files, epoch):
    payload = io.BytesIO()
    with tarfile.open(fileobj=payload, mode="w", format=tarfile.PAX_FORMAT) as tar:
        directory = tarfile.TarInfo(prefix)
        directory.type, directory.mode, directory.mtime = tarfile.DIRTYPE, 0o755, epoch
        directory.uid = directory.gid = 0
        directory.uname = directory.gname = ""
        tar.addfile(directory)
        for name, data, mode in files:
            info = tarfile.TarInfo(f"{prefix}/{name}")
            info.size, info.mode, info.mtime = len(data), mode, epoch
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            tar.addfile(info, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=out, mtime=0, compresslevel=9) as stream:
        stream.write(payload.getvalue())
    return out.getvalue()


def zip_archive(prefix, files, epoch):
    out = io.BytesIO()
    stamp = time.gmtime(epoch)[:6]
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data, mode in files:
            info = zipfile.ZipInfo(f"{prefix}/{name}", date_time=stamp)
            info.compress_type, info.create_system = zipfile.ZIP_DEFLATED, 3
            info.external_attr = (0o100000 | mode) << 16
            archive.writestr(info, data)
    return out.getvalue()


def package(version, revision, inputs, epoch, specs, license_path, notices_path):
    """Return the release assets as an ordered list of (name, bytes)."""
    require(VERSION.fullmatch(version) is not None and hex_digest(revision, 40) and hex_digest(inputs, 64)
            and type(epoch) is int and 315532800 <= epoch < 1 << 32 and 0 < len(specs) <= 8, "arguments")
    license_raw = read_bounded(license_path, TEXT_LIMIT, "license")
    notices_raw = read_bounded(notices_path, TEXT_LIMIT, "license")
    with tempfile.TemporaryDirectory(prefix="package-release-") as scratch:
        candidates = [load_candidate(spec, revision, inputs, scratch) for spec in specs]
    platforms = [(c["os"], c["architecture"]) for c in candidates]
    names = [c["name"] for c in candidates]
    require(len(set(platforms)) == len(platforms) and len(set(names)) == len(names), "arguments")
    assets = []
    for candidate in candidates:
        prefix = f"zenon-spv-{version}-{candidate['os']}-{candidate['architecture']}"
        files = release_files(candidate, license_raw, notices_raw)
        if candidate["os"] == "windows":
            assets.append((prefix + ".zip", zip_archive(prefix, files, epoch)))
        else:
            assets.append((prefix + ".tar.gz", tar_gz(prefix, files, epoch)))
    assets += [(c["name"], c["raw"]) for c in candidates]
    require(len({name for name, _ in assets}) == len(assets), "arguments")
    sums = "".join(f"{hashlib.sha256(data).hexdigest()}  {name}\n" for name, data in assets)
    return assets + [("SHA256SUMS", sums.encode("ascii"))]


def write_assets(output, assets):
    output = Path(output)
    os.mkdir(output)
    written = []
    try:
        for name, data in assets:
            path = output / name
            with open(path, "xb") as stream:
                written.append(path)
                stream.write(data)
    except BaseException:
        for path in written:
            path.unlink(missing_ok=True)
        output.rmdir()
        raise


def main(argv=None, output=None):
    output = sys.stdout if output is None else output
    parser = checker.Parser(prog="package-release", allow_abbrev=False)
    for name in ("version", "revision", "inputs", "source-date-epoch", "license", "notices", "output"):
        parser.add_argument("--" + name, action=checker.Once, required=True)
    parser.add_argument("--candidate", nargs=4, action="append", required=True,
                        metavar=("OS", "ARCHITECTURE", "SHA256", "ZIP"))
    code = 0
    try:
        args = parser.parse_args(argv)
        require(re.fullmatch(r"[0-9]{1,10}", args.source_date_epoch) is not None, "arguments")
        assets = package(args.version, args.revision, args.inputs, int(args.source_date_epoch),
                         args.candidate, args.license, args.notices)
        write_assets(args.output, assets)
        result = {"schema_version": 1, "status": "packaged", "version": args.version,
                  "files": [{"name": name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}
                            for name, data in assets]}
    except Rejected as failure:
        result = {"schema_version": 1, "status": "refused", "category": failure.category}
        code = 64 if failure.category == "arguments" else 2
    except (Exception, KeyboardInterrupt):
        result = {"schema_version": 1, "status": "refused", "category": "packaging"}
        code = 2
    try:
        output.write(json.dumps(result, separators=(",", ":")) + "\n")
        output.flush()
    except (OSError, ValueError):
        return 70
    return code


if __name__ == "__main__":
    sys.exit(main())
