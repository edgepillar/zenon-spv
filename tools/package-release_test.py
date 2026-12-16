#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Release packaging controls; synthetic candidates are not native CI evidence."""

import hashlib
import importlib.util
import io
import json
import tarfile
import tempfile
import time
import unittest
import zipfile
from pathlib import Path
import sys

sys.dont_write_bytecode = True


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(filename))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


packager = load("package_release", "package-release.py")
streams = load("package_release_stream_fixtures", "candidate_stream_test.py")
original = streams.original
EPOCH = 1796923434
VERSION = "v0.1.0-rc9"


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def direct(os_name, complete=True):
    return streams.fixture(os_name, complete)[0]


def stream(os_name):
    return streams.envelope(streams.encode(os_name)[0])


class PackageReleaseControls(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="package-release-test-")
        self.root = Path(self.temporary.name)
        (self.root / "LICENSE").write_bytes(b"MIT License\n")
        (self.root / "THIRD_PARTY_NOTICES").write_bytes(b"notices\n")

    def tearDown(self):
        self.temporary.cleanup()

    def candidates(self, raws):
        specs = []
        for os_name, raw in raws:
            path = self.root / f"tested-candidate-{os_name}.zip"
            path.write_bytes(raw)
            specs.append((os_name, "amd64", sha(raw), path))
        return specs

    def run_tool(self, specs, output, version=VERSION, revision=original.REVISION, epoch=EPOCH):
        args = ["--version", version, "--revision", revision, "--inputs", original.INPUTS,
                "--source-date-epoch", str(epoch), "--license", str(self.root / "LICENSE"),
                "--notices", str(self.root / "THIRD_PARTY_NOTICES"), "--output", str(output)]
        for os_name, architecture, digest, path in specs:
            args += ["--candidate", os_name, architecture, digest, str(path)]
        captured = io.StringIO()
        code = packager.main(args, captured)
        text = captured.getvalue()
        self.assertNotIn(str(self.root), text)
        return code, json.loads(text)

    def test_packages_both_layouts_reproducibly(self):
        specs = self.candidates([("linux", direct("linux")), ("darwin", stream("darwin")),
                                 ("windows", direct("windows"))])
        code, result = self.run_tool(specs, self.root / "first")
        self.assertEqual((code, result["status"]), (0, "packaged"), result)
        names = [f"zenon-spv-{VERSION}-linux-amd64.tar.gz", f"zenon-spv-{VERSION}-darwin-amd64.tar.gz",
                 f"zenon-spv-{VERSION}-windows-amd64.zip", "tested-candidate-linux.zip",
                 "tested-candidate-darwin.zip", "tested-candidate-windows.zip", "SHA256SUMS"]
        self.assertEqual([f["name"] for f in result["files"]], names)
        first = {name: (self.root / "first" / name).read_bytes() for name in names}
        self.assertEqual(sorted(p.name for p in (self.root / "first").iterdir()), sorted(names))
        sums = "".join(f"{sha(first[n])}  {n}\n" for n in names[:-1]).encode()
        self.assertEqual(first["SHA256SUMS"], sums)
        for spec, name in zip(specs, names[3:6]):
            self.assertEqual(first[name], Path(spec[3]).read_bytes())

        code, _ = self.run_tool(specs, self.root / "second")
        self.assertEqual(code, 0)
        for name in names:
            self.assertEqual((self.root / "second" / name).read_bytes(), first[name], name)

        expected = {"LICENSE": b"MIT License\n", "THIRD_PARTY_NOTICES": b"notices\n"}
        for os_name in ("linux", "darwin"):
            files = original.fixture(os_name)[0]
            prefix = f"zenon-spv-{VERSION}-{os_name}-amd64"
            with tarfile.open(fileobj=io.BytesIO(first[prefix + ".tar.gz"])) as tar:
                members = tar.getmembers()
                self.assertEqual(members[0].name, prefix)
                self.assertTrue(members[0].isdir())
                contents = {}
                for member in members[1:]:
                    self.assertTrue(member.isfile() and member.name.startswith(prefix + "/"))
                    self.assertEqual((member.mtime, member.uid, member.gid, member.uname), (EPOCH, 0, 0, ""))
                    name = member.name[len(prefix) + 1:]
                    self.assertEqual(member.mode, 0o755 if name in files else 0o644, name)
                    contents[name] = tar.extractfile(member).read()
            self.assertEqual({k: contents[k] for k in files}, files)
            self.assertEqual({k: contents[k] for k in expected}, expected)
            self.assertEqual(json.loads(contents["manifest.json"])["os"], os_name)
            self.assertEqual(len(contents), len(files) + 3)
        files = original.fixture("windows")[0]
        prefix = f"zenon-spv-{VERSION}-windows-amd64"
        with zipfile.ZipFile(io.BytesIO(first[prefix + ".zip"])) as archive:
            self.assertIsNone(archive.testzip())
            infos = archive.infolist()
            self.assertEqual({i.date_time for i in infos}, {time.gmtime(EPOCH)[:6]})
            contents = {i.filename[len(prefix) + 1:]: archive.read(i) for i in infos}
        self.assertEqual({k: contents[k] for k in files}, files)
        self.assertEqual({k: contents[k] for k in expected}, expected)

    def test_refusals_write_nothing(self):
        linux, windows = direct("linux"), direct("windows")
        cases = {
            "wrong digest": ([("linux", "amd64", "0" * 64, None)], {}, 2, "archive_pin"),
            "duplicate platform": ([("linux", "amd64", None, None), ("linux", "amd64", None, "copy")], {}, 64, "arguments"),
            "version": ([("linux", "amd64", None, None)], {"version": "0.1.0"}, 64, "arguments"),
            "other revision": ([("linux", "amd64", None, None)], {"revision": "d" * 40}, 2, None),
            "other platform": ([("windows", "amd64", None, None)], {}, 2, None),
        }
        for label, (rows, options, want_code, want_category) in cases.items():
            with self.subTest(label):
                specs = []
                for os_name, architecture, digest, alias in rows:
                    path = self.root / f"tested-candidate-{alias or 'linux'}.zip"
                    path.write_bytes(linux)
                    specs.append((os_name, architecture, digest or sha(linux), path))
                output = self.root / label.replace(" ", "-")
                code, result = self.run_tool(specs, output, **options)
                self.assertEqual((code, result["status"]), (want_code, "refused"), result)
                if want_category:
                    self.assertEqual(result["category"], want_category)
                self.assertFalse(output.exists())
        incomplete = self.candidates([("windows", direct("windows", complete=False))])
        code, result = self.run_tool(incomplete, self.root / "incomplete")
        self.assertEqual((code, result["status"]), (2, "refused"))
        self.assertFalse((self.root / "incomplete").exists())

        existing = self.root / "existing"
        existing.mkdir()
        (existing / "keep").write_bytes(b"keep")
        code, result = self.run_tool(self.candidates([("windows", windows)]), existing)
        self.assertEqual((code, result["status"]), (2, "refused"))
        self.assertEqual([p.name for p in existing.iterdir()], ["keep"])


if __name__ == "__main__":
    unittest.main()
