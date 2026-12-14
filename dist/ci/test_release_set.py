import io
import tarfile
import tempfile
import unittest
from pathlib import Path

import release_set as release


class ReleaseSetTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.tag = "v1.2.3-rc1"
        self.version = self.tag[1:]
        self.sha = "a" * 40
        self.inputs = self.root / "artifacts"
        self.inputs.mkdir()
        for name in release.expected(self.version):
            (self.inputs / name).write_bytes(name.encode())
        self.archive = self.root / "release.tar"
        self.output = self.root / "verified"

    def test_repacking_downloads_reuses_identical_parts(self):
        release.pack(self.tag, self.sha, self.version, self.inputs, self.archive)
        first = self.archive.read_bytes()
        for path in self.inputs.iterdir():
            path.touch()
        release.pack(self.tag, self.sha, self.version, self.inputs, self.archive)
        self.assertEqual(self.archive.read_bytes(), first)

    def test_snapshot_identity(self):
        tag = self.sha[:12]
        version = f"2.0.0-dev.123.g{tag}"
        self.assertEqual(release.package_version(tag, self.sha, version), version)
        self.assertEqual(release.package_version(self.tag, self.sha, None), self.version)
        with self.assertRaises(ValueError):
            release.package_version(tag, "b" * 40, version)
        with self.assertRaises(ValueError):
            release.package_version(tag, self.sha, self.version)

    def test_roundtrip(self):
        release.pack(self.tag, self.sha, self.version, self.inputs, self.archive)
        release.unpack(self.tag, self.sha, self.version, self.archive, self.output)
        self.assertEqual(len(list(self.output.iterdir())), 15)
        for path in self.output.iterdir():
            self.assertEqual(path.read_bytes(), path.name.encode())

    def test_missing_platform_duplicate_and_commit_mismatch(self):
        release.pack(self.tag, self.sha, self.version, self.inputs, self.archive)
        with self.assertRaises(ValueError):
            release.unpack(self.tag, "b" * 40, self.version, self.archive, self.output)
        (self.inputs / "rebuilt").mkdir()
        path = next(self.inputs.glob("*.deb"))
        (self.inputs / "rebuilt" / path.name).write_bytes(path.read_bytes())
        with self.assertRaises(ValueError):
            release.pack(self.tag, self.sha, self.version, self.inputs, self.archive)
        (self.inputs / "rebuilt" / path.name).unlink()
        next(self.inputs.glob("*.pkg")).unlink()
        with self.assertRaises(ValueError):
            release.pack(self.tag, self.sha, self.version, self.inputs, self.archive)
        self.assertFalse(self.output.exists())

    def test_bad_checksum_and_unexpected_member(self):
        release.pack(self.tag, self.sha, self.version, self.inputs, self.archive)
        bad = self.root / "bad.tar"
        with tarfile.open(self.archive) as source, tarfile.open(bad, "w") as out:
            for info in source:
                data = source.extractfile(info).read()
                if info.name.endswith(".deb"):
                    data = bytes(len(data))
                out.addfile(info, io.BytesIO(data))
        with self.assertRaises(ValueError):
            release.unpack(self.tag, self.sha, self.version, bad, self.output)
        with tarfile.open(self.archive, "a") as out:
            out.addfile(tarfile.TarInfo("../outside"))
        with self.assertRaises(ValueError):
            release.unpack(self.tag, self.sha, self.version, self.archive, self.output)
        self.assertFalse(self.output.exists())

    def test_published_release_needs_all_four_github_assets_and_the_same_commit(self):
        names = release.github_assets(self.version) | release.expected(self.version)
        hashes = {name: "1" * 64 for name in names}
        manifest = {"tag": self.tag, "commit": self.sha, "sha256": hashes}
        meta = {"tag_name": self.tag, "assets": [
            {"name": name, "digest": "sha256:" + digest, "state": "uploaded"}
            for name, digest in hashes.items()
        ]}
        meta["assets"].append({"name": "checksums.json", "state": "uploaded", "digest": "sha256:" + "2" * 64})
        release.verify_published(self.tag, self.sha, self.version, manifest, meta, "2" * 64)
        with self.assertRaises(ValueError):
            release.verify_published(self.tag, "b" * 40, self.version, manifest, meta, "2" * 64)
        meta["assets"].pop(0)
        with self.assertRaises(ValueError):
            release.verify_published(self.tag, self.sha, self.version, manifest, meta, "2" * 64)
