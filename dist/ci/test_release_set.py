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
        self.sha = "a" * 40
        self.inputs = self.root / "artifacts"
        self.inputs.mkdir()
        for name in release.expected(self.tag):
            (self.inputs / name).write_bytes(name.encode())
        self.archive = self.root / "release.tar"
        self.output = self.root / "verified"

    def test_roundtrip(self):
        release.pack(self.tag, self.sha, self.inputs, self.archive)
        release.unpack(self.tag, self.sha, self.archive, self.output)
        self.assertEqual(len(list(self.output.iterdir())), 15)
        for path in self.output.iterdir():
            self.assertEqual(path.read_bytes(), path.name.encode())

    def test_missing_platform_duplicate_and_commit_mismatch(self):
        release.pack(self.tag, self.sha, self.inputs, self.archive)
        with self.assertRaises(ValueError):
            release.unpack(self.tag, "b" * 40, self.archive, self.output)
        (self.inputs / "rebuilt").mkdir()
        path = next(self.inputs.glob("*.deb"))
        (self.inputs / "rebuilt" / path.name).write_bytes(path.read_bytes())
        with self.assertRaises(ValueError):
            release.pack(self.tag, self.sha, self.inputs, self.archive)
        (self.inputs / "rebuilt" / path.name).unlink()
        next(self.inputs.glob("*.pkg")).unlink()
        with self.assertRaises(ValueError):
            release.pack(self.tag, self.sha, self.inputs, self.archive)
        self.assertFalse(self.output.exists())

    def test_bad_checksum_and_unexpected_member(self):
        release.pack(self.tag, self.sha, self.inputs, self.archive)
        bad = self.root / "bad.tar"
        with tarfile.open(self.archive) as source, tarfile.open(bad, "w") as out:
            for info in source:
                data = source.extractfile(info).read()
                if info.name.endswith(".deb"):
                    data = bytes(len(data))
                out.addfile(info, io.BytesIO(data))
        with self.assertRaises(ValueError):
            release.unpack(self.tag, self.sha, bad, self.output)
        with tarfile.open(self.archive, "a") as out:
            out.addfile(tarfile.TarInfo("../outside"))
        with self.assertRaises(ValueError):
            release.unpack(self.tag, self.sha, self.archive, self.output)
        self.assertFalse(self.output.exists())

    def test_published_release_needs_all_four_github_assets_and_the_same_commit(self):
        names = release.github_assets(self.tag) | release.expected(self.tag)
        hashes = {name: "1" * 64 for name in names}
        manifest = {"tag": self.tag, "commit": self.sha, "sha256": hashes}
        meta = {"tag_name": self.tag, "assets": [
            {"name": name, "digest": "sha256:" + digest, "state": "uploaded"}
            for name, digest in hashes.items()
        ]}
        meta["assets"].append({"name": "checksums.json", "state": "uploaded", "digest": "sha256:" + "2" * 64})
        release.verify_published(self.tag, self.sha, manifest, meta, "2" * 64)
        with self.assertRaises(ValueError):
            release.verify_published(self.tag, "b" * 40, manifest, meta, "2" * 64)
        meta["assets"].pop(0)
        with self.assertRaises(ValueError):
            release.verify_published(self.tag, self.sha, manifest, meta, "2" * 64)
