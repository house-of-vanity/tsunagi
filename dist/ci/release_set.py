"""Transfer the complete checked Gitea build to its GitHub mirror by tag and commit."""
import argparse
import hashlib
import io
import json
import os
import re
import shutil
import tarfile
import tempfile
from pathlib import Path


def package_version(tag, sha, version):
    if re.fullmatch(r"v\d+\.\d+\.\d+(?:-(?:alpha|beta|rc)\.?\d+)?", tag):
        if version is not None and version != tag[1:]:
            raise ValueError("Package version differs from the release tag")
        return tag[1:]
    if (re.fullmatch(r"[a-f0-9]{12}", tag) and tag == sha[:12] and version
            and re.fullmatch(r"\d+\.\d+\.\d+-dev\.\d+\.g" + tag, version)):
        return version
    raise ValueError("Snapshot tag and package version must identify the same commit")


def expected(version):
    pkgver = version.replace("-", "")
    names = {f"tsunagi-linux-{arch}-{version}.tar.gz" for arch in ("x86_64", "aarch64", "armv7")}
    names.update(f"tsunagi_{version}_{arch}.deb" for arch in ("amd64", "arm64", "armhf"))
    names.update(f"tsunagi-{pkgver}-1-{arch}.pkg.tar.zst" for arch in ("x86_64", "aarch64", "armv7h"))
    names.update((f"tsunagi-gui_{version}_amd64.deb", f"tsunagi-gui-{pkgver}-1-x86_64.pkg.tar.zst"))
    names.update(f"tsunagi-freebsd-{arch}-{version}.tar.gz" for arch in ("amd64", "arm64"))
    names.update(f"tsunagi-freebsd-{arch}-{version}.pkg" for arch in ("amd64", "aarch64"))
    return names


def digest(path):
    with path.open("rb") as stream:
        checksum = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            checksum.update(chunk)
        return checksum.hexdigest()


def asset_files(names, artifacts):
    files = {}
    for path in artifacts.rglob("*"):
        if path.is_file() and path.name in names:
            if path.name in files or path.is_symlink() or not path.stat().st_size:
                raise ValueError(f"Duplicate or invalid asset {path.name}")
            files[path.name] = path
    if missing := names - files.keys():
        raise ValueError(f"Missing assets: {sorted(missing)}")
    return files


def github_assets(version):
    return {f"tsunagi-macos-aarch64-{version}.tar.gz", f"tsunagi-windows-x86_64-{version}.zip",
            f"tsunagi-setup-{version}-x86_64.exe", f"tsunagi-android-{version}-arm64-v8a.apk"}


def manifest_bytes(tag, sha, files):
    return json.dumps({"tag": tag, "commit": sha, "sha256": {
        name: digest(files[name]) for name in sorted(files)
    }}, sort_keys=True).encode()


def pack(tag, sha, version, artifacts, output):
    files = asset_files(expected(version), artifacts)
    manifest = manifest_bytes(tag, sha, files)
    with tarfile.open(output, "w") as archive:
        info = tarfile.TarInfo("manifest.json")
        info.size = len(manifest)
        archive.addfile(info, io.BytesIO(manifest))
        for name in sorted(files):
            # Downloads into a new workspace have new mtimes. Identical packages
            # must reproduce the same bundle parts when a stage job is retried.
            info = tarfile.TarInfo(name)
            info.size = files[name].stat().st_size
            with files[name].open("rb") as stream:
                archive.addfile(info, stream)


def unpack(tag, sha, version, bundle, output):
    names = expected(version)
    with tarfile.open(bundle, "r:") as archive:
        members = archive.getmembers()
        if (len(members) != len(names) + 1 or any(not item.isfile() for item in members)
                or {item.name for item in members} != names | {"manifest.json"}):
            raise ValueError("Unexpected or duplicate Gitea release assets")
        info = archive.getmember("manifest.json")
        if info.size > 16384:
            raise ValueError("Oversized release manifest")
        manifest = json.load(archive.extractfile(info))
        if (manifest["tag"] != tag or manifest["commit"] != sha
                or set(manifest["sha256"]) != names):
            raise ValueError("Gitea manifest does not describe this tag, commit and asset set")
        output.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
            stage = Path(tmp) / "checked"
            stage.mkdir()
            for name in names:
                path = stage / name
                with path.open("wb") as target, archive.extractfile(name) as source:
                    shutil.copyfileobj(source, target)
                if not path.stat().st_size or digest(path) != manifest["sha256"][name]:
                    raise ValueError(f"Checksum mismatch: {name}")
            stage.rename(output)


def verify_published(tag, sha, version, manifest, meta, manifest_digest):
    names = expected(version) | github_assets(version)
    if (manifest["tag"] != tag or manifest["commit"] != sha or meta["tag_name"] != tag
            or set(manifest["sha256"]) != names):
        raise ValueError("Published tag, commit or asset set differs")
    wanted = {name: "sha256:" + value for name, value in manifest["sha256"].items()}
    wanted["checksums.json"] = "sha256:" + manifest_digest
    actual = {asset["name"]: asset.get("digest") for asset in meta["assets"] if asset["state"] == "uploaded"}
    if actual != wanted or len(meta["assets"]) != len(wanted):
        raise ValueError("GitHub release is incomplete or its checksums differ")


def github_manifest(tag, sha, version, artifacts, output):
    files = asset_files(expected(version) | github_assets(version), artifacts)
    output.write_bytes(manifest_bytes(tag, sha, files))
    for name in sorted(files):
        print(files[name])


def verify_files(tag, sha, version, manifest, metadata):
    verify_published(tag, sha, version, json.loads(manifest.read_bytes()), json.loads(metadata.read_bytes()), digest(manifest))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["pack", "unpack", "github", "verify"])
    p.add_argument("tag")
    p.add_argument("sha")
    p.add_argument("source", type=Path)
    p.add_argument("destination", type=Path)
    args = p.parse_args()
    if not re.fullmatch(r"[a-f0-9]{40}", args.sha):
        p.error("Expected a peeled Git commit SHA")
    version = package_version(args.tag, args.sha, os.environ.get("RELEASE_VERSION"))
    {"pack": pack, "unpack": unpack, "github": github_manifest, "verify": verify_files}[args.command](
        args.tag, args.sha, version, args.source, args.destination)
