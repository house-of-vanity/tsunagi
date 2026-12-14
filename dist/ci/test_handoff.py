"""Exercise an ambiguous attachment upload and a second stage run against a local origin."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import release_set


@unittest.skipUnless(sys.platform.startswith("linux") and shutil.which("jq"), "uses the Linux stage tools")
class HandoffTest(unittest.TestCase):
    def test_only_release_tag_refs_supply_a_package_version(self):
        for ref, expected in (("refs/tags/v2.0.1", "2.0.1"), ("refs/tags/v2.1.0-rc.1", "2.1.0-rc.1"),
                              ("refs/heads/main", None), ("refs/tags/deadbeefcafe", None), ("refs/tags/vnext", None)):
            with self.subTest(ref=ref):
                result = subprocess.run(["sh", "dist/ci/build-version.sh"], env=dict(os.environ, GITHUB_REF=ref),
                                        capture_output=True, text=True)
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                else:
                    self.assertEqual((result.returncode, result.stdout.strip()), (0, expected))

    def test_resume_after_accepted_part_returns_502(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            shutil.copytree(Path(__file__).parent, root / "dist/ci", ignore=shutil.ignore_patterns("__pycache__"))
            def git(*args):
                return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
            git("init", "-q")
            git("-c", "user.name=CI", "-c", "user.email=ci@example.org", "commit", "--allow-empty", "-qm", "fixture")
            sha = git("rev-parse", "HEAD")
            version = "1.2.3"
            tag = f"v{version}"
            artifacts = root / "artifacts"
            artifacts.mkdir()
            names = sorted(release_set.expected(version))
            for name in names:
                (artifacts / name).write_bytes(name.encode())
            (artifacts / names[0]).write_bytes(bytes(8 * 1024 * 1024))

            state = {"tag": "a" * 40, "release": None, "parts": {}, "uploads": []}
            class Origin(BaseHTTPRequestHandler):
                def log_message(self, *_):
                    pass

                def reply(self, value, code=200):
                    body = value if isinstance(value, bytes) else json.dumps(value).encode()
                    self.send_response(code)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)

                def do_GET(self):
                    path = urlsplit(self.path).path
                    if "/releases/download/" in path:
                        return self.reply(state["parts"][path.rsplit("/", 1)[1]])
                    if "/releases/tags/" in path or path.endswith("/releases/1"):
                        release = state["release"]
                        visible = release and (not release["draft"] or self.headers.get("Authorization"))
                        return self.reply(release, 200 if visible else 404)
                    if path.endswith("/releases"):
                        return self.reply([state["release"]] if state["release"] else [])
                    if path.endswith("/tags/" + tag):
                        return self.reply({"commit": {"sha": state["tag"]}}, 200 if state["tag"] else 404)
                    self.reply({}, 404)

                def do_POST(self):
                    data = self.rfile.read(int(self.headers["Content-Length"]))
                    if self.path.endswith("/releases"):
                        state["release"] = dict(json.loads(data), id=1, assets=[])
                        return self.reply(state["release"], 201)
                    name = parse_qs(urlsplit(self.path).query)["name"][0]
                    boundary = data.split(b"\r\n", 1)[0]
                    part = data.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n" + boundary, 1)[0]
                    state["uploads"].append(name)
                    state["parts"][name] = part
                    entry = {"name": name, "size": len(part)}
                    state["release"]["assets"].append(entry)
                    self.reply(entry, 502 if len(state["uploads"]) == 1 else 201)

                def do_PATCH(self):
                    state["release"].update(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                    self.reply(state["release"])

            with ThreadingHTTPServer(("127.0.0.1", 0), Origin) as server:
                thread = threading.Thread(target=server.serve_forever)
                thread.start()
                try:
                    env = dict(os.environ, GITHUB_SERVER_URL=f"http://127.0.0.1:{server.server_port}",
                               GITHUB_REPOSITORY="example/mesh", GITHUB_REF="refs/heads/main", TOKEN="fixture")
                    stage = ["bash", "dist/ci/stage-release.sh"]
                    self.assertNotEqual(subprocess.run(stage, cwd=root, env=env).returncode, 0)
                    self.assertIsNone(state["release"])
                    env["GITHUB_REF"] = f"refs/tags/{tag}"
                    self.assertNotEqual(subprocess.run(stage, cwd=root, env=env).returncode, 0)
                    self.assertIsNone(state["release"])
                    state["tag"] = sha
                    subprocess.run(stage, cwd=root, env=env, check=True)
                    self.assertFalse(state["release"]["prerelease"])
                    self.assertFalse(state["release"]["draft"])
                    self.assertEqual(len(state["uploads"]), 2)
                    for name, data in state["parts"].items():
                        self.assertEqual(name, hashlib.sha256(data).hexdigest() + ".part")
                    shutil.rmtree(root / "checked")
                    subprocess.run(stage, cwd=root, env=env, check=True)
                    self.assertEqual(len(state["uploads"]), 2)
                    self.assertEqual((root / "checked" / names[0]).read_bytes(), (artifacts / names[0]).read_bytes())
                    name = state["uploads"][0]
                    state["parts"][name] = b"corrupt"
                    shutil.rmtree(root / "checked")
                    self.assertNotEqual(subprocess.run(stage, cwd=root, env=env).returncode, 0)
                    self.assertFalse((root / "checked").exists())
                finally:
                    server.shutdown()
                    thread.join()
