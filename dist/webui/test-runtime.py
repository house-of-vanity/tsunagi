"""Start the shipped Python, serve the real frontend, then release the owner pipe."""
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request


def test(root):
    python = root / ("python/python.exe" if os.name == "nt" else "python/bin/python3.12")
    prefix = subprocess.check_output([python, "-I", "-c", "import sys; print(sys.base_prefix)"], text=True).strip()
    if not (root / "python").samefile(prefix):
        raise RuntimeError(f"Interpreter resolved outside the package: {prefix}")
    subprocess.run([python, "-I", "-B", Path(__file__).with_name("test_profile_origin.py")], check=True)
    subprocess.run([python, "-I", "-B", "-c", """
import site, sys
site.addsitedir(sys.argv[1])
from langchain_text_splitters import MarkdownHeaderTextSplitter
assert 'sentence_transformers' not in sys.modules
from langchain_text_splitters import SentenceTransformersTokenTextSplitter
from langchain_text_splitters.sentence_transformers import SentenceTransformersTokenTextSplitter as original
assert SentenceTransformersTokenTextSplitter is original
""", str(root / "packages")], check=True)
    src = Path(__file__).resolve().parents[2] / "crates/tsunagi-tray/src"
    with tempfile.TemporaryDirectory() as work:
        state = Path(work)
        shutil.copy(src / "webui.py", state / "launch.py")
        for module in ("owner_pipe.py","client_tools.py","chat_sync.py","model_picker.js"):
            shutil.copy(src / "webui" / module,state)
        nonce = secrets.token_hex(32)
        server = subprocess.Popen(
            [python, "-I", "-B", state / "launch.py", root / "packages", state,
             "http://127.0.0.1:1/v1", "0"], cwd=state, stdin=subprocess.PIPE,
            start_new_session=os.name == "posix",
        )
        try:
            server.stdin.write((nonce + "\n").encode())
            server.stdin.flush()
            deadline = time.monotonic() + 180
            http = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            while time.monotonic() < deadline:
                if server.poll() is not None:
                    raise RuntimeError(f"Open WebUI exited with {server.returncode}")
                port_file = state / "port"
                port = port_file.read_text().strip() if port_file.exists() else ""
                if port:
                    url = f"http://127.0.0.1:{int(port)}"
                    req = urllib.request.Request(url + "/tsunagi/ready",
                                                 headers={"Authorization": "Bearer " + nonce})
                    try:
                        with http.open(req, timeout=2) as ready:
                            if json.load(ready) == {"ready": True}:
                                break
                    except (TimeoutError, urllib.error.URLError):
                        pass
                time.sleep(0.2)
            else:
                raise TimeoutError("Open WebUI readiness check timed out")
            with http.open(url + "/", timeout=5) as page:
                assert page.status == 200 and b"<html" in page.read().lower()
        finally:
            server.stdin.close()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()
                raise


if __name__ == "__main__":
    test(Path(sys.argv[1]).resolve())
