"""Exercise two pinned Open WebUI clients against two real paired test agents."""
import contextlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid

http = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def api(url, data=None, token=None, method=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, None if data is None else json.dumps(data).encode(), headers, method=method)
    with http.open(req, timeout=40) as res:
        return json.load(res)


def wait(fn, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = fn()
        if result:
            return result
        time.sleep(.15)
    raise TimeoutError(fn.__name__)


@contextlib.contextmanager
def client(root, workspace, health):
    src = Path(__file__).resolve().parents[2] / "crates/tsunagi-tray/src"
    with tempfile.TemporaryDirectory() as work:
        state = Path(work)
        shutil.copy(src / "webui.py", state / "launch.py")
        for module in ("client_tools.py", "chat_sync.py", "owner_pipe.py", "model_picker.js"):
            shutil.copy(src / "webui" / module, state)
        nonce = secrets.token_hex(32)
        with (state / "server.log").open("wb") as log:
            server = subprocess.Popen([sys.executable, "-I", "-B", state / "launch.py",
                    root / "packages", state, workspace["gateway"], "0"], cwd=state,
                    stdin=subprocess.PIPE, stdout=log, stderr=log, start_new_session=os.name == "posix",
                    env={**os.environ, "TSUNAGI_PROFILE": workspace["profile"],
                         "TSUNAGI_AI_HEALTH_URL": health,
                         "TSUNAGI_WORKSPACE_TOKEN": workspace["workspace_key"]})
            try:
                server.stdin.write((nonce + "\n").encode())
                server.stdin.flush()
                def ready():
                    if server.poll() is not None:
                        raise RuntimeError("Open WebUI exited")
                    try:
                        url = "http://127.0.0.1:" + (state / "port").read_text().strip()
                        return url if api(url + "/tsunagi/ready", token=nonce) else None
                    except (OSError, ValueError):
                        return None
                base = wait(ready, 180)
                login = api(base + "/api/v1/auths/signin", {"email":"admin@localhost","password":"admin"})
                yield base, login["token"]
            except BaseException:
                # Do not export prompts, provider credentials or the WebUI log.
                for line in (state / "server.log").read_text(errors="replace").splitlines()[-100:]:
                    if line.startswith(("  File ", "TypeError:", "AttributeError:", "KeyError:", "ValueError:")):
                        print(line, file=sys.stderr)
                raise
            finally:
                server.stdin.close()
                try:
                    server.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()


def turn(base, token, model, cid=None, parent=None, stream=False, prompt=None):
    mid, assistant = str(uuid.uuid4()), str(uuid.uuid4())
    prompt = prompt or ("stream fixture" if stream else "hello")
    body = {"model": model, "messages":[{"role":"user","content":prompt}],
            "user_message":{"id":mid,"parentId":parent,"childrenIds":[assistant],"role":"user","content":prompt},
            "id":assistant,"session_id":str(uuid.uuid4()),"stream":stream,"parent_id":parent}
    if cid:
        body["chat_id"] = cid
    result = api(base + "/api/chat/completions", body, token)
    assert result["status"], result
    return result["chat_id"], assistant


def main():
    root = Path(sys.argv[1])
    a, b = json.load(sys.stdin)
    seen = []
    class Health(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(204)
            self.end_headers()
        def log_message(self, *_):
            pass
    with ThreadingHTTPServer(("127.0.0.1", 0), Health) as health, contextlib.ExitStack() as stack:
        threading.Thread(target=health.serve_forever, daemon=True).start()
        stack.callback(health.shutdown)
        url = f"http://127.0.0.1:{health.server_port}"
        first, t1 = stack.enter_context(client(root, a, url + "/first"))
        second, t2 = stack.enter_context(client(root, b, url + "/second"))
        model = next(m["id"] for m in api(first + "/api/models", token=t1)["data"] if m["id"].endswith("/shared"))
        api(second + "/api/models", token=t2)
        cid, response = turn(first, t1, model, stream=True)
        def arrived(base, token, mid, content="private answer"):
            try:
                row = api(base + "/api/v1/chats/" + cid, token=token)
            except urllib.error.HTTPError as error:
                if error.code in (401, 403, 404):
                    return False
                raise
            msg = row["chat"]["history"]["messages"].get(mid, {})
            if msg.get("error"):
                raise AssertionError(f"Fixture turn ended with an error on {base}")
            if msg.get("content") == "missing history":
                raise AssertionError("Replacement provider received incomplete context")
            return msg.get("content", "").strip() == content
        wait(lambda: arrived(second, t2, response, "private"))
        same, next_response = turn(second, t2, model, cid, response)
        assert same == cid
        api(a["fixture"].removesuffix("/v1").rstrip("/") + "/release", {})
        wait(lambda: arrived(second, t2, response))
        wait(lambda: arrived(first, t1, next_response))
        _, replaced = turn(first, t1, model, cid, next_response, prompt="rotate fixture")
        wait(lambda: arrived(second, t2, replaced, "recovered"))
        api(second + "/api/v1/chats/" + cid, {"chat": {"title": "Shared title"}}, t2)
        wait(lambda: api(first + "/api/v1/chats/" + cid, token=t1)["chat"]["title"] == "Shared title")
        for base, token, expected in [(first, t1, "/first"), (second, t2, "/second")]:
            turn(base, token, model, stream=True, prompt="client tool fixture")
            wait(lambda: expected in seen)
        assert seen == ["/first", "/second"], seen
        assert api(second + "/api/v1/chats/" + cid, token=t2, method="DELETE")
        wait(lambda: all(r["id"] != cid for r in api(first + "/api/v1/chats/list", token=t1)))


if __name__ == "__main__":
    main()
