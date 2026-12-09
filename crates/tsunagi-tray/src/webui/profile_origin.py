"""Keep browser storage, credentials and open requests bound to one profile."""
import base64
import hmac
import json
import re
import secrets


class ProfileOrigin:
    def __init__(self, app, profile_secret, browser_port, private_port):
        digest = hmac.digest(bytes.fromhex(profile_secret), b"tsunagi/webui-browser-origin/v1", "sha256")
        label = base64.b32encode(digest).decode().rstrip("=").lower()
        self.app = app
        self.host = f"p-{label}.localhost:{browser_port}"
        self.entry = f"127.0.0.1:{browser_port}"
        self.private = f"127.0.0.1:{private_port}"
        self.profile_host = re.compile(r"p-[a-z2-7]{52}\.localhost:" + str(browser_port))
        self.location = json.dumps({"origin": "http://" + self.host,
                                    "generation": secrets.token_hex(16)}).encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] not in ("http", "websocket"):
            return await self.app(scope, receive, send)
        headers = dict(scope["headers"])
        host = headers.get(b"host", b"").decode("latin-1").lower()
        path = scope["path"]
        origin = headers.get(b"origin")
        if host == self.private and path.startswith("/tsunagi/") and not origin:
            return await self.app(scope, receive, send)
        if host == self.host and (not origin or origin == ("http://" + host).encode()):
            if path != "/tsunagi/profile":
                return await self.app(scope, receive, send)
        if scope["type"] == "websocket":
            return await send({"type": "websocket.close", "code": 1008})
        status, body = 403, b""
        response_headers = [(b"cache-control", b"no-store"), (b"referrer-policy", b"no-referrer")]
        if (host == self.entry or self.profile_host.fullmatch(host)) and scope["method"] == "GET":
            if path == "/tsunagi/profile" and (not origin or origin == ("http://" + host).encode()):
                status, body = 200, self.location
                response_headers.append((b"content-type", b"application/json"))
            elif (host != self.host and b"text/html" in headers.get(b"accept", b"")
                  and not path.startswith(("/api/", "/ws/", "/tsunagi/", "/_app/"))):
                status = 302
                response_headers.append((b"location", ("http://" + self.host + "/").encode()))
        await send({"type": "http.response.start", "status": status, "headers": response_headers})
        await send({"type": "http.response.body", "body": body})


def loader(original, location):
    return original + "\n;(() => {\nconst initial = " + location.decode() + """;
    let waiting, timer, checking = false;
    function switching() {
        if (waiting || !document.body) return;
        waiting = document.createElement('dialog');
        waiting.textContent = 'Opening the active profile…';
        waiting.addEventListener('cancel', e => e.preventDefault());
        document.body.append(waiting);
        waiting.showModal();
    }
    async function check() {
        if (checking) return;
        checking = true;
        clearTimeout(timer);
        try {
            const r = await fetch('/tsunagi/profile', {cache:'no-store', signal:AbortSignal.timeout(3000)});
            if (!r.ok) { switching(); return; }
            const current = await r.json();
            if (current.origin !== initial.origin) location.replace(current.origin + '/');
            else if (current.generation !== initial.generation) location.reload();
            else if (waiting) { waiting.remove(); waiting = null; }
        } catch { switching(); }
        finally { checking = false; timer = setTimeout(check, 750); }
    }
    window.addEventListener('pageshow', check);
    window.addEventListener('focus', check);
    check();
    })();
    """
