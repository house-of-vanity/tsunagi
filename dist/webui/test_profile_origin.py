"""Exercise the browser boundary without importing a model or starting an agent."""
import asyncio
import runpy
from pathlib import Path

gate = runpy.run_path(str(Path(__file__).resolve().parents[2] /
                          "crates/tsunagi-tray/src/webui/profile_origin.py"))


async def test_switch():
    async def app(scope, receive, send):
        reached.append(scope["path"])

    reached = []
    first = gate["ProfileOrigin"](app, "a" * 64, 45100, 45101)
    next_profile = gate["ProfileOrigin"](app, "b" * 64, 45100, 45102)

    async def request(server, host, path, method="GET", kind="http", origin=None):
        messages = []
        async def send(message):
            messages.append(message)
        headers = [(b"host", host.encode()), (b"accept", b"text/html")]
        if origin:
            headers.append((b"origin", origin.encode()))
        scope = {"type": kind, "method": method, "path": path, "headers": headers}
        await server(scope, None, send)
        return messages

    await request(first, first.host, "/api/chat/completions", "POST")
    assert reached == ["/api/chat/completions"]
    reached.clear()
    for path in ("/api/chat/completions", "/api/v1/chats/new", "/tsunagi/tools/web"):
        assert (await request(next_profile, first.host, path, "POST"))[0]["status"] == 403
    assert (await request(next_profile, first.host, "/ws", kind="websocket"))[0]["type"] == "websocket.close"
    assert (await request(next_profile, next_profile.host, "/api/chat/completions", "POST",
                          origin="http://" + first.host))[0]["status"] == 403
    assert (await request(next_profile, "external.invalid:45100", "/"))[0]["status"] == 403
    for host in (first.host, "127.0.0.1:45100"):
        response = await request(next_profile, host, "/c/old")
        assert dict(response[0]["headers"])[b"location"].decode() == "http://" + next_profile.host + "/"
    assert not reached
    await request(next_profile, next_profile.host, "/api/models")
    assert reached == ["/api/models"]


if __name__ == "__main__":
    asyncio.run(test_switch())
