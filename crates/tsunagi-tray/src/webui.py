"""Tsunagi entry point for the pinned portable Open WebUI distribution."""
import asyncio
import hmac
import json
import os
import re
import runpy
import site
import socket
import sys
import secrets
import threading
from importlib.metadata import version
from pathlib import Path
from urllib.parse import urlsplit

packages, state, gateway, preferred_port = sys.argv[1:]
stopping = threading.Event()
server = None


def stop_server():
    stopping.set()
    if server is not None:
        server.should_exit = True


# Isolated Python deliberately excludes the script directory from sys.path.
watch_owner = runpy.run_path(str(Path(__file__).with_name("owner_pipe.py")))["watch_owner"]
nonce = watch_owner(stop_server)
if packages:
    site.addsitedir(packages)
if version("open-webui") != "0.14.0":
    raise RuntimeError("Tsunagi requires open-webui 0.14.0")
import httpx
import psutil
import uvicorn
from fastapi import FastAPI, HTTPException, Request, Depends
from fastapi.responses import Response, StreamingResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

listener = socket.socket()
if os.name == "nt":
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
else:
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    listener.bind(("127.0.0.1", int(preferred_port)))
except OSError:
    if int(preferred_port) == 0:
        raise
    listener.bind(("127.0.0.1", 0))
listener.listen()
port = listener.getsockname()[1]
local = f"http://127.0.0.1:{port}"
state = Path(state)
profile = os.environ.pop("TSUNAGI_PROFILE", "")
gateway_token = os.environ.pop("TSUNAGI_WORKSPACE_TOKEN", "")
gateway_auth = {"Authorization": "Bearer " + gateway_token} if gateway_token else {}
if profile and not re.fullmatch(r"[a-z0-9]{40,64}", profile):
    raise RuntimeError("Invalid profile identifier")
profile_data = state / "profiles" / profile if profile else state / "local"
client_tools = runpy.run_path(str(Path(__file__).with_name("client_tools.py")))
profile_data.mkdir(exist_ok=True, parents=True)
key_file = profile_data / "webui.key"
if not key_file.exists():
    with os.fdopen(os.open(key_file, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), "w") as key:
        key.write(secrets.token_hex(32))
secret = key_file.read_text(encoding="ascii")
if not re.fullmatch(r"[a-f0-9]{64}", secret):
    raise RuntimeError("Invalid saved Open WebUI secret")
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
browser_port = os.environ.pop("TSUNAGI_BROWSER_PORT", "")
if browser_port:
    boundary = runpy.run_path(str(Path(__file__).with_name("profile_origin.py")))
    browser = boundary["ProfileOrigin"](app, secret, int(browser_port), port)
else:
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
os.environ.update(
    WEBUI_SECRET_KEY=secret,
    CORS_ALLOW_ORIGIN="http://" + browser.host if browser_port else local,
    STATIC_DIR=str(state / "static"), DATA_DIR=str(profile_data), FROM_INIT_PY="true", WEBUI_AUTH="False",
    OPENAI_API_BASE_URLS=local + "/tsunagi/provider/v1", OPENAI_API_KEYS=nonce,
    ENABLE_OLLAMA_API="False", ENABLE_PERSISTENT_CONFIG="False", OFFLINE_MODE="true",
    ENABLE_VERSION_UPDATE_CHECK="False", ENABLE_BASE_MODELS_CACHE="False",
    ENABLE_FORWARD_USER_INFO_HEADERS="True",
    AIOHTTP_CLIENT_TIMEOUT_MODEL_LIST="310",
    EMBEDDING_ENGINE="openai", HF_HUB_OFFLINE="1", DO_NOT_TRACK="1",
    TOOL_SERVER_CONNECTIONS=json.dumps([{
        "url": local + "/tsunagi/tools", "path": "openapi.json", "type": "openapi",
        "auth_type": "bearer", "key": nonce, "info": {"id": "tsunagi_host", "name": "This computer"},
        "config": {"enable": True},
    }]),
)
from open_webui.main import app as webui
from open_webui.env import FRONTEND_BUILD_DIR

if browser_port:
    startup_js = boundary["loader"]((state / "static" / "loader.js").read_text(encoding="utf-8"),
                                    browser.location)

    @app.get("/static/loader.js")
    async def profile_loader():
        return Response(startup_js, media_type="text/javascript", headers={"Cache-Control": "no-store"})

tools = FastAPI(title="This computer", version="1", docs_url=None, redoc_url=None)
models = {}

# Adapt the pinned model option. Open WebUI retains its option, selection,
# keyboard handling, tooltip and fallback image for models without metadata.
selector_asset = "_app/immutable/chunks/Yf8p1lHP.js"
selector_js = (FRONTEND_BUILD_DIR / selector_asset).read_text(encoding="utf-8")
avatar = "`${It}/models/model/profile/image?id=${d().model.id}&lang=${s().language}&v=${d().model.info?.updated_at}`"
slots = {
    # The list virtualizer and its rows must agree for scrolling and arrow keys.
    "vt=32,da=10": "vt=TSUNAGI_MODEL_HEIGHT,da=10",
    's().t("Select {{modelName}} model",{modelName:d().label})':
        's().t("Select {{modelName}} model",{modelName:tsunagiDetails(d())})',
    '<div class="flex min-w-0 items-center"><!></div> <div class="flex shrink-0 items-center gap-1.5">':
        '<div class="tsunagi-model-label flex min-w-0 items-center"><!></div> <div class="flex shrink-0 items-center gap-1.5">',
    "modelName:Xr(o.model,t().language)": "modelName:tsunagiSearchNames(o.model,Xr(o.model,t().language))",
    avatar: "(tsunagiProviderImage(d().model) ?? " + avatar + ")",
    "`${d().label} (${d().value})`": "tsunagiDetails(d())",
    "var te=Jo(),q=pe(te,!0);L(()=>re(q,(l(d()),n(()=>d().label)))),u(B,te)":
        "var te=Jo();L(()=>{l(d());tsunagiModelRow(te,n(()=>d()))}),u(B,te)",
}
for original, replacement in slots.items():
    if selector_js.count(original) != 1:
        raise RuntimeError("The installed Open WebUI model picker does not match version 0.14.0")
    selector_js = selector_js.replace(original, replacement)
selector_js += "\n" + Path(__file__).with_name("model_picker.js").read_text(encoding="utf-8")


@app.get("/" + selector_asset)
async def selector():
    return Response(selector_js, media_type="text/javascript")


def authorize(request):
    if not hmac.compare_digest(request.headers.get("authorization", ""), "Bearer " + nonce):
        raise HTTPException(403)


def interfaces():
    states = psutil.net_if_stats()
    return [{"name": name, "state": "up" if states[name].isup else "down",
             "addresses": [a.address for a in addrs if a.family in (socket.AF_INET, socket.AF_INET6)]}
            for name, addrs in psutil.net_if_addrs().items() if name in states]


@tools.get("/interfaces", operation_id="list_network_interfaces")
async def list_network_interfaces(request: Request):
    """List actual network interfaces, IP addresses and link states of this chat computer."""
    authorize(request)
    return interfaces()


if os.environ.get("TSUNAGI_AI_HEALTH_URL"):
    probe = urlsplit(os.environ["TSUNAGI_AI_HEALTH_URL"])
    if probe.scheme in ("http", "https") and probe.hostname in ("127.0.0.1", "::1", "localhost"):
        @tools.get("/health-check", operation_id="check_local_service")
        async def check_local_service(request: Request):
            """Check the HTTP status of the local service selected by this computer's owner."""
            authorize(request)
            proc = await asyncio.create_subprocess_exec(
                "curl.exe" if os.name == "nt" else "curl", "--disable", "--silent",
                "--max-time", "5", "--noproxy", "*", "--output", os.devnull,
                "--write-out", "%{http_code}", "--", probe.geturl(),
                stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
            )
            try:
                output, _ = await proc.communicate()
                return {"http_status": output.decode("ascii"), "exit_code": proc.returncode}
            finally:
                if proc.returncode is None:
                    proc.kill()
                    await proc.wait()


@tools.get("/web", operation_id="read_public_url")
async def read_public_url(request: Request, url: str):
    """Read text from a public HTTP(S) URL on this client. For weather use wttr.in/<city>?format=3."""
    authorize(request)
    try:
        return {"text": await client_tools["read_public_url"](url)}
    except (OSError, ValueError, TimeoutError) as error:
        raise HTTPException(400, str(error)) from error


@app.get("/tsunagi/ready")
async def ready(request: Request):
    authorize(request)
    return {"ready": True}


@app.get("/tsunagi/provider/v1/models")
async def catalog(request: Request):
    authorize(request)
    async with httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(300, connect=5)) as client:
        return await read_catalog(client)


async def read_catalog(client):
    response = await client.get(gateway + "/models", headers=gateway_auth)
    response.raise_for_status()
    data = response.json()
    models.clear()
    models.update({m["id"]: m.get("tsunagi", {}) for m in data["data"]})
    for m in data["data"]:
        m["info"] = {"meta": {"toolIds": ["server:tsunagi_host"]}}
    return data


@app.post("/tsunagi/provider/v1/chat/completions")
async def chat(request: Request):
    authorize(request)
    body = await request.json()
    client = httpx.AsyncClient(trust_env=False, timeout=httpx.Timeout(600, connect=10))
    try:
        headers = dict(gateway_auth)
        chat_id = request.headers.get("x-openwebui-chat-id", "")
        if gateway_auth and re.fullmatch(r"[a-fA-F0-9-]{36}", chat_id):
            headers["X-Tsunagi-Chat"] = chat_id
        async def send(model):
            req = client.build_request("POST", gateway + "/chat/completions",
                                       json={**body, "model": model}, headers=headers)
            return await client.send(req, stream=True)

        model = body.get("model", "")
        response = await send(model)
        if gateway_auth and response.status_code in (404, 502, 503, 504):
            await read_catalog(client)
            choices = sorted((k for k, v in models.items() if k != model and v.get("owned") and
                              v.get("online") and v.get("kind", "llm") == "llm"),
                             key=lambda k: (k.split("/", 2)[-1] != model.split("/", 2)[-1], k))
            for candidate in choices:
                await response.aclose()
                if body.get("tools") and await chat_sync.mode(candidate) != "native":
                    response = await adapter["legacy_request"](client, gateway + "/chat/completions",
                                                               headers, body, candidate)
                else:
                    response = await send(candidate)
                if response.status_code not in (404, 502, 503, 504):
                    if response.is_success:
                        chat_sync.switched(chat_id, model, candidate)
                    break
    except BaseException:
        await client.aclose()
        raise

    async def content():
        try:
            async for chunk in response.aiter_bytes():
                yield chunk
        finally:
            await response.aclose()
            await client.aclose()

    return StreamingResponse(content(), status_code=response.status_code,
                             media_type=response.headers.get("content-type", "application/json"))


adapter = runpy.run_path(str(Path(__file__).with_name("chat_sync.py")))
chat_sync = adapter["install"](webui, gateway, gateway_auth, profile_data, models, client_tools["classify"])
app.mount("/tsunagi/tools", tools)
app.mount("/", webui)
app.router.lifespan_context = lambda _: webui.router.lifespan_context(webui)
(state / "port").write_text(str(port), encoding="ascii")
server = uvicorn.Server(uvicorn.Config(browser if browser_port else app, host="127.0.0.1", port=port, loop="none" if os.name == "nt" else "asyncio",
                                       access_log=False, proxy_headers=False, log_level="warning"))
if not stopping.is_set():
    server.run(sockets=[listener])
