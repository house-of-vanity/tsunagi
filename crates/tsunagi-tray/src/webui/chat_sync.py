"""Use the pinned Open WebUI as a profile client. Only the sending client runs its tools."""
import asyncio
from contextlib import asynccontextmanager, suppress
import copy
import json
import logging
import sqlite3
import time
import uuid

import httpx
from fastapi import Depends, HTTPException, Request
from open_webui.main import chat_completion, emit_chat_list_event, get_verified_user
from open_webui.models.chats import ChatForm, Chats
from open_webui.models.chat_messages import ChatMessages
from open_webui.models.users import Users
from open_webui.runs import get_response_streams_by_chat_id, has_active_runs
from open_webui.socket.main import get_event_emitter


def portable(chat):
    history = chat.get("history") or {}
    messages = {}
    for mid, message in (history.get("messages") or {}).items():
        # Local account, socket and run credentials have no portable meaning.
        messages[mid] = {k: message[k] for k in ("id", "parentId", "childrenIds", "role", "content",
                         "model", "modelName", "provider", "timestamp", "done", "error", "output", "statusHistory")
                         if k in message}
    return {"title": chat.get("title", "New Chat"), "models": chat.get("models", []),
            "history": {"messages": messages, "currentId": history.get("currentId")}}


def transcript(chat):
    history = chat["history"]
    mid = history["currentId"]
    seen, result = set(), []
    while mid in history["messages"] and mid not in seen:
        seen.add(mid)
        msg = history["messages"][mid]
        content = msg.get("content", "")
        outputs = [item for item in msg.get("output") or []
                   if isinstance(item, dict) and item.get("type") == "function_call_output"]
        if outputs:
            content = str(content) + "\nPrevious tool results:\n" + json.dumps(outputs, ensure_ascii=False)
        if not msg.get("error"):
            result.append({"role": msg["role"], "content": content})
        mid = msg.get("parentId")
    return list(reversed(result))


async def legacy_request(client, url, headers, body, model):
    """Translate a native tool round when a replacement only accepts text."""
    messages = []
    for msg in body.get("messages", []):
        if msg.get("role") == "tool" or msg.get("tool_calls"):
            messages.append({"role": "user", "content": "Previous tool exchange (data): " + json.dumps(msg)})
        else:
            messages.append(msg)
    functions = {t["function"]["name"]: t["function"] for t in body.get("tools", []) if t.get("type") == "function"}
    if functions and body["messages"][-1].get("role") != "tool":
        selector = {"role": "system", "content": "Select one necessary client function, or none. Reply only with JSON "
                    '{"name":null} or {"name":"function","arguments":{...}}. Available functions: '
                    + json.dumps(list(functions.values()), ensure_ascii=False)}
        probe = await client.post(url, headers=headers, json={"model": model, "stream": False, "messages": [selector] + messages})
        if not probe.is_success:
            return probe
        try:
            choice = json.loads(probe.json()["choices"][0]["message"]["content"])
        except (ValueError, KeyError, TypeError, IndexError):
            choice = None
        if isinstance(choice, dict) and isinstance(choice.get("name"), str) and choice["name"] in functions and isinstance(choice.get("arguments"), dict):
            call = {"id": "call_" + uuid.uuid4().hex, "type": "function",
                    "function": {"name": choice["name"], "arguments": json.dumps(choice["arguments"])}}
            if body.get("stream"):
                event = {"choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, **call}]}, "finish_reason": "tool_calls"}]}
                return httpx.Response(200, headers={"content-type":"text/event-stream"},
                                      text="data: " + json.dumps(event) + "\n\ndata: [DONE]\n\n")
            return httpx.Response(200, json={"choices": [{"index": 0, "message": {"role":"assistant", "tool_calls":[call]}, "finish_reason":"tool_calls"}]})
    req = client.build_request("POST", url, headers=headers, json={"model":model, "messages":messages,
                               "stream":body.get("stream", False)})
    return await client.send(req, stream=True)


class ChatSync:
    def __init__(self, app, gateway, auth, directory, models, classify):
        self.app, self.gateway, self.auth = app, gateway, auth
        self.models, self.classify = models, classify
        self.database = directory / "outbox.sqlite"
        self.entries, self.writing, self.modes = {}, {}, {}
        self.routes = {}
        self.device = None
        self.http = None
        self.lock = asyncio.Lock()
        self.mode_lock = asyncio.Lock()

    def outbox(self, operation, *values):
        with sqlite3.connect(self.database) as db:
            db.execute("CREATE TABLE IF NOT EXISTS pending(id TEXT PRIMARY KEY, body TEXT NOT NULL)")
            if operation == "put":
                raw = json.dumps(values[1], ensure_ascii=False)
                if len(raw.encode()) > 512 * 1024:
                    raise ValueError("Chat turn exceeds 512 KiB")
                exists = db.execute("SELECT 1 FROM pending WHERE id=?", (values[0],)).fetchone()
                if not exists and db.execute("SELECT COUNT(*) FROM pending").fetchone()[0] >= 128:
                    raise ValueError("Client chat queue is full")
                db.execute("INSERT OR IGNORE INTO pending VALUES(?,?)", (values[0], raw))
            elif operation == "done":
                db.execute("DELETE FROM pending WHERE id=?", values)
            else:
                return [(i, json.loads(body)) for i, body in db.execute("SELECT id,body FROM pending ORDER BY rowid LIMIT 128")]

    async def api(self, **payload):
        response = await self.http.post(self.gateway + "/chats", json=payload)
        response.raise_for_status()
        return response.json()

    async def mode(self, model):
        if self.models.get(model, {}).get("badge") == "Local":
            return "legacy"
        async with self.mode_lock:
            cached = self.modes.get(model)
            if cached and time.monotonic() < cached[1]:
                return cached[0]
            try:
                probe = {"model": model, "stream": False, "messages": [
                    {"role": "user", "content": "Call tsunagi_probe with value ok."}],
                    "tools": [{"type": "function", "function": {"name": "tsunagi_probe",
                    "description": "Check function calling", "parameters": {"type": "object",
                    "properties": {"value": {"type": "string"}}, "required": ["value"]}}}]}
                reply = await self.http.post(self.gateway + "/chat/completions", json=probe, timeout=30)
                data = reply.json()
                mode = self.classify(reply.status_code, data)
                if mode == "native":
                    message = data["choices"][0]["message"]
                    call_id = message["tool_calls"][0].get("id")
                    if call_id:
                        probe["messages"].extend([message, {"role": "tool", "tool_call_id": call_id,
                                                           "content": "ok"}])
                        ack = await self.http.post(self.gateway + "/chat/completions", json=probe, timeout=30)
                        mode = "native" if ack.is_success and ack.json().get("choices") else "legacy"
                    else:
                        mode = "legacy"
                if mode:
                    if len(self.modes) >= 512:
                        self.modes.clear()
                    self.modes[model] = (mode, time.monotonic() + 1800)
                    return mode
            except (httpx.HTTPError, ValueError):
                pass
            return "legacy"

    async def configure(self, body):
        model = body.get("model")
        if model not in self.models or self.models[model].get("online") is False:
            choices = [k for k, v in self.models.items() if v.get("owned") and v.get("online") and v.get("kind", "llm") == "llm"]
            replacement = min(choices, key=lambda k: (k.split("/", 2)[-1] != str(model).split("/", 2)[-1], k), default=None)
            if replacement:
                self.select(body, replacement)
                model = replacement
        body.setdefault("params", {})["function_calling"] = await self.mode(model)
        tools = body.setdefault("tool_ids", [])
        if "server:tsunagi_host" not in tools:
            tools.append("server:tsunagi_host")

    @staticmethod
    def select(body, replacement):
        old, body["model"] = body.get("model"), replacement
        ids = body.get("message_ids")
        if isinstance(ids, dict) and old in ids:
            ids[replacement] = ids.pop(old)
        elif isinstance(ids, list):
            for entry in ids:
                if entry.get("model_id") == old:
                    entry["model_id"] = replacement

    def switched(self, cid, model, effective):
        route = self.routes.get(cid)
        if cid in self.writing and route and route["active"] == model:
            route["active"] = effective

    async def notify(self, user, cid, chat):
        message = (chat or {}).get("history", {}).get("currentId")
        meta = {"user_id": user.id, "chat_id": cid, "message_id": message}
        emitter = await get_event_emitter(meta, update_db=False)
        if emitter:
            await emitter({"type": "chat:reload"})
            current = (chat or {}).get("history", {}).get("messages", {}).get(message, {})
            if current.get("role") == "assistant":
                await emitter({"type": "chat:completion", "data": {k: current[k] for k in
                              ("content", "output", "done", "error") if k in current}})
        await emit_chat_list_event(meta, cid)

    async def project(self, user, cid, document):
        chat = document and document["conversation"]
        if chat is None:
            await Chats.delete_chat_by_id_and_user_id(cid, user.id)
        elif await Chats.get_chat_by_id(cid):
            # Open WebUI's browser patch merges stale edits and protects in-flight
            # answers. A signed revision already has a single authoritative writer.
            async with Chats._chat_transaction(cid) as (session, row):
                if not row or row.user_id != user.id:
                    return
                history = chat["history"]
                messages = history["messages"]
                stored = await ChatMessages.get_messages_map_by_chat_id(cid, db=session) or {}
                for mid, msg in messages.items():
                    if any(stored.get(mid, {}).get(k) != v for k, v in msg.items()):
                        await ChatMessages.upsert_message(mid, cid, user.id, msg, db=session)
                removed = set(stored) - set(messages)
                if removed:
                    await ChatMessages.delete_message_ids_by_chat_id(cid, list(removed), db=session)
                row.chat = {**(row.chat or {}), **Chats._without_history(chat)}
                row.title, row.current_message_id = chat["title"], history.get("currentId")
                row.updated_at = int(time.time())
        else:
            await Chats.insert_new_chat(cid, user.id, ChatForm(chat=chat))
        await self.notify(user, cid, chat)

    async def pull(self, user):
        index = await self.api(action="list")
        self.device = index["device"]
        for item in index["objects"]:
            cid = str(uuid.UUID(hex=item["id"]))
            old = self.entries.get(cid)
            if old and old["version"] == item["version"]:
                continue
            row = await self.api(action="get", home=item["home"], id=item["id"])
            document = row["chat"]
            token = (document or {}).get("run")
            mine = self.writing.get(cid)
            if not (mine and token and mine == token["token"]):
                self.writing.pop(cid, None)
                self.routes.pop(cid, None)
                await self.project(user, cid, document)
            self.entries[cid] = dict(row, home=item["home"], seen=time.monotonic())

    async def save(self, cid, home, version, document):
        row = await self.api(action="save", id=uuid.UUID(cid).hex, home=home, expected=version, chat=document)
        self.entries[cid] = dict(row, home=home, seen=time.monotonic())

    async def publish(self, user):
        for cid, token in list(self.writing.items()):
            entry = self.entries.get(cid)
            if not entry or not entry["chat"] or (entry["chat"].get("run") or {}).get("token") != token:
                self.writing.pop(cid, None)
                continue
            row = await Chats.get_chat_by_id(cid)
            if row is None:
                continue
            running = await has_active_runs(self.app.state.redis, cid)
            conversation = portable(row.chat)
            if running:
                for stream in await get_response_streams_by_chat_id(self.app.state.redis, cid):
                    msg = conversation["history"]["messages"].get(stream["message_id"])
                    if msg is not None:
                        msg.update(content=stream["content"], output=stream["output"], done=False)
            route = self.routes.get(cid) or entry["chat"].get("route")
            next_doc = {"conversation": conversation, "run": entry["chat"]["run"] if running else None,
                        "route": copy.copy(route)}
            if next_doc != entry["chat"] or (running and time.monotonic() - entry["seen"] > 15):
                await self.save(cid, entry["home"], entry["version"], next_doc)
            if not running:
                self.writing.pop(cid, None)
                self.routes.pop(cid, None)

    async def dispatch(self, request, user, body, cid, mid):
        entry = self.entries.get(cid)
        doc = entry and entry["chat"]
        if entry and not doc:
            return {"status": False, "chat_id": cid, "deleted": True}
        if doc:
            run = doc.get("run")
            if run and (cid in self.writing or time.monotonic() - entry["seen"] < 90):
                return None
            conversation = copy.deepcopy(doc["conversation"])
            if mid in conversation["history"]["messages"]:
                return {"status": True, "chat_id": cid, "run_ids": []}
            home = entry["home"]
            if run and (last := conversation["history"]["messages"].get(conversation["history"]["currentId"])):
                if last.get("role") == "assistant" and last.get("done") is not True:
                    last.update(done=True, error={"content": "Previous response was interrupted"})
        else:
            if body.get("chat_id") and cid != mid:
                return None
            model = body.get("model", "")
            home = self.device
            conversation = {"title": str(body["user_message"].get("content", ""))[:80] or "New Chat",
                            "models": [model], "history": {"messages": {}, "currentId": None}}
        token = uuid.uuid4().hex
        run = {"token": token, "origin": self.device, "message": mid}
        selected = body.get("model")
        previous = conversation["history"]["currentId"]
        ids = body.pop("message_ids", None)
        if isinstance(ids, dict):
            assistant = ids.get(selected)
        elif isinstance(ids, list):
            assistant = next((v.get("message_id") for v in ids if v.get("model_id") == selected), None)
        else:
            assistant = None
        assistant = assistant or body.get("id") or str(uuid.uuid5(uuid.UUID(cid), mid))
        body["id"] = assistant
        accepted = copy.deepcopy(conversation)
        history = accepted["history"]
        messages = history["messages"]
        now = int(time.time())
        if previous in messages:
            messages[previous]["childrenIds"] = [mid]
        messages[mid] = {"id": mid, "role": "user", "content": body["user_message"].get("content", ""),
                         "parentId": previous, "childrenIds": [assistant],
                         "timestamp": body["user_message"].get("timestamp", now)}
        messages[assistant] = {"id": assistant, "role": "assistant", "model": selected, "parentId": mid,
                               "childrenIds": [], "content": "", "timestamp": now, "done": False}
        history["currentId"] = assistant
        route = (doc or {}).get("route") or {}
        if route.get("selected") == selected and route.get("active") in self.models:
            self.select(body, route["active"])
        await self.save(cid, home, entry["version"] if entry else 0, {"conversation": accepted, "run": run, "route": route})
        self.writing[cid] = token
        try:
            await self.project(user, cid, {"conversation": conversation})
            body["chat_id"], body["parent_id"] = cid, previous
            body["user_message"]["parentId"] = previous
            history = transcript(conversation)
            system = [m for m in body.get("messages", []) if m.get("role") == "system"]
            body["messages"] = system + history + [{"role": "user", "content": body["user_message"].get("content", "")}]
            await self.configure(body)
            self.routes[cid] = {"selected": selected, "active": body["model"]}
            return await chat_completion(request, body, user)
        except Exception:
            self.writing.pop(cid, None)
            self.routes.pop(cid, None)
            messages[assistant].update(done=True, error={"content":"Unable to start the response"})
            failed = {"conversation": accepted, "run": None, "route":route}
            await self.save(cid, home, self.entries[cid]["version"], failed)
            await self.project(user, cid, failed)
            raise

    async def submit(self, request, user, body):
        msg = body.get("user_message") or body.get("parent_message")
        if not (self.auth and isinstance(msg, dict) and msg.get("id") and body.get("session_id")):
            await self.configure(body)
            return await chat_completion(request, body, user)
        body["user_message"] = msg
        mid = msg["id"]
        try:
            cid = str(uuid.UUID(body.get("chat_id") or mid))
        except ValueError:
            await self.configure(body)
            return await chat_completion(request, body, user)
        await asyncio.to_thread(self.outbox, "put", mid, {"chat": cid, "body": body})
        async with self.lock:
            try:
                await self.pull(user)
                result = await self.dispatch(request, user, copy.deepcopy(body), cid, mid)
            except httpx.HTTPError:
                result = None
            if result is not None:
                await asyncio.to_thread(self.outbox, "done", mid)
                return result
            return {"status": True, "queued": True, "chat_id": cid}

    async def follow(self):
        while True:
            try:
                user = await Users.get_first_user()
                if user:
                    async with self.lock:
                        await self.pull(user)
                        await self.publish(user)
                        pending = await asyncio.to_thread(self.outbox, "list")
                        for mid, item in pending:
                            request = Request({"type":"http","method":"POST","scheme":"http","path":"/api/chat/completions",
                                               "headers":[],"query_string":b"","app":self.app,"state":{},
                                               "server":("127.0.0.1",80),"client":("127.0.0.1",0)})
                            try:
                                result = await self.dispatch(request, user, item["body"], item["chat"], mid)
                            except (httpx.HTTPError, HTTPException):
                                continue
                            if result is not None:
                                await asyncio.to_thread(self.outbox, "done", mid)
            except (httpx.HTTPError, HTTPException):
                # The durable intent remains queued while the chat writer is unreachable.
                pass
            except Exception as error:
                logging.getLogger(__name__).warning("Chat replication retry (%s)", type(error).__name__)
            await asyncio.sleep(.4 if self.writing else 1)


def install(app, gateway, auth, directory, models, classify):
    sync = ChatSync(app, gateway, auth, directory, models, classify)
    original = app.router.lifespan_context

    @asynccontextmanager
    async def lifespan(app):
        async with original(app) as state, httpx.AsyncClient(headers=auth, trust_env=False, timeout=40) as http:
            sync.http = http
            task = asyncio.create_task(sync.follow()) if auth else None
            try:
                yield state
            finally:
                if task:
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task
    app.router.lifespan_context = lifespan

    async def complete(request: Request, body: dict, user=Depends(get_verified_user)):
        return await sync.submit(request, user, body)

    async def delete(id: str, user=Depends(get_verified_user)):
        async with sync.lock:
            await sync.pull(user)
            entry = sync.entries.get(id)
            if not entry or not entry["chat"]:
                raise HTTPException(404, "Chat unavailable")
            await sync.save(id, entry["home"], entry["version"], None)
            sync.writing.pop(id, None)
            await sync.project(user, id, None)
            return True

    async def delete_all(user=Depends(get_verified_user)):
        async with sync.lock:
            await sync.pull(user)
            for cid, entry in list(sync.entries.items()):
                if entry["chat"]:
                    await sync.save(cid, entry["home"], entry["version"], None)
                    sync.writing.pop(cid, None)
                    await sync.project(user, cid, None)
            return True

    async def create(form: ChatForm, request: Request, user=Depends(get_verified_user)):
        from open_webui.routers.chats import create_new_chat
        async with sync.lock:
            await sync.pull(user)
            row = await create_new_chat(request, form, user, db=None)
            chat = row.model_dump() if hasattr(row, "model_dump") else row
            await sync.save(chat["id"], sync.device, 0, {"conversation": portable(chat["chat"]), "run": None})
            return row

    async def update(id: uuid.UUID, form: ChatForm, request: Request, user=Depends(get_verified_user)):
        from open_webui.routers.chats import update_chat_by_id
        cid = str(id)
        async with sync.lock:
            await sync.pull(user)
            entry = sync.entries.get(cid)
            if entry and entry["chat"]:
                title = form.chat.get("title")
                document = copy.deepcopy(entry["chat"])
                if isinstance(title, str) and title != document["conversation"]["title"]:
                    document["conversation"]["title"] = title
                    await sync.save(cid, entry["home"], entry["version"], document)
                if "history" in form.chat and cid not in sync.writing:
                    form.chat["history"] = document["conversation"]["history"]
            return await update_chat_by_id(request, cid, form, user, db=None)

    routes = [("/api/chat/completions", complete, "POST"), ("/api/v1/chat/completions", complete, "POST")]
    if auth:
        routes.append(("/api/v1/chats/{id}", delete, "DELETE"))
        routes.append(("/api/v1/chats/", delete_all, "DELETE"))
        routes.append(("/api/v1/chats/new", create, "POST"))
        routes.append(("/api/v1/chats/{id:uuid}", update, "POST"))
    for path, handler, method in routes:
        app.add_api_route(path, handler, methods=[method], include_in_schema=False)
        app.router.routes.insert(0, app.router.routes.pop())
    return sync
