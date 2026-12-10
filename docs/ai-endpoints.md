# AI endpoints and conversations

Open **AI endpoints** on the active profile in the tray. Under **My endpoints**, choose **Add endpoint**, a serving device, a display name and an adapter. An HTTP endpoint takes a base URL and optional provider key. **Codex CLI** and **Claude Code** discover installed executables and check the login of the OS user running the tray on the selected device. On a remote device use **Find installed CLI** to select an installation. The serving agent must be reachable for changes, and its desktop tray handles CLI discovery and launch.

An endpoint is immediately available to paired devices using this profile. Use **Network sharing** to publish it to other identities on selected networks. To see the endpoints a peer shares, open the network’s **Devices** list and choose **AI** beside the peer. **Refresh models** reads the provider catalog. **Test** measures time to first text and generation speed from the consuming device.

The network API URL ends in `/v1`. Append `/models` or `/chat/completions`. Its model IDs identify the serving device, endpoint and upstream model. This listener binds to loopback by default. Changing `--ai-bind` makes published endpoints available on the selected interface. The private profile API has a separate loopback listener and a profile-scoped bearer credential issued by local management IPC.

## Native chat

Choose **AI chat** in the tray to open the egui conversation window. The pencil starts a chat. Choose a provider beside the input and press Enter to send, or Shift+Enter for another line. Changing provider continues the same conversation with its existing text and drawings. The profile button opens the agent’s profile switcher in place. Switching rebuilds the chat list and provider menu for the selected profile.

The window loads 24 messages at a time as you scroll. The agent stores outgoing turns locally before acknowledging a send. Paired devices using the same profile receive committed changes as the response streams. The creating device orders turns, and a queued turn resumes when it becomes reachable. Hover over the footer icon to see the local connection and queue status. The chat menu offers rename and delete. Confirming deletion removes the conversation across that profile.

Providers can show a static drawing inline using a fenced `tsunagi-draw` JSON block. The agent supplies the format with each turn and additionally offers a `draw` function to HTTP providers. A drawing declares its width, height, alternative text and up to 256 shapes. Lines, polylines, polygons and cubic curves take point arrays. Rectangles and ellipses use a bounding box, and text has a top-left position. The client paints the geometry directly in egui. New provider artwork belongs in the native chat’s provider catalog, which accepts a bundled PNG or a font icon.

During generation, a compact activity indicator takes the place of unfinished drawing instructions and fenced code. A completed code block starts folded. Click its header to expand the syntax highlighting, or use the upper-right icon to copy the source while the block is folded.

Endpoints shared by other network members appear in the provider picker and in **AI endpoints → Shared with me** while the peers have an authenticated connection. Publishing a provider shares access to inference. Conversation history follows paired devices on the same profile.

## Open WebUI

Choose **Start Open WebUI** under the active profile and open its link when ready. Each client stores its local Open WebUI projection and pending sends under the profile. Paired clients on the same active profile share chat IDs, titles, messages, generation progress and deletions. The creating agent orders each conversation. If it is offline, a client can read its replica and queue a turn until that agent returns. Closing the browser window leaves the agent running. Removing a profile or deleting a chat is independent of deleting an endpoint. Earlier network-local chat databases are left on disk and are outside the profile history.

The model picker shows the endpoint name for CLI models named `auto`. The provider icon identifies Claude Code, Codex CLI, HTTP or a shared CLI whose family is private. The second line identifies the serving node. A monitor means this device and a network icon means a remote device. Hover over the row label for the full model ID, endpoint, host and test status. Search accepts a model, endpoint, node or provider name.

An opened conversation stays on its selected model while available. A compatible endpoint owned by the profile can receive the portable history after a provider failure. A partially displayed generation is never appended to a generation from another provider. Codex uses app-server text deltas. Claude Code uses stream-json with partial messages. Both adapters resume an owner chat when the saved native session matches the confirmed message prefix. A missing session starts from the saved transcript. Native session handles are local to the serving worker.

The sending Open WebUI process runs the chat tools. A follower observes the result. The public web tool uses local curl to read bounded HTTP(S) responses, including weather services. The interfaces tool reads the client's network interfaces. Setting `TSUNAGI_AI_HEALTH_URL` to a loopback HTTP(S) URL enables a health check on that client. Open WebUI probes the selected model's structured function call and tool-result support and selects Native or Legacy automatically.

Windows Setup offers the **Open WebUI** component. On Arch the runtime is supplied by `tsunagi-client-openwebui`. It includes Python 3.12.16 and Open WebUI 0.14.0. Linux can also use an existing Python 3.11 or 3.12 environment with `open-webui==0.14.0` installed. Set `TSUNAGI_WEBUI_PYTHON` to its absolute interpreter path. macOS supports serving endpoints to these clients. The agent can run without Python.

Once started, Open WebUI follows the active profile in the same browser tab. Bookmark the loopback link from the tray for a permanent entry point. The tray keeps the port open while it replaces the Python worker. Each profile has its own `*.localhost` name on that port, browser storage, database and gateway credentials. Switching opens the new profile’s chat list. Restarting the same profile reloads the current page. **Stop** releases the port and keeps the chats. The next launch reuses the saved port. Quitting the tray shuts down the worker.

## Transport and compatibility

The control announcement carries endpoint IDs, names and adapter badges. Paired devices of the same active profile can see the HTTP base URL. Provider credentials and the CLI login stay on the serving device. Inference uses its own QUIC connection and authenticates membership in the selected network before admitting a call. Withdrawal blocks new requests.

When Tsunagi has a data route to the owner, it carries QUIC datagrams over the existing per-network relay table. The route can include intermediate peers and different link transports. Intermediate peers forward ciphertext using the existing relay envelope. QUIC handles reordering, loss and backpressure. When the data route is unavailable or slow to establish, the agent can also dial the owner over iroh, including its configured relay. Competing connection attempts precede the model request, so selecting a path starts one generation.

An agent using the earlier control protocol can still join the network and participate in existing mesh functions. A relay that already forwards opaque Tsunagi envelopes can carry this traffic without understanding AI. Both the consumer and the publisher need the AI extension.
