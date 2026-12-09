# AI endpoints

Open a network card in the tray and select **AI endpoints**. Hover over the link for the endpoint and model counts. The **Network endpoints** tab lists published endpoints by device. Selecting an endpoint shows its models. In a narrow window the list becomes a selector above the details.

**Test** sends a short request to the selected model. Its row shows the result, time to first text and measured tokens per second. Hover over the result for details. **Refresh models** reads the provider's current list. **Copy URL** copies the full API URL for this endpoint.

Under **My endpoints**, choose **Add endpoint**, enter a display name and select an adapter. For an HTTP API, enter its base URL and optional API key. Selecting **Codex CLI** finds local installations and prefers a signed-in copy. Choose another installation or enter an executable path manually. The terminal and key icons show whether the CLI runs and whether its user is signed in. Hover for details. After installing Codex or running `codex login`, click the magnifier to check again. A saved Codex endpoint has the same indicators in **My endpoints**.

The endpoint starts private. Enable **Publish to this network** for each network that should see it.

The copied URL already ends in `/v1`. Append `/models` to list the original model IDs or `/chat/completions` to generate an answer. Clients can set `stream` to `true` for incremental SSE responses and close the connection to cancel. A network-wide URL uses a distinct model ID for each peer and endpoint. The consuming gateway binds to loopback by default and requires no API key. The agent's `--ai-bind` option changes who can reach that keyless listener.

## Open WebUI

Click **Start Open WebUI** on the network card. A spinner appears beside the startup status. Hover over **Starting…** to see whether Tsunagi is preparing the runtime or waiting for the local server. The **Open WebUI** link takes the same space when ready. Click it to open the browser. Startup errors have a **Retry** action. Browsing models, running a test and using the gateway are independent of this process.

Each running network has its own loopback port and chat data, scoped to the agent identity and local OS user. Windows Setup offers an **Open WebUI** component. Arch and Homebrew distribute it as `tsunagi-client-openwebui`, with the tray and agent as dependencies. This component supplies Python 3.12.16 and Open WebUI 0.14.0. Its files are shared by all networks. Chats and writable assets belong to each network's local data directory.

On Linux and macOS you can also use an existing Python 3.11 or 3.12 environment. Install `open-webui==0.14.0` with its dependencies in that environment, then set `TSUNAGI_WEBUI_PYTHON` in the tray's environment to its absolute Python executable path. This setting takes precedence over the packaged runtime. The process inherits the local tray user's OS permissions and sandbox. The interface-listing tool reads the machine running the chat. Setting `TSUNAGI_AI_HEALTH_URL` to an HTTP(S) loopback URL also exposes a local curl health check for that service.

The Codex adapter runs a worker under the OS account that added it in the tray. Requests use the existing Codex login of that user. The current adapter uses a read-only sandbox with shell, app, browser and computer-use tools disabled.

Switching profiles keeps a started WebUI server and its URL alive while a profile has this network enabled. Its models become reachable again when the network is active. The circular arrow beside **Open WebUI** restarts that network's server, keeps its chat data and reuses the port when available.

The brown × beside the circular arrow stops that network’s Python server and frees its port. Its chat data stays on disk. Closing the management window leaves a server started from the tray running. **Quit** in the tray menu shuts down all servers owned by that tray. Use `tsunagi-tray --open` to launch the tray with its management window visible. A standalone `--window` owns its own servers and unloads them on exit.

The desktop tray starts its Python worker directly. The runtime resolver supplies the interpreter and package directory. The same launcher handles the network configuration, readiness probe, streaming and shutdown on each desktop. Windows contains the worker and its children in a kill-on-close Job Object. On Linux and macOS the worker watches a private pipe from the tray and terminates its process group if the owner exits. The agent can run on a host without Python.

## Transport and compatibility

The control announcement carries endpoint IDs, names and adapter badges. The publisher keeps its HTTP URL, provider key and executable configuration local. Inference uses its own QUIC connection and authenticates membership in the selected network before admitting a call. Withdrawal blocks new requests.

When Tsunagi has a data route to the owner, it carries QUIC datagrams over the existing per-network relay table. The route can include intermediate peers and different link transports. Intermediate peers forward ciphertext using the existing relay envelope. QUIC handles reordering, loss and backpressure. When the data route is unavailable or slow to establish, the agent can also dial the owner over iroh, including its configured relay. Competing connection attempts precede the model request, so selecting a path starts one generation.

An agent using the earlier control protocol can still join the network and participate in existing mesh functions. A relay that already forwards opaque Tsunagi envelopes can carry this traffic without understanding AI. Both the consumer and the publisher need the AI extension.
