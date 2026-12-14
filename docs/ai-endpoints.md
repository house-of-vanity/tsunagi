# AI endpoints and conversations

Open **AI endpoints** on the active profile in the tray. Under **My endpoints**, choose **Add endpoint**, a serving device, a display name and an adapter. An HTTP endpoint takes a base URL and optional provider key. **Codex CLI** and **Claude Code** discover installed executables and check the login of the OS user running the tray on the selected device. On a remote device use **Find installed CLI** to select an installation. The serving agent must be reachable for changes, and its desktop tray or `tsng ai workers` handles CLI discovery and launch.

An endpoint is immediately available to paired devices using this profile. Use **Network sharing** to publish it to other identities on selected networks. To see the endpoints a peer shares, open the network’s **Devices** list and choose **AI** beside the peer. **Refresh models** reads the provider catalog. **Test** measures time to first text and generation speed from the consuming device.

## Local OpenAI API

Select any owned or shared endpoint and check **Activate API**. This starts an OpenAI-compatible listener **on the device where you checked the box**, including when the provider runs remotely. Creating a provider, pairing devices, or sharing it with a network does not open this listener. Unchecking the last active endpoint closes the listener. Opt-ins are saved locally per profile; they are never replicated to other devices.

The card shows a copyable base URL such as `http://127.0.0.1:49152/api/llama-server-a18e45f03c92/v1`. Append `/models` or `/chat/completions`; streaming responses are forwarded. A provider URL accepts the provider's original model names. **Combined API** points to `http://127.0.0.1:49152/api/v1`; its model list uses `provider-alias/model-name`, so several providers can expose identically named models through one interface.

The alias is assigned once and survives renames, upstream URL changes, disabling/re-enabling and restarts. The automatically selected port is saved too. Deleting and recreating an endpoint creates a new identity and URL. An occupied saved port produces an error instead of silently moving a daemon's URL. Use `tsng up --ai-bind 127.0.0.1:8081` to choose a fixed port. Binding to a non-loopback interface explicitly exposes the activated endpoints there; this client API is keyless. Existing network-scoped URLs remain usable only for endpoints explicitly activated on that consuming device.

Only the active profile's opt-ins apply. Switching profiles immediately denies old routes; the listener reconciles within one second. A route checks current ownership or network sharing on every request. Losing access never turns a saved alias into permanent authorization. The private bearer-authenticated loopback transport used by native Airs is separate from this opt-in client listener.

## Console administration

All commands address the running agent, with the same active profile and state as the UI. Use `--state-dir` or `--control-socket` to select a custom agent, and `--json` for scripts. Profiles, devices, endpoints and networks accept exact names, full ids or unique id prefixes. Ambiguous selections fail without changing anything; `--device` narrows duplicate endpoint names.

```sh
# A tokenless llama.cpp server, reachable from this agent's machine:
tsng ai add Local --url http://127.0.0.1:8080/v1
tsng ai models Local --refresh
tsng ai api enable Local
tsng ai show Local                # copy its stable API URL
# Independent of the local API: publish to authenticated members of a mesh.
tsng ai share Local --network lab
tsng ai unshare Local --network lab
tsng ai api disable Local

# Credentials, when the upstream requires them:
tsng ai add Hosted --url https://provider.example/v1 --key-file /private/provider-key
# --key-env VARIABLE reads a key from the environment; edit --clear-key removes it.
tsng ai edit Local --name Llama
tsng ai remove Llama

# Providers belong to the currently selected profile.
tsng profile
tsng profile create Work
tsng profile select Work
tsng profile rename Work Research

# CLI providers run under the OS user who owns their installed CLI login.
tsng ai add Claude --provider claude
tsng ai add Codex --provider codex --executable /usr/local/bin/codex
tsng ai workers                   # foreground; suitable for an OS user service
# On a paired serving device with its tray or workers running:
tsng ai scan --provider claude --device server
tsng ai add Claude --provider claude --device server
tsng ai check Claude --device server
```

The console provides administration and model discovery, not a chat interface. Run `tsng ai workers` persistently as the intended OS user for CLI discovery and automatic worker recovery after restarts; HTTP endpoints do not need it. Installing a CLI and logging into it remain local OS-user operations.

On an existing device run `tsng group code`. Paste that invitation on a new device with `tsng group join CODE` or `tsng group join --code-file /private/pairing-code`. The two devices can start with empty network lists. The issuer sees the requesting device and presses **Accept** or **Decline**, or uses `tsng group accept DEVICE`. The joining device receives the signed admission automatically. Codes expire in five minutes and ordinary status output hides the code. A new device can select VPN, Airs, both or neither while pairing, including via `--plugins vpn,airs` or `--plugins none`. Change subscriptions later in **Plugins** or with `tsng group plugin vpn on`. Older short codes and explicit candidate invitations retain the original review flow.

`tsng group dismiss DEVICE` declines/cancels an invitation; `tsng group cancel-code` cancels a code. `tsng group leave` exits the group, `tsng group unlink DEVICE` ends synchronization with one member, and `tsng group revoke DEVICE --network lab` also replaces the specified network's credentials. These commands use the authenticated group protocol and signed state; no direct database editing is needed.

On desktop and Android, enable **Airs** in **Plugins** and open endpoint settings from its tile. The same catalog and forms manage HTTP, Codex CLI and Claude Code endpoints on desktop and Android. HTTP endpoints can run on this phone or a paired serving device; CLI providers run on a paired desktop and can be discovered, selected, checked and configured from the phone. Leave **API key** blank for a server without authentication, such as a local llama.cpp instance. Use the server address reachable from the serving device; `127.0.0.1` means that device itself. Refresh models, test a model, and choose network sharing from the endpoint card. Installing a CLI and signing in happen on its serving desktop. Endpoint cards show provider type, availability, host, model count and network sharing; icon actions have mouse and long-press descriptions.

Existing profiles can be renamed with `tsng profile rename`. Renaming preserves the profile id, keys, chats, endpoints and API routes without switching profiles. Signed name revisions synchronize across paired devices, including inactive profiles and devices returning after being offline. Concurrent edits converge by revision, device id, then name.

Both devices need v1.0.23 or later for name updates; older peers still exchange profiles and networks. Names changed before this update have no revision: save the desired name once again after updating to synchronize it. The state database migrates to schema 15, which older builds cannot reopen.

The profile CLI retains explicit deletion for older workspaces. At least one profile must remain.

## Airs

Airs is the assistant built on the Tsunagi mesh. Its identity stays the same across profiles, devices and providers. The active profile supplies its own history and preferences.

Choose **Airs** in the tray to open the egui conversation window. Chats are tabs across the top, leaving the full window width for messages. Scroll the tab row or use Search to find a chat; + starts a new one. Tabs stay in place as replies arrive, shrink to share the row and have rounded top corners. Click × or middle-click to close a tab without deleting its conversation or unsent draft; Search reopens it. Choose a model in the input toolbar; the serving device appears alongside it when space permits, with full endpoint details on hover. The borderless toolbar keeps the model picker, connection/activity status and available response measurements on one low row. Tap the measurements for input/output token counts and timing details; missing token counts are not estimated. The input starts compact, grows with the draft and scrolls at its height limit. A transparent 36-point Send target sits at its right edge and becomes Stop during an active response with an empty draft. Press Enter to send, or Shift+Enter for another line. Changing provider continues the same conversation with its existing text and drawings. Newly paired devices use the group workspace.

Interface labels, errors and generated activity notices are English on every platform. Conversation text, user titles and model names keep their original language. Both clients bundle the same font fallbacks for extended Latin (including Vietnamese), Greek, Cyrillic, Japanese, Chinese, Korean, Armenian and Georgian in messages, code, drawings and titles. No system font installation or network download is needed. See the [font sources and limitations](../crates/tsunagi-ui-kit/fonts/README.md); this is not full Unicode shaping or right-to-left support.

The window loads 24 messages at a time as you scroll. The agent stores outgoing turns locally before acknowledging a send. Paired devices using the same profile receive committed changes as the response streams. The creating device orders turns, and a queued turn resumes when it becomes reachable. The top-right chat menu contains connection and queue status, rename and delete. Confirming deletion removes the conversation across that profile.

Providers can show a static drawing inline using a fenced `tsunagi-draw` JSON block. The agent supplies the format with each turn and additionally offers a `draw` function to HTTP providers. A drawing declares its width, height, alternative text and up to 256 shapes. Lines, polylines, polygons and cubic curves take point arrays. Rectangles and ellipses use a bounding box, and text has a top-left position. The client paints the geometry directly in egui. New provider artwork belongs in the native chat’s provider catalog, which accepts a bundled PNG or a font icon.

During generation, a compact activity indicator takes the place of unfinished drawing instructions and fenced code. A completed code block starts folded. Click its header to expand the syntax highlighting, or use the upper-right icon to copy the source while the block is folded.

Endpoints shared by other network members appear in the provider picker and in **AI endpoints → Shared with me** while the peers have an authenticated connection. Publishing a provider shares access to inference. Conversation history follows paired devices on the same profile.

The serving agent reads HTTP model catalogs or checks the CLI worker and cached login regularly. Only the Test action sends a diagnostic prompt. Healthy endpoints appear automatically in the native picker. When a provider disappears mid-turn, the agent replaces its partial output and sends the confirmed transcript to the next available model. Private conversations can switch between profile-owned endpoints. Choosing a shared provider also permits replacements in its network. If no eligible route remains, the turn waits for one or can be stopped in the chat.

## Transport and compatibility

The control announcement carries endpoint IDs, names and adapter badges. Paired devices of the same active profile can see the HTTP base URL. Provider credentials and the CLI login stay on the serving device. Inference uses its own QUIC connection and authenticates membership in the selected network before admitting a call. Withdrawal blocks new requests.

When Tsunagi has a data route to the owner, it carries QUIC datagrams over the existing per-network relay table. The route can include intermediate peers and different link transports. Intermediate peers forward ciphertext using the existing relay envelope. QUIC handles reordering, loss and backpressure. When the data route is unavailable or slow to establish, the agent can also dial the owner over iroh, including its configured relay. Competing connection attempts precede the model request, so selecting a path starts one generation.

An agent using the earlier control protocol can still join the network and participate in existing mesh functions. A relay that already forwards opaque Tsunagi envelopes can carry this traffic without understanding AI. Both the consumer and the publisher need the AI extension.
