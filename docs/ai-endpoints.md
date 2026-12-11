# AI endpoints and conversations

Open **AI endpoints** on the active profile in the tray. Under **My endpoints**, choose **Add endpoint**, a serving device, a display name and an adapter. An HTTP endpoint takes a base URL and optional provider key. **Codex CLI** and **Claude Code** discover installed executables and check the login of the OS user running the tray on the selected device. On a remote device use **Find installed CLI** to select an installation. The serving agent must be reachable for changes, and its desktop tray handles CLI discovery and launch.

An endpoint is immediately available to paired devices using this profile. Use **Network sharing** to publish it to other identities on selected networks. To see the endpoints a peer shares, open the network’s **Devices** list and choose **AI** beside the peer. **Refresh models** reads the provider catalog. **Test** measures time to first text and generation speed from the consuming device.

The network API URL ends in `/v1`. Append `/models` or `/chat/completions`. Its model IDs identify the serving device, endpoint and upstream model. This listener binds to loopback by default. Changing `--ai-bind` makes published endpoints available on the selected interface. The private profile API has a separate loopback listener and a profile-scoped bearer credential issued by local management IPC.

## Airs

Airs is the assistant built on the Tsunagi mesh. Its identity stays the same across profiles, devices and providers. The active profile supplies its own history and preferences.

Choose **Airs** in the tray to open the egui conversation window. The pencil starts a chat. Choose a model above the input; the endpoint, serving device and availability hints appear there too. The multiline input uses the full row beside a 48-point Send button, which becomes Stop during an active response with an empty draft. Long drafts scroll within the input. Press Enter to send, or Shift+Enter for another line. Changing provider continues the same conversation with its existing text and drawings. The profile button opens the agent’s profile switcher in place. Switching rebuilds the chat list and provider menu for the selected profile.

Interface labels, errors and generated activity notices are English on every platform. Conversation text, user titles and model names keep their original language. Both clients bundle the same font fallbacks for extended Latin (including Vietnamese), Greek, Cyrillic, Japanese, Chinese, Korean, Armenian and Georgian in messages, code, drawings and titles. No system font installation or network download is needed. See the [font sources and limitations](../crates/tsunagi-ui/fonts/README.md); this is not full Unicode shaping or right-to-left support.

The window loads 24 messages at a time as you scroll. The agent stores outgoing turns locally before acknowledging a send. Paired devices using the same profile receive committed changes as the response streams. The creating device orders turns, and a queued turn resumes when it becomes reachable. Hover over the footer icon to see the local connection and queue status. The chat menu offers rename and delete. Confirming deletion removes the conversation across that profile.

Providers can show a static drawing inline using a fenced `tsunagi-draw` JSON block. The agent supplies the format with each turn and additionally offers a `draw` function to HTTP providers. A drawing declares its width, height, alternative text and up to 256 shapes. Lines, polylines, polygons and cubic curves take point arrays. Rectangles and ellipses use a bounding box, and text has a top-left position. The client paints the geometry directly in egui. New provider artwork belongs in the native chat’s provider catalog, which accepts a bundled PNG or a font icon.

During generation, a compact activity indicator takes the place of unfinished drawing instructions and fenced code. A completed code block starts folded. Click its header to expand the syntax highlighting, or use the upper-right icon to copy the source while the block is folded.

Endpoints shared by other network members appear in the provider picker and in **AI endpoints → Shared with me** while the peers have an authenticated connection. Publishing a provider shares access to inference. Conversation history follows paired devices on the same profile.

The serving agent reads HTTP model catalogs or checks the CLI worker and cached login regularly. Only the Test action sends a diagnostic prompt. Healthy endpoints appear automatically in the native picker. When a provider disappears mid-turn, the agent replaces its partial output and sends the confirmed transcript to the next available model. Private conversations can switch between profile-owned endpoints. Choosing a shared provider also permits replacements in its network. If no eligible route remains, the turn waits for one or can be stopped in the chat.

## Transport and compatibility

The control announcement carries endpoint IDs, names and adapter badges. Paired devices of the same active profile can see the HTTP base URL. Provider credentials and the CLI login stay on the serving device. Inference uses its own QUIC connection and authenticates membership in the selected network before admitting a call. Withdrawal blocks new requests.

When Tsunagi has a data route to the owner, it carries QUIC datagrams over the existing per-network relay table. The route can include intermediate peers and different link transports. Intermediate peers forward ciphertext using the existing relay envelope. QUIC handles reordering, loss and backpressure. When the data route is unavailable or slow to establish, the agent can also dial the owner over iroh, including its configured relay. Competing connection attempts precede the model request, so selecting a path starts one generation.

An agent using the earlier control protocol can still join the network and participate in existing mesh functions. A relay that already forwards opaque Tsunagi envelopes can carry this traffic without understanding AI. Both the consumer and the publisher need the AI extension.
