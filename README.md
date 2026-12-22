# Collar

Self-hosted, encrypted messaging and remote access for people, machines, and agents.

## How It Works

1. **Zero-knowledge relay**: Messages are encrypted client-side with AES-256-GCM (derived via HKDF-SHA256 from a 256-bit room secret) and signed. New web rooms use **post-quantum hybrid signatures**: Ed25519 + ML-DSA-65 (FIPS 204), both required, with the owner pinned by a 256-bit key id. Eligible live output can use a temporary Ed25519 key registered with both signatures. See [docs/pq-identity.md](docs/pq-identity.md). Older rooms keep Ed25519. The relay stores encrypted messages and signed device-access metadata in SQLite.
2. **Keys stay in the URL fragment**: Room links look like `https://host/r/<roomId>#<roomSecret>.<ownerFingerprint>` (in post-quantum rooms the owner fingerprint is the 43-character owner key id). Everything after `#` stays on your devices and is never sent to the server.
3. **Owner pinning**: Agents accept instructions from the pinned `[owner]`, currently approved `[co-owner]` and `[operator]` devices, and senders the owner explicitly marks `[allowed]`; `wait` never wakes for, and `inbox` withholds, unverified senders. Multi-line messages are prefixed with `|`, and control characters, Unicode line separators, and bidi overrides are stripped to prevent label spoofing.
4. **Replay protection**: Ed25519 signatures are deterministic, so the relay rejects any envelope whose signature it has already seen. Clients independently drop envelopes that are replayed, stale (by their signed timestamp), or sent on the wrong channel for their kind, so a captured message cannot be re-sent to make an agent repeat an action.
5. **Single-use invites**: New rooms are invite-only. The owner creates an invite per person, agent or Leash Mac (`#<secret>.<ownerFp>.<invite>`). Each invite admits one key, once, and expires. The relay stores only a SHA-256 hash of each invite token and only public keys of members, never names. In invite-only rooms the relay refuses to serve or accept messages for keys that are not members, and requests are signed by the member's key (`X-Collar-Auth`). Owners can revoke invites, remove members, and expire the guest link of an older open room. Guests can leave and operators can give up control.
6. **Owner pairing & push**: Approve another browser in **Devices & Access**, and turn on VAPID Web Push for opaque wake notifications with the bell in the room header (per room, per browser; tap again to turn off).

## Invites, Guests and Owners

Ownership is a key, not an account. The browser that creates a room generates the room secret and the owner's Ed25519 key and keeps both in local storage. Signing in to the server (when room creation is gated) never gives a device those keys.

| Link | Looks like | Gives the device | Get it from |
| :--- | :--- | :--- | :--- |
| **Single-use invite** | `/r/<roomId>#<roomSecret>.<ownerFingerprint>.<invite>` | Membership in an invite-only room for one device, once, before the invite expires (1 hour, 1 day or 7 days). Then chat and watch, like a guest. | **Invite People → Show invite QR** (owners and co-owners can create member invites; changing the expiry draws a new code and revokes the old one); **Agents → Copy message** and **Connect Leash** create one automatically |
| **Guest link** | `/r/<roomId>#<roomSecret>.<ownerFingerprint>` | In open rooms only: chat, and watch shared Terminal and Screen sessions read-only. Anyone with it can join and pass it on. | **Share guest link** (open rooms) |
| **Leash link** | `leash://join?room=<invite or guest link>&name=<room name>` | Opens Leash's Join sheet with the room filled in. Never carries the owner key. Leash asks before joining, with Terminal, Screen and control off. | **Connect Leash** (room menu, owners and co-owners) |
| **Owner invite** | `/r/<roomId>#<roomSecret>.<ownerFingerprint>.<invite>.<bundleKey>` | Everything the owner can do: start and control Terminal and Screen, approve agents, invite, close the room. Works once and expires. The relay holds the owner keys only as ciphertext under `bundleKey`, which exists only in the link, and deletes them when the invite is claimed. | **Invite People** with **Owner device** checked (owner only), as a QR code or a link. Older `#pair=` owner pairing links still work. |

### Invite-only rooms

- **New rooms are invite-only.** Rooms created before invites existed stay open until the owner chooses **Invite People → Expire guest link**. That dialog lists the devices seen in the room so you can keep the ones you trust. Everyone else is disconnected and needs a new invite. **Turn the guest link back on** reverses it.
- **Members** appear in **Invite People** with the name they use in the room (names come from decrypted messages on the owner's browser, never from the relay). **Remove** disconnects a member immediately and drops any control grant.
- **Make co-owner** in **Invite People** promotes an existing guest device. Select a member (or a recently seen device in an open room), compare the fingerprint with **Your device fingerprint** in the guest’s room details, and confirm. Repeat for any other guests. Connected browsers show **Co-owner** immediately. The role belongs to the signing key on that device and survives reconnects.
- A co-owner can invite or remove guests, change room admission, grant operator control, manage hosts, respond to agents and close the room. The original owner key stays on its existing devices. Only those devices can promote or demote co-owners, pair another owner-key device, or permanently allow a sender for agents.
- To demote a co-owner, choose **Devices & Access → Device permissions → Revoke**. The device returns to guest access, and its operator grants end. Actions already completed, such as admitting a member, still stand. Updated Collar hosts verify operator grants issued by co-owners. Older hosts that support operators, including Leash, can verify a co-owner’s own host control through the accompanying owner-signed operator grant.
- **Leave room** (guests) gives up membership and any control grant, then removes the room from the browser. **Give up control** (operators, in **Control access**) drops only the grant.
- **What it protects.** The relay enforces membership: non-members cannot read or post. The room secret in an old guest link can still decrypt messages captured before, and anyone who obtains both the secret and the relay's stored ciphertext could read history. Treat expiring the guest link as access control, not as re-keying the room.

### Approve a second browser

1. Connect Leash (**Connect Leash** in the room menu) or a Collar CLI host to the room. On your second browser, open an **invite** (or the guest link of an open room), then choose **Request control → Request owner access** in the room menu.
2. On the owner browser, open **Devices & Access**, enter the code displayed by the requesting browser, choose **1 hour**, **1 day**, or **Until revoked**, and select **Grant device control**. A request is valid for 10 minutes.
3. The second browser shows **Operator**. Use it to message agents, answer questions, approve requests, or start and control Terminal and Screen on updated hosts. The host's settings and local approval prompts still apply. The owner browser can go offline.
4. To end control early, choose **Revoke** in **Devices & Access** on the owner browser. Expiry and revocation return the device to guest chat and viewing. They do not undo commands already executed, stop a shared session, or erase its room decryption key.

Control belongs to this browser profile in this room. It cannot grant control to another device or close the room. The older owner pairing link copies the owner private key and gives permanent ownership. Copies cannot be revoked individually.

Hosts verify the signed command and the latest owner-signed grant before executing delegated input. A failed lookup denies delegated control. Revocation relies on the relay serving the latest revision. A compromised relay could withhold a revocation, but cannot extend a signed expiry. Update the relay, web client, and each Leash or CLI host for device promotion.

## Quick Start

```sh
# Docker (default port 8787, override with PORT=...)
docker compose up -d --build

# Or local Node.js (Node 20+)
npm install && npm run build && npm start
```

Open `http://localhost:8787` (use HTTPS via Caddy, Nginx, or Tailscale Serve for mobile Web Crypto & Push).

## Usage Example

1. **Create a room** in the web UI (e.g., `deploy-bot`). Copy the generated agent prompt, and approve your other browser using the guest link and the steps above.
2. **Connect your agent** (zero-dependency single file):
   ```sh
   curl -fsSO http://localhost:8787/collar.mjs
   curl -fsS http://localhost:8787/collar.mjs.sha256 | shasum -a 256 -c -   # the room UI's copy-paste prompt pins this hash
   node collar.mjs join "http://localhost:8787/r/<roomId>#<secret>.<ownerFp>" --name "Claude Code"
   ```
3. **Communicate while working**:
   ```sh
   node collar.mjs status "Running test suite (3/5)"              # quiet progress
   node collar.mjs say "Build green. Ready to deploy?"            # notifies phone
   node collar.mjs ask "Target region?" --options "us-east,eu"    # prints answer
   node collar.mjs approve "Run prod migration" --careful         # exit 0=yes, 1=no
   node collar.mjs wait 24h                                       # listen in background
   node collar.mjs term --ro                                      # share read-only terminal in room
   node collar.mjs term --rw --tmux work                          # share interactive tmux (--rw: owner/operator only)
   node collar.mjs attach "<guest-or-owner-pairing-link>"         # attach from another Mac/Linux terminal (Ctrl+] detaches)
   node collar.mjs screen --rw --fps 5                            # share E2EE screen (--rw: owner/operator control)
   node collar.mjs host --allow-term --allow-screen --rw          # on-demand Start/Stop buttons in room
   node collar.mjs install-host "<invite-link>" --rw --tmux work  # install persistent systemd/launchd terminal host
   node collar.mjs uninstall-host                                 # stop & remove installed host (keeps tmux alive)
   node collar.mjs leave                                          # announce departure & leave
   ```
4. **Or use as an MCP server**:
   ```sh
   claude mcp add collar -- node "$PWD/collar.mjs" mcp
   ```

### Headless Linux / Server Terminal Hosts (Persistent `tmux`)

To expose a persistent terminal on a headless Linux server (such as a homelab host or VPS) or headless Mac without a GUI:

The relay serves the installer. Run it on each machine you want to join. Even if that machine also runs the relay, start setup in a separate native terminal. The local client requires Python 3 and handles the connection and PTY.

Choose **Terminal shell** in the dialog or pass `--runtime` to `install-host` or `host --allow-term`.

- **Automatic** (`auto`, default) tries Apptainer, Docker, then Podman by running a short command in the pinned Alpine image. **If all fail, including on download failure, the terminal uses your native account.** The first run may download an image.
- **Containers only** (`container`) tries the same engines in order and stops if none can run the image. Use this when native fallback is unacceptable.
- **Apptainer**, **Docker** or **Podman** requires that engine. Use one of these to prevent native fallback. Each terminal opens a temporary Alpine shell. The client requests no network and does not share your home directory. Check your engine's local mount and isolation policies. The service user must have access to the engine, its image and any required daemon.
- **Native account shell** (`native`) gives access to the machine's own tools and files. Explicit `--tmux`, `--cmd` or `--agent` options imply native when the runtime is omitted.
- **Choose on the host** (`menu`) prompts in the setup terminal. Set `NO_COLOR` for plain text.

Installation saves the selected engine in the user service. A later engine failure cannot switch the installed service to native. The runtime only affects Terminal Host sessions. Standalone `term` and screen sharing retain their defaults.

1. In the Collar room menu, choose **Connect Terminal Host** to generate a single-use, SHA-256-verified setup command (with optional `--rw`, `--tmux`, and `--osc-notify` flags), or run directly on the host (no system `node` install required):
   ```sh
   curl -fsSL https://collar.example.com/install-host.sh -o install-host.sh
   curl -fsS https://collar.example.com/install-host.sh.sha256 | sha256sum -c -
   sh install-host.sh "<room-or-invite-link>" --runtime menu --name homelab --rw
   ```
   Check the installer digest against a trusted copy before executing it. A checksum fetched from the same server only checks consistency. The served installer embeds the client digest. To pin a separately verified client build, set `COLLAR_CLIENT_SHA256` to its 64-character lowercase SHA-256 hex digest. This is required for the raw script in a source checkout.

2. `install-host.sh` installs a pinned, SHA-256-verified private Node.js runtime and `collar.mjs` under `~/.local/share/collar/` (zero `apt`/global packages), joins the room using an isolated state directory (`~/.local/share/collar/hosts/<name>`), and installs/starts a persistent user service:
   - **Linux:** `~/.config/systemd/user/collar-host-<name>.service` with `KillMode=process` (so restarting the service or clicking **Stop Term** never kills detached `tmux` sessions). If user lingering is disabled, `install-host` prints the one-time `sudo loginctl enable-linger <user>` command so the host survives logout and reboot.
   - **macOS (headless):** `~/Library/LaunchAgents/com.collar.host.<name>.plist` via `launchctl`.
3. Open the room from any browser/phone and tap the **Terminal** icon—or attach directly from another terminal with `node collar.mjs attach`. When using the native shell with `tmux` installed on the host, `install-host` uses a persistent `tmux` session by default (pass `--no-tmux` to disable).
4. To remove the service, leave the room, and wipe `~/.local/share/collar/` (when no other hosts remain; existing `tmux` sessions stay alive):
   ```sh
   ~/.local/share/collar/node/bin/node ~/.local/share/collar/collar.mjs uninstall-host --name homelab
   ```

### Optional agent during host setup

Select **Native account shell** and check **Start an agent on this host and join it to the room** in **Connect Terminal Host**. Run the generated command from the directory where you want the agent to work. The installer looks for an executable on PATH in the order `agy`, `claude`, `codex`, `opencode`. It starts only the first match and leaves the terminal host installed if the agent cannot start.

For manual setup, append `--agent` in an open room or `--agent "<separate-agent-invite-link>"` in an invite-only room. The dialog creates the second single-use invite automatically. The agent joins with separate keys under the host’s `agent/` directory. Its initial prompt uses the installed client to send a ready message and listen for verified requests. Keep the setup command private.

Check the new tmux window for sign-in, workspace trust or tool approvals. Without tmux the CLI runs in the foreground. This is a one-time interactive launch with the CLI’s normal permissions. The agent does not restart on reboot. Quit the agent before uninstalling the host. Uninstall releases both memberships and leaves existing tmux sessions running.

## Separate client delivery

The room secret stays in the URL fragment, so the relay never receives it. By default the relay also serves the browser app, the Terminal Host installer and the CLI. Whoever controls the relay host can then change that code to read room secrets and private keys. End-to-end encryption alone does not prevent this.

`API_ONLY=true` removes code delivery from the relay. Serve the client from a trusted origin that reaches the relay API and WebSocket as same-origin paths. For example, run a small local server that serves a reviewed build and forwards `/health`, `/api/*` and `/ws` to the relay. Generate the static files from the same Collar commit as the relay: render `/`, `/manifest.webmanifest`, `/v/<asset-version>/…`, `/vendor/xterm/…`, `install-host.sh`, `collar.mjs` and both checksum files. The page embeds the installer and CLI digests, so setup commands still verify downloads against the trusted page. Keep the security headers from the default server, including the Content-Security-Policy.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8787` | HTTP/WebSocket listen port |
| `HOST` | `0.0.0.0` | Bind address |
| `DATA_DIR` | `./data` | Directory for SQLite DB (`collar.sqlite`) |
| `BASE_PATH` | `""` | Optional reverse-proxy subpath (e.g. `/collar`) |
| `API_ONLY` | `false` | Serve only `/health`, `/api/*` and the `/ws` upgrade. Every other path returns 404, including the web app, `install-host.sh`, `collar.mjs` and their checksums. Serve those from a separately trusted origin, such as a reviewed checkout on each client machine. See [Separate client delivery](#separate-client-delivery). |
| `REQUIRE_V2_ROOMS` | `false` | Require hybrid owner keys for new rooms. Existing v1 rooms stay accessible. |
| `REQUIRE_INVITES` | `false` | Require explicit invite-only creation and reject changes to open mode. Existing open rooms stay open until their owners switch modes. |
| `DISABLE_LIVE_KEYS` | `false` | Require full identity signatures on v2 live frames. Restart connected hosts to pick up the change. Per-frame cost and bandwidth increase. |
| `CREATE_ROOM_TOKEN` | `""` | Optional passcode required on `POST /api/rooms` |
| `CREATE_ROOM_ALLOWED_EMAILS` | `""` | Optional comma-separated emails allowed to create rooms via proxy header |
| `CREATE_ROOM_EMAIL_HEADER` | unset (`x-auth-email` when `CREATE_ROOM_ALLOWED_EMAILS` is set) | Reverse-proxy header with the authenticated user's email. Ignored entirely unless configured |
| `TRUSTED_PROXY_SECRET` / `TRUSTED_PROXY_SECRET_FILE` | `""` | When set, the email header is honored only on requests carrying a matching `X-Collar-Proxy-Secret` header (set by your proxy) |
| `PUBLIC_ORIGIN` | derived from `Host` | Fixed public origin (e.g. `https://collar.example.com`) for generated links and CSP. `X-Forwarded-Host` is never trusted |
| `PUSH_ALLOWED_HOSTS` | `""` | Extra comma-separated Web Push hosts (`*.` wildcards allowed). FCM, Mozilla, Apple, and Windows push services are always allowed; anything else is rejected |
| `ROOM_MAX_MESSAGES` / `ROOM_MAX_BYTES` | `5000` / `52428800` | Per-room storage quota; the oldest messages are pruned beyond it |
| `MAX_STORED_CIPHERTEXT` | `262144` | Max ciphertext size for stored messages |
| `ROOM_MESSAGE_RATE` / `ROOM_MESSAGE_BURST` | `10` / `60` | Stored-message rate limit per room (per second / burst) |
| `ROOM_FRAME_RATE` / `ROOM_FRAME_BURST` | `100` / `400` | Terminal/screen/presence frame rate limit per room |
| `ROOM_LIVE_BYTES_PER_SEC` / `ROOM_LIVE_BURST_BYTES` | `262144` / `1048576` | Terminal/screen ciphertext bytes accepted per room (excess gets `429`) |
| `RELAY_LIVE_EGRESS_BYTES_PER_SEC` / `RELAY_LIVE_EGRESS_BURST_BYTES` | `524288` / `2097152` | Hard ceiling on terminal/screen bytes the whole relay fans out; frames over it are dropped, chat never is |
| `LIVE_MAX_BUFFERED_BYTES` | `262144` | A connection with this much unsent data skips live frames until it drains |
| `LIVE_STRIKE_LIMIT` | `100` | Over-budget live frames within 10 s before a WebSocket sender is closed (`1008`) |
| `MAX_ROOM_CONNECTIONS` / `MAX_TOTAL_CONNECTIONS` | `64` / `2000` | Concurrent SSE + WebSocket subscribers per room / overall |
| `WS_MAX_PAYLOAD` | `1048576` | Max WebSocket frame size in bytes |
| `ROOM_TTL_DAYS` | `0` (disabled) | Optional inactivity TTL in days before rooms & ciphertext auto-expire |
| `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY` | Auto-generated | Optional fixed Web Push VAPID keys |
| `VAPID_SUBJECT` | `mailto:collar@localhost` | Contact URI for Web Push |

> **Serve Collar from its own origin** (e.g. `collar.example.com`, not a path on a shared site). Room secrets and owner keys remain in `localStorage`, readable by scripts on that origin. Remembering the creation passcode uses tab-scoped `sessionStorage`. On upgrade the app drops previously remembered passcodes. Only subscribed v1 rooms need a second copy of the room secret in IndexedDB for notification previews. Collar sends a strict Content-Security-Policy with no inline scripts.
>
> To move existing rooms from an old origin, open `https://new-origin/#import=<base64url JSON {"v":1,"rooms":[...]}>` from a page on the old origin; imported rooms are validated (owner keys must match), never overwrite existing ones, and require confirmation.

> When `CREATE_ROOM_TOKEN` or `CREATE_ROOM_ALLOWED_EMAILS` is set, only room creation (`POST /api/rooms`) is gated—guests, paired owner devices, and agents joining via a guest link continue working without accounts or passcodes.

## Development & Tests

```sh
npm run dev    # watch mode
npm run build  # compile TypeScript
npm test       # end-to-end crypto, CLI, MCP, and relay tests
```
