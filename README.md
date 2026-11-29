# Collar

Self-hosted, end-to-end encrypted messaging bridge between your phone/browser and your AI agents. No accounts required.

## How It Works

1. **Zero-knowledge relay**: Messages are encrypted client-side with AES-256-GCM (derived via HKDF-SHA256 from the room secret) and signed with Ed25519. The server only relays and stores ciphertext in SQLite.
2. **Keys stay in the URL fragment**: Room links look like `https://host/r/<roomId>#<roomSecret>.<ownerFingerprint>`. Everything after `#` stays on your devices and is never sent to the server.
3. **Owner pinning**: Agents trust instructions only from the pinned `[owner]` key (or keys the owner explicitly marks `[allowed]`). Multi-line messages are prefixed with `|` to prevent spoofing.
4. **Phone pairing & push**: Scan the locally generated QR code to transfer owner keys to your phone, and enable VAPID Web Push for opaque wake notifications.

## Quick Start

```sh
# Docker (default port 8787, override with PORT=...)
docker compose up -d --build

# Or local Node.js (Node 20+)
npm install && npm run build && npm start
```

Open `http://localhost:8787` (use HTTPS via Caddy, Nginx, or Tailscale Serve for mobile Web Crypto & Push).

## Usage Example

1. **Create a room** in the web UI (e.g., `deploy-bot`). Copy the generated agent prompt or scan **Use on your phone** to open it on mobile.
2. **Connect your agent** (zero-dependency single file):
   ```sh
   curl -fsSO http://localhost:8787/collar.mjs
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
   node collar.mjs term --rw --tmux work                          # share interactive tmux (--rw: owner only)
   node collar.mjs attach "<room-or-pairing-link>"                # attach from another Mac/Linux terminal (Ctrl+] detaches)
   node collar.mjs screen --rw --fps 5                            # share E2EE screen (--rw: owner control)
   node collar.mjs host --allow-term --allow-screen --rw          # on-demand Start/Stop buttons in room
   node collar.mjs leave                                          # announce departure & leave
   ```
4. **Or use as an MCP server**:
   ```sh
   claude mcp add collar -- node "$PWD/collar.mjs" mcp
   ```

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8787` | HTTP/WebSocket listen port |
| `HOST` | `0.0.0.0` | Bind address |
| `DATA_DIR` | `./data` | Directory for SQLite DB (`collar.sqlite`) |
| `BASE_PATH` | `""` | Optional reverse-proxy subpath (e.g. `/collar`) |
| `CREATE_ROOM_TOKEN` | `""` | Optional passcode required on `POST /api/rooms` |
| `CREATE_ROOM_ALLOWED_EMAILS` | `""` | Optional comma-separated emails allowed to create rooms via proxy header |
| `CREATE_ROOM_EMAIL_HEADER` | `x-auth-email` | Reverse-proxy header containing the authenticated user's email |
| `ROOM_TTL_DAYS` | `0` (disabled) | Optional inactivity TTL in days before rooms & ciphertext auto-expire |
| `VAPID_PUBLIC_KEY` / `VAPID_PRIVATE_KEY` | Auto-generated | Optional fixed Web Push VAPID keys |
| `VAPID_SUBJECT` | `mailto:collar@localhost` | Contact URI for Web Push |

> When `CREATE_ROOM_TOKEN` or `CREATE_ROOM_ALLOWED_EMAILS` is set, only room creation (`POST /api/rooms`) is gated—invited friends, paired phones, and agents joining via a room link continue working without accounts or passcodes.

## Development & Tests

```sh
npm run dev    # watch mode
npm run build  # compile TypeScript
npm test       # end-to-end crypto, CLI, MCP, and relay tests
```
