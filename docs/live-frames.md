# Live frames: who gets them, how they are signed, how big they are

Terminal and screen shares (`term` / `screen` envelopes) are the only high-volume traffic in
Collar. Every byte of them crosses the public proxy in front of the relay twice, and once more
per viewer, so the relay and clients only move frames somebody is looking at.

## Delivery

- **Bulk vs session frames.** Hosts flag `term_out` and `screen_frame` envelopes `bulk: true`.
  Session frames (`*_start`, `*_state`, `*_end`, `screen_error`, `host_state`) are small and
  always reach every member, so tabs can show the Terminal / Screen buttons.
- **Opt-in viewers.** A WebSocket that connects with `livesub=1` declares what it watches with
  `{"action":"live","types":["term","screen"]}`; the web app sends it when a drawer opens or
  closes and when the tab is hidden or shown, then asks the host to resync (`term_sync` /
  `screen_sync`). SSE listeners with `?live=1` (CLI `attach`, hosts) watch every type.
  WebSockets without `livesub=1` (older clients) still receive everything.
- **Viewer counts.** The relay sends each connection `live_viewers {term, screen}`: how many
  *other* connections watch each type. A bulk frame nobody watches is accepted but not fanned
  out; the reply says `viewers: 0` (POST) or `live_idle {type}` (WebSocket). Hosts stop
  capturing and uploading at zero and resume, with a full frame, when a viewer arrives.
- **Size.** A live frame whose ciphertext could never fit a viewer's buffer
  (`LIVE_MAX_BUFFERED_BYTES` minus 8 KiB) is refused with `413 { maxBytes }`. Leash encodes
  screen JPEGs to a byte budget (quality, then width) and lowers it on a 413.

## Encoding

`bin1` plaintext carries raw bytes instead of base64 inside JSON:
`0x01 | UInt16 BE header length | header JSON | bytes` (decoded as `payload.bin`). It is inside
the AES-GCM envelope, so it is authenticated like any payload.

## Live keys (version-2 rooms)

Every v2 envelope normally carries Ed25519 + ML-DSA-65 signatures; the ML-DSA half
(~4.4 KB as base64url) can outweigh a terminal frame. A host may register a short-lived Ed25519
**live key** once (`POST /api/rooms/:id/live-keys`), with a statement hybrid-signed by its
member keys:

    collar-live-v1|<roomId>|<kid>|<livePub>|<issued ms>|<expires ms>    (TTL ≤ 24 h)

and then sign its own live frames with that key alone (`senderPubKey` = live key, `senderKid`
= member, no `pqSignature`).

- The relay accepts live-key envelopes only for `term` / `screen`, only from a registered,
  unexpired key bound to that kid, and only while the kid is still a member. Keys live in
  memory: after a relay restart hosts get `403 Unknown live key` and register a new one.
- Viewers fetch the record (`GET /live-keys?pub=`, members only) and verify the statement with
  the member's own keys — they never trust the relay's word for the binding — and accept
  live-key frames only for host kinds: `term_start|state|out|end`,
  `screen_start|state|frame|error|end`.
- Chat, control, approvals and **all remote input** (`term_in`, `term_resize`, `term_focus`, `screen_input`,
  `*_sync`) always carry the full hybrid signature; hosts never accept live-key input.

Trade-off: a live frame's authenticity rests on Ed25519 under a key that lives at most 24 h,
while the binding of that key to the member stays post-quantum.

## Terminal frames (`term_out`, sync, sizing, and OSC status)

- **Sequencing & recovery.** Hosts serialize `term_out` uploads with a monotonic `seq` per session and
  pause bulk uploads while `live_viewers.term === 0`. A viewer that sees a `seq` gap requests a
  rate-limited `term_sync { sessionId, viewerId, reason: "gap" }` (at most once per second).
- **Targeted snapshots.** `term_sync` carries an ephemeral `viewerId`. Hosts reply with a `term_out`
  carrying `snapshot: true`, `targetViewer`, `seq`, `cols`, `rows`, and `leader`. Other open viewers
  ignore frames addressed to another `viewerId`; the requesting viewer resets its terminal before
  applying the snapshot. When `--tmux` is active, `collar.mjs` captures an authoritative pane
  snapshot via `tmux capture-pane -e -p -J`; raw PTY hosts trim scrollback on valid UTF-8 and
  escape-sequence boundaries.
- **Ordered size leadership.** Hosts track a single active size leader (`leader`) and each viewer's
  preferred dimensions. Passive opens/reconnects send `term_resize { claim: false }`, which adopts
  the viewer's viewport only when nobody else leads or the leader is idle/unfocused. Active input,
  `term_focus { focused: true }`, or `term_resize { claim: true }` claims leadership; the host flushes
  prior output, resizes the PTY, and emits `{ cols, rows, leader }` in-band on `term_out` so all
  viewers (including read-only viewers) apply the grid change at the exact byte boundary.
- **Automatic query reply isolation.** Viewers tag automatic xterm/terminal probe replies (`DA1`,
  `DA2`, `CPR`, `DECRPM`, `XTVERSION`, `OSC 10/11/12`) with `auto: true` on `term_in`. Hosts accept
  `auto: true` only from the current leader (never transferring leadership) and answer stateless
  `DA1`/`DA2`/`DSR 5n` probes directly when no leader is attached.
- **Passive OSC status.** Hosts scan PTY output for OSC 7501 (`state`, `kind`, `progress`, `app`,
  base64 `title`/`msg`) plus OSC 9 / OSC 777 notifications and include the root `agentStatus` in
  `term_state`. Web Push for terminal alerts is strictly opt-in (`--osc-notify` in `collar.mjs`,
  per-room **Terminal Alerts** in Leash).

## Screen video (H.264)

Viewers list what they can show in every `screen_sync`: `formats: ["h264","jpeg"]` when
WebCodecs `VideoDecoder` supports `avc1`, otherwise `["jpeg"]`. A host streams H.264 only while
every viewer's sync listed it; one viewer without it pins the share to JPEG.

If an open, visible viewer has no first picture after four seconds, it requests a JPEG
once. A host can stay in JPEG mode for the rest of that share. After another four
seconds the viewer offers **Retry** and suggests checking the host display and screen
recording permission. Retry requests a fresh picture within the existing session.
A late image or decoded video frame still replaces the prompt. Closing the drawer
cancels the wait.

An H.264 `screen_frame` header carries `mime: "video/h264"`, `codec` (`avc1.PPCCLL`), `key`,
`seq` (consecutive per share), `pts`, and on keyframes `desc` (the avcC record, base64url); the
bin1 body is one AVCC access unit. Viewers decode with WebCodecs onto a canvas. A `seq` gap
(the relay drops live frames for a viewer that falls behind) or a decoder error makes the viewer
drop deltas and send `screen_sync { key: true }` (at most once a second); the host re-encodes
its last captured frame as a keyframe, so recovery works on a still screen too. Hosts also
force a keyframe after any frame they did not send and at least every 10 s.

Leash captures with one `SCStream` (frames arrive only when the screen changed; the stream is
stopped while nobody watches) and encodes with VideoToolbox (low-latency rate control, no
B-frames, ~1 Mbit/s average, peaks capped at 1.5x per second, halved on a relay 413).
