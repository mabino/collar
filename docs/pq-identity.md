# Post-quantum identities (key version 2)

Collar rooms created from the web app after 2026-12-04 use **version-2 identities**: every key is a pair of an Ed25519 key and an ML-DSA-65 key (FIPS 204), and every signature is a pair that must verify in full. Breaking a v2 signature requires breaking both Ed25519 and ML-DSA-65. Version-1 rooms (Ed25519 only, 96-bit owner fingerprints) keep working unchanged.

## What changes in a v2 room

| Item | v1 | v2 |
| :--- | :--- | :--- |
| Identity | Ed25519 | Ed25519 + ML-DSA-65 (32-byte seed) |
| Identity id | Ed25519 public key; fingerprint = first 96 bits of SHA-256(key) | **kid** = base64url(SHA-256("collar-kid-v2" ‖ Ed25519 pub ‖ ML-DSA-65 pub)), 256 bits, 43 characters |
| Owner pin in links | `#<secret>.<16-char fingerprint>` | `#<secret>.<43-char owner kid>` (`.invite` appended for invites) |
| Envelope | `senderPubKey`, `signature` | adds `senderKid`, `pqSignature` (ML-DSA-65 over the same SHA-256 digest) |
| Statements (grants, invites, mode, removal, relinquish, close) | `{statement, signature}` | `{statement, signature, pqSignature}`; subjects are kids |
| Request auth (`X-Collar-Auth`) | `<ed25519>.<ts>.<sig>` | `<kid>.<ts>.<ed sig>.<ml-dsa sig>` |
| Owner pairing link | `#pair=<secret>.<ed pub>.<ed seed>` | adds `.<ml-dsa seed>` |
| Room secret | 128-bit (older rooms) | 256-bit |

The AES-256-GCM message encryption and HKDF-SHA256 key derivation are unchanged. They were already quantum-safe with a 256-bit room secret.

## Key registry

ML-DSA-65 public keys are 1,952 bytes, too large to send with every message. The relay therefore keeps a per-room registry (`room_keys`, migration `007_pq_identity.sql`):

- `POST /api/rooms/:id/keys` registers `{ed, pq}` with a self-signed hybrid statement `collar-key-v2|room|kid|ts`. Redeeming an invite registers the redeemer's keys too.
- `GET /api/rooms/:id/keys?kid=…` returns keys. **Clients accept keys only if they hash to the kid they asked for**, so the relay cannot substitute a key. The owner's keys come from room metadata and are checked against the kid pinned in the link.

## Verification rules

- **Relay:** in a v2 room it refuses envelopes without a registered `senderKid` whose Ed25519 key matches, or without a valid `pqSignature`. It requires both halves on every owner and member statement and on auth tokens, and refuses v1 auth tokens.
- **Clients** (web, CLI, Leash): in a v2 room they refuse any envelope or grant missing either half. They never fall back to Ed25519 alone.
- **Push notifications:** a Web Push payload (about 4 KB) cannot carry the 3,309-byte ML-DSA signature. In v2 rooms the relay sends no message preview, and the service worker shows a generic notification rather than content only Ed25519 checked.

## Implementations

| Component | ML-DSA-65 |
| :--- | :--- |
| Relay | `@noble/post-quantum` 0.7.1 (MIT) |
| Web app | same library, bundled to `web/vendor/mldsa.js` (`npm run build:vendor`) |
| CLI (`collar.mjs`) | same library, bundled into the single-file client from `client/collar.src.mjs` (`npm run build:client`); still zero-install |
| Leash | Apple CryptoKit `MLDSA65` (macOS 26+). On older macOS, Leash keeps working in v1 rooms and refuses v2 rooms with a clear message. |

Interoperability is tested: a seed gives the same public key in noble and CryptoKit, each verifies the other's signatures, and the Leash test suite runs against a live relay.

## Costs

An ML-DSA-65 signature adds about 4.4 KB (base64url) to each envelope and request. Signing takes milliseconds in JavaScript. Terminal keystrokes and screen frames carry the extra signature; the relay's limits (1 MiB WebSocket frames, 6 KB auth header) allow for it.

## Not covered here

The room secret in a link is still the only key for message content, and expiring a guest link does not rotate it. See [pq-rekey-plan.md](pq-rekey-plan.md).
