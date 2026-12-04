# Plan: room-key rotation with ML-KEM-768

Status: **planned, not implemented.** Follows [pq-identity.md](pq-identity.md).

## Problem

All message content in a room is encrypted under one AES-256-GCM key derived from the room secret in the link. Anyone who ever held a link (an old guest link, a removed member, a leaked invite) can decrypt everything the relay stores and anything they capture later. **Expire guest link** and **Remove** only stop the relay from serving them; they are access control, not cryptography. The relay operator, or anyone who copies the relay's database, plus any former member, can read everything.

## Goal

- **Removal is cryptographic.** After removing a member or expiring the guest link, new messages use a key the removed parties never receive.
- **Post-quantum.** Distributing the new key uses ML-KEM-768 (FIPS 203), so recorded key-distribution traffic cannot be decrypted later by a quantum computer.
- **Same experience.** Members do nothing; rotation happens when the owner removes someone, expires the link, or chooses **Rotate room key**.

## Design

### 1. Member encryption keys

Each v2 identity gains an **ML-KEM-768** key pair (1,184-byte public key), derived from its own 32-byte seed. It is stored next to the Ed25519 and ML-DSA keys:

- The kid stays as it is (signing keys only), so links and grants don't change.
- The KEM public key is registered in `room_keys.kem_pub` with a hybrid-signed statement `collar-kem-v1|room|kid|sha256(kem_pub)|ts`. The signature binds the KEM key to the kid, so the relay can't swap it.
- Hybrid KEM: wrap with **X25519 + ML-KEM-768** (the X-Wing construction, or a concatenation combiner through HKDF). Confidentiality then holds as long as either primitive holds.

### 2. Epochs

- A room has a key **epoch** `e` (0 = today's link-derived key).
- Epoch `e ≥ 1` has a random 256-bit epoch secret `S_e`. The message key is `HKDF-SHA256(S_e, salt = "collar-room-v2:" ‖ roomId ‖ e, info = "aes-256-gcm")`.
- Envelopes carry `epoch` in clear, and it is bound into the AES-GCM AAD (`roomId:sender:iv:epoch`).

### 3. Rotation (owner device)

1. Choose the recipients: current members, kept devices and owner devices.
2. Generate `S_e` and, for each recipient kid, a **key packet**: hybrid KEM encapsulation to their KEM key, and AES-256-GCM of `S_e` under the derived key, with AAD `roomId ‖ e ‖ kid`.
3. Post `collar-epoch-v1|room|e|sha256(packets)|ts` with the packets, hybrid-signed by the owner. The relay stores packets per recipient and serves each member only their own (`GET /epochs?since=`, authenticated).
4. Clients verify the owner signature, decapsulate and keep the epoch secrets locally. They switch sending to the newest epoch, and decrypt older epochs with older secrets they still hold.

Removed members get no packet for epoch `e`. New members get packets for the current epoch only (no history) unless the owner chooses to share history, which re-sends older epoch secrets to them.

### 4. Triggers

- **Automatic:** Remove member, Expire guest link, and a member leaving.
- **Manual:** Rotate room key in Invite people.
- **Optional:** every N days.

### 5. Guest links and invites

- An **open-mode** guest link still carries only epoch 0. While a room is open, new epochs are given to every member, and newcomers who arrive with the link get the current epoch from any owner device that is online (the owner device wraps `S_e` to the newcomer's KEM key after they register). If no owner device is online, newcomers can't read new messages until one is. That's acceptable: open rooms trade confidentiality for convenience.
- **Invite** links keep the room secret only for epoch 0 and history. When a redemption arrives, the owner's device wraps the current epoch to the new member.

### 6. Hosts and agents

The CLI and Leash need the KEM key, epoch tracking, and secure local storage for epoch secrets:
- **Leash:** Keychain, and CryptoKit `MLKEM768` / `XWingMLKEM768X25519` on macOS 26+.
- **CLI:** the state file, mode 0600, with noble `ml-kem` bundled in.

## Work breakdown

| Step | Components | Size |
| :--- | :--- | :--- |
| KEM keys and registration (`kem_pub`, statement, migration 008) | relay, web, CLI, Leash | M |
| Epoch format, AAD binding, multi-epoch decrypt | web, CLI, Leash, service worker | L |
| Rotation: packets, `/epochs` endpoints, relay storage and authorization | relay, web (owner) | L |
| Triggers and UI (Rotate room key; "keys rotated" status) | web | M |
| Owner-assisted catch-up for newcomers and members who were offline | web owner, all clients | M |
| Tests: removed member cannot decrypt new epochs; downgrade attempts; Leash/CLI interop | all | M |

## Risks and decisions

- **Offline owner.** Rotation and catch-up need an owner device online. A fallback is to let operators hold epoch secrets and wrap for newcomers. That widens trust; decide per room.
- **Multiple owner devices.** Every owner device must receive each epoch (they're recipients like any member).
- **History for removed members.** Rotation protects only new messages. History stays readable to anyone who held the old secret, unless the owner also re-encrypts or deletes history (out of scope).
- **Push previews.** These stay off for v2 rooms (size); unaffected.
