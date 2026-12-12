import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { createApp, type CollarApp } from '../server/app.js';
import * as wc from '../web/crypto.js';
import { MAX_ROOM_NAME_LEN, normalizeRoomName, resolveRoomNameUpdate } from '../web/room-name.js';

async function startApp(t: test.TestContext) {
  const app: CollarApp = createApp({ dbPath: ':memory:' });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  t.after(() => app.close());
  return `http://127.0.0.1:${port}`;
}

test('normalizeRoomName trims, caps length, and strips control/bidi characters', () => {
  assert.equal(normalizeRoomName('  Homelab Ops  '), 'Homelab Ops');
  assert.equal(normalizeRoomName('   \n\t  '), '');
  assert.equal(normalizeRoomName(null), '');
  assert.equal(normalizeRoomName('room\u0000\u0007\u202e-test\nline2'), 'room-testline2');
  assert.equal(normalizeRoomName('a'.repeat(MAX_ROOM_NAME_LEN + 20)).length, MAX_ROOM_NAME_LEN);
});

test('resolveRoomNameUpdate enforces owner authorship and monotonic sequence ordering', () => {
  // Owner rename updates both guests and secondary owner devices.
  const ownerRename = resolveRoomNameUpdate({
    currentName: 'test-room-001',
    currentSeq: 0,
    isOwner: true,
    isFromOwner: true,
    payload: { kind: 'room_rename', roomName: 'Homelab' },
    envelopeSeq: 12,
  });
  assert.deepEqual(ownerRename, { changed: true, roomName: 'Homelab', roomNameSeq: 12 });

  // Stale device announcement from an offline owner device must not revert a newer rename.
  const staleDevice = resolveRoomNameUpdate({
    currentName: 'Homelab',
    currentSeq: 12,
    isOwner: false,
    isFromOwner: true,
    payload: { kind: 'device', roomName: 'test-room-001', roomNameSeq: 0 },
    envelopeSeq: 13,
  });
  assert.deepEqual(staleDevice, { changed: false, roomName: 'Homelab', roomNameSeq: 12 });

  // Out-of-order older room_rename must not revert a newer rename.
  const olderRename = resolveRoomNameUpdate({
    currentName: 'Homelab',
    currentSeq: 12,
    isOwner: true,
    isFromOwner: true,
    payload: { kind: 'room_rename', roomName: 'Old Name' },
    envelopeSeq: 5,
  });
  assert.deepEqual(olderRename, { changed: false, roomName: 'Homelab', roomNameSeq: 12 });

  // Newer rename supersedes earlier rename.
  const secondRename = resolveRoomNameUpdate({
    currentName: 'Homelab',
    currentSeq: 12,
    isOwner: true,
    isFromOwner: true,
    payload: { kind: 'room_rename', roomName: 'Production' },
    envelopeSeq: 20,
  });
  assert.deepEqual(secondRename, { changed: true, roomName: 'Production', roomNameSeq: 20 });

  // A device announcement carrying a strictly newer roomNameSeq catches up offline owners too
  // (e.g. when the original room_rename aged out of the 500-message replay window).
  const catchupDevice = resolveRoomNameUpdate({
    currentName: 'test-room-001',
    currentSeq: 0,
    isOwner: true,
    isFromOwner: true,
    payload: { kind: 'device', roomName: 'Production', roomNameSeq: 20 },
    envelopeSeq: 600,
  });
  assert.deepEqual(catchupDevice, { changed: true, roomName: 'Production', roomNameSeq: 20 });

  // Legacy room without roomNameSeq still initializes guests from owner device announcements.
  const legacyGuest = resolveRoomNameUpdate({
    currentName: 'room-abcdef',
    currentSeq: 0,
    isOwner: false,
    isFromOwner: true,
    payload: { kind: 'device', roomName: 'test-room-001' },
    envelopeSeq: 1,
  });
  assert.deepEqual(legacyGuest, { changed: true, roomName: 'test-room-001', roomNameSeq: 0 });

  // Non-owner rename attempts are always ignored.
  const forged = resolveRoomNameUpdate({
    currentName: 'Production',
    currentSeq: 20,
    isOwner: true,
    isFromOwner: false,
    payload: { kind: 'room_rename', roomName: 'Spoofed' },
    envelopeSeq: 99,
  });
  assert.deepEqual(forged, { changed: false, roomName: 'Production', roomNameSeq: 20 });
});

test('E2EE room_rename control message propagates to all members and rejects non-owner spoofing', async (t) => {
  const origin = await startApp(t);
  const owner = await wc.generateIdentity({ v2: true });
  const guest = await wc.generateIdentity({ v2: true });
  const roomSecret = wc.randomB64u(32);

  const created = await fetch(`${origin}/api/rooms`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ownerPubKey: owner.pubKey, ownerPqPub: owner.pqPub, accessMode: 'open' }),
  }).then((r) => r.json());
  const roomId: string = created.id;

  const ownerAuth = await wc.authToken(owner, roomId);
  const guestAuth = await wc.authToken(guest, roomId);

  // Register guest key in the v2 room key registry so verifiers can check guest signatures.
  await fetch(`${origin}/api/rooms/${roomId}/keys`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Collar-Auth': guestAuth },
    body: JSON.stringify(await wc.keyRegistrationBody(guest, roomId)),
  });

  // 1. Owner renames room from test-room-001 to Homelab.
  const renameEnv = await wc.encryptAndSign({
    roomId,
    roomSecret,
    identity: owner,
    payload: { kind: 'room_rename', roomName: 'Homelab', ts: Date.now() },
    type: 'control',
    notify: false,
  });
  const postRes = await fetch(`${origin}/api/rooms/${roomId}/messages`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Collar-Auth': ownerAuth },
    body: JSON.stringify(renameEnv),
  });
  assert.equal(postRes.status, 201);
  const posted = await postRes.json();
  assert.ok(Number.isInteger(posted.message.seq) && posted.message.seq > 0);

  // 2. Guest attempts to spoof a room_rename.
  const spoofEnv = await wc.encryptAndSign({
    roomId,
    roomSecret,
    identity: guest,
    payload: { kind: 'room_rename', roomName: 'Hijacked', ts: Date.now() },
    type: 'control',
    notify: false,
  });
  const spoofRes = await fetch(`${origin}/api/rooms/${roomId}/messages`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Collar-Auth': guestAuth },
    body: JSON.stringify(spoofEnv),
  });
  assert.equal(spoofRes.status, 201);

  // 3. Replaying messages as a secondary owner device and as a guest converges on "Homelab".
  const { messages } = await fetch(`${origin}/api/rooms/${roomId}/messages?after=0`, {
    headers: { 'X-Collar-Auth': guestAuth },
  }).then((r) => r.json());
  const keys = new Map([
    [owner.kid, { ed: owner.pubKey, pq: owner.pqPub }],
    [guest.kid, { ed: guest.pubKey, pq: guest.pqPub }],
  ]);

  let guestState = { roomName: 'test-room-001', roomNameSeq: 0 };
  let secondOwnerState = { roomName: 'test-room-001', roomNameSeq: 0 };
  for (const env of messages) {
    const dec = await wc.verifyAndDecrypt({
      roomId,
      roomSecret,
      envelope: env,
      v2Room: true,
      resolveKeys: async (kid: string) => keys.get(kid) ?? null,
    });
    assert.ok(dec, 'envelope decrypts and verifies');
    const isFromOwner = dec.senderFingerprint === owner.kid;
    const g = resolveRoomNameUpdate({
      currentName: guestState.roomName,
      currentSeq: guestState.roomNameSeq,
      isOwner: false,
      isFromOwner,
      payload: dec.payload,
      envelopeSeq: env.seq,
    });
    if (g.changed) guestState = { roomName: g.roomName, roomNameSeq: g.roomNameSeq };
    const o = resolveRoomNameUpdate({
      currentName: secondOwnerState.roomName,
      currentSeq: secondOwnerState.roomNameSeq,
      isOwner: true,
      isFromOwner,
      payload: dec.payload,
      envelopeSeq: env.seq,
    });
    if (o.changed) secondOwnerState = { roomName: o.roomName, roomNameSeq: o.roomNameSeq };
  }

  assert.deepEqual(guestState, { roomName: 'Homelab', roomNameSeq: posted.message.seq });
  assert.deepEqual(secondOwnerState, { roomName: 'Homelab', roomNameSeq: posted.message.seq });
});

test('web/app.js exposes owner rename room UI and room_rename handler', () => {
  const appJs = fs.readFileSync(path.resolve(import.meta.dirname, '../web/app.js'), 'utf8');
  assert.match(appJs, /data-menu="rename-room"/);
  assert.match(appJs, /id="rename-room-form"/);
  assert.match(appJs, /payload\.kind === 'room_rename'/);
  assert.match(appJs, /kind: 'room_rename'/);
});
