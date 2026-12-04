import test from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { createApp, type CollarApp } from '../server/app.js';
import * as wc from '../web/crypto.js';

async function startApp(t: test.TestContext) {
  const app: CollarApp = createApp({ dbPath: ':memory:' });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  t.after(() => app.close());
  return `http://127.0.0.1:${port}`;
}
const postJson = (url: string, body: unknown) =>
  fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

test('Owner invites hand over sealed owner keys exactly once', async (t) => {
  const origin = await startApp(t);
  const owner = await wc.generateIdentity({ v2: true });
  const room = await postJson(`${origin}/api/rooms`, { ownerPubKey: owner.pubKey, ownerPqPub: owner.pqPub, accessMode: 'invite' }).then((r) => r.json());
  const api = (p: string) => `${origin}/api/rooms/${room.id}${p}`;

  const req = await wc.createInviteRequest(owner, room.id, 3600_000);
  const sealed = await wc.sealOwnerBundle(room.id, req.id, { pubKey: owner.pubKey, privSeed: owner.privSeed, pqSeed: owner.pqSeed, roomName: 'r' });
  assert.equal((await postJson(api('/invites'), { ...req.body, ownerBundle: sealed.bundle })).status, 201);

  // It cannot be redeemed as a member invite.
  const guest = await wc.generateIdentity({ v2: true });
  assert.equal((await postJson(api('/invites/redeem'), await wc.redeemInviteRequest(guest, room.id, req.token))).status, 409);

  // Owner listing shows its kind but never the bundle.
  const access = await fetch(api('/access'), { headers: { 'X-Collar-Auth': await wc.authToken(owner, room.id) } }).then((r) => r.json());
  const listed = access.invites.find((i: { id: string }) => i.id === req.id);
  assert.equal(listed.kind, 'owner');
  assert.equal(JSON.stringify(access).includes(sealed.bundle), false);

  // Claim once: the bundle opens only with the key from the link, and matches the owner.
  const claim = await postJson(api('/invites/claim'), { token: req.token });
  assert.equal(claim.status, 200);
  const { bundle, inviteId } = await claim.json();
  const opened = await wc.openOwnerBundle(room.id, inviteId, sealed.key, bundle);
  const restored = await wc.upgradeIdentity({ pubKey: opened.pubKey, privSeed: opened.privSeed }, opened.pqSeed);
  assert.equal(restored.kid, owner.kid);
  await assert.rejects(wc.openOwnerBundle(room.id, inviteId, wc.randomB64u(32), bundle), 'a different key cannot open it');
  await assert.rejects(wc.openOwnerBundle(room.id, 'other-invite-id-xxxxxx', sealed.key, bundle), 'bound to its invite');

  assert.equal((await postJson(api('/invites/claim'), { token: req.token })).status, 410, 'single use');

  // Revoked and expired owner invites release nothing; revoking deletes the bundle.
  const r2 = await wc.createInviteRequest(owner, room.id, 3600_000);
  const s2 = await wc.sealOwnerBundle(room.id, r2.id, { pubKey: owner.pubKey });
  await postJson(api('/invites'), { ...r2.body, ownerBundle: s2.bundle });
  await postJson(api('/invites/revoke'), await wc.ownerStatement(owner, ['collar-invite-revoke-v1', room.id, r2.id, Date.now()]));
  assert.equal((await postJson(api('/invites/claim'), { token: r2.token })).status, 410);
  const r3 = await wc.createInviteRequest(owner, room.id, 1);
  const s3 = await wc.sealOwnerBundle(room.id, r3.id, { pubKey: owner.pubKey });
  await postJson(api('/invites'), { ...r3.body, ownerBundle: s3.bundle });
  await new Promise((r) => setTimeout(r, 5));
  assert.equal((await postJson(api('/invites/claim'), { token: r3.token })).status, 410);

  // A member invite cannot be claimed as an owner invite.
  const m = await wc.createInviteRequest(owner, room.id, 3600_000);
  await postJson(api('/invites'), m.body);
  assert.equal((await postJson(api('/invites/claim'), { token: m.token })).status, 404);
});
