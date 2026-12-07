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

for (const v2 of [false, true]) {
  test(`Live co-owner permissions stay bound to the room, device and grant (v${v2 ? 2 : 1})`, async (t) => {
    const origin = await startApp(t);
    const [owner, first, second, operator] = await Promise.all(Array.from({ length: 4 }, () => wc.generateIdentity({ v2 })));
    const { id } = await postJson(origin + '/api/rooms', {
      ownerPubKey: owner.pubKey, ownerPqPub: owner.pqPub, accessMode: 'invite',
    }).then((r) => r.json());
    const api = (path: string) => `${origin}/api/rooms/${id}${path}`;
    const ownerKeys = v2 ? { ed: owner.pubKey, pq: owner.pqPub } : owner.pubKey;
    const fields = (subject: string, role: string, rev = 1) =>
      ['collar-access-v1', id, subject, rev, Date.now() - 10, 0, role, wc.randomB64u(16)];
    const postGrant = (grant: unknown) => postJson(api('/device-access'), grant).then((r) => r.status);
    const list = async (identity: typeof first) => fetch(api('/access'), { headers: { 'X-Collar-Auth': await wc.authToken(identity, id) } });
    const record = async (subject: string) =>
      fetch(api('/device-access?subject=' + subject), {
        headers: { 'X-Collar-Auth': await wc.authToken(owner, id) },
      })
        .then((r) => r.json())
        .then((r) => r.records[0]);
    const firstId = wc.identityId(first);
    const secondId = wc.identityId(second);
    const opId = wc.identityId(operator);
    const cofields = fields(firstId, 'coowner');
    const grantId = String(cofields[7]);
    const promote = await wc.signAccessGrant(owner, cofields);
    assert.equal(await postGrant(promote), 403, 'invite-only room requires an admitted recipient');
    for (const guest of [first, second, operator]) {
      const invite = await wc.createInviteRequest(owner, id, 60000);
      await postJson(api('/invites'), invite.body);
      assert.equal((await postJson(api('/invites/redeem'), await wc.redeemInviteRequest(guest, id, invite.token))).status, 201);
    }
    assert.equal((await list(first)).status, 403);
    assert.equal(await postGrant(await wc.signAccessGrant(first, cofields)), 403, 'only room key holders can promote');
    if (v2) assert.equal(await postGrant({ ...promote, pqSignature: undefined }), 403);
    assert.equal(await postGrant(promote), 201);
    assert.equal(await postGrant(promote), 200);
    assert.equal(await postGrant(await wc.signAccessGrant(owner, fields(secondId, 'coowner'))), 201);
    assert.equal((await list(first)).status, 200);
    assert.equal((await list(second)).status, 200);

    const rec = await record(firstId);
    assert.equal((await wc.verifyDeviceAccess(ownerKeys, rec, id))?.role, 'coowner');
    assert.equal((await wc.verifyDeviceAccess(ownerKeys, { ...rec, management: undefined }, id))?.role, 'operator');
    assert.equal(await wc.verifyDeviceAccess(ownerKeys, rec, 'another-room'), null);

    const memberInvite = await wc.createInviteRequest(first, id, 60000);
    const admin = (statement: string) => wc.adminAction(first, id, grantId, statement);
    const inviteAction = await admin(memberInvite.body.statement);
    assert.equal((await postJson(api('/invites'), { ...inviteAction, ownerBundle: 'A'.repeat(50) })).status, 403);
    assert.equal((await postJson(api('/invites'), inviteAction)).status, 201);
    const removePeer = await admin(['collar-member-remove-v1', id, secondId, Date.now()].join('|'));
    assert.equal((await postJson(api('/members/remove'), removePeer)).status, 403);

    const delegate = await wc.signAccessGrant(first, [...fields(opId, 'operator'), firstId, grantId]);
    assert.equal(await postGrant(delegate), 201);
    const delegated = await record(opId);
    assert.equal((await wc.verifyDeviceAccess(ownerKeys, delegated, id))?.role, 'operator');
    assert.equal(await wc.verifyDeviceAccess(ownerKeys, { ...delegated, parent: undefined }, id), null);
    if (v2) assert.equal(await wc.verifyDeviceAccess(ownerKeys, { ...delegated, keys: { ed: operator.pubKey, pq: operator.pqPub } }, id), null);
    assert.equal((await list(operator)).status, 403, 'operator has no room management rights');
    assert.equal(await postGrant(await wc.signAccessGrant(first, [...fields(opId, 'coowner', 2), firstId, grantId])), 403);

    const ts = Date.now();
    const close = { ...await admin(`CLOSE:${id}:${ts}`), ts };
    assert.equal(await postGrant(await wc.signAccessGrant(owner, fields(firstId, 'revoked', 2))), 201);
    assert.equal((await list(first)).status, 403);
    assert.equal((await list(second)).status, 200, 'revoking one co-owner preserves the other');
    assert.equal(await record(opId), undefined, 'revocation ends child grants');
    assert.equal(await postGrant(delegate), 403);
    assert.equal((await postJson(api('/close'), close)).status, 403);
    assert.equal((await postJson(api('/invites'), inviteAction)).status, 403);

    const renewal = fields(firstId, 'coowner', 3);
    assert.equal(await postGrant(await wc.signAccessGrant(owner, renewal)), 201);
    assert.equal((await postJson(api('/close'), close)).status, 403, 'old actions cannot be reused under a new grant');
    const leave = await wc.ownerStatement(first, ['collar-relinquish-v1', id, firstId, 'control', Date.now()]);
    assert.equal((await postJson(api('/relinquish'), leave)).status, 200);
    assert.equal(await postGrant(promote), 409, 'relinquishing does not reopen the replay window');
    assert.equal(await postGrant({ ...rec, management: undefined }), 409, 'legacy host proof cannot restore control');
    const peer = await wc.verifyDeviceAccess(ownerKeys, await record(secondId), id);
    assert.equal((await postJson(api('/close'), { ...await wc.adminAction(second, id, peer!.id, `CLOSE:${id}:${ts}`), ts })).status, 200);
  });
}
