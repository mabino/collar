import test from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';
import { createApp, type CollarApp } from '../server/app.js';
import * as wc from '../web/crypto.js';

type Identity = Awaited<ReturnType<typeof wc.generateEd25519Identity>>;

async function startApp(t: test.TestContext) {
  const app: CollarApp = createApp({ dbPath: ':memory:' });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  t.after(() => app.close());
  return { app, origin: `http://127.0.0.1:${port}` };
}

async function createRoom(origin: string, accessMode?: 'invite') {
  const owner = await wc.generateEd25519Identity();
  const res = await fetch(`${origin}/api/rooms`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ownerPubKey: owner.pubKey, accessMode }),
  });
  assert.equal(res.status, 201);
  const room = (await res.json()) as { id: string; accessMode: string };
  return { owner, roomId: room.id, roomSecret: wc.randomB64u(16), accessMode: room.accessMode };
}

const api = (origin: string, roomId: string, sub: string) => `${origin}/api/rooms/${roomId}${sub}`;

async function postJson(url: string, body: unknown, headers: Record<string, string> = {}) {
  return fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
}

async function say(origin: string, roomId: string, roomSecret: string, identity: Identity, text = 'hi') {
  const env = await wc.encryptAndSign({ roomId, roomSecret, identity, payload: { kind: 'say', text, ts: Date.now() } });
  return (await postJson(api(origin, roomId, '/messages'), env)).status;
}

async function history(origin: string, roomId: string, identity?: Identity) {
  const headers: Record<string, string> = identity ? { 'X-Collar-Auth': await wc.authToken(identity, roomId) } : {};
  return (await fetch(api(origin, roomId, '/messages'), { headers })).status;
}

async function invite(origin: string, owner: Identity, roomId: string, ttlMs = 3600_000) {
  const req = await wc.createInviteRequest(owner, roomId, ttlMs);
  const res = await postJson(api(origin, roomId, '/invites'), req.body);
  return { ...req, status: res.status };
}

async function redeem(origin: string, roomId: string, identity: Identity, token: string) {
  return postJson(api(origin, roomId, '/invites/redeem'), await wc.redeemInviteRequest(identity, roomId, token));
}

function openWs(origin: string, roomId: string, auth?: string): Promise<{ ws: WebSocket; closed: Promise<number> }> {
  const q = auth ? `&auth=${encodeURIComponent(auth)}` : '';
  const ws = new WebSocket(`${origin.replace('http', 'ws')}/ws?room=${roomId}${q}`);
  const closed = new Promise<number>((resolve) => ws.on('close', (code) => resolve(code)));
  return new Promise((resolve, reject) => {
    ws.on('open', () => resolve({ ws, closed }));
    ws.on('error', reject);
    ws.on('close', (code) => resolve({ ws, closed: Promise.resolve(code) }));
  });
}

test('Open rooms keep working with only the guest link', async (t) => {
  const { origin } = await startApp(t);
  const { roomId, roomSecret, accessMode } = await createRoom(origin);
  assert.equal(accessMode, 'open');
  const guest = await wc.generateEd25519Identity();
  assert.equal(await history(origin, roomId), 200);
  assert.equal(await say(origin, roomId, roomSecret, guest), 201);
  const meta = await fetch(api(origin, roomId, '')).then((r) => r.json());
  assert.equal(meta.accessMode, 'open');
});

test('Invite-only rooms: single-use invites admit exactly one key', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret, accessMode } = await createRoom(origin, 'invite');
  assert.equal(accessMode, 'invite');
  const guest = await wc.generateEd25519Identity();
  const second = await wc.generateEd25519Identity();

  // Without an invite a guest-link holder can neither read nor post.
  assert.equal(await history(origin, roomId), 403);
  assert.equal(await history(origin, roomId, guest), 403);
  assert.equal(await say(origin, roomId, roomSecret, guest), 403);
  const refused = await openWs(origin, roomId, await wc.authToken(guest, roomId));
  assert.equal(await refused.closed, 4003);

  // The owner always can.
  assert.equal(await history(origin, roomId, owner), 200);
  assert.equal(await say(origin, roomId, roomSecret, owner), 201);

  // Only the owner can create invites, and only fresh, bounded ones.
  const forged = await wc.createInviteRequest(guest, roomId, 3600_000);
  assert.equal((await postJson(api(origin, roomId, '/invites'), forged.body)).status, 403);
  assert.equal((await invite(origin, owner, roomId, 31 * 24 * 3600_000)).status, 400);
  const inv = await invite(origin, owner, roomId);
  assert.equal(inv.status, 201);

  assert.equal((await redeem(origin, roomId, guest, inv.token)).status, 201);
  assert.equal((await redeem(origin, roomId, guest, inv.token)).status, 200, 'retry by the same key is idempotent');
  assert.equal((await redeem(origin, roomId, second, inv.token)).status, 410, 'single use');
  assert.equal((await redeem(origin, roomId, second, wc.randomB64u(24))).status, 404);

  assert.equal(await history(origin, roomId, guest), 200);
  assert.equal(await say(origin, roomId, roomSecret, guest), 201);
  assert.equal(await history(origin, roomId, second), 403);
  const meta = await fetch(api(origin, roomId, ''), { headers: { 'X-Collar-Auth': await wc.authToken(guest, roomId) } }).then((r) => r.json());
  assert.equal(meta.member, true);

  // A redeem must be signed by the key being admitted.
  const inv2 = await invite(origin, owner, roomId);
  const body = await wc.redeemInviteRequest(second, roomId, inv2.token);
  assert.equal((await postJson(api(origin, roomId, '/invites/redeem'), { ...body, subject: guest.pubKey })).status, 403);

  // Revoked and expired invites cannot be used.
  const revokeStmt = await wc.ownerStatement(owner, ['collar-invite-revoke-v1', roomId, inv2.id, Date.now()]);
  assert.equal((await postJson(api(origin, roomId, '/invites/revoke'), revokeStmt)).status, 200);
  assert.equal((await redeem(origin, roomId, second, inv2.token)).status, 410);
  const short = await invite(origin, owner, roomId, 1);
  await new Promise((r) => setTimeout(r, 5));
  assert.equal((await redeem(origin, roomId, second, short.token)).status, 410);

  // Stale auth tokens are refused.
  const stale = `${guest.pubKey}.${Date.now() - 600_000}.${await wc.signStatement(guest, `collar-auth-v1|${roomId}|${Date.now() - 600_000}`)}`;
  assert.equal((await fetch(api(origin, roomId, '/messages'), { headers: { 'X-Collar-Auth': stale } })).status, 403);

  // Owner listing requires the owner's key.
  assert.equal((await fetch(api(origin, roomId, '/access'), { headers: { 'X-Collar-Auth': await wc.authToken(guest, roomId) } })).status, 403);
  const access = await fetch(api(origin, roomId, '/access'), { headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) } }).then((r) => r.json());
  assert.equal(access.accessMode, 'invite');
  assert.deepEqual(access.members.map((m: { subject: string }) => m.subject), [guest.pubKey]);
  assert.equal(access.invites.find((i: { id: string }) => i.id === inv.id).usedBy, guest.pubKey);
});

test('Expiring the guest link keeps chosen keys and disconnects everyone else', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await createRoom(origin);
  const keep = await wc.generateEd25519Identity();
  const drop = await wc.generateEd25519Identity();
  const legacy = await openWs(origin, roomId); // old client, no auth
  const kept = await openWs(origin, roomId, await wc.authToken(keep, roomId));
  const dropped = await openWs(origin, roomId, await wc.authToken(drop, roomId));
  assert.equal(await say(origin, roomId, roomSecret, keep), 201);
  assert.equal(await say(origin, roomId, roomSecret, drop), 201);

  const access = await fetch(api(origin, roomId, '/access'), { headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) } }).then((r) => r.json());
  assert.ok(access.seen.some((s: { subject: string }) => s.subject === drop.pubKey), 'seen keys are offered as keep candidates');

  const guestTry = await wc.ownerStatement(keep, ['collar-mode-v1', roomId, 'invite', Date.now(), keep.pubKey]);
  assert.equal((await postJson(api(origin, roomId, '/access-mode'), guestTry)).status, 403);
  const mode = await wc.ownerStatement(owner, ['collar-mode-v1', roomId, 'invite', Date.now(), keep.pubKey]);
  assert.equal((await postJson(api(origin, roomId, '/access-mode'), mode)).status, 200);
  assert.equal((await postJson(api(origin, roomId, '/access-mode'), mode)).status, 400, 'a mode statement cannot be replayed');

  assert.equal(await legacy.closed, 4003);
  assert.equal(await dropped.closed, 4003);
  assert.equal(kept.ws.readyState, WebSocket.OPEN);
  kept.ws.close();
  assert.equal(await say(origin, roomId, roomSecret, keep), 201);
  assert.equal(await say(origin, roomId, roomSecret, drop), 403);
  assert.equal(await history(origin, roomId, drop), 403);

  // Owner removes a member.
  const remove = await wc.ownerStatement(owner, ['collar-member-remove-v1', roomId, keep.pubKey, Date.now()]);
  assert.equal((await postJson(api(origin, roomId, '/members/remove'), remove)).status, 200);
  assert.equal(await say(origin, roomId, roomSecret, keep), 403);

  // The owner can turn the guest link back on.
  const reopen = await wc.ownerStatement(owner, ['collar-mode-v1', roomId, 'open', Date.now() + 1, '']);
  assert.equal((await postJson(api(origin, roomId, '/access-mode'), reopen)).status, 200);
  assert.equal(await say(origin, roomId, roomSecret, drop), 201);
});

test('Guests can give up control or leave, signed by their own key', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await createRoom(origin, 'invite');
  const guest = await wc.generateEd25519Identity();
  const other = await wc.generateEd25519Identity();
  const inv = await invite(origin, owner, roomId);
  assert.equal((await redeem(origin, roomId, guest, inv.token)).status, 201);

  // Owner grants control.
  const now = Date.now();
  const grant = await wc.ownerStatement(owner, ['collar-access-v1', roomId, guest.pubKey, 1, now - 1000, 0, 'operator', wc.randomB64u(16)]);
  assert.equal((await postJson(api(origin, roomId, '/device-access'), grant)).status, 201);
  // Invite-only rooms refuse unauthenticated reads of /device-access metadata.
  assert.equal((await fetch(api(origin, roomId, `/device-access?subject=${guest.pubKey}`))).status, 403);
  const grants = async () =>
    fetch(api(origin, roomId, `/device-access?subject=${guest.pubKey}`), {
      headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) },
    }).then((r) => r.json());
  assert.equal((await grants()).records.length, 1);

  // Nobody else can give it up on the guest's behalf.
  const forged = await wc.ownerStatement(other, ['collar-relinquish-v1', roomId, guest.pubKey, 'control', Date.now()]);
  assert.equal((await postJson(api(origin, roomId, '/relinquish'), forged)).status, 403);

  const control = await wc.ownerStatement(guest, ['collar-relinquish-v1', roomId, guest.pubKey, 'control', Date.now()]);
  assert.equal((await postJson(api(origin, roomId, '/relinquish'), control)).status, 200);
  assert.equal((await grants()).records.length, 0);
  assert.equal(await say(origin, roomId, roomSecret, guest), 201, 'still a member after giving up control');

  // The owner can grant again after a relinquish (revision restarts).
  const regrant = await wc.ownerStatement(owner, ['collar-access-v1', roomId, guest.pubKey, 1, Date.now() - 1000, 0, 'operator', wc.randomB64u(16)]);
  assert.equal((await postJson(api(origin, roomId, '/device-access'), regrant)).status, 201);

  const conn = await openWs(origin, roomId, await wc.authToken(guest, roomId));
  const leave = await wc.ownerStatement(guest, ['collar-relinquish-v1', roomId, guest.pubKey, 'leave', Date.now()]);
  assert.equal((await postJson(api(origin, roomId, '/relinquish'), leave)).status, 200);
  assert.equal(await conn.closed, 4003);
  assert.equal((await grants()).records.length, 0);
  assert.equal(await say(origin, roomId, roomSecret, guest), 403);
  assert.equal(await history(origin, roomId, guest), 403);
});

test('CLI joins invite-only rooms only with an invite, then works normally', async (t) => {
  const { spawn } = await import('node:child_process');
  const fs = await import('node:fs');
  const os = await import('node:os');
  const path = await import('node:path');
  const run = (args: string[], stateDir: string) => new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
    const child = spawn(process.execPath, [path.resolve('client/collar.mjs'), ...args], { env: { ...process.env, COLLAR_STATE_DIR: stateDir } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d));
    child.stderr.on('data', (d) => (stderr += d));
    child.on('close', (code) => resolve({ code: code ?? -1, stdout, stderr }));
  });
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'collar-inv-'));
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));

  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await createRoom(origin, 'invite');
  const meta = await fetch(api(origin, roomId, '')).then((r) => r.json());
  const guestLink = `${origin}/r/${roomId}#${roomSecret}.${meta.ownerFingerprint}`;

  const denied = await run(['join', guestLink, '--name', 'Agent'], stateDir);
  assert.notEqual(denied.code, 0);
  assert.match(denied.stderr + denied.stdout, /needs an invite/);

  const inv = await invite(origin, owner, roomId);
  const joined = await run(['join', `${guestLink}.${inv.token}`, '--name', 'Agent'], stateDir);
  assert.equal(joined.code, 0, joined.stderr);

  const reused = await run(['join', `${guestLink}.${inv.token}`, '--name', 'Other'], fs.mkdtempSync(path.join(os.tmpdir(), 'collar-inv2-')));
  assert.notEqual(reused.code, 0);
  assert.match(reused.stderr + reused.stdout, /already used/);

  assert.equal((await run(['say', 'hello from an invited agent'], stateDir)).code, 0);
  assert.equal(await say(origin, roomId, roomSecret, owner, 'hello agent'), 201);
  const inbox = await run(['inbox'], stateDir);
  assert.equal(inbox.code, 0, inbox.stderr);
  assert.match(inbox.stdout, /hello agent/);
});

test('Open-room co-owners keep their own keys when the room switches to invites', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId } = await createRoom(origin);
  const [guest, peer] = await Promise.all([wc.generateEd25519Identity(), wc.generateEd25519Identity()]);
  const ids = new Map<string, string>();
  for (const device of [guest, peer]) {
    const grantId = wc.randomB64u(16);
    ids.set(device.pubKey, grantId);
    const grant = await wc.signAccessGrant(owner, ['collar-access-v1', roomId, device.pubKey, 1,
      Date.now(), 0, 'coowner', grantId]);
    assert.equal((await postJson(api(origin, roomId, '/device-access'), grant)).status, 403);
    assert.equal(await history(origin, roomId, device), 200);
    assert.equal((await postJson(api(origin, roomId, '/device-access'), grant)).status, 201);
  }
  const mode = await wc.adminAction(guest, roomId, ids.get(guest.pubKey), ['collar-mode-v1', roomId, 'invite', Date.now(), ''].join('|'));
  assert.equal((await postJson(api(origin, roomId, '/access-mode'), mode)).status, 200);
  for (const device of [guest, peer]) {
    assert.equal(await history(origin, roomId, device), 200);
    const headers = { 'X-Collar-Auth': await wc.authToken(device, roomId) };
    assert.equal((await fetch(api(origin, roomId, '/access'), { headers })).status, 200);
  }
});
