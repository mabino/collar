import test from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';
import { createApp, type CollarApp } from '../server/app.js';
import * as wc from '../web/crypto.js';

type Identity = Awaited<ReturnType<typeof wc.generateIdentity>>;

async function startApp(t: test.TestContext, options: Parameters<typeof createApp>[0] = {}) {
  const app: CollarApp = createApp({ ...options, dbPath: ':memory:' });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  t.after(() => app.close());
  return { app, origin: `http://127.0.0.1:${port}` };
}

const api = (origin: string, roomId: string, sub = '') => `${origin}/api/rooms/${roomId}${sub}`;
const postJson = (url: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });

async function createV2Room(origin: string, accessMode: 'invite' | 'open' = 'invite') {
  const owner = await wc.generateIdentity({ v2: true });
  const res = await postJson(`${origin}/api/rooms`, { ownerPubKey: owner.pubKey, ownerPqPub: owner.pqPub, accessMode });
  assert.equal(res.status, 201);
  const room = await res.json();
  return { owner, roomId: room.id as string, roomSecret: wc.randomB64u(32), meta: room };
}

async function join(origin: string, owner: Identity, roomId: string) {
  const guest = await wc.generateIdentity({ v2: true });
  const inv = await wc.createInviteRequest(owner, roomId, 3600_000);
  assert.equal((await postJson(api(origin, roomId, '/invites'), inv.body)).status, 201);
  const r = await postJson(api(origin, roomId, '/invites/redeem'), await wc.redeemInviteRequest(guest, roomId, inv.token));
  assert.equal(r.status, 201, await r.text());
  return guest;
}

const say = async (origin: string, roomId: string, roomSecret: string, identity: Identity, extra: Record<string, unknown> = {}) => {
  const env = await wc.encryptAndSign({ roomId, roomSecret, identity, payload: { kind: 'say', text: 'hi', ts: Date.now() } });
  return (await postJson(api(origin, roomId, '/messages'), { ...env, ...extra })).status;
};

test('v2 rooms pin the owner kid and require both signatures on every envelope', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret, meta } = await createV2Room(origin);
  assert.equal(meta.keyVersion, 2);
  assert.equal(meta.ownerFingerprint, owner.kid, 'the room pins the full kid');
  const info = await fetch(api(origin, roomId)).then((r) => r.json());
  assert.equal(await wc.kidFor(info.ownerPubKey, info.ownerPqPub), owner.kid, 'clients can check the owner keys against the pinned kid');

  assert.equal(await say(origin, roomId, roomSecret, owner), 201);
  // Downgrade: an Ed25519-only envelope from the owner key is refused.
  const ed = { pubKey: owner.pubKey, privSeed: owner.privSeed, fingerprint: owner.fingerprint };
  assert.equal(await say(origin, roomId, roomSecret, ed as Identity), 403);
  // A forged ML-DSA half is refused.
  const other = await wc.generateIdentity({ v2: true });
  const env = await wc.encryptAndSign({ roomId, roomSecret, identity: owner, payload: { kind: 'say', text: 'x', ts: Date.now() } });
  const forged = await wc.encryptAndSign({ roomId, roomSecret, identity: other, payload: { kind: 'say', text: 'x', ts: Date.now() } });
  assert.equal((await postJson(api(origin, roomId, '/messages'), { ...env, pqSignature: forged.pqSignature })).status, 403);

  // History returns kid + pq signature so clients can verify both.
  const hist = await fetch(api(origin, roomId, '/messages'), { headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) } }).then((r) => r.json());
  assert.equal(hist.messages[0].senderKid, owner.kid);
  const keys = async (kid: string) => (kid === owner.kid ? { ed: owner.pubKey, pq: owner.pqPub } : null);
  const dec = await wc.verifyAndDecrypt({ roomId, roomSecret, envelope: hist.messages[0], v2Room: true, resolveKeys: keys });
  assert.equal(dec?.senderFingerprint, owner.kid);
  const stripped = { ...hist.messages[0], pqSignature: undefined };
  assert.equal(await wc.verifyAndDecrypt({ roomId, roomSecret, envelope: stripped, v2Room: true, resolveKeys: keys }), null);
});

test('v2 invites register keys; members use hybrid auth; v1 tokens are refused', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await createV2Room(origin);
  const guest = await join(origin, owner, roomId);
  assert.equal(await say(origin, roomId, roomSecret, guest), 201);

  const reg = await fetch(api(origin, roomId, `/keys?kid=${guest.kid}`)).then((r) => r.json());
  assert.equal(reg.keys[0].pq, guest.pqPub);
  assert.equal(await wc.kidFor(reg.keys[0].ed, reg.keys[0].pq), guest.kid);

  const auth = await wc.authToken(guest, roomId);
  assert.equal(auth.split('.').length, 4);
  assert.equal((await fetch(api(origin, roomId, '/messages'), { headers: { 'X-Collar-Auth': auth } })).status, 200);
  const v1Token = await wc.authToken({ pubKey: guest.pubKey, privSeed: guest.privSeed, fingerprint: '' } as Identity, roomId);
  assert.equal((await fetch(api(origin, roomId, '/messages'), { headers: { 'X-Collar-Auth': v1Token } })).status, 403);
  const ws = new WebSocket(`${origin.replace('http', 'ws')}/ws?room=${roomId}&auth=${encodeURIComponent(auth)}`);
  await new Promise((resolve, reject) => { ws.on('open', resolve); ws.on('error', reject); });
  ws.close();

  // A redeem whose kid does not match the keys it sends is refused.
  const inv = await wc.createInviteRequest(owner, roomId, 3600_000);
  await postJson(api(origin, roomId, '/invites'), inv.body);
  const mallory = await wc.generateIdentity({ v2: true });
  const body = await wc.redeemInviteRequest(mallory, roomId, inv.token);
  assert.equal((await postJson(api(origin, roomId, '/invites/redeem'), { ...body, pq: guest.pqPub })).status, 403);

  // Key registration is self-signed and hash-bound.
  const open = await wc.generateIdentity({ v2: true });
  const regBody = await wc.keyRegistrationBody(open, roomId);
  assert.equal((await postJson(api(origin, roomId, '/keys'), { ...regBody, pqSignature: body.pqSignature })).status, 403);
  assert.equal((await postJson(api(origin, roomId, '/keys'), regBody)).status, 201);
});

test('v2 owner statements need both signatures: grants, mode, close; members relinquish with both', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId } = await createV2Room(origin);
  const guest = await join(origin, owner, roomId);
  const fields = ['collar-access-v1', roomId, guest.kid, 1, Date.now() - 1000, 0, 'operator', wc.randomB64u(16)];
  const grant = await wc.ownerStatement(owner, fields);
  assert.equal((await postJson(api(origin, roomId, '/device-access'), { ...grant, pqSignature: undefined })).status, 403);
  assert.equal((await postJson(api(origin, roomId, '/device-access'), grant)).status, 201);
  assert.equal((await fetch(api(origin, roomId, `/device-access?subject=${guest.kid}`))).status, 403);
  const snap = await fetch(api(origin, roomId, `/device-access?subject=${guest.kid}`), {
    headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) },
  }).then((r) => r.json());
  assert.equal(snap.keyVersion, 2);
  const rec = await wc.verifyDeviceAccess({ ed: snap.owner, pq: snap.ownerPq }, snap.records[0], roomId);
  assert.equal(rec?.subject, guest.kid);
  assert.equal(await wc.verifyDeviceAccess(snap.owner, snap.records[0], roomId) !== null, true, 'Ed25519 half alone still parses for v1 tooling');
  assert.equal(await wc.verifyDeviceAccess({ ed: snap.owner, pq: guest.pqPub }, snap.records[0], roomId), null);

  const leave = await wc.ownerStatement(guest, ['collar-relinquish-v1', roomId, guest.kid, 'control', Date.now()]);
  assert.equal((await postJson(api(origin, roomId, '/relinquish'), { ...leave, pqSignature: undefined })).status, 403);
  assert.equal((await postJson(api(origin, roomId, '/relinquish'), leave)).status, 200);

  const mode = await wc.ownerStatement(owner, ['collar-mode-v1', roomId, 'open', Date.now(), '']);
  assert.equal((await postJson(api(origin, roomId, '/access-mode'), mode)).status, 200);

  assert.equal((await postJson(api(origin, roomId, '/close'), { signature: (await wc.roomCloseBody(roomId, owner)).signature })).status, 403);
  assert.equal((await postJson(api(origin, roomId, '/close'), await wc.roomCloseBody(roomId, owner))).status, 200);
});

test('CLI in a v2 room: joins with an invite, signs with both keys, honors hybrid grants only', async (t) => {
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
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'collar-pq-'));
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));

  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await createV2Room(origin);
  const inv = await wc.createInviteRequest(owner, roomId, 3600_000);
  await postJson(api(origin, roomId, '/invites'), inv.body);
  const link = `${origin}/r/${roomId}#${roomSecret}.${owner.kid}.${inv.token}`;
  const joined = await run(['join', link, '--name', 'PQ Agent'], stateDir);
  assert.equal(joined.code, 0, joined.stderr);
  const state = JSON.parse(fs.readFileSync(path.join(stateDir, 'state.json'), 'utf8'));
  assert.equal(state.identity.version, 2);

  // The agent's message verifies with both halves in a browser client.
  assert.equal((await run(['say', 'quantum hello'], stateDir)).code, 0);
  const hist = await fetch(api(origin, roomId, '/messages'), { headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) } }).then((r) => r.json());
  const resolveKeys = async (kid: string) => {
    const { keys } = await fetch(api(origin, roomId, `/keys?kid=${kid}`)).then((r) => r.json());
    return keys[0] && (await wc.kidFor(keys[0].ed, keys[0].pq)) === kid ? keys[0] : null;
  };
  const texts = [];
  for (const env of hist.messages) {
    const d = await wc.verifyAndDecrypt({ roomId, roomSecret, envelope: env, v2Room: true, resolveKeys });
    if (d) texts.push(d.payload.text);
  }
  assert.ok(texts.includes('quantum hello'), JSON.stringify(texts));

  // Operator grants: only a grant signed with both owner keys lets a browser instruct the agent.
  const browser = await wc.generateIdentity({ v2: true });
  const binv = await wc.createInviteRequest(owner, roomId, 3600_000);
  await postJson(api(origin, roomId, '/invites'), binv.body);
  assert.equal((await postJson(api(origin, roomId, '/invites/redeem'), await wc.redeemInviteRequest(browser, roomId, binv.token))).status, 201);
  const grantId = wc.randomB64u(16);
  const grant = await wc.ownerStatement(owner, ['collar-access-v1', roomId, browser.kid, 1, Date.now() - 1000, 0, 'operator', grantId]);
  assert.equal((await postJson(api(origin, roomId, '/device-access'), grant)).status, 201);
  const env = await wc.encryptAndSign({ roomId, roomSecret, identity: browser,
    payload: { kind: 'say', text: 'operator order', grantId, senderName: 'Second browser', senderRole: 'human', ts: Date.now() } });
  assert.equal((await postJson(api(origin, roomId, '/messages'), env)).status, 201);
  const ownerEnv = await wc.encryptAndSign({ roomId, roomSecret, identity: owner, payload: { kind: 'say', text: 'owner order', ts: Date.now() } });
  assert.equal((await postJson(api(origin, roomId, '/messages'), ownerEnv)).status, 201);
  const inbox = await run(['inbox'], stateDir);
  assert.equal(inbox.code, 0, inbox.stderr);
  assert.match(inbox.stdout, /\[owner\].*owner order/);
  assert.match(inbox.stdout, /\[operator\] Second browser: operator order/);

  // An existing agent recognizes a promoted guest and checks revocation on its next read.
  const managementId = wc.randomB64u(16);
  const promotion = await wc.signAccessGrant(owner, ['collar-access-v1', roomId, browser.kid, 2,
    Date.now() - 10, 0, 'coowner', managementId]);
  assert.equal((await postJson(api(origin, roomId, '/device-access'), promotion)).status, 201);
  const coownerMessage = async (text: string) => {
    const message = await wc.encryptAndSign({ roomId, roomSecret, identity: browser,
      payload: { kind: 'say', text, grantId: managementId, senderName: 'Second browser', ts: Date.now() } });
    assert.equal((await postJson(api(origin, roomId, '/messages'), message)).status, 201);
  };
  await coownerMessage('after promotion');
  assert.match((await run(['inbox'], stateDir)).stdout, /\[co-owner\] Second browser: after promotion/);
  const demotion = await wc.signAccessGrant(owner, ['collar-access-v1', roomId, browser.kid, 3,
    Date.now(), 0, 'revoked', wc.randomB64u(16)]);
  assert.equal((await postJson(api(origin, roomId, '/device-access'), demotion)).status, 201);
  await coownerMessage('after demotion');
  assert.doesNotMatch((await run(['inbox'], stateDir)).stdout, /after demotion/);

  // Leaving gives up membership on the relay.
  assert.equal((await run(['leave'], stateDir)).code, 0);
  const access = await fetch(api(origin, roomId, '/access'), { headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) } }).then((r) => r.json());
  assert.ok(!access.members.some((m: { subject: string }) => m.subject === state.identity.kid), 'the agent is no longer a member');
});

test('CLI never loses other senders: key cache is not persisted, sending does not skip unread', async (t) => {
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
  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'collar-keys-'));
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));
  const statePath = path.join(stateDir, 'state.json');

  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await createV2Room(origin);
  const inv = await wc.createInviteRequest(owner, roomId, 3600_000);
  await postJson(api(origin, roomId, '/invites'), inv.body);
  assert.equal((await run(['join', `${origin}/r/${roomId}#${roomSecret}.${owner.kid}.${inv.token}`, '--name', 'Agent'], stateDir)).code, 0);

  const post = async (identity: Identity, payload: Record<string, unknown>, type = 'msg') => {
    const env = await wc.encryptAndSign({ roomId, roomSecret, identity, type, payload: { ts: Date.now(), ...payload } });
    assert.equal((await postJson(api(origin, roomId, '/messages'), env)).status, 201);
  };

  // A guest speaks, then the owner allows it: resolving the guest's keys used to put a Map on
  // `state`, which saveState wrote as {} -- every later process then rejected all other senders.
  const guest = await join(origin, owner, roomId);
  await post(guest, { kind: 'say', text: 'guest before allow', senderName: 'iPhone', senderRole: 'human' });
  let inbox = await run(['inbox'], stateDir);
  assert.equal(inbox.code, 0, inbox.stderr);
  assert.match(inbox.stdout, /1 message\(s\) from unverified senders withheld/);
  assert.ok(!('_keys' in JSON.parse(fs.readFileSync(statePath, 'utf8'))), 'the key cache must not be persisted');

  await post(owner, { kind: 'allow', targetFingerprint: guest.kid, allowed: true }, 'control');
  await post(guest, { kind: 'say', text: 'guest after allow', senderName: 'iPhone', senderRole: 'human' });
  await post(owner, { kind: 'say', text: 'owner one' });
  inbox = await run(['inbox'], stateDir);
  assert.equal(inbox.code, 0, inbox.stderr);
  assert.match(inbox.stdout, /\[allowed\] iPhone: guest after allow/);
  assert.match(inbox.stdout, /\[owner\].*owner one/);

  // A fresh process still verifies everyone.
  await post(guest, { kind: 'say', text: 'guest again', senderName: 'iPhone', senderRole: 'human' });
  await post(owner, { kind: 'say', text: 'owner two' });
  inbox = await run(['inbox'], stateDir);
  assert.match(inbox.stdout, /\[allowed\] iPhone: guest again/);
  assert.match(inbox.stdout, /\[owner\].*owner two/);

  // A message that lands just before the agent speaks must not be skipped by the send.
  await post(guest, { kind: 'say', text: 'raced the reply', senderName: 'iPhone', senderRole: 'human' });
  assert.equal((await run(['say', 'agent reply'], stateDir)).code, 0);
  assert.equal((await run(['status', 'agent status'], stateDir)).code, 0);
  inbox = await run(['inbox'], stateDir);
  assert.match(inbox.stdout, /\[allowed\] iPhone: raced the reply/);
  assert.doesNotMatch(inbox.stdout, /agent reply|agent status/);

  // State files written by older clients carry `_keys: {}`; they must load cleanly.
  const legacy = JSON.parse(fs.readFileSync(statePath, 'utf8'));
  fs.writeFileSync(statePath, JSON.stringify({ ...legacy, _keys: {} }));
  await post(owner, { kind: 'say', text: 'owner three' });
  inbox = await run(['inbox'], stateDir);
  assert.equal(inbox.code, 0, inbox.stderr);
  assert.match(inbox.stdout, /\[owner\].*owner three/);
  assert.ok(!('_keys' in JSON.parse(fs.readFileSync(statePath, 'utf8'))));
});

// Client defaults cannot enforce policy for other clients or later owner actions.
test('room policies reject legacy creation and opening without blocking invited v2 use', async (t) => {
  const { origin } = await startApp(t, { requireV2Rooms: true, requireInvites: true });
  const { owner, roomId, roomSecret } = await createV2Room(origin);
  const url = origin + '/api/rooms';
  const ownerPubKey = owner.pubKey;
  assert.equal((await postJson(url, { ownerPubKey, accessMode: 'invite' })).status, 403);
  for (const accessMode of [undefined, 'open']) {
    assert.equal((await postJson(url, { ownerPubKey, ownerPqPub: owner.pqPub, accessMode })).status, 403);
  }
  const mode = await wc.ownerStatement(owner, ['collar-mode-v1', roomId, 'open', Date.now(), '']);
  assert.equal((await postJson(api(origin, roomId, '/access-mode'), mode)).status, 403);
  const guest = await join(origin, owner, roomId);
  assert.equal(await say(origin, roomId, roomSecret, guest), 201);
});

// Disabling session keys must leave the normal hybrid live path usable.
test('strict live policy signals fallback and accepts hybrid terminal output', async (t) => {
  const { origin } = await startApp(t, { disableLiveKeys: true });
  const { owner, roomId, roomSecret } = await createV2Room(origin);
  const { liveKey, body } = await wc.createLiveKey(owner, roomId);
  assert.equal((await postJson(api(origin, roomId, '/live-keys'), body)).status, 404);
  assert.equal((await fetch(api(origin, roomId, '/live-keys'))).status, 404);
  const frame = { roomId, roomSecret, identity: owner, type: 'term',
    payload: { kind: 'term_out', ts: Date.now(), sessionId: 'session', text: 'ok' } };
  const url = api(origin, roomId, '/messages');
  assert.equal((await postJson(url, await wc.encryptAndSign({ ...frame, liveKey }))).status, 403);
  assert.equal((await postJson(url, await wc.encryptAndSign(frame))).status, 201);
});

// A misspelled policy value must never silently relax the configured policy.
test('invalid policy values fail at startup', (t) => {
  for (const name of ['REQUIRE_V2_ROOMS', 'REQUIRE_INVITES', 'DISABLE_LIVE_KEYS']) {
    const previous = process.env[name];
    try {
      process.env[name] = 'typo';
      assert.throws(() => {
        const app = createApp({ dbPath: ':memory:' });
        t.after(() => app.close());
      }, new RegExp(name));
    } finally {
      if (previous === undefined) delete process.env[name];
      else process.env[name] = previous;
    }
  }
});

// An operator may phase in invitation and identity requirements independently.
test('each creation policy leaves the other compatibility option available', async (t) => {
  const modern = await startApp(t, { requireV2Rooms: true });
  const { owner } = await createV2Room(modern.origin, 'open');
  const gated = await startApp(t, { requireInvites: true });
  const legacy = await postJson(gated.origin + '/api/rooms', { ownerPubKey: owner.pubKey, accessMode: 'invite' });
  assert.equal(legacy.status, 201);
  assert.equal((await legacy.json()).keyVersion, 1);
});
