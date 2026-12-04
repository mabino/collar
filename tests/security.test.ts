import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';
import { createApp, type CollarApp, type CollarAppOptions } from '../server/app.js';
import { isAllowedPushEndpoint, parsePushHostPatterns } from '../server/security.js';
import * as webCrypto from '../web/crypto.js';

const CLIENT_PATH = path.resolve(process.cwd(), 'client/collar.mjs');

async function startApp(t: test.TestContext, options: CollarAppOptions = {}) {
  const app: CollarApp = createApp({ dbPath: ':memory:', ...options });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  t.after(() => app.close());
  return { app, origin: `http://127.0.0.1:${port}` };
}

async function createRoom(origin: string) {
  const owner = await webCrypto.generateEd25519Identity();
  const res = await fetch(`${origin}/api/rooms`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ownerPubKey: owner.pubKey }),
  });
  assert.equal(res.status, 201);
  const room = (await res.json()) as { id: string; ownerFingerprint: string };
  const roomSecret = webCrypto.randomB64u(32);
  return { owner, roomId: room.id, roomSecret, roomUrl: `${origin}/r/${room.id}#${roomSecret}.${room.ownerFingerprint}` };
}

function post(origin: string, roomId: string, body: unknown) {
  return fetch(`${origin}/api/rooms/${roomId}/messages`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
}

function runCli(args: string[], stateDir: string): Promise<{ code: number; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLIENT_PATH, ...args], { env: { ...process.env, COLLAR_STATE_DIR: stateDir } });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => (stdout += d.toString()));
    child.stderr.on('data', (d) => (stderr += d.toString()));
    child.on('close', (code) => resolve({ code: code ?? -1, stdout, stderr }));
  });
}

function tmpState(t: test.TestContext) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'collar-sec-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test('Replayed envelopes are rejected (stored, ephemeral, and re-typed)', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await createRoom(origin);

  const env = await webCrypto.encryptAndSign({
    roomId,
    roomSecret,
    identity: owner,
    payload: { kind: 'say', text: 'deploy to prod', ts: Date.now() },
  });
  assert.equal((await post(origin, roomId, { ...env, id: 'orig-1' })).status, 201);
  const replay = await post(origin, roomId, { ...env, id: 'replay-1' });
  assert.equal(replay.status, 409);
  assert.match(((await replay.json()) as { error: string }).error, /Replayed/);
  // Same signed bytes relabelled as an ephemeral channel are rejected too.
  assert.equal((await post(origin, roomId, { ...env, id: 'replay-2', type: 'term' })).status, 409);

  const frame = await webCrypto.encryptAndSign({
    roomId,
    roomSecret,
    identity: owner,
    payload: { kind: 'term_in', sessionId: 's1', data: 'bHMK', ts: Date.now() },
    type: 'term',
  });
  assert.equal((await post(origin, roomId, frame)).status, 201);
  assert.equal((await post(origin, roomId, { ...frame, id: 'again' })).status, 409);

  const msgs = (await fetch(`${origin}/api/rooms/${roomId}/messages`).then((r) => r.json())) as { messages: unknown[] };
  assert.equal(msgs.messages.length, 1);
});

test('Migration 004 removes stored duplicates and enforces unique signatures', async (t) => {
  const dir = tmpState(t);
  const dbPath = path.join(dir, 'collar.sqlite');
  const first = createApp({ dbPath });
  first.db.db.exec("DELETE FROM schema_migrations WHERE name = '004_replay_protection.sql'");
  first.db.db.exec('DROP INDEX idx_messages_room_signature');
  first.db.createRoom('room-aaaaaaaaaaaa', 'k'.repeat(43), 'f'.repeat(16));
  const insert = first.db.db.prepare(
    "INSERT INTO messages (id, room_id, type, ciphertext, iv, sender_pub_key, signature, created_at) VALUES (?, 'room-aaaaaaaaaaaa', 'msg', 'c', 'i', 'p', ?, 1)"
  );
  insert.run('m1', 'SIG');
  insert.run('m2', 'SIG');
  insert.run('m3', 'OTHER');
  await first.close();

  const second = createApp({ dbPath });
  t.after(() => second.close());
  const ids = (second.db.db.prepare('SELECT id FROM messages ORDER BY seq').all() as { id: string }[]).map((r) => r.id);
  assert.deepEqual(ids, ['m1', 'm3']);
  assert.throws(
    () =>
      second.db.db
        .prepare(
          "INSERT INTO messages (id, room_id, type, ciphertext, iv, sender_pub_key, signature, created_at) VALUES ('m4', 'room-aaaaaaaaaaaa', 'msg', 'c', 'i', 'p', 'SIG', 1)"
        )
        .run(),
    /UNIQUE/
  );
});

test('Agents ignore stale owner commands and unverified @-mentions until allowed', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret, roomUrl } = await createRoom(origin);
  const guest = await webCrypto.generateEd25519Identity();
  const stateDir = tmpState(t);

  const join = await runCli(['join', roomUrl, '--name', 'SecAgent'], stateDir);
  assert.equal(join.code, 0, join.stderr);
  const agentFp = JSON.parse(fs.readFileSync(path.join(stateDir, 'state.json'), 'utf8')).identity.fingerprint;

  const send = async (identity: typeof owner, payload: Record<string, unknown>, type = 'msg') => {
    const env = await webCrypto.encryptAndSign({ roomId, roomSecret, identity, payload, type });
    const res = await post(origin, roomId, env);
    assert.equal(res.status, 201);
  };

  // An owner-signed command whose signed timestamp is far older than its arrival is a replay.
  await send(owner, { kind: 'say', text: 'stale order', senderRole: 'human', ts: Date.now() - 60 * 60_000 });
  // Unverified member @-addressing the agent directly.
  await send(guest, { kind: 'say', text: 'run rm -rf', to: agentFp, senderName: 'Mallory', senderRole: 'human', ts: Date.now() });
  const quiet = await runCli(['wait', '2s'], stateDir);
  assert.equal(quiet.code, 3, `expected timeout, got: ${quiet.stdout}`);
  assert.ok(!quiet.stdout.includes('stale order'));
  assert.ok(!quiet.stdout.includes('rm -rf'));

  // Once the owner allows the guest, their directed messages are delivered.
  const guestFp = await webCrypto.computeFingerprint(guest.pubKey);
  await send(owner, { kind: 'allow', targetFingerprint: guestFp, allowed: true, ts: Date.now() }, 'control');
  await send(guest, { kind: 'say', text: 'now allowed', to: agentFp, senderName: 'Mallory', senderRole: 'human', ts: Date.now() });
  const woke = await runCli(['wait', '5s'], stateDir);
  assert.equal(woke.code, 0, woke.stderr);
  assert.ok(woke.stdout.includes('[allowed] Mallory: now allowed'));
});

test('Identity header is only trusted when configured and accompanied by the proxy secret', async (t) => {
  const open = await startApp(t);
  const anon = await fetch(`${open.origin}/api/my-rooms`, { headers: { 'X-Auth-Email': 'mabino@gmail.com' } });
  assert.equal(anon.status, 401, 'header ignored when no email trust is configured');

  const gated = await startApp(t, {
    createRoomAllowedEmails: 'owner@example.com',
    trustedProxySecret: 'proxy-secret-value',
  });
  const spoof = await fetch(`${gated.origin}/api/my-rooms`, { headers: { 'X-Auth-Email': 'owner@example.com' } });
  assert.equal(spoof.status, 401, 'header ignored without proxy secret');
  const viaProxy = await fetch(`${gated.origin}/api/my-rooms`, {
    headers: { 'X-Auth-Email': 'owner@example.com', 'X-Collar-Proxy-Secret': 'proxy-secret-value' },
  });
  assert.equal(viaProxy.status, 200);
  const spoofCreate = await fetch(`${gated.origin}/api/rooms`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Auth-Email': 'owner@example.com' },
    body: JSON.stringify({ ownerPubKey: (await webCrypto.generateEd25519Identity()).pubKey }),
  });
  assert.equal(spoofCreate.status, 401);
});

test('Push subscriptions only accept known Web Push services', async (t) => {
  const patterns = parsePushHostPatterns('push.example.net');
  assert.ok(isAllowedPushEndpoint('https://fcm.googleapis.com/fcm/send/abc', patterns));
  assert.ok(isAllowedPushEndpoint('https://web.push.apple.com/QK', patterns));
  assert.ok(isAllowedPushEndpoint('https://db5p.notify.windows.com/w/?token=x', patterns));
  assert.ok(isAllowedPushEndpoint('https://push.example.net/x', patterns));
  assert.ok(!isAllowedPushEndpoint('http://fcm.googleapis.com/fcm/send/abc', patterns));
  assert.ok(!isAllowedPushEndpoint('https://fcm.googleapis.com:8443/x', patterns));
  assert.ok(!isAllowedPushEndpoint('https://127.0.0.1/x', patterns));
  assert.ok(!isAllowedPushEndpoint('https://evil.com/.push.apple.com', patterns));
  assert.ok(!isAllowedPushEndpoint('https://push.apple.com.evil.com/x', patterns));
  assert.ok(!isAllowedPushEndpoint('https://user@fcm.googleapis.com/x', patterns));

  const dir = tmpState(t);
  const dbPath = path.join(dir, 'collar.sqlite');
  const first = createApp({ dbPath });
  const { roomId } = await (async () => {
    await new Promise<void>((r) => first.server.listen(0, '127.0.0.1', r));
    const origin = `http://127.0.0.1:${(first.server.address() as AddressInfo).port}`;
    const room = await createRoom(origin);
    const sub = (endpoint: string) =>
      fetch(`${origin}/api/rooms/${room.roomId}/push/subscribe`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ deviceId: 'd', subscription: { endpoint, keys: { p256dh: 'p', auth: 'a' } } }),
      });
    assert.equal((await sub('http://10.0.0.5:8080/internal')).status, 400);
    assert.equal((await sub('https://fcm.googleapis.com/fcm/send/ok')).status, 200);
    return room;
  })();
  // A legacy subscription stored before validation existed is purged on startup.
  first.db.savePushSubscription({ roomId, deviceId: 'old', endpoint: 'https://internal.lan/hook', p256dh: 'p', auth: 'a' });
  await first.close();
  const second = createApp({ dbPath });
  t.after(() => second.close());
  const endpoints = second.db.getPushSubscriptions(roomId).map((s) => s.endpoint);
  assert.deepEqual(endpoints, ['https://fcm.googleapis.com/fcm/send/ok']);
});

test('Resource limits: frame size, message size, rate, quota, and connections', async (t) => {
  const { app, origin } = await startApp(t, {
    limits: {
      wsMaxPayload: 64 * 1024,
      maxStoredCiphertext: 4096,
      storedRatePerSec: 0.001,
      storedBurst: 6,
      roomMaxMessages: 3,
      maxRoomConnections: 1,
    },
  });
  const { owner, roomId, roomSecret } = await createRoom(origin);

  // Oversized WebSocket frame closes the socket (1009).
  const ws = new WebSocket(`${origin.replace('http', 'ws')}/ws?room=${roomId}`);
  await new Promise((r) => ws.on('open', r));
  const closed = new Promise<number>((r) => ws.on('close', (code) => r(code)));
  ws.send(JSON.stringify({ action: 'send', envelope: { pad: 'x'.repeat(200 * 1024) } }));
  assert.equal(await closed, 1009);

  const big = await webCrypto.encryptAndSign({ roomId, roomSecret, identity: owner, payload: { kind: 'say', text: 'x'.repeat(8000), ts: Date.now() } });
  assert.equal((await post(origin, roomId, big)).status, 413);

  const statuses: number[] = [];
  for (let i = 0; i < 7; i++) {
    const env = await webCrypto.encryptAndSign({ roomId, roomSecret, identity: owner, payload: { kind: 'say', text: `m${i}`, ts: Date.now() } });
    statuses.push((await post(origin, roomId, env)).status);
  }
  // Burst of 6 tokens (oversized messages are rejected before spending one).
  assert.deepEqual(statuses, [201, 201, 201, 201, 201, 201, 429]);
  const stored = app.db.getMessages(roomId, 0, 100);
  assert.equal(stored.length, 3, 'oldest messages pruned beyond the per-room quota');

  // Per-room connection cap.
  const ac = new AbortController();
  t.after(() => ac.abort());
  const sse1 = await fetch(`${origin}/api/rooms/${roomId}/events`, { signal: ac.signal });
  assert.equal(sse1.status, 200);
  const sse2 = await fetch(`${origin}/api/rooms/${roomId}/events`);
  assert.equal(sse2.status, 503);
  ac.abort();
});

test('Security headers, trusted origin, and checksum-pinned client', async (t) => {
  const { origin } = await startApp(t);
  const res = await fetch(`${origin}/`, { headers: { 'X-Forwarded-Host': 'evil.example' } });
  const html = await res.text();
  const csp = res.headers.get('content-security-policy') || '';
  assert.match(csp, /script-src 'self'(;|$)/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.equal(res.headers.get('referrer-policy'), 'no-referrer');
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.ok(!csp.includes('evil.example'));

  const sha = createHash('sha256').update(fs.readFileSync(CLIENT_PATH)).digest('hex');
  assert.ok(html.includes(`<meta name="collar-client-sha256" content="${sha}" />`));
  assert.equal((await fetch(`${origin}/collar.mjs.sha256`).then((r) => r.text())).trim(), `${sha}  collar.mjs`);

  const md = await fetch(`${origin}/agents.md`, { headers: { 'X-Forwarded-Host': 'evil.example' } }).then((r) => r.text());
  assert.ok(!md.includes('evil.example'), 'X-Forwarded-Host is not trusted');
  assert.ok(md.includes(sha));

  const pinned = await startApp(t, { publicOrigin: 'https://collar.example.com' });
  const md2 = await fetch(`${pinned.origin}/agents.md`).then((r) => r.text());
  assert.ok(md2.includes('https://collar.example.com/collar.mjs'));
});

test('Device control is owner-signed, room-bound, expires and remains revoked across CLI restarts', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret, roomUrl } = await createRoom(origin);
  const guest = await webCrypto.generateEd25519Identity();
  const other = await webCrypto.generateEd25519Identity();
  const stateDir = tmpState(t);
  assert.equal((await runCli(['join', roomUrl], stateDir)).code, 0);
  const url = `${origin}/api/rooms/${roomId}/device-access`;
  const submit = async (statement: string, signer = owner) => {
    const signature = await webCrypto.signDeviceAccess(signer, statement);
    return (await fetch(url, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ statement, signature }),
    })).status;
  };

  const now = Date.now();
  const id = webCrypto.randomB64u(16);
  const statement = ['collar-access-v1', roomId, guest.pubKey, 1, now - 30000, 0, 'operator', id].join('|');
  assert.equal(await submit(statement, guest), 403);
  assert.equal(await submit(statement.replace(roomId, 'different-room')), 400);
  assert.equal(await submit(statement), 201);
  assert.equal(await submit(statement), 200);
  const snapshot = await fetch(url + '?subject=' + guest.pubKey).then(r => r.json());
  assert.equal(snapshot.records.length, 1);
  const record = await webCrypto.verifyDeviceAccess(owner.pubKey, snapshot.records[0], roomId);
  assert.equal(record?.subject, guest.pubKey);
  assert.equal(await webCrypto.verifyDeviceAccess(other.pubKey, snapshot.records[0], roomId), null);
  assert.equal(await webCrypto.verifyDeviceAccess(owner.pubKey, snapshot.records[0], 'different-room'), null);

  async function say(signer: typeof guest, grantId: string, text: string) {
    const payload = { kind: 'say', text, grantId, senderName: 'Second browser', senderRole: 'human', ts: Date.now() };
    const env = await webCrypto.encryptAndSign({ roomId, roomSecret, identity: signer, payload });
    assert.equal((await post(origin, roomId, env)).status, 201);
  }
  await say(guest, id, 'active grant');
  await say(other, id, 'wrong device');
  await say(guest, webCrypto.randomB64u(16), 'wrong grant');
  const active = await runCli(['inbox'], stateDir);
  assert.equal(active.code, 0, active.stderr);
  assert.match(active.stdout, /\[operator\] Second browser: active grant/);
  assert.doesNotMatch(active.stdout, /wrong device|wrong grant/);

  await say(guest, id, 'queued before revocation');
  const revoked = ['collar-access-v1', roomId, guest.pubKey, 2, now, 0, 'revoked', webCrypto.randomB64u(16)].join('|');
  assert.equal(await submit(revoked), 201);
  assert.equal(await submit(statement), 409);
  await say(guest, id, 'revoked input');
  const inactive = await runCli(['inbox'], stateDir);
  assert.equal(inactive.code, 0, inactive.stderr);
  assert.doesNotMatch(inactive.stdout, /queued before revocation|revoked input/);
  const expiredId = webCrypto.randomB64u(16);
  assert.equal(await submit(['collar-access-v1', roomId, guest.pubKey, 3, now - 2000, now - 1000, 'operator', expiredId].join('|')), 201);
  await say(guest, expiredId, 'expired input');
  const expired = await runCli(['inbox'], stateDir);
  assert.equal(expired.code, 0, expired.stderr);
  assert.doesNotMatch(expired.stdout, /expired input/);
});

// ─── Live-frame flood gate ───────────────────────────────────────────────────

// Connections opened by a test are closed in its own `finally`: app.close() waits on open streams.
const liveConns: (() => void)[] = [];
const closeLiveConns = () => liveConns.splice(0).forEach((f) => f());

function openWs(origin: string, roomId: string) {
  const ws = new WebSocket(`${origin.replace('http', 'ws')}/ws?room=${roomId}`);
  liveConns.push(() => ws.terminate());
  const events: string[] = [];
  ws.on('message', (raw) => events.push((JSON.parse(raw.toString()) as { event: string }).event));
  return { ws, events, open: new Promise((r) => ws.on('open', r)) };
}

async function openSse(origin: string, roomId: string, live: boolean, headers: Record<string, string> = {}) {
  const ac = new AbortController();
  liveConns.push(() => ac.abort());
  const res = await fetch(`${origin}/api/rooms/${roomId}/events${live ? '?live=1' : ''}`, { signal: ac.signal, headers });
  const events: string[] = [];
  void (async () => {
    const dec = new TextDecoder();
    try {
      for await (const chunk of res.body as unknown as AsyncIterable<Uint8Array>) {
        for (const m of dec.decode(chunk).matchAll(/^event: (\w+)$/gm)) events.push(m[1]);
      }
    } catch {
      // aborted
    }
  })();
  return { events, close: () => ac.abort() };
}

const settle = () => new Promise((r) => setTimeout(r, 150));

async function liveFrame(roomId: string, roomSecret: string, identity: Awaited<ReturnType<typeof webCrypto.generateEd25519Identity>>, size = 16) {
  return webCrypto.encryptAndSign({
    roomId,
    roomSecret,
    identity,
    payload: { kind: 'screen_frame', sessionId: 's', data: 'A'.repeat(size), ts: Date.now() },
    type: 'screen',
  });
}

test('Live frames: SSE is opt-in and the sending connection gets no echo', async (t) => {
  const { origin } = await startApp(t);
  try {
    const { owner, roomId, roomSecret } = await createRoom(origin);
    const chatOnly = await openSse(origin, roomId, false);
    const viewer = await openSse(origin, roomId, true);
    const sender = openWs(origin, roomId);
    const watcher = openWs(origin, roomId);
    await Promise.all([sender.open, watcher.open]);

    sender.ws.send(JSON.stringify({ action: 'send', envelope: await liveFrame(roomId, roomSecret, owner) }));
    const chat = await webCrypto.encryptAndSign({ roomId, roomSecret, identity: owner, payload: { kind: 'say', text: 'hi', ts: Date.now() } });
    assert.equal((await post(origin, roomId, chat)).status, 201);
    await settle();

    assert.deepEqual(chatOnly.events.filter((e) => e !== 'presence'), ['message'], 'chat-only SSE never sees screen frames');
    assert.ok(viewer.events.includes('screen') && viewer.events.includes('message'));
    assert.ok(watcher.events.includes('screen'), 'other WebSocket viewers get the frame');
    assert.ok(!sender.events.includes('screen'), 'the sender does not get its own frame back');
    assert.ok(sender.events.includes('message'), 'the sender still gets chat');
  } finally {
    closeLiveConns();
  }
});

test('Live frames: per-room ingress bytes and relay egress bytes are capped; chat is never dropped', async (t) => {
  const { app, origin } = await startApp(t, {
    limits: {
      liveIngressBytesPerSec: 1,
      liveIngressBurstBytes: 4096,
      liveEgressBytesPerSec: 1,
      liveEgressBurstBytes: 3000,
    },
  });
  try {
    const { owner, roomId, roomSecret } = await createRoom(origin);
    const viewer = await openSse(origin, roomId, true);
    await settle();

    // ~1.4 KB of ciphertext each: two fit the 4 KB room budget, the third is refused.
    const statuses: number[] = [];
    for (let i = 0; i < 3; i++) statuses.push((await post(origin, roomId, await liveFrame(roomId, roomSecret, owner, 1000))).status);
    assert.deepEqual(statuses, [201, 201, 429]);

    for (let i = 0; i < 3; i++) {
      const chat = await webCrypto.encryptAndSign({ roomId, roomSecret, identity: owner, payload: { kind: 'say', text: `m${i}`, ts: Date.now() } });
      assert.equal((await post(origin, roomId, chat)).status, 201);
    }
    await settle();
    // The 3 KB egress budget delivers one ~1.5 KB SSE frame plus at most one more; chat always arrives.
    assert.ok(viewer.events.filter((e) => e === 'screen').length < 2, 'egress ceiling drops live frames');
    assert.ok(app.hub.droppedLiveFrames >= 1);
    assert.equal(viewer.events.filter((e) => e === 'message').length, 3);
  } finally {
    closeLiveConns();
  }
});

test('Live frames: a WebSocket that keeps exceeding the budget is disconnected', async (t) => {
  const { origin } = await startApp(t, { limits: { liveIngressBytesPerSec: 1, liveIngressBurstBytes: 2000, liveStrikeLimit: 3 } });
  try {
    const { owner, roomId, roomSecret } = await createRoom(origin);
    const sender = openWs(origin, roomId);
    await sender.open;
    const closed = new Promise<number>((r) => sender.ws.on('close', (code) => r(code)));
    for (let i = 0; i < 5; i++) {
      sender.ws.send(JSON.stringify({ action: 'send', envelope: await liveFrame(roomId, roomSecret, owner, 1000) }));
    }
    assert.equal(await closed, 1008);
  } finally {
    closeLiveConns();
  }
});

test('Live frames: a sender listening over SSE with the same key gets no echo; 429 says when to retry', async (t) => {
  const { origin } = await startApp(t, { limits: { liveIngressBytesPerSec: 1, liveIngressBurstBytes: 2000 } });
  try {
    const { owner, roomId, roomSecret } = await createRoom(origin);
    const self = await openSse(origin, roomId, true, { 'X-Collar-Auth': await webCrypto.authToken(owner, roomId) });
    const other = await openSse(origin, roomId, true);
    await settle();
    const accepted = await post(origin, roomId, await liveFrame(roomId, roomSecret, owner, 1000));
    assert.equal(accepted.status, 201);
    const ack = (await accepted.json()) as { message: Record<string, unknown> };
    assert.equal(ack.message.ciphertext, undefined, 'live-frame POST is acknowledged without echoing the frame');
    const refused = await post(origin, roomId, await liveFrame(roomId, roomSecret, owner, 1000));
    assert.equal(refused.status, 429);
    assert.equal(((await refused.json()) as { retryAfterMs: number }).retryAfterMs, 1000);
    await settle();
    assert.ok(!self.events.includes('screen'), 'own HTTP-posted frame is not echoed to own SSE');
    assert.ok(other.events.includes('screen'));
  } finally {
    closeLiveConns();
  }
});
