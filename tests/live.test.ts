import test from 'node:test';
import assert from 'node:assert/strict';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';
import { createApp, type CollarApp } from '../server/app.js';
import * as wc from '../web/crypto.js';

type Identity = Awaited<ReturnType<typeof wc.generateIdentity>>;

async function startApp(t: test.TestContext, limits = {}) {
  const app: CollarApp = createApp({ dbPath: ':memory:', limits });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  t.after(() => app.close());
  return { app, origin: `http://127.0.0.1:${port}` };
}

const api = (origin: string, roomId: string, sub = '') => `${origin}/api/rooms/${roomId}${sub}`;
const postJson = (url: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });

async function room(origin: string) {
  const owner = await wc.generateIdentity({ v2: true });
  const res = await postJson(`${origin}/api/rooms`, { ownerPubKey: owner.pubKey, ownerPqPub: owner.pqPub, accessMode: 'invite' });
  assert.equal(res.status, 201);
  const { id } = await res.json();
  return { owner, roomId: id as string, roomSecret: wc.randomB64u(32) };
}

async function member(origin: string, owner: Identity, roomId: string) {
  const who = await wc.generateIdentity({ v2: true });
  const inv = await wc.createInviteRequest(owner, roomId, 3600_000);
  assert.equal((await postJson(api(origin, roomId, '/invites'), inv.body)).status, 201);
  assert.equal((await postJson(api(origin, roomId, '/invites/redeem'), await wc.redeemInviteRequest(who, roomId, inv.token))).status, 201);
  return who;
}

/** A WebSocket that records every event it receives. */
async function connect(origin: string, roomId: string, who: Identity, { livesub = false } = {}) {
  const auth = await wc.authToken(who, roomId);
  const ws = new WebSocket(`${origin.replace('http', 'ws')}/ws?room=${roomId}&auth=${encodeURIComponent(auth)}${livesub ? '&livesub=1' : ''}`);
  const events: { event: string; data: any }[] = [];
  ws.on('message', (raw) => events.push(JSON.parse(raw.toString())));
  await new Promise((resolve, reject) => { ws.once('open', resolve); ws.once('error', reject); });
  const waitFor = async (pred: (e: { event: string; data: any }) => boolean, ms = 2000) => {
    const end = Date.now() + ms;
    while (Date.now() < end) {
      const hit = events.find(pred);
      if (hit) return hit;
      await new Promise((r) => setTimeout(r, 20));
    }
    return null;
  };
  return { ws, events, waitFor, send: (obj: unknown) => ws.send(JSON.stringify(obj)) };
}

const settle = () => new Promise((r) => setTimeout(r, 150));

test('bulk live frames reach only viewers watching that type; hosts learn viewer counts', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await room(origin);
  const host = await member(origin, owner, roomId);
  const viewer = await member(origin, owner, roomId);

  const hostWs = await connect(origin, roomId, host, { livesub: true });
  assert.ok(await hostWs.waitFor((e) => e.event === 'live_viewers' && e.data.screen === 0), 'host starts with no screen viewers');
  const viewerWs = await connect(origin, roomId, viewer, { livesub: true });
  await settle();

  const frame = async (kind: string, bulk: boolean) => wc.encryptAndSign({ roomId, roomSecret, identity: host, type: 'screen', bulk,
    payload: { kind, sessionId: 's1', ts: Date.now(), ...(kind === 'screen_frame' ? { mime: 'image/jpeg', bin: new Uint8Array([1, 2, 3]) } : {}) } });

  // Session frames reach every connection; bulk frames with nobody watching are not fanned out.
  hostWs.send({ action: 'send', envelope: await frame('screen_start', false) });
  assert.ok(await viewerWs.waitFor((e) => e.event === 'screen'), 'screen_start reaches a non-watching viewer');
  viewerWs.events.length = 0;
  hostWs.send({ action: 'send', envelope: await frame('screen_frame', true) });
  assert.ok(await hostWs.waitFor((e) => e.event === 'live_idle' && e.data.type === 'screen'), 'host is told nobody watches');
  await settle();
  assert.equal(viewerWs.events.filter((e) => e.event === 'screen').length, 0, 'unwatched bulk frame not delivered');

  // The viewer opens the screen: the host hears about it and the next frame is delivered intact.
  viewerWs.send({ action: 'live', types: ['screen'] });
  assert.ok(await hostWs.waitFor((e) => e.event === 'live_viewers' && e.data.screen === 1), 'host told about the viewer');
  hostWs.send({ action: 'send', envelope: await frame('screen_frame', true) });
  const got = await viewerWs.waitFor((e) => e.event === 'screen');
  assert.ok(got, 'watched bulk frame delivered');
  const keys = async (kid: string) => {
    const { keys: k } = await fetch(api(origin, roomId, `/keys?kid=${kid}`)).then((r) => r.json());
    return k[0];
  };
  const dec = await wc.verifyAndDecrypt({ roomId, roomSecret, envelope: got!.data, v2Room: true, resolveKeys: keys });
  assert.deepEqual([...dec!.payload.bin], [1, 2, 3], 'bin1 payload round-trips');

  // POSTed bulk frames report the viewer count too.
  const posted = await postJson(api(origin, roomId, '/messages'), await frame('screen_frame', true)).then((r) => r.json());
  assert.equal(posted.viewers, 1);

  // Closing the viewer drops the count back to zero.
  viewerWs.ws.close();
  assert.ok(await hostWs.waitFor((e) => e.event === 'live_viewers' && e.data.screen === 0 && hostWs.events.indexOf(e) > 2), 'host told the viewer left');
  hostWs.ws.close();
});

test('older WebSocket clients still receive every live frame', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await room(origin);
  const host = await member(origin, owner, roomId);
  const legacy = await connect(origin, roomId, owner);
  await settle();
  const env = await wc.encryptAndSign({ roomId, roomSecret, identity: host, type: 'term', bulk: true,
    payload: { kind: 'term_out', sessionId: 't', data: 'aGk=', ts: Date.now() } });
  const res = await postJson(api(origin, roomId, '/messages'), env).then((r) => r.json());
  assert.equal(res.viewers, 1, 'a legacy socket counts as a viewer');
  assert.ok(await legacy.waitFor((e) => e.event === 'term'));
  legacy.ws.close();
});

test('live frames too large for any viewer are refused with the size limit', async (t) => {
  const { origin } = await startApp(t, { liveMaxBufferedBytes: 64 * 1024 });
  const { owner, roomId, roomSecret } = await room(origin);
  const host = await member(origin, owner, roomId);
  const env = await wc.encryptAndSign({ roomId, roomSecret, identity: host, type: 'screen', bulk: true,
    payload: { kind: 'screen_frame', sessionId: 's', mime: 'image/jpeg', bin: new Uint8Array(80 * 1024), ts: Date.now() } });
  const res = await postJson(api(origin, roomId, '/messages'), env);
  assert.equal(res.status, 413);
  assert.equal((await res.json()).maxBytes, 64 * 1024 - 8192);
});

test('live keys: hybrid-bound session keys sign host frames only', async (t) => {
  const { origin } = await startApp(t);
  const { owner, roomId, roomSecret } = await room(origin);
  const host = await member(origin, owner, roomId);
  const other = await member(origin, owner, roomId);
  const viewerWs = await connect(origin, roomId, owner);
  await settle();

  const { liveKey, body } = await wc.createLiveKey(host, roomId);
  assert.equal((await postJson(api(origin, roomId, '/live-keys'), body)).status, 201);

  const live = (payload: Record<string, unknown>, identity = host, type = 'term') =>
    wc.encryptAndSign({ roomId, roomSecret, identity, type, liveKey, bulk: true, payload: { ts: Date.now(), sessionId: 't', ...payload } });
  const env = await live({ kind: 'term_out', bin: new TextEncoder().encode('hello') });
  assert.equal(env.pqSignature, undefined, 'no ML-DSA signature on a live-key frame');
  assert.equal((await postJson(api(origin, roomId, '/messages'), env)).status, 201);

  // Viewers verify the binding themselves from the relay's record.
  const got = await viewerWs.waitFor((e) => e.event === 'term');
  const resolveKeys = async (kid: string) => (await fetch(api(origin, roomId, `/keys?kid=${kid}`)).then((r) => r.json())).keys[0];
  const auth = { 'X-Collar-Auth': await wc.authToken(owner, roomId) };
  const resolveLiveKey = async (pub: string) => (await fetch(api(origin, roomId, `/live-keys?pub=${pub}`), { headers: auth }).then((r) => r.json())).keys[0];
  const dec = await wc.verifyAndDecrypt({ roomId, roomSecret, envelope: got!.data, v2Room: true, resolveKeys, resolveLiveKey });
  assert.equal(new TextDecoder().decode(dec!.payload.bin), 'hello');
  assert.equal(dec!.senderFingerprint, host.kid);
  assert.equal(dec!.viaLiveKey, true);

  // Without the live-key resolver, or with a forged record, viewers refuse it.
  assert.equal(await wc.verifyAndDecrypt({ roomId, roomSecret, envelope: got!.data, v2Room: true, resolveKeys }), null);
  const forged = { ...(await resolveLiveKey(liveKey.pubKey)), expires: Date.now() + 60_000 };
  assert.equal(await wc.verifyAndDecrypt({ roomId, roomSecret, envelope: got!.data, v2Room: true, resolveKeys, resolveLiveKey: async () => forged }), null);

  // The relay refuses: unknown live keys, another member's kid, and non-live envelope types.
  const stranger = await wc.createLiveKey(host, roomId);
  const unregistered = await wc.encryptAndSign({ roomId, roomSecret, identity: host, type: 'term', liveKey: stranger.liveKey,
    payload: { kind: 'term_out', sessionId: 't', data: 'x', ts: Date.now() } });
  assert.equal((await postJson(api(origin, roomId, '/messages'), unregistered)).status, 403);
  const impersonate = { ...(await live({ kind: 'term_out', data: 'x' })), senderKid: other.kid };
  assert.equal((await postJson(api(origin, roomId, '/messages'), impersonate)).status, 403);
  const asChat = { ...(await live({ kind: 'term_out', data: 'x' })), type: 'msg' };
  assert.equal((await postJson(api(origin, roomId, '/messages'), asChat)).status, 403);

  // Clients refuse live keys for remote input, and the sender helper will not produce one.
  await assert.rejects(live({ kind: 'term_in', data: 'rm -rf ~\n' }));

  // Registration rules: members only, the statement must verify, the TTL is bounded.
  const outsider = await wc.generateIdentity({ v2: true });
  await postJson(api(origin, roomId, '/keys'), await wc.keyRegistrationBody(outsider, roomId));
  assert.equal((await postJson(api(origin, roomId, '/live-keys'), (await wc.createLiveKey(outsider, roomId)).body)).status, 403);
  const tampered = (await wc.createLiveKey(host, roomId)).body;
  assert.equal((await postJson(api(origin, roomId, '/live-keys'), { ...tampered, expires: tampered.expires + 1 })).status, 403);
  const tooLong = (await wc.createLiveKey(host, roomId, 25 * 60 * 60 * 1000)).body;
  assert.equal((await postJson(api(origin, roomId, '/live-keys'), tooLong)).status, 400);
  // A registered live key can never be re-bound to a different member.
  const steal = (await wc.createLiveKey(other, roomId)).body;
  assert.equal((await postJson(api(origin, roomId, '/live-keys'), { ...steal, livePub: liveKey.pubKey })).status, 403);

  // Only members may read live-key records.
  assert.equal((await fetch(api(origin, roomId, `/live-keys?pub=${liveKey.pubKey}`))).status, 403);
  viewerWs.ws.close();
});

test('web assets load from a content-versioned path that may be cached forever', async (t) => {
  const { origin } = await startApp(t);
  const html = await fetch(`${origin}/`).then((r) => r.text());
  const m = /src="\/v\/([0-9a-f]{10})\/app\.js"/.exec(html);
  assert.ok(m, 'index.html loads app.js from /v/<hash>/');
  const v = m![1];
  assert.match(html, new RegExp(`href="/v/${v}/styles\\.css"`));

  // The module graph follows the versioned path (app.js -> crypto.js -> vendor/mldsa.js, qr.js).
  for (const f of ['app.js', 'crypto.js', 'qr.js', 'vendor/mldsa.js', 'styles.css', 'favicon-32.png']) {
    const res = await fetch(`${origin}/v/${v}/${f}`);
    assert.equal(res.status, 200, f);
    assert.equal(res.headers.get('cache-control'), 'public, max-age=31536000, immutable', f);
  }
  // A stale hash still serves today's file, but never as cacheable.
  const stale = await fetch(`${origin}/v/0000000000/app.js`);
  assert.equal(stale.status, 200);
  assert.equal(stale.headers.get('cache-control'), 'no-cache');
  // The page template, the service worker, bundler sources and traversal never come from /v/.
  for (const f of ['index.html', 'sw.js', 'vendor-src/mldsa-entry.js', '../server/app.ts', '%2e%2e/package.json']) {
    assert.equal((await fetch(`${origin}/v/${v}/${f}`)).status, 404, f);
  }
  // The page itself is never cached; the agent client stays revalidated (its checksum is pinned).
  assert.match((await fetch(`${origin}/`)).headers.get('cache-control') || '', /no-store/);
  assert.equal((await fetch(`${origin}/collar.mjs`)).headers.get('cache-control'), 'no-cache');
  assert.match((await fetch(`${origin}/sw.js`)).headers.get('cache-control') || '', /no-store|no-cache/);
});
