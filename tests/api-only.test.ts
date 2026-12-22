import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { once } from 'node:events';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';
import { createApp, type CollarAppOptions } from '../server/app.js';
import * as webCrypto from '../web/crypto.js';

async function startApp(t: test.TestContext, options: CollarAppOptions = {}) {
  const app = createApp({ dbPath: ':memory:', ...options });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  t.after(() => app.close());
  return { port, origin: `http://127.0.0.1:${port}` };
}

// fetch() normalizes dot segments before sending. Send raw paths to exercise the server's parser.
function get(port: number, path: string): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    http
      .get({ host: '127.0.0.1', port, path }, (res) => {
        let body = '';
        res.on('data', (chunk) => (body += chunk));
        res.on('end', () => resolve({ status: res.statusCode ?? 0, body }));
      })
      .on('error', reject);
  });
}

const CLIENT_PATHS = [
  '/',
  '/r/AAAAAAAAAAAAAAAA',
  '/manifest.webmanifest',
  '/sw.js',
  '/app.js',
  '/crypto.js',
  '/v/0123456789/app.js',
  '/vendor/xterm/xterm.js',
  '/collar.mjs',
  '/collar.mjs.sha256',
  '/install-host.sh',
  '/install-host.sh.sha256',
  '/agents.md',
];

// A relay host that delivers client code can read room secrets from the page. API-only mode must
// withhold every client path, including dot-segment spellings that normalize out of /api/.
test('API-only mode serves no client code', async (t) => {
  const { port } = await startApp(t, { apiOnly: true });
  const escapes = ['/api/../collar.mjs', '/api/%2e%2e/install-host.sh', '/api/./../app.js', '/api/..%2fcollar.mjs'];
  for (const path of [...CLIENT_PATHS, ...escapes]) {
    const res = await get(port, path);
    assert.equal(res.status, 404, path);
    assert.ok(!res.body.includes('<html') && !res.body.includes('#!/'), path);
  }
});

test('API-only mode keeps health, the API and WebSockets working', async (t) => {
  const { port, origin } = await startApp(t, { apiOnly: true });
  assert.deepEqual(JSON.parse((await get(port, '/health')).body), { ok: true });
  assert.equal((await get(port, '/api/config')).status, 200);
  const owner = await webCrypto.generateEd25519Identity();
  const created = await fetch(`${origin}/api/rooms`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ownerPubKey: owner.pubKey }),
  });
  assert.equal(created.status, 201);
  const { id } = (await created.json()) as { id: string };
  assert.equal((await get(port, `/api/rooms/${id}`)).status, 200);
  const ws = new WebSocket(`${origin.replace('http', 'ws')}/ws?room=${id}`);
  await once(ws, 'open');
  ws.close();
  await once(ws, 'close');
});

// The default must keep serving the client so existing deployments are unchanged.
test('the client stays available unless API-only mode is enabled', async (t) => {
  const { port } = await startApp(t);
  for (const path of ['/', '/collar.mjs', '/install-host.sh', '/manifest.webmanifest']) {
    assert.equal((await get(port, path)).status, 200, path);
  }
});

test('API_ONLY is read from the environment and rejects invalid values', async (t) => {
  const saved = process.env.API_ONLY;
  t.after(() => {
    if (saved === undefined) delete process.env.API_ONLY;
    else process.env.API_ONLY = saved;
  });
  process.env.API_ONLY = 'true';
  const { port } = await startApp(t);
  assert.equal((await get(port, '/')).status, 404);
  process.env.API_ONLY = 'sometimes';
  assert.throws(() => createApp({ dbPath: ':memory:' }), /API_ONLY must be/);
});
