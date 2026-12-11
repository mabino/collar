import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { createApp, type CollarApp } from '../server/app.js';
import * as wc from '../web/crypto.js';
import {
  buildHostArgs,
  hostPaths,
  renderLaunchdPlist,
  renderSystemdUnit,
  sanitizeHostSlug,
  validateTmuxSession,
} from '../client/host-service.mjs';

const CLIENT_PATH = path.resolve(import.meta.dirname, '../client/collar.mjs');

test('host-service sanitizes slugs, validates tmux targets, and renders systemd & launchd units safely', () => {
  assert.equal(sanitizeHostSlug('..My Homelab / 01!!'), 'My-Homelab-01');
  assert.equal(sanitizeHostSlug('---'), 'host');
  assert.equal(validateTmuxSession('homelab'), 'homelab');
  assert.equal(validateTmuxSession('-bad'), null);
  assert.equal(validateTmuxSession('bad\nname'), null);

  const args = buildHostArgs({ rw: true, tmux: 'homelab', oscNotify: true });
  assert.deepEqual(args, ['host', '--allow-term', '--rw', '--tmux', 'homelab', '--osc-notify']);

  const unit = renderSystemdUnit({
    slug: 'homelab',
    nodePath: '/usr/bin/node',
    scriptPath: '/home/u%1/.local/bin/collar.mjs',
    stateDir: '/home/u%1/.collar/hosts/homelab',
    hostArgs: args,
  });
  assert.match(unit, /KillMode=process/);
  assert.match(unit, /Restart=always/);
  assert.match(unit, /Environment="COLLAR_STATE_DIR=\/home\/u%%1\/\.collar\/hosts\/homelab"/);
  assert.match(unit, /ExecStart="\/usr\/bin\/node" "\/home\/u%%1\/\.local\/bin\/collar\.mjs" "host" "--allow-term" "--rw" "--tmux" "homelab" "--osc-notify"/);
  assert.throws(() =>
    renderSystemdUnit({
      slug: 'homelab',
      nodePath: '/usr/bin/node',
      scriptPath: '/bad\npath',
      stateDir: '/tmp/s',
      hostArgs: ['host'],
    })
  );

  const plist = renderLaunchdPlist({
    label: 'com.collar.host.lab',
    nodePath: '/opt/homebrew/bin/node',
    scriptPath: '/Users/a&b/.local/bin/collar.mjs',
    stateDir: '/Users/a&b/.collar/hosts/lab',
    hostArgs: ['host', '--allow-term'],
    logPath: '/Users/a&b/Library/Logs/collar-host-lab.log',
  });
  assert.match(plist, /<string>com\.collar\.host\.lab<\/string>/);
  assert.match(plist, /<string>\/Users\/a&amp;b\/\.local\/bin\/collar\.mjs<\/string>/);
  assert.match(plist, /<key>KeepAlive<\/key>\s*<true\/>/);
});

test('collar.mjs install-host and uninstall-host end-to-end against invite-only v2 room', async (t) => {
  const app: CollarApp = createApp({ dbPath: ':memory:' });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  const origin = `http://127.0.0.1:${port}`;
  t.after(() => app.close());

  const fakeHome = fs.mkdtempSync(path.join(os.tmpdir(), 'collar-host-install-'));
  t.after(() => fs.rmSync(fakeHome, { recursive: true, force: true }));

  const owner = await wc.generateIdentity({ v2: true });
  const createRes = await fetch(`${origin}/api/rooms`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ownerPubKey: owner.pubKey, ownerPqPub: owner.pqPub, accessMode: 'invite' }),
  });
  assert.equal(createRes.status, 201);
  const { id: roomId } = await createRes.json();
  const roomSecret = wc.randomB64u(32);

  const inv = await wc.createInviteRequest(owner, roomId, 3600_000);
  const invRes = await fetch(`${origin}/api/rooms/${roomId}/invites`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(inv.body),
  });
  assert.equal(invRes.status, 201);
  const inviteLink = `${origin}/r/${roomId}#${roomSecret}.${owner.kid}.${inv.token}`;

  const runCli = (args: string[]) =>
    new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
      execFile(
        process.execPath,
        [CLIENT_PATH, ...args],
        { env: { ...process.env, HOME: fakeHome, COLLAR_HOST_NO_ACTIVATE: '1' } },
        (err, stdout, stderr) => {
          resolve({ code: err ? Number((err as any).code || 1) : 0, stdout, stderr });
        }
      );
    });

  // Refuses #pair= owner pairing links.
  const refused = await runCli(['install-host', `${origin}/r/${roomId}#pair=abc.def.ghi`, '--name', 'homelab']);
  assert.notEqual(refused.code, 0);
  assert.match(refused.stderr, /Refusing owner pairing link/);

  // Install into isolated fakeHome with --no-tmux (so test works regardless of whether tmux is installed).
  const installed = await runCli([
    'install-host',
    inviteLink,
    '--name',
    'homelab',
    '--no-tmux',
    '--rw',
    '--osc-notify',
  ]);
  assert.equal(installed.code, 0, installed.stderr);
  assert.match(installed.stdout, /Installed Collar terminal host "homelab"/);

  const expected = hostPaths(fakeHome, 'homelab', process.platform);
  assert.equal(fs.existsSync(expected.installScript), true);
  assert.equal(fs.existsSync(path.join(expected.stateDir, 'state.json')), true);
  assert.equal(fs.existsSync(expected.servicePath), true);
  const serviceText = fs.readFileSync(expected.servicePath, 'utf8');
  assert.match(serviceText, /--allow-term/);
  assert.match(serviceText, /--rw/);
  assert.match(serviceText, /--osc-notify/);

  // Verify the host actually redeemed the invite and became a room member.
  const accessRes = await fetch(`${origin}/api/rooms/${roomId}/access`, {
    headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) },
  });
  assert.equal(accessRes.status, 200);
  const access = await accessRes.json();
  assert.equal(access.members.length, 1);

  // Uninstall removes service file, state dir, and relinquishes membership.
  const removed = await runCli(['uninstall-host', '--name', 'homelab']);
  assert.equal(removed.code, 0, removed.stderr);
  assert.equal(fs.existsSync(expected.servicePath), false);
  assert.equal(fs.existsSync(expected.stateDir), false);

  const accessAfter = await fetch(`${origin}/api/rooms/${roomId}/access`, {
    headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) },
  }).then((r) => r.json());
  assert.equal(accessAfter.members.length, 0);
});

// Regression test: openModal() previously returned undefined, causing showConnectTerminalHostDialog()
// to throw on modal.querySelector(...) before populating #host-install-cmd or wiring #host-copy-cmd.
test('web/app.js openModal returns its backdrop element for modal callers', () => {
  const appJs = fs.readFileSync(path.resolve(import.meta.dirname, '../web/app.js'), 'utf8');
  const m = /function openModal\(title, bodyHtml\)\s*\{([\s\S]*?)\n  \}/.exec(appJs);
  assert.ok(m, 'openModal definition found in web/app.js');
  assert.match(m![1], /\breturn\s+backdrop\s*;/, 'openModal must return backdrop so callers can query modal elements');
});
