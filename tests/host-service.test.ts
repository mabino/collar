import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { findHostAgent, launchHostAgent } from '../client/host-agent.mjs';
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

  const runCli = (args: string[], env = {}) =>
    new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
      execFile(
        process.execPath,
        [CLIENT_PATH, ...args],
        { env: { ...process.env, HOME: fakeHome, COLLAR_HOST_NO_ACTIVATE: '1', ...env } },
        (err, stdout, stderr) => {
          resolve({ code: err ? Number((err as any).code || 1) : 0, stdout, stderr });
        }
      );
    });

  // Refuses #pair= owner pairing links.
  const refused = await runCli(['install-host', `${origin}/r/${roomId}#pair=abc.def.ghi`, '--name', 'homelab']);
  assert.notEqual(refused.code, 0);
  assert.match(refused.stderr, /Refusing owner pairing link/);

  // Simulate a stopped Docker daemon, then a usable Podman. A forced engine
  // must fail before redeeming the invite, and auto must pin the working engine.
  const engines = path.join(fakeHome, 'engines');
  fs.mkdirSync(engines);
  for (const engine of ['apptainer', 'docker', 'podman']) {
    fs.writeFileSync(path.join(engines, engine), '#!/bin/sh\nexit ' + (engine === 'podman' ? 0 : 1), { mode: 0o755 });
  }
  const engineEnv = { PATH: engines + ':' + process.env.PATH };
  const failed = await runCli(['install-host', inviteLink, '--runtime', 'docker'], engineEnv);
  assert.notEqual(failed.code, 0);
  assert.ok(!failed.stderr.includes(roomSecret));
  const installed = await runCli([
    'install-host',
    inviteLink,
    '--name',
    'homelab',
    '--no-tmux',
    '--rw',
    '--osc-notify',
  ], engineEnv);
  assert.equal(installed.code, 0, installed.stderr);
  assert.match(installed.stdout, /Installed Collar terminal host "homelab"/);

  const expected = hostPaths(fakeHome, 'homelab', process.platform);
  assert.equal(fs.existsSync(expected.installScript), true);
  assert.equal(fs.existsSync(path.join(expected.stateDir, 'state.json')), true);
  assert.equal(fs.existsSync(expected.servicePath), true);
  const serviceText = fs.readFileSync(expected.servicePath, 'utf8');
  assert.match(serviceText, /--allow-term/);
  assert.match(serviceText, /--runtime[\s\S]*podman/);
  assert.match(serviceText, /--rw/);
  assert.match(serviceText, /--osc-notify/);

  // Verify the host actually redeemed the invite and became a room member.
  const accessRes = await fetch(`${origin}/api/rooms/${roomId}/access`, {
    headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) },
  });
  assert.equal(accessRes.status, 200);
  const access = await accessRes.json();
  assert.equal(access.members.length, 1);

  // Join a second identity without reusing the single-use host invite.
  const agentInvite = await wc.createInviteRequest(owner, roomId, 3600_000);
  const created = await fetch(`${origin}/api/rooms/${roomId}/invites`, {
    method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(agentInvite.body),
  });
  assert.equal(created.status, 201);
  const canonical = inviteLink.slice(0, inviteLink.lastIndexOf('.'));
  const agentUrl = canonical + '.' + agentInvite.token;
  const bin = path.join(fakeHome, 'bin');
  fs.mkdirSync(bin);
  const base = ['install-host', canonical, '--name', 'homelab', '--no-tmux', '--runtime', 'native'];
  // With no agent installed, the host must survive and the second invite must remain usable.
  fs.writeFileSync(path.join(bin, 'python3'), '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  const missing = await runCli([...base, '--agent', agentUrl], { PATH: bin });
  assert.equal(missing.code, 0, missing.stderr);
  assert.match(missing.stderr, /Host installed without an agent/);
  assert.ok(!fs.existsSync(path.join(expected.stateDir, 'agent')));
  fs.writeFileSync(path.join(bin, 'agy'), [
    '#!/bin/sh',
    'printf "%s\\n" "$@" > "$HOME/args"',
    'printf "%s" "$COLLAR_STATE_DIR" > "$HOME/agent-dir"',
    '"$COLLAR_NODE" "$COLLAR_CLIENT" say Ready',
  ].join('\n'), { mode: 0o755 });
  const extra = { PATH: bin + ':' + process.env.PATH };
  const invalid = await runCli([...base, '--agent', agentUrl.replace(roomId, 'wrongroom12345')], extra);
  assert.equal(invalid.code, 0);
  assert.match(invalid.stderr, /could not join or start/);
  assert.ok(!fs.existsSync(path.join(fakeHome, 'args')));
  const paired = await runCli([...base, '--agent', agentUrl], extra);
  assert.equal(paired.code, 0, paired.stderr);
  const agentDir = path.join(expected.stateDir, 'agent');
  assert.equal(fs.readFileSync(path.join(fakeHome, 'agent-dir'), 'utf8'), agentDir);
  const args = fs.readFileSync(path.join(fakeHome, 'args'), 'utf8');
  assert.match(args, /^--prompt-interactive/);
  assert.ok(!args.includes(roomSecret) && !args.includes(agentInvite.token));
  const agent = JSON.parse(fs.readFileSync(path.join(agentDir, 'state.json'), 'utf8'));
  const host = JSON.parse(fs.readFileSync(path.join(expected.stateDir, 'state.json'), 'utf8'));
  assert.notEqual(agent.identity.kid, host.identity.kid);
  assert.equal(agent.roomId, host.roomId);
  const pairedAccess = await fetch(`${origin}/api/rooms/${roomId}/access`, {
    headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) },
  });
  assert.equal((await pairedAccess.json()).members.length, 2);

  // Uninstall removes service file, state dir, contained install dir, and relinquishes membership.
  const removed = await runCli(['uninstall-host', '--name', 'homelab']);
  assert.equal(removed.code, 0, removed.stderr);
  assert.equal(fs.existsSync(expected.servicePath), false);
  assert.equal(fs.existsSync(expected.stateDir), false);
  assert.equal(fs.existsSync(expected.installDir), false);

  const accessAfter = await fetch(`${origin}/api/rooms/${roomId}/access`, {
    headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) },
  }).then((r) => r.json());
  assert.equal(accessAfter.members.length, 0);
});

test('install-host.sh serves with matching SHA-256, supports --dry-run, verifies checksums, and cleans up ~/.local/share/collar on final uninstall', async (t) => {
  const app: CollarApp = createApp({ dbPath: ':memory:' });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  const origin = `http://127.0.0.1:${port}`;
  t.after(() => app.close());

  // 1. Verify /install-host.sh, /install-host.sh.sha256, and index.html meta tag match.
  const scriptRes = await fetch(`${origin}/install-host.sh`);
  assert.equal(scriptRes.status, 200);
  const scriptText = await scriptRes.text();
  assert.doesNotMatch(scriptText, /\{\{CLIENT_SHA256\}\}/);
  const actualScriptHash = crypto.createHash('sha256').update(scriptText, 'utf8').digest('hex');

  const shaRes = await fetch(`${origin}/install-host.sh.sha256`);
  assert.equal(shaRes.status, 200);
  assert.equal((await shaRes.text()).trim(), `${actualScriptHash}  install-host.sh`);

  const htmlRes = await fetch(`${origin}/`);
  assert.equal(htmlRes.status, 200);
  const html = await htmlRes.text();
  assert.ok(html.includes(`name="collar-install-host-sha256" content="${actualScriptHash}"`));

  // 2. Build a tiny hermetic mock Node tarball containing a wrapper around process.execPath.
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'collar-bootstrap-'));
  t.after(() => fs.rmSync(workDir, { recursive: true, force: true }));
  const scriptPath = path.join(workDir, 'install-host.sh');
  fs.writeFileSync(scriptPath, scriptText, { mode: 0o755 });

  const mockPkgDir = path.join(workDir, 'node-v22.24.0-mock');
  fs.mkdirSync(path.join(mockPkgDir, 'bin'), { recursive: true });
  fs.writeFileSync(
    path.join(mockPkgDir, 'bin', 'node'),
    `#!/usr/bin/env sh\nif [ "\${1:-}" = "-v" ]; then echo "v22.24.0"; exit 0; fi\nexec "${process.execPath}" "$@"\n`,
    { mode: 0o755 }
  );
  const tarballPath = path.join(workDir, 'node-mock.tar.gz');
  await new Promise<void>((resolve, reject) => {
    execFile('tar', ['-czf', tarballPath, '-C', workDir, 'node-v22.24.0-mock'], (err) =>
      err ? reject(err) : resolve()
    );
  });
  const tarballBytes = fs.readFileSync(tarballPath);
  const tarballSha256 = crypto.createHash('sha256').update(tarballBytes).digest('hex');

  let tarballRequests = 0;
  const distServer = http.createServer((_req, res) => {
    tarballRequests += 1;
    res.writeHead(200, { 'Content-Type': 'application/gzip' });
    res.end(tarballBytes);
  });
  await new Promise<void>((resolve) => distServer.listen(0, '127.0.0.1', resolve));
  const distPort = (distServer.address() as AddressInfo).port;
  t.after(() => new Promise<void>((resolve) => distServer.close(() => resolve())));
  const tarballUrl = `http://127.0.0.1:${distPort}/node-mock.tar.gz`;

  // Create an open room to join two host slugs cleanly.
  const owner = await wc.generateIdentity({ v2: true });
  const createRes = await fetch(`${origin}/api/rooms`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ownerPubKey: owner.pubKey, ownerPqPub: owner.pqPub, accessMode: 'open' }),
  });
  assert.equal(createRes.status, 201);
  const { id: roomId } = await createRes.json();
  const roomUrl = `${origin}/r/${roomId}#${wc.randomB64u(32)}.${owner.kid}`;

  const fakeHome = path.join(workDir, 'home');
  fs.mkdirSync(fakeHome, { recursive: true });
  const runSh = (args: string[], extraEnv: Record<string, string> = {}) =>
    new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
      execFile(
        'sh',
        [scriptPath, ...args],
        {
          env: {
            ...process.env,
            HOME: fakeHome,
            COLLAR_HOST_NO_ACTIVATE: '1',
            COLLAR_NODE_TARBALL_URL: tarballUrl,
            COLLAR_NODE_SHA256: tarballSha256,
            ...extraEnv,
          },
        },
        (err, stdout, stderr) => {
          resolve({ code: err ? Number((err as any).code || 1) : 0, stdout, stderr });
        }
      );
    });

  // A source checkout has no embedded digest. Refuse before any download or write.
  fs.copyFileSync('client/install-host.sh', scriptPath);
  const source = await runSh(['--dry-run', roomUrl]);
  assert.notEqual(source.code, 0);
  assert.match(source.stderr, /COLLAR_CLIENT_SHA256/);
  for (const pin of ['', 'x'.repeat(64), '123']) {
    const missing = await runSh(['--dry-run', roomUrl], { COLLAR_CLIENT_SHA256: pin });
    assert.notEqual(missing.code, 0);
    assert.match(missing.stderr, /COLLAR_CLIENT_SHA256/);
  }
  const pinned = await runSh(['--dry-run', roomUrl], { COLLAR_CLIENT_SHA256: 'a'.repeat(64) });
  assert.equal(pinned.code, 0, pinned.stderr);
  assert.equal(tarballRequests, 0);
  fs.writeFileSync(scriptPath, scriptText);

  // 3. --dry-run exits 0 and writes nothing to fakeHome.
  const dry = await runSh(['--dry-run', roomUrl, '--name', 'alpha', '--no-tmux']);
  assert.equal(dry.code, 0, dry.stderr);
  assert.match(dry.stdout, /\[dry-run\]/);
  assert.equal(fs.readdirSync(fakeHome).length, 0);

  // 4. Checksum mismatch rejects the Node tarball without writing ~/.local/share/collar/node.
  const bad = await runSh([roomUrl, '--runtime', 'native', '--name', 'alpha', '--no-tmux'], {
    COLLAR_NODE_SHA256: '0'.repeat(64),
  });
  assert.notEqual(bad.code, 0);
  assert.match(bad.stderr, /checksum mismatch/i);
  assert.equal(fs.existsSync(path.join(fakeHome, '.local', 'share', 'collar', 'node')), false);

  // A valid but mismatched independent pin must prevent client installation.
  const mismatch = await runSh([roomUrl], { COLLAR_CLIENT_SHA256: '0'.repeat(64), COLLAR_NODE_BIN: process.execPath });
  assert.notEqual(mismatch.code, 0);
  assert.match(mismatch.stderr, /collar.mjs checksum mismatch/);
  assert.equal(fs.existsSync(path.join(fakeHome, '.local', 'share', 'collar', 'collar.mjs')), false);

  // 5. Real hermetic install #1: downloads mock Node + collar.mjs, installs service pointing to private Node.
  tarballRequests = 0;
  const run1 = await runSh([roomUrl, '--runtime', 'native', '--name', 'alpha', '--no-tmux', '--rw']);
  assert.equal(run1.code, 0, run1.stderr);
  assert.equal(tarballRequests, 1);

  const alpha = hostPaths(fakeHome, 'alpha', process.platform);
  const privateNode = path.join(alpha.runtimeDir, 'bin', 'node');
  assert.equal(fs.existsSync(privateNode), true);
  assert.equal(fs.existsSync(alpha.installScript), true);
  assert.equal(fs.existsSync(alpha.servicePath), true);
  assert.ok(fs.readFileSync(alpha.servicePath, 'utf8').includes(alpha.installScript));

  // 6. Idempotent install #2 for a second host ("beta"): reuses cached private Node (0 extra tarball downloads).
  const run2 = await runSh([roomUrl, '--runtime', 'native', '--name', 'beta', '--no-tmux']);
  assert.equal(run2.code, 0, run2.stderr);
  assert.equal(tarballRequests, 1);
  const beta = hostPaths(fakeHome, 'beta', process.platform);
  assert.equal(fs.existsSync(beta.servicePath), true);

  // 7. Uninstalling "alpha" keeps ~/.local/share/collar/node alive because "beta" still exists.
  const runPrivateNode = (args: string[]) =>
    new Promise<{ code: number; stdout: string; stderr: string }>((resolve) => {
      execFile(
        privateNode,
        [alpha.installScript, ...args],
        { env: { ...process.env, HOME: fakeHome, COLLAR_HOST_NO_ACTIVATE: '1' } },
        (err, stdout, stderr) => {
          resolve({ code: err ? Number((err as any).code || 1) : 0, stdout, stderr });
        }
      );
    });

  const rmAlpha = await runPrivateNode(['uninstall-host', '--name', 'alpha']);
  assert.equal(rmAlpha.code, 0, rmAlpha.stderr);
  assert.equal(fs.existsSync(alpha.servicePath), false);
  assert.equal(fs.existsSync(alpha.stateDir), false);
  assert.equal(fs.existsSync(privateNode), true, 'private Node stays while another host remains');

  // 8. Uninstalling the final host ("beta") wipes ~/.local/share/collar completely.
  const rmBeta = await runPrivateNode(['uninstall-host', '--name', 'beta']);
  assert.equal(rmBeta.code, 0, rmBeta.stderr);
  assert.equal(fs.existsSync(beta.servicePath), false);
  assert.equal(fs.existsSync(beta.installDir), false, '~/.local/share/collar removed cleanly when last host uninstalls');
});

// Regression test: openModal() previously returned undefined, causing showConnectTerminalHostDialog()
// to throw on modal.querySelector(...) before populating #host-install-cmd or wiring #host-copy-cmd.
test('web/app.js openModal returns its backdrop element for modal callers', () => {
  const appJs = fs.readFileSync(path.resolve(import.meta.dirname, '../web/app.js'), 'utf8');
  const m = /function openModal\(title, bodyHtml\)\s*\{([\s\S]*?)\n  \}/.exec(appJs);
  assert.ok(m, 'openModal definition found in web/app.js');
  assert.match(m![1], /\breturn\s+backdrop\s*;/, 'openModal must return backdrop so callers can query modal elements');
});

test('host agent prioritizes executable CLIs and launches a new tmux window without typing into existing panes', async t => {
  const bin = fs.mkdtempSync(path.join(os.tmpdir(), 'collar agent '));
  t.after(() => fs.rmSync(bin, { recursive: true, force: true }));
  assert.equal(findHostAgent(bin), null);
  const host = { slug: 'lab', tmux: 'my session', nodePath: '/node', installScript: '/collar.mjs' };
  for (const name of ['opencode', 'codex', 'claude', 'agy']) {
    fs.writeFileSync(path.join(bin, name), '', { mode: 0o755 });
    const agent = findHostAgent(bin)!;
    assert.equal(agent.name, name);
    assert.equal(agent.args.length, ['agy', 'opencode'].includes(name) ? 2 : 1);
    if (name === 'opencode') assert.equal(agent.args[0], '--prompt');
    const calls: string[][] = [];
    await launchHostAgent(agent, host, '/isolated/state', async (cmd: string, args: string[]) => {
      assert.equal(cmd, 'tmux');
      calls.push(args);
      return { stdout: 'shell\n' };
    });
    assert.equal(calls[1][0], 'new-window');
    assert.ok(calls[1].includes('COLLAR_STATE_DIR=/isolated/state'));
    assert.ok(calls[1].includes(path.join(bin, name)));
    assert.ok(!calls.flat().includes('send-keys'));
  }
});

// Missing build metadata must never yield an unchecked download or consume an invite.
test('web setup requires pinned downloads before generating commands', () => {
  const source = fs.readFileSync('web/app.js', 'utf8');
  const host = source.slice(source.indexOf('async function showConnectTerminalHostDialog'));
  const onboarding = source.slice(source.indexOf('function renderOnboardingCard'));
  assert.ok(host.includes('if (!INSTALL_HOST_SHA256 || !CLIENT_SHA256)'));
  assert.ok(host.indexOf('if (!INSTALL_HOST_SHA256') < host.indexOf('await createInvite('));
  assert.ok(onboarding.includes('if (!CLIENT_SHA256)'));
  assert.doesNotMatch(source, /if \(!CLIENT_SHA256\) return fetchCmd/);
});
