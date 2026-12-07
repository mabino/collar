import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFile, spawn } from 'node:child_process';
import type { AddressInfo } from 'node:net';
import { WebSocket } from 'ws';
import { createApp, type CollarApp } from '../server/app.js';
import * as wc from '../web/crypto.js';
import {
  createLeaderTracker,
  createOscAlertTracker,
  createOscScanner,
  createSyncRateLimiter,
  detectStatelessQueries,
  isTerminalQueryReply,
  trimScrollback,
} from '../client/term-protocol.mjs';

const CLIENT_PATH = path.resolve(import.meta.dirname, '../client/collar.mjs');

test('trimScrollback preserves UTF-8 code points and skips split CSI/OSC sequences', () => {
  // Multi-byte UTF-8: '😀' is 4 bytes (F0 9F 98 80)
  const emojiBuf = Buffer.from('abc😀def', 'utf8');
  const trimmedUtf8 = trimScrollback(emojiBuf, 5); // lands mid-emoji
  assert.equal(trimmedUtf8.toString('utf8'), 'def');

  // Split CSI sequence: "\x1b[38;5;196mhello"
  const csiBuf = Buffer.from('0123456789\x1b[38;5;196mhello', 'utf8');
  // Limit 10 bytes lands inside "5;196mhello" -> should skip to "hello"
  const trimmedCsi = trimScrollback(csiBuf, 10);
  assert.equal(trimmedCsi.toString('utf8'), 'hello');

  // Split OSC sequence: "\x1b]0;window title\x07ok"
  const oscBuf = Buffer.from('prefix\x1b]0;window title\x07ok', 'utf8');
  const trimmedOsc = trimScrollback(oscBuf, 8);
  assert.equal(trimmedOsc.toString('utf8'), 'ok');

  // Under limit returns untouched
  const small = Buffer.from('hi', 'utf8');
  assert.equal(trimScrollback(small, 32).toString('utf8'), 'hi');
});

test('isTerminalQueryReply matches automatic terminal probes without false positives on user keys', () => {
  assert.equal(isTerminalQueryReply('\x1b[?62;22c'), true);
  assert.equal(isTerminalQueryReply('\x1b[>0;10;1c'), true);
  assert.equal(isTerminalQueryReply('\x1b[12;34R'), true);
  assert.equal(isTerminalQueryReply('\x1b[0n'), true);
  assert.equal(isTerminalQueryReply('\x1b[?2004;2$y'), true);
  assert.equal(isTerminalQueryReply('\x1bP>|xterm.js(6.0.0)\x1b\\'), true);
  assert.equal(isTerminalQueryReply('\x1b]11;rgb:0202/0606/1717\x07'), true);
  assert.equal(isTerminalQueryReply('\x1b[?62;22c\x1b[1;1R'), true);

  // Normal typing, arrows, control keys must NOT match
  assert.equal(isTerminalQueryReply('ls -la\r'), false);
  assert.equal(isTerminalQueryReply('\x1b[A'), false);
  assert.equal(isTerminalQueryReply('\x03'), false);
  assert.equal(isTerminalQueryReply(''), false);
  assert.equal(isTerminalQueryReply('hello \x1b[?62;22c'), false);
});

test('detectStatelessQueries answers DA1, DA2, and DSR 5n', () => {
  const replies = detectStatelessQueries(Buffer.from('boot\x1b[c\x1b[>0c\x1b[5nready', 'ascii'));
  assert.deepEqual(
    replies.map((b) => b.toString('ascii')),
    ['\x1b[?62;22c', '\x1b[>0;10;1c', '\x1b[0n']
  );
  assert.deepEqual(detectStatelessQueries(Buffer.from('\x1b[6nplain text', 'ascii')), []);
});

test('leader tracker prevents passive resize thrashing and gates automatic query input', () => {
  const tracker = createLeaderTracker({ initialCols: 100, initialRows: 30, idleTimeoutMs: 30_000 });
  const t0 = 1_000_000;

  // First passive viewer claims leadership since nobody leads yet.
  const r1 = tracker.onResize({ senderId: 'opA', viewerId: 'laptop', cols: 120, rows: 40, claim: false, now: t0 });
  assert.equal(r1.changed, true);
  assert.equal(r1.leader, 'laptop');
  assert.equal(r1.cols, 120);
  assert.equal(r1.rows, 40);

  // Another operator spoofing opA's viewerId cannot inject auto input or release opA's focus.
  const spoofAuto = tracker.onInput({ senderId: 'opB', viewerId: 'laptop', auto: true, now: t0 + 500 });
  assert.equal(spoofAuto.accept, false);
  tracker.onFocus({ senderId: 'opB', viewerId: 'laptop', focused: false, now: t0 + 600 });
  assert.equal(tracker.hasActiveLeader(t0 + 700), true);

  // Second passive viewer (phone) records preference without stealing size.
  const r2 = tracker.onResize({ senderId: 'opB', viewerId: 'phone', cols: 50, rows: 24, claim: false, now: t0 + 1000 });
  assert.equal(r2.changed, false);
  assert.equal(r2.leader, 'laptop');
  assert.equal(r2.cols, 120);

  // Automatic query reply from non-leader is dropped and never steals leadership.
  const aPhone = tracker.onInput({ senderId: 'opB', viewerId: 'phone', auto: true, now: t0 + 1500 });
  assert.equal(aPhone.accept, false);
  assert.equal(aPhone.leader, 'laptop');

  // Automatic query reply from active leader (matching senderId + viewerId) is accepted.
  const aLaptop = tracker.onInput({ senderId: 'opA', viewerId: 'laptop', auto: true, now: t0 + 1600 });
  assert.equal(aLaptop.accept, true);

  // Human input from phone claims leadership and applies phone's preferred grid.
  const hPhone = tracker.onInput({ senderId: 'opB', viewerId: 'phone', auto: false, now: t0 + 2000 });
  assert.equal(hPhone.accept, true);
  assert.equal(hPhone.changed, true);
  assert.equal(hPhone.leader, 'phone');
  assert.equal(hPhone.cols, 50);
  assert.equal(hPhone.rows, 24);

  // Focus release lets another viewer take over passively.
  tracker.onFocus({ senderId: 'opB', viewerId: 'phone', focused: false, now: t0 + 2500 });
  const r3 = tracker.onResize({ senderId: 'opA', viewerId: 'laptop', cols: 130, rows: 42, claim: false, now: t0 + 2600 });
  assert.equal(r3.changed, true);
  assert.equal(r3.leader, 'laptop');
  assert.equal(r3.cols, 130);
});

test('sync rate limiter blocks per-sender and global term_sync floods', () => {
  const lim = createSyncRateLimiter({ perSenderMs: 1000, globalWindowMs: 1000, maxGlobal: 2 });
  assert.equal(lim.allow('guest-1', 1000), true);
  assert.equal(lim.allow('guest-1', 1200), false); // per-sender cooldown
  assert.equal(lim.allow('guest-2', 1300), true);
  assert.equal(lim.allow('guest-3', 1400), false); // global cap reached (2 in 1s)
  assert.equal(lim.allow('guest-1', 2100), true);  // window cleared
});

test('OSC scanner parses OSC 7501, OSC 9, and OSC 777 across split chunks and tracks alerts', () => {
  const scanner = createOscScanner();
  const titleB64 = Buffer.from('Claude\x1b[31mCode', 'utf8').toString('base64');
  const msgB64 = Buffer.from('Approve\nrm -rf /tmp/x', 'utf8').toString('base64');
  const seq = `out\x1b]7501;state=blocked:kind=permission:progress=50:app=claude:title=${titleB64}:msg=${msgB64}\x1b\\tail`;

  // Feed 3 bytes at a time to exercise arbitrary chunk boundaries.
  const events: any[] = [];
  for (let i = 0; i < seq.length; i += 3) {
    events.push(...scanner.feed(Buffer.from(seq.slice(i, i + 3), 'utf8')));
  }
  assert.equal(events.length, 1);
  assert.equal(events[0].type, 'status');
  assert.equal(events[0].state, 'blocked');
  assert.equal(events[0].kind, 'permission');
  assert.equal(events[0].progress, 50);
  assert.equal(events[0].app, 'claude');
  assert.equal(events[0].title, 'Claude[31mCode');
  assert.equal(events[0].msg, 'Approve rm -rf /tmp/x');

  // OSC 9 progress codes (9;4;...) are ignored, plain OSC 9 and OSC 777 are parsed.
  const misc = scanner.feed(
    Buffer.from('\x1b]9;4;1;50\x07\x1b]9;Build complete\x07\x1b]777;notify;Codex;Tests failed\x1b\\', 'utf8')
  );
  assert.equal(misc.length, 2);
  assert.deepEqual(misc[0], { type: 'notify', title: '', msg: 'Build complete' });
  assert.deepEqual(misc[1], { type: 'notify', title: 'Codex', msg: 'Tests failed' });

  // Alert tracker deduplicates within per-key AND global cooldown, prefixes [terminal], and ignores child records.
  const tracker = createOscAlertTracker({ cooldownMs: 5000, globalCooldownMs: 15_000 });
  const child = tracker.apply({ type: 'status', id: 'child-1', state: 'blocked', title: '', msg: '' }, 1000);
  assert.equal(child.statusChanged, false);
  assert.equal(tracker.current(), null);

  const first = tracker.apply(events[0], 1000);
  assert.equal(first.statusChanged, true);
  assert.ok(first.alertText?.startsWith('[terminal]'));
  assert.ok(first.alertText?.includes('permission'));

  const dup = tracker.apply(events[0], 2000);
  assert.equal(dup.alertText, null);

  // Different alert text still respects global push cooldown so untrusted stdout cannot flood pushes.
  const varied = tracker.apply({ type: 'notify', title: 'Other', msg: 'Different text' }, 4000);
  assert.equal(varied.alertText, null);

  // After global cooldown elapses, new alert is allowed.
  const later = tracker.apply({ type: 'notify', title: 'Other', msg: 'After cooldown' }, 17_000);
  assert.ok(later.alertText?.includes('After cooldown'));

  const cleared = tracker.apply({ type: 'status', id: '', state: 'clear' }, 18_000);
  assert.equal(cleared.statusChanged, true);
  assert.equal(tracker.current(), null);
});

test('collar.mjs term end-to-end: seq ordering, targeted sync snapshot, leader gating, and opt-in OSC push', async (t) => {
  const app: CollarApp = createApp({ dbPath: ':memory:' });
  await new Promise<void>((resolve) => app.server.listen(0, '127.0.0.1', resolve));
  const { port } = app.server.address() as AddressInfo;
  const origin = `http://127.0.0.1:${port}`;
  t.after(() => app.close());

  const stateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'collar-term-proto-'));
  t.after(() => fs.rmSync(stateDir, { recursive: true, force: true }));

  const owner = await wc.generateIdentity({ v2: true });
  const createRes = await fetch(`${origin}/api/rooms`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ownerPubKey: owner.pubKey, ownerPqPub: owner.pqPub, accessMode: 'open' }),
  });
  assert.equal(createRes.status, 201);
  const { id: roomId } = await createRes.json();
  const roomSecret = wc.randomB64u(32);
  const roomUrl = `${origin}/r/${roomId}#${roomSecret}.${owner.kid}`;

  // Join the agent CLI
  await new Promise<void>((resolve, reject) => {
    execFile(
      process.execPath,
      [CLIENT_PATH, 'join', roomUrl, '--name', 'ProtoAgent'],
      { env: { ...process.env, COLLAR_STATE_DIR: stateDir } },
      (err) => (err ? reject(err) : resolve())
    );
  });

  // Connect owner WebSocket watching `term`
  const auth = await wc.authToken(owner, roomId);
  const ws = new WebSocket(`${origin.replace('http', 'ws')}/ws?room=${roomId}&auth=${encodeURIComponent(auth)}&livesub=1`);
  const termPayloads: any[] = [];
  const statusMessages: { notify: boolean; text: string }[] = [];

  const resolveKeys = async (kid: string) => {
    const res = await fetch(`${origin}/api/rooms/${roomId}/keys?kid=${kid}`);
    const j = await res.json();
    return j.keys?.[0] ?? null;
  };
  const resolveLiveKey = async (pub: string) => {
    const res = await fetch(`${origin}/api/rooms/${roomId}/live-keys?pub=${pub}`, {
      headers: { 'X-Collar-Auth': await wc.authToken(owner, roomId) },
    });
    const j = await res.json();
    return j.keys?.[0] ?? null;
  };

  ws.on('message', async (raw) => {
    const frame = JSON.parse(raw.toString());
    if (frame.event === 'term' || frame.event === 'message') {
      const dec = await wc.verifyAndDecrypt({
        roomId,
        roomSecret,
        envelope: frame.data,
        v2Room: true,
        resolveKeys,
        resolveLiveKey,
      });
      if (!dec) return;
      if (frame.event === 'term') termPayloads.push(dec.payload);
      if (frame.event === 'message' && dec.payload.kind === 'status') {
        statusMessages.push({ notify: Boolean(frame.data.notify), text: String(dec.payload.text || '') });
      }
    }
  });
  await new Promise<void>((resolve, reject) => {
    ws.once('open', () => resolve());
    ws.once('error', reject);
  });
  t.after(() => ws.close());
  ws.send(JSON.stringify({ action: 'live', types: ['term'] }));

  const waitFor = async <T>(fn: () => T | undefined, ms = 6000): Promise<T> => {
    const deadline = Date.now() + ms;
    while (Date.now() < deadline) {
      const v = fn();
      if (v !== undefined) return v;
      await new Promise((r) => setTimeout(r, 30));
    }
    throw new Error('Timed out waiting for condition');
  };

  // Start `collar.mjs term --headless --rw` WITHOUT `--osc-notify` first to verify push stays opt-in.
  const pyCmd =
    "python3 -c 'import sys,time; sys.stdout.write(\"HELLO_PROTO\\n\" + chr(27) + \"]7501;state=blocked:kind=permission:title=Q2xhdWRl:msg=T0s=\" + chr(27) + chr(92)); sys.stdout.flush(); time.sleep(8)'";
  const termProc = spawn(process.execPath, [CLIENT_PATH, 'term', '--headless', '--rw', '--cmd', pyCmd], {
    env: { ...process.env, COLLAR_STATE_DIR: stateDir },
    stdio: 'ignore',
  });
  t.after(() => termProc.kill('SIGTERM'));

  const started = await waitFor(() => termPayloads.find((p) => p.kind === 'term_start'));
  const sid = started.sessionId as string;

  // Verify term_out carries monotonic seq and outputs HELLO_PROTO
  const outFrame = await waitFor(() =>
    termPayloads.find((p) => {
      if (p.kind !== 'term_out' || p.sessionId !== sid) return false;
      const bytes = p.bin ? Buffer.from(p.bin) : Buffer.from(p.data || '', 'base64');
      return bytes.toString('utf8').includes('HELLO_PROTO');
    })
  );
  assert.equal(typeof outFrame.seq, 'number');
  assert.ok(outFrame.seq >= 1);

  // Verify OSC 7501 updated term_state.agentStatus, while opt-in push stayed silent (no notify: true status)
  const statusState = await waitFor(() =>
    termPayloads.find((p) => p.kind === 'term_state' && p.sessionId === sid && p.agentStatus?.state === 'blocked')
  );
  assert.equal(statusState.agentStatus.kind, 'permission');
  assert.equal(statusState.agentStatus.title, 'Claude');
  assert.equal(statusMessages.some((m) => m.notify), false, 'OSC push must remain opt-in by default');

  // Send targeted term_sync with viewerId + syncId and verify snapshot echoes both
  const syncEnv = await wc.encryptAndSign({
    roomId,
    roomSecret,
    identity: owner,
    type: 'term',
    payload: { kind: 'term_sync', sessionId: sid, viewerId: 'viewer-abc', syncId: 'sync-xyz', reason: 'open', ts: Date.now() },
  });
  ws.send(JSON.stringify({ action: 'send', envelope: syncEnv }));

  const snap = await waitFor(() =>
    termPayloads.find(
      (p) =>
        p.kind === 'term_out' &&
        p.sessionId === sid &&
        p.snapshot === true &&
        p.targetViewer === 'viewer-abc' &&
        p.syncId === 'sync-xyz'
    )
  );
  assert.equal(typeof snap.seq, 'number');
  assert.equal(snap.cols, 100);
  assert.equal(snap.rows, 30);

  // Send active resize claim and verify in-band grid update with leader
  const resizeEnv = await wc.encryptAndSign({
    roomId,
    roomSecret,
    identity: owner,
    type: 'term',
    payload: { kind: 'term_resize', sessionId: sid, viewerId: 'viewer-abc', claim: true, cols: 112, rows: 34, ts: Date.now() },
  });
  ws.send(JSON.stringify({ action: 'send', envelope: resizeEnv }));

  const gridFrame = await waitFor(() =>
    termPayloads.find((p) => p.kind === 'term_out' && p.sessionId === sid && p.cols === 112 && p.rows === 34 && p.leader === 'viewer-abc')
  );
  assert.equal(typeof gridFrame.seq, 'number');
  termProc.kill('SIGTERM');

  // Verify opt-in `--osc-notify` emits a notify:true status envelope on OSC 7501 blocked.
  const notifyProc = spawn(
    process.execPath,
    [CLIENT_PATH, 'term', '--headless', '--ro', '--osc-notify', '--cmd', pyCmd],
    {
      env: { ...process.env, COLLAR_STATE_DIR: stateDir },
      stdio: 'ignore',
    }
  );
  t.after(() => notifyProc.kill('SIGTERM'));
  const pushed = await waitFor(() => statusMessages.find((m) => m.notify && m.text.includes('Claude')));
  assert.equal(pushed.notify, true);
  notifyProc.kill('SIGTERM');
});
