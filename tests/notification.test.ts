import { notificationRecord } from "../web/notification-record.js";
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

// Even an old database record must never put key material in a notification URL.
test('push opens a saved room under the app scope without its fragment', async () => {
  const roomId = 'abcdefghijklmnop';
  const events: Record<string, Function> = {};
  let notice: any;
  const self = {
    registration: {
      scope: 'https://example.org/app/',
      showNotification(_title: string, options: unknown) { notice = options; },
    },
    addEventListener(name: string, handler: Function) { events[name] = handler; },
  };
  const context = { self, URL, TextEncoder, TextDecoder, getRoomKeyRecord: async (_id: string) => ({}) };
  runInNewContext(readFileSync('web/sw.js', 'utf8'), context);
  context.getRoomKeyRecord = async () => ({ roomId, roomSecret: 'private', ownerFingerprint: 'a'.repeat(43) });
  let done: Promise<void> | undefined;
  events.push({ data: { json: () => ({ roomId }) }, waitUntil(p: Promise<void>) { done = p; } });
  await done;
  assert.equal(notice.data.targetUrl, self.registration.scope + 'r/' + roomId);
  assert.equal(notice.body, 'New encrypted message');
});

// Retaining whole room objects would also copy private device keys into the worker.
test('only opted-in legacy previews retain a room secret', () => {
  const room = { roomId: 'demo', roomName: 'Example', roomSecret: 'private', identity: {}, ownerFingerprint: 'a'.repeat(16) };
  assert.equal(notificationRecord(room, false), null);
  assert.equal(notificationRecord(undefined, true), null);
  assert.deepEqual(notificationRecord(room, true), {
    roomId: room.roomId, roomName: room.roomName, ownerFingerprint: room.ownerFingerprint, roomSecret: room.roomSecret,
  });
  for (const ownerFingerprint of ['a'.repeat(43), 'unknown']) {
    assert.deepEqual(notificationRecord({ ...room, ownerFingerprint }, true), { roomId: room.roomId, roomName: room.roomName });
  }
});

// The opt-in for one tab must never restore a persistent passcode on upgrade.
test('the app retires legacy passcodes and remembers new ones in session storage', () => {
  const app = readFileSync('web/app.js', 'utf8');
  assert.match(app, /localStorage\.removeItem\(CREATE_TOKEN_KEY\)/);
  assert.doesNotMatch(app, /localStorage\.(get|set)Item\(CREATE_TOKEN_KEY/);
  assert.match(app, /sessionStorage\.setItem\(CREATE_TOKEN_KEY, token\)/);
});
