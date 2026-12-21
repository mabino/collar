import test from 'node:test';
import assert from 'node:assert/strict';
import { watchFirstFrame } from '../web/screen-start.js';

function drawer(t: test.TestContext) {
  t.mock.timers.enable({ apis: ['setTimeout'] });
  const events: string[] = [];
  let visible = true;
  const cancel = watchFirstFrame({
    watching: () => visible,
    retryJpeg: () => events.push('jpeg'),
    timedOut: () => events.push('timeout'),
  });
  return { events, cancel, hide() { visible = false; }, tick(ms: number) { t.mock.timers.tick(ms); } };
}

// Capture can start successfully without ever delivering an image.
test('a silent share gets one image retry followed by an actionable timeout', t => {
  const d = drawer(t);
  d.tick(3999);
  assert.deepEqual(d.events, []);
  d.tick(1);
  assert.deepEqual(d.events, ['jpeg']);
  d.tick(4000);
  d.tick(60000);
  assert.deepEqual(d.events, ['jpeg', 'timeout']);
});

// A delayed timer must not switch a healthy share to JPEG or overwrite a picture.
for (const retried of [false, true]) {
  test(`a displayed frame or closed drawer cancels the ${retried ? 'second' : 'first'} wait`, t => {
    const d = drawer(t);
    if (retried) d.tick(4000);
    d.cancel();
    d.tick(10000);
    assert.deepEqual(d.events, retried ? ['jpeg'] : []);
  });
}

// Background tabs should never renegotiate a host's stream.
test('a hidden drawer neither requests a frame nor reports a timeout', t => {
  const d = drawer(t);
  d.hide();
  d.tick(20000);
  assert.deepEqual(d.events, []);
});
