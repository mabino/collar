import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

// Room details must distinguish the pinned identity from the live signing mode.
test('room details label both identity formats and disclose live session keys', () => {
  const app = readFileSync('web/app.js', 'utf8');
  assert.ok(app.includes('const roomV2 = isV2Fingerprint(ownerFingerprint)'));
  assert.ok(app.includes("roomV2 ? 'v2 · Ed25519 + ML-DSA-65' : 'v1 · Ed25519 only'"));
  assert.match(app, /Live output may use a temporary Ed25519 key/);
  assert.equal(app.match(/Start a new room for a fresh key/g)?.length, 2);
});
