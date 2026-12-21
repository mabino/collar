import test from 'node:test';
import assert from 'node:assert/strict';
import { buildHostArgs } from '../client/host-service.mjs';
import { existsSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { chooseHostRuntime, containerArgs, containerSession, selectRuntime } from '../client/host-runtime.mjs';

// A CLI on PATH is insufficient when its daemon, image or sandbox cannot start.
test('auto probes a usable shell in priority order and stops at the first success', async () => {
  const order = ['apptainer', 'docker', 'podman'];
  for (const expected of [...order, 'native']) {
    const tried: string[] = [];
    const selected = await selectRuntime('auto', async (bin: string, args: string[]) => {
      tried.push(bin);
      assert.equal(args.at(-1), '/bin/true');
      if (bin !== expected) throw new Error('unavailable');
    });
    assert.equal(selected, expected);
    assert.deepEqual(tried, expected === 'native' ? order : order.slice(0, order.indexOf(expected) + 1));
  }
});

// Pin the resolved engine. A stopped daemon must never switch an installed host to a native shell.
test('explicit runtime fails closed and service args preserve the choice', async () => {
  const unavailable = async () => { throw new Error('unavailable'); };
  assert.equal(await selectRuntime('native', unavailable), 'native');
  await assert.rejects(selectRuntime('docker', unavailable), /docker/);
  await assert.rejects(selectRuntime('unknown', unavailable), /runtime/i);
  assert.deepEqual(buildHostArgs({ runtime: 'docker' }), ['host', '--allow-term', '--runtime', 'docker']);
});

// Passing an endpoint directory or the runtime socket into a session would expose host state.
test('container shells have a pinned image and no host mounts', () => {
  for (const runtime of ['apptainer', 'docker', 'podman']) {
    const args = containerArgs(runtime);
    assert.deepEqual(args.slice(-2), ['/bin/sh', '-i']);
    assert.match(args.at(-3), /@sha256:[0-9a-f]{64}$/);
    assert.ok(!args.some((v: string) => ['--volume', '-v', '-B', '--bind', '--mount', '--privileged'].includes(v)));
    assert.ok(args.includes(runtime === 'apptainer' ? '--containall' : '--rm'));
  }
});

// Native-only commands must never run as an implicit fallback for a forced container.
test('native options keep legacy behavior and reject conflicting requests', async () => {
  const unexpected = async () => assert.fail('unexpected probe');
  for (const option of [{ tmux: 'demo' }, { cmd: 'date' }, { agent: true }]) {
    assert.equal(await chooseHostRuntime(option, unexpected), 'native');
    await assert.rejects(chooseHostRuntime({ ...option, runtime: 'docker' }, unexpected), /native/);
  }
});

// A disconnected PTY can leave a container alive. Only stop the exact recorded ID.
test('cleanup validates the container ID and removes the private directory', async () => {
  for (const id of ['1'.repeat(64), '--all']) {
    const session = containerSession('docker');
    const file = session.argv[session.argv.indexOf('--cidfile') + 1];
    writeFileSync(file, id);
    const calls: string[][] = [];
    await session.close(async (engine: string, args: string[]) => calls.push([engine, ...args]));
    assert.deepEqual(calls, id === '--all' ? [] : [['docker', 'stop', '--time', '1', id]]);
    assert.equal(existsSync(dirname(file)), false);
  }
});

// Transient engine or image failures must not expose account files when isolation is required.
test('container mode probes in order and never falls back to the account shell', async () => {
  const tried: string[] = [];
  const probe = async (engine: string) => {
    tried.push(engine);
    if (engine !== 'podman') throw new Error('unavailable');
  };
  assert.equal(await chooseHostRuntime({ runtime: 'container' }, probe), 'podman');
  assert.deepEqual(tried, ['apptainer', 'docker', 'podman']);
  await assert.rejects(selectRuntime('container', async () => { throw new Error('offline'); }), /No container runtime/);
  await assert.rejects(chooseHostRuntime({ runtime: 'container', tmux: 'main' }, probe), /native/);
});
