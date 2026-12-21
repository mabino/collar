// Terminal Host chooses a shell locally. A relay or room message cannot supply
// command arguments, an image, mounts, or a different runtime.
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';

const engines = ['apptainer', 'docker', 'podman'];
// Alpine 3.23 multi-platform index. All engines use the same pinned shell.
const image = 'docker.io/library/alpine@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2';

export function containerArgs(engine, { probe = false, cidfile } = {}) {
  const command = probe ? ['/bin/true'] : ['/bin/sh', '-i'];
  if (engine === 'apptainer') {
    return [
      'exec', '--containall', '--cleanenv', '--no-mount', 'cwd,bind-paths',
      '--net', '--network', 'none', '--cwd', '/tmp', 'docker://' + image, ...command,
    ];
  }
  if (engine !== 'docker' && engine !== 'podman') throw new Error('Invalid container runtime');
  return [
    'run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
    '--security-opt', 'no-new-privileges', '--user', '65534:65534',
    '--tmpfs', '/tmp:rw,nosuid,nodev,size=64m,mode=1777', '-w', '/tmp',
    ...(cidfile ? ['--cidfile', cidfile] : []), ...(probe ? [] : ['-it']),
    image, ...command,
  ];
}

export async function selectRuntime(request, run) {
  if (request === 'native') return request;
  const probeAll = request === 'auto' || request === 'container';
  if (!probeAll && !engines.includes(request)) {
    throw new Error('Invalid --runtime. Choose auto, container, apptainer, docker, podman, native or menu.');
  }
  for (const engine of probeAll ? engines : [request]) {
    try {
      // Version checks alone miss stopped daemons and disabled namespaces.
      await run(engine, containerArgs(engine, { probe: true }), 60_000);
      return engine;
    } catch {
      if (!probeAll) throw new Error(`Cannot start the pinned shell with ${engine}. Check engine access and image availability.`);
    }
  }
  if (request === 'container') throw new Error('No container runtime passed the probe. Native fallback disabled.');
  return 'native';
}

export async function chooseHostRuntime({ runtime, tmux, cmd, agent }, run) {
  const needsNative = tmux || cmd || agent;
  let requested = runtime ?? (needsNative ? 'native' : 'auto');
  if (requested === 'menu') requested = await runtimeMenu();
  if (needsNative && requested !== 'native') {
    throw new Error('Select --runtime native for --tmux, --cmd or --agent.');
  }
  const selected = await selectRuntime(requested, run);
  if (requested === 'auto' && selected === 'native') {
    console.warn('No container runtime passed the probe. Using the native account shell.');
  }
  return selected;
}

export function containerSession(engine) {
  if (!engines.includes(engine)) throw new Error('Invalid container runtime');
  const dir = engine === 'apptainer' ? null : mkdtempSync(join(tmpdir(), 'collar-pty-'));
  const cidfile = dir && join(dir, 'cid');
  return {
    argv: [engine, ...containerArgs(engine, { cidfile })],
    async close(run) {
      if (!dir) return;
      // Killing the PTY client may leave a daemon-side container behind.
      try {
        if (existsSync(cidfile)) {
          const id = readFileSync(cidfile, 'utf8').trim();
          if (/^[a-f0-9]{64}$/.test(id)) await run(engine, ['stop', '--time', '1', id], 5000);
        }
      } catch {
        // --rm normally already removed it.
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    },
  };
}

async function runtimeMenu() {
  const input = process.stdin;
  const out = process.stderr;
  if (!input.isTTY || !out.isTTY) throw new Error('--runtime menu requires a terminal. Specify a runtime instead.');
  const options = ['auto', ...engines, 'native', 'container'];
  const color = (code, text) => process.env.NO_COLOR !== undefined || process.env.TERM === 'dumb'
    ? text : `\x1b[${code}m${text}\x1b[0m`;
  const prompt = createInterface({ input, output: out });
  try {
    out.write(color('1;36', '\nCollar  /  Terminal Host\n'));
    out.write('Choose the shell for this host. Containers use a temporary Linux filesystem.\n');
    for (const [i, name] of options.entries()) {
      const hint = name === 'auto' ? '  Apptainer → Docker → Podman → native'
        : name === 'container' ? '  Apptainer → Docker → Podman only'
        : name === 'native' ? '  This account and its files' : '  Require this engine';
      out.write(`  ${color('1;33', i + 1)}  ${color('1', name.padEnd(10))}${hint}\n`);
    }
    out.write('Select 1–6 or a name, q to cancel  › ');
    for await (const line of prompt) {
      const key = line.trim().toLowerCase();
      if (key === 'q') break;
      if (options.includes(key)) return key;
      if (/^[1-6]$/.test(key)) return options[Number(key) - 1];
      out.write('Choose 1–6 or q  › ');
    }
    throw new Error('Cancelled.');
  } finally {
    prompt.close();
  }
}
