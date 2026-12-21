// Pure helpers for installing and removing persistent headless Collar terminal hosts
// (Linux systemd --user and headless macOS launchd LaunchAgents).

import path from 'node:path';

export function sanitizeHostSlug(raw, fallback = 'host') {
  const cleaned = String(raw || '')
    .trim()
    .replace(/[^A-Za-z0-9._-]+/g, '-')
    .replace(/^[.-]+|[.-]+$/g, '')
    .slice(0, 48);
  return cleaned || fallback;
}

export function validateTmuxSession(raw) {
  const s = String(raw || '').trim();
  if (!s || s.startsWith('-') || /[\x00-\x1f\x7f]/.test(s)) return null;
  return s;
}

export function buildHostArgs({ rw = false, tmux = null, oscNotify = false, runtime } = {}) {
  const args = ['host', '--allow-term'];
  if (runtime) args.push('--runtime', runtime);
  if (rw) args.push('--rw');
  if (tmux) args.push('--tmux', String(tmux));
  if (oscNotify) args.push('--osc-notify');
  return args;
}

export function hostPaths(homeDir, slug, platform = process.platform, collarHome = '') {
  const safeSlug = sanitizeHostSlug(slug);
  const installDir = collarHome || path.join(homeDir, '.local', 'share', 'collar');
  const runtimeDir = path.join(installDir, 'node');
  const installScript = path.join(installDir, 'collar.mjs');
  const hostsDir = path.join(installDir, 'hosts');
  const stateDir = path.join(hostsDir, safeSlug);
  const logPath =
    platform === 'darwin'
      ? path.join(homeDir, 'Library', 'Logs', `collar-host-${safeSlug}.log`)
      : path.join(stateDir, 'host.log');

  if (platform === 'darwin') {
    const label = `com.collar.host.${safeSlug}`;
    return {
      slug: safeSlug,
      installDir,
      runtimeDir,
      hostsDir,
      installScript,
      stateDir,
      logPath,
      label,
      serviceName: label,
      servicePath: path.join(homeDir, 'Library', 'LaunchAgents', `${label}.plist`),
    };
  }

  const unit = `collar-host-${safeSlug}.service`;
  return {
    slug: safeSlug,
    installDir,
    runtimeDir,
    hostsDir,
    installScript,
    stateDir,
    logPath,
    label: unit,
    serviceName: unit,
    servicePath: path.join(homeDir, '.config', 'systemd', 'user', unit),
  };
}

function escapeSystemdValue(str) {
  if (/[\r\n\0]/.test(str)) {
    throw new Error('Service argument must not contain newlines or NUL bytes');
  }
  return `"${String(str).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%')}"`;
}

export function renderSystemdUnit({ slug, nodePath, scriptPath, stateDir, hostArgs }) {
  const safeSlug = sanitizeHostSlug(slug);
  const execTokens = [nodePath, scriptPath, ...hostArgs].map(escapeSystemdValue).join(' ');
  const envState = escapeSystemdValue(`COLLAR_STATE_DIR=${stateDir}`);
  return [
    '[Unit]',
    `Description=Collar headless terminal host (${safeSlug})`,
    'After=network-online.target',
    '',
    '[Service]',
    `Environment=${envState}`,
    `ExecStart=${execTokens}`,
    'Restart=always',
    'RestartSec=3',
    // Keep detached tmux servers alive when the Collar host service stops or restarts.
    'KillMode=process',
    '',
    '[Install]',
    'WantedBy=default.target',
    '',
  ].join('\n');
}

function escapeXml(str) {
  if (/[\0]/.test(str)) {
    throw new Error('Plist value must not contain NUL bytes');
  }
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function renderLaunchdPlist({ label, nodePath, scriptPath, stateDir, hostArgs, logPath }) {
  const argv = [nodePath, scriptPath, ...hostArgs]
    .map((arg) => `    <string>${escapeXml(arg)}</string>`)
    .join('\n');
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    `  <string>${escapeXml(label)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    argv,
    '  </array>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    '    <key>COLLAR_STATE_DIR</key>',
    `    <string>${escapeXml(stateDir)}</string>`,
    '    <key>PATH</key>',
    '    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>',
    '  </dict>',
    '  <key>RunAtLoad</key>',
    '  <true/>',
    '  <key>KeepAlive</key>',
    '  <true/>',
    '  <key>StandardOutPath</key>',
    `  <string>${escapeXml(logPath)}</string>`,
    '  <key>StandardErrorPath</key>',
    `  <string>${escapeXml(logPath)}</string>`,
    '</dict>',
    '</plist>',
    '',
  ].join('\n');
}
