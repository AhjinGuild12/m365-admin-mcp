import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  IS_WIN,
  LaunchError,
  buildChildEnv,
  computeIntegrityManifest,
  runLauncher,
} from './m365-mcp-launch-core.mjs';
import {
  atomicWriteFile,
  chmodDir700,
  envText,
  staticCliCheck,
  syntheticFixtureEnv,
} from './m365-mcp-gate-lib.mjs';
import { DESC } from './entra-mcp-gate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, 'entra-mcp-launch.mjs');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeConfig(workspace, { env = syntheticFixtureEnv('ENTRA') } = {}) {
  const configDir = tmpDir('entra-cfg-');
  chmodDir700(configDir);
  const bdir = path.join(configDir, 'baseline');
  chmodDir700(bdir);
  if (env) {
    atomicWriteFile(path.join(configDir, DESC.envFileName), envText(env), 0o600, { lockWin: IS_WIN });
  }
  const manifest = computeIntegrityManifest(workspace, DESC);
  manifest.workspaceRoot = workspace;
  atomicWriteFile(path.join(bdir, 'active.json'), JSON.stringify(manifest), 0o600, { lockWin: IS_WIN });
  return configDir;
}

test('CLI source never reads argv or env and uses m365-mcp-launch-core', () => {
  const src = fs.readFileSync(CLI, 'utf8');
  const check = staticCliCheck(src);
  assert.equal(check.ok, true, check.reasons.join('; '));
  assert.match(src, /m365-mcp-launch-core\.mjs/);
  assert.match(src, /packages\/entra-mcp-server/);
  assert.match(src, /kernelPackageDir:\s*null/);
});

test('foreign-prefix secrets are stripped from child env', () => {
  const child = buildChildEnv(
    syntheticFixtureEnv('ENTRA'),
    {
      INTUNE_CLIENT_SECRET: 'intune-sec',
      SPO_ADMIN_CLIENT_SECRET: 'spo-sec',
      TEAMS_ADMIN_CLIENT_SECRET: 'teams-sec',
      EXO_CLIENT_SECRET: 'exo-sec',
      LANG: 'C',
    },
    DESC,
  );
  assert.equal(child.INTUNE_CLIENT_SECRET, undefined);
  assert.equal(child.SPO_ADMIN_CLIENT_SECRET, undefined);
  assert.equal(child.TEAMS_ADMIN_CLIENT_SECRET, undefined);
  assert.equal(child.EXO_CLIENT_SECRET, undefined);
  assert.equal(child.ENTRA_CLIENT_SECRET, 'fixture-secret-not-for-live-use');
});

test('happy path fixture env completes MCP initialize and tools/list over stdio', async () => {
  const workspaceRoot = path.resolve(HERE, '..');
  const py = path.join(
    workspaceRoot,
    'packages',
    'entra-mcp-server',
    '.venv',
    IS_WIN ? 'Scripts' : 'bin',
    IS_WIN ? 'python.exe' : 'python',
  );
  if (!fs.existsSync(py)) {
    throw new Error(`missing venv python: ${py}`);
  }
  const secret = 'super-secret-value-not-for-logs';
  const configDir = makeConfig(workspaceRoot, {
    env: syntheticFixtureEnv('ENTRA', { ENTRA_CLIENT_SECRET: secret }),
  });
  const child = runLauncher({
    configDir,
    descriptor: DESC,
    workspaceRoot,
    wait: false,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  assert.ok(child);
  let buf = '';
  let stderr = '';
  child.stderr.on('data', (d) => {
    stderr += d.toString();
  });
  const readMsg = () =>
    new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`stdio timeout; stderr=${stderr}`)), 15000);
      const onData = (d) => {
        buf += d.toString();
        const idx = buf.indexOf('\n');
        if (idx !== -1) {
          const line = buf.slice(0, idx);
          buf = buf.slice(idx + 1);
          clearTimeout(t);
          child.stdout.off('data', onData);
          resolve(JSON.parse(line));
        }
      };
      child.stdout.on('data', onData);
    });
  try {
    child.stdin.write(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: '2024-11-05',
          capabilities: {},
          clientInfo: { name: 'entra-test', version: '0.1' },
        },
      }) + '\n',
    );
    const initMsg = await readMsg();
    assert.equal(initMsg.id, 1);
    const name = initMsg.result?.serverInfo?.name || initMsg.result?.server_info?.name;
    assert.equal(name, 'entra-ro');

    child.stdin.write(
      JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' }) +
        '\n' +
        JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} }) +
        '\n',
    );
    const listMsg = await readMsg();
    assert.equal(listMsg.id, 2);
    assert.equal((listMsg.result?.tools || []).length, 42);
    assert.equal(stderr.includes(secret), false);
  } finally {
    try {
      child.stdin.end();
      child.kill('SIGTERM');
    } catch {}
  }
});

test('placeholder secret refuses before spawn', () => {
  const workspaceRoot = path.resolve(HERE, '..');
  const configDir = makeConfig(workspaceRoot, {
    env: syntheticFixtureEnv('ENTRA', { ENTRA_CLIENT_SECRET: 'YOUR_CLIENT_SECRET' }),
  });
  assert.throws(
    () =>
      runLauncher({
        configDir,
        descriptor: DESC,
        workspaceRoot,
        spawnImpl() {
          throw new Error('should not spawn');
        },
        wait: false,
      }),
    LaunchError,
  );
});
