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
import { DESC } from './exchange-admin-mcp-gate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, 'exchange-admin-mcp-launch.mjs');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFile(target, content, mode = 0o644) {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content);
  if (!IS_WIN) fs.chmodSync(target, mode);
}

function makeWorkspace() {
  const root = tmpDir('exo-ws-');
  writeFile(path.join(root, 'packages/exchange-admin-mcp-server/src/exchange_admin_mcp/server.py'), 'print(1)\n');
  writeFile(path.join(root, 'packages/exchange-admin-mcp-server/pyproject.toml'), '[project]\nname="exchange-admin-mcp"\n');
  writeFile(path.join(root, 'packages/exchange-admin-mcp-server/uv.lock'), 'version = 1\n');
  writeFile(path.join(root, 'packages/exchange-admin-mcp-server/.venv/pyvenv.cfg'), 'home = /usr\n');
  writeFile(
    path.join(root, 'packages/exchange-admin-mcp-server/.venv', IS_WIN ? 'Scripts/python.exe' : 'bin/python'),
    '#!/bin/sh\n',
    0o755,
  );
  writeFile(path.join(root, 'packages/m365-mcp-kernel/src/m365_mcp_kernel/graph_client.py'), 'x=1\n');
  writeFile(path.join(root, 'packages/m365-mcp-kernel/pyproject.toml'), '[project]\nname="m365-mcp-kernel"\n');
  writeFile(path.join(root, 'ops/exchange-admin-mcp-launch.mjs'), 'export {}\n');
  writeFile(path.join(root, 'ops/m365-mcp-launch-core.mjs'), fs.readFileSync(path.join(HERE, 'm365-mcp-launch-core.mjs')));
  writeFile(path.join(root, 'ops/exchange-admin-mcp-gate.mjs'), 'export {}\n');
  writeFile(path.join(root, 'ops/m365-mcp-gate-lib.mjs'), fs.readFileSync(path.join(HERE, 'm365-mcp-gate-lib.mjs')));
  return root;
}

function makeConfig(workspace, { env = syntheticFixtureEnv('EXO') } = {}) {
  const configDir = tmpDir('exo-cfg-');
  chmodDir700(configDir);
  const baselineDir = path.join(configDir, 'baseline');
  chmodDir700(baselineDir);
  if (env) atomicWriteFile(path.join(configDir, DESC.envFileName), envText(env), 0o600, { lockWin: IS_WIN });
  const manifest = computeIntegrityManifest(workspace, DESC);
  manifest.workspaceRoot = workspace;
  atomicWriteFile(path.join(baselineDir, 'active.json'), JSON.stringify(manifest), 0o600, { lockWin: IS_WIN });
  return configDir;
}

function stubSpawn() {
  const spawned = [];
  function spawnImpl(cmd, args, opts) {
    spawned.push({ cmd, args, opts });
    return { on() {} };
  }
  return { spawnImpl, spawned };
}

test('CLI source never reads argv or env', () => {
  const src = fs.readFileSync(CLI, 'utf8');
  const check = staticCliCheck(src);
  assert.equal(check.ok, true, check.reasons.join('; '));
  assert.match(src, /packages\/exchange-admin-mcp-server/);
  assert.match(src, /exchange_admin_mcp/);
});

test('valid env spawns with isolated EXO vars and strips foreign secrets', () => {
  const workspace = makeWorkspace();
  const configDir = makeConfig(workspace);
  const { spawnImpl, spawned } = stubSpawn();
  runLauncher({
    configDir,
    descriptor: DESC,
    workspaceRoot: workspace,
    spawnImpl,
    wait: false,
    parentEnv: {
      ...process.env,
      LANG: 'en_NZ.UTF-8',
      LC_ALL: 'en_NZ.UTF-8',
      ENTRA_CLIENT_SECRET: 'entra-secret-value',
      INTUNE_CLIENT_SECRET: 'intune-secret-value',
      TEAMS_ADMIN_CLIENT_SECRET: 'teams-secret-value',
    },
  });
  assert.equal(spawned.length, 1);
  const child = spawned[0].opts.env;
  assert.equal(child.EXO_CLIENT_SECRET, 'fixture-secret-not-for-live-use');
  assert.equal(JSON.stringify(child).includes('entra-secret-value'), false);
  assert.equal(JSON.stringify(child).includes('intune-secret-value'), false);
  assert.equal(JSON.stringify(child).includes('teams-secret-value'), false);
});

test('foreign secrets are absent from buildChildEnv', () => {
  const child = buildChildEnv(
    syntheticFixtureEnv('EXO'),
    {
      ...process.env,
      ENTRA_CLIENT_SECRET: 'entra-secret-value',
      INTUNE_CLIENT_SECRET: 'intune-secret-value',
      TEAMS_ADMIN_CLIENT_SECRET: 'teams-secret-value',
      LANG: 'C',
    },
    DESC,
  );
  assert.equal(JSON.stringify(child).includes('entra-secret-value'), false);
  assert.equal(JSON.stringify(child).includes('intune-secret-value'), false);
  assert.equal(JSON.stringify(child).includes('teams-secret-value'), false);
  assert.equal(child.LANG, 'C');
});

test('otherPrefixes names the four foreign workloads and cert-only env fails closed', () => {
  assert.deepEqual(DESC.otherPrefixes, ['ENTRA', 'INTUNE', 'SPO_ADMIN', 'TEAMS_ADMIN']);
  const workspace = makeWorkspace();
  const configDir = makeConfig(workspace, {
    env: syntheticFixtureEnv('EXO', {
      EXO_CLIENT_SECRET: '',
      EXO_CLIENT_CERTIFICATE_PATH: '/tmp/not-a-certificate.pem',
    }),
  });
  const { spawnImpl, spawned } = stubSpawn();
  assert.throws(() => runLauncher({ configDir, descriptor: DESC, workspaceRoot: workspace, spawnImpl, wait: false }), LaunchError);
  assert.equal(spawned.length, 0);
});
