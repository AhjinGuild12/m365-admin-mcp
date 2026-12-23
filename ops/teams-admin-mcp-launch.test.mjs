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
import { DESC } from './teams-admin-mcp-gate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, 'teams-admin-mcp-launch.mjs');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFile(target, content, mode = 0o644) {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content);
  if (!IS_WIN) fs.chmodSync(target, mode);
}

function makeWorkspace() {
  const root = tmpDir('teams-ws-');
  writeFile(path.join(root, 'packages/teams-admin-mcp-server/src/teams_admin_mcp/server.py'), 'print(1)\n');
  writeFile(path.join(root, 'packages/teams-admin-mcp-server/pyproject.toml'), '[project]\nname="teams-admin-mcp"\n');
  writeFile(path.join(root, 'packages/teams-admin-mcp-server/uv.lock'), 'version = 1\n');
  writeFile(path.join(root, 'packages/teams-admin-mcp-server/.venv/pyvenv.cfg'), 'home = /usr\n');
  writeFile(
    path.join(root, 'packages/teams-admin-mcp-server/.venv', IS_WIN ? 'Scripts/python.exe' : 'bin/python'),
    '#!/bin/sh\n',
    0o755,
  );
  writeFile(path.join(root, 'packages/m365-mcp-kernel/src/m365_mcp_kernel/graph_client.py'), 'x=1\n');
  writeFile(path.join(root, 'packages/m365-mcp-kernel/pyproject.toml'), '[project]\nname="m365-mcp-kernel"\n');
  writeFile(path.join(root, 'ops/teams-admin-mcp-launch.mjs'), 'export {}\n');
  writeFile(path.join(root, 'ops/m365-mcp-launch-core.mjs'), fs.readFileSync(path.join(HERE, 'm365-mcp-launch-core.mjs')));
  writeFile(path.join(root, 'ops/teams-admin-mcp-gate.mjs'), 'export {}\n');
  writeFile(path.join(root, 'ops/m365-mcp-gate-lib.mjs'), fs.readFileSync(path.join(HERE, 'm365-mcp-gate-lib.mjs')));
  return root;
}

function makeConfig(workspace, { env = syntheticFixtureEnv('TEAMS_ADMIN') } = {}) {
  const configDir = tmpDir('teams-cfg-');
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
  assert.match(src, /packages\/teams-admin-mcp-server/);
  assert.match(src, /teams_admin_mcp/);
});

test('valid env spawns with isolated teams vars and strips foreign secrets', () => {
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
    },
  });
  assert.equal(spawned.length, 1);
  const child = spawned[0].opts.env;
  assert.equal(child.TEAMS_ADMIN_CLIENT_SECRET, 'fixture-secret-not-for-live-use');
  assert.equal(JSON.stringify(child).includes('entra-secret-value'), false);
  assert.equal(JSON.stringify(child).includes('intune-secret-value'), false);
});

test('foreign secrets are absent from buildChildEnv', () => {
  const child = buildChildEnv(
    syntheticFixtureEnv('TEAMS_ADMIN'),
    {
      ...process.env,
      ENTRA_CLIENT_SECRET: 'entra-secret-value',
      INTUNE_CLIENT_SECRET: 'intune-secret-value',
      LANG: 'C',
    },
    DESC,
  );
  assert.equal(JSON.stringify(child).includes('entra-secret-value'), false);
  assert.equal(JSON.stringify(child).includes('intune-secret-value'), false);
  assert.equal(child.LANG, 'C');
});

test('missing expiry, past expiry, placeholder, and integrity mismatch die before spawn', () => {
  const workspace = makeWorkspace();
  const { spawnImpl, spawned } = stubSpawn();

  const noExp = syntheticFixtureEnv('TEAMS_ADMIN');
  delete noExp.TEAMS_ADMIN_SECRET_EXPIRES;
  assert.throws(() => runLauncher({ configDir: makeConfig(workspace, { env: noExp }), descriptor: DESC, workspaceRoot: workspace, spawnImpl, wait: false }), LaunchError);

  const past = syntheticFixtureEnv('TEAMS_ADMIN', { TEAMS_ADMIN_SECRET_EXPIRES: '2000-01-01T00:00:00Z' });
  assert.throws(() => runLauncher({ configDir: makeConfig(workspace, { env: past }), descriptor: DESC, workspaceRoot: workspace, spawnImpl, wait: false }), LaunchError);

  const ph = syntheticFixtureEnv('TEAMS_ADMIN', { TEAMS_ADMIN_CLIENT_SECRET: 'YOUR_CLIENT_SECRET' });
  assert.throws(() => runLauncher({ configDir: makeConfig(workspace, { env: ph }), descriptor: DESC, workspaceRoot: workspace, spawnImpl, wait: false }), LaunchError);

  const cfg = makeConfig(workspace);
  fs.appendFileSync(path.join(workspace, 'packages/teams-admin-mcp-server/src/teams_admin_mcp/server.py'), '\n# drift\n');
  assert.throws(() => runLauncher({ configDir: cfg, descriptor: DESC, workspaceRoot: workspace, spawnImpl, wait: false }), LaunchError);
  assert.equal(spawned.length, 0);
});
