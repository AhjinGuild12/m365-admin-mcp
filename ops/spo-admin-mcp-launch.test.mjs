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
import { DESC } from './spo-admin-mcp-gate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CLI = path.join(HERE, 'spo-admin-mcp-launch.mjs');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFile(target, content, mode = 0o644) {
  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, content);
  if (!IS_WIN) fs.chmodSync(target, mode);
}

function makeWorkspace() {
  const root = tmpDir('spo-ws-');
  writeFile(path.join(root, 'packages/spo-admin-mcp-server/src/spo_admin_mcp/server.py'), 'print(1)\n');
  writeFile(path.join(root, 'packages/spo-admin-mcp-server/pyproject.toml'), '[project]\nname="spo-admin-mcp"\n');
  writeFile(path.join(root, 'packages/spo-admin-mcp-server/uv.lock'), 'version = 1\n');
  writeFile(path.join(root, 'packages/spo-admin-mcp-server/.venv/pyvenv.cfg'), 'home = /usr\n');
  writeFile(
    path.join(root, 'packages/spo-admin-mcp-server/.venv', IS_WIN ? 'Scripts/python.exe' : 'bin/python'),
    '#!/bin/sh\n',
    0o755,
  );
  writeFile(path.join(root, 'packages/m365-mcp-kernel/src/m365_mcp_kernel/graph_client.py'), 'x=1\n');
  writeFile(path.join(root, 'packages/m365-mcp-kernel/pyproject.toml'), '[project]\nname="m365-mcp-kernel"\n');
  writeFile(path.join(root, 'ops/spo-admin-mcp-launch.mjs'), 'export {}\n');
  writeFile(path.join(root, 'ops/m365-mcp-launch-core.mjs'), fs.readFileSync(path.join(HERE, 'm365-mcp-launch-core.mjs')));
  writeFile(path.join(root, 'ops/spo-admin-mcp-gate.mjs'), 'export {}\n');
  writeFile(path.join(root, 'ops/m365-mcp-gate-lib.mjs'), fs.readFileSync(path.join(HERE, 'm365-mcp-gate-lib.mjs')));
  return root;
}

function makeConfig(workspace, { env = syntheticFixtureEnv('SPO_ADMIN') } = {}) {
  const configDir = tmpDir('spo-cfg-');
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
  assert.match(src, /runLauncher\(/);
  assert.match(src, /spo_admin_mcp/);
  assert.match(src, /packages\/spo-admin-mcp-server/);
  assert.match(src, /\['ENTRA', 'INTUNE', 'TEAMS_ADMIN', 'EXO'\]/);
});

test('foreign-prefix secrets are stripped from the child env', () => {
  const child = buildChildEnv(
    syntheticFixtureEnv('SPO_ADMIN'),
    {
      ENTRA_CLIENT_SECRET: 'entra-secret',
      INTUNE_CLIENT_SECRET: 'intune-secret',
      TEAMS_ADMIN_CLIENT_SECRET: 'teams-secret',
      EXO_CLIENT_SECRET: 'exo-secret',
      LANG: 'en_NZ.UTF-8',
    },
    DESC,
  );
  assert.equal(child.SPO_ADMIN_CLIENT_SECRET, 'fixture-secret-not-for-live-use');
  assert.equal(child.ENTRA_CLIENT_SECRET, undefined);
  assert.equal(child.INTUNE_CLIENT_SECRET, undefined);
  assert.equal(child.TEAMS_ADMIN_CLIENT_SECRET, undefined);
  assert.equal(child.EXO_CLIENT_SECRET, undefined);
});

test('past expiry is refused without spawn', () => {
  const workspace = makeWorkspace();
  const configDir = makeConfig(workspace, {
    env: syntheticFixtureEnv('SPO_ADMIN', { SPO_ADMIN_SECRET_EXPIRES: '2000-01-01T00:00:00Z' }),
  });
  const { spawnImpl, spawned } = stubSpawn();
  assert.throws(() => runLauncher({ configDir, descriptor: DESC, workspaceRoot: workspace, spawnImpl, wait: false }), LaunchError);
  assert.equal(spawned.length, 0);
});

test('accepted fixture spawns isolated python and strips foreign secrets', () => {
  const workspace = makeWorkspace();
  const configDir = makeConfig(workspace);
  const { spawnImpl, spawned } = stubSpawn();
  runLauncher({
    configDir,
    descriptor: DESC,
    workspaceRoot: workspace,
    spawnImpl,
    wait: false,
    parentEnv: { ...process.env, INTUNE_CLIENT_SECRET: 'foreign-intune-secret' },
  });
  assert.equal(spawned.length, 1);
  assert.deepEqual(
    spawned[0].args,
    IS_WIN ? ['-I', '-B', '-X', 'utf8', '-m', 'spo_admin_mcp'] : ['-I', '-B', '-m', 'spo_admin_mcp'],
  );
  assert.equal(spawned[0].opts.env.INTUNE_CLIENT_SECRET, undefined);
});
