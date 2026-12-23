import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { IS_WIN } from './m365-mcp-launch-core.mjs';
import {
  assertStage1ConfigDir,
  atomicWriteFile,
  createWorkloadGate,
  defaultHygieneSurfaces,
  envText,
  evaluateProbe,
  scanHygiene,
  syntheticFixtureEnv,
} from './m365-mcp-gate-lib.mjs';

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

test('default hygiene surfaces on POSIX stay at six unless extra surfaces are passed', () => {
  const home = tmpDir('hyg-home-');
  const surfaces = defaultHygieneSurfaces({
    home,
    workspaceRoot: tmpDir('hyg-ws-'),
    evidenceDir: tmpDir('hyg-ev-'),
    registrationName: 'teams-admin-ro',
    platform: 'darwin',
  });
  assert.equal(surfaces.length, 6);
  assert.equal(surfaces.some((item) => item.name === 'cursor_mcp'), false);
  const cursor = path.join(home, '.cursor', 'mcp.json');
  const withExtra = defaultHygieneSurfaces({
    home,
    workspaceRoot: tmpDir('hyg-ws2-'),
    evidenceDir: tmpDir('hyg-ev2-'),
    registrationName: 'teams-admin-ro',
    extraSurfaces: [{ name: 'cursor_mcp', path: cursor, kind: 'file' }],
    platform: 'darwin',
  });
  assert.equal(withExtra.length, 7);
  assert.equal(withExtra[6].name, 'cursor_mcp');
});

test('default hygiene surfaces on win32 target four Windows hosts and omit absent evidenceDir', () => {
  const home = tmpDir('hyg-win-');
  const ws = tmpDir('hyg-win-ws-');
  const surfaces = defaultHygieneSurfaces({
    home,
    workspaceRoot: ws,
    registrationName: 'entra-ro',
    platform: 'win32',
  });
  assert.deepEqual(
    surfaces.map((s) => s.name),
    ['claude_json', 'codex_config', 'claude_desktop_config', 't3_settings', 'workspace'],
  );
  const missingEv = defaultHygieneSurfaces({
    home,
    workspaceRoot: ws,
    evidenceDir: path.join(home, 'nonexistent-evidence'),
    registrationName: 'entra-ro',
    platform: 'win32',
  });
  assert.equal(missingEv.some((s) => s.name === 'evidence'), false);
});

test('assertStage1ConfigDir blocks .config case-insensitively and through junctions on win32', () => {
  const home = tmpDir('stage1-home-');
  const dotConfig = path.join(home, '.config');
  fs.mkdirSync(dotConfig, { recursive: true });
  const target = path.join(dotConfig, 'entra-mcp');
  assert.throws(() => assertStage1ConfigDir(target, home), /\.config/);
  if (IS_WIN) {
    assert.throws(() => assertStage1ConfigDir(target.toLowerCase(), home), /\.config/);
    const holder = tmpDir('stage1-junc-');
    const junc = path.join(holder, 'sneaky');
    fs.symlinkSync(dotConfig, junc, 'junction');
    assert.throws(() => assertStage1ConfigDir(path.join(junc, 'entra-mcp'), home), /\.config/);
  }
});

test('evaluateProbe matches the fail-closed cases', () => {
  const pageError = evaluateProbe(
    { bounded: false },
    { complete: false, stop_reason: 'page_error' },
  );
  assert.equal(pageError.status, 'unresolved');

  const mismatch = evaluateProbe(
    { kind: 'single', expectedId: '00000000-0000-0000-0000-000000000000' },
    { id: 'different' },
  );
  assert.equal(mismatch.status, 'fail');

  const capped = evaluateProbe(
    { bounded: true },
    { complete: false, stop_reason: 'item_cap', items: [] },
  );
  assert.equal(capped.status, 'pass');

  const user = '00000000-0000-0000-0000-000000000000';
  const policy = evaluateProbe(
    { kind: 'single', expectedId: user },
    { id: user, effectivePolicyAssignments: [] },
  );
  assert.equal(policy.status, 'pass');

  const missing = evaluateProbe({ targetPresent: false }, null);
  assert.equal(missing.status, 'skipped');

  const errored = evaluateProbe({ bounded: true }, { error: { message: '4xx graph_error' } });
  assert.equal(errored.status, 'fail');
  assert.equal(errored.statusClass, '4xx');
});

test('hygiene flags a fixture secret and tenant guid in Windows host configs', () => {
  const home = tmpDir('hyg-win-hit-');
  const tenant = '00000000-0000-0000-0000-000000000000';
  const secret = 'fixture-secret-not-real';
  fs.writeFileSync(path.join(home, '.claude.json'), '{}\n');
  fs.mkdirSync(path.join(home, '.codex'), { recursive: true });
  fs.writeFileSync(path.join(home, '.codex', 'config.toml'), 'x=1\n');
  fs.mkdirSync(path.join(home, 'AppData', 'Roaming', 'Claude'), { recursive: true });
  fs.writeFileSync(
    path.join(home, 'AppData', 'Roaming', 'Claude', 'claude_desktop_config.json'),
    `{"note":"${secret}"}\n`,
  );
  fs.mkdirSync(path.join(home, '.t3', 'userdata'), { recursive: true });
  fs.writeFileSync(path.join(home, '.t3', 'userdata', 'settings.json'), '{}\n');
  const surfaces = defaultHygieneSurfaces({
    home,
    workspaceRoot: tmpDir('hyg-ws3-'),
    registrationName: 'teams-admin-ro',
    platform: 'win32',
  });
  const report = scanHygiene({ surfaces, needles: [secret, tenant] });
  assert.equal(report.ok, false);
  assert.equal(report.statuses.claude_desktop_config, 'hit');
  assert.equal(report.statuses.t3_settings, 'scanned_clean');
});

test('createWorkloadGate install writes template only, supports rebaseline+rollback and in-memory hygiene', () => {
  const ws = tmpDir('gate-ws-');
  const write = (rel, text) => {
    const abs = path.join(ws, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, text);
  };
  write('packages/entra-mcp-server/src/entra_mcp/server.py', 'print(1)\n');
  write('packages/entra-mcp-server/pyproject.toml', '[project]\nname="entra"\n');
  write('packages/entra-mcp-server/uv.lock', 'version=1\n');
  write('packages/entra-mcp-server/.venv/pyvenv.cfg', 'home = /usr\n');
  write(
    path.join('packages/entra-mcp-server/.venv', IS_WIN ? 'Scripts' : 'bin', IS_WIN ? 'python.exe' : 'python'),
    'stub\n',
  );
  write('ops/entra-mcp-launch.mjs', '// v1\nrunLauncher({});\n');
  write('ops/m365-mcp-launch-core.mjs', '// core\n');
  write('ops/entra-mcp-gate.mjs', '// gate\n');
  write('ops/m365-mcp-gate-lib.mjs', '// lib\n');
  write('README.md', '# ok\n');
  write('docs/permissions.md', '# perms\n');
  write('docs/guides/entra.md', '# entra\n');

  const gate = createWorkloadGate({
    descriptor: {
      envPrefix: 'ENTRA',
      envFileName: 'entra-mcp.env',
      packageDir: 'packages/entra-mcp-server',
      kernelPackageDir: null,
      moduleName: 'entra_mcp',
      launchCliRel: 'ops/entra-mcp-launch.mjs',
      launchCoreRel: 'ops/m365-mcp-launch-core.mjs',
      gateRel: 'ops/entra-mcp-gate.mjs',
      gateLibRel: 'ops/m365-mcp-gate-lib.mjs',
      otherPrefixes: ['INTUNE', 'SPO_ADMIN', 'TEAMS_ADMIN', 'EXO'],
      stderrName: 'entra-mcp-launch',
    },
    configDirName: 'entra-mcp',
    registrationName: 'entra-ro',
    expectedToolCount: 42,
    workspaceRoot: ws,
    guideRel: 'docs/guides/entra.md',
  });

  const cfg = tmpDir('gate-cfg-');
  gate.installBaseline({ configDir: cfg, workspaceRoot: ws });
  assert.equal(fs.existsSync(path.join(cfg, 'entra-mcp.env')), false, 'install must not write fake .env');
  assert.equal(fs.existsSync(path.join(cfg, 'entra-mcp.env.template')), true);
  assert.throws(() => gate.installBaseline({ configDir: cfg, workspaceRoot: ws }), /rebaseline/);
  assert.throws(() => gate.installBaseline({ configDir: cfg, workspaceRoot: ws, rebaseline: true }), /reason/);

  write('ops/entra-mcp-launch.mjs', '// v2\nrunLauncher({});\n');
  gate.installBaseline({ configDir: cfg, workspaceRoot: ws, rebaseline: true, reason: 'upgrade-v2' });
  assert.match(fs.readFileSync(path.join(cfg, 'baseline', 'history.ndjson'), 'utf8'), /upgrade-v2/);
  assert.match(fs.readFileSync(path.join(cfg, 'bin', 'entra-mcp-launch.mjs'), 'utf8'), /\/\/ v2/);

  gate.rollbackBaseline({ configDir: cfg });
  assert.match(fs.readFileSync(path.join(cfg, 'bin', 'entra-mcp-launch.mjs'), 'utf8'), /\/\/ v1/);

  // Test in-memory --hygiene
  const secret = 'RealSecretForHygieneScan12345';
  atomicWriteFile(
    path.join(cfg, 'entra-mcp.env'),
    envText(syntheticFixtureEnv('ENTRA', { ENTRA_CLIENT_SECRET: secret })),
    0o600,
    { lockWin: IS_WIN },
  );
  const home = tmpDir('gate-hyg-home-');
  fs.writeFileSync(path.join(home, '.claude.json'), '{}\n');
  fs.mkdirSync(path.join(home, '.codex'), { recursive: true });
  fs.writeFileSync(path.join(home, '.codex', 'config.toml'), 'x=1\n');
  if (IS_WIN) {
    fs.mkdirSync(path.join(home, 'AppData', 'Roaming', 'Claude'), { recursive: true });
    fs.writeFileSync(path.join(home, 'AppData', 'Roaming', 'Claude', 'claude_desktop_config.json'), '{}\n');
    fs.mkdirSync(path.join(home, '.t3', 'userdata'), { recursive: true });
    fs.writeFileSync(path.join(home, '.t3', 'userdata', 'settings.json'), '{}\n');
  } else {
    fs.mkdirSync(path.join(home, '.grok', 'logs', 'mcp'), { recursive: true });
    fs.writeFileSync(path.join(home, '.grok', 'config.toml'), 'x=1\n');
    fs.writeFileSync(path.join(home, '.grok', 'logs', 'mcp', 'entra-ro.stderr.log'), '');
  }
  const clean = gate.runHygiene({ configDir: cfg, home, workspaceRoot: ws });
  assert.equal(clean.ok, true);
  assert.equal(JSON.stringify(clean).includes(secret), false);
});
