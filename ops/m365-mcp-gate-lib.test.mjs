import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { IS_WIN } from './m365-mcp-launch-core.mjs';
import {
  assertStage1ConfigDir,
  defaultHygieneSurfaces,
  evaluateProbe,
  scanHygiene,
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
