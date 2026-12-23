import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { IS_WIN, LaunchError, runEncodedPowerShell } from './m365-mcp-launch-core.mjs';
import {
  SHARED_SOURCE_RELS,
  WIN_LOCK_PS_SCRIPT,
  assertStage1ConfigDir,
  atomicWriteFile,
  createWorkloadGate,
  defaultHygieneSurfaces,
  envText,
  evaluateProbe,
  lockWindowsPath,
  promoteBaseline,
  scanHygiene,
  syntheticFixtureEnv,
  verifyInstalledLauncherStdio,
} from './m365-mcp-gate-lib.mjs';
import * as entraGate from './entra-mcp-gate.mjs';
import * as intuneGate from './intune-mcp-gate.mjs';
import * as spoGate from './spo-admin-mcp-gate.mjs';

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function captureStdoutAsync(fn) {
  const chunks = [];
  const orig = process.stdout.write;
  process.stdout.write = (chunk, ...rest) => {
    chunks.push(String(chunk));
    return true;
  };
  return Promise.resolve()
    .then(fn)
    .then(
      (result) => {
        process.stdout.write = orig;
        return { result, stdout: chunks.join('') };
      },
      (err) => {
        process.stdout.write = orig;
        throw err;
      },
    );
}

function makeStubEntraGate() {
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
    path.join(
      'packages/entra-mcp-server/.venv',
      IS_WIN ? 'Scripts' : 'bin',
      IS_WIN ? 'python.exe' : 'python',
    ),
    'stub\n',
  );
  write('ops/entra-mcp-launch.mjs', '// v1\nrunLauncher({});\n');
  write('ops/m365-mcp-launch-core.mjs', '// core\n');
  write('ops/m365-mcp-win-security.mjs', '// win-sec\n');
  write('ops/entra-mcp-gate.mjs', '// gate\n');
  write('ops/m365-mcp-gate-lib.mjs', '// lib\n');
  write('README.md', '# ok\n');
  write('docs/permissions.md', '# perms\n');
  write('docs/guides/entra.md', '# entra\n');

  const descriptor = {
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
  };

  const gate = createWorkloadGate({
    descriptor,
    configDirName: 'entra-mcp',
    registrationName: 'entra-ro',
    expectedToolCount: 42,
    workspaceRoot: ws,
    guideRel: 'docs/guides/entra.md',
  });

  return { ws, write, descriptor, gate };
}

test('SHARED_SOURCE_RELS includes split gate modules', () => {
  assert.ok(SHARED_SOURCE_RELS.includes('ops/m365-mcp-win-acl.mjs'));
  assert.ok(SHARED_SOURCE_RELS.includes('ops/m365-mcp-hygiene.mjs'));
  assert.ok(SHARED_SOURCE_RELS.includes('ops/m365-mcp-baseline.mjs'));
  assert.ok(SHARED_SOURCE_RELS.includes('ops/m365-mcp-gate-lib.mjs'));
  assert.ok(SHARED_SOURCE_RELS.includes('ops/m365-mcp-launch-core.mjs'));
  assert.ok(SHARED_SOURCE_RELS.includes('ops/m365-mcp-win-security.mjs'));
});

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

test('scanHygiene fails on missing declared surface and allows absent darwin grok_log pre-registration', () => {
  const home = tmpDir('hyg-darwin-');
  const ws = tmpDir('hyg-darwin-ws-');
  const ev = tmpDir('hyg-darwin-ev-');
  fs.writeFileSync(path.join(home, '.claude.json'), '{}\n');
  fs.mkdirSync(path.join(home, '.codex'), { recursive: true });
  fs.writeFileSync(path.join(home, '.codex', 'config.toml'), 'x=1\n');
  fs.mkdirSync(path.join(home, '.grok'), { recursive: true });
  fs.writeFileSync(path.join(home, '.grok', 'config.toml'), 'x=1\n');

  // Pre-registration on darwin: missing grok_log is explicitly allowed with not_created_pre_registration
  const preSurfaces = defaultHygieneSurfaces({
    home,
    workspaceRoot: ws,
    evidenceDir: ev,
    registrationName: 'entra-ro',
    preRegistration: true,
    platform: 'darwin',
  });
  const preReport = scanHygiene({ surfaces: preSurfaces, needles: ['secret-needle-1234'] });
  assert.equal(preReport.ok, true);
  assert.equal(preReport.statuses.grok_log, 'not_created_pre_registration');

  // Missing declared surface (post-registration grok_log or missing file) fails closed
  const postSurfaces = defaultHygieneSurfaces({
    home,
    workspaceRoot: ws,
    evidenceDir: ev,
    registrationName: 'entra-ro',
    preRegistration: false,
    platform: 'darwin',
  });
  const postReport = scanHygiene({ surfaces: postSurfaces, needles: ['secret-needle-1234'] });
  assert.equal(postReport.ok, false);
  assert.equal(postReport.statuses.grok_log, 'fail');
  assert.equal(postReport.unreadable, 1);

  const missingExtra = scanHygiene({
    surfaces: [{ name: 'missing_declared', path: path.join(home, 'does-not-exist.json'), kind: 'file' }],
    needles: ['secret-needle-1234'],
  });
  assert.equal(missingExtra.ok, false);
  assert.equal(missingExtra.statuses.missing_declared, 'fail');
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

test('promoteBaseline rolls back cleanly on first-install failures', () => {
  const srcDir = tmpDir('promo-src-');
  const aSrc = path.join(srcDir, 'a.mjs');
  const bSrc = path.join(srcDir, 'b.mjs');
  fs.writeFileSync(aSrc, '// a-v1\n');
  fs.writeFileSync(bSrc, '// b-v1\n');

  // 1. Missing source file throws before touching disk
  const cfgMissing = tmpDir('promo-first-miss-');
  const bdirMissing = path.join(cfgMissing, 'baseline');
  const binMissing = path.join(cfgMissing, 'bin');
  assert.throws(
    () =>
      promoteBaseline({
        baselineDir: bdirMissing,
        binDir: binMissing,
        candidate: { version: 1 },
        installFiles: [
          { name: 'a.mjs', src: aSrc },
          { name: 'missing.mjs', src: path.join(srcDir, 'nope.mjs') },
        ],
      }),
    /ENOENT/,
  );
  assert.equal(fs.existsSync(bdirMissing), false);
  assert.equal(fs.existsSync(binMissing), false);

  // 2. Failure on 2nd bin file removes 1st bin file and leaves no active.json
  const cfgMid = tmpDir('promo-first-mid-');
  const bdirMid = path.join(cfgMid, 'baseline');
  const binMid = path.join(cfgMid, 'bin');
  assert.throws(
    () =>
      promoteBaseline({
        baselineDir: bdirMid,
        binDir: binMid,
        candidate: { version: 1 },
        installFiles: [
          { name: 'a.mjs', src: aSrc },
          { name: 'b.mjs', src: bSrc },
        ],
        _writeFile(dest, data, mode) {
          if (path.basename(dest) === 'b.mjs') {
            const err = new Error('simulated EBUSY on b.mjs');
            err.code = 'EBUSY';
            throw err;
          }
          return atomicWriteFile(dest, data, mode);
        },
      }),
    /EBUSY/,
  );
  assert.equal(fs.existsSync(path.join(binMid, 'a.mjs')), false, 'first bin file must be rolled back');
  assert.equal(fs.existsSync(path.join(binMid, 'b.mjs')), false);
  assert.equal(fs.existsSync(path.join(bdirMid, 'active.json')), false);
  assert.equal(fs.existsSync(path.join(bdirMid, 'history.ndjson')), false);
});

test('promoteBaseline restores prior active, bin/, and previous backups on rebaseline failure', () => {
  const srcDir = tmpDir('promo-re-src-');
  const aSrc = path.join(srcDir, 'a.mjs');
  const bSrc = path.join(srcDir, 'b.mjs');
  const cfg = tmpDir('promo-re-cfg-');
  const baselineDir = path.join(cfg, 'baseline');
  const binDir = path.join(cfg, 'bin');
  const installFiles = [
    { name: 'a.mjs', src: aSrc },
    { name: 'b.mjs', src: bSrc },
  ];

  // v1 install
  fs.writeFileSync(aSrc, '// a-v1\n');
  fs.writeFileSync(bSrc, '// b-v1\n');
  promoteBaseline({ baselineDir, binDir, candidate: { version: 1 }, installFiles, reason: 'v1' });

  // v2 rebaseline -> active=v2, previous=v1
  fs.writeFileSync(aSrc, '// a-v2\n');
  fs.writeFileSync(bSrc, '// b-v2\n');
  promoteBaseline({ baselineDir, binDir, candidate: { version: 2 }, installFiles, reason: 'v2' });

  assert.equal(JSON.parse(fs.readFileSync(path.join(baselineDir, 'active.json'), 'utf8')).version, 2);
  assert.equal(JSON.parse(fs.readFileSync(path.join(baselineDir, 'previous.json'), 'utf8')).version, 1);

  // v3 rebaseline with missing source -> nothing mutated
  fs.writeFileSync(aSrc, '// a-v3\n');
  assert.throws(
    () =>
      promoteBaseline({
        baselineDir,
        binDir,
        candidate: { version: 3 },
        installFiles: [
          { name: 'a.mjs', src: aSrc },
          { name: 'b.mjs', src: path.join(srcDir, 'missing-b.mjs') },
        ],
        reason: 'v3-missing',
      }),
    /ENOENT/,
  );
  assert.equal(JSON.parse(fs.readFileSync(path.join(baselineDir, 'active.json'), 'utf8')).version, 2);
  assert.equal(fs.readFileSync(path.join(binDir, 'a.mjs'), 'utf8'), '// a-v2\n');

  // v3 rebaseline failing mid-bin write -> active=v2, bin=v2, previous=v1 preserved!
  fs.writeFileSync(bSrc, '// b-v3\n');
  assert.throws(
    () =>
      promoteBaseline({
        baselineDir,
        binDir,
        candidate: { version: 3 },
        installFiles,
        reason: 'v3-fail-bin',
        _writeFile(dest, data, mode) {
          if (path.basename(dest) === 'b.mjs') {
            throw new Error('simulated EPERM on b.mjs');
          }
          return atomicWriteFile(dest, data, mode);
        },
      }),
    /EPERM/,
  );
  assert.equal(JSON.parse(fs.readFileSync(path.join(baselineDir, 'active.json'), 'utf8')).version, 2);
  assert.equal(JSON.parse(fs.readFileSync(path.join(baselineDir, 'previous.json'), 'utf8')).version, 1);
  assert.equal(fs.readFileSync(path.join(binDir, 'a.mjs'), 'utf8'), '// a-v2\n');
  assert.equal(fs.readFileSync(path.join(binDir, 'b.mjs'), 'utf8'), '// b-v2\n');
  assert.equal(fs.readFileSync(path.join(binDir, 'previous-a.mjs'), 'utf8'), '// a-v1\n');
  assert.equal(fs.readFileSync(path.join(binDir, 'previous-b.mjs'), 'utf8'), '// b-v1\n');

  // v3 rebaseline failing at final lockWindowsBatch (or active write) -> full rollback
  let lockCalls = 0;
  assert.throws(
    () =>
      promoteBaseline({
        baselineDir,
        binDir,
        candidate: { version: 3 },
        installFiles,
        reason: 'v3-fail-lock',
        _lockBatch(items) {
          lockCalls += 1;
          if (lockCalls >= 2) throw new Error('simulated ACL lock failure');
          void items;
        },
        _writeFile(dest, data, mode) {
          if (!IS_WIN && path.basename(dest) === 'active.json') {
            throw new Error('simulated ACL lock failure');
          }
          return atomicWriteFile(dest, data, mode);
        },
      }),
    /simulated ACL lock failure/,
  );
  assert.equal(JSON.parse(fs.readFileSync(path.join(baselineDir, 'active.json'), 'utf8')).version, 2);
  assert.equal(JSON.parse(fs.readFileSync(path.join(baselineDir, 'previous.json'), 'utf8')).version, 1);
  assert.equal(fs.readFileSync(path.join(binDir, 'a.mjs'), 'utf8'), '// a-v2\n');
  assert.equal(fs.readFileSync(path.join(binDir, 'b.mjs'), 'utf8'), '// b-v2\n');
  assert.equal(fs.readFileSync(path.join(binDir, 'previous-a.mjs'), 'utf8'), '// a-v1\n');
  assert.equal(fs.readFileSync(path.join(binDir, 'previous-b.mjs'), 'utf8'), '// b-v1\n');
});

test('WIN_LOCK_PS_SCRIPT and lockWindowsPath reject reparse points / junctions', () => {
  assert.match(WIN_LOCK_PS_SCRIPT, /ReparsePoint/);
  assert.match(WIN_LOCK_PS_SCRIPT, /reparse point rejected/);
  if (!IS_WIN) return;
  const target = tmpDir('win-lock-target-');
  const holder = tmpDir('win-lock-junc-');
  const junc = path.join(holder, 'junc-dir');
  fs.symlinkSync(target, junc, 'junction');
  assert.throws(() => lockWindowsPath(junc, 'dir'), /symlink or junction|reparse point/i);
  const encoded = Buffer.from(WIN_LOCK_PS_SCRIPT, 'utf16le').toString('base64');
  const payload = `${Buffer.from(path.resolve(junc), 'utf8').toString('base64')}|dir\n`;
  assert.throws(() => runEncodedPowerShell(encoded, payload), /reparse point rejected/i);
});

test('createWorkloadGate install writes template only, supports rebaseline+rollback and in-memory hygiene', () => {
  const { ws, write, gate } = makeStubEntraGate();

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

test('releaseCheck passes on clean baseline and fails on workspaceRoot mismatch or tampered baseline', () => {
  const { ws, write, gate } = makeStubEntraGate();
  const cfg = tmpDir('gate-relcheck-');
  gate.installBaseline({ configDir: cfg, workspaceRoot: ws });

  // Pass path
  const okRes = gate.releaseCheck({ configDir: cfg, workspaceRoot: ws });
  assert.equal(okRes.ok, true);
  assert.equal(okRes.workspaceRoot, path.resolve(ws));
  assert.equal(okRes.manifest, 'packages/entra-mcp-server');

  // workspaceRoot mismatch path
  const otherWs = tmpDir('gate-other-ws-');
  assert.throws(
    () => gate.releaseCheck({ configDir: cfg, workspaceRoot: otherWs }),
    /workspaceRoot does not match/,
  );

  // Tampered baseline hash path
  const activePath = path.join(cfg, 'baseline', 'active.json');
  const tampered = JSON.parse(fs.readFileSync(activePath, 'utf8'));
  tampered.files['packages/entra-mcp-server/src/entra_mcp/server.py'] = '0'.repeat(64);
  atomicWriteFile(activePath, JSON.stringify(tampered), 0o600, { lockWin: IS_WIN });
  assert.throws(() => gate.releaseCheck({ configDir: cfg, workspaceRoot: ws }), LaunchError);

  // Restore valid baseline, then tamper workspace source file
  gate.installBaseline({ configDir: cfg, workspaceRoot: ws, rebaseline: true, reason: 'restore' });
  write('packages/entra-mcp-server/src/entra_mcp/server.py', 'print(999)\n');
  assert.throws(() => gate.releaseCheck({ configDir: cfg, workspaceRoot: ws }), LaunchError);
});

test('runCli rejects missing, empty, whitespace, and --prefixed --config-dir and --reason values and dispatches flags', async () => {
  const { ws, write, gate } = makeStubEntraGate();

  for (const badArgv of [
    ['--install', '--config-dir'],
    ['--install', '--config-dir', ''],
    ['--install', '--config-dir', '   '],
    ['--install', '--config-dir', '--rebaseline'],
    ['--release-check', '--config-dir', '--hygiene'],
  ]) {
    await assert.rejects(() => gate.runCli(badArgv), /missing value for --config-dir/);
  }

  for (const badArgv of [
    ['--install', '--config-dir', tmpDir('cli-bad-'), '--rebaseline', '--reason'],
    ['--install', '--config-dir', tmpDir('cli-bad-'), '--rebaseline', '--reason', ''],
    ['--install', '--config-dir', tmpDir('cli-bad-'), '--rebaseline', '--reason', '   '],
    ['--install', '--config-dir', tmpDir('cli-bad-'), '--rebaseline', '--reason', '--stage1'],
  ]) {
    await assert.rejects(() => gate.runCli(badArgv), /missing value for --reason/);
  }

  await assert.rejects(() => gate.runCli(['--unknown-flag']), /unknown argument/);
  await assert.rejects(() => gate.runCli(['--smoke']), /Phase B/);
  await assert.rejects(() => gate.runCli([]), /pass --stage1/);

  // Flag dispatch: --install, --release-check, --install --rebaseline, --rollback, --stage1
  const cfg = tmpDir('cli-dispatch-');
  const inst = await captureStdoutAsync(() => gate.runCli(['--install', '--config-dir', cfg]));
  assert.match(inst.stdout, /install ok/);

  const rel = await captureStdoutAsync(() => gate.runCli(['--release-check', '--config-dir', cfg]));
  assert.deepEqual(JSON.parse(rel.stdout.trim()), { ok: true });

  write('ops/entra-mcp-launch.mjs', '// v2-cli\nrunLauncher({});\n');
  const reb = await captureStdoutAsync(() =>
    gate.runCli(['--install', '--config-dir', cfg, '--rebaseline', '--reason', 'cli-v2']),
  );
  assert.match(reb.stdout, /install ok/);
  assert.match(fs.readFileSync(path.join(cfg, 'bin', 'entra-mcp-launch.mjs'), 'utf8'), /v2-cli/);

  const rb = await captureStdoutAsync(() => gate.runCli(['--rollback', '--config-dir', cfg]));
  const rbOut = JSON.parse(rb.stdout.trim());
  assert.equal(rbOut.ok, true);
  assert.equal(rbOut.restored, 4);
  assert.match(fs.readFileSync(path.join(cfg, 'bin', 'entra-mcp-launch.mjs'), 'utf8'), /\/\/ v1/);

  const stage1Dir = tmpDir('cli-stage1-');
  const st1 = await captureStdoutAsync(() =>
    gate.runCli(['--stage1', '--config-dir', stage1Dir, '--skip-pytest', '--skip-stdio']),
  );
  assert.deepEqual(JSON.parse(st1.stdout.trim()), { ok: true, toolCount: null });
  void ws;
});

test('verifyInstalledLauncherStdio passes JSON-RPC initialize + tools/list and refuses wrong tool count', async () => {
  const py = path.join(
    entraGate.WORKSPACE_ROOT,
    'packages',
    'entra-mcp-server',
    '.venv',
    IS_WIN ? 'Scripts' : 'bin',
    IS_WIN ? 'python.exe' : 'python',
  );
  if (!fs.existsSync(py)) {
    throw new Error(`missing entra venv python: ${py}`);
  }
  const cfg = tmpDir('gate-stdio-');
  entraGate.installBaseline({ configDir: cfg, workspaceRoot: entraGate.WORKSPACE_ROOT });

  const ok = await verifyInstalledLauncherStdio({
    configDir: cfg,
    descriptor: entraGate.DESC,
    expectedServerName: 'entra-ro',
    expectedToolCount: 42,
  });
  assert.deepEqual(ok, { ok: true, toolCount: 42 });

  await assert.rejects(
    () =>
      verifyInstalledLauncherStdio({
        configDir: cfg,
        descriptor: entraGate.DESC,
        expectedServerName: 'entra-ro',
        expectedToolCount: 41,
      }),
    /tool count mismatch: 42 != 41/,
  );

  await assert.rejects(
    () =>
      verifyInstalledLauncherStdio({
        configDir: cfg,
        descriptor: entraGate.DESC,
        expectedServerName: 'wrong-server',
        expectedToolCount: 42,
      }),
    /unexpected serverInfo\.name/,
  );
});

test('entra, intune, and spo-admin gate modules export descriptors, refuse .config stage1, and install without live .env', () => {
  const cases = [
    {
      mod: entraGate,
      envPrefix: 'ENTRA',
      envFileName: 'entra-mcp.env',
      configDirName: 'entra-mcp',
      launchCliName: 'entra-mcp-launch.mjs',
      kernelPackageDir: null,
    },
    {
      mod: intuneGate,
      envPrefix: 'INTUNE',
      envFileName: 'intune-mcp.env',
      configDirName: 'intune-mcp',
      launchCliName: 'intune-mcp-launch.mjs',
      kernelPackageDir: 'packages/m365-mcp-kernel',
    },
    {
      mod: spoGate,
      envPrefix: 'SPO_ADMIN',
      envFileName: 'spo-admin-mcp.env',
      configDirName: 'spo-admin-mcp',
      launchCliName: 'spo-admin-mcp-launch.mjs',
      kernelPackageDir: 'packages/m365-mcp-kernel',
    },
  ];

  const fakeHome = tmpDir('gates-smoke-home-');
  fs.mkdirSync(path.join(fakeHome, '.config'), { recursive: true });

  for (const c of cases) {
    assert.equal(c.mod.DESC.envPrefix, c.envPrefix);
    assert.equal(c.mod.DESC.envFileName, c.envFileName);
    assert.equal(c.mod.DESC.kernelPackageDir, c.kernelPackageDir);
    assert.equal(typeof c.mod.WORKSPACE_ROOT, 'string');
    assert.ok(c.mod.productionConfigDir(fakeHome).endsWith(path.join('.config', c.configDirName)));

    // Stage-1 config-dir refusal
    assert.throws(() => c.mod.assertStage1ConfigDir('', fakeHome), /config-dir/);
    const prodDir = path.join(fakeHome, '.config', c.configDirName);
    fs.mkdirSync(prodDir, { recursive: true });
    assert.throws(() => c.mod.assertStage1ConfigDir(prodDir, fakeHome), /\.config/);

    // Isolated installBaseline writes active.json, bin/, and template only — never live .env
    const cfg = tmpDir(`gate-smoke-${c.configDirName}-`);
    c.mod.installBaseline({ configDir: cfg, workspaceRoot: c.mod.WORKSPACE_ROOT });
    assert.equal(fs.existsSync(path.join(cfg, c.envFileName)), false, `${c.envPrefix} must not write live .env`);
    assert.equal(fs.existsSync(path.join(cfg, `${c.envFileName}.template`)), true);
    assert.equal(fs.existsSync(path.join(cfg, 'baseline', 'active.json')), true);
    assert.equal(fs.existsSync(path.join(cfg, 'bin', c.launchCliName)), true);

    const check = c.mod.releaseCheck({ configDir: cfg, workspaceRoot: c.mod.WORKSPACE_ROOT });
    assert.equal(check.ok, true);
  }
});
