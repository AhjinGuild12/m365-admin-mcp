import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import { ENV_SIZE_CAP, IS_WIN, computeIntegrityManifest } from './m365-mcp-launch-core.mjs';
import {
  atomicWriteFile,
  chmodDir700,
  envText,
  fragments,
  lockWindowsPath,
  syntheticFixtureEnv,
} from './m365-mcp-gate-lib.mjs';
import {
  WORKLOADS,
  collectAllStatuses,
  formatStatusTable,
  inspectWorkload,
  parseArgs,
} from './m365-mcp-status.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const STATUS_CLI = path.join(HERE, 'm365-mcp-status.mjs');

function runWinPs(script) {
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  const ps = path.join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  return execFileSync(ps, ['-NoProfile', '-NonInteractive', '-NoLogo', '-EncodedCommand', encoded], {
    encoding: 'utf8',
    windowsHide: true,
  });
}

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeStubRepo() {
  const root = tmpDir('status-ws-');
  const write = (rel, text) => {
    const abs = path.join(root, rel);
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, text);
  };
  write('packages/m365-mcp-kernel/src/m365_mcp_kernel/graph_client.py', 'x=1\n');
  write('packages/m365-mcp-kernel/pyproject.toml', '[project]\nname="k"\n');
  write('ops/m365-mcp-launch-core.mjs', 'export {}\n');
  write('ops/m365-mcp-gate-lib.mjs', 'export {}\n');
  for (const w of WORKLOADS) {
    const d = w.descriptor;
    write(path.join(d.packageDir, 'src', d.moduleName, 'server.py'), 'x=1\n');
    write(path.join(d.packageDir, 'pyproject.toml'), '[project]\nname="s"\n');
    write(path.join(d.packageDir, 'uv.lock'), 'version=1\n');
    write(path.join(d.packageDir, '.venv', 'pyvenv.cfg'), 'home = /usr\n');
    write(
      path.join(d.packageDir, '.venv', IS_WIN ? 'Scripts' : 'bin', IS_WIN ? 'python.exe' : 'python'),
      'stub\n',
    );
    write(d.launchCliRel, 'export {}\n');
    write(d.gateRel, 'export {}\n');
  }
  return root;
}

function seedBaseline(configRoot, workload, ws) {
  const cfg = path.join(configRoot, workload.configDirName);
  const bdir = path.join(cfg, 'baseline');
  chmodDir700(cfg);
  chmodDir700(bdir);
  const manifest = computeIntegrityManifest(ws, workload.descriptor);
  manifest.workspaceRoot = ws;
  atomicWriteFile(path.join(bdir, 'active.json'), JSON.stringify(manifest), 0o600, { lockWin: IS_WIN });
  return cfg;
}

test('status reports provisioned, expiring_soon, placeholder, missing, and mismatch without leaking secrets', () => {
  const ws = makeStubRepo();
  const cfgRoot = tmpDir('status-cfg-');
  const secret = 'SuperSensitiveSecretTokenValue987654';

  // 1. entra-ro: provisioned
  const entraCfg = seedBaseline(cfgRoot, WORKLOADS[0], ws);
  atomicWriteFile(
    path.join(entraCfg, WORKLOADS[0].descriptor.envFileName),
    envText(syntheticFixtureEnv('ENTRA', { ENTRA_CLIENT_SECRET: secret })),
    0o600,
    { lockWin: IS_WIN },
  );

  // 2. intune-ro: expiring_soon (5 days)
  const intuneCfg = seedBaseline(cfgRoot, WORKLOADS[1], ws);
  const soon = new Date(Date.now() + 5 * 86400 * 1000).toISOString();
  atomicWriteFile(
    path.join(intuneCfg, WORKLOADS[1].descriptor.envFileName),
    envText(syntheticFixtureEnv('INTUNE', { INTUNE_SECRET_EXPIRES: soon })),
    0o600,
    { lockWin: IS_WIN },
  );

  // 3. spo-admin-ro: placeholder
  const spoCfg = seedBaseline(cfgRoot, WORKLOADS[2], ws);
  atomicWriteFile(
    path.join(spoCfg, WORKLOADS[2].descriptor.envFileName),
    envText(syntheticFixtureEnv('SPO_ADMIN', { SPO_ADMIN_CLIENT_SECRET: 'YOUR_CLIENT_SECRET' })),
    0o600,
    { lockWin: IS_WIN },
  );

  // 4. teams-admin-ro: baselined, missing .env
  seedBaseline(cfgRoot, WORKLOADS[3], ws);

  // 5. exchange-admin-ro: tampered source -> mismatch
  seedBaseline(cfgRoot, WORKLOADS[4], ws);
  fs.appendFileSync(path.join(ws, 'packages/exchange-admin-mcp-server/src/exchange_admin_mcp/server.py'), '# drift\n');

  const rows = collectAllStatuses({ configRoot: cfgRoot, expectedWorkspaceRoot: ws });
  const byId = Object.fromEntries(rows.map((r) => [r.id, r]));

  assert.equal(byId['entra-ro'].baseline, 'ok');
  assert.equal(byId['entra-ro'].acl, 'ok');
  assert.equal(byId['entra-ro'].credentials, 'provisioned');
  assert.ok(byId['entra-ro'].expiresInDays >= 85);

  assert.equal(byId['intune-ro'].credentials, 'expiring_soon');
  assert.ok(byId['intune-ro'].expiresInDays <= 6);

  assert.equal(byId['spo-admin-ro'].credentials, 'placeholder');
  assert.equal(byId['teams-admin-ro'].baseline, 'ok');
  assert.equal(byId['teams-admin-ro'].credentials, 'missing');
  assert.equal(byId['exchange-admin-ro'].baseline, 'mismatch');

  const serialized = JSON.stringify(rows) + '\n' + formatStatusTable(rows);
  for (const frag of fragments(secret)) {
    assert.equal(serialized.includes(frag), false, `secret fragment leaked: ${frag}`);
  }
});

test('inspectWorkload reports missing config dir cleanly', () => {
  const row = inspectWorkload({
    workload: WORKLOADS[0],
    configRoot: tmpDir('empty-cfg-'),
    expectedWorkspaceRoot: tmpDir('empty-ws-'),
  });
  assert.equal(row.baseline, 'missing');
  assert.equal(row.credentials, 'missing');
});

test('invalid baseline JSON marks baseline invalid with acl ok, while pre-ACL baseline error leaves acl unchecked', () => {
  const ws = makeStubRepo();
  const cfgRoot = tmpDir('status-bad-json-');

  // 1. Invalid JSON with valid ACL and valid .env
  const cfg = path.join(cfgRoot, WORKLOADS[0].configDirName);
  const bdir = path.join(cfg, 'baseline');
  chmodDir700(cfg);
  chmodDir700(bdir);
  atomicWriteFile(path.join(bdir, 'active.json'), '{not valid json', 0o600, { lockWin: IS_WIN });
  atomicWriteFile(
    path.join(cfg, WORKLOADS[0].descriptor.envFileName),
    envText(syntheticFixtureEnv('ENTRA')),
    0o600,
    { lockWin: IS_WIN },
  );

  const invalidJsonRow = inspectWorkload({
    workload: WORKLOADS[0],
    configRoot: cfgRoot,
    expectedWorkspaceRoot: ws,
  });
  assert.equal(invalidJsonRow.baseline, 'invalid');
  assert.equal(invalidJsonRow.acl, 'ok');
  assert.match(String(invalidJsonRow.detail), /not valid JSON/i);
  assert.equal(invalidJsonRow.credentials, 'provisioned');

  // 2. Pre-ACL non-regular-file baseline error (directory at active.json)
  const dirCfg = path.join(cfgRoot, WORKLOADS[1].configDirName);
  const dirBdir = path.join(dirCfg, 'baseline');
  chmodDir700(dirCfg);
  chmodDir700(dirBdir);
  const activeAsDir = path.join(dirBdir, 'active.json');
  chmodDir700(activeAsDir);

  const preAclRow = inspectWorkload({
    workload: WORKLOADS[1],
    configRoot: cfgRoot,
    expectedWorkspaceRoot: ws,
  });
  assert.equal(preAclRow.baseline, 'invalid');
  assert.equal(preAclRow.acl, 'unchecked');
  assert.match(String(preAclRow.detail), /not a regular file/i);
});

test('active.json with missing, non-string, or relative workspaceRoot is marked invalid', () => {
  const ws = makeStubRepo();
  const cases = [
    { name: 'omitted', mutate: (m) => delete m.workspaceRoot },
    { name: 'number', mutate: (m) => { m.workspaceRoot = 12345; } },
    { name: 'object', mutate: (m) => { m.workspaceRoot = { root: ws }; } },
    { name: 'relative', mutate: (m) => { m.workspaceRoot = 'relative/workspace'; } },
  ];

  for (const tc of cases) {
    const cfgRoot = tmpDir(`status-wsroot-${tc.name}-`);
    const cfg = path.join(cfgRoot, WORKLOADS[0].configDirName);
    const bdir = path.join(cfg, 'baseline');
    chmodDir700(cfg);
    chmodDir700(bdir);
    const manifest = computeIntegrityManifest(ws, WORKLOADS[0].descriptor);
    manifest.workspaceRoot = ws;
    tc.mutate(manifest);
    atomicWriteFile(path.join(bdir, 'active.json'), JSON.stringify(manifest), 0o600, {
      lockWin: IS_WIN,
    });

    const row = inspectWorkload({
      workload: WORKLOADS[0],
      configRoot: cfgRoot,
      expectedWorkspaceRoot: ws,
    });
    assert.equal(row.baseline, 'invalid', `${tc.name}: baseline should be invalid`);
    assert.equal(row.acl, 'ok', `${tc.name}: acl should be ok`);
    assert.equal(row.workspaceRoot, null, `${tc.name}: workspaceRoot should be null`);
    assert.equal(row.detail, 'active baseline missing absolute workspaceRoot');
  }
});

test('workspace_mismatch is reported when recorded workspaceRoot differs from expected', () => {
  const ws1 = makeStubRepo();
  const ws2 = makeStubRepo();
  const cfgRoot = tmpDir('status-wsmismatch-');
  seedBaseline(cfgRoot, WORKLOADS[0], ws1);

  const row = inspectWorkload({
    workload: WORKLOADS[0],
    configRoot: cfgRoot,
    expectedWorkspaceRoot: ws2,
  });
  assert.equal(row.baseline, 'workspace_mismatch');
  assert.equal(row.acl, 'ok');
  assert.equal(row.workspaceRoot, ws1);
  assert.equal(row.detail, `recorded=${ws1}`);
});

test('Windows unprotected dir and permissive .env report acl_error with NTFS detail', { skip: !IS_WIN ? 'Windows NTFS test' : false }, () => {
  const ws = makeStubRepo();

  // 1. Unprotected inherited config dir with both active.json and .env
  const unprotectedRoot = tmpDir('status-unprot-');
  const unprotectedCfg = path.join(unprotectedRoot, WORKLOADS[0].configDirName);
  const unprotectedBdir = path.join(unprotectedCfg, 'baseline');
  fs.mkdirSync(unprotectedBdir, { recursive: true });
  const manifest = computeIntegrityManifest(ws, WORKLOADS[0].descriptor);
  manifest.workspaceRoot = ws;
  fs.writeFileSync(path.join(unprotectedBdir, 'active.json'), JSON.stringify(manifest));
  fs.writeFileSync(
    path.join(unprotectedCfg, WORKLOADS[0].descriptor.envFileName),
    envText(syntheticFixtureEnv('ENTRA')),
  );

  const unprotRow = inspectWorkload({
    workload: WORKLOADS[0],
    configRoot: unprotectedRoot,
    expectedWorkspaceRoot: ws,
  });
  assert.equal(unprotRow.baseline, 'acl_error');
  assert.equal(unprotRow.acl, 'fail');
  assert.equal(unprotRow.credentials, 'acl_error');
  assert.match(String(unprotRow.detail), /Windows NTFS security check failed/i);

  // 2. Locked baseline + config dir, but permissive Users ACE on .env
  const permRoot = tmpDir('status-permenv-');
  const permCfg = seedBaseline(permRoot, WORKLOADS[0], ws);
  const envPath = path.join(permCfg, WORKLOADS[0].descriptor.envFileName);
  atomicWriteFile(envPath, envText(syntheticFixtureEnv('ENTRA')), 0o600, { lockWin: true });
  runWinPs(`
    $acl = [System.IO.File]::GetAccessControl('${envPath.replace(/'/g, "''")}')
    $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'Read', 'Allow')
    $acl.AddAccessRule($rule)
    [System.IO.File]::SetAccessControl('${envPath.replace(/'/g, "''")}', $acl)
  `);

  const permRow = inspectWorkload({
    workload: WORKLOADS[0],
    configRoot: permRoot,
    expectedWorkspaceRoot: ws,
  });
  assert.equal(permRow.acl, 'fail');
  assert.equal(permRow.baseline, 'acl_error');
  assert.equal(permRow.credentials, 'acl_error');
  assert.match(String(permRow.detail), /non-owner principal/i);
});

test('POSIX permissive .env reports acl_error and acl fail', { skip: IS_WIN ? 'POSIX mode test' : false }, () => {
  const ws = makeStubRepo();
  const cfgRoot = tmpDir('status-posix-acl-');
  const cfg = seedBaseline(cfgRoot, WORKLOADS[0], ws);
  const envPath = path.join(cfg, WORKLOADS[0].descriptor.envFileName);
  atomicWriteFile(envPath, envText(syntheticFixtureEnv('ENTRA')), 0o644);

  const row = inspectWorkload({
    workload: WORKLOADS[0],
    configRoot: cfgRoot,
    expectedWorkspaceRoot: ws,
  });
  assert.equal(row.baseline, 'ok');
  assert.equal(row.acl, 'fail');
  assert.equal(row.credentials, 'acl_error');
  assert.match(String(row.detail), /mode is 644/i);
});

test('oversized and non-regular-file .env errors report credentials invalid without failing acl', () => {
  const ws = makeStubRepo();
  const cfgRoot = tmpDir('status-nonacl-env-');

  // 1. Oversized .env with valid baseline
  const cfg1 = seedBaseline(cfgRoot, WORKLOADS[0], ws);
  const oversizedBody = `ENTRA_TENANT_ID=00000000-0000-0000-0000-000000000001\n# ${'A'.repeat(ENV_SIZE_CAP + 128)}\n`;
  atomicWriteFile(path.join(cfg1, WORKLOADS[0].descriptor.envFileName), oversizedBody, 0o600, {
    lockWin: IS_WIN,
  });

  const oversizedRow = inspectWorkload({
    workload: WORKLOADS[0],
    configRoot: cfgRoot,
    expectedWorkspaceRoot: ws,
  });
  assert.equal(oversizedRow.baseline, 'ok');
  assert.equal(oversizedRow.acl, 'ok');
  assert.equal(oversizedRow.credentials, 'invalid');
  assert.match(String(oversizedRow.detail), /too large/i);

  // 2. Oversized .env without baseline -> acl stays unchecked
  const cfg2 = path.join(cfgRoot, WORKLOADS[1].configDirName);
  chmodDir700(cfg2);
  atomicWriteFile(path.join(cfg2, WORKLOADS[1].descriptor.envFileName), oversizedBody, 0o600, {
    lockWin: IS_WIN,
  });

  const noBaseRow = inspectWorkload({
    workload: WORKLOADS[1],
    configRoot: cfgRoot,
    expectedWorkspaceRoot: ws,
  });
  assert.equal(noBaseRow.baseline, 'missing');
  assert.equal(noBaseRow.acl, 'unchecked');
  assert.equal(noBaseRow.credentials, 'invalid');
  assert.match(String(noBaseRow.detail), /too large/i);

  // 3. Directory at .env path -> non-regular-file error, not acl_error
  const cfg3 = seedBaseline(cfgRoot, WORKLOADS[2], ws);
  const envDirPath = path.join(cfg3, WORKLOADS[2].descriptor.envFileName);
  fs.mkdirSync(envDirPath, { mode: 0o700 });
  if (IS_WIN) lockWindowsPath(envDirPath, 'dir');

  const dirEnvRow = inspectWorkload({
    workload: WORKLOADS[2],
    configRoot: cfgRoot,
    expectedWorkspaceRoot: ws,
  });
  assert.equal(dirEnvRow.baseline, 'ok');
  assert.equal(dirEnvRow.acl, 'ok');
  assert.equal(dirEnvRow.credentials, 'invalid');
  assert.match(String(dirEnvRow.detail), /not a regular file/i);
});

test('incomplete, malformed_expiry, and expired credentials are classified accurately', () => {
  const ws = makeStubRepo();
  const cfgRoot = tmpDir('status-creds-');

  // 1. Incomplete (missing secret)
  const cfg1 = seedBaseline(cfgRoot, WORKLOADS[0], ws);
  const incompleteEnv = syntheticFixtureEnv('ENTRA');
  delete incompleteEnv.ENTRA_CLIENT_SECRET;
  atomicWriteFile(path.join(cfg1, WORKLOADS[0].descriptor.envFileName), envText(incompleteEnv), 0o600, {
    lockWin: IS_WIN,
  });

  // 2. Malformed expiry
  const cfg2 = seedBaseline(cfgRoot, WORKLOADS[1], ws);
  atomicWriteFile(
    path.join(cfg2, WORKLOADS[1].descriptor.envFileName),
    envText(syntheticFixtureEnv('INTUNE', { INTUNE_SECRET_EXPIRES: 'not-a-valid-date' })),
    0o600,
    { lockWin: IS_WIN },
  );

  // 3. Expired
  const cfg3 = seedBaseline(cfgRoot, WORKLOADS[2], ws);
  atomicWriteFile(
    path.join(cfg3, WORKLOADS[2].descriptor.envFileName),
    envText(syntheticFixtureEnv('SPO_ADMIN', { SPO_ADMIN_SECRET_EXPIRES: '2020-01-01T00:00:00Z' })),
    0o600,
    { lockWin: IS_WIN },
  );

  const rows = collectAllStatuses({ configRoot: cfgRoot, expectedWorkspaceRoot: ws });
  const byId = Object.fromEntries(rows.map((r) => [r.id, r]));

  assert.equal(byId['entra-ro'].baseline, 'ok');
  assert.equal(byId['entra-ro'].credentials, 'incomplete');

  assert.equal(byId['intune-ro'].baseline, 'ok');
  assert.equal(byId['intune-ro'].credentials, 'malformed_expiry');
  assert.equal(byId['intune-ro'].expiresInDays, null);

  assert.equal(byId['spo-admin-ro'].baseline, 'ok');
  assert.equal(byId['spo-admin-ro'].credentials, 'expired');
  assert.ok(byId['spo-admin-ro'].expiresInDays < 0);
});

test('parseArgs and CLI reject missing, empty, and flag-prefixed values for --config-root and --workspace-root', () => {
  const invalidArgLists = [
    ['--config-root'],
    ['--config-root', ''],
    ['--config-root', '   '],
    ['--config-root', '--json'],
    ['--workspace-root'],
    ['--workspace-root', ''],
    ['--workspace-root', '   '],
    ['--workspace-root', '--config-root'],
    ['--unknown-flag'],
  ];

  for (const argv of invalidArgLists) {
    assert.throws(() => parseArgs(argv), Error, `parseArgs should reject ${JSON.stringify(argv)}`);
  }

  assert.deepEqual(parseArgs(['--json', '--config-root', '/cfg', '--workspace-root', '/ws']), {
    json: true,
    configRoot: '/cfg',
    workspaceRoot: '/ws',
  });

  for (const argv of [
    ['--config-root'],
    ['--config-root', ''],
    ['--config-root', '--json'],
    ['--workspace-root'],
    ['--workspace-root', '--json'],
  ]) {
    const res = spawnSync(process.execPath, [STATUS_CLI, ...argv], { encoding: 'utf8' });
    assert.notEqual(res.status, 0, `CLI should exit non-zero for ${JSON.stringify(argv)}`);
    assert.equal(res.stdout, '');
    assert.match(res.stderr, /m365-mcp-status: missing or invalid value for --(config|workspace)-root/);
  }
});

test('CLI invocation with --json outputs structured JSON for all workloads', () => {
  const ws = makeStubRepo();
  const cfgRoot = tmpDir('status-cli-json-');
  const entraCfg = seedBaseline(cfgRoot, WORKLOADS[0], ws);
  atomicWriteFile(
    path.join(entraCfg, WORKLOADS[0].descriptor.envFileName),
    envText(syntheticFixtureEnv('ENTRA')),
    0o600,
    { lockWin: IS_WIN },
  );

  const res = spawnSync(
    process.execPath,
    [STATUS_CLI, '--json', '--config-root', cfgRoot, '--workspace-root', ws],
    { encoding: 'utf8' },
  );
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stderr, '');
  const parsed = JSON.parse(res.stdout);
  assert.equal(Array.isArray(parsed), true);
  assert.equal(parsed.length, WORKLOADS.length);
  const byId = Object.fromEntries(parsed.map((r) => [r.id, r]));
  assert.equal(byId['entra-ro'].baseline, 'ok');
  assert.equal(byId['entra-ro'].acl, 'ok');
  assert.equal(byId['entra-ro'].credentials, 'provisioned');
  assert.equal(byId['intune-ro'].baseline, 'missing');
  assert.equal(byId['intune-ro'].credentials, 'missing');
});
