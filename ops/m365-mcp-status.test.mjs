import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { IS_WIN, computeIntegrityManifest } from './m365-mcp-launch-core.mjs';
import { atomicWriteFile, chmodDir700, envText, fragments, syntheticFixtureEnv } from './m365-mcp-gate-lib.mjs';
import { WORKLOADS, collectAllStatuses, formatStatusTable, inspectWorkload } from './m365-mcp-status.mjs';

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
