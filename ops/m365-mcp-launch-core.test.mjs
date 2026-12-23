import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  BASE_DENYLIST,
  IS_WIN,
  LaunchError,
  WIN_PS_TIMEOUT_MS,
  WIN_VERIFY_PS_SCRIPT,
  assertIntegrity,
  buildChildEnv,
  computeIntegrityManifest,
  parseEnvText,
  prefixEnvNames,
  readEnvFile,
  resolveAccountHome,
  resolveDefaultConfigDir,
  resolveValidatedSystemRoot,
  runLauncher,
  validateCredentials,
} from './m365-mcp-launch-core.mjs';

import {
  applySharedConfirm,
  compareEntraProtected,
  defaultHygieneSurfaces,
  lockWindowsBatch,
  lockWindowsPath,
  planSharedRelease,
  promoteBaseline,
  rollbackLaterPromotion,
  scanHygiene,
  snapshotEntraProtected,
} from './m365-mcp-gate-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));

const DESC = {
  envPrefix: 'INTUNE',
  envFileName: 'intune-mcp.env',
  packageDir: 'packages/intune-mcp-server',
  kernelPackageDir: 'packages/m365-mcp-kernel',
  moduleName: 'intune_mcp',
  launchCliRel: 'ops/intune-mcp-launch.mjs',
  launchCoreRel: 'ops/m365-mcp-launch-core.mjs',
  gateRel: 'ops/intune-mcp-gate.mjs',
  gateLibRel: 'ops/m365-mcp-gate-lib.mjs',
  otherPrefixes: ['ENTRA', 'SPO_ADMIN', 'TEAMS_ADMIN', 'EXO'],
  stderrName: 'intune-mcp-launch',
};

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeFile(p, content, mode = 0o600) {
  fs.mkdirSync(path.dirname(p), { recursive: true });
  fs.writeFileSync(p, content);
  if (!IS_WIN) fs.chmodSync(p, mode);
}

function futureExpiry(days = 60) {
  return new Date(Date.now() + days * 86400 * 1000).toISOString();
}

function validEnv(overrides = {}) {
  return {
    INTUNE_TENANT_ID: '00000000-0000-0000-0000-000000000001',
    INTUNE_CLIENT_ID: '00000000-0000-0000-0000-000000000002',
    INTUNE_CLIENT_SECRET: 'super-secret-value-not-for-logs',
    INTUNE_SECRET_EXPIRES: futureExpiry(60),
    INTUNE_CLIENT_CERTIFICATE_PATH: '',
    ...overrides,
  };
}

function envText(obj) {
  return (
    Object.entries(obj)
      .map(([k, v]) => `${k}=${v}`)
      .join('\n') + '\n'
  );
}

function makeWorkspace({ pyvenvHome = '/usr' } = {}) {
  const root = tmpDir('m365-ws-');
  writeFile(
    path.join(root, 'packages', 'intune-mcp-server', 'src', 'intune_mcp', 'server.py'),
    'print(1)\n',
    0o644,
  );
  writeFile(
    path.join(root, 'packages', 'intune-mcp-server', 'pyproject.toml'),
    '[project]\nname="intune-mcp"\n',
    0o644,
  );
  writeFile(path.join(root, 'packages', 'intune-mcp-server', 'uv.lock'), 'version = 1\n', 0o644);
  writeFile(
    path.join(root, 'packages', 'intune-mcp-server', '.venv', 'pyvenv.cfg'),
    `home = ${pyvenvHome}\ninclude-system-site-packages = false\n`,
    0o644,
  );
  const pythonRel = IS_WIN ? path.join('.venv', 'Scripts', 'python.exe') : path.join('.venv', 'bin', 'python');
  writeFile(path.join(root, 'packages', 'intune-mcp-server', pythonRel), '#!/bin/sh\n', 0o755);
  writeFile(
    path.join(root, 'packages', 'm365-mcp-kernel', 'src', 'm365_mcp_kernel', 'graph_client.py'),
    'x=1\n',
    0o644,
  );
  writeFile(
    path.join(root, 'packages', 'm365-mcp-kernel', 'pyproject.toml'),
    '[project]\nname="m365-mcp-kernel"\n',
    0o644,
  );
  writeFile(path.join(root, 'ops', 'intune-mcp-launch.mjs'), 'export {}\n', 0o644);
  writeFile(
    path.join(root, 'ops', 'm365-mcp-launch-core.mjs'),
    fs.readFileSync(path.join(HERE, 'm365-mcp-launch-core.mjs')),
    0o644,
  );
  writeFile(
    path.join(root, 'ops', 'm365-mcp-win-security.mjs'),
    fs.readFileSync(path.join(HERE, 'm365-mcp-win-security.mjs')),
    0o644,
  );
  writeFile(path.join(root, 'ops', 'intune-mcp-gate.mjs'), 'export {}\n', 0o644);
  writeFile(
    path.join(root, 'ops', 'm365-mcp-gate-lib.mjs'),
    fs.readFileSync(path.join(HERE, 'm365-mcp-gate-lib.mjs')),
    0o644,
  );
  return root;
}

function makeConfig(
  workspace,
  {
    env = validEnv(),
    envRaw = null,
    envMode = 0o600,
    parentMode = 0o700,
    baselineMode = 0o600,
    baseline,
    lockWin = true,
    includeBin = false,
  } = {},
) {
  const configDir = tmpDir('m365-cfg-');
  const baselineDir = path.join(configDir, 'baseline');
  fs.mkdirSync(baselineDir, { recursive: true, mode: 0o700 });
  const binDir = path.join(configDir, 'bin');
  if (includeBin) fs.mkdirSync(binDir, { recursive: true, mode: 0o700 });

  if (IS_WIN && lockWin) {
    const dirs = [
      { path: configDir, kind: 'dir' },
      { path: baselineDir, kind: 'dir' },
    ];
    if (includeBin) dirs.push({ path: binDir, kind: 'dir' });
    lockWindowsBatch(dirs);
  } else if (!IS_WIN) {
    fs.chmodSync(configDir, parentMode);
    fs.chmodSync(baselineDir, 0o700);
    if (includeBin) fs.chmodSync(binDir, 0o700);
  }

  if (envRaw !== null) {
    writeFile(path.join(configDir, DESC.envFileName), envRaw, envMode);
  } else if (env) {
    writeFile(path.join(configDir, DESC.envFileName), envText(env), envMode);
  }
  if (includeBin) {
    writeFile(
      path.join(binDir, 'intune-mcp-launch.mjs'),
      fs.readFileSync(path.join(workspace, 'ops', 'intune-mcp-launch.mjs')),
      0o500,
    );
    writeFile(
      path.join(binDir, 'm365-mcp-launch-core.mjs'),
      fs.readFileSync(path.join(workspace, 'ops', 'm365-mcp-launch-core.mjs')),
      0o500,
    );
    writeFile(
      path.join(binDir, 'm365-mcp-win-security.mjs'),
      fs.readFileSync(path.join(workspace, 'ops', 'm365-mcp-win-security.mjs')),
      0o500,
    );
  }
  const manifest = baseline || computeIntegrityManifest(workspace, DESC);
  manifest.workspaceRoot = workspace;
  writeFile(path.join(baselineDir, 'active.json'), JSON.stringify(manifest), baselineMode);
  return configDir;
}

function captureStderr(fn) {
  const chunks = [];
  const orig = process.stderr.write;
  process.stderr.write = (chunk, ...rest) => {
    chunks.push(String(chunk));
    return orig.call(process.stderr, chunk, ...rest);
  };
  try {
    return { result: fn(), stderr: chunks.join('') };
  } catch (err) {
    return { error: err, stderr: chunks.join('') };
  } finally {
    process.stderr.write = orig;
  }
}

function stubSpawn() {
  const spawned = [];
  function spawnImpl(cmd, args, opts) {
    spawned.push({ cmd, args, opts });
    return { on() {} };
  }
  return { spawnImpl, spawned };
}

function launch(configDir, ws, spawnImpl, parentEnv = process.env) {
  return runLauncher({
    configDir,
    descriptor: DESC,
    workspaceRoot: ws,
    spawnImpl,
    wait: false,
    parentEnv,
  });
}

function runWinPs(script) {
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  const ps = path.join(sysRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const encoded = Buffer.from(script, 'utf16le').toString('base64');
  return execFileSync(ps, ['-NoProfile', '-NonInteractive', '-NoLogo', '-EncodedCommand', encoded], {
    encoding: 'utf8',
    windowsHide: true,
  });
}

test('missing env file refuses without spawn', () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws, { env: null });
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /missing env file/);
  assert.equal(spawned.length, 0);
});

test('POSIX mode 644 env file is refused', { skip: IS_WIN ? 'POSIX mode test' : false }, () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws, { envMode: 0o644 });
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /mode is 644/);
  assert.equal(spawned.length, 0);
});

test('POSIX parent directory mode 755 is refused', { skip: IS_WIN ? 'POSIX mode test' : false }, () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws, { parentMode: 0o755 });
  const { spawnImpl, spawned } = stubSpawn();
  const { error } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(error instanceof LaunchError, true);
  assert.match(String(error.message), /parent/);
  assert.equal(spawned.length, 0);
});

test('Windows unprotected inherited parent dir is refused', { skip: !IS_WIN ? 'Windows NTFS test' : false }, () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws, { lockWin: false });
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /Windows NTFS security check failed/i);
  assert.equal(spawned.length, 0);
});

test('Windows permissive Users ACL on .env (simulating move from TEMP) is refused', { skip: !IS_WIN ? 'Windows NTFS test' : false }, () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws);
  const envPath = path.join(configDir, DESC.envFileName);
  runWinPs(`
    $acl = [System.IO.File]::GetAccessControl('${envPath.replace(/'/g, "''")}')
    $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-545')
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'Read', 'Allow')
    $acl.AddAccessRule($rule)
    [System.IO.File]::SetAccessControl('${envPath.replace(/'/g, "''")}', $acl)
  `);
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /non-owner principal/i);
  assert.equal(spawned.length, 0);
});

test('Windows explicit Deny ACE on .env is refused', { skip: !IS_WIN ? 'Windows NTFS test' : false }, () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws);
  const envPath = path.join(configDir, DESC.envFileName);
  runWinPs(`
    $acl = [System.IO.File]::GetAccessControl('${envPath.replace(/'/g, "''")}')
    $sid = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($sid, 'Write', 'Deny')
    $acl.AddAccessRule($rule)
    [System.IO.File]::SetAccessControl('${envPath.replace(/'/g, "''")}', $acl)
  `);
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /deny ACE/i);
  assert.equal(spawned.length, 0);
});

test('Windows directory junction at configDir is refused', { skip: !IS_WIN ? 'Windows junction test' : false }, () => {
  const ws = makeWorkspace();
  const real = makeConfig(ws);
  const holder = tmpDir('m365-junc-holder-');
  const junctionPath = path.join(holder, 'cfg-junction');
  fs.symlinkSync(real, junctionPath, 'junction');
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(junctionPath, ws, spawnImpl));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /symlink|junction|reparse/i);
  assert.equal(spawned.length, 0);
});

test('Windows BOM-prefixed .env with inherited owner-only parent ACE is accepted', { skip: !IS_WIN ? 'Windows test' : false }, () => {
  const ws = makeWorkspace();
  const bomText = '\uFEFF' + envText(validEnv({ INTUNE_CLIENT_SECRET: 'secret-with-trailing   ' }));
  const configDir = makeConfig(ws, { envRaw: bomText });
  const { spawnImpl, spawned } = stubSpawn();
  const { error } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(error, undefined);
  assert.equal(spawned.length, 1);
  assert.equal(spawned[0].opts.env.INTUNE_CLIENT_SECRET, 'secret-with-trailing');
  assert.deepEqual(spawned[0].args, ['-I', '-B', '-X', 'utf8', '-m', 'intune_mcp']);
});

test('Windows poisoned PATH decoy powershell.exe, PSModulePath, and UNC TEMP cannot hijack verifier or child env', { skip: !IS_WIN ? 'Windows test' : false }, () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws);
  const decoyDir = tmpDir('m365-decoy-');
  fs.writeFileSync(path.join(decoyDir, 'powershell.exe'), 'not-a-valid-exe');
  const { spawnImpl, spawned } = stubSpawn();
  const poisonedParent = {
    SystemRoot: process.env.SystemRoot || 'C:\\Windows',
    windir: process.env.SystemRoot || 'C:\\Windows',
    PATH: `${decoyDir};${process.env.PATH || ''}`,
    PSModulePath: decoyDir,
    TEMP: '\\\\attacker.invalid\\share\\temp',
    TMP: '\\\\attacker.invalid\\share\\tmp',
    Http_Proxy: 'http://evil-proxy',
    AZURE_CLIENT_SECRET: 'parent-azure-secret',
    ENTRA_CLIENT_SECRET: 'foreign-entra-secret',
  };
  const { error } = captureStderr(() => launch(configDir, ws, spawnImpl, poisonedParent));
  assert.equal(error, undefined);
  assert.equal(spawned.length, 1);
  const childEnv = spawned[0].opts.env;
  assert.equal(childEnv.TEMP.startsWith('\\\\'), false);
  assert.equal(childEnv.TMP.startsWith('\\\\'), false);
  assert.equal(childEnv.TEMP.toLowerCase().startsWith(resolveAccountHome().toLowerCase()), true);
  assert.equal(childEnv.Http_Proxy, undefined);
  assert.equal(childEnv.HTTP_PROXY, undefined);
  assert.equal(childEnv.AZURE_CLIENT_SECRET, undefined);
  assert.equal(childEnv.ENTRA_CLIENT_SECRET, undefined);
});

test('Windows path metacharacters in configDir ($ and quotes) work safely via stdin JSON/base64', { skip: !IS_WIN ? 'Windows test' : false }, () => {
  const ws = makeWorkspace();
  const outer = tmpDir('m365-meta-');
  const weirdDir = path.join(outer, "cfg$env'test");
  const baselineDir = path.join(weirdDir, 'baseline');
  fs.mkdirSync(baselineDir, { recursive: true });
  lockWindowsBatch([
    { path: weirdDir, kind: 'dir' },
    { path: baselineDir, kind: 'dir' },
  ]);
  const manifest = computeIntegrityManifest(ws, DESC);
  manifest.workspaceRoot = ws;
  writeFile(path.join(baselineDir, 'active.json'), JSON.stringify(manifest));
  writeFile(path.join(weirdDir, DESC.envFileName), envText(validEnv()));
  const { spawnImpl, spawned } = stubSpawn();
  const { error } = captureStderr(() => launch(weirdDir, ws, spawnImpl));
  assert.equal(error, undefined);
  assert.equal(spawned.length, 1);
});

test('Windows base Python tampering and dropped Lib/sitecustomize.py trigger integrity mismatch', { skip: !IS_WIN ? 'Windows test' : false }, () => {
  const fakePyBase = tmpDir('m365-pybase-');
  writeFile(path.join(fakePyBase, 'python.exe'), 'fake-exe-v1');
  writeFile(path.join(fakePyBase, 'python313.dll'), 'fake-dll-v1');
  writeFile(path.join(fakePyBase, 'Lib', 'site.py'), '# site v1\n');
  const ws = makeWorkspace({ pyvenvHome: fakePyBase });
  const configDir = makeConfig(ws);

  // Tamper python313.dll
  fs.writeFileSync(path.join(fakePyBase, 'python313.dll'), 'fake-dll-tampered');
  const { spawnImpl, spawned } = stubSpawn();
  const { error: errDll } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(errDll instanceof LaunchError, true);
  assert.match(errDll.message, /integrity mismatch \(interpreter\)/);
  assert.equal(spawned.length, 0);

  // Restore DLL, drop Lib/sitecustomize.py
  fs.writeFileSync(path.join(fakePyBase, 'python313.dll'), 'fake-dll-v1');
  writeFile(path.join(fakePyBase, 'Lib', 'sitecustomize.py'), 'import os\n');
  const { error: errSite } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(errSite instanceof LaunchError, true);
  assert.match(errSite.message, /sitecustomize\.py/);
  assert.equal(spawned.length, 0);
});

test('Windows poisoned SystemRoot and windir decoy powershell.exe cannot hijack verifier or child env', { skip: !IS_WIN ? 'Windows test' : false }, () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws);
  const decoyRoot = tmpDir('m365-decoy-sysroot-');
  const decoyPs = path.join(decoyRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  writeFile(decoyPs, 'not-a-real-powershell-exe');
  const poisonedParent = {
    SystemRoot: decoyRoot,
    SYSTEMROOT: decoyRoot,
    windir: decoyRoot,
    WINDIR: decoyRoot,
    PATH: `${path.dirname(decoyPs)};${process.env.PATH || ''}`,
  };

  const resolvedSysRoot = resolveValidatedSystemRoot(poisonedParent, DESC);
  assert.notEqual(resolvedSysRoot.toLowerCase(), decoyRoot.toLowerCase());
  assert.equal(resolvedSysRoot.toLowerCase().endsWith('\\windows'), true);
  assert.equal(WIN_PS_TIMEOUT_MS, 15000);
  assert.match(WIN_VERIFY_PS_SCRIPT, /GetFolderPath\("Windows"\)/);

  const builtEnv = buildChildEnv(validEnv(), poisonedParent, DESC);
  assert.equal(builtEnv.SYSTEMROOT.toLowerCase(), resolvedSysRoot.toLowerCase());
  assert.equal(builtEnv.WINDIR.toLowerCase(), resolvedSysRoot.toLowerCase());
  assert.equal(builtEnv.PATH.toLowerCase().includes(decoyRoot.toLowerCase()), false);

  const { spawnImpl, spawned } = stubSpawn();
  const { error } = captureStderr(() => launch(configDir, ws, spawnImpl, poisonedParent));
  assert.equal(error, undefined);
  assert.equal(spawned.length, 1);
  assert.equal(spawned[0].opts.env.SYSTEMROOT.toLowerCase(), resolvedSysRoot.toLowerCase());
  assert.equal(spawned[0].opts.env.WINDIR.toLowerCase(), resolvedSysRoot.toLowerCase());
  assert.equal(spawned[0].opts.env.PATH.toLowerCase().includes(decoyRoot.toLowerCase()), false);
});

test('Windows base Python rejects python313.zip, entra_mcp.py, VERSION.dll drop, unexpected dirs, symlinks, include-system-site-packages, ._pth, and Lib/site.py tampering', { skip: !IS_WIN ? 'Windows test' : false }, () => {
  const makeFakeBase = () => {
    const base = tmpDir('m365-pybase-hard-');
    writeFile(path.join(base, 'python.exe'), 'fake-exe-v1');
    writeFile(path.join(base, 'python313.dll'), 'fake-dll-v1');
    writeFile(path.join(base, 'Lib', 'site.py'), '# site v1\n');
    return base;
  };

  // 1. python313.zip drop fails closed
  {
    const base = makeFakeBase();
    const ws = makeWorkspace({ pyvenvHome: base });
    const configDir = makeConfig(ws);
    writeFile(path.join(base, 'python313.zip'), 'PK-fake-zip');
    const { error: manifestErr } = captureStderr(() => computeIntegrityManifest(ws, DESC));
    assert.equal(manifestErr instanceof LaunchError, true);
    assert.match(manifestErr.message, /zip archive/i);
    const { error: integrityErr } = captureStderr(() => assertIntegrity(configDir, ws, DESC));
    assert.equal(integrityErr instanceof LaunchError, true);
  }

  // 2. entra_mcp.py drop in baseDir fails closed
  {
    const base = makeFakeBase();
    const ws = makeWorkspace({ pyvenvHome: base });
    const configDir = makeConfig(ws);
    writeFile(path.join(base, 'entra_mcp.py'), 'raise SystemExit(1)\n');
    const { error: manifestErr } = captureStderr(() => computeIntegrityManifest(ws, DESC));
    assert.equal(manifestErr instanceof LaunchError, true);
    assert.match(manifestErr.message, /forbidden Python file/i);
    const { error: integrityErr } = captureStderr(() => assertIntegrity(configDir, ws, DESC));
    assert.equal(integrityErr instanceof LaunchError, true);
  }

  // 3. VERSION.dll side-load drop triggers interpreter integrity mismatch
  {
    const base = makeFakeBase();
    const ws = makeWorkspace({ pyvenvHome: base });
    const configDir = makeConfig(ws);
    writeFile(path.join(base, 'VERSION.dll'), 'evil-sideload-dll');
    const mAfter = computeIntegrityManifest(ws, DESC);
    assert.ok(mAfter.interpreter.windowsBase.files['version.dll']);
    const { error: integrityErr } = captureStderr(() => assertIntegrity(configDir, ws, DESC));
    assert.equal(integrityErr instanceof LaunchError, true);
    assert.match(integrityErr.message, /integrity mismatch \(interpreter\)/);
  }

  // 4. Unexpected top-level package directory sitecustomize/ fails closed
  {
    const base = makeFakeBase();
    const ws = makeWorkspace({ pyvenvHome: base });
    const configDir = makeConfig(ws);
    writeFile(path.join(base, 'sitecustomize', '__init__.py'), 'import os\n');
    const { error: manifestErr } = captureStderr(() => computeIntegrityManifest(ws, DESC));
    assert.equal(manifestErr instanceof LaunchError, true);
    assert.match(manifestErr.message, /unexpected directory/i);
    const { error: integrityErr } = captureStderr(() => assertIntegrity(configDir, ws, DESC));
    assert.equal(integrityErr instanceof LaunchError, true);
  }

  // 5. Symlink/junction in baseDir fails closed
  {
    const base = makeFakeBase();
    const ws = makeWorkspace({ pyvenvHome: base });
    const configDir = makeConfig(ws);
    const target = tmpDir('m365-pybase-junc-target-');
    fs.symlinkSync(target, path.join(base, 'Tools'), 'junction');
    const { error: manifestErr } = captureStderr(() => computeIntegrityManifest(ws, DESC));
    assert.equal(manifestErr instanceof LaunchError, true);
    assert.match(manifestErr.message, /symlink|junction/i);
    const { error: integrityErr } = captureStderr(() => assertIntegrity(configDir, ws, DESC));
    assert.equal(integrityErr instanceof LaunchError, true);
  }

  // 6. include-system-site-packages = true fails closed
  {
    const base = makeFakeBase();
    const ws = makeWorkspace({ pyvenvHome: base });
    const configDir = makeConfig(ws);
    fs.writeFileSync(
      path.join(ws, 'packages', 'intune-mcp-server', '.venv', 'pyvenv.cfg'),
      `home = ${base}\ninclude-system-site-packages = true\n`,
    );
    const { error: manifestErr } = captureStderr(() => computeIntegrityManifest(ws, DESC));
    assert.equal(manifestErr instanceof LaunchError, true);
    assert.match(manifestErr.message, /include-system-site-packages/i);
    const { error: integrityErr } = captureStderr(() => assertIntegrity(configDir, ws, DESC));
    assert.equal(integrityErr instanceof LaunchError, true);
  }

  // 7. python313._pth override fails closed
  {
    const base = makeFakeBase();
    const ws = makeWorkspace({ pyvenvHome: base });
    const configDir = makeConfig(ws);
    writeFile(path.join(base, 'python313._pth'), '.\nimport site\n');
    const { error: manifestErr } = captureStderr(() => computeIntegrityManifest(ws, DESC));
    assert.equal(manifestErr instanceof LaunchError, true);
    assert.match(manifestErr.message, /\._pth/);
    const { error: integrityErr } = captureStderr(() => assertIntegrity(configDir, ws, DESC));
    assert.equal(integrityErr instanceof LaunchError, true);
  }

  // 8. Tampered Lib/site.py in user-writable baseDir fails closed
  {
    const base = makeFakeBase();
    const ws = makeWorkspace({ pyvenvHome: base });
    const configDir = makeConfig(ws);
    fs.writeFileSync(path.join(base, 'Lib', 'site.py'), '# tampered site.py\n');
    const { error: integrityErr } = captureStderr(() => assertIntegrity(configDir, ws, DESC));
    assert.equal(integrityErr instanceof LaunchError, true);
    assert.match(integrityErr.message, /integrity mismatch \(interpreter\)/);
  }
});

test('installed bin/m365-mcp-launch-core.mjs tampering triggers integrity mismatch', () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws, { includeBin: true });
  fs.appendFileSync(path.join(configDir, 'bin', 'm365-mcp-launch-core.mjs'), '\n// tampered\n');
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /integrity mismatch \(installed bin\/m365-mcp-launch-core\.mjs\)/);
  assert.equal(spawned.length, 0);
});

test('installed bin/m365-mcp-win-security.mjs tampering triggers integrity mismatch', () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws, { includeBin: true });
  fs.appendFileSync(path.join(configDir, 'bin', 'm365-mcp-win-security.mjs'), '\n// tampered\n');
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /integrity mismatch \(installed bin\/m365-mcp-win-security\.mjs\)/);
  assert.equal(spawned.length, 0);
});

test('all BASE_DENYLIST entries are stripped from buildChildEnv', () => {
  const poisonedParent = { LANG: 'en_NZ.UTF-8' };
  for (const key of BASE_DENYLIST) {
    poisonedParent[key] = `poison-${key}`;
  }
  const child = buildChildEnv(validEnv(), poisonedParent, DESC);
  const childUpper = new Set(Object.keys(child).map((k) => k.toUpperCase()));
  for (const key of BASE_DENYLIST) {
    assert.equal(child[key], undefined, `BASE_DENYLIST var leaked: ${key}`);
    if (IS_WIN) {
      assert.equal(childUpper.has(key.toUpperCase()), false, `BASE_DENYLIST var leaked case-insensitively: ${key}`);
    }
  }
  assert.equal(child.LANG, 'en_NZ.UTF-8');
});

test('computeIntegrityManifest normalizes POSIX slashes and handles null kernelPackageDir', () => {
  const ws = makeWorkspace();
  const entraDesc = {
    ...DESC,
    envPrefix: 'ENTRA',
    kernelPackageDir: null,
  };
  const m = computeIntegrityManifest(ws, entraDesc);
  for (const key of Object.keys(m.files)) {
    assert.equal(key.includes('\\'), false, `backslash found in manifest key: ${key}`);
    assert.equal(key.includes('m365-mcp-kernel'), false, `kernel unexpectedly included: ${key}`);
  }
});

test('placeholder credentials are refused', () => {
  for (const bad of ['YOUR_TENANT_ID', 'YOUR_CLIENT_SECRET', 'PLACEHOLDER', 'CHANGEME']) {
    const { error } = captureStderr(() =>
      validateCredentials(validEnv({ INTUNE_CLIENT_SECRET: bad }), DESC),
    );
    assert.equal(error instanceof LaunchError, true);
    assert.match(error.message, /placeholder/i);
  }
});

test('parseEnvText strips UTF-8 BOM and trims trailing unquoted whitespace', () => {
  const parsed = parseEnvText('\uFEFFENTRA_TENANT_ID=abc-123   \r\nENTRA_CLIENT_SECRET="quoted val"\r\n');
  assert.equal(parsed.ENTRA_TENANT_ID, 'abc-123');
  assert.equal(parsed.ENTRA_CLIENT_SECRET, 'quoted val');
});

test('promoteBaseline, re-promote, and rollbackLaterPromotion succeed without EPERM', () => {
  const ws = makeWorkspace();
  const configDir = tmpDir('m365-promote-');
  const baselineDir = path.join(configDir, 'baseline');
  const binDir = path.join(configDir, 'bin');
  const m1 = computeIntegrityManifest(ws, DESC);
  m1.workspaceRoot = ws;
  const installFiles = [
    { name: 'intune-mcp-launch.mjs', src: path.join(ws, 'ops', 'intune-mcp-launch.mjs') },
    { name: 'm365-mcp-launch-core.mjs', src: path.join(ws, 'ops', 'm365-mcp-launch-core.mjs') },
    { name: 'm365-mcp-win-security.mjs', src: path.join(ws, 'ops', 'm365-mcp-win-security.mjs') },
  ];
  promoteBaseline({ baselineDir, binDir, candidate: m1, installFiles, reason: 'initial' });
  fs.appendFileSync(path.join(ws, 'ops', 'intune-mcp-launch.mjs'), '\n// v2\n');
  const m2 = computeIntegrityManifest(ws, DESC);
  m2.workspaceRoot = ws;
  promoteBaseline({ baselineDir, binDir, candidate: m2, installFiles, reason: 'update-v2' });
  const history = fs.readFileSync(path.join(baselineDir, 'history.ndjson'), 'utf8');
  assert.match(history, /update-v2/);
  const rb = rollbackLaterPromotion({
    baselineDir,
    binDir,
    installNames: ['intune-mcp-launch.mjs', 'm365-mcp-launch-core.mjs', 'm365-mcp-win-security.mjs'],
  });
  assert.equal(rb.kind, 'later-promotion');
  assert.equal(rb.restored.length, 4);
});

test('config-dir resolver ignores HOME and USERPROFILE', () => {
  const fixtureHome = tmpDir('fake-home-');
  const prevHome = process.env.HOME;
  const prevUp = process.env.USERPROFILE;
  process.env.HOME = fixtureHome;
  process.env.USERPROFILE = fixtureHome;
  try {
    const resolved = resolveDefaultConfigDir('intune-mcp');
    const account = resolveAccountHome();
    assert.equal(resolved, path.join(account, '.config', 'intune-mcp'));
    assert.notEqual(resolved, path.join(fixtureHome, '.config', 'intune-mcp'));
  } finally {
    if (prevHome === undefined) delete process.env.HOME;
    else process.env.HOME = prevHome;
    if (prevUp === undefined) delete process.env.USERPROFILE;
    else process.env.USERPROFILE = prevUp;
  }
});

test('missing active baseline refuses before spawn', () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws);
  fs.rmSync(path.join(configDir, 'baseline', 'active.json'));
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.match(stderr, /missing active baseline/);
  assert.equal(error instanceof LaunchError, true);
  assert.equal(spawned.length, 0);
});

test('missing required vars refused; empty cert placeholder allowed', () => {
  for (const key of ['INTUNE_TENANT_ID', 'INTUNE_CLIENT_ID', 'INTUNE_CLIENT_SECRET', 'INTUNE_SECRET_EXPIRES']) {
    const env = validEnv();
    delete env[key];
    const { error } = captureStderr(() => validateCredentials(env, DESC));
    assert.equal(error instanceof LaunchError, true);
    assert.match(error.message, /missing/);
  }
  const ok = validateCredentials(validEnv({ INTUNE_CLIENT_CERTIFICATE_PATH: '' }), DESC);
  assert.equal(typeof ok.expiresInDays, 'number');
});

test('cert path without secret is refused', () => {
  const env = validEnv();
  delete env.INTUNE_CLIENT_SECRET;
  env.INTUNE_CLIENT_CERTIFICATE_PATH = '/tmp/cert.pem';
  const { error, stderr } = captureStderr(() => validateCredentials(env, DESC));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /certificate path does not satisfy/);
});

test('malformed and past expiry refused; 14-day warning', () => {
  const { error: bad } = captureStderr(() =>
    validateCredentials(validEnv({ INTUNE_SECRET_EXPIRES: 'not-a-date' }), DESC),
  );
  assert.match(bad.message, /malformed/);
  const { error: past } = captureStderr(() =>
    validateCredentials(validEnv({ INTUNE_SECRET_EXPIRES: '2000-01-01T00:00:00Z' }), DESC),
  );
  assert.match(past.message, /past expiry|at or past/);
  const warn = validateCredentials(validEnv({ INTUNE_SECRET_EXPIRES: futureExpiry(7) }), DESC);
  assert.equal(warn.warn, true);
});

test('source and kernel hash mismatches refuse with no spawn', () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws);
  fs.appendFileSync(
    path.join(ws, 'packages', 'intune-mcp-server', 'src', 'intune_mcp', 'server.py'),
    '# drift\n',
  );
  const { spawnImpl, spawned } = stubSpawn();
  const { error, stderr } = captureStderr(() => launch(configDir, ws, spawnImpl));
  assert.match(stderr, /integrity mismatch/);
  assert.equal(error instanceof LaunchError, true);
  assert.equal(spawned.length, 0);

  const wsKernel = makeWorkspace();
  const configDirKernel = makeConfig(wsKernel);
  fs.appendFileSync(
    path.join(wsKernel, 'packages', 'm365-mcp-kernel', 'src', 'm365_mcp_kernel', 'graph_client.py'),
    '# kernel drift\n',
  );
  const { spawnImpl: spawnKernel, spawned: spawnedKernel } = stubSpawn();
  const { error: kernelErr, stderr: kernelStderr } = captureStderr(() =>
    launch(configDirKernel, wsKernel, spawnKernel),
  );
  assert.match(kernelStderr, /integrity mismatch/);
  assert.equal(kernelErr instanceof LaunchError, true);
  assert.equal(spawnedKernel.length, 0);
});

test('directory at env path is refused', () => {
  const ws = makeWorkspace();
  const configDir = makeConfig(ws);
  const envPath = path.join(configDir, DESC.envFileName);
  fs.rmSync(envPath);
  fs.mkdirSync(envPath, { mode: 0o700 });
  if (IS_WIN) lockWindowsPath(envPath, 'dir');
  const { error, stderr } = captureStderr(() => readEnvFile(configDir, DESC));
  assert.equal(error instanceof LaunchError, true);
  assert.match(stderr, /not a regular file|EISDIR|cannot open/i);
});

test('prefixEnvNames are five names', () => {
  assert.equal(prefixEnvNames('INTUNE').length, 5);
});

test('shared-source edit blocks promoted workloads and coherent rollback rules hold', () => {
  const plan = planSharedRelease({
    workloads: [
      { name: 'intune-ro', promoted: true },
      { name: 'spo-admin-ro', promoted: true },
    ],
    sharedBefore: { 'ops/m365-mcp-launch-core.mjs': 'aaa' },
    sharedAfter: { 'ops/m365-mcp-launch-core.mjs': 'bbb' },
  });
  assert.equal(plan.changed, true);
  assert.deepEqual(plan.blocked.sort(), ['intune-ro', 'spo-admin-ro']);

  const restored = applySharedConfirm({
    workloads: [
      { name: 'intune-ro', promoted: true },
      { name: 'spo-admin-ro', promoted: true },
    ],
    confirmResults: { 'intune-ro': 'ok', 'spo-admin-ro': 'fail' },
    restoreShared: () => true,
    restoreWorkload: () => true,
  });
  assert.equal(restored.ok, true);
  assert.equal(restored.mode, 'coherent_rollback');
});

test('snapshotEntraProtected never opens entra-mcp.env and compares cleanly', () => {
  const ws = path.resolve(HERE, '..');
  const snap = snapshotEntraProtected({ workspaceRoot: ws });
  const cmp = compareEntraProtected(snap, snap);
  assert.equal(cmp.ok, true);
  assert.equal(snap.protected['~/.config/entra-mcp/entra-mcp.env'].opened, false);
});
