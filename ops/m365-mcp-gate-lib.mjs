import { spawn, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
  IS_WIN,
  LaunchError,
  assertIntegrity,
  computeIntegrityManifest,
  normalizePrefix,
  readActiveBaseline,
  readEnvFile,
  runLauncher,
  serverPaths,
  stripExtendedPrefix,
} from './m365-mcp-launch-core.mjs';
import { atomicWriteFile, lockWindowsBatch } from './m365-mcp-win-acl.mjs';
import { defaultHygieneSurfaces, fragments, scanHygiene } from './m365-mcp-hygiene.mjs';
import { promoteBaseline, rollbackLaterPromotion } from './m365-mcp-baseline.mjs';

export * from './m365-mcp-win-acl.mjs';
export * from './m365-mcp-hygiene.mjs';
export * from './m365-mcp-baseline.mjs';

export const PYTEST_TIMEOUT_MS = 180000;

export function envText(obj) {
  return Object.entries(obj).map(([k, v]) => `${k}=${v}`).join('\n') + '\n';
}

export function setsEqual(a, b) {
  const A = new Set(a);
  const B = new Set(b);
  if (A.size !== B.size) return false;
  for (const x of A) if (!B.has(x)) return false;
  return true;
}

export function runCaptured(cmd, args, opts = {}) {
  const child = spawn(cmd, args, {
    cwd: opts.cwd,
    env: opts.env || process.env,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  child.stdout.on('data', (d) => {
    stdout += d.toString();
  });
  child.stderr.on('data', (d) => {
    stderr += d.toString();
  });
  const timeoutMs = opts.timeoutMs || 120000;
  return new Promise((resolve) => {
    const t = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {}
      resolve({ code: 124, stdout, stderr: stderr + '\ntimeout', timedOut: true });
    }, timeoutMs);
    child.on('exit', (code) => {
      clearTimeout(t);
      resolve({ code: code ?? 1, stdout, stderr, timedOut: false });
    });
    child.on('error', (err) => {
      clearTimeout(t);
      resolve({ code: 1, stdout, stderr: String(err.message), timedOut: false });
    });
  });
}

export function captureStderr(fn) {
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

export function staticCliCheck(cliSource) {
  const reasons = [];
  if (/process\.argv/.test(cliSource)) reasons.push('reads process.argv');
  if (/process\.env/.test(cliSource)) reasons.push('reads process.env');
  if (/path\.resolve\(\s*here\s*,\s*['"]\.\.['"]\s*\)/.test(cliSource)) {
    reasons.push('derives workspaceRoot from dirname(self)/..');
  }
  if (!/runLauncher\(/.test(cliSource)) {
    reasons.push('CLI does not call runLauncher');
  }
  return { ok: reasons.length === 0, reasons };
}

export function makeFixtureConfig({
  baseline,
  env,
  envFileName,
  parentMode = 0o700,
  envMode = 0o600,
  baselineMode = 0o600,
} = {}) {
  const configDir = fs.mkdtempSync(path.join(os.tmpdir(), 'm365-gate-cfg-'));
  const bdir = path.join(configDir, 'baseline');
  fs.mkdirSync(bdir, { mode: 0o700 });
  if (IS_WIN) {
    lockWindowsBatch([
      { path: configDir, kind: 'dir' },
      { path: bdir, kind: 'dir' },
    ]);
  } else {
    fs.chmodSync(configDir, parentMode);
    fs.chmodSync(bdir, 0o700);
  }
  if (env) {
    const dest = path.join(configDir, envFileName);
    fs.writeFileSync(dest, envText(env));
    if (!IS_WIN) fs.chmodSync(dest, envMode);
  }
  if (baseline) {
    const active = { ...baseline, state: 'active' };
    const activeDest = path.join(bdir, 'active.json');
    fs.writeFileSync(activeDest, JSON.stringify(active));
    if (!IS_WIN) fs.chmodSync(activeDest, baselineMode);
  }
  return configDir;
}

function parseStatusClass(error) {
  const text = typeof error === 'string' ? error : JSON.stringify(error ?? '');
  if (/\b4xx\b/.test(text)) return '4xx';
  if (/\b5xx\b/.test(text)) return '5xx';
  if (/\bauth\b/.test(text)) return 'auth';
  return 'other';
}

export function evaluateProbe(spec, message) {
  const targetMissing = !spec || spec.targetPresent === false || spec.missingTarget === true;
  if (targetMissing) {
    return { status: 'skipped', statusClass: null };
  }
  if (message && message.error) {
    return { status: 'fail', statusClass: parseStatusClass(message.error) };
  }
  const payload = message && (message.result ?? message.payload ?? message);
  const body = payload && typeof payload === 'object' ? payload : {};
  if (spec.kind === 'single' || spec.expectedId != null) {
    const id = body.id;
    const expected = spec.expectedId;
    if (typeof id !== 'string' || typeof expected !== 'string' || id.toLowerCase() !== expected.toLowerCase()) {
      return { status: 'fail', statusClass: null };
    }
    return { status: 'pass', statusClass: null };
  }
  if (body.complete === false && (body.stop_reason === 'page_error' || body.stop_reason === 'throttling_exhausted')) {
    return { status: 'unresolved', statusClass: body.error_class || null };
  }
  if (body.complete === true) {
    return { status: 'pass', statusClass: null };
  }
  if (spec.bounded === true && body.stop_reason === 'item_cap') {
    return { status: 'pass', statusClass: null };
  }
  if (body.complete === false) {
    return { status: 'unresolved', statusClass: body.error_class || null };
  }
  return { status: 'fail', statusClass: null };
}

export function evaluateProbeMatrix(probeMatrix, byTarget, messages) {
  return probeMatrix.map((probe) => {
    const value = byTarget[probe.target];
    const missing = probe.target !== 'none' && (!value || String(value).trim() === '');
    const spec = {
      tool: probe.tool,
      bounded: probe.bounded === true,
      kind: probe.kind,
      expectedId: probe.kind === 'single' ? value : undefined,
      targetPresent: !missing,
    };
    const message = messages && messages[probe.tool];
    const verdict = evaluateProbe(spec, missing ? null : message);
    return { tool: probe.tool, ...verdict };
  });
}

function canonicalizeWithExistingAncestor(targetPath) {
  let cur = path.resolve(targetPath);
  const tail = [];
  while (!fs.existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) break;
    tail.unshift(path.basename(cur));
    cur = parent;
  }
  let realBase = cur;
  if (fs.existsSync(cur)) {
    try {
      realBase = stripExtendedPrefix(fs.realpathSync.native(cur));
    } catch {
      realBase = cur;
    }
  }
  return tail.length ? path.join(realBase, ...tail) : realBase;
}

export function assertStage1ConfigDir(configDir, home = os.userInfo().homedir) {
  if (!configDir) {
    throw new Error('stage1 requires --config-dir');
  }
  const resolved = canonicalizeWithExistingAncestor(configDir);
  const blocked = canonicalizeWithExistingAncestor(path.join(home, '.config'));
  const cmpResolved = IS_WIN ? resolved.toLowerCase() : resolved;
  const cmpBlocked = IS_WIN ? blocked.toLowerCase() : blocked;
  if (cmpResolved === cmpBlocked || cmpResolved.startsWith(cmpBlocked + path.sep)) {
    throw new Error('stage1 refuses a config dir under the account .config');
  }
  return resolved;
}

export function resolveUvBinary() {
  if (IS_WIN) {
    const localUv = path.join(os.userInfo().homedir, '.local', 'bin', 'uv.exe');
    if (fs.existsSync(localUv)) return localUv;
  }
  return 'uv';
}

function futureExpiryIso(days) {
  return new Date(Date.now() + days * 86400 * 1000).toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function syntheticFixtureEnv(envPrefix, overrides = {}) {
  const p = normalizePrefix(envPrefix);
  return {
    [`${p}_TENANT_ID`]: '00000000-0000-0000-0000-000000000001',
    [`${p}_CLIENT_ID`]: '00000000-0000-0000-0000-000000000002',
    [`${p}_CLIENT_SECRET`]: 'fixture-secret-not-for-live-use',
    [`${p}_SECRET_EXPIRES`]: futureExpiryIso(90),
    [`${p}_CLIENT_CERTIFICATE_PATH`]: '',
    ...overrides,
  };
}

export function templateEnvText(envPrefix) {
  const p = normalizePrefix(envPrefix);
  return [
    `# Populate real Entra app-only credentials locally and rename to ${p.toLowerCase()}-...env.`,
    `# Never commit real secrets or paste them into chat.`,
    `${p}_TENANT_ID=YOUR_TENANT_ID`,
    `${p}_CLIENT_ID=YOUR_CLIENT_ID`,
    `${p}_CLIENT_SECRET=YOUR_CLIENT_SECRET`,
    `${p}_SECRET_EXPIRES=YYYY-MM-DDT00:00:00Z`,
    `${p}_CLIENT_CERTIFICATE_PATH=`,
    '',
  ].join('\n');
}

export function verifyInstalledLauncherStdio({
  configDir,
  descriptor,
  expectedServerName,
  expectedToolCount,
}) {
  const fixtureEnv = syntheticFixtureEnv(descriptor.envPrefix);
  const envPath = path.join(configDir, descriptor.envFileName);
  atomicWriteFile(envPath, envText(fixtureEnv), 0o600, { lockWin: IS_WIN });

  const child = runLauncher({
    configDir,
    descriptor,
    wait: false,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  return new Promise((resolve, reject) => {
    let stdoutBuf = '';
    let stderrBuf = '';
    let stage = 'init';
    let settled = false;
    const cleanup = () => {
      clearTimeout(timer);
      try {
        child.stdin.end();
      } catch {}
      try {
        child.kill('SIGTERM');
      } catch {}
    };
    const finish = (fn, val) => {
      if (settled) return;
      settled = true;
      cleanup();
      fn(val);
    };
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {}
      finish(reject, new Error(`stdio ${stage} timeout; stderr=${stderrBuf}`));
    }, 20000);

    const initReq = {
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2024-11-05',
        capabilities: {},
        clientInfo: { name: 'm365-stage1', version: '0.1' },
      },
    };
    const notif = { jsonrpc: '2.0', method: 'notifications/initialized' };
    const listReq = { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} };

    const handleJsonRpcLine = (line) => {
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        finish(reject, new Error(`non-JSON stdout from launcher: ${line}`));
        return true;
      }
      if (msg.id === 1 && stage === 'init') {
        const info = (msg.result && (msg.result.serverInfo || msg.result.server_info)) || {};
        if (expectedServerName && info.name !== expectedServerName) {
          finish(reject, new Error(`unexpected serverInfo.name: ${info.name} != ${expectedServerName}`));
          return true;
        }
        stage = 'tools';
        child.stdin.write(`${JSON.stringify(notif)}\n${JSON.stringify(listReq)}\n`);
        return false;
      }
      if (msg.id === 2 && stage === 'tools') {
        const tools = (msg.result && msg.result.tools) || [];
        if (expectedToolCount != null && tools.length !== expectedToolCount) {
          finish(reject, new Error(`tool count mismatch: ${tools.length} != ${expectedToolCount}`));
          return true;
        }
        if (stderrBuf.includes(fixtureEnv[`${normalizePrefix(descriptor.envPrefix)}_CLIENT_SECRET`])) {
          finish(reject, new Error('fixture secret leaked to stderr'));
          return true;
        }
        finish(resolve, { ok: true, toolCount: tools.length });
        return true;
      }
      return false;
    };

    child.stderr.on('data', (d) => {
      stderrBuf += d.toString();
    });
    child.on('error', (err) => finish(reject, err));
    child.on('exit', (code, signal) => {
      if (!settled) {
        finish(reject, new Error(`stdio launcher exited early (${code ?? signal}); stderr=${stderrBuf}`));
      }
    });
    child.stdout.on('data', (d) => {
      stdoutBuf += d.toString();
      let idx;
      while ((idx = stdoutBuf.indexOf('\n')) !== -1) {
        const line = stdoutBuf.slice(0, idx).trim();
        stdoutBuf = stdoutBuf.slice(idx + 1);
        if (!line) continue;
        if (handleJsonRpcLine(line)) return;
      }
    });
    child.stdin.write(`${JSON.stringify(initReq)}\n`);
  });
}

export function makeStubWorkspaceForDescriptor(root, descriptor) {
  const pkgFiles = [
    [path.join(descriptor.packageDir, 'src', descriptor.moduleName, 'server.py'), 'print(1)\n'],
    [path.join(descriptor.packageDir, 'pyproject.toml'), '[project]\nname="stub-mcp"\n'],
    [path.join(descriptor.packageDir, 'uv.lock'), 'version = 1\n'],
    [path.join(descriptor.packageDir, '.venv', 'pyvenv.cfg'), 'home = /usr\n'],
    [
      path.join(
        descriptor.packageDir,
        '.venv',
        IS_WIN ? 'Scripts' : 'bin',
        IS_WIN ? 'python.exe' : 'python',
      ),
      '#!/bin/sh\n',
    ],
    [descriptor.launchCliRel, 'export {}\n'],
    [descriptor.launchCoreRel || 'ops/m365-mcp-launch-core.mjs', 'export {}\n'],
    [descriptor.winSecurityRel || 'ops/m365-mcp-win-security.mjs', 'export {}\n'],
    [descriptor.gateRel, 'export {}\n'],
    [descriptor.gateLibRel || 'ops/m365-mcp-gate-lib.mjs', 'export {}\n'],
  ];
  if (descriptor.kernelPackageDir) {
    pkgFiles.push(
      [path.join(descriptor.kernelPackageDir, 'src', 'm365_mcp_kernel', 'graph_client.py'), 'x=1\n'],
      [path.join(descriptor.kernelPackageDir, 'pyproject.toml'), '[project]\nname="m365-mcp-kernel"\n'],
    );
  }
  for (const [rel, text] of pkgFiles) {
    const target = path.join(root, rel);
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, text);
    if (!IS_WIN) fs.chmodSync(target, rel.endsWith('python') ? 0o755 : 0o644);
  }
}

export function createWorkloadGate({
  descriptor,
  configDirName,
  registrationName,
  expectedToolCount,
  workspaceRoot,
  guideRel,
  probeMatrix = [],
  evaluateSmokeMatrix,
}) {
  const cliName = path.basename(descriptor.launchCliRel);
  const coreRel = descriptor.launchCoreRel || 'ops/m365-mcp-launch-core.mjs';
  const winSecRel = descriptor.winSecurityRel || 'ops/m365-mcp-win-security.mjs';
  const coreName = path.basename(coreRel);
  const winSecName = path.basename(winSecRel);
  const installNames = [cliName, coreName, winSecName];

  function productionConfigDir(home = os.userInfo().homedir) {
    return path.join(home, '.config', configDirName);
  }

  function installBaseline({
    configDir,
    workspaceRoot: wsRoot = workspaceRoot,
    rebaseline = false,
    reason = '',
    manifest: precomputedManifest = null,
  } = {}) {
    if (!configDir) throw new Error('install requires a config dir');
    const baselineDir = path.join(configDir, 'baseline');
    const binDir = path.join(configDir, 'bin');
    const active = path.join(baselineDir, 'active.json');
    if (fs.existsSync(active) && !rebaseline) {
      throw new Error('baseline exists; pass --rebaseline --reason');
    }
    if (rebaseline && !String(reason || '').trim()) {
      throw new Error('rebaseline requires --reason');
    }
    fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
    if (!IS_WIN) fs.chmodSync(configDir, 0o700);
    const manifest = precomputedManifest
      ? { ...precomputedManifest }
      : computeIntegrityManifest(wsRoot, descriptor);
    manifest.workspaceRoot = path.resolve(wsRoot);
    const templatePath = path.join(configDir, `${descriptor.envFileName}.template`);
    atomicWriteFile(templatePath, templateEnvText(descriptor.envPrefix), 0o600);
    promoteBaseline({
      baselineDir,
      binDir,
      candidate: manifest,
      installFiles: [
        { name: cliName, src: path.join(wsRoot, descriptor.launchCliRel) },
        { name: coreName, src: path.join(wsRoot, coreRel) },
        { name: winSecName, src: path.join(wsRoot, winSecRel) },
      ],
      reason: String(reason || '').trim(),
      extraLockTargets: [
        { path: configDir, kind: 'dir' },
        { path: templatePath, kind: 'file' },
      ],
    });
    return manifest;
  }

  function rollbackBaseline({ configDir } = {}) {
    if (!configDir) throw new Error('rollback requires a config dir');
    return rollbackLaterPromotion({
      baselineDir: path.join(configDir, 'baseline'),
      binDir: path.join(configDir, 'bin'),
      installNames,
    });
  }

  function runLauncherRefusals(configDir) {
    const workspace = path.join(configDir, 'refusal-ws');
    makeStubWorkspaceForDescriptor(workspace, descriptor);
    const manifest = computeIntegrityManifest(workspace, descriptor);
    manifest.workspaceRoot = workspace;

    const setupRefusalDir = (name, envObj) => {
      const dir = path.join(configDir, name);
      const bdir = path.join(dir, 'baseline');
      const activePath = path.join(bdir, 'active.json');
      const envPath = path.join(dir, descriptor.envFileName);
      fs.mkdirSync(bdir, { recursive: true, mode: 0o700 });
      if (!IS_WIN) {
        fs.chmodSync(dir, 0o700);
        fs.chmodSync(bdir, 0o700);
      }
      atomicWriteFile(activePath, JSON.stringify(manifest), 0o600);
      atomicWriteFile(envPath, envText(envObj), 0o600);
      if (IS_WIN) {
        lockWindowsBatch([
          { path: dir, kind: 'dir' },
          { path: bdir, kind: 'dir' },
          { path: activePath, kind: 'file' },
          { path: envPath, kind: 'file' },
        ]);
      }
      return dir;
    };

    const runRefusal = (dir) =>
      captureStderr(() =>
        runLauncher({
          configDir: dir,
          descriptor,
          workspaceRoot: workspace,
          spawnImpl() {
            throw new Error('spawned');
          },
          wait: false,
        }),
      );

    const pfx = normalizePrefix(descriptor.envPrefix);
    const pastDir = setupRefusalDir(
      'refusal-past',
      syntheticFixtureEnv(descriptor.envPrefix, { [`${pfx}_SECRET_EXPIRES`]: '2000-01-01T00:00:00Z' }),
    );
    const expired = runRefusal(pastDir);
    if (!(expired.error instanceof LaunchError) || !/past expiry|at or past/i.test(expired.error.message)) {
      throw new Error(`past expiry was not rejected cleanly: ${expired.error && expired.error.message}`);
    }

    const phDir = setupRefusalDir(
      'refusal-placeholder',
      syntheticFixtureEnv(descriptor.envPrefix, { [`${pfx}_CLIENT_SECRET`]: 'YOUR_CLIENT_SECRET' }),
    );
    const ph = runRefusal(phDir);
    if (!(ph.error instanceof LaunchError) || !/placeholder/i.test(ph.error.message)) {
      throw new Error(`placeholder secret was not rejected cleanly: ${ph.error && ph.error.message}`);
    }

    if (!IS_WIN) {
      const badDir = setupRefusalDir('refusal-bad-mode', syntheticFixtureEnv(descriptor.envPrefix));
      fs.chmodSync(path.join(badDir, descriptor.envFileName), 0o644);
      const bad = runRefusal(badDir);
      if (!(bad.error instanceof LaunchError)) {
        throw new Error('mode 644 env was accepted');
      }
    }
  }

  async function runStage1({
    configDir,
    home = os.userInfo().homedir,
    workspaceRoot: wsRoot = workspaceRoot,
    runPytest = true,
    runRefusal = true,
    runStdio = false,
  } = {}) {
    const resolved = assertStage1ConfigDir(configDir, home);
    const cli = fs.readFileSync(path.join(wsRoot, descriptor.launchCliRel), 'utf8');
    const check = staticCliCheck(cli);
    if (!check.ok) {
      throw new Error(`static CLI check failed: ${check.reasons.join('; ')}`);
    }
    if (runPytest) {
      const uvBin = resolveUvBinary();
      const pkgDir = path.join(wsRoot, descriptor.packageDir);
      const pytest = spawnSync(uvBin, ['run', 'pytest', '-q'], {
        cwd: pkgDir,
        encoding: 'utf8',
        timeout: PYTEST_TIMEOUT_MS,
      });
      if (pytest.error) {
        if (pytest.error.code === 'ETIMEDOUT') {
          throw new Error(`pytest timed out after ${PYTEST_TIMEOUT_MS}ms`);
        }
        throw new Error(`pytest failed to start: ${pytest.error.message}`);
      }
      if (pytest.status !== 0) {
        throw new Error(pytest.stdout || pytest.stderr || 'pytest failed');
      }
    }
    const manifest = computeIntegrityManifest(wsRoot, descriptor);
    installBaseline({
      configDir: resolved,
      workspaceRoot: wsRoot,
      rebaseline: true,
      reason: 'stage1',
      manifest,
    });
    if (runRefusal) runLauncherRefusals(resolved);
    let stdioResult = null;
    if (runStdio) {
      const stdioDir = path.join(resolved, 'stdio-fixture');
      installBaseline({
        configDir: stdioDir,
        workspaceRoot: wsRoot,
        rebaseline: true,
        reason: 'stage1-stdio',
        manifest,
      });
      stdioResult = await verifyInstalledLauncherStdio({
        configDir: stdioDir,
        descriptor,
        expectedServerName: registrationName,
        expectedToolCount,
      });
    }
    const docSurfaces = [
      { name: 'readme', path: path.join(wsRoot, 'README.md'), kind: 'file' },
      { name: 'permissions', path: path.join(wsRoot, 'docs/permissions.md'), kind: 'file' },
    ];
    if (guideRel) {
      docSurfaces.push({ name: 'guide', path: path.join(wsRoot, guideRel), kind: 'file' });
    }
    const hygiene = scanHygiene({
      surfaces: docSurfaces,
      needles: ['BEGIN PRIVATE KEY', 'BEGIN CERTIFICATE'],
    });
    if (!hygiene.ok) {
      throw new Error('docs hygiene scan failed');
    }
    return { ok: true, configDir: resolved, ...(stdioResult ? { stdio: stdioResult } : {}) };
  }

  function releaseCheck({ configDir, workspaceRoot: wsRoot = workspaceRoot } = {}) {
    const baseline = readActiveBaseline(configDir, descriptor);
    const recorded = baseline && baseline.workspaceRoot;
    if (!recorded || path.resolve(recorded).toLowerCase() !== path.resolve(wsRoot).toLowerCase()) {
      throw new Error('baseline workspaceRoot does not match the published checkout');
    }
    assertIntegrity(configDir, wsRoot, descriptor, { expectedBaseline: baseline });
    const { python } = serverPaths(wsRoot, descriptor);
    return {
      ok: true,
      workspaceRoot: path.resolve(recorded),
      interpreter: python,
      manifest: descriptor.packageDir,
    };
  }

  function runHygiene({
    configDir = productionConfigDir(),
    home = os.userInfo().homedir,
    workspaceRoot: wsRoot = workspaceRoot,
    evidenceDir,
    extraSurfaces = [],
  } = {}) {
    const fileEnv = readEnvFile(configDir, { ...descriptor, configDir });
    const secretKey = `${normalizePrefix(descriptor.envPrefix)}_CLIENT_SECRET`;
    const secret = fileEnv[secretKey];
    if (!secret || String(secret).trim() === '') {
      throw new Error(`missing ${secretKey} in ${configDir}`);
    }
    const surfaces = defaultHygieneSurfaces({
      home,
      workspaceRoot: wsRoot,
      evidenceDir,
      registrationName,
      extraSurfaces,
    });
    const report = scanHygiene({ surfaces, needles: fragments(secret) });
    return {
      ok: report.ok,
      hits: report.hits,
      unreadable: report.unreadable,
      statuses: report.statuses,
      hit_paths: report.hit_paths,
      unreadable_paths: report.unreadable_paths,
    };
  }

  function parseArgs(argv) {
    const out = {
      stage1: false,
      install: false,
      rollback: false,
      smoke: false,
      releaseCheck: false,
      hygiene: false,
      rebaseline: false,
      reason: '',
      configDir: '',
      skipPytest: false,
      skipStdio: false,
    };
    for (let i = 0; i < argv.length; i += 1) {
      const arg = argv[i];
      const consumeOptionValue = (flag) => {
        const next = argv[i + 1];
        if (next === undefined || !String(next).trim() || String(next).startsWith('--')) {
          throw new Error(`missing value for ${flag}`);
        }
        i += 1;
        return next;
      };
      if (arg === '--stage1') out.stage1 = true;
      else if (arg === '--install') out.install = true;
      else if (arg === '--rollback') out.rollback = true;
      else if (arg === '--smoke') out.smoke = true;
      else if (arg === '--release-check') out.releaseCheck = true;
      else if (arg === '--hygiene') out.hygiene = true;
      else if (arg === '--rebaseline') out.rebaseline = true;
      else if (arg === '--skip-pytest') out.skipPytest = true;
      else if (arg === '--skip-stdio') out.skipStdio = true;
      else if (arg === '--reason') out.reason = consumeOptionValue('--reason');
      else if (arg === '--config-dir') out.configDir = consumeOptionValue('--config-dir');
      else throw new Error(`unknown argument ${arg}`);
    }
    return out;
  }

  async function runCli(argv = process.argv.slice(2)) {
    const args = parseArgs(argv);
    if (args.stage1) {
      const res = await runStage1({
        configDir: args.configDir,
        runPytest: !args.skipPytest,
        runRefusal: true,
        runStdio: !args.skipStdio,
      });
      process.stdout.write(`${JSON.stringify({ ok: res.ok, toolCount: res.stdio ? res.stdio.toolCount : null })}\n`);
      return;
    }
    if (args.install) {
      const configDir = args.configDir || productionConfigDir();
      installBaseline({ configDir, rebaseline: args.rebaseline, reason: args.reason });
      process.stdout.write('install ok\n');
      return;
    }
    if (args.rollback) {
      const configDir = args.configDir || productionConfigDir();
      const res = rollbackBaseline({ configDir });
      process.stdout.write(`${JSON.stringify({ ok: true, restored: res.restored.length })}\n`);
      return;
    }
    if (args.releaseCheck) {
      const configDir = args.configDir || productionConfigDir();
      const result = releaseCheck({ configDir });
      process.stdout.write(`${JSON.stringify({ ok: result.ok })}\n`);
      return;
    }
    if (args.hygiene) {
      const configDir = args.configDir || productionConfigDir();
      const result = runHygiene({ configDir });
      process.stdout.write(`${JSON.stringify(result)}\n`);
      if (!result.ok) process.exit(1);
      return;
    }
    if (args.smoke) {
      throw new Error('live smoke is Phase B and is not run from the offline gate');
    }
    throw new Error('pass --stage1 --config-dir, --install, --rollback, --release-check, or --hygiene');
  }

  return {
    DESC: descriptor,
    WORKSPACE_ROOT: workspaceRoot,
    PROBE_MATRIX: probeMatrix,
    productionConfigDir,
    assertStage1ConfigDir,
    installBaseline,
    rollbackBaseline,
    runLauncherRefusals,
    runStage1,
    releaseCheck,
    runHygiene,
    evaluateSmokeMatrix,
    parseArgs,
    runCli,
  };
}
