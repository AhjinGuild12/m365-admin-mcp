import { spawn, spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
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
  runEncodedPowerShell,
  runLauncher,
  serverPaths,
  sha256File,
  stripExtendedPrefix,
} from './m365-mcp-launch-core.mjs';

export const HYGIENE_SKIP_DIR_NAMES = Object.freeze([
  '.venv',
  'node_modules',
  '.git',
  '__pycache__',
  'dist',
  'uv-cache',
  '.pytest_cache',
]);

export const SHARED_SOURCE_RELS = Object.freeze([
  'ops/m365-mcp-launch-core.mjs',
  'ops/m365-mcp-gate-lib.mjs',
]);

const WIN_LOCK_PS_SCRIPT = [
  '$ErrorActionPreference = "Stop"',
  '$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User',
  '$full = [System.Security.AccessControl.FileSystemRights]::FullControl',
  '$allow = [System.Security.AccessControl.AccessControlType]::Allow',
  '$inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"',
  '$noProp = [System.Security.AccessControl.PropagationFlags]::None',
  '$noInherit = [System.Security.AccessControl.InheritanceFlags]::None',
  '$raw = [Console]::In.ReadToEnd()',
  'foreach ($line in ($raw -split "`r?`n")) {',
  '  $trimmed = $line.Trim()',
  '  if (-not $trimmed) { continue }',
  '  $parts = $trimmed -split "\\|"',
  '  $p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($parts[0]))',
  '  $kind = $parts[1]',
  '  if ($kind -eq "dir") {',
  '    $acl = [System.IO.Directory]::GetAccessControl($p)',
  '    $acl.SetOwner($me)',
  '    $acl.SetAccessRuleProtection($true, $false)',
  '    foreach ($r in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) { [void]$acl.RemoveAccessRuleAll($r) }',
  '    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, $full, $inherit, $noProp, $allow)',
  '    $acl.ResetAccessRule($rule)',
  '    [System.IO.Directory]::SetAccessControl($p, $acl)',
  '  } else {',
  '    $acl = [System.IO.File]::GetAccessControl($p)',
  '    $acl.SetOwner($me)',
  '    $acl.SetAccessRuleProtection($true, $false)',
  '    foreach ($r in @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))) { [void]$acl.RemoveAccessRuleAll($r) }',
  '    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($me, $full, $noInherit, $noProp, $allow)',
  '    $acl.ResetAccessRule($rule)',
  '    [System.IO.File]::SetAccessControl($p, $acl)',
  '  }',
  '}',
  '[Console]::Out.WriteLine("OK")',
].join('\n');

const WIN_LOCK_PS_ENCODED = Buffer.from(WIN_LOCK_PS_SCRIPT, 'utf16le').toString('base64');

export function lockWindowsBatch(items) {
  if (!IS_WIN || !Array.isArray(items) || items.length === 0) return;
  const lines = items.map((item) => {
    const abs = path.resolve(item.path);
    const b64 = Buffer.from(abs, 'utf8').toString('base64');
    return `${b64}|${item.kind === 'dir' ? 'dir' : 'file'}`;
  });
  runEncodedPowerShell(WIN_LOCK_PS_ENCODED, lines.join('\n') + '\n');
}

export function lockWindowsPath(targetPath, kind = 'file') {
  lockWindowsBatch([{ path: targetPath, kind }]);
}

export function fragments(secret) {
  return [secret, secret.slice(0, 8), secret.slice(-8)].filter((s) => s && s.length >= 8);
}

export function blobHasSecret(text, secret) {
  if (!text) return false;
  return fragments(secret).some((f) => text.includes(f));
}

export function envText(obj) {
  return Object.entries(obj).map(([k, v]) => `${k}=${v}`).join('\n') + '\n';
}

function sleepSync(ms) {
  const buf = new SharedArrayBuffer(4);
  const arr = new Int32Array(buf);
  Atomics.wait(arr, 0, 0, ms);
}

function clearReadOnlyIfNotReparseWin(target) {
  if (!IS_WIN) return;
  let st;
  try {
    st = fs.lstatSync(target);
  } catch {
    return;
  }
  if (st.isSymbolicLink()) {
    throw new Error(`refusing to overwrite symlink or junction: ${target}`);
  }
  try {
    fs.chmodSync(target, 0o600);
  } catch {}
}

function renameWithRetry(src, dest) {
  if (!IS_WIN) {
    fs.renameSync(src, dest);
    return;
  }
  const delays = [25, 50, 100, 200, 400];
  let lastErr;
  for (let i = 0; i <= delays.length; i += 1) {
    try {
      clearReadOnlyIfNotReparseWin(dest);
      fs.renameSync(src, dest);
      return;
    } catch (err) {
      lastErr = err;
      const code = err && err.code;
      if (i < delays.length && (code === 'EPERM' || code === 'EBUSY' || code === 'EACCES')) {
        sleepSync(delays[i]);
        continue;
      }
      throw err;
    }
  }
  throw lastErr;
}

export function atomicWriteFile(dest, data, mode = 0o600, { lockWin = false } = {}) {
  const dir = path.dirname(dest);
  fs.mkdirSync(dir, { recursive: true });
  if (fs.existsSync(dest)) {
    const st = fs.lstatSync(dest);
    if (st.isSymbolicLink()) {
      throw new Error(`refusing to overwrite symlink or junction: ${dest}`);
    }
  }
  const suffix = randomBytes(6).toString('hex');
  const tmp = `${dest}.tmp.${process.pid}.${suffix}`;
  const openMode = IS_WIN ? 0o600 : mode;
  const fd = fs.openSync(tmp, 'wx', openMode);
  try {
    fs.writeSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    renameWithRetry(tmp, dest);
  } catch (err) {
    try {
      fs.unlinkSync(tmp);
    } catch {}
    throw err;
  }
  if (IS_WIN) {
    if (lockWin) lockWindowsPath(dest, 'file');
  } else {
    fs.chmodSync(dest, mode);
  }
}

export function chmodDir700(p) {
  fs.mkdirSync(p, { recursive: true, mode: 0o700 });
  if (IS_WIN) {
    lockWindowsPath(p, 'dir');
  } else {
    fs.chmodSync(p, 0o700);
  }
}

export function setsEqual(a, b) {
  const A = new Set(a);
  const B = new Set(b);
  if (A.size !== B.size) return false;
  for (const x of A) if (!B.has(x)) return false;
  return true;
}

export function appendHistory(baselineDir, event, { lockDir = true } = {}) {
  const p = path.join(baselineDir, 'history.ndjson');
  if (lockDir) chmodDir700(baselineDir);
  else fs.mkdirSync(baselineDir, { recursive: true, mode: 0o700 });
  clearReadOnlyIfNotReparseWin(p);
  fs.appendFileSync(p, JSON.stringify({ ts: new Date().toISOString(), ...event }) + '\n');
  if (!IS_WIN) {
    fs.chmodSync(p, 0o600);
  }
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

export function scanFileForFragments(filePath, needles) {
  let text;
  try {
    text = fs.readFileSync(filePath, 'utf8');
  } catch (err) {
    return { unreadable: true, path: filePath, code: err.code || err.message };
  }
  for (const n of needles) {
    if (n && text.includes(n)) return { hit: true, path: filePath };
  }
  return { hit: false, path: filePath };
}

export function walkHygiene(root, needles, skipNames, hits, unreadable, skipped) {
  let entries;
  try {
    entries = fs.readdirSync(root, { withFileTypes: true });
  } catch (err) {
    unreadable.push({ path: root, code: err.code || err.message });
    return;
  }
  for (const ent of entries) {
    const abs = path.join(root, ent.name);
    if (ent.isDirectory()) {
      if (skipNames.has(ent.name)) {
        skipped.push(abs);
        continue;
      }
      walkHygiene(abs, needles, skipNames, hits, unreadable, skipped);
      continue;
    }
    if (!ent.isFile()) continue;
    const r = scanFileForFragments(abs, needles);
    if (r.unreadable) unreadable.push(r);
    else if (r.hit) hits.push(abs);
  }
}

export function scanHygiene({
  surfaces,
  needles,
  skipDirNames = new Set(HYGIENE_SKIP_DIR_NAMES),
} = {}) {
  const hits = [];
  const unreadable = [];
  const skipped = [];
  const statuses = {};
  for (const surface of surfaces) {
    let st;
    try {
      st = fs.lstatSync(surface.path);
    } catch (err) {
      if (err && err.code === 'ENOENT' && surface.role === 'grok_log_pre_registration') {
        statuses[surface.name] = 'not_created_pre_registration';
        continue;
      }
      unreadable.push({
        path: surface.path,
        code: (err && err.code) || err.message,
        surface: surface.name,
      });
      statuses[surface.name] = 'fail';
      continue;
    }
    if (st.isDirectory() || surface.kind === 'dir') {
      walkHygiene(surface.path, needles, skipDirNames, hits, unreadable, skipped);
      statuses[surface.name] = hits.some((h) => String(h).startsWith(surface.path))
        ? 'hit'
        : 'scanned_clean';
    } else {
      const r = scanFileForFragments(surface.path, needles);
      if (r.unreadable) {
        unreadable.push({ ...r, surface: surface.name });
        statuses[surface.name] = 'fail';
      } else if (r.hit) {
        hits.push(surface.path);
        statuses[surface.name] = 'hit';
      } else {
        statuses[surface.name] = 'scanned_clean';
      }
    }
  }
  const ok = hits.length === 0 && unreadable.length === 0;
  return {
    ok,
    hits: hits.length,
    unreadable: unreadable.length,
    skipped_dirs: skipped.length,
    hit_paths: hits,
    unreadable_paths: unreadable,
    skipped,
    statuses,
  };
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

export function defaultHygieneSurfaces({
  home = os.userInfo().homedir,
  workspaceRoot,
  evidenceDir,
  registrationName,
  preRegistration = false,
  extraSurfaces = [],
  platform = process.platform,
} = {}) {
  if (platform === 'win32') {
    const surfaces = [
      { name: 'claude_json', path: path.join(home, '.claude.json'), kind: 'file' },
      { name: 'codex_config', path: path.join(home, '.codex', 'config.toml'), kind: 'file' },
      {
        name: 'claude_desktop_config',
        path: path.join(home, 'AppData', 'Roaming', 'Claude', 'claude_desktop_config.json'),
        kind: 'file',
      },
      { name: 't3_settings', path: path.join(home, '.t3', 'userdata', 'settings.json'), kind: 'file' },
      { name: 'workspace', path: workspaceRoot, kind: 'dir' },
    ];
    if (evidenceDir && fs.existsSync(evidenceDir)) {
      surfaces.push({ name: 'evidence', path: evidenceDir, kind: 'dir' });
    }
    return [...surfaces, ...extraSurfaces];
  }
  const grokLog = path.join(home, '.grok', 'logs', 'mcp', `${registrationName}.stderr.log`);
  const surfaces = [
    { name: 'claude_json', path: path.join(home, '.claude.json'), kind: 'file' },
    { name: 'codex_config', path: path.join(home, '.codex', 'config.toml'), kind: 'file' },
    { name: 'grok_config', path: path.join(home, '.grok', 'config.toml'), kind: 'file' },
    {
      name: 'grok_log',
      path: grokLog,
      kind: 'file',
      role: preRegistration ? 'grok_log_pre_registration' : undefined,
    },
    { name: 'workspace', path: workspaceRoot, kind: 'dir' },
  ];
  if (evidenceDir) {
    surfaces.push({ name: 'evidence', path: evidenceDir, kind: 'dir' });
  }
  return [...surfaces, ...extraSurfaces];
}

function sha256Symlink(filePath) {
  const target = fs.readlinkSync(filePath);
  return createHash('sha256').update('symlink:' + target).digest('hex');
}

function isForbiddenEnvPath(p) {
  return p.split(path.sep).includes('entra-mcp.env') || path.basename(p) === 'entra-mcp.env';
}

function walkHash(root) {
  const entries = [];
  if (!fs.existsSync(root)) {
    return { exists: false, root, file_count: 0, aggregate_sha256: null, entries };
  }
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop();
    let listing;
    try {
      listing = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    listing.sort((a, b) => a.name.localeCompare(b.name));
    for (const ent of listing) {
      const abs = path.join(dir, ent.name);
      if (isForbiddenEnvPath(abs)) {
        throw new Error('refused to hash entra-mcp.env');
      }
      if (ent.isDirectory() && !ent.isSymbolicLink()) {
        stack.push(abs);
        continue;
      }
      const rel = path.relative(root, abs).replace(/\\/g, '/');
      if (ent.isSymbolicLink()) {
        entries.push({ path: rel, type: 'symlink', sha256: sha256Symlink(abs) });
      } else if (ent.isFile()) {
        entries.push({ path: rel, type: 'file', sha256: sha256File(abs) });
      }
    }
  }
  entries.sort((a, b) => a.path.localeCompare(b.path));
  const agg = createHash('sha256');
  for (const e of entries) agg.update(`${e.path}|${e.type}|${e.sha256}\n`);
  return {
    exists: true,
    root,
    file_count: entries.length,
    aggregate_sha256: agg.digest('hex'),
    entries,
  };
}

function extractTomlTable(text, tableName) {
  const lines = text.split(/\r?\n/);
  const captured = [];
  let capturing = false;
  for (const line of lines) {
    const stripped = line.trim();
    const m = stripped.match(/^\[([^\]]+)\]$/);
    if (m) {
      const table = m[1];
      const isMatch = table === tableName || table.startsWith(tableName + '.');
      capturing = isMatch;
      if (isMatch) captured.push(line);
      continue;
    }
    if (capturing) captured.push(line);
  }
  return captured.length ? captured.join('\n') + '\n' : null;
}

function hashText(text) {
  return createHash('sha256').update(text == null ? '<missing>' : text).digest('hex');
}

export function snapshotEntraProtected({ workspaceRoot, home = os.userInfo().homedir } = {}) {
  const envPath = path.join(home, '.config', 'entra-mcp', 'entra-mcp.env');
  const claudePath = path.join(home, '.claude.json');
  let claudeEntry = null;
  let claudePresent = false;
  if (fs.existsSync(claudePath)) {
    const data = JSON.parse(fs.readFileSync(claudePath, 'utf8'));
    const servers = data.mcpServers || data.mcp_servers || {};
    claudeEntry = servers['entra-ro'] ?? null;
    claudePresent = claudeEntry != null;
  }
  const codexPath = path.join(home, '.codex', 'config.toml');
  const grokPath = path.join(home, '.grok', 'config.toml');
  const codexTable = fs.existsSync(codexPath)
    ? extractTomlTable(fs.readFileSync(codexPath, 'utf8'), 'mcp_servers.entra-ro')
    : null;
  const grokTable = fs.existsSync(grokPath)
    ? extractTomlTable(fs.readFileSync(grokPath, 'utf8'), 'mcp_servers.entra-ro')
    : null;

  const hashSingle = (p) => {
    if (!fs.existsSync(p)) return { exists: false, path: p };
    if (fs.lstatSync(p).isSymbolicLink()) {
      return { exists: true, path: p, type: 'symlink', sha256: sha256Symlink(p) };
    }
    const st = fs.statSync(p);
    return { exists: true, path: p, type: 'file', sha256: sha256File(p), size: st.size };
  };

  const compact = (walked) => ({
    exists: walked.exists,
    root: walked.root,
    file_count: walked.file_count,
    aggregate_sha256: walked.aggregate_sha256,
  });

  return {
    kind: 'entra-protected-snapshot',
    timestamp_utc: new Date().toISOString(),
    protected: {
      'packages/entra-mcp-server': compact(walkHash(path.join(workspaceRoot, 'packages', 'entra-mcp-server'))),
      'ops/entra-mcp-launch.mjs': hashSingle(path.join(workspaceRoot, 'ops', 'entra-mcp-launch.mjs')),
      'ops/m365-mcp-launch-core.mjs': hashSingle(path.join(workspaceRoot, 'ops', 'm365-mcp-launch-core.mjs')),
      'ops/entra-mcp-gate.mjs': hashSingle(path.join(workspaceRoot, 'ops', 'entra-mcp-gate.mjs')),
      '~/.config/entra-mcp/bin': compact(walkHash(path.join(home, '.config', 'entra-mcp', 'bin'))),
      '~/.config/entra-mcp/baseline': compact(
        walkHash(path.join(home, '.config', 'entra-mcp', 'baseline')),
      ),
      '~/.config/entra-mcp/entra-mcp.env': {
        exists: fs.existsSync(envPath),
        opened: false,
        hashed: false,
        note: 'never opened',
      },
      'host_entra-ro': {
        claude: {
          exists: fs.existsSync(claudePath),
          present: claudePresent,
          sha256: hashText(JSON.stringify(claudeEntry)),
        },
        codex: {
          exists: fs.existsSync(codexPath),
          present: Boolean(codexTable),
          sha256: hashText(codexTable),
        },
        grok: {
          exists: fs.existsSync(grokPath),
          present: Boolean(grokTable),
          sha256: hashText(grokTable),
        },
      },
    },
  };
}

export function compareEntraProtected(before, after) {
  const diffs = [];
  const a = before.protected || before;
  const b = after.protected || after;
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  for (const key of keys) {
    if (key.endsWith('entra-mcp.env')) continue;
    const left = JSON.stringify(a[key]);
    const right = JSON.stringify(b[key]);
    if (left !== right) diffs.push(key);
  }
  return { ok: diffs.length === 0, diffs };
}

export function sharedHashes(workspaceRoot, extraRels = []) {
  const rels = [...SHARED_SOURCE_RELS, ...extraRels];
  const out = {};
  for (const rel of rels) {
    const abs = path.join(workspaceRoot, rel);
    out[rel] = fs.existsSync(abs) && fs.statSync(abs).isFile() ? sha256File(abs) : null;
  }
  const kernelSrc = path.join(workspaceRoot, 'packages', 'm365-mcp-kernel', 'src', 'm365_mcp_kernel');
  if (fs.existsSync(kernelSrc)) {
    const walked = walkHash(kernelSrc);
    out['packages/m365-mcp-kernel/src/m365_mcp_kernel'] = walked.aggregate_sha256;
  }
  return out;
}

export function sharedSourceChanged(before, after) {
  return JSON.stringify(before) !== JSON.stringify(after);
}

export function planSharedRelease({ workloads, sharedBefore, sharedAfter }) {
  const changed = sharedSourceChanged(sharedBefore, sharedAfter);
  const promoted = (workloads || []).filter((w) => w.promoted);
  if (!changed) {
    return { changed: false, blocked: [], action: 'none' };
  }
  return {
    changed: true,
    blocked: promoted.map((w) => w.name),
    action: 'stop_sessions_and_rerun_lifecycle_for_all_promoted',
  };
}

export function applySharedConfirm({
  workloads,
  confirmResults,
  restoreShared,
  restoreWorkload,
}) {
  const failed = (workloads || []).filter((w) => confirmResults[w.name] !== 'ok');
  if (failed.length === 0) {
    return { ok: true, mode: 'all_confirmed' };
  }
  const sharedRestored = typeof restoreShared === 'function' ? restoreShared() : false;
  const restored = [];
  const stopped = [];
  if (sharedRestored) {
    for (const w of workloads) {
      const r = typeof restoreWorkload === 'function' ? restoreWorkload(w) : false;
      if (r) restored.push(w.name);
      else stopped.push(w.name);
    }
    if (restored.length === workloads.length) {
      return { ok: true, mode: 'coherent_rollback', restored, stopped };
    }
    return { ok: false, mode: 'partial_rollback_unavailable', restored, stopped };
  }
  return {
    ok: false,
    mode: 'all_stopped',
    restored: [],
    stopped: workloads.map((w) => w.name),
    note: 'baseline-only rollback against changed shared bytes is not success',
  };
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

export function writeCandidate(baselineDir, candidate) {
  chmodDir700(baselineDir);
  const candidatePath = path.join(baselineDir, 'candidate.json');
  atomicWriteFile(candidatePath, JSON.stringify({ ...candidate, state: 'candidate' }, null, 2), 0o600);
  appendHistory(baselineDir, { event: 'candidate' }, { lockDir: false });
  return candidatePath;
}

export function promoteBaseline({
  baselineDir,
  binDir,
  candidate,
  installFiles = [],
  reason = '',
  extraLockTargets = [],
}) {
  fs.mkdirSync(baselineDir, { recursive: true, mode: 0o700 });
  fs.mkdirSync(binDir, { recursive: true, mode: 0o700 });
  if (!IS_WIN) {
    fs.chmodSync(baselineDir, 0o700);
    fs.chmodSync(binDir, 0o700);
  }
  const activePath = path.join(baselineDir, 'active.json');
  if (fs.existsSync(activePath)) {
    atomicWriteFile(path.join(baselineDir, 'previous.json'), fs.readFileSync(activePath), 0o600);
    for (const item of installFiles) {
      const dest = path.join(binDir, item.name);
      if (fs.existsSync(dest)) {
        atomicWriteFile(path.join(binDir, `previous-${item.name}`), fs.readFileSync(dest), 0o500);
      }
    }
  }
  atomicWriteFile(activePath, JSON.stringify({ ...candidate, state: 'active' }, null, 2), 0o600);
  for (const item of installFiles) {
    atomicWriteFile(path.join(binDir, item.name), fs.readFileSync(item.src), 0o500);
  }
  appendHistory(baselineDir, { event: 'promote', ...(reason ? { reason } : {}) }, { lockDir: false });
  if (IS_WIN) {
    const lockTargets = [
      ...extraLockTargets,
      { path: baselineDir, kind: 'dir' },
      { path: binDir, kind: 'dir' },
      { path: activePath, kind: 'file' },
      ...installFiles.map((item) => ({ path: path.join(binDir, item.name), kind: 'file' })),
    ];
    lockWindowsBatch(lockTargets);
  }
  return { activePath, binDir };
}

export function rollbackLaterPromotion({ baselineDir, binDir, installNames = [] }) {
  const restored = [];
  const previous = path.join(baselineDir, 'previous.json');
  const active = path.join(baselineDir, 'active.json');
  if (!fs.existsSync(previous)) {
    throw new Error('no previous.json backup available for rollback');
  }
  atomicWriteFile(active, fs.readFileSync(previous), 0o600);
  restored.push(active);
  for (const name of installNames) {
    const prev = path.join(binDir, `previous-${name}`);
    const dest = path.join(binDir, name);
    if (fs.existsSync(prev)) {
      atomicWriteFile(dest, fs.readFileSync(prev), 0o500);
      restored.push(dest);
    }
  }
  appendHistory(baselineDir, { event: 'rollback_later_promotion', restored }, { lockDir: false });
  if (IS_WIN) {
    lockWindowsBatch([
      { path: baselineDir, kind: 'dir' },
      ...restored.map((p) => ({ path: p, kind: 'file' })),
    ]);
  }
  return { kind: 'later-promotion', restored };
}

export function rollbackFirstPromotion({ baselineDir, binDir, installNames = [] }) {
  const removed = [];
  for (const name of installNames) {
    const p = path.join(binDir, name);
    if (fs.existsSync(p)) {
      clearReadOnlyIfNotReparseWin(p);
      fs.unlinkSync(p);
      removed.push(p);
    }
  }
  const active = path.join(baselineDir, 'active.json');
  if (fs.existsSync(active)) {
    clearReadOnlyIfNotReparseWin(active);
    fs.unlinkSync(active);
    removed.push(active);
  }
  appendHistory(baselineDir, { event: 'rollback_first_promotion', removed });
  return { kind: 'first-promotion', removed };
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

function verifyInstalledLauncherStdio({ configDir, descriptor, expectedServerName, expectedToolCount }) {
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
    const timer = setTimeout(() => {
      try {
        child.kill('SIGKILL');
      } catch {}
      reject(new Error(`stdio ${stage} timeout; stderr=${stderrBuf}`));
    }, 20000);

    const cleanup = () => {
      clearTimeout(timer);
      try {
        child.stdin.end();
      } catch {}
      try {
        child.kill('SIGTERM');
      } catch {}
    };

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
        cleanup();
        reject(new Error(`non-JSON stdout from launcher: ${line}`));
        return true;
      }
      if (msg.id === 1 && stage === 'init') {
        const info = (msg.result && (msg.result.serverInfo || msg.result.server_info)) || {};
        if (expectedServerName && info.name !== expectedServerName) {
          cleanup();
          reject(new Error(`unexpected serverInfo.name: ${info.name} != ${expectedServerName}`));
          return true;
        }
        stage = 'tools';
        child.stdin.write(`${JSON.stringify(notif)}\n${JSON.stringify(listReq)}\n`);
        return false;
      }
      if (msg.id === 2 && stage === 'tools') {
        const tools = (msg.result && msg.result.tools) || [];
        cleanup();
        if (expectedToolCount != null && tools.length !== expectedToolCount) {
          reject(new Error(`tool count mismatch: ${tools.length} != ${expectedToolCount}`));
          return true;
        }
        if (stderrBuf.includes(fixtureEnv[`${normalizePrefix(descriptor.envPrefix)}_CLIENT_SECRET`])) {
          reject(new Error('fixture secret leaked to stderr'));
          return true;
        }
        resolve({ ok: true, toolCount: tools.length });
        return true;
      }
      return false;
    };

    child.stderr.on('data', (d) => {
      stderrBuf += d.toString();
    });
    child.on('error', (err) => {
      cleanup();
      reject(err);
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

function makeStubWorkspaceForDescriptor(root, descriptor) {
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
  const coreName = path.basename(descriptor.launchCoreRel || 'ops/m365-mcp-launch-core.mjs');
  const installNames = [cliName, coreName];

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
        { name: coreName, src: path.join(wsRoot, descriptor.launchCoreRel || 'ops/m365-mcp-launch-core.mjs') },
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

    const pastEnv = syntheticFixtureEnv(descriptor.envPrefix, {
      [`${normalizePrefix(descriptor.envPrefix)}_SECRET_EXPIRES`]: '2000-01-01T00:00:00Z',
    });
    const pastDir = setupRefusalDir('refusal-past', pastEnv);
    const expired = captureStderr(() =>
      runLauncher({
        configDir: pastDir,
        descriptor,
        workspaceRoot: workspace,
        spawnImpl() {
          throw new Error('spawned');
        },
        wait: false,
      }),
    );
    if (!(expired.error instanceof LaunchError) || !/past expiry|at or past/i.test(expired.error.message)) {
      throw new Error(`past expiry was not rejected cleanly: ${expired.error && expired.error.message}`);
    }

    const placeholder = syntheticFixtureEnv(descriptor.envPrefix, {
      [`${normalizePrefix(descriptor.envPrefix)}_CLIENT_SECRET`]: 'YOUR_CLIENT_SECRET',
    });
    const phDir = setupRefusalDir('refusal-placeholder', placeholder);
    const ph = captureStderr(() =>
      runLauncher({
        configDir: phDir,
        descriptor,
        workspaceRoot: workspace,
        spawnImpl() {
          throw new Error('spawned');
        },
        wait: false,
      }),
    );
    if (!(ph.error instanceof LaunchError) || !/placeholder/i.test(ph.error.message)) {
      throw new Error(`placeholder secret was not rejected cleanly: ${ph.error && ph.error.message}`);
    }

    if (!IS_WIN) {
      const badDir = setupRefusalDir('refusal-bad-mode', syntheticFixtureEnv(descriptor.envPrefix));
      fs.chmodSync(path.join(badDir, descriptor.envFileName), 0o644);
      const bad = captureStderr(() =>
        runLauncher({
          configDir: badDir,
          descriptor,
          workspaceRoot: workspace,
          spawnImpl() {
            throw new Error('spawned');
          },
          wait: false,
        }),
      );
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
      });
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
      if (arg === '--stage1') out.stage1 = true;
      else if (arg === '--install') out.install = true;
      else if (arg === '--rollback') out.rollback = true;
      else if (arg === '--smoke') out.smoke = true;
      else if (arg === '--release-check') out.releaseCheck = true;
      else if (arg === '--hygiene') out.hygiene = true;
      else if (arg === '--rebaseline') out.rebaseline = true;
      else if (arg === '--skip-pytest') out.skipPytest = true;
      else if (arg === '--skip-stdio') out.skipStdio = true;
      else if (arg === '--reason') out.reason = argv[(i += 1)] || '';
      else if (arg === '--config-dir') out.configDir = argv[(i += 1)] || '';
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
      installBaseline({
        configDir,
        rebaseline: args.rebaseline,
        reason: args.reason,
      });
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
    runCli,
  };
}

export function rfc1918orLocal(ip) {
  if (!ip) return true;
  if (ip === '127.0.0.1' || ip === '::1' || ip.startsWith('127.')) return true;
  const m = ip.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a === 10) return true;
  if (a === 192 && b === 168) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  return false;
}

export function startPktapCapture({ pcapPath, sudo = true } = {}) {
  const args = sudo
    ? ['tcpdump', '-n', '-i', 'pktap,lo0', '-w', pcapPath]
    : ['tcpdump', '-n', '-i', 'lo0', '-w', pcapPath];
  const cmd = sudo ? 'sudo' : args.shift();
  const child = spawn(cmd, sudo ? args : args, { stdio: ['ignore', 'pipe', 'pipe'] });
  return child;
}

export function extractRemoteIps(tcpdumpText, pids) {
  const ips = new Set();
  const pidSet = new Set((pids || []).map(String));
  for (const line of String(tcpdumpText || '').split(/\n/)) {
    const m = line.match(/(\d+\.\d+\.\d+\.\d+)\.(\d+)\s+>\s+(\d+\.\d+\.\d+\.\d+)\.(\d+)/);
    if (!m) continue;
    if (pidSet.size && line.includes('pid') && ![...pidSet].some((p) => line.includes(p))) {
      continue;
    }
    ips.add(m[1]);
    ips.add(m[3]);
  }
  return [...ips];
}

export function descendantPids(rootPid) {
  const out = new Set([Number(rootPid)]);
  try {
    const text = fs.readFileSync('/bin/ps', { encoding: 'utf8' });
    void text;
  } catch {
    // ps is a binary; use spawn sync via child_process in callers
  }
  return [...out];
}
