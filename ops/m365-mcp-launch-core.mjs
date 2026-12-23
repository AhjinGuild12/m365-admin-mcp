import { execFileSync, spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const IS_WIN = process.platform === 'win32';
export const CHILD_PATH = '/usr/bin:/bin:/usr/sbin:/sbin';
export const ENV_SIZE_CAP = 64 * 1024;
export const BASELINE_SIZE_CAP = 16 * 1024 * 1024;
export const EXPIRY_WARN_DAYS = 14;
export const BASE_DENYLIST = Object.freeze([
  'AZURE_CLIENT_ID',
  'AZURE_CLIENT_SECRET',
  'AZURE_TENANT_ID',
  'AZURE_USERNAME',
  'AZURE_PASSWORD',
  'AZURE_CLIENT_CERTIFICATE_PATH',
  'AZURE_FEDERATED_TOKEN_FILE',
  'IDENTITY_ENDPOINT',
  'IDENTITY_HEADER',
  'IDENTITY_SERVER_THUMBPRINT',
  'MSI_ENDPOINT',
  'MSI_SECRET',
  'IMDS_ENDPOINT',
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'NO_PROXY',
  'http_proxy',
  'https_proxy',
  'all_proxy',
  'no_proxy',
  'SSLKEYLOGFILE',
  'SSL_CERT_FILE',
  'SSL_CERT_DIR',
  'REQUESTS_CA_BUNDLE',
  'CURL_CA_BUNDLE',
  'NODE_EXTRA_CA_CERTS',
  'PYTHONPATH',
  'PYTHONHOME',
  'PYTHONSTARTUP',
  'UV_CACHE_DIR',
]);

const PLACEHOLDER_PATTERNS = [
  /^YOUR_/i,
  /^PLACEHOLDER$/i,
  /^CHANGEME$/i,
  /^REPLACE_ME$/i,
];

const WIN_VERIFY_PS_SCRIPT = [
  '$ErrorActionPreference = "Stop"',
  '$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value',
  '$sidType = [System.Security.Principal.SecurityIdentifier]',
  '$denyType = [System.Security.AccessControl.AccessControlType]::Deny',
  '$reparseFlag = [int][System.IO.FileAttributes]::ReparsePoint',
  '$raw = [Console]::In.ReadToEnd()',
  'foreach ($line in ($raw -split "`r?`n")) {',
  '  $trimmed = $line.Trim()',
  '  if (-not $trimmed) { continue }',
  '  $parts = $trimmed -split "\\|"',
  '  if ($parts.Length -ne 3) { [Console]::Out.WriteLine("ERR:malformed verify entry"); exit 1 }',
  '  $p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($parts[0]))',
  '  $kind = $parts[1]',
  '  $reqProt = $parts[2] -eq "1"',
  '  try {',
  '    $attrs = [System.IO.File]::GetAttributes($p)',
  '    if (([int]$attrs -band $reparseFlag) -ne 0) { [Console]::Out.WriteLine("ERR:reparse point rejected: $p"); exit 1 }',
  '    if ($kind -eq "dir") {',
  '      if (-not [System.IO.Directory]::Exists($p)) { [Console]::Out.WriteLine("ERR:not a directory: $p"); exit 1 }',
  '      $acl = [System.IO.Directory]::GetAccessControl($p)',
  '    } else {',
  '      if (-not [System.IO.File]::Exists($p)) { [Console]::Out.WriteLine("ERR:not a regular file: $p"); exit 1 }',
  '      $acl = [System.IO.File]::GetAccessControl($p)',
  '    }',
  '    $owner = $acl.GetOwner($sidType).Value',
  '    if ($owner -ne $me) { [Console]::Out.WriteLine("ERR:owner mismatch on $p ($owner != $me)"); exit 1 }',
  '    if ($reqProt -and (-not $acl.AreAccessRulesProtected)) { [Console]::Out.WriteLine("ERR:inheritance enabled on $p"); exit 1 }',
  '    $rules = $acl.GetAccessRules($true, $true, $sidType)',
  '    if ($null -eq $rules -or $rules.Count -lt 1) { [Console]::Out.WriteLine("ERR:null or empty DACL on $p"); exit 1 }',
  '    $allowCount = 0',
  '    foreach ($r in $rules) {',
  '      if ($r.AccessControlType -eq $denyType) { [Console]::Out.WriteLine("ERR:deny ACE present on $p"); exit 1 }',
  '      if ($reqProt -and $r.IsInherited) { [Console]::Out.WriteLine("ERR:inherited ACE present on $p"); exit 1 }',
  '      $sid = $r.IdentityReference.Value',
  '      if ($sid -ne $me) { [Console]::Out.WriteLine("ERR:non-owner principal $sid on $p"); exit 1 }',
  '      $allowCount++',
  '    }',
  '    if ($allowCount -lt 1) { [Console]::Out.WriteLine("ERR:no owner allow ACE on $p"); exit 1 }',
  '  } catch {',
  '    [Console]::Out.WriteLine("ERR:$($_.Exception.Message)")',
  '    exit 1',
  '  }',
  '}',
  '[Console]::Out.WriteLine("OK")',
].join('\n');

const WIN_VERIFY_PS_ENCODED = Buffer.from(WIN_VERIFY_PS_SCRIPT, 'utf16le').toString('base64');

export class LaunchError extends Error {
  constructor(message) {
    super(message);
    this.name = 'LaunchError';
  }
}

export function normalizePrefix(prefix) {
  return String(prefix || '').replace(/_+$/, '');
}

export function requiredVars(envPrefix) {
  const p = normalizePrefix(envPrefix);
  return [`${p}_TENANT_ID`, `${p}_CLIENT_ID`, `${p}_CLIENT_SECRET`, `${p}_SECRET_EXPIRES`];
}

export function certVar(envPrefix) {
  return `${normalizePrefix(envPrefix)}_CLIENT_CERTIFICATE_PATH`;
}

export function prefixEnvNames(envPrefix) {
  const p = normalizePrefix(envPrefix);
  return [
    `${p}_TENANT_ID`,
    `${p}_CLIENT_ID`,
    `${p}_CLIENT_SECRET`,
    `${p}_SECRET_EXPIRES`,
    `${p}_CLIENT_CERTIFICATE_PATH`,
  ];
}

export function foreignPrefixDenylist(otherPrefixes = []) {
  const names = [];
  for (const raw of otherPrefixes) {
    names.push(...prefixEnvNames(raw));
  }
  return names;
}

export function denylistFor(descriptor = {}) {
  return [...BASE_DENYLIST, ...foreignPrefixDenylist(descriptor.otherPrefixes || [])];
}

function stderrName(descriptor) {
  return (descriptor && descriptor.stderrName) || 'm365-mcp-launch';
}

export function die(message, descriptor) {
  process.stderr.write(`${stderrName(descriptor)}: ${message}\n`);
  throw new LaunchError(message);
}

export function resolveAccountHome() {
  return os.userInfo().homedir;
}

export function resolveDefaultConfigDir(workloadConfigName) {
  return path.join(resolveAccountHome(), '.config', workloadConfigName);
}

function envLookupCaseInsensitive(envObj, name) {
  if (!envObj || typeof envObj !== 'object') return undefined;
  const target = name.toUpperCase();
  for (const [k, v] of Object.entries(envObj)) {
    if (k.toUpperCase() === target) return v;
  }
  return undefined;
}

export function stripExtendedPrefix(p) {
  return typeof p === 'string' && p.startsWith('\\\\?\\') ? p.slice(4) : p;
}

export function assertNoReparseFromRoot(targetPath, descriptor = {}) {
  if (!targetPath || typeof targetPath !== 'string') {
    die('missing target path', descriptor);
  }
  const resolved = path.resolve(targetPath);
  const parsed = path.parse(resolved);
  const root = parsed.root;
  const rel = resolved.slice(root.length);
  const segments = rel.split(path.sep).filter(Boolean);
  let cur = root;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    let st;
    try {
      st = fs.lstatSync(cur, { bigint: true });
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        die(`missing path component: ${cur}`, descriptor);
      }
      die(`cannot stat path component ${cur} (${err.code || err.message})`, descriptor);
    }
    if (st.isSymbolicLink()) {
      die(`symlink or junction rejected: ${cur}`, descriptor);
    }
  }
  let real;
  try {
    real = stripExtendedPrefix(fs.realpathSync.native(resolved));
  } catch (err) {
    die(`cannot resolve real path ${resolved} (${err.code || err.message})`, descriptor);
  }
  const same = IS_WIN
    ? real.toLowerCase() === resolved.toLowerCase()
    : real === resolved;
  if (!same) {
    die(`reparse or symlink mismatch: ${resolved}`, descriptor);
  }
  return resolved;
}

export function resolveValidatedSystemRoot(parentEnv = process.env, descriptor = {}) {
  const raw =
    envLookupCaseInsensitive(parentEnv, 'SystemRoot') ||
    envLookupCaseInsensitive(parentEnv, 'windir') ||
    'C:\\Windows';
  const candidate = String(raw || '').trim();
  if (!/^[A-Za-z]:\\/.test(candidate) || candidate.startsWith('\\\\')) {
    die(`untrusted SystemRoot: ${candidate}`, descriptor);
  }
  const resolved = assertNoReparseFromRoot(candidate, descriptor);
  let st;
  try {
    st = fs.statSync(resolved);
  } catch {
    die(`missing SystemRoot directory: ${resolved}`, descriptor);
  }
  if (!st.isDirectory()) {
    die(`SystemRoot is not a directory: ${resolved}`, descriptor);
  }
  const psPath = path.join(resolved, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  if (!fs.existsSync(psPath)) {
    die(`missing Windows PowerShell binary under SystemRoot: ${psPath}`, descriptor);
  }
  return resolved;
}

export function resolveValidatedWindowsTemp(parentEnv = process.env, descriptor = {}) {
  const home = assertNoReparseFromRoot(resolveAccountHome(), descriptor);
  const homeLower = home.toLowerCase();
  const homePrefix = homeLower.endsWith(path.sep) ? homeLower : homeLower + path.sep;

  const tryDir = (raw) => {
    const val = String(raw || '').trim();
    if (!val || !/^[A-Za-z]:\\/.test(val) || val.startsWith('\\\\')) return null;
    try {
      const resolved = assertNoReparseFromRoot(val, descriptor);
      const low = resolved.toLowerCase();
      if (low !== homeLower && !low.startsWith(homePrefix)) return null;
      const st = fs.statSync(resolved);
      if (!st.isDirectory()) return null;
      return resolved;
    } catch {
      return null;
    }
  };

  const fromParent =
    tryDir(envLookupCaseInsensitive(parentEnv, 'TEMP')) ||
    tryDir(envLookupCaseInsensitive(parentEnv, 'TMP'));
  if (fromParent) return fromParent;

  const fallback = path.join(home, 'AppData', 'Local', 'Temp');
  const verified = tryDir(fallback);
  if (verified) return verified;
  die(`no verified local TEMP directory under account home: ${fallback}`, descriptor);
}

export function runEncodedPowerShell(encodedScript, stdinText, { descriptor = {}, parentEnv = process.env } = {}) {
  const systemRoot = resolveValidatedSystemRoot(parentEnv, descriptor);
  const system32 = path.join(systemRoot, 'System32');
  const psDir = path.join(system32, 'WindowsPowerShell', 'v1.0');
  const psExe = path.join(psDir, 'powershell.exe');
  return execFileSync(
    psExe,
    ['-NoProfile', '-NonInteractive', '-NoLogo', '-EncodedCommand', encodedScript],
    {
      input: stdinText,
      encoding: 'utf8',
      windowsHide: true,
      cwd: system32,
      env: {
        SYSTEMROOT: systemRoot,
        WINDIR: systemRoot,
        PATH: `${system32};${psDir}`,
        PSModulePath: path.join(psDir, 'Modules'),
        PATHEXT: '.EXE',
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    },
  );
}

export function verifyWindowsSecurityBatch(targets, descriptor = {}, parentEnv = process.env) {
  if (!IS_WIN) return;
  if (!Array.isArray(targets) || targets.length === 0) return;

  const lines = [];
  for (const item of targets) {
    const resolved = assertNoReparseFromRoot(item.path, descriptor);
    const b64 = Buffer.from(resolved, 'utf8').toString('base64');
    const kind = item.kind === 'dir' ? 'dir' : 'file';
    const prot = item.requireProtected ? '1' : '0';
    lines.push(`${b64}|${kind}|${prot}`);
  }

  let output = '';
  try {
    output = runEncodedPowerShell(WIN_VERIFY_PS_ENCODED, lines.join('\n') + '\n', {
      descriptor,
      parentEnv,
    });
  } catch (err) {
    const out = String((err && err.stdout) || '').trim();
    const errText = String((err && err.stderr) || '').trim();
    const detail = out.startsWith('ERR:') ? out.slice(4) : out || errText || (err && err.message) || 'ACL check failed';
    die(`Windows NTFS security check failed: ${detail}`, descriptor);
  }
  const trimmed = String(output || '').trim();
  if (trimmed !== 'OK') {
    const detail = trimmed.startsWith('ERR:') ? trimmed.slice(4) : trimmed || 'unexpected ACL output';
    die(`Windows NTFS security check failed: ${detail}`, descriptor);
  }
}

export function parseEnvText(text) {
  const out = {};
  const clean = String(text || '').replace(/^\uFEFF/, '');
  for (const raw of clean.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    let val = line.slice(eq + 1);
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    const trimmedVal = val.trim();
    if (
      trimmedVal.length >= 2 &&
      ((trimmedVal.startsWith('"') && trimmedVal.endsWith('"')) ||
        (trimmedVal.startsWith("'") && trimmedVal.endsWith("'")))
    ) {
      val = trimmedVal.slice(1, -1);
    } else {
      val = val.replace(/[ \t]+$/, '');
    }
    out[key] = val;
  }
  return out;
}

function modeOf(stat) {
  return Number(stat.mode) & 0o777;
}

function assertOwnerMode(stat, { wantModes, label, uid, descriptor }) {
  if (Number(stat.uid) !== uid) {
    die(`${label} owner uid ${stat.uid} != ${uid}`, descriptor);
  }
  const mode = modeOf(stat).toString(8);
  const ok = wantModes.map((m) => m.toString(8));
  if (!ok.includes(mode)) {
    die(`${label} mode is ${mode} (want ${ok.join(' or ')})`, descriptor);
  }
}

export function envFileName(descriptor) {
  if (descriptor.envFileName) return descriptor.envFileName;
  const base = path.basename(descriptor.configDir || '');
  return `${base}.env`;
}

function openVerifiedRegularFileWin(filePath, sizeCap, label, descriptor) {
  let preStat;
  try {
    preStat = fs.lstatSync(filePath, { bigint: true });
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      die(`missing ${label}: ${filePath}`, descriptor);
    }
    die(`cannot stat ${label} (${err.code || err.message})`, descriptor);
  }
  if (preStat.isSymbolicLink()) die(`${label} is a symlink: ${filePath}`, descriptor);
  if (!preStat.isFile()) die(`${label} is not a regular file: ${filePath}`, descriptor);

  let fd;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY);
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      die(`missing ${label}: ${filePath}`, descriptor);
    }
    die(`cannot open ${label} (${err.code || err.message})`, descriptor);
  }
  try {
    const fdStat = fs.fstatSync(fd, { bigint: true });
    if (!fdStat.isFile()) die(`${label} is not a regular file: ${filePath}`, descriptor);
    if (fdStat.size > BigInt(sizeCap)) die(`${label} too large (${fdStat.size})`, descriptor);
    if (fdStat.dev !== preStat.dev || fdStat.ino !== preStat.ino) {
      die(`${label} changed during open (TOCTOU)`, descriptor);
    }
    return { fd, fdStat };
  } catch (err) {
    try {
      fs.closeSync(fd);
    } catch {}
    throw err;
  }
}

function assertFdMatchesPathPostAclWin(filePath, fdStat, label, descriptor) {
  const postStat = fs.lstatSync(filePath, { bigint: true });
  if (postStat.isSymbolicLink() || !postStat.isFile()) {
    die(`${label} changed after ACL verification`, descriptor);
  }
  if (postStat.dev !== fdStat.dev || postStat.ino !== fdStat.ino) {
    die(`${label} identity changed during ACL verification (TOCTOU)`, descriptor);
  }
}

function readAllFromFd(fd, sizeBigInt) {
  const size = Number(sizeBigInt);
  const buf = Buffer.alloc(size);
  if (size > 0) {
    fs.readSync(fd, buf, 0, size, 0);
  }
  return buf.toString('utf8');
}

function assertVerifiedDirWin(
  dirPath,
  { missingMessage, symlinkMessage, notDirMessage, checkReparse = true },
  descriptor,
) {
  let st;
  try {
    st = fs.lstatSync(dirPath, { bigint: true });
  } catch {
    die(missingMessage, descriptor);
  }
  if (st.isSymbolicLink()) die(symlinkMessage, descriptor);
  if (!st.isDirectory()) die(notDirMessage, descriptor);
  if (checkReparse) assertNoReparseFromRoot(dirPath, descriptor);
}

export function readEnvFile(configDir, descriptor = {}, parentEnv = process.env) {
  const name = envFileName({ ...descriptor, configDir });
  const envPath = path.join(configDir, name);
  const parentPath = configDir;

  if (IS_WIN) {
    assertVerifiedDirWin(
      parentPath,
      {
        missingMessage: `missing env parent directory: ${parentPath}`,
        symlinkMessage: `env parent is a symlink: ${parentPath}`,
        notDirMessage: `env parent is not a directory: ${parentPath}`,
      },
      descriptor,
    );

    const { fd, fdStat } = openVerifiedRegularFileWin(envPath, ENV_SIZE_CAP, 'env file', descriptor);
    try {
      verifyWindowsSecurityBatch(
        [
          { path: parentPath, kind: 'dir', requireProtected: true },
          { path: envPath, kind: 'file', requireProtected: false },
        ],
        descriptor,
        parentEnv,
      );
      assertFdMatchesPathPostAclWin(envPath, fdStat, 'env file', descriptor);
      return parseEnvText(readAllFromFd(fd, fdStat.size));
    } finally {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }

  const uid = process.getuid();
  let parent;
  try {
    parent = fs.lstatSync(parentPath);
  } catch {
    die(`missing env parent directory: ${parentPath}`, descriptor);
  }
  if (parent.isSymbolicLink()) die(`env parent is a symlink: ${parentPath}`, descriptor);
  if (!parent.isDirectory()) die(`env parent is not a directory: ${parentPath}`, descriptor);
  assertOwnerMode(parent, { wantModes: [0o700], label: 'env parent', uid, descriptor });

  const flags =
    fs.constants.O_RDONLY |
    fs.constants.O_NOFOLLOW |
    (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(envPath, flags);
  } catch (err) {
    if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
      die(`missing env file: ${envPath}`, descriptor);
    }
    if (err && (err.code === 'ELOOP' || err.code === 'EMLINK')) {
      die(`env path is a symlink: ${envPath}`, descriptor);
    }
    die(`cannot open env file (${err.code || err.message})`, descriptor);
  }
  try {
    const st = fs.fstatSync(fd);
    if (st.isSymbolicLink && st.isSymbolicLink()) die(`env path is a symlink: ${envPath}`, descriptor);
    if (!st.isFile()) die(`env path is not a regular file: ${envPath}`, descriptor);
    assertOwnerMode(st, { wantModes: [0o600, 0o400], label: envPath, uid, descriptor });
    if (st.size > ENV_SIZE_CAP) die(`env file too large (${st.size})`, descriptor);
    const buf = Buffer.alloc(st.size);
    fs.readSync(fd, buf, 0, st.size, 0);
    return parseEnvText(buf.toString('utf8'));
  } finally {
    fs.closeSync(fd);
  }
}

export function isPlaceholderValue(val) {
  const s = String(val || '').trim();
  if (!s) return false;
  return PLACEHOLDER_PATTERNS.some((re) => re.test(s));
}

export function validateCredentials(fileEnv, descriptor) {
  if (!descriptor || !descriptor.envPrefix) die('missing env prefix', descriptor);
  const certName = certVar(descriptor.envPrefix);
  const secretName = `${normalizePrefix(descriptor.envPrefix)}_CLIENT_SECRET`;
  const cert = fileEnv[certName];
  const secret = fileEnv[secretName];
  if (cert && String(cert).trim() !== '' && (!secret || String(secret).trim() === '')) {
    die('certificate path does not satisfy a missing secret', descriptor);
  }
  const req = requiredVars(descriptor.envPrefix);
  const missing = req.filter((k) => !fileEnv[k] || String(fileEnv[k]).trim() === '');
  if (missing.length) {
    die(`missing ${missing.join(' / ')}`, descriptor);
  }
  const placeholders = req.filter((k) => isPlaceholderValue(fileEnv[k]));
  if (placeholders.length) {
    die(`placeholder credential value rejected for ${placeholders.join(' / ')}`, descriptor);
  }
  const expiryName = `${normalizePrefix(descriptor.envPrefix)}_SECRET_EXPIRES`;
  const raw = String(fileEnv[expiryName]).trim();
  const ms = Date.parse(raw);
  if (Number.isNaN(ms)) die(`${expiryName} is malformed`, descriptor);
  const now = Date.now();
  if (ms <= now) die(`${expiryName} is at or past expiry`, descriptor);
  const days = (ms - now) / (86400 * 1000);
  return { expiresInDays: days, warn: days <= EXPIRY_WARN_DAYS };
}

export function buildChildEnv(fileEnv, parentEnv = process.env, descriptor = {}) {
  const names = prefixEnvNames(descriptor.envPrefix);
  const child = {};
  if (IS_WIN) {
    const systemRoot = resolveValidatedSystemRoot(parentEnv, descriptor);
    const safeTemp = resolveValidatedWindowsTemp(parentEnv, descriptor);
    child.PATH = `${systemRoot}\\System32;${systemRoot}`;
    child.SYSTEMROOT = systemRoot;
    child.WINDIR = systemRoot;
    child.TEMP = safeTemp;
    child.TMP = safeTemp;
  } else {
    child.PATH = CHILD_PATH;
  }
  for (const k of names) {
    child[k] = fileEnv[k] != null ? String(fileEnv[k]) : '';
  }
  const lang = envLookupCaseInsensitive(parentEnv, 'LANG');
  const lcAll = envLookupCaseInsensitive(parentEnv, 'LC_ALL');
  if (lang) child.LANG = lang;
  if (lcAll) child.LC_ALL = lcAll;

  const deny = new Set(
    denylistFor(descriptor).map((k) => (IS_WIN ? k.toUpperCase() : k)),
  );
  for (const k of Object.keys(child)) {
    const norm = IS_WIN ? k.toUpperCase() : k;
    if (deny.has(norm)) delete child[k];
  }
  return child;
}

export function sha256File(filePath) {
  const hash = createHash('sha256');
  hash.update(fs.readFileSync(filePath));
  return hash.digest('hex');
}

function normRel(rel) {
  return String(rel || '').replace(/\\/g, '/');
}

function walkHashed(dir, relBase, files, skipDirNames) {
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  const sorted = entries.slice().sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of sorted) {
    if (skipDirNames.has(entry.name)) continue;
    const abs = path.join(dir, entry.name);
    const rel = normRel(path.join(relBase, entry.name));
    if (entry.isDirectory()) {
      walkHashed(abs, rel, files, skipDirNames);
      continue;
    }
    if (entry.isSymbolicLink()) {
      let real;
      try {
        real = fs.realpathSync(abs);
      } catch {
        files[rel] = { symlink: true, realPath: null, hash: null };
        continue;
      }
      let hash = null;
      try {
        if (fs.statSync(real).isFile()) hash = sha256File(real);
      } catch {
        hash = null;
      }
      files[rel] = { symlink: true, realPath: real, hash };
      continue;
    }
    if (entry.isFile()) {
      files[rel] = sha256File(abs);
    }
  }
}

export function launcherRelativePaths(descriptor) {
  return [
    descriptor.launchCliRel,
    descriptor.launchCoreRel || 'ops/m365-mcp-launch-core.mjs',
    descriptor.gateRel,
    descriptor.gateLibRel || 'ops/m365-mcp-gate-lib.mjs',
  ].filter(Boolean);
}

function parsePyvenvCfg(cfgPath) {
  const out = {};
  if (!fs.existsSync(cfgPath)) return out;
  const text = fs.readFileSync(cfgPath, 'utf8');
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim().toLowerCase();
    const v = line.slice(eq + 1).trim();
    out[k] = v;
  }
  return out;
}

function isWritableByCurrentUser(dirPath) {
  try {
    fs.accessSync(dirPath, fs.constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function hashWindowsBasePython(venvDir, descriptor, cache = null) {
  const cfgPath = path.join(venvDir, 'pyvenv.cfg');
  if (!fs.existsSync(cfgPath)) return null;
  const cfg = parsePyvenvCfg(cfgPath);
  if (String(cfg['include-system-site-packages'] || '').toLowerCase() === 'true') {
    die('pyvenv.cfg enables include-system-site-packages', descriptor);
  }
  const baseDirRaw =
    cfg.home || (cfg['base-executable'] ? path.dirname(cfg['base-executable']) : '');
  if (!baseDirRaw || !/^[A-Za-z]:\\/.test(baseDirRaw)) return null;
  if (!fs.existsSync(baseDirRaw)) return null;

  const baseDir = assertNoReparseFromRoot(baseDirRaw, descriptor);
  const cacheKey = `winbase:${baseDir.toLowerCase()}`;
  if (cache && cache.has(cacheKey)) {
    return cache.get(cacheKey);
  }
  const libDir = path.join(baseDir, 'Lib');
  for (const checkDir of [baseDir, libDir]) {
    if (!fs.existsSync(checkDir)) continue;
    if (fs.existsSync(path.join(checkDir, 'sitecustomize.py'))) {
      die(`forbidden sitecustomize.py in base Python directory: ${checkDir}`, descriptor);
    }
    let entries = [];
    try {
      entries = fs.readdirSync(checkDir);
    } catch {}
    for (const name of entries) {
      if (/^python.*\._pth$/i.test(name)) {
        die(`forbidden ._pth override in base Python directory: ${path.join(checkDir, name)}`, descriptor);
      }
    }
  }

  const baseFiles = {};
  let topEntries = [];
  try {
    topEntries = fs.readdirSync(baseDir, { withFileTypes: true });
  } catch {
    return null;
  }
  for (const ent of topEntries.sort((a, b) => a.name.localeCompare(b.name))) {
    if (!ent.isFile()) continue;
    if (/^(python\.exe|python3\d*\.dll|vcruntime140.*\.dll)$/i.test(ent.name)) {
      baseFiles[ent.name.toLowerCase()] = sha256File(path.join(baseDir, ent.name));
    }
  }
  if (isWritableByCurrentUser(baseDir)) {
    const dllsDir = path.join(baseDir, 'DLLs');
    if (fs.existsSync(dllsDir)) {
      walkHashed(dllsDir, 'DLLs', baseFiles, new Set(['__pycache__']));
    }
    if (fs.existsSync(libDir)) {
      walkHashed(libDir, 'Lib', baseFiles, new Set(['site-packages', '__pycache__', 'test']));
    }
  }
  const result = { baseDir: baseDir.toLowerCase(), files: baseFiles };
  if (cache) cache.set(cacheKey, result);
  return result;
}

function cachedSha256File(abs, cache) {
  const key = `file:${IS_WIN ? abs.toLowerCase() : abs}`;
  if (cache && cache.has(key)) return cache.get(key);
  const digest = fs.existsSync(abs) && fs.statSync(abs).isFile() ? sha256File(abs) : null;
  if (cache) cache.set(key, digest);
  return digest;
}

export function computeIntegrityManifest(workspaceRoot, descriptor = {}, { cache = null } = {}) {
  const files = {};
  const packageDir = descriptor.packageDir || 'packages/unknown-mcp-server';
  const hasKernel = descriptor.kernelPackageDir !== null;
  const kernelDir = hasKernel
    ? descriptor.kernelPackageDir || 'packages/m365-mcp-kernel'
    : null;
  const serverRoot = path.join(workspaceRoot, packageDir);
  const srcRoot = path.join(serverRoot, 'src');
  walkHashed(srcRoot, normRel(path.relative(workspaceRoot, srcRoot)), files, new Set(['__pycache__']));

  const manifestSingles = [
    path.join(serverRoot, 'pyproject.toml'),
    path.join(serverRoot, 'uv.lock'),
  ];
  if (kernelDir) {
    const kernelRoot = path.join(workspaceRoot, kernelDir);
    const kernelSrc = path.join(kernelRoot, 'src', 'm365_mcp_kernel');
    const kernelKey = `tree:${IS_WIN ? kernelSrc.toLowerCase() : kernelSrc}`;
    if (cache && cache.has(kernelKey)) {
      Object.assign(files, cache.get(kernelKey));
    } else {
      const kernelFiles = {};
      walkHashed(kernelSrc, normRel(path.relative(workspaceRoot, kernelSrc)), kernelFiles, new Set(['__pycache__']));
      if (cache) cache.set(kernelKey, kernelFiles);
      Object.assign(files, kernelFiles);
    }
    manifestSingles.push(path.join(kernelRoot, 'pyproject.toml'));
  }
  for (const abs of manifestSingles) {
    const rel = normRel(path.relative(workspaceRoot, abs));
    files[rel] = cachedSha256File(abs, cache);
  }

  const venv = path.join(serverRoot, '.venv');
  walkHashed(venv, normRel(path.relative(workspaceRoot, venv)), files, new Set(['__pycache__']));

  const interpreter = {};
  const candidates = IS_WIN
    ? [
        { key: 'python.exe', rel: path.join('Scripts', 'python.exe') },
        { key: 'python', rel: path.join('bin', 'python') },
      ]
    : [
        { key: 'python', rel: path.join('bin', 'python') },
        { key: 'python3', rel: path.join('bin', 'python3') },
      ];
  for (const { key, rel } of candidates) {
    const p = path.join(venv, rel);
    if (!fs.existsSync(p)) continue;
    try {
      const real = stripExtendedPrefix(fs.realpathSync.native(p));
      interpreter[key] = {
        realPath: IS_WIN ? real.toLowerCase() : real,
        hash: cachedSha256File(real, cache),
      };
    } catch {
      interpreter[key] = { realPath: null, hash: null };
    }
  }
  if (IS_WIN) {
    const baseInfo = hashWindowsBasePython(venv, descriptor, cache);
    if (baseInfo) {
      interpreter.windowsBase = baseInfo;
    }
  }

  for (const rel of launcherRelativePaths(descriptor)) {
    const norm = normRel(rel);
    const abs = path.join(workspaceRoot, rel);
    files[norm] = cachedSha256File(abs, cache);
  }
  return { files, interpreter };
}

function installedBinTargets(configDir, descriptor = {}) {
  const binDir = path.join(configDir, 'bin');
  if (!fs.existsSync(binDir)) return { binDir, exists: false, files: [] };
  const files = [];
  const cliRel = descriptor.launchCliRel;
  const coreRel = descriptor.launchCoreRel || 'ops/m365-mcp-launch-core.mjs';
  for (const rel of [cliRel, coreRel].filter(Boolean)) {
    const name = path.basename(rel);
    const abs = path.join(binDir, name);
    if (fs.existsSync(abs)) {
      files.push({ rel: normRel(rel), abs, name });
    }
  }
  return { binDir, exists: true, files };
}

function parseBaselineJson(raw, descriptor) {
  try {
    return JSON.parse(raw);
  } catch {
    die('active baseline is not valid JSON', descriptor);
  }
}

function appendInstalledBinBatchTargets(batch, configDir, descriptor) {
  const binInfo = installedBinTargets(configDir, descriptor);
  if (!binInfo.exists) return;
  batch.push({ path: binInfo.binDir, kind: 'dir', requireProtected: true });
  for (const f of binInfo.files) {
    batch.push({ path: f.abs, kind: 'file', requireProtected: false });
  }
}

export function readActiveBaseline(configDir, descriptor = {}, parentEnv = process.env) {
  const baselineDir = path.join(configDir, 'baseline');
  const baselinePath = path.join(baselineDir, 'active.json');

  if (IS_WIN) {
    assertVerifiedDirWin(
      baselineDir,
      {
        missingMessage: 'missing active baseline',
        symlinkMessage: 'baseline parent is not a real directory',
        notDirMessage: 'baseline parent is not a real directory',
      },
      descriptor,
    );
    const { fd, fdStat } = openVerifiedRegularFileWin(
      baselinePath,
      BASELINE_SIZE_CAP,
      'active baseline',
      descriptor,
    );
    try {
      const batch = [
        { path: configDir, kind: 'dir', requireProtected: true },
        { path: baselineDir, kind: 'dir', requireProtected: true },
        { path: baselinePath, kind: 'file', requireProtected: false },
      ];
      appendInstalledBinBatchTargets(batch, configDir, descriptor);
      verifyWindowsSecurityBatch(batch, descriptor, parentEnv);
      assertFdMatchesPathPostAclWin(baselinePath, fdStat, 'active baseline', descriptor);
      return parseBaselineJson(readAllFromFd(fd, fdStat.size), descriptor);
    } finally {
      try {
        fs.closeSync(fd);
      } catch {}
    }
  }

  const uid = process.getuid();
  let st;
  try {
    st = fs.lstatSync(baselinePath);
  } catch {
    die('missing active baseline', descriptor);
  }
  if (st.isSymbolicLink()) die('active baseline is a symlink', descriptor);
  if (!st.isFile()) die('active baseline is not a regular file', descriptor);
  assertOwnerMode(st, { wantModes: [0o600, 0o400], label: 'active baseline', uid, descriptor });
  if (st.size > BASELINE_SIZE_CAP) die(`active baseline too large (${st.size})`, descriptor);
  const parent = fs.lstatSync(baselineDir);
  if (parent.isSymbolicLink() || !parent.isDirectory()) {
    die('baseline parent is not a real directory', descriptor);
  }
  if (parent.uid !== uid) die('baseline parent owner mismatch', descriptor);
  if (modeOf(parent) !== 0o700) {
    die(`baseline parent mode is ${modeOf(parent).toString(8)} (want 700)`, descriptor);
  }
  return parseBaselineJson(fs.readFileSync(baselinePath, 'utf8'), descriptor);
}

function stable(obj) {
  return JSON.stringify(obj);
}

export function resolveWorkspaceRoot(configDir, workspaceRoot, descriptor = {}) {
  if (workspaceRoot) return workspaceRoot;
  const expected = readActiveBaseline(configDir, descriptor);
  const root = expected && expected.workspaceRoot;
  if (!root || typeof root !== 'string' || !path.isAbsolute(root)) {
    die('active baseline missing absolute workspaceRoot', descriptor);
  }
  return root;
}

function assertInstalledBinMatchesBaseline(configDir, expected, descriptor) {
  const binInfo = installedBinTargets(configDir, descriptor);
  if (!binInfo.exists) return;
  for (const item of binInfo.files) {
    const expectedHash = expected.files && expected.files[item.rel];
    if (!expectedHash) {
      die(`installed launcher ${item.name} missing from baseline`, descriptor);
    }
    const actualHash = sha256File(item.abs);
    if (actualHash !== expectedHash) {
      die(`integrity mismatch (installed bin/${item.name})`, descriptor);
    }
  }
}

export function assertIntegrity(
  configDir,
  workspaceRoot,
  descriptor = {},
  { expectedBaseline = null, parentEnv = process.env, cache = null } = {},
) {
  const expected = expectedBaseline || readActiveBaseline(configDir, descriptor, parentEnv);
  const root = workspaceRoot || expected.workspaceRoot;
  if (!root) die('missing workspace root', descriptor);
  assertInstalledBinMatchesBaseline(configDir, expected, descriptor);
  const actual = computeIntegrityManifest(root, descriptor, { cache });
  if (stable(expected.files) !== stable(actual.files)) {
    die('integrity mismatch (source, lockfile, or venv)', descriptor);
  }
  if (stable(expected.interpreter || {}) !== stable(actual.interpreter || {})) {
    die('integrity mismatch (interpreter)', descriptor);
  }
  return root;
}

export function serverPaths(workspaceRoot, descriptor) {
  const serverDir = path.join(workspaceRoot, descriptor.packageDir);
  if (IS_WIN) {
    const winPy = path.join(serverDir, '.venv', 'Scripts', 'python.exe');
    if (fs.existsSync(winPy)) return { serverDir, python: winPy };
    const posixPy = path.join(serverDir, '.venv', 'bin', 'python');
    if (fs.existsSync(posixPy)) return { serverDir, python: posixPy };
    return { serverDir, python: winPy };
  }
  const python = path.join(serverDir, '.venv', 'bin', 'python');
  return { serverDir, python };
}

export function spawnServer({
  workspaceRoot,
  childEnv,
  descriptor,
  spawnImpl = spawn,
  stdio = 'inherit',
  wait = true,
}) {
  const { serverDir, python } = serverPaths(workspaceRoot, descriptor);
  if (!fs.existsSync(python)) die(`missing interpreter: ${python}`, descriptor);
  const args = IS_WIN
    ? ['-I', '-B', '-X', 'utf8', '-m', descriptor.moduleName]
    : ['-I', '-B', '-m', descriptor.moduleName];
  const child = spawnImpl(python, args, {
    cwd: serverDir,
    env: childEnv,
    stdio,
  });
  if (!wait) return child;
  child.on('error', (err) => {
    die(`failed to spawn server: ${err.message}`, descriptor);
  });
  child.on('exit', (code, signal) => {
    if (signal) {
      try {
        process.kill(process.pid, signal);
      } catch {
        process.exit(1);
      }
    }
    process.exit(code ?? 1);
  });
  return child;
}

export function readBaselineAndEnvBatchedWin(configDir, descriptor, parentEnv = process.env) {
  const baselineDir = path.join(configDir, 'baseline');
  const baselinePath = path.join(baselineDir, 'active.json');
  const envPath = path.join(configDir, envFileName({ ...descriptor, configDir }));

  assertVerifiedDirWin(
    configDir,
    {
      missingMessage: `missing env parent directory: ${configDir}`,
      symlinkMessage: `env parent is a symlink: ${configDir}`,
      notDirMessage: `env parent is not a directory: ${configDir}`,
    },
    descriptor,
  );
  assertVerifiedDirWin(
    baselineDir,
    {
      missingMessage: 'missing active baseline',
      symlinkMessage: 'baseline parent is not a real directory',
      notDirMessage: 'baseline parent is not a real directory',
      checkReparse: false,
    },
    descriptor,
  );

  const activeHandle = openVerifiedRegularFileWin(
    baselinePath,
    BASELINE_SIZE_CAP,
    'active baseline',
    descriptor,
  );
  let envHandle = null;
  try {
    envHandle = openVerifiedRegularFileWin(envPath, ENV_SIZE_CAP, 'env file', descriptor);
    const batch = [
      { path: configDir, kind: 'dir', requireProtected: true },
      { path: baselineDir, kind: 'dir', requireProtected: true },
      { path: baselinePath, kind: 'file', requireProtected: false },
      { path: envPath, kind: 'file', requireProtected: false },
    ];
    appendInstalledBinBatchTargets(batch, configDir, descriptor);
    verifyWindowsSecurityBatch(batch, descriptor, parentEnv);
    assertFdMatchesPathPostAclWin(baselinePath, activeHandle.fdStat, 'active baseline', descriptor);
    assertFdMatchesPathPostAclWin(envPath, envHandle.fdStat, 'env file', descriptor);
    const expectedBaseline = parseBaselineJson(
      readAllFromFd(activeHandle.fd, activeHandle.fdStat.size),
      descriptor,
    );
    const fileEnv = parseEnvText(readAllFromFd(envHandle.fd, envHandle.fdStat.size));
    return { expectedBaseline, fileEnv };
  } finally {
    try {
      fs.closeSync(activeHandle.fd);
    } catch {}
    if (envHandle) {
      try {
        fs.closeSync(envHandle.fd);
      } catch {}
    }
  }
}

export function runLauncher({
  configDir,
  descriptor,
  workspaceRoot,
  spawnImpl,
  stdio,
  wait = true,
  parentEnv = process.env,
} = {}) {
  if (!configDir) die('missing config dir', descriptor);
  if (!descriptor) die('missing workload descriptor', descriptor);
  if (!descriptor.envPrefix) die('missing env prefix', descriptor);
  if (!descriptor.packageDir) die('missing package dir', descriptor);
  if (!descriptor.moduleName) die('missing module name', descriptor);
  const desc = { ...descriptor, configDir };

  let root;
  let fileEnv;
  if (IS_WIN) {
    const loaded = readBaselineAndEnvBatchedWin(configDir, desc, parentEnv);
    root = assertIntegrity(configDir, workspaceRoot, desc, {
      expectedBaseline: loaded.expectedBaseline,
      parentEnv,
    });
    fileEnv = loaded.fileEnv;
  } else {
    root = assertIntegrity(configDir, workspaceRoot, desc, { parentEnv });
    fileEnv = readEnvFile(configDir, desc, parentEnv);
  }

  const expiry = validateCredentials(fileEnv, desc);
  if (expiry.warn) {
    process.stderr.write(
      `${stderrName(desc)}: ${normalizePrefix(desc.envPrefix)}_SECRET_EXPIRES is within ${EXPIRY_WARN_DAYS} days\n`,
    );
  }
  const childEnv = buildChildEnv(fileEnv, parentEnv, desc);
  return spawnServer({
    workspaceRoot: root,
    childEnv,
    descriptor: desc,
    spawnImpl,
    stdio,
    wait,
  });
}
