import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

import {
  BASELINE_SIZE_CAP,
  ENV_SIZE_CAP,
  IS_WIN,
  appendInstalledBinBatchTargets,
  die,
  envFileName,
  envLookupCaseInsensitive,
  parseBaselineJson,
  parseEnvText,
  resolveAccountHome,
  sha256File,
  walkHashed,
} from './m365-mcp-launch-core.mjs';

export const WIN_PS_TIMEOUT_MS = 15000;

export const ALLOWED_WIN_PYTHON_DIRS = Object.freeze(
  new Set(['dlls', 'lib', 'scripts', 'doc', 'include', 'libs', 'tcl', 'tools', 'share']),
);

export const WIN_VERIFY_PS_SCRIPT = [
  '$ErrorActionPreference = "Stop"',
  '$osWin = [System.Environment]::GetFolderPath("Windows").TrimEnd([char[]]@("\\", "/"))',
  '$envWin = [string]$env:SYSTEMROOT',
  'if (-not $osWin -or -not $envWin -or -not [string]::Equals($osWin, $envWin.TrimEnd([char[]]@("\\", "/")), [System.StringComparison]::OrdinalIgnoreCase)) {',
  '  [Console]::Out.WriteLine("ERR:SystemRoot mismatch ($envWin != $osWin)")',
  '  exit 1',
  '}',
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
  void parentEnv;
  const accountRoot = path.parse(resolveAccountHome()).root;
  const primary = /^[A-Za-z]:\\/.test(accountRoot)
    ? path.join(accountRoot, 'Windows')
    : 'C:\\Windows';
  const psRel = path.join('System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const candidate =
    primary.toLowerCase() === 'c:\\windows' || fs.existsSync(path.join(primary, psRel))
      ? primary
      : 'C:\\Windows';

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
  const psPath = path.join(resolved, psRel);
  const resolvedPs = assertNoReparseFromRoot(psPath, descriptor);
  let psStat;
  try {
    psStat = fs.statSync(resolvedPs);
  } catch {
    die(`missing Windows PowerShell binary under SystemRoot: ${resolvedPs}`, descriptor);
  }
  if (!psStat.isFile()) {
    die(`Windows PowerShell binary is not a regular file: ${resolvedPs}`, descriptor);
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

export function runEncodedPowerShell(
  encodedScript,
  stdinText,
  { descriptor = {}, parentEnv = process.env } = {},
) {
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
      timeout: WIN_PS_TIMEOUT_MS,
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
    const detail = out.startsWith('ERR:')
      ? out.slice(4)
      : out || errText || (err && err.message) || 'ACL check failed';
    die(`Windows NTFS security check failed: ${detail}`, descriptor);
  }
  const trimmed = String(output || '').trim();
  if (trimmed !== 'OK') {
    const detail = trimmed.startsWith('ERR:')
      ? trimmed.slice(4)
      : trimmed || 'unexpected ACL output';
    die(`Windows NTFS security check failed: ${detail}`, descriptor);
  }
}

export function openVerifiedRegularFileWin(filePath, sizeCap, label, descriptor) {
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

export function assertFdMatchesPathPostAclWin(filePath, fdStat, label, descriptor) {
  const postStat = fs.lstatSync(filePath, { bigint: true });
  if (postStat.isSymbolicLink() || !postStat.isFile()) {
    die(`${label} changed after ACL verification`, descriptor);
  }
  if (postStat.dev !== fdStat.dev || postStat.ino !== fdStat.ino) {
    die(`${label} identity changed during ACL verification (TOCTOU)`, descriptor);
  }
}

export function readAllFromFd(fd, sizeBigInt) {
  const size = Number(sizeBigInt);
  const buf = Buffer.alloc(size);
  if (size > 0) {
    fs.readSync(fd, buf, 0, size, 0);
  }
  return buf.toString('utf8');
}

export function assertVerifiedDirWin(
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

export function hashWindowsBasePython(venvDir, descriptor, cache = null) {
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
  if (fs.existsSync(libDir)) {
    if (fs.existsSync(path.join(libDir, 'sitecustomize.py'))) {
      die(`forbidden sitecustomize.py in base Python directory: ${libDir}`, descriptor);
    }
    let libEntries = [];
    try {
      libEntries = fs.readdirSync(libDir);
    } catch {}
    for (const name of libEntries) {
      if (/^python.*\._pth$/i.test(name)) {
        die(
          `forbidden ._pth override in base Python directory: ${path.join(libDir, name)}`,
          descriptor,
        );
      }
    }
  }

  const baseFiles = {};
  let topEntries;
  try {
    topEntries = fs.readdirSync(baseDir, { withFileTypes: true });
  } catch (err) {
    die(`cannot read base Python directory ${baseDir} (${err.code || err.message})`, descriptor);
  }
  for (const ent of topEntries.sort((a, b) => a.name.localeCompare(b.name))) {
    const entryPath = path.join(baseDir, ent.name);
    const lowerName = ent.name.toLowerCase();
    let lst;
    try {
      lst = fs.lstatSync(entryPath);
    } catch (err) {
      die(
        `cannot stat base Python entry ${entryPath} (${err.code || err.message})`,
        descriptor,
      );
    }
    if (ent.isSymbolicLink() || lst.isSymbolicLink()) {
      die(`symlink or junction rejected in base Python directory: ${entryPath}`, descriptor);
    }
    if (ent.isDirectory() || lst.isDirectory()) {
      if (!ALLOWED_WIN_PYTHON_DIRS.has(lowerName)) {
        die(`unexpected directory in base Python directory: ${entryPath}`, descriptor);
      }
      continue;
    }
    if (ent.isFile() || lst.isFile()) {
      if (lowerName === 'sitecustomize.py') {
        die(`forbidden sitecustomize.py in base Python directory: ${baseDir}`, descriptor);
      }
      if (/\._pth$/i.test(ent.name)) {
        die(`forbidden ._pth override in base Python directory: ${entryPath}`, descriptor);
      }
      if (/^python.*\.zip$/i.test(ent.name)) {
        die(`forbidden python zip archive in base Python directory: ${entryPath}`, descriptor);
      }
      if (/\.(py|pyc|pyd|pth)$/i.test(ent.name)) {
        die(`forbidden Python file in base Python directory: ${entryPath}`, descriptor);
      }
      baseFiles[lowerName] = sha256File(entryPath);
      continue;
    }
    die(`unexpected entry type in base Python directory: ${entryPath}`, descriptor);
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
