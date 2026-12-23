import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

import { IS_WIN, runEncodedPowerShell } from './m365-mcp-launch-core.mjs';

export const WIN_LOCK_PS_SCRIPT = [
  '$ErrorActionPreference = "Stop"',
  '$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User',
  '$full = [System.Security.AccessControl.FileSystemRights]::FullControl',
  '$allow = [System.Security.AccessControl.AccessControlType]::Allow',
  '$inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit,ObjectInherit"',
  '$noProp = [System.Security.AccessControl.PropagationFlags]::None',
  '$noInherit = [System.Security.AccessControl.InheritanceFlags]::None',
  '$reparseFlag = [int][System.IO.FileAttributes]::ReparsePoint',
  '$raw = [Console]::In.ReadToEnd()',
  'foreach ($line in ($raw -split "`r?`n")) {',
  '  $trimmed = $line.Trim()',
  '  if (-not $trimmed) { continue }',
  '  $parts = $trimmed -split "\\|"',
  '  $p = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($parts[0]))',
  '  $kind = $parts[1]',
  '  $attrs = [System.IO.File]::GetAttributes($p)',
  '  if (([int]$attrs -band $reparseFlag) -ne 0) {',
  '    throw "reparse point rejected: $p"',
  '  }',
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
    const st = fs.lstatSync(abs);
    if (st.isSymbolicLink()) {
      throw new Error(`refusing to lock symlink or junction: ${abs}`);
    }
    const b64 = Buffer.from(abs, 'utf8').toString('base64');
    return `${b64}|${item.kind === 'dir' ? 'dir' : 'file'}`;
  });
  runEncodedPowerShell(WIN_LOCK_PS_ENCODED, lines.join('\n') + '\n');
}

export function lockWindowsPath(targetPath, kind = 'file') {
  lockWindowsBatch([{ path: targetPath, kind }]);
}

function sleepSync(ms) {
  const buf = new SharedArrayBuffer(4);
  const arr = new Int32Array(buf);
  Atomics.wait(arr, 0, 0, ms);
}

export function clearReadOnlyIfNotReparseWin(target) {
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

export function renameWithRetry(src, dest) {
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
