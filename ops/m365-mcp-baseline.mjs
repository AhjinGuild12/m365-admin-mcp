import fs from 'node:fs';
import path from 'node:path';

import { IS_WIN } from './m365-mcp-launch-core.mjs';
import {
  appendHistory,
  atomicWriteFile,
  chmodDir700,
  clearReadOnlyIfNotReparseWin,
  lockWindowsBatch,
} from './m365-mcp-win-acl.mjs';

function dedupeTargets(targets) {
  const seen = new Set();
  const out = [];
  for (const item of targets) {
    if (!item || !item.path) continue;
    const abs = path.resolve(item.path);
    const key = `${item.kind === 'dir' ? 'dir' : 'file'}:${IS_WIN ? abs.toLowerCase() : abs}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ path: abs, kind: item.kind === 'dir' ? 'dir' : 'file' });
  }
  return out;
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
  _writeFile = atomicWriteFile,
  _lockBatch = lockWindowsBatch,
}) {
  // Pre-read all install payloads and serialize active.json before touching disk.
  const activeContent = JSON.stringify({ ...candidate, state: 'active' }, null, 2);
  const payloads = installFiles.map((item) => ({
    name: item.name,
    data: fs.readFileSync(item.src),
  }));

  const activePath = path.join(baselineDir, 'active.json');
  const previousPath = path.join(baselineDir, 'previous.json');
  const hadActive = fs.existsSync(activePath);
  const prevActiveBuf = hadActive ? fs.readFileSync(activePath) : null;
  const hadPreviousJson = fs.existsSync(previousPath);
  const prevPreviousJsonBuf = hadPreviousJson ? fs.readFileSync(previousPath) : null;
  const prevBins = new Map();
  const prevBackupBins = new Map();
  for (const item of payloads) {
    const dest = path.join(binDir, item.name);
    if (fs.existsSync(dest) && fs.lstatSync(dest).isFile()) {
      prevBins.set(item.name, fs.readFileSync(dest));
    }
    const prevDest = path.join(binDir, `previous-${item.name}`);
    if (fs.existsSync(prevDest) && fs.lstatSync(prevDest).isFile()) {
      prevBackupBins.set(item.name, fs.readFileSync(prevDest));
    }
  }

  // Ensure directories exist and lock them up front before writing child files.
  const dirLockTargets = dedupeTargets([
    ...extraLockTargets.filter((t) => t && t.kind === 'dir'),
    { path: baselineDir, kind: 'dir' },
    { path: binDir, kind: 'dir' },
  ]);
  for (const d of dirLockTargets) {
    fs.mkdirSync(d.path, { recursive: true, mode: 0o700 });
  }
  if (IS_WIN) {
    _lockBatch(dirLockTargets);
  } else {
    for (const d of dirLockTargets) {
      chmodDir700(d.path);
    }
  }

  const writtenSet = new Set();
  const trackWrite = (dest, data, mode) => {
    _writeFile(dest, data, mode);
    writtenSet.add(path.resolve(dest));
  };

  try {
    if (hadActive) {
      trackWrite(previousPath, prevActiveBuf, 0o600);
      for (const [name, buf] of prevBins.entries()) {
        trackWrite(path.join(binDir, `previous-${name}`), buf, 0o500);
      }
    }
    // Write new bin/ launchers BEFORE overwriting active.json.
    for (const item of payloads) {
      trackWrite(path.join(binDir, item.name), item.data, 0o500);
    }
    trackWrite(activePath, activeContent, 0o600);
    if (IS_WIN) {
      const fileLockTargets = dedupeTargets([
        ...extraLockTargets.filter((t) => t && t.kind !== 'dir'),
        { path: activePath, kind: 'file' },
        ...payloads.map((item) => ({ path: path.join(binDir, item.name), kind: 'file' })),
        ...(hadActive
          ? [
              { path: previousPath, kind: 'file' },
              ...[...prevBins.keys()].map((name) => ({
                path: path.join(binDir, `previous-${name}`),
                kind: 'file',
              })),
            ]
          : []),
      ]);
      _lockBatch(fileLockTargets);
    }
    appendHistory(baselineDir, { event: 'promote', ...(reason ? { reason } : {}) }, { lockDir: false });
  } catch (err) {
    const safeRestoreFile = (dest, buf, mode) => {
      try {
        atomicWriteFile(dest, buf, mode);
      } catch {}
    };
    const safeRemoveWritten = (dest) => {
      const resolved = path.resolve(dest);
      if (!writtenSet.has(resolved)) return;
      try {
        if (fs.existsSync(resolved) && fs.lstatSync(resolved).isFile()) {
          clearReadOnlyIfNotReparseWin(resolved);
          fs.unlinkSync(resolved);
        }
      } catch {}
    };

    if (hadActive) {
      safeRestoreFile(activePath, prevActiveBuf, 0o600);
      for (const item of payloads) {
        const dest = path.join(binDir, item.name);
        if (prevBins.has(item.name)) {
          safeRestoreFile(dest, prevBins.get(item.name), 0o500);
        } else {
          safeRemoveWritten(dest);
        }
      }
      if (hadPreviousJson) {
        safeRestoreFile(previousPath, prevPreviousJsonBuf, 0o600);
      } else {
        safeRemoveWritten(previousPath);
      }
      for (const item of payloads) {
        const prevDest = path.join(binDir, `previous-${item.name}`);
        if (prevBackupBins.has(item.name)) {
          safeRestoreFile(prevDest, prevBackupBins.get(item.name), 0o500);
        } else {
          safeRemoveWritten(prevDest);
        }
      }
      if (IS_WIN) {
        try {
          const relockTargets = dedupeTargets([
            { path: activePath, kind: 'file' },
            ...[...prevBins.keys()].map((name) => ({ path: path.join(binDir, name), kind: 'file' })),
            ...(hadPreviousJson ? [{ path: previousPath, kind: 'file' }] : []),
            ...[...prevBackupBins.keys()].map((name) => ({
              path: path.join(binDir, `previous-${name}`),
              kind: 'file',
            })),
          ]);
          lockWindowsBatch(relockTargets);
        } catch {}
      }
    } else {
      safeRemoveWritten(activePath);
      for (const item of payloads) {
        const dest = path.join(binDir, item.name);
        if (prevBins.has(item.name)) {
          safeRestoreFile(dest, prevBins.get(item.name), 0o500);
        } else {
          safeRemoveWritten(dest);
        }
      }
    }
    throw err;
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
