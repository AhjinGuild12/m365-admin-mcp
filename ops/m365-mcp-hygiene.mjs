import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { sha256File } from './m365-mcp-launch-core.mjs';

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
  'ops/m365-mcp-win-security.mjs',
  'ops/m365-mcp-win-acl.mjs',
  'ops/m365-mcp-hygiene.mjs',
  'ops/m365-mcp-baseline.mjs',
  'ops/m365-mcp-gate-lib.mjs',
]);

export function fragments(secret) {
  return [secret, secret.slice(0, 8), secret.slice(-8)].filter((s) => s && s.length >= 8);
}

export function blobHasSecret(text, secret) {
  if (!text) return false;
  return fragments(secret).some((f) => text.includes(f));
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
      'ops/m365-mcp-win-security.mjs': hashSingle(path.join(workspaceRoot, 'ops', 'm365-mcp-win-security.mjs')),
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
