#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  EXPIRY_WARN_DAYS,
  IS_WIN,
  assertIntegrity,
  envFileName,
  isPlaceholderValue,
  normalizePrefix,
  readActiveBaseline,
  readBaselineAndEnvBatchedWin,
  readEnvFile,
  requiredVars,
} from './m365-mcp-launch-core.mjs';
import { DESC as ENTRA_DESC } from './entra-mcp-gate.mjs';
import { DESC as INTUNE_DESC } from './intune-mcp-gate.mjs';
import { DESC as SPO_DESC } from './spo-admin-mcp-gate.mjs';
import { DESC as TEAMS_DESC } from './teams-admin-mcp-gate.mjs';
import { DESC as EXO_DESC } from './exchange-admin-mcp-gate.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const WORKSPACE_ROOT = path.resolve(HERE, '..');

export const WORKLOADS = Object.freeze([
  { id: 'entra-ro', configDirName: 'entra-mcp', descriptor: ENTRA_DESC },
  { id: 'intune-ro', configDirName: 'intune-mcp', descriptor: INTUNE_DESC },
  { id: 'spo-admin-ro', configDirName: 'spo-admin-mcp', descriptor: SPO_DESC },
  { id: 'teams-admin-ro', configDirName: 'teams-admin-mcp', descriptor: TEAMS_DESC },
  { id: 'exchange-admin-ro', configDirName: 'exchange-admin-mcp', descriptor: EXO_DESC },
]);

function silenceStderr(fn) {
  const orig = process.stderr.write;
  process.stderr.write = () => true;
  try {
    return { result: fn(), error: null };
  } catch (error) {
    return { result: null, error };
  } finally {
    process.stderr.write = orig;
  }
}

function inspectBaseline(row, { configDir, desc, expectedWorkspaceRoot, preloadedBaseline, cache }) {
  const baseCheck = preloadedBaseline
    ? { result: preloadedBaseline, error: null }
    : silenceStderr(() => readActiveBaseline(configDir, desc));
  if (baseCheck.error) {
    const msg = String(baseCheck.error.message || baseCheck.error);
    if (/missing active baseline/i.test(msg)) {
      row.baseline = 'missing';
      row.acl = 'unchecked';
    } else if (/NTFS|mode is|owner|symlink|reparse|parent/i.test(msg)) {
      row.baseline = 'acl_error';
      row.acl = 'fail';
      row.detail = msg;
    } else {
      row.baseline = 'invalid';
      row.acl = 'ok';
      row.detail = msg;
    }
    return;
  }

  row.acl = 'ok';
  const recorded = baseCheck.result && baseCheck.result.workspaceRoot;
  row.workspaceRoot = recorded || null;
  if (
    expectedWorkspaceRoot &&
    recorded &&
    path.resolve(recorded).toLowerCase() !== path.resolve(expectedWorkspaceRoot).toLowerCase()
  ) {
    row.baseline = 'workspace_mismatch';
    row.detail = `recorded=${recorded}`;
    return;
  }

  const intCheck = silenceStderr(() =>
    assertIntegrity(configDir, expectedWorkspaceRoot || recorded, desc, {
      expectedBaseline: baseCheck.result,
      cache,
    }),
  );
  if (intCheck.error) {
    row.baseline = 'mismatch';
    row.detail = String(intCheck.error.message || intCheck.error);
  } else {
    row.baseline = 'ok';
  }
}

function inspectCredentials(row, { configDir, desc, preloadedEnv }) {
  const envPath = path.join(configDir, envFileName(desc));
  if (!preloadedEnv && !fs.existsSync(envPath)) {
    row.credentials = 'missing';
    return;
  }
  const envCheck = preloadedEnv
    ? { result: preloadedEnv, error: null }
    : silenceStderr(() => readEnvFile(configDir, desc));
  if (envCheck.error) {
    row.acl = 'fail';
    row.credentials = 'acl_error';
    row.detail = String(envCheck.error.message || envCheck.error);
    return;
  }
  const fileEnv = envCheck.result || {};
  const req = requiredVars(desc.envPrefix);
  if (req.some((k) => !fileEnv[k] || String(fileEnv[k]).trim() === '')) {
    row.credentials = 'incomplete';
    return;
  }
  if (req.some((k) => isPlaceholderValue(fileEnv[k]))) {
    row.credentials = 'placeholder';
    return;
  }
  const expKey = `${normalizePrefix(desc.envPrefix)}_SECRET_EXPIRES`;
  const ms = Date.parse(String(fileEnv[expKey]).trim());
  if (Number.isNaN(ms)) {
    row.credentials = 'malformed_expiry';
    return;
  }
  const days = Math.floor((ms - Date.now()) / (86400 * 1000));
  row.expiresInDays = days;
  if (ms <= Date.now()) {
    row.credentials = 'expired';
  } else if (days <= EXPIRY_WARN_DAYS) {
    row.credentials = 'expiring_soon';
  } else {
    row.credentials = 'provisioned';
  }
}

export function inspectWorkload({
  workload,
  configRoot = path.join(os.userInfo().homedir, '.config'),
  expectedWorkspaceRoot = WORKSPACE_ROOT,
  cache = null,
} = {}) {
  const configDir = path.join(configRoot, workload.configDirName);
  const desc = { ...workload.descriptor, configDir };
  const row = {
    id: workload.id,
    configDir,
    baseline: 'missing',
    acl: 'missing',
    credentials: 'missing',
    expiresInDays: null,
    workspaceRoot: null,
    detail: null,
  };

  if (!fs.existsSync(configDir)) {
    return row;
  }

  let preloadedBaseline = null;
  let preloadedEnv = null;
  if (
    IS_WIN &&
    fs.existsSync(path.join(configDir, 'baseline', 'active.json')) &&
    fs.existsSync(path.join(configDir, envFileName(desc)))
  ) {
    const batched = silenceStderr(() => readBaselineAndEnvBatchedWin(configDir, desc));
    if (!batched.error && batched.result) {
      preloadedBaseline = batched.result.expectedBaseline;
      preloadedEnv = batched.result.fileEnv;
    }
  }

  inspectBaseline(row, { configDir, desc, expectedWorkspaceRoot, preloadedBaseline, cache });
  inspectCredentials(row, { configDir, desc, preloadedEnv });
  return row;
}

export function collectAllStatuses({
  configRoot = path.join(os.userInfo().homedir, '.config'),
  expectedWorkspaceRoot = WORKSPACE_ROOT,
} = {}) {
  const cache = new Map();
  return WORKLOADS.map((workload) =>
    inspectWorkload({ workload, configRoot, expectedWorkspaceRoot, cache }),
  );
}

export function formatStatusTable(rows) {
  const header = ['WORKLOAD', 'BASELINE', 'ACL', 'CREDENTIALS', 'EXPIRES_DAYS', 'DETAIL'];
  const matrix = [
    header,
    ...rows.map((r) => [
      r.id,
      r.baseline,
      r.acl,
      r.credentials,
      r.expiresInDays == null ? '-' : String(r.expiresInDays),
      r.detail || '',
    ]),
  ];
  const widths = header.map((_, i) => Math.max(...matrix.map((row) => row[i].length)));
  return matrix
    .map((row) => row.map((cell, i) => cell.padEnd(widths[i])).join('  ').trimEnd())
    .join('\n') + '\n';
}

function parseArgs(argv) {
  const out = { json: false, configRoot: '', workspaceRoot: '' };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--json') out.json = true;
    else if (a === '--config-root') out.configRoot = argv[(i += 1)] || '';
    else if (a === '--workspace-root') out.workspaceRoot = argv[(i += 1)] || '';
    else throw new Error(`unknown argument ${a}`);
  }
  return out;
}

const entry = process.argv[1] ? path.resolve(process.argv[1]) : '';
if (entry === fileURLToPath(import.meta.url)) {
  try {
    const args = parseArgs(process.argv.slice(2));
    const rows = collectAllStatuses({
      configRoot: args.configRoot || path.join(os.userInfo().homedir, '.config'),
      expectedWorkspaceRoot: args.workspaceRoot || WORKSPACE_ROOT,
    });
    if (args.json) {
      process.stdout.write(`${JSON.stringify(rows, null, 2)}\n`);
    } else {
      process.stdout.write(formatStatusTable(rows));
    }
  } catch (err) {
    process.stderr.write(`m365-mcp-status: ${err.message || err}\n`);
    process.exit(1);
  }
}
