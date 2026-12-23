#!/usr/bin/env node
/**
 * exchange-admin-mcp gate — thin wrapper delegating to the shared v2 gate runner.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWorkloadGate, evaluateProbe } from './m365-mcp-gate-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const WORKSPACE_ROOT = path.resolve(HERE, '..');

export const DESC = Object.freeze({
  envPrefix: 'EXO',
  envFileName: 'exchange-admin-mcp.env',
  packageDir: 'packages/exchange-admin-mcp-server',
  kernelPackageDir: 'packages/m365-mcp-kernel',
  moduleName: 'exchange_admin_mcp',
  launchCliRel: 'ops/exchange-admin-mcp-launch.mjs',
  launchCoreRel: 'ops/m365-mcp-launch-core.mjs',
  gateRel: 'ops/exchange-admin-mcp-gate.mjs',
  gateLibRel: 'ops/m365-mcp-gate-lib.mjs',
  otherPrefixes: ['ENTRA', 'INTUNE', 'SPO_ADMIN', 'TEAMS_ADMIN'],
  stderrName: 'exchange-admin-mcp-launch',
});

export const PROBE_MATRIX = Object.freeze([
  { tool: 'list_message_traces', bounded: true, target: 'trace' },
  { tool: 'get_message_trace_details', target: 'trace' },
  { tool: 'list_rooms', bounded: true, target: 'room' },
  { tool: 'list_room_lists', bounded: true, target: 'room_list' },
  { tool: 'list_rooms_in_room_list', bounded: true, target: 'room_list' },
  { tool: 'get_room', kind: 'single', target: 'room' },
  { tool: 'list_mailbox_usage_report', bounded: true, target: 'none' },
  { tool: 'list_email_activity_report', bounded: true, target: 'none' },
  { tool: 'list_mailboxes', bounded: true, target: 'mailbox' },
  { tool: 'get_mailbox', target: 'mailbox' },
  { tool: 'list_mailbox_folder_permissions', bounded: true, target: 'mailbox' },
  { tool: 'list_distribution_group_members', bounded: true, target: 'group' },
  { tool: 'list_dynamic_distribution_group_members', bounded: true, target: 'dynamic_group' },
  { tool: 'list_accepted_domains', bounded: true, target: 'none' },
  { tool: 'get_organization_config', target: 'none' },
]);

export function evaluateSmokeMatrix(targets, messages) {
  const mailbox = targets && targets.EXO_PROBE_MAILBOX;
  const room = targets && targets.EXO_PROBE_ROOM;
  const roomList = targets && targets.EXO_PROBE_ROOM_LIST;
  const group = targets && targets.EXO_PROBE_GROUP;
  const dynamicGroup = targets && targets.EXO_PROBE_DYNAMIC_GROUP;
  const trace = targets && targets.EXO_PROBE_TRACE;
  const byTool = {
    mailbox,
    room,
    room_list: roomList,
    group,
    dynamic_group: dynamicGroup,
    trace,
    none: 'catalog',
  };
  return PROBE_MATRIX.map((probe) => {
    const value = byTool[probe.target];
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

const gate = createWorkloadGate({
  descriptor: DESC,
  configDirName: 'exchange-admin-mcp',
  registrationName: 'exchange-admin-ro',
  expectedToolCount: 15,
  workspaceRoot: WORKSPACE_ROOT,
  guideRel: 'docs/guides/exchange-admin.md',
  probeMatrix: PROBE_MATRIX,
  evaluateSmokeMatrix,
});

export const {
  productionConfigDir,
  assertStage1ConfigDir,
  installBaseline,
  rollbackBaseline,
  runLauncherRefusals,
  runStage1,
  releaseCheck,
  runHygiene,
} = gate;

const entry = process.argv[1] ? path.resolve(process.argv[1]) : '';
if (entry === fileURLToPath(import.meta.url)) {
  gate.runCli().catch((err) => {
    process.stderr.write(`exchange-admin-mcp-gate: ${err.message || err}\n`);
    process.exit(1);
  });
}
