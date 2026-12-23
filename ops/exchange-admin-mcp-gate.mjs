#!/usr/bin/env node
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWorkloadGate, evaluateProbeMatrix } from './m365-mcp-gate-lib.mjs';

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
  return evaluateProbeMatrix(
    PROBE_MATRIX,
    {
      mailbox: targets && targets.EXO_PROBE_MAILBOX,
      room: targets && targets.EXO_PROBE_ROOM,
      room_list: targets && targets.EXO_PROBE_ROOM_LIST,
      group: targets && targets.EXO_PROBE_GROUP,
      dynamic_group: targets && targets.EXO_PROBE_DYNAMIC_GROUP,
      trace: targets && targets.EXO_PROBE_TRACE,
      none: 'catalog',
    },
    messages,
  );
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
