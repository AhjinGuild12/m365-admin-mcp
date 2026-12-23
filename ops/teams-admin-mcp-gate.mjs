#!/usr/bin/env node
/**
 * teams-admin-mcp gate — thin wrapper delegating to the shared v2 gate runner.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWorkloadGate, evaluateProbe } from './m365-mcp-gate-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const WORKSPACE_ROOT = path.resolve(HERE, '..');

export const DESC = Object.freeze({
  envPrefix: 'TEAMS_ADMIN',
  envFileName: 'teams-admin-mcp.env',
  packageDir: 'packages/teams-admin-mcp-server',
  kernelPackageDir: 'packages/m365-mcp-kernel',
  moduleName: 'teams_admin_mcp',
  launchCliRel: 'ops/teams-admin-mcp-launch.mjs',
  launchCoreRel: 'ops/m365-mcp-launch-core.mjs',
  gateRel: 'ops/teams-admin-mcp-gate.mjs',
  gateLibRel: 'ops/m365-mcp-gate-lib.mjs',
  otherPrefixes: ['ENTRA', 'INTUNE', 'SPO_ADMIN', 'EXO'],
  stderrName: 'teams-admin-mcp-launch',
});

export const PROBE_MATRIX = Object.freeze([
  { tool: 'list_teams', bounded: true, target: 'team' },
  { tool: 'get_team_sensitivity_labels', kind: 'single', target: 'team' },
  { tool: 'get_team', kind: 'single', target: 'team' },
  { tool: 'list_user_joined_teams', target: 'user' },
  { tool: 'list_team_members', target: 'team' },
  { tool: 'list_team_owners', target: 'team' },
  { tool: 'list_channels', target: 'team' },
  { tool: 'get_channel', kind: 'single', target: 'channel' },
  { tool: 'list_channel_members', target: 'channel' },
  { tool: 'list_team_installed_apps', target: 'team' },
  { tool: 'list_org_catalog_apps', bounded: true, target: 'none' },
  { tool: 'get_user_teams_policy_assignments', kind: 'single', target: 'user' },
  { tool: 'list_teams_team_activity', target: 'none' },
]);

export function evaluateSmokeMatrix(targets, messages) {
  const team = targets && targets.TEAMS_ADMIN_PROBE_TEAM_ID;
  const channel = targets && targets.TEAMS_ADMIN_PROBE_CHANNEL_ID;
  const user = targets && targets.TEAMS_ADMIN_PROBE_USER_ID;
  const byTool = { team, channel, user, none: 'catalog' };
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
  configDirName: 'teams-admin-mcp',
  registrationName: 'teams-admin-ro',
  expectedToolCount: 13,
  workspaceRoot: WORKSPACE_ROOT,
  guideRel: 'docs/guides/teams-admin.md',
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
    process.stderr.write(`teams-admin-mcp-gate: ${err.message || err}\n`);
    process.exit(1);
  });
}
