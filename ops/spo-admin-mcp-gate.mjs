#!/usr/bin/env node
/**
 * spo-admin-mcp gate — thin wrapper delegating to the shared v2 gate runner.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWorkloadGate } from './m365-mcp-gate-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const WORKSPACE_ROOT = path.resolve(HERE, '..');

export const DESC = Object.freeze({
  envPrefix: 'SPO_ADMIN',
  envFileName: 'spo-admin-mcp.env',
  packageDir: 'packages/spo-admin-mcp-server',
  kernelPackageDir: 'packages/m365-mcp-kernel',
  moduleName: 'spo_admin_mcp',
  launchCliRel: 'ops/spo-admin-mcp-launch.mjs',
  launchCoreRel: 'ops/m365-mcp-launch-core.mjs',
  gateRel: 'ops/spo-admin-mcp-gate.mjs',
  gateLibRel: 'ops/m365-mcp-gate-lib.mjs',
  otherPrefixes: ['ENTRA', 'INTUNE', 'TEAMS_ADMIN', 'EXO'],
  stderrName: 'spo-admin-mcp-launch',
});

const gate = createWorkloadGate({
  descriptor: DESC,
  configDirName: 'spo-admin-mcp',
  registrationName: 'spo-admin-ro',
  expectedToolCount: 7,
  workspaceRoot: WORKSPACE_ROOT,
  guideRel: 'docs/guides/spo-admin.md',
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
    process.stderr.write(`spo-admin-mcp-gate: ${err.message || err}\n`);
    process.exit(1);
  });
}
