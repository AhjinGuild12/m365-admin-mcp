#!/usr/bin/env node
/**
 * intune-mcp gate — thin wrapper delegating to the shared v2 gate runner.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWorkloadGate } from './m365-mcp-gate-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const WORKSPACE_ROOT = path.resolve(HERE, '..');

export const DESC = Object.freeze({
  envPrefix: 'INTUNE',
  envFileName: 'intune-mcp.env',
  packageDir: 'packages/intune-mcp-server',
  kernelPackageDir: 'packages/m365-mcp-kernel',
  moduleName: 'intune_mcp',
  launchCliRel: 'ops/intune-mcp-launch.mjs',
  launchCoreRel: 'ops/m365-mcp-launch-core.mjs',
  gateRel: 'ops/intune-mcp-gate.mjs',
  gateLibRel: 'ops/m365-mcp-gate-lib.mjs',
  otherPrefixes: ['ENTRA', 'SPO_ADMIN', 'TEAMS_ADMIN', 'EXO'],
  stderrName: 'intune-mcp-launch',
});

const gate = createWorkloadGate({
  descriptor: DESC,
  configDirName: 'intune-mcp',
  registrationName: 'intune-ro',
  expectedToolCount: 13,
  workspaceRoot: WORKSPACE_ROOT,
  guideRel: 'docs/guides/intune.md',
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
    process.stderr.write(`intune-mcp-gate: ${err.message || err}\n`);
    process.exit(1);
  });
}
