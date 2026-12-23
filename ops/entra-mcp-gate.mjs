#!/usr/bin/env node
/**
 * entra-mcp gate — thin wrapper delegating to the shared v2 gate runner.
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createWorkloadGate } from './m365-mcp-gate-lib.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const WORKSPACE_ROOT = path.resolve(HERE, '..');

export const DESC = Object.freeze({
  envPrefix: 'ENTRA',
  envFileName: 'entra-mcp.env',
  packageDir: 'packages/entra-mcp-server',
  kernelPackageDir: null,
  moduleName: 'entra_mcp',
  launchCliRel: 'ops/entra-mcp-launch.mjs',
  launchCoreRel: 'ops/m365-mcp-launch-core.mjs',
  gateRel: 'ops/entra-mcp-gate.mjs',
  gateLibRel: 'ops/m365-mcp-gate-lib.mjs',
  otherPrefixes: ['INTUNE', 'SPO_ADMIN', 'TEAMS_ADMIN', 'EXO'],
  stderrName: 'entra-mcp-launch',
});

const gate = createWorkloadGate({
  descriptor: DESC,
  configDirName: 'entra-mcp',
  registrationName: 'entra-ro',
  expectedToolCount: 42,
  workspaceRoot: WORKSPACE_ROOT,
  guideRel: 'docs/guides/entra.md',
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
    process.stderr.write(`entra-mcp-gate: ${err.message || err}\n`);
    process.exit(1);
  });
}
