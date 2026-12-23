#!/usr/bin/env node
/**
 * entra-mcp-launch.mjs — fail-closed CLI. Zero arguments, zero environment inputs.
 * Home comes from the account database, never from HOME.
 * Workspace root comes from the active baseline, never from dirname(self).
 */
import os from 'node:os';
import path from 'node:path';
import { LaunchError, runLauncher } from './m365-mcp-launch-core.mjs';

const configDir = path.join(os.userInfo().homedir, '.config', 'entra-mcp');
const descriptor = Object.freeze({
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

try {
  runLauncher({ configDir, descriptor });
} catch (err) {
  if (!(err instanceof LaunchError)) {
    const msg = err && err.message ? err.message : 'launch failed';
    process.stderr.write(`entra-mcp-launch: ${msg}\n`);
  }
  process.exit(1);
}
