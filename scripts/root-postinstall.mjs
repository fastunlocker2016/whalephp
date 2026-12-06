#!/usr/bin/env node
/**
 * WALLPHP root postinstall helper.
 * When a developer runs `npm install` at the repository root instead of inside `frontend/`,
 * this script safely delegates to `npm --prefix frontend ci --no-audit --no-fund` using
 * argument arrays (no shell interpolation) and checks the Node.js version first.
 */
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';

if (process.env.WALLPHP_SKIP_POSTINSTALL === '1') {
  process.exit(0);
}

const repoRoot = process.cwd();
const lockfile = resolve(repoRoot, 'frontend', 'package-lock.json');
if (!existsSync(lockfile)) {
  process.exit(0);
}

const [major, minor, patch] = process.versions.node.split('.').map(Number);
const supportsTests =
  (major === 22 && (minor > 22 || (minor === 22 && patch >= 22))) ||
  (major === 24 && minor >= 15) ||
  major >= 26;
const supportsBuild =
  (major === 20 && minor >= 19) ||
  (major === 22 && minor >= 12) ||
  major >= 24;

if (!supportsBuild) {
  console.error(
    `\n[WALLPHP] Unsupported Node.js version v${process.versions.node}.\n` +
      `          Frontend build (Vite 8) requires Node.js >=20.19.0 or >=22.12.0.\n` +
      `          Full test suite (Vitest 5 + jsdom 31) requires Node.js ^22.22.2 || ^24.15.0 || >=26.0.0.\n` +
      `          Upgrade Node.js 22 LTS (Windows: winget install OpenJS.NodeJS.LTS  |  nvm: nvm install 22 && nvm use 22)\n`
  );
  process.exit(1);
}

if (!supportsTests) {
  console.warn(
    `[WALLPHP] Notice: Node.js v${process.versions.node} can build the UI, ` +
      `but Vitest/jsdom tests recommend Node.js >=22.22.2 (or >=24.15.0).`
  );
}

console.log('[WALLPHP] Installing frontend dependencies from frontend/package-lock.json...');

const npmExecPath = process.env.npm_execpath;
let res;
if (npmExecPath && existsSync(npmExecPath)) {
  res = spawnSync(
    process.execPath,
    [npmExecPath, '--prefix', 'frontend', 'ci', '--no-audit', '--no-fund'],
    {
      cwd: repoRoot,
      stdio: 'inherit',
      shell: false,
      env: { ...process.env, WALLPHP_SKIP_POSTINSTALL: '1' }
    }
  );
} else {
  const npmBin = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  res = spawnSync(npmBin, ['--prefix', 'frontend', 'ci', '--no-audit', '--no-fund'], {
    cwd: repoRoot,
    stdio: 'inherit',
    shell: false,
    env: { ...process.env, WALLPHP_SKIP_POSTINSTALL: '1' }
  });
}

if (res.error) {
  console.error(`[WALLPHP] Failed to invoke npm for frontend/: ${res.error.message}`);
  process.exit(1);
}
process.exit(res.status ?? 0);
