#!/usr/bin/env node
/**
 * WALLPHP cross-platform environment doctor (`npm run doctor`).
 * Inspects Node.js, npm, Go, optional PHP, frontend assets, and compiled executables
 * without modifying any project files.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, statSync } from 'node:fs';
import { join, resolve } from 'node:path';

const isWin = process.platform === 'win32';
const repoRoot = resolve(process.cwd());
const exeExt = isWin ? '.exe' : '';

function runProbe(bin, args) {
  const res = spawnSync(bin, args, {
    encoding: 'utf8',
    shell: false,
    timeout: 8000
  });
  if (res.error || res.status !== 0) {
    return null;
  }
  return (res.stdout || res.stderr || '').trim().split(/\r?\n/)[0] || '';
}

function parseNodeVersion(v) {
  const [major, minor, patch] = v.split('.').map(Number);
  return { major, minor, patch };
}

function formatMB(bytes) {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
}

let hardErrors = 0;

console.log('=== WALLPHP Environment Doctor ===');
console.log(`Platform : ${process.platform}/${process.arch}`);
console.log(`Repo Root: ${repoRoot}\n`);

// 1. Node.js
const nv = parseNodeVersion(process.versions.node);
const nodeOkForBuild =
  (nv.major === 20 && nv.minor >= 19) ||
  (nv.major === 22 && nv.minor >= 12) ||
  nv.major >= 24;
const nodeOkForTests =
  (nv.major === 22 && (nv.minor > 22 || (nv.minor === 22 && nv.patch >= 22))) ||
  (nv.major === 24 && nv.minor >= 15) ||
  nv.major >= 26;

if (nodeOkForTests) {
  console.log(`[OK]   Node.js     : v${process.versions.node} (build + full Vitest suite supported)`);
} else if (nodeOkForBuild) {
  console.log(
    `[WARN] Node.js     : v${process.versions.node} (UI build OK, but Vitest/jsdom recommends >=22.22.2 or >=24.15.0)`
  );
} else {
  console.log(
    `[FAIL] Node.js     : v${process.versions.node} (too old — install Node.js 22 LTS >=22.22.2)`
  );
  hardErrors++;
}

// 2. npm
const npmVer = process.env.npm_execpath
  ? runProbe(process.execPath, [process.env.npm_execpath, '-v'])
  : runProbe(isWin ? 'npm.cmd' : 'npm', ['-v']);
if (npmVer) {
  console.log(`[OK]   npm         : v${npmVer}`);
} else {
  console.log('[FAIL] npm         : not found in PATH');
  hardErrors++;
}

// 3. Go
const goVer = runProbe('go', ['version']);
if (goVer) {
  console.log(`[OK]   Go          : ${goVer}`);
} else {
  console.log('[FAIL] Go          : not found in PATH (install Go 1.24+ from https://go.dev/dl/)');
  hardErrors++;
}

// 3b. Rust (rustc + cargo for WALLPHP First-Party Native Engine)
const rustcVer = runProbe('rustc', ['--version']);
const cargoVer = runProbe('cargo', ['--version']);
if (rustcVer && cargoVer) {
  console.log(`[OK]   Rust        : ${rustcVer} (${cargoVer})`);
} else {
  console.log('[WARN] Rust        : not found in PATH (install Rust from https://rustup.rs to build native/wallphp-crypto-rs)');
}

// 4. Optional PHP CLI (for live PHP encryption & Laravel validation labs)
const phpVer = runProbe('php', ['-v']);
if (phpVer) {
  const mods = runProbe('php', ['-r', 'echo implode(",", array_intersect(["openssl","sodium","pdo_sqlite","mbstring"], get_loaded_extensions()));']);
  console.log(`[OK]   PHP CLI     : ${phpVer} (key extensions: ${mods || 'none'})`);
} else {
  console.log('[WARN] PHP CLI     : not found in PATH (GUI still builds/runs; install PHP 8.3+ for live PHP/Laravel encryption tests)');
}

// 5. Frontend state
const hasNodeModules = existsSync(join(repoRoot, 'frontend', 'node_modules'));
const hasBuiltIndex = existsSync(join(repoRoot, 'frontend', 'dist', 'index.html'));
console.log(
  `${hasNodeModules ? '[OK]  ' : '[WARN]'} frontend/node_modules : ${
    hasNodeModules ? 'installed' : 'missing -> run: npm run setup'
  }`
);
console.log(
  `${hasBuiltIndex ? '[OK]  ' : '[WARN]'} frontend/dist/index.html : ${
    hasBuiltIndex ? 'built (ready for go:embed)' : 'missing -> run: npm run build'
  }`
);

// 6. Compiled executables
console.log('\n=== Executables (gitignored in bin/, built locally or downloaded from CI Artifacts) ===');
const binaries = [
  { name: `wallphp${exeExt}`, role: 'Desktop GUI (Wails v2)' },
  { name: `wallphp-cli${exeExt}`, role: 'Headless CLI & Live PHP/Laravel Lab' },
  { name: `wallphp-api${exeExt}`, role: 'Owner API Service (HTTPS/MySQL)' },
  { name: join('native', `wallphp-encoder${exeExt}`), role: 'WALLPHP Native Encoder (Rust WPHP01)' },
  { name: join('native', isWin ? 'php_wallphp.dll' : 'wallphp_loader.so'), role: 'WALLPHP Native Zend Loader' }
];

let missingBins = 0;
for (const b of binaries) {
  const full = join(repoRoot, 'bin', b.name);
  if (existsSync(full)) {
    const size = formatMB(statSync(full).size);
    console.log(`[OK]   ${b.role.padEnd(37)} -> ${full} (${size})`);
  } else {
    console.log(`[MISS] ${b.role.padEnd(37)} -> ${full} (not built yet)`);
    if (!b.name.startsWith('native')) {
      missingBins++;
    }
  }
}

console.log('\n=== Recommended Next Step ===');
if (hardErrors > 0) {
  console.log('Fix the [FAIL] prerequisites above, then re-run: npm run doctor');
  process.exit(1);
}
if (missingBins > 0) {
  if (isWin) {
    console.log('Build & launch on Windows PowerShell:');
    console.log('  .\\scripts\\windows-setup-and-run.ps1 -LaunchGui');
  } else {
    console.log('Build & test on Ubuntu/Linux:');
    console.log('  ./scripts/unix-setup-and-run.sh --run-cli-demo');
  }
} else {
  if (isWin) {
    console.log('All executables are ready! Launch the Desktop GUI:');
    console.log(`  & "${join(repoRoot, 'bin', 'wallphp.exe')}"`);
    console.log('Or run the live terminal PHP encryption demo:');
    console.log(`  & "${join(repoRoot, 'bin', 'wallphp-cli.exe')}" demo-live-php`);
  } else {
    console.log('All executables are ready! Launch the Desktop GUI or CLI:');
    console.log(`  ${join(repoRoot, 'bin', 'wallphp')}`);
    console.log(`  ${join(repoRoot, 'bin', 'wallphp-cli')} demo-live-php`);
  }
}
