import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const frontendDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tauriDir = path.join(frontendDir, 'src-tauri');
const frontendDist = path.join(frontendDir, 'dist');
const wdioDist = path.join(frontendDir, 'dist-wdio');
const normalConfig = JSON.parse(await fs.readFile(path.join(tauriDir, 'tauri.conf.json'), 'utf8'));
const defaultCapability = JSON.parse(await fs.readFile(path.join(tauriDir, 'capabilities/default.json'), 'utf8'));
const wdioCapability = JSON.parse(await fs.readFile(path.join(tauriDir, 'capabilities/wdio.json'), 'utf8'));
const wdioConfig = JSON.parse(await fs.readFile(path.join(tauriDir, 'tauri.wdio.conf.json'), 'utf8'));
const packageJson = JSON.parse(await fs.readFile(path.join(frontendDir, 'package.json'), 'utf8'));
const cargoToml = await fs.readFile(path.join(tauriDir, 'Cargo.toml'), 'utf8');
const rustEntry = await fs.readFile(path.join(tauriDir, 'src/lib.rs'), 'utf8');

assert.deepEqual(normalConfig.app.security.capabilities, ['default']);
assert.equal(normalConfig.app.withGlobalTauri, false);
assert.ok(defaultCapability.permissions.every((permission) => !permission.startsWith('wdio')));
assert.deepEqual(wdioCapability.permissions, ['wdio:allow-execute', 'wdio:allow-log-frontend', 'wdio-webdriver:default']);
assert.deepEqual(wdioConfig.app.security.capabilities, ['default', 'wdio']);
assert.equal(wdioConfig.app.withGlobalTauri, true);
assert.ok(packageJson.devDependencies['@wdio/cli']);
assert.equal(packageJson.dependencies?.['@wdio/cli'], undefined);
assert.match(cargoToml, /tauri-plugin-wdio-webdriver\s*=\s*\{[^}]*optional\s*=\s*true/);
assert.match(cargoToml, /default\s*=\s*\["custom-protocol"\]/);
assert.match(rustEntry, /cfg\(all\(feature\s*=\s*"wdio",\s*not\(debug_assertions\)\)\)/);

const forbiddenBundleMarkers = [
  '@wdio/tauri-plugin',
  'window.wdioTauri',
  'VITE_JARVIS_WDIO',
  '__wdio_mocks__',
  'tauri-plugin-wdio-webdriver',
];
const bundleFiles = [];
async function collectFiles(dir, files) {
  for (const entry of await fs.readdir(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) await collectFiles(fullPath, files);
    else files.push(fullPath);
  }
}
await fs.access(frontendDist);
await collectFiles(frontendDist, bundleFiles);
for (const filePath of bundleFiles) {
  const data = await fs.readFile(filePath);
  for (const marker of forbiddenBundleMarkers) {
    assert.equal(data.includes(Buffer.from(marker)), false, `Production bundle includes test marker ${marker}: ${filePath}`);
  }
}

const wdioBundleFiles = [];
await fs.access(wdioDist);
await collectFiles(wdioDist, wdioBundleFiles);
assert.ok(wdioBundleFiles.length > 0, 'WDIO test frontend bundle must contain build output');
assert.ok(
  (await Promise.all(wdioBundleFiles.map((filePath) => fs.readFile(filePath))))
    .some((data) => data.includes(Buffer.from('window.wdioTauri'))),
  'WDIO test frontend bundle must include the test-only plugin bridge',
);

const cargoTree = execFileSync('cargo', ['tree', '--locked', '-e', 'normal'], {
  cwd: tauriDir,
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'pipe'],
});
assert.equal(cargoTree.includes('tauri-plugin-wdio '), false, 'Default Cargo graph includes the WDIO log plugin');
assert.equal(cargoTree.includes('tauri-plugin-wdio-webdriver '), false, 'Default Cargo graph includes the embedded server');
const wdioCargoTree = execFileSync('cargo', ['tree', '--locked', '-e', 'normal', '--features', 'wdio'], {
  cwd: tauriDir,
  encoding: 'utf8',
  stdio: ['ignore', 'pipe', 'pipe'],
});
assert.ok(wdioCargoTree.includes('tauri-plugin-wdio v1.5.1'), 'WDIO feature graph must include the test log plugin');
assert.ok(wdioCargoTree.includes('tauri-plugin-wdio-webdriver v1.5.1'), 'WDIO feature graph must include the embedded WebDriver server');

console.log('Build isolation checks passed: WDIO is absent from production frontend, Tauri capability, and default Cargo graph, and present only in the WDIO frontend and opt-in feature graph.');
