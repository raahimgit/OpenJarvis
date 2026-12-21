import assert from 'node:assert/strict';
import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const frontendRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const dist = path.join(frontendRoot, 'dist');

assert.equal((await stat(dist)).isDirectory(), true, 'Tauri frontend dist is missing');
for (const workerFile of ['sw.js', 'registerSW.js', 'manifest.webmanifest']) {
  try {
    await stat(path.join(dist, workerFile));
    assert.fail('Tauri desktop output must not contain PWA file ' + workerFile);
  } catch (error) {
    if (error?.code !== 'ENOENT') throw error;
  }
}

const html = await readFile(path.join(dist, 'index.html'), 'utf8');
assert.doesNotMatch(html, /registerSW|serviceWorker/i, 'Tauri HTML must not register a service worker');

const assets = path.join(dist, 'assets');
const bundles = (await readdir(assets))
  .filter((name) => /^index-.*\.js$/.test(name))
  .map((name) => path.join(assets, name));
assert.ok(bundles.length > 0, 'Tauri JavaScript bundle is missing');
const scripts = await Promise.all(bundles.map((bundle) => readFile(bundle, 'utf8')));
const combined = scripts.join('\n');
assert.match(combined, /Review and authorize/, 'V2 approval UI is missing from the Tauri bundle');
assert.match(combined, /\/v2\/desktop\/tasks\/interpret/, 'V2 task interpreter is missing from the Tauri bundle');
assert.doesNotMatch(
  combined,
  /Chat does not execute desktop tasks\. Review proposals from the native tray menu\./,
  'Retired tray-only Chat copy must not ship in the Tauri bundle',
);

console.log('Tauri frontend asset check passed: V2 task UI present; PWA worker absent.');
