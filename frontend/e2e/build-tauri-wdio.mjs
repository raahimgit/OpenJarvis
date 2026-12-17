import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const frontendDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const command = process.execPath;
const tauriCli = path.join(frontendDir, 'node_modules/@tauri-apps/cli/tauri.js');
const result = spawnSync(command, [tauriCli,
  'build',
  '--debug',
  '--no-bundle',
  '--features',
  'wdio',
  '--config',
  'src-tauri/tauri.wdio.conf.json',
], {
  cwd: frontendDir,
  stdio: 'inherit',
  shell: process.platform === 'win32',
  env: { ...process.env, VITE_JARVIS_WDIO: '1' },
});

if (result.error) throw result.error;
process.exitCode = result.status ?? 1;
