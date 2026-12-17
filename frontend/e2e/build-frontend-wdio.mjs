import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const frontendDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const node = process.execPath;
const commands = [
  [path.join(frontendDir, 'node_modules/typescript/bin/tsc'), ['-b']],
  [path.join(frontendDir, 'node_modules/vite/bin/vite.js'), ['build', '--outDir', 'dist-wdio']],
];

for (const [script, args] of commands) {
  const result = spawnSync(node, [script, ...args], {
    cwd: frontendDir,
    stdio: 'inherit',
    env: { ...process.env, VITE_JARVIS_WDIO: '1' },
  });
  if (result.error) throw result.error;
  if (result.status !== 0) process.exit(result.status ?? 1);
}
