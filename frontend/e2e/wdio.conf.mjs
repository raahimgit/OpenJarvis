import fs from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const e2eDir = path.dirname(fileURLToPath(import.meta.url));
const frontendDir = path.resolve(e2eDir, '..');
const extension = process.platform === 'win32' ? '.exe' : '';
const appBinaryPath = process.env.OPENJARVIS_WDIO_BINARY
  || path.resolve(frontendDir, `src-tauri/target/debug/openjarvis-desktop${extension}`);
const artifactsDir = path.resolve(e2eDir, 'results');
const backendUrl = process.env.OPENJARVIS_WDIO_BACKEND_URL || 'http://127.0.0.1:8000';

export const config = {
  runner: 'local',
  // Use an absolute single-file entry here: WDIO's glob matcher treated the
  // relative ./e2e/** pattern as unmatched on Windows even though the spec was
  // present. Add further suites explicitly as they are introduced.
  specs: [path.join(e2eDir, 'specs', 'task-panel.wdio.mjs')],
  maxInstances: 1,
  hostname: '127.0.0.1',
  port: 4445,
  path: '/',
  capabilities: [{ browserName: 'tauri' }],
  services: [[
    '@wdio/tauri-service',
    {
      appBinaryPath,
      driverProvider: 'embedded',
      embeddedPort: 4445,
      startTimeout: 90_000,
      commandTimeout: 30_000,
      captureBackendLogs: true,
      captureFrontendLogs: true,
      backendLogLevel: 'info',
      frontendLogLevel: 'warn',
      logLevel: 'info',
    },
  ]],
  framework: 'mocha',
  reporters: ['spec'],
  logLevel: 'warn',
  waitforTimeout: 15_000,
  mochaOpts: { timeout: 90_000, ui: 'bdd' },

  async onPrepare() {
    await fs.access(appBinaryPath).catch(() => {
      throw new Error(`WDIO Tauri binary not found: ${appBinaryPath}. Run npm run build:tauri:wdio first.`);
    });
  },

  async before() {
    const deadline = Date.now() + 90_000;
    let lastError;
    while (Date.now() < deadline) {
      try {
        const response = await fetch(`${backendUrl}/health`, { signal: AbortSignal.timeout(2_000) });
        if (response.ok) {
          // Make the app window selection explicit. The service's automatic
          // focus recovery requires Tauri window-state invoke commands; when
          // those globals are unavailable, every selector pays its timeout.
          const handles = await browser.getWindowHandles();
          if (handles.length > 0) await browser.switchToWindow(handles[0]);
          return;
        }
        lastError = new Error(`Backend health returned HTTP ${response.status}`);
      } catch (error) {
        lastError = error;
      }
      await new Promise((resolve) => setTimeout(resolve, 500));
    }
    throw new Error(`Local Jarvis backend did not become healthy at ${backendUrl}: ${lastError}`);
  },

  async afterTest(test, _context, result) {
    if (result.passed) return;
    await fs.mkdir(artifactsDir, { recursive: true });
    const fullTitle = typeof test.fullTitle === 'function'
      ? test.fullTitle()
      : (test.fullTitle || test.title || 'failure');
    const safeName = fullTitle.replace(/[^a-z0-9]+/gi, '-').replace(/^-|-$/g, '').slice(0, 90) || 'failure';
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const prefix = path.join(artifactsDir, `${stamp}-${safeName}`);
    const diagnostic = {
      test: test.fullTitle,
      error: result.error?.stack || result.error?.message || String(result.error || 'unknown failure'),
      backendUrl,
      backendHealth: null,
      bodyText: null,
      browserLogs: [],
      pageSource: null,
    };
    try {
      const health = await fetch(`${backendUrl}/health`, { signal: AbortSignal.timeout(2_000) });
      diagnostic.backendHealth = { status: health.status, body: await health.text() };
    } catch (error) {
      diagnostic.backendHealth = { error: String(error) };
    }
    try { diagnostic.bodyText = await (await browser.$('body')).getText(); } catch {}
    try { diagnostic.pageSource = await browser.getPageSource(); } catch {}
    try { diagnostic.browserLogs = await browser.getLogs('browser'); } catch (error) {
      diagnostic.browserLogs = [{ unavailable: String(error) }];
    }
    try { await browser.saveScreenshot(`${prefix}.png`); } catch {}
    await fs.writeFile(`${prefix}.json`, JSON.stringify(diagnostic, null, 2), 'utf8');
    console.error(`WDIO failure diagnostics saved: ${prefix}.json (Tauri stdout/frontend logs are also captured by the service)`);
  },
};
