windows-desktop
failed 1 minute ago in 4m 31s
Search logs
2s
9s
0s
2s
4s
7s
Run uv run --locked pytest tests/server/test_jarvis_integration.py tests/jarvis_core/test_windows_worker_isolation_phase1.py -q --tb=short 2>&1 | Tee-Object -FilePath "$env:RUNNER_TEMP\python-test.log"
D:\a\OpenJarvis\OpenJarvis\.venv\Lib\site-packages\pytest_asyncio\plugin.py:306: PytestDeprecationWarning: The configuration option "asyncio_default_fixture_loop_scope" is unset.
The event loop scope for asynchronous fixtures will default to the fixture scope. Future versions of pytest-asyncio will default the loop scope for asynchronous fixtures to "function" scope. Set the default fixture loop scope explicitly in order to avoid unexpected behavior in the future. Valid fixture loop scopes are: "function", "class", "module", "package", "session". Set it to "fixture-scope" to keep the current behavior.

  warnings.warn(PytestDeprecationWarning(_DEFAULT_FIXTURE_LOOP_SCOPE_UNSET))
8s
Adding to the cache ...
Environment details
  
C:\Windows\system32\cmd.exe /D /S /C "C:\hostedtoolcache\windows\node\22.22.1\x64\npm.cmd config get cache"
C:\npm\cache
npm cache is not found
17s
Run npm install --global npm@11.19.0
  
added 1 package in 15s
15 packages are looking for funding
  run `npm fund` for details
16s
Run npm ci
  
added 572 packages, and audited 579 packages in 14s
221 packages are looking for funding
  run `npm fund` for details
2 vulnerabilities (1 moderate, 1 high)
To address all issues, run:
  npm audit fix
Run `npm audit` for details.
3s
Run npm test 2>&1 | Tee-Object -FilePath "$env:RUNNER_TEMP\frontend-test.log"
  
> openjarvis-chat@1.0.1 test
> vitest run
 RUN  v5.1.1 D:/a/OpenJarvis/OpenJarvis/frontend
 ✓ src/lib/tts.test.ts (17 tests) 15ms
 ✓ src/lib/analytics.test.ts (8 tests) 105ms
 ✓ src/lib/api.auth.test.ts (30 tests) 156ms
 ✓ src/lib/connectors-api.auth.test.ts (9 tests) 65ms
 ✓ src/components/InferenceSourceSetup.test.tsx (9 tests) 21ms
 ✓ src/lib/authenticated-audio.test.ts (7 tests) 202ms
 ✓ src/lib/store.tool-call-repair.test.ts (2 tests) 31ms
 ✓ src/lib/analytics-invitation.test.ts (5 tests) 177ms
 ✓ src/lib/chat-telemetry.test.ts (9 tests) 6ms
 ✓ src/lib/agent-schedule.test.ts (11 tests) 8ms
 ✓ src/lib/store.stream-ownership.test.ts (2 tests) 22ms
 ✓ src/lib/api.memory.test.ts (3 tests) 47ms
 ✓ src/lib/useAgentEvents.test.ts (6 tests) 8ms
 ✓ src/lib/jarvis-tasks.test.ts (3 tests) 38ms
 ✓ src/components/OptInModal.test.tsx (2 tests) 16ms
 ✓ src/lib/store.models.test.ts (3 tests) 20ms
 ✓ src/lib/timezone.test.ts (3 tests) 32ms
 ✓ src/pages/SettingsPage.memory.test.tsx (2 tests) 17ms
 ✓ src/lib/polyfills.test.ts (3 tests) 5ms
 ✓ src/components/Chat/MessageBubble.test.tsx (4 tests) 210ms
 ✓ src/components/Chat/AudioPlayer.test.tsx (3 tests) 16ms
 ✓ src/lib/message-text.test.ts (5 tests) 6ms
 ✓ src/components/Chat/SpeakMessageButton.test.tsx (1 test) 17ms
 ✓ src/pages/DataSourcesPage.lifecycle.test.tsx (2 tests) 13ms
 ✓ src/lib/tool-call.test.ts (3 tests) 4ms
 ✓ src/lib/markdown-math.test.tsx (2 tests) 38ms
 ✓ src/pages/SettingsPage.cloud-providers.test.tsx (1 test) 182ms
 ✓ src/lib/model-capabilities.test.ts (7 tests) 3ms
 Test Files  28 passed (28)
      Tests  162 passed (162)
   Start at  11:01:04
   Duration  2.92s (import 50%, tests 31%, transform 16%, worker 3%)
    Isolate  28 workers spawned · ~128ms startup each (spawn + environment, per file)
             at least ~1.06s faster with isolate: false — reuses workers across files instead of one per file
7s
Run npm run build 2>&1 | Tee-Object -FilePath "$env:RUNNER_TEMP\frontend-build.log"
  
> openjarvis-chat@1.0.1 build
> tsc -b && vite build
vite v8.3.8 building client environment for production...
transforming...
✓ 3789 modules transformed.
rendering chunks...
computing gzip size...
../src/openjarvis/server/static/registerSW.js                                        0.13 kB
../src/openjarvis/server/static/manifest.webmanifest                                 0.33 kB
../src/openjarvis/server/static/index.html                                           1.12 kB │ gzip:   0.50 kB
../src/openjarvis/server/static/assets/KaTeX_Size3-Regular-CTq5MqoE.woff             4.42 kB
../src/openjarvis/server/static/assets/KaTeX_Size4-Regular-Dl5lxZxV.woff2            4.92 kB
../src/openjarvis/server/static/assets/KaTeX_Size2-Regular-Dy4dx90m.woff2            5.20 kB
../src/openjarvis/server/static/assets/KaTeX_Size1-Regular-mCD8mA8B.woff2            5.46 kB
../src/openjarvis/server/static/assets/KaTeX_Size4-Regular-BF-4gkZK.woff             5.98 kB
../src/openjarvis/server/static/assets/KaTeX_Size2-Regular-oD1tc_U0.woff             6.18 kB
../src/openjarvis/server/static/assets/KaTeX_Size1-Regular-C195tn64.woff             6.49 kB
../src/openjarvis/server/static/assets/KaTeX_Caligraphic-Regular-Di6jR-x-.woff2      6.90 kB
../src/openjarvis/server/static/assets/KaTeX_Caligraphic-Bold-Dq_IR9rO.woff2         6.91 kB
../src/openjarvis/server/static/assets/KaTeX_Size3-Regular-DgpXs0kz.ttf              7.58 kB
../src/openjarvis/server/static/assets/KaTeX_Caligraphic-Regular-CTRA-rTL.woff       7.65 kB
../src/openjarvis/server/static/assets/KaTeX_Caligraphic-Bold-BEiXGLvX.woff          7.71 kB
../src/openjarvis/server/static/assets/KaTeX_Script-Regular-D3wIWfF6.woff2           9.64 kB
../src/openjarvis/server/static/assets/KaTeX_SansSerif-Regular-DDBCnlJ7.woff2       10.34 kB
../src/openjarvis/server/static/assets/KaTeX_Size4-Regular-DWFBv043.ttf             10.36 kB
../src/openjarvis/server/static/assets/KaTeX_Script-Regular-D5yQViql.woff           10.58 kB
../src/openjarvis/server/static/assets/KaTeX_Fraktur-Regular-CTYiF6lA.woff2         11.31 kB
../src/openjarvis/server/static/assets/KaTeX_Fraktur-Bold-CL6g_b3V.woff2            11.34 kB
../src/openjarvis/server/static/assets/KaTeX_Size2-Regular-B7gKUWhC.ttf             11.50 kB
../src/openjarvis/server/static/assets/KaTeX_SansSerif-Italic-C3H0VqGB.woff2        12.02 kB
../src/openjarvis/server/static/assets/KaTeX_SansSerif-Bold-D1sUS0GD.woff2          12.21 kB
../src/openjarvis/server/static/assets/KaTeX_Size1-Regular-Dbsnue_I.ttf             12.22 kB
../src/openjarvis/server/static/assets/KaTeX_SansSerif-Regular-CS6fqUqJ.woff        12.31 kB
../src/openjarvis/server/static/assets/KaTeX_Caligraphic-Regular-wX97UBjC.ttf       12.34 kB
../src/openjarvis/server/static/assets/KaTeX_Caligraphic-Bold-ATXxdsX0.ttf          12.36 kB
../src/openjarvis/server/static/assets/KaTeX_Fraktur-Regular-Dxdc4cR9.woff          13.20 kB
../src/openjarvis/server/static/assets/KaTeX_Fraktur-Bold-BsDP51OF.woff             13.29 kB
../src/openjarvis/server/static/assets/KaTeX_Typewriter-Regular-CO6r4hn1.woff2      13.56 kB
../src/openjarvis/server/static/assets/KaTeX_SansSerif-Italic-DN2j7dab.woff         14.11 kB
../src/openjarvis/server/static/assets/KaTeX_SansSerif-Bold-DbIhKOiC.woff           14.40 kB
../src/openjarvis/server/static/assets/KaTeX_Typewriter-Regular-C0xS9mPB.woff       16.02 kB
../src/openjarvis/server/static/assets/KaTeX_Math-BoldItalic-CZnvNsCZ.woff2         16.40 kB
../src/openjarvis/server/static/assets/KaTeX_Math-Italic-t53AETM-.woff2             16.44 kB
../src/openjarvis/server/static/assets/KaTeX_Script-Regular-C5JkGWo-.ttf            16.64 kB
../src/openjarvis/server/static/assets/KaTeX_Main-BoldItalic-DxDJ3AOS.woff2         16.78 kB
../src/openjarvis/server/static/assets/KaTeX_Main-Italic-NWA7e6Wa.woff2             16.98 kB
../src/openjarvis/server/static/assets/KaTeX_Math-BoldItalic-iY-2wyZ7.woff          18.66 kB
../src/openjarvis/server/static/assets/KaTeX_Math-Italic-DA0__PXp.woff              18.74 kB
../src/openjarvis/server/static/assets/KaTeX_Main-BoldItalic-SpSLRI95.woff          19.41 kB
../src/openjarvis/server/static/assets/KaTeX_SansSerif-Regular-BNo7hRIc.ttf         19.43 kB
../src/openjarvis/server/static/assets/KaTeX_Fraktur-Regular-CB_wures.ttf           19.57 kB
../src/openjarvis/server/static/assets/KaTeX_Fraktur-Bold-BdnERNNW.ttf              19.58 kB
../src/openjarvis/server/static/assets/KaTeX_Main-Italic-BMLOBm91.woff              19.67 kB
../src/openjarvis/server/static/assets/KaTeX_SansSerif-Italic-YYjJ1zSn.ttf          22.36 kB
../src/openjarvis/server/static/assets/KaTeX_SansSerif-Bold-CFMepnvq.ttf            24.50 kB
../src/openjarvis/server/static/assets/KaTeX_Main-Bold-Cx986IdX.woff2               25.32 kB
../src/openjarvis/server/static/assets/KaTeX_Main-Regular-B22Nviop.woff2            26.27 kB
../src/openjarvis/server/static/assets/KaTeX_Typewriter-Regular-D3Ib7_Hf.ttf        27.55 kB
../src/openjarvis/server/static/assets/KaTeX_AMS-Regular-BQhdFMY1.woff2             28.07 kB
../src/openjarvis/server/static/assets/KaTeX_Main-Bold-Jm3AIy58.woff                29.91 kB
../src/openjarvis/server/static/assets/KaTeX_Main-Regular-Dr94JaBh.woff             30.77 kB
../src/openjarvis/server/static/assets/KaTeX_Math-BoldItalic-B3XSjfu4.ttf           31.19 kB
../src/openjarvis/server/static/assets/KaTeX_Math-Italic-flOr_0UB.ttf               31.30 kB
../src/openjarvis/server/static/assets/KaTeX_Main-BoldItalic-DzxPMmG6.ttf           32.96 kB
../src/openjarvis/server/static/assets/KaTeX_AMS-Regular-DMm9YOAa.woff              33.51 kB
../src/openjarvis/server/static/assets/KaTeX_Main-Italic-3WenGoN9.ttf               33.58 kB
../src/openjarvis/server/static/assets/KaTeX_Main-Bold-waoOVXN0.ttf                 51.33 kB
../src/openjarvis/server/static/assets/KaTeX_Main-Regular-ypZvNtVU.ttf              53.58 kB
../src/openjarvis/server/static/assets/KaTeX_AMS-Regular-DRggAlZN.ttf               63.63 kB
../src/openjarvis/server/static/assets/index-Dc6NJs49.css                          107.36 kB │ gzip:  22.84 kB
../src/openjarvis/server/static/assets/dist-js-BDHQ4hYY.js                           0.11 kB │ gzip:   0.12 kB
../src/openjarvis/server/static/assets/dist-js-DpQddm0Y.js                           0.17 kB │ gzip:   0.16 kB
../src/openjarvis/server/static/assets/rolldown-runtime-XKyaHtl9.js                  0.72 kB │ gzip:   0.42 kB
../src/openjarvis/server/static/assets/dist-js-D2MgmZAf.js                           1.22 kB │ gzip:   0.56 kB
../src/openjarvis/server/static/assets/core-CJBS1g-t.js                              2.04 kB │ gzip:   0.87 kB
../src/openjarvis/server/static/assets/router-B21eXvCS.js                           36.91 kB │ gzip:  13.25 kB
../src/openjarvis/server/static/assets/react-CRwd4Oek.js                           218.91 kB │ gzip:  68.29 kB
../src/openjarvis/server/static/assets/markdown-DKrOPktu.js                        320.47 kB │ gzip:  98.74 kB
../src/openjarvis/server/static/assets/charts-qf-NTpbI.js                          406.34 kB │ gzip: 114.53 kB
../src/openjarvis/server/static/assets/index-CBP7bvXI.js                         1,199.89 kB │ gzip: 357.90 kB
[plugin builtin:vite-reporter] 
(!) Some chunks are larger than 500 kB after minification. Consider:
- Using dynamic import() to code-split the application
- Use build.rolldownOptions.output.codeSplitting to improve chunking: https://rolldown.rs/reference/OutputOptions.codeSplitting
- Adjust chunk size limit for this warning via build.chunkSizeWarningLimit.
[INEFFECTIVE_DYNAMIC_IMPORT] src/lib/analytics.ts is dynamically imported by src/lib/store.ts but also statically imported by src/App.tsx, src/components/OptInModal.tsx, src/lib/analytics-invitation.ts, src/main.tsx, dynamic import will not move module into another chunk.

✓ built in 852ms
PWA v2.0.0
mode      generateSW
precache  20 entries (2800.81 KiB)
files generated
  ../src/openjarvis/server/static/sw.js
  ../src/openjarvis/server/static/workbox-9c191d2f.js
6s
Run dtolnay/rust-toolchain@stable
Parse toolchain version
0s
Run if [[ -z $toolchain ]]; then
    
Set $CARGO_HOME
0s
Install rustup if needed on windows
0s
rustup toolchain install stable
5s
Run set -f  # split targets and components on commas and whitespace, without glob expansion
    
  info: syncing channel updates for stable-x86_64-pc-windows-msvc
  info: latest update on 2026-11-27 for version 1.100.1 (20ddd0171 2026-11-25)
  info: component rust-std is up to date
  info: component rustfmt is up to date
    stable-x86_64-pc-windows-msvc unchanged - rustc 1.100.1 (20ddd0171 2026-11-25)
rustup default stable
0s
Create cachekey
1s
Run DATE=$(rustc +"$toolchain" --version --verbose | sed -ne 's/^commit-date: \(20[0-9][0-9]\)-\([01][0-9]\)-\([0-3][0-9]\)$/\1\2\3/p')
    
Disable incremental compilation
0s
Enable colors in Cargo output
0s
Enable Cargo sparse registry
0s
Run # implemented in 1.66, stabilized in 1.68, made default in 1.70
    
Work around spurious network errors in curl 8.0
0s
rustc +stable --version --verbose
0s
Run rustc +"$toolchain" --version --verbose
  rustc 1.100.1 (20ddd0171 2026-11-25)
  binary: rustc
  commit-hash: 20ddd01716a87c0fcf06ae4752d85a4abc15bcdf
  commit-date: 2026-11-25
  host: x86_64-pc-windows-msvc
  release: 1.100.1
  LLVM version: 23.1.5
4s
Run ilammy/msvc-dev-cmd@v1
  
Found with vswhere: C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvarsall.bat
Environment variables
Configured Developer Command Prompt
0s
Run actions/cache@v6
  
Cache not found for input keys: tauri-windows-Windows-c54c499795a0d4cbe491d88dd3df1e47cdba1198301fd5464cde680ffc8924a8, tauri-windows-Windows-
4s
Run cargo fmt -- --check
  
4s
Run npm run build:tauri 2>&1 | Tee-Object -FilePath "$env:RUNNER_TEMP\tauri-frontend-build.log"
  
> openjarvis-chat@1.0.1 build:tauri
> tsc -b && vite build --outDir dist
vite v8.3.8 building client environment for production...
transforming...
✓ 3789 modules transformed.
rendering chunks...
computing gzip size...
dist/registerSW.js                                        0.13 kB
dist/manifest.webmanifest                                 0.33 kB
dist/index.html                                           1.12 kB │ gzip:   0.50 kB
dist/assets/KaTeX_Size3-Regular-CTq5MqoE.woff             4.42 kB
dist/assets/KaTeX_Size4-Regular-Dl5lxZxV.woff2            4.92 kB
dist/assets/KaTeX_Size2-Regular-Dy4dx90m.woff2            5.20 kB
dist/assets/KaTeX_Size1-Regular-mCD8mA8B.woff2            5.46 kB
dist/assets/KaTeX_Size4-Regular-BF-4gkZK.woff             5.98 kB
dist/assets/KaTeX_Size2-Regular-oD1tc_U0.woff             6.18 kB
dist/assets/KaTeX_Size1-Regular-C195tn64.woff             6.49 kB
dist/assets/KaTeX_Caligraphic-Regular-Di6jR-x-.woff2      6.90 kB
dist/assets/KaTeX_Caligraphic-Bold-Dq_IR9rO.woff2         6.91 kB
dist/assets/KaTeX_Size3-Regular-DgpXs0kz.ttf              7.58 kB
dist/assets/KaTeX_Caligraphic-Regular-CTRA-rTL.woff       7.65 kB
dist/assets/KaTeX_Caligraphic-Bold-BEiXGLvX.woff          7.71 kB
dist/assets/KaTeX_Script-Regular-D3wIWfF6.woff2           9.64 kB
dist/assets/KaTeX_SansSerif-Regular-DDBCnlJ7.woff2       10.34 kB
dist/assets/KaTeX_Size4-Regular-DWFBv043.ttf             10.36 kB
dist/assets/KaTeX_Script-Regular-D5yQViql.woff           10.58 kB
dist/assets/KaTeX_Fraktur-Regular-CTYiF6lA.woff2         11.31 kB
dist/assets/KaTeX_Fraktur-Bold-CL6g_b3V.woff2            11.34 kB
dist/assets/KaTeX_Size2-Regular-B7gKUWhC.ttf             11.50 kB
dist/assets/KaTeX_SansSerif-Italic-C3H0VqGB.woff2        12.02 kB
dist/assets/KaTeX_SansSerif-Bold-D1sUS0GD.woff2          12.21 kB
dist/assets/KaTeX_Size1-Regular-Dbsnue_I.ttf             12.22 kB
dist/assets/KaTeX_SansSerif-Regular-CS6fqUqJ.woff        12.31 kB
dist/assets/KaTeX_Caligraphic-Regular-wX97UBjC.ttf       12.34 kB
dist/assets/KaTeX_Caligraphic-Bold-ATXxdsX0.ttf          12.36 kB
dist/assets/KaTeX_Fraktur-Regular-Dxdc4cR9.woff          13.20 kB
dist/assets/KaTeX_Fraktur-Bold-BsDP51OF.woff             13.29 kB
dist/assets/KaTeX_Typewriter-Regular-CO6r4hn1.woff2      13.56 kB
dist/assets/KaTeX_SansSerif-Italic-DN2j7dab.woff         14.11 kB
dist/assets/KaTeX_SansSerif-Bold-DbIhKOiC.woff           14.40 kB
dist/assets/KaTeX_Typewriter-Regular-C0xS9mPB.woff       16.02 kB
dist/assets/KaTeX_Math-BoldItalic-CZnvNsCZ.woff2         16.40 kB
dist/assets/KaTeX_Math-Italic-t53AETM-.woff2             16.44 kB
dist/assets/KaTeX_Script-Regular-C5JkGWo-.ttf            16.64 kB
dist/assets/KaTeX_Main-BoldItalic-DxDJ3AOS.woff2         16.78 kB
dist/assets/KaTeX_Main-Italic-NWA7e6Wa.woff2             16.98 kB
dist/assets/KaTeX_Math-BoldItalic-iY-2wyZ7.woff          18.66 kB
dist/assets/KaTeX_Math-Italic-DA0__PXp.woff              18.74 kB
dist/assets/KaTeX_Main-BoldItalic-SpSLRI95.woff          19.41 kB
dist/assets/KaTeX_SansSerif-Regular-BNo7hRIc.ttf         19.43 kB
dist/assets/KaTeX_Fraktur-Regular-CB_wures.ttf           19.57 kB
dist/assets/KaTeX_Fraktur-Bold-BdnERNNW.ttf              19.58 kB
dist/assets/KaTeX_Main-Italic-BMLOBm91.woff              19.67 kB
dist/assets/KaTeX_SansSerif-Italic-YYjJ1zSn.ttf          22.36 kB
dist/assets/KaTeX_SansSerif-Bold-CFMepnvq.ttf            24.50 kB
dist/assets/KaTeX_Main-Bold-Cx986IdX.woff2               25.32 kB
dist/assets/KaTeX_Main-Regular-B22Nviop.woff2            26.27 kB
dist/assets/KaTeX_Typewriter-Regular-D3Ib7_Hf.ttf        27.55 kB
dist/assets/KaTeX_AMS-Regular-BQhdFMY1.woff2             28.07 kB
dist/assets/KaTeX_Main-Bold-Jm3AIy58.woff                29.91 kB
dist/assets/KaTeX_Main-Regular-Dr94JaBh.woff             30.77 kB
dist/assets/KaTeX_Math-BoldItalic-B3XSjfu4.ttf           31.19 kB
dist/assets/KaTeX_Math-Italic-flOr_0UB.ttf               31.30 kB
dist/assets/KaTeX_Main-BoldItalic-DzxPMmG6.ttf           32.96 kB
dist/assets/KaTeX_AMS-Regular-DMm9YOAa.woff              33.51 kB
dist/assets/KaTeX_Main-Italic-3WenGoN9.ttf               33.58 kB
dist/assets/KaTeX_Main-Bold-waoOVXN0.ttf                 51.33 kB
dist/assets/KaTeX_Main-Regular-ypZvNtVU.ttf              53.58 kB
dist/assets/KaTeX_AMS-Regular-DRggAlZN.ttf               63.63 kB
dist/assets/index-Dc6NJs49.css                          107.36 kB │ gzip:  22.84 kB
dist/assets/dist-js-BDHQ4hYY.js                           0.11 kB │ gzip:   0.12 kB
dist/assets/dist-js-DpQddm0Y.js                           0.17 kB │ gzip:   0.16 kB
dist/assets/rolldown-runtime-XKyaHtl9.js                  0.72 kB │ gzip:   0.42 kB
dist/assets/dist-js-D2MgmZAf.js                           1.22 kB │ gzip:   0.56 kB
dist/assets/core-CJBS1g-t.js                              2.04 kB │ gzip:   0.87 kB
dist/assets/router-B21eXvCS.js                           36.91 kB │ gzip:  13.25 kB
dist/assets/react-CRwd4Oek.js                           218.91 kB │ gzip:  68.29 kB
dist/assets/markdown-DKrOPktu.js                        320.47 kB │ gzip:  98.74 kB
dist/assets/charts-qf-NTpbI.js                          406.34 kB │ gzip: 114.53 kB
dist/assets/index-CBP7bvXI.js                         1,199.89 kB │ gzip: 357.90 kB
[plugin builtin:vite-reporter] 
(!) Some chunks are larger than 500 kB after minification. Consider:
- Using dynamic import() to code-split the application
- Use build.rolldownOptions.output.codeSplitting to improve chunking: https://rolldown.rs/reference/OutputOptions.codeSplitting
- Adjust chunk size limit for this warning via build.chunkSizeWarningLimit.
[INEFFECTIVE_DYNAMIC_IMPORT] src/lib/analytics.ts is dynamically imported by src/lib/store.ts but also statically imported by src/App.tsx, src/components/OptInModal.tsx, src/lib/analytics-invitation.ts, src/main.tsx, dynamic import will not move module into another chunk.
✓ built in 773ms

PWA v2.0.0
mode      generateSW
precache  20 entries (2800.81 KiB)
files generated
  dist/sw.js
  dist/workbox-9c191d2f.js
2m 53s
Run cargo test --locked --target x86_64-pc-windows-msvc 2>&1 | Tee-Object -FilePath "$env:RUNNER_TEMP\cargo-test.log"
  
    Updating crates.io index
 Downloading crates ...
  Downloaded block-buffer v0.10.4
  Downloaded adler2 v2.0.1
  Downloaded alloc-no-stdlib v3.0.0
  Downloaded alloc-stdlib v0.3.0
  Downloaded auto-launch v0.6.0
  Downloaded autocfg v1.5.1
  Downloaded cargo-platform v0.1.9
  Downloaded subtle v2.6.1
  Downloaded bit-set v0.8.0
  Downloaded simd-adler32 v0.3.9
  Downloaded dunce v1.0.5
  Downloaded dtoa-short v0.3.5
  Downloaded dyn-clone v1.0.20
  Downloaded socket2 v0.6.5
  Downloaded dpi v0.1.2
  Downloaded strsim v0.11.1
  Downloaded hex v0.4.3
  Downloaded siphasher v1.0.3
  Downloaded time-core v0.1.9
  Downloaded futures-io v0.3.34
  Downloaded tower-layer v0.3.3
  Downloaded windows-implement v0.60.2
  Downloaded sync_wrapper v1.0.2
  Downloaded utf8_iter v1.0.4
  Downloaded windows-result v0.4.1
  Downloaded futures-sink v0.3.32
  Downloaded vswhom v0.1.0
  Downloaded untrusted v0.9.0
  Downloaded version_check v0.9.5
  Downloaded futures-core v0.3.34
  Downloaded cpufeatures v0.3.0
  Downloaded stable_deref_trait v1.2.1
  Downloaded string_cache_codegen v0.6.1
  Downloaded generic-array v0.14.7
  Downloaded typeid v1.0.3
  Downloaded windows-interface v0.59.3
  Downloaded want v0.3.1
  Downloaded winapi-util v0.1.11
  Downloaded vswhom-sys v0.1.3
  Downloaded dirs v7.0.0
  Downloaded heck v0.5.0
  Downloaded dirs-sys v0.5.0
  Downloaded equivalent v1.0.2
  Downloaded try-lock v0.2.5
  Downloaded tinyvec_macros v0.1.1
  Downloaded windows-collections v0.3.2
  Downloaded windows-strings v0.5.1
  Downloaded tower-service v0.3.3
  Downloaded byteorder v1.5.0
  Downloaded windows-registry v0.6.1
  Downloaded bs58 v0.5.1
  Downloaded utf-8 v0.7.6
  Downloaded windows-link v0.2.1
  Downloaded windows-numerics v0.3.1
  Downloaded slab v0.4.12
  Downloaded tauri-winres v0.3.6
  Downloaded thiserror v2.0.18
  Downloaded tokio-macros v2.7.0
  Downloaded tinystr v0.8.3
  Downloaded thiserror-impl v2.0.18
  Downloaded toml_datetime v1.1.3+spec-1.1.0
  Downloaded toml_writer v1.2.0+spec-1.1.0
  Downloaded unicase v2.9.0
  Downloaded walkdir v2.5.0
  Downloaded web_atoms v0.2.5
  Downloaded string_cache v0.9.0
  Downloaded tauri-plugin v2.7.1
  Downloaded webview2-com-macros v0.8.1
  Downloaded http-body v1.0.1
  Downloaded cfg_aliases v0.2.1
  Downloaded synstructure v0.13.2
  Downloaded windows-future v0.3.2
  Downloaded tauri-macros v2.7.1
  Downloaded time-macros v0.2.30
  Downloaded web-time v1.1.0
  Downloaded crypto-common v0.1.7
  Downloaded shlex v2.0.1
  Downloaded zmij v1.0.21
  Downloaded cpufeatures v0.2.17
  Downloaded futures-macro v0.3.32
  Downloaded smallvec v1.15.2
  Downloaded tracing-attributes v0.1.31
  Downloaded tauri-plugin-process v2.4.0
  Downloaded tauri-runtime v2.12.1
  Downloaded tendril v0.5.0
  Downloaded windows-core v0.62.2
  Downloaded tauri-build v2.7.2
  Downloaded tauri-codegen v2.7.1
  Downloaded tokio-rustls v0.26.4
  Downloaded toml_parser v1.1.7+spec-1.1.0
  Downloaded urlpattern v0.6.0
  Downloaded tauri-plugin-autostart v2.7.0
  Downloaded cssparser-macros v0.7.1
  Downloaded minisign-verify v0.3.0
  Downloaded softbuffer v0.4.8
  Downloaded tauri-plugin-single-instance v2.5.5
  Downloaded tempfile v3.27.0
  Downloaded tracing-core v0.1.36
  Downloaded unicode-ident v1.0.24
  Downloaded tauri-plugin-global-shortcut v2.4.1
  Downloaded tinyvec v1.11.0
  Downloaded toml v1.1.2+spec-1.1.0
  Downloaded webview2-com v0.39.1
  Downloaded tray-icon v0.25.1
  Downloaded tauri-winrt-notification v0.8.1
  Downloaded cfg-if v1.0.4
  Downloaded darling_macro v0.23.0
  Downloaded keyboard-types v0.7.0
  Downloaded once_cell v1.21.4
  Downloaded serde_spanned v1.1.1
  Downloaded windows-targets v0.52.6
  Downloaded fnv v1.0.7
  Downloaded mime_guess v2.0.5
  Downloaded tauri-plugin-dialog v2.8.4
  Downloaded tauri-runtime-wry v2.12.1
  Downloaded toml_edit v0.25.20+spec-1.1.0
  Downloaded icu_collections v2.2.0
  Downloaded schemars_derive v0.8.22
  Downloaded serde_repr v0.1.20
  Downloaded indexmap v1.9.3
  Downloaded parking_lot v0.12.5
  Downloaded parking_lot_core v0.9.12
  Downloaded tauri-plugin-updater v2.14.1
  Downloaded uuid v1.23.3
  Downloaded tauri-plugin-shell v2.6.0
  Downloaded rustls-pki-types v1.14.1
  Downloaded tauri-plugin-fs v2.7.1
  Downloaded typenum v1.20.1
  Downloaded unicode-segmentation v1.13.3
  Downloaded url v2.5.9
  Downloaded rfd v0.17.2
  Downloaded tauri-plugin-notification v2.8.1
  Downloaded keyboard-types v0.8.3
  Downloaded tower v0.5.3
  Downloaded typed-path v0.13.0
  Downloaded quinn v0.11.11
  Downloaded schemars v1.2.1
  Downloaded option-ext v0.2.0
  Downloaded tokio-util v0.7.18
  Downloaded atomic-waker v1.1.2
  Downloaded jobserver v0.1.35
  Downloaded json-patch v4.2.0
  Downloaded png v0.17.16
  Downloaded tauri-utils v2.10.1
  Downloaded ipnet v2.12.0
  Downloaded precomputed-hash v0.1.1
  Downloaded pin-project-lite v0.2.17
  Downloaded powerfmt v0.2.0
  Downloaded ref-cast v1.0.25
  Downloaded same-file v1.0.6
  Downloaded tower-http v0.6.11
  Downloaded raw-window-handle v0.6.2
  Downloaded windows-version v0.1.7
  Downloaded ref-cast-impl v1.0.25
  Downloaded windows-targets v0.53.5
  Downloaded windows-threading v0.2.1
  Downloaded infer v0.22.0
  Downloaded winreg v0.55.0
  Downloaded semver v1.0.28
  Downloaded mio v1.2.1
  Downloaded time v0.3.51
  Downloaded idna v1.1.0
  Downloaded potential_utf v0.1.5
  Downloaded quick-xml v0.42.0
  Downloaded syn v2.0.118
  Downloaded memchr v2.8.2
  Downloaded phf_macros v0.13.1
  Downloaded rand_pcg v0.10.2
  Downloaded serde_derive v1.0.229
  Downloaded syn v3.0.3
  Downloaded tao v0.37.1
  Downloaded rand_core v0.10.1
  Downloaded rustc-hash v2.1.2
  Downloaded tauri v2.12.2
  Downloaded zerofrom-derive v0.1.7
  Downloaded mime v0.3.17
  Downloaded quote v1.0.46
  Downloaded keyring v3.6.3
  Downloaded log v0.4.33
  Downloaded scopeguard v1.2.0
  Downloaded lru-slab v0.1.2
  Downloaded new_debug_unreachable v1.0.6
  Downloaded serde v1.0.229
  Downloaded num-conv v0.2.2
  Downloaded lock_api v0.4.14
  Downloaded zip v9.5.1
  Downloaded idna_adapter v1.2.2
  Downloaded shared_child v1.1.1
  Downloaded tracing v0.1.44
  Downloaded zeroize v1.9.0
  Downloaded rustversion v1.0.22
  Downloaded icu_properties v2.2.0
  Downloaded plist v1.10.4
  Downloaded litemap v0.8.2
  Downloaded num-traits v0.2.19
  Downloaded zerofrom v0.1.8
  Downloaded rustls-platform-verifier v0.7.0
  Downloaded rustls-webpki v0.103.17
  Downloaded serde_derive_internals v0.29.1
  Downloaded percent-encoding v2.3.2
  Downloaded sha2 v0.10.9
  Downloaded phf_shared v0.13.1
  Downloaded phf_generator v0.13.1
  Downloaded open v5.3.5
  Downloaded zerovec-derive v0.11.3
  Downloaded indexmap v2.14.0
  Downloaded serialize-to-javascript-impl v0.1.2
  Downloaded phf v0.13.1
  Downloaded serialize-to-javascript v0.1.2
  Downloaded zerovec v0.11.6
  Downloaded reqwest v0.13.5
  Downloaded schemars v0.8.22
  Downloaded schemars v0.9.0
  Downloaded selectors v0.38.0
  Downloaded muda v0.20.0
  Downloaded icu_properties_data v2.2.0
  Downloaded wry v0.57.0
  Downloaded bitflags v1.3.2
  Downloaded cargo_metadata v0.19.2
  Downloaded png v0.18.1
  Downloaded serde_with v3.21.0
  Downloaded serde_json v1.0.154
  Downloaded regex-syntax v0.8.11
  Downloaded quinn-proto v0.11.17
  Downloaded windows_x86_64_msvc v0.52.6
  Downloaded glob v0.3.3
  Downloaded regex-automata v0.4.14
  Downloaded tokio v1.54.1
  Downloaded libc v0.2.186
  Downloaded displaydoc v0.2.6
  Downloaded dtoa v1.0.11
  Downloaded window-vibrancy v0.8.1
  Downloaded cmake v0.1.58
  Downloaded digest v0.10.7
  Downloaded ring v0.17.14
  Downloaded form_urlencoded v1.2.3
  Downloaded hyper-rustls v0.27.9
  Downloaded fastrand v2.4.1
  Downloaded windows-sys v0.59.0
  Downloaded windows-sys v0.60.2
  Downloaded windows-sys v0.61.2
  Downloaded itoa v1.0.18
  Downloaded os_pipe v1.2.3
  Downloaded phf_codegen v0.13.1
  Downloaded yoke-derive v0.8.2
  Downloaded constant_time_eq v0.6.1
  Downloaded foldhash v0.2.0
  Downloaded webview2-com-sys v0.39.1
  Downloaded embed-resource v3.0.9
  Downloaded futures-task v0.3.32
  Downloaded http-body-util v0.1.3
  Downloaded fs_extra v1.3.0
  Downloaded fdeflate v0.3.7
  Downloaded bit-vec v0.8.0
  Downloaded serde-untagged v0.1.9
  Downloaded windows v0.62.2
  Downloaded servo_arc v0.4.3
  Downloaded ident_case v1.0.1
  Downloaded rustc_version v0.4.1
  Downloaded deranged v0.5.8
  Downloaded erased-serde v0.4.10
  Downloaded crossbeam-utils v0.8.21
  Downloaded darling v0.23.0
  Downloaded cookie v0.18.3
  Downloaded httparse v1.10.1
  Downloaded chacha20 v0.10.2
  Downloaded futures-channel v0.3.32
  Downloaded getrandom v0.2.17
  Downloaded markup5ever v0.39.0
  Downloaded zeroize_derive v1.5.0
  Downloaded find-msvc-tools v0.1.9
  Downloaded crc32fast v1.5.0
  Downloaded cargo_toml v1.0.1
  Downloaded serde_with_macros v3.21.0
  Downloaded writeable v0.6.3
  Downloaded os_info v3.15.0
  Downloaded quinn-udp v0.5.15
  Downloaded anyhow v1.0.104
  Downloaded getrandom v0.3.4
  Downloaded cssparser v0.37.0
  Downloaded getrandom v0.4.3
  Downloaded bytes v1.12.0
  Downloaded hmac v0.12.1
  Downloaded bitflags v2.13.2
  Downloaded camino v1.2.3
  Downloaded serde_core v1.0.229
  Downloaded base64 v0.22.1
  Downloaded ico v0.5.0
  Downloaded icu_provider v2.2.0
  Downloaded proc-macro2 v1.0.106
  Downloaded yoke v0.8.3
  Downloaded global-hotkey v0.8.0
  Downloaded icu_locale_core v2.2.0
  Downloaded jsonptr v0.7.1
  Downloaded cc v1.2.65
  Downloaded flate2 v1.1.9
  Downloaded ctor v1.0.13
  Downloaded darling_core v0.23.0
  Downloaded icu_normalizer_data v2.2.0
  Downloaded miniz_oxide v0.8.9
  Downloaded base64 v0.23.1
  Downloaded crossbeam-channel v0.5.15
  Downloaded html5ever v0.39.0
  Downloaded icu_normalizer v2.2.0
  Downloaded zerotrie v0.2.4
  Downloaded cfb v0.14.0
  Downloaded http v1.4.2
  Downloaded hashbrown v0.12.3
  Downloaded derive_more-impl v2.1.1
  Downloaded dom_query v0.28.0
  Downloaded notify-rust v4.19.0
  Downloaded derive_more v2.1.1
  Downloaded hyper-util v0.1.20
  Downloaded rand v0.10.2
  Downloaded hyper v1.10.1
  Downloaded hashbrown v0.17.1
  Downloaded futures-util v0.3.32
  Downloaded regex v1.12.4
  Downloaded aho-corasick v1.1.4
  Downloaded h2 v0.4.20
  Downloaded winnow v1.0.3
  Downloaded chrono v0.4.45
  Downloaded brotli-decompressor v6.0.1
  Downloaded aws-lc-rs v1.18.0
  Downloaded rustls v0.23.46
  Downloaded brotli v9.0.0
  Downloaded windows_x86_64_msvc v0.53.1
  Downloaded encoding_rs v0.8.35
  Downloaded aws-lc-sys v0.44.0
   Compiling proc-macro2 v1.0.106
   Compiling quote v1.0.46
   Compiling unicode-ident v1.0.24
   Compiling cfg-if v1.0.4
   Compiling getrandom v0.4.3
   Compiling serde_core v1.0.229
   Compiling windows-link v0.2.1
   Compiling parking_lot_core v0.9.12
   Compiling siphasher v1.0.3
   Compiling icu_properties_data v2.2.0
   Compiling thiserror v2.0.18
   Compiling icu_normalizer_data v2.2.0
   Compiling phf_shared v0.13.1
   Compiling fastrand v2.4.1
   Compiling phf_generator v0.13.1
   Compiling stable_deref_trait v1.2.1
   Compiling zmij v1.0.21
   Compiling smallvec v1.15.2
   Compiling syn v2.0.118
   Compiling syn v3.0.3
   Compiling dunce v1.0.5
   Compiling serde v1.0.229
   Compiling jobserver v0.1.35
   Compiling shlex v2.0.1
   Compiling find-msvc-tools v0.1.9
   Compiling typeid v1.0.3
   Compiling synstructure v0.13.2
   Compiling memchr v2.8.2
   Compiling cc v1.2.65
   Compiling num-conv v0.2.2
   Compiling time-core v0.1.9
   Compiling phf_codegen v0.13.1
   Compiling itoa v1.0.18
   Compiling writeable v0.6.3
   Compiling litemap v0.8.2
   Compiling erased-serde v0.4.10
   Compiling strsim v0.11.1
   Compiling ident_case v1.0.1
   Compiling darling_core v0.23.0
   Compiling serde_derive v1.0.229
   Compiling utf8_iter v1.0.4
   Compiling zerofrom-derive v0.1.7
   Compiling yoke-derive v0.8.2
   Compiling zerovec-derive v0.11.3
   Compiling displaydoc v0.2.6
   Compiling thiserror-impl v2.0.18
   Compiling zerofrom v0.1.8
   Compiling phf_macros v0.13.1
   Compiling yoke v0.8.3
   Compiling zerovec v0.11.6
   Compiling zerotrie v0.2.4
   Compiling tinystr v0.8.3
   Compiling potential_utf v0.1.5
   Compiling icu_locale_core v2.2.0
   Compiling icu_collections v2.2.0
   Compiling darling_macro v0.23.0
   Compiling icu_provider v2.2.0
   Compiling new_debug_unreachable v1.0.6
   Compiling scopeguard v1.2.0
   Compiling anyhow v1.0.104
   Compiling lock_api v0.4.14
   Compiling darling v0.23.0
   Compiling phf v0.13.1
   Compiling string_cache_codegen v0.6.1
   Compiling windows-sys v0.61.2
   Compiling serde_json v1.0.154
   Compiling precomputed-hash v0.1.1
   Compiling icu_normalizer v2.2.0
   Compiling web_atoms v0.2.5
   Compiling icu_properties v2.2.0
   Compiling serde_with_macros v3.21.0
   Compiling parking_lot v0.12.5
   Compiling semver v1.0.28
   Compiling winnow v1.0.3
   Compiling string_cache v0.9.0
   Compiling toml_parser v1.1.7+spec-1.1.0
   Compiling idna_adapter v1.2.2
   Compiling toml_datetime v1.1.3+spec-1.1.0
   Compiling serde_spanned v1.1.1
   Compiling log v0.4.33
   Compiling dtoa v1.0.11
   Compiling utf-8 v0.7.6
   Compiling toml_writer v1.2.0+spec-1.1.0
   Compiling percent-encoding v2.3.2
   Compiling autocfg v1.5.1
   Compiling form_urlencoded v1.2.3
   Compiling toml v1.1.2+spec-1.1.0
   Compiling tendril v0.5.0
   Compiling dtoa-short v0.3.5
   Compiling indexmap v1.9.3
   Compiling idna v1.1.0
   Compiling derive_more-impl v2.1.1
   Compiling cssparser-macros v0.7.1
   Compiling selectors v0.38.0
   Compiling aho-corasick v1.1.4
   Compiling uuid v1.23.3
   Compiling bitflags v2.13.2
   Compiling regex-syntax v0.8.11
   Compiling alloc-no-stdlib v3.0.0
   Compiling camino v1.2.3
   Compiling alloc-stdlib v0.3.0
   Compiling derive_more v2.1.1
   Compiling cssparser v0.37.0
   Compiling regex-automata v0.4.14
   Compiling markup5ever v0.39.0
   Compiling url v2.5.9
   Compiling winapi-util v0.1.11
   Compiling serde_derive_internals v0.29.1
   Compiling servo_arc v0.4.3
   Compiling fnv v1.0.7
   Compiling deranged v0.5.8
   Compiling web-time v1.1.0
   Compiling hashbrown v0.17.1
   Compiling schemars v0.8.22
   Compiling bit-vec v0.8.0
   Compiling equivalent v1.0.2
   Compiling rustc-hash v2.1.2
   Compiling powerfmt v0.2.0
   Compiling hashbrown v0.12.3
   Compiling time v0.3.51
   Compiling schemars_derive v0.8.22
   Compiling indexmap v2.14.0
   Compiling bit-set v0.8.0
   Compiling cfb v0.14.0
   Compiling regex v1.12.4
   Compiling same-file v1.0.6
   Compiling html5ever v0.39.0
   Compiling brotli-decompressor v6.0.1
   Compiling jsonptr v0.7.1
   Compiling cargo-platform v0.1.9
   Compiling quick-xml v0.42.0
   Compiling foldhash v0.2.0
   Compiling base64 v0.23.1
   Compiling bytes v1.12.0
   Compiling libc v0.2.186
   Compiling dyn-clone v1.0.20
   Compiling http v1.4.2
   Compiling plist v1.10.4
   Compiling dom_query v0.28.0
   Compiling brotli v9.0.0
   Compiling cargo_metadata v0.19.2
   Compiling json-patch v4.2.0
   Compiling serde-untagged v0.1.9
   Compiling walkdir v2.5.0
   Compiling infer v0.22.0
   Compiling urlpattern v0.6.0
   Compiling serde_with v3.21.0
   Compiling ctor v1.0.13
   Compiling glob v0.3.3
   Compiling windows_x86_64_msvc v0.52.6
   Compiling version_check v0.9.5
   Compiling vswhom-sys v0.1.3
   Compiling windows-strings v0.5.1
   Compiling tauri-utils v2.10.1
   Compiling windows-result v0.4.1
   Compiling windows-targets v0.52.6
   Compiling once_cell v1.21.4
   Compiling windows-sys v0.59.0
   Compiling generic-array v0.14.7
   Compiling rustc_version v0.4.1
   Compiling pin-project-lite v0.2.17
   Compiling option-ext v0.2.0
   Compiling dirs-sys v0.5.0
   Compiling heck v0.5.0
   Compiling winreg v0.55.0
   Compiling dirs v7.0.0
   Compiling cargo_toml v1.0.1
   Compiling windows-implement v0.60.2
   Compiling vswhom v0.1.0
   Compiling embed-resource v3.0.9
   Compiling tauri-winres v0.3.6
   Compiling windows-interface v0.59.3
   Compiling tauri-plugin v2.7.1
   Compiling windows-core v0.62.2
   Compiling tauri-build v2.7.2
   Compiling crc32fast v1.5.0
   Compiling mio v1.2.1
   Compiling socket2 v0.6.5
   Compiling tokio-macros v2.7.0
   Compiling windows-threading v0.2.1
   Compiling windows-future v0.3.2
   Compiling windows-numerics v0.3.1
   Compiling windows-collections v0.3.2
   Compiling tokio v1.54.1
   Compiling windows v0.62.2
   Compiling tracing-core v0.1.36
   Compiling tracing-attributes v0.1.31
   Compiling crossbeam-utils v0.8.21
   Compiling simd-adler32 v0.3.9
   Compiling tracing v0.1.44
   Compiling time-macros v0.2.30
   Compiling raw-window-handle v0.6.2
   Compiling typenum v1.20.1
   Compiling adler2 v2.0.1
   Compiling miniz_oxide v0.8.9
   Compiling tauri v2.12.2
   Compiling dpi v0.1.2
   Compiling webview2-com-sys v0.39.1
   Compiling windows-version v0.1.7
   Compiling crossbeam-channel v0.5.15
   Compiling flate2 v1.1.9
   Compiling fdeflate v0.3.7
   Compiling cookie v0.18.3
   Compiling crypto-common v0.1.7
   Compiling block-buffer v0.10.4
   Compiling webview2-com-macros v0.8.1
   Compiling unicode-segmentation v1.13.3
   Compiling bitflags v1.3.2
   Compiling png v0.17.16
   Compiling digest v0.10.7
   Compiling cmake v0.1.58
   Compiling cpufeatures v0.2.17
   Compiling muda v0.20.0
   Compiling tauri-runtime v2.12.1
   Compiling byteorder v1.5.0
   Compiling wry v0.57.0
   Compiling futures-core v0.3.34
   Compiling fs_extra v1.3.0
   Compiling aws-lc-sys v0.44.0
   Compiling ico v0.5.0
   Compiling sha2 v0.10.9
   Compiling png v0.18.1
   Compiling keyboard-types v0.8.3
   Compiling zeroize_derive v1.5.0
   Compiling tauri-runtime-wry v2.12.1
   Compiling mime v0.3.17
   Compiling base64 v0.22.1
   Compiling tray-icon v0.25.1
   Compiling getrandom v0.3.4
   Compiling tao v0.37.1
   Compiling webview2-com v0.39.1
   Compiling zeroize v1.9.0
   Compiling tauri-codegen v2.7.1
   Compiling softbuffer v0.4.8
   Compiling serialize-to-javascript-impl v0.1.2
   Compiling serialize-to-javascript v0.1.2
   Compiling tauri-macros v2.7.1
   Compiling window-vibrancy v0.8.1
   Compiling serde_repr v0.1.20
   Compiling ring v0.17.14
   Compiling aws-lc-rs v1.18.0
   Compiling subtle v2.6.1
   Compiling slab v0.4.12
   Compiling getrandom v0.2.17
   Compiling untrusted v0.9.0
   Compiling rustls-pki-types v1.14.1
   Compiling http-body v1.0.1
   Compiling futures-macro v0.3.32
   Compiling futures-sink v0.3.32
   Compiling rustls v0.23.46
   Compiling futures-task v0.3.32
   Compiling windows_x86_64_msvc v0.53.1
   Compiling rand_core v0.10.1
   Compiling httparse v1.10.1
   Compiling rustversion v1.0.22
   Compiling futures-util v0.3.32
   Compiling tokio-util v0.7.18
   Compiling windows-registry v0.6.1
   Compiling tower-service v0.3.3
   Compiling try-lock v0.2.5
   Compiling atomic-waker v1.1.2
   Compiling h2 v0.4.20
   Compiling want v0.3.1
   Compiling futures-channel v0.3.32
   Compiling tauri-plugin-fs v2.7.1
   Compiling unicase v2.9.0
   Compiling hyper v1.10.1
   Compiling mime_guess v2.0.5
   Compiling constant_time_eq v0.6.1
   Compiling windows-targets v0.53.5
   Compiling sync_wrapper v1.0.2
   Compiling ipnet v2.12.0
   Compiling tower-layer v0.3.3
   Compiling tower v0.5.3
   Compiling hyper-util v0.1.20
   Compiling windows-sys v0.60.2
   Compiling tauri-plugin-shell v2.6.0
   Compiling tauri-plugin-dialog v2.8.4
   Compiling tauri-plugin-global-shortcut v2.4.1
   Compiling tauri-plugin-notification v2.8.1
   Compiling tauri-plugin-autostart v2.7.0
   Compiling tauri-plugin-process v2.4.0
   Compiling tauri-plugin-updater v2.14.1
   Compiling encoding_rs v0.8.35
   Compiling rfd v0.17.2
   Compiling cpufeatures v0.3.0
   Compiling chacha20 v0.10.2
   Compiling tower-http v0.6.11
   Compiling http-body-util v0.1.3
   Compiling tauri-winrt-notification v0.8.1
   Compiling keyboard-types v0.7.0
   Compiling os_info v3.15.0
   Compiling typed-path v0.13.0
   Compiling tempfile v3.27.0
   Compiling global-hotkey v0.8.0
   Compiling auto-launch v0.6.0
   Compiling zip v9.5.1
   Compiling notify-rust v4.19.0
   Compiling rand v0.10.2
   Compiling shared_child v1.1.1
   Compiling open v5.3.5
   Compiling openjarvis-desktop v1.0.1 (D:\a\OpenJarvis\OpenJarvis\frontend\src-tauri)
   Compiling os_pipe v1.2.3
   Compiling minisign-verify v0.3.0
   Compiling keyring v3.6.3
   Compiling hmac v0.12.1
   Compiling tauri-plugin-single-instance v2.5.5
   Compiling toml_edit v0.25.20+spec-1.1.0
   Compiling rustls-webpki v0.103.17
   Compiling tokio-rustls v0.26.4
   Compiling rustls-platform-verifier v0.7.0
   Compiling hyper-rustls v0.27.9
   Compiling reqwest v0.13.5
error[E0432]: unresolved import `windows_sys::Win32::Security::OpenProcessToken`
    --> src\lib.rs:2014:30
     |
2014 |         GetTokenInformation, OpenProcessToken, TokenUser, TOKEN_QUERY, TOKEN_USER,
     |                              ^^^^^^^^^^^^^^^^ no `OpenProcessToken` in `Win32::Security`

For more information about this error, try `rustc --explain E0432`.
error: could not compile `openjarvis-desktop` (lib) due to 1 previous error
warning: build failed, waiting for other jobs to finish...
error: could not compile `openjarvis-desktop` (lib test) due to 1 previous error
Error: Process completed with exit code 1.
0s
1s
Run actions/upload-artifact@v7
Multiple search paths detected. Calculating the least common ancestor of all paths
The least common ancestor is D:\a. This will be the root directory of the artifact
With the provided path, there will be 5 files uploaded
Artifact name is valid!
Root directory input is valid!
Uploading artifact: jarvis-task-windows-48966126674.zip
Beginning upload of artifact content to blob storage
Uploaded bytes 11269
Finished uploading artifact content to blob storage!
SHA256 digest of uploaded artifact is 45f2cd48e95d2fddc94444b2254aab1d1bdc08af3e8f9b3358315120e69bc47b
Finalizing artifact upload
Artifact jarvis-task-windows-48966126674 successfully finalized. Artifact ID 16612644092
Artifact jarvis-task-windows-48966126674 has been successfully uploaded! Final size is 11269 bytes. Artifact ID is 16612644092
Artifact download URL: https://github.com/raahimgit/OpenJarvis/actions/runs/48966126674/artifacts/16612644092
0s
0s
0s
0s
2s
Post job cleanup.
"C:\Program Files\Git\bin\git.exe" version
git version 2.56.1.windows.2
Temporarily overriding HOME='D:\a\_temp\d2cd1579-9d0c-4225-9441-dd9df84757c2' before making global git config changes
Adding repository directory to the temporary git global config as a safe directory
"C:\Program Files\Git\bin\git.exe" config --global --add safe.directory D:\a\OpenJarvis\OpenJarvis
Removing SSH command configuration
"C:\Program Files\Git\bin\git.exe" config --local --name-only --get-regexp core\.sshCommand
"C:\Program Files\Git\bin\git.exe" submodule foreach --recursive "sh -c \"git config --local --name-only --get-regexp 'core\.sshCommand' && git config --local --unset-all 'core.sshCommand' || :\""
Removing HTTP extra header
"C:\Program Files\Git\bin\git.exe" config --local --name-only --get-regexp http\.https\:\/\/github\.com\/\.extraheader
"C:\Program Files\Git\bin\git.exe" submodule foreach --recursive "sh -c \"git config --local --name-only --get-regexp 'http\.https\:\/\/github\.com\/\.extraheader' && git config --local --unset-all 'http.https://github.com/.extraheader' || :\""
Removing includeIf entries pointing to credentials config files
"C:\Program Files\Git\bin\git.exe" config --local --name-only --get-regexp ^includeIf\.gitdir:
"C:\Program Files\Git\bin\git.exe" submodule foreach --recursive "git config --local --show-origin --name-only --get-regexp remote.origin.url"
0s
Cleaning up orphan processes
Terminate orphan process: pid (1240) (vctip)
Warning: Node.js 20 is deprecated. The following actions target Node.js 20 but are being forced to run on Node.js 24: ilammy/msvc-dev-cmd@v1. For more information see: https://github.blog/changelog/2025-09-19-deprecation-of-node-20-on-github-actions-runners/
