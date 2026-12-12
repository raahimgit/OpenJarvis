windows-desktop
succeeded 2 minutes ago in 14m 26s
Search logs
3s
11s
1s
3s
6s
10s
10s
Run actions/setup-node@v7
Attempting to download 22.22.1...
Acquiring 22.22.1 - x64 from https://github.com/actions/node-versions/releases/download/22.22.1-22746712011/node-22.22.1-win32-x64.7z
Extracting ...
Adding to the cache ...
Environment details
C:\Windows\system32\cmd.exe /D /S /C "C:\hostedtoolcache\windows\node\22.22.1\x64\npm.cmd config get cache"
C:\npm\cache
15s
added 1 package in 13s
15 packages are looking for funding
  run `npm fund` for details
26s
Run npm ci
  
added 572 packages, and audited 579 packages in 25s
221 packages are looking for funding
  run `npm fund` for details
2 vulnerabilities (1 moderate, 1 high)
To address all issues, run:
  npm audit fix
Run `npm audit` for details.
7s
Run npm test 2>&1 | Tee-Object -FilePath "$env:RUNNER_TEMP\frontend-test.log"
  
> openjarvis-chat@1.0.1 test
> vitest run
 RUN  v5.1.1 D:/a/OpenJarvis/OpenJarvis/frontend
 ✓ src/lib/tts.test.ts (17 tests) 23ms
 ✓ src/lib/analytics.test.ts (8 tests) 149ms
 ✓ src/lib/api.auth.test.ts (30 tests) 253ms
 ✓ src/lib/connectors-api.auth.test.ts (9 tests) 122ms
 ✓ src/components/InferenceSourceSetup.test.tsx (9 tests) 37ms
 ✓ src/lib/authenticated-audio.test.ts (7 tests) 234ms
 ✓ src/lib/chat-telemetry.test.ts (9 tests) 12ms
 ✓ src/lib/analytics-invitation.test.ts (5 tests) 180ms
 ✓ src/lib/store.tool-call-repair.test.ts (2 tests) 59ms
 ✓ src/lib/agent-schedule.test.ts (11 tests) 13ms
 ✓ src/lib/store.stream-ownership.test.ts (2 tests) 40ms
 ✓ src/lib/api.memory.test.ts (3 tests) 77ms
 ✓ src/lib/useAgentEvents.test.ts (6 tests) 15ms
 ✓ src/components/OptInModal.test.tsx (2 tests) 35ms
 ✓ src/lib/jarvis-tasks.test.ts (3 tests) 85ms
 ✓ src/lib/store.models.test.ts (3 tests) 34ms
 ✓ src/pages/SettingsPage.memory.test.tsx (2 tests) 25ms
 ✓ src/lib/timezone.test.ts (3 tests) 46ms
 ✓ src/lib/polyfills.test.ts (3 tests) 10ms
 ✓ src/components/Chat/MessageBubble.test.tsx (4 tests) 387ms
   ✓ message text direction (4)
     ✓ lets each assistant block pick its own direction 348ms
 ✓ src/components/Chat/AudioPlayer.test.tsx (3 tests) 37ms
 ✓ src/lib/message-text.test.ts (5 tests) 16ms
 ✓ src/components/Chat/SpeakMessageButton.test.tsx (1 test) 24ms
 ✓ src/pages/DataSourcesPage.lifecycle.test.tsx (2 tests) 16ms
 ✓ src/lib/markdown-math.test.tsx (2 tests) 79ms
 ✓ src/lib/tool-call.test.ts (3 tests) 8ms
 ✓ src/pages/SettingsPage.cloud-providers.test.tsx (1 test) 317ms
   ✓ desktop cloud provider settings (1)
     ✓ offers Atlas Cloud key storage alongside its provider status 314ms
 ✓ src/lib/model-capabilities.test.ts (7 tests) 6ms
 Test Files  28 passed (28)
      Tests  162 passed (162)
   Start at  11:16:03
   Duration  4.88s (import 52%, tests 30%, transform 14%, worker 3%)
    Isolate  28 workers spawned · ~218ms startup each (spawn + environment, per file)
             at least ~1.82s faster with isolate: false — reuses workers across files instead of one per file
8s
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

✓ built in 1.27s
PWA v2.0.0
mode      generateSW
precache  20 entries (2800.81 KiB)
files generated
  ../src/openjarvis/server/static/sw.js
  ../src/openjarvis/server/static/workbox-9c191d2f.js
6s
Run dtolnay/rust-toolchain@stable
##[start-action display=Parse toolchain version;id=__dtolnay_rust-toolchain.parse]
Run if [[ -z $toolchain ]]; then
##[end-action id=__dtolnay_rust-toolchain.parse;outcome=success;conclusion=success;duration_ms=174]
##[start-action display=Set $CARGO_HOME;id=__dtolnay_rust-toolchain.__run]
Run echo CARGO_HOME=${CARGO_HOME:-"$USERPROFILE\.cargo"} >> $GITHUB_ENV
  
##[end-action id=__dtolnay_rust-toolchain.__run;outcome=success;conclusion=success;duration_ms=55]
##[start-action display=Install rustup if needed;id=__dtolnay_rust-toolchain.__run_2]
##[end-action id=__dtolnay_rust-toolchain.__run_2;outcome=skipped;conclusion=skipped;duration_ms=0]
##[start-action display=Install rustup if needed on windows;id=__dtolnay_rust-toolchain.__run_3]
Run if ! command -v rustup &>/dev/null; then
##[end-action id=__dtolnay_rust-toolchain.__run_3;outcome=success;conclusion=success;duration_ms=70]
##[start-action display=rustup toolchain install stable;id=__dtolnay_rust-toolchain.__run_4]
Run set -f  # split targets and components on commas and whitespace, without glob expansion
  
info: syncing channel updates for stable-x86_64-pc-windows-msvc
info: latest update on 2026-11-27 for version 1.100.1 (20ddd0171 2026-11-25)
info: component rust-std is up to date
info: component rustfmt is up to date
  stable-x86_64-pc-windows-msvc unchanged - rustc 1.100.1 (20ddd0171 2026-11-25)
##[end-action id=__dtolnay_rust-toolchain.__run_4;outcome=success;conclusion=success;duration_ms=3990]
##[start-action display=rustup default stable;id=__dtolnay_rust-toolchain.__run_5]
Run rustup default "$toolchain" --force-non-host
info: using existing install for stable-x86_64-pc-windows-msvc
info: default toolchain set to stable-x86_64-pc-windows-msvc
  stable-x86_64-pc-windows-msvc unchanged - rustc 1.100.1 (20ddd0171 2026-11-25)
##[end-action id=__dtolnay_rust-toolchain.__run_5;outcome=success;conclusion=success;duration_ms=122]
##[start-action display=Create cachekey;id=__dtolnay_rust-toolchain.rustc-version]
Run DATE=$(rustc +"$toolchain" --version --verbose | sed -ne 's/^commit-date: \(20[0-9][0-9]\)-\([01][0-9]\)-\([0-3][0-9]\)$/\1\2\3/p')
  
##[end-action id=__dtolnay_rust-toolchain.rustc-version;outcome=success;conclusion=success;duration_ms=792]
##[start-action display=Disable incremental compilation;id=__dtolnay_rust-toolchain.__run_6]
Run if [ -z "${CARGO_INCREMENTAL+set}" ]; then
  
##[end-action id=__dtolnay_rust-toolchain.__run_6;outcome=success;conclusion=success;duration_ms=54]
##[start-action display=Enable colors in Cargo output;id=__dtolnay_rust-toolchain.__run_7]
Run if [ -z "${CARGO_TERM_COLOR+set}" ]; then
##[end-action id=__dtolnay_rust-toolchain.__run_7;outcome=success;conclusion=success;duration_ms=54]
##[start-action display=Enable Cargo sparse registry;id=__dtolnay_rust-toolchain.__run_8]
Run # implemented in 1.66, stabilized in 1.68, made default in 1.70
##[end-action id=__dtolnay_rust-toolchain.__run_8;outcome=success;conclusion=success;duration_ms=221]
##[start-action display=Work around spurious network errors in curl 8.0;id=__dtolnay_rust-toolchain.__run_9]
Run # https://rust-lang.zulipchat.com/#narrow/stream/246057-t-cargo/topic/timeout.20investigation
##[end-action id=__dtolnay_rust-toolchain.__run_9;outcome=success;conclusion=success;duration_ms=141]
##[start-action display=rustc +stable --version --verbose;id=__dtolnay_rust-toolchain.__run_10]
Run rustc +"$toolchain" --version --verbose
  
rustc 1.100.1 (20ddd0171 2026-11-25)
binary: rustc
commit-hash: 20ddd01716a87c0fcf06ae4752d85a4abc15bcdf
commit-date: 2026-11-25
host: x86_64-pc-windows-msvc
release: 1.100.1
LLVM version: 23.1.5
##[end-action id=__dtolnay_rust-toolchain.__run_10;outcome=success;conclusion=success;duration_ms=112]
4s
Run ilammy/msvc-dev-cmd@v1
Found with vswhere: C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Auxiliary\Build\vcvarsall.bat
Environment variables
Configured Developer Command Prompt
1s
Run actions/cache@v6
Cache not found for input keys: tauri-windows-Windows-c54c499795a0d4cbe491d88dd3df1e47cdba1198301fd5464cde680ffc8924a8, tauri-windows-Windows-
3s
Run cargo fmt -- --check
  
6s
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

✓ built in 1.27s
PWA v2.0.0
mode      generateSW
precache  20 entries (2800.81 KiB)
files generated
  dist/sw.js
  dist/workbox-9c191d2f.js
4m 57s
Run cargo test --locked --target x86_64-pc-windows-msvc 2>&1 | Tee-Object -FilePath "$env:RUNNER_TEMP\cargo-test.log"
  
    Updating crates.io index
 Downloading crates ...
  Downloaded adler2 v2.0.1
  Downloaded alloc-stdlib v0.3.0
  Downloaded atomic-waker v1.1.2
  Downloaded block-buffer v0.10.4
  Downloaded bit-set v0.8.0
  Downloaded alloc-no-stdlib v3.0.0
  Downloaded crypto-common v0.1.7
  Downloaded bitflags v1.3.2
  Downloaded cargo-platform v0.1.9
  Downloaded bit-vec v0.8.0
  Downloaded cfg-if v1.0.4
  Downloaded cfg_aliases v0.2.1
  Downloaded cpufeatures v0.3.0
  Downloaded shlex v2.0.1
  Downloaded anyhow v1.0.104
  Downloaded cssparser-macros v0.7.1
  Downloaded dirs v7.0.0
  Downloaded cpufeatures v0.2.17
  Downloaded dirs-sys v0.5.0
  Downloaded bitflags v2.13.2
  Downloaded byteorder v1.5.0
  Downloaded cargo_metadata v0.19.2
  Downloaded constant_time_eq v0.6.1
  Downloaded ctor v1.0.13
  Downloaded displaydoc v0.2.6
  Downloaded icu_collections v2.2.0
  Downloaded autocfg v1.5.1
  Downloaded cmake v0.1.58
  Downloaded camino v1.2.3
  Downloaded darling_macro v0.23.0
  Downloaded dtoa-short v0.3.5
  Downloaded http-body v1.0.1
  Downloaded siphasher v1.0.3
  Downloaded subtle v2.6.1
  Downloaded shared_child v1.1.1
  Downloaded stable_deref_trait v1.2.1
  Downloaded strsim v0.11.1
  Downloaded servo_arc v0.4.3
  Downloaded simd-adler32 v0.3.9
  Downloaded slab v0.4.12
  Downloaded socket2 v0.6.5
  Downloaded sha2 v0.10.9
  Downloaded tauri-plugin v2.7.1
  Downloaded smallvec v1.15.2
  Downloaded string_cache v0.9.0
  Downloaded string_cache_codegen v0.6.1
  Downloaded sync_wrapper v1.0.2
  Downloaded synstructure v0.13.2
  Downloaded tinyvec_macros v0.1.1
  Downloaded bs58 v0.5.1
  Downloaded fnv v1.0.7
  Downloaded cookie v0.18.3
  Downloaded digest v0.10.7
  Downloaded futures-core v0.3.34
  Downloaded futures-sink v0.3.32
  Downloaded generic-array v0.14.7
  Downloaded hex v0.4.3
  Downloaded futures-macro v0.3.32
  Downloaded tauri-plugin-global-shortcut v2.4.1
  Downloaded auto-launch v0.6.0
  Downloaded cargo_toml v1.0.1
  Downloaded chacha20 v0.10.2
  Downloaded crossbeam-utils v0.8.21
  Downloaded deranged v0.5.8
  Downloaded dpi v0.1.2
  Downloaded dtoa v1.0.11
  Downloaded dunce v1.0.5
  Downloaded dyn-clone v1.0.20
  Downloaded embed-resource v3.0.9
  Downloaded form_urlencoded v1.2.3
  Downloaded futures-io v0.3.34
  Downloaded futures-task v0.3.32
  Downloaded heck v0.5.0
  Downloaded hyper-rustls v0.27.9
  Downloaded mime v0.3.17
  Downloaded phf_generator v0.13.1
  Downloaded rand_pcg v0.10.2
  Downloaded serde-untagged v0.1.9
  Downloaded softbuffer v0.4.8
  Downloaded tauri-build v2.7.2
  Downloaded tauri-winres v0.3.6
  Downloaded time-core v0.1.9
  Downloaded tower-layer v0.3.3
  Downloaded tower-service v0.3.3
  Downloaded try-lock v0.2.5
  Downloaded typeid v1.0.3
  Downloaded untrusted v0.9.0
  Downloaded utf-8 v0.7.6
  Downloaded utf8_iter v1.0.4
  Downloaded vswhom v0.1.0
  Downloaded vswhom-sys v0.1.3
  Downloaded want v0.3.1
  Downloaded webview2-com-macros v0.8.1
  Downloaded winapi-util v0.1.11
  Downloaded windows-collections v0.3.2
  Downloaded windows-implement v0.60.2
  Downloaded windows-link v0.2.1
  Downloaded windows-numerics v0.3.1
  Downloaded windows-registry v0.6.1
  Downloaded windows-result v0.4.1
  Downloaded windows-version v0.1.7
  Downloaded base64 v0.22.1
  Downloaded base64 v0.23.1
  Downloaded crc32fast v1.5.0
  Downloaded darling v0.23.0
  Downloaded dom_query v0.28.0
  Downloaded equivalent v1.0.2
  Downloaded erased-serde v0.4.10
  Downloaded fastrand v2.4.1
  Downloaded fdeflate v0.3.7
  Downloaded find-msvc-tools v0.1.9
  Downloaded foldhash v0.2.0
  Downloaded fs_extra v1.3.0
  Downloaded glob v0.3.3
  Downloaded http-body-util v0.1.3
  Downloaded httparse v1.10.1
  Downloaded idna_adapter v1.2.2
  Downloaded infer v0.22.0
  Downloaded lock_api v0.4.14
  Downloaded markup5ever v0.39.0
  Downloaded mime_guess v2.0.5
  Downloaded minisign-verify v0.3.0
  Downloaded phf_macros v0.13.1
  Downloaded quote v1.0.46
  Downloaded rand_core v0.10.1
  Downloaded rustc-hash v2.1.2
  Downloaded serde_with_macros v3.21.0
  Downloaded tauri-codegen v2.7.1
  Downloaded tauri-macros v2.7.1
  Downloaded tauri-plugin-autostart v2.7.0
  Downloaded tauri-plugin-process v2.4.0
  Downloaded tauri-winrt-notification v0.8.1
  Downloaded tendril v0.5.0
  Downloaded thiserror v2.0.18
  Downloaded thiserror-impl v2.0.18
  Downloaded tinystr v0.8.3
  Downloaded tokio-macros v2.7.0
  Downloaded toml_datetime v1.1.3+spec-1.1.0
  Downloaded toml_writer v1.2.0+spec-1.1.0
  Downloaded unicase v2.9.0
  Downloaded urlpattern v0.6.0
  Downloaded version_check v0.9.5
  Downloaded walkdir v2.5.0
  Downloaded web-time v1.1.0
  Downloaded webview2-com v0.39.1
  Downloaded windows-future v0.3.2
  Downloaded windows-interface v0.59.3
  Downloaded windows-strings v0.5.1
  Downloaded winreg v0.55.0
  Downloaded writeable v0.6.3
  Downloaded bytes v1.12.0
  Downloaded cc v1.2.65
  Downloaded cfb v0.14.0
  Downloaded crossbeam-channel v0.5.15
  Downloaded cssparser v0.37.0
  Downloaded darling_core v0.23.0
  Downloaded derive_more v2.1.1
  Downloaded derive_more-impl v2.1.1
  Downloaded flate2 v1.1.9
  Downloaded futures-channel v0.3.32
  Downloaded getrandom v0.2.17
  Downloaded getrandom v0.3.4
  Downloaded getrandom v0.4.3
  Downloaded global-hotkey v0.8.0
  Downloaded hmac v0.12.1
  Downloaded ico v0.5.0
  Downloaded icu_locale_core v2.2.0
  Downloaded icu_normalizer v2.2.0
  Downloaded icu_normalizer_data v2.2.0
  Downloaded icu_properties v2.2.0
  Downloaded indexmap v1.9.3
  Downloaded ipnet v2.12.0
  Downloaded itoa v1.0.18
  Downloaded jobserver v0.1.35
  Downloaded json-patch v4.2.0
  Downloaded jsonptr v0.7.1
  Downloaded miniz_oxide v0.8.9
  Downloaded rand v0.10.2
  Downloaded schemars_derive v0.8.22
  Downloaded tauri-plugin-dialog v2.8.4
  Downloaded tauri-plugin-fs v2.7.1
  Downloaded tauri-plugin-single-instance v2.5.5
  Downloaded tauri-plugin-updater v2.14.1
  Downloaded tauri-runtime v2.12.1
  Downloaded tempfile v3.27.0
  Downloaded time-macros v0.2.30
  Downloaded tokio-rustls v0.26.4
  Downloaded toml v1.1.2+spec-1.1.0
  Downloaded toml_parser v1.1.7+spec-1.1.0
  Downloaded tracing-attributes v0.1.31
  Downloaded tracing-core v0.1.36
  Downloaded tray-icon v0.25.1
  Downloaded unicode-ident v1.0.24
  Downloaded uuid v1.23.3
  Downloaded web_atoms v0.2.5
  Downloaded windows-core v0.62.2
  Downloaded yoke v0.8.3
  Downloaded aho-corasick v1.1.4
  Downloaded h2 v0.4.20
  Downloaded hashbrown v0.12.3
  Downloaded hashbrown v0.17.1
  Downloaded html5ever v0.39.0
  Downloaded http v1.4.2
  Downloaded hyper-util v0.1.20
  Downloaded indexmap v2.14.0
  Downloaded keyboard-types v0.7.0
  Downloaded memchr v2.8.2
  Downloaded png v0.18.1
  Downloaded proc-macro2 v1.0.106
  Downloaded quinn-udp v0.5.15
  Downloaded schemars v0.8.22
  Downloaded serde v1.0.229
  Downloaded serde_core v1.0.229
  Downloaded serde_json v1.0.154
  Downloaded tauri-plugin-notification v2.8.1
  Downloaded tauri-plugin-shell v2.6.0
  Downloaded tauri-runtime-wry v2.12.1
  Downloaded tinyvec v1.11.0
  Downloaded toml_edit v0.25.20+spec-1.1.0
  Downloaded typenum v1.20.1
  Downloaded url v2.5.9
  Downloaded wry v0.57.0
  Downloaded zerotrie v0.2.4
  Downloaded aws-lc-rs v1.18.0
  Downloaded brotli-decompressor v6.0.1
  Downloaded chrono v0.4.45
  Downloaded futures-util v0.3.32
  Downloaded hyper v1.10.1
  Downloaded icu_properties_data v2.2.0
  Downloaded keyboard-types v0.8.3
  Downloaded mio v1.2.1
  Downloaded quick-xml v0.42.0
  Downloaded quinn v0.11.11
  Downloaded quinn-proto v0.11.17
  Downloaded tower v0.5.3
  Downloaded unicode-segmentation v1.13.3
  Downloaded scopeguard v1.2.0
  Downloaded selectors v0.38.0
  Downloaded semver v1.0.28
  Downloaded serde_derive v1.0.229
  Downloaded serde_repr v0.1.20
  Downloaded serde_spanned v1.1.1
  Downloaded serialize-to-javascript v0.1.2
  Downloaded serialize-to-javascript-impl v0.1.2
  Downloaded tauri-utils v2.10.1
  Downloaded tokio-util v0.7.18
  Downloaded tower-http v0.6.11
  Downloaded typed-path v0.13.0
  Downloaded windows-targets v0.52.6
  Downloaded windows-targets v0.53.5
  Downloaded windows-threading v0.2.1
  Downloaded brotli v9.0.0
  Downloaded serde_derive_internals v0.29.1
  Downloaded serde_with v3.21.0
  Downloaded yoke-derive v0.8.2
  Downloaded zerofrom v0.1.8
  Downloaded zerofrom-derive v0.1.7
  Downloaded zeroize v1.9.0
  Downloaded zeroize_derive v1.5.0
  Downloaded syn v3.0.3
  Downloaded time v0.3.51
  Downloaded zerovec v0.11.6
  Downloaded zerovec-derive v0.11.3
  Downloaded zip v9.5.1
  Downloaded zmij v1.0.21
  Downloaded icu_provider v2.2.0
  Downloaded ident_case v1.0.1
  Downloaded lru-slab v0.1.2
  Downloaded syn v2.0.118
  Downloaded tao v0.37.1
  Downloaded tauri v2.12.2
  Downloaded winnow v1.0.3
  Downloaded litemap v0.8.2
  Downloaded log v0.4.33
  Downloaded idna v1.1.0
  Downloaded option-ext v0.2.0
  Downloaded keyring v3.6.3
  Downloaded os_info v3.15.0
  Downloaded tracing v0.1.44
  Downloaded muda v0.20.0
  Downloaded new_debug_unreachable v1.0.6
  Downloaded num-conv v0.2.2
  Downloaded percent-encoding v2.3.2
  Downloaded phf v0.13.1
  Downloaded phf_codegen v0.13.1
  Downloaded phf_shared v0.13.1
  Downloaded precomputed-hash v0.1.1
  Downloaded num-traits v0.2.19
  Downloaded once_cell v1.21.4
  Downloaded open v5.3.5
  Downloaded parking_lot v0.12.5
  Downloaded parking_lot_core v0.9.12
  Downloaded potential_utf v0.1.5
  Downloaded powerfmt v0.2.0
  Downloaded ref-cast-impl v1.0.25
  Downloaded os_pipe v1.2.3
  Downloaded pin-project-lite v0.2.17
  Downloaded plist v1.10.4
  Downloaded raw-window-handle v0.6.2
  Downloaded ref-cast v1.0.25
  Downloaded rustc_version v0.4.1
  Downloaded rustversion v1.0.22
  Downloaded rfd v0.17.2
  Downloaded rustls-pki-types v1.14.1
  Downloaded encoding_rs v0.8.35
  Downloaded rustls-platform-verifier v0.7.0
  Downloaded png v0.17.16
  Downloaded rustls-webpki v0.103.17
  Downloaded regex v1.12.4
  Downloaded reqwest v0.13.5
  Downloaded notify-rust v4.19.0
  Downloaded windows_x86_64_msvc v0.52.6
  Downloaded windows_x86_64_msvc v0.53.1
  Downloaded libc v0.2.186
  Downloaded regex-syntax v0.8.11
  Downloaded tokio v1.54.1
  Downloaded rustls v0.23.46
  Downloaded same-file v1.0.6
  Downloaded schemars v1.2.1
  Downloaded schemars v0.9.0
  Downloaded regex-automata v0.4.14
  Downloaded window-vibrancy v0.8.1
  Downloaded ring v0.17.14
  Downloaded windows-sys v0.59.0
  Downloaded windows-sys v0.60.2
  Downloaded windows-sys v0.61.2
  Downloaded webview2-com-sys v0.39.1
  Downloaded aws-lc-sys v0.44.0
  Downloaded windows v0.62.2
   Compiling proc-macro2 v1.0.106
   Compiling quote v1.0.46
   Compiling unicode-ident v1.0.24
   Compiling cfg-if v1.0.4
   Compiling getrandom v0.4.3
   Compiling serde_core v1.0.229
   Compiling windows-link v0.2.1
   Compiling parking_lot_core v0.9.12
   Compiling icu_properties_data v2.2.0
   Compiling icu_normalizer_data v2.2.0
   Compiling siphasher v1.0.3
   Compiling thiserror v2.0.18
   Compiling phf_shared v0.13.1
   Compiling fastrand v2.4.1
   Compiling stable_deref_trait v1.2.1
   Compiling phf_generator v0.13.1
   Compiling zmij v1.0.21
   Compiling smallvec v1.15.2
   Compiling syn v2.0.118
   Compiling syn v3.0.3
   Compiling dunce v1.0.5
   Compiling serde v1.0.229
   Compiling jobserver v0.1.35
   Compiling memchr v2.8.2
   Compiling typeid v1.0.3
   Compiling find-msvc-tools v0.1.9
   Compiling synstructure v0.13.2
   Compiling shlex v2.0.1
   Compiling cc v1.2.65
   Compiling num-conv v0.2.2
   Compiling time-core v0.1.9
   Compiling phf_codegen v0.13.1
   Compiling itoa v1.0.18
   Compiling litemap v0.8.2
   Compiling strsim v0.11.1
   Compiling writeable v0.6.3
   Compiling ident_case v1.0.1
   Compiling erased-serde v0.4.10
   Compiling darling_core v0.23.0
   Compiling serde_derive v1.0.229
   Compiling utf8_iter v1.0.4
   Compiling scopeguard v1.2.0
   Compiling new_debug_unreachable v1.0.6
   Compiling anyhow v1.0.104
   Compiling zerofrom-derive v0.1.7
   Compiling yoke-derive v0.8.2
   Compiling zerovec-derive v0.11.3
   Compiling displaydoc v0.2.6
   Compiling thiserror-impl v2.0.18
   Compiling zerofrom v0.1.8
   Compiling yoke v0.8.3
   Compiling zerovec v0.11.6
   Compiling phf_macros v0.13.1
   Compiling tinystr v0.8.3
   Compiling icu_locale_core v2.2.0
   Compiling potential_utf v0.1.5
   Compiling zerotrie v0.2.4
   Compiling icu_collections v2.2.0
   Compiling darling_macro v0.23.0
   Compiling icu_provider v2.2.0
   Compiling darling v0.23.0
   Compiling phf v0.13.1
   Compiling lock_api v0.4.14
   Compiling string_cache_codegen v0.6.1
   Compiling windows-sys v0.61.2
   Compiling precomputed-hash v0.1.1
   Compiling serde_json v1.0.154
   Compiling parking_lot v0.12.5
   Compiling icu_properties v2.2.0
   Compiling icu_normalizer v2.2.0
   Compiling web_atoms v0.2.5
   Compiling serde_with_macros v3.21.0
   Compiling semver v1.0.28
   Compiling winnow v1.0.3
   Compiling toml_parser v1.1.7+spec-1.1.0
   Compiling idna_adapter v1.2.2
   Compiling string_cache v0.9.0
   Compiling toml_datetime v1.1.3+spec-1.1.0
   Compiling serde_spanned v1.1.1
   Compiling toml_writer v1.2.0+spec-1.1.0
   Compiling percent-encoding v2.3.2
   Compiling log v0.4.33
   Compiling dtoa v1.0.11
   Compiling autocfg v1.5.1
   Compiling utf-8 v0.7.6
   Compiling tendril v0.5.0
   Compiling dtoa-short v0.3.5
   Compiling form_urlencoded v1.2.3
   Compiling toml v1.1.2+spec-1.1.0
   Compiling indexmap v1.9.3
   Compiling idna v1.1.0
   Compiling derive_more-impl v2.1.1
   Compiling cssparser-macros v0.7.1
   Compiling selectors v0.38.0
   Compiling aho-corasick v1.1.4
   Compiling uuid v1.23.3
   Compiling regex-syntax v0.8.11
   Compiling camino v1.2.3
   Compiling bitflags v2.13.2
   Compiling alloc-no-stdlib v3.0.0
   Compiling alloc-stdlib v0.3.0
   Compiling derive_more v2.1.1
   Compiling cssparser v0.37.0
   Compiling regex-automata v0.4.14
   Compiling markup5ever v0.39.0
   Compiling url v2.5.9
   Compiling winapi-util v0.1.11
   Compiling serde_derive_internals v0.29.1
   Compiling servo_arc v0.4.3
   Compiling hashbrown v0.12.3
   Compiling rustc-hash v2.1.2
   Compiling powerfmt v0.2.0
   Compiling bit-vec v0.8.0
   Compiling schemars v0.8.22
   Compiling deranged v0.5.8
   Compiling fnv v1.0.7
   Compiling web-time v1.1.0
   Compiling hashbrown v0.17.1
   Compiling equivalent v1.0.2
   Compiling indexmap v2.14.0
   Compiling schemars_derive v0.8.22
   Compiling time v0.3.51
   Compiling cfb v0.14.0
   Compiling bit-set v0.8.0
   Compiling regex v1.12.4
   Compiling same-file v1.0.6
   Compiling html5ever v0.39.0
   Compiling brotli-decompressor v6.0.1
   Compiling jsonptr v0.7.1
   Compiling cargo-platform v0.1.9
   Compiling quick-xml v0.42.0
   Compiling base64 v0.23.1
   Compiling bytes v1.12.0
   Compiling dyn-clone v1.0.20
   Compiling foldhash v0.2.0
   Compiling libc v0.2.186
   Compiling dom_query v0.28.0
   Compiling http v1.4.2
   Compiling plist v1.10.4
   Compiling brotli v9.0.0
   Compiling cargo_metadata v0.19.2
   Compiling json-patch v4.2.0
   Compiling serde-untagged v0.1.9
   Compiling urlpattern v0.6.0
   Compiling walkdir v2.5.0
   Compiling infer v0.22.0
   Compiling serde_with v3.21.0
   Compiling windows_x86_64_msvc v0.52.6
   Compiling glob v0.3.3
   Compiling ctor v1.0.13
   Compiling version_check v0.9.5
   Compiling vswhom-sys v0.1.3
   Compiling windows-strings v0.5.1
   Compiling windows-result v0.4.1
   Compiling tauri-utils v2.10.1
   Compiling windows-targets v0.52.6
   Compiling once_cell v1.21.4
   Compiling windows-sys v0.59.0
   Compiling generic-array v0.14.7
   Compiling rustc_version v0.4.1
   Compiling pin-project-lite v0.2.17
   Compiling option-ext v0.2.0
   Compiling dirs-sys v0.5.0
   Compiling heck v0.5.0
   Compiling vswhom v0.1.0
   Compiling winreg v0.55.0
   Compiling dirs v7.0.0
   Compiling embed-resource v3.0.9
   Compiling tauri-winres v0.3.6
   Compiling cargo_toml v1.0.1
   Compiling windows-implement v0.60.2
   Compiling windows-interface v0.59.3
   Compiling windows-core v0.62.2
   Compiling tauri-plugin v2.7.1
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
   Compiling adler2 v2.0.1
   Compiling typenum v1.20.1
   Compiling raw-window-handle v0.6.2
   Compiling miniz_oxide v0.8.9
   Compiling tauri v2.12.2
   Compiling dpi v0.1.2
   Compiling webview2-com-sys v0.39.1
   Compiling windows-version v0.1.7
   Compiling crossbeam-channel v0.5.15
   Compiling flate2 v1.1.9
   Compiling fdeflate v0.3.7
   Compiling cookie v0.18.3
   Compiling block-buffer v0.10.4
   Compiling crypto-common v0.1.7
   Compiling webview2-com-macros v0.8.1
   Compiling unicode-segmentation v1.13.3
   Compiling bitflags v1.3.2
   Compiling png v0.17.16
   Compiling digest v0.10.7
   Compiling cmake v0.1.58
   Compiling cpufeatures v0.2.17
   Compiling muda v0.20.0
   Compiling tauri-runtime v2.12.1
   Compiling fs_extra v1.3.0
   Compiling byteorder v1.5.0
   Compiling wry v0.57.0
   Compiling futures-core v0.3.34
   Compiling aws-lc-sys v0.44.0
   Compiling ico v0.5.0
   Compiling sha2 v0.10.9
   Compiling png v0.18.1
   Compiling keyboard-types v0.8.3
   Compiling zeroize_derive v1.5.0
   Compiling getrandom v0.3.4
   Compiling tauri-runtime-wry v2.12.1
   Compiling base64 v0.22.1
   Compiling tray-icon v0.25.1
   Compiling mime v0.3.17
   Compiling zeroize v1.9.0
   Compiling tauri-codegen v2.7.1
   Compiling webview2-com v0.39.1
   Compiling tao v0.37.1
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
   Compiling rustls v0.23.46
   Compiling futures-sink v0.3.32
   Compiling httparse v1.10.1
   Compiling rustversion v1.0.22
   Compiling windows_x86_64_msvc v0.53.1
   Compiling futures-task v0.3.32
   Compiling rand_core v0.10.1
   Compiling futures-util v0.3.32
   Compiling tokio-util v0.7.18
   Compiling windows-registry v0.6.1
   Compiling try-lock v0.2.5
   Compiling atomic-waker v1.1.2
   Compiling tower-service v0.3.3
   Compiling h2 v0.4.20
   Compiling want v0.3.1
   Compiling futures-channel v0.3.32
   Compiling tauri-plugin-fs v2.7.1
   Compiling unicase v2.9.0
   Compiling mime_guess v2.0.5
   Compiling hyper v1.10.1
   Compiling windows-targets v0.53.5
   Compiling constant_time_eq v0.6.1
   Compiling sync_wrapper v1.0.2
   Compiling ipnet v2.12.0
   Compiling tower-layer v0.3.3
   Compiling tower v0.5.3
   Compiling hyper-util v0.1.20
   Compiling windows-sys v0.60.2
   Compiling tauri-plugin-dialog v2.8.4
   Compiling tauri-plugin-updater v2.14.1
   Compiling tauri-plugin-shell v2.6.0
   Compiling tauri-plugin-autostart v2.7.0
   Compiling tauri-plugin-process v2.4.0
   Compiling tauri-plugin-notification v2.8.1
   Compiling tauri-plugin-global-shortcut v2.4.1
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
   Compiling zip v9.5.1
   Compiling global-hotkey v0.8.0
   Compiling auto-launch v0.6.0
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
warning: field `created_at_utc` is never read
    --> src\lib.rs:1903:5
     |
1896 | struct NativeApprovalBundle {
     |        -------------------- field in this struct
...
1903 |     created_at_utc: String,
     |     ^^^^^^^^^^^^^^
     |
     = note: `#[warn(dead_code)]` (part of `#[warn(unused)]`) on by default

warning: `openjarvis-desktop` (lib test) generated 1 warning (1 duplicate)
warning: `openjarvis-desktop` (lib) generated 1 warning
    Finished `test` profile [unoptimized + debuginfo] target(s) in 4m 53s
     Running unittests src\lib.rs (target\x86_64-pc-windows-msvc\debug\build\openjarvis-desktop/9086165b37fa171a\out\openjarvis_desktop-9086165b37fa171a.exe)
running 56 tests
test tests::atlas_cloud_key_is_loaded_with_managed_desktop_keys ... ok
test tests::boot_plan_custom_defaults_engine_to_lmstudio ... ok
test tests::boot_plan_custom_omits_engine_host_when_no_host ... ok
test tests::boot_plan_custom_skips_ollama_and_sets_engine_host ... ok
test tests::boot_plan_ollama_launches_and_pulls_one_model ... ok
test tests::boot_plan_ollama_respects_pinned_model ... ok
test tests::boot_plan_ollama_uses_fallback_model_on_low_ram ... ok
test tests::default_local_model_falls_back_when_nothing_fits ... ok
test tests::default_local_model_picks_second_largest_that_fits ... ok
test tests::cancelled_pending_setup_discards_stage_and_preserves_existing_key ... ok
test tests::desktop_server_auth_reads_the_configured_key_without_exposing_it_over_ipc ... ok
test tests::extension_import_failure_names_verification_command ... ok
test tests::desktop_server_config_path_matches_backend_precedence ... ok
test tests::failed_confirmation_restores_existing_key_and_leaves_no_stage ... ok
test tests::failed_confirmed_config_write_restores_existing_key ... ok
test tests::failure_message_includes_exit_code_and_tail_and_hint ... ok
test tests::failed_pending_config_write_discards_new_stage ... ok
test tests::failure_message_renders_missing_exit_code_as_unknown ... ok
test tests::initial_setup_status_is_inert_until_a_source_is_chosen ... ok
test tests::installed_model_helpers_pick_matching_or_first_model ... ok
test tests::missing_rust_toolchain_message_names_cargo_and_installer ... ok
test tests::model_names_match_treats_latest_as_optional ... ok
test tests::native_task_picker_requires_an_explicit_selection_and_honors_next_or_dismiss ... ok
test tests::native_task_picker_summary_contains_identity_target_effect_and_risk ... ok
test tests::normalize_host_strips_trailing_slash_and_v1 ... ok
test tests::owned_child_process_helper ... ok
test tests::parse_ollama_model_names_reads_nonempty_names ... ok
test tests::parse_reads_custom_endpoint ... ok
test tests::native_task_requests_follow_enabled_invalid_missing_and_disabled_auth ... ok
test tests::persisted_source_status_can_enter_startup ... ok
test tests::port_unavailable_message_names_port_and_owner_hint ... ok
test tests::preferred_installed_model_skips_embedding_names_when_chat_model_exists ... ok
test tests::prepare_subprocess_for_appimage_no_appimage_is_safe ... ok
test tests::pending_custom_key_is_staged_without_overwriting_existing_key ... ok
test tests::pending_config_rolls_back_unless_boot_confirms_it ... ok
test tests::ready_port_squatter_never_receives_cloud_key_without_owned_child ... ok
test tests::project_root_development_executable_still_finds_ancestor_checkout ... ok
test tests::resolved_model_is_only_persisted_when_no_model_was_configured ... ok
test tests::spawn_error_names_the_binary_and_root ... ok
test tests::reset_discards_pending_config_and_stage_without_touching_existing_key ... ok
test tests::startup_installed_model_uses_existing_model_for_defaults ... ok
test tests::startup_installed_model_uses_existing_model_when_configured_model_missing ... ok
test tests::startup_requires_an_explicit_valid_source_config ... ok
test tests::stopping_backend_aborts_the_tracked_boot_task ... ok
test tests::project_root_installed_desktop_finds_checkout_beside_executable ... ok
test tests::tail_keeps_the_end_not_the_beginning ... ok
test tests::tail_never_splits_a_multibyte_codepoint ... ok
test tests::tail_returns_whole_string_when_shorter_than_limit ... ok
test tests::tail_trims_surrounding_whitespace ... ok
test tests::upsert_engine_host_updates_existing_host ... ok
test tests::upsert_engine_host_preserves_existing_content ... ok
test tests::upsert_engine_host_writes_into_empty_config ... ok
test tests::uv_sync_rust_failure_mentions_toolchain ... ok
test tests::webview_jarvis_command_allows_only_fixed_server_lifecycle_operations ... ok
test tests::successful_pending_setup_promotes_stage_only_at_confirmation ... ok
test tests::aborting_boot_kills_child_before_manager_registration ... ok
test result: ok. 56 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.72s
     Running unittests src\main.rs (target\x86_64-pc-windows-msvc\debug\build\openjarvis-desktop/c6a0d8bbe1689fdf\out\openjarvis_desktop-c6a0d8bbe1689fdf.exe)
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
   Doc-tests openjarvis_desktop
running 0 tests
test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s
7m 3s
Run cargo build --locked --release --target x86_64-pc-windows-msvc --manifest-path src-tauri/Cargo.toml --bin openjarvis-desktop 2>&1 | Tee-Object -FilePath "$env:RUNNER_TEMP\tauri-windows-build.log"
  
   Compiling proc-macro2 v1.0.106
   Compiling quote v1.0.46
   Compiling unicode-ident v1.0.24
   Compiling cfg-if v1.0.4
   Compiling getrandom v0.4.3
   Compiling serde_core v1.0.229
   Compiling windows-link v0.2.1
   Compiling parking_lot_core v0.9.12
   Compiling siphasher v1.0.3
   Compiling icu_normalizer_data v2.2.0
   Compiling thiserror v2.0.18
   Compiling icu_properties_data v2.2.0
   Compiling phf_shared v0.13.1
   Compiling fastrand v2.4.1
   Compiling phf_generator v0.13.1
   Compiling syn v2.0.118
   Compiling syn v3.0.3
   Compiling stable_deref_trait v1.2.1
   Compiling zmij v1.0.21
   Compiling smallvec v1.15.2
   Compiling dunce v1.0.5
   Compiling serde v1.0.229
   Compiling jobserver v0.1.35
   Compiling typeid v1.0.3
   Compiling find-msvc-tools v0.1.9
   Compiling memchr v2.8.2
   Compiling synstructure v0.13.2
   Compiling shlex v2.0.1
   Compiling cc v1.2.65
   Compiling time-core v0.1.9
   Compiling num-conv v0.2.2
   Compiling phf_codegen v0.13.1
   Compiling erased-serde v0.4.10
   Compiling serde_derive v1.0.229
   Compiling writeable v0.6.3
   Compiling itoa v1.0.18
   Compiling litemap v0.8.2
   Compiling zerofrom-derive v0.1.7
   Compiling yoke-derive v0.8.2
   Compiling zerovec-derive v0.11.3
   Compiling displaydoc v0.2.6
   Compiling thiserror-impl v2.0.18
   Compiling zerofrom v0.1.8
   Compiling yoke v0.8.3
   Compiling zerovec v0.11.6
   Compiling phf_macros v0.13.1
   Compiling tinystr v0.8.3
   Compiling strsim v0.11.1
   Compiling ident_case v1.0.1
   Compiling darling_core v0.23.0
   Compiling icu_locale_core v2.2.0
   Compiling potential_utf v0.1.5
   Compiling zerotrie v0.2.4
   Compiling utf8_iter v1.0.4
   Compiling icu_collections v2.2.0
   Compiling new_debug_unreachable v1.0.6
   Compiling anyhow v1.0.104
   Compiling icu_provider v2.2.0
   Compiling scopeguard v1.2.0
   Compiling lock_api v0.4.14
   Compiling phf v0.13.1
   Compiling string_cache_codegen v0.6.1
   Compiling windows-sys v0.61.2
   Compiling serde_json v1.0.154
   Compiling precomputed-hash v0.1.1
   Compiling web_atoms v0.2.5
   Compiling icu_properties v2.2.0
   Compiling parking_lot v0.12.5
   Compiling icu_normalizer v2.2.0
   Compiling darling_macro v0.23.0
   Compiling semver v1.0.28
   Compiling darling v0.23.0
   Compiling serde_with_macros v3.21.0
   Compiling winnow v1.0.3
   Compiling toml_parser v1.1.7+spec-1.1.0
   Compiling idna_adapter v1.2.2
   Compiling string_cache v0.9.0
   Compiling serde_spanned v1.1.1
   Compiling toml_datetime v1.1.3+spec-1.1.0
   Compiling autocfg v1.5.1
   Compiling toml_writer v1.2.0+spec-1.1.0
   Compiling log v0.4.33
   Compiling dtoa v1.0.11
   Compiling percent-encoding v2.3.2
   Compiling utf-8 v0.7.6
   Compiling form_urlencoded v1.2.3
   Compiling tendril v0.5.0
   Compiling dtoa-short v0.3.5
   Compiling toml v1.1.2+spec-1.1.0
   Compiling indexmap v1.9.3
   Compiling idna v1.1.0
   Compiling derive_more-impl v2.1.1
   Compiling cssparser-macros v0.7.1
   Compiling selectors v0.38.0
   Compiling aho-corasick v1.1.4
   Compiling uuid v1.23.3
   Compiling camino v1.2.3
   Compiling alloc-no-stdlib v3.0.0
   Compiling regex-syntax v0.8.11
   Compiling bitflags v2.13.2
   Compiling alloc-stdlib v0.3.0
   Compiling derive_more v2.1.1
   Compiling cssparser v0.37.0
   Compiling markup5ever v0.39.0
   Compiling url v2.5.9
   Compiling winapi-util v0.1.11
   Compiling regex-automata v0.4.14
   Compiling serde_derive_internals v0.29.1
   Compiling servo_arc v0.4.3
   Compiling deranged v0.5.8
   Compiling fnv v1.0.7
   Compiling web-time v1.1.0
   Compiling bit-vec v0.8.0
   Compiling equivalent v1.0.2
   Compiling rustc-hash v2.1.2
   Compiling hashbrown v0.12.3
   Compiling hashbrown v0.17.1
   Compiling schemars v0.8.22
   Compiling powerfmt v0.2.0
   Compiling time v0.3.51
   Compiling indexmap v2.14.0
   Compiling regex v1.12.4
   Compiling bit-set v0.8.0
   Compiling cfb v0.14.0
   Compiling schemars_derive v0.8.22
   Compiling same-file v1.0.6
   Compiling html5ever v0.39.0
   Compiling brotli-decompressor v6.0.1
   Compiling jsonptr v0.7.1
   Compiling cargo-platform v0.1.9
   Compiling quick-xml v0.42.0
   Compiling bytes v1.12.0
   Compiling dyn-clone v1.0.20
   Compiling foldhash v0.2.0
   Compiling base64 v0.23.1
   Compiling libc v0.2.186
   Compiling plist v1.10.4
   Compiling http v1.4.2
   Compiling brotli v9.0.0
   Compiling dom_query v0.28.0
   Compiling cargo_metadata v0.19.2
   Compiling json-patch v4.2.0
   Compiling serde-untagged v0.1.9
   Compiling walkdir v2.5.0
   Compiling infer v0.22.0
   Compiling urlpattern v0.6.0
   Compiling serde_with v3.21.0
   Compiling windows_x86_64_msvc v0.52.6
   Compiling ctor v1.0.13
   Compiling glob v0.3.3
   Compiling version_check v0.9.5
   Compiling vswhom-sys v0.1.3
   Compiling windows-strings v0.5.1
   Compiling windows-result v0.4.1
   Compiling tauri-utils v2.10.1
   Compiling windows-targets v0.52.6
   Compiling once_cell v1.21.4
   Compiling windows-sys v0.59.0
   Compiling vswhom v0.1.0
   Compiling generic-array v0.14.7
   Compiling rustc_version v0.4.1
   Compiling option-ext v0.2.0
   Compiling pin-project-lite v0.2.17
   Compiling dirs-sys v0.5.0
   Compiling heck v0.5.0
   Compiling dirs v7.0.0
   Compiling cargo_toml v1.0.1
   Compiling winreg v0.55.0
   Compiling embed-resource v3.0.9
   Compiling tauri-winres v0.3.6
   Compiling windows-interface v0.59.3
   Compiling windows-implement v0.60.2
   Compiling windows-core v0.62.2
   Compiling tauri-plugin v2.7.1
   Compiling tauri-build v2.7.2
   Compiling crc32fast v1.5.0
   Compiling mio v1.2.1
   Compiling socket2 v0.6.5
   Compiling tokio-macros v2.7.0
   Compiling windows-threading v0.2.1
   Compiling windows-future v0.3.2
   Compiling tokio v1.54.1
   Compiling windows-numerics v0.3.1
   Compiling windows-collections v0.3.2
   Compiling windows v0.62.2
   Compiling tracing-core v0.1.36
   Compiling tauri v2.12.2
   Compiling tracing-attributes v0.1.31
   Compiling crossbeam-utils v0.8.21
   Compiling simd-adler32 v0.3.9
   Compiling tracing v0.1.44
   Compiling time-macros v0.2.30
   Compiling typenum v1.20.1
   Compiling adler2 v2.0.1
   Compiling raw-window-handle v0.6.2
   Compiling miniz_oxide v0.8.9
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
   Compiling bitflags v1.3.2
   Compiling unicode-segmentation v1.13.3
   Compiling png v0.17.16
   Compiling digest v0.10.7
   Compiling webview2-com v0.39.1
   Compiling cmake v0.1.58
   Compiling byteorder v1.5.0
   Compiling cpufeatures v0.2.17
   Compiling wry v0.57.0
   Compiling muda v0.20.0
   Compiling fs_extra v1.3.0
   Compiling tauri-runtime v2.12.1
   Compiling futures-core v0.3.34
   Compiling aws-lc-sys v0.44.0
   Compiling sha2 v0.10.9
   Compiling ico v0.5.0
   Compiling png v0.18.1
   Compiling keyboard-types v0.8.3
   Compiling zeroize_derive v1.5.0
   Compiling mime v0.3.17
   Compiling tray-icon v0.25.1
   Compiling tauri-runtime-wry v2.12.1
   Compiling base64 v0.22.1
   Compiling getrandom v0.3.4
   Compiling tauri-codegen v2.7.1
   Compiling zeroize v1.9.0
   Compiling tao v0.37.1
   Compiling softbuffer v0.4.8
   Compiling serialize-to-javascript-impl v0.1.2
   Compiling serialize-to-javascript v0.1.2
   Compiling tauri-macros v2.7.1
   Compiling window-vibrancy v0.8.1
   Compiling ring v0.17.14
   Compiling serde_repr v0.1.20
   Compiling aws-lc-rs v1.18.0
   Compiling slab v0.4.12
   Compiling subtle v2.6.1
   Compiling getrandom v0.2.17
   Compiling untrusted v0.9.0
   Compiling rustls-pki-types v1.14.1
   Compiling http-body v1.0.1
   Compiling futures-macro v0.3.32
   Compiling httparse v1.10.1
   Compiling rustversion v1.0.22
   Compiling futures-task v0.3.32
   Compiling futures-sink v0.3.32
   Compiling rustls v0.23.46
   Compiling rand_core v0.10.1
   Compiling windows_x86_64_msvc v0.53.1
   Compiling tokio-util v0.7.18
   Compiling futures-util v0.3.32
   Compiling windows-registry v0.6.1
   Compiling atomic-waker v1.1.2
   Compiling try-lock v0.2.5
   Compiling tower-service v0.3.3
   Compiling want v0.3.1
   Compiling h2 v0.4.20
   Compiling futures-channel v0.3.32
   Compiling tauri-plugin-fs v2.7.1
   Compiling unicase v2.9.0
   Compiling mime_guess v2.0.5
   Compiling hyper v1.10.1
   Compiling windows-targets v0.53.5
   Compiling constant_time_eq v0.6.1
   Compiling sync_wrapper v1.0.2
   Compiling ipnet v2.12.0
   Compiling tower-layer v0.3.3
   Compiling tower v0.5.3
   Compiling hyper-util v0.1.20
   Compiling windows-sys v0.60.2
   Compiling tauri-plugin-autostart v2.7.0
   Compiling tauri-plugin-dialog v2.8.4
   Compiling tauri-plugin-shell v2.6.0
   Compiling tauri-plugin-updater v2.14.1
   Compiling tauri-plugin-process v2.4.0
   Compiling tauri-plugin-notification v2.8.1
   Compiling tauri-plugin-global-shortcut v2.4.1
   Compiling encoding_rs v0.8.35
   Compiling cpufeatures v0.3.0
   Compiling rfd v0.17.2
   Compiling chacha20 v0.10.2
   Compiling tower-http v0.6.11
   Compiling http-body-util v0.1.3
   Compiling tauri-winrt-notification v0.8.1
   Compiling keyboard-types v0.7.0
   Compiling os_info v3.15.0
   Compiling typed-path v0.13.0
   Compiling zip v9.5.1
   Compiling global-hotkey v0.8.0
   Compiling tempfile v3.27.0
   Compiling auto-launch v0.6.0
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
warning: field `created_at_utc` is never read
    --> src\lib.rs:1903:5
     |
1896 | struct NativeApprovalBundle {
     |        -------------------- field in this struct
...
1903 |     created_at_utc: String,
     |     ^^^^^^^^^^^^^^
     |
     = note: `#[warn(dead_code)]` (part of `#[warn(unused)]`) on by default

warning: `openjarvis-desktop` (lib) generated 1 warning
    Finished `release` profile [optimized] target(s) in 7m 02s
2s
Run actions/upload-artifact@v7
  
Multiple search paths detected. Calculating the least common ancestor of all paths
The least common ancestor is D:\a. This will be the root directory of the artifact
With the provided path, there will be 7 files uploaded
Artifact name is valid!
Root directory input is valid!
Uploading artifact: jarvis-task-windows-48967496904.zip
Beginning upload of artifact content to blob storage
Uploaded bytes 8388608
Uploaded bytes 9440827
Finished uploading artifact content to blob storage!
SHA256 digest of uploaded artifact is 9409add9b24bd8dcad61e1ff5648ae67015b1406868b6221a2ca47bcbcedfd1d
Finalizing artifact upload
Artifact jarvis-task-windows-48967496904 successfully finalized. Artifact ID 16614268751
Artifact jarvis-task-windows-48967496904 has been successfully uploaded! Final size is 9440827 bytes. Artifact ID is 16614268751
Artifact download URL: https://github.com/raahimgit/OpenJarvis/actions/runs/48967496904/artifacts/16614268751
3s
Post job cleanup.
"C:\Program Files\Git\usr\bin\tar.exe" --posix -cf cache.tzst --exclude cache.tzst -P -C D:/a/OpenJarvis/OpenJarvis --files-from manifest.txt --force-local --use-compress-program "zstd -T0"
Sent 71499776 of 85568011 (83.6%), 68.2 MBs/sec
Sent 85568011 of 85568011 (100.0%), 53.8 MBs/sec
Cache saved with the key: node-cache-Windows-x64-npm-e06a59cee6bb2dd58e07b59b0648ae3317771d0e94be29884a428ee88cac5487
6s
Post job cleanup.
UV_CACHE_DIR is already set to D:\a\_temp\setup-uv-cache
UV_PYTHON_INSTALL_DIR is already set to D:\a\_temp\uv-python-dir
Including uv cache path: D:\a\_temp\setup-uv-cache
"C:\Program Files\Git\usr\bin\tar.exe" --posix -cf cache.tzst --exclude cache.tzst -P -C D:/a/OpenJarvis/OpenJarvis --files-from manifest.txt --force-local --use-compress-program "zstd -T0"
Sent 54722560 of 94938659 (57.6%), 52.1 MBs/sec
Sent 94938659 of 94938659 (100.0%), 46.6 MBs/sec
uv cache saved with key: setup-uv-2-x86_64-pc-windows-msvc-windows-2025-3.12.10-ea6ec79f63693716309b5f8dcd3da6362eb677e6735e52825a6705a92bdbce55
0s
Post job cleanup.
9s
Post job cleanup.
"C:\Program Files\Git\usr\bin\tar.exe" --posix -cf cache.tzst --exclude cache.tzst -P -C D:/a/OpenJarvis/OpenJarvis --files-from manifest.txt --force-local --use-compress-program "zstd -T0"
Sent 63111168 of 114217007 (55.3%), 60.2 MBs/sec
Sent 114217007 of 114217007 (100.0%), 54.1 MBs/sec
Cache saved with key: tauri-windows-Windows-c54c499795a0d4cbe491d88dd3df1e47cdba1198301fd5464cde680ffc8924a8
2s
Post job cleanup.
"C:\Program Files\Git\bin\git.exe" version
git version 2.56.1.windows.2
Temporarily overriding HOME='D:\a\_temp\20d2b3ba-f3a6-43cb-9bb5-da25006c1fb0' before making global git config changes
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
Terminate orphan process: pid (7256) (vctip)
Warning: Node.js 20 is deprecated. The following actions target Node.js 20 but are being forced to run on Node.js 24: ilammy/msvc-dev-cmd@v1. For more information see: https://github.blog/changelog/2025-09-19-deprecation-of-node-20-on-github-actions-runners/
