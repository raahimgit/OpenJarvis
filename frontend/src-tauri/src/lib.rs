use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tauri::menu::{MenuBuilder, MenuItemBuilder};
#[cfg(all(feature = "wdio", not(debug_assertions)))]
compile_error!("the WDIO test plugins must never be compiled into a release build");

use tauri::tray::TrayIconBuilder;
use tauri::Manager;
use tauri_plugin_autostart::MacosLauncher;
use tokio::sync::Mutex;

const OLLAMA_PORT: u16 = 11434;
const JARVIS_PORT: u16 = 8000;
const DESKTOP_TASK_API_VERSION: &str = "1";
const TAURI_PWA_CACHE_MIGRATION_JS: &str = r#"
(() => {
  const key = '__openjarvis_tauri_pwa_cleanup_attempts_v1';
  const attempts = Number(sessionStorage.getItem(key) || '0');
  if (attempts >= 2 || !('serviceWorker' in navigator)) return;
  navigator.serviceWorker.getRegistrations().then(async (registrations) => {
    const origin = location.origin;
    const appRegistrations = registrations.filter((registration) => {
      try { return new URL(registration.scope).origin === origin; }
      catch { return false; }
    });
    if (!appRegistrations.length) {
      sessionStorage.setItem(key, '2');
      return;
    }
    sessionStorage.setItem(key, String(attempts + 1));
    await Promise.all(appRegistrations.map((registration) => registration.unregister()));
    const cachesToClear = (await caches.keys()).filter((name) => name.startsWith('workbox-'));
    await Promise.all(cachesToClear.map((name) => caches.delete(name)));
    location.reload();
  }).catch((error) => console.error('OpenJarvis could not clear its retired desktop service worker:', error));
})();
"#;

fn is_tauri_app_url(url: &tauri::Url) -> bool {
    (url.scheme() == "tauri" && url.host_str() == Some("localhost"))
        || ((url.scheme() == "http" || url.scheme() == "https")
            && url.host_str() == Some("tauri.localhost"))
}

#[cfg(not(all(target_os = "windows", target_arch = "aarch64")))]
const DESKTOP_UV_SYNC_COMMAND: &str =
    "uv sync --extra desktop --extra inference-cloud --extra inference-google --group desktop-native --inexact";
#[cfg(all(target_os = "windows", target_arch = "aarch64"))]
const DESKTOP_UV_SYNC_COMMAND: &str =
    "uv sync --python cpython-3.12-windows-x86_64-none --extra desktop --extra inference-cloud --extra inference-google --group desktop-native --inexact";

/// Small, fast model used when startup needs a default Ollama tag.
const STARTUP_MODEL: &str = "qwen3.5:4b";

/// Tiny fallback model if even the startup model can't be pulled.
const FALLBACK_MODEL: &str = "qwen3:0.6b";

/// Qwen3.5 model variants, ordered smallest to largest.
/// Each entry is (ollama_tag, approximate_download_size_gb, min_ram_gb).
const QWEN35_MODELS: &[(&str, f64, f64)] = &[
    ("qwen3.5:0.8b", 1.0, 4.0),
    ("qwen3.5:2b", 2.7, 6.0),
    ("qwen3.5:4b", 3.4, 8.0),
    ("qwen3.5:9b", 6.6, 12.0),
    ("qwen3.5:27b", 17.0, 24.0),
    ("qwen3.5:35b", 24.0, 32.0),
    ("qwen3.5:122b", 81.0, 96.0),
];

/// Get total system RAM in GB.
fn total_ram_gb() -> f64 {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;
        let mut cmd = Command::new("sysctl");
        prepare_background_std_command(&mut cmd);
        if let Ok(output) = cmd.args(["-n", "hw.memsize"]).output() {
            if let Ok(s) = String::from_utf8(output.stdout) {
                if let Ok(bytes) = s.trim().parse::<u64>() {
                    return bytes as f64 / (1024.0 * 1024.0 * 1024.0);
                }
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(contents) = std::fs::read_to_string("/proc/meminfo") {
            for line in contents.lines() {
                if line.starts_with("MemTotal:") {
                    if let Some(kb_str) = line.split_whitespace().nth(1) {
                        if let Ok(kb) = kb_str.parse::<u64>() {
                            return kb as f64 / (1024.0 * 1024.0);
                        }
                    }
                }
            }
        }
    }
    #[cfg(target_os = "windows")]
    {
        use std::process::Command;
        // wmic returns TotalVisibleMemorySize in KB
        let mut cmd = Command::new("wmic");
        prepare_background_std_command(&mut cmd);
        if let Ok(output) = cmd
            .args(["OS", "get", "TotalVisibleMemorySize", "/value"])
            .output()
        {
            if let Ok(s) = String::from_utf8(output.stdout) {
                for line in s.lines() {
                    if let Some(val) = line.strip_prefix("TotalVisibleMemorySize=") {
                        if let Ok(kb) = val.trim().parse::<u64>() {
                            return kb as f64 / (1024.0 * 1024.0);
                        }
                    }
                }
            }
        }
    }
    8.0
}

/// Return the Qwen3.5 models that fit in `ram_gb`, smallest first.
fn models_that_fit_in(ram_gb: f64) -> Vec<&'static str> {
    QWEN35_MODELS
        .iter()
        .filter(|(_, _, min_ram)| ram_gb >= *min_ram)
        .map(|(tag, _, _)| *tag)
        .collect()
}

/// The default local model: the second-largest Qwen3.5 model that fits in
/// `ram_gb`. Falls back to the only fitting model, or FALLBACK_MODEL if none
/// fit. Deliberately NOT the largest — leaves RAM headroom for the OS/app.
fn default_local_model(ram_gb: f64) -> &'static str {
    let fitting = models_that_fit_in(ram_gb);
    match fitting.len() {
        0 => FALLBACK_MODEL,
        1 => fitting[0],
        n => fitting[n - 2],
    }
}

/// A resolved boot plan derived purely from the inference config + RAM.
/// Pure and side-effect-free so it can be unit-tested without spawning
/// processes or touching the network.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BootPlan {
    /// Whether to start and wait for the bundled Ollama.
    launch_ollama: bool,
    /// The preferred Ollama model (None for custom endpoints).
    model_to_pull: Option<String>,
    /// Optional `(engine_key, bare_host)` override for a custom endpoint,
    /// e.g. `("lmstudio", "http://localhost:1234")`. Written into
    /// ~/.openjarvis/config.toml so `jarvis serve` picks it up.
    engine_host: Option<(String, String)>,
    /// Args appended after the desktop's fixed loopback host and port args.
    serve_args: Vec<String>,
}

/// Default OpenAI-compatible engine key used when a custom endpoint config
/// omits one (LM Studio is the canonical local server).
const CUSTOM_FALLBACK_ENGINE: &str = "lmstudio";

/// Decide what to launch/pull/serve from the inference config + system RAM.
/// Pure: no I/O, no spawning.
fn boot_plan(cfg: &InferenceConfig, ram_gb: f64) -> BootPlan {
    match cfg.kind {
        SourceKind::Ollama => {
            let model = cfg
                .model
                .clone()
                .unwrap_or_else(|| default_local_model(ram_gb).to_string());
            BootPlan {
                launch_ollama: true,
                model_to_pull: Some(model.clone()),
                engine_host: None,
                serve_args: vec![
                    "--engine".into(),
                    "ollama".into(),
                    "--model".into(),
                    model,
                    "--agent".into(),
                    "orchestrator".into(),
                ],
            }
        }
        SourceKind::Custom => {
            let engine = cfg
                .engine
                .clone()
                .unwrap_or_else(|| CUSTOM_FALLBACK_ENGINE.to_string());
            // Record (engine_key, bare_host) only when a host is configured, so
            // boot can write `[engine.<key>] host = ...` into config.toml. An
            // empty host is dropped (no override).
            let engine_host = cfg
                .host
                .clone()
                .filter(|h| !h.is_empty())
                .map(|h| (engine.clone(), h));
            // `model` may be empty if the config is malformed; `jarvis serve`
            // surfaces a clear error then (there is no universal default model
            // for an arbitrary endpoint).
            let model = cfg.model.clone().unwrap_or_default();
            BootPlan {
                launch_ollama: false,
                model_to_pull: None,
                engine_host,
                serve_args: vec![
                    "--engine".into(),
                    engine,
                    "--model".into(),
                    model,
                    "--agent".into(),
                    "orchestrator".into(),
                ],
            }
        }
    }
}

/// Get the user home directory, handling both Unix (HOME) and Windows (USERPROFILE).
fn home_dir() -> String {
    std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .unwrap_or_default()
}

/// Resolve full path to a binary by checking common locations.
/// macOS .app bundles don't inherit the shell PATH, so we probe manually.
fn resolve_bin(name: &str) -> String {
    let home = home_dir();

    // Tauri installs the Windows ARM64 sidecar beside the desktop executable.
    // Prefer the bundled runtime over an unrelated Ollama install on PATH.
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    if name == "ollama" {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                let sidecar = dir.join("ollama.exe");
                if sidecar.is_file() {
                    return sidecar.to_string_lossy().into_owned();
                }
            }
        }
    }

    #[cfg(not(target_os = "windows"))]
    let candidates = vec![
        format!("/opt/homebrew/bin/{name}"),
        format!("{home}/.local/bin/{name}"),
        format!("{home}/.cargo/bin/{name}"),
        format!("/usr/local/bin/{name}"),
        format!("/usr/bin/{name}"),
    ];

    #[cfg(target_os = "windows")]
    let candidates = {
        let localappdata = std::env::var("LOCALAPPDATA").unwrap_or_default();
        let programfiles = std::env::var("ProgramFiles").unwrap_or_default();
        let programfiles_x86 = std::env::var("ProgramFiles(x86)").unwrap_or_default();
        vec![
            // Git for Windows — standard install paths
            format!("{programfiles}\\Git\\cmd\\{name}.exe"),
            format!("{programfiles_x86}\\Git\\cmd\\{name}.exe"),
            format!("{localappdata}\\Programs\\Git\\cmd\\{name}.exe"),
            // Scoop package manager
            format!("{home}\\scoop\\shims\\{name}.exe"),
            // Cargo, local bin
            format!("{home}\\.cargo\\bin\\{name}.exe"),
            format!("{home}\\.local\\bin\\{name}.exe"),
            // Generic program locations
            format!("{localappdata}\\Programs\\{name}\\{name}.exe"),
            format!("{programfiles}\\{name}\\{name}.exe"),
            // Ollama installs to LOCALAPPDATA on Windows
            format!("{localappdata}\\Programs\\Ollama\\{name}.exe"),
            // uv installs via pip/pipx
            format!("{home}\\AppData\\Roaming\\Python\\Scripts\\{name}.exe"),
        ]
    };

    for path in &candidates {
        if std::path::Path::new(path).exists() {
            return path.clone();
        }
    }

    // Fallback: ask the OS to find it on PATH.
    // On Windows this uses `where.exe`, on Unix `which`.
    #[cfg(target_os = "windows")]
    {
        let mut cmd = std::process::Command::new("where");
        prepare_background_std_command(&mut cmd);
        if let Ok(output) = cmd.arg(format!("{name}.exe")).output() {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if let Some(first_line) = stdout.lines().next() {
                    let p = first_line.trim();
                    if !p.is_empty() && std::path::Path::new(p).exists() {
                        return p.to_string();
                    }
                }
            }
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let mut cmd = std::process::Command::new("which");
        prepare_background_std_command(&mut cmd);
        if let Ok(output) = cmd.arg(name).output() {
            if output.status.success() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                if let Some(first_line) = stdout.lines().next() {
                    let p = first_line.trim();
                    if !p.is_empty() && std::path::Path::new(p).exists() {
                        return p.to_string();
                    }
                }
            }
        }
    }

    name.to_string()
}

/// Find the OpenJarvis project root (contains pyproject.toml).
/// Checks OPENJARVIS_ROOT env var, the checkout beside the executable,
/// then walks up from the executable before probing common clone locations.
fn find_project_root() -> Option<std::path::PathBuf> {
    // 1. Explicit env var override
    if let Ok(root) = std::env::var("OPENJARVIS_ROOT") {
        let path = std::path::PathBuf::from(&root);
        if path.join("pyproject.toml").exists() {
            return Some(path);
        }
    }

    // 2. Find the checkout associated with this executable before considering
    //    unrelated clones elsewhere on the machine.
    if let Ok(exe) = std::env::current_exe() {
        if let Some(root) = project_root_near_executable(&exe) {
            return Some(root);
        }
    }

    // Reuse the dedicated first-run clone on later launches.
    let managed_checkout = backend_checkout_target(&std::path::PathBuf::from(home_dir()));
    if managed_checkout.join("pyproject.toml").is_file() {
        return Some(managed_checkout);
    }

    // 4. Fallback: well-known direct paths
    let home = home_dir();
    let direct = [
        format!("{home}/OpenJarvis"),
        format!("{home}/projects/hazy/OpenJarvis"),
        format!("{home}/projects/OpenJarvis"),
        format!("{home}/src/OpenJarvis"),
        format!("{home}/Documents/OpenJarvis"),
        format!("{home}/Desktop/OpenJarvis"),
        format!("{home}/Developer/OpenJarvis"),
        format!("{home}/dev/OpenJarvis"),
        format!("{home}/Code/OpenJarvis"),
        format!("{home}/code/OpenJarvis"),
        format!("{home}/repos/OpenJarvis"),
        format!("{home}/github/OpenJarvis"),
    ];
    for p in &direct {
        let path = std::path::PathBuf::from(p);
        if path.join("pyproject.toml").exists() {
            return Some(path);
        }
    }

    // 5. Shallow scan: look for OpenJarvis one level inside common parent dirs.
    //    This catches clones like ~/Documents/my-stuff/OpenJarvis without
    //    needing to enumerate every possible intermediate folder.
    let scan_parents = [
        format!("{home}/Documents"),
        format!("{home}/Desktop"),
        format!("{home}/Developer"),
        format!("{home}/projects"),
        format!("{home}/repos"),
        format!("{home}/src"),
        format!("{home}/Code"),
        format!("{home}/code"),
        format!("{home}/dev"),
        format!("{home}/github"),
    ];
    for parent in &scan_parents {
        let parent_path = std::path::PathBuf::from(parent);
        if let Ok(entries) = std::fs::read_dir(&parent_path) {
            for entry in entries.flatten() {
                let candidate = entry.path().join("OpenJarvis");
                if candidate.join("pyproject.toml").exists() {
                    return Some(candidate);
                }
                // Also check if the entry itself is OpenJarvis (case-insensitive match)
                if let Some(name) = entry.file_name().to_str() {
                    if name.eq_ignore_ascii_case("openjarvis")
                        && entry.path().join("pyproject.toml").exists()
                    {
                        return Some(entry.path());
                    }
                }
            }
        }
    }

    None
}

/// Dedicated clone location for the Python backend. Keep this separate from
/// the common `~/OpenJarvis` path, which may already belong to the user and
/// must never be treated as disposable installer state.
fn backend_checkout_target(home: &std::path::Path) -> std::path::PathBuf {
    home.join(".openjarvis").join("source")
}

fn project_root_near_executable(exe: &std::path::Path) -> Option<std::path::PathBuf> {
    let exe_dir = exe.parent()?;

    if exe_dir.join("pyproject.toml").is_file() {
        return Some(exe_dir.to_path_buf());
    }

    // The Windows installer places the desktop executable in OpenJarvis/ and
    // clones the matching Python backend into OpenJarvis/src/.
    let installed_checkout = exe_dir.join("src");
    if installed_checkout.join("pyproject.toml").is_file() {
        return Some(installed_checkout);
    }

    // Development builds and app bundles may sit inside the checkout.
    let mut dir = exe_dir.parent();
    for _ in 1..8 {
        let current = dir?;
        if current.join("pyproject.toml").is_file() {
            return Some(current.to_path_buf());
        }
        dir = current.parent();
    }

    None
}

// ---------------------------------------------------------------------------
// BackendManager — owns the Ollama + Jarvis server child processes
// ---------------------------------------------------------------------------

struct ChildHandle {
    child: tokio::process::Child,
}

impl ChildHandle {
    async fn kill(&mut self) {
        #[cfg(target_os = "windows")]
        if let Some(pid) = self.child.id() {
            // `uv run` launches Python and the server as descendants. Killing
            // only uv leaves those processes listening on port 8000, so stop
            // the complete tree rooted at this app-owned child PID.
            let mut command = tokio::process::Command::new("taskkill.exe");
            command.args(["/PID", &pid.to_string(), "/T", "/F"]);
            prepare_background_command(&mut command);
            let _ = command.output().await;
        }
        let _ = self.child.kill().await;
        let _ = self.child.wait().await;
    }
}

/// Spawn a subprocess whose lifetime cannot escape the async operation that
/// created it.  Tokio's default is `kill_on_drop(false)`, which means aborting
/// the boot task in the small window between `spawn()` and storing the child in
/// `BackendManager` would detach it.  The same default also lets one-shot boot
/// commands (`git clone`, `uv sync`, extension verification) continue after a
/// source reset.  Every subprocess on the boot path must opt in here (or call
/// `kill_on_drop(true)` before `output()`).
fn spawn_owned_child(cmd: &mut tokio::process::Command) -> std::io::Result<tokio::process::Child> {
    prepare_background_command(cmd);
    cmd.kill_on_drop(true);
    cmd.spawn()
}

/// Keep CLI helpers from opening console windows when launched by the GUI app.
/// Their output is captured or discarded by each call site and surfaced in
/// setup status when it matters.
fn prepare_background_command(cmd: &mut tokio::process::Command) {
    #[cfg(target_os = "windows")]
    cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
}

fn prepare_background_std_command(cmd: &mut std::process::Command) {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
    #[cfg(not(target_os = "windows"))]
    let _ = cmd;
}

/// Rolling buffer holding the most recent ~16 KB of jarvis stderr.
///
/// Populated by a background drainer task spawned at boot so the pipe
/// never fills and back-pressures `jarvis serve`; consumed by the boot
/// path when surfacing failure messages.
type StderrTail = Arc<Mutex<Vec<u8>>>;

const STDERR_TAIL_LIMIT: usize = 16 * 1024;

struct BackendManager {
    ollama: Option<ChildHandle>,
    jarvis: Option<ChildHandle>,
    jarvis_stderr_tail: StderrTail,
    boot_task: Option<tauri::async_runtime::JoinHandle<()>>,
}

impl Default for BackendManager {
    fn default() -> Self {
        Self {
            ollama: None,
            jarvis: None,
            jarvis_stderr_tail: Arc::new(Mutex::new(Vec::new())),
            boot_task: None,
        }
    }
}

impl BackendManager {
    async fn stop_all(&mut self) {
        if let Some(task) = self.boot_task.take() {
            task.abort();
            // `abort()` only requests cancellation.  Await it before touching
            // children or returning so the boot future has dropped any local,
            // not-yet-registered child and cannot write config after reset.
            let _ = task.await;
        }
        if let Some(ref mut h) = self.jarvis {
            h.kill().await;
        }
        self.jarvis = None;
        if let Some(ref mut h) = self.ollama {
            h.kill().await;
        }
        self.ollama = None;
    }
}

type SharedBackend = Arc<Mutex<BackendManager>>;

async fn stop_owned_jarvis_backend(backend: &SharedBackend) {
    let child = backend.lock().await.jarvis.take();
    if let Some(mut child) = child {
        child.kill().await;
    }
}

#[derive(Clone)]
/// Per-launch MAC key shared only with the backend child started by this app.
/// It does not isolate hostile code running as the same Windows user; such
/// code may inspect same-user process state. C4/C7 remain required for a
/// stronger cross-principal boundary.
struct ApprovalSession {
    key: [u8; 32],
}

impl ApprovalSession {
    fn new() -> Result<Self, String> {
        let mut key = [0u8; 32];
        getrandom::fill(&mut key)
            .map_err(|_| "Operating system random source unavailable".to_string())?;
        Ok(Self { key })
    }

    fn key_hex(&self) -> String {
        self.key.iter().map(|b| format!("{b:02x}")).collect()
    }
}

type SharedApprovalSession = Arc<Option<ApprovalSession>>;

static V2_NATIVE_REVIEW_ACTIVE: AtomicBool = AtomicBool::new(false);

struct V2NativeReviewGuard;

impl Drop for V2NativeReviewGuard {
    fn drop(&mut self) {
        V2_NATIVE_REVIEW_ACTIVE.store(false, Ordering::Release);
    }
}

fn begin_v2_native_review() -> Option<V2NativeReviewGuard> {
    V2_NATIVE_REVIEW_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| V2NativeReviewGuard)
}

/// Spawn exactly one tracked boot task. Keeping its handle lets recovery
/// abort an in-flight endpoint check/model download before killing children.
async fn start_managed_boot(
    backend: SharedBackend,
    status: SharedStatus,
    approval_session: SharedApprovalSession,
) {
    let mut manager = backend.lock().await;
    if let Some(task) = manager.boot_task.take() {
        task.abort();
        let _ = task.await;
    }
    let task_backend = backend.clone();
    let task = tauri::async_runtime::spawn(boot_backend(task_backend, status, approval_session));
    manager.boot_task = Some(task);
}

// ---------------------------------------------------------------------------
// Setup status (reported to frontend)
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, Clone)]
struct SetupStatus {
    phase: String,
    detail: String,
    /// Coarse end-to-end milestones; `None` means the current operation has
    /// no measurable percentage and the UI should show indeterminate work.
    progress_percent: Option<u8>,
    ollama_ready: bool,
    server_ready: bool,
    /// True only when this Tauri instance launched the backend with its private
    /// approval-session key. An attached server is never trusted for approvals.
    native_approval_ready: bool,
    model_ready: bool,
    error: Option<String>,
    /// "unconfigured" | "ollama" | "custom" — lets the setup UI choose
    /// between the consent screen and source-aware progress labels.
    source: String,
    /// A fresh desktop install must collect an explicit source choice before
    /// any inference process is allowed to start.
    requires_source: bool,
}

impl Default for SetupStatus {
    fn default() -> Self {
        Self {
            phase: "awaiting_source".into(),
            detail: "Choose where OpenJarvis should run models.".into(),
            progress_percent: None,
            ollama_ready: false,
            server_ready: false,
            native_approval_ready: false,
            model_ready: false,
            error: None,
            source: "unconfigured".into(),
            requires_source: true,
        }
    }
}

impl SetupStatus {
    fn starting(cfg: &InferenceConfig) -> Self {
        Self {
            phase: "starting".into(),
            detail: "Initializing...".into(),
            progress_percent: Some(0),
            source: match cfg.kind {
                SourceKind::Ollama => "ollama",
                SourceKind::Custom => "custom",
            }
            .into(),
            requires_source: false,
            ..Self::default()
        }
    }
}

type SharedStatus = Arc<Mutex<SetupStatus>>;

struct CancelOnDropTask(tauri::async_runtime::JoinHandle<()>);

impl CancelOnDropTask {
    fn abort(&self) {
        self.0.abort();
    }
}

impl Drop for CancelOnDropTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn spawn_elapsed_status(status: SharedStatus, operation: &'static str) -> CancelOnDropTask {
    CancelOnDropTask(tauri::async_runtime::spawn(async move {
        let started = std::time::Instant::now();
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            let elapsed = started.elapsed().as_secs();
            let elapsed_text = if elapsed >= 60 {
                format!("{}m {}s", elapsed / 60, elapsed % 60)
            } else {
                format!("{}s", elapsed)
            };
            let mut current = status.lock().await;
            if current.error.is_some() || current.phase == "ready" {
                return;
            }
            current.detail = format!("{} — {} elapsed, still working", operation, elapsed_text);
        }
    }))
}

// ---------------------------------------------------------------------------
// Health-check helpers
// ---------------------------------------------------------------------------

async fn wait_for_url(url: &str, timeout: Duration) -> bool {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if let Ok(resp) = client.get(url).send().await {
            if resp.status().is_success() {
                return true;
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    false
}

/// True if a custom OpenAI-compatible endpoint answers at all (any HTTP
/// status counts — even a 404 proves the server is up). `host` is the bare
/// base URL; we probe `<host>/v1/models`.
async fn endpoint_reachable(host: &str, timeout: Duration) -> bool {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(3))
        .build()
    {
        Ok(c) => c,
        Err(_) => return false,
    };
    let url = format!("{}/v1/models", host.trim_end_matches('/'));
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if client.get(&url).send().await.is_ok() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    false
}

/// Outcome of waiting for `jarvis serve` to become healthy.
///
/// Unlike [`wait_for_url`] this differentiates "server is up but degraded"
/// (HTTP 503 — usually inference engine failed to load) from "server never
/// came up" and from "child process died before serving anything", because
/// each needs a different user-facing message.
#[derive(Debug)]
enum JarvisStartResult {
    /// `/health` returned 2xx.
    Ready,
    /// Server replied 503. The body is the actionable message (typically
    /// "engine not ready" or a model-load error).
    ServiceUnavailable(String),
    /// The `jarvis serve` child exited before `/health` returned 2xx.
    EarlyExit { code: Option<i32>, stderr: String },
    /// Deadline elapsed without ever seeing 2xx or an early exit.
    Timeout,
}

#[derive(Debug, Eq, PartialEq)]
enum DesktopTaskRouteStatus {
    Ready,
    Unauthorized,
    MissingRoute,
    ServiceUnavailable,
    Unexpected(u16),
}

fn classify_desktop_task_route_status(status: u16) -> DesktopTaskRouteStatus {
    match status {
        200 => DesktopTaskRouteStatus::Ready,
        401 | 403 => DesktopTaskRouteStatus::Unauthorized,
        404 => DesktopTaskRouteStatus::MissingRoute,
        503 => DesktopTaskRouteStatus::ServiceUnavailable,
        other => DesktopTaskRouteStatus::Unexpected(other),
    }
}

fn desktop_task_route_error(status: DesktopTaskRouteStatus) -> String {
    match status {
        DesktopTaskRouteStatus::Ready => String::new(),
        DesktopTaskRouteStatus::Unauthorized => "The API server's task route rejected the configured authentication policy. Check OPENJARVIS_API_KEY and [server.auth].api_key, then restart the server.".into(),
        DesktopTaskRouteStatus::MissingRoute => "The API server is responding, but GET /v1/desktop/tasks is missing (HTTP 404). It is an incompatible or outdated OpenJarvis server. Stop it and let this desktop app start the backend from its managed source directory.".into(),
        DesktopTaskRouteStatus::ServiceUnavailable => "The API server has the desktop task route, but the Jarvis Core task service is unavailable (HTTP 503). Start a backend with the Jarvis Core integration configured.".into(),
        DesktopTaskRouteStatus::Unexpected(code) => format!("The API server's desktop task route returned HTTP {code}; the backend is not ready for desktop tasks."),
    }
}

/// Validate the task route and configured authentication against a listener
/// before treating it as the desktop backend. `/health` alone is not a
/// compatibility check: old or unrelated servers can also return 200 there.
async fn verify_desktop_task_api(
    client: &reqwest::Client,
    base: &str,
    api_key: Option<&str>,
    expected_instance_id: Option<&str>,
) -> Result<(), String> {
    let url = format!("{}/v1/desktop/tasks", base.trim_end_matches('/'));
    if api_key.is_some() {
        let unauthenticated =
            client.get(&url).send().await.map_err(|_| {
                "Could not reach the desktop task route on the API server".to_string()
            })?;
        match classify_desktop_task_route_status(unauthenticated.status().as_u16()) {
            DesktopTaskRouteStatus::Unauthorized => {}
            DesktopTaskRouteStatus::Ready => {
                return Err("An API key is configured, but the server did not require it for GET /v1/desktop/tasks. Refusing to attach to a backend that does not enforce the configured authentication policy.".into());
            }
            other => return Err(desktop_task_route_error(other)),
        }
    }

    let response = apply_server_auth(client.get(&url), api_key)
        .send()
        .await
        .map_err(|_| "Could not reach the desktop task route on the API server".to_string())?;
    let route_status = classify_desktop_task_route_status(response.status().as_u16());
    if route_status != DesktopTaskRouteStatus::Ready {
        return Err(desktop_task_route_error(route_status));
    }
    let task_api_version = response
        .headers()
        .get("x-openjarvis-desktop-task-api")
        .and_then(|value| value.to_str().ok());
    if task_api_version != Some(DESKTOP_TASK_API_VERSION) {
        return Err("The API server does not advertise the required desktop task API version; refusing to attach to a stale or unrelated service".into());
    }
    if let Some(expected) = expected_instance_id {
        let actual = response
            .headers()
            .get("x-openjarvis-desktop-instance")
            .and_then(|value| value.to_str().ok());
        if actual != Some(expected) {
            return Err("The task API responded, but it did not come from this desktop startup instance; refusing to claim backend ownership".into());
        }
    }

    let task_list: serde_json::Value = response.json().await.map_err(|_| {
        "The desktop task route did not return a JSON task list; refusing to attach to this server".to_string()
    })?;
    if !valid_desktop_task_list(&task_list) {
        return Err("The desktop task route returned an incompatible task-list schema".into());
    }

    let openapi_url = format!("{}/openapi.json", base.trim_end_matches('/'));
    let openapi_response = apply_server_auth(client.get(&openapi_url), api_key)
        .send()
        .await
        .map_err(|_| "Could not validate the API server's OpenAPI identity".to_string())?;
    if openapi_response.status() != reqwest::StatusCode::OK {
        return Err(format!(
            "The API server's OpenAPI document returned HTTP {}; refusing to attach to an unverified server",
            openapi_response.status().as_u16()
        ));
    }
    let openapi: serde_json::Value = openapi_response.json().await.map_err(|_| {
        "The API server returned an invalid OpenAPI document; refusing to attach to it".to_string()
    })?;
    let has_task_route = openapi
        .get("paths")
        .and_then(|paths| paths.get("/v1/desktop/tasks"))
        .and_then(|route| route.get("get"))
        .is_some();
    let title = openapi
        .pointer("/info/title")
        .and_then(serde_json::Value::as_str);
    if title != Some("OpenJarvis API") || !has_task_route {
        return Err("The server does not identify itself as the OpenJarvis API with the desktop task-list route in its OpenAPI schema; refusing to attach to an unrelated or incompatible service".into());
    }
    Ok(())
}

fn valid_desktop_task_list(value: &serde_json::Value) -> bool {
    let Some(tasks) = value.as_array() else {
        return false;
    };
    tasks.iter().all(|entry| {
        let Some(task) = entry.get("task") else {
            return false;
        };
        let task_id = task.get("task_id").and_then(serde_json::Value::as_str);
        let plan_digest = task.get("plan_digest").and_then(serde_json::Value::as_str);
        let task_fields_valid = task
            .get("task_id")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|v| !v.is_empty())
            && task
                .get("state")
                .and_then(serde_json::Value::as_str)
                .is_some()
            && task
                .get("goal_summary")
                .and_then(serde_json::Value::as_str)
                .is_some()
            && task
                .get("plan_digest")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|v| !v.is_empty());
        let actions_valid = entry
            .get("actions")
            .and_then(serde_json::Value::as_array)
            .is_some_and(|actions| {
                actions.iter().all(|action| {
                    let effects_valid = action
                        .get("expected_effects")
                        .and_then(serde_json::Value::as_array)
                        .is_some_and(|effects| {
                            effects.iter().all(|effect| {
                                effect
                                    .get("predicate_id")
                                    .and_then(serde_json::Value::as_str)
                                    .is_some()
                                    && effect
                                        .get("parameters")
                                        .is_some_and(serde_json::Value::is_object)
                            })
                        });
                    action
                        .get("action_id")
                        .and_then(serde_json::Value::as_str)
                        .is_some()
                        && action.get("task_id").and_then(serde_json::Value::as_str) == task_id
                        && action
                            .get("task_plan_digest")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|digest| {
                                Some(digest) == plan_digest
                                    || (actions.len() == 1 && digest.is_empty())
                            })
                        && action
                            .get("sequence_index")
                            .and_then(serde_json::Value::as_u64)
                            .is_some()
                        && action
                            .get("operation")
                            .and_then(serde_json::Value::as_str)
                            .is_some()
                        && action
                            .get("risk_class")
                            .and_then(serde_json::Value::as_str)
                            .is_some()
                        && action
                            .get("externally_consequential")
                            .and_then(serde_json::Value::as_bool)
                            .is_some()
                        && action
                            .get("idempotency")
                            .and_then(serde_json::Value::as_str)
                            .is_some()
                        && action
                            .get("target")
                            .and_then(|target| target.get("semantic_locator"))
                            .is_some_and(serde_json::Value::is_object)
                        && action
                            .get("arguments")
                            .is_some_and(serde_json::Value::is_object)
                        && effects_valid
                })
            });
        task_fields_valid && actions_valid
    })
}

/// Spawn a detached task that continuously drains `jarvis serve`'s
/// stderr into a rolling tail buffer.
///
/// We MUST keep reading stderr for as long as the child runs — `jarvis
/// serve` is chatty (engine load progress, request logs), and the OS
/// pipe buffer is small (4 KB on Windows, 64 KB on Linux). Once full,
/// the child's next stderr write blocks indefinitely and the server
/// hangs mid-operation. The drainer reads in chunks and keeps only the
/// last `STDERR_TAIL_LIMIT` bytes — enough to surface a tail trace if
/// the child later dies, without unbounded memory growth.
///
/// Returns immediately after spawning the task; the task ends naturally
/// when the child closes stderr (i.e. exits).
fn spawn_jarvis_stderr_drainer(mut stderr: tokio::process::ChildStderr, tail: StderrTail) {
    use tokio::io::AsyncReadExt;
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            match stderr.read(&mut buf).await {
                Ok(0) => break,  // EOF — child closed stderr
                Err(_) => break, // pipe broke — also done
                Ok(n) => {
                    let mut t = tail.lock().await;
                    t.extend_from_slice(&buf[..n]);
                    if t.len() > STDERR_TAIL_LIMIT {
                        let drop_n = t.len() - STDERR_TAIL_LIMIT;
                        t.drain(..drop_n);
                    }
                }
            }
        }
    });
}

/// Read whatever the stderr drainer has buffered so far.
///
/// Safe to call at any time; returns an empty string before the
/// drainer has seen any bytes. Trimmed.
async fn read_jarvis_stderr_tail(backend: &SharedBackend) -> String {
    let tail = backend.lock().await.jarvis_stderr_tail.clone();
    let bytes = tail.lock().await.clone();
    String::from_utf8_lossy(&bytes).trim().to_string()
}

/// Poll `jarvis serve` health, watching the child process state so we
/// never wait 10 minutes for a process that crashed in the first second.
async fn wait_for_jarvis_health(
    url: &str,
    timeout: Duration,
    backend: &SharedBackend,
) -> JarvisStartResult {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
    {
        Ok(c) => c,
        Err(_) => return JarvisStartResult::Timeout,
    };
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        // 1. Has the child already exited? `try_wait` is non-blocking; on
        // Windows where uv / python / the Rust extension can fail to load
        // very fast, this catches the crash within ~500ms instead of after
        // the full HTTP timeout window.
        let exit_status = {
            let mut mgr = backend.lock().await;
            match mgr.jarvis.as_mut() {
                Some(h) => h.child.try_wait().ok().flatten(),
                None => None,
            }
        };
        if let Some(status) = exit_status {
            let stderr = read_jarvis_stderr_tail(backend).await;
            return JarvisStartResult::EarlyExit {
                code: status.code(),
                stderr,
            };
        }

        // 2. Try the health endpoint.
        match client.get(url).send().await {
            Ok(resp) => {
                let status = resp.status();
                if status.is_success() {
                    return JarvisStartResult::Ready;
                }
                if status == reqwest::StatusCode::SERVICE_UNAVAILABLE {
                    // Server is up but the inference engine is not. This
                    // is a terminal-for-us state — polling won't change
                    // anything; the user has to fix their engine config.
                    let body = resp.text().await.unwrap_or_default();
                    return JarvisStartResult::ServiceUnavailable(body);
                }
                // Other non-2xx (e.g. 404 during a brief routing-table
                // warmup window) — fall through and keep polling.
            }
            Err(_) => {
                // Connection refused / DNS / timeout — server still
                // booting. Keep polling.
            }
        }

        if tokio::time::Instant::now() >= deadline {
            return JarvisStartResult::Timeout;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

async fn ollama_has_model(model: &str) -> bool {
    let models = ollama_model_names().await;
    matching_installed_model(&models, model).is_some()
}

fn parse_ollama_model_names(body: &serde_json::Value) -> Vec<String> {
    body.get("models")
        .and_then(|m| m.as_array())
        .map(|models| {
            models
                .iter()
                .filter_map(|m| {
                    m.get("name")
                        .or_else(|| m.get("model"))
                        .and_then(|n| n.as_str())
                })
                .filter(|name| !name.trim().is_empty())
                .map(|name| name.to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn model_names_match(installed: &str, requested: &str) -> bool {
    installed == requested
        || installed.strip_suffix(":latest") == Some(requested)
        || requested.strip_suffix(":latest") == Some(installed)
}

fn matching_installed_model(models: &[String], requested: &str) -> Option<String> {
    models
        .iter()
        .find(|model| model_names_match(model, requested))
        .cloned()
}

fn model_name_looks_embedding_only(model: &str) -> bool {
    let name = model.to_ascii_lowercase();
    [
        "embed",
        "embedding",
        "rerank",
        "minilm",
        "bge-",
        "bge_",
        "e5-",
        "e5_",
    ]
    .iter()
    .any(|marker| name.contains(marker))
}

fn preferred_installed_model(models: &[String]) -> Option<String> {
    models
        .iter()
        .find(|model| !model.trim().is_empty() && !model_name_looks_embedding_only(model))
        .or_else(|| models.iter().find(|model| !model.trim().is_empty()))
        .cloned()
}

fn startup_installed_model(requested_model: &str, installed_models: &[String]) -> Option<String> {
    matching_installed_model(installed_models, requested_model)
        .or_else(|| preferred_installed_model(installed_models))
}

fn should_persist_resolved_model(cfg: &InferenceConfig) -> bool {
    cfg.model
        .as_deref()
        .map(|model| model.trim().is_empty())
        .unwrap_or(true)
}

async fn ollama_model_names() -> Vec<String> {
    let url = format!("http://127.0.0.1:{}/api/tags", OLLAMA_PORT);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    if let Ok(resp) = client.get(&url).send().await {
        if let Ok(body) = resp.json::<serde_json::Value>().await {
            return parse_ollama_model_names(&body);
        }
    }
    Vec::new()
}

async fn pull_model(model: &str) -> Result<(), String> {
    let url = format!("http://127.0.0.1:{}/api/pull", OLLAMA_PORT);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(&url)
        .json(&serde_json::json!({"name": model, "stream": false}))
        .send()
        .await
        .map_err(|e| format!("Pull request failed: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Pull returned status {}", resp.status()));
    }
    Ok(())
}

fn model_download_layer_percent(completed: u64, total: u64) -> Option<u8> {
    if total == 0 {
        return None;
    }
    Some((completed.min(total).saturating_mul(100) / total) as u8)
}

async fn update_model_pull_status(
    status: &SharedStatus,
    value: &serde_json::Value,
    model: &str,
) -> Result<(), String> {
    if let Some(error) = value.get("error").and_then(serde_json::Value::as_str) {
        return Err(error.to_string());
    }
    let message = value
        .get("status")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("Downloading model...");
    let mut s = status.lock().await;
    if let (Some(completed), Some(total)) = (
        value.get("completed").and_then(serde_json::Value::as_u64),
        value.get("total").and_then(serde_json::Value::as_u64),
    ) {
        if let Some(percent) = model_download_layer_percent(completed, total) {
            // Ollama reports progress for the active blob, and may reset the
            // byte counters when it moves to the next layer. Show that exact
            // layer percentage while keeping overall setup indeterminate.
            s.progress_percent = None;
            s.detail = format!("Downloading {} (current layer: {}%)", model, percent);
            return Ok(());
        }
    }
    s.progress_percent = None;
    s.detail = format!("{} ({})", model, message);
    Ok(())
}

/// Ollama's streaming pull protocol reports completed/total byte counts.
/// Consume those reports for real model-download progress rather than
/// estimating from elapsed time.
async fn pull_model_with_progress(model: &str, status: &SharedStatus) -> Result<(), String> {
    let url = format!("http://127.0.0.1:{}/api/pull", OLLAMA_PORT);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(600))
        .build()
        .map_err(|e| e.to_string())?;
    let mut response = client
        .post(&url)
        .json(&serde_json::json!({"name": model, "stream": true}))
        .send()
        .await
        .map_err(|e| format!("Pull request failed: {}", e))?;
    if !response.status().is_success() {
        return Err(format!("Pull returned status {}", response.status()));
    }

    let mut pending = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("Reading model download progress failed: {}", e))?
    {
        pending.extend_from_slice(&chunk);
        while let Some(newline) = pending.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = pending.drain(..=newline).collect();
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&line) {
                update_model_pull_status(status, &value, model).await?;
            }
        }
    }
    if !pending.is_empty() {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&pending) {
            update_model_pull_status(status, &value, model).await?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// uv sync error formatting (pure helpers — unit-tested, see #331)
// ---------------------------------------------------------------------------

/// Last `max_chars` characters of a `uv sync` stderr stream, trimmed.
///
/// uv's actionable diagnostic almost always lands at the tail of the
/// stream, so when surfacing a failure to the user we show the end, not
/// the (usually noisy progress-spinner) beginning. Operates on `char`
/// boundaries so it never splits a multi-byte UTF-8 codepoint — important
/// because Windows consoles emit non-ASCII (cp9xx) bytes.
fn uv_sync_stderr_tail(stderr: &str, max_chars: usize) -> String {
    let total = stderr.chars().count();
    let skip = total.saturating_sub(max_chars);
    stderr
        .chars()
        .skip(skip)
        .collect::<String>()
        .trim()
        .to_string()
}

/// Error message shown when `uv sync` runs but exits non-zero (#331).
///
/// `exit_code` is `None` when the process was terminated by a signal with
/// no exit code (rendered as "unknown" rather than a misleading -1).
fn format_uv_sync_failure(root: &std::path::Path, exit_code: Option<i32>, stderr: &str) -> String {
    let code = exit_code
        .map(|c| c.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let tail = uv_sync_stderr_tail(stderr, 800);
    let rust_hint = if looks_like_rust_extension_build_error(stderr) {
        format!("\n\n{}", rust_toolchain_install_hint())
    } else {
        String::new()
    };
    format!(
        "`uv sync` failed in {} (exit {}). Last output:\n\n{}\n\n\
         Try opening a terminal in that directory and running \
         `{}` manually for the full output.{}",
        root.display(),
        code,
        tail,
        DESKTOP_UV_SYNC_COMMAND,
        rust_hint,
    )
}

/// Strip AppImage-injected environment from a subprocess command (#455).
///
/// When the OpenJarvis desktop binary is shipped as an AppImage, the AppImage
/// runtime sets `LD_LIBRARY_PATH` (and friends) to the extracted-to-/tmp
/// bundled lib dir. Any child we spawn inherits that env by default — but the
/// children we spawn (`uv`, `ollama`, `git`) live outside the AppImage and
/// must NOT load their shared libraries from the AppImage's bundle. The
/// classic symptom: `uv` finds `python3`, `python3` tries to `import numpy`,
/// numpy's `.so` files try to dlopen libstdc++/libssl/libcrypto, the linker
/// picks the AppImage's versions which were built against a different glibc
/// or libcrypto API, and python dies silently — before any startup log
/// reaches us. The user sees "API Server — starting server..." forever.
///
/// Fix: when we detect we're inside an AppImage (the AppImage runtime sets
/// `$APPIMAGE` to the original image path), strip the leaked env vars before
/// spawn. Conditional on `APPIMAGE` being set so regular Linux installs that
/// legitimately use `LD_LIBRARY_PATH` are untouched. The AppImage environment
/// cleanup is Linux-only; the Windows path also suppresses child console windows.
#[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
fn prepare_subprocess_for_appimage(cmd: &mut tokio::process::Command) {
    prepare_background_command(cmd);
    #[cfg(target_os = "linux")]
    {
        if std::env::var_os("APPIMAGE").is_some() {
            cmd.env_remove("LD_LIBRARY_PATH");
            cmd.env_remove("LD_PRELOAD");
            cmd.env_remove("APPIMAGE");
            cmd.env_remove("APPIMAGE_UUID");
            cmd.env_remove("APPDIR");
            cmd.env_remove("ARGV0");
        }
    }
}

/// Error message shown when `uv sync` can't even be spawned (#331) —
/// e.g. the resolved `uv` binary doesn't exist or isn't executable.
fn format_uv_sync_spawn_error(root: &std::path::Path, uv_bin: &str, err: &str) -> String {
    format!(
        "Could not run `uv sync`: {}. Verify uv is installed at \
         `{}` and the OpenJarvis repo is at `{}`.",
        err,
        uv_bin,
        root.display(),
    )
}

fn rust_toolchain_install_hint() -> &'static str {
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    return "The desktop app needs Rust and Visual Studio Build Tools with the x64 C++ workload \
            for its x64 Python backend. Install Rust from https://rustup.rs, run \
            `rustup target add --toolchain stable x86_64-pc-windows-msvc`, then relaunch.";
    #[cfg(not(all(target_os = "windows", target_arch = "aarch64")))]
    "The desktop app needs the Rust toolchain to build `openjarvis_rust`. \
     Install Rust from https://rustup.rs. On Windows, also install Visual Studio \
     Build Tools with the C++ workload, then relaunch."
}

/// Windows ARM64 runs the current Python dependency stack under x64 emulation:
/// the locked numpy/pyarrow and speech wheels do not support win_arm64.
/// The Tauri shell and bundled Ollama remain native ARM64 processes.
#[cfg_attr(
    not(all(target_os = "windows", target_arch = "aarch64")),
    allow(unused_variables)
)]
fn prepare_backend_python(cmd: &mut tokio::process::Command) {
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        cmd.env("UV_PYTHON", "cpython-3.12-windows-x86_64-none");
        // The PyO3 module must match the interpreter, not the desktop shell.
        cmd.env("CARGO_BUILD_TARGET", "x86_64-pc-windows-msvc");
        // Use the same stable compiler where the x64 target was installed,
        // rather than selecting a separate toolchain through the MSRV pin.
        cmd.env("RUSTUP_TOOLCHAIN", "stable");
        // PyO3 cannot infer the target interpreter's ABI across host arches.
        cmd.env("PYO3_CROSS_PYTHON_VERSION", "3.12");
        cmd.env("PYO3_CROSS_PYTHON_IMPLEMENTATION", "CPython");
    }
}

fn looks_like_rust_extension_build_error(stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    [
        "openjarvis-rust",
        "openjarvis_rust",
        "maturin",
        "cargo",
        "rustc",
        "link.exe",
        "visual studio",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn format_missing_rust_toolchain() -> String {
    format!(
        "Could not find Rust's `cargo` command. {}\n\n\
         If Rust is already installed, close and relaunch the desktop app so \
         PATH includes `~/.cargo/bin`.",
        rust_toolchain_install_hint(),
    )
}

fn format_extension_import_failure(root: &std::path::Path, stderr: &str) -> String {
    let tail = uv_sync_stderr_tail(stderr, 4000);
    format!(
        "`openjarvis_rust` is still not importable after building. Last output:\n\n{}\n\n\
         Run these manually for the full build log:\n\n\
           cd {}\n\
           {}\n\
           uv run python -c \"import openjarvis_rust\"",
        if tail.is_empty() {
            "(no stderr output)"
        } else {
            &tail
        },
        root.display(),
        DESKTOP_UV_SYNC_COMMAND,
    )
}

fn add_cargo_bin_to_path(cmd: &mut tokio::process::Command) {
    let mut paths: Vec<std::path::PathBuf> = std::env::var_os("PATH")
        .map(|path| std::env::split_paths(&path).collect())
        .unwrap_or_default();
    paths.insert(
        0,
        std::path::PathBuf::from(home_dir())
            .join(".cargo")
            .join("bin"),
    );
    if let Ok(joined) = std::env::join_paths(paths) {
        cmd.env("PATH", joined);
    }
}

async fn verify_openjarvis_rust_extension(
    root: &std::path::Path,
    uv_bin: &str,
) -> Result<(), String> {
    let mut cmd = tokio::process::Command::new(uv_bin);
    cmd.args(["run", "python", "-c", "import openjarvis_rust"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .current_dir(root);
    prepare_subprocess_for_appimage(&mut cmd);
    prepare_backend_python(&mut cmd);
    add_cargo_bin_to_path(&mut cmd);
    cmd.kill_on_drop(true);

    match cmd.output().await {
        Ok(out) if out.status.success() => Ok(()),
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            Err(format_extension_import_failure(root, &stderr))
        }
        Err(e) => Err(format!(
            "Could not verify `openjarvis_rust`: {}. Verify uv is installed at `{}`.",
            e, uv_bin
        )),
    }
}

fn port_owner_hint(port: u16) -> String {
    if cfg!(target_os = "windows") {
        format!("netstat -ano | findstr :{}", port)
    } else {
        format!("lsof -i :{}", port)
    }
}

fn format_port_unavailable(port: u16, reason: &str) -> String {
    format!(
        "Port {} is not available: {}. The desktop backend uses the fixed listener 127.0.0.1:{}. Stop the process using that port, then relaunch.\n\nTo identify it:\n  {}",
        port,
        reason,
        port,
        port_owner_hint(port),
    )
}

fn check_jarvis_port_available() -> Result<(), String> {
    check_port_available(JARVIS_PORT)
}

fn check_port_available(port: u16) -> Result<(), String> {
    match std::net::TcpListener::bind(("127.0.0.1", port)) {
        Ok(listener) => {
            drop(listener);
            Ok(())
        }
        Err(err) => Err(format_port_unavailable(port, &err.to_string())),
    }
}

// ---------------------------------------------------------------------------
// Backend boot sequence (runs in background after app launch)
// ---------------------------------------------------------------------------

async fn boot_backend(
    backend: SharedBackend,
    status: SharedStatus,
    approval_session: SharedApprovalSession,
) {
    // Never infer consent from a missing or malformed config. A fresh desktop
    // install must persist an explicit source choice before this function can
    // launch Ollama, contact a custom endpoint, or download a model.
    let Some(mut cfg) = read_configured_inference_config() else {
        *status.lock().await = SetupStatus::default();
        return;
    };
    let instance_id = match new_backend_instance_id() {
        Ok(id) => id,
        Err(error) => {
            let mut s = status.lock().await;
            s.error = Some(error);
            return;
        }
    };
    let mut pending_rollback = PendingInferenceRollback::new(&cfg);
    let plan = boot_plan(&cfg, total_ram_gb());
    {
        let mut s = status.lock().await;
        *s = SetupStatus::starting(&cfg);
        s.progress_percent = Some(3);
        s.source = match cfg.kind {
            SourceKind::Ollama => "ollama",
            SourceKind::Custom => "custom",
        }
        .into();
    }

    if let Ok(explicit_root) = std::env::var("OPENJARVIS_ROOT") {
        let path = std::path::PathBuf::from(&explicit_root);
        if !path.join("pyproject.toml").is_file() {
            let mut s = status.lock().await;
            s.error = Some(format!(
                "OPENJARVIS_ROOT points to {}, which does not contain pyproject.toml. Choose the OpenJarvis source checkout or clear OPENJARVIS_ROOT.",
                path.display()
            ));
            return;
        }
    }

    let mut project_root = find_project_root();
    let managed_target = backend_checkout_target(&std::path::PathBuf::from(home_dir()));
    if project_root.is_none()
        && managed_target.exists()
        && !managed_target.join("pyproject.toml").is_file()
    {
        let mut s = status.lock().await;
        s.error = Some(format!(
            "{} exists but is not an OpenJarvis checkout. OpenJarvis left it untouched. Set OPENJARVIS_ROOT to an existing checkout, or inspect and move this incomplete managed folder before retrying.",
            managed_target.display(),
        ));
        return;
    }

    // For the Ollama path, model resolution may fall back to FALLBACK_MODEL; we
    // record what is actually available here so the serve command below uses
    // it instead of the originally-planned tag. None on the custom path.
    let mut serve_model_override: Option<String> = None;

    if plan.launch_ollama {
        // Phase 1: Start Ollama
        {
            let mut s = status.lock().await;
            s.phase = "ollama".into();
            s.detail = "Starting inference engine...".into();
            s.progress_percent = Some(8);
        }

        // Try the bundled sidecar first, fall back to system ollama
        let ollama_child = {
            let ollama_bin = resolve_bin("ollama");
            let mut sidecar_cmd = tokio::process::Command::new(&ollama_bin);
            sidecar_cmd
                .arg("serve")
                .env("OLLAMA_HOST", format!("127.0.0.1:{}", OLLAMA_PORT))
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            // Avoid LD_LIBRARY_PATH leak when running inside an AppImage (#455).
            prepare_subprocess_for_appimage(&mut sidecar_cmd);
            match spawn_owned_child(&mut sidecar_cmd) {
                Ok(child) => Some(child),
                Err(_) => None,
            }
        };

        if let Some(child) = ollama_child {
            backend.lock().await.ollama = Some(ChildHandle { child });
        }

        let ollama_url = format!("http://127.0.0.1:{}/api/tags", OLLAMA_PORT);
        let engine_progress = spawn_elapsed_status(status.clone(), "Starting inference engine");
        let engine_ready = wait_for_url(&ollama_url, Duration::from_secs(30)).await;
        engine_progress.abort();
        if !engine_ready {
            let mut s = status.lock().await;
            s.error = Some("Could not start Ollama. Install it from https://ollama.com".into());
            return;
        }

        {
            let mut s = status.lock().await;
            s.ollama_ready = true;
            s.detail = "Inference engine ready.".into();
            s.progress_percent = Some(18);
        }

        // Phase 2: Resolve one model to serve. Prefer an installed model on
        // first run so startup does not depend on a download succeeding.
        let model = plan
            .model_to_pull
            .clone()
            .unwrap_or_else(|| STARTUP_MODEL.to_string());
        {
            let mut s = status.lock().await;
            s.phase = "model".into();
            s.detail = format!("Checking for {}...", model);
            s.progress_percent = Some(20);
        }

        let installed_models = ollama_model_names().await;
        let resolved_model = if let Some(installed) =
            startup_installed_model(&model, &installed_models)
        {
            installed
        } else {
            {
                let mut s = status.lock().await;
                s.detail = format!("Downloading {}... (this may take a minute)", model);
                s.progress_percent = Some(22);
            }
            match pull_model_with_progress(&model, &status).await {
                Ok(()) => model.clone(),
                Err(e) => {
                    eprintln!("Warning: failed to pull {}: {}", model, e);

                    // If a local model appeared while pulling, use it instead of
                    // making startup depend on another network pull.
                    if let Some(installed) = preferred_installed_model(&ollama_model_names().await)
                    {
                        installed
                    } else if ollama_has_model(FALLBACK_MODEL).await {
                        FALLBACK_MODEL.to_string()
                    } else {
                        {
                            let mut s = status.lock().await;
                            s.detail = format!("Downloading {}...", FALLBACK_MODEL);
                        }
                        if let Err(e2) = pull_model_with_progress(FALLBACK_MODEL, &status).await {
                            if let Some(installed) =
                                preferred_installed_model(&ollama_model_names().await)
                            {
                                installed
                            } else {
                                let mut s = status.lock().await;
                                s.error = Some(format!("Failed to download model: {}", e2));
                                return;
                            }
                        } else {
                            FALLBACK_MODEL.to_string()
                        }
                    }
                }
            }
        };

        if resolved_model != model {
            let mut s = status.lock().await;
            s.detail = format!("Using installed model {}.", resolved_model);
        }

        serve_model_override = Some(resolved_model.clone());

        // Persist only first-run/default resolution. If the user explicitly
        // configured a model, do not overwrite that choice with a temporary
        // fallback selected just to keep startup nonfatal.
        if should_persist_resolved_model(&cfg) {
            let mut persisted = cfg.clone();
            persisted.model = Some(resolved_model);
            if write_inference_config(&persisted).is_ok() {
                cfg = persisted;
            }
        }

        {
            let mut s = status.lock().await;
            s.model_ready = true;
            s.detail = "Model ready.".into();
            s.progress_percent = Some(56);
        }
    } else {
        // Custom OpenAI-compatible endpoint: never start Ollama, never download.
        let host = plan
            .engine_host
            .as_ref()
            .map(|(_, v)| v.clone())
            .unwrap_or_default();
        {
            let mut s = status.lock().await;
            s.phase = "model".into();
            s.detail = format!("Connecting to {}...", host);
            s.progress_percent = Some(12);
        }
        let endpoint_progress =
            spawn_elapsed_status(status.clone(), "Connecting to inference server");
        let endpoint_ready =
            !host.is_empty() && endpoint_reachable(&host, Duration::from_secs(15)).await;
        endpoint_progress.abort();
        if !endpoint_ready {
            let mut s = status.lock().await;
            s.error = Some(format!(
                "Could not reach your custom inference server at {}. \
                 Start the server (e.g. LM Studio), or choose Change inference source below.",
                if host.is_empty() {
                    "(no URL set)"
                } else {
                    host.as_str()
                }
            ));
            return;
        }
        // Point `jarvis serve` at the user's endpoint by writing the engine
        // host into ~/.openjarvis/config.toml (the env var alone is shadowed by
        // the engine's non-empty default host in the Python layer).
        if let Some((engine, host)) = &plan.engine_host {
            if let Err(e) = set_engine_host_in_config(engine, host) {
                let mut s = status.lock().await;
                s.error = Some(format!("Could not write engine config: {}", e));
                return;
            }
        }
        {
            let mut s = status.lock().await;
            s.ollama_ready = true;
            s.model_ready = true;
            s.detail = "Connected to custom endpoint.".into();
            s.progress_percent = Some(56);
        }
    }

    // Phase 3: Start jarvis serve
    {
        let mut s = status.lock().await;
        s.phase = "server".into();
        s.detail = "Starting API server...".into();
        s.progress_percent = Some(58);
    }

    let uv_bin = resolve_bin("uv");

    // Verify uv is actually installed. Concrete per-OS instructions —
    // the generic "install it from astral.sh" was the #1 source of
    // confusion on the Discord support thread; users couldn't tell whether
    // to use winget, scoop, pip, or the official installer.
    if !std::path::Path::new(&uv_bin).exists() && uv_bin == "uv" {
        let mut s = status.lock().await;
        #[cfg(target_os = "windows")]
        let msg = "Could not find 'uv' (Python package manager). \
                   To install on Windows, open PowerShell and run:\n\n\
                   powershell -ExecutionPolicy Bypass -c \"irm https://astral.sh/uv/install.ps1 | iex\"\n\n\
                   Then close and relaunch this app. \
                   (If the install completes but the app still can't find uv, \
                   you may need to log out and back in so PATH refreshes.)";
        #[cfg(target_os = "macos")]
        let msg = "Could not find 'uv' (Python package manager). \
                   To install on macOS, open Terminal and run:\n\n\
                   curl -LsSf https://astral.sh/uv/install.sh | sh\n\n\
                   Then relaunch this app.";
        #[cfg(target_os = "linux")]
        let msg = "Could not find 'uv' (Python package manager). \
                   To install on Linux, open a terminal and run:\n\n\
                   curl -LsSf https://astral.sh/uv/install.sh | sh\n\n\
                   Then relaunch this app.";
        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        let msg = "Could not find 'uv' (Python package manager). \
                   Install it from https://astral.sh/uv then relaunch.";
        s.error = Some(msg.into());
        return;
    }

    {
        let mut s = status.lock().await;
        s.detail = "Finding the OpenJarvis backend...".into();
        s.progress_percent = Some(60);
    }

    if project_root.is_none() {
        // Auto-clone on first launch
        let git_bin = resolve_bin("git");

        // Check that git is installed
        if !std::path::Path::new(&git_bin).exists() && git_bin == "git" {
            let mut s = status.lock().await;
            s.error = Some(
                "Could not find 'git'. \
                 Install it from https://git-scm.com then relaunch."
                    .into(),
            );
            return;
        }

        let target_path = backend_checkout_target(&std::path::PathBuf::from(home_dir()));
        let clone_target = target_path.display().to_string();

        if let Some(parent) = target_path.parent() {
            if let Err(error) = std::fs::create_dir_all(parent) {
                let mut s = status.lock().await;
                s.error = Some(format!(
                    "Could not prepare the OpenJarvis backend directory {}: {}",
                    parent.display(),
                    error
                ));
                return;
            }
        }

        // Never overwrite or recommend deleting an existing directory that is
        // not a checkout. Use an app-owned path and explain how to recover.
        if target_path.exists() && !target_path.join("pyproject.toml").exists() {
            let mut s = status.lock().await;
            s.error = Some(format!(
                "{} exists but is not an OpenJarvis checkout. OpenJarvis left it untouched. Set OPENJARVIS_ROOT to an existing checkout, or inspect and move this incomplete managed folder before retrying.",
                clone_target,
            ));
            return;
        }

        {
            let mut s = status.lock().await;
            s.detail = "Downloading OpenJarvis (first launch)...".into();
            s.progress_percent = Some(62);
        }

        let mut clone_cmd = tokio::process::Command::new(&git_bin);
        clone_cmd
            .args([
                "clone",
                "--depth",
                "1",
                "https://github.com/open-jarvis/OpenJarvis.git",
                &clone_target,
            ])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        prepare_subprocess_for_appimage(&mut clone_cmd);
        let clone_result = spawn_owned_child(&mut clone_cmd);
        let clone_progress = spawn_elapsed_status(status.clone(), "Downloading backend source");

        match clone_result {
            Ok(child) => match child.wait_with_output().await {
                Ok(output) if output.status.success() => {
                    clone_progress.abort();
                    project_root = Some(target_path);
                    let mut s = status.lock().await;
                    s.progress_percent = Some(68);
                }
                Ok(output) => {
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    let mut s = status.lock().await;
                    s.error = Some(format!(
                        "Failed to download OpenJarvis: {}. \
                         Clone manually: git clone https://github.com/open-jarvis/OpenJarvis.git {}",
                        stderr.trim(),
                        clone_target,
                    ));
                    return;
                }
                Err(e) => {
                    let mut s = status.lock().await;
                    s.error = Some(format!(
                        "Failed to download OpenJarvis: {}. \
                         Clone manually: git clone https://github.com/open-jarvis/OpenJarvis.git {}",
                        e, clone_target,
                    ));
                    return;
                }
            },
            Err(e) => {
                let mut s = status.lock().await;
                s.error = Some(format!(
                    "Could not run git: {}. \
                     Install git from https://git-scm.com then relaunch.",
                    e,
                ));
                return;
            }
        }
    }

    // If something is already serving on our port, decide what to do based
    // on what it actually responds with — don't blindly kill it (#455).
    //
    // The OLD behaviour was: any HTTP response (even 404) → `fuser -k 8000/tcp`
    // / `taskkill /PID /F`. That broke the legitimate case where a user had
    // already started `jarvis serve` in a terminal and then launched the
    // desktop app — the app killed their server, then raced to spawn its
    // own, sometimes losing the race and hanging.
    //
    // New behaviour, by response shape:
    //   * 2xx /health        — candidate server. Require the desktop task
    //                          route and the configured auth policy before
    //                          attaching; health alone is insufficient.
    //   * 503                — server is up but engine isn't ready. Surface
    //                          an actionable message; don't kill (matches
    //                          our wait_for_jarvis_health 503 contract).
    //   * any other status   — something else is listening on the port. Tell
    //                          the user via the error banner instead of
    //                          force-killing a foreign service.
    //   * Err (conn refused) — nothing is listening. Proceed to spawn.
    //
    // The route/auth check below rejects stale OpenJarvis versions and
    // unrelated services without killing the process that owns the port.
    {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(2))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();
        match client
            .get(format!("http://127.0.0.1:{}/health", JARVIS_PORT))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                // Confirm with a second probe — the first might have caught
                // a flickering server (engine half-loaded, dying mid-stop,
                // etc.) and we don't want to claim ready off a 2-second
                // snapshot. Small sleep between to give the server room.
                tokio::time::sleep(Duration::from_millis(500)).await;
                let confirm = client
                    .get(format!("http://127.0.0.1:{}/health", JARVIS_PORT))
                    .send()
                    .await
                    .map(|r| r.status().is_success())
                    .unwrap_or(false);
                if !confirm {
                    // First probe was 2xx but the second wasn't — fall
                    // through to the spawn path. The server probably went
                    // away between probes.
                    // (No early return — we want to spawn our own.)
                } else {
                    // A newly staged key may only enter a child process that
                    // this desktop instance launched. A listener that merely
                    // answers /health could be a port squatter; never POST or
                    // otherwise disclose the pending secret to it.
                    match pending_rollback.staged_credential_present() {
                        Ok(true) => {
                            let mut s = status.lock().await;
                            s.error = Some(format!(
                                "An API server is already running on port {}, but OpenJarvis cannot securely apply your new inference API key to a server it did not start. Stop that server, then try setup again.",
                                JARVIS_PORT,
                            ));
                            return;
                        }
                        Err(err) => {
                            let mut s = status.lock().await;
                            s.error = Some(format!(
                                "Could not verify the staged inference API key: {}",
                                err
                            ));
                            return;
                        }
                        Ok(false) => {}
                    }
                    let server_api_key = match configured_server_api_key() {
                        Ok(key) => key,
                        Err(error) => {
                            let mut s = status.lock().await;
                            s.error = Some(error);
                            return;
                        }
                    };
                    if let Err(error) = verify_desktop_task_api(
                        &client,
                        &format!("http://127.0.0.1:{}", JARVIS_PORT),
                        server_api_key.as_deref(),
                        None,
                    )
                    .await
                    {
                        let mut s = status.lock().await;
                        s.error = Some(format!(
                            "An API server is already running on port {}, but it cannot serve desktop tasks. {}\n\nTo identify it:\n  {}",
                            JARVIS_PORT,
                            error,
                            port_owner_hint(JARVIS_PORT),
                        ));
                        return;
                    }
                    // Attach to the existing healthy server. Mark every
                    // pre-spawn step done so the setup UI doesn't show a
                    // half-progress bar (model_ready / ollama_ready stay
                    // false otherwise because we skipped those steps).
                    if let Err(err) = pending_rollback.confirm(&mut cfg) {
                        let mut s = status.lock().await;
                        s.error = Some(format!("Could not confirm inference setup: {}", err));
                        return;
                    }
                    let mut s = status.lock().await;
                    s.phase = "ready".into();
                    s.detail =
                        format!("Connected to existing API server on port {}.", JARVIS_PORT,);
                    s.server_ready = true;
                    s.model_ready = true;
                    s.ollama_ready = true;
                    s.progress_percent = Some(100);
                    return;
                }
            }
            Ok(resp) if resp.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE => {
                let mut s = status.lock().await;
                s.error = Some(format!(
                    "An API server is already running on port {} but its \
                     inference engine isn't ready (HTTP 503). If this is your \
                     `jarvis serve`, wait for it to finish loading and relaunch. \
                     Otherwise stop that service; the desktop listener is fixed at 127.0.0.1:{}.",
                    JARVIS_PORT, JARVIS_PORT,
                ));
                return;
            }
            Ok(resp) => {
                // Something else (a different web server, a stale process,
                // a 4xx-returning instance) is on our port. Don't kill it —
                // give the user actionable info instead.
                let mut s = status.lock().await;
                s.error = Some(format!(
                    "Port {} is already in use by another service (it answered \
                     /health with HTTP {}). Stop that service, then relaunch; \
                     the desktop listener is fixed at 127.0.0.1:{};\n\nTo identify it:\n  {}",
                    JARVIS_PORT,
                    resp.status(),
                    JARVIS_PORT,
                    port_owner_hint(JARVIS_PORT),
                ));
                return;
            }
            Err(_) => {
                // Nothing listening — proceed to the normal spawn path.
            }
        }
    }

    if let Err(err) = check_jarvis_port_available() {
        let mut s = status.lock().await;
        s.error = Some(err);
        return;
    }

    let root = project_root.as_ref().unwrap();

    let cargo_bin = resolve_bin("cargo");
    if !std::path::Path::new(&cargo_bin).exists() && cargo_bin == "cargo" {
        let mut s = status.lock().await;
        s.error = Some(format_missing_rust_toolchain());
        return;
    }

    // Install dependencies automatically (handles fresh clones).
    //
    // Previously we ran `uv sync` with both stdout AND stderr piped to
    // /dev/null and discarded the exit code (`let _ = …`). When `uv sync`
    // failed — Windows path issues, network problems, lockfile conflicts —
    // the user saw no error, the boot continued, `uv run jarvis serve`
    // then ran in an under-provisioned venv, and the user waited the full
    // 600s health-check window before getting "Jarvis server did not
    // become healthy in time" with no actionable detail (issue #331).
    //
    // Now: capture stderr, check the exit status, surface a useful error
    // to the user BEFORE the long server-start wait. The status detail
    // message also indicates this can take a couple of minutes on first
    // boot so users don't restart the app thinking it's stuck.
    {
        let mut s = status.lock().await;
        s.detail = "Installing dependencies (uv sync — may take 1-2 min on first boot)...".into();
        s.progress_percent = Some(70);
    }
    let mut sync_cmd = tokio::process::Command::new(&uv_bin);
    sync_cmd
        .args([
            "sync",
            "--extra",
            "desktop",
            "--extra",
            "inference-cloud",
            "--extra",
            "inference-google",
            // openjarvis_rust lives in a uv dependency group (not the published
            // `desktop` extra) so pip installs from PyPI don't require it (#584).
            "--group",
            "desktop-native",
            // Install what is missing while retaining unrelated packages.
            // Optional features are opt-in installs on top of
            // this set: spoken replies need `uv sync --inexact --extra voice`,
            // and Kokoro downloads its spaCy English model at first use. An
            // exact sync would uninstall both on every app launch, so voice
            // output would silently disappear again after each restart.
            "--inexact",
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .current_dir(root);
    // Avoid LD_LIBRARY_PATH leak when running inside an AppImage (#455).
    prepare_subprocess_for_appimage(&mut sync_cmd);
    prepare_backend_python(&mut sync_cmd);
    add_cargo_bin_to_path(&mut sync_cmd);
    sync_cmd.kill_on_drop(true);
    let sync_progress = spawn_elapsed_status(status.clone(), "Installing dependencies");
    let sync_output = sync_cmd.output().await;
    sync_progress.abort();
    match sync_output {
        Ok(out) if !out.status.success() => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let mut s = status.lock().await;
            s.error = Some(format_uv_sync_failure(root, out.status.code(), &stderr));
            return;
        }
        Err(e) => {
            let mut s = status.lock().await;
            s.error = Some(format_uv_sync_spawn_error(root, &uv_bin, &e.to_string()));
            return;
        }
        Ok(_) => {} // success — fall through
    }

    {
        let mut s = status.lock().await;
        s.detail = "Verifying Rust extension (openjarvis_rust)...".into();
        s.progress_percent = Some(84);
    }
    let extension_progress = spawn_elapsed_status(status.clone(), "Verifying native extension");
    let extension_result = verify_openjarvis_rust_extension(root, &uv_bin).await;
    extension_progress.abort();
    if let Err(err) = extension_result {
        let mut s = status.lock().await;
        s.error = Some(err);
        return;
    }

    {
        let mut s = status.lock().await;
        s.detail = format!("Starting API server from {}...", root.display());
        s.progress_percent = Some(93);
    }

    let mut cmd = tokio::process::Command::new(&uv_bin);
    let mut serve_argv = desktop_backend_serve_args();
    serve_argv.extend(plan.serve_args.iter().cloned());
    // If the Ollama pull fell back to a different tag than planned, serve the
    // tag that is actually present. boot_plan always emits `--model` followed
    // immediately by its value, so `i + 1` is in bounds.
    if let Some(m) = &serve_model_override {
        match serve_argv.iter().position(|a| a == "--model") {
            Some(i) if i + 1 < serve_argv.len() => serve_argv[i + 1] = m.clone(),
            _ => eprintln!(
                "Warning: resolved model {:?} could not be applied; \
                 '--model <value>' not found in serve args {:?}",
                m, serve_argv
            ),
        }
    }
    cmd.args(&serve_argv)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .current_dir(root);
    if let Some(session) = approval_session.as_ref() {
        cmd.env("OPENJARVIS_TAURI_APPROVAL_KEY", session.key_hex());
    }
    cmd.env("OPENJARVIS_TAURI_INSTANCE_ID", &instance_id);
    // Avoid LD_LIBRARY_PATH leak when running inside an AppImage (#455) —
    // do this BEFORE cmd.env() calls below so our explicit cloud-key env
    // additions aren't accidentally stripped.
    prepare_subprocess_for_appimage(&mut cmd);
    prepare_backend_python(&mut cmd);

    // Inject cloud API keys from secure desktop storage.
    for (key, value) in cloud_keys_for_inference(&cfg) {
        cmd.env(&key, &value);
    }
    let jarvis_child = spawn_owned_child(&mut cmd);

    match jarvis_child {
        Ok(mut child) => {
            // Start draining stderr immediately. If we wait until the
            // health check returns we risk filling the 4 KB Windows pipe
            // buffer during startup logging and hanging the child before
            // it can bind its HTTP port — exactly the symptom in #309.
            let stderr_handle = child.stderr.take();
            let mut mgr = backend.lock().await;
            let tail = mgr.jarvis_stderr_tail.clone();
            mgr.jarvis = Some(ChildHandle { child });
            drop(mgr);
            if let Some(stderr) = stderr_handle {
                spawn_jarvis_stderr_drainer(stderr, tail);
            }
        }
        Err(e) => {
            let mut s = status.lock().await;
            s.error = Some(format!(
                "Could not start jarvis server: {}. \
                 Make sure uv is installed (https://astral.sh/uv) and the OpenJarvis repo is cloned at {}",
                e,
                root.display(),
            ));
            return;
        }
    }

    let server_url = format!("http://127.0.0.1:{}/health", JARVIS_PORT);
    let server_progress = spawn_elapsed_status(status.clone(), "Starting API server");
    let server_result =
        wait_for_jarvis_health(&server_url, Duration::from_secs(600), &backend).await;
    server_progress.abort();
    match server_result {
        JarvisStartResult::Ready => {}
        JarvisStartResult::ServiceUnavailable(body) => {
            stop_owned_jarvis_backend(&backend).await;
            let mut s = status.lock().await;
            s.error = Some(format!(
                "Jarvis server is running but the inference engine is not available \
                 (HTTP 503). This usually means the configured model couldn't be loaded.\n\n\
                 Check the server logs, or run 'uv run jarvis serve --host 127.0.0.1 --port {}{}' \
                 from {} to see the engine error.\n\n\
                 Server response:\n{}",
                JARVIS_PORT,
                // Show the args actually passed (after the fixed host/port),
                // including any post-fallback `--model` override.
                match serve_argv.get(7..) {
                    Some(rest) if !rest.is_empty() => format!(" {}", rest.join(" ")),
                    _ => String::new(),
                },
                root.display(),
                body.trim(),
            ));
            return;
        }
        JarvisStartResult::EarlyExit { code, stderr } => {
            // `None` here means the OS didn't expose an exit code — on
            // Unix that's a signal kill (SIGKILL/SIGSEGV/...), on Windows
            // it means the process was terminated externally (Task
            // Manager, parent-of-parent, AV). "unknown" covers both.
            let code_str = code
                .map(|c| c.to_string())
                .unwrap_or_else(|| "unknown".into());
            let mut s = status.lock().await;
            s.error = Some(if stderr.is_empty() {
                format!(
                    "Jarvis server exited (code {}) before becoming ready.\n\n\
                     No stderr output. Check that:\n\
                     1. uv is installed ({})\n\
                     2. The OpenJarvis repo is at {}\n\
                     3. 'uv sync' completes in that directory",
                    code_str,
                    uv_bin,
                    root.display(),
                )
            } else {
                format!(
                    "Jarvis server exited (code {}) before becoming ready.\n\nStderr:\n{}",
                    code_str, stderr,
                )
            });
            return;
        }
        JarvisStartResult::Timeout => {
            let stderr = read_jarvis_stderr_tail(&backend).await;
            stop_owned_jarvis_backend(&backend).await;
            let mut s = status.lock().await;
            s.error = Some(if stderr.is_empty() {
                format!(
                    "Jarvis server did not become ready within 10 minutes. Check that:\n\
                     1. uv is installed ({})\n\
                     2. The OpenJarvis repo is at {}\n\
                     3. Run 'uv sync' in that directory",
                    uv_bin,
                    root.display(),
                )
            } else {
                format!(
                    "Jarvis server did not become ready within 10 minutes.\n\nStderr:\n{}",
                    stderr,
                )
            });
            return;
        }
    }

    let server_api_key = match configured_server_api_key() {
        Ok(key) => key,
        Err(error) => {
            stop_owned_jarvis_backend(&backend).await;
            let mut s = status.lock().await;
            s.error = Some(error);
            return;
        }
    };
    let task_api_client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    {
        Ok(client) => client,
        Err(error) => {
            stop_owned_jarvis_backend(&backend).await;
            let mut s = status.lock().await;
            s.error = Some(format!(
                "Could not initialize desktop task route validation: {error}"
            ));
            return;
        }
    };
    if let Err(error) = verify_desktop_task_api(
        &task_api_client,
        &format!("http://127.0.0.1:{}", JARVIS_PORT),
        server_api_key.as_deref(),
        Some(&instance_id),
    )
    .await
    {
        stop_owned_jarvis_backend(&backend).await;
        let mut s = status.lock().await;
        s.error = Some(format!(
            "The backend process started from `{}` but failed desktop API validation: {error}\n\nThis desktop build expects the matching backend source beside the application (or at the configured OPENJARVIS_ROOT). The API listener checked was 127.0.0.1:{}.",
            root.display(),
            JARVIS_PORT,
        ));
        return;
    }

    if let Err(err) = pending_rollback.confirm(&mut cfg) {
        stop_owned_jarvis_backend(&backend).await;
        let mut s = status.lock().await;
        s.error = Some(format!("Could not confirm inference setup: {}", err));
        return;
    }

    {
        let mut s = status.lock().await;
        s.server_ready = true;
        s.native_approval_ready = approval_session.is_some();
        s.phase = "ready".into();
        s.detail = "All systems ready.".into();
        s.progress_percent = Some(100);
    }

    // Phase 4: done. We intentionally do NOT auto-pull the rest of the
    // Qwen3.5 ladder here. The previous behavior walked every model that
    // "fit" in RAM (up to qwen3.5:122b ≈ 81 GB) and pulled each one in an
    // un-cancellable background task — so the app silently consumed tens of
    // gigabytes with no way to stop short of deleting it. The startup model
    // pulled in Phase 2 is enough to make the app fully usable; additional
    // models are now opt-in (Settings → "ollama pull <model>", or the
    // `pull_model` command invoked from the UI).
}

// ---------------------------------------------------------------------------
// Tauri commands
// ---------------------------------------------------------------------------

fn api_base() -> String {
    format!("http://127.0.0.1:{}", JARVIS_PORT)
}

fn new_backend_instance_id() -> Result<String, String> {
    // This marker catches an accidental port race where another compatible
    // server answers after this desktop process starts its child. It is sent
    // over loopback and is not cryptographic server identity or protection
    // against a malicious process running as the same user.
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| {
        "Operating system random source unavailable for backend ownership check".to_string()
    })?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn desktop_backend_serve_args() -> Vec<String> {
    vec![
        "run".into(),
        "jarvis".into(),
        "serve".into(),
        "--host".into(),
        "127.0.0.1".into(),
        "--port".into(),
        JARVIS_PORT.to_string(),
    ]
}

/// Resolve the same server API key used by `jarvis serve`: environment first,
/// then `[server.auth].api_key` from the OpenJarvis config directory. This
/// function is native-only; the value is never returned through Tauri IPC.
fn configured_server_api_key() -> Result<Option<String>, String> {
    let env_key = std::env::var("OPENJARVIS_API_KEY")
        .ok()
        .filter(|key| !key.is_empty());
    if env_key.is_some() {
        return Ok(env_key);
    }

    let Some(path) = openjarvis_config_path() else {
        return Ok(None);
    };
    let contents = match std::fs::read_to_string(&path) {
        Ok(contents) => contents,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("Could not read OpenJarvis server authentication config".into()),
    };
    server_api_key_from_config(&contents)
}

fn openjarvis_config_path() -> Option<std::path::PathBuf> {
    openjarvis_config_path_from(
        std::env::var("OPENJARVIS_HOME").ok().as_deref(),
        std::env::var("XDG_DATA_HOME").ok().as_deref(),
        std::env::var("USERPROFILE")
            .or_else(|_| std::env::var("HOME"))
            .ok()
            .as_deref(),
    )
}

fn openjarvis_config_path_from(
    openjarvis_home: Option<&str>,
    xdg_data_home: Option<&str>,
    user_home: Option<&str>,
) -> Option<std::path::PathBuf> {
    let root = openjarvis_home
        .filter(|value| !value.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| {
            xdg_data_home
                .filter(|value| !value.is_empty())
                .map(|value| std::path::PathBuf::from(value).join("openjarvis"))
        })
        .or_else(|| {
            user_home
                .filter(|value| !value.is_empty())
                .map(|value| std::path::PathBuf::from(value).join(".openjarvis"))
        })?;
    Some(root.join("config.toml"))
}

fn server_api_key_from_config(contents: &str) -> Result<Option<String>, String> {
    let document = contents
        .parse::<toml_edit::DocumentMut>()
        .map_err(|_| "OpenJarvis server authentication config is invalid".to_string())?;
    let Some(auth) = document.get("server").and_then(|server| server.get("auth")) else {
        return Ok(None);
    };
    let Some(key) = auth.get("api_key") else {
        return Ok(None);
    };
    let key = key
        .as_str()
        .ok_or_else(|| "OpenJarvis server auth api_key must be a string".to_string())?;
    Ok((!key.is_empty()).then(|| key.to_string()))
}

fn apply_server_auth(
    request: reqwest::RequestBuilder,
    api_key: Option<&str>,
) -> reqwest::RequestBuilder {
    match api_key.filter(|key| !key.is_empty()) {
        Some(key) => request.bearer_auth(key),
        None => request,
    }
}

#[tauri::command]
async fn get_setup_status(state: tauri::State<'_, SharedStatus>) -> Result<SetupStatus, String> {
    Ok(state.lock().await.clone())
}

#[tauri::command]
fn get_api_base() -> String {
    api_base()
}

#[derive(serde::Deserialize)]
struct NativeApprovalPrompt {
    signed_payload: String,
    signature: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeApprovalBundle {
    challenge_id: String,
    proposal_id: String,
    task_id: String,
    plan_digest: String,
    principal_id: String,
    nonce: String,
    created_at_utc: String,
    expires_at_utc: String,
    plan: serde_json::Value,
}

#[derive(serde::Serialize)]
struct NativeApprovalProof {
    challenge_id: String,
    proposal_id: String,
    task_id: String,
    plan_digest: String,
    principal_id: String,
    nonce: String,
    expires_at_utc: String,
    decision: String,
    signature: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeV2ApprovalBundle {
    protocol: String,
    digest_scheme: String,
    task_id: String,
    action_id: String,
    principal_id: String,
    challenge_id: String,
    proposal_id: String,
    nonce: String,
    created_at_utc: String,
    expires_at_utc: String,
    task_digest: serde_json::Value,
    action_digest: serde_json::Value,
    approval_binding_digest: serde_json::Value,
    target_identity: serde_json::Value,
    plan: serde_json::Value,
}

fn valid_v2_envelope(value: &serde_json::Value, domain: &str) -> bool {
    let Some(object) = value.as_object() else {
        return false;
    };
    object.len() == 3
        && object
            .get("digest_scheme")
            .and_then(serde_json::Value::as_str)
            == Some("jarvis-jcs-sha256-v2")
        && object
            .get("digest_domain")
            .and_then(serde_json::Value::as_str)
            == Some(domain)
        && object
            .get("digest")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|digest| {
                digest.len() == 71
                    && digest.starts_with("sha256:")
                    && digest[7..]
                        .bytes()
                        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            })
}

fn native_review_intent(
    session: &ApprovalSession,
    task_id: &str,
    plan_digest: &str,
) -> Result<serde_json::Value, String> {
    use std::time::{SystemTime, UNIX_EPOCH};

    let principal_id = windows_process_principal_id()?;
    let issued_at_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "System clock is before the Unix epoch".to_string())?
        .as_secs();
    let mut random_nonce = [0u8; 32];
    getrandom::fill(&mut random_nonce)
        .map_err(|error| format!("Could not create native review nonce: {error}"))?;
    let nonce = random_nonce
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let mut intent = serde_json::json!({
        "purpose": "native-review",
        "task_id": task_id,
        "plan_digest": plan_digest,
        "principal_id": principal_id,
        "issued_at_epoch": issued_at_epoch,
        "nonce": nonce,
    });
    let signature = approval_hmac(&session.key, &intent)?;
    intent["signature"] = serde_json::Value::String(signature);
    Ok(intent)
}

fn approval_hmac(key: &[u8], payload: &serde_json::Value) -> Result<String, String> {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    let bytes = serde_json::to_vec(&canonical_json_value(payload))
        .map_err(|e| format!("Invalid approval payload: {e}"))?;
    let mut mac = Hmac::<Sha256>::new_from_slice(key)
        .map_err(|_| "Invalid native approval session key".to_string())?;
    mac.update(&bytes);
    let signature = mac.finalize().into_bytes();
    Ok(signature.iter().map(|b| format!("{b:02x}")).collect())
}

fn canonical_json_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(object) => {
            let mut keys: Vec<_> = object.keys().collect();
            keys.sort_unstable();
            let mut sorted = serde_json::Map::new();
            for key in keys {
                sorted.insert(key.clone(), canonical_json_value(&object[key]));
            }
            serde_json::Value::Object(sorted)
        }
        serde_json::Value::Array(items) => {
            serde_json::Value::Array(items.iter().map(canonical_json_value).collect())
        }
        scalar => scalar.clone(),
    }
}

fn verify_approval_hmac_bytes(key: &[u8], payload: &[u8], signature: &str) -> bool {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;

    if signature.len() != 64 || signature.len() % 2 != 0 {
        return false;
    }
    let mut supplied = Vec::with_capacity(32);
    for pair in signature.as_bytes().chunks_exact(2) {
        let Ok(part) = std::str::from_utf8(pair) else {
            return false;
        };
        let Ok(byte) = u8::from_str_radix(part, 16) else {
            return false;
        };
        supplied.push(byte);
    }
    let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(key) else {
        return false;
    };
    mac.update(payload);
    mac.verify_slice(&supplied).is_ok()
}

#[cfg(target_os = "windows")]
fn windows_process_principal_id() -> Result<String, String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err("Could not open the desktop process security token".into());
        }
        let mut required = 0u32;
        let _ = GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut required);
        if required == 0 {
            CloseHandle(token);
            return Err("Could not query the desktop process user token".into());
        }
        let mut storage = vec![0usize; (required as usize).div_ceil(std::mem::size_of::<usize>())];
        let info = storage.as_mut_ptr().cast::<c_void>();
        if GetTokenInformation(token, TokenUser, info, required, &mut required) == 0 {
            CloseHandle(token);
            return Err("Could not read the desktop process user token".into());
        }
        let token_user = &*info.cast::<TOKEN_USER>();
        let mut sid_text: *mut u16 = std::ptr::null_mut();
        if ConvertSidToStringSidW(token_user.User.Sid, &mut sid_text) == 0 {
            CloseHandle(token);
            return Err("Could not convert the desktop user SID".into());
        }
        let mut length = 0usize;
        while *sid_text.add(length) != 0 {
            length += 1;
        }
        let sid = String::from_utf16(std::slice::from_raw_parts(sid_text, length))
            .map_err(|_| "Windows returned an invalid user SID".to_string());
        let _ = LocalFree(sid_text.cast());
        CloseHandle(token);
        sid
    }
}

#[cfg(not(target_os = "windows"))]
fn windows_process_principal_id() -> Result<String, String> {
    Err("Native desktop approval is currently supported only on Windows".into())
}

async fn confirm_desktop_task_native(
    window: &tauri::WebviewWindow,
    status: &SharedStatus,
    session: &ApprovalSession,
    prompt: NativeApprovalPrompt,
    selected_task_id: &str,
    selected_plan_digest: &str,
) -> Result<Option<NativeApprovalProof>, String> {
    use tauri_plugin_dialog::{
        DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
    };

    if !status.lock().await.native_approval_ready {
        return Err("The API server is not owned by this desktop approval session".into());
    }
    let principal_id = windows_process_principal_id()?;
    if !verify_approval_hmac_bytes(
        &session.key,
        prompt.signed_payload.as_bytes(),
        &prompt.signature,
    ) {
        return Err("Approval plan signature is invalid".into());
    }
    let bundle: NativeApprovalBundle = serde_json::from_str(&prompt.signed_payload)
        .map_err(|e| format!("Invalid signed approval plan: {e}"))?;
    if bundle.task_id != selected_task_id || bundle.plan_digest != selected_plan_digest {
        return Err("The selected task changed before native review; select it again".into());
    }
    if bundle.principal_id != principal_id {
        return Err("Proposal principal does not match the Windows process user".into());
    }
    if bundle.expires_at_utc.is_empty() {
        return Err("Approval challenge has no expiry".into());
    }
    let plan_text = serde_json::to_string_pretty(&bundle.plan)
        .map_err(|e| format!("Could not format approval plan: {e}"))?;
    let message = format!(
        "Review this complete proposed desktop plan. The proposal is untrusted data.\n\
         Approving permits Jarvis Core to authorize and execute the exact plan below.\n\
         Proposal: {}\nTask: {}\nPlan digest: {}\nChallenge created (UTC): {}\nExpires: {}\n\n{}",
        bundle.proposal_id,
        bundle.task_id,
        bundle.plan_digest,
        bundle.created_at_utc,
        bundle.expires_at_utc,
        plan_text
    );
    if message.len() > 64_000 {
        return Err("The complete plan is too large for the native approval dialog".into());
    }
    let selected = window
        .dialog()
        .message(message)
        .title("OpenJarvis — Review desktop actions")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::YesNoCancelCustom(
            "Approve".into(),
            "Deny".into(),
            "Cancel task".into(),
        ))
        .parent(&window)
        .blocking_show_with_result();
    let decision = match selected {
        MessageDialogResult::Custom(label) if label == "Approve" => "approve",
        MessageDialogResult::Custom(label) if label == "Deny" => "deny",
        MessageDialogResult::Custom(label) if label == "Cancel task" => "cancel",
        MessageDialogResult::Yes => "approve",
        MessageDialogResult::No => "deny",
        _ => return Ok(None),
    };
    let unsigned_proof = serde_json::json!({
        "challenge_id": bundle.challenge_id,
        "proposal_id": bundle.proposal_id,
        "task_id": bundle.task_id,
        "plan_digest": bundle.plan_digest,
        "principal_id": principal_id,
        "nonce": bundle.nonce,
        "expires_at_utc": bundle.expires_at_utc,
        "decision": decision,
    });
    let signature = approval_hmac(&session.key, &unsigned_proof)?;
    Ok(Some(NativeApprovalProof {
        challenge_id: bundle.challenge_id,
        proposal_id: bundle.proposal_id,
        task_id: bundle.task_id,
        plan_digest: bundle.plan_digest,
        principal_id,
        nonce: bundle.nonce,
        expires_at_utc: bundle.expires_at_utc,
        decision: decision.into(),
        signature,
    }))
}

fn pending_task_choice_text(
    entry: &serde_json::Value,
    index: usize,
    total: usize,
) -> Result<(String, String, String), String> {
    let task = entry
        .get("task")
        .ok_or_else(|| "Pending task response omitted task identity".to_string())?;
    let task_id = task
        .get("task_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
        .ok_or_else(|| "Pending task response contained an invalid task ID".to_string())?;
    let plan_digest = task
        .get("plan_digest")
        .and_then(serde_json::Value::as_str)
        .filter(|digest| !digest.is_empty() && digest.len() <= 128)
        .ok_or_else(|| "Pending task response omitted its plan digest".to_string())?;
    let goal = task
        .get("goal_summary")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("(no summary)");
    let state = task
        .get("state")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let created_at = task
        .get("created_at_utc")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let expires_at = task
        .get("expires_at_utc")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or("no expiry recorded");
    let actions = entry
        .get("actions")
        .and_then(serde_json::Value::as_array)
        .ok_or_else(|| "Pending task response omitted its actions".to_string())?;
    if actions.is_empty() {
        return Err("An empty task plan cannot be reviewed".into());
    }

    let mut action_summaries = Vec::with_capacity(actions.len());
    for action in actions {
        let operation = action
            .get("operation")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown operation");
        let risk = action
            .get("risk_class")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("unknown");
        let target = action
            .get("target")
            .and_then(|target| target.get("semantic_locator"))
            .map(|target| serde_json::to_string_pretty(target).unwrap_or_default())
            .unwrap_or_else(|| "(no target details)".into());
        let effects = action
            .get("expected_effects")
            .map(|effects| serde_json::to_string_pretty(effects).unwrap_or_default())
            .unwrap_or_else(|| "(no expected effects)".into());
        action_summaries.push(format!(
            "Operation: {operation}\nRisk: {risk}\nTarget: {target}\nExpected effects: {effects}"
        ));
    }
    let message = format!(
        "Pending desktop task {}/{}\n\nTask: {}\nState: {}\nCreated (UTC): {}\nExpires (UTC): {}\nGoal: {}\nPlan digest: {}\n\n{}\n\nChoose ‘Review exact plan’ to select this task, ‘Next task’ to inspect another, or ‘Stop review’ to dismiss.",
        index + 1,
        total,
        task_id,
        state,
        created_at,
        expires_at,
        goal,
        plan_digest,
        action_summaries.join("\n\n")
    );
    if message.len() > 24_000 {
        return Err("Pending task summary is too large for native selection".into());
    }
    Ok((task_id.to_string(), plan_digest.to_string(), message))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NativeTaskChoice {
    Select,
    Next,
    Dismiss,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NativeTaskSelection {
    Selected(usize),
    Dismissed,
    Exhausted,
}

fn choose_pending_task<T>(
    tasks: &[T],
    mut prompt: impl FnMut(usize, &T) -> NativeTaskChoice,
) -> NativeTaskSelection {
    for (index, task) in tasks.iter().enumerate() {
        match prompt(index, task) {
            NativeTaskChoice::Select => return NativeTaskSelection::Selected(index),
            NativeTaskChoice::Next => continue,
            NativeTaskChoice::Dismiss => return NativeTaskSelection::Dismissed,
        }
    }
    NativeTaskSelection::Exhausted
}

fn native_task_choice_from_dialog(
    choice: tauri_plugin_dialog::MessageDialogResult,
) -> NativeTaskChoice {
    use tauri_plugin_dialog::MessageDialogResult;
    match choice {
        MessageDialogResult::Custom(label) if label == "Review exact plan" => {
            NativeTaskChoice::Select
        }
        MessageDialogResult::Yes => NativeTaskChoice::Select,
        MessageDialogResult::Custom(label) if label == "Next task" => NativeTaskChoice::Next,
        MessageDialogResult::No => NativeTaskChoice::Next,
        _ => NativeTaskChoice::Dismiss,
    }
}

fn pending_v2_task_digest(
    entry: &serde_json::Value,
) -> Result<(String, String, serde_json::Value), String> {
    let task = entry
        .get("task")
        .ok_or_else(|| "Pending task response omitted task identity".to_string())?;
    if task.get("state").and_then(serde_json::Value::as_str) != Some("proposed") {
        return Err("The selected task is no longer in proposed state. Refresh the task panel and review again.".into());
    }
    if task
        .get("digest_scheme")
        .and_then(serde_json::Value::as_str)
        != Some("jarvis-jcs-sha256-v2")
    {
        return Err("Pending task has an unsupported or missing digest scheme".into());
    }
    let task_id = task
        .get("task_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| {
            !id.is_empty()
                && id.len() <= 128
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
        })
        .ok_or_else(|| "Pending task response contained an invalid task ID".to_string())?;
    let plan_digest = task
        .get("plan_digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| "Pending task response omitted its plan digest".to_string())?;
    let task_digest = task
        .get("v2_task_digest")
        .filter(|digest| valid_v2_envelope(digest, "task"))
        .ok_or_else(|| {
            "Pending task response omitted a valid V2 task digest envelope".to_string()
        })?;
    if task_digest
        .get("digest")
        .and_then(serde_json::Value::as_str)
        != Some(plan_digest)
    {
        return Err(
            "Pending task digest fields conflict; refusing to review stale or altered data".into(),
        );
    }
    Ok((
        task_id.to_string(),
        plan_digest.to_string(),
        task_digest.clone(),
    ))
}

fn choose_pending_task_index<T>(
    tasks: &[T],
    mut prompt: impl FnMut(usize, &T) -> NativeTaskChoice,
) -> Option<usize> {
    for (index, task) in tasks.iter().enumerate() {
        match prompt(index, task) {
            NativeTaskChoice::Select => return Some(index),
            NativeTaskChoice::Next => continue,
            NativeTaskChoice::Dismiss => return None,
        }
    }
    None
}

/// Native tray-only lifecycle: show every eligible task as a native choice,
/// challenge only the explicitly selected task, then display its signed plan.
/// No webview command can invoke this signer.
async fn review_pending_desktop_task(
    app: tauri::AppHandle,
    status: SharedStatus,
    session: SharedApprovalSession,
) {
    use tauri_plugin_dialog::{
        DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
    };

    let Some(session) = session.as_ref() else {
        return;
    };
    if !status.lock().await.native_approval_ready {
        return;
    }
    let Some(window) = app.get_webview_window("main") else {
        return;
    };
    let client = reqwest::Client::new();
    let base = api_base();
    let api_key = match configured_server_api_key() {
        Ok(api_key) => api_key,
        Err(_) => return,
    };
    let pending = match apply_server_auth(
        client.get(format!("{base}/v1/desktop/tasks/pending")),
        api_key.as_deref(),
    )
    .send()
    .await
    {
        Ok(response) if response.status().is_success() => response,
        _ => return,
    };
    let tasks: Vec<serde_json::Value> = match pending.json().await {
        Ok(tasks) => tasks,
        Err(_) => return,
    };
    if tasks.is_empty() {
        let _ = window
            .dialog()
            .message("There are no eligible pending desktop tasks.")
            .title("OpenJarvis — Task review")
            .kind(MessageDialogKind::Info)
            .parent(&window)
            .blocking_show_with_result();
        return;
    }

    let selected_index = choose_pending_task_index(&tasks, |index, entry| {
        let Ok((_, _, message)) = pending_task_choice_text(entry, index, tasks.len()) else {
            return NativeTaskChoice::Dismiss;
        };
        let choice = window
            .dialog()
            .message(message)
            .title("OpenJarvis — Select a desktop task")
            .kind(MessageDialogKind::Warning)
            .buttons(MessageDialogButtons::YesNoCancelCustom(
                "Review exact plan".into(),
                "Next task".into(),
                "Stop review".into(),
            ))
            .parent(&window)
            .blocking_show_with_result();
        match choice {
            MessageDialogResult::Custom(label) if label == "Review exact plan" => {
                NativeTaskChoice::Select
            }
            MessageDialogResult::Yes => NativeTaskChoice::Select,
            MessageDialogResult::Custom(label) if label == "Next task" => NativeTaskChoice::Next,
            MessageDialogResult::No => NativeTaskChoice::Next,
            _ => NativeTaskChoice::Dismiss,
        }
    });
    let Some(selected_index) = selected_index else {
        return;
    };
    let (task_id, selected_plan_digest, _) =
        match pending_task_choice_text(&tasks[selected_index], selected_index, tasks.len()) {
            Ok(choice) => choice,
            Err(_) => return,
        };
    let intent = match native_review_intent(session, &task_id, &selected_plan_digest) {
        Ok(intent) => intent,
        Err(_) => return,
    };
    let prompt_response = match apply_server_auth(
        client.post(format!(
            "{base}/v1/desktop/tasks/{task_id}/approval-challenge"
        )),
        api_key.as_deref(),
    )
    .json(&intent)
    .send()
    .await
    {
        Ok(response) if response.status().is_success() => response,
        _ => return,
    };
    let prompt: NativeApprovalPrompt = match prompt_response.json().await {
        Ok(prompt) => prompt,
        Err(_) => return,
    };
    let proof = match confirm_desktop_task_native(
        &window,
        &status,
        session,
        prompt,
        &task_id,
        &selected_plan_digest,
    )
    .await
    {
        Ok(Some(proof)) => proof,
        _ => return,
    };
    let _ = apply_server_auth(
        client.post(format!(
            "{base}/v1/desktop/tasks/{task_id}/approval-decision"
        )),
        api_key.as_deref(),
    )
    .json(&proof)
    .send()
    .await;
}

/// V2 approval stays in the private tray handler so webview code cannot mint
/// the native session proof. The backend independently validates the proof,
/// challenge and DPAPI-backed decision HMAC before execution.
async fn review_pending_v2_desktop_task(
    app: tauri::AppHandle,
    status: SharedStatus,
    session: SharedApprovalSession,
    requested_task_id: Option<String>,
) {
    use tauri_plugin_dialog::{DialogExt, MessageDialogKind};

    if let Err(error) = run_v2_desktop_review(app.clone(), status, session, requested_task_id).await
    {
        let dialog = app
            .dialog()
            .message(error)
            .title("OpenJarvis — V2 review could not continue")
            .kind(MessageDialogKind::Error);
        if let Some(window) = app.get_webview_window("main") {
            let _ = dialog.parent(&window).blocking_show_with_result();
        } else {
            let _ = dialog.blocking_show_with_result();
        }
    }
}

/// Run one native review while preserving its failure for callers such as the
/// main task panel. Tray callers display the returned error in a native dialog.
async fn run_v2_desktop_review(
    app: tauri::AppHandle,
    status: SharedStatus,
    session: SharedApprovalSession,
    requested_task_id: Option<String>,
) -> Result<(), String> {
    let _guard = begin_v2_native_review().ok_or_else(|| {
        "A JCS V2 review is already open. Finish or dismiss that review before starting another."
            .to_string()
    })?;
    review_pending_v2_desktop_task_inner(app, status, session, requested_task_id).await
}

async fn review_pending_v2_desktop_task_inner(
    app: tauri::AppHandle,
    status: SharedStatus,
    session: SharedApprovalSession,
    requested_task_id: Option<String>,
) -> Result<(), String> {
    use tauri_plugin_dialog::{
        DialogExt, MessageDialogButtons, MessageDialogKind, MessageDialogResult,
    };

    let session = session
        .as_ref()
        .as_ref()
        .ok_or_else(|| "Native approval signing is unavailable in this session".to_string())?;
    if !status.lock().await.native_approval_ready {
        return Err("The backend is not owned by this native approval session. Restart the desktop backend before reviewing.".into());
    }
    let window = app
        .get_webview_window("main")
        .ok_or_else(|| "The OpenJarvis task window is unavailable".to_string())?;
    let client = reqwest::Client::new();
    let base = api_base();
    let api_key = configured_server_api_key()
        .map_err(|error| format!("Could not load local backend credentials: {error}"))?;
    let response = apply_server_auth(
        client.get(format!("{base}/v2/desktop/tasks/pending")),
        api_key.as_deref(),
    )
    .send()
    .await
    .map_err(|error| format!("Could not retrieve pending V2 tasks: {error}"))?;
    let body = v2_response_body(response, "Could not retrieve pending V2 tasks").await?;
    let tasks: Vec<serde_json::Value> = serde_json::from_str(&body)
        .map_err(|error| format!("Backend returned an invalid pending-task response: {error}"))?;
    if tasks.is_empty() {
        let _ = window
            .dialog()
            .message("There are no eligible pending JCS V2 tasks.")
            .title("OpenJarvis — V2 task review")
            .kind(MessageDialogKind::Info)
            .parent(&window)
            .blocking_show_with_result();
        return Ok(());
    }

    // Reject malformed, terminal, or non-V2 entries explicitly instead of
    // silently mapping a parsing failure to the Stop button outcome.
    for entry in &tasks {
        pending_v2_task_digest(entry)?;
        pending_task_choice_text(entry, 0, tasks.len())?;
    }

    let selection = if let Some(requested_task_id) = requested_task_id {
        tasks
            .iter()
            .position(|entry| {
                entry
                    .pointer("/task/task_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(requested_task_id.as_str())
            })
            .map(NativeTaskSelection::Selected)
            .ok_or_else(|| {
                format!(
                    "Task {requested_task_id} is no longer pending. Refresh the task list and review a current proposal."
                )
            })?
    } else {
        choose_pending_task(&tasks, |index, entry| {
            let Ok((_, _, message)) = pending_task_choice_text(entry, index, tasks.len()) else {
                return NativeTaskChoice::Dismiss;
            };
            let choice = window
                .dialog()
                .message(message)
                .title("OpenJarvis — Select JCS V2 task")
                .kind(MessageDialogKind::Warning)
                .buttons(MessageDialogButtons::YesNoCancelCustom(
                    "Review exact plan".into(),
                    "Next task".into(),
                    "Stop review".into(),
                ))
                .parent(&window)
                .blocking_show_with_result();
            native_task_choice_from_dialog(choice)
        })
    };
    let index = match selection {
        NativeTaskSelection::Selected(index) => index,
        NativeTaskSelection::Dismissed => {
            let _ = window
                .dialog()
                .message(
                    "V2 review stopped. No approval was submitted and no task state was changed.",
                )
                .title("OpenJarvis — V2 review stopped")
                .kind(MessageDialogKind::Info)
                .parent(&window)
                .blocking_show_with_result();
            return Ok(());
        }
        NativeTaskSelection::Exhausted => {
            let _ = window
                .dialog()
                .message("There are no more eligible V2 tasks in this review queue.")
                .title("OpenJarvis — V2 review queue complete")
                .kind(MessageDialogKind::Info)
                .parent(&window)
                .blocking_show_with_result();
            return Ok(());
        }
    };
    let (task_id, plan_digest, selected_task_digest) = pending_v2_task_digest(&tasks[index])?;
    let intent = native_review_intent(&session, &task_id, &plan_digest)
        .map_err(|error| format!("Could not bind native review to task {task_id}: {error}"))?;
    let prompt_response = apply_server_auth(
        client.post(format!(
            "{base}/v2/desktop/tasks/{task_id}/approval-challenge"
        )),
        api_key.as_deref(),
    )
    .json(&intent)
    .send()
    .await
    .map_err(|error| {
        format!("Could not create an approval challenge for task {task_id}: {error}")
    })?;
    let prompt_body = v2_response_body(
        prompt_response,
        &format!("Approval challenge for task {task_id} was rejected"),
    )
    .await?;
    let prompt: NativeApprovalPrompt = serde_json::from_str(&prompt_body)
        .map_err(|error| format!("Backend returned a malformed approval challenge: {error}"))?;
    if !verify_approval_hmac_bytes(
        &session.key,
        prompt.signed_payload.as_bytes(),
        &prompt.signature,
    ) {
        return Err("The signed approval challenge failed native signature verification".into());
    }
    let bundle: NativeV2ApprovalBundle = serde_json::from_str(&prompt.signed_payload)
        .map_err(|error| format!("The signed approval challenge has an invalid schema: {error}"))?;
    let principal_id = windows_process_principal_id()
        .map_err(|error| format!("Could not verify the Windows approval principal: {error}"))?;
    if bundle.protocol != "jarvis-tauri-v2-approval-v1"
        || bundle.digest_scheme != "jarvis-jcs-sha256-v2"
        || bundle.task_id != task_id
        || bundle.principal_id != principal_id
        || bundle.task_digest != selected_task_digest
        || !valid_v2_envelope(&bundle.task_digest, "task")
        || !valid_v2_envelope(&bundle.action_digest, "action")
        || !valid_v2_envelope(&bundle.approval_binding_digest, "approval_binding")
    {
        return Err("The signed challenge does not match the selected task, digest scheme, and Windows principal".into());
    }
    let id = &bundle.target_identity;
    let actions = bundle
        .plan
        .get("actions")
        .and_then(serde_json::Value::as_array);
    let action = actions.and_then(|items| (items.len() == 1).then(|| &items[0]));
    let operation = action
        .and_then(|item| item.get("operation"))
        .and_then(serde_json::Value::as_str);
    let file_identity_valid = if operation == Some("notepad.create_and_save") {
        let Some(identity) = id.as_object() else {
            return Err("The trusted resolver returned malformed filesystem identity".into());
        };
        let Some(parent) = id
            .get("parent_identity")
            .and_then(serde_json::Value::as_object)
        else {
            return Err("The trusted resolver returned incomplete parent identity".into());
        };
        let target_locator = action
            .and_then(|item| item.get("target"))
            .and_then(|target| target.get("semantic_locator"));
        let args = action
            .and_then(|item| item.get("arguments"))
            .and_then(|args| args.get("payload"));
        identity.len() == 4
            && id.get("identity_type").and_then(serde_json::Value::as_str)
                == Some("filesystem_path")
            && id
                .get("path")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|path| !path.is_empty())
            && id
                .get("allowed_root")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|path| !path.is_empty())
            && parent.len() == 2
            && parent
                .get("device")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|value| value > 0)
            && parent
                .get("inode")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|value| value > 0)
            && target_locator.and_then(|v| v.get("path")) == id.get("path")
            && target_locator.and_then(|v| v.get("allowed_root")) == id.get("allowed_root")
            && args.and_then(|v| v.get("output_path")) == id.get("path")
            && args.and_then(|v| v.get("allowed_root")) == id.get("allowed_root")
    } else {
        let required = [
            "hwnd",
            "process_id",
            "process_created_at_utc",
            "executable_name",
            "class_name",
        ];
        id.is_object()
            && required
                .iter()
                .all(|field| id.get(*field).is_some_and(|value| !value.is_null()))
            && id
                .get("hwnd")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| !value.is_empty())
            && id
                .get("process_id")
                .and_then(serde_json::Value::as_u64)
                .is_some_and(|pid| pid > 0 && pid <= u32::MAX as u64)
            && id
                .get("process_created_at_utc")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| !value.is_empty())
            && id
                .get("executable_name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| !value.is_empty())
            && id
                .get("class_name")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|value| !value.is_empty())
    };
    if !file_identity_valid {
        return Err(
            "The trusted resolver returned incomplete or plan-mismatched target identity; refusing approval".into(),
        );
    }
    let identity_text = serde_json::to_string_pretty(id)
        .map_err(|error| format!("Could not format resolved target identity: {error}"))?;
    let plan_text = serde_json::to_string_pretty(&bundle.plan)
        .map_err(|error| format!("Could not format the exact authorized plan: {error}"))?;
    let message = format!(
        "Review the exact JCS V2 action. The target identity below came from the trusted native resolver.\n\nTask: {}\nAction: {}\nProposal: {}\nPrincipal: {}\nChallenge: {}\nCreated (UTC): {}\nExpires (UTC): {}\nTask digest: {}\nAction digest: {}\nApproval binding: {}\n\nAuthorized target identity:\n{}\n\nRequested operation and effects:\n{}",
        bundle.task_id, bundle.action_id, bundle.proposal_id, bundle.principal_id, bundle.challenge_id,
        bundle.created_at_utc, bundle.expires_at_utc, bundle.task_digest, bundle.action_digest,
        bundle.approval_binding_digest, identity_text, plan_text,
    );
    if message.len() > 64_000 {
        return Err("The signed review plan exceeds the native dialog size limit".into());
    }
    let selected = window
        .dialog()
        .message(message)
        .title("OpenJarvis — Review JCS V2 action")
        .kind(MessageDialogKind::Warning)
        .buttons(MessageDialogButtons::YesNoCancelCustom(
            "Approve and execute".into(),
            "Deny".into(),
            "Cancel".into(),
        ))
        .parent(&window)
        .blocking_show_with_result();
    let decision = match selected {
        MessageDialogResult::Custom(label) if label == "Approve and execute" => "approve",
        MessageDialogResult::Custom(label) if label == "Deny" => "deny",
        MessageDialogResult::Yes => "approve",
        MessageDialogResult::No => "deny",
        _ => {
            let _ = window.dialog().message("Review cancelled. No approval decision was submitted and no execution was started.")
                .title("OpenJarvis — V2 review cancelled").kind(MessageDialogKind::Info).parent(&window).blocking_show_with_result();
            return Ok(());
        }
    };
    let mut proof = serde_json::json!({
        "protocol": "jarvis-tauri-v2-decision-v1", "digest_scheme": bundle.digest_scheme,
        "task_id": bundle.task_id, "action_id": bundle.action_id, "principal_id": bundle.principal_id,
        "challenge_id": bundle.challenge_id, "nonce": bundle.nonce, "expires_at_utc": bundle.expires_at_utc,
        "task_digest": bundle.task_digest, "action_digest": bundle.action_digest,
        "approval_binding_digest": bundle.approval_binding_digest, "decision": decision,
    });
    let signature = approval_hmac(&session.key, &proof)
        .map_err(|error| format!("Could not sign the native decision: {error}"))?;
    proof["signature"] = serde_json::Value::String(signature);
    let decision_response = apply_server_auth(
        client.post(format!(
            "{base}/v2/desktop/tasks/{task_id}/approval-decision"
        )),
        api_key.as_deref(),
    )
    .json(&proof)
    .send()
    .await
    .map_err(|error| format!("Could not submit the native decision for task {task_id}: {error}"))?;
    let decision_body = v2_response_body(
        decision_response,
        "The backend rejected the native decision",
    )
    .await?;
    if decision != "approve" {
        let recorded: serde_json::Value =
            serde_json::from_str(&decision_body).map_err(|error| {
                format!("Backend recorded a denial but returned invalid status data: {error}")
            })?;
        let _ = window
            .dialog()
            .message(format!("Native denial recorded.\n\n{recorded:#}"))
            .title("OpenJarvis — V2 action denied")
            .kind(MessageDialogKind::Info)
            .parent(&window)
            .blocking_show_with_result();
        return Ok(());
    }
    let action_id = bundle.action_id;
    let execute_body = serde_json::json!({
        "challenge_id": bundle.challenge_id,
        "approval_binding_digest": bundle.approval_binding_digest,
    });
    let execute_response = apply_server_auth(
        client.post(format!("{base}/v2/desktop/tasks/{task_id}/actions/{action_id}/execute")),
        api_key.as_deref(),
    )
    .json(&execute_body)
    .send()
    .await
    .map_err(|error| format!("Approval was recorded, but execution request failed: {error}. Check task status before retrying."))?;
    let result_body = v2_response_body(execute_response, "Approval was recorded, but supervised execution was rejected; check task status before retrying").await?;
    let result: serde_json::Value = serde_json::from_str(&result_body)
        .map_err(|error| format!("Execution returned invalid terminal status data: {error}"))?;
    let state = result
        .pointer("/task/state")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("unknown");
    let _ = window
        .dialog()
        .message(format!(
            "V2 action terminal task state: {state}\n\n{result:#}"
        ))
        .title("OpenJarvis — V2 action result")
        .kind(if state == "verified" {
            MessageDialogKind::Info
        } else {
            MessageDialogKind::Warning
        })
        .parent(&window)
        .blocking_show_with_result();
    Ok(())
}

/// The normal task panel may request a native review for one visible task.
/// This command can only open the existing native review path; it cannot sign
/// a decision without the user choosing in the native confirmation dialog.
#[tauri::command]
async fn review_v2_task_from_ui(
    app: tauri::AppHandle,
    task_id: String,
    status: tauri::State<'_, SharedStatus>,
    session: tauri::State<'_, SharedApprovalSession>,
) -> Result<(), String> {
    if task_id.is_empty() || task_id.len() > 128 {
        return Err("Invalid task ID for native review".into());
    }
    run_v2_desktop_review(
        app,
        status.inner().clone(),
        session.inner().clone(),
        Some(task_id),
    )
    .await
}

async fn v2_response_body(response: reqwest::Response, context: &str) -> Result<String, String> {
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|error| format!("{context}: could not read backend response: {error}"))?;
    if !status.is_success() {
        return Err(v2_response_failure(context, status, &body));
    }
    Ok(body)
}

fn v2_response_failure(context: &str, status: reqwest::StatusCode, body: &str) -> String {
    let detail = body.chars().take(1200).collect::<String>();
    format!("{context} (HTTP {status}): {detail}")
}

#[tauri::command]
async fn start_backend(
    backend: tauri::State<'_, SharedBackend>,
    status: tauri::State<'_, SharedStatus>,
    approval_session: tauri::State<'_, SharedApprovalSession>,
) -> Result<(), String> {
    let Some(config) = read_configured_inference_config() else {
        *status.lock().await = SetupStatus::default();
        return Err("Choose an inference source before starting OpenJarvis.".into());
    };
    // Recovery is application-owned: terminate any child handles left by a
    // failed or interrupted boot before starting a fresh managed boot. This
    // also prevents a retry from layering a second server over stale state.
    backend.lock().await.stop_all().await;
    *status.lock().await = SetupStatus::starting(&config);
    let b = backend.inner().clone();
    let s = status.inner().clone();
    start_managed_boot(b, s, approval_session.inner().clone()).await;
    Ok(())
}

#[tauri::command]
async fn stop_backend(backend: tauri::State<'_, SharedBackend>) -> Result<(), String> {
    backend.lock().await.stop_all().await;
    Ok(())
}

/// Abort startup, stop every child, discard an unworkable source, and return
/// the UI to the inert chooser. This is the recovery path for setup failures.
#[tauri::command]
async fn reset_inference_source(
    backend: tauri::State<'_, SharedBackend>,
    status: tauri::State<'_, SharedStatus>,
) -> Result<(), String> {
    backend.lock().await.stop_all().await;
    discard_pending_inference_setup()?;
    *status.lock().await = SetupStatus::default();
    Ok(())
}

#[tauri::command]
async fn check_health(api_url: String) -> Result<serde_json::Value, String> {
    let url = format!(
        "{}/health",
        if api_url.is_empty() {
            api_base()
        } else {
            api_url
        }
    );
    let resp = reqwest::get(&url)
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn fetch_energy(api_url: String) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/telemetry/energy", base))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn fetch_telemetry(api_url: String) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/telemetry/stats", base))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn fetch_traces(api_url: String, limit: u32) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/traces?limit={}", base, limit))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn fetch_trace(api_url: String, trace_id: String) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/traces/{}", base, trace_id))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn fetch_learning_stats(api_url: String) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/learning/stats", base))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn fetch_learning_policy(api_url: String) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/learning/policy", base))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn fetch_memory_stats(api_url: String) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/memory/stats", base))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn search_memory(
    api_url: String,
    query: String,
    top_k: u32,
) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let client = reqwest::Client::new();
    let resp = client
        .post(format!("{}/v1/memory/search", base))
        .json(&serde_json::json!({"query": query, "top_k": top_k}))
        .send()
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn fetch_agents(api_url: String) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/agents", base))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn fetch_models(api_url: String) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/models", base))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

#[tauri::command]
async fn run_jarvis_command(args: Vec<String>) -> Result<String, String> {
    let is_serve = validate_jarvis_command_args(&args)?;
    let uv_bin = resolve_bin("uv");

    let mut cmd_args = vec!["run".to_string(), "jarvis".to_string()];
    cmd_args.extend(args.iter().cloned());

    let mut cmd = tokio::process::Command::new(&uv_bin);
    cmd.args(&cmd_args);
    // Run from the project root so `uv run jarvis` resolves the OpenJarvis
    // project regardless of the app's launch cwd. In a packaged install the
    // cwd isn't the checkout, so without this `jarvis` isn't found and the
    // backend never starts — the UI then shows "Failed to get response"
    // (see #531).
    if let Some(ref root) = find_project_root() {
        cmd.current_dir(root);
    }

    if !is_serve {
        // Short-lived command (e.g. `stop`, `status`): wait for it and return
        // its captured output.
        let output = cmd
            .output()
            .await
            .map_err(|e| format!("Failed to launch jarvis: {}", e))?;
        return if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).to_string())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).to_string())
        };
    }

    // `jarvis serve` is a long-running server that never exits. The old code
    // used `.output()`, which waits for the process to exit and so hung this
    // command forever — the "Start" button never resolved (#531). Spawn it
    // detached instead, drain stderr (a full 4 KB Windows pipe can otherwise
    // stall the child mid-startup, #309), and poll /health for readiness.
    cmd.stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to launch jarvis serve: {}", e))?;

    let tail: StderrTail = Arc::new(Mutex::new(Vec::new()));
    if let Some(stderr) = child.stderr.take() {
        spawn_jarvis_stderr_drainer(stderr, tail.clone());
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {}", e))?;
    let url = format!("http://127.0.0.1:{}/health", JARVIS_PORT);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(120);

    loop {
        // Surface an early crash (bad venv, missing Rust ext, etc.) right away
        // instead of waiting out the full readiness timeout.
        if let Ok(Some(status)) = child.try_wait() {
            let stderr = String::from_utf8_lossy(tail.lock().await.as_slice()).into_owned();
            return Err(format!(
                "jarvis serve exited (code {:?}) before becoming healthy:\n{}",
                status.code(),
                stderr.trim()
            ));
        }
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                // Leave the server running (the Child is detached on drop —
                // kill_on_drop defaults to false); `stop` tears it down.
                return Ok(format!(
                    "jarvis serve is ready on http://127.0.0.1:{}",
                    JARVIS_PORT
                ));
            }
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "jarvis serve did not become healthy on port {} within 120s.",
                JARVIS_PORT
            ));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Limit this webview command to the two lifecycle operations used by the UI.
/// It must not become a generic bridge to the full Jarvis CLI.
fn validate_jarvis_command_args(args: &[String]) -> Result<bool, String> {
    if args.len() == 1 && args[0] == "stop" {
        return Ok(false);
    }
    if args.len() == 3
        && args[0] == "serve"
        && args[1] == "--port"
        && args[2] == JARVIS_PORT.to_string()
    {
        return Ok(true);
    }
    Err("Unsupported desktop lifecycle command".into())
}

#[tauri::command]
async fn fetch_savings(api_url: String) -> Result<serde_json::Value, String> {
    let base = if api_url.is_empty() {
        api_base()
    } else {
        api_url
    };
    let resp = reqwest::get(format!("{}/v1/savings", base))
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    resp.json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))
}

/// Transcribe audio via the speech API endpoint.
#[tauri::command]
async fn transcribe_audio(
    api_url: String,
    audio_data: Vec<u8>,
    filename: String,
    hotwords: Option<String>,
    language: Option<String>,
    api_key: Option<String>,
) -> Result<serde_json::Value, String> {
    let url = format!("{}/v1/speech/transcribe", api_url);
    let client = reqwest::Client::new();

    let part = reqwest::multipart::Part::bytes(audio_data)
        .file_name(filename)
        .mime_str("audio/webm")
        .map_err(|e| format!("Failed to create multipart: {}", e))?;

    let mut form = reqwest::multipart::Form::new().part("file", part);
    // Optional vocabulary hint, e.g. the wake word in hands-free mode.
    if let Some(words) = hotwords.filter(|w| !w.trim().is_empty()) {
        form = form.text("hotwords", words);
    }
    if let Some(lang) = language.filter(|l| !l.trim().is_empty()) {
        form = form.text("language", lang);
    }

    let mut request = client.post(&url);
    if let Some(key) = api_key.filter(|key| !key.is_empty()) {
        request = request.bearer_auth(key);
    }
    let resp = request
        .multipart(form)
        .send()
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    let status = resp.status();
    let body = resp
        .text()
        .await
        .map_err(|e| format!("Invalid response: {}", e))?;
    if !status.is_success() {
        let detail = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .get("detail")
                    .and_then(|detail| detail.as_str())
                    .map(str::to_string)
            })
            .filter(|detail| !detail.is_empty())
            .unwrap_or(body);
        return Err(format!(
            "Transcription failed ({}): {}",
            status.as_u16(),
            detail
        ));
    }
    serde_json::from_str(&body).map_err(|e| format!("Invalid response: {}", e))
}

/// Submit savings to Supabase leaderboard.
#[tauri::command]
async fn submit_savings(
    supabase_url: String,
    supabase_key: String,
    payload: serde_json::Value,
) -> Result<bool, String> {
    if supabase_url.is_empty() || supabase_key.is_empty() {
        return Ok(false);
    }
    let client = reqwest::Client::new();
    let resp = client
        .post(format!(
            "{}/rest/v1/savings_entries?on_conflict=anon_id",
            supabase_url
        ))
        .header("Content-Type", "application/json")
        .header("apikey", &supabase_key)
        .header("Authorization", format!("Bearer {}", supabase_key))
        .header("Prefer", "resolution=merge-duplicates")
        .json(&payload)
        .send()
        .await
        .map_err(|e| format!("Supabase POST failed: {}", e))?;
    Ok(resp.status().is_success())
}

// ---------------------------------------------------------------------------
// Cloud API key management
// ---------------------------------------------------------------------------

const SECURE_KEY_SERVICE: &str = "OpenJarvis Cloud Keys";
// A first-run custom credential is kept in its own secure-storage slot until
// the managed backend has passed every readiness gate.  In particular, do not
// overwrite an existing <ENGINE>_API_KEY while setup can still be cancelled.
const PENDING_INFERENCE_API_KEY: &str = "OPENJARVIS_PENDING_INFERENCE_API_KEY";
const MANAGED_CLOUD_KEY_NAMES: &[&str] = &[
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "OPENROUTER_API_KEY",
    "ATLASCLOUD_API_KEY",
    "MINIMAX_API_KEY",
    "TAVILY_API_KEY",
];

/// Legacy path used by older desktop builds. New saves never write here.
fn legacy_cloud_keys_path() -> std::path::PathBuf {
    let home = home_dir();
    std::path::PathBuf::from(home)
        .join(".openjarvis")
        .join("cloud-keys.env")
}

fn validate_cloud_key_name(key_name: &str) -> Result<(), String> {
    let valid = !key_name.is_empty()
        && key_name.len() <= 128
        && key_name.ends_with("_API_KEY")
        && key_name
            .chars()
            .all(|ch| ch.is_ascii_uppercase() || ch.is_ascii_digit() || ch == '_');
    if valid {
        Ok(())
    } else {
        Err(format!("Invalid API key name: {}", key_name))
    }
}

fn engine_api_key_name(engine: &str) -> String {
    let normalized: String = engine
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = normalized.trim_matches('_');
    let engine_name = if trimmed.is_empty() {
        CUSTOM_FALLBACK_ENGINE.to_ascii_uppercase()
    } else {
        trimmed.to_string()
    };
    format!("{}_API_KEY", engine_name)
}

fn managed_cloud_key_names() -> Vec<String> {
    let mut names: Vec<String> = MANAGED_CLOUD_KEY_NAMES
        .iter()
        .map(|name| (*name).to_string())
        .collect();

    let cfg = read_inference_config();
    if matches!(&cfg.kind, SourceKind::Custom) {
        let engine = cfg
            .engine
            .unwrap_or_else(|| CUSTOM_FALLBACK_ENGINE.to_string());
        let key_name = engine_api_key_name(&engine);
        if validate_cloud_key_name(&key_name).is_ok() {
            names.push(key_name);
        }
    }

    names.sort();
    names.dedup();
    names
}

fn secure_store_get(key_name: &str) -> Result<Option<String>, String> {
    validate_cloud_key_name(key_name)?;
    let entry = keyring::Entry::new(SECURE_KEY_SERVICE, key_name).map_err(|err| {
        format!(
            "Failed to open secure key storage for {}: {}",
            key_name, err
        )
    })?;
    match entry.get_password() {
        Ok(value) => Ok(Some(value)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(err) => Err(format!(
            "Failed to read {} from secure key storage: {}",
            key_name, err
        )),
    }
}

fn secure_store_set(key_name: &str, key_value: &str) -> Result<(), String> {
    validate_cloud_key_name(key_name)?;
    let entry = keyring::Entry::new(SECURE_KEY_SERVICE, key_name).map_err(|err| {
        format!(
            "Failed to open secure key storage for {}: {}",
            key_name, err
        )
    })?;
    if key_value.is_empty() {
        return match entry.delete_credential() {
            Ok(()) => Ok(()),
            Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(format!(
                "Failed to remove {} from secure key storage: {}",
                key_name, err
            )),
        };
    }
    entry
        .set_password(key_value)
        .map_err(|err| format!("Failed to save {} in secure key storage: {}", key_name, err))
}

trait InferenceCredentialStore: Send + Sync {
    fn get(&self, key_name: &str) -> Result<Option<String>, String>;
    fn set(&self, key_name: &str, key_value: &str) -> Result<(), String>;
}

struct SystemInferenceCredentialStore;

impl InferenceCredentialStore for SystemInferenceCredentialStore {
    fn get(&self, key_name: &str) -> Result<Option<String>, String> {
        secure_store_get(key_name)
    }

    fn set(&self, key_name: &str, key_value: &str) -> Result<(), String> {
        secure_store_set(key_name, key_value)
    }
}

fn read_legacy_cloud_keys() -> Vec<(String, String)> {
    let path = legacy_cloud_keys_path();
    let mut keys = Vec::new();
    if let Ok(contents) = std::fs::read_to_string(&path) {
        for line in contents.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                keys.push((k.trim().to_string(), v.trim().to_string()));
            }
        }
    }
    keys
}

fn migrate_legacy_cloud_keys() {
    let path = legacy_cloud_keys_path();
    if !path.exists() {
        return;
    }

    let legacy_keys = read_legacy_cloud_keys();
    if legacy_keys.is_empty() {
        let _ = std::fs::remove_file(&path);
        return;
    }

    let mut migrated_all = true;
    for (key, value) in legacy_keys {
        if value.is_empty() {
            continue;
        }
        if secure_store_set(&key, &value).is_err() {
            migrated_all = false;
        }
    }

    if migrated_all {
        let _ = std::fs::remove_file(path);
    }
}

/// Read cloud keys from secure desktop storage and return key=value pairs.
fn read_cloud_keys() -> Vec<(String, String)> {
    migrate_legacy_cloud_keys();
    managed_cloud_key_names()
        .into_iter()
        .filter_map(|key| match secure_store_get(&key) {
            Ok(Some(value)) if !value.is_empty() => Some((key, value)),
            _ => None,
        })
        .collect()
}

/// Overlay a staged first-run credential onto the child-process environment.
/// The durable provider key remains untouched until setup is confirmed.
fn cloud_keys_for_inference(cfg: &InferenceConfig) -> Vec<(String, String)> {
    let mut keys = read_cloud_keys();
    let Some(credential) = PendingInferenceCredential::for_config(cfg) else {
        return keys;
    };
    let Ok(Some(staged)) = secure_store_get(PENDING_INFERENCE_API_KEY) else {
        return keys;
    };
    if staged.is_empty() {
        return keys;
    }
    keys.retain(|(name, _)| name != &credential.target_key);
    keys.push((credential.target_key, staged));
    keys
}

async fn reload_cloud_keys_at(reload_url: &str, keys: Vec<(String, String)>) {
    let key_map: serde_json::Map<String, serde_json::Value> = keys
        .into_iter()
        .map(|(key, value)| (key, serde_json::Value::String(value)))
        .collect();
    let _ = reqwest::Client::new()
        .post(reload_url)
        .json(&serde_json::json!({ "keys": key_map }))
        .timeout(std::time::Duration::from_secs(10))
        .send()
        .await;
}

/// Hot-reload only a live server process launched and owned by this desktop
/// process.  A healthy-looking loopback listener is not proof of ownership and
/// must never receive raw credentials.
async fn reload_cloud_keys_for_owned_backend(
    backend: &SharedBackend,
    status: &SharedStatus,
    keys: Vec<(String, String)>,
) {
    let reload_url = format!("http://127.0.0.1:{}/v1/cloud/reload", JARVIS_PORT);
    reload_cloud_keys_for_owned_backend_at(backend, status, keys, &reload_url).await;
}

async fn reload_cloud_keys_for_owned_backend_at(
    backend: &SharedBackend,
    status: &SharedStatus,
    keys: Vec<(String, String)>,
    reload_url: &str,
) {
    if !status.lock().await.server_ready {
        return;
    }

    // Keep the manager lock for the request so stop/reset cannot kill our
    // child and let an unrelated process claim the port between the ownership
    // check and the credential POST.
    let mut manager = backend.lock().await;
    let Some(handle) = manager.jarvis.as_mut() else {
        return;
    };
    if !matches!(handle.child.try_wait(), Ok(None)) {
        return;
    }
    reload_cloud_keys_at(reload_url, keys).await;
}

/// Save a single cloud API key to secure desktop storage.
#[tauri::command]
async fn save_cloud_key(
    key_name: String,
    key_value: String,
    backend: tauri::State<'_, SharedBackend>,
    status: tauri::State<'_, SharedStatus>,
) -> Result<(), String> {
    let key_value = key_value.trim().to_string();
    secure_store_set(&key_name, &key_value)?;

    // Tell only our own ready child to hot-reload its cloud engine.  Posting to
    // a merely responsive port would disclose the raw key to a port squatter.
    reload_cloud_keys_for_owned_backend(
        backend.inner(),
        status.inner(),
        vec![(key_name, key_value)],
    )
    .await;

    Ok(())
}

/// Get which cloud providers have keys configured (without exposing values).
#[tauri::command]
async fn get_cloud_key_status() -> Result<serde_json::Value, String> {
    migrate_legacy_cloud_keys();
    let status: Vec<serde_json::Value> = managed_cloud_key_names()
        .into_iter()
        .map(|key| {
            let set = matches!(secure_store_get(&key), Ok(Some(value)) if !value.is_empty());
            serde_json::json!({ "key": key, "set": set })
        })
        .collect();
    Ok(serde_json::json!(status))
}

/// Return the current inference-source config for the Settings UI.
#[tauri::command]
async fn get_inference_source() -> Result<InferenceConfig, String> {
    Ok(read_inference_config())
}

/// Persist the chosen inference source. `host` is normalized to a bare base
/// URL. For custom endpoints, an optional API key is stored in secure desktop
/// storage under `<ENGINE>_API_KEY`. Applies on next app launch.
#[tauri::command]
async fn set_inference_source(
    kind: String,
    model: Option<String>,
    host: Option<String>,
    engine: Option<String>,
    api_key: Option<String>,
    pending: Option<bool>,
) -> Result<(), String> {
    let kind = match kind.as_str() {
        "ollama" => SourceKind::Ollama,
        "custom" => SourceKind::Custom,
        other => return Err(format!("Unknown inference source kind: {:?}", other)),
    };
    let cfg = InferenceConfig {
        kind,
        confirmed: !pending.unwrap_or(false),
        model: model.filter(|m| !m.is_empty()),
        host: host.map(|h| normalize_host(&h)).filter(|h| !h.is_empty()),
        engine: engine.filter(|e| !e.is_empty()),
    };
    let api_key = api_key
        .map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty());
    if let SourceKind::Custom = cfg.kind {
        if cfg.host.is_none() {
            return Err("A server URL is required for a custom endpoint.".into());
        }
        if cfg.model.as_deref().unwrap_or("").is_empty() {
            return Err("A model name is required for a custom endpoint.".into());
        }
    }

    let store = SystemInferenceCredentialStore;
    if cfg.confirmed {
        persist_confirmed_inference_config(&cfg, api_key.as_deref(), &store)
    } else {
        stage_pending_inference_config(&cfg, api_key.as_deref(), &store)
    }
}

/// Pull a model via Ollama (called from frontend download button).
#[tauri::command]
async fn pull_ollama_model(model_name: String) -> Result<serde_json::Value, String> {
    pull_model(&model_name)
        .await
        .map_err(|e| format!("Failed to pull {}: {}", model_name, e))?;
    Ok(serde_json::json!({"status": "ok", "model": model_name}))
}

/// Delete a model from Ollama.
#[tauri::command]
async fn delete_ollama_model(model_name: String) -> Result<serde_json::Value, String> {
    let url = format!("http://127.0.0.1:{}/api/delete", OLLAMA_PORT);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .delete(&url)
        .json(&serde_json::json!({"name": model_name}))
        .send()
        .await
        .map_err(|e| format!("Delete failed: {}", e))?;
    if !resp.status().is_success() {
        return Err(format!("Delete returned status {}", resp.status()));
    }
    Ok(serde_json::json!({"status": "deleted", "model": model_name}))
}

// ---------------------------------------------------------------------------
// Inference-source selection (~/.openjarvis/inference.json)
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum SourceKind {
    Ollama,
    Custom,
}

impl Default for SourceKind {
    fn default() -> Self {
        SourceKind::Ollama
    }
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug, Default)]
struct InferenceConfig {
    #[serde(default)]
    kind: SourceKind,
    /// First-run choices stay pending until the complete backend reaches
    /// ready. Legacy configs predate this field and remain trusted.
    #[serde(default = "legacy_config_is_confirmed")]
    confirmed: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    model: Option<String>,
    /// Bare base URL (no trailing `/v1`), custom only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host: Option<String>,
    /// OpenAI-compatible engine key (e.g. "lmstudio"), custom only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    engine: Option<String>,
}

fn legacy_config_is_confirmed() -> bool {
    true
}

/// Path to the inference-source config (~/.openjarvis/inference.json).
fn inference_config_path() -> std::path::PathBuf {
    std::path::PathBuf::from(home_dir())
        .join(".openjarvis")
        .join("inference.json")
}

fn remove_inference_config_at(path: &std::path::Path) -> Result<(), String> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(format!("Failed to clear inference config: {}", err)),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PendingInferenceCredential {
    target_key: String,
}

impl PendingInferenceCredential {
    fn for_config(cfg: &InferenceConfig) -> Option<Self> {
        if cfg.confirmed || !matches!(cfg.kind, SourceKind::Custom) {
            return None;
        }
        let engine = cfg.engine.as_deref().unwrap_or(CUSTOM_FALLBACK_ENGINE);
        Some(Self {
            target_key: engine_api_key_name(engine),
        })
    }
}

fn restore_credential(
    store: &dyn InferenceCredentialStore,
    key_name: &str,
    previous: Option<&str>,
) -> Result<(), String> {
    store.set(key_name, previous.unwrap_or(""))
}

/// Persist a returning-user source and its optional credential as one logical
/// transaction. If the config write fails, restore the exact prior key.
fn persist_confirmed_inference_config(
    cfg: &InferenceConfig,
    api_key: Option<&str>,
    store: &dyn InferenceCredentialStore,
) -> Result<(), String> {
    persist_confirmed_inference_config_at(cfg, api_key, store, inference_config_path().as_path())
}

fn persist_confirmed_inference_config_at(
    cfg: &InferenceConfig,
    api_key: Option<&str>,
    store: &dyn InferenceCredentialStore,
    path: &std::path::Path,
) -> Result<(), String> {
    let Some(api_key) = api_key else {
        return write_inference_config_at(cfg, path);
    };
    let Some(target_key) = (matches!(cfg.kind, SourceKind::Custom))
        .then(|| engine_api_key_name(cfg.engine.as_deref().unwrap_or(CUSTOM_FALLBACK_ENGINE)))
    else {
        return write_inference_config_at(cfg, path);
    };

    let previous = store
        .get(&target_key)
        .map_err(|err| format!("Could not read the existing API key: {}", err))?;
    store
        .set(&target_key, api_key)
        .map_err(|err| format!("Could not store the API key: {}", err))?;
    if let Err(config_err) = write_inference_config_at(cfg, path) {
        return match restore_credential(store, &target_key, previous.as_deref()) {
            Ok(()) => Err(config_err),
            Err(restore_err) => Err(format!(
                "{}; additionally could not restore the previous API key: {}",
                config_err, restore_err
            )),
        };
    }
    Ok(())
}

/// Stage a first-run key in a dedicated secure slot. The real provider key is
/// not touched until the managed server is healthy and setup is confirmed.
fn stage_pending_inference_config(
    cfg: &InferenceConfig,
    api_key: Option<&str>,
    store: &dyn InferenceCredentialStore,
) -> Result<(), String> {
    stage_pending_inference_config_at(cfg, api_key, store, inference_config_path().as_path())
}

fn stage_pending_inference_config_at(
    cfg: &InferenceConfig,
    api_key: Option<&str>,
    store: &dyn InferenceCredentialStore,
    path: &std::path::Path,
) -> Result<(), String> {
    // A new choice supersedes any interrupted prior attempt. Fail closed if
    // secure storage cannot clear it: otherwise a stale secret could be bound
    // to the wrong engine when boot begins.
    store
        .set(PENDING_INFERENCE_API_KEY, "")
        .map_err(|err| format!("Could not clear a pending API key: {}", err))?;
    if matches!(cfg.kind, SourceKind::Custom) {
        if let Some(api_key) = api_key {
            store
                .set(PENDING_INFERENCE_API_KEY, api_key)
                .map_err(|err| format!("Could not stage the API key: {}", err))?;
        }
    }

    if let Err(config_err) = write_inference_config_at(cfg, path) {
        return match store.set(PENDING_INFERENCE_API_KEY, "") {
            Ok(()) => Err(config_err),
            Err(cleanup_err) => Err(format!(
                "{}; additionally could not discard the staged API key: {}",
                config_err, cleanup_err
            )),
        };
    }
    Ok(())
}

fn discard_pending_inference_setup() -> Result<(), String> {
    discard_pending_inference_setup_at(
        inference_config_path().as_path(),
        &SystemInferenceCredentialStore,
    )
}

fn discard_pending_inference_setup_at(
    path: &std::path::Path,
    store: &dyn InferenceCredentialStore,
) -> Result<(), String> {
    let key_result = store.set(PENDING_INFERENCE_API_KEY, "");
    let config_result = remove_inference_config_at(path);
    match (key_result, config_result) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(key_err), Ok(())) => Err(format!("Failed to discard pending API key: {}", key_err)),
        (Ok(()), Err(config_err)) => Err(config_err),
        (Err(key_err), Err(config_err)) => Err(format!(
            "{}; additionally failed to discard pending API key: {}",
            config_err, key_err
        )),
    }
}

/// Rolls a first-run choice back whenever boot exits before confirmation.
/// Confirmed returning-user configs are never removed by a transient outage.
struct PendingInferenceRollback {
    path: Option<std::path::PathBuf>,
    credential: Option<PendingInferenceCredential>,
    credential_store: Option<Arc<dyn InferenceCredentialStore>>,
}

impl PendingInferenceRollback {
    fn new(cfg: &InferenceConfig) -> Self {
        Self {
            path: (!cfg.confirmed).then_some(inference_config_path()),
            credential: PendingInferenceCredential::for_config(cfg),
            credential_store: (!cfg.confirmed).then(|| {
                Arc::new(SystemInferenceCredentialStore) as Arc<dyn InferenceCredentialStore>
            }),
        }
    }

    #[cfg(test)]
    fn at_path(cfg: &InferenceConfig, path: std::path::PathBuf) -> Self {
        Self {
            path: (!cfg.confirmed).then_some(path),
            credential: None,
            credential_store: None,
        }
    }

    #[cfg(test)]
    fn at_path_with_store(
        cfg: &InferenceConfig,
        path: std::path::PathBuf,
        credential_store: Arc<dyn InferenceCredentialStore>,
    ) -> Self {
        Self {
            path: (!cfg.confirmed).then_some(path),
            credential: PendingInferenceCredential::for_config(cfg),
            credential_store: (!cfg.confirmed).then_some(credential_store),
        }
    }

    fn disarm(&mut self) {
        self.path = None;
        self.credential = None;
        self.credential_store = None;
    }

    fn staged_credential_present(&self) -> Result<bool, String> {
        let (Some(_), Some(store)) = (&self.credential, &self.credential_store) else {
            return Ok(false);
        };
        Ok(matches!(
            store.get(PENDING_INFERENCE_API_KEY)?,
            Some(value) if !value.is_empty()
        ))
    }

    /// Commit a staged first-run choice only after every readiness gate has
    /// succeeded.  Keeping this operation on the rollback guard makes all
    /// successful exits use the same write-then-disarm ordering: if the write
    /// fails (or the future is cancelled), `Drop` removes the staged file.
    fn confirm(&mut self, cfg: &mut InferenceConfig) -> Result<(), String> {
        if cfg.confirmed {
            self.disarm();
            return Ok(());
        }

        let path = self
            .path
            .as_ref()
            .ok_or_else(|| "Pending inference setup lost its rollback path.".to_string())?;
        let mut confirmed = cfg.clone();
        confirmed.confirmed = true;

        let mut promoted: Option<(String, Option<String>)> = None;
        if let (Some(credential), Some(store)) = (&self.credential, &self.credential_store) {
            if let Some(staged) = store.get(PENDING_INFERENCE_API_KEY)? {
                if !staged.is_empty() {
                    let previous = store.get(&credential.target_key)?;
                    store.set(&credential.target_key, &staged)?;
                    if let Err(cleanup_err) = store.set(PENDING_INFERENCE_API_KEY, "") {
                        let restore_result = restore_credential(
                            store.as_ref(),
                            &credential.target_key,
                            previous.as_deref(),
                        );
                        return match restore_result {
                            Ok(()) => Err(cleanup_err),
                            Err(restore_err) => Err(format!(
                                "{}; additionally could not restore the previous API key: {}",
                                cleanup_err, restore_err
                            )),
                        };
                    }
                    promoted = Some((credential.target_key.clone(), previous));
                }
            }
        }

        if let Err(config_err) = write_inference_config_at(&confirmed, path) {
            if let (Some((target_key, previous)), Some(store)) = (promoted, &self.credential_store)
            {
                return match restore_credential(store.as_ref(), &target_key, previous.as_deref()) {
                    Ok(()) => Err(config_err),
                    Err(restore_err) => Err(format!(
                        "{}; additionally could not restore the previous API key: {}",
                        config_err, restore_err
                    )),
                };
            }
            return Err(config_err);
        }
        *cfg = confirmed;
        self.disarm();
        Ok(())
    }
}

impl Drop for PendingInferenceRollback {
    fn drop(&mut self) {
        if let Some(path) = self.path.take() {
            let _ = std::fs::remove_file(path);
        }
        if self.credential.take().is_some() {
            if let Some(store) = self.credential_store.take() {
                let _ = store.set(PENDING_INFERENCE_API_KEY, "");
            }
        }
    }
}

/// Parse only an explicitly persisted source choice. Missing/invalid config is
/// intentionally `None`: callers on the boot path must wait for setup rather
/// than silently falling back to Ollama.
fn parse_configured_inference_config(text: &str) -> Option<InferenceConfig> {
    let value = serde_json::from_str::<serde_json::Value>(text).ok()?;
    if !value.as_object()?.contains_key("kind") {
        return None;
    }
    serde_json::from_value::<InferenceConfig>(value).ok()
}

fn read_configured_inference_config() -> Option<InferenceConfig> {
    std::fs::read_to_string(inference_config_path())
        .ok()
        .and_then(|text| parse_configured_inference_config(&text))
}

/// Read the on-disk inference config, or the Ollama default if absent.
fn read_inference_config() -> InferenceConfig {
    read_configured_inference_config().unwrap_or_default()
}

/// Write the inference config to disk (pretty JSON).
fn write_inference_config(cfg: &InferenceConfig) -> Result<(), String> {
    let path = inference_config_path();
    write_inference_config_at(cfg, &path)
}

fn write_inference_config_at(cfg: &InferenceConfig, path: &std::path::Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let json = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    std::fs::write(path, json + "\n").map_err(|e| format!("Failed to save inference config: {}", e))
}

/// Upsert `[engine.<engine>] host = "<host>"` into an existing config.toml
/// string, preserving all other content/formatting. Pure: string in, string out.
fn upsert_engine_host(existing: &str, engine: &str, host: &str) -> Result<String, String> {
    let mut doc = existing
        .parse::<toml_edit::DocumentMut>()
        .map_err(|e| format!("Invalid config.toml: {}", e))?;
    doc["engine"][engine]["host"] = toml_edit::value(host);
    Ok(doc.to_string())
}

/// Write the custom-endpoint host into ~/.openjarvis/config.toml so
/// `jarvis serve` (which reads that file via load_config) points at it.
/// The `<ENGINE>_HOST` env var is unreliable — it is shadowed by the engine's
/// non-empty default host in the Python layer — so config.toml is the override.
fn set_engine_host_in_config(engine: &str, host: &str) -> Result<(), String> {
    let path = std::path::PathBuf::from(home_dir())
        .join(".openjarvis")
        .join("config.toml");
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    let updated = upsert_engine_host(&existing, engine, host)?;
    std::fs::write(&path, updated).map_err(|e| format!("Failed to write config.toml: {}", e))
}

/// Normalize a user-entered server URL to a bare base host: trim whitespace,
/// drop a trailing `/v1` segment (the engine re-appends its own api prefix),
/// then drop any trailing slash.
fn normalize_host(raw: &str) -> String {
    let s = raw.trim().trim_end_matches('/');
    let s = s.strip_suffix("/v1").unwrap_or(s);
    s.trim_end_matches('/').to_string()
}

/// Check speech backend health.
#[tauri::command]
async fn speech_health(api_url: String) -> Result<serde_json::Value, String> {
    let url = format!("{}/v1/speech/health", api_url);
    let resp = reqwest::get(&url)
        .await
        .map_err(|e| format!("Connection failed: {}", e))?;
    let body: serde_json::Value = resp
        .json()
        .await
        .map_err(|e| format!("Invalid response: {}", e))?;
    Ok(body)
}

// ---------------------------------------------------------------------------
// Native macOS overlay — NSPanel + WKWebView, entirely bypassing Tauri's
// window management so we get proper always-on-top, transparency, non-
// activating panel behaviour and cross-Space support.
// ---------------------------------------------------------------------------

#[cfg(target_os = "macos")]
mod native_overlay {
    use objc::declare::ClassDecl;
    use objc::runtime::{Class, Object, Sel, BOOL, NO, YES};
    use objc::{class, msg_send, sel, sel_impl};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Raw pointer to the NSPanel, stored as usize for atomicity.
    static PANEL_PTR: AtomicUsize = AtomicUsize::new(0);
    /// Raw pointer to the WKWebView inside the panel.
    static WEBVIEW_PTR: AtomicUsize = AtomicUsize::new(0);
    /// Raw pointer to the previously-frontmost NSRunningApplication.
    static PREV_APP: AtomicUsize = AtomicUsize::new(0);

    // CoreGraphics geometry types expected by AppKit.
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGPoint {
        x: f64,
        y: f64,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGSize {
        width: f64,
        height: f64,
    }
    #[repr(C)]
    #[derive(Copy, Clone)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    /// Create an autoreleased NSString from a Rust &str.
    unsafe fn nsstring(s: &str) -> *mut Object {
        let obj: *mut Object = msg_send![class!(NSString), alloc];
        msg_send![obj,
            initWithBytes: s.as_ptr()
            length: s.len()
            encoding: 4usize  // NSUTF8StringEncoding
        ]
    }

    // ------------------------------------------------------------------
    // Conversation persistence
    // ------------------------------------------------------------------

    fn conversation_path() -> std::path::PathBuf {
        std::path::PathBuf::from(super::home_dir())
            .join(".openjarvis")
            .join("overlay-conversation.json")
    }

    pub fn load_conversation() -> String {
        std::fs::read_to_string(conversation_path()).unwrap_or_else(|_| "[]".into())
    }

    /// Read cloud API keys and return a JSON array of model IDs
    /// whose provider has a key configured.
    fn cloud_models_json() -> String {
        let keys = super::read_cloud_keys();
        let mut models: Vec<&str> = Vec::new();
        for (name, value) in &keys {
            if value.is_empty() {
                continue;
            }
            match name.as_str() {
                "OPENAI_API_KEY" => models.extend(["gpt-4o", "gpt-4o-mini"]),
                "ANTHROPIC_API_KEY" => {
                    models.extend(["claude-sonnet-4-20250514", "claude-haiku-4-20250414"])
                }
                "GEMINI_API_KEY" | "GOOGLE_API_KEY" => {
                    models.extend(["gemini-2.5-flash", "gemini-2.5-pro"])
                }
                _ => {}
            }
        }
        serde_json::to_string(&models).unwrap_or_else(|_| "[]".into())
    }

    fn save_conversation(json: &str) {
        let path = conversation_path();
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, json);
    }

    /// Apply every transparency trick to the WKWebView.
    /// Called once at creation and again after the page finishes loading.
    unsafe fn force_transparent(wv: *mut Object) {
        let clear: *mut Object = msg_send![class!(NSColor), clearColor];
        let _: () = msg_send![wv, _setDrawsBackground: NO];
        let no_num: *mut Object = msg_send![class!(NSNumber), numberWithBool: NO];
        let _: () = msg_send![wv, setValue: no_num forKey: nsstring("drawsBackground")];
        let _: () = msg_send![wv, setUnderPageBackgroundColor: clear];
        // Also inject CSS to nuke any remaining background
        let js = nsstring(
            "document.documentElement.style.background='transparent';\
             document.body.style.background='transparent';",
        );
        let nil: *mut Object = std::ptr::null_mut();
        let _: () = msg_send![wv, evaluateJavaScript: js completionHandler: nil];
    }

    // ------------------------------------------------------------------
    // Public API (must be called on the main thread)
    // ------------------------------------------------------------------

    /// Build the native overlay panel.  Call once during app setup.
    pub unsafe fn create(html: &str, api_port: u16) {
        // --- Custom NSPanel subclass that accepts keyboard input ------
        if Class::get("JarvisOverlayPanel").is_none() {
            let sup = Class::get("NSPanel").unwrap();
            let mut decl = ClassDecl::new("JarvisOverlayPanel", sup).unwrap();
            extern "C" fn yes(_: &Object, _: Sel) -> BOOL {
                YES
            }
            decl.add_method(
                sel!(canBecomeKeyWindow),
                yes as extern "C" fn(&Object, Sel) -> BOOL,
            );
            decl.register();
        }

        // --- WKNavigationDelegate — re-apply transparency after load --
        if Class::get("JarvisOverlayNavDelegate").is_none() {
            let sup = Class::get("NSObject").unwrap();
            let mut decl = ClassDecl::new("JarvisOverlayNavDelegate", sup).unwrap();
            extern "C" fn did_finish(_: &Object, _: Sel, wv: *mut Object, _nav: *mut Object) {
                unsafe {
                    force_transparent(wv);
                }
            }
            decl.add_method(
                sel!(webView:didFinishNavigation:),
                did_finish as extern "C" fn(&Object, Sel, *mut Object, *mut Object),
            );
            decl.register();
        }

        // --- WKScriptMessageHandler so JS can call hide() ------------
        if Class::get("JarvisOverlayMsgHandler").is_none() {
            let sup = Class::get("NSObject").unwrap();
            let mut decl = ClassDecl::new("JarvisOverlayMsgHandler", sup).unwrap();
            extern "C" fn on_msg(_: &Object, _: Sel, _ctrl: *mut Object, msg: *mut Object) {
                unsafe {
                    let body: *mut Object = msg_send![msg, body];
                    if body.is_null() {
                        return;
                    }
                    let c: *const std::os::raw::c_char = msg_send![body, UTF8String];
                    if c.is_null() {
                        return;
                    }
                    if let Ok(s) = std::ffi::CStr::from_ptr(c).to_str() {
                        if s == "hide" {
                            hide();
                        } else if let Some(json) = s.strip_prefix("save:") {
                            save_conversation(json);
                        } else if let Some(coords) = s.strip_prefix("drag:") {
                            drag(coords);
                        }
                    }
                }
            }
            decl.add_method(
                sel!(userContentController:didReceiveScriptMessage:),
                on_msg as extern "C" fn(&Object, Sel, *mut Object, *mut Object),
            );
            decl.register();
        }

        // --- Create the NSPanel --------------------------------------
        let frame = CGRect {
            origin: CGPoint { x: 0.0, y: 0.0 },
            size: CGSize {
                width: 560.0,
                height: 400.0,
            },
        };
        // NSWindowStyleMaskNonactivatingPanel = 1 << 7
        let style: u64 = 1 << 7;

        let cls = Class::get("JarvisOverlayPanel").unwrap();
        let panel: *mut Object = msg_send![cls, alloc];
        let panel: *mut Object = msg_send![panel,
            initWithContentRect: frame
            styleMask: style
            backing: 2u64       // NSBackingStoreBuffered
            defer: NO
        ];

        // Window level — NSFloatingWindowLevel (3).
        let _: () = msg_send![panel, setLevel: 3_i64];
        // canJoinAllSpaces (1) | fullScreenAuxiliary (1<<8)
        let _: () = msg_send![panel, setCollectionBehavior: 257_u64];
        let _: () = msg_send![panel, setHidesOnDeactivate: NO];
        let _: () = msg_send![panel, setOpaque: NO];
        let _: () = msg_send![panel, setHasShadow: NO];
        let _: () = msg_send![panel, setMovableByWindowBackground: YES];

        let clear: *mut Object = msg_send![class!(NSColor), clearColor];
        let _: () = msg_send![panel, setBackgroundColor: clear];
        let _: () = msg_send![panel, center];

        // --- WKWebView -----------------------------------------------
        let cfg: *mut Object = msg_send![class!(WKWebViewConfiguration), alloc];
        let cfg: *mut Object = msg_send![cfg, init];

        // Attach message handler ("overlay" channel)
        let hcls = Class::get("JarvisOverlayMsgHandler").unwrap();
        let handler: *mut Object = msg_send![hcls, alloc];
        let handler: *mut Object = msg_send![handler, init];
        let uc: *mut Object = msg_send![cfg, userContentController];
        let _: () = msg_send![uc,
            addScriptMessageHandler: handler
            name: nsstring("overlay")
        ];

        let wv: *mut Object = msg_send![class!(WKWebView), alloc];
        let wv: *mut Object = msg_send![wv,
            initWithFrame: frame
            configuration: cfg
        ];

        // ---- Make the webview fully transparent ----
        force_transparent(wv);

        // Set navigation delegate so we re-apply after page loads
        let nav_cls = Class::get("JarvisOverlayNavDelegate").unwrap();
        let nav_del: *mut Object = msg_send![nav_cls, alloc];
        let nav_del: *mut Object = msg_send![nav_del, init];
        let _: () = msg_send![wv, setNavigationDelegate: nav_del];

        let _: () = msg_send![panel, setContentView: wv];
        WEBVIEW_PTR.store(wv as usize, Ordering::SeqCst);

        // Inject saved conversation into the HTML template, then load it.
        // Use the API server as the base URL so fetch() is same-origin.
        // Escape "</" so the JSON can't prematurely close the <script> tag.
        // ("\/" is valid JSON — resolves back to "/" when parsed.)
        let saved = load_conversation().replace("</", "<\\/");
        let cloud = cloud_models_json();
        let filled = html
            .replace("__SAVED_MESSAGES__", &saved)
            .replace("__CLOUD_MODELS__", &cloud);
        let base_str = nsstring(&format!("http://127.0.0.1:{}", api_port));
        let base_url: *mut Object = msg_send![class!(NSURL), URLWithString: base_str];
        let _: () = msg_send![wv,
            loadHTMLString: nsstring(&filled)
            baseURL: base_url
        ];

        PANEL_PTR.store(panel as usize, Ordering::SeqCst);
    }

    pub unsafe fn toggle() {
        let ptr = PANEL_PTR.load(Ordering::SeqCst);
        if ptr == 0 {
            return;
        }
        let panel = ptr as *mut Object;
        let vis: BOOL = msg_send![panel, isVisible];
        if vis != NO {
            hide();
        } else {
            show();
        }
    }

    pub unsafe fn show() {
        let ptr = PANEL_PTR.load(Ordering::SeqCst);
        if ptr == 0 {
            return;
        }
        let panel = ptr as *mut Object;

        // Re-apply transparency every time (the webview can reset it)
        let wv_ptr = WEBVIEW_PTR.load(Ordering::SeqCst);
        if wv_ptr != 0 {
            force_transparent(wv_ptr as *mut Object);
        }

        // Remember the currently-frontmost app so we can restore it.
        let ws: *mut Object = msg_send![class!(NSWorkspace), sharedWorkspace];
        let front: *mut Object = msg_send![ws, frontmostApplication];
        if !front.is_null() {
            let _: () = msg_send![front, retain];
            let old = PREV_APP.swap(front as usize, Ordering::SeqCst);
            if old != 0 {
                let _: () = msg_send![(old as *mut Object), release];
            }
        }

        // Activate our process so the panel receives keyboard input.
        let app: *mut Object = msg_send![class!(NSApplication), sharedApplication];
        let _: () = msg_send![app, activateIgnoringOtherApps: YES];
        let nil: *mut Object = std::ptr::null_mut();
        let _: () = msg_send![panel, makeKeyAndOrderFront: nil];

        // Focus the text field inside the webview.
        let wv: *mut Object = msg_send![panel, contentView];
        let js = nsstring("document.getElementById('input').focus()");
        let _: () = msg_send![wv, evaluateJavaScript: js completionHandler: nil];
    }

    /// Move the panel by a screen-space delta (called from JS drag handler).
    unsafe fn drag(coords: &str) {
        let ptr = PANEL_PTR.load(Ordering::SeqCst);
        if ptr == 0 {
            return;
        }
        let panel = ptr as *mut Object;
        let Some((dxs, dys)) = coords.split_once(',') else {
            return;
        };
        let Ok(dx) = dxs.parse::<f64>() else { return };
        let Ok(dy) = dys.parse::<f64>() else { return };
        // NSWindow frame origin is bottom-left; screen Y increases upward,
        // but mouse screenY increases downward, so invert dy.
        let frame: CGRect = msg_send![panel, frame];
        let origin = CGPoint {
            x: frame.origin.x + dx,
            y: frame.origin.y - dy,
        };
        let _: () = msg_send![panel, setFrameOrigin: origin];
    }

    pub unsafe fn hide() {
        let ptr = PANEL_PTR.load(Ordering::SeqCst);
        if ptr == 0 {
            return;
        }
        let panel = ptr as *mut Object;
        let nil: *mut Object = std::ptr::null_mut();
        let _: () = msg_send![panel, orderOut: nil];

        // Give focus back to whatever app was frontmost before.
        let prev = PREV_APP.swap(0, Ordering::SeqCst);
        if prev != 0 {
            let prev_app = prev as *mut Object;
            let _: BOOL = msg_send![prev_app, activateWithOptions: 2_u64];
            let _: () = msg_send![prev_app, release];
        }
    }
}

/// Dispatch a closure onto the main thread via GCD.
#[cfg(target_os = "macos")]
fn on_main_thread(f: impl FnOnce() + Send + 'static) {
    dispatch::Queue::main().exec_async(f);
}

// ---------------------------------------------------------------------------
// Overlay Tauri commands (thin wrappers that dispatch to the main thread)
// ---------------------------------------------------------------------------

#[tauri::command]
async fn get_overlay_conversation() -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        return Ok(native_overlay::load_conversation());
    }
    #[cfg(not(target_os = "macos"))]
    Ok("[]".into())
}

#[tauri::command]
async fn toggle_overlay() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    on_main_thread(|| unsafe { native_overlay::toggle() });
    Ok(())
}

#[tauri::command]
async fn hide_overlay() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    on_main_thread(|| unsafe { native_overlay::hide() });
    Ok(())
}

// ---------------------------------------------------------------------------
// App entry point
// ---------------------------------------------------------------------------

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let backend: SharedBackend = Arc::new(Mutex::new(BackendManager::default()));
    let approval_session: SharedApprovalSession = Arc::new(ApprovalSession::new().ok());
    let configured_at_launch = match read_configured_inference_config() {
        Some(cfg) if cfg.confirmed => {
            // A confirmed source never consumes a staging slot. Clear any
            // remnant from a prior interrupted config write.
            let _ = secure_store_set(PENDING_INFERENCE_API_KEY, "");
            Some(cfg)
        }
        Some(_) => {
            // A prior first-run boot was interrupted or failed before it
            // reached ready. Never replay that unvalidated choice on launch.
            let _ = discard_pending_inference_setup();
            None
        }
        None => {
            // Clean up a stage left behind if the process exited between the
            // secure-store write and the pending config write.
            let _ = secure_store_set(PENDING_INFERENCE_API_KEY, "");
            None
        }
    };
    let initial_status = configured_at_launch
        .as_ref()
        .map(SetupStatus::starting)
        .unwrap_or_default();
    let status: SharedStatus = Arc::new(Mutex::new(initial_status));

    let boot_backend_ref = backend.clone();
    let boot_status_ref = status.clone();
    let boot_approval_ref = approval_session.clone();

    let builder = tauri::Builder::default()
        .on_page_load(|webview, payload| {
            if payload.event() == tauri::webview::PageLoadEvent::Finished
                && is_tauri_app_url(payload.url())
            {
                let _ = webview.eval(TAURI_PWA_CACHE_MIGRATION_JS);
            }
        })
        .manage(backend.clone())
        .manage(status.clone())
        .manage(approval_session.clone())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec!["--hidden"]),
        ))
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_focus();
            }
        }));

    // This feature is opt-in, has a release-build compile guard above, and is
    // enabled only by the dedicated WDIO build command. No WDIO test bridge or
    // HTTP WebDriver server is registered in ordinary application builds.
    #[cfg(feature = "wdio")]
    let builder = builder
        .plugin(tauri_plugin_wdio::init())
        .plugin(tauri_plugin_wdio_webdriver::init());

    builder
        .setup(move |app| {
            // System tray
            let show = MenuItemBuilder::with_id("show", "Show / Hide").build(app)?;
            let health = MenuItemBuilder::with_id("health", "Health: starting...")
                .enabled(false)
                .build(app)?;
            let review =
                MenuItemBuilder::with_id("review_desktop_task", "Review pending desktop task")
                    .build(app)?;
            let review_v2 =
                MenuItemBuilder::with_id("review_v2_desktop_task", "Review pending JCS V2 task")
                    .build(app)?;
            let quit = MenuItemBuilder::with_id("quit", "Quit OpenJarvis").build(app)?;

            let menu = MenuBuilder::new(app)
                .item(&show)
                .separator()
                .item(&review)
                .item(&review_v2)
                .item(&health)
                .separator()
                .item(&quit)
                .build()?;

            let _tray = TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("OpenJarvis")
                .menu(&menu)
                .on_menu_event({
                    let approval_status = boot_status_ref.clone();
                    let approval_session = boot_approval_ref.clone();
                    move |app, event| match event.id().as_ref() {
                        "show" => {
                            if let Some(window) = app.get_webview_window("main") {
                                if window.is_visible().unwrap_or(false) {
                                    let _ = window.hide();
                                } else {
                                    let _ = window.show();
                                    let _ = window.set_focus();
                                }
                            }
                        }
                        "quit" => {
                            app.exit(0);
                        }
                        "review_desktop_task" => {
                            tauri::async_runtime::spawn(review_pending_desktop_task(
                                app.clone(),
                                approval_status.clone(),
                                approval_session.clone(),
                            ));
                        }
                        "review_v2_desktop_task" => {
                            tauri::async_runtime::spawn(review_pending_v2_desktop_task(
                                app.clone(),
                                approval_status.clone(),
                                approval_session.clone(),
                                None,
                            ));
                        }
                        _ => {}
                    }
                })
                .build(app)?;

            // Create native macOS overlay panel
            #[cfg(target_os = "macos")]
            unsafe {
                native_overlay::create(include_str!("overlay.html"), JARVIS_PORT);
            }

            // Register Cmd+Shift+Space to toggle the overlay
            {
                use tauri_plugin_global_shortcut::{
                    Code, GlobalShortcutExt, Modifiers, Shortcut, ShortcutState,
                };
                let sc = Shortcut::new(Some(Modifiers::META | Modifiers::SHIFT), Code::Space);
                if let Err(e) = app.global_shortcut().on_shortcut(sc, |_app, _sc, ev| {
                    if ev.state == ShortcutState::Pressed {
                        #[cfg(target_os = "macos")]
                        unsafe {
                            native_overlay::toggle();
                        }
                    }
                }) {
                    eprintln!("Warning: could not register Cmd+Shift+Space: {e}");
                }
            }

            // Returning users keep automatic startup after they have persisted
            // a source. Fresh installs stay inert until the setup UI records
            // explicit consent and invokes `start_backend`.
            if configured_at_launch.is_some() {
                tauri::async_runtime::spawn(start_managed_boot(
                    boot_backend_ref,
                    boot_status_ref,
                    boot_approval_ref,
                ));
            }

            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_setup_status,
            get_api_base,
            start_backend,
            stop_backend,
            reset_inference_source,
            check_health,
            fetch_energy,
            fetch_telemetry,
            fetch_traces,
            fetch_trace,
            fetch_learning_stats,
            fetch_learning_policy,
            fetch_memory_stats,
            search_memory,
            fetch_agents,
            fetch_models,
            run_jarvis_command,
            fetch_savings,
            submit_savings,
            transcribe_audio,
            speech_health,
            pull_ollama_model,
            delete_ollama_model,
            save_cloud_key,
            get_cloud_key_status,
            get_inference_source,
            set_inference_source,
            toggle_overlay,
            hide_overlay,
            get_overlay_conversation,
            review_v2_task_from_ui,
        ])
        .build(tauri::generate_context!())
        .expect("error while building OpenJarvis Desktop")
        .run(move |_app, event| {
            if let tauri::RunEvent::ExitRequested { .. } = event {
                let b = backend.clone();
                // RunEvent::ExitRequested is the last reliable point to stop
                // desktop-owned children. Spawning cleanup here lets the run
                // loop exit before the future is polled, orphaning the server.
                tauri::async_runtime::block_on(async move {
                    b.lock().await.stop_all().await;
                });
            }
        });
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::{
        api_base, apply_server_auth, backend_checkout_target, begin_v2_native_review, boot_plan,
        check_port_available, choose_pending_task, choose_pending_task_index,
        classify_desktop_task_route_status, default_local_model, desktop_backend_serve_args,
        desktop_task_route_error, discard_pending_inference_setup_at,
        format_extension_import_failure, format_missing_rust_toolchain, format_port_unavailable,
        format_uv_sync_failure, format_uv_sync_spawn_error, managed_cloud_key_names,
        matching_installed_model, model_download_layer_percent, model_names_match,
        native_task_choice_from_dialog, new_backend_instance_id, normalize_host,
        openjarvis_config_path_from, parse_configured_inference_config, parse_ollama_model_names,
        pending_task_choice_text, pending_v2_task_digest, persist_confirmed_inference_config_at,
        preferred_installed_model, project_root_near_executable,
        reload_cloud_keys_for_owned_backend_at, server_api_key_from_config,
        should_persist_resolved_model, spawn_owned_child, stage_pending_inference_config_at,
        startup_installed_model, upsert_engine_host, uv_sync_stderr_tail, v2_response_failure,
        valid_desktop_task_list, valid_v2_envelope, validate_jarvis_command_args,
        verify_desktop_task_api, BackendManager, DesktopTaskRouteStatus, InferenceConfig,
        InferenceCredentialStore, NativeTaskChoice, NativeTaskSelection, PendingInferenceRollback,
        SetupStatus, SourceKind, DESKTOP_UV_SYNC_COMMAND, JARVIS_PORT, PENDING_INFERENCE_API_KEY,
    };
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    #[test]
    fn v2_approval_envelopes_are_domain_and_scheme_bound() {
        let valid = serde_json::json!({
            "digest_scheme":"jarvis-jcs-sha256-v2",
            "digest_domain":"task",
            "digest":format!("sha256:{}", "a".repeat(64)),
        });
        assert!(valid_v2_envelope(&valid, "task"));
        assert!(!valid_v2_envelope(&valid, "action"));
        let mut malformed = valid.clone();
        malformed["digest_scheme"] = serde_json::json!("jarvis-plan-sha256-v1");
        assert!(!valid_v2_envelope(&malformed, "task"));
        malformed = valid.clone();
        malformed["unexpected"] = serde_json::json!(true);
        assert!(!valid_v2_envelope(&malformed, "task"));
    }

    #[test]
    fn desktop_task_list_accepts_legacy_single_action_digest_but_binds_new_digest() {
        let mut single = serde_json::json!([{
            "task": {"task_id":"task-1", "state":"proposed", "goal_summary":"Open Notes", "plan_digest":"sha256:plan"},
            "actions": [{
                "action_id":"action-1", "task_id":"task-1", "task_plan_digest":"",
                "sequence_index":0, "operation":"ui.window_activate", "risk_class":"medium",
                "externally_consequential":true, "idempotency":"idempotent",
                "target":{"semantic_locator":{}}, "arguments":{},
                "expected_effects":[{"predicate_id":"ui.window_foreground", "parameters":{}}]
            }]
        }]);
        assert!(valid_desktop_task_list(&single));

        single[0]["actions"][0]["task_plan_digest"] = serde_json::json!("sha256:plan");
        assert!(valid_desktop_task_list(&single));

        single[0]["actions"][0]["task_plan_digest"] = serde_json::json!("sha256:other");
        assert!(!valid_desktop_task_list(&single));

        single[0]["actions"][0]["task_plan_digest"] = serde_json::json!("sha256:plan");
        let mut second = single[0]["actions"][0].clone();
        second["sequence_index"] = serde_json::json!(1);
        single[0]["actions"].as_array_mut().unwrap().push(second);
        assert!(valid_desktop_task_list(&single));

        single[0]["actions"][1]["task_plan_digest"] = serde_json::json!("");
        assert!(!valid_desktop_task_list(&single));

        single[0]["actions"][1]["task_plan_digest"] = serde_json::json!("sha256:other");
        assert!(!valid_desktop_task_list(&single));
    }

    #[test]
    fn desktop_server_auth_reads_the_configured_key_without_exposing_it_over_ipc() {
        assert_eq!(
            server_api_key_from_config("[server.auth]\napi_key = 'native-test-key'\n").unwrap(),
            Some("native-test-key".to_string())
        );
        assert_eq!(
            server_api_key_from_config("[server.auth]\napi_key = ''\n").unwrap(),
            None
        );
        assert_eq!(server_api_key_from_config("[server]\n").unwrap(), None);
        assert!(server_api_key_from_config("[server.auth\napi_key = 'bad'").is_err());
        assert!(server_api_key_from_config("[server.auth]\napi_key = 123\n").is_err());
    }

    #[test]
    fn desktop_server_config_path_matches_backend_precedence() {
        assert_eq!(
            openjarvis_config_path_from(Some("C:/explicit"), Some("C:/xdg"), Some("C:/user")),
            Some(std::path::PathBuf::from("C:/explicit/config.toml"))
        );
        assert_eq!(
            openjarvis_config_path_from(None, Some("C:/xdg"), Some("C:/user")),
            Some(std::path::PathBuf::from("C:/xdg/openjarvis/config.toml"))
        );
        assert_eq!(
            openjarvis_config_path_from(None, None, Some("C:/user")),
            Some(std::path::PathBuf::from("C:/user/.openjarvis/config.toml"))
        );
        assert_eq!(openjarvis_config_path_from(None, None, None), None);
    }

    #[test]
    fn native_task_requests_follow_enabled_invalid_missing_and_disabled_auth() {
        let client = reqwest::Client::new();
        let enabled = apply_server_auth(
            client.get("http://127.0.0.1/v1/desktop/tasks/pending"),
            Some("native-test-key"),
        )
        .build()
        .unwrap();
        assert_eq!(
            enabled
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .unwrap(),
            "Bearer native-test-key"
        );

        let missing = apply_server_auth(
            client.get("http://127.0.0.1/v1/desktop/tasks/pending"),
            None,
        )
        .build()
        .unwrap();
        assert!(!missing
            .headers()
            .contains_key(reqwest::header::AUTHORIZATION));

        let disabled = apply_server_auth(
            client.get("http://127.0.0.1/v1/desktop/tasks/pending"),
            Some(""),
        )
        .build()
        .unwrap();
        assert!(!disabled
            .headers()
            .contains_key(reqwest::header::AUTHORIZATION));

        let invalid = apply_server_auth(
            client.get("http://127.0.0.1/v1/desktop/tasks/pending"),
            Some("wrong-key"),
        )
        .build()
        .unwrap();
        assert_eq!(
            invalid
                .headers()
                .get(reqwest::header::AUTHORIZATION)
                .unwrap(),
            "Bearer wrong-key"
        );
    }

    #[test]
    fn desktop_backend_readiness_requires_the_task_route_and_rejects_incompatible_servers() {
        assert_eq!(
            classify_desktop_task_route_status(200),
            DesktopTaskRouteStatus::Ready
        );
        assert_eq!(
            classify_desktop_task_route_status(404),
            DesktopTaskRouteStatus::MissingRoute
        );
        assert_eq!(
            classify_desktop_task_route_status(401),
            DesktopTaskRouteStatus::Unauthorized
        );
        assert_eq!(
            classify_desktop_task_route_status(503),
            DesktopTaskRouteStatus::ServiceUnavailable
        );
        assert!(
            desktop_task_route_error(DesktopTaskRouteStatus::MissingRoute)
                .contains("incompatible or outdated OpenJarvis server")
        );
        assert!(
            desktop_task_route_error(DesktopTaskRouteStatus::ServiceUnavailable)
                .contains("Jarvis Core task service is unavailable")
        );
    }

    #[test]
    fn retired_pwa_cleanup_only_runs_for_tauri_application_origins() {
        assert!(is_tauri_app_url(
            &tauri::Url::parse("tauri://localhost/index.html").unwrap()
        ));
        assert!(is_tauri_app_url(
            &tauri::Url::parse("http://tauri.localhost/index.html").unwrap()
        ));
        assert!(!is_tauri_app_url(
            &tauri::Url::parse("http://localhost:5173/index.html").unwrap()
        ));
        assert!(!is_tauri_app_url(
            &tauri::Url::parse("https://example.com/").unwrap()
        ));
    }

    #[test]
    fn managed_backend_bind_and_native_api_base_use_the_same_loopback_port() {
        assert_eq!(api_base(), "http://127.0.0.1:8000");
        assert_eq!(
            desktop_backend_serve_args()
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec![
                "run",
                "jarvis",
                "serve",
                "--host",
                "127.0.0.1",
                "--port",
                "8000",
            ]
        );
    }

    #[test]
    fn port_conflicts_are_reported_without_claiming_or_killing_the_listener() {
        let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        let error = check_port_available(port).unwrap_err();
        assert!(error.contains(&format!("127.0.0.1:{port}")));
        assert!(error.contains("netstat -ano") || error.contains("lsof -i"));
        assert!(listener.local_addr().is_ok());
    }

    #[test]
    fn each_desktop_startup_gets_a_distinct_backend_instance_marker() {
        let first = new_backend_instance_id().unwrap();
        let second = new_backend_instance_id().unwrap();
        assert_eq!(first.len(), 32);
        assert_ne!(first, second);
    }

    async fn mock_task_route(
        responses: Vec<(bool, &'static str, u16, &'static str, &'static str)>,
    ) -> (String, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for (expect_auth, expected_path, status, body, task_api_version) in responses {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut request = String::new();
                loop {
                    let mut line = String::new();
                    if stream.read_line(&mut line).await.unwrap() == 0 || line == "\r\n" {
                        break;
                    }
                    request.push_str(&line);
                }
                let has_auth = request.lines().any(|line| {
                    line.trim()
                        .eq_ignore_ascii_case("authorization: bearer test-key")
                });
                assert_eq!(has_auth, expect_auth);
                let request_path = request
                    .lines()
                    .next()
                    .and_then(|line| line.split_whitespace().nth(1));
                assert_eq!(request_path, Some(expected_path));
                let reason = match status {
                    200 => "OK",
                    401 => "Unauthorized",
                    404 => "Not Found",
                    _ => "Error",
                };
                let task_api_header = if status == 200
                    && expected_path == "/v1/desktop/tasks"
                    && !task_api_version.is_empty()
                {
                    format!(
                        "X-OpenJarvis-Desktop-Task-API: {task_api_version}\r\n{}",
                        if task_api_version == "1" {
                            "X-OpenJarvis-Desktop-Instance: instance-a\r\n"
                        } else {
                            ""
                        }
                    )
                } else {
                    String::new()
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\n{task_api_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream
                    .get_mut()
                    .write_all(response.as_bytes())
                    .await
                    .unwrap();
            }
        });
        (address, server)
    }

    #[tokio::test]
    async fn desktop_backend_probe_checks_route_and_enforces_configured_auth() {
        const OPENAPI_GOOD: &str =
            r#"{"info":{"title":"OpenJarvis API"},"paths":{"/v1/desktop/tasks":{"get":{}}}}"#;
        let (base, server) = mock_task_route(vec![
            (false, "/v1/desktop/tasks", 200, "[]", "1"),
            (false, "/openapi.json", 200, OPENAPI_GOOD, ""),
        ])
        .await;
        verify_desktop_task_api(&reqwest::Client::new(), &base, None, None)
            .await
            .unwrap();
        server.await.unwrap();

        let (base, server) = mock_task_route(vec![
            (false, "/v1/desktop/tasks", 200, "[]", "1"),
            (false, "/openapi.json", 200, OPENAPI_GOOD, ""),
        ])
        .await;
        verify_desktop_task_api(&reqwest::Client::new(), &base, None, Some("instance-a"))
            .await
            .unwrap();
        server.await.unwrap();

        for header_version in ["", "2"] {
            let (base, server) = mock_task_route(vec![(
                false,
                "/v1/desktop/tasks",
                200,
                "[]",
                header_version,
            )])
            .await;
            let error = verify_desktop_task_api(&reqwest::Client::new(), &base, None, None)
                .await
                .unwrap_err();
            assert!(error.contains("desktop task API version"));
            server.await.unwrap();
        }

        let valid_task = r#"[{"task":{"task_id":"task-1","state":"proposed","goal_summary":"Open Notes","plan_digest":"sha256:plan"},"actions":[{"action_id":"action-1","task_id":"task-1","task_plan_digest":"sha256:plan","sequence_index":0,"operation":"ui.window_activate","risk_class":"medium","externally_consequential":true,"idempotency":"idempotent","target":{"semantic_locator":{}},"arguments":{},"expected_effects":[{"predicate_id":"ui.window_foreground","parameters":{}}]}]}]"#;
        let (base, server) = mock_task_route(vec![
            (false, "/v1/desktop/tasks", 200, valid_task, "1"),
            (false, "/openapi.json", 200, OPENAPI_GOOD, ""),
        ])
        .await;
        verify_desktop_task_api(&reqwest::Client::new(), &base, None, None)
            .await
            .unwrap();
        server.await.unwrap();

        let malformed_task = r#"[{"task":{"task_id":"task-1","state":"proposed","goal_summary":"Open Notes","plan_digest":"sha256:plan"},"actions":"bad"}]"#;
        let (base, server) =
            mock_task_route(vec![(false, "/v1/desktop/tasks", 200, malformed_task, "1")]).await;
        let error = verify_desktop_task_api(&reqwest::Client::new(), &base, None, None)
            .await
            .unwrap_err();
        assert!(error.contains("task-list schema"));
        server.await.unwrap();

        let (base, server) = mock_task_route(vec![
            (false, "/v1/desktop/tasks", 401, "{}", ""),
            (true, "/v1/desktop/tasks", 200, "[]", "1"),
            (true, "/openapi.json", 200, OPENAPI_GOOD, ""),
        ])
        .await;
        verify_desktop_task_api(&reqwest::Client::new(), &base, Some("test-key"), None)
            .await
            .unwrap();
        server.await.unwrap();

        let (base, server) =
            mock_task_route(vec![(false, "/v1/desktop/tasks", 200, "[]", "1")]).await;
        let error = verify_desktop_task_api(&reqwest::Client::new(), &base, Some("test-key"), None)
            .await
            .unwrap_err();
        assert!(error.contains("did not require it"));
        server.await.unwrap();

        let (base, server) =
            mock_task_route(vec![(false, "/v1/desktop/tasks", 404, "{}", "")]).await;
        let error = verify_desktop_task_api(&reqwest::Client::new(), &base, None, None)
            .await
            .unwrap_err();
        assert!(error.contains("incompatible or outdated OpenJarvis server"));
        server.await.unwrap();

        let (base, server) =
            mock_task_route(vec![(false, "/v1/desktop/tasks", 404, "{}", "")]).await;
        let error = verify_desktop_task_api(&reqwest::Client::new(), &base, Some("test-key"), None)
            .await
            .unwrap_err();
        assert!(error.contains("incompatible or outdated OpenJarvis server"));
        server.await.unwrap();

        let (base, server) = mock_task_route(vec![
            (false, "/v1/desktop/tasks", 200, "[]", "1"),
            (
                false,
                "/openapi.json",
                200,
                r#"{"info":{"title":"Unrelated API"},"paths":{"/v1/desktop/tasks":{"get":{}}}}"#,
                "",
            ),
        ])
        .await;
        let error = verify_desktop_task_api(&reqwest::Client::new(), &base, None, None)
            .await
            .unwrap_err();
        assert!(error.contains("unrelated or incompatible service"));
        server.await.unwrap();

        let (base, server) =
            mock_task_route(vec![(false, "/v1/desktop/tasks", 200, "[]", "1")]).await;
        let error =
            verify_desktop_task_api(&reqwest::Client::new(), &base, None, Some("instance-b"))
                .await
                .unwrap_err();
        assert!(error.contains("did not come from this desktop startup instance"));
        server.await.unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let unavailable_base = format!("http://{}", listener.local_addr().unwrap());
        drop(listener);
        let error = verify_desktop_task_api(
            &reqwest::Client::builder()
                .timeout(Duration::from_millis(100))
                .build()
                .unwrap(),
            &unavailable_base,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert!(error.contains("Could not reach the desktop task route"));
    }

    #[test]
    fn atlas_cloud_key_is_loaded_with_managed_desktop_keys() {
        assert!(managed_cloud_key_names().contains(&"ATLASCLOUD_API_KEY".to_string()));
    }

    #[test]
    fn webview_jarvis_command_allows_only_fixed_server_lifecycle_operations() {
        assert!(validate_jarvis_command_args(&[
            "serve".into(),
            "--port".into(),
            JARVIS_PORT.to_string()
        ])
        .unwrap());
        assert!(!validate_jarvis_command_args(&["stop".into()]).unwrap());
        for args in [
            vec!["ask".into(), "do anything".into()],
            vec!["serve".into(), "--host".into(), "0.0.0.0".into()],
            vec![
                "serve".into(),
                "--port".into(),
                "8000".into(),
                "--reload".into(),
            ],
            vec![
                "config".into(),
                "set".into(),
                "server.host".into(),
                "0.0.0.0".into(),
            ],
        ] {
            assert!(
                validate_jarvis_command_args(&args).is_err(),
                "accepted {args:?}"
            );
        }
    }

    #[test]
    fn native_task_picker_requires_an_explicit_selection_and_honors_next_or_dismiss() {
        let tasks = ["first", "second", "third"];
        let selected = choose_pending_task_index(&tasks, |index, _| match index {
            0 => NativeTaskChoice::Next,
            1 => NativeTaskChoice::Select,
            _ => NativeTaskChoice::Dismiss,
        });
        assert_eq!(selected, Some(1));

        let dismissed = choose_pending_task_index(&tasks, |_, _| NativeTaskChoice::Dismiss);
        assert_eq!(dismissed, None);
        assert_eq!(
            choose_pending_task_index::<&str>(&[], |_, _| NativeTaskChoice::Select),
            None
        );
    }

    #[test]
    fn native_v2_picker_distinguishes_selection_stop_and_queue_exhaustion() {
        let tasks = ["newest", "older"];
        assert_eq!(
            choose_pending_task(&tasks, |index, _| {
                if index == 0 {
                    NativeTaskChoice::Next
                } else {
                    NativeTaskChoice::Select
                }
            }),
            NativeTaskSelection::Selected(1)
        );
        assert_eq!(
            choose_pending_task(&tasks, |_, _| NativeTaskChoice::Dismiss),
            NativeTaskSelection::Dismissed
        );
        assert_eq!(
            choose_pending_task(&tasks, |_, _| NativeTaskChoice::Next),
            NativeTaskSelection::Exhausted
        );
        assert_eq!(
            choose_pending_task::<&str>(&[], |_, _| NativeTaskChoice::Select),
            NativeTaskSelection::Exhausted
        );
    }

    #[test]
    fn native_v2_dialog_buttons_map_to_explicit_actions() {
        use tauri_plugin_dialog::MessageDialogResult;
        assert_eq!(
            native_task_choice_from_dialog(MessageDialogResult::Custom("Review exact plan".into())),
            NativeTaskChoice::Select
        );
        assert_eq!(
            native_task_choice_from_dialog(MessageDialogResult::Custom("Next task".into())),
            NativeTaskChoice::Next
        );
        assert_eq!(
            native_task_choice_from_dialog(MessageDialogResult::Custom("Stop review".into())),
            NativeTaskChoice::Dismiss
        );
        assert_eq!(
            native_task_choice_from_dialog(MessageDialogResult::Cancel),
            NativeTaskChoice::Dismiss
        );
    }

    #[test]
    fn native_v2_review_guard_blocks_overlap_and_releases_for_reopen() {
        let active = begin_v2_native_review().expect("first review should acquire the guard");
        assert!(begin_v2_native_review().is_none());
        drop(active);
        assert!(begin_v2_native_review().is_some());
    }

    #[test]
    fn native_task_picker_summary_contains_identity_target_effect_and_risk() {
        let entry = serde_json::json!({
            "task": {
                "task_id": "task-second",
                "goal_summary": "Activate Notes",
                "plan_digest": "sha256:plan-second",
                "state": "proposed",
                "created_at_utc": "2026-12-19T10:00:00Z",
                "expires_at_utc": "2026-12-19T10:05:00Z"
            },
            "actions": [{
                "operation": "ui.window_activate",
                "risk_class": "medium",
                "target": {"semantic_locator": {"title_exact": "Notes"}},
                "expected_effects": [{"predicate_id": "ui.window_foreground"}]
            }]
        });
        let (task_id, digest, message) = pending_task_choice_text(&entry, 1, 2).unwrap();
        assert_eq!(task_id, "task-second");
        assert_eq!(digest, "sha256:plan-second");
        assert!(message.contains("Pending desktop task 2/2"));
        assert!(message.contains("Created (UTC): 2026-12-19T10:00:00Z"));
        assert!(message.contains("Expires (UTC): 2026-12-19T10:05:00Z"));
        assert!(message.contains("title_exact"));
        assert!(message.contains("ui.window_foreground"));
        assert!(message.contains("Risk: medium"));
    }

    #[test]
    fn native_v2_selection_requires_current_proposed_record_and_matching_digest_envelope() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let entry = serde_json::json!({
            "task": {
                "task_id": "task-1",
                "state": "proposed",
                "digest_scheme": "jarvis-jcs-sha256-v2",
                "plan_digest": digest,
                "v2_task_digest": {
                    "digest_scheme": "jarvis-jcs-sha256-v2",
                    "digest_domain": "task",
                    "digest": digest
                }
            }
        });
        let (task_id, plan_digest, envelope) = pending_v2_task_digest(&entry).unwrap();
        assert_eq!(task_id, "task-1");
        assert_eq!(plan_digest, digest);
        assert_eq!(envelope["digest_domain"], "task");

        let stale = serde_json::json!({ "task": {
            "task_id": "task-1", "state": "verified",
            "digest_scheme": "jarvis-jcs-sha256-v2", "plan_digest": digest,
            "v2_task_digest": envelope
        }});
        assert!(pending_v2_task_digest(&stale)
            .unwrap_err()
            .contains("no longer"));
        let conflict = serde_json::json!({ "task": {
            "task_id": "task-1", "state": "proposed",
            "digest_scheme": "jarvis-jcs-sha256-v2", "plan_digest": "sha256:other",
            "v2_task_digest": envelope
        }});
        assert!(pending_v2_task_digest(&conflict)
            .unwrap_err()
            .contains("conflict"));
    }

    #[test]
    fn native_v2_backend_failures_keep_status_and_bounded_detail() {
        let error = v2_response_failure(
            "Approval challenge was rejected",
            reqwest::StatusCode::CONFLICT,
            "task is no longer proposed",
        );
        assert!(error.contains("HTTP 409 Conflict"));
        assert!(error.contains("task is no longer proposed"));
        let oversized = "x".repeat(1400);
        let bounded = v2_response_failure(
            "Backend request failed",
            reqwest::StatusCode::SERVICE_UNAVAILABLE,
            &oversized,
        );
        assert!(bounded.chars().count() < 1300);
    }

    #[derive(Default)]
    struct MemoryCredentialStore {
        values: StdMutex<HashMap<String, String>>,
    }

    impl MemoryCredentialStore {
        fn put(&self, key_name: &str, key_value: &str) {
            self.values
                .lock()
                .unwrap()
                .insert(key_name.to_string(), key_value.to_string());
        }

        fn value(&self, key_name: &str) -> Option<String> {
            self.values.lock().unwrap().get(key_name).cloned()
        }
    }

    impl InferenceCredentialStore for MemoryCredentialStore {
        fn get(&self, key_name: &str) -> Result<Option<String>, String> {
            Ok(self.value(key_name))
        }

        fn set(&self, key_name: &str, key_value: &str) -> Result<(), String> {
            let mut values = self.values.lock().unwrap();
            if key_value.is_empty() {
                values.remove(key_name);
            } else {
                values.insert(key_name.to_string(), key_value.to_string());
            }
            Ok(())
        }
    }

    fn unique_test_root(label: &str) -> std::path::PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "openjarvis-{}-{}-{}",
            label,
            std::process::id(),
            nonce
        ))
    }

    #[test]
    fn project_root_installed_desktop_finds_checkout_beside_executable() {
        let root = unique_test_root("installed-desktop-root");
        let install_dir = root.join("localappdata").join("OpenJarvis");
        let bundled_checkout = install_dir.join("src");
        let unrelated_clone = root.join("home").join("OpenJarvis");
        std::fs::create_dir_all(&bundled_checkout).unwrap();
        std::fs::create_dir_all(&unrelated_clone).unwrap();
        std::fs::write(bundled_checkout.join("pyproject.toml"), "[project]\n").unwrap();
        std::fs::write(unrelated_clone.join("pyproject.toml"), "[project]\n").unwrap();

        let exe = install_dir.join("openjarvis-desktop.exe");
        assert_eq!(project_root_near_executable(&exe), Some(bundled_checkout));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn automatic_backend_checkout_uses_app_owned_directory() {
        let home = Path::new("C:\\Users\\me");
        assert_eq!(
            backend_checkout_target(home),
            Path::new("C:\\Users\\me\\.openjarvis\\source")
        );
        assert_ne!(backend_checkout_target(home), home.join("OpenJarvis"));
    }

    #[test]
    fn model_download_layer_progress_is_bounded_to_current_blob() {
        assert_eq!(model_download_layer_percent(0, 100), Some(0));
        assert_eq!(model_download_layer_percent(50, 100), Some(50));
        assert_eq!(model_download_layer_percent(150, 100), Some(100));
        assert_eq!(model_download_layer_percent(1, 0), None);
    }

    #[test]
    fn project_root_development_executable_still_finds_ancestor_checkout() {
        let root = unique_test_root("development-desktop-root");
        let exe_dir = root.join("frontend").join("src-tauri").join("target");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::write(root.join("pyproject.toml"), "[project]\n").unwrap();

        let exe = exe_dir.join("openjarvis-desktop");
        assert_eq!(project_root_near_executable(&exe), Some(root.clone()));

        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn tail_returns_whole_string_when_shorter_than_limit() {
        assert_eq!(uv_sync_stderr_tail("short error", 800), "short error");
    }

    #[test]
    fn tail_keeps_the_end_not_the_beginning() {
        // uv's actionable line is at the end; the spinner noise is at the start.
        let s = format!("{}ACTUAL ERROR HERE", "spinner-noise ".repeat(200));
        let tail = uv_sync_stderr_tail(&s, 40);
        assert!(tail.ends_with("ACTUAL ERROR HERE"), "tail was: {tail:?}");
        assert!(!tail.contains("spinner-noise spinner-noise spinner-noise"));
        assert!(tail.chars().count() <= 40);
    }

    #[test]
    fn tail_trims_surrounding_whitespace() {
        assert_eq!(uv_sync_stderr_tail("  \n padded \n  ", 800), "padded");
    }

    #[test]
    fn tail_never_splits_a_multibyte_codepoint() {
        // Each "é" is 2 bytes / 1 char. A byte-based slice could panic or
        // produce invalid UTF-8; the char-based tail must not.
        let s = "é".repeat(500);
        let tail = uv_sync_stderr_tail(&s, 100);
        assert_eq!(tail.chars().count(), 100);
        assert!(tail.chars().all(|c| c == 'é'));
    }

    #[test]
    fn failure_message_includes_exit_code_and_tail_and_hint() {
        let msg = format_uv_sync_failure(
            Path::new("/home/u/.openjarvis/src"),
            Some(2),
            "error: failed to resolve numpy==2.1.3",
        );
        assert!(msg.contains("exit 2"));
        assert!(msg.contains("/home/u/.openjarvis/src"));
        assert!(msg.contains("failed to resolve numpy==2.1.3"));
        assert!(msg.contains(DESKTOP_UV_SYNC_COMMAND)); // actionable next step
    }

    #[test]
    fn failure_message_renders_missing_exit_code_as_unknown() {
        // Process killed by signal → no exit code. Must not show a misleading -1.
        let msg = format_uv_sync_failure(Path::new("/x"), None, "boom");
        assert!(msg.contains("exit unknown"));
        assert!(!msg.contains("exit -1"));
    }

    #[test]
    fn spawn_error_names_the_binary_and_root() {
        let msg = format_uv_sync_spawn_error(
            Path::new("/repo"),
            "C:\\Users\\me\\.local\\bin\\uv.exe",
            "No such file or directory (os error 2)",
        );
        assert!(msg.contains("C:\\Users\\me\\.local\\bin\\uv.exe"));
        assert!(msg.contains("/repo"));
        assert!(msg.contains("No such file or directory"));
    }

    #[test]
    fn missing_rust_toolchain_message_names_cargo_and_installer() {
        let msg = format_missing_rust_toolchain();
        assert!(msg.contains("cargo"));
        assert!(msg.contains("https://rustup.rs"));
        assert!(msg.contains("openjarvis_rust"));
        assert!(msg.contains("Visual Studio Build Tools"));
    }

    #[test]
    fn uv_sync_rust_failure_mentions_toolchain() {
        let msg = format_uv_sync_failure(
            Path::new("C:\\Users\\me\\OpenJarvis"),
            Some(1),
            "maturin failed: linker `link.exe` not found while building openjarvis-rust",
        );
        assert!(msg.contains("exit 1"));
        assert!(msg.contains("link.exe"));
        assert!(msg.contains("https://rustup.rs"));
        assert!(msg.contains("Visual Studio Build Tools"));
    }

    #[test]
    fn extension_import_failure_names_verification_command() {
        let msg = format_extension_import_failure(
            Path::new("C:\\Users\\me\\OpenJarvis"),
            "ModuleNotFoundError: No module named 'openjarvis_rust'",
        );
        assert!(msg.contains("openjarvis_rust"));
        assert!(msg.contains(DESKTOP_UV_SYNC_COMMAND));
        assert!(msg.contains("uv run python -c \"import openjarvis_rust\""));
        assert!(msg.contains("ModuleNotFoundError"));
    }

    #[test]
    fn port_unavailable_message_names_port_and_owner_hint() {
        let msg = format_port_unavailable(8000, "address already in use");
        assert!(msg.contains("Port 8000 is not available"));
        assert!(msg.contains("address already in use"));
        assert!(msg.contains("To identify it"));
        assert!(msg.contains("8000"));
    }

    #[test]
    fn default_local_model_picks_second_largest_that_fits() {
        // QWEN35_MODELS min_ram ladder: 4,6,8,12,24,32,96 GB
        assert_eq!(default_local_model(4.0), "qwen3.5:0.8b"); // only one fits
        assert_eq!(default_local_model(8.0), "qwen3.5:2b"); // fits 0.8/2/4 → 2nd-largest
        assert_eq!(default_local_model(16.0), "qwen3.5:4b"); // fits ..9b → 2nd-largest
        assert_eq!(default_local_model(32.0), "qwen3.5:27b"); // fits 0.8/2/4/9/27/35b → 2nd-largest is 27b
        assert_eq!(default_local_model(128.0), "qwen3.5:35b"); // fits all → 2nd-largest
    }

    #[test]
    fn default_local_model_falls_back_when_nothing_fits() {
        assert_eq!(default_local_model(1.0), super::FALLBACK_MODEL);
    }

    #[test]
    fn parse_ollama_model_names_reads_nonempty_names() {
        let body = serde_json::json!({
            "models": [
                {"name": "llama3.2:latest"},
                {"name": ""},
                {"name": "qwen3.5:4b"},
                {"model": "mistral:latest"}
            ]
        });
        assert_eq!(
            parse_ollama_model_names(&body),
            vec![
                "llama3.2:latest".to_string(),
                "qwen3.5:4b".to_string(),
                "mistral:latest".to_string()
            ]
        );
    }

    #[test]
    fn model_names_match_treats_latest_as_optional() {
        assert!(model_names_match("llama3.2:latest", "llama3.2"));
        assert!(model_names_match("llama3.2", "llama3.2:latest"));
        assert!(model_names_match("qwen3.5:4b", "qwen3.5:4b"));
        assert!(!model_names_match("llama3.2:latest", "qwen3.5:4b"));
    }

    #[test]
    fn installed_model_helpers_pick_matching_or_first_model() {
        let models = vec!["llama3.2:latest".to_string(), "qwen3.5:4b".to_string()];
        assert_eq!(
            matching_installed_model(&models, "llama3.2"),
            Some("llama3.2:latest".to_string())
        );
        assert_eq!(
            preferred_installed_model(&models),
            Some("llama3.2:latest".to_string())
        );
    }

    #[test]
    fn preferred_installed_model_skips_embedding_names_when_chat_model_exists() {
        let models = vec![
            "nomic-embed-text:latest".to_string(),
            "llama3.2:latest".to_string(),
        ];
        assert_eq!(
            preferred_installed_model(&models),
            Some("llama3.2:latest".to_string())
        );
    }

    #[test]
    fn startup_installed_model_uses_existing_model_for_defaults() {
        let models = vec!["llama3.2:latest".to_string()];
        assert_eq!(
            startup_installed_model("qwen3.5:4b", &models),
            Some("llama3.2:latest".to_string())
        );
    }

    #[test]
    fn startup_installed_model_uses_existing_model_when_configured_model_missing() {
        let models = vec!["llama3.2:latest".to_string()];
        assert_eq!(
            startup_installed_model("qwen3.5:4b", &models),
            Some("llama3.2:latest".to_string())
        );
    }

    #[test]
    fn resolved_model_is_only_persisted_when_no_model_was_configured() {
        let default_cfg = InferenceConfig {
            kind: SourceKind::Ollama,
            ..Default::default()
        };
        assert!(should_persist_resolved_model(&default_cfg));

        let empty_cfg = InferenceConfig {
            kind: SourceKind::Ollama,
            model: Some(" ".into()),
            ..Default::default()
        };
        assert!(should_persist_resolved_model(&empty_cfg));

        let user_cfg = InferenceConfig {
            kind: SourceKind::Ollama,
            model: Some("qwen3.5:9b".into()),
            ..Default::default()
        };
        assert!(!should_persist_resolved_model(&user_cfg));
    }

    #[test]
    fn startup_requires_an_explicit_valid_source_config() {
        assert!(parse_configured_inference_config("").is_none());
        assert!(parse_configured_inference_config("not json").is_none());
        assert!(parse_configured_inference_config("{}").is_none());

        let ollama = parse_configured_inference_config(r#"{"kind":"ollama"}"#).unwrap();
        assert!(matches!(ollama.kind, SourceKind::Ollama));
        assert!(ollama.confirmed, "legacy explicit configs remain trusted");

        let custom = parse_configured_inference_config(
            r#"{"kind":"custom","model":"m","host":"http://localhost:1234"}"#,
        )
        .unwrap();
        assert!(matches!(custom.kind, SourceKind::Custom));
        assert!(custom.confirmed);

        let pending = parse_configured_inference_config(
            r#"{"kind":"custom","confirmed":false,"model":"m","host":"http://localhost:1234"}"#,
        )
        .unwrap();
        assert!(!pending.confirmed);
    }

    #[test]
    fn initial_setup_status_is_inert_until_a_source_is_chosen() {
        let status = SetupStatus::default();
        assert!(status.requires_source);
        assert_eq!(status.phase, "awaiting_source");
        assert_eq!(status.source, "unconfigured");
        assert_eq!(status.progress_percent, None);
        assert!(!status.ollama_ready);
        assert!(!status.model_ready);
        assert!(!status.server_ready);
    }

    #[test]
    fn persisted_source_status_can_enter_startup() {
        let cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: true,
            model: Some("m".into()),
            host: Some("http://localhost:1234".into()),
            engine: Some("lmstudio".into()),
        };
        let status = SetupStatus::starting(&cfg);
        assert!(!status.requires_source);
        assert_eq!(status.phase, "starting");
        assert_eq!(status.source, "custom");
        assert_eq!(status.progress_percent, Some(0));
    }

    #[test]
    fn parse_reads_custom_endpoint() {
        let cfg = parse_configured_inference_config(
            r#"{"kind":"custom","model":"qwen2.5-7b","host":"http://localhost:1234","engine":"lmstudio"}"#,
        )
        .unwrap();
        assert!(matches!(cfg.kind, SourceKind::Custom));
        assert_eq!(cfg.model.as_deref(), Some("qwen2.5-7b"));
        assert_eq!(cfg.host.as_deref(), Some("http://localhost:1234"));
        assert_eq!(cfg.engine.as_deref(), Some("lmstudio"));
    }

    #[test]
    fn normalize_host_strips_trailing_slash_and_v1() {
        assert_eq!(
            normalize_host("http://localhost:1234/v1"),
            "http://localhost:1234"
        );
        assert_eq!(
            normalize_host("http://localhost:1234/v1/"),
            "http://localhost:1234"
        );
        assert_eq!(
            normalize_host("http://localhost:1234/"),
            "http://localhost:1234"
        );
        assert_eq!(normalize_host("http://host:8000"), "http://host:8000");
    }

    #[test]
    fn boot_plan_ollama_launches_and_pulls_one_model() {
        let cfg = InferenceConfig {
            kind: SourceKind::Ollama,
            ..Default::default()
        };
        let plan = boot_plan(&cfg, 16.0);
        assert!(plan.launch_ollama);
        assert_eq!(plan.model_to_pull.as_deref(), Some("qwen3.5:4b"));
        assert!(plan.engine_host.is_none());
        assert!(plan
            .serve_args
            .windows(2)
            .any(|w| w == ["--engine", "ollama"]));
        assert!(plan
            .serve_args
            .windows(2)
            .any(|w| w == ["--model", "qwen3.5:4b"]));
        assert!(plan
            .serve_args
            .windows(2)
            .any(|w| w == ["--agent", "orchestrator"]));
    }

    #[test]
    fn boot_plan_ollama_respects_pinned_model() {
        let cfg = InferenceConfig {
            kind: SourceKind::Ollama,
            model: Some("qwen3.5:9b".into()),
            ..Default::default()
        };
        let plan = boot_plan(&cfg, 16.0);
        assert_eq!(plan.model_to_pull.as_deref(), Some("qwen3.5:9b"));
    }

    #[test]
    fn boot_plan_custom_skips_ollama_and_sets_engine_host() {
        let cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: true,
            model: Some("qwen2.5-7b".into()),
            host: Some("http://localhost:1234".into()),
            engine: Some("lmstudio".into()),
        };
        let plan = boot_plan(&cfg, 16.0);
        assert!(!plan.launch_ollama);
        assert!(plan.model_to_pull.is_none());
        assert_eq!(
            plan.engine_host,
            Some(("lmstudio".to_string(), "http://localhost:1234".to_string()))
        );
        assert!(plan
            .serve_args
            .windows(2)
            .any(|w| w == ["--engine", "lmstudio"]));
        assert!(plan
            .serve_args
            .windows(2)
            .any(|w| w == ["--model", "qwen2.5-7b"]));
        assert!(plan
            .serve_args
            .windows(2)
            .any(|w| w == ["--agent", "orchestrator"]));
    }

    #[test]
    fn boot_plan_custom_defaults_engine_to_lmstudio() {
        let cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: true,
            model: Some("m".into()),
            host: Some("http://h:1".into()),
            engine: None,
        };
        let plan = boot_plan(&cfg, 16.0);
        assert_eq!(plan.engine_host.as_ref().unwrap().0, "lmstudio");
        assert!(plan
            .serve_args
            .windows(2)
            .any(|w| w == ["--engine", "lmstudio"]));
    }

    #[test]
    fn boot_plan_custom_omits_engine_host_when_no_host() {
        // No configured host → don't set engine_host (no override to write).
        let cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: true,
            model: Some("m".into()),
            host: None,
            engine: Some("lmstudio".into()),
        };
        let plan = boot_plan(&cfg, 16.0);
        assert!(plan.engine_host.is_none());
    }

    #[test]
    fn pending_config_rolls_back_unless_boot_confirms_it() {
        let root = std::env::temp_dir().join(format!(
            "openjarvis-pending-inference-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let pending_path = root.join("pending.json");
        std::fs::write(&pending_path, "pending").unwrap();
        let pending = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: false,
            model: Some("m".into()),
            host: Some("http://localhost:1".into()),
            engine: Some("lmstudio".into()),
        };

        {
            let _rollback = PendingInferenceRollback::at_path(&pending, pending_path.clone());
        }
        assert!(!pending_path.exists());

        let confirmed_path = root.join("confirmed.json");
        std::fs::write(&confirmed_path, "confirmed").unwrap();
        let mut confirmed = pending;
        confirmed.confirmed = true;
        {
            let _rollback = PendingInferenceRollback::at_path(&confirmed, confirmed_path.clone());
        }
        assert!(confirmed_path.exists());

        let committed_path = root.join("committed.json");
        std::fs::write(&committed_path, "pending").unwrap();
        let mut staged = InferenceConfig {
            kind: SourceKind::Ollama,
            confirmed: false,
            model: Some("qwen3.5:4b".into()),
            host: None,
            engine: None,
        };
        {
            let mut rollback = PendingInferenceRollback::at_path(&staged, committed_path.clone());
            rollback.confirm(&mut staged).unwrap();
        }
        assert!(staged.confirmed);
        assert!(committed_path.exists());
        let committed: InferenceConfig =
            serde_json::from_str(&std::fs::read_to_string(&committed_path).unwrap()).unwrap();
        assert!(committed.confirmed);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn pending_custom_key_is_staged_without_overwriting_existing_key() {
        let root = unique_test_root("stage-inference-key");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("inference.json");
        let store = MemoryCredentialStore::default();
        store.put("LMSTUDIO_API_KEY", "existing-key");
        let cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: false,
            model: Some("m".into()),
            host: Some("http://localhost:1234".into()),
            engine: Some("lmstudio".into()),
        };

        stage_pending_inference_config_at(&cfg, Some("new-key"), &store, &path).unwrap();

        assert_eq!(
            store.value("LMSTUDIO_API_KEY").as_deref(),
            Some("existing-key")
        );
        assert_eq!(
            store.value(PENDING_INFERENCE_API_KEY).as_deref(),
            Some("new-key")
        );
        let staged: InferenceConfig =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(!staged.confirmed);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cancelled_pending_setup_discards_stage_and_preserves_existing_key() {
        let root = unique_test_root("cancel-inference-key");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("inference.json");
        let store = std::sync::Arc::new(MemoryCredentialStore::default());
        store.put("LMSTUDIO_API_KEY", "existing-key");
        let cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: false,
            model: Some("m".into()),
            host: Some("http://localhost:1234".into()),
            engine: Some("lmstudio".into()),
        };
        stage_pending_inference_config_at(&cfg, Some("new-key"), store.as_ref(), &path).unwrap();

        {
            let _rollback =
                PendingInferenceRollback::at_path_with_store(&cfg, path.clone(), store.clone());
        }

        assert!(!path.exists());
        assert_eq!(store.value(PENDING_INFERENCE_API_KEY), None);
        assert_eq!(
            store.value("LMSTUDIO_API_KEY").as_deref(),
            Some("existing-key")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn successful_pending_setup_promotes_stage_only_at_confirmation() {
        let root = unique_test_root("confirm-inference-key");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("inference.json");
        let store = std::sync::Arc::new(MemoryCredentialStore::default());
        store.put("LMSTUDIO_API_KEY", "existing-key");
        let mut cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: false,
            model: Some("m".into()),
            host: Some("http://localhost:1234".into()),
            engine: Some("lmstudio".into()),
        };
        stage_pending_inference_config_at(&cfg, Some("new-key"), store.as_ref(), &path).unwrap();

        {
            let mut rollback =
                PendingInferenceRollback::at_path_with_store(&cfg, path.clone(), store.clone());
            rollback.confirm(&mut cfg).unwrap();
        }

        assert!(cfg.confirmed);
        assert_eq!(store.value(PENDING_INFERENCE_API_KEY), None);
        assert_eq!(store.value("LMSTUDIO_API_KEY").as_deref(), Some("new-key"));
        let confirmed: InferenceConfig =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(confirmed.confirmed);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_confirmation_restores_existing_key_and_leaves_no_stage() {
        let root = unique_test_root("failed-confirm-inference-key");
        let path = root.join("config-is-a-directory");
        std::fs::create_dir_all(&path).unwrap();
        let store = std::sync::Arc::new(MemoryCredentialStore::default());
        store.put("LMSTUDIO_API_KEY", "existing-key");
        store.put(PENDING_INFERENCE_API_KEY, "new-key");
        let mut cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: false,
            model: Some("m".into()),
            host: Some("http://localhost:1234".into()),
            engine: Some("lmstudio".into()),
        };

        let result = {
            let mut rollback =
                PendingInferenceRollback::at_path_with_store(&cfg, path.clone(), store.clone());
            rollback.confirm(&mut cfg)
        };

        assert!(result.is_err());
        assert!(!cfg.confirmed);
        assert_eq!(store.value(PENDING_INFERENCE_API_KEY), None);
        assert_eq!(
            store.value("LMSTUDIO_API_KEY").as_deref(),
            Some("existing-key")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_pending_config_write_discards_new_stage() {
        let root = unique_test_root("failed-stage-inference-key");
        let path = root.join("config-is-a-directory");
        std::fs::create_dir_all(&path).unwrap();
        let store = MemoryCredentialStore::default();
        store.put("LMSTUDIO_API_KEY", "existing-key");
        let cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: false,
            model: Some("m".into()),
            host: Some("http://localhost:1234".into()),
            engine: Some("lmstudio".into()),
        };

        let result = stage_pending_inference_config_at(&cfg, Some("new-key"), &store, &path);

        assert!(result.is_err());
        assert_eq!(store.value(PENDING_INFERENCE_API_KEY), None);
        assert_eq!(
            store.value("LMSTUDIO_API_KEY").as_deref(),
            Some("existing-key")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_confirmed_config_write_restores_existing_key() {
        let root = unique_test_root("failed-confirmed-inference-key");
        let path = root.join("config-is-a-directory");
        std::fs::create_dir_all(&path).unwrap();
        let store = MemoryCredentialStore::default();
        store.put("LMSTUDIO_API_KEY", "existing-key");
        let cfg = InferenceConfig {
            kind: SourceKind::Custom,
            confirmed: true,
            model: Some("m".into()),
            host: Some("http://localhost:1234".into()),
            engine: Some("lmstudio".into()),
        };

        let result = persist_confirmed_inference_config_at(&cfg, Some("new-key"), &store, &path);

        assert!(result.is_err());
        assert_eq!(
            store.value("LMSTUDIO_API_KEY").as_deref(),
            Some("existing-key")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reset_discards_pending_config_and_stage_without_touching_existing_key() {
        let root = unique_test_root("reset-inference-key");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("inference.json");
        std::fs::write(&path, "pending").unwrap();
        let store = MemoryCredentialStore::default();
        store.put("LMSTUDIO_API_KEY", "existing-key");
        store.put(PENDING_INFERENCE_API_KEY, "new-key");

        discard_pending_inference_setup_at(&path, &store).unwrap();

        assert!(!path.exists());
        assert_eq!(store.value(PENDING_INFERENCE_API_KEY), None);
        assert_eq!(
            store.value("LMSTUDIO_API_KEY").as_deref(),
            Some("existing-key")
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn ready_port_squatter_never_receives_cloud_key_without_owned_child() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let reload_url = format!("http://{}/v1/cloud/reload", listener.local_addr().unwrap());
        let backend = std::sync::Arc::new(tokio::sync::Mutex::new(BackendManager::default()));
        let mut setup_status = SetupStatus::default();
        setup_status.server_ready = true;
        let status = std::sync::Arc::new(tokio::sync::Mutex::new(setup_status));

        reload_cloud_keys_for_owned_backend_at(
            &backend,
            &status,
            vec![("OPENAI_API_KEY".into(), "must-not-leak".into())],
            &reload_url,
        )
        .await;

        let error = listener.accept().unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn stopping_backend_aborts_the_tracked_boot_task() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        struct DropSignal(Arc<AtomicBool>);
        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let signal = DropSignal(dropped.clone());
        let task = tokio::spawn(async move {
            let _signal = signal;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;

        let mut manager = BackendManager::default();
        manager.boot_task = Some(tauri::async_runtime::JoinHandle::Tokio(task));
        manager.stop_all().await;

        assert!(manager.boot_task.is_none());
        assert!(
            dropped.load(Ordering::SeqCst),
            "stop_all must not return before the aborted boot future is dropped"
        );
    }

    #[test]
    fn owned_child_process_helper() {
        let Some(started) = std::env::var_os("OPENJARVIS_OWNED_CHILD_STARTED") else {
            return;
        };
        let completed = std::env::var_os("OPENJARVIS_OWNED_CHILD_COMPLETED").unwrap();
        std::fs::write(started, "started").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(500));
        std::fs::write(completed, "completed").unwrap();
    }

    #[tokio::test]
    async fn aborting_boot_kills_child_before_manager_registration() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "openjarvis-owned-child-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let started = root.join("started");
        let completed = root.join("completed");

        let (spawned_tx, spawned_rx) = tokio::sync::oneshot::channel();
        let started_for_child = started.clone();
        let completed_for_child = completed.clone();
        let task = tokio::spawn(async move {
            let mut cmd = tokio::process::Command::new(std::env::current_exe().unwrap());
            cmd.args([
                "--exact",
                "tests::owned_child_process_helper",
                "--nocapture",
            ])
            .env("OPENJARVIS_OWNED_CHILD_STARTED", started_for_child)
            .env("OPENJARVIS_OWNED_CHILD_COMPLETED", completed_for_child)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
            let child = spawn_owned_child(&mut cmd).unwrap();
            spawned_tx.send(()).unwrap();
            let _unregistered_child = child;
            std::future::pending::<()>().await;
        });
        spawned_rx.await.unwrap();

        for _ in 0..100 {
            if started.exists() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(started.exists(), "helper process did not start");

        task.abort();
        let _ = task.await;
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;

        assert!(
            !completed.exists(),
            "an aborted boot task left its not-yet-registered child running"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn boot_plan_ollama_uses_fallback_model_on_low_ram() {
        // Below the smallest model's min_ram → default_local_model → FALLBACK_MODEL.
        let cfg = InferenceConfig {
            kind: SourceKind::Ollama,
            ..Default::default()
        };
        let plan = boot_plan(&cfg, 1.0);
        assert_eq!(plan.model_to_pull.as_deref(), Some(super::FALLBACK_MODEL));
    }

    #[test]
    fn upsert_engine_host_writes_into_empty_config() {
        let out = upsert_engine_host("", "lmstudio", "http://localhost:1234").unwrap();
        let doc: toml_edit::DocumentMut = out.parse().unwrap();
        assert_eq!(
            doc["engine"]["lmstudio"]["host"].as_str(),
            Some("http://localhost:1234")
        );
    }

    #[test]
    fn upsert_engine_host_preserves_existing_content() {
        let existing = "[intelligence]\ndefault_model = \"keep-me\"\n";
        let out = upsert_engine_host(existing, "vllm", "http://host:8000").unwrap();
        let doc: toml_edit::DocumentMut = out.parse().unwrap();
        assert_eq!(
            doc["intelligence"]["default_model"].as_str(),
            Some("keep-me")
        );
        assert_eq!(
            doc["engine"]["vllm"]["host"].as_str(),
            Some("http://host:8000")
        );
    }

    #[test]
    fn upsert_engine_host_updates_existing_host() {
        let existing = "[engine.lmstudio]\nhost = \"http://old:1\"\n";
        let out = upsert_engine_host(existing, "lmstudio", "http://new:2").unwrap();
        let doc: toml_edit::DocumentMut = out.parse().unwrap();
        assert_eq!(
            doc["engine"]["lmstudio"]["host"].as_str(),
            Some("http://new:2")
        );
    }

    // -----------------------------------------------------------------
    // #455 — AppImage subprocess env-strip helper
    // -----------------------------------------------------------------
    //
    // `prepare_subprocess_for_appimage` strips LD_LIBRARY_PATH (and the
    // related AppImage runtime variables) from a child `Command` ONLY
    // when the parent process is itself running inside an AppImage —
    // detected by the presence of the `APPIMAGE` env variable that the
    // AppImage runtime sets to the original .AppImage path. We can't
    // observe the env_remove calls directly through tokio's Command
    // API (it doesn't expose its env map publicly), so these tests
    // exercise the documented contract on each platform:
    //
    //   * on macOS / Windows: the function is a no-op regardless of env.
    //   * on Linux without $APPIMAGE: also a no-op.
    //   * on Linux with $APPIMAGE: it doesn't panic, doesn't return an
    //     error, and the calling code that follows succeeds. The
    //     observable behaviour test is the integration repro on a real
    //     AppImage build (covered in PR test plan).
    //
    // The Mutex serialises any test that touches the process-wide
    // `APPIMAGE` env var so cargo test's parallel runner can't race two
    // tests setting and unsetting it concurrently. `static Mutex` works
    // on a const path since Rust 1.63 (and Tauri's MSRV is well above).

    static APPIMAGE_ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    // Pick a binary that exists on every test target so the test body is
    // doing something other than constructing an obviously-broken command
    // path on Windows.
    #[cfg(target_os = "windows")]
    const HARMLESS_BIN: &str = "cmd";
    #[cfg(not(target_os = "windows"))]
    const HARMLESS_BIN: &str = "/bin/true";

    #[test]
    fn prepare_subprocess_for_appimage_no_appimage_is_safe() {
        let _guard = APPIMAGE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("APPIMAGE");
        // SAFETY: APPIMAGE_ENV_LOCK serialises every test that touches
        // this env var, so the mutation is single-threaded for the
        // duration of the lock. The 2024-edition env mutation rules
        // require the `unsafe` block but the guard makes it sound.
        unsafe {
            std::env::remove_var("APPIMAGE");
        }
        let mut cmd = tokio::process::Command::new(HARMLESS_BIN);
        super::prepare_subprocess_for_appimage(&mut cmd);
        if let Some(v) = prev {
            unsafe {
                std::env::set_var("APPIMAGE", v);
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn prepare_subprocess_for_appimage_with_appimage_set_is_safe() {
        let _guard = APPIMAGE_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = std::env::var_os("APPIMAGE");
        unsafe {
            std::env::set_var("APPIMAGE", "/tmp/test.AppImage");
        }
        let mut cmd = tokio::process::Command::new(HARMLESS_BIN);
        super::prepare_subprocess_for_appimage(&mut cmd);
        unsafe {
            if let Some(v) = prev {
                std::env::set_var("APPIMAGE", v);
            } else {
                std::env::remove_var("APPIMAGE");
            }
        }
    }
}
