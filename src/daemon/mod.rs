//! `nsm-capd`: the long-running capture supervisor.
//!
//! The daemon owns the lifecycle of one capture worker (`nsm-cap capture`),
//! exposes a local-only HTTP/JSON API over a Unix socket, validates and
//! atomically persists configuration edits, and applies hot-reloadable changes
//! through the worker's control channel.
//!
//! Design constraints from `产品文档/06-功能打磨与热加载.md`:
//!
//! * the socket lives under a 0700 directory and is 0600; no TCP listener;
//! * one instance per run directory (flock), stale socket/PID cleanup only
//!   after proving no live daemon owns them;
//! * worker crashes end in `failed`, never in an automatic restart;
//! * `stop` is cooperative (SIGTERM + control `stop`), never SIGKILL, so the
//!   worker can finalise pcapng/meta/stats; a timeout is reported instead of
//!   pretending success;
//! * every `start`/`restart` creates a new session file set and never
//!   overwrites an existing one.

pub mod api;
pub mod http;
pub mod worker;

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::error::{internal, io as io_error, usage, ProbeError};
use crate::private_file;
use crate::stage1::config::FileConfig;
use crate::stage1::hot::{self, Effective, SessionPaths};
use crate::stage1::meta::write_json_atomic;
use crate::stage1::SCHEMA_VERSION;
use crate::sysinfo;

pub const DEFAULT_SOCKET_PATH: &str = "/run/nsm-cap/nsm-capd.sock";
pub const DEFAULT_RUN_DIR: &str = "/run/nsm-cap";
pub const DEFAULT_CONFIG_PATH: &str = "/etc/nsm-cap/nsm-cap.toml";
pub const LOCK_FILE_NAME: &str = "nsm-capd.lock";
pub const PID_FILE_NAME: &str = "nsm-capd.pid";

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Idle,
    Starting,
    Running,
    Stopping,
    Failed,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Failed => "failed",
        }
    }
}

/// Daemon configuration taken from the command line.
#[derive(Debug, Clone)]
pub struct DaemonOptions {
    pub config_path: PathBuf,
    pub socket_path: PathBuf,
    pub run_dir: PathBuf,
    pub worker_bin: Option<PathBuf>,
    pub stop_timeout: Duration,
}

impl DaemonOptions {
    pub fn new(config_path: PathBuf, socket_path: PathBuf, run_dir: PathBuf) -> Self {
        Self {
            config_path,
            socket_path,
            run_dir,
            worker_bin: None,
            stop_timeout: Duration::from_secs(30),
        }
    }
}

/// API error returned with the documented HTTP status/code pairs.
#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub details: Option<Value>,
}

impl ApiError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            details: None,
        }
    }

    pub fn with_details(mut self, details: Value) -> Self {
        self.details = Some(details);
        self
    }

    pub fn invalid_config(message: impl Into<String>) -> Self {
        Self::new(400, "invalid_config", message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "not_found", message)
    }

    pub fn state_conflict(message: impl Into<String>) -> Self {
        Self::new(409, "state_conflict", message)
    }

    pub fn restart_required(fields: Vec<String>) -> Self {
        Self::new(
            422,
            "restart_required",
            format!(
                "the configuration is valid but these fields only take effect after a capture \
                 restart: {}",
                fields.join(", ")
            ),
        )
        .with_details(json!({ "restart_required": fields }))
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(500, "internal", message)
    }

    pub fn worker_unavailable(message: impl Into<String>) -> Self {
        Self::new(503, "worker_unavailable", message)
    }
}

struct Snapshot {
    phase: Phase,
    since: SystemTime,
    session: Option<SessionRecord>,
    last_error: Option<String>,
    restart_required: Vec<String>,
}

/// One capture port of the current daemon session.
#[derive(Clone)]
pub struct PortSession {
    pub iface: String,
    pub paths: SessionPaths,
}

/// All files of one daemon-managed session (one port or several).
#[derive(Clone)]
pub struct SessionRecord {
    pub session_id: String,
    pub multi_port: bool,
    pub ports: Vec<PortSession>,
}

impl SessionRecord {
    fn first(&self) -> Option<&SessionPaths> {
        self.ports.first().map(|port| &port.paths)
    }

    fn all_paths(&self) -> impl Iterator<Item = &SessionPaths> {
        self.ports.iter().map(|port| &port.paths)
    }
}

struct SpawnRequest {
    config_path: PathBuf,
    session_id: String,
    reply: mpsc::SyncSender<Result<worker::Worker, String>>,
}

/// Immutable configuration snapshot handed to one worker.
///
/// The file is 0600 in the daemon run directory and removed when the start
/// request finishes (the worker reads it before `ready`). Reloads carry the
/// current daemon-persisted text inline, so the removed snapshot is never
/// needed again.
struct SessionSnapshot {
    path: PathBuf,
}

impl SessionSnapshot {
    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for SessionSnapshot {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn create_session_snapshot(
    run_dir: &Path,
    session_id: &str,
    text: &str,
) -> Result<SessionSnapshot, ApiError> {
    let target = run_dir.join(format!("session-{session_id}.toml"));
    let (mut file, path) = private_file::create_private_temp(&target).map_err(|error| {
        ApiError::internal(format!(
            "cannot create the configuration snapshot for session {session_id}: {error}"
        ))
    })?;
    let snapshot = SessionSnapshot { path };
    file.write_all(text.as_bytes())
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all())
        .map_err(|error| {
            ApiError::internal(format!(
                "cannot write the configuration snapshot for session {session_id}: {error}"
            ))
        })?;
    drop(file);
    Ok(snapshot)
}

pub struct Daemon {
    pub options: DaemonOptions,
    daemon_pid: u32,
    state: Mutex<Snapshot>,
    worker: Mutex<Option<worker::Worker>>,
    /// Serializes `PUT /config` and `reload` so two API clients cannot
    /// interleave a hot update, a rename and a rollback.
    config_write: Mutex<()>,
    /// Dedicated long-lived thread that spawns workers. A worker's parent-death
    /// signal is bound to its parent *thread* on Linux, so spawning from a
    /// short-lived API connection thread would kill capture as soon as the
    /// start response was written.
    spawner: Mutex<mpsc::Sender<SpawnRequest>>,
    /// True while an API stop/shutdown asked the worker to finish; an exit
    /// without this flag is reported as `failed`, never as a silent idle.
    api_stop: AtomicBool,
}

impl Daemon {
    fn new(options: DaemonOptions, spawner: mpsc::Sender<SpawnRequest>) -> Self {
        Self {
            options,
            daemon_pid: std::process::id(),
            state: Mutex::new(Snapshot {
                phase: Phase::Idle,
                since: SystemTime::now(),
                session: None,
                last_error: None,
                restart_required: Vec::new(),
            }),
            worker: Mutex::new(None),
            config_write: Mutex::new(()),
            spawner: Mutex::new(spawner),
            api_stop: AtomicBool::new(false),
        }
    }

    pub fn lock_config_write(&self) -> std::sync::MutexGuard<'_, ()> {
        match self.config_write.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_spawner(&self) -> std::sync::MutexGuard<'_, mpsc::Sender<SpawnRequest>> {
        match self.spawner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, Snapshot> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn lock_worker(&self) -> std::sync::MutexGuard<'_, Option<worker::Worker>> {
        match self.worker.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    pub fn status_json(&self) -> Value {
        let worker_pid = {
            let guard = self.lock_worker();
            guard.as_ref().map(|worker| worker.pid)
        };
        let state = self.lock_state();
        json!({
            "state": state.phase.as_str(),
            "daemon_pid": self.daemon_pid,
            "worker_pid": worker_pid,
            "since": sysinfo::format_utc(state.since),
            "config_path": self.options.config_path.display().to_string(),
            "socket_path": self.options.socket_path.display().to_string(),
            "session": state.session.as_ref().map(session_json),
            "session_id": state
                .session
                .as_ref()
                .map(|session| session.session_id.clone()),
            "last_error": state.last_error,
            "restart_required": state.restart_required,
            "version": env!("CARGO_PKG_VERSION"),
            "schema": SCHEMA_VERSION,
        })
    }

    pub fn version_json(&self) -> Value {
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "schema": SCHEMA_VERSION,
            "component": "nsm-capd",
        })
    }

    /// Reads the configuration file for `GET /nsm-cap/v1/config`.
    pub fn read_config_text(&self) -> Result<String, ApiError> {
        std::fs::read_to_string(&self.options.config_path).map_err(|error| {
            if error.kind() == std::io::ErrorKind::NotFound {
                ApiError::not_found(format!(
                    "configuration file {} does not exist",
                    self.options.config_path.display()
                ))
            } else {
                ApiError::internal(format!(
                    "cannot read configuration file {}: {error}",
                    self.options.config_path.display()
                ))
            }
        })
    }

    /// Starts a new capture session.
    ///
    /// The configuration is read, validated and snapshotted while holding the
    /// config-write lock; the worker receives that immutable snapshot, so a
    /// concurrent PUT or external editor cannot change what this session
    /// starts with.
    pub fn start(&self) -> Result<Value, ApiError> {
        let _guard = self.lock_config_write();
        self.start_locked()
    }

    fn start_locked(&self) -> Result<Value, ApiError> {
        let text = self.read_config_text()?;
        let (_, effective) = self.parse_config(&text)?;

        let session_id = new_session_id_utc();
        let session = build_session_record(&effective, &session_id);
        self.ensure_session_files_absent(&session)?;
        let snapshot = create_session_snapshot(&self.options.run_dir, &session_id, &text)?;

        // Reap a worker that exited between API calls so `start` follows the
        // documented idle/failed rule instead of racing the monitor thread.
        self.reap_dead_worker()?;

        let mut worker_guard = self.lock_worker();
        if worker_guard.is_some() {
            return Err(ApiError::state_conflict(
                "capture is already running; use restart to replace the session",
            ));
        }
        {
            let state = self.lock_state();
            if matches!(
                state.phase,
                Phase::Starting | Phase::Running | Phase::Stopping
            ) {
                return Err(ApiError::state_conflict(format!(
                    "cannot start while state is {}",
                    state.phase.as_str()
                )));
            }
        }
        // Starting a new session is also the point where a stale `running`
        // metadata document from an abnormal previous exit is repaired (#27
        // item 9). Doing it before the session record is replaced keeps the
        // previous meta path available and leaves a crash snapshot observable
        // until the operator starts again.
        let previous_session = self.lock_state().session.clone();
        if let Some(previous) = previous_session {
            mark_session_failed(
                &previous,
                "previous capture worker did not finalise its metadata (possible SIGKILL); \
                 nsm-capd marked the stale running document failed before the new session",
            );
        }
        {
            let mut state = self.lock_state();
            state.phase = Phase::Starting;
            state.since = SystemTime::now();
            state.session = Some(session.clone());
            state.last_error = None;
            state.restart_required.clear();
        }

        let (reply, response) = mpsc::sync_channel(1);
        let request = SpawnRequest {
            config_path: snapshot.path().to_path_buf(),
            session_id: session_id.clone(),
            reply,
        };
        if self.lock_spawner().send(request).is_err() {
            let message = "the nsm-capd worker supervisor is not running".to_string();
            let mut state = self.lock_state();
            state.phase = Phase::Failed;
            state.since = SystemTime::now();
            state.last_error = Some(message.clone());
            drop(state);
            drop(worker_guard);
            return Err(ApiError::worker_unavailable(message));
        }
        let spawned = match response.recv_timeout(Duration::from_secs(60)) {
            Ok(result) => result,
            Err(_) => Err(
                "the worker supervisor did not report a result within 60s; the worker may still be \
                 starting"
                    .to_string(),
            ),
        };

        match spawned {
            Ok(spawned) => {
                *worker_guard = Some(spawned);
                self.api_stop.store(false, Ordering::SeqCst);
                {
                    let mut state = self.lock_state();
                    state.phase = Phase::Running;
                    state.since = SystemTime::now();
                    state.last_error = None;
                }
                drop(worker_guard);
                Ok(self.status_json())
            }
            Err(message) => {
                {
                    let mut state = self.lock_state();
                    state.phase = Phase::Failed;
                    state.since = SystemTime::now();
                    state.last_error = Some(message.clone());
                }
                drop(worker_guard);
                Err(ApiError::worker_unavailable(message))
            }
        }
    }

    /// Stops the worker cooperatively and returns once its files are finalised.
    pub fn stop(&self) -> Result<Value, ApiError> {
        let mut worker_guard = self.lock_worker();
        let Some(mut running) = worker_guard.take() else {
            let state = self.lock_state();
            let message = match state.phase {
                Phase::Stopping => "a stop is already in progress".to_string(),
                Phase::Failed => {
                    "capture is not running (state=failed); call start to retry".to_string()
                }
                _ => "capture is not running".to_string(),
            };
            return Err(ApiError::state_conflict(message));
        };

        {
            let mut state = self.lock_state();
            state.phase = Phase::Stopping;
            state.since = SystemTime::now();
            state.last_error = None;
        }

        self.api_stop.store(true, Ordering::SeqCst);
        running.request_stop();
        match running.wait_until(self.options.stop_timeout) {
            Some(status) => {
                self.api_stop.store(false, Ordering::SeqCst);
                let mut state = self.lock_state();
                let session = state.session.clone();
                let failed = !status.success();
                if status.success() {
                    state.phase = Phase::Idle;
                    state.last_error = None;
                } else {
                    state.phase = Phase::Failed;
                    state.last_error = Some(format!("capture worker exited with {status}"));
                }
                state.since = SystemTime::now();
                drop(state);
                if failed {
                    if let Some(session) = session.as_ref() {
                        mark_session_failed(
                            session,
                            &format!("capture worker exited with {status} while stopping"),
                        );
                    }
                }
                drop(worker_guard);
                Ok(self.status_json())
            }
            None => {
                let message = format!(
                    "capture worker did not stop within {}s; state=stopping. No SIGKILL was sent, \
                     so pcapng/meta/stats are not truncated; retry the stop or inspect the worker",
                    self.options.stop_timeout.as_secs()
                );
                {
                    let mut state = self.lock_state();
                    state.phase = Phase::Stopping;
                    state.last_error = Some(message.clone());
                }
                *worker_guard = Some(running);
                drop(worker_guard);
                Err(ApiError::internal(message))
            }
        }
    }

    /// Stops the current session (if any) and starts a fresh one.
    ///
    /// The config-write lock spans stop + snapshot + start, so no PUT can land
    /// between the old session ending and the new one being captured.
    pub fn restart(&self) -> Result<Value, ApiError> {
        let _guard = self.lock_config_write();
        match self.stop() {
            Ok(_) => {}
            Err(error) if error.code == "state_conflict" => {}
            Err(error) => return Err(error),
        }
        self.start_locked()
    }

    /// Applies a configuration text to the running worker.
    ///
    /// Returns the hot-applied fields and the fields that need a restart. The
    /// caller decides whether the text is persisted; the worker keeps the old
    /// configuration in both the invalid and restart-required cases.
    pub fn reload_text(&self, text: &str) -> Result<ReloadResult, ApiError> {
        ensure_control_message_size(text)?;
        let (_file, _effective) = self.parse_config(text)?;

        let mut worker_guard = self.lock_worker();
        let Some(running) = worker_guard.as_mut() else {
            drop(worker_guard);
            // No worker: the next start reads the file. This also clears a
            // stale restart_required left by a previous stopped session.
            self.set_restart_required(Vec::new());
            return Ok(ReloadResult {
                applied: Vec::new(),
                restart_required: Vec::new(),
            });
        };

        if self
            .lock_state()
            .session
            .as_ref()
            .is_some_and(|session| session.multi_port)
        {
            // Multi-port workers do not support live per-port map reloads in
            // this implementation; report the documented restart requirement
            // instead of pretending to apply it. Only a *running* worker has
            // this restriction: after stop the session record stays for status
            // but reload/validate must be allowed again.
            drop(worker_guard);
            return Ok(ReloadResult {
                applied: Vec::new(),
                restart_required: vec!["multi_port".to_string()],
            });
        }

        // Give the worker a shorter deadline than the RPC timeout: if the API
        // has already given up, the worker must not apply the change later.
        // The 5s margin also covers the map update itself, so an update that
        // starts before the deadline normally finishes before the API timeout.
        let deadline_ms = crate::stage1::control::unix_millis().saturating_add(10_000);
        let response = running
            .rpc_reload(text, deadline_ms, Duration::from_secs(15))
            .map_err(|error| {
                ApiError::internal(format!(
                    "hot reload failed: {error}; the previous configuration is still active and \
                     any late worker response is discarded by request id"
                ))
            })?;
        drop(worker_guard);

        let ok = response.get("ok").and_then(Value::as_bool).unwrap_or(false);
        if !ok {
            let code = response
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("internal");
            let message = response
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("hot reload failed")
                .to_string();
            return Err(if code == "invalid_config" {
                ApiError::invalid_config(message)
            } else {
                ApiError::internal(message)
            });
        }

        let applied = string_list(&response, "applied");
        let restart_required = string_list(&response, "restart_required");
        self.set_restart_required(restart_required.clone());
        Ok(ReloadResult {
            applied,
            restart_required,
        })
    }

    fn set_restart_required(&self, fields: Vec<String>) {
        let mut state = self.lock_state();
        state.restart_required = fields;
    }

    fn reap_dead_worker(&self) -> Result<(), ApiError> {
        let mut guard = self.lock_worker();
        let status = match guard.as_mut() {
            Some(worker) => match worker.try_wait() {
                Ok(Some(status)) => Some(status),
                Ok(None) => None,
                Err(error) => {
                    return Err(ApiError::internal(format!(
                        "cannot inspect the capture worker: {error}"
                    )));
                }
            },
            None => None,
        };
        if let Some(status) = status {
            let _ = guard.take();
            // Keep the worker lock while updating state so a concurrent start
            // cannot replace the session record between reaping and this exit.
            self.on_worker_exit(status);
        }
        Ok(())
    }

    /// Validates a configuration text without touching the running worker or
    /// the file system. Used by `PUT /nsm-cap/v1/config` before its temp file
    /// exists, so an invalid edit never creates anything.
    pub fn validate_config(&self, text: &str) -> Result<(), ApiError> {
        ensure_control_message_size(text)?;
        self.parse_config(text).map(|_| ())
    }

    fn parse_config(&self, text: &str) -> Result<(FileConfig, Effective), ApiError> {
        let file: FileConfig = toml::from_str(text)
            .map_err(|error| ApiError::invalid_config(format!("invalid TOML: {error}")))?;
        let effective = Effective::from_file(&file)
            .map_err(|error| ApiError::invalid_config(error.to_string()))?;
        Ok((file, effective))
    }

    fn ensure_session_files_absent(&self, session: &SessionRecord) -> Result<(), ApiError> {
        for paths in session.all_paths() {
            let mut candidates = vec![paths.output.clone(), paths.meta.clone()];
            if let Some(stats) = paths.stats.as_ref() {
                candidates.push(stats.clone());
            }
            for path in candidates {
                match std::fs::symlink_metadata(&path) {
                    Ok(_) => {
                        return Err(ApiError::state_conflict(format!(
                            "session file {} already exists; refusing to overwrite an earlier \
                             session",
                            path.display()
                        )));
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => {
                        return Err(ApiError::internal(format!(
                            "cannot inspect session path {}: {error}",
                            path.display()
                        )));
                    }
                }
            }
        }
        Ok(())
    }

    fn on_worker_exit(&self, status: std::process::ExitStatus) {
        let requested = self.api_stop.swap(false, Ordering::SeqCst);
        let session = self.lock_state().session.clone();
        let duration_completed = !requested
            && status.success()
            && session
                .as_ref()
                .is_some_and(session_completed_by_duration);
        let normal_exit = (requested && status.success()) || duration_completed;

        let mut state = self.lock_state();
        let previous = state.phase;
        if normal_exit {
            state.phase = Phase::Idle;
            state.last_error = None;
        } else if requested || previous == Phase::Stopping {
            state.phase = Phase::Failed;
            state.last_error = Some(format!(
                "capture worker exited with {status} while stopping; check the last log lines"
            ));
        } else {
            state.phase = Phase::Failed;
            state.last_error = Some(format!(
                "capture worker exited unexpectedly with {status}; not restarting automatically"
            ));
        }
        state.since = SystemTime::now();
    }

    fn stop_for_shutdown(&self) {
        self.api_stop.store(true, Ordering::SeqCst);
        let mut guard = self.lock_worker();
        if let Some(mut running) = guard.take() {
            running.request_stop();
            let _ = running.wait_until(Duration::from_secs(5));
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReloadResult {
    pub applied: Vec<String>,
    pub restart_required: Vec<String>,
}

/// True when every port finished normally because its duration elapsed.
///
/// A normal duration completion exits zero, exactly like an API stop; the
/// metadata's `exit_reason` is the only reliable discriminator (#27 item 7).
fn session_completed_by_duration(session: &SessionRecord) -> bool {
    !session.ports.is_empty()
        && session.ports.iter().all(|port| {
            std::fs::read(&port.paths.meta)
                .ok()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .is_some_and(|value| {
                    value.get("status").and_then(Value::as_str) == Some("finished")
                        && value.get("exit_reason").and_then(Value::as_str) == Some("duration")
                })
        })
}

/// Replaces a stale `status: "running"` metadata document after an abnormal
/// worker exit (for example SIGKILL) so an engine cannot wait forever (#27
/// item 9). Finished documents are left untouched.
fn mark_session_failed(session: &SessionRecord, message: &str) {
    for port in &session.ports {
        let path = &port.paths.meta;
        let Ok(text) = std::fs::read_to_string(path) else {
            continue;
        };
        let Ok(mut value) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        if value.get("status").and_then(Value::as_str) != Some("running") {
            continue;
        }
        value["status"] = json!("finished");
        value["exit_reason"] = json!("error");
        value["error"] = json!(message);
        value["end_time_utc"] = json!(sysinfo::format_utc(SystemTime::now()));
        match serde_json::to_vec(&value) {
            Ok(bytes) => {
                if let Err(error) = write_json_atomic(path, &bytes) {
                    eprintln!(
                        "warning: cannot clear stale running metadata {}: {error}",
                        path.display()
                    );
                }
            }
            Err(error) => eprintln!(
                "warning: cannot serialise stale metadata {}: {error}",
                path.display()
            ),
        }
    }
}

fn session_json(session: &SessionRecord) -> Value {
    let first = session.first();
    json!({
        "session_id": session.session_id,
        "multi_port": session.multi_port,
        "output": first.map(|paths| paths.output.display().to_string()),
        "meta": first.map(|paths| paths.meta.display().to_string()),
        "stats": first
            .and_then(|paths| paths.stats.as_ref())
            .map(|path| path.display().to_string()),
        "ports": session
            .ports
            .iter()
            .map(|port| json!({
                "iface": port.iface,
                "session_id": port.paths.session_id,
                "output": port.paths.output.display().to_string(),
                "meta": port.paths.meta.display().to_string(),
                "stats": port
                    .paths
                    .stats
                    .as_ref()
                    .map(|path| path.display().to_string()),
            }))
            .collect::<Vec<_>>(),
    })
}

fn build_session_record(effective: &Effective, session_id: &str) -> SessionRecord {
    let ports = effective
        .ports
        .iter()
        .map(|port| PortSession {
            iface: port.iface.clone(),
            paths: SessionPaths {
                session_id: session_id.to_string(),
                output: hot::session_output_path(&port.output, session_id),
                meta: hot::session_meta_path(&port.output, session_id),
                stats: if port.stats_enabled {
                    Some(hot::session_stats_path(
                        port.stats.as_deref(),
                        &port.output,
                        session_id,
                    ))
                } else {
                    None
                },
            },
        })
        .collect();
    SessionRecord {
        session_id: session_id.to_string(),
        multi_port: effective.multi_port,
        ports,
    }
}

fn string_list(value: &Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// Rejects a configuration whose JSON-escaped control message would exceed the
/// shared 2 MiB limit.
///
/// HTTP limits the raw TOML body; JSON escaping (quotes, backslashes, control
/// characters) can make the same document larger on the control socket. Check
/// the encoded request with the real envelope before writing a temp file or
/// touching the worker, so a legal HTTP body cannot kill capture with a worker
/// protocol error.
fn ensure_control_message_size(text: &str) -> Result<(), ApiError> {
    let probe = json!({
        "op": "reload",
        "config": text,
        "request_id": u64::MAX,
        "deadline_ms": u64::MAX,
    });
    let encoded = serde_json::to_vec(&probe)
        .map_err(|error| ApiError::internal(format!("cannot size the reload request: {error}")))?;
    if encoded.len().saturating_add(1) > crate::stage1::control::MAX_MESSAGE_BYTES {
        return Err(ApiError::invalid_config(format!(
            "configuration is too large after JSON escaping: {} bytes exceeds the {} byte \
             control-message limit; shorten comments/strings or split the configuration",
            encoded.len().saturating_add(1),
            crate::stage1::control::MAX_MESSAGE_BYTES
        )));
    }
    Ok(())
}

/// UTC session identifier: `YYYYMMDDTHHMMSSZ-<6 hex>`, as specified in 06 §6.
fn new_session_id_utc() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0) as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `seconds` and `tm` are valid pointers for the duration of the
    // call; gmtime_r writes a fully initialised struct.
    unsafe {
        libc::gmtime_r(&seconds, &mut tm);
    }

    let mut random = [0u8; 3];
    let random_ok = std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .is_ok();
    if !random_ok {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.subsec_nanos())
            .unwrap_or(0) as u64;
        let mixed = nanos ^ (u64::from(std::process::id()) << 32);
        random = [
            (mixed & 0xff) as u8,
            ((mixed >> 8) & 0xff) as u8,
            ((mixed >> 16) & 0xff) as u8,
        ];
    }

    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z-{:02x}{:02x}{:02x}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        random[0],
        random[1],
        random[2]
    )
}

extern "C" fn request_shutdown(_: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

fn install_signal_handlers() -> Result<(), ProbeError> {
    let handler = request_shutdown as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let previous = unsafe { libc::signal(signal, handler) };
        if previous == libc::SIG_ERR {
            return Err(internal(format!(
                "failed to install the nsm-capd handler for signal {signal}: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

fn prepare_run_dir(run_dir: &Path) -> Result<(), ProbeError> {
    match std::fs::symlink_metadata(run_dir) {
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(usage(format!(
                    "run directory {} must be a real directory, not a symlink or file",
                    run_dir.display()
                )));
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir_all(run_dir).map_err(|error| {
                io_error(format!(
                    "cannot create run directory {}: {error}",
                    run_dir.display()
                ))
            })?;
        }
        Err(error) => {
            return Err(io_error(format!(
                "cannot inspect run directory {}: {error}",
                run_dir.display()
            )));
        }
    }
    std::fs::set_permissions(run_dir, std::fs::Permissions::from_mode(0o700)).map_err(|error| {
        io_error(format!(
            "cannot set run directory {} to 0700: {error}",
            run_dir.display()
        ))
    })?;
    Ok(())
}

fn acquire_instance_lock(run_dir: &Path) -> Result<std::fs::File, ProbeError> {
    use std::os::unix::fs::OpenOptionsExt;
    let path = run_dir.join(LOCK_FILE_NAME);
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .map_err(|error| io_error(format!("cannot open lock file {}: {error}", path.display())))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let error = std::io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
            return Err(usage(format!(
                "another nsm-capd instance is already running (lock {} is held)",
                path.display()
            )));
        }
        return Err(io_error(format!("cannot lock {}: {error}", path.display())));
    }
    Ok(file)
}

fn write_pid_file(run_dir: &Path) -> Result<PathBuf, ProbeError> {
    let path = run_dir.join(PID_FILE_NAME);
    write_json_atomic(&path, std::process::id().to_string().as_bytes())?;
    Ok(path)
}

fn remove_stale_socket(socket_path: &Path) -> Result<(), ProbeError> {
    match std::fs::symlink_metadata(socket_path) {
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(usage(format!(
                    "{} exists and is not a Unix socket; refusing to replace it",
                    socket_path.display()
                )));
            }
            match UnixStream::connect(socket_path) {
                Ok(_) => Err(usage(format!(
                    "another nsm-capd is already listening on {}",
                    socket_path.display()
                ))),
                Err(error) => {
                    let kind = error.kind();
                    if kind == std::io::ErrorKind::ConnectionRefused
                        || kind == std::io::ErrorKind::NotFound
                    {
                        std::fs::remove_file(socket_path).map_err(|error| {
                            io_error(format!(
                                "cannot remove the stale socket {}: {error}",
                                socket_path.display()
                            ))
                        })
                    } else {
                        Err(usage(format!(
                            "cannot probe the existing socket {}: {error}; refusing to replace it",
                            socket_path.display()
                        )))
                    }
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error(format!(
            "cannot inspect socket path {}: {error}",
            socket_path.display()
        ))),
    }
}

/// Runs the daemon until SIGINT/SIGTERM. Returns only on a fatal setup error.
pub fn run(options: DaemonOptions) -> Result<(), ProbeError> {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
    prepare_run_dir(&options.run_dir)?;
    let _lock = acquire_instance_lock(&options.run_dir)?;
    let pid_path = write_pid_file(&options.run_dir)?;

    if let Some(parent) = options.socket_path.parent() {
        if parent != options.run_dir.as_path() {
            match std::fs::symlink_metadata(parent) {
                Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
                Ok(_) => {
                    return Err(usage(format!(
                        "socket directory {} must be a real directory",
                        parent.display()
                    )));
                }
                Err(error) => {
                    return Err(io_error(format!(
                        "socket directory {} is not usable: {error}",
                        parent.display()
                    )));
                }
            }
        }
    }
    remove_stale_socket(&options.socket_path)?;

    let listener = UnixListener::bind(&options.socket_path).map_err(|error| {
        io_error(format!(
            "cannot bind the nsm-capd socket {}: {error}",
            options.socket_path.display()
        ))
    })?;
    std::fs::set_permissions(&options.socket_path, std::fs::Permissions::from_mode(0o600))
        .map_err(|error| {
            io_error(format!(
                "cannot set socket {} to 0600: {error}",
                options.socket_path.display()
            ))
        })?;
    listener.set_nonblocking(true).map_err(|error| {
        io_error(format!(
            "cannot make the nsm-capd socket non-blocking: {error}"
        ))
    })?;

    install_signal_handlers()?;
    let (spawn_tx, spawn_rx) = mpsc::channel::<SpawnRequest>();
    let supervisor_options = options.clone();
    let _supervisor = std::thread::Builder::new()
        .name("nsm-capd-supervisor".to_string())
        .spawn(move || {
            while let Ok(request) = spawn_rx.recv() {
                let result = worker::Worker::spawn(
                    &supervisor_options,
                    &request.config_path,
                    &request.session_id,
                );
                let _ = request.reply.send(result);
            }
        })
        .map_err(|error| {
            internal(format!(
                "cannot start the nsm-capd supervisor thread: {error}"
            ))
        })?;
    let daemon = Arc::new(Daemon::new(options, spawn_tx));
    let monitor = spawn_monitor(Arc::clone(&daemon));

    println!(
        "nsm-capd listening component=nsm-cap socket={} config={} pid={}",
        daemon.options.socket_path.display(),
        daemon.options.config_path.display(),
        std::process::id()
    );

    while !shutdown_requested() {
        let mut pollfd = libc::pollfd {
            fd: listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pollfd, 1, 500) };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(io_error(format!(
                "poll() on the nsm-capd socket failed: {error}"
            )));
        }
        if rc == 0 {
            continue;
        }
        match listener.accept() {
            Ok((stream, _address)) => {
                let daemon = Arc::clone(&daemon);
                std::thread::Builder::new()
                    .name("nsm-capd-api".to_string())
                    .spawn(move || http::serve_connection(daemon, stream))
                    .map_err(|error| {
                        internal(format!("cannot start an API connection thread: {error}"))
                    })?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) => {
                eprintln!("warning: accepting an API connection failed: {error}");
            }
        }
    }

    println!("nsm-capd stopping: stopping the capture worker cooperatively");
    daemon.stop_for_shutdown();
    let _ = monitor.join();
    let _ = std::fs::remove_file(&daemon.options.socket_path);
    let _ = std::fs::remove_file(&pid_path);
    Ok(())
}

fn spawn_monitor(daemon: Arc<Daemon>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("nsm-capd-monitor".to_string())
        .spawn(move || loop {
            if shutdown_requested() {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
            let mut guard = daemon.lock_worker();
            let status = match guard.as_mut() {
                Some(worker) => match worker.try_wait() {
                    Ok(Some(status)) => Some(status),
                    Ok(None) => None,
                    Err(error) => {
                        eprintln!("warning: cannot poll the capture worker: {error}");
                        None
                    }
                },
                None => None,
            };
            if let Some(status) = status {
                let worker = guard.take();
                // Keep the worker lock across the state update so a concurrent
                // start cannot install a new session before this exit is
                // attributed to the old one.
                daemon.on_worker_exit(status);
                drop(worker);
            }
        })
        .expect("cannot start the nsm-capd monitor thread")
}
