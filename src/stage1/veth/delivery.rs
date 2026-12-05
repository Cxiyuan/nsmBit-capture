//! Runtime delivery of captured frames to the aggregate engine veths.
//!
//! One bounded queue and one sender thread per engine. The capture loop only
//! performs a non-blocking `try_send`, so a slow, stopped or removed veth can
//! never block capture or the other engine. Every loss category has its own
//! counter and is reported:
//!
//! * `queue_dropped` - the bounded queue was full (backpressure);
//! * `send_errors` - the kernel rejected the send (for example ENOBUFS after
//!   all retries);
//! * `mtu_errors` - EMSGSIZE; the veth MTU is too small for the frame;
//! * `engine_failed_skipped` - the engine path is failed/disabled, so matching
//!   frames were not even enqueued;
//! * `shutdown_skipped` / `shutdown_queue_dropped` - backlog left at shutdown.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{
    sync_channel, Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError,
};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::filter::{ArchiveMode, SymFilter};
use super::{EngineConfig, VethPlan};
use crate::model::{CaptureCounters, XdpFilterConfig, XdpFilterMode};
use crate::net;
use crate::sysinfo;

/// Short retry budget for a full veth send queue: at most two extra `sendto`
/// attempts, one millisecond apart. A slower engine must not stretch T1-T0 or
/// block capture; after the budget the frame is counted as `send_errors`.
const SEND_RETRY_LIMIT: u32 = 2;
const SHUTDOWN_DRAIN_BUDGET: Duration = Duration::from_millis(250);
const LATENCY_BUCKETS: usize = 64;

/// One frame queued for an engine. The payload is shared between engines with
/// an `Arc<[u8]>`, so the two copies do not duplicate the packet bytes.
#[derive(Clone)]
struct Frame {
    t0_ns: u64,
    bytes: Arc<[u8]>,
}

struct GlobalCounters {
    evaluated: AtomicU64,
    passed: AtomicU64,
    filtered: AtomicU64,
    no_ports: AtomicU64,
    non_ip: AtomicU64,
    non_ip_dropped: AtomicU64,
    parse_failure: AtomicU64,
    parse_failure_dropped: AtomicU64,
    truncated_headers: AtomicU64,
    shutdown_skipped: AtomicU64,
}

impl GlobalCounters {
    fn new() -> Self {
        Self {
            evaluated: AtomicU64::new(0),
            passed: AtomicU64::new(0),
            filtered: AtomicU64::new(0),
            no_ports: AtomicU64::new(0),
            non_ip: AtomicU64::new(0),
            non_ip_dropped: AtomicU64::new(0),
            parse_failure: AtomicU64::new(0),
            parse_failure_dropped: AtomicU64::new(0),
            truncated_headers: AtomicU64::new(0),
            shutdown_skipped: AtomicU64::new(0),
        }
    }

    fn add_delta(&self, delta: CaptureCounters) {
        self.evaluated.fetch_add(delta.evaluated, Ordering::Relaxed);
        self.passed.fetch_add(delta.passed, Ordering::Relaxed);
        self.filtered.fetch_add(delta.filtered, Ordering::Relaxed);
        self.no_ports.fetch_add(delta.no_ports, Ordering::Relaxed);
        self.non_ip.fetch_add(delta.non_ip, Ordering::Relaxed);
        self.non_ip_dropped
            .fetch_add(delta.non_ip_dropped, Ordering::Relaxed);
        self.parse_failure
            .fetch_add(delta.parse_failure, Ordering::Relaxed);
        self.parse_failure_dropped
            .fetch_add(delta.parse_failure_dropped, Ordering::Relaxed);
        self.truncated_headers
            .fetch_add(delta.truncated_headers, Ordering::Relaxed);
    }

    fn snapshot(&self) -> Value {
        json!({
            "evaluated": self.evaluated.load(Ordering::Relaxed),
            "passed": self.passed.load(Ordering::Relaxed),
            "filtered": self.filtered.load(Ordering::Relaxed),
            "no_ports": self.no_ports.load(Ordering::Relaxed),
            "non_ip": self.non_ip.load(Ordering::Relaxed),
            "non_ip_dropped": self.non_ip_dropped.load(Ordering::Relaxed),
            "parse_failure": self.parse_failure.load(Ordering::Relaxed),
            "parse_failure_dropped": self.parse_failure_dropped.load(Ordering::Relaxed),
            "truncated_headers": self.truncated_headers.load(Ordering::Relaxed),
            "shutdown_skipped": self.shutdown_skipped.load(Ordering::Relaxed),
        })
    }
}

struct EngineState {
    name: String,
    iface: String,
    sent: AtomicU64,
    engine_failed_skipped: AtomicU64,
    queue_dropped: AtomicU64,
    send_errors: AtomicU64,
    mtu_errors: AtomicU64,
    truncated_frames: AtomicU64,
    shutdown_skipped: AtomicU64,
    shutdown_queue_dropped: AtomicU64,
    latency_count: AtomicU64,
    latency_sum_ns: AtomicU64,
    latency_max_ns: AtomicU64,
    latency_hist: Vec<AtomicU64>,
    failed: AtomicBool,
    error: Mutex<Option<String>>,
}

impl EngineState {
    fn new(name: &str, iface: &str) -> Self {
        Self {
            name: name.to_string(),
            iface: iface.to_string(),
            sent: AtomicU64::new(0),
            engine_failed_skipped: AtomicU64::new(0),
            queue_dropped: AtomicU64::new(0),
            send_errors: AtomicU64::new(0),
            mtu_errors: AtomicU64::new(0),
            truncated_frames: AtomicU64::new(0),
            shutdown_skipped: AtomicU64::new(0),
            shutdown_queue_dropped: AtomicU64::new(0),
            latency_count: AtomicU64::new(0),
            latency_sum_ns: AtomicU64::new(0),
            latency_max_ns: AtomicU64::new(0),
            latency_hist: (0..LATENCY_BUCKETS).map(|_| AtomicU64::new(0)).collect(),
            failed: AtomicBool::new(false),
            error: Mutex::new(None),
        }
    }

    fn fail(&self, message: String) {
        if !self.failed.swap(true, Ordering::SeqCst) {
            if let Ok(mut guard) = self.error.lock() {
                *guard = Some(message.clone());
            }
            eprintln!(
                "warning: veth engine {} ({}): {message}",
                self.name, self.iface
            );
        }
    }

    fn failed(&self) -> bool {
        self.failed.load(Ordering::SeqCst)
    }

    fn error_message(&self) -> Option<String> {
        match self.error.lock() {
            Ok(guard) => guard.as_ref().cloned(),
            Err(_) => None,
        }
    }

    fn record_latency(&self, ns: u64) {
        self.latency_count.fetch_add(1, Ordering::Relaxed);
        self.latency_sum_ns.fetch_add(ns, Ordering::Relaxed);
        self.latency_max_ns.fetch_max(ns, Ordering::Relaxed);
        let bucket = if ns == 0 {
            0
        } else {
            (u64::BITS - ns.leading_zeros()) as usize
        };
        let bucket = bucket.min(LATENCY_BUCKETS - 1);
        self.latency_hist[bucket].fetch_add(1, Ordering::Relaxed);
    }

    /// Upper bound of the histogram bucket that contains the requested
    /// quantile. The value is intentionally reported as an upper bound rather
    /// than pretending to be an exact percentile.
    fn latency_quantile(&self, percent: u64) -> u64 {
        let total: u64 = self
            .latency_hist
            .iter()
            .map(|bucket| bucket.load(Ordering::Relaxed))
            .sum();
        if total == 0 {
            return 0;
        }
        let target = (total.saturating_mul(percent).saturating_add(99)) / 100;
        let mut seen = 0u64;
        for (index, bucket) in self.latency_hist.iter().enumerate() {
            seen = seen.saturating_add(bucket.load(Ordering::Relaxed));
            if seen >= target {
                return if index == 0 { 0 } else { 1u64 << index };
            }
        }
        self.latency_max_ns.load(Ordering::Relaxed)
    }

    fn snapshot(&self) -> Value {
        let failed = self.failed();
        json!({
            "name": self.name,
            "iface": self.iface,
            "state": if failed { "failed" } else { "ok" },
            "error": self.error_message(),
            "sent": self.sent.load(Ordering::Relaxed),
            "engine_failed_skipped": self.engine_failed_skipped.load(Ordering::Relaxed),
            "queue_dropped": self.queue_dropped.load(Ordering::Relaxed),
            "send_errors": self.send_errors.load(Ordering::Relaxed),
            "mtu_errors": self.mtu_errors.load(Ordering::Relaxed),
            "truncated_frames": self.truncated_frames.load(Ordering::Relaxed),
            "shutdown_skipped": self.shutdown_skipped.load(Ordering::Relaxed),
            "shutdown_queue_dropped": self.shutdown_queue_dropped.load(Ordering::Relaxed),
            "latency_ns": {
                "count": self.latency_count.load(Ordering::Relaxed),
                "sum": self.latency_sum_ns.load(Ordering::Relaxed),
                "p50_upper_bound": self.latency_quantile(50),
                "p99_upper_bound": self.latency_quantile(99),
                "max": self.latency_max_ns.load(Ordering::Relaxed),
            },
        })
    }

    fn line(&self) -> String {
        format!(
            "veth_engine name={} iface={} state={} sent={} engine_failed_skipped={} \
             queue_dropped={} send_errors={} mtu_errors={} truncated_frames={} \
             shutdown_skipped={} shutdown_queue_dropped={} latency_count={} \
             latency_p50_upper_ns={} latency_p99_upper_ns={} latency_max_ns={}",
            self.name,
            self.iface,
            if self.failed() { "failed" } else { "ok" },
            self.sent.load(Ordering::Relaxed),
            self.engine_failed_skipped.load(Ordering::Relaxed),
            self.queue_dropped.load(Ordering::Relaxed),
            self.send_errors.load(Ordering::Relaxed),
            self.mtu_errors.load(Ordering::Relaxed),
            self.truncated_frames.load(Ordering::Relaxed),
            self.shutdown_skipped.load(Ordering::Relaxed),
            self.shutdown_queue_dropped.load(Ordering::Relaxed),
            self.latency_count.load(Ordering::Relaxed),
            self.latency_quantile(50),
            self.latency_quantile(99),
            self.latency_max_ns.load(Ordering::Relaxed),
        )
    }
}

#[derive(Clone)]
struct EngineHandle {
    sender: Option<SyncSender<Frame>>,
    state: Arc<EngineState>,
}

/// Cheap, cloneable handle used by every capture worker.
#[derive(Clone)]
pub struct VethHandle {
    engines: Vec<EngineHandle>,
    /// Hot-reloadable veth rule description. The data path uses the XDP match
    /// bit; this copy only feeds snapshots and the XDP config on reload.
    filter: Arc<RwLock<Option<Arc<SymFilter>>>>,
    archive: Arc<RwLock<ArchiveMode>>,
    counters: Arc<GlobalCounters>,
    /// Last per-port XDP counter snapshot, used to add only deltas to the
    /// process-wide totals (and never double count across stats intervals).
    counter_state: Arc<Mutex<HashMap<String, CaptureCounters>>>,
}

impl VethHandle {
    /// Enqueues one ring record whose XDP match bit is set. The filter decision
    /// itself was made in XDP; this function never parses or re-filters.
    pub fn ingest(&self, frame: &[u8], t0_ns: u64, orig_len: u32, matched: bool) {
        if !matched || self.engines.is_empty() {
            return;
        }

        let truncated = orig_len > frame.len() as u32;
        let live = self
            .engines
            .iter()
            .any(|engine| engine.sender.is_some() && !engine.state.failed());
        if !live {
            for engine in &self.engines {
                engine
                    .state
                    .engine_failed_skipped
                    .fetch_add(1, Ordering::Relaxed);
            }
            return;
        }

        let bytes: Arc<[u8]> = Arc::from(frame);
        for engine in &self.engines {
            if truncated {
                engine
                    .state
                    .truncated_frames
                    .fetch_add(1, Ordering::Relaxed);
            }
            // A failed sender thread keeps draining until it is disconnected,
            // so a frame accepted here before the failure becomes visible is
            // still consumed and counted. Once `failed` is set, do not enqueue:
            // account the frame as `engine_failed_skipped` instead, closing the
            // "successfully queued but never counted" race.
            if engine.sender.is_none() || engine.state.failed() {
                engine
                    .state
                    .engine_failed_skipped
                    .fetch_add(1, Ordering::Relaxed);
                continue;
            }
            if let Some(sender) = &engine.sender {
                let frame = Frame {
                    t0_ns,
                    bytes: Arc::clone(&bytes),
                };
                match sender.try_send(frame) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) => {
                        engine.state.queue_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(TrySendError::Disconnected(_)) => {
                        engine.state.queue_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
    }

    /// Accounts for one record that was still in the XDP ring after the bounded
    /// shutdown drain. It is not delivered (the pcapng is already finalised),
    /// but every matched frame is counted so shutdown loss is never silent.
    pub fn note_shutdown_skipped(&self, matched: bool) {
        if !matched {
            return;
        }
        self.counters
            .shutdown_skipped
            .fetch_add(1, Ordering::Relaxed);
        for engine in &self.engines {
            engine
                .state
                .shutdown_skipped
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Adds the delta between `current` and this port's previous snapshot to
    /// the process-wide counters. XDP counters are cumulative per program, so
    /// reading them repeatedly must not double count.
    pub fn update_counters(&self, key: &str, current: CaptureCounters) {
        let mut state = match self.counter_state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        };
        let previous = state.get(key).copied().unwrap_or_default();
        let delta = current.delta_from(previous);
        self.counters.add_delta(delta);
        state.insert(key.to_string(), current);
    }

    /// Frames the `archive_filter = "veth"` archive excluded for this port.
    pub fn archive_filtered(&self, counters: &CaptureCounters) -> u64 {
        let archive = self.read_archive();
        match archive {
            ArchiveMode::Veth => counters.archive_filtered(),
            ArchiveMode::All => 0,
        }
    }

    /// Applies a hot-reloaded `[veth]` rule and archive mode.
    ///
    /// The XDP maps are updated by the caller first; this only refreshes the
    /// userspace view used for snapshots and archive accounting.
    pub fn set_veth_state(&self, filter: Option<Arc<SymFilter>>, archive: ArchiveMode) {
        match self.filter.write() {
            Ok(mut guard) => *guard = filter,
            Err(poisoned) => *poisoned.into_inner() = filter,
        }
        self.set_archive_mode(archive);
    }

    pub fn set_archive_mode(&self, archive: ArchiveMode) {
        match self.archive.write() {
            Ok(mut guard) => *guard = archive,
            Err(poisoned) => *poisoned.into_inner() = archive,
        }
    }

    fn read_archive(&self) -> ArchiveMode {
        match self.archive.read() {
            Ok(guard) => *guard,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    fn read_filter(&self) -> Option<Arc<SymFilter>> {
        match self.filter.read() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Filter description that must be installed in the XDP program before it
    /// is attached to this port.
    pub fn xdp_config(&self) -> XdpFilterConfig {
        let archive = self.read_archive();
        match self.read_filter() {
            Some(filter) => filter.xdp_config(archive),
            None => XdpFilterConfig {
                mode: XdpFilterMode::All,
                archive_all: archive == ArchiveMode::All,
                ..XdpFilterConfig::default()
            },
        }
    }

    /// Structured snapshot for `.meta.json` / `.stats.jsonl` and the periodic
    /// screen line. Counters are process-wide (one aggregate veth per engine).
    pub fn snapshot(&self) -> Value {
        let archive = self.read_archive();
        let filter = self.read_filter();
        json!({
            "enabled": true,
            "mode": if filter.is_some() { "symmetric" } else { "all" },
            "archive_filter": archive.as_str(),
            "filter": filter.as_ref().map(|filter| filter.to_json()),
            "counters": self.counters.snapshot(),
            "engines": self
                .engines
                .iter()
                .map(|engine| engine.state.snapshot())
                .collect::<Vec<_>>(),
        })
    }

    /// Compact periodic line.
    pub fn summary_line(&self) -> String {
        let sent: u64 = self
            .engines
            .iter()
            .map(|engine| engine.state.sent.load(Ordering::Relaxed))
            .sum();
        let queue_dropped: u64 = self
            .engines
            .iter()
            .map(|engine| engine.state.queue_dropped.load(Ordering::Relaxed))
            .sum();
        format!(
            "veth_stats evaluated={} passed={} filtered={} non_ip={} non_ip_dropped={} \
             parse_failure={} parse_failure_dropped={} truncated_headers={} no_ports={} \
             shutdown_skipped={} sent={} queue_dropped={}",
            self.counters.evaluated.load(Ordering::Relaxed),
            self.counters.passed.load(Ordering::Relaxed),
            self.counters.filtered.load(Ordering::Relaxed),
            self.counters.non_ip.load(Ordering::Relaxed),
            self.counters.non_ip_dropped.load(Ordering::Relaxed),
            self.counters.parse_failure.load(Ordering::Relaxed),
            self.counters.parse_failure_dropped.load(Ordering::Relaxed),
            self.counters.truncated_headers.load(Ordering::Relaxed),
            self.counters.no_ports.load(Ordering::Relaxed),
            self.counters.shutdown_skipped.load(Ordering::Relaxed),
            sent,
            queue_dropped,
        )
    }
}

struct EngineRuntime {
    state: Arc<EngineState>,
    join: Option<JoinHandle<()>>,
}

/// Owns the sender threads and the process-wide veth accounting.
pub struct VethRuntime {
    engines: Vec<EngineRuntime>,
    counters: Arc<GlobalCounters>,
    filter: Option<Arc<SymFilter>>,
    archive: ArchiveMode,
    queue_depth: usize,
    stop: Arc<AtomicBool>,
    finished: bool,
}

impl VethRuntime {
    /// Requests the sender threads to finish and joins them. The caller must
    /// drop every `VethHandle` clone first so the queues are final.
    pub fn shutdown(mut self) -> VethReport {
        self.stop.store(true, Ordering::SeqCst);
        for engine in &mut self.engines {
            if let Some(join) = engine.join.take() {
                if join.join().is_err() {
                    eprintln!(
                        "warning: veth sender thread for {} panicked",
                        engine.state.name
                    );
                }
            }
        }
        self.finished = true;
        self.report()
    }

    fn report(&self) -> VethReport {
        let failed = self.engines.iter().any(|engine| engine.state.failed());
        let engines_json = self
            .engines
            .iter()
            .map(|engine| engine.state.snapshot())
            .collect::<Vec<_>>();
        let value = json!({
            "enabled": true,
            "mode": if self.filter.is_some() { "symmetric" } else { "all" },
            "archive_filter": self.archive.as_str(),
            "queue_depth": self.queue_depth,
            "filter": self.filter.as_ref().map(|filter| filter.to_json()),
            "counters": self.counters.snapshot(),
            "engines": engines_json,
            "failed": failed,
        });
        let summary = format!(
            "veth_complete mode={} archive_filter={} queue_depth={} evaluated={} passed={} \
             filtered={} non_ip={} non_ip_dropped={} parse_failure={} parse_failure_dropped={} \
             truncated_headers={} no_ports={} shutdown_skipped={} engines={} failed={}",
            if self.filter.is_some() {
                "symmetric"
            } else {
                "all"
            },
            self.archive.as_str(),
            self.queue_depth,
            self.counters.evaluated.load(Ordering::Relaxed),
            self.counters.passed.load(Ordering::Relaxed),
            self.counters.filtered.load(Ordering::Relaxed),
            self.counters.non_ip.load(Ordering::Relaxed),
            self.counters.non_ip_dropped.load(Ordering::Relaxed),
            self.counters.parse_failure.load(Ordering::Relaxed),
            self.counters.parse_failure_dropped.load(Ordering::Relaxed),
            self.counters.truncated_headers.load(Ordering::Relaxed),
            self.counters.no_ports.load(Ordering::Relaxed),
            self.counters.shutdown_skipped.load(Ordering::Relaxed),
            self.engines.len(),
            failed,
        );
        VethReport {
            value,
            failed,
            lines: self
                .engines
                .iter()
                .map(|engine| engine.state.line())
                .collect(),
            summary,
            non_ip_dropped: self.counters.non_ip_dropped.load(Ordering::Relaxed),
            parse_failure_dropped: self.counters.parse_failure_dropped.load(Ordering::Relaxed),
        }
    }
}

impl Drop for VethRuntime {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        self.stop.store(true, Ordering::SeqCst);
        for engine in &mut self.engines {
            if let Some(join) = engine.join.take() {
                let _ = join.join();
            }
        }
        self.finished = true;
    }
}

/// Process-level veth result, built after the sender threads have finished.
pub struct VethReport {
    value: Value,
    failed: bool,
    lines: Vec<String>,
    summary: String,
    non_ip_dropped: u64,
    parse_failure_dropped: u64,
}

impl VethReport {
    pub fn json(&self) -> &Value {
        &self.value
    }

    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn print(&self) {
        for line in &self.lines {
            println!("{line}");
        }
        println!("{}", self.summary);
        if self.non_ip_dropped > 0 {
            eprintln!(
                "warning: {} non-IP frames were not sent to the engines (non_ip = \"drop\"); \
                 set [veth] non_ip = \"pass\" to forward them",
                self.non_ip_dropped
            );
        }
        if self.parse_failure_dropped > 0 {
            eprintln!(
                "warning: {} frames with malformed L2/VLAN/IP headers were not sent to the \
                 engines (parse_failure = \"drop\"); inspect veth_start/veth_engine and set \
                 [veth] parse_failure = \"pass\" if they must be forwarded",
                self.parse_failure_dropped
            );
        }
    }
}

/// Starts the veth delivery paths.
///
/// Per-engine failures are isolated: the engine is marked failed with a clear
/// message, the other engine and the pcapng path keep running. The returned
/// report (after `VethRuntime::shutdown`) exposes every failure.
pub fn start(plan: Option<&VethPlan>, snaplen: u32) -> (Option<VethRuntime>, Option<VethHandle>) {
    let Some(plan) = plan else {
        return (None, None);
    };

    let required_mtu = VethPlan::required_mtu(snaplen);
    let stop = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(GlobalCounters::new());
    let mut handles = Vec::new();
    let mut runtimes = Vec::new();
    let mut live = 0usize;

    for engine in &plan.engines {
        let state = Arc::new(EngineState::new(&engine.name, &engine.iface));
        match prepare_engine(engine, plan, required_mtu, snaplen) {
            Ok((fd, ifindex, mtu)) => {
                let (sender, receiver) = sync_channel(plan.queue_depth);
                let thread_state = Arc::clone(&state);
                let thread_stop = Arc::clone(&stop);
                let engine_name = engine.name.clone();
                let engine_iface = engine.iface.clone();
                let spawned = thread::Builder::new()
                    .name(format!("veth-{}", engine.name))
                    .spawn(move || {
                        engine_sender(
                            engine_name,
                            engine_iface,
                            ifindex,
                            fd,
                            receiver,
                            thread_state,
                            thread_stop,
                        );
                    });
                match spawned {
                    Ok(join) => {
                        live += 1;
                        println!(
                            "veth_start engine={} iface={} status=ok mtu={mtu} snaplen={snaplen} \
                             queue_depth={}",
                            engine.name, engine.iface, plan.queue_depth
                        );
                        handles.push(EngineHandle {
                            sender: Some(sender),
                            state: Arc::clone(&state),
                        });
                        runtimes.push(EngineRuntime {
                            state,
                            join: Some(join),
                        });
                    }
                    Err(error) => {
                        state.fail(format!(
                            "cannot start the veth sender thread: {error}; this engine path is \
                             disabled, capture continues"
                        ));
                        println!(
                            "veth_start engine={} iface={} status=failed mtu={mtu} snaplen={snaplen} \
                             queue_depth={}",
                            engine.name, engine.iface, plan.queue_depth
                        );
                        drop(sender);
                        handles.push(EngineHandle {
                            sender: None,
                            state: Arc::clone(&state),
                        });
                        runtimes.push(EngineRuntime { state, join: None });
                    }
                }
            }
            Err(message) => {
                state.fail(format!(
                    "{message}; this engine path is disabled, capture and the other engine keep \
                     running"
                ));
                println!(
                    "veth_start engine={} iface={} status=failed mtu=unknown snaplen={snaplen} \
                     queue_depth={}",
                    engine.name, engine.iface, plan.queue_depth
                );
                handles.push(EngineHandle {
                    sender: None,
                    state: Arc::clone(&state),
                });
                runtimes.push(EngineRuntime { state, join: None });
            }
        }
    }

    if live == 0 {
        eprintln!(
            "warning: no veth engine path could be started; capture continues but no frames are \
             delivered to an analysis engine (see the veth_start/veth_engine lines and the \
             process exit code)"
        );
    }

    let handle = VethHandle {
        engines: handles,
        filter: Arc::new(RwLock::new(plan.filter.clone())),
        archive: Arc::new(RwLock::new(plan.archive)),
        counters: Arc::clone(&counters),
        counter_state: Arc::new(Mutex::new(HashMap::new())),
    };
    let runtime = VethRuntime {
        engines: runtimes,
        counters,
        filter: plan.filter.clone(),
        archive: plan.archive,
        queue_depth: plan.queue_depth,
        stop,
        finished: false,
    };
    (Some(runtime), Some(handle))
}

/// Validates one engine path before its thread starts. Any error disables only
/// that engine path.
fn prepare_engine(
    engine: &EngineConfig,
    plan: &VethPlan,
    required_mtu: u32,
    snaplen: u32,
) -> Result<(OwnedFd, u32, u32), String> {
    let ifindex = net::ifindex(&engine.iface).ok_or_else(|| {
        format!(
            "veth interface {} does not exist; the container orchestrator/operator must create \
             the host end of the aggregate veth before capture",
            engine.iface
        )
    })?;

    let mtu = net::read_mtu(&engine.iface)
        .ok_or_else(|| format!("cannot read the MTU of veth {}", engine.iface))?;

    if mtu < required_mtu {
        let recommended = if snaplen >= 9000 { 9000 } else { required_mtu };
        let hint = if snaplen >= 9000 {
            format!(
                "for 9000-byte jumbo frames set `ip link set dev {} mtu 9000`",
                engine.iface
            )
        } else {
            format!("set `ip link set dev {} mtu {recommended}`", engine.iface)
        };
        let message = format!(
            "veth {} MTU {} cannot carry snaplen {} (needs at least {} for Ethernet + QinQ \
             overhead; {hint}); refusing this engine path",
            engine.iface, mtu, snaplen, required_mtu
        );
        if plan.mtu_check {
            return Err(message);
        }
        eprintln!(
            "warning: [veth] mtu_check is off, so the engine path continues with recommended \
             MTU {recommended}, but frames larger than the veth MTU will be counted as \
             mtu_errors: {message}"
        );
    }

    if let Ok(flags) = net::read_flags(&engine.iface) {
        if flags & libc::IFF_UP as libc::c_short == 0 {
            eprintln!(
                "warning: veth {} is administratively down; frames will be counted as \
                 send_errors until the orchestrator brings it up",
                engine.iface
            );
        }
    }

    let offload = net::query_vlan_offload(&engine.iface);
    if offload
        .tx_vlan_offload
        .as_deref()
        .is_some_and(|value| value.starts_with("on"))
        || offload
            .rx_vlan_offload
            .as_deref()
            .is_some_and(|value| value.starts_with("on"))
    {
        eprintln!(
            "warning: VLAN offload is on for veth {}; VLAN tags may not reach the engine exactly \
             as captured (the CI check records the observed state)",
            engine.iface
        );
    }

    let fd = open_packet_socket(ifindex).map_err(|error| {
        format!(
            "cannot open an AF_PACKET socket on {}: {error}",
            engine.iface
        )
    })?;
    Ok((fd, ifindex, mtu))
}

fn open_packet_socket(ifindex: u32) -> io::Result<OwnedFd> {
    let protocol = i32::from((libc::ETH_P_ALL as u16).to_be());
    let raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            protocol,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a fresh, valid file descriptor owned by this function.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let send_buffer: libc::c_int = 4 * 1024 * 1024;
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &send_buffer as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        eprintln!(
            "warning: cannot raise SO_SNDBUF on the veth AF_PACKET socket: {}",
            io::Error::last_os_error()
        );
    }

    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
    address.sll_ifindex = ifindex as libc::c_int;

    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &address as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(fd)
}

enum SendStatus {
    Sent,
    Dropped,
    Fatal,
}

fn engine_sender(
    name: String,
    iface: String,
    ifindex: u32,
    fd: OwnedFd,
    receiver: Receiver<Frame>,
    state: Arc<EngineState>,
    stop: Arc<AtomicBool>,
) {
    let raw = fd.as_raw_fd();
    let mut warned = false;
    let mut fatal = false;

    loop {
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(frame) => {
                if fatal {
                    // A fatal send disables the path, but the channel may still
                    // contain frames that were accepted before `failed` became
                    // visible. Consume them and account them explicitly; never
                    // leave a queued frame uncounted.
                    state.shutdown_queue_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
                match transmit(raw, ifindex, &frame, &state, &mut warned) {
                    SendStatus::Sent | SendStatus::Dropped => {}
                    SendStatus::Fatal => {
                        // Keep draining until the producers drop their senders
                        // (or shutdown stops the process). `ingest` stops
                        // enqueueing once `failed` is set, and a frame that was
                        // already accepted here is counted above.
                        fatal = true;
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }

    if fatal {
        discard_queue(&receiver, &state);
        drop(fd);
        eprintln!("veth sender for {name} ({iface}) stopped after a fatal send error");
        return;
    }

    drain_queue(raw, ifindex, &receiver, &state, &mut warned);
    drop(fd);
    eprintln!("veth sender for {name} ({iface}) stopped");
}

fn drain_queue(
    fd: RawFd,
    ifindex: u32,
    receiver: &Receiver<Frame>,
    state: &EngineState,
    warned: &mut bool,
) {
    let deadline = Instant::now() + SHUTDOWN_DRAIN_BUDGET;
    loop {
        if Instant::now() >= deadline {
            break;
        }
        match receiver.try_recv() {
            Ok(frame) => match transmit(fd, ifindex, &frame, state, warned) {
                SendStatus::Sent | SendStatus::Dropped => {}
                SendStatus::Fatal => {
                    discard_queue(receiver, state);
                    return;
                }
            },
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => return,
        }
    }

    // The drain budget was exhausted: everything still queued is an explicit
    // shutdown loss, not a silent drop.
    discard_queue(receiver, state);
}

fn discard_queue(receiver: &Receiver<Frame>, state: &EngineState) {
    while receiver.try_recv().is_ok() {
        state.shutdown_queue_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

fn transmit(
    fd: RawFd,
    ifindex: u32,
    frame: &Frame,
    state: &EngineState,
    warned: &mut bool,
) -> SendStatus {
    let bytes: &[u8] = frame.bytes.as_ref();
    if bytes.len() < 14 {
        state.send_errors.fetch_add(1, Ordering::Relaxed);
        warn_once(
            warned,
            &state.iface,
            "captured frame is shorter than an Ethernet header and was not sent",
        );
        return SendStatus::Dropped;
    }

    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as u16;
    address.sll_protocol = u16::from_be_bytes([bytes[12], bytes[13]]).to_be();
    address.sll_ifindex = ifindex as libc::c_int;

    let mut attempts = 0u32;
    loop {
        let rc = unsafe {
            libc::sendto(
                fd,
                bytes.as_ptr().cast(),
                bytes.len(),
                libc::MSG_DONTWAIT,
                &address as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };

        if rc >= 0 {
            if rc as usize == bytes.len() {
                state.sent.fetch_add(1, Ordering::Relaxed);
                let now = sysinfo::monotonic_ns();
                state.record_latency(now.saturating_sub(frame.t0_ns));
                return SendStatus::Sent;
            }
            state.send_errors.fetch_add(1, Ordering::Relaxed);
            warn_once(
                warned,
                &state.iface,
                "kernel accepted only part of the frame (short write); counted as send_errors",
            );
            return SendStatus::Dropped;
        }

        let error = io::Error::last_os_error();
        let code = error.raw_os_error();

        if code == Some(libc::EINTR) {
            continue;
        }

        if code == Some(libc::EAGAIN)
            || code == Some(libc::EWOULDBLOCK)
            || code == Some(libc::ENOBUFS)
        {
            if attempts < SEND_RETRY_LIMIT {
                attempts += 1;
                let mut pollfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                unsafe {
                    libc::poll(&mut pollfd, 1, 1);
                }
                continue;
            }
            state.send_errors.fetch_add(1, Ordering::Relaxed);
            warn_once(
                warned,
                &state.iface,
                "veth send queue stayed full (backpressure); frames are counted as send_errors",
            );
            return SendStatus::Dropped;
        }

        if code == Some(libc::EMSGSIZE) {
            state.mtu_errors.fetch_add(1, Ordering::Relaxed);
            warn_once(
                warned,
                &state.iface,
                "frame is larger than the veth MTU (EMSGSIZE); counted as mtu_errors",
            );
            return SendStatus::Dropped;
        }

        if code == Some(libc::ENETDOWN) {
            // Transient link-down: keep the engine path enabled so it recovers
            // when the orchestrator brings the veth back. Every affected frame
            // is counted, never silently lost.
            state.send_errors.fetch_add(1, Ordering::Relaxed);
            warn_once(
                warned,
                &state.iface,
                "veth is down (ENETDOWN); frames are counted as send_errors and the path stays \
                 enabled until the interface recovers",
            );
            return SendStatus::Dropped;
        }

        if code == Some(libc::ENODEV) || code == Some(libc::ENXIO) {
            // The device is gone (removed or namespace teardown): the frame that
            // observed it is itself a failed send, so count it before disabling
            // the path. The per-engine conservation equation stays exact.
            state.send_errors.fetch_add(1, Ordering::Relaxed);
            state.fail(format!(
                "veth send failed ({error}); the interface may have been removed; disabling this \
                 engine path"
            ));
            return SendStatus::Fatal;
        }

        state.send_errors.fetch_add(1, Ordering::Relaxed);
        state.fail(format!(
            "veth send failed ({error}); disabling this engine path to avoid an endless error \
             loop"
        ));
        return SendStatus::Fatal;
    }
}

fn warn_once(warned: &mut bool, iface: &str, message: &str) {
    if !*warned {
        *warned = true;
        eprintln!("warning: veth {iface}: {message}");
    }
}
