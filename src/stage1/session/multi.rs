//! Multi-port capture (`[[capture]]` configuration).
//!
//! Each port is an independent capture session with its own eBPF object load,
//! ring buffer, pcapng/meta/stats files and counters. Ports run in separate
//! worker threads so one slow interface, failed attach or failing disk cannot
//! block the others.
//!
//! The process still enforces one aggregate budget:
//!
//! * the sum of the configured ring buffers is capped by the memory/engine
//!   derived budget (`limits::ring_budget_cap`) before any capture starts;
//! * resident memory is sampled against the configured memory hard limit;
//! * CPU is sampled against the two-core budget and stops all ports after
//!   three consecutive one-second samples above it;
//! * the shared free-space reserve is re-checked for every output filesystem.
//!
//! A per-port setup failure is reported and the remaining ports keep running;
//! the process exit code is non-zero so the failure stays visible.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::json;

use crate::capture::{
    install_signal_handlers, request_graceful_stop, request_resource_stop, require_root,
    resource_stop_kind, STOP_KIND_CPU, STOP_KIND_DISK, STOP_KIND_MEMORY, STOP_KIND_NONE,
};
use crate::error::{internal, io as io_error, usage, ProbeError};
use crate::stage1::cli::{CaptureArgs, ExplicitFlags};
use crate::stage1::config::FileConfig;
use crate::stage1::control::ControlChannel;
use crate::stage1::limits;
use crate::stage1::veth::{self, VethHandle, VethPlan};
use crate::stage1::RingBufferObject;

use super::{
    build_config, check_config_paths, check_interface, check_platform, ensure_output_directory,
    output_parent, print_check_ok, run_session, Config,
};

/// One validated capture port plus the eBPF object matching its ring size.
struct PlannedPort {
    config: Config,
    object: RingBufferObject,
}

/// One port that passed the pre-flight checks and will be started.
struct ReadyPort {
    config: Config,
    object: RingBufferObject,
    ifindex: u32,
    reserve_bytes: u64,
}

/// Filesystem context used by the aggregate resource monitor.
struct MonitorPort {
    iface: String,
    parent: PathBuf,
    reserve_bytes: u64,
}

/// Runs the multi-port capture path and returns the process exit code.
pub(super) fn run(
    args: &CaptureArgs,
    explicit: &ExplicitFlags,
    file: &FileConfig,
    objects: &[RingBufferObject],
    veth_plan: Option<&VethPlan>,
    mut control: Option<ControlChannel>,
) -> Result<i32, ProbeError> {
    let mut planned = plan(args, explicit, file, objects)?;
    let engine_count = veth_plan.map_or(0, |plan| plan.engines.len());
    let memory_limit_bytes = planned[0].config.memory_limit_bytes;
    let ring_budget_cap = limits::ring_budget_cap(
        memory_limit_bytes,
        engine_count,
        planned[0].config.ring_budget_override,
    );
    for port in &mut planned {
        port.config.engine_count = engine_count;
    }
    let ring_total = validate_ports(&planned, ring_budget_cap)?;
    // D-072: the reported ring budget is the smaller of the configured rings
    // and the memory/engine-derived cap. Over-budget layouts are rejected
    // above, never truncated.
    let ring_budget_bytes = ring_total.min(ring_budget_cap);
    for port in &mut planned {
        port.config.ring_budget_bytes = ring_budget_bytes;
    }
    let max_snaplen = planned
        .iter()
        .map(|port| port.config.snaplen)
        .max()
        .unwrap_or(0);
    let max_file_total = planned.iter().fold(0u64, |total, port| {
        total.saturating_add(port.config.max_file_size)
    });

    if args.check_config {
        for port in &planned {
            check_config_paths(&port.config)?;
            print_check_ok(&port.config, veth_plan);
        }
        println!(
            "config_ok ports={} mode=multi ring_buffer_bytes_total={ring_total} \
             memory_limit_bytes={memory_limit_bytes} engine_count={engine_count} \
             ring_budget_bytes={ring_budget_bytes} max_file_bytes_total={max_file_total}",
            planned.len()
        );
        return Ok(0);
    }

    require_root()?;
    check_platform()?;
    install_signal_handlers()?;

    let stats_interval = planned[0].config.stats_interval;
    let total_ports = planned.len();
    let start = Instant::now();
    let mut codes = Vec::new();
    let mut failed = 0usize;
    let mut ready = Vec::new();

    // Pre-flight each port independently: a missing interface or a filesystem
    // that is already below its reserve fails only that port.
    for port in planned {
        match prepare_port(&port.config) {
            Ok((ifindex, reserve_bytes)) => ready.push(ReadyPort {
                config: port.config,
                object: port.object,
                ifindex,
                reserve_bytes,
            }),
            Err(error) => {
                eprintln!(
                    "error: capture port {} ({}): {error}",
                    port.config.iface,
                    port.config.output.display()
                );
                codes.push(error.exit_code());
                failed += 1;
            }
        }
    }

    let started = ready.len();
    if let Some(channel) = control.as_mut() {
        if ready.is_empty() {
            channel.send(&json!({
                "event": "error",
                "code": "worker_unavailable",
                "message": "no capture port could be prepared; see the daemon log",
            }))?;
        } else {
            channel.send(&json!({
                "event": "ready",
                "pid": std::process::id(),
                "session_id": args.session_id,
                "multi_port": true,
                "ports": started,
            }))?;
        }
    }
    let monitor_ports: Vec<MonitorPort> = ready
        .iter()
        .map(|port| MonitorPort {
            iface: port.config.iface.clone(),
            parent: output_parent(&port.config.output).to_path_buf(),
            reserve_bytes: port.reserve_bytes,
        })
        .collect();

    let mut veth_runtime: Option<veth::VethRuntime> = None;
    let mut veth_handle: Option<VethHandle> = None;

    if !ready.is_empty() {
        // One aggregate veth per engine for the whole process, shared by every
        // port worker. A per-engine failure is isolated inside `veth::start`.
        let (runtime, handle) = veth::start(veth_plan, max_snaplen);
        veth_runtime = runtime;
        veth_handle = handle;

        let active = Arc::new(AtomicUsize::new(ready.len()));
        let (outcomes, monitor_panicked) = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for port in ready {
                let iface = port.config.iface.clone();
                let guard = ActiveGuard(Arc::clone(&active));
                let veth = veth_handle.clone();
                handles.push((
                    iface,
                    scope.spawn(move || {
                        let _guard = guard;
                        run_session(
                            &port.config,
                            &port.object,
                            port.ifindex,
                            port.reserve_bytes,
                            veth,
                            None,
                            None,
                            None,
                        )
                    }),
                ));
            }

            let monitor_active = Arc::clone(&active);
            let monitor_control = control.take();
            let monitor = scope.spawn(move || {
                resource_monitor(
                    monitor_active,
                    monitor_ports,
                    stats_interval,
                    memory_limit_bytes,
                    monitor_control,
                );
            });

            let mut results = Vec::new();
            for (iface, handle) in handles {
                let outcome = match handle.join() {
                    Ok(result) => result,
                    Err(_) => Err(internal(format!(
                        "capture worker for {iface} panicked; its files were finalised by the \
                         unwinding Drop handlers or left as a recoverable partial file"
                    ))),
                };
                results.push((iface, outcome));
            }
            let monitor_panicked = monitor.join().is_err();
            (results, monitor_panicked)
        });

        for (iface, outcome) in outcomes {
            match outcome {
                Ok(code) => {
                    if code != 0 {
                        failed += 1;
                    }
                    codes.push(code);
                }
                Err(error) => {
                    eprintln!("error: capture port {iface}: {error}");
                    codes.push(error.exit_code());
                    failed += 1;
                }
            }
        }
        if monitor_panicked {
            eprintln!(
                "error: the aggregate resource monitor panicked; per-port limits still applied, \
                 but CPU sampling stopped"
            );
            codes.push(6);
        }
    }

    // Every port worker has finished, so the queues are final. Drop the
    // process-wide handle first, then let the sender threads drain and stop.
    drop(veth_handle.take());
    let veth_report = veth_runtime.take().map(veth::VethRuntime::shutdown);
    let veth_failed = veth_report.as_ref().is_some_and(|report| report.failed());
    if let Some(report) = &veth_report {
        report.print();
        if veth_failed {
            codes.push(4);
        }
    }

    let exit_code = combine_exit_codes(&codes);
    println!(
        "capture_aggregate ports={total_ports} started={started} failed={failed} \
         veth_failed={} ring_buffer_bytes_total={ring_total} memory_limit_bytes={memory_limit_bytes} \
         engine_count={engine_count} ring_budget_bytes={ring_budget_bytes} \
         max_file_bytes_total={max_file_total} duration_seconds={} exit_code={exit_code}",
        u8::from(veth_failed),
        start.elapsed().as_secs()
    );
    Ok(exit_code)
}

/// Builds one [`Config`] per `[[capture]]` table.
///
/// The table is materialised as a synthetic single-port `FileConfig`, so the
/// multi-port and single-port modes share the same validation, CLI precedence
/// and defaults.
fn plan(
    args: &CaptureArgs,
    explicit: &ExplicitFlags,
    file: &FileConfig,
    objects: &[RingBufferObject],
) -> Result<Vec<PlannedPort>, ProbeError> {
    reject_ambiguous_inputs(explicit, file)?;

    let ports = file
        .capture
        .as_ref()
        .ok_or_else(|| internal("multi-port planner called without a capture array"))?;

    let mut planned = Vec::with_capacity(ports.len());
    for (index, port) in ports.iter().enumerate() {
        let synthetic = FileConfig {
            capture: None,
            veth: None,
            iface: Some(port.iface.clone()),
            output: Some(port.output.clone()),
            snaplen: port.snaplen.or(file.snaplen),
            filter: port.filter.clone(),
            duration: file.duration,
            max_file_size: file.max_file_size.clone(),
            reserve_size: file.reserve_size.clone(),
            ring_buffer: port
                .ring_buffer
                .clone()
                .or_else(|| file.ring_buffer.clone()),
            memory_limit_mib: file.memory_limit_mib,
            memory_limit_fraction: file.memory_limit_fraction,
            ring_budget_mib: file.ring_budget_mib,
            stats: port.stats,
            stats_path: port.stats_path.clone(),
            stats_interval: file.stats_interval,
        };

        let config = build_config(args, explicit, Some(&synthetic)).map_err(|error| {
            usage(format!(
                "capture port #{} ({}): {error}",
                index + 1,
                port.iface
            ))
        })?;
        let object = objects
            .iter()
            .find(|candidate| candidate.bytes == config.ring_buffer_bytes)
            .copied()
            .ok_or_else(|| {
                usage(format!(
                    "capture port #{} ({}): no eBPF object was built for a {} ring buffer; \
                     supported sizes are 64MB and 128MB",
                    index + 1,
                    port.iface,
                    limits::format_bytes(u64::from(config.ring_buffer_bytes))
                ))
            })?;
        planned.push(PlannedPort { config, object });
    }

    Ok(planned)
}

/// Rejects command-line options and top-level keys that would be ambiguous
/// when several ports are configured.
fn reject_ambiguous_inputs(explicit: &ExplicitFlags, file: &FileConfig) -> Result<(), ProbeError> {
    if explicit.iface || explicit.output {
        return Err(usage(
            "a [[capture]] config defines its ports in the file; --iface and --output are \
             ambiguous here, so set `iface`/`output` inside each [[capture]] table instead",
        ));
    }
    if explicit.filter || explicit.no_filter || explicit.stats_json || explicit.no_stats {
        return Err(usage(
            "--filter/--no-filter/--stats-json/--no-stats target a single stream and cannot be \
             combined with a multi-port [[capture]] config; set `filter`/`stats`/`stats_path` \
             per port in the file",
        ));
    }

    let mut ambiguous = Vec::new();
    if file.iface.is_some() {
        ambiguous.push("iface");
    }
    if file.output.is_some() {
        ambiguous.push("output");
    }
    if file.filter.is_some() {
        ambiguous.push("filter");
    }
    if file.stats.is_some() {
        ambiguous.push("stats");
    }
    if file.stats_path.is_some() {
        ambiguous.push("stats_path");
    }
    if !ambiguous.is_empty() {
        return Err(usage(format!(
            "config defines [[capture]] ports, so top-level {} must be set per port or removed; \
             only shared settings (duration, max_file_size, snaplen, reserve_size, ring_buffer, \
             stats_interval, no-promisc) apply to all ports",
            ambiguous.join("/")
        )));
    }
    Ok(())
}

/// Rejects duplicate interfaces, colliding output/meta/stats paths and an
/// aggregate ring buffer above the process memory budget.
fn validate_ports(planned: &[PlannedPort], ring_budget_bytes: u64) -> Result<u64, ProbeError> {
    let mut ifaces = HashSet::new();
    let mut artifacts: HashMap<PathBuf, (String, String)> = HashMap::new();
    let mut ring_total = 0u64;

    for port in planned {
        let config = &port.config;
        if !ifaces.insert(config.iface.clone()) {
            return Err(usage(format!(
                "interface {} is configured more than once; each capture port needs its own \
                 interface",
                config.iface
            )));
        }

        let mut paths: Vec<(PathBuf, &str)> = vec![
            (config.output.clone(), "pcapng"),
            (config.meta_path.clone(), "meta"),
        ];
        if let Some(stats) = &config.stats_json {
            paths.push((stats.clone(), "stats"));
        }
        for (path, label) in paths {
            let key = artifact_key(&path);
            if let Some((previous_iface, previous_label)) = artifacts.get(&key) {
                return Err(usage(format!(
                    "path conflict: port {} uses {label} path {} but port {} already uses it as \
                     {previous_label}; each port needs distinct pcapng/meta/stats paths",
                    config.iface,
                    path.display(),
                    previous_iface
                )));
            }
            artifacts.insert(key, (config.iface.clone(), label.to_string()));
        }

        ring_total = ring_total.saturating_add(u64::from(config.ring_buffer_bytes));
    }

    if ring_total > ring_budget_bytes {
        return Err(usage(format!(
            "the aggregate ring buffer across {} ports is {} but the memory/engine-derived \
             budget is {}; lower `ring_buffer` per port, raise `memory_limit_mib`/\
             `memory_limit_fraction`, or set a higher `ring_budget_mib` within the memory limit",
            planned.len(),
            limits::format_bytes(ring_total),
            limits::format_bytes(ring_budget_bytes)
        )));
    }

    Ok(ring_total)
}

/// Normalises a path to "canonical parent + file name" so two ports pointing at
/// the same file through a relative or symlinked directory are detected.
fn artifact_key(path: &Path) -> PathBuf {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let canonical_parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    match path.file_name() {
        Some(name) => canonical_parent.join(name),
        None => canonical_parent,
    }
}

/// Per-port runtime pre-flight: interface lookup, output directory and the
/// shared free-space reserve. Failures are isolated to this port.
fn prepare_port(config: &Config) -> Result<(u32, u64), ProbeError> {
    let ifindex = check_interface(&config.iface)?;
    ensure_output_directory(config)?;

    let parent = output_parent(&config.output);
    let space = limits::disk_space(parent)?;
    let reserve_bytes = config
        .reserve_size
        .unwrap_or_else(|| limits::default_reserve_bytes(space.total_bytes));
    if space.free_bytes < reserve_bytes {
        return Err(io_error(format!(
            "not enough free space on {}: {} available, but {} must stay free for the analysis \
             engine, frontend and system; free space, choose another output filesystem, or \
             lower --reserve-size",
            parent.display(),
            limits::format_bytes(space.free_bytes),
            limits::format_bytes(reserve_bytes)
        )));
    }
    Ok((ifindex, reserve_bytes))
}

/// Decrements the active-port counter on every exit path, including panics, so
/// the resource monitor cannot outlive the last capture worker.
struct ActiveGuard(Arc<AtomicUsize>);

impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Samples aggregate CPU, resident memory and free disk space while at least
/// one capture port is running.
///
/// Crossing a hard limit requests a process-wide stop; each port then finalises
/// with a non-zero exit code and `resource_limit` / `disk_full` metadata.
fn service_multi_control(channel: &mut ControlChannel) -> Result<(), ProbeError> {
    for message in channel.take_messages()? {
        let mut response = match message.get("op").and_then(serde_json::Value::as_str) {
            Some("stop") => {
                request_graceful_stop();
                json!({ "ok": true })
            }
            Some("reload") => {
                // Per-port hot reload is not implemented; the daemon treats
                // this as restart_required and keeps the running session.
                json!({
                    "ok": true,
                    "applied": Vec::<String>::new(),
                    "restart_required": ["multi_port"],
                })
            }
            other => json!({
                "ok": false,
                "code": "invalid_config",
                "message": format!(
                    "unsupported multi-port control op {other:?}; supported ops are `reload` \
                     and `stop`"
                ),
            }),
        };
        if let Some(request_id) = message.get("request_id") {
            response["request_id"] = request_id.clone();
        }
        channel.send(&response)?;
        if message.get("op").and_then(serde_json::Value::as_str) == Some("stop") {
            break;
        }
    }
    Ok(())
}

fn resource_monitor(
    active: Arc<AtomicUsize>,
    ports: Vec<MonitorPort>,
    stats_interval: Duration,
    memory_limit_bytes: u64,
    mut control: Option<ControlChannel>,
) {
    let start = Instant::now();
    let mut last_sample = Instant::now();
    let mut last_print = Instant::now();
    let mut last_cpu = read_process_cpu_seconds();
    let mut cpu_over_samples = 0u32;

    while active.load(Ordering::SeqCst) > 0 {
        if let Some(channel) = control.as_mut() {
            let mut pollfd = libc::pollfd {
                fd: channel.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut pollfd, 1, 250) };
            if rc > 0 {
                if let Err(error) = service_multi_control(channel) {
                    eprintln!("warning: multi-port control channel: {error}; stopping safely");
                    request_graceful_stop();
                    control = None;
                }
            } else if rc < 0 {
                let error = std::io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::EINTR) {
                    eprintln!("warning: multi-port control poll failed: {error}");
                }
            }
        } else {
            std::thread::sleep(Duration::from_millis(250));
        }
        let now = Instant::now();
        if now.duration_since(last_sample) < Duration::from_secs(1) {
            continue;
        }
        let elapsed = now.duration_since(last_sample).as_secs_f64();
        last_sample = now;

        if resource_stop_kind() == STOP_KIND_NONE {
            let cpu_cores = match (last_cpu, read_process_cpu_seconds()) {
                (Some(previous), Some(current)) if elapsed > 0.0 => {
                    last_cpu = Some(current);
                    (current - previous).max(0.0) / elapsed
                }
                _ => {
                    last_cpu = read_process_cpu_seconds();
                    0.0
                }
            };

            if cpu_cores > limits::CPU_BUDGET_CORES {
                cpu_over_samples = cpu_over_samples.saturating_add(1);
                eprintln!(
                    "warning: aggregate CPU {cpu_cores:.2} cores exceeds the {:.1}-core budget \
                     ({cpu_over_samples}/3 samples)",
                    limits::CPU_BUDGET_CORES
                );
                if cpu_over_samples >= 3 {
                    eprintln!(
                        "warning: aggregate CPU stayed above the hard limit; stopping all capture \
                         ports safely"
                    );
                    request_resource_stop(STOP_KIND_CPU);
                }
            } else {
                cpu_over_samples = 0;
                if cpu_cores > limits::CPU_BUDGET_CORES * 0.8 {
                    eprintln!(
                        "warning: aggregate CPU {cpu_cores:.2} cores is approaching the \
                         {:.1}-core hard limit",
                        limits::CPU_BUDGET_CORES
                    );
                }
            }

            if let Some(rss) = limits::read_rss_bytes() {
                if rss > memory_limit_bytes {
                    eprintln!(
                        "warning: aggregate resident memory {} exceeds the configured hard limit \
                         {}; stopping all capture ports safely with resource_limit",
                        limits::format_bytes(rss),
                        limits::format_bytes(memory_limit_bytes)
                    );
                    request_resource_stop(STOP_KIND_MEMORY);
                }
            }

            for port in &ports {
                match limits::disk_space(&port.parent) {
                    Ok(space) if space.free_bytes < port.reserve_bytes => {
                        eprintln!(
                            "warning: {} is below the free-space reserve on {} ({} available, {} \
                             reserved); stopping all capture ports safely",
                            port.iface,
                            port.parent.display(),
                            limits::format_bytes(space.free_bytes),
                            limits::format_bytes(port.reserve_bytes)
                        );
                        request_resource_stop(STOP_KIND_DISK);
                        break;
                    }
                    Ok(_) => {}
                    Err(error) => eprintln!(
                        "warning: cannot read free space for {} ({}): {error}",
                        port.iface,
                        port.parent.display()
                    ),
                }
            }
        }

        if now.duration_since(last_print) >= stats_interval {
            last_print = now;
            let rss = limits::read_rss_bytes()
                .map(|bytes| bytes.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let cpu = read_process_cpu_seconds()
                .map(|seconds| {
                    let elapsed = start.elapsed().as_secs_f64();
                    if elapsed > 0.0 {
                        format!("{:.3}", seconds / elapsed)
                    } else {
                        "unknown".to_string()
                    }
                })
                .unwrap_or_else(|| "unknown".to_string());
            let mut min_free: Option<u64> = None;
            for port in &ports {
                if let Ok(space) = limits::disk_space(&port.parent) {
                    let candidate = space.free_bytes;
                    min_free = Some(match min_free {
                        Some(current) => current.min(candidate),
                        None => candidate,
                    });
                }
            }
            let disk_free = min_free
                .map(|bytes| bytes.to_string())
                .unwrap_or_else(|| "unknown".to_string());
            let disk_reserve = ports
                .iter()
                .map(|port| port.reserve_bytes)
                .max()
                .unwrap_or(0);
            println!(
                "resource elapsed_seconds={} ports={} rss_bytes={rss} cpu_cores_average={cpu} \
                 disk_free_bytes_min={disk_free} disk_reserve_bytes_max={disk_reserve}",
                start.elapsed().as_secs(),
                ports.len()
            );
        }
    }
}

/// Total CPU seconds consumed by this process (`utime + stime`).
fn read_process_cpu_seconds() -> Option<f64> {
    let stat = std::fs::read_to_string("/proc/self/stat").ok()?;
    // `comm` may contain spaces and parentheses; everything after the final
    // ')' is the fixed-shape remainder of the stat line.
    let after_comm = &stat[stat.rfind(')')? + 1..];
    let fields: Vec<&str> = after_comm.split_whitespace().collect();
    // Field 3 (state) is index 0; utime is field 14 (index 11), stime 15 (12).
    let utime: u64 = fields.get(11)?.parse().ok()?;
    let stime: u64 = fields.get(12)?.parse().ok()?;
    let ticks = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if ticks <= 0 {
        return None;
    }
    Some(utime.saturating_add(stime) as f64 / ticks as f64)
}

/// Aggregated process exit code.
///
/// The worst class wins so one failed port cannot be hidden by the others:
/// internal (6), I/O/resource (5), permission (3), interface (4), usage (2).
fn combine_exit_codes(codes: &[i32]) -> i32 {
    for candidate in [6, 5, 3, 4, 2] {
        if codes.contains(&candidate) {
            return candidate;
        }
    }
    0
}
