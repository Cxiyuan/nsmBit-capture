//! `nsmbit capture` session orchestration.
//!
//! Ordering is deliberate:
//!
//! 1. validate arguments before touching the system;
//! 2. check privileges, interface, kernel and disk reserve;
//! 3. enable promisc, attach XDP, create the pcapng temporary file;
//! 4. write the running `.meta.json` and the `start` event;
//! 5. capture until duration/file-size/signal/disk-full/memory limit;
//! 6. finalise in the safe order: pcapng first (never lose captured data),
//!    then detach XDP and account for the ring backlog and kernel drops,
//!    restore promisc, write `stop`/`error` events, and the final metadata
//!    last, so a failed event write is reflected in `exit_reason` instead of
//!    leaving stale `signal` in `.meta.json`.
//!
//! Setup failures unwind everything already acquired and never publish a
//! half-written pcapng: the writer keeps a 0600 temporary sibling until the
//! capture finishes cleanly.

use std::cell::{Cell, RefCell};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use serde_json::{json, Value};

use super::cli::{CaptureArgs, ExplicitFlags};
use super::config::{self, FileConfig};
use super::control::ControlChannel;
use super::filter::PacketFilter;
use super::hot::{self, Baseline, HotState};
use super::ids::new_session_id;
use super::journal::StatsJournal;
use super::limits;
use super::meta::{CaptureStats, SessionInfo};
use super::veth::{self, VethHandle, VethPlan};
use super::RingBufferObject;
use crate::backend::aya_backend::AyaBackend;
use crate::capture::{
    check_interface, check_kernel, install_signal_handlers, monotonic_timestamp_ns,
    request_graceful_stop, require_root, resource_stop_kind, set_parent_death_signal,
    stop_requested, wall_clock_offset_ns, POLL_SLICE, STOP_KIND_CPU, STOP_KIND_DISK,
    STOP_KIND_MEMORY,
};
use crate::error::{interface, internal, io as io_error, permission, usage, ProbeError};
use crate::model::{
    parse_record, Mode, XdpFilterConfig, DEFAULT_SNAPLEN, MAX_SNAPLEN, MIN_SNAPLEN,
    RECORD_FLAG_MATCH, STAGE1_RING_BUFFER_BYTES,
};
use crate::net::{self, PromiscGuard};
use crate::pcapng::PcapNgWriter;
use crate::sysinfo;

mod multi;

#[derive(Debug, Clone)]
struct Config {
    iface: String,
    output: PathBuf,
    meta_path: PathBuf,
    stats_json: Option<PathBuf>,
    duration: Duration,
    max_file_size: u64,
    snaplen: u32,
    filter: Option<PacketFilter>,
    ring_buffer_bytes: u32,
    memory_limit_bytes: u64,
    memory_limit_source: &'static str,
    ring_budget_override: Option<u64>,
    /// Number of engine queues (veth delivery paths) known for this run.
    engine_count: usize,
    /// Aggregate multi-port ring budget cap (memory/engines/override based).
    ring_budget_bytes: u64,
    reserve_size: Option<u64>,
    stats_interval: Duration,
    set_promisc: bool,
    /// Session identifier written to `.meta.json`/`.stats.jsonl`. The
    /// foreground CLI generates a random UUID; `nsm-capd` passes the identifier
    /// that is also part of the session file names.
    session_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExitReason {
    Signal,
    Duration,
    FileSize,
    DiskFull,
    /// Configured memory or CPU budget crossed; capture stops safely.
    ResourceLimit,
    Error,
}

/// How the capture loop ended.
///
/// `WriteFailed` is deliberately distinct from a generic error: a runtime
/// pcapng write failure must keep the temporary file as a recoverable
/// `.partial` and must not rename a potentially truncated file to the
/// requested output path.
enum LoopEnd {
    Stopped(ExitReason),
    WriteFailed(ProbeError),
}

impl ExitReason {
    fn as_str(self) -> &'static str {
        match self {
            Self::Signal => "signal",
            Self::Duration => "duration",
            Self::FileSize => "file_size",
            Self::DiskFull => "disk_full",
            Self::ResourceLimit => "resource_limit",
            Self::Error => "error",
        }
    }
}

/// Runs the stage-1 capture command and returns the process exit code.
///
/// Errors returned here are setup/validation failures; they are mapped to the
/// exit-code contract by the binary. Once the capture loop has started, the
/// session always finalises its files and returns a code instead of an `Err`.
pub fn run(
    args: CaptureArgs,
    explicit: &ExplicitFlags,
    objects: &[RingBufferObject],
) -> Result<i32, ProbeError> {
    let mut control = match args.control_fd {
        Some(fd) => Some(ControlChannel::from_raw_fd(fd)?),
        None => None,
    };
    let result = run_inner(args, explicit, objects, &mut control);
    if let (Some(channel), Err(error)) = (control.as_mut(), &result) {
        let _ = channel.send(&json!({
            "event": "error",
            "code": control_error_code(error),
            "message": error.to_string(),
        }));
    }
    result
}

/// Maps a setup error to the control-protocol error code the daemon exposes.
fn control_error_code(error: &ProbeError) -> &'static str {
    match error {
        ProbeError::Usage(_) => "invalid_config",
        ProbeError::Permission(_) | ProbeError::Interface(_) | ProbeError::Io(_) => {
            "worker_unavailable"
        }
        ProbeError::Internal(_) => "internal",
    }
}

fn run_inner(
    args: CaptureArgs,
    explicit: &ExplicitFlags,
    objects: &[RingBufferObject],
    control: &mut Option<ControlChannel>,
) -> Result<i32, ProbeError> {
    if control.is_some() || args.daemon_session {
        set_parent_death_signal()?;
    }

    let file = match &args.config {
        Some(path) => Some(config::load(path)?),
        None => None,
    };

    // Stage-4 veth delivery is config-file only. A legacy --filter on the same
    // process would compete with the symmetric veth filter, so the combination
    // is rejected before any capture starts.
    let veth_plan = veth::VethPlan::from_file(file.as_ref())?;
    if veth_plan.is_some() && (explicit.filter || args.filter.is_some()) {
        return Err(usage(
            "--filter cannot be combined with [veth]; configure [veth.symmetric] once, or set \
             `filter = \"all\"` under [veth] to deliver every frame",
        ));
    }

    // A `[[capture]]` array selects the multi-port path. Without it the
    // single-port command line, configuration semantics and file contract are
    // unchanged (screen/stats output only gained additive fields).
    if let Some(config_file) = file.as_ref() {
        if let Some(ports) = config_file.capture.as_ref() {
            if ports.is_empty() {
                return Err(usage(
                    "config file has an empty `capture` array; define at least one [[capture]] \
                     port or remove the key to use single-port mode",
                ));
            }
            if control.is_some() {
                let control_owned = control.take();
                return multi::run(
                    &args,
                    explicit,
                    config_file,
                    objects,
                    veth_plan.as_ref(),
                    control_owned,
                );
            }
            return multi::run(
                &args,
                explicit,
                config_file,
                objects,
                veth_plan.as_ref(),
                None,
            );
        }
    }

    let mut config = build_config(&args, explicit, file.as_ref())?;
    let engine_count = veth_plan.as_ref().map_or(0, |plan| plan.engines.len());
    config.engine_count = engine_count;
    let ring_budget_cap = limits::ring_budget_cap(
        config.memory_limit_bytes,
        engine_count,
        config.ring_budget_override,
    );
    let ring_bytes = u64::from(config.ring_buffer_bytes);
    if ring_bytes > ring_budget_cap {
        return Err(usage(format!(
            "the ring buffer {} exceeds the memory/engine-derived budget {}; lower \
             `ring_buffer`, raise `memory_limit_mib`/`memory_limit_fraction`, or set a higher \
             `ring_budget_mib` within the memory limit",
            limits::format_bytes(ring_bytes),
            limits::format_bytes(ring_budget_cap)
        )));
    }
    config.ring_budget_bytes = ring_bytes.min(ring_budget_cap);

    // `--check-config` validates the effective configuration (file + command
    // line) without privileges, an interface lookup or XDP attach, and without
    // creating any capture artefact. See `config::ensure_writable_target`.
    if args.check_config {
        check_config_paths(&config)?;
        print_check_ok(&config, veth_plan.as_ref());
        return Ok(0);
    }

    let object = objects
        .iter()
        .find(|candidate| candidate.bytes == config.ring_buffer_bytes)
        .ok_or_else(|| {
            usage(format!(
                "no eBPF object was built for a {} ring buffer; supported sizes are 64MB and \
                 128MB",
                limits::format_bytes(u64::from(config.ring_buffer_bytes))
            ))
        })?;

    require_root()?;
    let ifindex = check_interface(&config.iface)?;
    check_platform()?;
    ensure_output_directory(&config)?;

    let parent = output_parent(&config.output);
    let space = limits::disk_space(parent)?;
    let reserve_bytes = config
        .reserve_size
        .unwrap_or_else(|| limits::default_reserve_bytes(space.total_bytes));
    if space.free_bytes < reserve_bytes {
        return Err(io_error(format!(
            "not enough free space on {}: {} available, but {} must stay free for the analysis \
             engine, frontend and system (20 GiB or 10% of the filesystem, whichever is larger); \
             free space, choose another --output filesystem, or lower --reserve-size",
            parent.display(),
            limits::format_bytes(space.free_bytes),
            limits::format_bytes(reserve_bytes)
        )));
    }

    install_signal_handlers()?;

    // The reload baseline is the effective configuration read from the same
    // file the daemon will hand to `reload` operations. Only a supervised
    // worker needs it; the foreground CLI keeps its stateless behaviour.
    let baseline = if control.is_some() {
        let file = file.as_ref().ok_or_else(|| {
            usage("nsm-capd starts workers with --config; a control channel requires a config file")
        })?;
        let effective = hot::Effective::from_file(file)?;
        Some(Baseline::from_effective(&effective, args.config.clone()))
    } else {
        None
    };

    // The veth plan is started once the process is allowed to touch the
    // network. A per-engine failure is isolated inside `veth::start`; capture
    // and the pcapng archive continue, and the exit code exposes the failure.
    let (veth_runtime, veth_handle) = veth::start(veth_plan.as_ref(), config.snaplen);
    let session_result = run_session(
        &config,
        object,
        ifindex,
        reserve_bytes,
        veth_handle,
        control.as_mut(),
        baseline.as_ref(),
        veth_plan.as_ref(),
    );
    let veth_report = veth_runtime.map(veth::VethRuntime::shutdown);
    if let Some(report) = &veth_report {
        report.print();
    }
    let mut code = session_result?;
    if veth_report.as_ref().is_some_and(|report| report.failed()) {
        code = worst_exit_code(code, 4);
    }
    Ok(code)
}

/// Resolves the effective single-port configuration: `--config` file values
/// first, then explicit command-line flags, then the documented defaults.
///
/// The multi-port planner calls this once per `[[capture]]` table with a
/// synthesized file view, so both modes share exactly the same validation and
/// command-line precedence rules.
fn build_config(
    args: &CaptureArgs,
    explicit: &ExplicitFlags,
    file: Option<&FileConfig>,
) -> Result<Config, ProbeError> {
    let iface = match (&args.iface, file.and_then(|file| file.iface.as_ref())) {
        (Some(iface), _) => iface.clone(),
        (None, Some(iface)) => iface.clone(),
        (None, None) => {
            return Err(usage(
                "no interface configured: pass --iface IFACE or set `iface` in the --config file",
            ));
        }
    };
    net::validate_iface_name(&iface)?;

    let output = match (&args.output, file.and_then(|file| file.output.as_ref())) {
        (Some(output), _) => output.clone(),
        (None, Some(output)) => output.clone(),
        (None, None) => {
            return Err(usage(
                "no output configured: pass --output PATH or set `output` in the --config file",
            ));
        }
    };

    let duration = if explicit.duration {
        args.duration
    } else {
        file.and_then(|file| file.duration)
            .unwrap_or(limits::DEFAULT_DURATION_SECONDS)
    };
    if !(1..=limits::MAX_DURATION_SECONDS).contains(&duration) {
        return Err(usage(format!(
            "capture duration must be between 1 and {} seconds (config key `duration` or \
             --duration), got {duration}",
            limits::MAX_DURATION_SECONDS
        )));
    }

    let max_file_size = if explicit.max_file_size {
        args.max_file_size
    } else {
        match file.and_then(|file| file.max_file_size.as_ref()) {
            Some(value) => config::max_file_size(value)?,
            None => limits::MAX_FILE_SIZE_BYTES_DEFAULT,
        }
    };

    let snaplen = if explicit.snaplen {
        args.snaplen
    } else {
        file.and_then(|file| file.snaplen)
            .unwrap_or(DEFAULT_SNAPLEN)
    };
    if !(MIN_SNAPLEN..=MAX_SNAPLEN).contains(&snaplen) {
        return Err(usage(format!(
            "snaplen must be between {MIN_SNAPLEN} and {MAX_SNAPLEN} (config key `snaplen` or \
             --snaplen)"
        )));
    }

    // Both sources are already range-checked: the flag parser and
    // `config::ring_buffer` accept only the compiled 64/128 MiB capacities.
    let ring_buffer_bytes = if explicit.ring_buffer {
        args.ring_buffer
    } else {
        match file.and_then(|file| file.ring_buffer.as_ref()) {
            Some(value) => config::ring_buffer(value)?,
            None => STAGE1_RING_BUFFER_BYTES,
        }
    };

    let reserve_size = if explicit.reserve_size {
        args.reserve_size
    } else {
        match file.and_then(|file| file.reserve_size.as_ref()) {
            Some(value) => Some(config::reserve_size(value)?),
            None => None,
        }
    };

    // CLI memory options, when present, replace the file's pair as a set so a
    // CLI MiB value never silently combines with a file fraction.
    let cli_memory = args.memory_limit_mib.is_some() || args.memory_limit_fraction.is_some();
    let (memory_mib, memory_fraction) = if cli_memory {
        (args.memory_limit_mib, args.memory_limit_fraction)
    } else {
        (
            file.and_then(|file| file.memory_limit_mib),
            file.and_then(|file| file.memory_limit_fraction),
        )
    };
    let memory_limit = limits::resolve_memory_limit(memory_mib, memory_fraction)?;
    let ring_budget_override = limits::resolve_ring_budget_override(
        args.ring_budget_mib
            .or_else(|| file.and_then(|file| file.ring_budget_mib)),
        memory_limit.bytes,
    )?;

    let stats_interval = if explicit.stats_interval {
        args.stats_interval
    } else {
        file.and_then(|file| file.stats_interval)
            .unwrap_or(limits::STATS_INTERVAL_SECONDS_DEFAULT)
    };
    if !(1..=limits::STATS_INTERVAL_SECONDS_MAX).contains(&stats_interval) {
        return Err(usage(format!(
            "stats interval must be between 1 and {} seconds (config key `stats_interval` or \
             --stats-interval), got {stats_interval}",
            limits::STATS_INTERVAL_SECONDS_MAX
        )));
    }

    let session_id = args.session_id.clone().unwrap_or_else(new_session_id);
    if args.daemon_session && args.session_id.is_none() {
        return Err(usage(
            "--daemon-session requires --session-id; nsm-capd always passes both",
        ));
    }

    if output.file_name().is_none() {
        return Err(usage(
            "output must name a file, for example /var/tmp/mirror0.pcapng",
        ));
    }
    if output.is_dir() {
        return Err(usage(format!(
            "output {} is a directory; pass a pcapng file path",
            output.display()
        )));
    }

    let base_meta_path = SessionInfo::meta_path_for(&output);
    if base_meta_path == output {
        return Err(usage(
            "output must not already use the .meta.json suffix; choose a .pcapng path",
        ));
    }

    let (base_stats_enabled, base_stats) = resolve_stats(
        args,
        explicit,
        file,
        &output,
        &base_meta_path,
        args.daemon_session,
    )?;

    let (output, meta_path, stats_json) = if args.daemon_session {
        // Daemon sessions get a unique file set. The pcapng/meta names come
        // from the configured output; the stats journal is written directly to
        // the configured `stats_path` with the session suffix, or derived from
        // output when `stats = true` has no `stats_path`. No hard link is used,
        // so stats may live on a different filesystem.
        let named_output = hot::session_output_path(&output, &session_id);
        let meta_path = hot::session_meta_path(&output, &session_id);
        let stats_json = if base_stats_enabled {
            Some(hot::session_stats_path(
                base_stats.as_deref(),
                &output,
                &session_id,
            ))
        } else {
            None
        };
        (named_output, meta_path, stats_json)
    } else {
        (output, base_meta_path, base_stats)
    };

    let filter = resolve_filter(args, explicit, file)?;

    Ok(Config {
        iface,
        output,
        meta_path,
        stats_json,
        duration: Duration::from_secs(duration),
        max_file_size,
        snaplen,
        filter,
        ring_buffer_bytes,
        memory_limit_bytes: memory_limit.bytes,
        memory_limit_source: memory_limit.source,
        ring_budget_override,
        engine_count: 0,
        ring_budget_bytes: 0,
        reserve_size,
        stats_interval: Duration::from_secs(stats_interval),
        set_promisc: !args.no_promisc,
        session_id,
    })
}

/// Resolves the optional `.stats.jsonl` event stream.
///
/// Order: `--no-stats` (explicit disable), then an explicit `--stats-json`,
/// then the file's `stats`/`stats_path` pair. A `stats = false` with a
/// `stats_path`, or `stats = true` without a path, is a contradictory file and
/// is rejected instead of silently ignored.
fn resolve_stats(
    args: &CaptureArgs,
    explicit: &ExplicitFlags,
    file: Option<&FileConfig>,
    output: &Path,
    meta_path: &Path,
    allow_derived: bool,
) -> Result<(bool, Option<PathBuf>), ProbeError> {
    let (enabled, path) = if args.no_stats {
        (false, None)
    } else if explicit.stats_json {
        (true, args.stats_json.clone())
    } else {
        match file {
            None => (false, None),
            Some(file) => match (file.stats, &file.stats_path) {
                (Some(false), Some(_)) => {
                    return Err(usage(
                        "config sets `stats = false` but also sets `stats_path`; remove one of them",
                    ));
                }
                (Some(false), None) => (false, None),
                (Some(true), None) => {
                    if allow_derived {
                        // Daemon sessions derive foo.<id>.stats.jsonl from the
                        // output; the foreground CLI keeps its documented
                        // requirement to name stats_path explicitly.
                        (true, None)
                    } else {
                        return Err(usage(
                            "config sets `stats = true` but has no `stats_path`; add `stats_path` or \
                             set `stats = false`",
                        ));
                    }
                }
                (_, Some(path)) => (true, Some(path.clone())),
                (_, None) => (false, None),
            },
        }
    };

    if let Some(path) = &path {
        let stats_path = path.as_path();
        if stats_path == output || stats_path == meta_path {
            return Err(usage(
                "the stats path must differ from the output and from the derived .meta.json path",
            ));
        }
        let parent = output_parent(path);
        if !parent.is_dir() {
            return Err(usage(format!(
                "stats event directory {} does not exist; create it or choose another stats path",
                parent.display()
            )));
        }
    }

    Ok((enabled, path))
}

/// Resolves the userspace filter from `--no-filter`, `--filter` or the file.
fn resolve_filter(
    args: &CaptureArgs,
    explicit: &ExplicitFlags,
    file: Option<&FileConfig>,
) -> Result<Option<PacketFilter>, ProbeError> {
    if args.no_filter {
        return Ok(None);
    }
    if explicit.filter {
        return match &args.filter {
            Some(expression) => PacketFilter::parse(expression).map(Some),
            None => Ok(None),
        };
    }

    match file.and_then(|file| file.filter.as_deref()) {
        Some(expression) => PacketFilter::parse(expression)
            .map(Some)
            .map_err(|error| usage(format!("config key `filter`: {error}"))),
        None => Ok(None),
    }
}

/// Validates that the configured targets can be created, without creating
/// them. Used by `--check-config` only.
///
/// Runtime keeps the stage-1 behaviour for these paths: a directory sitting at
/// the meta/stats path is discovered by the writer (`EISDIR`) and exits 5 with
/// its normal error/cleanup path, not as a usage error.
fn check_config_paths(config: &Config) -> Result<(), ProbeError> {
    check_target(&config.output, "output")?;
    check_target(&config.meta_path, "meta")?;
    if let Some(path) = &config.stats_json {
        // The journal opens this exact path with O_NOFOLLOW and truncates it,
        // so symlinks and existing-but-unwritable files must fail here instead
        // of at capture start (issue #5).
        config::ensure_stats_target(path)?;
    }
    Ok(())
}

fn check_target(path: &Path, label: &str) -> Result<(), ProbeError> {
    if path.is_dir() {
        return Err(usage(format!(
            "{label} path {} is a directory; pass a file path",
            path.display()
        )));
    }
    config::ensure_writable_target(path, label)
}

fn print_check_ok(config: &Config, veth: Option<&VethPlan>) {
    let filter = config
        .filter
        .as_ref()
        .map(|filter| filter.to_string())
        .unwrap_or_else(|| "none".to_string());
    let stats_jsonl = config
        .stats_json
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "none".to_string());
    let reserve = config
        .reserve_size
        .map(|bytes| bytes.to_string())
        .unwrap_or_else(|| "auto".to_string());
    let veth = veth
        .map(VethPlan::describe)
        .unwrap_or_else(|| "off".to_string());
    println!(
        "config_ok iface={} output={} snaplen={} duration_seconds={} max_file_size={} \
         ring_buffer_bytes={} memory_limit_bytes={} memory_limit_source={} engine_count={} \
         ring_budget_bytes={} reserve_size={reserve} stats_jsonl={stats_jsonl} \
         stats_interval_seconds={} filter={filter} veth={veth} promisc={}",
        config.iface,
        config.output.display(),
        config.snaplen,
        config.duration.as_secs(),
        config.max_file_size,
        config.ring_buffer_bytes,
        config.memory_limit_bytes,
        config.memory_limit_source,
        config.engine_count,
        config.ring_budget_bytes,
        config.stats_interval.as_secs(),
        if config.set_promisc { "on" } else { "off" }
    );
}

/// Worst exit-code class between two codes, using the documented order
/// internal (6) > I/O/resource (5) > permission (3) > interface (4) > usage (2).
fn worst_exit_code(current: i32, extra: i32) -> i32 {
    for candidate in [6, 5, 3, 4, 2] {
        if current == candidate || extra == candidate {
            return candidate;
        }
    }
    0
}

fn check_platform() -> Result<(), ProbeError> {
    // check_kernel() rejects kernels older than 5.18 with an explicit message.
    check_kernel()?;
    if !Path::new("/sys/kernel/btf/vmlinux").exists() {
        eprintln!(
            "warning: /sys/kernel/btf/vmlinux is missing; loading eBPF may fail on kernels built \
             without CONFIG_DEBUG_INFO_BTF"
        );
    }
    Ok(())
}

fn output_parent(output: &Path) -> &Path {
    match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn ensure_output_directory(config: &Config) -> Result<(), ProbeError> {
    let parent = output_parent(&config.output);
    if !parent.is_dir() {
        return Err(usage(format!(
            "output directory {} does not exist; create it or choose another --output path",
            parent.display()
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_session(
    config: &Config,
    object: &RingBufferObject,
    ifindex: u32,
    reserve_bytes: u64,
    veth: Option<VethHandle>,
    mut control: Option<&mut ControlChannel>,
    baseline: Option<&Baseline>,
    veth_plan: Option<&VethPlan>,
) -> Result<i32, ProbeError> {
    let promisc_guard = if config.set_promisc {
        Some(PromiscGuard::enable(&config.iface)?)
    } else {
        None
    };
    let promisc_enabled = match net::read_promisc(&config.iface) {
        Ok(enabled) => enabled,
        Err(error) => {
            eprintln!(
                "warning: cannot read IFF_PROMISC state for {}: {error}",
                config.iface
            );
            config.set_promisc
        }
    };

    let mut backend = match AyaBackend::open_with_object(
        &config.iface,
        config.snaplen,
        object.object,
        config.ring_buffer_bytes,
        &veth
            .as_ref()
            .map(VethHandle::xdp_config)
            .unwrap_or_else(XdpFilterConfig::disabled),
    ) {
        Ok(backend) => backend,
        Err(error) => {
            drop(promisc_guard);
            return Err(explain_attach_failure(error, &config.iface));
        }
    };
    let mode = backend.mode();

    let mut writer = match PcapNgWriter::create(
        &config.output,
        &config.iface,
        config.snaplen,
        env!("CARGO_PKG_VERSION"),
    ) {
        Ok(writer) => writer,
        Err(error) => {
            abort_setup(None, &mut backend);
            return Err(error);
        }
    };

    let session_id = config.session_id.clone();
    let info = SessionInfo {
        output: config.output.clone(),
        meta_path: config.meta_path.clone(),
        stats_jsonl: config.stats_json.clone(),
        session_id: session_id.clone(),
        interface: config.iface.clone(),
        xdp_mode: mode,
        promisc: promisc_enabled,
        snaplen: config.snaplen,
        ring_buffer_bytes: backend.ring_buffer_bytes(),
        filter: config.filter.clone(),
    };

    let start_wall = SystemTime::now();
    let start = Instant::now();
    let mut stats = CaptureStats::default();
    let veth_start = veth.as_ref().map(VethHandle::snapshot);

    if let Err(error) =
        info.write_running_with_veth(&stats, start_wall, Duration::ZERO, veth_start.as_ref())
    {
        abort_setup(Some(writer), &mut backend);
        return Err(error);
    }

    let mut journal = match config
        .stats_json
        .as_ref()
        .map(|path| StatsJournal::create(path, &session_id))
        .transpose()
    {
        Ok(journal) => journal,
        Err(error) => {
            // `write_running` already published `status: "running"`; replace it
            // with a terminal state before unwinding so a polling engine never
            // sees a live session after this process has exited.
            publish_abort_meta(&info, &stats, start_wall, &error);
            abort_setup(Some(writer), &mut backend);
            return Err(error);
        }
    };

    let start_error = match journal.as_mut() {
        Some(journal) => journal
            .start(
                &config.iface,
                mode.as_str(),
                config.snaplen,
                config.filter.as_ref(),
            )
            .err(),
        None => None,
    };
    if let Some(error) = start_error {
        // Close the journal before removing its file.
        drop(journal);
        if let Some(path) = &config.stats_json {
            let _ = std::fs::remove_file(path);
        }
        // Same rule as above: a running marker must not survive the exit.
        publish_abort_meta(&info, &stats, start_wall, &error);
        abort_setup(Some(writer), &mut backend);
        return Err(error);
    }

    let start_drops = match backend.drops() {
        Ok(drops) => drops.to_string(),
        Err(error) => {
            eprintln!("warning: cannot read XDP drop counters at startup: {error}");
            "unknown".to_string()
        }
    };
    print_startup(config, ifindex, mode, promisc_enabled, &start_drops);
    warn_environment(config, mode);

    let mut hot = HotState::new(
        config.filter.clone(),
        config.duration,
        config.max_file_size,
        reserve_bytes,
        config.stats_interval,
        veth_plan,
        veth.as_ref(),
    );

    if let Some(channel) = control.as_deref_mut() {
        let ready = json!({
            "event": "ready",
            "pid": std::process::id(),
            "session_id": config.session_id,
            "interface": config.iface,
            "output": config.output.display().to_string(),
            "meta": config.meta_path.display().to_string(),
            "stats_jsonl": config
                .stats_json
                .as_ref()
                .map(|path| path.display().to_string()),
        });
        if let Err(error) = channel.send(&ready) {
            publish_abort_meta(&info, &stats, start_wall, &error);
            abort_setup(Some(writer), &mut backend);
            return Err(error);
        }
    }

    let loop_result = capture_loop(
        &mut backend,
        &mut writer,
        journal.as_mut(),
        config,
        &mut stats,
        start,
        &mut hot,
        control,
        baseline,
        veth.as_ref(),
    );

    Ok(finish_session(
        config,
        mode,
        &info,
        &mut backend,
        writer,
        journal,
        &mut stats,
        start_wall,
        loop_result,
        promisc_guard,
        veth.as_ref(),
        &hot,
    ))
}

#[allow(clippy::too_many_arguments)]
fn finish_session(
    config: &Config,
    mode: Mode,
    info: &SessionInfo,
    backend: &mut AyaBackend,
    writer: PcapNgWriter,
    mut journal: Option<StatsJournal>,
    stats: &mut CaptureStats,
    start_wall: SystemTime,
    loop_result: Result<LoopEnd, ProbeError>,
    promisc_guard: Option<PromiscGuard>,
    veth: Option<&VethHandle>,
    hot: &HotState,
) -> i32 {
    // The final metadata must describe the filter that was actually active
    // when capture ended, including a hot reload. The running marker keeps the
    // startup rule, which is correct for an engine that started reading it
    // earlier.
    let final_info = SessionInfo {
        filter: hot.filter.clone(),
        ..(*info).clone()
    };
    let info = &final_info;

    let mut failures: Vec<ProbeError> = Vec::new();
    let (mut reason, writer) = match loop_result {
        Ok(LoopEnd::Stopped(reason)) => (reason, Some(writer)),
        Ok(LoopEnd::WriteFailed(error)) => {
            // A runtime pcapng write failure (for example ENOSPC) leaves the
            // file potentially ending in a truncated block. Keep it under its
            // `.partial` name for recovery and never publish it under the
            // requested output name.
            let original = error.to_string();
            let (partial_path, flush_failure) = writer.preserve_partial();
            let mut message = format!(
                "{original}; pcapng write failed at runtime, so the captured data was kept in the \
                 partial file {} for recovery and was not published as {}",
                partial_path.display(),
                config.output.display()
            );
            if let Some(flush_error) = flush_failure {
                message.push_str(&format!("; additionally: {flush_error}"));
            }
            eprintln!("warning: {message}");
            failures.push(rewrap_error(error, message));
            (ExitReason::Error, None)
        }
        Err(error) => {
            failures.push(error);
            (ExitReason::Error, Some(writer))
        }
    };

    // Persist captured data first when no runtime write failure already
    // decided how to keep it. `finish()` never publishes a file whose flush,
    // sync or rename failed; it preserves the partial file instead.
    if let Some(writer) = writer {
        if let Err(error) = writer.finish() {
            failures.push(error);
            if reason != ExitReason::DiskFull {
                reason = ExitReason::Error;
            }
        }
    }

    // Stop the kernel producer, then count whatever the bounded drain could not
    // write before dropping the backend (issue #4). Detaching only stops new
    // copies; the pcapng bytes were already flushed above.
    let mut shutdown_drops = 0u64;
    let detached = match backend.finish() {
        Ok(()) => true,
        Err(error) => {
            failures.push(error);
            reason = ExitReason::Error;
            false
        }
    };
    if detached {
        // With the producer detached this loop terminates: the ring buffer
        // can no longer grow. Parse/filter the backlog so only records that
        // would have reached the pcapng file are counted as shutdown loss.
        // The veth copies of this backlog are not sent (the archive is already
        // finalised and the delivery threads are about to stop), but they are
        // classified and counted as `shutdown_skipped`, never silently lost.
        backend.drain_available(usize::MAX, &mut |data| {
            match parse_record(data) {
                None => stats.user_drops = stats.user_drops.saturating_add(1),
                Some(record) => {
                    if let Some(handle) = veth {
                        // XDP already counted every evaluated frame. A record
                        // still in the ring would have been written and (when
                        // matched) delivered; count the unflushed archive
                        // record and the per-engine delivery skip explicitly.
                        let matched = record.flags & RECORD_FLAG_MATCH != 0;
                        handle.note_shutdown_skipped(matched);
                        shutdown_drops = shutdown_drops.saturating_add(1);
                    } else if hot
                        .filter
                        .as_ref()
                        .is_none_or(|filter| filter.matches(record.payload))
                    {
                        shutdown_drops = shutdown_drops.saturating_add(1);
                    } else {
                        stats.filtered = stats.filtered.saturating_add(1);
                    }
                }
            }
            true
        });
    }
    if shutdown_drops > 0 {
        eprintln!(
            "warning: {shutdown_drops} records were still queued after the {STOP_DRAIN_BUDGET:?} \
             shutdown drain and could not be written to {}; counted as stats.shutdown_drops",
            config.output.display()
        );
    }

    // Read the kernel drop counters after detaching so overflow that happened
    // while the final buffers were being flushed is included in `drops`.
    let kernel_drops = match backend.drops() {
        Ok(drops) => drops,
        Err(error) => {
            failures.push(error);
            // A drop counter that cannot be read must not be reported as
            // "drops = user drops only": that would hide mirror loss.
            reason = ExitReason::Error;
            0
        }
    };
    stats.drops = kernel_drops.saturating_add(stats.user_drops);

    // Final XDP counter snapshot, after the producer was detached and the ring
    // backlog drained. `stats.filtered` keeps the pcapng meaning: frames the
    // archive excluded (only possible with archive_filter = "veth").
    if let Some(handle) = veth {
        match backend.capture_counters() {
            Ok(counters) => {
                handle.update_counters(&config.iface, counters);
                stats.filtered = handle.archive_filtered(&counters);
            }
            Err(error) => {
                // A counter that cannot be read must not be reported as zero:
                // the veth accounting would silently under-report.
                failures.push(error);
                reason = ExitReason::Error;
            }
        }
    }

    if let Some(guard) = promisc_guard {
        if let Err(error) = guard.restore() {
            failures.push(error);
            reason = ExitReason::Error;
        }
    }

    let end_wall = SystemTime::now();
    let duration_seconds = end_wall
        .duration_since(start_wall)
        .unwrap_or(Duration::ZERO)
        .as_secs();

    // Snapshot after the shutdown drain so `shutdown_skipped` is included.
    let veth_json = veth.map(VethHandle::snapshot);

    if let Some(journal) = journal.as_mut() {
        if reason == ExitReason::Error {
            if let Some(message) = failures.first().map(|error| error.to_string()) {
                if let Err(error) = journal.error(reason.as_str(), &message) {
                    // A failed event is a failed write: it must not be hidden
                    // or turned into a successful exit.
                    failures.push(error);
                    reason = ExitReason::Error;
                }
            }
        }
        if let Err(error) = journal.stop_with_veth(
            stats,
            duration_seconds,
            reason.as_str(),
            shutdown_drops,
            veth_json.as_ref(),
        ) {
            // The `stop` event is part of the contract; losing it is a write
            // failure, so the process must exit non-zero.
            failures.push(error);
            reason = ExitReason::Error;
        }
    }

    // Final metadata is written after the journal: if `journal.stop` failed,
    // the exit reason has already been upgraded to `error` and the meta file
    // must not keep claiming `exit_reason: "signal"` for a failed shutdown
    // (issue #9 P3-1).
    let primary_error = failures.first().map(|error| error.to_string());
    if let Err(error) = info.write_final_with_veth(
        stats,
        start_wall,
        end_wall,
        reason.as_str(),
        primary_error.as_deref(),
        shutdown_drops,
        veth_json.as_ref(),
    ) {
        // The running marker must not outlive the process.
        discard_stale_running_meta(info);
        failures.push(error);
        reason = ExitReason::Error;
    }

    for failure in &failures {
        eprintln!("error: {failure}");
    }
    print_summary(
        config,
        stats,
        mode,
        reason,
        kernel_drops,
        shutdown_drops,
        duration_seconds,
    );

    exit_code_for(reason, &failures)
}

fn rewrap_error(error: ProbeError, message: String) -> ProbeError {
    match error {
        ProbeError::Usage(_) => usage(message),
        ProbeError::Permission(_) => permission(message),
        ProbeError::Interface(_) => interface(message),
        ProbeError::Io(_) => io_error(message),
        ProbeError::Internal(_) => internal(message),
    }
}

fn exit_code_for(reason: ExitReason, failures: &[ProbeError]) -> i32 {
    match reason {
        ExitReason::Signal | ExitReason::Duration | ExitReason::FileSize => 0,
        ExitReason::DiskFull | ExitReason::ResourceLimit => 5,
        ExitReason::Error => failures
            .iter()
            .map(ProbeError::exit_code)
            .find(|code| *code != 0)
            .unwrap_or(6),
    }
}

/// Unwinds a partially built session: removes the pcapng temporary file and
/// detaches the XDP program. Promisc restoration is handled by `PromiscGuard`'s
/// `Drop` on the caller's early-return path.
fn abort_setup(writer: Option<PcapNgWriter>, backend: &mut AyaBackend) {
    if let Some(writer) = writer {
        writer.abort();
    }
    if let Err(error) = backend.finish() {
        eprintln!("warning: failed to detach XDP during setup cleanup: {error}");
    }
}

/// Replaces a `.meta.json` that already says `status: "running"` with a
/// terminal document before a session that failed after `write_running` exits.
///
/// Replacement with `status: "finished"` / `exit_reason: "error"` is attempted
/// first. If that write fails (for example because the disk is full), the stale
/// running marker is removed instead: either way a dead process must not leave
/// an engine believing the session is still capturing.
fn publish_abort_meta(
    info: &SessionInfo,
    stats: &CaptureStats,
    start_wall: SystemTime,
    error: &ProbeError,
) {
    let message = error.to_string();
    if let Err(meta_error) = info.write_final(
        stats,
        start_wall,
        SystemTime::now(),
        ExitReason::Error.as_str(),
        Some(&message),
    ) {
        eprintln!(
            "warning: cannot record final metadata for {}: {meta_error}",
            info.meta_path.display()
        );
        discard_stale_running_meta(info);
    }
}

/// Removes a `.meta.json` that still says `status: "running"` after the final
/// write failed. Leaving it in place would make the engine believe a dead
/// session is still capturing.
fn discard_stale_running_meta(info: &SessionInfo) {
    match std::fs::remove_file(&info.meta_path) {
        Ok(()) => eprintln!(
            "warning: removed the stale running metadata {}",
            info.meta_path.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => eprintln!(
            "warning: cannot remove stale running metadata {}: {error}",
            info.meta_path.display()
        ),
    }
}

fn explain_attach_failure(error: ProbeError, iface: &str) -> ProbeError {
    match error {
        ProbeError::Interface(message) if message.contains("already attached") => interface(format!(
            "an XDP program is already attached to {iface}, possibly left by an earlier nsmbit run \
             that was killed; inspect it with `ip link show dev {iface}` and detach a stale program \
             with `sudo ip link set dev {iface} xdp off`, then retry; details: {message}"
        )),
        other => other,
    }
}

/// Maximum records drained from the ring buffer before the capture loop
/// re-checks SIGINT/SIGTERM, `--duration`, disk/memory health and stats.
///
/// Before this bound existed, `poll()` drained the ring buffer until it was
/// empty. Under sustained load it never emptied, so the control-plane checks
/// only ran after the flood stopped (issue #10, audit P2-4). A bounded batch
/// keeps signal and duration response time independent of traffic volume; the
/// callback itself must not return `false` here because that would discard the
/// in-flight record instead of resuming it in the next batch.
const CONTROL_CHECK_RECORDS: usize = 256;

/// Time budget for draining records that were already queued when a stop was
/// requested. This preserves the stage-1 guarantee that a signal/shutdown does
/// not ignore the ring backlog, while still bounding shutdown latency under
/// sustained traffic (issue #10).
///
/// The budget is not a silent discard: `finish_session` detaches the producer
/// and counts every record that is still queued afterwards as
/// `stats.shutdown_drops` (issue #4).
const STOP_DRAIN_BUDGET: Duration = Duration::from_millis(250);

/// Maps the process-wide stop flag to an exit reason.
///
/// A plain SIGINT/SIGTERM keeps the historical `signal` reason. When the
/// multi-port resource monitor had to stop the process, its reason wins so the
/// metadata and exit code expose the breach instead of claiming an operator
/// signal.
fn global_stop_reason() -> Option<ExitReason> {
    if !stop_requested() {
        return None;
    }
    Some(match resource_stop_kind() {
        STOP_KIND_DISK => ExitReason::DiskFull,
        STOP_KIND_MEMORY | STOP_KIND_CPU => ExitReason::ResourceLimit,
        _ => ExitReason::Signal,
    })
}

#[allow(clippy::too_many_arguments)]
fn capture_loop(
    backend: &mut AyaBackend,
    writer: &mut PcapNgWriter,
    mut journal: Option<&mut StatsJournal>,
    config: &Config,
    stats: &mut CaptureStats,
    start: Instant,
    hot: &mut HotState,
    mut control: Option<&mut ControlChannel>,
    baseline: Option<&Baseline>,
    veth: Option<&VethHandle>,
) -> Result<LoopEnd, ProbeError> {
    let offset_ns = wall_clock_offset_ns();
    let mut last_timestamp_ns = i64::MIN;
    let mut last_health_check = Instant::now();
    let mut last_stats = Instant::now();
    // `file_limit_reached` and `write_error` are set inside the record
    // callback. They live in cells so the loop can also read them for the
    // bounded shutdown drain while the callback's mutable borrow of the writer
    // and counters is still live.
    let file_limit_reached = Cell::new(false);
    let write_error: RefCell<Option<ProbeError>> = RefCell::new(None);

    loop {
        let mut stop_reason = None;
        let control_ready;
        // The callback mutably borrows the counters and writer. Ending its
        // scope before the loop reads them satisfies the borrow checker and
        // mirrors the stage-0 capture loop.
        {
            let mut callback = |data: &[u8]| -> bool {
                let Some(record) = parse_record(data) else {
                    stats.user_drops = stats.user_drops.saturating_add(1);
                    return true;
                };

                if let Some(handle) = veth {
                    // The XDP program already classified the frame and set the
                    // match bit; userspace only enqueues the engine copies. In
                    // `archive_filter = "veth"` mode XDP did not even copy
                    // non-matching frames; in "all" mode it did, with the match
                    // bit clear, so the pcapng keeps them and the engines do
                    // not.
                    let matched = record.flags & RECORD_FLAG_MATCH != 0;
                    handle.ingest(record.payload, record.ts_ns, record.orig_len, matched);
                } else if let Some(filter) = &hot.filter {
                    if !filter.matches(record.payload) {
                        stats.filtered = stats.filtered.saturating_add(1);
                        return true;
                    }
                }

                let captured_len = record.payload.len().min(config.snaplen as usize) as u32;
                let next_size = writer.next_packet_bytes(captured_len);
                if writer.written_bytes().saturating_add(next_size) > hot.max_file_size {
                    file_limit_reached.set(true);
                    return false;
                }

                // Timestamps must never go backwards in the output file, even
                // if records from different queues arrive slightly out of
                // order.
                let mut timestamp = monotonic_timestamp_ns(offset_ns, record.ts_ns);
                if timestamp < last_timestamp_ns {
                    timestamp = last_timestamp_ns;
                }
                let original_len = record.orig_len.max(captured_len);
                if let Err(error) = writer.write_packet(timestamp, original_len, record.payload) {
                    *write_error.borrow_mut() = Some(error);
                    return false;
                }

                last_timestamp_ns = timestamp;
                stats.packets = stats.packets.saturating_add(1);
                stats.bytes = stats.bytes.saturating_add(u64::from(captured_len));
                true
            };

            control_ready = backend.poll_batch_with_fd(
                POLL_SLICE,
                CONTROL_CHECK_RECORDS,
                control.as_deref().map(ControlChannel::raw_fd),
                &mut callback,
            )?;

            if write_error.borrow().is_none() && !file_limit_reached.get() {
                stop_reason = if let Some(reason) = global_stop_reason() {
                    Some(reason)
                } else if start.elapsed() >= hot.duration {
                    Some(ExitReason::Duration)
                } else {
                    None
                };
            }

            // A stop request must not throw away replicas that were already
            // queued: the stage-1 unbounded drain wrote them before it noticed
            // the signal. Keep draining for a short, bounded budget so a
            // SIGSTOP/flood backlog is still persisted, while sustained traffic
            // cannot delay shutdown indefinitely (issue #10).
            if stop_reason.is_some() {
                let deadline = Instant::now() + STOP_DRAIN_BUDGET;
                loop {
                    let processed = backend.drain_available(CONTROL_CHECK_RECORDS, &mut callback);
                    if processed == 0
                        || write_error.borrow().is_some()
                        || file_limit_reached.get()
                        || Instant::now() >= deadline
                    {
                        break;
                    }
                }
            }
        }

        if control_ready {
            if let Some(channel) = control.as_deref_mut() {
                service_control(channel, backend, hot, baseline, veth)?;
            }
            // A control `stop` sets the same process-wide flag as SIGTERM; the
            // normal finalisation path below handles it. Re-check here so the
            // stop does not wait for another poll timeout.
            if stop_reason.is_none() {
                stop_reason = global_stop_reason();
            }
        }

        if let Some(error) = write_error.take() {
            // A packet write failed at runtime (usually ENOSPC). The file may
            // end in a truncated block, so `finish_session` must keep it as a
            // `.partial` file instead of renaming it to the output path.
            return Ok(LoopEnd::WriteFailed(error));
        }
        if file_limit_reached.get() {
            return Ok(LoopEnd::Stopped(ExitReason::FileSize));
        }
        if let Some(reason) = stop_reason {
            return Ok(LoopEnd::Stopped(reason));
        }

        let now = Instant::now();
        if now.duration_since(last_health_check) >= Duration::from_secs(1) {
            last_health_check = now;

            let space = limits::disk_space(output_parent(&config.output))?;
            if space.free_bytes < hot.reserve_bytes {
                return Ok(LoopEnd::Stopped(ExitReason::DiskFull));
            }

            if let Some(rss) = limits::read_rss_bytes() {
                if rss > config.memory_limit_bytes {
                    eprintln!(
                        "warning: resident memory {} exceeds the configured hard limit {} \
                         ({}); stopping safely with resource_limit",
                        limits::format_bytes(rss),
                        limits::format_bytes(config.memory_limit_bytes),
                        config.memory_limit_source
                    );
                    return Ok(LoopEnd::Stopped(ExitReason::ResourceLimit));
                }
            }
        }

        if now.duration_since(last_stats) >= hot.stats_interval {
            last_stats = now;
            if let Some(handle) = veth {
                // XDP owns the filter counters; add only this interval's delta
                // so repeated reads never double count.
                let counters = backend.capture_counters()?;
                handle.update_counters(&config.iface, counters);
                stats.filtered = handle.archive_filtered(&counters);
            }
            let kernel_drops = backend.drops()?;
            stats.drops = kernel_drops.saturating_add(stats.user_drops);
            let elapsed_seconds = start.elapsed().as_secs();
            println!(
                "stats interface={} elapsed_seconds={elapsed_seconds} mode={} packets={} \
                 bytes={} drops={} kernel_drops={kernel_drops} user_drops={} filtered={}",
                config.iface,
                backend.mode().as_str(),
                stats.packets,
                stats.bytes,
                stats.drops,
                stats.user_drops,
                stats.filtered
            );
            if let Some(handle) = veth {
                println!("{}", handle.summary_line());
            }
            let veth_snapshot = veth.map(VethHandle::snapshot);
            if let Some(journal) = journal.as_deref_mut() {
                let result = if let Some(snapshot) = veth_snapshot.as_ref() {
                    journal.stats_with_veth(stats, elapsed_seconds, 0, Some(snapshot))
                } else {
                    journal.stats(stats, elapsed_seconds)
                };
                if let Err(error) = result {
                    if let Ok(space) = limits::disk_space(output_parent(&config.output)) {
                        if space.free_bytes < hot.reserve_bytes {
                            return Ok(LoopEnd::Stopped(ExitReason::DiskFull));
                        }
                    }
                    return Err(error);
                }
            }
        }
    }
}

/// Handles every control message queued by the daemon.
///
/// A malformed or unsupported request is answered with an error and never
/// interrupts capture. A broken channel is different: the daemon is gone, so
/// capture must stop and finalise instead of running unobserved.
fn service_control(
    channel: &mut ControlChannel,
    backend: &mut AyaBackend,
    hot: &mut HotState,
    baseline: Option<&Baseline>,
    veth: Option<&VethHandle>,
) -> Result<(), ProbeError> {
    for message in channel.take_messages()? {
        match message.get("op").and_then(Value::as_str) {
            Some("stop") => {
                control_send(channel, &message, json!({ "ok": true }))?;
                request_graceful_stop();
                break;
            }
            Some("reload") => {
                handle_reload(channel, &message, backend, hot, baseline, veth)?;
            }
            other => {
                control_send(
                    channel,
                    &message,
                    json!({
                        "ok": false,
                        "code": "invalid_config",
                        "message": format!(
                            "unsupported control op {other:?}; supported ops are `reload` and `stop`"
                        ),
                    }),
                )?;
            }
        }
    }
    Ok(())
}

/// Echoes the daemon request id so a timed-out request's late response can be
/// discarded by the next RPC instead of being mistaken for its answer.
fn control_send(
    channel: &mut ControlChannel,
    request: &Value,
    mut response: Value,
) -> Result<(), ProbeError> {
    if let Some(request_id) = request.get("request_id") {
        response["request_id"] = request_id.clone();
    }
    channel.send(&response)
}

fn reload_deadline_expired(message: &Value) -> bool {
    message
        .get("deadline_ms")
        .and_then(Value::as_u64)
        .is_some_and(|deadline| crate::stage1::control::unix_millis() > deadline)
}

fn handle_reload(
    channel: &mut ControlChannel,
    message: &Value,
    backend: &mut AyaBackend,
    hot: &mut HotState,
    baseline: Option<&Baseline>,
    veth: Option<&VethHandle>,
) -> Result<(), ProbeError> {
    if reload_deadline_expired(message) {
        return control_send(
            channel,
            message,
            json!({
                "ok": false,
                "code": "deadline_exceeded",
                "message": "the API request already timed out; the configuration was not applied",
            }),
        );
    }
    let Some(baseline) = baseline else {
        return control_send(
            channel,
            message,
            json!({
                "ok": false,
                "code": "internal",
                "message": "this worker was not started by nsm-capd and has no reload baseline",
            }),
        );
    };

    let text = match message.get("config").and_then(Value::as_str) {
        Some(text) => text.to_string(),
        None => match baseline.config_path.as_ref() {
            Some(path) => match std::fs::read_to_string(path) {
                Ok(text) => text,
                Err(error) => {
                    return control_send(
                        channel,
                        message,
                        json!({
                            "ok": false,
                            "code": "invalid_config",
                            "message": format!(
                                "cannot read config file {}: {error}",
                                path.display()
                            ),
                        }),
                    );
                }
            },
            None => {
                return control_send(
                    channel,
                    message,
                    json!({
                        "ok": false,
                        "code": "invalid_config",
                        "message": "reload needs a config file, but this worker has none",
                    }),
                );
            }
        },
    };

    let file: FileConfig = match toml::from_str(&text) {
        Ok(file) => file,
        Err(error) => {
            return control_send(
                channel,
                message,
                json!({
                    "ok": false,
                    "code": "invalid_config",
                    "message": format!("invalid TOML: {error}"),
                }),
            );
        }
    };
    let candidate = match hot::Effective::from_file(&file) {
        Ok(candidate) => candidate,
        Err(error) => {
            return control_send(
                channel,
                message,
                json!({
                    "ok": false,
                    "code": "invalid_config",
                    "message": error.to_string(),
                }),
            );
        }
    };

    let restart_required = baseline.restart_fields(&candidate);
    if !restart_required.is_empty() {
        // Keep the old configuration and old XDP maps entirely; the daemon
        // persists the file and reports 422 so a later restart applies it.
        return control_send(
            channel,
            message,
            json!({
                "ok": true,
                "applied": Vec::<String>::new(),
                "restart_required": restart_required,
            }),
        );
    }

    if reload_deadline_expired(message) {
        // Parsing/validation may have crossed the deadline; never apply after
        // the API has already reported a timeout.
        return control_send(
            channel,
            message,
            json!({
                "ok": false,
                "code": "deadline_exceeded",
                "message": "the API request already timed out; the configuration was not applied",
            }),
        );
    }

    match hot.apply(&candidate, backend, veth) {
        Ok(applied) => control_send(
            channel,
            message,
            json!({
                "ok": true,
                "applied": applied,
                "restart_required": Vec::<String>::new(),
            }),
        ),
        Err(error) => control_send(
            channel,
            message,
            json!({
                "ok": false,
                "code": "internal",
                "message": error.to_string(),
            }),
        ),
    }
}

fn print_startup(config: &Config, ifindex: u32, mode: Mode, promisc: bool, kernel_drops: &str) {
    let kernel = sysinfo::kernel_info().release;
    let mtu = net::read_mtu(&config.iface)
        .map(|value| value.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let filter = config
        .filter
        .as_ref()
        .map(|filter| filter.to_string())
        .unwrap_or_else(|| "none".to_string());
    println!(
        "backend=aya mode={} interface={} ifindex={ifindex} kernel={kernel} promisc={} \
         snaplen={} ring_buffer_bytes={} memory_limit_bytes={} memory_limit_source={} \
         engine_count={} ring_budget_bytes={} mtu={mtu} filter={filter} drops={kernel_drops} \
         output={}",
        mode.as_str(),
        config.iface,
        if promisc { "on" } else { "off" },
        config.snaplen,
        config.ring_buffer_bytes,
        config.memory_limit_bytes,
        config.memory_limit_source,
        config.engine_count,
        config.ring_budget_bytes,
        config.output.display()
    );
}

fn warn_environment(config: &Config, mode: Mode) {
    if mode == Mode::Generic {
        eprintln!(
            "warning: XDP is attached in generic (SKB) mode: replicas are copied in software, so \
             throughput is lower than native mode"
        );
    }

    if let Some(mtu) = net::read_mtu(&config.iface) {
        if config.snaplen > mtu.saturating_add(18) {
            eprintln!(
                "warning: snaplen {} exceeds interface MTU + Ethernet/VLAN overhead ({}); jumbo \
                 frames will not reach XDP until the mirror port and path use a larger MTU",
                config.snaplen,
                mtu.saturating_add(18)
            );
        }
    }

    let vlan = net::query_vlan_offload(&config.iface);
    if vlan
        .rx_vlan_offload
        .as_deref()
        .is_some_and(|value| value.starts_with("on"))
    {
        eprintln!(
            "warning: rx-vlan-offload is on for {}; VLAN tags may be stripped before XDP. Disable \
             RX VLAN offload on the mirror port if tags must be preserved.",
            config.iface
        );
    }

    if let Ok(flags) = net::read_flags(&config.iface) {
        if flags & libc::IFF_UP as libc::c_short == 0 {
            eprintln!(
                "warning: interface {} is administratively down; no mirrored traffic will arrive",
                config.iface
            );
        }
    }
}

fn print_summary(
    config: &Config,
    stats: &CaptureStats,
    mode: Mode,
    reason: ExitReason,
    kernel_drops: u64,
    shutdown_drops: u64,
    duration_seconds: u64,
) {
    let stats_jsonl = config
        .stats_json
        .as_ref()
        .map(|path| path.display().to_string())
        .unwrap_or_else(|| "none".to_string());
    println!(
        "capture_complete reason={} mode={} packets={} bytes={} drops={} kernel_drops={} \
         user_drops={} shutdown_drops={shutdown_drops} filtered={} duration_seconds={duration_seconds} pcapng={} meta={} \
         stats_jsonl={stats_jsonl}",
        reason.as_str(),
        mode.as_str(),
        stats.packets,
        stats.bytes,
        stats.drops,
        kernel_drops,
        stats.user_drops,
        stats.filtered,
        config.output.display(),
        config.meta_path.display()
    );
}
