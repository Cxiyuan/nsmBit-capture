use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

use crate::backend::aya_backend::AyaBackend;
use crate::cli::CaptureArgs;
use crate::error::{interface, internal, permission, usage, ProbeError};
use crate::model::{kernel_supports_xdp_load_bytes, parse_record, Mode, MAX_SNAPLEN, MIN_SNAPLEN};
use crate::net::{self, PromiscGuard};
use crate::pcapng::PcapNgWriter;
use crate::sysinfo;

pub(crate) const POLL_SLICE: Duration = Duration::from_millis(200);

#[derive(Debug, Clone)]
pub(crate) struct CaptureConfig {
    pub(crate) iface: String,
    pub(crate) output: PathBuf,
    pub(crate) count: u64,
    pub(crate) timeout: Option<Duration>,
    pub(crate) snaplen: u32,
    pub(crate) set_promisc: bool,
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum StopReason {
    Count,
    Timeout,
    Signal,
}

impl fmt::Display for StopReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Count => formatter.write_str("count"),
            Self::Timeout => formatter.write_str("timeout"),
            Self::Signal => formatter.write_str("signal"),
        }
    }
}

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);

/// Why a global multi-port stop was requested. `0` means "no resource stop":
/// SIGINT/SIGTERM keeps the stage-1 `signal` reason.
pub(crate) const STOP_KIND_NONE: u8 = 0;
pub(crate) const STOP_KIND_DISK: u8 = 2;
pub(crate) const STOP_KIND_MEMORY: u8 = 3;
pub(crate) const STOP_KIND_CPU: u8 = 4;

static STOP_KIND: AtomicU8 = AtomicU8::new(STOP_KIND_NONE);

extern "C" fn request_stop(_: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Requests a stop from the multi-port resource monitor.
///
/// The first reason wins: if both a signal and a resource limit are observed,
/// the resource reason is kept so the exit code and metadata do not hide a
/// limit breach behind `signal`. The later `SIGINT`/`SIGTERM` is still honoured
/// through the same flag.
pub(crate) fn request_resource_stop(kind: u8) {
    debug_assert!(matches!(
        kind,
        STOP_KIND_DISK | STOP_KIND_MEMORY | STOP_KIND_CPU
    ));
    let _ = STOP_KIND.compare_exchange(STOP_KIND_NONE, kind, Ordering::SeqCst, Ordering::SeqCst);
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

pub(crate) fn resource_stop_kind() -> u8 {
    STOP_KIND.load(Ordering::SeqCst)
}

/// Installs SIGINT/SIGTERM handlers that only set `STOP_REQUESTED`.
///
/// The capture loop turns the flag into `StopReason::Signal` and then runs the
/// normal finalisation path: flush and atomically rename the pcapng, restore
/// promisc, detach XDP, and print `reason=signal` before exiting `0`.
pub(crate) fn install_signal_handlers() -> Result<(), ProbeError> {
    let handler = request_stop as extern "C" fn(libc::c_int) as libc::sighandler_t;
    for signal in [libc::SIGINT, libc::SIGTERM] {
        let previous = unsafe { libc::signal(signal, handler) };
        if previous == libc::SIG_ERR {
            return Err(internal(format!(
                "failed to install handler for signal {signal}: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

pub(crate) fn stop_requested() -> bool {
    STOP_REQUESTED.load(Ordering::SeqCst)
}

/// Requests the normal graceful stop path from the daemon control channel.
///
/// The reason stays `signal`, exactly like SIGTERM: the worker finalises
/// pcapng/meta/stats and exits 0. Kept separate from the signal handler so the
/// control loop can reuse the same flag without pretending a signal arrived.
pub(crate) fn request_graceful_stop() {
    STOP_REQUESTED.store(true, Ordering::SeqCst);
}

/// Makes the worker receive SIGTERM if `nsm-capd` dies unexpectedly.
///
/// Only used by the daemon-managed worker (a control descriptor is present);
/// the foreground `nsmbit capture` command never calls this and keeps its
/// documented signal behaviour.
pub(crate) fn set_parent_death_signal() -> Result<(), ProbeError> {
    if unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
        return Err(internal(format!(
            "cannot set the parent-death signal for the capture worker: {}",
            std::io::Error::last_os_error()
        )));
    }
    // If the daemon exited between fork/exec and prctl, the signal will never
    // arrive; refuse to run as an unobserved orphan.
    if unsafe { libc::getppid() } == 1 {
        return Err(internal(
            "nsm-capd exited before the capture worker started; refusing to capture without a \
             supervisor",
        ));
    }
    Ok(())
}

pub fn run_aya(args: CaptureArgs) -> Result<(), ProbeError> {
    let config = prepare(&args)?;
    require_root()?;
    let ifindex = check_interface(&config.iface)?;
    check_kernel()?;
    install_signal_handlers()?;

    let mut writer = PcapNgWriter::create(
        &config.output,
        &config.iface,
        config.snaplen,
        env!("CARGO_PKG_VERSION"),
    )?;

    let promisc = if config.set_promisc {
        Some(PromiscGuard::enable(&config.iface)?)
    } else {
        None
    };

    let mut backend = AyaBackend::open(&config.iface, config.snaplen)?;
    let mode = backend.mode();
    print_startup(
        "aya",
        &config,
        ifindex,
        mode,
        backend.ring_buffer_bytes(),
        read_promisc_state(&config.iface),
    );
    warn_limitations(&config);

    let loop_result = capture_aya_loop(&mut backend, &mut writer, &config);
    let drops_result = backend.drops();
    let finish_result = backend.finish();
    let promisc_result = match promisc {
        Some(guard) => guard.restore(),
        None => Ok(()),
    };

    finalize(
        "aya",
        mode,
        loop_result,
        drops_result,
        finish_result,
        promisc_result,
        writer,
        &config,
    )
}

pub(crate) fn count_reached(count: u64, written: u64) -> bool {
    count > 0 && written >= count
}

pub(crate) fn prepare(args: &CaptureArgs) -> Result<CaptureConfig, ProbeError> {
    net::validate_iface_name(&args.iface)?;

    if args.count == 0 && args.timeout == 0 {
        return Err(usage(
            "capture needs at least one stopping condition: --count > 0 or --timeout > 0",
        ));
    }
    if !(MIN_SNAPLEN..=MAX_SNAPLEN).contains(&args.snaplen) {
        return Err(usage(format!(
            "--snaplen must be between {MIN_SNAPLEN} and {MAX_SNAPLEN}"
        )));
    }
    if args.timeout > i64::MAX as u64 {
        return Err(usage("--timeout is too large"));
    }

    Ok(CaptureConfig {
        iface: args.iface.clone(),
        output: args.output.clone(),
        count: args.count,
        timeout: (args.timeout > 0).then(|| Duration::from_secs(args.timeout)),
        snaplen: args.snaplen,
        set_promisc: !args.no_promisc,
    })
}

pub(crate) fn require_root() -> Result<(), ProbeError> {
    if sysinfo::effective_uid() != 0 {
        return Err(permission(
            "capture needs administrator privileges (CAP_BPF/CAP_NET_ADMIN); run it with sudo",
        ));
    }
    Ok(())
}

pub(crate) fn check_interface(iface: &str) -> Result<u32, ProbeError> {
    net::ifindex(iface)
        .ok_or_else(|| interface(format!("network interface {iface} does not exist")))
}

pub(crate) fn check_kernel() -> Result<(), ProbeError> {
    let kernel = sysinfo::kernel_info();
    if !kernel_supports_xdp_load_bytes(&kernel.release) {
        return Err(interface(format!(
            "kernel {} is not supported: bpf_xdp_load_bytes requires Linux 5.18 or newer; \
             refusing to attach a program the verifier would reject",
            kernel.release
        )));
    }
    Ok(())
}

pub(crate) fn read_promisc_state(iface: &str) -> Option<bool> {
    match net::read_promisc(iface) {
        Ok(state) => Some(state),
        Err(error) => {
            eprintln!("warning: failed to read IFF_PROMISC state for {iface}: {error}");
            None
        }
    }
}

pub(crate) fn print_startup(
    backend: &str,
    config: &CaptureConfig,
    ifindex: u32,
    mode: Mode,
    ring_buffer_bytes: u32,
    promisc: Option<bool>,
) {
    let kernel = sysinfo::kernel_info().release;
    let promisc = match promisc {
        Some(true) => "on",
        Some(false) => "off",
        None => "unknown",
    };
    println!(
        "backend={backend} mode={} interface={} ifindex={} kernel={kernel} snaplen={} \
         ring_buffer_bytes={} promisc={promisc}",
        mode.as_str(),
        config.iface,
        ifindex,
        config.snaplen,
        ring_buffer_bytes,
    );
}

pub(crate) fn warn_limitations(config: &CaptureConfig) {
    if let Some(mtu) = net::read_mtu(&config.iface) {
        if config.snaplen > mtu.saturating_add(18) {
            eprintln!(
                "warning: snaplen {} exceeds interface MTU + Ethernet/VLAN overhead ({}); \
                 jumbo frames will not reach XDP until the mirror port and path use a larger MTU",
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
            "warning: rx-vlan-offload is on for {}; VLAN tags may be stripped before XDP. \
             Disable RX VLAN offload on the mirror port if tags must be preserved.",
            config.iface
        );
    }
}

pub(crate) fn wall_clock_offset_ns() -> i128 {
    sysinfo::wall_clock_offset_ns()
}

pub(crate) fn monotonic_timestamp_ns(offset_ns: i128, ebpf_ts_ns: u64) -> i64 {
    let timestamp = offset_ns.saturating_add(i128::from(ebpf_ts_ns));
    timestamp.clamp(i128::from(i64::MIN), i128::from(i64::MAX)) as i64
}

fn capture_aya_loop(
    backend: &mut AyaBackend,
    writer: &mut PcapNgWriter,
    config: &CaptureConfig,
) -> Result<(u64, u64, StopReason), ProbeError> {
    let start = Instant::now();
    let offset_ns = wall_clock_offset_ns();
    let mut written = 0u64;
    let mut user_drops = 0u64;
    let mut stop_reason = None;
    let mut write_error = None;

    loop {
        // The callback mutably borrows the capture counters. Keeping it inside
        // a scope that ends before the loop reads those counters avoids holding
        // the borrow across iterations.
        {
            let mut callback = |data: &[u8]| -> bool {
                let Some(record) = parse_record(data) else {
                    user_drops += 1;
                    return true;
                };

                let timestamp = monotonic_timestamp_ns(offset_ns, record.ts_ns);
                if let Err(error) = writer.write_packet(
                    timestamp,
                    record.orig_len.max(record.cap_len),
                    record.payload,
                ) {
                    write_error = Some(error);
                    return false;
                }

                written += 1;
                !count_reached(config.count, written)
            };

            backend.poll(POLL_SLICE, &mut callback)?;
        }
        if write_error.is_some() {
            break;
        }
        if count_reached(config.count, written) {
            stop_reason = Some(StopReason::Count);
            break;
        }
        if stop_requested() {
            stop_reason = Some(StopReason::Signal);
            break;
        }
        if let Some(limit) = config.timeout {
            if start.elapsed() >= limit {
                stop_reason = Some(StopReason::Timeout);
                break;
            }
        }
    }

    if let Some(error) = write_error {
        return Err(error);
    }

    Ok((
        written,
        user_drops,
        stop_reason.unwrap_or(StopReason::Timeout),
    ))
}

pub(crate) fn print_capture_summary(
    backend: &str,
    mode: Mode,
    reason: StopReason,
    written: u64,
    kernel_drops: u64,
    user_drops: u64,
    output: &std::path::Path,
) {
    let total_drops = kernel_drops.saturating_add(user_drops);
    println!(
        "mode={} packets={} drops={}",
        mode.as_str(),
        written,
        total_drops
    );
    println!(
        "capture_complete backend={backend} reason={reason} packets={written} drops={total_drops} \
         kernel_drops={kernel_drops} user_drops={user_drops} pcapng={}",
        output.display()
    );
}

#[allow(clippy::too_many_arguments)]
fn finalize(
    backend: &str,
    mode: Mode,
    loop_result: Result<(u64, u64, StopReason), ProbeError>,
    drops_result: Result<u64, ProbeError>,
    finish_result: Result<(), ProbeError>,
    promisc_result: Result<(), ProbeError>,
    writer: PcapNgWriter,
    config: &CaptureConfig,
) -> Result<(), ProbeError> {
    match loop_result {
        Ok((written, user_drops, reason)) => {
            // Persist the capture first: a drop-counter or detach failure must
            // not throw away packets the userspace program already copied.
            writer.finish()?;

            let kernel_drops = drops_result?;
            print_capture_summary(
                backend,
                mode,
                reason,
                written,
                kernel_drops,
                user_drops,
                &config.output,
            );

            finish_result?;

            // The capture data is safely on disk; a failed promisc restore is
            // still reported as a failure so the operator can fix the NIC.
            promisc_result
        }
        Err(error) => {
            if let Err(cleanup) = drops_result {
                eprintln!("warning: failed to read drop counters during error cleanup: {cleanup}");
            }
            if let Err(cleanup) = finish_result {
                eprintln!("warning: failed to detach XDP during error cleanup: {cleanup}");
            }
            if let Err(cleanup) = promisc_result {
                eprintln!("warning: failed to restore promisc during error cleanup: {cleanup}");
            }
            writer.abort();
            Err(error)
        }
    }
}
