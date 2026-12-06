//! Command line for the stage-1 production capture program.

use std::path::PathBuf;

use clap::parser::ValueSource;
use clap::{ArgMatches, Args, Parser, Subcommand};

use super::limits::{
    parse_byte_size, DEFAULT_DURATION_SECONDS, MAX_DURATION_SECONDS, MAX_FILE_SIZE_BYTES_DEFAULT,
    STATS_INTERVAL_SECONDS_DEFAULT, STATS_INTERVAL_SECONDS_MAX,
};
use crate::model::{DEFAULT_SNAPLEN, RING_BUFFER_BYTES_MAX, STAGE1_RING_BUFFER_BYTES};

const ABOUT: &str =
    "Capture mirrored (SPAN) traffic on one or more interfaces into standard pcapng files";

const LONG_ABOUT: &str = "\
nsmbit attaches an eBPF/XDP program to a mirror/SPAN interface. The program
copies a snaplen-limited replica of every frame into a ring buffer and always
returns XDP_PASS: the mirrored traffic itself is never modified or dropped.

Alongside the pcapng file, nsmbit writes a .meta.json session contract and,
when --stats-json is given, a .stats.jsonl event stream for the analysis
engine. Filtering happens in userspace; non-matching packets are not written
but are still passed to the host.

Settings may come from a TOML file (--config PATH, see nsm-cap.toml.example)
instead of the command line. Explicit command-line flags override the file.
Several mirror interfaces can be captured at once by adding one [[capture]]
table per port; each port then gets its own pcapng/meta/stats files, ring
buffer and counters, while one process enforces the aggregate resource
budget. Without [[capture]], nsmbit keeps the single-port behaviour.";

const AFTER_HELP: &str = "\
SIZES
  --max-file-size, --ring-buffer and --reserve-size accept a number with an
  optional B/KB/MB/GB/TB suffix (powers of 1024). Examples: 10GB, 512MB, 65536.
  The same syntax is used by the corresponding keys in a --config file.

FILTER
  Comma-separated conditions, all of which must match (logical AND):
    proto=tcp|udp|icmp   ip=ADDR|CIDR   src_ip=ADDR|CIDR   dst_ip=ADDR|CIDR
    port=PORT|MIN-MAX   src_port=PORT|MIN-MAX   dst_port=PORT|MIN-MAX
  `|` ORs values of one field, CIDR and inclusive port ranges are supported,
  and `!key=...` negates the whole field predicate (precedence: ! > | > ,).
  Example: proto=tcp|udp,port=80|443|8000-8080,!src_ip=10.0.0.0/8
  Parentheses and the and/or/not keywords are not supported. The old
  key=value form keeps its meaning. --no-filter clears a file filter.

CONFIG FILE
  --config PATH loads defaults from a TOML file. Explicit command-line flags
  override the file, which is why --iface and --output may be omitted when a
  --config file supplies them. --check-config validates the effective settings
  (syntax, ranges, filter and path writability) without attaching XDP,
  requiring root, or creating pcapng/meta/stats files. It reports config_ok
  and exits 0 when the configuration is usable. An existing stats_path owned
  by another user (for example root:root 0600 from a sudo capture) is reported
  as an ownership mismatch; run --check-config with the same privileges as
  capture (for example sudo) so the check matches the capture process.

MULTI-INTERFACE
  Add one [[capture]] table per mirror port (iface and output are mandatory;
  snaplen, filter, ring_buffer, stats and stats_path may be set per port).
  Shared duration, max_file_size, reserve_size, ring_buffer and stats_interval
  stay at the top level. --iface/--output/--filter/--stats-json cannot be used
  with [[capture]] because they would be ambiguous. Duplicate interfaces and
  overlapping pcapng/meta/stats paths are rejected. The sum of all port rings
  must fit the memory/engine-derived budget (see MEMORY BUDGET) and each port
  ring is 64MB by default or 128MB at most. Resident memory is capped by the
  configured memory limit and process CPU to two cores; crossing a hard limit
  stops all ports safely with a non-zero exit code.

VETH DELIVERY (config file only)
  An optional [veth] table copies filtered frames to one aggregate veth per
  analysis engine (engine-zeek and engine-suricata by default). The veths are
  created by the orchestrator/operator; nsmbit only uses their host end. The
  default [veth.symmetric] rule is bidirectional and stateless:
    (src_ip in nets OR dst_ip in nets)
    AND (src_port in ports OR dst_port in ports)
    AND (proto in protos, if configured)
  The rule is compiled into the XDP program (LPM tries plus port/protocol
  bitmaps); the ring record carries the match bit, and userspace only enqueues
  the engine copies. There is no second userspace packet filter.
  Non-IP and malformed frames are counted and not sent by default; use
  non_ip = \"pass\" / parse_failure = \"pass\" to forward them. Frames truncated
  by snaplen are forwarded and counted. archive_filter = \"veth\" (default)
  keeps the pcapng archive aligned with the engine copies; \"all\" archives
  everything. --filter and [[capture]].filter cannot be combined with [veth].
  See nsm-cap.toml.example for the full schema. A missing veth, insufficient
  MTU, lost permission or full send queue disables/counts that engine path
  without blocking capture; failures are reported and produce exit code 4.

STOP ACCOUNTING
  On SIGINT/SIGTERM or a configured limit, nsmbit drains the ring for at most
  250ms. Any records still queued after that are counted as stats.shutdown_drops
  instead of being discarded silently; drops and shutdown_drops are reported
  separately.

EXIT CODES
  0  normal stop (duration reached, file-size limit, SIGINT/SIGTERM)
  2  invalid arguments, invalid configuration file or filter expression
  3  insufficient privileges (run with sudo)
  4  interface missing, XDP attach failed, or kernel older than Linux 5.18
  5  disk full / resource limit reached / write failure
  6  internal error (the program still tried to finalise files and metadata)

MEMORY BUDGET
  `memory_limit_mib = N` or `memory_limit_fraction = F` (mutually exclusive;
  default fraction 0.25 of MemTotal). The resolved limit must be at least
  256 MiB and not above MemTotal. RSS above the limit stops safely with exit 5
  and `resource_limit`, after finalising pcapng/meta/stats.
  Multi-port ring budget = min(sum of per-port rings, (memory_limit - 128 MiB
  fixed overhead - engines x 80 MiB) x 50%); a layout whose ring sum exceeds
  the derived cap is rejected. `ring_budget_mib` is an optional cap override
  within the memory limit.
  Per-port ring buffer is 64 MiB default / 128 MiB maximum.
  Startup and --check-config print memory_limit_bytes, engine_count,
  ring_budget_bytes and ring_buffer_bytes.

LIMITS
  ring buffer 64 MiB default and 128 MiB maximum, capture duration 1 hour
  maximum, single pcapng file 10 GiB default. At least 20 GiB or 10% of the
  output filesystem (whichever is larger) is kept free for the engine,
  frontend and system; stop safely when the reserve is reached.

Files are created owner-only (0600).";

/// Top-level command line.
#[derive(Debug, Parser)]
#[command(
    name = "nsmbit",
    version,
    about = ABOUT,
    long_about = LONG_ABOUT,
    after_help = AFTER_HELP
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Capture mirrored packets into a pcapng file (plus meta/stats sidecars).
    #[command(after_help = AFTER_HELP)]
    Capture(CaptureArgs),
}

#[derive(Debug, Clone, Args)]
pub struct CaptureArgs {
    /// TOML configuration file. Explicit options override its values.
    #[arg(long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Validate the effective configuration and exit without capturing.
    #[arg(long)]
    pub check_config: bool,

    /// Mirror/SPAN network interface to attach XDP to. Required unless the
    /// --config file sets `iface`.
    #[arg(long, value_name = "IFACE", required_unless_present = "config")]
    pub iface: Option<String>,

    /// Output pcapng file. `<output>.meta.json` and, when requested,
    /// `--stats-json` are written next to it. Required unless the --config
    /// file sets `output`.
    #[arg(long, value_name = "PATH", required_unless_present = "config")]
    pub output: Option<PathBuf>,

    /// Stop after this many seconds (1..=3600; default one hour).
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = DEFAULT_DURATION_SECONDS,
        value_parser = parse_duration
    )]
    pub duration: u64,

    /// Stop before the pcapng file grows beyond this size.
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "10GB",
        value_parser = parse_max_file_size
    )]
    pub max_file_size: u64,

    /// Bytes of each frame to keep (64..=65535; jumbo frames need >= 9000).
    #[arg(
        long,
        value_name = "BYTES",
        default_value_t = DEFAULT_SNAPLEN,
        value_parser = crate::cli::parse_snaplen
    )]
    pub snaplen: u32,

    /// Userspace filter expression; omit to capture every packet.
    #[arg(long, value_name = "EXPR", conflicts_with = "no_filter")]
    pub filter: Option<String>,

    /// Clear a filter configured in the --config file.
    #[arg(long)]
    pub no_filter: bool,

    /// Optional structured event log (`.stats.jsonl`).
    #[arg(long, value_name = "PATH", conflicts_with = "no_stats")]
    pub stats_json: Option<PathBuf>,

    /// Disable the stats event stream configured in the --config file.
    #[arg(long)]
    pub no_stats: bool,

    /// Ring buffer capacity: 64MB (default) or 128MB (maximum).
    #[arg(
        long,
        value_name = "SIZE",
        default_value = "64MB",
        value_parser = parse_ring_buffer
    )]
    pub ring_buffer: u32,

    /// Memory hard limit in MiB (mutually exclusive with
    /// --memory-limit-fraction).
    #[arg(long, value_name = "MIB", conflicts_with = "memory_limit_fraction")]
    pub memory_limit_mib: Option<u64>,

    /// Memory hard limit as a fraction of MemTotal (default 0.25).
    #[arg(long, value_name = "FRACTION", conflicts_with = "memory_limit_mib")]
    pub memory_limit_fraction: Option<f64>,

    /// Aggregate multi-port ring budget override in MiB, within the memory
    /// limit.
    #[arg(long, value_name = "MIB")]
    pub ring_budget_mib: Option<u64>,

    /// Free space to keep for the engine/frontend/system. Defaults to 20 GiB
    /// or 10% of the output filesystem, whichever is larger. 0 disables the
    /// guard (not recommended on production appliances).
    #[arg(long, value_name = "SIZE", value_parser = parse_reserve_size)]
    pub reserve_size: Option<u64>,

    /// Interval between screen statistics and `stats` events.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = STATS_INTERVAL_SECONDS_DEFAULT,
        value_parser = clap::value_parser!(u64).range(1..=STATS_INTERVAL_SECONDS_MAX)
    )]
    pub stats_interval: u64,

    /// Do not enable IFF_PROMISC. The startup line reports the effective
    /// promiscuous state either way.
    #[arg(long)]
    pub no_promisc: bool,

    /// Internal: session identifier assigned by nsm-capd. Hidden from the
    /// documentated CLI; the foreground `nsmbit capture` path generates a
    /// random UUID as before when it is absent.
    #[arg(long, value_name = "ID", hide = true)]
    pub session_id: Option<String>,

    /// Internal: inherited control-channel descriptor used by nsm-capd.
    /// Hidden from the documented CLI; without it capture never polls a
    /// control socket and behaves exactly like the stage-1 foreground CLI.
    #[arg(long, value_name = "FD", hide = true)]
    pub control_fd: Option<i32>,

    /// Internal: apply daemon session naming for output/meta/stats.
    /// Hidden from the documented CLI; only nsm-capd sets it, together with
    /// `--session-id`.
    #[arg(long, hide = true)]
    pub daemon_session: bool,
}

/// Which options the operator actually typed on the command line.
///
/// clap applies documentation defaults to `CaptureArgs`, so the struct alone
/// cannot tell `--duration 3600` apart from an omitted `--duration`. Only the
/// options listed here override the `--config` file; everything else keeps the
/// value from the file (or the documented default when the file omits it).
#[derive(Debug, Clone, Copy, Default)]
pub struct ExplicitFlags {
    pub config: bool,
    pub check_config: bool,
    pub iface: bool,
    pub output: bool,
    pub duration: bool,
    pub max_file_size: bool,
    pub snaplen: bool,
    pub filter: bool,
    pub no_filter: bool,
    pub stats_json: bool,
    pub no_stats: bool,
    pub ring_buffer: bool,
    pub reserve_size: bool,
    pub stats_interval: bool,
    pub no_promisc: bool,
}

impl ExplicitFlags {
    /// Reads the value source of every `capture` option from clap matches.
    pub fn from_matches(matches: &ArgMatches) -> Self {
        fn explicit(matches: &ArgMatches, id: &str) -> bool {
            matches!(matches.value_source(id), Some(ValueSource::CommandLine))
        }

        Self {
            config: explicit(matches, "config"),
            check_config: explicit(matches, "check_config"),
            iface: explicit(matches, "iface"),
            output: explicit(matches, "output"),
            duration: explicit(matches, "duration"),
            max_file_size: explicit(matches, "max_file_size"),
            snaplen: explicit(matches, "snaplen"),
            filter: explicit(matches, "filter"),
            no_filter: explicit(matches, "no_filter"),
            stats_json: explicit(matches, "stats_json"),
            no_stats: explicit(matches, "no_stats"),
            ring_buffer: explicit(matches, "ring_buffer"),
            reserve_size: explicit(matches, "reserve_size"),
            stats_interval: explicit(matches, "stats_interval"),
            no_promisc: explicit(matches, "no_promisc"),
        }
    }
}

fn parse_duration(raw: &str) -> Result<u64, String> {
    let seconds: u64 = raw
        .parse()
        .map_err(|_| format!("--duration must be a whole number of seconds, got {raw:?}"))?;
    if !(1..=MAX_DURATION_SECONDS).contains(&seconds) {
        return Err(format!(
            "--duration must be between 1 and {MAX_DURATION_SECONDS} seconds \
             (one hour is the hard maximum), got {seconds}"
        ));
    }
    Ok(seconds)
}

fn parse_max_file_size(raw: &str) -> Result<u64, String> {
    let bytes = parse_byte_size(raw)?;
    if bytes == 0 {
        return Err("--max-file-size must be greater than zero".to_string());
    }
    if bytes > MAX_FILE_SIZE_BYTES_DEFAULT * 1024 {
        return Err(format!(
            "--max-file-size {raw:?} is unreasonably large; keep it at or below 10 TiB"
        ));
    }
    Ok(bytes)
}

fn parse_reserve_size(raw: &str) -> Result<u64, String> {
    parse_byte_size(raw)
}

fn parse_ring_buffer(raw: &str) -> Result<u32, String> {
    const MIB: u32 = 1024 * 1024;
    let default_mb = STAGE1_RING_BUFFER_BYTES / MIB;
    let max_mb = RING_BUFFER_BYTES_MAX / MIB;

    let bytes = parse_byte_size(raw)?;
    let bytes = u32::try_from(bytes)
        .map_err(|_| format!("ring buffer {raw:?} is too large; the maximum is {max_mb}MB"))?;
    if bytes == STAGE1_RING_BUFFER_BYTES || bytes == RING_BUFFER_BYTES_MAX {
        Ok(bytes)
    } else {
        Err(format!(
            "ring buffer must be {default_mb}MB (default) or {max_mb}MB (maximum); got {raw:?}"
        ))
    }
}
