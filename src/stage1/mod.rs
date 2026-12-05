//! Stage-1 production capture command (`nsmbit capture`).
//!
//! The module builds on the stage-0 building blocks (aya backend, pcapng
//! writer, network helpers) and adds the stage-1 deliverables:
//!
//! * a stable command line with `--duration`, `--max-file-size`, `--filter`
//!   and `--stats-json`;
//! * a TOML `--config` file, explicit command-line overrides and
//!   `--check-config` validation without attaching XDP;
//! * startup self-checks with explicit exit codes and human-readable errors;
//! * userspace filtering (protocol / IP / port, comma = AND);
//! * the `.meta.json` and `.stats.jsonl` engine contract;
//! * optional multi-port capture through a `[[capture]]` config array: one
//!   independent pcapng/meta/stats stream, ring buffer and counter set per
//!   interface, with aggregate memory/CPU/disk limits and per-port failure
//!   isolation;
//! * resource hard limits (duration, file size, disk reserve, memory) and
//!   safe SIGINT/SIGTERM shutdown.
//!
//! `nsmbit-probe` keeps its own stage-0 code path; nothing in this module
//! changes that command's interface.

pub mod cli;
pub mod config;
pub mod control;
pub mod filter;
pub mod hot;
pub mod ids;
pub mod journal;
pub mod limits;
pub mod meta;
pub mod session;
pub mod veth;

pub use session::run;

/// Contract version written to `.meta.json` and `.stats.jsonl`.
pub const SCHEMA_VERSION: &str = "1";

/// Program name used in user-facing messages.
pub const TOOL_NAME: &str = "nsmbit";

/// One embedded eBPF object compiled for a specific ring-buffer capacity.
///
/// The `nsmbit` binary owns these objects so the stage-0 `nsmbit-probe` binary
/// keeps exactly one embedded object (its end-to-end fixtures scan for it).
#[derive(Debug, Clone, Copy)]
pub struct RingBufferObject {
    pub bytes: u32,
    pub object: &'static [u8],
}
