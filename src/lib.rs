//! nsmBit eBPF/XDP capture crate.
//!
//! Two command-line programs are built from this crate:
//!
//! * `nsmbit` — the stage-1 production capture CLI (`nsmbit capture`), which
//!   writes pcapng plus `.meta.json`/`.stats.jsonl`, applies userspace
//!   filtering and enforces resource limits;
//! * `nsmbit-probe` — the stage-0 proof-of-concept probe (`capture` and
//!   `selfcheck`). Its interface is kept unchanged for the stage-0 acceptance
//!   tests.
//!
//! The crate is intentionally Linux-only: it uses XDP, BPF and Linux network
//! ioctls directly.

#[cfg(not(target_os = "linux"))]
compile_error!("nsmbit supports Linux only: it relies on XDP/eBPF and Linux network ioctls");

pub mod backend;
pub mod capture;
pub mod cli;
pub mod daemon;
pub mod error;
pub mod model;
pub mod net;
pub mod pcapng;
pub mod private_file;
pub mod selfcheck;
pub mod stage1;
pub mod sysinfo;
