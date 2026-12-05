//! Stage-4 veth delivery (FP-4.1 .. FP-4.6).
//!
//! All mirror ports are aggregated in the capture process. Each analysis
//! engine gets one aggregate veth (host end), and every matching captured frame
//! is copied to each engine independently:
//!
//! ```text
//! mirror interfaces -> XDP ring buffer -> userspace parse/filter
//!                                            ├─ aggregate veth A -> engine-zeek
//!                                            ├─ aggregate veth B -> engine-suricata
//!                                            └─ optional pcapng archive (T0)
//! ```
//!
//! Design decisions (see `产品文档/05-引擎对接与流对称性.md` v1.1 and D-033/
//! D-034/D-036):
//!
//! * veths are created by the container orchestrator / operator; the capture
//!   program only opens the host end. It never creates, deletes or reconfigures
//!   a veth.
//! * delivery is a userspace copy from the ring buffer, not an XDP redirect.
//!   XDP's `bpf_clone_redirect` is an skb helper and is not available to XDP;
//!   redirect consumes the frame, so it cannot produce two veth copies plus the
//!   ring/archive copy in one pass. The userspace path also lets veth and
//!   pcapng share exactly one filter implementation.
//! * each engine has one bounded queue and one sender thread. The capture loop
//!   only does a non-blocking enqueue, so a slow or dead engine can never block
//!   capture or the other engine. Queue overflow, send errors and MTU errors
//!   are counted and reported, never hidden.
//! * the same flow always arrives on the same aggregate veth: no five-tuple
//!   hashing, no per-engine duplicates beyond the required full copy.
//! * T0 (XDP timestamp) is written to pcapng; the veth copy carries no custom
//!   metadata because engines only accept standard Ethernet frames. Internal
//!   queue+send latency is recorded as a histogram (p50/p99 upper bound/max) as
//!   a lower bound for T1-T0; the authoritative T1-T0 is measured in CI by
//!   correlating pcapng T0 with the mock receiver's arrival time for the same
//!   payload sequence.

pub mod delivery;
pub mod filter;

use std::sync::Arc;

use serde::Deserialize;

use crate::error::{usage, ProbeError};
use crate::model::{XdpFilterConfig, XdpFilterMode};
use crate::net;

use super::config::FileConfig;
use filter::{ArchiveMode, SymFilter};

pub use delivery::{start, VethHandle, VethReport, VethRuntime};

/// Default bounded queue depth per engine, in frames.
pub const DEFAULT_QUEUE_DEPTH: usize = 4096;
pub const MIN_QUEUE_DEPTH: usize = 16;
pub const MAX_QUEUE_DEPTH: usize = 1_000_000;

/// `[veth]` table of the TOML configuration.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VethFileConfig {
    /// Master switch for veth delivery. Default: true when the table exists.
    pub enabled: Option<bool>,
    /// `"symmetric"` (default) or `"all"`.
    pub filter: Option<String>,
    /// `"veth"` (default: same as the veth filter) or `"all"` (full archive).
    pub archive_filter: Option<String>,
    /// Bounded queue depth per engine in frames (default 4096).
    pub queue_depth: Option<usize>,
    /// Refuse an engine path whose veth MTU cannot carry `snaplen`
    /// (default true).
    pub mtu_check: Option<bool>,
    /// Non-IP policy: `"drop"` (default, counted) or `"pass"` (counted).
    pub non_ip: Option<String>,
    /// Malformed header policy: `"drop"` (default, counted) or `"pass"`.
    pub parse_failure: Option<String>,
    /// Symmetric rule; required when `filter = "symmetric"`.
    pub symmetric: Option<SymFileConfig>,
    /// Aggregate veth per engine. Defaults to engine-zeek + engine-suricata.
    pub engine: Option<Vec<EngineFileConfig>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymFileConfig {
    /// Monitored networks as CIDRs, for example `"10.0.0.0/8"`.
    pub nets: Option<Vec<String>>,
    /// Monitored TCP/UDP ports.
    pub ports: Option<Vec<u16>>,
    /// IP protocol numbers or names (`tcp`, `udp`, `icmp`, `icmpv6`).
    pub protos: Option<Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineFileConfig {
    /// Engine name used in logs and metadata, for example `"engine-zeek"`.
    pub name: String,
    /// Host-end aggregate veth interface name.
    pub iface: String,
    /// Set to false to keep the entry documented but inactive.
    pub enabled: Option<bool>,
}

/// One validated, active engine path.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub name: String,
    pub iface: String,
}

/// Fully validated veth plan, built once per capture process.
#[derive(Debug, Clone)]
pub struct VethPlan {
    pub engines: Vec<EngineConfig>,
    /// `None` means `filter = "all"` (every frame is eligible).
    pub filter: Option<Arc<SymFilter>>,
    pub archive: ArchiveMode,
    pub queue_depth: usize,
    pub mtu_check: bool,
}

impl VethPlan {
    /// Builds and validates the plan from the `--config` file.
    ///
    /// Returns `Ok(None)` when the table is absent or explicitly disabled. All
    /// validation here is structural (names, CIDRs, ports, protocols, ranges);
    /// interfaces, MTU and socket permissions are checked at capture start so
    /// `--check-config` keeps its stage-2/3 contract of not touching the
    /// network.
    pub fn from_file(file: Option<&FileConfig>) -> Result<Option<Self>, ProbeError> {
        let Some(file) = file else {
            return Ok(None);
        };
        let Some(raw) = file.veth.as_ref() else {
            return Ok(None);
        };
        if raw.enabled == Some(false) {
            return Ok(None);
        }

        // The legacy flat filter and the symmetric veth filter must not compete:
        // two different filters on the same process would make "the engine sees
        // approximately what the archive sees" impossible to reason about.
        if file.filter.is_some() {
            return Err(usage(
                "[veth] is enabled, so the top-level `filter` key cannot be used; configure the \
                 monitored networks/ports under [veth.symmetric], or use `filter = \"all\"` under \
                 [veth] to deliver every frame",
            ));
        }
        if let Some(ports) = &file.capture {
            for (index, port) in ports.iter().enumerate() {
                if port.filter.is_some() {
                    return Err(usage(format!(
                        "capture port #{} ({}) sets `filter`, which cannot be combined with [veth]; \
                         configure [veth.symmetric] once for all ports",
                        index + 1,
                        port.iface
                    )));
                }
            }
        }

        let mode = raw
            .filter
            .as_deref()
            .unwrap_or("symmetric")
            .trim()
            .to_ascii_lowercase();

        let non_ip_pass = parse_policy(&raw.non_ip, "non_ip")?;
        let parse_failure_pass = parse_policy(&raw.parse_failure, "parse_failure")?;

        let filter = match mode.as_str() {
            "all" => {
                if raw.symmetric.is_some() {
                    return Err(usage(
                        "[veth] sets `filter = \"all\"` but also has a [veth.symmetric] table; \
                         remove one of them",
                    ));
                }
                if raw.non_ip.is_some() || raw.parse_failure.is_some() {
                    return Err(usage(
                        "[veth] `non_ip`/`parse_failure` only apply to `filter = \"symmetric\"`; \
                         `filter = \"all\"` forwards every frame",
                    ));
                }
                None
            }
            "symmetric" => {
                let spec = raw.symmetric.as_ref().ok_or_else(|| {
                    usage(
                        "[veth] defaults to `filter = \"symmetric\"` and requires a \
                         [veth.symmetric] table; add `nets`/`ports`/`protos`, or set \
                         `filter = \"all\"` to deliver every frame",
                    )
                })?;
                Some(Arc::new(SymFilter::parse(
                    spec,
                    non_ip_pass,
                    parse_failure_pass,
                )?))
            }
            other => {
                return Err(usage(format!(
                    "[veth] `filter = {other:?}` is not supported; use \"symmetric\" or \"all\""
                )));
            }
        };

        let archive = match raw.archive_filter.as_deref() {
            Some(raw) => ArchiveMode::parse(raw).ok_or_else(|| {
                usage(format!(
                    "[veth] `archive_filter = {raw:?}` is not supported; use \"veth\" (same \
                     filter as the engine copies) or \"all\" (full archive, more disk)"
                ))
            })?,
            None => {
                if filter.is_some() {
                    ArchiveMode::Veth
                } else {
                    ArchiveMode::All
                }
            }
        };

        let queue_depth = raw.queue_depth.unwrap_or(DEFAULT_QUEUE_DEPTH);
        if !(MIN_QUEUE_DEPTH..=MAX_QUEUE_DEPTH).contains(&queue_depth) {
            return Err(usage(format!(
                "[veth] `queue_depth = {queue_depth}` must be between {MIN_QUEUE_DEPTH} and \
                 {MAX_QUEUE_DEPTH} frames"
            )));
        }

        let engines = resolve_engines(raw)?;

        Ok(Some(Self {
            engines,
            filter,
            archive,
            queue_depth,
            mtu_check: raw.mtu_check.unwrap_or(true),
        }))
    }

    /// MTU required to carry a `snaplen`-byte Ethernet frame.
    ///
    /// `packet_snd` accepts a raw frame up to `dev->mtu + dev->hard_header_len`
    /// (14 bytes for Ethernet), so the conservative requirement is
    /// `snaplen - 14`. VLAN/QinQ tags are already part of the `snaplen` frame
    /// bytes; using the full 14-byte overhead (rather than subtracting the
    /// 22-byte QinQ header) keeps 9000-byte frames from being refused by a veth
    /// that can actually carry them and matches the kernel's own bound.
    pub fn required_mtu(snaplen: u32) -> u32 {
        snaplen.saturating_sub(14)
    }

    /// XDP filter description for this plan.
    ///
    /// Used before the first attach and again on a hot reload, so both paths
    /// compile exactly the same rule from the same configuration.
    pub fn xdp_config(&self) -> XdpFilterConfig {
        match &self.filter {
            Some(filter) => filter.xdp_config(self.archive),
            None => XdpFilterConfig {
                mode: XdpFilterMode::All,
                archive_all: self.archive == ArchiveMode::All,
                ..XdpFilterConfig::default()
            },
        }
    }

    /// One-line description for `config_ok` output.
    pub fn describe(&self) -> String {
        let mode = if let Some(filter) = &self.filter {
            format!("symmetric({})", filter.summary())
        } else {
            "all".to_string()
        };
        let engines = self
            .engines
            .iter()
            .map(|engine| format!("{}:{}", engine.name, engine.iface))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "on,engines={engines},filter={mode},archive={},queue_depth={},mtu_check={}",
            self.archive.as_str(),
            self.queue_depth,
            if self.mtu_check { "on" } else { "off" }
        )
    }
}

fn parse_policy(raw: &Option<String>, key: &str) -> Result<bool, ProbeError> {
    match raw
        .as_deref()
        .map(|value| value.trim().to_ascii_lowercase())
    {
        None => Ok(false),
        Some(value) if value == "drop" => Ok(false),
        Some(value) if value == "pass" => Ok(true),
        Some(value) => Err(usage(format!(
            "[veth] `{key} = \"{value}\"` is not supported; use \"drop\" or \"pass\""
        ))),
    }
}

fn resolve_engines(raw: &VethFileConfig) -> Result<Vec<EngineConfig>, ProbeError> {
    let configured: Vec<EngineConfig> = match &raw.engine {
        Some(entries) => {
            if entries.is_empty() {
                return Err(usage(
                    "[veth.engine] is empty; remove the array to use the default engines \
                     (nsmbit-zeek and nsmbit-suricata) or add at least one entry",
                ));
            }
            entries
                .iter()
                .filter(|entry| entry.enabled.unwrap_or(true))
                .map(|entry| EngineConfig {
                    name: entry.name.trim().to_string(),
                    iface: entry.iface.trim().to_string(),
                })
                .collect()
        }
        None => default_engines(),
    };

    if configured.is_empty() {
        return Err(usage(
            "all [veth.engine] entries are disabled; remove the [veth] table entirely to disable \
             veth delivery",
        ));
    }

    let mut names = std::collections::HashSet::new();
    let mut ifaces = std::collections::HashSet::new();
    for engine in &configured {
        if engine.name.is_empty() {
            return Err(usage("[veth.engine] has an empty `name`"));
        }
        net::validate_iface_name(&engine.iface)?;
        if !names.insert(engine.name.clone()) {
            return Err(usage(format!(
                "[veth.engine] defines the engine name {:?} more than once",
                engine.name
            )));
        }
        if !ifaces.insert(engine.iface.clone()) {
            return Err(usage(format!(
                "[veth.engine] uses the interface {:?} for more than one engine; each engine \
                 needs its own aggregate veth",
                engine.iface
            )));
        }
    }

    Ok(configured)
}

fn default_engines() -> Vec<EngineConfig> {
    vec![
        EngineConfig {
            name: "engine-zeek".to_string(),
            iface: "nsmbit-zeek".to_string(),
        },
        EngineConfig {
            name: "engine-suricata".to_string(),
            iface: "nsmbit-suricata".to_string(),
        },
    ]
}
