//! Bidirectional, stateless, symmetric rule for the veth engine paths
//! (FP-4.2, D-033/D-034).
//!
//! The rule is exactly the one agreed with the product manager:
//!
//! ```text
//! (src_ip in nets OR dst_ip in nets)
//! AND (src_port in ports OR dst_port in ports)
//! AND (proto in protos, when configured)
//! ```
//!
//! Every field is independently optional. Multiple values of one field are
//! OR-ed; different fields are AND-ed. No connection state is kept, so the two
//! directions of a flow match independently and both are delivered to the same
//! aggregate veth (FP-4.4).
//!
//! Evaluation runs **inside the XDP program** (see `src/ebpf/xdp_capture.c`):
//! the LPM tries and port/protocol arrays are filled from this rule before the
//! program is attached, and the ring record carries the match bit/category.
//! This module therefore only validates and compiles the configuration; it
//! deliberately contains no second packet parser or filter decision, so the
//! engine copies and the archive cannot drift apart.
//!
//! Safety defaults (D-034), implemented by the XDP program:
//!
//! * a non-IP frame (ARP/LLDP/...) is counted and, by default, **not** sent;
//!   `non_ip = "pass"` makes it explicit that it is forwarded;
//! * a frame whose L2/VLAN/IP header cannot be parsed is counted; the default
//!   is to drop it, `parse_failure = "pass"` forwards it;
//! * a frame with no transport header (non-first fragment, ICMP, ESP) is
//!   forwarded and counted. If an L3 condition is configured and does not
//!   match, it is filtered like any other frame with a known L3 header;
//! * a frame whose L4 header was cut by `snaplen` is still classified from the
//!   full frame and counted as `truncated_headers`; the copy is forwarded.
//!
//! VLAN and QinQ tags are parsed by XDP to find the inner IP header but the
//! original frame bytes are what the delivery path sends, so tags are
//! preserved exactly (FP-4.5).

use std::net::IpAddr;

use serde_json::{json, Value};

use crate::error::{usage, ProbeError};
use crate::model::{XdpFilterConfig, XdpFilterMode};

use super::SymFileConfig;

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

/// Where the archive (pcapng) filter comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArchiveMode {
    /// The archive uses the same symmetric veth decision (default).
    Veth,
    /// The archive keeps every record, regardless of the veth decision.
    All,
}

impl ArchiveMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Veth => "veth",
            Self::All => "all",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "veth" | "symmetric" => Some(Self::Veth),
            "all" | "none" => Some(Self::All),
            _ => None,
        }
    }
}

/// Compiled `[veth.symmetric]` rule.
#[derive(Debug, Clone)]
pub struct SymFilter {
    nets: Vec<(IpAddr, u8)>,
    ports: Vec<u16>,
    protos: Vec<u8>,
    non_ip_pass: bool,
    parse_failure_pass: bool,
}

impl SymFilter {
    /// Validates and compiles a `[veth.symmetric]` table.
    ///
    /// An empty rule is rejected: it would silently mean "deliver everything"
    /// while looking like a filter. Use `filter = "all"` for that intent.
    pub fn parse(
        spec: &SymFileConfig,
        non_ip_pass: bool,
        parse_failure_pass: bool,
    ) -> Result<Self, ProbeError> {
        let mut nets = Vec::new();
        if let Some(raw_nets) = &spec.nets {
            for raw in raw_nets {
                nets.push(parse_cidr(raw).map_err(|error| {
                    usage(format!("[veth.symmetric] `nets` entry {raw:?}: {error}"))
                })?);
            }
        }

        let mut ports = spec.ports.clone().unwrap_or_default();
        ports.sort_unstable();
        ports.dedup();

        let mut protos = Vec::new();
        if let Some(raw_protos) = &spec.protos {
            for raw in raw_protos {
                protos.push(parse_proto(raw).map_err(|error| {
                    usage(format!("[veth.symmetric] `protos` entry {raw:?}: {error}"))
                })?);
            }
        }
        protos.sort_unstable();
        protos.dedup();

        if nets.is_empty() && ports.is_empty() && protos.is_empty() {
            return Err(usage(
                "[veth.symmetric] is empty: set at least one of `nets`, `ports` or `protos`, or \
                 use `filter = \"all\"` under [veth] to deliver every frame",
            ));
        }

        Ok(Self {
            nets,
            ports,
            protos,
            non_ip_pass,
            parse_failure_pass,
        })
    }

    /// Builds the XDP map/filter description for this rule.
    pub fn xdp_config(&self, archive: ArchiveMode) -> XdpFilterConfig {
        let mut config = XdpFilterConfig {
            mode: XdpFilterMode::Symmetric,
            archive_all: archive == ArchiveMode::All,
            ports: self.ports.clone(),
            protos: self.protos.clone(),
            non_ip_pass: self.non_ip_pass,
            parse_failure_pass: self.parse_failure_pass,
            ..XdpFilterConfig::default()
        };
        for (address, prefix) in &self.nets {
            match address {
                IpAddr::V4(address) => config.nets_v4.push((*address, *prefix)),
                IpAddr::V6(address) => config.nets_v6.push((*address, *prefix)),
            }
        }
        config
    }

    /// Structured form stored in `.meta.json` / `.stats.jsonl`.
    pub fn to_json(&self) -> Value {
        json!({
            "mode": "symmetric",
            "nets": self
                .nets
                .iter()
                .map(|(addr, prefix)| format!("{addr}/{prefix}"))
                .collect::<Vec<_>>(),
            "ports": &self.ports,
            "protos": self
                .protos
                .iter()
                .map(|proto| proto_name(*proto))
                .collect::<Vec<_>>(),
            "non_ip": if self.non_ip_pass { "pass" } else { "drop" },
            "parse_failure": if self.parse_failure_pass { "pass" } else { "drop" },
        })
    }

    /// Short human-readable summary used by `--check-config`.
    pub fn summary(&self) -> String {
        format!(
            "nets={},ports={},protos={},non_ip={},parse_failure={}",
            self.nets.len(),
            self.ports.len(),
            self.protos.len(),
            if self.non_ip_pass { "pass" } else { "drop" },
            if self.parse_failure_pass {
                "pass"
            } else {
                "drop"
            }
        )
    }
}

fn parse_cidr(raw: &str) -> Result<(IpAddr, u8), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("must not be empty".to_string());
    }
    let (address_part, prefix_part) = match trimmed.split_once('/') {
        Some((address, prefix)) => (address.trim(), Some(prefix.trim())),
        None => (trimmed, None),
    };
    let address: IpAddr = address_part.parse().map_err(|_| {
        format!("{raw:?} is not a valid IPv4/IPv6 address or CIDR (for example 10.0.0.0/8)")
    })?;
    let maximum = match address {
        IpAddr::V4(_) => 32u8,
        IpAddr::V6(_) => 128u8,
    };
    let prefix = match prefix_part {
        None => maximum,
        Some(prefix) => prefix.parse::<u8>().map_err(|_| {
            format!("{raw:?} has an invalid prefix length; use an integer 0..={maximum}")
        })?,
    };
    if prefix > maximum {
        return Err(format!(
            "prefix length {prefix} exceeds {maximum} for {address}"
        ));
    }
    Ok((address, prefix))
}

fn parse_proto(raw: &str) -> Result<u8, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(IPPROTO_TCP),
        "udp" => Ok(IPPROTO_UDP),
        "icmp" => Ok(IPPROTO_ICMP),
        "icmpv6" => Ok(IPPROTO_ICMPV6),
        other => other.parse::<u8>().map_err(|_| {
            "unknown protocol; use tcp, udp, icmp, icmpv6 or an IP protocol number 0-255"
                .to_string()
        }),
    }
}

fn proto_name(proto: u8) -> String {
    match proto {
        IPPROTO_TCP => "tcp".to_string(),
        IPPROTO_UDP => "udp".to_string(),
        IPPROTO_ICMP => "icmp".to_string(),
        IPPROTO_ICMPV6 => "icmpv6".to_string(),
        other => other.to_string(),
    }
}
