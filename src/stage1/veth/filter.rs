//! Bidirectional, stateless, symmetric packet filter for the veth engine paths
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
//! Safety defaults (D-034):
//!
//! * a non-IP frame (ARP/LLDP/...) is counted and, by default, **not** sent;
//!   `non_ip = "pass"` makes it explicit that it is forwarded;
//! * a frame whose L2/VLAN/IP header cannot be parsed is counted; the default
//!   is to drop it, `parse_failure = "pass"` forwards it;
//! * a frame whose header was truncated by `snaplen` is counted and forwarded:
//!   the copy is incomplete, so it cannot be judged safely;
//! * a fragment without a transport header (or any other frame without ports)
//!   is forwarded, with a counter. If an L3 condition is configured and does
//!   not match, it is filtered like any other frame with a known L3 header.
//!
//! VLAN and QinQ tags are parsed to find the inner IP header but the original
//! frame bytes are what the delivery path sends, so tags are preserved exactly
//! (FP-4.5).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{json, Value};

use crate::error::{usage, ProbeError};

use super::SymFileConfig;

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;

const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
const ETHERTYPE_QINQ_LEGACY: u16 = 0x9100;

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const IPPROTO_NONE: u8 = 59;

const MAX_VLAN_TAGS: u8 = 2;
const MAX_IPV6_EXT_HEADERS: u8 = 8;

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

/// Classification bucket of one frame. Counters are kept for every bucket so a
/// frame never disappears from the accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    /// The rule matched and the transport ports were present.
    Match,
    /// No transport ports were available; the frame was forwarded under the
    /// documented safe default.
    NoPorts,
    /// The rule was evaluated and rejected the frame.
    Filtered,
    /// Not IPv4/IPv6 after VLAN/QinQ parsing.
    NonIp,
    /// Malformed L2/VLAN/IP header (not merely truncated by snaplen).
    ParseFailure,
    /// The header was truncated by snaplen, so the frame could not be judged.
    Truncated,
}

/// Outcome of one classification.
#[derive(Debug, Clone, Copy)]
pub struct Decision {
    /// Whether the frame belongs on the engine veth(s).
    pub send: bool,
    pub category: Category,
}

impl Decision {
    /// Used when no filter is configured (`filter = "all"`).
    pub fn pass() -> Self {
        Self {
            send: true,
            category: Category::Match,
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

    /// Classifies one captured frame.
    ///
    /// `truncated` is true when the record's original length was larger than
    /// the captured copy (`snaplen` cut it). A truncated frame that cannot be
    /// parsed is forwarded and counted instead of being treated as malformed.
    pub fn decide(&self, frame: &[u8], truncated: bool) -> Decision {
        match parse_frame(frame) {
            Parsed::NonIp => Decision {
                send: self.non_ip_pass,
                category: Category::NonIp,
            },
            Parsed::Invalid => {
                if truncated {
                    Decision {
                        send: true,
                        category: Category::Truncated,
                    }
                } else {
                    Decision {
                        send: self.parse_failure_pass,
                        category: Category::ParseFailure,
                    }
                }
            }
            Parsed::Ip(packet) => self.decide_ip(&packet),
        }
    }

    fn decide_ip(&self, packet: &IpPacket) -> Decision {
        if !self.protos.is_empty() && !self.protos.contains(&packet.proto) {
            return Decision {
                send: false,
                category: Category::Filtered,
            };
        }

        let l3_configured = !self.nets.is_empty();
        if l3_configured
            && !self.nets.iter().any(|(base, prefix)| {
                net_contains(*base, *prefix, packet.src) || net_contains(*base, *prefix, packet.dst)
            })
        {
            return Decision {
                send: false,
                category: Category::Filtered,
            };
        }

        match packet.ports {
            Some((src_port, dst_port)) => {
                if !self.ports.is_empty()
                    && !self.ports.contains(&src_port)
                    && !self.ports.contains(&dst_port)
                {
                    return Decision {
                        send: false,
                        category: Category::Filtered,
                    };
                }
                Decision {
                    send: true,
                    category: Category::Match,
                }
            }
            // No transport header to inspect (non-first fragment, ICMP, ESP,
            // IPv6 fragment, or a header cut by snaplen). The L3 condition was
            // already evaluated above, so a monitored L3 pair is forwarded and
            // every such frame is counted so the decision is never silent.
            None => Decision {
                send: true,
                category: Category::NoPorts,
            },
        }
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

struct IpPacket {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    ports: Option<(u16, u16)>,
}

enum Parsed {
    NonIp,
    Invalid,
    Ip(IpPacket),
}

fn parse_frame(frame: &[u8]) -> Parsed {
    if frame.len() < 14 {
        return Parsed::Invalid;
    }

    let mut offset = 12usize;
    let mut ethertype = match read_u16(frame, offset) {
        Some(value) => value,
        None => return Parsed::Invalid,
    };
    let mut tags = 0u8;
    while matches!(
        ethertype,
        ETHERTYPE_VLAN | ETHERTYPE_QINQ | ETHERTYPE_QINQ_LEGACY
    ) {
        if tags >= MAX_VLAN_TAGS {
            // Three or more tags are outside the documented QinQ scope; the
            // frame is counted as a parse failure instead of guessed.
            return Parsed::Invalid;
        }
        offset += 4;
        ethertype = match read_u16(frame, offset) {
            Some(value) => value,
            None => return Parsed::Invalid,
        };
        tags += 1;
    }

    let l3 = offset + 2;
    match ethertype {
        ETHERTYPE_IPV4 => match parse_ipv4(frame, l3) {
            Some(packet) => Parsed::Ip(packet),
            None => Parsed::Invalid,
        },
        ETHERTYPE_IPV6 => match parse_ipv6(frame, l3) {
            Some(packet) => Parsed::Ip(packet),
            None => Parsed::Invalid,
        },
        _ => Parsed::NonIp,
    }
}

fn parse_ipv4(frame: &[u8], start: usize) -> Option<IpPacket> {
    let header = frame.get(start..start.checked_add(20)?)?;
    let version_ihl = header[0];
    if version_ihl >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(version_ihl & 0x0f) * 4;
    if header_len < 20 {
        return None;
    }
    let header = frame.get(start..start.checked_add(header_len)?)?;

    let total_len = usize::from(read_u16(header, 2)?);
    if total_len != 0 && total_len < header_len {
        return None;
    }

    let fragment = read_u16(header, 6)?;
    let fragment_offset = fragment & 0x1fff;
    let proto = header[9];
    let src = IpAddr::V4(Ipv4Addr::new(
        header[12], header[13], header[14], header[15],
    ));
    let dst = IpAddr::V4(Ipv4Addr::new(
        header[16], header[17], header[18], header[19],
    ));

    let ports = if fragment_offset == 0 {
        read_ports(frame, start + header_len, proto)
    } else {
        // Non-first fragments do not carry a transport header.
        None
    };

    Some(IpPacket {
        src,
        dst,
        proto,
        ports,
    })
}

fn parse_ipv6(frame: &[u8], start: usize) -> Option<IpPacket> {
    let header = frame.get(start..start.checked_add(40)?)?;
    if header[0] >> 4 != 6 {
        return None;
    }

    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&header[8..24]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&header[24..40]);
    let src = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst = IpAddr::V6(Ipv6Addr::from(dst_bytes));

    let mut next_header = header[6];
    let mut offset = start + 40;
    let mut hops = 0u8;
    let mut fragment_seen = false;
    let mut fragment_first = true;

    loop {
        match next_header {
            IPPROTO_TCP | IPPROTO_UDP => break,
            IPPROTO_ICMPV6 | IPPROTO_NONE => break,
            // Hop-by-hop options, routing, destination options.
            0 | 43 | 60 => {
                let extension = frame.get(offset..offset.checked_add(2)?)?;
                next_header = extension[0];
                offset = offset.checked_add((usize::from(extension[1]) + 1) * 8)?;
            }
            // Authentication header: length is in 4-byte units plus 2.
            51 => {
                let extension = frame.get(offset..offset.checked_add(2)?)?;
                next_header = extension[0];
                offset = offset.checked_add((usize::from(extension[1]) + 2) * 4)?;
            }
            // Fragment header: 8 bytes; ports only on the first fragment.
            44 => {
                let extension = frame.get(offset..offset.checked_add(8)?)?;
                next_header = extension[0];
                fragment_first = read_u16(extension, 2)? >> 3 == 0;
                fragment_seen = true;
                offset = offset.checked_add(8)?;
            }
            // ESP and anything else cannot be parsed without keys; stop with a
            // known protocol number and no ports (safe defaults apply).
            _ => break,
        }

        hops += 1;
        if hops > MAX_IPV6_EXT_HEADERS {
            return None;
        }
    }

    let ports =
        if matches!(next_header, IPPROTO_TCP | IPPROTO_UDP) && (!fragment_seen || fragment_first) {
            read_ports(frame, offset, next_header)
        } else {
            None
        };

    Some(IpPacket {
        src,
        dst,
        proto: next_header,
        ports,
    })
}

fn read_ports(frame: &[u8], offset: usize, proto: u8) -> Option<(u16, u16)> {
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return None;
    }
    let ports = frame.get(offset..offset.checked_add(4)?)?;
    Some((read_u16(ports, 0)?, read_u16(ports, 2)?))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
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

fn net_contains(base: IpAddr, prefix: u8, address: IpAddr) -> bool {
    match (base, address) {
        (IpAddr::V4(base), IpAddr::V4(address)) => {
            let mask = mask_v4(prefix);
            (u32::from(base) & mask) == (u32::from(address) & mask)
        }
        (IpAddr::V6(base), IpAddr::V6(address)) => {
            let mask = mask_v6(prefix);
            (u128::from(base) & mask) == (u128::from(address) & mask)
        }
        _ => false,
    }
}

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}
