//! Userspace packet filter for the stage-1 CLI and the daemon worker.
//!
//! Grammar (comma separates conditions, all of which must match -- logical
//! AND; the comma has the lowest precedence):
//!
//! ```text
//! proto=tcp|udp|icmp              (multi-value OR)
//! ip=ADDR|CIDR                    (source or destination)
//! src_ip=ADDR|CIDR
//! dst_ip=ADDR|CIDR
//! port=PORT|RANGE                (TCP/UDP source or destination)
//! src_port=PORT|RANGE
//! dst_port=PORT|RANGE
//! !key=...                        (negates the whole field predicate)
//! ```
//!
//! Precedence is `!` > `|` > `,`: `!src_ip=10.0.0.0/8,port=80|443` means
//! "source not in 10/8 AND (source or destination port 80 or 443)". There are
//! no parentheses and no cross-field OR; `and`/`or`/`not` keywords are not
//! accepted. Every key may appear at most once.
//!
//! The legacy `key=value` spelling is a strict subset and keeps its exact
//! meaning, so existing configurations and command lines continue to work.
//! The public `proto`/`ip`/`src_ip`/... fields remain populated when a field
//! has exactly one non-negated value; they are `None` for multi-value or
//! negated fields (the structured `to_json` still carries the full rule).
//!
//! Filtering happens entirely in userspace: non-matching packets are not
//! written to the pcapng file, while the original traffic is still passed to
//! the host by the XDP program. IP addresses may be IPv4 or IPv6; VLAN tags
//! (up to two) are skipped before the IP header is inspected.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde_json::{json, Value};

use crate::error::{usage, ProbeError};

const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;
const IP_PROTO_ICMPV6: u8 = 58;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
    Icmp,
}

impl Proto {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Icmp => "icmp",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            "icmp" => Some(Self::Icmp),
            _ => None,
        }
    }
}

/// One IPv4 or IPv6 network, used for both exact addresses (`/32`, `/128`)
/// and CIDR prefixes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct IpNet {
    address: IpAddr,
    prefix: u8,
}

impl IpNet {
    fn parse(value: &str) -> Result<Self, ProbeError> {
        let (address_text, prefix) = match value.split_once('/') {
            Some((address, prefix)) => {
                if prefix.is_empty() {
                    return Err(usage(format!(
                        "--filter address {value:?} has an empty prefix length"
                    )));
                }
                let prefix: u8 = prefix.parse().map_err(|_| {
                    usage(format!(
                        "--filter address {value:?} has an invalid prefix length {prefix:?}"
                    ))
                })?;
                (address, Some(prefix))
            }
            None => (value, None),
        };

        let address: IpAddr = address_text.parse().map_err(|_| {
            usage(format!(
                "--filter address {value:?} is not a valid IPv4 or IPv6 address or CIDR"
            ))
        })?;
        let max_prefix: u8 = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        let prefix = prefix.unwrap_or(max_prefix);
        if prefix > max_prefix {
            return Err(usage(format!(
                "--filter address {value:?} has prefix /{prefix}; the maximum for this address \
                 family is /{max_prefix}"
            )));
        }
        Ok(Self { address, prefix })
    }

    fn contains(self, candidate: IpAddr) -> bool {
        match (self.address, candidate) {
            (IpAddr::V4(network), IpAddr::V4(candidate)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(self.prefix))
                };
                (u32::from(network) & mask) == (u32::from(candidate) & mask)
            }
            (IpAddr::V6(network), IpAddr::V6(candidate)) => {
                let mask = if self.prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(self.prefix))
                };
                (u128::from(network) & mask) == (u128::from(candidate) & mask)
            }
            _ => false,
        }
    }

    fn is_exact(self) -> bool {
        matches!(
            self.address,
            IpAddr::V4(_) if self.prefix == 32
        ) || matches!(
            self.address,
            IpAddr::V6(_) if self.prefix == 128
        )
    }

    fn as_string(self) -> String {
        let max_prefix: u8 = match self.address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if self.prefix == max_prefix {
            self.address.to_string()
        } else {
            format!("{}/{}", self.address, self.prefix)
        }
    }
}

/// Inclusive TCP/UDP port range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    fn parse(value: &str) -> Result<Self, ProbeError> {
        let (start, end) = match value.split_once('-') {
            Some((start, end)) => {
                if start.is_empty() || end.is_empty() {
                    return Err(usage(format!(
                        "--filter port range {value:?} must be written as START-END"
                    )));
                }
                let start = parse_port_number(value, start)?;
                let end = parse_port_number(value, end)?;
                (start, end)
            }
            None => {
                let port = parse_port_number(value, value)?;
                (port, port)
            }
        };
        if start > end {
            return Err(usage(format!(
                "--filter port range {value:?} is reversed; write the lower port first"
            )));
        }
        Ok(Self { start, end })
    }

    fn contains(self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }

    fn as_string(self) -> String {
        if self.start == self.end {
            self.start.to_string()
        } else {
            format!("{}-{}", self.start, self.end)
        }
    }
}

fn parse_port_number(expression: &str, value: &str) -> Result<u16, ProbeError> {
    let port: u16 = value.parse().map_err(|_| {
        usage(format!(
            "--filter port {value:?} in {expression:?} must be a number between 1 and 65535"
        ))
    })?;
    if port == 0 {
        return Err(usage(format!(
            "--filter port {value:?} in {expression:?} is not allowed; ports must be 1..=65535"
        )));
    }
    Ok(port)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Field {
    Proto,
    Ip,
    SrcIp,
    DstIp,
    Port,
    SrcPort,
    DstPort,
}

impl Field {
    fn key(self) -> &'static str {
        match self {
            Self::Proto => "proto",
            Self::Ip => "ip",
            Self::SrcIp => "src_ip",
            Self::DstIp => "dst_ip",
            Self::Port => "port",
            Self::SrcPort => "src_port",
            Self::DstPort => "dst_port",
        }
    }

    fn from_key(key: &str) -> Option<Self> {
        match key {
            "proto" => Some(Self::Proto),
            "ip" => Some(Self::Ip),
            "src_ip" => Some(Self::SrcIp),
            "dst_ip" => Some(Self::DstIp),
            "port" => Some(Self::Port),
            "src_port" => Some(Self::SrcPort),
            "dst_port" => Some(Self::DstPort),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Predicate {
    field: Field,
    negated: bool,
    protos: Vec<Proto>,
    nets: Vec<IpNet>,
    ports: Vec<PortRange>,
}

impl Predicate {
    fn parse(field: Field, negated: bool, raw_values: &str) -> Result<Self, ProbeError> {
        let mut predicate = Self {
            field,
            negated,
            protos: Vec::new(),
            nets: Vec::new(),
            ports: Vec::new(),
        };

        let mut seen_values = 0usize;
        for raw in raw_values.split('|') {
            let value = raw.trim();
            if value.is_empty() {
                return Err(usage(format!(
                    "--filter {} has an empty value in {:?}; separate values with `|`",
                    field.key(),
                    raw_values
                )));
            }
            seen_values += 1;
            match field {
                Field::Proto => {
                    let name = value.to_ascii_lowercase();
                    let proto = Proto::from_name(&name).ok_or_else(|| {
                        usage(format!(
                            "--filter proto={value:?} is not supported; use tcp, udp or icmp"
                        ))
                    })?;
                    if !predicate.protos.contains(&proto) {
                        predicate.protos.push(proto);
                    }
                }
                Field::Ip | Field::SrcIp | Field::DstIp => {
                    let net = IpNet::parse(value)?;
                    if !predicate.nets.contains(&net) {
                        predicate.nets.push(net);
                    }
                }
                Field::Port | Field::SrcPort | Field::DstPort => {
                    let range = PortRange::parse(value)?;
                    if !predicate.ports.contains(&range) {
                        predicate.ports.push(range);
                    }
                }
            }
        }
        if seen_values == 0 {
            return Err(usage(format!(
                "--filter {} has no value; expected at least one value",
                field.key()
            )));
        }
        Ok(predicate)
    }

    fn matches(&self, datagram: &Datagram) -> bool {
        let matched = match self.field {
            Field::Proto => datagram
                .proto
                .is_some_and(|proto| self.protos.contains(&proto)),
            Field::Ip => self
                .nets
                .iter()
                .any(|net| net.contains(datagram.src) || net.contains(datagram.dst)),
            Field::SrcIp => self.nets.iter().any(|net| net.contains(datagram.src)),
            Field::DstIp => self.nets.iter().any(|net| net.contains(datagram.dst)),
            Field::Port => datagram.ports.is_some_and(|(source, destination)| {
                self.ports
                    .iter()
                    .any(|range| range.contains(source) || range.contains(destination))
            }),
            Field::SrcPort => datagram.ports.is_some_and(|(source, _)| {
                self.ports.iter().any(|range| range.contains(source))
            }),
            Field::DstPort => datagram.ports.is_some_and(|(_, destination)| {
                self.ports.iter().any(|range| range.contains(destination))
            }),
        };
        matched != self.negated
    }

    fn value_strings(&self) -> Vec<String> {
        match self.field {
            Field::Proto => self
                .protos
                .iter()
                .map(|proto| proto.as_str().to_string())
                .collect(),
            Field::Ip | Field::SrcIp | Field::DstIp => {
                self.nets.iter().map(|net| net.as_string()).collect()
            }
            Field::Port | Field::SrcPort | Field::DstPort => {
                self.ports.iter().map(|port| port.as_string()).collect()
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PacketFilter {
    expression: String,
    /// Legacy single-value views, kept for `.meta.json` compatibility and the
    /// stage-1 contract tests. `None` when the field is absent, negated or has
    /// more than one value.
    pub proto: Option<Proto>,
    pub ip: Option<IpAddr>,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    predicates: Vec<Predicate>,
}

impl PacketFilter {
    /// Parses and validates a filter expression. Any syntax error, unknown key,
    /// duplicate condition, empty value, invalid CIDR/prefix or out-of-range
    /// port is reported as a usage error (exit code 2) before capture starts.
    pub fn parse(expression: &str) -> Result<Self, ProbeError> {
        let trimmed = expression.trim();
        if trimmed.is_empty() {
            return Err(usage(
                "--filter must not be empty; omit --filter to capture every packet",
            ));
        }

        let mut filter = Self {
            expression: trimmed.to_string(),
            proto: None,
            ip: None,
            src_ip: None,
            dst_ip: None,
            port: None,
            src_port: None,
            dst_port: None,
            predicates: Vec::new(),
        };
        let mut seen: Vec<&'static str> = Vec::new();

        for token in trimmed.split(',') {
            let token = token.trim();
            if token.is_empty() {
                return Err(usage(format!(
                    "--filter has an empty condition in {expression:?}"
                )));
            }

            let (negated, token) = match token.strip_prefix('!') {
                Some(rest) => {
                    let rest = rest.trim();
                    if rest.is_empty() {
                        return Err(usage(format!(
                            "--filter condition {token:?} has no key after `!`"
                        )));
                    }
                    (true, rest)
                }
                None => (false, token),
            };

            let Some((raw_key, raw_value)) = token.split_once('=') else {
                return Err(usage(format!(
                    "--filter condition {token:?} must use key=value"
                )));
            };
            let key = raw_key.trim().to_ascii_lowercase();
            let value = raw_value.trim();
            if value.is_empty() {
                return Err(usage(format!("--filter condition {token:?} has no value")));
            }

            let field = Field::from_key(&key).ok_or_else(|| {
                usage(format!(
                    "unsupported --filter key {key:?}; supported keys: proto, ip, src_ip, \
                     dst_ip, port, src_port, dst_port"
                ))
            })?;
            if seen.contains(&field.key()) {
                return Err(usage(format!(
                    "--filter sets {} more than once in {expression:?}",
                    field.key()
                )));
            }
            seen.push(field.key());

            let predicate = Predicate::parse(field, negated, value)?;
            filter.record_legacy_view(&predicate);
            filter.predicates.push(predicate);
        }

        Ok(filter)
    }

    fn record_legacy_view(&mut self, predicate: &Predicate) {
        if predicate.negated {
            return;
        }
        match predicate.field {
            Field::Proto => {
                if predicate.protos.len() == 1 {
                    self.proto = Some(predicate.protos[0]);
                }
            }
            Field::Ip => {
                if predicate.nets.len() == 1 && predicate.nets[0].is_exact() {
                    self.ip = Some(predicate.nets[0].address);
                }
            }
            Field::SrcIp => {
                if predicate.nets.len() == 1 && predicate.nets[0].is_exact() {
                    self.src_ip = Some(predicate.nets[0].address);
                }
            }
            Field::DstIp => {
                if predicate.nets.len() == 1 && predicate.nets[0].is_exact() {
                    self.dst_ip = Some(predicate.nets[0].address);
                }
            }
            Field::Port => {
                if predicate.ports.len() == 1
                    && predicate.ports[0].start == predicate.ports[0].end
                {
                    self.port = Some(predicate.ports[0].start);
                }
            }
            Field::SrcPort => {
                if predicate.ports.len() == 1
                    && predicate.ports[0].start == predicate.ports[0].end
                {
                    self.src_port = Some(predicate.ports[0].start);
                }
            }
            Field::DstPort => {
                if predicate.ports.len() == 1
                    && predicate.ports[0].start == predicate.ports[0].end
                {
                    self.dst_port = Some(predicate.ports[0].start);
                }
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.predicates.is_empty()
    }

    /// Returns true when `frame` matches every configured condition.
    ///
    /// Frames that are not IPv4/IPv6 (for example ARP) never match a
    /// configured filter, including a purely negated one: the fields the rule
    /// talks about do not exist on such a frame. They are still captured when
    /// no filter is configured.
    pub fn matches(&self, frame: &[u8]) -> bool {
        if self.is_empty() {
            return true;
        }
        let Some(datagram) = inspect(frame) else {
            return false;
        };
        self.predicates
            .iter()
            .all(|predicate| predicate.matches(&datagram))
    }

    /// Structured representation stored in `.meta.json`/`.stats.jsonl`.
    ///
    /// The legacy keys keep their old meaning (single-value view); the
    /// `predicates` array carries the complete rule including OR lists, CIDRs,
    /// port ranges and negation.
    pub fn to_json(&self) -> Value {
        let predicates: Vec<Value> = self
            .predicates
            .iter()
            .map(|predicate| {
                json!({
                    "key": predicate.field.key(),
                    "negated": predicate.negated,
                    "values": predicate.value_strings(),
                })
            })
            .collect();
        json!({
            "expression": self.expression,
            "proto": self.proto.map(Proto::as_str),
            "ip": self.ip.map(|value| value.to_string()),
            "src_ip": self.src_ip.map(|value| value.to_string()),
            "dst_ip": self.dst_ip.map(|value| value.to_string()),
            "port": self.port,
            "src_port": self.src_port,
            "dst_port": self.dst_port,
            "predicates": predicates,
        })
    }
}

impl fmt::Display for PacketFilter {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.expression)
    }
}

struct Datagram {
    proto: Option<Proto>,
    src: IpAddr,
    dst: IpAddr,
    ports: Option<(u16, u16)>,
}

/// Skips up to two VLAN tags and parses the IPv4/IPv6 header.
fn inspect(frame: &[u8]) -> Option<Datagram> {
    let mut offset = 12usize;
    let mut ethertype = read_u16(frame, offset)?;
    let mut tags = 0u8;
    while matches!(ethertype, 0x8100 | 0x88A8 | 0x9100) {
        if tags == 2 {
            return None;
        }
        offset += 4;
        ethertype = read_u16(frame, offset)?;
        tags += 1;
    }
    let payload_start = offset + 2;
    match ethertype {
        ETHERTYPE_IPV4 => inspect_ipv4(frame, payload_start),
        ETHERTYPE_IPV6 => inspect_ipv6(frame, payload_start),
        _ => None,
    }
}

fn inspect_ipv4(frame: &[u8], start: usize) -> Option<Datagram> {
    let version_ihl = *frame.get(start)?;
    if version_ihl >> 4 != 4 {
        return None;
    }
    let header_len = usize::from(version_ihl & 0x0f) * 4;
    if header_len < 20 {
        return None;
    }
    let header = frame.get(start..start + header_len)?;

    let total_len = usize::from(read_u16(header, 2)?);
    if total_len != 0 && total_len < header_len {
        return None;
    }
    let fragment_field = read_u16(header, 6)?;
    let fragment_offset = fragment_field & 0x1fff;
    let protocol = header[9];
    let proto = match protocol {
        IP_PROTO_TCP => Some(Proto::Tcp),
        IP_PROTO_UDP => Some(Proto::Udp),
        IP_PROTO_ICMP => Some(Proto::Icmp),
        _ => None,
    };
    let src = IpAddr::V4(Ipv4Addr::new(
        header[12], header[13], header[14], header[15],
    ));
    let dst = IpAddr::V4(Ipv4Addr::new(
        header[16], header[17], header[18], header[19],
    ));
    let ports = if fragment_offset == 0 {
        tcp_udp_ports(frame, start + header_len, protocol)
    } else {
        // Non-first fragments do not carry a TCP/UDP header.
        None
    };

    Some(Datagram {
        proto,
        src,
        dst,
        ports,
    })
}

fn inspect_ipv6(frame: &[u8], start: usize) -> Option<Datagram> {
    let header = frame.get(start..start + 40)?;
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
    let mut fragment_seen = false;
    let mut fragment_first = true;
    let mut hops = 0u8;

    loop {
        match next_header {
            IP_PROTO_TCP | IP_PROTO_UDP | IP_PROTO_ICMPV6 => break,
            // Hop-by-hop options, routing, destination options.
            0 | 43 | 60 => {
                let extension = frame.get(offset..offset + 2)?;
                next_header = extension[0];
                offset += (usize::from(extension[1]) + 1) * 8;
            }
            // Fragment header: 8 bytes, ports only on the first fragment.
            44 => {
                let extension = frame.get(offset..offset + 8)?;
                next_header = extension[0];
                fragment_seen = true;
                fragment_first = read_u16(extension, 2)? >> 3 == 0;
                offset += 8;
            }
            // Authentication header: length is in 4-byte units plus 2.
            51 => {
                let extension = frame.get(offset..offset + 2)?;
                next_header = extension[0];
                offset += (usize::from(extension[1]) + 2) * 4;
            }
            // ESP/other payloads cannot be parsed without keys or more state.
            _ => {
                return Some(Datagram {
                    proto: None,
                    src,
                    dst,
                    ports: None,
                });
            }
        }

        hops += 1;
        if hops > 8 || offset > frame.len() {
            return Some(Datagram {
                proto: None,
                src,
                dst,
                ports: None,
            });
        }
    }

    let proto = match next_header {
        IP_PROTO_TCP => Some(Proto::Tcp),
        IP_PROTO_UDP => Some(Proto::Udp),
        IP_PROTO_ICMPV6 => Some(Proto::Icmp),
        _ => None,
    };
    let ports = if fragment_seen && !fragment_first {
        None
    } else {
        tcp_udp_ports(frame, offset, next_header)
    };

    Some(Datagram {
        proto,
        src,
        dst,
        ports,
    })
}

fn tcp_udp_ports(frame: &[u8], offset: usize, protocol: u8) -> Option<(u16, u16)> {
    if protocol != IP_PROTO_TCP && protocol != IP_PROTO_UDP {
        return None;
    }
    let ports = frame.get(offset..offset + 4)?;
    Some((read_u16(ports, 0)?, read_u16(ports, 2)?))
}

fn read_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let slice = bytes.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}
