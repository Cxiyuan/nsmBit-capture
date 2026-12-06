//! Contract tests for the stage-1 production capture command.
//!
//! These tests need neither root nor eBPF. They pin the parts an engine or an
//! operator can observe without a live capture:
//!
//! * the `nsmbit capture` command line (required arguments, units, ranges);
//! * the userspace filter grammar and matching semantics (IPv4, IPv6, VLAN,
//!   protocol, address, port and comma-AND);
//! * the `.meta.json` / `.stats.jsonl` schema-version-1 contract and its
//!   owner-only (0600) atomic files;
//! * the 512 MiB memory limit, 20 GiB-or-10% disk reserve and Linux 5.18 gate.
//!
//! The live data plane, resource stops and failure exit codes are exercised by
//! `tests/e2e/stage1_e2e.py` and `tests/e2e/stage1_cli.py` in GitHub Actions.

use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use clap::Parser;
use nsmbit_probe::model::Mode;
use nsmbit_probe::model::{kernel_supports_xdp_load_bytes, parse_kernel_major_minor};
use nsmbit_probe::pcapng::PcapNgWriter;
use nsmbit_probe::stage1::cli::{CaptureArgs, Cli, Command};
use nsmbit_probe::stage1::filter::PacketFilter;
use nsmbit_probe::stage1::journal::StatsJournal;
use nsmbit_probe::stage1::limits::{
    default_reserve_bytes, format_bytes, parse_byte_size, read_rss_bytes, resolve_memory_limit,
    resolve_ring_budget_override, ring_budget_cap, total_memory_bytes, DEFAULT_MEMORY_FRACTION,
    MAX_MEMORY_LIMIT_BYTES, MEMORY_LIMIT_BYTES, MIB, MIN_MEMORY_LIMIT_BYTES, RESERVE_MIN_BYTES,
    RING_BUDGET_FRACTION, RING_FIXED_OVERHEAD_BYTES, RING_PER_ENGINE_RESERVE_BYTES,
};
use nsmbit_probe::stage1::meta::{CaptureStats, SessionInfo};
use nsmbit_probe::stage1::SCHEMA_VERSION;
use serde_json::Value;

const UUID_V4_PREFIX: &str = "00000000-0000-4000-8000-000000000000";

fn temp_path(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system clock is after the Unix epoch")
        .as_nanos();
    std::env::temp_dir().join(format!(
        "nsmbit-stage1-{}-{}-{}",
        name,
        std::process::id(),
        nanos
    ))
}

fn file_mode(path: &std::path::Path) -> u32 {
    std::fs::metadata(path)
        .expect("file exists")
        .permissions()
        .mode()
        & 0o777
}

fn is_uuid_v4(value: &str) -> bool {
    if value.len() != UUID_V4_PREFIX.len() {
        return false;
    }
    let bytes = value.as_bytes();
    for (index, byte) in bytes.iter().enumerate() {
        match index {
            8 | 13 | 18 | 23 => {
                if *byte != b'-' {
                    return false;
                }
            }
            14 => {
                if *byte != b'4' {
                    return false;
                }
            }
            19 => {
                if !matches!(*byte, b'8' | b'9' | b'a' | b'b') {
                    return false;
                }
            }
            _ => {
                if !byte.is_ascii_hexdigit() {
                    return false;
                }
            }
        }
    }
    true
}

fn is_iso8601_utc(value: &str) -> bool {
    // The tool emits YYYY-MM-DDTHH:MM:SSZ without sub-second precision.
    value.len() == 20
        && value.as_bytes()[4] == b'-'
        && value.as_bytes()[7] == b'-'
        && value.as_bytes()[10] == b'T'
        && value.as_bytes()[13] == b':'
        && value.as_bytes()[16] == b':'
        && value.as_bytes()[19] == b'Z'
        && value.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 | 10 | 13 | 16 | 19 => true,
            _ => byte.is_ascii_digit(),
        })
}

// ---------------------------------------------------------------------------
// Command line contract
// ---------------------------------------------------------------------------

fn capture_cli(extra: &[&str]) -> Result<Cli, clap::Error> {
    let mut arguments = vec![
        "nsmbit",
        "capture",
        "--iface",
        "eth0",
        "--output",
        "/tmp/nsmbit-contract.pcapng",
    ];
    arguments.extend_from_slice(extra);
    Cli::try_parse_from(arguments)
}

fn capture_args(cli: Cli) -> CaptureArgs {
    match cli.command {
        Command::Capture(args) => args,
    }
}

#[test]
fn cli_defaults_match_the_documented_capture_contract() {
    let args = capture_args(capture_cli(&[]).expect("default arguments must parse"));

    assert_eq!(args.duration, 3600, "duration default is one hour");
    assert_eq!(
        args.max_file_size,
        10 * 1024 * 1024 * 1024,
        "single-file default is 10 GiB"
    );
    assert_eq!(args.snaplen, 9000, "snaplen default is 9000");
    assert_eq!(
        args.ring_buffer,
        64 * 1024 * 1024,
        "ring buffer default is 64 MiB"
    );
    assert!(args.filter.is_none(), "no filter means capture every frame");
    assert!(
        args.reserve_size.is_none(),
        "disk reserve is computed by default"
    );
    assert_eq!(
        args.stats_interval, 5,
        "stats interval default is 5 seconds"
    );
    assert!(!args.no_promisc, "promiscuous mode is enabled by default");
}

#[test]
fn cli_accepts_the_documented_units_and_ranges() {
    for (ring, expected_bytes) in [
        ("64MB", 67_108_864u32),
        ("128MB", 134_217_728u32),
        ("64MiB", 67_108_864u32),
    ] {
        let args = capture_args(
            capture_cli(&["--ring-buffer", ring]).expect("a supported ring buffer must parse"),
        );
        assert_eq!(
            args.ring_buffer, expected_bytes,
            "--ring-buffer {ring} must resolve to {expected_bytes} bytes"
        );
    }

    for size in ["10GB", "512MB", "65536", "10TiB"] {
        assert!(
            capture_cli(&["--max-file-size", size]).is_ok(),
            "--max-file-size {size} must be accepted"
        );
    }
    for size in ["0", "11TB", "1XB", "1.5GB"] {
        assert!(
            capture_cli(&["--max-file-size", size]).is_err(),
            "--max-file-size {size} must be rejected"
        );
    }

    for snaplen in ["64", "9000", "65535"] {
        assert!(
            capture_cli(&["--snaplen", snaplen]).is_ok(),
            "--snaplen {snaplen} must be accepted"
        );
    }
    for snaplen in ["0", "63", "65536", "jumbo"] {
        assert!(
            capture_cli(&["--snaplen", snaplen]).is_err(),
            "--snaplen {snaplen} must be rejected"
        );
    }

    for duration in ["1", "3600"] {
        assert!(
            capture_cli(&["--duration", duration]).is_ok(),
            "--duration {duration} must be accepted"
        );
    }
    for duration in ["0", "3601", "ten"] {
        assert!(
            capture_cli(&["--duration", duration]).is_err(),
            "--duration {duration} must be rejected"
        );
    }

    for interval in ["1", "300"] {
        assert!(
            capture_cli(&["--stats-interval", interval]).is_ok(),
            "--stats-interval {interval} must be accepted"
        );
    }
    for interval in ["0", "301"] {
        assert!(
            capture_cli(&["--stats-interval", interval]).is_err(),
            "--stats-interval {interval} must be rejected"
        );
    }

    for reserve in ["0", "20GB", "512MB"] {
        assert!(
            capture_cli(&["--reserve-size", reserve]).is_ok(),
            "--reserve-size {reserve} must be accepted"
        );
    }
    assert!(
        capture_cli(&["--reserve-size", "plenty"]).is_err(),
        "a non-numeric reserve must be rejected"
    );
}

#[test]
fn cli_rejects_unsupported_ring_buffer_sizes() {
    for ring in ["32MB", "256MB", "512MB", "64", "65MB", "1GB"] {
        let error = match capture_cli(&["--ring-buffer", ring]) {
            Ok(_) => panic!("--ring-buffer {ring} must be rejected; only 64/128 MiB exist"),
            Err(error) => error,
        };
        assert_eq!(
            error.exit_code(),
            2,
            "--ring-buffer {ring} must be a usage error (exit 2)"
        );
        let message = error.to_string();
        assert!(
            message.contains("64MB") && message.contains("128MB"),
            "--ring-buffer {ring} rejection must name the 64MB default and 128MB maximum: {message}"
        );
    }
}

#[test]
fn cli_requires_iface_and_output() {
    assert!(Cli::try_parse_from(["nsmbit", "capture"]).is_err());
    assert!(Cli::try_parse_from(["nsmbit", "capture", "--iface", "eth0"]).is_err());
    assert!(Cli::try_parse_from(["nsmbit", "capture", "--output", "/tmp/a.pcapng"]).is_err());
    assert!(Cli::try_parse_from(["nsmbit", "capture", "--bogus"]).is_err());
}

// ---------------------------------------------------------------------------
// Filter grammar and matching
// ---------------------------------------------------------------------------

const MAC_A: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
const MAC_B: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
const IPV4_SRC: [u8; 4] = [10, 0, 0, 1];
const IPV4_DST: [u8; 4] = [10, 0, 0, 2];
const IPV6_SRC: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const IPV6_DST: [u8; 16] = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

fn internet_checksum(bytes: &[u8]) -> u16 {
    assert!(
        bytes.len().is_multiple_of(2),
        "checksum input must have even length"
    );
    let mut sum = 0u32;
    for chunk in bytes.chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4_packet(protocol: u8, payload: &[u8]) -> Vec<u8> {
    let total_len = 20 + payload.len();
    assert!(total_len <= usize::from(u16::MAX));
    let mut header = vec![0u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    header[4..6].copy_from_slice(&1u16.to_be_bytes());
    header[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    header[8] = 64;
    header[9] = protocol;
    header[12..16].copy_from_slice(&IPV4_SRC);
    header[16..20].copy_from_slice(&IPV4_DST);
    let checksum = internet_checksum(&header);
    header[10..12].copy_from_slice(&checksum.to_be_bytes());
    header.extend_from_slice(payload);
    header
}

fn ipv6_packet(next_header: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() <= usize::from(u16::MAX));
    let mut header = vec![0u8; 40];
    header[0] = 0x60;
    header[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
    header[6] = next_header;
    header[7] = 64;
    header[8..24].copy_from_slice(&IPV6_SRC);
    header[24..40].copy_from_slice(&IPV6_DST);
    header.extend_from_slice(payload);
    header
}

fn tcp_segment(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&source_port.to_be_bytes());
    segment.extend_from_slice(&destination_port.to_be_bytes());
    segment.extend_from_slice(&1u32.to_be_bytes());
    segment.extend_from_slice(&0u32.to_be_bytes());
    segment.extend_from_slice(&[0x50, 0x18]);
    segment.extend_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(&0u16.to_be_bytes());
    segment.extend_from_slice(&0u16.to_be_bytes());
    segment.extend_from_slice(payload);
    segment
}

fn udp_segment(source_port: u16, destination_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&source_port.to_be_bytes());
    segment.extend_from_slice(&destination_port.to_be_bytes());
    segment.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
    segment.extend_from_slice(&0u16.to_be_bytes());
    segment.extend_from_slice(payload);
    segment
}

fn icmp_segment() -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&[8, 0]);
    segment.extend_from_slice(&0u16.to_be_bytes());
    segment.extend_from_slice(&0x1234u16.to_be_bytes());
    segment.extend_from_slice(&1u16.to_be_bytes());
    segment.extend_from_slice(b"nsmbit-icmp");
    segment
}

fn ethernet_frame(ethertype: u16, payload: &[u8], vlans: &[(u16, u16)]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&MAC_A);
    frame.extend_from_slice(&MAC_B);
    for (tpid, tci) in vlans {
        frame.extend_from_slice(&tpid.to_be_bytes());
        frame.extend_from_slice(&tci.to_be_bytes());
    }
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    while frame.len() < 60 {
        frame.push(0);
    }
    frame
}

fn tcp_ipv4() -> Vec<u8> {
    ethernet_frame(
        0x0800,
        &ipv4_packet(6, &tcp_segment(12345, 8080, b"tcp4")),
        &[],
    )
}

fn udp_ipv4() -> Vec<u8> {
    ethernet_frame(
        0x0800,
        &ipv4_packet(17, &udp_segment(40123, 40123, b"udp4")),
        &[],
    )
}

fn icmp_ipv4() -> Vec<u8> {
    ethernet_frame(0x0800, &ipv4_packet(1, &icmp_segment()), &[])
}

fn tcp_ipv6() -> Vec<u8> {
    ethernet_frame(
        0x86dd,
        &ipv6_packet(6, &tcp_segment(12345, 8080, b"tcp6")),
        &[],
    )
}

fn udp_ipv6() -> Vec<u8> {
    ethernet_frame(
        0x86dd,
        &ipv6_packet(17, &udp_segment(40123, 40123, b"udp6")),
        &[],
    )
}

fn icmp_ipv6() -> Vec<u8> {
    ethernet_frame(0x86dd, &ipv6_packet(58, &icmp_segment()), &[])
}

fn non_ip_frame() -> Vec<u8> {
    ethernet_frame(0x88b5, b"nsmbit-non-ip", &[])
}

#[test]
fn filter_parses_supported_single_and_and_conditions() {
    let filter = PacketFilter::parse("proto=tcp,ip=10.0.0.2,src_port=8080").expect("valid filter");
    assert_eq!(filter.proto.map(|proto| proto.as_str()), Some("tcp"));
    assert_eq!(
        filter.ip.map(|ip| ip.to_string()).as_deref(),
        Some("10.0.0.2")
    );
    assert_eq!(filter.src_port, Some(8080));
    assert!(filter.port.is_none());

    let upper = PacketFilter::parse("PROTO=TCP,PORT=443").expect("keys/values are case-folded");
    assert_eq!(upper.proto.map(|proto| proto.as_str()), Some("tcp"));
    assert_eq!(upper.port, Some(443));

    let json = upper.to_json();
    assert_eq!(json["expression"], "PROTO=TCP,PORT=443");
    assert_eq!(json["proto"], "tcp");
    assert_eq!(json["port"], 443);
}

#[test]
fn filter_rejects_invalid_expressions_with_exit_code_two() {
    let cases = [
        "",
        "   ",
        "proto",
        "proto=",
        "port=99999",
        "port=65536",
        "port=-1",
        "port=abc",
        "proto=gre",
        "proto=tcp,proto=udp",
        "proto=tcp and udp",
        "ip=300.1.1.1",
        "ip=not-an-ip",
        "src_ip=",
        "port=",
        "proto=tcp,",
        ",proto=tcp",
        "foo=1",
        "()",
    ];
    for expression in cases {
        let error = match PacketFilter::parse(expression) {
            Ok(_) => panic!("filter {expression:?} must be rejected"),
            Err(error) => error,
        };
        assert_eq!(
            error.exit_code(),
            2,
            "filter {expression:?} must be a usage error"
        );
    }
}

#[test]
fn filter_matches_protocols_across_ipv4_ipv6_and_vlan() {
    let tcp = PacketFilter::parse("proto=tcp").expect("valid filter");
    assert!(tcp.matches(&tcp_ipv4()));
    assert!(tcp.matches(&tcp_ipv6()));
    assert!(tcp.matches(&ethernet_frame(
        0x0800,
        &ipv4_packet(6, &tcp_segment(1, 2, b"vlan-tcp")),
        &[(0x8100, 100)]
    )));
    assert!(tcp.matches(&ethernet_frame(
        0x86dd,
        &ipv6_packet(6, &tcp_segment(1, 2, b"vlan-tcp6")),
        &[(0x8100, 200)]
    )));
    assert!(!tcp.matches(&udp_ipv4()));
    assert!(!tcp.matches(&icmp_ipv4()));
    assert!(!tcp.matches(&non_ip_frame()));

    let udp = PacketFilter::parse("proto=udp").expect("valid filter");
    assert!(udp.matches(&udp_ipv4()));
    assert!(udp.matches(&udp_ipv6()));
    assert!(!udp.matches(&tcp_ipv4()));

    let icmp = PacketFilter::parse("proto=icmp").expect("valid filter");
    assert!(icmp.matches(&icmp_ipv4()));
    assert!(icmp.matches(&icmp_ipv6()));
    assert!(!icmp.matches(&tcp_ipv4()));
}

#[test]
fn filter_matches_addresses_and_ports_with_comma_and() {
    let tcp = tcp_ipv4();
    let udp = udp_ipv4();
    let v6 = tcp_ipv6();

    assert!(PacketFilter::parse("ip=10.0.0.2")
        .expect("valid")
        .matches(&tcp));
    assert!(PacketFilter::parse("ip=10.0.0.1")
        .expect("valid")
        .matches(&tcp));
    assert!(!PacketFilter::parse("ip=10.0.0.3")
        .expect("valid")
        .matches(&tcp));
    assert!(PacketFilter::parse("src_ip=10.0.0.1")
        .expect("valid")
        .matches(&tcp));
    assert!(!PacketFilter::parse("src_ip=10.0.0.2")
        .expect("valid")
        .matches(&tcp));
    assert!(PacketFilter::parse("dst_ip=10.0.0.2")
        .expect("valid")
        .matches(&tcp));
    assert!(PacketFilter::parse("ip=2001:db8::2")
        .expect("valid")
        .matches(&v6));
    assert!(!PacketFilter::parse("ip=2001:db8::3")
        .expect("valid")
        .matches(&v6));

    assert!(PacketFilter::parse("port=8080")
        .expect("valid")
        .matches(&tcp));
    assert!(PacketFilter::parse("port=40123")
        .expect("valid")
        .matches(&udp));
    assert!(!PacketFilter::parse("port=8081")
        .expect("valid")
        .matches(&tcp));
    assert!(PacketFilter::parse("src_port=12345")
        .expect("valid")
        .matches(&tcp));
    assert!(!PacketFilter::parse("src_port=8080")
        .expect("valid")
        .matches(&tcp));
    assert!(PacketFilter::parse("dst_port=8080")
        .expect("valid")
        .matches(&tcp));
    assert!(!PacketFilter::parse("dst_port=12345")
        .expect("valid")
        .matches(&tcp));

    assert!(PacketFilter::parse("proto=tcp,dst_port=8080")
        .expect("valid")
        .matches(&tcp));
    assert!(!PacketFilter::parse("proto=udp,dst_port=8080")
        .expect("valid")
        .matches(&tcp));
    assert!(
        !PacketFilter::parse("proto=tcp,dst_port=8080")
            .expect("valid")
            .matches(&udp),
        "comma means AND, not OR"
    );

    let no_filter = PacketFilter::parse("proto=tcp").expect("valid");
    assert!(!no_filter.matches(&non_ip_frame()));
    assert!(
        PacketFilter::parse("ip=10.0.0.2")
            .expect("valid")
            .matches(&ethernet_frame(
                0x0800,
                &ipv4_packet(17, &udp_segment(1, 2, b"qinq")),
                &[(0x88a8, 400), (0x8100, 401)]
            )),
        "the parser must skip two VLAN tags before the IP header"
    );
}

// ---------------------------------------------------------------------------
// Size units, resource limits and kernel gate
// ---------------------------------------------------------------------------

#[test]
fn byte_size_parser_uses_powers_of_1024() {
    assert_eq!(parse_byte_size("0").expect("valid"), 0);
    assert_eq!(parse_byte_size("1").expect("valid"), 1);
    assert_eq!(parse_byte_size("1B").expect("valid"), 1);
    assert_eq!(parse_byte_size("1KB").expect("valid"), 1024);
    assert_eq!(parse_byte_size("64MiB").expect("valid"), 64 * 1024 * 1024);
    assert_eq!(
        parse_byte_size(" 10 GB ").expect("valid"),
        10 * 1024 * 1024 * 1024
    );
    assert_eq!(
        parse_byte_size("1TB").expect("valid"),
        1024 * 1024 * 1024 * 1024
    );

    for raw in ["", "GB", "1XB", "1.5GB", "-1", "18446744073709551615TB"] {
        assert!(parse_byte_size(raw).is_err(), "{raw:?} must be rejected");
    }

    assert_eq!(format_bytes(0), "0 B");
    assert_eq!(format_bytes(1024), "1.0 KiB");
    assert_eq!(format_bytes(512 * 1024 * 1024), "512.0 MiB");
}

#[test]
fn disk_reserve_and_legacy_memory_constant_match_the_product_budget() {
    assert_eq!(RESERVE_MIN_BYTES, 20 * 1024 * 1024 * 1024);
    // D-072 keeps this constant only as the legacy stage-1 marker; the runtime
    // limit is resolved from MemTotal or an explicit configuration value.
    assert_eq!(MEMORY_LIMIT_BYTES, 512 * 1024 * 1024);
    assert_eq!(DEFAULT_MEMORY_FRACTION, 0.25);
    assert_eq!(MIN_MEMORY_LIMIT_BYTES, 256 * MIB);

    assert_eq!(
        default_reserve_bytes(100 * 1024 * 1024 * 1024),
        RESERVE_MIN_BYTES,
        "20 GiB wins when 10% of the filesystem is smaller"
    );
    assert_eq!(
        default_reserve_bytes(1024 * 1024 * 1024 * 1024),
        (1024 * 1024 * 1024 * 1024) / 10,
        "10% wins on a 1 TiB filesystem"
    );
    assert_eq!(
        default_reserve_bytes(16 * 1024 * 1024),
        RESERVE_MIN_BYTES,
        "a small tmpfs still requires the 20 GiB floor"
    );

    let rss = read_rss_bytes().expect("/proc/self/status must expose VmRSS on Linux");
    assert!(rss > 0, "the test process has a resident set");
}

#[test]
fn memory_budget_and_derived_ring_budget_follow_d072() {
    assert_eq!(RING_FIXED_OVERHEAD_BYTES, 128 * MIB);
    assert_eq!(RING_PER_ENGINE_RESERVE_BYTES, 80 * MIB);
    assert_eq!(RING_BUDGET_FRACTION, 0.5);
    assert_eq!(MAX_MEMORY_LIMIT_BYTES, 1024 * 1024 * MIB);

    let total = total_memory_bytes().expect("/proc/meminfo must expose MemTotal");

    let default = resolve_memory_limit(None, None).expect("default fraction is valid");
    assert_eq!(
        default.bytes,
        (total as f64 * DEFAULT_MEMORY_FRACTION) as u64,
        "default is 25% of MemTotal"
    );
    assert_eq!(default.source, "memory_limit_fraction(default)");

    let explicit = resolve_memory_limit(Some(2048), None).expect("2048 MiB is valid");
    assert_eq!(explicit.bytes, 2048 * MIB);
    assert_eq!(explicit.source, "memory_limit_mib");

    let fraction = resolve_memory_limit(None, Some(0.5)).expect("0.5 is valid");
    assert_eq!(fraction.bytes, (total as f64 * 0.5) as u64);
    assert_eq!(fraction.source, "memory_limit_fraction");

    let explicit_default_fraction =
        resolve_memory_limit(None, Some(DEFAULT_MEMORY_FRACTION)).expect("explicit 0.25 is valid");
    assert_eq!(explicit_default_fraction.bytes, default.bytes);
    assert_eq!(
        explicit_default_fraction.source, "memory_limit_fraction",
        "spelling out 0.25 is still an explicit source, not the unset default"
    );

    assert!(
        resolve_memory_limit(Some(2048), Some(0.25)).is_err(),
        "memory_limit_mib and memory_limit_fraction are mutually exclusive"
    );
    for bad in [
        0.0,
        -0.1,
        1.0001,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ] {
        assert!(
            resolve_memory_limit(None, Some(bad)).is_err(),
            "fraction {bad} must be rejected"
        );
    }
    assert!(resolve_memory_limit(Some(MIN_MEMORY_LIMIT_BYTES / MIB - 1), None).is_err());
    assert_eq!(
        resolve_memory_limit(Some(MIN_MEMORY_LIMIT_BYTES / MIB), None)
            .expect("the safety minimum is accepted")
            .bytes,
        MIN_MEMORY_LIMIT_BYTES
    );
    assert!(
        resolve_memory_limit(Some(total / MIB + 1), None).is_err(),
        "a limit above MemTotal must be rejected"
    );

    // D-072 worked examples, plus the exact formula used by --check-config.
    assert_eq!(ring_budget_cap(2048 * MIB, 2, None), 880 * MIB);
    assert_eq!(ring_budget_cap(4096 * MIB, 2, None), 1904 * MIB);
    assert_eq!(ring_budget_cap(1024 * MIB, 0, None), 448 * MIB);
    assert_eq!(ring_budget_cap(1024 * MIB, 2, None), 368 * MIB);
    assert_eq!(ring_budget_cap(1024 * MIB, 3, None), 328 * MIB);
    assert_eq!(
        ring_budget_cap(MIN_MEMORY_LIMIT_BYTES, 2, None),
        0,
        "the fixed overhead consumes the whole safety minimum"
    );
    assert_eq!(ring_budget_cap(1024 * MIB, 2, Some(192 * MIB)), 192 * MIB);

    assert_eq!(
        resolve_ring_budget_override(None, 1024 * MIB).unwrap(),
        None
    );
    assert!(resolve_ring_budget_override(Some(0), 1024 * MIB).is_err());
    assert!(resolve_ring_budget_override(Some(1025), 1024 * MIB).is_err());
    assert_eq!(
        resolve_ring_budget_override(Some(192), 1024 * MIB).unwrap(),
        Some(192 * MIB)
    );
}

#[test]
fn kernel_version_gate_rejects_older_than_5_18() {
    assert_eq!(parse_kernel_major_minor("6.8.0-1073-azure"), Some((6, 8)));
    assert_eq!(parse_kernel_major_minor("5.18"), Some((5, 18)));
    assert_eq!(parse_kernel_major_minor("5.15.0-91-generic"), Some((5, 15)));

    for release in [
        "5.14.0-362.8.1.el9_3.x86_64",
        "5.15.0-91-generic",
        "5.17.99",
    ] {
        assert!(
            !kernel_supports_xdp_load_bytes(release),
            "{release} must be rejected"
        );
    }
    for release in ["5.18.0", "5.18", "6.8.0-1073-azure", "7.0.0-1020-azure"] {
        assert!(
            kernel_supports_xdp_load_bytes(release),
            "{release} must be accepted"
        );
    }
    for release in ["not-a-version", "5", "5.x", ""] {
        assert!(
            !kernel_supports_xdp_load_bytes(release),
            "{release:?} must fail closed"
        );
    }
}

// ---------------------------------------------------------------------------
// meta/stats schema contract
// ---------------------------------------------------------------------------

fn sample_filter() -> PacketFilter {
    PacketFilter::parse("proto=tcp,dst_port=8080").expect("valid filter")
}

fn sample_stats() -> CaptureStats {
    CaptureStats {
        packets: 12,
        bytes: 1024,
        drops: 3,
        user_drops: 1,
        filtered: 4,
    }
}

#[test]
fn meta_path_is_derived_next_to_the_pcapng() {
    assert_eq!(
        SessionInfo::meta_path_for(std::path::Path::new("/var/tmp/mirror0.pcapng")),
        PathBuf::from("/var/tmp/mirror0.meta.json")
    );
}

#[test]
fn meta_moves_from_running_to_finished_with_the_schema_v1_fields() {
    let output = temp_path("session.pcapng");
    let stats_json = temp_path("session.stats.jsonl");
    let info = SessionInfo {
        output: output.clone(),
        meta_path: SessionInfo::meta_path_for(&output),
        stats_jsonl: Some(stats_json.clone()),
        session_id: "01234567-89ab-4cde-8f01-23456789abcd".to_string(),
        interface: "mirror0".to_string(),
        xdp_mode: Mode::Generic,
        promisc: true,
        snaplen: 9000,
        ring_buffer_bytes: 64 * 1024 * 1024,
        filter: Some(sample_filter()),
    };
    let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);

    info.write_running(&CaptureStats::default(), start, Duration::ZERO)
        .expect("running metadata is written");
    let running: Value =
        serde_json::from_slice(&std::fs::read(&info.meta_path).expect("meta exists"))
            .expect("running meta is valid JSON");
    assert_eq!(running["schema_version"], SCHEMA_VERSION);
    assert_eq!(
        running["tool_version"],
        env!("CARGO_PKG_VERSION"),
        "meta.tool_version must match the binary (02 §4.2)"
    );
    assert_eq!(running["status"], "running");
    assert_eq!(running["exit_reason"], Value::Null);
    assert_eq!(running["end_time_utc"], Value::Null);
    assert_eq!(running["interface"], "mirror0");
    assert_eq!(running["xdp_mode"], "generic");
    assert_eq!(running["promisc"], Value::Bool(true));
    assert_eq!(running["snaplen"], 9000);
    assert_eq!(running["ring_buffer_bytes"], 64 * 1024 * 1024);
    assert_eq!(running["filter"]["proto"], "tcp");
    assert_eq!(running["filter"]["dst_port"], 8080);
    assert_eq!(running["files"]["pcapng"], output.display().to_string());
    assert_eq!(
        running["files"]["stats_jsonl"],
        stats_json.display().to_string()
    );
    assert_eq!(file_mode(&info.meta_path), 0o600);

    info.write_final(
        &sample_stats(),
        start,
        start + Duration::from_secs(2),
        "duration",
        None,
    )
    .expect("final metadata is written");
    let finished: Value =
        serde_json::from_slice(&std::fs::read(&info.meta_path).expect("meta exists"))
            .expect("final meta is valid JSON");
    assert_eq!(finished["schema_version"], SCHEMA_VERSION);
    assert_eq!(
        finished["tool_version"],
        env!("CARGO_PKG_VERSION"),
        "meta.tool_version must match the binary (02 §4.2)"
    );
    assert_eq!(finished["status"], "finished");
    assert_eq!(finished["exit_reason"], "duration");
    assert_eq!(finished["error"], Value::Null);
    assert_eq!(finished["stats"]["packets"], 12);
    assert_eq!(finished["stats"]["bytes"], 1024);
    assert_eq!(finished["stats"]["drops"], 3);
    assert_eq!(finished["stats"]["duration_seconds"], 2);
    assert!(is_iso8601_utc(
        finished["start_time_utc"]
            .as_str()
            .expect("start is a string")
    ));
    assert!(is_iso8601_utc(
        finished["end_time_utc"].as_str().expect("end is a string")
    ));
    let session_id = finished["session_id"]
        .as_str()
        .expect("session id is a string");
    assert_eq!(session_id, "01234567-89ab-4cde-8f01-23456789abcd");
    assert!(is_uuid_v4(session_id));
    assert_eq!(file_mode(&info.meta_path), 0o600);

    std::fs::remove_file(&info.meta_path).expect("temporary meta is removed");
}

#[test]
fn stats_journal_emits_start_stats_stop_in_order_with_schema_v1() {
    let path = temp_path("events.jsonl");
    let session_id = "89abcdef-0123-4abc-8def-0123456789ab";
    let mut journal = StatsJournal::create(&path, session_id).expect("journal is created");
    journal
        .start("mirror0", "generic", 9000, Some(&sample_filter()))
        .expect("start event");
    journal.stats(&sample_stats(), 5).expect("stats event");
    journal
        .stop(&sample_stats(), 6, "completed")
        .expect("stop event");
    drop(journal);

    assert_eq!(file_mode(&path), 0o600);
    let contents = std::fs::read_to_string(&path).expect("journal is readable");
    let events: Vec<Value> = contents
        .lines()
        .map(|line| serde_json::from_str(line).expect("every line is one JSON object"))
        .collect();
    assert_eq!(
        events.len(),
        3,
        "start, stats and stop are exactly three lines"
    );

    assert_eq!(events[0]["event"], "start");
    assert_eq!(events[0]["schema_version"], SCHEMA_VERSION);
    assert_eq!(events[0]["session_id"], session_id);
    assert_eq!(events[0]["interface"], "mirror0");
    assert_eq!(events[0]["xdp_mode"], "generic");
    assert_eq!(events[0]["snaplen"], 9000);
    assert_eq!(events[0]["filter"]["expression"], "proto=tcp,dst_port=8080");
    assert!(is_iso8601_utc(
        events[0]["ts"].as_str().expect("timestamp is a string")
    ));

    assert_eq!(events[1]["event"], "stats");
    assert_eq!(events[1]["stats"]["packets"], 12);
    assert_eq!(events[1]["stats"]["bytes"], 1024);
    assert_eq!(events[1]["stats"]["drops"], 3);

    assert_eq!(events[2]["event"], "stop");
    assert_eq!(events[2]["exit_reason"], "completed");
    assert_eq!(events[2]["stats"]["packets"], 12);
    assert_eq!(events[2]["duration_seconds"], 6);

    std::fs::remove_file(&path).expect("temporary journal is removed");
}

#[test]
fn stats_journal_error_event_precedes_stop_and_carries_a_human_message() {
    let path = temp_path("error-events.jsonl");
    let mut journal = StatsJournal::create(&path, "session-error").expect("journal is created");
    journal
        .start("mirror0", "native", 9000, None)
        .expect("start event");
    journal
        .error("error", "resident memory exceeded the hard limit")
        .expect("error event");
    journal
        .stop(&sample_stats(), 1, "error")
        .expect("stop event");
    drop(journal);

    let contents = std::fs::read_to_string(&path).expect("journal is readable");
    let events: Vec<Value> = contents
        .lines()
        .map(|line| serde_json::from_str(line).expect("every line is one JSON object"))
        .collect();
    let names: Vec<&str> = events
        .iter()
        .map(|event| event["event"].as_str().expect("event name"))
        .collect();
    assert_eq!(names.as_slice(), ["start", "error", "stop"]);
    assert_eq!(events[1]["exit_reason"], "error");
    assert_eq!(
        events[1]["message"],
        "resident memory exceeded the hard limit"
    );
    assert_eq!(events[2]["exit_reason"], "error");

    std::fs::remove_file(&path).expect("temporary journal is removed");
}

#[test]
fn stats_journal_creation_failure_is_a_five_io_error_and_leaves_the_target_alone() {
    let target = temp_path("journal-target.jsonl");
    std::fs::write(&target, b"keep me\n").expect("target is written");
    let link = temp_path("journal-link.jsonl");
    std::os::unix::fs::symlink(&target, &link).expect("symlink is created");

    let error = StatsJournal::create(&link, "01234567-89ab-4cde-8f01-23456789abcd")
        .err()
        .expect("a symlink must not be followed");
    assert_eq!(
        error.exit_code(),
        5,
        "a stats path failure is an I/O error (exit 5)"
    );
    assert!(
        error.to_string().contains("cannot create stats event file"),
        "the error must name the stats file: {error}"
    );
    assert_eq!(
        std::fs::read_to_string(&target).expect("target is readable"),
        "keep me\n",
        "O_NOFOLLOW must not truncate the symlink target"
    );
    assert!(
        std::fs::symlink_metadata(&link)
            .expect("the symlink still exists")
            .file_type()
            .is_symlink(),
        "the symlink must be left in place"
    );

    let directory = temp_path("journal-dir.jsonl");
    std::fs::create_dir(&directory).expect("stats directory is created");
    let error = StatsJournal::create(&directory, "01234567-89ab-4cde-8f01-23456789abcd")
        .err()
        .expect("a directory is not a stats file");
    assert_eq!(error.exit_code(), 5);
    assert!(
        error.to_string().contains("cannot create stats event file"),
        "the error must name the stats file: {error}"
    );
    assert!(
        directory.is_dir(),
        "the stats directory must be left in place"
    );

    std::fs::remove_file(&link).expect("symlink is removed");
    std::fs::remove_file(&target).expect("target is removed");
    std::fs::remove_dir(&directory).expect("directory is removed");
}

#[test]
fn pcapng_finalisation_failure_keeps_the_partial_file_and_its_captured_data() {
    let final_path = temp_path("finish-fail.pcapng");
    let mut writer = PcapNgWriter::create(&final_path, "mirror0", 9000, "0.1.0")
        .expect("pcapng file is created");
    let payload = [0xABu8; 64];
    writer
        .write_packet(1_700_000_000_000_000_000, payload.len() as u32, &payload)
        .expect("one packet is written");
    let expected_bytes = writer.written_bytes();
    assert!(expected_bytes > 0, "the writer must count its bytes");

    // A directory at the final path makes rename(2) fail with EISDIR; this is
    // the same I/O class as a rename failing during finalisation.
    std::fs::create_dir(&final_path).expect("the final path is blocked by a directory");
    let error = writer
        .finish()
        .expect_err("finalisation must fail when the rename target is a directory");
    assert_eq!(
        error.exit_code(),
        5,
        "an I/O finalisation failure must keep exit code 5"
    );
    let message = error.to_string();
    assert!(
        message.contains("capture file finalisation failed"),
        "the error must explain the failed finalisation: {message}"
    );
    assert!(
        message.contains("kept in the partial file"),
        "the error must say the captured data was kept: {message}"
    );

    let parent = final_path.parent().expect("the temp path has a parent");
    let prefix = format!("{}.partial.", final_path.display());
    let partials: Vec<PathBuf> = std::fs::read_dir(parent)
        .expect("the temporary directory is readable")
        .map(|entry| entry.expect("the directory entry is readable").path())
        .filter(|path| path.to_string_lossy().starts_with(&prefix))
        .collect();
    assert_eq!(
        partials.len(),
        1,
        "exactly one kept partial file is expected: {partials:?}"
    );
    let partial = &partials[0];
    assert!(
        message.contains(&partial.display().to_string()),
        "the error must name the kept partial file {}: {message}",
        partial.display()
    );
    let metadata = std::fs::metadata(partial).expect("the partial file survives");
    assert_eq!(
        metadata.len(),
        expected_bytes,
        "the kept partial file must hold every flushed byte"
    );
    assert_eq!(
        metadata.permissions().mode() & 0o777,
        0o600,
        "the kept partial file stays owner-only"
    );
    assert!(
        final_path.is_dir(),
        "nothing may be published at the final path"
    );

    std::fs::remove_dir(&final_path).expect("the blocking directory is removed");
    std::fs::remove_file(partial).expect("the partial file is removed");
}
