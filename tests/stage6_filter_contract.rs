//! Polishing-period filter contract (FP-6.5).
//!
//! Pins the enhanced userspace filter grammar from
//! `产品文档/06-功能打磨与热加载.md` section 7:
//!
//! * CIDR for IPv4/IPv6 (`ip`, `src_ip`, `dst_ip`);
//! * inclusive TCP/UDP port ranges and multi-value OR lists;
//! * `!key=...` negating the whole field predicate;
//! * precedence `!` > `|` > `,` (comma is logical AND);
//! * the legacy `key=value` spelling keeps its exact meaning and its legacy
//!   single-value JSON fields;
//! * invalid input is rejected instead of silently ignored.
//!
//! These tests need neither root nor eBPF. They are deliberately independent
//! of the e2e daemon jobs: a grammar regression must fail in the fast Rust
//! matrix as well as on the live path.

use nsmbit_probe::stage1::filter::PacketFilter;

const ETH_V4: u16 = 0x0800;
const ETH_V6: u16 = 0x86DD;
const PROTO_TCP: u8 = 6;
const PROTO_UDP: u8 = 17;
const PROTO_ICMP: u8 = 1;

fn ethernet(ethertype: u16, payload: &[u8], tags: &[(u16, u16)]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x02, 0x6e, 0x73, 0x6d, 0x00, 0x02]);
    frame.extend_from_slice(&[0x02, 0x6e, 0x73, 0x6d, 0x00, 0x01]);
    for (tpid, tci) in tags {
        frame.extend_from_slice(&tpid.to_be_bytes());
        frame.extend_from_slice(&tci.to_be_bytes());
    }
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn ipv4(protocol: u8, source: [u8; 4], destination: [u8; 4], l4: &[u8]) -> Vec<u8> {
    let total_len = 20 + l4.len();
    let mut header = vec![0u8; 20];
    header[0] = 0x45;
    header[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    header[8] = 64;
    header[9] = protocol;
    header[12..16].copy_from_slice(&source);
    header[16..20].copy_from_slice(&destination);
    header.extend_from_slice(l4);
    header
}

fn ipv4_frame(
    protocol: u8,
    source: [u8; 4],
    destination: [u8; 4],
    source_port: u16,
    destination_port: u16,
) -> Vec<u8> {
    let l4 = match protocol {
        PROTO_TCP | PROTO_UDP => {
            let mut ports = source_port.to_be_bytes().to_vec();
            ports.extend_from_slice(&destination_port.to_be_bytes());
            ports.extend_from_slice(&[0u8; 8]);
            ports
        }
        PROTO_ICMP => vec![8, 0, 0, 0, 0, 0, 0, 0],
        _ => vec![0u8; 8],
    };
    ethernet(ETH_V4, &ipv4(protocol, source, destination, &l4), &[])
}

fn ipv6_frame(
    next_header: u8,
    source: [u8; 16],
    destination: [u8; 16],
    source_port: u16,
    destination_port: u16,
) -> Vec<u8> {
    let mut header = vec![0u8; 40];
    header[0] = 0x60;
    header[4..6].copy_from_slice(&(8u16).to_be_bytes());
    header[6] = next_header;
    header[7] = 64;
    header[8..24].copy_from_slice(&source);
    header[24..40].copy_from_slice(&destination);
    header.extend_from_slice(&source_port.to_be_bytes());
    header.extend_from_slice(&destination_port.to_be_bytes());
    header.extend_from_slice(&[0u8; 8]);
    ethernet(ETH_V6, &header, &[])
}

fn filter(expression: &str) -> PacketFilter {
    PacketFilter::parse(expression).expect("filter expression should be accepted")
}

#[test]
fn legacy_spelling_keeps_its_meaning_and_fields() {
    let parsed = filter("proto=tcp,ip=10.0.0.1,port=80");
    let matching = ipv4_frame(PROTO_TCP, [10, 0, 0, 2], [10, 0, 0, 1], 40000, 80);
    let wrong_port = ipv4_frame(PROTO_TCP, [10, 0, 0, 2], [10, 0, 0, 1], 40000, 81);
    let wrong_proto = ipv4_frame(PROTO_UDP, [10, 0, 0, 2], [10, 0, 0, 1], 40000, 80);
    assert!(parsed.matches(&matching));
    assert!(!parsed.matches(&wrong_port));
    assert!(!parsed.matches(&wrong_proto));

    // The legacy exact fields stay populated so stage-1 metadata consumers do
    // not regress.
    assert_eq!(parsed.proto.map(|proto| proto.as_str()), Some("tcp"));
    assert_eq!(
        parsed.ip.map(|ip| ip.to_string()),
        Some(String::from("10.0.0.1"))
    );
    assert_eq!(parsed.port, Some(80));
}

#[test]
fn ipv4_and_ipv6_cidr_match_and_reject_correctly() {
    let v4 = filter("ip=10.0.0.0/8,!dst_ip=192.168.0.0/16");
    assert!(v4.matches(&ipv4_frame(
        PROTO_UDP,
        [10, 5, 6, 7],
        [203, 0, 113, 5],
        1,
        2
    )));
    assert!(!v4.matches(&ipv4_frame(
        PROTO_UDP,
        [11, 5, 6, 7],
        [203, 0, 113, 5],
        1,
        2
    )));
    assert!(!v4.matches(&ipv4_frame(
        PROTO_UDP,
        [10, 5, 6, 7],
        [192, 168, 1, 2],
        1,
        2
    )));

    let v6 = filter("src_ip=2001:db8::/32,dst_ip=2001:db8:1::/48");
    let inside = ipv6_frame(
        PROTO_UDP,
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        1000,
        2000,
    );
    let outside = ipv6_frame(
        PROTO_UDP,
        [0x20, 0x01, 0x0d, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0x20, 0x01, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        1000,
        2000,
    );
    assert!(v6.matches(&inside));
    assert!(!v6.matches(&outside));
}

#[test]
fn port_ranges_are_inclusive_and_or_lists_are_supported() {
    let expression = filter("port=80|443|8000-8080");
    for port in [80, 443, 8000, 8080] {
        assert!(
            expression.matches(&ipv4_frame(
                PROTO_UDP,
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                50000,
                port
            )),
            "destination port {port} should match"
        );
        assert!(
            expression.matches(&ipv4_frame(
                PROTO_TCP,
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                port,
                50000
            )),
            "source port {port} should match"
        );
    }
    for port in [79, 81, 442, 444, 7999, 8081] {
        assert!(
            !expression.matches(&ipv4_frame(
                PROTO_UDP,
                [10, 0, 0, 2],
                [10, 0, 0, 1],
                50000,
                port
            )),
            "destination port {port} should not match"
        );
    }

    // A multi-value field has no legacy single-value view.
    assert_eq!(expression.port, None);
}

#[test]
fn negation_applies_to_the_whole_field() {
    let negated = filter("!src_ip=10.0.0.0/8|192.168.0.0/16");
    assert!(!negated.matches(&ipv4_frame(
        PROTO_UDP,
        [10, 1, 2, 3],
        [203, 0, 113, 1],
        1,
        2
    )));
    assert!(!negated.matches(&ipv4_frame(
        PROTO_UDP,
        [192, 168, 1, 1],
        [203, 0, 113, 1],
        1,
        2
    )));
    assert!(negated.matches(&ipv4_frame(
        PROTO_UDP,
        [172, 16, 1, 1],
        [203, 0, 113, 1],
        1,
        2
    )));
    assert_eq!(negated.src_ip, None);
}

#[test]
fn precedence_is_negation_then_or_then_comma_and() {
    let parsed = filter("proto=tcp|udp,port=80|443,!src_ip=10.0.0.0/8");
    let allowed = ipv4_frame(PROTO_UDP, [11, 0, 0, 2], [11, 0, 0, 1], 50000, 443);
    assert!(parsed.matches(&allowed));

    let wrong_proto = ipv4_frame(PROTO_ICMP, [11, 0, 0, 2], [11, 0, 0, 1], 0, 0);
    assert!(!parsed.matches(&wrong_proto));
    let wrong_port = ipv4_frame(PROTO_TCP, [11, 0, 0, 2], [11, 0, 0, 1], 50000, 22);
    assert!(!parsed.matches(&wrong_port));
    let negated_source = ipv4_frame(PROTO_TCP, [10, 9, 9, 9], [11, 0, 0, 1], 50000, 80);
    assert!(!parsed.matches(&negated_source));
}

#[test]
fn vlan_and_qinq_tags_do_not_hide_the_inner_ip_header() {
    let parsed = filter("ip=10.0.0.0/8,port=8080");
    let inner = ipv4(
        PROTO_UDP,
        [10, 0, 0, 2],
        [10, 0, 0, 1],
        &[0x1f, 0x90, 0x1f, 0x91, 0, 0, 0, 0],
    );
    let single = ethernet(ETH_V4, &inner, &[(0x8100, 100)]);
    let double = ethernet(ETH_V4, &inner, &[(0x88a8, 200), (0x8100, 100)]);
    assert!(parsed.matches(&single));
    assert!(parsed.matches(&double));
}

#[test]
fn non_ip_frames_never_match_even_a_purely_negated_filter() {
    let parsed = filter("!proto=tcp");
    let arp = ethernet(0x0806, &[0u8; 28], &[]);
    assert!(!parsed.matches(&arp));
    assert!(!parsed.matches(&[]));
}

#[test]
fn structured_json_carries_the_full_rule() {
    let parsed = filter("proto=tcp|udp,ip=10.0.0.0/8,!port=80|443");
    let json = parsed.to_json();
    assert_eq!(
        json["expression"],
        "proto=tcp|udp,ip=10.0.0.0/8,!port=80|443"
    );
    assert_eq!(json["proto"], serde_json::Value::Null);
    assert_eq!(json["port"], serde_json::Value::Null);
    let predicates = json["predicates"].as_array().expect("predicates array");
    assert_eq!(predicates.len(), 3);
    assert_eq!(predicates[0]["key"], "proto");
    assert_eq!(predicates[0]["values"][0], "tcp");
    assert_eq!(predicates[1]["key"], "ip");
    assert_eq!(predicates[1]["values"][0], "10.0.0.0/8");
    assert_eq!(predicates[2]["key"], "port");
    assert!(predicates[2]["negated"].as_bool().expect("negated bool"));
    assert_eq!(predicates[2]["values"][0], "80");
    assert_eq!(predicates[2]["values"][1], "443");
}

#[test]
fn invalid_expressions_are_rejected() {
    let invalid = [
        "",
        "   ",
        "proto",
        "proto=",
        "proto=",
        "proto=tcp|",
        "proto=|tcp",
        "proto=sctp",
        "port=0",
        "port=65536",
        "port=90-80",
        "port=80-",
        "port=-80",
        "ip=10.0.0.0/33",
        "ip=2001:db8::/129",
        "ip=10.0.0.0/",
        "ip=not-an-address",
        "src_ip=10.0.0.1,src_ip=10.0.0.2",
        "proto=tcp,proto=udp",
        "proto=tcp,,port=80",
        "and",
        "proto=tcp and port=80",
        "!",
        "!=",
        "unknown=value",
        "(port=80)",
    ];
    for expression in invalid {
        assert!(
            PacketFilter::parse(expression).is_err(),
            "filter {expression:?} must be rejected, not silently accepted"
        );
    }
}

#[test]
fn single_condition_rejects_non_matching_frames() {
    let parsed = PacketFilter::parse("port=80").expect("valid filter");
    assert!(parsed.matches(&ipv4_frame(PROTO_TCP, [1, 1, 1, 1], [2, 2, 2, 2], 1, 80)));
    assert!(!parsed.matches(&ipv4_frame(PROTO_TCP, [1, 1, 1, 1], [2, 2, 2, 2], 1, 81)));
}
