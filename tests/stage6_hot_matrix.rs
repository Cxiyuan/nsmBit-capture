//! Polishing-period hot-reload/restart matrix (FP-6.2/FP-6.3).
//!
//! `产品文档/06-功能打磨与热加载.md` section 5 fixes which settings may change
//! while capture is running and which ones require a restart. The daemon and
//! its worker share `stage1::hot::{Effective, Baseline}`; this test pins that
//! classification directly, without root, XDP or a live daemon:
//!
//! * userspace filter, `[veth.symmetric]` nets/ports/protos, stats interval,
//!   duration / max file size / reserve, `non_ip`/`parse_failure` and
//!   `archive_filter` are hot;
//! * iface, output, snaplen, ring buffer, veth enable/disable, the
//!   userspace-filter <-> veth switch, and `[veth.engine]` add/remove require a
//!   restart (the engine case is the documented 06 §5 exception);
//! * spelling out a value equal to the default does not force a restart.
//!
//! The live behaviour (traffic keeps flowing, old maps stay on a failed update)
//! is covered by the stage-6 e2e jobs in GitHub Actions.

use nsmbit_probe::stage1::config::FileConfig;
use nsmbit_probe::stage1::hot::{Baseline, Effective};

fn effective(text: &str) -> Effective {
    let file: FileConfig = toml::from_str(text).expect("config TOML should parse");
    Effective::from_file(&file).expect("config should be valid")
}

fn baseline(text: &str) -> (Effective, Baseline) {
    let effective = effective(text);
    let baseline = Baseline::from_effective(&effective, None);
    (effective, baseline)
}

fn restart_fields(baseline_text: &str, candidate_text: &str) -> Vec<&'static str> {
    let (_, baseline) = baseline(baseline_text);
    let candidate = effective(candidate_text);
    baseline.restart_fields(&candidate)
}

const USERS_FILTER_BASE: &str = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
"#;

#[test]
fn userspace_hot_fields_do_not_require_a_restart() {
    let cases = [
        (
            "filter changed",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=443"
"#,
            Vec::<&str>::new(),
        ),
        (
            "filter removed",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
"#,
            Vec::<&str>::new(),
        ),
        (
            "stats interval",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 5
filter = "port=80"
"#,
            Vec::<&str>::new(),
        ),
        (
            "duration",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 120
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
"#,
            Vec::<&str>::new(),
        ),
        (
            "max file size",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "2GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
"#,
            Vec::<&str>::new(),
        ),
        (
            "reserve",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "1MB"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
"#,
            Vec::<&str>::new(),
        ),
        (
            "defaults spelled out",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
"#,
            Vec::<&str>::new(),
        ),
    ];
    for (label, candidate, expected) in cases {
        assert_eq!(
            restart_fields(USERS_FILTER_BASE, candidate),
            expected,
            "{label} must be hot-updatable"
        );
    }
}

const VETH_BASE: &str = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "veth"
non_ip = "drop"
parse_failure = "drop"
queue_depth = 4096
mtu_check = true

[veth.symmetric]
nets = ["10.0.0.0/8"]
ports = [80]
protos = ["tcp"]
"#;

#[test]
fn veth_symmetric_and_policies_are_hot() {
    let candidates = [
        (
            "nets",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "veth"
non_ip = "drop"
parse_failure = "drop"

[veth.symmetric]
nets = ["10.0.0.0/8", "192.168.0.0/16"]
ports = [80]
protos = ["tcp"]
"#,
        ),
        (
            "ports",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "veth"
non_ip = "drop"
parse_failure = "drop"

[veth.symmetric]
nets = ["10.0.0.0/8"]
ports = [80, 443]
protos = ["tcp"]
"#,
        ),
        (
            "protos",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "veth"
non_ip = "drop"
parse_failure = "drop"

[veth.symmetric]
nets = ["10.0.0.0/8"]
ports = [80]
protos = ["tcp", "udp"]
"#,
        ),
        (
            "non_ip",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "veth"
non_ip = "pass"
parse_failure = "drop"

[veth.symmetric]
nets = ["10.0.0.0/8"]
ports = [80]
protos = ["tcp"]
"#,
        ),
        (
            "parse_failure",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "veth"
non_ip = "drop"
parse_failure = "pass"

[veth.symmetric]
nets = ["10.0.0.0/8"]
ports = [80]
protos = ["tcp"]
"#,
        ),
        (
            "archive_filter",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "all"
non_ip = "drop"
parse_failure = "drop"

[veth.symmetric]
nets = ["10.0.0.0/8"]
ports = [80]
protos = ["tcp"]
"#,
        ),
    ];
    for (label, candidate) in candidates {
        assert_eq!(
            restart_fields(VETH_BASE, candidate),
            Vec::<&str>::new(),
            "{label} must be hot-updatable without restarting capture"
        );
    }
}

#[test]
fn restart_only_fields_are_reported_exactly() {
    let cases = [
        (
            "iface",
            r#"
iface = "eth1"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
"#,
            vec!["iface"],
        ),
        (
            "output",
            r#"
iface = "eth0"
output = "/var/tmp/other.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
"#,
            vec!["output"],
        ),
        (
            "snaplen",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 2000
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
"#,
            vec!["snaplen"],
        ),
        (
            "ring buffer",
            r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "128MB"
stats_interval = 1
filter = "port=80"
"#,
            vec!["ring_buffer"],
        ),
    ];
    for (label, candidate, expected) in cases {
        assert_eq!(
            restart_fields(USERS_FILTER_BASE, candidate),
            expected,
            "{label} must require a restart"
        );
    }
}

#[test]
fn switching_between_userspace_filter_and_veth_requires_a_restart() {
    assert_eq!(
        restart_fields(USERS_FILTER_BASE, VETH_BASE),
        vec!["veth"],
        "enabling veth changes the capture path"
    );
    assert_eq!(
        restart_fields(VETH_BASE, USERS_FILTER_BASE),
        vec!["veth"],
        "disabling veth changes the capture path"
    );
}

#[test]
fn engine_add_or_remove_is_restart_required() {
    // 06 §5 allows a worker to report `restart_required` when a veth engine
    // change cannot be applied live. This implementation binds queues and
    // sender threads at startup, so adding/removing an engine must surface the
    // exact field instead of silently ignoring it.
    let candidate = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "veth"

[veth.symmetric]
nets = ["10.0.0.0/8"]
ports = [80]
protos = ["tcp"]

[[veth.engine]]
name = "engine-zeek"
iface = "nsmbit-zeek"

[[veth.engine]]
name = "engine-extra"
iface = "nsmbit-extra"
"#;
    assert_eq!(restart_fields(VETH_BASE, candidate), vec!["veth.engine"]);
}

#[test]
fn queue_depth_and_mtu_check_are_restart_required() {
    let deeper = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "veth"
queue_depth = 8192

[veth.symmetric]
nets = ["10.0.0.0/8"]
ports = [80]
protos = ["tcp"]
"#;
    assert_eq!(restart_fields(VETH_BASE, deeper), vec!["veth.queue_depth"]);

    let no_mtu_check = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1

[veth]
filter = "symmetric"
archive_filter = "veth"
mtu_check = false

[veth.symmetric]
nets = ["10.0.0.0/8"]
ports = [80]
protos = ["tcp"]
"#;
    assert_eq!(
        restart_fields(VETH_BASE, no_mtu_check),
        vec!["veth.mtu_check"]
    );
}

#[test]
fn multiple_restart_fields_are_reported_together() {
    let candidate = r#"
iface = "eth1"
output = "/var/tmp/other.pcapng"
snaplen = 2000
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "128MB"
stats_interval = 1
filter = "port=80"
"#;
    assert_eq!(
        restart_fields(USERS_FILTER_BASE, candidate),
        vec!["iface", "output", "snaplen", "ring_buffer"]
    );
}

#[test]
fn stats_and_stats_path_are_restart_classified() {
    // The stats journal is bound when the worker opens the session: enabling
    // or disabling it, and changing its path, appears as `stats_path` in
    // `restart_required` (06 §5, issue #26 P2-6). `stats_interval` stays hot
    // and is covered by the userspace hot-field test above.
    let stats_derived = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
stats = true
"#;
    let stats_configured = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
stats = true
stats_path = "/var/tmp/base.stats.jsonl"
"#;
    let stats_explicit_false = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
stats = false
"#;

    assert_eq!(
        restart_fields(USERS_FILTER_BASE, stats_derived),
        vec!["stats_path"],
        "enabling the derived stats journal requires a restart"
    );
    assert_eq!(
        restart_fields(stats_derived, stats_configured),
        vec!["stats_path"],
        "moving the stats journal from derived to configured requires a restart"
    );
    assert_eq!(
        restart_fields(stats_configured, stats_derived),
        vec!["stats_path"],
        "moving the stats journal back to derived requires a restart"
    );
    assert_eq!(
        restart_fields(stats_derived, USERS_FILTER_BASE),
        vec!["stats_path"],
        "disabling the stats journal requires a restart"
    );
    assert_eq!(
        restart_fields(USERS_FILTER_BASE, stats_explicit_false),
        Vec::<&str>::new(),
        "spelling out stats = false when stats is already off is not a restart"
    );
}

#[test]
fn memory_and_ring_budget_are_restart_classified() {
    // D-072: the memory hard limit and the aggregate ring budget are fixed when
    // the worker starts (the RSS guard and ring mappings are bound to them), so
    // changing either must appear as restart_required instead of being
    // silently ignored by a hot reload.
    let memory_base = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
memory_limit_mib = 1024
"#;
    let memory_changed = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
memory_limit_mib = 2048
"#;
    let ring_budget_changed = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
memory_limit_mib = 1024
ring_budget_mib = 192
"#;
    let default_fraction_spelled_out = r#"
iface = "eth0"
output = "/var/tmp/base.pcapng"
snaplen = 1500
duration = 60
max_file_size = "1GB"
reserve_size = "0"
ring_buffer = "64MB"
stats_interval = 1
filter = "port=80"
memory_limit_fraction = 0.25
"#;

    assert_eq!(
        restart_fields(memory_base, memory_changed),
        vec!["memory_limit"],
        "changing the memory hard limit requires a restart"
    );
    assert_eq!(
        restart_fields(memory_base, ring_budget_changed),
        vec!["ring_budget"],
        "changing the aggregate ring budget override requires a restart"
    );
    assert_eq!(
        restart_fields(USERS_FILTER_BASE, default_fraction_spelled_out),
        Vec::<&str>::new(),
        "spelling out the default 0.25 fraction is not a restart"
    );
}
