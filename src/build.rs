// Build script for the stage-0 probe.
//
// The eBPF program is written in C and compiled with clang for the `bpf`
// target. Keeping the program in C lets aya and libbpf-rs load exactly the
// same object, which makes the backend comparison fair, and avoids depending
// on a nightly Rust toolchain plus a `bpfel-unknown-none` build of `core`.
//
// The build fails loudly when clang is missing or the verifier-facing object
// cannot be produced; there is no silent fallback.

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Ring-buffer capacities the stage-1 CLI can select. Each one is baked into a
/// separate eBPF object because a BPF ring buffer's `max_entries` is fixed when
/// the map is created. The stage-0 probe keeps using the plain object (8 MiB).
const STAGE1_RING_BUFFER_SIZES: [u32; 2] = [67_108_864, 134_217_728];

fn main() {
    println!("cargo:rerun-if-changed=src/ebpf/xdp_capture.c");
    println!("cargo:rerun-if-env-changed=CLANG");

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set by cargo"));
    let source = Path::new("src/ebpf/xdp_capture.c");
    let clang = env::var("CLANG").unwrap_or_else(|_| "clang".to_string());

    // The stage-0 object keeps the C file's own default (8 MiB). It must stay
    // unchanged because the committed contract tests pin RING_BUFFER_BYTES.
    compile_object(&clang, source, &out_dir.join("xdp_capture.o"), None);
    for size in STAGE1_RING_BUFFER_SIZES {
        compile_object(
            &clang,
            source,
            &out_dir.join(format!("xdp_capture_ring_{size}.o")),
            Some(size),
        );
    }

    // The userspace constants that mirror the eBPF program must never drift
    // from the C source. Generate them from the `#define`s so the C file is the
    // single source of truth, and fail the build loudly if a define is missing
    // or not a plain decimal literal.
    let source_text = std::fs::read_to_string(source)
        .unwrap_or_else(|error| panic!("cannot read {}: {error}", source.display()));
    let ring_buffer_bytes = u32_define(&source_text, "RING_BUFFER_BYTES");
    let stage1_ring_buffer_bytes = u32_define(&source_text, "STAGE1_RING_BUFFER_BYTES");
    let ring_buffer_bytes_max = u32_define(&source_text, "RING_BUFFER_BYTES_MAX");
    let record_header_len = usize_define(&source_text, "RECORD_HEADER_BYTES");
    let default_snaplen = u32_define(&source_text, "DEFAULT_SNAPLEN");
    let max_snaplen = u32_define(&source_text, "MAX_CAPTURE_BYTES");

    // Stage-4 XDP filter contract constants. Generating them from the C file
    // keeps the eBPF program and the userspace map setup / record decoding from
    // drifting apart.
    let filter_mode_disabled = u32_define(&source_text, "FILTER_MODE_DISABLED");
    let filter_mode_all = u32_define(&source_text, "FILTER_MODE_ALL");
    let filter_mode_symmetric = u32_define(&source_text, "FILTER_MODE_SYMMETRIC");
    let filter_mode_mask = u32_define(&source_text, "FILTER_MODE_MASK");
    let cfg_archive_all = u32_define(&source_text, "CFG_ARCHIVE_ALL");
    let cfg_nets_v4 = u32_define(&source_text, "CFG_NETS_V4");
    let cfg_nets_v6 = u32_define(&source_text, "CFG_NETS_V6");
    let cfg_ports = u32_define(&source_text, "CFG_PORTS");
    let cfg_protos = u32_define(&source_text, "CFG_PROTOS");
    let cfg_non_ip_pass = u32_define(&source_text, "CFG_NON_IP_PASS");
    let cfg_parse_failure_pass = u32_define(&source_text, "CFG_PARSE_FAILURE_PASS");
    let record_orig_len_mask = u32_define(&source_text, "RECORD_ORIG_LEN_MASK");
    let record_flag_shift = u32_define(&source_text, "RECORD_FLAG_SHIFT");
    let record_flag_match = u32_define(&source_text, "RECORD_FLAG_MATCH");
    let record_category_shift = u32_define(&source_text, "RECORD_CATEGORY_SHIFT");
    let xdp_counter_count = usize_define(&source_text, "XDP_COUNTER_COUNT");
    let c_evaluated = usize_define(&source_text, "C_EVALUATED");
    let c_passed = usize_define(&source_text, "C_PASSED");
    let c_filtered = usize_define(&source_text, "C_FILTERED");
    let c_non_ip = usize_define(&source_text, "C_NON_IP");
    let c_non_ip_dropped = usize_define(&source_text, "C_NON_IP_DROPPED");
    let c_parse_failure = usize_define(&source_text, "C_PARSE_FAILURE");
    let c_parse_failure_dropped = usize_define(&source_text, "C_PARSE_FAILURE_DROPPED");
    let c_no_ports = usize_define(&source_text, "C_NO_PORTS");
    let c_truncated_headers = usize_define(&source_text, "C_TRUNCATED_HEADERS");

    assert!(
        default_snaplen <= max_snaplen,
        "DEFAULT_SNAPLEN ({default_snaplen}) must not exceed MAX_CAPTURE_BYTES ({max_snaplen})"
    );
    assert!(
        stage1_ring_buffer_bytes <= ring_buffer_bytes_max,
        "STAGE1_RING_BUFFER_BYTES ({stage1_ring_buffer_bytes}) must not exceed \
         RING_BUFFER_BYTES_MAX ({ring_buffer_bytes_max})"
    );
    assert!(
        STAGE1_RING_BUFFER_SIZES
            .iter()
            .all(|size| *size <= ring_buffer_bytes_max),
        "a compiled stage-1 ring buffer size exceeds RING_BUFFER_BYTES_MAX"
    );
    assert!(
        record_orig_len_mask & (0xffu32 << record_flag_shift) == 0,
        "record flag byte overlaps RECORD_ORIG_LEN_MASK"
    );
    assert!(
        xdp_counter_count > c_truncated_headers,
        "XDP_COUNTER_COUNT does not cover every counter index"
    );

    let generated = format!(
        "// Generated by src/build.rs from src/ebpf/xdp_capture.c. Do not edit.\n\
         pub const RING_BUFFER_BYTES: u32 = {ring_buffer_bytes};\n\
         pub const STAGE1_RING_BUFFER_BYTES: u32 = {stage1_ring_buffer_bytes};\n\
         pub const RING_BUFFER_BYTES_MAX: u32 = {ring_buffer_bytes_max};\n\
         pub const RECORD_HEADER_LEN: usize = {record_header_len};\n\
         pub const DEFAULT_SNAPLEN: u32 = {default_snaplen};\n\
         pub const MAX_SNAPLEN: u32 = {max_snaplen};\n\
         pub const FILTER_MODE_DISABLED: u32 = {filter_mode_disabled};\n\
         pub const FILTER_MODE_ALL: u32 = {filter_mode_all};\n\
         pub const FILTER_MODE_SYMMETRIC: u32 = {filter_mode_symmetric};\n\
         pub const FILTER_MODE_MASK: u32 = {filter_mode_mask};\n\
         pub const CFG_ARCHIVE_ALL: u32 = {cfg_archive_all};\n\
         pub const CFG_NETS_V4: u32 = {cfg_nets_v4};\n\
         pub const CFG_NETS_V6: u32 = {cfg_nets_v6};\n\
         pub const CFG_PORTS: u32 = {cfg_ports};\n\
         pub const CFG_PROTOS: u32 = {cfg_protos};\n\
         pub const CFG_NON_IP_PASS: u32 = {cfg_non_ip_pass};\n\
         pub const CFG_PARSE_FAILURE_PASS: u32 = {cfg_parse_failure_pass};\n\
         pub const RECORD_ORIG_LEN_MASK: u32 = {record_orig_len_mask};\n\
         pub const RECORD_FLAG_SHIFT: u32 = {record_flag_shift};\n\
         pub const RECORD_FLAG_MATCH: u32 = {record_flag_match};\n\
         pub const RECORD_CATEGORY_SHIFT: u32 = {record_category_shift};\n\
         pub const XDP_COUNTER_COUNT: usize = {xdp_counter_count};\n\
         pub const C_EVALUATED: usize = {c_evaluated};\n\
         pub const C_PASSED: usize = {c_passed};\n\
         pub const C_FILTERED: usize = {c_filtered};\n\
         pub const C_NON_IP: usize = {c_non_ip};\n\
         pub const C_NON_IP_DROPPED: usize = {c_non_ip_dropped};\n\
         pub const C_PARSE_FAILURE: usize = {c_parse_failure};\n\
         pub const C_PARSE_FAILURE_DROPPED: usize = {c_parse_failure_dropped};\n\
         pub const C_NO_PORTS: usize = {c_no_ports};\n\
         pub const C_TRUNCATED_HEADERS: usize = {c_truncated_headers};\n"
    );
    let generated_path = out_dir.join("ebpf_constants.rs");
    std::fs::write(&generated_path, generated)
        .unwrap_or_else(|error| panic!("cannot write {}: {error}", generated_path.display()));
}

/// Compiles `source` for the `bpf` target. `ring_buffer_bytes` overrides the
/// ring-buffer map capacity at compile time when present.
fn compile_object(clang: &str, source: &Path, object: &Path, ring_buffer_bytes: Option<u32>) {
    let mut command = Command::new(clang);
    command.args(["-O2", "-g", "-target", "bpfel", "-Wall", "-c"]);
    if let Some(size) = ring_buffer_bytes {
        command.arg(format!("-DRING_BUFFER_BYTES={size}"));
    }
    let output = command
        .arg(source)
        .arg("-o")
        .arg(object)
        .output()
        .unwrap_or_else(|error| {
            panic!("failed to run `{clang}`: {error}. Install clang (14 or newer) or set CLANG.")
        });

    if !output.status.success() {
        panic!(
            "clang failed to compile {} into {} (exit {:?})\nstdout:\n{}\nstderr:\n{}",
            source.display(),
            object.display(),
            output.status.code(),
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    if !object.is_file() {
        panic!(
            "clang reported success but {} was not produced",
            object.display()
        );
    }
}

fn u32_define(source: &str, name: &str) -> u32 {
    u32::try_from(c_define_u64(source, name))
        .unwrap_or_else(|_| panic!("#define {name} does not fit in u32"))
}

fn usize_define(source: &str, name: &str) -> usize {
    usize::try_from(c_define_u64(source, name))
        .unwrap_or_else(|_| panic!("#define {name} does not fit in usize"))
}

fn c_define_u64(source: &str, name: &str) -> u64 {
    for line in source.lines() {
        let Some(rest) = line.trim_start().strip_prefix("#define") else {
            continue;
        };
        let mut parts = rest.trim_start().splitn(2, char::is_whitespace);
        if parts.next() != Some(name) {
            continue;
        }
        let raw = parts.next().unwrap_or("").trim();
        let literal = raw.trim_end_matches(&['u', 'U', 'l', 'L'][..]);
        return literal.parse().unwrap_or_else(|error| {
            panic!(
                "src/ebpf/xdp_capture.c: #define {name} must be a decimal integer literal, got {raw:?}: {error}"
            )
        });
    }
    panic!("src/ebpf/xdp_capture.c is missing #define {name}");
}
