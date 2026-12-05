//! Shared entry point for the capture CLI binaries.
//!
//! This file is compiled into each capture binary (`nsm-cap` and the deprecated
//! `nsmbit` wrapper) but is not part of the library, so the stage-0
//! `nsmbit-probe` binary keeps exactly one embedded eBPF object.

use std::path::Path;

use clap::{CommandFactory, FromArgMatches};

use nsmbit_probe::model::{RING_BUFFER_BYTES_MAX, STAGE1_RING_BUFFER_BYTES};
use nsmbit_probe::stage1::cli::{Cli, ExplicitFlags};
use nsmbit_probe::stage1::{self, RingBufferObject};

/// The eBPF objects embedded in the capture binary.
///
/// Each one is the same program with a different compile-time ring-buffer
/// capacity (the map size is fixed when the object is loaded).
fn ring_buffer_objects() -> [RingBufferObject; 2] {
    [
        RingBufferObject {
            bytes: STAGE1_RING_BUFFER_BYTES,
            object: ::aya::include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/xdp_capture_ring_67108864.o"
            )),
        },
        RingBufferObject {
            bytes: RING_BUFFER_BYTES_MAX,
            object: ::aya::include_bytes_aligned!(concat!(
                env!("OUT_DIR"),
                "/xdp_capture_ring_134217728.o"
            )),
        },
    ]
}

pub fn main() {
    // Parsing through `ArgMatches` keeps the information clap would otherwise
    // lose: which options the operator actually typed. Only those override a
    // --config file; documentation defaults must not shadow configured values.
    //
    // The same code backs `nsm-cap` (current component name) and the deprecated
    // `nsmbit` wrapper; the displayed program name follows argv[0] so each
    // binary reports itself correctly.
    let display_name = std::env::args()
        .next()
        .and_then(|path| {
            Path::new(&path)
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_string)
        })
        .filter(|name| name == "nsm-cap")
        .map(|_| "nsm-cap")
        .unwrap_or("nsmbit");
    let matches = Cli::command().name(display_name).get_matches();
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(cli) => cli,
        Err(error) => error.exit(),
    };
    let explicit = matches
        .subcommand_matches("capture")
        .map(ExplicitFlags::from_matches)
        .unwrap_or_default();
    let objects = ring_buffer_objects();

    let result = match cli.command {
        stage1::cli::Command::Capture(args) => stage1::run(args, &explicit, &objects),
    };

    match result {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("error: {error}");
            std::process::exit(error.exit_code());
        }
    }
}
