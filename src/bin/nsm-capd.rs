//! `nsm-capd`: long-running capture supervisor and local management API.

use std::path::PathBuf;
use std::time::Duration;

use clap::Parser;

use nsmbit_probe::daemon::{self, DaemonOptions};

#[derive(Debug, Parser)]
#[command(
    name = "nsm-capd",
    version,
    about = "Supervise one nsm-cap capture worker and serve the local management API",
    long_about = "nsm-capd supervises one nsm-cap capture worker, exposes an HTTP/JSON API over a \
                  local Unix socket (/nsm-cap/v1/...), validates and atomically persists \
                  configuration edits, and applies hot-reloadable changes without interrupting \
                  capture. It never listens on TCP and never restarts a crashed worker \
                  automatically."
)]
struct Cli {
    /// TOML configuration managed by the daemon.
    #[arg(long, value_name = "PATH", default_value = "/etc/nsm-cap/nsm-cap.toml")]
    config: PathBuf,

    /// Unix socket for the management API.
    #[arg(
        long,
        value_name = "PATH",
        default_value = "/run/nsm-cap/nsm-capd.sock"
    )]
    socket: PathBuf,

    /// Directory for the single-instance lock and PID file (0700).
    #[arg(long, value_name = "DIR", default_value = "/run/nsm-cap")]
    run_dir: PathBuf,

    /// Capture worker binary. Defaults to `nsm-cap` next to this executable, or
    /// the NSM_CAP_WORKER_BIN environment variable.
    #[arg(long, value_name = "PATH")]
    worker: Option<PathBuf>,

    /// Seconds to wait for a graceful worker stop before reporting an error.
    #[arg(
        long,
        value_name = "SECONDS",
        default_value_t = 30,
        value_parser = clap::value_parser!(u64).range(1..=300)
    )]
    stop_timeout: u64,
}

fn main() {
    let cli = Cli::parse();
    let mut options = DaemonOptions::new(cli.config, cli.socket, cli.run_dir);
    options.worker_bin = cli.worker;
    options.stop_timeout = Duration::from_secs(cli.stop_timeout);

    if let Err(error) = daemon::run(options) {
        eprintln!("error: {error}");
        std::process::exit(error.exit_code());
    }
}
