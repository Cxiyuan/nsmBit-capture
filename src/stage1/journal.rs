//! `.stats.jsonl` structured event stream (schema version 1).
//!
//! Four event types are defined for the first version: `start`, periodical
//! `stats`, `stop` and `error`. Each line is one complete JSON object, written
//! with a single `write_all` + flush so an engine tailing the file never sees a
//! half line. The file is created owner-only (0600).

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde_json::{json, Value};

use super::filter::PacketFilter;
use super::meta::CaptureStats;
use super::SCHEMA_VERSION;
use crate::error::{io as io_error, ProbeError};
use crate::sysinfo;

const PRIVATE_MODE: u32 = 0o600;

pub struct StatsJournal {
    file: File,
    path: PathBuf,
    session_id: String,
}

impl StatsJournal {
    pub fn create(path: &Path, session_id: &str) -> Result<Self, ProbeError> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(PRIVATE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| {
                io_error(format!(
                    "cannot create stats event file {}: {error}",
                    path.display()
                ))
            })?;
        // `mode` is masked by the umask; force exactly 0600.
        file.set_permissions(std::fs::Permissions::from_mode(PRIVATE_MODE))
            .map_err(|error| {
                io_error(format!(
                    "cannot set permissions on stats event file {}: {error}",
                    path.display()
                ))
            })?;
        Ok(Self {
            file,
            path: path.to_path_buf(),
            session_id: session_id.to_string(),
        })
    }

    pub fn start(
        &mut self,
        interface: &str,
        xdp_mode: &str,
        snaplen: u32,
        filter: Option<&PacketFilter>,
    ) -> Result<(), ProbeError> {
        self.emit(&json!({
            "event": "start",
            "schema_version": SCHEMA_VERSION,
            "session_id": self.session_id,
            "ts": now_utc(),
            "interface": interface,
            "xdp_mode": xdp_mode,
            "snaplen": snaplen,
            "filter": filter.map(PacketFilter::to_json),
        }))
    }

    pub fn stats(&mut self, stats: &CaptureStats, elapsed_seconds: u64) -> Result<(), ProbeError> {
        self.stats_with_shutdown(stats, elapsed_seconds, 0)
    }

    /// Periodic `stats` event with the current shutdown backlog count.
    ///
    /// The count is zero until the capture starts stopping; the final `stop`
    /// event carries the number of records that were still queued after the
    /// bounded drain (issue #4).
    pub fn stats_with_shutdown(
        &mut self,
        stats: &CaptureStats,
        elapsed_seconds: u64,
        shutdown_drops: u64,
    ) -> Result<(), ProbeError> {
        self.stats_with_veth(stats, elapsed_seconds, shutdown_drops, None)
    }

    /// Periodic `stats` event with the process-wide veth snapshot (stage 4).
    pub fn stats_with_veth(
        &mut self,
        stats: &CaptureStats,
        elapsed_seconds: u64,
        shutdown_drops: u64,
        veth: Option<&Value>,
    ) -> Result<(), ProbeError> {
        self.emit(&json!({
            "event": "stats",
            "schema_version": SCHEMA_VERSION,
            "session_id": self.session_id,
            "ts": now_utc(),
            "elapsed_seconds": elapsed_seconds,
            "stats": {
                "packets": stats.packets,
                "bytes": stats.bytes,
                "drops": stats.drops,
                "shutdown_drops": shutdown_drops,
            },
            "veth": veth,
        }))
    }

    pub fn stop(
        &mut self,
        stats: &CaptureStats,
        duration_seconds: u64,
        exit_reason: &str,
    ) -> Result<(), ProbeError> {
        self.stop_with_shutdown(stats, duration_seconds, exit_reason, 0)
    }

    /// Final `stop` event including records that could not be drained before
    /// shutdown (issue #4).
    pub fn stop_with_shutdown(
        &mut self,
        stats: &CaptureStats,
        duration_seconds: u64,
        exit_reason: &str,
        shutdown_drops: u64,
    ) -> Result<(), ProbeError> {
        self.stop_with_veth(
            stats,
            duration_seconds,
            exit_reason,
            shutdown_drops,
            None,
        )
    }

    /// Final `stop` event with the process-wide veth snapshot (stage 4).
    pub fn stop_with_veth(
        &mut self,
        stats: &CaptureStats,
        duration_seconds: u64,
        exit_reason: &str,
        shutdown_drops: u64,
        veth: Option<&Value>,
    ) -> Result<(), ProbeError> {
        self.emit(&json!({
            "event": "stop",
            "schema_version": SCHEMA_VERSION,
            "session_id": self.session_id,
            "ts": now_utc(),
            "duration_seconds": duration_seconds,
            "stats": {
                "packets": stats.packets,
                "bytes": stats.bytes,
                "drops": stats.drops,
                "shutdown_drops": shutdown_drops,
            },
            "exit_reason": exit_reason,
            "veth": veth,
        }))
    }

    pub fn error(&mut self, exit_reason: &str, message: &str) -> Result<(), ProbeError> {
        self.emit(&json!({
            "event": "error",
            "schema_version": SCHEMA_VERSION,
            "session_id": self.session_id,
            "ts": now_utc(),
            "exit_reason": exit_reason,
            "message": message,
        }))
    }

    fn emit(&mut self, value: &Value) -> Result<(), ProbeError> {
        let mut line = serde_json::to_vec(value).map_err(|error| {
            io_error(format!(
                "cannot serialise an event for {}: {error}",
                self.path.display()
            ))
        })?;
        line.push(b'\n');
        self.file
            .write_all(&line)
            .and_then(|()| self.file.flush())
            .map_err(|error| {
                io_error(format!(
                    "cannot append to stats event file {}: {error}",
                    self.path.display()
                ))
            })
    }
}

fn now_utc() -> String {
    sysinfo::format_utc(SystemTime::now())
}
