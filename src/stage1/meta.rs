//! `.meta.json` session metadata contract (schema version 1).
//!
//! The file is written once as `"status": "running"` before the capture loop
//! starts and atomically replaced with the final state on exit. Both writes go
//! through a 0600 temporary sibling and `rename(2)`, so an engine polling the
//! path always sees a complete JSON document and never a partially written one.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde_json::{json, Value};

use super::filter::PacketFilter;
use super::SCHEMA_VERSION;
use crate::error::{internal, io as io_error, ProbeError};
use crate::model::Mode;
use crate::sysinfo;

/// Counters shared by `.meta.json`, `.stats.jsonl` and the screen summary.
#[derive(Debug, Clone, Copy, Default)]
pub struct CaptureStats {
    /// Packets written to the pcapng file.
    pub packets: u64,
    /// Captured bytes written to the pcapng file (snaplen-limited).
    pub bytes: u64,
    /// Total drops: ring-buffer replicas dropped in the kernel plus replicas
    /// the userspace process could not parse.
    pub drops: u64,
    /// Replica records that failed to parse in userspace.
    pub user_drops: u64,
    /// Packets read from the ring buffer but rejected by the userspace filter.
    /// They are not drops: the original traffic is still passed.
    pub filtered: u64,
}

/// Immutable description of one capture session.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub output: PathBuf,
    pub meta_path: PathBuf,
    pub stats_jsonl: Option<PathBuf>,
    pub session_id: String,
    pub interface: String,
    pub xdp_mode: Mode,
    pub promisc: bool,
    pub snaplen: u32,
    pub ring_buffer_bytes: u32,
    pub filter: Option<PacketFilter>,
}

impl SessionInfo {
    /// `foo.pcapng` -> `foo.meta.json`, next to the capture file.
    pub fn meta_path_for(output: &Path) -> PathBuf {
        output.with_extension("meta.json")
    }

    pub fn write_running(
        &self,
        stats: &CaptureStats,
        start: SystemTime,
        elapsed: Duration,
    ) -> Result<(), ProbeError> {
        self.write_running_with_veth(stats, start, elapsed, None)
    }

    /// Running metadata with the process-wide veth snapshot (stage 4).
    pub fn write_running_with_veth(
        &self,
        stats: &CaptureStats,
        start: SystemTime,
        elapsed: Duration,
        veth: Option<&Value>,
    ) -> Result<(), ProbeError> {
        self.write(&self.render(
            stats,
            start,
            None,
            elapsed.as_secs(),
            None,
            None,
            0,
            veth,
        ))
    }

    /// Final metadata without a shutdown backlog count (schema-v1 callers).
    pub fn write_final(
        &self,
        stats: &CaptureStats,
        start: SystemTime,
        end: SystemTime,
        exit_reason: &str,
        error: Option<&str>,
    ) -> Result<(), ProbeError> {
        self.write_final_with_shutdown(stats, start, end, exit_reason, error, 0)
    }

    /// Final metadata with the number of records that were still queued when
    /// the capture stopped and could not be written to the pcapng file
    /// (issue #4). The count is reported under `stats.shutdown_drops`; it is
    /// separate from `stats.drops` (kernel ring-buffer drops plus malformed
    /// userspace records) so existing consumers keep their accounting.
    pub fn write_final_with_shutdown(
        &self,
        stats: &CaptureStats,
        start: SystemTime,
        end: SystemTime,
        exit_reason: &str,
        error: Option<&str>,
        shutdown_drops: u64,
    ) -> Result<(), ProbeError> {
        self.write_final_with_veth(
            stats,
            start,
            end,
            exit_reason,
            error,
            shutdown_drops,
            None,
        )
    }

    /// Final metadata with the process-wide veth snapshot (stage 4).
    ///
    /// The veth counters are a live snapshot taken when this session finishes;
    /// for multi-port captures the authoritative total is the process-level
    /// `veth_complete` line printed after the delivery threads stop.
    #[allow(clippy::too_many_arguments)]
    pub fn write_final_with_veth(
        &self,
        stats: &CaptureStats,
        start: SystemTime,
        end: SystemTime,
        exit_reason: &str,
        error: Option<&str>,
        shutdown_drops: u64,
        veth: Option<&Value>,
    ) -> Result<(), ProbeError> {
        let duration = end
            .duration_since(start)
            .unwrap_or(Duration::ZERO)
            .as_secs();
        self.write(&self.render(
            stats,
            start,
            Some(end),
            duration,
            Some(exit_reason),
            error,
            shutdown_drops,
            veth,
        ))
    }
    #[allow(clippy::too_many_arguments)]
    fn render(
        &self,
        stats: &CaptureStats,
        start: SystemTime,
        end: Option<SystemTime>,
        duration_seconds: u64,
        exit_reason: Option<&str>,
        error: Option<&str>,
        shutdown_drops: u64,
        veth: Option<&Value>,
    ) -> Value {
        json!({
            "schema_version": SCHEMA_VERSION,
            "tool_version": env!("CARGO_PKG_VERSION"),
            "session_id": self.session_id,
            "status": if end.is_some() { "finished" } else { "running" },
            "start_time_utc": sysinfo::format_utc(start),
            "end_time_utc": end.map(sysinfo::format_utc),
            "interface": self.interface,
            "xdp_mode": self.xdp_mode.as_str(),
            "promisc": self.promisc,
            "snaplen": self.snaplen,
            "ring_buffer_bytes": self.ring_buffer_bytes,
            "filter": self.filter.as_ref().map(PacketFilter::to_json),
            "veth": veth,
            "stats": {
                "packets": stats.packets,
                "bytes": stats.bytes,
                "drops": stats.drops,
                "shutdown_drops": shutdown_drops,
                "duration_seconds": duration_seconds,
            },
            "exit_reason": exit_reason,
            "files": {
                "pcapng": self.output.display().to_string(),
                "stats_jsonl": self
                    .stats_jsonl
                    .as_ref()
                    .map(|path| path.display().to_string()),
            },
            "error": error,
        })
    }

    fn write(&self, value: &Value) -> Result<(), ProbeError> {
        let bytes = serde_json::to_vec(value).map_err(|error| {
            internal(format!(
                "failed to serialise {}: {error}",
                self.meta_path.display()
            ))
        })?;
        write_json_atomic(&self.meta_path, &bytes)
    }
}

/// Writes `bytes` plus a trailing newline to `path` via a 0600 temporary file
/// and an atomic rename, so readers never observe a partial document.
pub fn write_json_atomic(path: &Path, bytes: &[u8]) -> Result<(), ProbeError> {
    let (mut file, temp_path) = crate::private_file::create_private_temp(path)
        .map_err(|error| io_error(format!("cannot create {}: {error}", path.display())))?;

    let write_result = file
        .write_all(bytes)
        .and_then(|()| file.write_all(b"\n"))
        .and_then(|()| file.flush())
        .and_then(|()| file.sync_all());
    drop(file);

    if let Err(error) = write_result {
        let _ = std::fs::remove_file(&temp_path);
        return Err(io_error(format!(
            "cannot write {}: {error}",
            path.display()
        )));
    }

    std::fs::rename(&temp_path, path).map_err(|error| {
        let _ = std::fs::remove_file(&temp_path);
        io_error(format!(
            "cannot move metadata into place at {}: {error}",
            path.display()
        ))
    })
}
