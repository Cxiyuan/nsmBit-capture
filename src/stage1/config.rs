//! TOML configuration file support for `nsmbit capture`.
//!
//! The file is a flat table of the same settings the command line accepts.
//! Explicit command-line flags override the file; see [`super::cli`] and
//! `nsm-cap.toml.example` for the documented keys.
//!
//! Unknown keys and type mismatches are rejected by serde with the offending
//! line, so a mistyped option never silently falls back to a default.

use std::ffi::CString;
use std::fs::OpenOptions;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::limits::{self, MAX_FILE_SIZE_BYTES_DEFAULT};
use super::veth::VethFileConfig;
use crate::error::{usage, ProbeError};
use crate::model::{RING_BUFFER_BYTES_MAX, STAGE1_RING_BUFFER_BYTES};

/// Raw `--config` file contents. Every key is optional; missing keys fall back
/// to the command-line/default value.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    /// Multi-port capture: one `[[capture]]` table per mirror interface.
    ///
    /// When this array is present the flat `iface`/`output`/`filter`/`stats`
    /// keys at the top level are rejected, because they would be ambiguous.
    /// Shared runtime settings (`duration`, `max_file_size`, `snaplen`,
    /// `reserve_size`, `ring_buffer`, `stats_interval`) stay at the top level
    /// and act as defaults for every port.
    pub capture: Option<Vec<CapturePort>>,
    /// Stage-4 veth delivery to the analysis engines (optional).
    ///
    /// When present and enabled, the top-level `filter` key and per-port
    /// `[[capture]].filter` are rejected: the symmetric `[veth.symmetric]` rule
    /// is a single filter shared by the engine copies and (by default) the
    /// pcapng archive.
    pub veth: Option<VethFileConfig>,
    /// Mirror/SPAN interface, for example `"ens192"`.
    pub iface: Option<String>,
    /// Output pcapng path, for example `"/var/tmp/mirror.pcapng"`.
    pub output: Option<PathBuf>,
    /// Bytes of each frame to keep (`64..=65535`).
    pub snaplen: Option<u32>,
    /// Userspace filter expression, same grammar as `--filter`.
    pub filter: Option<String>,
    /// Capture duration in seconds (`1..=3600`).
    pub duration: Option<u64>,
    /// Single-file size limit, with the `--max-file-size` syntax.
    pub max_file_size: Option<String>,
    /// Free-space reserve, with the `--reserve-size` syntax.
    pub reserve_size: Option<String>,
    /// Ring buffer capacity: `"64MB"` (default) or `"128MB"` (maximum).
    pub ring_buffer: Option<String>,
    /// Memory hard limit in MiB; mutually exclusive with
    /// `memory_limit_fraction`.
    pub memory_limit_mib: Option<u64>,
    /// Memory hard limit as a fraction of MemTotal (default 0.25).
    pub memory_limit_fraction: Option<f64>,
    /// Optional aggregate multi-port ring budget override in MiB.
    pub ring_budget_mib: Option<u64>,
    /// Enable (`true`) or disable (`false`) the `.stats.jsonl` event stream.
    pub stats: Option<bool>,
    /// `.stats.jsonl` path; required when `stats` is enabled.
    pub stats_path: Option<PathBuf>,
    /// Seconds between periodic `stats` events (`1..=300`).
    pub stats_interval: Option<u64>,
}

/// One `[[capture]]` table in a multi-port configuration file.
///
/// `iface` and `output` are mandatory; every other key falls back to the
/// top-level shared setting (`snaplen`, `ring_buffer`) or to the documented
/// default.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturePort {
    /// Mirror/SPAN interface for this capture port.
    pub iface: String,
    /// Output pcapng path for this capture port.
    pub output: PathBuf,
    /// Optional per-port snaplen override.
    pub snaplen: Option<u32>,
    /// Optional per-port userspace filter.
    pub filter: Option<String>,
    /// Optional per-port ring buffer capacity (`"64MB"` or `"128MB"`).
    pub ring_buffer: Option<String>,
    /// Optional per-port `.stats.jsonl` switch.
    pub stats: Option<bool>,
    /// Optional per-port `.stats.jsonl` path.
    pub stats_path: Option<PathBuf>,
}

/// Loads and parses a TOML configuration file.
pub fn load(path: &Path) -> Result<FileConfig, ProbeError> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        usage(format!(
            "cannot read config file {}: {error}",
            path.display()
        ))
    })?;
    toml::from_str(&text)
        .map_err(|error| usage(format!("invalid config file {}: {error}", path.display())))
}

/// Validates a configured `max_file_size` with the same bounds as the flag.
pub fn max_file_size(value: &str) -> Result<u64, ProbeError> {
    let bytes = limits::parse_byte_size(value)
        .map_err(|error| usage(format!("config key `max_file_size`: {error}")))?;
    if bytes == 0 {
        return Err(usage(
            "config key `max_file_size` must be greater than zero",
        ));
    }
    if bytes > MAX_FILE_SIZE_BYTES_DEFAULT * 1024 {
        return Err(usage(format!(
            "config key `max_file_size` is unreasonably large ({}); keep it at or below 10 TiB",
            limits::format_bytes(bytes)
        )));
    }
    Ok(bytes)
}

/// Validates a configured `reserve_size`. `0` disables the guard, as on the
/// command line.
pub fn reserve_size(value: &str) -> Result<u64, ProbeError> {
    limits::parse_byte_size(value)
        .map_err(|error| usage(format!("config key `reserve_size`: {error}")))
}

/// Validates a configured `ring_buffer` against the 64/128 MiB capacities that
/// are actually compiled into the binary.
pub fn ring_buffer(value: &str) -> Result<u32, ProbeError> {
    const DEFAULT_MB: u32 = STAGE1_RING_BUFFER_BYTES / (1024 * 1024);
    const MAX_MB: u32 = RING_BUFFER_BYTES_MAX / (1024 * 1024);

    let bytes = limits::parse_byte_size(value)
        .map_err(|error| usage(format!("config key `ring_buffer`: {error}")))?;
    let bytes = u32::try_from(bytes).map_err(|_| {
        usage(format!(
            "config key `ring_buffer` is too large; the maximum is {MAX_MB}MB"
        ))
    })?;
    if bytes == STAGE1_RING_BUFFER_BYTES || bytes == RING_BUFFER_BYTES_MAX {
        Ok(bytes)
    } else {
        Err(usage(format!(
            "config key `ring_buffer` must be {DEFAULT_MB}MB (default) or {MAX_MB}MB \
             (maximum), got {}",
            limits::format_bytes(u64::from(bytes))
        )))
    }
}

/// Directory that must be writable for `path` to be created.
pub fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// `--check-config` check for the pcapng and meta paths: the target's parent
/// directory exists and is writable, without creating any file.
///
/// The runtime writers create a temporary sibling file and `rename(2)` it over
/// the final path, so an existing read-only file at the target does not block
/// the capture (only the directory permissions matter) and a symlink is
/// replaced rather than followed. The check therefore only inspects the
/// parent, exactly like the runtime path.
pub fn ensure_writable_target(path: &Path, label: &str) -> Result<(), ProbeError> {
    let parent = parent_dir(path);
    if !parent.is_dir() {
        return Err(usage(format!(
            "{label} directory {} does not exist; create it or choose another path",
            parent.display()
        )));
    }
    ensure_directory_writable(parent, label)
}

/// `--check-config` check for the `.stats.jsonl` path.
///
/// Unlike the pcapng/meta writers, `StatsJournal::create` opens the exact
/// configured path with `O_NOFOLLOW` and truncates it. A successful
/// `--check-config` must therefore reject the two cases that would later fail
/// at startup (issue #5):
///
/// * the path itself is a symbolic link (`O_NOFOLLOW` -> ELOOP);
/// * the path already exists but cannot be opened for writing (EACCES/EROFS).
///
/// The existing file is opened for writing *without* truncation, so the check
/// never changes its contents or size.
///
/// A file created by a privileged capture (for example `root:root 0600` from
/// `sudo nsmbit capture`) is intentionally rejected when `--check-config` runs
/// as another user: the runtime journal would fail the same way. The error
/// names the ownership mismatch and tells the operator to run the check with
/// the same privileges as the capture. The check never silently relaxes a
/// genuinely unwritable path just because its parent directory is writable.
pub fn ensure_stats_target(path: &Path) -> Result<(), ProbeError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() {
                return Err(usage(format!(
                    "stats path {} is a symbolic link; the stats journal is created with \
                     O_NOFOLLOW, so choose a regular file path",
                    path.display()
                )));
            }
            if file_type.is_dir() {
                return Err(usage(format!(
                    "stats path {} is a directory; pass a file path",
                    path.display()
                )));
            }
            if !file_type.is_file() {
                return Err(usage(format!(
                    "stats path {} is not a regular file; pass a regular file path",
                    path.display()
                )));
            }
            // Opening write-only without truncation proves the same permission
            // the runtime `create(true).truncate(true)` needs, and leaves the
            // file untouched. O_NOFOLLOW keeps the check aligned with runtime.
            OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map(|_| ())
                .map_err(|error| {
                    let owner_uid = metadata.uid();
                    // SAFETY: geteuid() has no preconditions and only reads the
                    // process credential.
                    let current_uid = unsafe { libc::geteuid() };
                    if error.kind() == std::io::ErrorKind::PermissionDenied
                        && owner_uid != current_uid
                    {
                        usage(format!(
                            "stats path {} is not writable by the current user (owner uid {owner_uid}, \
                             current uid {current_uid}); run --check-config with the same privileges as \
                             capture (for example sudo), because the stats journal must open the exact \
                             file for writing",
                            path.display()
                        ))
                    } else {
                        usage(format!(
                            "stats path {} is not writable: {error}; make it writable by the capture \
                             user or choose another stats path",
                            path.display()
                        ))
                    }
                })
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let parent = parent_dir(path);
            if !parent.is_dir() {
                return Err(usage(format!(
                    "stats directory {} does not exist; create it or choose another stats path",
                    parent.display()
                )));
            }
            ensure_directory_writable(parent, "stats")
        }
        Err(error) => Err(usage(format!(
            "cannot inspect stats path {}: {error}",
            path.display()
        ))),
    }
}

fn ensure_directory_writable(parent: &Path, label: &str) -> Result<(), ProbeError> {
    let c_parent = CString::new(parent.as_os_str().as_bytes()).map_err(|_| {
        usage(format!(
            "{label} directory {} contains a NUL byte",
            parent.display()
        ))
    })?;
    // SAFETY: `c_parent` is a valid NUL-terminated string and access(2) only
    // reads it during the call.
    if unsafe { libc::access(c_parent.as_ptr(), libc::W_OK | libc::X_OK) } != 0 {
        return Err(usage(format!(
            "{label} directory {} is not writable: {}",
            parent.display(),
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}
