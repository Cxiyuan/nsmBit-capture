//! TOML configuration file support for `nsmbit capture`.
//!
//! The file is a flat table of the same settings the command line accepts.
//! Explicit command-line flags override the file; see [`super::cli`] and
//! `nsmbit.toml.example` for the documented keys.
//!
//! Unknown keys and type mismatches are rejected by serde with the offending
//! line, so a mistyped option never silently falls back to a default.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::limits::{self, MAX_FILE_SIZE_BYTES_DEFAULT};
use crate::error::{usage, ProbeError};
use crate::model::{RING_BUFFER_BYTES_MAX, STAGE1_RING_BUFFER_BYTES};

/// Raw `--config` file contents. Every key is optional; missing keys fall back
/// to the command-line/default value.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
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
    /// Enable (`true`) or disable (`false`) the `.stats.jsonl` event stream.
    pub stats: Option<bool>,
    /// `.stats.jsonl` path; required when `stats` is enabled.
    pub stats_path: Option<PathBuf>,
    /// Seconds between periodic `stats` events (`1..=300`).
    pub stats_interval: Option<u64>,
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

/// `--check-config` check: the target's parent directory exists and is
/// writable, without creating any file.
///
/// The check uses `access(2)` on the parent (create + traverse permission) and
/// never opens the target, so a successful check leaves no pcapng/meta/stats
/// artefact behind. Interface existence, root and free-space reserve are
/// runtime checks performed when the capture actually starts.
pub fn ensure_writable_target(path: &Path, label: &str) -> Result<(), ProbeError> {
    let parent = parent_dir(path);
    if !parent.is_dir() {
        return Err(usage(format!(
            "{label} directory {} does not exist; create it or choose another path",
            parent.display()
        )));
    }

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
