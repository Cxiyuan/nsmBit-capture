//! Resource hard limits and disk-space accounting.
//!
//! The capture program runs on the same appliance as the analysis engine and
//! the web frontend, so it must never consume unbounded CPU, memory or disk.
//! This module owns the numeric budgets from `02-功能规划.md` section 5:
//!
//! * memory hard limit 512 MiB (resident set is checked periodically);
//! * ring buffer default 64 MiB, hard maximum 128 MiB;
//! * capture duration default/hard maximum 1 hour;
//! * single pcapng file default 10 GiB;
//! * at least 20 GiB or 10% of the filesystem (whichever is larger) must stay
//!   free for the engine, frontend and system.
//!
//! Sizes use powers of 1024 (KiB/MiB/GiB). The CLI accepts `KB`/`MB`/`GB`
//! suffixes as aliases for the same binary multipliers so operators do not have
//! to guess.

use std::ffi::CString;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use crate::error::{internal, io as io_error, ProbeError};

pub const MEMORY_LIMIT_BYTES: u64 = 512 * 1024 * 1024;

/// Aggregate ring-buffer budget for one multi-port process.
///
/// Each capture port loads its own eBPF object with its own ring buffer, so
/// the memory cost is the sum of the configured rings. Measurements for a
/// single 128 MiB ring show ~278 MiB RSS, i.e. the ring is resident roughly
/// twice (consumer and producer mappings) plus the process baseline. Two
/// 128 MiB rings would therefore exceed the 512 MiB hard limit, so the
/// aggregate ring sum is capped at 192 MiB: this allows e.g. 128+64 or
/// 3 x 64 MiB, while 2 x 128 MiB is rejected at configuration time instead of
/// starting a capture that would immediately hit the memory limit. The
/// resident set is still checked against [`MEMORY_LIMIT_BYTES`] at runtime and
/// the capture stops safely if that hard limit is crossed.
pub const MULTI_RING_BUDGET_BYTES: u64 = 192 * 1024 * 1024;

/// CPU hard limit from the product budget (two cores for the whole capture
/// process). The multi-port monitor warns above 80% and stops all ports after
/// three consecutive one-second samples above the limit.
pub const CPU_BUDGET_CORES: f64 = 2.0;

pub const RESERVE_MIN_BYTES: u64 = 20 * 1024 * 1024 * 1024;
pub const RESERVE_DIVISOR: u64 = 10;

pub const MAX_DURATION_SECONDS: u64 = 3600;
pub const DEFAULT_DURATION_SECONDS: u64 = 3600;
pub const MAX_FILE_SIZE_BYTES_DEFAULT: u64 = 10 * 1024 * 1024 * 1024;
pub const STATS_INTERVAL_SECONDS_DEFAULT: u64 = 5;
pub const STATS_INTERVAL_SECONDS_MAX: u64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpace {
    pub free_bytes: u64,
    pub total_bytes: u64,
}

/// Reads filesystem capacity/availability with `statvfs(2)`.
pub fn disk_space(path: &Path) -> Result<DiskSpace, ProbeError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        internal(format!(
            "path {} contains a NUL byte and cannot be used with statvfs",
            path.display()
        ))
    })?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) } != 0 {
        return Err(io_error(format!(
            "cannot read free disk space for {}: {}",
            path.display(),
            std::io::Error::last_os_error()
        )));
    }

    let block_size = if stat.f_frsize > 0 {
        stat.f_frsize
    } else {
        stat.f_bsize
    };
    // Widening via u128 keeps the multiplication exact on 32-bit and 64-bit
    // targets without casts that clippy would reject.
    let free = u128::from(stat.f_bavail) * u128::from(block_size);
    let total = u128::from(stat.f_blocks) * u128::from(block_size);
    Ok(DiskSpace {
        free_bytes: u64::try_from(free).unwrap_or(u64::MAX),
        total_bytes: u64::try_from(total).unwrap_or(u64::MAX),
    })
}

/// Default disk reserve: `max(20 GiB, 10% of the filesystem)`.
pub fn default_reserve_bytes(total_bytes: u64) -> u64 {
    RESERVE_MIN_BYTES.max(total_bytes / RESERVE_DIVISOR)
}

/// Current resident set size in bytes, or `None` when `/proc` is unavailable.
pub fn read_rss_bytes() -> Option<u64> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("VmRSS:") else {
            continue;
        };
        let kib: u64 = rest.split_whitespace().next()?.parse().ok()?;
        return Some(kib.saturating_mul(1024));
    }
    None
}

/// Parses a byte size such as `10GB`, `64MiB`, `500M` or `10737418240`.
pub fn parse_byte_size(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("size must not be empty".to_string());
    }
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return Err(format!("size {raw:?} must start with a number"));
    }
    let number: u64 = trimmed[..digits]
        .parse()
        .map_err(|_| format!("size {raw:?} is not a valid number"))?;
    let suffix = trimmed[digits..].trim().to_ascii_uppercase();
    let multiplier: u64 = match suffix.as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1024,
        "M" | "MB" | "MIB" => 1024 * 1024,
        "G" | "GB" | "GIB" => 1024 * 1024 * 1024,
        "T" | "TB" | "TIB" => 1024 * 1024 * 1024 * 1024,
        other => {
            return Err(format!(
                "unknown size suffix {other:?} in {raw:?}; use B, KB, MB, GB or TB (powers of 1024)"
            ));
        }
    };
    number
        .checked_mul(multiplier)
        .ok_or_else(|| format!("size {raw:?} is too large"))
}

/// Formats a byte count for operator-facing messages.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
