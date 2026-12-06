//! Resource hard limits and disk-space accounting.
//!
//! The capture program runs on the same appliance as the analysis engine and
//! the web frontend, so it must never consume unbounded CPU, memory or disk.
//! This module owns the numeric budgets from `02-功能规划.md` section 5:
//!
//! * memory limit configurable (default 25% of MemTotal), with an RSS safety
//!   stop; [`MEMORY_LIMIT_BYTES`] is retained as the legacy stage-1 512 MiB
//!   constant for compatibility/tests, not as the runtime default;
//! * ring buffer default 64 MiB, hard maximum 128 MiB;
//! * multi-port aggregate ring budget derived from the memory limit and the
//!   number of engine queues (fixed overhead 128 MiB, 80 MiB per engine, 50%
//!   of the remaining budget), optionally capped by `ring_budget_mib`; the
//!   reported budget is the smaller of that cap and the configured rings;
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

use crate::error::{internal, io as io_error, usage, ProbeError};

/// Legacy stage-1 hard limit. Retained for compatibility and the existing
/// stage-1 contract check; the runtime limit comes from
/// [`resolve_memory_limit`].
pub const MEMORY_LIMIT_BYTES: u64 = 512 * 1024 * 1024;

pub const MIB: u64 = 1024 * 1024;
pub const DEFAULT_MEMORY_FRACTION: f64 = 0.25;
/// A limit below this cannot hold the process baseline plus one useful ring;
/// the configuration is rejected instead of starting a capture that would stop
/// immediately.
pub const MIN_MEMORY_LIMIT_BYTES: u64 = 256 * MIB;
/// Defensive upper bound when MemTotal is unavailable; an explicit limit above
/// MemTotal is rejected when MemTotal can be read.
pub const MAX_MEMORY_LIMIT_BYTES: u64 = 1024 * 1024 * MIB;
pub const RING_FIXED_OVERHEAD_BYTES: u64 = 128 * MIB;
pub const RING_PER_ENGINE_RESERVE_BYTES: u64 = 80 * MIB;
pub const RING_BUDGET_FRACTION: f64 = 0.5;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryLimit {
    pub bytes: u64,
    pub source: &'static str,
}

/// Total physical memory from `/proc/meminfo` (`MemTotal`).
pub fn total_memory_bytes() -> Result<u64, ProbeError> {
    let text = std::fs::read_to_string("/proc/meminfo")
        .map_err(|error| usage(format!("cannot read /proc/meminfo: {error}")))?;
    for line in text.lines() {
        let Some(rest) = line.strip_prefix("MemTotal:") else {
            continue;
        };
        let kib: u64 = rest
            .split_whitespace()
            .next()
            .ok_or_else(|| usage("MemTotal has no value"))?
            .parse()
            .map_err(|_| usage("MemTotal is not a number"))?;
        return Ok(kib.saturating_mul(1024));
    }
    Err(usage("/proc/meminfo has no MemTotal entry"))
}

/// Resolves the configured memory hard limit.
///
/// `memory_limit_mib` and `memory_limit_fraction` are mutually exclusive. With
/// neither set the default fraction 0.25 is used. The result must be between
/// [`MIN_MEMORY_LIMIT_BYTES`] and (when known) MemTotal.
pub fn resolve_memory_limit(
    mib: Option<u64>,
    fraction: Option<f64>,
) -> Result<MemoryLimit, ProbeError> {
    if mib.is_some() && fraction.is_some() {
        return Err(usage(
            "config sets both `memory_limit_mib` and `memory_limit_fraction`; choose one",
        ));
    }

    let total = total_memory_bytes().ok();
    let (bytes, source) = if let Some(mib) = mib {
        let bytes = mib
            .checked_mul(MIB)
            .ok_or_else(|| usage("memory_limit_mib is too large"))?;
        if let Some(total) = total {
            if bytes > total {
                return Err(usage(format!(
                    "memory_limit_mib={mib} exceeds MemTotal ({} MiB); the memory hard limit must \
                     not be above physical memory",
                    total / MIB
                )));
            }
        }
        (bytes, "memory_limit_mib")
    } else {
        let fraction_was_set = fraction.is_some();
        let fraction = fraction.unwrap_or(DEFAULT_MEMORY_FRACTION);
        if !fraction.is_finite() || fraction <= 0.0 || fraction > 1.0 {
            return Err(usage(
                "memory_limit_fraction must be greater than 0 and at most 1.0",
            ));
        }
        let total = total.ok_or_else(|| {
            usage(
                "cannot read MemTotal from /proc/meminfo; set memory_limit_mib explicitly or fix \
                 /proc",
            )
        })?;
        let bytes = (total as f64 * fraction) as u64;
        let source = if fraction_was_set {
            "memory_limit_fraction"
        } else {
            "memory_limit_fraction(default)"
        };
        (bytes, source)
    };

    if bytes < MIN_MEMORY_LIMIT_BYTES {
        return Err(usage(format!(
            "memory limit {} is below the {} MiB safety minimum; increase memory_limit_mib/\
             memory_limit_fraction",
            format_bytes(bytes),
            MIN_MEMORY_LIMIT_BYTES / MIB
        )));
    }
    if bytes > MAX_MEMORY_LIMIT_BYTES {
        return Err(usage(format!(
            "memory limit {} exceeds the {} MiB accepted maximum",
            format_bytes(bytes),
            MAX_MEMORY_LIMIT_BYTES / MIB
        )));
    }
    Ok(MemoryLimit { bytes, source })
}

/// Validates the optional aggregate `ring_budget_mib` override.
///
/// The override is an absolute cap in MiB. It must be positive and must not
/// exceed the configured memory limit; `ring_budget_cap` then uses it instead
/// of the memory/engine-derived formula.
pub fn resolve_ring_budget_override(
    mib: Option<u64>,
    memory_limit_bytes: u64,
) -> Result<Option<u64>, ProbeError> {
    let Some(mib) = mib else {
        return Ok(None);
    };
    if mib == 0 {
        return Err(usage(
            "config key `ring_budget_mib` must be greater than zero",
        ));
    }
    let bytes = mib
        .checked_mul(MIB)
        .ok_or_else(|| usage("config key `ring_budget_mib` is too large"))?;
    if bytes > memory_limit_bytes {
        return Err(usage(format!(
            "config key `ring_budget_mib` ({} MiB) exceeds the memory limit {}; the aggregate \
             ring budget must not exceed the memory budget",
            mib,
            format_bytes(memory_limit_bytes)
        )));
    }
    Ok(Some(bytes))
}

/// Aggregate ring budget cap for the current memory limit.
///
/// `ring_budget_mib`, when set, is the explicit cap (already validated against
/// the memory limit by the caller). Otherwise the formula is:
/// `max(0, memory_limit - fixed_overhead - engines * per_engine) * 50%`.
pub fn ring_budget_cap(
    memory_limit_bytes: u64,
    engine_count: usize,
    ring_budget_override: Option<u64>,
) -> u64 {
    if let Some(override_bytes) = ring_budget_override {
        return override_bytes;
    }
    let engine_reserve = (engine_count as u64).saturating_mul(RING_PER_ENGINE_RESERVE_BYTES);
    let available = memory_limit_bytes
        .saturating_sub(RING_FIXED_OVERHEAD_BYTES)
        .saturating_sub(engine_reserve);
    ((available as f64) * RING_BUDGET_FRACTION) as u64
}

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
