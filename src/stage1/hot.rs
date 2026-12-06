//! Effective configuration and hot-reload model for `nsm-capd` workers.
//!
//! The daemon and its worker share this module so both agree on which settings
//! can change while capture is running and which ones need a restart
//! (`产品文档/06-功能打磨与热加载.md` section 5):
//!
//! * hot: userspace filter, `[veth.symmetric]` nets/ports/protos (XDP maps),
//!   stats interval, disk reserve / max file size / duration,
//!   `non_ip`/`parse_failure`, `archive_filter`;
//! * restart: interface, output, snaplen, ring buffer, MTU, XDP mode, and any
//!   switch between the userspace filter and the symmetric veth filter.
//!
//! Changing the engine veth list (`[veth.engine]`) also requires a restart in
//! this implementation: the delivery queues and sender threads are bound to
//! the engine set at startup. The design allows a worker to report
//! `restart_required` when a change cannot be applied live (06 section 5), and
//! the API surfaces the exact field list instead of silently ignoring it.
//!
//! Hot XDP updates are all-or-nothing: [`AyaBackend::update_xdp_filter`]
//! disables classification, rewrites every map, verifies nothing failed and
//! only then re-enables the new rule; any failure restores the previous maps
//! and rule before returning an error.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::backend::aya_backend::AyaBackend;
use crate::error::{internal, usage, ProbeError};
use crate::model::{
    XdpFilterConfig, DEFAULT_SNAPLEN, MAX_SNAPLEN, MIN_SNAPLEN, STAGE1_RING_BUFFER_BYTES,
};

use super::config::{self, FileConfig};
use super::filter::PacketFilter;
use super::limits;
use super::veth::filter::ArchiveMode;
use super::veth::{VethHandle, VethPlan};

/// Validated effective settings derived from a configuration file.
///
/// This is deliberately a pure function of the file (no CLI overrides, no
/// interface/probe lookups) so the daemon can validate a
/// `PUT /nsm-cap/v1/config` before writing anything, and the worker can compare
/// a reload candidate with its startup baseline.
/// One capture port of an effective configuration.
#[derive(Debug, Clone)]
pub struct EffectivePort {
    pub iface: String,
    pub output: PathBuf,
    pub snaplen: u32,
    pub ring_buffer: u32,
    pub stats_enabled: bool,
    pub stats: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct Effective {
    pub iface: String,
    pub output: PathBuf,
    pub snaplen: u32,
    pub ring_buffer: u32,
    pub duration: Duration,
    pub max_file_size: u64,
    pub reserve_size: Option<u64>,
    pub stats_interval: Duration,
    pub stats_enabled: bool,
    pub stats: Option<PathBuf>,
    pub memory_limit_bytes: u64,
    pub memory_limit_source: &'static str,
    pub ring_budget_override: Option<u64>,
    pub filter: Option<PacketFilter>,
    pub veth: Option<VethPlan>,
    /// All ports of this configuration. A single-port file yields one entry.
    pub ports: Vec<EffectivePort>,
    pub multi_port: bool,
}

impl Effective {
    /// Validates the file and resolves documented defaults.
    ///
    /// Both the flat single-port form and the multi-port `[[capture]]` array are
    /// accepted. Multi-port validation mirrors `nsmbit capture --config`: each
    /// port owns its iface/output/snaplen/ring buffer/stats, while duration,
    /// max file size, reserve and stats interval stay top-level.
    pub fn from_file(file: &FileConfig) -> Result<Self, ProbeError> {
        let duration_seconds = file.duration.unwrap_or(limits::DEFAULT_DURATION_SECONDS);
        if !(1..=limits::MAX_DURATION_SECONDS).contains(&duration_seconds) {
            return Err(usage(format!(
                "capture duration must be between 1 and {} seconds (config key `duration`), got \
                 {duration_seconds}",
                limits::MAX_DURATION_SECONDS
            )));
        }

        let max_file_size = match file.max_file_size.as_ref() {
            Some(value) => config::max_file_size(value)?,
            None => limits::MAX_FILE_SIZE_BYTES_DEFAULT,
        };

        let reserve_size = match file.reserve_size.as_ref() {
            Some(value) => Some(config::reserve_size(value)?),
            None => None,
        };

        let stats_interval_seconds = file
            .stats_interval
            .unwrap_or(limits::STATS_INTERVAL_SECONDS_DEFAULT);
        if !(1..=limits::STATS_INTERVAL_SECONDS_MAX).contains(&stats_interval_seconds) {
            return Err(usage(format!(
                "stats interval must be between 1 and {} seconds (config key `stats_interval`), \
                 got {stats_interval_seconds}",
                limits::STATS_INTERVAL_SECONDS_MAX
            )));
        }

        let veth = VethPlan::from_file(Some(file))?;
        let memory_limit =
            limits::resolve_memory_limit(file.memory_limit_mib, file.memory_limit_fraction)?;
        let ring_budget_override =
            limits::resolve_ring_budget_override(file.ring_budget_mib, memory_limit.bytes)?;

        if let Some(ports) = file.capture.as_ref() {
            if ports.is_empty() {
                return Err(usage(
                    "config file has an empty `capture` array; define at least one [[capture]] \
                     port or remove the key to use single-port mode",
                ));
            }
            let mut ambiguous = Vec::new();
            if file.iface.is_some() {
                ambiguous.push("iface");
            }
            if file.output.is_some() {
                ambiguous.push("output");
            }
            if file.filter.is_some() {
                ambiguous.push("filter");
            }
            if file.stats.is_some() {
                ambiguous.push("stats");
            }
            if file.stats_path.is_some() {
                ambiguous.push("stats_path");
            }
            if !ambiguous.is_empty() {
                return Err(usage(format!(
                    "config defines [[capture]] ports, so top-level {} must be set per port or \
                     removed; only shared settings apply to all ports",
                    ambiguous.join("/")
                )));
            }
            let mut effective_ports = Vec::with_capacity(ports.len());
            let mut seen_ifaces = HashSet::new();
            for (index, port) in ports.iter().enumerate() {
                let label = format!("capture port #{} ({})", index + 1, port.iface);
                crate::net::validate_iface_name(&port.iface)
                    .map_err(|error| usage(format!("{label}: {error}")))?;
                if !seen_ifaces.insert(port.iface.clone()) {
                    return Err(usage(format!(
                        "{label}: interface {} is configured more than once",
                        port.iface
                    )));
                }
                if port.output.file_name().is_none() {
                    return Err(usage(format!(
                        "{label}: output must name a file, for example /var/tmp/mirror0.pcapng"
                    )));
                }
                validate_output_target(&port.output, &label)?;
                let snaplen = port.snaplen.or(file.snaplen).unwrap_or(DEFAULT_SNAPLEN);
                if !(MIN_SNAPLEN..=MAX_SNAPLEN).contains(&snaplen) {
                    return Err(usage(format!(
                        "{label}: snaplen must be between {MIN_SNAPLEN} and {MAX_SNAPLEN}"
                    )));
                }
                let ring_buffer = match port.ring_buffer.as_ref().or(file.ring_buffer.as_ref()) {
                    Some(value) => config::ring_buffer(value)?,
                    None => STAGE1_RING_BUFFER_BYTES,
                };
                let (stats_enabled, stats) =
                    resolve_stats_path(port.stats, &port.stats_path, &port.output, &label)?;
                if veth.is_none() {
                    if let Some(expression) = port.filter.as_deref() {
                        PacketFilter::parse(expression).map_err(|error| {
                            usage(format!("{label}: config key `filter`: {error}"))
                        })?;
                    }
                }
                effective_ports.push(EffectivePort {
                    iface: port.iface.clone(),
                    output: port.output.clone(),
                    snaplen,
                    ring_buffer,
                    stats_enabled,
                    stats,
                });
            }

            validate_multi_session_paths(
                &effective_ports,
                memory_limit.bytes,
                ring_budget_override,
                veth.as_ref().map_or(0, |plan| plan.engines.len()),
            )?;

            let first = effective_ports[0].clone();
            return Ok(Self {
                iface: first.iface,
                output: first.output,
                snaplen: first.snaplen,
                ring_buffer: first.ring_buffer,
                duration: Duration::from_secs(duration_seconds),
                max_file_size,
                reserve_size,
                stats_interval: Duration::from_secs(stats_interval_seconds),
                stats_enabled: first.stats_enabled,
                stats: first.stats,
                memory_limit_bytes: memory_limit.bytes,
                memory_limit_source: memory_limit.source,
                ring_budget_override,
                filter: None,
                veth,
                ports: effective_ports,
                multi_port: true,
            });
        }

        let iface = file.iface.clone().ok_or_else(|| {
            usage("config has no `iface`; nsm-capd needs one mirror interface per worker")
        })?;
        crate::net::validate_iface_name(&iface)?;

        let output = file.output.clone().ok_or_else(|| {
            usage("config has no `output`; nsm-capd needs a pcapng path per worker")
        })?;
        if output.file_name().is_none() {
            return Err(usage(
                "output must name a file, for example /var/tmp/mirror0.pcapng",
            ));
        }
        validate_output_target(&output, "config")?;

        let snaplen = file.snaplen.unwrap_or(DEFAULT_SNAPLEN);
        if !(MIN_SNAPLEN..=MAX_SNAPLEN).contains(&snaplen) {
            return Err(usage(format!(
                "snaplen must be between {MIN_SNAPLEN} and {MAX_SNAPLEN} (config key `snaplen`)"
            )));
        }

        let ring_buffer = match file.ring_buffer.as_ref() {
            Some(value) => config::ring_buffer(value)?,
            None => STAGE1_RING_BUFFER_BYTES,
        };

        let (stats_enabled, stats) =
            resolve_stats_path(file.stats, &file.stats_path, &output, "config")?;

        let filter = if veth.is_some() {
            None
        } else {
            match file.filter.as_deref() {
                Some(expression) => Some(
                    PacketFilter::parse(expression)
                        .map_err(|error| usage(format!("config key `filter`: {error}")))?,
                ),
                None => None,
            }
        };

        let engine_count = veth.as_ref().map_or(0, |plan| plan.engines.len());
        let ring_budget_cap =
            limits::ring_budget_cap(memory_limit.bytes, engine_count, ring_budget_override);
        let ring_bytes = u64::from(ring_buffer);
        if ring_bytes > ring_budget_cap {
            return Err(usage(format!(
                "the ring buffer {} exceeds the memory/engine-derived budget {}; lower \
                 `ring_buffer`, raise `memory_limit_mib`/`memory_limit_fraction`, or set a \
                 higher `ring_budget_mib` within the memory limit",
                limits::format_bytes(ring_bytes),
                limits::format_bytes(ring_budget_cap)
            )));
        }

        Ok(Self {
            iface: iface.clone(),
            output: output.clone(),
            snaplen,
            ring_buffer,
            duration: Duration::from_secs(duration_seconds),
            max_file_size,
            reserve_size,
            stats_interval: Duration::from_secs(stats_interval_seconds),
            stats_enabled,
            stats: stats.clone(),
            memory_limit_bytes: memory_limit.bytes,
            memory_limit_source: memory_limit.source,
            ring_budget_override,
            filter,
            veth,
            ports: vec![EffectivePort {
                iface,
                output,
                snaplen,
                ring_buffer,
                stats_enabled,
                stats,
            }],
            multi_port: false,
        })
    }
}

fn validate_multi_session_paths(
    ports: &[EffectivePort],
    memory_limit_bytes: u64,
    ring_budget_override: Option<u64>,
    engine_count: usize,
) -> Result<(), ProbeError> {
    let mut ring_total = 0u64;
    let mut artifacts: HashMap<PathBuf, (String, String)> = HashMap::new();
    for (index, port) in ports.iter().enumerate() {
        let label = format!("capture port #{} ({})", index + 1, port.iface);
        // All ports share one session id, so a fixed placeholder detects every
        // collision the worker would see with the real id.
        let mut paths: Vec<(PathBuf, &str)> = vec![
            (session_output_path(&port.output, "SESSION"), "pcapng"),
            (session_meta_path(&port.output, "SESSION"), "meta"),
        ];
        if port.stats_enabled {
            paths.push((
                session_stats_path(port.stats.as_deref(), &port.output, "SESSION"),
                "stats",
            ));
        }
        for (path, kind) in paths {
            let key = artifact_key(&path);
            if let Some((previous, previous_kind)) = artifacts.get(&key) {
                return Err(usage(format!(
                    "{label}: {kind} path {} collides with the {previous_kind} path of {previous}; \
                     each port needs distinct pcapng/meta/stats paths",
                    path.display()
                )));
            }
            artifacts.insert(key, (label.clone(), kind.to_string()));
        }
        ring_total = ring_total.saturating_add(u64::from(port.ring_buffer));
    }
    let ring_budget =
        limits::ring_budget_cap(memory_limit_bytes, engine_count, ring_budget_override);
    if ring_total > ring_budget {
        return Err(usage(format!(
            "the aggregate ring buffer across {} ports is {} but the memory/engine-derived \
             budget is {}; lower `ring_buffer` per port, raise `memory_limit_mib`/\
             `memory_limit_fraction`, or set a higher `ring_budget_mib` within the memory limit",
            ports.len(),
            limits::format_bytes(ring_total),
            limits::format_bytes(ring_budget)
        )));
    }
    Ok(())
}

fn artifact_key(path: &Path) -> PathBuf {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let canonical_parent = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    match path.file_name() {
        Some(name) => canonical_parent.join(name),
        None => canonical_parent,
    }
}

fn validate_output_target(path: &Path, label: &str) -> Result<(), ProbeError> {
    if path.is_dir() {
        return Err(usage(format!(
            "{label}: output {} is a directory; pass a pcapng file path",
            path.display()
        )));
    }
    config::ensure_writable_target(path, "output")
        .map_err(|error| usage(format!("{label}: {error}")))
}

fn validate_stats_target(path: &Path, label: &str) -> Result<(), ProbeError> {
    if path.is_dir() {
        return Err(usage(format!(
            "{label}: stats_path {} is a directory; pass a file path",
            path.display()
        )));
    }
    config::ensure_writable_target(path, "stats")
        .map_err(|error| usage(format!("{label}: {error}")))
}

fn resolve_stats_path(
    stats: Option<bool>,
    stats_path: &Option<PathBuf>,
    output: &Path,
    label: &str,
) -> Result<(bool, Option<PathBuf>), ProbeError> {
    let (enabled, path) = match (stats, stats_path) {
        (Some(false), Some(_)) => {
            return Err(usage(format!(
                "{label} sets `stats = false` but also sets `stats_path`; remove one of them"
            )));
        }
        (Some(false), None) => (false, None),
        (Some(true), None) => (true, None),
        (_, None) => (false, None),
        (_, Some(path)) => (true, Some(path.clone())),
    };
    if let Some(path) = &path {
        let meta = output.with_extension("meta.json");
        if path == output || path == &meta {
            return Err(usage(format!(
                "{label}: the stats path must differ from the output and from the derived \
                 .meta.json path"
            )));
        }
        validate_stats_target(path, label)?;
    }
    Ok((enabled, path))
}

/// Settings captured at worker startup that a reload is compared against.
///
/// The comparison is based on effective values, so explicitly spelling out a
/// value that equals the default does not force a restart.
#[derive(Debug, Clone)]
pub struct Baseline {
    pub config_path: Option<PathBuf>,
    pub iface: String,
    pub output: PathBuf,
    pub snaplen: u32,
    pub ring_buffer: u32,
    pub veth_declared: bool,
    pub veth_mode_symmetric: bool,
    pub engines: Vec<(String, String)>,
    pub queue_depth: usize,
    pub mtu_check: bool,
    pub stats_enabled: bool,
    pub stats: Option<PathBuf>,
    pub memory_limit_bytes: u64,
    pub ring_budget_override: Option<u64>,
    pub multi_port: bool,
}

impl Baseline {
    pub fn from_effective(effective: &Effective, config_path: Option<PathBuf>) -> Self {
        let (veth_declared, veth_mode_symmetric, engines, queue_depth, mtu_check) =
            match effective.veth.as_ref() {
                Some(plan) => (
                    true,
                    plan.filter.is_some(),
                    plan.engines
                        .iter()
                        .map(|engine| (engine.name.clone(), engine.iface.clone()))
                        .collect(),
                    plan.queue_depth,
                    plan.mtu_check,
                ),
                None => (false, false, Vec::new(), 0, true),
            };
        Self {
            config_path,
            iface: effective.iface.clone(),
            output: effective.output.clone(),
            snaplen: effective.snaplen,
            ring_buffer: effective.ring_buffer,
            veth_declared,
            veth_mode_symmetric,
            engines,
            queue_depth,
            mtu_check,
            stats_enabled: effective.stats_enabled,
            stats: effective.stats.clone(),
            memory_limit_bytes: effective.memory_limit_bytes,
            ring_budget_override: effective.ring_budget_override,
            multi_port: effective.multi_port,
        }
    }

    /// Fields in `candidate` that cannot be applied to the running worker.
    ///
    /// An empty list means the whole configuration is hot-updatable.
    pub fn restart_fields(&self, candidate: &Effective) -> Vec<&'static str> {
        let mut fields = Vec::new();
        if self.iface != candidate.iface {
            fields.push("iface");
        }
        if self.output != candidate.output {
            fields.push("output");
        }
        if self.snaplen != candidate.snaplen {
            fields.push("snaplen");
        }
        if self.ring_buffer != candidate.ring_buffer {
            fields.push("ring_buffer");
        }
        if self.stats != candidate.stats || self.stats_enabled != candidate.stats_enabled {
            fields.push("stats_path");
        }
        if self.memory_limit_bytes != candidate.memory_limit_bytes {
            fields.push("memory_limit");
        }
        if self.ring_budget_override != candidate.ring_budget_override {
            fields.push("ring_budget");
        }
        if self.multi_port != candidate.multi_port {
            fields.push("multi_port");
        }

        // Enabling/disabling veth, or switching between the userspace filter
        // and the symmetric XDP rule, changes the capture path itself.
        let candidate_veth = candidate.veth.is_some();
        if self.veth_declared != candidate_veth {
            fields.push("veth");
        } else if let Some(plan) = candidate.veth.as_ref() {
            let engines: Vec<(String, String)> = plan
                .engines
                .iter()
                .map(|engine| (engine.name.clone(), engine.iface.clone()))
                .collect();
            if self.engines != engines {
                fields.push("veth.engine");
            }
            if self.queue_depth != plan.queue_depth {
                fields.push("veth.queue_depth");
            }
            if self.mtu_check != plan.mtu_check {
                fields.push("veth.mtu_check");
            }
        }
        fields
    }
}

/// Mutable, hot-updatable capture settings owned by the capture loop.
pub struct HotState {
    pub filter: Option<PacketFilter>,
    pub duration: Duration,
    pub max_file_size: u64,
    pub reserve_bytes: u64,
    pub stats_interval: Duration,
    pub veth: Option<VethPlan>,
    pub veth_xdp: Option<XdpFilterConfig>,
    pub archive: Option<ArchiveMode>,
}

impl HotState {
    pub fn new(
        filter: Option<PacketFilter>,
        duration: Duration,
        max_file_size: u64,
        reserve_bytes: u64,
        stats_interval: Duration,
        veth: Option<&VethPlan>,
        veth_handle: Option<&VethHandle>,
    ) -> Self {
        Self {
            filter,
            duration,
            max_file_size,
            reserve_bytes,
            stats_interval,
            veth: veth.cloned(),
            veth_xdp: veth_handle.map(VethHandle::xdp_config),
            archive: veth.map(|plan| plan.archive),
        }
    }

    /// Applies an already-validated candidate whose restart fields are empty.
    ///
    /// XDP maps are updated before any userspace field changes. A map failure
    /// therefore leaves both the old maps (restored by the backend) and the old
    /// userspace settings in place; capture is never interrupted.
    pub fn apply(
        &mut self,
        candidate: &Effective,
        backend: &mut AyaBackend,
        veth: Option<&VethHandle>,
    ) -> Result<Vec<String>, ProbeError> {
        let mut applied = Vec::new();

        // Resolve the new disk reserve before touching any live state: this is
        // the only userspace step that can fail, and a failure must leave the
        // old configuration fully in place.
        let reserve_bytes = match candidate.reserve_size {
            Some(bytes) => bytes,
            None => {
                let parent = output_parent(&candidate.output);
                let space = limits::disk_space(parent)?;
                limits::default_reserve_bytes(space.total_bytes)
            }
        };

        if let (Some(plan), Some(handle)) = (candidate.veth.as_ref(), veth) {
            let new_config = plan.xdp_config();
            let old_config = self.veth_xdp.clone();
            if old_config.as_ref() != Some(&new_config) {
                backend.update_xdp_filter(old_config.as_ref(), &new_config)?;
                if let Some(old) = old_config.as_ref() {
                    if old.non_ip_pass != new_config.non_ip_pass {
                        applied.push("non_ip".to_string());
                    }
                    if old.parse_failure_pass != new_config.parse_failure_pass {
                        applied.push("parse_failure".to_string());
                    }
                    if old.mode != new_config.mode
                        || old.nets_v4 != new_config.nets_v4
                        || old.nets_v6 != new_config.nets_v6
                        || old.ports != new_config.ports
                        || old.protos != new_config.protos
                    {
                        applied.push("veth.symmetric".to_string());
                    }
                } else {
                    applied.push("veth.symmetric".to_string());
                }
                if self.archive != Some(plan.archive) {
                    applied.push("archive_filter".to_string());
                }
                handle.set_veth_state(plan.filter.clone(), plan.archive);
                self.veth_xdp = Some(new_config);
                self.archive = Some(plan.archive);
            } else if self.archive != Some(plan.archive) {
                handle.set_veth_state(plan.filter.clone(), plan.archive);
                self.archive = Some(plan.archive);
                applied.push("archive_filter".to_string());
            }
            self.veth = Some(plan.clone());
        } else if candidate.veth.is_none() && self.veth.is_some() {
            // Defensive: `Baseline::restart_fields` reports this as `veth`, so
            // this branch must never run. Failing loudly is better than
            // leaving the XDP rule installed while the config says otherwise.
            return Err(internal(
                "refusing to disable veth delivery without a restart; the XDP rule is still \
                 installed in the running worker",
            ));
        }

        if self.filter != candidate.filter {
            self.filter = candidate.filter.clone();
            applied.push("filter".to_string());
        }
        if self.stats_interval != candidate.stats_interval {
            self.stats_interval = candidate.stats_interval;
            applied.push("stats_interval".to_string());
        }
        if self.duration != candidate.duration {
            self.duration = candidate.duration;
            applied.push("duration".to_string());
        }
        if self.max_file_size != candidate.max_file_size {
            self.max_file_size = candidate.max_file_size;
            applied.push("max_file_size".to_string());
        }

        if self.reserve_bytes != reserve_bytes {
            self.reserve_bytes = reserve_bytes;
            applied.push("reserve_size".to_string());
        }

        Ok(applied)
    }
}

fn output_parent(output: &Path) -> &Path {
    match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

/// Appends `.<session_id>` before the final extension of `path`.
fn with_session_suffix(path: &Path, session_id: &str) -> PathBuf {
    let parent = path_parent(path);
    let stem = path.file_stem().map_or_else(
        || "capture".to_string(),
        |stem| stem.to_string_lossy().into_owned(),
    );
    match path.extension() {
        Some(extension) => parent.join(format!(
            "{stem}.{session_id}.{}",
            extension.to_string_lossy()
        )),
        None => parent.join(format!("{stem}.{session_id}")),
    }
}

fn path_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

fn session_stem(path: &Path) -> String {
    path.file_stem().map_or_else(
        || "capture".to_string(),
        |stem| stem.to_string_lossy().into_owned(),
    )
}

/// `foo.pcapng` -> `foo.<session_id>.pcapng`; `foo` -> `foo.<session_id>`.
pub fn session_output_path(output: &Path, session_id: &str) -> PathBuf {
    with_session_suffix(output, session_id)
}

/// `foo.pcapng` -> `foo.<session_id>.meta.json`; `foo` -> `foo.<session_id>.meta.json`.
///
/// The meta name is derived from the output *stem*, never from the already
/// suffixed output path, so an extension-less output cannot produce
/// `foo.meta.json` (which would collide with the next session).
pub fn session_meta_path(output: &Path, session_id: &str) -> PathBuf {
    let stem = session_stem(output);
    path_parent(output).join(format!("{stem}.{session_id}.meta.json"))
}

/// Stats filename for a daemon session.
///
/// A configured `stats_path` keeps its directory and filename, with the
/// session suffix inserted before the final extension:
/// `custom-events.jsonl` -> `custom-events.<id>.jsonl`. The journal is written
/// directly there (no hard link), so the stats directory may be on another
/// filesystem. Without a configured path the name is derived from the output
/// stem: `foo.<id>.stats.jsonl`, including for an extension-less `foo`.
pub fn session_stats_path(
    configured: Option<&Path>,
    output_base: &Path,
    session_id: &str,
) -> PathBuf {
    match configured {
        Some(path) => with_session_suffix(path, session_id),
        None => {
            let stem = session_stem(output_base);
            path_parent(output_base).join(format!("{stem}.{session_id}.stats.jsonl"))
        }
    }
}

/// Session file set for one daemon-managed capture session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPaths {
    pub session_id: String,
    pub output: PathBuf,
    pub meta: PathBuf,
    pub stats: Option<PathBuf>,
}

/// Builds `foo.<session_id>.pcapng`, `foo.<session_id>.meta.json` and, when
/// enabled, `foo.<session_id>.stats.jsonl` next to the configured output.
///
/// The foreground `nsmcap capture` contract is untouched: it keeps writing the
/// exact `--output` path. Only daemon-managed sessions get this naming.
pub fn session_paths(output: &Path, session_id: &str, stats_enabled: bool) -> SessionPaths {
    let output_path = session_output_path(output, session_id);
    let meta = session_meta_path(output, session_id);
    let stats = if stats_enabled {
        Some(session_stats_path(None, output, session_id))
    } else {
        None
    };
    SessionPaths {
        session_id: session_id.to_string(),
        output: output_path,
        meta,
        stats,
    }
}
