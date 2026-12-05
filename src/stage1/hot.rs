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
    pub stats: Option<PathBuf>,
    pub filter: Option<PacketFilter>,
    pub veth: Option<VethPlan>,
}

impl Effective {
    /// Validates the file and resolves documented defaults.
    ///
    /// `[[capture]]` (multi-port) is rejected: `nsm-capd` manages exactly one
    /// worker session per start, matching the FP-6 scope. An operator who needs
    /// multi-port capture keeps using `nsmbit capture` directly.
    pub fn from_file(file: &FileConfig) -> Result<Self, ProbeError> {
        if file.capture.is_some() {
            return Err(usage(
                "multi-port `[[capture]]` configurations are not managed by nsm-capd yet; use \
                 `nsmbit capture --config` for multi-port capture, or define one flat \
                 iface/output pair for the daemon",
            ));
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

        let duration_seconds = file
            .duration
            .unwrap_or(limits::DEFAULT_DURATION_SECONDS);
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

        let stats = match (file.stats, &file.stats_path) {
            (Some(false), Some(_)) => {
                return Err(usage(
                    "config sets `stats = false` but also sets `stats_path`; remove one of them",
                ));
            }
            (Some(true), None) => {
                return Err(usage(
                    "config sets `stats = true` but has no `stats_path`; add `stats_path` or set \
                     `stats = false`",
                ));
            }
            (_, Some(path)) => Some(path.clone()),
            (_, None) => None,
        };
        if let Some(path) = &stats {
            let meta = output.with_extension("meta.json");
            if path == &output || path == &meta {
                return Err(usage(
                    "the stats path must differ from the output and from the derived .meta.json path",
                ));
            }
        }

        let veth = VethPlan::from_file(Some(file))?;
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

        Ok(Self {
            iface,
            output,
            snaplen,
            ring_buffer,
            duration: Duration::from_secs(duration_seconds),
            max_file_size,
            reserve_size,
            stats_interval: Duration::from_secs(stats_interval_seconds),
            stats,
            filter,
            veth,
        })
    }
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
/// The foreground `nsmbit capture` contract is untouched: it keeps writing the
/// exact `--output` path. Only daemon-managed sessions get this naming.
pub fn session_paths(output: &Path, session_id: &str, stats_enabled: bool) -> SessionPaths {
    let parent = match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    let stem = output
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_else(|| "capture".to_string());

    let output_path = parent.join(format!("{stem}.{session_id}.pcapng"));
    let meta = output_path.with_extension("meta.json");
    let stats = if stats_enabled {
        Some(parent.join(format!("{stem}.{session_id}.stats.jsonl")))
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
