use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::time::Duration;

use aya::maps::lpm_trie::{Key, LpmTrie};
use aya::maps::{Array, MapData, MapError, PerCpuArray, RingBuf};
use aya::programs::xdp::{XdpError, XdpLinkId, XdpMode};
use aya::programs::{ProgramError, Xdp};
use aya::{Ebpf, EbpfError};

use crate::error::{interface, internal, permission, ProbeError};
use crate::model::{
    CaptureCounters, Mode, XdpFilterConfig, XdpFilterMode, XdpFilterValue, XdpIpv6Addr,
    C_EVALUATED, C_FILTERED, C_NON_IP, C_NON_IP_DROPPED, C_NO_PORTS, C_PARSE_FAILURE,
    C_PARSE_FAILURE_DROPPED, C_PASSED, C_TRUNCATED_HEADERS, RING_BUFFER_BYTES, XDP_COUNTER_COUNT,
};

/// aya-backed capture session.
///
/// The eBPF object is loaded once, configured with the requested snaplen, and
/// attached with `XDP_FLAGS_DRV_MODE` first. Only if that fails is
/// `XDP_FLAGS_SKB_MODE` attempted, so the reported mode is the mode the kernel
/// actually accepted.
pub struct AyaBackend {
    link_id: Option<XdpLinkId>,
    ring: RingBuf<MapData>,
    drops_map: PerCpuArray<MapData, u64>,
    counters_map: PerCpuArray<MapData, u64>,
    ebpf: Ebpf,
    mode: Mode,
    ring_buffer_bytes: u32,
}

impl AyaBackend {
    pub fn open(iface: &str, snaplen: u32) -> Result<Self, ProbeError> {
        let object = ::aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/xdp_capture.o"));
        Self::open_with_object(
            iface,
            snaplen,
            object,
            RING_BUFFER_BYTES,
            &XdpFilterConfig::disabled(),
        )
    }

    /// Opens the backend from a caller-supplied eBPF object.
    ///
    /// Stage 1 embeds several objects (one per ring-buffer capacity) in the
    /// `nsmbit` binary and passes the selected one here. Keeping the bytes out
    /// of the library means the stage-0 `nsmbit-probe` binary still contains
    /// exactly one embedded eBPF object, as its end-to-end fixtures assume.
    ///
    /// `filter` is installed before the program is loaded: `[veth]` uses the
    /// symmetric XDP rule, every other capture path uses
    /// [`XdpFilterConfig::disabled`] (copy all, no parsing).
    pub fn open_with_object(
        iface: &str,
        snaplen: u32,
        object: &[u8],
        ring_buffer_bytes: u32,
        filter: &XdpFilterConfig,
    ) -> Result<Self, ProbeError> {
        let mut ebpf = Ebpf::load(object).map_err(map_ebpf_error)?;

        {
            let map = ebpf
                .map_mut("config")
                .ok_or_else(|| internal("eBPF object is missing the `config` map"))?;
            let mut config: Array<&mut MapData, u32> = Array::try_from(map).map_err(|error| {
                internal(format!("`config` map has an unexpected type: {error}"))
            })?;
            config.set(0, snaplen, 0).map_err(|error| {
                internal(format!("failed to write snaplen to `config`: {error}"))
            })?;
        }

        apply_filter(&mut ebpf, filter)?;

        let (mode, link_id) = {
            let program = ebpf
                .program_mut("xdp_capture")
                .ok_or_else(|| internal("eBPF object is missing the `xdp_capture` program"))?;
            let xdp: &mut Xdp = program
                .try_into()
                .map_err(|_| internal("`xdp_capture` is not an XDP program"))?;
            xdp.load().map_err(map_program_load_error)?;
            attach(xdp, iface)?
        };

        let ring_map = ebpf
            .take_map("events")
            .ok_or_else(|| internal("eBPF object is missing the `events` map"))?;
        let ring: RingBuf<MapData> = RingBuf::try_from(ring_map)
            .map_err(|error| internal(format!("`events` is not a ring buffer: {error}")))?;

        let drops_map = ebpf
            .take_map("drops")
            .ok_or_else(|| internal("eBPF object is missing the `drops` map"))?;
        let drops_map: PerCpuArray<MapData, u64> = PerCpuArray::try_from(drops_map)
            .map_err(|error| internal(format!("`drops` is not a per-CPU array: {error}")))?;

        let counters_map = ebpf
            .take_map("counters")
            .ok_or_else(|| internal("eBPF object is missing the `counters` map"))?;
        let counters_map: PerCpuArray<MapData, u64> = PerCpuArray::try_from(counters_map)
            .map_err(|error| internal(format!("`counters` is not a per-CPU array: {error}")))?;

        Ok(Self {
            link_id: Some(link_id),
            ring,
            drops_map,
            counters_map,
            ebpf,
            mode,
            ring_buffer_bytes,
        })
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    pub fn ring_buffer_bytes(&self) -> u32 {
        self.ring_buffer_bytes
    }

    /// Drains available records, then waits up to `timeout` for more.
    ///
    /// The callback returns `false` to stop early (for example when `--count`
    /// has been reached). Exactly one outstanding `RingBufItem` is held at a
    /// time, as required by aya.
    pub fn poll(
        &mut self,
        timeout: Duration,
        callback: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<(), ProbeError> {
        self.poll_batch(timeout, usize::MAX, callback)
    }

    /// Like [`Self::poll`], but returns after at most `max_records` records.
    ///
    /// Stage 1 uses this bound so the caller re-checks SIGINT/SIGTERM,
    /// `--duration`, disk/memory health and the stats interval even while the
    /// ring buffer never empties (issue #10). The limit is applied between
    /// records, so the record that would cross it is left in the ring for the
    /// next call instead of being dropped.
    pub fn poll_batch(
        &mut self,
        timeout: Duration,
        max_records: usize,
        callback: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<(), ProbeError> {
        if self.drain_available(max_records, callback) > 0 {
            // There may be more data immediately; do not block yet.
            return Ok(());
        }

        let mut poll_fd = libc::pollfd {
            fd: self.ring.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;

        loop {
            let rc = unsafe { libc::poll(&mut poll_fd, 1, timeout_ms) };
            if rc < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(internal(format!(
                    "poll() on the ring buffer failed: {error}"
                )));
            }
            if rc == 0 {
                return Ok(());
            }
            break;
        }

        self.drain_available(max_records, callback);
        Ok(())
    }

    /// Drains at most `max_records` records and returns how many were handled.
    ///
    /// The loop condition is checked before taking the next item, so hitting
    /// the bound never consumes a record that the next call will not process.
    /// Stage 1 also calls this during its bounded shutdown drain.
    pub(crate) fn drain_available(
        &mut self,
        max_records: usize,
        callback: &mut dyn FnMut(&[u8]) -> bool,
    ) -> usize {
        let mut processed = 0usize;
        while processed < max_records {
            let Some(item) = self.ring.next() else {
                break;
            };
            processed += 1;
            if !callback(&item) {
                break;
            }
        }
        processed
    }

    /// Sums the per-CPU counters incremented when `bpf_ringbuf_reserve` fails.
    pub fn drops(&self) -> Result<u64, ProbeError> {
        let values = self
            .drops_map
            .get(&0, 0)
            .map_err(|error| internal(format!("failed to read per-CPU drop counters: {error}")))?;
        Ok(values.iter().copied().sum())
    }

    /// Reads and sums the stage-4 XDP filter counters across CPUs.
    ///
    /// The XDP program increments these only for frames whose ring copy
    /// succeeded (or that were filtered without needing a copy), so
    /// `evaluated` stays exactly accountable by the per-engine delivery
    /// counters. In `filter = "disabled"` mode every counter stays zero.
    pub fn capture_counters(&self) -> Result<CaptureCounters, ProbeError> {
        Ok(CaptureCounters {
            evaluated: self.counter(C_EVALUATED)?,
            passed: self.counter(C_PASSED)?,
            filtered: self.counter(C_FILTERED)?,
            non_ip: self.counter(C_NON_IP)?,
            non_ip_dropped: self.counter(C_NON_IP_DROPPED)?,
            parse_failure: self.counter(C_PARSE_FAILURE)?,
            parse_failure_dropped: self.counter(C_PARSE_FAILURE_DROPPED)?,
            no_ports: self.counter(C_NO_PORTS)?,
            truncated_headers: self.counter(C_TRUNCATED_HEADERS)?,
        })
    }

    fn counter(&self, index: usize) -> Result<u64, ProbeError> {
        if index >= XDP_COUNTER_COUNT {
            return Err(internal(format!(
                "XDP counter index {index} is outside the compiled map ({XDP_COUNTER_COUNT} \
                 entries)"
            )));
        }
        let values = self
            .counters_map
            .get(&(index as u32), 0)
            .map_err(|error| internal(format!("failed to read XDP counter {index}: {error}")))?;
        Ok(values.iter().copied().sum())
    }

    /// Like [`Self::poll_batch`], but also watches an optional control socket.
    ///
    /// Returns `Ok(true)` when the control descriptor became readable, without
    /// draining the ring in that call; the caller then services the control
    /// request and resumes polling. This keeps hot reload and graceful stop
    /// responsive even while mirrored traffic keeps the ring non-empty.
    pub fn poll_batch_with_fd(
        &mut self,
        timeout: Duration,
        max_records: usize,
        control_fd: Option<RawFd>,
        callback: &mut dyn FnMut(&[u8]) -> bool,
    ) -> Result<bool, ProbeError> {
        let processed = self.drain_available(max_records, callback);

        // Always service a pending control message after draining, even when
        // traffic kept the ring non-empty. Otherwise a sustained flood would
        // starve reload/stop forever because the early return below skipped
        // the poll.
        if let Some(fd) = control_fd {
            let mut control_poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let rc = unsafe { libc::poll(&mut control_poll, 1, 0) };
            if rc < 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(internal(format!(
                        "poll() on the control channel failed: {error}"
                    )));
                }
            } else if rc > 0 && control_poll.revents != 0 {
                return Ok(true);
            }
        }

        if processed > 0 {
            // There may be more data immediately; do not block yet.
            return Ok(false);
        }

        let mut fds = [
            libc::pollfd {
                fd: self.ring.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: control_fd.unwrap_or(-1),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let fd_count: libc::nfds_t = if control_fd.is_some() { 2 } else { 1 };
        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;

        loop {
            let rc = unsafe { libc::poll(fds.as_mut_ptr(), fd_count, timeout_ms) };
            if rc < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(internal(format!(
                    "poll() on the ring buffer/control channel failed: {error}"
                )));
            }
            if rc == 0 {
                return Ok(false);
            }
            break;
        }

        if control_fd.is_some() && fds[1].revents != 0 {
            return Ok(true);
        }

        self.drain_available(max_records, callback);
        Ok(false)
    }

    /// Applies a new XDP filter rule to the running program.
    ///
    /// The update is all-or-nothing from the packet path's point of view:
    ///
    /// 1. classification is disabled (every frame is copied, capture never
    ///    stops), so no frame can observe a half-updated rule;
    /// 2. the LPM tries and port/protocol bitmaps are reconciled to the new
    ///    rule; only after every write succeeded is the new mode/flags enabled
    ///    in the `filter_config` map;
    /// 3. on any map error the old maps and the old rule are restored and the
    ///    error is returned, so the caller keeps the old configuration.
    pub fn update_xdp_filter(
        &mut self,
        old: Option<&XdpFilterConfig>,
        new: &XdpFilterConfig,
    ) -> Result<(), ProbeError> {
        let old = old.cloned().unwrap_or_default();

        // Keep the archive bit so a transient disabled window does not change
        // which frames are copied; only classification is paused.
        let mut disabled = XdpFilterValue {
            mode: XdpFilterMode::Disabled.as_u32(),
            flags: old.value().flags,
        };
        self.write_filter_config(disabled)?;

        if let Err(error) = self.reconcile_maps(&old, new) {
            // Best effort rollback; the old rule stays active either way.
            let _ = self.reconcile_maps(new, &old);
            let _ = self.write_filter_config(old.value());
            return Err(error);
        }

        disabled.mode = new.value().mode;
        disabled.flags = new.value().flags;
        if let Err(error) = self.write_filter_config(disabled) {
            let _ = self.reconcile_maps(new, &old);
            let _ = self.write_filter_config(old.value());
            return Err(error);
        }
        Ok(())
    }

    fn write_filter_config(&mut self, value: XdpFilterValue) -> Result<(), ProbeError> {
        let map = self
            .ebpf
            .map_mut("filter_config")
            .ok_or_else(|| internal("eBPF object is missing the `filter_config` map"))?;
        let mut config: Array<&mut MapData, XdpFilterValue> = Array::try_from(map)
            .map_err(|error| internal(format!("`filter_config` map type is invalid: {error}")))?;
        config
            .set(0, value, 0)
            .map_err(|error| internal(format!("failed to update the XDP filter mode: {error}")))
    }

    fn reconcile_maps(
        &mut self,
        old: &XdpFilterConfig,
        new: &XdpFilterConfig,
    ) -> Result<(), ProbeError> {
        self.reconcile_nets_v4(&old.nets_v4, &new.nets_v4)?;
        self.reconcile_nets_v6(&old.nets_v6, &new.nets_v6)?;
        self.reconcile_ports(&old.ports, &new.ports)?;
        self.reconcile_protos(&old.protos, &new.protos)?;
        Ok(())
    }

    fn reconcile_nets_v4(
        &mut self,
        old: &[(std::net::Ipv4Addr, u8)],
        new: &[(std::net::Ipv4Addr, u8)],
    ) -> Result<(), ProbeError> {
        if old.is_empty() && new.is_empty() {
            return Ok(());
        }
        let map = self
            .ebpf
            .map_mut("nets_v4")
            .ok_or_else(|| internal("eBPF object is missing the `nets_v4` map"))?;
        let mut trie: LpmTrie<&mut MapData, u32, u8> = LpmTrie::try_from(map)
            .map_err(|error| internal(format!("`nets_v4` LPM trie is invalid: {error}")))?;
        for (address, prefix) in old {
            if new.contains(&(*address, *prefix)) {
                continue;
            }
            let key = Key::new(u32::from(*prefix), u32::from(*address).to_be());
            match trie.get(&key, 0) {
                Ok(_) => {
                    trie.remove(&key).map_err(|error| {
                        internal(format!(
                            "failed to remove {address}/{prefix} from `nets_v4`: {error}"
                        ))
                    })?;
                }
                Err(MapError::KeyNotFound) => {}
                Err(error) => {
                    return Err(internal(format!(
                        "failed to look up {address}/{prefix} in `nets_v4`: {error}"
                    )));
                }
            }
        }
        for (address, prefix) in new {
            if old.contains(&(*address, *prefix)) {
                continue;
            }
            let key = Key::new(u32::from(*prefix), u32::from(*address).to_be());
            trie.insert(&key, 1u8, 0).map_err(|error| {
                internal(format!(
                    "failed to insert {address}/{prefix} into `nets_v4`: {error}"
                ))
            })?;
        }
        Ok(())
    }

    fn reconcile_nets_v6(
        &mut self,
        old: &[(std::net::Ipv6Addr, u8)],
        new: &[(std::net::Ipv6Addr, u8)],
    ) -> Result<(), ProbeError> {
        if old.is_empty() && new.is_empty() {
            return Ok(());
        }
        let map = self
            .ebpf
            .map_mut("nets_v6")
            .ok_or_else(|| internal("eBPF object is missing the `nets_v6` map"))?;
        let mut trie: LpmTrie<&mut MapData, XdpIpv6Addr, u8> = LpmTrie::try_from(map)
            .map_err(|error| internal(format!("`nets_v6` LPM trie is invalid: {error}")))?;
        for (address, prefix) in old {
            if new.contains(&(*address, *prefix)) {
                continue;
            }
            let key = Key::new(u32::from(*prefix), XdpIpv6Addr(address.octets()));
            match trie.get(&key, 0) {
                Ok(_) => {
                    trie.remove(&key).map_err(|error| {
                        internal(format!(
                            "failed to remove {address}/{prefix} from `nets_v6`: {error}"
                        ))
                    })?;
                }
                Err(MapError::KeyNotFound) => {}
                Err(error) => {
                    return Err(internal(format!(
                        "failed to look up {address}/{prefix} in `nets_v6`: {error}"
                    )));
                }
            }
        }
        for (address, prefix) in new {
            if old.contains(&(*address, *prefix)) {
                continue;
            }
            let key = Key::new(u32::from(*prefix), XdpIpv6Addr(address.octets()));
            trie.insert(&key, 1u8, 0).map_err(|error| {
                internal(format!(
                    "failed to insert {address}/{prefix} into `nets_v6`: {error}"
                ))
            })?;
        }
        Ok(())
    }

    fn reconcile_ports(&mut self, old: &[u16], new: &[u16]) -> Result<(), ProbeError> {
        if old.is_empty() && new.is_empty() {
            return Ok(());
        }
        let map = self
            .ebpf
            .map_mut("ports")
            .ok_or_else(|| internal("eBPF object is missing the `ports` map"))?;
        let mut ports: Array<&mut MapData, u8> = Array::try_from(map)
            .map_err(|error| internal(format!("`ports` bitmap map is invalid: {error}")))?;
        for port in old {
            if !new.contains(port) {
                ports.set(u32::from(*port), 0u8, 0).map_err(|error| {
                    internal(format!(
                        "failed to clear port {port} in the XDP filter: {error}"
                    ))
                })?;
            }
        }
        for port in new {
            if !old.contains(port) {
                ports.set(u32::from(*port), 1u8, 0).map_err(|error| {
                    internal(format!(
                        "failed to add port {port} to the XDP filter: {error}"
                    ))
                })?;
            }
        }
        Ok(())
    }

    fn reconcile_protos(&mut self, old: &[u8], new: &[u8]) -> Result<(), ProbeError> {
        if old.is_empty() && new.is_empty() {
            return Ok(());
        }
        let map = self
            .ebpf
            .map_mut("protos")
            .ok_or_else(|| internal("eBPF object is missing the `protos` map"))?;
        let mut protos: Array<&mut MapData, u8> = Array::try_from(map)
            .map_err(|error| internal(format!("`protos` bitmap map is invalid: {error}")))?;
        for proto in old {
            if !new.contains(proto) {
                protos.set(u32::from(*proto), 0u8, 0).map_err(|error| {
                    internal(format!(
                        "failed to clear protocol {proto} in the XDP filter: {error}"
                    ))
                })?;
            }
        }
        for proto in new {
            if !old.contains(proto) {
                protos.set(u32::from(*proto), 1u8, 0).map_err(|error| {
                    internal(format!(
                        "failed to add protocol {proto} to the XDP filter: {error}"
                    ))
                })?;
            }
        }
        Ok(())
    }

    /// Detaches the XDP program. Dropping the backend afterwards closes the
    /// remaining file descriptors.
    ///
    /// Takes `&mut self` so setup-cleanup helpers that only hold a mutable
    /// borrow can detach without taking ownership; `link_id` makes the call
    /// idempotent.
    pub fn finish(&mut self) -> Result<(), ProbeError> {
        if let Some(link_id) = self.link_id.take() {
            let program = self
                .ebpf
                .program_mut("xdp_capture")
                .ok_or_else(|| internal("`xdp_capture` disappeared before detach"))?;
            let xdp: &mut Xdp = program
                .try_into()
                .map_err(|_| internal("`xdp_capture` is not an XDP program"))?;
            xdp.detach(link_id)
                .map_err(|error| internal(format!("failed to detach XDP program: {error}")))?;
        }
        Ok(())
    }
}

fn apply_filter(ebpf: &mut Ebpf, filter: &XdpFilterConfig) -> Result<(), ProbeError> {
    {
        let map = ebpf
            .map_mut("filter_config")
            .ok_or_else(|| internal("eBPF object is missing the `filter_config` map"))?;
        let mut config: Array<&mut MapData, XdpFilterValue> = Array::try_from(map)
            .map_err(|error| internal(format!("`filter_config` map type is invalid: {error}")))?;
        config
            .set(0, filter.value(), 0)
            .map_err(|error| internal(format!("failed to write the XDP filter mode: {error}")))?;
    }

    if filter.mode != XdpFilterMode::Symmetric {
        return Ok(());
    }

    if !filter.nets_v4.is_empty() {
        let map = ebpf
            .map_mut("nets_v4")
            .ok_or_else(|| internal("eBPF object is missing the `nets_v4` map"))?;
        let mut trie: LpmTrie<&mut MapData, u32, u8> = LpmTrie::try_from(map)
            .map_err(|error| internal(format!("`nets_v4` LPM trie is invalid: {error}")))?;
        for (address, prefix) in &filter.nets_v4 {
            let key = Key::new(u32::from(*prefix), u32::from(*address).to_be());
            trie.insert(&key, 1u8, 0).map_err(|error| {
                internal(format!(
                    "failed to insert {address}/{prefix} into `nets_v4`: {error}"
                ))
            })?;
        }
    }

    if !filter.nets_v6.is_empty() {
        let map = ebpf
            .map_mut("nets_v6")
            .ok_or_else(|| internal("eBPF object is missing the `nets_v6` map"))?;
        let mut trie: LpmTrie<&mut MapData, XdpIpv6Addr, u8> = LpmTrie::try_from(map)
            .map_err(|error| internal(format!("`nets_v6` LPM trie is invalid: {error}")))?;
        for (address, prefix) in &filter.nets_v6 {
            let key = Key::new(u32::from(*prefix), XdpIpv6Addr(address.octets()));
            trie.insert(&key, 1u8, 0).map_err(|error| {
                internal(format!(
                    "failed to insert {address}/{prefix} into `nets_v6`: {error}"
                ))
            })?;
        }
    }

    if !filter.ports.is_empty() {
        let map = ebpf
            .map_mut("ports")
            .ok_or_else(|| internal("eBPF object is missing the `ports` map"))?;
        let mut ports: Array<&mut MapData, u8> = Array::try_from(map)
            .map_err(|error| internal(format!("`ports` bitmap map is invalid: {error}")))?;
        for port in &filter.ports {
            ports.set(u32::from(*port), 1u8, 0).map_err(|error| {
                internal(format!(
                    "failed to add port {port} to the XDP filter: {error}"
                ))
            })?;
        }
    }

    if !filter.protos.is_empty() {
        let map = ebpf
            .map_mut("protos")
            .ok_or_else(|| internal("eBPF object is missing the `protos` map"))?;
        let mut protos: Array<&mut MapData, u8> = Array::try_from(map)
            .map_err(|error| internal(format!("`protos` bitmap map is invalid: {error}")))?;
        for proto in &filter.protos {
            protos.set(u32::from(*proto), 1u8, 0).map_err(|error| {
                internal(format!(
                    "failed to add protocol {proto} to the XDP filter: {error}"
                ))
            })?;
        }
    }

    Ok(())
}

fn attach(xdp: &mut Xdp, iface: &str) -> Result<(Mode, XdpLinkId), ProbeError> {
    match xdp.attach(iface, XdpMode::Driver) {
        Ok(link_id) => Ok((Mode::Native, link_id)),
        Err(driver_error) => {
            if is_permission_error(&driver_error) {
                return Err(permission(format!(
                    "attaching XDP in native mode was denied: {driver_error}"
                )));
            }

            match xdp.attach(iface, XdpMode::Skb) {
                Ok(link_id) => Ok((Mode::Generic, link_id)),
                Err(generic_error) => {
                    if is_permission_error(&generic_error) {
                        return Err(permission(format!(
                            "attaching XDP in generic mode was denied: {generic_error}"
                        )));
                    }
                    if is_busy_error(&driver_error) || is_busy_error(&generic_error) {
                        return Err(interface(format!(
                            "an XDP program appears to be already attached to {iface}; \
                             native attempt: {driver_error}; generic attempt: {generic_error}"
                        )));
                    }
                    Err(interface(format!(
                        "XDP attach failed on {iface}; native attempt: {driver_error}; \
                         generic attempt: {generic_error}"
                    )))
                }
            }
        }
    }
}

fn map_ebpf_error(error: EbpfError) -> ProbeError {
    match error {
        // Everything below happens in userspace while parsing the embedded
        // object (ELF, BTF, sections, relocations). A failure here means the
        // artifact or this crate is broken, not that the platform lacks XDP
        // support, so it must never be reported as `unsupported`.
        EbpfError::ParseError(error) => {
            internal(format!("failed to parse the embedded eBPF object: {error}"))
        }
        EbpfError::BtfError(error) => internal(format!(
            "failed to parse BTF in the embedded eBPF object: {error}"
        )),
        EbpfError::RelocationError(error) => internal(format!(
            "failed to relocate the embedded eBPF object: {error}"
        )),
        EbpfError::BtfRelocationError(error) => internal(format!(
            "failed to relocate BTF in the embedded eBPF object: {error}"
        )),
        EbpfError::NoBTF => internal("the embedded eBPF object contains no BTF"),
        EbpfError::UnexpectedPinningType { name } => internal(format!(
            "the embedded eBPF object uses an unexpected pinning type {name}"
        )),
        // Maps are created through BPF syscalls while the object is loaded, so
        // the kernel's answer is a platform signal rather than a parse error.
        EbpfError::MapError(error) => map_map_error(&error),
        EbpfError::ProgramError(error) => map_program_load_error(error),
        EbpfError::FileError { path, error } => crate::error::io(format!(
            "failed to read the eBPF object `{}`: {error}",
            path.display()
        )),
    }
}

fn map_map_error(error: &MapError) -> ProbeError {
    match error {
        MapError::CreateError { name, io_error } => {
            if is_permission_errno(io_error.raw_os_error()) {
                permission(format!("creating the `{name}` map was denied: {io_error}"))
            } else {
                interface(format!(
                    "the kernel rejected the `{name}` map of the embedded eBPF object: {io_error}"
                ))
            }
        }
        // Any other map error is structural: the object's map definition or
        // metadata is invalid. That is an artifact defect, not a platform
        // limitation.
        _ => internal(format!(
            "the embedded eBPF object has an invalid map definition: {error}"
        )),
    }
}

fn map_program_load_error(error: ProgramError) -> ProbeError {
    match &error {
        ProgramError::LoadError {
            io_error,
            verifier_log,
        } => {
            if is_permission_errno(io_error.raw_os_error()) {
                permission(format!(
                    "loading `xdp_capture` was denied: {io_error}; verifier log: {verifier_log}"
                ))
            } else {
                interface(format!(
                    "the kernel rejected `xdp_capture`: {io_error}; verifier log:\n{verifier_log}"
                ))
            }
        }
        ProgramError::SyscallError(syscall) => {
            if is_permission_errno(syscall.io_error.raw_os_error()) {
                permission(format!("loading `xdp_capture` was denied: {error}"))
            } else if error.to_string().contains("unknown func")
                || error.to_string().contains("invalid func")
            {
                interface(format!(
                    "the kernel does not support a helper used by this probe (bpf_xdp_load_bytes \
                     requires Linux 5.18 or newer): {error}"
                ))
            } else {
                interface(format!("failed to load `xdp_capture`: {error}"))
            }
        }
        ProgramError::MapError(error) => map_map_error(error),
        ProgramError::Btf(error) => {
            internal(format!("failed to load BTF for `xdp_capture`: {error}"))
        }
        _ => interface(format!("failed to load `xdp_capture`: {error}")),
    }
}

fn is_permission_errno(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::EPERM | libc::EACCES))
}

fn is_permission_error(error: &ProgramError) -> bool {
    matches!(aya_errno(error), Some(libc::EPERM | libc::EACCES))
}

fn is_busy_error(error: &ProgramError) -> bool {
    matches!(aya_errno(error), Some(libc::EBUSY))
}

fn aya_errno(error: &ProgramError) -> Option<i32> {
    match error {
        ProgramError::SyscallError(syscall) => syscall.io_error.raw_os_error(),
        ProgramError::XdpError(XdpError::NetlinkError(netlink)) => netlink.raw_os_error(),
        _ => None,
    }
}
