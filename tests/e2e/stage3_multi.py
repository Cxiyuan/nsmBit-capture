#!/usr/bin/env python3
"""Stage-3 multi-port, resource-budget and P2 #4/#5 end-to-end tests.

Every scenario runs as root on a GitHub-hosted Ubuntu runner and drives the
real `nsmbit` binary against real veth/netns pairs. Ports are wired as
independent veth pairs with no IP addresses: frames are built and sent with
AF_PACKET so the host kernel cannot answer them and pollute the captures.
Traffic for each port carries a distinct port id, source/destination IP, UDP
port and payload, so cross-port contamination is visible in the pcapng itself,
in each port's meta/stats files and in the process summary.

Scenarios:
  two-port       two veth pairs send 40/35 different numbered UDP frames
                 concurrently. Each pcapng contains exactly its own frames in
                 order, nothing from the other port. Each port has its own
                 meta/stats with schema v1, a distinct session id and
                 stats.shutdown_drops. The aggregate line reports
                 ports=2 started=2 failed=0 exit_code=0.
  three-port     three veth pairs send 30/40/50 frames; same per-port
                 isolation and schema checks, aggregate ring 3 x 64MB = 192MB.
  failure-isolation
                 (a) a configured interface that does not exist fails that
                     port only (exit 4); the other ports keep capturing and
                     their data is intact;
                 (b) a real XDP attach conflict on one port (a second capture
                     already owns the interface) fails that port only with the
                     documented exit 4 and `xdp off` hint; the already-running
                     capture's files are not deleted;
                 (c) a port whose output directory does not exist fails that
                     port only (exit 2); the other port keeps capturing;
                 (d) P2 #10 (issue #10) a port whose stats journal lives on a
                     small tmpfs that is filled while both ports capture stops
                     that port only (exit_reason=error, explicit meta error,
                     finalised pcapng); the other port keeps capturing after
                     it and its files are complete and not deleted. The
                     failure appears when the journal needs a new page, since
                     appends into its already-allocated page still succeed.
  pcapng-write-isolation
                 P2 #10 (issue #10) the other half of the same contract: one
                 port's output pcapng (not its stats journal) is placed on a
                 genuinely small 4 MiB tmpfs and jumbo frames fill it until the
                 kernel returns ENOSPC from write(2). The failed port must stop
                 only itself with exit_reason=error, report the write failure
                 in meta/stats/log, and never publish the requested final file:
                 the captured bytes are kept under exactly one recoverable
                 `<output>.partial.*` file that an independent reader can
                 parse. A truncated final block is tolerated and reported as
                 WARN, never hidden. It must release XDP/promisc; the other
                 port must keep capturing before and after the failure and keep
                 complete pcapng/meta/stats. The aggregate is exit 5 /
                 failed=1. A test-only LD_PRELOAD fixture releases a test-owned
                 filler file after observing the real ENOSPC, so the terminal
                 metadata (a sibling of the output file) can still be written
                 on the same tmpfs; it never fakes the errno and never touches
                 product data.
  ring-budget-start
                 the accepted aggregate ring configurations really start and
                 report their capacities: 128MB+64MB and 3 x 64MB. Process
                 RSS is sampled over a short startup window against the 512 MiB
                 hard limit; a peak at or above 85% is printed and recorded as
                 a near-limit warning. The hard assertion remains peak <
                 512 MiB. The scenario runs with both the debug (stage3-multi)
                 and release (stage3-resource) binaries and records the build.
  rss-sustained  P2 #11 (issue #11): 128MB+64MB and 3 x 64MB start and keep
                 receiving sustained traffic for several seconds while the
                 process RSS is sampled. The peak, the 512 MiB headroom and
                 the percentage of the hard limit are reported; a peak at or
                 above 85% is flagged explicitly (not hidden, not relaxed).
                 The hard assertion remains peak < 512 MiB.
  rss-aggregate  a test-only LD_PRELOAD fixture makes the process resident set
                 exceed 512 MiB; the aggregate guard must stop all ports with
                 exit 5, a message that names the memory hard limit, and
                 terminal meta/pcapng files. Every port must report the
                 multi-port `resource_limit` exit reason (the single-port
                 stage-1 rss-guard keeps the stage-1 `error` contract and is
                 intentionally not changed here). No silent stop.
  cpu-aggregate  a test-only LD_PRELOAD fixture burns CPU in several threads;
                 the aggregate monitor must stop all ports with exit 5 after
                 three one-second samples above the two-core budget and write
                 exit_reason=resource_limit for every port. No silent stop.
  shutdown-drops P2 #4 regression: 128MB ring, consumer frozen while 70000
                 2048-byte frames arrive, then SIGTERM+SIGCONT. A test-only
                 LD_PRELOAD fixture adds a per-write delay on regular files
                 (a slow output device) so the bounded 250ms drain cannot empty
                 the ring. The records left after the producer is detached must
                 be counted as stats.shutdown_drops in the summary, meta and
                 stats stop event, with the warning on stderr. The total is
                 conserved: captured + shutdown_drops + kernel_drops +
                 user_drops + filtered must equal the number of frames sent
                 (P2 #9, issue #9). The fixture changes storage timing only;
                 the product code under test is unchanged.

There is no skip path. Failures leave logs, pcapng/meta/stats and JSON
evidence in the artifact directory.
"""

import argparse
import errno
import glob
import json
import os
import shutil
import signal
import struct
import subprocess
import sys
import time
import traceback

import stage1_e2e as stage1
import xdp_e2e as base
from pcapng import parse_pcapng, parse_pcapng_prefix
from xdp_e2e import (
    NET_HELPER,
    Failure,
    check,
    parse_fields,
    run,
    wait_until,
    write_bytes,
    write_json,
)

RING_64 = 64 * 1024 * 1024
RING_128 = 128 * 1024 * 1024
MIB = 1024 * 1024
MULTI_RING_BUDGET = 192 * 1024 * 1024
MEMORY_LIMIT_MIB = 512
MULTI_MEMORY_LIMIT_BYTES = MEMORY_LIMIT_MIB * MIB
# D-072 derived cap for the 512 MiB test limit with no engine queues:
# (512 - 128) * 50% = 192 MiB. The reported budget is min(configured rings, cap).
MULTI_RING_BUDGET_CAP_BYTES = (MULTI_MEMORY_LIMIT_BYTES - 128 * MIB) // 2
MULTI_SHARED = {
    "duration": 60,
    "reserve_size": "0",
    "stats_interval": 1,
    "memory_limit_mib": MEMORY_LIMIT_MIB,
}
MULTI_SHARED_SUSTAINED = dict(MULTI_SHARED, duration=120)


def reported_ring_budget(rings):
    return min(sum(rings), MULTI_RING_BUDGET_CAP_BYTES)

MARKER = b"P3M"
UDP_PAYLOAD_LEN = 64
CUSTOM_ETHERTYPE = 0x88B5

# 70000 * 2048 bytes is 143 MiB, enough to fill a 128 MiB ring even after the
# kernel has applied flow/queue limits, so kernel_drops proves the ring was
# saturated.
SHUTDOWN_SEND_COUNT = 70000
SHUTDOWN_FRAME_LEN = 2048
SHUTDOWN_SLOW_WRITE_US = "500"

# P2 #10 (issue #10): one port's stats journal is placed on a small tmpfs that
# is filled to ENOSPC while both ports are capturing. The port must fail
# only itself with exit_reason=error, keep its finalised pcapng and write a
# terminal meta; the other port must keep capturing and keep all of its data.
WRITE_FAILURE_A_FRAMES = 15
WRITE_FAILURE_A_EXTRA_FRAMES = 10
WRITE_FAILURE_B_FRAMES = 12
WRITE_FAILURE_TMPFS_SIZE = "3m"
WRITE_FAILURE_FILL_BLOCK = 64 * 1024

# P2 #10 (issue #10), pcapng half: one port's output pcapng is on a 4 MiB
# tmpfs. A test-owned filler reserves part of it; jumbo frames fill the rest
# until the kernel returns ENOSPC. The fixture pcapng_enospc.c then unlinks the
# filler so the terminal meta (a sibling of the output) can still be written.
PCAPNG_FAILURE_TMPFS_SIZE = "4m"
PCAPNG_FAILURE_FILLER_BYTES = 1 * 1024 * 1024
PCAPNG_FAILURE_A_FRAMES = 20
PCAPNG_FAILURE_A_EXTRA_FRAMES = 10
PCAPNG_FAILURE_B_FRAMES = 12000
PCAPNG_FAILURE_B_FRAME_LEN = 9000

# P2 #11 (issue #11): sustained traffic for several seconds while the process
# RSS is sampled. The aggregate hard limit stays 512 MiB; >= 85% is reported
# as a warning and in results.json, never silently dropped.
RSS_SUSTAINED_FRAMES = 8000
RSS_SUSTAINED_INTERVAL_SECONDS = 0.001
RSS_SUSTAINED_MIN_SECONDS = 5.0
RSS_SUSTAINED_FRAME_LEN = 512
RSS_NEAR_LIMIT_RATIO = 0.85
RSS_SAMPLE_INTERVAL_SECONDS = 0.05
RSS_STARTUP_WINDOW_SECONDS = 1.0


class Context:
    def __init__(self, args):
        self.probe = os.path.abspath(args.nsmbit)
        self.probe_style = "subcommand"
        self.artifacts = os.path.abspath(args.artifacts)
        self.os_label = args.os_label
        self.build_label = args.build_label
        self.suffix = "{:04x}".format(os.getpid() & 0xFFFF)
        self.slow_write = (
            os.path.abspath(args.slow_write) if args.slow_write else None
        )
        self.rss_preload = (
            os.path.abspath(args.rss_preload) if args.rss_preload else None
        )
        self.cpu_preload = (
            os.path.abspath(args.cpu_preload) if args.cpu_preload else None
        )
        self.pcapng_enospc = (
            os.path.abspath(args.pcapng_enospc) if args.pcapng_enospc else None
        )

    def art(self, name):
        return os.path.join(self.artifacts, name)


# ---------------------------------------------------------------------------
# Independent veth/netns topology
# ---------------------------------------------------------------------------


class PortTopology:
    """One veth pair with the peer in a fresh netns; no IP stack involved.

    Plain IP addressing is deliberately not configured. Frames are injected
    with AF_PACKET and carry TEST-NET addresses that are not assigned anywhere,
    so the host cannot emit ICMP replies or ARP into the port under test.
    """

    def __init__(self, context, tag, index, mtu=9000):
        self.context = context
        self.ns = "nsmbit3-{}-{}-{}".format(tag, index, context.suffix)
        self.host_if = "h3{}{}{}".format(tag, index, context.suffix)
        self.ns_if = "n3{}{}{}".format(tag, index, context.suffix)
        self.host_mac = "02:6e:30:00:{:02x}:01".format(index & 0xFF)
        self.ns_mac = "02:6e:30:00:{:02x}:02".format(index & 0xFF)
        self.mtu = mtu
        self.created = False

    def _ns(self, *command):
        return ["ip", "netns", "exec", self.ns] + list(command)

    def create(self):
        run(["ip", "netns", "add", self.ns])
        self.created = True
        run(
            [
                "ip",
                "link",
                "add",
                self.host_if,
                "type",
                "veth",
                "peer",
                "name",
                self.ns_if,
            ]
        )
        run(["ip", "link", "set", self.ns_if, "netns", self.ns])
        run(["ip", "link", "set", "dev", self.host_if, "address", self.host_mac])
        run(["ip", "link", "set", "dev", self.host_if, "mtu", str(self.mtu)])
        run(self._ns("ip", "link", "set", "dev", self.ns_if,
                     "address", self.ns_mac))
        run(self._ns("ip", "link", "set", "dev", self.ns_if,
                     "mtu", str(self.mtu)))
        # No IP addresses and no IPv6: nothing but the injected frames can
        # reach the XDP hook.
        run(["sysctl", "-w",
             "net.ipv6.conf.{}.disable_ipv6=1".format(self.host_if)])
        run(self._ns("sysctl", "-w", "net.ipv6.conf.all.disable_ipv6=1"))
        run(self._ns("sysctl", "-w", "net.ipv6.conf.default.disable_ipv6=1"))
        run(self._ns("sysctl", "-w",
                     "net.ipv6.conf.{}.disable_ipv6=1".format(self.ns_if)))
        run(["ip", "link", "set", self.host_if, "up"])
        run(self._ns("ip", "link", "set", self.ns_if, "up"))
        run(self._ns("ip", "link", "set", "lo", "up"))

    def destroy(self):
        if not self.created:
            return
        base.run_quiet(["ip", "link", "set", self.host_if, "promisc", "off"])
        base.run_quiet(["ip", "netns", "del", self.ns])
        base.run_quiet(["ip", "link", "del", self.host_if])
        self.created = False


# ---------------------------------------------------------------------------
# Frame construction, sending and log parsing
# ---------------------------------------------------------------------------


def internet_checksum(data):
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp_payload(port_index, sequence):
    payload = (
        MARKER
        + bytes([port_index & 0xFF])
        + struct.pack(">I", sequence)
    )
    filler = bytes(
        ((port_index * 17 + sequence + index) & 0xFF)
        for index in range(UDP_PAYLOAD_LEN - len(payload))
    )
    return payload + filler


def udp_frame(topology, port_index, sequence):
    source = bytes([203, 0, 113, (10 + port_index) & 0xFF])
    destination = bytes([198, 51, 100, (10 + port_index) & 0xFF])
    source_port = 41000 + port_index * 100
    destination_port = 45000 + port_index * 100

    payload = udp_payload(port_index, sequence)
    udp = struct.pack(
        ">HHHH", source_port, destination_port, 8 + len(payload), 0
    ) + payload
    header = bytearray(20)
    header[0] = 0x45
    header[2:4] = struct.pack(">H", 20 + len(udp))
    header[4:6] = struct.pack(">H", 1)
    header[6:8] = struct.pack(">H", 0x4000)
    header[8] = 64
    header[9] = 17
    header[12:16] = source
    header[16:20] = destination
    header[10:12] = struct.pack(">H", internet_checksum(header))
    ip_packet = bytes(header) + udp
    return base.ethernet_frame(
        topology.host_mac, topology.ns_mac, 0x0800, ip_packet
    )


def expected_destination_port(port_index):
    return 45000 + port_index * 100


def write_frame_dir(context, name, frames):
    root = context.art(name)
    os.makedirs(root, mode=0o700, exist_ok=True)
    os.chmod(root, 0o700)
    for index, frame in enumerate(frames):
        write_bytes(os.path.join(root, "{:04d}.bin".format(index)), frame)
    return root


def send_frame_dirs(context, topologies, frame_dirs, tag):
    """Send every port's frames concurrently so the ports are live together."""
    processes = []
    handles = []
    try:
        for index, (topology, frame_dir) in enumerate(
            zip(topologies, frame_dirs)
        ):
            log_path = context.art("multi-{}-sender-{}.log".format(tag, index))
            handle = base.open_private_log(log_path)
            command = [
                "ip", "netns", "exec", topology.ns,
                sys.executable, NET_HELPER, "send-frames",
                "--iface", topology.ns_if,
                "--frame-dir", frame_dir,
            ]
            print("+ {}".format(" ".join(command)), flush=True)
            processes.append(subprocess.Popen(
                command, stdout=handle, stderr=subprocess.STDOUT))
            handles.append((handle, log_path))
        for index, process in enumerate(processes):
            code = process.wait(timeout=180)
            handle, log_path = handles[index]
            handle.close()
            if code != 0:
                raise Failure(
                    "port {} sender exited {}:\n{}".format(
                        index, code, base.read_text(log_path)))
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait()
        for handle, _log_path in handles:
            if not handle.closed:
                handle.close()


def wait_for_startups(capture, ifaces, timeout=60):
    def ready():
        seen = {}
        for line in capture.log().splitlines():
            if line.startswith("backend=") and "interface=" in line:
                fields = parse_fields(line)
                seen[fields.get("interface")] = fields
        if capture.process.poll() is not None:
            raise Failure(
                "capture exited with code {} before all ports started:\n{}".format(
                    capture.process.returncode, capture.log()))
        missing = [iface for iface in ifaces if iface not in seen]
        if missing:
            return None
        return seen

    return wait_until(
        ready, timeout, "startup lines for ports {}".format(list(ifaces))
    )


def wait_for_port_packets(capture, iface, count, timeout=45):
    def ready():
        if capture.process.poll() is not None:
            raise Failure(
                "capture exited with code {} before {} reported {} packets:\n{}".format(
                    capture.process.returncode, iface, count, capture.log()))
        for line in capture.log().splitlines():
            if not line.startswith("stats "):
                continue
            fields = parse_fields(line)
            if (fields.get("interface") == iface
                    and fields.get("packets") == str(count)):
                return True
        return False

    return wait_until(
        ready, timeout,
        "port {} to report {} captured packets".format(iface, count),
    )


def aggregate_from_log(log):
    for line in log.splitlines():
        if line.startswith("capture_aggregate "):
            return parse_fields(line)
    return None


def summary_for_output(log, output):
    for line in log.splitlines():
        if line.startswith("capture_complete "):
            fields = parse_fields(line)
            if fields.get("pcapng") == output:
                return fields
    return None


def meta_path(output):
    return os.path.splitext(output)[0] + ".meta.json"


def partial_paths(output):
    parent = os.path.dirname(output) or "."
    base_name = os.path.basename(output)
    return (
        glob.glob(os.path.join(parent, base_name + ".partial.*"))
        + glob.glob(os.path.join(parent, "." + base_name + ".partial.*"))
    )


def capture_files(output, stats_path=None):
    candidates = [output, meta_path(output)]
    if stats_path:
        candidates.append(stats_path)
    candidates.extend(partial_paths(output))
    return [path for path in candidates if os.path.lexists(path)]


def assert_no_capture_files(output, label, stats_path=None):
    leftovers = capture_files(output, stats_path)
    check(not leftovers,
          "{} created capture artefacts: {}".format(label, leftovers))


# ---------------------------------------------------------------------------
# Configuration files
# ---------------------------------------------------------------------------


def toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(value)


def write_text_private(path, text):
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)


def write_multi_config(context, name, ports, shared):
    lines = []
    for key, value in shared.items():
        lines.append("{} = {}".format(key, toml_value(value)))
    for port in ports:
        lines.append("")
        lines.append("[[capture]]")
        for key, value in port.items():
            lines.append("{} = {}".format(key, toml_value(value)))
    text = "\n".join(lines) + "\n"
    path = context.art(name)
    write_text_private(path, text)
    return path


def base_port(topology, output, stats_path, ring="64MB", snaplen=9000):
    # The config file takes a size string ("64MB"/"128MB"); the scenario
    # matrices use integer byte counts for their ring assertions.
    if isinstance(ring, int):
        ring = "{}MB".format(ring // (1024 * 1024))
    return {
        "iface": topology.host_if,
        "output": output,
        "snaplen": snaplen,
        "ring_buffer": ring,
        "stats": True,
        "stats_path": stats_path,
    }


# ---------------------------------------------------------------------------
# Per-port assertions
# ---------------------------------------------------------------------------


def assert_port_output(topology, output, stats_path, mode, count,
                       ring_bytes, port_index):
    info = parse_pcapng(output)
    check(info["has_shb"], "{} has no section header block".format(output))
    check(info["interfaces"] and info["interfaces"][0]["link_type"] == 1,
          "{} is not an Ethernet pcapng: {}".format(
              output, info["interfaces"]))
    check(info["interfaces"][0]["snaplen"] == 9000,
          "{} IDB snaplen is {}".format(
              output, info["interfaces"][0]["snaplen"]))
    check(len(info["packets"]) == count,
          "{} contains {} packets, expected {}".format(
              output, len(info["packets"]), count))

    expected_port = expected_destination_port(port_index)
    previous_timestamp = -1
    for index, packet in enumerate(info["packets"]):
        frame = packet["data"]
        check(packet["captured_len"] == len(frame),
              "{} record {} captured_len mismatch".format(output, index))
        check(packet["original_len"] == len(frame),
              "{} record {} original_len {} differs from frame length {}".format(
                  output, index, packet["original_len"], len(frame)))
        check(packet["timestamp_us"] >= previous_timestamp,
              "{} record {} timestamp went backwards".format(output, index))
        previous_timestamp = packet["timestamp_us"]
        check(frame[:6] == stage1.mac_bytes(topology.host_mac),
              "{} record {} destination MAC is not this port's host MAC".format(
                  output, index))
        parsed = base.parse_udp_frame(frame)
        check(parsed is not None,
              "{} record {} is not IPv4/UDP: {}".format(
                  output, index, frame[:32].hex()))
        _source_port, destination_port, payload = parsed
        check(destination_port == expected_port,
              "{} record {} destination port {} is not this port's {}; "
              "cross-port contamination".format(
                  output, index, destination_port, expected_port))
        check(payload == udp_payload(port_index, index),
              "{} record {} payload/order does not match port {} sequence {}".format(
                  output, index, port_index, index))
    stage1.assert_file_mode(output, 0o600, "{} pcapng".format(output))

    meta = stage1.assert_final_meta(
        meta_path(output), count, "signal", mode, topology.host_if,
        expected_drops=None, expected_ring_bytes=ring_bytes,
        expected_snaplen=9000,
    )
    check(meta.get("interface") == topology.host_if,
          "{} meta interface is {!r}".format(output, meta.get("interface")))
    check(meta["stats"].get("shutdown_drops") is not None,
          "{} meta is missing stats.shutdown_drops".format(output))
    check(isinstance(meta["stats"]["shutdown_drops"], int)
          and meta["stats"]["shutdown_drops"] >= 0,
          "{} meta stats.shutdown_drops is not a non-negative int: {!r}".format(
              output, meta["stats"].get("shutdown_drops")))
    check(meta.get("files", {}).get("pcapng") == output,
          "{} meta files.pcapng is {!r}".format(
              output, meta.get("files", {}).get("pcapng")))
    check(meta.get("files", {}).get("stats_jsonl") == stats_path,
          "{} meta files.stats_jsonl is {!r}".format(
              output, meta.get("files", {}).get("stats_jsonl")))

    events = stage1.assert_stats_events(stats_path, meta, "signal", count)
    for event in events:
        stats = event.get("stats")
        if isinstance(stats, dict):
            check(isinstance(stats.get("shutdown_drops"), int),
                  "{} event {!r} lacks an int stats.shutdown_drops".format(
                      stats_path, event.get("event")))
    stop = events[-1]
    check(stop["stats"].get("shutdown_drops")
          == meta["stats"].get("shutdown_drops"),
          "{} stop shutdown_drops {!r} differs from meta {!r}".format(
              stats_path, stop["stats"].get("shutdown_drops"),
              meta["stats"].get("shutdown_drops")))
    return meta


def assert_aggregate(log, ports, started, failed, exit_code, ring_total,
                     max_file_total=None,
                     memory_limit_bytes=MULTI_MEMORY_LIMIT_BYTES,
                     engine_count=0,
                     ring_budget_bytes=None):
    aggregate = aggregate_from_log(log)
    check(aggregate is not None,
          "capture has no capture_aggregate line:\n{}".format(log))
    check(aggregate.get("ports") == str(ports),
          "aggregate ports is {!r}, expected {}:\n{}".format(
              aggregate.get("ports"), ports, log))
    check(aggregate.get("started") == str(started),
          "aggregate started is {!r}, expected {}:\n{}".format(
              aggregate.get("started"), started, log))
    check(aggregate.get("failed") == str(failed),
          "aggregate failed is {!r}, expected {}:\n{}".format(
              aggregate.get("failed"), failed, log))
    check(aggregate.get("exit_code") == str(exit_code),
          "aggregate exit_code is {!r}, expected {}:\n{}".format(
              aggregate.get("exit_code"), exit_code, log))
    check(aggregate.get("ring_buffer_bytes_total") == str(ring_total),
          "aggregate ring total is {!r}, expected {}:\n{}".format(
              aggregate.get("ring_buffer_bytes_total"), ring_total, log))
    check(aggregate.get("memory_limit_bytes") == str(memory_limit_bytes),
          "aggregate memory_limit_bytes is {!r}, expected {}:\n{}".format(
              aggregate.get("memory_limit_bytes"), memory_limit_bytes, log))
    check(aggregate.get("engine_count") == str(engine_count),
          "aggregate engine_count is {!r}, expected {}:\n{}".format(
              aggregate.get("engine_count"), engine_count, log))
    if ring_budget_bytes is None:
        ring_budget_bytes = min(ring_total, MULTI_RING_BUDGET_CAP_BYTES)
    check(aggregate.get("ring_budget_bytes") == str(ring_budget_bytes),
          "aggregate ring_budget_bytes is {!r}, expected {}:\n{}".format(
              aggregate.get("ring_budget_bytes"), ring_budget_bytes, log))
    if max_file_total is not None:
        check(aggregate.get("max_file_bytes_total") == str(max_file_total),
              "aggregate max_file total is {!r}, expected {}:\n{}".format(
                  aggregate.get("max_file_bytes_total"), max_file_total, log))
    return aggregate


# ---------------------------------------------------------------------------
# Multi-port capture helper
# ---------------------------------------------------------------------------


def sample_rss_peak(pid, window_seconds, interval_seconds=RSS_SAMPLE_INTERVAL_SECONDS):
    """Sample VmRSS over a measurement window and return (peak, samples).

    The ring is mapped before the startup line, but pages become resident as
    the map is touched. A short window is more representative than one sample;
    it is a measurement window, not a synchronization primitive.
    """
    peak = None
    samples = 0
    deadline = time.monotonic() + window_seconds
    while True:
        rss = stage1.process_rss_mib(pid)
        if rss is not None:
            peak = rss if peak is None else max(peak, rss)
            samples += 1
        if time.monotonic() >= deadline:
            break
        time.sleep(interval_seconds)
    return peak, samples


def rss_report(context, tag, rings, peak, samples, window_seconds):
    ratio_percent = peak / MEMORY_LIMIT_MIB * 100.0
    headroom_mib = MEMORY_LIMIT_MIB - peak
    near_limit = peak >= MEMORY_LIMIT_MIB * RSS_NEAR_LIMIT_RATIO
    message = (
        "[RSS] {} build={} rings={} startup={:.1f}s samples={} peak={:.1f}MiB "
        "({:.1f}% of {}MiB) headroom={:.1f}MiB".format(
            tag, context.build_label or "unknown", rings, window_seconds,
            samples, peak, ratio_percent, MEMORY_LIMIT_MIB, headroom_mib))
    if near_limit:
        message += (
            " [WARN] peak is at or above {}% of the hard limit; report to "
            "PM/audit, do not treat as healthy headroom".format(
                int(RSS_NEAR_LIMIT_RATIO * 100)))
    print(message, flush=True)
    return {
        "binary": context.build_label or "unknown",
        "rings": rings,
        "window_seconds": round(window_seconds, 2),
        "samples": samples,
        "peak_mib": round(peak, 2),
        "memory_limit_mib": MEMORY_LIMIT_MIB,
        "headroom_mib": round(headroom_mib, 2),
        "ratio_percent": round(ratio_percent, 2),
        "near_limit_warning": near_limit,
    }


def run_multi_case(context, tag, counts, rings, check_rss=True):
    topologies = []
    capture = None
    try:
        topologies = [
            PortTopology(context, tag, index) for index in range(len(counts))
        ]
        for topology in topologies:
            topology.create()

        outputs = []
        stats_paths = []
        ports = []
        frame_dirs = []
        for index, (topology, count, ring) in enumerate(
            zip(topologies, counts, rings)
        ):
            output = context.art("multi-{}-{}.pcapng".format(tag, index))
            stats_path = context.art(
                "multi-{}-{}.stats.jsonl".format(tag, index))
            outputs.append(output)
            stats_paths.append(stats_path)
            ports.append(base_port(topology, output, stats_path, ring=ring))
            frames = [
                udp_frame(topology, index, sequence)
                for sequence in range(count)
            ]
            frame_dirs.append(write_frame_dir(
                context, "multi-{}-{}.frames".format(tag, index), frames))

        config_path = write_multi_config(
            context,
            "multi-{}.toml".format(tag),
            ports,
            {
                "duration": 60,
                "reserve_size": "0",
                "stats_interval": 1,
                "memory_limit_mib": MEMORY_LIMIT_MIB,
            },
        )
        capture = base.CaptureProcess(
            context, ["--config", config_path],
            context.art("multi-{}.log".format(tag)),
        )
        ifaces = [topology.host_if for topology in topologies]
        startups = wait_for_startups(capture, ifaces)
        modes = {}
        for index, topology in enumerate(topologies):
            fields = startups[topology.host_if]
            check(fields.get("backend") == "aya",
                  "{} startup backend is {!r}".format(
                      topology.host_if, fields.get("backend")))
            check(fields.get("ring_buffer_bytes") == str(rings[index]),
                  "{} startup ring_buffer_bytes is {!r}, expected {}".format(
                      topology.host_if, fields.get("ring_buffer_bytes"),
                      rings[index]))
            check(fields.get("memory_limit_bytes")
                  == str(MULTI_MEMORY_LIMIT_BYTES),
                  "{} startup memory_limit_bytes is {!r}, expected {}".format(
                      topology.host_if, fields.get("memory_limit_bytes"),
                      MULTI_MEMORY_LIMIT_BYTES))
            check("memory_limit_mib"
                  in fields.get("memory_limit_source", ""),
                  "{} startup memory_limit_source is {!r}".format(
                      topology.host_if, fields.get("memory_limit_source")))
            check(fields.get("engine_count") == "0",
                  "{} startup engine_count is {!r}, expected 0".format(
                      topology.host_if, fields.get("engine_count")))
            check(fields.get("ring_budget_bytes")
                  == str(reported_ring_budget(rings)),
                  "{} startup ring_budget_bytes is {!r}, expected {}".format(
                      topology.host_if, fields.get("ring_budget_bytes"),
                      reported_ring_budget(rings)))
            check(fields.get("snaplen") == "9000",
                  "{} startup snaplen is {!r}".format(
                      topology.host_if, fields.get("snaplen")))
            modes[topology.host_if] = fields.get("mode")
            check(modes[topology.host_if] in ("native", "generic"),
                  "{} reported an unknown XDP mode".format(topology.host_if))

        rss = None
        if check_rss:
            peak, samples = sample_rss_peak(
                capture.pid, RSS_STARTUP_WINDOW_SECONDS)
            check(peak is not None,
                  "VmRSS is unavailable for pid {}".format(capture.pid))
            check(peak < MEMORY_LIMIT_MIB,
                  "aggregate startup RSS {:.1f} MiB exceeds the {} MiB hard "
                  "limit with rings {}".format(
                      peak, MEMORY_LIMIT_MIB, rings))
            rss = rss_report(
                context, tag, rings, peak, samples,
                RSS_STARTUP_WINDOW_SECONDS)

        send_frame_dirs(context, topologies, frame_dirs, tag)
        for index, topology in enumerate(topologies):
            wait_for_port_packets(
                capture, topology.host_if, counts[index])

        capture.send_signal(signal.SIGTERM)
        code = capture.wait(90)
        log = capture.log()
        check(code == 0,
              "multi {} exited {}, expected 0:\n{}".format(tag, code, log))

        ring_total = sum(rings)
        max_file_total = 10737418240 * len(rings)
        assert_aggregate(
            log, len(counts), len(counts), 0, 0, ring_total,
            max_file_total=max_file_total,
        )
        session_ids = set()
        details = []
        for index, topology in enumerate(topologies):
            meta = assert_port_output(
                topology, outputs[index], stats_paths[index],
                modes[topology.host_if], counts[index], rings[index], index,
            )
            session_id = meta.get("session_id")
            check(session_id not in session_ids,
                  "port {} reuses session_id {} from another port".format(
                      index, session_id))
            session_ids.add(session_id)
            details.append({
                "iface": topology.host_if,
                "output": outputs[index],
                "packets": counts[index],
                "ring_bytes": rings[index],
                "session_id": session_id,
                "exit_reason": meta.get("exit_reason"),
                "shutdown_drops": meta["stats"]["shutdown_drops"],
            })
        return {
            "ports": len(counts),
            "rings": rings,
            "ring_total": ring_total,
            "startup_rss": rss,
            "ports_detail": details,
        }
    finally:
        if capture is not None:
            capture.stop()
        for topology in topologies:
            topology.destroy()


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


def scenario_two_port(context):
    return run_multi_case(
        context, "2a", counts=[40, 35], rings=[RING_64, RING_64])


def scenario_three_port(context):
    return run_multi_case(
        context, "3a", counts=[30, 40, 50],
        rings=[RING_64, RING_64, RING_64])


def _missing_interface_case(context):
    topology_a = PortTopology(context, "fa", 0)
    topology_c = PortTopology(context, "fc", 2)
    capture = None
    try:
        topology_a.create()
        topology_c.create()
        missing_iface = "n3miss{}".format(context.suffix)
        output_a = context.art("failure-missing-a.pcapng")
        stats_a = context.art("failure-missing-a.stats.jsonl")
        output_missing = context.art("failure-missing-b.pcapng")
        output_c = context.art("failure-missing-c.pcapng")
        stats_c = context.art("failure-missing-c.stats.jsonl")
        ports = [
            base_port(topology_a, output_a, stats_a),
            {
                "iface": missing_iface,
                "output": output_missing,
                "ring_buffer": "64MB",
            },
            base_port(topology_c, output_c, stats_c),
        ]
        config_path = write_multi_config(
            context, "failure-missing.toml", ports,
            {"duration": 60, "reserve_size": "0", "stats_interval": 1,
             "memory_limit_mib": MEMORY_LIMIT_MIB},
        )
        capture = base.CaptureProcess(
            context, ["--config", config_path],
            context.art("failure-missing.log"),
        )
        startups = wait_for_startups(
            capture, [topology_a.host_if, topology_c.host_if])
        modes = {
            topology_a.host_if: startups[topology_a.host_if].get("mode"),
            topology_c.host_if: startups[topology_c.host_if].get("mode"),
        }
        frames_a = [udp_frame(topology_a, 0, seq) for seq in range(20)]
        frames_c = [udp_frame(topology_c, 2, seq) for seq in range(15)]
        dir_a = write_frame_dir(context, "failure-missing-a.frames", frames_a)
        dir_c = write_frame_dir(context, "failure-missing-c.frames", frames_c)
        send_frame_dirs(
            context, [topology_a, topology_c], [dir_a, dir_c], "failure-missing")
        wait_for_port_packets(capture, topology_a.host_if, 20)
        wait_for_port_packets(capture, topology_c.host_if, 15)
        capture.send_signal(signal.SIGTERM)
        code = capture.wait(90)
        log = capture.log()
        check(code == 4,
              "missing-interface multi exited {}, expected 4:\n{}".format(
                  code, log))
        check("error: capture port {}".format(missing_iface) in log,
              "the failure does not name the missing port:\n{}".format(log))
        check("does not exist" in log,
              "the failure does not explain the missing interface:\n{}".format(
                  log))
        assert_aggregate(log, 3, 2, 1, 4, 3 * RING_64)
        assert_no_capture_files(output_missing, "missing-interface port")
        meta_a = assert_port_output(
            topology_a, output_a, stats_a, modes[topology_a.host_if],
            20, RING_64, 0)
        meta_c = assert_port_output(
            topology_c, output_c, stats_c, modes[topology_c.host_if],
            15, RING_64, 2)
        return {
            "missing_iface": missing_iface,
            "exit": code,
            "captured_ports": [meta_a["interface"], meta_c["interface"]],
            "missing_artifacts": "none",
        }
    finally:
        if capture is not None:
            capture.stop()
        topology_a.destroy()
        topology_c.destroy()


def _attach_conflict_case(context):
    topology_a = PortTopology(context, "ga", 0)
    topology_b = PortTopology(context, "gb", 1)
    blocker = None
    capture = None
    try:
        topology_a.create()
        topology_b.create()
        blocker_output = context.art("failure-attach-blocker-b.pcapng")
        blocker = stage1.start_capture(
            context, topology_b.host_if, blocker_output,
            "failure-attach-blocker-b.log", duration=120,
        )
        stage1.startup_fields(blocker, topology_b.host_if, 9000, RING_64)

        output_a = context.art("failure-attach-a.pcapng")
        stats_a = context.art("failure-attach-a.stats.jsonl")
        output_b = context.art("failure-attach-multi-b.pcapng")
        stats_b = context.art("failure-attach-multi-b.stats.jsonl")
        ports = [
            base_port(topology_a, output_a, stats_a),
            base_port(topology_b, output_b, stats_b),
        ]
        config_path = write_multi_config(
            context, "failure-attach.toml", ports,
            {"duration": 60, "reserve_size": "0", "stats_interval": 1,
             "memory_limit_mib": MEMORY_LIMIT_MIB},
        )
        capture = base.CaptureProcess(
            context, ["--config", config_path],
            context.art("failure-attach.log"),
        )
        startups = wait_for_startups(capture, [topology_a.host_if], timeout=45)
        mode_a = startups[topology_a.host_if].get("mode")
        frames_a = [udp_frame(topology_a, 0, seq) for seq in range(12)]
        dir_a = write_frame_dir(context, "failure-attach-a.frames", frames_a)
        send_frame_dirs(context, [topology_a], [dir_a], "failure-attach")
        wait_for_port_packets(capture, topology_a.host_if, 12)
        capture.send_signal(signal.SIGTERM)
        code = capture.wait(90)
        log = capture.log()
        check(code == 4,
              "attach-conflict multi exited {}, expected 4:\n{}".format(
                  code, log))
        check("already attached" in log,
              "the attach failure does not say the interface is already "
              "attached:\n{}".format(log))
        check(topology_b.host_if in log,
              "the attach failure does not name the conflicting port:\n{}".format(
                  log))
        check("xdp off" in log,
              "the attach failure does not give the documented `xdp off` "
              "hint:\n{}".format(log))
        # `started` counts ports that passed the independent pre-flight; the
        # blocked port is counted as prepared, then fails to attach and is
        # counted in `failed`. The exit code and error text prove the
        # isolation, not the started counter.
        assert_aggregate(log, 2, 2, 1, 4, 2 * RING_64)
        assert_no_capture_files(output_b, "attach-conflict port", stats_b)
        assert_port_output(
            topology_a, output_a, stats_a, mode_a, 12, RING_64, 0)

        # The pre-existing capture must still be alive and its final files
        # must be intact after the failed multi run. Its pcapng only appears
        # when that capture finalises, so stop it first and then read the
        # published file; deleting either file by the failed run would fail
        # here.
        check(blocker.process.poll() is None,
              "the failed multi run stopped the already-running capture")
        blocker.send_signal(signal.SIGTERM)
        blocker_code = blocker.wait(60)
        check(blocker_code == 0,
              "the pre-existing capture exited {} after the multi run:\n{}".format(
                  blocker_code, blocker.log()))
        check(os.path.isfile(blocker_output),
              "the failed multi run deleted the already-running capture's "
              "pcapng {}".format(blocker_output))
        blocker_info = parse_pcapng(blocker_output)
        check(blocker_info["has_shb"],
              "the already-running capture's pcapng became invalid")
        check(os.path.isfile(meta_path(blocker_output)),
              "the already-running capture's meta was deleted")
        return {
            "exit": code,
            "conflict_iface": topology_b.host_if,
            "prepared_ports": 2,
            "failed_ports": 1,
            "blocker_files_intact": True,
        }
    finally:
        if blocker is not None:
            blocker.stop()
        if capture is not None:
            capture.stop()
        topology_a.destroy()
        topology_b.destroy()


def _missing_output_directory_case(context):
    topology_a = PortTopology(context, "ha", 0)
    topology_b = PortTopology(context, "hb", 1)
    capture = None
    try:
        topology_a.create()
        topology_b.create()
        output_a = context.art("failure-dir-a.pcapng")
        stats_a = context.art("failure-dir-a.stats.jsonl")
        missing_parent = os.path.join(
            context.artifacts, "missing-output-dir-{}".format(context.suffix))
        output_b = os.path.join(missing_parent, "b.pcapng")
        check(not os.path.exists(missing_parent),
              "internal error: the missing output directory exists")
        # No stats path here: a stats parent that does not exist would be a
        # configuration error before startup and would not exercise the
        # per-port output-directory failure isolation.
        ports = [
            base_port(topology_a, output_a, stats_a),
            {
                "iface": topology_b.host_if,
                "output": output_b,
                "ring_buffer": "64MB",
            },
        ]
        config_path = write_multi_config(
            context, "failure-dir.toml", ports,
            {"duration": 60, "reserve_size": "0", "stats_interval": 1,
             "memory_limit_mib": MEMORY_LIMIT_MIB},
        )
        capture = base.CaptureProcess(
            context, ["--config", config_path],
            context.art("failure-dir.log"),
        )
        startups = wait_for_startups(capture, [topology_a.host_if], timeout=45)
        mode_a = startups[topology_a.host_if].get("mode")
        frames_a = [udp_frame(topology_a, 0, seq) for seq in range(10)]
        dir_a = write_frame_dir(context, "failure-dir-a.frames", frames_a)
        send_frame_dirs(context, [topology_a], [dir_a], "failure-dir")
        wait_for_port_packets(capture, topology_a.host_if, 10)
        capture.send_signal(signal.SIGTERM)
        code = capture.wait(90)
        log = capture.log()
        check(code == 2,
              "missing-output-dir multi exited {}, expected 2:\n{}".format(
                  code, log))
        check("output directory" in log and "does not exist" in log,
              "the failure does not explain the missing output directory:\n{}".format(
                  log))
        assert_aggregate(log, 2, 1, 1, 2, 2 * RING_64)
        assert_no_capture_files(output_b, "missing-output-dir port")
        assert_port_output(
            topology_a, output_a, stats_a, mode_a, 10, RING_64, 0)
        return {"exit": code, "missing_parent": missing_parent}
    finally:
        if capture is not None:
            capture.stop()
        topology_a.destroy()
        topology_b.destroy()


def scenario_failure_isolation(context):
    return {
        "missing_interface": _missing_interface_case(context),
        "attach_conflict": _attach_conflict_case(context),
        "missing_output_directory": _missing_output_directory_case(context),
    }


def mount_tmpfs(path, size):
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    run(["mount", "-t", "tmpfs", "-o", "size={}".format(size), "tmpfs", path])


def fill_tmpfs(path, name):
    """Fill a test-owned tmpfs to ENOSPC with an explicit block loop.

    This makes the write failure reproducible on any runner instead of
    depending on the machine's real disk filling up. The stats journal keeps
    writing into the page it already allocated; the next append that needs a
    new page fails with ENOSPC, so the caller waits for that boundary.
    """
    target = os.path.join(path, name)
    descriptor = os.open(
        target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    block = b"\0" * WRITE_FAILURE_FILL_BLOCK
    try:
        while True:
            try:
                written = os.write(descriptor, block)
            except OSError as error:
                if error.errno == errno.ENOSPC:
                    break
                raise
            check(written > 0,
                  "short write while filling {}".format(path))
    finally:
        os.close(descriptor)
    status = os.statvfs(path)
    free = status.f_bavail * status.f_frsize
    check(free == 0,
          "the tmpfs at {} still has {} free bytes after filling".format(
              path, free))


def _write_failure_isolation_case(context):
    """P2 #10: one port's stats filesystem runs out of space; the other runs.

    The failing port's output stays on the normal filesystem, so its final
    pcapng and terminal meta can still be written (the product persists
    captured data first). Its stats journal lives on a 3 MiB tmpfs that is
    filled after both ports have captured their first frames. The journal
    keeps appending inside its already-allocated page; the first append that
    needs a new page fails with ENOSPC.
    """
    topology_a = PortTopology(context, "wa", 0)
    topology_b = PortTopology(context, "wb", 1)
    capture = None
    mounted = False
    stats_dir = context.art("failure-write-stats")
    try:
        topology_a.create()
        topology_b.create()
        mount_tmpfs(stats_dir, WRITE_FAILURE_TMPFS_SIZE)
        mounted = True

        output_a = context.art("failure-write-a.pcapng")
        stats_a = context.art("failure-write-a.stats.jsonl")
        output_b = context.art("failure-write-b.pcapng")
        stats_b = os.path.join(stats_dir, "failure-write-b.stats.jsonl")
        ports = [
            base_port(topology_a, output_a, stats_a),
            base_port(topology_b, output_b, stats_b),
        ]
        config_path = write_multi_config(
            context, "failure-write.toml", ports,
            {"duration": 60, "reserve_size": "0", "stats_interval": 1,
             "memory_limit_mib": MEMORY_LIMIT_MIB},
        )
        capture = base.CaptureProcess(
            context, ["--config", config_path],
            context.art("failure-write.log"),
        )
        startups = wait_for_startups(
            capture, [topology_a.host_if, topology_b.host_if])
        modes = {
            topology_a.host_if: startups[topology_a.host_if].get("mode"),
            topology_b.host_if: startups[topology_b.host_if].get("mode"),
        }

        frames_a = [
            udp_frame(topology_a, 0, seq)
            for seq in range(WRITE_FAILURE_A_FRAMES)
        ]
        frames_b = [
            udp_frame(topology_b, 1, seq)
            for seq in range(WRITE_FAILURE_B_FRAMES)
        ]
        dir_a = write_frame_dir(
            context, "failure-write-a.frames", frames_a)
        dir_b = write_frame_dir(
            context, "failure-write-b.frames", frames_b)
        send_frame_dirs(
            context, [topology_a, topology_b], [dir_a, dir_b],
            "failure-write")
        wait_for_port_packets(capture, topology_a.host_if,
                              WRITE_FAILURE_A_FRAMES)
        wait_for_port_packets(capture, topology_b.host_if,
                              WRITE_FAILURE_B_FRAMES)

        check(os.path.isfile(stats_b),
              "the port B stats journal was not created on the tmpfs")
        events_b = stage1.read_events(stats_b)
        check(events_b and events_b[0].get("event") == "start",
              "the port B stats journal has no start event before the "
              "failure injection")
        fill_tmpfs(stats_dir, "filler.bin")

        # B must stop itself; the multi-port process must stay alive for A.
        # The journal can still append inside its already-allocated page, so
        # the failure appears when the next stats event needs a fresh page.
        # A running meta marker already exists at the final path, so wait for
        # the terminal status/error document instead of mere file existence.
        def port_b_finished():
            if capture.process.poll() is not None:
                raise Failure(
                    "the multi-port capture exited with code {} before the "
                    "failing port wrote its meta:\n{}".format(
                        capture.process.returncode, capture.log()))
            path = meta_path(output_b)
            if not os.path.isfile(path):
                return False
            try:
                meta = json.loads(base.read_text(path))
            except (OSError, json.JSONDecodeError):
                return False
            return (meta.get("status") == "finished"
                    and meta.get("exit_reason") == "error")

        wait_until(
            port_b_finished, 60,
            "port {} to stop after its stats tmpfs ran out of space".format(
                topology_b.host_if))
        check(capture.process.poll() is None,
              "the port B stats write failure stopped the whole multi-port "
              "capture:\n{}".format(capture.log()))

        # Preserve the failing port's journal before the tmpfs is unmounted.
        snapshot_b = context.art("failure-write-b.stats.snapshot.jsonl")
        shutil.copyfile(stats_b, snapshot_b)

        # A must still be capturing after B failed: send more frames and
        # require its packet counter to advance to the full total.
        frames_a_extra = [
            udp_frame(topology_a, 0, WRITE_FAILURE_A_FRAMES + seq)
            for seq in range(WRITE_FAILURE_A_EXTRA_FRAMES)
        ]
        dir_a_extra = write_frame_dir(
            context, "failure-write-a-extra.frames", frames_a_extra)
        send_frame_dirs(
            context, [topology_a], [dir_a_extra], "failure-write-extra")
        total_a = WRITE_FAILURE_A_FRAMES + WRITE_FAILURE_A_EXTRA_FRAMES
        wait_for_port_packets(capture, topology_a.host_if, total_a)

        capture.send_signal(signal.SIGTERM)
        code = capture.wait(90)
        log = capture.log()
        check(code == 5,
              "the multi-port capture exited {}, expected 5 after one port's "
              "stats write failed:\n{}".format(code, log))
        check("cannot append to stats event file" in log,
              "the stats write failure is not reported:\n{}".format(log))
        check(stats_b in log,
              "the stats write failure does not name the failing port's "
              "journal {}:\n{}".format(stats_b, log))
        assert_aggregate(log, 2, 2, 1, 5, 2 * RING_64)

        meta_b = stage1.assert_final_meta(
            meta_path(output_b), WRITE_FAILURE_B_FRAMES, "error",
            modes[topology_b.host_if], topology_b.host_if,
            expected_ring_bytes=RING_64, expect_error=True,
        )
        check("stats event file" in (meta_b.get("error") or ""),
              "the failing port's meta does not explain the stats write "
              "failure: {!r}".format(meta_b.get("error")))
        info_b = parse_pcapng(output_b)
        check(len(info_b["packets"]) == WRITE_FAILURE_B_FRAMES,
              "the failing port's pcapng has {} packets, expected {}".format(
                  len(info_b["packets"]), WRITE_FAILURE_B_FRAMES))
        check(not partial_paths(output_b),
              "the failing port left partial pcapng files after ENOSPC")

        # The healthy port keeps all of its data and no file is deleted.
        meta_a = assert_port_output(
            topology_a, output_a, stats_a, modes[topology_a.host_if],
            total_a, RING_64, 0)
        for required in (output_a, meta_path(output_a), stats_a):
            check(os.path.isfile(required),
                  "the healthy port's file {} was deleted".format(required))
        check(os.path.isfile(snapshot_b)
              and os.path.getsize(snapshot_b) > 0,
              "the failing port's stats journal snapshot is missing")
        # A failed port must not leave its XDP program or promisc flag behind
        # (audit P2-4 follow-up). Check while the veth pair still exists.
        stage1.assert_clean_interface(topology_b, "stats-write-failure")
        stage1.assert_clean_interface(topology_a, "stats-write-failure")
        return {
            "exit": code,
            "failing_iface": topology_b.host_if,
            "failing_exit_reason": meta_b.get("exit_reason"),
            "failing_packets": WRITE_FAILURE_B_FRAMES,
            "healthy_iface": meta_a.get("interface"),
            "healthy_packets": total_a,
            "stats_failure": "tmpfs filled to ENOSPC",
        }
    finally:
        if capture is not None:
            capture.stop()
        if mounted:
            base.run_quiet(["umount", "-l", stats_dir])
        topology_a.destroy()
        topology_b.destroy()


def _pcapng_write_isolation_case(context):
    """P2 #10: one port's output pcapng hits ENOSPC; the other keeps capturing.

    Port B's output pcapng lives on a real 4 MiB tmpfs. A test-owned filler
    file occupies 1 MiB of it; 9000-byte frames fill the rest until the kernel
    returns ENOSPC from write(2). The test-only pcapng_enospc.so fixture waits
    for that real errno on the pcapng fd and then releases the filler, so the
    terminal metadata (a sibling of the output on the same tmpfs) can still be
    written. The fixture never fakes the failure and never touches captured
    bytes.

    Assertions:
      - B stops alone: exit_reason=error, meta/stats error names the pcapng
        write failure and the partial path, process stays alive for A.
      - The requested final output is NOT published. Exactly one
        `<output>.partial.*` holds the bytes captured before the failure; an
        independent reader parses its complete packets (a cut-off final block
        is reported as WARN, not hidden). B releases XDP/promisc.
      - A keeps capturing after B failed and its pcapng/meta/stats are complete.
      - The aggregate is exit 5 / ports=2 / started=2 / failed=1.
    """
    check(context.pcapng_enospc is not None,
          "pcapng-write-isolation requires --pcapng-enospc "
          "(built from tests/e2e/pcapng_enospc.c)")
    check(os.path.isfile(context.pcapng_enospc),
          "pcapng ENOSPC fixture is missing: {}".format(context.pcapng_enospc))

    topology_a = PortTopology(context, "qa", 0)
    topology_b = PortTopology(context, "qb", 1)
    capture = None
    mounted = False
    outdir = context.art("failure-pcapng-tmpfs")
    try:
        topology_a.create()
        topology_b.create()
        mount_tmpfs(outdir, PCAPNG_FAILURE_TMPFS_SIZE)
        mounted = True

        filler = os.path.join(outdir, "filler.bin")
        write_bytes(filler, b"\0" * PCAPNG_FAILURE_FILLER_BYTES)
        check(os.path.getsize(filler) == PCAPNG_FAILURE_FILLER_BYTES,
              "the tmpfs filler is {} bytes, expected {}".format(
                  os.path.getsize(filler), PCAPNG_FAILURE_FILLER_BYTES))
        status = os.statvfs(outdir)
        free_before = status.f_bavail * status.f_frsize
        check(free_before >= 2 * 1024 * 1024,
              "the {} tmpfs has only {} bytes free after the filler".format(
                  PCAPNG_FAILURE_TMPFS_SIZE, free_before))

        output_a = context.art("failure-pcapng-a.pcapng")
        stats_a = context.art("failure-pcapng-a.stats.jsonl")
        output_b = os.path.join(outdir, "failure-pcapng-b.pcapng")
        stats_b = context.art("failure-pcapng-b.stats.jsonl")
        ports = [
            base_port(topology_a, output_a, stats_a),
            base_port(topology_b, output_b, stats_b),
        ]
        config_path = write_multi_config(
            context, "failure-pcapng.toml", ports,
            {"duration": 60, "reserve_size": "0", "stats_interval": 1,
             "memory_limit_mib": MEMORY_LIMIT_MIB},
        )
        env = os.environ.copy()
        env["LD_PRELOAD"] = context.pcapng_enospc
        env["NSMBIT_ENOSPC_TARGET"] = os.path.basename(output_b)
        env["NSMBIT_ENOSPC_FREER"] = filler
        capture = base.CaptureProcess(
            context, ["--config", config_path],
            context.art("failure-pcapng.log"), env=env,
        )
        startups = wait_for_startups(
            capture, [topology_a.host_if, topology_b.host_if])
        modes = {
            topology_a.host_if: startups[topology_a.host_if].get("mode"),
            topology_b.host_if: startups[topology_b.host_if].get("mode"),
        }

        frames_a = [
            udp_frame(topology_a, 0, seq)
            for seq in range(PCAPNG_FAILURE_A_FRAMES)
        ]
        dir_a = write_frame_dir(
            context, "failure-pcapng-a.frames", frames_a)
        send_frame_dirs(
            context, [topology_a], [dir_a], "failure-pcapng-a")
        wait_for_port_packets(capture, topology_a.host_if,
                              PCAPNG_FAILURE_A_FRAMES)

        payload = b"NSMPWF" + bytes(
            (index & 0xFF)
            for index in range(
                PCAPNG_FAILURE_B_FRAME_LEN - 14 - len(b"NSMPWF")))
        frame_b = base.ethernet_frame(
            topology_b.host_mac, topology_b.ns_mac, CUSTOM_ETHERTYPE,
            payload)
        check(len(frame_b) == PCAPNG_FAILURE_B_FRAME_LEN,
              "internal error: pcapng failure frame is {} bytes".format(
                  len(frame_b)))
        frame_b_path = context.art("failure-pcapng-b.frame.bin")
        write_bytes(frame_b_path, frame_b)
        base.send_raw_burst(
            context, topology_b, frame_b_path, PCAPNG_FAILURE_B_FRAMES)

        def port_b_finished():
            if capture.process.poll() is not None:
                raise Failure(
                    "the multi-port capture exited with code {} before the "
                    "failing pcapng port wrote its meta:\n{}".format(
                        capture.process.returncode, capture.log()))
            path = meta_path(output_b)
            if not os.path.isfile(path):
                return None
            try:
                meta = json.loads(base.read_text(path))
            except (OSError, json.JSONDecodeError):
                return None
            if meta.get("status") == "finished":
                return meta
            return None

        wait_until(
            port_b_finished, 60,
            "port {} to stop after its output pcapng ran out of space".format(
                topology_b.host_if))
        check(capture.process.poll() is None,
              "the pcapng write failure stopped the whole multi-port "
              "capture:\n{}".format(capture.log()))
        check(not os.path.exists(filler),
              "the kernel never returned ENOSPC for {}: the test filler was "
              "not released".format(output_b))

        # P3-1: a runtime pcapng write failure must never publish a file that
        # may end in a truncated block under the requested name. The captured
        # bytes survive under exactly one recoverable `.partial` sibling (the
        # product's `<output>.partial.<pid>`), which an independent reader must
        # be able to parse.
        check(not os.path.lexists(output_b),
              "the failing port published its requested pcapng {} even though "
              "the packet write failed; a possibly truncated file must not be "
              "renamed into place".format(output_b))
        partial_files = partial_paths(output_b)
        check(len(partial_files) == 1,
              "the failing port must leave exactly one partial pcapng next to "
              "{}; found {}".format(output_b, partial_files))
        partial_b = partial_files[0]
        check(os.path.getsize(partial_b) > 0,
              "the failing port's partial pcapng {} is empty".format(partial_b))
        stage1.assert_file_mode(
            partial_b, 0o600, "{} partial pcapng".format(partial_b))
        info_b, truncated_b = parse_pcapng_prefix(partial_b)
        check(info_b["has_shb"],
              "the failing port's partial pcapng has no section header block")
        check(info_b["interfaces"]
              and info_b["interfaces"][0]["link_type"] == 1,
              "the failing port's partial pcapng is not an Ethernet pcapng")
        packets_b = len(info_b["packets"])
        check(packets_b > 0,
              "the failing port's partial pcapng holds no complete packets "
              "captured before ENOSPC")
        check(packets_b < PCAPNG_FAILURE_B_FRAMES,
              "the failing port captured all {} frames; the tmpfs never ran "
              "out of space".format(PCAPNG_FAILURE_B_FRAMES))
        for index, packet in enumerate(info_b["packets"]):
            check(packet["captured_len"] == PCAPNG_FAILURE_B_FRAME_LEN,
                  "the failing port's packet {} captured_len is {}".format(
                      index, packet["captured_len"]))
            check(packet["data"][:6] == stage1.mac_bytes(topology_b.host_mac),
                  "the failing port's packet {} has another port's MAC".format(
                      index))
            check(packet["data"][12:14] == struct.pack(">H", CUSTOM_ETHERTYPE),
                  "the failing port's packet {} has another ethertype".format(
                      index))
            check(packet["data"][14:20] == b"NSMPWF",
                  "the failing port's packet {} payload is not this port's".format(
                      index))

        # Read the product's own count before asserting the rest of the meta,
        # so the partial's complete blocks can be reconciled against it. A
        # packet is counted only after its block write succeeds, so a write
        # failure can truncate at most the one in-flight block: the durable
        # partial must hold every counted packet but possibly the last one.
        meta_pre = stage1.read_json(meta_path(output_b))
        counted_b = meta_pre.get("stats", {}).get("packets")
        check(isinstance(counted_b, int) and counted_b > 0,
              "the failing port's meta stats.packets is not a positive int: "
              "{!r}".format(counted_b))
        check(packets_b <= counted_b,
              "the failing port's partial pcapng holds {} complete packets but "
              "the product counted only {}".format(packets_b, counted_b))
        if truncated_b:
            missing_b = counted_b - packets_b
            print(
                "[WARN] pcapng-write-isolation: the failing port's partial "
                "pcapng ends with a truncated block after ENOSPC; complete={} "
                "counted={} truncated_tail=yes (at most the in-flight packet "
                "is cut, nothing is hidden)".format(packets_b, counted_b),
                flush=True)
            check(missing_b <= 1,
                  "the failing port's partial pcapng is missing {} counted "
                  "packets; only the single in-flight block may be "
                  "truncated".format(missing_b))
        else:
            check(packets_b == counted_b,
                  "the failing port's partial pcapng has {} complete packets "
                  "but the product counted {}; no truncated tail can explain "
                  "the difference".format(packets_b, counted_b))

        meta_b = stage1.assert_final_meta(
            meta_path(output_b), counted_b, "error",
            modes[topology_b.host_if], topology_b.host_if,
            expected_ring_bytes=RING_64, expect_error=True,
        )
        error_b = meta_b.get("error") or ""
        check("failed to write packet" in error_b,
              "the failing port's meta does not name the pcapng write "
              "failure: {!r}".format(error_b))
        check("No space left on device" in error_b
              or "os error 28" in error_b,
              "the failing port's meta does not name ENOSPC: {!r}".format(
                  error_b))
        check(partial_b in error_b,
              "the failing port's meta error does not name the kept partial "
              "file {}: {!r}".format(partial_b, error_b))
        check("was not published as {}".format(output_b) in error_b,
              "the failing port's meta error does not state that {} was not "
              "published: {!r}".format(output_b, error_b))
        events_b = stage1.assert_stats_events(
            stats_b, meta_b, "error", counted_b,
            require_stats_event=False, expect_error=True)
        error_events = [
            event for event in events_b if event.get("event") == "error"]
        check(error_events,
              "the failing port's stats journal has no error event")
        error_message = error_events[0].get("message") or ""
        check("failed to write packet" in error_message,
              "the failing port's stats error does not name the pcapng write "
              "failure: {!r}".format(error_message))
        check(partial_b in error_message,
              "the failing port's stats error does not name the kept partial "
              "file {}: {!r}".format(partial_b, error_message))
        check(error_events[0].get("exit_reason") == "error",
              "the failing port's stats error exit_reason is {!r}, expected "
              "error".format(error_events[0].get("exit_reason")))

        # A must still be capturing after B failed: send more frames and
        # require its packet counter to advance to the full total.
        frames_a_extra = [
            udp_frame(topology_a, 0, PCAPNG_FAILURE_A_FRAMES + seq)
            for seq in range(PCAPNG_FAILURE_A_EXTRA_FRAMES)
        ]
        dir_a_extra = write_frame_dir(
            context, "failure-pcapng-a-extra.frames", frames_a_extra)
        send_frame_dirs(
            context, [topology_a], [dir_a_extra], "failure-pcapng-a-extra")
        total_a = PCAPNG_FAILURE_A_FRAMES + PCAPNG_FAILURE_A_EXTRA_FRAMES
        wait_for_port_packets(capture, topology_a.host_if, total_a)

        capture.send_signal(signal.SIGTERM)
        code = capture.wait(90)
        log = capture.log()
        check(code == 5,
              "the multi-port capture exited {}, expected 5 after one port's "
              "pcapng write failed:\n{}".format(code, log))
        # Runtime port failures finalise with a per-port capture_complete and
        # the multi-port summary counts them under failed=1; only setup
        # failures use the `error: capture port ...` pre-flight line. Tie the
        # failure to this port by its output path and preserved packet count.
        summary_b = summary_for_output(log, output_b)
        check(summary_b is not None,
              "the pcapng write failure has no capture_complete line for {}:\n{}".format(
                  output_b, log))
        check(summary_b.get("reason") == "error",
              "the failing port's capture_complete reason is {!r}, expected "
              "error:\n{}".format(summary_b.get("reason"), log))
        check(summary_b.get("packets") == str(counted_b),
              "the failing port's summary packets {!r} differ from the "
              "product's counted packets {}".format(
                  summary_b.get("packets"), counted_b))
        check("failed to write packet to {}".format(output_b) in log,
              "the pcapng write failure does not name the output file:\n{}".format(
                  log))
        check("pcapng write failed at runtime" in log,
              "the log does not state that the runtime pcapng write failed:\n"
              "{}".format(log))
        check("partial file {}".format(partial_b) in log,
              "the log does not name the kept partial file {}:\n{}".format(
                  partial_b, log))
        check("was not published as {}".format(output_b) in log,
              "the log does not state that {} was not published:\n{}".format(
                  output_b, log))
        check("No space left on device" in log or "os error 28" in log,
              "the log does not name ENOSPC:\n{}".format(log))
        check("pcapng_enospc: kernel returned ENOSPC" in log,
              "the fixture did not observe a real kernel ENOSPC:\n{}".format(
                  log))
        assert_aggregate(log, 2, 2, 1, 5, 2 * RING_64)

        # The final failure must not be "fixed up" during shutdown: the
        # requested output stays absent and the single partial file survives
        # the process exit as the recoverable copy.
        check(not os.path.lexists(output_b),
              "the requested output {} appeared after shutdown; the failed "
              "port must never publish it".format(output_b))
        check(partial_paths(output_b) == [partial_b],
              "the partial pcapng {} did not survive shutdown unchanged; "
              "found {}".format(partial_b, partial_paths(output_b)))

        # The failed port must not leave XDP attached or promisc enabled.
        stage1.assert_clean_interface(
            topology_b, "pcapng-write-failure")
        stage1.assert_clean_interface(
            topology_a, "pcapng-write-failure")

        # The healthy port keeps all of its data and no file is deleted.
        meta_a = assert_port_output(
            topology_a, output_a, stats_a, modes[topology_a.host_if],
            total_a, RING_64, 0)
        for required in (output_a, meta_path(output_a), stats_a):
            check(os.path.isfile(required),
                  "the healthy port's file {} was deleted".format(required))

        # Preserve the failing port's recovered partial and meta before the
        # tmpfs is unmounted; the requested final file intentionally does not
        # exist to copy.
        snapshot_partial = context.art(
            "failure-pcapng-b.snapshot.partial.pcapng")
        snapshot_meta = context.art("failure-pcapng-b.snapshot.meta.json")
        stage1.copy_private(partial_b, snapshot_partial)
        stage1.copy_private(meta_path(output_b), snapshot_meta)
        return {
            "exit": code,
            "failing_iface": topology_b.host_if,
            "failing_exit_reason": meta_b.get("exit_reason"),
            "failing_packets": counted_b,
            "failing_complete_packets": packets_b,
            "failing_published_final": False,
            "failing_partial": partial_b,
            "failing_partial_files": len(partial_files),
            "failing_truncated_tail": truncated_b,
            "healthy_iface": meta_a.get("interface"),
            "healthy_packets": total_a,
            "tmpfs_size": PCAPNG_FAILURE_TMPFS_SIZE,
            "filler_bytes": PCAPNG_FAILURE_FILLER_BYTES,
            "write_failure": "tmpfs filled to ENOSPC",
        }
    finally:
        if capture is not None:
            capture.stop()
        if mounted:
            base.run_quiet(["umount", "-l", outdir])
        topology_a.destroy()
        topology_b.destroy()


def scenario_ring_budget_start(context):
    two = run_multi_case(
        context, "rb2", counts=[1, 1], rings=[RING_128, RING_64])
    three = run_multi_case(
        context, "rb3", counts=[1, 1, 1],
        rings=[RING_64, RING_64, RING_64])
    check(two["ring_total"] == MULTI_RING_BUDGET,
          "128MB+64MB total is {}, expected {}".format(
              two["ring_total"], MULTI_RING_BUDGET))
    check(three["ring_total"] == MULTI_RING_BUDGET,
          "3x64MB total is {}, expected {}".format(
              three["ring_total"], MULTI_RING_BUDGET))
    near_limit = (
        two["startup_rss"]["near_limit_warning"]
        or three["startup_rss"]["near_limit_warning"])
    return {
        "build": context.build_label or "unknown",
        "two_ports": two,
        "three_ports": three,
        "near_limit": near_limit,
    }


def start_raw_senders(context, topologies, frame_paths, count, interval, tag):
    """Start one sustained sender per port; return (processes, handles)."""
    processes = []
    handles = []
    try:
        for index, (topology, frame_path) in enumerate(
            zip(topologies, frame_paths)
        ):
            log_path = context.art(
                "sustained-{}-sender-{}.log".format(tag, index))
            handle = base.open_private_log(log_path)
            command = [
                "ip", "netns", "exec", topology.ns,
                sys.executable, NET_HELPER, "send-raw",
                "--iface", topology.ns_if,
                "--frame-file", frame_path,
                "--count", str(count),
                "--interval", "{:.4f}".format(interval),
            ]
            print("+ {}".format(" ".join(command)), flush=True)
            processes.append(subprocess.Popen(
                command, stdout=handle, stderr=subprocess.STDOUT))
            handles.append((handle, log_path))
        return processes, handles
    except BaseException:
        for process in processes:
            if process.poll() is None:
                process.kill()
                process.wait()
        for handle, _log_path in handles:
            if not handle.closed:
                handle.close()
        raise


def run_sustained_rss_case(context, tag, rings):
    """P2 #11: sustained traffic while sampling the process RSS peak.

    The aggregate ring is fixed at 192 MiB by the config matrix (128+64 or
    3x64). Each port sends 8000 frames over ~8 s. RSS is sampled every 50 ms
    for the whole send window; the peak, headroom and percentage of the
    512 MiB hard limit are reported. >= 85% is an explicit warning in the log
    and in results.json, never hidden; the hard assertion stays "< 512 MiB".
    """
    topologies = [
        PortTopology(context, tag, index) for index in range(len(rings))
    ]
    capture = None
    try:
        for topology in topologies:
            topology.create()

        outputs = []
        stats_paths = []
        ports = []
        frame_paths = []
        for index, (topology, ring) in enumerate(zip(topologies, rings)):
            output = context.art(
                "rss-sustained-{}-{}.pcapng".format(tag, index))
            stats_path = context.art(
                "rss-sustained-{}-{}.stats.jsonl".format(tag, index))
            outputs.append(output)
            stats_paths.append(stats_path)
            ports.append(base_port(topology, output, stats_path, ring=ring))
            payload = b"NSMRS" + bytes(
                ((index * 31 + offset) & 0xFF)
                for offset in range(RSS_SUSTAINED_FRAME_LEN - 14 - 5))
            frame = base.ethernet_frame(
                topology.host_mac, topology.ns_mac, CUSTOM_ETHERTYPE,
                payload)
            check(len(frame) == RSS_SUSTAINED_FRAME_LEN,
                  "internal error: sustained frame is {} bytes".format(
                      len(frame)))
            frame_path = context.art(
                "rss-sustained-{}-{}.frame.bin".format(tag, index))
            write_bytes(frame_path, frame)
            frame_paths.append(frame_path)

        config_path = write_multi_config(
            context, "rss-sustained-{}.toml".format(tag), ports,
            {"duration": 120, "reserve_size": "0", "stats_interval": 1,
             "memory_limit_mib": MEMORY_LIMIT_MIB},
        )
        capture = base.CaptureProcess(
            context, ["--config", config_path],
            context.art("rss-sustained-{}.log".format(tag)),
        )
        ifaces = [topology.host_if for topology in topologies]
        startups = wait_for_startups(capture, ifaces)
        modes = {}
        for index, topology in enumerate(topologies):
            fields = startups[topology.host_if]
            check(fields.get("backend") == "aya",
                  "{} sustained startup backend is {!r}".format(
                      topology.host_if, fields.get("backend")))
            check(fields.get("ring_buffer_bytes") == str(rings[index]),
                  "{} sustained ring_buffer_bytes is {!r}, expected "
                  "{}".format(
                      topology.host_if, fields.get("ring_buffer_bytes"),
                      rings[index]))
            check(fields.get("memory_limit_bytes")
                  == str(MULTI_MEMORY_LIMIT_BYTES),
                  "{} sustained memory_limit_bytes is {!r}, expected "
                  "{}".format(
                      topology.host_if, fields.get("memory_limit_bytes"),
                      MULTI_MEMORY_LIMIT_BYTES))
            check(fields.get("engine_count") == "0",
                  "{} sustained engine_count is {!r}, expected 0".format(
                      topology.host_if, fields.get("engine_count")))
            check(fields.get("ring_budget_bytes")
                  == str(reported_ring_budget(rings)),
                  "{} sustained ring_budget_bytes is {!r}, expected "
                  "{}".format(
                      topology.host_if, fields.get("ring_budget_bytes"),
                      reported_ring_budget(rings)))
            modes[topology.host_if] = fields.get("mode")

        baseline = stage1.process_rss_mib(capture.pid)
        check(baseline is not None,
              "VmRSS is unavailable for pid {}".format(capture.pid))
        peak = baseline
        samples = 0
        started = time.monotonic()
        senders, handles = start_raw_senders(
            context, topologies, frame_paths, RSS_SUSTAINED_FRAMES,
            RSS_SUSTAINED_INTERVAL_SECONDS, tag)
        try:
            while True:
                rss = stage1.process_rss_mib(capture.pid)
                if rss is not None:
                    peak = max(peak, rss)
                    samples += 1
                if not any(process.poll() is None for process in senders):
                    break
                if time.monotonic() - started > 120:
                    for process in senders:
                        if process.poll() is None:
                            process.kill()
                    raise Failure(
                        "sustained senders did not finish within 120s")
                time.sleep(RSS_SAMPLE_INTERVAL_SECONDS)
            elapsed = time.monotonic() - started
            for index, process in enumerate(senders):
                handle, log_path = handles[index]
                try:
                    code = process.wait(timeout=30)
                finally:
                    if not handle.closed:
                        handle.close()
                check(code == 0,
                      "port {} sustained sender exited {}:\n{}".format(
                          index, code, base.read_text(log_path)))
        finally:
            for process in senders:
                if process.poll() is None:
                    process.kill()
                    process.wait()
            for handle, _log_path in handles:
                if not handle.closed:
                    handle.close()

        rss = stage1.process_rss_mib(capture.pid)
        if rss is not None:
            peak = max(peak, rss)
        check(elapsed >= RSS_SUSTAINED_MIN_SECONDS,
              "sustained traffic lasted {:.2f}s, expected at least "
              "{}s".format(elapsed, RSS_SUSTAINED_MIN_SECONDS))
        check(samples >= 50,
              "only {} RSS samples were taken during {:.2f}s of sustained "
              "traffic".format(samples, elapsed))

        for index, topology in enumerate(topologies):
            wait_for_port_packets(
                capture, topology.host_if, RSS_SUSTAINED_FRAMES)

        capture.send_signal(signal.SIGTERM)
        code = capture.wait(120)
        log = capture.log()
        check(code == 0,
              "sustained-rss {} exited {}, expected 0:\n{}".format(
                  tag, code, log))
        assert_aggregate(
            log, len(rings), len(rings), 0, 0, sum(rings))

        details = []
        for index, topology in enumerate(topologies):
            info = parse_pcapng(outputs[index])
            check(len(info["packets"]) == RSS_SUSTAINED_FRAMES,
                  "{} sustained pcapng has {} packets, expected {}".format(
                      outputs[index], len(info["packets"]),
                      RSS_SUSTAINED_FRAMES))
            meta = stage1.assert_final_meta(
                meta_path(outputs[index]), RSS_SUSTAINED_FRAMES, "signal",
                modes[topology.host_if], topology.host_if,
                expected_ring_bytes=rings[index], expected_snaplen=9000,
            )
            stage1.assert_stats_events(
                stats_paths[index], meta, "signal", RSS_SUSTAINED_FRAMES)
            details.append({
                "iface": topology.host_if,
                "ring_bytes": rings[index],
                "packets": RSS_SUSTAINED_FRAMES,
                "session_id": meta.get("session_id"),
            })

        ratio_percent = peak / MEMORY_LIMIT_MIB * 100.0
        headroom_mib = MEMORY_LIMIT_MIB - peak
        near_limit = peak >= MEMORY_LIMIT_MIB * RSS_NEAR_LIMIT_RATIO
        check(peak < MEMORY_LIMIT_MIB,
              "sustained RSS peak {:.1f} MiB reached the {} MiB hard limit "
              "with rings {}; the 192 MiB aggregate ring is not safe under "
              "traffic".format(peak, MEMORY_LIMIT_MIB, rings))
        message = (
            "[RSS] {} rings={} traffic={:.1f}s samples={} peak={:.1f}MiB "
            "({:.1f}% of {}MiB) headroom={:.1f}MiB".format(
                tag, rings, elapsed, samples, peak, ratio_percent,
                MEMORY_LIMIT_MIB, headroom_mib))
        if near_limit:
            message += (
                " [WARN] peak is at or above {}% of the hard limit; report "
                "to PM/audit, do not treat as healthy headroom".format(
                    int(RSS_NEAR_LIMIT_RATIO * 100)))
        print(message, flush=True)
        return {
            "rings": rings,
            "traffic_seconds": round(elapsed, 2),
            "samples": samples,
            "baseline_rss_mib": round(baseline, 2),
            "peak_rss_mib": round(peak, 2),
            "memory_limit_mib": MEMORY_LIMIT_MIB,
            "headroom_mib": round(headroom_mib, 2),
            "ratio_percent": round(ratio_percent, 2),
            "near_limit_warning": near_limit,
            "ports": details,
        }
    finally:
        if capture is not None:
            capture.stop()
        for topology in topologies:
            topology.destroy()


def scenario_rss_sustained(context):
    two = run_sustained_rss_case(
        context, "rs2", rings=[RING_128, RING_64])
    three = run_sustained_rss_case(
        context, "rs3", rings=[RING_64, RING_64, RING_64])
    return {
        "128_plus_64": two,
        "3x64": three,
        "near_limit": (
            two["near_limit_warning"] or three["near_limit_warning"]),
    }


def _start_limited_case(context, tag, env, ifaces_count=2):
    topologies = [PortTopology(context, tag, index)
                  for index in range(ifaces_count)]
    capture = None
    try:
        for topology in topologies:
            topology.create()
        ports = []
        outputs = []
        stats_paths = []
        for index, topology in enumerate(topologies):
            output = context.art("{}-{}.pcapng".format(tag, index))
            stats_path = context.art("{}-{}.stats.jsonl".format(tag, index))
            outputs.append(output)
            stats_paths.append(stats_path)
            ports.append(base_port(topology, output, stats_path))
        config_path = write_multi_config(
            context, "{}.toml".format(tag), ports,
            {"duration": 60, "reserve_size": "0", "stats_interval": 1,
             "memory_limit_mib": MEMORY_LIMIT_MIB},
        )
        capture = base.CaptureProcess(
            context, ["--config", config_path],
            context.art("{}.log".format(tag)), env=env,
        )
        code = capture.wait(90)
        log = capture.log()
        aggregate = assert_aggregate(
            log, ifaces_count, ifaces_count, ifaces_count, 5,
            ifaces_count * RING_64)
        metas = []
        for index, topology in enumerate(topologies):
            meta_file_path = meta_path(outputs[index])
            check(os.path.isfile(meta_file_path),
                  "{} port {} meta is missing: {}".format(
                      tag, index, meta_file_path))
            meta = json.loads(base.read_text(meta_file_path))
            check(meta.get("schema_version") == "1",
                  "{} port {} meta schema_version is {!r}".format(
                      tag, index, meta.get("schema_version")))
            check(meta.get("tool_version") == stage1.TOOL_VERSION,
                  "{} port {} meta tool_version is {!r}, expected {!r}".format(
                      tag, index, meta.get("tool_version"),
                      stage1.TOOL_VERSION))
            check(meta.get("status") == "finished",
                  "{} port {} meta status is {!r}".format(
                      tag, index, meta.get("status")))
            check(meta.get("interface") == topology.host_if,
                  "{} port {} meta interface is {!r}".format(
                      tag, index, meta.get("interface")))
            check(meta.get("exit_reason") in ("resource_limit", "error"),
                  "{} port {} meta exit_reason is {!r}".format(
                      tag, index, meta.get("exit_reason")))
            stats = meta.get("stats")
            check(isinstance(stats, dict),
                  "{} port {} meta stats is not an object".format(tag, index))
            check(isinstance(stats.get("shutdown_drops"), int),
                  "{} port {} meta lacks stats.shutdown_drops".format(
                      tag, index))
            # The pcapng must still be a complete file even when the guard
            # stops the process.
            info = parse_pcapng(outputs[index])
            check(info["has_shb"],
                  "{} port {} pcapng is not finalised".format(tag, index))
            check(not partial_paths(outputs[index]),
                  "{} port {} left partial files after the safe stop".format(
                      tag, index))
            metas.append(meta)
        return {
            "exit": code,
            "log": log,
            "aggregate": aggregate,
            "metas": metas,
            "outputs": outputs,
        }
    finally:
        if capture is not None:
            capture.stop()
        for topology in topologies:
            topology.destroy()


def scenario_rss_aggregate(context):
    check(context.rss_preload is not None,
          "rss-aggregate requires --rss-preload "
          "(built from tests/e2e/rss_pressure.c)")
    check(os.path.isfile(context.rss_preload),
          "rss preload library is missing: {}".format(context.rss_preload))
    env = os.environ.copy()
    env["LD_PRELOAD"] = context.rss_preload
    env["NSMBIT_RSS_PRESSURE"] = "1"
    result = _start_limited_case(context, "rss", env)
    code = result["exit"]
    log = result["log"]
    check(code == 5,
          "rss-aggregate exited {}, expected 5:\n{}".format(code, log))
    check("resident memory" in log,
          "rss-aggregate did not report resident memory:\n{}".format(log))
    check("configured hard limit" in log,
          "rss-aggregate did not name the configured hard limit:\n{}".format(
              log))
    check("512.0 MiB" in log,
          "rss-aggregate did not report the 512 MiB configured limit:\n{}".format(
              log))
    check("resource_limit" in log,
          "rss-aggregate did not name the resource_limit outcome:\n{}".format(
              log))
    reasons = []
    for meta in result["metas"]:
        reason = meta.get("exit_reason")
        # P2 #8 (issue #8): every multi-port RSS breach must use the
        # multi-port `resource_limit` contract, not the single-port `error`
        # contract. The single-port stage-1 rss-guard deliberately keeps
        # `exit_reason: error` (stage-1 contract) and is not changed here.
        check(reason == "resource_limit",
              "rss-aggregate meta exit_reason is {!r}, expected "
              "resource_limit".format(reason))
        check(meta.get("error") is None,
              "rss-aggregate clean resource stop carries error {!r}".format(
                  meta.get("error")))
        reasons.append(reason)
    return {
        "exit": code,
        "exit_reasons": reasons,
        "memory_limit_mib": MEMORY_LIMIT_MIB,
    }


def scenario_cpu_aggregate(context):
    check(context.cpu_preload is not None,
          "cpu-aggregate requires --cpu-preload "
          "(built from tests/e2e/cpu_pressure.c)")
    check(os.path.isfile(context.cpu_preload),
          "cpu preload library is missing: {}".format(context.cpu_preload))
    env = os.environ.copy()
    env["LD_PRELOAD"] = context.cpu_preload
    env["NSMBIT_CPU_PRESSURE"] = "1"
    result = _start_limited_case(context, "cpu", env)
    code = result["exit"]
    log = result["log"]
    check(code == 5,
          "cpu-aggregate exited {}, expected 5:\n{}".format(code, log))
    check("aggregate CPU" in log,
          "cpu-aggregate did not report aggregate CPU:\n{}".format(log))
    check("hard limit" in log,
          "cpu-aggregate did not report the hard limit:\n{}".format(log))
    check("stopping all capture ports" in log,
          "cpu-aggregate did not report the safe stop:\n{}".format(log))
    reasons = []
    for meta in result["metas"]:
        reason = meta.get("exit_reason")
        check(reason == "resource_limit",
              "cpu-aggregate meta exit_reason is {!r}, expected "
              "resource_limit".format(reason))
        check(meta.get("error") is None,
              "cpu-aggregate clean resource stop carries error {!r}".format(
                  meta.get("error")))
        reasons.append(reason)
    return {
        "exit": code,
        "exit_reasons": reasons,
        "cpu_budget_cores": 2,
    }


def scenario_shutdown_drops(context):
    check(context.slow_write is not None,
          "shutdown-drops requires --slow-write "
          "(built from tests/e2e/slow_write.c)")
    check(os.path.isfile(context.slow_write),
          "slow_write library is missing: {}".format(context.slow_write))
    topology = PortTopology(context, "sd", 0)
    capture = None
    try:
        topology.create()
        output = context.art("shutdown-drops.pcapng")
        stats = context.art("shutdown-drops.stats.jsonl")
        frame = base.ethernet_frame(
            topology.host_mac, topology.ns_mac, CUSTOM_ETHERTYPE,
            b"NSMBSD" + bytes(index & 0xFF for index in range(
                SHUTDOWN_FRAME_LEN - 14 - 6)))
        check(len(frame) == SHUTDOWN_FRAME_LEN,
              "internal error: shutdown frame is {} bytes".format(len(frame)))
        frame_path = context.art("shutdown-drops.frame.bin")
        write_bytes(frame_path, frame)

        env = os.environ.copy()
        env["LD_PRELOAD"] = context.slow_write
        env["NSMBIT_SLOW_WRITE_US"] = SHUTDOWN_SLOW_WRITE_US
        capture = stage1.start_capture(
            context, topology.host_if, output, "shutdown-drops.log",
            duration=120, snaplen=9000, stats_json=stats, stats_interval=1,
            ring_buffer="128MB", env=env,
        )
        fields = stage1.startup_fields(
            capture, topology.host_if, 9000, RING_128)

        # Freeze the consumer while 143 MiB of 2048-byte frames arrive: the
        # 128 MiB ring is filled and the kernel starts counting ring drops.
        capture.send_signal(signal.SIGSTOP)
        base.wait_process_state(
            capture.pid, "T", 15,
            "capture to stop so the 128MB ring can be filled")
        base.send_raw_burst(
            context, topology, frame_path, SHUTDOWN_SEND_COUNT)

        capture.send_signal(signal.SIGTERM)
        capture.send_signal(signal.SIGCONT)
        code = capture.wait(120)
        log = capture.log()
        check(code == 0,
              "shutdown-drops capture exited {}, expected 0:\n{}".format(
                  code, log))
        check("250ms shutdown drain" in log,
              "shutdown-drops did not report the bounded 250ms drain:\n{}".format(
                  log))
        check("counted as stats.shutdown_drops" in log,
              "shutdown-drops did not say the backlog was counted:\n{}".format(
                  log))

        summary = base.summary_from_log(log)
        check(summary is not None,
              "shutdown-drops has no capture_complete:\n{}".format(log))
        check(summary.get("reason") == "signal",
              "shutdown-drops reason is {!r}, expected signal".format(
                  summary.get("reason")))
        shutdown_drops = int(summary.get("shutdown_drops", "-1"))
        kernel_drops = int(summary.get("kernel_drops", "-1"))
        user_drops = int(summary.get("user_drops", "-1"))
        filtered = int(summary.get("filtered", "-1"))
        captured = int(summary.get("packets", "-1"))
        check(shutdown_drops > 0,
              "shutdown-drops counted 0 records although the 128MB ring was "
              "filled with slow writes:\n{}".format(log))
        check(kernel_drops > 0,
              "shutdown-drops did not overflow the 128MB ring "
              "(kernel_drops={}):\n{}".format(kernel_drops, log))
        # P2 #9 (issue #9): the total must be conserved. This case has no
        # filter and no malformed records, so filtered and user_drops are 0;
        # every one of the 70000 frames must end up in exactly one counter.
        # Asserting only `shutdown_drops > 0` would hide a missing accounting
        # path, so the equality is checked directly.
        check(user_drops == 0,
              "shutdown-drops user_drops is {} without malformed records:\n{}"
              .format(user_drops, log))
        check(filtered == 0,
              "shutdown-drops filtered is {} without a filter:\n{}".format(
                  filtered, log))
        accounted = (captured + shutdown_drops + kernel_drops
                     + user_drops + filtered)
        check(accounted == SHUTDOWN_SEND_COUNT,
              "shutdown-drops total is not conserved: captured={} + "
              "shutdown_drops={} + kernel_drops={} + user_drops={} + "
              "filtered={} == {}, expected {} (sent). Lost {} frame(s):\n{}"
              .format(
                  captured, shutdown_drops, kernel_drops, user_drops, filtered,
                  accounted, SHUTDOWN_SEND_COUNT,
                  SHUTDOWN_SEND_COUNT - accounted, log))

        meta = stage1.assert_final_meta(
            stage1.meta_path(output), captured, "signal", fields["mode"],
            topology.host_if, expected_drops=None,
            expected_ring_bytes=RING_128, expected_snaplen=9000,
        )
        check(meta["stats"]["shutdown_drops"] == shutdown_drops,
              "meta stats.shutdown_drops {} differs from the summary {}".format(
                  meta["stats"]["shutdown_drops"], shutdown_drops))
        events = stage1.assert_stats_events(
            stats, meta, "signal", captured, require_stats_event=False)
        stop = events[-1]
        check(stop["stats"]["shutdown_drops"] == shutdown_drops,
              "stats stop shutdown_drops {} differs from the summary {}".format(
                  stop["stats"]["shutdown_drops"], shutdown_drops))
        check(stop["stats"]["shutdown_drops"]
              == meta["stats"]["shutdown_drops"],
              "stats stop shutdown_drops {} differs from meta {}".format(
                  stop["stats"]["shutdown_drops"],
                  meta["stats"]["shutdown_drops"]))
        for event in events:
            if isinstance(event.get("stats"), dict):
                check(isinstance(event["stats"].get("shutdown_drops"), int),
                      "stats event {!r} lacks shutdown_drops".format(
                          event.get("event")))

        info = parse_pcapng(output)
        check(len(info["packets"]) == captured,
              "pcapng has {} packets, summary says {}".format(
                  len(info["packets"]), captured))
        stage1.tcpdump_readable_check(output)
        stage1.assert_clean_interface(topology, "shutdown-drops")
        return {
            "sent": SHUTDOWN_SEND_COUNT,
            "captured": captured,
            "kernel_drops": kernel_drops,
            "shutdown_drops": shutdown_drops,
            "slow_write_us": int(SHUTDOWN_SLOW_WRITE_US),
            "ring_bytes": RING_128,
        }
    finally:
        if capture is not None:
            capture.stop()
        topology.destroy()


SCENARIOS = {
    "two-port": scenario_two_port,
    "three-port": scenario_three_port,
    "failure-isolation": scenario_failure_isolation,
    "write-failure-isolation": _write_failure_isolation_case,
    "pcapng-write-isolation": _pcapng_write_isolation_case,
    "ring-budget-start": scenario_ring_budget_start,
    "rss-sustained": scenario_rss_sustained,
    "rss-aggregate": scenario_rss_aggregate,
    "cpu-aggregate": scenario_cpu_aggregate,
    "shutdown-drops": scenario_shutdown_drops,
}


def build_parser():
    parser = argparse.ArgumentParser(
        description="stage-3 multi-port, resource and shutdown tests")
    parser.add_argument("--nsmbit", required=True)
    parser.add_argument("--artifacts", required=True)
    parser.add_argument(
        "--scenario", action="append", choices=sorted(SCENARIOS),
        dest="scenarios", required=True,
    )
    parser.add_argument(
        "--slow-write",
        help="test-only slow regular-file write LD_PRELOAD (shutdown-drops)")
    parser.add_argument(
        "--rss-preload",
        help="test-only RSS pressure LD_PRELOAD (rss-aggregate)")
    parser.add_argument(
        "--cpu-preload",
        help="test-only CPU pressure LD_PRELOAD (cpu-aggregate)")
    parser.add_argument(
        "--pcapng-enospc",
        help="test-only output ENOSPC fixture LD_PRELOAD "
             "(pcapng-write-isolation)")
    parser.add_argument("--os-label", default=os.uname().release)
    parser.add_argument(
        "--build-label", default="",
        help="debug/release label recorded in RSS reports")
    return parser


def main():
    args = build_parser().parse_args()
    if os.geteuid() != 0:
        print("error: this test creates netns/veth and needs root",
              file=sys.stderr)
        return 2
    if not os.path.isfile(args.nsmbit) or not os.access(args.nsmbit, os.X_OK):
        print("error: nsmbit binary is missing or not executable: {}".format(
            args.nsmbit), file=sys.stderr)
        return 2
    os.makedirs(args.artifacts, mode=0o700, exist_ok=True)
    os.chmod(args.artifacts, 0o700)
    context = Context(args)
    stage1.TOOL_VERSION = stage1.probe_tool_version(context.probe)
    base.prepare_host()

    results = []
    for name in args.scenarios:
        try:
            details = SCENARIOS[name](context)
            results.append({"scenario": name, "status": "pass",
                            "details": details})
            print("[PASS] {}: {}".format(
                name, json.dumps(details, sort_keys=True)), flush=True)
        except Exception as error:  # noqa: BLE001 - every failure is recorded
            results.append({
                "scenario": name,
                "status": "fail",
                "error": str(error),
                "traceback": traceback.format_exc(),
            })
            print("[FAIL] {}: {}".format(name, error), flush=True)

    summary = {
        "os_label": args.os_label,
        "build_label": args.build_label,
        "kernel": os.uname().release,
        "nsmbit": context.probe,
        "scenarios": [
            {"scenario": item["scenario"], "status": item["status"]}
            for item in results
        ],
        "failures": [item["scenario"] for item in results
                     if item["status"] != "pass"],
    }
    write_json(os.path.join(args.artifacts, "results.json"), results)
    write_json(os.path.join(args.artifacts, "summary.json"), summary)
    failures = [item for item in results if item["status"] != "pass"]
    print("stage3 multi summary: {} scenario(s), {} failure(s)".format(
        len(results), len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
