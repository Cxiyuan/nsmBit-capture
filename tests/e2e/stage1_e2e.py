#!/usr/bin/env python3
"""Stage-1 `nsmbit capture` veth/netns end-to-end tests.

The script runs as root on a GitHub-hosted Ubuntu runner. It builds on the
stage-0 veth topology and independent pcapng reader, but drives the stage-1
`nsmbit` binary and always passes `--reserve-size 0` for functional captures
(the production default reserve is max(20 GiB, 10%), larger than a hosted
runner's free space). The reserve guard itself is verified on a controlled
small tmpfs in the `disk-reserve` scenario.

Scenarios:
  basic        1000 numbered UDP datagrams: all captured in order, content
               matches, the peer receives all 1000 (XDP_PASS), exit 0.
  filters      one mixed batch (IPv4/IPv6, TCP/UDP/ICMP, VLAN, QinQ, non-IP)
               and a matrix of proto/IP/port/AND filters. Matching packets are
               written, non-matching packets are not, and every original frame
               reaches the peer.
  pcapng       VLAN tag preserved, ~9000-byte and 20000-byte frames intact,
               snaplen 64 truncation, snaplen 65535 config, monotonic and
               wall-clock-sane timestamps; checked with the independent Python
               reader and tcpdump as a third-party oracle.
  meta-stats   `.meta.json` running/finished atomic snapshots, schema v1 fields,
               start/stats/stop order, 0600, and a separate read-only engine
               mock after the capture process is gone.
  signals      SIGINT and SIGTERM finalise pcapng/meta/stats, exit 0 with
               reason=signal, restore promisc and detach XDP.
  duration     `--duration` stop: exit 0, reason=duration, valid empty pcapng.
  file-size    `--max-file-size` stop: exit 0, reason=file_size, file size is
               not exceeded and the peer still receives every original frame.
  ring-sizes   64 MB and 128 MB ring buffers start, report the exact capacity
               and capture a frame; the 128 MB capture stays below the
               configured memory limit (default 25% of MemTotal), and 256 MB
               is rejected before startup (exit 2).
  ring-overflow
               SIGSTOP the consumer, fill the 64 MB ring with jumbo frames,
               resume and stop: kernel drops are counted and
               captured + drops equals the number of frames sent.
  attach-failure
               a second capture on the same interface fails with exit 4 and the
               documented `ip link set ... xdp off` hint; no half file.
  disk-reserve controlled 16 MiB tmpfs: the default 20 GiB reserve refuses to
               start (exit 5), a 4 MiB reserve starts, and crossing a 6 MiB
               reserve stops safely with exit_reason=disk_full.
  rss-guard    explicitly configures memory_limit_mib=512 and a test-only
               LD_PRELOAD allocator raises RSS above it; the real guard stops
               the capture with exit 5, exit_reason=resource_limit, and
               finalised pcapng/meta/stats.
  throughput   functional throughput record only (pps/captured/drops) on veth.
               Non-representative of 1G or a real NIC; no pass threshold and no
               gate.
  shutdown-failures
               journal create/start/stop failures and pcapng finalisation
               failures: exit codes, a terminal `.meta.json` (never a stale
               running marker), no half files, and a kept `.partial` pcapng
               that still parses.

There is no skip path. Failures leave their logs and evidence in the artifact
directory.
"""

import argparse
import errno
import glob
import json
import os
import re
import resource
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import traceback

import xdp_e2e as base
from pcapng import PcapNgError, parse_pcapng
from xdp_e2e import (
    HOST_IP,
    HOST_MAC,
    NET_HELPER,
    NS_IP,
    NS_MAC,
    UDP_PORT,
    CaptureProcess,
    Failure,
    HelperProcess,
    VethTopology,
    assert_file_mode,
    assert_xdp_detached,
    check,
    disable_vlan_offload,
    ethernet_frame,
    parse_fields,
    process_state,
    promisc_enabled,
    read_text,
    run,
    run_quiet,
    send_raw_burst,
    send_raw_in_namespace,
    summary_from_log,
    tcpdump_open_check,
    verify_udp_capture,
    wait_process_state,
    wait_until,
    write_bytes,
    write_json,
)

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE_MOCK = os.path.join(HERE, "stage1_engine_mock.py")
MARKER = b"NSMBT"
CUSTOM_ETHERTYPE = 0x88B5
VLAN_ETHERTYPE = 0x8100

IPV4_SRC = bytes([10, 200, 0, 2])
IPV4_DST = bytes([10, 200, 0, 1])
IPV6_SRC = bytes.fromhex("20010db8000000000000000000000001")
IPV6_DST = bytes.fromhex("20010db8000000000000000000000002")
IPV6_SRC_TEXT = "2001:db8::1"
IPV6_DST_TEXT = "2001:db8::2"

RING_64 = 64 * 1024 * 1024
RING_128 = 128 * 1024 * 1024
MIB = 1024 * 1024
# The RSS-guard scenario explicitly configures a 512 MiB limit so the test-only
# 600 MiB pressure fixture crosses it; the product default is 25% of MemTotal.
MEMORY_LIMIT_MIB = 512
MIN_MEMORY_LIMIT_MIB = 256

# Filled from `nsmbit --version` in main(); the `.meta.json` contract (02 §4.2)
# requires the field to match the binary that wrote it.
TOOL_VERSION = None
EXIT_REASONS = (
    "completed", "signal", "duration", "file_size", "disk_full",
    "resource_limit", "error",
)


class Context:
    def __init__(self, args):
        self.probe = os.path.abspath(args.nsmbit)
        self.probe_style = "subcommand"
        self.artifacts = os.path.abspath(args.artifacts)
        self.os_label = args.os_label
        self.suffix = "{:04x}".format(os.getpid() & 0xFFFF)
        self.rss_preload = os.path.abspath(args.rss_preload) if args.rss_preload else None

    def art(self, name):
        return os.path.join(self.artifacts, name)


# ---------------------------------------------------------------------------
# Process and file helpers
# ---------------------------------------------------------------------------


def capture_arguments(iface, output, duration, snaplen=9000, stats_json=None,
                      stats_interval=None, filter_expr=None,
                      max_file_size=None, ring_buffer=None, reserve_size="0",
                      no_promisc=False):
    arguments = [
        "--iface",
        iface,
        "--output",
        output,
        "--duration",
        str(duration),
        "--snaplen",
        str(snaplen),
        "--reserve-size",
        str(reserve_size),
    ]
    if stats_json is not None:
        arguments.extend(["--stats-json", stats_json])
    if stats_interval is not None:
        arguments.extend(["--stats-interval", str(stats_interval)])
    if filter_expr is not None:
        arguments.extend(["--filter", filter_expr])
    if max_file_size is not None:
        arguments.extend(["--max-file-size", str(max_file_size)])
    if ring_buffer is not None:
        arguments.extend(["--ring-buffer", str(ring_buffer)])
    if no_promisc:
        arguments.append("--no-promisc")
    return arguments


def start_capture(context, iface, output, log_name, **kwargs):
    env = kwargs.pop("env", None)
    capture = CaptureProcess(
        context,
        capture_arguments(iface, output, **kwargs),
        context.art(log_name),
        env=env,
    )
    return capture


def probe_tool_version(binary):
    """Returns the version the binary reports, as written to meta.tool_version."""
    result = subprocess.run(
        [binary, "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    check(result.returncode == 0,
          "{} --version exited {}:\n{}".format(
              binary, result.returncode, result.stdout))
    match = re.search(r"\b(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\b", result.stdout)
    check(match is not None,
          "cannot parse the tool version from {!r}".format(result.stdout))
    return match.group(1)


def startup_fields(capture, iface, snaplen, ring_buffer_bytes, expect_promisc=True,
                   expected_memory_limit_bytes=None, expected_engine_count=None,
                   expected_ring_budget_bytes=None):
    startup = capture.wait_startup(30)
    fields = parse_fields(startup)
    check(fields.get("backend") == "aya", "startup backend is not aya: {}".format(startup))
    check(
        fields.get("mode") in ("native", "generic"),
        "startup reported an unknown XDP mode: {}".format(startup),
    )
    check(fields.get("interface") == iface,
          "startup interface is {!r}, expected {!r}: {}".format(
              fields.get("interface"), iface, startup))
    check(fields.get("ifindex", "").isdigit(),
          "startup ifindex is not numeric: {}".format(startup))
    check(bool(fields.get("kernel")), "startup has no kernel release: {}".format(startup))
    check(fields.get("snaplen") == str(snaplen),
          "startup snaplen is {!r}, expected {}: {}".format(
              fields.get("snaplen"), snaplen, startup))
    check(fields.get("ring_buffer_bytes") == str(ring_buffer_bytes),
          "startup ring_buffer_bytes is {!r}, expected {}: {}".format(
              fields.get("ring_buffer_bytes"), ring_buffer_bytes, startup))
    check(fields.get("memory_limit_bytes", "").isdigit(),
          "startup memory_limit_bytes is not numeric: {}".format(startup))
    check(int(fields["memory_limit_bytes"]) >= MIN_MEMORY_LIMIT_MIB * MIB,
          "startup memory_limit_bytes is below the safety minimum: {}".format(startup))
    check(fields.get("memory_limit_source") in (
              "memory_limit_mib",
              "memory_limit_fraction",
              "memory_limit_fraction(default)"),
          "startup memory_limit_source is unknown: {}".format(startup))
    check(fields.get("engine_count", "").isdigit(),
          "startup engine_count is not numeric: {}".format(startup))
    check(fields.get("ring_budget_bytes", "").isdigit(),
          "startup ring_budget_bytes is not numeric: {}".format(startup))
    check(int(fields["ring_budget_bytes"]) > 0,
          "startup ring_budget_bytes is not positive: {}".format(startup))
    if expected_memory_limit_bytes is not None:
        check(fields["memory_limit_bytes"] == str(expected_memory_limit_bytes),
              "startup memory_limit_bytes is {!r}, expected {}: {}".format(
                  fields["memory_limit_bytes"], expected_memory_limit_bytes,
                  startup))
    if expected_engine_count is not None:
        check(fields["engine_count"] == str(expected_engine_count),
              "startup engine_count is {!r}, expected {}: {}".format(
                  fields["engine_count"], expected_engine_count, startup))
    if expected_ring_budget_bytes is not None:
        check(fields["ring_budget_bytes"] == str(expected_ring_budget_bytes),
              "startup ring_budget_bytes is {!r}, expected {}: {}".format(
                  fields["ring_budget_bytes"], expected_ring_budget_bytes,
                  startup))
    check(fields.get("drops", "").isdigit() or fields.get("drops") == "unknown",
          "startup drops is not a number or unknown: {}".format(startup))
    if expect_promisc:
        check(fields.get("promisc") == "on",
              "startup promisc is {!r}, expected on: {}".format(
                  fields.get("promisc"), startup))
    if fields.get("mode") == "generic":
        # FP-1.7 / 02 §6: generic mode must warn in the exact terms an operator
        # can search for, not just contain the words "generic" and "warning".
        log = capture.log().lower()
        check("generic (skb) mode" in log,
              "generic mode warning does not name generic (SKB) mode:\n{}".format(
                  capture.log()))
        check("throughput is lower than native mode" in log,
              "generic mode warning does not state that throughput is lower than "
              "native mode:\n{}".format(capture.log()))
    return fields


def read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def process_rss_mib(pid):
    for line in read_text("/proc/{}/status".format(pid)).splitlines():
        if line.startswith("VmRSS:"):
            return int(line.split()[1]) / 1024.0
    return None


def default_memory_limit_bytes():
    """The product default: 25% of MemTotal, truncated to whole bytes."""
    for line in read_text("/proc/meminfo").splitlines():
        if line.startswith("MemTotal:"):
            return (int(line.split()[1]) * 1024) // 4
    raise Failure("/proc/meminfo has no MemTotal entry")


def read_events(path, tolerant=False):
    events = []
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                events.append(json.loads(line))
            except json.JSONDecodeError:
                if tolerant:
                    continue
                raise
    return events


def assert_no_output_files(output, label):
    candidates = [output, meta_path(output), output + ".stats.jsonl"]
    parent = os.path.dirname(output) or "."
    base_name = os.path.basename(output)
    candidates.extend(glob.glob(os.path.join(parent, base_name + ".partial.*")))
    candidates.extend(glob.glob(os.path.join(parent, "." + base_name + ".partial.*")))
    leftovers = [path for path in candidates if os.path.exists(path)]
    check(not leftovers,
          "{} left capture artefacts after a failed start: {}".format(label, leftovers))


def copy_private(source, destination):
    with open(source, "rb") as handle:
        write_bytes(destination, handle.read())


def meta_path(output):
    """Derive the meta sidecar exactly like SessionInfo::meta_path_for."""
    return os.path.splitext(output)[0] + ".meta.json"


def tcpdump_readable_check(path):
    """Third-party oracle: tcpdump opens the file without corruption.

    tcpdump prints one or more lines for encapsulated (VLAN/QinQ) packets, so
    its line count is not a packet-count oracle. The independent pcapng reader
    asserts counts and contents; tcpdump only has to read the file cleanly.
    """
    executable = shutil.which("tcpdump")
    check(executable is not None, "tcpdump is not installed")
    result = subprocess.run(
        [executable, "-r", path, "-nn", "-t", "-q"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    check(result.returncode == 0,
          "tcpdump could not read {}: {}".format(path, result.stderr))
    lowered = result.stderr.lower()
    for needle in ("truncated", "corrupt", "invalid"):
        check(needle not in lowered,
              "tcpdump reported {} while reading {}: {}".format(
                  needle, path, result.stderr.strip()))


def assert_final_meta(path, expected_packets, expected_exit, mode, iface,
                      expected_drops=None, expected_filter="none",
                      expected_ring_bytes=RING_64, expected_snaplen=9000,
                      expect_error=False):
    meta = read_json(path)
    check(meta.get("schema_version") == "1",
          "meta schema_version is {!r}".format(meta.get("schema_version")))
    check(TOOL_VERSION is not None,
          "internal error: the expected tool version was not initialised")
    check(meta.get("tool_version") == TOOL_VERSION,
          "meta tool_version is {!r}, expected {!r} from --version (02 §4.2)".format(
              meta.get("tool_version"), TOOL_VERSION))
    check(meta.get("status") == "finished",
          "meta status is {!r}, expected finished".format(meta.get("status")))
    check(meta.get("exit_reason") == expected_exit,
          "meta exit_reason is {!r}, expected {!r}".format(
              meta.get("exit_reason"), expected_exit))
    check(meta.get("interface") == iface,
          "meta interface is {!r}, expected {!r}".format(meta.get("interface"), iface))
    check(meta.get("xdp_mode") == mode,
          "meta xdp_mode is {!r}, expected {!r}".format(meta.get("xdp_mode"), mode))
    check(isinstance(meta.get("promisc"), bool), "meta promisc is not a bool")
    check(meta.get("snaplen") == expected_snaplen,
          "meta snaplen is {!r}, expected {}".format(
              meta.get("snaplen"), expected_snaplen))
    check(meta.get("ring_buffer_bytes") == expected_ring_bytes,
          "meta ring_buffer_bytes is {!r}, expected {}".format(
              meta.get("ring_buffer_bytes"), expected_ring_bytes))
    check(re.match(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$",
                   meta.get("session_id", "")) is not None,
          "meta session_id is not a UUID v4: {!r}".format(meta.get("session_id")))
    check(re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$",
                   meta.get("start_time_utc", "")) is not None,
          "meta start_time_utc is not ISO-8601 UTC")
    check(re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$",
                   meta.get("end_time_utc", "")) is not None,
          "meta end_time_utc is not ISO-8601 UTC")
    stats = meta.get("stats")
    check(isinstance(stats, dict), "meta stats is not an object")
    for field in ("packets", "bytes", "drops", "duration_seconds"):
        check(isinstance(stats.get(field), int), "meta stats.{} is not an int".format(field))
    check(stats["packets"] == expected_packets,
          "meta stats.packets is {}, expected {}".format(stats["packets"], expected_packets))
    if expected_drops is not None:
        check(stats["drops"] == expected_drops,
              "meta stats.drops is {}, expected {}".format(stats["drops"], expected_drops))
    check(isinstance(meta.get("files"), dict), "meta files is not an object")
    check(isinstance(meta["files"].get("pcapng"), str), "meta files.pcapng is missing")
    stats_jsonl = meta["files"].get("stats_jsonl")
    check(stats_jsonl is None or isinstance(stats_jsonl, str),
          "meta files.stats_jsonl is neither null nor a string")
    if expected_filter == "none":
        check(meta.get("filter") is None, "meta filter is not null")
    elif expected_filter is not None:
        check(isinstance(meta.get("filter"), dict), "meta filter is not an object")
        check(meta["filter"].get("expression") == expected_filter,
              "meta filter expression is {!r}, expected {!r}".format(
                  meta["filter"].get("expression"), expected_filter))
    if expect_error:
        check(meta.get("error") is not None, "meta error is null for an error exit")
    else:
        check(meta.get("error") is None, "meta error is not null for a clean exit: {}".format(
            meta.get("error")))
    assert_file_mode(path, 0o600, "metadata")
    return meta


def assert_stats_events(path, meta, expected_exit, expected_packets,
                        require_stats_event=True, expect_error=False):
    events = read_events(path)
    check(events, "stats file has no events")
    check(events[0].get("event") == "start",
          "first stats event is {!r}".format(events[0].get("event")))
    check(events[-1].get("event") == "stop",
          "last stats event is {!r}".format(events[-1].get("event")))
    for event in events:
        check(event.get("schema_version") == "1", "stats event schema_version is not 1")
        check(event.get("session_id") == meta["session_id"],
              "stats event session_id does not match meta")
        check(re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$",
                       event.get("ts", "")) is not None,
              "stats event ts is not ISO-8601 UTC")
    start = events[0]
    for field in ("interface", "xdp_mode", "snaplen", "filter"):
        check(field in start, "start event is missing {}".format(field))
    stats_events = [event for event in events if event.get("event") == "stats"]
    if require_stats_event:
        check(stats_events, "no periodic stats event was written")
    previous_packets = 0
    for event in stats_events:
        check(isinstance(event.get("elapsed_seconds"), int),
              "stats event elapsed_seconds is not an int")
        check(isinstance(event.get("stats"), dict), "stats event stats is not an object")
        check(event["stats"]["packets"] >= previous_packets,
              "stats event packets went backwards")
        previous_packets = event["stats"]["packets"]
    stop = events[-1]
    check(stop.get("exit_reason") == expected_exit,
          "stop exit_reason is {!r}, expected {!r}".format(
              stop.get("exit_reason"), expected_exit))
    check(isinstance(stop.get("stats"), dict), "stop stats is not an object")
    check(stop["stats"].get("packets") == expected_packets,
          "stop stats.packets is {}, expected {}".format(
              stop["stats"].get("packets"), expected_packets))
    names = [event.get("event") for event in events]
    if expect_error:
        check("error" in names, "error event is missing")
        check(names.index("error") < names.index("stop"),
              "error event must precede stop")
    else:
        check("error" not in names, "unexpected error event: {}".format(names))
    assert_file_mode(path, 0o600, "stats journal")
    return events


def wait_for_stats_progress(capture, predicate, timeout, description):
    def progress():
        for line in capture.log().splitlines():
            if line.startswith("stats "):
                fields = parse_fields(line)
                if predicate(fields):
                    return True
        return False

    return wait_until(progress, timeout, description)


def wait_for_stats_packets(capture, count, timeout):
    return wait_for_stats_progress(
        capture,
        lambda fields: fields.get("packets") == str(count),
        timeout,
        "capture to write {} packets".format(count),
    )


def assert_clean_interface(topology, label):
    check(not promisc_enabled(topology.host_if),
          "{}: promisc was not restored after exit".format(label))
    assert_xdp_detached(topology.host_if, label)


def save_text(path, text):
    write_bytes(path, text.encode("utf-8"))


def mount_tmpfs(size):
    mount_dir = tempfile.mkdtemp(prefix="nsmbit-shutdown-", dir="/tmp")
    run(["mount", "-t", "tmpfs", "-o", "size={}".format(size), "tmpfs", mount_dir])
    os.chmod(mount_dir, 0o700)
    return mount_dir


def unmount_tmpfs(mount_dir):
    run_quiet(["umount", mount_dir])
    shutil.rmtree(mount_dir, ignore_errors=True)


def fill_filesystem(path, label):
    """Writes a filler file until the filesystem reports ENOSPC.

    The caller then knows every later write on that filesystem fails with
    ENOSPC, which is how a journal write failure is injected without mocking
    the process under test.
    """
    filler_path = os.path.join(path, "filler.bin")
    descriptor = os.open(filler_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    chunk = b"\0" * 4096
    written = 0
    try:
        while True:
            try:
                count = os.write(descriptor, chunk)
            except OSError as error:
                if error.errno != errno.ENOSPC:
                    raise
                break
            if count <= 0:
                raise Failure("{} filler write made no progress".format(label))
            written += count
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    space = os.statvfs(path)
    free = space.f_bavail * space.f_frsize
    check(free == 0,
          "{} filler left {} free bytes, so the injected write failure would "
          "not happen".format(label, free))
    return written


def assert_terminal_abort_meta(path, message_needle, label, iface):
    """A setup failure after write_running must leave a terminal meta or none.

    `abort_setup` paths publish `status=finished`, `exit_reason=error` with the
    real message; if that write itself fails the stale running marker is
    removed. Either way a dead process must not leave `status=running`.
    """
    check(os.path.exists(path),
          "{}: terminal .meta.json is missing; a dead process must not leave a "
          "running marker behind".format(label))
    meta = read_json(path)
    mode = meta.get("xdp_mode")
    check(mode in ("native", "generic"),
          "{}: meta xdp_mode is {!r}".format(label, mode))
    meta = assert_final_meta(
        path, 0, "error", mode, iface, expected_drops=0, expect_error=True,
    )
    error = meta.get("error") or ""
    check(message_needle in error,
          "{}: meta error does not contain {!r}: {!r}".format(
              label, message_needle, error))
    return meta


def assert_terminal_meta(path, label):
    """Terminal (never running) meta for a shutdown-write failure.

    The final metadata is written after `journal.stop`, so a failed stop
    upgrades the exit reason to `error` before the meta is published (issue #9
    P3-1). Callers still assert the concrete reason and error message for the
    failure they injected.
    """
    check(os.path.exists(path), "{}: .meta.json is missing".format(label))
    meta = read_json(path)
    check(meta.get("schema_version") == "1",
          "{}: meta schema_version is {!r}".format(label, meta.get("schema_version")))
    check(TOOL_VERSION is not None and meta.get("tool_version") == TOOL_VERSION,
          "{}: meta tool_version is {!r}, expected {!r}".format(
              label, meta.get("tool_version"), TOOL_VERSION))
    check(meta.get("status") == "finished",
          "{}: meta status is {!r}, expected finished (never running after exit)".format(
              label, meta.get("status")))
    check(meta.get("exit_reason") in EXIT_REASONS,
          "{}: meta exit_reason is {!r}, not a schema v1 value".format(
              label, meta.get("exit_reason")))
    check(isinstance(meta.get("stats"), dict),
          "{}: meta stats is not an object".format(label))
    assert_file_mode(path, 0o600, "metadata")
    return meta


def run_engine_mock(context, session_meta, stats_path, iface, mode, exit_reason,
                    packets, expected_filter="none"):
    command = [
        sys.executable,
        ENGINE_MOCK,
        "--meta",
        session_meta,
        "--stats",
        stats_path,
        "--expect-interface",
        iface,
        "--expect-mode",
        mode,
        "--expect-exit",
        exit_reason,
        "--expect-packets",
        str(packets),
        "--expect-filter",
        expected_filter,
    ]
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    check(
        result.returncode == 0,
        "independent engine mock failed to read the files: {}\n{}".format(
            result.stderr, result.stdout
        ),
    )
    payload = json.loads(result.stdout)
    write_json(context.art("engine-mock.json"), payload)
    return payload


# ---------------------------------------------------------------------------
# Packet construction for the filter matrix
# ---------------------------------------------------------------------------


def mac_bytes(text):
    return bytes(int(part, 16) for part in text.split(":"))


def local_ethernet_frame(ethertype, payload, vlans=()):
    frame = bytearray()
    frame.extend(mac_bytes(HOST_MAC))
    frame.extend(mac_bytes(NS_MAC))
    for tpid, tci in vlans:
        frame.extend(struct.pack(">HH", tpid, tci))
    frame.extend(struct.pack(">H", ethertype))
    frame.extend(payload)
    while len(frame) < 60:
        frame.append(0)
    return bytes(frame)


def internet_checksum(data):
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_packet(protocol, payload, source=IPV4_SRC, destination=IPV4_DST):
    total_len = 20 + len(payload)
    header = bytearray(20)
    header[0] = 0x45
    header[2:4] = struct.pack(">H", total_len)
    header[4:6] = struct.pack(">H", 1)
    header[6:8] = struct.pack(">H", 0x4000)
    header[8] = 64
    header[9] = protocol
    header[12:16] = source
    header[16:20] = destination
    header[10:12] = struct.pack(">H", internet_checksum(header))
    return bytes(header) + payload


def ipv6_packet(next_header, payload, source=IPV6_SRC, destination=IPV6_DST):
    header = bytearray(40)
    header[0] = 0x60
    header[4:6] = struct.pack(">H", len(payload))
    header[6] = next_header
    header[7] = 64
    header[8:24] = source
    header[24:40] = destination
    return bytes(header) + payload


def tcp_segment(source_port, destination_port, payload):
    segment = bytearray()
    segment.extend(struct.pack(">HH", source_port, destination_port))
    segment.extend(struct.pack(">II", 1, 0))
    segment.extend(bytes([0x50, 0x18]))
    segment.extend(struct.pack(">HHH", 65535, 0, 0))
    segment.extend(payload)
    return bytes(segment)


def udp_segment(source_port, destination_port, payload):
    return struct.pack(">HHHH", source_port, destination_port, 8 + len(payload), 0) + payload


def icmp_segment(payload):
    return struct.pack(">BBHHH", 8, 0, 0, 0x1234, 1) + payload


def marker_payload(identifier, length=32):
    filler = bytes(((identifier + index) & 0xFF) for index in range(length - 9))
    return MARKER + struct.pack(">I", identifier) + filler


def build_filter_frames():
    """Return (ordered ids, id -> frame) for the filter matrix."""
    frames = {}
    order = []

    def add(identifier, etype, ip_packet, vlans=()):
        frame = local_ethernet_frame(etype, ip_packet, vlans)
        frames[identifier] = frame
        order.append(identifier)

    payload = marker_payload(1)
    add(1, 0x0800, ipv4_packet(6, tcp_segment(12345, 8080, payload)))
    add(2, 0x0800, ipv4_packet(6, tcp_segment(12346, 9090, marker_payload(2))))
    add(3, 0x0800, ipv4_packet(17, udp_segment(40123, 40123, marker_payload(3))))
    add(4, 0x0800, ipv4_packet(17, udp_segment(5555, 5556, marker_payload(4))))
    add(5, 0x0800, ipv4_packet(1, icmp_segment(marker_payload(5))))
    add(6, 0x0800, ipv4_packet(6, tcp_segment(12345, 8080, marker_payload(6))),
        [(VLAN_ETHERTYPE, 100)])
    add(7, 0x0800, ipv4_packet(17, udp_segment(40123, 40123, marker_payload(7))),
        [(VLAN_ETHERTYPE, 200)])
    add(8, 0x0800, ipv4_packet(1, icmp_segment(marker_payload(8))),
        [(VLAN_ETHERTYPE, 100)])
    add(9, 0x86DD, ipv6_packet(6, tcp_segment(12345, 8080, marker_payload(9))))
    add(10, 0x86DD, ipv6_packet(17, udp_segment(40123, 40123, marker_payload(10))))
    add(11, 0x86DD, ipv6_packet(58, icmp_segment(marker_payload(11))))
    add(12, 0x86DD, ipv6_packet(17, udp_segment(40123, 40123, marker_payload(12))),
        [(VLAN_ETHERTYPE, 300)])
    add(13, 0x86DD, ipv6_packet(6, tcp_segment(12345, 8080, marker_payload(13))),
        [(VLAN_ETHERTYPE, 300)])
    add(14, 0x0800, ipv4_packet(17, udp_segment(40123, 40124, marker_payload(14))))
    add(15, 0x0800, ipv4_packet(6, tcp_segment(8080, 12345, marker_payload(15))))
    add(16, 0x0800, ipv4_packet(17, udp_segment(40123, 8080, marker_payload(16))))
    add(17, CUSTOM_ETHERTYPE, marker_payload(17))
    add(18, 0x0800, ipv4_packet(17, udp_segment(40123, 40123, marker_payload(18))),
        [(0x88A8, 400), (VLAN_ETHERTYPE, 401)])
    return order, frames


def frame_marker_id(frame):
    at = frame.find(MARKER)
    if at < 0 or at + len(MARKER) + 4 > len(frame):
        return None
    return struct.unpack(">I", frame[at + len(MARKER) : at + len(MARKER) + 4])[0]


def send_frames(context, topology, frame_dir):
    return run(
        [
            "ip",
            "netns",
            "exec",
            topology.ns,
            sys.executable,
            NET_HELPER,
            "send-frames",
            "--iface",
            topology.ns_if,
            "--frame-dir",
            frame_dir,
        ]
    )


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


def scenario_basic(context):
    topology = VethTopology(context, "b1", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()
        output = context.art("basic.pcapng")
        stats = context.art("basic.stats.jsonl")
        receiver = HelperProcess(
            context,
            [
                "recv-udp",
                "--bind",
                HOST_IP,
                "--port",
                str(UDP_PORT),
                "--count",
                "1000",
                "--timeout",
                "60",
                "--out",
                context.art("basic.receiver.json"),
                "--ready-file",
                context.art("basic.receiver.ready"),
            ],
            context.art("basic.receiver.log"),
        )
        receiver.wait_ready(context.art("basic.receiver.ready"), 20)

        capture = start_capture(
            context, topology.host_if, output, "basic.log",
            duration=3, stats_json=stats, stats_interval=1,
        )
        fields = startup_fields(capture, topology.host_if, 9000, RING_64)
        run(
            [
                "ip",
                "netns",
                "exec",
                topology.ns,
                sys.executable,
                NET_HELPER,
                "send-udp",
                "--src",
                NS_IP,
                "--dst",
                HOST_IP,
                "--port",
                str(UDP_PORT),
                "--count",
                "1000",
                "--payload-len",
                "64",
            ]
        )
        receiver_code = receiver.wait(60)
        check(receiver_code == 0,
              "the peer did not receive all 1000 originals; XDP must PASS:\n{}".format(
                  receiver.log()))
        code = capture.wait(30)
        log = capture.log()
        check(code == 0, "basic capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None, "basic capture has no capture_complete:\n{}".format(log))
        check(summary.get("reason") == "duration",
              "basic reason is {!r}, expected duration:\n{}".format(summary.get("reason"), log))
        check(summary.get("packets") == "1000",
              "basic summary packets is {!r}:\n{}".format(summary.get("packets"), log))
        check(summary.get("drops") == "0",
              "basic summary drops is {!r}, expected 0:\n{}".format(summary.get("drops"), log))

        verify_udp_capture(output, 1000)
        tcpdump_open_check(output, 1000)
        meta = assert_final_meta(
            meta_path(output), 1000, "duration", fields["mode"],
            topology.host_if, expected_drops=0, expected_ring_bytes=RING_64,
        )
        assert_stats_events(stats, meta, "duration", 1000)
        assert_file_mode(output, 0o600, "basic pcapng")
        assert_clean_interface(topology, "basic")
        return {
            "packets": 1000,
            "drops": 0,
            "reason": "duration",
            "mode": fields["mode"],
            "peer_received": 1000,
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_filters(context):
    topology = VethTopology(context, "f1", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()
        disable_vlan_offload(context, topology)
        order, frames = build_filter_frames()
        frame_dir = context.art("filter-frames")
        os.makedirs(frame_dir, mode=0o700, exist_ok=True)
        os.chmod(frame_dir, 0o700)
        for identifier in order:
            write_bytes(
                os.path.join(frame_dir, "{:02d}-frame.bin".format(identifier)),
                frames[identifier],
            )
        all_ids = sorted(order)
        ipv4_ids = {identifier for identifier in order if identifier != 17 and identifier not in (9, 10, 11, 12, 13)}
        ipv6_ids = {9, 10, 11, 12, 13}
        cases = [
            ("no-filter", None, set(all_ids)),
            ("proto-tcp", "proto=tcp", {1, 2, 6, 9, 13, 15}),
            ("proto-udp", "proto=udp", {3, 4, 7, 10, 12, 14, 16, 18}),
            ("proto-icmp", "proto=icmp", {5, 8, 11}),
            ("ip-v4", "ip={}".format(HOST_IP), ipv4_ids),
            ("src-ip-v4", "src_ip={}".format(NS_IP), ipv4_ids),
            ("dst-ip-v4", "dst_ip={}".format(HOST_IP), ipv4_ids),
            ("ip-v6", "ip={}".format(IPV6_DST_TEXT), ipv6_ids),
            ("src-ip-v6", "src_ip={}".format(IPV6_SRC_TEXT), ipv6_ids),
            ("dst-ip-v6", "dst_ip={}".format(IPV6_DST_TEXT), ipv6_ids),
            ("port-40123", "port=40123", {3, 7, 10, 12, 14, 16, 18}),
            ("port-8080", "port=8080", {1, 6, 9, 13, 15, 16}),
            ("src-port-8080", "src_port=8080", {15}),
            ("dst-port-40123", "dst_port=40123", {3, 7, 10, 12, 18}),
            ("and-tcp-dst8080", "proto=tcp,dst_port=8080", {1, 6, 9, 13}),
            ("and-udp-dst40123", "proto=udp,dst_port=40123", {3, 7, 10, 12, 18}),
            ("and-icmp-v6", "proto=icmp,ip={}".format(IPV6_DST_TEXT), {11}),
            ("no-match", "proto=udp,dst_port=9", set()),
        ]

        results = []
        for name, expression, expected in cases:
            output = context.art("filter-{}.pcapng".format(name))
            ready = context.art("filter-{}.receiver.ready".format(name))
            receiver = HelperProcess(
                context,
                [
                    "recv-marked",
                    "--iface",
                    topology.host_if,
                    "--ids",
                    ",".join(str(identifier) for identifier in all_ids),
                    "--timeout",
                    "60",
                    "--out",
                    context.art("filter-{}.receiver.json".format(name)),
                    "--ready-file",
                    ready,
                ],
                context.art("filter-{}.receiver.log".format(name)),
            )
            receiver.wait_ready(ready, 20)
            capture = start_capture(
                context, topology.host_if, output,
                "filter-{}.log".format(name),
                duration=3, filter_expr=expression,
            )
            fields = startup_fields(capture, topology.host_if, 9000, RING_64)
            send_frames(context, topology, frame_dir)
            receiver_code = receiver.wait(60)
            check(receiver_code == 0,
                  "{}: the peer did not receive every original frame; XDP must PASS:\n{}".format(
                      name, receiver.log()))
            code = capture.wait(30)
            log = capture.log()
            check(code == 0, "{} capture exited with code {}:\n{}".format(name, code, log))
            summary = summary_from_log(log)
            check(summary is not None, "{} has no capture_complete:\n{}".format(name, log))
            check(summary.get("reason") == "duration",
                  "{} reason is {!r}, expected duration:\n{}".format(
                      name, summary.get("reason"), log))
            expected_sorted = sorted(expected)
            check(summary.get("packets") == str(len(expected_sorted)),
                  "{} summary packets is {!r}, expected {}:\n{}".format(
                      name, summary.get("packets"), len(expected_sorted), log))
            check(summary.get("drops") == "0",
                  "{} summary drops is {!r}, expected 0:\n{}".format(
                      name, summary.get("drops"), log))

            info = parse_pcapng(output)
            captured_ids = []
            for index, packet in enumerate(info["packets"]):
                identifier = frame_marker_id(packet["data"])
                if identifier is None:
                    # Background/response traffic is not part of the filter
                    # input batch; only the marked frames are asserted.
                    continue
                captured_ids.append(identifier)
                check(packet["data"] == frames[identifier],
                      "{} packet {} differs from the sent frame".format(name, index))
            check(captured_ids == expected_sorted,
                  "{} captured ids {} do not equal the expected {}:\n{}".format(
                      name, captured_ids, expected_sorted, log))
            tcpdump_readable_check(output)
            assert_file_mode(output, 0o600, "{} pcapng".format(name))
            meta = assert_final_meta(
                meta_path(output), len(expected_sorted), "duration",
                fields["mode"], topology.host_if, expected_drops=0,
                expected_filter=expression if expression is not None else "none",
            )
            assert_file_mode(meta_path(output), 0o600, "{} metadata".format(name))
            assert_clean_interface(topology, name)
            results.append({
                "case": name,
                "filter": expression,
                "captured": len(expected_sorted),
                "expected": expected_sorted,
            })
            capture = None
            receiver = None

        assert_clean_interface(topology, "filters")
        return {"frames_per_batch": len(all_ids), "cases": results}
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_pcapng(context):
    topology = VethTopology(context, "p1", mtu=21000)
    receiver = None
    capture = None
    try:
        topology.create()
        disable_vlan_offload(context, topology)
        cases = [
            {"tag": "vlan", "frame_len": 9000, "snaplen": 9000,
             "vlan": 100, "captured": 9000},
            {"tag": "jumbo", "frame_len": 9000, "snaplen": 9000,
             "vlan": None, "captured": 9000},
            {"tag": "snaplen64", "frame_len": 9000, "snaplen": 64,
             "vlan": None, "captured": 64},
            {"tag": "snaplen65535", "frame_len": 20000, "snaplen": 65535,
             "vlan": None, "captured": 20000},
        ]
        results = []
        for case in cases:
            tag = case["tag"]
            frame_len = case["frame_len"]
            vlan = case["vlan"]
            overhead = 14 + (4 if vlan is not None else 0)
            payload = b"NSMBPCAP" + bytes(
                (index & 0xFF) for index in range(frame_len - overhead - 8)
            )
            if vlan is None:
                frame = local_ethernet_frame(CUSTOM_ETHERTYPE, payload)
            else:
                frame = local_ethernet_frame(
                    CUSTOM_ETHERTYPE, payload, [(VLAN_ETHERTYPE, vlan)]
                )
            check(len(frame) == frame_len,
                  "internal error: {} frame is {} bytes".format(tag, len(frame)))
            frame_path = context.art("pcapng-{}.frame.bin".format(tag))
            write_bytes(frame_path, frame)

            output = context.art("pcapng-{}.pcapng".format(tag))
            ready = context.art("pcapng-{}.receiver.ready".format(tag))
            receiver = HelperProcess(
                context,
                [
                    "recv-raw",
                    "--iface",
                    topology.host_if,
                    "--ethertype",
                    hex(CUSTOM_ETHERTYPE),
                    "--count",
                    "1",
                    "--timeout",
                    "60",
                    "--out",
                    context.art("pcapng-{}.receiver.json".format(tag)),
                    "--ready-file",
                    ready,
                ],
                context.art("pcapng-{}.receiver.log".format(tag)),
            )
            receiver.wait_ready(ready, 20)
            capture = start_capture(
                context, topology.host_if, output,
                "pcapng-{}.log".format(tag), duration=3,
                snaplen=case["snaplen"],
            )
            fields = startup_fields(
                capture, topology.host_if, case["snaplen"], RING_64
            )
            before_us = int(time.time() * 1_000_000)
            send_raw_in_namespace(context, topology, frame_path)
            after_us = int(time.time() * 1_000_000)
            receiver_code = receiver.wait(60)
            check(receiver_code == 0,
                  "{}: the frame did not reach the peer; XDP must PASS:\n{}".format(
                      tag, receiver.log()))
            code = capture.wait(30)
            log = capture.log()
            check(code == 0, "{} capture exited with code {}:\n{}".format(tag, code, log))
            summary = summary_from_log(log)
            check(summary is not None and summary.get("packets") == "1",
                  "{} summary is not packets=1:\n{}".format(tag, log))
            check(summary.get("reason") == "duration",
                  "{} reason is {!r}, expected duration".format(tag, summary.get("reason")))

            info = parse_pcapng(output)
            check(info["interfaces"][0]["snaplen"] == case["snaplen"],
                  "{} IDB snaplen is {}, expected {}".format(
                      tag, info["interfaces"][0]["snaplen"], case["snaplen"]))
            check(len(info["packets"]) == 1,
                  "{} pcapng contains {} packets".format(tag, len(info["packets"])))
            packet = info["packets"][0]
            check(packet["captured_len"] == case["captured"],
                  "{} captured_len is {}, expected {}".format(
                      tag, packet["captured_len"], case["captured"]))
            check(packet["original_len"] == frame_len,
                  "{} original_len is {}, expected {}".format(
                      tag, packet["original_len"], frame_len))
            check(packet["data"] == frame[: case["captured"]],
                  "{} captured bytes differ from the transmitted frame".format(tag))
            if vlan is not None:
                check(packet["data"][12:14] == b"\x81\x00",
                      "{} VLAN TPID was not preserved".format(tag))
                check(struct.unpack(">H", packet["data"][14:16])[0] == vlan,
                      "{} VLAN TCI was not preserved".format(tag))
            check(before_us - 2_000_000 <= packet["timestamp_us"] <= after_us + 2_000_000,
                  "{} timestamp {} is not near the send window {}/{}".format(
                      tag, packet["timestamp_us"], before_us, after_us))
            tcpdump_readable_check(output)
            assert_file_mode(output, 0o600, "{} pcapng".format(tag))
            meta = assert_final_meta(
                meta_path(output), 1, "duration", fields["mode"],
                topology.host_if, expected_drops=0, expected_ring_bytes=RING_64,
                expected_snaplen=case["snaplen"],
            )
            assert_file_mode(meta_path(output), 0o600, "{} metadata".format(tag))
            assert_clean_interface(topology, tag)
            results.append({
                "case": tag,
                "frame_bytes": frame_len,
                "snaplen": case["snaplen"],
                "captured_len": packet["captured_len"],
                "timestamp_us": packet["timestamp_us"],
            })
            capture = None
            receiver = None
        assert_clean_interface(topology, "pcapng")
        return {"cases": results}
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_meta_stats(context):
    topology = VethTopology(context, "m1", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()
        output = context.art("meta.pcapng")
        stats = context.art("meta.stats.jsonl")
        session_meta = meta_path(output)
        receiver = HelperProcess(
            context,
            [
                "recv-udp",
                "--bind",
                HOST_IP,
                "--port",
                str(UDP_PORT),
                "--count",
                "10",
                "--timeout",
                "60",
                "--out",
                context.art("meta.receiver.json"),
                "--ready-file",
                context.art("meta.receiver.ready"),
            ],
            context.art("meta.receiver.log"),
        )
        receiver.wait_ready(context.art("meta.receiver.ready"), 20)
        capture = start_capture(
            context, topology.host_if, output, "meta.log",
            duration=3, stats_json=stats, stats_interval=1,
        )
        fields = startup_fields(capture, topology.host_if, 9000, RING_64)

        def running_meta():
            if not os.path.exists(session_meta):
                return None
            value = read_json(session_meta)
            return value if value.get("status") == "running" else None

        running = wait_until(running_meta, 15, "running .meta.json")
        check(running.get("schema_version") == "1", "running meta schema_version is not 1")
        check(running.get("end_time_utc") is None, "running meta already has an end time")
        check(running.get("exit_reason") is None, "running meta already has an exit reason")
        check(isinstance(running.get("stats"), dict), "running meta stats is not an object")
        # Atomic rename means every repeated read must be complete JSON.
        for _ in range(50):
            snapshot = read_json(session_meta)
            check(snapshot.get("status") in ("running", "finished"),
                  "meta snapshot has an unexpected status")
            check(snapshot.get("schema_version") == "1",
                  "meta snapshot lost schema_version")

        run(
            [
                "ip", "netns", "exec", topology.ns, sys.executable, NET_HELPER,
                "send-udp", "--src", NS_IP, "--dst", HOST_IP,
                "--port", str(UDP_PORT), "--count", "10", "--payload-len", "64",
            ]
        )
        receiver_code = receiver.wait(60)
        check(receiver_code == 0,
              "the peer did not receive all 10 originals:\n{}".format(receiver.log()))
        wait_until(
            lambda: any(
                event.get("event") == "stats"
                and event.get("stats", {}).get("packets") == 10
                for event in read_events(stats, tolerant=True)
            ),
            10,
            "periodic stats event with packets=10",
        )

        code = capture.wait(30)
        log = capture.log()
        check(code == 0, "meta capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None and summary.get("packets") == "10",
              "meta summary is not packets=10:\n{}".format(log))
        meta = assert_final_meta(
            session_meta, 10, "duration", fields["mode"],
            topology.host_if, expected_drops=0, expected_ring_bytes=RING_64,
        )
        events = assert_stats_events(stats, meta, "duration", 10)
        check(events[0]["interface"] == topology.host_if,
              "start event interface is wrong")
        check(events[0]["xdp_mode"] == fields["mode"],
              "start event xdp_mode is wrong")
        check(events[0]["snaplen"] == 9000, "start event snaplen is wrong")
        check(events[0]["filter"] is None, "start event filter is not null")

        mock = run_engine_mock(
            context, session_meta, stats, topology.host_if, fields["mode"],
            "duration", 10,
        )
        assert_clean_interface(topology, "meta-stats")
        return {
            "packets": 10,
            "events": [event["event"] for event in events],
            "engine_mock": mock,
            "mode": fields["mode"],
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_signals(context):
    topology = VethTopology(context, "g1", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()
        results = {}
        for tag, signum in (("sigint", signal.SIGINT), ("sigterm", signal.SIGTERM)):
            output = context.art("signals-{}.pcapng".format(tag))
            stats = context.art("signals-{}.stats.jsonl".format(tag))
            ready = context.art("signals-{}.receiver.ready".format(tag))
            receiver = HelperProcess(
                context,
                [
                    "recv-udp",
                    "--bind", HOST_IP,
                    "--port", str(UDP_PORT),
                    "--count", "5",
                    "--timeout", "60",
                    "--out", context.art("signals-{}.receiver.json".format(tag)),
                    "--ready-file", ready,
                ],
                context.art("signals-{}.receiver.log".format(tag)),
            )
            receiver.wait_ready(ready, 20)
            capture = start_capture(
                context, topology.host_if, output,
                "signals-{}.log".format(tag), duration=30,
                stats_json=stats, stats_interval=1,
            )
            fields = startup_fields(capture, topology.host_if, 9000, RING_64)
            run(
                [
                    "ip", "netns", "exec", topology.ns, sys.executable, NET_HELPER,
                    "send-udp", "--src", NS_IP, "--dst", HOST_IP,
                    "--port", str(UDP_PORT), "--count", "5", "--payload-len", "64",
                ]
            )
            receiver_code = receiver.wait(60)
            check(receiver_code == 0,
                  "{}: the peer did not receive all 5 originals:\n{}".format(
                      tag, receiver.log()))
            wait_for_stats_packets(capture, 5, 15)
            capture.send_signal(signum)
            code = capture.wait(30)
            log = capture.log()
            check(code == 0, "{} capture exited with code {}:\n{}".format(tag, code, log))
            summary = summary_from_log(log)
            check(summary is not None, "{} has no capture_complete:\n{}".format(tag, log))
            check(summary.get("reason") == "signal",
                  "{} reason is {!r}, expected signal:\n{}".format(
                      tag, summary.get("reason"), log))
            check(summary.get("packets") == "5",
                  "{} summary packets is {!r}:\n{}".format(
                      tag, summary.get("packets"), log))
            verify_udp_capture(output, 5)
            tcpdump_open_check(output, 5)
            meta = assert_final_meta(
                meta_path(output), 5, "signal", fields["mode"],
                topology.host_if, expected_drops=0, expected_ring_bytes=RING_64,
            )
            assert_stats_events(stats, meta, "signal", 5)
            assert_file_mode(output, 0o600, "{} pcapng".format(tag))
            assert_clean_interface(topology, tag)
            results[tag] = {
                "signal": signum,
                "exit_code": code,
                "reason": "signal",
                "packets": 5,
            }
            capture = None
            receiver = None
        return results
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_duration(context):
    topology = VethTopology(context, "d1", mtu=1500)
    capture = None
    try:
        topology.create()
        output = context.art("duration.pcapng")
        capture = start_capture(
            context, topology.host_if, output, "duration.log", duration=2
        )
        fields = startup_fields(capture, topology.host_if, 9000, RING_64)
        code = capture.wait(30)
        log = capture.log()
        check(code == 0, "duration capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None, "duration has no capture_complete:\n{}".format(log))
        check(summary.get("reason") == "duration",
              "duration reason is {!r}:\n{}".format(summary.get("reason"), log))
        check(summary.get("packets") == "0",
              "duration wrote {} packets without traffic:\n{}".format(
                  summary.get("packets"), log))
        info = parse_pcapng(output)
        check(len(info["packets"]) == 0, "duration pcapng is not empty")
        meta = assert_final_meta(
            meta_path(output), 0, "duration", fields["mode"],
            topology.host_if, expected_drops=0, expected_ring_bytes=RING_64,
        )
        check(meta["stats"]["duration_seconds"] >= 2,
              "duration_seconds is {}, expected >= 2".format(
                  meta["stats"]["duration_seconds"]))
        tcpdump_open_check(output, 0)
        assert_clean_interface(topology, "duration")
        return {"reason": "duration", "duration_seconds": meta["stats"]["duration_seconds"]}
    finally:
        if capture is not None:
            capture.stop()
        topology.destroy()


def scenario_file_size(context):
    topology = VethTopology(context, "s1", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()
        frame_len = 1000
        payload = b"NSMBSIZE" + bytes(
            (index & 0xFF) for index in range(frame_len - 14 - 8)
        )
        frame = local_ethernet_frame(CUSTOM_ETHERTYPE, payload)
        check(len(frame) == frame_len, "internal error: file-size frame length")
        frame_path = context.art("file-size.frame.bin")
        write_bytes(frame_path, frame)
        output = context.art("file-size.pcapng")
        ready = context.art("file-size.receiver.ready")
        receiver = HelperProcess(
            context,
            [
                "recv-raw",
                "--iface", topology.host_if,
                "--ethertype", hex(CUSTOM_ETHERTYPE),
                "--count", "300",
                "--timeout", "60",
                "--out", context.art("file-size.receiver.json"),
                "--ready-file", ready,
            ],
            context.art("file-size.receiver.log"),
        )
        receiver.wait_ready(ready, 20)
        capture = start_capture(
            context, topology.host_if, output, "file-size.log",
            duration=30, max_file_size="64KB",
        )
        fields = startup_fields(capture, topology.host_if, 9000, RING_64)
        send_raw_burst(context, topology, frame_path, 300)
        receiver_code = receiver.wait(60)
        check(receiver_code == 0,
              "file-size: the peer did not receive all 300 originals:\n{}".format(
                  receiver.log()))
        code = capture.wait(30)
        log = capture.log()
        check(code == 0, "file-size capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None, "file-size has no capture_complete:\n{}".format(log))
        check(summary.get("reason") == "file_size",
              "file-size reason is {!r}:\n{}".format(summary.get("reason"), log))
        packets = int(summary.get("packets", "-1"))
        check(0 < packets < 300,
              "file-size captured {} packets, expected between 1 and 299".format(packets))
        size = os.path.getsize(output)
        check(size <= 64 * 1024,
              "file-size pcapng is {} bytes, above the 64 KiB limit".format(size))
        info = parse_pcapng(output)
        check(len(info["packets"]) == packets,
              "file-size pcapng contains {} packets, summary says {}".format(
                  len(info["packets"]), packets))
        for packet in info["packets"]:
            check(packet["data"] == frame, "file-size record differs from the sent frame")
        tcpdump_open_check(output, packets)
        meta = assert_final_meta(
            meta_path(output), packets, "file_size", fields["mode"],
            topology.host_if, expected_drops=0, expected_ring_bytes=RING_64,
        )
        check(meta["stats"]["bytes"] <= 64 * 1024,
              "meta stats.bytes exceeds the file limit")
        assert_clean_interface(topology, "file-size")
        return {
            "sent": 300,
            "captured": packets,
            "file_bytes": size,
            "limit_bytes": 64 * 1024,
            "reason": "file_size",
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_ring_sizes(context):
    topology = VethTopology(context, "r1", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()

        # D-011: the ring buffer is capped at 128 MiB. 256MB must be rejected as
        # a usage error (exit 2) before any XDP work, with no capture files.
        rejected_output = context.art("ring-256mb.pcapng")
        rejected = subprocess.run(
            [
                context.probe,
                "capture",
                "--iface", topology.host_if,
                "--output", rejected_output,
                "--ring-buffer", "256MB",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        rejected_combined = rejected.stdout + rejected.stderr
        check(rejected.returncode == 2,
              "256MB ring buffer exited {} (expected 2):\n{}".format(
                  rejected.returncode, rejected_combined))
        check("64MB" in rejected_combined and "128MB" in rejected_combined,
              "256MB rejection does not name the 64MB default/128MB maximum:\n{}".format(
                  rejected_combined))
        check("maximum" in rejected_combined,
              "256MB rejection does not explain the maximum:\n{}".format(
                  rejected_combined))
        assert_no_output_files(rejected_output, "ring 256MB rejection")

        results = []
        for label, ring_bytes in (("64MB", RING_64), ("128MB", RING_128)):
            output = context.art("ring-{}.pcapng".format(label))
            payload = b"NSMBRING" + bytes(index & 0xFF for index in range(128))
            frame = local_ethernet_frame(CUSTOM_ETHERTYPE, payload)
            frame_path = context.art("ring-{}.frame.bin".format(label))
            write_bytes(frame_path, frame)
            ready = context.art("ring-{}.receiver.ready".format(label))
            receiver = HelperProcess(
                context,
                [
                    "recv-raw",
                    "--iface", topology.host_if,
                    "--ethertype", hex(CUSTOM_ETHERTYPE),
                    "--count", "1",
                    "--timeout", "60",
                    "--out", context.art("ring-{}.receiver.json".format(label)),
                    "--ready-file", ready,
                ],
                context.art("ring-{}.receiver.log".format(label)),
            )
            receiver.wait_ready(ready, 20)
            capture = start_capture(
                context, topology.host_if, output,
                "ring-{}.log".format(label), duration=3, ring_buffer=label,
            )
            fields = startup_fields(
                capture, topology.host_if, 9000, ring_bytes,
                expected_engine_count=0,
                expected_ring_budget_bytes=ring_bytes,
            )
            check(int(fields["memory_limit_bytes"]) == default_memory_limit_bytes(),
                  "ring {}: startup memory_limit_bytes is {!r}, expected the "
                  "default 25% of MemTotal {}".format(
                      label, fields["memory_limit_bytes"],
                      default_memory_limit_bytes()))
            # Measure RSS about one second after startup, once the ring is
            # mapped and the capture loop is running. The configured limit is
            # resolved from MemTotal (25% by default); the 128 MB ring must
            # stay below that real limit rather than by construction.
            time.sleep(1.0)
            rss_mib = process_rss_mib(capture.pid)
            memory_limit_mib = int(fields["memory_limit_bytes"]) // MIB
            check(rss_mib is not None,
                  "ring {}: VmRSS is unavailable for pid {}".format(
                      label, capture.pid))
            check(rss_mib < memory_limit_mib,
                  "ring {}: startup RSS {:.1f} MiB exceeds the {} MiB "
                  "configured hard limit".format(
                      label, rss_mib, memory_limit_mib))
            send_raw_in_namespace(context, topology, frame_path)
            receiver_code = receiver.wait(60)
            check(receiver_code == 0,
                  "ring {}: the frame did not reach the peer:\n{}".format(
                      label, receiver.log()))
            code = capture.wait(30)
            log = capture.log()
            check(code == 0, "ring {} capture exited with code {}:\n{}".format(
                label, code, log))
            summary = summary_from_log(log)
            check(summary is not None and summary.get("packets") == "1",
                  "ring {} summary is not packets=1:\n{}".format(label, log))
            info = parse_pcapng(output)
            check(info["interfaces"][0]["snaplen"] == 9000,
                  "ring {} IDB snaplen is wrong".format(label))
            check(len(info["packets"]) == 1,
                  "ring {} pcapng has {} packets".format(label, len(info["packets"])))
            meta = assert_final_meta(
                meta_path(output), 1, "duration", fields["mode"],
                topology.host_if, expected_drops=0,
                expected_ring_bytes=ring_bytes,
            )
            check(meta["ring_buffer_bytes"] == ring_bytes,
                  "ring {} meta reports {}".format(label, meta["ring_buffer_bytes"]))
            assert_file_mode(output, 0o600, "ring {} pcapng".format(label))
            assert_clean_interface(topology, "ring {}".format(label))
            results.append({
                "ring": label,
                "bytes": ring_bytes,
                "startup_rss_mib": rss_mib,
                "memory_limit_mib": memory_limit_mib,
                "memory_limit_source": fields["memory_limit_source"],
            })
            capture = None
            receiver = None
        return {"cases": results, "rejected_ring_256mb_exit": rejected.returncode}
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_ring_overflow(context):
    topology = VethTopology(context, "o1", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()
        sent_count = 1100
        payload = b"NSMBOVFL" + bytes(index & 0xFF for index in range(9000 - 14 - 8))
        frame = local_ethernet_frame(CUSTOM_ETHERTYPE, payload)
        check(len(frame) == 9000, "internal error: overflow frame is {} bytes".format(len(frame)))
        frame_path = context.art("ring-overflow.frame.bin")
        write_bytes(frame_path, frame)
        output = context.art("ring-overflow.pcapng")
        ready = context.art("ring-overflow.receiver.ready")
        receiver = HelperProcess(
            context,
            [
                "recv-raw",
                "--iface", topology.host_if,
                "--ethertype", hex(CUSTOM_ETHERTYPE),
                "--count", str(sent_count),
                "--timeout", "90",
                "--out", context.art("ring-overflow.receiver.json"),
                "--ready-file", ready,
            ],
            context.art("ring-overflow.receiver.log"),
        )
        receiver.wait_ready(ready, 20)
        capture = start_capture(
            context, topology.host_if, output, "ring-overflow.log",
            duration=60, ring_buffer="64MB",
        )
        fields = startup_fields(capture, topology.host_if, 9000, RING_64)
        capture.send_signal(signal.SIGSTOP)
        wait_process_state(capture.pid, "T", 10, "capture to stop for overflow")
        send_raw_burst(context, topology, frame_path, sent_count)
        receiver_code = receiver.wait(90)
        check(receiver_code == 0,
              "ring-overflow: the peer did not receive all {} originals:\n{}".format(
                  sent_count, receiver.log()))
        capture.send_signal(signal.SIGCONT)
        wait_until(
            lambda: process_state(capture.pid) != "T",
            10,
            "capture to resume after overflow",
        )
        capture.send_signal(signal.SIGINT)
        code = capture.wait(90)
        log = capture.log()
        check(code == 0, "ring-overflow capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None, "ring-overflow has no capture_complete:\n{}".format(log))
        check(summary.get("reason") == "signal",
              "ring-overflow reason is {!r}:\n{}".format(summary.get("reason"), log))
        check(summary.get("user_drops") == "0",
              "ring-overflow user_drops is {!r}:\n{}".format(
                  summary.get("user_drops"), log))
        kernel_drops = int(summary.get("kernel_drops", "-1"))
        captured = int(summary.get("packets", "-1"))
        check(kernel_drops > 0,
              "ring-overflow kernel_drops is {}, expected > 0:\n{}".format(
                  kernel_drops, log))
        check(captured + kernel_drops == sent_count,
              "ring-overflow captured {} + drops {} != sent {}:\n{}".format(
                  captured, kernel_drops, sent_count, log))
        check(summary.get("drops") == str(kernel_drops),
              "ring-overflow summary drops is {!r}, kernel_drops is {}:\n{}".format(
                  summary.get("drops"), kernel_drops, log))
        info = parse_pcapng(output)
        check(len(info["packets"]) == captured,
              "ring-overflow pcapng contains {} packets, summary says {}".format(
                  len(info["packets"]), captured))
        for packet in info["packets"]:
            check(packet["data"] == frame,
                  "ring-overflow record differs from the sent frame")
        tcpdump_open_check(output, captured)
        meta = assert_final_meta(
            meta_path(output), captured, "signal", fields["mode"],
            topology.host_if, expected_drops=kernel_drops,
            expected_ring_bytes=RING_64,
        )
        check(meta["stats"]["drops"] == kernel_drops,
              "meta drops do not match the summary")
        assert_clean_interface(topology, "ring-overflow")
        return {
            "sent": sent_count,
            "captured": captured,
            "kernel_drops": kernel_drops,
            "accounting": "captured + drops == sent",
            "reason": "signal",
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_attach_failure(context):
    topology = VethTopology(context, "a1", mtu=1500)
    first = None
    second = None
    try:
        topology.create()
        output1 = context.art("attach-first.pcapng")
        output2 = context.art("attach-second.pcapng")
        first = start_capture(
            context, topology.host_if, output1, "attach-first.log", duration=30
        )
        fields = startup_fields(first, topology.host_if, 9000, RING_64)

        second = start_capture(
            context, topology.host_if, output2, "attach-second.log", duration=5
        )
        second_code = second.wait(30)
        second_log = second.log()
        check(second_code == 4,
              "second attach exited {}, expected 4:\n{}".format(
                  second_code, second_log))
        check("already attached" in second_log,
              "second attach did not explain the existing XDP program:\n{}".format(
                  second_log))
        check("ip link set dev" in second_log and "xdp off" in second_log,
              "second attach did not print the documented detach hint:\n{}".format(
                  second_log))
        assert_no_output_files(output2, "second attach")
        second = None

        first.send_signal(signal.SIGTERM)
        code = first.wait(30)
        log = first.log()
        check(code == 0, "first capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None and summary.get("reason") == "signal",
              "first capture summary is not reason=signal:\n{}".format(log))
        info = parse_pcapng(output1)
        check(len(info["packets"]) == 0, "first capture pcapng is not empty")
        meta = assert_final_meta(
            meta_path(output1), 0, "signal", fields["mode"],
            topology.host_if, expected_drops=0, expected_ring_bytes=RING_64,
        )
        assert_clean_interface(topology, "attach-failure")
        first = None
        return {
            "second_exit": second_code,
            "second_hint": "ip link set dev ... xdp off",
            "first_exit": code,
            "first_reason": meta["exit_reason"],
        }
    finally:
        if first is not None:
            first.stop()
        if second is not None:
            second.stop()
        topology.destroy()


def scenario_disk_reserve(context):
    topology = VethTopology(context, "z1", mtu=1500)
    capture = None
    receiver = None
    mount_dir = tempfile.mkdtemp(prefix="nsmbit-tmpfs-", dir="/tmp")
    mounted = False
    try:
        topology.create()
        run(["mount", "-t", "tmpfs", "-o", "size=16m", "tmpfs", mount_dir])
        mounted = True
        os.chmod(mount_dir, 0o700)

        # 1) Default reserve (max(20 GiB, 10%)) is larger than a 16 MiB tmpfs:
        #    the program must refuse to start with exit 5 and no half files.
        default_output = os.path.join(mount_dir, "default.pcapng")
        result = run(
            [
                context.probe, "capture",
                "--iface", topology.host_if,
                "--output", default_output,
                "--duration", "2",
            ],
            check=False,
        )
        check(result.returncode == 5,
              "default reserve start exited {}, expected 5:\n{}".format(
                  result.returncode, result.stdout))
        combined = result.stdout.lower()
        check("free" in combined or "reserve" in combined or "20 gib" in combined,
              "default reserve error does not explain the free-space requirement:\n{}".format(
                  result.stdout))
        assert_no_output_files(default_output, "default reserve")

        # 2) A small explicit reserve below free space starts normally.
        small_output = os.path.join(mount_dir, "small.pcapng")
        capture = start_capture(
            context, topology.host_if, small_output, "disk-small.log",
            duration=2, reserve_size="4m",
        )
        small_fields = startup_fields(
            capture, topology.host_if, 9000, RING_64
        )
        capture.send_signal(signal.SIGTERM)
        code = capture.wait(30)
        small_log = capture.log()
        check(code == 0, "small-reserve capture exited {}:\n{}".format(code, small_log))
        small_meta = assert_final_meta(
            meta_path(small_output), 0, "signal", small_fields["mode"],
            topology.host_if, expected_drops=0, expected_ring_bytes=RING_64,
        )
        copy_private(small_output, context.art("disk-small.pcapng"))
        copy_private(meta_path(small_output), context.art("disk-small.meta.json"))
        assert_clean_interface(topology, "disk-small")
        capture = None

        # 3) Crossing a 6 MiB reserve during capture stops safely with
        #    exit_reason=disk_full and keeps the captured data readable.
        running_output = os.path.join(mount_dir, "running.pcapng")
        stats = os.path.join(mount_dir, "running.stats.jsonl")
        frame_len = 1000
        payload = b"NSMBDISK" + bytes(
            (index & 0xFF) for index in range(frame_len - 14 - 8)
        )
        frame = local_ethernet_frame(CUSTOM_ETHERTYPE, payload)
        frame_path = context.art("disk-reserve.frame.bin")
        write_bytes(frame_path, frame)
        ready = context.art("disk-reserve.receiver.ready")
        receiver = HelperProcess(
            context,
            [
                "recv-raw",
                "--iface", topology.host_if,
                "--ethertype", hex(CUSTOM_ETHERTYPE),
                "--count", "100",
                "--timeout", "60",
                "--out", context.art("disk-reserve.receiver.json"),
                "--ready-file", ready,
            ],
            context.art("disk-reserve.receiver.log"),
        )
        receiver.wait_ready(ready, 20)
        capture = start_capture(
            context, topology.host_if, running_output, "disk-running.log",
            duration=30, reserve_size="6m", stats_json=stats,
            stats_interval=1,
        )
        running_fields = startup_fields(
            capture, topology.host_if, 9000, RING_64
        )
        send_raw_burst(context, topology, frame_path, 100)
        receiver_code = receiver.wait(60)
        check(receiver_code == 0,
              "disk-reserve: the peer did not receive all 100 originals:\n{}".format(
                  receiver.log()))
        wait_for_stats_progress(
            capture,
            lambda fields: fields.get("packets") == "100",
            15,
            "disk-reserve capture to write 100 packets",
        )
        space = os.statvfs(mount_dir)
        free = space.f_bavail * space.f_frsize
        reserve = 6 * 1024 * 1024
        if free >= reserve:
            target_free = 4 * 1024 * 1024
            filler_size = max(0, free - target_free)
            filler_path = os.path.join(mount_dir, "filler.bin")
            with open(filler_path, "wb") as filler:
                chunk = b"\0" * (1024 * 1024)
                remaining = filler_size
                while remaining > 0:
                    written = filler.write(chunk[: min(len(chunk), remaining)])
                    if written <= 0:
                        raise Failure("disk-reserve filler write made no progress")
                    remaining -= written
                filler.flush()
                os.fsync(filler.fileno())
        space_after = os.statvfs(mount_dir)
        free_after = space_after.f_bavail * space_after.f_frsize
        check(free_after < reserve,
              "disk-reserve filler left {} bytes free, reserve is {}; the "
              "capture would never cross the line".format(free_after, reserve))
        code = capture.wait(30)
        running_log = capture.log()
        check(code == 5, "disk-reserve running capture exited {}:\n{}".format(
            code, running_log))
        summary = summary_from_log(running_log)
        check(summary is not None, "disk-reserve has no capture_complete:\n{}".format(
            running_log))
        check(summary.get("reason") == "disk_full",
              "disk-reserve reason is {!r}, expected disk_full:\n{}".format(
                  summary.get("reason"), running_log))
        packets = int(summary.get("packets", "-1"))
        check(packets > 0, "disk-reserve captured no packets before stopping")
        info = parse_pcapng(running_output)
        check(len(info["packets"]) == packets,
              "disk-reserve pcapng has {} packets, summary says {}".format(
                  len(info["packets"]), packets))
        meta = assert_final_meta(
            meta_path(running_output), packets, "disk_full",
            running_fields["mode"], topology.host_if, expected_drops=0,
        )
        copy_private(running_output, context.art("disk-running.pcapng"))
        copy_private(meta_path(running_output), context.art("disk-running.meta.json"))
        copy_private(stats, context.art("disk-running.stats.jsonl"))
        assert_clean_interface(topology, "disk-reserve")
        capture = None
        receiver = None
        return {
            "default_reserve_exit": result.returncode,
            "small_reserve_exit": 0,
            "running_stop_exit": code,
            "running_reason": meta["exit_reason"],
            "captured_before_stop": packets,
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()
        if mounted:
            run_quiet(["umount", mount_dir])
        shutil.rmtree(mount_dir, ignore_errors=True)


RSS_BYTES = 600 * 1024 * 1024


def scenario_rss_guard(context):
    check(context.rss_preload is not None,
          "rss-guard requires --rss-preload (built from tests/e2e/rss_pressure.c)")
    check(os.path.isfile(context.rss_preload),
          "rss preload library is missing: {}".format(context.rss_preload))
    topology = VethTopology(context, "q1", mtu=1500)
    capture = None
    try:
        topology.create()
        output = context.art("rss.pcapng")
        stats = context.art("rss.stats.jsonl")
        config_path = context.art("rss.toml")
        # D-072: the hard limit is configurable. Configure 512 MiB explicitly
        # so the 600 MiB pressure fixture crosses the real guard, and keep a
        # stats journal to prove pcapng/meta/stats all finalise on the stop.
        config_text = (
            "iface = {}\n"
            "output = {}\n"
            "duration = 30\n"
            "snaplen = 9000\n"
            "reserve_size = \"0\"\n"
            "stats = true\n"
            "stats_path = {}\n"
            "memory_limit_mib = {}\n"
        ).format(
            json.dumps(topology.host_if), json.dumps(output),
            json.dumps(stats), MEMORY_LIMIT_MIB,
        )
        write_bytes(config_path, config_text.encode("utf-8"))
        env = os.environ.copy()
        env["LD_PRELOAD"] = context.rss_preload
        env["NSMBIT_RSS_PRESSURE"] = "1"
        capture = CaptureProcess(
            context, ["--config", config_path],
            context.art("rss.log"), env=env,
        )
        fields = startup_fields(
            capture, topology.host_if, 9000, RING_64,
            expected_memory_limit_bytes=MEMORY_LIMIT_MIB * MIB,
            expected_engine_count=0,
            expected_ring_budget_bytes=RING_64,
        )
        code = capture.wait(30)
        log = capture.log()
        check(code == 5, "rss-guard capture exited {}, expected 5:\n{}".format(code, log))
        lowered = log.lower()
        check("resident memory" in lowered,
              "rss-guard did not report resident memory:\n{}".format(log))
        check("configured hard limit" in lowered,
              "rss-guard did not name the configured hard limit:\n{}".format(
                  log))
        check("512.0 MiB" in log and "memory_limit_mib" in log,
              "rss-guard did not report the configured 512 MiB limit and its "
              "source:\n{}".format(log))
        check("resource_limit" in lowered,
              "rss-guard did not name the resource_limit outcome:\n{}".format(
                  log))
        meta = assert_final_meta(
            meta_path(output), 0, "resource_limit", fields["mode"],
            topology.host_if, expected_ring_bytes=RING_64,
            expect_error=False,
        )
        check(meta["exit_reason"] == "resource_limit",
              "rss-guard meta exit_reason is {!r}, expected "
              "resource_limit".format(meta.get("exit_reason")))
        check(meta.get("error") is None,
              "rss-guard clean resource stop carries error {!r}".format(
                  meta.get("error")))
        info = parse_pcapng(output)
        check(info["has_shb"],
              "rss-guard pcapng is not finalised after the safe stop")
        events = assert_stats_events(
            stats, meta, "resource_limit", 0, require_stats_event=False,
            expect_error=False)
        check(events[-1].get("exit_reason") == "resource_limit",
              "rss-guard stats stop exit_reason is {!r}".format(
                  events[-1].get("exit_reason")))
        assert_clean_interface(topology, "rss-guard")
        check(RSS_BYTES > MEMORY_LIMIT_MIB * MIB,
              "internal error: RSS fixture is too small")
        return {
            "exit": code,
            "exit_reason": meta["exit_reason"],
            "memory_limit_mib": MEMORY_LIMIT_MIB,
            "memory_limit_source": fields["memory_limit_source"],
            "fixture_rss_mib": RSS_BYTES // (1024 * 1024),
            "stats_finalised": True,
            "message_matched": True,
        }
    finally:
        if capture is not None:
            capture.stop()
        topology.destroy()


def scenario_throughput(context):
    topology = VethTopology(context, "t1", mtu=1500)
    receiver = None
    capture = None
    try:
        topology.create()
        sent = 10000
        payload_len = 256
        output = context.art("throughput.pcapng")
        stats = context.art("throughput.stats.jsonl")
        ready = context.art("throughput.receiver.ready")
        receiver = HelperProcess(
            context,
            [
                "recv-udp",
                "--bind", HOST_IP,
                "--port", str(UDP_PORT),
                "--count", str(sent),
                "--timeout", "120",
                "--out", context.art("throughput.receiver.json"),
                "--ready-file", ready,
            ],
            context.art("throughput.receiver.log"),
        )
        receiver.wait_ready(ready, 20)
        capture = start_capture(
            context, topology.host_if, output, "throughput.log",
            duration=20, stats_json=stats, stats_interval=1,
        )
        fields = startup_fields(capture, topology.host_if, 9000, RING_64)
        send_started = time.monotonic()
        run(
            [
                "ip", "netns", "exec", topology.ns, sys.executable, NET_HELPER,
                "send-udp", "--src", NS_IP, "--dst", HOST_IP,
                "--port", str(UDP_PORT), "--count", str(sent),
                "--payload-len", str(payload_len),
            ]
        )
        send_seconds = time.monotonic() - send_started
        receiver_code = receiver.wait(120)
        check(receiver_code == 0,
              "throughput: the peer did not receive all originals:\n{}".format(
                  receiver.log()))

        def all_submitted():
            for line in capture.log().splitlines():
                if not line.startswith("stats "):
                    continue
                fields_line = parse_fields(line)
                captured = int(fields_line.get("packets", "0"))
                drops = int(fields_line.get("drops", "0"))
                if captured + drops >= sent:
                    return True
            return False

        wait_until(all_submitted, 20, "all throughput packets accounted for")
        capture.send_signal(signal.SIGTERM)
        code = capture.wait(30)
        log = capture.log()
        check(code == 0, "throughput capture exited with code {}:\n{}".format(code, log))
        summary = summary_from_log(log)
        check(summary is not None, "throughput has no capture_complete:\n{}".format(log))
        check(summary.get("reason") == "signal",
              "throughput reason is {!r}:\n{}".format(summary.get("reason"), log))
        captured = int(summary.get("packets", "-1"))
        drops = int(summary.get("drops", "-1"))
        kernel_drops = int(summary.get("kernel_drops", "-1"))
        user_drops = int(summary.get("user_drops", "-1"))
        check(captured + drops == sent,
              "throughput captured {} + drops {} != sent {}:\n{}".format(
                  captured, drops, sent, log))
        meta = assert_final_meta(
            meta_path(output), captured, "signal", fields["mode"],
            topology.host_if, expected_drops=kernel_drops + user_drops,
        )
        assert_stats_events(stats, meta, "signal", captured)
        pps = sent / max(send_seconds, 1e-9)
        frame_bytes = 14 + 20 + 8 + payload_len
        record = {
            "label": "functional veth record only",
            "note": (
                "GitHub-hosted runner veth, not a real NIC and not a 1G link; "
                "this is a functional throughput record with no pass threshold "
                "and it is not a performance gate (D-007)"
            ),
            "os_label": context.os_label,
            "mode": fields["mode"],
            "sent": sent,
            "peer_received": sent,
            "captured": captured,
            "drops": drops,
            "kernel_drops": kernel_drops,
            "user_drops": user_drops,
            "send_seconds": send_seconds,
            "send_pps": pps,
            "send_frame_bytes": frame_bytes,
            "send_bytes_per_second": pps * frame_bytes,
            "capture_packets": meta["stats"]["packets"],
            "capture_bytes": meta["stats"]["bytes"],
            "capture_duration_seconds": meta["stats"]["duration_seconds"],
            "pcapng": output,
        }
        write_json(context.art("throughput.json"), record)
        assert_clean_interface(topology, "throughput")
        return record
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


def scenario_shutdown_failures(context):
    """P2 regression: setup/journal/finalisation failures are never hidden.

    Covers the three audit P2 findings on PR #6:
      P2-1  a failed `StatsJournal::create()`/`start()` after the running meta
            was published must leave a terminal meta (or none), never running;
      P2-2  a failed `journal.stop()` is a write failure: exit 5, not exit 0
            with a missing stop event; the final `.meta.json` must report
            `exit_reason: "error"` with the write error instead of keeping the
            stop reason (`signal`, issue #9 P3-1);
      P2-3  a failed `PcapNgWriter::finish()` keeps the `.partial` pcapng with
            the captured data and names it in the error, exit 5 for I/O.

    Write failures are injected with real kernel/filesystem errors (symlink,
    directory, ENOSPC on a tmpfs, RLIMIT_FSIZE for stop, a directory blocking
    the rename), not by mocking the process under test. The journal `stop`
    case freezes the process, lowers its file-size limit just below the current
    stats size, then resumes it with SIGTERM pending, so journal.stop() is the
    first write attempted after the limit and fails with EFBIG.
    """
    topology = VethTopology(context, "s1", mtu=1500)
    capture = None
    mount_dir = None
    results = {}
    try:
        topology.create()

        def no_half_files(output, label):
            check(not os.path.exists(output),
                  "{}: a failed start must not publish the final pcapng {}".format(
                      label, output))
            partials = glob.glob(output + ".partial.*")
            check(not partials,
                  "{}: a failed start left partial pcapng files {}".format(
                      label, partials))

        # ---------------------------------------------------------------
        # P2-1a: StatsJournal::create() fails on an O_NOFOLLOW symlink.
        # ---------------------------------------------------------------
        create_output = context.art("journal-create-fail.pcapng")
        create_stats = context.art("journal-create-fail.stats.jsonl")
        create_target = context.art("journal-create-fail.target")
        write_bytes(create_target, b"do-not-follow-or-truncate\n")
        if os.path.lexists(create_stats):
            os.unlink(create_stats)
        os.symlink(create_target, create_stats)
        result = run(
            [context.probe, "capture"]
            + capture_arguments(
                topology.host_if, create_output, 2, stats_json=create_stats,
            ),
            check=False,
        )
        save_text(context.art("journal-create-fail.log"), result.stdout)
        check(result.returncode == 5,
              "journal create failure exited {}, expected 5:\n{}".format(
                  result.returncode, result.stdout))
        check("cannot create stats event file" in result.stdout,
              "journal create failure does not name the stats file:\n{}".format(
                  result.stdout))
        assert_terminal_abort_meta(
            meta_path(create_output), "cannot create stats event file",
            "journal-create-fail", topology.host_if,
        )
        no_half_files(create_output, "journal-create-fail")
        check(os.path.islink(create_stats),
              "O_NOFOLLOW must not replace the symlink {}".format(create_stats))
        check(read_text(create_target) == "do-not-follow-or-truncate\n",
              "the symlink target was truncated by the stats writer")
        assert_clean_interface(topology, "journal-create-fail")
        results["journal_create_symlink_exit"] = result.returncode

        # ---------------------------------------------------------------
        # P2-1b: StatsJournal::create() fails on a directory path (EISDIR).
        # ---------------------------------------------------------------
        dir_output = context.art("journal-create-dir.pcapng")
        dir_stats = context.art("journal-create-dir.stats.jsonl")
        if os.path.isdir(dir_stats):
            shutil.rmtree(dir_stats)
        os.makedirs(dir_stats, 0o700)
        result = run(
            [context.probe, "capture"]
            + capture_arguments(
                topology.host_if, dir_output, 2, stats_json=dir_stats,
            ),
            check=False,
        )
        save_text(context.art("journal-create-dir.log"), result.stdout)
        check(result.returncode == 5,
              "journal create (directory) failure exited {}, expected 5:\n{}".format(
                  result.returncode, result.stdout))
        check("cannot create stats event file" in result.stdout,
              "journal create (directory) failure does not name the stats file:\n{}".format(
                  result.stdout))
        assert_terminal_abort_meta(
            meta_path(dir_output), "cannot create stats event file",
            "journal-create-dir", topology.host_if,
        )
        no_half_files(dir_output, "journal-create-dir")
        check(os.path.isdir(dir_stats),
              "the stats path directory must be left in place: {}".format(dir_stats))
        assert_clean_interface(topology, "journal-create-dir")
        results["journal_create_directory_exit"] = result.returncode

        # ---------------------------------------------------------------
        # P2-1c: journal.start() fails (ENOSPC on a full tmpfs). The stats
        # file is pre-created so create() succeeds and only start() fails.
        # ---------------------------------------------------------------
        mount_dir = mount_tmpfs("1m")
        start_stats = os.path.join(mount_dir, "stats.jsonl")
        descriptor = os.open(
            start_stats, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600,
        )
        os.close(descriptor)
        fill_filesystem(mount_dir, "journal-start-fail")
        start_output = context.art("journal-start-fail.pcapng")
        result = run(
            [context.probe, "capture"]
            + capture_arguments(
                topology.host_if, start_output, 2, stats_json=start_stats,
            ),
            check=False,
        )
        save_text(context.art("journal-start-fail.log"), result.stdout)
        check(result.returncode == 5,
              "journal start failure exited {}, expected 5:\n{}".format(
                  result.returncode, result.stdout))
        check("cannot append to stats event file" in result.stdout,
              "journal start failure does not name the stats file:\n{}".format(
                  result.stdout))
        check("No space left on device" in result.stdout,
              "journal start failure did not come from the full tmpfs:\n{}".format(
                  result.stdout))
        assert_terminal_abort_meta(
            meta_path(start_output), "cannot append to stats event file",
            "journal-start-fail", topology.host_if,
        )
        no_half_files(start_output, "journal-start-fail")
        check(not os.path.exists(start_output + ".stats.jsonl"),
              "journal start failure left the default stats file behind")
        check(not os.path.exists(start_stats),
              "journal start failure left the custom stats file behind: {}".format(
                  start_stats))
        assert_clean_interface(topology, "journal-start-fail")
        results["journal_start_fail_exit"] = result.returncode
        unmount_tmpfs(mount_dir)
        mount_dir = None

        # ---------------------------------------------------------------
        # P2-2: journal.stop() fails after a successful start. The capture
        # must exit 5, not 0-without-stop. While the process is stopped its
        # file-size limit is lowered just below the current stats size; SIGTERM
        # is pending before SIGCONT, and the capture loop checks stop_requested
        # before the stats interval, so `stop` is the first write attempted
        # after the limit and fails with EFBIG. stdout/stderr are a device and
        # a pipe, so only the data files are subject to the limit.
        # ---------------------------------------------------------------
        stop_stats = context.art("journal-stop-fail.stats.jsonl")
        stop_output = context.art("journal-stop-fail.pcapng")

        def ignore_sigxfsz():
            # subprocess restores SIGXFSZ to SIG_DFL in the child before this
            # hook runs; ignoring it turns the limit overrun into the EFBIG
            # write error the product must report as a failed journal write.
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)

        stop_process = subprocess.Popen(
            [context.probe, "capture"]
            + capture_arguments(
                topology.host_if, stop_output, 120,
                stats_json=stop_stats, stats_interval=1,
            ),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            preexec_fn=ignore_sigxfsz,
        )
        try:
            def journal_progress():
                if not os.path.exists(stop_stats):
                    return False
                try:
                    if os.path.getsize(stop_stats) < 2048:
                        return False
                except OSError:
                    return False
                events = read_events(stop_stats, tolerant=True)
                return bool(events) and events[0].get("event") == "start"

            wait_until(journal_progress, 60, "stats journal to grow past 2 KiB")
            stop_process.send_signal(signal.SIGSTOP)
            wait_process_state(
                stop_process.pid, "T", 15,
                "journal-stop-fail capture to stop for the injection",
            )
            limit = os.path.getsize(stop_stats) - 1
            check(limit > 0, "the stats file is too small for the limit injection")
            _, hard = resource.prlimit(stop_process.pid, resource.RLIMIT_FSIZE)
            check(hard == resource.RLIM_INFINITY or hard >= limit,
                  "RLIMIT_FSIZE hard limit {} is below the injection size {}".format(
                      hard, limit))
            resource.prlimit(stop_process.pid, resource.RLIMIT_FSIZE, (limit, hard))
            stop_process.send_signal(signal.SIGTERM)
            stop_process.send_signal(signal.SIGCONT)
            try:
                stop_code = stop_process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                stop_process.kill()
                stop_process.wait()
                raise Failure(
                    "journal stop failure capture did not exit within 30s")
            stop_stderr = stop_process.stderr.read()
        finally:
            if stop_process.poll() is None:
                stop_process.kill()
                stop_process.wait()
            if stop_process.stderr is not None and not stop_process.stderr.closed:
                stop_process.stderr.close()
        check(stop_code == 5,
              "journal stop failure exited {}, expected 5; stderr:\n{}".format(
                  stop_code, stop_stderr))
        check("cannot append to stats event file" in stop_stderr,
              "journal stop failure does not report the failed write:\n{}".format(
                  stop_stderr))
        check("File too large" in stop_stderr,
              "journal stop failure did not come from the RLIMIT_FSIZE "
              "injection:\n{}".format(stop_stderr))
        stop_events = read_events(stop_stats, tolerant=True)
        check(stop_events and stop_events[0].get("event") == "start",
              "journal stop failure lost the start event: {}".format(stop_events))
        check(not any(event.get("event") == "stop" for event in stop_events),
              "a stop event exists even though journal.stop() reported failure: "
              "{}".format(stop_events))
        stop_meta = assert_terminal_meta(
            meta_path(stop_output), "journal-stop-fail",
        )
        # Issue #9 P3-1: the final meta is written after journal.stop, so a
        # failed stop must not leave the pre-stop reason (`signal`) behind.
        check(stop_meta.get("exit_reason") == "error",
              "journal stop failure meta exit_reason is {!r}, expected error "
              "(a failed journal.stop must not be reported as signal)".format(
                  stop_meta.get("exit_reason")))
        stop_error = stop_meta.get("error") or ""
        check("cannot append to stats event file" in stop_error,
              "journal stop failure meta error does not name the failed write: "
              "{!r}".format(stop_error))
        check(stop_meta.get("xdp_mode") in ("native", "generic"),
              "journal stop failure meta xdp_mode is {!r}".format(
                  stop_meta.get("xdp_mode")))
        check(stop_meta.get("interface") == topology.host_if,
              "journal stop failure meta interface is {!r}, expected {!r}".format(
                  stop_meta.get("interface"), topology.host_if))
        check(stop_meta.get("files", {}).get("stats_jsonl") == stop_stats,
              "journal stop failure meta stats_jsonl is {!r}".format(
                  stop_meta.get("files", {}).get("stats_jsonl")))
        check(os.path.isfile(stop_output),
              "the pcapng was not published even though only the journal "
              "shutdown write failed")
        stop_info = parse_pcapng(stop_output)
        check(len(stop_info["packets"]) == 0,
              "journal stop failure pcapng has {} unexpected packets".format(
                  len(stop_info["packets"])))
        assert_file_mode(stop_output, 0o600, "journal-stop-fail pcapng")
        assert_clean_interface(topology, "journal-stop-fail")
        results["journal_stop_fail_exit"] = stop_code
        results["journal_stop_fail_meta_exit_reason"] = stop_meta.get("exit_reason")

        # ---------------------------------------------------------------
        # P2-3: PcapNgWriter::finish() fails because the final path becomes a
        # directory. The captured data must survive in the .partial file and
        # the error must name it; the exit code stays 5 (I/O).
        # ---------------------------------------------------------------
        finish_output = context.art("pcapng-finish-fail.pcapng")
        capture = start_capture(
            context, topology.host_if, finish_output, "pcapng-finish-fail.log",
            duration=30, stats_interval=1,
        )
        finish_fields = startup_fields(
            capture, topology.host_if, 9000, RING_64,
        )
        os.makedirs(finish_output, 0o700)
        run(
            [
                "ip", "netns", "exec", topology.ns, sys.executable, NET_HELPER,
                "send-udp", "--src", NS_IP, "--dst", HOST_IP,
                "--port", str(UDP_PORT), "--count", "5", "--payload-len", "64",
            ]
        )
        wait_for_stats_packets(capture, 5, 20)
        capture.send_signal(signal.SIGTERM)
        finish_code = capture.wait(30)
        finish_log = capture.log()
        check(finish_code == 5,
              "pcapng finalisation failure exited {}, expected 5:\n{}".format(
                  finish_code, finish_log))
        check("capture file finalisation failed" in finish_log,
              "pcapng finalisation failure does not explain the failure:\n{}".format(
                  finish_log))
        check("kept in the partial file" in finish_log,
              "pcapng finalisation failure does not say the partial file was "
              "kept:\n{}".format(finish_log))
        finish_summary = summary_from_log(finish_log)
        check(finish_summary is not None and finish_summary.get("reason") == "error",
              "pcapng finalisation failure summary is not reason=error:\n{}".format(
                  finish_log))
        partials = glob.glob(finish_output + ".partial.*")
        check(len(partials) == 1,
              "pcapng finalisation failure kept {} partial files, expected "
              "exactly one: {}".format(len(partials), partials))
        partial = partials[0]
        check(partial in finish_log,
              "the error output does not name the kept partial file {}:\n{}".format(
                  partial, finish_log))
        assert_file_mode(partial, 0o600, "kept partial pcapng")
        partial_info = parse_pcapng(partial)
        check(len(partial_info["packets"]) == 5,
              "the kept partial file has {} packets, expected the 5 captured "
              "before the failed finalisation".format(
                  len(partial_info["packets"])))
        check(os.path.isdir(finish_output),
              "the failed finalisation replaced the blocking directory")
        check(not os.path.isfile(finish_output),
              "the failed finalisation was published as a pcapng")
        finish_meta = assert_final_meta(
            meta_path(finish_output), 5, "error", finish_fields["mode"],
            topology.host_if, expected_drops=0, expect_error=True,
        )
        finish_error = finish_meta.get("error") or ""
        check(partial in finish_error,
              "meta error does not name the kept partial file {}: {!r}".format(
                  partial, finish_error))
        assert_clean_interface(topology, "pcapng-finish-fail")
        results["pcapng_finish_fail_exit"] = finish_code
        results["pcapng_finish_fail_partial"] = partial
        results["pcapng_finish_fail_partial_packets"] = len(partial_info["packets"])
        capture = None

        return results
    finally:
        if capture is not None:
            capture.stop()
        topology.destroy()
        if mount_dir is not None:
            unmount_tmpfs(mount_dir)


SCENARIOS = {
    "basic": scenario_basic,
    "filters": scenario_filters,
    "pcapng": scenario_pcapng,
    "meta-stats": scenario_meta_stats,
    "signals": scenario_signals,
    "duration": scenario_duration,
    "file-size": scenario_file_size,
    "ring-sizes": scenario_ring_sizes,
    "ring-overflow": scenario_ring_overflow,
    "attach-failure": scenario_attach_failure,
    "disk-reserve": scenario_disk_reserve,
    "rss-guard": scenario_rss_guard,
    "throughput": scenario_throughput,
    "shutdown-failures": scenario_shutdown_failures,
}


def build_parser():
    parser = argparse.ArgumentParser(description="stage-1 nsmbit veth e2e tests")
    parser.add_argument("--nsmbit", required=True, help="path to the nsmbit binary")
    parser.add_argument("--artifacts", required=True, help="artifact directory")
    parser.add_argument(
        "--scenario", action="append", choices=sorted(SCENARIOS),
        dest="scenarios", help="scenario to run (repeatable); defaults to all functional scenarios",
    )
    parser.add_argument("--rss-preload", help="test-only LD_PRELOAD library for rss-guard")
    parser.add_argument("--os-label", default=os.uname().release,
                        help="label recorded in summary.json")
    return parser


def main():
    args = build_parser().parse_args()
    if os.geteuid() != 0:
        print("error: this test creates netns/veth, mounts tmpfs and needs root",
              file=sys.stderr)
        return 2
    if not os.path.isfile(args.nsmbit) or not os.access(args.nsmbit, os.X_OK):
        print("error: nsmbit binary is missing or not executable: {}".format(args.nsmbit),
              file=sys.stderr)
        return 2
    os.makedirs(args.artifacts, mode=0o700, exist_ok=True)
    os.chmod(args.artifacts, 0o700)
    context = Context(args)
    global TOOL_VERSION
    TOOL_VERSION = probe_tool_version(context.probe)
    base.prepare_host()

    scenarios = args.scenarios or [
        "basic", "filters", "pcapng", "meta-stats", "signals",
        "duration", "file-size", "ring-sizes", "ring-overflow",
        "disk-reserve", "rss-guard", "throughput", "shutdown-failures",
    ]
    results = []
    for name in scenarios:
        try:
            details = SCENARIOS[name](context)
            results.append({"scenario": name, "status": "pass", "details": details})
            print("[PASS] {}: {}".format(name, json.dumps(details, sort_keys=True)),
                  flush=True)
        except Exception as error:  # noqa: BLE001 - every failure must be recorded
            results.append({
                "scenario": name,
                "status": "fail",
                "error": str(error),
                "traceback": traceback.format_exc(),
            })
            print("[FAIL] {}: {}".format(name, error), flush=True)

    summary = {
        "os_label": args.os_label,
        "kernel": os.uname().release,
        "nsmbit": context.probe,
        "scenarios": [
            {"scenario": item["scenario"], "status": item["status"]}
            for item in results
        ],
        "failures": [item["scenario"] for item in results if item["status"] != "pass"],
    }
    write_json(os.path.join(args.artifacts, "results.json"), results)
    write_json(os.path.join(args.artifacts, "summary.json"), summary)
    failures = [item for item in results if item["status"] != "pass"]
    print("stage1 e2e summary: {} scenario(s), {} failure(s)".format(
        len(results), len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
