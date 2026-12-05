#!/usr/bin/env python3
"""Stage-4 aggregate-veth delivery end-to-end tests.

The product (FP-4.1 .. FP-4.6) copies every matching captured frame to one
aggregate veth per analysis engine (engine-zeek, engine-suricata), using a
bidirectional, stateless symmetric rule, while optionally keeping a pcapng
archive. This script drives the real `nsmbit` binary against real veth/netns
pairs; it never imports product code and never builds anything locally.

Topology per scenario:

    mirror veth (host end XDP)  <- frames injected from its netns peer
        |
        +-> nsmbit-zeek      (host end opened by nsmbit) -> peer in ns4e0
        |                                                   `recv-stream`
        +-> nsmbit-suricata  (host end opened by nsmbit) -> peer in ns4e1
                                                            `recv-stream`

`recv-stream` binds AF_PACKET in the peer namespace, records frame bytes,
lengths, SHA-256 and the kernel SO_TIMESTAMPNS arrival time. It is an
independent observation: if the engine veth did not carry the copy, nothing
arrives.

Scenarios:
  config-matrix        --check-config matrix for [veth]/[veth.symmetric]/
                       [[veth.engine]]: valid plans plus rejected conflicts,
                       empty rules, duplicate interfaces, bad values. No XDP,
                       no interface lookup, no files created.
  dual-copy            1000 distinct frames: each engine veth carries exactly
                       one full copy; content, length and order match; both
                       copies are visible and identical; the pcapng archive
                       (archive_filter=all) also holds all 1000 frames.
  bidirectional        400 frames alternating A->B and B->A; both directions
                       reach the same aggregate veth of both engines and the
                       reverse 5-tuple is symmetric.
  filter-matrix        the symmetric rule (nets AND ports AND proto, both
                       directions), non-IP drop+count, VLAN/QinQ inner
                       parsing with tags preserved, IPv6 extension headers and
                       fragments with an L3 condition (and counted no-port
                       release). archive_filter=veth vs all: the veth run
                       archives only delivered frames, the all run archives
                       every frame while the engines still get only matches.
  truncated-header     snaplen=64 cuts the IPv4 header: the copy is forwarded
                       and counted (truncated_headers), never silently lost.
  vlan-jumbo           engine veth MTU 9000: 9000-byte untagged, VLAN and
                       QinQ frames arrive complete at both engines and in the
                       pcapng with tags byte-for-byte preserved.
  timestamp            the pcapng IDB says 10^-6 s and its timestamps are
                       CLOCK_REALTIME (wall clock). T1-T0 is measured with the
                       same clock: pcapng T0 (realtime) vs the kernel
                       SO_TIMESTAMPNS receive time; asserts p99/max <= 10 ms
                       and reports the internal T_send-T0 histogram.
  missing-engine       suricata veth is absent: that engine path fails with a
                       clear orchestrator message, zeek and the pcapng keep
                       working, exit code 4; the missing interface is not
                       created by the product.
  both-engine-failure  both veths absent: both paths fail, pcapng still
                       captures every frame, exit code 4, no silent loss.
  engine-removal       one aggregate veth is deleted mid-capture: that engine
                       fails, the other engine and the pcapng continue.
  mtu-mismatch         a 1500-MTU engine veth with snaplen 9000 is refused at
                       startup (explicit MTU hint); with mtu_check=false it
                       starts and every oversized copy is counted as
                       mtu_errors, never silently dropped.
  permission           running capture as an unprivileged user fails with
                       exit 3 and an explicit root/CAP_BPF message before any
                       file is created.
  backpressure         a test-only LD_PRELOAD slows only AF_PACKET sendto(2)
                       (real syscall afterwards) so the bounded per-engine
                       queue fills: capture and pcapng are not blocked and
                       queue_dropped / shutdown_queue_dropped / sent account
                       for every passed frame.
  throughput-1g        1500-byte frames paced at 81k pps (~1 Gbit/s) for 2 s:
                       records pps, CPU cores, captured, drops, per-engine
                       sent/losses. Functional record, no line-rate gate.
  oversubscription-record
                       64-byte frames paced at ~1.49 Mpps for 1 s: records the
                       visible loss counters; 10G-line-rate acceptance stays
                       on real hardware. Informational accounting only.

There is no skip path. Failures leave pcapng/meta/stats/JSON/log evidence in
the artifact directory.
"""

import argparse
import hashlib
import json
import math
import os
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import time
import traceback

import stage1_e2e as stage1
import xdp_e2e as base
from pcapng import parse_pcapng
from xdp_e2e import (
    NET_HELPER,
    CaptureProcess,
    Failure,
    VethTopology,
    check,
    mac_bytes,
    parse_fields,
    read_text,
    run,
    run_quiet,
    wait_until,
    write_bytes,
    write_json,
)

HERE = os.path.dirname(os.path.abspath(__file__))

RING_64 = 64 * 1024 * 1024
ETH_P_8021Q = 0x8100
ETH_P_8021AD = 0x88A8
ETH_P_8021Q_LEGACY = 0x9100

# Symmetric rule used by the runtime scenarios: 10.10.0.0/16 plus
# 2001:db8:4::/48, port 5555, UDP only.
SYM_NETS = ["10.10.0.0/16", "2001:db8:4::/48"]
SYM_PORTS = [5555]
SYM_PROTOS = ["udp"]

IN_SRC = bytes([10, 10, 1, 10])
IN_DST = bytes([10, 10, 2, 20])
OUT_SRC = bytes([172, 16, 5, 5])
OUT_DST = bytes([203, 0, 113, 9])
IN6_SRC = bytes.fromhex("20010db8000400000000000000000001")
IN6_DST = bytes.fromhex("20010db8000400000000000000000002")
OUT6_SRC = bytes.fromhex("20010db9000000000000000000000001")
OUT6_DST = bytes.fromhex("20010db9000000000000000000000002")

MARKER = b"S4"


# ---------------------------------------------------------------------------
# Context and process helpers
# ---------------------------------------------------------------------------


class Context:
    def __init__(self, args):
        self.probe = os.path.abspath(args.nsmbit)
        self.probe_style = "subcommand"
        self.artifacts = os.path.abspath(args.artifacts)
        self.os_label = args.os_label
        self.build_label = args.build_label
        self.slow_sendto = (
            os.path.abspath(args.slow_sendto) if args.slow_sendto else None
        )
        self.raw_flood = (
            os.path.abspath(args.raw_flood) if args.raw_flood else None
        )
        self.frame_counter = (
            os.path.abspath(args.frame_counter) if args.frame_counter else None
        )
        self.suffix = "{:04x}".format(os.getpid() & 0xFFFF)
        self.frame_seq = 0
        self.scratch = tempfile.mkdtemp(prefix="nsmbit-stage4-")
        os.chmod(self.scratch, 0o700)

    def art(self, name):
        return os.path.join(self.artifacts, name)

    def scratch_path(self, name):
        return os.path.join(self.scratch, name)


def write_text_private(path, text):
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)


def toml_string(value):
    return json.dumps(value)


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


class NetnsProcess:
    """A helper process running inside a test network namespace."""

    def __init__(self, context, namespace, command, log_path):
        full = ["ip", "netns", "exec", namespace] + list(command)
        print("+ {}".format(" ".join(full)), flush=True)
        self.log_path = log_path
        self.handle = base.open_private_log(log_path)
        self.process = subprocess.Popen(
            full, stdout=self.handle, stderr=subprocess.STDOUT
        )

    def log(self):
        return read_text(self.log_path)

    def wait_ready(self, ready_path, timeout, description="helper readiness"):
        def ready():
            if os.path.exists(ready_path):
                return True
            if self.process.poll() is not None:
                raise Failure(
                    "{} exited with code {} before becoming ready:\n{}".format(
                        description, self.process.returncode, self.log()
                    )
                )
            return False

        wait_until(ready, timeout, description)

    def wait_for_log_line(self, needle, timeout, description):
        def seen():
            if needle in self.log():
                return True
            if self.process.poll() is not None:
                raise Failure(
                    "{} exited with code {} before '{}':\n{}".format(
                        description, self.process.returncode, needle, self.log()
                    )
                )
            return False

        wait_until(seen, timeout, description)

    def wait(self, timeout):
        try:
            code = self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise Failure(
                "helper did not exit within {:.1f}s:\n{}".format(
                    timeout, self.log()
                )
            )
        finally:
            if not self.handle.closed:
                self.handle.close()
        return code

    def stop(self):
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        if not self.handle.closed:
            self.handle.close()


# ---------------------------------------------------------------------------
# Topologies
# ---------------------------------------------------------------------------


def disable_vlan_offload_ends(namespace, iface):
    prefix = ["ip", "netns", "exec", namespace] if namespace else []
    # CTAG and STAG are separate kernel features. veth exposes
    # tx-vlan-stag-hw-insert / rx-vlan-stag-hw-parse as togglable; leaving
    # them on moves the outer tag of a QinQ (and, depending on the kernel, a
    # single 0x8100 tag) into skb metadata, so the engine copy would lose the
    # tag. Try the accepted short and long names, then require them off.
    for feature in (
        "txvlan", "rxvlan",
        "txvlan-stag", "rxvlan-stag",
        "tx-vlan-stag-hw-insert", "rx-vlan-stag-hw-parse",
    ):
        run(prefix + ["ethtool", "-K", iface, feature, "off"], check=False)
    output = run(prefix + ["ethtool", "-k", iface]).stdout
    features = {}
    for line in output.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            features[key.strip()] = value.strip()
    for key in (
        "tx-vlan-offload", "rx-vlan-offload",
        "tx-vlan-stag-hw-insert", "rx-vlan-stag-hw-parse",
    ):
        value = features.get(key)
        if value is None:
            continue
        check(
            value.startswith("off"),
            "{}: {} is {!r} after disabling; the engine copy would lose the "
            "VLAN tag. The test environment cannot disable this offload.".format(
                iface, key, value
            ),
        )


class EngineTopology:
    """One aggregate veth pair: host end for nsmbit, peer end for the mock."""

    def __init__(self, context, index, iface, mtu=9000):
        self.context = context
        self.index = index
        self.ns = "ns4e{}{}".format(index, context.suffix)
        self.host_if = iface
        self.peer_if = "e4r{}{}".format(index, context.suffix)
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
                self.peer_if,
            ]
        )
        run(["ip", "link", "set", self.peer_if, "netns", self.ns])
        run(["ip", "link", "set", "dev", self.host_if, "mtu", str(self.mtu)])
        run(self._ns("ip", "link", "set", "dev", self.peer_if, "mtu", str(self.mtu)))
        # The engine copy keeps the captured destination MAC. Give the peer the
        # same MAC so it sees PACKET_HOST (like the stage-1 VLAN fixture) and a
        # VLAN tag is not affected by a foreign-MAC receive path.
        run(self._ns("ip", "link", "set", "dev", self.peer_if,
                     "address", base.HOST_MAC))
        for key in ("net.ipv6.conf.all.disable_ipv6",
                    "net.ipv6.conf.default.disable_ipv6"):
            run(self._ns("sysctl", "-w", "{}={}".format(key, 1)))
        run(["sysctl", "-w",
             "net.ipv6.conf.{}.disable_ipv6=1".format(self.host_if)])
        run(self._ns("sysctl", "-w",
                     "net.ipv6.conf.{}.disable_ipv6=1".format(self.peer_if)))
        run(self._ns("ip", "link", "set", "dev", self.peer_if, "promisc", "on"))
        run(["ip", "link", "set", self.host_if, "up"])
        run(self._ns("ip", "link", "set", "dev", self.peer_if, "up"))
        run(self._ns("ip", "link", "set", "lo", "up"))
        # The capture path sends the original L2 bytes; offload must not move a
        # VLAN tag out of the frame on either end.
        disable_vlan_offload_ends(None, self.host_if)
        disable_vlan_offload_ends(self.ns, self.peer_if)

    def destroy(self):
        if not self.created:
            return
        run_quiet(["ip", "link", "del", self.host_if])
        run_quiet(["ip", "netns", "del", self.ns])
        self.created = False

    def link_exists(self, iface):
        return run_quiet(["ip", "link", "show", iface]).returncode == 0


class Scenario:
    """Owns the mirror/engine topology, receivers and the capture process."""

    def __init__(self, context, tag):
        self.context = context
        # The mirror side is a test fixture. A 21000-byte MTU keeps a
        # 9000-byte tagged frame away from the MTU boundary, matching the
        # stage-1 pcapng VLAN fixture; the engine veths keep the required
        # 9000-byte MTU.
        self.mirror = VethTopology(context, tag, mtu=21000)
        self.engines = [
            EngineTopology(context, 0, "nsmbit-zeek", mtu=9000),
            EngineTopology(context, 1, "nsmbit-suricata", mtu=9000),
        ]
        self.receivers = []
        self.capture = None

    def create_all(self, engine_mtus=None, skip_engine=None):
        self.mirror.create()
        stage1.disable_vlan_offload(self.context, self.mirror)
        for index, engine in enumerate(self.engines):
            if skip_engine is not None and index == skip_engine:
                continue
            if engine_mtus is not None:
                engine.mtu = engine_mtus[index]
            engine.create()

    def start_receiver(self, engine_index, count, tag, timeout=60,
                       allow_timeout=False, frames_out=True):
        engine = self.engines[engine_index]
        receiver_json = self.context.art("recv-{}-{}.json".format(tag, engine_index))
        ready = self.context.art("recv-{}-{}.ready".format(tag, engine_index))
        frames_path = (
            self.context.art("recv-{}-{}.frames.bin".format(tag, engine_index))
            if frames_out
            else None
        )
        arguments = [
            "recv-stream",
            "--iface", engine.peer_if,
            "--count", str(count),
            "--timeout", str(timeout),
            "--out", receiver_json,
            "--ready-file", ready,
        ]
        if frames_path is not None:
            arguments.extend(["--frames-out", frames_path])
        if allow_timeout:
            arguments.append("--allow-timeout")
        receiver = NetnsProcess(
            self.context,
            engine.ns,
            [sys.executable, NET_HELPER] + arguments,
            self.context.art("recv-{}-{}.log".format(tag, engine_index)),
        )
        receiver.wait_ready(ready, 30, "receiver {}".format(engine.host_if))
        receiver.receiver_json = receiver_json
        receiver.frames_path = frames_path
        self.receivers.append(receiver)
        return receiver

    def start_counter(self, engine_index, tag, ethertype="0x88b5"):
        check(self.context.frame_counter is not None,
              "frame counters need --frame-counter (test-only C receiver)")
        engine = self.engines[engine_index]
        counter = NetnsProcess(
            self.context,
            engine.ns,
            [self.context.frame_counter, engine.peer_if,
             "--ethertype", ethertype, "--duration", "120"],
            self.context.art("counter-{}-{}.log".format(tag, engine_index)),
        )
        counter.wait_for_log_line("ready", 20, "frame counter {}".format(engine.peer_if))
        counter.counter_index = engine_index
        self.receivers.append(counter)
        return counter

    def start_capture(self, config_path, tag, env=None):
        self.capture = CaptureProcess(
            self.context,
            ["--config", config_path],
            self.context.art("{}.log".format(tag)),
            env=env,
        )
        return self.capture

    def wait_veth_started(self, engines, timeout=30):
        def all_present():
            if self.capture.process.poll() is not None:
                raise Failure(
                    "capture exited with code {} before veth_start lines:\n{}".format(
                        self.capture.process.returncode, self.capture.log()
                    )
                )
            starts = veth_starts(self.capture.log())
            return all(name in starts for name in engines)

        wait_until(all_present, timeout, "veth_start lines for {}".format(engines))

    def close(self):
        if self.capture is not None:
            self.capture.stop()
        for receiver in self.receivers:
            receiver.stop()
        for engine in self.engines:
            engine.destroy()
        self.mirror.destroy()


# ---------------------------------------------------------------------------
# Config generation
# ---------------------------------------------------------------------------


def build_config_text(context, output, stats_path, *, interface,
                      filter_mode="all", archive="all", symmetric=None,
                      engines=None, queue_depth=None, mtu_check=None,
                      non_ip=None, parse_failure=None, snaplen=9000,
                      duration=120, max_file_size="10GB"):
    lines = [
        "iface = {}".format(toml_string(interface)),
        "output = {}".format(toml_string(output)),
        "snaplen = {}".format(snaplen),
        "duration = {}".format(duration),
        "max_file_size = {}".format(toml_string(max_file_size)),
        'reserve_size = "0"',
        'ring_buffer = "64MB"',
    ]
    if stats_path is not None:
        lines.extend([
            "stats = true",
            "stats_path = {}".format(toml_string(stats_path)),
            "stats_interval = 1",
        ])
    lines.extend(["", "[veth]"])
    lines.append('filter = {}'.format(toml_string(filter_mode)))
    lines.append('archive_filter = {}'.format(toml_string(archive)))
    if queue_depth is not None:
        lines.append("queue_depth = {}".format(queue_depth))
    if mtu_check is not None:
        lines.append("mtu_check = {}".format("true" if mtu_check else "false"))
    if non_ip is not None:
        lines.append("non_ip = {}".format(toml_string(non_ip)))
    if parse_failure is not None:
        lines.append("parse_failure = {}".format(toml_string(parse_failure)))
    if symmetric is not None:
        lines.extend(["", "[veth.symmetric]"])
        for key in ("nets", "ports", "protos"):
            if symmetric.get(key) is not None:
                lines.append("{} = {}".format(key, json.dumps(symmetric[key])))
    if engines is not None:
        for name, iface in engines:
            lines.extend([
                "",
                "[[veth.engine]]",
                "name = {}".format(toml_string(name)),
                "iface = {}".format(toml_string(iface)),
            ])
    return "\n".join(lines) + "\n"


def write_config(context, name, *args, **kwargs):
    path = context.art("{}.toml".format(name))
    write_text_private(path, build_config_text(context, *args, **kwargs))
    return path


def default_engine_spec():
    return [("engine-zeek", "nsmbit-zeek"), ("engine-suricata", "nsmbit-suricata")]


# ---------------------------------------------------------------------------
# Log parsing
# ---------------------------------------------------------------------------


def veth_starts(log):
    result = {}
    for line in log.splitlines():
        if line.startswith("veth_start "):
            fields = parse_fields(line)
            if "engine" in fields:
                result[fields["engine"]] = fields
    return result


def veth_engine_lines(log):
    result = {}
    for line in log.splitlines():
        if line.startswith("veth_engine "):
            fields = parse_fields(line)
            if "name" in fields:
                result[fields["name"]] = fields
    return result


def veth_complete(log):
    for line in log.splitlines():
        if line.startswith("veth_complete "):
            return parse_fields(line)
    return None


def veth_stats_lines(log):
    return [
        parse_fields(line)
        for line in log.splitlines()
        if line.startswith("veth_stats ")
    ]


def capture_stats_lines(log):
    return [
        parse_fields(line)
        for line in log.splitlines()
        if line.startswith("stats ")
    ]


def wait_for_capture_packets(capture, count, timeout=30):
    def reached():
        for fields in capture_stats_lines(capture.log()):
            if int(fields.get("packets", "0")) >= count:
                return True
        return False

    wait_until(reached, timeout, "capture to write {} packets".format(count))


def wait_for_veth_evaluated(capture, count, timeout=30):
    def reached():
        return any(
            int(fields.get("evaluated", "0")) >= count
            for fields in veth_stats_lines(capture.log())
        )

    wait_until(reached, timeout, "veth counters to evaluate {} frames".format(count))


def wait_for_veth_sent(capture, count, timeout=30):
    def reached():
        return any(
            int(fields.get("sent", "0")) >= count
            for fields in veth_stats_lines(capture.log())
        )

    wait_until(reached, timeout, "veth copies to send {} frames".format(count))


def finish_capture(capture, tag, timeout=60):
    capture.send_signal(signal.SIGTERM)
    code = capture.wait(timeout)
    log = capture.log()
    check(
        "panic" not in log.lower(),
        "{}: capture log contains a panic:\n{}".format(tag, log),
    )
    return code, log


# ---------------------------------------------------------------------------
# Assertions
# ---------------------------------------------------------------------------


def assert_engine_conservation(engines, evaluated, label):
    for name, fields in engines.items():
        total = sum(
            int(fields.get(key, "0"))
            for key in (
                "sent",
                "send_errors",
                "mtu_errors",
                "queue_dropped",
                "shutdown_queue_dropped",
                "engine_failed_skipped",
            )
        )
        check(
            total == evaluated,
            "{}: engine {} accounts for {} frames (sent+errors+drops), "
            "but {} were passed to the veth path; counters: {}".format(
                label, name, total, evaluated, fields
            ),
        )


def assert_veth_counters(complete, *, evaluated, passed, filtered,
                         non_ip, non_ip_dropped, parse_failure=0,
                         parse_failure_dropped=0, no_ports=0,
                         truncated_headers=0, label=""):
    check(complete is not None, "{}: no veth_complete line".format(label))
    expected = {
        "evaluated": evaluated,
        "passed": passed,
        "filtered": filtered,
        "non_ip": non_ip,
        "non_ip_dropped": non_ip_dropped,
        "parse_failure": parse_failure,
        "parse_failure_dropped": parse_failure_dropped,
        "no_ports": no_ports,
        "truncated_headers": truncated_headers,
    }
    for key, value in expected.items():
        check(
            complete.get(key) == str(value),
            "{}: veth_complete {} is {!r}, expected {}; line: {}".format(
                label, key, complete.get(key), value, complete
            ),
        )


def read_frame_stream(path):
    frames = []
    with open(path, "rb") as handle:
        while True:
            header = handle.read(4)
            if not header:
                break
            check(len(header) == 4, "{}: truncated frame length".format(path))
            length = struct.unpack(">I", header)[0]
            data = handle.read(length)
            check(
                len(data) == length,
                "{}: truncated frame body ({} of {})".format(
                    path, len(data), length
                ),
            )
            frames.append(data)
    return frames


def assert_receiver_matches(engine, expected_frames, label, snaplen=None):
    data = stage1.read_json(engine.receiver_json)
    check(
        data.get("received") == len(expected_frames),
        "{}: receiver got {!r} frames, expected {}; log: {}".format(
            label, data.get("received"), len(expected_frames), engine.log()
        ),
    )
    check(
        not data.get("timed_out"),
        "{}: receiver timed out after {} frames; log: {}".format(
            label, data.get("received"), engine.log()
        ),
    )
    actual = read_frame_stream(engine.frames_path)
    check(
        len(actual) == len(expected_frames),
        "{}: frame stream has {} frames, expected {}".format(
            label, len(actual), len(expected_frames)
        ),
    )
    for index, (got, want) in enumerate(zip(actual, expected_frames)):
        if snaplen is not None:
            want = want[:snaplen]
        check(
            got == want,
            "{}: frame {} differs (got {} bytes, expected {}); first difference "
            "at {}".format(
                label, index, len(got), len(want),
                base.first_divergence(got, want),
            ),
        )
    return actual


def assert_pcapng_frames(path, expected_frames, snaplen=9000, label=""):
    info = parse_pcapng(path)
    check(
        len(info["packets"]) == len(expected_frames),
        "{}: pcapng contains {} packets, expected {}; interface: {}".format(
            label, len(info["packets"]), len(expected_frames),
            info["interfaces"],
        ),
    )
    for index, (packet, frame) in enumerate(zip(info["packets"], expected_frames)):
        captured = min(len(frame), snaplen)
        check(
            packet["captured_len"] == captured,
            "{}: packet {} captured_len {} != {}".format(
                label, index, packet["captured_len"], captured
            ),
        )
        check(
            packet["original_len"] == len(frame),
            "{}: packet {} original_len {} != {}".format(
                label, index, packet["original_len"], len(frame)
            ),
        )
        check(
            packet["data"] == frame[:captured],
            "{}: packet {} bytes differ from the transmitted frame".format(
                label, index
            ),
        )
    return info


def assert_meta_and_stats(output, stats_path, packets, mode, interface,
                          snaplen=9000):
    meta = stage1.assert_final_meta(
        stage1.meta_path(output), packets, "signal", mode, interface,
        expected_drops=None, expected_filter="none",
        expected_ring_bytes=RING_64, expected_snaplen=snaplen,
    )
    check(meta.get("veth") is not None,
          "meta has no veth snapshot: {}".format(meta))
    # A periodic `stats` event is not a stage-4 contract and some lifecycle
    # cases finish inside the first interval; the start/stop events and the
    # stop veth snapshot are still required and checked here.
    events = stage1.assert_stats_events(
        stats_path, meta, "signal", packets, require_stats_event=False,
    )
    check(events[-1].get("veth") is not None,
          "stop stats event has no veth snapshot: {}".format(events[-1]))
    return meta


# ---------------------------------------------------------------------------
# Frame construction
# ---------------------------------------------------------------------------


def internet_checksum(data):
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) | data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def udp_transport(source_port, destination_port, payload):
    return struct.pack(
        ">HHHH", source_port, destination_port, 8 + len(payload), 0
    ) + payload


def tcp_transport(source_port, destination_port, payload):
    return struct.pack(
        ">HHIIBBHHH", source_port, destination_port, 1, 0, 5 << 4, 0x10,
        1024, 0, 0,
    ) + payload


def ipv4_packet(source, destination, protocol, transport, *, options=b"",
                fragment_offset=0, more_fragments=False, identification=1):
    header_len = 20 + len(options)
    total_len = header_len + len(transport)
    header = bytearray(header_len)
    header[0] = 0x40 | (header_len // 4)
    header[2:4] = struct.pack(">H", total_len)
    header[4:6] = struct.pack(">H", identification & 0xFFFF)
    flags_fragments = (0x2000 if more_fragments else 0) | (fragment_offset & 0x1FFF)
    header[6:8] = struct.pack(">H", flags_fragments)
    header[8] = 64
    header[9] = protocol
    header[12:16] = source
    header[16:20] = destination
    header[10:12] = struct.pack(">H", internet_checksum(bytes(header)))
    header[20:] = options
    return bytes(header) + transport


def ipv6_packet(source, destination, next_header, payload):
    header = bytearray(40)
    header[0] = 0x60
    header[4:6] = struct.pack(">H", len(payload))
    header[6] = next_header
    header[7] = 64
    header[8:24] = source
    header[24:40] = destination
    return bytes(header) + payload


def ethernet_frame(destination, source, ethertype, payload, tags=()):
    frame = destination + source
    for tpid, tci in tags:
        frame += struct.pack(">HH", tpid, tci)
    frame += struct.pack(">H", ethertype) + payload
    if len(frame) < 60:
        frame += b"\x00" * (60 - len(frame))
    return frame


def arp_frame(destination, source):
    payload = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
    payload += source + bytes([10, 10, 1, 10])
    payload += b"\x00" * 6 + bytes([10, 10, 1, 1])
    return ethernet_frame(destination, source, 0x0806, payload)


def payload_for(tag, sequence, length=32):
    prefix = MARKER + tag.encode("ascii") + struct.pack(">I", sequence)
    if len(prefix) >= length:
        return prefix[:length]
    return prefix + bytes(
        ((sequence + index) & 0xFF) for index in range(length - len(prefix))
    )


def udp_ipv4_frame(destination_mac, source_mac, source, dst, sport, dport,
                   payload, tags=(), protocol=17, **ipv4_args):
    if protocol == 17:
        transport = udp_transport(sport, dport, payload)
    else:
        transport = tcp_transport(sport, dport, payload)
    packet = ipv4_packet(source, dst, protocol, transport, **ipv4_args)
    return ethernet_frame(destination_mac, source_mac, 0x0800, packet, tags)


def send_frames_from_mirror(context, topology, frames, tag, interval=0.0):
    # A fresh directory per call: reusing a tag would leave stale *.bin files
    # from an earlier batch and send them again.
    context.frame_seq += 1
    frame_dir = context.art(
        "frames-{}-{}-{:03d}".format(tag, context.suffix, context.frame_seq))
    os.makedirs(frame_dir, mode=0o700, exist_ok=True)
    os.chmod(frame_dir, 0o700)
    for index, frame in enumerate(frames):
        write_bytes(os.path.join(frame_dir, "{:04d}.bin".format(index)), frame)
    command = [
        "ip", "netns", "exec", topology.ns, sys.executable, NET_HELPER,
        "send-frames", "--iface", topology.ns_if, "--frame-dir", frame_dir,
    ]
    if interval:
        command.extend(["--interval", "{:.6f}".format(interval)])
    run(command)


# ---------------------------------------------------------------------------
# Scenario: config matrix
# ---------------------------------------------------------------------------


def run_check_config(context, path):
    result = subprocess.run(
        [context.probe, "capture", "--config", path, "--check-config"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=60,
    )
    return result.returncode, result.stdout


def scenario_config_matrix(context):
    output = context.art("config-matrix.pcapng")
    stats = context.art("config-matrix.stats.jsonl")
    valid_path = write_config(
        context, "config-matrix-valid", output, stats,
        interface="mirror0", filter_mode="symmetric", archive="veth",
        symmetric={"nets": SYM_NETS, "ports": SYM_PORTS, "protos": SYM_PROTOS},
    )
    code, text = run_check_config(context, valid_path)
    check(code == 0, "--check-config valid veth config exited {}:\n{}".format(code, text))
    check("config_ok" in text, "no config_ok line:\n{}".format(text))
    for needle in (
        "veth=on,engines=engine-zeek:nsmbit-zeek,engine-suricata:nsmbit-suricata",
        "filter=symmetric(nets=2,ports=1,protos=1,non_ip=drop,parse_failure=drop)",
        "archive=veth,queue_depth=4096,mtu_check=on",
    ):
        check(needle in text, "config_ok missing {!r}:\n{}".format(needle, text))

    all_path = write_config(
        context, "config-matrix-all", output, stats,
        interface="mirror0", filter_mode="all", archive="all",
    )
    code, text = run_check_config(context, all_path)
    check(code == 0, "--check-config filter=all exited {}:\n{}".format(code, text))
    check(
        "veth=on,engines=engine-zeek:nsmbit-zeek,engine-suricata:nsmbit-suricata,"
        "filter=all,archive=all,queue_depth=4096,mtu_check=on" in text,
        "filter=all config_ok is unexpected:\n{}".format(text),
    )

    no_veth = context.art("config-matrix-no-veth.toml")
    write_text_private(no_veth, "\n".join([
        "iface = \"mirror0\"",
        "output = {}".format(toml_string(output)),
        "snaplen = 9000",
        "duration = 60",
        'reserve_size = "0"',
    ]) + "\n")
    code, text = run_check_config(context, no_veth)
    check(code == 0, "no-veth config exited {}:\n{}".format(code, text))
    check("veth=off" in text, "no-veth config_ok does not say veth=off:\n{}".format(text))

    cases = [
        (
            "symmetric-missing",
            ["iface = \"mirror0\"", "output = {}".format(toml_string(output)),
             "snaplen = 9000", "duration = 60", 'reserve_size = "0"',
             "", "[veth]", 'filter = "symmetric"'],
            "requires a [veth.symmetric]",
        ),
        (
            "top-level-filter-conflict",
            ["iface = \"mirror0\"", "output = {}".format(toml_string(output)),
             "snaplen = 9000", "duration = 60", 'reserve_size = "0"',
             'filter = "proto=udp"', "", "[veth]", 'filter = "all"'],
            "top-level `filter` key",
        ),
        (
            "duplicate-engine-iface",
            ["iface = \"mirror0\"", "output = {}".format(toml_string(output)),
             "snaplen = 9000", "duration = 60", 'reserve_size = "0"',
             "", "[veth]", 'filter = "all"',
             "", "[[veth.engine]]", 'name = "a"', 'iface = "same0"',
             "", "[[veth.engine]]", 'name = "b"', 'iface = "same0"'],
            "more than one engine",
        ),
        (
            "unsupported-filter",
            ["iface = \"mirror0\"", "output = {}".format(toml_string(output)),
             "snaplen = 9000", "duration = 60", 'reserve_size = "0"',
             "", "[veth]", 'filter = "sometimes"'],
            "is not supported",
        ),
        (
            "empty-symmetric",
            ["iface = \"mirror0\"", "output = {}".format(toml_string(output)),
             "snaplen = 9000", "duration = 60", 'reserve_size = "0"',
             "", "[veth]", 'filter = "symmetric"',
             "", "[veth.symmetric]", "nets = []", "ports = []"],
            "is empty",
        ),
        (
            "non-ip-with-all",
            ["iface = \"mirror0\"", "output = {}".format(toml_string(output)),
             "snaplen = 9000", "duration = 60", 'reserve_size = "0"',
             "", "[veth]", 'filter = "all"', 'non_ip = "drop"'],
            "only apply to",
        ),
        (
            "queue-depth-range",
            ["iface = \"mirror0\"", "output = {}".format(toml_string(output)),
             "snaplen = 9000", "duration = 60", 'reserve_size = "0"',
             "", "[veth]", 'filter = "all"', "queue_depth = 1"],
            "must be between",
        ),
    ]
    for name, lines, needle in cases:
        path = context.art("config-matrix-{}.toml".format(name))
        write_text_private(path, "\n".join(lines) + "\n")
        code, text = run_check_config(context, path)
        check(
            code == 2,
            "{}: --check-config exited {}, expected 2:\n{}".format(name, code, text),
        )
        check(
            needle in text,
            "{}: error does not contain {!r}:\n{}".format(name, needle, text),
        )

    check(
        not os.path.exists(output),
        "--check-config created the pcapng output {}".format(output),
    )
    check(
        not os.path.exists(stage1.meta_path(output)),
        "--check-config created the meta output",
    )
    return {
        "valid": "symmetric",
        "all": "all",
        "rejected_cases": [
            "symmetric-missing", "top-level-filter-conflict",
            "duplicate-engine-iface", "unsupported-filter", "empty-symmetric",
            "non-ip-with-all", "queue-depth-range",
        ],
        "no_veth": "off",
    }


# ---------------------------------------------------------------------------
# Scenario: dual copies and bidirectional delivery
# ---------------------------------------------------------------------------


def run_dual_copy(context, tag, frames, *, interval, filter_mode, symmetric):
    scenario = Scenario(context, tag)
    try:
        scenario.create_all()
        receivers = [
            scenario.start_receiver(index, len(frames), tag)
            for index in range(2)
        ]
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode=filter_mode,
            archive="all", symmetric=symmetric,
        )
        capture = scenario.start_capture(config, tag)
        starts = scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        check("backend=" in starts and "mode=" in starts,
              "capture startup line is unexpected: {}".format(starts))
        send_frames_from_mirror(context, scenario.mirror, frames, tag, interval)
        for receiver in receivers:
            code = receiver.wait(90)
            check(
                code == 0,
                "{}: receiver failed:\n{}".format(tag, receiver.log()),
            )
        wait_for_capture_packets(scenario.capture, len(frames), 30)
        wait_for_veth_evaluated(scenario.capture, len(frames), 30)
        wait_for_veth_sent(scenario.capture, len(frames) * 2, 30)
        code, log = finish_capture(scenario.capture, tag, 60)
        check(code == 0, "{}: capture exited {}:\n{}".format(tag, code, log))
        complete = veth_complete(log)
        check(complete is not None, "{}: no veth_complete line".format(tag))
        check(complete.get("failed") == "false",
              "{}: veth_complete failed is {!r}".format(
                  tag, complete.get("failed")))
        starts = veth_starts(log)
        for name in ("engine-zeek", "engine-suricata"):
            check(starts[name].get("status") == "ok",
                  "{}: {} did not start: {}".format(tag, name, starts[name]))
        assert_veth_counters(
            complete, evaluated=len(frames), passed=len(frames), filtered=0,
            non_ip=0, non_ip_dropped=0, label=tag,
        )
        engines = veth_engine_lines(log)
        check(len(engines) == 2, "{}: expected two veth_engine lines: {}".format(
            tag, engines))
        for name in ("engine-zeek", "engine-suricata"):
            check(engines[name].get("state") == "ok",
                  "{}: engine {} is not ok: {}".format(tag, name, engines[name]))
            check(int(engines[name]["sent"]) == len(frames),
                  "{}: engine {} sent {} of {} copies".format(
                      tag, name, engines[name]["sent"], len(frames)))
        assert_engine_conservation(engines, len(frames), tag)
        for receiver in receivers:
            assert_receiver_matches(receiver, frames, "{}-{}".format(
                tag, receiver.receiver_json))
        info = assert_pcapng_frames(output, frames, label=tag)
        check(
            info["interfaces"][0]["if_tsresol"] == ("power-of-ten", 6),
            "{}: IDB timestamp resolution is {!r}, expected microseconds".format(
                tag, info["interfaces"][0]["if_tsresol"]),
        )
        meta = assert_meta_and_stats(
            output, stats, len(frames), "native" if "mode=native" in log else "generic",
            scenario.mirror.host_if,
        )
        check(meta["veth"]["mode"] == filter_mode,
              "{}: meta veth mode is {!r}".format(tag, meta["veth"]["mode"]))
        return {
            "frames": len(frames),
            "engines_sent": {
                name: int(engines[name]["sent"]) for name in engines
            },
            "pcapng_packets": len(info["packets"]),
        }
    finally:
        scenario.close()


def scenario_dual_copy(context):
    destination = mac_bytes(base.HOST_MAC)
    source = mac_bytes(base.NS_MAC)
    frames = []
    for sequence in range(1000):
        payload = payload_for("DUP", sequence, 64)
        frames.append(udp_ipv4_frame(
            destination, source, IN_SRC, IN_DST, 41000, 42000, payload,
        ))
    return run_dual_copy(
        context, "s4d-copy", frames, interval=0.001,
        filter_mode="all", symmetric=None,
    )


def scenario_bidirectional(context):
    destination = mac_bytes(base.HOST_MAC)
    source = mac_bytes(base.NS_MAC)
    frames = []
    for sequence in range(400):
        payload = payload_for("BID", sequence, 48)
        if sequence % 2 == 0:
            frames.append(udp_ipv4_frame(
                destination, source, IN_SRC, IN_DST, 5555, 42000 + sequence,
                payload,
            ))
        else:
            frames.append(udp_ipv4_frame(
                destination, source, IN_DST, IN_SRC, 42000 + sequence - 1, 5555,
                payload,
            ))
    result = run_dual_copy(
        context, "s4b-bidir", frames, interval=0.003,
        filter_mode="symmetric",
        symmetric={"nets": SYM_NETS, "ports": SYM_PORTS, "protos": SYM_PROTOS},
    )
    check(result["frames"] == 400, "bidirectional frame count is wrong")
    return result


# ---------------------------------------------------------------------------
# Scenario: symmetric filter matrix
# ---------------------------------------------------------------------------


def filter_matrix_frames(destination, source):
    cases = []
    payload = payload_for("SRC-NET", 0)
    cases.append({
        "name": "src-net-src-port", "send": True, "category": "match",
        "frame": udp_ipv4_frame(
            destination, source, IN_SRC, OUT_DST, 5555, 40000, payload),
    })
    payload = payload_for("DST-NET", 1)
    cases.append({
        "name": "dst-net-dst-port", "send": True, "category": "match",
        "frame": udp_ipv4_frame(
            destination, source, OUT_SRC, IN_DST, 40001, 5555, payload),
    })
    payload = payload_for("BOTH-NET", 2)
    cases.append({
        "name": "both-net-dst-port", "send": True, "category": "match",
        "frame": udp_ipv4_frame(
            destination, source, IN_SRC, IN_DST, 40002, 5555, payload),
    })
    payload = payload_for("OUT-NET", 3)
    cases.append({
        "name": "outside-net", "send": False, "category": "filtered",
        "frame": udp_ipv4_frame(
            destination, source, OUT_SRC, OUT_DST, 5555, 40003, payload),
    })
    payload = payload_for("PORT", 4)
    cases.append({
        "name": "unrelated-port", "send": False, "category": "filtered",
        "frame": udp_ipv4_frame(
            destination, source, IN_SRC, IN_DST, 40004, 40005, payload),
    })
    payload = payload_for("TCP", 5)
    cases.append({
        "name": "tcp-proto", "send": False, "category": "filtered",
        "frame": udp_ipv4_frame(
            destination, source, IN_SRC, IN_DST, 5555, 40006, payload,
            protocol=6),
    })
    cases.append({
        "name": "arp", "send": False, "category": "non-ip",
        "frame": arp_frame(destination, source),
    })
    payload = payload_for("VLAN", 7)
    cases.append({
        "name": "vlan-single", "send": True, "category": "match",
        "frame": udp_ipv4_frame(
            destination, source, IN_SRC, IN_DST, 5555, 40007, payload,
            tags=[(ETH_P_8021Q, 100)]),
    })
    payload = payload_for("QINQ", 8)
    cases.append({
        "name": "qinq", "send": True, "category": "match",
        "frame": udp_ipv4_frame(
            destination, source, IN_SRC, IN_DST, 5555, 40008, payload,
            tags=[(ETH_P_8021AD, 200), (ETH_P_8021Q, 300)]),
    })
    payload = payload_for("IPV6-HOP", 9)
    hop = bytes([17, 0]) + b"\x00" * 6
    transport = udp_transport(40009, 5555, payload)
    cases.append({
        "name": "ipv6-hop", "send": True, "category": "match",
        "frame": ethernet_frame(
            destination, source, 0x86DD,
            ipv6_packet(IN6_SRC, IN6_DST, 0, hop + transport)),
    })
    payload = payload_for("IPV6-FRAG1", 10)
    transport = udp_transport(40010, 5555, payload)
    fragment = struct.pack(">BBHI", 17, 0, 0x0001, 0x1234)
    cases.append({
        "name": "ipv6-frag-first", "send": True, "category": "match",
        "frame": ethernet_frame(
            destination, source, 0x86DD,
            ipv6_packet(IN6_SRC, IN6_DST, 44, fragment + transport)),
    })
    payload = payload_for("IPV6-FRAGN", 11)
    fragment = struct.pack(">BBHI", 17, 0, (1 << 3), 0x1235)
    cases.append({
        "name": "ipv6-frag-nonfirst", "send": True, "category": "no-ports",
        "frame": ethernet_frame(
            destination, source, 0x86DD,
            ipv6_packet(IN6_SRC, IN6_DST, 44, fragment + payload)),
    })
    payload = payload_for("IPV6-OUT", 12)
    transport = udp_transport(40012, 5555, payload)
    cases.append({
        "name": "ipv6-outside", "send": False, "category": "filtered",
        "frame": ethernet_frame(
            destination, source, 0x86DD,
            ipv6_packet(OUT6_SRC, OUT6_DST, 17, transport)),
    })
    payload = payload_for("MALFORMED", 13)
    inner = ipv4_packet(IN_SRC, IN_DST, 17, udp_transport(5555, 40013, payload))
    tags = struct.pack(">HH", ETH_P_8021Q, 10)
    tags += struct.pack(">HH", ETH_P_8021Q, 11)
    tags += struct.pack(">HH", ETH_P_8021AD, 12)
    cases.append({
        "name": "malformed-three-tags", "send": False,
        "category": "parse-failure",
        "frame": destination + source + tags + struct.pack(">H", 0x0800) + inner,
    })
    return cases


def run_filter_matrix(context, archive):
    scenario = Scenario(context, "s4f")
    tag = "s4f-{}".format(archive)
    try:
        scenario.create_all()
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        cases = filter_matrix_frames(destination, source)
        frames = [case["frame"] for case in cases]
        expected_passed = [case["frame"] for case in cases if case["send"]]
        expected_archive = expected_passed if archive == "veth" else frames
        receivers = [
            scenario.start_receiver(index, len(expected_passed), tag)
            for index in range(2)
        ]
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode="symmetric",
            archive=archive,
            symmetric={"nets": SYM_NETS, "ports": SYM_PORTS, "protos": SYM_PROTOS},
        )
        scenario.start_capture(config, tag)
        scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        send_frames_from_mirror(context, scenario.mirror, frames, tag, 0.03)
        for receiver in receivers:
            code = receiver.wait(60)
            check(
                code == 0,
                "{}: receiver failed (archive={}):\n{}".format(
                    tag, archive, receiver.log()),
            )
        wait_for_capture_packets(scenario.capture, len(expected_archive), 30)
        wait_for_veth_evaluated(scenario.capture, len(frames), 30)
        wait_for_veth_sent(scenario.capture, len(expected_passed) * 2, 30)
        code, log = finish_capture(scenario.capture, tag, 60)
        check(code == 0, "{}: capture exited {}:\n{}".format(tag, code, log))
        complete = veth_complete(log)
        check(complete is not None, "{}: no veth_complete line".format(tag))
        check(complete.get("failed") == "false",
              "{}: veth_complete failed is {!r}".format(
                  tag, complete.get("failed")))
        assert_veth_counters(
            complete, evaluated=len(frames), passed=len(expected_passed),
            filtered=4, non_ip=1, non_ip_dropped=1, parse_failure=1,
            parse_failure_dropped=1, no_ports=1, label=tag,
        )
        engines = veth_engine_lines(log)
        for name in ("engine-zeek", "engine-suricata"):
            check(int(engines[name]["sent"]) == len(expected_passed),
                  "{}: engine {} sent {}, expected {}".format(
                      tag, name, engines[name]["sent"], len(expected_passed)))
        assert_engine_conservation(engines, len(expected_passed), tag)
        for receiver in receivers:
            assert_receiver_matches(receiver, expected_passed, tag)
        info = assert_pcapng_frames(output, expected_archive, label=tag)
        meta = assert_meta_and_stats(
            output, stats, len(expected_archive),
            "native" if "mode=native" in log else "generic",
            scenario.mirror.host_if,
        )
        check(meta["veth"]["archive_filter"] == archive,
              "{}: meta archive_filter is {!r}".format(
                  tag, meta["veth"]["archive_filter"]))
        expected_capture_filtered = (
            len(frames) - len(expected_passed) if archive == "veth" else 0
        )
        check(meta["stats"]["packets"] == len(expected_archive),
              "{}: meta packets {} != {}".format(
                  tag, meta["stats"]["packets"], len(expected_archive)))
        summary_fields = base.summary_from_log(log)
        check(summary_fields is not None,
              "{}: no capture_complete line".format(tag))
        check(int(summary_fields.get("filtered", "-1")) == expected_capture_filtered,
              "{}: capture_complete filtered {} != {}; archive={}".format(
                  tag, summary_fields.get("filtered"),
                  expected_capture_filtered, archive))
        return {
            "archive": archive,
            "evaluated": len(frames),
            "passed": len(expected_passed),
            "pcapng_packets": len(info["packets"]),
            "engines_sent": {
                name: int(engines[name]["sent"]) for name in engines
            },
        }
    finally:
        scenario.close()


def scenario_filter_matrix(context):
    veth = run_filter_matrix(context, "veth")
    everything = run_filter_matrix(context, "all")
    check(veth["pcapng_packets"] == veth["passed"],
          "archive_filter=veth did not archive exactly the delivered frames")
    check(everything["pcapng_packets"] == everything["evaluated"],
          "archive_filter=all did not archive every captured frame")
    return {"archive_veth": veth, "archive_all": everything}


def scenario_truncated_header(context):
    scenario = Scenario(context, "s4x")
    tag = "s4x-truncated"
    try:
        scenario.create_all()
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        payload = payload_for("TRUNC", 0, 12)
        transport = udp_transport(5555, 40000, payload)
        packet = ipv4_packet(
            IN_SRC, IN_DST, 17, transport,
            options=b"\x00" * 40,
        )
        frame = ethernet_frame(destination, source, 0x0800, packet)
        check(len(frame) > 64, "internal: truncated fixture is too short")
        receivers = [
            scenario.start_receiver(index, 1, tag) for index in range(2)
        ]
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode="symmetric",
            archive="all", snaplen=64,
            symmetric={"nets": SYM_NETS, "ports": SYM_PORTS, "protos": SYM_PROTOS},
        )
        scenario.start_capture(config, tag)
        scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        send_frames_from_mirror(context, scenario.mirror, [frame], tag, 0.0)
        for receiver in receivers:
            code = receiver.wait(60)
            check(code == 0, "{}: receiver failed:\n{}".format(tag, receiver.log()))
        wait_for_capture_packets(scenario.capture, 1, 30)
        wait_for_veth_evaluated(scenario.capture, 1, 30)
        code, log = finish_capture(scenario.capture, tag, 60)
        check(code == 0, "{}: capture exited {}:\n{}".format(tag, code, log))
        complete = veth_complete(log)
        assert_veth_counters(
            complete, evaluated=1, passed=1, filtered=0, non_ip=0,
            non_ip_dropped=0, truncated_headers=1, label=tag,
        )
        engines = veth_engine_lines(log)
        for name in ("engine-zeek", "engine-suricata"):
            check(int(engines[name]["sent"]) == 1,
                  "{}: engine {} sent {}".format(tag, name, engines[name]["sent"]))
            check(int(engines[name]["truncated_frames"]) == 1,
                  "{}: engine {} truncated_frames is {}".format(
                      tag, name, engines[name].get("truncated_frames")))
        assert_engine_conservation(engines, 1, tag)
        for receiver in receivers:
            assert_receiver_matches(receiver, [frame], tag, snaplen=64)
        info = assert_pcapng_frames(output, [frame], snaplen=64, label=tag)
        check(
            info["interfaces"][0]["snaplen"] == 64,
            "{}: IDB snaplen is {}".format(tag, info["interfaces"][0]["snaplen"]),
        )
        assert_meta_and_stats(
            output, stats, 1, "native" if "mode=native" in log else "generic",
            scenario.mirror.host_if, snaplen=64,
        )
        return {
            "original_len": len(frame),
            "captured_len": 64,
            "truncated_headers": 1,
            "forwarded_to_engines": 1,
        }
    finally:
        scenario.close()


def scenario_no_l3_release(context):
    """No `nets` configured: fragments without ports are released and counted."""
    scenario = Scenario(context, "s4l")
    tag = "s4l-no-l3"
    try:
        scenario.create_all()
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        payload = payload_for("NOL3A", 0)
        ipv6_fragment = struct.pack(">BBHI", 17, 0, (1 << 3), 0x2222)
        ipv6_nonfirst = ethernet_frame(
            destination, source, 0x86DD,
            ipv6_packet(OUT6_SRC, OUT6_DST, 44, ipv6_fragment + payload))
        ipv4_nonfirst = ethernet_frame(
            destination, source, 0x0800,
            ipv4_packet(OUT_SRC, OUT_DST, 17, b"", fragment_offset=1))
        match = udp_ipv4_frame(
            destination, source, OUT_SRC, OUT_DST, 5555, 40000,
            payload_for("NOL3M", 2))
        wrong_port = udp_ipv4_frame(
            destination, source, OUT_SRC, OUT_DST, 40001, 40002,
            payload_for("NOL3P", 3))
        wrong_proto = udp_ipv4_frame(
            destination, source, OUT_SRC, OUT_DST, 5555, 40003,
            payload_for("NOL3T", 4), protocol=6)
        frames = [ipv6_nonfirst, ipv4_nonfirst, match, wrong_port, wrong_proto]
        expected_passed = frames[:3]
        receivers = [
            scenario.start_receiver(index, len(expected_passed), tag)
            for index in range(2)
        ]
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode="symmetric",
            archive="veth",
            symmetric={"ports": SYM_PORTS, "protos": SYM_PROTOS},
        )
        scenario.start_capture(config, tag)
        scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        send_frames_from_mirror(context, scenario.mirror, frames, tag, 0.02)
        for receiver in receivers:
            code = receiver.wait(60)
            check(code == 0, "{}: receiver failed:\n{}".format(tag, receiver.log()))
        wait_for_capture_packets(scenario.capture, len(expected_passed), 30)
        wait_for_veth_evaluated(scenario.capture, len(frames), 30)
        code, log = finish_capture(scenario.capture, tag, 60)
        check(code == 0, "{}: capture exited {}:\n{}".format(tag, code, log))
        complete = veth_complete(log)
        assert_veth_counters(
            complete, evaluated=len(frames), passed=len(expected_passed),
            filtered=2, non_ip=0, non_ip_dropped=0, no_ports=2, label=tag,
        )
        engines = veth_engine_lines(log)
        for name in ("engine-zeek", "engine-suricata"):
            check(int(engines[name]["sent"]) == len(expected_passed),
                  "{}: {} sent {}".format(tag, name, engines[name]["sent"]))
        assert_engine_conservation(engines, len(expected_passed), tag)
        for receiver in receivers:
            assert_receiver_matches(receiver, expected_passed, tag)
        assert_pcapng_frames(output, expected_passed, label=tag)
        assert_meta_and_stats(
            output, stats, len(expected_passed),
            "native" if "mode=native" in log else "generic",
            scenario.mirror.host_if,
        )
        return {
            "evaluated": len(frames),
            "passed": len(expected_passed),
            "no_ports": 2,
            "filtered": 2,
            "engines_sent": {
                name: int(engines[name]["sent"]) for name in engines
            },
        }
    finally:
        scenario.close()


# ---------------------------------------------------------------------------
# Scenario: VLAN / jumbo frames
# ---------------------------------------------------------------------------


def jumbo_frame(destination, source, tags, tag):
    overhead = 14 + 4 * len(tags) + 20 + 8
    payload_len = 9000 - overhead
    payload = MARKER + tag.encode("ascii")
    payload += bytes(
        ((index + len(tag)) & 0xFF) for index in range(payload_len - len(payload))
    )
    packet = ipv4_packet(IN_SRC, IN_DST, 17, udp_transport(5555, 42000, payload))
    frame = ethernet_frame(destination, source, 0x0800, packet, tags=tags)
    check(len(frame) == 9000, "internal: jumbo frame is {} bytes".format(len(frame)))
    return frame


def scenario_vlan_jumbo(context):
    scenario = Scenario(context, "s4v")
    tag = "s4v-jumbo"
    try:
        scenario.create_all()
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        cases = [
            ("untagged", ()),
            ("vlan", ((ETH_P_8021Q, 100),)),
            ("qinq", ((ETH_P_8021AD, 200), (ETH_P_8021Q, 300))),
        ]
        frames = [
            jumbo_frame(destination, source, tags, name)
            for name, tags in cases
        ]
        receivers = [
            scenario.start_receiver(index, len(frames), tag) for index in range(2)
        ]
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode="all", archive="all",
        )
        scenario.start_capture(config, tag)
        scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        starts = veth_starts(scenario.capture.log())
        for name in ("engine-zeek", "engine-suricata"):
            check(starts[name].get("mtu") == "9000",
                  "{}: {} veth MTU is {!r}, expected 9000".format(
                      tag, name, starts[name].get("mtu")))
        send_frames_from_mirror(context, scenario.mirror, frames, tag, 0.05)
        for receiver in receivers:
            code = receiver.wait(90)
            check(code == 0, "{}: receiver failed:\n{}".format(tag, receiver.log()))
        wait_for_capture_packets(scenario.capture, len(frames), 30)
        wait_for_veth_evaluated(scenario.capture, len(frames), 30)
        code, log = finish_capture(scenario.capture, tag, 60)
        check(code == 0, "{}: capture exited {}:\n{}".format(tag, code, log))
        complete = veth_complete(log)
        check(complete is not None, "{}: no veth_complete line".format(tag))
        check(complete.get("failed") == "false",
              "{}: veth_complete failed is {!r}".format(
                  tag, complete.get("failed")))
        assert_veth_counters(
            complete, evaluated=3, passed=3, filtered=0, non_ip=0,
            non_ip_dropped=0, label=tag,
        )
        engines = veth_engine_lines(log)
        for name in ("engine-zeek", "engine-suricata"):
            check(int(engines[name]["sent"]) == 3,
                  "{}: engine {} sent {}".format(tag, name, engines[name]["sent"]))
            check(int(engines[name]["mtu_errors"]) == 0,
                  "{}: engine {} has mtu_errors={}".format(
                      tag, name, engines[name].get("mtu_errors")))
        assert_engine_conservation(engines, 3, tag)
        for receiver in receivers:
            actual = assert_receiver_matches(receiver, frames, tag)
            for index, frame in enumerate(actual):
                check(len(frame) == 9000,
                      "{}: engine frame {} is {} bytes".format(tag, index, len(frame)))
        info = assert_pcapng_frames(output, frames, label=tag)
        check(
            info["interfaces"][0]["snaplen"] == 9000,
            "{}: IDB snaplen is {}".format(tag, info["interfaces"][0]["snaplen"]),
        )
        single = frames[1]
        check(single[12:14] == struct.pack(">H", ETH_P_8021Q),
              "single VLAN TPID was not preserved")
        check(struct.unpack(">H", single[14:16])[0] == 100,
              "single VLAN TCI was not preserved")
        qinq = frames[2]
        check(qinq[12:14] == struct.pack(">H", ETH_P_8021AD),
              "QinQ outer TPID was not preserved")
        check(qinq[16:18] == struct.pack(">H", ETH_P_8021Q),
              "QinQ inner TPID was not preserved")
        meta = assert_meta_and_stats(
            output, stats, 3, "native" if "mode=native" in log else "generic",
            scenario.mirror.host_if,
        )
        check(meta["veth"]["archive_filter"] == "all",
              "{}: meta archive_filter is {!r}".format(
                  tag, meta["veth"]["archive_filter"]))
        return {
            "frames": 3,
            "frame_bytes": [len(frame) for frame in frames],
            "mtu": 9000,
            "engines_sent": {
                name: int(engines[name]["sent"]) for name in engines
            },
        }
    finally:
        scenario.close()


# ---------------------------------------------------------------------------
# Scenario: timestamps and T1-T0
# ---------------------------------------------------------------------------


def nearest_rank(sorted_values, percent):
    if not sorted_values:
        return 0
    rank = max(1, math.ceil(percent / 100.0 * len(sorted_values)))
    return sorted_values[min(rank - 1, len(sorted_values) - 1)]


def scenario_timestamp(context):
    scenario = Scenario(context, "s4t")
    tag = "s4t-timestamp"
    frame_count = 600
    try:
        scenario.create_all()
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        frames = []
        sha_to_sequence = {}
        for sequence in range(frame_count):
            payload = payload_for("TS", sequence, 64)
            frame = udp_ipv4_frame(
                destination, source, IN_SRC, IN_DST, 5555, 42000, payload,
            )
            frames.append(frame)
            sha_to_sequence[sha256_bytes(frame)] = sequence
        receivers = [
            scenario.start_receiver(index, frame_count, tag) for index in range(2)
        ]
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode="all", archive="all",
        )
        capture_started_wall_ns = time.time_ns()
        scenario.start_capture(config, tag)
        scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        send_started_wall_ns = time.time_ns()
        send_frames_from_mirror(
            context, scenario.mirror, frames, tag, interval=0.005)
        send_finished_wall_ns = time.time_ns()
        for receiver in receivers:
            code = receiver.wait(90)
            check(code == 0, "{}: receiver failed:\n{}".format(tag, receiver.log()))
        wait_for_capture_packets(scenario.capture, frame_count, 30)
        wait_for_veth_evaluated(scenario.capture, frame_count, 30)
        code, log = finish_capture(scenario.capture, tag, 60)
        check(code == 0, "{}: capture exited {}:\n{}".format(tag, code, log))
        complete = veth_complete(log)
        check(complete is not None, "{}: no veth_complete line".format(tag))
        check(complete.get("failed") == "false",
              "{}: veth_complete failed is {!r}".format(
                  tag, complete.get("failed")))
        assert_veth_counters(
            complete, evaluated=frame_count, passed=frame_count, filtered=0,
            non_ip=0, non_ip_dropped=0, label=tag,
        )
        info = assert_pcapng_frames(output, frames, label=tag)
        interface = info["interfaces"][0]
        check(interface["if_tsresol"] == ("power-of-ten", 6),
              "{}: IDB timestamp resolution is {!r}, expected 10^-6 s".format(
                  tag, interface["if_tsresol"]))
        check(interface["if_name"] == scenario.mirror.host_if,
              "{}: IDB if_name is {!r}, expected {!r}".format(
                  tag, interface["if_name"], scenario.mirror.host_if))

        packet_by_sha = {}
        for packet in info["packets"]:
            digest = sha256_bytes(packet["data"])
            check(digest not in packet_by_sha,
                  "{}: duplicate pcapng frame {}".format(tag, digest))
            packet_by_sha[digest] = packet
        check(len(packet_by_sha) == frame_count,
              "{}: pcapng has {} unique frames".format(tag, len(packet_by_sha)))

        receiver_data = stage1.read_json(receivers[0].receiver_json)
        timestamp_mode = receiver_data.get("timestamp_mode")
        check(timestamp_mode in ("kernel-realtime-ns", "userspace-time-ns"),
              "{}: unknown receiver timestamp mode {!r}".format(
                  tag, timestamp_mode))
        latencies = []
        first_t0 = None
        for record in receiver_data["frames"]:
            sequence = sha_to_sequence.get(record["sha256"])
            check(sequence is not None,
                  "{}: receiver frame {} is not one of the sent frames".format(
                      tag, record["index"]))
            packet = packet_by_sha.get(record["sha256"])
            check(packet is not None,
                  "{}: pcapng is missing sent frame {}".format(tag, sequence))
            t0_ns = packet["timestamp_us"] * 1000
            t1_ns = record["arrival_ns"]
            if first_t0 is None:
                first_t0 = t0_ns
            latencies.append(t1_ns - t0_ns)

        # The pcapng timestamp is wall-clock Unix time. A monotonic T0 would be
        # off by decades; require it to sit inside the send window.
        check(
            send_started_wall_ns - 2_000_000_000
            <= first_t0
            <= send_finished_wall_ns + 2_000_000_000,
            "{}: pcapng T0 {} is not wall-clock near the send window {}/{}; "
            "the writer is not using CLOCK_REALTIME".format(
                tag, first_t0, send_started_wall_ns, send_finished_wall_ns),
        )
        ordered = sorted(latencies)
        report = {
            "method": (
                "T0 = pcapng EPB timestamp (IF_TSRESOL=10^-6, wall clock "
                "CLOCK_REALTIME); T1 = kernel SO_TIMESTAMPNS receive time on "
                "the engine veth peer. Both are the same realtime clock; "
                "pcapng T0 is quantized to 1 us. No realtime-minus-monotonic "
                "subtraction is performed."
            ),
            "receiver_timestamp_mode": timestamp_mode,
            "frames": len(latencies),
            "count": len(latencies),
            "p50_ns": nearest_rank(ordered, 50),
            "p99_ns": nearest_rank(ordered, 99),
            "max_ns": max(ordered),
            "min_ns": min(ordered),
            "threshold_ns": 10_000_000,
            "first_t0_wall_ns": first_t0,
            "send_window_wall_ns": [send_started_wall_ns, send_finished_wall_ns],
        }
        check(
            report["p99_ns"] <= 10_000_000,
            "{}: T1-T0 p99 is {} ns (> 10 ms); report: {}".format(
                tag, report["p99_ns"], report),
        )
        check(
            report["max_ns"] <= 10_000_000,
            "{}: T1-T0 max is {} ns (> 10 ms); report: {}".format(
                tag, report["max_ns"], report),
        )
        # A large negative value would mean the two clocks are not the same
        # clock even though the wall-clock window check passed.
        check(
            report["min_ns"] >= -2_000_000,
            "{}: T1-T0 min is {} ns; the two timestamps are not on the same "
            "clock; report: {}".format(tag, report["min_ns"], report),
        )

        internal = {}
        engines = veth_engine_lines(log)
        assert_engine_conservation(engines, frame_count, tag)
        for name in ("engine-zeek", "engine-suricata"):
            fields = engines[name]
            check(int(fields["latency_count"]) == frame_count,
                  "{}: engine {} latency_count is {} of {}".format(
                      tag, name, fields.get("latency_count"), frame_count))
            internal[name] = {
                "count": int(fields["latency_count"]),
                "p50_upper_bound_ns": int(fields["latency_p50_upper_ns"]),
                "p99_upper_bound_ns": int(fields["latency_p99_upper_ns"]),
                "max_ns": int(fields["latency_max_ns"]),
            }
            check(internal[name]["p99_upper_bound_ns"] <= 10_000_000,
                  "{}: internal T_send-T0 p99 for {} is {} ns (> 10 ms)".format(
                      tag, name, internal[name]["p99_upper_bound_ns"]))
        report["internal_tsend_t0"] = internal
        report["pcapng"] = output
        write_json(context.art("timestamp-report.json"), report)
        assert_meta_and_stats(
            output, stats, frame_count,
            "native" if "mode=native" in log else "generic",
            scenario.mirror.host_if,
        )
        print(
            "[timestamp] frames={} mode={} p50={}ns p99={}ns max={}ns".format(
                report["frames"], timestamp_mode, report["p50_ns"],
                report["p99_ns"], report["max_ns"]),
            flush=True,
        )
        return report
    finally:
        scenario.close()


# ---------------------------------------------------------------------------
# Scenario: lifecycle, permissions, faults and backpressure
# ---------------------------------------------------------------------------


def run_capture_case(context, scenario, tag, config, *, expected_exit,
                     frames=(), expected_passed=None, receivers=None,
                     interval=0.0, expected_engine_states=None,
                     extra_check=None):
    if receivers is None:
        receivers = []
    scenario.start_capture(config, tag)
    scenario.capture.wait_startup(30)
    scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
    if frames:
        send_frames_from_mirror(context, scenario.mirror, frames, tag, interval)
    for receiver in receivers:
        receiver_code = receiver.wait(90)
        check(
            receiver_code == 0,
            "{}: receiver exited {}:\n{}".format(
                tag, receiver_code, receiver.log()),
        )
    if frames:
        wait_for_capture_packets(scenario.capture, len(frames), 30)
        wait_for_veth_evaluated(scenario.capture, len(frames), 30)
    code, log = finish_capture(scenario.capture, tag, 60)
    check(
        code == expected_exit,
        "{}: capture exited {}, expected {}:\n{}".format(
            tag, code, expected_exit, log),
    )
    if extra_check is not None:
        extra_check(context, scenario, tag, code, log)
    return code, log


def scenario_missing_engine(context):
    scenario = Scenario(context, "s4m")
    tag = "s4m-missing-engine"
    try:
        scenario.create_all(skip_engine=1)
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        frames = [
            udp_ipv4_frame(
                destination, source, IN_SRC, IN_DST, 41000, 42000,
                payload_for("MISS", sequence, 48))
            for sequence in range(50)
        ]
        receiver = scenario.start_receiver(0, len(frames), tag)
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode="all", archive="all",
        )

        def assertions(context, scenario, tag, code, log):
            starts = veth_starts(log)
            check(starts["engine-zeek"].get("status") == "ok",
                  "{}: zeek did not start: {}".format(tag, starts))
            check(starts["engine-suricata"].get("status") == "failed",
                  "{}: suricata did not fail: {}".format(tag, starts))
            complete = veth_complete(log)
            assert_veth_counters(
                complete, evaluated=len(frames), passed=len(frames),
                filtered=0, non_ip=0, non_ip_dropped=0, label=tag,
            )
            check(complete.get("failed") == "true",
                  "{}: veth_complete failed is {!r}".format(
                      tag, complete.get("failed")))
            engines = veth_engine_lines(log)
            check(engines["engine-zeek"].get("state") == "ok",
                  "{}: zeek state is {}".format(tag, engines["engine-zeek"]))
            check(engines["engine-suricata"].get("state") == "failed",
                  "{}: suricata state is {}".format(tag, engines["engine-suricata"]))
            error = (engines["engine-suricata"].get("error") or "") + log
            check("does not exist" in error,
                  "{}: missing-veth error does not say it does not exist".format(tag))
            check("orchestrator" in error or "operator" in error,
                  "{}: missing-veth error does not name the orchestrator".format(tag))
            check(int(engines["engine-zeek"]["sent"]) == len(frames),
                  "{}: zeek sent {}".format(tag, engines["engine-zeek"]["sent"]))
            assert_engine_conservation(engines, len(frames), tag)
            assert_pcapng_frames(output, frames, label=tag)
            assert_meta_and_stats(
                output, stats, len(frames),
                "native" if "mode=native" in log else "generic",
                scenario.mirror.host_if,
            )
            check(
                run_quiet(["ip", "link", "show", "nsmbit-suricata"]).returncode != 0,
                "{}: the product created the missing nsmbit-suricata interface".format(tag),
            )
            assert_receiver_matches(receiver, frames, tag)

        run_capture_case(
            context, scenario, tag, config, expected_exit=4, frames=frames,
            receivers=[receiver], interval=0.005, extra_check=assertions,
        )
        return {
            "frames": len(frames),
            "exit_code": 4,
            "zeek": "ok",
            "suricata": "failed",
            "error": "missing interface named in log/meta",
        }
    finally:
        scenario.close()


def scenario_both_engine_failure(context):
    scenario = Scenario(context, "s4n")
    tag = "s4n-both-missing"
    try:
        scenario.create_all(skip_engine=0)
        # create_all(skip_engine=0) creates the suricata pair; remove it too so
        # this scenario really exercises "both aggregate veths are absent".
        scenario.engines[0].destroy()
        scenario.engines[1].destroy()
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        frames = [
            udp_ipv4_frame(
                destination, source, IN_SRC, IN_DST, 41000, 42000,
                payload_for("BOTH", sequence, 48))
            for sequence in range(30)
        ]
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode="all", archive="all",
        )

        def assertions(context, scenario, tag, code, log):
            starts = veth_starts(log)
            for name in ("engine-zeek", "engine-suricata"):
                check(starts[name].get("status") == "failed",
                      "{}: {} did not fail: {}".format(tag, name, starts))
            check(
                "no veth engine path could be started" in log,
                "{}: missing the explicit no-veth-engine warning:\n{}".format(
                    tag, log),
            )
            complete = veth_complete(log)
            assert_veth_counters(
                complete, evaluated=len(frames), passed=len(frames),
                filtered=0, non_ip=0, non_ip_dropped=0, label=tag,
            )
            check(complete.get("failed") == "true",
                  "{}: veth_complete failed is {!r}".format(
                      tag, complete.get("failed")))
            engines = veth_engine_lines(log)
            for name in ("engine-zeek", "engine-suricata"):
                check(int(engines[name]["engine_failed_skipped"]) == len(frames),
                      "{}: {} engine_failed_skipped is {}".format(
                          tag, name, engines[name].get("engine_failed_skipped")))
            assert_engine_conservation(engines, len(frames), tag)
            assert_pcapng_frames(output, frames, label=tag)
            assert_meta_and_stats(
                output, stats, len(frames),
                "native" if "mode=native" in log else "generic",
                scenario.mirror.host_if,
            )

        run_capture_case(
            context, scenario, tag, config, expected_exit=4, frames=frames,
            interval=0.005, extra_check=assertions,
        )
        return {
            "frames": len(frames),
            "pcapng_packets": len(frames),
            "exit_code": 4,
            "engines": "both failed",
        }
    finally:
        scenario.close()


def scenario_engine_removal(context):
    scenario = Scenario(context, "s4r")
    tag = "s4r-removal"
    try:
        scenario.create_all()
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        frames = [
            udp_ipv4_frame(
                destination, source, IN_SRC, IN_DST, 41000, 42000,
                payload_for("REM", sequence, 48))
            for sequence in range(80)
        ]
        zeek = scenario.start_receiver(0, len(frames), tag, timeout=60)
        suricata = scenario.start_receiver(
            1, len(frames), tag, timeout=8, allow_timeout=True)
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode="all", archive="all",
        )
        scenario.start_capture(config, tag)
        scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        send_frames_from_mirror(
            context, scenario.mirror, frames[:40], tag, 0.005)
        wait_for_veth_sent(scenario.capture, 80, 30)
        run(["ip", "link", "del", "nsmbit-suricata"])
        send_frames_from_mirror(
            context, scenario.mirror, frames[40:], tag, 0.005)
        check(zeek.wait(90) == 0, "{}: zeek receiver failed:\n{}".format(tag, zeek.log()))
        suricata.wait(30)
        wait_for_capture_packets(scenario.capture, len(frames), 30)
        code, log = finish_capture(scenario.capture, tag, 60)
        check(code == 4, "{}: capture exited {}, expected 4:\n{}".format(tag, code, log))
        engines = veth_engine_lines(log)
        check(engines["engine-zeek"].get("state") == "ok",
              "{}: zeek state is {}".format(tag, engines["engine-zeek"]))
        check(engines["engine-suricata"].get("state") == "failed",
              "{}: suricata state is {}".format(tag, engines["engine-suricata"]))
        error = (engines["engine-suricata"].get("error") or "") + log
        check(
            "removed" in error or "send failed" in error or "ENODEV" in error,
            "{}: removal error is not explicit:\n{}".format(tag, error),
        )
        check(int(engines["engine-zeek"]["sent"]) == len(frames),
              "{}: zeek sent {} of {}".format(
                  tag, engines["engine-zeek"]["sent"], len(frames)))
        assert_engine_conservation(engines, len(frames), tag)
        assert_receiver_matches(zeek, frames, tag)
        assert_pcapng_frames(output, frames, label=tag)
        assert_meta_and_stats(
            output, stats, len(frames),
            "native" if "mode=native" in log else "generic",
            scenario.mirror.host_if,
        )
        suricata_observed = None
        if os.path.exists(suricata.receiver_json):
            suricata_observed = stage1.read_json(
                suricata.receiver_json).get("received")
        return {
            "frames": len(frames),
            "zeek_sent": int(engines["engine-zeek"]["sent"]),
            "suricata_state": "failed",
            "pcapng_packets": len(frames),
            "exit_code": 4,
            "suricata_observed": suricata_observed,
        }
    finally:
        scenario.close()


def scenario_mtu_mismatch(context):
    scenario = Scenario(context, "s4u")
    tag = "s4u-mtu"
    try:
        scenario.create_all(engine_mtus=[1500, 1500])
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        small = [
            udp_ipv4_frame(
                destination, source, IN_SRC, IN_DST, 41000, 42000,
                payload_for("MTU", sequence, 48))
            for sequence in range(5)
        ]
        output = context.art("{}-reject.pcapng".format(tag))
        stats = context.art("{}-reject.stats.jsonl".format(tag))
        config = write_config(
            context, tag + "-reject", output, stats,
            interface=scenario.mirror.host_if, filter_mode="all", archive="all",
        )
        scenario.start_capture(config, tag + "-reject")
        scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        send_frames_from_mirror(context, scenario.mirror, small, tag, 0.01)
        wait_for_capture_packets(scenario.capture, len(small), 30)
        code, log = finish_capture(scenario.capture, tag + "-reject", 60)
        check(code == 4, "{}: MTU mismatch exited {}, expected 4:\n{}".format(
            tag, code, log))
        starts = veth_starts(log)
        for name in ("engine-zeek", "engine-suricata"):
            check(starts[name].get("status") == "failed",
                  "{}: {} MTU mismatch did not fail: {}".format(tag, name, starts))
            check("MTU 1500 cannot carry snaplen 9000" in log,
                  "{}: MTU error is missing the exact sizes:\n{}".format(tag, log))
        engines = veth_engine_lines(log)
        for name in ("engine-zeek", "engine-suricata"):
            check(int(engines[name]["engine_failed_skipped"]) == len(small),
                  "{}: {} engine_failed_skipped is {}".format(
                      tag, name, engines[name].get("engine_failed_skipped")))
        assert_engine_conservation(engines, len(small), tag)
        assert_pcapng_frames(output, small, label=tag + "-reject")
        assert_meta_and_stats(
            output, stats, len(small),
            "native" if "mode=native" in log else "generic",
            scenario.mirror.host_if,
        )

        # mtu_check=false: the path starts and each oversized copy is counted
        # as mtu_errors instead of disappearing.
        output2 = context.art("{}-allowed.pcapng".format(tag))
        stats2 = context.art("{}-allowed.stats.jsonl".format(tag))
        config2 = write_config(
            context, tag + "-allowed", output2, stats2,
            interface=scenario.mirror.host_if, filter_mode="all",
            archive="all", mtu_check=False,
        )
        big = jumbo_frame(destination, source, (), "MTUJ")
        scenario.start_capture(config2, tag + "-allowed")
        scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        send_frames_from_mirror(context, scenario.mirror, [big], tag, 0.0)
        wait_for_capture_packets(scenario.capture, 1, 30)
        wait_for_veth_evaluated(scenario.capture, 1, 30)
        code, log = finish_capture(scenario.capture, tag + "-allowed", 60)
        check(code == 0, "{}: mtu_check=false exited {}:\n{}".format(
            tag, code, log))
        engines = veth_engine_lines(log)
        for name in ("engine-zeek", "engine-suricata"):
            check(int(engines[name]["mtu_errors"]) == 1,
                  "{}: {} mtu_errors is {}".format(
                      tag, name, engines[name].get("mtu_errors")))
        assert_engine_conservation(engines, 1, tag)
        assert_pcapng_frames(output2, [big], label=tag + "-allowed")
        return {
            "reject_exit": 4,
            "reject_error": "MTU 1500 cannot carry snaplen 9000",
            "allowed_exit": 0,
            "mtu_errors": 1,
            "pcapng_packets": 1,
        }
    finally:
        scenario.close()


def scenario_permission(context):
    tag = "s4p-permission"
    output = context.art("{}.pcapng".format(tag))
    command = [
        "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
        context.probe, "capture",
        "--iface", "lo",
        "--output", output,
        "--duration", "1",
        "--reserve-size", "0",
    ]
    try:
        result = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            timeout=60,
        )
    except FileNotFoundError:
        command[0:4] = ["runuser", "-u", "nobody", "--"]
        result = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            timeout=60,
        )
    check(
        result.returncode == 3,
        "{}: unprivileged capture exited {}, expected 3:\n{}".format(
            tag, result.returncode, result.stdout),
    )
    check(
        "administrator privileges" in result.stdout
        or "CAP_BPF" in result.stdout or "sudo" in result.stdout,
        "{}: permission error is not explicit:\n{}".format(tag, result.stdout),
    )
    check(
        not os.path.exists(output),
        "{}: unprivileged capture created {}".format(tag, output),
    )
    return {
        "exit_code": 3,
        "message": "administrator privileges / CAP_BPF / sudo",
        "files_created": False,
    }


def scenario_backpressure(context):
    check(context.slow_sendto is not None,
          "backpressure needs --slow-sendto (test-only LD_PRELOAD)")
    scenario = Scenario(context, "s4q")
    tag = "s4q-backpressure"
    frame_count = 2000
    try:
        scenario.create_all()
        counters = [
            scenario.start_counter(index, tag, ethertype="0x0800")
            for index in range(2)
        ]
        output = context.art("{}.pcapng".format(tag))
        stats = context.art("{}.stats.jsonl".format(tag))
        config = write_config(
            context, tag, output, stats,
            interface=scenario.mirror.host_if, filter_mode="all", archive="all",
            queue_depth=16,
        )
        env = os.environ.copy()
        env["LD_PRELOAD"] = context.slow_sendto
        env["NSMBIT_SLOW_SENDTO_US"] = "5000"
        scenario.start_capture(config, tag, env=env)
        scenario.capture.wait_startup(30)
        scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
        destination = mac_bytes(base.HOST_MAC)
        source = mac_bytes(base.NS_MAC)
        frames = [
            udp_ipv4_frame(
                destination, source, IN_SRC, IN_DST, 41000, 42000,
                payload_for("BP", sequence, 48))
            for sequence in range(frame_count)
        ]
        started = time.monotonic()
        send_frames_from_mirror(context, scenario.mirror, frames, tag, 0.0)
        send_seconds = time.monotonic() - started
        wait_for_capture_packets(scenario.capture, frame_count, 20)
        code, log = finish_capture(scenario.capture, tag, 60)
        check(code == 0, "{}: capture exited {}:\n{}".format(tag, code, log))
        complete = veth_complete(log)
        assert_veth_counters(
            complete, evaluated=frame_count, passed=frame_count, filtered=0,
            non_ip=0, non_ip_dropped=0, label=tag,
        )
        engines = veth_engine_lines(log)
        losses = {}
        for name in ("engine-zeek", "engine-suricata"):
            fields = engines[name]
            check(int(fields["queue_dropped"]) > 0,
                  "{}: {} queue_dropped is {}; the bounded queue never filled".format(
                      tag, name, fields.get("queue_dropped")))
            check(int(fields["sent"]) < frame_count,
                  "{}: {} sent every frame despite the slow send path".format(
                      tag, name))
            assert_engine_conservation(engines, frame_count, tag)
            losses[name] = {
                "sent": int(fields["sent"]),
                "queue_dropped": int(fields["queue_dropped"]),
                "send_errors": int(fields["send_errors"]),
                "shutdown_queue_dropped": int(fields["shutdown_queue_dropped"]),
            }
        assert_pcapng_frames(output, frames, label=tag)
        assert_meta_and_stats(
            output, stats, frame_count,
            "native" if "mode=native" in log else "generic",
            scenario.mirror.host_if,
        )
        counts = {}
        for counter in counters:
            counter.stop()
            counts[counter.counter_index] = counter.log().strip().splitlines()[-1]
        return {
            "frames": frame_count,
            "send_seconds": send_seconds,
            "pcapng_packets": frame_count,
            "capture_not_blocked": True,
            "losses": losses,
            "receiver_lines": counts,
        }
    finally:
        scenario.close()


# ---------------------------------------------------------------------------
# Scenario: throughput records
# ---------------------------------------------------------------------------


def process_cpu_ticks(pid):
    with open("/proc/{}/stat".format(pid), "r", encoding="utf-8") as handle:
        fields = handle.read().split()
    # utime and stime are fields 14 and 15 (1-based) after the comm field.
    return int(fields[13]) + int(fields[14])


def clock_ticks():
    return os.sysconf("SC_CLK_TCK")


def run_flood(context, scenario, frame_len, seconds, rate_pps):
    engine_frame = scenario.mirror.ns_if
    command = [
        "ip", "netns", "exec", scenario.mirror.ns,
        context.raw_flood, engine_frame, base.NS_MAC,
        base.HOST_MAC, str(frame_len), str(seconds),
    ]
    if rate_pps:
        command.append(str(rate_pps))
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        timeout=120,
    )
    check(
        result.returncode == 0,
        "raw_flood exited {}:\n{}".format(result.returncode, result.stdout),
    )
    fields = parse_fields(result.stdout.strip().splitlines()[-1])
    return {
        "sent": int(fields.get("sent", "0")),
        "send_errors": int(fields.get("send_errors", "0")),
        "output": result.stdout,
    }


def start_throughput_scenario(context, scenario, tag, frame_len):
    check(context.frame_counter is not None,
          "throughput needs --frame-counter (test-only C receiver)")
    check(context.raw_flood is not None,
          "throughput needs --raw-flood (test-only C sender)")
    counters = [scenario.start_counter(index, tag) for index in range(2)]
    output = context.scratch_path("{}.pcapng".format(tag))
    stats = context.scratch_path("{}.stats.jsonl".format(tag))
    config = context.scratch_path("{}.toml".format(tag))
    write_text_private(
        config,
        build_config_text(
            context, output, stats,
            interface=scenario.mirror.host_if, filter_mode="all", archive="all",
            queue_depth=65536, max_file_size="100GB",
        ),
    )
    scenario.start_capture(config, tag)
    scenario.capture.wait_startup(30)
    scenario.wait_veth_started(["engine-zeek", "engine-suricata"])
    return counters, output, stats


def record_throughput_evidence(context, tag, output, stats, complete,
                               engines, flood, cpu_cores, elapsed_seconds,
                               send_seconds=None, extra=None):
    if send_seconds is None:
        send_seconds = elapsed_seconds
    meta = stage1.read_json(stage1.meta_path(output))
    passed = int(complete.get("passed", "0"))
    engine_record = {}
    for name in ("engine-zeek", "engine-suricata"):
        fields = engines[name]
        engine_record[name] = {
            key: int(fields.get(key, "0"))
            for key in (
                "sent", "queue_dropped", "send_errors", "mtu_errors",
                "shutdown_queue_dropped", "engine_failed_skipped",
                "latency_p50_upper_ns", "latency_p99_upper_ns", "latency_max_ns",
            )
        }
    record = {
        "frame_bytes": flood.get("frame_bytes"),
        "sent": flood["sent"],
        "send_errors": flood["send_errors"],
        "send_seconds": send_seconds,
        "send_pps": flood["sent"] / max(send_seconds, 1e-9),
        "bitrate_bits_per_second": (
            flood["sent"] * flood.get("frame_bytes", 0) * 8
            / max(send_seconds, 1e-9)
        ),
        "cpu_cores": cpu_cores,
        "captured": meta.get("stats", {}).get("packets"),
        "drops": meta.get("stats", {}).get("drops"),
        "shutdown_drops": meta.get("stats", {}).get("shutdown_drops"),
        "evaluated": int(complete.get("evaluated", "0")),
        "passed": passed,
        "engine": engine_record,
        "exit_reason": meta.get("exit_reason"),
        "os_label": context.os_label,
        "build_label": context.build_label,
        "note": (
            "GitHub-hosted veth functional record. 1G means 1500-byte frames "
            "paced at 81k pps; it is not a real NIC. 10G line-rate acceptance "
            "is deferred to real hardware; the oversubscription record only "
            "shows that loss is visible in the counters."
        ),
    }
    if extra:
        record.update(extra)
    write_json(context.art("{}-record.json".format(tag)), record)
    # The pcapng is huge and is intentionally left in the scratch directory;
    # only the product meta/stats evidence is uploaded.
    for suffix in (".meta.json", ".stats.jsonl"):
        source = output[:-len(".pcapng")] + suffix
        if os.path.exists(source):
            shutil.copy2(source, context.art(os.path.basename(source)))
    return record


def scenario_throughput_1g(context):
    scenario = Scenario(context, "s4g")
    tag = "s4g-1g"
    try:
        scenario.create_all()
        counters, output, stats = start_throughput_scenario(
            context, scenario, tag, 1500)
        pid = scenario.capture.pid
        ticks_before = process_cpu_ticks(pid)
        started = time.monotonic()
        flood_started = time.monotonic()
        flood = run_flood(context, scenario, 1500, 2.0, 81000)
        flood_seconds = time.monotonic() - flood_started
        flood["frame_bytes"] = 1500
        def accounted():
            if scenario.capture.process.poll() is not None:
                return True
            for fields in capture_stats_lines(scenario.capture.log()):
                if int(fields.get("packets", "0")) + int(
                        fields.get("drops", "0")) >= flood["sent"]:
                    return True
            return False
        wait_until(accounted, 60, "capture to account for the 1G record")
        elapsed = time.monotonic() - started
        ticks_after = process_cpu_ticks(pid)
        cpu_cores = ((ticks_after - ticks_before) / float(clock_ticks())
                     / max(elapsed, 1e-9))
        if scenario.capture.process.poll() is None:
            code, log = finish_capture(scenario.capture, tag, 120)
        else:
            code = scenario.capture.wait(120)
            log = scenario.capture.log()
        check(code == 0, "{}: capture exited {}:\n{}".format(tag, code, log))
        complete = veth_complete(log)
        check(complete is not None, "{}: no veth_complete".format(tag))
        engines = veth_engine_lines(log)
        meta = stage1.read_json(stage1.meta_path(output))
        captured = int(meta["stats"]["packets"])
        drops = int(meta["stats"]["drops"])
        shutdown_drops = int(meta["stats"].get("shutdown_drops", 0))
        check(
            captured + drops + shutdown_drops == flood["sent"],
            "{}: captured {} + drops {} + shutdown_drops {} != sent {}:\n{}".format(
                tag, captured, drops, shutdown_drops, flood["sent"], log),
        )
        check(int(complete["evaluated"]) == captured,
              "{}: veth evaluated {} != captured {}".format(
                  tag, complete.get("evaluated"), captured))
        check(int(complete["passed"]) == captured,
              "{}: veth passed {} != captured {}".format(
                  tag, complete.get("passed"), captured))
        for name in ("engine-zeek", "engine-suricata"):
            assert_engine_conservation(engines, captured, tag)
        record = record_throughput_evidence(
            context, tag, output, stats, complete, engines, flood,
            cpu_cores, elapsed, send_seconds=flood_seconds,
            extra={"captured_plus_drops_equals_sent": True},
        )
        for counter in counters:
            counter.stop()
        print(
            "[throughput-1g] sent={} pps={:.0f} cpu_cores={:.2f} captured={} "
            "drops={} engine_sent={}".format(
                flood["sent"], record["send_pps"], cpu_cores, captured, drops,
                {name: record["engine"][name]["sent"] for name in record["engine"]}),
            flush=True,
        )
        return record
    finally:
        scenario.close()


def scenario_oversubscription_record(context):
    scenario = Scenario(context, "s4o")
    tag = "s4o-burst"
    try:
        scenario.create_all()
        counters, output, stats = start_throughput_scenario(
            context, scenario, tag, 64)
        pid = scenario.capture.pid
        ticks_before = process_cpu_ticks(pid)
        started = time.monotonic()
        flood_started = time.monotonic()
        flood = run_flood(context, scenario, 64, 1.0, 1488000)
        flood_seconds = time.monotonic() - flood_started
        flood["frame_bytes"] = 64
        deadline = time.monotonic() + 30
        def finished_or_accounted():
            if scenario.capture.process.poll() is not None:
                return True
            for fields in capture_stats_lines(scenario.capture.log()):
                if int(fields.get("packets", "0")) + int(
                        fields.get("drops", "0")) >= flood["sent"]:
                    return True
            return False
        wait_until(finished_or_accounted, 30, "burst record to settle")
        elapsed = time.monotonic() - started
        ticks_after = process_cpu_ticks(pid)
        cpu_cores = ((ticks_after - ticks_before) / float(clock_ticks())
                     / max(elapsed, 1e-9))
        if scenario.capture.process.poll() is None:
            code, log = finish_capture(scenario.capture, tag, 120)
        else:
            code = scenario.capture.wait(120)
            log = scenario.capture.log()
        check(
            code in (0, 5),
            "{}: capture exited {}; expected 0 or the documented resource-limit "
            "5:\n{}".format(tag, code, log),
        )
        complete = veth_complete(log)
        check(complete is not None,
              "{}: no veth_complete line; loss would be invisible:\n{}".format(
                  tag, log))
        engines = veth_engine_lines(log)
        meta = stage1.read_json(stage1.meta_path(output))
        if code == 5:
            check(meta.get("exit_reason") == "resource_limit",
                  "{}: exit 5 did not report resource_limit: {!r}".format(
                      tag, meta.get("exit_reason")))
        evaluated = int(complete.get("evaluated", "0"))
        for name in ("engine-zeek", "engine-suricata"):
            assert_engine_conservation(engines, evaluated, tag)
            for key in ("sent", "queue_dropped", "send_errors", "mtu_errors",
                        "shutdown_queue_dropped"):
                check(engines[name].get(key, "").isdigit(),
                      "{}: engine {} {} is not an integer: {}".format(
                          tag, name, key, engines[name].get(key)))
        record = record_throughput_evidence(
            context, tag, output, stats, complete, engines, flood,
            cpu_cores, elapsed, send_seconds=flood_seconds,
            extra={
                "informational": True,
                "exit_code": code,
                "silent_loss": False,
                "accounting": (
                    "evaluated = passed + filtered + non_ip_dropped + "
                    "parse_failure_dropped; every engine's sent + loss "
                    "counters equals evaluated"
                ),
            },
        )
        for counter in counters:
            counter.stop()
        print(
            "[oversubscription] sent={} pps={:.0f} cpu_cores={:.2f} "
            "captured={} drops={} exit={} engine_losses={}".format(
                flood["sent"], record["send_pps"], cpu_cores,
                record["captured"], record["drops"], code,
                {name: record["engine"][name]["queue_dropped"]
                 for name in record["engine"]}),
            flush=True,
        )
        return record
    finally:
        scenario.close()


# ---------------------------------------------------------------------------
# Dispatch
# ---------------------------------------------------------------------------


SCENARIOS = {
    "config-matrix": scenario_config_matrix,
    "dual-copy": scenario_dual_copy,
    "bidirectional": scenario_bidirectional,
    "filter-matrix": scenario_filter_matrix,
    "truncated-header": scenario_truncated_header,
    "no-l3-release": scenario_no_l3_release,
    "vlan-jumbo": scenario_vlan_jumbo,
    "timestamp": scenario_timestamp,
    "missing-engine": scenario_missing_engine,
    "both-engine-failure": scenario_both_engine_failure,
    "engine-removal": scenario_engine_removal,
    "mtu-mismatch": scenario_mtu_mismatch,
    "permission": scenario_permission,
    "backpressure": scenario_backpressure,
    "throughput-1g": scenario_throughput_1g,
    "oversubscription-record": scenario_oversubscription_record,
}

UNPRIVILEGED_SCENARIOS = {"config-matrix"}


def build_parser():
    parser = argparse.ArgumentParser(
        description="stage-4 aggregate-veth delivery e2e tests")
    parser.add_argument("--nsmbit", required=True)
    parser.add_argument("--artifacts", required=True)
    parser.add_argument(
        "--scenario", action="append", choices=sorted(SCENARIOS),
        dest="scenarios", required=True,
    )
    parser.add_argument("--slow-sendto",
                        help="LD_PRELOAD that slows AF_PACKET sendto (backpressure)")
    parser.add_argument("--raw-flood",
                        help="C frame flooder used by the throughput records")
    parser.add_argument("--frame-counter",
                        help="C frame counter used by the throughput records")
    parser.add_argument("--os-label", default=os.uname().release)
    parser.add_argument("--build-label", default="")
    return parser


def main():
    args = build_parser().parse_args()
    if not os.path.isfile(args.nsmbit) or not os.access(args.nsmbit, os.X_OK):
        print("error: nsmbit binary is missing or not executable: {}".format(
            args.nsmbit), file=sys.stderr)
        return 2
    if os.geteuid() != 0 and not set(args.scenarios).issubset(
            UNPRIVILEGED_SCENARIOS):
        print(
            "error: this test creates netns/veth and needs root for every "
            "scenario except {}".format(sorted(UNPRIVILEGED_SCENARIOS)),
            file=sys.stderr,
        )
        return 2
    os.makedirs(args.artifacts, mode=0o700, exist_ok=True)
    os.chmod(args.artifacts, 0o700)
    context = Context(args)
    stage1.TOOL_VERSION = stage1.probe_tool_version(context.probe)
    if os.geteuid() == 0:
        base.prepare_host()

    results = []
    try:
        for name in args.scenarios:
            try:
                details = SCENARIOS[name](context)
                results.append({
                    "scenario": name, "status": "pass", "details": details,
                })
                print("[PASS] {}: {}".format(
                    name, json.dumps(details, sort_keys=True)),
                    flush=True)
            except Exception as error:  # noqa: BLE001 - every failure is recorded
                results.append({
                    "scenario": name, "status": "fail", "error": str(error),
                    "traceback": traceback.format_exc(),
                })
                print("[FAIL] {}: {}".format(name, error), flush=True)
    finally:
        shutil.rmtree(context.scratch, ignore_errors=True)

    summary = {
        "os_label": args.os_label,
        "build_label": args.build_label,
        "kernel": os.uname().release,
        "nsmbit": context.probe,
        "scenarios": [
            {"scenario": item["scenario"], "status": item["status"]}
            for item in results
        ],
        "failures": [
            item["scenario"] for item in results if item["status"] != "pass"
        ],
    }
    write_json(os.path.join(args.artifacts, "results.json"), results)
    write_json(os.path.join(args.artifacts, "summary.json"), summary)
    failures = [item for item in results if item["status"] != "pass"]
    print("stage4 e2e summary: {} scenario(s), {} failure(s)".format(
        len(results), len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
