#!/usr/bin/env python3
"""Stage-2 end-to-end tests: config-file equivalence and P2-4 overload control.

Scenarios:
  config-compare
      The same 300 numbered UDP datagrams are captured twice: once with only
      command-line flags and once with only a TOML `--config` file carrying the
      equivalent settings. Packet count, payload bytes, sequence order, frame
      lengths and the meta/stats contract must be identical. A shipped example
      file is covered separately by stage2_config.py.

  overload
      A test-only C flooder (tests/e2e/raw_flood.c) keeps the ring buffer under
      sustained load while a non-matching userspace filter rejects every frame.
      * SIGINT and SIGTERM must finalise and exit promptly (bounded, measured),
        not only after the flood stops (issue #10 / P2-4).
      * `--duration` must stop within its bound plus a small finalisation
        allowance, while the flood is still running.
      * Periodic stats events must keep appearing at the configured interval
        under load (no multi-second pause).
      Wait conditions are event-based (stats lines, process state); no fixed
      sleep is used to hide a race.

There is no skip path. Failures leave logs and pcapng/meta/stats artifacts in
the artifact directory.
"""

import argparse
import json
import os
import signal
import struct
import subprocess
import sys
import time
import traceback

import stage1_e2e as stage1
import xdp_e2e as base
from pcapng import parse_pcapng
from xdp_e2e import (
    HOST_IP,
    HOST_MAC,
    NET_HELPER,
    NS_IP,
    NS_MAC,
    UDP_PORT,
    HelperProcess,
    VethTopology,
    check,
    parse_fields,
    run,
    wait_until,
    write_json,
)

UDP_COUNT = 300
MATCH_FILTER = "proto=udp,dst_port={}".format(UDP_PORT)
NO_MATCH_FILTER = "proto=tcp,dst_port=9"
SIGNAL_ALLOWANCE_SECONDS = 8.0
DURATION_SECONDS = 5
DURATION_ALLOWANCE_SECONDS = 8.0
FLOOD_FRAME_LEN = 60
FLOOD_PROCESSES = 4


class Context:
    def __init__(self, args):
        self.probe = os.path.abspath(args.nsmbit)
        self.probe_style = "subcommand"
        self.artifacts = os.path.abspath(args.artifacts)
        self.os_label = args.os_label
        self.suffix = "{:04x}".format(os.getpid() & 0xFFFF)
        self.flood = os.path.abspath(args.flood) if args.flood else None

    def art(self, name):
        return os.path.join(self.artifacts, name)


def write_text_private(path, text):
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)


def toml_string(value):
    return json.dumps(value)


def write_config_with_iface(path, text, iface):
    write_text_private(path, text.replace("__IFACE__", iface))


def start_with_arguments(context, arguments, log_name):
    return base.CaptureProcess(context, arguments, context.art(log_name))


def stats_lines(capture):
    return [
        parse_fields(line)
        for line in capture.log().splitlines()
        if line.startswith("stats ")
    ]


def filtered_count(fields):
    raw = fields.get("filtered", "0")
    check(raw.isdigit(), "stats filtered is not numeric: {!r}".format(raw))
    return int(raw)


def wait_for_stats_under_load(capture, minimum_filtered, minimum_lines, timeout):
    def ready():
        lines = stats_lines(capture)
        if len(lines) < minimum_lines:
            return False
        return filtered_count(lines[-1]) >= minimum_filtered

    return wait_until(
        ready,
        timeout,
        "at least {} stats lines with {} filtered records".format(
            minimum_lines, minimum_filtered
        ),
    )


def assert_stats_gap_bounded(capture, label, maximum_gap=2):
    lines = stats_lines(capture)
    check(len(lines) >= 2,
          "{}: expected at least 2 periodic stats lines under load, got {}:\n{}".format(
              label, len(lines), capture.log()))
    elapsed = [int(fields["elapsed_seconds"]) for fields in lines]
    check(elapsed == sorted(elapsed),
          "{}: stats elapsed_seconds went backwards: {}".format(label, elapsed))
    gaps = [later - earlier for earlier, later in zip(elapsed, elapsed[1:])]
    check(gaps and max(gaps) <= maximum_gap,
          "{}: periodic stats paused for more than {}s under load: {}".format(
              label, maximum_gap, elapsed))
    check(all(gap >= 1 for gap in gaps),
          "{}: stats events are closer than one interval: {}".format(label, elapsed))
    return elapsed


def udp_frames(output):
    info = parse_pcapng(output)
    check(info["has_shb"], "pcapng has no section header block")
    check(info["interfaces"] and info["interfaces"][0]["link_type"] == 1,
          "pcapng is not Ethernet: {}".format(info["interfaces"]))
    sequences = []
    payloads = []
    lengths = []
    previous_timestamp = -1
    for index, packet in enumerate(info["packets"]):
        frame = packet["data"]
        parsed = base.parse_udp_frame(frame)
        check(parsed is not None,
              "record {} is not an IPv4/UDP frame: {}".format(
                  index, frame[:32].hex()))
        _source_port, destination_port, payload = parsed
        check(destination_port == UDP_PORT,
              "record {} destination port is {}".format(index, destination_port))
        check(len(payload) >= 8, "record {} payload is too short".format(index))
        sequences.append(struct.unpack(">I", payload[4:8])[0])
        payloads.append(payload)
        lengths.append((packet["captured_len"], packet["original_len"]))
        check(packet["timestamp_us"] >= previous_timestamp,
              "record {} timestamp went backwards".format(index))
        previous_timestamp = packet["timestamp_us"]
    return {
        "sequences": sequences,
        "payloads": payloads,
        "lengths": lengths,
        "packets": len(info["packets"]),
    }


def scenario_config_compare(context):
    topology = VethTopology(context, "c2", mtu=9000)
    receiver = None
    capture = None
    try:
        topology.create()
        runs = {}
        for mode in ("cli", "config"):
            output = context.art("config-compare-{}.pcapng".format(mode))
            stats = context.art("config-compare-{}.stats.jsonl".format(mode))
            ready = context.art("config-compare-{}.receiver.ready".format(mode))
            receiver_json = context.art(
                "config-compare-{}.receiver.json".format(mode))
            if mode == "cli":
                arguments = [
                    "--iface", topology.host_if,
                    "--output", output,
                    "--duration", "30",
                    "--snaplen", "9000",
                    "--reserve-size", "0",
                    "--ring-buffer", "64MB",
                    "--stats-json", stats,
                    "--stats-interval", "1",
                    "--filter", MATCH_FILTER,
                ]
            else:
                config_path = context.art("config-compare.toml")
                config_text = "\n".join([
                    "iface = {}".format(toml_string("__IFACE__")),
                    "output = {}".format(toml_string(output)),
                    "snaplen = 9000",
                    "duration = 30",
                    'max_file_size = "10GB"',
                    'reserve_size = "0"',
                    'ring_buffer = "64MB"',
                    "stats = true",
                    "stats_path = {}".format(toml_string(stats)),
                    "stats_interval = 1",
                    "filter = {}".format(toml_string(MATCH_FILTER)),
                ]) + "\n"
                write_config_with_iface(
                    config_path, config_text, topology.host_if)
                arguments = ["--config", config_path]

            receiver = HelperProcess(
                context,
                [
                    "recv-udp",
                    "--bind", HOST_IP,
                    "--port", str(UDP_PORT),
                    "--count", str(UDP_COUNT),
                    "--timeout", "60",
                    "--out", receiver_json,
                    "--ready-file", ready,
                ],
                context.art("config-compare-{}.receiver.log".format(mode)),
            )
            receiver.wait_ready(ready, 20)

            capture = start_with_arguments(
                context, arguments,
                "config-compare-{}.log".format(mode),
            )
            fields = stage1.startup_fields(
                capture, topology.host_if, 9000, stage1.RING_64)
            check(fields.get("filter") == MATCH_FILTER,
                  "{} startup filter is {!r}, expected {!r}".format(
                      mode, fields.get("filter"), MATCH_FILTER))

            run([
                "ip", "netns", "exec", topology.ns, sys.executable, NET_HELPER,
                "send-udp", "--src", NS_IP, "--dst", HOST_IP,
                "--port", str(UDP_PORT), "--count", str(UDP_COUNT),
                "--payload-len", "64",
            ])
            check(receiver.wait(60) == 0,
                  "{}: the peer did not receive every original:\n{}".format(
                      mode, receiver.log()))
            stage1.wait_for_stats_packets(capture, UDP_COUNT, 30)
            capture.send_signal(signal.SIGTERM)
            code = capture.wait(30)
            log = capture.log()
            check(code == 0, "{} capture exited {}:\n{}".format(mode, code, log))
            summary = base.summary_from_log(log)
            check(summary is not None, "{} has no capture_complete".format(mode))
            check(summary.get("reason") == "signal",
                  "{} reason is {!r}".format(mode, summary.get("reason")))
            check(summary.get("packets") == str(UDP_COUNT),
                  "{} summary packets is {!r}".format(
                      mode, summary.get("packets")))
            check(summary.get("drops") == "0",
                  "{} summary drops is {!r}".format(mode, summary.get("drops")))

            parsed = udp_frames(output)
            check(parsed["packets"] == UDP_COUNT,
                  "{} pcapng has {} packets".format(mode, parsed["packets"]))
            check(parsed["sequences"] == list(range(UDP_COUNT)),
                  "{} sequence order is wrong; first 16: {}".format(
                      mode, parsed["sequences"][:16]))
            for index, payload in enumerate(parsed["payloads"]):
                check(payload == base.payload_for(index, len(payload)),
                      "{} payload {} does not match the sender".format(mode, index))

            meta = stage1.assert_final_meta(
                stage1.meta_path(output), UDP_COUNT, "signal", fields["mode"],
                topology.host_if, expected_drops=0,
                expected_filter=MATCH_FILTER,
                expected_ring_bytes=stage1.RING_64, expected_snaplen=9000,
            )
            stage1.assert_stats_events(stats, meta, "signal", UDP_COUNT)
            check(meta.get("files", {}).get("pcapng") == output,
                  "{} meta files.pcapng is {!r}, expected {!r}".format(
                      mode, meta.get("files", {}).get("pcapng"), output))
            check(meta.get("files", {}).get("stats_jsonl") == stats,
                  "{} meta files.stats_jsonl is {!r}, expected {!r}".format(
                      mode, meta.get("files", {}).get("stats_jsonl"), stats))
            stage1.assert_file_mode(output, 0o600, "{} pcapng".format(mode))
            stage1.assert_clean_interface(topology, "config-compare-{}".format(mode))
            runs[mode] = {
                "frames": parsed,
                "meta": meta,
                "stats_events": stage1.read_events(stats),
                "fields": fields,
            }
            capture = None
            receiver = None

        cli = runs["cli"]
        configured = runs["config"]
        for key in ("sequences", "payloads", "lengths", "packets"):
            check(cli["frames"][key] == configured["frames"][key],
                  "config mode differs from CLI mode in {}: {} vs {}".format(
                      key,
                      str(cli["frames"][key])[:200],
                      str(configured["frames"][key])[:200],
                  ))

        for key in ("interface", "xdp_mode", "promisc", "snaplen",
                    "ring_buffer_bytes", "exit_reason", "filter"):
            check(cli["meta"].get(key) == configured["meta"].get(key),
                  "config meta {} is {!r}, CLI meta is {!r}".format(
                      key, configured["meta"].get(key), cli["meta"].get(key)))
        for key in ("packets", "drops"):
            check(cli["meta"]["stats"].get(key)
                  == configured["meta"]["stats"].get(key),
                  "config meta stats.{} differs from CLI".format(key))

        cli_start = cli["stats_events"][0]
        configured_start = configured["stats_events"][0]
        for key in ("interface", "xdp_mode", "snaplen", "filter"):
            check(cli_start.get(key) == configured_start.get(key),
                  "config stats start {} is {!r}, CLI is {!r}".format(
                      key, configured_start.get(key), cli_start.get(key)))
        cli_stop = cli["stats_events"][-1]
        configured_stop = configured["stats_events"][-1]
        for key in ("exit_reason", "stats"):
            check(cli_stop.get(key) == configured_stop.get(key),
                  "config stats stop {} differs from CLI".format(key))

        return {
            "packets": UDP_COUNT,
            "cli_mode": cli["fields"]["mode"],
            "config_mode": configured["fields"]["mode"],
            "config_matches_cli": True,
        }
    finally:
        if capture is not None:
            capture.stop()
        if receiver is not None:
            receiver.stop()
        topology.destroy()


class Flooder:
    def __init__(self, context, topology, index):
        self.log_path = context.art("flood-{}.log".format(index))
        # The test runs under sudo, whose default umask would make this 0644.
        # Evidence files must stay 0600 (the artifact action rejects wider).
        descriptor = os.open(
            self.log_path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
            0o600,
        )
        os.fchmod(descriptor, 0o600)
        self.handle = os.fdopen(descriptor, "wb")
        command = [
            "ip", "netns", "exec", topology.ns,
            context.flood,
            topology.ns_if,
            NS_MAC,
            HOST_MAC,
            str(FLOOD_FRAME_LEN),
            "120",
        ]
        print("+ {}".format(" ".join(command)), flush=True)
        self.process = subprocess.Popen(
            command, stdout=self.handle, stderr=subprocess.STDOUT)

    def alive(self):
        return self.process.poll() is None

    def stop(self):
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        if not self.handle.closed:
            self.handle.close()


def start_flooders(context, topology):
    check(context.flood is not None,
          "overload scenario requires --flood /path/to/raw_flood")
    check(os.path.isfile(context.flood) and os.access(context.flood, os.X_OK),
          "raw_flood is missing or not executable: {}".format(context.flood))
    return [Flooder(context, topology, index)
            for index in range(FLOOD_PROCESSES)]


def stop_flooders(flooders):
    for flooder in flooders:
        flooder.stop()


def assert_flood_alive(flooders, label):
    dead = [index for index, flooder in enumerate(flooders)
            if not flooder.alive()]
    check(not dead,
          "{}: flooder(s) {} stopped before the assertion; traffic was not "
          "sustained".format(label, dead))


def overload_capture_arguments(topology, output, stats, duration):
    return [
        "--iface", topology.host_if,
        "--output", output,
        "--duration", str(duration),
        "--snaplen", "9000",
        "--reserve-size", "0",
        "--ring-buffer", "64MB",
        "--stats-json", stats,
        "--stats-interval", "1",
        "--filter", NO_MATCH_FILTER,
    ]


def scenario_overload(context):
    topology = VethTopology(context, "o1", mtu=9000)
    capture = None
    flooders = []
    results = {}
    try:
        topology.create()

        # ---------------------------------------------------------------
        # P2-4a/b: SIGINT and SIGTERM during sustained load.
        # ---------------------------------------------------------------
        for tag, signum in (("sigint", signal.SIGINT),
                            ("sigterm", signal.SIGTERM)):
            output = context.art("overload-{}.pcapng".format(tag))
            stats = context.art("overload-{}.stats.jsonl".format(tag))
            capture = start_with_arguments(
                context,
                overload_capture_arguments(topology, output, stats, 3600),
                "overload-{}.log".format(tag),
            )
            fields = stage1.startup_fields(
                capture, topology.host_if, 9000, stage1.RING_64)
            flooders = start_flooders(context, topology)

            wait_for_stats_under_load(
                capture, minimum_filtered=5000, minimum_lines=2, timeout=30)
            assert_flood_alive(flooders, "{} before signal".format(tag))
            assert_stats_gap_bounded(capture, "{} before signal".format(tag))

            sent_at = time.monotonic()
            capture.send_signal(signum)
            code = capture.wait(30)
            signal_to_exit = time.monotonic() - sent_at
            log = capture.log()
            check(code == 0, "{} capture exited {}:\n{}".format(tag, code, log))
            check(signal_to_exit <= SIGNAL_ALLOWANCE_SECONDS,
                  "{}: capture took {:.2f}s to exit after the signal under "
                  "sustained load; the {}s bound means control checks were "
                  "starved by the ring buffer:\n{}".format(
                      tag, signal_to_exit, SIGNAL_ALLOWANCE_SECONDS, log))
            summary = base.summary_from_log(log)
            check(summary is not None, "{} has no capture_complete".format(tag))
            check(summary.get("reason") == "signal",
                  "{} reason is {!r}, expected signal".format(
                      tag, summary.get("reason")))
            check(int(summary.get("filtered", "0")) >= 5000,
                  "{}: only {} records reached the userspace filter; the "
                  "capture was not under load".format(
                      tag, summary.get("filtered")))
            assert_flood_alive(flooders,
                               "{} after exit (traffic was still running)".format(tag))

            info = parse_pcapng(output)
            check(info["packets"] == [],
                  "{}: the non-matching filter wrote {} packets".format(
                      tag, len(info["packets"])))
            meta = stage1.assert_final_meta(
                stage1.meta_path(output), 0, "signal", fields["mode"],
                topology.host_if, expected_drops=None,
                expected_filter=NO_MATCH_FILTER,
                expected_ring_bytes=stage1.RING_64, expected_snaplen=9000,
            )
            stage1.assert_stats_events(stats, meta, "signal", 0)
            stage1.assert_clean_interface(topology, "overload-{}".format(tag))
            results["{}_seconds_to_exit".format(tag)] = round(
                signal_to_exit, 3)
            results["{}_filtered".format(tag)] = int(
                summary.get("filtered", "0"))
            capture = None
            stop_flooders(flooders)
            flooders = []

        # ---------------------------------------------------------------
        # P2-4c: --duration under sustained load.
        # ---------------------------------------------------------------
        output = context.art("overload-duration.pcapng")
        stats = context.art("overload-duration.stats.jsonl")
        started_at = time.monotonic()
        capture = start_with_arguments(
            context,
            overload_capture_arguments(
                topology, output, stats, DURATION_SECONDS),
            "overload-duration.log",
        )
        fields = stage1.startup_fields(
            capture, topology.host_if, 9000, stage1.RING_64)
        flooders = start_flooders(context, topology)
        wait_for_stats_under_load(
            capture, minimum_filtered=5000, minimum_lines=2, timeout=30)
        assert_flood_alive(flooders, "duration before stop")
        code = capture.wait(30)
        total_seconds = time.monotonic() - started_at
        log = capture.log()
        check(code == 0, "duration capture exited {}:\n{}".format(code, log))
        check(total_seconds <= DURATION_SECONDS + DURATION_ALLOWANCE_SECONDS,
              "duration stop took {:.2f}s for a {}s capture under sustained "
              "load; the {}s allowance was exceeded:\n{}".format(
                  total_seconds, DURATION_SECONDS,
                  DURATION_ALLOWANCE_SECONDS, log))
        summary = base.summary_from_log(log)
        check(summary is not None, "duration has no capture_complete")
        check(summary.get("reason") == "duration",
              "duration reason is {!r}, expected duration".format(
                  summary.get("reason")))
        check(int(summary.get("filtered", "0")) >= 5000,
              "duration: only {} records reached the userspace filter".format(
                  summary.get("filtered")))
        assert_flood_alive(flooders, "duration after exit")

        elapsed = assert_stats_gap_bounded(capture, "duration")
        check(max(elapsed) >= 2,
              "duration: periodic stats stopped early under load: {}".format(
                  elapsed))
        info = parse_pcapng(output)
        check(info["packets"] == [],
              "duration: the non-matching filter wrote {} packets".format(
                  len(info["packets"])))
        meta = stage1.assert_final_meta(
            stage1.meta_path(output), 0, "duration", fields["mode"],
            topology.host_if, expected_drops=None,
            expected_filter=NO_MATCH_FILTER,
            expected_ring_bytes=stage1.RING_64, expected_snaplen=9000,
        )
        check(DURATION_SECONDS - 1 <= meta["stats"]["duration_seconds"]
              <= DURATION_SECONDS + int(DURATION_ALLOWANCE_SECONDS),
              "duration meta duration_seconds is {} for a {}s capture".format(
                  meta["stats"]["duration_seconds"], DURATION_SECONDS))
        stage1.assert_stats_events(stats, meta, "duration", 0)
        stage1.assert_clean_interface(topology, "overload-duration")
        results["duration_total_seconds"] = round(total_seconds, 3)
        results["duration_stats_elapsed"] = elapsed
        results["duration_filtered"] = int(summary.get("filtered", "0"))
        capture = None

        return results
    finally:
        if capture is not None:
            capture.stop()
        stop_flooders(flooders)
        topology.destroy()


SCENARIOS = {
    "config-compare": scenario_config_compare,
    "overload": scenario_overload,
}


def build_parser():
    parser = argparse.ArgumentParser(description="stage-2 nsmbit e2e tests")
    parser.add_argument("--nsmbit", required=True)
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("--scenario", action="append", choices=sorted(SCENARIOS),
                        dest="scenarios", required=True)
    parser.add_argument("--flood", help="test-only raw_flood binary for overload")
    parser.add_argument("--os-label", default=os.uname().release)
    return parser


def main():
    args = build_parser().parse_args()
    if os.geteuid() != 0:
        print("error: this test creates netns/veth and needs root", file=sys.stderr)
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
        "failures": [item["scenario"] for item in results
                     if item["status"] != "pass"],
    }
    write_json(os.path.join(args.artifacts, "results.json"), results)
    write_json(os.path.join(args.artifacts, "summary.json"), summary)
    failures = [item for item in results if item["status"] != "pass"]
    print("stage2 e2e summary: {} scenario(s), {} failure(s)".format(
        len(results), len(failures)))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
