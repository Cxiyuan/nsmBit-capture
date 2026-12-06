#!/usr/bin/env python3
"""Release QA (cloud) for the nsm-cap capture product.

This suite is the cloud half of `产品文档/07-QA与发布方案.md`. It supplements
the existing 53 stage checks with release-focused cases that the stage suites
do not own:

  config-boundaries  empty/whitespace/comment-only configurations, an oversized
                     (but legal) TOML document, invalid TOML/value types,
                     unknown keys, ambiguous `[[capture]]` + top-level keys,
                     empty `capture` arrays, duplicate interfaces/outputs,
                     colliding output/meta/stats paths, `stats = false` with a
                     `stats_path`, invalid filters (CIDR, port ranges, OR,
                     negation, precedence, unknown keys), invalid duration /
                     snaplen / ring buffer / stats interval / max file size /
                     reserve size, an output that is a directory, an invalid
                     interface name, and requests above the documented 2 MiB
                     HTTP body limit. Every rejected configuration leaves the
                     file and runtime untouched; the daemon stays usable.
  api-concurrency    concurrent status/version/config reads, reloads, PUTs,
                     duplicate starts, and mixed valid/invalid PUTs. Exactly one
                     of two simultaneous starts wins; concurrent PUTs serialize
                     into one complete on-disk document; a start racing an
                     external file replacement or a PUT (#31) must have status
                     paths/multi_port agree with the files actually started,
                     without overwriting the previous session's files.
  resource-leaks     worker file descriptors, threads and RSS over repeated
                     start/stop cycles plus live traffic, and daemon file
                     descriptors across those cycles. A leak or an RSS above the
                     documented 512 MiB hard limit fails the job.
  error-paths        a missing interface (503 worker_unavailable), a missing
                     output directory (400 invalid_config from the #30 path
                     preflight), a real XDP attach conflict between two
                     supervisors, worker SIGKILL with no automatic restart and
                     successful recovery, malformed/oversized HTTP requests,
                     and a #32 legal TOML whose JSON-encoded reload exceeds the
                     control-message limit (400, file unchanged, worker still
                     running) followed by a 1.5 MiB ordinary hot update.
  multiport-limits   three 64 MiB ports start through the API with independent
                     per-port pcapng/meta/stats and per-port traffic under the
                     512 MiB RSS limit; 4 x 64 MiB, 2 x 128 MiB, 3 x 128 MiB,
                     duplicate interfaces, duplicate output paths, duplicate
                     stats paths and ambiguous top-level keys are rejected with
                     a concrete 400 before a worker is spawned.

The already-shipped stage suites remain the owners of disk-full/partial-write,
shutdown backlog, the hot/restart matrix, socket permissions, veth dual
delivery/symmetry/timestamps, aliases and the real 53-check matrix; this suite
does not weaken or replace them.

There is no skip path and no `continue-on-error`: a scenario that cannot run
fails its job and leaves logs/JSON evidence in the artifact directory. Run as
root for the veth/XDP scenarios; `config-boundaries` needs no privileges.
"""

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import signal
import socket
import sys
import threading
import time
import traceback

from stage6_daemon import (
    API,
    Context,
    Daemon,
    SimpleVeth,
    api_json,
    base_config,
    check_error_response,
    multiport_config,
    put_config,
    read_json,
    send_frame,
    session_meta_path,
    session_output_path,
    session_paths,
    session_suffixed_path,
    sha256_file,
    sha256_text,
    start_capture,
    status,
    stop_capture,
    udp_frame,
    unix_http,
    wait_packet_count,
    wait_worker_stable,
    write_private_text,
)
from xdp_e2e import (
    VethTopology,
    check,
    read_text,
    wait_until,
    write_json,
)

MEMORY_LIMIT_MIB = 512
RING_64 = 64 * 1024 * 1024
MAX_HTTP_BODY = 2 * 1024 * 1024
OVER_LIMIT_BODY = MAX_HTTP_BODY + 1


# ---------------------------------------------------------------------------
# Process accounting
# ---------------------------------------------------------------------------


def process_fd_count(pid):
    try:
        return len(os.listdir("/proc/{}/fd".format(pid)))
    except OSError:
        return None


def process_thread_count(pid):
    try:
        with open("/proc/{}/status".format(pid), "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("Threads:"):
                    return int(line.split()[1])
    except OSError:
        return None
    return None


def process_rss_mib(pid):
    try:
        with open("/proc/{}/status".format(pid), "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    kib = int(line.split()[1])
                    return kib / 1024.0
    except (OSError, ValueError):
        return None
    return None


def sample_worker(pid, label):
    descriptors = process_fd_count(pid)
    threads = process_thread_count(pid)
    rss = process_rss_mib(pid)
    check(descriptors is not None, "{}: /proc/{}/fd is unavailable".format(label, pid))
    check(threads is not None, "{}: /proc/{}/status has no Threads".format(label, pid))
    check(rss is not None, "{}: /proc/{}/status has no VmRSS".format(label, pid))
    return {"pid": pid, "fds": descriptors, "threads": threads, "rss_mib": rss}


# ---------------------------------------------------------------------------
# Raw HTTP helpers (malformed / oversized requests)
# ---------------------------------------------------------------------------


def raw_unix_http(socket_path, request, timeout=20):
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    try:
        connection.connect(socket_path)
        try:
            connection.sendall(request)
        except (BrokenPipeError, ConnectionResetError):
            # The daemon may reject from the headers and close before the
            # filler bytes are written; the response is still readable.
            pass
        chunks = []
        while True:
            try:
                chunk = connection.recv(65536)
            except ConnectionResetError:
                break
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        connection.close()
    return b"".join(chunks)


def parse_raw_http(response, label):
    check(response, "{}: the daemon returned no HTTP response".format(label))
    header_end = response.find(b"\r\n\r\n")
    check(header_end >= 0, "{}: malformed HTTP response {!r}".format(label, response[:200]))
    header = response[:header_end].decode("latin-1")
    body = response[header_end + 4 :]
    lines = header.split("\r\n")
    match = re.match(r"HTTP/1\.1 (\d{3}) ", lines[0])
    check(match is not None, "{}: cannot parse status line {!r}".format(label, lines[0]))
    status_code = int(match.group(1))
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    try:
        payload = json.loads(body.decode("utf-8")) if body else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = None
    return status_code, headers, payload, body


def config_text(iface, output, **overrides):
    return base_config(iface, output, **overrides)


def with_ring(text, value):
    return text.replace('ring_buffer = "64MB"', "ring_buffer = {}".format(json.dumps(value)))


def with_stats_false_and_path(text, stats_path):
    lines = [line for line in text.splitlines() if not line.startswith("stats =")]
    lines.append("stats = false")
    lines.append("stats_path = {}".format(json.dumps(stats_path)))
    return "\n".join(lines) + "\n"


def meta_path_for(output):
    stem, _extension = os.path.splitext(output)
    return stem + ".meta.json"


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


def scenario_config_boundaries(context):
    """Boundary validation through the real daemon API, without a capture.

    Every rejected document must leave the file byte-identical and must not
    spawn a worker. A legal but large document (1.5 MiB of comments) must still
    be accepted, while a body above the documented 2 MiB limit is rejected by
    the HTTP layer before parsing.
    """
    config = context.scratch_path("qa-config.toml")
    output = context.scratch_path("qa-config.pcapng")
    baseline = config_text("lo", output, filter_expression="port=80", stats_disabled=True)
    write_private_text(config, baseline)
    daemon = Daemon(context, "qa-config", config)
    daemon.start()
    try:
        daemon.wait_ready()
        baseline_hash = sha256_text(baseline)
        checked = []

        def reject(label, text, fragments=()):
            status_code, headers, payload, raw = put_config(daemon.socket_path, text)
            error = check_error_response(status_code, payload, 400, "invalid_config")
            check(
                sha256_text(read_text(config)) == baseline_hash,
                "{} changed the configuration file".format(label),
            )
            message = error["message"].lower()
            for fragment in fragments:
                check(
                    fragment.lower() in message,
                    "{} error does not name {!r}: {}".format(label, fragment, error["message"]),
                )
            current = status(daemon.socket_path)
            check(current["state"] == "idle", "{} changed the daemon state: {}".format(label, current))
            check(current["worker_pid"] is None, "{} spawned a worker".format(label))
            checked.append(label)

        # Empty / whitespace / comments-only documents.
        reject("empty-config", "")
        reject("whitespace-config", "   \n\t\n")
        reject("comments-only-config", "# no keys here\n# still empty\n")

        # Missing mandatory keys and unknown/typed keys.
        reject("missing-iface", "output = {}\n".format(json.dumps(output)))
        reject("missing-output", 'iface = "lo"\n')
        reject("unknown-key", baseline + "unknown_key = 1\n", ("unknown",))
        reject("typed-duration", baseline + 'duration = "60"\n')
        reject("typed-snaplen", baseline + 'snaplen = "9000"\n')
        reject("typed-ring", baseline + "ring_buffer = 64\n")
        reject("invalid-iface-name", config_text("bad iface", output))
        reject("output-is-directory", config_text("lo", "/"))

        # Ambiguous / empty multi-port documents.
        valid_port = {"iface": "lo", "output": context.scratch_path("qa-mp-ok.pcapng")}
        reject(
            "ambiguous-top-level-iface",
            'iface = "lo"\noutput = {}\n\n'.format(json.dumps(output))
            + multiport_config([valid_port]),
            ("top-level", "iface"),
        )
        reject("empty-capture-array", "capture = []\n", ("empty", "capture"))
        reject(
            "duplicate-iface",
            multiport_config(
                [
                    {"iface": "lo", "output": context.scratch_path("qa-dup-iface-a.pcapng")},
                    {"iface": "lo", "output": context.scratch_path("qa-dup-iface-b.pcapng")},
                ]
            ),
            ("more than once",),
        )
        reject(
            "duplicate-output",
            multiport_config(
                [
                    {"iface": "lo", "output": context.scratch_path("qa-dup-output.pcapng")},
                    {"iface": "eth0", "output": context.scratch_path("qa-dup-output.pcapng")},
                ]
            ),
            ("collides",),
        )
        reject(
            "duplicate-stats",
            multiport_config(
                [
                    {
                        "iface": "lo",
                        "output": context.scratch_path("qa-dup-stats-a.pcapng"),
                        "stats": True,
                        "stats_path": context.scratch_path("qa-shared.stats.jsonl"),
                    },
                    {
                        "iface": "eth0",
                        "output": context.scratch_path("qa-dup-stats-b.pcapng"),
                        "stats": True,
                        "stats_path": context.scratch_path("qa-shared.stats.jsonl"),
                    },
                ]
            ),
            ("stats", "collides"),
        )
        reject(
            "aggregate-ring-over-budget",
            multiport_config(
                [
                    {"iface": "lo", "output": context.scratch_path("qa-ring-a.pcapng")},
                    {"iface": "eth0", "output": context.scratch_path("qa-ring-b.pcapng")},
                ],
                ring_buffer="128MB",
                memory_limit_mib=MEMORY_LIMIT_MIB,
            ),
            ("aggregate ring buffer", "192", "memory/engine-derived"),
        )

        # D-072 memory budget validation through the same PUT endpoint.
        for label, overrides, fragments in [
            (
                "memory-both-fields",
                {"memory_limit_mib": MEMORY_LIMIT_MIB,
                 "memory_limit_fraction": 0.25},
                ("memory_limit_mib", "memory_limit_fraction", "choose one"),
            ),
            (
                "memory-zero-mib",
                {"memory_limit_mib": 0},
                ("safety minimum",),
            ),
            (
                "memory-below-minimum",
                {"memory_limit_mib": 255},
                ("safety minimum", "256"),
            ),
            (
                "memory-fraction-zero",
                {"memory_limit_fraction": 0.0},
                ("greater than 0",),
            ),
            (
                "memory-fraction-above-one",
                {"memory_limit_fraction": 1.01},
                ("at most 1.0",),
            ),
            (
                "ring-budget-zero",
                {"memory_limit_mib": MEMORY_LIMIT_MIB,
                 "ring_budget_mib": 0},
                ("ring_budget_mib", "greater than zero"),
            ),
            (
                "ring-budget-over-memory",
                {"memory_limit_mib": MEMORY_LIMIT_MIB,
                 "ring_budget_mib": MEMORY_LIMIT_MIB + 1},
                ("ring_budget_mib", "exceeds the memory limit"),
            ),
        ]:
            reject(
                label,
                config_text("lo", output,
                            stats_disabled=True, **overrides),
                fragments,
            )

        # Contradictory artifacts.
        reject(
            "stats-equals-output",
            config_text("lo", output, stats_path=output),
            ("must differ",),
        )
        reject(
            "stats-equals-meta",
            config_text("lo", output, stats_path=meta_path_for(output)),
            ("must differ",),
        )
        reject(
            "stats-false-with-path",
            with_stats_false_and_path(baseline, context.scratch_path("qa-contradiction.jsonl")),
            ("stats = false",),
        )

        # Issue #30: structural path preflight must happen at PUT time, not
        # after the worker refuses to start. Each case must be a 400 with the
        # concrete path and leave the file byte-identical.
        output_dir = context.scratch_path("qa-output-is-dir")
        os.makedirs(output_dir, exist_ok=True)
        missing_output_parent = context.scratch_path("qa-missing-output-parent")
        missing_stats_parent = context.scratch_path("qa-missing-stats-parent")
        unwritable_stats_parent = context.scratch_path("qa-unwritable-stats")
        os.makedirs(unwritable_stats_parent, exist_ok=True)
        os.chmod(unwritable_stats_parent, 0o500)
        path_cases = [
            (
                "output-is-existing-directory",
                config_text("lo", output_dir),
                ("output", output_dir, "directory"),
            ),
            (
                "output-parent-missing",
                config_text("lo", os.path.join(missing_output_parent, "qa.pcapng")),
                ("output directory", missing_output_parent, "does not exist"),
            ),
            (
                "stats-parent-missing",
                config_text(
                    "lo",
                    output,
                    stats_path=os.path.join(missing_stats_parent, "qa.stats.jsonl"),
                ),
                ("stats directory", missing_stats_parent, "does not exist"),
            ),
            (
                "stats-parent-unwritable",
                config_text(
                    "lo",
                    output,
                    stats_path=os.path.join(unwritable_stats_parent, "qa.stats.jsonl"),
                ),
                ("stats directory", unwritable_stats_parent, "not writable"),
            ),
        ]
        for label, text, fragments in path_cases:
            reject(label, text, fragments)

        # Invalid filter grammar (grammar is also pinned by the Rust contract).
        invalid_filters = [
            "",
            "   ",
            "proto",
            "proto=",
            "proto=tcp|",
            "proto=|tcp",
            "proto=sctp",
            "port=0",
            "port=65536",
            "port=90-80",
            "port=80-",
            "port=-80",
            "ip=10.0.0.0/33",
            "ip=2001:db8::/129",
            "ip=10.0.0.0/",
            "ip=not-an-address",
            "src_ip=10.0.0.1,src_ip=10.0.0.2",
            "proto=tcp,proto=udp",
            "proto=tcp,,port=80",
            "proto=tcp and port=80",
            "!",
            "!=",
            "unknown=value",
            "(port=80)",
        ]
        for index, expression in enumerate(invalid_filters):
            reject(
                "invalid-filter-{:02d}".format(index),
                config_text("lo", output, filter_expression=expression, stats_disabled=True),
            )

        # Numeric / size ranges and invalid size syntax.
        reject("duration-zero", config_text("lo", output, duration=0), ("duration",))
        reject("duration-too-long", config_text("lo", output, duration=3601), ("duration",))
        reject("snaplen-below", config_text("lo", output, snaplen=63), ("snaplen",))
        reject("snaplen-above", config_text("lo", output, snaplen=65536), ("snaplen",))
        reject("ring-65mb", with_ring(baseline, "65MB"), ("ring_buffer",))
        reject("ring-256mb", with_ring(baseline, "256MB"), ("ring_buffer",))
        reject("ring-32mb", with_ring(baseline, "32MB"), ("ring_buffer",))
        reject("stats-interval-zero", config_text("lo", output, stats_interval=0), ("stats interval",))
        reject("stats-interval-too-long", config_text("lo", output, stats_interval=301), ("stats interval",))
        reject("max-file-size-zero", config_text("lo", output, max_file_size="0"), ("max_file_size",))
        reject("max-file-size-too-large", config_text("lo", output, max_file_size="11TiB"), ("max_file_size",))
        reject("reserve-size-invalid", config_text("lo", output, reserve_size="not-a-size"), ("reserve_size",))

        # Issue #30 also requires the same structural check on start: a config
        # already on disk with an invalid path must return 400 invalid_config
        # (not a worker 503), and must not spawn a worker or rewrite the file.
        for label, text, fragments in path_cases:
            write_private_text(config, text)
            status_code, payload = api_json(daemon.socket_path, "POST", API + "/capture/start")
            error = check_error_response(status_code, payload, 400, "invalid_config")
            message = error["message"].lower()
            for fragment in fragments:
                check(
                    fragment.lower() in message,
                    "{} start error does not name {!r}: {}".format(label, fragment, error["message"]),
                )
            check(
                read_text(config) == text,
                "{} start changed the configuration file".format(label),
            )
            after_start = status(daemon.socket_path)
            check(
                after_start["state"] == "idle",
                "{} start left state {}".format(label, after_start["state"]),
            )
            check(
                after_start["worker_pid"] is None,
                "{} start spawned a worker".format(label),
            )
            write_private_text(config, baseline)
            checked.append("{}:start".format(label))
        os.chmod(unwritable_stats_parent, 0o700)
        check(read_text(config) == baseline, "the baseline was not restored after start rejections")

        # The unchanged file is still the exact baseline after all rejections.
        status_code, headers, body = unix_http(daemon.socket_path, "GET", API + "/config")
        check(status_code == 200, "GET config returned HTTP {}".format(status_code))
        check(body.decode("utf-8") == baseline, "GET config drifted after rejected PUTs")
        check(
            headers.get("content-type") == "application/toml",
            "GET config Content-Type is {!r}".format(headers.get("content-type")),
        )

        # A legal 1.5 MiB document must be accepted (below the 2 MiB limit).
        filler = ("# " + "x" * 72 + "\n") * 20000
        huge = filler + baseline
        large_bytes = len(huge.encode("utf-8"))
        status_code, headers, payload, raw = put_config(daemon.socket_path, huge)
        check(
            status_code == 200,
            "a legal 1.5 MiB configuration returned HTTP {}: {}".format(status_code, raw[:500]),
        )
        check(read_text(config) == huge, "the large configuration was not written verbatim")
        check(
            len(read_text(config).encode("utf-8")) > 1024 * 1024,
            "the large configuration fixture is unexpectedly small",
        )

        # The HTTP layer must reject a body above 2 MiB before parsing.
        oversized = raw_unix_http(
            daemon.socket_path,
            b"PUT " + (API + "/config").encode("ascii") + b" HTTP/1.1\r\n"
            b"Content-Length: " + str(OVER_LIMIT_BODY).encode("ascii") + b"\r\n\r\n",
        )
        status_code, headers, payload, body = parse_raw_http(oversized, "oversized-body")
        error = check_error_response(status_code, payload, 400, "invalid_config")
        check(
            "2 MiB" in error["message"] or "2 mib" in error["message"].lower(),
            "oversized body error does not name the limit: {}".format(error["message"]),
        )
        check(read_text(config) == huge, "the oversized request changed the configuration")

        # Restore the baseline and prove the daemon is still fully usable.
        status_code, headers, payload, raw = put_config(daemon.socket_path, baseline)
        check(status_code == 200, "restoring the baseline returned HTTP {}".format(status_code))
        check(read_text(config) == baseline, "the baseline configuration was not restored")
        check(status(daemon.socket_path)["state"] == "idle", "daemon is not idle at the end")
        return {
            "rejected": checked,
            "rejected_count": len(checked),
            "accepted_large_bytes": large_bytes,
            "restored_baseline_bytes": os.path.getsize(config),
        }
    finally:
        daemon.stop()


def scenario_api_concurrency(context):
    """Concurrent API clients must serialize without corrupting config/state."""
    topology = VethTopology(context, "qac", mtu=9000)
    topology.create()
    second = SimpleVeth(context, 0, "qa-conc-second")
    second.create()
    config = context.scratch_path("qa-concurrency.toml")
    output = context.scratch_path("qa-concurrency.pcapng")
    stats_path = context.scratch_path("qa-concurrency.custom.stats.jsonl")
    multi_output = context.scratch_path("qa-concurrency-multi.pcapng")
    multi_stats = context.scratch_path("qa-concurrency-multi.stats.jsonl")

    def text(stats_interval):
        return config_text(
            topology.host_if,
            output,
            filter_expression="port=44000",
            stats_path=stats_path,
            stats_interval=stats_interval,
        )

    def multi_text():
        return multiport_config(
            [
                {
                    "iface": topology.host_if,
                    "output": output,
                    "filter": "port=44000",
                    "stats": True,
                    "stats_path": stats_path,
                },
                {
                    "iface": second.host_if,
                    "output": multi_output,
                    "filter": "port=44001",
                    "stats": True,
                    "stats_path": multi_stats,
                },
            ]
        )

    def replace_config_atomically(value):
        temporary = context.scratch_path("qa-concurrency.next.toml")
        write_private_text(temporary, value)
        os.replace(temporary, config)

    def assert_status_matches(mode, session):
        """#31: status paths, multi_port and the files on disk must agree."""
        session_id = session["session_id"]
        expected = [(topology.host_if, output, stats_path)]
        if mode == "multi":
            expected.append((second.host_if, multi_output, multi_stats))
        check(
            session["multi_port"] == (mode == "multi"),
            "{} session multi_port is {!r}".format(mode, session["multi_port"]),
        )
        ports = session["ports"]
        check(
            len(ports) == len(expected),
            "{} session has {} ports, expected {}".format(mode, len(ports), len(expected)),
        )
        for index, (port, (iface, base, stats_base)) in enumerate(zip(ports, expected)):
            check(port["iface"] == iface, "port #{} iface is {!r}".format(index + 1, port["iface"]))
            check(
                port["output"] == session_output_path(base, session_id),
                "port #{} output {!r} does not match the started configuration".format(
                    index + 1, port["output"]
                ),
            )
            check(
                port["meta"] == session_meta_path(base, session_id),
                "port #{} meta {!r} does not match the started configuration".format(
                    index + 1, port["meta"]
                ),
            )
            check(
                port["stats"] == session_suffixed_path(stats_base, session_id),
                "port #{} stats {!r} does not match the started configuration".format(
                    index + 1, port["stats"]
                ),
            )
            # The pcapng is published by finish(); the meta/stats journal exists
            # while running. A multi-port worker sends `ready` before its port
            # threads publish the running meta, so wait for these two bounded
            # artifacts instead of racing the startup handshake. The output path
            # is asserted after stop in finish_and_hash().
            wait_until(
                lambda: os.path.exists(port["meta"]),
                10,
                "port #{} meta after start".format(index + 1),
            )
            wait_until(
                lambda: os.path.exists(port["stats"]),
                10,
                "port #{} stats after start".format(index + 1),
            )
            meta = read_json(port["meta"])
            check(meta["session_id"] == session_id, "port #{} meta session id differs".format(index + 1))
            check(meta["status"] == "running", "port #{} meta is not running".format(index + 1))

    def send_session_traffic(session):
        topologies = {topology.host_if: topology, second.host_if: second}
        for index, port in enumerate(session["ports"]):
            destination_port = 44000 if index == 0 else 44001
            send_frame(
                topologies[port["iface"]],
                context.scratch_path("qa-concurrency-snapshot-{}-{}.frame".format(
                    session["session_id"], index
                )),
                udp_frame(57000 + index, destination_port, [10, 40, 1, 2], [10, 40, 1, 3]),
            )
            wait_packet_count(port["stats"], 1, timeout=15)

    def finish_and_hash(session):
        stop_capture(daemon.socket_path)
        hashes = {}
        for index, port in enumerate(session["ports"]):
            meta = read_json(port["meta"])
            check(meta["status"] == "finished", "port #{} did not finish".format(index + 1))
            check(
                os.path.exists(port["output"]),
                "port #{} pcapng was not published on finish".format(index + 1),
            )
            for path in (port["output"], port["meta"], port["stats"]):
                hashes[path] = sha256_file(path)
        return hashes

    write_private_text(config, text(1))
    daemon = Daemon(context, "qa-concurrency", config)
    daemon.start()
    try:
        daemon.wait_ready()
        started = start_capture(daemon.socket_path)
        worker_pid = started["worker_pid"]
        session_id = started["session_id"]
        wait_worker_stable(daemon.socket_path, worker_pid)
        send_frame(
            topology,
            context.scratch_path("qa-concurrency.frame"),
            udp_frame(50000, 44000, [10, 10, 1, 2], [10, 10, 1, 3]),
        )
        wait_packet_count(session_paths(started)["stats"], 1)

        # Concurrent reads (status/version/config) while capture is running.
        def read_status():
            return ("status",) + api_json(daemon.socket_path, "GET", API + "/status")

        def read_version():
            return ("version",) + api_json(daemon.socket_path, "GET", API + "/version")

        def read_config():
            code, headers, body = unix_http(daemon.socket_path, "GET", API + "/config")
            return ("config", code, headers, body)

        read_tasks = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
            for _ in range(16):
                read_tasks.append(pool.submit(read_status))
                read_tasks.append(pool.submit(read_version))
                read_tasks.append(pool.submit(read_config))
            read_results = [future.result() for future in read_tasks]
        for item in read_results:
            kind = item[0]
            if kind == "config":
                _kind, code, headers, body = item
                check(code == 200, "concurrent GET config returned HTTP {}".format(code))
                check(body.decode("utf-8") == text(1), "concurrent GET config returned a partial file")
            else:
                _kind, code, payload = item
                check(code == 200, "concurrent {} returned HTTP {}".format(kind, code))
                if kind == "status":
                    check(payload["state"] == "running", "concurrent status lost the running state")
                    check(payload["worker_pid"] == worker_pid, "concurrent status reported another worker")
                    check(payload["session_id"] == session_id, "concurrent status reported another session")

        # Concurrent reloads of an unchanged file.
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            reload_tasks = [
                pool.submit(api_json, daemon.socket_path, "POST", API + "/reload")
                for _ in range(8)
            ]
            reload_results = [future.result() for future in reload_tasks]
        for code, payload in reload_results:
            check(code == 200, "concurrent reload returned HTTP {}: {}".format(code, payload))
            check(payload["session"]["session_id"] == session_id, "concurrent reload changed the session")

        # Concurrent PUTs of two legal documents: serialized, one complete file.
        text_a = text(2)
        text_b = text(3)
        bodies = [text_a if index % 2 == 0 else text_b for index in range(10)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
            put_tasks = [
                pool.submit(put_config, daemon.socket_path, body) for body in bodies
            ]
            put_results = [future.result() for future in put_tasks]
        for index, (code, headers, payload, raw) in enumerate(put_results):
            check(
                code == 200,
                "concurrent PUT #{} returned HTTP {}: {}".format(index, code, raw[:400]),
            )
        final_text = read_text(config)
        check(
            final_text in (text_a, text_b),
            "concurrent PUTs produced a mixed or truncated configuration: {!r}".format(final_text[:400]),
        )
        leftovers = [
            name
            for name in os.listdir(os.path.dirname(config))
            if os.path.basename(config) in name and ".partial." in name
        ]
        check(not leftovers, "concurrent PUTs left temporary files behind: {}".format(leftovers))
        code, headers, body = unix_http(daemon.socket_path, "GET", API + "/config")
        check(code == 200, "GET config after concurrent PUTs returned HTTP {}".format(code))
        check(body.decode("utf-8") == final_text, "GET config does not match the final file")
        after_puts = status(daemon.socket_path)
        check(after_puts["state"] == "running", "concurrent PUTs stopped capture")
        check(after_puts["worker_pid"] == worker_pid, "concurrent PUTs restarted the worker")
        check(after_puts["session_id"] == session_id, "concurrent PUTs changed the session")

        # Two simultaneous starts: exactly one wins, the other gets 409.
        stop_capture(daemon.socket_path)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            start_tasks = [
                pool.submit(api_json, daemon.socket_path, "POST", API + "/capture/start")
                for _ in range(2)
            ]
            start_results = [future.result() for future in start_tasks]
        codes = sorted(code for code, _payload in start_results)
        check(codes == [200, 409], "simultaneous starts returned {}".format(codes))
        conflict = [payload for code, payload in start_results if code == 409][0]
        check_error_response(409, conflict, 409, "state_conflict")
        check(status(daemon.socket_path)["state"] == "running", "the winning start is not running")
        stop_capture(daemon.socket_path)

        # Concurrent valid + invalid PUTs from idle: invalid never reaches disk.
        valid_text = text(4)
        invalid_text = config_text(topology.host_if, output, duration=0)
        jobs = [valid_text if index % 2 == 0 else invalid_text for index in range(12)]
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            mixed_tasks = [
                pool.submit(put_config, daemon.socket_path, body) for body in jobs
            ]
            mixed_results = [future.result() for future in mixed_tasks]
        for index, (code, headers, payload, raw) in enumerate(mixed_results):
            expected = 200 if jobs[index] == valid_text else 400
            check(
                code == expected,
                "mixed PUT #{} returned HTTP {}, expected {}: {}".format(
                    index, code, expected, raw[:400]
                ),
            )
        check(read_text(config) == valid_text, "an invalid concurrent PUT reached the file")
        check(status(daemon.socket_path)["state"] == "idle", "mixed PUTs changed the state")

        # Issue #31: an external editor replacing the file during start must not
        # make status disagree with the session actually started. The daemon
        # snapshots the validated text under the config lock; whichever complete
        # document the start read, status paths/multi_port and the files must
        # agree, and the old session files must not be overwritten afterwards.
        single = text(4)
        multi = multi_text()
        replace_config_atomically(single)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            started_future = pool.submit(
                api_json, daemon.socket_path, "POST", API + "/capture/start"
            )
            # Atomic replace: the daemon sees either the old single-port file or
            # the complete multi-port file, never a truncated TOML document.
            replace_config_atomically(multi)
            start_code, start_payload = started_future.result()
        check(
            start_code == 200,
            "start during an external edit returned HTTP {}: {}".format(
                start_code, json.dumps(start_payload)[:800]
            ),
        )
        first_session = session_paths(start_payload)
        first_mode = "multi" if first_session["multi_port"] else "single"
        assert_status_matches(first_mode, first_session)
        send_session_traffic(first_session)
        first_hashes = finish_and_hash(first_session)

        # The external edit is now the on-disk document; the next start must use
        # it and must not touch the previous session's files.
        check(read_text(config) == multi, "the external edit was not visible on disk")
        second_started = start_capture(daemon.socket_path)
        second_session = session_paths(second_started)
        check(second_session["multi_port"] is True, "the next start did not use the multi-port file")
        assert_status_matches("multi", second_session)
        send_session_traffic(second_session)
        finish_and_hash(second_session)
        for path, digest in first_hashes.items():
            check(
                sha256_file(path) == digest,
                "the previous session file {} was overwritten".format(path),
            )

        # Issue #31: start racing an API PUT. Both operations take the config
        # lock; whichever wins, status must match the started worker and the PUT
        # may only be 200 (before start) or 422 restart_required (after start).
        replace_config_atomically(single)
        barrier = threading.Barrier(2)

        def race_start():
            barrier.wait()
            return api_json(daemon.socket_path, "POST", API + "/capture/start")

        def race_put():
            barrier.wait()
            return put_config(daemon.socket_path, multi)

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            start_future = pool.submit(race_start)
            put_future = pool.submit(race_put)
            start_code, start_payload = start_future.result()
            put_code, put_headers, put_payload, put_raw = put_future.result()
        check(
            start_code == 200,
            "start racing a PUT returned HTTP {}: {}".format(
                start_code, json.dumps(start_payload)[:800]
            ),
        )
        check(
            put_code in (200, 422),
            "PUT racing a start returned HTTP {}: {}".format(put_code, put_raw[:400]),
        )
        if put_code == 422:
            check_error_response(422, put_payload, 422, "restart_required")
            check(
                "multi_port" in put_payload["error"]["details"]["restart_required"],
                "the racing PUT did not explain the multi_port restart: {}".format(put_payload),
            )
        race_session = session_paths(start_payload)
        race_mode = "multi" if race_session["multi_port"] else "single"
        assert_status_matches(race_mode, race_session)
        send_session_traffic(race_session)
        check(read_text(config) == multi, "the racing PUT did not persist the multi-port file")
        stop_capture(daemon.socket_path)
        race_meta = read_json(race_session["meta"])
        check(race_meta["status"] == "finished", "the racing start session did not finish")
        if race_mode == "single":
            after_race = start_capture(daemon.socket_path)
            after_session = session_paths(after_race)
            check(after_session["multi_port"] is True, "the persisted multi-port file was not used")
            assert_status_matches("multi", after_session)
            stop_capture(daemon.socket_path)

        return {
            "reads": len(read_results),
            "reloads": len(reload_results),
            "puts": len(put_results),
            "simultaneous_start_codes": codes,
            "mixed_puts": len(mixed_results),
            "external_edit_session_mode": first_mode,
            "start_put_race_codes": [start_code, put_code],
            "start_put_race_mode": race_mode,
            "final_file_bytes": os.path.getsize(config),
        }
    finally:
        daemon.stop()
        topology.destroy()
        second.destroy()


def scenario_resource_leaks(context):
    """Repeated sessions must not accumulate fds, threads or resident memory."""
    topology = VethTopology(context, "qar", mtu=9000)
    topology.create()
    config = context.scratch_path("qa-resource.toml")
    output = context.scratch_path("qa-resource.pcapng")
    stats_path = context.scratch_path("qa-resource.custom.stats.jsonl")
    write_private_text(
        config,
        config_text(
            topology.host_if,
            output,
            filter_expression="port=45000",
            stats_path=stats_path,
            stats_interval=1,
        ),
    )
    daemon = Daemon(context, "qa-resource", config)
    daemon.start()
    try:
        daemon.wait_ready()
        daemon_fds = process_fd_count(daemon.process.pid)
        check(daemon_fds is not None, "cannot read the daemon file descriptors")

        samples = []

        def one_session(index):
            payload = start_capture(daemon.socket_path)
            wait_worker_stable(daemon.socket_path, payload["worker_pid"])
            session = session_paths(payload)
            send_frame(
                topology,
                context.scratch_path("qa-resource-{}.frame".format(index)),
                udp_frame(50000 + index, 45000, [10, 10, 1, 2], [10, 10, 1, 3]),
            )
            wait_packet_count(session["stats"], 1, timeout=15)
            time.sleep(0.2)
            sample = sample_worker(payload["worker_pid"], "session-{}".format(index))
            check(
                sample["rss_mib"] < MEMORY_LIMIT_MIB,
                "session #{} RSS {:.1f} MiB exceeds the {} MiB hard limit".format(
                    index, sample["rss_mib"], MEMORY_LIMIT_MIB
                ),
            )
            stop_capture(daemon.socket_path)
            check(
                not os.path.exists("/proc/{}".format(payload["worker_pid"])),
                "session #{} left worker pid {} alive after stop".format(index, payload["worker_pid"]),
            )
            samples.append(sample)
            return sample

        first = one_session(0)
        for index in range(1, 8):
            one_session(index)

        peak_fds = max(sample["fds"] for sample in samples)
        peak_threads = max(sample["threads"] for sample in samples)
        rss_values = [sample["rss_mib"] for sample in samples]
        check(
            peak_fds <= first["fds"] + 6,
            "worker file descriptors grew from {} to {} across 8 sessions".format(
                first["fds"], peak_fds
            ),
        )
        check(
            peak_threads <= first["threads"] + 4,
            "worker threads grew from {} to {} across 8 sessions".format(
                first["threads"], peak_threads
            ),
        )
        check(
            max(rss_values) < MEMORY_LIMIT_MIB,
            "peak worker RSS {:.1f} MiB exceeds {} MiB".format(
                max(rss_values), MEMORY_LIMIT_MIB
            ),
        )
        check(
            max(rss_values) - min(rss_values) < 96,
            "worker RSS drifted by {:.1f} MiB across sessions ({} -> {})".format(
                max(rss_values) - min(rss_values), min(rss_values), max(rss_values)
            ),
        )

        time.sleep(0.5)
        final_daemon_fds = process_fd_count(daemon.process.pid)
        check(final_daemon_fds is not None, "daemon disappeared")
        check(
            final_daemon_fds <= daemon_fds + 8,
            "daemon file descriptors grew from {} to {} across 8 sessions".format(
                daemon_fds, final_daemon_fds
            ),
        )
        check(status(daemon.socket_path)["state"] == "idle", "daemon is not idle after the cycles")
        return {
            "sessions": len(samples),
            "worker_fds": [sample["fds"] for sample in samples],
            "worker_threads": [sample["threads"] for sample in samples],
            "worker_rss_mib": [round(value, 1) for value in rss_values],
            "daemon_fds": [daemon_fds, final_daemon_fds],
        }
    finally:
        daemon.stop()
        topology.destroy()


def scenario_error_paths(context):
    """Real startup/attach/write failures and malformed HTTP must be explicit."""
    topology = VethTopology(context, "qae", mtu=9000)
    topology.create()
    output_a = context.scratch_path("qa-error-a.pcapng")
    output_b = context.scratch_path("qa-error-b.pcapng")
    stats_a = context.scratch_path("qa-error-a.stats.jsonl")
    stats_b = context.scratch_path("qa-error-b.stats.jsonl")
    config_a = context.scratch_path("qa-error-a.toml")
    config_b = context.scratch_path("qa-error-b.toml")
    valid_a = config_text(
        topology.host_if, output_a, stats_path=stats_a, stats_interval=1
    )
    valid_b = config_text(
        topology.host_if, output_b, stats_path=stats_b, stats_interval=1
    )
    write_private_text(config_a, valid_a)
    write_private_text(config_b, valid_b)
    daemon_a = Daemon(context, "qa-error-a", config_a)
    daemon_b = Daemon(context, "qa-error-b", config_b)
    daemon_a.start()
    daemon_b.start()
    try:
        daemon_a.wait_ready()
        daemon_b.wait_ready()

        # Missing interface: 503 with the real interface error, state failed,
        # no worker and no session files.
        missing = "qamissing{}".format(context.suffix)
        write_private_text(
            config_a,
            config_text(missing, output_a, stats_path=stats_a, reserve_size="0"),
        )
        status_code, payload = api_json(daemon_a.socket_path, "POST", API + "/capture/start")
        error = check_error_response(status_code, payload, 503, "worker_unavailable")
        check(
            "does not exist" in error["message"],
            "missing-interface error is unclear: {}".format(error["message"]),
        )
        missing_status = status(daemon_a.socket_path)
        check(missing_status["state"] == "failed", "missing interface did not reach failed")
        check(missing_status["worker_pid"] is None, "missing interface left a worker pid")
        check(
            missing_status["last_error"] and "does not exist" in missing_status["last_error"],
            "missing-interface last_error is unclear: {!r}".format(
                missing_status["last_error"]
            ),
        )
        output_stem = os.path.splitext(os.path.basename(output_a))[0]
        session_artifacts = [
            name
            for name in os.listdir(os.path.dirname(output_a))
            if name.startswith(output_stem + ".")
            and (
                name.endswith(".pcapng")
                or name.endswith(".meta.json")
                or name.endswith(".stats.jsonl")
            )
        ]
        check(
            not session_artifacts,
            "missing interface created output files: {}".format(session_artifacts),
        )

        # Missing output directory: issue #30 requires the daemon preflight to
        # return 400 invalid_config with the concrete path, not a worker 503.
        # The daemon must not create the directory, spawn a worker, or leave a
        # session file behind.
        bogus_dir = context.scratch_path("qa-no-such-dir")
        write_private_text(
            config_a,
            config_text(
                topology.host_if,
                os.path.join(bogus_dir, "qa.pcapng"),
                stats_path=stats_a,
                reserve_size="0",
            ),
        )
        status_code, payload = api_json(daemon_a.socket_path, "POST", API + "/capture/start")
        error = check_error_response(status_code, payload, 400, "invalid_config")
        check(
            "output directory" in error["message"]
            and bogus_dir in error["message"]
            and "does not exist" in error["message"],
            "missing output directory error is unclear: {}".format(error["message"]),
        )
        check(not os.path.exists(bogus_dir), "the rejected start created the missing directory")
        missing_output_status = status(daemon_a.socket_path)
        check(
            missing_output_status["worker_pid"] is None,
            "the rejected start spawned a worker",
        )

        # Attach conflict: daemon B cannot steal the interface from daemon A.
        write_private_text(config_a, valid_a)
        started = start_capture(daemon_a.socket_path)
        wait_worker_stable(daemon_a.socket_path, started["worker_pid"])
        status_code, payload = api_json(daemon_b.socket_path, "POST", API + "/capture/start")
        error = check_error_response(status_code, payload, 503, "worker_unavailable")
        message = error["message"].lower()
        check("already attached" in message, "attach conflict error is unclear: {}".format(error["message"]))
        check("xdp off" in message, "attach conflict does not print the detach hint: {}".format(error["message"]))
        conflict_status = status(daemon_b.socket_path)
        check(conflict_status["state"] == "failed", "attach conflict did not reach failed")
        check(
            status(daemon_a.socket_path)["state"] == "running",
            "the attach conflict disturbed the owning capture",
        )

        # Worker SIGKILL: failed, no automatic restart, then explicit recovery.
        victim = started["worker_pid"]
        os.kill(victim, signal.SIGKILL)
        wait_until(
            lambda: status(daemon_a.socket_path)["state"] == "failed",
            15,
            "daemon to report the killed worker as failed",
        )
        crashed = status(daemon_a.socket_path)
        check(crashed["worker_pid"] is None, "a killed worker is still reported as running")
        check(
            crashed["last_error"] and "not restarting automatically" in crashed["last_error"],
            "SIGKILL last_error is unclear: {!r}".format(crashed["last_error"]),
        )
        time.sleep(0.5)
        recovered = start_capture(daemon_a.socket_path)
        wait_worker_stable(daemon_a.socket_path, recovered["worker_pid"])
        check(
            recovered["worker_pid"] != victim,
            "recovery reused the killed worker pid {}".format(victim),
        )
        stop_capture(daemon_a.socket_path)

        # Daemon B can start after the owning capture released the interface.
        recovered_b = start_capture(daemon_b.socket_path)
        wait_worker_stable(daemon_b.socket_path, recovered_b["worker_pid"])
        b_worker = recovered_b["worker_pid"]
        b_session = recovered_b["session_id"]

        # Issue #32: a legal HTTP body must not become an oversized control
        # message after JSON escaping. 1.3 MiB of `"` characters stays under
        # the 2 MiB raw HTTP limit but doubles to >2.6 MiB once JSON-escaped.
        # The daemon must reject it with 400 invalid_config, leave the file
        # byte-identical and keep the running capture untouched.
        before_oversize = sha256_text(read_text(config_b))
        escaped_config = "# " + ('"' * 1_300_000) + "\n" + valid_b
        raw_bytes = len(escaped_config.encode("utf-8"))
        check(
            raw_bytes < MAX_HTTP_BODY,
            "the #32 fixture is {} bytes, above the raw HTTP limit".format(raw_bytes),
        )
        check(
            raw_bytes > 1_000_000,
            "the #32 fixture is unexpectedly small ({} bytes)".format(raw_bytes),
        )
        status_code, headers, payload, raw = put_config(daemon_b.socket_path, escaped_config)
        error = check_error_response(status_code, payload, 400, "invalid_config")
        message = error["message"]
        check(
            "JSON escaping" in message,
            "the JSON-escape rejection does not explain the cause: {}".format(message),
        )
        check(
            "control-message limit" in message,
            "the JSON-escape rejection does not name the control-message limit: {}".format(message),
        )
        check(
            str(MAX_HTTP_BODY) in message,
            "the JSON-escape rejection does not name the exact limit: {}".format(message),
        )
        check(
            sha256_text(read_text(config_b)) == before_oversize,
            "the JSON-escape rejection changed the configuration file",
        )
        still_oversize = status(daemon_b.socket_path)
        check(
            still_oversize["state"] == "running"
            and still_oversize["worker_pid"] == b_worker
            and still_oversize["session_id"] == b_session,
            "the JSON-escape rejection disturbed the running capture: {}".format(still_oversize),
        )

        # The same 1.5 MiB comment volume without quote expansion is still a
        # legal hot update and must not stop the worker.
        normal_large = ("# " + "x" * 72 + "\n") * 20000 + valid_b
        check(
            len(normal_large.encode("utf-8")) < MAX_HTTP_BODY,
            "the 1.5 MiB legal configuration fixture exceeds the raw HTTP limit",
        )
        status_code, headers, payload, raw = put_config(daemon_b.socket_path, normal_large)
        check(
            status_code == 200,
            "a 1.5 MiB legal configuration returned HTTP {}: {}".format(status_code, raw[:500]),
        )
        check(
            read_text(config_b) == normal_large,
            "the 1.5 MiB legal configuration was not written verbatim",
        )
        still_large = status(daemon_b.socket_path)
        check(
            still_large["state"] == "running"
            and still_large["worker_pid"] == b_worker
            and still_large["session_id"] == b_session,
            "the 1.5 MiB legal hot update disturbed the running capture: {}".format(still_large),
        )
        status_code, headers, payload, raw = put_config(daemon_b.socket_path, valid_b)
        check(status_code == 200, "restoring the B configuration returned HTTP {}".format(status_code))
        check(read_text(config_b) == valid_b, "the B configuration was not restored")

        # Malformed and oversized HTTP requests: JSON 400, daemon stays alive.
        malformed_cases = [
            (
                "missing-request-path",
                b"GET\r\n\r\n",
                ("request line", "path"),
            ),
            (
                "bad-content-length",
                b"PUT " + (API + "/config").encode("ascii")
                + b" HTTP/1.1\r\nContent-Length: nope\r\n\r\n",
                ("content-length",),
            ),
            (
                "oversized-headers",
                b"GET " + (API + "/status").encode("ascii")
                + b" HTTP/1.1\r\nX-Filler: " + b"a" * (70 * 1024) + b"\r\n\r\n",
                ("64 kib", "headers"),
            ),
            (
                "oversized-body",
                b"PUT " + (API + "/config").encode("ascii")
                + b" HTTP/1.1\r\nContent-Length: "
                + str(OVER_LIMIT_BODY).encode("ascii")
                + b"\r\n\r\n",
                ("2 mib",),
            ),
        ]
        checked = []
        for label, request, fragments in malformed_cases:
            response = raw_unix_http(daemon_b.socket_path, request)
            status_code, headers, payload, body = parse_raw_http(response, label)
            error = check_error_response(status_code, payload, 400, "invalid_config")
            message = error["message"].lower()
            for fragment in fragments:
                check(
                    fragment in message,
                    "{} error does not name {!r}: {}".format(label, fragment, error["message"]),
                )
            checked.append(label)
        check(
            status(daemon_b.socket_path)["state"] == "running",
            "a malformed request stopped the running capture",
        )
        check(read_text(config_b) == valid_b, "a malformed request changed the configuration")
        stop_capture(daemon_b.socket_path)
        return {
            "startup_failures": [
                "missing-interface:503",
                "missing-output-directory:400",
                "xdp-attach-conflict:503",
            ],
            "worker_crash_recovered": True,
            "json_escape_rejected": True,
            "large_normal_hot_update": True,
            "malformed_requests": checked,
        }
    finally:
        daemon_a.stop()
        daemon_b.stop()
        topology.destroy()


def scenario_multiport_limits(context):
    """Three 64 MiB ports work; every over-budget/colliding layout is a 400."""
    first = SimpleVeth(context, 0, "qa-mp0")
    second = SimpleVeth(context, 1, "qa-mp1")
    third = SimpleVeth(context, 2, "qa-mp2")
    for topology in (first, second, third):
        topology.create()
    config = context.scratch_path("qa-multiport.toml")
    outputs = [
        context.scratch_path("qa-multiport0.pcapng"),
        context.scratch_path("qa-multiport1.pcapng"),
        context.scratch_path("qa-multiport2.pcapng"),
    ]
    filters = [43000, 43001, 43002]
    valid_text = multiport_config(
        [
            {"iface": topology.host_if, "output": output, "filter": "port={}".format(port), "stats": True}
            for topology, output, port in zip((first, second, third), outputs, filters)
        ],
        memory_limit_mib=MEMORY_LIMIT_MIB,
    )
    write_private_text(config, valid_text)
    daemon = Daemon(context, "qa-multiport", config)
    daemon.start()
    try:
        daemon.wait_ready()
        status_code, payload = api_json(daemon.socket_path, "POST", API + "/capture/start")
        check(
            status_code == 200,
            "three-port start returned HTTP {}: {}".format(status_code, json.dumps(payload)[:800]),
        )
        check(payload["session"]["multi_port"] is True, "three-port session is not multi_port")
        session = session_paths(payload)
        ports = session["ports"]
        check(len(ports) == 3, "three-port session lists {} ports".format(len(ports)))
        wait_worker_stable(daemon.socket_path, payload["worker_pid"])

        for index, (topology, port_info, udp_port) in enumerate(zip((first, second, third), ports, filters)):
            send_frame(
                topology,
                context.scratch_path("qa-multiport-{}-match.frame".format(index)),
                udp_frame(55000 + index, udp_port, [10, 30 + index, 1, 2], [10, 30 + index, 1, 3]),
            )
            send_frame(
                topology,
                context.scratch_path("qa-multiport-{}-other.frame".format(index)),
                udp_frame(56000 + index, udp_port + 1, [10, 30 + index, 1, 2], [10, 30 + index, 1, 3]),
            )
            wait_packet_count(port_info["stats"], 1, timeout=15)
            check(
                session_paths(payload)["session_id"] == port_info["session_id"],
                "port #{} session id differs".format(index + 1),
            )

        sample = sample_worker(payload["worker_pid"], "three-port-worker")
        check(
            sample["rss_mib"] < MEMORY_LIMIT_MIB,
            "three-port RSS {:.1f} MiB exceeds the {} MiB hard limit".format(
                sample["rss_mib"], MEMORY_LIMIT_MIB
            ),
        )
        stopped = stop_capture(daemon.socket_path)
        check(stopped["state"] == "idle", "three-port stop did not reach idle")
        for index, port_info in enumerate(ports):
            meta = read_json(port_info["meta"])
            check(meta["status"] == "finished", "port #{} meta is not finished".format(index + 1))
            check(
                meta["stats"]["packets"] == 1,
                "port #{} archived {} packets, expected 1".format(index + 1, meta["stats"]["packets"]),
            )
            check(
                os.path.exists(port_info["output"]),
                "port #{} pcapng is missing".format(index + 1),
            )

        # Invalid layouts: concrete 400, no worker, no state change.
        dummy_ports = [
            {"iface": "lo", "output": context.scratch_path("qa-dummy-a.pcapng")},
            {"iface": "eth0", "output": context.scratch_path("qa-dummy-b.pcapng")},
            {"iface": "eth1", "output": context.scratch_path("qa-dummy-c.pcapng")},
            {"iface": "eth2", "output": context.scratch_path("qa-dummy-d.pcapng")},
        ]
        invalid_cases = [
            (
                "four-times-64",
                multiport_config(dummy_ports, memory_limit_mib=MEMORY_LIMIT_MIB),
                ("aggregate ring buffer", "192", "memory/engine-derived"),
            ),
            (
                "two-times-128",
                multiport_config(dummy_ports[:2], ring_buffer="128MB",
                                 memory_limit_mib=MEMORY_LIMIT_MIB),
                ("aggregate ring buffer", "192", "memory/engine-derived"),
            ),
            (
                "three-times-128",
                multiport_config(dummy_ports[:3], ring_buffer="128MB",
                                 memory_limit_mib=MEMORY_LIMIT_MIB),
                ("aggregate ring buffer", "192", "memory/engine-derived"),
            ),
            (
                "memory-both-fields",
                multiport_config(dummy_ports[:2],
                                 memory_limit_mib=MEMORY_LIMIT_MIB,
                                 memory_limit_fraction=0.25),
                ("memory_limit_mib", "memory_limit_fraction", "choose one"),
            ),
            (
                "memory-below-minimum",
                multiport_config(dummy_ports[:2], memory_limit_mib=255),
                ("safety minimum", "256"),
            ),
            (
                "ring-budget-override-zero",
                multiport_config(dummy_ports[:2],
                                 memory_limit_mib=MEMORY_LIMIT_MIB,
                                 ring_budget_mib=0),
                ("ring_budget_mib", "greater than zero"),
            ),
            (
                "ring-budget-override-over-memory",
                multiport_config(dummy_ports[:2],
                                 memory_limit_mib=MEMORY_LIMIT_MIB,
                                 ring_budget_mib=MEMORY_LIMIT_MIB + 1),
                ("ring_budget_mib", "exceeds the memory limit"),
            ),
            (
                "engine-derived-ring-budget",
                multiport_config(dummy_ports[:3], ring_buffer="128MB",
                                 memory_limit_mib=1024, veth_all=True),
                ("aggregate ring buffer", "368.0 mib",
                 "memory/engine-derived"),
            ),
            (
                "duplicate-iface",
                multiport_config(
                    [
                        {"iface": "lo", "output": context.scratch_path("qa-bad-iface-a.pcapng")},
                        {"iface": "lo", "output": context.scratch_path("qa-bad-iface-b.pcapng")},
                    ]
                ),
                ("more than once",),
            ),
            (
                "duplicate-output",
                multiport_config(
                    [
                        {"iface": "lo", "output": context.scratch_path("qa-bad-output.pcapng")},
                        {"iface": "eth0", "output": context.scratch_path("qa-bad-output.pcapng")},
                    ]
                ),
                ("collides",),
            ),
            (
                "duplicate-stats",
                multiport_config(
                    [
                        {
                            "iface": "lo",
                            "output": context.scratch_path("qa-bad-stats-a.pcapng"),
                            "stats": True,
                            "stats_path": context.scratch_path("qa-bad.stats.jsonl"),
                        },
                        {
                            "iface": "eth0",
                            "output": context.scratch_path("qa-bad-stats-b.pcapng"),
                            "stats": True,
                            "stats_path": context.scratch_path("qa-bad.stats.jsonl"),
                        },
                    ]
                ),
                ("stats", "collides"),
            ),
            (
                "ambiguous-top-level",
                "output = {}\n".format(json.dumps(context.scratch_path("qa-top.pcapng")))
                + multiport_config(dummy_ports[:2]),
                ("top-level", "output"),
            ),
        ]
        checked = []
        for label, bad_text, fragments in invalid_cases:
            write_private_text(config, bad_text)
            status_code, payload = api_json(daemon.socket_path, "POST", API + "/capture/start")
            error = check_error_response(status_code, payload, 400, "invalid_config")
            message = error["message"].lower()
            for fragment in fragments:
                check(
                    fragment in message,
                    "{} error does not name {!r}: {}".format(label, fragment, error["message"]),
                )
            after = status(daemon.socket_path)
            check(after["state"] == "idle", "{} left state {}".format(label, after["state"]))
            check(after["worker_pid"] is None, "{} spawned a worker".format(label))
            checked.append(label)

        # A valid layout still starts after every rejected one.
        write_private_text(config, valid_text)
        recovered = start_capture(daemon.socket_path)
        check(recovered["session"]["multi_port"] is True, "recovered session is not multi-port")
        wait_worker_stable(daemon.socket_path, recovered["worker_pid"])
        stop_capture(daemon.socket_path)
        return {
            "ports": 3,
            "ring_total": 3 * RING_64,
            "worker_rss_mib": round(sample["rss_mib"], 1),
            "invalid_layouts": checked,
        }
    finally:
        daemon.stop()
        for topology in (first, second, third):
            topology.destroy()


SCENARIOS = {
    "config-boundaries": scenario_config_boundaries,
    "api-concurrency": scenario_api_concurrency,
    "resource-leaks": scenario_resource_leaks,
    "error-paths": scenario_error_paths,
    "multiport-limits": scenario_multiport_limits,
}


def main():
    parser = argparse.ArgumentParser(
        description="Release QA scenarios for the nsm-cap daemon and capture worker."
    )
    parser.add_argument("--nsm-capd", required=True)
    parser.add_argument("--nsm-cap", required=True)
    parser.add_argument("--nsmbit", default=None)
    parser.add_argument("--nsmbit-probe", default=None)
    parser.add_argument("--flood", default=None)
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("--scenario", action="append", required=True)
    parser.add_argument("--os-label", default="ubuntu-24.04")
    args = parser.parse_args()

    unknown = [name for name in args.scenario if name not in SCENARIOS]
    if unknown:
        raise SystemExit("unknown scenario(s): {}".format(", ".join(unknown)))

    context = Context(args)
    results = []
    try:
        for name in args.scenario:
            started = time.time()
            try:
                details = SCENARIOS[name](context)
                results.append({"scenario": name, "status": "pass", "details": details})
                print("[PASS] {}: {}".format(name, json.dumps(details, sort_keys=True)), flush=True)
            except Exception as error:  # noqa: BLE001 - every failure is recorded
                results.append(
                    {
                        "scenario": name,
                        "status": "fail",
                        "error": str(error),
                        "traceback": traceback.format_exc(),
                    }
                )
                print("[FAIL] {}: {}".format(name, error), flush=True)
            finally:
                results[-1]["seconds"] = round(time.time() - started, 2)
    finally:
        shutil.rmtree(context.scratch, ignore_errors=True)

    summary = {
        "os_label": args.os_label,
        "kernel": os.uname().release,
        "scenarios": [item["scenario"] for item in results],
        "failures": [item["scenario"] for item in results if item["status"] != "pass"],
    }
    write_json(context.art("results.json"), results)
    write_json(context.art("summary.json"), summary)
    print(
        "qa cloud summary: {} scenario(s), {} failure(s)".format(
            len(results), len(summary["failures"])
        ),
        flush=True,
    )
    return 1 if summary["failures"] else 0


if __name__ == "__main__":
    sys.exit(main())
