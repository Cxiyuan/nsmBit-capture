#!/usr/bin/env python3
"""Stage-6 polishing-period daemon/API/hot-reload end-to-end tests.

Covers FP-6.1 .. FP-6.6 from `产品文档/06-功能打磨与热加载.md` against the real
`nsm-capd` supervisor, its worker (`nsm-cap capture`) and real veth/netns
pairs. The script runs as root on a GitHub-hosted Ubuntu runner; it never
imports product code and never builds anything locally.

Scenarios:
  socket-permissions  run directory 0700, socket 0600 and S_IFSOCK, lock/PID
                      0600, no TCP listener owned by the daemon, stale-socket
                      handling is exercised by a clean stop, a symlink run
                      directory is refused, and an unprivileged user cannot
                      connect.
  api-lifecycle       status/version, start/stop/restart, duplicate start 409,
                      stop while idle 409, worker SIGKILL -> failed with no
                      automatic restart, graceful stop finalises
                      pcapng/meta/stats, stop timeout reports 500/stopping
                      without SIGKILL, single-instance lock.
  config-edit         GET TOML, PUT valid 0600 atomic replacement, invalid
                      TOML/value 400 without touching the file, symlink path
                      refused, restart-only field 422/restart_required and
                      application after restart, unknown route 404.
  hot-userspace       userspace filter, stats interval, duration,
                      max_file_size and reserve_size hot-applied with the same
                      worker/session and capture uninterrupted; an invalid hot
                      update keeps the old filter working.
  hot-veth            `[veth.symmetric]` nets/ports/protos, non_ip,
                      parse_failure and archive_filter hot-applied on live XDP
                      maps while capture continues; a rejected update keeps the
                      old maps; `[veth.engine]` add/remove returns
                      restart_required; filter <-> veth switch requires a
                      restart.
  restart-sessions    daemon session file names (`foo.<id>.pcapng/.meta.json/
                      .stats.jsonl`), session id agreement, old session
                      finalised before the new one, no overwrite or mixing;
                      foreground `nsm-cap capture` and `nsmbit capture` keep the
                      exact --output path.
  compat-alias        `nsm-cap`, `nsmbit` (deprecated alias) and
                      `nsmbit-probe` smoke; `nsmbit capture` still writes the
                      exact output path.
  multiport           valid `[[capture]]` multi-port TOML through
                      `POST /capture/start`. Expected to pass; a 400 here is a
                      product blocker, reported by the failing job, never
                      skipped.
  stats-path          configured `stats_path` is written directly with the
                      session suffix (`custom-events.<id>.jsonl`); the session
                      status, `.meta.json` and stats event session ids agree.
  stats-path-cross-fs the same, with the stats file on a dedicated tmpfs (a
                      different device from the pcapng): direct write, no hard
                      link and no EXDEV.
  stats-path-derived  `stats = true` without `stats_path` derives
                      `foo.<id>.stats.jsonl` from the output (T-6-1). If the
                      product rejects this, it is a blocker and the job stays
                      red, never skipped.

There is no skip path and no `continue-on-error`: a scenario that cannot run
fails its job and leaves logs/JSON/evidence in the artifact directory.
"""

import argparse
import hashlib
import json
import os
import re
import shutil
import signal
import socket
import stat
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
    Failure,
    VethTopology,
    assert_file_mode,
    check,
    ethernet_frame,
    open_private_log,
    read_text,
    run,
    run_quiet,
    wait_until,
    write_bytes,
    write_json,
)

HERE = os.path.dirname(os.path.abspath(__file__))

SESSION_RE = re.compile(r"^\d{8}T\d{6}Z-[0-9a-f]{6}$")
API = "/nsm-cap/v1"
UNPRIVILEGED_UID = 65534
UNPRIVILEGED_GID = 65534


# ---------------------------------------------------------------------------
# Context and small helpers
# ---------------------------------------------------------------------------


class Context:
    def __init__(self, args):
        self.nsm_capd = os.path.abspath(args.nsm_capd)
        self.nsm_cap = os.path.abspath(args.nsm_cap)
        self.nsmbit = os.path.abspath(args.nsmbit) if args.nsmbit else None
        self.nsmbit_probe = (
            os.path.abspath(args.nsmbit_probe) if args.nsmbit_probe else None
        )
        self.artifacts = os.path.abspath(args.artifacts)
        self.os_label = args.os_label
        self.suffix = "{:04x}".format(os.getpid() & 0xFFFF)
        # The socket-permission scenario must let an unprivileged user walk to
        # the 0700 run directory; the run directory itself stays 0700.
        self.scratch = tempfile.mkdtemp(prefix="nsmbit-stage6-")
        os.chmod(self.scratch, 0o755)
        os.makedirs(self.artifacts, exist_ok=True)

    def art(self, name):
        return os.path.join(self.artifacts, name)

    def scratch_path(self, name):
        return os.path.join(self.scratch, name)


def write_private_text(path, text):
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def file_mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


def toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    return json.dumps(value)


def toml_array(values):
    return "[" + ", ".join(toml_value(value) for value in values) + "]"


def base_config(
    iface,
    output,
    *,
    filter_expression=None,
    stats_path=None,
    stats_without_path=False,
    snaplen=1500,
    duration=3600,
    stats_interval=1,
    max_file_size="10GB",
    reserve_size="0",
):
    lines = [
        "iface = {}".format(toml_value(iface)),
        "output = {}".format(toml_value(output)),
        "snaplen = {}".format(snaplen),
        "duration = {}".format(duration),
        "max_file_size = {}".format(toml_value(max_file_size)),
        "reserve_size = {}".format(toml_value(reserve_size)),
        'ring_buffer = "64MB"',
        "stats_interval = {}".format(stats_interval),
    ]
    if filter_expression is not None:
        lines.append("filter = {}".format(toml_value(filter_expression)))
    if stats_path is not None:
        lines.append("stats = true")
        lines.append("stats_path = {}".format(toml_value(stats_path)))
    elif stats_without_path:
        lines.append("stats = true")
    return "\n".join(lines) + "\n"


def session_suffixed_path(configured, session_id):
    """Configured stats file with `.<session_id>` inserted before its extension."""
    directory, name = os.path.split(configured)
    stem, extension = os.path.splitext(name)
    return os.path.join(directory, "{}.{}{}".format(stem, session_id, extension))


def derived_stats_path(output, session_id):
    """Stats name derived from output when no stats_path is configured."""
    stem, _extension = os.path.splitext(output)
    return "{}.{}.stats.jsonl".format(stem, session_id)


def veth_config(
    iface,
    output,
    *,
    nets,
    ports,
    protos,
    non_ip="drop",
    parse_failure="drop",
    archive_filter="veth",
    engines=None,
    duration=3600,
    stats_interval=1,
):
    lines = [
        "iface = {}".format(toml_value(iface)),
        "output = {}".format(toml_value(output)),
        "snaplen = 1500",
        "duration = {}".format(duration),
        'max_file_size = "10GB"',
        'reserve_size = "0"',
        'ring_buffer = "64MB"',
        "stats_interval = {}".format(stats_interval),
        "",
        "[veth]",
        'filter = "symmetric"',
        "archive_filter = {}".format(toml_value(archive_filter)),
        "non_ip = {}".format(toml_value(non_ip)),
        "parse_failure = {}".format(toml_value(parse_failure)),
        "",
        "[veth.symmetric]",
        "nets = {}".format(toml_array(nets)),
        "ports = {}".format(toml_array(ports)),
        "protos = {}".format(toml_array(protos)),
    ]
    if engines is not None:
        for name, engine_iface in engines:
            lines.extend(
                [
                    "",
                    "[[veth.engine]]",
                    "name = {}".format(toml_value(name)),
                    "iface = {}".format(toml_value(engine_iface)),
                ]
            )
    return "\n".join(lines) + "\n"


def multiport_config(ports):
    lines = [
        "snaplen = 1500",
        "duration = 3600",
        'max_file_size = "10GB"',
        'reserve_size = "0"',
        'ring_buffer = "64MB"',
        "stats_interval = 1",
    ]
    for iface, output in ports:
        lines.extend(
            [
                "",
                "[[capture]]",
                "iface = {}".format(toml_value(iface)),
                "output = {}".format(toml_value(output)),
            ]
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Minimal HTTP/1.1 client over the daemon's Unix socket
# ---------------------------------------------------------------------------


def unix_http(socket_path, method, target, body=b"", content_type=None, timeout=30):
    payload = body.encode("utf-8") if isinstance(body, str) else body
    request = (
        "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n"
        "Content-Length: {}\r\n".format(method, target, len(payload))
    )
    if content_type:
        request += "Content-Type: {}\r\n".format(content_type)
    request += "\r\n"
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    try:
        connection.connect(socket_path)
        connection.sendall(request.encode("ascii") + payload)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        connection.close()
    response = b"".join(chunks)
    header_end = response.find(b"\r\n\r\n")
    check(header_end >= 0, "daemon returned a malformed HTTP response: {!r}".format(response[:200]))
    header = response[:header_end].decode("latin-1")
    response_body = response[header_end + 4 :]
    lines = header.split("\r\n")
    match = re.match(r"HTTP/1\.1 (\d{3}) ", lines[0])
    check(match is not None, "cannot parse the HTTP status line: {!r}".format(lines[0]))
    status = int(match.group(1))
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    declared = int(headers.get("content-length", len(response_body)))
    check(
        declared == len(response_body),
        "HTTP Content-Length {} does not match the {} body bytes".format(
            declared, len(response_body)
        ),
    )
    return status, headers, response_body


def api_json(socket_path, method, target, document=None, timeout=30):
    body = b""
    content_type = None
    if document is not None:
        body = json.dumps(document).encode("utf-8")
        content_type = "application/json"
    status, headers, response = unix_http(
        socket_path, method, target, body, content_type, timeout
    )
    try:
        parsed = json.loads(response.decode("utf-8")) if response else None
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise Failure(
            "{} {} returned non-JSON body ({}): {!r}".format(
                method, target, error, response[:400]
            )
        )
    check(
        headers.get("content-type") == "application/json",
        "{} {} Content-Type is {!r}, expected application/json".format(
            method, target, headers.get("content-type")
        ),
    )
    return status, parsed


def check_error_response(status, payload, expected_status, expected_code):
    check(
        status == expected_status,
        "expected HTTP {}, got {} with body {}".format(
            expected_status, status, json.dumps(payload)[:400]
        ),
    )
    check(isinstance(payload, dict) and set(payload) == {"error"}, "error body must be {\"error\": {...}}")
    error = payload["error"]
    check(
        isinstance(error, dict) and set(error) >= {"code", "message"},
        "error object must carry code and message: {}".format(error),
    )
    check(
        error["code"] == expected_code,
        "expected error code {!r}, got {!r} ({})".format(
            expected_code, error["code"], error["message"]
        ),
    )
    check(
        isinstance(error["message"], str) and error["message"].strip(),
        "error message must be a non-empty human-readable string",
    )
    return error


def put_config(socket_path, text):
    status, headers, body = unix_http(
        socket_path,
        "PUT",
        API + "/config",
        text.encode("utf-8"),
        "application/toml",
    )
    try:
        payload = json.loads(body.decode("utf-8")) if body else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        payload = None
    return status, headers, payload, body


# ---------------------------------------------------------------------------
# Daemon harness
# ---------------------------------------------------------------------------


class Daemon:
    def __init__(self, context, tag, config_path, stop_timeout=5, run_dir=None):
        self.context = context
        self.tag = tag
        self.config_path = config_path
        self.run_dir = run_dir or context.scratch_path("run-{}".format(tag))
        self.socket_path = os.path.join(self.run_dir, "nsm-capd.sock")
        self.stop_timeout = stop_timeout
        self.log_path = context.art("{}.daemon.log".format(tag))
        self.handle = None
        self.process = None

    def start(self, worker=None, socket_path=None, run_dir=None):
        args = [
            self.context.nsm_capd,
            "--config",
            self.config_path,
            "--socket",
            socket_path or self.socket_path,
            "--run-dir",
            run_dir or self.run_dir,
            "--worker",
            worker or self.context.nsm_cap,
            "--stop-timeout",
            str(self.stop_timeout),
        ]
        print("+ {}".format(" ".join(args)), flush=True)
        self.handle = open_private_log(self.log_path)
        self.process = subprocess.Popen(
            args, stdout=self.handle, stderr=subprocess.STDOUT
        )

    def log(self):
        return read_text(self.log_path)

    def wait_ready(self, timeout=30):
        def ready():
            if self.process.poll() is not None:
                raise Failure(
                    "nsm-capd exited with code {} before listening:\n{}".format(
                        self.process.returncode, self.log()
                    )
                )
            try:
                status, payload = api_json(self.socket_path, "GET", API + "/version")
            except OSError:
                return False
            check(status == 200, "version returned HTTP {}: {}".format(status, payload))
            return True

        wait_until(ready, timeout, "nsm-capd API socket")

    def stop(self, timeout=30):
        if self.process is None:
            return
        if self.process.poll() is None:
            self.process.send_signal(signal.SIGTERM)
            try:
                self.process.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                # Test-harness cleanup only; the product is asserted not to
                # SIGKILL its worker elsewhere.
                self.process.kill()
                self.process.wait()
        if self.handle is not None and not self.handle.closed:
            self.handle.close()


# ---------------------------------------------------------------------------
# Traffic helpers (raw AF_PACKET frames, no stack replies)
# ---------------------------------------------------------------------------


def udp_frame(source_port, destination_port, source, destination, payload=b"NSM6UDP"):
    udp_length = 8 + len(payload)
    udp = struct.pack(">HHHH", source_port, destination_port, udp_length, 0) + payload
    total = 20 + len(udp)
    header = bytearray(20)
    header[0] = 0x45
    header[2:4] = struct.pack(">H", total)
    header[8] = 64
    header[9] = 17
    header[12:16] = bytes(source)
    header[16:20] = bytes(destination)
    return ethernet_frame(HOST_MAC, NS_MAC, 0x0800, bytes(header) + udp)


def tcp_frame(source_port, destination_port, source, destination):
    tcp = struct.pack(">HHIIHHHH", source_port, destination_port, 0, 0, 0x5002, 0xFFFF, 0, 0)
    total = 20 + len(tcp)
    header = bytearray(20)
    header[0] = 0x45
    header[2:4] = struct.pack(">H", total)
    header[8] = 64
    header[9] = 6
    header[12:16] = bytes(source)
    header[16:20] = bytes(destination)
    return ethernet_frame(HOST_MAC, NS_MAC, 0x0800, bytes(header) + tcp)


def arp_frame():
    payload = struct.pack(">HHBBH", 1, 0x0800, 6, 4, 1)
    payload += bytes.fromhex("026e736d0002") + bytes([10, 10, 1, 2])
    payload += bytes(6) + bytes([10, 10, 1, 1])
    return ethernet_frame("ff:ff:ff:ff:ff:ff", NS_MAC, 0x0806, payload)


def malformed_ipv4_frame():
    # Ethertype says IPv4, but IHL=4 means a 16-byte header: shorter than the
    # mandatory 20-byte IPv4 header, so the frame is a parse failure.
    return ethernet_frame(HOST_MAC, NS_MAC, 0x0800, b"\x44" + b"\x00" * 24)


def send_frame(topology, path, frame, count=1):
    write_bytes(path, frame)
    run(
        [
            "ip",
            "netns",
            "exec",
            topology.ns,
            sys.executable,
            NET_HELPER,
            "send-raw",
            "--iface",
            topology.ns_if,
            "--frame-file",
            path,
            "--count",
            str(count),
        ]
    )


def frame_l4_ports(frame):
    if len(frame) < 14:
        return None
    ethertype = struct.unpack(">H", frame[12:14])[0]
    offset = 14
    while ethertype in (0x8100, 0x88A8, 0x9100):
        if len(frame) < offset + 4:
            return None
        ethertype = struct.unpack(">H", frame[offset + 2 : offset + 4])[0]
        offset += 4
    if ethertype != 0x0800 or len(frame) < offset + 20:
        return None
    header = frame[offset:]
    if header[0] >> 4 != 4 or header[9] not in (6, 17):
        return None
    header_len = (header[0] & 0x0F) * 4
    if len(header) < header_len + 4:
        return None
    return struct.unpack(">HH", header[header_len : header_len + 4])


def parse_frames_file(path):
    frames = []
    if not os.path.exists(path):
        return frames
    with open(path, "rb") as handle:
        data = handle.read()
    offset = 0
    while offset + 4 <= len(data):
        length = struct.unpack(">I", data[offset : offset + 4])[0]
        offset += 4
        frames.append(data[offset : offset + length])
        offset += length
    return frames


# ---------------------------------------------------------------------------
# Engine veth fixture for the XDP hot-reload scenario
# ---------------------------------------------------------------------------


class SimpleVeth:
    """One veth pair with the peer in a namespace, without IP addresses.

    Used by the multi-port blocker scenario: two interfaces must exist for the
    daemon to bind, but no traffic is needed and duplicate host IPs would make
    the fixture fail before the product is exercised.
    """

    def __init__(self, context, index, iface, mtu=9000):
        self.context = context
        self.ns = "ns6s{}{}".format(index, context.suffix)
        self.host_if = iface
        self.peer_if = "s6r{}{}".format(index, context.suffix)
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
        for key in (
            "net.ipv6.conf.all.disable_ipv6",
            "net.ipv6.conf.default.disable_ipv6",
        ):
            run(self._ns("sysctl", "-w", "{}={}".format(key, 1)))
        run(["sysctl", "-w", "net.ipv6.conf.{}.disable_ipv6=1".format(self.host_if)])
        run(self._ns("sysctl", "-w", "net.ipv6.conf.{}.disable_ipv6=1".format(self.peer_if)))
        run(["ip", "link", "set", self.host_if, "up"])
        run(self._ns("ip", "link", "set", "dev", self.peer_if, "up"))
        run(self._ns("ip", "link", "set", "lo", "up"))

    def destroy(self):
        if not self.created:
            return
        run_quiet(["ip", "link", "del", self.host_if])
        run_quiet(["ip", "netns", "del", self.ns])
        self.created = False


class EngineTopology:
    def __init__(self, context, index, iface, mtu=9000):
        self.context = context
        self.ns = "ns6e{}{}".format(index, context.suffix)
        self.host_if = iface
        self.peer_if = "e6r{}{}".format(index, context.suffix)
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
        run(self._ns("ip", "link", "set", "dev", self.peer_if, "address", HOST_MAC))
        for key in (
            "net.ipv6.conf.all.disable_ipv6",
            "net.ipv6.conf.default.disable_ipv6",
        ):
            run(self._ns("sysctl", "-w", "{}={}".format(key, 1)))
        run(["sysctl", "-w", "net.ipv6.conf.{}.disable_ipv6=1".format(self.host_if)])
        run(self._ns("sysctl", "-w", "net.ipv6.conf.{}.disable_ipv6=1".format(self.peer_if)))
        run(self._ns("ip", "link", "set", "dev", self.peer_if, "promisc", "on"))
        run(["ip", "link", "set", self.host_if, "up"])
        run(self._ns("ip", "link", "set", "dev", self.peer_if, "up"))
        run(self._ns("ip", "link", "set", "lo", "up"))

    def destroy(self):
        if not self.created:
            return
        run_quiet(["ip", "link", "del", self.host_if])
        run_quiet(["ip", "netns", "del", self.ns])
        self.created = False


class NetnsProcess:
    def __init__(self, context, namespace, command, log_path):
        full = ["ip", "netns", "exec", namespace] + list(command)
        print("+ {}".format(" ".join(full)), flush=True)
        self.log_path = log_path
        self.handle = open_private_log(log_path)
        self.process = subprocess.Popen(full, stdout=self.handle, stderr=subprocess.STDOUT)

    def log(self):
        return read_text(self.log_path)

    def wait_ready(self, ready_path, timeout):
        def ready():
            if os.path.exists(ready_path):
                return True
            if self.process.poll() is not None:
                raise Failure(
                    "engine receiver exited with code {} before ready:\n{}".format(
                        self.process.returncode, self.log()
                    )
                )
            return False

        wait_until(ready, timeout, "engine receiver readiness")

    def wait(self, timeout):
        try:
            code = self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise Failure("engine receiver did not finish:\n{}".format(self.log()))
        finally:
            if not self.handle.closed:
                self.handle.close()
        return code


def start_engine_receiver(context, engine, tag, count, frames_path):
    ready = context.art("{}.ready".format(tag))
    if os.path.exists(ready):
        os.unlink(ready)
    receiver = NetnsProcess(
        context,
        engine.ns,
        [
            sys.executable,
            NET_HELPER,
            "recv-stream",
            "--iface",
            engine.peer_if,
            "--count",
            str(count),
            "--timeout",
            "30",
            "--out",
            context.art("{}.json".format(tag)),
            "--frames-out",
            frames_path,
            "--ready-file",
            ready,
        ],
        context.art("{}.receiver.log".format(tag)),
    )
    receiver.wait_ready(ready, 20)
    return receiver


# ---------------------------------------------------------------------------
# Config/session helpers
# ---------------------------------------------------------------------------


def start_capture(socket_path):
    status, payload = api_json(socket_path, "POST", API + "/capture/start")
    check(
        status == 200,
        "capture/start returned HTTP {}: {}".format(status, json.dumps(payload)[:800]),
    )
    check(payload["state"] == "running", "start did not reach running: {}".format(payload))
    session_id = payload["session_id"]
    check(
        isinstance(session_id, str) and SESSION_RE.match(session_id),
        "session id {!r} does not match YYYYMMDDTHHMMSSZ-<6hex>".format(session_id),
    )
    return payload


def wait_worker_stable(socket_path, worker_pid, seconds=2.0):
    """Assert the daemon-managed worker stays alive after `start` returns.

    The daemon spawns the worker from the short-lived API connection thread.
    If the worker's parent-death signal is tied to that thread instead of the
    daemon process, it receives SIGTERM as soon as the HTTP response is written.
    Every later reload then fails with a closed control channel, and capture
    stops after the first frame. This check makes that failure explicit instead
    of surfacing as a mysterious stats timeout.
    """
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        current = status(socket_path)
        check(
            current["state"] == "running",
            "capture worker did not stay running after start: state={} last_error={!r} "
            "worker_pid={}".format(
                current["state"], current["last_error"], current["worker_pid"]
            ),
        )
        check(
            current["worker_pid"] == worker_pid,
            "worker pid changed after start: {} -> {}".format(
                worker_pid, current["worker_pid"]
            ),
        )
        time.sleep(0.1)


def stop_capture(socket_path):
    status, payload = api_json(socket_path, "POST", API + "/capture/stop")
    check(
        status == 200,
        "capture/stop returned HTTP {}: {}".format(status, json.dumps(payload)[:800]),
    )
    check(payload["state"] == "idle", "stop did not reach idle: {}".format(payload))
    return payload


def status(socket_path):
    status_code, payload = api_json(socket_path, "GET", API + "/status")
    check(status_code == 200, "status returned HTTP {}: {}".format(status_code, payload))
    return payload


def session_paths(payload):
    session = payload.get("session")
    check(isinstance(session, dict), "status has no session object: {}".format(payload))
    for key in ("session_id", "output", "meta"):
        check(key in session, "session object is missing {}: {}".format(key, session))
    return session


def read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def read_jsonl(path):
    events = []
    if not os.path.exists(path):
        return events
    with open(path, "r", encoding="utf-8") as handle:
        for line in handle:
            line = line.strip()
            if line:
                events.append(json.loads(line))
    return events


def last_stats_event(path):
    stats_events = [event for event in read_jsonl(path) if event.get("event") == "stats"]
    return stats_events[-1] if stats_events else None


def wait_packet_count(stats_path, minimum, timeout=20):
    def reached():
        event = last_stats_event(stats_path)
        if event is None:
            return False
        return event["stats"]["packets"] >= minimum

    try:
        wait_until(reached, timeout, "stats packets >= {}".format(minimum), interval=0.1)
    except Failure:
        size = os.path.getsize(stats_path) if os.path.exists(stats_path) else "missing"
        print(
            "stats diagnosis: path={} size={} content={!r}".format(
                stats_path, size, read_text(stats_path)[:2000]
            ),
            flush=True,
        )
        raise


def wait_newer_stats_event(stats_path, previous_elapsed, timeout=20):
    def newer():
        event = last_stats_event(stats_path)
        if event is None:
            return None
        return event if event["elapsed_seconds"] > previous_elapsed else None

    return wait_until(
        newer, timeout, "a stats event newer than {:.0f}s".format(previous_elapsed),
        interval=0.1,
    )


def assert_finished_session(meta_path, stats_path, expected_snaplen=None):
    meta = read_json(meta_path)
    check(meta["status"] == "finished", "meta status is {!r}, expected finished".format(meta["status"]))
    check(meta["end_time_utc"] is not None, "finished meta has no end_time_utc")
    check(
        meta["exit_reason"] in ("signal", "duration", "file_size", "disk_full", "completed", "error"),
        "unexpected exit_reason {!r}".format(meta["exit_reason"]),
    )
    check(
        meta["files"]["stats_jsonl"] == stats_path,
        "meta records stats_jsonl {!r}, but the session stats file is {!r}".format(
            meta["files"]["stats_jsonl"], stats_path
        ),
    )
    if expected_snaplen is not None:
        check(
            meta["snaplen"] == expected_snaplen,
            "meta snaplen is {}, expected {}".format(meta["snaplen"], expected_snaplen),
        )
    events = read_jsonl(stats_path)
    check(events and events[0]["event"] == "start", "stats has no start event")
    check(events[-1]["event"] == "stop", "stats has no final stop event")
    for event in events:
        check(
            event["session_id"] == meta["session_id"],
            "stats event session_id {} differs from meta {}".format(
                event["session_id"], meta["session_id"]
            ),
        )
    return meta


def pcap_ports(path):
    info = parse_pcapng(path)
    ports = []
    for packet in info["packets"]:
        parsed = frame_l4_ports(packet["data"])
        if parsed is not None:
            ports.append(parsed[1])
    return info, ports


# ---------------------------------------------------------------------------
# Scenarios
# ---------------------------------------------------------------------------


def scenario_socket_permissions(context):
    config = context.scratch_path("socket.toml")
    write_private_text(
        config,
        base_config("lo", context.scratch_path("socket.pcapng"), filter_expression=None),
    )
    daemon = Daemon(context, "socket", config)
    daemon.start()
    try:
        daemon.wait_ready()
        check(stat.S_ISDIR(os.stat(daemon.run_dir).st_mode), "run directory is not a directory")
        check(
            file_mode(daemon.run_dir) == 0o700,
            "run directory mode is 0o{:o}, expected 0700".format(file_mode(daemon.run_dir)),
        )
        check(
            stat.S_ISSOCK(os.stat(daemon.socket_path).st_mode),
            "{} is not a Unix socket".format(daemon.socket_path),
        )
        assert_file_mode(daemon.socket_path, 0o600, "management socket")
        for name in ("nsm-capd.lock", "nsm-capd.pid"):
            path = os.path.join(daemon.run_dir, name)
            check(os.path.exists(path), "{} is missing".format(path))
            assert_file_mode(path, 0o600, name)

        # No TCP listener: none of the daemon's socket inodes may be a LISTEN
        # socket in /proc/net/tcp{,6}.
        fd_inodes = set()
        fd_dir = "/proc/{}/fd".format(daemon.process.pid)
        for name in os.listdir(fd_dir):
            try:
                target = os.readlink(os.path.join(fd_dir, name))
            except OSError:
                continue
            match = re.match(r"socket:\[(\d+)\]", target)
            if match:
                fd_inodes.add(match.group(1))
        check(fd_inodes, "could not find any socket descriptors for nsm-capd")

        def listen_inodes(path):
            result = set()
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    lines = handle.read().splitlines()[1:]
            except FileNotFoundError:
                return result
            for line in lines:
                fields = line.split()
                if len(fields) >= 10 and fields[3] == "0A":
                    result.add(fields[9])
            return result

        tcp_listen = listen_inodes("/proc/net/tcp") | listen_inodes("/proc/net/tcp6")
        overlap = fd_inodes & tcp_listen
        check(not overlap, "nsm-capd owns a TCP LISTEN socket (inode {})".format(overlap))

        unix_table = read_text("/proc/net/unix")
        check(
            daemon.socket_path in unix_table,
            "{} is not present in /proc/net/unix".format(daemon.socket_path),
        )

        # An unprivileged user cannot traverse the 0700 run directory. This is
        # not skipped when setpriv is missing: the job fails instead.
        probe = (
            "import socket, sys\n"
            "s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)\n"
            "try:\n"
            "    s.connect(sys.argv[1])\n"
            "except OSError as error:\n"
            "    print('connect_failed', error.errno, error)\n"
            "    sys.exit(0 if error.errno == 13 else 2)\n"
            "print('connected')\n"
            "sys.exit(3)\n"
        )
        denied = subprocess.run(
            [
                "setpriv",
                "--reuid={}".format(UNPRIVILEGED_UID),
                "--regid={}".format(UNPRIVILEGED_GID),
                "--clear-groups",
                sys.executable,
                "-I",
                "-c",
                probe,
                daemon.socket_path,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        check(
            denied.returncode == 0,
            "an unprivileged user reached the management socket (rc={}): {}".format(
                denied.returncode, denied.stdout
            ),
        )
        check(
            "connect_failed 13" in denied.stdout,
            "expected EACCES (13) for the unprivileged client, got: {}".format(denied.stdout),
        )
        # The daemon is still healthy after the denied attempt.
        status_payload = status(daemon.socket_path)
        check(status_payload["state"] == "idle", "daemon state changed after a denied peer")

        # A symlink run directory is refused instead of being followed.
        real_dir = context.scratch_path("real-run")
        os.makedirs(real_dir, mode=0o700, exist_ok=True)
        symlink_dir = context.scratch_path("run-symlink")
        if os.path.lexists(symlink_dir):
            os.unlink(symlink_dir)
        os.symlink(real_dir, symlink_dir)
        bad_log = context.art("socket-symlink-run.log")
        with open_private_log(bad_log) as handle:
            bad = subprocess.run(
                [
                    context.nsm_capd,
                    "--config",
                    config,
                    "--socket",
                    os.path.join(symlink_dir, "nsm-capd.sock"),
                    "--run-dir",
                    symlink_dir,
                    "--worker",
                    context.nsm_cap,
                ],
                stdout=handle,
                stderr=subprocess.STDOUT,
                timeout=20,
            )
        check(bad.returncode != 0, "a symlink run directory was accepted")
        check(
            "must be a real directory" in read_text(bad_log),
            "symlink run directory error is unclear: {}".format(read_text(bad_log)),
        )

        # A clean daemon stop removes the socket and PID file.
        daemon.process.send_signal(signal.SIGTERM)
        daemon.process.wait(timeout=30)
        check(
            not os.path.exists(daemon.socket_path),
            "daemon stop left the socket behind: {}".format(daemon.socket_path),
        )
        check(
            not os.path.exists(os.path.join(daemon.run_dir, "nsm-capd.pid")),
            "daemon stop left the PID file behind",
        )
        return {
            "run_dir_mode": "0700",
            "socket_mode": "0600",
            "tcp_listen_inodes": sorted(tcp_listen),
            "daemon_socket_inodes": len(fd_inodes),
            "unprivileged_client": "EACCES",
        }
    finally:
        daemon.stop()


def scenario_api_lifecycle(context):
    topology = VethTopology(context, "l1", mtu=9000)
    topology.create()
    config = context.scratch_path("lifecycle.toml")
    output = context.scratch_path("lifecycle.pcapng")
    write_private_text(
        config,
        base_config(topology.host_if, output, stats_path=context.scratch_path("lifecycle.custom.stats.jsonl")),
    )
    daemon = Daemon(context, "lifecycle", config, stop_timeout=1)
    daemon.start()
    try:
        daemon.wait_ready()
        initial = status(daemon.socket_path)
        check(initial["state"] == "idle", "new daemon is not idle: {}".format(initial))
        check(initial["worker_pid"] is None, "idle daemon reports a worker pid")
        check(initial["daemon_pid"] == daemon.process.pid, "status daemon_pid mismatch")

        version_status, version = api_json(daemon.socket_path, "GET", API + "/version")
        check(version_status == 200, "version returned HTTP {}".format(version_status))
        check(version["component"] == "nsm-capd", "version component is {!r}".format(version["component"]))
        check(bool(version["version"]), "version is empty")
        check(version["schema"] == initial["schema"], "version/status schema mismatch")

        status_code, payload = api_json(daemon.socket_path, "POST", API + "/capture/stop")
        check_error_response(status_code, payload, 409, "state_conflict")

        started = start_capture(daemon.socket_path)
        first_session = session_paths(started)
        check(started["worker_pid"] is not None, "running status has no worker pid")
        worker_pid = started["worker_pid"]
        wait_worker_stable(daemon.socket_path, worker_pid)

        status_code, payload = api_json(daemon.socket_path, "POST", API + "/capture/start")
        check_error_response(status_code, payload, 409, "state_conflict")

        # Worker crash: state failed, no automatic restart.
        os.kill(worker_pid, signal.SIGKILL)
        wait_until(
            lambda: status(daemon.socket_path)["state"] == "failed",
            10,
            "daemon to observe the worker crash",
        )
        crashed = status(daemon.socket_path)
        check(crashed["worker_pid"] is None, "crashed worker pid is still reported")
        check(
            "unexpectedly" in (crashed["last_error"] or ""),
            "crash last_error does not explain the unexpected exit: {!r}".format(
                crashed["last_error"]
            ),
        )
        # Watch a bounded window instead of sleeping blindly: a worker pid
        # appearing or the state leaving `failed` would prove an automatic
        # restart.
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            observation = status(daemon.socket_path)
            check(
                observation["state"] == "failed",
                "worker was restarted automatically after a crash: {}".format(observation),
            )
            check(
                observation["worker_pid"] is None,
                "a worker pid reappeared after a crash: {}".format(observation),
            )
            time.sleep(0.1)
        crashed_meta = read_json(first_session["meta"])
        check(
            crashed_meta["status"] == "running",
            "a crashed session must not be reported as cleanly finished: {}".format(crashed_meta),
        )

        recovered = start_capture(daemon.socket_path)
        check(
            recovered["session_id"] != first_session["session_id"],
            "recovery reused the crashed session id",
        )
        wait_worker_stable(daemon.socket_path, recovered["worker_pid"])
        stopped = stop_capture(daemon.socket_path)
        assert_finished_session(stopped["session"]["meta"], stopped["session"]["stats"])
        status_code, payload = api_json(daemon.socket_path, "POST", API + "/capture/stop")
        check_error_response(status_code, payload, 409, "state_conflict")

        # Stop timeout: a SIGSTOPped worker cannot finalise; the daemon reports
        # an error and must not SIGKILL it. After SIGCONT it finalises cleanly.
        timeout_started = start_capture(daemon.socket_path)
        timeout_worker = timeout_started["worker_pid"]
        wait_worker_stable(daemon.socket_path, timeout_worker)
        os.kill(timeout_worker, signal.SIGSTOP)
        status_code, payload = api_json(
            daemon.socket_path, "POST", API + "/capture/stop", timeout=20
        )
        check_error_response(status_code, payload, 500, "internal")
        check(
            "did not stop" in payload["error"]["message"],
            "timeout error does not explain the missed deadline: {}".format(
                payload["error"]["message"]
            ),
        )
        after_timeout = status(daemon.socket_path)
        check(after_timeout["state"] == "stopping", "timeout state is {!r}".format(after_timeout["state"]))
        check(after_timeout["worker_pid"] == timeout_worker, "worker disappeared on timeout")
        check(
            os.path.exists("/proc/{}".format(timeout_worker)),
            "worker was killed on stop timeout; cooperative stop must not SIGKILL",
        )
        os.kill(timeout_worker, signal.SIGCONT)
        # Wait a bounded time for the queued cooperative stop to finish. If the
        # worker is still `stopping`, retry the documented stop once instead of
        # pretending success.
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            current = status(daemon.socket_path)
            if current["state"] in ("idle", "failed"):
                break
            time.sleep(0.1)
        current = status(daemon.socket_path)
        if current["state"] == "stopping":
            status_code, payload = api_json(
                daemon.socket_path, "POST", API + "/capture/stop", timeout=20
            )
            check(
                status_code == 200,
                "retrying stop after a timeout returned HTTP {}: {}".format(status_code, payload),
            )
        final = status(daemon.socket_path)
        check(final["state"] == "idle", "worker did not finish gracefully: {}".format(final))
        assert_finished_session(timeout_started["session"]["meta"], timeout_started["session"]["stats"])

        # Single instance: a second daemon on the same run directory fails.
        second_log = context.art("lifecycle-second-daemon.log")
        with open_private_log(second_log) as handle:
            second = subprocess.run(
                [
                    context.nsm_capd,
                    "--config",
                    config,
                    "--socket",
                    os.path.join(daemon.run_dir, "other.sock"),
                    "--run-dir",
                    daemon.run_dir,
                    "--worker",
                    context.nsm_cap,
                ],
                stdout=handle,
                stderr=subprocess.STDOUT,
                timeout=20,
            )
        check(second.returncode != 0, "a second nsm-capd instance started")
        check(
            "another nsm-capd instance" in read_text(second_log),
            "single-instance error is unclear: {}".format(read_text(second_log)),
        )
        check(status(daemon.socket_path)["state"] == "idle", "first daemon was disturbed")

        # Restart from idle creates a new session.
        restarted = api_json(daemon.socket_path, "POST", API + "/capture/restart")[1]
        check(restarted["state"] == "running", "restart did not start capture")
        wait_worker_stable(daemon.socket_path, restarted["worker_pid"])
        check(
            restarted["session_id"] != timeout_started["session_id"],
            "restart reused the previous session id",
        )
        stop_capture(daemon.socket_path)
        return {
            "first_session": first_session["session_id"],
            "crashed_state": crashed["state"],
            "timeout_state": "stopping",
            "single_instance": "refused",
            "restart_session": restarted["session_id"],
        }
    finally:
        daemon.stop()
        topology.destroy()


def scenario_worker_lifetime(context):
    """The daemon-managed worker must survive the start API response.

    `nsm-capd` spawns the worker from the API connection thread. If the
    worker's parent-death signal follows that thread, it dies with SIGTERM as
    soon as the response is written, taking the capture session with it. This
    is the minimal reproduction, independent of reloads and sessions.
    """
    topology = VethTopology(context, "w1", mtu=9000)
    topology.create()
    config = context.scratch_path("worker-lifetime.toml")
    output = context.scratch_path("worker-lifetime.pcapng")
    write_private_text(
        config,
        base_config(
            topology.host_if,
            output,
            filter_expression="port=40000",
            stats_path=context.scratch_path("worker-lifetime.custom.stats.jsonl"),
        ),
    )
    daemon = Daemon(context, "worker-lifetime", config)
    daemon.start()
    try:
        daemon.wait_ready()
        started = start_capture(daemon.socket_path)
        wait_worker_stable(daemon.socket_path, started["worker_pid"], seconds=3.0)
        # A frame captured after the observation window proves the worker is
        # still servicing the ring, not merely reported as running.
        send_frame(
            topology,
            context.scratch_path("w1.frame"),
            udp_frame(50000, 40000, [10, 10, 1, 2], [10, 10, 1, 3]),
        )
        wait_packet_count(started["session"]["stats"], 1)
        stopped = stop_capture(daemon.socket_path)
        assert_finished_session(stopped["session"]["meta"], stopped["session"]["stats"])
        return {"worker_pid": started["worker_pid"], "session": stopped["session_id"]}
    finally:
        daemon.stop()
        topology.destroy()


def scenario_config_edit(context):
    topology = VethTopology(context, "c1", mtu=9000)
    topology.create()
    config = context.scratch_path("config-edit.toml")
    output = context.scratch_path("config-edit.pcapng")
    initial_text = base_config(
        topology.host_if,
        output,
        filter_expression="port=40000",
        stats_path=context.scratch_path("config-edit.custom.stats.jsonl"),
    )
    write_private_text(config, initial_text)
    daemon = Daemon(context, "config-edit", config)
    daemon.start()
    try:
        daemon.wait_ready()
        status_code, headers, body = unix_http(daemon.socket_path, "GET", API + "/config")
        check(status_code == 200, "GET config returned HTTP {}".format(status_code))
        check(
            headers.get("content-type") == "application/toml",
            "GET config Content-Type is {!r}".format(headers.get("content-type")),
        )
        check(body.decode("utf-8") == initial_text, "GET config does not match the file")

        started = start_capture(daemon.socket_path)
        worker_pid = started["worker_pid"]
        session_id = started["session_id"]
        wait_worker_stable(daemon.socket_path, worker_pid)

        # Valid hot PUT: atomic 0600 replacement, capture continues.
        hot_text = base_config(
            topology.host_if,
            output,
            filter_expression="port=40000",
            stats_path=context.scratch_path("config-edit.custom.stats.jsonl"),
            stats_interval=2,
        )
        status_code, headers, payload, raw = put_config(daemon.socket_path, hot_text)
        check(
            status_code == 200,
            "valid PUT returned HTTP {}: {}".format(status_code, raw[:500]),
        )
        check("stats_interval" in payload["applied"], "valid PUT did not apply stats_interval: {}".format(payload))
        valid_put_applied = payload["applied"]
        assert_file_mode(config, 0o600, "configuration file")
        check(read_text(config) == hot_text, "configuration file was not replaced atomically with the PUT body")
        leftovers = [
            name
            for name in os.listdir(os.path.dirname(config))
            if os.path.basename(config) in name and ".partial." in name
        ]
        check(not leftovers, "PUT left temporary files behind: {}".format(leftovers))
        after_hot = status(daemon.socket_path)
        check(after_hot["worker_pid"] == worker_pid, "valid PUT restarted the worker")
        check(after_hot["session_id"] == session_id, "valid PUT changed the session")
        print("config-edit after valid PUT: {}".format(json.dumps(after_hot)), flush=True)

        # Invalid TOML and invalid values: 400, file/runtime untouched.
        before_hash = sha256_text(read_text(config))
        for label, bad_text in (
            ("broken TOML", "iface = \n"),
            ("bad filter", base_config(topology.host_if, output, filter_expression="proto=sctp")),
            ("bad snaplen", base_config(topology.host_if, output, snaplen=0)),
        ):
            status_code, headers, payload, raw = put_config(daemon.socket_path, bad_text)
            check_error_response(status_code, payload, 400, "invalid_config")
            check(
                sha256_text(read_text(config)) == before_hash,
                "{} changed the configuration file".format(label),
            )
        check(status(daemon.socket_path)["state"] == "running", "invalid PUT stopped capture")

        # Symlink configuration path is refused instead of followed.
        real_config = context.scratch_path("config-real.toml")
        os.rename(config, real_config)
        os.symlink(real_config, config)
        symlink_body = base_config(topology.host_if, output, filter_expression="port=40001")
        status_code, headers, payload, raw = put_config(daemon.socket_path, symlink_body)
        check_error_response(status_code, payload, 400, "invalid_config")
        check("symbolic link" in payload["error"]["message"], "symlink error is unclear: {}".format(payload))
        check(os.path.islink(config), "PUT replaced the symlink instead of refusing it")
        check(read_text(real_config) == hot_text, "PUT wrote through the symlink")
        # Restore a regular file for the restart-required step.
        os.unlink(config)
        os.rename(real_config, config)

        # Restart-only field: 422, file persisted, worker keeps the old value.
        print(
            "config-edit before restart PUT: {}".format(
                json.dumps(status(daemon.socket_path))
            ),
            flush=True,
        )
        restart_text = base_config(
            topology.host_if,
            output,
            filter_expression="port=40000",
            stats_path=context.scratch_path("config-edit.custom.stats.jsonl"),
            snaplen=2000,
        )
        status_code, headers, payload, raw = put_config(daemon.socket_path, restart_text)
        check_error_response(status_code, payload, 422, "restart_required")
        check(
            "snaplen" in payload["error"]["details"]["restart_required"],
            "422 details do not name snaplen: {}".format(payload),
        )
        live = status(daemon.socket_path)
        check("snaplen" in live["restart_required"], "status restart_required does not list snaplen")
        check(live["worker_pid"] == worker_pid, "422 restarted the worker")
        check(read_text(config) == restart_text, "422 did not persist the validated configuration")
        old_meta = read_json(started["session"]["meta"])
        check(old_meta["snaplen"] == 1500, "running session already uses the new snaplen")

        restarted = api_json(daemon.socket_path, "POST", API + "/capture/restart")[1]
        new_session = session_paths(restarted)
        wait_worker_stable(daemon.socket_path, restarted["worker_pid"])
        new_meta = read_json(new_session["meta"])
        check(new_meta["snaplen"] == 2000, "restart did not apply snaplen=2000: {}".format(new_meta["snaplen"]))
        check(
            not status(daemon.socket_path)["restart_required"],
            "restart did not clear restart_required",
        )
        stop_capture(daemon.socket_path)

        # Unknown route/method: 404 not_found with the documented error body.
        status_code, payload = api_json(daemon.socket_path, "GET", API + "/does-not-exist")
        check_error_response(status_code, payload, 404, "not_found")
        status_code, payload = api_json(daemon.socket_path, "POST", API + "/status")
        check_error_response(status_code, payload, 404, "not_found")
        return {
            "valid_put_applied": valid_put_applied,
            "restart_session": new_session["session_id"],
            "snaplen_after_restart": new_meta["snaplen"],
        }
    finally:
        daemon.stop()
        topology.destroy()


def scenario_hot_userspace(context):
    topology = VethTopology(context, "h1", mtu=9000)
    topology.create()
    config = context.scratch_path("hot-userspace.toml")
    output = context.scratch_path("hot-userspace.pcapng")
    stats_path = context.scratch_path("hot-userspace.custom.stats.jsonl")

    def text(filter_expression, stats_interval=1, duration=3600, max_file_size="10GB", reserve_size="0"):
        return base_config(
            topology.host_if,
            output,
            filter_expression=filter_expression,
            stats_path=stats_path,
            stats_interval=stats_interval,
            duration=duration,
            max_file_size=max_file_size,
            reserve_size=reserve_size,
        )

    write_private_text(config, text("port=40000"))
    daemon = Daemon(context, "hot-userspace", config)
    daemon.start()
    try:
        daemon.wait_ready()
        started = start_capture(daemon.socket_path)
        worker_pid = started["worker_pid"]
        session_id = started["session_id"]
        wait_worker_stable(daemon.socket_path, worker_pid)
        session_stats = session_paths(started)["stats"]
        print(
            "hot-userspace config={!r} session={} stats={}".format(
                read_text(config), session_id, session_stats
            ),
            flush=True,
        )

        send_frame(topology, context.scratch_path("h1-40000-a.frame"), udp_frame(50000, 40000, [10, 10, 1, 2], [10, 10, 1, 3]))
        send_frame(topology, context.scratch_path("h1-40001-a.frame"), udp_frame(50000, 40001, [10, 10, 1, 2], [10, 10, 1, 3]))
        wait_packet_count(session_stats, 1)

        status_code, headers, payload, raw = put_config(daemon.socket_path, text("port=40001"))
        check(status_code == 200, "filter PUT returned HTTP {}: {}".format(status_code, raw[:500]))
        check("filter" in payload["applied"], "filter was not reported as applied: {}".format(payload))
        check(status(daemon.socket_path)["worker_pid"] == worker_pid, "filter reload restarted the worker")
        check(status(daemon.socket_path)["session_id"] == session_id, "filter reload changed the session")

        send_frame(topology, context.scratch_path("h1-40000-b.frame"), udp_frame(50000, 40000, [10, 10, 1, 2], [10, 10, 1, 3]))
        send_frame(topology, context.scratch_path("h1-40001-b.frame"), udp_frame(50000, 40001, [10, 10, 1, 2], [10, 10, 1, 3]))
        wait_packet_count(session_stats, 2)

        # A failing hot update keeps the old filter: the old port still
        # matches, the rejected new port does not.
        before_hash = sha256_text(read_text(config))
        status_code, headers, payload, raw = put_config(daemon.socket_path, text("proto=sctp"))
        check_error_response(status_code, payload, 400, "invalid_config")
        check(sha256_text(read_text(config)) == before_hash, "invalid hot update changed the file")
        check(status(daemon.socket_path)["state"] == "running", "invalid hot update stopped capture")
        baseline_elapsed = last_stats_event(session_stats)["elapsed_seconds"]
        send_frame(topology, context.scratch_path("h1-40000-c.frame"), udp_frame(50000, 40000, [10, 10, 1, 2], [10, 10, 1, 3]))
        send_frame(topology, context.scratch_path("h1-40001-c.frame"), udp_frame(50000, 40001, [10, 10, 1, 2], [10, 10, 1, 3]))
        # Wait for a stats event that covers both frames; the count must stay at
        # 3 because the rejected filter is not applied: only the last successful
        # filter (port=40001) writes, so the 40000 frame is not archived.
        event = wait_newer_stats_event(session_stats, baseline_elapsed)
        check(
            event["stats"]["packets"] == 3,
            "the rejected filter did not keep the old rule active: {}".format(event),
        )

        # Other hot fields: applied as a set, capture/session unchanged.
        hot_text = text("port=40000", stats_interval=2, duration=120, max_file_size="2GB", reserve_size="1MB")
        status_code, headers, payload, raw = put_config(daemon.socket_path, hot_text)
        check(status_code == 200, "hot fields PUT returned HTTP {}: {}".format(status_code, raw[:500]))
        for field in ("filter", "stats_interval", "duration", "max_file_size", "reserve_size"):
            check(field in payload["applied"], "{} was not reported as applied: {}".format(field, payload))
        after_hot = status(daemon.socket_path)
        check(after_hot["worker_pid"] == worker_pid, "hot fields restarted the worker")
        check(after_hot["session_id"] == session_id, "hot fields changed the session")
        check(after_hot["state"] == "running", "hot fields stopped capture")

        stopped = stop_capture(daemon.socket_path)
        info, ports = pcap_ports(stopped["session"]["output"])
        # a: port=40000. b: successful hot update to port=40001. c: after the
        # rejected update the last successful rule (40001) must still be active,
        # so c writes 40001. The final hot-fields PUT moves the filter to
        # 40000 only after c, and no frame is sent afterwards.
        check(
            ports == [40000, 40001, 40001],
            "pcapng ports are {}, expected [40000, 40001, 40001]".format(ports),
        )
        check(len(info["packets"]) == 3, "pcapng has {} packets, expected 3".format(len(info["packets"])))
        assert_finished_session(stopped["session"]["meta"], stopped["session"]["stats"])
        return {"ports": ports, "session": stopped["session_id"], "worker": worker_pid}
    finally:
        daemon.stop()
        topology.destroy()


def scenario_hot_veth(context):
    mirror = VethTopology(context, "v1", mtu=9000)
    mirror.create()
    engines = [
        EngineTopology(context, 0, "nsmbit-zeek"),
        EngineTopology(context, 1, "nsmbit-suricata"),
    ]
    for engine in engines:
        engine.create()
    config = context.scratch_path("hot-veth.toml")
    output = context.scratch_path("hot-veth.pcapng")

    def text(nets, ports, protos, non_ip="drop", parse_failure="drop", archive_filter="veth", engines_override=None):
        return veth_config(
            mirror.host_if,
            output,
            nets=nets,
            ports=ports,
            protos=protos,
            non_ip=non_ip,
            parse_failure=parse_failure,
            archive_filter=archive_filter,
            engines=engines_override,
        )

    write_private_text(
        config,
        text(["10.10.0.0/16"], [5000], ["udp"], archive_filter="all"),
    )
    daemon = Daemon(context, "hot-veth", config)
    daemon.start()
    try:
        daemon.wait_ready()
        started = start_capture(daemon.socket_path)
        worker_pid = started["worker_pid"]
        session_id = started["session_id"]
        wait_worker_stable(daemon.socket_path, worker_pid)

        def phase(tag, expected_count, frames):
            frames_path = context.art("{}.frames.bin".format(tag))
            receiver = start_engine_receiver(context, engines[0], tag, expected_count, frames_path)
            for index, frame in enumerate(frames):
                send_frame(mirror, context.scratch_path("{}-{}.frame".format(tag, index)), frame)
            code = receiver.wait(40)
            check(code == 0, "engine receiver {} failed:\n{}".format(tag, receiver.log()))
            return parse_frames_file(frames_path)

        # A: symmetric ports=5000; only the 5000 frame is copied.
        received = phase(
            "veth-a",
            1,
            [
                udp_frame(51000, 5000, [10, 10, 1, 2], [10, 10, 1, 3]),
                udp_frame(51000, 5001, [10, 10, 1, 2], [10, 10, 1, 3]),
            ],
        )
        check(
            [frame_l4_ports(frame)[1] for frame in received] == [5000],
            "phase A engine copy is wrong",
        )

        # B: ports hot-updated to 5001 while capture continues.
        status_code, headers, payload, raw = put_config(
            daemon.socket_path, text(["10.10.0.0/16"], [5001], ["udp"], archive_filter="all")
        )
        check(status_code == 200, "veth ports PUT returned {}: {}".format(status_code, raw[:400]))
        check("veth.symmetric" in payload["applied"], "ports change not applied: {}".format(payload))
        check(status(daemon.socket_path)["worker_pid"] == worker_pid, "veth reload restarted the worker")
        check(status(daemon.socket_path)["session_id"] == session_id, "veth reload changed the session")
        received = phase(
            "veth-b",
            1,
            [
                udp_frame(51000, 5000, [10, 10, 1, 2], [10, 10, 1, 3]),
                udp_frame(51000, 5001, [10, 10, 1, 2], [10, 10, 1, 3]),
            ],
        )
        check(
            [frame_l4_ports(frame)[1] for frame in received] == [5001],
            "phase B engine copy is wrong",
        )

        # C: archive_filter veth; the non-matching archive frame must stop
        # being written while engine delivery is unchanged.
        status_code, headers, payload, raw = put_config(
            daemon.socket_path, text(["10.10.0.0/16"], [5001], ["udp"], archive_filter="veth")
        )
        check(status_code == 200, "archive_filter PUT returned {}: {}".format(status_code, raw[:400]))
        check("archive_filter" in payload["applied"], "archive_filter change not applied: {}".format(payload))
        received = phase(
            "veth-c",
            1,
            [
                udp_frame(51000, 5000, [10, 10, 1, 2], [10, 10, 1, 3]),
                udp_frame(51000, 5001, [10, 10, 1, 2], [10, 10, 1, 3]),
            ],
        )
        check(
            [frame_l4_ports(frame)[1] for frame in received] == [5001],
            "phase C engine copy is wrong",
        )

        # D: non_ip pass.
        status_code, headers, payload, raw = put_config(
            daemon.socket_path,
            text(["10.10.0.0/16"], [5001], ["udp"], non_ip="pass", archive_filter="veth"),
        )
        check(status_code == 200, "non_ip PUT returned {}: {}".format(status_code, raw[:400]))
        check("non_ip" in payload["applied"], "non_ip change not applied: {}".format(payload))
        received = phase("veth-d", 1, [arp_frame()])
        check(
            len(received) == 1 and struct.unpack(">H", received[0][12:14])[0] == 0x0806,
            "phase D did not deliver the non-IP frame",
        )

        # E: parse_failure pass.
        status_code, headers, payload, raw = put_config(
            daemon.socket_path,
            text(
                ["10.10.0.0/16"],
                [5001],
                ["udp"],
                non_ip="pass",
                parse_failure="pass",
                archive_filter="veth",
            ),
        )
        check(status_code == 200, "parse_failure PUT returned {}: {}".format(status_code, raw[:400]))
        check("parse_failure" in payload["applied"], "parse_failure change not applied: {}".format(payload))
        received = phase("veth-e", 1, [malformed_ipv4_frame()])
        check(len(received) == 1, "phase E did not deliver the malformed-IP frame")

        # F: nets and protos hot-updated together; only TCP 5001 in 10.20/16.
        status_code, headers, payload, raw = put_config(
            daemon.socket_path,
            text(
                ["10.20.0.0/16"],
                [5001],
                ["tcp"],
                non_ip="pass",
                parse_failure="pass",
                archive_filter="veth",
            ),
        )
        check(status_code == 200, "nets/protos PUT returned {}: {}".format(status_code, raw[:400]))
        check("veth.symmetric" in payload["applied"], "nets/protos change not applied: {}".format(payload))
        received = phase(
            "veth-f",
            1,
            [
                udp_frame(51000, 5001, [10, 20, 1, 2], [10, 20, 1, 3]),
                tcp_frame(51000, 5001, [10, 20, 1, 2], [10, 20, 1, 3]),
            ],
        )
        check(
            len(received) == 1 and received[0][23] == 6,
            "phase F delivered the wrong protocol",
        )

        # A rejected hot update must keep the previous XDP maps.
        status_code, headers, payload, raw = put_config(
            daemon.socket_path,
            text(
                ["not-a-cidr"],
                [5001],
                ["tcp"],
                non_ip="pass",
                parse_failure="pass",
                archive_filter="veth",
            ),
        )
        check_error_response(status_code, payload, 400, "invalid_config")
        received = phase(
            "veth-g",
            1,
            [tcp_frame(51000, 5001, [10, 20, 1, 2], [10, 20, 1, 3])],
        )
        check(len(received) == 1, "old XDP maps did not survive a rejected update")

        # Engine add/remove is restart_required, not silently ignored.
        status_code, headers, payload, raw = put_config(
            daemon.socket_path,
            text(
                ["10.20.0.0/16"],
                [5001],
                ["tcp"],
                non_ip="pass",
                parse_failure="pass",
                archive_filter="veth",
                engines_override=[
                    ("engine-zeek", "nsmbit-zeek"),
                    ("engine-extra", "nsmbit-extra"),
                ],
            ),
        )
        check_error_response(status_code, payload, 422, "restart_required")
        check(
            "veth.engine" in payload["error"]["details"]["restart_required"],
            "engine change did not report veth.engine: {}".format(payload),
        )
        check(status(daemon.socket_path)["state"] == "running", "engine change stopped capture")

        # Userspace filter <-> veth switch requires a restart.
        filter_text = base_config(mirror.host_if, output, filter_expression="port=5001")
        status_code, headers, payload, raw = put_config(daemon.socket_path, filter_text)
        check_error_response(status_code, payload, 422, "restart_required")
        check(
            "veth" in payload["error"]["details"]["restart_required"],
            "filter/veth switch did not report veth: {}".format(payload),
        )
        check(status(daemon.socket_path)["worker_pid"] == worker_pid, "switch attempt restarted the worker")

        stopped = stop_capture(daemon.socket_path)
        info, ports = pcap_ports(stopped["session"]["output"])
        # A+B were archive=all: two 5000 frames and two 5001 frames. C onward
        # use archive=veth, so phase C's 5000 frame must be absent.
        check(
            ports.count(5000) == 2,
            "archive_filter=veth still archived non-matching 5000 frames: {}".format(ports),
        )
        check(
            ports.count(5001) == 5,
            "expected five archived 5001 frames (A1+B1+C1+F1+G1), got {}".format(ports),
        )
        final_meta = read_json(stopped["session"]["meta"])
        check(final_meta["status"] == "finished", "hot-veth meta is not finished: {}".format(final_meta))
        return {
            "engine_copies": 7,
            "archived_ports": ports,
            "worker": worker_pid,
            "session": stopped["session_id"],
        }
    finally:
        daemon.stop()
        for engine in engines:
            engine.destroy()
        mirror.destroy()


def scenario_restart_sessions(context):
    topology = VethTopology(context, "r1", mtu=9000)
    topology.create()
    config = context.scratch_path("restart.toml")
    output = context.scratch_path("restart.pcapng")
    stats_path = context.scratch_path("restart.custom.stats.jsonl")
    write_private_text(
        config,
        base_config(topology.host_if, output, filter_expression="port=40000", stats_path=stats_path),
    )
    daemon = Daemon(context, "restart", config)
    daemon.start()
    try:
        daemon.wait_ready()
        started = start_capture(daemon.socket_path)
        first = session_paths(started)
        first_id = first["session_id"]
        wait_worker_stable(daemon.socket_path, started["worker_pid"])
        check(first_id in first["output"], "session id is not in the output name: {}".format(first))
        check(
            first["output"].endswith("restart.{}.pcapng".format(first_id)),
            "output name is not restart.<id>.pcapng: {}".format(first["output"]),
        )
        first_expected_stats = session_suffixed_path(stats_path, first_id)
        check(
            first["stats"] == first_expected_stats,
            "stats path is {!r}, expected the configured file with the session suffix {!r}".format(
                first["stats"], first_expected_stats
            ),
        )
        check(
            first["meta"].endswith("restart.{}.meta.json".format(first_id)),
            "meta name is not restart.<id>.meta.json: {}".format(first["meta"]),
        )
        check(stat.S_ISREG(os.stat(first["meta"]).st_mode), "meta file is missing")
        first_meta = read_json(first["meta"])
        check(
            first_meta["session_id"] == first_id,
            "meta session_id differs from the file name",
        )
        check(
            first_meta["files"]["stats_jsonl"] == first_expected_stats,
            "meta records stats_jsonl {!r}, expected {!r}".format(
                first_meta["files"]["stats_jsonl"], first_expected_stats
            ),
        )

        send_frame(topology, context.scratch_path("r1-a.frame"), udp_frame(50000, 40000, [10, 10, 1, 2], [10, 10, 1, 3]))
        wait_packet_count(first["stats"], 1)

        second = api_json(daemon.socket_path, "POST", API + "/capture/restart")[1]
        second_session = session_paths(second)
        second_id = second_session["session_id"]
        wait_worker_stable(daemon.socket_path, second["worker_pid"])
        check(second_id != first_id, "restart reused the session id")
        check(
            second_session["output"] != first["output"],
            "restart reused the old pcapng path",
        )
        check(
            second_session["stats"] == session_suffixed_path(stats_path, second_id),
            "new session stats path is {!r}, expected the configured file with the new session suffix".format(
                second_session["stats"]
            ),
        )

        # The old session must be finalised before/independently of the new
        # one, and its bytes must not change afterwards.
        first_meta = read_json(first["meta"])
        check(first_meta["status"] == "finished", "old meta was not finalised on restart")
        first_events = read_jsonl(first["stats"])
        check(first_events[-1]["event"] == "stop", "old stats has no stop event")
        # Hash the old file only after restart finalised it, then prove the new
        # session does not touch those bytes again.
        first_output_hash = sha256_file(first["output"])

        send_frame(topology, context.scratch_path("r1-b.frame"), udp_frame(50000, 40000, [10, 10, 1, 2], [10, 10, 1, 3]))
        wait_packet_count(second_session["stats"], 1)
        stopped = stop_capture(daemon.socket_path)
        check(
            sha256_file(first["output"]) == first_output_hash,
            "the new session modified the finished pcapng",
        )
        second_meta = assert_finished_session(stopped["session"]["meta"], stopped["session"]["stats"])
        check(second_meta["session_id"] == second_id, "new meta session id differs")
        check(
            stopped["session"]["output"] != first["output"],
            "new session overwrote the old pcapng path",
        )
        first_info, first_ports = pcap_ports(first["output"])
        second_info, second_ports = pcap_ports(second_session["output"])
        check(first_ports == [40000] and len(first_info["packets"]) == 1, "old session content is wrong")
        check(second_ports == [40000] and len(second_info["packets"]) == 1, "new session content is mixed")

        # Foreground paths are unchanged and do not gain a session suffix.
        foreground = context.scratch_path("foreground.pcapng")
        run(
            [
                context.nsm_cap,
                "capture",
                "--iface",
                topology.host_if,
                "--output",
                foreground,
                "--duration",
                "1",
                "--snaplen",
                "1500",
                "--reserve-size",
                "0",
            ]
        )
        check(os.path.isfile(foreground), "nsm-cap capture did not write the exact output path")
        check(os.path.isfile(foreground.replace(".pcapng", ".meta.json")), "foreground meta path is not exact")
        check(
            not any(name.startswith("foreground.") and SESSION_RE.search(name) for name in os.listdir(context.scratch)),
            "foreground capture added a daemon session suffix",
        )
        foreground_meta = read_json(foreground.replace(".pcapng", ".meta.json"))
        check(foreground_meta["status"] == "finished", "foreground meta is not finished")
        check(
            foreground_meta["files"]["pcapng"] == foreground,
            "foreground meta records a different path",
        )

        return {
            "first_session": first_id,
            "second_session": second_id,
            "foreground": foreground,
        }
    finally:
        daemon.stop()
        topology.destroy()


def scenario_compat_alias(context):
    if context.nsmbit is None or context.nsmbit_probe is None:
        raise Failure("compat-alias needs --nsmbit and --nsmbit-probe")
    topology = VethTopology(context, "a1", mtu=9000)
    topology.create()
    try:
        for label, binary in (
            ("nsm-cap", context.nsm_cap),
            ("nsmbit", context.nsmbit),
            ("nsmbit-probe", context.nsmbit_probe),
        ):
            result = run([binary, "--version"])
            check(
                result.stdout.strip() != "",
                "{} --version produced no output".format(label),
            )
        for label, binary in (
            ("nsm-cap", context.nsm_cap),
            ("nsmbit", context.nsmbit),
        ):
            output = context.scratch_path("{}-alias.pcapng".format(label))
            result = run(
                [
                    binary,
                    "capture",
                    "--iface",
                    topology.host_if,
                    "--output",
                    output,
                    "--duration",
                    "1",
                    "--snaplen",
                    "1500",
                    "--reserve-size",
                    "0",
                ]
            )
            check(os.path.isfile(output), "{} capture did not write the exact output path".format(label))
            meta = read_json(output.replace(".pcapng", ".meta.json"))
            check(meta["status"] == "finished", "{} capture did not finish cleanly".format(label))
            check(meta["files"]["pcapng"] == output, "{} capture changed the output path".format(label))
            check(
                "capture_complete" in result.stdout,
                "{} capture did not report a normal shutdown: {}".format(label, result.stdout),
            )
        return {"versions": ["nsm-cap", "nsmbit", "nsmbit-probe"], "foreground": "exact paths"}
    finally:
        topology.destroy()


def scenario_multiport(context):
    first = SimpleVeth(context, 0, "nsmbit-mp0")
    second = SimpleVeth(context, 1, "nsmbit-mp1")
    first.create()
    second.create()
    config = context.scratch_path("multiport.toml")
    output0 = context.scratch_path("multiport0.pcapng")
    output1 = context.scratch_path("multiport1.pcapng")
    write_private_text(
        config,
        multiport_config([(first.host_if, output0), (second.host_if, output1)]),
    )
    daemon = Daemon(context, "multiport", config)
    daemon.start()
    try:
        daemon.wait_ready()
        status_code, payload = api_json(daemon.socket_path, "POST", API + "/capture/start")
        check(
            status_code == 200,
            "a valid [[capture]] multi-port config must start through the API; got HTTP {}: {}".format(
                status_code, json.dumps(payload)[:1200]
            ),
        )
        check(payload["state"] == "running", "multi-port start did not reach running: {}".format(payload))
        wait_worker_stable(daemon.socket_path, payload["worker_pid"])
        stop_capture(daemon.socket_path)
        return {"multi_port": "started"}
    finally:
        daemon.stop()
        first.destroy()
        second.destroy()


def scenario_stats_path(context):
    topology = VethTopology(context, "s1", mtu=9000)
    topology.create()
    config = context.scratch_path("stats-path.toml")
    output = context.scratch_path("stats-path.pcapng")
    configured = context.scratch_path("custom-events.jsonl")
    write_private_text(
        config,
        base_config(topology.host_if, output, filter_expression="port=40000", stats_path=configured),
    )
    daemon = Daemon(context, "stats-path", config)
    daemon.start()
    try:
        daemon.wait_ready()
        started = start_capture(daemon.socket_path)
        session = session_paths(started)
        session_id = session["session_id"]
        wait_worker_stable(daemon.socket_path, started["worker_pid"])
        expected = session_suffixed_path(configured, session_id)
        check(
            session["stats"] == expected,
            "session stats path is {!r}, expected the configured file with the session suffix {!r}".format(
                session["stats"], expected
            ),
        )
        check(
            not os.path.exists(configured),
            "the daemon wrote the un-suffixed configured stats path {}; sessions must not mix".format(
                configured
            ),
        )
        send_frame(topology, context.scratch_path("s1.frame"), udp_frame(50000, 40000, [10, 10, 1, 2], [10, 10, 1, 3]))
        wait_packet_count(expected, 1)
        stopped = stop_capture(daemon.socket_path)
        assert_finished_session(stopped["session"]["meta"], expected)
        check(os.path.isfile(expected), "session stats file {} is missing".format(expected))
        assert_file_mode(expected, 0o600, "session stats file")
        check(
            os.stat(expected).st_nlink == 1,
            "session stats file has link count {}; a direct write was expected".format(
                os.stat(expected).st_nlink
            ),
        )
        check("EXDEV" not in daemon.log(), "daemon log contains EXDEV")
        events = read_jsonl(expected)
        check(events and events[0]["event"] == "start", "session stats file has no start event")
        check(events[-1]["event"] == "stop", "session stats file has no stop event")
        check(
            all(event["session_id"] == session_id for event in events),
            "session stats events do not all carry the session id",
        )
        return {"stats_path": expected, "configured": configured}
    finally:
        daemon.stop()
        topology.destroy()


def scenario_stats_path_cross_fs(context):
    topology = VethTopology(context, "s2", mtu=9000)
    topology.create()
    stats_dir = context.scratch_path("cross-fs-stats")
    os.makedirs(stats_dir, mode=0o700, exist_ok=True)
    mounted = False
    config = context.scratch_path("stats-path-cross.toml")
    output = context.scratch_path("stats-path-cross.pcapng")
    configured = os.path.join(stats_dir, "cross-events.jsonl")
    daemon = Daemon(context, "stats-path-cross", config)
    try:
        # A dedicated tmpfs makes the cross-filesystem property explicit and
        # independent of the runner's /tmp layout.
        run(["mount", "-t", "tmpfs", "-o", "size=16m", "tmpfs", stats_dir])
        mounted = True
        check(os.path.ismount(stats_dir), "{} is not a mount point".format(stats_dir))
        write_private_text(
            config,
            base_config(
                topology.host_if,
                output,
                filter_expression="port=40000",
                stats_path=configured,
            ),
        )
        daemon.start()
        daemon.wait_ready()
        started = start_capture(daemon.socket_path)
        session = session_paths(started)
        session_id = session["session_id"]
        wait_worker_stable(daemon.socket_path, started["worker_pid"])
        expected = session_suffixed_path(configured, session_id)
        check(
            session["stats"] == expected,
            "session stats path is {!r}, expected {!r}".format(
                session["stats"], expected
            ),
        )
        send_frame(topology, context.scratch_path("s2.frame"), udp_frame(50000, 40000, [10, 10, 1, 2], [10, 10, 1, 3]))
        wait_packet_count(expected, 1)
        stopped = stop_capture(daemon.socket_path)
        assert_finished_session(stopped["session"]["meta"], expected)
        check(os.path.isfile(expected), "cross-fs stats file {} is missing".format(expected))
        assert_file_mode(expected, 0o600, "cross-fs stats file")
        output_stat = os.stat(stopped["session"]["output"])
        stats_stat = os.stat(expected)
        check(
            output_stat.st_dev != stats_stat.st_dev,
            "output and stats are on the same device ({}); the cross-filesystem case was not exercised".format(
                output_stat.st_dev
            ),
        )
        check(
            stats_stat.st_nlink == 1,
            "cross-fs stats file has link count {}; a direct write (no hard link) was expected".format(
                stats_stat.st_nlink
            ),
        )
        check(
            "EXDEV" not in daemon.log(),
            "cross-filesystem stats_path failed with EXDEV:\n{}".format(daemon.log()),
        )
        events = read_jsonl(expected)
        check(events and events[0]["event"] == "start", "cross-fs stats has no start event")
        check(events[-1]["event"] == "stop", "cross-fs stats has no stop event")
        check(
            all(event["session_id"] == session_id for event in events),
            "cross-fs stats events do not all carry the session id",
        )
        return {
            "stats_path": expected,
            "output_device": output_stat.st_dev,
            "stats_device": stats_stat.st_dev,
        }
    finally:
        daemon.stop()
        topology.destroy()
        if mounted:
            run_quiet(["umount", stats_dir])


def scenario_stats_path_derived(context):
    """`stats = true` without `stats_path` must derive `foo.<id>.stats.jsonl`.

    T-6-1 fixes the derived name next to the output. If the product rejects
    this configuration instead, that is a blocker and the job stays red.
    """
    topology = VethTopology(context, "s3", mtu=9000)
    topology.create()
    config = context.scratch_path("stats-path-derived.toml")
    output = context.scratch_path("stats-path-derived.pcapng")
    write_private_text(
        config,
        base_config(
            topology.host_if,
            output,
            filter_expression="port=40000",
            stats_without_path=True,
        ),
    )
    daemon = Daemon(context, "stats-path-derived", config)
    daemon.start()
    try:
        daemon.wait_ready()
        status_code, payload = api_json(daemon.socket_path, "POST", API + "/capture/start")
        check(
            status_code == 200,
            "stats = true without stats_path must derive the stats file from output; "
            "capture/start returned HTTP {}: {}".format(
                status_code, json.dumps(payload)[:1000]
            ),
        )
        check(payload["state"] == "running", "derived stats start did not reach running: {}".format(payload))
        session = session_paths(payload)
        session_id = session["session_id"]
        expected = derived_stats_path(output, session_id)
        check(
            session["stats"] == expected,
            "session stats path is {!r}, expected the output-derived {!r}".format(
                session["stats"], expected
            ),
        )
        wait_worker_stable(daemon.socket_path, payload["worker_pid"])
        send_frame(topology, context.scratch_path("s3.frame"), udp_frame(50000, 40000, [10, 10, 1, 2], [10, 10, 1, 3]))
        wait_packet_count(expected, 1)
        stopped = stop_capture(daemon.socket_path)
        assert_finished_session(stopped["session"]["meta"], expected)
        check(os.path.isfile(expected), "derived stats file {} is missing".format(expected))
        assert_file_mode(expected, 0o600, "derived stats file")
        events = read_jsonl(expected)
        check(events and events[0]["event"] == "start", "derived stats has no start event")
        check(events[-1]["event"] == "stop", "derived stats has no stop event")
        check(
            all(event["session_id"] == session_id for event in events),
            "derived stats events do not all carry the session id",
        )
        return {"stats_path": expected}
    finally:
        daemon.stop()
        topology.destroy()


SCENARIOS = {
    "socket-permissions": scenario_socket_permissions,
    "api-lifecycle": scenario_api_lifecycle,
    "worker-lifetime": scenario_worker_lifetime,
    "config-edit": scenario_config_edit,
    "hot-userspace": scenario_hot_userspace,
    "hot-veth": scenario_hot_veth,
    "restart-sessions": scenario_restart_sessions,
    "compat-alias": scenario_compat_alias,
    "multiport": scenario_multiport,
    "stats-path": scenario_stats_path,
    "stats-path-cross-fs": scenario_stats_path_cross_fs,
    "stats-path-derived": scenario_stats_path_derived,
}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--nsm-capd", required=True)
    parser.add_argument("--nsm-cap", required=True)
    parser.add_argument("--nsmbit")
    parser.add_argument("--nsmbit-probe")
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("--os-label", required=True)
    parser.add_argument("--scenario", action="append", required=True)
    args = parser.parse_args()

    context = Context(args)
    results = []
    try:
        for name in args.scenario:
            if name not in SCENARIOS:
                raise SystemExit("unknown scenario {!r}".format(name))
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
        "stage6 e2e summary: {} scenario(s), {} failure(s)".format(
            len(results), len(summary["failures"])
        ),
        flush=True,
    )
    return 1 if summary["failures"] else 0


if __name__ == "__main__":
    sys.exit(main())
