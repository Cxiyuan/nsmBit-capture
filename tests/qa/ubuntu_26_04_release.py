#!/usr/bin/env python3
"""Ubuntu 26.04 release/install validation for the nsm-cap Debian package.

This script runs only on the user-provided Ubuntu 26.04 self-hosted runner
through `.github/workflows/release.yml`. It does not build the package: the
workflow builds `nsm-cap_1.0.0_amd64.deb` first and passes it with `--deb`.

What it checks, in order:
  * Ubuntu 26.04, Linux >= 5.18, root, required tools, clean package state;
  * `dpkg -i` of the exact deb, package status/version, the T-REL-1 paths
    and modes, the mandatory `/usr/share/doc/nsm-cap/LICENSES/` texts, and the
    four binary aliases;
  * `nsm-cap`, `nsm-capd`, `nsmbit` and `nsmbit-probe` display names/versions;
  * `ldd` has no missing libraries and the declared Depends includes libc6;
  * a real veth/netns capture with a userspace filter, deterministic UDP
    packets, independent pcapng parsing and `tcpdump` open check;
  * `nsm-capd` start/stop, `/nsm-cap/v1/status` and `/version` over the Unix
    socket, API start/stop of a veth session, 409 on duplicate stop, SIGTERM;
  * `dpkg -r` keeps the packaged conffile and an unrelated user file under
    `/etc/nsm-cap`; reinstall restores the binaries; `dpkg --purge` removes the
    conffile but leaves the unrelated user file, then the test removes it.

There is no skip path and no soft assertion: every unmet expectation raises and
the workflow stays red. Evidence is written with mode 0600 under --artifacts and
uploaded by the workflow. The script refuses to run when the package is already
installed; a leftover runner must be cleaned before a validation run.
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
import time
import traceback
import types

HERE = os.path.dirname(os.path.abspath(__file__))
sys.dont_write_bytecode = True
E2E_DIR = os.path.normpath(os.path.join(HERE, "..", "e2e"))
sys.path.insert(0, E2E_DIR)

import xdp_e2e as base  # noqa: E402
from net_helper import parse_payload  # noqa: E402
from pcapng import PcapNgError, parse_pcapng  # noqa: E402

Failure = base.Failure
API = "/nsm-cap/v1"
PORT = 49999
DEB_NAME = "nsm-cap_1.0.0_amd64.deb"
FOREGROUND_PACKETS = 50
DAEMON_PACKETS = 25


def check(condition, message):
    if not condition:
        raise Failure(message)


def write_text(path, text):
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)


def append_text(path, text):
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)


def read_text(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def read_json(path):
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as error:
        raise Failure("cannot read JSON {}: {}".format(path, error))


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def run_capture(command, cwd=None):
    print("+ {}".format(" ".join(command)), flush=True)
    result = subprocess.run(
        command,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        errors="replace",
    )
    if result.stdout:
        print(result.stdout, end="" if result.stdout.endswith("\n") else "\n")
    return result


def cmd(command, log_path=None, cwd=None, check_code=True):
    result = run_capture(command, cwd=cwd)
    if log_path:
        append_text(
            log_path,
            "$ {}\n{}{}\n".format(
                " ".join(command),
                result.stdout,
                "" if result.stdout.endswith("\n") else "\n",
            ),
        )
    if check_code and result.returncode != 0:
        raise Failure(
            "command failed with exit code {}: {}\n{}".format(
                result.returncode, " ".join(command), result.stdout
            )
        )
    return result


def assert_mode(path, expected, label):
    check(os.path.exists(path), "{} does not exist: {}".format(label, path))
    mode = stat.S_IMODE(os.stat(path).st_mode)
    check(
        mode == expected,
        "{} {} has mode 0o{:o}, expected 0o{:o}".format(label, path, mode, expected),
    )


def assert_no_setuid(path, label):
    mode = stat.S_IMODE(os.stat(path).st_mode)
    check(
        (mode & stat.S_ISUID) == 0,
        "{} {} must not be setuid (mode 0o{:o})".format(label, path, mode),
    )


def package_status():
    """dpkg status only (for example 'install ok installed')."""
    result = subprocess.run(
        ["dpkg-query", "-W", "-f=${Status}", "nsm-cap"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def package_status_version():
    """dpkg status plus version (for example 'install ok installed 1.0.0')."""
    result = subprocess.run(
        ["dpkg-query", "-W", "-f=${Status} ${Version}", "nsm-cap"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
    )
    if result.returncode != 0:
        return None
    return result.stdout.strip()


def assert_package_status(expected):
    actual = package_status()
    check(
        actual == expected,
        "nsm-cap status is {!r}, expected {!r}".format(actual, expected),
    )


def assert_package_status_version(expected):
    actual = package_status_version()
    check(
        actual == expected,
        "nsm-cap status/version is {!r}, expected {!r}".format(actual, expected),
    )


def http_request(socket_path, method, path, body=None):
    payload = b"" if body is None else (
        body.encode("utf-8") if isinstance(body, str) else body
    )
    request = "{} {} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n".format(
        method, path
    )
    if body is not None:
        request += "Content-Type: application/toml\r\n"
        request += "Content-Length: {}\r\n".format(len(payload))
    request += "\r\n"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        # /capture/start waits up to 60s for the worker; the client timeout
        # must not fire before the daemon's own response.
        connection.settimeout(75.0)
        connection.connect(socket_path)
        connection.sendall(request.encode("utf-8") + payload)
        chunks = []
        while True:
            chunk = connection.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    head, separator, response_body = raw.partition(b"\r\n\r\n")
    check(separator == b"\r\n\r\n", "malformed HTTP response from {}".format(path))
    lines = head.decode("latin1").split("\r\n")
    check(lines and lines[0].startswith("HTTP/1.1 "), "malformed HTTP status line")
    status = int(lines[0].split()[1])
    return status, response_body, lines


def json_body(status, body, path):
    try:
        return json.loads(body.decode("utf-8"))
    except ValueError as error:
        raise Failure(
            "{} returned HTTP {} with invalid JSON ({}): {!r}".format(
                path, status, error, body[:400]
            )
        )


def wait_api_status(process, log_path, socket_path, timeout=20.0):
    deadline = time.monotonic() + timeout
    last = "no attempt"
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise Failure(
                "nsm-capd exited with code {} before serving the API:\n{}".format(
                    process.returncode, read_text(log_path)
                )
            )
        try:
            status, body, _headers = http_request(
                socket_path, "GET", API + "/status"
            )
        except OSError as error:
            last = str(error)
        else:
            if status == 200:
                return json_body(status, body, API + "/status")
            last = "HTTP {}: {!r}".format(status, body[:200])
        time.sleep(0.05)
    raise Failure(
        "timed out waiting for {} after {:.1f}s (last: {}); daemon log:\n{}".format(
            API + "/status", timeout, last, read_text(log_path)
        )
    )


def stop_daemon(process, log_handle):
    if process.poll() is None:
        process.send_signal(signal.SIGTERM)
        try:
            code = process.wait(timeout=30)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
            code = None
        print("nsm-capd SIGTERM exit code: {!r}".format(code), flush=True)
    if log_handle is not None and not log_handle.closed:
        log_handle.close()


def environment_text(artifacts):
    commands = [
        ["uname", "-a"],
        ["ldd", "--version"],
        ["rustc", "--version"],
        ["cargo", "--version"],
        ["clang", "--version"],
        ["nproc"],
        ["free", "-h"],
        ["df", "-h", artifacts],
    ]
    lines = []
    try:
        lines.append("== /etc/os-release ==")
        lines.append(read_text("/etc/os-release"))
    except OSError as error:
        lines.append("cannot read /etc/os-release: {}".format(error))
    for command in commands:
        lines.append("== {} ==".format(" ".join(command)))
        result = run_capture(command)
        if result.stdout:
            lines.append(result.stdout.rstrip("\n"))
        if result.returncode != 0:
            lines.append("(exit code {})".format(result.returncode))
    return "\n".join(lines) + "\n"


def preflight(deb):
    check(os.geteuid() == 0, "this validation must run as root/sudo")
    check(os.path.isfile(deb), "deb does not exist: {}".format(deb))
    check(
        os.path.basename(deb) == DEB_NAME,
        "expected exactly {}, got {}".format(DEB_NAME, os.path.basename(deb)),
    )
    sidecar = deb + ".sha256"
    check(os.path.isfile(sidecar), "SHA256 sidecar does not exist: {}".format(sidecar))
    cmd(["sha256sum", "-c", os.path.basename(sidecar)], cwd=os.path.dirname(deb))

    release = {}
    for line in read_text("/etc/os-release").splitlines():
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        release[key] = value.strip().strip('"')
    check(
        release.get("ID") == "ubuntu",
        "this validation must run on Ubuntu; found ID={!r}".format(release.get("ID")),
    )
    check(
        release.get("VERSION_ID") == "26.04",
        "this validation must run on Ubuntu 26.04; found VERSION_ID={!r}".format(
            release.get("VERSION_ID")
        ),
    )
    kernel = os.uname().release
    kernel_base = kernel.split("-")[0]
    parts = kernel_base.split(".")
    check(len(parts) >= 2, "cannot parse kernel release {!r}".format(kernel))
    major, minor = int(parts[0]), int(parts[1])
    check(
        (major, minor) >= (5, 18),
        "Linux >= 5.18 is required for XDP; found {}".format(kernel),
    )
    for tool in (
        "ip",
        "sysctl",
        "tcpdump",
        "python3",
        "dpkg",
        "dpkg-deb",
        "dpkg-query",
        "ss",
        "ldd",
    ):
        check(
            shutil.which(tool) is not None,
            "required tool is not installed: {}".format(tool),
        )

    status = package_status()
    if status is not None:
        if status == "install ok installed":
            raise Failure(
                "nsm-cap is already installed; the self-hosted runner must be "
                "clean before a release validation run"
            )
        if status == "deinstall ok config-files":
            cmd(["dpkg", "--purge", "nsm-cap"])
        else:
            raise Failure(
                "nsm-cap is in unexpected dpkg state {!r}; clean the runner".format(
                    status
                )
            )
    print(
        "preflight ok: os={} version={} kernel={} deb={}".format(
            release.get("PRETTY_NAME"), release.get("VERSION_ID"), kernel, deb
        ),
        flush=True,
    )


def check_versions(artifacts):
    log_path = os.path.join(artifacts, "versions.log")
    expected = [
        ("/usr/bin/nsm-cap", "nsm-cap 1.0.0"),
        ("/usr/bin/nsm-capd", "nsm-capd 1.0.0"),
        ("/usr/bin/nsmbit", "nsmbit 1.0.0"),
        ("/usr/bin/nsmbit-probe", "nsmbit-probe 1.0.0"),
    ]
    lines = []
    for binary, wanted in expected:
        result = cmd([binary, "--version"], log_path=log_path)
        actual = result.stdout.strip()
        check(
            actual == wanted,
            "{} --version printed {!r}, expected {!r}".format(binary, actual, wanted),
        )
        lines.append("{} -> {}".format(binary, actual))
    cap_help = cmd(["/usr/bin/nsm-cap", "--help"], log_path=log_path).stdout
    check("capture" in cap_help, "nsm-cap --help does not document the capture command")
    daemon_help = cmd(["/usr/bin/nsm-capd", "--help"], log_path=log_path).stdout
    check("--config" in daemon_help, "nsm-capd --help does not document --config")
    write_text(os.path.join(artifacts, "versions.txt"), "\n".join(lines) + "\n")


def check_installed_files(artifacts):
    expected_modes = {
        "/usr/bin/nsm-cap": 0o755,
        "/usr/bin/nsm-capd": 0o755,
        "/usr/bin/nsmbit": 0o755,
        "/usr/bin/nsmbit-probe": 0o755,
        "/etc/nsm-cap/nsm-cap.toml.example": 0o644,
        "/usr/share/doc/nsm-cap/README": 0o644,
        "/usr/share/doc/nsm-cap/USAGE": 0o644,
        "/usr/share/doc/nsm-cap/LICENSE": 0o644,
        "/usr/share/doc/nsm-cap/NOTICE": 0o644,
        "/usr/share/doc/nsm-cap/copyright": 0o644,
        "/usr/share/doc/nsm-cap/changelog.gz": 0o644,
    }
    for path, mode in expected_modes.items():
        check(os.path.isfile(path), "installed file is missing: {}".format(path))
        assert_mode(path, mode, "installed file")
        check(os.path.getsize(path) > 0, "installed file is empty: {}".format(path))
        if path.startswith("/usr/bin/"):
            assert_no_setuid(path, "installed binary")
    check(
        os.path.isdir("/etc/nsm-cap"),
        "installed package did not create /etc/nsm-cap",
    )
    license_dir = "/usr/share/doc/nsm-cap/LICENSES"
    license_names = (
        "Apache-2.0.txt",
        "BSD-2-Clause.txt",
        "LGPL-2.1-only.txt",
        "MIT.txt",
    )
    check(
        os.path.isdir(license_dir),
        "installed package did not create {}".format(license_dir),
    )
    for name in license_names:
        path = os.path.join(license_dir, name)
        check(
            os.path.isfile(path),
            "third-party license file is missing: {}".format(path),
        )
        assert_mode(path, 0o644, "third-party license")
        check(os.path.getsize(path) > 0, "third-party license is empty: {}".format(path))
    entries = sorted(os.listdir(license_dir))
    check(
        entries == sorted(license_names),
        "LICENSES contains unexpected entries: {!r}".format(entries),
    )
    for path in (
        "/lib/systemd/system/nsm-cap.service",
        "/usr/lib/systemd/system/nsm-cap.service",
        "/etc/systemd/system/nsm-cap.service",
        "/etc/init.d/nsm-cap",
    ):
        check(
            not os.path.exists(path),
            "package must not install a service/init file: {}".format(path),
        )
    depends = cmd(
        ["dpkg-query", "-W", "-f=${Depends}", "nsm-cap"],
        log_path=os.path.join(artifacts, "dpkg-query.log"),
    ).stdout
    check("libc6" in depends, "installed package Depends has no libc6: {!r}".format(depends))
    for forbidden in ("libelf", "zlib", "libclang"):
        check(
            forbidden not in depends,
            "installed package Depends unexpectedly contains {}: {!r}".format(
                forbidden, depends
            ),
        )
    cmd(
        ["dpkg", "-L", "nsm-cap"],
        log_path=os.path.join(artifacts, "dpkg-list.log"),
    )


def check_ldd(artifacts):
    log_path = os.path.join(artifacts, "ldd.log")
    for binary in (
        "/usr/bin/nsm-cap",
        "/usr/bin/nsm-capd",
        "/usr/bin/nsmbit",
        "/usr/bin/nsmbit-probe",
    ):
        result = cmd(["ldd", binary], log_path=log_path)
        check(
            "not found" not in result.stdout.lower(),
            "{} has an unresolved shared library:\n{}".format(binary, result.stdout),
        )


def create_topology(artifacts):
    context = types.SimpleNamespace(
        suffix="{:04x}".format(os.getpid() & 0xFFFF),
        artifacts=artifacts,
        probe="/usr/bin/nsm-cap",
        probe_style="subcommand",
    )
    topology = base.VethTopology(context, "rel", 9000)
    topology.create()
    return topology


def send_udp(namespace, count):
    result = cmd(
        [
            "ip",
            "netns",
            "exec",
            namespace,
            sys.executable,
            base.NET_HELPER,
            "send-udp",
            "--src",
            base.NS_IP,
            "--dst",
            base.HOST_IP,
            "--port",
            str(PORT),
            "--count",
            str(count),
            "--payload-len",
            "64",
        ]
    )
    check(result.returncode == 0, "UDP injection failed")


def validate_pcapng(path, expected_count, expected_snaplen):
    try:
        info = parse_pcapng(path)
    except (OSError, PcapNgError) as error:
        raise Failure("pcapng is not structurally valid: {}: {}".format(path, error))
    check(info["has_shb"], "pcapng has no section header block")
    check(
        len(info["interfaces"]) == 1,
        "pcapng has {} interfaces, expected 1".format(len(info["interfaces"])),
    )
    interface = info["interfaces"][0]
    check(
        interface["link_type"] == 1,
        "pcapng link type is {}, expected Ethernet (1)".format(interface["link_type"]),
    )
    check(
        interface["snaplen"] == expected_snaplen,
        "pcapng snaplen is {}, expected {}".format(
            interface["snaplen"], expected_snaplen
        ),
    )
    packets = info["packets"]
    check(
        len(packets) == expected_count,
        "pcapng contains {} packets, expected {}".format(
            len(packets), expected_count
        ),
    )
    sequences = []
    for index, packet in enumerate(packets):
        data = packet["data"]
        check(
            packet["captured_len"] == packet["original_len"],
            "packet {} is truncated ({} of {} bytes)".format(
                index, packet["captured_len"], packet["original_len"]
            ),
        )
        check(len(data) >= 42, "packet {} is shorter than Ethernet+IPv4+UDP".format(index))
        check(
            data[12:14] == b"\x08\x00",
            "packet {} is not IPv4 (ethertype {!r})".format(index, data[12:14]),
        )
        check(
            data[14] >> 4 == 4,
            "packet {} is not IPv4 (version nibble {})".format(index, data[14] >> 4),
        )
        ihl = (data[14] & 0x0F) * 4
        check(
            ihl >= 20 and len(data) >= 14 + ihl + 8,
            "packet {} has an invalid IPv4 header length {}".format(index, ihl),
        )
        udp_offset = 14 + ihl
        _source_port, destination_port = struct.unpack(
            ">HH", data[udp_offset : udp_offset + 4]
        )
        check(
            destination_port == PORT,
            "packet {} destination port is {}, expected {}".format(
                index, destination_port, PORT
            ),
        )
        sequence = parse_payload(data[udp_offset + 8 :])
        check(
            sequence is not None,
            "packet {} payload does not match the injected UDP sequence".format(index),
        )
        sequences.append(sequence)
    check(
        sorted(sequences) == list(range(expected_count)),
        "pcapng UDP sequences are not 0..{}, got {!r}".format(
            expected_count - 1, sequences
        ),
    )
    return info


def validate_meta(path, iface, expected_count, expect_duration):
    meta = read_json(path)
    check(meta.get("schema_version") == "1", "meta schema_version is not '1'")
    check(meta.get("tool_version") == "1.0.0", "meta tool_version is not 1.0.0")
    check(meta.get("status") == "finished", "meta status is not finished")
    check(meta.get("interface") == iface, "meta interface is {!r}, expected {!r}".format(
        meta.get("interface"), iface
    ))
    check(meta.get("snaplen") == 1600, "meta snaplen is not 1600")
    stats = meta.get("stats")
    check(isinstance(stats, dict), "meta stats is not an object")
    check(
        stats.get("packets") == expected_count,
        "meta stats.packets is {!r}, expected {}".format(
            stats.get("packets"), expected_count
        ),
    )
    check(meta.get("end_time_utc"), "meta end_time_utc is empty")
    if expect_duration:
        check(
            meta.get("exit_reason") == "duration",
            "meta exit_reason is {!r}, expected 'duration'".format(
                meta.get("exit_reason")
            ),
        )
    return meta


def tcpdump_open_check(path, expected_count, log_path):
    executable = shutil.which("tcpdump")
    check(executable is not None, "tcpdump is required for the independent pcapng check")
    result = subprocess.run(
        [executable, "-nn", "-t", "-q", "-r", path],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
    )
    append_text(
        log_path,
        "$ tcpdump -nn -t -q -r {}\nstdout:\n{}\nstderr:\n{}\n".format(
            path, result.stdout, result.stderr
        ),
    )
    check(
        result.returncode == 0,
        "tcpdump could not read {} (exit {}): {}".format(
            path, result.returncode, result.stderr
        ),
    )
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    check(
        len(lines) == expected_count,
        "tcpdump decoded {} packets from {}, expected {}".format(
            len(lines), path, expected_count
        ),
    )
    lowered = result.stderr.lower()
    for needle in ("truncated", "corrupt", "invalid"):
        check(
            needle not in lowered,
            "tcpdump reported {} while reading {}: {}".format(
                needle, path, result.stderr.strip()
            ),
        )


def foreground_capture(topology, artifacts):
    output = os.path.join(artifacts, "foreground.pcapng")
    log_path = os.path.join(artifacts, "foreground-capture.log")
    capture = base.CaptureProcess(
        types.SimpleNamespace(probe="/usr/bin/nsm-cap", probe_style="subcommand"),
        [
            "--iface",
            topology.host_if,
            "--output",
            output,
            "--duration",
            "8",
            "--snaplen",
            "1600",
            "--reserve-size",
            "0",
            "--filter",
            "proto=udp,port={}".format(PORT),
        ],
        log_path,
    )
    code = None
    try:
        capture.wait_startup(20)
        send_udp(topology.ns, FOREGROUND_PACKETS)
        code = capture.wait(40)
    finally:
        capture.stop()
    check(
        code == 0,
        "foreground nsm-cap exited with code {}; log:\n{}".format(
            code, read_text(log_path)
        ),
    )
    link = cmd(["ip", "link", "show", topology.host_if]).stdout
    check("xdp" not in link.lower(), "XDP is still attached to {}".format(topology.host_if))
    match = re.search(r"<([^>]*)>", link)
    check(match is not None, "cannot parse link flags for {}".format(topology.host_if))
    check(
        "PROMISC" not in match.group(1).split(","),
        "promiscuous mode was not restored on {}".format(topology.host_if),
    )
    meta_path = os.path.splitext(output)[0] + ".meta.json"
    check(os.path.isfile(output), "foreground pcapng is missing")
    check(os.path.isfile(meta_path), "foreground meta is missing")
    assert_mode(output, 0o600, "foreground pcapng")
    assert_mode(meta_path, 0o600, "foreground meta")
    validate_pcapng(output, FOREGROUND_PACKETS, 1600)
    meta = validate_meta(
        meta_path, topology.host_if, FOREGROUND_PACKETS, expect_duration=True
    )
    tcpdump_open_check(
        output, FOREGROUND_PACKETS, os.path.join(artifacts, "tcpdump-foreground.log")
    )
    write_text(
        os.path.join(artifacts, "foreground-summary.txt"),
        "pcapng={}\nmeta={}\npackets={}\nxdp_mode={}\ndrops={}\n".format(
            output,
            meta_path,
            meta["stats"]["packets"],
            meta.get("xdp_mode"),
            meta["stats"].get("drops"),
        ),
    )


def daemon_lifecycle(topology, artifacts):
    daemon_dir = os.path.join(artifacts, "daemon")
    run_dir = os.path.join(daemon_dir, "run")
    os.makedirs(daemon_dir, mode=0o700, exist_ok=True)
    config_path = os.path.join(daemon_dir, "nsm-cap.toml")
    output = os.path.join(daemon_dir, "daemon.pcapng")
    socket_path = os.path.join(run_dir, "nsm-capd.sock")
    log_path = os.path.join(daemon_dir, "nsm-capd.log")
    write_text(
        config_path,
        "\n".join(
            [
                'iface = "{}"'.format(topology.host_if),
                'output = "{}"'.format(output),
                "snaplen = 1600",
                "duration = 60",
                'reserve_size = "0"',
                "stats = false",
                'filter = "proto=udp,port={}"'.format(PORT),
                "",
            ]
        ),
    )
    handle = os.open(
        log_path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    log_handle = os.fdopen(handle, "w", encoding="utf-8")
    os.fchmod(log_handle.fileno(), 0o600)
    process = subprocess.Popen(
        [
            "/usr/bin/nsm-capd",
            "--config",
            config_path,
            "--socket",
            socket_path,
            "--run-dir",
            run_dir,
            "--worker",
            "/usr/bin/nsm-cap",
        ],
        stdin=subprocess.DEVNULL,
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        cwd="/",
    )
    stopped = False
    try:
        idle = wait_api_status(process, log_path, socket_path)
        write_text(
            os.path.join(daemon_dir, "status-idle.json"),
            json.dumps(idle, indent=2, sort_keys=True) + "\n",
        )
        check(idle.get("state") == "idle", "new daemon state is not idle")
        check(idle.get("version") == "1.0.0", "daemon status version is not 1.0.0")
        check(
            idle.get("daemon_pid") == process.pid,
            "daemon status daemon_pid does not match the process",
        )
        assert_mode(run_dir, 0o700, "nsm-capd run directory")
        assert_mode(socket_path, 0o600, "nsm-capd socket")
        check(
            stat.S_ISSOCK(os.stat(socket_path).st_mode),
            "nsm-capd socket path is not a Unix socket",
        )
        ss_output = cmd(["ss", "-ltnp"]).stdout
        check(
            re.search(r"pid={}\b".format(process.pid), ss_output) is None,
            "nsm-capd has a TCP listener:\n{}".format(ss_output),
        )

        status, body, _headers = http_request(socket_path, "GET", API + "/version")
        check(status == 200, "GET /version returned HTTP {}".format(status))
        version = json_body(status, body, API + "/version")
        write_text(
            os.path.join(daemon_dir, "version-api.json"),
            json.dumps(version, indent=2, sort_keys=True) + "\n",
        )
        check(version.get("component") == "nsm-capd", "API component is not nsm-capd")
        check(version.get("version") == "1.0.0", "API version is not 1.0.0")

        status, body, _headers = http_request(
            socket_path, "POST", API + "/capture/start"
        )
        check(status == 200, "POST /capture/start returned HTTP {}: {!r}".format(status, body))
        running = json_body(status, body, API + "/capture/start")
        write_text(
            os.path.join(daemon_dir, "status-running.json"),
            json.dumps(running, indent=2, sort_keys=True) + "\n",
        )
        check(running.get("state") == "running", "start did not report running")
        worker_pid = running.get("worker_pid")
        check(
            isinstance(worker_pid, int) and worker_pid > 0,
            "start did not report a valid worker_pid",
        )
        session = running.get("session")
        check(isinstance(session, dict), "start did not report a session object")
        session_id = running.get("session_id")
        check(isinstance(session_id, str) and session_id, "start did not report session_id")
        output_path = session.get("output")
        meta_path = session.get("meta")
        check(
            isinstance(output_path, str)
            and os.path.isabs(output_path)
            and output_path.startswith(daemon_dir + os.sep),
            "daemon session output is not under {}: {!r}".format(daemon_dir, output_path),
        )
        check(
            isinstance(meta_path, str)
            and os.path.isabs(meta_path)
            and meta_path.startswith(daemon_dir + os.sep),
            "daemon session meta is not under {}: {!r}".format(daemon_dir, meta_path),
        )

        send_udp(topology.ns, DAEMON_PACKETS)
        status, body, _headers = http_request(socket_path, "GET", API + "/status")
        check(status == 200, "GET /status returned HTTP {} while running".format(status))
        running_check = json_body(status, body, API + "/status")
        check(running_check.get("state") == "running", "capture did not stay running")
        check(
            running_check.get("session_id") == session_id,
            "session_id changed while capture was running",
        )

        status, body, _headers = http_request(
            socket_path, "POST", API + "/capture/stop"
        )
        check(status == 200, "POST /capture/stop returned HTTP {}: {!r}".format(status, body))
        stopped_status = json_body(status, body, API + "/capture/stop")
        write_text(
            os.path.join(daemon_dir, "status-stopped.json"),
            json.dumps(stopped_status, indent=2, sort_keys=True) + "\n",
        )
        check(stopped_status.get("state") == "idle", "stop did not report idle")

        check(os.path.isfile(output_path), "daemon session pcapng is missing")
        check(os.path.isfile(meta_path), "daemon session meta is missing")
        assert_mode(output_path, 0o600, "daemon session pcapng")
        assert_mode(meta_path, 0o600, "daemon session meta")
        validate_pcapng(output_path, DAEMON_PACKETS, 1600)
        validate_meta(meta_path, topology.host_if, DAEMON_PACKETS, expect_duration=False)
        tcpdump_open_check(
            output_path, DAEMON_PACKETS, os.path.join(daemon_dir, "tcpdump-daemon.log")
        )

        status, body, _headers = http_request(
            socket_path, "POST", API + "/capture/stop"
        )
        check(status == 409, "duplicate stop returned HTTP {}, expected 409".format(status))
        error_body = json_body(status, body, API + "/capture/stop")
        check(
            error_body.get("error", {}).get("code") == "state_conflict",
            "duplicate stop error code is not state_conflict: {!r}".format(error_body),
        )

        process.send_signal(signal.SIGTERM)
        code = process.wait(timeout=60)
        stopped = True
        check(code == 0, "nsm-capd SIGTERM exit code is {}, expected 0".format(code))
        check(
            not os.path.exists(socket_path),
            "nsm-capd did not remove its socket after SIGTERM",
        )
        check(
            not os.path.exists(os.path.join(run_dir, "nsm-capd.pid")),
            "nsm-capd did not remove its PID file after SIGTERM",
        )
        write_text(
            os.path.join(daemon_dir, "daemon-summary.txt"),
            "socket={}\noutput={}\nmeta={}\nworker_pid={}\n".format(
                socket_path, output_path, meta_path, worker_pid
            ),
        )
    finally:
        if not stopped:
            stop_daemon(process, log_handle)
        elif not log_handle.closed:
            log_handle.close()


def uninstall_reinstall(deb, artifacts):
    user_dir = "/etc/nsm-cap"
    user_path = os.path.join(user_dir, "qa-user-keep-{}.toml".format(os.getpid()))
    user_text = (
        "# This file does not belong to the nsm-cap package.\n"
        "iface = \"lo\"\n"
        "output = \"/var/tmp/qa-user-keep.pcapng\"\n"
    )
    write_text(user_path, user_text)
    assert_mode(user_path, 0o600, "user configuration")
    before = sha256_file(user_path)
    logs = {
        "remove": os.path.join(artifacts, "dpkg-remove.log"),
        "reinstall": os.path.join(artifacts, "dpkg-reinstall.log"),
        "purge": os.path.join(artifacts, "dpkg-purge.log"),
    }
    try:
        cmd(["dpkg", "-r", "nsm-cap"], log_path=logs["remove"])
        # debhelper registers the packaged /etc sample as a conffile. dpkg -r
        # must therefore keep it and leave the package in config-files state;
        # only dpkg --purge may delete it.
        after_remove = package_status()
        check(
            after_remove == "deinstall ok config-files",
            "dpkg -r left unexpected package state {!r}; the packaged "
            "/etc/nsm-cap/nsm-cap.toml.example should be a retained conffile".format(
                after_remove
            ),
        )
        check(
            not os.path.exists("/usr/bin/nsm-cap"),
            "dpkg -r left /usr/bin/nsm-cap installed",
        )
        check(
            not os.path.exists("/usr/bin/nsm-capd"),
            "dpkg -r left /usr/bin/nsm-capd installed",
        )
        conffile = "/etc/nsm-cap/nsm-cap.toml.example"
        check(
            os.path.isfile(conffile),
            "dpkg -r removed the packaged conffile {}".format(conffile),
        )
        assert_mode(conffile, 0o644, "retained conffile")
        check(
            os.path.isfile(user_path),
            "dpkg -r deleted an unrelated user file under /etc/nsm-cap",
        )
        check(
            sha256_file(user_path) == before,
            "dpkg -r changed the unrelated user file under /etc/nsm-cap",
        )

        cmd(["dpkg", "-i", deb], log_path=logs["reinstall"])
        assert_package_status("install ok installed")
        cmd(
            ["dpkg-query", "-W", "-f=${Status} ${Version}", "nsm-cap"],
            log_path=logs["reinstall"],
        )
        assert_package_status_version("install ok installed 1.0.0")
        check(os.path.isfile("/usr/bin/nsm-cap"), "reinstall did not restore nsm-cap")
        check(os.path.isfile("/usr/bin/nsm-capd"), "reinstall did not restore nsm-capd")
        check(
            os.path.isfile(conffile),
            "reinstall did not restore the packaged conffile {}".format(conffile),
        )
        assert_mode(conffile, 0o644, "restored conffile")
        check(
            sha256_file(user_path) == before,
            "reinstall changed the unrelated user file under /etc/nsm-cap",
        )
        write_text(
            os.path.join(artifacts, "uninstall-reinstall-summary.txt"),
            "user_config={}\nsha256={}\nremove=ok\nreinstall=ok\n".format(
                user_path, before
            ),
        )

        cmd(["dpkg", "--purge", "nsm-cap"], log_path=logs["purge"])
        check(
            package_status() is None,
            "dpkg --purge left nsm-cap registered in dpkg",
        )
        check(
            not os.path.exists("/usr/bin/nsm-cap"),
            "dpkg --purge left /usr/bin/nsm-cap installed",
        )
        check(
            not os.path.exists(conffile),
            "dpkg --purge left the packaged conffile {}".format(conffile),
        )
        check(
            os.path.isfile(user_path),
            "dpkg --purge deleted an unrelated user file under /etc/nsm-cap",
        )
    finally:
        if os.path.exists(user_path):
            os.unlink(user_path)
        if os.path.isdir(user_dir):
            try:
                os.rmdir(user_dir)
            except OSError:
                # A pre-existing user file (not created by this test) keeps the
                # directory alive; never delete it.
                pass


def cleanup_installed_package():
    status = package_status()
    if status is not None and (
        status.startswith("install ok installed")
        or status.startswith("deinstall ok config-files")
    ):
        result = run_capture(["dpkg", "--purge", "nsm-cap"])
        if result.returncode != 0:
            print(
                "cleanup warning: dpkg --purge nsm-cap exited {}:\n{}".format(
                    result.returncode, result.stdout
                ),
                file=sys.stderr,
            )


def run_suite(deb, artifacts):
    preflight(deb)
    topology = None
    try:
        install_log = os.path.join(artifacts, "dpkg-install.log")
        cmd(["dpkg", "-i", deb], log_path=install_log)
        assert_package_status_version("install ok installed 1.0.0")
        check_versions(artifacts)
        check_installed_files(artifacts)
        check_ldd(artifacts)
        topology = create_topology(artifacts)
        foreground_capture(topology, artifacts)
        daemon_lifecycle(topology, artifacts)
        uninstall_reinstall(deb, artifacts)
    finally:
        if topology is not None:
            topology.destroy()
        cleanup_installed_package()


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Ubuntu 26.04 nsm-cap deb install/release validation"
    )
    parser.add_argument("--deb", required=True, help="path to nsm-cap_1.0.0_amd64.deb")
    parser.add_argument("--artifacts", required=True, help="evidence directory")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)
    os.umask(0o077)
    artifacts = os.path.abspath(args.artifacts)
    os.makedirs(artifacts, mode=0o700, exist_ok=True)
    try:
        os.chmod(artifacts, 0o700)
    except OSError:
        pass
    try:
        write_text(
            os.path.join(artifacts, "environment.txt"),
            environment_text(artifacts),
        )
        run_suite(os.path.abspath(args.deb), artifacts)
    except Failure as error:
        write_text(
            os.path.join(artifacts, "summary.txt"),
            "FAIL\n{}\n\n{}".format(error, traceback.format_exc()),
        )
        print("release validation FAILED: {}".format(error), file=sys.stderr)
        return 1
    except BaseException as error:  # noqa: BLE001 - any unexpected error is red
        write_text(
            os.path.join(artifacts, "summary.txt"),
            "FAIL (unexpected)\n{}\n\n{}".format(error, traceback.format_exc()),
        )
        print("release validation FAILED unexpectedly: {}".format(error), file=sys.stderr)
        return 1
    write_text(
        os.path.join(artifacts, "summary.txt"),
        "\n".join(
            [
                "PASS",
                "deb={}".format(os.path.abspath(args.deb)),
                "kernel={}".format(os.uname().release),
                "foreground_pcapng=foreground.pcapng packets={}".format(
                    FOREGROUND_PACKETS
                ),
                "daemon_pcapng=daemon/*.pcapng packets={}".format(DAEMON_PACKETS),
                "uninstall_reinstall=ok purge=ok",
                "",
            ]
        ),
    )
    print("release validation PASS", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
