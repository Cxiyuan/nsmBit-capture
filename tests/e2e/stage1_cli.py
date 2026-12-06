#!/usr/bin/env python3
"""Stage-1 `nsmbit capture` CLI self-check and failure-path tests.

Run this as the unprivileged GitHub runner user; the few cases that need root
(the interface-missing and output-directory checks) are escalated with sudo.
The script never runs a real capture: it verifies help, argument/unit parsing,
exit codes, human-readable messages and that failed starts leave no pcapng,
meta, stats or ``.partial`` file behind.

Every case is recorded in ``cli-results.json`` and a non-zero exit means at
least one expectation failed. There is no skip path.
"""

import argparse
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile

RESULTS = []


class Failure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)


def write_json(path, payload):
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")


def sudo_prefix():
    if os.geteuid() == 0:
        return []
    return ["sudo", "--preserve-env=PATH"]


def meta_path(output):
    return os.path.splitext(output)[0] + ".meta.json"


def remaining_capture_files(output):
    candidates = [output, meta_path(output), output + ".stats.jsonl"]
    parent = os.path.dirname(output) or "."
    base = os.path.basename(output)
    candidates.extend(glob.glob(os.path.join(parent, base + ".partial.*")))
    candidates.extend(
        glob.glob(os.path.join(parent, "." + base + ".partial.*"))
    )
    return [path for path in candidates if os.path.exists(path)]


def run_case(name, binary, arguments, expected_code, root=False,
             stdout_contains=(), stderr_contains=(), output=None,
             expect_no_files=False):
    command = list(sudo_prefix()) if root else []
    command.append(binary)
    command.extend(arguments)
    print("+ {}".format(" ".join(command)), flush=True)
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    combined = result.stdout + result.stderr
    entry = {
        "case": name,
        "expected_exit": expected_code,
        "actual_exit": result.returncode,
        "root": root,
        "command": command,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
    try:
        check(
            result.returncode == expected_code,
            "{} exited {} (expected {}); stdout/stderr:\n{}".format(
                name, result.returncode, expected_code, combined
            ),
        )
        for needle in stdout_contains:
            check(
                needle in result.stdout,
                "{} stdout does not contain {!r}; stdout:\n{}".format(
                    name, needle, result.stdout
                ),
            )
        for needle in stderr_contains:
            check(
                needle in combined,
                "{} output does not contain {!r}; stdout/stderr:\n{}".format(
                    name, needle, combined
                ),
            )
        if expect_no_files:
            check(
                output is not None,
                "internal error: expect_no_files requires output",
            )
            leftovers = remaining_capture_files(output)
            check(
                not leftovers,
                "{} left capture artefacts after a failed start: {}".format(
                    name, leftovers
                ),
            )
        entry["status"] = "pass"
    except Failure as error:
        entry["status"] = "fail"
        entry["error"] = str(error)
        print("[FAIL] {}".format(error), flush=True)
    RESULTS.append(entry)
    return entry["status"] == "pass"


def capture_arguments(output, extra=(), iface="lo"):
    arguments = [
        "capture",
        "--iface",
        iface,
        "--output",
        output,
    ]
    arguments.extend(extra)
    return arguments


def main():
    parser = argparse.ArgumentParser(description="stage-1 nsmbit CLI tests")
    parser.add_argument("--nsmbit", required=True)
    parser.add_argument("--artifacts", required=True)
    args = parser.parse_args()

    binary = os.path.abspath(args.nsmbit)
    artifacts = os.path.abspath(args.artifacts)
    if os.geteuid() == 0:
        print(
            "error: run this script as the unprivileged runner user; it uses "
            "sudo for the root-only cases",
            file=sys.stderr,
        )
        return 2
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        print("error: nsmbit binary is missing or not executable: {}".format(binary),
              file=sys.stderr)
        return 2
    os.makedirs(artifacts, mode=0o700, exist_ok=True)
    os.chmod(artifacts, 0o700)

    workspace = tempfile.mkdtemp(prefix="nsmbit-cli-")
    try:
        output = os.path.join(workspace, "capture.pcapng")
        stats = os.path.join(workspace, "capture.stats.jsonl")

        # Help and version are readable and mention every documented switch.
        run_case(
            "help",
            binary,
            ["--help"],
            0,
            stdout_contains=["capture", "Usage"],
        )
        run_case(
            "capture-help",
            binary,
            ["capture", "--help"],
            0,
            stdout_contains=[
                "--iface",
                "--output",
                "--duration",
                "--max-file-size",
                "--snaplen",
                "--filter",
                "--stats-json",
                "--ring-buffer",
                "--reserve-size",
                "--stats-interval",
                "--no-promisc",
                "64..=65535",
                "default: 10GB",
                "default: 64MB",
                "64MB",
                "128MB",
                "128 MiB maximum",
                "SIZES",
                "FILTER",
                "EXIT CODES",
                "MEMORY BUDGET",
                "memory_limit_mib",
                "memory_limit_fraction",
                "ring_budget_mib",
                "resource_limit",
                "LIMITS",
                "20 GiB",
            ],
        )
        run_case(
            "version",
            binary,
            ["--version"],
            0,
            stdout_contains=["nsmbit"],
        )

        # Required arguments and unknown switches are usage errors (exit 2).
        run_case("no-subcommand", binary, [], 2)
        run_case("capture-missing-required", binary, ["capture"], 2, expect_no_files=True, output=output)
        run_case(
            "missing-output",
            binary,
            ["capture", "--iface", "lo"],
            2,
            expect_no_files=True,
            output=output,
        )
        run_case(
            "missing-iface",
            binary,
            ["capture", "--output", output],
            2,
            expect_no_files=True,
            output=output,
        )
        run_case("unknown-switch", binary, ["capture", "--bogus"], 2)

        # Invalid units and ranges exit 2 before any privileged work.
        invalid_cases = [
            ("duration-zero", ["--duration", "0"]),
            ("duration-too-long", ["--duration", "3601"]),
            ("duration-not-a-number", ["--duration", "ten"]),
            ("max-file-size-zero", ["--max-file-size", "0"]),
            ("max-file-size-too-large", ["--max-file-size", "11TB"]),
            ("max-file-size-bad-suffix", ["--max-file-size", "1XB"]),
            ("max-file-size-fraction", ["--max-file-size", "1.5GB"]),
            ("snaplen-zero", ["--snaplen", "0"]),
            ("snaplen-below-64", ["--snaplen", "63"]),
            ("snaplen-above-65535", ["--snaplen", "65536"]),
            ("snaplen-not-a-number", ["--snaplen", "jumbo"]),
            ("ring-buffer-32mb", ["--ring-buffer", "32MB"]),
            ("ring-buffer-512mb", ["--ring-buffer", "512MB"]),
            ("ring-buffer-bytes", ["--ring-buffer", "64"]),
            ("ring-buffer-65mb", ["--ring-buffer", "65MB"]),
            ("reserve-not-a-size", ["--reserve-size", "plenty"]),
            ("stats-interval-zero", ["--stats-interval", "0"]),
            ("stats-interval-too-long", ["--stats-interval", "301"]),
        ]
        for name, extra in invalid_cases:
            run_case(
                name,
                binary,
                capture_arguments(output, extra),
                2,
                expect_no_files=True,
                output=output,
            )

        # The 128 MiB ring-buffer cap is a product limit (D-011): 256MB is a
        # usage error that must name the 64MB default/128MB maximum before any
        # privileged work starts.
        run_case(
            "ring-buffer-256mb",
            binary,
            capture_arguments(output, ["--ring-buffer", "256MB"]),
            2,
            stderr_contains=["64MB", "128MB", "maximum"],
            expect_no_files=True,
            output=output,
        )

        # Invalid filter expressions are usage errors and never start a capture.
        invalid_filters = [
            "port=99999",
            "port=-1",
            "port=65536",
            "proto=gre",
            "foo=1",
            "proto=tcp,proto=udp",
            "proto=tcp and udp",
            "ip=not-an-ip",
            "src_ip=",
            "port=",
            "proto=tcp,",
            ",proto=tcp",
            "()",
        ]
        for index, expression in enumerate(invalid_filters):
            run_case(
                "filter-{}".format(index),
                binary,
                capture_arguments(output, ["--filter", expression]),
                2,
                expect_no_files=True,
                output=output,
            )

        run_case(
            "empty-filter",
            binary,
            capture_arguments(output, ["--filter", ""]),
            2,
            expect_no_files=True,
            output=output,
        )

        # Invalid interface names are usage errors (not "interface missing").
        for index, iface in enumerate(["", "bad/name", "iface-name-way-too-long"]):
            run_case(
                "invalid-iface-{}".format(index),
                binary,
                capture_arguments(output, iface=iface),
                2,
                expect_no_files=True,
                output=output,
            )

        # Output/stats path conflicts are usage errors before privilege checks.
        directory_output = os.path.join(workspace, "a-directory")
        os.makedirs(directory_output, mode=0o700, exist_ok=True)
        run_case(
            "output-is-directory",
            binary,
            capture_arguments(directory_output),
            2,
            expect_no_files=False,
            output=directory_output,
        )
        run_case(
            "stats-equals-output",
            binary,
            capture_arguments(output, ["--stats-json", output]),
            2,
            expect_no_files=True,
            output=output,
        )
        derived_meta = meta_path(output)
        run_case(
            "stats-equals-meta",
            binary,
            capture_arguments(output, ["--stats-json", derived_meta]),
            2,
            expect_no_files=True,
            output=output,
        )
        missing_parent = os.path.join(workspace, "missing", "events.jsonl")
        run_case(
            "stats-parent-missing",
            binary,
            capture_arguments(output, ["--stats-json", missing_parent]),
            2,
            expect_no_files=True,
            output=output,
        )

        # Every documented unit/range is accepted by the parser. A valid parse
        # then stops at the privilege check with exit 3, which proves parsing
        # succeeded without starting a capture.
        accepted = [
            ("accepted-default", []),
            ("accepted-duration-1", ["--duration", "1"]),
            ("accepted-duration-3600", ["--duration", "3600"]),
            ("accepted-max-file-10gb", ["--max-file-size", "10GB"]),
            ("accepted-max-file-512mb", ["--max-file-size", "512MB"]),
            ("accepted-max-file-65536", ["--max-file-size", "65536"]),
            ("accepted-snaplen-64", ["--snaplen", "64"]),
            ("accepted-snaplen-9000", ["--snaplen", "9000"]),
            ("accepted-snaplen-65535", ["--snaplen", "65535"]),
            ("accepted-ring-64mb", ["--ring-buffer", "64MB"]),
            ("accepted-ring-128mb", ["--ring-buffer", "128MB"]),
            ("accepted-ring-64mib", ["--ring-buffer", "64MiB"]),
            ("accepted-reserve-20gb", ["--reserve-size", "20GB"]),
            ("accepted-reserve-512mb", ["--reserve-size", "512MB"]),
            ("accepted-stats-interval-1", ["--stats-interval", "1"]),
            ("accepted-stats-interval-300", ["--stats-interval", "300"]),
            ("accepted-filter", ["--filter", "proto=tcp,port=8080"]),
            ("accepted-stats-json", ["--stats-json", stats]),
            ("accepted-no-promisc", ["--no-promisc"]),
        ]
        for name, extra in accepted:
            run_case(
                name,
                binary,
                capture_arguments(output, extra),
                3,
                stderr_contains=["sudo"],
                expect_no_files=True,
                output=output,
            )

        # Root-only failure paths: missing interface (4), missing output
        # directory (2). A failed start must not leave a pcapng/meta/stats file.
        run_case(
            "root-missing-interface",
            binary,
            capture_arguments(output, iface="nosuch0"),
            4,
            root=True,
            stderr_contains=["does not exist"],
            expect_no_files=True,
            output=output,
        )
        missing_output = os.path.join(workspace, "missing", "out.pcapng")
        run_case(
            "root-missing-output-directory",
            binary,
            capture_arguments(missing_output),
            2,
            root=True,
            stderr_contains=["does not exist"],
        )

        write_json(
            os.path.join(artifacts, "cli-results.json"),
            {
                "binary": binary,
                "cases": RESULTS,
                "failures": [
                    case["case"] for case in RESULTS if case["status"] != "pass"
                ],
            },
        )
        failures = [case for case in RESULTS if case["status"] != "pass"]
        print(
            "cli summary: {} case(s), {} failure(s)".format(
                len(RESULTS), len(failures)
            )
        )
        return 1 if failures else 0
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
