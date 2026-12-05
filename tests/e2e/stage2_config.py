#!/usr/bin/env python3
"""Stage-2 `nsmbit capture` TOML configuration and `--check-config` tests.

Every case runs as the unprivileged GitHub runner user and only uses
``--check-config``: no XDP attach, no interface lookup, no root, no pcapng,
meta, stats or partial file may be created. A case is recorded in
``config-cli-results.json``; a non-zero exit means at least one expectation
failed. There is no skip path.

Coverage:
  * a valid file, a minimal file, CLI-only and config+CLI combinations;
  * explicit command-line flags (including flags equal to their documented
    defaults) override the file, omitted flags do not;
  * documented defaults are identical for config-only and CLI-only runs;
  * missing keys, unknown keys, wrong TOML types, invalid syntax;
  * every documented range: duration, snaplen, max_file_size, reserve_size,
    ring_buffer 64/128 (256 rejected), stats_interval;
  * invalid filters and contradictory stats keys;
  * output/meta/stats path conflicts, missing and non-writable directories;
  * `--check-config` never requires root, never looks up the interface and
    never writes an artefact.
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
BINARY = None


class Failure(Exception):
    pass


def check(condition, message):
    if not condition:
        raise Failure(message)


def write_text_private(path, text):
    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        os.fchmod(handle.fileno(), 0o600)
        handle.write(text)


def write_json_private(path, payload):
    write_text_private(path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def toml_string(value):
    return json.dumps(value)


def config_text(output, iface="lo", extra="", omit_iface=False, omit_output=False):
    lines = []
    if not omit_iface:
        lines.append("iface = {}".format(toml_string(iface)))
    if not omit_output:
        lines.append("output = {}".format(toml_string(output)))
    text = "\n".join(lines)
    if extra:
        text = text + "\n" + extra
    return text + "\n"


def meta_path(output):
    root, _extension = os.path.splitext(output)
    return root + ".meta.json"


def capture_files(output):
    candidates = [output, meta_path(output), output + ".stats.jsonl"]
    parent = os.path.dirname(output) or "."
    base = os.path.basename(output)
    candidates.extend(glob.glob(os.path.join(parent, base + ".partial.*")))
    candidates.extend(glob.glob(os.path.join(parent, "." + base + ".partial.*")))
    return [path for path in candidates if os.path.lexists(path)]


def parse_ok(stdout):
    lines = [line for line in stdout.splitlines() if line.startswith("config_ok ")]
    check(len(lines) == 1,
          "expected exactly one config_ok line, got {}:\n{}".format(
              len(lines), stdout))
    fields = {}
    for token in lines[0][len("config_ok "):].split():
        key, separator, value = token.partition("=")
        check(bool(separator) and bool(key),
              "config_ok field {!r} is not key=value:\n{}".format(token, stdout))
        fields[key] = value
    return fields


def record(name, arguments, expected_code, stdout_contains=(), stderr_contains=(),
           ok_fields=None, output=None):
    command = [BINARY] + arguments
    print("+ {}".format(" ".join(command)), flush=True)
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
    )
    combined = result.stdout + result.stderr
    entry = {
        "case": name,
        "command": command,
        "expected_exit": expected_code,
        "actual_exit": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
    try:
        check(result.returncode == expected_code,
              "{} exited {} (expected {}):\n{}".format(
                  name, result.returncode, expected_code, combined))
        for needle in stdout_contains:
            check(needle in result.stdout,
                  "{} stdout does not contain {!r}:\n{}".format(
                      name, needle, result.stdout))
        for needle in stderr_contains:
            check(needle in combined,
                  "{} output does not contain {!r}:\n{}".format(
                      name, needle, combined))
        if ok_fields is not None:
            fields = parse_ok(result.stdout)
            for key, value in ok_fields.items():
                check(fields.get(key) == value,
                      "{} config_ok {} is {!r}, expected {!r}:\n{}".format(
                          name, key, fields.get(key), value, result.stdout))
        if output is not None:
            leftovers = capture_files(output)
            check(not leftovers,
                  "{} created capture artefacts during --check-config: {}".format(
                      name, leftovers))
        entry["status"] = "pass"
    except Failure as error:
        entry["status"] = "fail"
        entry["error"] = str(error)
        print("[FAIL] {}".format(error), flush=True)
    RESULTS.append(entry)
    return entry["status"] == "pass"


def check_config(name, config_path, expected_code=0, extra=(),
                 stdout_contains=(), stderr_contains=(), ok_fields=None):
    arguments = ["capture", "--config", config_path, "--check-config"]
    arguments.extend(extra)
    return record(
        name,
        arguments,
        expected_code,
        stdout_contains=stdout_contains,
        stderr_contains=stderr_contains,
        ok_fields=ok_fields,
        output=None,
    )


def write_config(workspace, name, text):
    path = os.path.join(workspace, name + ".toml")
    write_text_private(path, text)
    return path


def main():
    parser = argparse.ArgumentParser(description="stage-2 nsmbit config tests")
    parser.add_argument("--nsmbit", required=True)
    parser.add_argument("--artifacts", required=True)
    parser.add_argument("--example", required=True,
                        help="path to the committed nsmbit.toml.example")
    args = parser.parse_args()

    global BINARY
    BINARY = os.path.abspath(args.nsmbit)
    artifacts = os.path.abspath(args.artifacts)
    example = os.path.abspath(args.example)

    if os.geteuid() == 0:
        print("error: run this script as the unprivileged runner user; root "
              "would defeat the not-writable-directory cases", file=sys.stderr)
        return 2
    if not os.path.isfile(BINARY) or not os.access(BINARY, os.X_OK):
        print("error: nsmbit binary is missing or not executable: {}".format(BINARY),
              file=sys.stderr)
        return 2
    if not os.path.isfile(example):
        print("error: nsmbit.toml.example is missing: {}".format(example),
              file=sys.stderr)
        return 2
    os.makedirs(artifacts, mode=0o700, exist_ok=True)
    os.chmod(artifacts, 0o700)

    workspace = tempfile.mkdtemp(prefix="nsmbit-config-")
    try:
        output = os.path.join(workspace, "capture.pcapng")
        stats = os.path.join(workspace, "capture.stats.jsonl")
        other_output = os.path.join(workspace, "other.pcapng")

        # ---------------------------------------------------------------
        # Help must document the new surface.
        # ---------------------------------------------------------------
        record(
            "capture-help",
            ["capture", "--help"],
            0,
            stdout_contains=[
                "--config",
                "--check-config",
                "--no-filter",
                "--no-stats",
                "CONFIG FILE",
                "config_ok",
            ],
        )

        # ---------------------------------------------------------------
        # Valid minimal file: all documented defaults must match the CLI.
        # `nosuch0` proves --check-config does not look the interface up.
        # ---------------------------------------------------------------
        minimal = write_config(
            workspace, "minimal",
            config_text(output, iface="nosuch0"),
        )
        check_config(
            "minimal-defaults",
            minimal,
            ok_fields={
                "iface": "nosuch0",
                "output": output,
                "snaplen": "9000",
                "duration_seconds": "3600",
                "max_file_size": "10737418240",
                "ring_buffer_bytes": "67108864",
                "reserve_size": "auto",
                "stats_jsonl": "none",
                "stats_interval_seconds": "5",
                "filter": "none",
                "promisc": "on",
            },
        )
        leftovers = capture_files(output)
        check(not leftovers,
              "minimal-defaults created capture artefacts: {}".format(leftovers))

        # CLI-only run with the same iface/output: the effective defaults must
        # be identical to the minimal file (contract: config defaults == CLI).
        record(
            "cli-only-defaults",
            ["capture", "--iface", "nosuch0", "--output", output,
             "--check-config"],
            0,
            ok_fields={
                "iface": "nosuch0",
                "output": output,
                "snaplen": "9000",
                "duration_seconds": "3600",
                "max_file_size": "10737418240",
                "ring_buffer_bytes": "67108864",
                "reserve_size": "auto",
                "stats_jsonl": "none",
                "stats_interval_seconds": "5",
                "filter": "none",
                "promisc": "on",
            },
        )

        # ---------------------------------------------------------------
        # Config + CLI overrides: command line wins for every explicit flag.
        # ---------------------------------------------------------------
        full = write_config(
            workspace, "full",
            config_text(
                other_output,
                iface="nosuch0",
                extra="\n".join([
                    "snaplen = 1500",
                    "duration = 60",
                    'max_file_size = "1GB"',
                    'reserve_size = "5GB"',
                    'ring_buffer = "128MB"',
                    "stats = true",
                    "stats_path = {}".format(toml_string(stats)),
                    "stats_interval = 2",
                    'filter = "proto=tcp,port=443"',
                ]),
            ),
        )
        check_config(
            "config-only-full",
            full,
            ok_fields={
                "iface": "nosuch0",
                "output": other_output,
                "snaplen": "1500",
                "duration_seconds": "60",
                "max_file_size": "1073741824",
                "ring_buffer_bytes": "134217728",
                "reserve_size": "5368709120",
                "stats_jsonl": stats,
                "stats_interval_seconds": "2",
                "filter": "proto=tcp,port=443",
            },
        )
        record(
            "cli-overrides-config",
            ["capture", "--config", full, "--check-config",
             "--iface", "lo", "--output", output,
             "--snaplen", "9000", "--duration", "3600",
             "--max-file-size", "10GB", "--ring-buffer", "64MB",
             "--reserve-size", "0", "--stats-interval", "1",
             "--filter", "proto=udp"],
            0,
            ok_fields={
                "iface": "lo",
                "output": output,
                "snaplen": "9000",
                "duration_seconds": "3600",
                "max_file_size": "10737418240",
                "ring_buffer_bytes": "67108864",
                "reserve_size": "0",
                "stats_jsonl": stats,
                "stats_interval_seconds": "1",
                "filter": "proto=udp",
            },
        )

        # Explicit flags equal to the documentation default must still beat a
        # different file value; clap defaults must not shadow the file.
        defaults_file = write_config(
            workspace, "explicit-defaults",
            config_text(
                output,
                extra="\n".join([
                    "snaplen = 1500",
                    "duration = 60",
                    'ring_buffer = "128MB"',
                ]),
            ),
        )
        record(
            "explicit-default-overrides-file",
            ["capture", "--config", defaults_file, "--check-config",
             "--snaplen", "9000", "--duration", "3600",
             "--ring-buffer", "64MB"],
            0,
            ok_fields={
                "snaplen": "9000",
                "duration_seconds": "3600",
                "ring_buffer_bytes": "67108864",
            },
        )
        check_config(
            "omitted-flags-keep-file",
            defaults_file,
            ok_fields={
                "snaplen": "1500",
                "duration_seconds": "60",
                "ring_buffer_bytes": "134217728",
            },
        )

        # Only one of iface/output from the file, the other from the CLI.
        only_output = write_config(
            workspace, "only-output",
            config_text(output, omit_iface=True),
        )
        record(
            "iface-from-cli-output-from-file",
            ["capture", "--config", only_output, "--check-config",
             "--iface", "lo"],
            0,
            ok_fields={"iface": "lo", "output": output},
        )
        only_iface = write_config(
            workspace, "only-iface",
            config_text(output, iface="nosuch0", omit_output=True),
        )
        record(
            "output-from-cli-iface-from-file",
            ["capture", "--config", only_iface, "--check-config",
             "--output", output],
            0,
            ok_fields={"iface": "nosuch0", "output": output},
        )

        # --no-filter / --no-stats clear the configured values.
        with_optional = write_config(
            workspace, "with-optional",
            config_text(
                output,
                extra="\n".join([
                    'filter = "proto=udp"',
                    "stats = true",
                    "stats_path = {}".format(toml_string(stats)),
                ]),
            ),
        )
        check_config(
            "no-filter-clears-file",
            with_optional,
            extra=["--no-filter"],
            ok_fields={"filter": "none", "stats_jsonl": stats},
        )
        check_config(
            "no-stats-clears-file",
            with_optional,
            extra=["--no-stats"],
            ok_fields={"stats_jsonl": "none", "filter": "proto=udp"},
        )
        record(
            "stats-json-overrides-file",
            ["capture", "--config", with_optional, "--check-config",
             "--stats-json", os.path.join(workspace, "cli.stats.jsonl")],
            0,
            ok_fields={"stats_jsonl": os.path.join(workspace, "cli.stats.jsonl")},
        )

        # ---------------------------------------------------------------
        # The shipped example is valid and carries the documented defaults.
        # --output overrides its /var/tmp path so the check stays portable.
        # ---------------------------------------------------------------
        record(
            "example-config",
            ["capture", "--config", example, "--check-config",
             "--output", output],
            0,
            ok_fields={
                "iface": "ens192",
                "output": output,
                "snaplen": "9000",
                "duration_seconds": "3600",
                "max_file_size": "10737418240",
                "ring_buffer_bytes": "67108864",
                "reserve_size": "21474836480",
                "stats_jsonl": "none",
                "stats_interval_seconds": "5",
                "filter": "none",
                "promisc": "on",
            },
        )

        # ---------------------------------------------------------------
        # Missing keys / invalid TOML.
        # ---------------------------------------------------------------
        missing_iface = write_config(
            workspace, "missing-iface", config_text(output, omit_iface=True))
        check_config(
            "missing-iface", missing_iface, 2,
            stderr_contains=["no interface configured"],
        )
        missing_output = write_config(
            workspace, "missing-output",
            config_text(output, iface="lo", omit_output=True))
        check_config(
            "missing-output", missing_output, 2,
            stderr_contains=["no output configured"],
        )
        unknown_key = write_config(
            workspace, "unknown-key",
            config_text(output, extra="bogus_key = 1"))
        check_config(
            "unknown-key", unknown_key, 2,
            stderr_contains=["unknown field", "bogus_key"],
        )
        syntax = write_config(
            workspace, "syntax", "iface = \"lo\"\noutput =\n")
        check_config(
            "syntax-error", syntax, 2,
            stderr_contains=["invalid config file"],
        )
        for name, body in [
            ("typed-duration", "duration = \"60\""),
            ("typed-snaplen", "snaplen = \"9000\""),
            ("typed-stats", "stats = \"yes\""),
            ("typed-ring", "ring_buffer = 64"),
        ]:
            path = write_config(
                workspace, name, config_text(output, extra=body))
            check_config(
                name, path, 2,
                stderr_contains=["invalid config file"],
            )

        # ---------------------------------------------------------------
        # Range matrix. Every invalid value is exit 2 before any privileged
        # work, and every accepted size/range parses.
        # ---------------------------------------------------------------
        invalid_values = [
            ("duration-zero", "duration = 0", ()),
            ("duration-too-long", "duration = 3601", ()),
            ("snaplen-below-min", "snaplen = 63", ()),
            ("snaplen-above-max", "snaplen = 65536", ()),
            ("ring-32mb", 'ring_buffer = "32MB"', ()),
            ("ring-256mb", 'ring_buffer = "256MB"',
             ("64MB", "128MB", "maximum")),
            ("ring-bytes", 'ring_buffer = "64"', ()),
            ("ring-65mb", 'ring_buffer = "65MB"', ()),
            ("max-file-zero", 'max_file_size = "0"', ()),
            ("max-file-too-large", 'max_file_size = "11TB"', ()),
            ("max-file-fraction", 'max_file_size = "1.5GB"', ()),
            ("max-file-bad-suffix", 'max_file_size = "1XB"', ()),
            ("reserve-not-a-size", 'reserve_size = "plenty"', ()),
            ("stats-interval-zero", "stats_interval = 0", ()),
            ("stats-interval-too-long", "stats_interval = 301", ()),
        ]
        for name, body, needles in invalid_values:
            path = write_config(
                workspace, name, config_text(output, extra=body))
            check_config(
                name, path, 2, stderr_contains=needles,
            )

        for name, body in [
            ("ring-64mb", 'ring_buffer = "64MB"'),
            ("ring-128mb", 'ring_buffer = "128MB"'),
            ("ring-64mib", 'ring_buffer = "64MiB"'),
            ("max-file-bytes", 'max_file_size = "10737418240"'),
            ("max-file-10tb", 'max_file_size = "10TB"'),
            ("reserve-zero", 'reserve_size = "0"'),
            ("duration-bounds", "duration = 1"),
            ("stats-bounds", "stats_interval = 1"),
        ]:
            path = write_config(
                workspace, name, config_text(output, extra=body))
            check_config(name, path, 0)

        path = write_config(
            workspace, "duration-one-hour",
            config_text(output, extra="duration = 3600"))
        check_config("duration-one-hour", path, 0,
                     ok_fields={"duration_seconds": "3600"})
        path = write_config(
            workspace, "stats-interval-300",
            config_text(output, extra="stats_interval = 300"))
        check_config("stats-interval-300", path, 0,
                     ok_fields={"stats_interval_seconds": "300"})

        # ---------------------------------------------------------------
        # Filters: a bad file filter is a usage error naming the config key;
        # --no-filter removes even an invalid one (it is not evaluated).
        # ---------------------------------------------------------------
        for index, expression in enumerate([
            "port=99999",
            "proto=gre",
            "foo=1",
            "",
            "proto=tcp,",
            "proto=tcp and udp",
        ]):
            path = write_config(
                workspace, "filter-{}".format(index),
                config_text(
                    output,
                    extra="filter = {}".format(toml_string(expression)),
                ),
            )
            check_config(
                "filter-{}".format(index), path, 2,
                stderr_contains=["config key `filter`"],
            )
        invalid_filter = write_config(
            workspace, "filter-invalid-no-filter",
            config_text(output, extra='filter = "proto=gre"'))
        check_config(
            "no-filter-skips-invalid-file-filter",
            invalid_filter,
            expected_code=0,
            extra=["--no-filter"],
            ok_fields={"filter": "none"},
        )

        # ---------------------------------------------------------------
        # Contradictory or conflicting paths.
        # ---------------------------------------------------------------
        contradictory = [
            ("stats-true-without-path",
             "stats = true", ["no `stats_path`"]),
            ("stats-false-with-path",
             "stats = false\nstats_path = {}".format(toml_string(stats)),
             ["stats = false", "stats_path"]),
            ("stats-equals-output",
             "stats_path = {}".format(toml_string(output)),
             ["must differ from the output"]),
            ("stats-equals-meta",
             "stats_path = {}".format(toml_string(meta_path(output))),
             ["must differ from the output"]),
        ]
        for name, body, needles in contradictory:
            path = write_config(
                workspace, name, config_text(output, extra=body))
            check_config(name, path, 2, stderr_contains=needles)

        missing_stats_parent = os.path.join(
            workspace, "missing-dir", "events.jsonl")
        path = write_config(
            workspace, "stats-parent-missing",
            config_text(
                output,
                extra="stats_path = {}".format(toml_string(missing_stats_parent)),
            ),
        )
        check_config(
            "stats-parent-missing", path, 2,
            stderr_contains=["does not exist"],
        )

        stats_directory = os.path.join(workspace, "stats-is-a-directory")
        os.makedirs(stats_directory, mode=0o700, exist_ok=True)
        path = write_config(
            workspace, "stats-path-directory",
            config_text(
                output,
                extra="stats_path = {}".format(toml_string(stats_directory)),
            ),
        )
        check_config(
            "stats-path-is-directory", path, 2,
            stderr_contains=["is a directory"],
        )

        blocked_output = os.path.join(workspace, "meta-blocked.pcapng")
        meta_directory = meta_path(blocked_output)
        os.makedirs(meta_directory, mode=0o700, exist_ok=True)
        path = write_config(
            workspace, "meta-path-directory",
            config_text(blocked_output),
        )
        check_config(
            "meta-path-is-directory", path, 2,
            stderr_contains=["is a directory"],
        )

        directory_output = os.path.join(workspace, "a-directory")
        os.makedirs(directory_output, mode=0o700, exist_ok=True)
        path = write_config(
            workspace, "output-directory",
            config_text(directory_output))
        check_config(
            "output-is-directory", path, 2,
            stderr_contains=["is a directory"],
        )

        path = write_config(workspace, "output-root", config_text("/"))
        check_config(
            "output-not-a-file", path, 2,
            stderr_contains=["must name a file"],
        )

        path = write_config(
            workspace, "bad-iface", config_text(output, iface="bad/name"))
        check_config("bad-iface", path, 2)

        # ---------------------------------------------------------------
        # Missing/unreadable config files.
        # ---------------------------------------------------------------
        record(
            "config-missing",
            ["capture", "--config", os.path.join(workspace, "nope.toml"),
             "--check-config"],
            2,
            stderr_contains=["cannot read config file"],
        )
        record(
            "config-is-directory",
            ["capture", "--config", workspace, "--check-config"],
            2,
            stderr_contains=["cannot read config file"],
        )
        record(
            "check-config-without-config",
            ["capture", "--check-config"],
            2,
        )

        # ---------------------------------------------------------------
        # Non-writable directories: exit 2, no file created, no root needed.
        # ---------------------------------------------------------------
        locked = os.path.join(workspace, "locked")
        os.makedirs(locked, mode=0o700)
        os.chmod(locked, 0o500)
        try:
            path = write_config(
                workspace, "output-unwritable",
                config_text(os.path.join(locked, "capture.pcapng")))
            check_config(
                "output-unwritable", path, 2,
                stderr_contains=["not writable"],
            )
            path = write_config(
                workspace, "stats-unwritable",
                config_text(
                    output,
                    extra="stats_path = {}".format(
                        toml_string(os.path.join(locked, "stats.jsonl"))),
                ),
            )
            check_config(
                "stats-unwritable", path, 2,
                stderr_contains=["not writable"],
            )
        finally:
            os.chmod(locked, 0o700)
        check(not os.path.exists(os.path.join(locked, "capture.pcapng")),
              "the not-writable case still created an output file")

        # No case above may have left capture artefacts in the workspace.
        leftovers = capture_files(output)
        check(not leftovers,
              "--check-config left capture artefacts behind: {}".format(leftovers))

        write_json_private(
            os.path.join(artifacts, "config-cli-results.json"),
            {
                "binary": BINARY,
                "example": example,
                "cases": RESULTS,
                "failures": [
                    case["case"] for case in RESULTS if case["status"] != "pass"
                ],
            },
        )
        failures = [case for case in RESULTS if case["status"] != "pass"]
        print("config-cli summary: {} case(s), {} failure(s)".format(
            len(RESULTS), len(failures)))
        return 1 if failures else 0
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
