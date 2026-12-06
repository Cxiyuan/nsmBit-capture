#!/usr/bin/env python3
"""Stage-3 multi-port `--check-config`, P2 #5 and ring-budget tests.

Every case runs as the unprivileged GitHub runner user and only uses
``--check-config``: no XDP attach, no interface lookup, no root, and no
pcapng/meta/stats/partial file may be created. A case is recorded in
``config-cli-results.json``; a non-zero exit means at least one expectation
failed. There is no skip path.

Coverage:
  * valid two- and three-port `[[capture]]` files, per-port overrides of
    snaplen/ring_buffer/stats/stats_path, and the shared-setting defaults;
  * duplicate interfaces; overlapping pcapng/meta/stats paths including
    relative vs absolute and a symlinked parent directory;
  * top-level single-port keys mixed with `[[capture]]`; command-line
    --iface/--output/--filter/--stats-json/--no-filter/--no-stats mixed with a
    multi-port file; empty capture array; missing/unknown table keys;
  * the aggregate ring budget: 2x128MB rejected, 128MB+64MB and 3x64MB
    accepted (192MB at the 512 MiB test budget), per-port ring sizes
    reported;
  * D-072 memory budget: default 25% of MemTotal, explicit
    memory_limit_mib/memory_limit_fraction, both-set/invalid/below-256MiB/
    above-MemTotal rejection, ring_budget_mib bounds, and the ring budget
    derived from the memory limit and engine count (0/2/3 engines); the
    derived budget is rejected, never silently truncated;
  * P2 #5 regression: stats_path that is a symlink, a directory, a FIFO or an
    existing non-writable regular file is exit 2; a normal existing stats file
    is config_ok and is not truncated or modified;
  * P2 #7 (issue #7) regression: a root:root 0600 stats file created by a
    `sudo nsmbit capture` must be exit 2 with an owner/current-uid message and
    a "run --check-config with the same privileges (for example sudo)" hint
    when checked as the unprivileged runner user, and config_ok when the same
    check runs under sudo. A genuinely unwritable parent directory (runner
    user, mode 0500) still exits 2: the fix must not relax real failures.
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
    write_text_private(
        path, json.dumps(payload, indent=2, sort_keys=True) + "\n")


def toml_string(value):
    return json.dumps(value)


def toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        # TOML floats need a decimal point; repr(0.25) is already valid.
        return repr(value)
    return toml_string(value)


MIB = 1024 * 1024
MIN_MEMORY_LIMIT_MIB = 256
DEFAULT_MEMORY_FRACTION = 0.25
LEGACY_TEST_MEMORY_MIB = 512


def total_memory_bytes():
    with open("/proc/meminfo", "r", encoding="ascii") as handle:
        for line in handle:
            if line.startswith("MemTotal:"):
                kib = int(line.split()[1])
                return kib * 1024
    raise Failure("/proc/meminfo has no MemTotal entry")


def expected_memory_bytes(fraction):
    # Mirrors the product's `(MemTotal as f64 * fraction) as u64` truncation.
    return int(total_memory_bytes() * fraction)


def expected_ring_budget_bytes(memory_limit_bytes, engine_count,
                               override_mib=None):
    if override_mib is not None:
        return override_mib * MIB
    available = (memory_limit_bytes - 128 * MIB
                 - engine_count * 80 * MIB)
    if available < 0:
        available = 0
    return int(available * 0.5)


def write_config(workspace, name, text):
    path = os.path.join(workspace, name + ".toml")
    write_text_private(path, text)
    return path


def multi_toml(ports, shared):
    lines = []
    for key, value in shared.items():
        lines.append("{} = {}".format(key, toml_value(value)))
    for port in ports:
        lines.append("")
        lines.append("[[capture]]")
        for key, value in port.items():
            lines.append("{} = {}".format(key, toml_value(value)))
    return "\n".join(lines) + "\n"


def single_toml(output, extra=""):
    text = "iface = {}\noutput = {}\n".format(
        toml_string("nosuch0"), toml_string(output))
    if extra:
        text += extra
    return text if text.endswith("\n") else text + "\n"


def port(iface, output, stats_path=None, ring=None, snaplen=None,
         filter_expr=None, stats_switch=None, stats_enabled=None):
    entry = {"iface": iface, "output": output}
    if snaplen is not None:
        entry["snaplen"] = snaplen
    if filter_expr is not None:
        entry["filter"] = filter_expr
    if ring is not None:
        entry["ring_buffer"] = ring
    if stats_enabled is not None:
        entry["stats"] = stats_enabled
    if stats_switch is not None:
        entry["stats"] = stats_switch
    if stats_path is not None:
        # A stats path implies stats=true unless the caller explicitly asked
        # for the contradictory `stats = false` + `stats_path` combination.
        if "stats" not in entry:
            entry["stats"] = True
        entry["stats_path"] = stats_path
    return entry


def meta_path(output):
    return os.path.splitext(output)[0] + ".meta.json"


def artifact_leftovers(outputs, stats_paths=()):
    leftovers = []
    for output in outputs:
        parent = os.path.dirname(output) or "."
        base_name = os.path.basename(output)
        candidates = [output, meta_path(output)]
        candidates.extend(
            glob.glob(os.path.join(parent, base_name + ".partial.*")))
        candidates.extend(
            glob.glob(os.path.join(parent, "." + base_name + ".partial.*")))
        leftovers.extend(
            path for path in candidates if os.path.lexists(path))
    for stats_path in stats_paths:
        if os.path.lexists(stats_path):
            leftovers.append(stats_path)
    return leftovers


def parse_ok_lines(stdout):
    lines = []
    for line in stdout.splitlines():
        if not line.startswith("config_ok "):
            continue
        fields = {}
        for token in line[len("config_ok "):].split():
            key, separator, value = token.partition("=")
            check(bool(separator) and bool(key),
                  "config_ok field {!r} is not key=value:\n{}".format(
                      token, stdout))
            fields[key] = value
        lines.append(fields)
    return lines


def assert_multi_ok(stdout, expected_ports, expected_total,
                    expected_memory_limit_bytes=None, expected_engine_count=None,
                    expected_ring_budget_bytes=None):
    lines = parse_ok_lines(stdout)
    check(len(lines) == expected_ports + 1,
          "expected {} per-port config_ok lines plus one aggregate line, "
          "got {}. stdout:\n{}".format(
              expected_ports, len(lines), stdout))
    port_lines = lines[:-1]
    aggregate = lines[-1]
    check(aggregate.get("ports") == str(expected_ports),
          "aggregate config_ok ports is {!r}, expected {}:\n{}".format(
              aggregate.get("ports"), expected_ports, stdout))
    check(aggregate.get("mode") == "multi",
          "aggregate config_ok mode is {!r}, expected multi:\n{}".format(
              aggregate.get("mode"), stdout))
    check(aggregate.get("ring_buffer_bytes_total") == str(expected_total),
          "aggregate ring_buffer_bytes_total is {!r}, expected {}:\n{}".format(
              aggregate.get("ring_buffer_bytes_total"), expected_total,
              stdout))
    if expected_memory_limit_bytes is not None:
        check(aggregate.get("memory_limit_bytes")
              == str(expected_memory_limit_bytes),
              "aggregate memory_limit_bytes is {!r}, expected {}:\n"
              "{}".format(aggregate.get("memory_limit_bytes"),
                          expected_memory_limit_bytes, stdout))
    if expected_engine_count is not None:
        check(aggregate.get("engine_count") == str(expected_engine_count),
              "aggregate engine_count is {!r}, expected {}:\n{}".format(
                  aggregate.get("engine_count"), expected_engine_count,
                  stdout))
    if expected_ring_budget_bytes is not None:
        check(aggregate.get("ring_budget_bytes")
              == str(expected_ring_budget_bytes),
              "aggregate ring_budget_bytes is {!r}, expected {}:\n"
              "{}".format(aggregate.get("ring_budget_bytes"),
                          expected_ring_budget_bytes, stdout))
    for index, fields in enumerate(port_lines):
        check(fields.get("iface"),
              "per-port config_ok line {} has no iface: {}".format(
                  index, fields))
        check(fields.get("output"),
              "per-port config_ok line {} has no output: {}".format(
                  index, fields))
        for key in ("memory_limit_bytes", "engine_count",
                    "ring_budget_bytes", "ring_buffer_bytes"):
            check(fields.get(key, "").isdigit(),
                  "per-port config_ok line {} has no numeric {}: {}".format(
                      index, key, fields))
        if expected_memory_limit_bytes is not None:
            check(fields.get("memory_limit_bytes")
                  == str(expected_memory_limit_bytes),
                  "port {} memory_limit_bytes is {!r}, expected {}".format(
                      index, fields.get("memory_limit_bytes"),
                      expected_memory_limit_bytes))
        if expected_engine_count is not None:
            check(fields.get("engine_count") == str(expected_engine_count),
                  "port {} engine_count is {!r}, expected {}".format(
                      index, fields.get("engine_count"),
                      expected_engine_count))
        if expected_ring_budget_bytes is not None:
            check(fields.get("ring_budget_bytes")
                  == str(expected_ring_budget_bytes),
                  "port {} ring_budget_bytes is {!r}, expected {}".format(
                      index, fields.get("ring_budget_bytes"),
                      expected_ring_budget_bytes))
    return port_lines, aggregate


def record(name, arguments, expected_code, stdout_contains=(),
           stderr_contains=(), cwd=None, outputs=(), stats_paths=(),
           ok_assert=None, prefix=()):
    command = list(prefix) + [BINARY] + arguments
    print("+ {}".format(" ".join(command)), flush=True)
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        cwd=cwd,
    )
    combined = result.stdout + result.stderr
    entry = {
        "case": name,
        "command": command,
        "cwd": cwd,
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
        if ok_assert is not None:
            ok_assert(result.stdout)
        leftovers = artifact_leftovers(outputs, stats_paths)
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
                 stdout_contains=(), stderr_contains=(), cwd=None,
                 outputs=(), stats_paths=(), ok_assert=None, prefix=()):
    arguments = ["capture", "--config", config_path, "--check-config"]
    arguments.extend(extra)
    return record(
        name, arguments, expected_code,
        stdout_contains=stdout_contains,
        stderr_contains=stderr_contains,
        cwd=cwd,
        outputs=outputs,
        stats_paths=stats_paths,
        ok_assert=ok_assert,
        prefix=prefix,
    )


def _run_checked(command, description):
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    check(result.returncode == 0,
          "{} failed with exit {}:\nstdout:\n{}\nstderr:\n{}".format(
              description, result.returncode, result.stdout, result.stderr))
    return result


def require_sudo():
    check(shutil.which("sudo") is not None,
          "the root-created stats case needs sudo, but it is not installed")
    result = subprocess.run(
        ["sudo", "-n", "true"], stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True,
    )
    check(result.returncode == 0,
          "passwordless sudo is required for the root-created stats case:\n"
          "stdout:\n{}\nstderr:\n{}".format(result.stdout, result.stderr))


def main():
    parser = argparse.ArgumentParser(description="stage-3 nsmbit config tests")
    parser.add_argument("--nsmbit", required=True)
    parser.add_argument("--artifacts", required=True)
    args = parser.parse_args()

    global BINARY
    BINARY = os.path.abspath(args.nsmbit)
    artifacts = os.path.abspath(args.artifacts)

    if os.geteuid() == 0:
        print("error: run this script as the unprivileged runner user; root "
              "would defeat the not-writable-file cases", file=sys.stderr)
        return 2
    if not os.path.isfile(BINARY) or not os.access(BINARY, os.X_OK):
        print("error: nsmbit binary is missing or not executable: {}".format(
            BINARY), file=sys.stderr)
        return 2
    os.makedirs(artifacts, mode=0o700, exist_ok=True)
    os.chmod(artifacts, 0o700)

    workspace = tempfile.mkdtemp(prefix="nsmbit-stage3-config-")
    try:
        shared = {
            "duration": 60,
            "reserve_size": "0",
            "stats_interval": 1,
            # 512 MiB is above the 256 MiB safety minimum and makes the
            # no-engine ring budget (512 - 128) * 50% = 192 MiB, the historical
            # documented ceiling. The derived-budget cases below vary it.
            "memory_limit_mib": LEGACY_TEST_MEMORY_MIB,
        }
        multi_memory = LEGACY_TEST_MEMORY_MIB * MIB
        multi_budget = 192 * MIB

        # ---------------------------------------------------------------
        # Help documents the configurable memory budget and the derived ring
        # budget, and no longer claims a fixed 512 MiB / 192 MB hard limit.
        # ---------------------------------------------------------------
        record(
            "multi-help",
            ["capture", "--help"],
            0,
            stdout_contains=[
                "MULTI-INTERFACE",
                "[[capture]]",
                "MEMORY BUDGET",
                "memory_limit_mib",
                "memory_limit_fraction",
                "ring_budget_mib",
                "MemTotal",
                "memory_limit_bytes",
                "engine_count",
                "ring_budget_bytes",
                "shutdown_drops",
                "interface missing",
            ],
        )

        # ---------------------------------------------------------------
        # Valid two- and three-port files. iface names do not exist, which
        # proves --check-config never looks the interface up and needs no root.
        # ---------------------------------------------------------------
        out0 = os.path.join(workspace, "two-0.pcapng")
        out1 = os.path.join(workspace, "two-1.pcapng")
        two = write_config(
            workspace, "two-port",
            multi_toml(
                [port("nosuch0", out0), port("nosuch1", out1)],
                shared,
            ),
        )
        check_config(
            "two-port-valid", two,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 2, 2 * 64 * 1024 * 1024,
                expected_memory_limit_bytes=multi_memory,
                expected_engine_count=0,
                expected_ring_budget_bytes=2 * 64 * MIB),
            outputs=[out0, out1],
        )

        out2a = os.path.join(workspace, "three-0.pcapng")
        out2b = os.path.join(workspace, "three-1.pcapng")
        out2c = os.path.join(workspace, "three-2.pcapng")
        three = write_config(
            workspace, "three-port",
            multi_toml(
                [
                    port("nosuch0", out2a),
                    port("nosuch1", out2b),
                    port("nosuch2", out2c),
                ],
                shared,
            ),
        )
        check_config(
            "three-port-valid", three,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 3, 3 * 64 * 1024 * 1024,
                expected_memory_limit_bytes=multi_memory,
                expected_engine_count=0,
                expected_ring_budget_bytes=multi_budget),
            outputs=[out2a, out2b, out2c],
        )

        # ---------------------------------------------------------------
        # Per-port overrides beat the shared defaults; the aggregate ring is
        # 128MB + 64MB = 192MB, the documented maximum.
        # ---------------------------------------------------------------
        over0 = os.path.join(workspace, "override-0.pcapng")
        over1 = os.path.join(workspace, "override-1.pcapng")
        overrides = write_config(
            workspace, "overrides",
            multi_toml(
                [
                    port("nosuch0", over0, ring="128MB", snaplen=9000),
                    port("nosuch1", over1),
                ],
                dict(shared, snaplen=1500, ring_buffer="64MB"),
            ),
        )

        def assert_overrides(stdout):
            lines, aggregate = assert_multi_ok(
                stdout, 2, 192 * 1024 * 1024,
                expected_memory_limit_bytes=multi_memory,
                expected_engine_count=0,
                expected_ring_budget_bytes=multi_budget)
            check(lines[0].get("snaplen") == "9000",
                  "port 1 snaplen is {!r}, expected the per-port 9000".format(
                      lines[0].get("snaplen")))
            check(lines[0].get("ring_buffer_bytes") == "134217728",
                  "port 1 ring is {!r}, expected 128MB".format(
                      lines[0].get("ring_buffer_bytes")))
            check(lines[1].get("snaplen") == "1500",
                  "port 2 snaplen is {!r}, expected the shared 1500".format(
                      lines[1].get("snaplen")))
            check(lines[1].get("ring_buffer_bytes") == "67108864",
                  "port 2 ring is {!r}, expected the shared 64MB".format(
                      lines[1].get("ring_buffer_bytes")))

        check_config(
            "per-port-overrides", overrides,
            ok_assert=assert_overrides,
            outputs=[over0, over1],
        )

        # ---------------------------------------------------------------
        # Valid per-port stats paths; an existing stats file must not be
        # truncated or modified by --check-config (P2 #5).
        # ---------------------------------------------------------------
        stats0 = os.path.join(workspace, "keep-0.stats.jsonl")
        stats1 = os.path.join(workspace, "keep-1.stats.jsonl")
        write_text_private(stats0, "keep-this-stats-line\n")
        write_text_private(stats1, "keep-that-stats-line\n")
        keep0 = os.path.join(workspace, "keep-0.pcapng")
        keep1 = os.path.join(workspace, "keep-1.pcapng")
        stats_config = write_config(
            workspace, "stats-existing",
            multi_toml(
                [
                    port("nosuch0", keep0, stats_path=stats0),
                    port("nosuch1", keep1, stats_path=stats1),
                ],
                shared,
            ),
        )
        check_config(
            "multi-stats-existing-files", stats_config,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 2, 2 * 64 * 1024 * 1024,
                expected_memory_limit_bytes=multi_memory,
                expected_engine_count=0,
                expected_ring_budget_bytes=2 * 64 * MIB),
            outputs=[keep0, keep1],
        )
        check(open(stats0, "r", encoding="utf-8").read()
              == "keep-this-stats-line\n",
              "port 1 stats file was truncated or modified")
        check(open(stats1, "r", encoding="utf-8").read()
              == "keep-that-stats-line\n",
              "port 2 stats file was truncated or modified")

        # ---------------------------------------------------------------
        # Duplicate interface and path conflicts, including relative vs
        # absolute and a symlinked parent directory.
        # ---------------------------------------------------------------
        dup0 = os.path.join(workspace, "dup-0.pcapng")
        dup1 = os.path.join(workspace, "dup-1.pcapng")
        duplicate = write_config(
            workspace, "duplicate-iface",
            multi_toml(
                [port("nosuch0", dup0), port("nosuch0", dup1)],
                shared,
            ),
        )
        check_config(
            "duplicate-interface", duplicate, 2,
            stderr_contains=["configured more than once"],
            outputs=[dup0, dup1],
        )

        same0 = os.path.join(workspace, "same.pcapng")
        same = write_config(
            workspace, "same-output",
            multi_toml(
                [port("nosuch0", same0), port("nosuch1", same0)],
                shared,
            ),
        )
        check_config(
            "same-output-path", same, 2,
            stderr_contains=["path conflict"],
            outputs=[same0],
        )

        rel_dir = os.path.join(workspace, "rel")
        os.makedirs(rel_dir, mode=0o700, exist_ok=True)
        rel_output = os.path.join(rel_dir, "overlap.pcapng")
        relative = write_config(
            workspace, "relative-overlap",
            multi_toml(
                [
                    port("nosuch0", "rel/overlap.pcapng"),
                    port("nosuch1", rel_output),
                ],
                shared,
            ),
        )
        check_config(
            "relative-vs-absolute-overlap", relative, 2, cwd=workspace,
            stderr_contains=["path conflict"],
            outputs=[rel_output],
        )

        real_dir = os.path.join(workspace, "real")
        alias_dir = os.path.join(workspace, "alias")
        os.makedirs(real_dir, mode=0o700, exist_ok=True)
        os.symlink(real_dir, alias_dir)
        real_output = os.path.join(real_dir, "symlink-overlap.pcapng")
        alias_output = os.path.join(alias_dir, "symlink-overlap.pcapng")
        symlinked = write_config(
            workspace, "symlink-overlap",
            multi_toml(
                [
                    port("nosuch0", real_output),
                    port("nosuch1", alias_output),
                ],
                shared,
            ),
        )
        check_config(
            "symlinked-parent-overlap", symlinked, 2,
            stderr_contains=["path conflict"],
            outputs=[real_output],
        )

        # A port's stats file colliding with another port's pcapng is also a
        # path conflict: both would write the same file.
        cross_stats = os.path.join(workspace, "cross.stats.jsonl")
        cross_out = os.path.join(workspace, "cross-output.pcapng")
        cross = write_config(
            workspace, "cross-kind-overlap",
            multi_toml(
                [
                    port("nosuch0", cross_out, stats_path=cross_stats),
                    port("nosuch1", cross_stats),
                ],
                shared,
            ),
        )
        check_config(
            "stats-vs-output-overlap", cross, 2,
            stderr_contains=["path conflict"],
            outputs=[cross_out],
        )

        # port 1's stats file is port 2's derived meta file. (Using a
        # `.meta.json` output would be rejected earlier as a single-port
        # suffix error, so the collision is expressed through the stats kind.)
        meta_collision = os.path.join(workspace, "meta-collision.pcapng")
        stats_as_meta = meta_path(meta_collision)
        meta_overlap = write_config(
            workspace, "meta-overlap",
            multi_toml(
                [
                    port("nosuch0", os.path.join(workspace, "meta-other.pcapng"),
                         stats_path=stats_as_meta),
                    port("nosuch1", meta_collision),
                ],
                shared,
            ),
        )
        check_config(
            "meta-vs-output-overlap", meta_overlap, 2,
            stderr_contains=["path conflict"],
            outputs=[meta_collision,
                     os.path.join(workspace, "meta-other.pcapng")],
        )

        # ---------------------------------------------------------------
        # Aggregate ring budget: 2 x 128MB is rejected; 128+64 and 3 x 64 are
        # exactly the 192MB ceiling and are accepted.
        # ---------------------------------------------------------------
        ring_outputs = []
        ring_ports = []
        for index in range(2):
            output = os.path.join(workspace, "ring128-{}.pcapng".format(index))
            ring_outputs.append(output)
            ring_ports.append(port("nosuch{}".format(index), output,
                                   ring="128MB"))
        ring_2x128 = write_config(
            workspace, "ring-2x128",
            multi_toml(ring_ports, shared),
        )
        check_config(
            "ring-2x128-rejected", ring_2x128, 2,
            stderr_contains=["aggregate ring buffer", "192",
                             "memory/engine-derived"],
            outputs=ring_outputs,
        )

        mix_outputs = [
            os.path.join(workspace, "ring-mix-0.pcapng"),
            os.path.join(workspace, "ring-mix-1.pcapng"),
        ]
        ring_mix = write_config(
            workspace, "ring-mix",
            multi_toml(
                [
                    port("nosuch0", mix_outputs[0], ring="128MB"),
                    port("nosuch1", mix_outputs[1], ring="64MB"),
                ],
                shared,
            ),
        )
        check_config(
            "ring-128-plus-64", ring_mix,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 2, 192 * 1024 * 1024,
                expected_memory_limit_bytes=multi_memory,
                expected_engine_count=0,
                expected_ring_budget_bytes=multi_budget),
            outputs=mix_outputs,
        )

        three_outputs = [
            os.path.join(workspace, "ring-3x64-{}.pcapng".format(index))
            for index in range(3)
        ]
        ring_3x64 = write_config(
            workspace, "ring-3x64",
            multi_toml(
                [
                    port("nosuch{}".format(index), three_outputs[index],
                         ring="64MB")
                    for index in range(3)
                ],
                shared,
            ),
        )
        check_config(
            "ring-3x64", ring_3x64,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 3, 192 * 1024 * 1024,
                expected_memory_limit_bytes=multi_memory,
                expected_engine_count=0,
                expected_ring_budget_bytes=multi_budget),
            outputs=three_outputs,
        )

        # ---------------------------------------------------------------
        # D-072: configurable memory budget. Single-port --check-config runs
        # resolve the same effective limit the capture process uses, so the
        # default fraction, explicit values and every rejected combination are
        # observable without root or an interface.
        # ---------------------------------------------------------------
        budget_output = os.path.join(workspace, "budget-single.pcapng")

        def single_ok_fields(stdout):
            lines = parse_ok_lines(stdout)
            check(len(lines) == 1,
                  "expected one single-port config_ok line, got {}:\n"
                  "{}".format(len(lines), stdout))
            return lines[0]

        def assert_single_budget(stdout, memory_bytes, source):
            fields = single_ok_fields(stdout)
            check(fields.get("memory_limit_bytes") == str(memory_bytes),
                  "memory_limit_bytes is {!r}, expected {}:\n{}".format(
                      fields.get("memory_limit_bytes"), memory_bytes, stdout))
            check(fields.get("memory_limit_source") == source,
                  "memory_limit_source is {!r}, expected {!r}:\n{}".format(
                      fields.get("memory_limit_source"), source, stdout))
            check(fields.get("engine_count") == "0",
                  "single-port engine_count is {!r}, expected 0:\n{}".format(
                      fields.get("engine_count"), stdout))
            check(fields.get("ring_budget_bytes")
                  == fields.get("ring_buffer_bytes"),
                  "single-port ring_budget_bytes {!r} differs from its actual "
                  "ring {!r}:\n{}".format(
                      fields.get("ring_budget_bytes"),
                      fields.get("ring_buffer_bytes"), stdout))
            return fields

        default_memory = expected_memory_bytes(DEFAULT_MEMORY_FRACTION)
        default_budget_config = write_config(
            workspace, "memory-default", single_toml(budget_output))
        check_config(
            "memory-default-fraction", default_budget_config, 0,
            ok_assert=lambda stdout: assert_single_budget(
                stdout, default_memory, "memory_limit_fraction(default)"),
            outputs=[budget_output],
        )

        mib_config = write_config(
            workspace, "memory-mib",
            single_toml(budget_output, "memory_limit_mib = 1024\n"))
        check_config(
            "memory-explicit-mib", mib_config, 0,
            ok_assert=lambda stdout: assert_single_budget(
                stdout, 1024 * MIB, "memory_limit_mib"),
            outputs=[budget_output],
        )

        fraction_config = write_config(
            workspace, "memory-fraction",
            single_toml(budget_output, "memory_limit_fraction = 0.5\n"))
        check_config(
            "memory-explicit-fraction", fraction_config, 0,
            ok_assert=lambda stdout: assert_single_budget(
                stdout, expected_memory_bytes(0.5), "memory_limit_fraction"),
            outputs=[budget_output],
        )

        # D-072/4fb63c6+f9149a7: spelling out 0.25 explicitly is still an
        # explicit source, distinct from the unset default.
        explicit_default_fraction = write_config(
            workspace, "memory-fraction-default-explicit",
            single_toml(budget_output, "memory_limit_fraction = 0.25\n"))
        check_config(
            "memory-explicit-default-fraction", explicit_default_fraction, 0,
            ok_assert=lambda stdout: assert_single_budget(
                stdout, expected_memory_bytes(0.25), "memory_limit_fraction"),
            outputs=[budget_output],
        )

        minimum_config = write_config(
            workspace, "memory-minimum",
            single_toml(budget_output, "memory_limit_mib = 256\n"))
        check_config(
            "memory-safety-minimum", minimum_config, 0,
            ok_assert=lambda stdout: assert_single_budget(
                stdout, 256 * MIB, "memory_limit_mib"),
            outputs=[budget_output],
        )

        both_config = write_config(
            workspace, "memory-both",
            single_toml(
                budget_output,
                "memory_limit_mib = 1024\nmemory_limit_fraction = 0.25\n"))
        check_config(
            "memory-both-fields", both_config, 2,
            stderr_contains=["memory_limit_mib", "memory_limit_fraction",
                             "choose one"],
            outputs=[budget_output],
        )

        total_mib = total_memory_bytes() // MIB
        invalid_memory = [
            ("memory-zero-mib", "memory_limit_mib = 0\n",
             ["safety minimum"]),
            ("memory-below-minimum", "memory_limit_mib = 255\n",
             ["safety minimum", "256"]),
            ("memory-above-memtotal",
             "memory_limit_mib = {}\n".format(total_mib + 1024),
             ["exceeds MemTotal"]),
            ("memory-fraction-zero", "memory_limit_fraction = 0.0\n",
             ["greater than 0"]),
            ("memory-fraction-negative", "memory_limit_fraction = -0.1\n",
             ["greater than 0"]),
            ("memory-fraction-above-one", "memory_limit_fraction = 1.01\n",
             ["at most 1.0"]),
            ("memory-fraction-nan", "memory_limit_fraction = nan\n",
             ["greater than 0"]),
            ("memory-mib-wrong-type", 'memory_limit_mib = "1024"\n',
             ["invalid config file"]),
        ]
        for name, extra, needles in invalid_memory:
            path = write_config(
                workspace, name, single_toml(budget_output, extra))
            check_config(
                name, path, 2, stderr_contains=needles,
                outputs=[budget_output],
            )

        override_zero = write_config(
            workspace, "ring-budget-zero",
            single_toml(
                budget_output,
                "memory_limit_mib = 1024\nring_budget_mib = 0\n"))
        check_config(
            "ring-budget-zero", override_zero, 2,
            stderr_contains=["ring_budget_mib", "greater than zero"],
            outputs=[budget_output],
        )
        override_over_memory = write_config(
            workspace, "ring-budget-over-memory",
            single_toml(
                budget_output,
                "memory_limit_mib = 1024\nring_budget_mib = 1025\n"))
        check_config(
            "ring-budget-over-memory", override_over_memory, 2,
            stderr_contains=["ring_budget_mib", "exceeds the memory limit"],
            outputs=[budget_output],
        )
        override_valid = write_config(
            workspace, "ring-budget-valid",
            single_toml(
                budget_output,
                "memory_limit_mib = 1024\nring_budget_mib = 128\n"))
        check_config(
            "ring-budget-valid-single", override_valid, 0,
            ok_assert=lambda stdout: assert_single_budget(
                stdout, 1024 * MIB, "memory_limit_mib"),
            outputs=[budget_output],
        )

        # 4fb63c6: a single-port ring must also fit the same derived cap; it is
        # rejected at configuration time instead of starting and immediately
        # stopping. Accepted single-port rings report min(ring, cap).
        single_ring_too_big = write_config(
            workspace, "single-ring-too-big",
            single_toml(
                budget_output,
                "memory_limit_mib = 256\nring_buffer = \"128MB\"\n"))
        check_config(
            "single-ring-over-derived-budget", single_ring_too_big, 2,
            stderr_contains=["memory/engine-derived budget", "128.0 MiB",
                             "64.0 MiB"],
            outputs=[budget_output],
        )
        single_ring_override_too_small = write_config(
            workspace, "single-ring-override-too-small",
            single_toml(
                budget_output,
                "memory_limit_mib = 1024\nring_buffer = \"128MB\"\n"
                "ring_budget_mib = 64\n"))
        check_config(
            "single-ring-override-too-small",
            single_ring_override_too_small, 2,
            stderr_contains=["memory/engine-derived budget", "128.0 MiB",
                             "64.0 MiB"],
            outputs=[budget_output],
        )
        single_ring_fits = write_config(
            workspace, "single-ring-fits",
            single_toml(
                budget_output,
                "memory_limit_mib = 512\nring_buffer = \"128MB\"\n"))
        check_config(
            "single-ring-fits-derived-budget", single_ring_fits, 0,
            ok_assert=lambda stdout: assert_single_budget(
                stdout, 512 * MIB, "memory_limit_mib"),
            outputs=[budget_output],
        )

        # ---------------------------------------------------------------
        # D-072: multi-port ring budget is derived from the resolved memory
        # limit and the number of engine queues, then compared with the sum of
        # the per-port rings. It is rejected, never silently truncated.
        # ---------------------------------------------------------------
        default_multi_outputs = [
            os.path.join(workspace, "mem-default-multi-{}.pcapng".format(i))
            for i in range(2)
        ]
        default_multi = write_config(
            workspace, "memory-default-multi",
            multi_toml(
                [
                    port("nosuch{}".format(i), output)
                    for i, output in enumerate(default_multi_outputs)
                ],
                {"duration": 60, "reserve_size": "0", "stats_interval": 1},
            ),
        )
        check_config(
            "multi-memory-default", default_multi, 0,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 2, 2 * 64 * MIB,
                expected_memory_limit_bytes=default_memory,
                expected_engine_count=0,
                expected_ring_budget_bytes=2 * 64 * MIB),
            outputs=default_multi_outputs,
        )

        mem_1024 = 1024 * MIB
        no_engine_budget = expected_ring_budget_bytes(mem_1024, 0)
        two_engine_budget = expected_ring_budget_bytes(mem_1024, 2)
        three_engine_budget = expected_ring_budget_bytes(mem_1024, 3)
        check(no_engine_budget == 448 * MIB,
              "internal error: 1024 MiB without engines must yield 448 MiB")
        check(two_engine_budget == 368 * MIB,
              "internal error: 1024 MiB with two engines must yield 368 MiB")
        check(three_engine_budget == 328 * MIB,
              "internal error: 1024 MiB with three engines must yield 328 MiB")

        def derived_ports(count, prefix):
            outputs = [
                os.path.join(workspace, "{}-{}.pcapng".format(prefix, index))
                for index in range(count)
            ]
            ports = [
                port("nosuch{}".format(index), output, ring="128MB")
                for index, output in enumerate(outputs)
            ]
            return outputs, ports

        # No engines: 3 x 128 MiB (384) fits the 448 MiB derived budget.
        out_no_engine, ports_no_engine = derived_ports(3, "derived-no-engine")
        config_no_engine = write_config(
            workspace, "derived-no-engine",
            multi_toml(ports_no_engine,
                       dict(shared, memory_limit_mib=1024)),
        )
        check_config(
            "derived-budget-no-engines", config_no_engine, 0,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 3, 3 * 128 * MIB,
                expected_memory_limit_bytes=mem_1024,
                expected_engine_count=0,
                expected_ring_budget_bytes=3 * 128 * MIB),
            outputs=out_no_engine,
        )

        veth_all = "\n[veth]\nfilter = \"all\"\n"

        # Two default engines: the same 384 MiB no longer fits 368 MiB.
        out_two_engine, ports_two_engine = derived_ports(3, "derived-two-engine")
        config_two_engine = write_config(
            workspace, "derived-two-engine",
            multi_toml(ports_two_engine,
                       dict(shared, memory_limit_mib=1024)) + veth_all,
        )
        check_config(
            "derived-budget-two-engines-over", config_two_engine, 2,
            stderr_contains=["aggregate ring buffer", "368.0 MiB",
                             "memory/engine-derived"],
            outputs=out_two_engine,
        )

        # A 2 x 128 MiB layout still fits the 368 MiB two-engine budget.
        out_two_engine_ok, ports_two_engine_ok = derived_ports(
            2, "derived-two-engine-ok")
        config_two_engine_ok = write_config(
            workspace, "derived-two-engine-ok",
            multi_toml(ports_two_engine_ok,
                       dict(shared, memory_limit_mib=1024)) + veth_all,
        )
        check_config(
            "derived-budget-two-engines-ok", config_two_engine_ok, 0,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 2, 2 * 128 * MIB,
                expected_memory_limit_bytes=mem_1024,
                expected_engine_count=2,
                expected_ring_budget_bytes=2 * 128 * MIB),
            outputs=out_two_engine_ok,
        )

        # Three explicit engines reserve another 80 MiB: 328 MiB.
        out_three_engine, ports_three_engine = derived_ports(
            3, "derived-three-engine")
        three_engine_text = multi_toml(
            ports_three_engine, dict(shared, memory_limit_mib=1024))
        three_engine_text += veth_all
        for index in range(3):
            three_engine_text += (
                "\n[[veth.engine]]\nname = \"engine-{}\"\niface = "
                "\"nsmbit-engine-{}\"\n".format(index, index))
        config_three_engine = write_config(
            workspace, "derived-three-engine", three_engine_text)
        check_config(
            "derived-budget-three-engines-over", config_three_engine, 2,
            stderr_contains=["aggregate ring buffer", "328.0 MiB",
                             "memory/engine-derived"],
            outputs=out_three_engine,
        )

        # ring_budget_mib overrides the formula but is still bounded by the
        # memory limit. 3 x 64 MiB fits 192 MiB; 4 x 64 MiB does not.
        override_outputs_ok = [
            os.path.join(workspace, "override-ring-{}.pcapng".format(index))
            for index in range(3)
        ]
        override_ok = write_config(
            workspace, "ring-budget-override-ok",
            multi_toml(
                [
                    port("nosuch{}".format(index), output)
                    for index, output in enumerate(override_outputs_ok)
                ],
                dict(shared, memory_limit_mib=1024, ring_budget_mib=192),
            ),
        )
        check_config(
            "ring-budget-override-ok", override_ok, 0,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 3, 3 * 64 * MIB,
                expected_memory_limit_bytes=mem_1024,
                expected_engine_count=0,
                expected_ring_budget_bytes=192 * MIB),
            outputs=override_outputs_ok,
        )

        override_outputs_bad = [
            os.path.join(workspace, "override-ring-bad-{}.pcapng".format(index))
            for index in range(4)
        ]
        override_bad = write_config(
            workspace, "ring-budget-override-bad",
            multi_toml(
                [
                    port("nosuch{}".format(index), output)
                    for index, output in enumerate(override_outputs_bad)
                ],
                dict(shared, memory_limit_mib=1024, ring_budget_mib=192),
            ),
        )
        check_config(
            "ring-budget-override-exceeded", override_bad, 2,
            stderr_contains=["aggregate ring buffer", "192.0 MiB",
                             "memory/engine-derived"],
            outputs=override_outputs_bad,
        )

        # Without the override the same 4 x 64 MiB layout fits 448 MiB, which
        # proves the override is what rejected it above.
        no_override_outputs = [
            os.path.join(workspace, "no-override-{}.pcapng".format(index))
            for index in range(4)
        ]
        no_override = write_config(
            workspace, "ring-budget-no-override",
            multi_toml(
                [
                    port("nosuch{}".format(index), output)
                    for index, output in enumerate(no_override_outputs)
                ],
                dict(shared, memory_limit_mib=1024),
            ),
        )
        check_config(
            "ring-budget-no-override", no_override, 0,
            ok_assert=lambda stdout: assert_multi_ok(
                stdout, 4, 4 * 64 * MIB,
                expected_memory_limit_bytes=mem_1024,
                expected_engine_count=0,
                expected_ring_budget_bytes=4 * 64 * MIB),
            outputs=no_override_outputs,
        )

        # ---------------------------------------------------------------
        # Top-level single-port keys are ambiguous next to [[capture]].
        # ---------------------------------------------------------------
        ambiguous_output = os.path.join(workspace, "ambiguous.pcapng")
        for name, key, value, needle in [
            ("top-level-iface", "iface", "lo", "must be set per port"),
            ("top-level-output", "output",
             os.path.join(workspace, "top.pcapng"), "must be set per port"),
            ("top-level-filter", "filter", "proto=udp",
             "must be set per port"),
            ("top-level-stats", "stats", True, "must be set per port"),
            ("top-level-stats-path", "stats_path",
             os.path.join(workspace, "top.stats.jsonl"),
             "must be set per port"),
        ]:
            shared_ambiguous = dict(shared)
            shared_ambiguous[key] = value
            path = write_config(
                workspace, name,
                multi_toml(
                    [port("nosuch0", ambiguous_output)],
                    shared_ambiguous,
                ),
            )
            check_config(
                name, path, 2,
                stderr_contains=[needle],
                outputs=[ambiguous_output],
            )

        # ---------------------------------------------------------------
        # Command-line options that target a single stream cannot be combined
        # with a multi-port file.
        # ---------------------------------------------------------------
        cli_output = os.path.join(workspace, "cli-mix.pcapng")
        cli_config = write_config(
            workspace, "cli-mix",
            multi_toml([port("nosuch0", cli_output)], shared),
        )
        for name, extra, needle in [
            ("cli-iface", ["--iface", "lo"], "ambiguous"),
            ("cli-output", ["--output",
                            os.path.join(workspace, "cli.out.pcapng")],
             "ambiguous"),
            ("cli-filter", ["--filter", "proto=udp"],
             "cannot be combined"),
            ("cli-stats-json",
             ["--stats-json", os.path.join(workspace, "cli.stats.jsonl")],
             "cannot be combined"),
            ("cli-no-filter", ["--no-filter"], "cannot be combined"),
            ("cli-no-stats", ["--no-stats"], "cannot be combined"),
        ]:
            check_config(
                name, cli_config, 2, extra=extra,
                stderr_contains=[needle],
                outputs=[cli_output],
            )

        # ---------------------------------------------------------------
        # Malformed tables and an empty capture array.
        # ---------------------------------------------------------------
        malformed_output = os.path.join(workspace, "malformed.pcapng")
        missing_iface = write_config(
            workspace, "table-missing-iface",
            multi_toml([{"output": malformed_output}], shared),
        )
        check_config(
            "table-missing-iface", missing_iface, 2,
            stderr_contains=["invalid config file", "missing field"],
            outputs=[malformed_output],
        )
        missing_output = write_config(
            workspace, "table-missing-output",
            multi_toml([{"iface": "nosuch0"}], shared),
        )
        check_config(
            "table-missing-output", missing_output, 2,
            stderr_contains=["invalid config file", "missing field"],
        )
        unknown_key = write_config(
            workspace, "table-unknown-key",
            multi_toml(
                [{"iface": "nosuch0", "output": malformed_output,
                  "bogus": 1}],
                shared,
            ),
        )
        check_config(
            "table-unknown-key", unknown_key, 2,
            stderr_contains=["invalid config file", "unknown field"],
            outputs=[malformed_output],
        )
        empty = write_config(workspace, "empty-capture", "capture = []\n")
        check_config(
            "empty-capture-array", empty, 2,
            stderr_contains=["empty `capture` array"],
        )

        # ---------------------------------------------------------------
        # Per-port contradictory stats keys.
        # ---------------------------------------------------------------
        contradiction_output = os.path.join(workspace, "contradiction.pcapng")
        contradictory = [
            ("port-stats-true-no-path",
             port("nosuch0", contradiction_output, stats_enabled=True),
             ["no `stats_path`"]),
            ("port-stats-false-with-path",
             port("nosuch0", contradiction_output,
                  stats_switch=False,
                  stats_path=os.path.join(workspace, "c.stats.jsonl")),
             ["stats = false", "stats_path"]),
        ]
        for name, entry, needles in contradictory:
            path = write_config(
                workspace, name, multi_toml([entry], shared))
            check_config(
                name, path, 2, stderr_contains=needles,
                outputs=[contradiction_output],
            )

        missing_stats_parent = os.path.join(
            workspace, "no-such-stats-dir", "events.jsonl")
        path = write_config(
            workspace, "port-stats-parent-missing",
            multi_toml(
                [port("nosuch0", contradiction_output,
                      stats_path=missing_stats_parent)],
                shared,
            ),
        )
        check_config(
            "port-stats-parent-missing", path, 2,
            stderr_contains=["does not exist"],
            outputs=[contradiction_output],
        )

        # ---------------------------------------------------------------
        # P2 #5: stats_path symlink / directory / FIFO / non-writable file.
        # ---------------------------------------------------------------
        p2_output = os.path.join(workspace, "p2-output.pcapng")
        target = os.path.join(workspace, "p2-target.txt")
        write_text_private(target, "do-not-truncate\n")
        link = os.path.join(workspace, "p2-stats-link.jsonl")
        os.symlink(target, link)
        symlink_config = write_config(
            workspace, "p2-stats-symlink",
            single_toml(
                p2_output,
                "stats = true\nstats_path = {}\n".format(toml_string(link)),
            ),
        )
        check_config(
            "p2-stats-symlink", symlink_config, 2,
            stderr_contains=["symbolic link"],
            outputs=[p2_output],
        )
        check(os.path.islink(link),
              "--check-config replaced the stats symlink")
        check(open(target, "r", encoding="utf-8").read()
              == "do-not-truncate\n",
              "--check-config truncated the symlink target")

        stats_dir = os.path.join(workspace, "p2-stats-directory")
        os.makedirs(stats_dir, mode=0o700, exist_ok=True)
        directory_config = write_config(
            workspace, "p2-stats-directory",
            single_toml(
                p2_output,
                "stats = true\nstats_path = {}\n".format(
                    toml_string(stats_dir)),
            ),
        )
        check_config(
            "p2-stats-directory", directory_config, 2,
            stderr_contains=["is a directory"],
            outputs=[p2_output],
        )

        fifo = os.path.join(workspace, "p2-stats.fifo")
        os.mkfifo(fifo, 0o600)
        fifo_config = write_config(
            workspace, "p2-stats-fifo",
            single_toml(
                p2_output,
                "stats = true\nstats_path = {}\n".format(toml_string(fifo)),
            ),
        )
        check_config(
            "p2-stats-fifo", fifo_config, 2,
            stderr_contains=["not a regular file"],
            outputs=[p2_output],
        )

        readonly = os.path.join(workspace, "p2-stats-readonly.jsonl")
        write_text_private(readonly, "readonly-content\n")
        os.chmod(readonly, 0o400)
        try:
            readonly_config = write_config(
                workspace, "p2-stats-readonly",
                single_toml(
                    p2_output,
                    "stats = true\nstats_path = {}\n".format(
                        toml_string(readonly)),
                ),
            )
            check_config(
                "p2-stats-readonly", readonly_config, 2,
                stderr_contains=["not writable"],
                outputs=[p2_output],
            )
            check(open(readonly, "r", encoding="utf-8").read()
                  == "readonly-content\n",
                  "--check-config modified the non-writable stats file")
        finally:
            os.chmod(readonly, 0o600)

        # ---------------------------------------------------------------
        # P2 #7 (issue #7): a stats file created by a privileged capture
        # (root:root 0600) is rejected for the unprivileged runner user with
        # an ownership/current-uid explanation and a sudo hint; the same
        # check under sudo is config_ok. The fix must not relax a genuinely
        # unwritable parent directory either (case below). Neither run may
        # truncate or modify the existing stats file.
        # ---------------------------------------------------------------
        require_sudo()
        root_owned_stats = os.path.join(
            workspace, "p2-root-owned.stats.jsonl")
        root_owned_seed = os.path.join(workspace, "p2-root-owned.seed")
        write_text_private(root_owned_seed, "root-owned-stats-content\n")
        _run_checked(["sudo", "-n", "cp", root_owned_seed, root_owned_stats],
                     "create the root-owned stats file")
        _run_checked(["sudo", "-n", "chown", "root:root", root_owned_stats],
                     "chown the root-owned stats file")
        _run_checked(["sudo", "-n", "chmod", "0600", root_owned_stats],
                     "chmod the root-owned stats file")
        root_stat = os.stat(root_owned_stats)
        check(root_stat.st_uid == 0,
              "the stats file owner is uid {}, expected 0".format(
                  root_stat.st_uid))
        check((root_stat.st_mode & 0o777) == 0o600,
              "the stats file mode is {:o}, expected 600".format(
                  root_stat.st_mode & 0o777))
        check(os.geteuid() != root_stat.st_uid,
              "internal error: the check user is root, so the P2 #7 case "
              "cannot exercise the ownership mismatch")
        root_owned_output = os.path.join(workspace, "p2-root-owned.pcapng")
        root_owned_config = write_config(
            workspace, "p2-root-owned-stats",
            single_toml(
                root_owned_output,
                "stats = true\nstats_path = {}\n".format(
                    toml_string(root_owned_stats)),
            ),
        )
        check_config(
            "p2-stats-root-owned-unprivileged", root_owned_config, 2,
            stderr_contains=[
                "owner uid 0",
                "current uid",
                "same privileges",
                "sudo",
                root_owned_stats,
            ],
            outputs=[root_owned_output],
        )
        check_config(
            "p2-stats-root-owned-sudo", root_owned_config, 0,
            prefix=["sudo", "-n"],
            stdout_contains=[
                "config_ok",
                "stats_jsonl={}".format(root_owned_stats),
            ],
            outputs=[root_owned_output],
        )
        root_content = _run_checked(
            ["sudo", "-n", "cat", root_owned_stats],
            "read back the root-owned stats file",
        ).stdout
        check(root_content == "root-owned-stats-content\n",
              "--check-config modified the root-owned stats file: {!r}".format(
                  root_content))

        # A genuinely unwritable parent directory (runner user, mode 0500)
        # still exits 2: the ownership hint must not relax real failures.
        locked_parent = os.path.join(workspace, "p2-locked-parent")
        os.makedirs(locked_parent, mode=0o700, exist_ok=True)
        os.chmod(locked_parent, 0o500)
        try:
            locked_stats = os.path.join(locked_parent, "events.jsonl")
            locked_config = write_config(
                workspace, "p2-locked-parent",
                single_toml(
                    p2_output,
                    "stats = true\nstats_path = {}\n".format(
                        toml_string(locked_stats)),
                ),
            )
            check_config(
                "p2-stats-parent-not-writable", locked_config, 2,
                stderr_contains=["stats directory", "not writable"],
                outputs=[p2_output],
            )
        finally:
            os.chmod(locked_parent, 0o700)

        # Multi-port variant: a symlinked stats path on one port is rejected
        # before any port is started, and the other port's paths are untouched.
        multi_p2_out = [os.path.join(workspace, "p2-multi-0.pcapng"),
                        os.path.join(workspace, "p2-multi-1.pcapng")]
        multi_symlink = write_config(
            workspace, "p2-multi-symlink",
            multi_toml(
                [
                    port("nosuch0", multi_p2_out[0], stats_path=link),
                    port("nosuch1", multi_p2_out[1],
                         stats_path=os.path.join(workspace,
                                                 "p2-multi-1.stats.jsonl")),
                ],
                shared,
            ),
        )
        check_config(
            "p2-multi-stats-symlink", multi_symlink, 2,
            stderr_contains=["symbolic link"],
            outputs=multi_p2_out,
        )
        check(open(target, "r", encoding="utf-8").read()
              == "do-not-truncate\n",
              "multi-port --check-config truncated the symlink target")

        # ---------------------------------------------------------------
        # No case above may have left capture artefacts in the workspace.
        # ---------------------------------------------------------------
        unexpected = []
        for name in os.listdir(workspace):
            if name.endswith((".pcapng", ".meta.json", ".partial")):
                unexpected.append(name)
        check(not unexpected,
              "--check-config left capture artefacts: {}".format(unexpected))

        write_json_private(
            os.path.join(artifacts, "config-cli-results.json"),
            {
                "binary": BINARY,
                "cases": RESULTS,
                "failures": [
                    case["case"] for case in RESULTS
                    if case["status"] != "pass"
                ],
            },
        )
        failures = [case for case in RESULTS if case["status"] != "pass"]
        print("stage3 config summary: {} case(s), {} failure(s)".format(
            len(RESULTS), len(failures)))
        return 1 if failures else 0
    finally:
        shutil.rmtree(workspace, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
