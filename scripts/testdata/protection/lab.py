"""Bounded Docker fixture support. No build/pull, provider or host-network path."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import time
import uuid

from cpu_observation import interval, pair, snapshot

ROOT = Path(__file__).resolve().parent
LIMIT = 200 * 1024 * 1024
FREE = 5 * 1024 * 1024 * 1024
PINS = {
    "rspamd": "rspamd/rspamd:4.3.0@sha256:0d89891908f93ab1ce53c17fa90430130b48ad720216192ec44e646997c0a8e1",
    "valkey": "valkey/valkey:9.2.1-trixie@sha256:1b0f8bddc9e92cfb06880738844dcfab84133c7b6a4825f5379cfcd7b8d53c70",
    "clamav": "clamav/clamav-debian:1.4.7@sha256:72cf8d43f4479f38c30bc76010e6d2659ef627df23e578948169f3498f60ef29",
}
BUDGET = {"rspamd": 512, "proxy": 128, "gate": 32, "valkey": 256,
          "clamav": 2944, "clamav-missing": 2944, "freshclam": 128, "olefy": 256, "postfix": 128, "unbound": 128}


class Lab:
    def __init__(self, scratch, own_images, *, native=False):
        self.scratch = Path(scratch).resolve()
        self.scratch.mkdir(parents=True, exist_ok=True)
        self.own_images = own_images
        self.containers = []
        self.roles = {}
        self.native = native
        self.run_id = "mail-126-" + uuid.uuid4().hex[:10]
        self.check_bounds()

    def check_bounds(self):
        if shutil.disk_usage(self.scratch).free < FREE:
            raise RuntimeError("fixture requires at least 5 GiB free")
        # Compiler dependency caches are build tools, not fixture data. All
        # fixtures, sources, binaries, logs, journals and response copies count.
        size = 0
        for root in (self.scratch, ROOT):
            for directory, dirs, files in os.walk(root):
                dirs[:] = [d for d in dirs if d not in ("go-build", "__pycache__")]
                for name in files:
                    try:
                        size += (Path(directory) / name).stat().st_size
                    except FileNotFoundError:
                        # Removed between listing and stat (Valkey AOF rewrite).
                        continue
        ledger = self.scratch / "messages.jsonl"
        if ledger.exists():
            size += sum(json.loads(row)["copy_allowance"] for row in ledger.read_text().splitlines())
        if size > LIMIT:
            raise RuntimeError(f"fixture byte limit exceeded: {size}")
        return size

    def record(self, event, **fields):
        row = {"event": event, "run": self.run_id, **fields}
        with (self.scratch / "evidence.jsonl").open("a") as f:
            f.write(json.dumps(row, sort_keys=True) + "\n")
        self.check_bounds()

    def command(self, args, *, input=None, check=True, timeout=30):
        result = subprocess.run(args, input=input, text=True, capture_output=True, timeout=timeout)
        self.record("command", argv=args, exit=result.returncode,
                    stdout=result.stdout, stderr=result.stderr)
        if check and result.returncode:
            raise RuntimeError(f"command exit {result.returncode}: {args}: {result.stderr[-2000:]}")
        return result

    def message(self, name, content, *, scanner_input=False):
        ledger = self.scratch / "messages.jsonl"
        rows = ledger.read_text().splitlines() if ledger.exists() else []
        if len(rows) >= 100 or len(content) > (65537 if scanner_input else 65536):
            raise RuntimeError("synthetic message count/size bound")
        with ledger.open("a") as f:
            # Reserve before dispatch, including failed attempts and repeated
            # counterproofs. Conservative allowance for eight runtime copies.
            f.write(json.dumps({"run": self.run_id, "name": name, "bytes": len(content),
                                "copy_allowance": 8 * len(content)}) + "\n")
        self.record("message-reserved", count=len(rows) + 1, name=name, bytes=len(content))

    def image(self, role):
        reference = PINS.get(role, self.own_images.get(role))
        if not reference:
            raise RuntimeError("missing verified own image ID: " + role)
        if role not in PINS and (not reference.startswith("sha256:") or len(reference) != 71):
            raise RuntimeError("own fixture image must be a verified image ID")
        data = json.loads(self.command(["docker", "image", "inspect", reference]).stdout)[0]
        return data

    def start(self, role, argv, *, network=None, mounts=(), env=(), user=None, extra=()):
        image = self.image(role)
        name = self.run_id + "-" + role + "-" + str(len(self.containers))
        args = ["docker", "run", "-d", "--pull", "never", "--name", name,
                "--network", "container:" + network if network else "none", "--read-only",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--memory", str(BUDGET[role]) + "m", "--memory-swap", str(BUDGET[role]) + "m",
                "--cpus", "2", "--pids-limit", "64", "--user", user or image["Config"].get("User") or "999:999",
                "--tmpfs", "/tmp:rw,size=16m,mode=1777", "--tmpfs", "/run:rw,size=4m,mode=1777"]
        # Docker may encode an image without declared volumes as JSON null.
        for volume in image["Config"].get("Volumes") or {}:
            args += ["--tmpfs", volume + ":rw,size=16m,mode=1777"]
        if self.native and not any(m[1] == "/fixture" for m in mounts):
            mounts = [*mounts, (ROOT, "/fixture")]
        for mount in mounts:
            source, target = mount[:2]
            writable = len(mount) == 3 and mount[2] == "writable"
            source = Path(source).resolve()
            if writable and not source.is_relative_to(self.scratch):
                raise RuntimeError("writable fixture mount must be inside own scratch")
            args += ["--mount", f"type=bind,src={source},dst={target}" + ("" if writable else ",readonly")]
        for item in env:
            args += ["--env", item]
        if self.native:
            uid = (user or image["Config"].get("User") or "999:999").split(":")[0]
            if not uid.isdigit():
                raise RuntimeError("native attestation requires numeric image UID")
            argv = ["/bin/sh", "/fixture/native-start.sh", role, str(BUDGET[role] * 1024 * 1024), uid, *argv]
        args += list(extra) + ["--entrypoint", argv[0], image["Id"]] + list(argv[1:])
        self.containers.append(name)  # Cleanup even after partially failed create.
        self.roles[name] = role
        self.command(args)
        return name

    def execute(self, name, argv, *, input=None, check=True, timeout=30):
        return self.command(["docker", "exec", "-i", name] + list(argv), input=input, check=check, timeout=timeout)

    def wait(self, name, argv, *, marker, timeout=20):
        # Readiness probes themselves wait for a protocol reply. No sleeps and
        # no elapsed-time inference that an operation is still pending.
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            result = self.execute(name, argv, check=False, timeout=min(5, max(1, deadline - time.monotonic())))
            if result.returncode == 0 and marker in result.stdout:
                return result
        raise RuntimeError("bounded readiness deadline: " + name)

    def sample_native(self, name, phase):
        if not self.native:
            return
        role = self.roles[name]
        output = self.execute(name, ["sh", "-c", "cat /sys/fs/cgroup/memory.peak /sys/fs/cgroup/memory.events"]).stdout
        peak, *events = output.splitlines()
        counters = {parts[0]: int(parts[1]) for row in events
                    if len(parts := row.split()) == 2 and parts[0] in ("oom", "oom_kill")}
        assert counters == {"oom": 0, "oom_kill": 0}, counters
        assert 0 < int(peak) < BUDGET[role] * 1024 * 1024, (role, peak)
        self.record("native-phase-resource", role=role, phase=phase, peak=int(peak), events=counters)
        self.sample_cpu(name, phase)

    def cpu_snapshot(self, name):
        if not self.native:
            return None
        return snapshot(self.execute(name, ["sh", "/fixture/native-cpu.sh"]).stdout)

    def sample_cpu(self, name, phase, *, start=None, output=None):
        if not self.native:
            return
        if output is None:
            output = self.execute(name, ["sh", "-c",
                                  "cat /run/protection-cpu-start; sh /fixture/native-cpu.sh"]).stdout
        process_start, end = pair(output)
        self.record("native-cpu", role=self.roles[name], container=name, phase=phase,
                    scope="synthetic fixture cgroup including wrapper and probes",
                    **interval(process_start if start is None else start, end))

    def close(self):
        failures = []
        for name in reversed(self.containers):
            try:
                logs = self.command(["docker", "logs", "--tail", "300", name], check=False)
                inspection = self.command(["docker", "inspect", name], check=False)
                if self.native:
                    data = json.loads(inspection.stdout)[0]
                    role = self.roles[name]
                    expected = BUDGET[role] * 1024 * 1024
                    text = logs.stdout + logs.stderr
                    assert not data["State"]["OOMKilled"] and data["RestartCount"] == 0, data["State"]
                    if data["State"]["Running"]:
                        attestation = self.execute(name, ["cat", "/run/protection-native"]).stdout
                        assert "native_protection_attested role=" + role in attestation, name
                        output = self.execute(name, ["sh", "-c", "cat /sys/fs/cgroup/memory.peak /sys/fs/cgroup/memory.events"]).stdout
                        peak, *events = output.splitlines()
                        self.sample_cpu(name, "before-cleanup")
                    else:
                        wanted_exit = {"freshclam": 0, "clamav-missing": 1}.get(role)
                        assert wanted_exit is not None and data["State"]["ExitCode"] == wanted_exit, data["State"]
                        assert "native_protection_attested role=" + role in text, name
                        peak = next(line.split("=", 1)[1] for line in text.splitlines()
                                    if line.startswith("native_protection_updater_peak="))
                        events = text.splitlines()
                        self.sample_cpu(name, "process-exit", output=text)
                    counters = {parts[0]: int(parts[1]) for line in events
                                if len(parts := line.split()) == 2 and parts[0] in ("oom", "oom_kill", "oom_group_kill")}
                    assert counters.get("oom") == 0 and counters.get("oom_kill") == 0, counters
                    assert 0 < int(peak) < expected, (role, peak, expected)
                    self.record("native-resource", role=role, peak=int(peak), limit=expected, events=counters,
                                exit=data["State"]["ExitCode"], restarts=data["RestartCount"])
            except Exception as error:
                failures.append(name + ": " + str(error))
            finally:
                try:
                    removal = self.command(["docker", "rm", "-f", "-v", name], check=False)
                    if removal.returncode:
                        raise RuntimeError(f"exit {removal.returncode}: {removal.stderr[-2000:]}")
                except Exception as error:
                    failures.append(name + ": removal failed: " + str(error))
        self.containers.clear()
        self.record("ledger", host_fixture_bytes=self.check_bounds())
        if failures:
            raise RuntimeError("fixture cleanup/resource verification: " + "; ".join(failures))
