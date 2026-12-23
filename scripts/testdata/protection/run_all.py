"""Fresh bounded complete investigation invocation; native never falls back."""
import argparse
import importlib
import json
import os
from pathlib import Path
import signal
import sys

from lab import Lab, ROOT

PHASES = ("valkey", "redis_module", "rspamd", "authority", "smtp", "reload", "overlap", "scanner",
          "olefy", "coverage", "gate", "srs_stage", "dns")


def deadline(*_):
    raise TimeoutError("complete protection phase exceeded 180 seconds")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--scratch", required=True)
    parser.add_argument("--native", action="store_true")
    args = parser.parse_args()
    scratch = Path(args.scratch).resolve()
    scratch.mkdir(parents=True, exist_ok=True)
    if any(scratch.iterdir()):
        raise RuntimeError("complete invocation requires an empty private scratch; never reset a ledger")
    images = {role: os.environ["NUNTIUS_" + role.upper() + "_IMAGE"] for role in ("postfix", "olefy", "unbound")}
    os.environ["PROTECTION_SCRATCH"] = str(scratch)
    os.environ["PYTHONDONTWRITEBYTECODE"] = "1"
    signal.signal(signal.SIGALRM, deadline)
    results = []
    for phase in PHASES:
        lab = Lab(scratch, images.copy(), native=args.native)
        lab.record("phase-start", phase=phase, native=args.native)
        signal.alarm(180)
        try:
            result = importlib.import_module(phase + "_lab").run(lab)
            lab.record("phase-result", phase=phase, result=result)
            results.append({"phase": phase, **result})
        finally:
            signal.alarm(0)
            lab.close()
        print(json.dumps(results[-1]), flush=True)
    lab = Lab(scratch, images, native=args.native)
    result = lab.command([sys.executable, str(ROOT / "test_srs.py")], timeout=60)
    assert "Ran 9 tests" in result.stderr and "OK" in result.stderr, result.stderr
    journal = lab.command([sys.executable, str(ROOT / "test_attempt_journal.py")], timeout=30)
    assert "Ran 1 test" in journal.stderr and "OK" in journal.stderr, journal.stderr
    harness = lab.command([sys.executable, str(ROOT / "test_lab.py")], timeout=30)
    assert "Ran 3 tests" in harness.stderr and "OK" in harness.stderr, harness.stderr
    readiness = lab.command([sys.executable, str(ROOT / "test_gate_readiness.py")], timeout=30)
    assert "Ran 4 tests" in readiness.stderr and "OK" in readiness.stderr, readiness.stderr
    relay = lab.command([sys.executable, str(ROOT / "test_tls_gate.py")], timeout=30)
    assert "Ran 3 tests" in relay.stderr and "OK" in relay.stderr, relay.stderr
    cpu = lab.command([sys.executable, str(ROOT / "test_cpu_observation.py")], timeout=30)
    assert "Ran 3 tests" in cpu.stderr and "OK" in cpu.stderr, cpu.stderr
    ledger = [json.loads(row) for row in (scratch / "messages.jsonl").read_text().splitlines()]
    summary = {"result": "PASS", "native": args.native, "phases": len(results), "srs_test_groups": 9,
               "journal_test_groups": 1, "cleanup_test_groups": 1, "startup_test_groups": 1, "cpu_test_groups": 3,
               "gate_readiness_test_groups": 4,
               "gate_relay_test_groups": 3,
               "messages": len(ledger), "fixture_bytes": lab.check_bounds(), "production_ready": False}
    lab.record("complete-invocation", **summary)
    print(json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
