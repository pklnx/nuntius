"""Actual clamd/olefy + milter, with explicitly synthetic coverage coordinator."""
import argparse
import json

from coverage_client import message
from lab import Lab, ROOT


def run(lab, selected=None):
    directory = lab.scratch / (lab.run_id + "-coverage-db")
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)
    signature = directory / "fixture.ndb"
    signature.write_text("Nuntius.Fixture.Coverage:0:*:496e697469616c2073796e746865746963207369676e6174757265\n")
    signature.chmod(0o644)
    anchor = lab.start("olefy", ["python3", "/fixture/coverage_server.py"], mounts=[(ROOT, "/fixture")])
    scanner = lab.start("clamav", ["clamd", "--config-file=/fixture/clamd.conf"], network=anchor,
                       user="1000:1000", mounts=[(ROOT, "/fixture"), (directory, "/db")])
    office = lab.start("olefy", ["python3", "/usr/local/bin/olefy.py"], network=anchor, mounts=[(ROOT, "/fixture")])
    worker = lab.start("rspamd", ["rspamd", "-f", "-c", "/fixture/rspamd.conf"],
                       network=anchor, mounts=[(ROOT, "/fixture")])
    lab.wait(anchor, ["python3", "/fixture/scan_client.py", "ping"], marker="PONG")
    lab.wait(anchor, ["python3", "/fixture/olefy_client.py", "ping"], marker="PONG")
    lab.wait(anchor, ["python3", "/fixture/client.py", "ping"], marker="pong")
    # Use the actual image, same config and an empty signature directory. It
    # must exit before opening its listener; this is not a ready=clean alias.
    empty = lab.scratch / (lab.run_id + "-empty-db")
    empty.mkdir(mode=0o755)
    empty.chmod(0o755)
    lab.own_images["clamav-missing"] = lab.image("clamav")["Id"]
    missing = lab.start("clamav-missing", ["clamd", "--config-file=/fixture/clamd.conf"],
                        user="1000:1000", mounts=[(ROOT, "/fixture"), (empty, "/db")])
    exit_code = lab.command(["docker", "wait", missing], timeout=10).stdout.strip()
    failure = lab.command(["docker", "logs", missing])
    assert exit_code == "1" and "No supported database files" in failure.stderr, failure
    lab.record("assertion", case="actual-clamd-missing-signatures-not-ready", result="PASS")
    cases = selected or ["clean", "no-clamd", "no-signatures", "no-office", "timeout", "malformed",
                          "size", "expansion", "empty", "not-selected", "skipped"]
    for suffix in cases:
        case = "coverage-" + suffix
        lab.message(case, message(case))
        result = json.loads(lab.execute(anchor, ["python3", "/fixture/coverage_client.py", case], timeout=10).stdout)
        assert result["terminal"] == ("a" if suffix == "clean" else "y"), result
        lab.record("assertion", case=case, result="PASS", wire=result)
    logs = lab.command(["docker", "logs", anchor]).stdout
    receipts = [json.loads(row) for row in logs.splitlines() if row.startswith("{")]
    for receipt in receipts:
        if receipt["complete"]:
            assert len(receipt["coverage"]) == 3, receipt
            assert receipt["coverage"][-1]["office"] == "clean", receipt
    lab.record("required-coverage", receipts=receipts,
               scope="fixture contract; stock modules have no equivalent complete-coverage receipt")
    return {"result": "PASS", "cases": cases, "production_coverage": False}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scratch", required=True)
    parser.add_argument("--olefy-image", required=True)
    parser.add_argument("--cases", nargs="+")
    args = parser.parse_args()
    lab = Lab(args.scratch, {"olefy": args.olefy_image})
    try:
        print(json.dumps(run(lab, args.cases)))
    finally:
        lab.close()
