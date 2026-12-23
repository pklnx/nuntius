"""Actual clamd/freshclam with bounded unsigned synthetic custom signatures."""
import argparse
import json
import time

from lab import Lab, ROOT


def run(lab):
    data = lab.scratch / (lab.run_id + "-signatures")
    data.mkdir(mode=0o777)
    data.chmod(0o777)
    signature = data / "initial.ndb"
    signature.write_text("Nuntius.Fixture.Initial:0:*:496e697469616c2073796e746865746963207369676e6174757265\n")
    signature.chmod(0o644)
    intake = lab.start("olefy", ["python3", "/fixture/intake.py"], mounts=[(ROOT, "/fixture")])
    scanner = lab.start("clamav", ["clamd", "--config-file=/fixture/clamd.conf"], network=intake,
                        user="1000:1000", mounts=[(ROOT, "/fixture"), (data, "/db")])
    probe = ["python3", "/fixture/scan_client.py"]
    lab.wait(intake, probe + ["ping"], marker="PONG")

    def scan(mode):
        bodies = {"clean": b"Bounded innocent fixture", "updated": b"Nuntius synthetic update marker",
                  "empty": b"", "oversize": b"X" * 65537}
        lab.message("clamd-" + mode, bodies[mode], scanner_input=True)
        return json.loads(lab.execute(intake, probe + [mode]).stdout)["response"]

    assert scan("clean") == "stream: OK"
    assert scan("updated") == "stream: OK", "updated marker must be clean before freshclam reload"
    # A scanner's empty-content OK proves no required-message coverage.
    assert scan("empty") == "stream: OK"
    assert "size limit exceeded" in scan("oversize")
    lab.record("assertion", case="clamd-clean-empty-and-stream-limit", result="PASS")

    # Same pinned image, separately constrained updater. --update-db=custom
    # and --no-dns are validated against pinned freshclam source.
    lab.own_images["freshclam"] = lab.image("clamav")["Id"]
    updater = lab.start("freshclam", ["freshclam", "--config-file=/fixture/freshclam.conf",
                                     "--update-db=custom", "--no-dns", "--stdout"],
                        network=intake, user="1000:1000", mounts=[(ROOT, "/fixture"), (data, "/db", "writable")])
    result = lab.command(["docker", "wait", updater], timeout=20).stdout.strip()
    assert result == "0", result
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        answer = scan("updated")
        if "Nuntius.Fixture.Updated.UNOFFICIAL FOUND" in answer:
            break
    else:
        raise AssertionError("NotifyClamd did not activate new custom signature: " + answer)
    logs = lab.command(["docker", "logs", updater]).stdout
    assert "Clamd successfully notified" in logs, logs
    lab.record("assertion", case="freshclam-local-redirect-notifyclamd-reload", result="PASS", response=answer)
    state = json.loads(json.loads(lab.execute(intake, ["python3", "/fixture/client.py", "state"]).stdout)["body"])
    paths = [e["path"] for e in state["events"] if e["event"] == "update-request"]
    assert "/redirect.ndb" in paths and "/fixture.ndb" in paths, paths
    lab.record("update-endpoints", paths=paths, official_provider_contact=False)
    # Only this run's signature directory; container-side deletion keeps its
    # rootless UID ownership irrelevant to later agents.
    lab.execute(scanner, ["cat", "/tmp/clamd.log"])
    return {"result": "PASS", "scope": "synthetic custom signatures; official CVD authenticity not substituted"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--scratch", required=True)
    parser.add_argument("--olefy-image", required=True)
    args = parser.parse_args()
    lab = Lab(args.scratch, {"olefy": args.olefy_image})
    try:
        print(json.dumps(run(lab)))
    finally:
        lab.close()
