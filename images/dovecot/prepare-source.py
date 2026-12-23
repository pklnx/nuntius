#!/usr/bin/python3
"""Apply the closed release-data manifest and exact reviewed build patch series.

The core/JSON Git trees are verified separately by common/check-source. No
extractall: validate the entire auxiliary archive before writing selected files.
"""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import tarfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def auxiliary(archive, manifest, destination):
    rows = json.loads(Path(manifest).read_text())
    expected = {row["path"]: row for row in rows}
    if len(expected) != len(rows) or not rows:
        raise ValueError("duplicate or empty auxiliary manifest")
    for row in rows:
        if (not re.fullmatch(r"(?:src/lib/ucd/[^/]+\.txt|doc/man/[^/]+\.[17]|doc/stamp-man|dovecot-version\.h)", row["path"])
                or not re.fullmatch(r"[0-9a-f]{64}", row["sha256"])
                or type(row["bytes"]) is not int or not 0 <= row["bytes"] <= 16 * 1024 * 1024):
            raise ValueError("invalid auxiliary manifest row")
    selected = {}
    seen = set()
    with tarfile.open(archive, "r:gz") as source:
        for member in source:
            name = member.name.rstrip("/")
            parts = PurePosixPath(name).parts
            if (not parts or parts[0] != "dovecot-2.4.5" or
                    any(p in (".", "..", "") for p in name.split("/")) or
                    "\\" in name or "\n" in name or "\r" in name or
                    name in seen or not (member.isfile() or member.isdir())):
                raise ValueError("unsupported or duplicate auxiliary member")
            seen.add(name)
            relative = "/".join(parts[1:])
            if relative not in expected:
                continue
            row = expected[relative]
            if not member.isfile() or member.size != row["bytes"]:
                raise ValueError("auxiliary member type/size mismatch")
            data = source.extractfile(member).read()
            if digest(data) != row["sha256"]:
                raise ValueError("auxiliary member digest mismatch")
            selected[relative] = data
    if selected.keys() != expected.keys():
        raise ValueError("missing auxiliary member")
    target = Path(destination)
    for name, data in selected.items():
        path = target / name
        if path.exists() and path.read_bytes() != data:
            raise ValueError("auxiliary collision with Git tree: " + name)
    for name, data in selected.items():
        path = target / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        for parent in path.parents:
            if parent == target:
                break
            parent.chmod(0o755)
        path.write_bytes(data)
        path.chmod(0o644)


def patches(directory, destination):
    directory = Path(directory)
    names = (directory / "series").read_text().splitlines()
    if not names or len(set(names)) != len(names):
        raise ValueError("empty/duplicate patch series")
    if any(not re.fullmatch(r"[0-9]{4}-[a-z0-9-]+\.patch", n) for n in names):
        raise ValueError("unsupported patch name")
    if set(p.name for p in directory.iterdir()) != set(names + ["series", "paths"]):
        raise ValueError("undeclared patch file")
    allowed = (directory / "paths").read_text().splitlines()
    if not allowed or len(set(allowed)) != len(allowed) or any(
            not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_.-]+)+", p)
            or any(part in (".", "..") for part in p.split("/")) for p in allowed):
        raise ValueError("invalid patch path allowlist")
    touched = set()
    lines = []
    for name in names:
        patch = directory / name
        data = patch.read_bytes()
        old = re.findall(r"^--- a/([^\n]+)$", data.decode(), re.MULTILINE)
        new = re.findall(r"^\+\+\+ b/([^\n]+)$", data.decode(), re.MULTILINE)
        if not old or old != new or any(p not in allowed for p in old):
            raise ValueError("undeclared patch path")
        touched.update(old)
        # GNU patch's exact line placement is required in addition to zero fuzz.
        result = subprocess.run(["patch", "--batch", "--forward", "--fuzz=0",
                                 "-p1", "--dry-run", "-i", str(patch.resolve())],
                                cwd=destination, capture_output=True, text=True)
        if result.returncode or "offset" in result.stdout or "offset" in result.stderr:
            raise ValueError("patch drift: " + name)
        subprocess.run(["patch", "--batch", "--forward", "--fuzz=0", "-p1",
                        "-i", str(patch.resolve())], cwd=destination, check=True)
        lines.append(digest(data) + "  " + name + "\n")
    if touched != set(allowed):
        raise ValueError("patch path inventory mismatch")
    return "".join(lines)


def listing(directory):
    entries = []
    for path in sorted(Path(directory).rglob("*")):
        rel = path.relative_to(directory).as_posix()
        if path.is_symlink() or not (path.is_file() or path.is_dir()):
            raise ValueError("unexpected source object")
        mode = path.stat().st_mode & 0o7777
        if mode not in (0o644, 0o755):
            raise ValueError("unexpected source mode")
        entries.append(f"{'d' if path.is_dir() else 'f'} {mode:o} " +
                       ("-" if path.is_dir() else digest(path.read_bytes())) +
                       " " + rel + "\n")
    return "".join(entries)


def main():
    archive, manifest, patchdir, destination, evidence = sys.argv[1:]
    os.umask(0o022)
    auxiliary(archive, manifest, destination)
    series = patches(patchdir, destination)
    output = Path(evidence)
    output.mkdir(parents=True, exist_ok=True)
    (output / "patches.sha256").write_text(series)
    (output / "source.sha256").write_text(listing(destination))
    (output / "identity.txt").write_text(
        "upstream=0cbb641e3e88d1616c2e8c1ff109c67c0985ddc6\n"
        "abi=2.4.ABIv5-nuntius-foundation-v1\n"
        "lifetime-capability=none\npatch-series-sha256=" + digest(series.encode()) + "\n")


if __name__ == "__main__":
    main()
