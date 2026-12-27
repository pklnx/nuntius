#!/usr/bin/python3
"""Offline synthetic source integrity tests; no native Dovecot or download."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import re
import tarfile
import tempfile
import unittest
import os
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("prepare", HERE / "prepare-source.py")
prepare = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prepare)


class Sources(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.dest = self.root / "out"
        self.dest.mkdir()
        self.archive = self.root / "source.tar.gz"
        self.manifest = self.root / "manifest.json"
        self.manifest.write_text(json.dumps([{"path": "doc/stamp-man", "bytes": 3,
            "sha256": hashlib.sha256(b"man").hexdigest()}]))

    def tar(self, members):
        with tarfile.open(self.archive, "w:gz") as archive:
            for name, data, kind in members:
                item = tarfile.TarInfo(name)
                item.mode = 0o7777
                item.type = kind
                item.size = len(data)
                if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                    item.linkname = "doc/stamp-man"
                archive.addfile(item, io.BytesIO(data))

    def apply(self):
        prepare.auxiliary(self.archive, self.manifest, self.dest)

    def test_selected_bytes_and_normalized_modes_only(self):
        self.tar([("dovecot-2.4.5/doc/stamp-man", b"man", tarfile.REGTYPE),
                  ("dovecot-2.4.5/configure", b"never copy me", tarfile.REGTYPE)])
        self.apply()
        self.assertEqual((self.dest / "doc/stamp-man").read_bytes(), b"man")
        self.assertEqual((self.dest / "doc/stamp-man").stat().st_mode & 0o7777, 0o644)
        self.assertEqual((self.dest / "doc").stat().st_mode & 0o7777, 0o755)
        self.assertFalse((self.dest / "configure").exists())

    def test_archive_rejects_unselected_unsafe_objects_before_writing(self):
        for name, kind in [("/absolute", tarfile.REGTYPE),
                           ("dovecot-2.4.5/../outside", tarfile.REGTYPE),
                           ("dovecot-2.4.5/doc//bad", tarfile.REGTYPE),
                           ("dovecot-2.4.5/link", tarfile.SYMTYPE),
                           ("dovecot-2.4.5/link", tarfile.LNKTYPE),
                           ("dovecot-2.4.5/fifo", tarfile.FIFOTYPE)]:
            with self.subTest(name=name, kind=kind):
                self.tar([("dovecot-2.4.5/doc/stamp-man", b"man", tarfile.REGTYPE),
                          (name, b"", kind)])
                with self.assertRaises(ValueError): self.apply()
                self.assertEqual(list(self.dest.iterdir()), [])

    def test_duplicate_missing_changed_size_and_digest(self):
        row = ("dovecot-2.4.5/doc/stamp-man", b"man", tarfile.REGTYPE)
        for members in [[row, row], [], [(row[0], b"wrong", row[2])],
                        [(row[0], b"bad", row[2])]]:
            with self.subTest(members=members):
                self.tar(members)
                with self.assertRaises(ValueError): self.apply()
                self.assertEqual(list(self.dest.iterdir()), [])

    def test_git_collision_refused(self):
        (self.dest / "doc").mkdir()
        (self.dest / "doc/stamp-man").write_bytes(b"Git bytes")
        self.tar([("dovecot-2.4.5/doc/stamp-man", b"man", tarfile.REGTYPE)])
        with self.assertRaisesRegex(ValueError, "collision"): self.apply()
        self.assertEqual((self.dest / "doc/stamp-man").read_bytes(), b"Git bytes")

    def test_patch_exactness_series_and_drift(self):
        patches = self.root / "patches"
        patches.mkdir()
        (patches / "series").write_text("0001-test.patch\n")
        (patches / "paths").write_text("src/file\n")
        (patches / "0001-test.patch").write_text(
            "--- a/src/file\n+++ b/src/file\n@@ -1 +1 @@\n-old\n+new\n")
        (self.dest / "src").mkdir()
        (self.dest / "src/file").write_text("old\n")
        evidence = prepare.patches(patches, self.dest)
        self.assertEqual((self.dest / "src/file").read_text(), "new\n")
        self.assertIn("0001-test.patch", evidence)
        with self.assertRaisesRegex(ValueError, "drift"):
            prepare.patches(patches, self.dest)
        (self.dest / "src/file").write_text("extra\nold\n")
        with self.assertRaisesRegex(ValueError, "drift"):
            prepare.patches(patches, self.dest)
        (patches / "paths").write_text("src/other\n")
        with self.assertRaisesRegex(ValueError, "undeclared patch path"):
            prepare.patches(patches, self.dest)
        (patches / "hidden.patch").write_text("undeclared")
        with self.assertRaisesRegex(ValueError, "undeclared"):
            prepare.patches(patches, self.dest)

    def test_source_listing_checks_modes_and_symlinks(self):
        f = self.dest / "file"
        f.write_bytes(b"payload")
        f.chmod(0o644)
        self.assertIn("f 644 " + hashlib.sha256(b"payload").hexdigest(), prepare.listing(self.dest))
        f.chmod(0o666)
        with self.assertRaisesRegex(ValueError, "mode"): prepare.listing(self.dest)
        f.unlink()
        f.symlink_to("/outside")
        with self.assertRaisesRegex(ValueError, "object"): prepare.listing(self.dest)

    def test_closed_auxiliary_manifest(self):
        rows = json.loads((HERE / "auxiliary.json").read_text())
        names = [r["path"] for r in rows]
        self.assertEqual(len(names), len(set(names)))
        ucd = {"CaseFolding", "CompositionExclusions", "DerivedBidiClass",
               "DerivedCoreProperties", "DerivedJoiningType", "DerivedNormalizationProps",
               "emoji-data", "GraphemeBreakProperty", "GraphemeBreakTest", "NormalizationTest",
               "PropertyValueAliases", "PropList", "Scripts", "SpecialCasing", "UnicodeData",
               "WordBreakProperty", "IdnaMappingTable", "IdnaTestV2"}
        self.assertEqual({p for p in names if p.startswith("src/")},
                         {"src/lib/ucd/" + n + ".txt" for n in ucd})
        for row in rows:
            self.assertRegex(row["path"], r"^(src/lib/ucd/[^/]+\.txt|doc/man/[^/]+\.[17]|doc/stamp-man|dovecot-version\.h)$")
            self.assertRegex(row["sha256"], r"^[0-9a-f]{64}$")
            self.assertGreaterEqual(row["bytes"], 0)
        self.assertEqual(next(r["bytes"] for r in rows if r["path"] == "doc/stamp-man"), 0)

    def test_pigeonhole_and_the_junk_script(self):
        # The manifest names the commit that the Dockerfile downloads, and the
        # core has the same release (docs/development/dovecot-source.md).
        docker = (HERE / "Dockerfile").read_text()
        for name in ("core", "json", "pigeonhole"):
            manifest = (HERE / (name + "-source.sha256")).read_text()
            commit = re.search(r"^# commit ([0-9a-f]{40})$", manifest, re.MULTILINE).group(1)
            self.assertEqual(docker.count("/tarball/" + commit + " "), 1, name)
            self.assertRegex(manifest, r"(?m)^listing [0-9a-f]{64} [0-9]+$")
        self.assertIn("(742bb89)", (HERE / "build-pigeonhole.sh").read_text())
        # Nothing that serves scripts, runs programs or works on a mailbox.
        files = (HERE / "pigeonhole-files.txt").read_text().splitlines()
        self.assertEqual(files, sorted(files))
        self.assertEqual([f for f in files if "/lib/" not in f], ["/usr/bin/sievec"])
        self.assertEqual([f for f in files if f.endswith("_plugin.so")], ["/usr/lib/dovecot/lib90_sieve_plugin.so"])
        # The script does one thing, with the mark that Postfix removes.
        code = re.sub(r"(?m)^#.*\n", "", (HERE / "junk.sieve").read_text())
        self.assertEqual(code, 'require "fileinto";\nif header :is "X-Nuntius-Junk" "yes" {\n  fileinto "Junk";\n}\n')
        master = (HERE.parents[1] / "deploy/edge/postfix/master.cf").read_text()
        self.assertIn("/^X-Nuntius-Junk[[:space:]]*:/ IGNORE", master)

    def test_health_requires_two_protocol_banners_and_fixed_ipv4(self):
        # This fake is an offline protocol-result fixture, never a real socket.
        fake = self.root / "nc"
        fake.write_text('#!/bin/sh\ncase "$6" in\n143) printf "%s\\n" "$IMAP" ;;\n24) printf "%s\\n" "$LMTP" ;;\n*) exit 2 ;;\nesac\n')
        fake.chmod(0o755)
        env = dict(os.environ, PATH=str(self.root), IMAP="* OK fixture\\r\\na OK Logout completed.", LMTP="220 fixture")
        def check(addr, expected, **banners):
            invocation = dict(env, NUNTIUS_HEALTH_ADDR=addr, **banners)
            result = subprocess.run(["/bin/sh", str(HERE / "nuntius-health")], env=invocation,
                                    capture_output=True)
            self.assertEqual(result.returncode == 0, expected, (addr, result.stderr))
        check("127.0.0.1", True)
        check("192.0.2.10", True)
        check("127.0.0.1", False, IMAP="not IMAP")
        check("127.0.0.1", False, IMAP="* OK Waiting for authentication process to respond..")
        check("127.0.0.1", False, IMAP="* OK fixture")
        check("127.0.0.1", False, LMTP="not LMTP")
        for addr in ("", "0.0.0.0", "0.1.2.3", "::1", "localhost", "127.0.0.1;id",
                     "256.0.0.1", "127.0.0.01", "127.0..1", "127.0.0.1.", "-l"):
            check(addr, False)

    def test_build_options_matches_pinned_master_output(self):
        # core 0cbb641 src/master/main.c:print_build_options does not list Lua.
        # Lua support is checked by the actual provider initialization later.
        script = (HERE.parents[1] / "scripts/image-test.sh").read_text()
        start = script.index("\t[[ $out", script.index("\ndovecot)\n"))
        end = script.index('\tstart "$prefix-foundation"', start)
        checks = script[start:end]
        output = ("Build options: ioloop=epoll notify=inotify openssl io_block_size=8192\n"
                  "SQL drivers:\nPassdb: passwd passwd-file\n"
                  "Userdb: passwd prefetch passwd-file static\n")
        def check(value):
            return subprocess.run(
                ["/bin/bash", "-eu", "-c",
                 'fail() { echo "$*" >&2; exit 1; }; out=$1\n' + checks,
                 "build-options", value], capture_output=True, timeout=5)
        result = check(output)
        self.assertEqual(result.returncode, 0, result.stderr)
        for required in ("ioloop=epoll", "notify=inotify", "openssl"):
            with self.subTest(missing=required):
                result = check(output.replace(required, ""))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b"required Dovecot build options absent", result.stderr)

    def test_provider_auth_requires_permanent_refusal(self):
        script = (HERE.parents[1] / "scripts/image-test.sh").read_text()
        start = script.index('\trc=0\n\tdocker exec "$prefix-foundation" doveadm auth test')
        end = script.index('\tlogs=$(logs_of "$prefix-foundation")', start)
        # Shell function substitutes only the command exit; no Docker runs.
        # Preserve every argument to the actual command under test.
        check = ('fail() { echo "$*" >&2; exit 1; }; '
                 'docker() { return "$fixture_exit"; }; '
                 'prefix=fixture; fixture_exit=$1\n') + script[start:end]
        for code in (77, 0, 75, 1, 126, 137):
            with self.subTest(command_exit=code):
                result = subprocess.run(["/bin/bash", "-eu", "-c", check,
                                         "auth-exit", str(code)],
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, code == 77, result.stderr)


if __name__ == "__main__":
    unittest.main()
