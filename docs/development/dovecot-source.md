# Dovecot source foundation (#156)

`nuntius-dovecot` is the sixth checked own image and, since pklnx/nuntius#38
(part 2 of pklnx/nuntius#2), the only Dovecot: `edge-dovecot`, `store-dovecot`
and the one-shot `edge-addresses` run it in Compose, and the password
interoperability, the edge Dovecot matrix and soak and the Postfix SASL
checks run against it, each by the image ID that `check-image-pins
-verify-built` put out in the same job. `check-image-pins` refuses any other
Dovecot image in Compose (rule 4), and the release bundle pins all six own
images by digest and refuses a bundle whose three Dovecot consumers do not
run that release's `nuntius-dovecot`.

What changed with the switch from the vendor `dovecot/dovecot:2.4.5` (same
core commit `0cbb641`):

- the image ships no `dovecot.conf`: the roles mount theirs, and a bare
  `doveadm` runs with `-O` (built-in defaults), as the password
  interoperability test does;
- no file capabilities and, since pklnx/nuntius#49, no setuid or setgid file
  (the build strips the 11 the base image has; `check-install` refuses
  one). Store Dovecot gets no capability and nothing chroots there (C13);
  on the edge, C13 ends: a root master with CHOWN KILL SETGID SETUID
  SYS_CHROOT chroots the login processes ([edge
  service](edge-service.md#privileges));
- no Lua module path: `deploy/edge/dovecot/nuntius.lua` loads rxi/json.lua and
  the adapter below from their fixed image paths, as the provider fixture
  does;
- uid and gid 61143 (`vmail`, `internal/vmail`; 1000 before 0.2.0) with
  `VOLUME /srv/vmail` and `/var/lib/dovecot` owned by it. A volume of a test
  version with 1000 is refused at the start ([the
  agent](../operations/agent.md#volumes-that-belong-to-1000));
  pklnx/nuntius#49 adds the user `dovenull` (2527) and the groups
  `nuntius-edge-auth` (2526) and `nuntius-dovecot-api` (2528), and
  `/run/dovecot` is 61143:61143 0755 (with 0700 a root master would repair
  it at start);
- store Dovecot runs every process as uid 61143 (a rootless master cannot
  give login processes another uid, drop a group for them or chroot them);
  edge Dovecot separates them with a root master and the start check
  `nuntius-dovecot-start edge` (pklnx/nuntius#49); the same script starts the
  store and makes the start token of both (pklnx/nuntius#44). What that rests on in
  2.4.5, measured: anvil kicks a proxied session over the login process's
  own anvil connection (`anvil-connect-limit`, kick type A; not the
  `srv.*-login/<pid>` admin socket) only with `client_limit > 1` and
  `mail_max_userip_connections > 0`, otherwise it signals the pid; a
  login process gets its anvil connection before it drops privileges, and
  anvil takes the pid in a `CONNECT` on that shared pipe without checking
  it, so a login process can name any pid; and when the signal fails
  (anvil as vmail) anvil panics (upstream defect, avoided by the
  high-performance login mode). The residual is accepted risk N18 ([edge
  service](edge-service.md#privileges)).

The approved recipe, JSON correction and ownership clarification (#137,
comments 7016644294, 7017120646 and 7017289569) bind the source choices.
The limited #156 readiness grant (comment 7018570697)
does not grant #157–159 readiness or native acceptance.

## Inputs and reconstruction

| Component | Exact input | Archive SHA256 |
| --- | --- | --- |
| Dovecot core 2.4.5 | `dovecot/core` commit `0cbb641e3e88d1616c2e8c1ff109c67c0985ddc6`, GitHub API commit tarball | `86b505af09f05134213165016e11fabb169da8ab290460a90bc475dcfc19b3d6` |
| Pigeonhole 2.4.5 | `dovecot/pigeonhole` commit `742bb8923b5aab398f8d962e827fcde7ad4a3f73`, GitHub API commit tarball | `b1b3e0d4fb61d62c43fc3dfdd4f3acdf96380540c361bbadb1753fd971753855` |
| Released auxiliary data | `https://dovecot.org/releases/2.4/dovecot-2.4.5.tar.gz` | `868c2686a61b5f8e00a3e4721789b1ab46e6528fd773a5fbed07a6ecba7731e6` |
| rxi/json.lua 0.1.2 | `rxi/json.lua` commit `d1e3b0f5d0f3d3493c7dadd0bb54135507fcebd7`, GitHub API commit tarball | `6c8d8163d0410fe1ad4a167730cacb5b8f02766543dbfd5ce9316dccf220247d` |

The literal URLs and checksums are in `images/dovecot/Dockerfile`. Core Git tree
`fb31d503c08b06a12f5cda2badb19d965ff76d4f` has 2647 listing entries; JSON tree
`a836c656b5dcd1114ef09ae92a960406f4e8fae7` has 12, Pigeonhole's tree 1112. Their manifests were generated
independently from exact Git objects using the documented invocation:

```sh
bash scripts/source-listing.sh /path/to/core.git 0cbb641e3e88d1616c2e8c1ff109c67c0985ddc6
bash scripts/source-listing.sh /path/to/json.git d1e3b0f5d0f3d3493c7dadd0bb54135507fcebd7
bash scripts/source-listing.sh /path/to/pigeonhole.git 742bb8923b5aab398f8d962e827fcde7ad4a3f73
```

`common/check-source` verifies every extracted byte, path, directory and Git
mode. The separate `auxiliary.json` enumerates 73 released assets: exactly the
18 Unicode17/IDNA inputs, 53 manual pages, the empty manual stamp and version
header. It is a release-asset manifest, not a Git manifest. `prepare-source.py`
validates the entire auxiliary archive's names and object types, then copies
only those assets; missing, duplicate, changed, unsafe or conflicting entries
fail before writes. Release configure scripts, Makefiles and generated C files
are never copied over the Git tree.

The reviewed patch series removes mutable Unicode/manual download recipes and
sets the distinct **`2.4.ABIv5-nuntius-foundation-v1`** ABI. Zero fuzz and zero
offset are required. Its patch digests and resulting source listing are recorded
before bootstrap. This ABI intentionally has **no lifetime capability**. #157
owns the different final `2.4.ABIv5-nuntius-lifetime-v1` ABI, inherited descriptors,
ledger, DRAIN and complete final role profiles; A's image must not masquerade as
that output. No upstream version, config/storage version or protocol is changed.

Build only through `make images` (the checked local build route) or the checked
CI bake step. Non-download steps have `--network=none`. Autoreconf and the exact
`configure.args` use Lua5.4, OpenSSL3, sodium, zlib/LZ4/ZSTD, cap, ICU and PCRE2;
the pinned Git Unicode generator processes the released data. `WGET`/`RPCGEN`
are `/bin/false`. No networked bootstrap or automatic feature fallback is
allowed. The selected Debian packages use unchanged `nuntius-apt-install`;
versions are recorded, not independently pinned. This is not a claim of
time-independent byte-for-byte reproducibility of Debian resolution.

Two build jobs compile the complete coherent executable/library/module graph.
Source-pinned compression, crypto/encrypted-stream and TLS unit checks run
offline during the build. The final stage contains the same-build programs and
modules, no vendor overlay, compiler, active sample config or loader injection.
Development headers, archives, libtool and pkg-config material are excluded.
Debug symbols are retained in their corresponding binaries; no untracked debug
artifact is needed. The installed byte inventory, configure output/header,
hardening evidence, patch/source manifests and separate build-package inventory
are under `/usr/share/doc/nuntius-dovecot/build`. Runtime package provenance stays
in `/usr/share/nuntius/packages.txt`. The install check resolves every installed
ELF and requires every selected program/module; dlopen/plugin initialization is
also exercised by the isolated native fixture.

### Pigeonhole (Sieve)

Pigeonhole (pklnx/nuntius#162) gives the store the LMTP plugin that runs the one script
`junk.sieve`: mail with the filter's mark goes to the folder `Junk`.
`images/dovecot/build-pigeonhole.sh` builds it against the core of the same build,
without ManageSieve, LDAP and manual pages.

- **`pigeonhole-files.txt` is the whole list of what the image keeps of it.** The build
  deletes the rest, and `check-install` refuses any other file with "sieve" or
  "pigeonhole" in its name: no ManageSieve, no plugin that runs programs, no plugin for
  IMAP. `libdovecot-managesieve` is there because Dovecot's settings library needs it; it
  is no service. `sievec` stays for the compiled script and the tests.
- **The script is compiled in the image** (`junk.svbin`). Dovecot uses that file only from
  the same path and only if it is newer than the script, so the script is not a file of
  the Compose template. Dovecot cannot write the file again: the directory belongs to
  root. An old one does no harm, the mail is still sorted, but the log gets errors for
  each mail, and `image-test.sh` fails.
- The limits stand in `deploy/store/dovecot/dovecot.conf`: only `fileinto`, no scripts of
  users, no redirects, five seconds. The compiler refuses the other extensions. A script
  with `redirect` to a fixed address compiles; it fails when it runs, the mail is then in
  the inbox and nothing is sent.

**Raise core and Pigeonhole together**, always to the same release: the plugin carries the
core's ABI string, and Dovecot refuses another one. Change the commit, the checksum, the
manifest and the version line in `build-pigeonhole.sh`.

## Runtime and tests

The entrypoint is `tini -- dovecot -F`, uid/gid 61143, with pre-owned mail, index
and run directories; edge Dovecot replaces the command with
`nuntius-dovecot-start edge` and runs as 0:0 (pklnx/nuntius#49). There is no runtime chown, setuid helper, file capability,
wrapper supervisor or generic active config. Root-owned loader configuration
names only `/usr/lib/dovecot`. The role mounts and hard caps of the Compose
template did not change with the switch.
The health script validates its fixed IPv4 address and requires both IMAP and
LMTP protocol answers with bounded netcat calls, no credential or lifecycle
state access. The IMAP probe sends `a LOGOUT`, holds stdin open for a second
and requires the tagged `a OK` reply, which proves the auth connection
answered; the "Waiting for authentication process" banner does not pass. The
LMTP probe checks the `220` greeting. An explicitly empty address is refused;
only an unset address defaults to fixture loopback.

The isolated `image-test.sh dovecot VERIFIED_ID` case uses network-none,
read-only root, no-new-privileges and only the SYS_CHROOT bounding capability.
Its synthetic loopback fixture uses 256MiB, two CPUs, pids64 and four bounded
8MiB tmpfs mounts, below the unchanged edge/store hard caps. It proves program,
module, loader, Lua5.4/provider, count-quota/local-userdb initialization, Argon
availability, protocol health (including stopped-service red), immutable-byte
missing-module rejection and the existing address helper under uid65534,
16MiB/pids16 and the production helper's 4KiB, mode0500 tmpfs mask. No authentication is granted by its Lua passdb. No production
#129 HTTP path is executed or reconstructed. Build/fixture costs are distinct
from production load measurements; these checks do not prove global native fit.

The provider fixture uses fixed root-owned image paths and preloads only the
adapter as `json`; native loader removal and invocation ownership are #157's
work. The adapter accepts a bounded ASCII quoted response token, or a closed
three/four-field request. Passwords reach it only after native base64 encoding:
all admitted raw non-NUL byte classes are preserved, including invalid UTF-8.
Username bytes are escaped without normalization; the existing Go receiver
retains its UTF-8 refusal. The native fixture checks escaped ASCII, malformed
escapes/Unicode/type/size/shape refusals, and base64 round-trips at1/72/1024 bytes.
`nuntius.lua` (pklnx/nuntius#34) does the strict outer response parsing itself and
uses the adapter for string decoding and request encoding; production password
compatibility is `scripts/edge-password-test.sh` on this image.

Logical request slices remain four16KiB plus8KiB userdb, 73728 bytes per admitted
request. Lua/provider/HTTP transient copies remain separately charged to the
singleton work owner (103596 bytes logical capacity); this adapter does not
pretend that Lua allocations live inside C request slices. Native allocator,
cancellation/retirement and hard memory/task evidence belong to157–159.

Offline checks (no Docker, database or network):

```sh
python3 images/dovecot/source_test.py
go test ./tools/release-sources
go vet ./tools/release-sources
bash -n scripts/image-test.sh
for f in build.sh build-pigeonhole.sh check-install nuntius-health; do sh -n images/dovecot/$f; done
```

Deliberate wrong-source, wrong-mode, unsafe auxiliary entry, patch-drift and
health-result mutations must make their targeted offline tests fail. Native
AMD64/ARM64 builds, installed feature/health/provider checks and actual wrong
artifact/missing-module infrastructure negatives are mandatory CI evidence;
writing their recipe is not a passed build. Consumers use only an artifact
built, loaded and verified earlier in their job. The Go interoperability
regression (`TestDovecotInterop`) runs against this image.

## Licenses and remaining gates

The upstream aggregate is MIT, LGPL-2.1-only, BSD-3-Clause, Unicode-3.0 and
public-domain exceptions as specified by its `COPYING`; the complete UnicodeV3
and BSD notices are retained there. `COPYING.MIT`, `COPYING.LGPL`, `AUTHORS` and
the provider's MIT license accompany the image, and Pigeonhole's `COPYING`,
`COPYING.LGPL` (LGPL-2.1-only) and `AUTHORS` in `pigeonhole/` beside them. Detailed Debian source/license
attribution comes from the runtime SBOM. Source release entries include all
four checksum-pinned downloads and the Nuntius commit containing patches,
manifest, adapter and build scripts; reconstruction uses that exact source.
The six-image/twelve-SBOM inventories stay closed and fail on missing inputs.
Preparing those inventories does not authorize a release.

Two independent implementation reviews, exact-head native checks and required
post-merge checks remain mandatory. #157 supplies lifetime semantics and final
both-role profiles; pklnx/nuntius#38 made the production image/helper switch and
pklnx/nuntius#2's later parts own the agent integration; #153, #147 and #154 retain their separate policy/activation proofs;
#159 retains full137/98 acceptance. All accepted mail/session/storage/quota
semantics, hard budgets, five security guarantees, Q-A1/Q-E1 decisions and130
credential fences remain unchanged.

Actual SPDX/source output is an acceptance gate, not a claim from policy
unit tests. After the reviewed foundation merges and main CI passes, run
the existing main-only release workflow in preparatory `dry_run: true`
mode under [the release runbook](process.md#releases). Verify its exact job
set, all twelve runtime/source SPDX documents, row config identities and
aggregate source/bundle checksums on the recorded commit. Keep #156 open
until that evidence and both successful main CI runs are complete. This
validation publishes no images, tag or release and does not complete the
milestone or any #157–159 runtime gate.
