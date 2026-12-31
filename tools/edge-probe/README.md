# Edge password reference vectors

`testdata/sha-crypt-reference.c` is a test-only generator. It is never linked into
Nuntius or copied into an image. Checked-in JSON makes ordinary tests independent
of a C compiler, Docker, libcrypt or a network connection.

The generator calls the separately implemented **installed libxcrypt C core**,
not the product's copied Go core. The private ABI was verified against the exact
official source BEFORE the caller was compiled:

- libxcrypt v4.4.38, commit `55ea777e8d567e5e86ffac917c28815ac54cc341`.
- `lib/crypt-sha256.c:84`: source SHA256
  `daba8a5fb5c1084fd417fe6c89ccbf1aa373859fff3158672f55ac9adc6886d3`.
- `lib/crypt-sha512.c:85`: source SHA256
  `e47cd8ecf4a2d7594352d1d04eba8c8b44e28f4421b14848df443a10159adfee`.
- Installed Debian packages libcrypt1/libcrypt-dev `1:4.4.38-1` (amd64).
- Static archive SHA256
  `b8fbfcfac358fc0b319bd9998b078a12ca9931660aed9674723dd30562b72b6e`.

The input is at most 1024 synthetic bytes, the output 384 bytes and the aligned
scratch area 64 KiB. The source explicitly checks output/scratch lengths. This
caller avoids the public crypt frontend's 512-byte buffer admission when deriving
independent 1024-byte **algorithm** vectors; it does not change product admission.

Reproduce locally with the matching installed archive and an owned output path:

```sh
cc -std=c11 -Wall -Wextra -Werror tools/edge-probe/testdata/sha-crypt-reference.c \
  /usr/lib/x86_64-linux-gnu/libcrypt.a -o /tmp/edge-sha-reference
/tmp/edge-sha-reference 5 1024 abcdefghijklmnop 500000 a
/tmp/edge-sha-reference 5 1024 abcdefghijklmnop 500000 b
```

Arguments are family 5/6, length 1–1024, salt 0–16 bytes, rounds 0 (implicit 5000)
or 1000–500000, and final byte a/b. All preceding bytes are synthetic `a`.
The two commands must produce different hashes. Never substitute a different
private ABI without rechecking that source and archive.

`internal/password/testdata/sha-crypt-independent.json` contains 52 vectors:
both families at 1/31/32/33/63/64/65/72/511/512/1024 bytes with empty and 16-byte
salts at 1000 rounds, plus 1024 bytes with both salts and implicit 5000 / explicit
500000 rounds. Every <=511-byte lower-round vector was compared to public crypt;
every 1024-byte implicit/upper-round/salt combination also changed its last byte
and produced a different independent hash. The Go tests verify correct and
changed-final-byte inputs against every saved expected hash.

`internal/password/testdata/dovecot-shacrypt.json` came directly from the pinned
Dovecot 2.4.5 image's `doveadm pw -s SHA256-CRYPT/SHA512-CRYPT -r1000 -p` with 72
synthetic `a` bytes, using the same network-none invocation as
`scripts/edge-password-test.sh`. These independently reproduced both original
upstream Go checker panics before the repair.

## Edge service fixtures (pklnx/nuntius#33, #34, #35)

The Go command is a **test-only** helper, built with `CGO_ENABLED=0 go build
-o <owned-output> ./tools/edge-probe` and mounted into verified images by
this package's Dovecot tests and `tools/edge-postfix-probe`. It is never shipped in an image and never stands in
for the agent's authenticated replica delivery. All records are synthetic.

- `-mode init-ipc -dir <volume> -dir-mode 0750|0700` gives a fresh volume the
  caller's group and the socket parent's mode, never world access.
- `-mode init-local -dir <volume> -generation N [-partial-route] [-stale] [-locked] [-stored-hash H] [-argon2id]`
  writes `identity.json` and a signed `replica.json` (both 0400) with a locally
  created store-client anchor. `-partial-route` adds an alias with an
  unroutable target; `-stale` backdates the material past its store deadline;
  `-locked` disables `one@example.test`, and `-stored-hash` gives it another password;
  `-argon2id` stores production-cost Argon2id hashes instead of the cheap
  salted SHA-256 (each distinct password hashed once, each 64 MiB array
  returned before the next: about 68 MiB peak).
- `-mode health|status -phase waiting|ready|expired -generation N` waits,
  bounded to 20 s, for that state on the loopback health endpoint or the
  status socket inside the edge container.
- `-mode counters` prints the status socket's counters as one JSON line for
  every line read from stdin (the tests' long-lived counter reader).
- `-mode sasl -user U -password-b64 P -phase ok|failed|tempfail [-rip A]`
  runs one SASL PLAIN exchange on Dovecot's `/run/dovecot/auth-client`
  inside the Dovecot container, with exact password bytes, optionally from
  the client address A (Dovecot's auth penalty counts by it).
- `-mode sasl-flood -count N -user L@D -password-b64 P -phase ... -rip
  A.B.C` runs N such logins at once in one process (login i as `Li@D`
  from `A.B.C.<i+1>`) and prints one line per login as it ends, `login i
  ok` or `login i fail`; the login flood test, within edge Dovecot's pids
  limit.
- `-mode cgroup` prints the container's `memory.peak` and `memory.max`, and
  `pids.peak` and `pids.max` where the kernel has them (the
  Dovecot image has no `cat`).
- `-mode boundary -service nuntius-edge|edge-dovecot|edge-postfix|other` runs
  inside a container of the Compose template with that container's
  credentials and mounts: the intended sockets connect with their owners and
  modes, every other is refused with `ENOENT` or `EACCES`, consumers' socket
  directories are read-only; in `nuntius-edge` the replica directory is
  read-only and `lo` the only interface, in edge Dovecot the process table
  of pklnx/nuntius#49 (root only tini, the master, `config` and
  `doveadm-server` with exactly the five capabilities, everything else
  without; login processes 2527:2527 [2527]; anvil 61143; group 2526 only on
  the auth workers; `scripts/compose-edge-test.sh`, test 22).
- `-mode identities [-user U] [-agent-dir D] [-api-socket S -api-key K]`
  runs as root inside edge Dovecot, checks the same process table and
  replays every distinct non-root identity it finds (and 65532 with group
  2528 when `-api-socket` is given) by running itself as
  `-mode identity-check` under that identity: every socket in
  `/run/dovecot`, the auth socket, a `PASS`
  lookup on `auth-userdb`, every `srv.*-login/<pid>` socket, `nuntius.conf`
  and `client.key` in D, and a `reload` over the doveadm socket S. Only an
  identity with group 2526 reaches the auth socket, no identity reaches an
  admin socket, a login identity gets no userdb answer and cannot read D,
  vmail's lookup is answered (positive control), only the agent identity
  reloads (200). identity-check prints its result and keeps every
  connection open until its stdin closes; meanwhile the parent samples the
  process table every 20 ms for 3 s, and a new root process (other than
  the agent's `doveadm-server` and `config`) still root after 1 s fails
  the replay (a service the master starts drops to its user within about
  0.1 s even at a quarter CPU; one that keeps root stays root while its
  connection is held). After the child exits no new root process may be
  left (`TestEdgeDovecotPrivileges`, test 22).
- `-mode imap-keep -addr A:P -user U -password-b64 P -hold D` logs one IMAP
  session in and sends `NOOP` until the server ends it, printing
  `greeting`, `login`, `noop N` and `ended <line>`; it fails if the session
  is still open after D (the kick checks).
- `-mode relay -listen L -target T` relays connections from the socket L
  (group 2526, mode 0660, as `nuntius-edge` sets it) to the socket T (the flood test's stand-in edge, reached as
  uid 65532 with group 2526).
- `-mode imap-hold -count N -hold D -user U -password-b64 P` opens N IMAP
  connections to `127.0.0.1:143` inside the Dovecot container, logs each in,
  keeps them open for D and requires a `NOOP` answer afterwards; it also
  samples the container's `pids.current` and prints the highest value,
  `pids.peak` and `pids.max`.
- `-mode lmtp-latency -hold D -user U [-rcpt-reply "451 4.4.0"]` times
  `RCPT TO` in one LMTP session after another on `127.0.0.1:24` for D and
  fails on any other reply than the given code and enhanced code.
- `-mode auth-flood -count N -hold D -user U -password-b64 P` runs N
  clients in one process on Dovecot's `auth-client` socket for D, PLAIN
  logins one after another, each from its own `rip`, the odd clients with
  a wrong password; it fails on a wrong password accepted or a right one
  refused.
- `-mode mail-clients -addr A:P -ca F -server-name N -user load@D -count U
  -sessions S` is the mail programs of U users, `load0@D` and up, with S
  connections each: TLS, login, IDLE. The first line of stdin is the password;
  each further line is a step for all sessions at once, `fetch` (read a mail) or
  `end`; `fetch N` is one session of each of the next N users. A lost session is an
  error (test 29, memory per session; `scripts/target-load-test.sh`).

Passwords are `short` for every mailbox except `unicode@` (`päss🔐`) and
`maximum@` (1024 times `x`).

## Dovecot tests (pklnx/nuntius#34)

`scripts/edge-test.sh` runs the `TestDovecot*` and `TestEdgeDovecot*` tests
with the Dovecot image Compose pins (`docker-compose.yml`) and the verified
Nuntius image as runtime root for the `nuntius` binary built from the
checkout. The tests of the production `dovecot.conf` start it as Compose
does since pklnx/nuntius#49 (`runtime_test.go`: 0:0 with CHOWN KILL SETGID
SETUID SYS_CHROOT, read-only with the two tmpfs, `edge-vmail` and the auth
directory read-only, `nuntius-dovecot-start edge`). The adapter and soak
tests run a rootless fixture configuration as 61143 with only the auth
socket's group (2526, or the test's own group against the fake peer),
read-only, `network=none`, without capabilities. The Lua script is always
`deploy/edge/dovecot/nuntius.lua`; fixture-only suffixes wrap its functions
to feed exact password bytes and to report whether the LMTP lookup's
password field is `{PLAIN}<pass>` (doveadm does not print that field).
`TestDovecotLoginFlood` runs the production `dovecot.conf` instead, with
edge Dovecot's Compose runtime, against a stand-in for the edge that holds
its admission's 10 verifications (reached through the relay; the logins
come from the probe's `sasl` mode, since each `doveadm` run as vmail would
write a parsed configuration into the 8 MiB `/tmp`).
`TestEdgeDovecotPrivileges` runs it against the real service and a TLS
store Dovecot (process table, login chroot, identity replay, kick before
and after a reload, forged `CONNECT` with the master's and anvil's pid, a
clean stop); `TestEdgeDovecotListeners` checks its services and listeners
statically and in a running container. `TestDovecotWorkload` runs it against the
real service with Argon2id hashes under a login flood from one process,
40 held IMAP connections and LMTP probes (pklnx/nuntius#35).
`TestDovecotSoak` is opt-in (`NUNTIUS_EDGE_SOAK=<rounds>`); its factor arms
(`NUNTIUS_EDGE_SOAK_ARM`) and the per-operation record
(`NUNTIUS_EDGE_SOAK_OUT`) are step 0's investigation of #4.
