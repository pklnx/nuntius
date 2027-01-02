# Edge replica and verification contracts

This is the contract implemented by `internal/edgereplica` and
`internal/password` for #99 part 1. It has no listener, role activation,
production agent/control mutation or selected password-upgrade protocol.
#98 owns the producer and authenticated delivery; #100 owns service
configuration. Their integration acceptance remains separate. The consumer
of these contracts is the edge service, `nuntius edge`
([Edge service](edge-service.md), pklnx/nuntius#4).

## Publication and trust

The agent publishes `replica.json` by private temporary file, fsync,
rename and directory fsync. The directory is owned by the edge's trusted
uid (65532 in the image), mode 0700; the regular file has that owner and
mode 0400. Edge mounts the volume read-only. It opens each parent path
component with `O_DIRECTORY|O_NOFOLLOW` and the file relative to the opened
directory with `O_NOFOLLOW|O_NONBLOCK`, then checks the descriptor's type,
owner, mode and size. A symlink, FIFO, device, directory, oversized file,
short read or trailing value fails closed. There is no stat-then-follow
check and no credential-bearing error text.

The caller pins `Identity{DeploymentID, EdgeServerID, EdgeGateIP}` before
constructing a loader. DeploymentID is exactly 32 lowercase hexadecimal
characters (16 bytes), EdgeServerID a positive signed 64-bit ID, and
EdgeGateIP the canonical textual private IPv4 of this edge's gate. The
later local service obtains identity from its separately agent-owned
identity file/config; this library does not invent a second identity writer.
A loaded replica cannot change these values. A rejoin/identity change
requires a deliberate service restart under the agent's workflow.

The checksum is an integrity/completeness check, **not authentication**.
The authenticated agent and its private publication volume authorize the
snapshot and any anchor rotation. Never trust a self-signature or a matching
generation integer as proof of the producer's provenance.

## Exact JSON schema

All fields below are mandatory, at every object level. Names are case
sensitive. Unknown/duplicate members, missing fields, trailing values,
invalid UTF-8, wrong types, numeric overflow and noninteger integers fail.
Arrays are always arrays, including `[]`; they are never `null`. Booleans
are explicit even when false. Only the specifically nullable fields below
accept `null`. Every ID is a positive signed 64-bit integer. Generation is a
positive unsigned 64-bit JSON integer; preserve its digits without passing
through floating point.

Envelope members:

| Member | Type / meaning |
|---|---|
| `version` | integer 2. Version 1 of 0.2.0 is still read ([below](#version-1)); no other version is supported |
| `deployment_id` | pinned deployment hex string |
| `edge_server_id` | pinned server ID |
| `generation` | logical control publication G |
| `payload_bytes` | exact byte length of the following raw JSON object |
| `payload_sha256` | 64 lowercase hex characters, SHA-256 of those exact bytes |
| `counts` | object of exact integer counts below |
| `payload` | raw JSON object described below |

`counts` has `groups`, `domains`, `alias_domains`, `stores`, `mailboxes`,
`aliases`, `targets`, `send_as`, `crl_entries`. `targets` is the sum of alias
array lengths and the outside targets. `crl_entries` counts entries in the decoded signed list,
not an independently supplied unsigned list.

`payload` has seven entity arrays named `groups`, `domains`,
`alias_domains`, `stores`, `mailboxes`, `aliases`, `send_as`, plus `role` and
the members for sending ([below](#data-for-sending)).
Every array is strictly increasing by its own `id` (and alias targets by
mailbox ID). IDs have **separate typed namespaces**: group 1, domain 1 and
mailbox 1 can coexist. A reference to mailbox 2 cannot be satisfied by group 2.

| Entity | Exact members |
|---|---|
| group | `id`, `name` (string) |
| canonical domain | `id`, `group_id`, `name` (string), `active`, `sending` (booleans) |
| alias domain | `id`, `name` (string), `domain_id` (canonical domain ID), `active`, `sending` |
| store | `id`, `server_id`, `removed` (boolean), `gate_name` (string), `gate_ipv4` (string or null), `gate_ipv6` (string or null), `egress_port` (integer or null), `state` (`joining` or `active`) |
| mailbox | `id`, `domain_id`, `local_part` (string), `store_id`, `password_hash` (string), `imap`, `pop3`, `smtp` (booleans), `state` (`active` or `disabled`) |
| alias | `id`, `domain_id`, `local_part` (string or null for catch-all), `active`, `targets` (array of mailbox IDs; empty only if the alias has an outside target) |
| send-as | `id`, `mailbox_id`, `domain_id`, `local_part` (string or null for whole-domain grant), `active` |

Names and addresses follow `00004_data_model.sql`: group labels contain
lowercase ASCII letters/digits and interior hyphens, 1–63 characters;
domains are lowercase A-labels with at least two valid labels, at most 253
characters and not only digits/dots. Gate names allow one or more labels.
Local parts are 1–64 characters of `[a-z0-9._-]`, start/end alphanumeric,
and contain no `..`; full addresses are at most 254 bytes. There is no
SMTPUTF8 or Unicode normalization, and no plus in a name (next section).

Group names, domain/alias-domain names, gate names, egress blocks,
mailbox/explicit-alias addresses and send-as grants obey their schema
uniqueness. Every reference resolves; alias domains cannot chain. Alias
targets and send-as owners must be in the canonical domain's group.
Aliases never contain alias strings; addresses outside stand in a list of their own.
Every imported mailbox hash passes `password.ValidateStored` before any
index is exposed. Inactive/disabled rows and their routes remain present
for already accepted delivery; the producer must not filter them out.

An active store has at least one valid canonical unicast gate IP of the
specified family and an egress base P in 20000–29996, aligned to a four-port
block. No mapped IPv6, zone, wildcard, loopback or multicast is accepted.
Gate names are the configured service-certificate SAN names. Joining
stores may have explicitly null routes. A joining/removed store remains a
known unavailable route; it does not turn its mailbox into an absent one.
The producer also owns matching these addresses to actual mesh allocation
and gate application, which one JSON object cannot prove remotely.

`role` has exactly:

| Member | Meaning |
|---|---|
| `edge_gate_ipv4` | exactly pinned EdgeGateIP |
| `master_user` | exactly `nuntius-master` |
| `master_password` | 43-character strict unpadded base64url encoding of 32 bytes |
| `store_client_material` | object below |
| `srs_keys` | 0 to 2 different keys, each 43 characters like the master password, the newest first |

`store_client_material` has `generation` (exactly G), `anchor_der_b64` and
`crl_der_b64` (canonical strict padded standard base64). There is **no
private certificate key**, mail_crypt key, KEK, database credential, mail
body or DKIM key in this format. DKIM keys go only to the role filter
([bundle](desired-state-publication.md#bundle-of-the-role-filter)).

The public store-client anchor must match the existing self-signed P-256,
ECDSA-with-SHA256, CA/pathlen0, critical keyCertSign+cRLSign profile;
128-bit serial, public-key-derived 20-byte subject key ID, ten-year
validity, exact store-client CN and deployment organization. It must be
valid now. The list must have that anchor's signature/key ID, positive
number, allowed five-minute future skew and exactly seven-day signed
lifetime. `pki.VerifyCRL` enforces signature, issuer, expiry and held-number
rollback/conflict. Unknown/missing material is never treated as an empty
revocation list; an empty list is still signed.

### Data for sending

Version 2 adds these members (pklnx/nuntius#159). The last column is the ticket that
reads them. All are mandatory.

| Member | Content | Read by |
|---|---|---|
| `sending` of a domain or alias domain | This name may send to the internet. It counts only while the name is active, and for an alias domain its domain too | #136, #163, #166 |
| `mailbox_limits` | `id` (mailbox), `h`, `d`: its own limit for an hour and a day, 1 to 100000, in **recipients**. One of the two may be null: then the default counts. Only mailboxes with a limit of their own, sorted, each once | #136 |
| `sending_limits` | `mailbox_hour`, `mailbox_day`: the defaults; `edge_hour`: all mailboxes of one edge together. Numbers of recipients | #136 |
| `external_targets` | `alias_id`, `address`: where aliases lead outside. Sorted by both, at most 100 targets of both kinds for one alias, none for a catch-all | #163, #166, #167 |
| `mail_name` | the name of the mail server, domain of the SRS addresses; `""` while control does not know it | #166 |
| `role.srs_keys` | 32 bytes each. The first one signs, all of them count | #166 |
| `ban_exempt` | at most 1000 networks that are never banned ([edge service](edge-service.md#bans)); `nuntius ban allow` fills it | #161 |
| `filters` | at most 8: `server_id`, `gate_name`, `gate_ipv4`, `gate_ipv6` (addresses or null, null is "not configured"). The joined servers with the role filter; the edge checks the gate's certificate against `gate_name` | #160 |

- **The names `id`, `h` and `d` are short on purpose.** 20,000 mailboxes with limits of
  their own would otherwise make the largest file longer than 8 MiB.
- **An outside address** has a local part of 1 to 64 characters from
  `a-z 0-9 . _ + - = '` without a dot at the start or end, without `..` and without `-` at the
  start, and a domain by the rule above; at most 254 characters. `ValidExternalAddress`,
  the command and `nuntius_is_external_address` in the database have the same rule.
- **The file checks only the form of a value.** That an outside address is in no domain
  of this installation, and that sending is on, is checked by the commands. So a later
  change elsewhere cannot make the file invalid and stop it for every edge.
- **Not in the state of a user** ("Revocations" in [agent](agent.md)): a changed limit or
  the update to version 2 ends no session.
- **An alias with an outside target** has three answers. `Aliases`, for mail from outside, gives
  the form of the second pass ([edge service](edge-service.md#forwarding)); `UserAliases` gives
  the targets themselves. Both are `temporary` for the whole alias, also for its local targets, if
  something is missing: a half delivery would be worse. `Resolve`, for the store, stays `temporary`.
- **Bans have no place here.** Each change of this file makes a new generation, with four
  signed lists and every file written again. They have a path of their own
  ([edge service](edge-service.md#bans-of-every-edge)).

`Loader.SendingLimits(address)` and `Loader.Sending(domain)` are the lookups for the
sending limits and the switch. `testdata/recipient-spellings.json` lists spellings of
recipients and what they mean; the filter's own code (#165, #166) must run the same file.
`ForwardAlias`, `ForwardTarget`, `ForwardSender` and `ReturnAddress` are the lookups for forwarded mail.

### Version 1

0.2.0 wrote version 1. It lacks every member of the table above. An edge of this release
still reads it: at its first start its volume holds the old file, and the agent compares
that file with the new one to find ended sessions. The reader gives sending off, no
outside target, the default limits and no filter. Control writes only version 2. The
reader (`v1.go`) can go in 0.4.0.

An edge of 0.2.0 does not read version 2. It never gets one
([versions](agent-api.md#releases-that-work-together)).

## Bounds and atomicity

| Bound | Limit |
|---|---:|
| Entire encoded file | 8 MiB |
| Total entities + alias targets + CRL entries | 100000 |
| Mailboxes / aliases | 20000 each |
| Targets per alias, outside ones included | 100 |
| Active, nonremoved routed stores | 64 (192 protocol listeners) |
| Returned recipient/owner list | 64 KiB including separators |
| Decoded anchor / CRL | 4 KiB / 32 KiB |
| Revoked CRL entries | 1024 (also subject to 32 KiB) |

`Encode` marshals fixed structs, computes counts/length/checksum and runs
exactly the consumer validator. It never writes files or allocates G.
Oversized desired state is rejected before publication, never truncated.
#98 reports unapplied/not-ready state to the operator and retains last good.
Its policy for **releases** is separate from the version of this file; a new
version needs a reader for the one before.

One loader serializes opening, reading and decoding reloads. It validates
an entire candidate before swapping one immutable index. Directory events
coalesce; startup, watcher recovery and one-minute periodic recovery reread
the newest atomic file. Watcher overflow is observable. Invalid reload
retains current data with a fixed sanitized reload error. Missing initial
data means no loaded state, red health and temporary lookup failures.

Within a process, G increases strictly. Identical G and identical complete
bytes is idempotent; same G with different bytes or a lower G fails. An
intentionally empty first deployment is valid; zero mailboxes after a
nonempty publication is refused. #98 owns durable monotonicity across
restarts/restoration; edge is a read-only consumer.

No public API returns an index, payload, map or snapshot lease. Under a
short lock, each request copies only its bounded result/hash/route strings.
It releases that lock before crypto or network work. Consequently blocked
clients cannot pin old indexes across reloads. `BeginAuth` returns only a
small copied candidate; `FinishAuth` rejects a candidate from a replaced
generation and rechecks store readiness after crypto. The service then asks the
new data once ([the order inside a login](edge-service.md#bans)). Resource tests use a
100000-record/20000-mailbox fixture near the 8 MiB cap and actual retirement
of its old index while copied request state remains live. These are library
heap proofs; the service's login throughput with crypto in the 384 MiB
budget is measured in [Edge service](edge-service.md), "Throughput tuning"
(pklnx/nuntius#34); the full workload with sockets, blocked clients and
reloads is part 3 (pklnx/nuntius#35).

## Logical material linkage and local freshness

#98 must obtain all rows and exact signed bytes from **one immutable
logical control publication G**. It must not independently fetch rows from
G and material from G−1/G+1 and relabel them. The shared material-generation
check detects mismatched labels; producer transaction/publication tests
must also deliberately mix real publications and fail. The edge cannot
prove a producer's provenance by comparing two untrusted integers.

Control reissues the list on every logical G and at least daily. Under the
same anchor, increasing G must carry a strictly greater signed list
number, even if a generic PKI verifier would accept an identical list.
Numbers are scoped to the actual anchor certificate, so an authorized
higher-generation anchor rotation can restart its list numbering. Old
anchor/list state remains held after expiry for rollback checks.

Those same signed bytes are delivered to the corresponding store-gate
publication. #98 records G→local-role reload-generation mappings and uses
`max(previous+1, G)` where that existing role contract requires it,
respecting its integer/parser overflow bounds. Logical G, signed list
number and local reload generation are different quantities. Cross-container
writes are not atomic: the agent orders route/material readiness and
activation, reports each applied generation and delivers a rotated anchor
before using certificates under it. Edge does not infer remote gate
readiness from its own complete file.

The exact local store deadline is `CRL.NextUpdate - 24h`; equality already
means not-ready. Every store-dependent operation checks it and anchor
validity. A local timer marks idle health red at the deadline without
agent/control contact. A slow authentication checks again before returning
success. Once crossed, the held deadline stays crossed after a backward
clock step. A clock earlier than the list's allowed future skew also
makes stores not-ready. Restart recomputes the signed absolute deadline;
it never grants another six days.

An unexpired candidate already inside the margin may load but cannot
route. An expired/invalid/mixed/rollback renewal retains old data subject
to its own deadline. Only a valid higher fresh publication restores
readiness. With seven-day issuance and last issuance at most 24h before an
outage, at least five days remain before deferral. This is the required CRL
margin, not a generic replica TTL or resistance to arbitrary clock tampering
across reboot.

## Address and result contracts

All lookups return a closed `found`, `absent` or `temporary` status. A
failure carries no partial recipients, proxy fields or secrets. Missing
initial state is always temporary. Map/service adapters must preserve
these distinctions; they are not allowed to turn a temporary failure into
NOTFOUND, a 550 or permanent authentication rejection.

Recipient lookup normalizes ASCII case and recognizes active alias-domain
equivalents. Inactive source/canonical domains refuse new recipients.
Resolution order is exact mailbox, active exact alias, active catch-all:

- `name+word@` is looked up as `name@` (maintainer, 2026-12-24). A mailbox or alias
  with the plus in its own name would come first; no such name is valid today. The
  word may be empty and holds only what needs no quotes in an address: no space,
  none of `( ) < > [ ] : ; @ \ , "`, no dot at the end and no two dots in a row;
  any other word is absent for every name. `+word@` without a name is absent too.
  `Aliases` answers with the name, because the LMTP lookup knows only names. Logins
  and `SenderLogins` know no plus.
- A disabled exact mailbox stops; a catch-all never rescues it.
- An inactive exact alias is absent and may fall through to a catch-all.
- An active exact alias with only disabled/inactive targets ends absent;
  it does not fall through. An inactive catch-all is absent.
- An alias returns all deduplicated active targets. One unavailable route
  makes the entire positive expansion temporary; no partial delivery.
- Network-unreachable stores remain routes; subsequent gate delivery
  failure defers instead of pruning recipients.

`Domain` is metadata: canonical and alias names remain found even when
inactive. `Resolve` implements recipient existence and complete expansion.
`Aliases` returns only a required complete rewrite; canonical real
mailboxes need none. It never returns a bare `@domain` fallback. #100 must
prove real Postfix query order so disabled exact mailboxes cannot be
rescued by Postfix's own fallback behavior.

`SenderLogins` returns sorted canonical SMTP identities owning an envelope
sender: own canonical address, active alias-domain equivalents, and active
explicit same-group address/domain grants. Active SMTP-enabled mailboxes
in active domains only. Alias targets acquire no implicit send-as grant.
An empty reverse path has no ownership identity and confers no relay right.
Domain/sender metadata remains available after the store CRL margin in this
library. The edge service's socketmaps go further: from the store deadline
every map, `domains` and `sender_logins` included, answers `TEMP`
([Edge service](edge-service.md), "Postfix socketmaps").

Authentication is **canonical-mailbox only**. `BeginAuth` never runs
recipient expansion: alias-domain addresses, explicit aliases and names
that exist only through catch-all cannot authenticate using a target's
password. The mailbox/domain must be active, the requested `imap`, `pop3`
or `smtp` flag enabled, and its route locally ready. Unknown/disabled/
flag-off/mismatch all use absent; unavailable store/material uses temporary.
Unsupported protocols are refused.

On successful verification `FinishAuth` returns canonical user and G.
SMTP returns **no proxy or master fields**. IMAP/POP3 return a complete
route: host=store gate SAN name, host IP=the pinned local edge-gate IPv4,
port=P/P+1, master user/password from this generation. Adapters add the
fixed required TLS/proxy flags and must not disable certificate checking.
`LookupLMTP` accepts only a canonical mailbox, including now-disabled
mailboxes/domains for in-flight delivery, at P+2; unknown/alias/unavailable
is temporary. P+3 is never used. The auth socket and the Lua adapter that
carry these results are in [Edge service](edge-service.md), "Dovecot
authentication".

## Password verification and next-stage admission

`Verify(stored, passwordBytes)` validates the stored hash **before** any
expensive work. Correct/wrong comparison uses constant-time digest/key
comparison or the explicit bcrypt/SHA-crypt checker. The accepted seven
schemes and parameter bounds remain those documented by `ValidateStored`:
ARGON2ID, BLF-CRYPT, SHA256-CRYPT, SHA512-CRYPT, SSHA, SSHA256 and SSHA512.
No plaintext, fallback or generic registry scheme discovery is accepted.
SHA-crypt implicit rounds are 5000; explicit rounds remain 1000–500000.

Imported login accepts 1–1024 bytes without NUL, independently of the
12–256-character creation rule. Short and non-ASCII legacy inputs are
verified byte-for-byte. No Unicode normalization is performed. Inputs over
1024 bytes or containing NUL are refused, never silently truncated; migration
validation must disclose that limit. Bcrypt retains the pinned Dovecot
first 72-byte semantics for `$2a$`, `$2b$` and `$2y$`; bytes after 72 do not
change bcrypt verification, while NUL is still refused by the input contract.

The selected go-crypt v1.0.7 has a repeat-loop defect that panics at SHA256
password length 32 and SHA512 length 64. The narrow copied core retains its
algorithm with the single subtraction repair; its source commit, helper/table
origins, complete BSD notice and update obligation are recorded in
[`internal/password/internal/README.md`](../../internal/password/internal/README.md).
The final Nuntius image includes that notice and provenance. Explicit checkers
still validate product bounds before calling the corrected core; neither the
upstream defective checkers nor generic registry dispatch is a fallback.

The nuntius-dovecot image (Dovecot 2.4.5) uses libxcrypt 4.4.38's public SHA-crypt
frontend, which accepts at most **511 password bytes**. At 512 and 1024 bytes,
`doveadm pw` emits `{SCHEME}*0` despite exit status zero and refuses known-valid
SHA hashes. This is a measured limitation of that image/backend, **not a reduced
Nuntius input bound**. Its supported inputs, including digest boundaries, salt
bounds and implicit/upper rounds, have actual image positive/wrong-password
checks. Explicit cutoff assertions check both generation sentinels and refusal
of independently valid hashes. The other five families retain their actual
1024-byte image checks, including bcrypt's separate 72-byte semantics.

Full 512/1024-byte SHA correctness and final-byte sensitivity are instead
checked against 52 static vectors from the independently implemented libxcrypt
C core, through a source-verified test-only ABI. These retain empty/maximum
salts and lower/implicit/upper rounds. Provenance and the bounded standalone
caller are in [the reference-vector notes](../../tools/edge-probe/README.md).
Ordinary Go tests need no C compiler or libcrypt. OpenSSL's command silently
truncates long input and was deliberately excluded as a long-input oracle.
Algorithm/image evidence does not establish that the future Lua/service
transport preserves all admitted bytes; that remains later acceptance.

`NeedsRehash` reports every non-Argon2id scheme and any Argon2id parameters
other than m65536/t3/p1/salt16/tag32. It performs no hash generation, wire
transfer, authorization or control write. Q-E1 remains unresolved; no
credential-bearing rehash operation is selected by this library.

The local-service caller must serialize expensive work, retain its token
until a noncancellable algorithm returns and its memory is released, and
run verify→new-hash allocations sequentially with `debug.FreeOSMemory`
between them. The edge service only verifies: two workers, eight queued
auth requests, a five-second admission bound, each array freed
by a garbage collection before the worker slot is released, instead of
`debug.FreeOSMemory`, and independent map/LMTP/health admission ([Edge service](edge-service.md),
"Admission and resource limits" and "Throughput tuning", with the measured
choice). One source gets at most 6 of the 10 places, so a wrong-password flood
needs several sources to fill them, and each is banned for an hour after 10 different
guesses ([Bans](edge-service.md#bans)). Connections to 993 and 995 have a limit per
source only where the operator loads `deploy/edge/egress.nft`
([mail](../operations/mail.md#load-the-firewall-file)).

## Reproducible verification

```sh
go test -race -shuffle=on -count=1 ./internal/edgereplica ./internal/password
# With the verified nuntius-dovecot image loaded, never public network from the test:
sh scripts/edge-password-test.sh
GOMAXPROCS=2 go test -run '^$' -bench '^BenchmarkVerifyBounds$' \
  -benchtime=3x -count=1 -benchmem ./internal/password
```

Benchmarks call the real verifier for all seven families at maximum
accepted parameters/salt/digest lengths and input lengths 1/72/1024 bytes.
Fixture generation is excluded. Native architecture, CPU model, Go version,
GOMAXPROCS and shared-host limitations accompany published results. No
approximate digest loops or emulated-arm64 timings satisfy this gate.
The existing native amd64/arm64 Nuntius build jobs run the focused benchmark.
The image vectors run in a network-none fixture container; that is not
full mail delivery, SASL, Lua, service-permission or production-flow proof.

## Measured native amd64 verifier cost

Local Linux/amd64, Intel Xeon Platinum 8573C, Go 1.27.4, GOMAXPROCS=2,
three iterations per case. Each family uses its maximum accepted parameters,
salt and tag lengths. These are coarse shared-host samples, not service
throughput promises. Process CPU includes GC/instrumentation overhead, which
dominates the tiny salted-SHA cases. **Total bytes allocated per operation are
not resident memory or cgroup peak.** SHA-crypt's roughly one million small
allocations make GC pressure and later full-service peak tests necessary.

| Family | Input bytes | Elapsed ms/op | Process CPU ms/op | Total B/op | Allocations/op |
|---|---:|---:|---:|---:|---:|
| ARGON2ID | 1 | 375.8185 | 720.0900 | 67124320 | 226 |
| ARGON2ID | 72 | 217.3141 | 398.5767 | 67121893 | 221 |
| ARGON2ID | 1024 | 221.7118 | 403.2590 | 67121696 | 221 |
| BLF-CRYPT | 1 | 516.1878 | 516.0823 | 5264 | 12 |
| BLF-CRYPT | 72 | 511.2325 | 512.5967 | 5338 | 12 |
| BLF-CRYPT | 1024 | 511.1682 | 512.0980 | 6730 | 12 |
| SHA256-CRYPT | 1 | 85.8520 | 100.7437 | 80006741 | 1000048 |
| SHA256-CRYPT | 72 | 142.9103 | 152.3693 | 80002357 | 1000044 |
| SHA256-CRYPT | 1024 | 696.4897 | 710.3370 | 80003301 | 1000044 |
| SHA512-CRYPT | 1 | 220.8683 | 243.1403 | 144003210 | 1000047 |
| SHA512-CRYPT | 72 | 335.7047 | 354.1490 | 144003120 | 1000045 |
| SHA512-CRYPT | 1024 | 1932.8567 | 1922.3600 | 144004026 | 1000044 |
| SSHA | 1 | 0.0017 | 0.0157 | 328 | 4 |
| SSHA | 72 | 0.0022 | 0.0477 | 328 | 4 |
| SSHA | 1024 | 0.0020 | 0.0167 | 328 | 4 |
| SSHA256 | 1 | 0.0021 | 0.0487 | 352 | 4 |
| SSHA256 | 72 | 0.0015 | 0.0150 | 352 | 4 |
| SSHA256 | 1024 | 0.0027 | 0.0230 | 352 | 4 |
| SSHA512 | 1 | 0.0090 | 0.0157 | 576 | 4 |
| SSHA512 | 72 | 0.0015 | 0.0143 | 576 | 4 |
| SSHA512 | 1024 | 0.0028 | 0.0177 | 576 | 4 |

## Native CI measurements on both architectures

CI43974825750,
commit `193709e0202a5443c500fdecd18e51c8a910142e`, ran the same real
verifier benchmark natively on Linux amd64 and arm64 with Go1.27.4,
GOMAXPROCS2 and three iterations. The amd64 runner reported Intel Xeon
6975P-C; the arm64 benchmark did not report a CPU model. These shared-runner
samples retain the allocation-versus-residency and throughput limitations
above. Both image jobs passed, including byte-exact BSD notice/provenance
checks in the final images. The separate test job failed because private
file fixtures inherited the runner's022 umask; explicit0700 test-directory
setup corrects that defect without weakening production permissions. The
successful measurements do not substitute for final all-green acceptance.

| Architecture | Family | Input bytes | Elapsed ms/op | Process CPU ms/op | Total B/op | Allocations/op |
|---|---|---:|---:|---:|---:|---:|
| amd64 | ARGON2ID | 1 | 186.4183 | 367.7003 | 67128197 | 234 |
| amd64 | ARGON2ID | 72 | 176.6022 | 345.7020 | 67121770 | 221 |
| amd64 | ARGON2ID | 1024 | 168.7381 | 330.0510 | 67121696 | 221 |
| amd64 | BLF-CRYPT | 1 | 435.5833 | 436.8790 | 5200 | 12 |
| amd64 | BLF-CRYPT | 72 | 435.0532 | 435.8430 | 5333 | 12 |
| amd64 | BLF-CRYPT | 1024 | 434.4590 | 435.4850 | 6725 | 12 |
| amd64 | SHA256-CRYPT | 1 | 56.0362 | 63.6793 | 80006832 | 1000049 |
| amd64 | SHA256-CRYPT | 72 | 100.8753 | 108.2983 | 80002357 | 1000044 |
| amd64 | SHA256-CRYPT | 1024 | 568.5948 | 578.0027 | 80003264 | 1000044 |
| amd64 | SHA512-CRYPT | 1 | 143.4916 | 154.9523 | 144003173 | 1000047 |
| amd64 | SHA512-CRYPT | 72 | 235.7402 | 246.9997 | 144003008 | 1000044 |
| amd64 | SHA512-CRYPT | 1024 | 1461.7668 | 1479.9963 | 144005725 | 1000046 |
| amd64 | SSHA | 1 | 0.0014 | 0.0080 | 328 | 4 |
| amd64 | SSHA | 72 | 0.0009 | 0.0123 | 328 | 4 |
| amd64 | SSHA | 1024 | 0.0018 | 0.0217 | 328 | 4 |
| amd64 | SSHA256 | 1 | 0.0012 | 0.0083 | 352 | 4 |
| amd64 | SSHA256 | 72 | 0.0009 | 0.0110 | 352 | 4 |
| amd64 | SSHA256 | 1024 | 0.0019 | 0.0143 | 352 | 4 |
| amd64 | SSHA512 | 1 | 0.0012 | 0.0073 | 576 | 4 |
| amd64 | SSHA512 | 72 | 0.0015 | 0.0073 | 576 | 4 |
| amd64 | SSHA512 | 1024 | 0.0032 | 0.0077 | 576 | 4 |
| arm64 | ARGON2ID | 1 | 275.0227 | 546.9557 | 67131901 | 240 |
| arm64 | ARGON2ID | 72 | 265.5674 | 527.3433 | 67121733 | 221 |
| arm64 | ARGON2ID | 1024 | 267.3745 | 530.3443 | 67121696 | 221 |
| arm64 | BLF-CRYPT | 1 | 445.9931 | 446.8653 | 5264 | 12 |
| arm64 | BLF-CRYPT | 72 | 443.5101 | 444.0350 | 5333 | 12 |
| arm64 | BLF-CRYPT | 1024 | 443.4511 | 443.9477 | 6725 | 12 |
| arm64 | SHA256-CRYPT | 1 | 73.0417 | 80.3387 | 80006778 | 1000048 |
| arm64 | SHA256-CRYPT | 72 | 110.2554 | 117.4980 | 80002320 | 1000044 |
| arm64 | SHA256-CRYPT | 1024 | 517.5303 | 526.3507 | 80003264 | 1000044 |
| arm64 | SHA512-CRYPT | 1 | 121.2744 | 133.5940 | 144003024 | 1000045 |
| arm64 | SHA512-CRYPT | 72 | 179.2819 | 192.2447 | 144003045 | 1000044 |
| arm64 | SHA512-CRYPT | 1024 | 845.0925 | 860.2380 | 144003952 | 1000044 |
| arm64 | SSHA | 1 | 0.0016 | 0.0100 | 328 | 4 |
| arm64 | SSHA | 72 | 0.0016 | 0.0160 | 328 | 4 |
| arm64 | SSHA | 1024 | 0.0026 | 0.0883 | 328 | 4 |
| arm64 | SSHA256 | 1 | 0.0012 | 0.0087 | 352 | 4 |
| arm64 | SSHA256 | 72 | 0.0012 | 0.0087 | 352 | 4 |
| arm64 | SSHA256 | 1024 | 0.0017 | 0.0117 | 352 | 4 |
| arm64 | SSHA512 | 1 | 0.0014 | 0.0083 | 576 | 4 |
| arm64 | SSHA512 | 72 | 0.0017 | 0.0097 | 576 | 4 |
| arm64 | SSHA512 | 1024 | 0.0022 | 0.0097 | 576 | 4 |

Later service/cgroup tests must also cover simultaneous replica reloads,
abandoned crypto, sockets/blocked clients and verify→rehash sequencing
within the unchanged role limits. No service-bound or production1024-byte
Dovecot SHA compatibility claim follows from these library measurements.
