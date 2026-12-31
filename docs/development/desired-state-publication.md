# Desired-state publication

This is the part-1 implementation contract for #133
and the approved #98 plan (comment 6932447448).
Implementation and acceptance are still in progress. This part does not provide
HTTP endpoints, an agent command or a working mail flow. A store becomes active
through the agent API ([Store activation](agent-api.md#store-activation)).

## Durable source and locking

Migration `00006_desired_state.sql` introduces the single desired-state head,
latest publication, derived master-hash cache, operator-owned server addressing
and the bounded status-table foundation. It adds the four-port alignment
constraint without repairing or renumbering existing routes.

Every source writer takes advisory lock `(9801, 0)` before business rows. This
includes `Store.write`, `PKIWrite`, `PKIWriteChanged` (certificate issue and the
activation of a store), standalone `PKITransaction` and initial
`SecretsSession.CreateSecrets`. An agent's report is an observation, not source
data: it takes the servers row and never this lock. Bootstrap's existing session lock precedes it;
placement/names/addresses/server/store locks and then the CRL lock follow it.
Hash admission remains a separate leaf lock. Successful source changes update
`data_revision` and notify in the same transaction. Export metadata and pure
audit retention do not invalidate source data.

The publisher uses READ COMMITTED while holding that source lock. It reads
bounded, ordered rows; signs all four seven-day lists; validates source and role
projections; stores the source, exact signed public material and immutable secret
version references; and advances G only at commit. Its transaction has a
10-second deadline and 2-second lock timeout. NOTIFY is only a wake-up hint.
Before signing, publication reads each anchor's revocations with a SQL limit
of its remaining allowance plus one sentinel row. Admission permits at most
1,024 entries per anchor and the remaining global source-record budget. An
extra row refuses the whole candidate before any list is signed; no list is
truncated. Ordinary immediate revocation issuance retains its existing complete
list semantics. DER and final gate-file limits remain additional checks.
The worker reconciles the durable head on bounded ticks and after reconnect.
One publisher owns the transaction. It validates at most two servers concurrently,
one role at a time per worker, using an unbuffered work channel. The workers read
only the immutable candidate and exact already-signed material; they never use
the transaction or sign independently. Failure cancels further admission and
joins both workers before rollback. Cancellation can finish the current bounded
role calculation, but it cannot leave detached work after publication returns.

Stored publication source contains no master plaintext, private mail-crypt key,
KEK or role private key in clear. It holds the DKIM and SRS keys in use, sealed as in
`control_secrets` ([bundle of the role filter](#bundle-of-the-role-filter)). The cached Argon2id master hash is computed outside the
publication lock, keyed by the immutable secret version, and keeps the first
concurrent result. Hydration refuses a mismatching loaded keyring. Published
anchors must also match its exact public bytes; reusing a version number does
not authorize an unprepared CA change.

The concurrent-installation regression preserves the first salt across a new
Store/pool, refuses a stale secret version and keeps cache writes out of source
revision changes. Two simultaneous publisher instances serialize at the source
lock: only the first creates G and its lists; the second returns without writing.

Control refuses a change that a publication cannot carry (pklnx/nuntius#131). The limits
are defined once, in `internal/store/limits.go`; `edgereplica` and `pki` use the same
constants. A store function that inserts a published row counts after the insert, in its
own transaction. That transaction holds lock `(9801, 0)`, so two changes cannot both take
the last place. Changes that add no row are not checked and work above a limit too.
Control accepts `MaxRows` records, which is `MaxRecords` less 1,024 entries for each of the
four revocation lists, so the revocations of a removed server always fit into the record
budget. The lists have narrower limits: an entry takes about 50 bytes, so the 32 KiB of
one list hold about 640, and the 64 KiB of a gate's file about 440 on each of its two
lists. `pki.CheckPublishable` checks both before a removal or a rejoin commits, and refuses it
otherwise. With at most 16 certificates of a server for each purpose and role
([agent API](agent-api.md#certificates-of-one-server)) 25 servers can be removed within
30 days. Only `server remove --force` commits lists that cannot be published. The byte
limits, 8 MiB for an edge and 12 MiB for the source, are not checked beforehand. **An installation can reach the 8 MiB below the record limit with ordinary
names:** with 20,000 mailboxes (Argon2id hashes), 20,000 aliases with one target each and
send-as grants, about 75,000 records were published and about 80,000 refused. That is far
above the target size of 50 mailboxes. `server list` then warns too, but names no limit.

## Validation and projections

Every source row is checked before selecting joined recipients. Disabled and
inactive records remain subject to the same entity/reference rules as active
ones. `edgereplica.ValidateRows` shares the accepted replica's row checks;
`edgereplica.Encode` and `Validate` still check each complete edge projection.
Joining servers' configured addresses must belong to the operator's actual
allocations, and their roles and canonical gate names must match.

The source limit is 12 MiB and the public metadata limit is 256 KiB. The shared
100,000-record bound includes targets and signed CRL entries. Edge and store
objects remain limited to 8 MiB, with 20,000 mailboxes/users, 20,000 aliases,
100 targets per alias and 64 active routed stores. Individual anchors/leaves are
bounded to 4 KiB, CRLs to 32 KiB and 1,024 entries. A store projection with an
issued gate certificate also checks the final PEM bundle against the gate's
64 KiB file limit before G commits. Two individually valid lists can exceed
that aggregate limit; refusal rolls back the candidate and its newly signed
lists. The real control and agent writers enforce the same encoded limit before
changing files or reserving a generation.

Public preflight uses the writer's exact PEM encoder and the fixed 138-byte
P-256 PKCS#8 representation produced by Go, including its 32-byte scalar and
65-byte public point. It neither obtains the agent's key nor generates a
substitute under the publication lock. Tests compare actual marshaled keys and
signed bundles on both sides of the bound. This size check supplements the
existing role, certificate, list and freshness validation; it does not replace
them. Maximum-shape resource and full integration acceptance remain required.

The edge format is [the existing edge contract](edge-contracts.md). Store
projections carry only that store's canonical users, quota/state information,
master hash, mail-crypt material and permitted public TLS material. Mailbox
addresses use the edge schema's canonical local-part/domain rules and must be
unique even when their mailbox IDs differ. Store leaf
SANs must match the published gate name. Agent and edge Dovecot TLS objects use
separate typed envelopes. Fixed schemas reject unknown, duplicate, missing and
unexpected null fields, invalid integers and mismatching counts/checksums.

Producer provenance is checked against serialized projections, using the exact
DER returned by the same signing transaction. A still-valid older signed list
must be refused even when it is relabeled with the new G and the checksum and
counts are rebuilt correctly. The consumer's signature checks cannot establish
this provenance on their own.

### Bundle of the role filter

A server with the role `filter` gets the bundle `filter`, version 1
(`internal/desiredstate/filter.go`, pklnx/nuntius#159). Its envelope is like that of a
store, without a store ID, and at most 8 MiB. Every member is mandatory.

| Member | Content | Read by |
|---|---|---|
| `gate_name` | `<server>.filter.nuntius.internal` | #160 |
| `mail_name` | as in the edge's file | #165, #166 |
| `domains` | `id`, `name`, `active`, `sending` | #163, #165 |
| `alias_domains` | `name`, `domain_id`, `active`, `sending` | #163, #165 |
| `dkim_keys` | `domain`, `selector`, `private_key` (RSA 2048, PKCS#8 in PEM): the key in use of a domain or alias domain, also while its sending is off | #160, #163 |
| `external_aliases` | `domain_id`, `local_part`: active aliases that lead outside. Not where they lead | #165, #166 |
| `trusted_senders` | `domain_id`, `network` | #165 |
| `certificates` | 0 to 2: purpose `gate` for `gate_name` (#160), purpose `filter` for the filter gate's way to the quarantine (#167) | #160, #167 |
| `trust` | the anchor `service` and its list | #160, #164 |

**Who gets a private key.** Only the answer to a server that has the role at that moment
holds DKIM keys: control reads the role from the locked row at every request. New and old
keys never leave control. The stored publication has the sealed rows, so all bundles of a
generation fit together; `Bundle` opens them in memory. No key is in a log or an error. A filter that has had
a key keeps it, so taking the role away is not enough after a theft
([operations](../operations/mail.md#after-the-theft-of-a-key)).

**What cannot stop the publication:**
- A DKIM or SRS key that does not open is left out, and control logs ERROR with the
  domain, the selector and the row (`dkim/<id>`, as in `dkim show`). Everything else goes on.
  Mail that needs this key waits.
- 0.2.0 had no limit for servers with the role filter. An edge gets the first 8 that have
  joined, by ID, and control logs WARN.
- Every value that a command and the database accept, both formats accept
  (`TestSendingValuesAgree`).

**The certificate of a gate** belongs to the role in its DNS name. The certificate of a
filter gate never goes into the bundle of a store.

**A bundle `filter` that cannot be built or is too large** (pklnx/nuntius#160) is left out,
and control logs ERROR with the server. The rest of the generation is published: an edge
never waits for the filter's data.

### Bundle edge-gate

Every edge gets it, with or without a filter (pklnx/nuntius#160): the certificate of purpose
`edge`, with which the edge gate goes to a filter gate, the anchor `service` and its list.
Its envelope is that of `edge-dovecot`. It has a kind of its own because another program
on the edge uses it: edge Dovecot never sees it. The addresses of the filter gates are in the edge's own bundle.

**Version of the stored source.** `schema_version` is 3 (migration 00012). A row of version
1 (0.2.0) or 2 is not served: control makes a new generation at once, so an agent never
finds a new kind at a generation that it knows.

## Daily renewal and pull readiness

Only the desired-state worker performs daily logical publication after bootstrap.
The control gate writer continues immediate material reconciliation, but its
hourly tick does not start another publisher. Duplicate wake-ups do not create G;
a due renewal creates a new G and signed material with identical source rows and
cached master hash.

A new pull is unavailable while source is dirty or missing. Once publication age
reaches the existing 23-hour renewal threshold, new pulls wait for the committed
successor. This conservative readiness rule also applies after restart and after
an invalid daily candidate with otherwise unchanged rows. Existing agents retain
last good state under their separately signed freshness rules; no old G is
relabeled as fresh. Reviewers must explicitly assess this due-boundary behavior.

## Operator configuration

`server configure <name>` accepts `--store-gate-ipv4`, `--store-gate-ipv6` and
`--edge-gate-ipv4`. At least one address is required. The command and publisher
read canonical comma-separated CIDRs from `NUNTIUS_MESH_PREFIXES` and
`NUNTIUS_EDGE_PRIVATE_PREFIXES`; missing allocations authorize no addresses.
Agents and their future status reports cannot assign these values.
Edge addresses must additionally be private IPv4 addresses (RFC 1918), matching
the publisher's validation. Public and shared CGNAT space is refused before any
configuration, audit or revision change, including a combined store/edge update.

A configured store is created in joining state and receives the lowest available
four-port base in 20000..29996 before initial health. P, P+1 and P+2 route to
7143, 7110 and 7024; P+3 is unused. Same-value retries preserve state. The wider
database format permits aligned bases through 65532; that does not widen
publication's approved allocation range.

The command may correct the gate addresses of a store, also of an active one with
mailboxes (pklnx/nuntius#43). Port, gate name and state stay; the command has no
option for them. The new address must be free and inside the mesh allocation: an
address of another store, also of one on a removed server, is `already exists`.

- For an active store, a call that sets or removes a store address must cover every
  address the store has now: give it again, or remove it with
  `--remove-store-gate-ipv4` or `--remove-store-gate-ipv6`. A call that leaves one
  out is refused, and the message names it. Otherwise a correction of the IPv6
  address would silently drop a working IPv4 address. A call with only
  `--edge-gate-ipv4` does not touch the store.
- A joining store has no route yet, so for it an address that is left out is
  removed, as before.
- The last address cannot be removed. The same address cannot be set and removed in
  one call.
- When the address of an existing store changes, the audit row `server.configure`
  has the store's `state` and the addresses `old_gate_ipv4`, `old_gate_ipv6`,
  `gate_ipv4` and `gate_ipv6` (empty for none).

Changes of a published edge identity are refused. If one call changes both a store
address and a published edge address, nothing is written.

An edge identity becomes immutable when a successful publication captures that
edge's configured address. A durable per-edge marker is committed with the source,
head and signed lists; it is not inferred from another server's earlier G.
New edges can be corrected before their own first publication, including after a
failed candidate. Same-value retries remain valid after publication.

## Measured publication limit

The bounded local preflight is reproducible with:

```sh
go test -run '^$' -bench '^BenchmarkPublicationMaximum$' -benchtime=1x -count=1 -timeout=180s ./internal/desiredstate
```

It creates its own disposable database, runtime-generated keys and certificates,
20,000 mailboxes, 19,960 aliases and 59,880 targets. Seeding uses small transactions
to respect PostgreSQL advisory-lock capacity and keeps each alias with its targets
in the same transaction. It does not alter database settings or production limits.

This is one stress topology near the row limits, not a claim that 64 edges are
normal deployment size or the maximum possible server count. It measures
configuration publication, not live message throughput. Each result reports how
many edge objects were actually rendered and whether the transaction committed.

Before optimization, one edge published in 1.24 seconds and 64 edges timed out.
The cancellation fix stopped subsequent rendering at the deadline rather than
continuing for 21.29 seconds. Parser and index improvements alone reached about 9.9 seconds, but a repeat
still failed at 10.21 seconds after rendering all 64 edges. Bounded two-server
validation then completed the same case in about 5.54 seconds locally. Two final
repetitions completed in 6.20 and 7.13 seconds, each rendering all 64 edges and
committing. The test process peak was 143,208,448 bytes (about 137 MiB). This is not
native or concurrent-workload acceptance. CPU/memory/lock fairness under the
prescribed workloads remains an open acceptance requirement.

Every recipient still runs the complete shared `edgereplica.Encode`/`Validate`
contract. No source, recipient, count, checksum, signature or provenance check is
skipped. Improvements target repeated field reflection, parser allocations,
map growth and the extra provenance decoder's redundant mailbox/user decoding.
The field table contains only the finite code-defined schema; it never caches
input data. Index capacities come from arrays whose record bounds were checked.

The pinned Go 1.27 toolchain uses the standard streaming token API. Go 1.26 retains
a compatible decoder selected by a build constraint; the module's minimum version
and toolchain pins are unchanged. Both implementations are compared with a frozen
pre-optimization decoder, including acceptance and decoded values. The corpus
covers missing/duplicate/unknown fields, escaped and case-sensitive names, invalid
UTF-8, nullable fields, trailing data and integer syntax/overflow. Existing full
replica and publication tests continue to exercise semantic validation. Deliberate
case folding, omitted presence/duplicate checks and other-generation DER acceptance
must make their regression tests fail.

Peak process RSS from this local test includes its fixture setup and is not a
native cgroup measurement. Successful preflights do not close maximum publication,
concurrent-reader/CLI fairness, two-architecture resource or independent review
gates. The ten-second transaction deadline and memory limits remain unchanged.

The native Compose harness now runs the same one/64-edge benchmark in separate
control-budget containers through `scripts/publication-resource-test.sh`, using
the verified Nuntius image, its existing private database network and disposable
databases. Each fixture has 256 MiB, two CPUs,128 PIDs, a read-only root and no
key/material mounts. It reports publication CPU, process RSS and actual cgroup
peak, refuses OOM events and requires every edge projection to complete. These
checks passed on both native architectures in CI44353700798. With64edges,
amd64 committed in6.406seconds using11.911CPU-seconds and131,174,400bytes
cgroup peak; arm64 committed in5.247seconds using9.786CPU-seconds
and127,037,440bytes. Both rendered all64objects without OOM or restart.
A deliberately impossible one-byte measured-peak threshold made both native
jobs fail the resource assertion in CI44356385188; reverting it restored the
exact real implementation tree. The actual container limit stayed256MiB.
These publication-only results do not establish concurrent reader/CLI/hash/export
fairness or future HTTP admission behavior.

The native harness also runs `BenchmarkPublicationOverlap/edges-64` in a fresh
container with the same budget. It retains two actual encoded edge objects while
publishing and running real hash/export work plus20competing operator changes.
Each operator has its own Store/pool, as a CLI invocation does. It reports all20
latencies and their empirical95th percentile, actual SQL-observed lock timing
bounds, source-revision lag, CPU and whole-cgroup peak. These are function-level
operations in one process: separate CLI runtime/startup overhead and future HTTP
admission, socket buffers and response retirement are later integration work.
Retained response sizes are measured, not assumed to equal their8MiB upper limit.
Controlled native results on the combined final head are still required.

Since pklnx/nuntius#119 these runs must pass with 500 mailboxes and 500 aliases;
the size above is reported only, on `main` only (`agent-api.md`, "Resource
acceptance fixture"). With 500 mailboxes the memory limit no longer sees a
publication that keeps its 64 rendered objects, so `BenchmarkPublicationMaximum`
counts them: at the last one at most two may still be in memory.

## Acceptance still required

The current recovery tests cover validation without recipients, inactive rows,
joining configuration, SAN binding, other-generation DER substitution,
unprepared CA changes, daily readiness/restart and stable source/hash behavior.
Configuration regressions cover private/public/family/allocation boundaries,
same-value retries, duplicate store addresses, role refusal, joining allocation
and address changes of active stores: the next publication's routes, addresses
left out or removed, concurrent calls and a swap. Revision exhaustion tests cover ordinary writes,
both PKI write APIs and bootstrap; logical-generation and each anchor's CRL exhaustion preserve
the committed head, publication and all signed lists, including after restart.
Schema acceptance now exercises every new table, constraint pairs and whole
migration reversal. Writer coverage includes all20ordinary entry points,
standalone PKI/bootstrap, rollback, lock ordering, publication races, backend
death and notification reconnect. Store projection tests cover own-user isolation,
empty/disabled/inactive users, forbidden roles, strict wire fields and the8MiB
object boundary, canonical/unique mailbox addresses and their length boundaries.
The actual registered server-configure CLI has flag/environment, allocation,
no-op and refusal-state regression tests. Actual production mutations distinguish regressions from passing
fixtures; the reports on PR139 preserve each negative and exact restoration.
Final encoded gate-file bounds now have real signed near-limit write/read and
publication-rollback tests. An all-role server also verifies deterministic,
separate public TLS material and the256KiB TLS-object boundary.
Concurrent resource/lock fairness, remaining contract reconciliation,
two independent reviews and final exact-head CI remain
open. Later parts retain HTTP admission, agent and complete mail-flow acceptance.
See the issue's seven Done-when items for closure; this document is not approval.
