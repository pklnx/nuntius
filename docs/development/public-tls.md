# Public mail TLS state

Part 1 of #102 (#146) provides local sealed
state, operator import and the shared canonical encoder. It activates no ACME
worker, network route, resolver, agent delivery, listener or mail TLS service.
The maintainer approved network decision Q-A1 (#102, comment 7006830557);
parts 2–4 and their integration/review gates remain separate.

## Operator commands

Configure the one deployment profile with one to ten DNS A-label names and one
to 64 existing joined edge server IDs:

```sh
nuntius tls configure --mode imported --dns-name mail.example.org --edge 1
nuntius tls import --bundle-file /private/mail-bundle.pem
nuntius tls status
```

The file must be a regular, owned, private file (no group/other access, symlink,
FIFO, device or multiple hard links), at most 64 KiB. It contains exactly one
unencrypted P-256/P-384 ECDSA or RSA2048–4096 private key and a leaf-first chain
of at most five certificates. Every configured name must be covered and no extra
SAN is permitted. Wildcards, IPs and internal identifiers are refused. Signatures,
issuer ordering, CA constraints, key usage, validity and key pairing are checked
locally. An omitted terminal root is allowed. Operators remain responsible for
client trust and supplying needed intermediates; import installs no trust root
and performs no AIA, OCSP, DNS or other network lookup.

Import persists `mode=imported`; no scheduler may overwrite it. Explicit
configuration reselects the requested mode, increments configuration revision,
epoch and independent TLS sequence T, and cancels the superseded pending order.
The old selected certificate remains present; status marks changed names as a
pending replacement. Status includes public identity, expiry, schedule and bounded
per-edge observations, never keys or raw upstream errors. No actual agent
observations exist until part 2 is integrated.

ACME mode requires explicit terms agreement. The
part-boundary decision (#146, comment 7004507447)
and part 3 handoff (#148, comment 7004508044)
keep missing metadata fail-closed. In this local-only part the CLI
has no trusted current issuer terms document metadata. Consequently
`tls configure --agree-terms` returns `current issuer terms metadata unavailable;
ACME configuration refused` before any state mutation. Part 3 must supply the
reviewed issuer metadata source. There is no operator-controlled terms URL,
directory URL or hash flag and no automatic document fetching. The typed internal
contract records URL, document hash and agreement time together; synthetic tests
exercise it. A terms URL is display metadata and is independent of the future
ACME transport's exact-origin network allowlist. A missing hash is never inferred.

## Sealing, transactions and compatibility

Migration `00007_public_tls.sql` adds singleton profile/account/current-order
state, normalized edge assignments, immutable public certificate records and
one bounded observation per assigned edge. Optional `acme/account`,
`acme/challenge` and `tls/edge` keys use the existing AES-GCM sealer. Its AAD binds
name, exact version, KEK ID and public SPKI. Account/challenge keys are P-256.
No plaintext private key or hydrated delivery JSON is stored in SQL.

Selected certificate/order references name exact immutable versions. A higher
staged key is never implicitly selected. The six-name internal-PKI SQL/keyring
view and base publication version map stay unchanged. TLS-only writes do not
change G, dirty core source state or cause repeated CRL signing.

Import constructs its immutable candidate outside the write transaction. It
checks every assigned recipient's exact serialized response, then takes the
existing bootstrap shared lock before `(9801,0)`. Under that lock it compares
the complete profile, recipients, order, scheduler state and version snapshot,
rechecks current joined/nonremoved edge membership and verifies the prepared
candidate's exact persisted-byte and prepared-validity digest. Changed snapshots,
exhausted counters, oversized candidates or any supplied certificate outside its
validity interval at the fenced check refuse without changing mode, T, epoch, active/pending
references or schedules. Transactions and their lock waits have ten-second deadlines. No file, HTTP or DNS work occurs inside them. Import and configuration
write bounded audit events in their transaction.

Rollback refuses a nonempty public TLS profile, certificate/account or optional
key history. It cannot silently erase installed keys or local configuration.
Immutable history is retained; this part introduces no purge policy.

## Shared exact encoding

`internal/publictls` owns canonical leaf-first PEM, canonical unencrypted PKCS#8
PEM, version-one JSON and fixed native selector encoders. Limits are checked on
actual encoded bytes before selection, not input size or DER estimates:

| Artifact | Maximum bytes |
| --- | ---: |
| Chain PEM | 32768 |
| Private key PEM | 8192 |
| Complete response, including metadata/challenges/digest | 131072 |
| Postfix combined key then chain | 40960 |
| Fixed selector/include | 4096 |
| Each challenge certificate DER | 4096 |

The digest covers canonical JSON with the hash field excluded. The consumer
rejects alternative encodings, duplicate/unknown/omitted fields, malformed
material and mismatching hashes. Producer preflight also uses that same encoder
to reserve the maximum admissible future metadata/challenge shape, one recipient
at a time. The exact final envelope is checked again for each future T-producing
operation. The SQL public-chain storage ceiling is the bounded 64 KiB parser
ceiling: the shared **producer** validator enforces the narrower 32 KiB delivery
limit. This deliberately makes bypassing producer validation detectable as a
forbidden committed promotion, even while the intact consumer still refuses it.

The fixed slot0/slot1 native encodings are a contract for part 2, not installed
files. Challenge field admission and reserve sizing are present; actual RFC8737
challenge production/verification, authenticated API routes, agent journal/file
writes, reload and private/public native observation remain later-part work.

## Export, restore and resources

Export preserves the existing encrypted format and all immutable sealed history.
History reads use 16-row pages from one repeatable-read snapshot; SQL rejects
large fields before driver allocation. The aggregate inner JSON is at most
704 KiB and exact final PEM at most 1 MiB. Admission and row authentication happen
before Argon2, output or success timestamp. Oversize history is explicitly refused;
no history is silently discarded. Restore authenticates archive and existing
DB history, and restores only a missing KEK against that database. It is not a
certificate-state or full database restore.

Control's hard budget remains 256 MiB and two CPUs. Its production Go soft budget
is reduced from 192 to 128 MiB to reserve memory for a separate CLI process's
serialized Argon allocation. All-role totals, Postgres and all other roles are
unchanged. The existing native API resource script retains its
64-edge publication/two actual slow-reader/hash/export/20-operator workload and
adds `BenchmarkPublicTLSOverlap`: all 64 assigned edges, a large real signed import,
and actual CLI hash/export/import child processes inside the same enforced cgroup.
It observes the import's real SQL lock contention, selected T/version, operator
latencies, CPU and peak memory/OOM state. Local functional results do not certify
native cgroup capacity. Native amd64/arm64 acceptance, infrastructure negative
proofs, two independent implementation reviews and exact-head CI remain gates.
