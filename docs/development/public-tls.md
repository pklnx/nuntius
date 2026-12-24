# Public mail TLS state

Control keeps the certificate for mail TLS, takes imports from the operator and
answers each edge what to do (pklnx/nuntius#6, part 1: pklnx/nuntius#97). There
is no ACME worker yet and no listener that uses the certificate; those are later
parts of pklnx/nuntius#6. The responder for the CA's validations (part 3:
pklnx/nuntius#99) and the part of the agent that asks (part 4:
pklnx/nuntius#100) are there.

## Operator commands

Configure the one deployment profile with one to ten DNS A-label names and one
to 64 existing joined edge server IDs:

```sh
nuntius tls configure --mode imported --dns-name mail.example.org --edge 1
nuntius tls import --bundle-file /private/mail-bundle.pem
nuntius tls status
```

An edge that is assigned now and still exists must be in `--edge` or in
`--drop-edge`; otherwise `tls configure` refuses and names it. `--drop-edge` takes
the certificate away from that edge, which then offers no login over TLS. The
drop is stored, and it stays until the edge is assigned again. Naming a dropped
edge again is a new drop with a new T. A server that was removed needs neither. `tls import` refuses while no edge is assigned.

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
configuration reselects the requested mode, increments configuration revision
and epoch, and cancels the superseded pending order. The old selected
certificate stays and is still delivered, under its own names; status marks
changed names as a pending replacement. Status includes public identity, expiry,
schedule, T, the content ID and the edges' reports, never keys or raw upstream
errors.

ACME mode requires explicit terms agreement. The CLI has no trusted current terms
of the issuer yet, so `tls configure --agree-terms` returns `current issuer terms
metadata unavailable; ACME configuration refused` before any state mutation.
There is no operator-controlled terms URL or directory URL and no automatic
document fetching. The stored agreement is the URL and the time: the URL carries
the document's version. It is display metadata and is independent of the future
ACME transport's exact-origin network allowlist.

## What control answers an edge

`GET /agent/v1/tls` ([agent API](agent-api.md)) gives one of four states. No
answer at all, an error included, is a fifth case, "unknown".

| State | Meaning | Certificate on the edge |
|---|---|---|
| `certificate` | With chain, key and the certificate's own names | Installed |
| `none` | No profile yet (T is 0), or a profile without a certificate | Kept |
| `not_assigned` | The profile does not name this edge | Kept, and reported as a conflict |
| `dropped` | An operator named the edge with `--drop-edge` | Taken away, if the drop is newer than the certificate; otherwise kept, and reported as a conflict |
| unknown | No answer | Kept |

Only `dropped` takes a certificate away, and only a stored drop gives it. A
restored older database does not know an edge that was assigned after the backup.
Its T can later pass the last T that edge saw, so T alone does not protect it.
Such an edge gets `not_assigned`, keeps its certificate and shows in `tls status`
until an operator assigns it or drops it. An edge that is not assigned gets no
names, key or challenge.

The restored database can also hold a drop that the operator had taken back. So a
drop is stored with its own T, and `dropped` carries it as `dropped_sequence`. The
edge obeys only if that T is higher than the T of the last answer that gave it a
certificate. After a restore, an edge first refuses every answer until T has
passed the last T it saw. Each change raises T by one, for example a `tls import`.
`tls status` shows T and what the edges report, so it takes `observed_T` minus
`tls_sequence` plus one changes. Then assign the edge, or name it with
`--drop-edge` again: a drop from before that point stays without effect.

Delivery has no clock. An expired certificate, or one with the names from before
a configuration, is still delivered: the challenge that replaces it travels in
the same answer. Only an import checks dates. A challenge carries its deadline
and the edge judges it by its own clock.

## T and the content ID

T (`tls_sequence`) numbers what the edges are told. The content ID is a SHA-256
over the facts of it, each with its length: mode, names, assigned edges, dropped
edges with the T of each drop, version and whole chain of the certificate, and the ID of the challenge
(epoch, deadline, names and digests). It holds no key and does not depend on how
the answer is encoded. An edge refuses a lower T, and the same T with another
content ID, as `control_rollback`. So the content must never change without T:

- `tlsWrite` is the one write path in `internal/store`. It compares the content ID
  before and after a write and raises T itself. Callers never touch T. A
  configuration that changes nothing does not raise it.
- `server remove` takes an edge out of the list from outside that path, so it
  raises T in its own transaction, also for a dropped edge.
- The formula has a version, `publictls.ContentVersion`. The profile stores the
  version T was last raised under. When `serve` starts with another one, it
  raises T once, before the agent API listens. A test pins one ID per version;
  a change of the formula needs a new version.

An exhausted T refuses configuration and import, but never `server remove` or
the start of `serve`.

An edge reports with `POST /agent/v1/tls-status` what it last accepted, a
conflict, the state of the challenge and the certificate version that Postfix
and Dovecot have loaded. A certificate that only reached the edge is not
reported as applied. Reports change nothing in control.

## Sealing, transactions and compatibility

Migration `00007_public_tls.sql` adds singleton profile/account/current-order
state, normalized edge assignments and immutable public certificate records.
Migration `00008_public_tls_delivery.sql` adds the formula version, the stored
drop, what the ACME worker must remember, and one bounded report per server; the
report hangs on the server, because an edge that is not assigned reports too.
Migration `00009_public_tls_drop.sql` adds the T of a drop.
Optional `acme/account`,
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
PEM and version-one JSON. Limits are checked on
actual encoded bytes before selection, not input size or DER estimates:

| Artifact | Maximum bytes |
| --- | ---: |
| Chain PEM | 32768 |
| Private key PEM | 8192 |
| Complete response, including metadata/challenges/digest | 131072 |
| Postfix combined key then chain | 40960 |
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

Which files an edge writes is the agent's own decision and no part of this
contract ([agent](agent.md#public-tls-pklnxnuntius100)). Challenge field
admission, reserve sizing and delivery are present; challenge production, reload
and native observation remain later work.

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

## The ACME responder

Let's Encrypt validates a name with TLS-ALPN-01 (RFC 8737): it connects to port
443 of the name's address, and the edge must answer with a certificate that
control made for this one validation. `nuntius acme-responder` does that in the
container `edge-acme`, behind the Compose profile `acme`. A server that only
imports certificates leaves the profile out and publishes no port 443.

The agent (pklnx/nuntius#100) puts the challenge into the volume `edge-acme`,
which the responder mounts read-only: `challenge.json` (0400) first, then
`generation` (0444). Both are in a directory of uid 65532 with mode 0700. To end
a challenge, the agent removes `challenge.json` and raises `generation`. The
responder looks once a second.

**Port 443 is closed unless a valid challenge is there.** The process then has no
listening socket at all. It opens the port on its two fixed addresses, both or
neither, and closes it when the challenge is removed or replaced by something it
refuses, at the challenge's deadline, and at the latest one hour after it read
it, so a host clock that is behind does not keep it open. Closing the port also
closes the open connections.

It accepts a challenge only if all of this is true; otherwise the port stays
closed and the status says `challenge_refused`:

- one P-256 key, and one to ten certificates of at most 4096 bytes for it;
- each certificate has exactly one name, its own, and is no CA;
- each has the critical `acmeIdentifier` extension with 32 bytes, and no other
  critical extension that Go does not know.

The responder does not know the configured names. Control and the agent compare
the challenge's names with them.

**What the port answers:** a handshake goes on only if the client offers exactly
one protocol, `acme-tls/1`, and a name that has a challenge. This is checked
before a certificate is chosen, so every other client gets a TLS alert and no
certificate. After the handshake the connection is closed; no application data is
read. There are at most 64 connections at once, each for at most five seconds.
Connections are counted in the status and never logged.

**Status:** `GET /status` on `/run/nuntius-acme-status/status.sock` (0600 in a
0700 volume, `edge-acme-status`) gives one JSON object with exactly these fields:

| Field | Content |
|---|---|
| `schema` | 1 |
| `listening` | whether port 443 is open |
| `order_epoch`, `challenge_id`, `expires_at` | the challenge it holds, 0 and empty without one; `challenge_id` is the digest that the agent reports to control |
| `refusal_code` | why it does not listen: `waiting` (no challenge), `challenge_refused`, `expired`, `not_listening` (the port cannot be opened; tried again every second), `stopped`; empty while it listens |
| `counters` | `answered` and `refused` connections since the start |

**Health:** `nuntius healthcheck --acme-status-dir /run/nuntius-acme-status` is
green when the status socket answers, also with port 443 closed, which is the
normal state. It is red when there is no answer, and on `not_listening`.

**Addresses:** `--listen` takes the container's own addresses and `--published`
the host addresses that Docker publishes the port to. The command refuses a
wildcard in either (exit 64), because Docker would then publish 443 on every
interface.

**What remains possible:**

- `edge-acme` is on `edge-public`, like Postfix. Someone who takes over the
  process could open connections to the outside, and could answer a validation
  that they started themselves for a name that points to this edge. It holds no
  mail key, no password and no path to another role.
- Anyone can fill the 64 connections during a challenge, and the validation then
  fails. The next try has a new challenge.
- From 0.4.0 the HTTPS front needs port 443 of the same addresses. It then has to
  pass `acme-tls/1` handshakes on to this responder.
