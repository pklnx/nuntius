# Public mail TLS state

Control keeps the certificate for mail TLS, gets it from the ACME issuer or takes
imports from the operator, and answers each edge what to do (pklnx/nuntius#6,
part 1: pklnx/nuntius#97, part 2: pklnx/nuntius#98). The responder for the CA's
validations (part 3: pklnx/nuntius#99) and the part of the agent that asks (part 4:
pklnx/nuntius#100) and hands the certificate to Postfix and Dovecot (part 5:
pklnx/nuntius#101) are there, and the template gives control [its way
out](#the-way-out) (part 6: pklnx/nuntius#102). How to operate it:
[Public mail certificate](../operations/tls.md).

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
FIFO, device or multiple hard links), at most 64 KiB. `--bundle-stdin` reads the
same bundle from a pipe and refuses a terminal; it cannot check the source's owner
or mode, everything else is the same. The bundle contains exactly one
unencrypted P-256/P-384 ECDSA or RSA2048–4096 private key and a leaf-first chain
of at most five certificates. Every configured name must be covered and no extra
SAN is permitted. Wildcards, IPs and internal identifiers are refused. Signatures,
issuer ordering, CA constraints, key usage, validity and key pairing are checked
locally. An omitted terminal root is allowed. Operators remain responsible for
client trust and supplying needed intermediates; import installs no trust root
and performs no AIA, OCSP, DNS or other network lookup.

Import persists `mode=imported`; the worker never overwrites it. Explicit
configuration reselects the requested mode and increments the configuration
revision. Another mode or other names also raise the epoch and cancel the pending
order. The old selected
certificate stays and is still delivered, under its own names; status marks
changed names as a pending replacement. Status includes public identity, expiry,
schedule, T, the content ID and the edges' reports, never keys or raw upstream
errors.

ACME mode requires explicit terms agreement: `--agree-terms` must be exactly the
URL that the issuer names now, else nothing changes. There is no
operator-controlled directory URL, and nuntius never fetches the document. The
stored agreement is the URL and the time: the URL carries the document's version.

## The ACME client

`internal/acmeclient` is the only code that talks to the issuer, Let's Encrypt. It
uses `golang.org/x/crypto/acme` for the protocol and adds the bounds:

- Every request goes to `https://acme-v02.api.letsencrypt.org`, port 443. The
  transport refuses any other scheme, host, port or user info, whether it comes
  from a redirect or from a URL in an answer. No proxy variable is read.
- The name is asked only at `NUNTIUS_ACME_RESOLVER`, never at the system's resolver.
- The roots come only from the image's `/etc/ssl/certs/ca-certificates.crt`, read
  by path, so `SSL_CERT_FILE` and `SSL_CERT_DIR` add none. The minimum is TLS 1.2.
- A request ends after 30 seconds and an answer after 1 MiB. Only a refused nonce
  is repeated at once, at most three times. The worker decides about everything
  else. `Retry-After` counts up to 24 hours.
- An error gives a fixed code and the type of the problem document. Its free text
  is neither stored nor logged.

Without the variable `serve` starts no worker, and `tls terms` and
`tls configure` in ACME mode refuse.

## The way out

In the template `nuntius` and `control-unbound` share the network `control-egress`
(network 9), the only one of the control role that is not internal. No other
container is on it, nothing is published, and neither of the two listens there.
`NUNTIUS_ACME_RESOLVER` names `control-unbound`. That makes ACME possible, not
active: without a profile in the mode `acme` the worker asks nobody.

`control-unbound` runs the image's configuration, which refuses every name, and
[`deploy/control/unbound.conf`](../../deploy/control/unbound.conf):

- It opens the issuer's name and the names below it.
- It checks DNSSEC with the root anchors of the Debian package in the image. A wrong
  signature gives `SERVFAIL`.
- It takes private, link-local and other special addresses out of every answer, also
  IPv4 addresses written as IPv6, and asks no name server at such an address. So no
  answer leads `nuntius` to a private network, this host or a metadata service.

| Who tries what | What stops it |
|---|---|
| The issuer, or someone between, with a redirect or a URL to another host | The client's transport, before a name is asked |
| Someone who controls DNS answers | DNSSEC where the zone is signed, the address filter of the resolver, and the issuer's TLS certificate |
| Someone who has taken over `nuntius` or `control-unbound` | Only the host's firewall: Docker cannot filter by address or port. [`deploy/control/egress.nft`](../../deploy/control/egress.nft) leaves port 443 to the one and port 53 to the other, to public addresses only |

The firewall file is recommended to the operator, not required, and `nuntius` cannot
check it ([Limit control's way out](../operations/tls.md#limit-controls-way-out)).

The account key and the certificates' keys are in the database, sealed under the KEK;
only `nuntius` mounts the KEK. They are in no argument, environment variable or log.
The agent of an assigned edge gets the certificate's key and the key of the current
challenge, never the account's.

Tests: `scripts/acme-test.sh` asks the resolver with exactly this file,
`scripts/compose-egress-test.sh` (test 26) checks the network in the template, and
`scripts/egress-firewall-test.sh` loads the firewall file as shipped into a network
namespace that plays the host.

## The ACME worker

`serve` runs one worker on one database connection of its own. It holds the
session lock 9802, which it only tries, so a second `serve` has no second worker.
It looks at the state at least once a minute and does one step at a time. No
transaction is open during a network call. Everything a step needs is stored
before the step, so after a crash the worker goes on from `acme_order.status`:

| Status | Stored | Next step |
|---|---|---|
| `staged` | Mail key, challenge key and the signed request (CSR) | Order the names |
| `pending` | Order URL, later the challenge with its deadline | Deliver the challenge, wait for the edges, ask for the validation |
| `processing` | All names are authorized | Send the stored request, again after a crash |
| `valid` | The issuer has issued, or does not find the order any more; `last_issued_at` | Download, check, select |

The certificate that is active stays until the selection, which is one
transaction. Every write of the worker compares mode, epoch and order with what
it read: an import or a new configuration in between wins, and the worker's
result is dropped.

- **When**: a third of the lifetime before the end (half for less than ten days),
  and up to a thirtieth earlier at random. At once without a valid certificate,
  or when its names are not the configured ones.
- **Issuance budget**: 56 hours lie between two certificates for the same names,
  so at most 3 in 7 days, where Let's Encrypt allows 5. `tls renew` keeps it;
  `tls renew --new-key` does not. A clock that was ahead cannot stretch it: a
  time of issue in the future becomes now.
- **Failures**: the waits are 1, 10 and 100 minutes and then 24 hours, plus up to a
  tenth, or longer when the issuer asks for it. An order that the issuer has
  refused, or lost before the request for the certificate, starts again as `staged`
  with the same keys.
- **A 404 after that request** proves nothing: the issuer may have issued and not
  find it yet. The order then counts as issued, also for the budget, and the
  download is tried again with the waits above. Only when the 56 hours are over
  does a 404 allow a new order. A 404 while the order is `processing` counts as
  issued, even if the finalize request was never sent.
- **After an order that the issuer lost**, a new one comes after about four days (56
  hours plus the daily tries); `tls renew --new-key` passes the wait.
- **Edges**: the issuer may ask any edge, so all must report the challenge as
  ready, for up to 10 minutes. If no certificate is valid, or less than a quarter
  of its lifetime is left, the ready edges are enough, once in 24 hours.
- **An edge that is ahead** ([T](#t-and-the-content-id)) stops all of this. Each try
  puts a challenge out and takes it back, which raises T twice, so an old copy of
  control would pass the edges' T by itself within days. While an assigned edge is
  ahead, no order starts, an open one rests, and one WARN says why. No wait is set, so
  the worker goes on within a minute after `tls after-restore`, `server remove` or a
  drop. Servers that get no certificate from this control do not count. For the same
  reason no challenge goes out when assigned edges have reported before, but none in
  the last 10 minutes. That is no failure: the worker logs it once and looks again
  every minute.
- **A refused chain** (it does not match the key, the names or a limit) is dropped
  and downloaded again every hour. After the 56 hours a new order is allowed, so no
  operator is needed. A chain that is not valid *yet* is kept until it is.
- **Keys**: each certificate gets a new key. An order that ended without a
  certificate leaves its key to the next one.
- **Configuration**: `tls configure` clears the wait and the failures, so a
  corrected configuration is tried at once. Other names or another mode also end
  the open order and clear the due time; otherwise the order goes on.

The contact address goes to the issuer once and is not stored. The worker and its
client add no container and stay within `nuntius`'s limits; they hold a few keys
and one answer of at most 1 MiB, one connection to the database and one to the
issuer.

`scripts/acme-test.sh` runs the production image against Pebble, Let's Encrypt's
test server, on an internal network, and records every host and name that
`nuntius` and its resolver contact. No test reaches Let's Encrypt.

## The acceptance on the whole template

`scripts/tls-acceptance-test.sh` (pklnx/nuntius#103, job `tls` in CI) runs
`docker-compose.yml` with the profiles `control`, `edge`, `acme` and `store`, enrolled as an
operator does it. Its override `scripts/testdata/acme/acceptance.yml` changes two things: which
CA `nuntius` trusts for the issuer, and with which root zone `control-unbound` begins.

**The test's Internet** is one container without a Docker network, joined to the host by a
veth pair: name server, issuer (Pebble behind a front) and a mail client. Its addresses are
documentation addresses, because `control-unbound` takes private ones out of every answer. So
`nuntius` and its resolver leave through their bridge, forwarding and NAT as on a server, and
validation and mail clients come in through the published ports.

**The block.** Before the template starts, the script loads an nftables table that drops
everything the host forwards except the ways above, and tests it: foreign addresses, which
end in the same container, answer without the table and not with it. The shipped
`deploy/control/egress.nft` is loaded next to it, unchanged.

**Shown:** no login before the first certificate; the first certificate and a renewal on 25,
465, 587, 993 and 995 over IPv4 and IPv6, by chain, names and Pebble's serial; a validation over
each family for both certificates (in about 1 of 50 runs Pebble reuses one of them at the renewal,
and the test says so); a logged-in IMAP and SMTP session that live through the renewal; and who contacts
whom, as a closed list. For that list one recorder stands on the host's side of the
bridge `nuntius-egress`, from before the first container starts, and one in each network
namespace of `nuntius` and `control-unbound`, for `lo` and `control-private`.

**Not shown:**

- the first packets of the two containers on `lo` and `control-private`: Compose makes the
  namespace together with the container, so no recorder can be there before.
  `scripts/acme-test.sh` shows them for the same image in a namespace of its own;
- the way from `nuntius` to the issuer over IPv6: it may take either family, and took IPv4 in
  the runs so far;
- the date of the automatic renewal: the test orders with `tls renew --new-key`. The date is
  covered by unit tests;
- the real Let's Encrypt. That is a manual check by a person.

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
certificate.

After a restore, an edge refuses every answer, a challenge too, until T has passed
the last T it saw. `tls after-restore` raises T once, to one above the highest that
an existing edge reports, if an edge is ahead or has seen other content under the
same T. It changes nothing else: not the content, the T of a drop, the order or the
worker's waits. It refuses a report more than 1,000,000 ahead, which no history of
one deployment can reach, so an edge that lies cannot use T up.

The restored database also gives certificate versions again, and imports before the
command already use them. So a version is not unique over a restore, and nobody
compares it with one from before: the edge forgets the numbers that come again
([agent](agent.md#public-tls-pklnxnuntius100)), and `tls status` does not count the
versions of an edge that shows a conflict or a higher T. Such an edge, like every
assigned edge whose services have another version than the active one, gets a line
`waiting`. If `agent_status` has had no report of the role `edge` for five minutes, the
line says so: an agent that refuses G sends none.

**Control never does this by itself.** The refusal is what protects the edges from an
old copy of control that somebody starts by mistake: it would hand out an old
certificate, perhaps with a key that has leaked. Control cannot tell such a copy from
a restore that is meant, and an edge can only tell that T went back. So an operator
says it ([Restore a backup](../operations/tls.md#restore-a-backup)). Only then
assign or drop edges: a drop made before stays without effect on an edge whose
certificate has a higher T. An import before it is fine: the edge then goes straight
to that certificate.

Without an operator, T rises only through the ACME worker, which rests while an edge is
ahead, and by one when `serve` starts with a new version of the content ID's formula.

Control does say it: `tls status` begins with `attention edge …` and `--check` fails
while a server that is not removed is ahead in this sense.

Delivery has no clock. An expired certificate, or one with the names from before
a configuration, is still delivered: the challenge that replaces it travels in
the same answer. Only an import checks dates. A challenge carries its deadline
and the edge judges it by its own clock. The edge does not let an expired
certificate replace one that is good by that clock.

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
and Dovecot have ([agent](agent.md#public-tls-pklnxnuntius100)). A certificate that
only reached the edge is not reported as applied. Reports change nothing in control.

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

## The front on port 443

Let's Encrypt validates a name with TLS-ALPN-01 (RFC 8737): it connects to port
443 of the name's address, and the edge must answer with a certificate that
control made for this one validation. Browsers of the web pages will come to the same port.
Two containers cannot publish one port of one address, so one container has it:
`edge-front`, with the command `nuntius front` (pklnx/nuntius#99, pklnx/nuntius#220).

It reads the first message of a connection, the ClientHello, and then decides:

| First message | What happens |
|---|---|
| The only protocol is `acme-tls/1`, and the challenge has the name | The front answers the validation itself |
| Any other with a name, also a validation of a name that the challenge does not have | The connection goes to the next hop unopened, from its first byte on |
| No name, no TLS, more than 64 KiB, or not complete within 5 seconds | The connection is closed |

The front has no key of a web name, so it cannot read what it passes on. It sends nothing
before it has decided. Who is not answered sees a connection that is reset, no TLS alert and no
certificate.

**The next hop is not there yet.** The way through the gates of edge and control comes as the next part of
pklnx/nuntius#220, as `Options.Next` of `internal/acmeresponder`. It gets the client's address, for
the PROXY header. Until then the connection is closed right after its first message and holds no
place. It is the same when the next hop refuses. A next hop that does not answer at all holds one of the
64 places for web connections for 5 seconds; then the connection is closed.

**Two profiles,** next to `edge`. The command reads them from `COMPOSE_PROFILES`:

| Profile | Port 443 |
|---|---|
| `acme` | open only while there is a valid challenge, and only validations are answered |
| `front`, with or without `acme` | always open |
| neither | not published: a server that only imports certificates and shows no web pages |

With `docker compose --profile front` alone `COMPOSE_PROFILES` is empty, and the front does as with `acme`.

Compose does not remove a container whose profiles are no longer named, also not with
`--remove-orphans`. So who takes `front` out and has no `acme` there either also removes the container.
Otherwise it goes on, with port 443 open:

```sh
docker compose rm --stop --force edge-front
```

The agent (pklnx/nuntius#100) puts the challenge into the volume `edge-acme` (the container's
name until 0.3.0), which the front mounts read-only: `challenge.json` (0400) first, then
`generation` (0444). Both are in a directory of uid 65532 with mode 0700. To end
a challenge, the agent removes `challenge.json` and raises `generation`. The
front looks once a second.

**With the profile `acme` alone, port 443 is closed unless a valid challenge is there.** The process
then has no listening socket at all. It opens the port on its two fixed addresses, both or
neither, and closes it when the challenge is removed or replaced by something it
refuses, at the challenge's deadline, and at the latest one hour after it read
it, so a host clock that is behind does not keep it open. Closing the port also
closes the open connections. With the profile `front` the port stays open, and at the same moments
only the answers to validations end.

It accepts a challenge only if all of this is true; otherwise it answers no validation
and the status says `challenge_refused`:

- one P-256 key, and one to ten certificates of at most 4096 bytes for it;
- each certificate has exactly one name, its own, and is no CA;
- each has the critical `acmeIdentifier` extension with 32 bytes, and no other
  critical extension that Go does not know.

The front does not know the configured names. Control and the agent compare
the challenge's names with them.

After the handshake of a validation the connection is closed; no application data is
read.

**Places.** Every connection is accepted at once, so none stands in the kernel's queue
before a validation. There are two kinds of places:

- 64 for connections whose first message is still coming or whose validation is being answered, each
  for at most five seconds in all. **If all are taken, the oldest connection is closed and the new one
  stays.** So nobody can hold these places with silent connections. A validation fails only if 64
  others come after it before it is done, which takes a few round trips.
- 64 for connections that are passed on. A further one is closed after its first message. They are
  never closed for another one, and a validation does not need such a place.

One IPv4 address or IPv6 /64 has at most 16 places of both kinds together. 16 is enough for the CA:
it validates from several addresses, and
one of them asks for at most the ten names of a certificate at the same time.

A connection that is passed on ends when both sides have ended it, when one of them breaks, or after 30 seconds
without a byte in either direction. **It keeps its place until the other sides have taken every byte** that the kernel
still holds for them, and at the end of the 30 seconds it is reset and the kernel drops them. Otherwise
clients that never read could leave any amount behind, outside the places and the memory limit. Each has 4 KiB to copy and at most 32 KiB of socket buffers for each direction and side,
which Linux doubles ([the limits](architecture.md#every-limit)).
Connections are counted in the status and never logged.

**Status:** `GET /status` on `/run/nuntius-acme-status/status.sock` (0600 in a
0700 volume, `edge-acme-status`) gives one JSON object with exactly these fields:

| Field | Content |
|---|---|
| `schema` | 1 |
| `listening` | whether port 443 is open and the front answers the validations of the challenge it holds |
| `order_epoch`, `challenge_id`, `expires_at` | the challenge it holds, 0 and empty without one; `challenge_id` is the digest that the agent reports to control |
| `refusal_code` | why `listening` is false: `waiting` (no challenge), `challenge_refused`, `expired`, `not_listening` (the port cannot be opened; tried again every second), `stopped`; otherwise empty |
| `counters` | `answered`, `passed` and `refused` connections since the start |

**Health:** `nuntius healthcheck --acme-status-dir /run/nuntius-acme-status` is
green when the status socket answers, also with port 443 closed, which is the
normal state with the profile `acme` alone. It is red when there is no answer, and on `not_listening`.

**Addresses:** `--listen` takes the container's own addresses and `--published`
the host addresses that Docker publishes the port to. The command refuses a
wildcard in either (exit 64), because Docker would then publish 443 on every
interface.

**What remains possible:**

- `edge-front` is on `edge-public`, like Postfix and edge Dovecot. Someone who takes over the
  process could open connections to the outside, and could answer a validation
  that they started themselves for a name that points to this edge. These
  connections leave from the edge addresses that SPF names, so it could send mail
  that passes SPF. The firewall file of the edge, `deploy/edge/egress.nft`, stops all of them
  where the operator [loads it](../operations/mail.md#load-the-firewall-file). Its `dns:` in the
  template keeps Docker from passing its questions for names on to a name server, which the
  file could not see. What is left is an answer to a client. The process holds no
  mail key, no key of a web name, no password and no path to another role.
- One client cannot fill the places: it gets 16. Four or more
  addresses (for IPv6, four /64) can. For the first 64 places they must open 64 new connections
  within the few round trips of a validation, again and again: from about 200 to 640 a second, depending
  on how long the validation takes and how busy the front is. Then it fails, and the next try has a new challenge. The 64 places for web pages they can hold for
  as long as they like, with one byte in 30 seconds on each connection. The web pages are then not reachable; mail and
  validations go on. Where Docker hides the
  clients' addresses (no DNAT), all clients share the 16, and one can fill them.
- The front sees the name in a first message, as everybody on the way does.
