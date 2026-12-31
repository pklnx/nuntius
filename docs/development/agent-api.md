# Agent API and bootstrap boundary

This implements the control-side API of #134,
part 2 of the approved #98 plan (comment 6932447448).
It does not install an agent or transfer credentials for rehashing. A healthy report
makes a joining store active ([Store activation](#store-activation)).
Full native resource and boundary acceptance remains required.

`serve` reads `NUNTIUS_CONTROL_PRIVATE_IPS` and `NUNTIUS_CONTROL_GATE_IPS` as
canonical comma-separated private IP literals, with at most one address per
family. Both are required when either is configured. The Compose template uses
Nuntius's existing fixed `.1.10`/`:1::10` addresses and the control gate's
`.1.20`/`:1::20` addresses. There is no wildcard, subnet, DNS or forwarded-header
trust. With neither variable set, standalone health/CLI use retains only its
health listener. No additional port is published to the host.

The agent listeners bind port 8081 and bootstrap listeners port 8082 on those
exact addresses. The actual TCP peer must be a configured control gate before
any header is read. Agent connections must begin with the existing bounded
PROXY v2 header containing exactly one verified-leaf TLV. Malformed or missing
PROXY closes the socket before HTTP. Bootstrap accepts plain HTTP and never
requires a client leaf or a fresh held list. Gate 7400 provides agent mTLS and
PROXY; 7401 provides the separate bootstrap TLS route. What both listeners share with the
one for [refused mail](architecture.md#the-way-in-for-refused-mail) is in `internal/gatehttp`.

Each agent request verifies the immutable connection leaf against the current
agent anchor and signed list, including expiry, purpose and revocation. The
verified server ID selects a joined, nonremoved row under a short lock. Roles
are read from that row on every request, including conditional GETs. Certificate
issuance repeats these checks in its source-changing transaction. Status selects
and renders outside SQL, then reauthorizes and checks current G in its final
observational transaction. A read authorized before a later removal can finish
its bounded body. No SQL lock or pool connection is held while rendering or
writing to a slow reader.

## Closed wire schemas

Agent requests require `Nuntius-Agent-Release` and `Nuntius-Agent-Schema` headers.
Schema is exactly `1`. Other releases or schemas return 426
([Releases that work together](#releases-that-work-together)).

Every POST is `application/json` with an explicit bounded Content-Length.
Compression and chunked bodies are unsupported. Typed decoding rejects unknown,
duplicate, omitted and unexpected null fields, invalid UTF-8, trailing JSON,
noninteger values and overflow. GETs have no body. Error responses use fixed
codes and never quote a decoder error, CSR, token, database URL or supplied text.

| Listener | Method and exact path | Contract |
|---|---|---|
| 8082 | GET `/join/v1/lists` | Current public signed CRL PEM only, default service; optional distinct known `anchors` names separated by commas; at most 256 KiB; no-store. |
| 8082 | POST `/join/v1/redeem` | `{version,token,csr_der_b64}`, at most 16 KiB, token at most 512 bytes and CSR DER at most 4 KiB. Atomic existing one-use redemption. |
| 8081 | GET `/agent/v1/manifest` | Exact identity, G, compatibility and sorted role byte lengths/SHA-256 values, at most 16 KiB. |
| 8081 | GET `/agent/v1/bundles/{kind}?generation=G` | Current immutable G only; positive canonical signed-int64 decimal; 409 if replaced and 503 if dirty/not-ready. Complete-byte ETag never bypasses authorization. |
| 8081 | POST `/agent/v1/certificates` | `{version,purpose,role,csr_der_b64}`; locally generated public CSR only. 429 `certificate_limit` when the server got four certificates for the purpose in the last ten days (below). |
| 8081 | POST `/agent/v1/status` | `{version,generation,role_digest,components,healthy,error_code}`; bounded observation only. |
| 8081 | GET `/agent/v1/tls` | Edges only. The envelope of [public TLS](public-tls.md) with one of its four states, at most 128 KiB. ETag is `"<tls_sequence>-<content_id>"`; it never bypasses authorization. State that does not verify gives 503, never `none`. |
| 8081 | POST `/agent/v1/tls-status` | Edges only. `{version,tls_sequence,content_id,state,conflict,challenge,challenge_epoch,challenge_id,postfix_version,dovecot_version}`; observation only. Response `{version}`. |
| 8081 | POST `/agent/v1/bans` | Edges only. `{version,reports}` with 0 to 100 bans of this edge. Response `{version,taken,bans}` with the bans of all edges ([Bans](#bans)). |
| 8081 | POST `/agent/v1/mail-status` | Edges and filters only. `{version,queue,data_age_seconds,filter_open,signatures,checks}`, numbers only. Response `{version}` ([Mail status](#mail-status)). |
| 8081 | POST `/agent/v1/refused/claim` | Edges only. `{version}`. Response `{version,try}`: a refused mail to deliver, or null ([Released mail](#released-mail)). |
| 8081 | GET `/agent/v1/refused/piece?claim=C&n=N` | Only the edge that has the try C now. Piece N, from 0, as `application/octet-stream`, at most 1 MiB. Every other question gets 403. |
| 8081 | POST `/agent/v1/refused/report` | Edges only. `{version,claim,results}`. Response `{version}`, also when it comes too late. |

The envelope's `dropped_sequence` is the T of the drop with `dropped`, else 0.
The two public TLS routes are independent of G: they answer while the core
publication is dirty. The answer uses a small-operation lane and the per-server
lane. T, content and sealed keys come from one snapshot, and the keys are read
only for an assigned edge. That snapshot cannot see a revocation that commits
meanwhile, so the certificate is authorized again after the read and before
anything is sent. In a report, `tls_sequence` and `content_id` are those
of the last accepted answer (0 and null without one), and `state` is an answer's
state or `unknown`. `conflict` is empty, `control_rollback` (only with `unknown`)
or `certificate_kept` (only with `none`, `not_assigned` or `dropped`). `challenge` is `none`,
`waiting`, `ready`, `no_responder` or `expired`; epoch and ID are null exactly for
`none`. A version is null for a service that has loaded no such certificate.

The manifest's exact fields are `version`, `deployment_id`, `server_id`,
`generation`, `release`, `compatible_releases` and `bundles`; each descriptor is
`{kind,bytes,sha256}`. Every joined server may read `agent`; only an edge may read
`edge`, `edge-dovecot` and `edge-gate`, only a store may read `store`, and only a server with the
role filter may read `filter`, which has the private DKIM keys
([contents](desired-state-publication.md#bundle-of-the-role-filter)). Existing shared
publication renderers and validators produce the role objects without a second
wire format. Control-only servers receive agent trust, never control secrets.

Redemption returns `version`, `deployment_id`, `server_id`, `agent_cert_der_b64`,
`agent_anchor_der_b64`, `agent_crl_der_b64`, `service_anchor_der_b64` and
`service_crl_der_b64`. All material is public. The client must verify identity,
chain and matching local key before installation; agent-side durable installation
is part 4. Tokens occur only in the bounded body, never the URL or logs.

Certificate purpose/role pairs are `agent`/`agent`,
`edge-dovecot`/`edge-dovecot`, `gate`/`store`, `gate`/`filter` and `edge`/`edge-gate`
(the edge gate's certificate for the filter gate, pklnx/nuntius#160). The existing PKI policy derives
subject, SAN, anchor and server identity. A current same-SPKI/purpose leaf is
reused before day ten, without audit or source invalidation; from day ten a new
leaf is issued and publication becomes dirty. The response is exactly
`{version,deployment_id,server_id,purpose,role,leaf_der_b64,spki_sha256}` and remains
staging material until the matching publication arrives. It contains no key.

The approved top-level status schema left `role_digest`'s nested type unspecified.
The explicit implementation choice, confirmed by the coordinator, is the closed
object `{kind,sha256}` identifying exactly one authorized bundle. Both reviewers
must assess this choice. There is no request server-ID field. Its digest and G
must match that role's actual published bytes and the locked current authorization.

A component is exactly `{component,written_generation,applied_generation,
local_counter,sha256,healthy}`. The vocabulary is finite: agent uses `agent`/`tls`;
edge uses `edge`/`edge-gate`/`postfix`/`unbound`; edge-dovecot uses `dovecot`/`tls`;
store uses `store-gate`/`dovecot`/`tls`/`unbound`. Postfix and Unbound are watchers
and must report `applied_generation:null`; the other components require a positive
applied G no greater than written G. Local counters are independent of G and range
from 1 through 9999999999999999999. At most eight distinct known components are
accepted. Errors are the existing bounded schema enum. No health value defaults
to true. Reports overwrite bounded per-server/per-role observations, with no
heartbeat audit log or source revision change. The response names
`accepted_generation` and `desired_generation`; it says nothing about the activation
of a store.
Once observed, a component must remain in subsequent reports for that server and
role. Omitting it refuses the entire report with HTTP 409 without changing stored
observations. Report an unavailable component as `healthy:false`, retaining its
last known generations, counter and digest; omission cannot reset that history.
What each row is evidence of is in
[agent](agent.md#reports-pklnxnuntius41); `configuration_incomplete` stays in the
schema, but the agent no longer reports it.

## Mail status

What `./nuntius status` shows (`internal/agentapi/mailstatus.go`, `internal/store/mailstatus.go`,
pklnx/nuntius#163). Control keeps the last report of each server in the table `mail_status`: no
new generation, no audit row.

- `queue` is null at a server without the role edge, or while there are no numbers. Else it is
  `{age_seconds,here,outside,untried,no_connection,servers}`. Each of the three groups is
  `{mails,oldest_age_seconds}`, the age at the count. `no_connection` is how many mails of
  `outside` got no connection at all, `servers` to how many different servers there was none.
- `data_age_seconds` is the age of the signed data that the edge works with, null if not known.
- `filter_open`: at an edge that a filter gate of its list answers its gate, at a filter that its own gate
  is open. A server with both roles says yes only if both are. Control notes since when it is so.
- `signatures` is what the filter's clamd says, `{age_seconds,number,made_age_seconds,newest_fail,first_day}`:
  the number of its signatures and their age, both 0 if it names none, whether the newest ones do
  not load, and whether the filter is less than a day old and has not fetched any yet. `checks` is what its rspamd says, `{age_seconds,spam,normal,valkey_down_seconds,lists}`:
  how many mails of each kind are learned, for how long `filter-valkey` has not answered (null if it does),
  and the block lists that are on, each `{name,state}` with the state `ok`, `refused` or `silent`.
  Both are null without the role filter, or if there is nothing yet (pklnx/nuntius#165).
- All times are ages, so a wrong clock of a server does no harm. There is no field for an
  address. An unknown or a missing field refuses the request (400). A server with neither role gets
  403, and so does one without the role edge that sends `queue` or `data_age_seconds`, and one without
  the role filter that sends `signatures` or `checks`.

## Bans

An edge reports the bans that it made itself and gets those of all edges
(`internal/agentapi/bans.go`, `internal/store/bans.go`, pklnx/nuntius#161). The limits are in
`internal/banlist`.

- A report is `{id,network,protocol,guesses,age_seconds}`: a random id of 32 hexadecimal
  digits, a /32 or an IPv6 /64, `imap`, `pop3` or `smtp`, 10 to 100 guesses, and the age in
  seconds, at most 3600, rounded up. One report with a wrong form refuses the request (400).
- `taken` has the ids that control took. `bans` has `{network,seconds_left}` for every ban that
  is not over, rounded down.

What control does with a report, in this order:

| Case | Taken | Effect |
|---|---|---|
| This edge reported the id before | yes | none, also after `ban remove`. So a lost answer changes nothing |
| The network is private or allowed | no | none |
| The network is banned already | yes | none: the ban keeps its length |
| The operator removed the last ban of this network after this one began | yes | none |
| The ban is over by its age | yes | none |
| 2,000 bans are active, or 1,000 from this edge | no | a WARN, at most once an hour. The edge goes on with its ban and offers it again, behind newer ones |
| Else | yes | a new ban, counted from its start at the edge |

**The length** is an hour. It is 4 hours if the last ban of the network ended less than 24 hours
before this one began, and 24 hours if that last one was longer than an hour. After
`ban remove` it is an hour again. A report that is older than two minutes keeps its hour,
whatever was before: the edge had no control for a time, and an outage makes no ban longer.

The whole exchange is one transaction. It holds the server's row and then the lock 16100
(`LockClassBans`), so two edges that report one address at once make one ban, and the limits
hold. The order of the locks is fixed: 9801, server row, 16100. A ban and `ban remove` do not
change the desired state; `ban allow` does, because the networks are in the edge's file.

Rows stay for 30 days after their end, and at most about 100,000 that are over, so a broken
edge cannot fill the disk. The table has the address, never a user name or a password.

## Releases that work together

`agentprotocol.Compatible` is the table: which agents a control of a release serves.

| Release of control | Agents that it serves |
|---|---|
| `0.3.0` | `0.3.0` |
| `dev` (test builds) | `dev` |

- **0.3.0 works only with itself.** An edge of 0.2.0 knows neither version 2 of its file
  nor the switches for sending. Serving both would need a second set of rules for every
  bundle.
- **Each release needs its line,** also a patch release. A release without one does not
  start, neither as control nor as an agent.
- **What happens with another release:** control answers 426. The agent keeps its files,
  and the server goes on with its old data until the revocation lists end, at least 5
  days. No change reaches it
  ([Update of several servers](../operations/agent.md#update-of-several-servers)).

**Which release a server runs** is in `agent_release`: control notes it from a manifest
request and from every request that it refuses with 426, if it changed or after 10
minutes. A refused request is noted at most once a minute for each server, whatever name it
sends, and the first one that works again at once. It needs a certificate that is valid at that moment. It is an observation: no
audit entry, no new publication, and a failure changes no answer. A name with other
characters than `a-z 0-9 . -`, or longer than 32, is noted as `unknown`. `server list` shows it in the
column `RELEASE`, and control logs WARN when a server starts to need the
update, at most once an hour for each server and without the name of the release. `mailbox set`
(state, password, protocols) and `server remove` name such servers on stderr.

## Store activation

pklnx/nuntius#43 (`internal/agentapi/activate.go`, `Store.ActivateStore` in
`internal/store/activation.go`). A store becomes `active` by itself after a
truthful healthy report. No command does it.

The status transaction commits the observation first. If the report is healthy, is
for the role `store` and the server's store is `joining`, the same request then
runs one activation, in a transaction of its own:

1. the desired-state lock `(9801, 0)`, as every source writer;
2. the servers row `FOR UPDATE`, and the certificate, the current list, the join,
   the removal and the role again;
3. the stores row `FOR UPDATE`: exactly one store, `joining`, with an egress port
   and an address;
4. one query for the evidence, so all of it is from one snapshot;
5. the state, the audit row `store.activate` (actor `agent-api`, the gate name, the
   server and G), the source revision and the notification.

The evidence is:

- the source is clean: the published G carries the last change of the source;
- the stored report of the role `store` is healthy, without an error code, at that G;
- `store-gate` **and** `dovecot` are healthy, and have written and applied that G.
  `applied_generation` or `successful_generation` alone proves nothing: both keep
  their value while a component is unhealthy;
- fewer than 64 stores on servers that are not removed are active, because a
  publication cannot carry more.

There is no age limit for the report: the attempt follows it at once. The activation
does not render the publication and does not compare the role digest again; the
status request did that for this G.

The activation cannot run inside the status transaction: that one holds the servers
row, and `server remove` takes 9801 before that row, so the two would deadlock.

**Bounds.** Each lock wait ends after two seconds, the whole activation after three.
It needs a free database slot at once, and never holds two connections. The agent
always gets its 200: the report is stored, whatever becomes of the activation. The
agent repeats an unchanged report every 30 seconds, and that is the next attempt.
A store that is active is not tried again and its reports write no source data.

**Log.** Each attempt logs one line with `server`, `gate` and `generation`: INFO
`store activated`, or `store not activated` with a fixed `cause` and no error text.

| `cause` | Level | Meaning |
| --- | --- | --- |
| `not_current` | INFO | The source changed after the last publication |
| `not_healthy` | INFO | The stored report is not healthy at the published G, for example because a newer G was published |
| `already_active` | INFO | Another request activated the store first |
| `busy` | INFO | No free database slot |
| `lock_timeout`, `timeout` | INFO | A lock wait, or the activation, took too long |
| `canceled` | INFO | The agent closed the connection, or control stops |
| `component_missing` | WARN | The store gate or Dovecot is missing, not healthy or behind |
| `store_limit` | WARN | 64 stores are active |
| `store_rows` | WARN | The server does not have exactly one store |
| `no_route` | WARN | The store has no egress port or no address |
| `forbidden` | WARN | The server was removed or lost the role after its report |
| `failed` | WARN | Anything else, such as a lost database connection |

If the connection is lost during the commit, the store may be active although the
line says `failed`; the next report then finds it active.

## Certificates of one server

A server gets at most four new certificates (`pki.MaxNewCertificates`) for each
purpose within ten days (`pki.RenewAfter`), so it never has more than 16 valid ones for
a purpose. The store gate and the filter gate share the purpose `gate`, and each counts
for itself (by the role in the DNS name): neither can use up the other's four. All of them go onto a revocation list when the server is removed or joins
again, and that list must stay small enough to publish
([publication](desired-state-publication.md#durable-source-and-locking)). An honest server needs one in ten
days. A repeated request with the same key gets the same certificate and does not count.
Revoked certificates do not count either, so a rejoin always starts from none. A server
that has reached the limit gets the next certificate at the latest after ten days, when
the one in use still has 20.


## Released mail

What `./nuntius quarantine release` ordered goes to the edge that asks first
(`internal/agentapi/refused.go`, `internal/store/refused_release.go`, pklnx/nuntius#167; what the
edge does with it: [Agent](agent.md#released-mail-pklnxnuntius167)). The table
`refused_mail_releases` has one row for each mail and mailbox, and it goes with the mail.

- `try` is `{claim,mail,sender,size,mailboxes}`; `mailboxes` has 1 to 100 of `{id,address}`. `claim` is a
  random secret of 32 hexadecimal digits. It names the try and belongs to the server that asked,
  for ten minutes. All mailboxes of the mail that are due are in one try.
  `sender` is empty if the old sender is not a plain address.
- Control checks again at each claim that the mailbox and its domain are active. One that is not
  ends as `failed`, cause `off`.
- **Nobody else can read a refused mail:** a piece needs the certificate of an edge, a try of this very
  server that is not over, and a mail that the operator released.
- `results` has `{mailbox,result,cause}` with `stored`, `failed` (cause `full`, `store`, `refused` or
  `edge`) or `unknown`. `stored` counts also after the ten minutes, by the name of the old try;
  the others only for the current one. A mailbox without a result waits until the time is over.
- A failed try is repeated after 1, 5, 15 and 60 minutes, then the state is `failed`. After an unknown
  result the mail goes out once more, then the state is `unclear`.
- An order takes the lock 16700 (`LockClassRelease`), then the row of the mail. The audit
  row `quarantine.release` with the addresses is part of it: without the row there is no order.

## Admission and ownership

All IPv4/IPv6 listeners share 32 agent and eight bootstrap connection slots,
reserved before accept. Raw pre-header clients consume those slots. HTTP headers
have an exact 4 KiB framing cap on every keepalive request, including net/http's
otherwise additional read-ahead. PROXY/header deadlines are two seconds, body/read
five seconds, idle fifteen seconds, and write/whole-request twenty seconds.
A bootstrap connection ends with its first answer. The gate in front bounds both
listeners again: for each server, for the join port, and in time
([gates](index.md#gates)).

There are two global response/render lanes and one lane per server. Every request
of an agent takes the lane of its server first, so one server never holds two
places of a lane that all share. Manifest and status projection also consume the
render lanes so small HTTP bodies cannot create unbounded full-source decoders.
The pieces of released mail have one lane of their own and never take one that another
agent needs. Four small-operation lanes, one redemption lane and one lane for the lists of the
join side are separate: callers without a certificate never take a place that an
agent needs. A request body is read before any lane is taken. Admission is
immediate; excess requests get bounded 503 busy.
The response lane remains owned through the actual write or rollback. Cancellation
closes blocked writes, and synchronous signing cannot outlive admission release.
Decoded source ownership ends before response writing; only bounded wire bytes
remain with a slow reader. There is no old-generation decoded cache or detached
render worker. GET performs no Argon work.

The HTTP pool has four connections, publisher one and notifications one. URL
pool minimums cannot expand these budgets. Health/operators retain their existing
pool. Publication selection reuses its authorized transaction; rendering never
acquires a nested pool connection. The native control budget remains 256 MiB and
two CPUs. Local tests, process RSS and rootless Docker HostConfig values do not
establish native acceptance. Actual slow-reader, publication/hash/export/operator
overlap and both architectures remain required before merge.

The control Compose service sets `GOMEMLIMIT=128MiB` within that unchanged
256 MiB cgroup. Each CLI process has its own Go runtime in the same cgroup;
the serving process's Go limit cannot account for a CLI's 64 MiB Argon array.
The previous 192 MiB soft budget passed the in-process overlap but the added
actual CLI overlap caused a native ARM64 OOM. The lower production budget
reserves room for one serialized CLI Argon allocation, other small CLI heaps,
executable pages and kernel socket buffers. It is not a hard process-memory
guarantee: exact-head native peak, OOM, latency and fairness checks on both
architectures still decide acceptance. Hash operations retain their existing
cross-process serialization and memory-release contract; no extra forced GC
or reduced workload substitutes for those checks.

### Resource acceptance fixture

`BenchmarkAgentAPIOverlap/edges-64` uses the same source constructor as
publication acceptance, with one store and 64 edges. `NUNTIUS_RESOURCE_SIZE`
sets the size (`publicationfixture.Mailboxes`, pklnx/nuntius#119):

| Size | Mailboxes | Aliases, three targets each | Use |
|---|---|---|---|
| `target` | 500 | 500 | must pass: the target size of 50 active mailboxes, ten times over |
| `maximum` | 20,000 | 19,960 | reported only, on `main` only: the bound of a replica |

`scripts/resource-sizes.sh` runs the resource tests of the agent, this API and
the publication with these sizes. The API benchmark serves two
real edge responses over TCP to clients with bounded receive windows. Both
responses must remain owned by their serving handlers while a new publication,
a real 64 MiB password hash, real encrypted export and 20 independent operator
Store pools contend. Public-list requests must still succeed, excess manifest
work must fail busy, and closing the readers must release both response lanes.

Run the functional fixture with `GOMAXPROCS=2 GOMEMLIMIT=128MiB go test -run '^$' -bench
'^BenchmarkAgentAPIOverlap$/^edges-64$' -benchtime=1x -count=1 ./internal/agentapi`.
It owns and drops a synthetic database. This ordinary host run does not enforce
or prove the control resource budget. The native `scripts/agent-api-resource-test.sh`
uses the calling fixture's verified image ID, control-private network and test
database through `AGENT_API_IMAGE`, `AGENT_API_NETWORK`, `AGENT_API_PROJECT` and
`TEST_DATABASE_URL`. `CONTROL_GOMEMLIMIT` comes from the resolved Compose control
environment and is passed to the Go runtime; both resource probes verify its
actual value. The fresh container enforces 256 MiB memory/swap, two CPUs and
128 PIDs; the test reads the actual cgroup limits, peak and OOM counters.
Runner exit and container exit/OOM/restart state are preserved on failure.
With 500 mailboxes a publication can finish before both real hashing operations
overlap it. So the fixture keeps it open at its first write, with its lock and its
candidate (`HoldPublication`), until the hash is done, the export's hash was seen,
and all operators and the CLI import wait for it. This waits for these states, not
for a time, and the publication's own ten-second deadline stays. The API's
sockets get a small write buffer, so that a response of about 140 KB also blocks
at a slow reader. No forced GC, peak reset or limit increase is used.
