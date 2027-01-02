# Edge service

`nuntius edge` is the local lookup service of the edge role
([architecture](architecture.md) section 3). It reads the
[validated replica](edge-contracts.md) that the agent writes and serves
Dovecot authentication, Postfix socketmaps and the agent's status socket,
each over a private socket, and a loopback health endpoint. It opens no database, has no network
listener beyond loopback, contacts no agent or control endpoint and writes
no credentials. Without a pinned identity and a valid, fresh replica every
answer is a temporary failure.

This page covers pklnx/nuntius#4: the core, the maps and the status socket
(part 1, pklnx/nuntius#33), Dovecot authentication over the Lua passdb
(part 2, pklnx/nuntius#34), and the Compose service with its volumes,
groups and workload (part 3, pklnx/nuntius#35). The agent's replica writer
and status reader are in [agent](agent.md#reports-pklnxnuntius41); Postfix uses the
maps since pklnx/nuntius#5, part 2, its logins since part 3 ("SMTP logins"), and its
policy service since pklnx/nuntius#136 ("Sending limits").

## Startup and private paths

| Flag | Default and requirement |
|---|---|
| `--replica-dir` | `/var/lib/nuntius-edge`: agent RW, edge RO; owner 65532, mode 0700 |
| `--identity-file` | `/var/lib/nuntius-edge/identity.json`: exactly `<replica-dir>/identity.json`; owner 65532, mode 0400 |
| `--edge-gate-ip` | required: canonical IPv4 literal of this edge's private gate |
| `--auth-socket` | `/run/nuntius-edge-auth/auth.sock`: edge RW, edge Dovecot RO |
| `--map-socket` | `/run/nuntius-edge-maps/maps.sock`: edge RW, Postfix RO. The SASL socket `sasl.sock` and the policy socket `policy.sock` are always beside it |
| `--status-socket` | `/run/nuntius-edge-status/status.sock`: edge RW, agent RO |
| `--health-listen` | `127.0.0.1:8083`: a numeric loopback address only |

The replica directory and the three socket directories are absolute, clean,
distinct and do not contain each other; the socket basenames are fixed.
A configuration outside these rules is refused before anything is bound.

| Socket | Parent | Socket mode | Group |
|---|---|---|---|
| auth | owner 65532, group 2526, mode 0750 | 0660 | 2526 (edge Dovecot's auth workers only, "Privileges") |
| maps | owner 65532, group 2525, mode 0750 | 0660 | 2525 (Postfix's supplementary group) |
| status | owner 65532, mode 0700 | 0600 | unchanged (owner only) |

The service runs with the supplementary groups 2525 and 2526. Group 2526
is dedicated to the auth socket, so edge Dovecot shares no group with
Postfix and Postfix cannot reach the auth socket. Binding walks the
parent without following symlinks, checks owner, group and mode on the
directory descriptor, takes a lock on it and binds relative to that
descriptor. A second edge process, a live listener, a regular file, a
foreign socket or a symlink is never removed to force a start; an owned
stale socket is replaced only after a connection to it is refused
(`ECONNREFUSED`; any other dial error, such as `EACCES`, keeps it). The
socket's inode is recorded right after binding; on exit the service removes
only that inode. The owner check on an existing socket is not tested: it
needs a second uid.

The identity file is a closed JSON object with exactly `deployment_id`
(32 lowercase hex characters) and `edge_server_id` (a positive 64-bit
integer), at most 1024 bytes; unknown, duplicate or null members are
refused. A symlink, FIFO, device, wrong owner, wrong mode or a parent open
to group or others is refused without blocking. With `--edge-gate-ip` it
pins the loader identity for the process lifetime; a different identity
needs a restart.

The identity is read every two seconds until it is pinned, so provisioning
after the start needs no restart and no dependency on agent health. An
absent identity is *waiting*; a present but unusable one is *refused*
(status `identity_refused`) and is read again on the next round. Once
pinned, the loader watches atomic renames of `replica.json` and rereads it
every minute ([edge contracts](edge-contracts.md), "Bounds and atomicity").

`GET /healthz` on the loopback address is readiness, not liveness: it
returns JSON with `Generation`, `Loaded`, `StoreReady` and `ReloadError`;
HTTP 200 needs a loaded replica and a ready store, everything else is
503. Docker's healthcheck runs it, so `nuntius-edge` is unhealthy while it
waits for its first replica and past the store deadline. That is
deliberate: nothing restarts it (Docker never restarts on unhealthy), no
service waits for it (edge Dovecot and Postfix depend on it with
`service_started` and answer temporary failures by themselves), and an
operator sees an edge that cannot answer. A process that is alive but
stuck shows as unhealthy too. A refused later candidate keeps the applied
replica and health stays as it was; the status socket reports the
refusal.

## Dovecot authentication

Edge Dovecot's only passdb is `deploy/edge/dovecot/nuntius.lua`. It asks
the service over the auth socket (HTTP/1.1, a fixed authority, no
network) and turns the answer into a passdb result. Without the service,
its identity or a valid replica, every login and lookup is a temporary
failure in Dovecot (IMAP `NO [UNAVAILABLE]`, LMTP RCPT `451 4.3.0`), never a
refusal; there is no password-free fallback. Postfix does not ask Dovecot
("SMTP logins").

### Auth HTTP v1

The authority is exactly `nuntius-edge.invalid`; the service never resolves
or forwards it. Only `POST` to exactly `/v1/auth` or `/v1/lookup`, in
origin form or Dovecot's absolute form `http://nuntius-edge.invalid/...`,
with `Content-Type: application/json` and an explicit `Content-Length`.
No query, fragment, userinfo, encoded path, other host or method, upgrade
or transfer encoding. The body is a closed JSON object of at most 4096
bytes; unknown, duplicate, missing or null members, wrong types and
trailing data are refused with 400.

```json
{"version":1,"user":"one@example.test","protocol":"imap","password_b64":"cMOkc3M="}
```

`/v1/auth` takes `imap`, `pop3` or `smtp` and `password_b64`: canonical
padded base64 of 1–1024 bytes without NUL, compared byte for byte (no
truncation, no Unicode normalization; imported passwords keep the
1024-byte login bound, not the 12-character minimum for new ones).
`/v1/lookup` takes exactly `version`, `user` and `"protocol":"lmtp"`, with
no password member; it cannot authenticate IMAP, POP3 or SMTP.

`/v1/auth` also takes the header `Nuntius-Client`, the address of the mail
program's connection, for the limit per source ("Admission and resource limits").
It is a header because the image's JSON adapter encodes only the body above. The
adapter sends Dovecot's `real_remote_ip`, the peer of the TCP connection. Ports
993 and 995 are published by DNAT for IPv4 and IPv6, with no proxy and no PROXY
protocol in between, so this is the client's own address. Nothing a client says
changes it: Dovecot ignores an address in IMAP `ID` or POP3 `XCLIENT` from clients
outside `login_trusted_networks`, which is empty, and even for those only
`remote_ip` would change (`TestEdgeDovecotClientAddress`).

Every 200 answer has exactly `version` (1), `verdict` (`ok`,
`auth_failed` or `tempfail`), `user` (canonical on `ok`, else empty) and
`generation` (a decimal uint64 string, `"0"` before the first load). An
`ok` for `imap`, `pop3` or `lmtp` has one `proxy` object; `smtp` never has
one, and a failure never has one:

```json
{"host":"store-one","hostip":"172.30.1.2","port":20000,"master":"nuntius-master","pass":"<43 characters of base64url>"}
```

| Rule | Where it holds |
|---|---|
| Only canonical mailboxes log in: alias domains, explicit aliases and catch-all names never do; protocol flags, the mailbox state and the domain state apply | the replica's `BeginAuth`/`FinishAuth` ([edge contracts](edge-contracts.md)) |
| The LMTP lookup routes canonical recipients, also disabled ones and inactive domains (mail already accepted); unknown and alias recipients stay temporary (4xx, never 5xx; R-EDGE-UNKNOWN-4XX) | `LookupLMTP` |
| A found route is complete and valid (R-ROUTE-COMPLETE, R-ROUTE-VALID): a lowercase DNS host, `hostip` equal to `--edge-gate-ip`, port `20000 + 4k + offset` (imap 0, pop3 1, lmtp 2) up to 29996 + offset, master `nuntius-master`, a 32-byte base64url credential; otherwise `tempfail` | the service (`validRoute`) and the Lua adapter, independently |
| SMTP never carries a route or master credential (R-PROXY-FIELDS-SCOPE) | the service and the Lua adapter |
| Past the store deadline every login and lookup is `tempfail`, also during a slow verification (`FinishAuth` checks again) | the replica |

The Lua adapter accepts only this contract and maps the proxy object to
`proxy=y`, `ssl=yes`, `host`, `hostip`, `port`, `master` and `pass`. Only
the LMTP lookup adds `password={PLAIN}<master credential>`, the nonempty
credential a Dovecot passdb lookup requires; `nopassword` is never sent.
`auth_failed` refuses (exit 77); `auth_failed` to a lookup,
`tempfail`, any non-200 answer, a transport error, a contract violation or
a Lua error is a temporary failure. Dovecot logs each one as
`nuntius: temporarily unavailable (<class>)`, with no user, password,
payload or exception text:

| Class | Meaning |
|---|---|
| `request` | local input guard (user length, protocol, payload size, a request the JSON adapter refuses to encode) |
| `http<status>` | a non-200 answer, or a Dovecot client error 9000–9009 (9005 connection lost, 9007 bad response, 9008 timed out) |
| `schema` | an answer outside the contract, decoder errors included |
| `verdict` | `tempfail`, or `auth_failed` to an LMTP lookup |
| `exception` | any other Lua error |

The JSON code comes from the `nuntius-dovecot` image, loaded as text from
fixed root-owned paths and never through `package.path`: rxi/json.lua
behind Nuntius's adapter (`images/dovecot/json-adapter.lua`,
[Dovecot source](dovecot-source.md)), which encodes only the request
schema above and decodes only ASCII JSON strings; `nuntius.lua` scans the
objects itself.

`deploy/edge/dovecot/dovecot.conf` includes the agent-written
`/var/lib/nuntius/edge-dovecot/nuntius.conf` (pklnx/nuntius#2) before every
other setting and sets afterwards, in global scope, `auth_cache_size = 0`
(a routing change takes effect at the next login),
`ssl_client_require_valid_cert = yes`, `auth_mechanisms = plain login` (both
give the Lua passdb the password; pklnx/nuntius#38), `auth_failure_delay =
2 secs` (brute-force pacing) and an auth-worker `process_limit = 16`
(below), so a `nuntius.conf` with weaker global values does not change
them.
`TestDovecotConfiguration` checks this against a weaker `nuntius.conf`.
Filter-scoped settings and extra passdbs in `nuntius.conf` are kept out by
pklnx/nuntius#2's typed writer, not by this include order.

The protocol name is the caller's claim: any process that can open the
auth socket can ask as `imap`. The boundary is the socket's group 2526,
given only to edge Dovecot's auth workers ("Privileges"), and the
store-client key, mounted only into edge Dovecot.

### Idle connections: the client closes first

The Lua client keeps at most one connection per auth worker, sends every
request once (`request_max_attempts=1`, no retry) and closes an idle
connection after 1 s (`max_idle_time`). The service's idle timeout is
10 s, so it never closes a connection the client may be writing to. With
2 s, equal to `auth_failure_delay`, the request after a refusal sometimes
met the service's close, Dovecot reported 9005 and a wrong password came
back as a temporary failure in about 0.3 % of refusals (pklnx/nuntius#4,
step 0, cause H1). The counters `closes_client_first` and
`closes_server_idle` (status socket) record who closed each connection,
classified from the last read (end of file or the idle deadline); a close
after a `Connection: close` answer counts as neither.
`TestDovecotIdleCloseOrder` checks the order with `nuntius-dovecot`.

### Admission and resource limits

| Bound | Value |
|---|---|
| Accepted connections, held before accept | 64 |
| Requests in handlers (more get 503) | 32 |
| Header deadline / body deadline / write deadline / idle timeout | 2 s / 2 s / 15 s / 10 s |
| Header bytes (net/http adds about 4 KiB of read-ahead) | 8192 |
| Body / response bytes | 4096 / 8192 |
| Password verifications at once (crypto workers) | 2 |
| Queued verifications (a full queue refuses at once and counts `queue_full`) | 8 |
| Of these 10 places, for one source: an IPv4 address or an IPv6 /64, over IMAP, POP3 and SMTP together (more are refused at once and count as `queue_full`) | 6 |
| Wait for a worker | 5 s, bounded by the caller's context |

A worker slot is held until the algorithm has returned, also when the
client has gone. After an Argon2id verification the worker runs a garbage
collection before it releases the slot, which frees the verification's
array of up to 64 MiB. So finished arrays do not pile up: two arrays, now
and then a third ("Why the arrays are bounded" below). The Go memory limit of 256 MiB,
which the service sets itself when `GOMEMLIMIT` is unset, returns free
memory to the system. Admission is one semaphore for the
workers and the queue, so a login that moves from the queue to a worker
never counts twice (with a separate queue, the saturated throughput test
refused a ninth waiter now and then). A refused queue or an expired wait is
`tempfail` (IMAP `[UNAVAILABLE]`, SMTP `454`) and the client retries. Maps,
the LMTP lookup, health and status need no worker and stay answered during a
login flood.

**One source** gets at most 6 of the 10 places, so a single client cannot take
all password places. That bounds the password checks only, not the connections
(see "What still works for an attacker"). Dovecot's auth penalty alone does not stop it: it
delays each login of an address after failures, but not how many run side by side.
Measured once each with 300 and 700 connections from one address: without the limit 16 and
22 of 100 logins from other addresses failed for now, with it none.

- Six, not fewer: a mail program opens several connections at once, and five
  logins at the same moment from one address all succeed.
- An office behind one address shares the 6. After a restart of all its mail
  programs most logins are refused for now and succeed on a later try
  (`TestOfficeBehindOneAddress`). Measured once with real Dovecot, 50 users with
  4 connections each, all at once, a new try 10 s after each refusal: everybody
  had a first connection after 88 s and all 200 after 139 s, with up to 12 tries.
  With all 10 places it took 62 s and 77 s, with up to 7 tries. A refusal
  is temporary, so Dovecot adds no penalty, and nobody is locked out.
- A login over the limit is refused at once and does not wait, because it holds
  one of the 16 auth workers that everybody shares.
- A login without a usable address is not refused. All of them together are one
  source: a fault there locks nobody out and gives nobody more places. The same
  is true where Docker hides the addresses (no DNAT): everybody then shares 6.
- The service remembers a source only while it holds a place, so at most 10.

**What still works for an attacker:**

- **Without the firewall file** one address can keep all others out of IMAP and POP3 by the
  number of its connections. The login processes take 768 connections on 993 and 256 on 995,
  and Dovecot has no limit for one address before the login. In one run with 1,500
  connections from one address to 993, all 40 connections from another one were closed before
  the login; with 300, all 40 logins succeeded. 995 was not measured.
- With [`deploy/edge/egress.nft`](../../deploy/edge/egress.nft) the host gives one source 250
  of the 768 and 60 of the 256, and refuses more before Dovecot sees them. It is a rule of
  the host, so it holds only where the operator
  [loads it](../operations/mail.md#load-the-firewall-file); nothing in the containers can check
  that. Four sources can still fill 993 and five 995, fewer while users are connected.
- **With the file, someone who can forge a client's address can keep that client out.** A
  connection start that nobody answers holds a place for 60 s, and the router of an office
  drops answers that it did not ask for. Measured: 12 such packets closed port 25 to that
  address for 60 s; 993 takes 250. Without the file this is not possible against one chosen
  client. In the same way 65,535 forged addresses a minute fill a list, and then further
  clients have no limit. The operator's way out switches off only the limit; the containers
  still may only answer. There is no smaller one in nft: a rule that counts only answered
  connections counted nothing (Linux 7.2: 6 of 6 opened with a limit of 2), and a shorter
  time for unanswered ones only means more packets.
- Two addresses, or two /64 of a larger IPv6 network, can fill all 10 password
  places. Other users' logins are then temporary failures until both are banned
  ([Bans](#bans)), after 10 different guesses each. A larger IPv6 network has many /64,
  each with 10 guesses of its own, and can go on.
- An attacker behind the same address as an office can take that office's 6, and can get
  that address banned.

Dovecot runs the Lua passdb in auth workers (`passdb_use_worker` defaults
to yes), one nuntius-edge request at a time each, and password
verifications and LMTP lookups share them in one queue. Their
`process_limit` is therefore 16: above the edge's admission of 10 (2
workers + 8 queued), so a flood reaches the edge, which refuses the
excess at once, and about 6 workers keep cycling through those refusals
and LMTP lookups instead of waiting behind verifications; below the 32
requests in handlers. With 8, the edge saw at most 8 requests,
`queue_full` never fired, and LMTP lookups queued inside Dovecot behind
verifications (pklnx/nuntius#46, finding B1). `TestDovecotLoginFlood` runs
the production `dovecot.conf` against a stand-in for the edge that holds
10 verifications: of 20 concurrent logins the other 10 get an immediate
temporary failure and an LMTP lookup is answered while the 10 are still
held. With all 16 workers started, edge Dovecot peaked at 88 MiB of its
256 MiB limit.

Timing and enumeration: unknown, disabled and alias logins are refused
without a verification, a wrong password for a mailbox costs one Argon2id
(about 0.1–0.3 s at the edge), both behind Dovecot's fixed 2 s failure
delay; under a flood an existing user gets a temporary failure where an
unknown one is refused. A repeated wrong password is refused without a verification too, so
somebody behind the same address can see that it was tried lately. This leaks little next to the MX's RCPT answers,
so there is no dummy verification. Password memory hygiene is best
effort: the decoded password, the request body and the encoded answer are
cleared, but the base64 string in the decoded request and net/http's read
buffers keep copies until the garbage collector reuses them.

### Bans

An address that guesses passwords gets no password check for an hour
(`internal/edge/bans.go`, pklnx/nuntius#161). One memory in `nuntius-edge` serves IMAP, POP3
and SMTP. The edge makes its bans alone, and the agent shares them with the other edges
through control ([Bans of every edge](#bans-of-every-edge)).

| Number | Value |
|---|---|
| Different wrong logins within 10 minutes that lead to a ban | 10 |
| The same, if the address had a good login in the last 24 hours | 30 |
| Length of a ban | 1 hour, by control's list up to 24 hours. It ends by itself, without a job |
| Wrong logins remembered for one address | the 32 used last, each for 24 hours after its last use, or after the end of the address's last ban if that is later |
| Addresses remembered | 5,000. Above that the oldest 500 go, first those without a good login |
| Own bans at once | 1,000. Above that the one that ends first goes, with a WARN at most once an hour |

An address is an IPv4 address or an IPv6 /64 (`sourcelimit.Source`), never more: a larger
network can belong to many customers of one provider.

**The order inside a login** is fixed, because an answer without a check depends on it:

1. Is the address in a network that is never banned? Then step 2 is skipped.
2. Is it banned, by this edge or by control's list? Then `tempfail`: `UNAVAILABLE` on IMAP, `SYS/TEMP` on POP3, `454` on SMTP.
   Also the right password gets it. Nothing is counted.
3. `BeginAuth` gives the stored hash.
4. Did this address have the same login refused before? Then `auth_failed` without a check.
   The memory is asked with the hash of step 3, so after a new password, or for a mailbox
   that was switched on again, nothing old applies.
5. The place, the check, `FinishAuth`. If the replica changed during the check, `FinishAuth` refuses
   the old candidate, and the new data are asked once more (pklnx/nuntius#213): with the same stored
   hash the result of the check counts, for a right and for a wrong password. With another hash, or
   if the mailbox may not log in any more, the answer is `tempfail`, and the next login decides.
6. The login is remembered as wrong only if the answer is `Absent`, and as good if it is
   `Found`, also if the user has no login place left then.

**What counts** is every login that ends as a wrong password: a wrong password, an unknown
or disabled mailbox, a protocol that is switched off, an alias. The user name has the form in
which `BeginAuth` looks for it (`edgereplica.LoginName`), so capital letters change nothing.
Not counted are temporary answers, and names that no mailbox can have, such as `anna`: they
cost no check, and some programs try them before `anna@example.org`.

- **A login that is repeated counts once and costs one check.** So a device with an old
  password never bans its office, and endless repeats do not take the password places. Each
  repeat keeps it remembered. An address with more than 32 such devices is the limit: then
  the ones used longest ago are checked and counted again. The old logins share the 32
  places with new ones: beside more than two old ones, a new wrong login can be forgotten
  within the 10 minutes and count twice.
- **A ban clears only the count.** What is remembered stays, or the old devices of an office
  would ban it again each time. During a ban no device can use its login, so the memory
  outlives the ban: also after 24 hours the old devices are still known. An edge knows only
  the devices that failed at itself, so with several edges each of them can ban an office
  once.
- **A good login does not clear the count.** Otherwise somebody with one mailbox could
  guess without end.
- Up to 5 checks that already run can go beyond the limit.
- Open sessions, port 25 and the LMTP lookup do not ask for bans.

**Never banned** are: a missing address (the fault would be ours), private networks
(RFC 1918, ULA), loopback, link-local, 100.64.0.0/10 (private overlay networks) and the
networks in `ban_exempt` of the edge's file, which `nuntius ban allow` fills. The first
question comes before the second, so a list of control that names such an address changes
nothing. The template's own networks are private. An IPv4 address in IPv6 form is compared as
IPv4. These logins count apart from the rest of their /64. When one of them reaches the
limit, the log says `many wrong logins from an address that is never banned` (WARN, at
most once an hour). If that names the gateway of a Docker network, Docker hides the
clients' addresses, and nobody can be banned.

**Memory and privacy.** A wrong login is 8 bytes of an HMAC-SHA256 over the user, the stored
hash and the password, each with its length in front, with a random key for each
process. It is only in memory, like the address and the time of its last good login. What is
older than 24 hours (after a ban: 24 hours after its end) is not used any more. It leaves the
memory with the first login after that which counts or is good, from any address; a login
that is refused for a ban, or repeated, does not clean up. The full tables take about 3.3 MiB
(`TestBansMemory`). The log has one INFO line `address banned` for each ban, with the address, the
protocol and the number of guesses; never a user or a password. Times are counted from the
start of the process, as for [sending limits](#sending-limits).

**What it does not stop:** slow guessing (9 in 10 minutes from each address) and many
addresses at once. The limits above stay for them.

### Bans of every edge

The agent does this in every pass ([agent](agent.md#bans-pklnxnuntius161)), over the
[status socket](#status-socket):

1. `GET /bans` gives up to 100 of this edge's own bans that control has not taken yet, each
   with a random id, the network, the protocol, the number of guesses and its age. Those that
   were asked for least often come first, then the oldest. So a ban that control refuses does
   not stand in front of a newer one.
2. `PUT /bans` brings the ids that control took and the bans of all edges, each with the
   seconds that are left. It replaces control's list and drops the taken own bans in one
   step. From then on only control's list counts for them: it can be longer, and a ban that
   the operator removed ends here too.

An address is banned if its own ban or control's list says so. A list that is not complete or
has a wrong value changes nothing.

- **Ages and remaining seconds, no times of day.** The servers' clocks can differ.
- **Without control** the list goes on until each ban ends, and own bans last an hour.
- **After a start** both lists are empty. Control's comes back with the next pass; own bans
  that control had not taken are gone.

How control decides the length is in [agent API](agent-api.md#bans).

### Throughput tuning

`scripts/edge-throughput-test.sh` measures `TestEdgeThroughput`: the
real service with today's Argon2id parameters, real verifications
through the auth socket, the crypto admission saturated (workers plus
eight clients) for 60 logins, while maps, the LMTP lookup and health are
queried back to back. Each variant runs in a fresh container with
nuntius-edge's budget: 384 MiB without swap, 2 CPUs, pids 128,
`GOMAXPROCS=2`, read-only, uid 65532. A variant is workers, the memory
strategy, `GOMEMLIMIT` and the replica. The strategies are `collect` (the service's
since pklnx/nuntius#112: `runtime.GC` after each verification), `os`
(`debug.FreeOSMemory` in its place; in the tables of pklnx/nuntius#34
before and after each verification) and `gc` (only the
garbage collector's own cycles under `GOMEMLIMIT`).

There are two replicas (`serviceFixture`, pklnx/nuntius#119), here and in
"Workload":

| Replica | Mailboxes | Aliases | Revocations | Use |
|---|---|---|---|---|
| `target` | 500 | 500 | 64 | must pass: the target size of 50 active mailboxes, ten times over |
| `maximum` | 20,000 | 20,000 | 1,024 | reported only: the largest replica the service accepts (100,000 records) |

The slowest login must stay within 5 s, the service's longest wait for a
worker. On a slow machine the bound is 20 times one Argon2id computation alone
(`argon2id_alone`, measured before and after with fixed parameters), if that is
longer; `login_bound` in the line says which bound applied. Normally a login
takes about 5 of them, 0.7 s.

A variant that must pass prints `PASS` or `FAIL`; the others print `REPORT`
and never stop a PR. That the service accepts the largest replica and
refuses a larger one stays a test that must pass
(`TestReplicaAdmissionBounds` in `internal/edgereplica`). The tables here and in
"Workload" were measured with `maximum`.

#### Why the arrays are bounded (pklnx/nuntius#112)

With `gc` a finished array stays until a collection that starts after its
verification has marked and swept. While one collection marks, a worker can
finish and allocate again, and its new array survives that collection too.
`GOMEMLIMIT` is soft: it starts collections earlier but refuses no
allocation. So the code sets no upper limit for `gc`. Measured on arm64 in
the service's budget with the largest replica, over 36,000 logins (floods
of 15 s to 5 min, also with Argon2id at t=1, reloads back to back and CPU
competitors):

| `gc` | Arrays at once | Heap in use | Go memory | `memory.peak` |
|---|---|---|---|---|
| Usual flood | 4 | 268 MiB | 275 MiB | 274–303 MiB |
| Highest, flood alone | 5 | 332 MiB | 340 MiB | 342 MiB (CI: 346) |
| Highest, with reloads | 5 | 359 MiB | 368 MiB | 328 MiB |

No run was killed and none failed to answer. But 368 MiB of Go memory (not
every page was touched yet, so the peak shows less) plus about 7 MiB outside
Go leaves about 9 MiB of the 384. A sixth array alone would be 384 MiB. The
service could therefore be killed in an ordinary login flood; it was not
seen, only not excluded.

With `collect` every verification ends with a full collection, so an array
can stay only if that collection misses it. Once in about 24,000 logins
without reloads a third array stayed for a moment, and none piled up. The cause is
not traced (a likely one: the runtime scans the stack of a preempted
goroutine conservatively, so a stale pointer can keep an array). The heap in
use was at most 238 MiB with reloads and `memory.peak` at most 268 MiB. A
third array on top of the reload maximum gives about 320 MiB. Free memory
that is not reused stays below the 256 MiB Go limit.

The price is one collection per login. Alternating runs on a busy arm64
host (rough timings; compare only within a column):

| Strategy, 2 workers | Logins/s, flood alone (6 × 15 s) | Logins/s, `TestEdgeThroughput` (150 logins, 8–16 runs) | CPU per login | `memory.peak` |
|---|---|---|---|---|
| `gc` | 14.5 | 9.1 | 179 ms | 275–342 MiB |
| **`collect`** | **14.9** | **8.1** | 188 ms | 146–228 MiB |
| `os` | 12.2 | 7.4 | 211 ms | 146–178 MiB |

Also tried, 5 × 15 s each against `gc` at 15.2 logins/s: a collection only
when a third array would exist (13.2), `debug.FreeOSMemory` at that point
(12.0), and `gc` with `GOMEMLIMIT` 192 MiB (15.0, but up to four arrays and
no bound). A collection before the next array instead of after the
verification was as fast (15.1) and saw a third array 4 times in about 23,000
logins, too few events to tell the two apart.

#### First choice (pklnx/nuntius#34)

The tables below are the measurements of pklnx/nuntius#34, which chose two
workers and `gc`. The number of workers still stands; `gc` is replaced.

Selection rule then: the highest arm64 logins/s whose peak (cgroup
`memory.peak`) stays at or below 90 % of 384 MiB (345.6 MiB), with no OOM
event, every login `ok`, no `queue_full`, and maps, LMTP and health each
answered within 1 s during the saturation.

Native arm64 (Apple silicon host, Linux container, nproc 10), after the
admission fix above; ranges over the runs:

| Variant | Runs | Logins/s | CPU per login | Login p50 | Map / LMTP max | Peak MiB | Result |
|---|---|---|---|---|---|---|---|
| 1 worker, os, 256 | 2 | 7.80–8.20 | 228–239 ms | 1.09–1.15 s | 11 / 9 ms | 163–164 | pass |
| 1 worker, gc, 256 | 1 | 9.73 | 203 ms | 0.91 s | 4 / 12 ms | 228 | pass |
| 1 worker, gc, 320 | 1 | 9.79 | 201 ms | 0.91 s | 3 / 14 ms | 243 | pass |
| 2 workers, os, 256 | 5 | 14.17–14.47 | 135–138 ms | 0.68–0.70 s | 68 / 63 ms | 163–181 | pass |
| 2 workers, os, 320 | 3 | 14.37–14.71 | 132–137 ms | 0.67–0.69 s | 61 / 82 ms | 166–181 | pass |
| **2 workers, gc, 256** | 3 | **17.36–18.02** | 110–114 ms | 0.55–0.57 s | 76 / 75 ms | 300–305 | **pass, chosen** |
| 2 workers, gc, 320 | 5 | 17.38–18.11 | 109–114 ms | 0.54–0.56 s | 69 / 71 ms | 342–347 | 3 of 5 above 90 % |

GitHub's runners (nproc 4; CI run 47558544915, one run each):

| Variant | amd64 logins/s | amd64 peak MiB | arm64 logins/s | arm64 peak MiB | Result |
|---|---|---|---|---|---|
| 1 worker, os, 256 | 5.35 | 147 | 4.44 | 137 | pass |
| 1 worker, gc, 256 | 8.77 | 209 | 6.62 | 207 | pass |
| 2 workers, os, 256 | 8.58 | 157 | 8.16 | 157 | pass |
| **2 workers, gc, 256** | **13.85** | 294 (77 %) | **11.42** | 287 (75 %) | **pass, chosen** |
| 2 workers, gc, 320 | 14.30 | 347 | 11.51 | 350 | above 90 % |

Health stayed below 25 ms in every run. The choice was two workers, the
`gc` strategy and a 256 MiB Go memory limit (`cryptoWorkers`,
`memoryLimit` in `internal/edge/admission.go`), on both architectures the
fastest variant within the rule: 11–14 logins/s on GitHub's runners and
17–18 on the local arm64 host, 2.2–2.6 times one worker with
`FreeOSMemory`, at 75–80 % of the container limit. `FreeOSMemory` costs
25–90 ms of CPU per login (a forced collection and returning the pages)
for a lower peak the budget does not need; 320 MiB gains little and
crosses 90 %. A second worker raises the map and LMTP maximum from about
10 ms to 60–90 ms, because both CPUs are busy with Argon2id. The service
sets the 256 MiB limit itself when `GOMEMLIMIT` is unset and keeps an
explicit value, `off` included.

The script runs `2:collect:256:target`, which must pass, and
`2:collect:256:maximum`, which is reported, on every CI run in the `edge`
job of `compose.yml`, natively on amd64 and arm64. The 384 MiB limit and a
nonzero peak must be read from the cgroup. One worker, `os` and `gc` are
no longer run by default; `NUNTIUS_EDGE_TUNING_VARIANTS` selects them. The
heap in use, sampled during the flood, must never hold more than one array
beyond the workers' own, and must hold that one in at most 5 % of the
samples. The second bound is for the small replica: there `gc` stayed
below the first or reached it only just in 3 of 26 runs of 60 logins, but held a third whole array in
9–54 % of the samples (`collect`: none in 28 runs, slow ones included). `memory.peak` includes building the replica fixture, so it is
an upper bound. Dovecot and Postfix competing for the same CPUs and the
full workload with reloads and slow clients are in "Workload" below.

A wrong-password flood costs the same Argon2id as valid logins: it fills
the two workers and the queue of eight, so other users' logins wait up
to 5 s or are refused at once as temporary while it lasts; maps, the
LMTP lookup and health stay answered, and Dovecot's auth workers stay
free for LMTP lookups (above).

### Places per user

A login with the right password takes a place before the service answers `ok`: 20 for
IMAP and 5 for POP3 per mailbox, for 30 s (`internal/edge/places.go`,
pklnx/nuntius#5). Without a free place the answer is `tempfail`. Dovecot's own limit on
the store counts a session only after it has checked the number, so logins at the
same moment pass it: 29 of 60 with a limit of 20 (measured). 30 s is Dovecot's
`login_proxy_timeout`: after that the login has failed or the store counts its
session. So nothing has to report the end of a session, and one that crashed keeps
no place. One user can reach at most 39 IMAP sessions on purpose, of 200.
`TestEdgeDovecotClientPorts` sends 60 IMAP and 30 POP3 logins at once.

## SMTP logins

Postfix's ports 465 and 587 check logins over `sasl.sock` (group 2525, the volume of
the map socket). The service speaks Dovecot's auth protocol there
(`internal/edge/sasl.go`), for `service=smtp` and the mechanisms PLAIN and LOGIN only.
It is not Dovecot, because Postfix 3.10 answers `535` to every `FAIL`, also with
`code=temp_fail`, and a mail program then asks for the password.

| Verdict | Answer | What the mail program gets |
|---|---|---|
| `ok` | `OK` with the session's name (below), nothing else | `235` |
| `auth_failed` | `FAIL` with a name for the log, after 2 s | `535 5.7.8` |
| `tempfail`, or no answer within 4 s | the connection is closed | `454 4.7.0` |

Postfix writes the name of a refused login into its log (`sasl_username=`), next to the
client's address. The service sends it only if it is a plain mailbox address, in lower case
and at most 254 bytes; everything else is `not-an-address`. So a client cannot forge a line
or a field, and a password typed into the user field is logged only if it looks like an
address.

**The session's name** is `<8 hex characters>/<canonical user>`, for example
`a1b2c3d4/name@example.org` (`internal/edge/smtpname.go`, pklnx/nuntius#136). Postfix
keeps it for the whole session. The characters are the first 4 bytes of an HMAC-SHA256
over the user, a zero byte and the stored password hash. So the name changes with the
password, and Postfix can ask with each mail whether it is still current (the map
`smtp_session`, below).

- The key is random, new for each process, and never leaves it. So the prefix, which
  stands in Postfix's log and in its answers to the client, cannot be used to test
  guesses at the password. After a restart of the service every session ends once.
- The name comes from the hash that was checked at this login. A hash that is read
  afterwards could already be that of a new password, and the session of the old one would
  live on.
- No address holds a slash, so the name can be read in one way only. Whoever gets
  the login name from Postfix must cut everything up to the first slash.
- The auth socket answers without the prefix, for `smtp` too: `nuntius.lua` accepts
  only the canonical user.

At most 64 connections, 4 verifications at once and 4096 bytes per line. If the
service is not running at all, `smtpd` cannot start: the connection closes, and Postfix
tries again after 5 s (`service_throttle_time`; the default of 60 s would keep both ports
shut for a minute after the service is back). Port 25 has no login and is not affected.
Postfix allows one client 30 logins a minute on each of the ports 465 and 587
(`smtpd_client_auth_rate_limit`), 60 connections a minute on each and on port 25
(`smtpd_client_connection_rate_limit`; more get `421`), and 10 connections at once on each.

Postfix sends the client's address with every login (`rip=`), and it counts for the
6 places per source together with the client's IMAP and POP3 logins. No client can
change it: `XCLIENT` and the PROXY protocol are off. So one source can hold neither all
password places nor all 15 connections of a port. It can take the 4 verifications for the
few seconds that its 20 connections need, once, and then the rate limit holds it back; a
login that waits longer than 4 s meanwhile gets `454` (calculated, not measured). A
connection above the 10 gets `421`, but it needs one of the port's 15 processes until then;
what many of them do to others was not measured. With the firewall file (above, "What still
works for an attacker") the host refuses more than 12 of one source, so at most 2 of
them wait for a `421`. Two addresses can take all 15 connections of a port in any case.

## Postfix socketmaps

The map socket speaks netstrings: a canonical decimal length (at most four
digits, no leading zero), a colon, exactly that many bytes, a comma. A
request is a map name, one space and the key, at most 4096 bytes. A
connection may send requests one after another. Malformed frames close the
connection; a malformed request (unknown map, empty key) gets `TEMP unavailable`.
A key may hold spaces: `"a b"@example.org` is a valid address. No address here has white
space, so the address maps answer `NOTFOUND`, and `smtp_session` answers `TEMP`.
Postfix also asks `aliases_user` for the sender of a mail when it writes a failure notice. For an
address here that cannot be resolved at the moment the answer stays `TEMP`, and the notice waits.

| Map | Lookup ([edge contracts](edge-contracts.md)) | `OK` value |
|---|---|---|
| `domains` | canonical and alias domains, also inactive ones, and the mail name | `1` |
| `mailboxes` | complete recipient resolution | `1` |
| `aliases` | a required complete rewrite only, never a bare `@domain`. `TEMP` for an alias that leads outside. Only a Postfix from before the second pass asks it, for some seconds in an update | comma-separated canonical recipients |
| `aliases_forward` | the same for mail from outside, also with the addresses outside; a valid return address | comma-separated canonical recipients, then the forms of the second pass; the first sender ("Forwarding") |
| `aliases_user` | the same with the addresses outside, for mail with a login and for notices | comma-separated canonical recipients, then addresses outside; the first sender |
| `forward_sender` | the sender of a mail in the second pass | its return address, or `<>` |
| `way_out` | whether mail of this sender may go to other servers (architecture, "Mail to other servers") | `smtp:`, or for the empty sender `discard:` while every domain is off |
| `sender_logins` | canonical SMTP identities owning the sender | comma-separated current session names ("SMTP logins") |
| `smtp_session` | the login name of an SMTP session (`BeginAuth`) | `DUNNO` if it is current, otherwise `421 4.7.0 Please log in again` |

Replies are `OK <value>`, `NOTFOUND` or `TEMP unavailable`. A temporary
result is never turned into `NOTFOUND` or `PERM`; Postfix defers it (451).
A reply is at most 64 KiB including its prefix; a longer complete result is
`TEMP`, never truncated. There are at most 128 accepted connections, held
before accept so idle clients cannot allocate more; read and write
deadlines are two seconds per request.

**`smtp_session`** ends SMTP sessions. Postfix asks with `check_sasl_access` on the ports
465 and 587 at each recipient, before the text and at the end of the text (`master.cf`).
So a session whose mailbox was locked, deleted or got a new password cannot finish a
mail either whose text is on its way.

| The name | Answer | What Postfix does |
|---|---|---|
| current | `OK DUNNO` | asks the next restriction |
| another prefix or none; mailbox locked, deleted or without SMTP; domain inactive | `OK 421 4.7.0 Please log in again` | sends the `421` and closes the connection |
| no data, data past the store deadline, a store without a route | `TEMP unavailable` | `451`, the session stays |

It never answers `NOTFOUND`, because the session would then go on. The check stands before
`reject_sender_login_mismatch`: `sender_logins` knows only current names, so for an ended
session that rule would refuse the own address with `553`, for good. Postfix asks
this map directly and not over `proxymap`, which serves only tables that `main.cf`
names. That needs at most 30 more of the 128 connections.

**`sender_logins` with several owners.** An owner without a current name is left out, and
the others can still use the address. If none is left, the answer is `TEMP` when one of
them is missing only for now (its store has no route), otherwise `NOTFOUND`.

**Store deadline.** Before the first load, and from the store deadline on
(`CRL.NextUpdate - 24h` or the anchor's end, whichever is earlier), every
map answers `TEMP`, `domains` and `sender_logins` included, and also keys
that would be `NOTFOUND`. Readiness is checked before and after each
lookup, so a deadline crossed during a lookup tempfails it too. Postfix
then defers every recipient, so a stale edge neither rejects a valid
recipient nor relays. Foreign recipients are deferred too by an smtpd
process that starts after the deadline; a long-lived smtpd process keeps
the foreign-domain resolutions it cached before and still refuses those
with `554` (no relay), which relays nothing either. A valid higher
publication restores the maps.

Recipient semantics as Postfix applies them (tested with real Postfix,
below): a disabled exact mailbox is not rescued by the catch-all; an
inactive exact alias falls through to the catch-all; an active alias whose
targets are all disabled is unknown; an alias with an unroutable active
target defers as a whole; unknown, disabled and inactive-domain recipients
get the same `550 5.1.1` text (R-DISABLED-AS-UNKNOWN); unauthenticated
foreign recipients get `554` (no relay), also with the null sender.

## Sending limits

Before the text of each mail on the ports 465 and 587 Postfix asks `policy.sock` (group
2525, beside the map socket) whether the mailbox may send to so many recipients
(`check_policy_service` in `smtpd_data_restrictions`, right after `smtp_session`;
`internal/edge/policy.go` and `sending.go`, pklnx/nuntius#136). Postfix gives the number
of accepted recipients at `DATA`, and for `BDAT` too, so a mail goes out whole or not at all.

| Question | Answer |
|---|---|
| no login name | `DUNNO`; the last restriction refuses the mail |
| the name is not current | `421 4.7.0 Please log in again`, as from `smtp_session` |
| within the limits | `DUNNO`, and the recipients are counted |
| the mail alone has more recipients than the mailbox may ever send to at once | `550 5.5.3`, with the smaller number of hour and day |
| above the day or the hour of the mailbox | `450 4.7.1`, with the number |
| above the hour of the edge | `450 4.7.1` |
| no data, data past the store deadline, a store without a route | `451 4.3.0` |
| at `RCPT`: the recipient is outside, or an alias leads there, and the domain of the sender (of the login, if the sender is empty) is off | `450 4.7.1 sending to other servers is off for this domain` |
| at `RCPT`: every other recipient | `DUNNO` |
| at `DATA`: a mail whose recipients it did not see on this connection | `451 4.3.0` |
| another state, no number of recipients, not readable | the connection closes: `451` |

- **The limits** are those of `Loader.SendingLimits` ([edge contracts](edge-contracts.md),
  "Data for sending"). One mailbox gets at most half of the edge's hour, rounded up
  (`edgereplica.MailboxHourMax`), so that one stolen password does not stop everybody. The
  hour that counts is the smaller of the two, and a day limit below it counts too.
- **What counts:** every recipient that Postfix accepted, also one on this server; an alias
  is one, and each address outside behind it is one more (without mailboxes here only these
  count). Postfix tells the number of recipients before aliases, so the service adds what it saw at
  `RCPT` of the same mail (`instance`), on the same connection. A refused mail counts nothing. A mail that breaks off after `DATA` counts, and one
  that got `451` at its end counts again when it is sent again. A dot at the end of a
  recipient is taken off first, as Postfix does it.
- **The windows slide**, exact to the minute: a mail leaves the hour 60 minutes later.
  Minutes are counted from the start of the process with the monotonic clock, so setting
  the time of day changes nothing.
- **Counters are only in memory.** A restart starts from zero, and with several edges each
  counts for itself. A mailbox has at most one entry of 16 bytes for each minute of a day;
  what no limit counts any more is dropped.
- **The log** says `sending limit reached` (WARN) with the mailbox, the limit (`hour`,
  `day` or `edge`) and its number, at most once an hour for each mailbox and once
  for the edge. It never names recipients, the subject or the client.
- **Protocol:** Postfix's policy protocol, lines `name=value` up to an empty line. A line has at
  most 4096 bytes, a question 16 KiB. Between two questions there is no time limit,
  because Postfix keeps the connection for the whole session; once a question has begun, the rest
  must arrive within 2 s. At most 96 connections; Postfix needs 73, with port 25 and the second pass.

## Forwarding

Mail from outside to an alias that leads to other servers goes on to them, and targets here
get it as always (pklnx/nuntius#166; `internal/edgereplica/forward.go`, `internal/edge/forward.go`,
`master.cf`). Mail of a user is not concerned: it leaves at once, signed, with the user as sender.

**Two passes.** Each mail in Postfix's queue has one sender, but targets here need the first
sender and those outside a return address. So the mail goes through Postfix a second time:

1. On port 25 `aliases_forward` turns the alias into its targets here and, for each target outside,
   `<name>#<domain>#<alias>@<alias domain>.forward.invalid`.
2. The transport `forward` gives those recipients to a listener on `127.0.0.1:10025`. It takes
   nothing else. The policy service adds `X-Nuntius-Forwarded: <mail name>` before the text, by which the filter
   knows a mail that comes back. `cleanup-forward` replaces the sender by its return address and the recipient by the
   target, and refuses a mail with the header `X-Nuntius-Stay`, which the filter sets on mail that
   must not leave. Then the mail goes out like every other.

Header and text do not change, apart from new lines above them, so a DKIM signature stays valid.
The mail in the queue between the passes is on disk like any other: nothing is lost when Postfix is
killed. The line `Received` of the inner connection is left out.

**The return address** is `SRS0=<check>=<day>=<domain>=<name>@<mail name>`. The check is 12 characters
of base32 from HMAC-SHA256 over the day, the domain, the name and the mail name with the first of
`role.srs_keys`; every key there is accepted. The day has two characters, and an address counts for
21 days. Capitals do not matter in any part. It is not the usual form with its 4
characters, which can be guessed; nobody else has to read it. An empty sender stays empty, and one whose
return address would be longer than 254 characters, or that has a byte outside printable ASCII (Postfix
would write it as `?` in the notice), becomes empty. The mail name comes from
control, not from the edge's `.env`. If it changes, forwarded mail that waits for another server at that
moment is not recognized any more and stays until it is too old. Very rare.

| What comes to a return address | Answer |
|---|---|
| valid, with an empty sender, on port 25 | goes to the first sender, as a notice |
| the form, with any other sender | `550 5.7.1 this address takes only failure notices` |
| wrong check, too old, or another address at the mail name | `550 5.1.1` |
| valid, and the mail has another recipient | `450 4.7.1 send the mail to a return address on its own` for the later one |
| on 465 and 587 | `550` |

**It counts only in the form that we write.** A name that needs quotes, or has `%`, `!` or a `=` at its
start, stands there as `=` and its base32. So no return address needs quotes. In any other
form it is `550 5.1.1`, also with a right check.

**What the policy service answers** for port 25 and the second pass, at `RCPT`:

| Question | Answer |
|---|---|
| port 25: sending is off for the domain of the alias, or there is no key or mail name | `450 4.7.1 mail to this address cannot be forwarded now` |
| port 25: nothing is free any more for the alias, or for all; or the mail names the alias a third time | the same |
| port 25: a notice, and its first sender or the edge had too many | `450 4.7.1 too many failure notices, try again later` |
| second pass: the alias does not lead to this address now | `550 5.1.1` |
| port 25, before the text: a mail with more recipients of which this connection does not know all | `450 4.7.1 send the mail again later` |
| second pass: sending is off, no key, or the limit is reached | `450`; the mail waits in the queue |

- **The limits** are for the alias itself, not its spelling, and each address outside counts one.
  They are counted in the second pass; port 25 only looks whether anything is free, so an alias
  with more targets than the limit still gets its mail, in parts. A refused `RCPT` on port 25
  uses up nothing, so nobody can block an alias without sending mail.
- **One mail names an alias at most twice on port 25**, in any spelling (`aliasNames`). From the
  third time on that recipient gets `450`, and the other server sends it again in a mail of its
  own. The count belongs to the mail (`instance`) and ends with it; only recipients that were
  taken are in it, so Postfix's limit for the recipients of a mail bounds it.
- **In the second pass a target counts once for a mail**, however many spellings of the alias lead
  there, because Postfix sends it there once. Postfix makes one mail of up to 50 waiting recipients.
- **Mail that waits at a limit** takes the places that become free, together with new mail. So
  one mail adds at most as many as the alias has targets, or twice that if its second spelling comes
  in another part.
- **A mail to a return address has this one recipient.** A real notice never has more. Whatever is
  put off comes again in a mail of its own. The policy service keeps this for each mail and compares
  the number of recipients before the text, because its connection can be newer than the mail.
- **Notices** count for the first sender and for the whole edge, and only if the return address is
  valid and the sender is empty.
- **These counts are apart from those of the mailboxes.** A flood from outside stops no user.
- The log says `limit for forwarded mail reached` (WARN) at most once an hour for each alias.

**No way in from elsewhere.** The internal domain ends in `.invalid`, and only the domain decides,
whatever bytes stand before it. Port 25 answers `554` for it, because it is no domain here. 465 and 587
answer `550` by a fixed rule in `master.cf`, and the policy service refuses it on every port but the
inner one. That listener is on loopback only, inside the container. It takes a recipient only after an
`OK` of the policy service: the alias has this target now. After any other answer comes `reject`, and
without an answer `451`. DSN is off on it as on every port:
a report would show the internal form.

**Notices show the alias, and the other server's own words**, without the addresses in them; these words
can name that server or its domain. `cleanup-notice` takes out `Original-Recipient` and turns the internal
form into the alias, also in a wrapped line.

## Compose service

`nuntius-edge` (profile `edge`) runs the Nuntius image as `edge
--edge-gate-ip <edge-gate>` with uid 65532 and the supplementary groups
2525 and 2526, a read-only root, `network_mode: none` (no interface but
loopback; the health endpoint is loopback only), no capability,
`no-new-privileges`, 384 MiB without swap (`memswap_limit` equal to
`mem_limit`; Compose would otherwise allow as much swap again), 2 CPUs at
weight 256 (the
other roles keep the default 1024, so under contention they come first),
pids 128, `GOMAXPROCS=2` and `GOMEMLIMIT=256MiB`.

| Volume | Mounted by | Mode |
|---|---|---|
| `edge-replica` | `nuntius-edge` at `/var/lib/nuntius-edge` | read-only (the agent's read-write mount comes with pklnx/nuntius#2) |
| `edge-auth-http` | `nuntius-edge` at `/run/nuntius-edge-auth`; `edge-dovecot` there too | edge read-write; Dovecot read-only, reached by its auth workers (group 2526) |
| `edge-socketmaps` | `nuntius-edge` at `/run/nuntius-edge-maps`; `edge-postfix` there too | edge read-write; Postfix read-only (its `postfix` user has group 2525 in the image) |
| `edge-status` | `nuntius-edge` at `/run/nuntius-edge-status` | edge read-write (the agent's read-only mount comes with pklnx/nuntius#2) |

The image creates the four mount points with the owners and modes of
"Startup and private paths" (replica and status 65532 0700, auth
65532:2526 0750, maps 65532:2525 0750); a new named volume takes them on
its first mount. No other container mounts any of the four, and with no
network and no shared namespace a volume is the only way in: the mounts
are the boundary. Inside the containers the socket modes add to it (a
process of `edge-postfix` without group 2525 gets `EACCES`), but
Postfix's master runs as root with `DAC_OVERRIDE` and is held back by the
mounts alone. In edge Dovecot only the auth workers have group 2526
("Privileges"), so it shares no group with Postfix.

### Privileges

Since pklnx/nuntius#49 edge Dovecot separates its processes with a root
master; store Dovecot stays rootless and gets no capability. Before it, every
edge Dovecot process ran as uid 1000 with group 2526, and a compromised
login process could ask `/v1/lookup` for any mailbox's route and master
credential (a rootless master cannot give login processes another uid,
drop a group for them or chroot them).

**Runtime** (`docker-compose.yml`, `edge-dovecot`): `user: "0:0"`,
`cap_drop: ALL`, `cap_add` exactly CHOWN, KILL, SETGID, SETUID and
SYS_CHROOT (CapEff `0x400e1`), `no-new-privileges`, `read_only: true`, no
Compose group, the command `/usr/local/bin/nuntius-dovecot-start edge` after
tini, the listen address in `NUNTIUS_DOVECOT_LISTEN` (`listen =
$ENV:NUNTIUS_DOVECOT_LISTEN` with `import_environment`, so a reload keeps
it), tmpfs `/run/dovecot` (0:0 0755, `nosuid,nodev,noexec`, 32 MiB, about
2.2 MB per configuration generation) and `/tmp` (8 MiB), the volume
`edge-lmtp-temp` (61143:61143 0700, on disk) for the LMTP proxy's temporary files, `edge-vmail` and
`edge-auth-http` read-only, the agent's `edge-dovecot` read-only, the tmpfs volume `edge-dovecot-api` for the agent's
doveadm socket (0:2528 0750, `nosuid,nodev,noexec`, pklnx/nuntius#44), and the two
`configs:` (`dovecot.conf`, `nuntius.lua`) only. The health probe drops to nobody (`setpriv
--reuid=65534`) before it connects. Binding 24 and 143 needs no
`NET_BIND_SERVICE`: Docker sets `net.ipv4.ip_unprivileged_port_start=0` in
the container (measured 0); another runtime would need it.

| Process | uid:gid [groups] | Capabilities |
|---|---|---|
| tini, `dovecot` (master), `config` | 0:0 [0]; `config` [0 61143] (`extra_groups = vmail`, it reads the agent's `nuntius.conf`) | CHOWN KILL SETGID SETUID SYS_CHROOT |
| `doveadm-server` (only while a doveadm request runs) | 0:0 [0] | the same |
| `auth-worker` | 61143:61143 [61143 2526] | none |
| `auth`, `anvil`, `log`, `stats`, `dns-client`, `lmtp` (proxy only) | 61143:61143 [61143] | none |
| `imap-login`, `pop3-login` | 2527:2527 [2527] (`dovenull`), chrooted to `/run/dovecot/login` | none |

The image adds the groups `nuntius-edge-auth` (2526) and
`nuntius-dovecot-api` (2528, the agent's doveadm socket of pklnx/nuntius#44)
and the user `dovenull` (2527, no home, no shell), and strips every setuid
and setgid bit (`check-install` and `image-test.sh` refuse one).

Sockets in `/run/dovecot` (measured, upstream defaults apart from the
disabled listeners below):

| Owner:group mode | Sockets |
|---|---|
| root:root 0600 | `config`, `master`, `doveadm-server`, `auth-master`, `log-errors`, `stats-reader`, `srv.imap-login/<pid>` (one per login process, an admin socket; anvil's kick does not use it; never vmail) |
| vmail:root 0600 | `auth-client`, `auth-login`, `auth-worker` |
| root:vmail 0660 | `anvil`, `anvil-auth-penalty`, `anvil-connect-limit`, `stats-writer` |
| 0666 | `auth-userdb` (vmail; a `PASS` lookup from the login or the agent identity is refused, measured), `auth-token`, `dns-client`, `login/login`, `login/dns-client`, `token-login/tokenlogin` |
| dovenull:root 0600 | `login/stats-writer` |

Every other listener is off with `mode = 0` (`imap`, `imap-hibernate`,
`imap-urlauth*`, `indexer*`, `dict*`, `lmtp`'s unix listener):
`TestEdgeDovecotListeners` compares the running list with the planned one.

**Login mode.** pklnx/nuntius#2's high-performance mode stays: `client_limit
= 64`, `restart_request_count = unlimited`, `process_min_avail = 2`,
`process_limit` 12 (`imap-login`) and 4 (`pop3-login`). Kick depends on it:
Dovecot 2.4.5 kicks a proxied session over the login process's own
connection to anvil (`anvil-connect-limit`, kick type A: anvil asks the
login process to close the session) only with `client_limit > 1` and
`mail_max_userip_connections > 0` (10 here); otherwise anvil signals the
pid, which it cannot as vmail (`kill(...) failed: Operation not
permitted`), and anvil then panics (measured with `restart_request_count
= 1`; upstream defect, avoided by this mode). The per-pid
`srv.*-login/<pid>` admin sockets are not on this path.
**Anvil runs as vmail**, not root: login processes can write anvil's
session list (`who`) with forged `CONNECT` lines, and anvil kills the
named pid on a kick without checking it. As vmail that reaches only uid
61143 processes, never the master.

**Start check** (`images/dovecot/nuntius-dovecot-start`). First it makes the
start token S (`NUNTIUS_START`, 16 random bytes, never the environment's; a
failure is a refusal, `start-token`). Before `exec dovecot -F` it refuses, with one line `nuntius-dovecot-start: <check>:
<observed>` and exit 1, and never repairs: uid and gid other than 0 or any
supplementary group but 0 (`identity`); capabilities other than the five
in the effective, permitted and bounding sets, or any inheritable or
ambient one (`capabilities`); `NoNewPrivs` 0; a writable root,
`/run/dovecot` and `/tmp` that are not `nosuid,nodev,noexec` tmpfs or
`/run/dovecot` not 0:0 0755, or any mount outside an allowlist (`mounts`:
the template's mounts read-only, pklnx/nuntius#44's doveadm socket directory
`/run/nuntius/dovecot-api` only as 0:2528 0750 and `nosuid,nodev,noexec`
(a tmpfs volume), Docker's own `/etc/hosts`, `/etc/hostname` and
`/etc/resolv.conf` read-only, the tests' probes `/probe` and
`/edge-probe` as read-only regular files, Docker's kernel file systems
under `/proc`, `/sys` and `/dev`, each only where Docker puts it and
read-only (cgroup v2, or v1's read-only tmpfs with its controller mounts;
`/dev/console` with `tty: true`), and a tmpfs there only as Docker's own
`/dev` and `/dev/shm` or as its masks (a bind of `/dev/null`, or an empty
read-only directory mask); any other mount is refused, read-only or not,
so a bind over the start check or a volume at `/var/lib/nuntius` is too;
no mount may be a socket, because `connect()` works on a read-only mount,
and no device node but Docker's masks and `/dev/console`; Docker's
read-only `/proc/sys` and `/proc/sysrq-trigger` and its masks of `kcore`,
`keys`, `latency_stats`, `timer_list`, `timer_stats` and `sched_debug`
(where the kernel has them) must be there, so `systempaths=unconfined`
and `privileged` are refused; `/dev` holds only Docker's default device
nodes, so `--device` is refused); pid 1 other than tini or
a parent other than pid 1, so a pid namespace not the container's own,
where KILL would reach other processes (`pid-namespace`);
`edge-vmail` not 61143:61143 without group or
other write, or not empty for vmail (`vmail`); `/var/lib/nuntius-lmtp-temp`
not mounted, in memory, read-only or not 61143:61143 0700 (`mounts`; a file left
in it is fine, because it must not stop the edge); the auth directory not
65532:2526 0750 (`auth-socket`); with the agent directory
`/var/lib/nuntius/edge-dovecot` present for the config identity (groups 0
and vmail; the root shell cannot see into `/var/lib/nuntius`; a presence
check that fails refuses), a directory it cannot search, a `nuntius.conf`
with any line but comments and the closed edge template's global keys
(next paragraph; the refusal names the line number only), or one that
`doveconf -x` cannot read with the files it references (the line carries
`doveconf`'s first stderr line only, never a file's content), or one
without `ssl_client_ca_file` (`agent`); a listen address that is not one
IPv4 literal or is `0.0.0.0` (`listen`); and the image's names and ids
(`identities`). A Compose override of user, capabilities or mounts is
refused. The check runs only as the container's command: an override of
the command or the entrypoint skips it, and `scripts/compose-test.sh`
test 10 checks both. Not checked: the network namespace (`network_mode:
host` binds the host's interfaces), the IPC namespace (`ipc: host` gives
a `/dev/shm` that looks like Docker's own), the seccomp and AppArmor
profiles, ulimits and the cgroup limits other than through the tests.
Host requirement: rootful Docker. Rootless Docker and userns-remap are
not supported; their `/dev` nodes and masks are binds from the host's
devtmpfs, which the start check refuses.

**`nuntius.conf` is as privileged as `dovecot.conf`.** At start the master
parses the configuration as root with groups [0] and cannot search the
agent directory, so its `!include_try nuntius.conf` finds nothing; but on a
reload it takes its settings from the `config` process (groups 0 and
vmail), which reads `nuntius.conf` (Dovecot 2.4.5 `src/master/main.c`,
`reload_config`; measured: `service imap-login { extra_groups =
nuntius-edge-auth }` there gave the login processes group 2526 after
`doveadm reload`, and a new root service's socket appeared). pklnx/nuntius#44's
closed edge template (`internal/dovecotset`: the `ssl_client_*` files,
`doveadm_api_key`, `login_greeting`, global keys only) is therefore a
security boundary. At runtime that boundary is the typed writer of
pklnx/nuntius#44 together with the agent directory's ownership (65532:61143
0750, writable only by the agent): a reload takes whatever the file holds
then. Start check 6 is only the start-time copy of the boundary. It
refuses any line but comments and the template's keys (a block, an
include, any other key, a continuation, a NUL byte, more than 64 KiB),
naming only the line number, but it checks keys, not values.
`TestEdgeDovecotPrivileges` and test 22 run the identity audit again
after a reload.

**Upgrade.** Image and template must match. A new template with an old
image exits 127 (no `nuntius-dovecot-start`) and fails closed; an old
template with a new image runs the old rootless mode, with the exposure
above. Volumes of a test
version before 0.2.0 belong to 1000 instead of 61143 (`vmail`, `internal/vmail`)
and are refused ([the agent](../operations/agent.md#volumes-that-belong-to-1000)).

**Diagnostics.** `docker compose exec edge-dovecot` is root with the five
capabilities, but without `DAC_OVERRIDE` it cannot open vmail's 0600
sockets: run `doveadm auth`, `who` and similar as vmail (`docker compose
exec -u 61143:61143 edge-dovecot doveadm ...`; each run as vmail parses the
configuration into the 8 MiB `/tmp`, so a few at a time), and `doveadm
reload` or `kick` as root.

**Residual (accepted risk N18, [architecture](architecture.md)).** Every
login process maps the whole parsed configuration, the store-client key
and `doveadm_api_key` included; with the master credential of any session
it serves it holds what R-STORE-KEY-EDGE-DOVECOT says opens a store, and
only the doveadm socket's group keeps it from using the API key. The agent
reads the marker and S over LMTP, which the login processes do not serve
(pklnx/nuntius#44). In
high-performance mode one login process serves up to 64 connections (a
limit it enforces itself, no bound against a compromised one), so a
compromised one sees the other sessions it serves, the master credential
in their proxy replies included; per-mailbox credentials are
pklnx/nuntius#69. The login processes can write anvil's `who` (forged or
dropped sessions), so pklnx/nuntius#44's agent treats `who` as untrusted,
and kick type A is self-reported: a compromised login process can answer
a kick as done without closing the session. A forged pid lets a kick
signal any uid 61143 process, anvil itself included; the master restarts
it, but a restarted anvil has an empty `who` and sessions open across it
can no longer be kicked until they end. So a kick is best effort. The forced
close does not depend on login processes: doveadm `stop` ends the container,
and its restart policy starts it again (pklnx/nuntius#40). The agent uses it when
it cannot confirm a kick: for a need reload of edge Dovecot's own certificate set
and for a mailbox revocation (pklnx/nuntius#42). A kick that a compromised login
process only claims to have done looks confirmed. With `stop` in the edge allowlist, the API key and the
doveadm socket's group together mean "restart edge Dovecot". The bounds: only
the agent holds both; the store's allowlist has no `stop`; the agent closes
at most once per 60 s, only for a need reload whose old generation it cannot
identify or kick or a revocation whose kicks it cannot confirm, and logs every
close at ERROR. Known and unchanged by pklnx/nuntius#49: each login
process's anvil connection (`LOOKUP` tells whether a user has sessions),
log pipe and status pipe to the root master, and LMTP on port 24 over
edge-private (recipient enumeration, unfiltered delivery). Lateral paths stay from the login chroot to
vmail processes: `login/stats-writer` (stats), `login/dns-client`
(dns-client) and `login/login` (the auth process, which takes the login
processes' authentication requests); a defect in one of them gives uid
61143, and as its owner the auth process could query `auth-userdb` with
`PASS`. `TestEdgeDovecotPrivileges` pins both: a forged
`CONNECT` with the master's pid gets `kill(<pid>) failed: Operation not
permitted` and changes nothing, one with anvil's pid restarts anvil.

Edge Dovecot and Postfix depend on `nuntius-edge` with `service_started`
and never wait for its health. Until the agent is enrolled and writes
the identity and replica, `nuntius-edge` waits (status `waiting`), every
lookup is temporary and its healthcheck fails, so `docker compose up
--wait` with the edge profile fails. `scripts/edge-bootstrap-test.sh`
is the tests' stand-in for the agent: it writes a synthetic signed
replica into `edge-replica` from a disposable container with the agent's
access (uid 65532, `edge-replica` read-write, `edge-status`
read-only, no network, no capability) and waits for `ready` and for
Docker's `healthy` (the check runs every second in the 60 s start period,
then every 60 s, and `up --wait` refuses an unhealthy container instead
of waiting). It is never part of the release bundle, and it refuses a server
whose agent has sent a join. CI's bundle test (15b) enrols the real agent
instead (`scripts/agent-enrol-test.sh`).

`scripts/compose-test.sh` checks the service in the template:

- **Test 12** before provisioning: status `waiting`, the healthcheck exits
  1, LMTP RCPT through edge Dovecot gets `451 4.3.0` and IMAP LOGIN
  `NO [UNAVAILABLE]`.
- **Test 22** after it: the mount matrix of all four volumes over every
  container of the template, and that `nuntius-edge` mounts nothing else;
  its runtime (user, groups, network, read-only, capabilities,
  `no-new-privileges`, memory, CPUs, weight, pids, `GOMAXPROCS`,
  `GOMEMLIMIT`); `edge-dovecot` without a Compose group and with
  `edge-vmail` and `edge-auth-http` read-only; `edge-probe -mode
  identities` inside it (each process identity replayed: only the auth
  worker reaches the auth socket, no login identity gets a userdb answer or
  reads the agent's files, and no process started while a replay holds its
  connections to every socket stays root); a wrong
  password through edge Dovecot refused by `nuntius-edge` and a valid one
  verified there (the proxy then fails without pklnx/nuntius#2's store-client
  TLS material: `NO [SERVERBUG] Account is temporarily unavailable.`, as on main before pklnx/nuntius#49); `postmap` as Postfix's user; the
  probe (`tools/edge-probe -mode boundary`, bind-mounted read-only into
  the three edge containers by a test-only Compose file) inside
  `nuntius-edge`, `edge-dovecot` and `edge-postfix` as root, as `postfix`
  and as nobody, with each container's own credentials: which sockets
  connect and which are refused (`ENOENT` or `EACCES`), their owners and
  modes, the consumers' read-only mounts, the replica directory read-only
  in `nuntius-edge` with no interface but `lo`, edge Dovecot's process table
  ("Privileges"); after `doveadm reload` edge Dovecot logs no error and
  listens as in test 8; a stale replica turns the healthcheck red and a
  fresh one green; no restart or OOM kill.

### Workload

`scripts/edge-workload-test.sh` runs `TestEdgeWorkload`: the real service
(the replicas of "Throughput tuning", Argon2id at today's parameters) in a
fresh container with `nuntius-edge`'s Compose budget
(384 MiB without swap, 2 CPUs at weight 256, pids 128, `GOMAXPROCS=2`,
read-only, uid 65532, no network), with everything at once: a
distributed login flood of 16 clients (Dovecot's auth worker limit; half
with a wrong password) for 10 s and through six higher publications of
the replica, each encoded and loaded under the flood; 80
slow-header and 8 slow-body clients and 4 idle keep-alive clients on the
auth socket, 140 idle clients on the map socket, all reconnecting as soon
as they are cut; a 16 KiB header and a 4097-byte body. It requires
exactly 64 accepted auth and 128 accepted map connections at the peak
(the rest wait in the kernel's backlog); slow headers, slow bodies and
idle map connections cut by the service at 2 s (2.0–2.6 s from accept),
idle auth connections at 10 s; `431` and `400` for the oversized
requests; at most 2 verifications at once and 10 admitted, with
`queue_full`; no wrong password accepted; maps, the LMTP lookup, loopback
health and status each answered within 1 s throughout; generation 8
applied; then five concurrent logins of one user all `ok`; the live heap
after a full collection at most 8 MiB above its value before the reloads,
since the service then holds one applied replica as before (a peak gate
does not see a replica kept per reload: the margin absorbs it). Such a
replica adds about 7.8 MiB with `maximum`, but only 0.35 MiB with `target`,
so there a hundred more reloads follow the logins before the heap is read; and
a peak at most 90 % of 384 MiB without an OOM event. The bounds are
literals in the test and the listeners are Run's own (`authListener`,
`mapListener`, `healthServer`), so changing a constant or the wiring of
the service fails it. Variants:
`collect` (the service's strategy) and `collect-cpu` (the same with
`TestEdgeCPUCompetitor` spinning two CPUs at weight 1024 on the same two
CPUs, standing in for busy edge Dovecot and Postfix) must pass with the
`target` replica; `collect-maximum` (`collect` with the `maximum` replica)
is reported. `os` (the fallback) runs only when
`NUNTIUS_EDGE_WORKLOAD_VARIANTS` names it.

Native arm64 (Apple silicon host, Linux container, nproc 10), ranges
over the runs; the peak includes the test's own clients, the encoding of
six replicas and the payload kept for them, so it is an upper bound:

| Variant | Runs | Logins/s | CPU per login | Map / LMTP / health / status max | Peak MiB | Result |
|---|---|---|---|---|---|---|
| **collect** | 1 | 7.66 (busy host) | 248 ms | 64 / 61 / 149 / 68 ms | 268 (70 %) | pass |
| collect-cpu | 1 | 0.71 (busy host) | 502 ms | 159 / 364 / 251 / 150 ms | 259 (67 %) | pass |
| gc (until pklnx/nuntius#112) | 4 | 11.84–13.25 | 150–167 ms | 61–89 / 71–80 / 113–146 / 70–83 ms | 309–329 (81–86 %) | pass |
| gc-cpu | 2 | 1.63–1.71 | 239–243 ms | 135–140 / 99–125 / 174–192 / 99–104 ms | 296–306 (77–80 %) | pass |
| os | 2 | 10.30–10.73 | 184–192 ms | 51–75 / 46–52 / 107–110 / 60–74 ms | 259–260 (67–68 %) | reported |

The live heap was 17.6 MiB before and 12.4 MiB after the reloads (a
replica kept per reload, as a counter-proof: 25.4 and 67.1 MiB). With
`collect` the peak is about 78 MiB below the 345.6 MiB gate; with `gc` it
was 15–37 MiB. With a competitor at
four times its weight on both CPUs, `nuntius-edge` gets about a fifth of
them: logins slow to under 2 per second, but every bound and every
lookup within 1 s holds. Most of the flood's answers are immediate
`tempfail`s (`queue_full`), as designed.

`TestDovecotWorkload` (in `scripts/edge-test.sh`) runs the pair: the real
`nuntius-edge` (384 MiB without swap, 2 CPUs, pids 128) with a replica of
production-cost Argon2id hashes (`edge-probe -mode init-local
-argon2id`; the writer hashes each distinct password once and returns
each 64 MiB array before the next, peak 68–70 MiB in its 128 MiB
container) and `nuntius-dovecot` with the production `dovecot.conf` in
`edge-dovecot`'s runtime and limits (384 MiB, pids 200; "Privileges"). After one LMTP
lookup, for 30 s, 40 real IMAP connections log in and stay open (served
by the `process_min_avail` `imap-login` processes, up to 64 connections
each), one probe process floods Dovecot's
`auth-client` socket with 16 concurrent clients (every login from its
own address, half with a wrong password), and LMTP sessions time RCPT,
the edge's lookup through the auth workers the flood keeps busy. The load
comes from three long-lived processes, so the test does not spend the
pids it measures. It requires every RCPT answered `451 4.4.0` (the lookup
succeeded; the proxy to the store gate cannot connect before
pklnx/nuntius#2's TLS material) within 1 s, `queue_full` at the edge,
every IMAP connection still open after the hold and served by at most 2
`imap-login` processes (one per connection would be 40), no refused fork and no
dropped or aborted auth worker in Dovecot's log, edge Dovecot's pids peak
at most 90 % of 128, both memory peaks at most 90 % of their limits, and
no OOM, restart or exit.

The 1 s RCPT bound follows from the admission design: at most 10 of
Dovecot's 16 auth workers can be held at the edge (2 verifying, 8
queued), the edge answers every further login at once with `queue_full`,
so at least 6 workers keep cycling and a lookup waits behind fast answers
only. Two Dovecot mechanisms break that, and the test rules both out
instead of loosening the bound:

- A fork refused by the pids limit makes Dovecot's master throttle that
  service for 2 s. An auth worker that cannot start then holds the
  lookups queued for it about 2 s, and an `imap-login` that cannot start
  drops its connection. The first version of this test drove the flood
  with 16 concurrent `docker exec doveadm` calls, whose runtime threads
  counted against the 128 pids of that time; that caused the 2.1 s RCPT outlier and
  CI's `imap-login` fork failure.
- Dovecot's auth process learns the auth workers' process limit from its
  first worker. A burst of more concurrent requests than the limit,
  before any worker has answered, opens more worker connections than the
  limit. The master drops the excess (`process_limit (16) reached`), and
  the requests already queued on them are aborted as temporary failures
  after 10–12 s ("Worker process died unexpectedly"); lookups wait about
  5 s. The window opens at every start **and every reload** of edge
  Dovecot (`doveadm reload` makes the auth process new). Seen in 2 of 6
  local runs without the warm-up lookup (RCPT 5.1 s and 12.5 s) and in
  none of 15 with it; the review reproduced it in 3 of 3 runs without
  the warm-up and in 3 of 3 runs with a reload after the warm-up (RCPT
  5.0–5.2 s, about 17 aborted logins each). The effect is temporary
  failures only: the aborted logins and lookups are retried, never
  refused or bounced. In production a reload under load (the agent of
  pklnx/nuntius#2 reloads edge Dovecot whenever it applies `nuntius.conf`,
  and operators reload too) therefore aborts the requests queued in that
  window. The mitigation belongs to the reload path of pklnx/nuntius#2 and
  pklnx/nuntius#40 (one lookup right after each start or reload, before
  the load reaches the new auth process, or a Dovecot setting that bounds
  the worker connections before the first handshake), tracked on
  pklnx/nuntius#37. The test's warm-up lookup stands in for it.

Native arm64, 10 consecutive passing runs: 13.6–17.2 logins/s at the edge
(refusals are slowed by Dovecot's 2 s failure delay, so about five in six
answered logins are `ok`), RCPT median 12–16 ms and maximum 104–236 ms
over 1,192–1,518 sessions, edge Dovecot peak 123–152 MiB of 256 (48–59 %)
and 88–95 pids of 128 (at most 74 %), `nuntius-edge` peak 277–290 MiB of
384 (72–76 %). The 40 IMAP connections answered `NO [UNAVAILABLE]`
(verified, proxy unavailable) and stayed open. The memory and pids
figures are a lower bound for production: the connections are plaintext
on loopback and never proxied, while production adds TLS and long-lived
proxied sessions with TLS to the store gate (to measure again with
pklnx/nuntius#2).

## Status socket

The agent reads the edge's applied state from the status socket
(`--edge-replica-status-dir`, pklnx/nuntius#41), as it does for the gates. The same socket
carries the bans ([Bans of every edge](#bans-of-every-edge)). Admission is the gate status
socket's: `GET /status`, `GET /bans` (at most 16 KiB of response) and `PUT /bans` (at most
256 KiB of body, 2,000 bans and 100 ids), without a query or another path, no keep-alive,
at most 4 raw connections (a fifth is closed at accept), 2 handlers at a
time, a 1 s header deadline and an absolute 2 s deadline per connection,
headers bounded by `MaxHeaderBytes: 4096` (net/http allows about 4 KiB
of slack on top, so roughly 8 KiB in practice) and at most 4 KiB of response
for the status.

Schema 1 has exactly these fields; it carries no credentials, routes or
user data:

| Field | Meaning |
|---|---|
| `schema` | `1` |
| `ready` | a replica is applied, no candidate is refused and the store is ready now (time is checked on every read) |
| `applied_generation` | the applied generation (uint64), or `null` before the first load |
| `replica_sha256` | SHA-256 (hex) of the applied `replica.json` bytes; empty before the first load |
| `refusal_code` | empty when ready, else one code below |
| `store_deadline` | the applied replica's store deadline, RFC 3339 UTC; empty before the first load |
| `counters` | the closed key set below, unsigned integers |

| `refusal_code` | When (first match wins) |
|---|---|
| `stopped` | the service is shutting down |
| `identity_refused` | the identity file is present but unusable |
| `candidate_refused` | the last candidate was refused: invalid, unreadable, a rollback, a different file at the applied generation, or empty after a nonempty one |
| `expired` | the applied replica is past its store deadline |
| `waiting` | no identity, no replica yet, or a replica not yet valid |

A refused candidate keeps `applied_generation`, `replica_sha256` and
`store_deadline` of the applied replica and sets `ready=false`; the maps
keep answering from the applied replica until its own deadline. An absent
`replica.json` is no candidate. The next candidate that is applied, or that
equals the applied one byte for byte, clears the refusal. The agent takes only
the applied generation from here, at most up to the one it wrote; the digest it
reports is that of the `replica.json` it wrote. The component is healthy when
`ready` is true with exactly that generation and digest. An answer that
contradicts itself or the written replica is unhealthy and changes nothing
([agent](agent.md#reports-pklnxnuntius41)).

| Counter | Counts |
|---|---|
| `auth_requests` | authentication and LMTP lookup requests |
| `auth_ok` | `ok` verdicts |
| `auth_failed` | `auth_failed` verdicts |
| `auth_tempfail` | `tempfail` verdicts |
| `closes_client_first` | auth connections the client closed first |
| `closes_server_idle` | auth connections the server closed at its idle timeout |
| `queue_full` | logins refused because the password queue was full |

All seven keys are always present. `auth_requests` counts every request
that reached a handler (refused ones included), and every such request
ends in exactly one verdict counter. They are process counters and start
at 0 on every start. The agent's own `local_counter` stays the agent's.

## Tests

Focused checks (in the Linux test container; CI runs everything):

```sh
go test -race -shuffle=on -count=1 ./internal/edge ./internal/edgereplica
go test -race -count=1 -run '^TestEdgeCommand' ./cmd/nuntius
```

They cover configuration refusal, socket modes and groups, stale-socket
recovery, the parent lock, the refused-only removal and the owned-inode
cleanup, identity sources and duplicate or null identity members, the identity wait, connection admission,
netstring framing, the map semantics, the store deadline, status schema 1
with every refusal code and its admission bounds, the closed auth request
contract, canonical logins and protocol scoping, route validation per
field, crypto admission (queue, timeout, memory release after a
disconnect), concurrent logins of one user, the counters and the close
order, the names of SMTP sessions with the map `smtp_session`, and the sending limits with
the policy protocol. Tests wait for signals or a fake clock, never for time.

`scripts/edge-postfix-test.sh` runs real Postfix against the real service
(`nuntius edge` built from the checkout, inside the verified Nuntius
image) with synthetic signed replicas, `network=none` containers and no
`DATA`. It checks `postmap` for all maps and unauthenticated `RCPT`
and relay replies through: no identity or replica (every map `TEMP`,
every recipient 451, health 503, status `waiting`); generation 1 (the
recipient semantics above); an alias with an unroutable target (451 as a
whole, a healthy recipient 250); a publication past its store deadline
(every map `TEMP`, every recipient 451, status `expired`); renewal; and a
stopped and restarted service. CI runs it natively on amd64 and arm64 in
the `edge` job of `compose.yml` with the verified Nuntius, Postfix and Dovecot images:

```sh
NUNTIUS_EDGE_TEST_IMAGE=sha256:<verified nuntius image ID> \
NUNTIUS_POSTFIX_TEST_IMAGE=sha256:<verified postfix image ID> \
NUNTIUS_DOVECOT_TEST_IMAGE=sha256:<verified nuntius-dovecot image ID> \
  sh scripts/edge-postfix-test.sh
```

The script runs the tests in two parts side by side, each about half of the time. A new test
must be in one of its two lists.

The script also runs `TestReceiving` (pklnx/nuntius#5): the production `main.cf`, as
Compose renders it, and `master.cf`, with clients on a network like `edge-public`
over IPv4 and IPv6, and an LMTP server in the place of edge Dovecot. It checks the
answers, the honest ways to write `RCPT`, about 60 forms of foreign addresses and of
`postmaster` and `double-bounce` (no relay, nothing stays in the queue), `DATA` without the
command filter, a mail name that is itself a domain here, delivery
to the canonical name, no delivery reports, a refusal from behind, 80 mails at once, the
connection limits, a changed file without a reload, a stopped `nuntius-edge` and a full
disk.
`TestReceivingNumbers` in the Go suite compares numbers that stand in several files.

`TestSubmission` runs the login ports 465 and 587 of the same configuration: no
data, no certificate, the sender table, nothing without TLS and a login, wrong
passwords, the login rate, a new certificate (also for connections that were open
before), a stopped `nuntius-edge`, and the memory with all connections (70 with TLS, 3 of the second pass) and 18 deliveries.

`TestSessions` keeps sessions open on both ports, each at another step of a mail (the next
mail with the own, the empty and a foreign sender, the next recipient, `DATA`, `BDAT`, the
end of the text, the last part with `BDAT`, a whole mail in one packet). Then the mailbox is
locked or gets a new password, or `nuntius-edge` starts again: every session gets `421` and
nothing is delivered. While `nuntius-edge` is stopped each gets `451` and stays, and after
new data without a change for the mailbox each goes on.

`TestSending` opens 61 connections in a minute to each of 25, 465 and 587: the last gets
`421`, and another client gets in. Then a mailbox sends 200 recipients in two mails, with
`BDAT` and `DATA`: the next mail gets `450`, also with an empty sender, one with 201
recipients `550`, and another mailbox still sends. With only the policy socket missing a mail
gets `451`. `TestReceiving` runs without the limit of 60, because its one client needs more.

`TestOldQueue` makes a queue with the configuration of 0.2.0 (`testdata/v0.2.0`) and starts
the current one on it. The notices to other servers are deleted, also after errors and a stop
in the middle, and all other mail stays. Mail older than 7 days arrives when the store comes
back after Postfix has started. If its try fails it ends: a user gets a notice, and the one to
another server is dropped.

Then the first domain is switched on, and only new mail of its user leaves.

`TestForward`, `TestForwardFailures` and `TestForwardLimits` ("Forwarding") have the same servers:
what others get, byte for byte and with a real DKIM signature, what comes back and what a notice
shows; no key, no mail name, sending off, the edge or a target away and Postfix killed between
the passes; and the limits.

`TestNoOpenRelay`, `TestWayOut`, `TestOtherServers`, `TestOutage` and `TestNotices` have servers
outside and a name server as stand-ins (pklnx/nuntius#163): no way out without a login, whose
mail leaves and when, how it leaves (addresses, names, TLS, IPv6, connections), each mail once
after an outage in which Postfix was killed, and what failure notices show.

`TestBans` bans an address over both login ports: `454` also for the right password, while
another address and IPv6 still log in and port 25 takes mail. A private address is not
banned, and after a restart of `nuntius-edge` the banned one logs in again.

`TestEnds` has the queue on a volume. A delivery is under way when the container is stopped:
it is finished and the mail arrives once; if it hangs, Postfix ends all the same and the mail
arrives after the next start. Then the lifetime is some seconds: mail that cannot be delivered
ends, also from a sender that no address here can have.

`TestPostfixIntegration` still uses `nuntius-dovecot` as Postfix's SASL server, over
the service's auth socket and the shipped `nuntius.lua`. The template does not do this;
the test keeps the verdicts for `smtp` through the Lua passdb covered. It checks
on a submission-style port: SMTP SASL (`235`; `535 5.7.8` for alias,
alias-domain, catch-all-only, disabled, inactive-domain, SMTP-off, unknown
and wrong-password logins; without the service, its replica or past the
store deadline Dovecot's `code=temp_fail` and Postfix's `535` without a
reason), no relay without authentication, and an external recipient of an
authenticated client with the null sender, deferred with `450`. Sender ownership is part of
`TestSubmission`: through Dovecot a login has no session name, and `sender_logins` returns
only those.

`scripts/edge-test.sh` runs `nuntius-dovecot` with the shipped Lua against
a fake peer (`TestDovecotAdapter`, `TestDovecotAdapterWithoutService`: every
contract violation, route field, transport failure and timeout is
temporary and logged by class only) and against the real service
(`TestDovecotService`: the authentication matrix above with short, Unicode
and 1024-byte passwords, the LMTP credential, five concurrent logins from
one source, stale and fresh generations and the status counters;
`TestDovecotConfiguration`: the production `dovecot.conf` and the include
hardening; `TestDovecotIdleCloseOrder`; `TestDovecotLoginFlood`: the
production `dovecot.conf` under a login flood of 20 logins from one probe
process, and edge Dovecot's memory and pids peak;
`TestDovecotWorkload`: the pair under load, "Workload";
`TestEdgeDovecotPrivileges` and `TestEdgeDovecotListeners`: the privilege
split of "Privileges" under the production runtime against the real
service and a TLS store Dovecot, with the process table, the login chroot,
every identity replayed, kick before and after a reload, the forged
`CONNECT` checks and a clean stop; `TestEdgeDovecotClientAddress`: the address
the service is told, also when the client claims another one; `TestEdgeDovecotClientPorts`: the ports 993
and 995 with and without a certificate, mail without one, outages, and the logins of
one user at once; `TestEdgeDovecotBans`: an address that guesses over 993 and 995 is banned
on both, another one and a private one are not). The production-configuration tests
start `nuntius-dovecot-start edge` with the Compose runtime; the adapter
and soak tests keep a rootless fixture configuration.
With `NUNTIUS_EDGE_SOAK=<rounds>`
(default 5, `0` skips it) it also runs `TestDovecotSoak`: per round and
protocol one valid login and five refusals in a row, each operation from its own
`rip` (otherwise Dovecot's auth penalty hides the timing), where any
temporary failure instead of a refusal fails. `NUNTIUS_EDGE_SOAK_ARM`
selects step 0's factor arms, `NUNTIUS_EDGE_SOAK_OUT` keeps the per-operation
log:

```sh
NUNTIUS_EDGE_TEST_IMAGE=sha256:<verified nuntius image ID> \
NUNTIUS_DOVECOT_TEST_IMAGE=sha256:<verified nuntius-dovecot image ID> sh scripts/edge-test.sh
NUNTIUS_EDGE_TEST_IMAGE=sha256:<verified nuntius image ID> bash scripts/edge-throughput-test.sh
```

`scripts/edge-throughput-test.sh` runs `TestEdgeThroughput` and
`scripts/edge-workload-test.sh` runs `TestEdgeWorkload` (above). CI runs
all four scripts natively on amd64 and arm64 in the jobs `edge` and `template`
of `compose.yml`, and `scripts/compose-test.sh` in `template` checks the Compose service (tests 12 and
22, "Compose service").

```sh
NUNTIUS_EDGE_TEST_IMAGE=sha256:<verified nuntius image ID> bash scripts/edge-workload-test.sh
```
