# Agent bootstrap and publication

The `nuntius agent` command implements #136,
part 4 of #98 (plan comment 6932447448).
It uses the accepted [agent API](agent-api.md), [publication primitives](agent-primitives.md)
and [shared replica](edge-contracts.md). It has no database or KEK configuration.
Every report says what the agent observed, per component
([Reports](#reports-pklnxnuntius41)). A healthy report of the role
`store` makes a joining store active
([Store activation](agent-api.md#store-activation)). Complete mail policy and flow
remain pklnx/nuntius#5. No rehash or ACME operation is added.

## Bootstrap and local identity

The operator supplies a fixed server name, enabled `control,edge,store` roles,
local role-gate IP literals, private/mesh prefixes and separate volume roots.
Only configured private gates on ports 7400/7401 are dialed. (Port 7402 of control is for
the filter gate.) A gate address in the
mesh, a public address, DNS name, wildcard, redirect, proxy environment or overlapping
volume root is refused. The control TLS name is always `control.nuntius.internal`.
The command receives its token through `--token-file`; there is no token argument
or environment input. The token parent must be private0700 and the file0600,
regular, singly linked and owned by the process uid. An absent initial token
keeps the agent waiting; unsafe files refuse recovery.

`identity.json` is a bounded canonical private0600 object in an exclusively locked
0700 directory. It stores the immutable local name/roles/edge IP, authenticated
deployment/server identity, the first accepted store ID, held public trust and at
most one active and one pending P-256 key/CSR per purpose. Unknown files/fields,
noncanonical bytes, wrong identity, unsafe permissions and a missing state beside
the initialization marker refuse recovery. The separate journal is bounded to
64KiB (schema version 2 since pklnx/nuntius#39, below) and holds no private key or
delivered role secret.

A pending key and CSR are durably written before redemption. `join.Join` retains
the order: service-anchor SPKI pin, control name/validity, unauthenticated list
fetch, signature/number/leaf-revocation checks, then token and CSR. Each new TLS
connection repeats the relevant verification. Before the token-bearing request,
a durable sent marker records ambiguity. A lost acknowledgement or an invalid
response preserves the key and returns `join_outcome_unknown`, including after
restart. It never retries with a new key or rejoins by itself: the operator removes the
four private volumes and gives the agent a token from `server token --rejoin`
([Rejoin a server](../operations/agent.md#rejoin-a-server), pklnx/nuntius#12). The gate
counters then continue from the volumes of the gates. Complete agent leaf
profile, chain, server ID, deployment and local public-key checks precede identity
installation.

Renewal begins at day ten. Pending CSRs survive restart and retries reuse the saved
key; the API's same-SPKI issuance is idempotent. Certificate responses are staging
material only. A matching shared-validated role publication must arrive before
installation. The store-gate key advances only after exact gate observation; the
edge Dovecot's previous active key and pending replacement remain retained until
#137 adds actual consumer acknowledgement. A gate never receives the agent or
edge-Dovecot key.

Expired held lists recover exclusively through unauthenticated7401 requests, using
the held anchor pin and control name. Every requested list must verify, with a
higher number or identical DER at the same number. The bootstrap leaf is checked
again against the fetched service list before agent mTLS resumes. Journal list
floors advance before public identity state. Recovery does not rewrite a replica,
advance its G, reset nonempty history or extend the consumer's independent deadline.

## Candidate and publication ordering

One reconcile owns the state machine. The ordinary interval is5s; bounded jitter
and exponential failure backoff never exceed60s in total. A report whose rows do not
change goes out every30s ([Reports](#reports-pklnxnuntius41)). Timers, time and fixture transport are injected in tests.

The exact manifest is bounded16KiB and checked against the compiled release table,
pinned deployment/server, positive signed G and complete sorted role descriptor
set. Version0.1 is not a supported agent protocol. Lower G and conflicting same-G
digests refuse across restart. Every role is streamed to its fixed private staging
name with exact Content-Length and SHA-256, at most8MiB for edge/store and256KiB
for TLS objects. Responses reject compression, redirects, excess headers and
unbounded bodies; requests have a20s deadline. Every connect path has its own5s
dial/TLS deadline, including the credential-free recovery recheck. Cancellation
closes stalled reads and handshakes.

**The role `filter`** (pklnx/nuntius#160, `internal/agent/filter.go`) may come and go after
the join, unlike the other roles. The agent has it while `COMPOSE_PROFILES` names it, and
it works on it while control also sends the bundle. When only one side has the role, the
log names both sides, and every other role goes on. An empty `COMPOSE_PROFILES` changes
nothing.

- **The digest goes into the journal always,** also while the profile lacks the role:
  otherwise the list would change within one generation, and the agent would stop with
  `control_rollback`. Within a known generation only one change is allowed: the digest of
  the filter may be new, because `server roles --add` and the profile come at different
  times. A digest that was noted never changes.
- **What it writes:** `filter-gate-pki` as for the other gates, with the client certificate for
  the copies of refused mail in `quarantine.pem`, and `filter.json` in
  `filter-data`: the domains and the private DKIM keys, mode 0440, group 11333 (rspamd's).
  Only rspamd mounts `filter-data` too, read-only. No key goes into a log, a status or the
  report. **The file goes when the profile has no filter any more**, with the keys in it. It
  stays when only control sends no bundle: that also happens after a fault of control, and the
  filter then keeps its last data.
- **The edge's way to a filter** is the part `filter` of `egress.json`: every filter gate
  that has joined and has an address inside `--mesh-net`, and the certificate from the
  bundle `edge-gate`. `gate.ValidateEgress` checks it before the write. With such a part
  the file has version 2, **without one it stays version 1, byte for byte as in 0.2.0**.
  The digest of the routes never contains the part.
- **A fault of the filter stops nothing else.** A missing certificate, a volume that
  cannot be written or a gate without a proof is one line in the log, a component
  `filter-gate` or a role `filter` that is not healthy, and mail that waits. The edge and
  the store get the new generation. After a refused certificate the agent asks again
  after a minute.
- **The role taken away on control and added again:** the removal revokes the filter gate's
  certificate. The agent asks for a new one, with a new key, when the one it holds is on the
  service list that it has accepted. Revoked certificates do not count for the limit of
  four in ten days, and a request with the same key gets the same certificate, so this
  cannot use up the limit.
- **The certificate for refused mail** (purpose `filter`, key `filter-client`) is asked for after
  that of the filter gate, and like it renewed, and revoked with the role. Without it mail goes on: the log says once
  `refused mail leaves no copy: no certificate for the quarantine`, and the agent asks again.
- **Keys:** `identity.json` holds up to six: `agent`, `edge-dovecot`, `gate` (store),
  `edge-gate`, `filter-gate` and `filter-client`. An edge always asks for `edge-gate`, so that the first
  filter needs no second round.

After all fetches finish, each role is reopened and validated sequentially. The
edge uses `edgereplica.Inspect`, which calls the consumer's exact decoder and retains
only routes, public material, counts and the user index (32 bytes per mailbox, no
address; "Revocations" below). Store/TLS use `desiredstate` validation.
Cross-role trust for G must contain identical signed bytes, held anchors cannot
change implicitly, local CSR keys must match, and route rendering calls the gate's
shared validator. A nonempty edge history cannot become empty. All rendered files
are staged before any active output changes. Malformed, mixed, oversized, wrong
identity/schema and invalid-route candidates leave active files untouched.

Staging is disposable reconstruction data, not restart authority. A new validated
manifest first checks the entire finite staging directory for unexpected entries
and unsafe type/owner/mode/link state, then removes obsolete complete/temporary
files with descriptor-bound unlink and directory fsync. Non-edge raw files retire
after their owned bytes are read, before decoding/rendering; edge raw survives
until the replica's durable copy. Rendered files retire after their durable output
copy. Same-G polling discards unused candidate files without changing outputs.
Any retirement failure refuses completion; identity, journal floors and published
outputs remain authoritative, and restart refetches the complete manifest.
Cancellation leaves its partial temporary file intact until the next attempt.
This is ordinary input-file lifecycle, not page-cache advice or peak manipulation.

The journal durably accepts G/digests/trust/nonempty history before publication.
Each gate writer reserves `max(on-volume+1,reserved+1,G)` before writing, retains the
existing pending-marker protocol, and writes generation last. A corrupt counter
refuses immediately, and so does a missing one on a volume that had a completed
publication (the journal's `published`, kept once set; a v1 journal's reserved
volumes and a staged volume of a v2 journal written before the field count as
published, saved once on open): that volume was wiped. A reservation whose first
write never completed (a read-only volume) retries on a pristine volume with a
number above it; any leftover of an interrupted write still refuses for operator
recovery. Gate observation requires
ready, exact local counter, role and applied material/routes digest. The edge
replica is not exposed until its route target is observed. Identical complete G
performs no new output writes; an interrupted target resumes from durable progress.
The agent hashes the copied `replica.json` and refuses (`ErrRecovery`) unless it is
exactly the manifest's. While G stays pending after the replica step, a retry finds the staged write and
the same bytes on the volume and leaves the replica and its counter alone. The
Postfix volume has its own rules ("Postfix writer" below).
Dovecot/replica reservations also precede their writes, and staged state is recorded
only after the complete file set. No cross-file or cross-container transaction is
claimed; partial filesystem failures never authorize reload or service health.

`privatefile.WriteFrom` streams through the same exclusive temporary, owner/mode,
short-write, file-fsync, rename and directory-fsync checks as ordinary `Write`.
It accepts exactly the bounded advertised size. All paths and output names are
compiled or operator configuration; data fields never become filesystem paths.
Cleanup replaces only known owned derived temporary files, never mailbox data.

## Name, roles and gates

`COMPOSE_PROFILES` and `NUNTIUS_SERVER_NAME` reach the agent as `--roles` and
`--name`. It keeps control, edge, store and filter, sorted, and ignores the profiles acme
and groupware; an unknown one gets a WARN. **Until a join was sent the flags
decide; after that the stored identity decides** (`identity.settle`), except for `filter`
(above): other flags are
refused with an ERROR, and the agent goes on with the stored roles, because its
mounts, networks and addresses do not depend on the profiles. Only another edge
address stops it. A token of a newly installed control replaces the stored pin in the
same way, until a join was sent.

`--gates` names one gate per role (`control=…,edge=…,store=…`). The agent dials those
of its roles in that order and takes the first that answers.

Control's roles can differ from the agent's. With fewer roles on control the
certificate request is refused before the manifest is read, so on that refusal
the agent reads the manifest to name both sides (`certificateRefused`,
`kindsDiffer`).

`/healthz` on 127.0.0.1:8084 answers 200 while passes end at least every ten minutes,
also while the agent waits for its token: it shows a hanging agent, not an
unfinished enrolment.

**The first set.** The Dovecots start before the server is enrolled, so they have
no `nuntius.conf` and no key of the agent. `dovecot.conf` sets a fixed start key
(`dovecotset.StartKey`, 64 zeros) before the include. While the greeting carries no
marker and no set was ever observed, the agent uses it to ask for the reload that
loads the first set; after that only the key in `nuntius.conf` works, until Dovecot
starts without that file. This happens only when `nuntius.conf` is lost and Dovecot
restarts, and it opens nothing to anyone new. The agent writes the file again, the role
reads unhealthy, and one more restart of that Dovecot loads the key. The start key is
no secret: the socket's directory is the boundary, and only the agent mounts it.

## Role volumes

| Volume | Files and access |
| --- | --- |
| Agent identity/journal/staging | Agent only, directories0700, private files0600; separate locked roots |
| Store gate | Existing `bundle.pem`0400 and `generation`0444; agent RW, only store gate RO |
| Edge gate | Keyless `egress.json`0400 and `generation`0444; agent RW, only edge gate RO |
| Edge replica | `identity.json`, `replica.json`, directory0700/files0400; agent RW, only shared edge consumer RO |
| Edge Dovecot | `client.pem` combines its local key and certificate; `trust.pem`, `nuntius.conf`, and `server.pem` if the edge holds a public mail certificate; directory0750/group 61143, files0440; only agent RW and edge Dovecot RO |
| Store Dovecot | `users`, `master`, `mail-crypt-private.pem`, `mail-crypt-public.pem`, `trust.pem`, `nuntius.conf`; directory0750/group 61143, files0440; only agent RW and store Dovecot RO |
| Postfix | `generation`0444, `tls.pem`0400 if the edge holds a public mail certificate, directory0700, all 65532:65532; agent RW, only Postfix RO |
| Edge ACME | `challenge.json`0400 and `generation`0444, directory0700, all 65532:65532, at `/var/lib/nuntius/edge-acme` (`--edge-acme-dir`); agent RW, only the ACME responder RO |
| ACME status | The responder's `status.sock`0600 in a separate0700 volume, 65532:65532, at `/run/nuntius-acme-status` (`--edge-acme-status-dir`); agent RO |
| Gate status | Gate-owned socket0600 in separate0700 volume; agent RO |
| Edge status | `nuntius-edge`'s `status.sock`0600 in a separate0700 volume, 65532:65532, at `/run/nuntius-edge-status` (`--edge-replica-status-dir`); agent RO |
| Edge queue | `queue.json`0644 of root, numbers without addresses, at `/run/nuntius-queue` (`--edge-queue-dir`); Postfix RW, only agent RO |
| Filter status | `status.json`0644 of rspamd (11333) and of clamd (1000), numbers without addresses, each in a tmpfs volume of its own at `/run/nuntius-rspamd-status` and `/run/nuntius-clamd-status` (`--filter-rspamd-status-dir`, `--filter-clamd-status-dir`); the service RW, only agent RO |

The replica identity file is exactly `{deployment_id,edge_server_id}`. This is the
explicit #129/#137 file handoff; #129's actual file consumer is still unmerged and
not accepted by this part. The accepted shared `Identity` also pins the edge private
IPv4 from local configuration, which this agent validates and persists. The
producer→agent→shared Loader proof does not substitute for #129's actual process.

Store user rows preserve disabled/inactive entries for previously accepted mail.
The fixed passwd-file interface supplies canonical address, uid/gid 61143, numeric
mailbox home and quota; it does not supply password hashes. `master` contains only
the cached Argon2id master hash. The existing global mail_crypt pair goes only to
store Dovecot. The edge replica retains the existing approved master plaintext
contract; edge Dovecot and gates do not receive it. Store-gate private keys remain
in the store-gate volume, not the store Dovecot files.

The current users interface renders `/var/vmail/<id>`. The full template mounts
mail at `/srv/vmail` and uses a domain/user layout. Resolving that interface belongs
to #100/#137 before activation; this part does not select the final mailbox layout.

The small `nuntius.conf` includes are typed material interfaces, not complete mail
service configuration; #100 supplies complete policy. The Postfix volume holds
`generation` and `tls.pem`, and no Unbound configuration is written. A watcher's
report row has `applied_generation:null`: a greeting never proves that it applied G.
The ordinary full Compose template is not activated by this part.

## Dovecot apply primitives (pklnx/nuntius#39)

Part 3 of pklnx/nuntius#2 adds the pieces the agent applies Dovecot with; part 4
(pklnx/nuntius#40) wires them into reconciliation ("Dovecot apply" below).
Architecture, section 5, "Dovecot reload and apply", has the design.

- `internal/dovecotset` validates material before any write (PEM, key and leaf,
  chain to an accepted anchor and validity, mail_crypt pair), writes
  `sets/<seq>/` (at most three sets: current, previous, one in progress) and the
  closed `nuntius.conf` template last, reads it back (the doveadm API key lives
  only there) and computes the set digest without marker and set number.
- `internal/dovecotapi` talks to the doveadm HTTP API on the agent-only Unix
  socket: one HTTP/1.1 request per connection, never `Connection: close`, a
  5 s bound, answers at most 64KiB (`who` 512KiB and 1024 rows on the edge,
  256 on the store; a larger `who` answer is `ErrTooLarge`, whose policy part 4
  defines), exactly one
  `doveadmResponse` with the request's tag; every error tuple is refused, also
  with HTTP 200. Its key never appears in an error or log line. The greeting
  probe reads T and S from the one bounded line of a new LMTP connection
  (port 24): `220 <host> Nuntius ready <T> <S>`. LMTP, because the login
  processes serve the IMAP listener and a compromised one could answer any T
  and S there.
- **Journal version 2** adds per Dovecot volume the target G, set, set digest,
  marker T, last seen S, previous set and phase; per reported component the
  floors (written, applied, counter, digest); and the revocation record
  ("Revocations" below).
  Floors never go down, an equal counter keeps its digest (`Floor.next`, below),
  and none of these
  records is dropped once written. The journal directory's closed name set adds
  the kick set file and `public-tls.json` with their temporary names (#40 dropped the Dovecot
  session snapshot names; the apply record holds the login pids instead). A
  version 1 journal is upgraded once on open, durably, before anything else
  runs; unknown fields, versions and names still refuse recovery.
  **An image older than this part refuses a version 2 journal, so the upgrade
  blocks an image downgrade** (N12; [operator guide](../operations/agent.md)).
  Version 1 never shipped in a release (v0.1.0 has no journal), so the
  version 2 schema may still change in place until the first release that
  contains it (0.2.0). After that release, any schema change needs version 3
  with its own upgrade.
- `scripts/dovecot-primitives-test.sh` runs these against the real
  `nuntius-dovecot` image in the `native` job of `compose.yml`, on both architectures.

## Dovecot apply (pklnx/nuntius#40)

The agent applies the edge and store Dovecot sets: normal reloads, which wait
for old sessions, and on the edge need reloads, which kick them or, when they
cannot be identified or kicked, end edge Dovecot (the forced close).

**Order per G** (data never waits for a set): store gate, then the store-gate
key, then `users` and `master` (each only when its bytes changed; a rewrite
sets the temporary file's mtime to max(now, previous + 1 s)), then the store
Dovecot step; edge gate routes, `replica.json` (before the edge step while G's
service anchor is the loaded set's `trust.pem` or no set is loaded, otherwise
right after it), then the edge Dovecot step, then the Postfix volume; last the
agent key. A same-G pass re-runs both Dovecot steps and the Postfix step, so a
deferred set applies later and the Postfix volume is repaired. Set material
stays in memory; only `users` and `master` use staging. The edge-dovecot key
moves from pending to current only once a set holding its leaf is observed;
until then a pending CSR whose leaf a validated publication carried is not
POSTed again (until the agent restarts).

**The Dovecot step** (`internal/agent/dovecot.go`): nothing happens while the
observed record's digest equals the new one. Otherwise: (1) a normal reload
must be allowed (below; only with a loaded configuration); (2) the next set
number is above the pointer's, the failed set's and every set on the volume;
every set but the observed one and the pointer's is pruned; the set is
written; (3) the journal
records `set_written`; (4) `nuntius.conf` is renamed; (5) `pointer_written`;
(6) the greeting decides (table); (7) the reload decision again, then the
current login pids and `reload_sent`; (8) `Reload`, then the marker every
250 ms for up to 10 s (a timeout or a protocol error still polls; an API
refusal or 401 is a persistent cause, and since Dovecot never loaded the set
`nuntius.conf` goes back in the same pass as below); (9) a refusal rolls back;
(10) `observed`, then the sets other than the previous and a failed one are
pruned. If step 7 no longer allows the reload, `nuntius.conf` goes back byte
for byte without a reload and the record is observed at the previous set.
Only a refusal this pass's poll saw keeps the digest from being retried; a
rollback found on resume may have been a deferral, so the set is tried again.
A record observed at the previous set whose pointer names the failed set is a
late acceptance whose journal write was lost: the next pass finishes the
commit forward.

The apply record (journal v2, `dovecot`): target G, set, set digest, marker,
S, `previous_set`/`previous_marker` (the last observed configuration),
`failed_set`/`failed_marker`, `anvil_pid` (the baseline under S),
`reload_pids` (at most 32), the phase, and the fields of the forced close:
`close_at` (the time of the last one), `close_count` (how many count for the
bound), `close_start` (S right before it; missing if there was no greeting),
`close_open` (no new S seen since) and `close_need` (the open close is one of a
need reload). A new set keeps these five. A journal
without the last three opens: an open close in it counts as the first.

| Greeting (probe after the pointer write) | Same S | New S |
|---|---|---|
| target marker | observed | observed (S and anvil baseline restart) |
| previous marker | not applied yet: reload | the restart loaded the previous pointer, the disk names the target: reload |
| failed marker | late acceptance: commit forward | commit forward if the pointer names the failed set, otherwise `ErrRecovery` (also reached when Dovecot restarts in the instant between a delayed load of the failed set and the rollback rename) |
| other marker, or no Nuntius marker with a first set | one reload to the current pointer; `ErrRecovery` if it stays | `ErrRecovery` |
| no connection, `Waiting for authentication process` | no decision, `pending` | no decision |

After the 10 s bound: the previous marker with the same S means refused (the
pointer is rolled back, the failed set kept, its digest not retried until G
changes or the agent restarts); a first apply has no previous set and stays
`apply_failed`, pinned the same way: its pointer stays, so later passes only
probe (a Dovecot restart that loads it is observed) and never reload it.
Only the attempted digest is pinned. A new G after a first apply that was not
loaded probes it once; unless Dovecot shows it, the new material is a fresh
first apply (a new set, still no previous set), not a reload of the old one.
The old set stays as its failed set: with no previous set, any later load of
it (a delayed reload, whatever S) is the agent's own and commits forward. S
is the one read right before the Reload: the store journals the current S
in the reload decision and on passes with nothing to apply (the edge with
its anvil baseline), so a store restart since the last observation is not
mistaken for a new S. No greeting in the reload decision means no decision
(`pending`). A greeting without the Nuntius marker (no nuntius.conf loaded, so
no set of ours) is an answer with no S: the decision goes on, but without the
anvil guard, which needs an S to tell an anvil restart from a Dovecot restart
(no set of ours means no kick of ours to lose). Once an anvil baseline is
journaled, a set of ours was loaded: such a greeting then means `pending`,
unhealthy and no decision. The same holds in `pointer_written` once a set was
observed: "the greeting does not carry the Nuntius marker: restart edge
Dovecot", no reload and no `stop`. A first set still gets its reload.

| Crash after | Resume |
|---|---|
| set written, before `set_written` | the next number is above it; a new set |
| `set_written` | pointer names the target: `pointer_written`; else write the pointer |
| pointer renamed, before `pointer_written` | reads the pointer first: `pointer_written`, probe |
| the kick of a need reload, before `reload_sent` | probe (table); the decision runs again, compares anvil with the journaled baseline and kicks what is old now |
| `reload_sent` of a need reload, before `observed` | the previous marker: the decision runs again; the target marker: the check after the reload runs again, anvil included |
| `close_sent` of a close after the reload, before its pointer rename | the pointer still names the loaded marker: write the new one, then as below |
| `close_sent`, before or after `stop`, or during the outage | the forced close is judged as below, with the journaled `close_start`. `stop` is never repeated for it: if it had no effect, the next close is a new one under the bound |
| `pointer_written`, `reload_sent` | probe (table); a pointer at the previous set is the deferral rollback (`pointer_written`) or the refused rollback (`reload_sent`) |
| rollback pointer written | the rollback record, failed set kept |
| marker seen, before `observed` | probe: observed |
| observed, before the key promotion | the promotion repeats (idempotent) |

**Normal reload rule:** the 60 s spacing; no persistent cause under the
current S; on the edge a known state: `who`, then `processStatus` for
`imap-login`, `pop3-login` and `anvil`. A session whose login pid is not a
current login pid is old and defers the reload. Unknown (a row without an IP,
a name outside the address grammar, `ErrTooLarge`, a protocol error) defers
it with a WARN. An anvil pid other than the journaled baseline under the
same S defers it with an ERROR until S changes ("anvil restarted"). Refusals
of `who`, `processStatus` or `reload` by the allowlist and 401 are logged at
ERROR once and make the role unhealthy; on the edge `who` and `processStatus`
are probed at start and after every new S even with nothing pending or with a
refused set pinned, on every pass until both answer. On both
roles a new S clears a persistent cause (the role is healthy again) until a
probe or a reload sees it again; a cause recorded without a greeting (no S)
clears on the next greeting. The
store has no kick and no budget.

**Need reloads** (edge, `internal/agent/dovecot_need.go`). The loaded set, not
the new one, is judged against the latest accepted G: its leaf's serial is
revoked in G's store-client list, its leaf ends within 72 h, G's service
anchor is not its `trust.pem`, or G's store-client anchor did not issue its
leaf. The public certificate adds one more ([Public TLS](#public-tls-pklnxnuntius100)). A list without the loaded serial, a new key and a changed template are
no need. Neither old sessions nor the 60 s spacing hold a need reload back:

1. Steps 1 and 7 read the greeting, `who` and `processStatus` as above.
2. Known state: right before `reload_sent` the old sessions are kicked, one
   call per address with up to 50 users (`proxyKick [users…, ip/32]`), so the
   same users' sessions from other addresses survive. A name outside the
   address grammar never goes into a mask: its address is kicked alone. Above
   20 addresses the names go without addresses. The phase ends after 10 s.
   A kick that fails without a refusal is a WARN; steps 3 and 4 follow.
3. After the kicks `processStatus` gives `reload_pids` and anvil's pid. An
   anvil other than the one of the decision had an empty table for the rest
   of the kicks: forced close instead of the reload, and the same when the
   answer is refused or unusable. An unreachable API sends neither: the
   pointer stays and the next pass decides again.
4. After the target marker under the same S, sessions of neither the replaced
   generation (`reload_pids`) nor the current one are kicked once more; what
   is left after 10 s is an ERROR. Every answer counts only with the baseline's
   anvil. With another one, or one that cannot be compared until the bound,
   the check ends in a forced close (Q3 (c)), although
   the reload has run: `who` can no longer show whether an old generation is
   left, and until a restart every normal reload would wait and every need
   would be a forced close anyway. If only `who` fails to the end, it is an
   ERROR and the reload stands, since step 3 has confirmed the kicks. With an
   unreachable API, and within 60 s of the last close, the record stays in
   `reload_sent`, unhealthy, and the next pass checks again.

A need reload ends the sessions of the generation before the loaded one. The
sessions of the loaded generation keep the replaced leaf until they end or the
store gate closes them (once it has the list, or at the leaf's expiry).

| Cause | Normal reload | Need reload |
|---|---|---|
| old sessions, known | deferred | kick, reload |
| `who` or `processStatus` too large or malformed, a row without an IP | deferred, WARN | forced close |
| a name outside the grammar with an IP | deferred, WARN | that address is kicked alone |
| anvil restarted under the same S | deferred, ERROR, unhealthy | forced close, also when it restarts during the kicks or is seen after the reload |
| `who` or `processStatus` refused | no reload, ERROR, unhealthy | forced close |
| `proxyKick` refused | normal rule, ERROR, unhealthy | forced close, also without old sessions |
| `reload` refused, 401 | no reload, ERROR, unhealthy | the same; no forced close (a 401 refuses `stop` too) |
| no greeting, API unreachable | pending | pending |

Without a greeting a revoked or expiring certificate is not replaced either; the
store gate refuses it.

**The forced close:** (1) the set and the pointer are written as usual; (2) a
greeting without the target marker; (3) `close_sent` and the `close_*` fields are
journaled; (4) `stop`. A dropped connection, a timeout and an answer all count
as sent; no reload is sent in `close_sent`. A close after the reload names the
same set with a new marker and the loaded one as the previous, and only then is
the pointer renamed.

*When it may be sent.* The first three closes are at least 60 s apart. From the
fourth on there is one per hour (`closeSlowSpacing`), with one ERROR when that
begins. Until then the cause ends in "forced closes are limited to one per hour,
next at 14:20 UTC". The count starts again after 24 h without a close, or when S
changes and the change does not belong to a close: the first new S after a `stop`
belongs to it, however late it comes. The bound survives an agent restart and a
new set. Nothing is sent to a Dovecot that is *unreachable*: neither a greeting nor
an answer of the API, where a refusal is an answer.

*What proves it.* An S other than `close_start`, or an outage after the `stop`:
the API socket refused the connection or was gone (`ECONNREFUSED`, `ENOENT`).
Dovecot's master holds that socket, so its end is also the end of every login process.
No greeting, a timeout, a full socket and a dropped connection prove nothing.
After an outage the agent decides only once the API answers again. The target
marker under the old S is no proof either: a delayed reload can load the set.

| After the `stop` | Result |
|---|---|
| ended, the target marker | observed; the anvil baseline and the persistent causes start again |
| ended, the previous or the failed marker | the close is done; the probe of `pointer_written` reloads or rolls back; no further `stop` |
| ended, no greeting for 70 s or one without a marker | the close is done; no reload, no `stop`; unhealthy, "restart edge Dovecot" |
| ended, a marker the agent does not know | the close is done and journaled with the new S; then recovery is refused |
| not ended after 10 s | ERROR "the forced close had no effect", and a revocation stays open. With the previous marker the pointer goes back, observed at the previous set. With the target or the failed marker the record follows what is loaded. Without a greeting nobody knows what is loaded: `pointer_written`, and the probe decides once there is one. If only the marker differs (a close of the loaded set), it puts the pointer back without a reload |
| not ended, a marker the agent does not know | recovery is refused |
| unreachable | `close_sent` stays; ERROR after 70 s, "check the restart policy" |

The close of a need reload that had no effect although its set is loaded (an
earlier reload loaded it) leaves no need that would ask for another one.
`close_need` keeps it: the role stays unhealthy, also after an agent restart, and
the close is tried again under the bound until S changes. If the old set is still
loaded, its need asks again. A close for revoked sessions is repeated by the kick
pass, and here only while anvil differs from the baseline.
A refused `stop` does not count. Without a greeting it also leaves the record in
`pointer_written`. Otherwise it puts the pointer back byte for byte without a reload, observed
at the previous set, unhealthy; the next try is under a new S or an hour later.
After the reload that is the new set, so no need is left and nothing is tried
again; the role stays unhealthy ("anvil restarted") until S changes. If the
check after a need reload cannot tell whether anvil is the same while a refused
`stop` still waits, the set is observed with an ERROR ("could not be checked").
`stop` has no safe probe, so a missing allowlist entry shows only then.
`proxyKick` is probed at start and after every new S with a user that cannot
exist and 0.0.0.0/32.

**Anvil baseline:** `processes` is the only place that records and compares
anvil's pid. Whenever `processStatus` has answered under an S, the pid is
journaled or compared, whatever `who` said and whatever the caller then decides;
every session classification asks `processStatus`, also when `who` fails. The
60 s spacing and a persistent cause hold a normal reload back only after that.
A restart between the decision of a normal reload and the reload defers it.

**Limits:** an anvil restart between Dovecot's start and the first pass that
gets anvil's pid under the new S is not noticed. "anvil restarted" is in the
agent's memory, its baseline in the journal: after an agent restart the role
reads healthy until `processStatus` answers again.

**Flags:** `--edge-dovecot-api` and `--store-dovecot-api` (default
`/run/nuntius/<volume>-api/doveadm.sock`), `--edge-dovecot-imap` and
`--store-dovecot-imap` (the Dovecot's private plain IMAP address, an IP
literal inside the private and outside the mesh networks). Without an IMAP
address sets and pointer are written but never observed (`pending`).

**Migration:** at start and before each step the flat files of earlier
builds go (edge `client.pem`, `trust.pem`; store `mail-crypt-*.pem`,
`trust.pem`; their temporary files), and `nuntius.conf` only if it is byte for
byte one of the two old renderings. A modified one refuses recovery and
removes nothing. `users` and `master` stay.

**Latency:** a data-only G reaches Dovecot with the next lookup (no reload).
A new set applies within one pass when allowed; a deferred set waits for the
next pass that allows it (without a need, an edge set waits while any
old-generation session lives; with one it applies in the same pass).

### Native Dovecot apply fixture

`scripts/dovecot-apply-test.sh` (`native` job of `compose.yml`) runs
`TestDovecotApplyNative` once per phase as a new agent (uid 65532, groups
61143 and 2528, read-only root) against real Dovecots of the verified
`nuntius-dovecot` image and the release's real edge and store gates: the
gates' material (the store gate's bundle from `internal/pki`, the edge
gate's route), migration and first apply (N9, N1), a data-only G with a
master login (N3), mail_crypt (N8), proxied sessions through both gates over
TLS with the agent-written key-first `client.pem` and service-only
`trust.pem`, a renewed leaf reloading normally while the session survives,
then the old leaf revoked at the store gate and refused there while a new
session passes with the renewed one (N2), deferral by an old-generation
session (N4), a refused set (N5), a reload that arrives after its rollback
(N5b), an anvil restart between the pointer write and the reload and a refused
set after it (N5c), the API key (N7), a need reload (N10), an anvil restart
between two agent runs (N11) and the forced close (N12, with the outage of the API
socket), also when anvil
restarts right after the kicks or right before the reload is sent, and with an
allowlist without `stop`. The `public` phases use STARTTLS on the private port:
there is no TLS without a certificate, a session survives a renewal, the last 72
hours end only the old session, and an anvil restart then ends all of them once.
Before the first apply, a store without an agent answers 451 to every recipient,
and one with users but without the mail key 451 after `DATA`, with nothing
stored. With a set, a recipient the store does not hold gets 451 and the master
user cannot log in to it. Each role's allowlist refuses a command it does not
name, and an IMAP greeting with the right T and S is refused as a proof. Every
Docker restart in the script must show a new S. That also starts the count of
forced closes again; otherwise the later closes would wait an hour. The `revoke` phases
(pklnx/nuntius#42) run last, with
`nuntius.lua`, a real `nuntius-edge` and signed replicas: a changed password,
status, protocol flag, domain, route, a rename and a delete each end that user's
IMAP sessions, one user's in two generations and from two addresses, one after a
mixed-case login, while a neighbour's session stays; a login that hangs at the
paused store gate until after pass 1 ends in pass 2; the agent ends itself with
SIGKILL after the record, the set file, the replica and pass 1; an anvil restart
ends in one forced close and the store sees no old connection; a lost replica
ends every session without a restart. A real Postfix then has a delivery open to
edge Dovecot, which waits for the paused store gate, when a forced close ends edge
Dovecot: Postfix defers the mail and delivers it once afterwards, encrypted, and
nothing bounces. N3 writes `users` and `master` as the agent's
writer does, not through `publishStoreData`, and does not change the master
password (TestUsersUnchangedNotWritten and TestUsersMtimeRaise cover the
writer).

Both Dovecots read the production `dovecot.conf` of their role and run on the
template's runtime: user, capabilities, security options, tmpfs mounts,
read-only root, limits, command (`nuntius-dovecot-start`) and the doveadm
socket's volume come from `docker compose config`. A new key or mount of the
template's two services fails until it is mirrored or listed here.

| Delta | What |
|---|---|
| Edge passdb | a static passdb with the Lua passdb's proxy reply (`proxy`, `ssl = yes`, `host`, `hostip` of the edge gate, `port` 20000, `master`, `pass`) instead of the Lua passdb with nuntius-edge. The `revoke` phases and the delivery have production's `passdb lua` |
| Edge `login_proxy_timeout` | 10 minutes, only in the phase of the late login, so that Dovecot keeps the login while the store gate is paused |
| Edge `doveadm_allowed_commands` | without `stop`, only in the phase of the refused close |
| Store volumes | mail and indexes on tmpfs |
| Both services, not mirrored | image (the verified ID), networks (the fixture's, IPv4 only), healthcheck, logging, dns, depends_on, profiles, build |

Not in this fixture: the real control API and the agent's 96 MiB cgroup
around these phases. `scripts/agent-enrol-test.sh` (test 15b) runs the agent
service with both.

**Limits (pklnx/nuntius#45).** The script reads the cgroups of both Dovecots before
each restart of its own, which ends the cgroup, and at the end: the peaks of memory and
pids are at most 90 % of the limits, with no out-of-memory and no pids event. A forced
close by the agent also ends the edge's cgroup; what ran before it is not read. The load itself is
not repeated here ([Dovecot reload](dovecot-reload.md#deviations-from-the-plan)).

The restart policy is the template's (`unless-stopped`); the script fails if
that would not start Dovecot again after `stop`, which exits 0.

**Crash rows (N6).** `TestApplyCrash` covers every journal phase and rename
in process. The native rows end the agent with SIGKILL, sent by the test
process to itself (the container has an init, so it is not pid 1), at a
journal step or an API call: the written set before and after `set_written`, the renamed pointer before and after `pointer_written`,
after the kicks, before and after `Reload`, at the remnant check, before the
promotion, and for the forced close before `stop`, after it and during the
outage. No step lies inside the migration or a set write. There the test makes
the state such a kill leaves (`nuntius.conf` removed, the other flat files
there; a set with `client.pem` and an empty `trust.pem.tmp`) and then kills
itself. A new agent then finishes. A kernel-level kill at every instruction is
not claimed.

## Postfix writer (pklnx/nuntius#41)

`internal/agent/postfix.go` writes the volume that Postfix's reload watcher
reads (`--postfix-dir`, default `/var/lib/nuntius/postfix`, `65532:65532` 0700).
Postfix mounts it read-only with `NUNTIUS_GENERATION_DIR` set to the mount point
(pklnx/nuntius#44). Its master reads the volume as root through `DAC_OVERRIDE`,
which the template already grants; no other user needs it.

**Files.** The list is compiled. It is `tls.pem`, the public mail certificate:
the key, then the chain, leaf first, for `smtpd_tls_chain_files`. Without a
certificate there is no file. The digest of the set is SHA-256 over a version
prefix, then the name and the content hash of every file that is there, in list
order.

**When it writes.** One predicate decides: the volume is complete when
`generation` equals the journal's reserved number, the files on disk have the
wanted digest, and the journal does not hold another digest for that number.
Complete: nothing is written, so a data-only G causes no reload. Otherwise the
step journals the next number (`max(file, reserved) + 1`, at least G), writes the
files (0400), removes those that have no content any more, then writes
`generation` (0444), and journals the result.

**The report row** `edge/postfix` (written G, no applied G, counter =
`generation`, digest = the file set) is journaled together with the finished
write, before any report carries it ([Reports](#reports-pklnxnuntius41)). `Floor.next` computes the row for
every component: nothing goes down, and another digest under a counter that is
not higher takes the held counter + 1. `Journal.Update` accepts exactly the rows
that `Floor.next` leaves unchanged. So when a later release computes the digest
differently, the Postfix step takes one new number instead of ending in
`ErrRecovery`.

| Point | Next pass or start |
| --- | --- |
| Ended after the reservation or between files | Not complete: higher number, all files again. No reload has happened |
| Ended after `generation`, before the journal | Complete: only the journal is written. No second reload |
| A write fails (read-only volume, full disk) | One WARN. The pass goes on and still sends its report, with the held row and `healthy:false`; every pass tries again under a higher number. Nothing else is written again |
| `generation` missing, above the reserved number or below the journaled one; files other than the journaled ones | One WARN with the cause, then written again under a higher number, also at the same G |
| Foreign name, link, wrong owner or mode, unreadable `generation` | `ErrRecovery`; nothing is overwritten |

**The template does not reload Postfix** (`NUNTIUS_RELOAD_COMMAND: "true"`,
pklnx/nuntius#5). Every connection gets a new `smtpd`, which reads `tls.pem` when it
starts, so a new certificate needs no reload. The watcher still logs each new
`generation`.

The reason is a limit of `postfix reload` (measured, Postfix 3.10.13): a connection
that comes within a few milliseconds of the reload can stop all later ones. Port 25
then gives them no greeting until a client that was connected at the reload has left;
another reload does not help. It happens when every `smtpd` has a client, and also with
an idle one: in 12 of 25 tries with a connection 1 ms after the SIGHUP, in none from
6 ms on. A restart of the container ends it. The image itself still reloads by default.

The step runs in every pass, also when a gate does not show its files. Then G
stays behind at that gate, but a wiped Postfix volume is written again.

An interrupted write of the agent itself is no repair and is not logged as one:
the journal then holds a reservation above the last row. A lost volume whose
first write was never journaled looks the same.

`scripts/agent-postfix-test.sh` (`native` job of `compose.yml`) runs `TestPostfixNative` as a
new agent per pass against the verified `nuntius-postfix` image and its watcher:
one reload per new value, none for a data-only G, an agent that ends before and
after `generation`, a read-only volume and a wiped one. The agent ends itself
by its own exit at a named step. The fixture list there and in the unit
tests holds `tls.pem`. `TestPostfixTLSNative` renews a real certificate with
Postfix's TLS switched on: an open STARTTLS session survives, and new connections
get the new one. The script then runs `TestReportNative` (next section).

## Reports (pklnx/nuntius#41)

After every pass the agent reports to control (`internal/agent/report.go`):
after one that ended normally, one where a gate does not show its files, and
one with a failed Postfix write. `ErrRecovery` stops the agent without a
report. A report is a set of rows, one per component. Each row comes from
evidence, never from the fact that a step ran:

| Component | Written | Applied | Counter | Digest | Healthy |
| --- | --- | --- | --- | --- | --- |
| `agent` | G | G | G | the role bundle | the publication is complete and the agent key promoted |
| `store-gate`, `edge-gate` | G once its files are written | G once the gate showed them | the reserved number | the bundle's material; the routes | the gate showed them in this pass |
| `dovecot` (both roles) | G once `users` and `master` on the volume are G's and `nuntius.conf` names G's set | G once a greeting read for this report shows the marker on the volume | +1 for every new digest | what is on the volume: the set; on the store the set, `users` and `master` | such a greeting, a healthy last apply step, and `* OK ` from IMAP (port 143) |
| `edge` | G once `replica.json` is written | what `nuntius-edge` says, never above written | the reserved number | SHA-256 of `replica.json` | `ready` with the written G and digest, and the file is still on the volume |
| `postfix` | G once the volume is complete | `null` | `generation` | the file set | the volume is complete, and `220 ` from SMTP (port 25) |

Without the evidence for this G a row keeps its last values. `Floor.next`
makes every row monotone, and the journal has it before a report carries it.
So a lost answer, a crash at any step or an agent restart never leads to a
report that control refuses (409).

- **A component that never applied anything is left out.** The protocol has no
  row without an applied generation (Postfix, a watcher, needs none). From its first
  row on it is always sent, if need be with `healthy:false`.
- **Role health** (`roleHealth`): every expected component is there, healthy, and
  has written and applied G. Otherwise the error code is `apply_failed`
  (Dovecot refused or failed a set, `nuntius-edge` refused the replica or
  its identity, or the kicks of revoked users cannot be confirmed) or `not_ready`. Reports no longer use
  `configuration_incomplete`; the control API still answers HTTP 503 with that name.
- **When.** At once when a row or G changed, otherwise every 30 s. A clock
  that was set back makes the report due at once; it never holds one back. The bound is
  one report per role and pass (5 s): a stuck gate, which gets a new number on
  every pass, and a `nuntius-edge` whose applied generation rises reach it. A
  change of health alone waits for the 30 s, and SMTP, IMAP and the marker over LMTP are
  probed only when a report is due.
- **Logs.** One line when a role's health changes: role, component and a fixed
  cause, never a peer's text.

**What the peers can do.** One reader serves the gates' and `nuntius-edge`'s
status sockets: private directory and socket, two seconds, no redirect, 4 KiB,
closed JSON. `validEdgeStatus` refuses an answer that cannot be true: another
schema or an unknown code; `ready` with a code, without an applied generation
or with an empty or past store deadline; a generation without a digest or the
other way round; `identity_refused` with an applied generation; a generation
above the written one; the written generation with another digest, or an older
one with the written digest. Such an answer is unhealthy, changes no row and
is logged once. An accepted applied generation is journaled as a floor, at
most the written one. So a compromised `nuntius-edge` can claim to have
applied what the agent wrote, and with that it can only lie about itself:
it cannot change written, counter or digest, another component, or stop the
agent. The banner probes read at most 1024 bytes in at most 5 s, before they
write anything. A probe without a configured address (`--edge-postfix-smtp`,
`--edge-dovecot-imap`, `--store-dovecot-imap`) is unhealthy, never assumed healthy.

**The volume no longer holds G's files, but the row says G.** A row never goes
back, so `written` and `applied` stay at G and the component is unhealthy:

- The wanted Dovecot set changed at the same G (an agent release that renders
  `nuntius.conf` differently) and its reload is deferred or refused. It heals
  when the set loads. A set that differs only in the public certificate is
  still G's ([Public TLS](#public-tls-pklnxnuntius100)).
- `users`, `master` or `replica.json` was lost or changed from outside, or a new
  agent release renders `users` or `master` differently (then on every store).
  **Known limit:** the agent does not write them again at the same G; the
  component is unhealthy until the next G. If the file changed, the store's row names the
  digest of what is there.

**Tests.** `TestReportsAccepted` runs the real control API and database.
`TestReportRandomInterleavings` compares every report of random passes, with a
crash at every hook, with a second statement of this table
(`NUNTIUS_REPORT_SEEDS` raises the number). `scripts/agent-postfix-test.sh`
runs `TestReportNative` as a new agent per pass against the status socket of a
real `nuntius-edge` and the SMTP greeting of the real Postfix, with agents that
end at the replica's and the report's steps.

## Revocations (pklnx/nuntius#42)

A changed password must also end the sessions that edge Dovecot already proxies.
The agent records who must go before it writes a new replica
(`internal/agent/revocation.go`, `internal/edgereplica/users.go`), and ends their
sessions once `nuntius-edge` serves it (`internal/agent/revocation_pass.go`, "The
kick pass" below). Only the affected users' sessions end. Edge Dovecot is closed,
which ends every session, only when the agent cannot confirm the kicks
(maintainer, 2026-12-23).

**Who.** `edgereplica.Inspect` returns a `UserIndex`: per mailbox 16 bytes of
SHA-256 of the canonical address and 16 bytes of SHA-256 over the mailbox ID, the password hash,
the mailbox state, the three protocol flags, whether the domain is active, the
store and that store's route. A user is revoked if their entry in the replica on
the volume (the baseline) is missing from the new one or differs. New users are
not. The baseline is decoded with every check of a candidate except its dates:
an expired replica was still served.

**The set.** `revocation-kicks.set` in the journal directory: the line
`nuntius-kicks-v1`, then entries of 24 bytes, a user key and the big-endian G of
the change, sorted, each once. The key of zeros means every user. The journal
names the file by digest.

**The record** (`revocation` in the journal): `baseline_sha256`, `target_sha256`
and `target_generation` of the replica write, `kicks_sha256`,
`previous_kicks_sha256`, and the values that divide the entries by their G:

| Group | G of its entries | Waits for |
|---|---|---|
| done | up to `done_through` | nothing; the next set leaves them out |
| closing | up to `closing_through` | pass 2, counted from `closing_since` |
| next | up to `pass1_through` | the end of the closing group |
| waiting | above | pass 1; `waiting_since` is when it was first blocked |

The write is open while the baseline and the target differ.

**Order.** Before `replica.json` of a new G is written: compare; build the new
set; write the record; write the set file; then reserve and rename the replica.
The journal update that marks the volume staged also closes the write. So the
entries are durable before `nuntius-edge` can serve the change.

| Stop after | The next pass finds | It does |
|---|---|---|
| the record | the old replica, the previous set | compares again |
| the set file, or the reservation | the old replica, the new set | compares again; the same G gives the same bytes |
| the rename | the new replica, the new set | same G: closes the write. A newer G: compares with this replica |

If another G comes after a stop, the users of the skipped G may stay in the set.
They are kicked once without need.

**What counts as lost.** While a write is open the volume may have the baseline
or the target, afterwards only the target; the previous set file counts only
while the write is open and the old replica is still there.

| Journal and volume | Result |
|---|---|
| no record, no replica, never published | first run: nobody |
| no record, published, a replica that decodes | upgrade: it is the baseline |
| no record, published, no replica | baseline lost |
| no record, never published, but a replica on the volume | baseline lost: the journal was wiped and the identity kept |
| a record, and a replica that is missing or that the record does not name | baseline lost |
| a replica that does not decode | baseline lost |
| the set file is missing or not the journal's | set lost |

A lost baseline adds "every user" at the new G, a lost set adds it at the
record's G, the newest a lost entry can have. Each is logged as ERROR. A lost file
stands in the record as 64 zeros, so a stop does not turn the loss into a first
run. A set file the journal does not name is the rest of a finished set: it is
removed and is no loss. The kick pass compares the set file with the journal
itself, so a lost set does not wait for the next G.

If the volume is restored to exactly the state before a write that is still open,
a user that only the lost generation had is not recorded.

**A new entry always waits for both passes.** If its G is not above
`pass1_through`, or something was lost, the group values go back to 0 and every
entry that is not done waits again. This matters when a lost replica is written
again at a G that was already served and kicked.

**Bounds.** Per group a user has one entry, in the waiting group two: the oldest,
so that a newer change cannot postpone the kick, and the newest. So a change
between these two is kicked only when the newest G is served. A group with more
than 20,000 users becomes "every user" at its oldest and newest G, with one ERROR.
So the set has at most 80,000 entries, 1,920,017 bytes.

**The kick pass.** Every entry is kicked twice. Pass 1 comes once `nuntius-edge`
serves its G; earlier the client could log in again with the old password. Pass 2
comes D = 65 s later, for a login that was accepted before the change and reached
its store only after pass 1. D is twice `login_proxy_timeout` (30 s, written out
in `deploy/edge/dovecot/dovecot.conf`; `TestLoginProxyTimeoutPinned` compares the
two) plus 5 s, because Dovecot may start a new connection attempt until just
before the end of the first timeout. An entry that waits in the group "next" gets
pass 2 between D and 2 × D after pass 1, plus up to two pass intervals.

The pass runs at the start of every `Reconcile`, before the agent asks control, and
again after the volumes are written. So neither an unreachable control nor a stuck
gate holds a due kick back.

1. A forced close that is still open (`close_sent`) is finished first.
2. The status of `nuntius-edge` gives the served G. It is compared with the
   record (`target_generation`, `target_sha256`). If nothing is due, the pass ends.
3. The greeting gives S, `processStatus` anvil's pid, `who` the sessions.
4. Each name that fits the address grammar is hashed and looked up in the due
   entries. The found names are kicked without an IP, so on every address and in
   every generation of Dovecot, up to 50 per call. Other names are never sent.
   Nothing that is wrong with one name or with anvil keeps the others from being kicked.
5. `processStatus` again, then the decision.

| Seen | Result |
|---|---|
| every call answered, every name valid, anvil the one of the baseline | confirmed: the groups move on in one journal update |
| the API gives no answer, or one kick has none | the next pass tries again; it sends only kicks that were not answered |
| the API answers, but there is no greeting or none with the Nuntius marker | the due kicks go out on every pass and are never confirmed; after 5 minutes a forced close, also while a change of the Dovecot set is open. Before that no close, whatever else is wrong |
| 401 | the same, and unhealthy at once; `stop` would be refused too |
| a name outside the grammar | forced close |
| anvil restarted, or not exactly one anvil | forced close |
| `who` or `processStatus` refused, malformed or too large, `proxyKick` refused | forced close |
| one of these while a change of the Dovecot set is open | no close, tried again after the Dovecot step; unhealthy at once, except for an anvil restart |

Which kicks were answered is in memory only, by user, G and pass. So a newer
change of the same user is another kick, and an agent restart can repeat some.
D runs on the monotonic clock and starts again with the agent; a wall clock that
was set back holds nothing back. Pass 2 can also end a session that logged in with
the new password: the agent cannot tell the two apart, and the client reconnects.

The forced close is the one of "Dovecot apply", with the loaded set under a new
marker and the same bound; kicks go on meanwhile. Once it is proven, no
session and no login in progress is left of the time before it. That ends both
passes for every entry whose G was served before the close. If `stop` is refused,
or has no effect, the kicks stay pending and the edge is unhealthy. When everything is done, the
journal drops the set, then the file goes. A stop in between leaves a file the
journal does not name.

**Health.** The `edge` component is unhealthy with `apply_failed` at once if the
API refuses the key, a name does not fit the grammar, or a close is refused or not
proven; and if pass 1 is not confirmed 5 minutes after it was first blocked, or
pass 2 not 5 minutes after its time. Both times are in the journal, so neither a
newer G nor an agent restart starts them again. Logs have counts and causes, never
an address.

**Limits.** `who` is bounded (1024 sessions, 512 KiB). The login services of the
edge's `dovecot.conf` accept at most as many (`client_limit` × `process_limit`, IMAP
and POP3 together), so only two generations of login processes during a reload can
pass the bound. Above it a revocation is a forced close, also one of a user without
a session, and a `who` that stays refused means one close per revocation, up to the
bound of the forced closes. A session the agent cannot kick can therefore outlive
its user's access: by about one hour after the last close, and 5 minutes more if the
greeting is missing. If `stop` is refused or has no effect, or the API refuses
the key, it lives until somebody restarts edge Dovecot. A first set that was
never observed has nothing before it to close. The 5 minutes without a greeting
are in memory and start again with the agent, after a greeting, and when the API
socket was refused or gone in between. A timeout does not start them again. A compromised login process can hide its sessions from `who` or answer a
kick without closing the session; the agent cannot see that. POP3 sessions take
the same path but are tested only with fakes.

**Tests.** `TestKickPassRandom` runs random changes, stops, agent and Dovecot
restarts, lost files, missing greetings, closes without effect and API failures
against the fakes, and checks that no session of a revoked user is left at the
end and that the closes keep to their bound (`NUNTIUS_KICK_SEEDS` raises the
number). The bound and its table: `close_bound_test.go`. Fixed cases for the record: `TestKickSetCrashWithPendingSet`, `TestTwoStops`,
`TestBaselineAcrossReplicaRename`, `TestBaselineTable`, `TestKickSetLost`,
`TestLostBaselineAtServedGeneration`, `TestBoundKicks`, `TestUserIndexRevoked`; for
the pass: `revocation_pass_test.go`. Against real Dovecots, `nuntius.lua` and a real
`nuntius-edge`: the `revoke` phases of the
[native fixture](#native-dovecot-apply-fixture).

## Bans (pklnx/nuntius#161)

On an edge every pass begins, right after the revocations, with an exchange of
[bans](edge-service.md#bans-of-every-edge) (`internal/agent/bans.go`): `GET /bans` from
nuntius-edge, `POST /agent/v1/bans` to control, `PUT /bans` to nuntius-edge. The three have
five seconds together. Nothing of it fails the pass or needs a publication, and nothing is
stored on disk.

| What happens | Effect |
|---|---|
| Normal | a ban is at the other edges after one pass of each agent, about 10 to 15 seconds |
| The agents wait after errors | each wait is at most 60 seconds. If the second agent asks just before the first one reports, both waits count: a little more than two minutes after an outage (`TestBansAfterAnOutage`) |
| nuntius-edge does not run | the step is left out without a line; the reports already say that it is not ready |
| nuntius-edge is of an older release (400) | the step is left out |
| Control gives no answer, or one that cannot be right | nuntius-edge keeps the list it has |

Each cause is logged once (WARN `bans: …`), and once when it is over.

## Mail status (pklnx/nuntius#163)

At the end of a pass, whatever became of it, the agent of an edge or a filter tells control how
mail goes there (`internal/agent/mailstatus.go`, `POST /agent/v1/mail-status`
[Agent API](agent-api.md#mail-status)): once a minute, and at once when the way to the filter opens
or closes. It has five seconds, never fails the pass, and stores nothing on disk.

- **The numbers of waiting mail** are in `queue.json` in the volume `edge-queue`, written by the
  health check of `edge-postfix` ([Architecture](architecture.md), "How much mail waits"). Without
  the file the report has no numbers. A file that cannot be right counts as none and is logged.
- **The numbers of the filter** (pklnx/nuntius#165) are in two files `status.json`. `filter-rspamd`
  writes how many mails are learned, since when `filter-valkey` does not answer, and how it goes with each
  block list (`deploy/filter/rspamd/status.lua`). `filter-clamd` writes the number and the date of the
  signatures that clamd has loaded, whether the newest ones do not load, and whether the filter is on its
  first day without fetched ones, in which their age is no fault
  (`deploy/filter/clamav/nuntius-clamd`). Both write once a minute, whole in one step, and rspamd's
  times are of the same clock as the agent's. They are read like `queue.json`.
- **The age of the edge's data** comes from `store_deadline` in the status of nuntius-edge.
- **The filter** is open if the gate of each role here answers, is ready and says `ready` in `mail`.
  The edge gate says so only while a filter gate of its list answers its own tries
  ([Architecture](architecture.md), "Whether a filter gate answers").
- If control does not take the report, the next try is a minute later. `nuntius status` warns when
  a report is older than 10 minutes.

Each cause is logged once (WARN `mail status: …`), and once when it is over.

## Released mail (pklnx/nuntius#167)

`./nuntius quarantine release` orders the delivery of a refused mail, and the agent of an edge does
it (`internal/agent/refused.go`, `lmtp.go`; the routes are in [Agent API](agent-api.md#released-mail)).
It is the last step of a pass, also after an error elsewhere, but not when the journal has to be
repaired first. It never fails the pass and stores nothing on disk.

1. It asks control for a mail that is due and gets the number, the size, the old sender and at most
   100 mailboxes. The try belongs to this edge for ten minutes.
2. It opens an LMTP session with the edge's own Dovecot, the way that Postfix takes. The envelope
   sender is empty, so a mail that cannot be delivered is never returned to anyone. A mailbox that
   is refused has its result now. One that gets no answer within 10 s is given up, and
   the session begins again without it, for 60 s at most.
3. **Only when a mailbox was accepted** it asks for the mail, piece by piece of 1 MiB, at most 90 s
   in all. An answer `busy`, or none, is no failed try: it asks for the same piece again. If a piece
   does not come it closes the connection. Dovecot throws away a mail without its end.
4. It sends the end of the mail. For 3 s the pass waits for the answers, after that the next passes
   look for them, for 150 s in all. Meanwhile no other released mail begins. Steps 3 and 4 together
   have 420 s, then the agent closes the connection. So its try ends before control gives the mail
   to another edge.
5. It reports a result for each mailbox. If control does not take the report, the agent keeps it,
   tries again in each pass and delivers nothing until control has it.

| Answer for a mailbox | Result |
|---|---|
| 2xx after the mail | arrived |
| x.2.2 | failed: full |
| 5xx before the mail, or any other refusal after it | failed: refused |
| 4xx or none before the mail | failed: store |
| x.4.x or none after the end of the mail | **unknown**: the store may have the mail |

**The mail** goes out as it came, with these changes: at its top are `X-Nuntius-Released` with the
time and `X-Nuntius-Sender` with the old sender, if that is a plain address (control gives no other
one, and the agent checks it again); every header line `X-Nuntius-…` that it had is left out, because
only our filter may set one; a lone CR in the header becomes a blank. It does not pass the filter
again.

**At least once, and rarely twice.** An unknown result is not a failed try. The mail goes out once
more to that mailbox, and if there is no answer again the state is `unclear`: it may have arrived.
The same holds for an edge that got the last piece and did not report within ten minutes. An agent
that ends before that has delivered nothing. "It arrived" counts whenever it comes; any other late
report changes nothing.

## Public TLS (pklnx/nuntius#100)

On an edge, every pass also asks control for [public TLS](public-tls.md), keeps
the accepted answer, brings the responder's volume in line with it and reports.
The later steps of the pass give the certificate to Postfix and Dovecot
(pklnx/nuntius#101). `internal/agent/publictls.go`.

It runs right after the bootstrap, before everything that needs a publication: it
does not depend on G, a dirty publication or a gate, and none of its failures
keeps the rest of the pass from running. Only a damaged file or journal stops the
agent. Each of its two requests has five seconds.

**The file.** `public-tls.json` (0600) in the journal directory holds the last
accepted answer (T, content ID, state), the certificate with its key, and the T
of the last answer that gave it. It is written before any volume changes. It is
bound to the deployment and the server: a file that is damaged or belongs to
another edge gives `agent journal recovery required`, because "nothing accepted
yet" would let an older answer in. It has no dates to check, so a wrong clock
does not damage it. If a write fails, the answer counts as not accepted, and the
next pass asks again.

**The rules.** A lower T, or the same T with another content ID, is refused and
reported as `control_rollback`. `certificate` replaces the held one. `none` and
`not_assigned` never touch it, and neither does a `dropped` whose own T is not
higher than the T of the last answer with a certificate; then the report says
`certificate_kept`. Without an answer, the edge goes on with what it has.
One date counts: a certificate that has expired by the edge's clock does not
replace one that has not. Only a restored database can name such a one. T is
accepted all the same, and one WARN says so. Otherwise a certificate is used
whatever its dates, with a WARN, because a wrong clock must not take TLS away.

**Dovecot** gets the certificate as `server.pem` in its versioned set: the key, then
the chain, in one file. `nuntius.conf` names it with `ssl_server_cert_file` and
`ssl_server_key_file`. So key and certificate change together with the pointer,
and a set that Dovecot refuses goes back with it. A set without a certificate
renders and hashes as before, so the upgrade causes no reload. Which ports offer
TLS is `dovecot.conf`'s decision (pklnx/nuntius#5). A renewal is a normal reload:
open sessions stay, and it waits while a session from before the last reload is
open.

**The 72-hour rule** (maintainer, 2026-12-24). When the loaded certificate has
expired or ends within 72 h, and the one the edge holds is good now and ends
later, the reload is a need reload. It kicks the old sessions. It is a forced close
of all sessions only if the old ones cannot be told or kicked, within the bound of
all forced closes. Unlike the other needs, this one is over once the new set is
loaded: no session is kicked and no close is sent for what is left then, because an
open session does not check the certificate again.

**Postfix** gets the same bytes as `tls.pem`
([Postfix writer](#postfix-writer-pklnxnuntius41)). Its reload does not end
sessions.

Both steps need a pass with a usable publication, as every write to these volumes.
An edge that has none for a while loads a renewal later. There is one exception:

**While control's publication is refused as `control_rollback`**, which after a restore
can last for weeks, a leaked key must not stay in use. The pass then still ends the
agent, but first brings the held certificate to both services
(`heldCertificateStep`). It takes nothing from the refused publication: G is the
journal's, and Dovecot's set is the loaded one with only `server.pem` changed, checked
against the trust that the edge holds. The rules for old sessions stay the same. The
certificate has its own protection, T. An old copy of control gets past it only when
an operator changes something on it: its ACME worker does not raise T while an edge is
ahead ([public TLS](public-tls.md#the-acme-worker)). The
step is left out while an interrupted publication is open (`PendingGeneration`).
It helps only as long as the edge reaches control: once the held revocation lists have
run out (7 days), a control whose lists have lower numbers is refused as well.

**What is reported.** `dovecot_version` is the version of the certificate in the set
whose marker Dovecot has shown. `postfix_version` is that of the last complete
write: Postfix is a watcher, so it is handed over, not proven to be loaded. Both
come from the files and the journal. `null` means none, a change that is under
way, or a certificate that is not among the last nine: the file keeps the
version and fingerprint of the last eight replaced ones. A restored control
gives numbers a second time. When a certificate comes, the file therefore forgets
every other one with the same or a higher number, so that a number never names two;
a service that still has such a one reports `null`. The report runs before the
steps, so it shows a change on the next pass. In the role report, a set that differs
from the wanted one only in `server.pem` counts as G's. A renewal that waits is
one INFO line and no fault, unless the loaded certificate has 72 h or less, or
there is none: then `edge-dovecot` is unhealthy.

**A drop** removes `tls.pem` at once and `server.pem` with the next normal reload. The
set before it stays on the volume for a rollback until the next change, and so
does its key. A removed server keeps all its files. If a host is not trusted any
more, order a new key ([A leaked key](../operations/tls.md#a-leaked-key)).

**The challenge** is not in the file, so the file cannot hide one. The ETag lives
only in memory: after a start the agent asks for the whole answer, also when it
has accepted the same T before. Until control answers, it goes on with the
challenge that is on the volume.

**The volume `edge-acme`.** The responder looks at `challenge.json` only when
`generation` changes. So every change raises `generation`, the removal too: the
number is reserved in the journal, then the file is written or removed, then
`generation` is written. The volume is in order only if `generation` is the
reserved number and the file is the expected one. Otherwise the pass does all
three steps again with a new number; this also repairs a wiped volume, and after
a crash the port still closes. No number is used twice. When the challenge's
deadline has passed by the edge's clock, the agent removes it, also without
control. A challenge with a name that is not configured is refused with its whole
answer, and one that the responder would refuse is not published. A volume that
is missing, unsafe or not writable costs only the challenge.

**The report** goes out when something changed, otherwise every 30 seconds. The
responder's status is untrusted: at most 4 KiB, a closed list of codes, and
`ready` only if epoch, ID and deadline are those of the challenge. Nothing of it
is stored or logged. A false `ready` can only make a validation of this edge fail.

**What remains possible:** if only the journal volume is restored from a copy,
the edge accepts the answers since then again. Restore it only as a whole.

## Resource and verification evidence

The agent budget is96MiB, `GOMEMLIMIT=24MiB`, `GOMAXPROCS=1`, pids64, one CPU.
The command also enforces a24MiB runtime ceiling and one Go worker outside Compose,
respecting an explicitly lower memory limit. The soft target leaves room for file
pages and other memory outside Go within the96MiB hard budget; it is
not a guarantee of native fit. Startup logs query the actual runtime
values. No new capability, Docker socket, host/public route or mesh attachment is
permitted for the agent. The0.2 all-role total is7072MiB with `edge-acme`, the eventual one7456MiB and
store-only640MiB.

The hard budget was64MiB until pklnx/nuntius#42. Since then the agent also reads
the old replica for every new G, and with a maximum replica and all20,000 users
revoked the peak on arm64 came to between54.0MB and the64MiB limit itself (67.1MB).
At one such peak38.8MB of63.4MB were page cache, mostly of the staged files and the
old and new replica. The size of the replica counts, not the number of revoked users: one
revoked user of20,000 peaked at58.7MB. The limit is now96MiB; the figures below
about64MiB are the history of the soft target.

The former32MiB soft target passed the final PR run with only4KiB/24KiB reserve,
then hit the64MiB hard limit during ARM cancellation on the first main run.
After compact row/key ownership, bounded in-process profiles measured about15.7MB
live heap at the native-shaped wire/typed overlap and11.3MB during index validation;
the20,000-user store validation needed about14.7MB with its uniqueness map live.
Those diagnostic minima include the test baseline and do not prove native fit.
The24MiB target reduces permitted managed slack while leaving room above those
live sets and runtime metadata. Pure repeated decoding without forced collection
completed at24MiB without activating Go's GC CPU limiter, with more GC cycles.
File pages, observer/kernel costs, runtime overshoot and cancellation progress
still require the unchanged complete native gate on both architectures; this
target change is not acceptance or a subtraction from the old cgroup peak.

Verified private reads allocate once from the pinned file's checked size and
refuse concurrent size changes. The agent renders the payload returned by the
complete shared store validator, avoiding a second decode. On Go1.27, shared
strict decoding borrows the bounded input through jsontext while walking the same
closed schema; returned strings and raw payloads remain owned. This removes the
legacy decoder's additional growing envelope buffer. Go1.26 retains the legacy
decoder. Allocation regressions measure this copy cost, not native peak fit.
Fixed users rows stream
through a single bounded row buffer and the existing fsync publisher, preserving
their exact bytes without retaining a second large rendered users projection.
On Go1.27 the complete edge/store validators also consume their envelope payload
as a checked slice of the unchanged caller input, synchronously within decoding.
They do not retain jsontext's temporary ReadValue buffer. This removes a second
full payload copy while the original wire and typed validation data coexist.
Generic schema decoding still owns RawMessages, and returned store payloads/edge
snapshots own all strings, slices and indexes. The older-toolchain fallback keeps
its existing owned envelope. These lifetime bounds do not substitute for native
cgroup peak acceptance.

The shared edge snapshot keeps mailbox/alias rows only in its owned payload;
indexes store positions with zero reserved for absence. Canonical address keys
use the validated domain ID and owned local-part string. Send-as uniqueness uses
mailbox ID, domain ID and local part, avoiding repeated expanded domain/address
strings. The same duplicate, reference, wildcard and group checks still apply.
Recipient/sender alias-domain resolution remains distinct from canonical-only
authentication and LMTP. No payload array is reused across generations, and
returned lookup/auth values still copy their data. Allocation regressions cover
maximum, alias-heavy and send-as-heavy shapes; they do not prove native fit or
change the runtime, file-lifetime or cgroup limits.

Publishing staged users/replica files also streams between verified descriptors;
source growth/truncation and destination write/durability failures still refuse.

Local focused/race tests cover bootstrap ordering and ambiguity, renewal, malformed
candidates, durable G/nonempty/list floors, gate observations, fault/refusal paths,
bounded response cancellation and actual producer→API/gates→agent→shared Loader.
`BenchmarkAgentMaximumLocal` uses20000 mailboxes,19960 aliases and59880 targets;
long canonical names produce 7,614,466 edge bytes and 6,592,976 store bytes in the
local measured run (2.333s reconcile). Its process also contains control and gates,
so its timing/RSS is not a native
agent resource measurement.

`scripts/agent-resource-test.sh`, called by full Compose on both native architectures,
runs the actual command in four fresh96MiB cgroups, preserving the same private
identity/journal/output volumes across restarts. A dedicated
`tools/agent-native-supervisor` executable launches only the fixed command and
flags with validated private IP/prefix values. It imports only the private-file
primitive, syscall support and standard library; the controller's SQL, publication
fixtures and Go test runner stay out of the supervisor's executable. The controller
and read-only consumer still use the original test binary in their own cgroups.
The supervisor keeps its8MiB Go soft budget and forwards SIGTERM unchanged.
Its240-second total deadline replaces the worker's former Go-test timeout;
private staging progress keeps its30-second guard, capped by that deadline.
Every early failure kills and reaps the child; subprocess pipe drainage is bounded.
The script's90-second initial refusal and10-second stop guards are unchanged.
The child queries/enforces24MiB and GOMAXPROCS1. The observer and read-only
cgroup probe are both included in peak/CPU/OOM measurements before teardown.
No production process-spawning interface or test flags are added.
Since pklnx/nuntius#119 the run that must pass has 500 mailboxes and 500 aliases;
the one with 20,000 mailboxes is reported only, on `main` only (`agent-api.md`,
"Resource acceptance fixture").
The observer also samples fixed anonymous/file/shared/dirty/writeback counters and
child/observer RSS every100ms, retaining only the highest-current sample. Those
samples help attribute pressure; the final kernel `memory.peak` remains the
authoritative strict less-than96MiB check. Neither peaks nor caches are reset.

The simultaneous budget includes both Go runtimes (the agent's24MiB and
supervisor's8MiB are soft targets, not RSS limits), executable mappings, active
role outputs plus candidate/staging and atomic replacement file pages, kernel
accounting/socket buffers, and the final resource probe while the supervisor
remains alive. The child releases its address space before that probe starts,
but cumulative peak and CPU counters retain the entire workload. Sampled RSS
must not be added to cgroup anonymous/file counters: those describe overlapping
pages. Removing unused supervisor dependencies reduces actual fixture footprint;
it does not subtract the observer's charge or establish native fit. All four
phases must still pass the unchanged kernel peak/OOM/CPU checks on both native
architectures.

The first process refuses publication into a deliberately RO edge-Dovecot output
and retains pending G/counters. The repaired process resumes those volumes and
publishes maximum roles through real fsync/rename operations. Its valid bootstrap
leaf is synthetically issued eleven days ago by the fixture's bootstrap API; the
ordinary agent renews it through the current real certificate API. The fixture
asserts exactly one due key and one fresh replacement, including across restart.

A controlled successful authenticated edge response sends at least 64 KiB of the
payload, then withholds the rest. Real connection closure ends the stall;
the unchanged API/client deadlines bound the timeout and the agent retries. A
second partial response is cancelled by SIGTERM only after an observer has seen
private staging-file progress. A separate RO shared Loader must still load the
preceding exact producer G/bytes/signed CRL. The third process resumes, advances G
and both gate counters, and the shared consumer verifies the final maximum object.

From the second G on, every G revokes all users: each password hash changes,
and every second mailbox is replaced by one with a new address. The third process
(`upgrade`) starts with a journal without a revocation record, so it compares a
complete baseline with a complete candidate, and is cancelled like the second one.
The fourth (`restored`) starts with a kick set at its bound,80,000 entries and
1,920,017 bytes, at both sizes, and must merge an entry for every mailbox; half of
them are new names, so the
waiting group becomes "every user". Between the processes
`BenchmarkAgentNativeRevocation` checks the set the last one left and prepares the
journal, with no agent running and outside the measured cgroups.
The refusal phase proves RO write refusal/retry: the edge gate's material is read-only, so its first write fails after the store gate, the store's data and the store Dovecot step; the edge gate, the replica and the edge Dovecot step are withheld and G stays pending. The next phase retries the reserved edge gate on its now writable, still pristine volume; injected fsync-error semantics
remain focused-test evidence rather than a claimed native kernel fault injection.

The controller fixture receives the resolved Compose control GOMEMLIMIT from its
caller, matching the API/publication fixtures rather than fixing a separate target.
Production API/control and role gates occupy separate containers. The agent joins
only the three private networks and each consumer sees only its intended RO
outputs. Each fixture has its own bounded database, containers and volumes and
fails on unsuccessful cleanup. The controller database has a unique
`nuntius_agent136_` name; a separate bounded cleanup process drops exactly that
database after stopping the controller, also on timeout or OOM. It never drops
the setup database. Native peaks/CPU figures, per-process outcomes, negative
infrastructure proofs, independent reviews and required exact-head CI remain open
until actually recorded on the PR. Rootless HostConfig values and local combined
benchmarks cannot satisfy those gates.
