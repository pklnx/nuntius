# Architecture

Nuntius runs on one server first and spreads over several servers later,
with the same images and the same Compose file. This document is the single
source of the architecture: roles, placement and routing, lookups,
authentication, the agent, internal transport, shared state, Docker, the
Dovecot 2.4 constraints, the resource budget, the data model, the 1.0 scope
and the security properties.

Plan: #2, plan comment 6809505346 (Revision 7 with the N24 wording),
approved in the plan review (comment 6811052026). Where a later
implementation is already planned, the coordinator note on reload paths
(comment 6812519896) is folded in (section 5).

Amended for 0.2.0 by #94 (plan, comment 6875755684), which records the maintainer's 0.2.0
decisions (#93) and the decisions of #95 and #96 that other plans
cite.

## How to use this document

**Citing it.** Later plans and reviews cite a section by its number ("#2
section 5a") and a rule by its name (`R-ROUTE-VALID`). A change to a decision
here is a pull request against this file, with its own plan; a later plan
that needs another choice says so and names the section it changes.

**The resource budget is binding.** Every plan states its memory and CPU cost
per role and for "all roles on one server" against the budget in
[section 9](#9-resource-budget) (`CLAUDE.md`, "Rules").

**Format of each decision.** Each choice between alternatives is written as
decision, rejected alternative, why, and source. "Rejected:" introduces every
alternative that was not taken.

**Nothing here is run code.** #2 ships this document. The milestone named at
each rule builds and tests it.

### Labels of values

- **(measured)**: observed in the prototypes #3 and #4, in the review of #18,
  in #13 or in the plan reviews of #2, with the cited source.
- **(upstream)**: from upstream documentation, not run here.
- **(predicted)**: an estimate, to be measured where the text says.

### Maintainer decisions

The maintainer answered the plan's questions M1 to M5 in
the decision comment (6816994463). This document is written to these
decisions.

| Question | Topic | Decision | Applied in |
|---|---|---|---|
| M1 | Trust boundaries: who holds which secret and who verifies passwords | Approved as recommended; all listed risks accepted, including the two added in PR #36 | sections [4](#4-authentication-who-verifies-passwords), [4a](#4a-groupware-logins-webmail-and-dav), [5](#5-agent-and-control-plane) |
| M2 | Refined security properties and ban behaviour on Valkey loss | The refined five properties are binding; bans fail open with the per-edge counter | sections [6](#6-shared-state-postgres-and-valkey-only), [13](#13-security-properties) |
| M3 | MTA-STS in 1.0: publish only, or also enforce outbound | 1.0 publishes and also enforces receivers' policies outbound, in `nuntius-edge`'s TLS-policy socketmap; no new component | sections [12](#12-the-10-feature-scope-mapped-to-roles), [14](#14-external-services-the-architecture-implies) |
| M4 | Does the reference server meet the all-roles minimum (answered in chat only, no values on GitHub) | Confirmed (for #2's 8 GiB minimum) | section [9](#9-resource-budget) |
| M5 | Write method for new mail | Crypt only, for new mail | section [8](#8-dovecot-24-constraints) |

### Maintainer decisions for 0.2.0

| Topic | Decision | Applied in |
|---|---|---|
| Outbound mail to the internet | Moves to 0.3.0, with DNS recursion and DKIM. In 0.2.0, external recipients are deferred, not bounced. | §12 |
| ManageSieve, Sieve execution, internal submission | Move to 0.4.0. Since 0.3.0 the store runs one fixed script of the image, for the folder `Junk` (pklnx/nuntius#162) | §5a, §6, §12 |
| Placement | Automatic: lowest allocated quota, then fewest mailboxes, then name. `--store` overrides. | §2 |
| Full mailbox | 4xx (defer) | §2, §13 |
| Public TLS | Let's Encrypt in 0.2.0 with TLS-ALPN-01 on 443, and a pinned Pebble in CI | §1, §5a, §14 |
| Passwords | New passwords use Argon2id, m=64 MiB, t=3. Verification accepts bcrypt, SHA-crypt and SSHA, with a rehash on login. App passwords come in 0.4.0. | §4, §9 |
| Minimum server | 12 GiB RAM, 2 vCPU | §9 |
| mail_crypt key | One global pair, as before. `secrets export` and a first-start warning. | §5, §8 |
| Alias targets | Nuntius addresses only. Since 0.3.0 also addresses outside, with SRS (pklnx/nuntius#166) | §10 |
| Disabled mailbox or domain | `550 5.1.1` at RCPT, the same as unknown (6875672751) | §2, §3, §10, §13 |
| Edge Dovecot without a CRL check of store-gate certificates | Accepted, with two conditions (6875671914) | §4 |

The source of every row is #93 (body, "Maintainer decisions
(2026-11-14)") unless the row names a comment.

### Sources

The prototype findings are cited by finding number; their sources are
listed here by issue and comment.

| Short form | Source |
|---|---|
| #3 F1 to F8 | Findings of the Dovecot proxy prototype (#3, comment 6809265511) |
| #4 F1 to F7 | Results of the mail_crypt prototype (#4, comment 6808759590) |
| #18 review | Review of PR #18 (review 5866592327; routing table failures, N1 and N2) |
| #13 integrity | #13 comment on read-time integrity (6808912017) |
| review 1 to review 7 | The plan reviews of #2, in order (comments): review 1 (6809666159), review 2 (6809863803), review 3 (6810000681), review 4 (6810251386), review 5 (6810607502), review 6 (6810780332), review 7 (6810930603), approval (6811052026) |
| Coordinator decisions on #2 | T1 to T10 (comment 6809518948) |
| Maintainer decisions on #2 | M1 to M5 (comment 6816994463) |
| Reviews of PR #36 | first review (5869201825), second review (5869239949) (findings on this document; no measured values cited from them) |
| #95 plan | CD5, CD7, CD8 (comment 6875221448); CD13 (6875436683); CD-C4 (6875235424) |
| #96 plan | CD8, CD13, CD20, CD30 (comment 6875204902); CD34, Revision 2 (6875373871) |
| #4 coordinator decisions | T6 and the other decisions on #4 (comment 6807158047) |
| #44 measurement | the measured OOM values (comment 6825672910) |
| #1's maintainer decisions | comment 6806042899 |

Prototype files are cited by their path in this repository's `prototypes/`.

## 1. Roles and components

| Role | Containers | Purpose |
|---|---|---|
| **control** | `nuntius` (`nuntius serve`: API, admin UI, the internal anchors (section 5a), the key-encryption key and the sealed secrets (section 5), ACME client, desired-state API for agents), `postgres` | The only authoritative state. |
| **edge** | `postfix` (MX 25, submission 587/465), `dovecot` (proxy only: IMAP, POP3, ManageSieve, LMTP proxy), `nuntius-edge` (`nuntius edge`: Postfix socketmap, Dovecot auth backend, bans), `edge-front` (`nuntius front`: port 443. It answers the ACME TLS-ALPN-01 challenge and passes every other TLS connection with a name on, unopened; pklnx/nuntius#99, pklnx/nuntius#220) | Internet-facing; stateless apart from the Postfix queue. |
| **store** | `dovecot` (mail storage, LMTP, Sieve/Pigeonhole, mail_crypt and mail_compress) | Holds the mailboxes placed on it. |
| **filter** | `rspamd` (normal workers), `clamd`, `freshclam` (fetches the virus signatures), `olefy`, `valkey` (what the filter remembers) | Scanning, DKIM signing, Bayes, delay of doubtful mail. |
| **groupware** | `sogo`, `memcached`, `groupware-web` (static files, in front of `sogod`) | Webmail, CalDAV/CardDAV, vacation and filters through ManageSieve. Reached only through the edge's HTTPS front, which authenticates (section 4a). |
| every role | `gate` (`nuntius gate`, section 5a) | The role's only listener for other roles: mTLS with per-purpose anchors. |
| edge, filter, control | `unbound` (one per role, validating resolver) | DNSSEC and DNSBL resolution for that role only (section 5a). |
| every server | `agent` (`nuntius agent`) | Configuration, keys, certificates. |

- **Start configuration:** all roles on one server, with the same images and
  the same Compose file as a multi-server deployment (section 7).
- **Decision: the Go binary is one image with modes** (`serve`, `edge`,
  `gate`, `agent`, CLI). **Rejected:** separate images per Go component,
  because the release pipeline (#5) and pinning are simpler with one Go
  image, and pklnx/archivum ships one binary too
  (pklnx/archivum's `docs/development/architecture.md:3`).
- **Decision: the HTTPS front on the edge is a mode of the Go binary, `edge-front`.** It
  does not open TLS: the keys of the web names stay on control, so a taken-over edge
  reads no session of an administrator (pklnx/nuntius#216). It is not in `nuntius-edge`,
  which holds all password hashes and keeps no network. **Rejected:**
  nginx or Caddy as an extra image (mailcow uses nginx), because the routes
  are few and the Go service has the per-domain data. SOGo's static files get
  their own `groupware-web`, reachable only through the groupware's gate.

### Role and connection map

Every arrow between roles passes two gates: the caller's own gate (egress)
and the callee's gate (section 5a). Inside a role, containers talk over the
role's private network.

```mermaid
flowchart LR
  internet(("Internet"))
  subgraph edge["edge role"]
    postfix["postfix"]
    edovecot["dovecot proxy"]
    kedge["nuntius-edge"]
    efront["edge-front"]
    egate["gate"]
  end
  subgraph store["store role (one or more)"]
    sgate["gate"]
    sdovecot["dovecot store"]
  end
  subgraph filter["filter role"]
    fgate["gate"]
    rspamd["rspamd"]
    clamd["clamd"]
    olefy["olefy"]
    valkey[("valkey")]
  end
  subgraph control["control role"]
    cgate["gate"]
    nuntius["nuntius"]
    postgres[("postgres")]
  end
  subgraph groupware["groupware role"]
    ggate["gate"]
    gweb["groupware-web"]
    sogo["sogo"]
  end
  agent["agent (one per server)"]

  internet -->|"25, 465, 587"| postfix
  internet -->|"993, 995, 4190"| edovecot
  internet -->|"443"| efront
  efront -->|"TLS, unopened (0.4.0)"| egate
  postfix -->|"socketmap"| kedge
  edovecot -->|"Lua passdb"| kedge
  postfix -->|"milter"| egate
  postfix -->|"LMTP"| edovecot
  edovecot -->|"IMAP, POP3, Sieve, LMTP (edge-dovecot key)"| egate
  egate --> sgate --> sdovecot
  egate --> fgate --> rspamd
  rspamd --> clamd
  rspamd --> olefy
  rspamd -->|"socket"| valkey
  kedge -->|"webmail, DAV (front key)"| egate
  egate --> ggate --> gweb --> sogo
  fgate -->|"quarantine"| cgate
  ggate -->|"Postgres"| cgate
  cgate --> postgres
  cgate --> nuntius
  agent -->|"desired state (agent key, via its role's gate)"| cgate
```

## 2. Placement and routing

- **Every mailbox has exactly one `store_id` in Postgres.** No shared file
  system for mail.
- **Placement** (#93; #95 CD5, CD13): a new mailbox
  goes to the eligible store with the lowest sum of allocated quota, then the
  fewest mailboxes, then the lowest gate name in byte order.
  - Eligible means state `active`, on a server that has not been removed.
  - An unlimited mailbox (quota 0) counts as 10 GiB, and disabled mailboxes
    count.
  - `mailbox add --store <gate-name>` overrides the choice, and it must name
    an eligible store.
  - There is no per-domain pinning. A mailbox's store is fixed until moves
    arrive in 1.1.0.
  - One lock serializes concurrent adds, so they cannot all choose the same
    store.
- **The edge looks up the route on every login and every LMTP delivery** from
  its local replica (section 3), with Dovecot's auth cache **off**
  (`auth_cache_size = 0`). Source: passwd-file was not cached on 2.4.5
  (#3 F2, confirmed in the #18 review); SQL and Lua may use the
  cache (predicted), so the edge keeps it off. With the cache off a move
  needs no `doveadm auth cache flush`.
- **Decision: LMTP delivery goes Postfix → edge Dovecot `lmtp_proxy` →
  store** (measured in #3 F5: delivered exactly once after recovery).
  **Rejected:** Postfix `transport_maps` straight to the store, because
  routing would then live in two places (Postfix and Dovecot) that a move must
  switch together.

### Routing rules

Requirements carried from #3 and the review of #18, written as rules with
their source and the milestone test that proves them.

- **R-EDGE-NO-STORAGE** (#3 F3, measured): the edge's `dovecot.conf`
  replaces the image's file wholesale and sets no `mail_driver`, `mail_home`,
  `mail_path` or userdb. `lmtp_proxy` falls back to local delivery for an
  entry without `proxy`, and with storage configured that stored a test
  user's mail on the edge. The edge's `/srv/vmail` is a named, empty volume
  ([`prototypes/dovecot-proxy/compose.yml:26-28`](../../prototypes/dovecot-proxy/compose.yml) shows the
  named volume of the prototype). **Test:** the Compose test of #5 and 0.2.0
  asserts the volume stays empty, as #3's check 7 did. In short: the edge stores
  no mail, except Postfix's queue and one temporary file without a name during a
  delivery (volume `edge-lmtp-temp`, "Receiving mail" in section 3).
- **R-ROUTE-COMPLETE** (#3 F3): the lookup code returns either "user
  unknown" or an entry with `proxy=y` and `host`; no code path returns a found
  user without both. **Test:** one unit test per path in 0.2.0.
- **R-PROXY-FIELDS-SCOPE** (review 1, B2, measured: passdb extra
  fields, `master=` and `pass=` included, are returned over the auth-client
  socket): `nuntius-edge` returns the proxy fields `proxy`, `host`, `master`,
  `pass` **only** when `req.protocol` is `imap`, `pop3`, `sieve` or `lmtp`
  (`req.service` is `nil` on 2.4, review 2, measured). For `smtp` and
  every other protocol it returns only the verdict. **Test (0.2.0):** the SASL
  reply for `service=smtp` carries no `proxy`, `host`, `master` or `pass`
  field; counter-proof: the same user over `service=imap` gets them. **This
  prevents an accidental leak only:** protocol, `rip`, `lport`, `secured` and
  `valid-client-cert` are asserted by whoever connects (measured,
  review 2), so a caller with one user's password can obtain the master
  credential. The real protection is R-AUTH-SOCKET, R-STORE-KEY-EDGE-DOVECOT
  and section 5a.
- **R-AUTH-SOCKET** (review 2, B4; review 3, N13): the edge's auth
  sockets are unix sockets of `nuntius-edge` on volumes of their own (never the
  mail volume), `mode = 0660`; never an `inet_listener`. The HTTP auth socket
  (group 2526) is shared **only** with edge Dovecot, the SASL and the policy socket
  (group 2525, beside the maps) **only** with Postfix, and the SASL socket knows no other
  protocol than `smtp` (pklnx/nuntius#5): Postfix never reaches Dovecot's auth. The
  client-asserted fields, `rip` for bans (section 6) included, are then as trustworthy as
  those two containers. **Test (0.2.0):** no other
  container can connect (measured as enforceable, review 3, probe 1).
  Inside edge Dovecot only the auth workers have the HTTP auth socket's
  group 2526; the login processes run as their own uid in a chroot and get
  `EACCES` (pklnx/nuntius#49; [edge service](edge-service.md#privileges);
  `TestEdgeDovecotPrivileges`, compose test 22).
- **R-STORE-KEY-EDGE-DOVECOT** (review 2, B4): the edge's client key for
  the stores' listeners (section 4) is mounted **only** into the edge Dovecot
  container (the agent writes it into a volume no other container mounts),
  not into Postfix, `nuntius-edge` or any other container. A leaked master
  credential without that key opens no store. **Test (0.2.0):** the key file
  is absent from the Postfix and `nuntius-edge` containers, and a store refuses
  a connection without it.
  **What remains possible:** every login process of edge Dovecot holds the
  store-client key in memory. Port 993 needs `edge-public`, which Docker cannot close
  towards the outside: a taken-over login process could send the key out, reach the
  host, its local network and a cloud's metadata service, and send mail from the addresses
  that SPF names. `deploy/edge/egress.nft` closes all of this, if the operator
  [loads it](../operations/mail.md#load-the-firewall-file): edge Dovecot then
  only answers. The file leaves open port 25 of public addresses for Postfix and port 53 for
  `edge-unbound`, by IP **and** MAC address: over IPv6 a program without capabilities can send
  with the address of another container, but not change its MAC address (measured,
  pklnx/nuntius#158). Dovecot gets no names either: `edge-unbound` refuses it, so the key cannot
  leave inside questions. It can still leave over a connection that a client opened.
- **R-TRUST-ANCHORS** (review 3, B6, measured on 2.4.5: a CA check
  admits every clientAuth or no-EKU certificate that CA issued; an
  intermediate under a shared root does not narrow it): one dedicated
  self-signed anchor per purpose, the narrowest EKUs, and two distinct client
  certificates per edge (`edge-dovecot → store`, key only in the edge Dovecot
  container; `nuntius-edge → groupware`, key only in `nuntius-edge`).
  **Enforced only by the gates of section 5a**, never by an application's own
  client-certificate check: Dovecot enforced it for logins (review 4,
  probe 1, measured), but its LMTP accepted mail with no certificate and with
  another anchor's certificate (probe 3, measured). **Test:** section 5a's
  listener test (0.2.0).
- **R-GATE** (review 4, B7): see section 5a. It replaces the per-
  application revocation rule of earlier plan revisions. **Test:** section
  5a's listener test (0.2.0; the groupware listeners in 0.5.0).
- **R-NO-NOPASSWORD** (review 1, measured: with `nopassword=y`, SASL
  over the auth-client socket accepted any password): `nopassword` is never
  returned on any socket a SASL client uses, which on the edge means never at
  all. **Test (0.2.0):** submission with a wrong password is refused.
- **R-STORE-OWN-USERS** (#3 F2, measured: a mis-routed user saw an
  empty INBOX, with no error): a store accepts only users placed on it. A
  login for a user it does not hold fails; **an LMTP delivery for a user it
  does not hold gets a 4xx, not a 5xx** (a store's 550 bounces, measured in
  #3 F5, counter-proof 6c). Unknown recipients are rejected only by the
  edge's Postfix at RCPT, from the authoritative replica; a store never makes
  that decision. Mechanism (predicted): the userdb chain is the store's own
  user file, then a final userdb that returns an internal failure. **Test:**
  0.2.0.
- **R-QUOTA-4XX** (#93): a delivery to a mailbox over its quota gets a
  4xx from the store's LMTP (measured: `452 4.2.2`). The edge passes it on
  and Postfix defers. The mail waits until space is freed or the queue
  lifetime ends (section 13, property 3).
  - The mechanism on the store (pklnx/nuntius#5): `quota_full_tempfail = yes`,
    and `lmtp_rcpt_check_quota = yes`, so that a full mailbox answers at RCPT
    and a retry does not send the whole mail again. The driver is `count`, and
    the limit is `userdb_quota_storage_size` in the agent's `users` (0:
    unlimited).
  - The usual trash folders have 100 MB of room above the limit
    (`quota_storage_extra`), together and not each, so that a mail program can
    delete by a move. Delivery stays refused.
  - The mail that crosses the limit is accepted if it ends at most 10 MB above
    it (`quota_storage_grace`). A mail larger than the quota plus 10 MB can
    never arrive: it is refused after DATA until the queue lifetime ends.
  - **Rejected:** Dovecot's default 5xx (`552 5.2.2`, upstream), which
    bounces mail that would arrive once the user frees space.
  - The edge does not check quota at RCPT, because the replica holds no
    usage.

  **Test:** `compose-test.sh`, test 25.
- **R-MOVE-ORDER** (#3 F2): a move adds the user to the target store
  before the route changes, waits until every edge reports the new route
  (section 5, generations), then runs `doveadm proxy kick <user>` on every
  edge (open sessions stay on the old store until kicked, measured in F2), and
  removes the user from the source store last. **Test:** 1.1.0, which builds
  moves.
- **R-TEMPFAIL** (#3 F4, predicted): when the lookup backend fails,
  Dovecot answers IMAP `[UNAVAILABLE]` and LMTP 4xx, and Postfix defers; never
  5xx. **Test (0.2.0):** stop `nuntius-edge`; counter-proof: a really unknown
  recipient still gets 550 at Postfix RCPT once the service is back.
- **R-RCPT-5XX-ONLY** (#93; 6875672751). This rule covers
  only one question: whether a recipient exists and can take mail.

  **5xx.** On that question, only the edge Postfix's RCPT check gives a 5xx,
  against the replica. It does so only for a recipient that is one of these:
  - unknown;
  - a disabled mailbox;
  - an address of a disabled domain or of one of its alias domains;
  - an address of an inactive alias domain;
  - an alias or catch-all whose targets are all disabled.

  The answer is `550 5.1.1` in each case, with the same text
  (R-DISABLED-AS-UNKNOWN).

  **4xx.** Every failure on that path gets a 4xx:
  - a store that is unreachable, stopped or paused;
  - a missing, stale, partial or invalid replica or route;
  - `nuntius-edge` down;
  - a lookup tempfail;
  - an expired revocation list;
  - a full mailbox (R-QUOTA-4XX);
  - an external recipient in 0.2.0.

  The edge Dovecot, `nuntius-edge`, the gates and the stores never answer 5xx
  for a recipient.

  **Outside this rule** are refusals about the sender or the message. In
  0.2.0 that is the send-as check at submission (`553 5.7.1` from
  `reject_sender_login_mismatch`, upstream; #99, #100). From 0.3.0 it adds
  blocklist, spam and virus verdicts, and from 0.4.0 Sieve `reject`. The
  plan of the milestone that builds each one decides its answer.

  **Test:** 0.2.0 (#101, assertions 3, 8, 10 and 14, and the
  disabled-mailbox case of 6875770384).
- **R-EDGE-UNKNOWN-4XX** (#18 review, N1, measured: an empty or partial
  routing table gave `550 5.1.1` for existing users, and Postfix bounced):
  **the edge Dovecot and `nuntius-edge` never give a 5xx for a recipient**
  (R-RCPT-5XX-ONLY). For LMTP, `nuntius-edge` answers a user missing from its
  replica with an internal failure (4xx). It answers a disabled mailbox with
  its route, so mail accepted in flight is delivered. The only 5xx for a
  recipient comes from Postfix's own RCPT check against the same replica.
  For logins, an unknown user stays an authentication failure. This replaces
  #3's check 8 behaviour (edge 550 for an unknown user, #3 F5) as the
  production rule. **Test:** 0.2.0.
- **R-DISABLED-AS-UNKNOWN** (maintainer, 6875672751): Postfix's RCPT
  check answers a disabled mailbox, every address of a disabled domain and of
  its alias domains, and every address of an inactive alias domain of an
  active domain, exactly as it answers an unknown recipient (`550 5.1.1`).
  This is a deliberate state, not a failure, so R-TEMPFAIL does not apply.
  - A disabled mailbox ends the lookup. It never falls through to the
    domain's catch-all.
  - An alias or catch-all delivers only to its active targets. One whose
    targets are all disabled is answered as unknown.
  - Mail accepted before the change reached the replica is still delivered.
    The mailbox stays in its store's userdb and in the edge's LMTP routes;
    only RCPT and logins refuse it.
  - Logins on every protocol are refused, for a disabled mailbox and for
    every mailbox of an inactive domain.
  - "Login off, mail on" is an active mailbox with all its protocol flags
    off.
  - An inactive alias domain is treated like a disabled domain. This is a
    coordinator decision, following the maintainer's "the same applies to
    every address of an inactive domain and its alias domains"
    (6875672751), so that its mail is not deferred until it bounces.
  - **Rejected:** `5.2.1` ("mailbox disabled"), because it tells any sender
    that the address exists. Also rejected: a 4xx defer, because the mail
    bounces anyway once the sender's queue lifetime ends.

  **Test:** 0.2.0, one case per bullet in #99's lookup tests, and end to end
  in #101 (6875770384).
- **R-REPLICA-ATOMIC** (#18 review, N1): a replica is replaced as a
  whole (load the new snapshot, validate, swap the pointer), never edited in
  place. A snapshot that is incomplete (checksum or count mismatch with its
  generation header), or empty while the previous one was not, is refused and
  the old one stays. Before the first valid snapshot, `nuntius-edge` is "not
  ready" and every lookup tempfails. **Test:** 0.2.0.
- **R-ROUTE-VALID** (#18 review, N2, measured: an empty `host=` aborts
  the edge's auth process, signal 6, on every lookup for that user; review 7,
  B10): routing entries are validated before they reach Dovecot.
  `host` is the store gate's **name** from the `stores` table (the DNS SAN of
  its server certificate; non-empty, never free text), `hostip` is the edge
  gate's fixed private address, and `port` is the egress port of a store in
  state `active` (section 5a). `host` and `port` are validated against
  `stores`; `hostip` is validated against the edge's own configuration in its
  bundle (its gate's fixed private address), which `stores` does not hold. The
  control plane validates when it builds the bundle, the agent validates again
  before writing, and `nuntius-edge` validates before answering. An invalid
  entry is answered as an internal failure (4xx), never passed through.
  **Test:** 0.2.0, one case per field.

**Also measured in the #18 review:** bad routing targets (unused IP,
refused connection, unresolvable name) tempfail with 0 bounces; a missing
routing file falls back to local delivery, saved only by the edge having no
storage (R-EDGE-NO-STORAGE).

**Timeouts** (#3 F5, measured): IMAP and POP3 tempfail after 5 to 7.3
s; LMTP answers 451 at RCPT after 3.1 s (store stopped) or 30 s (store
paused). Postfix's `lmtp_rcpt_timeout` (default 300 s, upstream) must stay
above the edge's 30 s LMTP connect timeout.

### Mail flow

```mermaid
sequenceDiagram
  autonumber
  participant S as Sender or client
  participant P as edge postfix
  participant D as edge dovecot proxy
  participant K as nuntius-edge
  participant F as filter rspamd (via gates)
  participant T as store dovecot (via gates)

  Note over S,T: Inbound mail (port 25)
  S->>P: RCPT TO
  P->>K: socketmap: recipient, aliases, catch-all
  K-->>P: known, or 550 5.1.1 if unknown or disabled (at RCPT, R-RCPT-5XX-ONLY)
  S->>P: DATA
  P->>F: milter
  F-->>P: verdict (Valkey down: the other checks count, section 6)
  P->>D: LMTP
  D->>K: Lua passdb lookup (protocol lmtp)
  K-->>D: proxy=y host=store-gate-name hostip=edge-gate port=egress
  D->>T: LMTP over mTLS (edge-dovecot key, passthrough)
  T-->>D: 250 saved, or 4xx (not its user, quota full)
  D-->>P: 250 or 4xx (never 5xx from the edge)

  Note over S,T: Submission (587, 465)
  S->>P: AUTH PLAIN or LOGIN
  P->>K: SASL over a unix socket of nuntius-edge
  K-->>P: OK, wrong password, or connection closed (454)
  P->>F: milter (check of From, DKIM signature)

  Note over S,T: IMAP, POP3 or ManageSieve login
  S->>D: LOGIN user password
  D->>K: Lua verify (nuntius-edge asks for a ban first)
  K-->>D: OK with proxy fields and master credential
  D->>T: login as user with master credential over mTLS
  T-->>D: OK
  D-->>S: OK, proxied session
```

## 3. Lookups: Go service, local to each edge

**Decision:** Postfix and Dovecot ask the **local `nuntius-edge` service**,
which answers from an in-memory replica that the agent pulls from the control
plane (coordinator decision T1).

- Postfix uses **socketmap**: aliases, catch-all, alias domains, mailboxes,
  send-as, BCC and journaling maps, the transport map to the archive, and the
  TLS policy.
- A recipient that is unknown or disabled gets `550 5.1.1` (R-RCPT-5XX-ONLY,
  R-DISABLED-AS-UNKNOWN). A lookup failure is a temporary lookup failure, and
  Postfix defers.
- Dovecot uses **`passdb lua`** with the `dovecot.http` client calling
  `nuntius-edge` (upstream: Dovecot 2.4.2 documentation, `lua.md` and
  `lib_lua.md`). `nuntius-edge` asks for a ban before it verifies (section 6);
  Dovecot's auth policy is not used.

**Lua facts** (measured on 2.4.5, review 1, N3 and review 2):

- `passdb lua` with `dovecot.http.client` works, although `--build-options`
  lists no lua.
- The protocol field is `req.protocol` (`req.service` is `nil`). It and
  `req.remote_ip`, `req.local_port`, `req.secured` and `req.cert` are asserted
  by the auth-socket client, so they are trusted only per R-AUTH-SOCKET.
- An OK result returns a table.
- The HTTP client takes `request_absolute_timeout` and
  `request_max_attempts`; `timeout` and `max_attempts` break `script_init`.
- Both `auth_password_verify` and `auth_passdb_lookup` are implemented.
- Lua is the only passdb on the edge, because
  `passdb_result_internalfail = continue` would pass a tempfail on to the
  next passdb.
- `auth_cache_size` defaults to 0.

**Why the Go service meets #3 F4:** the Lua script returns
`PASSDB_RESULT_INTERNAL_FAILURE` on any transport error or non-200 answer,
which Dovecot turns into a tempfail; Postfix treats a failed socketmap lookup
as a temporary lookup failure and defers. The Dovecot side is measured
(review 1: SASL `temp_fail`, IMAP `[UNAVAILABLE]`, LMTP `451 4.3.0` at
RCPT, `451 4.4.0 Proxy failed` for an unreachable store); the Postfix side is
predicted. All are 0.2.0 tests (R-TEMPFAIL). `nuntius-edge` answers "not
ready" until it has loaded a valid replica (R-REPLICA-ATOMIC), so a fresh
edge defers instead of rejecting.

**Rejected: straight SQL** (Postfix `pgsql:` maps, Dovecot `passdb sql`),
because:

1. every internet-facing edge would need Postgres credentials and a path to
   the authoritative database;
2. edges would stop routing whenever Postgres is unreachable, while a local
   replica keeps them routing and authenticating through a control outage
   (at least 5 days, section 5a), which 1.2.0 also needs;
3. `passdb sql` uses the auth cache (#3 F2, predicted), so a stale
   route would survive `auth_cache_ttl`;
4. R-ROUTE-COMPLETE, R-EDGE-UNKNOWN-4XX and R-ROUTE-VALID would live in SQL
   strings instead of tested Go code, and a row with an empty host would abort
   Dovecot's auth process (#18 review, N2, measured).

**Rejected: an agent-rendered passwd-file on the edge**, although it is the
measured mechanism of #3 (reread within about a second, #3 F2),
because a passwd-file line carries one password, while 1.0 needs app
passwords limited to single protocols and per-protocol access; and an unknown
user in a passwd-file is a 550 at the edge (#18 review, N1). It stays
a documented fallback only if a later image drops the Lua module; the 2.4.5
image has it (review 1, measured).

The bounded replica and read-only lookup primitives are specified in
[Edge contracts](edge-contracts.md) (#99 part1). The service is
`nuntius edge` ([Edge service](edge-service.md), pklnx/nuntius#4): its core,
socketmaps and status socket are part 1 (pklnx/nuntius#33), Dovecot
authentication over the Lua passdb part 2 (pklnx/nuntius#34); the Compose role
(pklnx/nuntius#35), real agent publication (pklnx/nuntius#2) and the production
Postfix, below (pklnx/nuntius#5).

**Receiving mail** (pklnx/nuntius#5, part 2). Port 25 → Postfix, which asks the filter
→ LMTP → edge Dovecot → the store. The configuration is `edge-postfix-main` in
`docker-compose.yml` and `deploy/edge/postfix/master.cf`, with the reasons next to
the settings.

- **No relay.** Nothing is local and no network is trusted. Even with a trusted network by
  mistake, foreign mail would only be put off: see the four locks in "Mail to other servers"
  below.
- **5xx only from Postfix. Whether a recipient exists or is foreign, it says only with
  an answer of `nuntius-edge`**: `550 5.1.1` for an unknown or disabled recipient,
  `554 5.7.1` for a foreign one. Without an answer every recipient gets `451`, except one
  that is no plain address: that is a syntax error (`501`, next item) at any time. Mail
  that is accepted is never returned because of an answer from behind (`soft_bounce` on
  `lmtp`).
- **Two recipients that Postfix accepts by itself.** It asks no restriction about
  `postmaster` without a domain (RFC 5321, 4.5.1) and about its own address
  `double-bounce@<mail name>`, on every port, with or without a login. There is no such
  mailbox, so their mail would fill the queue for 7 days.
  - `smtpd_command_filter` turns `postmaster` into `postmaster@<mail name>`, which is
    what Postfix makes of it later anyway. It is then looked up like every name: if the
    mail name is a domain here with a `postmaster`, or a catch-all, the mail arrives;
    if not, it is refused. RFC 5321 wants it accepted always. An honest refusal is
    better than a `250` for a mail that nobody reads, and `discard` for this address
    would throw away the mail of a real `postmaster@<mail name>`.
  - Postfix finds `postmaster` also in quotes, comments and other odd spellings. So the
    filter does not name spellings. It lets through only what cannot be read in two ways: a
    plain name or one quoted string, `@domain`, no source route, only ASCII. The rest gets `501`.
  - Behind the filter, `smtpd_data_restrictions` asks about the recipient again at
    `DATA`, on port 25 too. Postfix does that only for a mail with one recipient.
  - An empty `address_verify_sender` ends the special case for `double-bounce`. Postfix's
    own notices still use that address as their sender, and one that cannot be delivered
    is still dropped.
- **No mail past the filter** (pklnx/nuntius#160), on 25, 465 and 587. `smtpd_milters` asks
  the edge gate, [which finds a filter](#the-way-to-the-filter), before Postfix answers for a
  mail. No setting turns it off.
  - **Without an answer nothing is taken** (`milter_default_action = tempfail`), and nothing is
    refused for good. Postfix asks at the start of a session, so everything in it fails for
    now: `MAIL` gets `451`, and `STARTTLS` and `AUTH` get `454`. That is not the answer to a
    wrong password, so `nuntius-edge` counts no guess.
  - **The greeting waits for the filter too:** up to 30 s while no filter gate answers and in
    the first minute after the edge gate went, later about 3 s while that is gone. The health
    check and the agent want only the greeting, so for their two addresses
    `smtpd_milter_maps` leaves the filter out, and `smtpd_client_restrictions` refuses every
    recipient from them. A filter that is away therefore does not make the edge look broken.
  - **Postfix's own notices** are made behind the filter and do not go through it.
  - `TestFilter` (`tools/edge-postfix-probe`) shows this with the real Postfix, and
    `scripts/filter-way-test.sh` with every real part.
- **Postfix's own notices to other servers are dropped** while sending is off for every
  domain (`way_out`, below), with a line in the log. Notices to mailboxes here arrive. A
  user's mail with an empty sender to another server, such as a read receipt, would take the
  same way after a `250`; so the policy service gives it `450` at `RCPT` while the domain of the
  login is off, as for the user's own address.
- **Before each start of Postfix, `nuntius-queue-start` (`images/postfix`) looks at the
  queue** (pklnx/nuntius#128). It deletes the notices that 0.2.0 could not send: empty sender,
  and **every** recipient with the reason of 0.2.0, a text that no later version uses. It keeps
  no state, a stop in the middle is harmless, and an error in it does not stop Postfix. It
  changes no other mail. In particular it does not make waiting mail due at once: the
  store is often not ready yet when Postfix starts, and mail older than 7 days would end at
  that one try.
- **How much mail waits, `nuntius-queue --count` writes once a minute** (`images/postfix`,
  pklnx/nuntius#163), called by the health check, into the volume `edge-queue`; the agent reads it
  for `nuntius status`. Only numbers and times. The health check has 5 s in all: the count comes
  after the greeting, only if that was quick, has 2.5 s of its own, and its result changes nothing.
  - **It tells three groups apart by the reasons in the queue**, because Postfix gives nothing else:
    for other servers, for mailboxes here (every other reason), and without a reason yet. A mail
    to recipients of both kinds counts in both. A mail without any recipient left, whose notice
    could not be written, is in the third.
  - **"For other servers" is known by the texts** of `default_transport` in `main.cf` and of the
    filter for `smtp` in `master.cf`. Those without a connection are counted by the domain of
    the recipient, because the texts name no server. Whoever changes a text changes
    `nuntius-queue` too.
- **Whether a filter gate answers, the edge gate finds out by itself** (`internal/gate/filterway.go`,
  pklnx/nuntius#163), so that also a server without mail knows it. It connects to all filter gates
  of its list at once, with the certificates, waits for the filter's first answer, and ends the
  connection before any mail. One answer is enough. It tries when the listener for the filter opens,
  then every 60 s, and every 30 s after a try without an answer.
  - **After two such tries in a row** its status says `no filter gate answers`, so one failure alone
    changes nothing. Only the first try after the listener opened counts alone. One answer ends it.
  - **It changes only what the gate says.** The listener stays open, and each mail still tries
    every filter gate until one gives the filter's first answer. One that refuses, or ends the
    connection before that answer, is passed over; one that stays silent holds the mail for
    up to 20 s, and then it waits at its sender.
  - The handshake alone would not do: in TLS 1.3 it ends at the edge before the filter gate has
    checked the edge's certificate.
- **`nuntius-queue <address>` shows the waiting mail of a mailbox, and with `--delete` deletes it.**
  It goes by the login that Postfix keeps in the queue file (`sasl_username`, after the prefix of
  nuntius-edge, before the line with the sender), not by the sender: with a stolen password one can send with an empty sender or
  as another address of the mailbox. Only mail without a login goes by its sender. Addresses are
  compared whole, never as patterns. `TestWaitingMail` shows it with the real Postfix.
**Mail to other servers** (pklnx/nuntius#163, part 4). A mail with a login → the filter signs it
→ Postfix `smtp` → the other server.

- **Four locks against an open relay.** All of them must fail at once:
  1. A recipient outside needs a login, on every port (`554`).
  2. The map `way_out`, which Postfix asks with the sender before each delivery, knows only our own
     domains that are active and switched on. Every other sender waits (`450`), the empty one goes
     out if some domain is on and is otherwise dropped, and without an answer the mail waits. So a domain
     that is switched off sends nothing, not even what is already in the queue. The exception is mail
     with an empty sender that was taken before: it leaves while another domain is on. Postfix's queue
     manager keeps its last answer for up to 30 s, or until a mail for another address.
  3. The filter lets nothing with a login pass unsigned to another server.
  4. The firewall file lets only Postfix reach port 25.
- **`450` already at `RCPT`** while the domain is off, from the policy service of `nuntius-edge`
  on 465 and 587. It also sees an alias that leads outside, which Postfix's own rules do not.
- **An alias that leads outside** is resolved at once only for mail with a login: 465 and 587 have the
  map `aliases_user` and a `cleanup` of their own with it. The one for notices has it too,
  because such an alias can be the sender. Port 25 has `aliases_forward`, with which mail from outside takes
  a second pass and leaves with a return address ([edge service](edge-service.md#forwarding)).
- **Each `cleanup` removes `X-Nuntius-Junk`.** The three lines stand in each of them, and
  `TestCleanups` compares them.
- **Names only from `edge-unbound`.** Docker's resolver answers for the names of containers. So the
  start script writes our resolver into `/etc/resolv.conf`, and `smtp_host_lookup` is `dns`. A
  recipient at `[<address>]`, or at a number in the place of a domain, gets `550`, and an MX
  record with an address instead of a name counts as none (RFC 5321, 5.1).
- **An address is only what it says.** `a%b@c` and `c!a` are not read as other addresses, and
  `nuntius-edge` takes a dot off the end as Postfix does. So it counts the same alias that
  Postfix resolves.
- **IPv6 only with a real `EDGE_IPV6`:** with an empty one, or with the documentation address of `.env.example`, a
  connection would leave with an address that no answer finds.
- **Notices tell nothing about the inside.** An alias must not show where it leads, and no
  address of our networks may leave.
  - `smtp_delivery_status_filter` and `lmtp_delivery_status_filter` turn every reason
    into one of a few fixed texts. Only the answer of the server stays, with the addresses
    in it replaced.
  - The queue manager has a reason of its own when it pauses a server after failures, with the raw
    text, and no filter sees it. So it never pauses one
    (`default_destination_concurrency_failed_cohort_limit = 0`). `nuntius-queue` needs that too.
    The price is small: each waiting mail is tried by itself, but after each failure Postfix
    uses one connection less for that domain, down to one. So many mails to a server that does
    not answer are tried one after the other: each for up to 30 s if it does not take the
    connection, and for up to 5 minutes if it takes it and stays silent. While they are due,
    `nuntius status` shows them as "not tried yet", even if they were tried before.
  - `cleanup-notice` replaces the two lines of the report that name the final recipient and
    repeat the reason, and `bounce_size_limit = 1` leaves out the text of the mail.
  - All this is fixed text in `master.cf`, not a map: a map without an answer after the delivery
    could send a mail twice.
  - Known: the answer of the other server can name that server.
- **At most 10 deliveries at once, 5 to one domain.** Two servers that hold each connection as
  long as possible take all 10, and the other mail waits meanwhile.
- **A mail is sent twice only if the answer at its end gets lost**, as with every SMTP server.
- `TestNoOpenRelay`, `TestWayOut`, `TestOtherServers`, `TestOutage` and `TestNotices`
  (`tools/edge-postfix-probe`) show this with the real Postfix, and `scripts/sending-test.sh` with
  the real filter and the operator's commands.

**More about delivery:**

- **`name+word@` arrives at `name@`** (maintainer, 2026-12-24).
- **8 deliveries at once.** Edge Dovecot has 12 LMTP places; the agent and the health
  check need one each, and up to two are just closing.
- **The places are shared by all stores.** A store that accepts connections and then
  stays silent can hold them, up to 30 s for each mail, so mail for the other stores
  is late. No mail is lost. For 50 mailboxes this needs no mechanism; the plan for
  more servers (1.1.0) should look at it again.
- **A new `smtpd` for each connection** (`max_use=1`). An `smtpd` remembers which
  domains are foreign; an old one would refuse mail for a new domain for good. It
  also reads a new certificate without a reload, so the template never reloads
  Postfix. A reload can keep port 25 silent for minutes ([agent](agent.md),
  "Postfix writer").
- **40 connections on port 25 and 15 each on 465 and 587, 10 for one client**
  (IPv6: one /64). Postfix waits 300 s for a silent client. When all of a port are
  taken, it waits only 10 s in the connections that start after that; those already
  open keep their 300 s.
- **On port 25 a mail must arrive with 5000 bytes per second** (`smtpd_min_data_rate`), with up
  to 300 s in arrears, or 10 s in those later connections. Measured with four
  clients that hold all 40 connections at 700 bytes per second: with Postfix's 500
  another client got no greeting for 325 s, the whole test; with 5000 it was always
  greeted within 8 s. While places are free, 1 MB still arrives from an honest
  sender with 3 kB per second. 465 and 587 keep Postfix's 500: a mail program can
  have a slow uplink, and without a login nobody gets as far as sending a mail:
  `smtpd_data_restrictions` refuses the text, whatever became of the recipients.
- **Four clients can still hold port 25** if they send faster, or a valid command
  every few seconds. Mail is then late, not lost. Shared protection against this
  comes with 0.3.0 (pklnx/nuntius#8).
- **Free space.** Below 8 GiB (`queue_minfree`) new mail is put off with `452`. This
  covers 70 mails being received and 8 being delivered, 100 MiB each.
- **Receiving does not depend on the public certificate.** Without one, port 25
  takes mail without TLS. Edge Dovecot has `ssl = no` for LMTP only: with TLS on and
  no certificate, its proxy fails towards the stores too, and all mail got `451`
  (measured; `TestEdgeDovecotClientPorts`).
- **Edge Dovecot's temporary files are on disk**, not in memory: with `/tmp` (8 MiB)
  Dovecot keeps large mails in memory. Eight of 50 MB at once reached the memory
  limit (384 MiB), and ten ended processes. No mail was lost; Postfix kept it.

**Mail programs** (ports 465, 587, 993, 995; pklnx/nuntius#5):

- **No login without TLS** (at least 1.2), and none without a public certificate:
  465, 993 and 995 close the connection, 587 refuses `STARTTLS` with `454`.
- **A service that is away is never a wrong password.** Postfix 3.10 answers `535` to
  every refusal of a Dovecot auth server, also to `code=temp_fail`. So
  `nuntius-edge` speaks that protocol itself and closes the connection when it cannot
  tell: Postfix then answers `454`.
- **Only own sender addresses** (`reject_sender_login_mismatch`), checked at the
  envelope. A recipient at another server gets `450` while the domain may not send, so the mail
  program keeps the mail and shows the error.
- **An open session ends when its mailbox is locked or gets a new password**
  (pklnx/nuntius#136). Postfix knows a session only by its login name, so
  `nuntius-edge` gives it a name that depends on the password. Postfix asks whether the
  name is still current at each recipient, before the text and at the end of the text; if
  not, the answer is `421` ([edge service](edge-service.md#smtp-logins)). It works as
  soon as the edge has the new data, as for IMAP.
- **A mailbox can send to 200 recipients in an hour and 1,000 in a day**, the whole edge to
  2,000 in an hour (pklnx/nuntius#136). `nuntius-edge` counts them before the text of each mail;
  above a limit the mail gets `450` ([edge service](edge-service.md#sending-limits)). One
  mailbox gets at most half of the edge's hour.
- **Sessions per user.** Dovecot's limit counts a session only after it has let it in:
  of 60 logins at the same moment 29 passed a limit of 20 (measured).
  `nuntius-edge` therefore gives each user 20 places for IMAP and 5 for POP3, before
  it answers. A place comes back by itself after 30 s, when the store counts the session,
  so a crashed session keeps none (`internal/edge/places.go`). The store counts per user
  over all addresses: it does not take the client's address from the edge.

## 4. Authentication: who verifies passwords

Decided by the maintainer (M1, 6816994463): approved as recommended.

- **Decision (M1): the edge verifies every password once**, in
  `nuntius-edge` (Lua `auth_password_verify` mode), against the mailbox
  password or an app password allowed for that protocol (app passwords from
  0.4.0, #93), with the schemes below. Postfix asks the same service over
  its SASL socket, so the same check covers SMTP.
- **Password hashes** (#93; #95 CD7):
  - **New passwords** use `{ARGON2ID}` with m=64 MiB, t=3, p=1, a 16-byte
    salt and a 32-byte tag, in the string form `doveadm pw -s ARGON2ID`
    writes.
  - **Verification** also accepts `{BLF-CRYPT}` (bcrypt), `{SHA256-CRYPT}`
    and `{SHA512-CRYPT}` (SHA-crypt), and `{SSHA}`, `{SSHA256}` and
    `{SSHA512}`, each within #95's cost bounds. These are the schemes the
    mailcow import brings (#13).
  - **Rehash on login:** after a successful login with any other hash,
    `nuntius-edge` hashes the password as a new Argon2id hash. "Any other
    hash" includes Argon2id with other parameters.
    - #98 and #99 decide the path (proposed: the agent and the agent API;
      section 14, Known gaps).
    - Control replaces the stored hash only while it still equals the hash
      that was verified (compare-and-swap, #95), so a rehash never undoes a
      password change.
    - This is the first write from the edge into control's data. The plan
      that builds it states what a compromised edge gains from it, and a new
      accepted risk goes to the maintainer.
  - **Cost:** about 64 MiB and 0.2–0.4 s of one core per verification
    (predicted, section 9).
- **The store trusts only edges, by two factors:**
  - the store's IMAP, POP3, ManageSieve and LMTP services are reachable only
    through the store's gate, which admits only an `edge-dovecot`
    certificate of the store-client anchor (section 5a); the groupware
    reaches stores only through the edge; the edge's key is mounted only into
    the edge Dovecot container (R-STORE-KEY-EDGE-DOVECOT);
  - **and** proxied logins use a per-deployment master credential (Dovecot
    `passdb_master`, `auth_master_user_separator`; names confirmed by
    `doveconf -d` on 2.4.5, review 1, measured).

  A leaked master credential alone opens no store; the store's userdb holds
  only its own users (R-STORE-OWN-USERS).
- **Rejected: #3's forwarding** (`nopassword=y` on the edge, the store checks
  the password; #3 F6), because submission must be verified on the edge
  anyway (two copies of the rules), and `nopassword=y` over Postfix's SASL
  socket is a **measured open relay** (R-NO-NOPASSWORD).
- **What this means for trust:** the edge holds the password hashes of all
  mailboxes (it already sees every cleartext password, because it terminates
  TLS) and the store master credential; the store holds no password hashes.

### Accepted risks of M1

These risks are accepted by the maintainer: M1 (comment
6816994463), unless an entry names another decision.

- A compromised edge reaches every mailbox (all hashes, cleartext passwords,
  the master credential, the edge certificate).
- Every store holds the **global mail_crypt private key**, so a compromised
  store can decrypt the mail of all stores whose files it obtains; per-store
  keys would block 1.1.0's byte-copy moves (section 8).
- A compromised edge **Postfix** can obtain the master credential from the
  auth socket and assert any client address; without the store key, held only
  by the edge Dovecot container, it opens no store.
- The `nuntius-edge` front key can act as any user towards SOGo; it opens no
  store, and the `edge-dovecot` key opens no SOGo.
- The SOGo per-session token (section 4a) is a bearer credential on the
  public edge ports. It cannot be bound to `req.cert` or `req.local_port`,
  which the auth-socket client asserts, so a token taken from the groupware
  role (SOGo, or memcached if session data lands there) works on the edge's
  IMAP, ManageSieve and submission ports (993, 4190, 465, 587). A groupware
  compromise therefore reaches the mail of every user with a live webmail
  session, bounded by the token lifetime.
- A compromised store or control container can send mail with any sender
  through the edge's internal submission (from 0.4.0, which brings internal
  submission), which relays for the edge gate's fixed address without SASL
  (section 5a, "Relay on the edge's internal submission").
- A removed edge stays admitted until the gates get the new revocation list
  (seconds while control is up, predicted). During a control outage nothing
  can be revoked, and after at least 5 days (at most 7) mail is deferred until
  control is back (section 5a).
- Every container on a role's private network is trusted as that role,
  including the server's agent and the role's `unbound` (review 5, N17).
  Containers that parse hostile content (clamd, olefy and rspamd on the
  filter; Postfix and Dovecot login processes on the edge) are inside their
  unit and can use its egress gate identity, for example a compromised clamd
  reaching the quarantine intake (N18). Egress gates never hold
  the `edge-dovecot` or front keys. On the edge, Dovecot's login processes
  run as their own uid (`dovenull`) in a chroot under a root master with
  five capabilities (pklnx/nuntius#49; [edge
  service](edge-service.md#privileges)): they cannot open the auth socket,
  the agent's files or the doveadm socket. What remains of N18 there:
  every login process maps the whole configuration Dovecot parsed
  (`dovecot.conf` with `nuntius.conf`: the store-client key and
  `doveadm_api_key` are in its memory), so with the master credential
  from any session it serves it has what R-STORE-KEY-EDGE-DOVECOT says
  opens a store, and only the doveadm socket's group keeps it from using
  the API key; in the high-performance login mode (pklnx/nuntius#2) one
  login process serves up to 64 connections, a limit the process enforces
  itself, not one against a compromised process, and it sees the master
  credential in the proxy replies of the sessions it serves (per-mailbox
  credentials: pklnx/nuntius#69). Login processes can write anvil's `who`,
  so the agent treats it as untrusted, and kick type A is self-reported:
  a compromised login process can drop a session from `who`
  (`DISCONNECT`) or answer a kick as done without closing it. A forged
  pid there lets a kick signal any uid 61143 process, anvil itself
  included, which empties `who`. So a kick is best effort. The forced
  close (doveadm `stop`: the container ends and its restart policy starts
  it again; section 5, "Dovecot reload and apply") does not depend on
  login processes. The agent uses it when it cannot confirm a kick, for a
  need reload of edge Dovecot's own certificate set and for a mailbox
  revocation (pklnx/nuntius#42). A kick that a compromised login process
  only claims to have done looks confirmed. Lateral paths stay from the login chroot to vmail
  processes: `login/stats-writer` (stats), `login/dns-client`
  (dns-client) and `login/login` (the auth process, which takes the
  login processes' authentication requests); a defect in one of them
  gives uid 61143, and as its owner the auth process could query
  `auth-userdb` with `PASS`. Also known and unchanged by pklnx/nuntius#49:
  each login process's anvil connection (fd 3, `anvil-connect-limit`;
  its `LOOKUP` tells whether a user has sessions), its log pipe (stderr)
  and its status pipe to the root master, and LMTP on port 24 over
  edge-private (recipient enumeration, unfiltered delivery into the
  store path). C13 (nothing
  chroots) ends on the edge; store Dovecot stays rootless without
  capabilities. Ports below 1024 bind without `NET_BIND_SERVICE` because
  Docker sets `net.ipv4.ip_unprivileged_port_start=0` in the container
  (measured); another runtime would need it.
- Quarantined message bodies leave the stores and live in Postgres on
  control, encrypted under the quarantine key; control can read them.
- If 0.5.0 shows that SOGo does not pass the token on to IMAP, the fallback is
  a groupware master credential (one secret on the groupware opens every
  mailbox); that comes back to the maintainer before 0.5.0 builds it.
- **The edge Dovecot does not check revocation of store-gate server
  certificates in 0.2.0** (#96 CD30 and Q1; accepted by the
  maintainer, 6875671914).
  - **What is checked:** Go callers check the service anchor's list. The edge
    Dovecot is the only non-Go caller in 0.2.0, and it checks only the chain
    and the gate name.
  - **The exposure:** a store-gate key that was revoked but has not yet
    expired (at most 30 days) still works for someone who can also take that
    gate's address on the mesh. They get that store's mail (LMTP, and IMAP
    through the proxy) and the master credential, which alone opens no
    store. The name check stops the key from standing in for another store.
  - **One trigger in 0.2.0, the rejoin** (the exception below). Nothing else
    triggers it: a renewal revokes nothing, and there is no
    key-compromise command. `server remove` refuses a store that holds
    mailboxes; for any other store it removes the routes and the egress
    listener in the same generation.
  - **Conditions:**
    1. N3 (#97) measures Dovecot 2.4.5's client-side CRL check
       (`ssl_client_ca_file` with the list appended) as a Done-when item,
       with a `followup` issue for turning it on if it fails closed.
       Compose test 21 runs A (current good), B (current revoked), C
       (expired) and D (missing) service lists through the actual edge
       passthrough and store ingress. The matrix must record actual protocol
       replies and separate IMAP/LMTP store sessions; configuration inspection
       alone is no proof.
       *Coordinator addition:* "fails closed" here means a tempfail. A check
       that fails with `NO [ALERT]` is the N14 failure class (section 5a),
       so it is not turned on.
    2. No milestone ships a single-certificate revocation of store gates (a
       key-compromise command, or removing a store that still holds mail)
       without either that check, or a re-key under a new gate name and
       route in the same generation.
  - **Exception to condition 2, for the rejoin only** (maintainer, 2026-12-25,
    pklnx/nuntius#12): `server token --rejoin` revokes every unrevoked
    certificate of the server, also that of a store gate whose store holds mail.
    *Remaining risk:* the exposure above. A stolen key of that gate still works at
    the edge until it expires, at most 30 days, for someone who also takes the
    gate's address on the mesh. Without the revocation the risk would be the same.
    With it, control's record is true, and every client that checks the list
    refuses the old key. The condition stays in force for everything else, first of
    all for a key-compromise command: a rejoin is for lost keys, and
    [the operator docs](../operations/agent.md#rejoin-a-server) say that it is no
    answer to a theft.


The pinned Dovecot 2.4.5 client was measured through the real edge passthrough
and store ingress on native amd64 and arm64 in
CI43973039267,
head 18d3e3c, with atomic CA-file publication and installed-byte comparison
before every start. Both architectures produced:

| Service list in client CA file | IMAP | LMTP RCPT | IMAP store session | LMTP store session |
|---|---|---|---|---|
| A: current, good | OK | 250 | yes | yes |
| B: current, store gate revoked | OK | 250 | yes | yes |
| C: expired | OK | 250 | yes | yes |
| D: absent | OK | 250 | yes | yes |

Earlier B–D results from CI43959029525 and CI43961197689 are invalid because
an unchecked copy reused A's read-only file. The corrected results above
replace them. The measurement run separately exposed a control TLS probe
defect; its CRL results are not a claim that the full TLS matrix passed.

`ssl_client_require_valid_cert=yes` checks the certificate and name.
The image exposes no client-specific CRL enforcement setting;
`ssl_server_require_crl` is server-side. B–D do not fail closed, so the
corrected measurement does not enable a CRL check or satisfy the condition
for an activation follow-up. The accepted exposure and restriction on
single-certificate revocation above remain. The native fixture's LMTP-only
`nopassword` is test-only and forbidden in production edge authentication.

**Rejected (M1):** stores verify passwords as in #3 (see the forwarding
rejection above); SOGo with a view of the password hashes (section 4a).

## 4a. Groupware logins: webmail and DAV

**Decision (M1, 6816994463):** the edge's HTTPS front authenticates
every webmail and DAV request through the same Go auth path, and SOGo never
sees a password hash.

- **DAV** (CalDAV and CardDAV clients): HTTP Basic on every request, checked
  by `nuntius-edge` against the mailbox password or an app password of
  protocol `dav`, and the mailbox's DAV access flag. A successful check is
  cached in memory for a short time (keyed by a hash of the credentials), so
  a sync burst does not hash the password on every request. The cache is
  dropped whenever a new replica generation is loaded, so a changed password
  or a revoked app password stops working at once (review 2, N10).
- **Webmail:** `nuntius-edge` serves the login form and its own session cookie
  (main password only, no app passwords), checks the mailbox's webmail access
  flag (`mailboxes.webmail_access`, section 10), and proxies to SOGo.
- **Towards SOGo:** the front sets SOGo's trusted-proxy user
  (`SOGoTrustProxyAuthentication`, the user in `x-webobjects-remote-user`) and
  an `Authorization: Basic` header whose password is a **per-session token**
  minted by `nuntius-edge`. SOGo uses that password for its IMAP, ManageSieve
  and submission logins through the edge, and `nuntius-edge` verifies the token
  there instead of a password. This is mailcow's single-sign-on pattern. That
  SOGo passes the Basic password on to IMAP is **predicted** (the upstream
  guide names the parameter; not run) and is the first check of 0.5.0's
  prototype.
- **Token binding** (predicted, 0.5.0): the token is bound by what
  `nuntius-edge` itself knows, not by `req.cert` or `req.local_port`, which the
  auth-socket client asserts (review 2, probe 3, measured). It is random,
  minted for one user and one front session, short-lived, revoked at logout
  or session expiry, and travels only over the front's mTLS connection to the
  groupware's gate (section 5a). A token presented for another user, or after
  its session ended, is refused. **Test:** 0.5.0.
- **`sogod` behind the groupware gate** (review 2, B5; review 4,
  B7): with `SOGoTrustProxyAuthentication`, SOGo accepts whatever user
  `x-webobjects-remote-user` names, and `sogod` speaks plain HTTP. So `sogod`
  and `groupware-web` listen only on the groupware role's private network;
  the only way in from another role is the groupware's gate, which admits
  only the `nuntius-edge` certificate of the groupware-client anchor (section
  5a). **Test (0.5.0, part of section 5a's listener test):** a request with a
  forged header from another container, and requests without that
  certificate or with another anchor's valid certificate, get no data;
  counter-proof: the same request through the edge front gets the user's
  calendar.
- **SOGo's user source** is a Postgres view with names and addresses only,
  with `canAuthenticate = NO` and no password column (that SOGo resolves a
  trusted-proxy user from such a source is **predicted**, 0.5.0). SOGo's
  password change is turned off; passwords change only through Nuntius.
- **Bans by the real client IP:** the front sees HTTP clients' addresses; for
  IMAP and SMTP the `rip` comes from the edge's Dovecot and Postfix
  (R-AUTH-SOCKET). SOGo's address never counts as a failing client, because
  its logins carry tokens; a wrong token is logged as an internal error.
- **Rejected:**
  - SOGo's SQL user source with `c_password`: SOGo would read and could write
    hashes, DAV app passwords and DAV access would be bypassed, and webmail
    and DAV failures would escape bans;
  - SOGo logging in with user passwords: bans per source address would lock
    out all webmail users;
  - a groupware-wide master credential: one secret opens every mailbox. It is
    kept as the fallback if 0.5.0 shows SOGo does not forward the Basic
    password, and then goes back to the maintainer.

## 5. Agent and control plane

Secrets and their distribution are as the plan recommends, approved by the
maintainer (M1, 6816994463).

- **One agent per server**, `nuntius agent`, **pulls** desired state over
  mutual TLS from the control plane: rendered config per role, the routing
  and user replica, certificates and keys. Per role it receives:
  - edge: all mailboxes, hashes and routes, and the SRS keys;
  - store: only its own users, quota, Sieve prefilters, the master
    credential's hash, and the **global mail_crypt private key**;
  - filter: the DKIM keys in use and the domains, aliases and networks that its rules
    need ([bundle](desired-state-publication.md#bundle-of-the-role-filter));
  - groupware: SOGo config and its database credentials.

  It writes them into volumes that the role containers mount read-only, each
  file by write-and-rename (R-REPLICA-ATOMIC).
- **Bootstrap:** `nuntius server add <name> --roles …` prints a one-time
  join token. Its default lifetime is 1 h, from 5 min to 24 h. It carries the
  SHA-256 of the **service anchor's SubjectPublicKeyInfo** (#96 CD20,
  CD31). The agent creates its key locally and then works in this order (#96
  CD22):
  1. It checks that the join listener's server certificate chains to the
     pinned anchor, names `control.nuntius.internal` and is valid.
  2. It fetches the service anchor's revocation list there and checks the
     certificate against it.
  3. Only then does it send the token with a CSR.

  **Rejected** (CD31):
  - the agent anchor's fingerprint: that anchor signs only client
    certificates, so it says nothing about control;
  - a pin of the control gate's leaf: the leaf is renewed every 10 days.

  The agent anchor signs a certificate bound to the server id, and the
  control plane issues each role only the certificates of its purposes. The
  join listener (join call and lists fetch) is the one control listener
  without a client certificate. Control checks the server
  row on every request, so removing a server revokes its agent at once.
- **Rejoin** (pklnx/nuntius#12): an agent whose key is lost, or whose certificate has
  expired, joins again in the same way, with empty private volumes and a token from
  `nuntius server token <name> --rejoin`. The redeem revokes every earlier
  certificate of the server in the same transaction
  ([join tokens](index.md#servers-and-join-tokens)).
- **The control gate's own material** (#96 CD34, CD35): `serve` issues the
  control gate's server certificate itself, without a join, because that
  gate must serve the join listener before any agent exists.
  - **The certificate:** service anchor, purpose `control-gate`, serverAuth,
    DNS SAN `control.nuntius.internal`.
  - **Renewal:** like every leaf, from day 10.
  - **The volume:** `serve` writes the leaf, its key, and the agent and
    service anchors with their current lists into `control-gate-pki`. That
    volume is mounted read-write only in `nuntius` and read-only only in
    `control-gate`.
  - **The files:** one `bundle.pem` and one `generation` file, under #45's
    contract: write, fsync, rename. The writer always writes a generation
    strictly greater than the last one; a reader applies any valid value
    that differs from the one it holds (#97 CD-N3-3).
  - **When it rewrites:** at the first start before it listens, at renewal,
    after every list reissue (`NOTIFY`), and at every start, hourly tick and
    reconnect of its LISTEN connection when the bundle is stale.
  - So the control gate gets fresh lists from `serve` directly, including
    after a long control outage. No agent can obtain the control name,
    because `IssueForServer` refuses it.
- **Authorization by role:** a server gets only the bundles of its roles (a
  store never receives the edge replica or DKIM keys).
- **Generations:** every bundle has a monotonic generation; the agent reports
  the generation it applied and the services' health. The control plane uses
  this to know when every edge has a new route (R-MOVE-ORDER) and when a new
  mailbox is ready. Each component's row is evidence, not a claim that a step
  ran, and it never goes back, also across lost answers and crashes
  (pklnx/nuntius#41, [agent](agent.md#reports-pklnxnuntius41)).
- **Version skew:** control serves only the releases of a fixed table. 0.3.0 works only
  with itself (pklnx/nuntius#159). A server with another release goes on with its old data
  for at least 5 days, but no change reaches it, so all servers get the update on the
  same day ([releases](agent-api.md#releases-that-work-together)).
- **Keys** (M1): the control plane stores secrets (DKIM private keys, the
  mail_crypt private key, the anchor keys, optional public-TLS account/challenge/mail
  keys, TOTP secrets, and the store master
  credential) sealed in Postgres with AES-256-GCM, under a key derived from a
  key-encryption key (KEK; #96 CD1–CD4). The KEK is a file on the volume
  `nuntius-kek`, which is mounted only into `nuntius`. A database dump alone
  therefore reveals none. Backup and loss: section 8, "Key loss". The
  quarantine key is not stored: control derives it from the key-encryption
  key (section 12).

### Reloads without the Docker socket

- Data changes need no reload: socketmap and Lua answers come from the
  reloaded replica; rspamd reads DKIM keys by path template.
- Dovecot reloads through its doveadm HTTP API; the same API runs
  `proxyKick` for moves and revocation kicks. It offers every doveadm
  command (review 1, N2, measured), so the agent uses `doveadm_api_key`
  (`X-Dovecot-API`) and `doveadm_allowed_commands` is limited to `reload`,
  `who`, `proxyKick`, `processStatus` and `stop` on the edge, and to `reload`
  alone on a store. The listener is the agent-only Unix
  socket of the next subsection, never a network listener. Details,
  measured in `docs/development/dovecot-reload.md`:
  [Dovecot reload and apply](#dovecot-reload-and-apply).
- Postfix and the other images: the image's entrypoint watches a generation
  file the agent writes and reloads its own service; #5 builds this. The agent
  writes Postfix's volume (`65532:65532` 0700) since pklnx/nuntius#41: every file
  first, `generation` last, and nothing for a data-only change
  ([agent](agent.md#postfix-writer-pklnxnuntius41)).
- Image upgrades and `docker compose up` stay operator actions on each
  server, as in pklnx/archivum.

### Dovecot reload and apply

Amended by pklnx/nuntius#2 (plan revision 2 with the maintainer's decisions on
Q1, Q2 and the part 1 results of 2026-12-06; built from pklnx/nuntius#39). Stock
Dovecot 2.4.5, no source patch (maintainer, 2026-12-03).

- **Old sessions survive a reload:** every Dovecot role sets
  `shutdown_clients = no`. With the default `yes`, a logged-in session got
  `BYE` about 15 s after a reload (measured, #37). An old configuration
  generation lives while any of its sessions does.
- **Marker and per-start token:** `doveadm reload` exits OK even when Dovecot
  refuses the new configuration (measured), so the agent proves a reload by
  its marker. `nuntius.conf` sets `login_greeting = Nuntius ready <T>
  %{env:NUNTIUS_START}`: T is a random 128-bit marker kept in the agent's
  journal, and `NUNTIUS_START` is a random 128-bit token S that the image's
  start script (`nuntius-dovecot-start edge|store`) makes at every container
  start and the role's static configuration imports (`import_environment`).
  "Applied" means a new connection on the role's private LMTP listener
  greets with T. S is
  unchanged by a reload and changes with a restart (measured), so it tells
  the agent that every old generation is gone.
- **The marker proves loaded, not valid:** a readable but garbled PEM or a
  mismatched key is accepted and the marker advances (measured, M3e). So the
  agent validates material before it writes it: PEM parse, the key matches
  the leaf, the leaf chains to an accepted anchor and is valid, the mail_crypt
  private key matches its public key.
- **Material sets and one pointer:** each Dovecot volume holds
  `sets/<seq>/` (edge: `client.pem`, `trust.pem` and, if there is one, the
  public certificate `server.pem`; store: the mail_crypt pair)
  and the typed `nuntius.conf`, written last (temporary file, fsync, rename,
  directory fsync); its rename is the commit point. It is a closed template
  per role: global keys only, no filter block, no passdb or userdb, and on
  the store the one fixed `crypt_global_private_key main` block. The volume
  keeps the current set, the previous set and at most one in progress.
- **No reload for data:** `users`, `master` and the edge replica are reread
  by their consumers. Dovecot reloads only when the role's set digest
  (material bytes and `nuntius.conf` without marker, set number and API key)
  changes. The digest leaves the key out, so no reported value derives from
  it.
- **The doveadm HTTP API is an agent-only Unix socket**
  (`service doveadm { unix_listener … { type = http } }`) in a directory
  shared only by that Dovecot and the agent; file permissions keep every
  other peer out. Rejected: a network listener, even private with its own
  `listen` (revision 2): in 2.4.5 a refused request with `Connection:
  close` (every HTTP/1.0 client) is never answered and holds a doveadm
  process, and two idle connections block reload, `who` and kick (measured,
  #48). The agent sends one HTTP/1.1 request per connection without
  `Connection: close`, reads one exact answer and closes the connection.
  `authTest` and `authLookup` answer `unknownMethod` there.
  On the edge the listener is `user = root`, `group = nuntius-dovecot-api`
  (2528), `mode = 0660`, in a volume directory root:2528 0750 that only
  the agent (`group_add: ["2528"]`) shares; `service doveadm` stays root
  (`reload` needs it). The login processes (uid 2527, chrooted) and the
  vmail processes get `EACCES` (pklnx/nuntius#49). The agent's volume with `nuntius.conf` and the
  client key is 65532:61143 0750 with files 0640, read-only in edge
  Dovecot, read there by the root `config` process through its vmail
  group. A kick reaches proxied sessions over each login process's own
  connection to anvil (`anvil-connect-limit`, kick type A; not the
  per-pid admin sockets), which needs the high-performance login mode
  (`client_limit > 1`, `mail_max_userip_connections > 0`); after a kick
  the agent checks for an anvil restart (N18) before it relies on it.
  Login processes report kicks themselves (N18). A mailbox revocation (a
  disabled mailbox, a changed password) still ends only that user's
  sessions; the forced close (doveadm `stop`) follows only when the agent
  cannot confirm the kick (maintainer, 2026-12-23, pklnx/nuntius#42).
  On
  the edge `nuntius.conf` is as privileged as `dovecot.conf`: from the
  first reload on the master takes its settings from the `config`
  process, which reads it (measured: a `service imap-login` block there
  changed the login processes' groups after a reload). The closed edge
  template (global keys `ssl_client_*`, `doveadm_api_key`,
  `login_greeting`) is a security boundary: the writer emits nothing else,
  and edge Dovecot's start check refuses any other line.
- **Generation budget: one old generation** (maintainer, 2026-12-06,
  replaces "p ≤ K_old−2 with K_old ≥ 3"): on the edge every old generation
  keeps its login processes and their heap, about 100 MB per generation at
  a realistic load (measured). A reload without a need waits while an older
  generation still holds sessions. A need reload kicks that generation's
  sessions (`proxyKick` by user and IP), then reloads at once. A need is: the
  loaded edge-Dovecot leaf is revoked in the accepted list, the loaded
  material expires within 72 h, or a trust anchor changes (Q1 (a)), or the
  loaded public certificate ends within 72 h and a newer one waits, or none is
  loaded and one waits
  (maintainer, 2026-12-24, #101); stores
  never kick (Q1 (c)).
- **Revocation kicks:** users whose password hash, status, protocol flags,
  domain state or route changed, and removed or renamed users, lose their
  proxied sessions after `nuntius-edge` applies the new replica: they are
  kicked then and again 65 s later, for logins that were still on their way
  to the store. If the agent cannot confirm the kicks, it closes edge Dovecot
  ("Forced close" below). The agent compares the replica on the volume with
  the new one before it replaces it, and keeps the set of users still to
  kick in its journal directory (pklnx/nuntius#42); a lost baseline or set ends every proxied session
  once and is logged, never skipped (plan revision 2, design 9).
- **Edge Dovecot limits:** 384 MiB, pids 200, a 32 MiB `base_dir` tmpfs
  (maintainer, 2026-12-06, supersedes 256 MiB and pids 160), login services
  in high-performance mode with `client_limit = 64` and the per-class caps of
  Q2 (b) (`docs/development/dovecot-reload.md`).

**The agent's apply** (pklnx/nuntius#40). Details, the phase and
crash tables: `docs/development/agent.md`, "Dovecot apply".

- **Data never waits for a set:** per G the agent writes the store gate,
  promotes the store-gate key, writes `users` and `master` (only changed
  bytes), then runs the store's Dovecot step; on the edge the gate routes,
  `replica.json` (while G's service anchor is the loaded set's `trust.pem`,
  always in 0.2.0), then the edge's Dovecot step. A deferred, refused or
  pending set only sets that role's Dovecot status. Only a foreign write
  into the agent's own volume or journal (an unknown name, a key or marker
  the agent did not write) stops the pass with `ErrRecovery`.
- **Material:** the edge `client.pem` is the PKCS#8 key, then the leaf, and
  `server.pem` the public certificate's key, then its chain;
  `trust.pem` holds only the service anchor, which issues the store gates'
  server certificates (the `store-client` anchor issues the edge leaf and
  verifies nothing for it). The store set is the PKCS#8 mail_crypt pair.
  `users` lines have no password and no home
  (`address::61143:61143::::userdb_quota_storage_size=N`): every direct login
  is refused, master logins work, home comes from `mail_home`. A rewrite
  raises the file's mtime to at least the previous one plus 1 s.
- **Rollback by the pointer, never by a reload:** a reload whose marker does
  not appear while Dovecot keeps the previous marker with the same S was
  refused; the agent writes the previous `nuntius.conf` byte for byte and
  keeps the refused set until its next set write. If that refused set's
  marker appears later (a delayed reload), the pointer moves forward to it
  (late acceptance). The previous configuration is always the last one
  observed, never just the pointer on disk.
- **The greeting path is not the login processes'** (pklnx/nuntius#44): the
  probe connects to the role's private LMTP listener. On the edge the `lmtp`
  service runs as vmail and the login processes as dovenull, chrooted, so a
  compromised login process (N18) cannot answer the probe with a forged marker
  or S. The IMAP greeting carries the same T and S and is never read as a proof;
  a report only asks whether IMAP greets at all. The probe takes one of edge
  Dovecot's 12 LMTP slots. No greeting
  means no decision (`pending`): S, the anvil baseline and the persistent
  causes need it. A greeting without the Nuntius marker has no S. While no
  anvil baseline is journaled, no set of ours was loaded, and the decision
  goes on without the anvil guard; once there is one, such a greeting means
  no decision (`pending`, unhealthy).
- **Normal reloads** (a new set without a need) wait for a known edge
  state: `who`, then `processStatus` (`imap-login`, `pop3-login`, `anvil`);
  a session whose login pid is not a current login pid belongs to an old
  generation and defers the reload. This order can only over-count. A
  session row without an IP or with a name outside the address grammar,
  refused or unreachable calls, or an anvil pid other than the one
  journaled under the same S (anvil restarted and lost its kick table)
  defer it too. Refusals by the allowlist and a key Dovecot has not loaded
  are logged at ERROR and make the role unhealthy until they clear. Normal
  reloads are at least 60 s apart; a refused set's digest is not retried
  until G changes or the agent restarts. The store has no kick and no
  budget.
- **Need reloads** wait neither for old sessions nor for the 60 s spacing.
  The agent classifies the sessions as above, kicks the old generation's
  (user, IP) pairs right before the reload, and afterwards kicks once more
  what belongs to neither the replaced nor the new generation. An empty
  `who` counts only while anvil is the one of the baseline, so the agent
  compares anvil's pid again after the kicks and after the reload.
  A need reload ends the sessions of the generation before the loaded one.
  Those of the loaded generation go on using the replaced leaf until they
  end or the store gate closes them: when it has the list that revokes the
  leaf, or at the leaf's expiry.
- **Forced close** (maintainer, Q3 (c)): when a need reload cannot identify
  or kick the old generation (state unknown, anvil restarted before,
  during or after the kicks, `who`, `processStatus` or `proxyKick`
  refused), the agent writes the pointer,
  journals `close_sent` and calls doveadm `stop`. The root master ends, the
  container with it, and Docker's restart policy (`unless-stopped`; `stop`
  exits 0, so `on-failure` would not do) starts it with the new set. Every
  session of that edge drops for about 1–2 s; Postfix retries LMTP. The
  target's marker proves the close. Neither a kick of everything nor a
  reload without a kick is used: both miss sessions that an anvil restart
  hid (measured, `dovecot-reload.md`).
- **What `stop` gives away:** the API key and the socket's group together
  can restart edge Dovecot. Only the agent holds both; the store's allowlist
  has no `stop`; the agent closes at most once per 60 s and only for a need
  reload whose old generation it cannot identify or kick, or for a revocation
  whose kicks it cannot confirm; it logs every close
  at ERROR. A compromised login process that forges `who` rows or kills anvil
  can turn a pending need reload or revocation into such a restart, but cannot
  block it that way. Through the greeting it can do more ("The greeting path" above).
  Revoked users' sessions take the same way out when their kicks cannot be
  confirmed; the loaded set then gets a new marker as the proof.
- **`stop` refused:** the pointer goes back byte for byte, nothing reloads,
  the role is unhealthy, and the agent tries again under a new S or hourly.
  Until the allowlist is fixed, a revoked or expiring leaf stays loaded.
- **The doveadm API key is immutable per volume:** it is read back from
  `nuntius.conf`, kept in memory, and replaced only when neither exists (a
  pointer lost while the agent was down: Dovecot answers 401 until it
  restarts, logged at ERROR). The edge allowlist is
  `reload who "proxy kick" "process status" stop`; the store's is `reload`.

**Where #5 implements the reload paths** (from the coordinator
note, which records the approved #5 plan, comment 6811730209, approved in
comment 6812459586; it adds no new requirement):

| Image | Reload path | When |
|---|---|---|
| Postfix | none since pklnx/nuntius#5: a new `smtpd` for each connection reads the files. The image still can (watcher → `postfix reload`). The agent reports no applied generation, only the SMTP greeting | #5 part 1, measured there |
| Unbound | watcher → `unbound-control reload` | #5 part 1, measured in its test |
| Dovecot | doveadm HTTP API from the agent, as above; no watcher | 0.2.0 |
| rspamd | data by path template needs no reload; config reload goes through the controller, decided together with rspamd's agent config | 0.3.0 |
| SOGo | watcher with a `sogod` restart, once the agent writes SOGo's config | 0.5.0 |
| clamd | its start script looks at the signatures once a minute and sends `RELOAD` ([below](#fresh-virus-signatures)); no agent-written config | 0.3.0 |

The watcher exits the container when either the service or the watcher stops
(`wait -n`), so a dead watcher cannot silently drop reloads.

- **Rejected: the Docker socket** (root on the host for anyone who takes over
  the agent; mailcow mounts it).
- **Rejected: push from the control plane** (SSH or an API on every server):
  the control plane would hold credentials for every server and need inbound
  access to each; with pull, servers behind NAT work and a control-plane
  compromise does not hand out a shell.

## 5a. Internal transport: one mTLS gate per role

**Principle: no internal listener relies on an application-level
client-certificate check.** Four review rounds found a new gap in
per-application checks each time (Dovecot LMTP has no authentication step,
review 4, B7; an expired CRL is `NO [ALERT]`, N14). Following the rule in
`CLAUDE.md` to rebuild a heuristic on a principle after three rounds, the
model rests on one mechanism: coordinator decision T6 ("TLS on every
internal hop"), as revised by the plan in Revision 4 to one gate per role.

### Gates and networks

- **Decision: every role runs one `gate`** (`nuntius gate`, the same Go
  image). Applications listen only on the role's **private** Compose network
  (`internal: true`, joined only by that role's containers and the server's
  agent) or on unix sockets. The gate is the role's only container on the
  inter-role network and the only path into the role.
- Each gate listener names the one anchor it trusts, the allowed purpose
  (URI SAN), the clientAuth EKU, the revocation list, and the private target
  it forwards to.
- The role's private network is the trust unit: every container on it is the
  role. Behind a gate the application sees the gate's address. The store takes no
  forwarded client IP (no `login_trusted_networks`), so its limit of sessions
  counts per user and not per address (pklnx/nuntius#5).
- **Network model** (review 5, B8, measured: a store on its internal
  network and also on an ordinary network, with `listen = *`, took mail from
  a peer on that second network without any gate; with
  `listen = <private IP>` the peer was refused; a port published from an
  `internal: true` network is unreachable):
  - `<role>-private` (`internal: true`): the role's containers, the role's
    gate and the server's agent;
  - at most one `<role>-egress` per role, **never shared between roles**. On
    the edge it is `edge-public`, which carries the published internet ports
    and, from 0.3.0, the questions of `edge-unbound` and outbound mail (#93);
    `deploy/edge/egress.nft` leaves only these two open. On the
    filter and control it carries outbound
    internet (rspamd maps and DNSBL, freshclam, ACME) and the role's
    `unbound`. The filter's is `filter-egress` (network 10), only for
    `filter-unbound` (pklnx/nuntius#158) and `filter-freshclam` (pklnx/nuntius#165);
    `deploy/filter/egress.nft` limits the first to port 53 and the second to port 443. Store and groupware have none. Control's is there since 0.2.0
    (`control-egress`: only `nuntius` and `control-unbound`, for the ACME issuer;
    [Public mail TLS](public-tls.md#the-way-out));
  - the inter-role network (`mesh`): gates only. On several servers each gate
    publishes its one port on the host's address.
- **R-BIND-PRIVATE:** every application binds its service listeners only to
  its fixed private address or to a unix socket, never `*`, `0.0.0.0` or `::`
  (Dovecot `listen = <private IP>`, Postfix `inet_interfaces` plus `master.cf`
  addresses, rspamd `bind_socket`, `unbound` `interface`,
  Postgres `listen_addresses`). The only listeners on `edge-public` are the
  internet ports, bound to the edge's public-network address. Every container
  therefore has fixed private IPv4 and IPv6 addresses, the gates included
  (section 7). **Test:** the listener test below (0.2.0), whose counter-proof
  is a multi-homed store with `listen = *`.
- **unbound and the agent** (review 5, N17): one `unbound` per role that
  needs DNS (edge, filter, control), on that role's private and egress
  networks, serving only its private address. It parses internet DNS answers,
  so it is never shared between roles. It asks the name servers of the internet
  itself, checks DNSSEC and takes private addresses out of every answer
  (`deploy/resolver/unbound.conf` for edge and filter, `deploy/control/unbound.conf`).
  Its list names single containers, because a question can carry data out past
  every firewall file: on the edge only Postfix may ask, never edge Dovecot,
  which holds the edge's key for the stores; on the filter only
  rspamd, whose configuration asks only for the domains of senders, their mail servers and the
  name of a client's address (pklnx/nuntius#163, pklnx/nuntius#165). It listens on IPv4 only:
  over IPv6 a container can send with another one's address. One agent per server joins the private
  network of every role on that server (reload signals; the doveadm API is
  a Unix socket, see [Dovecot reload and apply](#dovecot-reload-and-apply)) and
  reaches control through its role's gate in passthrough with its own agent
  key; it is a member of each of those trust units.
- **DNS** (review 6, N22): a container that needs external names resolves
  them through its role's `unbound` private address (Compose
  `dns:`), not the host's resolver; the others get `REFUSED` there. Store and groupware have no
  `unbound` and never need external DNS; they use fixed addresses only.
- **Single server:** the same gates and networks, egress networks still one
  per role; one host changes nothing.

### Egress mode

Measured in review 6, B9: a container on an internal network cannot
reach the mesh. So callers on private networks reach other roles only through
their own role's gate:

- the gate offers, on its private address, **one egress listener per remote
  purpose**, each forwarding to one fixed remote gate address;
- for callers with a **native** certificate (edge Dovecot → stores with the
  `edge-dovecot` key, agent → control with its agent key) the egress listener
  is **layer-4 passthrough without keys**: the mTLS session runs end to end
  between the caller and the remote gate;
- for the other callers (`rspamd`, SOGo to Postgres,
  quarantine intake, internal submission) the egress listener terminates
  locally and originates mTLS with the role's **service** key, which the gate
  holds. `nuntius-edge` presents its front key natively to the groupware gate
  over passthrough;
- **routing by name and port** (review 7, B10, measured on 2.4.5 through
  a keyless relay): a routing entry is
  `host=<store gate name> hostip=<edge gate private address> port=<store's egress port> ssl=yes`
  (R-ROUTE-VALID). Dovecot connects to `hostip` and checks the store gate's
  certificate against `host`: IMAP logged in and LMTP saved end to end, and
  another anchor's client certificate was refused. With `host` set to the
  edge gate's address, every login and delivery failed the host-name check
  (`SSL certificate doesn't match expected host name`; IMAP answered
  `NO [SERVERBUG] Account is temporarily unavailable.`, not `[UNAVAILABLE]`,
  measured on 2.4.5 in review 7). Store gate certificates carry their
  name as a DNS SAN. The agent → control and
  `nuntius-edge` → groupware passthroughs follow the same rule (the remote
  gate's name for verification, the local egress address to connect). A move
  changes the name, the port or both;
- **SNI routing on one port** (review 7, N23): with `host` a
  name, Dovecot presumably sends it as SNI, so the edge gate could route all
  stores on one port by SNI (not measured). **Decision: one block of four ports per store**. The base P is a
  multiple of four in 20000–29996: IMAP uses P, POP3 P+1, LMTP P+2;
  P+3 is reserved for ManageSieve in 0.4.0. A keyless gate cannot
  distinguish these server-first protocols without parsing TLS. There is
  no TLS parsing, so a mis-route cannot cross stores through a parsing bug. **Rejected for 1.0:** SNI routing; it stays
  an option for 1.1.0 if the port count grows;
- native certificates through passthrough are **predicted** against a gate
  (review 5, N19): the Dovecot proxy's was measured against Dovecot
  (review 4, probe 2). For SOGo → Postgres the terminating listener
  speaks Postgres's `SSLRequest` preamble (0.5.0). **Rejected:** requiring
  libpq 17 with `sslnegotiation=direct`, because SOGo's distribution decides
  the libpq version;
- **no gate holds the `edge-dovecot`, front or agent key** (N18), so
  R-STORE-KEY-EDGE-DOVECOT stays intact.

### Listeners behind gates

Each gate listener admits one client anchor and only the purposes (URI SAN)
named here; a certificate of the right anchor with another purpose is
refused.

| Role | Listener | Client anchor | Allowed purposes | From |
|---|---|---|---|---|
| store | IMAP, POP3, LMTP | store-client | `edge-dovecot` | 0.2.0 |
| store | ManageSieve | store-client | `edge-dovecot` | 0.4.0 |
| groupware | `groupware-web`, `sogod` | groupware-client | `nuntius-edge` | 0.5.0 |
| control | agent API | agent | `agent` (certificate bound to a server id) | 0.2.0 |
| control | join endpoint and its lists endpoint | none (join handler only) | none | 0.2.0 |
| control | Postgres | service | `groupware` only | 0.5.0 |
| control | quarantine intake | service | `filter` | 0.3.0 |
| filter | rspamd, for the edge gate | service | `edge` | 0.3.0 |
| edge | internal submission | service | `store`, `control` | 0.4.0 |

**Gate server certificates** (#96 CD13, CD14, CD29, CD34;
closing the gap of section 14).

**Decision: the service anchor issues every gate's server certificate.**

- Its only EKU is serverAuth.
- The gate's name is its only DNS SAN. It has no URI SAN.
- Its CN contains `:`, so it never parses as a host name.

**Names:**

- the control gate is `control.nuntius.internal`;
- every other gate is `<server-name>.<role>.nuntius.internal`, which is
  `stores.gate_name` for a store. ICANN reserves `.internal`, so no public
  name collides.

**Client and server certificates stay apart.** A client certificate has
exactly one URI SAN and no DNS SAN. So a server certificate never passes a
listener's purpose check, and a client certificate never passes a caller's
name check (R-ROUTE-VALID).

**Who issues them:** control issues store gate certificates through the
agent's bundle (N4). The control gate's certificate comes from `serve` itself
(section 5).

**Rejected:**

- a fifth, server-only anchor: one more anchor, list and rotation, for a
  separation the SAN and EKU rules already give;
- each listener's client anchor: callers would then trust the anchor of their
  own client certificates for server identity, against R-TRUST-ANCHORS.

Review 7 measured the name check with exactly such a certificate.

**Not reachable from other roles at all:** the doveadm HTTP API (a Unix
socket for the local agent only, no network listener; see
[Dovecot reload and apply](#dovecot-reload-and-apply)), clamd, olefy, memcached, and the edge auth
sockets (R-AUTH-SOCKET). The edge's public ports (25, 465, 587, 993, 995,
4190, 443) are internet listeners and do not pass a gate. In 0.2.0, 443
answers only the ACME `acme-tls/1` challenge (TLS-ALPN-01, RFC 8737;
#93, #102). Since 0.4.0 it belongs to `edge-front`, a container of its own that is on
edge-public only: with the profile `acme` alone it listens only while a challenge is
open, with the profile `front` always ([the front](public-tls.md#the-front-on-port-443)). Port 4190 opens with
ManageSieve in 0.4.0. No port 80 is published. **Rejected:** HTTP-01,
because it needs a public port 80.

**Relay on the edge's internal submission (0.4.0):** the gate forwards to a
Postfix listener that relays only for the gate's fixed private addresses
(`/32` and `/128`), so `mynetworks` never covers a Docker subnet (security
property 1).

### Gate listeners

Only the four gates join internal, isolated network 8 (`mesh`). Each gate
binds its fixed IPv4 and IPv6 addresses, never a wildcard, and resolves no
names. Control also binds 7400 and 7401 on control-private.

| Role | Bind network | Port | Destination |
|---|---|---|---|
| control | mesh and control-private | 7400 | agent mTLS, then nuntius:8081 with PROXY v2 identity |
| control | mesh and control-private | 7401 | join TLS without client authentication, nuntius:8082 |
| control | mesh | 7402 | verified filter mTLS, then nuntius:8083 with PROXY v2 identity: [refused mail](#the-way-in-for-refused-mail) (0.3.0) |
| store | mesh | 7143 / 7110 / 7024 | verified edge-dovecot mTLS to store:143 / :110 / :24 |
| store, edge | own private network | 7400 / 7401 | keyless passthrough to control mesh:7400 / :7401 |
| edge | edge-private | P / P+1 / P+2 | keyless passthrough to store mesh:7143 / :7110 / :7024 |
| filter | mesh | 7332 | verified edge mTLS to rspamd:11332, only with [the proof](#the-proof-of-the-filter) |
| filter | filter-private | 7400 / 7401 | as store and edge |
| filter | filter-private | 7402 | rspamd's copies of [refused mail](#the-way-in-for-refused-mail), plain, only from rspamd's address, over mTLS to control mesh:7402; only with a certificate `filter`; at most 90 s |
| edge | edge-private | 7332 | mTLS to filter mesh:7332 ([the way](#the-way-to-the-filter)) |

Store and edge Dovecot answer POP3 since pklnx/nuntius#5.
The edge's routes are `egress.json`, published before `generation`. Its
material has a private key only in the part for the filter, which the agent writes while
a filter exists. Without a certificate `filter-gate` lets nothing in and is healthy. Its files also have
the client certificate `filter`, in `quarantine.pem`. Gate volumes are read-only in
readers, with mode 0700 roots owned by 65532. Only nuntius writes
`control-gate-pki`; the agent supplies the other writers in #98. No release
falls between gate integration and that agent integration.

The agent API receiver at `:8081` accepts **only** the control gate's two
control-private source addresses. Its first bytes must be one valid PROXY
v2 header containing the verified leaf DER in custom TLV 0xE0; there is no
headerless fallback. The receiver verifies the leaf against its current
agent anchor/list and checks the server row on every request. Source-address
trust depends on every control-private container lacking NET_RAW and
NET_ADMIN, enforced by Compose test 10; the agent adds neither capability.
Join and store backends receive plain application bytes without this header.

### The way in for refused mail

A filter sends a copy of each mail from outside that it refuses to control
(pklnx/nuntius#164, pklnx/nuntius#167):

```
rspamd → filter gate, filter-private:7402 → control gate, mesh:7402 → nuntius, control-private:8083
```

**On the filter** (`deploy/filter/rspamd/quarantine.lua`, `internal/gate/quarantine.go`):

- **The copy never changes the answer.** `scan.lua` sets the refusal first and then hands the
  mail over. The sender does not wait for control, and an error in `quarantine.lua`, also a file
  that is missing, leaves only a line in the log.
- **Which mail:** every one that is refused with `554` for a virus, for spam, or because it
  [must not go on to another server](#mail-that-goes-on-to-other-servers). Not mail with a login: the
  user sees the error. Not the test virus of the filter gate.
- **A waiting copy owns its bytes.** The mail has long gone when its request runs. With rspamd's
  own text of the mail another mail would be sent, or rspamd would end.
- **When control is away** it tries again after 5, 20 and 60 s, at most 240 s in all, and only
  after silence, a broken connection or `failed`. Then the log says that there is no copy, with
  the reason and the ID of the mail in the log, never an address or a subject. A mail that
  control has stored but could not answer comes twice; that does no harm.
- **Bounds:** 10 copies and 50 MiB together, two on their way at once; when one ends the
  next one starts. Above that there is no copy, and the log says so. A stop or a reload of
  rspamd loses the copies that wait.
- **The filter gate** connects to control's gate only: it checks the service anchor, its list, the
  purpose and the name `control.nuntius.internal`. A certificate of another gate at that address
  is refused. The port has four places of its own. A fault of `quarantine.pem`, or no certificate, closes
  only this port: mail goes on, and the gate stays healthy. A new certificate is used without a
  restart.

**On control:**

- **One route:** `POST /quarantine/v1/mails`. The body is one line of JSON (`Upload`,
  `internal/quarantine/intake.go`), at most 64 KiB, and then the mail as it came. It needs a
  `Content-Length`; compressed and chunked bodies are refused. Above 25 MiB the filter sends
  the line only.
- **The answer is one word:** `kept`, `too_large` or `full` with status 200, else
  `invalid_request`, `forbidden`, `not_found`, `method_not_allowed` or `failed`. No answer has a
  number, content or an error of the database. It comes after the whole request has been read, so
  whoever sends first and reads then gets it, also when the database is slow: storing ends 5 s
  before the upload's time. Without an answer (the connection ended: no place at the gate, or the
  mail itself came too slowly) the filter takes it as `failed`. Nobody can read through this port,
  because there is no code for it. Whatever the answer is, the refusal of the mail stays.
- **Who may send:** the control gate checks the certificate against the service anchor, its
  list and the purpose `filter`. `nuntius` takes connections from the gate's addresses only and
  checks the certificate again (`pki.CheckClient`), and that the server has joined, is not
  removed and has the role `filter`.
- **The client's address is required.** The filter gate's test virus has none, so no copy of it is
  kept.
- **Places:** four mails at once, 30 s each, on a database pool of their own. A fifth waits
  before it is accepted and costs `nuntius` nothing. The gate gives these connections eight places
  that do not count in its 128, so uploads, agents and joins never take each other's. One
  address without a certificate gets half of them. The gate ends a connection after 90 s: 10 s
  for the handshake, a wait for a place and the upload, at most 34 s each.
- **Distance:** the gates' small buffers bound the rate ([budget](#9-resource-budget)). At 2.2 MB/s,
  measured with a round trip of 10 ms, 25 MiB take 12 s. From about 25 ms the largest mails
  no longer fit into 30 s, and only the data about them are kept. At about 50 ms no copy of 25 MiB
  does.
- **Slow disk:** uploads of one filter do not wait for each other's commits: the check of the
  certificate takes no lock, and the place for a copy is committed without waiting for the disk.
  A crash can lose such a place, never a copy that was answered with `kept`. A disk that cannot
  store four mails of 25 MiB in 25 s, each byte twice because of PostgreSQL's log, loses copies,
  and the answer is `failed`. In tests 40 MB/s was enough; 20 MB/s was not, nor was a fast disk
  with 400 ms for each sync. The refusal of the mail stays.
- **Locked:** without the key-encryption key `nuntius` does not listen on 8083.

**Back out** a mail comes only when the operator releases it: an edge fetches it over the agent API
and gives it to its own Dovecot, to mailboxes here only
([Agent API](agent-api.md#released-mail), [Agent](agent.md#released-mail-pklnxnuntius167)).

`internal/gatehttp` has what this API and the agent API share: the gate's addresses, the
PROXY header, places, sizes and times. `scripts/quarantine-test.sh` tests the way with the real
gate and database.

### Revocation and lifetimes

From review 4, N14 to N16 and review 5, N20.

- Every bundle that carries an anchor carries that anchor's signed revocation
  list, also when it is empty. An anchor rotation delivers the new anchor and
  its list to every gate before any certificate of it is used (N15).
  Before its first material, a gate reports healthy but **waiting for
  material**, with no ingress listener. Static egress to control remains
  available for joining. It logs `waiting for material in <dir>: no
  generation file` at WARN on startup and hourly. This means unprovisioned,
  not ready to serve mail. A refused initial bundle or expired held list
  makes health red. A bundle with expired lists can load on restart, but
  only the join listener may listen: it needs a valid leaf and key, never
  a fresh list. A fresh generation restores the affected ingress.
- **Caller side** (#96 CD30, CD37): Go callers verify a gate's server
  certificate against the service anchor and the service list from the same
  bundle, under the listeners' rules. Without a valid list there is no
  connection, and the caller sees a tempfail. The Go callers are:
  - the agent, towards the control gate;
  - `nuntius-edge`, towards the groupware gate (0.5.0);
  - the gates' terminating egress (from 0.3.0).

  **The one exception** lets agents recover after a control outage longer
  than 7 days. An agent whose lists have expired fetches the current lists
  from control's join listener, which serves them without client
  authentication.
  - The lists authenticate themselves: an anchor the agent already holds
    signed them, and their number is not lower than the agent's. An equal
    number is accepted only with identical bytes.
  - The fetch sends no token or credential. It checks the pin and the name,
    and the leaf is then checked against the fetched list before the strict
    agent-API connection.
  - The join listener and this endpoint never depend on fresh lists.

  **The edge Dovecot does not check** in 0.2.0. This is an accepted risk
  (section 4).
- A gate whose list is older than its validity (7 days) **stops listening**.
  One day before that, `nuntius-edge` treats every store as not ready (it holds
  the store-client list of the same generation, so this needs no control
  plane) and answers lookups for it with an internal failure. Callers
  therefore see a refused connection or a lookup tempfail: IMAP
  `[UNAVAILABLE]`, LMTP `451`, mail deferred (a refused connection tempfails
  with 0 bounces, measured in the #18 review; a stopped gate is
  predicted to behave the same, 0.2.0). Never Dovecot's `NO [ALERT]` (N14).
- **Lifetimes:** certificates live 30 days and are renewed after 10; the list
  is reissued with every generation and at least daily, valid 7 days.
  Revocation takes one agent propagation (seconds, predicted) while control is
  up.
- **With control down** (N20): logins, IMAP and POP3 access, outbound
  submission and the delivery of new mail keep working for at least 5 days (7
  days validity, minus up to 1 day since the last reissue, minus the 1-day
  not-ready margin): the filter needs nothing from control for a mail. Deferred, not bounced,
  holds within queue lifetimes: the edge keeps mail 7 days
  (Postfix's default is 5 days, upstream), and mail refused with 4xx waits in
  the sender's queue under the sender's lifetime (property 3, section 13).
- **Rejected:** 24-hour certificates, because they bound a control outage to
  24 hours (N16); short certificates without a list, because revocation would
  be as slow as the lifetime.

### Rejected transport alternatives

- **Per-application client-certificate checks** (Dovecot
  `auth_ssl_require_client_cert`, Postfix `smtpd_tls_req_ccert`,
  Postgres TLS): measured holes (LMTP), a different failure mode per
  application (N14), and a new review round per application.
- **A WireGuard or other overlay between servers:** needs `NET_ADMIN` and
  host kernel setup, authenticates hosts rather than purposes, and protects
  nothing on a single server where every container shares the host.
- **A service mesh (Envoy, Linkerd, Istio):** Kubernetes-oriented, a new
  external image, and more configuration than four anchors need.
- **An off-the-shelf TLS proxy such as ghostunnel:** a new external image
  whose revocation and purpose checks would still need our own wrapping; the
  Go gate shares the image, the anchors and the tests.

### Listener test

**Test (0.2.0, generic):** the test reads every listening socket of every
container of every role from the running all-roles Compose project. From a
probe container on **every network any container joins** (private, egress,
`edge-public`, mesh) it tries each one:

- with no certificate, with each other anchor's valid certificate, and with a
  revoked certificate, it must not reach the application;
- with the right purpose certificate it reaches the application only through
  the gate;
- application ports are not reachable at all.

It also checks that the edge gate's filesystem holds no `edge-dovecot`, front
or agent key, and that a store is reachable from the edge Dovecot only
through the passthrough listener. **Counter-proofs:** attach the store's LMTP
to the inter-role network directly, or give a multi-homed store `listen = *`
and probe it from an egress peer (B8's probe), and the test fails. 0.5.0 adds
the groupware listeners to the same test.

In CI, `scripts/compose-test.sh` (tests 8 and 19) does this for one server with all
roles, and `scripts/two-stores-test.sh` (test 29) for two servers in one mesh, with the
second counter-proof in every run.

## 6. Shared state: Postgres and Valkey only

- **Postgres** on the control role holds all authoritative data. Only
  `nuntius` (control) and SOGo (own database and role) connect to it; edges,
  stores and filters never do.
- **Valkey** on the filter role holds what the filter remembers: learned words
  and doubtful mails ([below](#what-the-filter-remembers)), but no bans. It has
  no network; only rspamd has the volume with its socket.
- **Decision: Valkey, not Redis** (coordinator decision T2).
  **Rejected:** Redis, because it is no longer under a BSD licence since 7.4;
  Valkey is the BSD-licensed fork with the same protocol, which rspamd
  speaks. This licence fact is re-checked when #5 pins the image.

### Bans

- `nuntius-edge` sees every authentication result itself (it verifies,
  section 4), so it counts wrong logins per client address in its own memory,
  without log parsing. This answers #3 F6's open point: the
  `proxy_dest_auth_failed` log line is not used.
- **10 different wrong logins in 10 minutes ban an address for an hour** (an
  IPv6 /64; 30 after a good login), and a repeated one counts once
  ([Edge service](edge-service.md#bans), pklnx/nuntius#161).
- Enforcement is at one place in `nuntius-edge`, before the password check of
  IMAP, POP3 and SMTP, with a temporary error. **Rejected:** Dovecot's auth
  policy and a Postfix `check_client_access` map, because SMTP logins do not
  pass Dovecot and one place is enough. Port 25 has no bans.
- **Each edge bans alone, and the bans count everywhere.** The agents carry
  them between the edges through control
  ([Agent API](agent-api.md#bans)), which keeps them in the table `bans` and
  makes repeated ones longer (1, 4, 24 hours). They are no part of the desired
  state: a ban makes no new generation. Without control each edge goes on with
  what it knows. **Rejected:** counters in
  Valkey, because the edges would then need a new way to control for them.
- **Rejected: host firewall bans** (fail2ban, mailcow's netfilter
  container), because they need `NET_ADMIN` on the host network and log
  parsing. The fixed limits of `deploy/edge/egress.nft` need neither: the
  operator loads the file, and no container can change it.

### Loss of Valkey

- **Mail goes on without it** (pklnx/nuntius#165): a virus is still refused, and all other checks
  count. Only the learned words and the delay are missing, and the log has an error. If Valkey hangs, a
  mail takes up to 2 s longer, a doubtful one or one that teaches 4 s. `scripts/filter-test.sh`, part
  `learn`, stops it, pauses it and fills it.
- **Bans do not depend on Valkey or control.** M2 (6816994463) asked for bans
  that keep working per edge, with logins otherwise allowed, while Valkey is
  down: the counter in each edge's memory gives that always (pklnx/nuntius#161).
- **Control is not in the mail path.** Until 0.3.0 the plan was Valkey on the control role, because
  all filters should share sending limits. Those are counted elsewhere now (pklnx/nuntius#168), so
  Valkey stands beside the one program that uses it. The price: with several filters (1.1.0) each
  learns alone.

### What the filter remembers

`deploy/filter/rspamd/learn.lua` and rspamd's Bayes (pklnx/nuntius#165) keep this in `filter-valkey`.
There is no text in it that can be read.

| Entry | What | End |
|---|---|---|
| `RS_<number>` | A group of words: how often in spam, how often in normal mail | at most 100 days after it was learned first |
| `learned_ids*` | Hash of each learned mail, so that none counts twice | the same, for all at once |
| `RS`, `nuntius_learned_*` | How many mails were learned, in all and on each day | what is 99 days old is taken away |
| `nuntius_sent_<hash>` | How many mails of a mailbox were used for learning, up to 10 | a day |
| `nuntius_delay_<hash>` | A doubtful mail: sender, recipients, and `/24` or `/64` of the client; for a confirmed sender the word `confirmed` in its place, because a large provider has many servers | a day |

The two last hashes have a key that rspamd makes at each start and stores nowhere. So nobody who has the
data can test whether somebody wrote to somebody. After a restart a mail that waited waits once more, and
the count of a mailbox starts again.

- **The 100 days** count from the first time, and learning again does not move them. rspamd sets no end
  by itself. Its module `bayes_expiry` sets none for the words that say the most and for those that
  are in both kinds. So `learn.lua` gives each word 99 days right after it was learned, and never moves
  an end to later. Should that fail, a round through all words does it, 2,000 a minute, in the worker
  that `nuntius-teach` talks to; it takes less than a day. While the filter is off, nothing is deleted.
- **Only words of the subject and the text.** rspamd would also learn the shown name of the sender,
  names of files and pictures, some headers, domains of links, the time, and the text of attached
  files. `learn.lua` keeps only the groups whose words follow each other in the subject or in the text
  of the mail itself. That is plain text or HTML without a file name and with only multiparts around it, so
  nothing of an attached mail counts, in whatever form it comes. What an update of rspamd adds stays out
  too. The test compares what two mails leave in Valkey.
- **How much one mail teaches:** 1,000 groups of words, which is about 1,000 words. With more than
  about 10,000 a mail teaches nothing.
- **What the operator taught has room.** The mail of users teaches nothing while there are 1,000,000
  entries, and at least 1,500,000 fit. 50 mailboxes with 10 of the largest mails each are 500,000
  groups in a day, so also this ends there, and nothing goes to make room.
- **Who teaches.** `nuntius-teach` in the container, for the operator, over a socket that only rspamd's
  user may open. And mail with a login, as normal: checked as a whole, nothing found, to another
  server, and with a clear `From` line. At most 10 a day for each mailbox, and
  none while there are `2 × spam + 200` normal ones. What the operator taught as spam stays that,
  also when a user sends it.
- **Forwarded mail** (pklnx/nuntius#166) teaches nothing: from outside it has no login, and an alias that
  leads outside and a return address are at our own names, so also a user's mail to them does not count.
  The filter sees each mail once, on port 25: not in the second pass, no failure notice of ours, and no mail
  that `quarantine release` delivers. So a doubtful mail to such an alias waits once, too.
- **Rejected: mail with many points teaches spam.** Its sender chooses the words, and after 250 such
  mails normal mail with the same words was in Junk (review of the plan). With a block list as a
  witness it can come back; block lists do not teach yet.
- **Commands.** The only user may run what rspamd needs (`deploy/filter/valkey.acl`), not `CONFIG`,
  `EVAL`, `KEYS` or `FLUSHALL`. rspamd loads its scripts with `SCRIPT LOAD` and calls them by hash.
- **Full** is 160 MiB, about 1.7 million groups of words. Then those go first that end first.

### The rule of the filter

`deploy/filter/rspamd/scan.lua` decides about a mail (pklnx/nuntius#160). rspamd reads
only our `rspamd.conf`, not the image's, and loads nothing else. So it asks no map
server and no fuzzy storage, and [block lists](#block-lists) only if the operator has switched them on.
Without them it asks over DNS only for the domains of senders
and of DKIM signatures ([who sends a mail](#who-sends-a-mail)), the mail servers of the sender's
domain, the name of the client's address, and for an empty sender the name in `HELO`
([points](#points)). It asks nothing about mail with a login, nor about the gate's proof, which has
no client address. A name under `internal` in a mail from outside ends at `filter-unbound`, which
says that it does not exist and asks nobody. Four of rspamd's modules
are loaded: `spf`, `dmarc`, `maillist` and `phishing`. The first two ask the DNS, so `scan.lua` loads
them: without the rule they do not run.

- **A mail passes only if every check that it needs has finished.** ClamAV gets the
  whole mail, and then the parts singly, also after a clean answer. olefy gets the
  Office files. A virus is refused (`554`). No answer, an answer that the rule does not
  know, or an error in the rule means "try again later" (`451`). Without the file or
  with a syntax error rspamd does not start. An **empty** file accepts every mail;
  only [the proof from outside](#the-proof-of-the-filter) finds that.
- **Not everything can be read.** An encrypted file, one above a limit, a damaged one,
  or one that takes too long does not keep the mail back. It is delivered with the header
  `X-Nuntius-Scan: incomplete (<reason>)`, one of six fixed texts. A header of this name
  from outside is removed. Archives inside archives are checked only up to the limits of
  ClamAV, and it does not see everything in damaged or specially built files.
- **The longest wait.** A mail is answered after at most about 180 s: the last question
  starts within 60 s, and the longest question is olefy's, 120 s. rspamd's own 240 s are
  only the last resort. Usually it is far less: ClamAV stops after 25 s, olevba after 10 s.
- **One mail does not hold up the others.** The files of one mail are checked one after
  another, so it has one place in ClamAV and one in olefy at a time. rspamd's memory is
  another matter: see [large mails](#large-mails).
- **A taken-over rspamd** could let mail pass and ask the filter's resolver. The proof
  does not find that: it can answer the test virus as it should. It has no
  certificate, and no way to the stores, to control's data or to the edge's keys. Like
  everything on filter-private it reaches control's agent and join port through
  `filter-gate` (7400, 7401), and those want a certificate or a join token. Over 7402 it can
  hand in copies of refused mail, also false ones, but it can read none. The other
  containers there cannot: the gate takes copies only from rspamd's address.
- **Its log has names from mails**: the message ID, sender, recipients, login name, the
  sender's IP address and the name of a virus.

- **Two defaults of rspamd 4.3.3.** A worker that does not answer the main process is
  ended after about 4 minutes (`heartbeats_loss_max`). A mail that has hung a
  worker twice within an hour gets "try again later" for a day, with one try now and then
  (`hang_blacklist_strikes`). Both fit the rule: such a mail waits and never passes unchecked.

`scripts/filter-test.sh` shows all this with the real programs.

### Who sends a mail

`deploy/filter/rspamd/sender.lua` (pklnx/nuntius#163) is loaded by `scan.lua` and runs under its
guard. It only notes what it finds; `scan.lua` has the last word and sends one answer with the
changes of both. A login is what Postfix names (`{auth_authen}`), never an address: a client
address that looks like one of ours, such as that of the bridge, counts for nothing.

**With a login:**

| Check | If not |
|---|---|
| Exactly one `From` line with one plain address; its domain is the sender's. If the sender is empty: the login's domain or an alias domain of it | `554` |
| `filter.json` was read | `451` |
| The domain has a key: the mail does not have `To`, `Cc`, `Subject` or `Message-ID` twice | `554` |
| The domain has a key: the mail is signed, whatever its switch says | `451` |
| No key: the domain does not send | `451`, never without a signature |
| No key, and it does not send: every recipient is here, and no alias leads outside | `451` |

- **The `From` line is read by our own code**, not by rspamd's, which reads unusual addresses
  differently from version to version. What two programs could read in two ways is refused.
- **Two lines of `To`, `Cc`, `Subject` or `Message-ID`:** rspamd then breaks its own signature on
  purpose and still says that it signed. Nobody could verify it, so the mail is refused.
- **Edge and filter get the data at different times.** So a key is used although the switch is
  still off here, and an alias is compared in every spelling that the edge accepts (`+word`,
  alias domains, capitals). What is left: a filter whose data are from before the key itself lets
  a mail that is only for people here go on without a signature.

**Without a login** nothing is ever signed. The sender is *confirmed* if SPF passes for its
domain and rspamd reports no error in the record, or if a valid DKIM signature has that domain or
one above it (web servers often write as `www@web1.example.net`, signed for `example.net`; not the other
way round, and not a domain beside it), or if the client is a trusted sender of it (`filter.json`). A record that allows everybody confirms nothing. If the sender is not confirmed, the
mail gets the empty sender and the header `X-Nuntius-Sender`, so no notice goes to somebody who
never wrote it.

- **`451` only if our own resolver is away.** rspamd cannot tell this from a broken server of the
  sender. So after a temporary error the rule asks `filter-unbound` for the name servers of
  `arpa`, a zone on the root servers. With an answer the sender is not confirmed; without one the
  mail waits. After some time of work the answer comes from Unbound's cache, which is fine: the
  question finds a resolver that is off or never had a way out.
- **`filter.json`** has the private keys. rspamd reads it again by itself within some seconds. A
  file that cannot be used changes nothing. If the worker that checks the mails dies, rspamd starts
  another one, which would have the file from the start of rspamd. So each worker reads the file
  itself before its first mail; if it cannot use it, all mail but a virus waits. The agent removes it when `COMPOSE_PROFILES` of the
  server has no filter any more.
- **For later rules** `sender.lua` keeps what it found in the task (`nuntius_sender`): the
  login, whether the sender is confirmed and whether a DNS error is the cause if not, every domain that
  SPF or DKIM has shown, and the domains for which the client is a trusted sender.

### Points

`deploy/filter/rspamd/spam.lua` (pklnx/nuntius#165) finds signs of spam, and `points.lua` beside it
says how many points each has. `scan.lua` asks it last, after ClamAV and olefy, so there is still one
answer with all changes. Mail with a login gets no points.

| Points | What happens |
|---|---|
| 15 or more | `554 5.7.1 this mail looks like spam` |
| 6 or more | Delivered with `X-Nuntius-Junk: yes`; the store puts it into the folder Junk |
| 4 or 5 | `451 4.7.1 please try again in 5 minutes` at the first try, delivered from 5 minutes later on |
| fewer | Delivered |

- **Each kind has a most:** the sender 6, the form 3, the content 5. Signs of one kind often come
  together, and an ordinary small server has several of them. Together they are 14, so without
  learned words or a block list no mail is refused by its points alone.
- **Block lists** give at most 8 points: 5 for a listed address, 5 for a listed domain, 2 for a
  dial-up address and 2 for the misused domain of somebody else. So a listed address or domain
  alone puts a mail off, both together put it into Junk, and a refusal needs other signs too ([block lists](#block-lists)).
- **Learned words** give from -3 to 7 points, as sure as Bayes is, once 200 mails of each kind were
  learned. The points for the sender always stay: everybody can write normal words
  ([what the filter remembers](#what-the-filter-remembers)).
- **The delay:** a program that only sends spam usually does not try again.
- **Always Junk, whatever the points:** one of our addresses without a proof, a program file, and a
  guess of ClamAV (`Heuristics.*`; not its marks for encrypted files, limits, macros and phishing).
- **Our addresses** are those of every domain and alias domain, of the mail name, and of the domain
  above it if somebody can own that. The rule looks at the sender and at every address in every
  `From` line. The strict reader of `sender.lua` takes a line that has only one meaning; there a name in
  quotes, in a comment or encoded does not count, because much ordinary mail has an address in it. In
  any other line every name behind an `@` counts, also in names: rather too many than too few. There an
  `@` must be plain: a name of letters, digits, dots and hyphens behind it, and a plain end. If one is not, the
  line counts as ours without a proof, and so does a line of more than 4,096 bytes, or more than
  1 MiB of header lines. The proof is SPF or
  DKIM of the same domain under any of its names, or a trusted sender.
- **What the sender's domain asks for:** if DMARC fails, `reject` gives 6 points, so the mail goes
  into Junk, and `quarantine` 3. Through a mailing list it is 4 and 2, because lists change mails: a
  link as in a newsletter still fits below 6. rspamd checks DMARC only for exactly one address in
  `From`. With several, or if programs can read another domain than rspamd did, SPF or DKIM must confirm
  the domain of each, or the mail gets 6 points.
- **A trusted sender** also takes away the points for sender and form. Those for the content stay.
- **A sender's broken DNS is no proof.** Only if our own resolver is away the mail waits, as
  [above](#who-sends-a-mail). A missing answer about the client's name or the mail servers gives no points.
- **Before `filter.json` was read** nobody knows our domains, so this rule cannot apply; mail from
  outside still arrives.
- **`points.lua` that is missing, broken or not complete** keeps rspamd from starting. An error in
  a check delays the mail.
- **The headers `X-Nuntius-Junk` and `X-Nuntius-Reason` from outside are removed.**
- **Time:** rspamd checks all mails in one process. So the patterns of the rule need a time that grows
  only with the length of the text. `spam.py slow` sends mails with long names and lines and
  compares them with plain mails of the same size.
- **The table is ours**, not rspamd's list of scores: that one is made for all its modules together,
  and some of them ask servers of others.
- **Ordinary mails as a test:** `scripts/testdata/filter/ordinary.py` has mails of programs, devices, shops
  and lists with the points that each gets. None may reach Junk. Who changes a number sees there what it does.

### Block lists

`deploy/filter/rspamd/lists.lua` (pklnx/nuntius#165) asks the lists that stand in `FILTER_BLOCKLISTS`.
Without a name there it registers no check, so nobody can be asked.

| List | Zones | Asked about |
|---|---|---|
| `spamhaus` | `zen.spamhaus.org` | the client's address |
| | `dbl.spamhaus.org` | the domains of links and of good DKIM signatures |
| `surbl` | `multi.surbl.org` | the domains of links |
| `mailspike` | `rep.mailspike.net` | the client's address |

- **Zones and answers** are those of the configuration that rspamd 4.3.3 brings. For `spamhaus` and `surbl`
  they were compared with the providers' pages on 2026-12-31; Mailspike has no such page any more. The
  tests ask no list: they play them.
- **No points for** `surbl`'s lists of disposable mail (4) and click trackers (32), which newsletters use
  too, and for `127.0.1.255` of `dbl.spamhaus.org`, which means a wrong question.
- **Only what somebody can register** is asked about: `example.com` for a link to `www.example.com`. Not:
  our own domains and those beside the mail server's name, addresses in links, names without a public
  ending or that DNS does not allow, private client addresses, trusted senders' addresses, mail with a login, and the gate's proof.
- **Only links that a reader can follow:** in the text what begins with `http://`, `https://` or `www.`,
  and in HTML such targets of `a` and `area`. rspamd finds more, which says something about the text: words
  that end like a domain (`readme.md`), names in the subject, and targets inside another link.
- **A list that fails decides nothing about a mail.** An error in this file while a mail is
  checked costs the points and nothing else. Of each zone one name is asked first, and the others only after an
  answer. So a silent zone costs a mail one wait, 5 s, and all zones wait at the same time. After two
  questions in a row without an answer nobody asks the zone for 60 s, after a refusal for an hour.
  A list counts as silent when an hour lies between the first and the last question without an answer.
- **What counts as a refusal:** `127.255.255.x`, and for `surbl` the answer `127.0.0.1`. Any other
  address outside `127.0.x.y` counts as nothing: a resolver on the way can have made it up.
- **`filter-unbound` lets these answers through.** They are addresses such as `127.0.0.2`, which
  `private-address` takes out of every other answer. The four zones stand in its configuration as
  `private-domain` whether a list is on or not; `scripts/resolver-test.sh` compares them with `lists.lua`.
- **Rejected: rspamd's module `rbl`.** It has no pause for a list that is away, says nothing that
  `nuntius status` could show, and asks more names than ours.

### Mail that goes on to other servers

A forwarded mail leaves with a return address of our mail name ([edge service](edge-service.md)). The next
server sees SPF pass for us, and Junk is only here. So `spam.lua` is stricter with mail without a login
that has a recipient outside (pklnx/nuntius#166). That is an alias with a target outside, in every spelling that
the edge takes, or an address `SRS0=…`, at any domain and also without `filter.json`: nobody here can have
that name. A mail with no recipient that rspamd can read counts too.

`554 5.7.1 not forwarded to another server: <reason>`, the first that fits:

| Reason | When |
|---|---|
| `it was already forwarded once` | A line `X-Nuntius-Forwarded` has our mail name; the edge writes it when it forwards. This goes first: a mail that comes back has our own return address as its sender, and the next reason would hide the cause |
| `possible virus`, `program file attached`, `own address not confirmed`, `looks like spam` | A local mailbox would get it in Junk |
| `own address not confirmed` | Also for each name under the registrable domain of the mail name, such as `shop.example.org` with `mail.example.org`. Under DMARC our SPF would prove it to the next server. The proof is SPF or DKIM of exactly that name. A local mailbox gets such a mail as before |
| `neither SPF nor DKIM confirms the sender` | The sender is not empty and not confirmed ([above](#who-sends-a-mail)) |

- **`451`** if an address or a sender is not confirmed only because a DNS record gets an error or
  no answer: a second try can succeed. Also without `filter.json` or without a mail name in it,
  because then nobody knows which addresses are ours. A virus is refused in every case.
- **One mail has one answer**, also if other recipients are here.
- **The header `X-Nuntius-Stay`** has the same reason on every mail that is let through and must not
  leave, whoever it is for. The edge can know an alias earlier than the filter, and its second pass
  refuses a mail with this header. A header of this name from outside is removed.
- **A notice to a return address has no second pass**, so the filter is the only lock there.
- **The copy** in the quarantine has the reason `spam` for `looks like spam` and `rule` for all others.
- **Ordinary mails** (`ordinary.py`) also go to such an alias in the test, each with the answer that it
  must get: 27 of 34 may go on, and nothing confirms the sender of the other 7.
- **`recipient-spellings.json`** is read by the test of the edge and by that of the filter.

### Fresh virus signatures

`filter-freshclam` fetches the signatures and `filter-clamd` loads them (pklnx/nuntius#165).
clamd reads every mail and has no way out; freshclam has one and never sees a mail. Between
them is only the volume `clamav-signatures`, which clamd's container cannot write. freshclam
needs only DNS and the way out, so it shares its internal network `filter-freshclam`
(network 11) with `filter-unbound` alone and reaches no port of clamd, rspamd, olefy or the gate.

- **12 checks a day, never more.** `deploy/filter/clamav/nuntius-freshclam` runs freshclam once
  for each check. The time of the next one stands in the volume and is set *before* the server
  is asked. So a failed check, a crash loop or a full disk brings no question before its time.
  If the server refuses this address (403), the next check is a day later. freshclam as a
  daemon was rejected: it checks at every start, and it ends after a refusal. One real update
  (2026-12-30) over 30 versions of `daily.cvd` took 5 s and 239 KB.
- **freshclam does not load the files to test them** (`TestDatabases no`): that needs as much
  memory as clamd itself. It checks ClamAV's own signature on each file. clamd is the test:
  if a set does not load, clamd keeps what it has.
- **The last set that loaded is kept** in `clamav-kept` by
  `deploy/filter/clamav/nuntius-clamd`. The new copy is made beside the old one, written to the
  disk and compared, and a link moves to it in one step. A stop at any point, or a full disk,
  leaves one whole copy. A start tries the fetched set, then the copy, then the image's.
- **A reload does not stop mail.** clamd loads the new set beside the old one, which needs
  most of its memory for some seconds. If costly mails come at the same time and the limit is
  reached, clamd starts again by itself with the new set. Mail waits for these seconds, and
  none passes unchecked. `ConcurrentDatabaseReload` stays `yes`: with `no` all mail stands still
  at each update, and after a set that does not load clamd has no signatures at all.
- **Parts of mails do not stay.** clamd unpacks mails into a folder of its own. If it was killed
  during a check, the start script empties that folder before clamd starts again.
- **Each wait for clamd ends.** If it says nothing about a reload for 10 minutes, the script logs
  that, keeps no copy of that set, and goes on with the next one. If it does not answer 10 minutes
  after a start (measured: about 12 s), the script ends it and tries the copy, then the image's
  signatures. Only for those it waits without an end: nothing comes after them. Each question to clamd
  ends after 5 s, also if clamd takes no connection. Only ordinary files count as signatures.
- **Known limit:** clamd trusts what stands in freshclam's volume. Whoever controls that
  volume decides what clamd finds.
- **Known and accepted:** a set that loads and makes clamd crash later. Then mail waits, and the
  [operator goes back](../operations/mail.md#the-virus-signatures) to the image's signatures.

`scripts/signatures-test.sh` shows this with the real programs and a test server in place of
ClamAV's, without the internet.

### The proof of the filter

The filter gate lets mail in only while rspamd refuses a test virus (pklnx/nuntius#160).
`filter-gate` sends rspamd a mail with the EICAR test file, over the way that every
mail takes. The listener for mail is open only after the right answer, which is the
rule's own text.

- **How often:** every 30 s while the port is open, every 5 s while it is closed. So a
  rule that breaks while rspamd runs on can let mail pass for about 30 s, and the time
  of the test virus itself.
- **An answer that is not the right one closes the port at once**, with all its
  connections: also a refused connection, another refusal, or a connection that ends
  without an answer.
- **"Try again later" (`451`), silence, or 120 s without an answer** close it only when
  this happens three times in a row. A filter that is busy or loads new signatures does
  this for a time, and lets no virus pass by it.
- **With the port closed mail waits** at its sender (`451`); nothing passes unchecked. The gate's
  health check is red and says why.

### The way to the filter

Postfix speaks the milter protocol, which has no TLS, to the edge gate on edge-private,
port 7332. The gate sends it over mTLS to a filter gate, mesh port 7332, with the
edge's client certificate of purpose `edge`, and checks the filter gate's certificate
and the service list as every caller does (section 5a).

- **`egress.json`, version 2,** has the part `filter`: up to eight filter gates (name
  and address), and the client certificate with its key, the service anchor and its
  list. So the edge gate's volume has a private key from then on. Version 1 stays valid.
- **A fault in this part closes only the filter listener.** Logins, delivery and the way
  to control go on, also after a restart, and the edge gate stays healthy. Its health
  answer and `mail` in its status say what is wrong.
- **A new list ends open connections** to a filter gate that it revokes, at once.
- **Several filter gates:** the first that answers takes the connection. One that did
  not answer comes last for 30 s. If none answers within 20 s, the mail waits.
- **Places of their own:** 72 connections, two more than Postfix has places for mail (40
  on port 25, 15 on each login port). They do not count in the 512 of the edge gate, so
  logins and mail do not take each other's. The filter gate gives one edge 80 of its 128:
  it sees the end of a connection a moment later than the edge gate.

### Large mails

One mail of 100 MiB needs up to 977 MiB in rspamd (HTML with very many links; an ordinary
large mail needs far less), and rspamd has no limit for all mails together. So
`filter-gate` follows the milter packets, counts the headers and the body of a mail, and
holds it back before rspamd has it. Recipients and other steps count nothing, so nobody
takes a place without a mail:

- above 8 MiB **one at a time**, above 1 MiB **two at a time**, smaller ones freely. A mail keeps its
  place until rspamd has answered or the mail is given up, at most 600 s: 240 s for
  rspamd (`task_timeout`) and 360 s to send 100 MiB, which is 2.4 Mbit/s between two
  servers. Then the connection ends.
- A mail waits for its place at most 240 s, because Postfix gives up after 300 s. Then
  its sender tries again.
- What is not the milter protocol, or a packet above 256 KiB, ends the connection, and
  the mail waits. Postfix's largest packet has 64 KiB.
- **rspamd gets 1792 MiB** ([budget](#9-resource-budget)). It keeps 250 to 340 MiB after such a mail, so with 1024 MiB a
  series of nine reached the limit. Measured on arm64, always one large mail at a time: a series
  alone needs up to 1095 MiB and then grows no more; with six mails of 7.9 MiB and twenty
  of 0.9 MiB beside it all the time, 1495 MiB without the two places, and with them 1346
  MiB through both gates.
  **Rejected:** a restart after a number of mails (rspamd has no such setting, and each
  one ends the mails under way); a smaller largest mail (it takes something from users).

### Traffic between roles

- **No plaintext mail between servers.** The milter protocol has no TLS, so
  Postfix speaks it only to the edge gate, which brings it to
  the filter's gate over mTLS. Every hop between roles goes through a gate (section
  5a), also on one server; inside a role's private network traffic is
  plaintext.
- **Internal submission relay rule** (security property 1): store Sieve
  redirects and vacation replies, and control's notifications, reach the
  edge's internal submission only through the edge's gate with a
  service-anchor certificate of purpose `store` or `control` (section 5a).
  **Never `mynetworks` over Docker subnets.** **Test (0.4.0, which builds
  internal submission; #93):** part of section 5a's listener test.

- **The mark for the folder `Junk`** (pklnx/nuntius#162): the header line
  `X-Nuntius-Junk: yes`. Postfix's `cleanup` on the edge removes every line of that
  name from a mail that comes in, on ports 25, 465 and 587
  (`deploy/edge/postfix/master.cf`); what a milter adds is not touched. So the mark
  that reaches the store comes from the filter alone. The store's fixed Sieve script
  (`images/dovecot/junk.sieve`) reads nothing else. Scripts of users do not run, not
  even one that lies in a mailbox's home.

## 7. Docker

- **One Compose project per server**, from **one Compose file with a profile
  per role** (`COMPOSE_PROFILES=control,edge,acme,store,filter,groupware` on
  a single server; coordinator decision T3; `acme` belongs to the edge role
  and is left out where certificates are only imported). **Rejected:** a Compose file
  generated per server, because one static file is reviewable, testable in CI
  (#5's "all roles on one server" template is the all-profiles case) and
  identical across deployments. Same images, pinned by digest, for every
  deployment; no Swarm or Kubernetes.
- **Fixed addresses:** every network has a fixed IPv4 and IPv6 subnet; every
  container has a fixed `ipv4_address` and `ipv6_address` on each network it
  joins, because R-BIND-PRIVATE binds to fixed addresses. Prototype precedent:
  [`prototypes/dovecot-proxy/compose.yml:29-31`](../../prototypes/dovecot-proxy/compose.yml). Public ports
  bind to the operator's edge addresses (`EDGE_IPV4`, `EDGE_IPV6`; an empty `EDGE_IPV6` means no
  IPv6, a missing one is refused). Every service on `edge-public` names both, so that `up` makes it again after a change.
- **Real client IP:** `edge-public` has `enable_ipv6: true`, so IPv6 clients
  are DNATed instead of going through Docker's userland proxy, which would
  hide their address (upstream). **Rejected:** `network_mode: host` for the
  edge (no isolation, no fixed addresses).
- **Outbound source address:** mail must leave from the edge address that
  matches PTR and SPF. The bridge's SNAT addresses are set with Docker's options
  `com.docker.network.host_ipv4` and `host_ipv6` (`scripts/sending-test.sh` sees both from
  outside).
- **Docker Engine 28 or later** (gateway mode `isolated` on the internal
  networks, #61). Every internal network sets
  `com.docker.network.bridge.gateway_mode_ipv4/ipv6: isolated`, so its
  bridge has no address on the host: host processes cannot reach the
  services without authentication (memcached, olefy, clamd, rspamd), and
  containers cannot reach host services through the bridge. By Engine
  version (measured in the reviews of PR #65):
  - **28 and later** isolate.
  - **27.x** refuses to create the networks (`unknown gateway mode
    isolated`, measured on 27.5.1): the template does not start, so it
    fails closed.
  - **26.x and older** create the networks and ignore the option
    silently (measured on 26.1.4): `docker network inspect` even shows
    `isolated`, but the bridge keeps its host address and the host
    reaches memcached. That fails open. Treat any Engine below 28 as
    unsupported.

  The check, with the default subnets (`NUNTIUS_SUBNET4`/`NUNTIUS_SUBNET6`).
  The version line works at any time. The other two are meaningful only
  while the template is running (its networks exist): before the first
  start and after `docker compose down` the last line prints nothing on
  any Engine, which is no all-clear.

  ```sh
  docker version --format '{{.Server.Version}}'    # 28.0.0 or later
  docker network inspect -f '{{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv6"}}' nuntius_filter-private    # isolated isolated
  ip -o addr show | grep -E ' (172\.29\.([1245678]|11)\.|fd7c:3b9e:5a21:([1245678]|11)::)'    # nothing
  ```

  The last line matches only the internal subnets: networks 1, 2, 4, 5, 6,
  7, 8 and 11 of `docker-compose.yml` (`<prefix>.<n>.0/24`,
  `<prefix>:<n>::/64`). **edge-public (network 3, `172.29.3.0/24`,
  `fd7c:3b9e:5a21:3::/64`), control-egress (network 9) and filter-egress
  (network 10) are the exceptions:** they are not internal and keep the gateway
  mode `nat`, because outbound mail, the published ports and `edge-unbound`'s
  questions go through the gateway of the first, control's requests to the ACME
  issuer through the second's, and `filter-unbound`'s questions and
  `filter-freshclam`'s fetches through the third's. So the host holds `172.29.3.1`, `172.29.9.1`, `172.29.10.1` and their
  IPv6 counterparts on every Engine, and the pattern leaves networks 3, 9 and 10
  out. With other subnets, or after a change to the networks, take the
  internal subnets from the template (`--profile '*'` reads every
  network, also without `.env` or `COMPOSE_PROFILES`):
  `docker compose --profile '*' config --format json | jq -r '.networks[] | select(.internal) | .ipam.config[].subnet'`.

  On a correct install the last line prints nothing. On Engine 26 or
  older it prints the internal bridges' gateway addresses (for example
  `172.29.6.1/24` and `fd7c:3b9e:5a21:6::1/64`), so it is the line that
  decides: such an Engine passes the second line. Neither Compose nor the
  template can check the Engine version at run time, and `./nuntius` starts only
  `postgres` and `nuntius`, never the template, so there is no run-time
  refusal. The `template` job of `compose.yml` checks all three conditions (test 9; its
  host-address check covers the internal networks and skips
  edge-public, control-egress and filter-egress). Test 9 also runs the subnet line above, read from this
  section, with no active profile, and compares its output with the
  subnets it checks. That line is CI input: test 9 accepts only its exact
  form, with a jq filter of letters, digits, spaces and `. [ ] | ( ) _ -`
  that calls no jq function but `select`, and fails on any other line
  without running it.
- **Logs:** containers log to stdout. The `journald` log driver is required,
  with the host's journald retention at 30 days, which the operator sets
  (logs are kept at most 30 days, #2 scope; coordinator decision T7).
  **Rejected:** Docker's `local` driver, which rotates by size, not by age.

## 8. Dovecot 2.4 constraints

From #3 and #4.

- `dovecot_config_version` must be the **first setting** of `dovecot.conf`,
  so it cannot live in a shared `!include` (#3 F8, measured). Each
  role's `dovecot.conf` is a complete file.
- `listen` names the container's private addresses explicitly
  (R-BIND-PRIVATE); #3 needed `listen = *` only because the default also
  binds `[::]` on a host without IPv6 (#3 F8, measured).
- **Stores use `mailbox_list_layout = maildir++`** with
  `mailbox_list_storage_escape_char = "\\"` and no
  `mailbox_list_visible_escape_char` (#4 F1 and F4, measured;
  [`prototypes/mail-crypt/conf24/dovecot.conf:33-36`](../../prototypes/mail-crypt/conf24/dovecot.conf)). The
  image's built-in default is `index` with `mailbox_list_utf8 = yes`
  (#4 coordinator decisions). **Decision: maildir++ for every
  mailbox, new ones too** (coordinator decision T8). **Rejected:**
  `index` for new mailboxes, because moves (1.1.0), backups (0.6.0) and the
  import would then handle two layouts.
- **`VOLUME /srv/vmail` pitfall:** the 2.4.5 image declares it (#3
  F8, measured), so a bind mount below `/srv` is hidden by an anonymous
  volume and mail written there is lost (#4 coordinator decisions).
  The store mounts its mail volume exactly at the path Dovecot writes to, or
  #5's image drops the `VOLUME`; #5's Compose test asserts the mail lands in
  the named volume.
- **`dovecot_storage_version` is always set explicitly:** 2.4.0 during the
  migration window, raised afterwards (#4 coordinator decision T6);
  from 2.4.5 it switches the thread index format (same comment). A rollback
  after raising it is untested (#4 F3). When and how it is raised is a
  step of the migration runbook (#13), not decided here.
- **Decision: mail_crypt with one global key pair per deployment**
  (#4 F1). **Rejected:** one key pair per store, because a move (1.1.0)
  would then have to re-encrypt instead of copying files. **Rejected:**
  per-user keys, because migrated mail uses the global pair (#4) and
  server-side Sieve and LMTP would need user secrets.
- **Key loss** (#93; #96 CD8, CD25–CD28): the global
  mail_crypt private key is sealed under the KEK (section 5). Losing the KEK
  file without an export loses **all encrypted mail on every store**, which
  is all mail (M5; migrated mail is encrypted too), and every certificate. A
  database dump does not contain the KEK.
  - **`nuntius secrets export`** writes the KEK, the deployment id and
    every sealed secret as one PEM block on stdout.
    - It is encrypted under an operator passphrase read from stdin (Argon2id
      m=64 MiB, t=3, p=4; AES-256-GCM).
    - The passphrase is never read from an argument, the environment or a
      terminal.
    - Usage: `./nuntius secrets export < <passphrase-file> > <export-file>`.
  - **`nuntius secrets restore`**
    (`cat <passphrase-file> <export-file> | ./nuntius secrets restore`) writes
    only the KEK file.
    - It does so only when the file is missing, the database's keyring has
      the export's KEK id, and one sealed row opens under it.
    - It never replaces a KEK and never writes database rows.
    - Recovery after losing the database as well is part of 0.6.0's restore.
  - **`serve` never generates over existing secrets.** A missing or wrong KEK
    leaves it locked: `/healthz` answers 503 and secret handlers refuse. A
    new key would hide the loss and leave old mail unreadable.
  - **The warning.** At first start, `serve` logs at WARN:

    > control secrets created: the key-encryption key is
    > `/var/lib/nuntius/kek/kek` on the volume `nuntius-kek`. Losing it loses
    > all mail (the mail_crypt key is sealed under it) and every certificate.
    > It is not in a database dump. Run `./nuntius secrets export` now and keep
    > the export and its passphrase apart from this server.

    Until the first export, every start of `serve` repeats it, and every
    `secrets` and `server` command prints it to stderr.
- **mail_crypt covers the message files, not the indexes** (measured,
  pklnx/nuntius#118): `dovecot.index.cache` in the volume `store-index` holds
  header fields of stored mail, such as `From` and `Subject`, in plain text.
  **Decision (maintainer, 2026-12-24): it stays so**, because folder views need
  them fast. The operator docs say it and advise to encrypt the server's disk
  ([Stored mail](../operations/mail.md)).
- **The text of a mail stays out of the index:** `mail_never_cache_fields =
  imap.envelope body.snippet`. By default Dovecot keeps the start of a mail's
  text, about 200 characters, in `dovecot.index.cache` once a client asked for
  `PREVIEW` (measured, pklnx/nuntius#5). `imap.envelope` is the default of the
  setting; the header fields are still cached one by one. Every preview is now
  made from the mail: about 1.0 to 1.5 s for 1,000 mails (once 4 s on a busy
  machine) and about 0.1 s for 50, against 0.01 s for 1,000 from the cache.
  Lists without a preview are as fast as before. Names of attachments stay in
  the index, with the structure of the mail. Previews in an older index do not
  reliably go away by themselves; the operator docs have the command.
  `compose-test.sh`, test 25, searches the store's files.
- **A large mail is in plain text for a moment** (measured, plan review of
  pklnx/nuntius#5): during a delivery the store writes it to a file without a
  name in the container's `/tmp`, which is on the host's disk. Such files also
  appear while a large mail is read (measured; their content was not looked at).
- **No core files:** every service has `ulimits: core: 0`. A crashed Dovecot
  wrote its memory with the text of a mail into `store-mail` (measured, review
  of pklnx/nuntius#123); Docker's default is often "unlimited".
- **A copy of the private mail key** is in `/run/dovecot/dovecot.conf.binary`
  (0600) in the container's own layer, until the container is made again.
- **Another or a missing mail key loses nothing** (measured,
  pklnx/nuntius#5): without a key a delivery gets 451 and nothing is written;
  with a key file that is missing Dovecot does not start; with another key the
  old mail cannot be read, no file changes, and the old key opens it again.
  Mail that arrived meanwhile needs the other key, so both must be kept.
  Mail that was stored in plain text or compressed stays readable.
  `compose-test.sh`, test 25, checks the last two.
- **Indexes are rebuildable** (#4 F2, measured): `mail_index_path` is
  on a separate volume that moves and backups may skip.
- **Integrity is never inferred from Dovecot read errors** (#13
  integrity, measured: a flipped bit in an lz4 and crypt file came
  back with no error). Moves, restores and the import verify by comparing
  content hashes (IMAP `BODY[]` sha256) with the source, as #4's prototype
  did.

### Write method for new mail

**Decision (M5, 6816994463): crypt only for new mail.** Only new
mail is affected.

Reading compressed mail stays enabled, because migrated mailcow mail is
crypt plus lz4, gz or zstd (#4 F5, measured). The configuration for
this decision is `mail_plugins { mail_compress = yes; mail_crypt = yes }`
**without** `mail_compress_write_method`: new mail is written encrypted and
uncompressed, and compressed mail is still read. Measured in review 2,
probe 4: a 171 089 B test message was stored as 171 360 B (1 242 B with lz4);
both were read from one mailbox; a flipped bit gave `MAC error`.

| Option | Integrity on read (measured on 2.4.5, #13 integrity) | Storage (measured, #4's hash table, 2.3 writer, test messages) |
|---|---|---|
| crypt + lz4 (mailcow's default) | a bit flipped mid-file came back with one bit changed and **no error**; a flipped last byte came back unchanged | text message 2106 B → 735 B on disk |
| **crypt only** | a bit flipped mid-file **failed the FETCH** with `MAC error: data authentication failed` | 1942 B → 2165 B on disk (another message than the lz4 row; attachments barely compress: 420928 B → 417350 B) |
| crypt + zstd | not measured | similar to lz4 (2147 B → 601 B) |

- **Why crypt only:** every read then detects corruption or tampering at
  rest, and new mail needs no scrub job. Cost: text-heavy mail takes roughly
  three times the disk (predicted from the test messages above);
  attachment-heavy mail about the same.
- **Rejected: crypt + lz4**, because corruption is detected only by the hash
  checks below, never by reading.
- **Rejected: crypt + zstd** until measured: its read-time detection is
  unknown.
- **Migrated mail stays lz4**, so its integrity is checked
  by hashes: the import compares IMAP `BODY[]` sha256 with mailcow's source
  per message (#13) and keeps the per-message hashes in the import report;
  moves (1.1.0) and restores (0.6.0) compare against the source in the same
  way. A periodic scrub of migrated mail against the import hashes is a 0.6.0
  option, not decided here.

## 9. Resource budget

Memory limits per container (`mem_limit`). This is the budget later plans
state their cost against (`CLAUDE.md`, "Rules").

`scripts/target-load-test.sh` puts the load of 50 active mailboxes on an installation with
all roles, from a second machine, and prints what each container needs. It judges only on a
server with 12 GiB and 2 vCPU, so it does not run in CI (pklnx/nuntius#168).

**"Real run" in this table** is that test on 1 January 2027: a rented server with 2 vCPU (AMD
EPYC 9454P, amd64), 11.7 GiB and no swap, with the code of 0.3.0 before its release. The first
value is at rest, the second the highest in 20 minutes of load, looked at every 2 seconds.
Both are what the kernel cannot take back, without the page cache. Of 1,152 mails
each arrived once, but for the test viruses, which were refused. Nothing was ended for memory, and more than 7.5 GiB stayed available. Nobody used the
groupware in it, and no mail went to other servers.

| Role | Container | Basis | Limit |
|---|---|---|---:|
| control | nuntius | real run: 13 and 21 MiB. The CLI runs in the same cgroup, with one Argon2id (64 MiB array, about 75 MiB) at a time under the hash lock. The peak with `serve` is about 90 MiB, and about 154 MiB if a release lags (predicted; #95's test 7b measures `memory.peak`; CD-C4 of #95 and #96). | 256 MiB |
| control | postgres | real run: 47 and 48 MiB; upstream default `shared_buffers` 128 MB | 384 MiB |
| edge | postfix | real run: 9 and 53 MiB; up to about 208 MiB with TLS on all 70 connections and 15 deliveries, 10 of them to other servers (pklnx/nuntius#163) | 320 MiB |
| edge | dovecot proxy | real run: 18 and 68 MiB with 200 IMAP connections; 175 MiB with 1024 silent TLS connections on 993 and 995 (pklnx/nuntius#5); the limit with the login limits of section 5 (maintainer, 2026-12-06) | 384 MiB |
| edge | nuntius-edge | real run: 10 and 139 MiB, the second while 200 connections logged in. It holds the replica of all mailboxes, plus one 64 MiB Argon2id array for each concurrent verification (m=64 MiB, #93). #99 bounds the concurrent verifications so that they fit, and measures the peak; pklnx/nuntius#112 frees each array before its worker takes the next login ([Edge service](edge-service.md), "Throughput tuning"). | 384 MiB |
| edge | edge-front | measured without the socket buffers, arm64 (pklnx/nuntius#220): 17 MiB with all 64 connections that are passed on full in both directions and 64 more that stop near the end of a first message of 60 KiB; 9 MiB if those say nothing; 7 MiB at rest (`docker stats`). The buffers come on top, see the table of the gates below | 48 MiB |
| store | dovecot | real run: 6 and 513 MiB with 200 IMAP connections; on arm64 200 IMAP sessions hold 391 MiB after the login and up to 653 MiB under load (pklnx/nuntius#5, "The store limit scales with sessions" below) | 1 GiB for 200 IMAP, 20 POP3 and 20 LMTP sessions |
| filter | rspamd | real run: 88 and 1132 MiB, the second with three mails of 99 MiB and others beside them. The test that needs the most is `scripts/filter-test.sh gates`. One mail of 100 MiB, HTML with very many links, needs 875 to 977 MiB in CI; not all of it is given back, and a series of such mails reached 1024 MiB (pklnx/nuntius#160). A series with other large mails beside it: 1313 to 1414 MiB in CI. With two copies of 24.9 MiB always waiting for control 1401 to 1500 MiB in five runs on arm64, without them 1295 and 1323 MiB there (pklnx/nuntius#167). With Bayes 1455 (400 mails learned) to 1490 MiB in three runs on arm64 (pklnx/nuntius#165), with the block lists on 1429 to 1534 MiB in CI (pklnx/nuntius#203, 18 values) and 1528 MiB in one run on arm64 (pklnx/nuntius#168). If an operator teaches it a mail with 600 parts 100 times during the largest mails: up to 1648 MiB. `scripts/filter-test.sh gates` fails above 90 % of the limit, so that the next growth shows in the pull request that brings it | 1792 MiB |
| filter | clamd + freshclam | real run: clamd 962 and 2123 MiB, the second while it loaded new signatures, freshclam 1 and 8 MiB; upstream: 1.2 GiB for the engine, about 2.4 GiB during the daily concurrent reload; 3 GiB minimum, 4 GiB preferred | 3 GiB (clamd 2944 MiB, freshclam 128 MiB) |
| filter | olefy | measured: one 20 MB attachment is OOM-killed at 128 MiB and handled at 256 MiB (#44); real run: 12 and 39 MiB | 256 MiB |
| filter | valkey | real run: 9 and 15 MiB, with little learned; measured: 1.5 million groups of words are 144 MiB of data, and 206 to 220 MiB in all while it saves and learns. It takes at most 160 MiB of data (pklnx/nuntius#165) | 256 MiB |
| groupware | sogo | real run: 24 and 30 MiB, without users | 512 MiB |
| groupware | memcached | real run: 2 and 8 MiB, without users | 64 MiB |
| groupware | groupware-web | predicted | 64 MiB |
| every role | gate | real run, the highest: control 17, edge 27, store 28, filter 15 MiB. Go TLS and passthrough proxy: about 256 KiB in socket buffers for each connection, and Go's memory ("The gates' limits" below). 0.3.0 runs four: control, edge, store and filter. Groupware (0.5.0) follows. | 32 MiB; the edge gate 224 MiB, the store gate 128 MiB, the filter gate 96 MiB; 512 MiB for five roles |
| every server | agent | real run: 17 MiB; measured peak up to 67 MB with a replica of 20,000 users (#42) | 96 MiB |
| edge, filter, control | unbound | real run: 9 to 14 and up to 19 MiB each | 128 MiB each, 384 MiB for three |

**With the page cache two containers reached their limit in the real run, and this is harmless:**
`edge-postfix` (321 of 320 MiB) and `store-dovecot` (1024 of 1024 MiB), the highest values since
they had started. Linux keeps the files of
large mails in memory as long as there is room, counts them for the container, and gives them back
at the limit before it ends a process. Without them the two needed 53 and 513 MiB. Linux lets a
container go slightly above its limit for a moment, hence 321.


Control's production Go soft budget is 128 MiB within its unchanged 256 MiB
hard limit. A separate CLI process in that cgroup can hold the single serialized
64 MiB Argon array; its heap is outside the serving process's Go budget. The
previous 192 MiB setting caused a native ARM64 OOM with maximum publication,
two slow API readers and actual concurrent CLI work. The lower setting reserves
headroom for that overlap; both-architecture native peak and latency acceptance
remain required. See [API resource acceptance](agent-api.md#resource-acceptance-fixture).

Gate baseline measurements at `04ebcbe`, full native
CI 43961197689:

| Architecture | Gate workload | Sessions | Baseline bytes | cgroup memory.peak bytes | CPU work delta (µs) |
|---|---|---:|---:|---:|---:|
| amd64 | Store TLS IMAP | 192 | 7397376 | 19210240 | 339151 |
| amd64 | Edge full traffic | 512 | 3620864 | 22568960 | 165687 |
| amd64 | Edge stalled readers | 512 | 15695872 | 22568960 | 174616 |
| arm64 | Store TLS IMAP | 192 | 7499776 | 18239488 | 435140 |
| arm64 | Edge full traffic | 512 | 3559424 | 21618688 | 327959 |
| arm64 | Edge stalled readers | 512 | 11284480 | 21778432 | 307226 |

Every session transfers more than 64 KiB; four transfers are at least 1 MiB. Store
uses real Dovecot IMAP. Edge independently exercised its entire 512-session cap
(since pklnx/nuntius#5 the 476 that IMAP and POP3 get of it)
against a test-only mesh echo backend, including stalled readers; it is not
limited by the store's cap, which was 192 sessions then and is 256 connections
since pklnx/nuntius#5. No OOM or unexpected restart occurred and an
extra connection above each cap was refused. The largest later observed edge peak was
25186304 bytes in the same stalled-reader workload on arm64
(CI43973039267). In that workload only four sessions stalled, with 1 MiB each, and the
gates did not yet bound what a connection holds: with 200 sessions that read a mail of
1 MB at once the edge gate was ended at 64 MiB (pklnx/nuntius#143). Since then all
sessions of the workload stall.

These are actual cgroup values including kernel socket/splice memory, not
Go heap or RSS. Peaks are cumulative and later baselines retain allocations,
so their differences are workload observations rather than a universal
per-connection bound. CPU deltas cover the probe work on shared native CI
runners with GOMAXPROCS=2; they are not a sustained throughput guarantee for
all roles on a two-vCPU host. Control's observed Docker memory snapshot was
about 6.7 MiB during these probes; this is not a saturated control benchmark.

**The gates' limits** follow from what one connection can hold (pklnx/nuntius#143):

- Linux charges socket buffers to the container and lets them grow to several MiB. The
  gates set them: 32 KiB each for receiving and sending (`recvBuffer`, `sendBuffer`,
  `internal/gate/buffers.go`), which Linux doubles to 64 KiB. A direction whose reader is
  slow holds 64 KiB before and 64 KiB behind the gate, so a connection holds about
  2 × 128 = 256 KiB. The gates copy through a buffer of 4 KiB and do not use `splice`,
  whose pipe holds up to 1 MiB more.
- Measured with a peer that sends without end and a reader that never reads: 2.7 to
  4.4 MiB for each connection before, 120 KiB now; in both directions up to 8.7 MiB
  before, 240 KiB now. Before, 20 connections held 67 MiB, and one user may have that many.
- Linux may finish a segment above the send buffer's size. With 476 connections full in
  both directions the edge gate held 125 MiB: 268 KiB for each on average, 378 KiB at most.
- Go holds about 59 KiB for a connection with TLS and about 20 KiB for a passthrough. Its
  soft limit is 24 MiB (`GOMEMLIMIT`).

| Gate | Connections | Socket buffers, all full both ways | Go | Sum | `mem_limit` |
|---|---:|---:|---:|---:|---:|
| edge | 512, and 72 for the filter | 146 MiB | 24 MiB | 170 MiB | 224 MiB |
| store | 256 | 64 MiB | 24 MiB | 88 MiB | 128 MiB |
| control | 128 | 32 MiB | 24 MiB | 56 MiB | 32 MiB |
| `edge-front`, no gate | 64, and 64 whose first message is read | 24 MiB | 16 MiB | 40 MiB | 48 MiB |

The rest is for what the kernel keeps besides. `TestGateMemory` checks edge, store and
`edge-front` with a quarter more, 320 KiB for each connection, and half of it for one
that has only the client's side. One user has at most 39 IMAP and 7
POP3 connections, about 12 MiB. Above its
number of connections a gate closes new ones and goes on. The control gate keeps
32 MiB: agents connect to it, up to 32 of them, with small messages, and refused mail
has at most eight connections more, 2 MiB.

The fixed buffer also bounds the rate of one connection between two servers. In the
slower direction, where the gate receives over the delay, 5 to 8 MB/s were measured with a
round trip of 2 ms and 2.2 to 2.5 MB/s with 10 ms. On one server it costs nothing that a
mail program can see.

**The edge's client connections** (pklnx/nuntius#146). Edge Dovecot and Postfix cannot
set the size of their socket buffers, so `sysctls` in `docker-compose.yml`
(`x-client-sockets`) bound them for the container: at most 512 KiB for receiving and
1 MiB for sending, over IPv4 and IPv6. The sockets' memory, measured with `sock_diag` on
a machine that does not count it to the containers:

| Case | Linux's maxima (6 and 4 MiB) | 512 KiB and 1 MiB |
|---|---:|---:|
| Edge Dovecot: one user, 46 connections, slow in both directions, 20 ms away | 314 MiB, still growing | 121 MiB |
| Edge Dovecot in test 29: one user, 20 connections, no delay, several runs | 98 to 157 MiB | 50 to 56 MiB |
| Edge Dovecot: slow readers | 255 MiB with 100 | 214 MiB with 200 |
| Postfix: 40 senders that send fast and then wrong commands, 20 ms away | 243 MiB | 18 MiB |

- **One user fits:** 39 IMAP and 7 POP3 connections, each with two sockets of at most
  1.5 MiB, are 138 MiB. With Dovecot's own 175 MiB for 1024 connections that is 313 of
  384 MiB. Postfix: 70 full receive buffers, 35 MiB, and its own 208 MiB
  (`TestClientBuffersFit`). Test 29 checks it for edge Dovecot in CI, where sockets
  count, and also that one connection holds no more than the maxima allow.
- **Not covered:** several users together, or many strangers before a login, can still
  fill edge Dovecot; shared protection comes with 0.3.0 (pklnx/nuntius#8).
- **Cost:** one connection carries at most what the buffer holds in each round trip. At
  50 ms edge Dovecot sends with 9 MB/s (before 24 to 32) and receives with 3.5 MB/s
  (before 33). Without delay there is no loss.

Per role (sum of the limits above, without gate, agent and `unbound`):
control 896 MiB, edge 1136 MiB, store 1024 MiB, filter 5120 MiB, groupware
640 MiB.

- **All roles on one server:** the sum of the limits is **9808 MiB, about
  9.6 GiB**, with five gates, one agent and three `unbound`. ClamAV is 3 GiB
  of it.

  Arithmetic: per role 896 + 1136 + 1024 + 5120 + 640 = 8816, plus gates
  2 × 32 + 96 + 224 + 128 = 512, the agent 96 and `unbound` 3 × 128 = 384, gives 9808.

  **By milestone:**
  - The 14 containers of 0.1.0's template have 6464 MiB of it: 6336 MiB,
    plus 128 MiB since `nuntius` went to 256 MiB.
  - 0.2.0 adds three gates (352 MiB), the agent (96 MiB), `nuntius-edge`
    (384 MiB), `edge-acme` (32 MiB), 128 MiB for the edge's Dovecot,
    512 MiB for the store's and 128 MiB for Postfix (pklnx/nuntius#5), so the
    0.2.0 template totals 8096 MiB. Without the profile `acme` it is 8064 MiB.
  - For 0.3.0 (pklnx/nuntius#160) rspamd got 1024 MiB more, `filter-gate` 96 MiB and
    `edge-gate` 32 MiB more, and pklnx/nuntius#165 adds freshclam (128 MiB),
    Postfix got 64 MiB more for the mail to other servers (pklnx/nuntius#163), and rspamd
    128 MiB more for the copies of refused mail (pklnx/nuntius#167) and 128 MiB more for
    learning and block lists (pklnx/nuntius#168): 9696 MiB.
  - For 0.4.0 `edge-front` (48 MiB) takes the place of `edge-acme` (32 MiB,
    pklnx/nuntius#220): the template totals **9712 MiB**. Without the profiles `acme` and
    `front` it is 9664 MiB.
  - The groupware gate (32 MiB) and groupware-web (64 MiB) add 96 MiB later. There is no `rspamd-proxy` on the edge (128 MiB in the first plan): the
    edge gate brings the mails to the filter.

  The one-shot `edge-addresses` (16 MiB, #61) runs only for a moment at
  each start, before the services with published ports, and is not counted.

  **A store-only server** (#93's second server) has `store-dovecot`, its
  gate and the agent: 1024 + 128 + 96 = 1248 MiB.

  In the real run above the 22 containers held about 1.3 GiB at rest (1302 MiB), 962 MiB of it
  clamd. The highest values of all, which did not come at the same time, add up to 4.3 GiB. Of the two
  CPUs 20 % were in use with the normal load, and 42 % in the three minutes with the largest
  mails. **Minimum server: 12 GiB
  RAM, 2 vCPU; recommended 4 vCPU** (maintainer decision, #93, raised
  from 8 GiB with the Argon2id limits), **with Docker Engine 28 or later**
  (section 7: below 28 the internal networks either fail to start or,
  on 26 and older, are not isolated from the host). The sum of limits is
  9808 MiB. All limits follow from one target size, 50 active mailboxes on
  such a server (maintainer, 2026-12-24; [Every limit](#every-limit)). The rest is for the host, Docker and the page cache. Disk: the images of the template,
  measured (#26; Docker's image size on the CI runner): Postgres
  456 MB, ClamAV 338 MB (with its signatures), SOGo 302 MB, rspamd 204
  MB, Dovecot 182 MB, olefy 170 MB, Postfix 125 MB, Valkey 116 MB,
  Unbound 109 MB, memcached 85 MB and Nuntius 14 MB: about 2.1 GB in
  total. Docker's containerd image store keeps the compressed layers as
  well and needed about 3.1 GB for the same images in a local run. Plus
  5 GiB free for ClamAV (upstream) and the mail.
- **The reference installation:** confirmed by the maintainer (M4): the
  reference server meets #2's 8 GiB minimum; the 12 GiB minimum of 0.2.0 is
  the maintainer's own decision (#93). The answer was given in chat;
  no values of the installation go into this repository or onto GitHub.
- **The store limit scales with sessions** (review 1, N8): IDLE clients
  hold sessions, which an idle measurement does not show. Every session is one
  process, so the limits of store Dovecot, its processes, its memory and the store
  gate belong together ([Every limit](#every-limit), pklnx/nuntius#5). The gate's
  256 connections are the 240 sessions and 16 more. IMAP and POP3 together get 220
  of them, so neither open sessions nor logins that wait keep mail out. With 200
  logins at once the container had at most 256 processes (measured).

  Measured on arm64 with 200 IMAP sessions, 196 of them on inboxes of 4,000
  encrypted mails (median 4 KB, some of 1 MB) and four on an inbox of 50,000.
  "Held" is memory that the kernel cannot take back (anonymous memory):

  | State | Held |
  |---|---:|
  | logged in | 391 MiB |
  | inbox open, idle | 579 MiB, 2.9 MiB per session |
  | 200 clients list all headers at once | 653 MiB |
  | 20 full-text searches at once | 647 MiB |
  | 8 deliveries of 100 MB, then 20 of 25 MB, beside the 200 sessions | 645 MiB |

  Nothing was killed. During the deliveries the page cache filled the container
  up to its limit and was given back. This machine's kernel does not count
  page tables and kernel stacks for a container; about 0.25 MiB per session
  comes on top (estimated from the machine's totals). `compose-test.sh`
  measures with it in CI: test 19 opens all 256 connections, and test 25 wants
  a quarter of the limit left.
  **What one more session costs in each container** (pklnx/nuntius#7, test 29, arm64):
  50 users on two stores, 25 on each, with 4 IMAP connections each through port 993.
  All 200 wait in IDLE, then all read a mail of 1 MB at the same moment. The
  mailboxes hold only this mail, so a session needs less here than in the table above.
  "Held" is the memory of the container that the kernel cannot take back. The
  figures come from CI, with page tables, kernel stacks and socket buffers. This load
  ended `edge-gate` before its connections had a bound (pklnx/nuntius#143).

  | Container | Sessions | Held before | All in IDLE | After the mail | One session in IDLE | Processes before, in IDLE |
  |---|---:|---:|---:|---:|---:|---:|
  | `edge-dovecot` | 200 | 25 MiB | 63 MiB | 66 MiB | 0.19 MiB | 16, 18 |
  | `edge-gate` | 200 | 4 MiB | 10 MiB | 10 MiB | 0.03 MiB | 8, 8 |
  | `store-gate`, each | 100 | 5 MiB | 10 MiB | 10 MiB | 0.06 MiB | 7, 7 |
  | `store-dovecot`, each | 100 | 6 MiB | 223 MiB | 249 MiB | 2.2 MiB | 8, 108 |

  `nuntius-edge` checks the login and holds nothing for a session. Its highest value,
  196 MiB of 384 MiB, comes from two password checks at once. No limit was
  reached and nothing was killed. While all 200 read, `edge-gate` needed up to 34 MiB
  (its limit was 192 then). Test 29 prints these figures in every CI run.
- **Without ClamAV** (clamd and freshclam left out) the same server needs
  about 6.6 GiB (6720 MiB, predicted from the limits). Option kept here:
  `ConcurrentDatabaseReload no` saves about 1.2 GiB (upstream) but blocks
  scans during the reload, which would defer mail; not chosen.
- **CPU:** idle 0.00–0.02 % per Dovecot and Postfix container (measured,
  #3 F7). Load comes from ClamAV, rspamd, password hashing (one
  Argon2id at m=64 MiB, t=3, p=1 takes about 0.2–0.4 s of one core on amd64
  and 2–3 times that on arm64, predicted. #95's `BenchmarkHash` measures it.
  `nuntius-edge` pays it once per password login, and the CLI once per new
  password), and decrypt on the store (about 15–20 MB/s per session for
  decrypt, lz4 and IMAP together, measured on one host, not a benchmark,
  #4 F6). There is no auth cache, so every
  password login costs one Argon2id, wrong passwords included; only a wrong one
  that the same address repeats costs nothing, and a banned address gets no
  check ([Bans](edge-service.md#bans)). Measured
  (#34, [Edge service](edge-service.md), "Throughput tuning"): with two
  workers in nuntius-edge's 2-CPU, 384 MiB budget 13.85 logins per second
  on GitHub's amd64 runner and 11.42 on its arm64 runner (17–18 on a
  faster arm64 host), without Dovecot and Postfix competing for the CPUs.
  Since then pklnx/nuntius#112 frees each array at once, which costs up to
  about a tenth of that.
  One source (an IPv4 address or an IPv6 /64) gets at most 6 of the 10 places
  of the two workers and the queue of eight. A wrong-password flood from two or
  more sources can fill them; other users' logins then wait up to 5 s or fail
  temporarily until those sources are banned, after 10 different guesses each. The number of connections of
  one source to 993 and 995 is limited only by the firewall file of the edge; where the
  operator does not load it, one alone can still keep others from logging in there
  ([Every limit](#every-limit)). Maps, health and, because edge Dovecot
  runs 16 auth workers against the edge's admission of 10, the LMTP
  lookup stay answered.

### Every limit

All limits follow from one target size (maintainer, 2026-12-24): **50 active
mailboxes on one server with all roles, 12 GiB of memory and 2 vCPU**. A person is
counted with about four IMAP connections, so 50 people need 200. That is an
assumption, not a measurement.

`internal/limits` compares every row of this table with the files. Why a value is
what it is stands behind the links and in the budget above. For a larger server see
[Larger server](../operations/larger-server.md).

| Limit | Value | Set in | When it is reached |
|---|---:|---|---|
| Mailboxes in one installation | 20000 | `MaxMailboxes`, `internal/store/limits.go` | `mailbox add` is refused: the rule for the publication below. Disabled ones count too |
| Aliases in one installation | 20000 | `MaxAliases`, same file | `alias add` is refused, as for mailboxes |
| Targets of one alias | 100 | `MaxTargets`, same file | `alias add` and `alias set` refuse target 101: the rule for the publication below |
| Records in one installation | 100000 | `MaxRecords`, same file | Control accepts at most 95,904 without the revoked certificates and refuses what adds more: the rule for the publication below. Counted together: groups, domains, alias domains, mailboxes, aliases, each target of an alias, send-as addresses, servers, stores and revoked certificates |
| Active stores | 64 | `MaxStores`, `internal/edgereplica/format.go` | A further store stays `joining`, WARN `store_limit` ([agent](../operations/agent.md#store-activation)) |
| Password checks at once | 2 | `cryptoWorkers`, `internal/edge/admission.go` | The next logins wait, up to 5 s, then they fail for now ([edge service](edge-service.md#admission-and-resource-limits)) |
| Password checks that wait | 8 | `maxQueuedPasswords`, same file | A further login fails at once with a temporary error and counts as `queue_full` |
| Password checks of one client | 6 | `maxSourcePasswords`, same file | As above. Over IMAP, POP3 and SMTP together. For IPv6 a client is a /64 |
| Different wrong logins of one address before a ban | 10 | `banGuesses`, `internal/edge/bans.go` | Within 10 minutes. Then every login from there fails for now for one hour, before the password check. Repeats count once ([bans](edge-service.md#bans)) |
| The same after a good login | 30 | `banGuessesKnown`, same file | As above, if the address had a good login in the last 24 hours |
| Wrong logins remembered of one address | 32 | `maxWrongLogins`, same file | The one used longest ago is forgotten; repeated, it costs a check and counts again |
| Addresses with remembered logins | 5000 | `maxGuessers`, same file | The oldest 500 are forgotten, first those without a good login |
| Bans of one edge at once | 1000 | `MaxOwn`, `internal/banlist/banlist.go` | At the edge the one that ends first is lifted, WARN once an hour. Control takes no more from this edge: a new one counts only there. The web pages together have the same number |
| Bans of all edges at once | 2000 | `MaxActive`, same file | Control takes no more, WARN once an hour: a new one counts only at the edge that made it, for an hour |
| Bans in one report of an edge | 100 | `MaxReports`, same file | The others come with the next passes |
| Networks that are never banned | 1000 | `MaxAllowed`, same file | `ban allow` refuses |
| Web pages: different wrong logins of one address before a ban | 10 | `guessesOfSource`, `internal/webapi/attempts.go` | As at an edge, for both pages and every edge ([the pages](index.md#the-api-of-the-web-pages)). Counted for each page |
| Web pages: the same after a good login | 30 | `guessesOfKnown`, same file | As above, if the address had a good login at this page in the last 24 hours |
| Web pages: wrong logins remembered of one address | 32 | `maxWrongLogins`, same file | The one used longest ago is forgotten, and counts again |
| Web pages: addresses with remembered logins | 5000 | `maxAddresses`, same file | The oldest is forgotten, first one without a good login |
| Web pages: different wrong logins for one account | 10 | `guessesOfAccount`, same file | Within 10 minutes, from all addresses. Then `429` for this account until the first is 10 minutes old. Repeats of an address do not count |
| Web pages: different wrong logins of administrators in all | 50 | `guessesOfAdmins`, same file | As above, for every password login of administrators. WARN at most once an hour |
| Web pages: different wrong logins of users in all | 200 | `guessesOfUsers`, same file | As above, for every login of users |
| Web pages: wrong logins of one address | 30 | `triesOfSource`, same file | Within 10 minutes, repeats included. Then `429` for this address alone, without a ban |
| Web pages: wrong logins of one address for one account | 10 | `triesAtAccount`, same file | As above, for this account at this address |
| Web pages: different wrong logins of one address for one account | 5 | `guessesAtAccount`, same file | As above. Below the 10 of all addresses, so that one address does not hold the account back |
| Web pages: wrong codes with the right password in a day | 10 | `wrongCodes`, same file | No password login of this administrator until the first is 24 hours old, or after `admin reset` and a new set-up. Only the log says so |
| Web pages: password checks that wait | 8 | `maxWaiting`, `internal/webapi/place.go` | For each page. A further login gets `503` at once. One check runs at a time |
| Web pages: password checks of one client | 4 | `maxOfSource`, same file | As above, those that run included |
| Web pages: seconds that a password check waits | 5 | `placeWait`, same file | `503` |
| Memory of one Argon2id check | 64 MiB | `argonMemory`, `internal/password/password.go` | Fixed, with 3 passes and 1 lane (section 4) |
| Edge Dovecot: auth workers | 16 | `auth-worker`, `deploy/edge/dovecot/dovecot.conf` | Password checks and LMTP lookups wait in Dovecot. Must stay above the 10 of the two rows above, and at 16 or more ([reload](dovecot-reload.md)). Those that were started stay, about 1 MiB each ([idle workers](dovecot-reload.md#idle-auth-workers-on-the-template)) |
| `nuntius-edge`: login connections | 64 | `maxAuthConnections`, `internal/edge/admission.go` | Further ones wait |
| `nuntius-edge`: login requests at once | 32 | `maxAuthRequests`, same file | `503`, a temporary error for the login |
| `nuntius-edge`: SMTP login connections | 64 | `maxSASLConnections`, `internal/edge/sasl.go` | Further ones wait. Postfix needs at most 30, one for each connection on 465 and 587 |
| `nuntius-edge`: SMTP password checks | 4 | `maxSASLVerify`, same file | A further one waits up to 4 s, then the login fails for now. They are part of the 10 password places above |
| `nuntius-edge`: policy connections | 96 | `maxPolicyConnections`, `internal/edge/policy.go` | Further ones wait. Postfix needs at most 73: one for each connection on 25, 465, 587 and the second pass |
| Forwarded: recipients of one alias in an hour | 200 | `forwardHour`, `internal/edge/forward.go` | `450`, for all targets of the alias, also those here. What was taken before waits in the queue ([edge service](edge-service.md#forwarding)) |
| Forwarded: recipients of one alias in a day | 1000 | `forwardDay`, same file | As above |
| Forwarded: recipients of all aliases of one edge in an hour | 2000 | `forwardEdge`, same file | As above, for every alias that leads outside. Mailboxes have their own count |
| Notices to one first sender in an hour | 20 | `noticeHour`, same file | `450`, the other server tries again |
| Notices to all first senders of one edge in an hour | 200 | `noticeEdge`, same file | As above |
| Postfix: second passes of forwarded mail | 3 | `127.0.0.1:10025`, `deploy/edge/postfix/master.cf`; `forward`, same file | Mail waits in the queue. The two must be the same (`TestReceivingNumbers`) |
| Recipients of one mailbox in an hour | 200 | `mailbox_hour`, `internal/store/migrations/00010_sending.sql`; `sending-limit set`, `mailbox set` | `450`, or `550` for one mail with more. The mail program keeps the mail ([edge service](edge-service.md#sending-limits)). Never more than half of the edge's limit |
| Recipients of one mailbox in a day | 1000 | `mailbox_day`, as above | As above |
| Recipients of one edge in an hour | 2000 | `edge_hour`, same file; `sending-limit set` | `450` for every mailbox of this edge |
| Logins of one user in 30 s: IMAP | 20 | `imapPlaces`, `internal/edge/places.go` | The login fails for now. A place comes back after 30 s ([edge service](edge-service.md)) |
| Logins of one user in 30 s: POP3 | 5 | `pop3Places`, same file | As for IMAP |
| `nuntius-edge`: map connections | 128 | `maxMapConnections`, `internal/edge/socketmap.go` | Further ones wait |
| Edge Dovecot: IMAP login processes | 12 | `imap-login`, `deploy/edge/dovecot/dovecot.conf` | With 64 connections each: 768. Only the firewall file (below) limits one client. Above that, connections are closed before the login, other clients' too (measured once with 1,500 from one address, [edge service](edge-service.md#admission-and-resource-limits)) |
| Edge Dovecot: POP3 login processes | 4 | `pop3-login`, same file | 256 connections. Together with IMAP 1024, the most the agent can list ([agent](agent.md)) |
| Edge Dovecot: deliveries | 12 | `lmtp`, same file | No greeting for a further one. The agent and the health check need a place each, so Postfix stays at 8 (below) |
| Port 25: connections | 40 | `smtp`, `deploy/edge/postfix/master.cf` | Further ones wait without a greeting. Connections that start then have much shorter time limits (section 3, "Receiving mail") |
| Port 25: connections of one client | 10 | `smtpd_client_connection_count_limit`, `docker-compose.yml` | `421`, the other server tries again. For IPv6 a client is a /64 |
| Port 25: new connections of one client in a minute | 60 | `smtpd_client_connection_rate_limit`, `deploy/edge/postfix/master.cf` | `421`, the other server tries again |
| Port 25: slowest sender | 5000 | `smtpd_min_data_rate` in bytes per second, `deploy/edge/postfix/master.cf` | `421` after 300 s in arrears; the other server tries again |
| Postfix: deliveries to other servers | 10 | `smtp`, `deploy/edge/postfix/master.cf` | Mail waits in the queue |
| Postfix: deliveries to one domain outside | 5 | `smtp_destination_concurrency_limit`, `docker-compose.yml` | As above |
| Postfix: deliveries to edge Dovecot | 8 | `lmtp`, same file; `lmtp_destination_concurrency_limit`, `docker-compose.yml` | Mail waits in the queue. The two must be the same (`TestReceivingNumbers`) |
| Port 465: connections | 15 | `submissions`, `deploy/edge/postfix/master.cf` | Further ones wait without a greeting. One client gets 10, as on port 25 |
| Port 587: connections | 15 | `submission`, same file | As for 465 |
| Port 465: new connections of one client in a minute | 60 | `smtpd_client_connection_rate_limit`, same file | `421` |
| Port 587: new connections of one client in a minute | 60 | As above | As for 465, counted separately |
| Port 465: logins of one client in a minute | 30 | `smtpd_client_auth_rate_limit`, same file | `450`, a temporary error for the login |
| Port 587: logins of one client in a minute | 30 | As above | As for 465, counted separately |
| Free disk that new mail needs | 8589934592 | `queue_minfree` in bytes, `docker-compose.yml` | 8 GiB. Below it new mail is put off (`452`) |
| Days that mail waits in the queue | 7 | `maximal_queue_lifetime`, `docker-compose.yml`; `days`, `images/postfix/nuntius-queue-start` | The mail is deleted, and a sender at another server is not told ([mail](../operations/mail.md#mail-that-waits)). The two must be the same (`TestReceivingNumbers`) |
| Edge gate: connections | 512 | `DefaultMaxConns`, `internal/gate/config.go`; `--max-conns` | Closed at once; the gate logs `the connection cap is reached`. IMAP and POP3 together get 476 (see "kept for mail") |
| Store gate: connections | 256 | As above | As above: a login fails for now, a delivery is put off (`451`). IMAP and POP3 together get 220 |
| Control gate: connections | 128 | As above | As above: an agent tries again later |
| Control gate: join connections | 16 | `joinConns`, `internal/gate/limit.go` | Closed at once. The agent port leaves the same 16 free. One address gets half of them |
| Control gate: connections of one server | 4 | `serverConns`, same file | Closed at once, on the agent port |
| Control gate: seconds of a connection | 30 | `controlLifetime`, same file | Closed, on the agent and join ports of every gate. An agent gives up after 20 s |
| Certificates that a server gets in 10 days | 4 | `MaxNewCertificates`, `internal/pki/issuer.go` | For each purpose, and for the store gate and the filter gate singly. None is issued (`429`), and control logs it ([agent](../operations/agent.md#too-many-certificates)). So one server has at most 16 valid ones |
| Edge and store gate: connections kept for mail | 36 | `deliveryReserve`, `internal/gate/limit.go` | IMAP and POP3 cannot take them, so logins never keep mail out |
| Filter gate: connections | 128 | `DefaultMaxConns`, `internal/gate/config.go` | Closed at once: the mail waits (`451`) |
| Edge gate: connections for the filter | 72 | `filterConns`, `internal/gate/limit.go` | As above. Postfix has 70 places for mail |
| Edge gate: seconds between two tries of the filter | 60 | `wayOpen`, `internal/gate/filterway.go` | The longest time until the first try without an answer; 30 after one (`wayClosed`), and the second in a row counts |
| Filter gate: connections of one edge | 80 | `filterServerConns`, same file | As above. More than the edge gate has, which gives a place on earlier |
| Filter gate: size of a medium mail | 1 MiB | `mediumMail`, `internal/gate/large.go` | [Large mails](#large-mails) |
| Filter gate: size of a large mail | 8 MiB | `largeMail`, same file | As above |
| Filter gate: medium mails at once | 2 | `mediumPlaces`, same file | Further ones wait for a place |
| Filter gate: large mails at once | 1 | `largePlaces`, same file | As above |
| Filter gate: seconds that a mail waits for its place | 240 | `placeWait`, same file | The connection ends, and the mail waits at its sender |
| Filter gate: seconds that a mail keeps its place | 600 | `placeHold`, same file | As above. Longer than `task_timeout` |
| Filter gate: seconds between two test viruses | 30 | `probeOpen`, `internal/gate/probe.go` | The longest time that a broken rule stays unseen; 5 while the port is closed |
| Filter gate: seconds of a test virus | 120 | `probeLimit`, same file | No result; three in a row close the port |
| Gates: receive buffer, each side | 32 KiB | `recvBuffer`, `internal/gate/buffers.go` | Linux doubles it. The sender waits until the reader goes on |
| Gates: send buffer, each side | 32 KiB | `sendBuffer`, same file | As above |
| Control: agent connections | 32 | `agentSlots`, `internal/agentapi/service.go` | Further ones wait |
| Filter gate: connections with copies of refused mail | 4 | `copiesConns`, `internal/gate/limit.go` | Closed at once; rspamd tries again. They do not count in the 128 |
| Filter: copies of refused mail that wait for control | 10 | `max_copies`, `deploy/filter/rspamd/rspamd.conf` | No copy, and the log says `too many copies at once`. The mail is refused all the same |
| Filter: bytes of these copies | 52428800 | `max_copies_size`, same file | As above: two of the largest |
| Filter: seconds of one try to hand over a copy | 40 | `copy_timeout`, same file | The next try. Longer than control's 34 s for a wait and an upload |
| Filter: seconds of all tries | 240 | `copy_time`, same file | No copy, and the log says why |
| Control gate: connections with refused mail | 8 | `quarantineConns`, `internal/gate/limit.go` | Closed at once. They do not count in the 128. One address without a certificate gets half of them |
| Control gate: seconds of one with refused mail | 90 | `quarantineLifetime`, same file | Closed. Longer than a wait for a place and an upload |
| Control: refused mails that come in at once | 4 | `Uploads`, `internal/quarantine/intake.go` | Further ones wait |
| Control: seconds for one refused mail | 30 | `uploadTime`, same file | The connection ends, and only the data about the mail are kept |
| Control: size of a copy of a refused mail | 25 MiB | `Limits`, `internal/quarantine/copy.go` | Only the data about the mail are kept |
| Control: all copies of refused mail | 2 GiB | As above | The oldest copies with a virus go for a mail without one. If they are not enough, or the new mail has a virus, as above |
| Control: deleted copies that are not free again yet | 512 MiB | As above | On top of the 2 GiB, but not for a copy with a virus. Above it as in the row before the last, until the next `VACUUM` |
| Control: refused mails in the list | 50000 | As above | Nothing about a new one is kept, WARN once a minute |
| Control: mailboxes of one released mail | 100 | `MaxReleaseMailboxes`, `internal/store/refused_release.go` | The command says so and orders nothing |
| Control: deliveries of released mail that are open | 1000 | `MaxOpenReleases`, same file | As above |
| Control: minutes that a try belongs to an edge | 10 | `ReleaseLease`, same file | The mail is due again. Longer than all that an edge does for one mail |
| Control: pieces of released mail at once | 1 | `pieces`, `internal/agentapi/service.go` | 503 `busy`; the agent asks again |
| Agent: seconds to fetch a released mail | 90 | `refusedFetch`, `internal/agent/refused.go` | The try failed, nobody has the mail |
| Agent: seconds for a released mail and the answers | 420 | `lmtpMail`, `internal/agent/lmtp.go` | The connection is closed: the try failed, or after the end of the mail the result is unknown |
| Agent: seconds for the answers of the stores | 150 | `lmtpLast`, `internal/agent/lmtp.go` | The result is unknown |
| Front: connections passed on | 64 | `maxWeb`, `internal/acmeresponder/places.go` | A new one is closed after its first message. Validations go on |
| Front: connections that are not passed on | 64 | `maxOpening`, same file | The oldest is closed and the new one stays |
| Front: KiB of a first message | 64 | `maxHello`, `internal/acmeresponder/hello.go` | The connection is closed |
| Front: seconds of a first message | 5 | `connTimeout`, `internal/acmeresponder/responder.go` | The connection is closed, also during the answer to a validation |
| Front: seconds without a byte | 30 | `idleTimeout`, `internal/acmeresponder/pass.go` | A connection that is passed on is reset. Until then it keeps its place, also if only its last bytes are not read yet |
| Front: seconds for the next hop to answer | 5 | `nextTimeout`, same file | The connection is closed |
| Firewall file: IMAP connections of one client | 250 | `clients`, `deploy/edge/egress.nft` | Refused at once by the host, only where the operator [loads the file](../operations/mail.md#load-the-firewall-file). 50 people with 4 each need 200. For IPv6 a client is a /64 |
| Firewall file: POP3 connections of one client | 60 | As above | As above |
| Firewall file: one client on 25, 465 and 587 | 12 | As above, for each port | As above. Postfix itself refuses more than 10 with `421`, which takes one of its processes |
| Front: connections of one client | 16 | `maxSource`, `internal/acmeresponder/places.go` | Of both kinds together. Closed at once. For IPv6 a client is a /64 |
| Store: IMAP sessions | 200 | `imap`, `deploy/store/dovecot/dovecot.conf` | The login fails for now; Dovecot logs `process_limit (200) reached` ([stored mail](../operations/mail.md#number-of-connections)) |
| Store: POP3 sessions | 20 | `pop3`, same file | As for IMAP |
| Store: deliveries | 20 | `lmtp`, same file | The delivery is put off |
| Store: IMAP sessions of one user | 20 | `mail_max_userip_connections`, same file | The login fails for now. Logins at the same moment can pass it, up to 39 (`internal/edge/places.go`) |
| Store: POP3 sessions of one user | 3 | As above, in `protocol pop3` | As for IMAP, up to 7 |
| Edge Dovecot and Postfix: receive buffer | 524288 | `net.ipv4.tcp_rmem` in bytes, `x-client-sockets`, `docker-compose.yml` | For each connection, also over IPv6. The sender waits: about 3.5 MB/s at 50 ms |
| Edge Dovecot and Postfix: send buffer | 1048576 | `net.ipv4.tcp_wmem`, same place | As above: about 9 MB/s at 50 ms |
| Mail size | 104857600 | `message_size_limit` in bytes, `edge-postfix-main`, `docker-compose.yml` | 100 MiB, about 73 MB of attachments. A larger mail is refused for good (`552`) |
| Filter: largest file that ClamAV reads | 110 MiB | `MaxFileSize`, `docker-compose.yml` | The mail is delivered with the mark ([the rule](#the-rule-of-the-filter)). |
| Filter: all that ClamAV reads of one mail | 440 MiB | `MaxScanSize`, same place | As above |
| Filter: milliseconds of ClamAV for one mail | 25000 | `MaxScanTime`, same place | As above; the parts are then not asked about singly |
| Filter: largest Office file for olefy | 10000000 | `max_office_file` in bytes, `deploy/filter/rspamd/rspamd.conf` | The mark. ClamAV has still read it |
| Filter: seconds of olevba for one file | 10 | `SECONDS`, `images/olefy/nuntius-olevba` | The mark; no further Office file of this mail |
| Filter: parts and Office files asked about singly | 20 | `max_parts`, `deploy/filter/rspamd/rspamd.conf` | The mark. For parts only if ClamAV did not call the whole mail clean |
| Filter: parts of a clean mail asked about singly | 1000 | `max_clean_parts`, same file | The mark. An ordinary mail with many pictures stays below |
| Filter: seconds until the last question of a mail | 60 | `last_question`, same file | The mark for a file that was not asked about; no second try |
| Filter: seconds of a question to ClamAV | 60 | `clamd_timeout`, same file | The mail waits at the sender (`451`) |
| Filter: seconds of a question to olefy | 120 | `olefy_timeout`, same file | As above |
| Filter: seconds of a mail in rspamd | 240 | `task_timeout`, same file | As above |
| Filter: points for the folder Junk | 6 | `junk`, `deploy/filter/rspamd/points.lua` | From here on the mail goes into the folder Junk ([points](#points)) |
| Filter: points for a refusal | 15 | `refuse`, same file | From here on `554` |
| Filter: points for a delay | 4 | `delay`, same file | `451` at the first try of a mail that does not go into Junk |
| Filter: seconds of that delay | 300 | `delay`, `deploy/filter/rspamd/rspamd.conf` | From then on the mail is accepted, for a day |
| Filter: learned mails of each kind before words count | 200 | `min_learns`, same file | Fewer: 0 points |
| Filter: mails of one mailbox that teach in a day | 10 | `mailbox_a_day`, same file | More teach nothing |
| Filter: groups of words that one mail teaches | 1000 | `groups_a_mail`, same file | The rest is left out; ten times as much teaches nothing |
| Filter: entries in Valkey up to which mail of users teaches | 1000000 | `most_entries`, same file | Only the operator teaches |
| Filter: days until learned words end | 100 | `keep_days`, same file | The words are deleted |
| Filter: size of a mail for `nuntius-teach` | 5 MiB | `most`, `deploy/filter/rspamd/nuntius-teach` | Refused with a text |
| Filter: length of all header lines that are read | 1048576 | `MOST_HEAD`, `deploy/filter/rspamd/sender.lua` | Bytes, for the `From` line. More: as in the next row |
| Filter: length of a `From` line that is read | 4096 | `MOST_FROM`, same file | Bytes. Longer: with a login `554`; from outside it counts as our address without a proof |
| Filter: text of a mail in which letters of two alphabets are looked for | 1048576 | `MOST_TEXT` in bytes, `deploy/filter/rspamd/spam.lua` | The rest is not looked at for this one sign |
| Filter: seconds of a start or a reload of ClamAV | 600 | `longest`, `deploy/filter/clamav/nuntius-clamd` | A start goes on with the last signatures that loaded, then with those of the image. After a reload there is no copy of the new ones. Both write a `WARN` |
| Memory / processes of `nuntius` | 256 MiB / 128 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. `GOMEMLIMIT` and the CLI share it |
| Memory / processes of `postgres` | 384 MiB / 256 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. One process per connection, 100 connections by default |
| Memory / processes of `control-unbound` | 128 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below |
| Memory / processes of `agent` | 96 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below, no swap |
| Memory / processes of `edge-addresses` | 16 MiB / 16 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. Runs only for a moment at the start |
| Memory / processes of `edge-postfix` | 320 MiB / 512 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. Up to about 208 MiB with all 70 connections in use, all with TLS, and 15 deliveries (measured) |
| Memory / processes of `edge-front` | 48 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. Has room for all its connections with full buffers |
| Memory / processes of `nuntius-edge` | 384 MiB / 128 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below, no swap. Logins and mail for this edge fail for now until it is back |
| Memory / processes of `edge-dovecot` | 384 MiB / 200 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. If a login process ends, up to 64 connections end with it |
| Memory / processes of `edge-unbound` | 128 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below |
| Memory / processes of `store-dovecot` | 1024 MiB / 512 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. One process per session |
| Memory / processes of `filter-rspamd` | 1792 MiB / 512 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. Mail waits until it is back. [Large mails](#large-mails) come one at a time, so that they fit |
| Memory / processes of `filter-clamd` | 2944 MiB / 128 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. The daily reload needs most of it |
| Memory / processes of `filter-freshclam` | 128 MiB / 32 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. If it is away, mail still passes with the signatures from before |
| Memory / processes of `filter-olefy` | 256 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below |
| Memory / processes of `filter-unbound` | 128 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below |
| Memory / processes of `filter-valkey` | 256 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. Its data have at most 160 MiB: above that the entries go first that end first. Mail goes on without it |
| Memory / processes of `groupware-sogo` | 512 MiB / 128 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below |
| Memory / processes of `groupware-memcached` | 64 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. Its own limit is 48 MiB (`-m 48`): it then drops the oldest entries |
| Memory / processes of `control-gate` | 32 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | The rule below. Goes with its connections |
| Memory / processes of `edge-gate` | 224 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | As for `control-gate`. Has room for all its connections with full buffers |
| Memory / processes of `store-gate` | 128 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | As for `edge-gate` |
| Memory / processes of `filter-gate` | 96 MiB / 64 | `mem_limit`, `pids_limit`, `docker-compose.yml` | As for `edge-gate` |

**The rule for the publication.** Control refuses a change that would go above one
of these limits: exit 1, a message that names the limit, and nothing is kept
(pklnx/nuntius#131). A change that adds no record always works. Of the 100,000
records control accepts at most 95,904 (`MaxRows`); 4,096 are kept for the revoked
certificates, so that removing a server can be published. Two cases remain: data from
before this check, and the size of a publication, which no command checks. It is 8 MiB
for an edge, and a full installation with very many send-as grants reaches it before the
record limit ([publication](desired-state-publication.md)). Then control refuses each
publication, also the daily renewal. `server list` warns in both cases and names an
exceeded limit, but not the size; the log has WARN `desired state not ready` about every
second. First only changes are missing: a new password or a disabled mailbox does not
reach the edges. At the store deadline (`CRL.NextUpdate - 24h`,
[edge service](edge-service.md)), 5 to 6 days after the last good publication, **every
login fails and all mail is put off, for all users**. The next good publication ends it.

**The rule for containers.** Above its memory a container first uses swap, if the
host has some and the row does not say otherwise. Then the kernel ends a process in
it. If that was its main process, Docker starts the container again. Above its
number of processes (threads count too) a new one cannot start. Dovecot, Postfix and
PostgreSQL go on with those they have. Our Go programs (`nuntius`, `agent`,
`nuntius-edge`, `edge-front` and the gates) end when they cannot start a thread;
Docker starts them again, and the connections of a gate end with it.

## 10. Data model sketch

Control plane, Postgres. It follows pklnx/archivum's customer-group pattern
(its `internal/store/migrations/00034_customer_groups.sql:3-6`): every row reaches its group
through one owner, so the two can never disagree. The operating model is one
shared instance run by the operator, with customers separated by groups.

Logins on every protocol are refused, for a disabled mailbox and for every
mailbox of an inactive domain (R-DISABLED-AS-UNKNOWN).

| Table | One row per |
|---|---|
| `customer_groups` | Customer (name). |
| `domains` | Domain: `group_id`, active (inactive: all its addresses and its alias domains' are answered as unknown, R-DISABLED-AS-UNKNOWN), MTA-STS mode, DKIM selector, journaling target. |
| `alias_domains` | Alias domain → target domain (same group, enforced by trigger), active (inactive: every address of it is answered as unknown, R-DISABLED-AS-UNKNOWN). |
| `mailboxes` | Mailbox: `domain_id`, local part, password hash, quota (0 = unlimited; weighs 10 GiB in placement, section 2), allowed protocols (IMAP, POP3, SMTP, ManageSieve, DAV), `webmail_access` (groupware webmail flag, section 4a), **`store_id` NOT NULL**, state (`active`, `disabled` (R-DISABLED-AS-UNKNOWN), `deleting` with `delete_after`). |
| `app_passwords` | App password: mailbox, hash, exactly one protocol, name, last use. |
| `aliases` | Alias or catch-all (`@domain`): domain, targets here (#93 and #95 CD8). Targets outside are in `alias_external_targets`. |
| `send_as` | Address or domain a mailbox may send as; only within its group (trigger). |
| `sieve_prefilters` | Per-mailbox Sieve script delivered to the store as a `sieve_before` script. |
| `bcc_maps`, `transport_maps` | Journaling copies per sender and recipient (alias domains resolved), and the transport to the archive. |
| `tls_policies`, `mta_sts_policies` | Outbound TLS policy per destination; published MTA-STS policy per domain. |
| `dkim_keys` | Domain, selector, private key encrypted under the key-encryption key. |
| `servers`, `stores` | Server: name, roles, certificate fingerprint, last seen, applied generation, joined and removed times. Store: server, gate name (`stores.gate_name`, certificate DNS SAN), gate addresses, egress port (R-ROUTE-VALID), state. |
| `secret_keyring`, `control_secrets`, `certificates`, `anchor_crls`, `join_tokens` | The KEK id and the sealed secrets (section 5), the issued certificates, the newest revocation list per anchor, and join tokens, which are stored only as hashes (#96). |
| `public_tls_profile`, `public_tls_edge`, `public_tls_certificate`, `public_tls_status`, `acme_account`, `acme_order` | Single local public-mail-TLS profile, assigned edges, immutable public certificate/selected sealed-key references, stored drops, one bounded report per edge and local account/order state. Independent T/epoch; no ACME worker yet. |
| `web_names` | One row: the name of the page for administrators and of the one for users. |
| `admins`, `admin_passkeys`, `admin_links` | Operator admins (no domain admins in 1.0): password hash and sealed TOTP secret, only together; WebAuthn credentials; the open one-time link, only its SHA-256. |
| `admin_sessions`, `user_sessions` | Session of a page, a table for each: the SHA-256 of its token, when it began and was last used. An administrator's session also names the passkey of its login, and ends with it. |
| `mail_status` | One row for each server with the role edge or filter: how much mail waits and since when, in three groups, whether the filter takes mail and since when, the age of the edge's data. No address. |
| `refused_mails`, `refused_mail_pieces` | A mail that the filter refused: time, size, kind of reason, server and the state of its copy; sender, recipients, subject, client and finding sealed. The copy in sealed pieces of 1 MiB. Deleted after `mail_settings.refused_mail_days`. |
| `audit_log` | As in pklnx/archivum, kept at most 30 days. |

There is no `group_id` on mailboxes, aliases or app passwords: they reach
their group through the domain. The schema itself comes with #6 and 0.2.0,
which carry `db-migration`; #2 does not.

## 11. Moves and high availability are not blocked

Moving mailboxes between stores (1.1.0) and high availability (1.2.0) are
out of scope for 1.0. Nothing in this design blocks them.

- **Moves (1.1.0):** `store_id` per mailbox, generations with per-edge
  acknowledgement, `doveadm proxy kick` (#3 F2), one global mail_crypt
  key and one layout (byte copy), rebuildable indexes (#4 F2) and hash
  verification (#13) give every step of R-MOVE-ORDER. A `mailbox_moves` table
  is added then; nothing in 1.0 changes.
- **HA (1.2.0):** edges are stateless apart from the Postfix queue and keep
  routing and authenticating on their replica without control for at least 5
  days (section 5a); more edges
  mean more MX and A records. Dovecot 2.4 removed the director and the
  replicator (upstream, `2.3-to-2.4.md`), so store HA cannot rely on Dovecot
  replication; the single-host routing entry can become a list (primary,
  standby) without changing the edge contract. Postgres
  replication is 1.2.0 work.

## 12. The 1.0 feature scope mapped to roles

| Feature (from #2) | Role and component | Milestone |
|---|---|---|
| Domains, alias domains, mailboxes with quota, aliases, catch-all, send-as rules | control (data), edge socketmap (Postfix), store userdb (quota) | 0.2.0 |
| Per-protocol access (IMAP, POP3, SMTP submission, ManageSieve, DAV), app passwords limited to single protocols | edge `nuntius-edge`: Lua verify and SASL for IMAP, POP3, SMTP, ManageSieve; HTTPS front for DAV (section 4a) | 0.2.0 (IMAP, POP3, SMTP submission) / 0.4.0 (ManageSieve, app passwords) / 0.5.0 (DAV) |
| Inbound SMTP, submission to Nuntius mailboxes, IMAP and POP3 through the edge to the mailbox's store | edge (Postfix, Dovecot proxy, `nuntius-edge`), gates, store | 0.2.0 |
| Automatic placement | control (section 2) | 0.2.0 |
| Public certificates from Let's Encrypt (TLS-ALPN-01 on 443) | control (ACME client), edge (challenge, certificates) | 0.2.0 |
| KEK export and restore, and the first-start warning | control (section 8) | 0.2.0 |
| Outbound delivery to the internet (0.2.0 defers external recipients) | edge Postfix over `edge-public`, with `unbound` and DKIM | 0.3.0 |
| Per-mailbox Sieve prefilters | control → agent → store `sieve_before` | 0.4.0 |
| The folder `Junk`: one fixed Sieve script in the Dovecot image files mail with the filter's mark there | edge (removes a sender's mark), filter (sets it), store (sorts) | 0.3.0 |
| Sieve scripts of users on the store, ManageSieve, internal submission (Sieve redirects, vacation; control's notifications: section 14, Known gaps) | store, edge | 0.4.0 |
| Vacation and filters through SOGo | groupware via edge ManageSieve → store | 0.5.0 |
| rspamd with Bayes, DKIM signing per domain, ClamAV, olefy, delay of doubtful mail, DNS blocklists | filter (the edge gate brings it the mails; Valkey and `unbound` beside it) | 0.3.0 |
| Quarantine | filter → control (`refused_mails`): the filter's rule posts a copy of a refused mail through its gate to the control gate ([the way in](#the-way-in-for-refused-mail)), and control encrypts it under a quarantine key derived from the key-encryption key. Control → edge: the pieces of a mail that the operator released | 0.3.0 |
| Notifications about quarantined mail | control, over the internal submission relay | 0.4.0 |
| A validating resolver | `unbound` per role (edge, filter, control) | 0.2.0 (control, only for the ACME issuer) / 0.3.0 (edge and filter, every name) |
| Journaling copies (BCC maps per sender and recipient, also for alias domains) to an archive over a transport map | edge socketmap | 0.6.0 |
| MTA-STS policies per domain | edge HTTPS front publishes each domain's policy; outbound, `nuntius-edge`'s TLS-policy socketmap (`smtp_tls_policy_maps`) enforces receivers' MTA-STS policies, with no new component (M3, 6816994463) | 0.4.0 |
| Autodiscover and autoconfig | edge HTTPS front | 0.4.0 |
| Outbound TLS policy | edge socketmap `smtp_tls_policy_maps`, DANE through `unbound` | 0.4.0 |
| Admin login with TOTP and passkeys | control | 0.4.0 |
| Brute-force bans | edge (`nuntius-edge`, in memory); the agents carry them between edges through control | 0.3.0 |
| Mail stored encrypted at rest | store (mail_crypt), control (key-encryption key) | 0.2.0 |
| Mailbox deletion with a grace period | control (state) → the store's agent deletes after `delete_after` | 0.6.0 |
| Logs kept at most 30 days | journald driver and host retention; `audit_log` purge | 0.6.0 |

The milestone column follows the milestone descriptions.

**Not in 1.0** (from #2): ActiveSync, domain admins for customers, relay
hosts, IMAP sync jobs, Pushover, OAuth/SSO, disposable aliases, domain-wide
footers.

## 13. Security properties

The five properties of #1's maintainer decisions (item 3; listed in
`.claude/agents/reviewer.md:24-29` at `46ebffe` of the earlier repository) were approved
"to be refined with #2". The maintainer approved this refinement (M2,
6816994463); it replaces the unrefined wording and is binding for
reviews. The bold parts are the refinement.

1. No open relay; **`nopassword` is never returned on a socket a SASL client
   uses (measured open relay); internal submission is reachable only through
   the edge's gate, never relayed for Docker subnets**.
2. No access across mailboxes or customer groups; **send-as and alias
   domains stay inside the group**.
3. A routing, store **or filter** failure delays mail and never bounces or
   misdelivers it; **a store answers 4xx for a user it does not hold and for
   a full mailbox; the edge never stores mail and never answers 5xx for a
   recipient; only Postfix's RCPT check rejects unknown or disabled
   recipients**. This holds within queue
   lifetimes: the edge keeps deferred mail 7 days (30 in 0.2.0; maintainer, 2026-12-24).
   After the update from 0.2.0, mail that has waited longer ends when its next try
   fails. Mail refused with 4xx follows
   the sender's queue lifetime. **A mail that the filter marks as doubtful goes to the
   folder `Junk` of the mailbox, never away: if the script that sorts it is missing or
   fails, the mail is in the inbox, or it waits** (pklnx/nuntius#162).
4. Secrets and keys stay protected; **each server receives only the secrets
   of its roles; the edge's auth sockets are unix sockets shared only by the
   edge's Dovecot and Postfix; no internal listener relies on an
   application's own client-certificate check: every listener another role
   reaches sits behind that role's gate, which admits only its purpose's
   anchor (section 5a); no role but control and groupware reaches Postgres; no
   container gets the Docker socket**.
5. Deletion and retention affect only the intended data.

M2 also decided the ban behaviour on Valkey loss: fail open with the
per-edge counter. Since pklnx/nuntius#161 that counter is the only one (section 6).

Local public mail TLS state is described in [Public mail TLS state](public-tls.md).
Optional account/challenge/mail keys are sealed separately from the six-name
internal PKI, with exact immutable version references and independent T/epoch.
Control answers each edge over the agent API, and the agent asks on every pass. `serve` has
an ACME worker that gets and renews the certificate (pklnx/nuntius#98) once an operator
has configured it. It reaches the issuer over `control-egress`, asking a
validating resolver that knows only this name (pklnx/nuntius#102). Docker cannot limit
where that network leads: a taken-over control process could reach the host and
its local network, unless the operator loads `deploy/control/egress.nft`
([Public mail certificate](../operations/tls.md#limit-controls-way-out)).
The existing resource limits and all-role arithmetic are unchanged.

## 14. External services the architecture implies

None is added by #2, which is a document. Each is approved by the maintainer
in the plan of the milestone that first uses it (a new external service needs
the maintainer's OK):

- Let's Encrypt ACME (certificates): approved for 0.2.0 (#93).
  TLS-ALPN-01 on 443. Only the ACME client on control talks to
  `acme-v02.api.letsencrypt.org`, over `control-egress` (pklnx/nuntius#102). CI uses a
  pinned Pebble image on an internal network, without internet, and trusts
  its CA only in CI;
- the name servers of the internet (DNS): approved for 0.3.0 (pklnx/nuntius#8), on by
  default. `edge-unbound` and `filter-unbound` ask the root servers, the
  registries and the name servers of the domains in question; these see the
  server's address and the name. No provider's resolver stands in between, and
  without a question nobody is asked (pklnx/nuntius#158). CI asks test zones on an internal
  network;
- ClamAV signature updates: approved for 0.3.0 (pklnx/nuntius#8), always on.
  `filter-freshclam` asks `database.clamav.net` over HTTPS and `current.cvd.clamav.net` over
  DNS, 12 times a day. The server sees the server's address, ClamAV's version, the kind of
  system and freshclam's random number. CI asks a test server;
- rspamd map updates;
- DNS blocklist providers: off by default, each switched on by its name (pklnx/nuntius#8, #165).
  `filter-unbound` asks the name servers of the list; these see the server's address and the names
  in [block lists](#block-lists). CI asks a test server;
- GHCR and the upstream image registries (#5).

1.0 enforces receivers' MTA-STS policies outbound (M3, 6816994463),
so `nuntius-edge` fetches their policies over HTTPS from the recipients' own
domains, through the edge's egress network, like SMTP itself (0.4.0). This
adds no third-party service.

### Known gaps

The approved plan leaves these open; the reviews of PR #36 (first
review, F1, F2 and its delta review; second review, follow-up)
found them, and #94 (plan) added the entries on quarantine
notifications and rehash write-back. This
document does not design the fixes. The plan of the milestone named in each
entry must close it.

Closed: the gate server certificate gap, by #96 (sections 4, 5 and 5a); quarantine
notifications, which come with internal submission in 0.4.0 (maintainer, 2026-12-26).

- **SOGo has no gated path to the edge's IMAP, ManageSieve and submission**
  (0.5.0). Section 4a has SOGo log in "through the edge" with tokens, but the
  groupware role has no egress network, the edge's public ports pass no gate,
  and the edge gate's only listener is internal submission (section 5a).
  0.5.0's plan must add a path and must not route SOGo's submission through
  the unauthenticated internal relay, which would let any groupware container
  send with any sender (security property 1).
- **The edge has no gated path to the control admin UI** (0.4.0, which
  builds the admin login). Half of it is done: `edge-front` has port 443 and would pass
  the connections on without opening them (pklnx/nuntius#220). The listeners of the edge's and
  control's gates for them are still missing (section 5a), so it closes them.
- **Rehash write-back** (0.2.0, #98 and #99). Section 4 has `nuntius-edge`
  rehash a password on login, but no endpoint carries a hash from an edge to
  control (section 5). Those plans design that
  path with section 4's compare-and-swap. They state what a compromised edge
  gains from it, and bring that risk to the maintainer before it ships.
- **Mailbox deletion has no mechanism that fits the stated privileges**
  (0.6.0, security property 5). Section 12 has the store's agent delete after
  `delete_after`, but role containers mount the agent's volumes read-only,
  the agent writes only configuration volumes (section 5), and
  `doveadm_allowed_commands` allows no delete command. 0.6.0's plan must
  choose and justify a mechanism.
