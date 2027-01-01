# Agent publication primitives

The [agent command](agent.md) consumes these primitives, applies the Dovecot sets
and reports what it observed; control activates a store after a healthy report
([Store activation](agent-api.md#store-activation)).

This is #98 part 3 (#135). It supplies local observation and durable file
primitives. The desired-state API, agent command, publisher, role renderers,
reloads and store activation belong to subsequent parts. It does not implement
rehash, transfer credentials, create a network listener or add privileges.

## Applied gate status

Each gate owns `/var/lib/nuntius/gate-status/status.sock` in its separate
`control-gate-status`, `store-gate-status` or `edge-gate-status` volume. The image
creates the mountpoint as uid 65532, mode 0700; the gate creates the socket as
mode 0600. The gate mounts only its own status volume RW. The future local agent
mounts the status volumes for its managed gates RO. No other production
container mounts them. The native Compose helper is a synthetic agent consumer
at uid 65532 with a RO mount; this part adds no agent service.

`GET /status` is the only accepted request: no query, body, transfer encoding,
HEAD or mutation method. There are at most four admitted raw connections and
two active handlers, no keepalive, a one-second header deadline and an absolute
two-second connection/write deadline. Responses are at most 4096 bytes. Status
admission is separate from forwarding admission. Readers load an immutable
observation without the gate's listener lock or filesystem reads.

Schema 1 has exactly these fields:

| Field | Meaning |
| --- | --- |
| `schema` | Integer 1 |
| `role` | `control`, `store`, `edge`, or `filter` |
| `ready` | All required applied listeners/material are ready now |
| `applied_generation` | Local uint64 counter, or null before first apply |
| `material_sha256` | Lowercase public-material digest; empty for edge |
| `routes_sha256` | Lowercase route digest; empty for the other roles |
| `trust` | Sorted array of active anchor/list receipts; empty for edge |
| `refusal_code` | Empty, `waiting`, `target_refused`, `not_listening`, `expired`, or `stopped` |
| `mail` | Way of mail to the filter: `ready`, or in words why mail waits, for example `no filter gate answers`. Empty for control and store, and for an edge without a filter. For edge it does not change `ready`. New in 0.3.0: an agent and a gate of different releases refuse each other's status, in both directions, until both containers are replaced |

Each trust receipt has exactly `anchor`, `anchor_sha256`, `list_sha256`,
`number`. Fingerprints are SHA-256 of the certificate DER and signed CRL DER.
The CRL number is a decimal string (empty if no list was accepted). Material
SHA-256 hashes compact Go JSON of `{leaf_sha256,trust}` in that field order;
leaf SHA-256 covers the served leaf DER, and trust is sorted by anchor name.
It never hashes or exposes a private key. Routes SHA-256 hashes compact Go JSON
of validated `gate.Route` values sorted by port (`Port`, `Remote`, `Store`,
with `Remote` rendered by netip); an empty route set is `[]`.

The observation advances only after the actual material pointer and listener
transition. Refused candidates retain the previous counter/digests but return
ready=false. Bind failure, missing current counter, absent material and expired
leaf/list cannot acknowledge a target. Time is checked on each status read,
even if the expiry callback has not run. The consumer must compare **ready,
expected local counter and expected digests**, never only ready or HTTP200.
Existing `/healthz` liveness compatibility, including HTTP200 waiting, remains.
Status does not claim a logical publication G: its counter is volume-local.

## Durable journal and counters

`internal/agent.OpenJournal` pins and exclusively locks a private 0700 directory
owned by the process uid (65532 in the image). `journal.json` is 0600, canonical
fixed-schema JSON, at most 64 KiB. A durable `initialized` marker prevents an
absent journal from resetting existing high-water. Unknown files/fields,
duplicates, missing/null fields, identity mismatch and malformed values refuse
recovery. Both marker and journal temporary names are fixed and bounded.

The journal stores the deployment's existing 32-lowercase-hex identity (the
16-byte PKI identity, as in the edge contract), positive signed server ID,
highest logical G and role digests, nonempty history, pending G, fixed-volume
reserved counters/staged/applied bits, certificate fingerprints, held
anchor/list fingerprints and numbers, and a closed error code. There are no
master passwords, mail_crypt/private keys, response bodies, paths or log text.
A detached state copy cannot mutate held state. Update refuses rollback,
conflicting same-G digests, nonempty-history reset, reserved-counter decrease,
and same-anchor list rollback/conflict. Unprepared anchor changes refuse.
Postfix/Unbound may record a reserved/written counter but cannot set Applied: the
watcher has no acknowledgement, and future reports must use applied=null.

Logical G is 1..MaxInt64. Local writer N is an independent uint64 bounded by
9999999999999999999. `gatebundle.NextGeneration` computes
`max(on_volume+1, reserved_high_water+1, G)` and refuses exhaustion before
writing. `gatebundle.ReadCounter` is the one parser of an agent-written
`generation`: the preflight, the gate writer and the Postfix writer use it, and
it refuses 0. `WriteWithFloor` validates/encodes the bundle, pins/locks the output
volume, checks its counter and calls the journal reservation callback **before
any output change**. Only a successful durable reservation permits publication.
`PublishWithFloor` is the same primitive for already validated `egress.json`;
its caller must use the gate's shared route validation before publication.
Control's existing `Write` entry point and historical pending-marker recovery
are unchanged. The agent entry point never uses a timestamp to repair a counter.

Retry reserves a greater N. For the gates, a missing/corrupt counter beside output or a prior
reservation explicitly refuses recovery; this includes an interrupted very
first publication that never installed its counter. This conservative refusal
never reuses N or guesses whether a prior write reached consumers. The Postfix
volume differs: its content is derived and its number stays above the reserved
one, so a missing `generation` is written again, with a WARN
([agent](agent.md#postfix-writer-pklnxnuntius41)). After an
ambiguous journal write/fsync failure the current Journal is poisoned; close and
reopen to inspect durable state before another attempt. Restoring both disks is
not claimed rollback-proof. A lost identity is replaced by a
rejoin ([agent](agent.md), pklnx/nuntius#12), which starts a new journal.

## File publication and recovery

`internal/privatefile` opens every parent component with no-follow directory
semantics and pins the final directory descriptor. Fixed names resolve relative
to that descriptor even if an ancestor pathname is swapped. The final parent
must be owned by the writer and exactly 0700. The separate `OpenDovecot`
entry point requires exactly 0750 and group 61143 for the already approved service
consumer; writes set that group using the agent's existing supplemental group
permission. It accepts only file mode 0440 and cannot open a private
journal/gate directory. A file must be regular, singly
linked, owned by that uid, with its exact prescribed mode. Symlinks, FIFO,
devices, unsafe parents, unexpected files, short writes, disk-full, failed
fsync and failed rename refuse. Reads are bounded and nonblocking. No recursive
cleanup is used. Only known owned regular temporary files may be replaced.

Publication creates an exclusive same-filesystem temporary, enforces mode,
checks the complete write, fsyncs the file, renames it and fsyncs the directory.
Gate publication durably installs `publication.pending`, publishes the complete
bundle/routes, publishes `generation` last, then removes and syncs the marker.
Each file is old-complete or new-complete after an interruption. This is not a
cross-file/container transaction: consumers apply only a complete validated
candidate, and the future agent must not reload/report applied after a partial
failure. No mailbox data is touched.

Tests inject every file creation/write/file-fsync/rename/directory-fsync stage,
short write and ENOSPC, then reopen and recover. Gate tests interrupt reservation,
marker, content, generation and marker removal; journal tests reopen durable
floors and refuse conflicting state. Existing control publication recovery and
watcher contracts remain required. Native image/Compose tests check actual
socket ownership, intended-only mounts, RO consumers and status polling with
accepted/stalled forwarding sessions. Existing gate 32 MiB/GOMEMLIMIT 24 MiB/GOMAXPROCS 2/pids64
limits stay unchanged (the edge gate has 224 MiB since pklnx/nuntius#160 and the store gate 128 MiB since pklnx/nuntius#143); the agent has 96 MiB/GOMEMLIMIT 24 MiB/GOMAXPROCS 1/pids64.

All five architecture security properties remain binding: no relay/nopassword
change; no mailbox/group projection change; forwarding failures still defer
within existing queue lifetimes; no additional keys, credentials, network paths
or Docker socket; and cleanup affects only the writer's derived temporary files.

The native primitive fixture also exercises the typed Dovecot writer as uid
65532/group 61143: a 0750 directory, 0440 regular output, exact group checks and
read-only reopen/write refusal. This synthetic writer check does not claim the
future Dovecot consumer's own volume integration is complete.
