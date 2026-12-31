# Protection compatibility investigation

This is an **incomplete, fixture-only investigation** for
#126, part 1 of
#122. It enables no production
protection path. The parent plan remains blocked on its maintainer decisions,
0.2 dependencies, the remaining investigations and independent review.

## Reproducing the bounded fixtures

The scripts in `scripts/testdata/protection/` use only synthetic messages and
local fake peers. They start pinned existing images with `--pull never`,
`--network none`, a read-only root filesystem, bounded tmpfs and owned container
names. Peers share that isolated network namespace; there are no published
ports, host network, Docker socket mounts or runtime provider requests.
Postfix retains only the five capabilities its existing image requires.

Supply a private scratch directory and verified own image IDs. Obtain those IDs
through the repository's existing `check-image-pins -verify-built` path; these
scripts do not build images or treat mutable tags as provenance. `lab.py`
records commands, actual output, failures and assertions in `evidence.jsonl`.
It reserves every message before dispatch and permits at most 100 inputs.
SMTP messages are at most 64 KiB; the raw clamd stream-bound probe is exactly
64 KiB + 1 byte. Logs, fixture files, journals and conservative copies count
against 200 MiB. At least 5 GiB of free disk is required. Test-only compiler caches are
excluded from the fixture-data total. Raw scanner probes count in the same input ledger. Nine historical probes
were initially present only in command evidence and were explicitly backfilled;
the exploratory ledger was never reset.
Each independent complete validation or CI invocation uses a new private
scratch and its own ledger under the same bounds. The original exploratory
ledger and later source-validation ledgers are reported separately; a new run
does not reset or extend the allowance of an earlier run.

```sh
PROTECTION_SCRATCH=/absolute/private/scratch \
  python3 scripts/testdata/protection/test_srs.py
python3 scripts/testdata/protection/valkey_lab.py --scratch /absolute/private/scratch
python3 scripts/testdata/protection/rspamd_lab.py --scratch /absolute/private/scratch \
  --olefy-image sha256:<verified-image-id>
python3 scripts/testdata/protection/smtp_lab.py --scratch /absolute/private/scratch \
  --olefy-image sha256:<verified-image-id> --postfix-image sha256:<verified-image-id>
python3 scripts/testdata/protection/reload_lab.py --scratch /absolute/private/scratch \
  --olefy-image sha256:<verified-image-id>
python3 scripts/testdata/protection/scanner_lab.py --scratch /absolute/private/scratch \
  --olefy-image sha256:<verified-image-id>
python3 scripts/testdata/protection/olefy_lab.py --scratch /absolute/private/scratch \
  --olefy-image sha256:<verified-image-id>
python3 scripts/testdata/protection/gate_lab.py --scratch /absolute/private/scratch \
  --olefy-image sha256:<verified-image-id>
```

`--cases` on `rspamd_lab.py` selects named cases for focused counterproofs.
Every lab cleans only its own containers, including anonymous volumes.
Synthetic source files mounted into unprivileged containers must be readable;
the recovery host's restrictive umask exposed this before the fixture files
were explicitly set to mode 0644. Fixture TLS keys are disposable and generated
outside the repository; their mounting is not a production key-isolation proof.

## Actual versions and provenance

The recorded local image executions report:

| Component | Actual executable/source |
| --- | --- |
| rspamd | `4.3.1` (it prints `4.3.1-dev`, `git.73b8fe1d6`). The first runs had 4.3.0; all results are the same with 4.3.1 (pklnx/nuntius#160). The template now pins 4.3.3; CI runs these fixtures with it |
| Valkey | `9.2.1`, jemalloc 5.3.0 (`valkey-server --version` of the pinned image, #52) |
| ClamAV and freshclam | `1.4.7` |
| Postfix | `3.10.13` |
| Unbound | `1.26.2`, validator module compiled in |
| olefy / oletools | olefy `9c01c571f11da1a41dda33b75e46d45d303270e4`; oletools `0.60.2` |

The actual olefy file hashes to the repository's checked source listing.
The current checker reverified the retained Postfix, Unbound and olefy build
metadata before their use. The upstream references are pinned in `lab.py` and
match the repository's image pins. A version printed by a Debian base image
alone is not used to establish the packaged daemon version.

## Milter and durable completion

The actual rspamd proxy/worker exposes these milter outcomes:

| Fixture | Observed terminal result |
| --- | --- |
| Clean | ACCEPT |
| Direct reject | Reply code `554 5.7.1` |
| Native quarantine action | QUARANTINE followed by ACCEPT |
| Stock exporter 202 or invalid receipt body | ACCEPT |
| Stock skipped selector or formatter | ACCEPT |
| Stock HTTP request cannot be scheduled | ACCEPT |
| Stock 503 or timeout without competing verdict | Temporary failure |
| Competing DISCARD followed by stock exporter 503/defer | DISCARD remains terminal |
| Fixture awaited, validated committed receipt | DISCARD |
| Fixture missing/invalid/202/503/lost/timeout receipt | Temporary failure |
| Mixed local/external quarantine disposition | Temporary failure, no intake request |

These observed stock-exporter results are **incompatibilities**, not acceptable
production behavior. Its callback accepts 200/201/202/204 without validating the
body; its HTTP request return value is ignored. `defer=true` cannot override
every competing terminal action. A future completion hook must own the terminal
decision and validate the exact committed operation/digest receipt. It cannot
combine an independently chosen DISCARD with a best-effort exporter.

Removing the mandatory completion hook makes the actual image accept a
quarantine-intended message without contacting intake. Removing only the stock
exporter leaves the awaited fixture hook able to commit and DISCARD. A trusted
generation admission check must prove the mandatory hook is installed before
dispatch; module absence cannot be repaired by that absent module itself. `X-Fixture-*` headers are explicit test controls, **not trusted identity**
and not the future edge-origin operation interface.

Actual Postfix tests record clean `250`, reject `554`, committed quarantine
`250`, and missing/failed/ambiguous receipt `451`. A pending-intake signal proves
the SMTP operation has not completed before release. The fake intake fsyncs its
small row journal before its receipt; that commit precedes SMTP success and
actual milter DISCARD. Quarantine and failure paths have zero sink deliveries
and empty ordinary/hold queues after the transaction. This fake journal does
not establish PostgreSQL atomic fanout, encrypted persistence, replay lifetime
or retention semantics. The parent targets `550 5.7.1` for direct rejection;
the observed stock `554` requires an explicit production reply mapping.

## Reload behavior

The pinned image contains `rspamadm` and `rspamd`. The fixture starts the actual
master as PID 1 with a read-only bind of an owned configuration directory.
The host fixture coordinator stages and validates a candidate using
`rspamadm configtest`, atomically replaces the configuration and sends master
SIGHUP. An actual worker on-load acknowledgement and scan result identify the
new generation. Worker PIDs change.

Invalid syntax is refused before activation, leaving the last good generation
serving. A syntactically valid, unbindable worker address produces a runtime
bind failure; the fixture coordinator restores a valid configuration and
signals again, then verifies its generation. This demonstrates the explicit
rollback path. It does not prove an agent implementation or uninterrupted
availability. A second fixture holds an actual old-generation HTTP scan at
intake, reloads, observes old and new worker PIDs simultaneously, scans the
new generation, then releases and completes the old scan. Functional overlap
is established. Its native 512 MiB peak remains unmeasured locally.

## Shared-state observations

The actual Valkey fixture uses default-user-off ACLs, separate `filter:*` and
`edge:*` namespaces, a narrowly named synthetic operator, AOF and
`appendfsync always`. Cross-prefix access, configuration/admin commands,
channel crossover and script-mediated namespace access are denied.

The candidate Lua transaction atomically checks all selected domain buckets,
debits all or none, and records the operation digest. Equal retries do not
debit again; changed digests conflict. A mismatched or missing ready generation
is distinct from an available empty database. Actual noeviction OOM, stopped
server and persisted restart are separate observations. AOF restores records
and readiness, but **does not restore the SCRIPT cache**: reload the known
script after NOSCRIPT, then verify the unchanged operation ledger. A restored
or cold generation must be explicitly re-armed.

This candidate is not the production token-bucket policy or the final rspamd
ACL. Actual enabled Bayes learning/classification, greylist and rate modules
were captured under `~filter:*`, with no wildcard escape. Observed data/script
commands are `SCRIPT LOAD`, `EVALSHA`, `MGET`, `SETEX`, `HGET`, `HMGET`, `HSET`,
`HINCRBY` and `SADD`; `AUTH` is connection setup and observer `ECHO` marks the
capture boundary. `MONITOR` and `ACL LOG` belong only to the fixture observer.

The stock modules are incompatible with the strict role prefix: Bayes stats
passes `0` as a script KEY, Bayes cache passes an unprefixed message hash, and
ratelimit passes timestamps/numbers as KEYS. Actual Valkey rejects those
EVALSHA calls before script execution. Bayes learns/classifies other prefixed
records and greylist writes SETEX, but this is not a fully functioning policy.
No broader ACL was granted. A reviewed upstream/derivative change separating
real KEYS from ARGV is needed before parent enablement; the remaining internal
commands of blocked scripts are source inventory, not successful runtime use.

Actual uploaded script SHA1s:

| Script | SHA1 |
| --- | --- |
| bayes_cache_check.lua | dbebb993989c5ae298286161cce9eb52c6ac25c3 |
| bayes_cache_learn.lua | 8ce83b3ce6141094e4830647781d3da79e1e640e |
| bayes_classify.lua | 87ec87e5561722b87971e31ab527bce928502441 |
| bayes_learn.lua | b0cbadf6adbc9d039634135035c95b4ef86e6989 |
| bayes_stat.lua | 67446449f5ec67766385ef6de3ceaf77137aef46 |
| ratelimit_check.lua | 7d3ab3ff75b06bdb817a37a9522fcc9cecff3613 |
| ratelimit_cleanup_pending.lua | cd653186a50918be9389f99095e2e34625004596 |
| ratelimit_update.lua | 78b08f256c90b013d150545c3b029ae2637b1d18 |

## Scanners and update paths

Actual clamd accepts the bounded clean stream, reports a signature match only
after update, returns OK for empty content, and returns an error for an
over-limit INSTREAM. Empty OK does not establish required-message coverage.
The fixture uses tiny synthetic unsigned custom signatures, never downloaded
official signature databases or real malware.

Actual freshclam runs `--update-db=custom --no-dns`, with both mirror and custom
URL restricted to a local fake server in the isolated namespace. It follows a
local redirect, validates the custom database and sends NotifyClamd; the new
marker then becomes detectable. This does not substitute for official CVD
signature authenticity or full-database reload memory measurements.

Pinned freshclam source follows at most three HTTP redirects. Official mirror
selection includes `https://database.clamav.net`, `/main.cvd`, `/daily.cvd`,
`/bytecode.cvd`, and versioned `/<database>-<version>.cdiff` updates. TXT
update information uses the configured DNSDatabaseInfo host (default
`current.cvd.clamav.net`), with `<database>.cvd.clamav.net` fallback for
additional databases; hostname connections also need A/AAAA resolution.
PrivateMirror disables that official DNS update-info path. Custom database
URLs and redirect destinations are configuration-dependent. The measured
local HTTP redirect/custom NDB path is not a TLS, signed-CVD or arbitrary
redirect authorization test. Optional future module feeds are not enabled
or authorized by this inventory.

The existing Unbound image config uses only `iterator`, refuses outside names
and has no validator/trust-anchor activation. The tested image contains neither
`unbound-anchor` nor `unbound-host`. Upstream 1.26.2 anchor source names
`https://data.iana.org:443/root-anchors/root-anchors.xml` and
`/root-anchors/root-anchors.p7s`, resolves A/AAAA, verifies the signed anchor
material and can use root DNSKEY queries/RFC5011 state. The exact-image local
fixture resolves fake A/AAAA/TXT over IPv4 and IPv6 with iterator only, without
an AD assertion; an explicit validator rejects an unsigned zone carrying a
synthetic trust anchor with SERVFAIL. Missing auto-trust-anchor-file aborts
startup. Actual signed bootstrap/refresh cannot run in the current image
because the updater binary is absent. A checked derivative decision and
signed bootstrap/refresh evidence remain parent blockers. No fabricated valid
signature substitutes for that missing executable.

Actual olefy rejects malformed protocol input, reports `File too small` for
empty/small inputs, and parses the generated benign OpenXML document with
`json_conversion_successful=true`, no macros and oletools version 0.60.2.
Success output need not include a separate `return_code=0` record. Stock rspamd
oletools source treats `File too small` as clean; this cannot establish a
required Office scan. Olefy source accumulates an unbounded input bytearray and
calls blocking `Popen.communicate()` without a timeout in the asyncio callback.
A fixture-only coverage coordinator now scans the whole message plus every
decoded nonempty leaf with clamd, and every selected Office leaf with olefy.
Its bounds are 64 KiB message, 32 KiB part, 64 KiB total decoded content,
eight MIME nodes, ten ZIP entries and 64 KiB Office expansion. ZIP central
directory bounds are checked before olefy. This prototype supports generated
OpenXML, not every Office/encryption/container format.

The actual milter matrix accepts the fully scanned message and tempfails all
ten negatives: missing clamd, absent signatures (actual clamd fails startup),
missing Office engine, timeout, malformed response, excessive part size,
excessive expansion, empty part, not-selected and skipped result. The timeout
and malformed engine endpoints are explicit local fakes; clean scanning uses
the actual pinned engines. Whole-message and decoded-part digests appear in
the receipt. Empty scanner OK and partial coverage cannot become complete.
The Lua hook requires matching message digest and complete=true. This is a
candidate contract, not a deployed scanner coordinator or a repair to stock
olefy's unbounded/blocking implementation. The bound for
one file is now `images/olefy/nuntius-olevba`, and the rule that decides is
`deploy/filter/rspamd/scan.lua` ([architecture](architecture.md#the-rule-of-the-filter),
pklnx/nuntius#160). Signatures and the sender are in `sender.lua` beside it
([architecture](architecture.md#who-sends-a-mail), pklnx/nuntius#163), points in `spam.lua` and
`points.lua` ([architecture](architecture.md#points), pklnx/nuntius#165), the copies of refused mail
in `quarantine.lua` ([architecture](architecture.md#the-way-in-for-refused-mail), pklnx/nuntius#167).

## SRS and network boundary

What runs since pklnx/nuntius#166 is not this fixture: the return address has a form of its own
with a longer check, and only the envelope changes ([edge service](edge-service.md#forwarding)).

The offline SRS fixture compiles the separately pinned PostSRSd C reference
(`a20e0b646c87f13cc013dd8aa8c221283a5a06b1`) and verifies its source hashes.
The test-only reference is not a production dependency. Nine test groups cover
independent vectors, two reverse hops, repeated forwarding, separators,
timestamp wrap/expiry, the extra inner-age policy, key rotation/retirement,
null sender/local-copy preservation and 64/254-octet bounds.

Actual Postfix transport maps route local and external recipients separately.
Only the external SMTP transport uses the fixture TCP SRS generic map. Three
actual transactions prove local envelope/header preservation, external SRS
rewriting, null reverse-path preservation and distinct queue IDs despite
identical untrusted Message-ID/body. However, smtp_generic_maps also rewrites
the external From header. It is therefore unsuitable for the required
**envelope-only** SRS contract. No production daemon or upstream patch was
added. A reviewed delivery adapter in the future trusted edge process (or a
checked derivative with an envelope-only hook) is still required, with
all-recipient preflight before acceptance and no wildcard sender rewrite.

The metadata-only journal prototype generates an independent 256-bit random
attempt for `(spool incarnation, actual queue ID)`, fsyncs file and directory,
and reopens it in fresh processes to prove stable retries. A new incarnation
with the same queue ID generates a new attempt. Message-ID, body hashes and
X-Fixture headers do not allocate identity. The real-image fixture receives
the queue ID after SMTP enqueue: it **does not prove** the future trusted
pre-dispatch journal barrier, concurrent admission, crash recovery at each
boundary, queue recycling or encrypted journal integration. The parent must
supply that barrier and bounded retirement/queue-incarnation rules.

The real rspamd proxy traverses two fixed-target mutual-TLS fixture relays to
the real worker over both IPv4 and IPv6. Logs establish authenticated forwarding
on both relays for each family. These relays stand in for the not-yet-enabled
production terminating gates; they do not prove dynamic purpose/CRL checks,
role-network isolation, key confinement or native gate memory limits.

## Evidence still required

All seven issue requirements now have concrete source/runtime investigation
coverage, including negative compatibility facts, but the complete acceptance
set remains open. Native resource peaks and their counterproofs, exact-head
complete CI and independent implementation reviews are outstanding.
The fixture does not repair parent blockers: trusted pre-dispatch attempt
integration, envelope-only Postfix rewriting, stock exporter/module admission,
Valkey pseudo-KEYS, production scan bounds, signed anchor bootstrap/refresh,
full official signature database resources, or unanswered Q-M1–Q-M3.

`run_all.py --native` defines one fresh bounded invocation of all thirteen
runtime phases plus nine independent SRS test groups, a metadata-only
restart identity group, a cleanup failure group, a startup volume group and
three CPU observation and four gate readiness unit groups. Nominal input use is
67 (readiness-dependent post-update scans are additionally ledgered); the
hard cap remains 100. `scripts/protection-contracts-test.sh` takes only verified
own image IDs. It refuses an existing scratch rather than resetting a ledger.
Native startup checks actual cgroup memory/swap/CPU/PID limits, UID/capabilities,
no-new-privileges, read-only root and loopback-only network; cleanup captures
actual memory.peak/events, process exit, OOM and restart state. Short-lived
updaters/negative scanners capture peaks before exit; Valkey records a peak
before its explicit restart. Worker overlap is exercised under its actual
512 MiB cgroup. Proxy and gates have separate 128/32 MiB containers. These
native checks are implemented but **not executed on this rootless host**;
HostConfig limits and RSS snapshots do not establish enforcement. The workflow
now invokes this fixture after the existing native Compose/bundle checks on
both architectures and uploads its evidence only when the fixture ran. This
wiring still needs native execution and independent review.

### Native CPU observations

The two-CPU `cpu.max` value is an enforced cap, not a consumption measurement.
Native instrumentation additionally reads the fixed cgroup `cpu.stat` fields
`usage_usec`, `user_usec`, `system_usec`, `nr_periods`, `nr_throttled` and
`throttled_usec`. Each `native-cpu` evidence record retains actual start/end
counters, their deltas, the measured kernel-uptime interval, role, container
and phase. Required fields must be unsigned integers; missing, duplicate,
malformed or backwards counters fail observation rather than becoming zero.

| Observation | Interval |
| --- | --- |
| Every running role | Native wrapper immediately before daemon start through the pre-cleanup sample |
| Valkey before explicit restart | That process start through the existing pre-restart resource sample; restart writes a fresh baseline before the next process starts |
| Held old/new workers | Before the old pending scan through the new-generation clean scan, while the old request remains held |
| Freshclam and expected-failing empty-signature clamd | Immediately before the child process through its exit; both snapshots are emitted together before the wrapper exits |

The shared shell sampler uses `/proc/uptime` with its 10 ms resolution; no
timer, CPU counter, resource cap, concurrency or fixture timeout is reset or
changed. A zero-length measured interval retains the raw counters and deltas
but has no computed mean. Otherwise `mean_cores` is CPU usage delta divided by
elapsed microseconds. There is no new performance acceptance threshold.
Snapshots are not atomic across uptime and counters, and observations include
the wrapper and in-container probes. Overlapping phase/lifetime intervals
must not be summed as disjoint work. These are small synthetic fixture cgroup
costs, not production whole-role costs, sustained throughput or simultaneous
auth/scan/intake/reload acceptance. Actual native CPU records remain required;
local parser tests do not establish them.

The functional phase counterproof inventory is below. Each mutation changes
the fixture implementation or actual service configuration, fails the named
test semantically, and passes after exact byte restoration. It does not invert
an assertion or substitute a fake successful upstream response.

| Test entrypoint | Completed semantic counterproof |
| --- | --- |
| `valkey_lab.py` | Granting the edge ACL `filter:*` makes a denied GET succeed |
| `redis_module_lab.py` | Disconnecting the configured Redis endpoint removes actual SCRIPT/EVALSHA capture |
| `rspamd_lab.py` | Turning receipt failure into DISCARD fails the terminal check; disabling stock exporter defer also makes its 503 case ACCEPT |
| `authority_lab.py` | Changing the independent hook's committed DISCARD to tempfail fails with the exporter absent |
| `smtp_lab.py` | Turning receipt failure into DISCARD makes actual premature-202 SMTP return 250 instead of 451 |
| `reload_lab.py` | Reporting the old scan generation fails after HUP; separately suppressing the actual on-load acknowledgement fails its bounded wait |
| `overlap_lab.py` | Reporting the new generation for the held old-worker task fails after release |
| `scanner_lab.py` | Increasing clamd's INSTREAM limit changes its exact over-limit protocol response and fails the stream-bound check |
| `olefy_lab.py` | Raising actual olefy's minimum length makes the generated Office document fail required parsing |
| `coverage_lab.py` | Turning the shared required-scan exception into complete coverage makes missing Office ACCEPT |
| `gate_lab.py` | Routing the real proxy directly to the worker still scans successfully but fails the authenticated-relay evidence check |
| `srs_stage_lab.py` | Removing the external transport's generic map leaves its actual envelope sender unrewritten |
| `dns_lab.py` | Disabling the generated validator returns a real unsigned answer instead of required SERVFAIL |
| `test_attempt_journal.py` | Regenerating identity on an equal queue retry fails fresh-process equality |
| `test_lab.py` | Omitting the nonzero removal-result guard makes the real cleanup handler pass despite a simulated failed Docker removal; restoring the old volume loop fails on Docker's null metadata, and dropping declared volume mounts fails the startup check |
| `test_gate_readiness.py` | Worker-only readiness dispatches before the deliberately delayed proxy; omitting a family or accepting malformed protocol replies fails readiness checks; prior probe forwarding cannot replace a mail transaction's forwarding |
| `test_tls_gate.py` | The old two-pump relay fails the SSL ownership guard before unsafe access; terminating on plaintext FIN drops the signaled reverse TLS reply; removed idle deadline or progress reset fails bounded backpressure checks. Every owner thread and descriptor retires. |
| `test_cpu_observation.py` | Omitting required fields, using cumulative counters as deltas, accepting counter resets or accepting an extra process snapshot each fails its bounded unit test |

Each of the nine `test_srs.py` groups also has a distinct mutation: omitting
MAC field lowercasing, changing the retained SRS1 forwarding domain, rejecting
foreign separators, extending the age window, omitting inner-age validation,
dropping the previous key, rewriting local copies, removing address bounds,
or bypassing signature rejection. The independent pinned reference remains
unchanged in every proof.

Coverage failures use the same exception-to-incomplete path; reload and
overlap use the same actual worker on-load callback. These shared paths explain
the inventory's coverage, rather than claiming a separate mutation for every
assertion. Native startup attestation, peak/event/overlap limits, complete-run
orchestration and workflow failure propagation still require coordinator-owned
native proof commits and final restored CI. No production path, provider
service, schema, grant, deployment default or secret-scan setting has changed.

Cleanup accumulates nonzero Docker removal results and command exceptions,
attempts all remaining owned removals, then fails the phase. Its bounded unit
test simulates command results and a timeout; it never deliberately leaves an
actual container behind and dispatches no mail or scanner payload.

Startup accepts missing, null or empty image `Config.Volumes` as no declared
volumes; every declared path still receives a 16 MiB tmpfs. Docker inspection
in native CI run 44484100803 returned null for pinned Valkey on both
architectures, stopping the fixture before any container started. The startup
unit group captures commands from the real image decoder and `Lab.start` for
all four metadata shapes in ordinary and native mode. It checks bounded
mounts, read-only root, resource/security flags and native attestation wrapper
wiring without invoking Docker. This regression does not establish native
acceptance; both architectures still require the complete runtime fixtures.

The next native run (44486403128) completed all thirteen phases on ARM64 but
exposed a separate startup race on AMD64: worker HTTP readiness preceded the
independent proxy's milter listener. The gate fixture now waits for valid
milter negotiation and a successful `/ping` through egress, mutual TLS ingress
and worker, for both IPv4 and IPv6, before reserving or dispatching mail.
These probes send no envelope, message or scanner payload. Each probe has
bounded socket I/O; the existing readiness deadline bounds retries of probes
only. Mail is dispatched once, retains its strict terminal assertion, and must
add a new authenticated-forward event at each gate beyond readiness traffic.
Local regression uses real, deliberately delayed loopback listeners for
negotiation and simulated container/HTTP transport; it does not establish
native IPv6, TLS or cgroup acceptance. Corrected full native CI remains required.
