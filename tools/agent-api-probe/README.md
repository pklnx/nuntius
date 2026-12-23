# Native control API fixture

`scripts/agent-api-boundary-test.sh` builds this helper with mode0555 and runs
the verified Nuntius image in the existing synthetic Compose project. It creates
four disposable filter servers, obtains their real one-use tokens through the
operator CLI, and removes those servers on exit. No store is activated. The
script runs after the original gate tests and preserves their assertions.

The public service anchor is extracted by a separate network-none helper.
Client helpers mount only that public certificate and their executable. Their
P-256 keys remain in memory; tokens travel on standard input and are never
printed. Existing join verification checks the token pin, current service list,
server leaf and matching client key; the probe additionally verifies the issued
agent leaf against its returned anchor/list and server ID.

Both address families exercise real mesh7401 bootstrap and mesh7400 mTLS gate
forwarding. Since the configured gate target uses IPv4, separate helpers in the
actual gate namespace also send a valid PROXY leaf to each8081 address. Checks
cover one-use403, manifest identity, bundle length/SHA-256/ETag, conditional304,
unassigned store403, listener route separation404 and unknown-release426.
Untrusted neighboring containers must be disconnected on8081/8082; even the
trusted gate source is disconnected on8081 without PROXY. Successful TCP
connection is required before a disconnect counts; timeout does not count.

Every command and read is bounded. Helpers use128MiB/2CPU/pids32, read-only
filesystems, no capabilities and no new privileges. These are test helper
limits, not control-service resource acceptance. The separate API resource
harness measures the actual256MiB control workload. Local client tests only
prove status preservation and response bounds; native boundary acceptance
requires the complete Compose CI execution.
