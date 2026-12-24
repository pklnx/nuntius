#!/bin/bash
# Actual API TCP writers plus publication (sizes: resource-sizes.sh)/hash/export/operator overlap.
# Image/network/database belong to the calling synthetic Compose fixture.
set -euo pipefail
# shellcheck source=scripts/resource-sizes.sh
. "$(dirname "$0")/resource-sizes.sh"
: "${AGENT_API_IMAGE:?verified Nuntius image ID required}"
: "${AGENT_API_NETWORK:?existing control-private network required}"
: "${AGENT_API_PROJECT:?fixture namespace required}"
: "${TEST_DATABASE_URL:?synthetic test database URL required}"
: "${CONTROL_GOMEMLIMIT:?actual Compose control Go memory limit required}"

api_resource_tmp=$(mktemp -d)
api_resource_name="${AGENT_API_PROJECT}-api-resource"
cleanup_api_resource() {
 docker rm -f -v "$api_resource_name" >/dev/null 2>&1 || true
 if [ -f "$api_resource_tmp/api-test" ]; then unlink "$api_resource_tmp/api-test"; fi
 if [ -f "$api_resource_tmp/nuntius" ]; then unlink "$api_resource_tmp/nuntius"; fi
 if [ -f "$api_resource_tmp/check-output" ]; then unlink "$api_resource_tmp/check-output"; fi
 if [ -f "$api_resource_tmp/output" ]; then unlink "$api_resource_tmp/output"; fi
 rmdir "$api_resource_tmp"
}
trap cleanup_api_resource EXIT
chmod 755 "$api_resource_tmp"
CGO_ENABLED=0 GOOS=linux go test -c -trimpath -o "$api_resource_tmp/api-test" ./internal/agentapi
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$api_resource_tmp/nuntius" ./cmd/nuntius
go build -trimpath -o "$api_resource_tmp/check-output" ./tools/check-agent-api-resource
chmod 555 "$api_resource_tmp/api-test" "$api_resource_tmp/nuntius"
echo "agent API resource architecture: host=$(uname -m) go=$(go env GOARCH)"
# Allocation accounting is intentionally measured without race instrumentation;
# the unchanged race suite still exercises parser/count/ownership semantics.
go test ./internal/edgereplica -run '^(TestReplicaMaximumMailboxDecodeMemory|TestReplicaRejectsOverclaimedCountsBeforeReservation)$' -count=1 -v
if timeout 240 docker run --name "$api_resource_name" --pull never \
 --network "$AGENT_API_NETWORK" --cap-drop ALL \
 --security-opt no-new-privileges:true --user 65532:65532 --read-only \
 --memory 256m --memory-swap 256m --cpus 2 --pids-limit 128 \
 --tmpfs /tmp:rw,noexec,nosuid,size=64m,mode=1777 \
 --env TEST_DATABASE_URL --env CI=true --env GOMAXPROCS=2 --env GOMEMLIMIT="$CONTROL_GOMEMLIMIT" \
 --env NUNTIUS_RESOURCE_SIZE --env NUNTIUS_AGENT_API_RESOURCE_NATIVE=1 --env NUNTIUS_TLS_RESOURCE_CLI=/nuntius \
 --entrypoint /api-test -v "$api_resource_tmp/api-test:/api-test:ro" -v "$api_resource_tmp/nuntius:/nuntius:ro" \
 "$AGENT_API_IMAGE" -test.run '^$' \
 -test.bench '^Benchmark(AgentAPI|PublicTLS)Overlap$/^edges-64$' \
 -test.benchtime=1x -test.count=1 -test.timeout=180s -test.v 2>&1 | \
 "$api_resource_tmp/check-output" >"$api_resource_tmp/output" 2>&1; then
 api_status=("${PIPESTATUS[@]}")
else
 api_status=("${PIPESTATUS[@]}")
fi
# The checker retains at most 256 KiB of raw output plus a fixed bounded error.
# This also applies on runner failure. A missing,
# skipped or incomplete workload must fail even when Go and Docker exit zero.
cat "$api_resource_tmp/output"
api_runner=${api_status[0]}
api_evidence=${api_status[1]}
api_state=$(docker inspect -f '{{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}' "$api_resource_name" 2>/dev/null) || api_state=unavailable
if [ "$api_runner" != 0 ] || [ "$api_evidence" != 0 ] || [ "$api_state" != '0 false 0' ]; then
 echo "FAIL agent API resource: runner=$api_runner evidence=$api_evidence exit/oom/restarts=[$api_state]" >&2
 exit 1
fi
api_limits=$(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.MemorySwap}} {{.HostConfig.NanoCpus}} {{.HostConfig.PidsLimit}}' "$api_resource_name")
if [ "$api_limits" != '268435456 268435456 2000000000 128' ]; then
 echo "FAIL agent API resource: unexpected runtime limits [$api_limits]" >&2
 exit 1
fi
docker rm -v "$api_resource_name" >/dev/null
echo "ok agent API resource: size=$NUNTIUS_RESOURCE_SIZE, real slow TCP readers and64-edge hash/export/operator overlap under256MiB/2CPU/pids128"
