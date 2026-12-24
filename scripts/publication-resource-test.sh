#!/bin/bash
# Native part-1 resource fixture. Called by full Compose after verified images
# and its isolated control network exist (sizes: resource-sizes.sh). Every benchmark owns/drops its DB.
set -euo pipefail
# shellcheck source=scripts/resource-sizes.sh
. "$(dirname "$0")/resource-sizes.sh"
: "${PUBLICATION_IMAGE:?verified Nuntius image ID required}"
: "${PUBLICATION_NETWORK:?existing control-private network required}"
: "${PUBLICATION_PROJECT:?fixture namespace required}"
: "${TEST_DATABASE_URL:?synthetic test database URL required}"
: "${CONTROL_GOMEMLIMIT:?actual Compose control Go memory limit required}"

# Test-only knob: PUBLICATION_TEST_MEMORY_MIB may only LOWER the 256 MiB control
# budget (an integer from 1 to 256) to force an OOM and prove the failure
# evidence below. Unset in every real run; a value that would loosen the limit
# or is not an integer is refused.
memory_mib=256
if [ -n "${PUBLICATION_TEST_MEMORY_MIB:-}" ]; then
 case "$PUBLICATION_TEST_MEMORY_MIB" in
  '' | *[!0-9]* | 0*) echo "FAIL publication resource: PUBLICATION_TEST_MEMORY_MIB must be an integer from 1 to 256" >&2; exit 1 ;;
 esac
 if [ "${#PUBLICATION_TEST_MEMORY_MIB}" -gt 3 ] || [ "$PUBLICATION_TEST_MEMORY_MIB" -gt 256 ]; then
  echo "FAIL publication resource: PUBLICATION_TEST_MEMORY_MIB must be an integer from 1 to 256" >&2
  exit 1
 fi
 memory_mib=$PUBLICATION_TEST_MEMORY_MIB
fi

publication_tmp=$(mktemp -d)
publication_name="${PUBLICATION_PROJECT}-publication-resource"
cleanup_publication() {
 docker rm -f "$publication_name" >/dev/null 2>&1 || true
 if [ -f "$publication_tmp/publication-test" ]; then
  unlink "$publication_tmp/publication-test"
 fi
 rmdir "$publication_tmp"
}
trap cleanup_publication EXIT
chmod 755 "$publication_tmp"
CGO_ENABLED=0 GOOS=linux go test -c -trimpath -o "$publication_tmp/publication-test" ./internal/desiredstate
echo "publication probe architecture: host=$(uname -m) go=$(go env GOARCH)"
for benchmark in '^BenchmarkPublicationMaximum$/^edges-1$' '^BenchmarkPublicationMaximum$/^edges-64$' '^BenchmarkPublicationOverlap$/^edges-64$'; do
 # Keep the exit status: under set -e a failing run would end the script
 # before the container state (and with it the OOM evidence) is read.
 run_status=0
 timeout 240 docker run --name "$publication_name" --pull never \
  --network "$PUBLICATION_NETWORK" --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 --read-only \
  --memory "${memory_mib}m" --memory-swap "${memory_mib}m" --cpus 2 --pids-limit 128 \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m,mode=1777 \
  --env TEST_DATABASE_URL --env CI=true --env GOMAXPROCS=2 --env GOMEMLIMIT="$CONTROL_GOMEMLIMIT" \
  --env NUNTIUS_RESOURCE_SIZE --env NUNTIUS_PUBLICATION_RESOURCE_NATIVE=1 \
  --entrypoint /publication-test \
  -v "$publication_tmp/publication-test:/publication-test:ro" \
  "$PUBLICATION_IMAGE" -test.run '^$' \
  -test.bench "$benchmark" \
  -test.benchtime=1x -test.count=1 -test.timeout=180s -test.v || run_status=$?
 state=$(docker inspect -f '{{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}' "$publication_name" 2>/dev/null) || state='unavailable'
 if [ "$run_status" != 0 ] || [ "$state" != '0 false 0' ]; then
  echo "FAIL publication resource: benchmark $benchmark: docker run status=$run_status; container exit/oom/restarts [$state] (ExitCode OOMKilled RestartCount; OOMKilled=true means the ${memory_mib}m limit was hit)" >&2
  if [ "$state" != 'unavailable' ]; then
   echo "publication resource evidence: ExitCode=$(printf '%s' "$state" | cut -d' ' -f1) OOMKilled=$(printf '%s' "$state" | cut -d' ' -f2) RestartCount=$(printf '%s' "$state" | cut -d' ' -f3) memory_limit=${memory_mib}MiB" >&2
  fi
  exit 1
 fi
 docker rm "$publication_name" >/dev/null
done
echo "ok publication resource: size=$NUNTIUS_RESOURCE_SIZE, one/64-edge candidates and bounded64-edge reader/hash/export/operator overlap passed under control256MiB/2CPU/pids128"
