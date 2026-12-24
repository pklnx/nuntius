#!/bin/bash
# Login throughput of the edge service (pklnx/nuntius#34, plan "Login
# throughput"): internal/edge's TestEdgeThroughput, compiled from this
# checkout, in a fresh container per variant with nuntius-edge's budget
# (384 MiB without swap, 2 CPUs, pids 128, GOMAXPROCS=2), run in the
# verified Nuntius image (an ID; nothing is pulled or built into an image).
#
# A variant is workers:strategy:GOMEMLIMIT-MiB. The production setting
# (admission.go: cryptoWorkers, the free function and memoryLimit, which
# the service sets when GOMEMLIMIT is unset) must pass; the other variants
# are the comparison the choice rests on and are reported, not gated (gc
# holds more than two arrays, so it fails by design; pklnx/nuntius#112).
# Prints one edge_throughput line per variant.
set -euo pipefail
: "${NUNTIUS_EDGE_TEST_IMAGE:?set the verified Nuntius image ID}"
[[ $NUNTIUS_EDGE_TEST_IMAGE =~ ^sha256:[0-9a-f]{64}$ ]] || { echo 'verified image ID required' >&2; exit 1; }
production=2:collect:256
variants=${NUNTIUS_EDGE_TUNING_VARIANTS:-"1:collect:256 2:os:256 2:gc:256 2:collect:256"}
logins=${NUNTIUS_EDGE_THROUGHPUT:-60}
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
name="nuntius-edge-throughput-$$"
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
chmod 755 "$tmp"
CGO_ENABLED=0 GOOS=linux go test -c -trimpath -o "$tmp/edge-test" ./internal/edge
chmod 555 "$tmp/edge-test"
echo "edge throughput: host=$(uname -m) go=$(go env GOARCH) nproc=$(nproc) logins=$logins"
failed=0
for variant in $variants; do
  IFS=: read -r workers free limit <<<"$variant"
  rc=0
  docker run --name "$name" --pull never --network none --cap-drop ALL --security-opt no-new-privileges \
    --user 65532:65532 --read-only --memory 384m --memory-swap 384m --cpus 2 --pids-limit 128 \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m,mode=1777 \
    -e GOMAXPROCS=2 -e "GOMEMLIMIT=${limit}MiB" -e "NUNTIUS_EDGE_THROUGHPUT=$logins" -e "NUNTIUS_EDGE_WORKERS=$workers" -e "NUNTIUS_EDGE_FREE=$free" \
    -v "$tmp/edge-test:/edge-test:ro" --entrypoint /edge-test "$NUNTIUS_EDGE_TEST_IMAGE" \
    -test.run '^TestEdgeThroughput$' -test.count=1 -test.timeout=300s -test.v >"$tmp/result.log" 2>&1 || rc=$?
  state=$(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' "$name")
  docker rm -f "$name" >/dev/null
  line=$(grep -o 'edge_throughput .*' "$tmp/result.log" || true)
  # The memory gate ran only if the test read the container's cgroup: the
  # 384 MiB limit and a nonzero peak must be in the line.
  if [ "$rc" = 0 ] && [ "$state" = 'false 0' ] && [ -n "$line" ] && grep -q '^--- PASS: TestEdgeThroughput ' "$tmp/result.log" &&
    [[ $line =~ \ limit_mib=384\.0\  ]] && [[ $line =~ \ peak_mib=[1-9][0-9]*\.[0-9]\  ]]; then
    echo "PASS $variant $line"
  else
    echo "FAIL $variant exit=$rc oom/restarts=[$state] ${line:-no result line}"
    grep -E '_test.go:[0-9]+:' "$tmp/result.log" | grep -v edge_throughput | head -5 || true
    if [ "$variant" = "$production" ]; then failed=1; fi
  fi
done
exit "$failed"
