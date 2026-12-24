#!/bin/bash
# The native workload of nuntius-edge (pklnx/nuntius#35): internal/edge's
# TestEdgeWorkload, compiled from this checkout, in a fresh container per
# variant with nuntius-edge's Compose budget (384 MiB without swap, 2 CPUs
# at weight 256, pids 128, GOMAXPROCS=2, read-only, uid 65532, no network),
# run in the verified Nuntius image (an ID; nothing is pulled or built).
#
# Variants (the replicas are sized in serviceFixture):
#   collect      the service's strategy (GOMEMLIMIT 256 MiB, a garbage
#           collection after each verification), target replica; gated
#   collect-cpu  the same with a CPU competitor at weight 1024 on the same two
#           CPUs (TestEdgeCPUCompetitor, standing in for edge Dovecot and
#           Postfix); gated, and must stay so: only it notices maps or
#           health that wait for a password slot
#   collect-maximum  the first with the largest replica (pklnx/nuntius#119)
#   os      the fallback (debug.FreeOSMemory), target replica; not run by
#           default
# A gated variant prints PASS or FAIL. The others are measurements (REPORT)
# and never stop a PR. Prints one edge_workload line per variant.
set -euo pipefail
: "${NUNTIUS_EDGE_TEST_IMAGE:?set the verified Nuntius image ID}"
[[ $NUNTIUS_EDGE_TEST_IMAGE =~ ^sha256:[0-9a-f]{64}$ ]] || { echo 'verified image ID required' >&2; exit 1; }
gated=" collect collect-cpu "
variants=${NUNTIUS_EDGE_WORKLOAD_VARIANTS:-"collect collect-cpu collect-maximum"}
flood=${NUNTIUS_EDGE_WORKLOAD:-10}
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
name="nuntius-edge-workload-$$"
cleanup() {
  docker rm -f "$name" "$name-cpu" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
# The script's own status survives the cleanup when set -e stops it (and,
# on bash 4 and later, when set -u does; bash 3.2 reports 0 there).
trap 'rc=$?; cleanup; exit "$rc"' EXIT
chmod 755 "$tmp"
CGO_ENABLED=0 GOOS=linux go test -c -trimpath -o "$tmp/edge-test" ./internal/edge
chmod 555 "$tmp/edge-test"
budget=(--pull never --network none --cap-drop ALL --security-opt no-new-privileges
  --user 65532:65532 --read-only --memory 384m --memory-swap 384m --cpus 2 --pids-limit 128
  --tmpfs /tmp:rw,noexec,nosuid,size=16m,mode=1777 -e GOMAXPROCS=2
  -v "$tmp/edge-test:/edge-test:ro" --entrypoint /edge-test)
echo "edge workload: host=$(uname -m) go=$(go env GOARCH) nproc=$(nproc) flood=${flood}s"
failed=0
for variant in $variants; do
  free=${variant%%-*}
  replica=target
  if [ "$variant" = collect-maximum ]; then replica=maximum; fi
  pass=REPORT fail='REPORT (outside a bound, not gated)'
  if [[ $gated == *" $variant "* ]]; then pass=PASS fail=FAIL; fi
  pin=()
  if [ "$variant" = collect-cpu ]; then
    pin=(--cpuset-cpus 0,1)
    docker run -d --name "$name-cpu" "${budget[@]}" ${pin[@]+"${pin[@]}"} --cpu-shares 1024 -e NUNTIUS_EDGE_SPIN=300 \
      "$NUNTIUS_EDGE_TEST_IMAGE" -test.run '^TestEdgeCPUCompetitor$' -test.count=1 -test.timeout=330s >/dev/null
  fi
  rc=0
  docker run --name "$name" "${budget[@]}" ${pin[@]+"${pin[@]}"} --cpu-shares 256 -e GOMEMLIMIT=256MiB \
    -e "NUNTIUS_EDGE_WORKLOAD=$flood" -e "NUNTIUS_EDGE_FREE=$free" -e "NUNTIUS_EDGE_REPLICA=$replica" "$NUNTIUS_EDGE_TEST_IMAGE" \
    -test.run '^TestEdgeWorkload$' -test.count=1 -test.timeout=300s -test.v >"$tmp/result.log" 2>&1 || rc=$?
  state=$(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' "$name")
  docker rm -f "$name" >/dev/null
  competitor=
  if [ "$variant" = collect-cpu ]; then
    competitor=$(docker inspect -f '{{.State.Running}}' "$name-cpu")
    docker rm -f "$name-cpu" >/dev/null
  fi
  line=$(grep -o 'edge_workload .*' "$tmp/result.log" || true)
  # The memory gate ran only if the test read the container's cgroup; the
  # competitor must still have been spinning at the end (collect-cpu only).
  if [ "$rc" = 0 ] && [ "$state" = 'false 0' ] && [ -n "$line" ] && grep -q '^--- PASS: TestEdgeWorkload ' "$tmp/result.log" &&
    [[ $line =~ \ limit_mib=384\.0\  ]] && [[ $line =~ \ peak_mib=[1-9][0-9]*\.[0-9]\  ]] && { [ "$variant" != collect-cpu ] || [ "$competitor" = true ]; }; then
    echo "$pass $variant $line"
  else
    if [ "$fail" != FAIL ] && [ -z "$line" ]; then
      fail='REPORT (no result)'
      echo "::warning::$(basename "$0"): the reported run $variant has no result"
    fi
    echo "$fail $variant exit=$rc oom/restarts=[$state] competitor=[${competitor:-none}] ${line:-no result line}"
    grep -E '_test.go:[0-9]+: ' "$tmp/result.log" | sed 's/: edge_workload arch=.*//' | head -8 || true
    if [ "$fail" = FAIL ]; then failed=1; fi
  fi
done
exit "$failed"
