#!/bin/bash
# Publication (sizes: resource-sizes.sh), durable retry, due renewal and slow/cancelled pulls.
# Separate containers/cgroups, private-only agent networks, verified image IDs.
set -euo pipefail
# shellcheck source=scripts/resource-sizes.sh
. "$(dirname "$0")/resource-sizes.sh"
: "${AGENT_IMAGE:?verified Nuntius image ID required}"
: "${AGENT_PROJECT:?existing full Compose namespace required}"
: "${TEST_DATABASE_URL:?synthetic database URL required}"
: "${CONTROL_GOMEMLIMIT:?actual Compose control Go memory limit required}"
agent_tmp=$(mktemp -d)
agent_prefix="${AGENT_PROJECT}-agent136"
agent_containers=()
agent_volumes=()
agent_database_started=0
AGENT_TEST_DATABASE="nuntius_agent136_$(tr -d '-' </proc/sys/kernel/random/uuid)"
export AGENT_TEST_DATABASE
cleanup_agent_resource() {
 local result=$? item
 local original_result=$result
 # Retain failure evidence before deleting only containers created by this run.
 # Read fixed outcome fields and bounded existing logs, never env or volume data.
 if [ "$original_result" != 0 ]; then
  for item in "${agent_containers[@]}"; do
   echo "agent native failure diagnostics: $item" >&2
   timeout --kill-after=2 5 docker inspect -f 'exit={{.State.ExitCode}} oom_killed={{.State.OOMKilled}} restarts={{.RestartCount}}' "$item" >&2 || :
   timeout --kill-after=2 10 docker logs --tail 80 "$item" 2>&1 | head -c 16384 >&2 || :
  done
 fi
 for item in "${agent_containers[@]}"; do if timeout --kill-after=2 5 docker container inspect "$item" >/dev/null 2>&1; then timeout 20 docker rm -f -v "$item" >/dev/null 2>&1 || result=1; fi; done
 if [ "$agent_database_started" = 1 ]; then
  if timeout 20 docker create --name "$agent_prefix-db-cleanup" --pull never --network "${AGENT_PROJECT}_control-private" \
   --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true --read-only \
   --memory 128m --memory-swap 128m --cpus 1 --pids-limit 32 \
   --env TEST_DATABASE_URL --env AGENT_TEST_DATABASE --env NUNTIUS_AGENT_NATIVE=1 --env GOMEMLIMIT=80MiB --env GOMAXPROCS=1 \
   --entrypoint /agent-test -v "$agent_tmp/agent-test:/agent-test:ro" "$AGENT_IMAGE" \
   -test.run '^$' -test.bench '^BenchmarkAgentNativeCleanup$' -test.benchtime=1x -test.timeout=25s -test.v >/dev/null; then
   timeout 40 docker start -a "$agent_prefix-db-cleanup" || result=1
   timeout 20 docker rm -f -v "$agent_prefix-db-cleanup" >/dev/null 2>&1 || result=1
  else
   # A create/name collision grants no ownership of the existing container.
   result=1
  fi
 fi
 for item in "${agent_volumes[@]}"; do timeout 20 docker volume rm "$item" >/dev/null 2>&1 || result=1; done
 for item in agent-test agent-native-supervisor agent-resource-probe refusal.log cancel.log upgrade.log restored.log refusal-state.json cancel-state.json upgrade-state.json restored-state.json; do [ ! -f "$agent_tmp/$item" ] || unlink "$agent_tmp/$item"; done
 rmdir "$agent_tmp" || result=1
 [ "$original_result" = 0 ] || result=$original_result
 exit "$result"
}
trap cleanup_agent_resource EXIT
chmod 755 "$agent_tmp"
CGO_ENABLED=0 GOOS=linux go test -c -trimpath -o "$agent_tmp/agent-test" ./internal/agent
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$agent_tmp/agent-native-supervisor" ./tools/agent-native-supervisor
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$agent_tmp/agent-resource-probe" ./tools/agent-resource-probe
chmod 555 "$agent_tmp/agent-native-supervisor" "$agent_tmp/agent-test" "$agent_tmp/agent-resource-probe"
network_prefix() {
 docker network inspect "${AGENT_PROJECT}_$1" | jq -er '.[0].IPAM.Config[].Subnet | select(contains(":")|not) | select(endswith("/24"))'
}
control_net=$(network_prefix control-private)
edge_net=$(network_prefix edge-private)
store_net=$(network_prefix store-private)
mesh_net=$(network_prefix mesh)
control_ip="${control_net%.*}.211"
control_mesh="${mesh_net%.*}.211"
edge_ip="${edge_net%.*}.212"
edge_mesh="${mesh_net%.*}.212"
store_ip="${store_net%.*}.213"
store_mesh="${mesh_net%.*}.213"
agent_control="${control_net%.*}.214"
agent_edge="${edge_net%.*}.214"
agent_store="${store_net%.*}.214"
for suffix in identity journal staging token proof edge-replica edge-dovecot store-dovecot postfix edge-gate store-gate edge-status store-status; do
 volume="$agent_prefix-$suffix"
 if docker volume inspect "$volume" >/dev/null 2>&1; then echo 'FAIL existing agent fixture volume' >&2; exit 1; fi
 docker volume create "$volume" >/dev/null
 agent_volumes+=("$volume")
done
# The controller holds its own database/KEK and the public proof/token volumes.
# It never mounts the local agent keys or any role output.
controller="$agent_prefix-control"
docker create --name "$controller" --pull never --network "${AGENT_PROJECT}_control-private" --ip "$control_ip" \
 --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true --read-only \
 --memory 256m --memory-swap 256m --cpus 2 --pids-limit 128 \
 --tmpfs /tmp:rw,noexec,nosuid,size=64m,mode=1777 \
 --env TEST_DATABASE_URL --env AGENT_TEST_DATABASE --env CI=true --env GOMEMLIMIT="$CONTROL_GOMEMLIMIT" --env GOMAXPROCS=2 \
 --env NUNTIUS_AGENT_NATIVE=1 --env NUNTIUS_RESOURCE_SIZE --env AGENT_CONTROL_PRIVATE="$control_ip" --env AGENT_CONTROL_MESH="$control_mesh" \
 --env AGENT_EDGE_PRIVATE="$edge_ip" --env AGENT_STORE_MESH="$store_mesh" \
 --env AGENT_MESH_PREFIX="$mesh_net" --env AGENT_EDGE_PREFIX="$edge_net" \
 --entrypoint /agent-test -v "$agent_tmp/agent-test:/agent-test:ro" \
 -v "$agent_prefix-token:/var/lib/nuntius/agent-token" -v "$agent_prefix-proof:/var/lib/nuntius/agent-proof" \
 "$AGENT_IMAGE" -test.run '^$' -test.bench '^BenchmarkAgentNativeController$' -test.benchtime=1x -test.timeout=300s -test.v >/dev/null
agent_containers+=("$controller")
docker network connect --ip "$control_mesh" "${AGENT_PROJECT}_mesh" "$controller"
for role in edge store; do
 name="$agent_prefix-$role-gate"
 if [ "$role" = edge ]; then private_ip=$edge_ip; mesh_ip=$edge_mesh; private_network=edge-private; else private_ip=$store_ip; mesh_ip=$store_mesh; private_network=store-private; fi
 args=(gate --role "$role" --private "$private_ip" --dir /var/lib/nuntius/gate --control "$control_mesh" --mesh-net "$mesh_net")
 if [ "$role" = store ]; then args+=(--mesh "$mesh_ip" --target "$store_ip"); fi
 docker create --name "$name" --pull never --network "${AGENT_PROJECT}_$private_network" --ip "$private_ip" \
  --user 65532:65532 --cap-drop ALL --security-opt no-new-privileges:true --read-only \
  --memory 32m --memory-swap 32m --cpus 1 --pids-limit 64 --env GOMEMLIMIT=24MiB --env GOMAXPROCS=2 \
  -v "$agent_prefix-$role-gate:/var/lib/nuntius/gate:ro" -v "$agent_prefix-$role-status:/var/lib/nuntius/gate-status" \
  "$AGENT_IMAGE" "${args[@]}" >/dev/null
 agent_containers+=("$name")
 docker network connect --ip "$mesh_ip" "${AGENT_PROJECT}_mesh" "$name"
 docker start "$name" >/dev/null
done
create_agent() {
 # The refusal phase makes the edge gate's material read-only: its first
 # write fails after the store outputs (D1 order), so the edge gate, the
 # replica and the edge Dovecot step are withheld and G stays pending; the
 # cancel phase retries the reserved, never-published edge gate.
 local phase=$1 edge_gate_mode=rw
 [ "$phase" != refusal ] || edge_gate_mode=ro
 agent="$agent_prefix-worker-$phase"
docker create --name "$agent" --pull never --network "${AGENT_PROJECT}_control-private" --ip "$agent_control" \
 --user 65532:65532 --group-add 61143 --cap-drop ALL --security-opt no-new-privileges:true --read-only \
 --entrypoint /agent-native-supervisor --env NUNTIUS_AGENT_NATIVE=1 --env AGENT_NATIVE_PHASE="$phase" \
 --env AGENT_EDGE_PRIVATE="$edge_ip" --env AGENT_CONTROL_PREFIX="$control_net" --env AGENT_EDGE_PREFIX="$edge_net" --env AGENT_STORE_PREFIX="$store_net" --env AGENT_MESH_PREFIX="$mesh_net" \
 --memory 96m --memory-swap 96m --cpus 1 --pids-limit 64 --env GOMEMLIMIT=24MiB --env GOMAXPROCS=1 \
 -v "$agent_tmp/agent-native-supervisor:/agent-native-supervisor:ro" -v "$agent_tmp/agent-resource-probe:/agent-resource-probe:ro" \
 -v "$agent_prefix-identity:/var/lib/nuntius/agent-identity" -v "$agent_prefix-journal:/var/lib/nuntius/agent-journal" \
 -v "$agent_prefix-staging:/var/lib/nuntius/agent-staging" -v "$agent_prefix-token:/var/lib/nuntius/agent-token:ro" \
 -v "$agent_prefix-edge-replica:/var/lib/nuntius/edge-replica" \
 -v "$agent_prefix-postfix:/var/lib/nuntius/postfix" \
 -v "$agent_prefix-edge-dovecot:/var/lib/nuntius/edge-dovecot" -v "$agent_prefix-store-dovecot:/var/lib/nuntius/store-dovecot" \
 -v "$agent_prefix-edge-gate:/var/lib/nuntius/edge-gate:$edge_gate_mode" -v "$agent_prefix-store-gate:/var/lib/nuntius/store-gate" \
 -v "$agent_prefix-edge-status:/var/lib/nuntius/edge-gate-status:ro" -v "$agent_prefix-store-status:/var/lib/nuntius/store-gate-status:ro" \
 "$AGENT_IMAGE" >/dev/null
agent_containers+=("$agent")
docker network connect --ip "$agent_edge" "${AGENT_PROJECT}_edge-private" "$agent"
docker network connect --ip "$agent_store" "${AGENT_PROJECT}_store-private" "$agent"
# Assert the actual agent has only its three private networks and no widened privilege.
docker inspect "$agent" | jq -e --arg p "$AGENT_PROJECT" '.[0] | (.NetworkSettings.Networks|keys|sort)==([$p+"_control-private",$p+"_edge-private",$p+"_store-private"]|sort) and .HostConfig.Memory==100663296 and .HostConfig.MemorySwap==100663296 and .HostConfig.PidsLimit==64 and .HostConfig.NanoCpus==1000000000 and .HostConfig.Privileged==false and .HostConfig.ReadonlyRootfs==true and (.HostConfig.CapAdd==null) and .HostConfig.CapDrop==["ALL"] and .Config.User=="65532:65532"' >/dev/null
}
# Every gate sees only its own material read-only and its status volume.
for role in edge store; do
 docker inspect "$agent_prefix-$role-gate" | jq -e '.[0].Mounts | length==2 and any(.[];.Destination=="/var/lib/nuntius/gate" and .RW==false) and all(.[];.Destination=="/var/lib/nuntius/gate" or .Destination=="/var/lib/nuntius/gate-status")' >/dev/null
done
# A separate read-only consumer loads the exact producer G and signed DER.
run_consumer() {
 consumer="$agent_prefix-consumer-$1"
docker create --name "$consumer" --pull never --network none --user 65532:65532 \
 --cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 128m --pids-limit 32 \
 --env NUNTIUS_AGENT_NATIVE=1 --env GOMEMLIMIT=80MiB --env GOMAXPROCS=1 \
 --entrypoint /agent-test -v "$agent_tmp/agent-test:/agent-test:ro" \
 -v "$agent_prefix-edge-replica:/var/lib/nuntius/edge-replica:ro" -v "$agent_prefix-proof:/var/lib/nuntius/agent-proof:ro" \
 "$AGENT_IMAGE" -test.run '^$' -test.bench '^BenchmarkAgentNativeConsumer$' -test.benchtime=1x -test.timeout=30s -test.v >/dev/null
agent_containers+=("$consumer")
timeout 40 docker start -a "$consumer"
[ "$(docker inspect -f '{{.State.ExitCode}} {{.State.OOMKilled}}' "$consumer")" = '0 false' ]
}

# Between two agents: check the kick set the last one left, then prepare the
# journal for the next one (BenchmarkAgentNativeRevocation).
run_revocation() {
 step="$agent_prefix-revocation-$1"
docker create --name "$step" --pull never --network none --user 65532:65532 \
 --cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 128m --pids-limit 32 \
 --env NUNTIUS_AGENT_NATIVE=1 --env NUNTIUS_RESOURCE_SIZE --env AGENT_NATIVE_REVOCATION="$1" --env GOMEMLIMIT=80MiB --env GOMAXPROCS=1 \
 --entrypoint /agent-test -v "$agent_tmp/agent-test:/agent-test:ro" \
 -v "$agent_prefix-journal:/var/lib/nuntius/agent-journal" \
 "$AGENT_IMAGE" -test.run '^$' -test.bench '^BenchmarkAgentNativeRevocation$' -test.benchtime=1x -test.timeout=30s -test.v >/dev/null
agent_containers+=("$step")
timeout 40 docker start -a "$step"
[ "$(docker inspect -f '{{.State.ExitCode}} {{.State.OOMKilled}}' "$step")" = '0 false' ]
}

# Wait for an actual controller event. Terminate only this log follower after
# the marker, including timeout; no polling sleeps or unbounded docker logs.
wait_marker() {
 python3 - "${2:-$controller}" "$1" <<'PYWAIT'
import selectors,subprocess,sys,time
process=subprocess.Popen(['docker','logs','--follow',sys.argv[1]],stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
selector=selectors.DefaultSelector();selector.register(process.stdout,selectors.EVENT_READ)
deadline=time.monotonic()+120
pending=b'';found=False
try:
 while time.monotonic()<deadline:
  if not selector.select(max(0,deadline-time.monotonic())): break
  raw=process.stdout.read1(4096)
  if not raw: break
  pending+=raw
  while b'\n' in pending:
   line,pending=pending.split(b'\n',1)
   if line.decode(errors='replace')==sys.argv[2]:found=True;break
  if found:break
finally:
 process.terminate()
 try:process.wait(timeout=3)
 except subprocess.TimeoutExpired:process.kill();process.wait(timeout=3)
 selector.close()
if not found:raise SystemExit('FAIL missing native controller phase '+sys.argv[2])
PYWAIT
}
capture_agent() {
 local phase=$1 expected=$2
 [ "$(docker inspect -f '{{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}' "$agent")" = "0 false 0" ]
 docker logs "$agent" >"$agent_tmp/$phase.log" 2>&1
 cat "$agent_tmp/$phase.log"
 grep -q '^agent: runtime go_memory_limit=25165824 gomaxprocs=1$' "$agent_tmp/$phase.log"
 grep -q '^agent native: peak_bytes=' "$agent_tmp/$phase.log"
 grep -q "^agent native outcome: phase=$phase child_exit=$expected$" "$agent_tmp/$phase.log"
 sed -n 's/^agent native state: //p' "$agent_tmp/$phase.log" >"$agent_tmp/$phase-state.json"
 jq -s -e --arg phase "$phase" 'length==1 and .[0].phase==$phase' "$agent_tmp/$phase-state.json" >/dev/null
 # Release fixed private addresses only after retaining the actual outcomes.
 timeout 20 docker rm -v "$agent" >/dev/null
}
agent_database_started=1
create_agent refusal
docker start "$controller" "$agent" >/dev/null
[ "$(timeout 90 docker wait "$agent")" = 0 ]
capture_agent refusal 1
# Same identity/journal/output volumes; repair only the deliberate RO test mount.
create_agent cancel
docker start "$agent" >/dev/null
wait_marker native-agent-cancel-ready
# The observer proves actual private-file progress before forwarding SIGTERM.
docker kill --signal=USR1 "$agent" >/dev/null
wait_marker native-agent-partial-staged "$agent"
# The controller has already sent part of an authenticated edge role.
timeout 20 docker stop -t 10 "$agent" >/dev/null
capture_agent cancel 0
wait_marker 'native-agent-stream-end mode=2 client_closed=true'
# The interrupted newer role must leave the preceding exact G/bytes consumable.
run_consumer cancelled
# The next agent finds a published replica and a journal without a revocation
# record. G changes every user, so its kick set has an entry per mailbox. The
# agent is then stopped inside the next G, like the one before.
run_revocation strip
create_agent upgrade
docker start "$agent" >/dev/null
wait_marker native-agent-upgrade-ready
docker kill --signal=USR1 "$agent" >/dev/null
wait_marker native-agent-partial-staged "$agent"
timeout 20 docker stop -t 10 "$agent" >/dev/null
capture_agent upgrade 0
wait_marker 'native-agent-stream-end mode=3 client_closed=true'
# The last agent reads and writes a kick set at its bound.
run_revocation bound
create_agent restored
docker start "$agent" >/dev/null
controller_exit=$(timeout 120 docker wait "$controller") || controller_exit=timeout
docker logs "$controller"
if [ "$controller_exit" != 0 ]; then
 docker logs "$agent" >&2
 for role in edge store; do docker logs "$agent_prefix-$role-gate" >&2; done
 echo "FAIL native agent controller: $controller_exit" >&2; exit 1
fi
run_consumer restored
timeout 20 docker stop -t 10 "$agent" >/dev/null
capture_agent restored 0
run_revocation check
jq -s -e 'length==4 and .[0].pending==.[0].g and .[1].g>=.[0].g and .[1].store_counter>=.[0].store_counter and .[1].edge_counter>=.[0].edge_counter and all(range(1;4) as $i | .[$i].pending==0; .) and all(range(2;4) as $i | .[$i].g>.[$i-1].g and .[$i].store_counter>.[$i-1].store_counter and .[$i].edge_counter>.[$i-1].edge_counter and .[$i].replica_sha256!=.[$i-1].replica_sha256; .)' "$agent_tmp/refusal-state.json" "$agent_tmp/cancel-state.json" "$agent_tmp/upgrade-state.json" "$agent_tmp/restored-state.json" >/dev/null
echo "ok native agent: size=$NUNTIUS_RESOURCE_SIZE, real fsync, RO refusal/retry, due TLS renewal, slow timeout/retry, partial cancellation/restart, every user revoked per G, journal without a revocation record, full kick set, exact shared consumer,96MiB/1CPU/pids64 per process"
