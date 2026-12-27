#!/bin/bash
# Sourced by compose-test.sh: full-template gates, tests 18–21.
# All fixtures are synthetic; helpers use existing pinned images only.
source scripts/gate-crl-fixture.sh

gate_probe() {
 local net=$1; shift
 timeout 300 docker run --rm --pull never --network "$net" --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 --read-only \
  --entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" \
  -v "${project}_gate-test-state:/state" -v "${project}_control-gate-pki:/control:ro" \
  "$helper_image" "$@"
}
gate_publish() {
 timeout 60 docker run --rm --pull never --network none --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 --read-only \
  --entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" \
  -v "${project}_gate-test-state:/state:ro" -v "${project}_store-gate-pki:/store" \
  -v "${project}_edge-gate-pki:/edge" "$helper_image" -mode publish -phase "$1"
}
gate_log_wait() {
 timeout 65 python3 - "$1" "$2" <<'PYWAIT'
import os, selectors, subprocess, sys, time
p = subprocess.Popen(['docker','logs','--follow',sys.argv[1]], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, bufsize=0)
sel = selectors.DefaultSelector(); sel.register(p.stdout, selectors.EVENT_READ)
end = time.monotonic()+60
pending = b''
try:
 while time.monotonic()<end:
  if not sel.select(max(0,end-time.monotonic())): break
  chunk = os.read(p.stdout.fileno(), 65536)
  if not chunk: break
  pending += chunk
  # Drain every complete line from a read before waiting on the pipe again.
  # Buffered readline can hide the wanted line after the fd becomes empty.
  while b'\n' in pending:
   line, pending = pending.split(b'\n', 1)
   if sys.argv[2].encode() in line:
    print(line.decode(errors='replace').strip()); sys.exit(0)
  if len(pending)>65536:
   print('gate log wait: overlong line', file=sys.stderr); break
 print('gate log wait: marker not observed: '+sys.argv[2], file=sys.stderr)
 sys.exit(1)
finally:
 sel.close()
 p.terminate()
 try: p.wait(timeout=3)
 except subprocess.TimeoutExpired: p.kill(); p.wait()
PYWAIT
}

gate_cleanup() {
 edge_bootstrap_cleanup
 local name
 for name in "${project}-gate-hold" "${project}-gate-load" "${project}-gate-backend" "${project}-crl-probe" "${project}-gate-state-init" "${project}-gate-crl-init"; do
  docker rm -f "$name" >/dev/null 2>&1 || true
 done
 docker volume rm "${project}_gate-test-state" "${project}_gate-crl-probe" "${project}_agent-primitive-test" >/dev/null 2>&1 || true
 # The directory contains only this invocation's static test binary/matrix.
 # rmdir needs an empty literal owned path: avoid recursive removal entirely.
 [ -z "${gate_tmp:-}" ] || { find "$gate_tmp" -maxdepth 1 -type f -delete; rmdir "$gate_tmp"; }
}
gate_init() {
 local s c output addr phase primitive_mount
 gate_tmp=$(mktemp -d)
 chmod 755 "$gate_tmp"
 trap gate_cleanup EXIT
 CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$gate_tmp/gate-probe" ./tools/gate-probe || return 1
 echo "gate probe architecture: host=$(uname -m) go=$(go env GOARCH)"
 for phase in write readonly; do
  primitive_mount="${project}_agent-primitive-test:/var/lib/nuntius/gate"
  [ "$phase" != readonly ] || primitive_mount+=":ro"
  timeout 30 docker run --rm --pull never --network none --cap-drop ALL \
   --security-opt no-new-privileges:true --user 65532:61143 --read-only \
   --entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" \
   -v "$primitive_mount" "$(jq -r '.services.nuntius.image' <<<"$config")" \
   -mode primitives -state /var/lib/nuntius/gate -phase "$phase" || return 1
 done

 docker create --name "${project}-gate-state-init" --pull never --network none --cap-drop ALL --user 65532:65532 --read-only -v "${project}_gate-test-state:/var/lib/nuntius/gate" "$(jq -r '.services.nuntius.image' <<<"$config")" healthcheck >/dev/null || return 1
 docker rm "${project}-gate-state-init" >/dev/null
 helper --network none --user 65532:61143 --entrypoint sh -v "${project}_gate-test-state:/state" "$helper_image" -c 'chgrp 61143 /state;chmod 0750 /state' || return 1
 for s in store-gate edge-gate; do
  c=$(container "$s")
  output=$(docker exec "$c" /usr/local/bin/nuntius healthcheck 2>&1) || return 1
  gate_log_wait "$c" 'waiting for material' || { docker logs --tail 100 "$c"; return 1; }
  if grep -q 'applied generation' <<<"$(docker logs "$c" 2>&1)"; then fail "material precondition: $s was already provisioned"; return 1; fi
  if [ "$s" = store-gate ] && grep -Eq ':(1BE7|1BC6|1B70) ' <<<"$(socket_tables "$c")"; then fail "waiting store gate opened ingress"; return 1; fi
  gate_status "${s%-gate}" waiting || return 1
  pass "material precondition: $s healthy, waiting WARN, no applied generation"
 done
 addr=$(jq -r '.services["store-gate"].networks.mesh.ipv4_address' <<<"$config")
 timeout 60 docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true --user 65532:61143 --read-only --entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" -v "${project}_gate-test-state:/state" "$helper_image" -mode init -address "$addr" || return 1
 # Share only the native client's synthetic identity/CA variants with its
 # gid 61143; other test identities, bundles and signing material stay0600.
 helper --network none --user 65532:61143 --entrypoint sh -v "${project}_gate-test-state:/state" "$helper_image" -c 'chmod 0640 /state/good.pem /state/good.key /state/ca-A.pem /state/ca-B.pem /state/ca-C.pem /state/ca-D.pem' || return 1
 gate_publish 1 || return 1
 for s in store-gate edge-gate control-gate; do gate_log_wait "$(container "$s")" 'applied generation 1' || return 1; gate_status "${s%-gate}" applied || return 1; done
}
gate_status() {
 local role=$1 phase=$2
 timeout 30 docker run --rm --pull never --network none --cap-drop ALL \
  --security-opt no-new-privileges:true --user 65532:65532 --read-only \
  --entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" \
  -v "${project}_${role}-gate-status:/status:ro" "$helper_image" \
  -mode status -address /status/status.sock -network "$role" -phase "$phase" || return 1
 if [ "$phase" != load ]; then
  timeout 10 docker run --rm --pull never --network none --cap-drop ALL \
   --security-opt no-new-privileges:true --user 65534:65534 --read-only \
   --entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" \
   -v "${project}_${role}-gate-status:/status:ro" "$helper_image" \
   -mode status-denied -address /status/status.sock || return 1
 fi
}
# gate_limit <service>: they follow from the socket buffers and the connections
# of each gate (docs/development/architecture.md, section 9).
gate_limit() { case $1 in edge-gate) echo 234881024 ;; store-gate) echo 134217728 ;; filter-gate) echo 100663296 ;; *) echo 33554432 ;; esac; }
# gate_settled <cgroup directory>: waits until the gate's memory stops growing,
# so that connections whose reader stopped are full.
gate_settled() {
 local now last=0 i
 for i in $(seq 40); do
  now=$($sudo cat "$1/memory.current") || return 1
  [ "$now" -gt $((last+last/100)) ] || return 0
  last=$now
  sleep 0.5
 done
 return 1
}
gate_mounts() {
 local s c expected got v mounted_by other modes trusted limit
 echo '---- test 18: gates and read-only mounts'
 for s in control-gate store-gate edge-gate filter-gate; do
  c=$(container "$s")
  got=$(docker inspect "$c" | jq -r '.[0] | [.Config.User,.HostConfig.ReadonlyRootfs,.HostConfig.Memory,.HostConfig.PidsLimit,((.HostConfig.CapAdd // [])|length),(.Config.Env|index("GOMAXPROCS=2")!=null),(.Config.Env|index("GOMEMLIMIT=24MiB")!=null)] | @tsv')
  limit=$(gate_limit "$s")
  expected=$'65532:65532\ttrue\t'$limit$'\t64\t0\ttrue\ttrue'
  [ "$got" = "$expected" ] && pass "test 18: $s uid/read-only/$((limit / 1048576))MiB/pids64/caps/GOMAXPROCS/GOMEMLIMIT" || fail "test 18: $s constraints [$got], want [$expected]"
  v="${project}_${s}-pki"; mounted_by=""
  for other in "${expected_services[@]}" "${oneshot_services[@]}"; do
   if docker inspect "$(container "$other")" | jq -e --arg v "$v" '.[0].Mounts[]|select(.Name==$v)' >/dev/null; then mounted_by+="$other "; fi
  done
  # Only the agent writes the edge's and the store's (test 24: read-write); nobody
  # writes the filter's yet (pklnx/nuntius#160).
  expected="$s agent "
  case $s in control-gate) expected='nuntius control-gate ' ;; filter-gate) expected='filter-gate ' ;; esac
  [ "$mounted_by" = "$expected" ] || fail "test 18: $v mounted by [$mounted_by], want [$expected]"
  got=$(docker inspect "$c" | jq -r --arg v "$v" '.[0].Mounts[]|select(.Name==$v)|"\(.Destination) \(.RW)"')
  expected='/var/lib/nuntius/gate false';[ "$s" != control-gate ] || expected='/var/lib/nuntius/control-gate false'
  [ "$got" = "$expected" ] || fail "test 18: $s mount [$got], want [$expected]"
  modes=$(helper --network none --user 65532:65532 --entrypoint stat -v "$v:/g:ro" "$helper_image" -c '%a %u' /g)
  [ "$modes" = '700 65532' ] || fail "test 18: $v root [$modes]"
  v="${project}_${s}-status"; mounted_by=""
  for other in "${expected_services[@]}" "${oneshot_services[@]}"; do
   if docker inspect "$(container "$other")" | jq -e --arg v "$v" '.[0].Mounts[]|select(.Name==$v)' >/dev/null; then mounted_by+="$other "; fi
  done
  expected="$s agent "
  case $s in control-gate | filter-gate) expected="$s " ;; esac
  [ "$mounted_by" = "$expected" ] || fail "test 18: status $v mounted by [$mounted_by], want [$expected]"
  got=$(docker inspect "$c" | jq -r --arg v "$v" '.[0].Mounts[]|select(.Name==$v)|"\(.Destination) \(.RW)"')
  [ "$got" = '/var/lib/nuntius/gate-status true' ] || fail "test 18: status mount [$got]"
  modes=$(helper --network none --user 65532:65532 --entrypoint stat -v "$v:/g:ro" "$helper_image" -c '%a %u' /g /g/status.sock)
  [ "$modes" = $'700 65532\n600 65532' ] || fail "test 18: status modes [$modes]"

 done
 got=$(helper --network none --user 65532:65532 --entrypoint sh -v "${project}_edge-gate-pki:/g:ro" "$helper_image" -c 'find /g -type f -exec grep -l "PRIVATE KEY" {} +') || true
 [ -z "$got" ] && pass 'test 18: edge material has no private key' || fail "test 18: edge key material in $got"
 # Scan the image directory as well, without opening another role's volume.
 # -c reads to the end; -q would end the pipe at a hit, and pipefail would hide it.
 if [ "$(docker cp "$(container edge-gate):/var/lib/nuntius" - | tar -xOf - 2>/dev/null | grep -c 'PRIVATE KEY' || true)" != 0 ]; then fail 'test 18: private key in edge image directory';fi
 trusted=$(docker exec "$(container store-dovecot)" doveconf -h login_trusted_networks)
 # Otherwise the store would take the client address that the edge sends, and
 # its limit per user would count per address (pklnx/nuntius#5).
 [ -z "$trusted" ] && pass 'test 18: the store trusts no client address' || fail "test 18: login_trusted_networks [$trusted], want none"
 # And with one address for everybody no delay after failed logins.
 got=$(docker exec "$(container store-dovecot)" doveconf -h service/anvil/unix_listener/anvil-auth-penalty/mode)
 [[ $got =~ ^0+$ ]] && pass 'test 18: the store has no login penalty per address' || fail "test 18: the login penalty socket has mode [$got], want 0"
}
gate_matrix() {
 local s l proto net port fam addr n rows='[]' direct
 echo '---- test 19: complete network/listener and TLS matrices'
 for s in "${expected_services[@]}"; do
  for l in ${want_listen[$s]}; do
   IFS=: read -r proto net port <<<"$l";fam=ipv4_address
   if [[ $net == */6 ]]; then net=${net%/6};fam=ipv6_address;fi
   addr=$(jq -r --arg s "$s" --arg n "$net" --arg f "$fam" '.services[$s].networks[$n][$f]' <<<"$config")
   [[ $addr != *:* ]] || addr="[$addr]"
   rows=$(jq --arg n "$net" --arg p "$proto" --arg a "$addr:$port" '.+[{Network:$n,Protocol:$p,Address:$a}]' <<<"$rows")
  done
 done
 printf '%s\n' "$rows" > "$gate_tmp/matrix.json"
 helper --network none --user 65532:65532 --entrypoint sh -v "${project}_gate-test-state:/state" -v "$gate_tmp/matrix.json:/matrix:ro" "$helper_image" -c 'cp /matrix /state/matrix.json; chmod 0444 /state/matrix.json'
 for n in $(jq -r '.networks|keys[]' <<<"$config"); do
  gate_probe "${project}_$n" -mode matrix -network "$n" -matrix /state/matrix.json || fail "test 19: $n network matrix"
  case $n in mesh|edge-private|store-private|control-private)
   gate_probe "${project}_$n" -mode tls -network "$n" -matrix /state/matrix.json || fail "test 19: $n TLS matrix" ;;
  esac
 done
 direct=$(gate_probe "${project}_store-private" -mode protocol -phase imap -address "$store_addr:143") || fail 'test 19: direct store-private positive control'
 [[ $direct == *'a OK'* ]] || fail "test 19: direct IMAP control [$direct]"
}
gate_resources() {
 local role net addr c name mode count extra sock peak before after cg baseline probe_mode backend cpu_before cpu_after
 echo '---- test 19: cgroup memory and CPU under traffic and stalled readers'
 gate_probe "${project}_store-private" -mode seed -address "$store_addr:24" || { fail 'test 19: seed bounded mail';return; }
 backend="$(jq -r '.services["store-gate"].networks.mesh.ipv4_address' <<<"$config")";backend="${backend%.*}.90"
 docker run -d --name "${project}-gate-backend" --pull never --network "${project}_mesh" --ip "$backend" --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 --read-only --entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" "$helper_image" -mode backend -address "$backend:7143" >/dev/null
 gate_log_wait "${project}-gate-backend" 'READY synthetic' || { fail 'test 19: synthetic edge backend';return; }
 for mode in store edge stalled; do
  role=store;net=mesh;addr=$(jq -r '.services["store-gate"].networks.mesh.ipv4_address' <<<"$config"):7143;probe_mode=load
  # Every session store Dovecot allows and 16 more LMTP connections: the gate's
  # cap. The edge's load runs on an IMAP route, which gets all but 36 of 512.
  count=$gate_store_imap;extra=(-pop3 "$gate_store_pop3" -lmtp "$gate_store_lmtp" -spare "$((gate_store_cap-gate_store_imap-gate_store_pop3-gate_store_lmtp))")
  if [ "$mode" != store ]; then role=edge;net=edge-private;addr=$(jq -r '.services["edge-gate"].networks["edge-private"].ipv4_address' <<<"$config"):20004;count=476;probe_mode=raw-load;extra=();fi
  c=$(container "$role-gate");before=$(docker inspect -f '{{.RestartCount}} {{.State.OOMKilled}}' "$c")
  # Read the actual container cgroup, not RSS or docker stats' cache-subtracted value.
  cg=$(awk -F: '$1=="0"{print $3}' "/proc/$(docker inspect -f '{{.State.Pid}}' "$c")/cgroup")
  baseline=$($sudo cat "/sys/fs/cgroup$cg/memory.current")
  cpu_before=$($sudo awk '$1=="usage_usec"{print $2}' "/sys/fs/cgroup$cg/cpu.stat")
  name="${project}-gate-load"
  docker run -d --name "$name" --pull never --network "${project}_$net" --cap-drop ALL --security-opt no-new-privileges:true \
   --user 65532:65532 --read-only --entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" \
   -v "${project}_gate-test-state:/state:ro" "$helper_image" -mode "$probe_mode" -address "$addr" -count "$count" "${extra[@]}" -phase "$mode" >/dev/null
  if gate_log_wait "$name" 'READY sessions='; then
   gate_settled "/sys/fs/cgroup$cg" || fail "test 19: $role $mode: the gate's memory did not settle, or the gate is gone"
   gate_status "$role" load || fail "test 19: $role status polling under forwarding load"
   peak=$($sudo cat "/sys/fs/cgroup$cg/memory.peak")
   cpu_after=$($sudo awk '$1=="usage_usec"{print $2}' "/sys/fs/cgroup$cg/cpu.stat")
   echo "gate CPU cumulative work usec=$((cpu_after-cpu_before)) role=$role mode=$mode arch=$(uname -m)"
   echo "gate measurement arch=$(uname -m) role=$role mode=$mode sessions=$count baseline_bytes=$baseline memory.peak=$peak incremental_KiB_per_session=$(((peak-baseline)/count/1024))"
   sock=$($sudo awk '$1=="sock"{print $2}' "/sys/fs/cgroup$cg/memory.stat")
   # With both directions stopped the gate holds far more than 32 KiB for a
   # session. Less means that the kernel does not count sockets, and then this
   # test proves nothing about the limit. OrbStack switches the counting off.
   # In the store phase most of each mail fits into the client's own buffers.
   if [ "$mode" = stalled ] && [ "$sock" -lt $((count*32768)) ]; then
    if grep -Eq '(^| )cgroup\.memory=([a-z]+,)*nosocket(,| |$)' /proc/cmdline; then
     echo "NOTE: this kernel does not count socket memory (cgroup.memory=nosocket): test 19 $role $mode says nothing about the limit"
    else
     fail "test 19: $role $mode: only $sock bytes of socket memory for $count stopped sessions"
    fi
   fi
   echo "gate memory role=$role mode=$mode $($sudo awk '$1 ~ /^(anon|kernel|sock)$/ { printf "%s=%s ", $1, $2 }' "/sys/fs/cgroup$cg/memory.stat")"
   docker stats --no-stream --format 'gate CPU {{.Name}} {{.CPUPerc}} memory={{.MemUsage}} pids={{.PIDs}}' "$(container control-gate)" "$(container store-gate)" "$(container edge-gate)"
   [ "$peak" -lt "$(gate_limit "$role-gate")" ] || fail "test 19: $role $mode memory.peak=$peak reaches the limit"
   [ "$mode" != store ] || store_measure
  else
   fail "test 19: $mode load did not become ready"
   echo "failed workload cgroup diagnostics role=$role mode=$mode path=$cg"
   $sudo cat "/sys/fs/cgroup$cg/memory.peak" "/sys/fs/cgroup$cg/memory.events" "/sys/fs/cgroup$cg/cpu.stat" || true
   docker inspect -f 'state={{json .State}} restarts={{.RestartCount}}' "$c"
  fi
  docker logs "$name" 2>&1
  timeout 20 docker stop --time 10 "$name" >/dev/null || true
  [ "$(docker inspect -f '{{.State.ExitCode}}' "$name")" = 0 ] || fail "test 19: $mode load failed"
  docker rm "$name" >/dev/null
  after=$(docker inspect -f '{{.RestartCount}} {{.State.OOMKilled}}' "$c")
  [ "$before" = "$after" ] && [[ $after == *' false' ]] || fail "test 19: $role restarted/OOM: $before -> $after"
 done
 docker rm -f "${project}-gate-backend" >/dev/null
 c=$(container control-gate)
 cg=$(awk -F: '$1=="0"{print $3}' "/proc/$(docker inspect -f '{{.State.Pid}}' "$c")/cgroup")
 cpu_before=$($sudo awk '$1=="usage_usec"{print $2}' "/sys/fs/cgroup$cg/cpu.stat")
 gate_status control load || fail 'test 19: control status polling'
 peak=$($sudo cat "/sys/fs/cgroup$cg/memory.peak")
 cpu_after=$($sudo awk '$1=="usage_usec"{print $2}' "/sys/fs/cgroup$cg/cpu.stat")
 echo "gate status measurement arch=$(uname -m) role=control memory.peak=$peak CPU_usec=$((cpu_after-cpu_before))"
 [ "$peak" -lt 33554432 ] || fail "test 19: control status memory.peak=$peak exceeds 32MiB"
}
gate_reload() {
 local c name health addr
 echo '---- test 20: real read-only reload, revoke, invalid, expired, recover'
 c=$(container store-gate);name="${project}-gate-hold";addr=$(jq -r '.services["store-gate"].networks.mesh.ipv4_address' <<<"$config")
 docker run -d --name "$name" --pull never --network "${project}_mesh" --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 --read-only \
  --entrypoint /gate-probe -v "$gate_tmp/gate-probe:/gate-probe:ro" -v "${project}_gate-test-state:/state:ro" "$helper_image" -mode hold -address "$addr:7143" >/dev/null
 gate_log_wait "$name" 'READY open' || fail 'test 20: initial open session'
 gate_publish 2 || fail 'test 20: publish generation 2'
 gate_log_wait "$c" 'applied generation 2' || fail 'test 20: generation 2'
 [ "$(timeout 65 docker wait "$name")" = 0 ] || fail 'test 20: revoked session not closed'
 docker logs "$name";docker rm "$name" >/dev/null
 gate_probe "${project}_mesh" -mode check -phase refuse -address "$addr:7143" || fail 'test 20: new revoked handshake accepted'
 gate_publish 3 || fail 'test 20: publish invalid generation'
 gate_log_wait "$c" 'generation 3 refused' || fail 'test 20: invalid generation accepted'
 docker exec "$c" /usr/local/bin/nuntius healthcheck || fail 'test 20: invalid generation lost old valid material'
 gate_probe "${project}_mesh" -mode check -phase alive -address "$addr:7143" || fail 'test 20: old valid material stopped serving'
 gate_publish 4 || fail 'test 20: publish expired list'
 docker compose restart store-gate >/dev/null
 gate_log_wait "$c" 'applied generation 4' || fail 'test 20: restart expired material'
 if docker exec "$c" /usr/local/bin/nuntius healthcheck; then fail 'test 20: expired material reported healthy';fi
 if client mesh tcp_open "$addr" 7143; then fail 'test 20: expired list left IMAP ingress open';fi
 gate_publish 5 || fail 'test 20: publish fresh list'
 gate_log_wait "$c" 'applied generation 5' || fail 'test 20: fresh material not applied'
 docker exec "$c" /usr/local/bin/nuntius healthcheck || fail 'test 20: fresh list did not restore health'
}
gate_checks() { gate_mounts;gate_matrix;gate_resources;gate_reload;gate_crl; }

gate_crl() {
 local image addr edge name case_name before after imap lmtp tls imap_session lmtp_session verdict expected settings
 echo '---- test 21: native Dovecot 2.4.5 client-side CRL matrix'
 image=$(jq -r '.services["edge-dovecot"].image' <<<"$config")
 edge=$(jq -r '.services["edge-gate"].networks["edge-private"].ipv4_address' <<<"$config")
 addr="${edge%.*}.90";name="${project}-crl-probe"
 docker create --name "${project}-gate-crl-init" --pull never --network none --cap-drop ALL --user 61143:61143 -v "${project}_gate-crl-probe:/var/lib/dovecot" "$image" >/dev/null
 docker rm -v "${project}-gate-crl-init" >/dev/null
 helper --network none --user 61143:61143 --entrypoint sh -v "${project}_gate-test-state:/state:ro" -v "${project}_gate-crl-probe:/probe" \
  -v "$PWD/scripts/testdata/gate/crl-probe:/templates:ro" "$helper_image" -c '
   set -e
   cp /state/good.pem /state/good.key /probe/
   sed "s/@LISTEN@/$1/g" /templates/dovecot.conf >/probe/dovecot.conf
   sed "s/@EDGE@/$2/g" /templates/passdb.lua >/probe/passdb.lua
   chmod 0700 /probe;chmod 0400 /probe/good.pem /probe/good.key /probe/dovecot.conf /probe/passdb.lua' _ "$addr" "$edge" || { fail 'test 21: fixture config';return; }
 settings=$(timeout 30 docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true --user 61143:61143 --read-only --tmpfs /tmp:rw,noexec,nosuid,size=8m,mode=1777 --entrypoint doveconf "$image" -d)
 echo 'Dovecot defaults (client TLS and server CRL are distinct):'
 grep -E '^ssl_(client|server_require_crl)' <<<"$settings"
 if grep -Ei '^ssl_client_.*crl' <<<"$settings"; then fail 'test 21: new client CRL setting requires review and activation';fi
 echo 'client CRL enforcement setting: absent; ssl_client_require_valid_cert=yes validates certificate/name, ssl_server_require_crl is server-side'
 : > "$gate_tmp/crl-observed.tsv"
 for case_name in A B C D; do
  helper --network none --user 61143:61143 --entrypoint sh -v "${project}_gate-test-state:/state:ro" -v "${project}_gate-crl-probe:/probe" -v "$PWD/scripts/gate-crl-fixture.sh:/gate-crl-fixture.sh:ro" "$helper_image" \
   -c '. /gate-crl-fixture.sh; gate_crl_publish "/state/ca-$1.pem" /probe' _ "$case_name" || { fail "test 21: case $case_name CA/CRL publication or verification";return; }
  docker run -d --name "$name" --pull never --network "${project}_edge-private" --ip "$addr" \
   --cap-drop ALL --cap-add SYS_CHROOT --security-opt no-new-privileges:true --user 61143:61143 \
   --read-only --tmpfs /run/dovecot:uid=61143,gid=61143,mode=0700,size=16m --tmpfs /tmp:uid=61143,gid=61143,mode=0700,size=16m --tmpfs /srv/vmail:uid=61143,gid=61143,mode=0700,size=1m \
   -v "${project}_gate-crl-probe:/probe:ro" --entrypoint dovecot "$image" -F -c /probe/dovecot.conf >/dev/null
  if ! gate_log_wait "$name" 'starting up'; then docker logs "$name";fail "test 21: case $case_name Dovecot start";docker rm -f "$name" >/dev/null;continue;fi
  before=$(docker logs "$(container store-dovecot)" 2>&1 | wc -l)
  imap=$(gate_probe "${project}_edge-private" -mode protocol -phase imap -address "$addr:143") || fail "test 21: case $case_name IMAP probe"
  lmtp=$(gate_probe "${project}_edge-private" -mode protocol -phase lmtp -address "$addr:24") || fail "test 21: case $case_name LMTP probe"
  after=$(docker logs "$(container store-dovecot)" 2>&1 | tail -n "+$((before+1))")
  tls=$(docker logs "$name" 2>&1)
  imap_session=no;lmtp_session=no
  if gate_crl_session imap <<<"$after";then imap_session=yes;fi
  if gate_crl_session lmtp <<<"$after";then lmtp_session=yes;fi
  echo "CRL case=$case_name IMAP=[$imap] LMTP=[$lmtp] imap_store_session=$imap_session lmtp_store_session=$lmtp_session"
  echo "CRL case=$case_name probe TLS/log: $tls"
  echo "CRL case=$case_name store/log: $after"
  verdict=other
  if [[ $imap == *'a OK'* && $lmtp == *'250 2.1.5'* && $imap_session == yes && $lmtp_session == yes ]];then verdict=accepted
  elif [[ $imap == *'a NO [UNAVAILABLE]'* && $lmtp =~ (^|$'\n')4[0-9][0-9]\  && $imap_session == no && $lmtp_session == no ]];then verdict=tempfail
  fi
  printf '%s\t%s\t%s\t%s\n' "$case_name" "$verdict" "$imap_session" "$lmtp_session" >> "$gate_tmp/crl-observed.tsv"
  [ "$case_name" != A ] || [ "$verdict" = accepted ] || fail 'test 21: positive case A did not reach store through native client mTLS'
  docker rm -f "$name" >/dev/null
 done
 echo 'Observed CRL matrix:';cat "$gate_tmp/crl-observed.tsv"
 expected=$(grep -v '^#' scripts/testdata/gate/crl-probe/expected.tsv || true)
 if [ "$expected" != "$(cat "$gate_tmp/crl-observed.tsv")" ];then fail 'test 21: CRL outcome matrix differs from reviewed pin (first measurement must be reviewed and pinned)';fi
}
