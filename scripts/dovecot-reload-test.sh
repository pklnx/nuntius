#!/bin/bash
# Stock Dovecot reload measurement (pklnx/nuntius#37, part 1 of #2; plan of
# #2, revision 2, step 1). Topology: probe → edge Dovecot → real edge gate
# → real store gate → store Dovecot; sessions beyond the store's capacity
# go to an unmeasured sink Dovecot behind a second store gate. Cases M1,
# M2, M2-CPU, M3 a–e, M4 and N5, then every counter-proof of the plan's
# table in place (mutation → named check fails → restore → passes).
#
#   NUNTIUS_DOVECOT_TEST_IMAGE  verified nuntius-dovecot image ID
#   NUNTIUS_GATE_TEST_IMAGE     verified Nuntius image ID (the gates; the
#                              probe runs in it as a static binary)
#
# Synthetic users, keys and certificates only. Every container, network
# and volume is created by this run and removed at its end. Results:
# docs/development/dovecot-reload.md.
set -euo pipefail
: "${NUNTIUS_DOVECOT_TEST_IMAGE:?set the verified nuntius-dovecot image ID}"
: "${NUNTIUS_GATE_TEST_IMAGE:?set the verified Nuntius image ID}"
cd "$(dirname "$0")/.."
# Both images by their verified ID (sha256:<64 hex>), never a tag: the
# source-built nuntius-dovecot and the Nuntius image (#50).
for id in "$NUNTIUS_DOVECOT_TEST_IMAGE" "$NUNTIUS_GATE_TEST_IMAGE"; do
	id_hex=${id#sha256:}
	case "$id ${#id_hex}" in
	sha256:*' 64') ;;
	*) id_hex=x ;;
	esac
	case $id_hex in
	*[!0-9a-f]*) echo "expected a verified image ID (sha256:<64 hex>), got $id" >&2; exit 1 ;;
	esac
done
dimg=$NUNTIUS_DOVECOT_TEST_IMAGE
gimg=$NUNTIUS_GATE_TEST_IMAGE
fixture=scripts/testdata/dovecot-reload
# Edge limits (maintainer, #2, 2026-12-06): 384 MiB, pids 200, and a
# 32 MiB base_dir tmpfs, where every generation keeps a configuration dump.
edge_mem=384m
edge_pids=200
base_dir_size=32m
# The fixture's gates are plumbing here, not the subject: 256 MiB. On
# Docker Engine the socket buffers of M2's 64 stalled 1 MiB readers are
# charged to the gate's cgroup (the edge gate relays both legs); at 32 MiB
# the edge gate was OOM-killed in CI (#48). Their peaks are recorded for
# #44. RELOAD_GATE_MEM (all gates) and RELOAD_EDGE_GATE_MEM (the edge gate)
# override it while developing.
gate_mem=${RELOAD_GATE_MEM:-256m}
gate_gomemlimit=${RELOAD_GATE_GOMEMLIMIT:-192MiB}
p="${NUNTIUS_TEST_PREFIX:-nuntius-reload}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
failures=0
containers=()
volumes=()
networks=()
tmp=$(mktemp -d)

pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; failures=$((failures + 1)); }
result() { echo "RESULT $*"; }
proof() { echo "COUNTER-PROOF $*"; }

cleanup() {
	local rc=$? c
	set +e
	if [ "$rc" != 0 ] || [ "$failures" != 0 ]; then
		for c in edge store; do
			echo "---- last log lines of $p-$c"
			timeout 10 docker logs --tail 60 "$p-$c" 2>&1 | head -c 16384
		done
		for c in edge-gate store-gate sink-gate; do
			echo "---- $p-$c: $(timeout 10 docker inspect -f 'running={{.State.Running}} oomkilled={{.State.OOMKilled}} exit={{.State.ExitCode}}' "$p-$c" 2>&1); last log lines"
			timeout 10 docker logs --tail 20 "$p-$c" 2>&1 | head -c 8192
		done
	fi
	for c in "${containers[@]}"; do timeout 30 docker rm -f -v "$c" >/dev/null 2>&1; done
	for c in "${volumes[@]}"; do timeout 30 docker volume rm "$c" >/dev/null 2>&1 || rc=1; done
	for c in "${networks[@]}"; do timeout 30 docker network rm "$c" >/dev/null 2>&1 || rc=1; done
	for c in dovecot-reload-probe; do [ ! -f "$tmp/$c" ] || unlink "$tmp/$c"; done
	rmdir "$tmp" || rc=1
	[ "$rc" = 0 ] && [ "$failures" = 0 ] || rc=1
	exit "$rc"
}
trap cleanup EXIT

rand_hex() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n'; }

# helper runs a shell in the Dovecot image: no network, no capabilities.
helper() {
	docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true \
		--read-only --tmpfs /tmp:rw,size=16m "$@"
}
# put <volume> <file> <uid:gid> <mode>: stdin replaces the file atomically
# (temporary file, rename), as the agent will write (plan, design 2).
put() {
	helper -i --user "$3" -v "$1:/v" --entrypoint sh "$dimg" -c \
		'umask 077; t="/v/$1.tmp"; cat >"$t" && chmod "$2" "$t" && mv -f "$t" "/v/$1"' _ "$2" "$4"
}
# The probe binary in a container of the Nuntius image.
probe_run() {
	docker run --rm --pull never --cap-drop ALL --security-opt no-new-privileges:true --read-only \
		-v "$p-bin:/probe:ro" --entrypoint /probe/dovecot-reload-probe "$@"
}
ctl() { docker exec "$p-driver" /probe/dovecot-reload-probe -mode ctl -cmd "$1"; }
sctl() { docker exec "$p-sampler-$1" /probe/dovecot-reload-probe -mode ctl -cmd "$2"; }
# jq on the last reply.
val() {
	local j=$1
	shift
	jq -r "$@" <<<"$j"
}

new_volume() {
	docker volume create "$p-$1" >/dev/null
	volumes+=("$p-$1")
}
# own <volume> <uid:gid> <mode>: sets the volume root's owner and mode.
own() {
	docker run --rm --pull never --network none --cap-drop ALL --cap-add CHOWN --cap-add FOWNER \
		--security-opt no-new-privileges:true --user 0:0 -v "$p-$1:/v" --entrypoint sh "$dimg" \
		-c 'chown "$1" /v && chmod "$2" /v' _ "$2" "$3"
}
# new_network <name>: an internal network with an explicit random /24 in
# 10.0.0.0/8 (Docker Engine accepts --ip only on a network with a
# user-configured subnet); a subnet that overlaps another network is
# retried. Its prefix is in $prefix (the fixture's addresses are
# <prefix>.N).
new_network() {
	local i a b err
	for i in $(seq 1 20); do
		a=$((64 + $(od -An -N1 -tu1 /dev/urandom) % 128))
		b=$(od -An -N1 -tu1 /dev/urandom | tr -d ' ')
		if err=$(docker network create --internal --subnet "10.$a.$b.0/24" \
			-o com.docker.network.bridge.gateway_mode_ipv4=isolated "$p-$1" 2>&1 >/dev/null); then
			networks+=("$p-$1")
			prefix=10.$a.$b
			return 0
		fi
		case $err in *overlap*) ;; *) echo "$err" >&2; return 1 ;; esac
	done
	echo "no free /24 for $p-$1" >&2
	return 1
}

# ---------------------------------------------------------------- setup

setup() {
	echo '---- setup'
	docker image inspect "$dimg" "$gimg" --format '{{.Architecture}} {{.Id}}'
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/dovecot-reload-probe" ./tools/dovecot-reload-probe
	new_network edge
	en=$prefix
	new_network mesh
	mn=$prefix
	new_network store
	sn=$prefix
	new_network sink
	kn=$prefix
	mesh_subnet=$(docker network inspect -f '{{(index .IPAM.Config 0).Subnet}}' "$p-mesh")
	edge_ip=$en.10 edge_gate=$en.20 driver_edge=$en.30
	store_ip=$sn.10 store_gate=$sn.20 driver_store=$sn.30
	sink_ip=$kn.10 sink_gate=$kn.20
	store_gate_mesh=$mn.40 sink_gate_mesh=$mn.41 edge_gate_mesh=$mn.20 control_mesh=$mn.250

	for v in bin state edge-static edge-agent edge-vmail store-static store-agent store-mail store-index \
		sink-static sink-agent sink-mail sink-index; do new_volume "$v"; done
	# The gates' volumes take the image's owners on first mount.
	for g in edge-gate store-gate sink-gate; do new_volume "$g-pki"; new_volume "$g-status"; done
	containers+=("$p-init")
	for g in edge-gate store-gate sink-gate; do
		docker create --name "$p-init" --pull never --network none -v "$p-$g-pki:/var/lib/nuntius/gate" \
			-v "$p-$g-status:/var/lib/nuntius/gate-status" "$gimg" >/dev/null
		docker rm "$p-init" >/dev/null
	done
	for v in state edge-agent store-agent sink-agent; do own "$v" 65532:61143 0750; done
	own bin 0:0 0755
	for v in edge-static store-static sink-static; do own "$v" 0:0 0755; done
	docker create --name "$p-init" --pull never --network none -v "$p-bin:/probe" "$dimg" >/dev/null
	docker cp -q "$tmp/dovecot-reload-probe" "$p-init:/probe/dovecot-reload-probe"
	docker rm "$p-init" >/dev/null
	unlink "$tmp/dovecot-reload-probe"

	# Synthetic PKI, password, API key.
	probe_run --network none --user 65532:61143 -v "$p-state:/state" "$gimg" -mode pki -dir /state
	password=$(rand_hex)
	master_password=$(rand_hex)
	api_key=$(rand_hex)
	printf '%s\n' "$password" | put "$p-state" password 65532:61143 0400
	printf '%s\n' "$api_key" | put "$p-state" api.key 65532:61143 0400
	# Edge hashes cost about as much as a real verification does, so a
	# login burst queues work for the auth-workers; the store's are cheap.
	edge_hash=$(docker run --rm --pull never --network none --entrypoint doveadm "$dimg" -O pw -s SHA512-CRYPT -r 50000 -p "$password")
	store_hash=$(docker run --rm --pull never --network none --entrypoint doveadm "$dimg" -O pw -s SSHA256 -p "$password")
	master_hash=$(docker run --rm --pull never --network none --entrypoint doveadm "$dimg" -O pw -s SSHA256 -p "$master_password")

	# Users: s000–s063 live on the store, k000–k499 on the sink.
	store_users=() sink_users=()
	for i in $(seq 0 63); do store_users+=("$(printf 's%03d@example.org' "$i")"); done
	for i in $(seq 0 499); do sink_users+=("$(printf 'k%03d@example.org' "$i")"); done
	local proto port u base
	for proto in imap pop3 lmtp; do
		port=$(case $proto in imap) echo 0 ;; pop3) echo 1 ;; lmtp) echo 2 ;; esac)
		{
			for u in "${store_users[@]}" "${sink_users[@]}"; do
				base=20000
				[[ $u == k* ]] && base=20004
				printf '%s:%s::::::proxy=y host=s1.store.nuntius.internal hostip=%s port=%d ssl=yes master=nuntius-proxy pass=%s\n' \
					"$u" "$edge_hash" "$edge_gate" $((base + port)) "$master_password"
			done
		} | put "$p-edge-static" "passdb-$proto" 0:0 0444
	done
	helper --user 0:0 -v "$p-edge-static:/v" --entrypoint sh "$dimg" -c 'mkdir -p /v/fixture && mv /v/passdb-* /v/fixture/'
	users_file=$(for u in "${store_users[@]}" "${sink_users[@]}"; do printf '%s:%s::::::\n' "$u" "$store_hash"; done)
	master_file=$(printf 'nuntius-proxy:%s::::::\nnuntius-probe:%s::::::\n' "$master_hash" "$master_hash")
	for r in store sink; do
		printf '%s\n' "$users_file" | put "$p-$r-agent" users 65532:61143 0440
		printf '%s\n' "$master_file" | put "$p-$r-agent" master 65532:61143 0440
	done
	put "$p-edge-static" nuntius-dovecot-start 0:0 0555 <"$fixture/nuntius-dovecot-start"
	for r in store sink; do put "$p-$r-static" nuntius-dovecot-start 0:0 0555 <"$fixture/nuntius-dovecot-start"; done

	# Gate material: bundle 1 on both store gates, routes on the edge gate.
	publish store-gate 1 both
	publish sink-gate 1 both
	jq -nc --arg s "$store_gate_mesh" --arg k "$sink_gate_mesh" '{version: 1, listeners: [
		{port: 20000, remote: ($s + ":7143"), store: "s1.store.nuntius.internal"},
		{port: 20001, remote: ($s + ":7110"), store: "s1.store.nuntius.internal"},
		{port: 20002, remote: ($s + ":7024"), store: "s1.store.nuntius.internal"},
		{port: 20004, remote: ($k + ":7143"), store: "s2.store.nuntius.internal"},
		{port: 20005, remote: ($k + ":7110"), store: "s2.store.nuntius.internal"},
		{port: 20006, remote: ($k + ":7024"), store: "s2.store.nuntius.internal"}]}' |
		put "$p-edge-gate-pki" egress.json 65532:65532 0444
	printf '1\n' | put "$p-edge-gate-pki" generation 65532:65532 0444

	# Gates: the release's gate with production limits, except --max-conns
	# 576 on the edge gate and the sink gate, which carry the 512 measured
	# sessions plus LMTP and the checks' new connections.
	gate store-gate store "$sn" "$store_gate" "$store_gate_mesh" "$store_ip" 192
	gate sink-gate store "$kn" "$sink_gate" "$sink_gate_mesh" "$sink_ip" 576
	gate edge-gate edge "$en" "$edge_gate" "$edge_gate_mesh" "" 576
	gate_wait store-gate 1
	gate_wait sink-gate 1
	gate_applied edge-gate 1

	# Edge set 1: leaf 1 towards the store gates, public leaf A.
	edge_set=0
	new_edge_set leaf1 public-a
	edge_t=$(rand_hex) store_t=$(rand_hex) sink_t=$(rand_hex)
	write_edge_conf
	write_store_conf store "$store_t"
	write_store_conf sink "$sink_t"
	dovecot_static yes

	dovecot_create store "$sn" "$store_ip" 512m 256
	dovecot_create sink "$kn" "$sink_ip" 2g 1024
	dovecot_create edge "$en" "$edge_ip" "$edge_mem" "$edge_pids"
	docker create --name "$p-driver" --pull never --network "$p-edge" --ip "$driver_edge" --user 65532:65532 \
		--cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 1g --pids-limit 256 \
		--tmpfs /tmp:rw,size=8m,mode=1777 -v "$p-state:/state:ro" -v "$p-bin:/probe:ro" \
		--entrypoint /probe/dovecot-reload-probe "$gimg" -mode driver -edge "$edge_ip" -store "$store_ip" -state /state >/dev/null
	containers+=("$p-driver")
	docker network connect --ip "$driver_store" "$p-store" "$p-driver"
	docker start "$p-driver" >/dev/null
	local i
	for i in $(seq 1 100); do ctl '{"cmd":"count"}' >/dev/null 2>&1 && break; done
	ctl '{"cmd":"count"}' >/dev/null
	for r in store sink edge; do
		docker start "$p-$r" >/dev/null
	done
	wait_marker edge "$edge_t" >/dev/null
	wait_marker store "$store_t" >/dev/null
	sampler_start edge
	sampler_start store
	sampler_start edge-gate
	echo "edge $edge_ip, store $store_ip, sink $sink_ip; gates $edge_gate, $store_gate, $sink_gate"
}

# publish <gate> <bundle> <both|bundle|generation>: copies a bundle of the
# fixture PKI into a store gate's material, then its generation file.
publish() {
	local g=$1 n=$2 what=$3
	if [ "$what" != generation ]; then
		helper --user 65532:65532 -v "$p-state:/state:ro" -v "$p-$g-pki:/g" --entrypoint sh "$dimg" -c \
			'cp "/state/$1/bundle.pem" /g/bundle.pem.tmp && chmod 0400 /g/bundle.pem.tmp && mv -f /g/bundle.pem.tmp /g/bundle.pem' _ "$n"
	fi
	if [ "$what" != bundle ]; then
		printf '%s\n' "$n" | put "$p-$g-pki" generation 65532:65532 0444
	fi
}

# gate <name> <role> <private prefix> <private ip> <mesh ip> <target> <max-conns>
gate() {
	local args=(gate --role "$2" --private "$4" --dir /var/lib/nuntius/gate --control "$control_mesh" --mesh-net "$mesh_subnet" --max-conns "$7")
	[ "$2" != store ] || args+=(--mesh "$5" --target "$6")
	local mem=$gate_mem
	[ "$1" != edge-gate ] || mem=${RELOAD_EDGE_GATE_MEM:-$gate_mem}
	docker create --name "$p-$1" --pull never --network "$p-${1%-gate}" --ip "$4" --user 65532:65532 --cap-drop ALL \
		--security-opt no-new-privileges:true --read-only --memory "$mem" --memory-swap "$mem" --pids-limit 64 \
		-e GOMEMLIMIT="$gate_gomemlimit" -e GOMAXPROCS=2 -v "$p-$1-pki:/var/lib/nuntius/gate:ro" \
		-v "$p-$1-status:/var/lib/nuntius/gate-status" "$gimg" "${args[@]}" >/dev/null
	containers+=("$p-$1")
	docker network connect --ip "$5" "$p-mesh" "$p-$1"
	docker start "$p-$1" >/dev/null
}
gate_wait() {
	probe_run --network none --user 65532:65532 -v "$p-$1-status:/status:ro" -v "$p-state:/state:ro" "$gimg" \
		-mode gate-status -address /status/status.sock -bundle "/state/$2" -number "$2"
}
gate_applied() {
	probe_run --network none --user 65532:65532 -v "$p-$1-status:/status:ro" "$gimg" \
		-mode gate-status -address /status/status.sock -number "$2"
}

# new_edge_set <client leaf> <public leaf|mismatch|garbled>: the next
# material set (client.pem and public.pem hold certificate and key).
new_edge_set() {
	edge_set=$((edge_set + 1))
	helper --user 65532:61143 -v "$p-state:/state:ro" -v "$p-edge-agent:/v" --entrypoint sh "$dimg" -c '
		set -e
		umask 027
		d=/v/sets/$1
		mkdir -p "$d"
		case $2 in
		garbled) cat /state/garbled.pem /state/leaf1.key >"$d/client.pem" ;;
		*) cat "/state/$2.pem" "/state/$2.key" >"$d/client.pem" ;;
		esac
		cp /state/service-ca.pem "$d/trust.pem"
		case $3 in
		mismatch) cat /state/public-a.pem /state/mismatch.key >"$d/public.pem" ;;
		*) cat "/state/$3.pem" "/state/$3.key" >"$d/public.pem" ;;
		esac
		chmod 0440 "$d"/*.pem
		chmod 0750 "$d"' _ "$edge_set" "$1" "$2"
}

# The agent-shaped pointer nuntius.conf (plan, design 2), written last.
# edge_greeting_token overrides the per-start token (counter-proof).
write_edge_conf() {
	local set=${1:-$edge_set} d=/var/lib/nuntius/edge-dovecot/sets
	local token=${edge_greeting_token:-'%{env:NUNTIUS_START}'}
	printf '%s\n' "ssl_client_cert_file = $d/$set/client.pem" "ssl_client_key_file = $d/$set/client.pem" \
		"ssl_client_ca_file = $d/$set/trust.pem" "ssl_server_cert_file = $d/$set/public.pem" \
		"ssl_server_key_file = $d/$set/public.pem" "doveadm_api_key = $api_key" \
		"login_greeting = Nuntius ready $edge_t $token" | put "$p-edge-agent" nuntius.conf 65532:61143 0440
}
write_store_conf() {
	printf '%s\n' "doveadm_api_key = $api_key" "login_greeting = Nuntius ready $2 %{env:NUNTIUS_START}" |
		put "$p-$1-agent" nuntius.conf 65532:61143 0440
}
# dovecot_static <yes|no>: the static dovecot.conf with shutdown_clients.
dovecot_static() {
	sed -e "s/@EDGE@/$edge_ip/g" -e "s/@SHUTDOWN@/$1/" -e "s/@AUTH_WORKERS@/${2:-16}/" "$fixture/edge.conf" | put "$p-edge-static" dovecot.conf 0:0 0444
	sed -e "s/@LISTEN@/$store_ip/g" -e "s/@GATE@/$store_gate/" -e "s/@SHUTDOWN@/$1/" -e 's/@IMAP_CLIENT_LIMIT@/1/' \
		"$fixture/store.conf" | put "$p-store-static" dovecot.conf 0:0 0444
	sed -e "s/@LISTEN@/$sink_ip/g" -e "s/@GATE@/$sink_gate/" -e "s/@SHUTDOWN@/$1/" -e 's/@IMAP_CLIENT_LIMIT@/64/' \
		"$fixture/store.conf" | put "$p-sink-static" dovecot.conf 0:0 0444
}
# dovecot_create <role> <prefix> <ip> <memory> <pids>: production limits
# (plan, step 1): cpus 2, no capabilities but SYS_CHROOT, uid 61143,
# read-only root, no swap; started through nuntius-dovecot-start.
dovecot_create() {
	local role=$1 dir=store-dovecot x
	[ "$role" != edge ] || dir=edge-dovecot
	local mail=(-v "$p-$role-mail:/srv/vmail" -v "$p-$role-index:/var/lib/dovecot")
	if [ "$role" = edge ]; then
		mail=(-v "$p-edge-vmail:/srv/vmail")
		# The template's socket buffers (x-client-sockets).
		while IFS= read -r x; do mail+=(--sysctl "$x"); done < <(sed -nE 's/^  (net\.ipv4\.tcp_[rw]mem): (.*)$/\1=\2/p' docker-compose.yml)
	fi
	docker create --name "$p-$role" --pull never --network "$p-$role" --ip "$3" --user 61143:61143 \
		--cap-drop ALL --cap-add SYS_CHROOT --security-opt no-new-privileges:true --read-only \
		--memory "$4" --memory-swap "$4" --pids-limit "$5" --cpus 2 \
		--tmpfs /run/dovecot:uid=61143,gid=61143,mode=0700,size="$base_dir_size" --tmpfs /tmp:uid=61143,gid=61143,mode=0700,size=16m \
		-v "$p-$role-static:/etc/dovecot:ro" -v "$p-$role-agent:/var/lib/nuntius/$dir:ro" "${mail[@]}" \
		"$dimg" sh /etc/dovecot/nuntius-dovecot-start >/dev/null
	containers+=("$p-$role")
}

sampler_start() {
	local id
	id=$(docker inspect -f '{{.Id}}' "$p-$1")
	docker rm -f "$p-sampler-$1" >/dev/null 2>&1 || true
	docker run -d --name "$p-sampler-$1" --pull never --network none --pid "container:$p-$1" --user 65532:65532 \
		--cap-drop ALL --security-opt no-new-privileges:true --read-only --tmpfs /tmp:rw,size=8m,mode=1777 \
		--memory 64m -v /sys/fs/cgroup:/cg:ro -v "$p-bin:/probe:ro" --entrypoint /probe/dovecot-reload-probe \
		"$gimg" -mode sampler -container "$id" >/dev/null
	[[ " ${containers[*]} " == *" $p-sampler-$1 "* ]] || containers+=("$p-sampler-$1")
	local i
	for i in $(seq 1 100); do sctl "$1" '{"cmd":"window"}' >/dev/null 2>&1 && return 0; done
	sctl "$1" '{"cmd":"window"}' >/dev/null
}

wait_marker() { ctl "$(jq -nc --arg t "$1" --arg m "$2" --argjson s "${3:-60}" '{cmd:"marker",target:$t,marker:$m,timeout:$s}')"; }


# ------------------------------------------------------- phase helpers

# uj <s|k> <from> <to>: a JSON array of fixture users.
uj() { seq "$2" "$3" | awk -v p="$1" '{printf "%s%03d@example.org\n", p, $1}' | jq -R . | jq -sc .; }
# need <label> <json>: a driver command the run cannot go on without.
need() {
	if ! r=$(ctl "$2"); then
		fail "$1: $(head -c 4000 <<<"$r")"
		exit 1
	fi
}
# soft <label> <json>: a step whose failure is recorded and the run goes on.
soft() {
	r=$(ctl "$2") || fail "$1: $(head -c 4000 <<<"$r")"
}
# expect_ok <label> <json>: a named check.
expect_ok() {
	if r=$(ctl "$2"); then pass "$1"; return 0; fi
	fail "$1: $(head -c 4000 <<<"$r")"
	return 1
}
cmd() { jq -nc "$@"; }
marker_of() { if [ "$1" = edge ]; then echo "$edge_t"; else echo "$store_t"; fi; }
# bump <edge|store>: a new marker in the agent file, no reload.
bump() {
	if [ "$1" = edge ]; then
		edge_t=$(rand_hex)
		write_edge_conf
	else
		store_t=$(rand_hex)
		write_store_conf store "$store_t"
	fi
}
# reload_to <edge|store>: new marker, generation mark in the sampler,
# reload through the API, then the new marker on a fresh connection. $r
# holds the marker reply (since_reload: SIGHUP to marker); status 1 if the
# marker did not come.
reload_to() {
	bump "$1"
	last_gen[$1]=$(sctl "$1" '{"cmd":"mark"}' | jq -r .generation)
	r=$(ctl "$(cmd --arg t "$1" '{cmd:"reload",target:$t}')") || return 1
	r=$(ctl "$(cmd --arg t "$1" --arg m "$(marker_of "$1")" '{cmd:"marker",target:$t,marker:$m,timeout:60}')")
}
declare -A last_gen=([edge]=0 [store]=0)
snap() { sctl "$1" '{"cmd":"snapshot"}'; }
# started <role>: the container's start time (a restart changes it).
started() { docker inspect -f '{{.State.StartedAt}} {{.RestartCount}} {{.State.Running}}' "$p-$1"; }
# restart_dovecot <edge|store>: restart, new marker seen, new sampler.
restart_dovecot() {
	docker restart -t 10 "$p-$1" >/dev/null
	need "marker after restart of $1" "$(cmd --arg t "$1" --arg m "$(marker_of "$1")" '{cmd:"marker",target:$t,marker:$m,timeout:60}')"
	sampler_start "$1"
	last_gen[$1]=0
}
p95() { jq -s 'sort | .[((length * 95 + 99) / 100 | floor) - 1]'; }
# burners <role> <start|stop>: two shell loops in the container's cgroup,
# the CPU competitor of M2-CPU.
burners() {
	local i
	if [ "$2" = start ]; then
		for i in 1 2; do
			docker exec -d "$p-$1" sh -c 'echo $$ >/tmp/burn-$1.pid.tmp && mv /tmp/burn-$1.pid.tmp /tmp/burn-$1.pid; while :; do :; done' _ "$i"
		done
		for i in $(seq 1 500); do
			docker exec "$p-$1" sh -c '[ -s /tmp/burn-1.pid ] && [ -s /tmp/burn-2.pid ]' && return 0
		done
		fail "burners in $1 did not start"
	else
		docker exec "$p-$1" sh -c 'kill $(cat /tmp/burn-1.pid /tmp/burn-2.pid) && rm -f /tmp/burn-*.pid'
	fi
}

# ------------------------------------------------------------ phases

# Kill time with shutdown_clients = yes (setup starts with it): the M1
# counter-proof, and the time M1's hold must exceed.
phase_kill() {
	echo '---- kill time with shutdown_clients = yes'
	need seed-kill "$(cmd --argjson u "$(jq -sc 'add' <(uj s 60 61) <(uj k 490 491))" '{cmd:"seed",users:$u}')"
	local role
	for role in edge store; do
		need "open kill-$role" "$(cmd --argjson u "$(uj s 60 61)" '{cmd:"open",proto:"imap",group:"kill",users:$u}')"
		need "open kill-$role" "$(cmd --argjson u "$(uj s 62 62)" '{cmd:"open",proto:"pop3",group:"kill",users:$u}')"
		# Sink sessions only for the edge: the store reload does not touch them.
		[ "$role" != edge ] || need "open kill-$role" "$(cmd --argjson u "$(uj k 490 491)" '{cmd:"open",proto:"imap",group:"kill",users:$u}')"
		reload_to "$role" || fail "kill-$role marker: $r"
		# The M1 session check with this mutation: every session ends.
		if r=$(ctl '{"cmd":"wait-ended","group":"kill","target":"'"$role"'","timeout":60}'); then
			kill_s[$role]=$(val "$r" .latest_after_reload_seconds)
			proof "shutdown_clients=yes → M1 fails ($role reload): $(val "$r" .ended) sessions ended, last $(val "$r" .latest_after_reload_seconds) s after the reload ($(val "$r" '.reasons | join("; ")'))"
		else
			fail "counter-proof shutdown_clients=yes ($role): sessions survived: $r"
		fi
	done
	local k
	k=$(printf '%s\n' "${kill_s[edge]}" "${kill_s[store]}" | sort -g | tail -1)
	# M1 holds the slowest kill plus a fifth of it and 2 s before it checks.
	hold=$(awk -v k="$k" 'BEGIN { printf "%.1f", k * 1.2 + 2 }')
	result "kill-time edge=${kill_s[edge]}s store=${kill_s[store]}s; M1 hold=${hold}s"
	# Restore: shutdown_clients = no, restart (the restore of this proof
	# is M1 itself, which follows).
	dovecot_static no
	restart_dovecot edge
	restart_dovecot store
	base_snap_edge=$(snap edge)
	base_snap_store=$(snap store)
	result "baseline edge mem=$(val "$base_snap_edge" '."memory.current"') pids=$(val "$base_snap_edge" '."pids.current"') procs=$(val "$base_snap_edge" -c .by_generation)"
	result "baseline store mem=$(val "$base_snap_store" '."memory.current"') pids=$(val "$base_snap_store" '."pids.current"') procs=$(val "$base_snap_store" -c .by_generation)"
}
declare -A kill_s=()

# Seed: 1 MiB first messages for the users whose sessions M2 stalls, then
# one small message for every user (FETCH 1 needs a message).
phase_seed() {
	echo '---- seed'
	need seed-big "$(cmd --argjson u "$(jq -sc add <(uj s 0 19) <(uj k 0 43))" '{cmd:"seed",users:$u,size:1048576}')"
	need seed-small "$(cmd --argjson u "$(jq -sc add <(uj s 0 63) <(uj k 0 499))" '{cmd:"seed",users:$u}')"
	pass "seed $(val "$r" .delivered) users"
}

# Workload g0: 41 store sessions (31 IMAP, 10 POP3) and 471 on the sink,
# 512 edge-proxied sessions in all.
phase_workload() {
	echo '---- workload: 512 proxied sessions'
	local t0=$SECONDS
	need g0-store-imap "$(cmd --argjson u "$(uj s 0 30)" '{cmd:"open",proto:"imap",group:"g0",users:$u}')"
	need g0-store-pop3 "$(cmd --argjson u "$(uj s 31 40)" '{cmd:"open",proto:"pop3",group:"g0",users:$u}')"
	need g0-sink-imap "$(cmd --argjson u "$(uj k 0 352)" '{cmd:"open",proto:"imap",group:"g0",users:$u}')"
	need g0-sink-pop3 "$(cmd --argjson u "$(uj k 353 470)" '{cmd:"open",proto:"pop3",group:"g0",users:$u}')"
	need g0-count '{"cmd":"count","group":"g0"}'
	[ "$(val "$r" .live)" = 512 ] || fail "workload: $(val "$r" .live) live sessions, want 512"
	local se ss
	se=$(snap edge)
	ss=$(snap store)
	result "workload opened in $((SECONDS - t0)) s; edge mem=$(val "$se" '."memory.current"') window_max=$(val "$se" .window_max_memory) pids=$(val "$se" '."pids.current"') window_max_pids=$(val "$se" .window_max_pids) procs=$(val "$se" -c .by_generation) memory.stat=$(val "$se" -c '."memory.stat"')"
	result "workload store mem=$(val "$ss" '."memory.current"') pids=$(val "$ss" '."pids.current"') procs=$(val "$ss" -c .by_generation)"
	result "per-session edge memory (including the auth-workers the burst started): $(jq -n --argjson a "$(val "$base_snap_edge" '."memory.current"')" --argjson b "$(val "$se" '."memory.current"')" '(($b - $a) / 512 / 1024) | floor') KiB"
	result "auth-worker processes after the login burst (cap 16): $(val "$se" '[.processes[] | select(.name == "auth-worker")] | length'); window pids max $(val "$se" .window_max_pids)"
	g0_snap_edge=$se
	expect_ok "workload check" '{"cmd":"check"}' || true
}

lmtp_users() { jq -sc add <(uj s 41 45) <(uj k 471 475); }

# M1: three series of five reloads (edge, store, both).
phase_m1() {
	echo "---- M1: reloads under load (hold ${hold}s)"
	local series roles role i mk cpu0 cpu1 bad
	for series in edge store both; do
		roles=$series
		[ "$series" != both ] || roles="edge store"
		for role in edge store; do sctl "$role" '{"cmd":"window"}' >/dev/null; done
		need "M1 $series hold LMTP" "$(cmd --argjson u "$(lmtp_users)" '{cmd:"lmtp-hold",name:"m1",users:$u}')"
		bad=0
		for i in 1 2 3 4 5; do
			for role in $roles; do
				cpu0=$(snap "$role" | jq '."cpu.stat".usage_usec')
				if reload_to "$role"; then
					mk=$(val "$r" .since_reload)
				else
					fail "M1 $series reload $i: $role marker: $r"
					bad=1
					continue
				fi
				cpu1=$(snap "$role" | jq '."cpu.stat".usage_usec')
				result "M1 $series reload $i $role: marker after ${mk}s, cpu $(((cpu1 - cpu0) / 1000)) ms"
				echo "$mk" >>"$tmp/m1-marker"
			done
			# A login burst through the new generations (16 proxied IMAP
			# logins at once), closed again.
			if ! r=$(ctl "$(cmd --argjson u "$(jq -sc add <(uj s 46 53) <(uj k 477 484))" '{cmd:"open",proto:"imap",group:"burst",users:$u}')"); then
				fail "M1 $series reload $i: login burst after the reload: $(head -c 2000 <<<"$r")"
				bad=1
			fi
			ctl '{"cmd":"close","group":"burst"}' >/dev/null
			ctl "$(cmd --arg t "${roles##* }" --argjson h "$hold" '{cmd:"settle",target:$t,hold:$h}')" >/dev/null
			if ! r=$(ctl '{"cmd":"check"}'); then
				fail "M1 $series reload $i: session check: $(head -c 3000 <<<"$r")"
				bad=1
			fi
		done
		if r=$(ctl '{"cmd":"lmtp-finish","name":"m1"}') && [ "$(val "$r" '[.codes[] | select(startswith("250"))] | length')" = 10 ]; then
			pass "M1 $series: held LMTP transactions completed with 250 ($(val "$r" -c .codes))"
		else
			fail "M1 $series: held LMTP: $r"
		fi
		for role in edge store; do
			r=$(snap "$role")
			result "M1 $series $role window max mem=$(val "$r" .window_max_memory) pids=$(val "$r" .window_max_pids) memory.stat=$(val "$r" -c '."memory.stat"') procs=$(val "$r" -c .by_generation)"
		done
		[ "$bad" = 1 ] || pass "M1 $series: 5 reloads, $(ctl '{"cmd":"count"}' | jq .live) sessions kept their connection (DONE, NOOP, FETCH tagged OK, no BYE), new marker on new connections, login bursts after each reload"
	done
	result "M1 SIGHUP-to-marker p95 $(p95 <"$tmp/m1-marker") s, max $(sort -g "$tmp/m1-marker" | tail -1) s"
	unlink "$tmp/m1-marker"
}

# Counter-proof of the new-marker check: a reload without a new marker.
phase_marker() {
	echo '---- new-marker counter-proof'
	# The check waits for the new generation's first process (the reload
	# has happened), then expects the marker it was told to expect.
	local want gen
	want=$(rand_hex)
	gen=$(sctl edge '{"cmd":"mark"}' | jq -r .generation)
	last_gen[edge]=$gen
	need "unchanged-marker reload" '{"cmd":"reload","target":"edge"}'
	sctl edge "$(cmd --argjson g "$gen" '{cmd:"wait-gen-started",gen:$g,timeout:60}')" >/dev/null || fail "unchanged-marker: generation $gen did not start"
	r=$(ctl '{"cmd":"greeting","target":"edge"}')
	if [ "$(val "$r" .t)" = "$want" ]; then
		fail "counter-proof marker unchanged: new-marker check passed"
	else
		proof "marker unchanged → new-marker check fails (generation $gen runs, greeting still $(val "$r" .t), expected $want)"
	fi
	if reload_to edge; then pass "new-marker check restored: marker $(val "$r" .t) after $(val "$r" .since_reload)s"; else fail "new-marker restore: $r"; fi
	burst_proof
	auth_burst_check
}

# burst_ok [width]: logins at once right after an edge reload (M1's burst,
# 16 wide; the counter-proof uses 32).
burst_ok() {
	local rc=0 users
	users=$(jq -sc add <(uj s 46 53) <(uj k 477 484))
	[ "${1:-16}" = 16 ] || users=$(jq -sc add <(uj s 46 53) <(uj k 476 499))
	reload_to edge || return 1
	r=$(ctl "$(cmd --argjson u "$users" --argjson w "${1:-16}" '{cmd:"open",proto:"imap",group:"burst",users:$u,max:$w}')") || rc=1
	ctl '{"cmd":"close","group":"burst"}' >/dev/null
	return $rc
}
# burst_proof: auth-worker process_limit 8, below the 16 worker
# connections the auth process may open, against M1's login burst (32 at
# once) after up to five reloads. Whether a burst meets the window depends
# on the runner's speed (CI amd64 hit it once in five attempts, arm64 at the
# second; #48), so this is a recorded figure, not a counter-proof; the
# restore with 16 is asserted.
burst_proof() {
	local i hit=""
	dovecot_static no 8
	for i in 1 2 3 4 5; do
		if ! burst_ok 32; then
			hit="failed at attempt $i: $(val "$r" -c '{opened,failed,first:.failures[0].err}')"
			break
		fi
	done
	result "auth-worker process_limit 8, login burst of 32 after a reload: ${hit:-no failure in 5 attempts (the window was not met on this runner)}"
	dovecot_static no
	if burst_ok && burst_ok; then pass "M1 login burst with process_limit 16 (two reloads)"; else fail "M1 login burst with 16: $r"; fi
}

# auth_burst <cold|warm>: a reload, then 32 passdb lookups at once on the
# edge's auth-client socket (doveadm auth test, inside the container); with
# warm, one lookup is answered first. Prints "<ok> <worker drops>
# <connect errors> <process_limit warnings> <no answer>".
# An old generation's auth process without a worker can lose a lookup during
# the reload (dovecot-reload.md, M1), and doveadm waits for the answer
# without a limit. So every doveadm here ends after burst_limit seconds; a
# lookup, or the whole warm-up, without an answer by then counts as "no
# answer". A lookup on a dropped worker fails after 10 to 13 s.
# "Connect errors" also holds the clients that abort: each writes its
# configuration to /tmp, and 32 at once fill its 16 MiB.
# auth_client is the client's command, for the counter-proof.
burst_limit=20
auth_client=doveadm
auth_burst() {
	local since out
	since=$(date +%s)
	last_gen[edge]=$(sctl edge '{"cmd":"mark"}' | jq -r .generation)
	out=$(docker exec -e KP="$password" "$p-edge" sh -c '
		client=$2 limit=$3
		# lookup <user>: 124 or 137 without an answer in time. It replaces
		# its subshell: the edge has 200 processes at most.
		lookup() { exec timeout -k 2 "$limit" $client auth test -x service=imap -a /run/dovecot/auth-client "$1" "$KP" 2>&1; }
		timeout -k 2 "$limit" doveadm reload || echo "auth burst: doveadm reload failed: $?" >&2
		if [ "$1" = warm ]; then
			end=$(($(date +%s) + limit))
			until (lookup k099@example.org) >/dev/null; do
				[ "$(date +%s)" -lt "$end" ] || { echo lost; break; }
			done
		fi
		n=0
		while [ "$n" -lt 32 ]; do
			u=$(printf "k%03d@example.org" $((100 + n)))
			(
				if o=$(lookup "$u"); then echo ok
				else case $?:$o in 124:* | 137:*) echo lost ;; *"internal auth failure"*) echo worker ;; *) echo connect ;; esac; fi
			) &
			n=$((n + 1))
		done
		wait' _ "$1" "$auth_client" "$burst_limit")
	echo "$(grep -c '^ok' <<<"$out") $(grep -c '^worker' <<<"$out") $(grep -c '^connect' <<<"$out") $(docker logs --since "$since" "$p-edge" 2>&1 | grep -c 'auth-worker): process_limit') $(grep -c '^lost' <<<"$out")"
}
# M1 extension: Dovecot 2.4.5's auth process learns the auth-worker
# process_limit from its first worker; a burst of lookups before that opens
# more worker connections than the limit, and the requests queued on the
# dropped ones fail (temporary failures). After every start and reload this
# window opens again. TLS logins arrive spread out and rarely hit it; 32
# lookups at once on the auth-client socket right after a reload can. The
# trials are recorded, without and with one answered lookup first: the
# warm-up is no mitigation (it is not available over the doveadm HTTP API,
# and it lost lookups in a minimal setup; #48's second review), and the
# window's width depends on the runner, so neither is asserted.
auth_burst_check() {
	local i cold=() warm=() lost
	for i in 1 2 3; do cold+=("$(auth_burst cold)"); done
	for i in 1 2 3; do warm+=("$(auth_burst warm)"); done
	result "M1 auth-client burst of 32 right after a reload (ok, worker drops, connect errors, process_limit warnings, no answer per trial): no warm-up ${cold[*]// /\/}; one answered lookup first ${warm[*]// /\/}"
	# Counter-proof: a client that never answers, in every place.
	lost=$(burst_limit=2 auth_client='tail -f /dev/null --' && auth_burst warm)
	case $lost in
	"0 0 0 "*" 33") proof "auth-client burst with a client that never answers → 33 without an answer, the run goes on" ;;
	*) fail "counter-proof auth-client burst with a client that never answers: $lost, want 0 0 0 <any> 33" ;;
	esac
	reload_to edge || fail "auth burst: edge marker"
}

# M2-CPU: the same under two CPU-bound loops in each container's cgroup.
phase_m2cpu() {
	echo '---- M2-CPU: reloads with the CPUs saturated'
	local role i c0e c0s c1e c1s timeouts=0
	burners edge start
	burners store start
	c0e=$(snap edge | jq -c '."cpu.stat"')
	c0s=$(snap store | jq -c '."cpu.stat"')
	need "M2-CPU hold LMTP" "$(cmd --argjson u "$(lmtp_users)" '{cmd:"lmtp-hold",name:"cpu",users:$u}')"
	need "M2-CPU pinger" '{"cmd":"pinger-start","count":64}'
	for role in edge store; do
		for i in 1 2 3 4 5 6; do
			local u0 u1
			u0=$(snap "$role" | jq '."cpu.stat".usage_usec')
			if reload_to "$role"; then
				echo "$(val "$r" .since_reload)" >>"$tmp/cpu-marker"
				u1=$(snap "$role" | jq '."cpu.stat".usage_usec')
				result "M2-CPU reload $i $role: marker after $(val "$r" .since_reload)s, cgroup cpu incl. the competitor $(((u1 - u0) / 1000)) ms"
			else
				timeouts=$((timeouts + 1))
				fail "M2-CPU reload $i $role: no marker within 60 s: $r"
			fi
		done
	done
	local ping=ok
	r=$(ctl '{"cmd":"pinger-stop"}') || ping=bad
	local noop
	noop=$(val "$r" .noop_p95_ms)
	result "M2-CPU NOOP: $(val "$r" -c '{noops,noop_p50_ms,noop_p95_ms,noop_max_ms,errors}')"
	if r=$(ctl '{"cmd":"lmtp-finish","name":"cpu"}') && [ "$(val "$r" '[.codes[] | select(startswith("250"))] | length')" = 10 ]; then
		pass "M2-CPU held LMTP completed with 250"
	else
		fail "M2-CPU held LMTP: $r"
	fi
	burners edge stop
	burners store stop
	c1e=$(snap edge | jq -c '."cpu.stat"')
	c1s=$(snap store | jq -c '."cpu.stat"')
	result "M2-CPU edge cpu.stat delta $(jq -nc --argjson a "$c0e" --argjson b "$c1e" '$b | with_entries(.value -= ($a[.key] // 0))')"
	result "M2-CPU store cpu.stat delta $(jq -nc --argjson a "$c0s" --argjson b "$c1s" '$b | with_entries(.value -= ($a[.key] // 0))')"
	local mp95
	mp95=$(p95 <"$tmp/cpu-marker")
	unlink "$tmp/cpu-marker"
	result "M2-CPU SIGHUP-to-marker p95 ${mp95}s, NOOP p95 ${noop} ms, timeouts $timeouts, pinger $ping"
	if awk -v m="$mp95" -v n="$noop" 'BEGIN { exit !(m <= 5 && n <= 1000) }' && [ "$timeouts" = 0 ] && [ "$ping" = ok ]; then
		pass "M2-CPU: marker p95 ≤ 5 s, NOOP p95 ≤ 1 s, no timeouts"
	else
		fail "M2-CPU criterion missed: marker p95 ${mp95}s, NOOP p95 ${noop} ms, timeouts $timeouts, pinger $ping"
	fi
	expect_ok "M2-CPU sessions afterwards" '{"cmd":"check"}' || true
}

# m2_eval <label>: the M2 criteria for both measured containers: window
# peaks ≤ 90 % of the limits, no new OOM or pids events, no restart.
# Status 1 if a criterion is missed.
# gates_alive: every fixture gate runs and was not OOM-killed; prints the
# reason otherwise (B1 of #48's second review).
gates_alive() {
	local g st ok=0
	for g in edge-gate store-gate sink-gate; do
		st=$(docker inspect -f '{{.State.Running}} {{.State.OOMKilled}} {{.State.ExitCode}}' "$p-$g" 2>&1) || st="missing $st"
		if [ "$st" != "true false 0" ]; then
			echo "gate $g not alive (running, oomkilled, exit: $st)"
			ok=1
		fi
	done
	return "$ok"
}
# gate_peak: the edge gate's cgroup memory (it relays every proxied byte).
gate_peak() {
	sctl edge-gate '{"cmd":"snapshot"}' | jq -c '{peak: ."memory.peak", window_max: .window_max_memory, max: ."memory.max", stat: ."memory.stat", oom_kill: (."memory.events".oom_kill // 0)}' 2>/dev/null || echo unreadable
}
m2_eval() {
	local label=$1 role snap_ ok=0 ev
	for role in edge store; do
		snap_=$(snap "$role")
		ev=${events0[$role]}
		# The step's maxima: the window before the filler connections and
		# the window after them (m2_step).
		snap_=$(jq -c --argjson m "${pre_mem[$role]:-0}" --argjson q "${pre_pids[$role]:-0}" \
			'.window_max_memory = ([.window_max_memory, $m] | max) | .window_max_pids = ([.window_max_pids, $q] | max)' <<<"$snap_")
		[ "$role" != edge ] || m2_peak_edge=$(jq .window_max_memory <<<"$snap_")
		result "M2 $label $role: $(jq -c '{mem_window_max: .window_max_memory, mem_max: ."memory.max", mem_now: ."memory.stat", pids_window_max: .window_max_pids, pids_max: ."pids.max", memory_events: ."memory.events", pids_events: ."pids.events", by_generation}' <<<"$snap_")"
		result "M2 $label $role base_dir tmpfs: $(tmpfs_use "$role")"
		if ! jq -e --argjson e "$ev" '(.window_max_memory <= 0.9 * ."memory.max") and (.window_max_pids <= 0.9 * ."pids.max")
			and ((."memory.events".oom // 0) == $e.oom) and ((."memory.events".oom_kill // 0) == $e.oom_kill)
			and ((."pids.events".max // 0) == $e.pids_max)' <<<"$snap_" >/dev/null; then
			echo "M2 $label $role: criterion missed"
			ok=1
		fi
		if [ "$(started "$role")" != "${started0[$role]}" ]; then
			echo "M2 $label $role: restarted ($(started "$role"))"
			ok=1
		fi
	done
	result "M2 $label edge gate memory: $(gate_peak)"
	gates_alive || ok=1
	return "$ok"
}
declare -A events0=() started0=() pre_mem=() pre_pids=()
m2_peak_edge=0 g0_snap_edge='{"processes":[]}'
m2_baseline() {
	local role
	for role in edge store; do
		events0[$role]=$(snap "$role" | jq -c '{oom: (."memory.events".oom // 0), oom_kill: (."memory.events".oom_kill // 0), pids_max: (."pids.events".max // 0)}')
		started0[$role]=$(started "$role")
	done
}

# m2_users <k> <kind>: the users step k moves from g0 into its generation.
# si/sp: store IMAP/POP3; kb: the sink IMAP burst; ks: sink IMAP spread
# over the login processes; kp: sink POP3 spread.
m2_users() {
	local k=$1
	case $2 in
	si) uj s $(((k - 1) * 4)) $(((k - 1) * 4 + 3)) ;;
	sp) uj s $((31 + k - 1)) $((31 + k - 1)) ;;
	kb) uj k $(((k - 1) * 60)) $(((k - 1) * 60 + 11)) ;;
	ks) uj k $(((k - 1) * 60 + 12)) $(((k - 1) * 60 + 59)) ;;
	kp) uj k $((353 + (k - 1) * 12)) $((353 + (k - 1) * 12 + 11)) ;;
	esac
}
m2_step_users() { jq -sc add <(m2_users "$1" si) <(m2_users "$1" sp) <(m2_users "$1" kb) <(m2_users "$1" ks) <(m2_users "$1" kp); }
# m2_open <group> <k>: the new generation's load, as a generation that
# served the whole workload would carry it:
#   - one 16-wide login burst (4 store, 12 sink IMAP), which starts all 16
#     auth-workers of the generation (checked);
#   - 48 sink IMAP and 13 POP3 logins shuffled in between 448 and 180 plain
#     TCP connections (closed again), so that the sessions spread over 8
#     imap-login and 3 pop3-login processes, as many as g0 has;
#   - stalled readers on the IMAP sessions.
# The filler connections are not part of the load: the memory and pids
# maxima are taken before and after them (m2_step).
m2_open() {
	local g=$1 k=$2 rc=0 role n
	if ! r=$(ctl "$(cmd --arg g "$g" --argjson u "$(jq -sc add <(m2_users "$k" si) <(m2_users "$k" kb))" '{cmd:"open",proto:"imap",group:$g,users:$u,max:16}')"); then
		echo "$g burst: $(head -c 2000 <<<"$r")"
		rc=1
	fi
	n=$(snap edge | jq --argjson g "${last_gen[edge]}" '[.processes[] | select(.gen == $g and .name == "auth-worker")] | length')
	if [ "$n" != 16 ]; then
		echo "$g: generation ${last_gen[edge]} has $n auth-workers after the burst, want 16"
		rc=1
	fi
	for role in edge store; do
		r=$(snap "$role")
		pre_mem[$role]=$(val "$r" .window_max_memory)
		pre_pids[$role]=$(val "$r" .window_max_pids)
	done
	if ! r=$(ctl "$(cmd --arg g "$g" --argjson u "$(m2_users "$k" ks)" '{cmd:"open",proto:"imap",group:$g,users:$u,count:448}')"); then
		echo "$g imap spread: $(head -c 2000 <<<"$r")"
		rc=1
	fi
	if ! r=$(ctl "$(cmd --arg g "$g" --argjson u "$(jq -sc add <(m2_users "$k" sp) <(m2_users "$k" kp))" '{cmd:"open",proto:"pop3",group:$g,users:$u,count:180}')"); then
		echo "$g pop3 spread: $(head -c 2000 <<<"$r")"
		rc=1
	fi
	sctl edge '{"cmd":"window"}' >/dev/null
	sctl store '{"cmd":"window"}' >/dev/null
	# Stalled readers: FETCH BODY[] of the 1 MiB message, never read.
	ctl "$(cmd --arg g "$g" '{cmd:"stall",group:$g}')" >/dev/null || rc=1
	return "$rc"
}
# m2_pinned <gen> <label>: once generation <gen> is old, every login
# process it keeps holds a session (a who row) and it keeps at least 10,
# about as many as g0 (7 imap-login, 3-4 pop3-login; the spread aims at 8 +
# 3). Idle login processes of an old generation exit; the check waits for
# that (the condition, bounded by 60 s).
m2_pinned() {
	local gen=$1 label=$2 who procs left n want deadline=$((SECONDS + 60))
	want=10
	while :; do
		who=$(ctl '{"cmd":"who","target":"edge"}' | jq -c '.pids // {}') || who='{}'
		procs=$(snap edge | jq -c --argjson g "$gen" '[.processes[] | select(.gen == $g and (.name == "imap-login" or .name == "pop3-login")) | .pid | tostring]')
		left=$(jq -nc --argjson w "$who" --argjson p "$procs" '[$p[] | select($w[.] | not)]')
		[ "$left" != '[]' ] && [ "$SECONDS" -lt "$deadline" ] || break
		sleep 1
	done
	n=$(jq length <<<"$procs")
	result "M2 $label: generation $gen keeps $n login processes $procs (required: $want; g0 at the workload: $(jq '[.processes[] | select(.gen == 0 and (.name == "imap-login" or .name == "pop3-login"))] | length' <<<"$g0_snap_edge")), without a session: $left"
	[ "$left" = '[]' ] && [ "$n" -ge "$want" ]
}
# m2_step <label> <group> <k>: window, reload both, open and stall the
# step's group in the new generations, LMTP at the process limit, measure.
m2_step() {
	local label=$1 g=$2 k=$3 rc=0
	sctl edge '{"cmd":"window"}' >/dev/null
	sctl store '{"cmd":"window"}' >/dev/null
	sctl edge-gate '{"cmd":"window"}' >/dev/null || true
	pre_mem=() pre_pids=()
	# Failures inside a step are printed; the caller names the result (a
	# counter-proof expects them).
	reload_to edge || { echo "$label: edge marker: $(head -c 1000 <<<"$r")"; rc=1; }
	reload_to store || { echo "$label: store marker: $(head -c 1000 <<<"$r")"; rc=1; }
	m2_open "$g" "$k" || rc=1
	if ! r=$(ctl "$(cmd --argjson u "$(lmtp_users)" '{cmd:"lmtp-hold",name:"m2",users:$u}')"); then
		echo "$label: LMTP hold: $r"
		rc=1
	fi
	m2_eval "$label" || rc=1
	if ! r=$(ctl '{"cmd":"lmtp-finish","name":"m2"}') || [ "$(val "$r" '[.codes[] | select(startswith("250"))] | length')" != 10 ]; then
		echo "$label: held LMTP: $r"
		rc=1
	fi
	if ! r=$(ctl '{"cmd":"check","count":-1}'); then
		echo "$label: session check: $(head -c 2000 <<<"$r")"
		rc=1
	fi
	return "$rc"
}

# M2: K = 1…5 old generations holding sessions over their login processes.
# m2_kick_then_reload: the agent's rule for a need reload (maintainer, #2,
# 2026-12-06, and #40, Q2 (a)). With g0's generation old and g1's current, the
# next reload would pin a second old generation; instead every session of the
# old generation is kicked (by generation, from the classification) and the
# reload follows at once. Then the old generation must drain; if it does not,
# it is kicked once more, which is an error. The kicked clients log in again.
# Criteria: K stays 1 (no process of the kicked generation left), the M2
# gates hold (memory peak ≤ 90 % of the limit), g1's sessions survive, every
# kicked client logs in again.
m2_kick_then_reload() {
	local rc=0 kicked imap pop3 gens
	sctl edge '{"cmd":"window"}' >/dev/null
	sctl store '{"cmd":"window"}' >/dev/null
	sctl edge-gate '{"cmd":"window"}' >/dev/null || true
	pre_mem=() pre_pids=()
	local live0
	live0=$(ctl '{"cmd":"count","group":"g0"}' | jq .live)
	if ! kicked=$(ctl '{"cmd":"kick-gen","gen":0}'); then
		echo "kick-then-reload: kick: $(head -c 1000 <<<"$kicked")"
		rc=1
	fi
	result "M2 kick-then-reload: kicked $(val "$kicked" .kicked) users of generation 0 in $(val "$kicked" .batches) proxyKick calls (g0 had $live0 live sessions)"
	if [ "$(val "$kicked" .kicked)" != "$live0" ]; then
		echo "kick-then-reload: kicked $(val "$kicked" .kicked), want every live g0 session ($live0)"
		rc=1
	fi
	reload_to edge || { echo "kick-then-reload: edge marker"; rc=1; }
	if r=$(sctl edge '{"cmd":"wait-gen-gone","gen":0,"timeout":120}'); then
		result "M2 kick-then-reload: generation 0 drained $(val "$r" .seconds)s after the reload"
	else
		echo "kick-then-reload: generation 0 stays after the reload; kicked once more: $(head -c 1000 <<<"$r")"
		ctl '{"cmd":"kick-gen","gen":0}' >/dev/null || true
		sctl edge '{"cmd":"wait-gen-gone","gen":0,"timeout":120}' >/dev/null || echo "kick-then-reload: generation 0 stays after the second kick"
		rc=1
	fi
	ctl '{"cmd":"close","group":"g0"}' >/dev/null || true
	reload_to store || { echo "kick-then-reload: store marker"; rc=1; }
	imap=$(val "$kicked" -c '.imap // []')
	pop3=$(val "$kicked" -c '.pop3 // []')
	if ! r=$(ctl "$(cmd --argjson u "$imap" '{cmd:"open",proto:"imap",group:"g0b",users:$u}')"); then echo "kick-then-reload: IMAP log-in again: $(head -c 1000 <<<"$r")"; rc=1; fi
	if ! r=$(ctl "$(cmd --argjson u "$pop3" '{cmd:"open",proto:"pop3",group:"g0b",users:$u}')"); then echo "kick-then-reload: POP3 log-in again: $(head -c 1000 <<<"$r")"; rc=1; fi
	result "M2 kick-then-reload: logged in again: $(ctl '{"cmd":"count","group":"g0b"}' | jq -c '{live,ended}') of $(jq -n --argjson a "$imap" --argjson b "$pop3" '($a + $b) | length')"
	gens=$(snap edge | jq -c '[.by_generation | keys[] | select(. != "shared")]')
	result "M2 kick-then-reload: edge generations with processes: $gens"
	if jq -e 'index("0")' <<<"$gens" >/dev/null; then echo "kick-then-reload: generation 0 still has processes"; rc=1; fi
	if ! r=$(ctl "$(cmd --argjson u "$(lmtp_users)" '{cmd:"lmtp-hold",name:"m2",users:$u}')"); then echo "kick-then-reload: LMTP hold: $r"; rc=1; fi
	m2_eval "kick-then-reload" || rc=1
	if ! r=$(ctl '{"cmd":"lmtp-finish","name":"m2"}') || [ "$(val "$r" '[.codes[] | select(startswith("250"))] | length')" != 10 ]; then echo "kick-then-reload: held LMTP: $r"; rc=1; fi
	expect_ok "M2 kick-then-reload: g1's sessions survive" '{"cmd":"check","group":"g1"}' || rc=1
	# check skips stalled sessions (every g1 IMAP session is stalled), so
	# every g1 user must also still have a who row.
	local missing
	missing=$(jq -nc --argjson u "$(m2_step_users 1)" --argjson w "$(ctl '{"cmd":"who","target":"edge"}' | jq -c '.users // {}')" '[$u[] | select($w[.] | not)]')
	if [ "$missing" = '[]' ]; then
		pass "M2 kick-then-reload: every g1 user ($(jq length <<<"$(m2_step_users 1)")) still has a who row"
	else
		fail "M2 kick-then-reload: g1 users without a who row: $missing"
		rc=1
	fi
	expect_ok "M2 kick-then-reload: the clients that logged in again work" '{"cmd":"check","group":"g0b"}' || rc=1
	if [ "$rc" = 0 ]; then
		pass "M2 kick-then-reload: K stays 1, peaks ≤ 90 % of the limits, no OOM, g1 kept, kicked clients logged in again"
	else
		fail "M2 kick-then-reload"
	fi
}
phase_m2() {
	echo '---- M2: old generations at capacity (budget: one old generation)'
	gates_alive || fail "M2: a fixture gate is not alive at the start"
	m2_baseline
	local k
	# K = 1: the workload's generation g0 old, g1 current.
	need "M2 K=1 rotate" "$(cmd --argjson u "$(m2_step_users 1)" '{cmd:"close",group:"g0",users:$u}')"
	K_old=0
	if m2_step "K=1" g1 1; then
		gen_of_group[g1]=${last_gen[edge]}
		pass "M2 K=1: peaks ≤ 90 % of the limits, no OOM, no pids events, no restart, sessions and LMTP intact, 16 auth-workers"
		K_old=1
	else
		gen_of_group[g1]=${last_gen[edge]}
		fail "M2 K=1: criterion missed"
	fi
	m2_kick_then_reload
	# The g1 generation is old after the kick step's reload: pinned?
	if m2_pinned "${gen_of_group[g1]}" "K=1"; then pass "M2 K=1: every login process of g1's generation pinned (at least 10)"; else fail "M2 K=1: g1's generation not pinned as required"; K_old=0; fi
	result "K_old=$K_old (old generations at capacity that met every M2 criterion; budget: 1)"
	[ "$K_old" -ge 1 ] && pass "M2: K_old ≥ 1" || fail "M2: K_old $K_old < 1"
	# Counter-proof: the next reload without the kick pins a second old
	# generation (K = 2). It is the last load step of M2: what it ends is
	# closed below, and the recovery restarts a Dovecot that no longer
	# greets.
	need "M2 K=2 rotate" "$(cmd --argjson u "$(m2_step_users 2)" '{cmd:"close",group:"g0b",users:$u}')"
	if m2_step "K=2 without the kick" g2 2; then
		fail "counter-proof reload without the kick (K = 2): M2 still passed"
	else
		proof "reload without the kick (K = 2) → M2 fails"
	fi
	gen_of_group[g2]=${last_gen[edge]}
	# Unwind: close group by group and wait for each generation's
	# processes to go.
	reload_to edge || true
	reload_to store || true
	for k in g2 g0b g1; do
		ctl "$(cmd --arg g "$k" '{cmd:"close",group:$g}')" >/dev/null || true
	done
	for k in g2 g1; do
		if r=$(sctl edge "$(cmd --argjson g "${gen_of_group[$k]}" '{cmd:"wait-gen-gone",gen:$g,timeout:120}')"); then
			result "M2 unwind: edge generation ${gen_of_group[$k]} gone after $(val "$r" .seconds)s"
		else
			fail "M2 unwind: generation ${gen_of_group[$k]}: $(head -c 2000 <<<"$r")"
		fi
	done
	need "M2 close g0" '{"cmd":"close"}'
	local role base
	# After a failed step a Dovecot may no longer start login processes;
	# the later cases need a working one, so a stale one is restarted
	# (recorded; the M2 figures above are unaffected).
	for role in edge store; do
		if ! ctl "$(cmd --arg t "$role" --arg m "$(marker_of "$role")" '{cmd:"marker",target:$t,marker:$m,timeout:30}')" >/dev/null; then
			result "M2 recovery: $role does not greet with its current marker; restarted"
			restart_dovecot "$role"
			[ "$role" = edge ] && base_snap_edge=$(snap edge) || base_snap_store=$(snap store)
		fi
	done
	for role in edge store; do
		if [ "$role" = edge ]; then base=$(val "$base_snap_edge" '."pids.current"'); else base=$(val "$base_snap_store" '."pids.current"'); fi
		if r=$(sctl "$role" "$(cmd --argjson m "$base" '{cmd:"wait-pids",max:$m,timeout:240}')"); then
			pass "M2 $role pids back at the baseline $base after $(val "$r" .seconds)s"
		else
			fail "M2 $role pids not back at the baseline $base: $(head -c 3000 <<<"$r")"
		fi
	done
}
declare -A gen_of_group=()

# The M2 counter-proofs: pids limit at baseline+1, memory limit just below
# the peak; each restored and passing again.
phase_m2_proofs() {
	echo '---- M2 counter-proofs'
	local base peak lim
	m2_baseline
	# Reference run with the production limits; its peak sets the
	# memory mutation.
	if m2_step "reference" cpref 1; then pass "M2 reference step"; else fail "M2 reference step"; fi
	peak=$m2_peak_edge
	m2_unwind_group cpref
	base=$(snap edge | jq '."pids.current"')
	docker update --pids-limit $((base + 1)) "$p-edge" >/dev/null
	m2_baseline
	if m2_step "pids-limit=$((base + 1))" cppids 1; then
		fail "counter-proof pids limit at baseline+1: M2 still passed"
	else
		proof "pids limit at baseline+1 ($((base + 1))) → M2 fails"
	fi
	docker update --pids-limit "$edge_pids" "$p-edge" >/dev/null
	m2_recover cppids
	m2_baseline
	if m2_step "pids-limit restored" cppids2 1; then pass "M2 passes again with pids limit $edge_pids"; else fail "M2 after restoring the pids limit"; fi
	m2_unwind_group cppids2
	lim=$((peak - 1048576))
	docker update --memory "$lim" --memory-swap "$lim" "$p-edge" >/dev/null
	m2_baseline
	if m2_step "memory-limit=$lim" cpmem 1; then
		fail "counter-proof memory limit just below the peak ($lim < $peak): M2 still passed"
	else
		proof "memory limit just below the peak ($lim, peak $peak) → M2 fails"
	fi
	docker update --memory "$edge_mem" --memory-swap "$edge_mem" "$p-edge" >/dev/null
	m2_recover cpmem
	m2_baseline
	if m2_step "memory-limit restored" cpmem2 1; then pass "M2 passes again with $edge_mem"; else fail "M2 after restoring the memory limit"; fi
	m2_unwind_group cpmem2
}
# m2_unwind_group <group>: close it and wait until its generation is gone.
m2_unwind_group() {
	local g=$1 gen=${last_gen[edge]}
	ctl "$(cmd --arg g "$g" '{cmd:"close",group:$g}')" >/dev/null || true
	reload_to edge || fail "$g unwind: edge marker"
	reload_to store || fail "$g unwind: store marker"
	sctl edge "$(cmd --argjson g "$gen" '{cmd:"wait-gen-gone",gen:$g,timeout:120}')" >/dev/null || fail "$g unwind: generation $gen stays"
}
# m2_recover <group>: after a mutation, the edge may have lost processes;
# restart it if it stopped, then unwind the group.
# m2_recover <group>: after a limit mutation, close the group and restart
# the edge Dovecot (and its sampler) every time: a mutation can leave a
# half-started generation behind (#48's second review, B2), and the restore
# step's claim is "passes again with the limit", not "drains after the
# starvation".
m2_recover() {
	ctl "$(cmd --arg g "$1" '{cmd:"close",group:$g}')" >/dev/null || true
	if [ "$(docker inspect -f '{{.State.Running}}' "$p-edge")" != true ]; then
		echo "edge stopped under the mutation"
		docker start "$p-edge" >/dev/null
		need "edge marker after the mutation" "$(cmd --arg m "$edge_t" '{cmd:"marker",target:"edge",marker:$m,timeout:60}')"
		sampler_start edge
		last_gen[edge]=0
	else
		restart_dovecot edge
	fi
}

# leaf_ctl <leaf> <refused|accepted>: one handshake with a client leaf at
# the store gate, as the gate's positive control.
leaf_ctl() {
	probe_run --network "$p-mesh" --user 65532:61143 -v "$p-state:/state:ro" "$gimg" -mode leaf \
		-cert "/state/$1.pem" -key "/state/$1.key" -ca /state/service-ca.pem -address "$store_gate_mesh:7143" -expect "$2"
}
newlogin() { ctl "$(cmd --argjson u "$(uj "$1" "$2" "$2")" --arg n "${3:-}" '{cmd:"newconn",proto:"imap",users:$u,name:$n}')"; }

# M3: material rotation.
phase_m3() {
	echo '---- M3: material'
	fresh_phase M3
	soft "g3 open" "$(cmd --argjson u "$(uj s 0 19)" '{cmd:"open",proto:"imap",group:"g3",users:$u}')"
	soft "g3 open" "$(cmd --argjson u "$(uj k 0 19)" '{cmd:"open",proto:"imap",group:"k3",users:$u}')"

	# (a) A new public certificate.
	new_edge_set leaf1 public-b
	if reload_to edge && r=$(newlogin s 50 public-b.pem); then
		pass "M3a: new connections present public leaf B after the reload"
	else
		fail "M3a: $r"
	fi
	expect_ok "M3a: old sessions kept" '{"cmd":"check"}' || true

	# (b) A new client leaf, then the old one revoked.
	new_edge_set leaf2 public-b
	reload_to edge || fail "M3b marker: $r"
	expect_ok "M3b: old sessions survive the reload to leaf 2" '{"cmd":"check"}' || true
	expect_ok "M3b: new store login with leaf 2" "$(cmd --argjson u "$(uj s 50 50)" '{cmd:"newconn",proto:"imap",users:$u}')" || true
	publish store-gate 2 both
	gate_wait store-gate 2
	if leaf_ctl leaf1 refused && leaf_ctl leaf2 accepted; then
		pass "M3b: positive control after the gate list: leaf 1 refused, leaf 2 accepted"
	else
		fail "M3b: positive control"
	fi
	expect_ok "M3b: new store login after the revocation" "$(cmd --argjson u "$(uj s 51 51)" '{cmd:"newconn",proto:"imap",users:$u}')" || true
	r=$(ctl '{"cmd":"wait-ended","group":"g3","target":"edge","timeout":60}') || true
	result "M3b: store sessions proxied with the revoked leaf 1 after the gate list: $(val "$r" -c '{ended, reasons}') (G6 recheck of the gate)"
	expect_ok "M3b: sink sessions (leaf 1 not revoked there) kept" '{"cmd":"check","group":"k3"}' || true

	# Counter-proofs on bundle 3 (revokes leaf 2): the leaf is swapped in
	# the file but Dovecot is not reloaded, and the positive control runs
	# before the gate has the list (the generation file comes later).
	soft "g3 reopen" "$(cmd --argjson u "$(uj s 0 9)" '{cmd:"open",proto:"imap",group:"g3",users:$u}')"
	new_edge_set leaf3 public-b
	bump edge
	publish store-gate 3 bundle
	if leaf_ctl leaf2 refused; then
		fail "counter-proof M3b without waiting for the gate list: positive control passed"
	else
		proof "M3b without waiting for the gate list → positive control fails (leaf 2 still accepted)"
	fi
	publish store-gate 3 generation
	gate_wait store-gate 3
	if leaf_ctl leaf2 refused && leaf_ctl leaf3 accepted; then pass "M3b positive control after waiting: leaf 2 refused, leaf 3 accepted"; else fail "M3b positive control on list 3"; fi
	if r=$(ctl "$(cmd --argjson u "$(uj s 52 52)" '{cmd:"newconn",proto:"imap",users:$u}')"); then
		fail "counter-proof certificate swapped without reload: new store login passed"
	else
		proof "certificate swapped without reload → M3b fails (new store login: $(val "$r" .login))"
	fi
	reload_to edge || fail "M3b restore marker"
	expect_ok "M3b restored: new store login after the reload to leaf 3" "$(cmd --argjson u "$(uj s 52 52)" '{cmd:"newconn",proto:"imap",users:$u}')" || true
	ctl '{"cmd":"wait-ended","group":"g3","target":"edge","timeout":60}' >/dev/null || true
	soft "g3 reopen" "$(cmd --argjson u "$(uj s 0 9)" '{cmd:"open",proto:"imap",group:"g3",users:$u}')"

	# (c) A refused configuration: a material set that does not exist.
	local since old_t old_s
	old_t=$edge_t
	old_s=$(ctl '{"cmd":"greeting","target":"edge"}' | jq -r .s)
	since=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
	edge_t=$(rand_hex)
	write_edge_conf 99
	r=$(ctl '{"cmd":"reload","target":"edge"}') || true
	# The plan: the reload answers OK although the configuration is refused.
	if [ "$(val "$r" .kind)" = doveadmResponse ]; then
		pass "M3c: the API answers the reload OK ($(val "$r" -c '{kind,status}'))"
	else
		fail "M3c: API answer to the reload: $(val "$r" -c '{kind,status,error}')"
	fi
	local i seen=""
	for i in $(seq 1 600); do
		seen=$(docker logs --since "$since" "$p-edge" 2>&1 | grep -m1 -iE 'error' || true)
		[ -z "$seen" ] || break
	done
	r=$(ctl '{"cmd":"greeting","target":"edge"}')
	if [ -n "$seen" ] && [ "$(val "$r" .t)" = "$old_t" ] && [ "$(val "$r" .s)" = "$old_s" ]; then
		pass "M3c: refused configuration keeps the old marker and start token (log: ${seen:0:300})"
	else
		fail "M3c: log '${seen:0:300}', greeting $(val "$r" -c '{t,s}'), want T $old_t"
	fi
	expect_ok "M3c: new connections get the previous material (public leaf B)" '{"cmd":"newconn","proto":"imap","name":"public-b.pem"}' || true
	expect_ok "M3c: sessions kept" '{"cmd":"check"}' || true
	if reload_to edge; then pass "M3c restored: marker advances with the valid set"; else fail "M3c restore: $r"; fi

	# (d) Users and master data without a reload.
	m3d
	expect_ok "M3: sessions kept through M3a–d" '{"cmd":"check"}' || true
	# M3a–d pinned old generations (their configuration dumps fill the
	# base_dir tmpfs, see M2). M3e starts from one generation with its own
	# sessions.
	fresh_phase M3e
	soft "m3e open" "$(cmd --argjson u "$(uj s 0 9)" '{cmd:"open",proto:"imap",group:"g3e",users:$u}')"
	# (e) Readable but invalid material: the marker still advances.
	local bad
	for bad in "leaf3 mismatch" "garbled public-b"; do
		new_edge_set $bad
		if reload_to edge; then
			if r=$(newlogin s 53); then
				result "M3e ($bad): marker advanced, and a new login still worked: $(val "$r" -c .)"
			else
				result "M3e ($bad): marker advanced after $(val "$(ctl '{"cmd":"greeting","target":"edge"}')" .t) although new logins fail: $(val "$r" -c '{tls,login}')"
			fi
			pass "M3e ($bad): the marker advances, so it does not prove valid material"
		else
			fail "M3e ($bad): marker did not advance: $r"
		fi
	done
	new_edge_set leaf3 public-b
	reload_to edge || fail "M3e restore marker"
	expect_ok "M3e restored: new login" "$(cmd --argjson u "$(uj s 53 53)" '{cmd:"newconn",proto:"imap",users:$u}')" || true
	expect_ok "M3e: sessions kept" '{"cmd":"check"}' || true
}

# put_users <password> <mtime epoch>: the store's users file with
# s063's password replaced, written atomically with a fixed mtime.
put_users() {
	local h
	h=$(docker run --rm --pull never --network none --entrypoint doveadm "$dimg" -O pw -s SSHA256 -p "$1")
	{ printf '%s\n' "$users_file" | grep -v '^s063@'; printf 's063@example.org:%s::::::\n' "$h"; } |
		helper -i --user 65532:61143 -v "$p-store-agent:/v" --entrypoint sh "$dimg" -c \
			'umask 077; cat >/v/users.tmp && chmod 0440 /v/users.tmp && touch -d "@$1" /v/users.tmp && mv -f /v/users.tmp /v/users' _ "$2"
}
login_as() { ctl "$(cmd --arg u "$1" --arg pw "$2" '{cmd:"login",users:[$u],password:$pw}')" | jq -r .result; }
# login_poll <user> <password>: logs in until the answer is OK, starting
# retries for up to 3 s (the passwd-file is reread at most once a second;
# design 3). A refused attempt takes the store's 2 s auth_failure_delay, so
# an OK can come at up to about 5 s. Sets $login_answer (the last answer)
# and $login_s (seconds until OK, or until it gave up); status 0 on OK.
login_poll() {
	local start=$EPOCHREALTIME
	while :; do
		login_answer=$(login_as "$1" "$2")
		login_s=$(jq -n --argjson a "$start" --argjson b "$EPOCHREALTIME" '($b - $a) * 1000 | round / 1000')
		[ "$login_answer" != OK ] || return 0
		jq -e --argjson s "$login_s" '$s >= 3' <<<null >/dev/null && return 1
		sleep 0.1
	done
}
m3d() {
	local t0 p1 p2 p3 m2 s0
	t0=$(date +%s)
	s0=$(ctl '{"cmd":"greeting","target":"store"}' | jq -c '{t,s}')
	p1=$(rand_hex) p2=$(rand_hex) p3=$(rand_hex)
	put_users "$p1" "$t0"
	if login_poll s063@example.org "$p1"; then
		pass "M3d: new user password used without a reload (after $login_s s)"
	else
		fail "M3d: new password refused for $login_s s (last answer: $login_answer)"
	fi
	result "M3d: new user password took $login_s s"
	# Master data: a new master password for nuntius-probe.
	m2=$(rand_hex)
	local mh
	mh=$(docker run --rm --pull never --network none --entrypoint doveadm "$dimg" -O pw -s SSHA256 -p "$m2")
	printf 'nuntius-proxy:%s::::::\nnuntius-probe:%s::::::\n' "$master_hash" "$mh" | put "$p-store-agent" master 65532:61143 0440
	if login_poll 's000@example.org*nuntius-probe' "$m2"; then
		pass "M3d: new master password used without a reload (after $login_s s)"
	else
		fail "M3d: new master password refused for $login_s s (last answer: $login_answer)"
	fi
	# N1: the same size within the same second. The counter-proof first:
	# the mtime is not raised, so the cached file stays in use for the
	# whole bound.
	put_users "$p2" "$t0"
	if login_poll s063@example.org "$p2"; then
		fail "counter-proof N1 without raised mtime: the new password was used after $login_s s"
	else
		proof "N1 rewrite (same size, same second) without raising the mtime → M3d fails for $login_s s (login: $login_answer)"
	fi
	put_users "$p3" $((t0 + 1))
	if login_poll s063@example.org "$p3"; then
		pass "M3d N1: same-size rewrite with the mtime raised by 1 s is used (after $login_s s)"
		result "M3d: raised-mtime rewrite took $login_s s"
	else
		fail "M3d N1: raised mtime not used for $login_s s (last answer: $login_answer)"
	fi
	if [ "$(ctl '{"cmd":"greeting","target":"store"}' | jq -c '{t,s}')" = "$s0" ]; then pass "M3d: store neither reloaded nor restarted"; else fail "M3d: store marker or token changed"; fi
}

# M4: the doveadm API, who, the start token, classification, proxyKick.
# tmpfs_use <role>: the base_dir tmpfs, where each generation keeps its
# configuration dump.
tmpfs_use() { docker exec "$p-$1" df -k /run/dovecot | awk 'NR == 2 { print $3 " KiB used of " $2 }'; }
# fresh_phase: close every session of earlier phases and wait until their
# old generations are gone, so a phase pins only its own generations.
fresh_phase() {
	gates_alive || fail "$1: a fixture gate is not alive"
	ctl '{"cmd":"close"}' >/dev/null
	unwind_old edge
	unwind_old store
	result "$1 starts with base_dir tmpfs edge $(tmpfs_use edge), store $(tmpfs_use store)"
}
# unwind_old <role>: wait until only the current generation and the shared
# processes are left.
unwind_old() {
	local g cur
	r=$(snap "$1")
	cur=$(val "$r" .generation)
	for g in $(val "$r" --argjson c "$cur" '.by_generation | keys[] | select(. != "shared") | tonumber | select(. != $c)'); do
		sctl "$1" "$(cmd --argjson g "$g" '{cmd:"wait-gen-gone",gen:$g,timeout:120}')" >/dev/null || fail "unwind $1: generation $g stays"
	done
}

phase_m4() {
	echo '---- M4: doveadm API'
	fresh_phase M4
	local name key
	for name in quotaRecalc mailboxDelete; do
		r=$(ctl "$(cmd --arg n "$name" '{cmd:"api",target:"edge",name:$n,key:"good",body:"{\"user\":\"s000@example.org\",\"mailbox\":[\"INBOX\"]}"}')")
		if [ "$(val "$r" .status)" = 200 ] && [ "$(val "$r" .kind)" = error ]; then pass "M4 allowlist refuses $name ($(val "$r" -c '{status,kind,data}'))"; else fail "M4 $name not refused by the allowlist: $r"; fi
		echo "RESULT M4 edge processes after $name: $(val "$(snap edge)" -c .by_generation)"
	done
	r=$(ctl '{"cmd":"api","target":"edge","name":"who","key":"good"}')
	[ "$(val "$r" .kind)" = doveadmResponse ] && pass "M4 positive control: who with the key" || fail "M4 who with the key: $r"

	soft "g4 open" "$(cmd --argjson u "$(uj s 20 29)" '{cmd:"open",proto:"imap",group:"g4",users:$u}')"
	soft "g4 open" "$(cmd --argjson u "$(uj s 31 33)" '{cmd:"open",proto:"pop3",group:"g4",users:$u}')"
	need "M4 hold LMTP" "$(cmd --argjson u "$(lmtp_users)" '{cmd:"lmtp-hold",name:"m4",users:$u}')"
	local role
	for role in edge store; do
		r=$(ctl "$(cmd --arg t "$role" '{cmd:"who",target:$t}')") || fail "M4 who $role: $r"
		local cols lm
		cols=$(val "$r" -c '.columns | keys')
		lm=$(val "$r" 'if .services.lmtp then "appears" else "does not appear" end')
		result "M4 who $role: rows $(val "$r" .rows), columns $cols, services $(val "$r" -c .services); with 10 LMTP transactions held, LMTP $lm"
		result "M4 who $role sample: $(val "$r" -c .sample)"
	done
	ctl '{"cmd":"lmtp-finish","name":"m4"}' >/dev/null || fail "M4 LMTP finish"

	# Per-start token.
	local s0 s1
	s0=$(ctl '{"cmd":"greeting","target":"edge"}' | jq -r .s)
	reload_to edge || fail "M4 token marker"
	s1=$(val "$r" .s)
	if [ "$s0" = "$s1" ] && [ -n "$s0" ]; then pass "M4 token survives the reload (S $s0)"; else fail "M4 token changed over a reload: $s0 → $s1"; fi
	# Counter-proof: the token from a file the reload rereads.
	edge_greeting_token=$(rand_hex)
	reload_to edge || true
	s0=$(val "$r" .s)
	edge_greeting_token=$(rand_hex)
	reload_to edge || true
	s1=$(val "$r" .s)
	if [ "$s0" = "$s1" ]; then fail "counter-proof token from a reread file: S stayed $s0"; else proof "start token taken from a file the reload rereads → token-survives-reload check fails ($s0 → $s1)"; fi
	unset edge_greeting_token
	reload_to edge || true
	s0=$(val "$r" .s)
	reload_to edge || true
	s1=$(val "$r" .s)
	if [ "$s0" = "$s1" ]; then pass "M4 token check restored: S $s0 kept"; else fail "M4 restored token changed: $s0 → $s1"; fi
	r=$(docker exec "$p-edge" doveconf import_environment 2>&1 || true)
	if grep -q NUNTIUS_START <<<"$r" && grep -q TZ <<<"$r" && grep -q CORE_OUTOFMEM <<<"$r"; then
		pass "M4 import_environment keeps the defaults: $(tr '\n' ' ' <<<"$r" | tr -s ' ' | head -c 300)"
	else
		fail "M4 import_environment: $r"
	fi

	# Classification (S, pid, user, IP) of sessions opened in several
	# generations. The token counter-proof above changed S, which starts a
	# new snapshot history; sessions opened before it have no truth in it.
	ctl '{"cmd":"close"}' >/dev/null
	soft "g4 open a" "$(cmd --argjson u "$(uj s 20 29)" '{cmd:"open",proto:"imap",group:"g4",users:$u}')"
	reload_to edge || true
	soft "g4 open b" "$(cmd --argjson u "$(uj s 34 36)" '{cmd:"open",proto:"imap",group:"g4",users:$u}')"
	reload_to edge || true
	reload_to store || true
	soft "g4 open c" "$(cmd --argjson u "$(uj s 37 39)" '{cmd:"open",proto:"imap",group:"g4",users:$u}')"
	for role in edge store; do
		expect_ok "M4 classification $role" "$(cmd --arg t "$role" '{cmd:"classify",target:$t}')" && result "M4 classification $role: $(val "$r" -c '{rows,checked,per_generation,snapshots}')"
		if r=$(ctl "$(cmd --arg t "$role" '{cmd:"classify",target:$t,flip:true}')"); then
			fail "counter-proof misattributed session ($role): classification passed"
		else
			proof "one session misattributed → M4 classification fails ($role: $(val "$r" -c .mismatches))"
		fi
		expect_ok "M4 classification $role restored" "$(cmd --arg t "$role" '{cmd:"classify",target:$t}')" || true
	done

	# Close every session first, so that the kick step pins only its own
	# three generations: each pinned generation keeps a configuration dump
	# in the edge's base_dir tmpfs (M2).
	ctl '{"cmd":"close"}' >/dev/null
	unwind_old edge
	unwind_old store

	# proxyKick across three generations.
	local x
	x=$(uj s 54 54)
	soft "kick open 1" "$(cmd --argjson u "$x" '{cmd:"open",proto:"imap",group:"kick",users:$u}')"
	reload_to edge || true
	soft "kick open 2" "$(cmd --argjson u "$x" '{cmd:"open",proto:"imap",group:"kick",users:$u}')"
	reload_to edge || true
	soft "kick open 3" "$(cmd --argjson u "$x" '{cmd:"open",proto:"imap",group:"kick",users:$u}')"
	soft "kick open others" "$(cmd --argjson u "$(uj s 55 57)" '{cmd:"open",proto:"imap",group:"kick",users:$u}')"
	soft "kick" "$(cmd --argjson u "$x" '{cmd:"kick",target:"edge",users:$u}')"
	result "M4 proxyKick answer: $(val "$r" -c '{kind,data}')"
	if r=$(ctl "$(cmd --argjson u "$x" '{cmd:"kick-check",users:$u,timeout:30,flip:true}')"); then
		fail "counter-proof kick probe expecting survival passed"
	else
		proof "proxyKick with a probe that wrongly expects survival → kick check fails ($(val "$r" -c '.ended | length') ended)"
	fi
	if r=$(ctl "$(cmd --argjson u "$x" '{cmd:"kick-check",users:$u,timeout:30}')"); then
		pass "M4 proxyKick ended all sessions of the user in 3 generations ($(val "$r" -c '[.ended[] | .gen]')), $(val "$r" .survivors_checked) others survived"
	else
		fail "M4 proxyKick: $(head -c 3000 <<<"$r")"
	fi
	local batch
	batch=$(uj s 55 56)
	soft "kick batch" "$(cmd --argjson u "$batch" '{cmd:"kick",target:"edge",users:$u}')"
	result "M4 proxyKick batch answer: $(val "$r" -c '{kind,data}')"
	expect_ok "M4 proxyKick batch of two users" "$(cmd --argjson u "$batch" '{cmd:"kick-check",users:$u,timeout:30}')" || true

	# Login-to-who lag with the store gate held.
	docker pause "$p-store-gate" >/dev/null
	need "lag start" "$(cmd --argjson u "$(uj s 58 58)" '{cmd:"lag-start",users:$u}')"
	need "lag polls" '{"cmd":"lag-polls","count":25}'
	result "M4 lag: while the store gate is held: $(val "$r" -c .)"
	docker unpause "$p-store-gate" >/dev/null
	if r=$(ctl '{"cmd":"lag-finish"}'); then
		result "M4 login-to-who: $(val "$r" -c .)"
		pass "M4 login-to-who lag measured"
	else
		fail "M4 lag: $r"
	fi

	# Wrong and missing keys. A request that keeps the connection open is
	# refused with 401. Dovecot 2.4.5 never answers a refused request that
	# asks to close the connection ("Connection: close", as HTTP/1.0 does)
	# and keeps its doveadm process busy with it (client_limit 1), so two of
	# them block the API until a reload or restart (dovecot-reload.md, M4).
	# They run last, before the restart below.
	local n0 n1
	for key in wrong none; do
		r=$(ctl "$(cmd --arg k "$key" '{cmd:"api",target:"edge",name:"who",key:$k,keepalive:true,timeout:10}')")
		# A refusal is an HTTP answer (401), not a timeout or a dropped connection.
		if [ "$(val "$r" .status)" = 401 ]; then pass "M4 $key key refused ($(val "$r" -c '{status,seconds}'))"; else fail "M4 $key key not refused with 401: $(val "$r" -c '{status,seconds,transport_error}')"; fi
	done
	expect_ok "M4 who with the key after the refusals" '{"cmd":"who","target":"edge"}' || true
	local stuck=0 deadline
	for key in wrong none; do
		# The doveadm service handles one request per process
		# (restart_request_count 1): wait until the processes of earlier
		# answered requests have exited, so only stuck ones are left.
		deadline=$((SECONDS + 30))
		until n0=$(val "$(snap edge)" '[.processes[] | select(.name == "doveadm-server")] | length') && { [ "$n0" -le "$stuck" ] || [ "$SECONDS" -ge "$deadline" ]; }; do sleep 0.2; done
		r=$(ctl "$(cmd --arg k "$key" '{cmd:"api",target:"edge",name:"who",key:$k,timeout:10}')")
		n1=$(val "$(snap edge)" '[.processes[] | select(.name == "doveadm-server")] | length')
		if [ "$(val "$r" .status)" = 0 ] && [ "$n1" -gt "$n0" ]; then
			pass "M4 $key key with Connection: close: no answer within $(val "$r" .seconds) s, doveadm-server processes $n0 → $n1 (Dovecot 2.4.5, documented)"
			stuck=$n1
		else
			fail "M4 $key key with Connection: close: not the documented behaviour: $(val "$r" -c '{status,seconds,transport_error}'), doveadm-server $n0 → $n1"
		fi
	done
	r=$(ctl '{"cmd":"api","target":"edge","name":"who","key":"good","timeout":10}')
	if [ "$(val "$r" .kind)" != doveadmResponse ]; then
		pass "M4 the API is blocked after two unanswered refusals ($(val "$r" -c '{status,seconds,transport_error}'))"
	else
		fail "M4 the API still answers after two unanswered refusals"
	fi
	# A reload over the Unix socket (the agent's path) starts a new doveadm
	# service; the stuck processes stay in the old generation.
	docker exec "$p-edge" doveadm reload
	if r=$(ctl '{"cmd":"api","target":"edge","name":"who","key":"good","timeout":10}') && [ "$(val "$r" .kind)" = doveadmResponse ]; then
		pass "M4 the API answers again after a reload over the Unix socket"
	else
		# No retry loop: the new generation's listener is up once the
		# command returns; a miss is recorded.
		fail "M4 the API after a reload over the Unix socket: $(val "$r" -c '{status,seconds,transport_error}')"
	fi

	# Restart: a new S; classification starts again from generation 0.
	s0=$(ctl '{"cmd":"greeting","target":"edge"}' | jq -r .s)
	restart_dovecot edge
	s1=$(ctl '{"cmd":"greeting","target":"edge"}' | jq -r .s)
	if [ "$s0" != "$s1" ]; then pass "M4 restart gives a new start token ($s0 → $s1)"; else fail "M4 restart kept S $s0"; fi
	r=$(ctl '{"cmd":"api","target":"edge","name":"who","key":"good"}')
	[ "$(val "$r" .kind)" = doveadmResponse ] && pass "M4 who with the key after the restart" || fail "M4 who with the key after the restart: $r"
	ctl '{"cmd":"close"}' >/dev/null
	soft "after restart open" "$(cmd --argjson u "$(uj s 20 25)" '{cmd:"open",proto:"imap",group:"g5",users:$u}')"
	expect_ok "M4 classification after the restart (all generation 0)" '{"cmd":"classify","target":"edge"}' && result "M4 after restart: $(val "$r" -c '{checked,per_generation}')"
	ctl '{"cmd":"close"}' >/dev/null
}

# N5: what a client such as Postfix sees at the LMTP process limit.
phase_n5() {
	echo '---- N5: LMTP at the process limit'
	if r=$(ctl "$(cmd --argjson u "$(jq -sc add <(uj s 41 45) <(uj k 471 476))" '{cmd:"n5",count:10,users:$u,timeout:5}')"); then
		result "N5: $(val "$r" -c .)"
		pass "N5 observed"
	else
		fail "N5: $r"
	fi
}

echo "dovecot reload test: architecture $(uname -m)"
setup
pass "setup"
phases=${RELOAD_PHASES:-kill seed workload m1 marker m2cpu m2 m2proofs m3 m4 n5}
for ph in $phases; do
	case $ph in
	kill) phase_kill ;;
	seed) phase_seed ;;
	workload) phase_workload ;;
	m1) phase_m1 ;;
	marker) phase_marker ;;
	m2cpu) phase_m2cpu ;;
	m2) phase_m2 ;;
	m2proofs) phase_m2_proofs ;;
	m3) phase_m3 ;;
	m4) phase_m4 ;;
	n5) phase_n5 ;;
	*) fail "unknown phase $ph" ;;
	esac
done
echo "---- $failures failures"
