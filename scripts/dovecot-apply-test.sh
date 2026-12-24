#!/bin/bash
# The agent's Dovecot apply against real edge and store Dovecots
# (pklnx/nuntius#40). Each phase runs TestDovecotApplyNative
# (internal/agent/dovecot_native_test.go) as a new agent, as the agent runs:
# uid 65532 with groups 1000 and 2528, no capabilities, read-only root, the
# role volumes read-write and the doveadm API sockets read-only. Between
# phases this script starts, restarts and signals the Dovecots.
#
# Topology: agent → edge Dovecot → real edge gate → mesh → real store gate
# (TLS, the agent-written client.pem and trust.pem) → store Dovecot. Edge
# Dovecot runs on the template's runtime (#70): the real
# nuntius-dovecot-start as the container's command, root master with the
# five capabilities, dovenull logins, read-only root, the tmpfs mounts, its
# user, limits and mounts taken from `docker compose config`.
#
#   N9/N1  main's flat files migrate; the first set and nuntius.conf are
#          written before Dovecot starts, then observed without a reload;
#   N2     a session proxied through both gates over TLS; a renewed leaf
#          reloads normally and the session survives; once the store gate
#          revokes the old leaf, the gate refuses it and a new session
#          passes with the renewed leaf;
#   N3     a data-only G: users and master change, no reload, the marker
#          stays; master logins work, direct logins are refused;
#   N8     mail_crypt with the agent's pair: a message appended as the master
#          user is stored encrypted and reads back as plaintext;
#   N4     an old-generation edge session defers a normal reload with the
#          pointer unchanged; after it ends, the set reloads;
#   N5     a set Dovecot cannot load: the previous marker stays, nuntius.conf
#          is restored byte for byte without a reload, apply_failed;
#   N7     nuntius.conf lost while the agent runs keeps the key; lost while it
#          is down: a new key, 401, loud; a Dovecot restart loads it;
#   N11    anvil killed (SIGKILL of the pid processStatus lists) between two
#          agent runs: the journaled baseline defers normal reloads, loudly;
#   N5b    a reload that arrives after the rollback loads the restored pointer;
#   N5c    anvil killed between the pointer write and the reload: the pointer
#          goes back, and a refused next set rolls back to the same one;
#   N10    the loaded leaf is revoked: a waiting renewal kicks the old
#          generation's (user, IP) pairs and reloads at once; other sessions
#          survive;
#   N6     SIGKILL of the agent at the crash table's points, by the agent
#          process itself, then a new agent finishes the apply;
#   N12    a need while an anvil restart hides the old sessions: one forced
#          close (doveadm stop, the container's restart policy), every
#          session ends, no reload; the same when anvil restarts right
#          after the kicks or right before the reload is sent (there the
#          reload has run already); the same with SIGKILLs of the agent; and
#          with an allowlist without stop: refused, loud, nothing changed;
#   revoke (pklnx/nuntius#42) the kick pass, with the production passdb
#          (deploy/edge/dovecot/nuntius.lua), a real nuntius-edge and signed
#          replicas: every change that takes access away ends that user's
#          sessions and no other; a login that was accepted before the change
#          and reaches its store after pass 1 ends in pass 2; SIGKILLs of the
#          agent in the publication and after pass 1; an anvil restart ends
#          in one forced close; a lost baseline ends every session once.
#
# Signals: the script kills only anvil (kill_anvil), inside the edge container
# of this run, by the pid processStatus listed and after checking that this
# pid is anvil. Edge Dovecot ends itself through doveadm stop. The agent
# container is not signalled from outside. The late login pauses and unpauses
# this run's own store gate container (docker pause).
#
# check_deltas enumerates every difference from production: the edge
# dovecot.conf differs from deploy/edge/dovecot/dovecot.conf exactly by
# scripts/testdata/dovecot-apply/edge.delta, edge Dovecot's runtime is the
# template's but for the listed mounts and variables, and the store fixture
# carries the store's apply contract (docs/development/agent.md, "Native
# Dovecot apply fixture").
#
#   NUNTIUS_DOVECOT_TEST_IMAGE  verified nuntius-dovecot image ID
#   NUNTIUS_GATE_TEST_IMAGE     verified Nuntius image ID (the test binary
#                              runs in it, static)
#
# Every container, network and volume is created by this run and removed at
# its end.
set -euo pipefail
: "${NUNTIUS_DOVECOT_TEST_IMAGE:?set the verified nuntius-dovecot image ID}"
: "${NUNTIUS_GATE_TEST_IMAGE:?set the verified Nuntius image ID}"
cd "$(dirname "$0")/.."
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
fixture=scripts/testdata/dovecot-apply
p="${NUNTIUS_TEST_PREFIX:-nuntius-apply}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
failures=0
containers=()
volumes=()
networks=()
server=
tmp=$(mktemp -d)

pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; failures=$((failures + 1)); }

# bounded <seconds> <command...>: timeout where it exists (GNU coreutils,
# busybox); without it (macOS) the command runs unbounded.
bounded() {
	if command -v timeout >/dev/null 2>&1; then
		timeout "$@"
	else
		shift
		"$@"
	fi
}

cleanup() {
	local rc=$? c
	set +e
	if [ "$rc" != 0 ] || [ "$failures" != 0 ]; then
		for c in edge store edge-gate store-gate; do
			echo "---- last log lines of $p-$c"
			# The greeting probes' aborted logins are left out.
			bounded 10 docker logs "$p-$c" 2>&1 | grep -v '(no_auth_attempts)' | tail -n 40 | head -c 8192
		done
	fi
	for c in "${containers[@]}"; do bounded 30 docker rm -f -v "$c" >/dev/null 2>&1; done
	# serve ends by itself once its container is gone.
	[ -z "$server" ] || wait "$server" 2>/dev/null
	# A hold that serve was still in may have created the holder again.
	bounded 30 docker rm -f -v "$p-holder" >/dev/null 2>&1
	for c in "${volumes[@]}"; do bounded 30 docker volume rm "$c" >/dev/null 2>&1 || rc=1; done
	for c in "${networks[@]}"; do bounded 30 docker network rm "$c" >/dev/null 2>&1 || rc=1; done
	[ ! -f "$tmp/agent.test" ] || unlink "$tmp/agent.test"
	rmdir "$tmp" || rc=1
	[ "$rc" = 0 ] && [ "$failures" = 0 ] || rc=1
	exit "$rc"
}
trap cleanup EXIT

helper() {
	docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true \
		--read-only --tmpfs /tmp:rw,size=16m "$@"
}
# put <volume> <file> <uid:gid> <mode>: stdin replaces the file.
put() {
	helper -i --user "$3" -v "$1:/v" --entrypoint sh "$dimg" -c \
		'umask 077; t="/v/$1.tmp"; cat >"$t" && chmod "$2" "$t" && mv -f "$t" "/v/$1"' _ "$2" "$4"
}
new_volume() {
	docker volume create "$p-$1" >/dev/null
	volumes+=("$p-$1")
}
# own <volume> <uid:gid> <mode>: the volume root's owner and mode.
own() {
	docker run --rm --pull never --network none --cap-drop ALL --cap-add CHOWN --cap-add FOWNER \
		--security-opt no-new-privileges:true --user 0:0 -v "$p-$1:/v" --entrypoint sh "$dimg" \
		-c 'chown "$1" /v && chmod "$2" /v' _ "$2" "$3"
}
# new_network <name>: an internal network with an explicit random /24; an
# overlap is retried.
new_network() {
	local i a b err
	for i in $(seq 1 20); do
		a=$((64 + $(od -An -N1 -tu1 /dev/urandom) % 128))
		b=$(od -An -N1 -tu1 /dev/urandom | tr -d ' ')
		if err=$(docker network create --internal --subnet "10.$a.$b.0/24" "$p-$1" 2>&1 >/dev/null); then
			networks+=("$p-$1")
			prefix=10.$a.$b
			return 0
		fi
		case $err in *overlap*) ;; *) echo "$err" >&2; return 1 ;; esac
	done
	echo "no free /24" >&2
	return 1
}

# agent_create <name> <phase> <edge ip>: one phase as a new agent, with an
# init, so that the agent is not pid 1 and can kill itself.
agent_create() {
	docker rm -f "$p-$1" >/dev/null 2>&1 || :
	docker create --name "$p-$1" --init --pull never --network "$p-edge" --ip "$3" --user 65532:65532 \
		--group-add 1000 --group-add 2528 --cap-drop ALL \
		--security-opt no-new-privileges:true --read-only --tmpfs /tmp:rw,size=16m -v "$p-bin:/probe:ro" \
		-v "$p-state:/state" -v "$p-edge-dovecot:/var/lib/nuntius/edge-dovecot" \
		-v "$p-store-dovecot:/var/lib/nuntius/store-dovecot" \
		-v "$p-edge-api:/run/nuntius/edge-dovecot-api:ro" -v "$p-store-api:/run/nuntius/store-dovecot-api:ro" \
		-v "$p-edge-gate-pki:/gate/edge" -v "$p-store-gate-pki:/gate/store" \
		-v "$p-edge-gate-status:/status/edge:ro" -v "$p-store-gate-status:/status/store:ro" \
		-v "$p-edge-replica:/var/lib/nuntius/edge-replica" -v "$p-edge-status:/run/nuntius-edge-status:ro" \
		-e NUNTIUS_DOVECOT_APPLY_PHASE="$2" -e NUNTIUS_APPLY_POINT="$point" -e NUNTIUS_APPLY_STATE=/state -e NUNTIUS_EDGE_IMAP="$edge_ip" \
		-e NUNTIUS_STORE_IMAP="$store_ip" -e NUNTIUS_APPLY_PASSWORD="$password" -e NUNTIUS_APPLY_MASTER="$master" \
		-e NUNTIUS_EDGE_GATE="$edge_gate" -e NUNTIUS_MESH="$mesh_subnet" -e NUNTIUS_STORE_GATE_MESH="$store_gate_mesh" \
		--entrypoint /probe/agent.test "$gimg" -test.run '^TestDovecotApplyNative$' -test.v -test.count=1 >/dev/null
}
# agent <phase>: runs the phase on the edge and store networks (cleanup
# removes $p-agent; phase runs this in a subshell).
agent() {
	agent_create agent "$1" "$agent_edge"
	docker network connect --ip "$agent_store" "$p-store" "$p-agent"
	docker start -a "$p-agent"
}

# phase <name> <description>
phase() {
	local out
	if out=$(agent "$1" 2>&1) && grep -q '^--- PASS: TestDovecotApplyNative' <<<"$out"; then
		pass "$1: $2"
		grep '^RECORD ' <<<"$out" || :
	else
		fail "$1: $2"
		echo "$out" | tail -n 40
	fi
}

# killed <phase>: the phase must end by its own SIGKILL at $point.
killed() {
	local out rc=0
	out=$(agent "$1" 2>&1) || rc=$?
	if [ "$rc" = 137 ] && grep -q '^SIGKILL at ' <<<"$out"; then
		pass "$1 $point: $(grep '^SIGKILL at ' <<<"$out")"
	else
		fail "$1 $point: exit $rc, not killed at the point"
		echo "$out" | tail -n 40
	fi
}

# hold: the holder container opens one session from its own address and
# keeps it until a phase asks for its end.
hold() {
	agent_create holder hold "$holder_edge"
	docker start "$p-holder" >/dev/null
	bounded 60 docker exec "$p-sync" sh -c 'n=0; until [ -e /state/hold.ready ]; do n=$((n + 1)); [ $n -lt 600 ] || exit 1; sleep 0.1; done'
}

# kill_anvil <pid>: SIGKILL to one process of this run's edge container: the
# pid processStatus listed for anvil, and only while that pid is anvil.
kill_anvil() {
	case $1 in '' | *[!0-9]* | 0 | 1) echo "refused pid $1"; return 1 ;; esac
	docker exec "$p-edge" sh -c '[ "$(cat "/proc/$1/comm")" = anvil ] && kill -KILL "$1"' _ "$1"
}

# store_conns: the store's established IMAP connections (port 143, 008F).
store_conns() {
	docker exec "$p-store" sh -c 'cat /proc/net/tcp /proc/net/tcp6 2>/dev/null' |
		awk '$2 ~ /:008F$/ && $4 == "01" { n++ } END { print n + 0 }'
}

# serve answers the phases' requests (/state/req, one at a time) until its
# container is gone.
serve() {
	local req answer
	while req=$(docker exec "$p-sync" sh -c 'until [ -e /state/req ]; do sleep 0.05; done; cat /state/req && rm /state/req' 2>/dev/null); do
		case $req in
		"anvil "*) answer=$(kill_anvil "${req#anvil }" 2>&1) && answer="ok killed" || answer="failed $answer" ;;
		restarts) answer="ok $(docker inspect -f '{{.RestartCount}}' "$p-edge")" ;;
		store-conns) answer="ok $(store_conns)" ;;
		pause-store-gate) answer=$(docker pause "$p-store-gate" 2>&1) && answer="ok paused" || answer="failed $answer" ;;
		unpause-store-gate) answer=$(docker unpause "$p-store-gate" 2>&1) && answer="ok unpaused" || answer="failed $answer" ;;
		hold) answer=$(hold 2>&1) && answer="ok held" || answer="failed $answer" ;;
		*) answer="unknown request $req" ;;
		esac
		docker exec "$p-sync" sh -c 'printf "%s\n" "$1" >/state/ack.tmp && mv /state/ack.tmp /state/ack' _ "$answer" 2>/dev/null || return 0
	done
}

# store_create: the store fixture (main has no store apply contract): uid
# 1000, no capabilities, read-only root, started through the reload
# fixture's nuntius-dovecot-start (per-start token); the agent volume
# read-only.
store_create() {
	docker create --name "$p-store" --pull never --network "$p-store" --ip "$store_ip" --user 1000:1000 \
		--cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 256m --pids-limit 128 \
		--tmpfs /run/dovecot:uid=1000,gid=1000,mode=0700,size=32m --tmpfs /tmp:uid=1000,gid=1000,mode=0700,size=16m \
		--tmpfs /srv/vmail:uid=1000,gid=1000,mode=0750,size=16m -v "$p-store-static:/etc/dovecot:ro" \
		-v "$p-store-dovecot:/var/lib/nuntius/store-dovecot:ro" \
		-v "$p-store-api:/run/nuntius/dovecot-api" "$dimg" sh /etc/dovecot/nuntius-dovecot-start >/dev/null
	containers+=("$p-store")
}

# The template's edge-dovecot service: the keys this fixture mirrors, and
# the keys it leaves out (build, image: the verified ID; depends_on,
# profiles, logging, dns, healthcheck, networks: the fixture's own
# network). A new key fails check_deltas until it is mirrored or listed.
edge_keys='["build","cap_add","cap_drop","command","configs","depends_on","dns","entrypoint","environment","healthcheck","image","logging","mem_limit","networks","pids_limit","profiles","read_only","restart","security_opt","tmpfs","user","volumes"]'

# edge_create: edge Dovecot on the template's runtime. Deltas (listed in
# docs/development/agent.md): the fixture dovecot.conf (edge.delta), which uses
# nuntius.lua only in the revocation phases; pklnx/nuntius#44's agent volume read-only and
# doveadm socket directory (a tmpfs volume 0:2528 0750, nosuid, nodev,
# noexec); NUNTIUS_START from the container's environment, one token per
# container (pklnx/nuntius#44 moves it into nuntius-dovecot-start).
edge_create() {
	local args=() x
	args+=(--user "$(jq -r .user <<<"$edge_svc")")
	while IFS= read -r x; do args+=(--cap-drop "$x"); done < <(jq -r '.cap_drop[]' <<<"$edge_svc")
	while IFS= read -r x; do args+=(--cap-add "$x"); done < <(jq -r '.cap_add[]' <<<"$edge_svc")
	while IFS= read -r x; do args+=(--security-opt "$x"); done < <(jq -r '.security_opt[]' <<<"$edge_svc")
	while IFS= read -r x; do args+=(--tmpfs "$x"); done < <(jq -r '.tmpfs[]' <<<"$edge_svc")
	[ "$(jq -r .read_only <<<"$edge_svc")" != true ] || args+=(--read-only)
	# The restart policy starts Dovecot again after the forced close.
	args+=(--restart "$(jq -r .restart <<<"$edge_svc")")
	args+=(--memory "$(jq -r .mem_limit <<<"$edge_svc")" --pids-limit "$(jq -r .pids_limit <<<"$edge_svc")")
	local cmd=()
	while IFS= read -r x; do cmd+=("$x"); done < <(jq -r '.command[]' <<<"$edge_svc")
	docker create --name "$p-edge" --pull never --network "$p-edge" --ip "$edge_ip" "${args[@]}" \
		-e NUNTIUS_DOVECOT_LISTEN="$edge_ip" -e NUNTIUS_START="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')" \
		--mount "type=volume,src=$p-edge-conf,dst=/etc/dovecot/dovecot.conf,volume-subpath=dovecot.conf,readonly" \
		--mount "type=volume,src=$p-edge-conf,dst=/etc/dovecot/nuntius.lua,volume-subpath=nuntius.lua,readonly" \
		-v "$p-edge-vmail:/srv/vmail:ro" -v "$p-edge-auth:/run/nuntius-edge-auth:ro" \
		-v "$p-edge-dovecot:/var/lib/nuntius/edge-dovecot:ro" -v "$p-edge-api:/run/nuntius/dovecot-api" \
		"$dimg" "${cmd[@]}" >/dev/null
	containers+=("$p-edge")
}

# edge_conf [filter]: the fixture's dovecot.conf, through a sed filter.
# The edge proxies to the store gate's route as the master user (fallback
# delta: a static passdb with the Lua passdb's proxy reply).
edge_conf() {
	sed -e "s/@PASSWORD@/$password/" -e "s/@MASTER@/$master/" -e "s/@EDGE_GATE@/$edge_gate/" -e "${1:-}" "$fixture/edge.conf" |
		put "$p-edge-conf" dovecot.conf 0:0 0444
}

# lua_conf: the fixture's dovecot.conf with the production passdb instead of
# the static one.
lua_conf() {
	awk '/^# Fixture delta \(fallback passdb/ { skip = 1; print "passdb lua {\n  lua_file = /etc/dovecot/nuntius.lua\n}" }
		!skip { print }
		skip && /^}$/ { skip = 0 }' "$fixture/edge.conf"
}
# edge_conf_lua [filter]: that file, through a sed filter.
edge_conf_lua() {
	lua_conf | sed -e "${1:-}" | put "$p-edge-conf" dovecot.conf 0:0 0444
}

# edge_service: nuntius-edge as in the template: no network, the replica
# read-only, groups 2525 and 2526.
edge_service() {
	docker create --name "$p-nuntius-edge" --pull never --network none --user 65532:65532 --group-add 2525 --group-add 2526 \
		--cap-drop ALL --security-opt no-new-privileges:true --read-only --memory 384m --pids-limit 128 \
		-e GOMAXPROCS=2 -e GOMEMLIMIT=256MiB -v "$p-edge-replica:/var/lib/nuntius-edge:ro" \
		-v "$p-edge-auth:/run/nuntius-edge-auth" -v "$p-edge-maps:/run/nuntius-edge-maps" \
		-v "$p-edge-status:/run/nuntius-edge-status" "$gimg" edge --edge-gate-ip "$edge_gate" >/dev/null
	containers+=("$p-nuntius-edge")
	docker start "$p-nuntius-edge" >/dev/null
}

# edge_new: a new edge container, so a new S (before pklnx/nuntius#44 a
# Docker restart keeps it).
edge_new() {
	docker rm -f -v "$p-edge" >/dev/null
	edge_create
	docker start "$p-edge" >/dev/null
	phase "edge-up" "the new edge container shows the set on disk"
}

# gate <name> <role> <network> <private ip> <mesh ip> [target]: the
# release's gate with production limits.
gate() {
	local args=(gate --role "$2" --private "$4" --dir /var/lib/nuntius/gate --control "$control_mesh" --mesh-net "$mesh_subnet" --max-conns 64)
	[ "$2" != store ] || args+=(--mesh "$5" --target "$6")
	docker create --name "$p-$1" --pull never --network "$p-$3" --ip "$4" --user 65532:65532 --cap-drop ALL \
		--security-opt no-new-privileges:true --read-only --memory 32m --memory-swap 32m --pids-limit 64 \
		-e GOMEMLIMIT=24MiB -e GOMAXPROCS=2 -v "$p-$1-pki:/var/lib/nuntius/gate:ro" \
		-v "$p-$1-status:/var/lib/nuntius/gate-status" "$gimg" "${args[@]}" >/dev/null
	containers+=("$p-$1")
	docker network connect --ip "$5" "$p-mesh" "$p-$1"
	docker start "$p-$1" >/dev/null
}

# check_deltas: every difference from production is listed.
check_deltas() {
	local before=$failures got
	# Edge dovecot.conf: exactly edge.delta (the diff from production).
	got=$(diff deploy/edge/dovecot/dovecot.conf "$fixture/edge.conf" || :)
	if [ "$got" != "$(cat "$fixture/edge.delta")" ]; then
		fail "deltas: the edge dovecot.conf differs from production by more than edge.delta"
		diff <(printf '%s\n' "$got") "$fixture/edge.delta" | head -n 40
	fi
	# The revocation phases use the production passdb: against production that
	# file only adds lines.
	if diff deploy/edge/dovecot/dovecot.conf <(lua_conf) | grep '^<' || ! lua_conf | grep -Fxq 'passdb lua {' || lua_conf | grep -Fq 'passdb static'; then
		fail "deltas: the revocation phases' dovecot.conf does not have the production passdb"
	fi
	# Edge runtime: the template's service has exactly the keys edge_create
	# mirrors or leaves out, and exactly the mounts it mirrors.
	if [ "$(jq -c 'keys' <<<"$edge_svc")" != "$edge_keys" ] ||
		[ "$(jq -c '[.volumes[] | [.target, .read_only, .type]]' <<<"$edge_svc")" != '[["/srv/vmail",true,"volume"],["/run/nuntius-edge-auth",true,"volume"]]' ] ||
		[ "$(jq -c '[.configs[].target]' <<<"$edge_svc")" != '["/etc/dovecot/dovecot.conf","/etc/dovecot/nuntius.lua"]' ] ||
		[ "$(jq -c '.environment | keys' <<<"$edge_svc")" != '["NUNTIUS_DOVECOT_LISTEN"]' ] ||
		[ "$(jq -c '.entrypoint' <<<"$edge_svc")" != null ]; then
		fail "deltas: the template's edge-dovecot service changed; mirror it in edge_create or list it"
		jq -c 'del(.healthcheck, .build)' <<<"$edge_svc"
	fi
	# stop exits 0, so only these policies start Dovecot again.
	case $(jq -r .restart <<<"$edge_svc") in
	unless-stopped | always) ;;
	*) fail "deltas: the template's edge-dovecot would not restart after a forced close" ;;
	esac
	grep -Fxq 'doveadm_allowed_commands = reload who "proxy kick" "process status" stop' "$fixture/edge.conf" || fail "deltas: the edge allowlist"
	# Store: the store's apply contract (main has no store contract).
	local first
	first=$(grep -E '^[!a-z]' "$fixture/store.conf" | grep -v '^dovecot_' | head -n1)
	[ "$first" = "!include_try /var/lib/nuntius/store-dovecot/nuntius.conf" ] ||
		fail "deltas: fixture store does not include nuntius.conf first"
	grep -Fxq 'shutdown_clients = no' "$fixture/store.conf" || fail "deltas: fixture store without shutdown_clients = no"
	grep -Fxq '  NUNTIUS_START = %{env:NUNTIUS_START}' "$fixture/store.conf" || fail "deltas: fixture store without NUNTIUS_START"
	grep -Fxq 'doveadm_allowed_commands = reload' "$fixture/store.conf" || fail "deltas: the store allowlist is not reload"
	# The store's users passdb is required: with the master passdb alone,
	# logins hang waiting for the authentication process.
	if ! sed -n '/^passdb users {$/,/^}$/p' "$fixture/store.conf" | grep -Fxq '  passwd_file_path = /var/lib/nuntius/store-dovecot/users' ||
		! sed -n '/^userdb users {$/,/^}$/p' "$fixture/store.conf" | grep -Fxq '  passwd_file_path = /var/lib/nuntius/store-dovecot/users' ||
		! sed -n '/^passdb master {$/,/^}$/p' "$fixture/store.conf" | grep -Fxq '  master = yes' ||
		! sed -n '/^mail_plugins {$/,/^}$/p' "$fixture/store.conf" | grep -Fxq '  mail_crypt = yes'; then
		fail "deltas: the store fixture lacks the users passdb/userdb, the master passdb or mail_crypt"
	fi
	[ "$failures" != "$before" ] || pass "deltas: edge.conf, the edge runtime and the store fixture differ only as listed"
}

echo '---- setup'
docker image inspect "$dimg" "$gimg" --format '{{.Architecture}} {{.Id}}'
edge_svc=$(docker compose -p "$p" --profile '*' config --format json | jq -c '.services["edge-dovecot"]')
check_deltas
if [ -n "${NUNTIUS_APPLY_TEST_BINARY:-}" ]; then
	cp "$NUNTIUS_APPLY_TEST_BINARY" "$tmp/agent.test"
else
	CGO_ENABLED=0 GOOS=linux go test -c -trimpath -o "$tmp/agent.test" ./internal/agent
fi
new_network edge
edge_ip=$prefix.10 edge_gate=$prefix.20 agent_edge=$prefix.30 holder_edge=$prefix.31
new_network mesh
edge_gate_mesh=$prefix.20 store_gate_mesh=$prefix.40 control_mesh=$prefix.250
mesh_subnet=$prefix.0/24
new_network store
store_ip=$prefix.10 store_gate=$prefix.20 agent_store=$prefix.30
for v in bin state edge-conf edge-vmail edge-auth edge-replica edge-maps edge-status store-static edge-dovecot store-dovecot store-api; do new_volume "$v"; done
# pklnx/nuntius#44's doveadm socket directory: a tmpfs volume, nosuid, nodev,
# noexec, 0:2528 0750 (nuntius-dovecot-start checks it).
docker volume create --driver local --opt type=tmpfs --opt device=tmpfs \
	--opt o=nosuid,nodev,noexec,size=1m,uid=0,gid=2528,mode=0750 "$p-edge-api" >/dev/null
volumes+=("$p-edge-api")
# The gates' volumes take the image's owners on first mount.
containers+=("$p-init" "$p-agent" "$p-holder" "$p-sync")
for g in edge-gate store-gate; do
	new_volume "$g-pki"
	new_volume "$g-status"
	docker create --name "$p-init" --pull never --network none -v "$p-$g-pki:/var/lib/nuntius/gate" \
		-v "$p-$g-status:/var/lib/nuntius/gate-status" "$gimg" >/dev/null
	docker rm "$p-init" >/dev/null
done
own bin 0:0 0755
own state 65532:65532 0700
own edge-conf 0:0 0755
own edge-vmail 1000:1000 0750
own edge-auth 65532:2526 0750
own edge-replica 65532:65532 0700
own edge-maps 65532:2525 0750
own edge-status 65532:65532 0700
own store-static 0:0 0755
own store-api 1000:1000 0750
for r in edge store; do own "$r-dovecot" 65532:1000 0750; done
containers+=("$p-init")
docker create --name "$p-init" --pull never --network none -v "$p-bin:/probe" "$dimg" >/dev/null
docker cp -q "$tmp/agent.test" "$p-init:/probe/agent.test"
docker rm "$p-init" >/dev/null
unlink "$tmp/agent.test"

password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
master=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
edge_conf
put "$p-edge-conf" nuntius.lua 0:0 0444 <deploy/edge/dovecot/nuntius.lua
put "$p-store-static" dovecot.conf 0:0 0444 <"$fixture/store.conf"
put "$p-store-static" nuntius-dovecot-start 0:0 0555 <scripts/testdata/dovecot-reload/nuntius-dovecot-start

# The phases' requests go through the state volume; $p-sync reads them.
point=
docker run -d --name "$p-sync" --pull never --network none --user 65532:65532 --cap-drop ALL \
	--security-opt no-new-privileges:true --read-only -v "$p-state:/state" --entrypoint sleep "$dimg" infinity >/dev/null
serve &
server=$!

echo '---- gates'
gate store-gate store store "$store_gate" "$store_gate_mesh" "$store_ip"
gate edge-gate edge edge "$edge_gate" "$edge_gate_mesh"
phase gates "the store gate serves bundle 1, the edge gate the route to it"

echo '---- N9, N1: migration and first apply'
killed kill-migration
phase migrate-write "flat files migrate; set 1 and nuntius.conf before Dovecot starts"
store_create
edge_create
docker start "$p-store" "$p-edge" >/dev/null
phase first "both roles observed at set 1 without a reload"

echo '---- N3: data-only G'
phase data-only "users and master change without a reload; master login works, direct login refused"

echo '---- N8: mail_crypt'
phase crypt "a message appended through IMAP reads back as plaintext"
# Stored encrypted: the file starts with mail_crypt's header and does not
# hold the plaintext.
if docker exec "$p-store" sh -c 'f=$(grep -rl CRYPTED /srv/vmail/example.test/a/Maildir) && ! grep -q plaintext-marker-40 $f'; then
	pass "crypt: the stored file is encrypted"
else
	fail "crypt: the stored file is not encrypted"
fi

echo '---- N2: proxied sessions over TLS'
phase proxy "proxied through both gates; a renewed leaf reloads, the session survives; the revoked leaf is refused"

echo '---- N4: deferral'
phase deferral "an old-generation session defers the reload, the pointer unchanged; then it applies"

echo '---- N5: refused configuration'
phase refused "the previous marker stays, nuntius.conf restored byte for byte, no second reload"

echo '---- N7: API key'
phase key-running "nuntius.conf lost while the agent runs: the same key"
phase key-down "nuntius.conf lost while the agent is down: a new key, 401, unhealthy"
docker restart "$p-store" >/dev/null
phase key-after-restart "the Dovecot restart loads the new key: observed"

echo '---- N5b: a reload after the rollback'
phase late-reload "the restored pointer loads under the same S; nothing else changes"

echo '---- N10: need reload'
phase need "a waiting renewal becomes a need: the old pairs are kicked right before the reload, the others survive"

echo '---- N6: SIGKILL of the agent in a need reload'
for point in partial-set set-written journal-set-written pointer-renamed journal-pointer-written kicked \
	reload-unsent reload-delivered remnant before-promotion; do
	hold || fail "$point: the holder has no session"
	phase kill-prepare "$point: the held session is an old one"
	killed kill
	phase kill-resume "$point: a new agent finishes, at most one more reload, no old session left"
done
point=

echo '---- N11: anvil restart'
phase anvil-baseline "the anvil baseline is journaled"
anvil=$(docker exec "$p-sync" cat /state/anvil.pid)
if kill_anvil "$anvil"; then
	phase anvil-restarted "an agent restart still sees the anvil restart: deferred, loud"
else
	fail "anvil pid: $anvil"
fi

echo '---- N5c: anvil restart between the pointer write and the reload'
edge_new
phase anvil-before-reload "the pointer goes back byte for byte, no reload"
edge_new
phase refused-after-deferral "a refused next set rolls back to the last observed one"

echo '---- N12: forced close'
phase close "one container restart ends every session and loads the new set; no reload"
phase close-kick "anvil restarts right after the kicks: one container restart instead of the reload"
phase close-remnant "anvil restarts right before the reload: the check after it ends in one container restart"
for point in close-before close-after close-outage; do
	edge_new # a new S: the closes before do not count
	hold || fail "$point: the holder has no session"
	phase close-prepare "$point: the held session is an old one, hidden by an anvil restart"
	killed kill
	phase close-resume "$point: a new agent proves the close or sends one more stop"
done
point=
edge_conf 's/^\(doveadm_allowed_commands = .*\) stop$/\1/'
edge_new
phase close-refused "an allowlist without stop: loud, no reload, the pointer unchanged"

echo '---- revoke: the kick pass'
revoke_start=$SECONDS
edge_service
edge_conf_lua
edge_new
phase revoke "password, status, flag, domain, route, rename and delete end those users' sessions; the neighbour's stays"
phase revoke-lost "a lost baseline: every session ends once, no restart"
for point in kicks-journaled kicks-written renamed kicks-passed; do
	phase revoke-setup "$point: no kick is pending"
	hold || fail "$point: the holder has no session"
	killed revoke-kill
	phase revoke-resume "$point: a new agent ends the held session and finishes both passes"
done
point=
phase revoke-anvil "anvil restarts: one container restart, the store sees no old connection"
edge_conf_lua 's/^login_proxy_timeout = .*/login_proxy_timeout = 10 mins/'
edge_new
phase revoke-late "a login accepted before the change ends in pass 2"
echo "RECORD revoke: $((SECONDS - revoke_start)) s"

echo "---- $failures failure(s)"
