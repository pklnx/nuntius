#!/bin/bash
# The agent's Dovecot apply against real edge and store Dovecots
# (pklnx/nuntius#40). Each phase runs TestDovecotApplyNative
# (internal/agent/dovecot_native_test.go) as a new agent, as the agent runs:
# uid 65532 with groups 61143 and 2528, no capabilities, read-only root, the
# role volumes read-write and the doveadm API sockets read-only. Between
# phases this script starts, restarts and signals the Dovecots.
#
# Topology: agent → edge Dovecot → real edge gate → mesh → real store gate
# (TLS, the agent-written client.pem and trust.pem) → store Dovecot. Edge
# Dovecot runs on the template's runtime (#70): the real
# nuntius-dovecot-start as the container's command, root master with the
# five capabilities, dovenull logins, read-only root, the tmpfs mounts, its
# user, limits and mounts taken from `docker compose config`. Both Dovecots
# read the production dovecot.conf of their role (pklnx/nuntius#44, part B).
#
#   bare   a store without an agent: 451 for every recipient, no login;
#          with users but no mail key 451 after DATA, and
#          nothing is stored;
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
#   roles  over LMTP 250 for a mailbox of the store and 451 for any other;
#          the master user cannot open a mailbox the store does not hold;
#          each allowlist refuses a command of the other role; an IMAP
#          greeting with the right T and S is no proof;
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
#   public (pklnx/nuntius#101) the edge's public certificate, with STARTTLS:
#          an open session survives a renewal; a renewal that
#          waits for one ends only the old sessions in the certificate's last
#          72 h, or once all of them after an anvil restart; new connections
#          get the new certificate; the login processes cannot read the key;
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
#   mail   a delivery from a real Postfix is under way when edge Dovecot is
#          closed: the mail waits in the queue, then it arrives once, encrypted,
#          and nothing bounces.
#
#   limits (pklnx/nuntius#45) before each restart by this script, which ends
#          the cgroup, and at the end: the peak of memory and pids of both
#          Dovecots is at most 90 % of the limit, with no out-of-memory and no
#          pids event. What ran before a forced close by the agent is not read.
#
# Every start of a Dovecot container must show a new S, a Docker restart
# included, and the first one that the agent did not cause resets its count of
# forced closes.
#
# Signals: the script kills only anvil (kill_anvil), inside the edge container
# of this run, by the pid processStatus listed and after checking that this
# pid is anvil. Edge Dovecot ends itself through doveadm stop. The agent
# container is not signalled from outside. The late login pauses and unpauses
# this run's own store gate container (docker pause), and so does the delivery.
#
# check_deltas compares the runtime of both Dovecots with the template's; the
# differences are listed in docs/development/agent.md, "Native Dovecot apply
# fixture".
#
#   NUNTIUS_DOVECOT_TEST_IMAGE  verified nuntius-dovecot image ID
#   NUNTIUS_POSTFIX_TEST_IMAGE  verified nuntius-postfix image ID
#   NUNTIUS_GATE_TEST_IMAGE     verified Nuntius image ID (the test binary
#                              runs in it, static)
#
# Every container, network and volume is created by this run and removed at
# its end.
set -euo pipefail
: "${NUNTIUS_DOVECOT_TEST_IMAGE:?set the verified nuntius-dovecot image ID}"
: "${NUNTIUS_POSTFIX_TEST_IMAGE:?set the verified nuntius-postfix image ID}"
: "${NUNTIUS_GATE_TEST_IMAGE:?set the verified Nuntius image ID}"
cd "$(dirname "$0")/.."
for id in "$NUNTIUS_DOVECOT_TEST_IMAGE" "$NUNTIUS_POSTFIX_TEST_IMAGE" "$NUNTIUS_GATE_TEST_IMAGE"; do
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
pimg=$NUNTIUS_POSTFIX_TEST_IMAGE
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
		for c in edge store edge-gate store-gate postfix; do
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
		--group-add 61143 --group-add 2528 --cap-drop ALL \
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
		"mail "*) answer=$(mail_send "${req#mail }" 2>&1) && answer="ok sent" || answer="failed $answer" ;;
		mail-conns) answer="ok $(mail_conns)" ;;
		hold) answer=$(hold 2>&1) && answer="ok held" || answer="failed $answer" ;;
		*) answer="unknown request $req" ;;
		esac
		docker exec "$p-sync" sh -c 'printf "%s\n" "$1" >/state/ack.tmp && mv /state/ack.tmp /state/ack' _ "$answer" 2>/dev/null || return 0
	done
}

# mail_send <recipient>: a synthetic mail into the Postfix container's queue.
mail_send() {
	printf 'From: s@example.test\nTo: %s\nSubject: interrupted\n\nplaintext-marker-44\n' "$1" |
		docker exec -i "$p-postfix" sendmail -i -f s@example.test "$1"
}

# mail_conns: Postfix's established connections to edge Dovecot's LMTP (0018).
mail_conns() {
	docker exec "$p-postfix" cat /proc/net/tcp | awk '$3 ~ /:0018$/ && $4 == "01" { n++ } END { print n + 0 }'
}

# mail_log <pattern>: waits (at most 60 s) for a line of Postfix's log. Never
# `docker logs | grep -q`: grep ends the pipe at the first hit, and with pipefail
# docker's SIGPIPE turns the hit into a miss.
mail_log() {
	local i
	for i in $(seq 300); do
		! grep -q -- "$1" <<<"$(docker logs "$p-postfix" 2>&1)" || return 0
		sleep 0.2
	done
	return 1
}

# runtime <service>: the docker create options of a template service, one per
# line: user, capabilities, tmpfs, limits, socket buffers, restart policy. Compose prints a
# ulimit of 0 as an empty object.
runtime() {
	jq -r '"--user", .user, (.cap_drop // [] | .[] | "--cap-drop", .), (.cap_add // [] | .[] | "--cap-add", .),
		(.security_opt // [] | .[] | "--security-opt", .), (.tmpfs // [] | .[] | "--tmpfs", .),
		(if .read_only then "--read-only" else empty end), "--restart", .restart,
		"--memory", .mem_limit, "--pids-limit", (.pids_limit | tostring),
		(.sysctls // {} | to_entries[] | "--sysctl", "\(.key)=\(.value)"),
		(.ulimits // {} | to_entries[] | "--ulimit",
			"\(.key)=\(.value | if type == "object" then "\(.soft // 0):\(.hard // 0)" else . end)")' <<<"$1"
}

# store_create: store Dovecot on the template's runtime, with the production
# dovecot.conf; mail and indexes on tmpfs instead of the two mail volumes.
store_create() {
	local args=() cmd=() x
	while IFS= read -r x; do args+=("$x"); done < <(runtime "$store_svc")
	while IFS= read -r x; do cmd+=("$x"); done < <(jq -r '.command[]' <<<"$store_svc")
	docker create --name "$p-store" --pull never --network "$p-store" --ip "$store_ip" "${args[@]}" \
		--tmpfs /srv/vmail:uid=61143,gid=61143,mode=0750,size=16m --tmpfs /var/lib/dovecot:uid=61143,gid=61143,mode=0750,size=16m \
		--mount "type=volume,src=$p-store-conf,dst=/etc/dovecot/dovecot.conf,volume-subpath=dovecot.conf,readonly" \
		--mount "type=volume,src=$p-store-conf,dst=/etc/dovecot/nuntius-listen.conf,volume-subpath=nuntius-listen.conf,readonly" \
		-v "$p-store-dovecot:/var/lib/nuntius/store-dovecot:ro" -v "$p-store-api:/run/nuntius/dovecot-api" \
		"$dimg" "${cmd[@]}" >/dev/null
	containers+=("$p-store")
}

# The template's Dovecot services: the keys this fixture mirrors, and
# the keys it leaves out (build, image: the verified ID; depends_on,
# profiles, logging, dns, healthcheck, networks: the fixture's own
# network). A new key fails check_deltas until it is mirrored or listed.
edge_keys='["build","cap_add","cap_drop","command","configs","depends_on","dns","entrypoint","environment","healthcheck","image","logging","mem_limit","networks","pids_limit","ports","profiles","read_only","restart","security_opt","sysctls","tmpfs","ulimits","user","volumes"]'
store_keys='["build","cap_drop","command","configs","depends_on","entrypoint","healthcheck","image","logging","mem_limit","networks","pids_limit","profiles","restart","security_opt","ulimits","user","volumes"]'

# edge_create: edge Dovecot on the template's runtime, with the production
# dovecot.conf and nuntius.lua. The restart policy starts Dovecot
# again after the forced close.
edge_create() {
	local args=() cmd=() x
	while IFS= read -r x; do args+=("$x"); done < <(runtime "$edge_svc")
	while IFS= read -r x; do cmd+=("$x"); done < <(jq -r '.command[]' <<<"$edge_svc")
	docker create --name "$p-edge" --pull never --network "$p-edge" --ip "$edge_ip" "${args[@]}" \
		-e NUNTIUS_DOVECOT_LISTEN="$edge_ip" -e NUNTIUS_DOVECOT_PUBLIC="127.0.0.1 ::1" \
		--mount "type=volume,src=$p-edge-conf,dst=/etc/dovecot/dovecot.conf,volume-subpath=dovecot.conf,readonly" \
		--mount "type=volume,src=$p-edge-conf,dst=/etc/dovecot/nuntius.lua,volume-subpath=nuntius.lua,readonly" \
		-v "$p-edge-vmail:/srv/vmail:ro" -v "$p-edge-auth:/run/nuntius-edge-auth:ro" \
		-v "$p-edge-dovecot:/var/lib/nuntius/edge-dovecot:ro" -v "$p-edge-api:/run/nuntius/dovecot-api" \
		-v "$p-edge-lmtp-temp:/var/lib/nuntius-lmtp-temp" \
		"$dimg" "${cmd[@]}" >/dev/null
	containers+=("$p-edge")
}

# static_conf: the production dovecot.conf with a static passdb instead of
# the Lua one: the edge proxies to the store gate's route as the master user,
# without nuntius-edge.
static_conf() {
	awk -v snippet="$fixture/passdb-static.conf" '
		/^passdb lua \{$/ { skip = 1; while ((getline line <snippet) > 0) print line }
		!skip { print }
		skip && /^\}$/ { skip = 0 }' deploy/edge/dovecot/dovecot.conf
}
# edge_conf <static|production> [filter]: writes dovecot.conf, through a sed
# filter. A restart of the container loads it.
edge_conf() {
	if [ "$1" = static ]; then static_conf; else cat deploy/edge/dovecot/dovecot.conf; fi |
		sed -e "s/@PASSWORD@/$password/" -e "s/@MASTER@/$master/" -e "s/@EDGE_GATE@/$edge_gate/" -e "${2:-}" |
		put "$p-edge-conf" dovecot.conf 0:0 0444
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

# edge_restart: a Docker restart that the agent did not cause: a new S. It ends
# the cgroup, so the limits are read first.
edge_restart() {
	limits edge "before a restart"
	docker restart "$p-edge" >/dev/null
	phase edge-up "after a Docker restart edge Dovecot shows the set on disk under a new S"
}

# limits <edge|store> <when>: the container's cgroup since its start. A peak
# includes the page cache, so it is never too low.
limits() {
	local got v mem mem_max pids pids_max events
	got=$(docker exec "$p-$1" sh -c 'cd /sys/fs/cgroup && cat memory.peak memory.max pids.peak pids.max &&
		awk '"'"'$1 ~ /^(max|oom|oom_kill|oom_group_kill)$/ { n += $2 } END { print n + 0 }'"'"' pids.events &&
		awk '"'"'$1 ~ /^(oom|oom_kill|oom_group_kill)$/ { n += $2 } END { print n + 0 }'"'"' memory.events' 2>&1 | xargs)
	if ! [[ $got =~ ^([0-9]+\ ){5}[0-9]+$ ]]; then
		fail "limits: $1 $2: the cgroup reads [$got]"
		return
	fi
	read -r mem mem_max pids pids_max v events <<<"$got"
	events=$((events + v))
	if [ "$((mem * 10))" -le "$((mem_max * 9))" ] && [ "$((pids * 10))" -le "$((pids_max * 9))" ] && [ "$events" = 0 ]; then
		pass "limits: $1 $2: memory $((mem / 1048576)) of $((mem_max / 1048576)) MiB, pids $pids of $pids_max, no event"
	else
		fail "limits: $1 $2: memory $mem of $mem_max, pids $pids of $pids_max (at most 90 %), events $events"
	fi
}

# api_volume <role>: the template's doveadm socket volume.
api_volume() {
	local args=() x
	while IFS= read -r x; do args+=(--opt "$x"); done < <(jq -r --arg v "$1-dovecot-api" '.volumes[$v].driver_opts | to_entries[] | "\(.key)=\(.value)"' <<<"$config")
	docker volume create --driver local "${args[@]}" "$p-$1-api" >/dev/null
	volumes+=("$p-$1-api")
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

# first_settings <file>: the first two lines that set or include anything after
# the two version lines, which Dovecot wants first.
first_settings() { grep -E '^[!a-z]' "$1" | grep -v '^dovecot_' | head -n 2; }

# check_deltas: the production files as the agent needs them, and every
# difference of the runtime from the template's.
check_deltas() {
	local before=$failures r f got
	for r in edge store; do
		f=deploy/$r/dovecot/dovecot.conf
		# A global value in nuntius.conf must not override this file, except the
		# API key for the time before it (dovecotset.StartKey).
		[ "$(first_settings "$f")" = "doveadm_api_key = $(printf '%064d' 0)"$'\n'"!include_try /var/lib/nuntius/$r-dovecot/nuntius.conf" ] ||
			fail "deltas: $f does not include nuntius.conf before every setting but the start key"
		[ "$(grep -c '^doveadm_allowed_commands' "$f")" = 1 ] || fail "deltas: $f does not set the allowlist once"
	done
	# The whole lines: one more word is one more thing the API key opens.
	grep -Fxq 'doveadm_allowed_commands = reload who "proxy kick" "process status" stop' deploy/edge/dovecot/dovecot.conf || fail "deltas: the edge allowlist"
	grep -Fxq 'doveadm_allowed_commands = reload' deploy/store/dovecot/dovecot.conf || fail "deltas: the store allowlist"
	# A reload must not end sessions, and one LMTP slot is one process: the agent
	# and the health check need the two that Postfix leaves free.
	for r in edge store; do
		grep -Fxq 'shutdown_clients = no' "deploy/$r/dovecot/dovecot.conf" || fail "deltas: $r: shutdown_clients is not no"
	done
	got=$(awk '/^service lmtp \{$/ { on = 1 } on && /^  (client|process)_limit = / { print $1, $3 } /^}$/ { on = 0 }' deploy/edge/dovecot/dovecot.conf | xargs)
	[ "$got" = 'client_limit 1 process_limit 12' ] || fail "deltas: the edge's LMTP limits are [$got]"
	# The static passdb replaces the Lua one and nothing else.
	got=$(diff deploy/edge/dovecot/dovecot.conf <(static_conf) || :)
	if [ "$(grep '^<' <<<"$got")" != "$(printf '< %s\n' 'passdb lua {' '  lua_file = /etc/dovecot/nuntius.lua')" ]; then
		fail "deltas: the static passdb replaces more than the Lua passdb"
		echo "$got" | head -n 40
	fi
	# The template's services have exactly the keys and mounts that
	# edge_create and store_create mirror or leave out.
	if [ "$(jq -c keys <<<"$edge_svc")" != "$edge_keys" ] ||
		[ "$(jq -c '[.volumes[] | [.source, .target, .read_only, .type]]' <<<"$edge_svc")" != '[["edge-vmail","/srv/vmail",true,"volume"],["edge-auth-http","/run/nuntius-edge-auth",true,"volume"],["edge-dovecot","/var/lib/nuntius/edge-dovecot",true,"volume"],["edge-dovecot-api","/run/nuntius/dovecot-api",null,"volume"],["edge-lmtp-temp","/var/lib/nuntius-lmtp-temp",null,"volume"]]' ] ||
		[ "$(jq -c '[.configs[].target]' <<<"$edge_svc")" != '["/etc/dovecot/dovecot.conf","/etc/dovecot/nuntius.lua","/etc/nuntius/check-edge-addresses.sh"]' ] ||
		[ "$(jq -c '.environment | keys' <<<"$edge_svc")" != '["EDGE_IPV4","EDGE_IPV6","NUNTIUS_DOVECOT_LISTEN","NUNTIUS_DOVECOT_PUBLIC"]' ] ||
		[ "$(jq -c .entrypoint <<<"$edge_svc")" != '["/usr/bin/tini","--","sh","/etc/nuntius/check-edge-addresses.sh"]' ]; then
		fail "deltas: the template's edge-dovecot service changed; mirror it in edge_create or list it"
		jq -c 'del(.healthcheck, .build)' <<<"$edge_svc"
	fi
	if [ "$(jq -c keys <<<"$store_svc")" != "$store_keys" ] ||
		[ "$(jq -c '[.volumes[] | [.source, .target, .read_only, .type]]' <<<"$store_svc")" != '[["store-mail","/srv/vmail",null,"volume"],["store-index","/var/lib/dovecot",null,"volume"],["store-dovecot","/var/lib/nuntius/store-dovecot",true,"volume"],["store-dovecot-api","/run/nuntius/dovecot-api",null,"volume"]]' ] ||
		[ "$(jq -c '[.configs[].target]' <<<"$store_svc")" != '["/etc/dovecot/dovecot.conf","/etc/dovecot/nuntius-listen.conf"]' ] ||
		[ "$(jq -c .entrypoint <<<"$store_svc")" != null ]; then
		fail "deltas: the template's store-dovecot service changed; mirror it in store_create or list it"
		jq -c 'del(.healthcheck, .build)' <<<"$store_svc"
	fi
	# stop exits 0, so only these policies start Dovecot again.
	case $(jq -r .restart <<<"$edge_svc") in
	unless-stopped | always) ;;
	*) fail "deltas: the template's edge-dovecot would not restart after a forced close" ;;
	esac
	[ "$failures" != "$before" ] || pass "deltas: both production dovecot.conf include nuntius.conf first with exact allowlists; the runtimes differ only as listed"
}

echo '---- setup'
docker image inspect "$dimg" "$pimg" "$gimg" --format '{{.Architecture}} {{.Id}}'
config=$(docker compose -p "$p" --profile '*' config --format json)
edge_svc=$(jq -c '.services["edge-dovecot"]' <<<"$config")
store_svc=$(jq -c '.services["store-dovecot"]' <<<"$config")
check_deltas
if [ -n "${NUNTIUS_APPLY_TEST_BINARY:-}" ]; then
	cp "$NUNTIUS_APPLY_TEST_BINARY" "$tmp/agent.test"
else
	CGO_ENABLED=0 GOOS=linux go test -c -trimpath -o "$tmp/agent.test" ./internal/agent
fi
new_network edge
edge_ip=$prefix.10 edge_gate=$prefix.20 agent_edge=$prefix.30 holder_edge=$prefix.31 postfix_edge=$prefix.32
new_network mesh
edge_gate_mesh=$prefix.20 store_gate_mesh=$prefix.40 control_mesh=$prefix.250
mesh_subnet=$prefix.0/24
new_network store
store_ip=$prefix.10 store_gate=$prefix.20 agent_store=$prefix.30
for v in bin state edge-conf edge-vmail edge-lmtp-temp edge-auth edge-replica edge-maps edge-status store-conf edge-dovecot store-dovecot; do new_volume "$v"; done
api_volume edge
api_volume store
# The gates' volumes take the image's owners on first mount.
containers+=("$p-init" "$p-agent" "$p-holder" "$p-sync" "$p-postfix")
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
own edge-vmail 61143:61143 0750
own edge-lmtp-temp 61143:61143 0700
own edge-auth 65532:2526 0750
own edge-replica 65532:65532 0700
own edge-maps 65532:2525 0750
own edge-status 65532:65532 0700
own store-conf 0:0 0755
for r in edge store; do own "$r-dovecot" 65532:61143 0750; done
containers+=("$p-init")
docker create --name "$p-init" --pull never --network none -v "$p-bin:/probe" "$dimg" >/dev/null
docker cp -q "$tmp/agent.test" "$p-init:/probe/agent.test"
docker rm "$p-init" >/dev/null
unlink "$tmp/agent.test"

password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
master=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
edge_conf static
put "$p-edge-conf" nuntius.lua 0:0 0444 <deploy/edge/dovecot/nuntius.lua
put "$p-store-conf" dovecot.conf 0:0 0444 <deploy/store/dovecot/dovecot.conf
printf 'listen = %s\n' "$store_ip" | put "$p-store-conf" nuntius-listen.conf 0:0 0444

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

echo '---- bare: a store without an agent'
store_create
docker start "$p-store" >/dev/null
phase bare "an empty agent volume: 451, no login; users without the mail key: 451 after DATA"
stored=$(docker exec "$p-store" sh -c 'find /srv/vmail /var/lib/dovecot -type f -size +0 -exec grep -l plaintext-marker-44 {} +' || :)
[ -z "$stored" ] && pass "bare: nothing is stored without the mail key" || fail "bare: stored without the mail key: $stored"
docker rm -f -v "$p-store" >/dev/null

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

echo '---- roles: recipients, allowlists, greeting'
phase roles "250 for the store's mailboxes, 451 and no login for others; the allowlists refuse who on the store and kick on the edge; an IMAP greeting with the right T and S is no proof"

echo '---- N2: proxied sessions over TLS'
phase proxy "proxied through both gates; a renewed leaf reloads, the session survives; the revoked leaf is refused"

echo '---- N4: deferral'
phase deferral "an old-generation session defers the reload, the pointer unchanged; then it applies"

echo '---- N5: refused configuration'
phase refused "the previous marker stays, nuntius.conf restored byte for byte, no second reload"

echo '---- N7: API key'
phase key-running "nuntius.conf lost while the agent runs: the same key"
phase key-down "nuntius.conf lost while the agent is down: a new key, 401, unhealthy"
limits store "after its first reloads"
docker restart "$p-store" >/dev/null
phase key-after-restart "the Docker restart gives a new S and loads the new key: observed"

echo '---- N5b: a reload after the rollback'
phase late-reload "the restored pointer loads under the same S; nothing else changes"

echo '---- N10: need reload'
phase need "a waiting renewal becomes a need: the old pairs are kicked right before the reload, the others survive"

echo '---- public certificate'
phase public-first "no TLS without a certificate; the first one loads"
edge_restart
phase public "a TLS session survives a renewal, new connections get the new certificate; in the last 72 h only the old session ends"
phase public-close "anvil restarts in the last 72 h: one container restart, the new certificate, no second one"
# Tells a slow Docker from an edge that runs but cannot be reached.
echo "RECORD public-close: edge Dovecot $(docker inspect -f 'ended {{.State.FinishedAt}}, started {{.State.StartedAt}}' "$p-edge")"
# The login processes serve the certificate from memory; none can read the key.
if docker exec --user dovenull "$p-edge" sh -c 'cat /var/lib/nuntius/edge-dovecot/sets/*/server.pem' >/dev/null 2>&1; then
	fail "public: dovenull reads server.pem"
else
	pass "public: dovenull cannot read server.pem"
fi
logged=$(docker logs "$p-edge" 2>&1 | grep -c 'PRIVATE KEY' || :)
[ "$logged" = 0 ] && pass "public: no key in Dovecot's log" || fail "public: a key in Dovecot's log"
edge_restart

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
edge_restart
phase anvil-before-reload "the pointer goes back byte for byte, no reload"
edge_restart
phase refused-after-deferral "a refused next set rolls back to the last observed one"

echo '---- N12: forced close'
phase close "one container restart ends every session and loads the new set; no reload"
phase close-kick "anvil restarts right after the kicks: one container restart instead of the reload"
phase close-remnant "anvil restarts right before the reload: the check after it ends in one container restart"
for point in close-before close-after close-outage; do
	edge_restart # a foreign restart: the closes before do not count
	hold || fail "$point: the holder has no session"
	phase close-prepare "$point: the held session is an old one, hidden by an anvil restart"
	killed kill
	phase close-resume "$point: a new agent proves the close or sends one more stop"
done
point=
edge_conf static 's/^\(doveadm_allowed_commands = .*\) stop$/\1/'
edge_restart
phase close-refused "an allowlist without stop: loud, no reload, the pointer unchanged"

echo '---- revoke: the kick pass'
revoke_start=$SECONDS
edge_service
edge_conf production
edge_restart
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

echo '---- mail: an interrupted delivery'
sed "s/@EDGE@/$edge_ip/" "$fixture/postfix-main.cf" | put "$p-edge-conf" main.cf 0:0 0444
# volume-nocopy: the image has a main.cf, and Docker 28.0 fails when it copies
# the image's file into a subpath mount of one file.
docker run -d --name "$p-postfix" --pull never --network "$p-edge" --ip "$postfix_edge" --cap-drop ALL \
	--cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETUID --cap-add SETGID \
	--security-opt no-new-privileges:true --memory 128m --pids-limit 512 --no-healthcheck \
	--mount "type=volume,src=$p-edge-conf,dst=/etc/postfix/main.cf,volume-subpath=main.cf,volume-nocopy,readonly" "$pimg" >/dev/null
mail_log 'daemon started' || fail "mail: Postfix did not start"
phase mail "the forced close runs while a delivery waits for the store"
mail_log 'to=<neighbour@example.test>.*status=deferred' && pass "mail: deferred in the queue" || fail "mail: not deferred"
docker exec "$p-postfix" postqueue -f
if mail_log 'to=<neighbour@example.test>.*status=sent' && log=$(docker logs "$p-postfix" 2>&1) && ! grep -q 'status=bounced' <<<"$log" &&
	[ "$(docker exec "$p-store" sh -c 'grep -rl CRYPTED /srv/vmail/example.test/neighbour/Maildir/new | wc -l')" = 1 ]; then
	pass "mail: it arrived once, encrypted, and nothing bounced"
else
	fail "mail: not delivered exactly once without a bounce"
	docker logs "$p-postfix" 2>&1 | tail -n 20
fi
# The counter-case: the same log shows a 5xx as a bounce.
mail_send x@reject.test
mail_log 'to=<x@reject.test>.*status=bounced' && pass "mail: a 5xx target would show as a bounce" || fail "mail: a bounce is not seen"
docker rm -f -v "$p-postfix" >/dev/null

edge_conf production 's/^login_proxy_timeout = .*/login_proxy_timeout = 10 mins/'
edge_restart
phase revoke-late "a login accepted before the change ends in pass 2"
limits edge "at the end"
limits store "at the end"
echo "RECORD revoke: $((SECONDS - revoke_start)) s"

echo "---- $failures failure(s)"
