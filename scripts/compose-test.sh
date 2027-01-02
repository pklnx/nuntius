#!/bin/bash
# Tests the Compose template "all roles on one server" (docker-compose.yml;
# #5 plan, tests 6 and 8-13; #61, test 14; #66, the checks marked so
# below). The CI job `template` runs it after loading the verified images;
# ./nuntius migrate (test 7) runs in the job's next steps.
#
# It starts every service with `docker compose up -d --wait --no-build
# --pull never` (nothing is built or pulled: the images must already be in
# the local store) and leaves them running, except edge-postfix, which it
# stops at its end (test 14b); the caller removes them (`docker compose
# down -v`). Then:
#
# 14  wildcard edge addresses (before the template starts): with
#     EDGE_IPV4=0.0.0.0, and then EDGE_IPV6=::, starting edge-postfix
#     fails, the guard edge-addresses names the variable, and edge-postfix
#     never runs (#61). A `docker start` of the edge-postfix left behind
#     (the guard's bypass) must exit 1 on edge-postfix's own check, before
#     Postfix runs. The partial start is removed again. The same for
#     edge-dovecot.
# 14b stop (at the very end): edge-postfix runs, and a stop of it must
#     exit 0 and not be OOM-killed: its check must exec Postfix's
#     launcher, so the stop signal reaches it (#66).
#  6  containers and health: the project's containers are exactly the 20
#     expected services, one each, plus the one-shot guard edge-addresses,
#     which exited 0; every one of the 20 has a healthcheck and is
#     healthy (nuntius-edge after the test-only provisioning, test 12).
#     olefy also scans with its read-only root (its /tmp is a tmpfs;
#     without it every scan fails while the probe stays green).
#  8  listeners (R-BIND-PRIVATE): every listening TCP socket and unconnected
#     UDP socket of every container (/proc/net/{tcp,tcp6,udp,udp6}, read
#     by a helper container in the container's network namespace; a
#     missing file is tolerated) is either on loopback or exactly one of
#     the container's planned listeners (protocol, address and port,
#     want_listen below), and every planned listener is there; so a bind on another of
#     the container's own addresses fails too (#61). Dovecot has nothing on
#     8080 or 9090. Test 22 runs the same check (check_listeners) for
#     edge-dovecot again after a doveadm reload (pklnx/nuntius#49).
#  9  networks: every network but edge-public, control-egress and filter-egress is
#     internal, with the gateway mode isolated; the host has no address in their subnets and cannot
#     reach rspamd, clamd, olefy or memcached, which a container on the
#     same network can (#61); every container is on exactly its networks,
#     with exactly its fixed addresses (nuntius-edge: network_mode none,
#     no address); only edge-postfix (25, 465, 587), edge-dovecot (993, 995)
#     and edge-front (443) publish ports, on EDGE_IPV4 and EDGE_IPV6. The line in architecture section 7
#     that lists the internal subnets, read from the document (one fixed
#     form, checked before it runs) and run with no active profile, lists
#     exactly the subnets this test checks (#66).
# 10  privileges: CapDrop ALL, exactly the planned CapAdd (Postfix five,
#     edge Dovecot CHOWN KILL SETGID SETUID SYS_CHROOT, all others none),
#     no-new-privileges, not privileged, no host network, no Docker socket,
#     the template's pids_limit; the bound of the socket buffers of edge
#     Dovecot and Postfix, over IPv4 and IPv6; every process runs as a non-zero uid,
#     except Postfix's master and its launchers and edge Dovecot's root set
#     (pklnx/nuntius#49: tini, dovecot, config; anvil as vmail, the login
#     processes as dovenull 2527 without group 2526, which only the auth
#     worker has); edge Dovecot runs read-only, its command is the start
#     check and its health probe drops to nobody first. The same for
#     edge-addresses, which also has no network and a read-only root.
#     edge-postfix's entrypoint is its image's with the edge address check
#     put in after `tini --`, and its command is the image's (#66).
# 11  volumes: store-dovecot without an agent defers mail (451); with a
#     user line and a throwaway mail key in the volume store-dovecot, a message
#     over LMTP lands as an encrypted file in the named volume store-mail;
#     edge-vmail stays empty; no container has an anonymous volume.
# 12  edge tempfail (scripts/compose-edge-test.sh, before the template is
#     waited for): nuntius-edge waits without a replica, LMTP RCPT to
#     edge-dovecot gets 451 4.3.0 and IMAP LOGIN gets NO [UNAVAILABLE];
#     then the test-only provisioning makes nuntius-edge ready.
# 13  edge NAT: SNAT of edge-public to EDGE_IPV4 (and EDGE_IPV6) and a DNAT
#     of every mail port to its service, in iptables or nftables.
# 15  the key-encryption key (#96, CD1): the volume nuntius-kek is mounted
#     only into nuntius, read-write at /var/lib/nuntius/kek; serve created
#     the KEK there, mode 0400 and uid 65532 in a 0700 directory (read by
#     the helper image as uid 65532, the volume read-only); nuntius logged
#     the first-start warning once; after `docker compose restart nuntius`
#     it is healthy again, with no second "created" line.
# 16  the PostgreSQL log (#95): a mailboxes row refused by a CHECK is logged
#     without its DETAIL ("Failing row contains", which would quote the
#     password hash): postgres runs with log_error_verbosity=terse. The
#     hash, sent as a bound parameter, is nowhere in the log.
# 17  the control gate's material (#96, CD34): the volume control-gate-pki
#     is mounted only into nuntius, read-write at
#     /var/lib/nuntius/control-gate; serve wrote bundle.pem (0400) and
#     generation (0444), uid 65532, in a 0700 directory, and logged its
#     first bundle (generation 1).
# 18–21 the gates (scripts/compose-gate-test.sh).
# 22  nuntius-edge's boundary (scripts/compose-edge-test.sh).
# 23  the front on port 443 (scripts/compose-acme-test.sh).
# 24  the agent's boundary, before it is enrolled (scripts/compose-agent-test.sh).
# 25  store Dovecot (scripts/compose-store-test.sh): quota, POP3 over the
#     master user, compressed mail, another mail key, and the session limits
#     against the gate's cap. Test 19 fills them and measures the memory.
# 26  the ways out of control, the edge and the filter
#     (scripts/compose-egress-test.sh).
# 32  the edge addresses, before all others (scripts/compose-addresses-test.sh): a start
#     without IPv6, and other addresses with `up` alone.
#
# Every test runs, also after a failure, and names what failed; the exit
# status is 1 if any failed. Every wait is `--wait` or bounded by a timeout.
#
# Environment: the Compose variables (.env, or the job's env), with
# COMPOSE_PROFILES naming all five roles and acme. In GitHub Actions the own images
# must be given as verified image IDs (NUNTIUS_IMAGE, NUNTIUS_POSTFIX_IMAGE,
# NUNTIUS_UNBOUND_IMAGE, NUNTIUS_OLEFY_IMAGE, NUNTIUS_SOGO_IMAGE,
# NUNTIUS_DOVECOT_IMAGE), and the
# script puts EDGE_IPV4 and, after test 32, EDGE_IPV6 on the runner's loopback. Elsewhere
# the host has EDGE_IPV4, and test 32 needs a host without any IPv6 address.
#
# Usage: scripts/compose-test.sh   (needs root or sudo to read the NAT
# rules and, in GitHub Actions, to put the edge addresses on loopback;
# the containers' sockets are read by helper containers, without sudo)
set -euo pipefail

cd "$(dirname "$0")/.."

sudo=
[ "$(id -u)" = 0 ] || sudo=sudo

failed=0
pass() { echo "ok   $*"; }
fail() {
	echo "FAIL $*" >&2
	failed=$((failed + 1))
}
die() {
	echo "FAIL $*" >&2
	exit 1
}

# The planned services: the 22 containers of the five roles, including four gates and the agent.
expected_services=(
	nuntius control-gate postgres control-unbound
	nuntius-edge edge-postfix edge-dovecot edge-unbound edge-gate edge-front
	store-dovecot store-gate
	filter-rspamd filter-valkey filter-clamd filter-freshclam filter-olefy filter-unbound filter-gate
	groupware-sogo groupware-memcached
	agent
)

# The capabilities each container gets back (#5 plan, test 10).
declare -A want_caps=(
	[edge-postfix]="CHOWN DAC_OVERRIDE FOWNER SETGID SETUID"
	[edge-dovecot]="CHOWN KILL SETGID SETUID SYS_CHROOT"
)

# The networks each container joins (#5 plan, "Networks"; test 9).
declare -A want_networks=(
	[nuntius]="control-egress control-private"
	[agent]="control-private edge-private filter-private store-private"
	[control-gate]="control-private mesh"
	[edge-gate]="edge-private mesh"
	[store-gate]="mesh store-private"
	[filter-gate]="filter-private mesh"
	[postgres]="control-private"
	[control-unbound]="control-egress control-private"
	[nuntius-edge]="none"
	[edge-postfix]="edge-private edge-public"
	[edge-front]="edge-public"
	[edge-dovecot]="edge-private edge-public"
	[edge-unbound]="edge-private edge-public"
	[store-dovecot]="store-private"
	[filter-valkey]="none"
	[filter-rspamd]="filter-olefy filter-private"
	[filter-clamd]="filter-private"
	[filter-freshclam]="filter-egress filter-freshclam"
	[filter-olefy]="filter-olefy"
	[filter-unbound]="filter-egress filter-freshclam filter-private"
	[groupware-sogo]="groupware-private"
	[groupware-memcached]="groupware-private"
)

# The listeners each container has (want_listen; test 8).
. scripts/compose-listeners.sh

# The ports each container publishes, on EDGE_IPV4 and EDGE_IPV6 (tests 9, 13).
declare -A want_published=(
	[edge-postfix]="25 465 587"
	[edge-dovecot]="993 995"
	[edge-front]="443"
)

# The one-shot services: each runs once per start and must exit 0.
oneshot_services=(edge-addresses)

image_id='^sha256:[0-9a-f]{64}$'
if [ "${GITHUB_ACTIONS:-}" = true ]; then
	# The own images are the verified IDs of the loaded tars, never a tag
	# (.claude/rules/docker.md): an empty variable would fall back to it.
	for v in NUNTIUS_IMAGE NUNTIUS_POSTFIX_IMAGE NUNTIUS_UNBOUND_IMAGE NUNTIUS_OLEFY_IMAGE NUNTIUS_SOGO_IMAGE NUNTIUS_DOVECOT_IMAGE; do
		[[ ${!v:-} =~ $image_id ]] || die "$v is '${!v:-}', want a verified image ID"
	done
fi
# on_loopback <address>/<bits>: in GitHub Actions, puts an edge address on the runner's
# loopback, so port 25 can be published to it and the NAT rules name it (test 13).
on_loopback() {
	local got
	[ "${GITHUB_ACTIONS:-}" = true ] || return 0
	got=$(ip -o addr show dev lo) # not into grep -q, which may end before ip
	grep -qF " ${1%/*}/" <<<"$got" || $sudo ip addr add "$1" dev lo
}
on_loopback "${EDGE_IPV4:?}/32"

# The whole template, every profile: the expected addresses and volumes.
config=$(docker compose --profile '*' config --format json)
project=$(jq -r .name <<<"$config")
docker version --format 'Docker Engine {{.Server.Version}}, client {{.Client.Version}}'

# container <service>: the ID of the service's container ("" if none).
container() {
	docker ps -aq --filter "label=com.docker.compose.project=$project" \
		--filter "label=com.docker.compose.service=$1"
}

# Probes run in a helper container: the memcached image (pinned, already
# in the store, with bash), no capabilities, either on no network
# (volumes), on one role's internal network (a client of that role), or
# in a container's network namespace (its sockets, test 8). Every run is
# bounded by a timeout, and they read every reply with one.
helper_image=$(jq -r '.services["groupware-memcached"].image' <<<"$config")
helper() {
	timeout 60 docker run --rm --pull never --cap-drop ALL --security-opt no-new-privileges:true "$@"
}

# client <network> <function> <arguments...>: runs the function in a
# helper on the project's network.
client() {
	local net=$1 fn=$2
	shift 2
	helper --network "${project}_$net" --user 65534:65534 --entrypoint bash "$helper_image" \
		-c "$(declare -f "$fn"); $fn \"\$@\"" "$fn" "$@" 2>&1
}

# tcp_open <host> <port>: a TCP connection opens within 3 s.
tcp_open() {
	timeout 3 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$1" "$2"
}

# ---- test 32: edge addresses ------------------------------------------------

# First of all: the host gets its IPv6 address only after it.
. scripts/compose-addresses-test.sh
address_checks
on_loopback "${EDGE_IPV6:?}/128"

# ---- test 14: wildcard edge addresses -------------------------------------

# Before the template starts: a start of edge-postfix with a wildcard edge
# address must fail in the guard, and edge-postfix must never run; a
# direct start of that edge-postfix must fail in its own check. Then the
# partial start is removed. The same for edge-dovecot.
# nuntius-edge's test-only probe mount and provisioning (test 12, test 22).
. scripts/compose-edge-test.sh
edge_prepare || die "nuntius-edge test preparation failed"

echo "---- test 14: wildcard edge addresses are refused"
for pair in edge-postfix:EDGE_IPV4=0.0.0.0 edge-postfix:EDGE_IPV6=:: edge-dovecot:EDGE_IPV4=0.0.0.0 edge-dovecot:EDGE_IPV6=::; do
	s=${pair%%:*} wildcard=${pair#*:}
	var=${wildcard%%=*}
	rc=0
	out=$(env "$wildcard" timeout 120 docker compose up -d --no-build --pull never "$s" 2>&1) || rc=$?
	c=$(container "$s")
	# A container that never ran keeps the zero StartedAt (0001-01-01).
	state="no container" started=0001-
	[ -z "$c" ] || read -r state started < <(docker inspect -f '{{.State.Status}} {{.State.StartedAt}}' "$c")
	guard=$(docker compose logs --no-log-prefix edge-addresses 2>&1 || true)
	if [ "$state" = running ] || [[ $started != 0001-* ]]; then
		fail "test 14: $wildcard: $s was started ($state, at $started)"
	elif [ "$rc" != 0 ] && [[ $guard == *"nuntius: $var='${wildcard#*=}'"* ]]; then
		pass "test 14: $wildcard refused, $s never ran ($state): $(grep -m1 "$var" <<<"$guard")"
	else
		fail "test 14: $wildcard: up exited $rc, $s is $state, guard: $(tr '\n' ' ' <<<"$guard" | cut -c1-300); up: $(tr '\n' ' ' <<<"$out" | tail -c 300)"
	fi
	# The bypass: start the container the refusal left Created directly,
	# as `docker compose restart` or `docker start` would, without the
	# dependency. Its own entrypoint check must end it with exit 1 before
	# the program runs. The signal is its first "die" event, read with a
	# timeout; a program that runs gives none.
	if [ -n "$c" ]; then
		since=$(date +%s)
		docker start "$c" >/dev/null 2>&1 || true
		code=$(timeout 60 docker events --since "$since" --filter "container=$c" --filter event=die \
			--format '{{index .Actor.Attributes "exitCode"}}' | head -n 1) || true
		logs=$(docker logs "$c" 2>&1 || true)
		if [ "$code" = 1 ] && [[ $logs == *"nuntius: $var='${wildcard#*=}'"* ]] && [[ $logs != *"starting the Postfix"* && $logs != *"Dovecot v2"* ]]; then
			pass "test 14: $wildcard: a docker start of that $s exits 1 on its own check, before the program: $(grep -m1 "$var" <<<"$logs")"
		else
			fail "test 14: $wildcard: a docker start of that $s gave exit '${code:-none within 60 s}', log: $(tr '\n' ' ' <<<"$logs" | tail -c 300)"
		fi
	fi
	timeout 120 docker compose down --volumes --timeout 10 2>&1 | tail -n 3 || true
done

. scripts/compose-acme-test.sh
. scripts/compose-agent-test.sh
. scripts/compose-egress-test.sh
acme_refusals
front_update

# smtp_talk <host> <port> <line>...: an SMTP/LMTP client in bash. It reads
# the greeting, then sends each line and prints the server's reply to it
# (up to its last line, "<code> "). A line with CRLFs inside is a message
# body ending in ".", which gets one reply.
smtp_talk() {
	local host=$1 port=$2 l cmd
	shift 2
	exec 3<>"/dev/tcp/$host/$port" || return 1
	smtp_reply() {
		while IFS= read -r -t 10 l <&3; do
			l=${l%$'\r'}
			echo "$l"
			[[ $l =~ ^[0-9]{3}\  ]] && return 0
		done
		echo "(no complete reply within 10 s)"
		return 1
	}
	smtp_reply || return 1
	for cmd in "$@"; do
		printf '%s\r\n' "$cmd" >&3
		echo ">> ${cmd%%$'\r'*}"
		smtp_reply || return 1
	done
}

# imap_login <host> <port> <user> <password>: the greeting and the tagged
# reply to LOGIN.
imap_login() {
	local l
	exec 3<>"/dev/tcp/$1/$2" || return 1
	IFS= read -r -t 10 l <&3 || return 1
	echo "${l%$'\r'}"
	printf 'a LOGIN %s %s\r\n' "$3" "$4" >&3
	while IFS= read -r -t 10 l <&3; do
		l=${l%$'\r'}
		echo "$l"
		[[ $l == "a "* ]] && break
	done
	printf 'b LOGOUT\r\n' >&3
}

# ---- start -------------------------------------------------------------

# nuntius-edge waits for the agent's replica (pklnx/nuntius#2) and is unhealthy
# until then: start without waiting, run test 12, provision it (test-only),
# then wait for every service.
echo "---- start: project $project"
sh scripts/no-signature-update.sh || fail "start: the check for new signatures is not put off"
docker compose up -d --no-build --pull never || fail "start: up -d failed"
edge_unprovisioned
up_rc=0
docker compose up -d --wait --wait-timeout 300 --no-build --pull never || up_rc=$?

# ---- test 6: containers and health -------------------------------------

echo "---- test 6: containers and health"
mapfile -t running < <(docker ps -a --filter "label=com.docker.compose.project=$project" \
	--format '{{.Label "com.docker.compose.service"}}' | sort)
mapfile -t want < <(printf '%s\n' "${expected_services[@]}" "${oneshot_services[@]}" | sort)
if [ "${running[*]}" = "${want[*]}" ]; then
	pass "test 6: exactly the ${#expected_services[@]} planned containers and the one-shot ${oneshot_services[*]}: ${running[*]}"
else
	fail "test 6: the project's containers are [${running[*]}], want [${want[*]}]"
fi
for s in "${oneshot_services[@]}"; do
	c=$(container "$s")
	if [ -z "$c" ]; then
		fail "test 6: $s has no container"
		continue
	fi
	st=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$c")
	if [ "$st" = "exited 0" ]; then
		pass "test 6: $s ran once and exited 0: $(docker logs "$c" 2>&1 | tail -n 1)"
	else
		fail "test 6: $s is '$st', want 'exited 0'"
		docker logs "$c" >&2 || true
	fi
done
for s in "${expected_services[@]}"; do
	c=$(container "$s")
	if [ -z "$c" ]; then
		fail "test 6: $s has no container"
		continue
	fi
	hc=$(docker inspect -f '{{if .Config.Healthcheck}}{{join .Config.Healthcheck.Test " "}}{{end}}' "$c")
	case $hc in
	"" | NONE*) fail "test 6: $s has no healthcheck" ;;
	esac
	health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$c")
	if [ "$health" = healthy ]; then
		pass "test 6: $s healthy ($(docker inspect -f '{{json .State.Health.Log}}' "$c" | jq -r 'last | "exit \(.ExitCode)  \(.Output | gsub("\\s+"; " ") | .[0:60])"'))"
	else
		fail "test 6: $s is $health ($(docker inspect -f '{{.State.Status}}' "$c"))"
		docker compose logs --no-log-prefix --tail 20 "$s" >&2 || true
	fi
done
[ "$up_rc" = 0 ] || fail "test 6: the start (--wait) exited $up_rc"

# olefy with its read-only root: one scan over olefy's protocol (olefy.py
# itself as the payload), answered by olevba. Every scan writes to /tmp.
c=$(container filter-olefy)
if [ -n "$c" ]; then
	addr=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$c" | sed -n 's/^OLEFY_BINDADDRESS=//p')
	out=$(timeout 60 docker exec "$c" python3 -I -c '
import socket, sys
with open("/usr/local/bin/olefy.py", "rb") as f:
    payload = f.read()
with socket.create_connection((sys.argv[1], 10050), timeout=30) as s:
    s.sendall(b"OLEFY/1.0\nMethod: oletools\nRspamd-ID: compose\n\n" + payload)
    s.shutdown(socket.SHUT_WR)
    reply = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        reply += chunk
print(reply.decode("utf-8", "replace"))
' "$addr" 2>&1) || true
	if [[ $out == *'"json_conversion_successful": true'* ]]; then
		pass "test 6: olefy scans on $addr with its read-only root (${#out} bytes from olevba)"
	else
		fail "test 6: olefy's scan on $addr failed: ${out:0:300}"
	fi
fi

# ---- test 8: listeners --------------------------------------------------

# hex4 <8 hex digits, little-endian>: the IPv4 address.
hex4() {
	local h=$1
	echo "$((16#${h:6:2})).$((16#${h:4:2})).$((16#${h:2:2})).$((16#${h:0:2}))"
}
# hex6 <32 hex digits, four little-endian words>: the full IPv6 address.
hex6() {
	local h=$1 out="" w i
	for i in 0 8 16 24; do
		w=${h:i:8}
		out+="${w:6:2}${w:4:2}:${w:2:2}${w:0:2}:"
	done
	echo "${out%:}" | tr 'A-F' 'a-f'
}
# full6 <IPv6 address>: the address with all eight groups of four digits.
full6() {
	local a=${1,,} head tail n i out=""
	local -a hg=() tg=()
	if [[ $a == *::* ]]; then
		head=${a%%::*} tail=${a#*::}
	else
		head=$a tail=""
	fi
	[ -n "$head" ] && IFS=: read -ra hg <<<"$head"
	[ -n "$tail" ] && IFS=: read -ra tg <<<"$tail"
	n=$((8 - ${#hg[@]} - ${#tg[@]}))
	for i in "${hg[@]}"; do out+=$(printf '%04x:' "$((16#$i))"); done
	for ((i = 0; i < n; i++)); do out+="0000:"; done
	for i in "${tg[@]}"; do out+=$(printf '%04x:' "$((16#$i))"); done
	echo "${out%:}"
}

# socket_tables <container>: /proc/net/{tcp,tcp6,udp,udp6} of the
# container's network namespace, each after a line "# <name>", read by a
# helper that joins that namespace (no sudo, no host /proc).
socket_tables() {
	helper --network "container:$1" --user 65534:65534 --entrypoint bash "$helper_image" -c '
		for f in tcp tcp6 udp udp6; do
			[ -e "/proc/net/$f" ] || continue
			echo "# $f"
			tail -n +2 "/proc/net/$f"
		done'
}

# listeners <container>: "<proto> <address> <port>" per listening TCP
# socket and unconnected UDP socket in the container's network namespace.
listeners() {
	local f="" local_addr rem st addr port tables
	tables=$(socket_tables "$1") || return 1
	while read -r first local_addr rem st _; do
		if [ "$first" = "#" ]; then
			f=$local_addr
			continue
		fi
		case $f in
		tcp*) [ "$st" = 0A ] || continue ;;
		udp*) [ "$st" = 07 ] && [[ $rem =~ ^0+:0000$ ]] || continue ;;
		*) continue ;;
		esac
		port=$((16#${local_addr#*:}))
		addr=${local_addr%:*}
		if [ ${#addr} = 8 ]; then
			addr=$(hex4 "$addr")
		else
			addr=$(hex6 "$addr")
		fi
		echo "$f $addr $port"
	done <<<"$tables"
}

# planned_listeners <service>: "<tcp|udp>:<address>:<port>" per planned
# listener (want_listen), the IPv6 address in full form, from the template.
planned_listeners() {
	local s=$1 l proto net port fam a
	for l in ${want_listen[$s]}; do
		IFS=: read -r proto net port <<<"$l"
		fam=ipv4_address
		if [[ $net == */6 ]]; then
			net=${net%/6} fam=ipv6_address
		fi
		a=$(jq -r --arg s "$s" --arg n "$net" --arg f "$fam" '.services[$s].networks[$n][$f] // ""' <<<"$config")
		[ "$fam" = ipv6_address ] && [ -n "$a" ] && a=$(full6 "$a")
		echo "$proto:${a:-<no $fam on $net>}:$port"
	done
}

. scripts/compose-gate-test.sh
. scripts/compose-store-test.sh
# Verify ownership/mount restrictions before test tooling writes any material.
gate_mounts
gate_init || die "gate fixture initialization failed"

# check_listeners <test label> <service>: the service's listening sockets
# are exactly its planned listeners plus loopback (test 8; test 22 after a
# reload).
check_listeners() {
	local t=$1 s=$2 c planned socks n bad seen lo proto addr port key p
	c=$(container "$s")
	[ -n "$c" ] || return 0
	if [ "$(docker inspect -f '{{.State.Running}}' "$c")" != true ]; then
		fail "$t: $s is not running"
		return 0
	fi
	mapfile -t planned < <(planned_listeners "$s")
	if ! socks=$(listeners "$c"); then
		fail "$t: could not read the sockets of $s"
		return 0
	fi
	n=0 bad=0 seen=" " lo=0
	while read -r proto addr port; do
		[ -n "$proto" ] || continue
		n=$((n + 1))
		case $addr in
		127.*)
			lo=$((lo + 1))
			continue
			;;
		*:*)
			if [ "$addr" = "$loop6" ]; then
				lo=$((lo + 1))
				continue
			fi
			;;
		esac
		case $s:$port in
		*dovecot:8080 | *dovecot:9090)
			fail "$t: $s listens on $proto $addr:$port (the image's HTTP listeners)"
			bad=$((bad + 1))
			continue
			;;
		esac
		# tcp6/udp6 are the same protocols as tcp/udp.
		key="${proto%6}:$addr:$port"
		if [[ " ${planned[*]} " == *" $key "* ]]; then
			seen+="$key "
		else
			fail "$t: $s listens on $key, which is not one of its planned listeners [${planned[*]}] nor loopback"
			bad=$((bad + 1))
		fi
	done <<<"$socks"
	for p in "${planned[@]}"; do
		if [[ $seen != *" $p "* ]]; then
			fail "$t: $s does not listen on its planned $p"
			bad=$((bad + 1))
		fi
	done
	# filter-valkey has no network and only a Unix socket: not even one on loopback.
	if [ "$s" = filter-valkey ]; then
		if [ "$n" = 0 ]; then
			pass "$t: $s has no listening socket of a network"
		else
			fail "$t: $s has $n listening sockets, want none: $(paste -sd ' ' - <<<"$socks")"
		fi
	# Without a challenge edge-front has at most the socket of Docker's DNS.
	elif [ "$n" = 0 ] && [ "$s" != edge-front ]; then
		fail "$t: $s has no listening socket"
	elif [ "$bad" = 0 ]; then
		pass "$t: $s: $n listening sockets: exactly [${planned[*]}], and $lo on loopback"
	fi
}

echo "---- test 8: listeners (R-BIND-PRIVATE, one planned protocol and address per listener)"
loop6=$(full6 ::1)
for s in "${expected_services[@]}"; do
	check_listeners "test 8" "$s"
done

# ---- test 9: networks -----------------------------------------------------

echo "---- test 9: networks"
public=$(jq -r '.networks["edge-public"].name' <<<"$config")
public_v6=$(docker network inspect -f '{{.EnableIPv6}}' "$public" 2>/dev/null || echo false)
if [ "${GITHUB_ACTIONS:-}" = true ] && [ "$public_v6" != true ]; then
	fail "test 9: edge-public has no IPv6"
fi
host_addrs=$(ip -o addr show | awk '{ print $4 }')
for n in $(jq -r '.networks | keys[]' <<<"$config"); do
	name=$(jq -r --arg n "$n" '.networks[$n].name' <<<"$config")
	# One inspect: a missing network fails here, with nothing printed.
	if ! info=$(docker network inspect -f '{{.Internal}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv4"}} {{index .Options "com.docker.network.bridge.gateway_mode_ipv6"}}' "$name" 2>/dev/null); then
		fail "test 9: network $n ($name) is missing"
		continue
	fi
	read -r internal mode4 mode6 <<<"$info"
	if [[ $n =~ ^(edge-public|control-egress|filter-egress)$ ]]; then
		if [ "$internal" = false ]; then
			pass "test 9: network $n internal=false"
		else
			fail "test 9: network $n internal=$internal, want false"
		fi
		continue
	fi
	ok=true
	if [ "$internal" != true ]; then
		fail "test 9: network $n internal=$internal, want true"
		ok=false
	fi
	if [ "$mode4 $mode6" != "isolated isolated" ]; then
		fail "test 9: network $n has gateway modes [$mode4 $mode6], want [isolated isolated]"
		ok=false
	fi
	# No host interface holds an address in the network's subnets.
	for sub in $(jq -r --arg n "$n" '.networks[$n].ipam.config[].subnet' <<<"$config"); do
		case $sub in
		*::/*) prefix="${sub%%::/*}:" ;;
		*) prefix="${sub%.0/24}." ;;
		esac
		if hit=$(grep -m1 -F -- "$prefix" <<<"$host_addrs"); then
			fail "test 9: network $n: the host has the address $hit in $sub"
			ok=false
		fi
	done
	$ok && pass "test 9: network $n internal=true, gateway mode isolated, no host address in it"
done

# The operator's line in architecture section 7 that lists the internal
# subnets (the host must hold no address in them), taken from the document,
# so the document cannot drift from what is tested. It runs with no active
# profile, as for an operator without .env or COMPOSE_PROFILES: it must
# still list exactly the subnets checked above (#66). The CI checkout has
# no .env; a local .env sets the profiles again, so only a run without one
# proves that.
#
# That line is CI input, so it is checked before anything runs. Only this
# one form is accepted: `docker compose --profile '*' config --format json
# | jq -r '<filter>'`, word for word, with a filter of letters, digits,
# spaces and . [ ] | ( ) _ - only (no $, quote, backtick or @), whose only
# jq function is select (no env, input or other builtin; field names after
# a dot are free). Any other line fails here without running. The shell
# never reads the line: the fixed words run as written here, and the
# filter goes to jq as one argument. What stays possible is a jq program
# over the template's own configuration.
arch=docs/development/architecture.md
doc_re=$'^ *`docker compose --profile \'[*]\' config --format json [|] jq -r \'([][a-zA-Z0-9 .|()_-]+)\'`[.]?$'
doc_line=$(awk '/^## 7\. /{ s = 1; next } /^## /{ s = 0 } s && /config --format json \| jq/' "$arch")
# words: the lines of stdin, sorted, on one line (no xargs: a quote in the
# output must give a FAIL below, not end the script).
words() { sort | paste -sd ' ' -; }
want_subnets=$(jq -r '.networks | to_entries[] | select(.key | test("^(edge-public|control-egress|filter-egress)$") | not) | .value.ipam.config[].subnet' <<<"$config" | words)
if [[ $doc_line == *$'\n'* ]] || ! [[ $doc_line =~ $doc_re ]]; then
	fail "test 9: $arch section 7 has no single subnet line of exactly the form \`docker compose --profile '*' config --format json | jq -r '<filter>'\` (filter: letters, digits, spaces, . [ ] | ( ) _ -); nothing was run: [$doc_line]"
else
	doc_filter=${BASH_REMATCH[1]}
	# The bare names in the filter (jq functions and keywords; a name right
	# after a dot is a field). Only select is allowed.
	names=$(jq -nr --arg f "$doc_filter" '[$f | scan("(?<![.A-Za-z0-9_])[A-Za-z_][A-Za-z0-9_]*")] - ["select"] | join(" ")')
	if [ -n "$names" ]; then
		fail "test 9: the section 7 filter uses the jq names [$names]; only select is allowed; nothing was run: $doc_filter"
	elif ! got=$(
		unset COMPOSE_PROFILES
		docker compose --profile '*' config --format json | jq -r "$doc_filter"
	); then
		fail "test 9: the section 7 line failed with no active profile, filter: $doc_filter"
	else
		got=$(words <<<"$got")
		if [ -n "$want_subnets" ] && [ "$got" = "$want_subnets" ]; then
			pass "test 9: the section 7 line lists the $(wc -w <<<"$got") internal subnets with no active profile, filter: $doc_filter"
		else
			fail "test 9: the section 7 line lists [$got] with no active profile, want [$want_subnets], filter: $doc_filter"
		fi
	fi
fi

# The host cannot reach the services without authentication on the
# internal networks (the bridge has no address there), while a container
# on the same network can (#61).
for probe in filter-rspamd:filter-private:11332 filter-clamd:filter-private:3310 \
	filter-olefy:filter-olefy:10050 groupware-memcached:groupware-private:11211; do
	IFS=: read -r s n port <<<"$probe"
	a=$(jq -r --arg s "$s" --arg n "$n" '.services[$s].networks[$n].ipv4_address' <<<"$config")
	if timeout 3 bash -c 'exec 3<>"/dev/tcp/$0/$1"' "$a" "$port" 2>/dev/null; then
		fail "test 9: the host reaches $s at $a:$port"
	elif ! client "$n" tcp_open "$a" "$port" >/dev/null; then
		fail "test 9: a container on $n does not reach $s at $a:$port either; the host check proves nothing"
	else
		pass "test 9: the host cannot reach $s at $a:$port; a container on $n can"
	fi
done
# freshclam reaches its resolver and nobody else inside. scripts/signatures-test.sh has the
# counter-proof.
from=$(container filter-freshclam)
for probe in filter-unbound:filter-freshclam:53:yes filter-unbound:filter-private:53:no filter-clamd:filter-private:3310:no \
	filter-rspamd:filter-private:11332:no filter-gate:filter-private:7400:no filter-olefy:filter-olefy:10050:no; do
	IFS=: read -r s n port want <<<"$probe"
	a=$(jq -r --arg s "$s" --arg n "$n" '.services[$s].networks[$n].ipv4_address' <<<"$config")
	got=$(docker exec "$from" bash -c 'timeout 3 bash -c "</dev/tcp/$0/$1" 2>/dev/null && echo yes || echo no' "$a" "$port")
	[ "$got" = "$want" ] && pass "test 9: freshclam reaches $s at $a:$port: $want" || fail "test 9: freshclam reaches $s at $a:$port: [$got], want $want"
done
for s in "${expected_services[@]}"; do
	c=$(container "$s")
	[ -n "$c" ] || continue
	got=$(docker inspect "$c" | jq -r --arg p "${project}_" '.[0].NetworkSettings.Networks | keys[] | ltrimstr($p)' | sort | xargs)
	if [ "$got" != "${want_networks[$s]}" ]; then
		fail "test 9: $s is on [$got], want [${want_networks[$s]}]"
		continue
	fi
	# network_mode none: no network, no address, nothing published.
	if [ "$got" = none ]; then
		mode=$(docker inspect -f '{{.HostConfig.NetworkMode}} {{len .HostConfig.PortBindings}}' "$c")
		[ "$mode" = "none 0" ] && pass "test 9: $s has no network (network_mode none)" || fail "test 9: $s: network mode and port bindings [$mode], want [none 0]"
		continue
	fi
	# Every address is the fixed one from the Compose file.
	ok=true
	for n in $got; do
		want4=$(jq -r --arg s "$s" --arg n "$n" '.services[$s].networks[$n].ipv4_address // ""' <<<"$config")
		want6=$(jq -r --arg s "$s" --arg n "$n" '.services[$s].networks[$n].ipv6_address // ""' <<<"$config")
		got4=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${project}_$n\").IPAddress}}" "$c")
		got6=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${project}_$n\").GlobalIPv6Address}}" "$c")
		if [ -z "$want4" ] || [ "$got4" != "$want4" ]; then
			fail "test 9: $s on $n has IPv4 '$got4', want the fixed '$want4'"
			ok=false
		fi
		[[ $got6 == *:* ]] || got6=""
		if [ -n "$want6" ] && { [ -z "$got6" ] || [ "$(full6 "$got6")" != "$(full6 "$want6")" ]; }; then
			fail "test 9: $s on $n has IPv6 '$got6', want the fixed '$want6'"
			ok=false
		fi
	done
	$ok && pass "test 9: $s on [$got] with its fixed addresses"
	ports=$(docker inspect -f '{{json .HostConfig.PortBindings}}' "$c" |
		jq -r 'to_entries[]? | .key as $k | .value[] | "\(.HostIp) \(.HostPort) \($k)"' | sort | xargs)
	if [ -n "${want_published[$s]:-}" ]; then
		want_ports=$(for port in ${want_published[$s]}; do
			echo "$EDGE_IPV4 $port $port/tcp"
			[ "$public_v6" != true ] || echo "$EDGE_IPV6 $port $port/tcp"
		done | sort | xargs)
		if [ "$ports" = "$want_ports" ]; then
			pass "test 9: $s publishes only $ports"
		else
			fail "test 9: $s publishes [$ports], want [$want_ports]"
		fi
	elif [ -n "$ports" ]; then
		fail "test 9: $s publishes [$ports]; only ${!want_published[*]} may publish"
	fi
done

# ---- test 10: privileges ----------------------------------------------------

# edge_dovecot_audit <container>: edge Dovecot's privilege split
# (pklnx/nuntius#49, design 3 and 6): read-only root, the start check as
# command after tini, the health probe as nobody, root only for tini, the
# master and config (and the health probe's setpriv for the moment before
# it drops to nobody, with exactly the probe's arguments), anvil as vmail,
# the login processes as dovenull 2527 without group 2526, and group 2526 on
# the auth worker only.
edge_dovecot_audit() {
	local c=$1 ok=0 got procs bad
	got=$(docker inspect "$c" | jq -c '.[0] | {ro: .HostConfig.ReadonlyRootfs, entry: .Config.Entrypoint, cmd: .Config.Cmd,
		health: (.Config.Healthcheck.Test // [] | .[0:3])}')
	if [ "$got" != '{"ro":true,"entry":["/usr/bin/tini","--","sh","/etc/nuntius/check-edge-addresses.sh"],"cmd":["/usr/local/bin/nuntius-dovecot-start","edge"],"health":["CMD","/usr/bin/setpriv","--reuid=65534"]}' ]; then
		fail "test 10: edge-dovecot runtime $got, want a read-only root, tini, the edge address check, nuntius-dovecot-start edge and the probe as nobody"
		ok=1
	fi
	# docker top reads the host's ps: uid, gid, supplementary groups, comm.
	procs=$(docker top "$c" -eo pid,uid,gid,supgid,comm,args | awk 'NR > 1 { $1 = ""; print substr($0, 2) }')
	bad=$(awk '
		$1 == 0 && $4 == "setpriv" && $5 == "/usr/bin/setpriv" && $6 == "--reuid=65534" && $7 == "--regid=65534" && $8 == "--clear-groups" { next }
		$1 == 0 && $4 != "tini" && $4 != "dovecot" && $4 != "config" { print "root " $4 }
		$4 == "anvil" && $1 != 61143 { print "anvil uid " $1 }
		$4 ~ /-login$/ && ($1 != 2527 || $2 != 2527 || $3 != "2527") { print $4 " " $1 ":" $2 "[" $3 "]" }
		("," $3 ",") ~ /,2526,/ && !($4 == "auth" && $1 == 61143 && $0 ~ /dovecot\/auth(-worker| -w)/) { print $4 " " $1 " has 2526" }
		$4 ~ /-login$/ { l++ }
		$4 == "anvil" { a++ }
		END { if (l < 1) print "no login process"; if (a != 1) print a + 0 " anvil" }
	' <<<"$procs" | xargs)
	if [ -n "$bad" ]; then
		fail "test 10: edge-dovecot process audit: $bad (processes: $(tr '\n' ';' <<<"$procs"))"
		ok=1
	fi
	[ "$ok" = 0 ] && pass "test 10: edge-dovecot: read-only, tini and nuntius-dovecot-start edge, probe as nobody; root only tini, dovecot, config; anvil 61143; logins 2527 without 2526; 2526 only on the auth worker"
	return "$ok"
}

echo "---- test 10: privileges"
for s in "${expected_services[@]}"; do
	c=$(container "$s")
	[ -n "$c" ] || continue
	hc=$(docker inspect "$c" | jq '.[0].HostConfig')
	caps=$(jq -r '.CapAdd // [] | .[] | ltrimstr("CAP_")' <<<"$hc" | sort | xargs)
	drop=$(jq -r '.CapDrop // [] | .[] | ltrimstr("CAP_")' <<<"$hc" | sort | xargs)
	ok=true
	if [ "$caps" != "${want_caps[$s]:-}" ]; then
		fail "test 10: $s has CapAdd [$caps], want [${want_caps[$s]:-}]"
		ok=false
	fi
	if [ "$drop" != ALL ]; then
		fail "test 10: $s has CapDrop [$drop], want [ALL]"
		ok=false
	fi
	if ! jq -e '(.SecurityOpt // []) | index("no-new-privileges:true")' <<<"$hc" >/dev/null; then
		fail "test 10: $s runs without no-new-privileges"
		ok=false
	fi
	if [ "$(jq -r .Privileged <<<"$hc")" != false ]; then
		fail "test 10: $s is privileged"
		ok=false
	fi
	mode=$(jq -r '"\(.NetworkMode) \(.PidMode) \(.IpcMode)"' <<<"$hc")
	if [[ " $mode " == *" host "* || $mode == *container:* ]]; then
		fail "test 10: $s shares a namespace with the host or a container (network, pid, ipc: $mode)"
		ok=false
	fi
	sockets=$(docker inspect "$c" | jq -r '.[0].Mounts[] | select(.Source | test("docker\\.sock|/run/docker|containerd")) | .Source')
	if [ -n "$sockets" ]; then
		fail "test 10: $s mounts $sockets"
		ok=false
	fi
	want_pids=$(jq -r --arg s "$s" '.services[$s].pids_limit // 0' <<<"$config")
	pids=$(jq -r '.PidsLimit // 0' <<<"$hc")
	if [ "$want_pids" -le 0 ] || [ "$pids" != "$want_pids" ]; then
		fail "test 10: $s has PidsLimit $pids, want the template's pids_limit ($want_pids, above 0)"
		ok=false
	fi
	cores=$(jq -r '[.Ulimits[]? | select(.Name == "core") | "\(.Soft) \(.Hard)"] | join(",")' <<<"$hc")
	if [ "$cores" != "0 0" ]; then
		fail "test 10: $s may write core files (core limit [$cores], want [0 0]): they hold mail and keys in plain text"
		ok=false
	fi
	# Every process's uid, read on the host. Only Postfix's master (and
	# tini, the scripts that start it and their inotifywait on the agent's
	# volume) runs as root, and its health probe, which Docker runs as the image's user
	# and which counts the waiting mail.
	procs=$(docker top "$c" -eo pid,uid,comm | awk 'NR > 1 { print $2, $3 }')
	root=$(awk '$1 == 0 { print $2 }' <<<"$procs" | sort -u | xargs)
	if [ "$s" = edge-postfix ]; then
		# shellcheck disable=SC2086 # one name per word
		extra=$(printf '%s\n' $root | grep -vxE 'tini|nuntius-watch-r|inotifywait|nuntius-postfix|postfix-script|master|nuntius-health|timeout|nuntius-queue|postqueue' | xargs || true)
		[[ " $root " == *" master "* ]] || {
			fail "test 10: edge-postfix runs no master as root (root: [$root])"
			ok=false
		}
		if [ -n "$extra" ]; then
			fail "test 10: edge-postfix runs [$extra] as root; only the master and its launchers may"
			ok=false
		fi
	elif [ "$s" = edge-dovecot ]; then
		edge_dovecot_audit "$c" || ok=false
	elif [ -n "$root" ]; then
		fail "test 10: $s runs [$root] as root"
		ok=false
	fi
	uids=$(awk '{ print $1 }' <<<"$procs" | sort -un | xargs)
	$ok && pass "test 10: $s: CapAdd [${caps}], CapDrop ALL, no-new-privileges, PidsLimit $pids, uids [$uids]"
done
# The bound of the socket buffers is in force (pklnx/nuntius#146). A connection over
# loopback has the maximum of tcp_wmem at once, for IPv4 and for IPv6; Linux's own
# value would show 2626560.
for s in edge-dovecot edge-postfix; do
	c=$(container "$s")
	[ -n "$c" ] || continue
	want=$(jq -r --arg s "$s" '.services[$s].sysctls | "\(.["net.ipv4.tcp_rmem"]) \(.["net.ipv4.tcp_wmem"])"' <<<"$config")
	got=$(docker exec "$c" cat /proc/sys/net/ipv4/tcp_rmem /proc/sys/net/ipv4/tcp_wmem | xargs)
	sent=$(docker exec "$c" perl -MSocket=:all -e '
		for ([AF_INET, pack_sockaddr_in(0, inet_aton("127.0.0.1"))], [AF_INET6, pack_sockaddr_in6(0, inet_pton(AF_INET6, "::1"))]) {
			my ($family, $address) = @$_;
			socket(L, $family, SOCK_STREAM, 0) && bind(L, $address) && listen(L, 1) &&
				socket(C, $family, SOCK_STREAM, 0) && connect(C, getsockname(L)) or die "$!\n";
			print unpack("i", getsockopt(C, SOL_SOCKET, SO_SNDBUF)), "\n";
		}' 2>&1 | xargs) || true
	[ "$got" = "$want" ] && [ "$sent" = "${want##* } ${want##* }" ] && pass "test 10: $s: socket buffers [$got], in force over IPv4 and IPv6" ||
		fail "test 10: $s: socket buffers [$got], want [$want]; a connection over IPv4 and IPv6 has [$sent]"
done
# Store Dovecot starts through the same start script, which makes the start
# token, and each role's doveadm socket directory is mounted into its Dovecot
# and the agent only (pklnx/nuntius#44).
c=$(container store-dovecot)
if [ -n "$c" ]; then
	got=$(docker inspect "$c" | jq -c '.[0].Config | [.Entrypoint, .Cmd]')
	[ "$got" = '[["/usr/bin/tini","--"],["/usr/local/bin/nuntius-dovecot-start","store"]]' ] &&
		pass "test 10: store-dovecot runs nuntius-dovecot-start store" || fail "test 10: store-dovecot runs $got, want nuntius-dovecot-start store after tini"
fi
for want in 'edge 0:2528 reload who "proxy kick" "process status" stop' 'store 61143:61143 reload'; do
	read -r r owner allowed <<<"$want"
	mounted=""
	for s in "${expected_services[@]}" "${oneshot_services[@]}"; do
		c=$(container "$s")
		[ -n "$c" ] || continue
		mounted+=$(docker inspect "$c" | jq -r --arg v "${project}_$r-dovecot-api" --arg s "$s" '.[0].Mounts[] | select(.Name == $v) | "\($s):\(.Destination) "')
	done
	c=$(container "$r-dovecot")
	got=$(docker exec "$c" stat -c '%u:%g %a' /run/nuntius/dovecot-api 2>&1 || true)
	options=$(docker exec "$c" awk '$5 == "/run/nuntius/dovecot-api" { print $6 }' /proc/self/mountinfo || true)
	commands=$(docker exec "$c" doveconf -h doveadm_allowed_commands 2>/dev/null || true)
	if [ "$mounted" = "$r-dovecot:/run/nuntius/dovecot-api agent:/run/nuntius/$r-dovecot-api " ] && [ "$got" = "$owner 750" ] && [[ $options == rw,nosuid,nodev,noexec* ]]; then
		pass "test 10: the doveadm socket directory of $r-dovecot is mounted only there and into the agent: $got, $options"
	else
		fail "test 10: $r-dovecot-api is mounted as [$mounted], $got, [$options], want only in $r-dovecot and the agent, $owner 750, nosuid,nodev,noexec"
	fi
	[ "$commands" = "$allowed" ] && pass "test 10: the agent's key may run on $r-dovecot: $commands" ||
		fail "test 10: the agent's key may run [$commands] on $r-dovecot, want [$allowed]"
done
# A quiet edge keeps an auth worker, or a login during a reload can stay without an
# answer (pklnx/nuntius#211).
got=$(docker exec "$(container edge-dovecot)" doveconf -h service/auth-worker/idle_kill_interval 2>/dev/null || true)
[ "$got" = infinite ] && pass "test 10: edge-dovecot keeps idle auth workers" ||
	fail "test 10: edge-dovecot has idle_kill_interval [$got] for auth-worker, want infinite"
# The one-shot guard has exited: its configuration, not its processes.
for s in "${oneshot_services[@]}"; do
	c=$(container "$s")
	[ -n "$c" ] || continue
	got=$(docker inspect "$c" | jq -r '.[0] | [
		"CapAdd=\((.HostConfig.CapAdd // []) | map(ltrimstr("CAP_")) | join(","))",
		"CapDrop=\((.HostConfig.CapDrop // []) | map(ltrimstr("CAP_")) | join(","))",
		"nnp=\((.HostConfig.SecurityOpt // []) | index("no-new-privileges:true") != null)",
		"privileged=\(.HostConfig.Privileged)",
		"network=\(.HostConfig.NetworkMode)",
		"readonly=\(.HostConfig.ReadonlyRootfs)",
		"user=\(.Config.User)",
		"pids=\(.HostConfig.PidsLimit // 0)",
		"mounts=\([.Mounts[] | select(.Type != "bind")] | length)"
	] | join(" ")')
	want="CapAdd= CapDrop=ALL nnp=true privileged=false network=none readonly=true user=65534:65534 pids=$(jq -r --arg s "$s" '.services[$s].pids_limit // 0' <<<"$config") mounts=0"
	if [ "$got" = "$want" ]; then
		pass "test 10: $s: $got"
	else
		fail "test 10: $s has [$got], want [$want]"
	fi
done
# edge-postfix runs its image's entrypoint and command, with the edge
# address check put in after `tini --` (#61). The template copies both from
# images/postfix/Dockerfile, so a change on one side must reach the other
# (#66): compared with the image this container runs, by its ID.
c=$(container edge-postfix)
if [ -n "$c" ]; then
	got=$(docker inspect "$c" | jq -c '.[0].Config | {Entrypoint, Cmd}')
	img=$(docker image inspect "$(docker inspect -f '{{.Image}}' "$c")" | jq -c '.[0].Config | {Entrypoint, Cmd}')
	want=$(jq -c 'if .Entrypoint[0:2] == ["/usr/bin/tini", "--"]
		then .Entrypoint |= (.[0:2] + ["sh", "/etc/nuntius/check-edge-addresses.sh"] + .[2:])
		else .Entrypoint = "the image entrypoint \(.Entrypoint) does not start with tini --" end' <<<"$img")
	if [ "$got" = "$want" ]; then
		pass "test 10: edge-postfix runs its image's entrypoint and command with the edge address check after tini: $got"
	else
		fail "test 10: edge-postfix runs $got, want $want (its image has $img)"
	fi
fi

# ---- test 11: volumes ---------------------------------------------------------

# Test 11 uses the helpers (helper, client, smtp_talk) defined at the top.

echo "---- test 11: volumes"
named_volumes=$(jq -r '.volumes[].name' <<<"$config" | sort | xargs)

store_addr=$(jq -r '.services["store-dovecot"].networks["store-private"].ipv4_address' <<<"$config")
lmtp_probe() {
	client store-private smtp_talk "$store_addr" 24 "LHLO probe.example.org" "MAIL FROM:<sender@example.org>" "RCPT TO:<probe@example.org>" "$@" "QUIT" || true
}
# Without an agent the volume is empty: a temporary refusal, never a 5xx.
lmtp=$(lmtp_probe)
if grep -q '^451 4\.3\.0 <probe@example\.org>' <<<"$lmtp"; then
	pass "test 11: store-dovecot without an agent: $(grep -m1 '^451' <<<"$lmtp")"
else
	fail "test 11: LMTP RCPT to a store without an agent did not get 451 4.3.0: $(tr '\n' ' ' <<<"$lmtp" | cut -c1-400)"
fi
# What the agent will write into store-dovecot: a throwaway mail key with
# nuntius.conf, and the users. Here the lines carry a password, so that the gate
# tests can log in directly. Publish the complete bounded fixture before
# its first lookup: passwd-file sync caches within an ioloop second, so
# appending load users after seeding mail can race the first load login.
# full@ has a quota of 1 MiB; the master's password is made here (test 25).
store_master=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
helper --network none --user 65532:61143 -e STORE_MASTER="$store_master" --entrypoint sh -v "${project}_store-dovecot:/d" "$(docker inspect -f '{{.Image}}' "$(container store-dovecot)")" \
	-c 'set -e
	cd /d
	openssl genpkey -quiet -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out private.pem
	openssl pkey -in private.pem -pubout -out public.pem
	{
	  echo "probe@example.org:{PLAIN}compose-test::::::"
	  i=0
	  echo "full@example.org::61143:61143::::userdb_quota_storage_size=1048576"
	  echo "index@example.org::61143:61143::::userdb_quota_storage_size=0"
	  echo "packed@example.org::61143:61143::::userdb_quota_storage_size=0"
	  while [ "$i" -lt 220 ]; do
	    printf "load%s@example.org:{PLAIN}compose-test::::/srv/vmail/example.org/probe::\n" "$i"
	    i=$((i+1))
	  done
	} >users
	echo "nuntius-master:{PLAIN}$STORE_MASTER" >master
	dir=/var/lib/nuntius/store-dovecot
	printf "crypt_global_public_key_file = %s\ncrypt_global_private_key main {\n  crypt_private_key_file = %s\n}\n" \
	  "$dir/public.pem" "$dir/private.pem" >nuntius.conf
	chmod 0644 private.pem public.pem users master nuntius.conf' ||
	fail "test 11: could not write the store's fixture into store-dovecot"
docker compose restart store-dovecot >/dev/null 2>&1 && docker compose up -d --no-build --pull never --no-deps --wait --wait-timeout 60 store-dovecot >/dev/null 2>&1 ||
	fail "test 11: store-dovecot did not become healthy with a mail key"
lmtp=$(lmtp_probe "DATA" $'Subject: nuntius compose test 11\r\n\r\ntest 11 plain text\r\n.')
if [[ $lmtp == *"250 2.0.0 <probe@example.org>"*"Saved"* ]]; then
	pass "test 11: LMTP to store-dovecot: $(grep -m1 'Saved' <<<"$lmtp")"
else
	fail "test 11: LMTP to store-dovecot did not save the message: $(tr '\n' ' ' <<<"$lmtp" | cut -c1-400)"
fi
# The mail volumes belong to the Dovecot user (61143).
files=$(helper --network none --user 61143:61143 --entrypoint sh -v "${project}_store-mail:/m:ro" "$helper_image" \
	-c 'find /m -path "*/Maildir/new/*" -type f' 2>&1 || true)
if [[ $files == /m/example.org/probe/Maildir/new/* ]]; then
	files=${files%%$'\n'*}
	pass "test 11: the message is in the named volume store-mail: ${files#/m/}"
	plain=$(helper --network none --user 61143:61143 --entrypoint sh -v "${project}_store-mail:/m:ro" "$helper_image" \
		-c 'grep -rlF "test 11 plain text" /m; grep -qF CRYPTED "$1" || echo "no mail_crypt header"' _ "$files" 2>&1 || true)
	[ -z "$plain" ] && pass "test 11: it is stored encrypted" || fail "test 11: not stored encrypted: $plain"
else
	fail "test 11: no message in the named volume store-mail (found: [$files])"
fi
edge_files=$(helper --network none --user 61143:61143 --entrypoint sh -v "${project}_edge-vmail:/v:ro" "$helper_image" \
	-c 'find /v -mindepth 1' 2>&1 || true)
if [ -z "$edge_files" ]; then
	pass "test 11: edge-vmail is empty"
else
	fail "test 11: edge-vmail is not empty: $(xargs <<<"$edge_files" | cut -c1-200)"
fi
anon=0
for s in "${expected_services[@]}" "${oneshot_services[@]}"; do
	c=$(container "$s")
	[ -n "$c" ] || continue
	while read -r vname dest; do
		[ -n "$vname" ] || continue
		if [[ " $named_volumes " != *" $vname "* ]]; then
			fail "test 11: $s has the volume $vname at $dest, which is not a named volume of the template"
			anon=$((anon + 1))
		fi
	done < <(docker inspect "$c" | jq -r '.[0].Mounts[] | select(.Type == "volume") | "\(.Name) \(.Destination)"')
done
[ "$anon" = 0 ] && pass "test 11: every volume is one of the template's named volumes ($named_volumes)"

# ---- test 13: edge NAT --------------------------------------------------------

echo "---- test 13: edge NAT"
rules=$({
	$sudo iptables-save -t nat 2>/dev/null || true
	$sudo ip6tables-save -t nat 2>/dev/null || true
	if command -v nft >/dev/null; then $sudo nft list ruleset 2>/dev/null || true; fi
})
families=4
[ "$public_v6" = true ] && families="4 6"
for s in edge-postfix edge-dovecot; do
	[ -n "$(container "$s")" ] || {
		fail "test 13: $s has no container"
		families=""
	}
done
for fam in $families; do
	if [ "$fam" = 4 ]; then
		edge_ip=$EDGE_IPV4
		subnet=$(jq -r '.networks["edge-public"].ipam.config[].subnet | select(contains(".") )' <<<"$config")
		field=IPAddress
	else
		edge_ip=$EDGE_IPV6
		subnet=$(jq -r '.networks["edge-public"].ipam.config[].subnet | select(contains(":"))' <<<"$config")
		field=GlobalIPv6Address
	fi
	snat=$(grep -F -- "$subnet" <<<"$rules" | grep -iE 'snat' | grep -F -- "$edge_ip" | head -1 || true)
	if [ -n "$snat" ]; then
		pass "test 13: IPv$fam SNAT of edge-public to $edge_ip: $(xargs <<<"$snat")"
	else
		fail "test 13: no IPv$fam SNAT of $subnet to $edge_ip"
	fi
	for s in edge-postfix edge-dovecot; do
		dest=$(docker inspect -f "{{(index .NetworkSettings.Networks \"$public\").$field}}" "$(container "$s")")
		for port in ${want_published[$s]}; do
			dnat=$(grep -F -- "$edge_ip" <<<"$rules" | grep -iE 'dnat' | grep -E "dport $port( |\$)" | grep -F -- "$dest" | head -1 || true)
			if [ -n "$dnat" ]; then
				pass "test 13: IPv$fam DNAT of $edge_ip:$port to $s: $(xargs <<<"$dnat")"
			else
				fail "test 13: no IPv$fam DNAT of $edge_ip port $port to $dest"
			fi
		done
	done
done
[ "$families" = 4 ] && echo "note test 13: edge-public has no IPv6 here; only IPv4 checked"

# ---- test 15: the key-encryption key -----------------------------------------

# The KEK volume (#96, CD1): only nuntius mounts it; serve created the KEK
# at its first start, mode 0400 and uid 65532 in a 0700 directory, and
# logged the warning; a restart loads it without a second "created" line.
echo "---- test 15: the key-encryption key"
kek_volume="${project}_nuntius-kek"
mounted_by=()
for s in "${expected_services[@]}" "${oneshot_services[@]}"; do
	c=$(container "$s")
	[ -n "$c" ] || continue
	if docker inspect "$c" | jq -e --arg v "$kek_volume" '.[0].Mounts[] | select(.Type == "volume" and .Name == $v)' >/dev/null; then
		mounted_by+=("$s")
	fi
done
if [ "${mounted_by[*]}" = nuntius ]; then
	pass "test 15: $kek_volume is mounted only into nuntius"
else
	fail "test 15: $kek_volume is mounted into [${mounted_by[*]}], want [nuntius]"
fi
c=$(container nuntius)
dest=$(docker inspect "$c" | jq -r --arg v "$kek_volume" '.[0].Mounts[] | select(.Name == $v) | "\(.Destination) rw=\(.RW)"')
if [ "$dest" = "/var/lib/nuntius/kek rw=true" ]; then
	pass "test 15: nuntius mounts it at $dest"
else
	fail "test 15: nuntius mounts $kek_volume as '$dest', want '/var/lib/nuntius/kek rw=true'"
fi
# Read with the helper image (pinned, already in the store) as uid 65532,
# the volume read-only and no network.
modes=$(helper --network none --user 65532:65532 --entrypoint stat -v "$kek_volume:/k:ro" "$helper_image" \
	-c '%n %F %a %u' /k /k/kek 2>&1 || true)
want_modes=$'/k directory 700 65532\n/k/kek regular file 400 65532'
if [ "$modes" = "$want_modes" ]; then
	pass "test 15: $(tr '\n' ';' <<<"$modes")"
else
	fail "test 15: the KEK volume holds [$(tr '\n' ';' <<<"$modes")], want [$(tr '\n' ';' <<<"$want_modes")]"
fi
created=$(docker logs "$c" 2>&1 | grep -c 'control secrets created' || true)
warning=$(docker logs "$c" 2>&1 | grep -m1 'control secrets created' || true)
if [ "$created" = 1 ] && [[ $warning == *level=WARN*"/var/lib/nuntius/kek/kek on the volume nuntius-kek"* ]]; then
	pass "test 15: nuntius logged the warning once: ${warning:0:160}"
else
	fail "test 15: nuntius logged 'control secrets created' $created times, want once at WARN naming the volume: ${warning:0:300}"
fi
reminders=$(docker logs "$c" 2>&1 | grep -c 'control secrets never exported' || true)
if ! out=$(timeout 120 docker compose restart --timeout 30 nuntius 2>&1); then
	fail "test 15: docker compose restart nuntius failed: $(tr '\n' ' ' <<<"$out" | tail -c 300)"
elif ! out=$(timeout 180 docker compose up -d --wait --no-build --pull never nuntius 2>&1); then
	fail "test 15: nuntius is not healthy after the restart: $(tr '\n' ' ' <<<"$out" | tail -c 300)"
else
	created=$(docker logs "$c" 2>&1 | grep -c 'control secrets created' || true)
	reminder=$(docker logs "$c" 2>&1 | grep -c 'control secrets never exported' || true)
	health=$(docker inspect -f '{{.State.Health.Status}}' "$c")
	if [ "$created" = 1 ] && [ "$reminder" = $((reminders + 1)) ] && [ "$health" = healthy ]; then
		pass "test 15: after a restart nuntius is $health, with no second 'created' line and one more 'never exported' reminder"
	else
		fail "test 15: after a restart: health $health, 'created' $created times (want 1), 'never exported' $reminder times (want $((reminders + 1)))"
	fi
fi

# ---- test 16: a refused row stays out of the PostgreSQL log --------------------

# A CHECK that refuses a row makes PostgreSQL log the row as DETAIL
# ("Failing row contains (...)"), and a mailboxes row holds the password
# hash. postgres runs with log_error_verbosity=terse, which logs no DETAIL
# (#95, Review B F1). The probe inserts, in one transaction that it rolls
# back, an active store and a mailbox with quota -1, so the mailbox passes
# the triggers and fails mailboxes_quota_bytes_range. It sends the hash as
# a bound parameter (psql's \bind ... \g), as the store API does, so the
# hash is not in the statement text that log_min_error_statement logs
# either. The refusal must be in the log (the probe reached the server and
# its error was logged), without a "Failing row" line and without the hash.
# The hash is a placeholder.
echo "---- test 16: a refused mailbox row is not in the PostgreSQL log"
probe_hash='{SSHA512}cGxhY2Vob2xkZXItY29tcG9zZS1wcm9iZQ=='
probe_sql="BEGIN;
INSERT INTO customer_groups (name) VALUES ('compose-probe');
INSERT INTO domains (group_id, name) SELECT id, 'compose-probe.example' FROM customer_groups WHERE name = 'compose-probe';
INSERT INTO servers (name, roles) VALUES ('compose-probe', '{store}');
INSERT INTO stores (server_id, gate_name, gate_ipv4, egress_port, state) SELECT id, 'compose-probe.store.nuntius.internal', '192.0.2.99', 65000, 'active' FROM servers WHERE name = 'compose-probe';
INSERT INTO mailboxes (domain_id, local_part, password_hash, quota_bytes, store_id) SELECT d.id, 'probe', \$1, -1, s.id FROM domains d, stores s WHERE d.name = 'compose-probe.example' AND s.gate_name = 'compose-probe.store.nuntius.internal' \\bind '$probe_hash' \\g
ROLLBACK;"
out=$(timeout 60 docker compose exec -T postgres psql -X -q -U nuntius -d nuntius <<<"$probe_sql" 2>&1 || true)
logs=$(timeout 60 docker compose logs --no-color postgres 2>&1 || true)
if [[ $out != *mailboxes_quota_bytes_range* ]]; then
	fail "test 16: the probe was not refused by mailboxes_quota_bytes_range: $(head -n1 <<<"$out" | cut -c1-200)"
elif [[ $logs != *mailboxes_quota_bytes_range* ]]; then
	fail "test 16: the PostgreSQL log has no line for the refused probe"
elif grep -q 'Failing row' <<<"$logs"; then
	fail "test 16: the PostgreSQL log quotes the refused row ('Failing row contains'), want log_error_verbosity=terse"
elif grep -qF "$probe_hash" <<<"$logs"; then
	fail "test 16: the PostgreSQL log contains the probe's password hash"
else
	pass "test 16: the refusal is logged without the row and without the hash (log_error_verbosity=terse, bound parameter)"
fi

# ---- test 17: the control gate's material ----------------------------------

# The volume control-gate-pki (#96, CD34): only nuntius mounts it, read-write
# (#97 part 2 adds control-gate's read-only mount and extends this test);
# serve wrote bundle.pem (0400) and generation (0444), both uid 65532, in
# a 0700 directory, before it listened.
echo "---- test 17: the control gate's material"
gate_volume="${project}_control-gate-pki"
mounted_by=()
for s in "${expected_services[@]}" "${oneshot_services[@]}"; do
	c=$(container "$s")
	[ -n "$c" ] || continue
	if docker inspect "$c" | jq -e --arg v "$gate_volume" '.[0].Mounts[] | select(.Type == "volume" and .Name == $v)' >/dev/null; then
		mounted_by+=("$s")
	fi
done
if [ "${mounted_by[*]}" = "nuntius control-gate" ]; then
	pass "test 17: $gate_volume is mounted only into nuntius and control-gate"
else
	fail "test 17: $gate_volume is mounted into [${mounted_by[*]}], want [nuntius control-gate]"
fi
c=$(container nuntius)
dest=$(docker inspect "$c" | jq -r --arg v "$gate_volume" '.[0].Mounts[] | select(.Name == $v) | "\(.Destination) rw=\(.RW)"')
if [ "$dest" = "/var/lib/nuntius/control-gate rw=true" ]; then
	pass "test 17: nuntius mounts it at $dest"
else
	fail "test 17: nuntius mounts $gate_volume as '$dest', want '/var/lib/nuntius/control-gate rw=true'"
fi
modes=$(helper --network none --user 65532:65532 --entrypoint stat -v "$gate_volume:/g:ro" "$helper_image" \
	-c '%n %F %a %u' /g /g/bundle.pem /g/generation 2>&1 || true)
want_modes=$'/g directory 700 65532\n/g/bundle.pem regular file 400 65532\n/g/generation regular file 444 65532'
if [ "$modes" = "$want_modes" ]; then
	pass "test 17: $(tr '\n' ';' <<<"$modes")"
else
	fail "test 17: the gate volume holds [$(tr '\n' ';' <<<"$modes")], want [$(tr '\n' ';' <<<"$want_modes")]"
fi
written=$(docker logs "$c" 2>&1 | grep -m1 'control gate bundle written' || true)
if [[ $written == *"generation=1 "* ]]; then
	pass "test 17: nuntius wrote the bundle at its first start: ${written:0:160}"
else
	fail "test 17: nuntius's log has no first bundle (generation 1): ${written:0:300}"
fi

edge_checks
acme_checks
agent_checks
egress_checks

store_checks
gate_checks

AGENT_API_IMAGE=$(jq -r '.services.nuntius.image' <<<"$config") \
AGENT_API_PROJECT="$project" \
bash scripts/agent-api-boundary-test.sh || fail 'agent API native boundary acceptance'

AGENT_API_IMAGE=$(jq -r '.services.nuntius.image' <<<"$config") \
AGENT_API_NETWORK="${project}_control-private" AGENT_API_PROJECT="$project" \
CONTROL_GOMEMLIMIT=$(jq -er '.services.nuntius.environment.GOMEMLIMIT' <<<"$config") \
TEST_DATABASE_URL=$(jq -r '.services.nuntius.environment.NUNTIUS_DATABASE_URL' <<<"$config") \
bash scripts/agent-api-resource-test.sh || fail 'agent API native resource acceptance'

AGENT_IMAGE=$(jq -r '.services.nuntius.image' <<<"$config") \
AGENT_PROJECT="$project" \
CONTROL_GOMEMLIMIT=$(jq -er '.services.nuntius.environment.GOMEMLIMIT' <<<"$config") \
TEST_DATABASE_URL=$(jq -r '.services.nuntius.environment.NUNTIUS_DATABASE_URL' <<<"$config") \
bash scripts/agent-resource-test.sh || fail 'actual agent native resource acceptance'

# Measure the publication in a fresh control-budget cgroup per case.
# The fixture mounts no production key/material volume and creates its own DBs.
PUBLICATION_IMAGE=$(jq -r '.services.nuntius.image' <<<"$config") \
PUBLICATION_NETWORK="${project}_control-private" PUBLICATION_PROJECT="$project" \
CONTROL_GOMEMLIMIT=$(jq -er '.services.nuntius.environment.GOMEMLIMIT' <<<"$config") \
TEST_DATABASE_URL=$(jq -r '.services.nuntius.environment.NUNTIUS_DATABASE_URL' <<<"$config") \
bash scripts/publication-resource-test.sh || fail 'publication resource acceptance'

# After everything that rspamd and Postfix had to do in this run.
resolvers_silent

# ---- resources ----------------------------------------------------------------

echo "---- resources (docker stats; image size in MB)"
mapfile -t ids < <(docker ps -q --filter "label=com.docker.compose.project=$project")
stats=""
if [ "${#ids[@]}" -gt 0 ]; then
	stats=$(docker stats --no-stream --format '{{.Name}}|{{.MemUsage}}|{{.MemPerc}}|{{.CPUPerc}}|{{.PIDs}}' "${ids[@]}" | sort)
fi
table=$(while IFS='|' read -r name mem perc cpu pids; do
	[ -n "$name" ] || continue
	health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "$name")
	limit=$(docker inspect -f '{{.HostConfig.PidsLimit}}' "$name")
	size=$(docker image inspect -f '{{.Size}}' "$(docker inspect -f '{{.Image}}' "$name")")
	echo "$name|$health|$mem|$perc|$cpu|$pids / $limit|$((size / 1000000))"
done <<<"$stats")
printf '%s\n' "$table" | tr '|' '\t'
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
	{
		echo "### Compose template: containers"
		echo
		echo "| Container | Health | Memory (use / limit) | Memory % | CPU % | PIDs (use / limit) | Image MB |"
		echo "|---|---|---|---:|---:|---:|---:|"
		printf '%s\n' "$table" | sed 's/|/ | /g; s/^/| /; s/$/ |/'
	} >>"$GITHUB_STEP_SUMMARY"
fi

# ---- test 14b: a stop of edge-postfix -----------------------------------------

# Last, because it stops a service (test 7, which the CI job runs next,
# needs only postgres and nuntius). A stop must end edge-postfix with status
# 0, not by the kill after the timeout: its entrypoint puts the edge
# address check between tini and Postfix's launcher, and the check must
# exec the launcher, or the stop signal ends the check's sh instead (#66).
# It must be running (not restarting) right before the stop, or a
# container that had already exited 0 on its own would pass. The job's
# own `docker compose down` removes the container with its status, so it
# is read here.
echo "---- test 14b: a stop of edge-postfix exits 0"
c=$(container edge-postfix)
before=""
[ -z "$c" ] || before=$(docker inspect -f '{{.State.Running}} {{.State.Restarting}}' "$c" || true)
if [ -z "$c" ]; then
	fail "test 14b: edge-postfix has no container to stop"
elif [ "$before" != "true false" ]; then
	fail "test 14b: edge-postfix is not running before the stop (running, restarting: $before); nothing was stopped"
elif ! out=$(timeout 60 docker compose stop --timeout 30 edge-postfix 2>&1); then
	fail "test 14b: docker compose stop edge-postfix failed: $(tr '\n' ' ' <<<"$out" | tail -c 300)"
else
	st=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}' "$c")
	if [ "$st" = "exited 0 false" ]; then
		pass "test 14b: a running edge-postfix stops with exit 0 (status, exit code, OOM-killed: $st)"
	else
		fail "test 14b: after a stop, edge-postfix is [$st] (status, exit code, OOM-killed), want [exited 0 false]"
		docker logs --tail 20 "$c" >&2 || true
	fi
fi

if [ "$failed" != 0 ]; then
	echo "FAIL compose-test: $failed failure(s)" >&2
	exit 1
fi
echo "ok   compose-test: tests 6, 8-13, 14, 14b, 15–26, 32 passed"
