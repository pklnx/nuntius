#!/usr/bin/env bash
# The acceptance of public TLS on the whole template (pklnx/nuntius#103; plan of #6,
# section 9 PR 7 and proof 4): docker-compose.yml with the profiles control, edge,
# acme, store and filter (without the filter Postfix offers neither TLS nor a login),
# enrolled as an operator does it, against Pebble, the ACME test
# server. Only synthetic data; nothing reaches the real Let's Encrypt.
#
# The test's Internet is one container without a Docker network, joined to this host
# by a veth pair, with documentation addresses. In it are the name server (the zones
# of scripts/testdata/acme), the front that ends TLS for the issuer's name, Pebble, and the
# mail client that looks from outside. So nuntius and its resolver use their real way
# out, and validation and mail clients come in through the published ports.
#
#   the block   an nftables table that drops everything this host forwards but the
#               way to that name server and front, the containers among themselves and
#               the way in to the edge. Loaded and tested before the template starts.
#               deploy/control/egress.nft is loaded next to it, as shipped.
#   recorders   on this host's side of the bridge nuntius-egress, from before the first
#               container starts to the end: what nuntius and control-unbound send, by
#               source address. And in the network namespaces of both, for lo (Docker's
#               own resolver) and control-private, from before `tls configure` on. Compose
#               makes those namespaces with the containers, so their very first
#               packets there cannot be recorded.
#
# Shown:
#   1. Before the first certificate 465, 993 and 995 close the connection, 587 offers no
#      login, 25 and 587 answer STARTTLS with 454, and nuntius and its resolver contact
#      nobody outside.
#   2. After `tls configure` and again after a renewal, 25, 465, 587, 993 and 995 have
#      Pebble's newest certificate over IPv4 and IPv6: chain, both names, serial. One
#      name has only an IPv4 address and one only an IPv6 address, so that the
#      validation comes over both, each time again. The renewal has a new key.
#   3. A logged-in IMAP and a logged-in SMTP session live through the renewal.
#   4. nuntius and control-unbound contact nothing outside of a closed list (proof 4). A
#      recording counts only if it holds marker packets to foreign addresses from its
#      start and its end, over IPv4 and IPv6, and lost no packet.
#
# Not shown: the date of the automatic renewal. `tls renew --new-key` orders at once.
#
# Usage: scripts/tls-acceptance-test.sh, with the images, the database password and the
# edge addresses in the environment (compose.yml, job tls). It needs root or sudo, nft
# and iproute2. It adds the edge addresses to lo if they are missing, a veth pair with
# routes and two nftables tables, and removes them at its end. While it runs, the block
# stops the forwarding of ALL containers and virtual machines of this host, not only of
# its own: think of that on a developer's machine. If the template cannot be removed,
# the block stays, and the script says how to remove both.
set -euo pipefail

cd "$(dirname "$0")/.."
. scripts/pebble-validations.sh
export COMPOSE_PROJECT_NAME=nuntius-tls COMPOSE_PROFILES=control,edge,acme,store,filter NUNTIUS_SERVER_NAME=mail-one
export COMPOSE_FILE=docker-compose.yml:scripts/testdata/acme/acceptance.yml
p=$COMPOSE_PROJECT_NAME
zones=$PWD/scripts/testdata/acme
bridge=${NUNTIUS_EGRESS_BRIDGE:-nuntius-egress}
veth=nuntius-inet
block=nuntius_tls_test
front4=203.0.113.10 front6=2001:db8:48::10 dns=203.0.113.53
marker4=198.51.100.99 marker6=2001:db8:98::99
foreign4=198.51.100.7 foreign6=2001:db8:98::7
issuer=acme-v02.api.letsencrypt.org
terms=https://terms.example.test/v1
# The product refuses names under .test.
name4=mail.example.org name6=mail6.example.org
sudo=
[ "$(id -u)" = 0 ] || sudo=sudo
SECONDS=0

pass() { echo "PASS $* (${SECONDS}s)"; }
fail() {
	echo "FAIL $*" >&2
	[ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::TLS acceptance: ${*//$'\n'/ | }"
	exit 1
}
for c in ip nft nsenter jq go; do command -v "$c" >/dev/null || fail "$c is not installed"; done
for v in NUNTIUS_IMAGE NUNTIUS_POSTFIX_IMAGE NUNTIUS_UNBOUND_IMAGE NUNTIUS_OLEFY_IMAGE NUNTIUS_DOVECOT_IMAGE; do
	[[ ${!v:-} =~ ^sha256:[0-9a-f]{64}$ ]] || fail "$v is '${!v:-}', want a verified image ID"
done
# Never on a host where Nuntius runs: the clean-up would remove its firewall.
if [ -e "/sys/class/net/$bridge" ] || [ -e "/sys/class/net/$veth" ] ||
	$sudo nft list table inet nuntius_egress >/dev/null 2>&1 || $sudo nft list table inet $block >/dev/null 2>&1; then
	fail "this host has $bridge, $veth or the table nuntius_egress or $block already"
fi

tmp=$(mktemp -d)
chmod 755 "$tmp"
export NUNTIUS_ACCEPTANCE_CA=$tmp/w/ca.pem
helpers=(internet authority pebble front record-bridge record-nuntius record-unbound hold run)
added=()
# leftover: what Docker still has of the template; no answer counts as something.
leftover() {
	local filter=(--filter "label=com.docker.compose.project=$p")
	docker ps -a "${filter[@]}" --format '{{.Names}}' && docker network ls "${filter[@]}" --format '{{.Name}}' &&
		docker volume ls "${filter[@]}" --format '{{.Name}}' || echo "Docker does not answer"
}
cleanup() {
	local rc=$? c left
	set +e
	if [ "$rc" != 0 ]; then
		docker compose ps -a >&2
		docker compose logs --no-log-prefix --tail 40 nuntius agent edge-front edge-postfix edge-dovecot control-unbound >&2
		for c in "${helpers[@]}"; do
			echo "---- last log lines of $p-$c" >&2
			docker logs "$p-$c" 2>&1 | tail -n 40 >&2
		done
		$sudo nft list table inet $block >&2
	fi
	# The helpers first, because a network in use stays, but the test's Internet last.
	for c in "${helpers[@]}"; do [ "$c" = internet ] || docker rm -f -v "$p-$c" >/dev/null 2>&1; done
	docker compose down --volumes --timeout 10 >"$tmp/down" 2>&1 || { rc=1 && tail -n 5 "$tmp/down" >&2; }
	docker rm -f -v "$p-internet" >/dev/null 2>&1
	left=$(leftover)
	# The veth pair takes its routes along. It may be gone with the container already.
	$sudo ip link del $veth 2>/dev/null
	[ ! -e "/sys/class/net/$veth" ] || rc=1
	for c in "${added[@]}"; do $sudo ip addr del "$c" dev lo || rc=1; done
	if [ -z "$left" ]; then
		for c in nuntius_egress $block; do $sudo nft "add table inet $c; delete table inet $c" || rc=1; done
	else
		rc=1 left=${left//$'\n'/ }
		cat >&2 <<-EOF
			FAIL the clean-up: something of the test is left, so the block stays: $left
			No container or virtual machine of this host reaches another network until you run:
			  docker rm -f -v \$(docker ps -aq --filter label=com.docker.compose.project=$p)
			  docker network rm \$(docker network ls -q --filter label=com.docker.compose.project=$p)
			    (if a network is in use, "docker network inspect" on it shows by whom)
			  docker volume rm \$(docker volume ls -q --filter label=com.docker.compose.project=$p)
			  $sudo nft delete table inet nuntius_egress
			  $sudo nft delete table inet $block
		EOF
	fi
	rm -r "$tmp" || rc=1
	exit "$rc"
}
trap cleanup EXIT

config=$(docker compose --profile '*' config --format json)
helper_image=$(jq -r '.services["groupware-memcached"].image' <<<"$config")
pebble=$(sed -n 's/^ *image: *//p' tools/acme-probe/docker-compose.yml)
address() { jq -r --arg s "$1" --arg n "$2" --arg k "ipv${3:-4}_address" '.services[$s].networks[$n][$k]' <<<"$config"; }
nuntius4=$(address nuntius control-egress) nuntius6=$(address nuntius control-egress 6)
unbound4=$(address control-unbound control-egress) unbound6=$(address control-unbound control-egress 6)
locked=(--pull never --no-healthcheck --cap-drop ALL --security-opt "no-new-privileges:true" --read-only)

# until_ok <seconds> <what> <command...>: repeats the command until it is true.
until_ok() {
	local end=$((SECONDS + $1)) what=$2
	shift 2
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || fail "$what: not within the limit"
		sleep 1
	done
}
# said <container> <line>: its log has this line. No pipe into grep -q, which can
# end `docker logs` early.
said() {
	local log
	log=$(docker logs "$p-$1" 2>&1) && grep -Fxq -- "$2" <<<"$log"
}
logs() {
	local log
	log=$(docker logs "$p-$1" 2>&1) && grep -Fq -- "$2" <<<"$log"
}

# ---- the host: nothing of the template runs yet ----
mkdir -m 755 "$tmp/w" "$tmp/bin"
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/bin/acme-probe" ./tools/acme-probe
probe=(-v "$tmp/bin:/probe:ro" -v "$tmp/w:/w:ro" --entrypoint /probe/acme-probe)
docker run --rm --name "$p-run" "${locked[@]}" --network none --user "$(id -u):$(id -g)" -v "$tmp/bin:/probe:ro" -v "$tmp/w:/w" \
	--entrypoint /probe/acme-probe "$NUNTIUS_IMAGE" -mode certs
docker compose up --no-start --no-build --pull never 2>/dev/null || fail "the template cannot be created"
[ -e "/sys/class/net/$bridge" ] || fail "there is no bridge $bridge"
for a in "${EDGE_IPV4:?}/32" "${EDGE_IPV6:?}/128"; do
	got=$(ip -o addr show dev lo)
	grep -qF " ${a%/*}/" <<<"$got" || { $sudo ip addr add "$a" dev lo && added+=("$a"); }
done

docker run -d --name "$p-internet" "${locked[@]}" --network none --sysctl net.ipv6.conf.all.disable_ipv6=0 --sysctl net.ipv6.conf.default.disable_ipv6=0 \
	--entrypoint sleep "$helper_image" infinity >/dev/null
pid=$(docker inspect -f '{{.State.Pid}}' "$p-internet")
inside() { $sudo nsenter -t "$pid" -n "$@"; }
$sudo ip link add $veth type veth peer name inet0 netns "$pid"
$sudo ip addr add 203.0.113.1/24 dev $veth
$sudo ip addr add 2001:db8:48::1/64 dev $veth nodad
$sudo ip link set $veth up
inside ip addr add $front4/24 dev inet0
inside ip addr add $dns/24 dev inet0
inside ip addr add $front6/64 dev inet0 nodad
inside ip link set inet0 up
inside ip route add default via 203.0.113.1
inside ip -6 route add default via 2001:db8:48::1
# Two foreign addresses, for the test of the block and for the markers. They end in
# the same container, so that not even this test sends a packet to a real network.
for a in $foreign4/32 $foreign6/128 $marker4/32 $marker6/128; do inside ip addr add "$a" dev lo; done
$sudo ip route add 198.51.100.0/24 via $front4
$sudo ip route add 2001:db8:98::/64 via $front6

# reaches <network> <address>: refused is an answer of the far end; no answer at all is
# what the block leaves.
reaches() {
	local rc=0 out
	out=$(docker run --rm --name "$p-run" "${locked[@]}" --network "${p}_$1" --entrypoint timeout "$helper_image" \
		3 bash -c "</dev/tcp/$2/443" 2>&1) || rc=$?
	case "$rc $out" in
	*'Connection refused'*) echo yes ;;
	'124 ') echo no ;;
	*) echo "rc $rc: $out" ;;
	esac
}
block_is() { # <no|yes>: whether foreign addresses can be reached
	local net a got
	for net in control-egress edge-public; do
		for a in $foreign4 $foreign6; do
			got=$(reaches "$net" "$a")
			[ "$got" = "$1" ] || fail "from $net to $a: '$got', want '$1'"
		done
	done
}
block_is yes
$sudo nft -f - <<EOF
table inet $block {
	chain forward {
		type filter hook forward priority -20; policy drop;
		ct state established,related accept
		iifname "$bridge" oifname "$veth" ip daddr $dns meta l4proto { tcp, udp } th dport 53 accept
		iifname "$bridge" oifname "$veth" ip daddr $front4 tcp dport 443 accept
		iifname "$bridge" oifname "$veth" ip6 daddr $front6 tcp dport 443 accept
		iifname "$veth" ct status dnat accept
		ip saddr ${NUNTIUS_SUBNET4:-172.29}.0.0/16 ip daddr ${NUNTIUS_SUBNET4:-172.29}.0.0/16 accept
		ip6 saddr ${NUNTIUS_SUBNET6:-fd7c:3b9e:5a21}::/48 ip6 daddr ${NUNTIUS_SUBNET6:-fd7c:3b9e:5a21}::/48 accept
		counter comment "dropped"
	}
}
EOF
block_is no
$sudo nft -f deploy/control/egress.nft
pass "the block works: foreign addresses answer without it and not with it"

# ---- the recorder on the bridge, then the test's Internet, then the template ----
recorder=("${locked[@]}" --cap-add NET_RAW --user 0:0 "${probe[@]}")
docker run -d --name "$p-record-bridge" "${recorder[@]}" --network host "$NUNTIUS_IMAGE" -mode record -bridge "$bridge" >/dev/null
until_ok 20 "the recorder on the bridge" said record-bridge READY
docker run --rm --name "$p-run" "${locked[@]}" --network "${p}_control-egress" --entrypoint bash "$helper_image" -c "printf start >/dev/udp/$marker4/9; printf start >/dev/udp/$marker6/9"
# marked <start|end> <the beginning of an address>...: these markers are in the record.
marked() {
	local log a
	log=$(docker logs "$p-record-bridge" 2>&1)
	for a in "${@:2}"; do grep -q "^MARK $1 $a" <<<"$log" || return 1; done
}
until_ok 20 "the first markers, over IPv4 and IPv6, in the record of the bridge" marked start "${NUNTIUS_SUBNET4:-172.29}." "${NUNTIUS_SUBNET6:-fd7c:3b9e:5a21}:"

cat >"$tmp/w/authority.conf" <<EOF
include: "/z/authority.conf"
server:
	local-zone: "example.org." static
	local-data: "$name4. A $EDGE_IPV4"
	local-data: "$name6. AAAA $EDGE_IPV6"
EOF
net=(--network "container:$p-internet")
docker run -d --name "$p-authority" --pull never --no-healthcheck --cap-drop ALL --security-opt no-new-privileges:true "${net[@]}" \
	-v "$zones:/z:ro" -v "$tmp/w/authority.conf:/authority.conf:ro" "$NUNTIUS_UNBOUND_IMAGE" unbound -d -p -c /authority.conf >/dev/null
# Without the second variable Pebble takes half of the names from the order before. With 0
# it still takes 1 of 100 (scripts/pebble-validations.sh).
docker run -d --name "$p-pebble" "${locked[@]}" "${net[@]}" -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_AUTHZREUSE=0 -v "$zones:/z:ro" -v "$tmp/w:/w:ro" \
	"$pebble" -config /z/pebble.json -strict -dnsserver $dns:53 >/dev/null
docker run -d --name "$p-front" "${locked[@]}" "${net[@]}" "${probe[@]}" "$NUNTIUS_IMAGE" -mode front -pebble $front4:14000 >/dev/null
until_ok 30 "the front" said front 'front ready'
until_ok 30 "Pebble" logs pebble 'Listening on'
logs pebble 'authz reuse for each identifier 0% of the time' || fail "Pebble reuses authorizations"
until_ok 30 "the name server" logs authority 'start of service'

(
	./nuntius migrate
	sh scripts/no-signature-update.sh
	docker compose up -d --no-build --pull never
	(umask 077 && ./nuntius server add mail-one --roles control,edge,store,filter >"$tmp/token")
	./nuntius server configure mail-one --store-gate-ipv4 "$(address store-gate mesh)" --edge-gate-ipv4 "$(address edge-gate edge-private)" \
		--filter-gate-ipv4 "$(address filter-gate mesh)"
	docker compose exec -T agent nuntius agent token <"$tmp/token"
) >"$tmp/start" 2>&1 || fail "the template does not start or enrol: $(tail -n 20 "$tmp/start")"
rm "$tmp/token"
sql() { docker compose exec -T postgres psql -XqAt -U nuntius -d nuntius -c "$1"; }
in_force() {
	[ "$(sql "SELECT h.published_revision = h.data_revision AND h.generation > 0 AND
			(SELECT count(*) FROM stores WHERE state = 'active') = 1 AND
			(SELECT count(*) FROM agent_status WHERE role = 'filter') = 1 AND
			(SELECT bool_and(a.healthy AND a.successful_generation = h.generation) FROM agent_status a)
		FROM desired_state_head h" 2>/dev/null)" = t ]
}
until_ok 300 "the server runs the current publication" in_force
docker compose up -d --wait --wait-timeout 300 --no-build --pull never >"$tmp/start" 2>&1 || fail "not every service is healthy: $(tail -n 20 "$tmp/start")"
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
user=alice@example.test
./nuntius group add ci && ./nuntius domain add example.test --group ci && ./nuntius mailbox add $user --quota 1GiB --password-stdin <<<"$password" ||
	fail "group, domain or mailbox"
until_ok 300 "the server runs the publication with the mailbox" in_force
pass "the template runs, with one enrolled server"

for c in nuntius control-unbound; do
	docker run -d --name "$p-record-${c#control-}" "${recorder[@]}" --network "container:$(docker compose ps -q "$c")" "$NUNTIUS_IMAGE" -mode record -as-is >/dev/null
	until_ok 20 "the recorder of $c" said "record-${c#control-}" 'MARK start'
done
# bridge_record: what the members have sent so far, without the markers.
bridge_record() { docker logs "$p-record-bridge" 2>&1 | grep -v '^MARK \|^READY$\|^COMPLETE$' || :; }
# closed <what> <record> <line...>: the record holds nothing but these lines.
closed() {
	local extra
	extra=$(sort -u <<<"$2" | grep -vxF -f <(printf '%s\n' '' "${@:3}") || :)
	[ -z "$extra" ] || fail "$1, outside of the closed list: $extra"
}

# ---- 1. before the first certificate ----
ports=("${net[@]}" "${probe[@]}" "$NUNTIUS_IMAGE" -addresses "$EDGE_IPV4,$EDGE_IPV6" -names $name4,$name6)
ports_have() { # <serial or none>; sets key
	got=$(docker run --rm --name "$p-run" "${locked[@]}" "${ports[@]}" -mode ports -serial "$1") || fail "the mail ports, serial $1: $got"
	echo "$got"
	key=$(sed 's/.* key //' <<<"$got" | sort -u)
	[ "$(wc -l <<<"$got") $(wc -l <<<"$key")" = "10 1" ] || fail "not ten ports with one key: $got"
}
ports_have none
closed "before ACME is configured" "$(bridge_record)"
pass "without a certificate no port offers a login, and nuntius and its resolver contact nobody outside"

# ---- 2. the first certificate and the renewal ----
[ "$(./nuntius tls terms)" = "$terms" ] || fail "tls terms does not print the issuer's terms"
id=$(./nuntius server list 2>/dev/null | awk '$1 == "mail-one" { print $NF }')
./nuntius tls configure --dns-name $name4 --dns-name $name6 --edge "$id" --agree-terms $terms || fail "tls configure"
# edge_has <version>: the edge reports it for both services.
edge_has() {
	status=$(./nuntius tls status 2>/dev/null) && grep -Fxq "certificate_version $1" <<<"$status" &&
		grep -q "^edge $id assigned .* postfix_version $1 dovecot_version $1 " <<<"$status"
}
serial() { docker logs "$p-pebble" 2>&1 | sed -n 's/.*Issued certificate serial \([0-9a-f]*\) .*/\1/p' | sed -n "$1p"; }
# certificate <n>: control, both services of the edge and the five ports have it.
certificate() {
	until_ok 240 "certificate $1 on the edge" edge_has "$1"
	[ "$(docker logs "$p-pebble" 2>&1 | grep -c 'Issued certificate serial')" = "$1" ] || fail "Pebble has not issued $1 certificates"
	# The edge has answered for both names, for this certificate too, except for a name
	# whose authorization Pebble says it has reused.
	pebble_validated 2 "$1" "$(docker logs "$p-pebble" 2>&1)" || fail "Pebble has not validated both names for certificate $1"
	ports_have "$(serial "$1")"
	./nuntius tls status --check >/dev/null || fail "tls status --check: $status"
}
certificate 1
key1=$key
pass "the first certificate is on all five ports, over IPv4 and IPv6"

# In the background, because the password goes in over stdin.
docker run -i --name "$p-hold" "${locked[@]}" "${ports[@]}" -mode hold -serial "$(serial 1)" -user $user <<<"$password" >/dev/null 2>&1 &
until_ok 30 "an IMAP and an SMTP session" said hold held
./nuntius tls renew --new-key || fail "tls renew"
certificate 2
[ "$(serial 1)" != "$(serial 2)" ] || fail "the renewal has the serial of the first certificate"
[ "$key" != "$key1" ] || fail "--new-key has kept the key"
pass "the renewed certificate is on all five ports, over IPv4 and IPv6"

# ---- 3. the open sessions ----
docker stop -t 30 "$p-hold" >/dev/null
said hold 'both sessions still answer' || fail "the open sessions: $(docker logs "$p-hold" 2>&1)"
pass "the IMAP and the SMTP session from before the renewal live on"

# ---- 4. who contacts whom ----
# The recorders in the namespaces end first: their last markers cross the bridge.
for c in nuntius unbound; do
	docker stop -t 30 "$p-record-$c" >/dev/null
	for line in 'MARK end' COMPLETE; do said "record-$c" "$line" || fail "the record of $c has no $line: $(docker logs "$p-record-$c" 2>&1)"; done
done
until_ok 10 "the last markers of both, over IPv4 and IPv6, on the bridge" marked end "$nuntius4" "$nuntius6" "$unbound4" "$unbound6"
docker stop -t 30 "$p-record-bridge" >/dev/null
said record-bridge COMPLETE || fail "the record of the bridge is not complete: $(docker logs "$p-record-bridge" 2>&1)"

# The resolver asks for the issuer's name, where its CNAME leads, the zones and
# their keys on the way, and reports its trust anchor (_ta-4e54, RFC 8145).
names=(. _ta-4e54. org. letsencrypt.org. api.letsencrypt.org. $issuer. net. example.net. ns.example.net. front.example.net.)
record=$(bridge_record)
allowed=("$nuntius4 tcp $front4 443" "$nuntius6 tcp $front6 443" "$unbound4 udp $dns 53" "$unbound4 tcp $dns 53"
	"${names[@]/#/$unbound4 DNS }")
# An answer that comes after its socket is closed gives an ICMP error to its sender.
late=("$nuntius4 icmp-error $front4" "$nuntius6 icmp-error $front6" "$unbound4 icmp-error $dns")
closed "on the way out" "$record" "${allowed[@]}" "${late[@]}"
grep -Fxq -e "${allowed[0]}" -e "${allowed[1]}" <<<"$record" || fail "the record does not hold the issuer: $record"
for line in "${allowed[2]}" "$unbound4 DNS $issuer."; do grep -Fxq -- "$line" <<<"$record" || fail "the record does not hold '$line': $record"; done

private() { docker logs "$p-record-$1" 2>&1 | grep -v '^MARK \|^COMPLETE$' || :; }
control=$(address nuntius control-private) resolver=$(address control-unbound control-private)
database=$(address postgres control-private)
# Its health check asks nuntius itself.
closed "nuntius" "$(private nuntius)" "OUT tcp $database 5432" "OUT tcp $control 8080" "OUT udp $resolver 53" "DNS $issuer." \
	"OUT tcp $front4 443" "OUT tcp $front6 443" "OUT icmp-error $resolver" "OUT icmp-error $front4" "OUT icmp-error $front6"
closed "control-unbound" "$(private unbound)" "OUT udp $dns 53" "OUT tcp $dns 53" "OUT dns-answer $control" "OUT icmp-error $dns" \
	"${names[@]/#/DNS }"
grep -Fxq "OUT udp $resolver 53" <<<"$(private nuntius)" || fail "the record of nuntius does not hold its resolver"
$sudo nft list table inet nuntius_egress | grep 'jump out' | grep -vq 'packets 0 ' || fail "deploy/control/egress.nft has seen no packet"
echo "$record" | sed 's/^/  /'
pass "nuntius and control-unbound contact nothing outside of the closed list"

got=$(docker inspect -f '{{.Name}} {{.RestartCount}} {{.State.OOMKilled}}' $(docker compose ps -aq) | grep -v ' 0 false$' || true)
[ -z "$got" ] || fail "restarted or out of memory: $got"
if docker compose logs --no-log-prefix 2>&1 | grep -F -e "$password" >/dev/null; then fail "the password is in a log"; fi
pass "no container restarted or ran out of memory"
