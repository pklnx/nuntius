#!/bin/bash
# Sourced by compose-test.sh: the edge addresses of the template (pklnx/nuntius#212 and
# pklnx/nuntius#215), test 32. Runs first, while this host has no IPv6 address. Needs
# compose-test.sh's config, project, container, expected_services, sudo, pass and fail.
# It starts the whole template in compose-test.sh's project and removes it again.
# Nothing reaches another machine.
#
# 32  without IPv6: with EDGE_IPV6 empty all roles start on a host that has no IPv6
#     address and that nobody has changed. Ports are published on EDGE_IPV4 alone, and
#     Postfix's way out and edge-unbound use IPv4 alone.
#     Then the operator changes both addresses and runs only `up`: every service
#     on edge-public has its fixed addresses there, and its fixed MAC address where it has
#     one, and the ports are on the new addresses. edge-unbound still gets answers for
#     Postfix from a name server that answers nobody but the address in
#     deploy/edge/egress.nft, as that file lets only this one out. (The file itself is
#     never loaded on this host; scripts/egress-firewall-test.sh shows what it does.)
#     Before that, without a start: a change of only one of the two addresses changes the
#     settings (Compose's hash) of every service on edge-public, because `up` makes only
#     such a container again together with the network.
#     At the end the line EDGE_IPV6 is missing: `up` refuses it and says what to write, and
#     every container of the running server stays as it is.

# addresses_healthy: waits until the services on edge-public are healthy.
addresses_healthy() {
	local s c st end=$((SECONDS + 120))
	for s in $on_public; do
		c=$(container "$s")
		until st=$(docker inspect -f '{{.State.Health.Status}}' "$c" 2>&1) && [ "$st" = healthy ]; do
			[ "$SECONDS" -lt "$end" ] || {
				fail "test 32: $1: $s is [$st], want healthy"
				docker logs --tail 10 "$c" >&2 || true
				return 1
			}
			sleep 1
		done
	done
}

# addresses_published <address>...: the ports of the template are on these addresses and no other.
addresses_published() {
	local s got want
	want=$(for s in "${!want_published[@]}"; do
		for port in ${want_published[$s]}; do printf "$s %s $port\n" "$@"; done
	done | sort)
	got=$(for s in "${expected_services[@]}"; do
		docker inspect "$(container "$s")" | jq -r --arg s "$s" '.[0].NetworkSettings.Ports // {} | .[] | .[]? | "\($s) \(.HostIp) \(.HostPort)"'
	done | sort)
	[ "$got" = "$want" ] && pass "test 32: the ports are published on $* alone" ||
		fail "test 32: published [$(paste -sd ';' - <<<"$got")], want [$(paste -sd ';' - <<<"$want")]"
}

address_checks() {
	local s c got want out on_public bad=() v4=192.0.2.11 v6=2001:db8::11 a dir pid port allowed
	echo "---- test 32: a server without IPv6, and then other edge addresses"
	on_public=$(jq -r '.services | to_entries[] | select(.value.networks | objects | has("edge-public")) | .key' <<<"$config")
	got=$(ip -6 -o addr show scope global)
	[ -z "$got" ] && pass "test 32: this host has no IPv6 address" || fail "test 32: this host has IPv6 addresses, so this shows nothing: $got"

	# One address alone: both must be in the settings of each service.
	got=$(docker compose --profile '*' config --hash '*')
	for a in "EDGE_IPV4=$v4" "EDGE_IPV6=$v6"; do
		out=$(env "$a" docker compose --profile '*' config --hash '*')
		for s in $on_public; do
			want=$(grep "^$s " <<<"$got") || want=
			[ -n "$want" ] && grep -q "^$s " <<<"$out" && ! grep -qxF "$want" <<<"$out" || bad+=("$s with $a")
		done
	done
	[ -n "$on_public" ] && [ "${#bad[@]}" = 0 ] && pass "test 32: each of the two addresses alone changes the settings of" $on_public ||
		fail "test 32: edge-public is made again, but these services on it keep their settings: [$(paste -sd ';' - < <(printf '%s\n' "${bad[@]}"))]"
	bad=()

	# A start that fetches nothing from ClamAV.
	EDGE_IPV6='' sh scripts/no-signature-update.sh || fail "test 32: the check for new signatures is not put off"
	if out=$(EDGE_IPV6='' timeout 300 docker compose up -d --no-build --pull never 2>&1); then
		pass "test 32: without IPv6 all roles start"
	else
		fail "test 32: without IPv6: $(tr '\n' ' ' <<<"$out" | tail -c 600)"
	fi
	addresses_healthy "without IPv6" || true
	for s in "${expected_services[@]}"; do
		got=$(docker inspect -f '{{.State.Status}} {{.RestartCount}}' "$(container "$s")" 2>&1 || true)
		[ "$got" = "running 0" ] || bad+=("$s: $got")
	done
	[ "${#bad[@]}" = 0 ] && pass "test 32: all ${#expected_services[@]} services run, without a restart" || fail "test 32: without IPv6: ${bad[*]}"
	addresses_published "$EDGE_IPV4"
	got="$(docker exec "$(container edge-postfix)" postconf -hx way_out_protocols 2>&1) $(docker exec "$(container edge-unbound)" unbound-control get_option do-ip6 2>&1)" || true
	[ "$got" = "ipv4 no" ] && pass "test 32: Postfix and edge-unbound go out over IPv4 alone" || fail "test 32: the way out and do-ip6 are [$got], want [ipv4 no]"

	# The change, with `up` alone.
	for a in "$v4/32" "$v6/128"; do $sudo ip addr add "$a" dev lo; done
	if out=$(EDGE_IPV4=$v4 EDGE_IPV6=$v6 timeout 300 docker compose up -d --no-build --pull never 2>&1); then
		pass "test 32: up with other addresses"
	else
		fail "test 32: up with other addresses: $(tr '\n' ' ' <<<"$out" | tail -c 600)"
	fi
	addresses_healthy "with other addresses" || true
	addresses_published "$v4" "$v6"
	for s in $on_public; do
		want=$(jq -r --arg s "$s" '.services[$s].networks["edge-public"] | "\(.ipv4_address) \(.ipv6_address) \(.mac_address // "any")"' <<<"$config")
		got=$(docker inspect "$(container "$s")" | jq -r --arg n "${project}_edge-public" --arg want "$want" '.[0].NetworkSettings.Networks[$n]
			| "\(.IPAddress) \(.GlobalIPv6Address) \(if $want | endswith(" any") then "any" else .MacAddress end)"')
		[ "$got" = "$want" ] && pass "test 32: $s has its addresses on edge-public: $got" || fail "test 32: $s has [$got] on edge-public, want [$want]"
	done
	got=$(docker exec "$(container edge-unbound)" unbound-control get_option do-ip6 2>&1 || true)
	[ "$got" = yes ] && pass "test 32: with an IPv6 address edge-unbound uses it" || fail "test 32: do-ip6 is [$got], want yes"

	# DNS, through a name server on this host for the one name `edge.example`.
	allowed=$(sed -n 's/^define unbound4 = //p' deploy/edge/egress.nft)
	dir=$(mktemp -d)
	mkfifo "$dir/port"
	python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind((sys.argv[1], 0))
print(s.getsockname()[1], flush=True)
while True:
    q, peer = s.recvfrom(4096)
    print("asked by", peer[0], file=sys.stderr, flush=True)
    if peer[0] != sys.argv[2]:
        continue
    end = q.index(b"\0", 12) + 5
    a = q[end - 4:end - 2] == b"\0\1"
    s.sendto(q[:2] + b"\x84\0\0\1" + (b"\0\1" if a else b"\0\0") + b"\0\0\0\0" + q[12:end]
        + (b"\xc0\x0c\0\1\0\1\0\0\0\x3c\0\4" + socket.inet_aton("198.51.100.7") if a else b""), peer)
' "$v4" "$allowed" >"$dir/port" 2>"$dir/log" &
	pid=$!
	if read -r -t 30 port <"$dir/port"; then
		c=$(container edge-unbound)
		docker exec "$c" unbound-control forward_add +i edge.example "$v4@$port" >/dev/null || fail "test 32: edge-unbound takes no name server"
		got=$(timeout 60 docker exec "$(container edge-postfix)" getent ahostsv4 edge.example 2>&1 | awk 'NR == 1 { print $1 }' || true)
		[ "$got" = 198.51.100.7 ] && pass "test 32: Postfix gets an answer, and the name server was $(sort -u "$dir/log")" ||
			fail "test 32: Postfix gets [$got], want 198.51.100.7; the name server answers only $allowed and was: $(sort "$dir/log" | uniq -c | xargs)"
		got=$(docker exec "$c" unbound-control dump_infra 2>&1 | awk '{ print $1 }' | sort -u | xargs || true)
		[ "$got" = "$v4@$port" ] && pass "test 32: no other server was asked" || fail "test 32: asked were [$got], want only $v4@$port"
	else
		fail "test 32: no name server on $v4: $(cat "$dir/log")"
	fi
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	rm -r "$dir"

	# The line is missing. Without a local .env, which may have it.
	want=$(docker ps -a --no-trunc --filter "label=com.docker.compose.project=$project" --format '{{.ID}} {{.State}}' | sort)
	if out=$(env -u EDGE_IPV6 COMPOSE_PROFILES=edge,acme timeout 300 docker compose --env-file /dev/null up -d --no-build --pull never 2>&1); then
		fail "test 32: up without a line EDGE_IPV6 is not refused"
	elif [[ $out == *"EDGE_IPV6 is missing in .env, write EDGE_IPV6="* ]]; then
		pass "test 32: up without a line EDGE_IPV6 is refused: $(tail -n 1 <<<"$out")"
	else
		fail "test 32: up without a line EDGE_IPV6: $(tr '\n' ' ' <<<"$out" | tail -c 600)"
	fi
	got=$(docker ps -a --no-trunc --filter "label=com.docker.compose.project=$project" --format '{{.ID}} {{.State}}' | sort)
	[ -n "$want" ] && [ "$got" = "$want" ] && pass "test 32: the refusal changes no container" || fail "test 32: the refusal changed containers: $(diff <(echo "$want") <(echo "$got") | grep -c '^[<>]') lines differ"

	timeout 120 docker compose down --volumes --timeout 10 2>&1 | tail -n 3 || true
	for a in "$v4/32" "$v6/128"; do $sudo ip addr del "$a" dev lo; done
}
