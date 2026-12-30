#!/bin/bash
# Sourced by compose-test.sh: the ways out of the template, control's
# (pklnx/nuntius#102; proofs 1 and 2 of the plan of pklnx/nuntius#6) and those of
# the edge and the filter (pklnx/nuntius#158), test 26. Needs compose-test.sh's config, project, container, helper,
# helper_image, tcp_open, expected_services, pass and fail. Nothing here
# contacts the ACME issuer or a name server.
#
# 26  on control-egress are exactly nuntius and control-unbound, on filter-egress
#     filter-unbound and filter-freshclam, and nothing of theirs listens there (test 8); on
#     edge-public are Postfix, Dovecot, the ACME responder and edge-unbound. A
#     listener on the host's own edge addresses is reachable from these, over IPv4
#     and IPv6, and from no other container. The bridges of the three
#     networks have their fixed names, Postfix and edge-unbound their fixed MAC
#     addresses, no container on edge-public or filter-egress has Docker ask the
#     host's name servers, which no firewall file would see, and the names and addresses in the three
#     firewall files are the template's: what the files then block is shown by
#     scripts/egress-firewall-test.sh, never on this host.
#     nuntius asks control-unbound, which runs the shipped configuration
#     (scripts/acme-test.sh tests its answers). No service has a mount
#     under /etc/ssl, so the image's CA file counts. ACME is off until an
#     operator configures it: there is no profile, and control-unbound has not
#     asked any server. edge-unbound and filter-unbound run the shipped
#     configuration (scripts/resolver-test.sh tests its answers), and at the end of
#     the whole run neither has asked any server: rspamd may ask,
#     but its configuration has no reason to, and the time of freshclam's first
#     check is put off (scripts/no-signature-update.sh; resolvers_silent).

egress_checks() {
	local c s n got want net bridge a port pid listener line members reached=() ok
	echo "---- test 26: the ways out of control, the edge and the filter"
	while read -r n members; do
		net=$(jq -r --arg n "$n" '.networks[$n].name' <<<"$config")
		got=$(docker network inspect "$net" | jq -r '.[0].Containers[].Name' | sort | xargs)
		want=$(for s in $members; do docker inspect -f '{{.Name}}' "$(container "$s")"; done | tr -d / | sort | xargs)
		[ "$got" = "$want" ] && pass "test 26: on $n are only $got" || fail "test 26: on $n are [$got], want [$want]"
	done <<-'EOF'
		control-egress nuntius control-unbound
		edge-public edge-postfix edge-dovecot edge-acme edge-unbound
		filter-egress filter-unbound filter-freshclam
	EOF
	for s in edge-postfix:02:6e:75:6e:03:10 edge-unbound:02:6e:75:6e:03:53; do
		want=${s#*:} s=${s%%:*}
		got=$(docker inspect "$(container "$s")" | jq -r --arg n "$(jq -r '.networks["edge-public"].name' <<<"$config")" '.[0].NetworkSettings.Networks[$n].MacAddress')
		[ "$got" = "$want" ] && pass "test 26: $s has its fixed MAC address on edge-public" || fail "test 26: $s has the MAC address [$got] on edge-public, want $want"
	done
	bridge=$(jq -r '.networks["control-egress"].driver_opts["com.docker.network.bridge.name"]' <<<"$config")

	# The definitions of the firewall files, against the template.
	got=$(sed -n 's/^define \([a-z0-9_]*\) = "\{0,1\}\([^"]*\)"\{0,1\}$/\1 \2/p' deploy/control/egress.nft)
	want=$(jq -r --arg b "$bridge" '.services | "egress_bridge \($b)",
		(("nuntius", "unbound") as $n | .[if $n == "nuntius" then $n else "control-unbound" end].networks["control-egress"]
			| "\($n)4 \(.ipv4_address)", "\($n)6 \(.ipv6_address)")' <<<"$config")
	[ "$got" = "$want" ] && pass "test 26: egress.nft names the template's bridge and addresses" ||
		fail "test 26: egress.nft defines [$(xargs <<<"$got")], the template has [$(xargs <<<"$want")]"
	got=$(sed -n 's/^define \([a-z0-9_]*\) = "\{0,1\}\([^"]*\)"\{0,1\}$/\1 \2/p' deploy/edge/egress.nft)
	want=$(jq -r '[("postfix", "unbound") as $n | .services["edge-" + $n].networks["edge-public"] + {n: $n}] as $c
		| "edge_bridge " + .networks["edge-public"].driver_opts["com.docker.network.bridge.name"],
		($c[] | "\(.n)4 \(.ipv4_address)", "\(.n)6 \(.ipv6_address)"), ($c[] | "\(.n)_mac \(.mac_address)")' <<<"$config")
	[ "$got" = "$want" ] && pass "test 26: the edge's egress.nft names the template's bridge, IP and MAC addresses" ||
		fail "test 26: the edge's egress.nft defines [$(xargs <<<"$got")], the template has [$(xargs <<<"$want")]"
	got=$(sed -n 's/^define \([a-z0-9_]*\) = "\{0,1\}\([^"]*\)"\{0,1\}$/\1 \2/p' deploy/filter/egress.nft)
	want=$(jq -r '"filter_bridge " + .networks["filter-egress"].driver_opts["com.docker.network.bridge.name"],
		(("unbound", "freshclam") as $n | .services["filter-" + $n].networks["filter-egress"] | "\($n)4 \(.ipv4_address)", "\($n)6 \(.ipv6_address)")' <<<"$config")
	[ "$got" = "$want" ] && pass "test 26: the filter's egress.nft names the template's bridge and addresses" ||
		fail "test 26: the filter's egress.nft defines [$(xargs <<<"$got")], the template has [$(xargs <<<"$want")]"
	for s in control-egress edge-public filter-egress; do
		bridge=$(jq -r --arg n "$s" '.networks[$n].driver_opts["com.docker.network.bridge.name"]' <<<"$config")
		got=$(ip -o addr show dev "$bridge" 2>&1 || true)
		want=$(jq -r --arg n "$s" '.networks[$n].ipam.config[0].subnet | sub("0/24$"; "1/24")' <<<"$config")
		[[ $got == *" $want "* ]] && pass "test 26: the bridge of $s is $bridge" || fail "test 26: $bridge does not hold $want: $got"
	done

	# Who can reach the host's own addresses.
	listener=$(mktemp -d)
	mkfifo "$listener/port"
	python3 -c '
import signal, socket, sys, threading
def accept(s):
    while True:
        s.accept()[0].close()
first = socket.create_server((sys.argv[1], 0))
port = first.getsockname()[1]
second = socket.create_server((sys.argv[2], port), family=socket.AF_INET6)
for s in first, second:
    threading.Thread(target=accept, args=(s,), daemon=True).start()
print(port, flush=True)
signal.pause()' "$EDGE_IPV4" "$EDGE_IPV6" >"$listener/port" &
	pid=$!
	if read -r -t 30 port <"$listener/port"; then
		for s in "${expected_services[@]}"; do
			c=$(container "$s")
			[ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$c")" != none ] || continue
			line=$s
			for a in "$EDGE_IPV4" "$EDGE_IPV6"; do
				! helper --network "container:$c" --user 65534:65534 --entrypoint bash "$helper_image" \
					-c "$(declare -f tcp_open); tcp_open \"\$@\"" _ "$a" "$port" >/dev/null 2>&1 || line+=" $a"
			done
			[ "$line" = "$s" ] || reached+=("$line")
		done
		got=$(printf '%s\n' "${reached[@]}" | sort)
		want=$(printf "%s $EDGE_IPV4 $EDGE_IPV6\n" nuntius control-unbound edge-postfix edge-dovecot edge-acme edge-unbound filter-unbound filter-freshclam | sort)
		[ "$got" = "$want" ] && pass "test 26: only nuntius, the resolvers, freshclam and the containers of edge-public have a way out of their networks" ||
			fail "test 26: a listener on the host is reached by [$(paste -sd ';' - <<<"$got")], want [$(paste -sd ';' - <<<"$want")]"
	else
		fail "test 26: no listener on $EDGE_IPV4 and $EDGE_IPV6"
	fi
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	rm "$listener/port"
	rmdir "$listener"

	# The resolver of the ACME client.
	want=$(jq -r '.services["control-unbound"].networks["control-private"].ipv4_address' <<<"$config")
	got=$(docker inspect "$(container nuntius)" | jq -r '.[0].Config.Env[] | select(startswith("NUNTIUS_ACME_RESOLVER="))')
	[ "$got" = "NUNTIUS_ACME_RESOLVER=$want" ] && pass "test 26: nuntius asks control-unbound for the issuer" || fail "test 26: nuntius has [$got], want $want"
	# Docker's resolver in both containers must not ask the host's.
	for s in nuntius control-unbound; do
		got=$(docker inspect "$(container "$s")" | jq -r '.[0].HostConfig.Dns // [] | join(" ")')
		[ "$got" = "$want" ] && pass "test 26: $s asks no resolver of the host" || fail "test 26: the resolver of $s is [$got], want $want"
	done
	# The same for every service on edge-public and filter-egress, also one that
	# comes later.
	for n in edge-public:edge filter-egress:filter; do
		line=$(jq -r --arg n "${n%:*}" '.services | to_entries[] | select(.value.networks | objects | has($n)) | .key' <<<"$config")
		[ -n "$line" ] || fail "test 26: nobody is on ${n%:*}"
		for s in $line; do
			# The role's resolver, which freshclam reaches on their own network.
			net=${n#*:}-private
			[ "$s" != filter-freshclam ] || net=$s
			want=$(jq -r --arg s "${n#*:}-unbound" --arg n "$net" '.services[$s].networks[$n].ipv4_address' <<<"$config")
			got=$(docker inspect "$(container "$s")" | jq -r '.[0].HostConfig.Dns // [] | join(" ")')
			[ "$got" = "$want" ] && pass "test 26: $s asks no resolver of the host" || fail "test 26: the resolver of $s is [$got], want $want"
		done
	done
	for s in edge-unbound filter-unbound; do
		c=$(container "$s")
		ok=true
		docker exec "$c" cat /etc/nuntius/resolver.conf | cmp -s - deploy/resolver/unbound.conf || ok=false
		got=$(docker exec "$c" unbound-control get_option module-config 2>&1 || true)
		line=$(docker exec "$c" unbound-control list_local_zones 2>&1 | grep '^\. ' || true)
		if $ok && [ "$got" = "validator iterator" ] && [ "$line" = ". transparent" ]; then
			pass "test 26: $s validates and knows every name"
		else
			fail "test 26: $s: shipped configuration $ok, modules [$got], zones [$line]"
		fi
	done
	c=$(container control-unbound)
	ok=true
	docker exec "$c" cat /etc/nuntius/control.conf | cmp -s - deploy/control/unbound.conf || ok=false
	got=$(docker exec "$c" unbound-control get_option module-config 2>&1 || true)
	line=$(docker exec "$c" unbound-control list_local_zones 2>&1 | grep -E '^(\.|acme-v02\.api\.letsencrypt\.org\.) ' | sort | paste -sd ';' - || true)
	if $ok && [ "$got" = "validator iterator" ] && [ "$line" = ". refuse;acme-v02.api.letsencrypt.org. transparent" ]; then
		pass "test 26: control-unbound validates and knows only the issuer's name ($line)"
	else
		fail "test 26: control-unbound: shipped configuration $ok, modules [$got], zones [$line]"
	fi
	got=$(jq -r '.services | to_entries[] | .key as $s | ((.value.volumes // []) + (.value.configs // []) + (.value.secrets // []))[]
		| select((.target // "") | test("^/etc(/ssl.*)?/?$")) | $s' <<<"$config")
	[ -z "$got" ] && pass "test 26: no service mounts anything over the image's CA file" || fail "test 26: a mount at /etc/ssl in [$(xargs <<<"$got")]"

	# ACME is off until an operator configures it.
	got=$(docker exec "$(container nuntius)" /usr/local/bin/nuntius tls status 2>&1 || true)
	line=$(docker exec "$c" unbound-control dump_infra 2>&1 || true)
	if [[ $got == "public TLS unconfigured"* ]] && [ -z "$line" ]; then
		pass "test 26: without an operator's step there is no ACME, and control-unbound has asked nobody"
	else
		fail "test 26: ACME without an operator's step: tls status [$(tr '\n' ' ' <<<"$got" | cut -c1-300)], servers asked [$(tr '\n' ' ' <<<"$line" | cut -c1-300)]"
	fi
}

# resolvers_silent: the last part of test 26, for the end of the whole run.
# scripts/resolver-test.sh shows that both signs change with a question: dump_infra
# names the server that was asked, but forgets it after 15 minutes, and
# total.num.queries counts the questions that somebody was allowed to ask.
resolvers_silent() {
	local s got queries
	echo "---- test 26: the resolvers of the edge and the filter have asked nobody"
	for s in edge-unbound filter-unbound; do
		queries=$(docker exec "$(container "$s")" unbound-control stats_noreset 2>&1 | grep '^total\.num\.queries=' || true)
		if got=$(docker exec "$(container "$s")" unbound-control dump_infra 2>&1) && [ -z "$got" ] && [ "$queries" = total.num.queries=0 ]; then
			pass "test 26: $s has answered no question and asked no server in the whole run"
		else
			fail "test 26: $s has [$queries], want 0, and has asked [$(tr '\n' ' ' <<<"$got" | cut -c1-300)]"
		fi
	done
}
