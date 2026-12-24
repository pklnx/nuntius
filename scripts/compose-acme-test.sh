#!/bin/bash
# Sourced by compose-test.sh: the ACME responder edge-acme in the template
# (pklnx/nuntius#99), test 23. Needs compose-test.sh's config, project,
# container, helper_image, check_listeners, want_listen, sudo, pass and fail. All
# challenges and names are synthetic; nothing contacts a CA.
#
# 23  wildcard edge addresses (acme_refusals, before the template starts):
#     edge-acme never starts on `up`, and a `docker start` of the container
#     left behind exits 64 on the command's own check. Here it is published
#     on a free high port: a process of GitHub's runner can listen on
#     127.0.0.2:443, and then 0.0.0.0:443 cannot be bound (pklnx/nuntius#117).
#     Then (acme_checks): the volumes edge-acme (read-only) and
#     edge-acme-status are mounted by edge-acme and the agent only, which has
#     them the other way round, and edge-acme mounts nothing else; its
#     runtime (uid, read-only, no capability, 32 MiB, pids 64, half a CPU,
#     GOMEMLIMIT). Without a challenge it is healthy and nothing listens
#     (test 8 too); with one it listens on exactly port 443 of its two
#     addresses, answers the CA's handshake there and on the edge addresses,
#     and refuses every other one without a certificate; after the removal,
#     and after a deadline, nothing listens. A stop exits 0, and the health
#     check is then red.
#
# The probe (tools/acme-responder-probe) writes the challenge with the agent's
# access and does the handshakes.

acme_probe() { # <docker run arguments...> -- <probe arguments...>
	local args=()
	while [ "$1" != -- ]; do
		args+=("$1")
		shift
	done
	shift
	timeout 90 docker run --rm --pull never --cap-drop ALL --security-opt no-new-privileges:true \
		--user 65532:65532 --read-only --entrypoint /acme-responder-probe \
		-v "$acme_tmp/acme-responder-probe:/acme-responder-probe:ro" "${args[@]}" "$helper_image" "$@" 2>&1
}
acme_agent() { acme_probe --network none -v "${project}_edge-acme:/acme" -- -dir /acme "$@"; }
acme_status() { acme_probe --network none -v "${project}_edge-acme-status:/status:ro" -- -mode status -status-dir /status "$@"; }
# acme_health <docker command...>: the exit status of edge-acme's own check.
acme_health() {
	local rc=0
	timeout 30 docker "$@" healthcheck --acme-status-dir /run/nuntius-acme-status >/dev/null 2>&1 || rc=$?
	echo "$rc"
}

acme_refusals() {
	local wildcard rc out c state started since code logs socks
	local ports="${COMPOSE_FILE:-docker-compose.yml}:scripts/testdata/acme/refusals-ports.yml"
	echo "---- test 23: edge-acme refuses wildcard edge addresses"
	for wildcard in EDGE_IPV4=0.0.0.0 EDGE_IPV6=::; do
		rc=0
		out=$(env "$wildcard" COMPOSE_FILE="$ports" timeout 120 docker compose up -d --no-build --pull never edge-acme 2>&1) || rc=$?
		c=$(container edge-acme)
		state="no container" started=0001-
		[ -z "$c" ] || read -r state started < <(docker inspect -f '{{.State.Status}} {{.State.StartedAt}}' "$c")
		if [ "$rc" != 0 ] && [ "$state" != running ] && [[ $started == 0001-* ]]; then
			pass "test 23: $wildcard refused, edge-acme never ran ($state)"
		else
			fail "test 23: $wildcard: up exited $rc, edge-acme is $state (started $started): $(tr '\n' ' ' <<<"$out" | tail -c 300)"
		fi
		if [ -n "$c" ]; then
			since=$(date +%s) rc=0 code=""
			out=$(docker start "$c" 2>&1) || rc=$?
			# A start that failed gives no "die" event to wait for.
			[ "$rc" != 0 ] || code=$(timeout 60 docker events --since "$since" --filter "container=$c" --filter event=die \
				--format '{{index .Actor.Attributes "exitCode"}}' | head -n 1) || true
			logs=$(docker logs "$c" 2>&1 || true)
			if [ "$code" = 64 ] && [[ $logs == *"--published: "*"means every interface"* ]]; then
				pass "test 23: $wildcard: a docker start of that edge-acme exits 64 on its own check"
			else
				# Show the start's error, the container's state and what
				# listens on the host.
				state=$(docker inspect -f '{{json .State}}' "$c" 2>&1 || true)
				socks=$($sudo ss -Htlnp 2>&1 || true)
				fail "test 23: $wildcard: a docker start of that edge-acme exited $rc ($(tr '\n' ' ' <<<"$out" | tail -c 600)), the container's exit: '${code:-none}', state: $state, listening on the host: [$(tr -s ' \n' ' ' <<<"$socks")], log: $(tr '\n' ' ' <<<"$logs" | tail -c 300)"
			fi
		else
			fail "test 23: $wildcard: no edge-acme is left to start"
		fi
		timeout 120 docker compose down --volumes --timeout 10 2>&1 | tail -n 3 || true
	done
}

acme_checks() {
	local c s v got want out direct edge none=""
	echo "---- test 23: the ACME responder"
	acme_tmp=$(mktemp -d)
	chmod 755 "$acme_tmp"
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$acme_tmp/acme-responder-probe" ./tools/acme-responder-probe || {
		fail "test 23: the probe does not build"
		rmdir "$acme_tmp"
		return 0
	}
	c=$(container edge-acme)
	for v in edge-acme:/var/lib/nuntius/edge-acme:false edge-acme-status:/run/nuntius-acme-status:true; do
		got=$(for s in "${expected_services[@]}" "${oneshot_services[@]}"; do
			docker inspect "$(container "$s")" | jq -r --arg v "${project}_${v%%:*}" --arg s "$s" '.[0].Mounts[] | select(.Name == $v) | "\($s):\(.Destination):\(.RW)"'
		done | xargs)
		path=${v#*:}
		path=${path%:*}
		rw=${v##*:}
		want="edge-acme:$path:$rw agent:$path:$([ "$rw" = true ] && echo false || echo true)"
		[ "$got" = "$want" ] && pass "test 23: the volume ${v%%:*} is mounted only as [$got]" || fail "test 23: the volume ${v%%:*} is mounted as [$got], want [$want]"
	done
	got=$(docker inspect "$c" | jq -c '.[0] | [(.Mounts | length), .Config.User, .HostConfig.ReadonlyRootfs, .HostConfig.CapDrop, .HostConfig.CapAdd,
		.HostConfig.SecurityOpt, .HostConfig.Memory, .HostConfig.NanoCpus, .HostConfig.PidsLimit, [.Config.Env[] | select(startswith("GOMEMLIMIT="))]]')
	want='[2,"65532:65532",true,["ALL"],null,["no-new-privileges:true"],33554432,500000000,64,["GOMEMLIMIT=24MiB"]]'
	[ "$got" = "$want" ] && pass "test 23: edge-acme mounts and runtime $got" || fail "test 23: edge-acme mounts and runtime $got, want $want"

	# acme_closed <when> <refusal code>: healthy, and nothing listens.
	acme_closed() {
		out=$(acme_status -refusal "$2") && [ "$(acme_health exec "$c" /usr/local/bin/nuntius)" = 0 ] &&
			pass "test 23: $1: healthy, $out" || fail "test 23: $1: not closed and healthy: $out"
		want_listen[edge-acme]=$none
		check_listeners "test 23 ($1)" edge-acme
	}
	acme_closed "without a challenge" waiting
	out=$(acme_agent -mode write -names imap.example.org,mail.example.org) || fail "test 23: could not write a challenge: $out"
	out=$(acme_status -listening) && [ "$(acme_health exec "$c" /usr/local/bin/nuntius)" = 0 ] &&
		pass "test 23: with a challenge: healthy, $out" || fail "test 23: with a challenge: $out"
	want_listen[edge-acme]="tcp:edge-public:443 tcp:edge-public/6:443"
	check_listeners "test 23 (with a challenge)" edge-acme
	direct=$(jq -r '.services["edge-acme"].networks["edge-public"] | "\(.ipv4_address):443,[\(.ipv6_address)]:443"' <<<"$config")
	if out=$(acme_probe --network "${project}_edge-public" -v "${project}_edge-acme:/acme:ro" -- -mode check -dir /acme -addresses "$direct"); then
		pass "test 23: $(paste -sd ';' - <<<"$out")"
	else
		fail "test 23: handshakes with the container: $out"
	fi
	# The published port, as the CA reaches it.
	edge=${ACME_TEST_EDGE:-"$EDGE_IPV4:443,[$EDGE_IPV6]:443"}
	if out=$(acme_probe --network host -v "${project}_edge-acme:/acme:ro" -- -mode check -dir /acme -addresses "$edge"); then
		pass "test 23: published: $(paste -sd ';' - <<<"$out")"
	else
		fail "test 23: handshakes through the edge addresses: $out"
	fi
	out=$(acme_agent -mode clear) || fail "test 23: could not remove the challenge: $out"
	acme_closed "after the removal" waiting
	out=$(acme_agent -mode write -ttl 3s) || fail "test 23: could not write a short challenge: $out"
	acme_closed "after the deadline" expired
	out=$(acme_agent -mode clear) || fail "test 23: could not remove the short challenge: $out"
	out=$(docker logs "$c" 2>&1)
	if [[ $out == *PRIVATE* ]]; then fail "test 23: a key is in edge-acme's log"; fi
	timeout 60 docker compose stop --timeout 30 edge-acme >/dev/null 2>&1 || true
	got=$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}} {{.RestartCount}}' "$c")
	got+=" health $(acme_health run --rm --pull never --network none -v "${project}_edge-acme-status:/run/nuntius-acme-status:ro" "$(docker inspect -f '{{.Image}}' "$c")")"
	[ "$got" = "exited 0 false 0 health 1" ] && pass "test 23: a stop exits 0 without a restart before it, and the health check is red" ||
		fail "test 23: after a stop: [$got], want [exited 0 false 0 health 1]"
	docker start "$c" >/dev/null || fail "test 23: edge-acme does not start again"
	unlink "$acme_tmp/acme-responder-probe"
	rmdir "$acme_tmp"
}
