#!/bin/bash
# Sourced by compose-test.sh: nuntius-edge in the template (pklnx/nuntius#35),
# tests 12 and 22. Needs compose-test.sh's config, project, container,
# client, smtp_talk, imap_login, pass and fail. All records are synthetic.
#
# 12  edge tempfail, before provisioning: nuntius-edge runs and waits (status
#     `waiting`; its healthcheck exits 1, health is readiness); LMTP RCPT to
#     edge-dovecot gets 451 4.3.0 and IMAP LOGIN NO [UNAVAILABLE]; the agent
#     waits too and is healthy (scripts/compose-agent-test.sh). Then the
#     test-only provisioning (scripts/edge-bootstrap-test.sh) makes it ready.
# 22  nuntius-edge's boundary: which containers mount edge-replica,
#     edge-auth-http, edge-socketmaps and edge-status, where and how
#     (exactly nuntius-edge, the agent (it writes the replica and reads the
#     status), and edge Dovecot and Postfix read-only for
#     their one socket; no other container mounts any of them, and with
#     network_mode none and no shared namespace (test 10) a volume is the
#     only way in); nuntius-edge's runtime (uid, groups 2525 and 2526, no
#     network, read-only, no capability, 384 MiB without swap, 2 CPUs at
#     weight 256, pids 128, GOMAXPROCS, GOMEMLIMIT); inside nuntius-edge, edge Dovecot
#     and edge Postfix (as root, as postfix and as nobody), with each
#     container's own uid, groups, capabilities and mounts, which sockets
#     connect, their owners and modes, read-only consumer mounts, and edge
#     Dovecot's process table (pklnx/nuntius#49: group 2526 on the auth worker
#     only, no Compose group, edge-vmail and edge-auth-http read-only); each
#     identity of edge Dovecot's processes replayed (edge-probe -mode
#     identities: only the auth worker reaches the auth socket, the login
#     processes get no userdb answer); a wrong password through edge Dovecot
#     is refused by nuntius-edge (AUTHENTICATIONFAILED) and a valid one
#     verified there (the proxy then cannot start without the agent's
#     TLS material: NO [SERVERBUG] Account is temporarily unavailable.);
#     Postfix's user reads the maps; after a doveadm reload
#     edge Dovecot listens exactly as in test 8 and its identities are
#     replayed again (the reloaded master takes nuntius.conf's settings);
#     a replica past its store
#     deadline turns health red, a fresh one green again.
#
# The probe (tools/edge-probe -mode boundary) is bind-mounted read-only into
# nuntius-edge, edge-dovecot and edge-postfix only, by a test-only Compose
# file (COMPOSE_FILE); no other setting of the template changes.

source scripts/edge-bootstrap-test.sh

# edge_prepare builds the probe and adds the test-only Compose file.
edge_prepare() {
	trap 'rc=$?; edge_bootstrap_cleanup; exit "$rc"' EXIT
	edge_bootstrap_prepare "$PWD" "$project" || return 1
	jq -n --arg probe "$edge_tmp/edge-probe" '{services: ({} |
		.["nuntius-edge"] = {volumes: [{type: "bind", source: $probe, target: "/edge-probe", read_only: true}]} |
		.["edge-dovecot"] = .["nuntius-edge"] | .["edge-postfix"] = .["nuntius-edge"])}' >"$edge_tmp/probe.json"
	export COMPOSE_FILE="docker-compose.yml:$edge_tmp/probe.json"
}

# edge_health_exit: the exit status of nuntius-edge's own healthcheck command.
edge_health_exit() {
	local rc=0
	timeout 20 docker exec "$(container nuntius-edge)" /usr/local/bin/nuntius healthcheck --listen 127.0.0.1:8083 >/dev/null 2>&1 || rc=$?
	echo "$rc"
}

# edge_unprovisioned: test 12 and the provisioning, after `up -d` and
# before `up --wait`.
edge_unprovisioned() {
	local edge_addr out rcpt login rc
	echo "---- test 12: edge tempfail before provisioning"
	edge_status waiting 0 || fail "test 12: nuntius-edge does not report waiting"
	rc=$(edge_health_exit)
	[ "$rc" = 1 ] && pass "test 12: nuntius-edge waits; its healthcheck exits 1 (health is readiness)" ||
		fail "test 12: nuntius-edge's healthcheck exits $rc without a replica, want 1"
	edge_healthy "$(container edge-dovecot)" || fail "test 12: edge-dovecot did not become healthy"
	agent_unenrolled
	edge_addr=$(jq -r '.services["edge-dovecot"].networks["edge-private"].ipv4_address' <<<"$config")
	out=$(client edge-private smtp_talk "$edge_addr" 24 "LHLO probe.example.org" \
		"MAIL FROM:<sender@example.org>" "RCPT TO:<probe@example.org>" "QUIT") || true
	if rcpt=$(grep -m1 '^451 4\.3\.0' <<<"$out"); then
		pass "test 12: LMTP RCPT to edge-dovecot: $rcpt"
	else
		fail "test 12: LMTP RCPT to edge-dovecot did not get 451 4.3.0: $(tr '\n' ' ' <<<"$out" | cut -c1-300)"
	fi
	out=$(client edge-private imap_login "$edge_addr" 143 probe@example.org compose-test) || true
	if login=$(grep -m1 '^a NO \[UNAVAILABLE\]' <<<"$out"); then
		pass "test 12: IMAP LOGIN to edge-dovecot: $login"
	else
		fail "test 12: IMAP LOGIN to edge-dovecot did not get NO [UNAVAILABLE]: $(tr '\n' ' ' <<<"$out" | cut -c1-300)"
	fi
	edge_provision 1 && edge_status ready 1 && edge_healthy "$(container nuntius-edge)" ||
		fail "test 12: the test-only provisioning did not make nuntius-edge ready and healthy"
}

# edge_counter <name>: one status counter, read with the agent's access.
edge_counter() {
	echo | edge_agent -i -mode counters | jq -r --arg k "$1" '.[$k]'
}

edge_checks() {
	local v s c got want mounts before edge_addr out ok since failed_before=$failed
	echo "---- test 22: nuntius-edge's boundary"
	declare -A want_mounts=(
		[edge-replica]="agent:/var/lib/nuntius/edge-replica:true nuntius-edge:/var/lib/nuntius-edge:false"
		[edge-auth-http]="edge-dovecot:/run/nuntius-edge-auth:false nuntius-edge:/run/nuntius-edge-auth:true"
		[edge-socketmaps]="edge-postfix:/run/nuntius-edge-maps:false nuntius-edge:/run/nuntius-edge-maps:true"
		[edge-lmtp-temp]="edge-dovecot:/var/lib/nuntius-lmtp-temp:true"
		[edge-status]="agent:/run/nuntius-edge-status:false nuntius-edge:/run/nuntius-edge-status:true"
	)
	for v in edge-replica edge-auth-http edge-socketmaps edge-status edge-lmtp-temp; do
		mounts=""
		for s in "${expected_services[@]}" "${oneshot_services[@]}"; do
			c=$(container "$s")
			[ -n "$c" ] || continue
			mounts+=$(docker inspect "$c" | jq -r --arg v "${project}_$v" --arg s "$s" '.[0].Mounts[] | select(.Name == $v) | "\($s):\(.Destination):\(.RW)"')$'\n'
		done
		got=$(sort <<<"$mounts" | xargs)
		[ "$got" = "${want_mounts[$v]}" ] && pass "test 22: $v is mounted only as [$got]" ||
			fail "test 22: $v is mounted as [$got], want [${want_mounts[$v]}]"
	done
	# nuntius-edge mounts nothing else (never the store-client key in
	# edge-dovecot), apart from the test's probe.
	c=$(container nuntius-edge)
	got=$(docker inspect "$c" | jq -r '[.[0].Mounts[] | select(.Destination != "/edge-probe") | .Destination] | sort | join(" ")')
	want="/run/nuntius-edge-auth /run/nuntius-edge-maps /run/nuntius-edge-status /var/lib/nuntius-edge"
	[ "$got" = "$want" ] && pass "test 22: nuntius-edge mounts exactly [$got]" || fail "test 22: nuntius-edge mounts [$got], want [$want]"
	got=$(docker inspect "$c" | jq -c '.[0] | [.Config.User, (.HostConfig.GroupAdd | sort), .HostConfig.NetworkMode, (.NetworkSettings.Networks | keys),
		.HostConfig.ReadonlyRootfs, .HostConfig.CapDrop, .HostConfig.CapAdd, .HostConfig.SecurityOpt, .HostConfig.Memory, .HostConfig.MemorySwap,
		.HostConfig.NanoCpus, .HostConfig.CpuShares, .HostConfig.PidsLimit, ([.Config.Env[] | select(startswith("GOMAXPROCS=") or startswith("GOMEMLIMIT="))] | sort)]')
	want='["65532:65532",["2525","2526"],"none",["none"],true,["ALL"],null,["no-new-privileges:true"],402653184,402653184,2000000000,256,128,["GOMAXPROCS=2","GOMEMLIMIT=256MiB"]]'
	[ "$got" = "$want" ] && pass "test 22: nuntius-edge runtime $got" || fail "test 22: nuntius-edge runtime $got, want $want"
	# Edge Dovecot's master runs as root without a Compose group; only its
	# auth worker gets 2526 (pklnx/nuntius#49). Its volumes but the socket's are read-only.
	got=$(docker inspect "$(container edge-dovecot)" | jq -c --arg p "$project" '.[0] | [.HostConfig.GroupAdd,
		([.Mounts[] | select(.Name == "\($p)_edge-vmail" or .Name == "\($p)_edge-auth-http" or .Name == "\($p)_edge-dovecot") | "\(.Destination):\(.RW)"] | sort)]')
	want='[null,["/run/nuntius-edge-auth:false","/srv/vmail:false","/var/lib/nuntius/edge-dovecot:false"]]'
	[ "$got" = "$want" ] && pass "test 22: edge-dovecot has no Compose group and read-only edge-vmail, auth and agent mounts: $got" ||
		fail "test 22: edge-dovecot GroupAdd and mounts $got, want $want"
	# Through the real chain first, so edge Dovecot's auth workers exist for
	# the group check below.
	edge_addr=$(jq -r '.services["edge-dovecot"].networks["edge-private"].ipv4_address' <<<"$config")
	before=$(edge_counter auth_failed)
	out=$(client edge-private imap_login "$edge_addr" 143 one@example.test wrong-password) || true
	if grep -q '^a NO \[AUTHENTICATIONFAILED\]' <<<"$out" && [ "$(edge_counter auth_failed)" = $((before + 1)) ]; then
		pass "test 22: a wrong password through edge-dovecot is refused by nuntius-edge: $(grep -m1 '^a ' <<<"$out")"
	else
		fail "test 22: a wrong password through edge-dovecot: $(tr '\n' ' ' <<<"$out" | cut -c1-300) (auth_failed $before -> $(edge_counter auth_failed))"
	fi
	before=$(edge_counter auth_ok)
	out=$(client edge-private imap_login "$edge_addr" 143 one@example.test short) || true
	# Verified at the edge; the agent's store-client TLS material is
	# missing, so the proxy to the gate cannot be set up and Dovecot ends the
	# login with "NO [SERVERBUG] Account is temporarily unavailable." (its
	# answer for a proxy it cannot start; the same on main before
	# pklnx/nuntius#49, both architectures), never OK.
	if [ "$(edge_counter auth_ok)" = $((before + 1)) ] && grep -q '^a NO \[SERVERBUG\] Account is temporarily unavailable\.' <<<"$out"; then
		pass "test 22: a valid password through edge-dovecot is verified by nuntius-edge; without the agent's store TLS material the proxy cannot start: $(grep -m1 '^a ' <<<"$out")"
	else
		fail "test 22: a valid password through edge-dovecot: $(tr '\n' ' ' <<<"$out" | cut -c1-300) (auth_ok $before -> $(edge_counter auth_ok))"
	fi
	out=$(timeout 20 docker exec -u postfix "$(container edge-postfix)" postmap -q one@example.test socketmap:unix:/run/nuntius-edge-maps/maps.sock:mailboxes 2>&1) || true
	[ "$out" = 1 ] && pass "test 22: Postfix's user reads the maps (mailboxes one@example.test: $out)" || fail "test 22: postmap as postfix: [$out]"
	# Inside the real containers, each with its own credentials.
	for s in nuntius-edge edge-dovecot edge-postfix "edge-postfix -u postfix" "edge-postfix -u 65534:65534"; do
		read -r c want <<<"$s"
		case $want in
		"") want=$c ;;
		"-u postfix") want=edge-postfix ;;
		*) want=other ;;
		esac
		# shellcheck disable=SC2086 # the optional -u and its user
		if out=$(timeout 20 docker exec ${s#"$c"} "$(container "$c")" /edge-probe -mode boundary -service "$want" 2>&1); then
			pass "test 22: $s: $out"
		else
			fail "test 22: $s: $out"
		fi
	done
	[[ $out == *"maps=EACCES"* ]] || fail "test 22: nobody in edge-postfix was not refused the map socket by its group: $out"
	# Every identity edge Dovecot's processes run with, replayed by the probe
	# as root in the container (pklnx/nuntius#49, design 5).
	if out=$(timeout 60 docker exec "$(container edge-dovecot)" /edge-probe -mode identities -user one@example.test 2>&1); then
		pass "test 22: edge-dovecot identities: $out"
	else
		fail "test 22: edge-dovecot identities: $out"
	fi
	# A reload keeps the listeners on the environment address
	# (import_environment): after it, one login through the reloaded master,
	# then its log since the reload holds the reload and no error.
	c=$(container edge-dovecot)
	since=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
	if out=$(timeout 30 docker exec "$c" doveadm reload 2>&1); then
		out=$(client edge-private imap_login "$edge_addr" 143 one@example.test wrong-password) || true
		out=$(docker logs --since "$since" "$c" 2>&1)
		if [[ $out == *'SIGHUP received - reloading configuration'* && $out != *'Error:'* && $out != *'Fatal:'* ]]; then
			pass "test 22: edge-dovecot reloaded without an error"
		else
			fail "test 22: edge-dovecot's log after doveadm reload: $(tr '\n' ' ' <<<"$out" | cut -c1-400)"
		fi
		check_listeners "test 22 (after doveadm reload)" edge-dovecot
		# On a reload the master takes its settings from the config process,
		# which reads the agent's nuntius.conf: the identity audit again.
		if out=$(timeout 60 docker exec "$c" /edge-probe -mode identities -user one@example.test 2>&1); then
			pass "test 22: edge-dovecot identities after doveadm reload: $out"
		else
			fail "test 22: edge-dovecot identities after doveadm reload: $out"
		fi
	else
		fail "test 22: doveadm reload in edge-dovecot: $out"
	fi
	# Readiness: past the store deadline health is red, a fresh replica
	# makes it green again.
	ok=true
	edge_provision 2 -stale >/dev/null && edge_status expired 2 >/dev/null || ok=false
	[ "$(edge_health_exit)" = 1 ] || ok=false
	edge_provision 3 >/dev/null && edge_status ready 3 >/dev/null || ok=false
	[ "$(edge_health_exit)" = 0 ] || ok=false
	$ok && pass "test 22: a stale replica turns nuntius-edge's healthcheck red, a fresh one green" || fail "test 22: stale and fresh replica readiness"
	for s in nuntius-edge edge-dovecot edge-postfix; do
		got=$(docker inspect -f '{{.RestartCount}} {{.State.OOMKilled}} {{.State.Running}}' "$(container "$s")")
		[ "$got" = "0 false true" ] || fail "test 22: $s restarted, was OOM-killed or stopped: $got"
	done
	[ "$failed" = "$failed_before" ] && pass "test 22: nuntius-edge's sockets reach only their consumers"
	return 0
}
