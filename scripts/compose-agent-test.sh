#!/bin/bash
# Sourced by compose-test.sh: the agent in the template before it is enrolled
# (pklnx/nuntius#44), tests 12 and 24. Needs compose-test.sh's config, project,
# container, helper, helper_image, pass and fail, and the probe of
# compose-edge-test.sh. scripts/agent-enrol-test.sh enrols one (test 15b).
#
# 12  right after the first start: every volume the agent writes has the owner
#     and mode of the Nuntius image, also those that another image mounts too;
#     without a name the agent is healthy and waits, says once what is missing,
#     and has written nothing for the roles.
# 24  which service mounts which volume of the agent, where and how: the four
#     agent-* volumes nobody else; what it writes read-only everywhere else; the
#     status volumes read-only here; and nothing else, above all not the KEK,
#     the control gate's key, the mail or the database. Its runtime (uid,
#     groups 61143, 2528 and 11333, read-only, no capability, 96 MiB without swap, one
#     CPU, pids 64, GOMEMLIMIT, GOMAXPROCS). It and both Dovecots restart after
#     a crash. Edge Dovecot's limits and login_proxy_timeout, on which the
#     agent's bounds rest. It has not restarted.

# agent_unenrolled: test 12, before anything writes into the volumes.
agent_unenrolled() {
	local c v got want mounts=() names=() log
	c=$(container agent)
	want=$'agent-identity 65532:65532 700\nagent-journal 65532:65532 700\nagent-staging 65532:65532 700\nagent-token 65532:65532 700
edge-acme 65532:65532 700\nedge-dovecot 65532:61143 750\nedge-gate-pki 65532:65532 700\nedge-replica 65532:65532 700\nfilter-data 65532:11333 750\nfilter-gate-pki 65532:65532 700\npostfix-config 65532:65532 700
store-dovecot 65532:61143 750\nstore-gate-pki 65532:65532 700'
	for v in $(cut -d ' ' -f 1 <<<"$want"); do
		# nocopy: the helper's image must not give an empty volume its owner.
		mounts+=(--mount "type=volume,src=${project}_$v,dst=/v/$v,readonly,volume-nocopy")
		names+=("$v")
	done
	got=$(helper --network none --user 65532:65532 --entrypoint bash "${mounts[@]}" "$helper_image" \
		-c 'cd /v && stat -c "%n %u:%g %a" "$@"' _ "${names[@]}" 2>&1 || true)
	[ "$got" = "$want" ] && pass "test 12: the agent's ${#names[@]} volumes have the image's owners and modes" ||
		fail "test 12: owners and modes of the agent's volumes: [$(tr '\n' ';' <<<"$got")], want [$(tr '\n' ';' <<<"$want")]"
	edge_healthy "$c" || fail "test 12: the agent without a name did not become healthy"
	log=$(docker logs "$c" 2>&1)
	if [ "$(grep -c 'not enrolled: set NUNTIUS_SERVER_NAME' <<<"$log")" = 1 ] && [ "$(grep -c 'agent: not ready' <<<"$log")" = 1 ]; then
		pass "test 12: the agent waits and says why once: $(grep -m1 'not enrolled' <<<"$log")"
	else
		fail "test 12: the agent's log without a name: $(tr '\n' ' ' <<<"$log" | cut -c1-600)"
	fi
	got=$(helper --network none --user 65532:61143 --group-add 11333 --entrypoint bash "${mounts[@]}" "$helper_image" \
		-c 'cd /v && find edge-* filter-* store-* postfix-config agent-token -mindepth 1' 2>&1 || true)
	[ -z "$got" ] && pass "test 12: the waiting agent has written nothing for the roles" || fail "test 12: files before the enrolment: $(xargs <<<"$got")"
	edge_unjoined && pass "test 12: the test bootstrap accepts a server that is not enrolled" || fail "test 12: the test bootstrap refuses a server that is not enrolled"
}

agent_checks() {
	local v s c got want mounts all
	echo "---- test 24: the agent's boundary"
	declare -A want_mounts=(
		[agent-identity]="agent:/var/lib/nuntius/agent-identity:true"
		[agent-journal]="agent:/var/lib/nuntius/agent-journal:true"
		[agent-staging]="agent:/var/lib/nuntius/agent-staging:true"
		[agent-token]="agent:/var/lib/nuntius/agent-token:true"
		[edge-replica]="agent:/var/lib/nuntius/edge-replica:true nuntius-edge:/var/lib/nuntius-edge:false"
		[edge-status]="agent:/run/nuntius-edge-status:false nuntius-edge:/run/nuntius-edge-status:true"
		[edge-gate-pki]="agent:/var/lib/nuntius/edge-gate:true edge-gate:/var/lib/nuntius/gate:false"
		[edge-gate-status]="agent:/var/lib/nuntius/edge-gate-status:false edge-gate:/var/lib/nuntius/gate-status:true"
		[store-gate-pki]="agent:/var/lib/nuntius/store-gate:true store-gate:/var/lib/nuntius/gate:false"
		[store-gate-status]="agent:/var/lib/nuntius/store-gate-status:false store-gate:/var/lib/nuntius/gate-status:true"
		[filter-gate-pki]="agent:/var/lib/nuntius/filter-gate:true filter-gate:/var/lib/nuntius/gate:false"
		[filter-gate-status]="agent:/var/lib/nuntius/filter-gate-status:false filter-gate:/var/lib/nuntius/gate-status:true"
		[filter-data]="agent:/var/lib/nuntius/filter-data:true filter-rspamd:/var/lib/nuntius/filter-data:false"
		[edge-acme]="agent:/var/lib/nuntius/edge-acme:true edge-front:/var/lib/nuntius/edge-acme:false"
		[edge-acme-status]="agent:/run/nuntius-acme-status:false edge-front:/run/nuntius-acme-status:true"
		[filter-rspamd-status]="agent:/run/nuntius-rspamd-status:false filter-rspamd:/run/nuntius-status:true"
		[filter-clamd-status]="agent:/run/nuntius-clamd-status:false filter-clamd:/run/nuntius-status:true"
		[edge-queue]="agent:/run/nuntius-queue:false edge-postfix:/run/nuntius-queue:true"
		[edge-dovecot]="agent:/var/lib/nuntius/edge-dovecot:true edge-dovecot:/var/lib/nuntius/edge-dovecot:false"
		[store-dovecot]="agent:/var/lib/nuntius/store-dovecot:true store-dovecot:/var/lib/nuntius/store-dovecot:false"
		[postfix-config]="agent:/var/lib/nuntius/postfix:true edge-postfix:/var/lib/nuntius/postfix:false"
		[edge-dovecot-api]="agent:/run/nuntius/edge-dovecot-api:true edge-dovecot:/run/nuntius/dovecot-api:true"
		[store-dovecot-api]="agent:/run/nuntius/store-dovecot-api:true store-dovecot:/run/nuntius/dovecot-api:true"
	)
	all=$(for s in "${expected_services[@]}" "${oneshot_services[@]}"; do
		c=$(container "$s")
		[ -z "$c" ] || docker inspect "$c" | jq -r --arg p "${project}_" --arg s "$s" '.[0].Mounts[] | "\((.Name // .Source) | ltrimstr($p)) \($s):\(.Destination):\(.RW)"'
	done | sort)
	for v in "${!want_mounts[@]}"; do
		got=$(awk -v v="$v" '$1 == v { print $2 }' <<<"$all" | xargs)
		[ "$got" = "${want_mounts[$v]}" ] && pass "test 24: $v is mounted only as [$got]" ||
			fail "test 24: $v is mounted as [$got], want [${want_mounts[$v]}]"
	done
	got=$(awk '$2 ~ /^agent:/ { print $1 }' <<<"$all" | xargs)
	want=$(printf '%s\n' "${!want_mounts[@]}" | sort | xargs)
	[ "$got" = "$want" ] && pass "test 24: the agent mounts nothing else" || fail "test 24: the agent mounts [$got], want [$want]"
	c=$(container agent)
	got=$(docker inspect "$c" | jq -c '.[0] | [.Config.User, (.HostConfig.GroupAdd | sort), .HostConfig.ReadonlyRootfs, .HostConfig.CapAdd,
		.HostConfig.Memory, .HostConfig.MemorySwap, .HostConfig.NanoCpus, .HostConfig.PidsLimit, (.HostConfig.PortBindings | length),
		([.Config.Env[] | select(startswith("PATH=") or startswith("SSL_CERT_FILE=") | not)] | sort)]')
	# jq sorts the groups as text.
	want='["65532:65532",["11333","2528","61143"],true,null,100663296,100663296,1000000000,64,0,["GOMAXPROCS=1","GOMEMLIMIT=24MiB"]]'
	[ "$got" = "$want" ] && pass "test 24: the agent's runtime $got" || fail "test 24: the agent's runtime $got, want $want"
	for s in agent edge-dovecot store-dovecot; do
		got=$(docker inspect -f '{{.HostConfig.RestartPolicy.Name}}' "$(container "$s")")
		[ "$got" = unless-stopped ] && pass "test 24: $s restarts: $got" || fail "test 24: $s has the restart policy $got, want unless-stopped"
	done
	c=$(container edge-dovecot)
	got="$(docker inspect -f '{{.HostConfig.Memory}} {{.HostConfig.PidsLimit}}' "$c") $(docker exec "$c" doveconf -h login_proxy_timeout 2>/dev/null || true)"
	[ "$got" = "402653184 200 30 secs" ] && pass "test 24: edge-dovecot has 384 MiB, 200 pids, login_proxy_timeout 30 secs" ||
		fail "test 24: edge-dovecot's memory, pids and login_proxy_timeout are [$got], want [402653184 200 30 secs]"
	got=$(docker inspect -f '{{.RestartCount}} {{.State.OOMKilled}} {{.State.Running}}' "$(container agent)")
	[ "$got" = "0 false true" ] && pass "test 24: the agent never restarted" || fail "test 24: the agent restarted, was OOM-killed or stopped: $got"
	return 0
}
