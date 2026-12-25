# shellcheck shell=bash
# shellcheck disable=SC2154 # what two-stores-test.sh sets
# Sourced by two-stores-test.sh: one user with slow connections (pklnx/nuntius#146).
# slow's 20 IMAP connections store and read a mail at full speed; then they read
# nothing more and go on sending. Linux charges the memory of their sockets to edge
# Dovecot. As many connections as one user can have, 39 IMAP and 7 POP3
# (internal/edge/places.go), must fit into its mem_limit next to its own 175 MiB
# (architecture section 9). TestClientBuffersFit in internal/limits compares both
# numbers with the limits. And no connection may hold more than its two sockets can with
# the maxima of x-client-sockets, and 10 %: Linux finishes a segment, so a socket goes a
# few percent over. Without the maxima each holds about 5 MiB or more.
#
# The mailbox slow is new and used only here, for two reasons. When a mailbox or the
# address of its store changes, the agent ends the mailbox's sessions at once and again
# 65 s to about 2 minutes later (agent.md, "The kick pass"): for the mailboxes that saw
# the exchange of the addresses, the second time can fall into this part. And a user gets
# 20 IMAP logins in 30 s (internal/edge/places.go), so none may be from a step before.

echo "---- 29: one user with slow connections"
add slow 1GiB mail-one "--store" --store mail-one.store.nuntius.internal
in_force_now "both servers know the mailbox slow"
slow=$COMPOSE_PROJECT_NAME-slow connections=20 most=46 own=175
c=$(docker compose ps -q edge-dovecot)
cg=/sys/fs/cgroup$(awk -F : '$1 == "0" { print $3 }' "/proc/$(docker inspect -f '{{.State.Pid}}' "$c")/cgroup")
limit=$(docker inspect -f '{{.HostConfig.Memory}}' "$c")
# In KiB: 2 sockets, receive and send, 110 %. Without the two lines it is 0, which fails.
bound=$(awk '/^  net\.ipv4\.tcp_[rw]mem: / { sum += $NF } END { print int(2 * sum * 1.1 / 1024) }' docker-compose.yml)
docker run --rm -i --name "$slow" --pull never --network "${COMPOSE_PROJECT_NAME}_edge-private" --cap-drop ALL \
	--security-opt no-new-privileges:true --user 65534:65534 --read-only -v "$tmp/gate-probe:/gate-probe:ro" --entrypoint /gate-probe \
	"$helper_image" -mode slow -address "$edge:143" -user slow@example.test -count "$connections" <<<"$password" >"$tmp/slow.log" 2>&1 &
slow_ready() { grep -q '^READY' "$tmp/slow.log"; }
if until_ok 240 "$connections connections of slow@example.test are open and slow" slow_ready; then
	# The kernel brings memory.stat up to date only every few seconds, so the
	# highest of some readings.
	sock=0
	for _ in $(seq 10); do
		sleep 1
		got=$(${sudo:-} awk '$1 == "sock" { print $2 }' "$cg/memory.stat")
		[ "${got:-0}" -le "$sock" ] || sock=$got
	done
	each=$((sock / connections / 1024))
	all=$((most * sock / connections / 1048576 + own))
	echo "slow connections, $(uname -m): sockets of $connections $((sock / 1048576)) MiB, $each KiB each, at most $bound; memory.peak $(($(${sudo:-} cat "$cg/memory.peak") / 1048576)) MiB"
	if [ "$each" -ge 256 ]; then
		[ "$each" -le "$bound" ] && pass "a slow connection holds $each KiB, at most $bound" ||
			fail "a slow connection holds $each KiB in edge Dovecot, more than the $bound KiB of its socket buffers"
		[ "$all" -lt $((limit / 1048576)) ] && pass "$most slow connections of one user need $all of $((limit / 1048576)) MiB in edge Dovecot" ||
			fail "$most slow connections of one user need $all of $((limit / 1048576)) MiB in edge Dovecot"
	elif grep -Eq '(^| )cgroup\.memory=([a-z]+,)*nosocket(,| |$)' /proc/cmdline; then
		echo "NOTE 29: this kernel does not count socket memory (cgroup.memory=nosocket): slow connections say nothing about the limit"
	else
		fail "only $each KiB of socket memory for each slow connection: they are not slow, or the kernel does not count it"
	fi
else
	fail "$(tail -n 5 "$tmp/slow.log")"
	echo "sessions that the agent has ended since the start:"
	docker compose logs --no-log-prefix agent 2>&1 | grep ' msg="revocation: ' || true
fi
docker rm -f "$slow" >/dev/null 2>&1 || true
