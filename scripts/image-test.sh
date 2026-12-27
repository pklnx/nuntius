#!/bin/bash
# Tests one own image after its build (#5 plan, tests 3 and 16; the CI
# docker-build job runs it on every row, `make image-test IMAGE=<name>`
# locally):
#
# - smoke: the image's own check command, and its package list
#   (/usr/share/nuntius/packages.txt) printed;
# - user and capabilities as the plan sets them (Compose sets the same in
#   part 3): Nuntius as 65532, Unbound as 10053, olefy as 10055, SOGo as
#   10060, all with no capabilities; Postfix's root master with exactly
#   CHOWN, DAC_OVERRIDE, FOWNER, SETUID and SETGID; no-new-privileges
#   everywhere;
# - olefy: a scan over olefy's protocol, answered by olevba, and the errors of
#   nuntius-olevba (time limit, answer too long);
# - SOGo: sogod starts without a database or configuration and answers
#   GET /SOGo/, logging that nobody can log in;
# - healthcheck: green, then red with every process of the container
#   stopped (SIGSTOP from the host); for Postfix also red with Debian's
#   chroot = y, where `postfix status` still says running; for Nuntius the
#   probe is red with nothing listening (green needs Postgres: part 3);
# - reload watcher (Postfix, Unbound; #45 names the cases T1 to T12):
#   - with the real service: a generation written before the start is the
#     applied one, and an equal value is ignored while a lower and a higher
#     one reload, the higher one written and renamed by another container
#     after `healthy` (T3); no service process holds the event pipe (T12);
#     killing inotifywait stops the container with status 1;
#   - a symlink (T4) and a FIFO (T5) in place of `generation`, and content
#     that is not a decimal generation (T6, for Unbound also a file it
#     cannot read), are refused and logged without their content, and a
#     valid write after them reloads;
#   - with a fake service (Postfix row, test code in a test volume): a
#     generation written between the config read and readiness reloads
#     once the service is ready (T1), the ready gate holds only until its
#     first success (T8), a failed reload is retried (T2), an end of the
#     event stream during a pending retry stops the container with
#     status 1 (T10), and a stop during the set-up exits 0 before the
#     service starts (T11);
#   - with the real Postfix: a generation written before the master runs
#     reloads once the master handles SIGHUP (T1b), and a config broken
#     from the start (chroot = y for smtpd, the probe red) can still be
#     reloaded (T9);
#   - a watch that cannot be set up exits 1 (Unbound row, T7);
# - LICENSE and NOTICE in /usr/share/doc/nuntius/ (#16): directory and
#   files root-owned with exact modes, equal to the repository's, readable by
#   the image's own user (check_notices; every image);
# - docker stop ends the service cleanly (status 0);
# - Dovecot (pklnx/nuntius#49): no setuid or setgid file in the image; the
#   store's /run/dovecot needs no "Fixing permissions"; edge Dovecot's start
#   check (nuntius-dovecot-start edge) starts the template's runtime with
#   both historical edge-vmail shapes and with or without the agent
#   directory, and refuses every wrong item of its design 4 with its one
#   line (edge_matrix); the store's start refuses a wrong uid and listen
#   address, and every start has a new start token (store_matrix); the folder
#   Junk and its script, also broken (junk_matrix, pklnx/nuntius#162).
#
# Every wait reads a signal (docker events, a log line, docker wait), bounded
# by a timeout. No network: the containers run with --network none.
#
# Usage: scripts/image-test.sh <nuntius,postfix,unbound,olefy,sogo,dovecot> <image reference>
# Needs root or sudo for kill on the container's host processes and to read
# their file descriptors. For local runs, IMAGE_TEST_CASES (space
# separated: base t1 t1b t2 t3 t4 t5 t6 t7 t9 t10 t11) limits the cases of
# the Postfix and Unbound rows; unset, every case runs (CI).
set -euo pipefail

if [ $# -ne 2 ]; then
	echo "usage: $0 <nuntius,postfix,unbound,olefy,sogo,dovecot> <image reference>" >&2
	exit 2
fi
name=$1 ref=$2
repo_root=$(cd "$(dirname "$0")/.." && pwd)
prefix=nuntius-image-test-$$
sudo=
[ "$(id -u)" = 0 ] || sudo=sudo

created=()
volumes=()
cleanup() {
	local c v
	for c in "${created[@]}"; do
		docker rm -f "$c" >/dev/null 2>&1 || true
	done
	for v in "${volumes[@]}"; do
		docker volume rm -f "$v" >/dev/null 2>&1 || true
	done
}
trap cleanup EXIT

# want <case>: whether the case runs (IMAGE_TEST_CASES, header).
want() {
	[ -z "${IMAGE_TEST_CASES:-}" ] || [[ " $IMAGE_TEST_CASES " == *" $1 "* ]]
}

pass() { echo "ok   $*"; }
fail() {
	echo "FAIL $*" >&2
	exit 1
}

# Health flags: probe every second after a 1 s start period (the image's
# 60 s interval would make the red case slow). Timeout and retries stay as
# in the image (5 s, 2).
health_flags=(--health-interval 1s --health-start-period 1s --health-start-interval 1s)

# mark: the events a later wait_health reads start now (nanoseconds), so a
# state reached before, such as an unhealthy probe during start-up, cannot
# satisfy it.
mark() {
	t0=$(date +%s.%N)
}

# start <container> [docker run options] -- [command]: runs a detached
# container and records it for cleanup. Sets t0 for wait_health; a later
# wait that must see a new state calls mark first.
start() {
	local c=$1
	shift
	created+=("$c")
	mark
	docker run -d --name "$c" --network none --security-opt no-new-privileges:true "$@" >/dev/null
}

# read_until <limit s> <want> <stop> -- <command...>: runs the command
# (bounded by the limit) and reads its output line by line. Returns 0 at
# the first line that contains <want>, 3 at the first that contains <stop>
# (empty: none), 1 when the output ends first. The command is stopped in
# every case, so nothing waits for a further line.
read_until() {
	local limit=$1 want=$2 stop=$3 line pid rc=1
	shift 4
	coproc STREAM { exec timeout "$limit" "$@" 2>&1; }
	pid=$STREAM_PID
	while IFS= read -r -u "${STREAM[0]}" line; do
		if [[ $line == *"$want"* ]]; then
			rc=0
			break
		fi
		if [ -n "$stop" ] && [[ $line == *"$stop"* ]]; then
			rc=3
			break
		fi
	done
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	return "$rc"
}

# wait_health <container> <healthy|unhealthy> <limit s>: reads Docker's
# health events since the container started; fails if the container dies
# first or the limit passes.
wait_health() {
	local c=$1 want=$2 limit=$3 rc=0
	read_until "$limit" "health_status: $want" die -- docker events --since "$t0" \
		--filter "container=$c" --filter event=health_status --filter event=die \
		--format '{{.Action}}' || rc=$?
	[ "$rc" = 0 ] && return 0
	docker logs "$c" 2>&1 | tail -20 >&2
	docker inspect -f '{{json .State.Health}}' "$c" >&2 || true
	if [ "$rc" = 3 ]; then
		fail "$c died while waiting for $want"
	fi
	fail "$c not $want within $limit s"
}

# wait_log <container> <fixed string> <limit s>: follows the container's log
# until a line contains the string.
wait_log() {
	local c=$1 want=$2 limit=$3
	if ! read_until "$limit" "$want" "" -- docker logs -f "$c"; then
		docker logs "$c" 2>&1 | tail -20 >&2
		fail "$c: no log line '$want' within $limit s"
	fi
}

# wait_log_n <container> <fixed string> <n> <limit s>: follows the
# container's log until the n-th line that contains the string.
wait_log_n() {
	local c=$1 want=$2 n=$3 limit=$4 line pid k=0
	coproc STREAM { exec timeout "$limit" docker logs -f "$c" 2>&1; }
	pid=$STREAM_PID
	while IFS= read -r -u "${STREAM[0]}" line; do
		if [[ $line == *"$want"* ]]; then
			k=$((k + 1))
			[ "$k" -lt "$n" ] || break
		fi
	done
	kill "$pid" 2>/dev/null || true
	wait "$pid" 2>/dev/null || true
	if [ "$k" -lt "$n" ]; then
		docker logs "$c" 2>&1 | tail -20 >&2
		fail "$c: $k of $n log lines '$want' within $limit s"
	fi
}

# logs_of <container>: the whole log. Read in full first: `| grep -q`
# would end the pipe early, and pipefail would count docker's SIGPIPE as a
# miss.
logs_of() {
	docker logs "$1" 2>&1
}

# log_count <container> <fixed string>: the number of log lines with it.
log_count() {
	local logs
	logs=$(logs_of "$1")
	grep -cF -- "$2" <<<"$logs" || true
}

# log_lacks <container> <fixed string> <what>: fails if a line has it.
log_lacks() {
	local logs
	logs=$(logs_of "$1")
	if [[ $logs == *"$2"* ]]; then
		printf '%s\n' "$logs" | tail -20 >&2
		fail "$1: $3"
	fi
}

# signal_all <container> <signal>: sends a signal to every process of the
# container from the host, one pid at a time and only to the pids docker top
# listed. A listed process can exit before its kill (a health probe's sh or
# nc, a login process): that "No such process" is skipped, any other error
# fails, and so does a call that signalled no process at all.
signal_all() {
	local pids pid err sent=0
	pids=$(docker top "$1" -eo pid | awk 'NR > 1 { print $1 }')
	for pid in $pids; do
		if err=$(LC_ALL=C $sudo kill "-$2" "$pid" 2>&1); then
			sent=$((sent + 1))
			continue
		fi
		[[ $err == *'No such process'* ]] || fail "$1: kill -$2 $pid: $err"
	done
	[ "$sent" -gt 0 ] || fail "$1: kill -$2 reached none of the pids docker top listed (${pids//$'\n'/ })"
}

# healthy_now <container> <when>: fails unless Docker's health status is
# healthy right now, so a wait for unhealthy after it can only be satisfied
# by a transition that the following step causes (review B 2).
healthy_now() {
	local status
	status=$(docker inspect -f '{{.State.Health.Status}}' "$1")
	[ "$status" = healthy ] && return 0
	docker logs "$1" 2>&1 | tail -20 >&2
	docker inspect -f '{{json .State.Health}}' "$1" >&2 || true
	fail "$1 is $status, not healthy, $2"
}

# last_probe <container>: the output of the last health probe.
last_probe() {
	docker inspect -f '{{json .State.Health.Log}}' "$1" | jq -r 'last | "exit \(.ExitCode): \(.Output | rtrimstr("\n"))"'
}

check_config() {
	local want_user=$1
	local user
	user=$(docker image inspect -f '{{.Config.User}}' "$ref")
	[ "$user" = "$want_user" ] || fail "image user is '$user', want '$want_user'"
	local hc
	hc=$(docker image inspect -f '{{if .Config.Healthcheck}}{{.Config.Healthcheck.Test}}{{end}}' "$ref")
	[ -n "$hc" ] || fail "image has no HEALTHCHECK"
	pass "image user '$want_user' and a HEALTHCHECK: $hc"
}

# proc_status <container> <field>: CapEff or NoNewPrivs of the container's
# PID 1 (tini; the service inherits both), read from the host.
proc_status() {
	local pid
	pid=$(docker inspect -f '{{.State.Pid}}' "$1")
	$sudo awk -v k="$2:" '$1 == k { print $2 }' "/proc/$pid/status"
}

# health_cycle <container> <CapEff of PID 1> <run options...>: green, with
# no-new-privileges and exactly the expected effective capabilities; then
# red after SIGSTOP of every process; then the container is removed.
health_cycle() {
	local c=$1 want_cap=$2 nnp cap
	shift 2
	start "$c" "${health_flags[@]}" "$@" "$ref"
	wait_health "$c" healthy 60
	pass "$name healthy: $(last_probe "$c" | tail -1)"
	nnp=$(proc_status "$c" NoNewPrivs)
	cap=$(proc_status "$c" CapEff)
	[ "$nnp" = 1 ] || fail "$c: NoNewPrivs is '$nnp', want 1"
	[ "$cap" = "$want_cap" ] || fail "$c: CapEff of PID 1 is $cap, want $want_cap"
	pass "$name: NoNewPrivs 1, CapEff of PID 1 $cap"
	# Only an unhealthy event after the stop counts (review B 2).
	healthy_now "$c" "before the stop"
	mark
	signal_all "$c" STOP
	wait_health "$c" unhealthy 60
	pass "$name unhealthy with its processes stopped: $(last_probe "$c" | tail -1)"
	signal_all "$c" CONT
	docker rm -f "$c" >/dev/null
}

# new_volume <name>: an empty volume, removed at exit.
new_volume() {
	docker volume rm -f "$1" >/dev/null 2>&1 || true
	docker volume create "$1" >/dev/null
	volumes+=("$1")
}

# agent <docker run options...> -- <sh script> [args...]: a write of the
# agent, from another container (as in 0.2.0): root, no network.
agent() {
	local opts=()
	while [ "$1" != -- ]; do
		opts+=("$1")
		shift
	done
	shift
	docker run --rm --name "$prefix-agent" --network none --user 0 --entrypoint sh "${opts[@]}" "$ref" -c "$@"
}

# write_gen <volume> <printf format>: the agent's write-and-rename of
# `generation` (contract rule 2).
write_gen() {
	agent -v "$1:/g" -- 'printf "$1" >/g/.generation.tmp && mv /g/.generation.tmp /g/generation' sh "$2"
}

# watcher_dies <container> <when>: inotifywait killed from the host stops
# the container with status 1 and the watcher's line.
watcher_dies() {
	local c=$1 when=$2 pid rc
	pid=$(docker top "$c" -eo pid,comm | awk '$2 == "inotifywait" { print $1 }')
	[ -n "$pid" ] || fail "$c runs no inotifywait"
	$sudo kill -TERM "$pid"
	if ! rc=$(timeout 30 docker wait "$c"); then
		# Preserve the failed shutdown phase before EXIT cleanup removes it.
		timeout 5 docker inspect --format '{{json .State}}' "$c" >&2 || true
		timeout 5 docker top "$c" -eo pid,ppid,stat,comm >&2 || true
		timeout 5 docker logs --tail 100 "$c" >&2 || true
		fail "$c still runs 30 s after inotifywait was killed $when"
	fi
	[ "$rc" = 1 ] || fail "$c exited with $rc after inotifywait was killed $when, want 1"
	if [[ $(logs_of "$c") != *"the reload watcher stopped"* ]]; then
		logs_of "$c" | tail -20 >&2
		fail "$c: no 'reload watcher stopped' line"
	fi
	pass "$name: killing inotifywait $when stops the container with status 1"
}

# no_event_pipe <container>: no process of the service holds the pipe
# that inotifywait writes the events to (T12). The service is the child of
# the watcher's main shell that is neither the delivery subshell nor
# inotifywait, with all its descendants.
no_event_pipe() {
	local c=$1 top init main svc ipid pipe pids p links
	top=$(docker top "$c" -eo pid,ppid,comm)
	init=$(docker inspect -f '{{.State.Pid}}' "$c")
	ipid=$(awk '$3 == "inotifywait" { print $1 }' <<<"$top")
	[ -n "$ipid" ] || fail "$c runs no inotifywait"
	pipe=$($sudo readlink "/proc/$ipid/fd/1")
	[[ $pipe == pipe:* ]] || fail "$c: inotifywait writes to '$pipe', not a pipe"
	main=$(awk -v p="$init" '$2 == p { print $1 }' <<<"$top")
	svc=$(awk -v p="$main" '$2 == p && $3 != "inotifywait" && $3 != "nuntius-watch-r" { print $1 }' <<<"$top")
	[ -n "$svc" ] || fail "$c: no service process under the watcher"
	pids=$(awk -v root="$svc" 'NR > 1 { pp[$1] = $2 }
		END {
			s[root] = 1
			do {
				n = 0
				for (p in pp)
					if (!(p in s) && (pp[p] in s)) { s[p] = 1; n++ }
			} while (n)
			for (p in s) print p
		}' <<<"$top")
	for p in $pids; do
		# A short-lived process (smtpd) may be gone by now.
		links=$($sudo sh -c 'cd "/proc/$1/fd" && for f in *; do readlink "$f"; done' sh "$p" 2>/dev/null) || continue
		if grep -qxF -- "$pipe" <<<"$links"; then
			fail "$c: service process $p ($(awk -v p="$p" '$1 == p { print $3 }' <<<"$top")) holds the event pipe $pipe"
		fi
	done
	pass "$name: no service process holds the event pipe $pipe ($(wc -w <<<"$pids") checked: $(awk -v l=" $(tr '\n' ' ' <<<"$pids") " 'index(l, " " $1 " ") { printf "%s%s", s, $3; s = ", " }' <<<"$top")) (T12)"
}

# watcher_test <container> <service reload line> <run options...>: the real
# service: T3, T12 and a dead watch.
watcher_test() {
	local c=$1 reload_line=$2 n
	shift 2
	new_volume "$prefix-gen"
	write_gen "$prefix-gen" '5\n'
	start "$c" "${health_flags[@]}" -v "$prefix-gen:/run/nuntius/generation:ro" "$@" "$ref"
	wait_log "$c" "(generation at start: 5)" 30
	# A reload needs a running service: write once the service answers.
	wait_health "$c" healthy 60
	no_event_pipe "$c"
	write_gen "$prefix-gen" '5\n'
	wait_log "$c" "nuntius-entrypoint: generation 5 ignored: already applied" 30
	write_gen "$prefix-gen" '4\n'
	wait_log "$c" "nuntius-entrypoint: generation 4, reloading" 30
	wait_log "$c" "$reload_line" 30
	wait_log "$c" "nuntius-entrypoint: reload of generation 4 done" 30
	write_gen "$prefix-gen" '6\n'
	wait_log "$c" "nuntius-entrypoint: reload of generation 6 done" 30
	n=$(log_count "$c" ", reloading")
	[ "$n" = 2 ] || fail "$c: $n reloads, want 2 (4 and 6)"
	pass "$name: generation 5 at the start is applied, writing 5 again is ignored, 4 and 6 written and renamed by another container reload ('$reload_line') (T3)"
	watcher_dies "$c" "after a reload"
	docker rm -f "$c" >/dev/null
}

# safety_start <container> <run options...>: the real service with an
# empty generation volume, healthy.
safety_start() {
	local c=$1
	shift
	new_volume "$prefix-gen"
	start "$c" "${health_flags[@]}" -v "$prefix-gen:/run/nuntius/generation:ro" "$@" "$ref"
	wait_health "$c" healthy 60
}

# symlink_test <container> <run options...>: T4. The target holds a value
# that would pass the format check; the log must never show it.
symlink_test() {
	local c=$1
	shift
	safety_start "$c" "$@"
	docker exec -u 0 "$c" sh -c 'echo 424242 >/run/nuntius-test-secret'
	agent -v "$prefix-gen:/g" -- 'ln -s /run/nuntius-test-secret /g/.generation.tmp && mv -T /g/.generation.tmp /g/generation'
	wait_log "$c" "nuntius-entrypoint: generation file refused: symbolic link" 30
	write_gen "$prefix-gen" '8\n'
	wait_log "$c" "nuntius-entrypoint: reload of generation 8 done" 30
	log_lacks "$c" 424242 "the log shows the symlink target's content"
	pass "$name: a symlink in place of generation is refused without its target's content, a later write reloads (T4)"
	docker rm -f "$c" >/dev/null
}

# fifo_test <container> <run options...>: T5.
fifo_test() {
	local c=$1
	shift
	safety_start "$c" "$@"
	agent -v "$prefix-gen:/g" -- 'mkfifo /g/.generation.tmp && mv /g/.generation.tmp /g/generation'
	wait_log "$c" "nuntius-entrypoint: generation file refused: fifo" 30
	write_gen "$prefix-gen" '9\n'
	wait_log "$c" "nuntius-entrypoint: reload of generation 9 done" 30
	pass "$name: a FIFO in place of generation is refused and does not hang the watcher, a later write reloads (T5)"
	docker rm -f "$c" >/dev/null
}

# content_test <container> <unreadable case: 0|1> <run options...>: T6.
# Each file is handled before the next is written (the n-th refusal), so
# none collapses into another.
content_test() {
	local c=$1 unreadable=$2 bad k=0 n
	shift 2
	safety_start "$c" "$@"
	for bad in '07\n' '12a\n' '12345678901234567890\n' '' '5\n\n' '5\n\n\n' '1\0002\n'; do
		write_gen "$prefix-gen" "$bad"
		k=$((k + 1))
		wait_log_n "$c" "nuntius-entrypoint: generation file refused: not a decimal generation (" "$k" 30
	done
	if [ "$unreadable" = 1 ]; then
		# A valid value the service user (not root) cannot read (N4).
		agent -v "$prefix-gen:/g" -- 'umask 077 && echo 11 >/g/.generation.tmp && mv /g/.generation.tmp /g/generation'
		wait_log "$c" "nuntius-entrypoint: generation file refused: unreadable" 30
	fi
	write_gen "$prefix-gen" '10\n'
	wait_log "$c" "nuntius-entrypoint: reload of generation 10 done" 30
	n=$(log_count "$c" ", reloading")
	[ "$n" = 1 ] || fail "$c: $n reloads, want 1 (10)"
	pass "$name: $k files that are not a decimal generation$([ "$unreadable" = 0 ] || echo ' and an unreadable one') are refused without a reload, a later write reloads (T6)"
	docker rm -f "$c" >/dev/null
}

# The fake service of T1, T2, T8, T10 and T11: test code only, in the test
# volume /t; nothing is added to the image. It loads /cfg/value at its
# start and on SIGHUP. It blocks on the FIFO /tmp/gate until the test
# writes into it; only then does it handle SIGHUP and create /tmp/up (read
# by its reload command) and /tmp/ready (for the ready command). With
# FAKE_AGENT=1 it acts as the agent during its start-up (T1): after it
# loaded its config, it writes "new" and then generation 2.
fake_service='#!/bin/bash
set -u
load() { echo "fake-service: loaded $(cat /cfg/value)" >&2; }
mkfifo /tmp/gate
echo "$$" >/tmp/service.pid
load
if [ "${FAKE_AGENT:-}" = 1 ]; then
	echo new >/cfg/.value.tmp && mv /cfg/.value.tmp /cfg/value
	echo 2 >/gen-rw/.generation.tmp && mv /gen-rw/.generation.tmp /gen-rw/generation
fi
read -r _ </tmp/gate
trap load HUP
touch /tmp/up /tmp/ready
echo "fake-service: up" >&2
while :; do
	sleep infinity &
	wait "$!"
	kill "$!" 2>/dev/null
done'
# Its reload command: SIGHUP to the fake service once it is up. Before
# that it fails with FAKE_RELOAD=fail (T2, T10); else it "succeeds"
# without applying anything (T1), as Postfix would for a HUP before its
# master handles SIGHUP.
fake_reload='#!/bin/bash
if [ ! -e /tmp/up ]; then
	if [ "${FAKE_RELOAD:-}" = fail ]; then
		echo "fake-reload: the service is not up" >&2
		exit 1
	fi
	echo "fake-reload: the service is not up, the signal is lost" >&2
	exit 0
fi
kill -HUP "$(cat /tmp/service.pid)"'
# T11: a stand-in for inotifywait (PATH=/t:...) that holds the watcher in
# its set-up.
fake_inotifywait='#!/bin/sh
echo held >&2
mkfifo /tmp/hold
read -r _ </tmp/hold
exec /usr/bin/inotifywait "$@"'

# fake_volume: the test volume /t with the three files above.
fake_volume() {
	new_volume "$prefix-t"
	printf '%s\n' "$fake_service" | agent -i -v "$prefix-t:/t" -- 'cat >/t/service && chmod 0755 /t/service'
	printf '%s\n' "$fake_reload" | agent -i -v "$prefix-t:/t" -- 'cat >/t/reload && chmod 0755 /t/reload'
	printf '%s\n' "$fake_inotifywait" | agent -i -v "$prefix-t:/t" -- 'cat >/t/inotifywait && chmod 0755 /t/inotifywait'
}

# fake_start <container> [docker run options]: the fake service under the
# watcher. The config volume /cfg holds "old" and the generation volume 1;
# the service can write both (/cfg, /gen-rw) to act as the agent.
fake_start() {
	local c=$1
	shift
	new_volume "$prefix-cfg"
	new_volume "$prefix-gen"
	agent -v "$prefix-cfg:/cfg" -- 'echo old >/cfg/value'
	write_gen "$prefix-gen" '1\n'
	start "$c" --cap-drop ALL -v "$prefix-t:/t:ro" -v "$prefix-cfg:/cfg" \
		-v "$prefix-gen:/run/nuntius/generation:ro" -v "$prefix-gen:/gen-rw" \
		-e NUNTIUS_RELOAD_COMMAND=/t/reload "$@" "$ref" /t/service
}

# agent_state <value> <generation>: the agent's write of a new state to the
# fake service: the config first, then generation (contract rule 2).
agent_state() {
	agent -v "$prefix-cfg:/cfg" -v "$prefix-gen:/g" -- \
		'echo "$1" >/cfg/.value.tmp && mv /cfg/.value.tmp /cfg/value && echo "$2" >/g/.generation.tmp && mv /g/.generation.tmp /g/generation' \
		sh "$1" "$2"
}

# open_gate <container>: lets the gated service go on.
open_gate() {
	docker exec "$1" sh -c 'echo go >/tmp/gate'
}

# startup_race_test: T1, then T8 in the same container.
startup_race_test() {
	local c=$prefix-race
	fake_start "$c" -e FAKE_AGENT=1 -e "NUNTIUS_READY_COMMAND=test -e /tmp/ready"
	wait_log "$c" "fake-service: loaded old" 30
	wait_log "$c" "nuntius-entrypoint: generation 2: service not ready" 30
	open_gate "$c"
	# The retry delay may have grown to 16 s by then.
	wait_log "$c" "fake-service: loaded new" 60
	wait_log "$c" "nuntius-entrypoint: reload of generation 2 done" 60
	pass "$name: generation 2 written between the config read and readiness is reloaded once the service is ready (T1)"
	# T8: once ready, a red ready command no longer holds a reload.
	docker exec "$c" rm /tmp/ready
	agent_state newer 3
	wait_log "$c" "nuntius-entrypoint: reload of generation 3 done" 30
	wait_log "$c" "fake-service: loaded newer" 30
	pass "$name: after the first success the ready command no longer gates a reload (T8)"
	docker rm -f "$c" >/dev/null
}

# retry_test: T2.
retry_test() {
	local c=$prefix-retry
	fake_start "$c" -e FAKE_RELOAD=fail -e NUNTIUS_READY_COMMAND=
	wait_log "$c" "fake-service: loaded old" 30
	agent_state new 3
	wait_log "$c" "nuntius-entrypoint: reload of generation 3 failed (exit 1), retry" 30
	open_gate "$c"
	wait_log "$c" "fake-service: loaded new" 60
	wait_log "$c" "nuntius-entrypoint: reload of generation 3 done" 60
	pass "$name: a failed reload is retried until the service has the new config (T2)"
	docker rm -f "$c" >/dev/null
}

# retry_eof_test: T10, the end of the event stream during a pending retry.
retry_eof_test() {
	local c=$prefix-retry-eof
	fake_start "$c" -e FAKE_RELOAD=fail -e NUNTIUS_READY_COMMAND=
	wait_log "$c" "fake-service: loaded old" 30
	agent_state new 3
	wait_log "$c" "nuntius-entrypoint: reload of generation 3 failed (exit 1), retry" 30
	watcher_dies "$c" "during a pending retry (T10)"
	docker rm -f "$c" >/dev/null
}

# setup_stop_test: T11, docker stop while the watcher waits for its watch.
setup_stop_test() {
	local c=$prefix-setup-stop path rc
	path=$(docker image inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$ref" | awk '/^PATH=/ { print substr($0, 6) }')
	[ -n "$path" ] || fail "the image sets no PATH"
	fake_start "$c" -e "PATH=/t:$path"
	wait_log "$c" "nuntius-entrypoint: inotifywait: held" 30
	docker stop -t 20 "$c" >/dev/null
	rc=$(docker inspect -f '{{.State.ExitCode}}' "$c")
	[ "$rc" = 0 ] || fail "$c exited with $rc after docker stop during the set-up, want 0"
	log_lacks "$c" "fake-service:" "the service started before the watch was established"
	log_lacks "$c" "unbound variable" "the watcher failed on an unset variable"
	pass "$name: docker stop during the watcher's set-up exits 0 before the service starts (T11)"
	docker rm -f "$c" >/dev/null
}

# postfix_gate_test: T1b, the real Postfix started only after a generation
# arrived; the reload waits until the master handles SIGHUP.
postfix_gate_test() {
	local c=$prefix-gate pf
	new_volume "$prefix-gen"
	start "$c" "${postfix_caps[@]}" -v "$prefix-gen:/run/nuntius/generation:ro" "$ref" \
		sh -c 'mkfifo /tmp/gate && echo "gated-service: waiting" >&2 && read -r _ </tmp/gate && exec postfix start-fg'
	wait_log "$c" "gated-service: waiting" 30
	write_gen "$prefix-gen" '2\n'
	wait_log "$c" "nuntius-entrypoint: generation 2: service not ready" 30
	open_gate "$c"
	wait_log "$c" "refreshing the Postfix mail system" 60
	wait_log "$c" "nuntius-entrypoint: reload of generation 2 done" 60
	pf=$(docker exec "$c" cat /var/spool/postfix/pid/master.pid)
	pass "$name: generation 2 written before the master ran is reloaded once $(docker exec "$c" /usr/local/bin/nuntius-reload-ready) (master.pid: '${pf//[[:space:]]/}' right-aligned in ${#pf} characters) (T1b)"
	docker rm -f "$c" >/dev/null
}

# broken_start_test: T9, a config broken from the start can still be
# reloaded: chroot = y for smtpd only, so every smtpd dies and the probe
# stays red while the master runs. (With chroot = y for every service, as
# in the probe's counter-check, postlogd dies as well, and `postfix
# reload` blocks in postlog before it sends the HUP, with or without the
# watcher.)
broken_start_test() {
	local c=$prefix-broken
	new_volume "$prefix-gen"
	start "$c" "${health_flags[@]}" "${postfix_caps[@]}" -v "$prefix-gen:/run/nuntius/generation:ro" --entrypoint sh "$ref" \
		-c "postconf -F 'smtp/inet/chroot = y' && exec /usr/bin/tini -- /usr/local/bin/nuntius-watch-reload postfix start-fg"
	wait_health "$c" unhealthy 60
	write_gen "$prefix-gen" '2\n'
	wait_log "$c" "refreshing the Postfix mail system" 60
	wait_log "$c" "nuntius-entrypoint: reload of generation 2 done" 60
	pass "$name: with chroot = y for smtpd from the start ($(last_probe "$c")) generation 2 is still reloaded (T9)"
	docker rm -f "$c" >/dev/null
}

# watch_fails_test <run options...>: T7, the service user cannot watch the
# directory (a root-owned tmpfs with mode 0700).
watch_fails_test() {
	local c=$prefix-nowatch rc logs
	start "$c" --tmpfs /run/nuntius/generation:mode=0700 "$@" "$ref"
	rc=$(timeout 30 docker wait "$c") || fail "$c still runs 30 s after a watch that cannot be set up"
	[ "$rc" = 1 ] || fail "$c exited with $rc when it could not watch, want 1"
	logs=$(logs_of "$c")
	if [[ $logs != *"nuntius-entrypoint: could not watch /run/nuntius/generation"* ]]; then
		printf '%s\n' "$logs" | tail -20 >&2
		fail "$c: no 'could not watch' line"
	fi
	pass "$name: a directory it cannot watch exits 1 ($(awk '/inotifywait:/ && !/Setting up watches/ { print; exit }' <<<"$logs")) (T7)"
	docker rm -f "$c" >/dev/null
}

# stop_test <container> <run options...>: docker stop gives status 0.
stop_test() {
	local c=$1
	shift
	start "$c" "${health_flags[@]}" "$@" "$ref"
	wait_health "$c" healthy 60
	docker stop -t 20 "$c" >/dev/null
	local rc
	rc=$(docker inspect -f '{{.State.ExitCode}}' "$c")
	[ "$rc" = 0 ] || fail "$c exited with $rc after docker stop, want 0"
	pass "$name: docker stop ends the service with status 0"
	docker rm -f "$c" >/dev/null
}

print_packages() {
	echo "---- /usr/share/nuntius/packages.txt"
	docker run --rm --name "$prefix-pkgs" --network none --entrypoint cat "$ref" /usr/share/nuntius/packages.txt
	echo "----"
}

# check_notices: the repository's LICENSE and NOTICE are in the image under
# /usr/share/doc/nuntius/ (#16). Read with docker create and cp, so it
# works in the shell-free distroless Nuntius image too. Checked:
# - /usr/share/doc and /usr/share/doc/nuntius are directories drwxr-xr-x
#   owned by 0/0 (a COPY --chmod=0644 would make the directory it creates 0644,
#   and the image's own user could not read the files);
# - each file is regular, exactly -rw-r--r-- (no setuid, no write for others),
#   owned by 0/0, non-empty and equal to the repository's original;
# - where the image has a shell (every image but Nuntius), `cat` of each file
#   as the image's own user succeeds and prints the same bytes.
check_notices() {
	local f d out mode owner user
	created+=("$prefix-docs")
	docker create --name "$prefix-docs" "$ref" >/dev/null
	for d in /usr/share/doc /usr/share/doc/nuntius; do
		# The first tar entry of a directory is the directory itself.
		out=$(docker cp "$prefix-docs:$d" - 2>/dev/null | tar --numeric-owner -tvf - 2>/dev/null | head -n 1 || true)
		[ -n "$out" ] || fail "$name: $d is missing in the image"
		read -r mode owner _ <<<"$out"
		[ "$mode" = drwxr-xr-x ] || fail "$name: $d has mode '$mode', want drwxr-xr-x"
		[ "$owner" = 0/0 ] || fail "$name: $d is owned by '$owner', want 0/0"
	done
	for f in LICENSE NOTICE; do
		[ -s "$repo_root/$f" ] || fail "$repo_root/$f is missing or empty"
		out=$(docker cp "$prefix-docs:/usr/share/doc/nuntius/$f" - 2>/dev/null | tar --numeric-owner -tvf - 2>/dev/null) ||
			fail "$name: /usr/share/doc/nuntius/$f is missing in the image"
		read -r mode owner _ <<<"$out"
		[ "$mode" = -rw-r--r-- ] || fail "$name: /usr/share/doc/nuntius/$f has mode '$mode', want -rw-r--r--"
		[ "$owner" = 0/0 ] || fail "$name: /usr/share/doc/nuntius/$f is owned by '$owner', want 0/0"
		docker cp "$prefix-docs:/usr/share/doc/nuntius/$f" - | tar -xO | cmp -s - "$repo_root/$f" ||
			fail "$name: /usr/share/doc/nuntius/$f is empty or differs from the repository's $f"
	done
	# Not the Go image; a regular expression, see the last row of the case below.
	if ! [[ $name =~ ^nuntius$ ]]; then
		user=$(docker image inspect -f '{{.Config.User}}' "$ref")
		for f in LICENSE NOTICE; do
			docker run --rm --pull never --network none --user "${user:-0}" --entrypoint cat "$ref" "/usr/share/doc/nuntius/$f" 2>/dev/null |
				cmp -s - "$repo_root/$f" || fail "$name: the image user '${user:-0}' cannot read /usr/share/doc/nuntius/$f"
		done
	fi
	pass "$name: LICENSE and NOTICE in /usr/share/doc/nuntius/ (drwxr-xr-x and -rw-r--r--, root-owned), non-empty, equal to the repository's${user:+, read as $user}"
}

postfix_caps=(--cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER --cap-add SETUID --cap-add SETGID)

# ---- edge Dovecot's start check (pklnx/nuntius#49, design 4) ----

# edge_volume <suffix> <owner> <mode> [<file> <owner> <mode>]...: a fresh
# named volume with that owner and mode, holding files copied from
# $edge_fixture, written by a disposable root container with CHOWN only.
edge_volume() {
	local v=$prefix-$1 script="set -eu"
	docker volume create "$v" >/dev/null
	volumes+=("$v")
	local owner=$2 mode=$3
	shift 3
	while [ $# -ge 3 ]; do
		script+="; cp /src/$1 /v/$1; chmod $3 /v/$1; chown $2 /v/$1"
		shift 3
	done
	script+="; chmod $mode /v; chown $owner /v"
	docker run --rm --pull never --network none --user 0:0 --cap-drop ALL --cap-add CHOWN \
		--security-opt no-new-privileges:true --mount "type=bind,src=$edge_fixture,dst=/src,readonly" \
		-v "$v:/v" --entrypoint sh "$ref" -c "$script"
}

# edge_started <container> [since]: follows its log until Dovecot starts (0) or the
# start check refuses (3), bounded to 60 s (1). Not read_until: a refused
# start ends the log at once, and a coprocess that has already exited
# leaves no file descriptor to read. Kills only the follower it started.
edge_started() {
	local line rc=1
	while IFS= read -r line; do
		case $line in
		*'starting up'*) rc=0 && break ;;
		*'nuntius-dovecot-start:'*) rc=3 && break ;;
		esac
	done < <(exec timeout 60 docker logs -f ${2:+--since "$2"} "$1" 2>&1)
	kill "$!" 2>/dev/null || true
	return "$rc"
}

# edge_case <label> <start | refuse> <text> [key=value]...: runs the edge
# configuration under the template's runtime (docker-compose.yml,
# edge-dovecot) with the named changes and requires that the start check
# starts Dovecot, or refuses with exactly one line that starts with
# "nuntius-dovecot-start: " and contains <text>. Keys: vmail, auth, agent
# (a volume and its mount options), caps (the added capabilities), nnp
# (no-new-privileges, yes/no), run and tmp (the /run/dovecot and /tmp tmpfs
# options, none for no tmpfs), ro (read-only root, yes/no), groups
# (--group-add), entry (an entrypoint that runs before the start check,
# setpriv's options), user (--user), listen (NUNTIUS_DOVECOT_LISTEN), public
# (NUNTIUS_DOVECOT_PUBLIC, _ for a blank), api
# (the volume of the doveadm socket directory), lmtp (the mount of the LMTP
# proxy's temporary files, none for no mount), extra
# (more docker run options, one per word), tiniwarn (yes: tini is not pid
# 1 and warns before the refusal).
edge_case() {
	local label=$1 want=$2 text=$3 c=$prefix-edge out rc=0 kv k v
	shift 3
	local vmail="$prefix-vmail:ro,nocopy" auth="$prefix-auth:ro" agent="" caps="CHOWN KILL SETGID SETUID SYS_CHROOT" nnp=yes
	local run="rw,noexec,nosuid,nodev,size=32m,uid=0,gid=0,mode=0755" tmp="rw,noexec,nosuid,nodev,size=8m,mode=1777"
	local ro=yes groups="" entry="" user=0:0 listen=127.0.0.1 public="127.0.0.1 ::1" extra="" tiniwarn=no api="$prefix-api"
	local lmtp="-v $prefix-lmtp-temp:/var/lib/nuntius-lmtp-temp"
	for kv in "$@"; do
		k=${kv%%=*} v=${kv#*=}
		case $k in
		vmail) vmail=$v ;;
		auth) auth=$v ;;
		agent) agent=$v ;;
		caps) caps=$v ;;
		nnp) nnp=$v ;;
		run) run=$v ;;
		tmp) tmp=$v ;;
		user) user=$v ;;
		listen) listen=$v ;;
		public) public=${v//_/ } ;;
		api) api=$v ;;
		lmtp) lmtp=$v ;;
		extra) extra=$v ;;
		tiniwarn) tiniwarn=$v ;;
		ro) ro=$v ;;
		groups) groups=$v ;;
		entry) entry=$v ;;
		*) fail "edge_case: unknown key $k" ;;
		esac
	done
	# shellcheck disable=SC2054 # the commas are inside mount options
	local args=(--pull never --network none --user "$user" --cap-drop ALL --no-healthcheck --memory 256m --pids-limit 128
		-e "NUNTIUS_DOVECOT_LISTEN=$listen" -e "NUNTIUS_DOVECOT_PUBLIC=$public"
		--mount "type=bind,src=$edge_conf/dovecot.conf,dst=/etc/dovecot/dovecot.conf,readonly"
		--mount "type=bind,src=$edge_conf/nuntius.lua,dst=/etc/dovecot/nuntius.lua,readonly"
		-v "${vmail%%:*}:/srv/vmail${vmail#"${vmail%%:*}"}" -v "${auth%%:*}:/run/nuntius-edge-auth${auth#"${auth%%:*}"}"
		-v "$api:/run/nuntius/dovecot-api:nocopy")
	[ "$run" = none ] || args+=(--tmpfs "/run/dovecot:$run")
	[ "$tmp" = none ] || args+=(--tmpfs "/tmp:$tmp")
	# shellcheck disable=SC2206 # docker run options, one per word
	[ "$lmtp" = none ] || args+=($lmtp)
	# shellcheck disable=SC2206 # docker run options, one per word
	[ -z "$extra" ] || args+=($extra)
	for v in $caps; do args+=(--cap-add "$v"); done
	for v in $groups; do args+=(--group-add "$v"); done
	[ "$nnp" = no ] || args+=(--security-opt no-new-privileges:true)
	[ "$ro" = no ] || args+=(--read-only)
	[ -z "$agent" ] || args+=(-v "${agent%%:*}:/var/lib/nuntius/edge-dovecot${agent#"${agent%%:*}"}")
	local cmd=(/usr/local/bin/nuntius-dovecot-start edge)
	if [ -n "$entry" ]; then
		# shellcheck disable=SC2206 # setpriv's options, one per word
		args+=(--entrypoint setpriv)
		# shellcheck disable=SC2206
		cmd=($entry -- "${cmd[@]}")
	fi
	if [ "$want" = start ]; then
		created+=("$c")
		docker run -d --name "$c" "${args[@]}" "$ref" "${cmd[@]}" >/dev/null
		edge_started "$c" || rc=$?
		out=$(logs_of "$c")
		docker rm -f "$c" >/dev/null
		[ "$rc" = 0 ] || fail "start check, $label: did not start: ${out:0:400}"
		pass "start check, $label: starts"
		return 0
	fi
	out=$(timeout 60 docker run --rm "${args[@]}" "$ref" "${cmd[@]}" 2>&1) || rc=$?
	[ "$rc" = 1 ] || fail "start check, $label: exit $rc, want 1: ${out:0:400}"
	if [ "$tiniwarn" = yes ]; then
		# tini not as pid 1 warns first (three lines); the refusal is the last.
		[[ $out == *'Tini is not running as PID 1'* ]] || fail "start check, $label: no tini warning: ${out:0:400}"
		out=${out##*$'\n'}
	fi
	{ [[ $out != *$'\n'* ]] && [[ $out == "nuntius-dovecot-start: "* ]] && [[ $out == *"$text"* ]]; } ||
		fail "start check, $label: refusal [$out], want one line with [$text]"
	pass "start check, $label: $out"
}

# What a refusal adds for a volume that belongs to 1000. The name of
# the document after it is not here: check-image-pins would read that file as
# something this script runs.
old_volume='; this volume is from a test version before 0.2.0, or a restore has lost its owner: delete nothing and read "Volumes that belong to 1000"'

# edge_matrix: the start check's matrix (pklnx/nuntius#49, tests).
edge_matrix() {
	edge_conf=$repo_root/deploy/edge/dovecot
	edge_fixture=$(mktemp -d)
	chmod 755 "$edge_fixture"
	local marker
	marker=nuntius-49-$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
	# Synthetic agent files: doveconf -x reads every referenced file; the
	# proxy, which would parse them, is not used here.
	printf 'ssl_client_ca_file = /var/lib/nuntius/edge-dovecot/ca.pem\nssl_client_key_file = /var/lib/nuntius/edge-dovecot/client.key\nssl_client_cert_file = /var/lib/nuntius/edge-dovecot/ca.pem\nssl_server_cert_file = /var/lib/nuntius/edge-dovecot/ca.pem\nssl_server_key_file = /var/lib/nuntius/edge-dovecot/client.key\n' >"$edge_fixture/nuntius.conf"
	printf 'fixture trust anchor %s\n' "$marker" >"$edge_fixture/ca.pem"
	printf 'fixture client material %s\n' "$marker" >"$edge_fixture/client.key"
	echo x >"$edge_fixture/stray"
	chmod 644 "$edge_fixture"/*
	# An unchanged copy of the start check: bound over the image's, it runs
	# and has to refuse its own mount.
	cp "$repo_root/images/dovecot/nuntius-dovecot-start" "$edge_fixture/start-copy"
	chmod 755 "$edge_fixture/start-copy"
	local files=(nuntius.conf 65532:61143 0640 ca.pem 65532:61143 0640 client.key 65532:61143 0640)
	edge_volume auth 65532:2526 0750
	edge_volume auth-wide 65532:2526 0770
	# edge-vmail: today's image shape (a fresh volume takes 61143:61143 0750)
	# and 0700. The shaped volumes are mounted with
	# nocopy: Docker would otherwise copy the image's /srv/vmail (owner and
	# mode) into an empty volume at the mount.
	docker volume create "$prefix-vmail" >/dev/null
	volumes+=("$prefix-vmail")
	docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true \
		-v "$prefix-vmail:/srv/vmail" --entrypoint true "$ref"
	# A new volume takes 61143:61143 0700 from the image. The wrong ones have the
	# owner and mode of a volume whose directory the image does not have.
	docker volume create "$prefix-lmtp-temp" >/dev/null
	volumes+=("$prefix-lmtp-temp")
	edge_volume lmtp-temp-root 0:0 0755
	edge_volume lmtp-temp-wide 61143:61143 0750
	edge_volume lmtp-temp-used 61143:61143 0700 stray 61143:61143 0600
	edge_volume vmail-0700 61143:61143 0700
	edge_volume vmail-full 61143:61143 0750 stray 61143:61143 0640
	edge_volume vmail-root 0:0 0750
	# The volumes of a test version before 0.2.0, where vmail was 1000.
	edge_volume vmail-old 1000:1000 0750
	edge_volume lmtp-temp-old 1000:1000 0700 stray 1000:1000 0600
	edge_volume agent-old 65532:1000 0750 nuntius.conf 65532:1000 0640 ca.pem 65532:1000 0640 client.key 65532:1000 0640
	edge_volume vmail-wide 61143:61143 0777
	edge_volume agent 65532:61143 0750 "${files[@]}"
	edge_volume agent-closed 65532:61143 0700 "${files[@]}"
	edge_volume agent-noconf 65532:61143 0750 nuntius.conf 65532:61143 0600 ca.pem 65532:61143 0640 client.key 65532:61143 0640
	edge_volume agent-noca 65532:61143 0750 nuntius.conf 65532:61143 0640 ca.pem 65532:61143 0600 client.key 65532:61143 0640
	# nuntius.conf beyond the closed edge template (the master applies it
	# from the first reload on): a block, an include, another global key.
	local extra name base=$edge_fixture
	for extra in 'block:service imap-login {\n  extra_groups = nuntius-edge-auth\n}' 'include:!include_try /etc/dovecot/conf.d/x.conf' \
		'key:default_internal_user = root'; do
		name=${extra%%:*}
		edge_fixture=$base/$name
		mkdir "$edge_fixture"
		cp "$base/nuntius.conf" "$base/ca.pem" "$base/client.key" "$edge_fixture/"
		printf '%b\n' "${extra#*:}" >>"$edge_fixture/nuntius.conf"
		chmod 755 "$edge_fixture"
		chmod 644 "$edge_fixture"/*
		edge_volume "agent-$name" 65532:61143 0750 "${files[@]}"
	done
	# NUL bytes in a comment: a shell drops them in a command
	# substitution, so the check counts them first (few: refused as NUL;
	# many: refused by size before the lines after them are read).
	for extra in nul:10 nulpad:70000; do
		name=${extra%%:*}
		edge_fixture=$base/$name
		mkdir "$edge_fixture"
		cp "$base/ca.pem" "$base/client.key" "$edge_fixture/"
		{
			printf '#'
			printf "%${extra#*:}s" '' | tr ' ' '\000'
			printf '\n'
			cat "$base/nuntius.conf"
			printf 'service imap-login {\n  extra_groups = nuntius-edge-auth\n}\n'
		} >"$edge_fixture/nuntius.conf"
		chmod 755 "$edge_fixture"
		chmod 644 "$edge_fixture"/*
		edge_volume "agent-$name" 65532:61143 0750 "${files[@]}"
	done
	edge_fixture=$base
	# The doveadm socket directory (docker-compose.yml, edge-dovecot-api): a
	# tmpfs volume (nosuid,nodev,noexec), or a plain one (api-plain, without
	# them).
	local api
	for api in api:0750 api-wide:0770; do
		docker volume create --driver local --opt type=tmpfs --opt device=tmpfs \
			--opt "o=nosuid,nodev,noexec,size=1m,uid=0,gid=2528,mode=${api#*:}" "$prefix-${api%%:*}" >/dev/null
		volumes+=("$prefix-${api%%:*}")
	done
	edge_volume api-plain 0:2528 0750
	# A unix socket file (its listener gone; connect() needs only the
	# file to reach a live one) in a volume, bound by its daemon-side path.
	edge_volume sock 0:0 0755
	docker run --rm --pull never --network none --user 0:0 --cap-drop ALL --security-opt no-new-privileges:true \
		-v "$prefix-sock:/v" --entrypoint perl "$ref" -MIO::Socket::UNIX \
		-e 'IO::Socket::UNIX->new(Type => SOCK_STREAM(), Local => "/v/s.sock", Listen => 1) or die "socket: $!\n"'
	local sock
	sock=$(docker volume inspect -f '{{.Mountpoint}}' "$prefix-sock")/s.sock
	# Another container's pid namespace with tini as its pid 1.
	created+=("$prefix-tini")
	docker run -d --pull never --name "$prefix-tini" --network none --cap-drop ALL --security-opt no-new-privileges:true \
		--entrypoint /usr/bin/tini "$ref" -- sleep 600 >/dev/null

	edge_case 'template runtime, edge-vmail 0750, no agent directory' start ''
	edge_case 'edge-vmail 0700' start '' "vmail=$prefix-vmail-0700:ro,nocopy"
	edge_case 'agent directory 65532:61143 0750 with a valid nuntius.conf' start '' "agent=$prefix-agent:ro"
	edge_case 'edge-vmail writable' refuse 'mounts: /srv/vmail is rw' "vmail=$prefix-vmail"
	edge_case 'auth mount writable' refuse 'mounts: /run/nuntius-edge-auth is rw' "auth=$prefix-auth"
	edge_case 'agent mount writable' refuse 'mounts: /var/lib/nuntius/edge-dovecot is rw' "agent=$prefix-agent"
	edge_case 'edge-vmail not empty' refuse 'vmail: /srv/vmail is not empty' "vmail=$prefix-vmail-full:ro,nocopy"
	edge_case 'edge-vmail owned 0:0' refuse 'vmail: /srv/vmail is 0:0 750' "vmail=$prefix-vmail-root:ro,nocopy"
	edge_case 'edge-vmail of an earlier test version' refuse "vmail: /srv/vmail is 1000:1000 750, want 61143:61143 without group or other write$old_volume" "vmail=$prefix-vmail-old:ro,nocopy"
	edge_case 'LMTP temporary files of an earlier test version' refuse "mounts: /var/lib/nuntius-lmtp-temp is 1000:1000 700, want 61143:61143 700$old_volume" "lmtp=-v $prefix-lmtp-temp-old:/var/lib/nuntius-lmtp-temp"
	edge_case 'agent directory of an earlier test version' refuse "agent: agent directory not searchable by the config identity$old_volume" "agent=$prefix-agent-old:ro"
	edge_case 'edge-vmail 0777' refuse 'vmail: /srv/vmail is 61143:61143 777' "vmail=$prefix-vmail-wide:ro,nocopy"
	edge_case 'auth directory 0770' refuse 'auth-socket: /run/nuntius-edge-auth is 65532:2526 770' "auth=$prefix-auth-wide:ro"
	# Docker adds nodev to every tmpfs unless the options say dev.
	edge_case '/run/dovecot without nodev' refuse 'mounts: /run/dovecot is' run=rw,noexec,nosuid,dev,size=32m,uid=0,gid=0,mode=0755
	edge_case '/run/dovecot 0700' refuse 'mounts: /run/dovecot is 0:0 700' run=rw,noexec,nosuid,nodev,size=32m,uid=0,gid=0,mode=0700
	edge_case 'writable root file system' refuse 'mounts: / is' ro=no
	edge_case 'no-new-privileges off' refuse 'no-new-privileges: NoNewPrivs 0' nnp=no
	edge_case 'an extra capability (DAC_OVERRIDE)' refuse 'capabilities: CapEff 00000000000400e3' 'caps=CHOWN DAC_OVERRIDE KILL SETGID SETUID SYS_CHROOT'
	edge_case 'KILL missing' refuse 'capabilities: CapEff 00000000000400c1' 'caps=CHOWN SETGID SETUID SYS_CHROOT'
	edge_case 'CapInh not 0' refuse 'capabilities: CapInh 0000000000000001' 'entry=--inh-caps=+chown'
	edge_case 'CapAmb not 0' refuse 'capabilities: CapAmb 0000000000000001' 'entry=--inh-caps=+chown --ambient-caps=+chown'
	edge_case 'group 2526 on the master' refuse 'identity: supplementary groups [0 2526], want [0]' groups=2526
	edge_case 'nuntius.conf present, agent directory 0700' refuse 'agent: agent directory not searchable by the config identity' "agent=$prefix-agent-closed:ro"
	edge_case 'nuntius.conf unreadable' refuse 'agent: ' "agent=$prefix-agent-noconf:ro"
	edge_case 'a referenced file unreadable (the CA)' refuse 'agent: doveconf: ' "agent=$prefix-agent-noca:ro"
	edge_case 'nuntius.conf with a service block' refuse 'agent: nuntius.conf line 6: not a template key' "agent=$prefix-agent-block:ro"
	edge_case 'nuntius.conf with an include' refuse 'agent: nuntius.conf line 6: not a template key' "agent=$prefix-agent-include:ro"
	edge_case 'nuntius.conf with another global key' refuse 'agent: nuntius.conf line 6: not a template key' "agent=$prefix-agent-key:ro"
	edge_case 'nuntius.conf with NUL bytes in a comment' refuse 'agent: nuntius.conf contains a NUL byte' "agent=$prefix-agent-nul:ro"
	edge_case 'nuntius.conf padded past 64 KiB with NUL bytes' refuse 'agent: nuntius.conf larger than 64 KiB' "agent=$prefix-agent-nulpad:ro"
	# Check 6 sees the agent directory with the config identity: mounted at
	# its parent instead, check 3 refuses it.
	edge_case 'agent volume at /var/lib/nuntius' refuse 'mounts: unexpected mount /var/lib/nuntius' "extra=-v $prefix-agent:/var/lib/nuntius:ro,nocopy"
	# Check 3's allowlist (review N3 of PR #70).
	edge_case 'a read-only bind over the start check' refuse 'mounts: unexpected mount /usr/local/bin/nuntius-dovecot-start' \
		"extra=--mount type=bind,src=$edge_fixture/start-copy,dst=/usr/local/bin/nuntius-dovecot-start,readonly"
	edge_case 'a read-only volume at /var' refuse 'mounts: unexpected mount /var' lmtp=none "extra=-v $prefix-api-plain:/var:ro,nocopy"
	edge_case 'a read-only volume at /usr/lib/dovecot' refuse 'mounts: unexpected mount /usr/lib/dovecot' "extra=-v $prefix-api-plain:/usr/lib/dovecot:ro,nocopy"
	edge_case 'a read-only file at a new top-level path' refuse 'mounts: unexpected mount /scratch' "extra=--mount type=bind,src=$edge_fixture/stray,dst=/scratch,readonly"
	edge_case 'a read-only file at /probe (the tests'"'"' probe)' start '' "extra=--mount type=bind,src=$edge_fixture/stray,dst=/probe,readonly"
	edge_case 'a writable file at /probe' refuse 'mounts: /probe is rw' "extra=--mount type=bind,src=$edge_fixture/stray,dst=/probe"
	edge_case 'a read-only volume at /edge-probe' refuse 'mounts: /edge-probe is not a regular file' "extra=-v $prefix-api-plain:/edge-probe:ro,nocopy"
	edge_case 'a read-only socket bind at /probe' refuse 'mounts: /probe is a socket' "extra=--mount type=bind,src=$sock,dst=/probe,readonly"
	edge_case 'a read-only socket bind under /dev' refuse 'mounts: /dev/x is a socket' "extra=--mount type=bind,src=$sock,dst=/dev/x,readonly"
	edge_case 'a device node at /probe' refuse 'mounts: /probe is a device node' "extra=--mount type=bind,src=/dev/null,dst=/probe,readonly"
	# Docker's default kernel-fs protection (review F2 of PR #70).
	edge_case 'systempaths=unconfined' refuse 'mounts: /proc/sys is not Docker'"'"'s read-only proc mount' 'extra=--security-opt systempaths=unconfined'
	edge_case 'a writable cgroup bind' refuse 'mounts: /sys/fs/cgroup is ' 'extra=--mount type=bind,src=/sys/fs/cgroup,dst=/sys/fs/cgroup'
	edge_case 'an extra device (--device)' refuse 'mounts: device node /dev/xnull' 'extra=--device /dev/null:/dev/xnull'
	edge_case 'listen 0.0.0.0' refuse 'listen: NUNTIUS_DOVECOT_LISTEN [0.0.0.0], want the container'"'"'s own address' listen=0.0.0.0
	edge_case 'tty: true (devpts at /dev/console)' start '' extra=-t
	edge_case 'the doveadm socket directory 0:2528 0770' refuse 'mounts: /run/nuntius/dovecot-api is 0:2528 770' "api=$prefix-api-wide"
	edge_case 'the doveadm socket directory without nosuid' refuse 'mounts: /run/nuntius/dovecot-api is ' "api=$prefix-api-plain"
	# Under /proc, /sys and /dev only Docker's own kernel file systems.
	edge_case "a writable tmpfs volume under /dev" refuse "mounts: /dev/hostshm is tmpfs, want Docker's kernel file system there" "extra=-v $prefix-api:/dev/hostshm:nocopy"
	edge_case "a disk volume under /dev" refuse "want Docker's kernel file system there" "extra=-v $prefix-api-plain:/dev/x:ro,nocopy"
	local temp=/var/lib/nuntius-lmtp-temp
	edge_case 'no volume for the LMTP temporary files' refuse "mounts: $temp is not a mount" lmtp=none
	edge_case 'LMTP temporary files in memory' refuse "mounts: $temp is tmpfs, want a volume on disk" "lmtp=--tmpfs $temp:uid=61143,gid=61143,mode=0700"
	edge_case 'LMTP temporary files read-only' refuse "mounts: $temp is ro" "lmtp=-v $prefix-lmtp-temp:$temp:ro"
	edge_case 'LMTP temporary files 0:0 0755' refuse "mounts: $temp is 0:0 755, want 61143:61143 700" "lmtp=-v $prefix-lmtp-temp-root:$temp:nocopy"
	edge_case 'LMTP temporary files 0750' refuse "mounts: $temp is 61143:61143 750, want 61143:61143 700" "lmtp=-v $prefix-lmtp-temp-wide:$temp:nocopy"
	edge_case 'a leftover LMTP temporary file' start '' "lmtp=-v $prefix-lmtp-temp-used:$temp:nocopy"
	edge_case '/tmp not tmpfs' refuse 'mounts: /tmp is not a tmpfs mount' tmp=none
	edge_case '/run/dovecot a volume' refuse 'mounts: /run/dovecot is ' run=none "extra=-v $prefix-api-plain:/run/dovecot:nocopy"
	edge_case 'pid: host' refuse 'pid-namespace: pid 1 is ' 'extra=--pid host' tiniwarn=yes
	edge_case 'pid: container with tini as pid 1' refuse 'pid-namespace: parent pid ' "extra=--pid container:$prefix-tini" tiniwarn=yes
	# --init binds Docker's init into the container, which check 3 refuses
	# before check 3b would see it as pid 1.
	edge_case 'docker-init as pid 1 (--init)' refuse 'mounts: unexpected mount /' extra=--init tiniwarn=yes
	# Checks 1 and 7.
	edge_case 'uid 61143' refuse 'identity: uid 61143 61143 61143 61143, want 0' user=61143:0
	edge_case 'gid 61143' refuse 'identity: gid 61143 61143 61143 61143, want 0' user=0:61143
	edge_case 'listen address empty' refuse 'listen: NUNTIUS_DOVECOT_LISTEN [], want one IPv4 address' listen=
	edge_case 'listen address IPv6' refuse 'listen: NUNTIUS_DOVECOT_LISTEN [fd00::11], want one IPv4 address' listen=fd00::11
	edge_case 'listen octet above 255' refuse 'listen: NUNTIUS_DOVECOT_LISTEN [127.0.0.256], want one IPv4 address' listen=127.0.0.256
	# The start token comes from /dev/urandom or not at all; this check runs
	# before the mount check, which refuses the bind too.
	edge_case 'no start token (an empty /dev/urandom)' refuse 'start-token: 0 hex digits, want 32' 'extra=--mount type=bind,src=/dev/null,dst=/dev/urandom'
	# The refusal carries doveconf's first stderr line only, never a file's
	# content.
	out=$(timeout 60 docker run --rm --pull never --network none --user 0:0 --cap-drop ALL --cap-add CHOWN --cap-add KILL \
		--cap-add SETGID --cap-add SETUID --cap-add SYS_CHROOT --security-opt no-new-privileges:true --read-only --no-healthcheck \
		-e NUNTIUS_DOVECOT_LISTEN=127.0.0.1 -e NUNTIUS_DOVECOT_PUBLIC="127.0.0.1 ::1" --tmpfs /run/dovecot:rw,noexec,nosuid,nodev,size=32m,uid=0,gid=0,mode=0755 \
		--tmpfs /tmp:rw,noexec,nosuid,nodev,size=8m,mode=1777 \
		--mount "type=bind,src=$edge_conf/dovecot.conf,dst=/etc/dovecot/dovecot.conf,readonly" \
		--mount "type=bind,src=$edge_conf/nuntius.lua,dst=/etc/dovecot/nuntius.lua,readonly" \
		-v "$prefix-vmail:/srv/vmail:ro,nocopy" -v "$prefix-auth:/run/nuntius-edge-auth:ro" -v "$prefix-agent-noca:/var/lib/nuntius/edge-dovecot:ro" \
		-v "$prefix-lmtp-temp:/var/lib/nuntius-lmtp-temp" "$ref" /usr/local/bin/nuntius-dovecot-start edge 2>&1) || true
	[[ $out != *"$marker"* ]] || fail "start check: the refusal shows a file's content: $out"
	pass "start check: the doveconf refusal names no file content"
	rm -rf "$edge_fixture"
}

# store_token <container>: the T and S of the LMTP greeting, "" when there is
# none.
store_token() {
	docker exec "$1" perl -MIO::Socket::INET -e 'my $s = IO::Socket::INET->new("127.0.0.1:24") or exit; $_ = <$s>;
		print "$1\n" if /^220 \S+ Nuntius ready (t [0-9a-f]{32})\r$/'
}

# store_refuses <label> <volume> <path> <text>: the store refuses to start with
# the volume at the path. It reads $dir of store_matrix. The text may end with
# the name of a document ($old_volume).
store_refuses() {
	local rc=0 out
	out=$(timeout 60 docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true --no-healthcheck \
		--memory 256m --pids-limit 128 -v "$prefix-$2:$3:nocopy" \
		--mount "type=bind,src=$repo_root/deploy/store/dovecot/dovecot.conf,dst=/etc/dovecot/dovecot.conf,readonly" \
		--mount "type=bind,src=$dir/listen.conf,dst=/etc/dovecot/nuntius-listen.conf,readonly" \
		"$ref" /usr/local/bin/nuntius-dovecot-start store 2>&1) || rc=$?
	{ [ "$rc" = 1 ] && [ "${out% in *.md}" = "nuntius-dovecot-start: volumes: $3 $4" ]; } || fail "store start, $1: exit $rc, [$out], want [$3 $4]"
	pass "store start, $1: $out"
}

# store_matrix: the store's start (pklnx/nuntius#44): uid and listen address,
# and the start token S, which every start makes anew.
store_matrix() {
	local dir label text user listen args out rc c=$prefix-store first second
	dir=$(mktemp -d)
	chmod 755 "$dir"
	printf 'login_greeting = Nuntius ready t %%{env:NUNTIUS_START}\n' >"$dir/nuntius.conf"
	args=(--pull never --network none --cap-drop ALL --security-opt no-new-privileges:true --no-healthcheck --memory 256m --pids-limit 128
		-e NUNTIUS_START=0123456789abcdef0123456789abcdef --tmpfs /run/nuntius/dovecot-api:uid=61143,gid=61143,mode=0750
		--mount "type=bind,src=$repo_root/deploy/store/dovecot/dovecot.conf,dst=/etc/dovecot/dovecot.conf,readonly"
		--mount "type=bind,src=$dir/nuntius.conf,dst=/var/lib/nuntius/store-dovecot/nuntius.conf,readonly")
	while IFS='|' read -r label text user listen; do
		printf 'listen = %s\n' "$listen" >"$dir/$label.conf"
		chmod 644 "$dir"/*
		rc=0
		out=$(timeout 60 docker run --rm "${args[@]}" --user "$user" \
			--mount "type=bind,src=$dir/$label.conf,dst=/etc/dovecot/nuntius-listen.conf,readonly" \
			"$ref" /usr/local/bin/nuntius-dovecot-start store 2>&1) || rc=$?
		{ [ "$rc" = 1 ] && [[ $out == "nuntius-dovecot-start: $text"* ]] && [[ $out != *$'\n'* ]]; } ||
			fail "store start, $label: exit $rc, [$out], want [$text]"
		pass "store start, $label: $out"
	done <<-'CASES'
		root|identity: uid 0 0 0 0, want 61143|0:0|127.0.0.1
		wildcard|listen: listen [0.0.0.0], want the container's own address|61143:61143|0.0.0.0
		no-address|listen: listen [], want one IPv4 address|61143:61143|
	CASES
	printf 'listen = 127.0.0.1\n' >"$dir/listen.conf"
	chmod 644 "$dir"/*
	# Volumes of another owner: Dovecot would start and put off every mail. The
	# mail volume is not empty, so Docker does not give it the image's owner.
	edge_fixture=$dir
	echo x >"$dir/stray"
	edge_volume store-mail-old 1000:1000 0750 stray 1000:1000 0640
	edge_volume store-mail-root 0:0 0755
	edge_volume store-agent-old 65532:1000 0750
	store_refuses 'mail of an earlier test version' store-mail-old /srv/vmail "is 1000:1000, want 61143:61143$old_volume"
	store_refuses 'index of an earlier test version' store-mail-old /var/lib/dovecot "is 1000:1000, want 61143:61143$old_volume"
	store_refuses 'doveadm socket of an earlier test version' store-mail-old /run/nuntius/dovecot-api "is 1000:1000, want 61143:61143$old_volume"
	store_refuses 'agent directory of an earlier test version' store-agent-old /var/lib/nuntius/store-dovecot "is 65532:1000, not searchable by vmail$old_volume"
	store_refuses 'mail of root' store-mail-root /srv/vmail 'is 0:0, want 61143:61143'
	rc=0
	out=$(timeout 60 docker run --rm --pull never --network none "$ref" /usr/local/bin/nuntius-dovecot-start stores 2>&1) || rc=$?
	{ [ "$rc" = 1 ] && [ "$out" = 'nuntius-dovecot-start: role: want exactly the argument edge or store' ]; } || fail "an unknown role: exit $rc, [$out]"
	pass "an unknown role: $out"
	created+=("$c")
	docker run -d --name "$c" "${args[@]}" --mount "type=bind,src=$dir/listen.conf,dst=/etc/dovecot/nuntius-listen.conf,readonly" \
		"$ref" /usr/local/bin/nuntius-dovecot-start store >/dev/null
	edge_started "$c" || fail "the store did not start: $(logs_of "$c")"
	first=$(store_token "$c")
	mark
	docker restart "$c" >/dev/null
	edge_started "$c" "$t0" || fail "the store did not start again: $(logs_of "$c")"
	second=$(store_token "$c")
	{ [ -n "$first" ] && [ -n "$second" ] && [ "$first" != "$second" ]; } || fail "start token: [$first], after a Docker restart [$second]"
	[[ "$first $second" != *0123456789abcdef0123456789abcdef* ]] || fail "the start token came from the environment"
	pass "start token: a new one after a Docker restart, and never the environment's"
	docker rm -f "$c" >/dev/null
	rm -rf "$dir"
}

. "$(dirname "$0")/store-junk-test.sh"

check_notices

case $name in
dovecot)
	# The source-built nuntius-dovecot (pklnx/nuntius#38) with a synthetic fixture
	# configuration, then edge Dovecot's start check (pklnx/nuntius#49). Every
	# invocation uses the verified ID.
	check_config 61143:61143
	fixture=$(cd "$(dirname "$0")/../images/dovecot/fixtures" && pwd)
	address_check=$(cd "$(dirname "$0")/../deploy/edge" && pwd)/check-edge-addresses.sh
	dovecot_flags=(--pull never --read-only --cap-drop ALL --cap-add SYS_CHROOT
		--memory 256m --memory-swap 256m --cpus 2 --pids-limit 64
		--tmpfs /run/dovecot:rw,noexec,nosuid,size=8m,uid=61143,gid=61143,mode=0755
		--tmpfs /var/lib/dovecot:rw,noexec,nosuid,size=8m,uid=61143,gid=61143,mode=0750
		--tmpfs /srv/vmail:rw,noexec,nosuid,size=8m,uid=61143,gid=61143,mode=0750
		--tmpfs /tmp:rw,noexec,nosuid,size=8m,uid=61143,gid=61143,mode=0700
		--mount "type=bind,src=$fixture,dst=/fixture,readonly"
		--mount "type=bind,src=$fixture/dovecot.conf,dst=/etc/dovecot/dovecot.conf,readonly")
	# Inventory verification runs without a configuration mount: an active
	# sample config in the image is a failure, never a wildcard fallback. As
	# root with DAC_READ_SEARCH, so its setuid scan reads every directory.
	docker run --rm --pull never --network none --read-only --cap-drop ALL --cap-add DAC_READ_SEARCH --user 0:0 \
		--security-opt no-new-privileges:true --memory 128m --pids-limit 32 \
		--entrypoint sh "$ref" /usr/share/dovecot/nuntius/check-install
	# No setuid or setgid file anywhere (the edge master runs as root,
	# pklnx/nuntius#49); find must read every directory of the root file system.
	out=$(docker run --rm --pull never --network none --read-only --cap-drop ALL --cap-add DAC_READ_SEARCH --user 0:0 \
		--security-opt no-new-privileges:true --memory 128m --pids-limit 32 \
		--entrypoint find "$ref" / -xdev -type f -perm /6000 -print) || fail "setuid scan failed: $out"
	[ -z "$out" ] || fail "setuid or setgid files in the image: ${out//$'\n'/ }"
	pass 'no setuid or setgid file in the image'
	out=$(docker run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
		--memory 64m --pids-limit 16 --entrypoint sh "$ref" -c 'getent passwd vmail dovenull; getent group nuntius-edge-auth dovenull nuntius-dovecot-api; stat -c "%u:%g %a" /run/dovecot')
	want=$'vmail:x:61143:61143::/srv/vmail:/usr/sbin/nologin\ndovenull:x:2527:2527::/nonexistent:/usr/sbin/nologin\nnuntius-edge-auth:x:2526:\ndovenull:x:2527:\nnuntius-dovecot-api:x:2528:\n61143:61143 755'
	[ "$out" = "$want" ] || fail "users, groups and /run/dovecot: [$out], want [$want]"
	pass "users, groups and /run/dovecot: ${out//$'\n'/; }"
	out=$(docker run --rm --pull never --network none --read-only --cap-drop ALL \
		--security-opt no-new-privileges:true --memory 128m --pids-limit 32 \
		"$ref" /usr/sbin/dovecot --build-options)
	printf '%s\n' "$out"
	[[ $out == *'ioloop=epoll'* ]] || fail 'required Dovecot build options absent'
	[[ $out == *'notify=inotify'* ]] || fail 'required Dovecot build options absent'
	[[ $out == *'openssl'* ]] || fail 'required Dovecot build options absent'
	# The pinned master's --build-options does not list Lua. The native Lua
	# provider initialization below proves that feature through the auth worker.
	start "$prefix-foundation" "${health_flags[@]}" "${dovecot_flags[@]}" "$ref"
	wait_health "$prefix-foundation" healthy 60
	# This synthetic Lua backend only returns USER_UNKNOWN. An actual query
	# forces the native Lua5.4 initialization/adapter assertions to execute.
	rc=0
	docker exec "$prefix-foundation" doveadm auth test fixture@example.invalid synthetic || rc=$?
	[ "$rc" = 77 ] || fail "provider fixture auth exit $rc, want permanent refusal 77"
	logs=$(logs_of "$prefix-foundation")
	[[ $logs == *'nuntius foundation JSON component checks passed'* ]] || fail 'native Lua component checks did not run'
	# The store's /run/dovecot is 0755 (image and tmpfs): no repair at start.
	[[ $logs != *'Fixing permissions'* ]] || fail "Dovecot fixed the permissions of its base_dir: $(grep -m1 'Fixing permissions' <<<"$logs")"
	out=$(docker exec "$prefix-foundation" doveadm pw -l)
	[[ $out == *ARGON2ID* ]] || fail 'libsodium Argon2id unavailable'
	docker exec "$prefix-foundation" doveconf -n >/dev/null
	# Native local-file userdb/quota/plugin initialization uses only the small
	# fixture tmpfs. No successful login or production mailbox is involved.
	docker exec "$prefix-foundation" doveadm quota get -u fixture@example.invalid
	docker exec "$prefix-foundation" doveadm mailbox list -u fixture@example.invalid
	[ "$(proc_status "$prefix-foundation" NoNewPrivs)" = 1 ] || fail 'NoNewPrivs is not set'
	# Effective/permitted cannot exceed SYS_CHROOT. No file capabilities or
	# uid-changing startup phase are installed by this source image.
	for field in CapEff CapPrm CapBnd CapAmb; do
		cap=$(proc_status "$prefix-foundation" "$field")
		[ "$cap" = 0000000000000000 ] || [ "$cap" = 0000000000040000 ] || fail "unexpected $field=$cap"
	done
	# Only an unhealthy event after the stop counts: still healthy after the
	# doveadm steps above, else the transition fell before mark and the wait
	# below could never see it.
	healthy_now "$prefix-foundation" "after the doveadm steps, before the stop"
	mark
	signal_all "$prefix-foundation" STOP
	wait_health "$prefix-foundation" unhealthy 60
	signal_all "$prefix-foundation" CONT
	docker stop -t 20 "$prefix-foundation" >/dev/null
	rc=$(docker inspect -f '{{.State.ExitCode}}' "$prefix-foundation")
	[ "$rc" = 0 ] || fail "Dovecot foundation exited with $rc after SIGTERM, want 0"
	pass 'Dovecot foundation foreground master exits 0 after SIGTERM'
	docker rm "$prefix-foundation" >/dev/null
	# Missing-module counterproof against the actual immutable image. Mounting
	# /dev/null masks only this container's module; the image is unchanged.
	if docker run --rm --pull never --network none --read-only --cap-drop ALL \
		--security-opt no-new-privileges:true --memory 128m --pids-limit 32 \
		--mount type=bind,src=/dev/null,dst=/usr/lib/dovecot/lib10_quota_plugin.so,readonly \
		--entrypoint sh "$ref" /usr/share/dovecot/nuntius/check-install; then
		fail 'missing quota module escaped installed-byte verification'
	fi
	# The same for Sieve (pklnx/nuntius#162): a program too many, and no compiled
	# script. The first is a new, empty file.
	for file in '/usr/libexec/dovecot/managesieve|the files of Pigeonhole are not those of' \
		'/usr/share/dovecot/nuntius/junk.svbin|the compiled Sieve script is missing'; do
		out=$(docker run --rm --pull never --network none --read-only --cap-drop ALL --cap-add DAC_READ_SEARCH --user 0:0 \
			--security-opt no-new-privileges:true --memory 128m --pids-limit 32 --mount "type=bind,src=/dev/null,dst=${file%%|*},readonly" \
			--entrypoint sh "$ref" /usr/share/dovecot/nuntius/check-install 2>&1) && fail "check-install accepts ${file%%|*}"
		[[ $out == *"${file#*|}"* ]] || fail "check-install, ${file%%|*}: $out"
		pass "check-install refuses ${file%%|*}: ${out##*$'\n'}"
	done
	for v4 in 192.0.2.10 0.0.0.0; do
		rc=0
		docker run --rm --pull never --network none --read-only --cap-drop ALL \
			--security-opt no-new-privileges:true --user 65534:65534 --memory 16m --pids-limit 16 \
			--tmpfs /srv/vmail:size=4k,mode=0500 \
			--mount "type=bind,src=$address_check,dst=/check-edge-addresses.sh,readonly" \
			-e "EDGE_IPV4=$v4" -e EDGE_IPV6=2001:db8::10 --entrypoint sh "$ref" /check-edge-addresses.sh || rc=$?
		if [ "$v4" = 192.0.2.10 ]; then [ "$rc" = 0 ] || fail 'address helper valid-address failure'
		else [ "$rc" != 0 ] || fail 'address helper allowed wildcard'; fi
	done
	pass 'coherent Dovecot source, Lua, modules, protocol health and address helper; no lifetime claim'
	edge_matrix
	store_matrix
	junk_matrix
	;;
# The Go image. The pattern matches exactly the bake target's name. That name
# is never a word of its own in this file (hence the [n] here, the regular
# expressions and the commas in the usage line): tools/check-image-pins would
# take it for the Compose wrapper in the repository's root and follow it.
[n]untius)
	out=$(docker run --rm --name "$prefix-smoke" --network none "$ref" --version)
	[[ $out =~ ^nuntius\ version\ . ]] || fail "--version printed '$out'"
	pass "smoke: $out"
	check_config 65532:65532
	# The copied SHA-crypt core's full BSD notice and provenance travel with
	# the actual verified image, including this shell-free distroless stage.
	docker create --name "$prefix-notices" "$ref" >/dev/null
	created+=("$prefix-notices")
	for notice in internal/password/internal/LICENSE internal/password/internal/README.md; do
		docker cp "$prefix-notices:/usr/share/licenses/nuntius/go-crypt/${notice##*/}" - |
			tar -xO | cmp - "$notice" || fail "SHA-crypt $notice missing or changed in image"
	done
	pass "complete SHA-crypt BSD notice and provenance match the source"
	rc=0
	out=$(docker run --rm --name "$prefix-probe" --network none --cap-drop ALL "$ref" healthcheck 2>&1) || rc=$?
	[ "$rc" = 1 ] || fail "healthcheck with nothing listening exited $rc, want 1: $out"
	pass "healthcheck red with nothing listening (exit 1): $out"
	;;
postfix)
	if want base; then
		docker run --rm --name "$prefix-smoke" --network none --entrypoint postfix "$ref" check
		pass "smoke: postfix check"
		all=$(docker run --rm --name "$prefix-chroot" --network none --entrypoint postconf "$ref" -F '*/*/chroot')
		[ -n "$all" ] || fail "postconf -F listed no master.cf service"
		out=$(printf '%s\n' "$all" | awk '$NF != "n"')
		[ -z "$out" ] || fail "master.cf services with chroot other than n: $out"
		pass "every master.cf service ($(printf '%s\n' "$all" | wc -l)) has chroot = n"
		print_packages
		check_config ""
		# 0xcb: CHOWN, DAC_OVERRIDE, FOWNER, SETGID, SETUID.
		health_cycle "$prefix-health" 00000000000000cb "${postfix_caps[@]}"
		# Counter-check of the probe: Debian's chroot = y without SYS_CHROOT.
		# Every smtpd dies on chroot() while the master keeps running.
		start "$prefix-chroot-y" "${health_flags[@]}" "${postfix_caps[@]}" --entrypoint sh "$ref" \
			-c "postconf -F '*/*/chroot = y' && exec /usr/bin/tini -- /usr/local/bin/nuntius-watch-reload postfix start-fg"
		wait_health "$prefix-chroot-y" unhealthy 60
		# `postfix status` can block after it printed; bounded, for the log only.
		status=$(timeout 10 docker exec "$prefix-chroot-y" postfix status 2>&1 | head -1 || true)
		# The point of this case: the master still reports itself as running.
		[[ $status == *"the Postfix mail system is running"* ]] ||
			fail "postfix status with chroot = y says '$status', want 'the Postfix mail system is running'"
		pass "postfix with chroot = y unhealthy ($(last_probe "$prefix-chroot-y")) while postfix status says: $status"
		docker logs "$prefix-chroot-y" 2>&1 | grep -m1 'chroot(' || true
		docker rm -f "$prefix-chroot-y" >/dev/null
	fi
	if want t3; then watcher_test "$prefix-watch" "refreshing the Postfix mail system" "${postfix_caps[@]}"; fi
	if want t4; then symlink_test "$prefix-symlink" "${postfix_caps[@]}"; fi
	if want t5; then fifo_test "$prefix-fifo" "${postfix_caps[@]}"; fi
	if want t6; then content_test "$prefix-content" 0 "${postfix_caps[@]}"; fi
	if want t1 || want t2 || want t10 || want t11; then fake_volume; fi
	if want t1; then startup_race_test; fi
	if want t2; then retry_test; fi
	if want t10; then retry_eof_test; fi
	if want t11; then setup_stop_test; fi
	if want t1b; then postfix_gate_test; fi
	if want t9; then broken_start_test; fi
	if want base; then stop_test "$prefix-stop" "${postfix_caps[@]}"; fi
	;;
unbound)
	if want base; then
		docker run --rm --name "$prefix-smoke" --network none --entrypoint unbound-checkconf "$ref"
		pass "smoke: unbound-checkconf"
		# What control-unbound validates with (deploy/control/unbound.conf): the
		# key that signs the root zone since 2026-10-11 (tag 38696), and the
		# 13 root servers.
		out=$(docker run --rm --name "$prefix-smoke" --network none --entrypoint cat "$ref" /usr/share/dns/root.key /usr/share/dns/root.hints)
		grep -q '^\. IN DNSKEY 257 3 8 AwEAAa96jeuknZla' <<<"$out" || fail "the root anchors lack the key 38696"
		[ "$(grep -c '^\. .* NS ' <<<"$out")" = 13 ] || fail "the root hints do not name 13 servers"
		pass "root anchors with the key 38696, root hints with 13 servers"
		print_packages
		check_config 10053:10053
		health_cycle "$prefix-health" 0000000000000000 --cap-drop ALL
	fi
	if want t3; then watcher_test "$prefix-watch" "Restart of unbound" --cap-drop ALL; fi
	if want t4; then symlink_test "$prefix-symlink" --cap-drop ALL; fi
	if want t5; then fifo_test "$prefix-fifo" --cap-drop ALL; fi
	if want t6; then content_test "$prefix-content" 1 --cap-drop ALL; fi
	if want t7; then watch_fails_test --cap-drop ALL; fi
	if want base; then stop_test "$prefix-stop" --cap-drop ALL; fi
	;;
olefy)
	out=$(docker run --rm --name "$prefix-smoke" --network none --cap-drop ALL --entrypoint python3 "$ref" \
		-I -c 'import oletools.olevba as v, pcodedmp; print("oletools", v.__version__)')
	[ "$out" = "oletools 0.60.2" ] || fail "smoke printed '$out', want 'oletools 0.60.2'"
	pass "smoke: $out"
	print_packages
	check_config 10055:10055
	# A scan over olefy's protocol: olefy runs olevba on the payload (olefy.py
	# itself, over olefy's 500-byte minimum) and answers with its JSON.
	start "$prefix-scan" "${health_flags[@]}" --cap-drop ALL "$ref"
	wait_health "$prefix-scan" healthy 60
	pass "olefy runs as: $(docker exec "$prefix-scan" id)"
	out=$(docker exec "$prefix-scan" python3 -I -c '
import socket
with open("/usr/local/bin/olefy.py", "rb") as f:
    payload = f.read()
with socket.create_connection(("127.0.0.1", 10050), timeout=30) as s:
    s.sendall(b"OLEFY/1.0\nMethod: oletools\nRspamd-ID: test01\n\n" + payload)
    s.shutdown(socket.SHUT_WR)
    reply = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        reply += chunk
print(reply.decode("utf-8", "replace"))
')
	for want in '"script_name": "olevba"' '"version": "0.60.2"' '"json_conversion_successful": true'; do
		[[ $out == *"$want"* ]] || fail "olefy's scan reply lacks $want: ${out:0:400}"
	done
	pass "scan over olefy's protocol: olevba 0.60.2 answered (${#out} bytes)"
	docker rm -f "$prefix-scan" >/dev/null
	# The time limit and the bound of the answer around olevba, which olefy itself does
	# not have, with a script in olevba's place. scan.lua knows the three texts. It is
	# started as olefy starts it, and must not load the module that lies beside it.
	for want in 'import time; time.sleep(60)|olevba: time limit' \
		'import os; os.kill(os.getpid(), 9)|olevba: ended early' \
		'print("x" * (1 << 20))|olevba: answer too long' 'print("{}")|{}'; do
		out=$(docker run --rm --name "$prefix-olevba" --network none --cap-drop ALL --user 0 --entrypoint sh "$ref" \
			-c 'printf "%s\n" "$1" >/usr/local/bin/olevba && echo "raise SystemExit(\"not isolated\")" >/usr/local/bin/subprocess.py &&
				exec python3 /usr/local/bin/nuntius-olevba' sh "${want%%|*}")
		[ "$(grep -oF -- "${want#*|}" <<<"$out")" = "${want#*|}" ] || fail "nuntius-olevba for [${want%%|*}]: ${out:0:300}"
	done
	pass "nuntius-olevba: an error after its time limit, for an olevba that was ended, and for a very long answer"
	health_cycle "$prefix-health" 0000000000000000 --cap-drop ALL
	stop_test "$prefix-stop" --cap-drop ALL
	;;
sogo)
	# sogod has no --help (it detaches and exits 0); sogo-tool loads the
	# same SOGo and SOPE libraries and prints its usage.
	out=$(docker run --rm --name "$prefix-smoke" --network none --cap-drop ALL "$ref" sogo-tool --help 2>&1)
	[[ $out == *"sogo-tool [-v|--verbose] [-h|--help] command"* ]] || fail "sogo-tool --help printed: ${out:0:400}"
	pass "smoke: sogo-tool --help prints its usage"
	print_packages
	check_config 10060:10060
	# sogod without a database and without any configuration (#5 plan,
	# Risks): it starts, loads every SOGo product, listens, and answers
	# GET /SOGo/ (healthy), while it logs that nobody can log in.
	start "$prefix-nodb" "${health_flags[@]}" --cap-drop ALL "$ref"
	wait_health "$prefix-nodb" healthy 60
	logs=$(docker logs "$prefix-nodb" 2>&1)
	for want in "version 5.12.13" "All products loaded" "listening on 127.0.0.1:20000" \
		"No authentication sources defined - nobody will be able to login"; do
		[[ $logs == *"$want"* ]] || {
			printf '%s\n' "$logs" | head -30 >&2
			fail "sogod's log lacks '$want'"
		}
	done
	echo "---- sogod's log without a database (first 16 lines)"
	printf '%s\n' "$logs" | head -16
	echo "----"
	pass "sogod runs as: $(docker exec "$prefix-nodb" id)"
	pass "sogod without a database: $(docker top "$prefix-nodb" -eo pid,user,comm | awk 'NR > 1 { printf "%s%s(%s)", s, $3, $2; s = ", " }') up, $(last_probe "$prefix-nodb")"
	docker rm -f "$prefix-nodb" >/dev/null
	health_cycle "$prefix-health" 0000000000000000 --cap-drop ALL
	stop_test "$prefix-stop" --cap-drop ALL
	;;
*)
	fail "unknown image $name"
	;;
esac
echo "image-test $name: all checks passed"
