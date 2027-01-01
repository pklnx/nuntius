#!/usr/bin/env bash
# The load of 50 active mailboxes, for a server of the size that all limits follow from:
# 12 GiB and 2 vCPU with all roles (pklnx/nuntius#168). It does not run in CI: the
# full form needs a machine of that size and a second one that sends.
#
#   scripts/target-load-test.sh full <ssh host> [<address>]
#   scripts/target-load-test.sh short
#
# Run it in the directory of an installation that is up, takes mail and has a certificate, on a
# server that you throw away. It refuses if there is another domain than its own. It adds the domain on.example.test with 50 mailboxes and leaves
# them and their mail there. No mail goes to another server. The load comes from <ssh host>, which
# needs only python3, to <address> (else EDGE_IPV4 of .env). `short` sends from this machine.
#
# Step       full    short  What happens
#  0         2 min   10 s   nothing. Then one mail of each kind, which must get the answer that is right for it
#  1         2 min   20 s   50 users log in with 4 connections each, from one address, and stay
#  2         10 min  60 s   60 mails a minute from outside, small ones, documents, 5 to 25 MB, viruses and
#                           junk, 10 from users, and 20 users read
#  3         3 min   30 s   the same, and clamd loads its signatures again
#  4         3 min   60 s   the same, three mails of 99 MiB with very many links, and 20 users send 10 MB each
#  5         up to 5 min    until all mail is there
#
# It fails if a mail is missing, there twice or in a wrong mailbox, a virus arrives, a mail program is lost, a container was ended or
# started again, or a log says that a limit was reached. Only `full` also judges the host and the time:
# MemAvailable stays above 1 GiB; half of the logins within 10 s; in step 2 mail up to 1 MB
# within 60 s, half of it within 10 s. Larger mail waits for its turn at the filter gate.
#
#   EDGE_PROBE            tools/edge-probe for the sending machine; without it Go builds it
#   TARGET_LOAD_SECONDS   the seconds of steps 0 to 4, for `short`
#   TARGET_LOAD_ANYWAY    1: run although the installation has other domains
#   TARGET_LOAD_LEAVE_OUT 1: the sender leaves one mail out. The test must name it.
set -euo pipefail
source=$(cd "$(dirname "$0")/.." && pwd)
form=${1:-} from=${2:-}
seconds=120,120,600,180,180
case $form in
full) [ -n "$from" ] || { echo "full needs the machine that sends" >&2; exit 2; } ;;
short) seconds=${TARGET_LOAD_SECONDS:-10,20,60,30,60} from= ;;
*) echo "usage: target-load-test.sh full <ssh host> [<address>] | short" >&2; exit 2 ;;
esac
cpus=$(getconf _NPROCESSORS_ONLN) memory=$(awk '/^MemTotal:/ { print int($2 / 1024) }' /proc/meminfo)
echo "this host: $(uname -m), $cpus CPUs, $memory MiB, Linux $(uname -r), swap $(awk '/^SwapTotal:/ { print int($2 / 1024) }' /proc/meminfo) MiB, $(date -u +%F)"
if [ "$form" = full ] && { [ "$cpus" != 2 ] || [ "$memory" -gt 12800 ] || [ "$(wc -l </proc/swaps)" -gt 1 ]; }; then
	echo "target-load-test: no judgement here: it needs a host with 2 CPUs, at most 12.5 GiB and no swap" >&2
	exit 2
fi
[ -x ./nuntius ] && [ -f docker-compose.yml ] && [ -f .env ] || { echo "run it in the directory of the installation" >&2; exit 2; }
domains=$(./nuntius domain list </dev/null) || { echo "the domains of this installation cannot be read" >&2; exit 2; }
others=$(awk 'NR > 1 && $1 != "on.example.test" { print $1 }' <<<"$domains")
if [ -n "$others" ] && [ "${TARGET_LOAD_ANYWAY:-}" != 1 ]; then
	echo "target-load-test: somebody may use this installation: it has the domain $(head -n 1 <<<"$others"). The test leaves 50 mailboxes here that cannot be deleted, and other mail waits behind its mail. To run it all the same: TARGET_LOAD_ANYWAY=1" >&2
	exit 2
fi
address=${3:-${EDGE_IPV4:-$(sed -n 's/^EDGE_IPV4=//p' .env)}}

failed=0
pass() { echo "ok   $*"; }
fail() { echo "FAIL $*"; failed=$((failed + 1)); }
die() { echo "FAIL $*" >&2; exit 1; }
there() { if [ -n "$from" ]; then ssh -o BatchMode=yes -o ServerAliveInterval=20 "$from" "$(printf '%q ' "$@")"; else "$@"; fi; }
tmp=$(mktemp -d) sampler= away=
cleanup() {
	[ -z "$sampler" ] || kill "$sampler" 2>/dev/null || true
	[ -z "$away" ] || there rm -rf "$away" || true
	rm -rf "$tmp"
}
trap cleanup EXIT
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# ---- the mailboxes, and the sender ----

password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
./nuntius group add load >/dev/null 2>&1 || true
./nuntius domain add on.example.test --group load >/dev/null 2>&1 || true
# All have the first one's stored hash and so its password.
box() { ./nuntius mailbox add "$1" --quota 5GiB "$2" <<<"$3" >/dev/null 2>&1 || ./nuntius mailbox set "$1" "$2" <<<"$3" >/dev/null; }
box load0@on.example.test --password-stdin "$password" || die "no mailbox load0"
hash=$(docker compose exec -T postgres psql -U nuntius -d nuntius -Atqc "SELECT m.password_hash FROM mailboxes m JOIN domains d ON d.id = m.domain_id WHERE d.name = 'on.example.test' AND m.local_part = 'load0'")
for i in $(seq 49); do box "load$i@on.example.test" --password-hash-stdin "$hash" || die "no mailbox load$i"; done

mkdir "$tmp/load"
cp "$source"/scripts/testdata/filter/{load,mails,ordinary}.py "$tmp/load/"
if [ -n "${EDGE_PROBE:-}" ]; then cp "$EDGE_PROBE" "$tmp/load/edge-probe"; else
	(cd "$source" && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/load/edge-probe" ./tools/edge-probe)
fi
# The certificate that the server shows is the one that the mail programs trust.
openssl s_client -connect "${EDGE_IPV4:-$(sed -n 's/^EDGE_IPV4=//p' .env)}:993" -showcerts </dev/null 2>/dev/null | sed -n '/BEGIN CERT/,/END CERT/p' >"$tmp/load/ca.pem" || true
name=$(openssl x509 -in "$tmp/load/ca.pem" -noout -ext subjectAltName | sed -n 's/^ *DNS:\([^,]*\).*/\1/p') || die "port 993 shows no certificate"
away=$(there mktemp -d)
tar -C "$tmp/load" -c . | there tar -C "$away" -x

# ---- what is watched: every container, and the host ----

# "held" is what the kernel cannot take back, so without the page cache.
declare -A id=() started=() ended=()
: >"$tmp/files"
while read -r service c; do
	id[$service]=$c
	group=/sys/fs/cgroup$(awk -F : '$1 == "0" { print $3 }' "/proc/$(docker inspect -f '{{.State.Pid}}' "$c")/cgroup")
	echo "$service $group" >>"$tmp/files"
done < <(docker compose ps --format '{{.Service}} {{.ID}}' | sort)
[ -s "$tmp/files" ] || die "nothing runs here"
files=()
while read -r _ group; do files+=("$group/memory.current" "$group/memory.stat"); done <"$tmp/files"
state() { docker inspect -f '{{.State.StartedAt}} {{.State.Status}} {{.RestartCount}}' "${id[$1]}"; }
# killed <service>: how often a process was ended for memory, and refused.
killed() { cat "$(awk -v s="$1" '$1 == s { print $2 }' "$tmp/files")"/{memory,pids}.events 2>/dev/null | awk '$1 == "oom_kill" { k = $2 } $1 == "max" { m = $2 } END { print k + 0, m + 0 }'; }
sample() { # <step>: "<step> <cgroup or host> <bytes>"
	awk -v step="$1" '
		FNR == 1 { g = FILENAME; sub(/\/[^\/]*$/, "", g) }
		FILENAME ~ /meminfo$/ { if ($1 == "MemAvailable:") printf "%s host %.0f\n", step, $2 * 1024; next }
		FILENAME ~ /current$/ { held[g] = $1; next }
		$1 == "file" || $1 == "slab_reclaimable" { held[g] -= $2 }
		$1 == "shmem" { held[g] += $2 }
		END { for (g in held) printf "%s %s %.0f\n", step, g, held[g] }' /proc/meminfo "${files[@]}" 2>/dev/null >>"$tmp/samples" || true
}
# mark <step>: the time, the CPU's (busy, idle, taken by other guests), and how long somebody waited for CPU, disk and memory.
mark() {
	echo "$1 $(date +%s) $(awk '/^cpu / { print $2 + $3 + $4 + $7 + $8, $5 + $6, $9 }' /proc/stat) $({ grep -h some /proc/pressure/{cpu,io,memory} 2>/dev/null || printf 'total=0\n%.0s' 1 2 3; } | sed 's/.*total=//' | paste -sd ' ')" >>"$tmp/marks"
	echo "$1" >"$tmp/step"
}
disk() { df --output=used -BM "$(docker info -f '{{.DockerRootDir}}')" 2>/dev/null | tail -1 | tr -dc 0-9; }
for s in "${!id[@]}"; do started[$s]=$(state "$s") ended[$s]=$(killed "$s"); done
since=$(now) disk=$(disk)
mark 0
while sleep 2; do sample "$(<"$tmp/step")"; done &
sampler=$!

# ---- the load ----

echo "---- the load, in steps of $seconds seconds, from ${from:-this machine} to $address"
ahead=0 reload=
# Nothing in this loop may read stdin: that is what the sender says.
while IFS= read -r line; do
	echo "$line" >>"$tmp/sent"
	case $line in
	clock\ *) ahead=$(awk -v t="${line#* }" -v n="$(date +%s.%N)" 'BEGIN { printf "%.1f", t - n }') ;;
	step\ *)
		echo "$(date +%T) $line"
		mark "${line#step }"
		if [ "$line" = "step 3" ]; then
			reload=$(now)
			docker compose exec -T filter-clamd sh -c "printf 'zRELOAD\0' | nc -U -q 1 -w 3 /tmp/clamd.sock" </dev/null >/dev/null || fail "clamd was not told to load its signatures"
		fi
		;;
	fail\ *) fail "${line#fail }" ;;
	imap\ idle*)
		echo "$line"
		[ "$form" = short ] || awk -v l="$line" 'BEGIN { sub(/.*median=/, "", l); exit !(l + 0 <= 10) }' || fail "half of the logins needed more than 10 s"
		;;
	mail*) ;;
	*) echo "     $line" | cut -c1-240 ;;
	esac
done < <(there python3 "$away/load.py" run "$address" "$name" "$away/ca.pem" "$away/edge-probe" "$seconds" ${TARGET_LOAD_LEAVE_OUT:+leave-out} <<<"$password" 2>"$tmp/errors")
grep -qx end "$tmp/sent" || fail "the sender has ended before the end: $(tail -n 5 "$tmp/errors")"
asked=$(sed -n 's/^reads //p' "$tmp/sent") seen=$(grep -c '^imap fetched' "$tmp/sent" || true)
[ "$seen" = "$asked" ] && pass "the mail programs have read $seen times" || fail "the mail programs have read $seen times, want ${asked:-an answer}"
for i in $(seq 150); do
	queue=$(docker compose exec -T edge-postfix postqueue -p) || true
	[[ $queue != *"queue is empty"* ]] || break
	sleep 2
done
[[ $queue == *"queue is empty"* ]] || fail "mail still waits in the queue: $(tail -n 5 <<<"$queue")"
mark end
kill "$sampler" && wait "$sampler" 2>/dev/null || true
sampler=

# ---- the judgement ----

docker compose exec -T -u 61143:61143 store-dovecot sh -c 'for i in $(seq 0 49); do
	doveadm -f tab fetch -u "load$i@on.example.test" "mailbox date.saved.unixtime hdr.message-id" mailbox "*" all | sed "1d; s/^/load$i@on.example.test	/"; done' >"$tmp/there" || fail "the mailboxes cannot be read"
python3 "$tmp/load/load.py" judge "$tmp/sent" "$tmp/there" "$ahead" ${from:+times} || failed=$((failed + 1))

for s in "${!id[@]}"; do
	[ "$(state "$s")" = "${started[$s]}" ] || fail "$s has ended or was started again: before ${started[$s]}, now $(state "$s")"
	[ "$(killed "$s")" = "${ended[$s]}" ] || fail "$s: processes ended for memory, and refused: $(killed "$s"), before ${ended[$s]}"
done
docker compose logs --since "$since" >"$tmp/log" 2>&1
# The lines of docs/operations/larger-server.md, "Is a limit reached?", and of the filter.
reached='process_limit \([0-9]+\) reached|has reached its process limit|the connection cap is reached|(concurrency|rate) limit exceeded|sending limit reached|Maximum number of connections|Insufficient system storage|kept its place too long|too many copies at once'
got=$(grep -E "$reached" "$tmp/log" || true)
[ -z "$got" ] && pass "no log says that a limit was reached" || fail "a limit was reached, $(wc -l <<<"$got") lines: $(head -n 5 <<<"$got" | cut -c1-300)"
[ -z "$reload" ] || { grep -q 'Database correctly reloaded' <<<"$(docker compose logs --since "$reload" filter-clamd 2>&1)" && pass "clamd has loaded its signatures again"; } || fail "clamd has not loaded its signatures again"
echo "     mails that waited too long for their place at the filter: $(grep -c 'no place for a large mail in time' "$tmp/log" || true); Dovecot's log process (pklnx/nuntius#61): $(grep -c 'invalid service_fd' "$tmp/log" || true) lines about service_fd, $(grep -c 'blocking on log write' "$tmp/log" || true) about a wait"
echo "     the disk has $(($(disk) - disk)) MiB more"

available=$(awk '$2 == "host" && $1 != "0" && (!n || $3 < n) { n = $3 } END { printf "%.0f", n / 1048576 }' "$tmp/samples")
if [ "$form" = short ] || [ "$memory" -lt 11264 ]; then echo "     MemAvailable was at least $available MiB (not judged on this host)"
elif [ "$available" -ge 1024 ]; then pass "MemAvailable was at least $available MiB"
else fail "MemAvailable fell to $available MiB, want 1024"; fi

printf '\nThe host in each step: CPU in use, CPU taken by other guests, and the part of the time in which something waited for CPU, disk and memory\n\n| Step | Seconds | CPU | Other guests | Waits for CPU | Disk | Memory |\n|---|---:|---:|---:|---:|---:|---:|\n'
awk 'NR > 1 { t = $2 - at; all = $3 + $4 + $5 - busy - idle - other
		if (t > 0 && all > 0) printf "| %s | %d | %.0f %% | %.0f %% | %.0f %% | %.0f %% | %.0f %% |\n", step, t, 100 * ($3 - busy) / all, 100 * ($5 - other) / all, ($6 - c) / t / 1e4, ($7 - d) / t / 1e4, ($8 - m) / t / 1e4 }
	{ step = $1; at = $2; busy = $3; idle = $4; other = $5; c = $6; d = $7; m = $8 }' "$tmp/marks"
grep -q some /proc/pressure/cpu 2>/dev/null || echo "(This kernel does not count who waits: the last three columns say nothing. psi=1 at its start can switch that on.)"
printf '\nMemory in MiB: the most that each container held in each step, without the page cache; the highest value with it since the start of the container\n\n| Container | 0 | One of each kind | 1 | 2 | 3 | 4 | 5 | With page cache | Limit | Held of the limit |\n|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|\n'
while read -r service group; do
	echo "$service $group $(cat "$group/memory.peak" "$group/memory.max" 2>/dev/null | paste -sd ' ')"
done <"$tmp/files" | awk 'NR == FNR { if (!(($1, $2) in most) || $3 > most[$1, $2]) most[$1, $2] = $3; next }
	{ printf "| %s |", $1; top = 0
		n = split("0 kinds 1 2 3 4 5", steps, " ")
		for (i = 1; i <= n; i++) { v = most[steps[i], $2]; if (v > top) top = v; printf v ? " %.0f |" : " - |", v / 1048576 }
		printf " %.0f | %.0f | %.0f %% |\n", $3 / 1048576, $4 / 1048576, ($4 > 0) ? 100 * top / $4 : 0 }' "$tmp/samples" -
echo
[ "$failed" = 0 ] || { echo "FAIL target-load-test: $failed failures" >&2; exit 1; }
echo "ok   target-load-test: $form"
