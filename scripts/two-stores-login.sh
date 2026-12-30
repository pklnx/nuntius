#!/usr/bin/env bash
# Sourced by scripts/two-stores-mail.sh (test 29, pklnx/nuntius#7): mail programs from
# outside, on the published ports 465, 587, 993 and 995, with users on both stores.
#
#  1. A user of one store sends to a user of the other, on 465 and 587 [4]. While the
#     mail waits, its text is in Postfix's queue; once it is delivered, no volume of
#     the edge holds the text of any mail [13].
#  2. A wrong password gets 535, a sender address of somebody else 553, a recipient
#     at another server 450 4.7.1, and nothing of it stays in the queue [4].
#  3. Each user reads the own mail over IMAP and POP3. With POP3 switched off for a
#     mailbox, IMAP still works; switched on again, POP3 does too [5].
#  4. 50 users, 25 on each store, with 4 IMAP connections each [16]: all wait in IDLE,
#     then all read a mail at once. The memory and processes of every container on the
#     way are printed, not judged. It fails if a session is lost, a container runs out
#     of memory or restarts, or a limit is reached.

echo "---- 29: sending, from one store to the other [4]"
# hand_in <port> <user> <mail> <mailbox>: as accept, with a login.
hand_in() {
	local got more=${header:+$header$'\r\n'}
	got=$(smtp "$1" "$2" "$password" "MAIL FROM:<$2@example.test>" "RCPT TO:<$4@example.test>" DATA \
		"From: $2@example.test"$'\r\n'"Message-ID: <$3@probe.example.test>"$'\r\n'"Subject: subject_$3"$'\r\n'"$more"$'\r\n'"text_$3 is the text."$'\r\n.')
	id=$(sed -n 's/^250 2\.0\.0 Ok: queued as //p' <<<"$got")
	[ -n "$id" ] || fail "$2 cannot send to $4 on $1: $got"
}
# Docker makes a volume that does not exist, and an empty one holds no text.
docker volume inspect "${COMPOSE_PROJECT_NAME}"_{postfix-spool,edge-lmtp-temp,edge-vmail} >/dev/null || die "a volume of the edge has another name"
# edge_holding <word>: the files with it in every volume of the edge that sees mail.
edge_holding() {
	local out rc=0
	out=$(docker run --rm --pull never --network none --read-only --user 0:0 --entrypoint grep \
		-v "${COMPOSE_PROJECT_NAME}_postfix-spool:/postfix-spool:ro" -v "${COMPOSE_PROJECT_NAME}_edge-lmtp-temp:/edge-lmtp-temp:ro" \
		-v "${COMPOSE_PROJECT_NAME}_edge-vmail:/edge-vmail:ro" "$helper_image" -rlaF -D skip -- "$1" /postfix-spool /edge-lmtp-temp /edge-vmail 2>&1) || rc=$?
	[ "$rc" -le 1 ] && echo "$out" || echo "grep failed: $out"
}
store2 stop store-gate || die "stop store-gate"
word=$(random)
hand_in 465 alice "$word" bob
if [ -n "$id" ]; then
	waits "alice's mail for the other store" "$id" bob
	got=$(edge_holding "text_$word")
	[[ $got == /postfix-spool/*"$id" ]] && pass "the text of the mail that waits is in the queue: $got" || fail "the search finds the mail that waits in: [$got]"
fi
store2 up -d --no-deps --wait --wait-timeout 120 --no-build --pull never store-gate || die "store-gate does not come back"
if [ -n "$id" ]; then
	retried "alice's mail for the other store" "$id" bob
	lies "alice's mail for the other store" "$word" "store-two bob"
fi
last=$(random)
hand_in 587 bob "$last" alice
if [ -n "$id" ]; then
	sent "bob's mail for the other store" "$id" alice
	lies "bob's mail for the other store" "$last" "mail-one alice"
fi
header='X-Nuntius-Junk: yes'
hand_in 587 alice forged-user erin
header=
if [ -n "$id" ]; then
	sent "alice's mail with a forged mark" "$id" erin
	lies "alice's mail with a forged mark" forged-user "mail-one erin"
	in_folder "alice's mail with a forged mark" forged-user INBOX
fi
until_ok 60 "the queue is empty" queue_empty || fail "$(docker compose exec -T edge-postfix postqueue -p)"
# Every mail of this test has text_ in its text.
edge_empty() {
	got=$(edge_holding text_)
	[ -z "$got" ] && pass "no volume of the edge holds the text of a mail [13]" || fail "the edge holds the text of a mail in: $got"
}
edge_empty

echo "---- 29: what the sending ports refuse [4]"
for port in 465 587; do
	got=$(smtp "$port" alice wrong | grep '^[45]' || true)
	[[ $got == "535 "* ]] && pass "$port, a wrong password: $got" || fail "$port, a wrong password: want 535, got [$got]"
	# The mail for bob would arrive if the sender address were alice's (above).
	got=$(smtp "$port" alice "$password" "MAIL FROM:<mallory@other.test>" "RCPT TO:<bob@example.test>" | grep '^[45]' || true)
	[[ $got == "553 "* ]] && pass "$port, the sender address of another group: $got" || fail "$port, a foreign sender: want 553, got [$got]"
	refusals+=("553 bob@example.test")
	got=$(smtp "$port" alice "$password" "MAIL FROM:<alice@example.test>" "RCPT TO:<someone@elsewhere.test>" | grep '^[45]' || true)
	[[ $got == "450 4.7.1 "* ]] && pass "$port, a recipient at another server: $got" || fail "$port, a recipient at another server: want 450 4.7.1, got [$got]"
done
queue_empty && pass "nothing of it is in the queue" || fail "the queue: $(docker compose exec -T edge-postfix postqueue -p)"

echo "---- 29: reading, from both stores [5]"
# own_mail <server> <user> <mail>: the mailbox has just its mails, and that is the last.
own_mail() {
	local n got
	n=$(grep -cx "$1 $2" <<<"$(files)" || true)
	got=$(read_imap "$2")
	grep -q "^\* $n EXISTS" <<<"$got" && grep -q "^text_$3 is the text\." <<<"$got" &&
		pass "$2 has $n mails over IMAP and reads the last one" || fail "$2 over IMAP, want $n mails: $(tail -n 15 <<<"$got")"
	got=$(read_pop3 "$2" "$n")
	grep -q "^+OK $n " <<<"$got" && grep -q "^text_$3 is the text\." <<<"$got" &&
		pass "$2 has $n mails over POP3 and reads the last one" || fail "$2 over POP3, want $n mails: $(tail -n 15 <<<"$got")"
}
own_mail mail-one alice "$last"
own_mail store-two bob "$word"
./nuntius mailbox set bob@example.test --pop3=false >/dev/null || die "POP3 off"
in_force_now "both servers know that bob has no POP3"
got=$(read_pop3 bob)
grep -q '^-ERR \[AUTH\]' <<<"$got" && ! grep -q '^+OK Logged in' <<<"$got" && pass "POP3 is off for bob: $(grep -m 1 '^-ERR' <<<"$got")" || fail "POP3 is off for bob, but: $got"
imap_login bob && pass "bob still logs in over IMAP" || fail "IMAP for bob without POP3: $(read_imap bob)"
./nuntius mailbox set bob@example.test --pop3 >/dev/null || die "POP3 on"
until_ok 300 "POP3 is on again: bob logs in" pop3_login bob || fail "$(read_pop3 bob)"

echo "---- 29: memory for each session [16]"
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/edge-probe" ./tools/edge-probe || die "edge-probe"
# All 50 have alice's stored hash and so her password: this way creating them costs
# no Argon2id each. Ten at a time.
hash=$(control_sql "SELECT password_hash FROM mailboxes WHERE local_part = 'alice'")
targets=() places=()
for i in $(seq 0 49); do
	server=${stores[i % 2]}
	./nuntius mailbox add "load$i@example.test" --quota 1GiB --store "$server.store.nuntius.internal" --password-hash-stdin <<<"$hash" >/dev/null &
	targets+=(--target "load$i@example.test") places+=("$server load$i")
	[ $((i % 10)) != 9 ] || wait
done
[ "$(control_sql "SELECT count(*) FROM mailboxes WHERE local_part LIKE 'load%'")" = 50 ] || die "mailbox add load0 to load49"
./nuntius alias add load@example.test "${targets[@]}" >/dev/null || die "alias of 50"
in_force_now "both servers know the 50 mailboxes"
if bytes=1000000 accept load load@example.test; then
	all_sent() { [ "$(grep -c " $id: to=<load.* status=sent " <<<"$(postfix_log)")" = 50 ]; }
	until_ok 300 "a mail of 1 MB is delivered to all 50" all_sent || fail "$(postfix_log | grep " $id: " | tail -5)"
	lies "a mail of 1 MB for 50 mailboxes" load "${places[@]}"
fi
roles=("mail-one edge-dovecot 200" "mail-one nuntius-edge 200" "mail-one edge-gate 200" "mail-one store-gate 100" "mail-one store-dovecot 100"
	"store-two store-gate 100" "store-two store-dovecot 100")
declare -A id_of=() started=() cgroup=() held=() pids=()
# cg <role> <file> [key]: from the container's cgroup, or 0. After a restart it is a
# new one, so the figures count only while the container has not (state).
cg() { ${sudo:-} awk -v k="${3:-}" 'k == "" { print; exit } $1 == k { print $2 }' "/sys/fs/cgroup${cgroup[$1]}/$2" 2>/dev/null || echo 0; }
# look <moment>: what the kernel cannot take back from each container, so without the
# page cache, and its processes and threads.
look() {
	local role
	for role in "${roles[@]}"; do
		held[$role $1]=$(($(cg "$role" memory.current) - $(cg "$role" memory.stat file) + $(cg "$role" memory.stat shmem) - $(cg "$role" memory.stat slab_reclaimable)))
		pids[$role $1]=$(cg "$role" pids.current)
	done
}
state() { docker inspect -f '{{.State.StartedAt}} {{.State.Status}}' "${id_of[$1]}"; }
for role in "${roles[@]}"; do
	read -r server service _ <<<"$role"
	if [ "$server" = mail-one ]; then c=$(docker compose ps -q "$service"); else c=$(store2 ps -q "$service"); fi
	id_of[$role]=$c
	started[$role]=$(state "$role")
	cgroup[$role]=$(awk -F : '$1 == "0" { print $3 }' "/proc/$(docker inspect -f '{{.State.Pid}}' "$c")/cgroup")
done
since=$(now)
look before
for role in "${roles[@]}"; do [ "${held[$role before]}" -gt 0 ] || fail "${role% *}: its memory cannot be read"; done
coproc CLIENTS { "$tmp/edge-probe" -mode mail-clients -addr "$EDGE_IPV4:993" -ca "$tmp/ca.pem" -server-name mail.example.org \
	-user load@example.test -count 50 -sessions 4 2>"$tmp/clients.log"; }
clients=$CLIENTS_PID
# Moved, not copied: bash drops its own with the coprocess, and while it still holds
# them the client never sees the end of its input.
exec 7<&"${CLIENTS[0]}"- 8>&"${CLIENTS[1]}"-
# step <line> <pattern of the answer> <what>. After a lost session the client is gone,
# and writing to it would end this script.
lost=
step() {
	local got=
	[ -z "$lost" ] || return 0
	echo "$1" >&8
	IFS= read -r -t 240 got <&7 || true
	[[ $got =~ ^$2$ ]] && pass "$3: $got" || { lost=1 && fail "$3: got [$got] $(tail -n 5 "$tmp/clients.log")"; }
}
step "$password" 'idle sessions=200 .*' "200 sessions of 50 users wait in IDLE"
look idle
step fetch 'fetched sessions=200 bytes=2[0-9]{8}' "all 200 read the mail at once"
look fetched
step end 'ended sessions=200' "no session was lost"
exec 7<&- 8>&-
wait "$clients" || true
restarted=
for role in "${roles[@]}"; do
	[ "$(state "$role")" != "${started[$role]}" ] || continue
	restarted+="[$role]"
	fail "${role% *} has ended during the load; its last log lines:"
	docker logs --tail 15 "${id_of[$role]}" 2>&1
done
mib() { awk -v b="$1" 'BEGIN { printf "%.1f", b / 1048576 }'; }
echo "memory in MiB, $(uname -m): server, container, sessions | held before, in IDLE, after the mail | KiB for each session in IDLE | highest with page cache, limit | processes before, in IDLE"
for role in "${roles[@]}"; do
	n=${role##* }
	[[ $restarted != *"[$role]"* ]] || continue
	echo "memory: $role | $(mib "${held[$role before]}") $(mib "${held[$role idle]}") $(mib "${held[$role fetched]}") | $(((held[$role idle] - held[$role before]) / n / 1024)) | $(mib "$(cg "$role" memory.peak)") $(mib "$(cg "$role" memory.max)") | ${pids[$role before]} ${pids[$role idle]}"
	got="$(cg "$role" memory.events oom_kill) $(cg "$role" pids.events max)"
	[ "$got" = "0 0" ] || fail "${role% *}: killed for memory, or refused a process: $got times"
done
got=$({ docker compose logs --no-log-prefix --since "$since" && store2 logs --no-log-prefix --since "$since"; } 2>&1 |
	grep -Ei '(limit|cap)[^ ]* .*reached|Maximum number of connections' || true)
[ -z "$got" ] || fail "a limit is reached: $(tail -n 5 <<<"$got")"
[ -n "$got$restarted" ] || pass "no limit is reached"
edge_empty
