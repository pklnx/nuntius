#!/bin/bash
# Test 30 (pklnx/nuntius#160): no mail reaches a mailbox past the filter, on the whole
# template with nothing but the operator's commands. Runs after
# scripts/agent-enrol-test.sh, which has joined the server with the role filter, against
# its running project $1, in the same directory and environment (NUNTIUS_OLEFY_IMAGE has
# the Python of the client). Every mail comes from outside to a published port.
#
#  1. On 25, 465 and 587 a good mail arrives, and the test virus gets 554. Control knows
#     the filter as healthy.
#     A copy of the one from port 25 is in the quarantine, with its reason (pklnx/nuntius#167);
#     none of those with a login or of the filter gate's own test virus.
#  2. The DKIM key of a domain is in filter-data, for rspamd's group alone, and in no
#     other volume of the agent or rspamd and no log.
#     The same key signs what comes with a login: a mail from 465 and one from 587 have a
#     good signature (tools/dkim-probe, with the DNS record that the operator got), one from
#     25 with the same From line has none, and its sender, which nothing confirms, is in
#     X-Nuntius-Sender. That mail uses an address of ours without a proof, so it is in the
#     folder Junk; one from another domain is in the inbox (pklnx/nuntius#165).
#  3. Each of the five parts of the way is stopped: rspamd, clamd, olefy (then only Office
#     files wait), the filter gate and the edge gate. No port takes a mail, none refuses
#     one for good, and the rest of the server is healthy. After the start the mail that
#     waited at its sender arrives, once.
#  4. A start in the wrong order, Postfix first and ClamAV last: the mail waits until the
#     last part is there.
#  5. `server roles --remove filter`: mail waits, `server list` says so, and the filter
#     gate's certificate is on the list, the store gate's is not. Control forgets what the
#     server reported for the role.
#  6. The role comes back. Without `server configure --filter-gate-ipv4` mail still waits
#     and `server list` still says so; with it the mail arrives. The role stays:
#     scripts/store-only-test.sh runs next.
#
# Only synthetic data under example.test; no mail leaves the machine.
set -euo pipefail

: "${1:?the Compose project of the enrolled server}"
export COMPOSE_PROJECT_NAME=$1 NUNTIUS_SERVER_NAME=mail-one
here=$(cd "$(dirname "$0")" && pwd)
. "$here/testdata/store-only/lib.sh"
failed=0
pass() { echo "pass 30: $*"; }
fail() {
	echo "FAIL 30: $*" >&2
	[ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::test 30: $*"
	failed=1
}
die() {
	fail "$*"
	docker compose ps -a >&2
	docker compose logs --no-log-prefix --tail 40 agent nuntius edge-gate filter-gate filter-rspamd >&2
	exit 1
}

config=$(docker compose --profile '*' config --format json)
addr() { jq -r --arg s "$1" --arg n "$2" '.services[$s].networks[$n].ipv4_address' <<<"$config"; }
helper_image=$(jq -r '.services["groupware-memcached"].image' <<<"$config")
python_image=$(jq -r '.services["filter-olefy"].image' <<<"$config")
to=filtered@example.test
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
# Most waits. Longer: a report that the filter is not healthy.
limit=150

until_ok() { # <seconds> <what> <command...>
	local end=$((SECONDS + $1)) what=$2 from=$SECONDS
	shift 2
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 1
	done
	pass "$what (after $((SECONDS - from)) s)"
}
# client <arguments of send.py>: from the host's network to the published ports. The
# password goes in over stdin.
client() {
	docker run --rm -i --pull never --network host --cap-drop ALL --security-opt no-new-privileges:true --user 65534:65534 \
		--read-only --entrypoint python3 -e PYTHONDONTWRITEBYTECODE=1 -v "$here/testdata/filter:/test:ro" "$python_image" /test/send.py "$@" 2>&1
}
once() { client once "${EDGE_IPV4:?}" "$@" <<<"$to $password" || true; } # <port> <mail> <id>
takes() { [[ $(once "$@") == "250 2.0.0 "* ]]; }
# count <id>: how often the mailbox has that mail.
count() {
	docker compose exec -T -u 61143:61143 store-dovecot doveadm search -u "$to" mailbox '*' header message-id "<$1@probe.example.test>" 2>/dev/null | wc -l
}
arrived() { [ "$(count "$1")" -ge 1 ]; }
queue_empty() { local q; q=$(docker compose exec -T edge-postfix postqueue -j) && [ -z "$q" ]; }
arrives_once() { # <what> <id>
	until_ok 60 "$1 arrives" arrived "$2" && until_ok 60 "nothing more is on its way" queue_empty || { fail "$1 does not arrive"; return; }
	[ "$(count "$2")" -eq 1 ] && pass "$1 is there once" || fail "$1 is there $(count "$2") times"
}
# puts_off <when> <mail>: no port takes that mail, and none refuses it for good.
puts_off() {
	local port got
	for port in 25 465 587; do
		got=$(once "$port" "$2" "refused-$port")
		# On the ports of mail programs the login, or TLS before it, can fail already.
		if [[ $got == "451 4.7.1 "* || $port != 25 && $got == "454 4."* ]]; then
			pass "$1, port $port: $got"
		else
			fail "$1, port $port answers [$got], want 451"
		fi
	done
}
# A sender with a queue keeps trying in the background: waiting <mail> <id>. taken waits
# until Postfix has its mail.
sender= tmp=$(mktemp -d)
trap '[ -z "$sender" ] || kill "$sender" 2>/dev/null; rm -rf "$tmp"' EXIT
waiting() {
	client queue "$EDGE_IPV4" "$1" "$to" "$2" </dev/null >"$tmp/sender" &
	sender=$!
	until_ok 30 "$2 waits at its sender" grep -q ": 451 " "$tmp/sender" || die "$2 does not wait: $(<"$tmp/sender")"
}
taken() { # <what> <id>
	until_ok "$limit" "$1 is taken" grep -q "^$2 " "$tmp/sender" || die "$1 is not taken: $(tail -n 3 "$tmp/sender")"
	wait "$sender" || fail "the sender of $2 failed"
	sender=
	arrives_once "$1" "$2"
}
up() { docker compose up -d --no-build --pull never --no-deps "$@" || die "$* does not start"; }
filter_is() { # <t|f>: healthy, in the generation that control wants
	[ "$(control_sql "SELECT healthy AND a.generation = h.generation FROM desired_state_head h, agent_status a WHERE a.role = 'filter'")" = "$1" ]
}
revoked() { # <role of the gate>: how many of its certificates are revoked
	control_sql "SELECT count(*) FROM certificates WHERE purpose = 'gate' AND dns_name LIKE 'mail-one.$1.%' AND revoked_at IS NOT NULL"
}
warns() { [[ $(./nuntius server list 2>&1 >/dev/null) == *"so mail waits"* ]]; }
healthy() { # <service...>
	docker compose up -d --wait --wait-timeout 90 --no-build --pull never --no-deps "$@" && pass "healthy: $*" || fail "one of these is not healthy: $*"
}

echo "---- 30: mail through the filter"
record=$(./nuntius dkim add example.test --selector one) || die "dkim add"
record=$(grep -o '"[^"]*"' <<<"$record" | tr -d '"\n')
./nuntius dkim activate example.test --selector one >/dev/null || die "dkim activate"
./nuntius mailbox add "$to" --quota 1GiB --password-stdin <<<"$password" || die "mailbox add"
for port in 25 465 587; do
	until_ok "$limit" "port $port takes a mail" takes "$port" text "good-$port" || die "port $port: $(once "$port" text again)"
	arrives_once "the mail from port $port" "good-$port"
	got=$(once "$port" eicar "virus-$port")
	[ "$got" = "554 5.7.1 this mail contains a virus" ] && pass "the test virus on port $port: $got" || fail "the test virus on port $port gets [$got]"
	arrived "virus-$port" && fail "the test virus is in the mailbox" || true
done
until_ok "$limit" "control knows the filter as healthy" filter_is t || fail "agent_status: $(control_sql "SELECT * FROM agent_status WHERE role = 'filter'")"
warns && fail "server list says that mail waits" || pass "server list says nothing about the filter"

echo "---- 30: the copy of a refused mail"
refused=$tmp/refused
one_copy() { ./nuntius quarantine list >"$refused" 2>&1 && [ "$(grep -c virus "$refused")" = 1 ]; }
until_ok 60 "one refused mail is in the list, the one from port 25" one_copy || fail "quarantine list: $(<"$refused")"
got=$(./nuntius quarantine show "$(awk '/virus/ { print $1; exit }' "$refused")" 2>&1 || true)
[[ $got == *"Reason:"*"virus: "* && $got == *"virus-25@probe.example.test"* ]] && pass "it has its reason and its header" || fail "quarantine show: [$got]"

echo "---- 30: the signature"
(cd "$here/.." && CGO_ENABLED=0 go build -trimpath -o "$tmp/dkim-probe" ./tools/dkim-probe) || die "build dkim-probe"
# whole <id>: the mail in the mailbox, as it went over the wire.
whole() {
	docker compose exec -T -u 61143:61143 store-dovecot doveadm fetch -u "$to" text mailbox '*' header message-id "<$1@probe.example.test>" |
		sed -e 1d -e 's/\r$//' -e 's/\f//g' -e 's/$/\r/'
}
# signs <port>: a new mail has one good signature. rspamd reads the key within seconds.
signs() {
	local id="signed-$1-$SECONDS"
	takes "$1" text "$id" && until_ok 60 "the mail $id arrives" arrived "$id" && got=$(whole "$id" | "$tmp/dkim-probe" verify "$record") && [ "$got" = "example.test one good" ]
}
got=
for port in 465 587; do
	until_ok "$limit" "a mail from port $port has a good signature" signs "$port" || fail "the signatures of a mail from port $port: [$got]"
done
takes 25 text unsigned && until_ok 60 "a mail from port 25 arrives" arrived unsigned || fail "port 25 does not take a mail"
got=$(whole unsigned | "$tmp/dkim-probe" verify "$record")
[ -z "$got" ] && pass "without a login it has no signature" || fail "a mail from port 25 is signed: $got"
got=$(whole unsigned | grep -i '^X-Nuntius-Sender:' | tr -d '\r' || true)
[ "$got" = "X-Nuntius-Sender: sender@elsewhere.test" ] && pass "its sender is not confirmed: $got" || fail "X-Nuntius-Sender of a mail from port 25: [$got]"

echo "---- 30: the folder Junk"
# folder <id>: where the mail is.
folder() {
	docker compose exec -T -u 61143:61143 store-dovecot sh -c 'for box in INBOX Junk; do
		[ -z "$(doveadm search -u "$1" mailbox "$box" header message-id "<$2@probe.example.test>" 2>/dev/null)" ] || echo "$box"; done' _ "$to" "$1"
}
got=$(folder unsigned)
[ "$got" = Junk ] && pass "a mail from outside with an address of ours is in Junk" || fail "a mail from outside with an address of ours is in [$got]"
got=$(whole unsigned | grep -i '^X-Nuntius-[JR]' | tr -d '\r' || true)
[[ $got == *"X-Nuntius-Junk: yes"* && $got == *"X-Nuntius-Reason: own address not confirmed ("* ]] && pass "its header says why" || fail "the header of the mail in Junk: [$got]"
takes 25 foreign foreign && until_ok 60 "a mail with an address of others arrives" arrived foreign || fail "port 25 does not take a mail from another domain"
got=$(folder foreign)
[ "$got" = INBOX ] && pass "counter-proof: a mail with an address of others is in the inbox" || fail "a mail with an address of others is in [$got]"
got=$(folder good-587)
[ "$got" = INBOX ] && pass "a mail from port 587 with the same address is in the inbox" || fail "a mail from port 587 is in [$got]"

echo "---- 30: the keys"
docker compose stop agent # so that no file changes while it is read
mounts=()
for v in agent-identity agent-journal agent-staging edge-replica edge-gate-pki edge-dovecot postfix-config store-gate-pki store-dovecot filter-gate-pki filter-data rspamd-data; do
	mounts+=(--mount "type=volume,src=${COMPOSE_PROJECT_NAME}_$v,dst=/v/$v,readonly,volume-nocopy")
done
look() { # <user:group> <script> [argument]: in a container with the agent's volumes
	docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true --user "$1" --group-add 61143 \
		--read-only --entrypoint sh "${mounts[@]}" "$helper_image" -c "$2" _ "${3:-}" 2>&1
}
got=$(look 11333:11333 'stat -c "%a %u:%g" /v/filter-data /v/filter-data/filter.json' || true)
[ "$got" = $'750 65532:11333\n440 65532:11333' ] && pass "filter.json: ${got//$'\n'/, }" || fail "filter.json: [$got]"
# The first line of the key, as filter.json has it.
key=$(look 11333:11333 'cat /v/filter-data/filter.json' | jq -r '.dkim_keys[0].private_key' | sed -n 2p) || key=
[ "${#key}" = 64 ] && pass "rspamd's user reads the key of example.test" || die "no key in filter.json"
got=$(look 65533:65533 'cat /v/filter-data/filter.json >/dev/null' || true)
[[ $got == *"ermission denied"* ]] && pass "another user cannot read it" || fail "another user: [$got]"
got=$(look 65532:11333 'grep -rlF -e "$1" /v || true' "$key")
[ "$got" = /v/filter-data/filter.json ] && pass "no other volume of the agent or rspamd has it" || fail "the key is in [$got]"
logs=$(docker compose logs --no-log-prefix 2>&1)
grep -qF -e "$key" <<<"$logs" && fail "the key is in a log" || pass "no log has it"
docker compose start agent

rest=(edge-postfix edge-dovecot store-gate store-dovecot agent)
for part in "filter-rspamd text" "filter-clamd text" "filter-olefy docx" "filter-gate text" "edge-gate text"; do
	read -r part mail <<<"$part"
	echo "---- 30: without $part"
	docker compose stop -t 2 "$part"
	puts_off "without $part" "$mail"
	waiting "$mail" "away-$part"
	case $part in
	filter-olefy) takes 25 text no-office && arrives_once "a mail without an Office file" no-office || fail "without olefy a plain mail gets [$(once 25 text again)]" ;;
	filter-rspamd) until_ok 240 "control knows the filter as not healthy" filter_is f || fail "the filter is healthy without rspamd" ;;
	esac
	if [ "$part" = edge-gate ]; then healthy "${rest[@]}"; else healthy edge-gate "${rest[@]}"; fi
	docker compose start "$part"
	taken "with $part again the mail that waited" "away-$part"
done

echo "---- 30: a start in the wrong order"
parts=(edge-postfix edge-gate filter-gate filter-rspamd filter-olefy filter-clamd)
docker compose stop -t 2 "${parts[@]}"
up edge-postfix
healthy edge-postfix
puts_off "Postfix alone" text
waiting docx order
for part in "${parts[@]:1:4}"; do
	up "$part"
	got=$(once 25 text early)
	[[ $got == "451 4.7.1 "* ]] && pass "also with $part: $got" || fail "with $part, but without ClamAV, a mail gets [$got]"
done
up filter-clamd
taken "with the last part the mail that waited" order

echo "---- 30: the role goes"
before=$(revoked store) old=$(revoked filter)
./nuntius server roles mail-one --remove filter || die "server roles --remove"
[ "$(revoked filter)" = $((old + 1)) ] && [ "$(revoked store)" = "$before" ] && pass "only the filter gate's certificate is revoked" ||
	fail "revoked: $(revoked filter) of the filter gate, $(revoked store) of the store gate, before $before"
no_report() { [ "$(control_sql "SELECT count(*) FROM agent_status WHERE role = 'filter'")" = 0 ]; }
no_report && pass "control has no report of the role any more" || fail "control still has a report of the role"
no_filter() { [[ $(docker compose logs --no-log-prefix edge-gate 2>&1 | grep 'applied generation' | tail -n 1) == *'filter="no filter"'* ]]; }
until_ok "$limit" "the edge gate has no filter" no_filter || fail "the edge gate still has a filter"
warns && pass "server list says that mail waits" || fail "server list: $(./nuntius server list 2>&1)"
puts_off "without the role" text
waiting text role
healthy edge-gate "${rest[@]}"

echo "---- 30: the role comes back"
./nuntius server roles mail-one --add filter || die "server roles --add"
in_force() {
	[ "$(control_sql "SELECT h.published_revision = h.data_revision AND (SELECT bool_and(a.successful_generation = h.generation) FROM agent_status a)
		FROM desired_state_head h")" = t ]
}
until_ok "$limit" "the server runs the publication with the role" in_force || fail "$(control_sql "SELECT * FROM agent_status")"
warns && pass "without the address of its filter gate server list still says that mail waits" || fail "server list: $(./nuntius server list 2>&1)"
puts_off "without the address of the filter gate" text
./nuntius server configure mail-one --filter-gate-ipv4 "$(addr filter-gate mesh)" || die "server configure"
taken "with the address the mail that waited" role
until_ok 240 "control knows the filter as healthy" filter_is t || fail "agent_status: $(control_sql "SELECT * FROM agent_status WHERE role = 'filter'")"
warns && fail "server list still says that mail waits" || pass "server list says nothing about the filter any more"
healthy edge-gate filter-gate filter-rspamd filter-clamd filter-olefy "${rest[@]}"

[ "$failed" = 0 ] && echo "30 passed"
exit "$failed"
