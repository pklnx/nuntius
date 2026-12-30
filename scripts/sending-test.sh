#!/bin/bash
# Test 31 (pklnx/nuntius#163): mail to other servers, on the whole template with the real
# filter and the operator's commands. Runs after scripts/filter-way-test.sh against its
# running project $1, in the same directory and environment.
#
# The server outside is a container behind a network interface of its own on this host
# (198.51.100.2 and 2001:db8:31::2), so that a mail leaves the machine's Docker networks
# as on a real server. A stand-in answers in place of edge-unbound and filter-unbound.
# Nothing reaches another machine.
#
#  1. While sending is off, a mail to another server is put off at RCPT.
#  2. With `domain sending on` it arrives, over TLS, from EDGE_IPV4, and its signature is
#     good with the DNS record that the operator got (tools/dkim-probe, which shares
#     nothing with rspamd), and not with the record of another key. A connection over IPv6 comes
#     from EDGE_IPV6. (Postfix itself does not use IPv6 here, because EDGE_IPV6 is a
#     documentation address; TestOtherServers has that.)
#  3. A mail from outside cannot be delivered: the notice goes to the sender whom SPF
#     confirms, and nobody hears about the mail of one who is not confirmed.
#  4. An alias leads to a mailbox here and to another server (pklnx/nuntius#166). A mail
#     from outside arrives at both, outside with a return address of the mail name; a
#     notice to that address reaches the first sender; a user's mail keeps its sender. A
#     mail that shows an address of ours without a proof arrives here, and not outside.
#  5. A server refuses connections: `nuntius status` counts the mail, and warns when it
#     has waited for more than an hour. For that the time in the last report is set back.
#
# tools/edge-postfix-probe has all other rules of the way out, with the same Postfix.
# Needs Docker, Compose, Go, jq, and root or sudo for the interface.
set -euo pipefail

: "${1:?the Compose project of the enrolled server}"
export COMPOSE_PROJECT_NAME=$1 NUNTIUS_SERVER_NAME=mail-one
here=$(cd "$(dirname "$0")" && pwd)
. "$here/testdata/store-only/lib.sh"
failed=0
pass() { echo "pass 31: $*"; }
fail() {
	echo "FAIL 31: $*" >&2
	[ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::test 31: $*"
	failed=1
}
config=$(docker compose --profile '*' config --format json)
image() { jq -r --arg s "$1" '.services[$s].image' <<<"$config"; }
postfix_image=$(image edge-postfix) python_image=$(image filter-olefy)
net=${NUNTIUS_SUBNET4:-172.29} names=$1-test31-names server=$1-test31-outside link=nuntius-t31
tmp=$(mktemp -d)
cleanup() {
	docker rm -f "$names" "$server" >/dev/null 2>&1 || true
	sudo ip link del "$link" 2>/dev/null || true
	docker compose start edge-unbound filter-unbound store-gate agent >/dev/null 2>&1 || true
	rm -rf "$tmp"
}
trap cleanup EXIT
die() {
	fail "$*"
	docker compose ps -a >&2
	docker compose logs --no-log-prefix --tail 40 agent nuntius edge-postfix nuntius-edge filter-rspamd >&2
	docker logs --tail 40 "$names" >&2 || true
	exit 1
}
until_ok() { # <seconds> <what> <command...>
	local end=$((SECONDS + $1)) what=$2 from=$SECONDS
	shift 2
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || return 1
		sleep 1
	done
	pass "$what (after $((SECONDS - from)) s)"
}
helper=(docker run --rm -i --pull never --cap-drop ALL --security-opt no-new-privileges:true --user 65534:65534 --read-only
	-e PYTHONDONTWRITEBYTECODE=1 -v "$here/testdata/sending:/test:ro" --entrypoint python3)
ann=ann@sending.test
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
send() { # <port> <sender> <recipient> <subject> [<address in From>]
	"${helper[@]}" --network host "$python_image" /test/send.py "${EDGE_IPV4:?}" "$@" <<<"$ann $password" 2>&1 || true
}
# mails <pattern>: the mails at the server outside, as "from <sender> <address> <tls|plain> mail <recipient> <size>".
mails() { docker logs "$server" 2>&1 | grep -E '^(from|mail) ' | paste -d ' ' - - | grep -E -- "$1" || true; }
arrived() { [ -n "$(mails "$1")" ]; }
postfix() { docker compose exec -T edge-postfix "$@"; }
queue_empty() { local q; q=$(postfix postqueue -j) && [ -z "$q" ]; }
in_force() {
	[ "$(control_sql "SELECT h.published_revision = h.data_revision AND (SELECT bool_and(a.successful_generation = h.generation) FROM agent_status a)
		FROM desired_state_head h")" = t ]
}

echo "---- 31: another server, and names"
(cd "$here/.." && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/probe" ./tools/edge-postfix-probe &&
	CGO_ENABLED=0 go build -trimpath -o "$tmp/dkim-probe" ./tools/dkim-probe) || die "build"
chmod 755 "$tmp"
probe=(docker run -d --pull never --cap-drop ALL --security-opt no-new-privileges:true --user 65534:65534 --read-only --tmpfs /tmp:mode=1777
	--sysctl net.ipv4.ip_unprivileged_port_start=0 -v "$tmp/probe:/probe:ro" --entrypoint /probe)
"${probe[@]}" --name "$server" --network none --sysctl net.ipv6.conf.default.disable_ipv6=0 "$postfix_image" -mode smtp -addr :25 >/dev/null || die "the server outside"
pid=$(docker inspect -f '{{.State.Pid}}' "$server")
inside() { sudo nsenter -t "$pid" -n ip "$@"; }
sudo ip link add "$link" type veth peer name "$link-o" && sudo ip link set "$link-o" netns "$pid" &&
	sudo ip addr add 198.51.100.1/24 dev "$link" && sudo ip -6 addr add 2001:db8:31::1/64 dev "$link" && sudo ip link set "$link" up &&
	inside addr add 198.51.100.2/24 dev "$link-o" && inside -6 addr add 2001:db8:31::2/64 dev "$link-o" && inside link set "$link-o" up &&
	inside route add default via 198.51.100.1 && inside -6 route add default via 2001:db8:31::1 || die "the interface"
docker compose stop -t 2 edge-unbound filter-unbound || die "stop the resolvers"
# rspamd asks for the name servers of arpa to see whether its resolver works.
# A client on this host comes from EDGE_IPV4, or from the gateway of edge-public.
zone=$(jq -nc --arg net "$net" --arg edge "$EDGE_IPV4" '{"outside.test MX": ["mx.outside.test"], "mx.outside.test A": ["198.51.100.2"], "mx.outside.test AAAA": ["2001:db8:31::2"],
	"confirmed.test A": ["198.51.100.2"], "confirmed.test TXT": ["v=spf1 ip4:\($edge) ip4:\($net).0.0/16 -all"],
	"unconfirmed.test A": ["198.51.100.2"], "unconfirmed.test TXT": ["v=spf1 ip4:203.0.113.9 -all"],
	"closed.test A": ["198.51.100.1"], "arpa NS": ["a.example.test"]}')
"${probe[@]}" --name "$names" --network "${COMPOSE_PROJECT_NAME}_edge-private" --ip "$net.2.53" "$postfix_image" -mode dns -addr :53 "$zone" >/dev/null &&
	docker network connect --ip "$net.5.53" "${COMPOSE_PROJECT_NAME}_filter-private" "$names" || die "the names"

echo "---- 31: the switch"
{
	./nuntius domain add sending.test --group ci && ./nuntius mailbox add "$ann" --quota 1GiB --password-stdin <<<"$password"
} >/dev/null || die "domain and mailbox"
record=$(./nuntius dkim add sending.test --selector one) || die "dkim add"
record=$(grep -o '"[^"]*"' <<<"$record" | tr -d '"\n')
./nuntius dkim activate sending.test --selector one >/dev/null || die "dkim activate"
until_ok 150 "the server runs the publication with the domain" in_force || die "publication"
is_off() { got=$(send 587 "$ann" someone@outside.test off); [[ $got == "450 4.7.1 "*"sending to other servers is off for this domain"* ]]; }
until_ok 60 "sending is off" is_off || fail "while sending is off: [$got]"
./nuntius domain sending on sending.test || die "domain sending on"
leaves() { got=$(send "$1" "$ann" someone@outside.test "leaves-$1"); [[ $got == "250 "* ]]; }
until_ok 150 "a mail to another server is taken" leaves 587 || die "with sending on: [$got]"
until_ok 60 "it arrives, over TLS and from $EDGE_IPV4" arrived "^from $ann $EDGE_IPV4 tls mail someone@outside.test " || fail "at the server outside: [$(mails .)]"
judge() { docker exec "$server" /usr/bin/cat /tmp/last | sed 's/\r*$/\r/' | "$tmp/dkim-probe" verify "$1"; }
got=$(judge "$record")
[ "$got" = "sending.test one good" ] && pass "its signature: $got" || fail "its signature: [$got]"
other=$("$tmp/dkim-probe" keys one sending.test | jq -r '.[0].record')
got=$(judge "$other")
[[ $got == "sending.test one "* && $got != *good ]] && pass "counter-proof: with the record of another key: $got" || fail "with another key: [$got]"
two() { [ "$(mails . | wc -l)" -ge 2 ]; }
leaves 465 && until_ok 60 "one from 465 arrives too" two || fail "from 465: [$got]"
postfix_id=$(docker compose ps -q edge-postfix)
got=$("${helper[@]}" --network "container:$postfix_id" "$python_image" /test/send.py 2001:db8:31::2 25 six@sending.test someone@outside.test six 2>&1 </dev/null || true)
arrived "^from six@sending.test ${EDGE_IPV6:?} plain " && pass "over IPv6 a mail comes from $EDGE_IPV6" || fail "over IPv6: [$got], [$(mails six@)]"

echo "---- 31: notices to senders outside"
docker compose stop -t 2 store-gate || die "stop the store gate"
ids=()
for from in info@confirmed.test info@unconfirmed.test; do
	got=$(send 25 "$from" "$ann" notice)
	[[ $got == "250 2.0.0 Ok: queued as "* ]] || die "a mail from $from: [$got]"
	ids+=("${got##* }")
done
both_wait() { [ "$(postfix postqueue -j | grep -c '"queue_name": "deferred"')" = 2 ]; }
until_ok 60 "both mails wait" both_wait || die "$(postfix postqueue -j)"
# As if both were too old.
postfix postsuper -f "${ids[0]}" -f "${ids[1]}" && postfix postqueue -f || die "postsuper"
until_ok 60 "the queue is empty" queue_empty || fail "$(postfix postqueue -p)"
got=$(mails '^from - ' | awk '{ print $6 }' | xargs)
[ "$got" = info@confirmed.test ] && pass "only the confirmed sender gets a notice" || fail "notices went to [$got]"
got=$(docker exec "$server" /usr/bin/cat /tmp/last)
grep -q "^<$ann>: the server of the mailbox was not reached" <<<"$(sed -e ':a' -e 'N;$!ba' -e 's/\r//g' -e 's/\n    */ /g' <<<"$got")" && ! grep -Eq "$net\.|\.internal" <<<"$got" &&
	pass "it says why, and nothing of the networks here" || fail "the notice: $got"
docker compose start store-gate || die "start the store gate"

echo "---- 31: an alias that leads to another server"
team=team@sending.test
./nuntius alias add "$team" --target "$ann" --add-external other@outside.test || die "alias add"
until_ok 150 "the server runs the publication with the alias" in_force || die "publication"
# Until now control does not know the name of the mail server.
got=$(send 25 info@confirmed.test "$team" early)
[[ $got == "450 4.7.1 "*"cannot be forwarded now"* ]] && pass "without a mail name the mail waits: $got" || fail "without a mail name: [$got]"
mail_name=mail.example.org
NUNTIUS_HOSTNAME=$mail_name docker compose up -d --wait --wait-timeout 90 --no-build --pull never --no-deps nuntius || die "nuntius with a mail name"
here_too() { [ "$(docker compose exec -T -u 61143:61143 store-dovecot doveadm search -u "$ann" mailbox '*' header message-id "<$1@probe.example.test>" 2>/dev/null | wc -l)" = 1 ]; }
forwarded() { got=$(send 25 info@confirmed.test "$team" forwarded); [[ $got == "250 "* ]]; }
until_ok 60 "a mail from outside to the alias is taken" forwarded || die "to the alias: [$got]"
until_ok 60 "it arrives outside with a return address of $mail_name" arrived "^from SRS0=[a-z2-7]+=[a-z2-7]+=confirmed\.test=info@${mail_name//./\\.} $EDGE_IPV4 tls mail other@outside.test " || die "outside: [$(mails .)]"
until_ok 60 "and here" here_too forwarded || fail "the mail is not in the mailbox"
back=$(mails '^from SRS0=' | awk 'END { print $2 }')
notices() { mails '^from - .* mail info@confirmed.test ' | wc -l; }
before=$(notices)
one_more() { [ "$(notices)" -gt "$before" ]; }
got=$(send 25 "" "$back" returned postmaster@outside.test)
[[ $got == "250 "* ]] && until_ok 60 "a notice to it reaches the first sender" one_more || fail "a notice to $back: [$got]"
got=$(send 25 info@confirmed.test "$back" direct)
[[ $got == "550 5.7.1 "*"takes only failure notices"* ]] && pass "any other mail to it is refused: $got" || fail "a mail to $back: [$got]"
got=$(send 587 "$ann" "$team" own)
[[ $got == "250 "* ]] && until_ok 60 "a user's mail to the alias keeps its sender" arrived "^from $ann $EDGE_IPV4 tls mail other@outside.test " || fail "from a user: [$got]"
got=$(judge "$record")
[ "$got" = "sending.test one good" ] && pass "and its signature: $got" || fail "its signature: [$got]"
until_ok 60 "the queue is empty" queue_empty || fail "$(postfix postqueue -p)"
outside=$(mails ' mail other@outside.test ' | wc -l) before=$(notices)
got=$(send 25 info@confirmed.test "$team" forged "$ann")
[[ $got == "250 "* ]] || die "a mail that shows $ann: [$got]"
until_ok 60 "a mail that shows an address of ours arrives here" here_too forged || fail "it is not in the mailbox"
until_ok 60 "the queue is empty" queue_empty || fail "$(postfix postqueue -p)"
[ "$(mails ' mail other@outside.test ' | wc -l)" = "$outside" ] && pass "it does not go outside" || fail "a mail that shows $ann without a proof went to another server"
one_more && docker exec "$server" /usr/bin/cat /tmp/last | tr -d '\r' | grep -q "^<$team>: not forwarded: the filter has a doubt" &&
	pass "its sender hears why" || fail "no notice about it at the sender"

echo "---- 31: no connection"
got=$(send 587 "$ann" someone@closed.test closed)
[[ $got == "250 "* ]] || die "a mail to closed.test: [$got]"
status() { got=$(./nuntius status 2>&1); }
counted() { status; grep -q 'waits for other servers: *1, the oldest for ' <<<"$got" && [ "$(control_sql "SELECT outside_mails, no_connection, unreached_servers FROM mail_status")" = "1|1|1" ]; }
until_ok 240 "nuntius status counts it" counted || fail "nuntius status: $got; $(control_sql "SELECT * FROM mail_status"); $(postfix postqueue -j)"
grep -q "there is no connection to" <<<"$got" && fail "it warns too early: $got" || true
docker compose stop -t 2 agent || die "stop the agent"
docker compose exec -T postgres sh -c 'PGPASSWORD=$POSTGRES_PASSWORD psql -h /var/run/postgresql -U nuntius -d nuntius -Atqc "$1"' _ \
	"UPDATE mail_status SET outside_oldest = outside_oldest - interval '61 min'" || die "set the time back"
status
grep -q "no mail gets out: there is no connection to 1 other server, and the oldest mail waits for 1 h " <<<"$got" && pass "after an hour it warns: $(grep 'no mail gets out' <<<"$got")" ||
	fail "after an hour: $got"
docker compose start agent || die "start the agent"
postfix postsuper -d ALL deferred >/dev/null 2>&1 || true
until_ok 60 "the queue is empty" queue_empty || fail "$(postfix postqueue -p)"

./nuntius domain sending off sending.test || die "domain sending off"
until_ok 150 "sending is off again" is_off || fail "after sending off: [$got]"
# The real resolvers again, for what runs after this.
docker rm -f "$names" >/dev/null
docker compose up -d --wait --wait-timeout 90 --no-build --pull never --no-deps edge-unbound filter-unbound store-gate agent edge-postfix || fail "the services do not come back"
[ "$failed" = 0 ] && echo "31 passed"
exit "$failed"
