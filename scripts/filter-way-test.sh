#!/bin/bash
# Test 30 (pklnx/nuntius#160): the way of a mail from the edge to the filter, with
# nothing but the operator's commands. Runs after scripts/agent-enrol-test.sh,
# against its running project $1, in the same directory and environment
# (NUNTIUS_OLEFY_IMAGE has the Python of the milter client).
#
#  1. The server has joined without the role filter: with the profile alone the filter
#     gate has no certificate and lets nothing in.
#  2. `server roles --add filter` and `server configure --filter-gate-ipv4`: control
#     issues both certificates, the agent writes them, the filter gate gets its proof
#     and opens, and the edge gate opens 7332 on edge-private.
#  3. A milter client on edge-private gets the filter's answer: 250 for a good mail,
#     554 for the test virus. Control knows the filter as healthy.
#  4. The DKIM key of a domain is in filter-data, for rspamd's group alone, and in no
#     other volume of the agent and no log.
#  5. rspamd stops: the way closes, the filter is not healthy, and the edge and the
#     store are.
#  6. `server roles --remove filter`: the edge gate closes 7332, the filter gate's
#     certificate is on the list, and the store gate's is not. Control forgets what
#     the server reported for the role.
#  7. The role comes back: the filter gate gets a new certificate and a mail goes
#     through again. Then the role goes for good: scripts/store-only-test.sh runs next.
#
# Postfix does not use the way yet. Only synthetic data under example.test; no mail
# leaves the machine.
set -euo pipefail

: "${1:?the Compose project of the enrolled server}"
export COMPOSE_PROJECT_NAME=$1 NUNTIUS_SERVER_NAME=mail-one
export COMPOSE_PROFILES=${COMPOSE_PROFILES:-control,edge,store}
[[ ,$COMPOSE_PROFILES, == *,filter,* ]] || COMPOSE_PROFILES+=,filter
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
edge=$(addr edge-gate edge-private)
# Most waits. Longer: the signatures of clamd, and a report that the filter is not healthy.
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
# milter <text|eicar>: the answer to that mail at the edge gate, or "down".
milter() {
	timeout 60 docker run --rm --pull never --network "${COMPOSE_PROJECT_NAME}_edge-private" --cap-drop ALL \
		--security-opt no-new-privileges:true --user 65534:65534 --read-only --entrypoint python3 -e PYTHONDONTWRITEBYTECODE=1 \
		-v "$here/testdata/filter:/test:ro" "$python_image" -c '
import sys
sys.path.insert(0, "/test")
import mails, milter
body = b"hello\r\n" if sys.argv[2] == "text" else b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR" + b"-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\r\n"
try:
    print(milter.ask(sys.argv[1], mails.text(body), port=7332, timeout=50)[0])
except (OSError, EOFError):
    print("down")' "$edge" "$1" 2>&1 || true
}
answers() { [[ $(milter "$1") == "$2"* ]]; }
filter_is() { # <t|f>: healthy, in the generation that control wants
	[ "$(control_sql "SELECT healthy AND a.generation = h.generation FROM desired_state_head h, agent_status a WHERE a.role = 'filter'")" = "$1" ]
}
# The log goes into a variable first: grep -q can end a pipe early (pipefail).
says() { # <service> <pattern>
	local log
	log=$(docker compose logs --no-log-prefix "$1" 2>&1) && grep -q -- "$2" <<<"$log"
}
revoked() { # <role of the gate>: how many of its certificates are revoked
	control_sql "SELECT count(*) FROM certificates WHERE purpose = 'gate' AND dns_name LIKE 'mail-one.$1.%' AND revoked_at IS NOT NULL"
}
warns() { [[ $(./nuntius server list 2>&1 >/dev/null) == *"so mail waits"* ]]; }
rest_healthy() {
	docker compose up -d --wait --wait-timeout 60 --no-build --pull never --no-deps edge-gate store-gate edge-postfix edge-dovecot store-dovecot agent &&
		pass "the edge, the store and the agent are healthy" || fail "the edge, the store or the agent is not healthy"
}

echo "---- 30: the profile alone"
docker compose up -d --no-build --pull never || die "the profile filter does not start"
until_ok "$limit" "the agent names both sides" says agent 'has the role filter, but control sends no bundle' || die "no message about the role"
got=$(milter text)
[ "$got" = down ] && pass "without the role on control there is no way" || fail "without the role a mail gets [$got]"

echo "---- 30: the role on control"
./nuntius dkim add example.test --selector one >/dev/null || die "dkim add"
./nuntius dkim activate example.test --selector one >/dev/null || die "dkim activate"
./nuntius server roles mail-one --add filter || die "server roles --add"
warns && pass "server list warns while the filter has no address" || fail "server list: $(./nuntius server list 2>&1)"
./nuntius server configure mail-one --filter-gate-ipv4 "$(addr filter-gate mesh)" || die "server configure"
until_ok 400 "the filter gate has its proof and listens" says filter-gate 'msg=listening listener=milter' || die "the filter gate does not listen"
until_ok "$limit" "a mail from the edge gets the filter's answer" answers text 250 || die "a mail gets [$(milter text)]"
got=$(milter eicar)
[[ $got == 554* ]] && pass "the test virus gets $got" || fail "the test virus gets [$got], want 554"
until_ok "$limit" "control knows the filter as healthy" filter_is t || fail "agent_status: $(control_sql "SELECT * FROM agent_status WHERE role = 'filter'")"
warns && fail "server list still warns" || pass "server list does not warn any more"

echo "---- 30: the keys"
docker compose stop agent # so that no file changes while it is read
mounts=()
for v in agent-identity agent-journal agent-staging edge-replica edge-gate-pki edge-dovecot postfix-config store-gate-pki store-dovecot filter-gate-pki filter-data; do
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
[ "$got" = /v/filter-data/filter.json ] && pass "no other volume of the agent has it" || fail "the key is in [$got]"
logs=$(docker compose logs --no-log-prefix 2>&1)
grep -qF -e "$key" <<<"$logs" && fail "the key is in a log" || pass "no log has it"
docker compose start agent

echo "---- 30: rspamd stops"
docker compose stop -t 2 filter-rspamd
until_ok "$limit" "the way closes" answers text down || fail "without rspamd a mail gets [$(milter text)]"
until_ok 240 "control knows the filter as not healthy" filter_is f || fail "the filter is healthy without rspamd"
rest_healthy
docker compose start filter-rspamd
until_ok "$limit" "with rspamd the way opens again" answers text 250 || fail "a mail gets [$(milter text)]"

echo "---- 30: the role goes"
before=$(revoked store) old=$(revoked filter)
./nuntius server roles mail-one --remove filter || die "server roles --remove"
[ "$(revoked filter)" = $((old + 1)) ] && [ "$(revoked store)" = "$before" ] && pass "only the filter gate's certificate is revoked" ||
	fail "revoked: $(revoked filter) of the filter gate, $(revoked store) of the store gate, before $before"
no_report() { [ "$(control_sql "SELECT count(*) FROM agent_status WHERE role = 'filter'")" = 0 ]; }
no_report && pass "control has no report of the role any more" || fail "control still has a report of the role"
until_ok "$limit" "the way closes" answers text down || fail "without the role a mail gets [$(milter text)]"
rest_healthy

echo "---- 30: the role comes back, and goes for good"
./nuntius server roles mail-one --add filter || die "server roles --add"
./nuntius server configure mail-one --filter-gate-ipv4 "$(addr filter-gate mesh)" || die "server configure"
until_ok "$limit" "with a new certificate a mail gets the filter's answer again" answers text 250 || die "with the role again a mail gets [$(milter text)]"
until_ok 240 "control knows the filter as healthy" filter_is t || fail "agent_status: $(control_sql "SELECT * FROM agent_status WHERE role = 'filter'")"
./nuntius server roles mail-one --remove filter || die "server roles --remove"
until_ok "$limit" "the way closes" answers text down || fail "without the role a mail gets [$(milter text)]"
no_report && pass "control has no report of the role any more" || fail "control still has a report of the role"
rest_healthy

[ "$failed" = 0 ] && echo "30 passed"
exit "$failed"
