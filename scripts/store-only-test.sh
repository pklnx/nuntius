#!/usr/bin/env bash
# Test 28 (pklnx/nuntius#45): a second server with the role store alone,
# control's outage, and a server that loses its agent's volumes and rejoins. Runs after scripts/agent-enrol-test.sh, against its running
# and enrolled project $1 with the server mail-one, in the same directory and
# environment. The second server is another Compose project of the same
# docker-compose.yml (scripts/testdata/store-only).
#
#  1. The store server starts with the services agent, store-dovecot and store-gate
#     and joins through its own store gate and the first project's mesh.
#  2. Counter-proof: with its agent stopped before `server configure`, its store
#     stays `joining`, although control has published it and the first server
#     runs that publication. With the agent started it becomes `active`.
#  3. A mailbox on it gets mail and a login through the first server's edge; the
#     mail is encrypted on this store and not on the other one.
#  4. Control, its database and its gate are stopped and both agents restarted: mail
#     and logins go on, on both stores. After control's start, disabling a
#     mailbox takes effect, and so does enabling it again, and a new mailbox
#     reaches the store server.
#  5. The first server's agent loses its four volumes and rejoins
#     (pklnx/nuntius#12), with nothing but the commands of
#     docs/operations/agent.md and with Postfix stopped: no other volume changes,
#     old mail is readable, new mail arrives, and a mailbox that was disabled
#     meanwhile cannot log in any more.
#  6. No container restarted by itself or ran out of memory; the tokens and the
#     password are in no log, no argument and no environment.
#
# The store server is removed at the end, also after a failure: its gate must leave
# the mesh before the first project can go down. Control keeps store-two as an
# active store without a server behind it, so nothing may rely on the placement
# of mailboxes or on healthy servers after this test. Only synthetic data under
# example.test; no mail leaves the machine.
set -euo pipefail

: "${1:?the Compose project of the enrolled server}"
export COMPOSE_PROJECT_NAME=$1 NUNTIUS_SERVER_NAME=mail-one
. "$(dirname "$0")/testdata/store-only/lib.sh"
docs=$(cd "$(dirname "$0")/.." && pwd)/docs/operations/agent.md
store2() { store_server store-two 41 "$@"; }
failed=0
pass() { echo "pass 28: $*"; }
fail() {
	echo "FAIL 28: $*" >&2
	[ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::test 28: $*"
	failed=1
}
die() {
	fail "$*"
	exit 1
}
tmp=$(mktemp -d)
cleanup() {
	local rc=$?
	set +e
	if [ "$rc" != 0 ]; then
		store2 ps -a >&2
		store2 logs --no-log-prefix --tail 60 >&2
		docker compose logs --no-log-prefix --tail 40 agent nuntius edge-gate control-gate >&2
	fi
	store2 down --volumes --timeout 10 >/dev/null 2>&1 || rc=1
	rm -f "$tmp/token" "$tmp/rejoin" "$tmp/kept" "$tmp/logs" token
	rmdir "$tmp"
	exit "$rc"
}
trap cleanup EXIT

config=$(docker compose --profile '*' config --format json)
helper_image=$(jq -r '.services["groupware-memcached"].image' <<<"$config")
edge=$(jq -r '.services["edge-dovecot"].networks["edge-private"].ipv4_address' <<<"$config")
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')

# until_ok <seconds> <what> <command...>: repeats the command until it is true.
until_ok() {
	local end=$((SECONDS + $1)) what=$2 from=$SECONDS
	shift 2
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || { fail "$what: not within the limit"; return 1; }
		sleep 1
	done
	pass "$what (after $((SECONDS - from)) s)"
}
# client <script> <arguments...>: bash in a container on the edge's network;
# the password goes in over stdin.
client() {
	timeout 90 docker run --rm -i --pull never --network "${COMPOSE_PROJECT_NAME}_edge-private" --cap-drop ALL \
		--security-opt no-new-privileges:true --user 65534:65534 --read-only --entrypoint bash "$helper_image" -c "$1" _ \
		"${@:2}" <<<"$password" 2>&1 || true
}
# deliver <mailbox> <subject>: LMTP to edge Dovecot.
deliver() {
	client 'exec 3<>"/dev/tcp/$1/24" || exit 0; shift
		reply() { while IFS= read -r -t 40 l <&3; do echo "${l%$'"'\r'"'}"; [[ $l =~ ^[0-9]{3}\  ]] && return; done; exit 0; }
		reply; for c in "$@"; do printf "%s\r\n" "$c" >&3; reply; done' "$edge" \
		"LHLO probe.example.test" "MAIL FROM:<sender@example.test>" "RCPT TO:<$1@example.test>" DATA \
		"Subject: $2"$'\r\n\r\n'"plain text of $2"$'\r\n.' QUIT
}
# imap <mailbox> <command...>: a login through edge Dovecot, then the commands.
imap() {
	client 'read -r pw; exec 3<>"/dev/tcp/$1/143" || exit 0; user=$2; shift 2
		read -r -t 10 l <&3
		n=0; for c in "LOGIN $user@example.test $pw" "$@" LOGOUT; do
			n=$((n + 1)); printf "a%s %s\r\n" "$n" "$c" >&3
			while IFS= read -r -t 40 l <&3; do echo "${l%$'"'\r'"'}"; [[ $l == "a$n "* ]] && break; done
		done' "$edge" "$@"
}
delivered() { grep -q '^250 2\.0\.0 .*Saved' <<<"$(deliver "$1" "$2")"; }
reads() { grep -q "plain text of $2" <<<"$(imap "$1" "SELECT INBOX" "FETCH 1:* BODY.PEEK[TEXT]")"; }
login_is() { grep -q "^a1 $2" <<<"$(imap "$1")"; }
# mail_works <when>: a delivery and a login on both stores.
mail_works() {
	local m
	for m in bob carol; do
		if delivered "$m" "$1-$m" && reads "$m" "$1-$m"; then
			pass "$1: mail and a login for $m"
		else
			fail "$1: $m: $(deliver "$m" again) $(imap "$m" "SELECT INBOX")"
		fi
	done
}
store_is() { [ "$(./nuntius server list 2>/dev/null | awk '$1 == "store-two" { print $3 }')" = "$1" ]; }
store2_says() { grep -q -- "$1" <<<"$(store2 logs --no-log-prefix --since "$since" agent 2>&1)"; }
first_says() { grep -q -- "$1" <<<"$(docker compose logs --no-log-prefix --since "$since" agent 2>&1)"; }
sql_is() { [ "$(control_sql "$1" 2>/dev/null)" = "$2" ]; }
now() { date -u +%Y-%m-%dT%H:%M:%S.%NZ; }

echo "---- 28: the override"
# compose.yml repeats store-gate's command: it must be the template's with nothing
# but the mesh addresses changed.
gate_command() { jq -r '.services["store-gate"].command | join(" ")'; }
mesh4=${NUNTIUS_SUBNET4:-172.29}.8 mesh6=${NUNTIUS_SUBNET6:-fd7c:3b9e:5a21}:8::
want=$(COMPOSE_PROFILES=store NUNTIUS_SUBNET4=10.41 NUNTIUS_SUBNET6=fd7c:3b9e:5b41 docker compose config --format json | gate_command |
	sed "s/10\.41\.8\.40/$mesh4.41/g; s/10\.41\.8\./$mesh4./g; s/fd7c:3b9e:5b41:8::40/${mesh6}41/g; s/fd7c:3b9e:5b41:8::/$mesh6/g")
got=$(store2 config --format json | gate_command)
[ -n "$got" ] && [ "$got" = "$want" ] && pass "store-gate has the template's command with the first server's mesh" ||
	fail "scripts/testdata/store-only/compose.yml is not the template's store-gate: [$got], want [$want]"

echo "---- 28: a store server joins"
since=$(now)
store2 up -d --no-build --pull never || die "the store server does not start"
got=$(store2 ps -a --format '{{.Service}}' | sort | xargs)
[ "$got" = "agent store-dovecot store-gate" ] && pass "its services: $got" || fail "its services are [$got]"
(umask 077 && ./nuntius server add store-two --roles store >"$tmp/token") || die "server add"
store2 exec -T agent nuntius agent token <"$tmp/token" || die "agent token"
until_ok 60 "it has joined through its store gate" store2_says 'msg=enrolled' || die "no join"

echo "---- 28: without its agent the store stays joining"
store2 stop agent
./nuntius server configure store-two --store-gate-ipv4 "$(store_server_gate 41)" || die "server configure"
# The signal that control had its chance: the publication with this store is out,
# the first server runs it, and has then reported once more. Every agent reports
# at the same interval, so this store's agent would have done so too.
until_ok 120 "the first server runs the publication with the new store" sql_is "
	SELECT h.published_revision = h.data_revision AND bool_and(a.healthy AND a.successful_generation = h.generation)
	FROM desired_state_head h, agent_status a JOIN servers s ON s.id = a.server_id
	WHERE s.name = 'mail-one' GROUP BY h.published_revision, h.data_revision" t || die "no publication"
reported="SELECT max(a.received_at) FROM agent_status a JOIN servers s ON s.id = a.server_id WHERE s.name = 'mail-one'"
last=$(control_sql "$reported") || die "no report"
until_ok 120 "the first server has reported once more" sql_is "SELECT ($reported) > '$last'" t || die "no further report"
store_is joining && pass "the store is joining" || fail "without its agent: $(./nuntius server list 2>/dev/null)"
sql_is "SELECT count(*) FROM agent_status a JOIN servers s ON s.id = a.server_id WHERE s.name = 'store-two'" 0 &&
	pass "it has reported nothing" || fail "the stopped agent has reported"
since=$(now)
store2 start agent
until_ok 240 "with its agent the store becomes active" store_is active || die "the store never became active"
until_ok 60 "its agent is ready" store2_says 'agent: ready' || true
store2 up -d --wait --wait-timeout 120 --no-build --pull never && pass "each of its services is healthy" || die "not every service of the store server is healthy"
./nuntius server list 2>/dev/null

echo "---- 28: mail on both stores"
./nuntius mailbox add bob@example.test --store store-two.store.nuntius.internal --quota 1GiB --password-stdin <<<"$password" || die "mailbox add"
./nuntius mailbox add carol@example.test --store mail-one.store.nuntius.internal --quota 1GiB --password-stdin <<<"$password" || die "mailbox add"
until_ok 120 "LMTP to the edge reaches the store server" delivered bob first || die "$(deliver bob again)"
until_ok 60 "IMAP through the edge reads the mail there" reads bob first || die "$(imap bob "SELECT INBOX")"
until_ok 120 "a mailbox on the first server works too" delivered carol first || die "$(deliver carol again)"
# files: the mail files of bob and how many of them are not encrypted.
files='find /srv/vmail -path "*/bob/Maildir/*" -type f \( -path "*/new/*" -o -path "*/cur/*" \) | {
	n=0 plain=0; while read -r f; do n=$((n + 1)); head -c 7 "$f" | grep -q CRYPTED || plain=$((plain + 1)); done; echo "$n $plain"; }'
got=$(store2 exec -T -u 61143:61143 store-dovecot sh -c "$files")
[[ $got =~ ^[1-9][0-9]*\ 0$ ]] && pass "the mail is encrypted on the store server" || fail "bob's files on the store server and the plain ones: $got"
got=$(docker compose exec -T -u 61143:61143 store-dovecot sh -c "$files")
[ "$got" = "0 0" ] && pass "the first server's store does not have it" || fail "bob's files on the first server: $got"

echo "---- 28: control is away"
docker compose stop nuntius control-gate postgres
docker compose stop agent
store2 stop agent
since=$(now) # after both stops: only the new processes count
docker compose start agent
store2 start agent
until_ok 60 "without control the first server's new agent asks in vain" first_says 'agent: not ready' || true
until_ok 60 "without control the store server's new agent asks in vain" store2_says 'agent: not ready' || true
mail_works outage
docker compose start postgres nuntius control-gate
until_ok 120 "control is back, the first server's agent is ready" first_says 'agent: ready' || true
until_ok 120 "control is back, the store server's agent is ready" store2_says 'agent: ready' || true
if first_says 'msg=enrolled' || store2_says 'msg=enrolled'; then fail "a restarted agent joined again"; else pass "both agents kept their identity"; fi
for m in bob carol; do
	./nuntius mailbox set "$m@example.test" --state disabled || die "mailbox set"
	until_ok 180 "after the outage: disabled, $m cannot log in" login_is "$m" 'NO \[AUTHENTICATIONFAILED\]' || fail "$(imap "$m")"
	./nuntius mailbox set "$m@example.test" --state active || die "mailbox set"
	until_ok 120 "active again, $m can log in" login_is "$m" OK || fail "$(imap "$m")"
done
mail_works recovery
# Only the store server's agent can bring a new mailbox to its Dovecot.
./nuntius mailbox add dave@example.test --store store-two.store.nuntius.internal --quota 1GiB --password-stdin <<<"$password" || die "mailbox add"
until_ok 120 "a new mailbox reaches the store server after the outage" delivered dave new || fail "$(deliver dave again)"

echo "---- 28: a server without its agent's volumes rejoins"
# documented <command>: runs a command of the docs, which must stand there as a line
# of its own, with this project's name in the place of `nuntius`.
documented() {
	grep -qxF -- "$1" < <(sed 's/^ *//' "$docs") || die "not in docs/operations/agent.md: $1"
	eval "${1//nuntius_agent-/${COMPOSE_PROJECT_NAME}_agent-}" || die "$1"
}
# kept: every volume of this project but the agent's four, with its creation time.
kept() {
	docker volume ls --quiet --filter "label=com.docker.compose.project=$COMPOSE_PROJECT_NAME" | grep -v "^${COMPOSE_PROJECT_NAME}_agent-" |
		xargs docker volume inspect -f '{{.Name}} {{.CreatedAt}}' | sort
}
# roles <role...>: these roles of the first server report healthy at the current
# publication. The rejoin deletes the old reports.
roles() {
	sql_is "SELECT count(*) FROM agent_status a JOIN servers s ON s.id = a.server_id, desired_state_head h
		WHERE s.name = 'mail-one' AND a.role IN ('$(sed "s/ /','/g" <<<"$*")') AND a.healthy AND a.generation = h.generation" $#
}
valid="SELECT encode(c.serial, 'hex') FROM certificates c JOIN servers s ON s.id = c.server_id WHERE s.name = 'mail-one' AND c.revoked_at IS NULL"
old=$(control_sql "$valid" | sed "s/.*/'&'/" | paste -sd, -)
[ -n "$old" ] || die "the first server has no certificate"
kept >"$tmp/kept"
grep -q "^${COMPOSE_PROJECT_NAME}_store-mail " "$tmp/kept" || die "no volume of the mail: $(<"$tmp/kept")"
documented 'docker compose stop edge-postfix'
got=$(documented 'docker volume ls --quiet --filter name=_agent-' | grep "^${COMPOSE_PROJECT_NAME}_agent-" | xargs)
want=$(printf "${COMPOSE_PROJECT_NAME}_agent-%s " identity journal staging token)
[ "$got " = "$want" ] && pass "the docs find the agent's four volumes" || fail "the agent's volumes are [$got]"
documented 'docker volume ls --quiet --filter name=_store-mail' | grep -qx "${COMPOSE_PROJECT_NAME}_store-mail" && pass "and the volume of the mail" || fail "store-mail is not listed"
got=$(documented 'docker compose exec -T store-dovecot find /srv/vmail -type f -print -quit')
[[ $got == /srv/vmail/* ]] && pass "and a file of the mail" || fail "find prints [$got]"
since=$(now)
documented 'docker compose rm --stop --force agent'
documented 'docker volume rm nuntius_agent-identity nuntius_agent-journal nuntius_agent-staging nuntius_agent-token'
documented 'docker compose up -d --no-build agent'
until_ok 60 "the new agent waits for a token" first_says 'not enrolled: give this server its token' || die "$(docker compose logs --tail 20 agent 2>&1)"
got=$(docker compose ps --services --status running)
grep -qx edge-postfix <<<"$got" && fail "the agent's start has started Postfix again" || pass "Postfix stays stopped"
got=$(kept | diff "$tmp/kept" - 2>&1) && pass "no other volume of the project has changed" || fail "the other volumes changed: $got"
# Counter-proof for the mailbox below: without an agent the edge does not learn it.
./nuntius mailbox set dave@example.test --state disabled || die "mailbox set"
until_ok 60 "control has published the disabled mailbox" sql_is "SELECT published_revision = data_revision FROM desired_state_head" t || true
login_is dave OK && pass "without an agent the disabled dave can still log in" || fail "dave before the rejoin: $(imap dave)"
got=$(./nuntius server token mail-one 2>&1) && fail "a joined server gets a normal token" || pass "a normal token is refused: $(tail -n 1 <<<"$got")"
documented '(umask 077; ./nuntius server token mail-one --rejoin > token)'
cp token "$tmp/rejoin"
documented 'docker compose exec -T agent nuntius agent token < token && rm token'
until_ok 60 "it has joined again" first_says 'msg=enrolled' || die "no rejoin"
until_ok 180 "with Postfix stopped, its store gate and both Dovecots run the new files" roles agent store edge-dovecot || fail "$(docker compose logs --tail 40 agent 2>&1)"
until_ok 60 "and its agent names the stopped Postfix" first_says 'component=postfix cause="Postfix does not greet' || true
sql_is "SELECT count(*) FROM ($valid) v(serial) WHERE serial IN ($old)" 0 &&
	pass "none of its old certificates is valid" || fail "an old certificate is not revoked"
until_ok 120 "the disabled dave cannot log in any more" login_is dave 'NO \[AUTHENTICATIONFAILED\]' || fail "$(imap dave)"
for m in bob carol; do
	until_ok 60 "$m reads the mail from before" reads "$m" "recovery-$m" || fail "$(imap "$m" "SELECT INBOX")"
done
mail_works rejoin
documented 'docker compose start edge-postfix'
until_ok 120 "with Postfix every role is healthy" roles agent store edge edge-dovecot && until_ok 60 "and the agent is ready" first_says 'agent: ready' || fail "$(docker compose logs --tail 40 agent 2>&1)"
got=$(kept | diff "$tmp/kept" - 2>&1) && pass "the other volumes are still the same" || fail "the other volumes changed: $got"

echo "---- 28: secrets and restarts"
{ store2 logs --no-log-prefix; docker compose logs --no-log-prefix; } >"$tmp/logs" 2>&1
docker inspect $(store2 ps -aq) $(docker compose ps -aq) | jq '.[] | [.Config, .Args, .HostConfig]' >>"$tmp/logs"
if grep -qFf "$tmp/token" "$tmp/logs" || grep -qFf "$tmp/rejoin" "$tmp/logs" || grep -qF "$password" "$tmp/logs"; then
	fail "a token or the password is in a log, an argument or an environment"
else
	pass "neither a token nor the password is in a log, an argument or an environment"
fi
got=$(docker inspect -f '{{.Name}} {{.RestartCount}} {{.State.OOMKilled}}' $(docker compose ps -aq) $(store2 ps -aq) | grep -v ' 0 false$' || true)
[ -z "$got" ] && pass "no container restarted by itself or ran out of memory" || fail "restarted or out of memory: $got"
[ "$failed" = 0 ] && echo "28 passed"
exit "$failed"
