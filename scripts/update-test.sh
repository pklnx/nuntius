#!/usr/bin/env bash
# The update from 0.2.0, and the way back, while mail comes in all the time
# (pklnx/nuntius#160). It starts the released 0.2.0 with a mailbox and stored mail, and
# another mail server that brings a mail every 2 s and keeps what is not taken. Then it
# runs the commands of docs/operations/mail.md, "Update from 0.2.0", and
# docs/operations/agent.md, "Back to 0.2.0". Each of them must stand there word for word.
#
#  1. After `./nuntius migrate` control runs the new release, and the edge of 0.2.0 still
#     takes mail.
#  2. After the update every mail has arrived, none twice, none was refused for good, the
#     mail from before is there, and the test virus is refused. One exception: if Postfix
#     is stopped after it took a mail and before it answered, the sender has to send it
#     again. Then the sender's log names this mail, and it may be there once more.
#  3. The same after the way back, and again the virus arrives, which shows that 0.2.0
#     runs. A mailbox from after the backup is unknown then; made again, it has its mail.
#
# With `half` the update stops after `./nuntius migrate`, and the way back starts there.
#
# Usage: scripts/update-test.sh OLD.tar.gz NEW.tar.gz [half]
#   OLD.tar.gz  the bundle nuntius-0.2.0.tar.gz of the release
#   NEW.tar.gz  a bundle of this tree (scripts/release-bundle.sh)
# Environment: NUNTIUS_IMAGE, NUNTIUS_POSTFIX_IMAGE, NUNTIUS_UNBOUND_IMAGE,
# NUNTIUS_OLEFY_IMAGE and NUNTIUS_DOVECOT_IMAGE of this tree, NUNTIUS_POSTGRES_PASSWORD, EDGE_IPV4 and EDGE_IPV6
# (addresses of this host). The images of 0.2.0 come from its bundle, by digest;
# OLD_NUNTIUS_IMAGE and so on name others.
#
# It runs on its own and not on every push (.github/workflows/update.yml): 0.2.0 does not
# change. Only synthetic data under example.test; no mail leaves the machine.
set -euo pipefail

old=$(realpath "${1:?the bundle of 0.2.0}") new=$(realpath "${2:?the bundle of this tree}")
half=${3:-}
[[ $half == "" || $half == half ]] || { echo "the third argument is half or nothing" >&2 && exit 2; }
repo=$(cd "$(dirname "$0")/.." && pwd)
export COMPOSE_PROJECT_NAME=nuntius
SECONDS=0
pass() { echo "pass update: $* (${SECONDS}s)"; }
die() {
	echo "FAIL update: $*" >&2
	[ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::update: $*"
	exit 1
}
[ -z "$(docker volume ls -q --filter label=com.docker.compose.project=nuntius)" ] || die "there is an installation on this host already"
tmp=$(mktemp -d)
sender=
cleanup() {
	local rc=$?
	set +e
	if [ "$rc" != 0 ]; then
		docker compose ps -a >&2
		docker compose logs --no-log-prefix --tail 40 nuntius agent edge-gate filter-gate edge-postfix edge-dovecot >&2
		tail -n 5 "$tmp"/stream.* >&2
	fi
	exec 7>&-
	docker rm -f nuntius-update-sender >/dev/null 2>&1
	docker compose --profile '*' down --volumes --timeout 10 >/dev/null 2>&1 || rc=1
	# After the way back the template is that of 0.2.0, which does not know the newer volumes.
	# All of the project are of this test: it does not start beside an installation.
	docker volume ls -q --filter label=com.docker.compose.project=nuntius | while IFS= read -r v; do
		docker volume rm "$v" >/dev/null
	done || rc=1
	cd / && rm -rf "$tmp"
	exit "$rc"
}

images=(IMAGE POSTFIX_IMAGE UNBOUND_IMAGE OLEFY_IMAGE DOVECOT_IMAGE)
for i in "${images[@]}"; do
	v=NUNTIUS_$i
	declare "NEW_$i=${!v:?}"
	unset "$v"
done
# release <OLD|NEW>: unpacks that bundle over the present one, as an operator does it.
release() {
	local i v
	tar -xzf "$([ "$1" = OLD ] && echo "$old" || echo "$new")" -C "$tmp"
	for i in "${images[@]}"; do
		v=NEW_$i
		[ "$1" = NEW ] || v=OLD_NUNTIUS_$i
		if [ -n "${!v:-}" ]; then export "NUNTIUS_$i=${!v}"; else unset "NUNTIUS_$i"; fi
	done
}
# documented <page> <command>: runs a command of the docs, which must stand there.
stands() { grep -qF -- "$2" "$repo/docs/operations/$1" || die "not in docs/operations/$1: $2"; }
documented() {
	stands "$@"
	eval "$2" || die "$2"
}
until_ok() { # <seconds> <what> <command...>
	local end=$((SECONDS + $1)) what=$2
	shift 2
	until "$@"; do
		[ "$SECONDS" -lt "$end" ] || die "$what: not within the limit"
		sleep 1
	done
	pass "$what"
}
sql() { docker compose exec -T postgres psql -U nuntius -d nuntius -Atqc "$1"; }
to=alice@example.test later=later@example.test
password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
client() { # <arguments of docker run>... -- <arguments of send.py>...
	local more=()
	while [ "$1" != -- ]; do more+=("$1") && shift; done
	docker run --rm -i --pull never --network host --cap-drop ALL --security-opt no-new-privileges:true --user 65534:65534 --read-only \
		--entrypoint python3 "${more[@]}" -e PYTHONDONTWRITEBYTECODE=1 -v "$repo/scripts/testdata/filter:/test:ro" "$NEW_OLEFY_IMAGE" /test/send.py "${@:2}"
}
once() { client -- once "$EDGE_IPV4" 25 "$@" <<<"$to $password" 2>&1 || true; }
takes() { [[ $(once "$@") == "250 "* ]]; }
ids() { docker compose exec -T -u 61143:61143 store-dovecot doveadm -f tab fetch -u "$to" hdr.message-id mailbox '*' all 2>/dev/null | sed -n 's/^<\(.*\)@probe\.example\.test>$/\1/p' | sort; }
has() { ids >"$tmp/ids" && grep -qx "$1" "$tmp/ids"; }
healthy_roles() { [ "$(sql "SELECT count(*) FROM agent_status a, desired_state_head h WHERE a.healthy AND a.generation = h.generation" 2>/dev/null)" -ge "$1" ]; }
# While a server joins again, a store can refuse the edge for some seconds. Postfix keeps
# such a mail and tries again after 5 minutes: here at once.
again() { docker compose exec -T edge-postfix postqueue -f && false; }
arrived() { has "$1" || again; }
# stream <name>: the other server starts. settled <name>: it stops when all of its mail is
# taken; then each has arrived once, or once more for each time that only the answer was lost.
stream() {
	mkfifo "$tmp/end"
	client --name nuntius-update-sender -- stream "$EDGE_IPV4" "$to" "$1" <"$tmp/end" >"$tmp/stream.$1" 2>"$tmp/stream.$1.log" &
	sender=$!
	exec 7>"$tmp/end"
	rm "$tmp/end"
}
settled() {
	local made
	exec 7>&-
	wait "$sender" || die "the other server: $(tail -n 3 "$tmp/stream.$1.log")"
	made=$(sed -n 's/^sent \([0-9]*\) .*/\1/p' "$tmp/stream.$1")
	[ "${made:-0}" -gt 5 ] || die "the other server says [$(<"$tmp/stream.$1")]"
	all_there() { [ "$(ids | uniq | grep -c "^$1-")" -ge "$2" ] || again; }
	until_ok 300 "all $made mails have arrived ($(<"$tmp/stream.$1") s)" all_there "$1" "$made"
	doubles
	echo "refusals: $(sed 's/^[^:]*:[^:]*:[^:]*: //' "$tmp/stream.$1.log" | cut -c1-60 | sort | uniq -c | xargs -d '\n')"
}
doubles() { # the mailbox has the mails of every stream so far, so all of their logs count
	local n id lost
	ids >"$tmp/ids"
	while read -r n id; do
		[ "$n" -gt 1 ] || continue
		lost=$(cat "$tmp"/stream.*.log | grep -c " $id: down after the whole mail: " || true)
		[ "$n" -le $((1 + lost)) ] || die "$id is there $n times, and the other server missed $lost answers for it"
		echo "$id is there $n times: the other server missed $lost answers for it"
	done < <(uniq -c "$tmp/ids")
	pass "none is there twice without a reason"
}
running() { docker compose exec -T "$1" nuntius --version 2>/dev/null; }

echo "---- update: 0.2.0"
release OLD
cd "$tmp/nuntius"
trap cleanup EXIT
install -m 600 .env.example .env
sed -i "s/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=control,edge,store,filter/; s/^NUNTIUS_SERVER_NAME=.*/NUNTIUS_SERVER_NAME=mail-one/
	s/^EDGE_IPV4=.*/EDGE_IPV4=$EDGE_IPV4/; s/^EDGE_IPV6=.*/EDGE_IPV6=$EDGE_IPV6/" .env
[ -n "${OLD_NUNTIUS_IMAGE:-}" ] || docker compose pull -q
./nuntius migrate >/dev/null
docker compose up -d --no-build
(umask 077; ./nuntius server add mail-one --roles control,edge,store >token)
./nuntius server configure mail-one --store-gate-ipv4 172.29.8.40 --edge-gate-ipv4 172.29.2.20
docker compose exec -T agent nuntius agent token <token && rm token
active() { [ "$(sql "SELECT count(*) FROM stores WHERE state = 'active'")" = 1 ]; }
until_ok 300 "0.2.0 is enrolled" active
./nuntius group add ci && ./nuntius domain add example.test --group ci
./nuntius mailbox add "$to" --quota 1GiB --password-stdin <<<"$password"
until_ok 120 "0.2.0 takes mail" takes text before
until_ok 60 "0.2.0 stores it" has before
takes eicar virus-old || die "0.2.0 does not take the test virus: $(once eicar virus-old)"
old_version=$(running nuntius)

echo "---- update: to this tree"
stream up
documented mail.md '(umask 077; docker compose exec -T postgres pg_dump -U nuntius -Fc nuntius > nuntius-0.2.0.dump)'
check='docker compose exec -T postgres pg_restore -f /dev/null < nuntius-0.2.0.dump'
documented mail.md "$check"
# The check finds a file whose end is missing.
head -c $(($(stat -c %s nuntius-0.2.0.dump) * 98 / 100)) nuntius-0.2.0.dump >"$tmp/cut"
! docker compose exec -T postgres pg_restore -f /dev/null <"$tmp/cut" || die "a cut backup passes the check"
pass "the backup is whole, and a cut one is found"
release NEW
documented mail.md 'docker compose exec edge-postfix postqueue -p'
documented mail.md './nuntius migrate' 2>&1 | tee "$tmp/migrate"
grep -q 'so mail waits' "$tmp/migrate" || die "migrate does not warn"
[ "$(running nuntius)" != "$old_version" ] && [ "$(running agent)" = "$old_version" ] || die "control runs $(running nuntius), the agent $(running agent)"
takes text between || die "the edge of 0.2.0 takes no mail any more: $(once text between)"
pass "control is new, and the edge of 0.2.0 still takes mail"
if [ "$half" = half ]; then
	name=up # the same stream goes on
	pass "the update stops here"
else
	documented mail.md './nuntius server roles mail-one --add filter'
	documented mail.md './nuntius server configure mail-one --filter-gate-ipv4 172.29.8.50'
	sh "$repo/scripts/no-signature-update.sh"
	services() { docker ps -a --filter label=com.docker.compose.project=nuntius --format '{{.Label "com.docker.compose.service"}}' | sort; }
	services >"$tmp/services"
	documented mail.md 'docker compose up -d --no-build --remove-orphans'
	[ "$(services | comm -23 "$tmp/services" - | xargs)" = valkey ] || die "the update removes [$(services | comm -23 "$tmp/services" - | xargs)], not the container valkey alone"
	pass "of the old containers only valkey is gone"
	may_pass() { [ -n "$(documented mail.md "docker compose logs filter-gate | grep 'mail may pass'" 2>/dev/null)" ]; }
	until_ok 300 "the filter lets mail pass" may_pass
	until_ok 180 "a mail passes" takes text after
	settled up
	until_ok 240 "every role is healthy" healthy_roles 5
	documented mail.md 'docker compose exec edge-postfix postqueue -f'
	got=$(documented mail.md "docker compose logs filter-gate | grep -E 'mail may pass|stopped listening' | tail -n 1")
	[[ $got == *"mail may pass"* ]] || die "the filter gate's last line is [$got]"
	[ "$(once eicar virus-new)" = "554 5.7.1 this mail contains a virus" ] || die "the test virus gets [$(once eicar virus-new)]"
	got=$(./nuntius server list 2>&1)
	[[ $got != *"so mail waits"* && $got != *"needs the update"* ]] || die "server list: $got"
	for m in before between after; do has "$m" || die "the mail $m is not there"; done
	./nuntius mailbox add "$later" --quota 1GiB --password-stdin <<<"$password"
	to=$later until_ok 120 "a new mailbox gets mail" takes text later
	to=$later until_ok 60 "its mail is there" has later
	pass "the update is done"
fi

echo "---- update: back to 0.2.0"
[ "$half" = half ] || { name=back && stream back; }
documented agent.md "$check"
documented agent.md 'docker compose stop nuntius'
documented agent.md '(umask 077; docker compose exec -T postgres pg_dump -U nuntius -Fc nuntius > nuntius-0.3.0.dump)'
documented agent.md 'docker compose exec -T postgres pg_restore -f /dev/null < nuntius-0.3.0.dump'
drop="docker compose exec -T postgres psql -U nuntius -d nuntius -c 'DROP SCHEMA public CASCADE; CREATE SCHEMA public'"
restore='docker compose exec -T postgres pg_restore -U nuntius -d nuntius --exit-on-error < nuntius-0.2.0.dump'
documented agent.md "$drop"
documented agent.md "$restore"
if [ "$half" != half ]; then
	# The step can be undone.
	eval "$drop" && eval "${restore/0.2.0.dump/0.3.0.dump}"
	documented agent.md 'docker compose start nuntius'
	control_up() { [ "$(docker inspect -f '{{.State.Health.Status}}' nuntius-nuntius-1)" = healthy ]; }
	until_ok 120 "undone: control runs with the database of 0.3.0" control_up
	[ "$(sql "SELECT count(*) FROM mailboxes WHERE local_part = 'later'")" = 1 ] || die "the database of 0.3.0 is not back"
	docker compose stop nuntius
	eval "$drop" && eval "$restore"
fi
documented agent.md 'docker compose down --remove-orphans'
# After half an update there is no volume of the filter gate: an error, as the guide says.
gates='docker volume rm nuntius_control-gate-pki nuntius_edge-gate-pki nuntius_store-gate-pki nuntius_filter-gate-pki'
stands agent.md "$gates"
eval "$gates" || [ "$half" = half ] || die "$gates"
[ -z "$(documented agent.md 'docker volume ls --quiet --filter name=gate-pki')" ] || die "a volume of a gate is left"
release OLD
documented agent.md 'docker compose up -d --no-build'
documented agent.md 'docker compose rm --stop --force agent'
documented agent.md 'docker volume rm nuntius_agent-identity nuntius_agent-journal nuntius_agent-staging nuntius_agent-token'
documented agent.md 'docker compose up -d --no-build agent'
until_ok 120 "control of 0.2.0 answers" ./nuntius server list
documented agent.md '(umask 077; ./nuntius server token mail-one --rejoin > token)'
documented agent.md 'docker compose exec -T agent nuntius agent token < token && rm token'
ready() { [ -n "$(docker compose logs --no-log-prefix agent | grep -x 'agent: ready')" ]; }
until_ok 300 "the server has joined again" ready
until_ok 300 "0.2.0 takes mail again" takes text back
settled "$name"
marks=(before between back)
[ "$half" = half ] || marks+=(after)
for m in "${marks[@]}"; do until_ok 60 "the mail $m is there" arrived "$m"; done
takes eicar virus-back || die "this is not 0.2.0"
[ "$(running agent)" = "$old_version" ] || die "the agent is $(running agent)"
if [ "$half" != half ]; then
	got=$(to=$later once text unknown)
	[[ $got == "550 "* ]] || die "a mailbox from after the backup gets [$got]"
	./nuntius mailbox add "$later" --quota 1GiB --password-stdin <<<"$password"
	to=$later until_ok 120 "made again, it gets mail" takes text again
	to=$later has later || die "its old mail is not there"
	pass "and its old mail is there"
fi
pass "0.2.0 runs again with all mail"
