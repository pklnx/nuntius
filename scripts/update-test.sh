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
#  4. A mail program logs in over 993 before the update, after it and after the way back,
#     gets the same certificate each time and reads the mail from before (pklnx/nuntius#168).
#     After the update it also sends over 465.
#  5. A mail that waits on the edge of 0.2.0 still waits after the update, and is there once
#     after the step that tries all waiting mail.
#  6. A second domain, an alias with two targets, an alias domain and a send-as right of
#     0.2.0 work after the update.
#  7. The network from `ban allow` is on the list, also after `up`. The commands that look
#     for own changes in the firewall file find only the own line; the file is only compared
#     here and never loaded, because this machine keeps its rules.
#  8. The refused virus is in the quarantine, `nuntius status` has no warning but that the
#     signatures are old, because the test fetches none, and it has one while the filter gate
#     is stopped. The old volume of Valkey stays, and can be deleted.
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
own=/etc/nuntius-edge-firewall.nft
[ ! -e "$own" ] || die "there is $own on this host already"
command -v sudo >/dev/null || sudo() { "$@"; } # root in a container
[ -z "$(docker volume ls -q --filter label=com.docker.compose.project=nuntius)" ] || die "there is an installation on this host already"
tmp=$(mktemp -d)
sender=
cleanup() {
	local rc=$?
	set +e
	if [ "$rc" != 0 ]; then
		docker compose ps -a >&2
		docker compose logs --no-log-prefix --tail 40 nuntius agent edge-gate filter-gate edge-postfix edge-dovecot >&2
		tail -n 20 "$tmp"/{stream.*,imap,smtp,status,warnings} >&2
	fi
	exec 7>&-
	docker rm -f nuntius-update-sender >/dev/null 2>&1
	docker compose --profile '*' down --volumes --timeout 10 >/dev/null 2>&1 || rc=1
	# After the way back the template is that of 0.2.0, which does not know the newer volumes.
	# All of the project are of this test: it does not start beside an installation.
	docker volume ls -q --filter label=com.docker.compose.project=nuntius | while IFS= read -r v; do
		docker volume rm "$v" >/dev/null
	done || rc=1
	sudo rm -f "$own" || rc=1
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
# documented <page> <command>: runs a command of the docs, which must stand there. The page
# `update` is the section "Update from 0.2.0" of mail.md.
sed -n '/^### Update from 0\.2\.0$/,/^### Check the firewall file$/p' "$repo/docs/operations/mail.md" >"$tmp/update"
stands() {
	local page=$repo/docs/operations/$1
	[ "$1" != update ] || page=$tmp/update
	grep -qF -- "$2" "$page" || die "not in the guide, $1: $2"
}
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
. "$repo/scripts/mail-client.sh"
to=alice@example.test bob=bob@two.example.test later=later@example.test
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
# reads <password> <id>: alice logs in over 993 and sees that mail in her inbox.
imap() { program 993 "a LOGIN $to $1" "b SELECT INBOX" "c FETCH 1:* BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]" "d LOGOUT" 2>&1 || true; }
reads() { imap "$1" >"$tmp/imap" && grep -q '^a OK' "$tmp/imap" && grep -q "<$2@probe\.example\.test>" "$tmp/imap"; }
serial() { timeout 30 openssl s_client -connect "$EDGE_IPV4:993" -servername mail.example.org </dev/null 2>/dev/null | openssl x509 -noout -serial 2>/dev/null || true; }
same_certificate() { [ "$(serial)" = "$(openssl x509 -in "$tmp/one.pem" -noout -serial)" ]; }
mail_program() { # <when>
	until_ok 180 "$1 a mail program logs in and reads the old mail" reads "$password" before
	same_certificate || die "$1 the certificate is another one: $(serial)"
	! reads "wrong$password" before && grep -q '^a NO' "$tmp/imap" || die "$1 a wrong password gets [$(<"$tmp/imap")]"
	pass "$1 it gets the same certificate, and a wrong password gets NO"
}
# sends <sender> <recipient> <id>: alice over 465. The answers of the server.
sends() {
	submit 465 "EHLO probe.example.test" "AUTH PLAIN $(plain "$to" "$password")" "MAIL FROM:<$1>" "RCPT TO:<$2>" DATA \
		"$(printf '%s\r\n' "From: <$1>" "To: <$2>" "Subject: update" "Date: $(date -R)" "Message-ID: <$3@probe.example.test>" "" hello && printf .)" QUIT || true
}
sent() { sends "$@" >"$tmp/smtp" && grep -q '^250 2\.0\.0 Ok: queued' "$tmp/smtp"; }
waiting() { docker compose exec -T edge-postfix postqueue -p; }
in_queue() { grep -q "^$queued[*!]* " <<<"$(waiting 2>&1)"; }
quiet() { # status knows the filter and warns of nothing, except the age of the signatures: no test fetches new ones
	./nuntius status >"$tmp/status" 2>"$tmp/warnings" && grep -q 'filter gate or the way to it: *open' "$tmp/status" &&
		! grep -v ': the virus signatures are .* old, so newer viruses may not be found' "$tmp/warnings"
}
warned() { ./nuntius status 2>&1 >/dev/null | grep -q 'warning: .* is closed since'; }
in_quarantine() { ./nuntius quarantine list | grep -q ' virus '; }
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
./nuntius domain add two.example.test --group ci
./nuntius mailbox add "$bob" --quota 1GiB --password-stdin <<<"$password"
./nuntius alias add both@example.test --target "$to" --target "$bob"
./nuntius alias-domain add other.example.test --domain example.test
./nuntius send-as add "$to" "$bob"
certificate ca "synthetic CA" ca
new_certificate one
./nuntius tls configure --mode imported --dns-name mail.example.org --edge "$(./nuntius server list | awk '$1 == "mail-one" { print $NF }')"
cat "$tmp/one.pem" "$tmp/one.key" | ./nuntius tls import --bundle-stdin
mail_program "with 0.2.0"
takes eicar virus-old || die "0.2.0 does not take the test virus: $(once eicar virus-old)"
old_version=$(running nuntius)

# The operator has a line of his own in the firewall file.
documented update 'sudo install -m 0644 deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft'
echo '# our own line' | sudo tee -a "$own" >/dev/null
only_own() { [ "$(grep '^[<>]' <<<"$1")" = '> # our own line' ]; }
# One mail finds the way to the store closed. Postfix tries it again after 5 minutes at
# the earliest, so it waits through the update.
docker compose stop store-gate
until_ok 60 "a mail comes while the store is away" takes text waits
waits() { queued=$(waiting | awk '/sender@elsewhere\.test/ { id = $1 } /^ *\(/ && id != "" { print id; exit }' | tr -d '*!') && [ -n "$queued" ]; }
until_ok 60 "it waits" waits
docker compose start store-gate

echo "---- update: to this tree"
stream up
compare='diff deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft'
stands update "$compare"
only_own "$(eval "$compare")" || die "before unpacking: $(eval "$compare")"
documented update '(umask 077; docker compose exec -T postgres pg_dump -U nuntius -Fc nuntius > nuntius-0.2.0.dump)'
check='docker compose exec -T postgres pg_restore -f /dev/null < nuntius-0.2.0.dump'
documented update "$check"
# The check finds a file whose end is missing.
head -c $(($(stat -c %s nuntius-0.2.0.dump) * 98 / 100)) nuntius-0.2.0.dump >"$tmp/cut"
! docker compose exec -T postgres pg_restore -f /dev/null <"$tmp/cut" || die "a cut backup passes the check"
pass "the backup is whole, and a cut one is found"
release NEW
[ "$(eval "$compare" | grep -c '^[<>]')" -gt 1 ] || die "the firewall file of this tree is the one of 0.2.0"
cp "$old" "$tmp/nuntius-0.2.0.tar.gz"
unpack='tar -xzOf ../nuntius-0.2.0.tar.gz nuntius/deploy/edge/egress.nft |' with='diff - /etc/nuntius-edge-firewall.nft'
stands update "$unpack" && stands update "$with"
only_own "$(eval "$unpack $with")" || die "after unpacking: $(eval "$unpack $with")"
pass "the own line of the firewall file is found before and after unpacking"
got=$(documented update 'docker compose exec edge-postfix postqueue -p')
grep -q "^$queued" <<<"$got" || die "the queue does not show the waiting mail $queued: $got"
documented update './nuntius migrate' 2>&1 | tee "$tmp/migrate"
grep -q 'so mail waits' "$tmp/migrate" || die "migrate does not warn"
[ "$(running nuntius)" != "$old_version" ] && [ "$(running agent)" = "$old_version" ] || die "control runs $(running nuntius), the agent $(running agent)"
takes text between || die "the edge of 0.2.0 takes no mail any more: $(once text between)"
pass "control is new, and the edge of 0.2.0 still takes mail"
if [ "$half" = half ]; then
	name=up # the same stream goes on
	pass "the update stops here"
else
	documented update './nuntius server roles mail-one --add filter'
	documented update './nuntius server configure mail-one --filter-gate-ipv4 172.29.8.50'
	allowed() { ./nuntius ban list | grep -q '^Never banned: 203\.0\.113\.0/24, '; }
	! allowed || die "the network is allowed already"
	documented update './nuntius ban allow 203.0.113.0/24'
	allowed || die "ban list: $(./nuntius ban list)"
	sh "$repo/scripts/no-signature-update.sh"
	services() { docker ps -a --filter label=com.docker.compose.project=nuntius --format '{{.Label "com.docker.compose.service"}}' | sort; }
	services >"$tmp/services"
	documented update 'docker compose up -d --no-build --remove-orphans'
	until_ok 30 "the mail from before the update still waits" in_queue
	allowed || die "after up, ban list: $(./nuntius ban list)"
	[ "$(services | comm -23 "$tmp/services" - | xargs)" = valkey ] || die "the update removes [$(services | comm -23 "$tmp/services" - | xargs)], not the container valkey alone"
	pass "of the old containers only valkey is gone"
	documented update 'docker volume rm nuntius_valkey-data' >/dev/null
	pass "its volume was still there, and can be deleted"
	may_pass() { [ -n "$(documented update "docker compose logs filter-gate | grep 'mail may pass'" 2>/dev/null)" ]; }
	until_ok 300 "the filter lets mail pass" may_pass
	until_ok 180 "a mail passes" takes text after
	settled up
	until_ok 240 "every role is healthy" healthy_roles 5
	documented update 'docker compose exec edge-postfix postqueue -f'
	got=$(documented mail.md "docker compose logs filter-gate | grep -E 'mail may pass|stopped listening' | tail -n 1")
	[[ $got == *"mail may pass"* ]] || die "the filter gate's last line is [$got]"
	until_ok 60 "the mail that waited is there" has waits
	[ "$(grep -cx waits "$tmp/ids")" = 1 ] && ! in_queue || die "the mail that waited is there $(grep -cx waits "$tmp/ids") times"
	./nuntius quarantine list >"$tmp/list" && ! grep -q ' virus ' "$tmp/list" || die "before the virus: $(<"$tmp/list")"
	[ "$(once eicar virus-new)" = "554 5.7.1 this mail contains a virus" ] || die "the test virus gets [$(once eicar virus-new)]"
	got=$(./nuntius server list 2>&1)
	[[ $got != *"so mail waits"* && $got != *"needs the update"* ]] || die "server list: $got"
	until_ok 60 "a copy of it is in the quarantine" in_quarantine
	mail_program "after the update"
	until_ok 60 "it sends over 465" sent "$to" "$bob" program
	to=$bob until_ok 60 "that mail is there" has program
	sent "$bob" "$to" send-as || die "the send-as right: $(<"$tmp/smtp")"
	! sent carol@two.example.test "$to" no-right && grep -q '^553 ' "$tmp/smtp" || die "without a right: $(<"$tmp/smtp")"
	to=both@example.test takes text both || die "the alias"
	to=alice@other.example.test takes text alias-domain || die "the alias domain"
	for m in send-as both alias-domain; do until_ok 60 "$m of 0.2.0 works" has "$m"; done
	to=$bob until_ok 60 "the alias has its second target" has both
	got=$(to=never@example.test once text never)
	[[ $got == "550 "* ]] || die "an alias that was never made gets [$got]"
	until_ok 240 "status has no other warning than the old signatures" quiet
	docker compose stop filter-gate
	until_ok 240 "status warns while the filter gate is stopped" warned
	docker compose start filter-gate
	until_ok 240 "and is quiet again" quiet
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
marks=(before waits between back)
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
mail_program "after the way back"
pass "0.2.0 runs again with all mail"
