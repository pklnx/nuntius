#!/usr/bin/env bash
# The update from 0.3.0, and the way back, while mail comes in all the time
# (pklnx/nuntius#160, #217). It starts the released 0.3.0 with a mailbox and stored mail, and
# another mail server that brings a mail every 2 s and keeps what is not taken. Then it
# runs the commands of docs/operations/next-update.md, "The steps of the update" and
# "Back to 0.3.0". Each of them must stand there word for word.
#
#  1. After `./nuntius migrate` control runs the new release, and the edge of 0.3.0 still
#     takes mail.
#  2. After the update every mail has arrived, none twice, none was refused for good, the
#     mail from before is there, and the test virus is refused. One exception: if Postfix
#     is stopped after it took a mail and before it answered, the sender has to send it
#     again. Then the sender's log names this mail, and it may be there once more.
#  3. The same after the way back. Control and the agent are those of 0.3.0 again. A mailbox
#     from after the backup is unknown then; made again, it has its mail.
#  4. A mail program logs in over 993 before the update, after it and after the way back,
#     gets the same certificate each time, reads the mail from before and sends over 465
#     (pklnx/nuntius#168).
#  5. A mail that waits on the edge of 0.3.0 still waits after the update, and is there once
#     after the step that tries all waiting mail.
#  6. A second domain, an alias with two targets, an alias domain and a send-as right of
#     0.3.0 work after the update.
#  7. The network from `ban allow` stays on the list. The firewall files are those of 0.3.0, so
#     the operator has nothing to do for them: if one changes, this test fails, and the steps
#     need one more. The files are only compared here and never loaded, because this machine
#     keeps its rules.
#  8. The virus that 0.3.0 refused can be read from the quarantine after the update and after
#     the way back. `nuntius status` has no warning, and it has one while the filter gate is
#     stopped. No container and no volume of 0.3.0 is left over.
#  9. The server without IPv6 switches to an empty EDGE_IPV6 after the update, and back to what
#     0.3.0 needs on the way back (pklnx/nuntius#212).
# 10. Port 443 goes from the container edge-acme of 0.3.0 to edge-front, and back to edge-acme
#     (pklnx/nuntius#220). The certificate is an imported one, so nothing asks a CA.
#
# With `half` the update stops after `./nuntius migrate`, and the way back starts there.
#
# Usage: scripts/update-test.sh OLD.tar.gz NEW.tar.gz [half]
#   OLD.tar.gz  the bundle nuntius-0.3.0.tar.gz of the release
#   NEW.tar.gz  a bundle of this tree (scripts/release-bundle.sh)
# The server has no IPv6 address: its .env has EDGE_IPV6=2001:db8::10 and the host the setting
# that 0.3.0 asks for. The host must not have that address, or the test does not see an edge
# that cannot listen on it.
# Environment: NUNTIUS_IMAGE, NUNTIUS_POSTFIX_IMAGE, NUNTIUS_UNBOUND_IMAGE,
# NUNTIUS_OLEFY_IMAGE and NUNTIUS_DOVECOT_IMAGE of this tree, NUNTIUS_POSTGRES_PASSWORD and EDGE_IPV4
# (an address of this host). The images of 0.3.0 come from its bundle, by digest;
# OLD_NUNTIUS_IMAGE and so on name others.
#
# It runs on its own and not on every push (.github/workflows/update.yml): 0.3.0 does not
# change. Only synthetic data under example.test; no mail leaves the machine.
set -euo pipefail

old=$(realpath "${1:?the bundle of 0.3.0}") new=$(realpath "${2:?the bundle of this tree}")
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
nonlocal=/etc/sysctl.d/91-nuntius.conf
[ ! -e "$nonlocal" ] || die "there is $nonlocal on this host already"
unset EDGE_IPV6 # Compose would take it before the line in .env
bind=$(cat /proc/sys/net/ipv6/ip_nonlocal_bind)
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
	docker compose --profile '*' down --volumes --remove-orphans --timeout 10 >/dev/null 2>&1 || rc=1
	# After the way back the template is that of 0.3.0, which does not know a newer volume.
	# All of the project are of this test: it does not start beside an installation.
	docker volume ls -q --filter label=com.docker.compose.project=nuntius | while IFS= read -r v; do
		docker volume rm "$v" >/dev/null
	done || rc=1
	sudo rm -f "$own" "$nonlocal" || rc=1
	sudo sysctl -q -w net.ipv6.ip_nonlocal_bind="$bind" || rc=1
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
# documented <update|after|back> <command>: runs a command of that part of next-update.md. It
# must stand there as a whole line of a block of commands.
guide=$repo/docs/operations/next-update.md
commands() { # <heading>...
	printf '%s\n' "$@" | awk 'NR == FNR { want["## " $0]; next }
		/^## / { on = $0 in want } /^ *```/ { block = !block; next }
		on && block { sub(/^ +/, ""); print }' - "$guide"
}
commands "To do before the update" "The steps of the update" >"$tmp/update"
commands "To do after the update" >"$tmp/after"
commands "Back to 0.3.0" >"$tmp/back"
stands() { grep -qxF -- "$2" "$tmp/$1" || die "not in the guide, $1: $2"; }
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
	# An update that changes little is over in seconds: let some mail come after it too.
	some() { [ "$(ids | uniq | grep -c "^$1-")" -gt 5 ]; }
	until_ok 120 "more than five mails of the other server are there" some "$1"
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
# reads <password> <id>: alice logs in over 993 and sees that mail, in her inbox or in Junk:
# the filter puts the mail of this unknown sender there.
imap() {
	local fetch='FETCH 1:* BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)]'
	program 993 "a LOGIN $to $1" "b SELECT INBOX" "c $fetch" "d SELECT Junk" "e $fetch" "f LOGOUT" 2>&1 || true
}
reads() { imap "$1" >"$tmp/imap" && grep -q '^a OK' "$tmp/imap" && grep -q "<$2@probe\.example\.test>" "$tmp/imap"; }
serial() { timeout 30 openssl s_client -connect "$EDGE_IPV4:993" -servername mail.example.org </dev/null 2>/dev/null | openssl x509 -noout -serial 2>/dev/null || true; }
same_certificate() { [ "$(serial)" = "$(openssl x509 -in "$tmp/one.pem" -noout -serial)" ]; }
sendings=0
mail_program() { # <when>
	until_ok 180 "$1 a mail program logs in and reads the old mail" reads "$password" before
	same_certificate || die "$1 the certificate is another one: $(serial)"
	! reads "wrong$password" before && grep -q '^a NO' "$tmp/imap" || die "$1 a wrong password gets [$(<"$tmp/imap")]"
	until_ok 60 "$1 it sends over 465" sent "$to" "$bob" "sent-$((++sendings))"
	to=$bob until_ok 60 "$1 that mail is there" has "sent-$sendings"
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
quiet() { # status knows the filter and warns of nothing
	./nuntius status >"$tmp/status" 2>"$tmp/warnings" && grep -q 'filter gate or the way to it: *open' "$tmp/status" && [ ! -s "$tmp/warnings" ]
}
warned() { ./nuntius status 2>&1 >/dev/null | grep -q 'warning: .* is closed since'; }
in_quarantine() { [ "$(./nuntius quarantine list | grep -c ' virus .* kept ')" = "${1:-1}" ]; }
running() { docker compose exec -T "$1" nuntius --version 2>/dev/null; }

# has_443 <service>: it has port 443 of the server and is healthy, and no other container of
# the project has the port or is a front.
has_443() {
	[ "$(docker ps -a --filter label=com.docker.compose.project=nuntius --format '{{.Label "com.docker.compose.service"}}' | grep -E '^edge-(acme|front)$')" = "$1" ] &&
		[ "$(docker ps --filter publish=443 --filter health=healthy --format '{{.Names}}')" = "nuntius-$1-1" ]
}
on_ipv6() { docker ps --filter label=com.docker.compose.project=nuntius --format '{{.Ports}}' | grep -qF '[2001:db8::10]:25->'; }

echo "---- update: 0.3.0"
release OLD
cd "$tmp/nuntius"
trap cleanup EXIT
install -m 600 .env.example .env
sed -i "s/^COMPOSE_PROFILES=.*/COMPOSE_PROFILES=control,edge,acme,store,filter/; s/^NUNTIUS_SERVER_NAME=.*/NUNTIUS_SERVER_NAME=mail-one/
	s/^EDGE_IPV4=.*/EDGE_IPV4=$EDGE_IPV4/; s/^EDGE_IPV6=.*/EDGE_IPV6=2001:db8::10/" .env
echo 'net.ipv6.ip_nonlocal_bind=1' | sudo tee "$nonlocal" >/dev/null
sudo sysctl -q -p "$nonlocal"
[ -n "${OLD_NUNTIUS_IMAGE:-}" ] || docker compose pull -q
./nuntius migrate >/dev/null
sh "$repo/scripts/no-signature-update.sh" # for a day, and its volume stays over the update
docker compose up -d --no-build
(umask 077; ./nuntius server add mail-one --roles control,edge,store,filter >token)
./nuntius server configure mail-one --store-gate-ipv4 172.29.8.40 --edge-gate-ipv4 172.29.2.20 --filter-gate-ipv4 172.29.8.50
docker compose exec -T agent nuntius agent token <token && rm token
active() { [ "$(sql "SELECT count(*) FROM stores WHERE state = 'active'")" = 1 ]; }
until_ok 300 "0.3.0 is enrolled" active
./nuntius group add ci && ./nuntius domain add example.test --group ci
./nuntius mailbox add "$to" --quota 1GiB --password-stdin <<<"$password"
until_ok 300 "0.3.0 takes mail" takes text before
until_ok 60 "0.3.0 stores it" has before
./nuntius domain add two.example.test --group ci
./nuntius mailbox add "$bob" --quota 1GiB --password-stdin <<<"$password"
./nuntius alias add both@example.test --target "$to" --target "$bob"
./nuntius alias-domain add other.example.test --domain example.test
./nuntius send-as add "$to" "$bob"
./nuntius ban allow 203.0.113.0/24
allowed() { grep -q '^Never banned: 203\.0\.113\.0/24, ' <<<"$(./nuntius ban list)"; }
allowed || die "ban list: $(./nuntius ban list)"
certificate ca "synthetic CA" ca
new_certificate one
./nuntius tls configure --mode imported --dns-name mail.example.org --edge "$(./nuntius server list | awk '$1 == "mail-one" { print $NF }')"
cat "$tmp/one.pem" "$tmp/one.key" | ./nuntius tls import --bundle-stdin
mail_program "with 0.3.0"
until_ok 60 "with 0.3.0 edge-acme has port 443" has_443 edge-acme
refused_virus() { [ "$(once eicar "$1")" = "554 5.7.1 this mail contains a virus" ]; }
refused_virus virus-old || die "the test virus gets [$(once eicar virus-old)]"
until_ok 60 "a copy of it is in the quarantine" in_quarantine
# The same mail each time: the first one that was refused.
old_virus() { ./nuntius quarantine export --with-virus 1 >"$tmp/virus" && grep -q '^Message-ID: <virus-old@probe\.example\.test>' "$tmp/virus"; }
old_virus || die "0.3.0 does not give the copy"
old_version=$(running nuntius)

# The operator has a line of his own in the firewall file.
sudo install -m 0644 deploy/edge/egress.nft "$own"
echo '# our own line' | sudo tee -a "$own" >/dev/null
only_own() { [ "$(grep '^[<>]' <<<"$1")" = '> # our own line' ]; }
# One mail finds the way to the store closed. Postfix tries it again after 5 minutes at
# the earliest, so it waits through the update.
docker compose stop store-gate
until_ok 60 "a mail comes while the store is away" takes text waits
# Its sender is empty in the queue: the filter takes it from mail that could be spam.
waits() { queued=$(waiting | awk '/^[0-9A-F]/ { id = $1 } /^ *\(/ && id != "" { print id; exit }' | tr -d '*!') && [ -n "$queued" ]; }
until_ok 60 "it waits" waits
docker compose start store-gate

echo "---- update: to this tree"
stream up
documented update "grep '^EDGE_IPV6=' .env"
documented update '(umask 077; docker compose exec -T postgres pg_dump -U nuntius -Fc nuntius > nuntius-0.3.0.dump)'
check='docker compose exec -T postgres pg_restore -f /dev/null < nuntius-0.3.0.dump'
documented update "$check"
# The check finds a file whose end is missing.
head -c $(($(stat -c %s nuntius-0.3.0.dump) * 98 / 100)) nuntius-0.3.0.dump >"$tmp/cut"
! docker compose exec -T postgres pg_restore -f /dev/null <"$tmp/cut" || die "a cut backup passes the check"
pass "the backup is whole, and a cut one is found"
for f in deploy/*/egress.nft; do cp "$f" "$tmp/$(basename "$(dirname "$f")").nft"; done
release NEW
for f in deploy/*/egress.nft; do
	cmp -s "$f" "$tmp/$(basename "$(dirname "$f")").nft" || die "$f is not the one of 0.3.0: the steps must say what to do with it"
done
compare='diff deploy/edge/egress.nft /etc/nuntius-edge-firewall.nft'
stands update "$compare"
only_own "$(eval "$compare")" || die "the firewall file: $(eval "$compare")"
pass "the firewall files are those of 0.3.0, and the own line is found"
got=$(documented update 'docker compose exec edge-postfix postqueue -p')
grep -q "^$queued" <<<"$got" || die "the queue does not show the waiting mail $queued: $got"
documented update './nuntius migrate' 2>&1 | tee "$tmp/migrate"
! grep -q 'so mail waits' "$tmp/migrate" || die "migrate says that mail waits"
[ "$(running nuntius)" != "$old_version" ] && [ "$(running agent)" = "$old_version" ] || die "control runs $(running nuntius), the agent $(running agent)"
takes text between || die "the edge of 0.3.0 takes no mail any more: $(once text between)"
pass "control is new, and the edge of 0.3.0 still takes mail"
if [ "$half" = half ]; then
	name=up # the same stream goes on
	pass "the update stops here"
else
	services() { docker ps -a --filter label=com.docker.compose.project=nuntius --format '{{.Label "com.docker.compose.service"}}' | sort; }
	volumes() { docker volume ls -q --filter label=com.docker.compose.project=nuntius | sort; }
	docker compose config --volumes | sed 's/^/nuntius_/' | sort >"$tmp/known"
	documented update 'docker compose up -d --no-build --remove-orphans'
	until_ok 60 "edge-front has port 443, and edge-acme is gone" has_443 edge-front
	until_ok 30 "the mail from before the update still waits" in_queue
	allowed || die "after up, ban list: $(./nuntius ban list)"
	gone=$(services | comm -23 - <(docker compose config --services | sort) | xargs)
	[ -z "$gone" ] || die "the containers [$gone] of 0.3.0 are left over: the steps must say what to do with them"
	gone=$(volumes | comm -23 - "$tmp/known" | xargs)
	[ -z "$gone" ] || die "the volumes [$gone] of 0.3.0 are left over: the steps must say what to do with them"
	pass "no container and no volume of 0.3.0 is left over"
	until_ok 300 "a mail passes" takes text after
	settled up
	until_ok 240 "every role is healthy" healthy_roles 5
	documented update 'docker compose exec edge-postfix postqueue -f'
	until_ok 60 "the mail that waited is there" has waits
	[ "$(grep -cx waits "$tmp/ids")" = 1 ] && ! in_queue || die "the mail that waited is there $(grep -cx waits "$tmp/ids") times"
	old_virus || die "the copy of the virus from before the update cannot be read"
	refused_virus virus-new || die "the test virus gets [$(once eicar virus-new)]"
	got=$(./nuntius server list 2>&1)
	[[ $got != *"so mail waits"* && $got != *"needs the update"* ]] || die "server list: $got"
	until_ok 60 "a copy of it is in the quarantine" in_quarantine 2
	mail_program "after the update"
	sent "$bob" "$to" send-as || die "the send-as right: $(<"$tmp/smtp")"
	! sent carol@two.example.test "$to" no-right && grep -q '^553 ' "$tmp/smtp" || die "without a right: $(<"$tmp/smtp")"
	to=both@example.test takes text both || die "the alias"
	to=alice@other.example.test takes text alias-domain || die "the alias domain"
	for m in send-as both alias-domain; do until_ok 60 "$m of 0.3.0 works" has "$m"; done
	to=$bob until_ok 60 "the alias has its second target" has both
	got=$(to=never@example.test once text never)
	[[ $got == "550 "* ]] || die "an alias that was never made gets [$got]"
	until_ok 240 "status has no warning" quiet
	docker compose stop filter-gate
	until_ok 240 "status warns while the filter gate is stopped" warned
	docker compose start filter-gate
	until_ok 240 "and is quiet again" quiet
	for m in before between after; do has "$m" || die "the mail $m is not there"; done
	./nuntius mailbox add "$later" --quota 1GiB --password-stdin <<<"$password"
	to=$later until_ok 120 "a new mailbox gets mail" takes text later
	to=$later until_ok 60 "its mail is there" has later
	pass "the update is done"
	documented after "sed -i 's/^EDGE_IPV6=.*/EDGE_IPV6=/' .env"
	documented after 'docker compose up -d --no-build'
	documented after 'sudo rm /etc/sysctl.d/91-nuntius.conf'
	documented after 'sudo sysctl -w net.ipv6.ip_nonlocal_bind=0'
	! on_ipv6 || die "with an empty EDGE_IPV6 there is still a port on 2001:db8::10"
	until_ok 120 "with an empty EDGE_IPV6 a mail passes" takes text switched
	until_ok 60 "and is there" has switched
fi

echo "---- update: back to 0.3.0"
[ "$half" = half ] || { name=back && stream back; }
documented back "$check"
documented back 'docker compose stop nuntius'
documented back '(umask 077; docker compose exec -T postgres pg_dump -U nuntius -Fc nuntius > nuntius-new.dump)'
documented back 'docker compose exec -T postgres pg_restore -f /dev/null < nuntius-new.dump'
drop="docker compose exec -T postgres psql -U nuntius -d nuntius -c 'DROP SCHEMA public CASCADE; CREATE SCHEMA public'"
restore='docker compose exec -T postgres pg_restore -U nuntius -d nuntius --exit-on-error < nuntius-0.3.0.dump'
documented back "$drop"
documented back "$restore"
if [ "$half" != half ]; then
	# The step can be undone.
	eval "$drop" && eval "${restore/0.3.0.dump/new.dump}"
	documented back 'docker compose start nuntius'
	control_up() { [ "$(docker inspect -f '{{.State.Health.Status}}' nuntius-nuntius-1)" = healthy ]; }
	until_ok 120 "undone: control runs with the newer database" control_up
	[ "$(sql "SELECT count(*) FROM mailboxes WHERE local_part = 'later'")" = 1 ] || die "the newer database is not back"
	docker compose stop nuntius
	eval "$drop" && eval "$restore"
fi
documented back 'docker compose down --remove-orphans'
documented back 'docker volume rm nuntius_control-gate-pki nuntius_edge-gate-pki nuntius_store-gate-pki nuntius_filter-gate-pki'
[ -z "$(documented back 'docker volume ls --quiet --filter name=gate-pki')" ] || die "a volume of a gate is left"
if [ "$half" != half ]; then
	documented back "sed -i 's/^EDGE_IPV6=.*/EDGE_IPV6=2001:db8::10/' .env"
	documented back "echo 'net.ipv6.ip_nonlocal_bind=1' | sudo tee /etc/sysctl.d/91-nuntius.conf"
	documented back 'sudo sysctl -p /etc/sysctl.d/91-nuntius.conf'
fi
release OLD
documented back 'docker compose up -d --no-build'
documented back 'docker compose rm --stop --force agent'
documented back 'docker volume rm nuntius_agent-identity nuntius_agent-journal nuntius_agent-staging nuntius_agent-token'
documented back 'docker compose up -d --no-build agent'
on_ipv6 || die "the edge of 0.3.0 has no port on 2001:db8::10"
until_ok 60 "edge-acme has port 443 again, and edge-front is gone" has_443 edge-acme
until_ok 120 "control of 0.3.0 answers" ./nuntius server list
documented back '(umask 077; ./nuntius server token mail-one --rejoin > token)'
documented back 'docker compose exec -T agent nuntius agent token < token && rm token'
ready() { [ -n "$(docker compose logs --no-log-prefix agent | grep -x 'agent: ready')" ]; }
until_ok 300 "the server has joined again" ready
until_ok 300 "0.3.0 takes mail again" takes text back
settled "$name"
marks=(before waits between back)
[ "$half" = half ] || marks+=(after switched)
for m in "${marks[@]}"; do until_ok 60 "the mail $m is there" arrived "$m"; done
[ "$(running nuntius)" = "$old_version" ] && [ "$(running agent)" = "$old_version" ] || die "control runs $(running nuntius), the agent $(running agent)"
old_virus || die "the copy of the virus from before the update cannot be read"
refused_virus virus-back || die "the test virus gets [$(once eicar virus-back)]"
if [ "$half" != half ]; then
	got=$(to=$later once text unknown)
	[[ $got == "550 "* ]] || die "a mailbox from after the backup gets [$got]"
	./nuntius mailbox add "$later" --quota 1GiB --password-stdin <<<"$password"
	to=$later until_ok 120 "made again, it gets mail" takes text again
	to=$later has later || die "its old mail is not there"
	pass "and its old mail is there"
fi
mail_program "after the way back"
pass "0.3.0 runs again with all mail"
