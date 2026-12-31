#!/usr/bin/env bash
# Sourced by scripts/two-stores-mail.sh (test 29): `nuntius quarantine release`, from the
# refused mail to the mailbox (pklnx/nuntius#167).
#
#  1. A mail with the test virus, to an alias of frank on store-two. It is refused, and control
#     has the copy. Then the alias also leads to an address outside.
#  2. The agent is killed when it has sent three of the five pieces to edge Dovecot:
#     nobody has the mail. When the time of that try is over, it arrives once and only at
#     frank, without another look of the filter and with nothing sent outside.
#  3. The mailbox of gina is full: carol has a second mail at once, gina when
#     there is room, and each of them once.

control_write() {
	docker compose exec -T postgres sh -c 'PGPASSWORD=$POSTGRES_PASSWORD psql -h /var/run/postgresql -U nuntius -d nuntius -v ON_ERROR_STOP=1 -qAtc "$1"' _ "$1"
}
eicar=$(printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EIC' 'AR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | base64 -w 0)
# refuse <mail> <bytes> <recipient...>: port 25 refuses a mail with the test virus, and
# $copy is its number in the quarantine.
refuse() {
	local got count
	count=$(control_sql "SELECT count(*) FROM refused_mails WHERE copy = 'kept'")
	header=$(printf '%s\r\n' "MIME-Version: 1.0" 'Content-Type: multipart/mixed; boundary="part"' "" --part "Content-Type: application/octet-stream" \
		"Content-Transfer-Encoding: base64" "" "$eicar" --part "Content-Type: text/plain")
	got=$(smtp25 "$1" "$2" "${@:3}")
	header=
	[[ $got == *"DATA 554 5.7.1 this mail contains a virus" ]] && pass "port 25 refuses the mail $1" || { fail "the mail $1 with the test virus: $got"; return 1; }
	kept() { [ "$(control_sql "SELECT count(*) FROM refused_mails WHERE copy = 'kept'")" -gt "$count" ]; }
	until_ok 60 "control has the copy of $1" kept || return 1
	copy=$(control_sql "SELECT max(id) FROM refused_mails WHERE copy = 'kept'")
}
# looks <mail>: how often the log of rspamd names it.
looks() { grep -c "$1@probe" <<<"$(docker compose logs --no-log-prefix filter-rspamd 2>&1)" || true; }
# released <mailbox> <state>: what control knows about $copy.
released() {
	[ "$(control_sql "SELECT r.state FROM refused_mail_releases r JOIN mailboxes m ON m.id = r.mailbox_id WHERE r.mail_id = $copy AND m.local_part = '$1'")" = "$2" ]
}

echo "---- 29: a refused mail is released, and the agent is killed meanwhile"
./nuntius alias add mixed@example.test --target frank@example.test >/dev/null || die "the alias"
in_force_now "both servers know the alias"
if refuse released-1 5000000 mixed@example.test; then
	# What counts is where the alias leads at the release.
	{
		./nuntius dkim add example.test --selector one && ./nuntius dkim activate example.test --selector one && ./nuntius domain sending on example.test &&
			./nuntius alias set mixed@example.test --add-external x@elsewhere.test
	} >/dev/null || die "an alias that leads outside"
	in_force_now "both servers know that the alias leads outside"
	before=$(looks released-1)
	[ "$before" -gt 0 ] || fail "the log of rspamd does not name the mail"
	got=$(./nuntius quarantine release "$copy" 2>&1 || true)
	[[ $got == *"this mail contains a virus. If you are sure, repeat with --with-virus"* ]] && pass "without --with-virus: refused" || fail "without --with-virus: $got"
	# Control stands still when it is asked for the fourth piece, and only then: stable, so
	# that a query which only counts the pieces does not call it.
	control_write "CREATE FUNCTION stand_still() RETURNS boolean STABLE LANGUAGE plpgsql AS 'BEGIN PERFORM pg_sleep(50); RETURN true; END';
		ALTER TABLE refused_mail_pieces RENAME TO refused_mail_pieces_real;
		CREATE VIEW refused_mail_pieces AS SELECT mail_id, n, CASE WHEN n < 3 OR stand_still() THEN sealed END AS sealed FROM refused_mail_pieces_real" || die "the view"
	control_write "INSERT INTO refused_mail_releases (mail_id, mailbox_id, ordered_at, due_at) SELECT $copy, id, now(), now() FROM mailboxes WHERE local_part = 'frank'" || die "the order"
	stands_still() { [ "$(control_sql "SELECT count(*) > 0 FROM pg_stat_activity WHERE wait_event = 'PgSleep'")" = t ] && released frank sending; }
	until_ok 60 "the agent has sent three pieces" stands_still || true
	docker compose kill -s KILL agent || die "kill the agent"
	control_write "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE wait_event = 'PgSleep';
		DROP VIEW refused_mail_pieces; DROP FUNCTION stand_still; ALTER TABLE refused_mail_pieces_real RENAME TO refused_mail_pieces" >/dev/null || die "the table"
	released frank sending || fail "control does not know the try of the killed agent"
	held "the agent is killed" released-1
	docker compose up -d --no-deps --wait --wait-timeout 120 --no-build --pull never agent || die "the agent does not come back"
	control_write "UPDATE refused_mail_releases SET lease_until = now() WHERE state = 'sending'" || die "the lease"
	until_ok 60 "control knows that the try is over" released frank waiting || true
	held "the agent is back" released-1
	control_write "UPDATE refused_mail_releases SET due_at = now()" || die "the next try"
	got=$(./nuntius quarantine release "$copy" --with-virus 2>/dev/null || true)
	echo "$got"
	[[ $got == *"not sent to an address outside this installation: x@elsewhere.test"* ]] || fail "release does not name the address outside: $got"
	until_ok 120 "frank has the mail" released frank done || fail "$(docker compose logs --no-log-prefix --tail 20 agent edge-dovecot 2>&1)"
	lies "the released mail" released-1 "store-two frank"
	[ "$(looks released-1)" = "$before" ] && pass "the filter did not look at it again" || fail "the log of rspamd names the mail $before times before and $(looks released-1) after"
	got=$(on store-two doveadm fetch -u frank@example.test text mailbox INBOX header message-id "<released-1@probe.example.test>" | sed -n 1,20p | tr -d '\r')
	[[ $got == *$'\nX-Nuntius-Released: '* && $got == *$'\nX-Nuntius-Sender: dave@elsewhere.test'* && $got == *"Return-Path: <>"* ]] &&
		pass "its header has the time and the old sender, and its envelope none" || fail "the header of the released mail: $got"
	got=$(./nuntius quarantine show "$copy" 2>/dev/null || true)
	[[ $got == *"  frank@example.test: arrived at "* ]] && pass "quarantine show says who has it" || fail "quarantine show: $got"
	got=$(./nuntius quarantine release "$copy" --with-virus 2>&1 || true)
	[[ $got == *"To deliver it once more, add --again"* ]] && pass "a second release does nothing" || fail "a second release: $got"
fi

echo "---- 29: one mailbox of a released mail is full"
if refuse released-2 0 gina@example.test carol@example.test; then
	quota=$(control_sql "SELECT quota_bytes FROM mailboxes WHERE local_part = 'gina'")
	./nuntius mailbox set gina@example.test --quota 1MiB >/dev/null || die "quota"
	in_force_now "both servers know the lower quota"
	got=$(./nuntius quarantine release "$copy" --with-virus 2>/dev/null || true)
	echo "$got"
	[[ $got == *"has arrived: carol@example.test"* && $got == *"did not reach gina@example.test yet: the mailbox is full"* ]] ||
		fail "release with a full mailbox says: $got"
	held "gina's mailbox is full" released-2 "store-two carol"
	./nuntius mailbox set gina@example.test --quota "$((quota / 1048576))MiB" >/dev/null || die "quota"
	in_force_now "both servers know the higher quota"
	control_write "UPDATE refused_mail_releases SET due_at = now() WHERE state = 'waiting'" || die "the next try"
	until_ok 120 "gina has the mail" released gina done || true
	lies "gina's mailbox has room" released-2 "store-two gina" "store-two carol"
fi
