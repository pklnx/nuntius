#!/usr/bin/env bash
# Sourced by scripts/two-stores-test.sh (test 29, pklnx/nuntius#7): mail from
# outside, through the published port 25, on both stores. The numbers in brackets
# are the assertions of the plan.
#
# First a public certificate for the edge, which the logins below need.
#
#  1. A mailbox, name+word, an alias, an alias domain and a catch-all reach the
#     right store [2]; unknown and disabled names get 550 [3]. The mark for the
#     folder Junk counts only when it does not come from the sender
#     (pklnx/nuntius#162).
#  2. A full mailbox keeps its mail waiting, not that of others [14].
#  3. A store is away, or hangs: the other store's mail arrives, also the copy of
#     one mail to both; the rest arrives once afterwards [10].
#  4. nuntius-edge is away: accepted mail waits, new mail gets 451, never 550 [8].
#  5. The addresses of the two stores are exchanged: mail waits and nobody can log
#     in, because the edge checks the name of the store. Put right, all arrives.
#  6. The login ports: scripts/two-stores-login.sh.
#  7. A refused mail is released: scripts/two-stores-release.sh.
#  8. At the end: exactly the expected names were refused for good, no mail was
#     returned to its sender, and the queue is empty.
#
# Every mail through port 25 is from another domain: with an address of ours it would go into
# the folder Junk (pklnx/nuntius#165). The filter takes the sender away, because nothing
# confirms it, so a returned mail could only be in the log and the queue of Postfix.

both=("mail-one alice" "store-two bob")

# smtp25 <mail or -> <bytes> <recipient...>: one SMTP session. Prints "RCPT
# <recipient> <reply>" and, when all of them are taken, "QUEUED <ID>" or "DATA
# <reply>". With - it only asks for the recipients. <mail> as in lmtp. $header is one
# more header line.
header=
smtp25() {
	(
		exec 3<>"/dev/tcp/${EDGE_IPV4:?}/25" || exit 0
		mail=$1 bytes=$2 taken=1
		shift 2
		reply() {
			while IFS= read -r -t 120 l <&3; do [[ $l =~ ^[0-9]{3}\  ]] && { r=${l%$'\r'}; return; }; done
			echo "no answer"
			exit 0
		}
		say() { printf '%s\r\n' "$1" >&3; reply; }
		reply
		say "EHLO probe.example.test"
		say "MAIL FROM:<dave@elsewhere.test>"
		for m; do
			say "RCPT TO:<$m>"
			echo "RCPT $m $r"
			[[ $r == 250\ * ]] || taken=0
		done
		[ "$mail" != - ] && [ "$taken" = 1 ] || { say QUIT; exit 0; }
		say DATA
		[[ $r == 354\ * ]] || { echo "DATA $r"; exit 0; }
		{
			printf '%s\r\n' "Message-ID: <$mail@probe.example.test>" "Subject: subject_$mail" ${header:+"$header"} "" "text_$mail is the text."
			[ "$bytes" = 0 ] || yes "$(printf '%070d\r' 0)" | head -n $((bytes / 72))
			printf '.\r\n'
		} >&3
		reply
		[[ $r == "250 2.0.0 Ok: queued as "* ]] && echo "QUEUED ${r##* }" || echo "DATA $r"
		say QUIT
	) 2>/dev/null || true
}
# accept <mail> <recipient...>: port 25 takes the mail for all of them; its queue ID
# is in $id. Tried again only while no text was sent, and not after a 5xx.
bytes=0
accept() {
	local got end=$((SECONDS + 120))
	while :; do
		got=$(smtp25 "$1" "$bytes" "${@:2}")
		id=$(sed -n 's/^QUEUED //p' <<<"$got")
		[ -z "$id" ] || return 0
		if grep -Eq '^DATA |^RCPT [^ ]+ 5' <<<"$got" || ! grep -Eq '^RCPT [^ ]+ 4' <<<"$got" && [ -n "$got" ] || [ "$SECONDS" -ge "$end" ]; then
			fail "port 25 does not take the mail $1 for ${*:2}: $got"
			return 1
		fi
		sleep 1
	done
}
# refused <why> <recipient>: port 25 answers 550, for good.
refusals=()
refused() {
	local got end=$((SECONDS + 120))
	while got=$(smtp25 - 0 "$2"); [[ $got != "RCPT $2 "[25]* ]] && [ "$SECONDS" -lt "$end" ]; do sleep 1; done
	[[ $got != "RCPT $2 5"* ]] || refusals+=("550 $2")
	[[ $got == "RCPT $2 550 5.1.1 "* ]] && pass "$1: $got" || fail "$1: want 550, got $got"
}
postfix_log() { docker compose logs --no-log-prefix edge-postfix 2>/dev/null; }
# tries <ID> <mailbox> <status>: how often Postfix logged that outcome.
tries() { grep -c " $1: to=<$2@example\.test>.* status=$3 " <<<"$(postfix_log)" || true; }
# has <ID> <mailbox> <status> [more than <n>]
has() { [ "$(tries "$1" "$2" "$3")" -gt "${4:-0}" ]; }
sent() { until_ok 300 "$1 is delivered to $3" has "$2" "$3" sent || fail "$(postfix_log | grep " $2: " | tail -5)"; }
waits() { until_ok 300 "$1 waits for $3" has "$2" "$3" deferred || fail "$(postfix_log | grep " $2: " | tail -5)"; }
why() { postfix_log | sed -n "s/.* $1: to=<$2@example\.test>.* status=deferred //p" | tail -1; }
# again <ID> <mailbox> <status> [<n>]: asks Postfix to try the mail again, until has.
again() {
	docker compose exec -T edge-postfix postqueue -i "$1" >/dev/null 2>&1 || true
	has "$@"
}
retried() { until_ok 300 "$1 is delivered to $3 on another try" again "$2" "$3" sent || fail "$(postfix_log | grep " $2: " | tail -5)"; }
queue_empty() { local q; q=$(docker compose exec -T edge-postfix postqueue -j) && [ -z "$q" ]; }
in_force_now() { until_ok 300 "$1" in_force || die "$(./nuntius server list 2>/dev/null)"; }

echo "---- 29: a certificate for the login ports"
# After the listeners, before all logins. Without a certificate each connection to 993,
# such as that of the listener test, can leave a login process of edge Dovecot that
# answers every login with UNAVAILABLE (docs/development/flaky-tests.md).
. scripts/mail-client.sh
certificate ca "synthetic CA" ca
new_certificate one
id=$(./nuntius server list 2>/dev/null | awk '$1 == "mail-one" { print $NF }')
{
	./nuntius tls configure --mode imported --dns-name mail.example.org --edge "$id" &&
		cat "$tmp/one.pem" "$tmp/one.key" | ./nuntius tls import --bundle-stdin
} >/dev/null || die "certificate"
in_force_now "both servers know the certificate"
# smtp <port> <user> <password> <line...>
smtp() { submit "$1" "EHLO probe.example.test" "AUTH PLAIN $(plain "$2@example.test" "$3")" "${@:4}" QUIT; }
smtp_login() { grep -q '^235 ' <<<"$(smtp "$1" alice "$password")"; }
# read_imap <user>, read_pop3 <user> [number of the mail]
read_imap() { program 993 "a LOGIN $1@example.test $password" "b SELECT INBOX" "c FETCH * BODY.PEEK[]" "d LOGOUT"; }
read_pop3() { program 995 "USER $1@example.test" "PASS $password" STAT "RETR ${2:-1}" QUIT; }
imap_login() { grep -q '^a OK' <<<"$(read_imap "$1")"; }
pop3_login() { grep -q '^+OK Logged in' <<<"$(read_pop3 "$1")"; }
for port in 465 587; do until_ok 180 "alice can log in on $port" smtp_login "$port" || fail "$(<"$tmp/openssl.log")"; done
until_ok 180 "alice can log in on 993" imap_login alice || die "$(read_imap alice)"
until_ok 60 "alice can log in on 995" pop3_login alice || die "$(read_pop3 alice)"

echo "---- 29: mail from outside [2]"
{
	./nuntius domain add catch.test --group ci && ./nuntius alias-domain add alias.test --domain example.test &&
		./nuntius alias add team@example.test --target alice@example.test --target bob@example.test &&
		./nuntius alias add @catch.test --target alice@example.test --target bob@example.test &&
		./nuntius mailbox add frank@example.test --quota 1GiB --store store-two.store.nuntius.internal --password-stdin <<<"$password" &&
		./nuntius mailbox set frank@example.test --state disabled &&
		./nuntius mailbox add gina@example.test --quota 1MiB --store store-two.store.nuntius.internal --password-stdin <<<"$password" &&
		./nuntius group add other && ./nuntius domain add other.test --group other &&
		./nuntius mailbox add mallory@other.test --quota 1GiB --store mail-one.store.nuntius.internal --password-stdin <<<"$password"
} >/dev/null || die "addresses for the mail tests"
in_force_now "both servers know the new addresses"
n=0
# inbound <recipient> <"server mailbox"...>
inbound() {
	local p mail=inbound-$((n += 1))
	accept "$mail" "$1" || return 0
	for p in "${@:2}"; do sent "the mail to $1" "$id" "${p#* }"; done
	lies "the mail to $1" "$mail" "${@:2}"
}
inbound alice@example.test "mail-one alice"
inbound bob@example.test "store-two bob"
inbound alice+news@example.test "mail-one alice"
inbound bob+news@example.test "store-two bob"
inbound alice@alias.test "mail-one alice"
inbound bob@alias.test "store-two bob"
inbound team@example.test "${both[@]}"
inbound anything@catch.test "${both[@]}"

echo "---- 29: names that port 25 refuses [3]"
refused "an unknown name" erin@example.test
refused "a disabled mailbox" frank@example.test
{
	./nuntius mailbox add erin@example.test --quota 1GiB --store mail-one.store.nuntius.internal --password-stdin <<<"$password" &&
		./nuntius mailbox set frank@example.test --state active
} >/dev/null || die "erin and frank"
in_force_now "both servers know erin and that frank is active"
inbound erin@example.test "mail-one erin"
inbound frank@example.test "store-two frank"

echo "---- 29: the folder Junk"
# in_folder <what> <mail> <folder>: erin has the mail there.
in_folder() {
	local got
	got=$(on mail-one doveadm search -u erin@example.test mailbox "$3" header message-id "<$2@probe.example.test>" | wc -l)
	[ "$got" -eq 1 ] && pass "$1: in $3" || fail "$1: $got times in $3, want once"
}
# Past Postfix, as after the filter: edge Dovecot and the gate leave the mark as it is.
if deliver marked-1 erin; then
	lies "a mail with the mark of the filter" marked-1 "mail-one erin"
	in_folder "a mail with the mark of the filter" marked-1 Junk
fi
# Each of these goes to Junk when Postfix does not remove it.
forged=0
for header in 'X-Nuntius-Junk: yes' 'x-nuntius-JUNK : yes' $'X-NUNTIUS-JUNK\t:\tYES'; do
	accept "forged-$((forged += 1))" erin@example.test || continue
	sent "a mail with a forged mark" "$id" erin
	lies "a mail with a forged mark" "forged-$forged" "mail-one erin"
	in_folder "a mail with a forged mark, ${header//$'\t'/ }" "forged-$forged" INBOX
done
header=

echo "---- 29: a full mailbox [14]"
# The mail that crosses the limit still arrives.
bytes=5000000 accept full-1 gina@example.test && sent "a mail of 5 MB" "$id" gina
lies "a mail above the quota of 1 MiB" full-1 "store-two gina"
if accept full-2 gina@example.test carol@example.test; then
	full=$id
	sent "a mail to gina and carol" "$full" carol
	waits "a mail to gina and carol" "$full" gina
	got=$(why "$full" gina)
	[[ $got == *"452 4.2.2 "* ]] && pass "the full mailbox is the reason: $got" || fail "gina's mail waits for another reason: $got"
	./nuntius mailbox set gina@example.test --quota 1GiB >/dev/null || die "quota"
	in_force_now "both servers know the higher quota"
	retried "a mail to gina and carol" "$full" gina
	lies "a mail to gina and carol" full-2 "store-two gina" "store-two carol"
fi

# outage <what> <mail>: one mail to both stores while store-two is away, and one more
# for mail-one alone.
outage() {
	accept "$2" team@example.test || return 0
	waiting=$id
	accept "$2-one" alice@example.test || return 0
	sent "$1: a mail for mail-one" "$id" alice
	waits "$1: the mail to both" "$waiting" bob
	sent "$1: the mail to both" "$waiting" alice
}
# over <what> <mail>
over() {
	retried "$1: the mail to both" "$waiting" bob
	held "$1: a mail for mail-one" "$2-one" "mail-one alice"
	all+=("mail-one alice") # that mail
	lies "$1: the mail to both" "$2" "${both[@]}"
}
echo "---- 29: a store is away [10]"
store2 stop store-gate || die "stop store-gate"
outage "store-two's gate is off" off
store2 up -d --no-deps --wait --wait-timeout 120 --no-build --pull never store-gate || die "store-gate does not come back"
over "store-two's gate was off" off
echo "---- 29: a store hangs [10]"
# Paused before the mail is sent: a store that stops after it has the whole mail but
# before its answer gets it twice, as LMTP works.
store2 pause store-dovecot || die "pause store-dovecot"
outage "store-two's Dovecot hangs" hang
store2 unpause store-dovecot || die "unpause store-dovecot"
over "store-two's Dovecot hung" hang

echo "---- 29: nuntius-edge is away [8]"
# With both gates off, the mail is accepted and still waits when nuntius-edge stops.
docker compose stop store-gate && store2 stop store-gate || die "stop the store gates"
if accept no-edge team@example.test; then
	waiting=$id
	for m in alice bob; do waits "both gates are off: the mail to both" "$waiting" "$m"; done
	docker compose stop nuntius-edge || die "stop nuntius-edge"
	docker compose up -d --no-deps --wait --wait-timeout 120 --no-build --pull never store-gate &&
		store2 up -d --no-deps --wait --wait-timeout 120 --no-build --pull never store-gate || die "the store gates do not come back"
	for m in alice bob; do
		before=$(tries "$waiting" "$m" deferred)
		until_ok 300 "without nuntius-edge another try for $m is put off" again "$waiting" "$m" deferred "$before" || true
		has "$waiting" "$m" sent && fail "delivered to $m without nuntius-edge"
	done
	for m in alice nobody; do
		got=$(smtp25 - 0 "$m@example.test")
		[[ $got == "RCPT $m@example.test 451 "* ]] && pass "without nuntius-edge: $got" || fail "without nuntius-edge $m@ gets [$got], want 451"
	done
	docker compose up -d --no-deps --wait --wait-timeout 120 --no-build --pull never nuntius-edge || die "nuntius-edge does not come back"
	for m in alice bob; do retried "nuntius-edge is back: the mail to both" "$waiting" "$m"; done
	lies "nuntius-edge was away: the mail to both" no-edge "${both[@]}"
	refused "nuntius-edge is back: an unknown name" nobody@example.test
fi

echo "---- 29: the addresses of the two stores are exchanged"
address1=$(address "$config" store-gate mesh) address2=$(store_server_gate 41)
# exchange <address of mail-one> <address of store-two>: over a free third one.
exchange() {
	./nuntius server configure mail-one --store-gate-ipv4 "$(store_server_gate 42)" --edge-gate-ipv4 "$(address "$config" edge-gate edge-private)" &&
		./nuntius server configure store-two --store-gate-ipv4 "$2" &&
		./nuntius server configure mail-one --store-gate-ipv4 "$1" --edge-gate-ipv4 "$(address "$config" edge-gate edge-private)" || die "server configure"
}
# visits <since> <bytes>: the servers whose store gate has logged a connection of
# edge Dovecot since then with that number of bytes from the edge (a pattern). The
# edge has a good certificate, so a gate lets it in also at the wrong address; there
# it must leave without a word.
visits() {
	local line="identity=edge-dovecot:.* \"bytes in\"=$2 "
	{
		! grep -q "$line" <<<"$(docker compose logs --no-log-prefix --since "$1" store-gate 2>&1)" || echo mail-one
		! grep -q "$line" <<<"$(store2 logs --no-log-prefix --since "$1" store-gate 2>&1)" || echo store-two
	} | xargs
}
visits_both() { [ "$(visits "$@")" = "mail-one store-two" ]; }
# mismatch <since> <lmtp or imap-login> <server>: that part of edge Dovecot has
# refused the certificate at the server's address.
mismatch() {
	grep -q " $2[(:].*certificate doesn't match expected host name $3\.store\.nuntius\.internal" \
		<<<"$(docker compose logs --no-log-prefix --since "$1" edge-dovecot 2>&1)"
}
now() { date -u +%Y-%m-%dT%H:%M:%S.%NZ; }
exchange "$address2" "$address1"
in_force_now "both servers run the publication with the wrong addresses"
since=$(now) failed_before=$failed failed=0
if accept exchanged team@example.test; then
	waiting=$id
	for m in alice bob; do waits "wrong addresses: the mail to both" "$waiting" "$m"; done
	for m in alice bob; do
		got=$(imap_once "$m" | grep '^a1 ' || true)
		[[ $got == "a1 NO [SERVERBUG] "* ]] && pass "wrong addresses: $m cannot log in: $got" || fail "wrong addresses: the login of $m: [$got]"
	done
	for s in "${stores[@]}"; do
		for p in lmtp imap-login; do
			until_ok 60 "wrong addresses: the edge's $p refuses the certificate at $s's address" mismatch "$since" "$p" "$s" || true
		done
	done
	until_ok 60 "wrong addresses: the edge was at both stores and left without a word" visits_both "$since" 0 || true
	got=$(visits "$since" '[1-9][0-9]*')
	[ -z "$got" ] || fail "wrong addresses: the edge has sent something to $got"
	exchange "$address1" "$address2"
	in_force_now "both servers run the publication with the right addresses"
	for m in alice bob; do retried "right addresses: the mail to both" "$waiting" "$m"; done
	lies "right addresses: the mail to both" exchanged "${both[@]}"
	until_ok 60 "right addresses: the edge speaks to both stores" visits_both "$since" '[1-9][0-9]*' || true
fi
if [ "$failed" = 0 ]; then
	failed=$failed_before
else
	echo "edge Dovecot's log since the exchange:"
	docker compose logs --no-log-prefix --since "$since" edge-dovecot 2>&1
fi

. scripts/two-stores-login.sh

. scripts/two-stores-release.sh

echo "---- 29: nothing refused by mistake, nothing returned"
want=$(printf '%s\n' "${refusals[@]}" | sort)
refused_ones() {
	got=$(postfix_log | sed -nE 's/.* reject: [A-Z-]+ from [^ ]+: (5[0-9]{2}) .* to=<([^>]*)>.*/\1 \2/p' | sort)
	[ "$got" = "$want" ]
}
until_ok 60 "Postfix refused for good only: ${want//$'\n'/, }" refused_ones || fail "Postfix refused for good [${got//$'\n'/, }], want [${want//$'\n'/, }]"
got=$(grep -E 'status=bounced|status=expired|sender non-delivery' <<<"$(postfix_log)" || true)
[ -z "$got" ] && pass "no mail was returned" || fail "returned: $got"
until_ok 60 "the queue is empty" queue_empty || fail "$(docker compose exec -T edge-postfix postqueue -p)"
