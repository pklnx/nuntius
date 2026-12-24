#!/usr/bin/env bash
# Test 15b (pklnx/nuntius#27, #44): the operator's path. Starts the template or
# the extracted release bundle in the current directory as the Compose project
# $1, with fresh volumes, and enrols the server with nothing but the commands
# of docs/operations/agent.md: `migrate`, `up -d`, `server add`, `server configure`,
# `agent token`. Run on a host with Docker, with COMPOSE_PROFILES, the edge
# addresses and the images in the environment.
#
#  1. Before the enrolment nothing is accepted; without `server configure` the
#     joined server gets no configuration and no store.
#  2. Then the store becomes active, and every service is healthy. The public
#     start key opens both doveadm APIs before the first set and neither after it.
#  3. A mailbox: LMTP to edge Dovecot arrives encrypted on the store, and an IMAP
#     login through the edge reads it.
#  4. Disabling the mailbox ends its open session, and a new login is refused.
#  5. After a restart of the agent and with the agent stopped, mail and
#     logins go on; it does not join a second time, and changed profiles
#     change nothing.
#  6. The token and the password are in no log, no argument and no environment;
#     no container restarted; the test bootstrap refuses this server.
#  7. Mail from outside through the published port 25 (pklnx/nuntius#5): put off
#     (451) before the enrolment; then name+word@ arrives at name@, an unknown
#     name gets 550 and another server's address 554. Eight mails of 50 MB at
#     once arrive, go through the disk and not through memory, and leave no
#     temporary file.
#  8. An own certificate, as docs/operations/tls.md imports it: through a pipe into
#     ./nuntius, twice. A pipe without the key, without the chain or cut off is
#     refused and changes nothing. The key is in no output of the wrapper, not
#     even under `sh -x`, and in no log, argument or environment.
#  9. A mail program from outside (pklnx/nuntius#5): no login before the import;
#     with that certificate alice logs in on 465, 587, 993 and 995 of the
#     published address, sends a mail and reads it. A wrong password is refused.
#
# Only synthetic data under example.test; no mail leaves the machine.
set -euo pipefail

: "${1:?the Compose project}"
export COMPOSE_PROJECT_NAME=$1 NUNTIUS_SERVER_NAME=mail-one
checkout=$(cd "$(dirname "$0")/.." && pwd)
failed=0
pass() { echo "pass 15b: $*"; }
fail() {
	echo "FAIL 15b: $*" >&2
	[ -z "${GITHUB_ACTIONS:-}" ] || echo "::error::test 15b: $*"
	failed=1
}
die() {
	fail "$*"
	docker compose ps -a >&2
	docker compose logs --no-log-prefix --tail 60 agent nuntius >&2
	exit 1
}

tmp=$(mktemp -d)
session=
cleanup() {
	[ -z "$session" ] || docker rm -f "$session" >/dev/null 2>&1 || true
	rm -f "$tmp"/*
	rmdir "$tmp"
}
trap cleanup EXIT

config=$(docker compose --profile '*' config --format json)
helper_image=$(jq -r '.services["groupware-memcached"].image' <<<"$config")
addr() { jq -r --arg s "$1" --arg n "$2" '.services[$s].networks[$n].ipv4_address' <<<"$config"; }
edge=$(addr edge-dovecot edge-private)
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
# talk <host> <port> <line...>: SMTP or LMTP, one reply per line; "." ends DATA.
talk() {
	timeout 90 docker run --rm --pull never --network "${COMPOSE_PROJECT_NAME}_edge-private" --cap-drop ALL \
		--security-opt no-new-privileges:true --user 65534:65534 --read-only --entrypoint bash "$helper_image" -c '
		exec 3<>"/dev/tcp/$1/$2" || exit 0; shift 2
		reply() { while IFS= read -r -t 40 l <&3; do echo "${l%$'"'\r'"'}"; [[ $l =~ ^[0-9]{3}\  ]] && return; done; exit 0; }
		reply; for c in "$@"; do printf "%s\r\n" "$c" >&3; reply; done' _ "$@" 2>&1 || true
}
deliver() { # <subject>
	talk "$edge" 24 "LHLO probe.example.test" "MAIL FROM:<sender@example.test>" "RCPT TO:<alice@example.test>" \
		DATA "Subject: $1"$'\r\n\r\n'"plain text of $1"$'\r\n.' QUIT
}
delivered() { grep -q '^250 2\.0\.0 .*Saved' <<<"$(deliver "$1")"; }
# imap <command...>: a login as alice, then the commands; the password goes in
# over stdin, so that no argument holds it.
imap() {
	timeout 60 docker run --rm -i --pull never --network "${COMPOSE_PROJECT_NAME}_edge-private" --cap-drop ALL \
		--security-opt no-new-privileges:true --user 65534:65534 --read-only --entrypoint bash "$helper_image" -c '
		read -r pw; exec 3<>"/dev/tcp/$1/143" || exit 0; shift
		read -r -t 10 l <&3
		n=0; for c in "LOGIN alice@example.test $pw" "$@" LOGOUT; do
			n=$((n + 1)); printf "a%s %s\r\n" "$n" "$c" >&3
			while IFS= read -r -t 40 l <&3; do echo "${l%$'"'\r'"'}"; [[ $l == "a$n "* ]] && break; done
		done' _ "$edge" "$@" <<<"$password" 2>&1 || true
}
reads() { grep -q "plain text of $1" <<<"$(imap "SELECT INBOX" "FETCH 1:* BODY.PEEK[TEXT]")"; }
login_is() { grep -q "^a1 $1" <<<"$(imap)"; }
store_is() { [ "$(./nuntius server list 2>/dev/null | awk '$1 == "mail-one" { print $3 }')" = "$1" ]; }
# agent_log <pattern> [since]: the log goes into a variable first. In a pipe,
# grep -q can end `logs` early, and pipefail then turns the hit into a miss.
agent_log() {
	local log
	log=$(docker compose logs --no-log-prefix ${2:+--since "$2"} agent 2>&1) && grep -q -- "$1" <<<"$log"
}
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
# start_key <edge|store>: the HTTP status of an empty request with the start key
# to that Dovecot's doveadm API, as the agent's user. Without `Connection: close`: a
# refused request would hang with it.
start_key() {
	local key
	key=$(printf '%064d' 0 | base64 | tr -d '\n')
	timeout 30 docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true \
		--user 65532:65532 --group-add 1000 --group-add 2528 --read-only --entrypoint perl \
		--mount "type=volume,src=${COMPOSE_PROJECT_NAME}_$1-dovecot-api,dst=/api,readonly,volume-nocopy" "$helper_image" -MIO::Socket::UNIX -e '
		$s = IO::Socket::UNIX->new("/api/doveadm.sock") or die "no socket: $!\n";
		print $s "POST /doveadm/v1 HTTP/1.1\r\nHost: doveadm\r\nAuthorization: X-Dovecot-API $ARGV[0]\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n[]";
		print((split / /, <$s>)[1])' "$key" 2>&1 || true
}
start_key_opens() { [ "$(start_key "$1")" = 200 ]; }
start_key_is() { # <status> <when>
	local r got
	for r in edge store; do
		got=$(start_key "$r")
		[ "$got" = "$1" ] && pass "$2 the start key gets $got from the $r API" || fail "$2 the start key gets [$got] from the $r API, want $1"
	done
}
healthy() { [ "$(docker inspect -f '{{.State.Health.Status}}' "$(docker compose ps -q "$1")")" = healthy ]; }

# mail25 <recipient> <subject> [bytes]: one mail from the host's network to the
# published port 25; prints the replies.
mail25() {
	timeout 300 docker run --rm --pull never --network host --cap-drop ALL \
		--security-opt no-new-privileges:true --user 65534:65534 --read-only --entrypoint bash "$helper_image" -c '
		exec 3<>"/dev/tcp/$1/25" || exit 0
		reply() { while IFS= read -r -t 120 l <&3; do echo "${l%$'"'\r'"'}"; [[ $l =~ ^[0-9]{3}\  ]] && return; done; exit 0; }
		reply; for c in "EHLO probe.example.test" "MAIL FROM:<sender@example.test>" "RCPT TO:<$2>" DATA; do printf "%s\r\n" "$c" >&3; reply; done
		[[ $l == 354* ]] || exit 0
		printf "Subject: %s\r\n\r\nplain text of %s\r\n" "$3" "$3" >&3
		yes "$(printf "%070d\r" 0)" | head -n $(($4 / 72)) >&3
		printf ".\r\n" >&3; reply' _ "${EDGE_IPV4:?}" "$1" "$2" "${3:-0}" 2>&1 || true
}
accepted() { grep -q '^250 2\.0\.0 Ok: queued' <<<"$(mail25 "$@")"; }
queue_empty() { [ -z "$(docker compose exec -T edge-postfix postqueue -j)" ]; }

echo "---- 15b: start, not enrolled"
./nuntius migrate
docker compose up -d --no-build --pull never
until_ok 60 "the agent waits for its token" agent_log 'not enrolled: ' || die "no waiting agent"
got=$(deliver early)
grep -q '^451 4\.3\.0' <<<"$got" && pass "not enrolled: $(grep -m1 '^451' <<<"$got")" || fail "not enrolled: LMTP to the edge answers $(xargs -0 <<<"$got")"
for r in edge store; do # the store's Dovecot starts last
	until_ok 60 "before the first set the start key opens the $r API" start_key_opens "$r" || start_key "$r"
done

got=$(mail25 alice@example.test early)
grep -q '^451 4\.3\.' <<<"$got" && pass "not enrolled: port 25 puts mail off: $(grep -m1 '^451' <<<"$got")" || fail "not enrolled: port 25 answers $(xargs -0 <<<"$got")"

echo "---- 15b: enrol"
(umask 077 && ./nuntius server add mail-one --roles control,edge,store >"$tmp/token") || die "server add"
docker compose exec -T agent nuntius agent token <"$tmp/token" || die "agent token"
until_ok 60 "the agent has joined" agent_log 'msg=enrolled' || die "no join"
# A new process says how its first pass ended: enrolled, it has asked control.
since=$(now)
docker compose restart agent
until_ok 60 "without server configure the agent gets no configuration" agent_log 'agent: not ready' "$since" || true
store_is - && pass "without server configure there is no store" || fail "without server configure: $(./nuntius server list 2>/dev/null)"
./nuntius server configure mail-one --store-gate-ipv4 "$(addr store-gate mesh)" --edge-gate-ipv4 "$(addr edge-gate edge-private)" || die "server configure"
until_ok 240 "the store is active" store_is active || die "the store never became active"
until_ok 60 "the agent is ready" agent_log 'agent: ready' "$since" || true
docker compose up -d --wait --wait-timeout 300 --no-build --pull never && pass "every service is healthy" || die "not every service is healthy"
start_key_is 401 "after the first set"
./nuntius server list 2>/dev/null

echo "---- 15b: mail"
./nuntius group add ci && ./nuntius domain add example.test --group ci || die "group or domain"
./nuntius mailbox add alice@example.test --quota 1GiB --password-stdin <<<"$password" || die "mailbox add"
until_ok 120 "LMTP to the edge reaches the store" delivered first || die "$(deliver again)"
until_ok 60 "IMAP through the edge reads the mail" reads first || die "$(imap "SELECT INBOX")"
got=$(docker compose exec -T -u 1000:1000 store-dovecot sh -c '
	f=$(find /srv/vmail -path "*/Maildir/*/*" -type f \( -path "*/new/*" -o -path "*/cur/*" \)); [ -n "$f" ] || { echo "no mail file"; exit; }
	for i in $f; do head -c 7 "$i" | grep -q CRYPTED || echo "no mail_crypt header"; done
	grep -rlF "plain text of" /srv/vmail || true' 2>&1)
[ -z "$got" ] && pass "the mail is encrypted on the store" || fail "the store's mail files: $got"

echo "---- 15b: revocation"
session=$COMPOSE_PROJECT_NAME-15b-session
docker run --rm -i --name "$session" --pull never --network "${COMPOSE_PROJECT_NAME}_edge-private" --cap-drop ALL \
	--security-opt no-new-privileges:true --user 65534:65534 --read-only --entrypoint bash "$helper_image" -c '
	exec 3<>"/dev/tcp/$1/143"; read -r l <&3; read -r pw; printf "a LOGIN alice@example.test %s\r\n" "$pw" >&3
	while IFS= read -r -t 300 l <&3; do echo "${l%$'"'\r'"'}"; [[ $l == "a OK"* ]] && echo OPEN; done; echo CLOSED' _ "$edge" \
	<<<"$password" >"$tmp/session" 2>&1 &
said() { grep -qx "$1" "$tmp/session"; }
until_ok 30 "a session of alice is open" said OPEN || die "no session: $(<"$tmp/session")"
said CLOSED && fail "the session ended by itself" || true
./nuntius mailbox set alice@example.test --state disabled || die "mailbox set"
until_ok 120 "disabling the mailbox ends the open session" said CLOSED || die "the session stays open"
until_ok 30 "a new login is refused" login_is 'NO \[AUTHENTICATIONFAILED\]' || fail "$(imap)"
./nuntius mailbox set alice@example.test --state active || die "mailbox set"
until_ok 120 "active again, alice can log in" login_is OK || die "$(imap)"

echo "---- 15b: the agent restarts and stops"
since=$(now)
COMPOSE_PROFILES=edge docker compose up -d --no-build --pull never --no-deps agent
until_ok 90 "recreated with the profile edge alone, the agent is ready" agent_log 'agent: ready' "$since" || die "not ready after the restart"
agent_log 'the change is ignored' "$since" && pass "it keeps its roles and says so" || fail "no message on the changed profiles"
agent_log 'msg=enrolled' "$since" && fail "the agent joined again" || pass "it keeps its identity"
store_is active && delivered second && reads second && pass "mail and logins go on after the restart" || fail "after the restart: $(deliver again) $(imap)"
docker compose up -d --no-build --pull never --no-deps agent
docker compose stop agent
delivered third && reads third && pass "mail and logins go on without the agent" || fail "without the agent: $(deliver again) $(imap)"
docker compose start agent
until_ok 90 "the agent is healthy again" healthy agent || true

echo "---- 15b: mail from outside"
accepted alice+news@example.test outside && until_ok 60 "mail to name+word on port 25 arrives" reads outside || fail "mail from outside: $(mail25 alice@example.test again)"
got=$(mail25 nobody@example.test unknown)
grep -q '^550 5\.1\.1' <<<"$got" && pass "an unknown name: $(grep -m1 '^550' <<<"$got")" || fail "an unknown name: $(xargs -0 <<<"$got")"
got=$(mail25 someone@foreign.test relay)
grep -q '^554 5\.7\.1' <<<"$got" && pass "no relay: $(grep -m1 '^554' <<<"$got")" || fail "relay: $(xargs -0 <<<"$got")"
./nuntius mailbox add large@example.test --quota 1GiB --password-stdin <<<"$password" || die "mailbox add"
until_ok 120 "a new mailbox gets mail" accepted large@example.test new || die "$(mail25 large@example.test again)"
pids=()
for n in 1 2 3 4 5 6 7 8; do
	accepted large@example.test "large$n" 50000000 &
	pids+=($!)
done
for n in "${pids[@]}"; do wait "$n" || fail "a mail of 50 MB is not accepted"; done
until_ok 180 "eight mails of 50 MB leave the queue" queue_empty || fail "$(docker compose exec -T edge-postfix postqueue -p)"
got=$(docker compose exec -T -u 1000:1000 store-dovecot sh -c 'find /srv/vmail/example.test/large -path "*/Maildir/new/*" -type f | wc -l' 2>&1)
[ "$got" = 9 ] && pass "all of them are on the store, once" || fail "the store has $got mails of large@, want 9"
got=$(docker compose exec -T -u 1000:1000 edge-dovecot sh -c 'for f in /var/lib/nuntius-lmtp-temp/* /var/lib/nuntius-lmtp-temp/.[!.]*; do [ ! -e "$f" ] || echo "$f"; done' 2>&1)
[ -z "$got" ] && pass "no temporary file is left on the edge" || fail "temporary files on the edge: $got"
log=$(docker compose logs --no-log-prefix edge-dovecot 2>&1) || fail "no log of edge Dovecot"
got=$(grep -Em3 'iostream-temp|safe_mkstemp|killed with signal|Out of memory' <<<"$log" || true)
[ -z "$got" ] && pass "edge Dovecot kept no mail in memory and lost no process" || fail "edge Dovecot: $got"

echo "---- 15b: secrets, restarts and the edge"
docker compose logs --no-log-prefix >"$tmp/logs" 2>&1
docker inspect $(docker compose ps -aq) | jq '.[] | [.Config, .Args, .HostConfig]' >>"$tmp/logs"
if grep -qFf "$tmp/token" "$tmp/logs" || grep -qF "$password" "$tmp/logs"; then
	fail "the token or the password is in a log, an argument or an environment"
else
	pass "neither the token nor the password is in a log, an argument or an environment"
fi
got=$(docker inspect -f '{{.Name}} {{.RestartCount}} {{.State.OOMKilled}}' $(docker compose ps -aq) | grep -v ' 0 false$' || true)
[ -z "$got" ] && pass "no container restarted or ran out of memory" || fail "restarted or out of memory: $got"
if got=$(bash "$checkout/scripts/edge-bootstrap-test.sh" "$COMPOSE_PROJECT_NAME" 2>&1); then
	fail "the test bootstrap accepts an enrolled server"
elif grep -q 'this server is enrolled' <<<"$got"; then
	pass "the test bootstrap refuses an enrolled server"
else
	fail "the test bootstrap: $(tail -c 300 <<<"$got")"
fi
reads first && pass "the replica is still the agent's" || fail "login after the test bootstrap: $(imap)"
echo "---- 15b: an own certificate through a pipe"
# The product refuses names under .test, so this one is under example.org.
cat >"$tmp/openssl.cnf" <<'EOF'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign
[leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:mail.example.org
EOF
# certificate <file> <subject> <section> [option...]: a new key and its certificate.
certificate() {
	local file=$tmp/$1 subject=$2 section=$3
	shift 3
	(umask 077 && openssl req -x509 -config "$tmp/openssl.cnf" -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
		-days 90 -subj "/CN=$subject" -extensions "$section" -keyout "$file.key" -out "$file.pem" "$@") 2>"$tmp/openssl.log" ||
		die "openssl: $(<"$tmp/openssl.log")"
}
new_certificate() { # <file>
	certificate "$1" "synthetic mail" leaf -CA "$tmp/ca.pem" -CAkey "$tmp/ca.key"
	cat "$tmp/ca.pem" >>"$tmp/$1.pem"
	grep -v -- ----- "$tmp/$1.key" >>"$tmp/key-lines"
}
# import: the pipe on stdin into the wrapper; its trace and output go to a file.
import() { sh -x ./nuntius tls import --bundle-stdin >>"$tmp/import" 2>&1; }
# The empty stdin: in refused, the wrapper would else read the pipe here.
version() { ./nuntius tls status </dev/null 2>/dev/null | sed -n 's/^certificate_version //p'; }
refused() { # <what> <message>: the pipe on stdin is refused and changes nothing
	local before after
	before=$(version)
	if sh -x ./nuntius tls import --bundle-stdin >"$tmp/last" 2>&1; then
		fail "$1 is imported"
	elif ! grep -q -- "$2" "$tmp/last"; then
		fail "$1: $(tail -n 3 "$tmp/last")"
	else
		pass "$1 is refused: $(grep -m1 -- "$2" "$tmp/last")"
	fi
	cat "$tmp/last" >>"$tmp/import"
	after=$(version)
	[ "$before" = "$after" ] || fail "$1 changed the version from [$before] to [$after]"
}
# tls_to <port>: stdin and stdout over TLS to the published port, with the
# certificate checked.
tls_to() {
	local starttls=()
	[ "$1" != 587 ] || starttls=(-starttls smtp)
	timeout 60 openssl s_client -quiet -connect "${EDGE_IPV4:?}:$1" "${starttls[@]}" \
		-servername mail.example.org -verify_hostname mail.example.org -verify_return_error -CAfile "$tmp/ca.pem" || true
}
# program <port> <line...>: IMAP or POP3. All lines go out at once; the last one
# must end the session.
program() { printf '%s\r\n' "${@:2}" | tls_to "$1" 2>&1; }
# submit <port> <line...>: SMTP. Each line waits for the reply to the one before,
# because Postfix refuses a client that does not (554) and logs what it sent. So the
# messages of openssl must stay apart: one looks like a reply.
submit() {
	local port=$1 c l
	shift
	coproc TLS { tls_to "$port" 2>"$tmp/openssl.log"; }
	# openssl reads the greeting of 587 itself.
	[ "$port" = 587 ] || set -- "" "$@"
	for c in "$@"; do
		[ -z "$c" ] || printf '%s\r\n' "$c" >&"${TLS[1]}"
		while IFS= read -r l <&"${TLS[0]}"; do echo "${l%$'\r'}"; [[ $l =~ ^[0-9]{3}\  ]] && continue 2; done
		return 0
	done
}
plain() { printf '\0alice@example.test\0%s' "$1" | base64 | tr -d '\n'; } # <password>
sends() { # <port> <subject>
	grep -q '^250 2\.0\.0 Ok: queued' <<<"$(submit "$1" "EHLO probe.example.test" "AUTH PLAIN $(plain "$password")" "MAIL FROM:<alice@example.test>" \
		"RCPT TO:<alice@example.test>" DATA "Subject: $2"$'\r\n\r\n'"plain text of $2"$'\r\n.' QUIT)"
}
imap_out() { program 993 "a LOGIN alice@example.test $1" "b SELECT INBOX" "c FETCH 1:* BODY.PEEK[TEXT]" "d LOGOUT"; } # <password>
imap_reads() { grep -q "plain text of $1" <<<"$(imap_out "$password")"; }
pop3_login() { grep -q '^+OK Logged in' <<<"$(program 995 "USER alice@example.test" "PASS $password" QUIT)"; }
certificate ca "synthetic CA" ca
new_certificate one
new_certificate two
id=$(./nuntius server list 2>/dev/null | awk '$1 == "mail-one" { print $NF }')
./nuntius tls configure --mode imported --dns-name mail.example.org --edge "$id" || die "tls configure"
got=$(imap_out "$password")
grep -q '^a ' <<<"$got" && fail "without a certificate 993 answers a login" || pass "without a certificate there is no login on 993"
cat "$tmp/one.pem" "$tmp/one.key" | import || die "tls import: $(tail -n 3 "$tmp/import")"
grep -q '^imported: names mail.example.org, expires .*, certificates 2, certificate_version 1$' "$tmp/import" ||
	fail "the import does not say what it imported: $(tail -n 3 "$tmp/import")"
grep '^warning: ' "$tmp/import" && fail "a warning about a good certificate" || true
[ "$(version)" = 1 ] && pass "the certificate is imported" || fail "tls status: $(./nuntius tls status 2>&1)"
refused "a pipe without the key" 'no private key' <"$tmp/two.pem"
refused "a pipe without the chain" 'no certificate' <"$tmp/two.key"
refused "a pipe that ends early" 'cut off' < <(cat "$tmp/two.pem" "$tmp/two.key" | head -c -40)
refused "an empty pipe" 'is empty' </dev/null
cat "$tmp/two.key" "$tmp/two.pem" | import || fail "the second import: $(tail -n 3 "$tmp/import")"
./nuntius tls status --check >"$tmp/status" 2>&1 && grep -qx 'certificate_version 2' "$tmp/status" &&
	pass "a later import replaces it" || fail "tls status: $(<"$tmp/status")"

echo "---- 15b: a mail program from outside"
until_ok 180 "alice reads mail on 993, with the imported certificate" imap_reads first || fail "993: $(imap_out "$password")"
until_ok 60 "alice logs in on 995" pop3_login || fail "995: $(program 995 QUIT)"
for port in 465 587; do
	until_ok 60 "alice sends on $port" sends "$port" "by$port" && until_ok 60 "the mail from $port arrives" imap_reads "by$port" ||
		fail "$port: $(submit "$port" "EHLO probe.example.test" QUIT) $(tail -n 3 "$tmp/openssl.log")"
done
got=$(submit 465 "EHLO probe.example.test" "AUTH PLAIN $(plain wrong)" QUIT)
grep -q '^535 ' <<<"$got" && pass "a wrong password on 465: $(grep -m1 '^535' <<<"$got")" || fail "a wrong password on 465: $got"
got=$(imap_out wrong)
grep -q '^a NO \[AUTHENTICATIONFAILED\]' <<<"$got" && pass "a wrong password on 993 is refused" || fail "a wrong password on 993: $got"
docker compose logs --no-log-prefix >"$tmp/logs" 2>&1
docker inspect $(docker compose ps -aq) >>"$tmp/logs"
grep -q 'exec -T nuntius nuntius tls import --bundle-stdin' "$tmp/import" || fail "no trace of the wrapper: $(<"$tmp/import")"
if [ "$(wc -l <"$tmp/key-lines")" -lt 4 ] || grep -qFf "$tmp/key-lines" "$tmp/import" "$tmp/status" "$tmp/logs"; then
	fail "a private key is in an output of the wrapper, a log, an argument or an environment"
else
	pass "no private key is in an output of the wrapper, a log, an argument or an environment"
fi
if grep -qF -e "$password" -e "$(plain "$password")" "$tmp/logs"; then
	fail "alice's password is in a log, an argument or an environment"
else
	pass "alice's password is in no log, argument or environment"
fi
[ "$failed" = 0 ] && echo "15b passed"
exit "$failed"
