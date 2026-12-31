#!/bin/sh
# Real Postfix against the real edge service (nuntius edge, built from
# this checkout), synthetic signed replicas only: postmap, unauthenticated
# RCPT and relay checks (pklnx/nuntius#33), and SMTP SASL through the
# source-built Dovecot (nuntius-dovecot) with the shipped nuntius.lua,
# null sender and authenticated external deferral (pklnx/nuntius#34). The
# Nuntius, Postfix and Dovecot images must be verified IDs
# (tools/check-image-pins -verify-built); nothing is pulled. Then the same with
# the production main.cf and master.cf, and with mail (TestReceiving,
# pklnx/nuntius#5): no relay, the answers, delivery and the limits; and the login
# ports 465 and 587 (TestSubmission), also when a mailbox is locked or gets a new
# password while sessions are open (TestSessions, pklnx/nuntius#136), and the limits
# for connections and recipients (TestSending, pklnx/nuntius#136), the ban of an
# address that guesses passwords (TestBans, pklnx/nuntius#161), the mark for the
# folder Junk, which only the filter may set (TestMark, pklnx/nuntius#162), that
# no mail comes in past the filter (TestFilter, pklnx/nuntius#160), a queue that
# 0.2.0 leaves behind (TestOldQueue, pklnx/nuntius#163), what waits and who sent it
# (TestWaitingMail), and that mail and Postfix itself end in order (TestEnds). The way
# out to other servers (pklnx/nuntius#163), with stand-ins for them: no open relay
# (TestNoOpenRelay), whose mail leaves (TestWayOut), how (TestOtherServers), each mail
# once (TestOutage), and what a failure notice shows (TestNotices). Mail from outside
# that goes on to other servers (pklnx/nuntius#166): what they get and what comes back
# (TestForward), what happens when something on the way is missing (TestForwardFailures),
# and how much goes on (TestForwardLimits).
set -eu
: "${NUNTIUS_EDGE_TEST_IMAGE:?set the verified Nuntius image ID}"
: "${NUNTIUS_DOVECOT_TEST_IMAGE:?set the verified nuntius-dovecot image ID}"
: "${NUNTIUS_POSTFIX_TEST_IMAGE:?set the verified Postfix image ID}"
cd "$(dirname "$0")/.."
# The verified nuntius-dovecot image ID (sha256:<64 hex>), never a tag.
id_hex=${NUNTIUS_DOVECOT_TEST_IMAGE#sha256:}
case "$NUNTIUS_DOVECOT_TEST_IMAGE ${#id_hex}" in
  sha256:*' 64') ;;
  *) id_hex=x ;;
esac
case $id_hex in
  *[!0-9a-f]*) echo 'expected the verified nuntius-dovecot image ID (sha256:<64 hex>)' >&2; exit 1 ;;
esac
export NUNTIUS_EDGE_TEST_IMAGE NUNTIUS_POSTFIX_TEST_IMAGE NUNTIUS_DOVECOT_TEST_IMAGE
docker image inspect "$NUNTIUS_EDGE_TEST_IMAGE" "$NUNTIUS_POSTFIX_TEST_IMAGE" "$NUNTIUS_DOVECOT_TEST_IMAGE" --format '{{.Architecture}} {{.Id}}'
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
# Two parts side by side, each about half of the time. Every test must be in one of them.
one='TestPostfixIntegration TestSubmission TestBans TestSending TestOldQueue TestMark TestForward TestForwardFailures TestForwardLimits'
two='TestReceiving TestFilter TestSessions TestEnds TestWaitingMail TestNoOpenRelay TestWayOut TestOtherServers TestOutage TestNotices'
part() { # <name> <tests>
  GOMAXPROCS=2 go test -count=1 -v -timeout=10m -run "^($(echo "$2" | tr ' ' '|'))\$" ./tools/edge-postfix-probe >"$out/$1" 2>&1
}
part one "$one" &
first=$!
failed=0
part two "$two" || failed=1
wait "$first" || failed=1
cat "$out/one" "$out/two"
[ "$failed" = 0 ]
# The tests ran (no skip for a missing image).
for test in $one $two; do
  grep -q "^--- PASS: $test " "$out/one" "$out/two"
done
