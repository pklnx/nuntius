#!/bin/bash
# The filter (pklnx/nuntius#160): a mail passes only if every check that it needs has
# finished; without an answer it waits at the sender (451).
#
#   scripts/filter-test.sh [part]...    all parts, or some:
#
#   rule     the rule itself: good, empty, missing, broken, with an error at its start,
#            in the middle, in a late answer and at the end
#   clamd    every answer of clamd, from a test server; the real one stopped and paused
#   olefy    Office files; olefy stopped and paused; a slow file and others beside it
#   mails    the mark, and about 110 ways to send the test virus
#   other    another rule wants another result
#   sender   who sends: signatures and the From line with a login, confirmed senders
#            without one, no filter.json, a silent resolver
#   spam     points for mail from outside, ordinary mails, our own addresses, the marks for
#            the folder Junk
#   forward  mail that goes on to another server, through an alias or to a return address: what
#            is refused, and the header for the edge on everything that must stay here
#   learn    what the filter remembers: learned words, the operator's command, mail of users that
#            teaches, the end of what was learned, the delay, and filter-valkey stopped, hanging,
#            full and started again
#   quarantine  the copy of each refused mail for control: which mail leaves one, control
#            that is away or comes back, too many at once, a broken quarantine.lua
#   lists    block lists of others, played by the test's name server: who is asked about what, what the
#            answers count, a list that refuses us, is silent or comes back; and the numbers
#            for `nuntius status`
#   size     the largest mail, one byte more, and rspamd's memory
#   load     ten costly mails and a small one beside them, with the real signatures
#   gates    the same through the edge gate and the filter gate: a virus, the rule
#            that becomes empty behind an open gate, no clamd, and memory with a
#            series of the largest mails: rspamd must stay below 90 % of its limit
#   names    only the domains of the senders, their mail servers and the address that a mail
#            comes from are asked about over DNS
#
# The parts before `gates` ask rspamd without the gates, so that a broken rule shows
# itself and not only a closed port.
#
# All parts run with filter-valkey. What must hold without it too stands in `learn`: a virus,
# an Office file, forgeries and ordinary mails.
#
# It starts the filter of docker-compose.yml (its images, addresses, limits, health
# checks and clamd's start script) with scripts/testdata/filter/compose.yml on top, and
# in front of it a real Postfix. clamd has only the test's own signature, except in
# `load`. No container has a way out. Counter-proofs are lines that say so.
#
#   NUNTIUS_IMAGE, NUNTIUS_POSTFIX_IMAGE, NUNTIUS_OLEFY_IMAGE  verified image IDs
#   FILTER_TEST_PROJECT  prefix of what it creates and removes (nuntius-filter-test)
#   FILTER_TEST_SUBNET   first two octets of its networks (10.160)
#   FILTER_TEST_KEEP     1: leave the containers there at the end
#
# Needs Docker, Compose, Go and jq. The upstream images must be there: it pulls nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
for image in "${NUNTIUS_IMAGE:?set the verified image ID}" "${NUNTIUS_POSTFIX_IMAGE:?set the verified image ID}" "${NUNTIUS_OLEFY_IMAGE:?set the verified image ID}"; do
	[[ $image =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "expected a verified image ID (sha256:<64 hex>), got $image" >&2; exit 1; }
done

all="rule clamd olefy mails other sender spam forward learn quarantine lists size load gates names"
parts=${*:-$all}
for part in $parts; do
	case " $all " in *" $part "*) ;; *) echo "no part $part; there are: $all" >&2; exit 2 ;; esac
done

data=scripts/testdata/filter
project=${FILTER_TEST_PROJECT:-nuntius-filter-test}
export NUNTIUS_SUBNET4=${FILTER_TEST_SUBNET:-10.160} NUNTIUS_SUBNET6=fd7c:3b9e:5a22 NUNTIUS_LOG_DRIVER=local
export NUNTIUS_FILTER_BRIDGE=nuntius-ftest COMPOSE_PROFILES=filter,edge NUNTIUS_POSTGRES_PASSWORD=unused EDGE_IPV6=
net=$NUNTIUS_SUBNET4.5
tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/filter-test.XXXXXX")
chmod 755 "$tmp"
export FILTER_TEST_DIR=$tmp

template() { docker compose --env-file /dev/null --project-directory . -f docker-compose.yml config --format json; }
config=$(template)
FILTER_TEST_RSPAMD=$(jq -r '.services["filter-rspamd"].image' <<<"$config")
export FILTER_TEST_RSPAMD

compose() { docker compose --env-file /dev/null --project-directory . -p "$project" -f docker-compose.yml -f "$data/compose.yml" "$@"; }
start() { compose up -d --no-build --pull never --quiet-pull --no-deps "$@" >"$tmp/up.log" 2>&1 || { cat "$tmp/up.log" >&2; exit 1; }; }
id() { compose ps -aq "$1"; }

[ -z "$(compose ps -aq)" ] || { echo "the project $project exists already: another run, or one that was kept" >&2; rm -r "$tmp"; exit 1; }

cleanup() {
	local rc=$?
	if [ "$rc" != 0 ]; then
		for s in filter-rspamd filter-clamd filter-olefy test-postfix test-login test-gates filter-gate edge-gate; do
			echo "---- log of $s"
			compose logs --no-log-prefix --tail 40 "$s" 2>&1 | cut -c1-300 || true
		done
		# The end of a log is often from much later than the fault. So also its reasons, from the whole log.
		echo "---- why mail waited, from the whole log of filter-rspamd"
		compose logs --no-log-prefix filter-rspamd 2>&1 | grep -E 'not checked|heartbeat|terminat|respawn|hang event' | cut -c1-300 | tail -40 || true
		echo "---- limits and errors, from the whole log of filter-clamd"
		compose logs --no-log-prefix filter-clamd 2>&1 | grep -E 'Heuristics\.Limits|ERROR|WARNING' | cut -c1-300 | tail -40 || true
		if [ -s "$tmp/pressure" ]; then
			echo "---- what this host lacked during the series of large mails (/proc/pressure, and /proc/stat: the 8th number is time taken by other guests)"
			cat "$tmp/pressure"
		fi
	fi
	if [ "${FILTER_TEST_KEEP:-}" != 1 ]; then
		compose down --volumes --timeout 1 >/dev/null 2>&1 || echo "could not remove the project $project" >&2
		rm -r "$tmp"
	fi
	exit "$rc"
}
trap cleanup EXIT

failed=0
fail() { echo "FAIL $*"; failed=$((failed + 1)); }
pass() { echo "ok   $*"; }
ask() { docker exec "$client" python3 /test/ask.py "$@" || failed=$((failed + 1)); }

# ---- the files that the test changes, written in place: a container sees them ----

rule() { cat "${1:-deploy/filter/rspamd/scan.lua}" >"$tmp/scan.lua"; }
sender() { cat "${1:-deploy/filter/rspamd/sender.lua}" >"$tmp/sender.lua"; }
spam() { cat deploy/filter/rspamd/spam.lua >"$tmp/spam.lua" && cat deploy/filter/rspamd/points.lua >"$tmp/points.lua"; }
learn() { cat deploy/filter/rspamd/learn.lua >"$tmp/learn.lua"; }
quarantine() { cat "${1:-deploy/filter/rspamd/quarantine.lua}" >"$tmp/quarantine.lua"; }
lists() { cat deploy/filter/rspamd/lists.lua >"$tmp/lists.lua" && cat deploy/filter/rspamd/status.lua >"$tmp/status.lua"; }
# rspamd's configuration with a change: a sed command.
settings() {
	sed "${1:-}" deploy/filter/rspamd/rspamd.conf >"$tmp/rspamd.conf"
}
# The rule with a change (a sed command), which must match exactly one place.
broken() { # <sed command> [scan|sender|spam|points|lists|status|quarantine]
	local file=${2:-scan}.lua
	sed "$1" "deploy/filter/rspamd/$file" >"$tmp/changed.lua"
	[ "$(diff "deploy/filter/rspamd/$file" "$tmp/changed.lua" | grep -c '^>')" = 1 ] ||
		{ echo "the change does not match one place of $file: $1" >&2; exit 1; }
	cat "$tmp/changed.lua" >"$tmp/$file"
}
rspamd() {
	docker restart -t 2 "$(id filter-rspamd)" >/dev/null
	docker exec "$client" python3 /test/ask.py ready "$net.10"
}
rspamd_refuses() { # <why>
	docker restart -t 2 "$(id filter-rspamd)" >/dev/null
	local code
	code=$(timeout 60 docker wait "$(id filter-rspamd)" || true)
	[ -n "$code" ] && [ "$code" != 0 ] && pass "$1: rspamd does not start (exit $code)" || fail "$1: rspamd runs (exit [$code])"
}
healthy() { # <service>
	local n
	for n in $(seq 240); do
		[ "$(docker inspect -f '{{.State.Health.Status}}' "$(id "$1")")" != healthy ] || return 0
		sleep 0.5
	done
	fail "$1 is not healthy: $(docker inspect -f '{{json .State.Health}}' "$(id "$1")" | cut -c1-300)"
}

# ---- the parts --------------------------------------------------------------------

start_without() { # <rule|sender|spam|points|lists|status>: it does not stay up
	docker compose --env-file /dev/null --project-directory . -p "$project" -f docker-compose.yml -f "$data/compose.yml" -f "$data/compose-no-$1.yml" \
		up -d --no-build --pull never --no-deps filter-rspamd >"$tmp/up.log" 2>&1 || cat "$tmp/up.log"
}

part_rule() {
	local at
	ask postfix text=250 eicar=554 docx=250
	# The four places of an error. `started` is set after all questions have been sent,
	# so the second place is in the middle.
	for at in \
		's/^      check_viruses(task, s)$/      error("fault at the start")/' \
		's/^      s.started = true$/      error("fault in the middle")/' \
		's/^      data = tostring(data):gsub.*$/      error("fault in a late answer")/' \
		's/^      if not s or not s.started then .*$/      error("fault at the end")/'; do
		broken "$at"
		rspamd
		echo "---- the rule with a $(sed 's/.*("\(.*\)").*/\1/' <<<"$at")"
		ask postfix text=451 eicar=451 docx=451
	done
	echo "---- an error at the end and no guard"
	broken 's/^      if not s or not s.started then .*$/      error("fault at the end")/'
	sed 's/^    local ok, err = pcall(fn, ...)$/    local ok, err = true, fn(...)/' "$tmp/scan.lua" >"$tmp/changed.lua"
	! cmp -s "$tmp/scan.lua" "$tmp/changed.lua" || fail "scan.lua has no guard to take away"
	rule "$tmp/changed.lua"
	rspamd
	ask postfix text=250 eicar=250 | sed 's/^ok  /&counter-proof: without the guard /'
	[ "${PIPESTATUS[0]}" = 0 ] || failed=$((failed + 1))
	echo "---- an empty rule: nothing inside rspamd finds that, only the proof from outside (pklnx/nuntius#160)"
	: >"$tmp/scan.lua"
	rspamd
	ask postfix text=250 eicar=250 | sed 's/^ok  /&known: empty rule: /'
	echo "---- a rule that cannot be read"
	echo 'this is ( not Lua' >"$tmp/scan.lua"
	rspamd_refuses "a syntax error"
	ask postfix text=down eicar=down
	{ cat deploy/filter/rspamd/scan.lua; echo 'error("while loading")'; } >"$tmp/scan.lua"
	rspamd_refuses "an error while it is loaded"
	ask postfix text=down eicar=down
	rule
	echo "---- the same for sender.lua, which scan.lua loads"
	: >"$tmp/sender.lua"
	rspamd_refuses "sender.lua is empty"
	echo 'this is ( not Lua' >"$tmp/sender.lua"
	rspamd_refuses "a syntax error in sender.lua"
	ask postfix text=down
	sender
	start_without sender
	rspamd_refuses "sender.lua is not mounted"
	start filter-rspamd
	for at in \
		's/^        if user then check_login(task, s, user) else$/        error("fault in the check of the sender") if user then else/' \
		"s/^    flags = flags or 0\$/    error('fault in the answer of SPF')/" \
		"s/^        s.finished = true\$/        error('fault in the confirmation')/" \
		"s/^  reply.remove_headers\[HEADER\] = 0\$/  error('fault at the end of sender.lua')/"; do
		broken "$at" sender
		rspamd
		echo "---- sender.lua with a $(sed "s/.*(['\"]\(.*\)['\"]).*/\1/" <<<"$at")"
		ask postfix text=451
	done
	sender
	echo "---- the same for spam.lua and the files that it loads"
	local file
	for file in spam points lists status; do
		: >"$tmp/$file.lua"
		rspamd_refuses "$file.lua is empty"
		echo 'this is ( not Lua' >"$tmp/$file.lua"
		rspamd_refuses "a syntax error in $file.lua"
		spam
		lists
		start_without "$file"
		rspamd_refuses "$file.lua is not mounted"
		start filter-rspamd
	done
	broken 's/^    program = 5,/    program = "5",/' points
	rspamd_refuses "points that are no number"
	# A container that is down starts so fast that on a Mac it can still see the old size of a file.
	spam
	sleep 2
	rspamd
	for at in \
		's/^        check_head(task, s)$/        error("fault in the check for spam")/' \
		"s/^  local unproved, trusted, beside = own_addresses(.*\$/  error('fault in the look at our addresses')/" \
		's/^        s.checked = true$//'; do
		broken "$at" spam
		rspamd
		echo "---- spam.lua with: $at"
		ask postfix text=451 eicar=554
	done
	spam
	start_without rule
	rspamd_refuses "a rule that is not mounted"
	ask postfix text=down eicar=down
	start filter-rspamd
	rspamd
	ask postfix text=250 eicar=554
}

# A question is asked a second time after an error, never after silence.
second_try() { # <test server> <text before and after the name of the answer>
	local log n
	log=$(docker logs "$(id "$1")" 2>&1)
	n="$(grep -c "^asked $2unknown$3" <<<"$log" || true) $(grep -c "^asked $2silent$3" <<<"$log" || true)"
	[ "$n" = "$4" ] && pass "$1: a second question after an error, none after silence" ||
		fail "$1: asked $n times for the answers unknown and silent, want $4"
}

part_clamd() {
	echo "---- every answer of clamd (a test server; 5 s in place of 60 s for a question)"
	settings "s|{= env.CLAMD =}|$net.41:3310|; s/clamd_timeout = 60s/clamd_timeout = 5s/"
	rspamd
	ask postfix fake:ok=250 fake:late=250 fake:virus=554 fake:macros=250 fake:phishing=250 \
		"fake:encrypted=mark:encrypted file" "fake:limit=mark:above a limit" \
		"fake:time=mark:time limit" "fake:time-error=mark:time limit" \
		"fake:format=mark:damaged file" "fake:parse=mark:damaged file" "fake:unpack=mark:damaged file" \
		fake:once-format=250 fake:once-closed=250 fake:once-no-memory=250 \
		fake:no-temporary=451 fake:no-memory=451 fake:unknown=451 fake:too-long=451 fake:empty=451 fake:other=451 \
		fake:half=451 fake:no-end=451 fake:closed=451 fake:ok-inside=451 fake:silent=451
	# After a time limit the parts are not asked about, after another limit they are.
	local asked
	asked=$(docker logs "$(id test-clamd)" 2>&1 | sed -nE 's/^asked [^ ]* (whole|part) (time|time-error|limit) .*/\1 \2/p' | sort -u | paste -sd , -)
	[ "$asked" = "part limit,whole limit,whole time,whole time-error" ] && pass "after a time limit clamd is not asked again" ||
		fail "clamd was asked: $asked"
	second_try test-clamd "[^ ]* whole " " " "2 1"
	echo "---- many parts: up to 20 are asked about if clamd did not call the mail clean"
	ask postfix suspicious-20=250 "suspicious-21=mark:too many parts"
	echo "---- no further question after last_question (7 s in place of 60 s)"
	settings "s|{= env.CLAMD =}|$net.41:3310|; s/last_question = 60s/last_question = 7s/"
	rspamd
	ask postfix "slow-parts=mark:time limit"
	settings
	rspamd

	echo "---- the real clamd"
	docker stop -t 1 "$(id filter-clamd)" >/dev/null
	ask postfix text=451 small=451 large=451 eicar=451
	docker start "$(id filter-clamd)" >/dev/null
	healthy filter-clamd
	ask postfix text=250 small=250 large=250 eicar=554
	docker pause "$(id filter-clamd)" >/dev/null
	settings "s/clamd_timeout = 60s/clamd_timeout = 5s/"
	rspamd
	ask postfix small=451 eicar=451
	docker unpause "$(id filter-clamd)" >/dev/null
	settings
	rspamd
	ask postfix small=250 eicar=554
}

part_olefy() {
	local office="Office file with an error"
	ask postfix docx=250 doc-old=250 docx-three=250 docx-other-name=250 docx-empty=250 rtf-as-doc=250 \
		"docx-large=mark:above a limit" "docx-many=mark:too many parts" "docx-tiny=250" \
		"docx-damaged=mark:$office" "ole-damaged=mark:$office" "doc-dot=mark:$office" "doc-damaged-macros=mark:$office" \
		"docx-password=mark:encrypted file" "docx-password-other-name=mark:encrypted file" \
		"docx-password-virus=mark:encrypted file"
	echo "---- every answer of olefy (a test server; 5 s in place of 120 s for a question)"
	settings "s|{= env.OLEFY =}|$net.44:10050|; s/olefy_timeout = 120s/olefy_timeout = 5s/"
	rspamd
	ask postfix olefy:read=250 olefy:warning=250 "olefy:error=mark:$office" "olefy:ended=mark:$office" \
		"olefy:error-read=mark:$office" "olefy:read-error=mark:$office" "olefy:password=mark:encrypted file" \
		"olefy:time=mark:time limit" "olefy:too-long=mark:above a limit" \
		olefy:unknown=451 olefy:read-unknown=451 olefy:not-read=451 olefy:head=451 olefy:empty-list=451 \
		olefy:object=451 olefy:word=451 olefy:garbage=451 olefy:nothing=451 olefy:half=451 olefy:half-list=451 \
		olefy:no-end=451 olefy:closed=451 olefy:silent=451
	# Office files with another ending or as XML: olefy is asked about them too.
	ask postfix word-2003-xml=451 office-xml=451 publisher=451 other-xml=250
	second_try test-olefy "" "\$" "2 1"
	local log
	log=$(docker logs "$(id test-olefy)" 2>&1)
	[ "$(grep -c '^asked time$' <<<"$log") $(grep -c '^asked read$' <<<"$log")" = "1 2" ] &&
		pass "after a time limit olefy is not asked about the next file; otherwise it is" ||
		fail "olefy was asked: $(sort <<<"$log" | uniq -c | xargs)"
	settings
	rspamd
	echo "---- olefy stopped, then silent: only mail with an Office file waits"
	# With 5 s in place of 120 s for a question.
	settings "s/olefy_timeout = 120s/olefy_timeout = 5s/"
	rspamd
	docker stop -t 1 "$(id filter-olefy)" >/dev/null
	ask postfix docx=451 docx-other-name=451 text=250 small=250 eicar=554
	docker start "$(id filter-olefy)" >/dev/null
	healthy filter-olefy
	ask postfix docx=250
	docker pause "$(id filter-olefy)" >/dev/null
	ask postfix docx=451 text=250
	docker unpause "$(id filter-olefy)" >/dev/null
	settings
	rspamd
	ask postfix docx=250
	echo "---- a file that olevba needs very long for"
	ask beside slow-office-three 3 45 30 docx=250 docx-three=250 text=250
	ask postfix docx=250
	[ "$(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' "$(id filter-olefy)")" = "false 0" ] &&
		pass "olefy was not ended or restarted" || fail "olefy was ended or restarted"
}

part_mails() {
	echo "---- the mark, one from outside, and the test text for spam"
	ask postfix text=250 forged-mark=250 "forged-mark-encrypted=mark:encrypted file" spam-test=250 links=250 \
		"encrypted=mark:encrypted file" "unpacks-above=mark:above a limit" "zip-above=mark:above a limit" \
		"zip-sum-above=mark:above a limit" zip-below=250
	echo "---- mails with many parts have no mark, and each part is asked about up to max_clean_parts"
	ask postfix photos-60=250 newsletter-60=250 clean-most=250 "clean-too-many=mark:too many parts"
	ask milter photos-60-virus=554 clean-most-virus=554
	ask postfix "empty-multipart=mark:damaged file" multipart-in-multipart=250
	local answers
	broken "s/^    if part:is_multipart() .*\$/    /"
	rspamd
	answers=$(docker exec "$client" python3 /test/ask.py postfix "empty-multipart=mark:damaged file" || true)
	[[ $answers == *"got '250' with marks []"* ]] && pass "counter-proof: without the check for a multipart without parts there is no mark" ||
		fail "counter-proof: without the check for a multipart without parts: $answers"
	broken 's/^    if i > #texts then$/    if i > #texts or i > 50 then/'
	rspamd
	answers=$(docker exec "$client" python3 /test/ask.py milter photos-60-virus=554 clean-most-virus=554 || true)
	[ "$(grep -c "got '250'" <<<"$answers")" = 2 ] && pass "counter-proof: with questions about 50 parts only, both viruses in a later part pass" ||
		fail "counter-proof: with questions about 50 parts only: $answers"
	rule
	rspamd
	echo "---- ways to send the test virus"
	ask forms
	local without_parts without_both
	missed() { docker exec "$client" python3 /test/ask.py forms | grep -c '^FAIL' || true; }
	broken "s/^    if answer == 'clean' then\$/    if false then/"
	rspamd
	without_parts=$(missed)
	[ "$without_parts" -ge 1 ] && pass "counter-proof: without the questions about the parts after a clean answer $without_parts of them pass" ||
		fail "counter-proof: without the questions about the parts after a clean answer all of them are refused too"
	# The line in front of the mail is a second safety: alone, its absence shows nowhere.
	sed "s/^  end, 'Received: from nuntius.*\$/  end)/" "$tmp/scan.lua" >"$tmp/changed.lua"
	rule "$tmp/changed.lua"
	rspamd
	without_both=$(missed)
	[ "$without_both" -gt "$without_parts" ] && pass "counter-proof: and without the line in front of the mail $without_both" ||
		fail "counter-proof: and without the line in front of the mail $without_both pass, not more than before"
	rule
	rspamd
	echo "---- the login name without the edge's prefix, in rspamd's log"
	local since name
	since=$(docker logs "$(id filter-rspamd)" 2>&1 | wc -l)
	for name in 0a1b2c3d/someone@example.test 0a1b2c3/short@example.test; do
		docker exec "$client" python3 /test/ask.py login "$name" >/dev/null
	done
	docker logs "$(id filter-rspamd)" 2>&1 | tail -n "+$((since + 1))" >"$tmp/log"
	if grep -q 'user: someone@example.test' "$tmp/log" && grep -q 'user: 0a1b2c3/short@example.test' "$tmp/log"; then
		pass "0a1b2c3d/someone@example.test is someone@example.test; another prefix stays"
	else
		fail "the login names in the log: $(grep -o 'user: [^,]*' "$tmp/log" | xargs)"
	fi
}

part_other() {
	echo "---- another rule"
	settings "s|{= env.CLAMD =}|$net.41:3310|; s/^actions {/actions { discard { flags = [\"no_threshold\"]; } quarantine { flags = [\"no_threshold\"]; }/; s/reject = null/reject = 15/; s/add_header = null/add_header = 6/"
	cat deploy/filter/rspamd/scan.lua "$data/other-rule.lua" >"$tmp/scan.lua"
	rspamd
	ask other
	settings
	rule
	rspamd
}

who() { docker exec "$client" python3 /test/sender.py "$@" || failed=$((failed + 1)); }
# A counter-proof: lines of the script must fail with rspamd as it is now, and one of them has the
# text. If not, its exit code and its last lines say why.
fails_in() { # <script> <what> <text> <arguments of the script...>
	local script=$1 what=$2 text=$3 out got code=0
	shift 3
	out=$(docker exec "$client" python3 "/test/$script.py" "$@" 2>&1) || code=$?
	got=$(grep '^FAIL' <<<"$out" || true)
	if grep -qF -- "$text" <<<"$got"; then
		pass "counter-proof: $what: $(grep -c . <<<"$got") fail, such as $(grep -m1 -F -- "$text" <<<"$got" | cut -d' ' -f2- | cut -c1-400)"
	else
		fail "counter-proof: $what: no line FAIL with [$text]; $script.py ended with $code after: $(tail -n 8 <<<"$out" | cut -c1-300)"
	fi
}
who_fails() { fails_in sender "$@"; } # <what> <text> <arguments of sender.py...>
changed_sender() { # <sed command> <what> <text> <arguments of sender.py...>
	broken "$1" sender
	rspamd
	who_fails "${@:2}"
}
# Puts filter.json there as the agent does, and waits until rspamd has read it.
new_data() { # <file>
	local n seen
	reads() { grep -c '(rspamd_proxy) .*nuntius: filter.json' <<<"$(docker logs "$(id filter-rspamd)" 2>&1)" || true; }
	seen=$(reads)
	cp "$1" "$tmp/data/next"
	mv "$tmp/data/next" "$tmp/data/filter.json"
	for n in $(seq 300); do
		[ "$(reads)" = "$seen" ] || { echo "     rspamd read it after $((n / 5)) s"; return; }
		sleep 0.2
	done
	fail "rspamd does not read the new filter.json"
}

# Kills the worker that checks the mails. rspamd starts another one; until then a mail has no answer.
new_worker() {
	docker exec "$(id filter-rspamd)" bash -c '
		for p in /proc/[0-9]*; do
			[[ $(tr "\0" " " <"$p/cmdline") != "rspamd: rspamd_proxy"* ]] || { kill -KILL "${p#/proc/}"; exit; }
		done
		exit 1' || fail "no worker was killed"
	docker exec "$client" python3 /test/ask.py ready "$net.10"
}

log_has() { local log; log=$(docker logs "$(id filter-rspamd)" 2>&1); grep -qF -- "$1" <<<"$log"; }
# The middle of any line of a key that rspamd had.
key_in_log() {
	local log
	log=$(docker logs "$(id filter-rspamd)" 2>&1)
	grep -qF -f <(jq -r '.dkim_keys[].private_key' "$tmp/filter.json" | grep -v -e '^---' -e '^$' | cut -c10-40 | grep '.\{20\}') <<<"$log"
}

# Every header that rspamd signs, from the list in its program, twice in a mail: our rule must
# refuse those, and only those, for which rspamd breaks the signature.
repeated_headers() {
	local names ours theirs
	names=$(docker exec "$(id filter-rspamd)" sh -c 'cat /usr/lib/rspamd/*.so /usr/bin/rspamd | grep -aoE "\(o\)from:[()a-z:-]+"' |
		grep -v ':dkim-signature:' | sort -u)
	[ "$(grep -c . <<<"$names")" = 1 ] || { fail "rspamd's list of signed headers: [$names]"; return; }
	names=$(sed 's/([a-z])//g' <<<"$names" | tr : '\n' | grep -vx from)
	ours=$(docker exec "$client" python3 /test/sender.py repeats $names)
	broken 's/^    for _, name in ipairs(ONCE) do$/    for _, name in ipairs({}) do/' sender
	rspamd
	theirs=$(docker exec "$client" python3 /test/sender.py repeats $names)
	if [ "$(sed 's/ refused$/ broken/' <<<"$ours")" = "$theirs" ] && ! grep -vE ' (refused|good)$' <<<"$ours" && grep -q ' broken$' <<<"$theirs"; then
		pass "of $(wc -w <<<"$names" | xargs) signed headers we refuse those that rspamd wants once: $(sed -n 's/ refused$//p' <<<"$ours" | xargs)"
	else
		fail "signed headers twice, with our rule and without: $(diff <(echo "$ours") <(echo "$theirs") | xargs)"
	fi
	who_fails "without the look at repeated headers" "two lines: To: on.example.test one the header was changed" login "two lines: To" "two lines: Cc" "two lines: Subject" "two lines: Message-ID"
	sender
	rspamd
}

part_sender() {
	# These mails have no date and no Message-ID, and some have so many points that they would wait.
	broken 's/^  delay = 4,/  delay = 14,/' points
	rspamd
	echo "---- with a login"
	who login
	repeated_headers
	echo "---- without a login"
	who outside
	echo "---- through Postfix, whose logins are 0a1b2c3d/ann@on.example.test for one of the two"
	start test-login
	healthy test-login
	who arrives
	echo "---- the check of the sender is not done at task_timeout (2 s in place of 240 s)"
	settings "s/task_timeout = 240s/task_timeout = 2s/"
	rspamd
	who too-slow
	settings "s/task_timeout = 240s/task_timeout = 2s/; s/^  soft_reject_on_timeout = true;$//"
	rspamd
	who_fails "without soft_reject_on_timeout" "in time: not confirmed" too-slow
	settings
	rspamd
	echo "---- our own resolver still knows the SPF record, but does not get the DKIM key"
	touch "$tmp/keys/no-arpa"
	who waits-for-key
	changed_sender "s/^      if signs_for(domain, s) or own(domain) then .*\$//" "without the question after an error with the DKIM key" "not confirmed" waits-for-key
	rm "$tmp/keys/no-arpa"
	sender
	rspamd
	echo "---- our own resolver is silent, then gone"
	docker pause "$(id test-dns)" >/dev/null
	who waits-for-us
	docker unpause "$(id test-dns)" >/dev/null
	docker stop -t 1 "$(id test-dns)" >/dev/null
	who waits-for-us
	changed_sender 's/^  if open then ask_resolver.*$//' "without the question to our resolver" "silent, SPF: not confirmed" waits-for-us
	start test-dns
	echo "---- filter.json: none, then one, a damaged one, and one with other domains"
	cp "$tmp/data/filter.json" "$tmp/filter.json"
	rm "$tmp/data/filter.json"
	sender
	rspamd
	who no-data
	new_data "$tmp/filter.json"
	who login "a key: early"
	head -c 500 "$tmp/filter.json" >"$tmp/half.json"
	new_data "$tmp/half.json"
	who login "a key: early"
	# One letter of a key changed: the last good file stays, and no part of the key is in the log.
	jq -c '(.dkim_keys[] | select(.domain == "early.example.test") | .private_key) |= sub("KEY-----\nM"; "KEY-----\nN")' "$tmp/filter.json" >"$tmp/damaged.json"
	! cmp -s "$tmp/damaged.json" <(jq -c . "$tmp/filter.json") || fail "no key was damaged"
	new_data "$tmp/damaged.json"
	who login "a key: early"
	log_has "filter.json is not used: the DKIM key of early.example.test cannot be read" && pass "the log names the domain of the damaged key" || fail "the log does not name the domain of the damaged key"
	key_in_log && fail "a part of a key is in the log" || pass "no part of a key is in the log"
	broken 's/^    if type(pem) .*$/    if false then/' sender
	rspamd
	docker exec "$client" python3 /test/sender.py login "a key: early" >/dev/null || true
	key_in_log && pass "counter-proof: without a look at the key it is in the log" || fail "counter-proof: without a look at the key it is not in the log"
	sender
	cp "$tmp/filter.json" "$tmp/data/filter.json"
	rspamd
	jq -c '.dkim_keys |= map(select(.domain != "early.example.test"))' "$tmp/filter.json" >"$tmp/less.json"
	new_data "$tmp/less.json"
	who_fails "the key is gone" "a key: early: 451" login "a key: early"
	echo "---- a new worker in place of one that was killed: rspamd itself was started with the old filter.json"
	new_worker
	who_fails "the key is gone, with a new worker" "a key: early: 451" login "a key: early"
	new_data "$tmp/damaged.json"
	new_worker
	ask milter text=451 eicar=554
	echo "---- the same worker with a good file, then new ones with a file that they may not read, and without one"
	new_data "$tmp/less.json"
	ask milter text=250
	chmod 0 "$tmp/data/filter.json"
	new_worker
	ask milter text=451 eicar=554
	log_has "filter.json is not used: /var/lib/nuntius/filter-data/filter.json: Permission denied" && pass "the log says why the file cannot be read" || fail "the log does not say why the file cannot be read"
	rm -f "$tmp/data/filter.json"
	new_worker
	who no-data
	broken 's/^  data, unusable = new, nil$/  data = new/' sender
	cp "$tmp/damaged.json" "$tmp/data/filter.json"
	rspamd
	new_data "$tmp/less.json"
	ask milter text=451 | sed 's/^ok  /&counter-proof: a good file does not end the wait: /'
	[ "${PIPESTATUS[0]}" = 0 ] || failed=$((failed + 1))
	broken 's/^  data = nil$//' sender
	cp "$tmp/filter.json" "$tmp/data/filter.json"
	rspamd
	rm "$tmp/data/filter.json"
	new_worker
	who_fails "a new worker without a file keeps the old keys" "without filter.json, with a login: confirmed" no-data
	broken "s/^  if worker:get_name() ~= 'rspamd_proxy' then return end\$/  if true then return end/" sender
	cp "$tmp/filter.json" "$tmp/data/filter.json"
	rspamd
	new_data "$tmp/less.json"
	new_worker
	docker exec "$client" python3 /test/sender.py login "a key: early" >/dev/null && pass "counter-proof: a new worker that does not read filter.json itself uses the key that is gone" ||
		fail "counter-proof: a new worker that does not read filter.json itself does not use the key that is gone"
	sender
	cp "$tmp/less.json" "$tmp/data/filter.json"
	rspamd
	new_data "$tmp/filter.json"
	echo "---- counter-proofs"
	changed_sender 's/^    local ok = rspamd_plugins.dkim.sign(.*$/    local ok = true/' "without the signature" "a key: on: unsigned" login "a key: on"
	changed_sender 's/^    local ok = rspamd_plugins.dkim.sign(.*$/    local ok = false/' "a signature that fails" "a key: on: 451" login "a key: on"
	changed_sender 's/^  local key = data.keys\[domain\]$/  local key = data.sends[domain] and data.keys[domain]/' "a key only while the switch is on" "a key: early: 451" login "a key: early"
	changed_sender "s/^  if s.sender == '' and domain .*\$/  if false then/" "an empty sender without the alias domains" "From of an alias domain: 554" login "an empty sender, From of an alias domain" "an empty sender, From of an alias domain without a key"
	changed_sender 's/^    if id and data.own\[from\] == id then/    if id and data.own[from] then/' "an empty sender with every domain of ours" "of another domain: unsigned" login "an empty sender, From of an alias domain of another domain" "an empty sender, From of another domain"
	changed_sender "s/^  if s.sender == '' and domain and/  if domain and/" "alias domains for every sender" "From of an alias domain of the sender: on-alias" login "From of an alias domain of the sender" "From of the domain of the sender's alias domain"
	changed_sender "s/^    if mailbox and mailbox:find.*\$//" "an encoded word in the address" "an encoded word in the address: on.example.test" login "From: an encoded word in the address" "From: an encoded word in the address in <>"
	changed_sender 's/^      if not domain or brackets and .*$/      if not domain then return end/' "brackets beside every name" "brackets and an encoded address: on.example.test" login "From: brackets and a quoted address" "From: brackets and an encoded address" "From: brackets and a base64 address" "From: brackets and UTF-7"
	changed_sender 's/^  local rest = text:gsub(.*, function(charset, how, word)$/  local rest = text:gsub("=%?()()()%?=", function(charset, how, word)/' "no encoded word is decoded" "brackets and an encoded name: 554" login "From: brackets and an encoded name" "From: brackets and a base64 name"
	changed_sender 's/^    if decoded:find(.*$/    if false then unclear = true end/' "without a look at the decoded text" "brackets and an encoded address: on.example.test" login "From: brackets and an encoded address" "From: brackets and a base64 address" "From: brackets and a wrong byte"
	changed_sender 's/^    if tostring(util.to_utf8(probe, charset)) ~= probe .*$//' "without a look at the charset" "brackets and UTF-16: on.example.test" login "From: brackets and UTF-16"
	changed_sender 's/^  if data.sends\[domain\] then$/  if false then/' "no key and no question about the switch" "has no key: unsigned" login "a domain that is on and has no key"
	changed_sender "s/^  return not id or data.outside.*\$/  return not id or data.outside[name .. '@' .. id] == true/" "aliases without the word behind +" "with a word: unsigned" login "off, an alias to outside with a word" "off, that alias of another domain"
	changed_sender 's/^  s.confirmed = .*$/  s.confirmed = next(s.confirmed_domains)/' "a signature of any domain" "a domain beside: confirmed" outside "DKIM: a domain beside"
	changed_sender 's/^      if found and policy .*$/      if found then s.confirmed_domains[s.domain] = true end/' "every answer of SPF" "SPF: fail: confirmed" outside "SPF: fail" "SPF: soft"
	changed_sender 's/^    elseif record and bit.band(flags, wrong) == 0 then$/    elseif record then/' "without a look at errors in the record" "confirmed" outside "SPF: gone" "SPF: itself" "SPF: everybody"
	changed_sender "s/^  reply.change_from = ''\$//" "without the empty sender" "SPF: fail" outside "SPF: fail"
	changed_sender 's/^  reply.remove_headers\[HEADER\] = 0$//' "without removing the header from outside" "with the forged header" outside "SPF: pass"
	sender
	spam
	rspamd
}

# The same as who and who_fails, with spam.py and a change of spam.lua or points.lua.
places() { docker exec "$client" python3 /test/spam.py "$@" || failed=$((failed + 1)); }
places_fail() { fails_in spam "$@"; } # <what> <text> <arguments of spam.py...>
changed_spam() { # <spam|points> <sed command> <what> <text> <arguments of spam.py...>
	spam
	broken "$2" "$1"
	rspamd
	places_fail "${@:3}"
}
# sums <points.lua>: whether all kinds together stay below the limit for 554.
sums() {
	awk '/^  refuse = / { refuse = $3 + 0 } /^  [a-z]+ = \{$/ { kind = $1 } /^    most = / { kinds++; if (kind != "lists") sum += $3 }
		END { print sum " of " refuse; exit !(kinds == 4 && sum < refuse) }' "$1"
}

part_spam() {
	local got junk0='s/^  junk = 6,/  junk = 0,/'
	got=$(sums deploy/filter/rspamd/points.lua) && pass "all kinds without lists and learned words: $got points" || fail "all kinds without lists and learned words: $got points"
	sed 's/^    most = 6,/    most = 7,/' deploy/filter/rspamd/points.lua >"$tmp/changed.lua"
	got=$(sums "$tmp/changed.lua") && fail "counter-proof: one kind with one point more: $got" || pass "counter-proof: one kind with one point more: $got"

	echo "---- the points of each thing, and of ordinary mails"
	broken "$junk0" points
	rspamd
	places points
	places ordinary
	echo "---- where ordinary mails and mails with our addresses go"
	spam
	rspamd
	places ordinary-places
	places rules
	echo "---- the name of the mail server is one that somebody can own: the name above it is not ours"
	cp "$tmp/data/filter.json" "$tmp/filter.json"
	jq -c '.mail_name = "example.org"' "$tmp/filter.json" >"$tmp/parent.json"
	new_data "$tmp/parent.json"
	places parent
	new_data "$tmp/filter.json"
	echo "---- our own resolver does not get the DKIM key of our domain"
	touch "$tmp/keys/no-arpa"
	places waits
	rm "$tmp/keys/no-arpa"
	echo "---- who is asked about over DNS"
	places asks
	got=$(questions | tr ' ' '\n' | grep -E '(login|proof)\.example\.test$|^77\.2\.0\.192\.' | paste -sd ' ' - || true)
	[ -z "$got" ] && pass "nobody is asked about a mail with a login or without a client address" || fail "questions about a mail with a login or without a client address: $got"
	got=$(questions | tr ' ' '\n' | grep -E 'outside\.example\.test$|^78\.2\.0\.192\.' | sort | paste -sd ' ' - || true)
	[ "$got" = "78.2.0.192.in-addr.arpa _dmarc.outside.example.test helo.outside.example.test outside.example.test s1._domainkey.signed.outside.example.test" ] &&
		pass "counter-proof: about the same mail from outside: $got" || fail "the questions about a mail from outside: $got"
	echo "---- mails that a pattern could need very long for"
	places slow
	echo "---- what ClamAV and olevba say"
	settings "s|{= env.CLAMD =}|$net.41:3310|"
	rspamd
	places clamd
	settings "s|{= env.OLEFY =}|$net.44:10050|"
	rspamd
	places olefy
	settings
	echo "---- 554 from the limit on (6 points in place of 15)"
	broken 's/^  refuse = 15,/  refuse = 6,/' points
	rspamd
	places refused

	echo "---- counter-proofs"
	changed_spam spam 's/^    if id and not sender.proved(state, id) then .*$//' "without the rule for our addresses" "From: plain: inbox" rules "From: plain" "to an alias outside"
	changed_spam spam 's/^  if stay and sender.leaves(state.recipients) then$/  if false then/' "without the rule for aliases" "to an alias outside: junk" rules "to an alias outside"
	changed_spam spam 's/^  for _, name in ipairs({ JUNK, .*$//' "without removing the marks from outside" "with marks from outside" rules "to an alias outside, from others"
	changed_spam spam 's/^      if not add_domains(task, line, all).*$//' "without a look at the whole odd line" "odd line 27: inbox" rules "From: odd line 27"
	changed_spam spam 's/^      if not add_domains(task, text, all).*$//' "without the decoded line" "odd line 12: inbox" rules "From: odd line 12"
	changed_spam spam "s/:gsub('\[.r.n\](\[ .t\])', '%1')$//" "without joining a line in two parts" "odd line 28: inbox" rules "From: odd line 28"
	changed_spam spam 's/^  if hides then .*$//' "without the rule for a line that can hide an address" "odd line 29: inbox" rules "From: odd line 25" "From: odd line 29"
	changed_spam spam "s/^      elseif sign == '.' or /      elseif /" "without a look at what follows a name" "odd line 40: junk, looks like spam" rules "From: odd line 40"
	changed_spam spam 's/^    local whole = .*$/    local whole = true/' "without a look for encoded words that are not whole" "odd line 53: inbox" rules "From: odd line 53"
	changed_spam spam "s/ or text:find('=?', 1, true) then/ then/" "without the rule for an encoded word that rspamd could not read" "odd line 55: inbox" rules "From: odd line 55"
	changed_spam spam "s/:gsub('%.+', '.'):gsub('^%.', '')//" "without the rule for a dot too many" "odd line 56: inbox" rules "From: odd line 56"
	changed_spam spam "s/^      local ends, after = text:match('^(\[ .t<>/      local ends, after = text:match('^([ \\\\t>/" "without < as a plain end" "From: @<@>: junk" ordinary-places "From: @<@>"
	changed_spam spam 's/^      e = text:match(.*$//' "without the rule for a simple comment" "From: @ (Shop) <@>: junk" ordinary-places "From: @ (Shop) <@>"
	changed_spam spam "s/^  elseif not add_domains(task, state.shown.*$/  elseif false then/" "without a look at a sender in an odd form" "the sender alone, in quotes: inbox" rules "the sender alone, in quotes"
	changed_spam spam "s/^  if asked and all.asked. then/  if asked ~= false then/" "without the rule for a domain that rspamd reads in another way" "a foreign address that goes on after a space: None points" points "a foreign address that goes on after a space"
	changed_spam spam 's/^  if #head > sender.most_head then .*$//' "without the rule for very long header lines" "very long header lines: inbox" rules "very long header lines"
	changed_spam spam "s/^    name = tostring(task:get_resolver():idna.*$//" "without the names of the DNS" "Müller <kasse" ordinary-places "From: Kasse @ Fa. Müller <kasse@club.example.test>"
	changed_spam spam "s/^    if s.again then .*$//" "without a wait for the DNS" "gets an error: 554" rules "to an alias outside, signed, but our key gets an error"
	spam
	broken "s/ or s.trusted\[own(s.domain) or ''\])$/)/" sender
	rspamd
	places_fail "a trusted sender that does not confirm its address" "its address stays: , want None" rules "a trusted sender: its address stays"
	sender
	spam
	broken 's/^        if task:get_user() then return end$//' spam
	rspamd
	places asks
	got=$(questions | tr ' ' '\n' | grep -E 'login\.example\.test$|^77\.2\.0\.192\.' | paste -sd ' ' - || true)
	[ -n "$got" ] && pass "counter-proof: with points for a mail with a login: questions about $got" || fail "counter-proof: with points for a mail with a login nobody is asked"
	changed_spam spam "s/^  while e > 0 and text:find(pattern, e) do .*$/  text = text:gsub(pattern:sub(2) .. '+$', ''); e = #text/" "with a pattern in place of cut" "names in a ZIP, spaces: " slow-small "names in a ZIP, spaces" "the name of a file, dots"
	changed_spam spam 's/^    if #line > sender.most_from then .*$//' "without the limit for a line" "odd line 25: inbox" rules "From: odd line 25"
	changed_spam points 's/^    other_link = 1,/    other_link = 6,/' "as many points for a link as for a forgery" "a mailing list that broke the signature: junk" ordinary-places
	# The next two show themselves in the points.
	spam
	broken "$junk0" points
	broken 's/^    if id and state.trusted\[id\] then .*$//' spam
	rspamd
	places_fail "with the points of a trusted sender" "a trusted sender: 3 points" ordinary "our storage, a trusted sender"
	spam
	broken 's/^    number = math.min(.*$//' spam
	broken "$junk0" points
	rspamd
	places_fail "without the most of each kind" "a scanner of another office: 5 points" ordinary "a scanner of another office"
	spam
	rspamd
}

# The same as who and who_fails, with forward.py.
goes() { docker exec "$client" python3 /test/forward.py "$@" || failed=$((failed + 1)); }
goes_fail() { fails_in forward "$@"; } # <what> <text> <arguments of forward.py...>
changed_forward() { # <sender|spam> <sed command> <what> <text> <arguments of forward.py...>
	sender
	spam
	broken "$2" "$1"
	rspamd
	goes_fail "${@:3}"
}

part_forward() {
	local name beside="a name beside the mail server" web="signed by the domain above the sender's"
	# Keys of domains that are not ours, with their records.
	"$tmp/dkim-probe" keys one {,shop.}example.org {,web1.}brand.example.test test >"$tmp/keys/forward.json"
	cp "$tmp/keys/records.json" "$tmp/records.json"
	jq -s '.[0] + ([.[1][] | {("one._domainkey." + .domain): .record}] | add)' "$tmp/records.json" "$tmp/keys/forward.json" >"$tmp/keys/records.json"
	cp internal/edgereplica/testdata/recipient-spellings.json "$tmp/keys/"
	chmod a+r "$tmp"/keys/*
	cp "$tmp/data/filter.json" "$tmp/filter.json"

	echo "---- to an alias with a target outside, to a return address, and to a mailbox"
	goes cases
	goes addresses
	goes commands
	echo "---- ordinary mails to an alias with a target outside"
	goes ordinary
	echo "---- the copy of a refused mail, mail with a login, and the header through Postfix"
	goes copies
	goes login
	goes arrives
	echo "---- what ClamAV guesses"
	settings "s|{= env.CLAMD =}|$net.41:3310|"
	rspamd
	goes guess
	settings
	rspamd
	echo "---- the filter does not know the alias yet"
	jq -c '.external_aliases = []' "$tmp/filter.json" >"$tmp/old.json"
	new_data "$tmp/old.json"
	goes old
	echo "---- nor the name of the mail server"
	jq -c '.mail_name = ""' "$tmp/filter.json" >"$tmp/no-name.json"
	new_data "$tmp/no-name.json"
	goes no-name
	echo "---- the mail server has a longer name, and one below co.uk"
	for name in mail.eu.example.org mail.example.co.uk; do
		jq -c --arg name "$name" '.mail_name = $name' "$tmp/filter.json" >"$tmp/$name.json"
		new_data "$tmp/$name.json"
		goes beside "$name"
	done
	echo "---- the spellings of recipients that the edge knows"
	docker exec "$client" python3 /test/forward.py spellings-data >"$tmp/spellings.json"
	new_data "$tmp/spellings.json"
	goes spellings
	rm "$tmp/data/filter.json"
	rspamd
	echo "---- without filter.json"
	goes no-data
	cp "$tmp/filter.json" "$tmp/data/filter.json"

	echo "---- counter-proofs"
	changed_forward sender 's/^local function goes_on(text) return .*$/local function goes_on(text) return outside_alias(text) end/' "without the rule for return addresses" "our address, to SRS0: junk" cases "our address"
	changed_forward sender 's/^local function goes_on(text) return outside_alias(text) or /local function goes_on(text) return /' "without the rule for aliases" "our address, to away@off.example.test: junk" cases "our address"
	changed_forward sender 's/^  return #recipients == 0$/  return false/' "without the rule for a recipient that rspamd cannot read" "to a return address, two dots: junk" addresses "a return address, two dots"
	goes_fail "the same through Postfix" "to a return address, a route of two servers: 250" commands
	changed_forward sender 's/^local function beside_us(domain) return .*$/local function beside_us() return false end/' "without the rule for names beside the mail server's" "$beside, to away@off.example.test: inbox" cases "$beside"
	changed_forward spam "s/^    if not id and sender.beside_us(domain) and .* then$/    if not id and sender.beside_us(domain) then/" "names beside the mail server's without a proof" "$beside, signed by it, to away@off.example.test: 554" cases "$beside, signed by it"
	changed_forward spam 's/ and not state.confirmed_domains\[domain\] then$/ and not state.confirmed_domains[domain] and not state.confirmed_domains["example.org"] then/' "with a proof by the domain above" "$beside, signed by the domain above, to away@off.example.test: inbox" cases "$beside, signed by the domain above"
	changed_forward spam "s/^      beside = beside ~= .*$/      beside = 'unproved'/" "without a wait for their key" "$beside, its key gets an error, to away@off.example.test: 554" cases "$beside, its key gets an error"
	changed_forward spam "s/^  if state.sender ~= '' and not state.confirmed then$/  if false then/" "without the rule for the sender" "SPF says no, to away@off.example.test: inbox" cases "SPF says no"
	changed_forward spam "s/^  if state.sender ~= '' and not state.confirmed then$/  if not state.confirmed then/" "with that rule for an empty sender" "no sender, to SRS0: 554" cases "no sender"
	changed_forward sender 's/^    s.may_change = .*$//' "without a wait for the sender's name server" "the sender's name server has an error, to away@off.example.test: 554" cases "the sender's name server has an error"
	changed_forward sender 's/ and signs_for(domain, s)$//' "a wait for a key that says nothing about the sender" "signed by us, our key gets an error, the sender is another, to away@off.example.test: 451" cases "signed by us, our key gets an error, the sender is another"
	changed_forward spam "s/:match('%S+') == name then/:find(name, 1, true) then/" "our mark inside a longer name" "the mark of a server with a longer name, to away@off.example.test: 554" cases "the mark of a server with a longer name"
	changed_forward spam "s/^  if was_here(task, name) then .*$//" "without the rule for our mark" "the mark in two lines, to away@off.example.test: inbox" cases "the mark in two lines"
	changed_forward spam 's/^  if junk then return junk, .*$//' "without the reasons for Junk" "a program file, to away@off.example.test: junk" cases "a program file"
	changed_forward spam 's/^    reply.add_headers\[STAY\] = stay$//' "without the header" "SPF says no, to anna@on.example.test: inbox; want" cases "SPF says no"
	changed_forward spam 's/ipairs({ JUNK, REASON, STAY })/ipairs({ JUNK, REASON })/' "without removing the header from outside" "with the header from outside" cases "SPF confirms the sender"
	changed_forward spam "s/, stay == SPAM and 'spam' or 'rule', /, 'rule', /" "one reason for all copies" "many points: a copy with [('rule'" copies
	changed_forward sender "s/ or domain:find('.', 1, true) ~= nil and within(s.domain, domain))$/)/" "without signatures of a domain above" "$web, to away@off.example.test: 554" cases "$web"
	changed_forward sender "s/ domain:find('.', 1, true) ~= nil and within(/ within(/" "signatures of a name without a dot" "signed by a name without a dot, to away@off.example.test: inbox" cases "signed by a name without a dot"
	changed_forward sender "s/^  return s.domain ~= nil and (domain == s.domain or .*$/  return s.domain ~= nil and (domain == s.domain or within(domain, s.domain))/" "signatures of a domain below" "signed by a domain below the sender's, to away@off.example.test: inbox" cases "signed by a domain below the sender's"
	changed_forward sender "s/^local function within(name, domain) return .*$/local function within(name, domain) return name:sub(-#domain) == domain end/" "without the dot between two names" "signed by a domain that ends the sender's name, to away@off.example.test: inbox" cases "signed by a domain that ends the sender's name"
	for name in "mail.eu.example.org|parent or file.mail_name|only the direct parent of the mail server's name|From: a@example.org, to away@off.example.test: inbox" \
		"mail.example.co.uk|file.mail_name:match('[^.]+%.[^.]+$')|always the last two parts of it|From: a@other.co.uk, to away@off.example.test: 554"; do
		IFS='|' read -r name change what text <<<"$name"
		cp "$tmp/$name.json" "$tmp/data/filter.json"
		changed_forward sender "s/^    new.mail_name, new.registered = .*$/    new.mail_name, new.registered = file.mail_name, $change/" "$what" "$text" beside "$name"
	done
	sender
	spam
	new_data "$tmp/no-name.json"
	broken "s/^  if not name then return .*$/  if not name then return end/" spam
	rspamd
	goes_fail "without the rule for a missing name" "SPF confirms the sender, to SRS0: inbox" no-name "SPF confirms the sender"
	spam
	cp "$tmp/records.json" "$tmp/keys/records.json"
	cp "$tmp/filter.json" "$tmp/data/filter.json"
	rspamd
}

# copies <arguments of copies.py...>, and the same where it must fail.
copies() { docker exec "$client" python3 /test/copies.py "$@" || failed=$((failed + 1)); }
copies_fail() { fails_in copies "$@"; } # <what> <text> <arguments of copies.py...>
# quarantine_mode <mode>: what control does from now on (quarantine.py).
quarantine_mode() { docker exec -i "$client" python3 -c "import sys; sys.path.insert(0, '/test'); import milter; milter.quarantine('mode $1')"; }
# log_mark and logged <n> <text>: waits until filter-rspamd has written it n times since then.
log_mark() { marked=$(docker logs "$(id filter-rspamd)" 2>&1 | wc -l); }
log_since() { docker logs "$(id filter-rspamd)" 2>&1 | tail -n "+$((marked + 1))"; }
logged() {
	local log
	for _ in $(seq 60); do
		log=$(log_since)
		[ "$(grep -cF -- "$2" <<<"$log")" -lt "$1" ] || return 0
		sleep 0.5
	done
	return 1
}
says() { # <n> <text>
	if logged "$@"; then pass "the log says it $1 times: $2"; else fail "the log does not say $1 times [$2]: $(log_since | grep -F nuntius: | tail -5)"; fi
}

part_quarantine() {
	local cause mode n short points='s/^  refuse = 15,/  refuse = 6,/'
	short='s/^  copy_timeout = .*/  copy_timeout = 1s;/; s/^  copy_time = .*/  copy_time = 6s;/; s/^  copy_pauses = .*/  copy_pauses = [1s, 1s];/'
	broken "$points" points
	quarantine_mode good
	rspamd
	echo "---- which refused mail leaves a copy"
	log_mark
	copies kept
	says 3 'nuntius: copy of the refused mail: kept (mail '
	! log_since | grep -F 'copy of the refused mail' | grep -F '@' || fail "the log names an address"
	copies none
	echo "---- control comes back"
	copies back
	echo "---- the longest line"
	if docker exec "$client" python3 /test/copies.py line >"$tmp/line"; then
		cmp "$tmp/line" internal/quarantine/testdata/line-from-rspamd.json && pass "it is the line that the test of internal/quarantine reads" || fail "internal/quarantine/testdata/line-from-rspamd.json is not the line that rspamd sends"
	else
		failed=$((failed + 1))
	fi

	echo "---- control is away: the sender gets its answer at once, and the log says that there is no copy"
	settings "$short"
	rspamd
	for mode in silent closed failed; do
		cause=$(jq -nr --arg m "$mode" '{silent: "no answer", closed: "cannot reach control: ", failed: "control answered failed"}[$m]')
		quarantine_mode "$mode"
		log_mark
		copies refused 3
		says 3 "nuntius: no copy of the refused mail: $cause"
	done
	quarantine_mode good
	settings "s|{= env.QUARANTINE =}|192.0.2.99:7402|; $short"
	rspamd
	log_mark
	copies refused 1
	says 1 'nuntius: no copy of the refused mail: cannot reach control: '

	echo "---- twelve at once while control is silent: two have no place"
	settings
	quarantine_mode good
	rspamd
	log_mark
	copies crowd
	says 2 'nuntius: no copy of the refused mail: too many copies at once'
	[ "$(log_since | grep -c 'too many copies')" = 2 ] || fail "more than two had no place"

	echo "---- when a copy has ended the next one starts at once, without the timer"
	broken 's/add_periodic(base, 1\.0,/add_periodic(base, 600.0,/' quarantine
	for cause in "" without; do
		quarantine_mode silent
		rspamd
		log_mark
		copies refused 6
		quarantine_mode good
		# The two that control kept waiting need another try, and so the timer.
		if [ -z "$cause" ]; then
			says 4 'nuntius: copy of the refused mail: kept'
		elif logged 4 'nuntius: copy of the refused mail: kept'; then
			fail "counter-proof: without the call after a request the next ones start too"
		else
			pass "counter-proof: without the call after a request the next ones wait for the timer"
		fi
		sed '/^      go_on()$/d' "$tmp/quarantine.lua" >"$tmp/changed.lua"
		quarantine "$tmp/changed.lua"
	done
	quarantine

	echo "---- 50 MiB: the third mail of 20 MiB has no place, and what has ended gives its bytes back"
	quarantine_mode silent
	rspamd
	log_mark
	copies large 3
	says 1 'too many copies at once'
	quarantine_mode good
	says 2 'nuntius: copy of the refused mail: kept'
	for n in 4 6; do
		copies large 2
		says "$n" 'nuntius: copy of the refused mail: kept'
	done
	[ "$(log_since | grep -c 'too many copies')" = 1 ] || fail "more than one had no place"
	echo "---- 25 MiB"
	copies limit

	echo "---- quarantine.lua is empty, broken, or has an error: mail is refused all the same"
	quarantine_mode good
	for mode in "" 'this is ( not Lua'; do
		log_mark
		echo "$mode" >"$tmp/quarantine.lua"
		rspamd
		copies refused 1
		says 1 'nuntius: refused mail leaves no copy: error in quarantine.lua: '
		says 1 'nuntius: no copy of the refused mail: error in quarantine.lua: '
	done
	broken 's/^  local mail = task:get_content()$/  error("fault in the copy")/' quarantine
	rspamd
	log_mark
	copies refused 1
	says 1 'fault in the copy'
	broken 's/^  local word = answer and .*$/  error("fault in the answer")/' quarantine
	rspamd
	log_mark
	# Never more than ten at once, but twelve in all: an error gives the place back.
	copies refused 6
	says 6 'fault in the answer'
	copies refused 6
	says 12 'fault in the answer'
	sed 's/^    if not ok then finish(c, nil, \(.*\)) end$/    if not ok then none(c.id, c.reason, \1) end/' "$tmp/quarantine.lua" >"$tmp/changed.lua"
	quarantine "$tmp/changed.lua"
	rspamd
	log_mark
	copies refused 6
	says 6 'fault in the answer'
	copies refused 6
	if logged 2 'too many copies at once'; then pass "counter-proof: without the end after an error the places stay taken"; else fail "counter-proof: without the end after an error there is a place for all"; fi
	quarantine

	echo "---- counter-proofs"
	broken 's/^  if reason then keep(task, reason, finding) end$//'
	rspamd
	copies_fail "without the call" "and no copy" kept
	rule
	broken 's/^  if task:get_user() or not ip or.*$//' quarantine
	rspamd
	copies_fail "without the condition for a login and the proof" "but there is a copy" none
	broken 's/^  pump()$/  http.request({ task = task, url = URL, method = "POST", body = c.text, timeout = 10, callback = function() end })/' quarantine
	quarantine_mode silent
	rspamd
	copies_fail "a request that is tied to the mail" "the slowest after 1" refused 1
	quarantine_mode good
	broken "s/^  return (head:gsub('.r?.n', '.r.n')), /  return head, /" quarantine
	rspamd
	copies_fail "with the line ends of rspamd" "and no copy" kept
	quarantine
	settings 's/^  copy_pauses = .*/  copy_pauses = [];/'
	rspamd
	copies_fail "without another try" "none with the same bytes" back
	settings
	broken 's/text = text.fromtable(whole and { line, head, rest } or { line }),$/text = { line, head, rest },/' quarantine
	rspamd
	copies_fail "with the bytes of rspamd in place of a copy" "control comes back" back
	docker start "$(id filter-rspamd)" >/dev/null
	broken "s/:sub(1, most):gsub/:gsub/" quarantine
	rspamd
	copies_fail "without the cut" "the longest line has" line
	broken 's/ or bytes + size > cfg.max_copies_size then$/ then/' quarantine
	quarantine_mode silent
	rspamd
	log_mark
	copies large 3
	if log_since | grep -qF 'too many copies'; then fail "counter-proof: there is still a bound in bytes"; else pass "counter-proof: without the bound in bytes all three wait"; fi
	quarantine_mode good
	broken 's/^  count, bytes = count - 1, bytes - c.size$/  count = count - 1/' quarantine
	rspamd
	log_mark
	copies large 2
	says 2 'nuntius: copy of the refused mail: kept'
	copies large 1
	if logged 1 'too many copies at once'; then pass "counter-proof: when the bytes are not given back the next one has no place"; else fail "counter-proof: the bytes are given back"; fi
	broken 's/^  local whole = .*/  local whole = true/' quarantine
	rspamd
	copies_fail "with the whole mail above the limit" "one byte more" limit
	broken 's/^local UPLOADS = 2$/local UPLOADS = 100/' quarantine
	rspamd
	copies_fail "with all requests at once" "at the same time, more than two" crowd
	quarantine
	settings 's/^  max_copies = .*/  max_copies = 100;/'
	quarantine_mode silent
	rspamd
	log_mark
	copies refused 12
	if log_since | grep -qF 'too many copies'; then fail "counter-proof: there is still a bound"; else pass "counter-proof: without the bound all twelve wait"; fi
	settings
	quarantine_mode good
	spam
	rspamd
}

letters() { docker exec "$client" python3 /test/learn.py "$@" || failed=$((failed + 1)); }
letters_fail() { fails_in learn "$@"; } # <what> <text> <arguments of learn.py...>
teach() { docker exec -i "$(id filter-rspamd)" nuntius-teach "$@" 2>&1; }
teach_case() { docker exec "$client" python3 /test/learn.py show "$2" | teach "$1"; }
# teach_many <spam|normal> <kind of words> <first> <n>: with the operator's command, 8 at once.
teach_many() {
	local got
	# shellcheck disable=SC2016 # the shell in the container reads it
	got=$(docker exec "$client" python3 /test/learn.py mails "$2" "$3" "$4" |
		docker exec -i "$(id filter-rspamd)" xargs -P 8 -n 1 bash -c 'base64 -d <<<"$1" | nuntius-teach "$0"' "$1" | sort | uniq -c | xargs)
	[ "$got" = "$4 learned as $1" ] || fail "nuntius-teach $1 with $4 mails: $got"
}
look() { docker exec "$(id filter-valkey)" valkey-cli -s /run/valkey/valkey.sock --user look --pass x --no-auth-warning --raw "$@"; }
learned() { echo "$(look hget RS learns_spam) spam, $(look hget RS learns_ham) normal"; }
is() { # <what> <want> <got>
	if [ "$2" = "$3" ]; then pass "$1: $3"; else fail "$1: $3, want $2"; fi
}
# Entries that have no end within 100 days, by name.
endless() {
	look eval "local r = {} for _, k in ipairs(redis.call('KEYS', '*')) do local t = redis.call('TTL', k)
		if t < 0 or t > 99 * 86400 then r[#r + 1] = k:gsub('^RS_.*', 'words'):gsub('_[%w]*_keys$', '_keys') end end return r" 0 | sort | uniq -c | xargs
}
# age: rspamd looks at the words each second. It waits for a whole round after the change.
age() {
	local n
	settings 's/^  age_every = 60s;/  age_every = 0.2s;/'
	rspamd
	for n in $(seq 100); do
		[[ $(endless) == *words* ]] || return 0
		sleep 0.2
	done
}
changed_learn() { # <sed command on spam.lua or learn.lua> <spam|learn>
	spam
	learn
	broken "$1" "$2"
	rspamd
}
# teaches <what> <spam or normal more> <case=want>...: what the mails of the cases teach
teaches() {
	local before after what=$1 want=$2
	shift 2
	before=$(look hget RS learns_ham)
	letters ask "$@"
	# rspamd learns before it answers.
	after=$(look hget RS learns_ham)
	is "$what, normal mails learned" "$want" "$((after - before))"
}

# stored <case>: the groups of words that are there after this mail alone, one in a line.
stored() {
	look flushall >/dev/null
	letters ask "$1=inbox" >&2
	look keys 'RS_*' | grep . | sort
}
# shared <case> <case>: how many groups both mails teach
shared() { stored "$1" >"$tmp/one"; stored "$2" >"$tmp/two"; comm -12 "$tmp/one" "$tmp/two" | grep -c . || true; }

part_learn() {
	local got n quiet cases onward
	echo "---- what is stored: groups of words of the subject and the text, and nothing else"
	n=$(stored "around one text" | grep -c .)
	[ "$n" -ge 30 ] && [ "$n" -le 45 ] && pass "a mail with 44 words teaches $n groups" || fail "a mail with 44 words teaches $n groups"
	is "two mails with other words, and the same name, header, time, links and files, share" 0 "$(shared "around one text" "around another text")"
	is "the same two with attached mails in all forms, without a name, share" 0 "$(shared "around one text, with nested mails" "around another text, with nested mails")"
	is "attached mails with the words of the text in another order add" 0 "$(($(stored "around one text, nested mails with its words turned round" | grep -c .) - n))"
	is "two mails with the same subject share" 2 "$(shared "one subject" "the same subject")"
	is "entries without an end right after a mail" "1 BAYES_keys 1 RS 1 learned_ids" "$(endless | sed 's/2 BAYES_keys/1 BAYES_keys/')"
	echo "---- how much one mail teaches"
	is "groups of a mail with 5 long parts" 1000 "$(stored "sent with 5 long parts" | grep -c .)"
	is "groups of a mail with 50 long parts" 0 "$(stored "sent with 50 long parts" | grep -c . || true)"
	is "the operator teaches it" "nuntius-teach: nothing was learned: the mail has too much text" "$(teach_case spam "sent with 50 long parts")"
	is "the operator teaches the one with 5" "learned as spam" "$(teach_case spam "sent with 5 long parts")"
	is "groups" 1000 "$(look keys 'RS_*' | grep -c .)"
	look flushall >/dev/null
	echo "---- the operator teaches: nothing counts below 200 of each"
	is "a file that is no mail" "nuntius-teach: this file is no mail. Save the mail as .eml: .msg files of Outlook do not work" "$(printf '\320\317\021\340\241\261\032\341' | teach spam)"
	is "an empty file" "nuntius-teach: the file is empty" "$(teach spam </dev/null)"
	is "no word" "nuntius-teach: say what the mail is: nuntius-teach spam < mail.eml, or nuntius-teach normal < mail.eml" "$(teach </dev/null)"
	is "more than one file" "nuntius-teach: one mail at a time, from the standard input: nuntius-teach spam < mail.eml" "$(teach spam a.eml b.eml </dev/null)"
	is "a mail that is too large" "nuntius-teach: the mail is larger than 5 MiB" "$({ printf 'Subject: x\n\n'; head -c 5242880 /dev/zero; } | teach spam)"
	got=$(learned)
	is "a mail with six pictures and no text" "nuntius-teach: nothing was learned: the mail has too few words" "$(teach_case spam "pictures and no text")"
	is "it does not count" "$got" "$(learned)"
	is "a mail with three words" "nuntius-teach: nothing was learned: the mail has too few words" "$(printf 'Subject: x\n\na short text\n' | teach spam)"
	teach_many spam spam 0 199
	teach_many normal normal 0 200
	is "learned" "199 spam, 200 normal" "$(learned)"
	letters ask "learned spam=inbox" "learned normal mail=inbox"
	teach_many spam spam 199 1
	letters ask "learned spam=junk" "learned spam to somebody else=junk" "learned normal mail=inbox" "unknown words=inbox" "a forgery with normal words=junk"
	is "a mail out of a mailbox file" "learned as spam" "$({ echo "From kim@partner.example.test Wed Dec 30 05:12:33 2026"; docker exec "$client" python3 /test/learn.py show "unknown words"; } | teach spam)"
	is "the same as the other kind" "learned as normal" "$(teach_case normal "unknown words")"
	is "learned" "200 spam, 201 normal" "$(learned)"
	is "the same again" "this mail was learned as normal before: nothing changes" "$(teach_case normal "unknown words")"
	is "learned" "200 spam, 201 normal" "$(learned)"

	echo "---- a correction: the learned spam is normal"
	is "before" "this mail was learned as spam before: nothing changes" "$(docker exec "$client" python3 /test/learn.py mails spam 7 1 | base64 -d | teach spam)"
	teach_many normal spam 0 200
	is "learned" "0 spam, 401 normal" "$(learned)"
	letters ask "learned spam=inbox"
	teach_many spam spam 0 200
	letters ask "learned spam=junk"
	is "learned" "200 spam, 201 normal" "$(learned)"

	echo "---- which mail teaches by itself: what a user sends to somebody outside, once"
	teaches "a mail of a user" 1 sent=inbox
	teaches "the same again" 0 "sent again=inbox"
	quiet=("sent to somebody here=inbox" "sent with a macro=inbox" "sent with a file that has a password=inbox" "sent with a broken name in From=inbox")
	teaches "a virus" 0 "sent with a virus=554"
	teaches "mail of users that is no example" 0 "${quiet[@]}"
	teaches "mail of users to an alias outside, and to a return address" 0 "sent to an alias outside=inbox" "sent to a return address=inbox"
	onward=("from outside to an alias outside" "from outside to a return address" "a notice to a return address")
	teaches "mail from outside that goes on, and a notice" 0 "${onward[@]/%/=inbox}"
	teaches "mail without a login, and one without an address" 0 "from outside=inbox" "the proof of the gate=junk"
	settings "s|{= env.CLAMD =}|$net.99:3310|; s/clamd_timeout = 60s/clamd_timeout = 1s/"
	rspamd
	teaches "a mail that was not checked" 0 "sent=451"
	settings
	rspamd
	is "the operator says spam" "learned as spam" "$(teach_case spam "sent, and the operator taught it")"
	got=$(learned)
	letters ask "sent, and the operator taught it=inbox"
	is "a user sends what the operator taught as spam" "$got" "$(learned)"
	teaches "a user sends the words of spam" 0 "sent with the words of spam=inbox"
	settings "s|{= env.CLAMD =}|$net.41:3310|"
	rspamd
	teaches "a guess at a virus, and one at phishing" 0 "sent, ClamAV guesses at a virus=inbox" "sent, ClamAV guesses at phishing=inbox"
	settings "s/most_entries = 1000000/most_entries = 100/"
	rspamd
	teaches "a user, with many entries in Valkey" 0 "sent, with many entries in Valkey=inbox"
	is "the operator then" "learned as spam" "$(teach_case spam "doubtful, with a login")"
	teach_case normal "doubtful, with a login" >/dev/null
	settings
	changed_learn "s/^  if redis.call('DBSIZE') >= .*$//" learn
	settings "s/most_entries = 1000000/most_entries = 100/"
	rspamd
	teaches "counter-proof: without that limit" 1 "sent, with many entries in Valkey=inbox"
	settings
	learn
	rspamd
	got=$(look hget RS learns_ham)
	letters sent 12 bob@on.example.test
	is "12 mails of one mailbox in a day" 10 "$(($(look hget RS learns_ham) - got))"
	n=$(look eval "local n = 0 for _, k in ipairs(redis.call('KEYS', 'nuntius_sent_*')) do n = math.max(n, tonumber(redis.call('GET', k))) end return n" 0)
	is "the count of that mailbox" 10 "$n"
	letters sent 1 "Bob@ON.example.test" >/dev/null
	is "one more in other letters" 10 "$(($(look hget RS learns_ham) - got))"
	is "the counts end" "0" "$(look eval "local n = 0 for _, k in ipairs(redis.call('KEYS', 'nuntius_sent_*')) do local t = redis.call('TTL', k) if t < 0 or t > 86400 then n = n + 1 end end return n" 0)"
	look hset RS learns_ham 602 >/dev/null
	teaches "twice the spam and 200 more" 0 "sent=inbox" "from outside=inbox"
	letters sent 1 eve@on.example.test
	is "a mail with 602 normal ones and 201 spam" 602 "$(look hget RS learns_ham)"
	look hset RS learns_ham 601 >/dev/null
	letters sent 2 eve@on.example.test
	is "two mails with 601 normal ones" 602 "$(look hget RS learns_ham)"

	echo "---- a stranger teaches nothing"
	got=$(learned)
	letters fill 80
	is "learned after 80 mails of a stranger" "$got" "$(learned)"
	letters ask "the words of the stranger=inbox"

	echo "---- the end of what was learned: at most 100 days after the first time"
	is "groups of words without an end" "no" "$([[ $(endless) == *words* ]] && echo yes || echo no)"
	# As if that had failed for some, and the clock had been wrong for others.
	look eval "for i, k in ipairs(redis.call('KEYS', 'RS_*')) do if i % 3 == 0 then redis.call('PERSIST', k) elseif i % 3 == 1 then redis.call('EXPIRE', k, 400 * 86400) end end" 0 >/dev/null
	is "now" "yes" "$([[ $(endless) == *words* ]] && echo yes || echo no)"
	age
	is "entries without an end after a round" "1 BAYES_keys 1 RS 1 nuntius_learned_ham 1 nuntius_learned_spam" "$(endless | sed 's/2 BAYES_keys/1 BAYES_keys/')"
	n=$(look eval "for _, k in ipairs(redis.call('KEYS', 'RS_*')) do redis.call('EXPIRE', k, 5000) end return #redis.call('KEYS', 'RS_*')" 0)
	[ "$n" -gt 1000 ] && pass "$n groups of words end in 5000 s" || fail "only $n groups of words"
	teach_many normal spam 0 20
	sleep 1
	is "learned again, they end later" 0 "$(look eval "local n = 0 for _, k in ipairs(redis.call('KEYS', 'RS_*')) do if redis.call('TTL', k) > 5000 then n = n + 1 end end return n" 0)"
	teach_many spam spam 0 20
	echo "---- what was learned 99 days ago leaves the counts"
	n=$(look hget RS learns_spam)
	look eval "local d = math.floor(redis.call('TIME')[1] / 86400) redis.call('DEL', 'nuntius_learned_spam')
		redis.call('HSET', 'nuntius_learned_spam', d - 99, 150, d - 98, 20, d, $((n - 170)))" 0 >/dev/null
	for _ in $(seq 100); do [ "$(look hget RS learns_spam)" = "$n" ] || break; sleep 0.2; done
	is "learned" "$((n - 150))" "$(look hget RS learns_spam)"
	letters ask "learned spam=inbox"
	look hset RS learns_spam 200 >/dev/null
	letters ask "learned spam=junk"

	echo "---- a doubtful mail waits at its first try"
	settings
	rspamd
	letters ask doubtful=wait doubtful=wait "doubtful, from another server of the sender=wait" "doubtful, with a login=inbox" "not doubtful=inbox"
	is "delays noted" 1 "$(look keys 'nuntius_delay_*' | grep -c .)"
	letters ask "doubtful, not confirmed=wait"
	# The first try moves back in time.
	back() { look eval "for _, k in ipairs(redis.call('KEYS', 'nuntius_delay_*')) do redis.call('SET', k, redis.call('TIME')[1] - $1, 'KEEPTTL') end" 0 >/dev/null; }
	back 270
	letters ask doubtful=wait
	back 301
	letters ask doubtful=inbox "doubtful, from another server of the sender=inbox" "doubtful, to somebody else=wait" \
		"doubtful, not confirmed, from a neighbour=inbox" "doubtful, not confirmed, from another network=wait" doubtful=inbox
	letters ask "doubtful, to an alias outside=wait"
	back 301
	letters ask "doubtful, to an alias outside=inbox"
	letters ask "doubtful, over IPv6=wait"
	back 301
	letters ask "doubtful, over IPv6, from a neighbour=inbox" "doubtful, over IPv6, from another network=wait"
	back 0
	rspamd
	letters ask "doubtful, over IPv6=wait"
	back 301
	letters ask "doubtful, over IPv6=inbox"
	is "delays without an end in a day" 0 "$(look eval "local n = 0 for _, k in ipairs(redis.call('KEYS', 'nuntius_delay_*')) do local t = redis.call('TTL', k) if t < 0 or t > 86400 then n = n + 1 end end return n" 0)"
	is "addresses in Valkey" 0 "$(look eval "local n = 0 for _, k in ipairs(redis.call('KEYS', '*')) do local v = redis.call('TYPE', k).ok local s = v == 'string' and redis.call('GET', k) or v == 'hash' and table.concat(redis.call('HGETALL', k), ' ') or v == 'set' and table.concat(redis.call('SMEMBERS', k), ' ') or '' if (k .. s):find('example') then n = n + 1 end end return n" 0)"

	echo "---- filter-valkey starts again: what was learned is still there"
	got=$(learned)
	docker restart -t 10 "$(id filter-valkey)" >/dev/null
	healthy filter-valkey
	is "learned" "$got" "$(learned)"
	letters ask "learned spam=junk"
	look keys 'nuntius_sent_*' | grep . | sort >"$tmp/one"
	rspamd
	look hset RS learns_ham 300 >/dev/null
	letters sent 1 bob@on.example.test
	is "a new start of rspamd gives the count of a mailbox a new name" 1 "$(look keys 'nuntius_sent_*' | grep . | sort | comm -13 "$tmp/one" - | grep -c .)"
	echo "---- filter-valkey is stopped, then hangs: all other checks go on"
	for n in stop pause; do
		log_mark
		docker "$n" "$(id filter-valkey)" >/dev/null
		letters ask "learned spam=inbox" "doubtful, to somebody else=inbox" sent=inbox "a forgery with normal words=junk"
		# Its own docker exec: what places counts in a pipe is lost.
		[ "$n" = pause ] || docker exec "$client" python3 /test/spam.py ordinary-places | sed -n '/^FAIL/p; $p' || failed=$((failed + 1))
		ask postfix text=250 eicar=554 docx=250
		says 1 'nuntius: no answer of Valkey, so the mail is not put off: '
		says 1 'nuntius: no answer of Valkey, so the mail teaches nothing: '
		is "the operator teaches" "nuntius-teach: nothing was learned: filter-valkey does not answer" "$(teach_case spam "the words of the stranger")"
		if [ "$n" = stop ]; then
			docker start "$(id filter-valkey)" >/dev/null
			healthy filter-valkey
		else
			docker unpause "$(id filter-valkey)" >/dev/null
		fi
		letters ask "learned spam=junk"
	done
	echo "---- filter-valkey is full: what ends first makes room"
	n=$(look eval "for i = 1, 100000 do redis.call('SET', 'fill' .. i, ('x'):rep(2000), 'EX', 60000) end" 0 >/dev/null; letters ask "learned spam=junk" >/dev/null; look eval "return #redis.call('KEYS', 'fill*')" 0)
	[ "$n" -lt 100000 ] && pass "of 100000 entries $n stay" || fail "all $n entries stay"
	letters ask "doubtful, to somebody else=wait"
	is "teaching" "learned as spam" "$(teach_case spam "the words of the stranger")"
	is "taken away" "true" "$([ "$(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' "$(id filter-valkey)")" = "false 0" ] && echo true)"
	look eval "for _, k in ipairs(redis.call('KEYS', 'fill*')) do redis.call('DEL', k) end" 0 >/dev/null
	echo "---- rspamd starts while it is full"
	got=$(look eval "for i = 1, 100000 do redis.call('SET', 'fill' .. i, ('x'):rep(2000), 'EX', 60000) end return 'full'" 0)
	is "it is filled again" full "$got"
	look script flush >/dev/null
	rspamd
	look hset RS learns_ham 300 >/dev/null
	teaches "a mail of a user" 1 "sent, other words=inbox"
	is "groups of words without an end" "no" "$([[ $(endless) == *words* ]] && echo yes || echo no)"
	echo "---- it is full, nothing has an end, and rspamd starts"
	docker stop -t 2 "$(id filter-rspamd)" >/dev/null
	# Without SYNC a thread gives the memory back afterwards: then it looks full at once, and is not.
	look flushall sync >/dev/null
	look script flush >/dev/null
	look config set maxmemory 5mb >/dev/null
	for n in $(seq 1000); do
		got=$(look eval "for i = 1, 500 do redis.call('HINCRBY', 'RS_' .. ($n * 500 + i) * 7919, 'H', 1) end return 'ok'" 0 2>&1)
		[ "$got" = ok ] || break
	done
	n=$(look dbsize)
	[[ $got == "OOM command not allowed"* ]] && [ "$n" -gt 20000 ] && pass "it is full with $n groups of words" || fail "with $n groups of words it says: $got"
	# Well below what is in use, so that a buffer that is given back makes no room.
	look config set maxmemory 4900kb >/dev/null
	is "groups of words without an end" "yes" "$([[ $(endless) == *words* ]] && echo yes || echo no)"
	is "one more entry" "OOM command not allowed when used memory > 'maxmemory'." "$(look set x 1 2>&1 | head -1)"
	settings 's/^  age_every = 60s;/  age_every = 0.1s;/'
	rspamd
	for n in $(seq 300); do [[ $(endless) == *words* ]] || break; sleep 0.2; done
	is "groups of words without an end" "no" "$([[ $(endless) == *words* ]] && echo yes || echo no)"
	is "one more entry" "OK" "$(look set x 1 EX 5 2>&1 | head -1)"
	n=$(look dbsize)
	[ "$n" -gt 1000 ] && pass "$n groups of words are left" || fail "only $n groups of words are left"
	look flushall >/dev/null
	look config set maxmemory 160mb >/dev/null
	settings
	rspamd
	teach_many spam spam 0 200
	teach_many normal normal 0 200
	echo "---- it takes nothing more: mail goes on"
	look config set maxmemory 1 >/dev/null
	look eval "for _, k in ipairs(redis.call('KEYS', '*')) do redis.call('PERSIST', k) end" 0 >/dev/null 2>&1 || true
	log_mark
	letters ask "doubtful, to somebody else=inbox" sent=inbox
	says 1 'nuntius: no answer of Valkey, so the mail is not put off: '
	look config set maxmemory 160mb >/dev/null

	echo "---- who reaches filter-valkey, and what rspamd's user may not do"
	is "its network" none "$(jq -r '.services["filter-valkey"].network_mode' <<<"$config")"
	is "who has the volume with its socket" "filter-rspamd filter-valkey" "$(jq -r '[.services | to_entries[] | select(any(.value.volumes[]?; .source == "filter-valkey-socket")) | .key] | sort | join(" ")' <<<"$config")"
	ping_as() { docker exec --user "$1" "$(id filter-valkey)" valkey-cli -s /run/valkey/valkey.sock ping 2>&1 | grep -cx PONG || true; }
	is "another user of the server at the socket" 0 "$(ping_as 12345:12345)"
	is "counter-proof: with the group of rspamd" 1 "$(ping_as 12345:11333)"
	is "the socket itself" "770 999:11333" "$(docker exec "$(id filter-valkey)" stat -c '%a %u:%g' /run/valkey/valkey.sock)"
	is "its folder" "750 999:11333" "$(docker exec "$(id filter-valkey)" stat -c '%a %u:%g' /run/valkey)"
	forbidden() { # <user>
		local command
		for command in "config get maxmemory" "acl list" "keys x" "eval return(1) 0" "info" "client list" "flushdb" "save" "module list" "function list" "shutdown nosave now x" "flushall"; do
			# shellcheck disable=SC2086 # words
			docker exec "$(id filter-valkey)" valkey-cli -s /run/valkey/valkey.sock --user "$1" --pass x --no-auth-warning $command 2>&1 | grep -c '^NOPERM' || true
		done | paste -sd ' ' -
	}
	is "NOPERM for each command" "1 1 1 1 1 1 1 1 1 1 1 1" "$(forbidden default)"
	is "counter-proof: for a user without limits" "0 0 0 0 0 0 0 0 0 0 0 0" "$(forbidden look)"
	is "NOPERM in rspamd's log" 0 "$(docker logs "$(id filter-rspamd)" 2>&1 | grep -ci noperm || true)"

	echo "---- to delete all of it: the commands of docs/operations/mail.md"
	for n in "docker compose rm --stop --force filter-valkey" "docker volume rm nuntius_filter-valkey-data"; do
		grep -qxF "$n" docs/operations/mail.md || fail "not in mail.md: $n"
	done
	teach_many spam spam 0 1
	compose rm --stop --force filter-valkey >/dev/null 2>&1
	docker volume rm "${project}_filter-valkey-data" >/dev/null || fail "the volume is still in use"
	start filter-valkey
	healthy filter-valkey
	is "entries" 0 "$(look dbsize)"

	echo "---- counter-proofs"
	teach_many spam spam 0 20
	teach_many normal normal 0 20
	letters ask "learned spam=inbox"
	settings 's/^  min_learns = 200;/  min_learns = 20;/; s/^  age_every = 60s;/  age_every = 0.2s;/'
	changed_learn "s/^  if state.refuse or state.why or .*$/  do return true end/" spam
	teaches "counter-proof: every mail with a login, normal ones" 4 "${quiet[@]}"
	changed_learn "s/^  if not lua_redis.redis_make_request(task, redis, key, true, answer.*$/  if true then done(false) else/" learn
	letters_fail "without the question to Valkey" "doubtful: inbox" ask doubtful=wait
	changed_learn "s/^  if task:has_symbol('BAYES_SPAM') or not sender.elsewhere(state.recipients) then return false end$//" spam
	teaches "counter-proof: mail that stays here" 1 "sent to somebody here, other words=inbox"
	changed_learn "s/found and task:cache_get('nuntius_teach') or kind) end)/kind) end)/" learn
	got=$(look hget RS learns_spam)
	teach_case spam "sent, and the operator taught it" >/dev/null
	letters ask "sent, and the operator taught it=inbox"
	is "counter-proof: a user takes back what the operator taught" "$got" "$(look hget RS learns_spam)"
	changed_learn "s/^  if tonumber(redis.call('GET', KEYS\[1\]) or 0) >= .*$//" learn
	got=$(look hget RS learns_ham)
	letters sent 12 carl@on.example.test
	is "counter-proof: without the limit of a mailbox" 12 "$(($(look hget RS learns_ham) - got))"
	changed_learn "s/^  if task:has_symbol('BAYES_SPAM') or not sender.elsewhere(state.recipients) then return false end$//" spam
	teaches "counter-proof: mail of users that goes on" 2 "sent to an alias outside=inbox" "sent to a return address=inbox"
	# Each mail as if it had a login and were a good example.
	changed_learn "s/^        if state.login then$/        if (function() state.login, is_example = true, function() return true end; task:set_user('x@on.example.test') return true end)() then/" spam
	teaches "counter-proof: mail from outside that goes on" 3 "${onward[@]/%/=inbox}"
	n=0
	for got in "s/task:has_symbol('BAYES_SPAM') or //:sent with the words of spam" "s/scan.possible_virus or //:sent, ClamAV guesses at a virus" "s/scan.phishing or //:sent, ClamAV guesses at phishing"; do
		look flushall >/dev/null
		teach_many spam spam 0 25
		teach_many normal normal 0 25
		settings "s/^  min_learns = 200;/  min_learns = 20;/; s|{= env.CLAMD =}|$net.41:3310|"
		changed_learn "${got%%:sent*}" spam
		teaches "counter-proof: without that condition" 1 "sent${got#*:sent}=inbox"
	done
	settings
	changed_learn "s/ and 64 or 24/ and 128 or 24/" spam
	letters ask "doubtful, over IPv6=wait"
	back 301
	pass "counter-proof: with each address for itself the neighbour waits too:"
	letters ask "doubtful, over IPv6, from a neighbour=wait"
	changed_learn "s/^    if mime and (not mime:is_multipart() or .*$//" learn
	n=$(shared "around one text, with nested mails" "around another text, with nested mails")
	[ "$n" -ge 10 ] && pass "counter-proof: without the look at what is around a text two mails share $n" || fail "counter-proof: two mails share $n"
	changed_learn "s/^  if kind ~= 'text' or .*$//" learn
	n=$(shared "around one text, with nested mails" "around another text, with nested mails")
	[ "$n" -ge 10 ] && pass "counter-proof: with every kind of text they share $n" || fail "counter-proof: two mails share $n"
	changed_learn "s/^    if #list == 0 then .*$//" learn
	is "counter-proof: without words" "learned as spam" "$(teach_case spam "pictures and no text")"
	changed_learn "s/^    local list = kept(.*$/    local list = parser:get_object()/" learn
	n=$(shared "around one text" "around another text")
	[ "$n" -ge 10 ] && pass "counter-proof: without the choice of numbers two mails share $n" || fail "counter-proof: two mails share $n"
	changed_learn "s/^      if #list == cfg.groups_a_mail then .*$//" learn
	n=$(stored "sent with 5 long parts" | grep -c .)
	[ "$n" -gt 4000 ] && pass "counter-proof: without the limit of a mail it teaches $n groups" || fail "counter-proof: it teaches $n groups"
	look flushall >/dev/null
	changed_learn "s/^  for _, key in ipairs(cmsgpack.unpack(ARGV\[1\])) do .*$//" learn
	teach_many spam spam 300 5
	is "counter-proof: without the end right away there are words without one" "yes" "$([[ $(endless) == *words* ]] && echo yes || echo no)"
	broken "s/^  for _, key in ipairs(found\[2\]) do .*$//" learn
	settings 's/^  age_every = 60s;/  age_every = 0.2s;/'
	rspamd
	sleep 2
	is "counter-proof: and without the round they stay" "yes" "$([[ $(endless) == *words* ]] && echo yes || echo no)"
	learn
	age
	is "with the round they get it" "no" "$([[ $(endless) == *words* ]] && echo yes || echo no)"
	# The plan's first rule: mail with many points teaches spam.
	settings "s/^  min_learns = 200;/  min_learns = 20;/; s/^  autolearn = .*/  autolearn = \"return function(task) local s = task:cache_get('nuntius_spam') return s and s.total and s.total >= 10 and 'spam' end\";/"
	changed_learn "s/^  if not s or not s.checked or not s.judged then .*$//" spam
	look flushall >/dev/null
	teach_many normal normal 0 25
	letters fill 80
	letters ask "the words of the stranger=junk"
	settings
	spam
	learn
	rspamd
}

from_lists() { docker exec "$client" python3 /test/lists.py "$@" || failed=$((failed + 1)); }
from_lists_fail() { fails_in lists "$@"; } # <what> <text> <arguments of lists.py...>
# lists_on <list>...: as the operator switches them on, and nothing else.
lists_on() {
	FILTER_BLOCKLISTS="$*" start filter-rspamd
	docker exec "$client" python3 /test/ask.py ready "$net.10"
}
# Every mail says its points, and none waits or is refused for them.
show_points() { sed 's/^  junk = 6,/  junk = 0,/; s/^  delay = 4,/  delay = 99,/; s/^  refuse = 15,/  refuse = 99,/' deploy/filter/rspamd/points.lua >"$tmp/points.lua"; }
numbers() { docker exec "$(id filter-rspamd)" cat /run/nuntius-status/status.json; }
# numbers_say <what> <jq filter>: waits until it is true for what rspamd writes for the agent. With
# $between: a command before each look.
numbers_say() {
	local n
	for n in $(seq 300); do
		[ -z "${between:-}" ] || $between >/dev/null
		! numbers 2>/dev/null | jq -e "$2" >/dev/null 2>&1 || { pass "the numbers for nuntius status: $1"; return; }
		sleep 0.2
	done
	fail "the numbers for nuntius status: $1: $(numbers 2>&1)"
}
# lost <state>: one question to each list has no answer, and later no mail comes.
lost() {
	local now
	from_lists lost
	now=$(numbers | jq .time)
	# list_silent is 1 s here.
	numbers_say "one question without an answer and then no mail: $1" ".time >= $now + 3 and all(.lists[]; .state == \"$1\")"
}
# valkey_away <same|later>: whether the time since when it is away stays, or moves with each look.
valkey_away() {
	local first
	numbers_say "filter-valkey is away" '.valkey_down > 1700000000 and .valkey_down <= .time'
	first=$(numbers | jq .valkey_down)
	numbers_say "2 s later the time since when is $([ "$1" = same ] && echo "still the first" || echo "another (counter-proof)")" \
		".time >= $first + 2 and .valkey_down $([ "$1" = same ] && echo == || echo '>') $first"
}

part_lists() {
	local all="spamhaus surbl mailspike" one n
	# A signature of a domain that is not ours.
	"$tmp/dkim-probe" keys one example.net >"$tmp/keys/forward.json"
	cp "$tmp/keys/records.json" "$tmp/records.json"
	jq -s '.[0] + ([.[1][] | {("one._domainkey." + .domain): .record}] | add)' "$tmp/records.json" "$tmp/keys/forward.json" >"$tmp/keys/records.json"
	chmod a+r "$tmp"/keys/*
	echo "---- none is on: nobody is asked"
	lists_on
	from_lists asks
	numbers_say "no list" '.version == 1 and .lists == []'
	echo "---- the agent reads the numbers of rspamd and clamd, and cannot change them"
	for n in "rspamd version,time,spam,normal,valkey_down,lists" "clamd version,time,number,made,newest_fail,first_day"; do
		one=$(docker run --rm --pull never --network none --cap-drop ALL --user 65532:65532 -v "${project}_filter-${n% *}-status:/s" --entrypoint sh "$NUNTIUS_POSTFIX_IMAGE" \
			-c 'cat /s/status.json; ! touch /s/x 2>/dev/null || echo written')
		# The agent takes exactly these members (internal/agent/mailstatus.go).
		is "status.json of filter-${n% *}" "${n#* }" "$(jq -r 'keys_unsorted | join(",")' <<<"$one" 2>&1)"
	done
	echo "---- each alone, and all: who is asked about what, and what the answers count"
	show_points
	for one in $all "$all"; do
		# shellcheck disable=SC2086 # words
		{ lists_on $one; from_lists asks $one; from_lists points $one; }
	done
	from_lists set '{}'
	echo "---- the command nuntius-teach asks nobody"
	docker exec "$client" python3 /test/lists.py letter >"$tmp/letter.eml"
	is "nuntius-teach" "learned as spam" "$(teach spam <"$tmp/letter.eml")"
	from_lists nobody "a mail with links that is taught"
	look flushall >/dev/null
	spam
	echo "---- a name that is no list"
	FILTER_BLOCKLISTS="surbl spamhouse" start filter-rspamd || true
	rspamd_refuses "an unknown list"
	log_has 'there is no block list "spamhouse". There are: spamhaus, surbl, mailspike' && pass "the log says why" || fail "the log does not say why"
	# shellcheck disable=SC2086
	{
		lists_on $all
		from_lists place
		from_lists set '{}'
		echo "---- all on, no mail is listed: ordinary mails, and those of the other parts"
		places ordinary-places
		places rules
	}
	echo "---- a list that refuses us"
	settings 's/^  status_every = .*/  status_every = 0.2s;/'
	rspamd
	log_mark
	from_lists refused 3
	for n in "spamhaus (zen.spamhaus.org)" "spamhaus (dbl.spamhaus.org)" "surbl (multi.surbl.org)"; do says 1 "nuntius: the block list $n refuses our questions"; done
	is "lines in the log about it" 3 "$(log_since | grep -c 'refuses our questions' || true)"
	numbers_say "both refuse, the third is in order" '.lists == [{name:"mailspike",state:"ok"},{name:"spamhaus",state:"refused"},{name:"surbl",state:"refused"}]'
	echo "---- after the pause they are asked again"
	settings 's/^  status_every = .*/  status_every = 0.2s;/; s/^  list_refused = .*/  list_refused = 0.1s;/'
	rspamd
	from_lists set '{"*.zen.spamhaus.org": ["127.255.255.254"], "*.multi.surbl.org": ["127.0.0.1"]}'
	from_lists one
	numbers_say "two refuse" '[.lists[].state] == ["ok", "refused", "refused"]'
	from_lists back
	numbers_say "all in order" 'all(.lists[]; .state == "ok")'
	echo "---- lists that do not answer, or with an error"
	for one in silent broken; do
		settings 's/^  status_every = .*/  status_every = 0.2s;/; s/^  list_silent = .*/  list_silent = 1s;/'
		rspamd
		log_mark
		from_lists silent "$one" 4
		is "lines in the log about it" 4 "$(log_since | grep -c 'nuntius: no answer from the block list' || true)"
	done
	ask postfix text=250 eicar=554 docx=250
	places ordinary-places
	settings 's/^  status_every = .*/  status_every = 0.2s;/; s/^  list_silent = .*/  list_silent = 1s;/; s/^  list_pause = .*/  list_pause = 0.5s;/'
	rspamd
	from_lists silent broken 2
	between="from_lists one" numbers_say "none answers for a while" 'all(.lists[]; .state == "silent")'
	from_lists back
	numbers_say "all in order again" 'all(.lists[]; .state == "ok")'
	echo "---- one lost answer, and then no mail"
	rspamd
	lost ok
	from_lists apart
	echo "---- learned mails, and filter-valkey away"
	look flushall >/dev/null
	teach_many spam spam 0 3
	teach_many normal normal 0 2
	numbers_say "3 spam, 2 normal" '.spam == 3 and .normal == 2 and .valkey_down == 0'
	docker stop -t 2 "$(id filter-valkey)" >/dev/null
	valkey_away same
	numbers_say "filter-valkey is away, the numbers stay" '.spam == 3 and .normal == 2'
	docker start "$(id filter-valkey)" >/dev/null
	healthy filter-valkey
	numbers_say "filter-valkey answers again" '.valkey_down == 0'
	look flushall >/dev/null
	settings

	echo "---- counter-proofs"
	show_points
	broken 's/return (has(8) or/return (has(4) or has(8) or has(32) or/' lists
	rspamd
	from_lists_fail "with surbl's lists of disposable mail" "'example.com.multi.surbl.org': ['127.0.0.4']}: 5 points" points surbl mailspike spamhaus
	from_lists_fail "with surbl's list of click trackers" "'example.com.multi.surbl.org': ['127.0.0.32']}: 5 points" points surbl mailspike spamhaus
	spam
	lists
	settings 's/^  status_every = .*/  status_every = 0.2s;/; s/^  list_silent = .*/  list_silent = 1s;/'
	broken 's/^        zone.silent, zone.lost, zone.fails = .*/        zone.silent, zone.lost, zone.fails = zone.silent or now, now + 9, zone.fails + 1/' lists
	rspamd
	lost silent
	lists
	broken 's/^      zone.silent, zone.fails = nil, 0$/      zone.silent = nil/' lists
	rspamd
	from_lists_fail "without a new count after an answer" "then 0 zones are asked" apart
	lists
	broken 's/if known.down == 0 then known.down = /if true then known.down = /' status
	rspamd
	docker stop -t 2 "$(id filter-valkey)" >/dev/null
	valkey_away later
	docker start "$(id filter-valkey)" >/dev/null
	healthy filter-valkey
	lists
	settings
	broken 's/ and (not flags.schemaless or .*$//' lists
	rspamd
	# shellcheck disable=SC2086
	{
		from_lists_fail "with the words that look like a domain" "gehalt-anna.zip.multi.surbl.org meier.consulting.dbl.spamhaus.org meier.consulting.multi.surbl.org readme.md.dbl.spamhaus.org" asks $all
		lists
		broken 's/ and not flags.query and / and /' lists
		rspamd
		from_lists_fail "with links in links" "query-example.org.multi.surbl.org" asks $all
		lists
		broken 's/    if flags.text and not/    if not/' lists
		rspamd
		from_lists_fail "with the subject" "subject2-example.org.multi.surbl.org" asks $all
		lists
		broken "s/{ 'a', 'area' }/{ 'none' }/" lists
		rspamd
		from_lists_fail "without the targets in HTML" "a word that is a link in HTML" asks $all
		lists
		broken 's/ not allowed(name) or//' lists
		rspamd
		from_lists_fail "without the rule for names that DNS does not allow" "20 names that DNS does not allow, and a link" asks $all
		# The first name is the first that goes out: here the rule is missing too.
		sed 's/^                end) then break end$/                end) or true then break end/' "$tmp/lists.lua" >"$tmp/changed.lua"
		is "places changed" 1 "$(diff "$tmp/lists.lua" "$tmp/changed.lua" | grep -c '^>')"
		cat "$tmp/changed.lua" >"$tmp/lists.lua"
		rspamd
		from_lists_fail "with a first name that cannot go out" "names that DNS does not allow, and one of 63 letters: 250, asked about 11.2.0.192.rep.mailspike.net 11.2.0.192.zen.spamhaus.org; want" asks $all
		lists
		broken 's/ and not next(sender.trusted(ip))//' lists
		rspamd
		from_lists_fail "without the rule for trusted devices" "from a trusted device: 250, asked about 7.100.51.198" asks $all
		show_points
		rspamd
		from_lists_fail "without the rule for trusted devices" "a trusted device: " points $all
		spam
		lists
		broken "s/if trusted and (kind == 'sender' or kind == 'form')/if trusted and kind ~= 'content'/" spam
		show_points
		rspamd
		from_lists_fail "with nothing for a listed domain" "a trusted device: " points $all
		spam
	}
	broken "s/^            if names\[1\] and util.get_time() >= zone.quiet then\$/            if names[1] then/" lists
	rspamd
	from_lists_fail "without the pause" "broken, mail 3: inbox" silent broken 3
	from_lists_fail "without the pause a list that refuses is asked again" "refuses us: inbox, asked 1 name, then 1" refused 1
	lists
	broken 's/^                if ask(task, zone, names\[first\], find, function()$/                ask(task, zone, names[2] or names[1], find) if ask(task, zone, names[first], find, function()/' lists
	rspamd
	from_lists_fail "with two questions at once" "broken, mail 1" silent broken 1
	lists
	broken 's/^          if task:get_user() or not ip or not ip:is_valid() then return end$/          if not ip then return end/' lists
	rspamd
	# shellcheck disable=SC2086
	from_lists_fail "without the look at the login" "with a login: 250, asked about 11.2.0.192" asks $all
	lists
	broken "s/ or sender.own(name) or sender.beside_us(name) then return end\$/ then return end/" lists
	rspamd
	# shellcheck disable=SC2086
	from_lists_fail "without the rule for our own names" "example.org.multi.surbl.org" asks $all
	lists
	broken "s/^            if names\[1\] and .*\$/            error('fault in the lists') if false then/" lists
	rspamd
	log_mark
	ask postfix text=250 eicar=554
	says 1 "nuntius: error in lists.lua, so points are missing: "
	lists
	from_lists set null
	lists_on
}

# all_lists <on|off>: every block list for a part about memory. None knows a name.
all_lists() {
	if [ "$1" = on ]; then
		from_lists set '{}'
		settings 's/{= env.BLOCKLISTS =}/spamhaus surbl mailspike/'
	else
		from_lists set null
		settings
	fi
}

part_size() {
	all_lists on
	echo "---- the largest mail"
	ask postfix largest=250 above-largest=552
	rspamd
	ask postfix links-100=250
	local peak limit
	limit=$(jq -r '.services["filter-rspamd"].mem_limit' <<<"$config")
	peak=$(docker exec "$(id filter-rspamd)" cat /sys/fs/cgroup/memory.peak)
	if [ "$peak" -lt "$limit" ] && [ "$(docker inspect -f '{{.State.OOMKilled}}' "$(id filter-rspamd)")" = false ]; then
		pass "rspamd needed at most $((peak >> 20)) MiB of $((limit >> 20)) for a mail of 100 MiB with very many links"
	else
		fail "rspamd needed $((peak >> 20)) MiB of $((limit >> 20)), or was ended"
	fi
	all_lists off
	rspamd
}

part_load() {
	echo "---- ten costly mails, with the signatures of the image"
	local n
	mv "$tmp/signatures/test.ndb" "$tmp/"
	for n in main daily bytecode; do docker cp -q "$(id filter-clamd):/var/lib/clamav/$n.cvd" "$tmp/signatures/"; done
	docker restart -t 2 "$(id filter-clamd)" >/dev/null
	healthy filter-clamd
	ask postfix eicar=554 text=250
	ask beside costly 10 35 28 text=250 small=250 docx=250 photos-60=250
	rm "$tmp"/signatures/*.cvd
	mv "$tmp/test.ndb" "$tmp/signatures/"
	docker restart -t 2 "$(id filter-clamd)" >/dev/null
	healthy filter-clamd
}

# gate_says <text>: waits until the filter gate has written it since the last call of
# gate_mark, and prints the seconds since then.
gate_mark() { marked=$(docker logs "$(id filter-gate)" 2>&1 | wc -l) since=$SECONDS; }
gate_says() {
	local n log
	for n in $(seq 300); do
		log=$(docker logs "$(id filter-gate)" 2>&1 | tail -n "+$((marked + 1))")
		[[ $log != *"$1"* ]] || { echo $((SECONDS - since)); return; }
		sleep 0.5
	done
	echo "the filter gate did not write [$1]:" >&2
	tail -5 <<<"$log" >&2
	return 1
}
# Peak memory in MiB, and whether the container was ended. The gates' image has no shell.
peak() {
	local bytes
	bytes=$(docker run --rm --pull never --network none --pid "container:$1" --cgroupns host -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
		--entrypoint sh "$NUNTIUS_POSTFIX_IMAGE" -c 'cat "/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/1/cgroup)/memory.peak"')
	echo "$((bytes >> 20)) $(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' "$1")"
}

part_gates() {
	local took used limit most s
	CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/gate-probe" ./tools/gate-probe
	start filter-gate edge-gate test-gates
	gate_mark
	# The gates run as 65532, and only they and this container see the material.
	docker run --rm --pull never --network none --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 --read-only \
		--entrypoint /gate-probe -v "$tmp/gate-probe:/gate-probe:ro" -v "${project}_filter-gate-pki:/filter" -v "${project}_edge-gate-pki:/edge" \
		"$NUNTIUS_IMAGE" -mode filter-material -store /filter -edge /edge -address "$NUNTIUS_SUBNET4.8.50"
	gate_says 'listener=milter' >/dev/null || fail "the filter gate does not listen"
	for s in filter-gate edge-gate test-gates; do healthy "$s"; done
	ask gates text=250 eicar=554 docx=250 "encrypted=mark:encrypted file" largest=250

	ask envelope

	echo "---- the rule becomes empty while the gate is open"
	: >"$tmp/scan.lua"
	gate_mark
	docker restart -t 2 "$(id filter-rspamd)" >/dev/null
	docker exec "$client" python3 /test/ask.py ready "$net.10"
	took=$(gate_says 'msg="stopped listening" listener=milter') || true
	if [ -n "$took" ] && [ "$took" -le 40 ]; then
		pass "the port closed after $took s"
	else
		fail "the port closed after [$took] s, want at most 40"
	fi
	ask gates text=down eicar=down
	[ "$(docker inspect -f '{{.State.Health.Status}}' "$(id edge-gate)")" = healthy ] && pass "the edge gate stays healthy" || fail "the edge gate is not healthy"
	ask milter eicar=250 | sed 's/^ok  /&counter-proof: past the gate /'
	[ "${PIPESTATUS[0]}" = 0 ] || failed=$((failed + 1))
	rule
	echo "---- from here on with all block lists"
	all_lists on
	gate_mark
	rspamd
	took=$(gate_says 'msg=listening listener=milter') && pass "with the rule the port opened after $took s" || fail "the port stays closed"
	ask gates text=250 eicar=554

	echo "---- no clamd: the proof has no result, and mail waits; the port closes after three"
	gate_mark
	docker stop -t 1 "$(id filter-clamd)" >/dev/null
	ask gates text=451 eicar=451
	took=$(gate_says 'msg="stopped listening" listener=milter') || true
	if [ -n "$took" ] && [ "$took" -ge 55 ]; then
		pass "the port closed after $took s"
	else
		fail "the port closed after [$took] s, want it after the third proof"
	fi
	ask gates text=down
	gate_mark
	docker start "$(id filter-clamd)" >/dev/null
	healthy filter-clamd
	gate_says 'msg=listening listener=milter' >/dev/null && ask gates text=250 eicar=554 || fail "the port stays closed"

	echo "---- memory: a series of the largest mails, and smaller ones beside them, with learned words"
	teach_many spam spam 0 200
	teach_many normal normal 0 200
	letters ask "learned spam=junk"
	local watch=
	if [ -r /proc/pressure/cpu ]; then
		while [ -d "$tmp" ] && kill -0 $$ 2>/dev/null; do
			echo "$(date -u +%T) $(awk '{ print FILENAME, $1, $2 }' /proc/pressure/{cpu,io,memory} | sed 's,/proc/pressure/,,' | paste -sd ' ' -) $(head -1 /proc/stat)"
			sleep 5
		done >"$tmp/pressure" 2>/dev/null &
		watch=$!
	fi
	ask series 9 6 20
	[ -z "$watch" ] || kill "$watch" 2>/dev/null || true
	[ ! -s "$tmp/pressure" ] || echo "     this host at the end: $(tail -1 "$tmp/pressure")"
	for s in filter-rspamd filter-gate edge-gate; do
		used=$(peak "$(id "$s")")
		limit=$(($(jq -r --arg s "$s" '.services[$s].mem_limit' <<<"$config") >> 20))
		# rspamd must keep a tenth, so that the next growth shows before the limit is reached (pklnx/nuntius#168).
		most=$limit
		[ "$s" != filter-rspamd ] || most=$((limit * 9 / 10))
		[ "${used#* }" = "false 0" ] && [ "${used%% *}" -lt "$most" ] && pass "$s needed at most ${used%% *} of $limit MiB" ||
			fail "$s needed ${used%% *} of $limit MiB, want less than $most, or was ended (${used#* })"
	done
	for s in filter-gate edge-gate; do
		! docker logs "$(id "$s")" 2>&1 | grep -c "PRIVATE KEY" >/dev/null || fail "$s wrote a key into its log"
	done
	[ "$(docker exec "$(id filter-rspamd)" cat /run/nuntius-status/status.json | jq -r '[.lists[].state] | join(" ")')" = "ok ok ok" ] && pass "all block lists were on" || fail "not all block lists were on: $(numbers)"
	all_lists off
}

# The names that somebody asked for. The whole log is read before it is searched: with
# pipefail, `docker logs | grep -q` fails when grep ends first.
questions() {
	local log
	log=$(docker logs "$(id test-dns)" 2>&1)
	sed -nE 's/^question ([^ ]*) .*/\1/p' <<<"$log" | sort -u | paste -sd ' ' -
}

part_names() {
	local asked n
	asked=$(questions)
	# The domain of a sender with its records, the address of a client, and the question
	# about our own resolver. Some senders of the tests are at 192.0.2.1, in example.org or below co.uk.
	other=$(tr ' ' '\n' <<<"$asked" | grep -vE '^$|^arpa$|^([a-z0-9._-]+\.)?example\.(test|org|net)$|^[0-9a-f.]+\.(in-addr|ip6)\.arpa$|^192\.0\.2\.1$|^_dmarc\.org$|^([a-z0-9._-]+\.)?(example|other)\.co\.uk$|^(_dmarc\.)?myexample\.org$|^one\._domainkey\.test$' || true)
	mails=$(tr ' ' '\n' <<<"$asked" | grep -E '^(link|other|mail)\.example\.test$' || true)
	[[ $asked != *internal* ]] && pass "no name under internal was asked about" || fail "a name under internal was asked about: $(tr ' ' '\n' <<<"$asked" | grep internal | xargs)"
	[ -z "$other$mails" ] && pass "only the domains of senders and the addresses of clients were asked about: ${asked:0:200}" || fail "somebody asked for ${other:0:300} ${mails:0:300}"
	start test-stock
	for n in $(seq 120); do
		asked=$(questions)
		[[ $asked != *rspamd.com* ]] || break
		sleep 0.5
	done
	[[ $asked == *rspamd.com* ]] && pass "counter-proof: with the image's own configuration rspamd asks (${asked:0:80} ...)" ||
		fail "counter-proof: the image's own configuration asked for [$asked]"
	docker rm -fv "$(id test-stock)" >/dev/null
}

# ---- the run ----------------------------------------------------------------------

rule
sender
spam
learn
quarantine
lists
settings
# A second user, for the test only: it looks into Valkey, and may do what rspamd's user may not.
{ cat deploy/filter/valkey.acl; echo "user look on nopass ~* &* +@all"; } >"$tmp/valkey.acl"
mkdir "$tmp/signatures" "$tmp/data" "$tmp/keys"
# The keys are made here. filter.json has them, but for the last.
CGO_ENABLED=0 go build -trimpath -o "$tmp/dkim-probe" ./tools/dkim-probe
"$tmp/dkim-probe" keys one {on,on-alias,early,locked,other-key}.example.test |
	docker run --rm -i --pull never --network none --user "$(command id -u):$(command id -g)" -e FILTER_NET=unused -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD/$data:/test:ro" -v "$tmp/data:/out" \
		--entrypoint python3 "$NUNTIUS_OLEFY_IMAGE" /test/sender.py files
mv "$tmp/data/records.json" "$tmp/keys/records.json"
CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/keys/dkim-probe" ./tools/dkim-probe
# At the start of a file, as ClamAV's own signature: not anywhere in a mail.
printf 'Test.Eicar-1:0:0:%s\n' "$(printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EIC' 'AR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | od -An -tx1 | tr -d ' \n')" >"$tmp/signatures/test.ndb"
bash "$data/master.sh"
postfix_main() { sed "s/@NET@/$NUNTIUS_SUBNET4/; s/@MILTER@/$1/" "$data/main.cf"; }
postfix_main "$net.10:11332" >"$tmp/main.cf"
postfix_main "$NUNTIUS_SUBNET4.2.20:7332" >"$tmp/main-gates.cf"
{ postfix_main "$net.10:11332"; echo 'milter_macro_defaults = auth_authen=0a1b2c3d/ann@on.example.test'; } >"$tmp/main-login.cf"
chmod -R a+rX "$tmp"
start test-dns test-sink test-clamd test-client test-postfix test-olefy test-quarantine filter-olefy filter-clamd filter-valkey filter-rspamd
client=$(id test-client)
for s in filter-olefy filter-clamd filter-valkey filter-rspamd test-postfix; do healthy "$s"; done
docker exec "$client" python3 /test/ask.py ready "$net.10"

for part in $parts; do
	[ "$part" != names ] || continue
	SECONDS=0
	echo "==== $part"
	"part_$part"
	echo "     ($part: $SECONDS s)"
done
ask nothing-refused-arrived
case " $parts " in *" names "*) echo "==== names"; part_names ;; esac

if [ "$failed" != 0 ]; then
	echo "FAIL filter-test: $failed failure(s)" >&2
	exit 1
fi
echo "ok   filter-test: $parts"
