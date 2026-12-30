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
#   size     the largest mail, one byte more, and rspamd's memory
#   load     ten costly mails and a small one beside them, with the real signatures
#   gates    the same through the edge gate and the filter gate: a virus, the rule
#            that becomes empty behind an open gate, no clamd, and memory with a
#            series of the largest mails
#   names    nobody is asked over DNS
#
# The parts before `gates` ask rspamd without the gates, so that a broken rule shows
# itself and not only a closed port.
#
# Without Valkey: nothing in rspamd.conf uses it. pklnx/nuntius#165 loads modules that
# do, and then this script must run with it too.
#
# It starts the filter of docker-compose.yml (its images, addresses, limits, health
# checks and clamd's configuration) with scripts/testdata/filter/compose.yml on top, and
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

all="rule clamd olefy mails other size load gates names"
parts=${*:-$all}
for part in $parts; do
	case " $all " in *" $part "*) ;; *) echo "no part $part; there are: $all" >&2; exit 2 ;; esac
done

data=scripts/testdata/filter
project=${FILTER_TEST_PROJECT:-nuntius-filter-test}
export NUNTIUS_SUBNET4=${FILTER_TEST_SUBNET:-10.160} NUNTIUS_SUBNET6=fd7c:3b9e:5a22 NUNTIUS_LOG_DRIVER=local
export NUNTIUS_FILTER_BRIDGE=nuntius-ftest COMPOSE_PROFILES=filter,edge NUNTIUS_POSTGRES_PASSWORD=unused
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
		for s in filter-rspamd filter-clamd filter-olefy test-postfix test-gates filter-gate edge-gate; do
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
# rspamd's configuration with a change: a sed command.
settings() {
	sed "${1:-}" deploy/filter/rspamd/rspamd.conf >"$tmp/rspamd.conf"
}
signatures() {
	jq -r '.configs["filter-clamd"].content' <<<"$config" | sed "s|^DatabaseDirectory .*|DatabaseDirectory $1|" >"$tmp/clamd.conf"
	grep -q "^DatabaseDirectory $1\$" "$tmp/clamd.conf" || { echo "clamd's configuration has no DatabaseDirectory" >&2; exit 1; }
}
# The rule with a change (a sed command), which must match exactly one place.
broken() {
	sed "$1" deploy/filter/rspamd/scan.lua >"$tmp/changed.lua"
	[ "$(diff deploy/filter/rspamd/scan.lua "$tmp/changed.lua" | grep -c '^>')" = 1 ] ||
		{ echo "the change does not match one place of scan.lua: $1" >&2; exit 1; }
	rule "$tmp/changed.lua"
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
	docker compose --env-file /dev/null --project-directory . -p "$project" -f docker-compose.yml -f "$data/compose.yml" -f "$data/compose-no-rule.yml" \
		up -d --no-build --pull never --no-deps filter-rspamd >"$tmp/up.log" 2>&1 || cat "$tmp/up.log"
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
	ask postfix docx=250 docx-three=250 docx-other-name=250 docx-empty=250 rtf-as-doc=250 \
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

part_size() {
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
}

part_load() {
	echo "---- ten costly mails, with the signatures of the image"
	signatures /var/lib/clamav
	docker restart -t 2 "$(id filter-clamd)" >/dev/null
	healthy filter-clamd
	ask postfix eicar=554 text=250
	ask beside costly 10 35 28 text=250 small=250 docx=250 photos-60=250
	signatures /signatures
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
	local took used limit s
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

	echo "---- memory: a series of the largest mails, and smaller ones beside them"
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
		[ "${used#* }" = "false 0" ] && [ "${used%% *}" -lt "$limit" ] && pass "$s needed at most ${used%% *} of $limit MiB" ||
			fail "$s needed ${used%% *} of $limit MiB, or was ended (${used#* })"
	done
	for s in filter-gate edge-gate; do
		! docker logs "$(id "$s")" 2>&1 | grep -c "PRIVATE KEY" >/dev/null || fail "$s wrote a key into its log"
	done
}

# The names that somebody asked for. The whole log is read before it is searched: with
# pipefail, `docker logs | grep -q` fails when grep ends first.
questions() {
	local log
	log=$(docker logs "$(id test-dns)" 2>&1)
	sed -n 's/^question //p' <<<"$log" | sort -u | paste -sd ' ' -
}

part_names() {
	local asked n
	asked=$(questions)
	[ -z "$asked" ] && pass "no question for any name in the whole run" || fail "somebody asked for ${asked:0:300}"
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
settings
mkdir "$tmp/signatures"
# At the start of a file, as ClamAV's own signature: not anywhere in a mail.
printf 'Test.Eicar-1:0:0:%s\n' "$(printf '%s%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EIC' 'AR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | od -An -tx1 | tr -d ' \n')" >"$tmp/signatures/test.ndb"
signatures /signatures
postfix_main() { sed "s/@NET@/$NUNTIUS_SUBNET4/; s/@MILTER@/$1/" "$data/main.cf"; }
postfix_main "$net.10:11332" >"$tmp/main.cf"
postfix_main "$NUNTIUS_SUBNET4.2.20:7332" >"$tmp/main-gates.cf"
chmod -R a+rX "$tmp"
start test-dns test-sink test-clamd test-client test-postfix test-olefy filter-olefy filter-clamd filter-rspamd
client=$(id test-client)
for s in filter-olefy filter-clamd filter-rspamd test-postfix; do healthy "$s"; done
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
