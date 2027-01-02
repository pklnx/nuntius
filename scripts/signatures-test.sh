#!/bin/bash
# The virus signatures of the filter (pklnx/nuntius#165): filter-freshclam fetches them,
# filter-clamd loads them and keeps a copy of the last ones that loaded.
#
#   scripts/signatures-test.sh [part]...    all parts, side by side, or some:
#
#   fetch    the containers of docker-compose.yml with ClamAV's server played by a test
#            server (HTTPS and DNS), behind Postfix and rspamd: new signatures count
#            without a restart, and mail passes all the time; how often freshclam asks
#            when nothing is new, when the server answers with errors or refuses it, and
#            when the container starts again and again; a damaged file; the memory of
#            both, clamd's with a reload beside costly mails; the first day of a new filter
#   keep     nuntius-clamd alone, with a few small signatures: a cut file, signatures that
#            do not load, a full disk, a stop at every step of the copy, a file that changes
#            during the copy, no answer to a reload or at a start, no connection at a start, a file that is no ordinary one, and the start after each; what clamd
#            has unpacked of a mail when it is killed
#   time     nuntius-freshclam alone: a full disk, a volume that it cannot write, a wrong
#            clock, a kill in the middle of a check
#
# The signatures are those of the image and some of the test's own. Counter-proofs are
# lines that say so. No container has a way out.
#
#   NUNTIUS_POSTFIX_IMAGE, NUNTIUS_OLEFY_IMAGE  verified image IDs
#   SIGNATURES_TEST_PREFIX  prefix of what it creates and removes (nuntius-signatures-test)
#   SIGNATURES_TEST_SUBNET  first two octets of its networks (10.166)
#
# Needs Docker, Compose and jq. The upstream images must be there: it pulls nothing.
set -euo pipefail
cd "$(dirname "$0")/.."
for image in "${NUNTIUS_POSTFIX_IMAGE:?set the verified image ID}" "${NUNTIUS_OLEFY_IMAGE:?set the verified image ID}"; do
	[[ $image =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "expected a verified image ID (sha256:<64 hex>), got $image" >&2; exit 1; }
done
all="fetch keep time"
parts=${*:-$all}
for part in $parts; do
	case " $all " in *" $part "*) ;; *) echo "no part $part; there are: $all" >&2; exit 2 ;; esac
done

p=${SIGNATURES_TEST_PREFIX:-nuntius-signatures-test}
export NUNTIUS_SUBNET4=${SIGNATURES_TEST_SUBNET:-10.166} NUNTIUS_SUBNET6=fd7c:3b9e:5a26 NUNTIUS_LOG_DRIVER=local
export NUNTIUS_FILTER_BRIDGE=nuntius-stest COMPOSE_PROFILES=filter NUNTIUS_POSTGRES_PASSWORD=unused EDGE_IPV6=
tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/signatures-test.XXXXXX")
chmod 755 "$tmp"
export FILTER_TEST_DIR=$tmp
config=$(docker compose --env-file /dev/null --project-directory . -f docker-compose.yml config --format json)
clamav=$(jq -r '.services["filter-clamd"].image' <<<"$config")
compose() {
	docker compose --env-file /dev/null --project-directory . -p "$p" -f docker-compose.yml \
		-f scripts/testdata/filter/compose.yml -f scripts/testdata/signatures/compose.yml "$@"
}
[ -z "$(docker ps -aq --filter "name=^${p}[-_]")$(docker volume ls -q --filter "name=^${p}[-_]")" ] || { echo "$p exists already: another run" >&2; rmdir "$tmp"; exit 1; }

cleanup() {
	local rc=$? c
	trap - EXIT
	# The containers first: `down` leaves the volumes of an `up` that failed just now.
	while read -r c; do docker rm -fv "$c" >/dev/null; done < <(docker ps -a --format '{{.Names}}' --filter "name=^${p}[-_]")
	compose down --volumes --timeout 1 >/dev/null 2>&1 || echo "could not remove the project $p" >&2
	while read -r c; do docker volume rm "$c" >/dev/null; done < <(docker volume ls -q --filter "name=^${p}[-_]")
	rm -r "${tmp:?}"
	exit "$rc"
}
trap cleanup EXIT

fail() { echo "FAIL $*"; }
pass() { echo "ok   $*"; }
# check <what> <got> <want>
check() { [ "$2" = "$3" ] && pass "$1" || fail "$1: got [$2], want [$3]"; }
# said <container> <text>: how often its log has the text. The whole log is read first:
# with pipefail, `docker logs | grep -q` fails when grep ends first.
said() { local log; log=$(docker logs "$1" 2>&1); grep -cF -e "$2" <<<"$log" || true; }
# says <container> <text> [times]: waits until its log has it that often.
says() {
	local n
	for n in $(seq 600); do
		[ "$(said "$1" "$2")" -lt "${3:-1}" ] || return 0
		sleep 0.2
	done
	fail "$1 did not write [$2] ${3:-1} times"
	docker logs -t --tail 15 "$1" 2>&1 | cut -c1-230
	where "$1"
	return 1
}
# where <container>: whether it runs, and what each of its processes waits for in the kernel. A log
# that only ends does not say at which command the script stands. If status.json is there, the
# script came past its line about the start, and Docker lost the end of the log.
where() {
	echo "now $(date -u +%T), $(docker inspect -f '{{.State.Status}}, exit code {{.State.ExitCode}}, out of memory {{.State.OOMKilled}}, started {{.State.StartedAt}}' "$1" 2>&1)"
	timeout -k 1 20 docker exec "$1" bash -c 'for p in /proc/[0-9]*; do
		[ "$p" = "/proc/$$" ] || echo "${p#/proc/} $(sed -n "s/^\(State\|PPid\):\t//p" "$p/status" | xargs) in $(cat "$p/wchan"): $(tr "\0\n" "  " <"$p/cmdline" | cut -c1-100)"
	done
	ls -l --time-style=full-iso /run/nuntius-status' 2>&1 || true
}

# ---- keep -------------------------------------------------------------------------

signature() { printf 'Test.%s-1:0:*:%s\n' "$1" "$(printf 'NUNTIUS-MARK-%s' "$1" | od -An -tx1 | tr -d ' \n')"; }
# put <folder> <file>: from stdin, whole in one step, as freshclam does.
put() { cat >"$1.part" && mv "$1.part" "$1/$2"; }
# clamd <name> [docker run argument]...: nuntius-clamd (or $script) in $p-<name>, with the
# folder $tmp/<name> as freshclam's, or the volume $from.
script=$PWD/deploy/filter/clamav/nuntius-clamd
clamd() {
	local name=$1
	shift
	docker run -d --pull never --name "$p-$name" --network none --cap-drop ALL --security-opt no-new-privileges:true --user 1000:1000 \
		--memory 2944m --memory-swap 2944m -e NUNTIUS_LOOK_SECONDS=1 -v "$script:/etc/nuntius/nuntius-clamd:ro" -v "$tmp/clamd.conf:/etc/nuntius/clamd.conf:ro" \
		-v "${from:-$tmp/$name}:/signatures:ro" --tmpfs /run/nuntius-status:uid=1000,gid=1000 "$@" --entrypoint bash "$clamav" /etc/nuntius/nuntius-clamd >/dev/null
}
prepare() { mkdir "$tmp/$1"; cp "$tmp/bytecode.cvd" "$tmp/$1/"; signature one | put "$tmp/$1" one.ndb; }
kept_at() { echo -v "$p-kept-$1:/var/log/clamav"; }
# finds <container> <signature>: yes or no
finds() {
	docker exec "$1" bash -c 'printf "NUNTIUS-MARK-%s" "$1" >/tmp/mark
		case $(clamdscan --config-file=/etc/nuntius/clamd.conf --fdpass --no-summary /tmp/mark 2>&1) in *FOUND) echo yes ;; *OK) echo no ;; *) echo error ;; esac' _ "$2"
}
# copy <kept volume or container's --volumes-from> <folder>...: which of the folders `last` equals, or broken
copy() {
	local mounts=() args=() from=$1 f
	shift
	for f in "$@"; do mounts+=(-v "$tmp/$f:/want/$f:ro") args+=("$f"); done
	docker run --rm --pull never --network none --user 1000:1000 $from "${mounts[@]}" --entrypoint bash "$clamav" -c '
		for f; do diff -r "/want/$f" /var/log/clamav/last/ >/dev/null 2>&1 && { echo "$f"; exit; }; done; echo broken' _ "${args[@]}"
}
# status_has <container> <text>: waits until what clamd's container writes for `nuntius status` has it.
status_has() {
	local n got
	for n in $(seq 150); do
		got=$(docker exec "$1" cat /run/nuntius-status/status.json 2>/dev/null) || got=
		[[ $got != *"$2"* ]] || { echo yes; return; }
		sleep 0.2
	done
	echo "$got"
}
# status_goes_on <container>: whether it writes the file again, with a later time. It looks each second here.
status_goes_on() {
	local n first now
	status_has "$1" '"time":' >/dev/null
	first=$(docker exec "$1" cat /run/nuntius-status/status.json | jq .time)
	for n in $(seq 50); do
		now=$(docker exec "$1" cat /run/nuntius-status/status.json | jq .time)
		[ "$now" -le "$first" ] || { echo yes; return; }
		sleep 0.2
	done
	echo no
}
kept="nuntius-clamd: kept a copy"
loads_not="WARN the newest signatures do not load"
fell_back="started with the last ones that did"

keep_bad() {
	local c=$p-bad
	prepare bad
	clamd bad $(kept_at bad)
	says "$c" "$kept"
	signature two | put "$tmp/bad" two.ndb
	says "$c" "$kept" 2
	check "a new signature counts without a restart" "$(finds "$c" two) $(docker inspect -f '{{.RestartCount}}' "$c")" "yes 0"
	check "for nuntius status: the newest signatures load" "$(status_has "$c" '"newest_fail":false,"first_day":false')" yes
	check "for nuntius status it asks clamd again without new files" "$(status_goes_on "$c")" yes
	mkdir "$tmp/bad-good"
	cp -p "$tmp/bad"/* "$tmp/bad-good/"

	head -c 100000 "$tmp/bytecode.cvd" | put "$tmp/bad" bytecode.cvd
	says "$c" "$loads_not"
	check "a cut file: the old signatures stay in use" "$(finds "$c" two) $(said "$c" "$kept")" "yes 2"
	check "for nuntius status: they do not" "$(status_has "$c" '"newest_fail":true')" yes
	docker restart -t 5 "$c" >/dev/null
	says "$c" "$fell_back"
	check "for nuntius status, after the start: they do not" "$(status_has "$c" '"newest_fail":true')" yes
	check "a start with the cut file uses the copy" "$(finds "$c" two) $(copy "$(kept_at bad)" bad-good)" "yes bad-good"
	docker run -d --pull never --name "$p-alone" --network none --user 1000:1000 -v "$tmp/bad:/tmp/signatures:ro" -v "$tmp/clamd.conf:/etc/nuntius/clamd.conf:ro" \
		--entrypoint clamd "$clamav" --foreground --config-file=/etc/nuntius/clamd.conf >/dev/null
	check "counter-proof: clamd alone does not start with it" "$(timeout 60 docker wait "$p-alone")" 1

	put "$tmp/bad" bytecode.cvd <"$tmp/bytecode.cvd"
	signature three | put "$tmp/bad" three.ndb
	says "$c" "$kept" 3
	check "the next good ones count again, without a restart" "$(finds "$c" three)" yes
	check "for nuntius status: they load again" "$(status_has "$c" '"newest_fail":false')" yes
	echo "this is no signature" | put "$tmp/bad" four.ndb
	says "$c" "$loads_not" 3
	check "a signature that does not load changes nothing" "$(finds "$c" three) $(said "$c" "$kept")" "yes 3"
}
# Without a line of nuntius-clamd the checks for nuntius status notice it.
keep_status_proof() {
	local c=$p-status script=$tmp/changed-clamd
	prepare status
	changed_clamd '/^while hear "$look"; do$/{n;d;}'
	clamd status $(kept_at status)
	says "$c" "$kept"
	check "counter-proof: without a report at each look the time stays" "$(status_goes_on "$c")" no
	docker rm -fv "$c" >/dev/null
	changed_clamd 's/ordinary || { newest_fail=true waits=false; report;/ordinary || {/'
	clamd status $(kept_at status)
	check "it runs" "$(status_has "$c" '"newest_fail":false')" yes
	ln -s one.ndb "$tmp/status/six.ndb"
	says "$c" "WARN not every signature file is an ordinary file"
	check "counter-proof: without its line a file that is not ordinary does not show" "$(status_goes_on "$c") $(docker exec "$c" cat /run/nuntius-status/status.json | jq .newest_fail)" "yes false"
	docker rm -fv "$c" >/dev/null
	mkdir "$tmp/status-worst"
	echo "this is no signature" | put "$tmp/status-worst" one.ndb
	changed_clamd '/^\t\tnewest_fail=true$/d'
	clamd status-worst $(kept_at status-worst)
	says "$c-worst" "WARN neither the newest signatures nor a copy load"
	check "counter-proof: without its line a start with those of the image does not show" "$(status_has "$c-worst" '"newest_fail":false')" yes
}
# changed_clamd <sed command>: $script with a change of one place.
changed_clamd() {
	sed "$1" "$PWD/deploy/filter/clamav/nuntius-clamd" >"$script"
	[ "$(diff "$PWD/deploy/filter/clamav/nuntius-clamd" "$script" | grep -c '^[0-9]')" = 1 ] || fail "the counter-proof does not match one place of nuntius-clamd: $1"
}
keep_image() {
	local c=$p-image
	mkdir "$tmp/image"
	clamd image $(kept_at image)
	says "$c" "started with the signatures of the image: there are no others yet"
	check "an empty volume is no reason for a WARN" "$(said "$c" WARN)" 0
	check "for nuntius status: on the first day their age is no fault" "$(status_has "$c" '"first_day":true')" yes
	docker exec "$c" touch -d "23 hours ago" /var/log/clamav/first
	check "for nuntius status, after 23 hours: the same" "$(status_goes_on "$c") $(status_has "$c" '"first_day":true')" "yes yes"
	docker exec "$c" touch -d "25 hours ago" /var/log/clamav/first
	check "for nuntius status, after 25 hours: it is one" "$(status_has "$c" '"first_day":false')" yes
	docker restart -t 5 "$c" >/dev/null
	says "$c" "there are no others yet" 2
	check "for nuntius status, after another start: still" "$(status_goes_on "$c") $(status_has "$c" '"first_day":false')" "yes yes"
	docker exec "$c" touch /var/log/clamav/first
	check "for nuntius status, with a new time: the first day again" "$(status_has "$c" '"first_day":true')" yes
	cp "$tmp/bytecode.cvd" "$tmp/image/"
	signature one | put "$tmp/image" one.ndb
	says "$c" "$kept"
	check "for nuntius status: signatures without a date have no number" "$(status_has "$c" '"number":0,"made":0')" yes
	check "for nuntius status: with fetched ones the first day is over" "$(status_has "$c" '"first_day":false')" yes
	check "without any fetched signatures it starts with those of the image, and changes over later" "$(finds "$c" one)" yes
}
# Docker fills a new volume from the image, as clamav-signatures of docker-compose.yml.
keep_filled() {
	local c=$p-filled from=$p-filled script=$script
	docker rm -v "$(docker create --pull never -v "$from:/var/lib/clamav" "$clamav")" >/dev/null
	clamd filled $(kept_at filled)
	says "$c" "$kept"
	check "for nuntius status: the signatures of the image in a new volume are no fetched ones" "$(status_has "$c" '"newest_fail":false,"first_day":true')" yes
	docker rm -fv "$c" >/dev/null
	script=$tmp/changed-filled
	changed_clamd 's/^waiting() .*/waiting() { waits=false; }/'
	clamd filled $(kept_at filled)
	check "counter-proof: without the look at the image they count as fetched" "$(status_has "$c" '"newest_fail":false,"first_day":false')" yes
}
keep_worst() {
	local c=$p-worst
	mkdir "$tmp/worst"
	echo "this is no signature" | put "$tmp/worst" one.ndb
	clamd worst $(kept_at worst)
	says "$c" "WARN neither the newest signatures nor a copy load"
	check "neither the fetched ones nor a copy load: it runs with those of the image and says WARN" "$(finds "$c" one) $(said "$c" "$kept")" "no 0"
	check "for nuntius status: the newest do not load, also on the first day" "$(status_has "$c" '"newest_fail":true,"first_day":false')" yes
}
# full <name> <what> <want>: the disk has room for one copy, not for two.
full() {
	local c=$p-$1
	prepare "$1"
	prepare "$1-old"
	touch -r "$tmp/$1/one.ndb" "$tmp/$1-old/one.ndb"
	clamd "$1" --tmpfs /var/log/clamav:uid=1000,gid=1000,size=400k
	says "$c" "$kept"
	signature two | put "$tmp/$1" two.ndb
	says "$c" "new signatures are in use"
	says "$c" "a copy of these signatures" 2
	check "$2" "$(finds "$c" two) $(said "$c" "$kept") $(said "$c" "WARN could not keep a copy") $(docker exec "$c" bash -c '
		cd /var/log/clamav/last/ && cmp -s bytecode.cvd /signatures/bytecode.cvd && [ "$(ls | xargs)" = "bytecode.cvd one.ndb" ] && echo old || echo broken')" "$3"
}
keep_full() { full full "a full disk: the new signatures count, the old copy stays, and the log says so" "yes 1 1 old"; }
keep_full_proof() {
	local script=$tmp/careless
	sed -E 's#(cp -p -- .*new/")\) \&\&$#\1; true) \&\&#; s#if \[ "\$\(stamp "\$kept/\$new"\)" != "\$1" \]#if false#' deploy/filter/clamav/nuntius-clamd >"$tmp/careless"
	[ "$(diff deploy/filter/clamav/nuntius-clamd "$tmp/careless" | grep -c '^>')" = 2 ] || fail "the counter-proof does not match nuntius-clamd"
	full full-proof "counter-proof: without a look at the errors of cp a cut copy replaces the good one, and the log claims it" "yes 2 0 broken"
}

# at_step <name> <step> <want>: the container is killed right before a step of the change,
# with `half` in the middle of cp. Then `last` must be the whole old or the whole new copy,
# and a start with damaged new signatures must find it.
at_step() {
	local c=$p-$1 got lines
	mkdir "$tmp/$1-state"
	chmod 777 "$tmp/$1-state"
	prepare "$1"
	clamd "$1" $(kept_at "$1") -v "$tmp/tools-steps:/steps:ro" -v "$tmp/$1-state:/state" -e PATH=/steps:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
	says "$c" "$kept"
	cp -Rp "$tmp/$1" "$tmp/$1-old"
	echo "$2" >"$tmp/$1-state/at"
	signature two | put "$tmp/$1" two.ndb
	cp -Rp "$tmp/$1" "$tmp/$1-new"
	if [ "$2" = none ]; then
		says "$c" "$kept" 2
		check "the steps of the change" "$(xargs <"$tmp/$1-state/calls")" "ln rm mkdir cp sync ln mv sync rm"
		return
	fi
	timeout 60 bash -c 'until [ -e "$0" ]; do sleep 0.1; done' "$tmp/$1-state/reached" || { fail "$1: step $2 is not reached"; return; }
	docker kill -s KILL "$c" >/dev/null
	got=$(copy "$(kept_at "$1")" "$1-old" "$1-new")
	mv "$tmp/$1-state/at" "$tmp/$1-state/done"
	echo "this is no signature" | put "$tmp/$1" three.ndb
	lines=$(said "$c" "nuntius-clamd: ")
	docker start "$c" >/dev/null
	says "$c" "nuntius-clamd: " $((lines + 1))
	check "$4" "${got#"$1"-} $(said "$c" "$fell_back") $(finds "$c" one)" "$3"
}
# swapped <name> <what> <want>: one of the files becomes a bad one between clamd's load
# and the copy.
swapped() {
	local c=$p-$1
	mkdir "$tmp/$1-state"
	chmod 777 "$tmp/$1-state"
	prepare "$1"
	clamd "$1" $(kept_at "$1") -v "$tmp/tools-steps:/steps:ro" -v "$tmp/$1-state:/state" -e PATH=/steps:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
	says "$c" "$kept"
	cp -Rp "$tmp/$1" "$tmp/$1-old"
	echo "4 wait" >"$tmp/$1-state/at"
	signature two | put "$tmp/$1" two.ndb
	timeout 60 bash -c 'until [ -e "$0" ]; do sleep 0.1; done' "$tmp/$1-state/reached" || { fail "$1: the copy is not reached"; return; }
	echo "this is no signature" | put "$tmp/$1" two.ndb
	touch "$tmp/$1-state/go"
	says "$c" "$loads_not"
	check "$2" "$(copy "$(kept_at "$1")" "$1-old") $(said "$c" "$kept") $(said "$c" "newer signatures came meanwhile")" "$3"
}
keep_swapped() { swapped swapped "a file that changes before it is copied: the old copy stays, and the log does not claim a new one" "swapped-old 1 1"; }
keep_swapped_proof() {
	local script=$tmp/trusting
	sed 's#if \[ "$(stamp "$kept/$new")" != "$1" \]#if false#' deploy/filter/clamav/nuntius-clamd >"$tmp/trusting"
	! cmp -s deploy/filter/clamav/nuntius-clamd "$tmp/trusting" || fail "the counter-proof does not match nuntius-clamd"
	swapped swapped-proof "counter-proof: without the comparison a file that never loaded is in the copy" "broken 2 0"
}
# left <name> <what> <want>: clamd is killed while it has a part of a mail. The stand-in
# for clamd writes at each start which files with that part are there.
left() {
	local c=$p-$1 at
	prepare "$1"
	clamd "$1" $(kept_at "$1") -v "$tmp/tools-left:/steps:ro" -e PATH=/steps:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
	says "$c" "$kept"
	# A mail of which only the first piece comes: 16 bytes, NUNTIUS-MARK-one.
	docker exec -d "$c" bash -c 'exec 3<>/dev/tcp/127.0.0.1/3310; printf "zINSTREAM\0\0\0\0\020NUNTIUS-MARK-one" >&3; exec sleep infinity'
	at='grep -rl --exclude-dir=proc NUNTIUS-MARK-one /tmp /var/tmp 2>/dev/null | wc -l'
	timeout 60 docker exec "$c" bash -c "until [ \"\$($at)\" = 1 ]; do sleep 0.1; done" || { fail "$1: clamd has no file with the part of the mail"; return; }
	signature two | put "$tmp/$1" two.ndb
	says "$c" "$kept" 2
	check "$1: a reload leaves the part of a mail that is being checked" "$(docker exec "$c" bash -c "$at")" 1
	docker kill -s KILL "$c" >/dev/null
	docker start "$c" >/dev/null
	says "$c" "clamd starts beside" 2
	says "$c" "Self checking disabled" 2
	check "$2" "$(docker logs "$c" 2>&1 | sed -n 's/^clamd starts beside //p' | xargs) $(docker exec "$c" bash -c "$at")" "$3"
	docker exec "$c" clamdscan --config-file=/etc/nuntius/clamd.conf --ping 60:1 >/dev/null
	check "$1: the next mail is checked" "$(finds "$c" one)" yes
}
keep_left() { left left "clamd was killed during a check: the part of the mail is gone before it starts again, in the same container" "0 0 0"; }
keep_left_proof() {
	local script=$tmp/leaving
	sed 's#^\trm -rf "$unpacked" \&\& mkdir -m 700 "$unpacked"#\tmkdir -p "$unpacked"#' deploy/filter/clamav/nuntius-clamd >"$tmp/leaving"
	! cmp -s deploy/filter/clamav/nuntius-clamd "$tmp/leaving" || fail "the counter-proof does not match nuntius-clamd"
	left left-proof "counter-proof: without that the part of the mail stays" "0 1 1"
}
# stuck <name> <stuck|deaf>: with the file stuck.ndb among freshclam's, the stand-in for clamd neither
# answers nor ends at a start. With deaf.ndb it has a socket too, but takes no connection, and its
# queue is full: nc waits for good to connect.
stuck() {
	local c=$p-$1
	prepare "$1"
	clamd "$1" $(kept_at "$1") -e NUNTIUS_LONGEST_SECONDS=5 -v "$tmp/tools-left:/steps:ro" -e PATH=/steps:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
	says "$c" "$kept"
	docker stop -t 5 "$c" >/dev/null
	signature two | put "$tmp/$1" "$2.ndb"
	docker start "$c" >/dev/null
}
# stuck_ends <name> <stuck|deaf> <what>
stuck_ends() {
	stuck "$1" "$2"
	says "$p-$1" "$fell_back"
	check "$3: the script ends it, says WARN and uses the copy" \
		"$(said "$p-$1" "WARN clamd did not answer within 5 s") $(finds "$p-$1" one) $(finds "$p-$1" two)" "1 yes no"
}
# stuck_stays <name> <stuck|deaf> <sed command for nuntius-clamd> <what>
stuck_stays() {
	local script=$tmp/patient-$2
	sed "$3" deploy/filter/clamav/nuntius-clamd >"$script"
	! cmp -s deploy/filter/clamav/nuntius-clamd "$script" || fail "the counter-proof does not match nuntius-clamd"
	stuck "$1" "$2"
	sleep 15
	check "counter-proof: $4" "$(said "$p-$1" "$fell_back") $(said "$p-$1" "WARN clamd did not")" "0 0"
}
keep_stuck() { stuck_ends stuck stuck "clamd neither answers nor ends at a start"; }
keep_stuck_proof() { stuck_stays stuck-proof stuck 's#start "$fetched" "$longest"#start "$fetched"#' "without a limit there is no way to the copy"; }
keep_deaf() { stuck_ends deaf deaf "clamd takes no connection at a start and its queue is full"; }
keep_deaf_proof() { stuck_stays deaf-proof deaf 's#timeout -s KILL 5 nc#nc#' "without a limit for nc there is no way to the copy"; }
# Something in the folder that is no ordinary file.
keep_other() {
	local c=$p-other
	prepare other
	clamd other $(kept_at other)
	says "$c" "$kept"
	ln -s one.ndb "$tmp/other/other.ndb"
	signature two | put "$tmp/other" two.ndb
	says "$c" "WARN not every signature file is an ordinary file"
	check "a file that is no ordinary one: the signatures from before stay in use" "$(finds "$c" one) $(finds "$c" two) $(said "$c" "$kept")" "yes no 1"
	check "for nuntius status it is as one that does not load" "$(status_has "$c" '"newest_fail":true')" yes
	docker restart -t 5 "$c" >/dev/null
	says "$c" "$fell_back"
	check "a start uses the copy then" "$(finds "$c" one) $(finds "$c" two)" "yes no"
	rm "$tmp/other/other.ndb"
	says "$c" "$kept" 2
	check "without it the new ones count" "$(finds "$c" two)" yes
	mkdir "$tmp/other/tmp.1" "$tmp/other/other.ndb"
	signature three | put "$tmp/other" three.ndb
	says "$c" "WARN not every signature file is an ordinary file" 3
	check "a folder in place of a file: the signatures from before stay in use" "$(finds "$c" two) $(finds "$c" three)" "yes no"
	rmdir "$tmp/other/other.ndb"
	says "$c" "$kept" 3
	check "freshclam's own folder does not matter" "$(finds "$c" three)" yes
	# Its name has no second dot. One that has it could end like a signature file.
	mkdir "$tmp/other/tmp.1.ndb"
	signature four | put "$tmp/other" four.ndb
	says "$c" "WARN not every signature file is an ordinary file" 4
	check "a folder with the ending of a signature file: the signatures from before stay in use" "$(finds "$c" three) $(finds "$c" four)" "yes no"
	rmdir "$tmp/other/tmp.1.ndb"
	says "$c" "$kept" 4
	check "without it the new ones count" "$(finds "$c" four)" yes
}
keep_step() { # <step> <old|new>
	at_step "step-${1/ /-}" "$1" "$2 1 yes" "a stop before step $1 leaves the whole $2 copy, and the next start uses it"
}
keep_steps_proof() {
	local script=$tmp/aside
	sed 's|mv -T "$kept/next" "$kept/last"|rm -f "$kept/last" \&\& mv -T "$kept/next" "$kept/last"|' deploy/filter/clamav/nuntius-clamd >"$tmp/aside"
	! cmp -s deploy/filter/clamav/nuntius-clamd "$tmp/aside" || fail "the counter-proof does not match nuntius-clamd"
	at_step steps-proof 8 "broken 0 no" "counter-proof: if the old copy goes before the new one comes, a stop between leaves none"
}
# silent <name> <longest wait>: clamd says nothing about the first reload.
silent() {
	mkdir "$tmp/$1-state"
	prepare "$1"
	clamd "$1" $(kept_at "$1") -v "$tmp/tools-silent:/steps:ro" -v "$tmp/$1-state:/state:ro" -e NUNTIUS_LONGEST_SECONDS="$2" \
		-e PATH=/steps:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
	says "$p-$1" "$kept"
	touch "$tmp/$1-state/silent"
	signature two | put "$tmp/$1" two.ndb
	says "$p-$1" "Reading databases from"
}
keep_silent() {
	local c=$p-silent
	silent silent 3
	says "$c" "WARN clamd did not say within 3 s"
	check "clamd says nothing about a reload: the wait ends, and there is no copy of these signatures" "$(said "$c" "$kept")" 1
	mv "$tmp/silent-state/silent" "$tmp/silent-state/speaks"
	signature three | put "$tmp/silent" three.ndb
	says "$c" "$kept" 2
	check "the next ones are loaded and kept" "$(finds "$c" three)" yes
}
keep_silent_proof() {
	local c=$p-silent-proof
	silent silent-proof 100000
	signature three | put "$tmp/silent-proof" three.ndb
	sleep 6 # the time of the test above and more
	check "counter-proof: with a wait without an end the next ones are not loaded" "$(finds "$c" three) $(said "$c" "Reading databases from")" "no 1"
}

part_keep() {
	local jobs=() job n
	mkdir "$tmp/tools-steps" "$tmp/tools-silent" "$tmp/tools-left"
	cat >"$tmp/tools-steps/rm" <<-'END'
		#!/bin/bash
		# Stands in for the tools of nuntius-clamd. Before call number `at` it waits to be
		# killed, or with `wait` for the file `go`.
		tool=${0##*/}
		if [ -e /state/at ]; then
			read -r at half </state/at
			echo "$tool" >>/state/calls
			if [ "$(wc -l </state/calls)" = "$at" ]; then
				[ "$half" != half ] || head -c 100000 bytecode.cvd >"${!#}/bytecode.cvd"
				touch /state/reached
				[ "$half" = wait ] || exec sleep infinity
				until [ -e /state/go ]; do sleep 0.1; done
			fi
		fi
		exec "/usr/bin/$tool" "$@"
	END
	for n in mkdir cp sync ln mv; do cp "$tmp/tools-steps/rm" "$tmp/tools-steps/$n"; done
	cat >"$tmp/tools-silent/clamd" <<-'END'
		#!/bin/bash
		exec /usr/sbin/clamd "$@" > >(while IFS= read -r line; do
			[[ -e /state/silent && $line == *"Database correctly reloaded"* ]] || printf '%s\n' "$line"
		done) 2>&1
	END
	cat >"$tmp/tools-left/clamd" <<-'END'
		#!/bin/bash
		echo "clamd starts beside $(grep -rl NUNTIUS-MARK-one /tmp /var/tmp 2>/dev/null | wc -l)"
		[ ! -e /tmp/signatures/stuck.ndb ] || exec sleep infinity
		[ ! -e /tmp/signatures/deaf.ndb ] || exec perl -MSocket -e '
			socket($_, PF_UNIX, SOCK_STREAM, 0) or die for *S, *C; $at = sockaddr_un("/tmp/clamd.sock");
			unlink "/tmp/clamd.sock"; bind(S, $at) && listen(S, 0) && connect(C, $at) or die; sleep'
		exec /usr/sbin/clamd "$@"
	END
	chmod 755 "$tmp"/tools-*/*
	jq -r '.configs["filter-clamd"].content' <<<"$config" | sed 's/^TCPAddr .*/TCPAddr 127.0.0.1/' >"$tmp/clamd.conf"
	for job in bad status_proof image filled worst full full_proof swapped swapped_proof left left_proof stuck stuck_proof deaf deaf_proof other silent silent_proof steps_proof "step 2 old" "step 3 old" "step 4 old" "step 4_half old" \
		"step 5 old" "step 6 old" "step 7 old" "step 8 new" "step 9 new"; do
		n=${job//[ _]/-}
		{ set -- $job "" ""; "keep_$1" "${2/_/ }" "$3"; } >"$tmp/log.$n" 2>&1 &
		jobs+=("$n:$!")
	done
	at_step steps none "" ""
	for job in "${jobs[@]}"; do
		wait "${job#*:}" || fail "${job%:*} ended early"
		cat "$tmp/log.${job%:*}"
	done
}

# ---- time -------------------------------------------------------------------------

# freshclam <name> [docker run argument]...: nuntius-freshclam with a program in place of
# freshclam that only says that it was started.
loop=$PWD/deploy/filter/clamav/nuntius-freshclam
freshclam() {
	local name=$1
	shift
	docker run -d --pull never --name "$p-$name" --network none --cap-drop ALL --security-opt no-new-privileges:true --user 1000:1000 --read-only \
		-e NUNTIUS_LOOK_SECONDS=1 -v "$loop:/etc/nuntius/nuntius-freshclam:ro" -v "$tmp/asks:/asks:ro" \
		-e PATH=/asks:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin "$@" --entrypoint bash "$clamav" /etc/nuntius/nuntius-freshclam >/dev/null
}
next=/var/lib/clamav/.next-check
hours() { docker exec "$1" bash -c 'echo $((($(stat -c %Y "$0") - $(date +%s) + 1800) / 3600))' "$next"; }
# killed_inside <name> <what> <want>: the container is killed four times. Its freshclam
# never ends, so each kill is in the middle of a check if there is one.
killed_inside() {
	local c=$p-$1 n
	mkdir "$tmp/$1"
	chmod 777 "$tmp/$1"
	freshclam "$1" -v "$tmp/$1:/var/lib/clamav" -e HANG=1
	says "$c" "a question"
	for n in 1 2 3 4; do
		docker kill -s KILL "$c" >/dev/null
		docker start "$c" >/dev/null
		# One of the two comes at each start.
		timeout 60 bash -c 'until [ "$(docker logs "$0" 2>&1 | grep -c "a question\|the next check is in")" -gt "$1" ]; do sleep 0.1; done' "$c" "$n" || fail "$1: no line after start $n"
	done
	check "$2" "$(said "$c" "a question")" "$3"
}
part_time() {
	local c n
	mkdir "$tmp/asks" "$tmp/locked"
	printf '#!/bin/bash\necho "a question"\n[ -z "${HANG:-}" ] || exec sleep infinity\n' >"$tmp/asks/freshclam"
	chmod 755 "$tmp/asks/freshclam"
	c=$p-time
	freshclam time --tmpfs /var/lib/clamav:uid=1000,gid=1000,size=64k
	freshclam locked -v "$tmp/locked:/var/lib/clamav:ro"
	says "$c" "a question"
	docker exec "$c" bash -c 'mkdir /var/lib/clamav/tmp.1 && ! head -c 1000000 /dev/zero >/var/lib/clamav/tmp.1/part 2>/dev/null && touch -d "-1 minute" "$0"' "$next"
	says "$c" "a question" 2
	check "on a full disk the time of the next check is written, and what a stopped check left is gone" "$(hours "$c") $(docker exec "$c" ls /var/lib/clamav)" "2 "
	docker exec "$c" touch -d "10 days" "$next"
	for n in $(seq 100); do [ "$(hours "$c")" != 2 ] || break; sleep 0.2; done
	check "a time far ahead, from a wrong clock, becomes two hours, and nobody is asked" "$(hours "$c") $(said "$c" "a question")" "2 2"
	c=$p-locked
	says "$c" "WARN cannot write the time of the next check"
	check "without a place for the time nobody is asked" "$(said "$c" "a question")" 0
	killed_inside inside "four kills in the middle of a check: one question in all" 1
	sed 's#^\t\tif after "$every"; then#\t\tif true; then#; s#^\t\t\tcase $? in#\t\t\tset -- $?; after "$every"; case $1 in#' "$loop" >"$tmp/late"
	[ "$(diff "$loop" "$tmp/late" | grep -c '^>')" = 2 ] || fail "the counter-proof does not match nuntius-freshclam"
	loop=$tmp/late killed_inside inside-proof "counter-proof: with the time set only after the check each start asks" 5
}

# ---- fetch ------------------------------------------------------------------------

start() { compose up -d --no-build --pull never --quiet-pull --no-deps "$@" >"$tmp/up.log" 2>&1 || { cat "$tmp/up.log" >&2; exit 1; }; }
id() { compose ps -aq "$1"; }
ask() { docker exec "$(id test-client)" python3 /test/ask.py "$@" || true; }
mode() { echo "$1" >"$tmp/state/new" && mv "$tmp/state/new" "$tmp/state/mode"; }
asked() { said "$mirror" "asked "; }
due() { docker exec "$fresh" touch -d "-1 minute" "$next"; }
# inside: whether clamd, rspamd and olefy answer in freshclam's container
inside() {
	docker exec "$fresh" bash -c 'for a; do timeout 3 bash -c "</dev/tcp/$a" 2>/dev/null && echo yes || echo no; done' _ \
		"$NUNTIUS_SUBNET4.5.11/3310" "$NUNTIUS_SUBNET4.5.10/11332" "$NUNTIUS_SUBNET4.7.11/10050" | xargs
}
killed() { docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' "$1"; docker exec "$1" sed -n 's/^oom_kill //p' /sys/fs/cgroup/memory.events; }
# daily <container>: the version of daily.cvd that its clamd has loaded
daily() { docker exec "$1" bash -c 'exec 3<>"/dev/tcp/$0/3310"; printf "zVERSION\0" >&3; tr "\0" "\n" <&3' "$NUNTIUS_SUBNET4.5.11" | cut -d/ -f2 -s; }
# again <what> <text> [times]: a check is due now, and the log then has the text once more.
again() { local n; n=$(said "$fresh" "$1"); due; says "$fresh" "$1" $((n + 1)); }
volume() { docker run --rm --pull never --network none --user 1000:1000 -v "${p}_clamav-signatures:/var/lib/clamav" --entrypoint bash "$clamav" -c "$1"; }

status_number() { docker exec "$clamd" cat /run/nuntius-status/status.json | jq .number; }

part_fetch() {
	local c n first clamd before pid jobs made
	mkdir "$tmp/mirror" "$tmp/state" "$tmp/data" "$tmp/keys"
	c=$(docker create --pull never --name "$p-files" "$clamav")
	for n in main daily bytecode; do docker cp -q "$c:/var/lib/clamav/$n.cvd" "$tmp/mirror/"; done
	docker rm -v "$c" >/dev/null
	docker run --rm --pull never --network none --user "$(id_of_user)" -v "$tmp/state:/state" --entrypoint openssl "$clamav" req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 \
		-nodes -days 2 -subj /CN=database.clamav.net -addext subjectAltName=DNS:database.clamav.net -keyout /state/key.pem -out /state/ca.pem 2>/dev/null
	cat "$tmp/state/key.pem" "$tmp/state/ca.pem" >"$tmp/state/tls.pem"
	cat deploy/filter/clamav/freshclam.conf >"$tmp/freshclam.conf"
	for n in rspamd.conf scan.lua sender.lua spam.lua points.lua learn.lua lists.lua status.lua quarantine.lua; do cp "deploy/filter/rspamd/$n" "$tmp/$n"; done
	cp deploy/filter/valkey.acl "$tmp/valkey.acl"
	sed "s/@NET@/$NUNTIUS_SUBNET4/; s/@MILTER@/$NUNTIUS_SUBNET4.5.10:11332/" scripts/testdata/filter/main.cf >"$tmp/main.cf"
	bash scripts/testdata/filter/master.sh
	mode ok
	chmod -R a+rX "$tmp/mirror" "$tmp/state" "$tmp"/*.conf "$tmp"/*.cf "$tmp"/*.lua "$tmp/valkey.acl" "$tmp/data" "$tmp/keys"

	check "the template lets clamd only read what freshclam has fetched" \
		"$(jq -c '.services["filter-clamd"].volumes[] | select(.target == "/signatures") | [.source, .read_only]' <<<"$config")" '["clamav-signatures",true]'
	echo "---- a new volume has the signatures of the image; a check that is not due asks nobody"
	compose run --rm -T --no-deps --entrypoint touch filter-freshclam -d "1 hour" "$next" >"$tmp/up.log" 2>&1 || { cat "$tmp/up.log"; return 1; }
	check "the volume" "$(volume 'cd && ls *.cvd | xargs')" "bytecode.cvd daily.cvd main.cvd"
	# Old signatures: clamd starts with the smallest file alone.
	volume 'mkdir ~/tmp.old && mv ~/main.cvd ~/daily.cvd ~/tmp.old/'
	start test-dns test-mirror test-sink test-client test-postfix filter-olefy filter-valkey filter-rspamd filter-clamd filter-freshclam
	fresh=$(id filter-freshclam) mirror=$(id test-mirror) clamd=$(id filter-clamd)
	says "$fresh" "the next check is in"
	says "$clamd" "$kept"
	says "$mirror" ready
	ask ready "$NUNTIUS_SUBNET4.5.10"
	first=$(docker inspect -f '{{.State.StartedAt}}' "$clamd")
	check "clamd has only the old file, no version of daily.cvd" "$(daily "$clamd")" ""
	check "nobody was asked" "$(asked) $(said "$mirror" "name ")" "0 0"

	echo "---- what freshclam reaches inside"
	check "from freshclam's container clamd, rspamd and olefy do not answer" "$(inside)" "no no no"
	docker network connect "${p}_filter-private" "$fresh"
	docker network connect "${p}_filter-olefy" "$fresh"
	check "counter-proof: on their networks they do" "$(inside)" "yes yes yes"
	docker network disconnect "${p}_filter-private" "$fresh"
	docker network disconnect "${p}_filter-olefy" "$fresh"
	check "and no more" "$(inside)" "no no no"

	echo "---- new signatures, and mail all the time"
	(while [ ! -e "$tmp/enough" ]; do ask postfix text=250 small=250 docx=250; done) >"$tmp/stream" 2>&1 &
	pid=$!
	due
	says "$clamd" "$kept" 2
	check "clamd has the version of daily.cvd that the server has" "$(daily "$clamd")" "$(head -c 60 "$tmp/mirror/daily.cvd" | cut -d: -f3)"
	# The last field in the head of the file is the time in seconds.
	made=$(head -c 512 "$tmp/mirror/daily.cvd" | tr -d '\0' | cut -d: -f9 | xargs)
	status_has "$clamd" "\"made\":$made" >/dev/null
	check "for nuntius status it writes their number and when they were made" \
		"$(docker exec "$clamd" cat /run/nuntius-status/status.json | jq -c '[.version, .number, .made, .newest_fail, .time > .made]')" \
		"[1,$(head -c 60 "$tmp/mirror/daily.cvd" | cut -d: -f3),$made,false,true]"
	ask postfix eicar=554
	touch "$tmp/enough"
	wait "$pid"
	check "every mail in that time passed ($(grep -c '^ok' "$tmp/stream"))" "$(grep -v '^ok' "$tmp/stream" | head -3)" ""
	check "clamd ran on" "$(docker inspect -f '{{.State.StartedAt}}' "$clamd")" "$first"
	check "the server was asked for the two missing files over HTTPS, its name and the versions over DNS" \
		"$(docker logs "$mirror" 2>&1 | sed -nE 's/^asked GET //p; s/^name (A|TXT) /\1 /p' | sort -u | xargs)" \
		"/daily.cvd /main.cvd A database.clamav.net TXT current.cvd.clamav.net"
	c=$(docker logs "$mirror" 2>&1 | sed -n 's/^from //p' | sort -u)
	[[ $c =~ ^ClamAV/[0-9.]+\ \(OS:\ [^,]+,\ ARCH:\ [^,]+,\ CPU:\ [^,]+,\ UUID:\ [0-9a-f-]{36}\)$ ]] && pass "all that freshclam says of itself: its version, the kind of system and one random number" || fail "freshclam says of itself: $c"
	check "freshclam ran within its 128 MiB" "$(killed "$fresh" | xargs)" "false 0 0"
	check "the next check is two hours later" "$(hours "$fresh")" 2

	echo "---- nothing new"
	before=$(asked)
	again "bytecode.cvd database is up-to-date"
	check "nothing new: only DNS is asked" "$(($(asked) - before))" 0

	echo "---- a server with a fault"
	mode error
	docker exec "$fresh" bash -c 'mkdir ~/tmp.old && mv ~/daily.cvd ~/tmp.old/'
	before=$(asked)
	again "WARN this check failed"
	check "a check that fails asks once" "$(($(asked) - before))" 1
	check "the container runs on, and the next check is two hours later" "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$fresh") $(hours "$fresh")" "true 0 2"
	before=$(asked)
	for n in 1 2 3 4 5; do
		docker kill -s KILL "$fresh" >/dev/null
		docker start "$fresh" >/dev/null
		says "$fresh" "the next check is in" $((n + 1))
	done
	check "five starts of the container: nobody is asked" "$(($(asked) - before))" 0
	for n in 1 2 3; do
		docker exec "$fresh" touch -d "1 hour" "$next"
		docker kill -s KILL "$fresh" >/dev/null
		volume 'touch -d "-1 minute" ~/.next-check'
		c=$(said "$fresh" "WARN this check failed")
		docker start "$fresh" >/dev/null
		says "$fresh" "WARN this check failed" $((c + 1))
	done
	[ $(($(asked) - before)) -ge 3 ] && pass "counter-proof: without the time in the volume each start asks" || fail "counter-proof: three starts asked $(($(asked) - before)) times"
	echo "---- a stop in the middle of a check"
	mode silent
	before=$(asked)
	due
	for n in $(seq 300); do [ "$(asked)" = "$before" ] || break; sleep 0.2; done
	for n in 1 2 3 4; do
		c=$(said "$fresh" "the next check is in")
		docker kill -s KILL "$fresh" >/dev/null
		docker start "$fresh" >/dev/null
		says "$fresh" "the next check is in" $((c + 1))
	done
	check "four kills while the server does not answer: one question in all" "$(($(asked) - before))" 1
	mode error
	sed 's/^MaxAttempts 1$/MaxAttempts 3/' deploy/filter/clamav/freshclam.conf >"$tmp/freshclam.conf"
	before=$(asked)
	again "WARN this check failed"
	check "counter-proof: with MaxAttempts 3 a check that fails asks more often" "$(($(asked) - before))" 3
	cat deploy/filter/clamav/freshclam.conf >"$tmp/freshclam.conf"

	echo "---- a damaged file"
	mode damaged
	again "WARN this check failed"
	check "a file with one changed byte is not installed" "$(docker exec "$fresh" bash -c 'cd && ls *.c?d | xargs')" "bytecode.cvd main.cvd"
	mode ok
	n=$(said "$clamd" "$kept")
	again "daily.cvd updated"
	says "$clamd" "$kept" $((n + 1))

	echo "---- signatures that do not load"
	before=$(daily "$clamd")
	echo "this is no signature" | docker exec -i "$fresh" bash -c 'cat >~/.new && mv ~/.new ~/bad.ndb'
	status_has "$clamd" '"newest_fail":true' >/dev/null
	check "for nuntius status the number stays that of the signatures in use" "$(status_number)" "$before"
	docker exec "$fresh" bash -c 'rm ~/bad.ndb'
	check "with the good ones again they load" "$(status_has "$clamd" '"newest_fail":false')" yes

	echo "---- a reload beside costly mails"
	docker exec "$clamd" bash -c 'max=0; until [ -e /tmp/enough ]; do read -r _ now </sys/fs/cgroup/memory.stat; [ "$now" -le "$max" ] || max=$now; sleep 0.1; done; echo $((max >> 20))' >"$tmp/memory" &
	jobs=$!
	ask beside costly 4 60 60 text=250 eicar=554 docx=250 >"$tmp/costly" &
	pid=$!
	docker exec "$fresh" bash -c 'printf "Test.New-1:0:*:4e554e544955532d4e4557\n" >~/.new && mv ~/.new ~/new.ndb'
	says "$clamd" "$kept" $((n + 2))
	ask postfix eicar=554 text=250
	wait "$pid"
	cat "$tmp/costly"
	docker exec "$clamd" touch /tmp/enough
	wait "$jobs"
	check "clamd needed up to $(<"$tmp/memory") MiB of its 2944" "$(killed "$clamd" | xargs)" "false 0 0"

	echo "---- counter-proof: with freshclam's own test 128 MiB are not enough"
	docker exec "$fresh" bash -c 'mkdir -p ~/tmp.old && mv ~/daily.cvd ~/tmp.old/'
	sed 's/^TestDatabases no/TestDatabases yes/' deploy/filter/clamav/freshclam.conf >"$tmp/freshclam.conf"
	due
	says "$fresh" "WARN this check failed" $(($(said "$fresh" "WARN this check failed") + 1))
	n=$(docker exec "$fresh" sed -n 's/^oom_kill //p' /sys/fs/cgroup/memory.events)
	[ "$n" -ge 1 ] && pass "counter-proof: with TestDatabases yes freshclam is killed" || fail "counter-proof: with TestDatabases yes nothing was killed"
	echo "---- the server refuses this one"
	mode refused
	again "WARN ClamAV's server refuses this server"
	check "the server refuses us: the next check is a day later" "$(hours "$fresh")" 24

	before=$(asked)
	again "still on cool-down"
	check "even if it were due now: freshclam itself asks for no file on that day" "$(($(asked) - before))" 0

	echo "---- back to the signatures of the release, with the commands of docs/operations/mail.md"
	mode ok
	before=$(asked)
	sed -n '/^\*\*Back to the signatures/,/^After/p' docs/operations/mail.md | sed -n '/^```sh/,/^```/{/^```/d;p;}' >"$tmp/guide"
	check "the guide has four commands" "$(wc -l <"$tmp/guide" | xargs)" 4
	while read -r n; do
		case $n in
		"docker compose up -d --no-build") start filter-clamd filter-freshclam ;;
		"docker compose "*) eval "compose ${n#docker compose }" ;;
		"docker volume rm "*) eval "${n//nuntius_/${p}_}" ;;
		*) false ;;
		esac </dev/null >"$tmp/up.log" 2>&1 || { cat "$tmp/up.log"; fail "the guide's command: $n"; }
	done <"$tmp/guide"
	fresh=$(id filter-freshclam) clamd=$(id filter-clamd)
	says "$clamd" "$kept"
	check "clamd uses those of the image again" "$(docker exec "$clamd" bash -c 'cd /var/log/clamav/last/ && ls | xargs')" "bytecode.cvd daily.cvd main.cvd"
	check "nobody was asked, and the next check is a day later" "$(($(asked) - before)) $(hours "$fresh")" "0 24"

	echo "---- the first day of a new filter, for nuntius status"
	status_has "$clamd" '"time":' >/dev/null
	n=$(status_number)
	check "with those of the image, number $n, their age is no fault" "$([ "$n" -gt 0 ] && status_has "$clamd" '"newest_fail":false,"first_day":true')" yes
	docker exec "$clamd" touch -d "1 hour" /var/log/clamav/first
	check "a clock that was set back: it is one" "$(status_has "$clamd" '"first_day":false')" yes
	docker exec "$clamd" touch -d "25 hours ago" /var/log/clamav/first
	check "after 25 hours: it is one" "$(status_goes_on "$clamd") $(status_has "$clamd" '"first_day":false')" "yes yes"
	docker exec "$clamd" rm /var/log/clamav/first
	check "without that time, as in a volume that cannot be written: it is one" "$(status_goes_on "$clamd") $(status_has "$clamd" '"first_day":false')" "yes yes"
	docker exec "$clamd" touch /var/log/clamav/first
	check "with a new time: none again" "$(status_has "$clamd" '"first_day":true')" yes
	echo "this is no signature" | docker exec -i "$fresh" bash -c 'cat >~/.new && mv ~/.new ~/bad.ndb'
	check "the newest do not load: that shows on the first day too" "$(status_has "$clamd" '"newest_fail":true,"first_day":false')" yes
	docker exec "$fresh" rm /var/lib/clamav/bad.ndb
	check "with those of the image alone again: no fault" "$(status_has "$clamd" '"newest_fail":false,"first_day":true')" yes
	docker exec "$fresh" bash -c 'printf "Test.New-1:0:*:4e554e544955532d4e4557\n" >~/.new && mv ~/.new ~/new.ndb'
	check "with fetched ones the first day is over" "$(status_has "$clamd" '"newest_fail":false,"first_day":false')" yes

	ask nothing-refused-arrived
}

# ---- the run ----------------------------------------------------------------------

id_of_user() { echo "$(command id -u):$(command id -g)"; }
c=$(docker create --pull never --name "$p-first" "$clamav")
docker cp -q "$c:/var/lib/clamav/bytecode.cvd" "$tmp/bytecode.cvd"
docker rm -v "$c" >/dev/null
jobs=()
for part in $parts; do
	{ SECONDS=0; "part_$part"; echo "     ($part: $SECONDS s)"; } >"$tmp/out.$part" 2>&1 &
	jobs+=("$part:$!")
done
failed=0
for job in "${jobs[@]}"; do
	wait "${job#*:}" || { echo "FAIL the part ${job%:*} ended early" >>"$tmp/out.${job%:*}"; }
	echo "==== ${job%:*}"
	cat "$tmp/out.${job%:*}"
	! grep -q '^FAIL' "$tmp/out.${job%:*}" || failed=1
done
[ "$failed" = 0 ] || { echo "FAIL signatures-test" >&2; exit 1; }
echo "ok   signatures-test: $parts"
