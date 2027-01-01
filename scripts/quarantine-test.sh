#!/bin/bash
# The way in for refused mail (pklnx/nuntius#164), through the real control gate:
#
#   check        a filter brings mail over IPv4 and IPv6, and nobody else does
#   through      the same through a real filter gate, as rspamd sends it; with a
#                certificate of the purpose edge the filter gate takes nothing
#   load         eight senders of the largest mails for a minute, 40 agents and joins,
#                `secrets export` beside them: memory
#   interrupted  the database stops in the middle of an upload
#   locked       without the key-encryption key nobody listens
#   broken       uploads that break off for a minute do not fill the disk
#
# It starts nuntius, control-gate, filter-gate and postgres of docker-compose.yml (their
# images, addresses and limits) with scripts/testdata/quarantine/compose.yml on top.
# tools/quarantine-probe is the filters. For `broken` it also stands in for nuntius, with a
# smaller limit. scripts/filter-way-test.sh has the way from the mail on, with the agent
# and rspamd.
#
#   NUNTIUS_IMAGE            verified image ID
#   QUARANTINE_TEST_PROJECT  prefix of what it creates and removes (nuntius-quarantine-test)
#   QUARANTINE_TEST_SUBNET   first two octets of its networks (10.164)
set -euo pipefail
cd "$(dirname "$0")/.."

[[ ${NUNTIUS_IMAGE:-} =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "NUNTIUS_IMAGE: expected a verified image ID (sha256:<64 hex>), got [${NUNTIUS_IMAGE:-}]" >&2; exit 1; }
project=${QUARANTINE_TEST_PROJECT:-nuntius-quarantine-test}
export NUNTIUS_SUBNET4=${QUARANTINE_TEST_SUBNET:-10.164} NUNTIUS_SUBNET6=fd7c:3b9e:5a24 NUNTIUS_LOG_DRIVER=local COMPOSE_PROFILES=control EDGE_IPV6=
NUNTIUS_POSTGRES_PASSWORD=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
export NUNTIUS_POSTGRES_PASSWORD
tmp=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/quarantine-test.XXXXXX")
chmod 755 "$tmp"
export QUARANTINE_TEST_DIR=$tmp

compose() { docker compose --env-file /dev/null --project-directory . -p "$project" -f docker-compose.yml -f scripts/testdata/quarantine/compose.yml "$@"; }
start() { compose up -d --no-build --pull never --no-deps "$@" >"$tmp/up.log" 2>&1 || { cat "$tmp/up.log" >&2; exit 1; }; }
id() { compose ps -aq "$1"; }
probe() { compose run --rm --no-deps --pull never -T test-probe "$@" 2>"$tmp/run.log" || { cat "$tmp/run.log" >&2; return 1; }; }
nuntius() { docker exec -i "$(id nuntius)" /usr/local/bin/nuntius "$@"; }

[ -z "$(compose ps -aq)" ] || { echo "the project $project exists already" >&2; rm -r "$tmp"; exit 1; }

beside=""
cleanup() {
	local rc=$? pid s
	rm -f "$tmp/beside"
	for pid in $beside; do wait "$pid" || true; done
	if [ "$rc" != 0 ]; then
		for s in nuntius control-gate filter-gate postgres test-intake; do
			echo "---- log of $s"
			compose logs --no-log-prefix --tail 40 "$s" 2>&1 | cut -c1-300 || true
		done
	fi
	compose --profile '*' down --volumes --timeout 1 >/dev/null 2>&1 || echo "could not remove the project $project" >&2
	rm -r "$tmp"
	exit "$rc"
}
trap cleanup EXIT

fail() { echo "FAIL $*"; exit 1; }
pass() { echo "ok   $*"; }
healthy() { # <service>
	local n
	for n in $(seq 120); do
		[ "$(docker inspect -f '{{.State.Health.Status}}' "$(id "$1")")" != healthy ] || return 0
		sleep 0.5
	done
	fail "$1 is not healthy: $(docker inspect -f '{{json .State.Health}}' "$(id "$1")" | cut -c1-300)"
}
image=$(compose config --format json | jq -r '.services.postgres.image')
# memory <service> <most, in MiB>: its highest use, and it was never ended. The image
# has no shell, so another container reads the number.
memory() {
	local used ended
	used=$(docker run --rm --pull never --network none --pid "container:$(id "$1")" --cgroupns host -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
		--user 0:0 --entrypoint sh "$image" -c 'cat "/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/1/cgroup)/memory.peak"')
	ended=$(docker inspect -f '{{.State.OOMKilled}} {{.RestartCount}}' "$(id "$1")")
	[ "$ended" = "false 0" ] && [ $((used >> 20)) -lt "$2" ] && pass "$1 needed at most $((used >> 20)) MiB, limit of this test $2 MiB" ||
		fail "$1 needed $((used >> 20)) MiB, limit of this test $2 MiB, or was ended ($ended)"
}
# repeat <command>...: again and again until the file `beside` is gone. The first
# error is written to the file `failed`.
repeat() {
	local n=0
	while [ -e "$tmp/beside" ]; do
		"$@" >/dev/null 2>"$tmp/error.$1" || { [ ! -e "$tmp/beside" ] || echo "$*: $(tail -1 "$tmp/error.$1")" >>"$tmp/failed"; return; }
		n=$((n + 1))
	done
	echo "beside the uploads: $n times $1"
}
secrets_export() { od -An -N16 -tx1 /dev/urandom | tr -d ' \n' | nuntius secrets export; }

CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$tmp/quarantine-probe" ./tools/quarantine-probe
start postgres
healthy postgres
start nuntius control-gate
healthy nuntius
healthy control-gate

echo "---- check"
probe -mode check

echo "---- through"
# with_files <purpose>: a filter gate with a client certificate of that purpose.
with_files() {
	compose rm -sf filter-gate >/dev/null 2>&1 || true
	docker volume rm "${project}_filter-gate-pki" >/dev/null 2>&1 || true
	probe -mode files -purpose "$1"
	start filter-gate
	gate_log=
	for _ in $(seq 60); do
		gate_log=$(docker logs "$(id filter-gate)" 2>&1)
		[[ $gate_log != *'msg="applied generation 1"'* ]] || return 0
		sleep 0.5
	done
	fail "the filter gate has no files: $gate_log"
}
with_files edge
[[ $gate_log == *'refused mail leaves no copy: the way to control is closed'* ]] || fail "the filter gate takes a certificate of the purpose edge: $gate_log"
if probe -mode through -gate "$NUNTIUS_SUBNET4.5.20" >"$tmp/through" 2>&1; then fail "a mail went through with a certificate of the purpose edge"; fi
grep -q 'connection refused' "$tmp/through" || fail "$(cat "$tmp/through")"
pass "with a certificate of the purpose edge the filter gate takes nothing"
with_files filter
if QUARANTINE_TEST_HOST=60 probe -mode through -gate "$NUNTIUS_SUBNET4.5.20" >"$tmp/through" 2>&1; then fail "a mail went through from another address than rspamd's"; fi
gate_log=$(docker logs "$(id filter-gate)" 2>&1)
[[ $gate_log == *'only rspamd hands over refused mail'* ]] || fail "$(cat "$tmp/through")"
pass "the filter gate takes nothing from another address than rspamd's"
before=$(nuntius quarantine list 2>/dev/null | grep -c 'virus' || true)
probe -mode through -gate "$NUNTIUS_SUBNET4.5.20"
[ "$(nuntius quarantine list 2>/dev/null | grep -c 'virus' || true)" -gt "$before" ] || fail "the mail is not in the list"
compose rm -sf filter-gate >/dev/null 2>&1

echo "---- load"
: >"$tmp/beside"
repeat secrets_export &
beside="$beside $!"
probe -mode load
rm "$tmp/beside"
for pid in $beside; do wait "$pid"; done
beside=""
[ ! -e "$tmp/failed" ] || fail "$(cat "$tmp/failed")"
memory nuntius 160
memory control-gate 32

echo "---- interrupted"
nuntius quarantine delete --before 2100-01-01 --yes >/dev/null
started=$(docker inspect -f '{{.State.StartedAt}}' "$(id nuntius)")
probe -mode interrupted >"$tmp/interrupted" &
interrupted=$!
beside=$interrupted
for _ in $(seq 100); do
	! grep -qx READY "$tmp/interrupted" || break
	kill -0 "$interrupted" 2>/dev/null || break
	sleep 0.2
done
grep -qx READY "$tmp/interrupted" || fail "no upload to interrupt"
docker kill "$(id postgres)" >/dev/null
wait "$interrupted" || fail "$(cat "$tmp/interrupted")"
beside=""
grep '^ok' "$tmp/interrupted"
docker start "$(id postgres)" >/dev/null
healthy postgres
probe -mode one || fail "no upload after the database is back"
[ "$(docker inspect -f '{{.State.StartedAt}} {{.RestartCount}}' "$(id nuntius)")" = "$started 0" ] || fail "nuntius started again"
docker restart "$(id nuntius)" >/dev/null
healthy nuntius
nuntius quarantine list >"$tmp/list"
grep -q 'none: failed' "$tmp/list" || fail "the interrupted upload is not in the list: $(cat "$tmp/list")"
pass "nuntius stayed up, takes mail again, and gives the interrupted copy up"

echo "---- locked"
kek="${project}_nuntius-kek"
move() { docker run --rm --pull never --network none --user 0:0 --entrypoint mv -v "$kek:/kek" "$image" "/kek/$1" "/kek/$2"; }
move kek away
docker restart "$(id nuntius)" >/dev/null
for _ in $(seq 120); do
	! docker logs --since 60s "$(id nuntius)" 2>&1 | grep -c 'control secrets locked' >/dev/null || break
	sleep 0.5
done
for _ in $(seq 60); do
	probe -mode locked >"$tmp/locked" && break
	sleep 0.5
done
cat "$tmp/locked"
grep -q '^ok' "$tmp/locked"
docker stop "$(id nuntius)" >/dev/null
move away kek
docker rm -f "$(id nuntius)" >/dev/null

echo "---- broken"
start test-intake
for _ in $(seq 60); do
	[ "$(docker logs "$(id test-intake)" 2>&1 | grep -cx READY)" = 0 ] || break
	sleep 0.5
done
probe -mode broken
memory control-gate 32
