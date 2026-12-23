#!/bin/bash
# The agent's Postfix writer against the real nuntius-postfix image and its
# reload watcher (pklnx/nuntius#41). Each pass runs TestPostfixNative
# (internal/agent/postfix_native_test.go) as a new agent process, as the agent
# runs: uid 65532 with groups 1000 and 2528, no capabilities, read-only root.
# Postfix runs with the template's five capabilities and mounts the volume
# read-only. The volume takes its owner and mode from the Nuntius image's
# mount point (65532:65532 0700).
#
# Shown: `generation` is written last, one reload per new value, none for a
# data-only G; an agent that ends between the files and `generation` causes no
# reload; one that ends after `generation` causes no second one; a failed
# write (read-only volume) is retried; a wiped volume is written again, with
# one WARN.
#
#   NUNTIUS_POSTFIX_TEST_IMAGE  verified nuntius-postfix image ID
#   NUNTIUS_AGENT_TEST_IMAGE    verified Nuntius image ID (the test binary
#                              runs in it, static)
#
# Every container and volume is created by this run and removed at its end.
set -euo pipefail
: "${NUNTIUS_POSTFIX_TEST_IMAGE:?set the verified nuntius-postfix image ID}"
: "${NUNTIUS_AGENT_TEST_IMAGE:?set the verified Nuntius image ID}"
cd "$(dirname "$0")/.."
for id in "$NUNTIUS_POSTFIX_TEST_IMAGE" "$NUNTIUS_AGENT_TEST_IMAGE"; do
	[[ $id =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "expected a verified image ID (sha256:<64 hex>), got $id" >&2; exit 1; }
done
pimg=$NUNTIUS_POSTFIX_TEST_IMAGE
aimg=$NUNTIUS_AGENT_TEST_IMAGE
p="${NUNTIUS_TEST_PREFIX:-nuntius-agent-postfix}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
tmp=$(mktemp -d)
volumes=()

cleanup() {
	local rc=$? c
	set +e
	if [ "$rc" != 0 ]; then
		echo "---- last log lines of $p-postfix"
		docker logs "$p-postfix" 2>&1 | tail -n 40
	fi
	for c in postfix agent init; do docker rm -f -v "$p-$c" >/dev/null 2>&1; done
	for c in "${volumes[@]}"; do docker volume rm "$c" >/dev/null || rc=1; done
	[ ! -f "$tmp/agent.test" ] || unlink "$tmp/agent.test"
	rmdir "$tmp" || rc=1
	exit "$rc"
}
trap cleanup EXIT
fail() {
	echo "FAIL $*" >&2
	exit 1
}

# agent <exit code> <G> <tls.pem content, empty: the compiled list> [docker
# options]: one pass; its output is in $out, the value on the volume in $value.
mode=rw
agent() {
	local want=$1 g=$2 tls=$3 rc=0
	shift 3
	out=$(docker run --rm --name "$p-agent" --pull never --network none --user 65532:65532 \
		--group-add 1000 --group-add 2528 --cap-drop ALL --security-opt no-new-privileges:true --read-only \
		-v "$p-bin:/probe:ro" -v "$p-state:/state" -v "$p-volume:/var/lib/nuntius/postfix:$mode" \
		-e NUNTIUS_POSTFIX_G="$g" -e NUNTIUS_POSTFIX_TLS="$tls" "$@" \
		--entrypoint /probe/agent.test "$aimg" -test.run '^TestPostfixNative$' -test.v -test.count=1 2>&1) || rc=$?
	if [ "$rc" != "$want" ] || { [ "$want" = 0 ] && ! grep -q '^--- PASS: TestPostfixNative' <<<"$out"; }; then
		printf '%s\n' "$out" >&2
		fail "G=$g: exit $rc, want $want"
	fi
	value=$(docker exec "$p-postfix" cat /run/nuntius/postfix/generation)
}
# expect <value> <WARN lines> <what>
expect() {
	local warnings
	warnings=$(grep -c 'level=WARN' <<<"$out" || :)
	if [ "$value $warnings" != "$1 $2" ]; then
		printf '%s\n' "$out" >&2
		fail "$3: value $value with $warnings WARN lines, want $1 with $2"
	fi
	echo "PASS $3 (value $value)"
}
# wait_log <line>: a line of Postfix's container within 60 s.
wait_log() {
	local i
	for i in $(seq 300); do
		if grep -Fq "$1" <<<"$(docker logs "$p-postfix" 2>&1)"; then return 0; fi
		sleep 0.2
	done
	fail "no log line '$1' after $i tries"
}

docker image inspect "$pimg" "$aimg" --format '{{.Architecture}} {{.Id}}'
CGO_ENABLED=0 GOOS=linux go test -c -trimpath -o "$tmp/agent.test" ./internal/agent
for v in bin state volume; do
	docker volume create "$p-$v" >/dev/null
	volumes+=("$p-$v")
done
# A new volume takes the owner and mode of the image's mount point.
docker create --name "$p-init" --pull never --network none -v "$p-volume:/var/lib/nuntius/postfix" \
	-v "$p-state:/var/lib/nuntius/agent-journal" -v "$p-bin:/probe" "$aimg" >/dev/null
docker cp -q "$tmp/agent.test" "$p-init:/probe/agent.test"
docker rm "$p-init" >/dev/null
docker create --name "$p-postfix" --pull never --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE \
	--cap-add FOWNER --cap-add SETUID --cap-add SETGID --security-opt no-new-privileges:true --memory 128m --pids-limit 512 \
	-e NUNTIUS_GENERATION_DIR=/run/nuntius/postfix -v "$p-volume:/run/nuntius/postfix:ro" "$pimg" >/dev/null
docker start "$p-postfix" >/dev/null
wait_log "nuntius-entrypoint: watching /run/nuntius/postfix (generation at start: none)"
[ "$(docker exec "$p-postfix" stat -c '%u:%g %a' /run/nuntius/postfix)" = '65532:65532 700' ] || fail "the mount point is not 65532:65532 0700"

agent 0 1 ''
expect 1 0 "the compiled, empty list writes generation once"
wait_log "reload of generation 1 done"
agent 0 2 ''
expect 1 0 "a data-only G writes nothing"
agent 0 3 one
expect 3 1 "a file joins the list: one line, one new value"
wait_log "reload of generation 3 done"
[ "$(docker exec "$p-postfix" cat /run/nuntius/postfix/tls.pem)" = one ] || fail "Postfix's master cannot read tls.pem"
if docker exec --user postfix "$p-postfix" ls /run/nuntius/postfix >/dev/null 2>&1; then fail "the postfix user reads the volume"; fi
agent 0 4 one
expect 3 0 "a data-only G with files writes nothing"
agent 7 5 two -e NUNTIUS_POSTFIX_EXIT=file-written
expect 3 0 "the agent ends between the files and generation: the old value stays"
[ "$(docker exec "$p-postfix" cat /run/nuntius/postfix/tls.pem)" = two ] || fail "the file was not written before generation"
agent 0 5 two
expect 6 0 "the next start completes the write under a new value"
wait_log "reload of generation 6 done"
agent 7 7 three -e NUNTIUS_POSTFIX_EXIT=generation-written
expect 7 0 "the agent ends right after generation"
wait_log "reload of generation 7 done"
agent 0 7 three
expect 7 0 "the next start only journals it"
mode=ro
agent 0 8 four -e NUNTIUS_POSTFIX_FAILS=1
expect 7 1 "a read-only volume: the pass goes on, one line"
mode=rw
agent 0 8 four
expect 9 0 "the next pass writes again"
wait_log "reload of generation 9 done"
docker run --rm --name "$p-init" --pull never --network none --user 65532:65532 --cap-drop ALL \
	-v "$p-volume:/v" --entrypoint sh "$pimg" -c 'rm /v/generation /v/tls.pem'
agent 0 8 four
expect 10 1 "a wiped volume is written again at the same G, one line"
grep -Fq 'cause="generation is missing"' <<<"$out" || fail "the repair names no cause"
wait_log "reload of generation 10 done"

# The watcher handles events in order, so after the last reload every earlier
# one is in the log: exactly one per value, none for the passes without one.
log=$(docker logs "$p-postfix" 2>&1)
reloads=$(sed -n 's/^nuntius-entrypoint: reload of generation \([0-9]*\) done$/\1/p' <<<"$log" | paste -sd' ' -)
[ "$reloads" = '1 3 6 7 9 10' ] || fail "reloads: $reloads, want 1 3 6 7 9 10"
[ "$(grep -c '^postfix/postlog: refreshing the Postfix mail system' <<<"$log")" = 6 ] || fail "Postfix did not reload six times"
if grep -E 'nuntius-entrypoint: .*(refused|ignored|failed)' <<<"$log"; then fail "the watcher refused or ignored a value"; fi
[ "$(docker inspect -f '{{.State.Running}} {{.RestartCount}}' "$p-postfix")" = 'true 0' ] || fail "Postfix does not run"
echo "PASS one reload per new value: $reloads"
